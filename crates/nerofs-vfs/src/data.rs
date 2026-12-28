// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The VFS data seam (`plan/phase-1/WP-1.5.md` §4.5): [`DataStore`] and its crash simulator.
//!
//! The VFS never touches host files directly. It applies **data effects** (a write, a truncate, a
//! create, a remove) through [`DataStore`], and only from records that are already durable in the
//! journal (§4.3). Every effect is an idempotent "set": a write puts bytes at an offset, a
//! truncate sets the size, a create (re)sets the file to empty and a remove leaves the file absent.
//! Replaying a suffix of effects over any partially persisted state therefore converges on the
//! same final bytes and sizes (R-1.5-5). Host names derive **only** from the inode id (R-1.5-6);
//! no client-supplied name reaches the host.
//!
//! # Modes (R-1.5-19)
//!
//! A synced file that has gone missing is real data loss (INV-3), and the store must not hide it
//! by creating the file again, because a replayed write would then zero-fill the lost prefix.
//!
//! - [`ApplyMode::Steady`] is the default for every effect. A missing host file for a live inode
//!   is [`nerofs_core::ErrorKind::Corrupt`] for `write_at`, `truncate` and `remove`, and nothing
//!   changes.
//! - [`ApplyMode::Recovery`] is for journal replay of an id that **a record at or after the one
//!   being replayed removes** (the removal itself included). For such an id the file may legitimately be missing (the removal reached
//!   the disk before the crash), so `write_at` and `truncate` create it and `remove` of an absent
//!   file succeeds.
//!
//! The caller (the VFS replayer) computes, for each replayed record, whether that record or a
//! later one in the range removes the id, and passes `Recovery` only then, `Steady` otherwise
//! (R-1.5-19). It must never use `Recovery` for an id it has no reason to believe is removed.
//!
//! # Failure contract
//!
//! Any failed write, truncate, create, remove or sync (the host refused: `Io`, `NoSpace`) makes
//! the store **sticky-failed** (INV-2, §4.6): every later mutation, including `sync_dirty`,
//! returns [`nerofs_core::ErrorKind::ReadOnly`] until the dataset is reopened (a new store
//! instance). A failed `fsync` may have dropped dirty pages, so a later successful sync would
//! prove nothing. `Corrupt` (a missing file in `Steady` mode) and `InvalidArgument` are
//! precondition errors and do **not** set the flag; the VFS itself fails the dataset on any
//! data-plane error it receives (§4.6). Whether reads keep being served is also the VFS's
//! decision (data reads return `Io` after a data-plane failure); the store still answers them.
//!
//! # Production adapter
//!
//! The production adapter is `data_native::NativeData` (Linux), a thin layer over WP-1.4's
//! confined native plane (brief OQ-2, R-1.5-16). It relies on these calls from the plane:
//!
//! - open-or-create a regular file named from the inode id alone (for example a fixed-width hex
//!   rendering below a sharded directory), confined to the dataset root so that no path component
//!   can come from a client;
//! - `pwrite` at an offset and `pread` at an offset (short at end of file);
//! - `ftruncate` to a size, which also serves `create_empty` (truncate to 0 after open-or-create);
//! - `unlink` (not found is success only in `Recovery` mode, `Corrupt` in `Steady`);
//! - the size of a file by id (`fstat`);
//! - `fdatasync` of every file written, created or truncated since the last checkpoint, and
//!   `fsync` of every host directory whose entries changed (creates and unlinks), both behind the
//!   single `sync_dirty` call. Creating a shard directory changes its **parent's** entries, so
//!   the parent needs an fsync too;
//! - error mapping: `ENOSPC` to `NoSpace`, other failures to `Io`, and one sticky failed flag shared
//!   by all mutations (INV-2).
//!
//! The adapter's dirty set is empty after a restart. That is safe only because replay from K + 1
//! rewrites every page that was dirtied after the last good sync, so no page of unknown
//! durability survives into steady operation.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use nerofs_core::id::{ChunkAddress, DatasetId, DomainId, InodeId};
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::RemotePackMeta;
use nerofs_storage::object::gc::GcHolds;
use nerofs_storage::object::remote_tier::{DrainBacklog, DrainBatch, RemoteBridge};
use nerofs_storage::object::repair::ReservedBytes;
use nerofs_storage::object::tier::{CompactionOutcome, LocalPackSummary};

use crate::crypto::DatasetCrypto;
use crate::data_scrub::ScrubData;

#[cfg(any(test, feature = "test-util"))]
pub use sim::{CrashMode, SimData};

/// Largest `len` a [`DataStore::read_at`] accepts: 8 MiB. The one definition is
/// [`crate::record::MAX_IO`] (the largest WRITE payload); this is the same constant.
pub use crate::record::MAX_IO;

/// How a data effect treats a missing host file; see the module docs (R-1.5-19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyMode {
    /// Default: a missing file for a live inode is [`nerofs_core::ErrorKind::Corrupt`].
    Steady,
    /// Replay of an id removed by this record or a later one in the replayed range: a missing
    /// file is created by `write_at` and `truncate`, and `remove` of a missing file succeeds.
    /// Never use it for an id without that reason.
    Recovery,
}

/// See [`DataStore::chunks_not_at_hand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkNotAtHand {
    /// The chunk.
    pub address: ChunkAddress,
    /// Bytes of the file that are in it.
    pub bytes: u32,
    /// Where it is.
    pub place: ChunkPlace,
}

/// See [`ChunkNotAtHand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkPlace {
    /// In a local pack, damaged.
    Damaged,
    /// Only in the remote store.
    Remote,
    /// Nowhere that is known.
    Nowhere,
}

/// Host storage for file contents, keyed by inode id.
///
/// `Corrupt` and `InvalidArgument` do not set the sticky failed flag; every other error from a
/// mutation does, and the VFS fails the dataset on any data-plane error.
///
/// # Who may call what at the same time
///
/// The edits ([`create_empty`](Self::create_empty), [`write_at`](Self::write_at),
/// [`truncate`](Self::truncate), [`remove`](Self::remove), [`punch_hole`](Self::punch_hole)),
/// [`sync_dirty`](Self::sync_dirty) and [`take_manifest_updates`](Self::take_manifest_updates) have
/// one caller at a time: the VFS calls them under its applier lock, or in recovery before anything
/// else runs. A store need not order an edit against a `sync_dirty` that runs at the same time: such
/// an edit may be missed by that sync and by the next one, so a new caller must take the applier
/// lock too. Reads may run at any time, next to all of these. [`forget`](Self::forget) runs next to
/// them as well, but only for files without edits that wait for a sync.
pub trait DataStore: Send + Sync {
    /// The largest file size, and the largest write end, this store takes (R-1.8-6). The VFS
    /// refuses a larger size or write end with `InvalidArgument` before it logs anything, because a
    /// record the host refuses permanently would fail the dataset at apply time and again at every
    /// replay. It is a fixed property of the store, measured once when the store opens.
    fn max_file_size(&self) -> u64;

    /// Creates the file, or truncates an existing one to 0. `domain` is the erase domain of its
    /// inode: a store that encrypts seals the file under the key of that domain and no other, or
    /// erasing the domain would leave the file readable (ADR-0014 D1).
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the store has failed; `Io` (and the store fails) if the host refuses.
    fn create_empty(&self, id: InodeId, domain: DomainId) -> Result<()>;

    /// Writes `bytes` at `off`, extending the file (zero-filling any gap) as needed.
    ///
    /// # Errors
    ///
    /// As [`DataStore::create_empty`]; `Corrupt` if the file is missing in [`ApplyMode::Steady`].
    fn write_at(&self, id: InodeId, off: u64, bytes: &[u8], mode: ApplyMode) -> Result<()>;

    /// Sets the file size, zero-filling when it grows.
    ///
    /// # Errors
    ///
    /// As [`DataStore::write_at`].
    fn truncate(&self, id: InodeId, size: u64, mode: ApplyMode) -> Result<()>;

    /// Removes the file. A missing file is `Ok` in [`ApplyMode::Recovery`] and `Corrupt` in
    /// [`ApplyMode::Steady`].
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the store has failed; `Corrupt` as above; `Io` (and the store fails) if the
    /// host refuses.
    fn remove(&self, id: InodeId, mode: ApplyMode) -> Result<()>;

    /// Reads up to `len` bytes at `off`; the result is short at end of file and empty past it.
    /// `len` is at most [`MAX_IO`] (8 MiB, as the record codec and the reference model).
    ///
    /// # Errors
    ///
    /// `InvalidArgument` if `len` exceeds [`MAX_IO`] (checked before the file is looked up);
    /// `NotFound` if the file does not exist.
    fn read_at(&self, id: InodeId, off: u64, len: usize) -> Result<Vec<u8>>;

    /// The file size, or `None` if the file does not exist.
    ///
    /// # Errors
    ///
    /// `Io` if the host cannot answer.
    fn size(&self, id: InodeId) -> Result<Option<u64>>;

    /// Makes every write, create, truncate and remove since the last call durable, including
    /// directory entries.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the store has failed; `Io` (and the store fails) if the sync fails.
    fn sync_dirty(&self) -> Result<()>;

    /// [`DataStore::sync_dirty`] while other changes wait: `promised` tells how much room the store must
    /// leave for them if it writes more than it has to. A store that takes long calls `progress` with how
    /// much of its work is done, and with the whole.
    ///
    /// # Errors
    ///
    /// As [`DataStore::sync_dirty`].
    fn sync_dirty_beside(
        &self,
        promised: &ReservedBytes<'_>,
        progress: &dyn Fn(u64, u64),
    ) -> Result<()> {
        let _ = (promised, progress);
        self.sync_dirty()
    }

    /// Bytes that `sync_dirty` is going to write and [`DataStore::host_room`] does not show yet.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    fn unwritten_bytes(&self) -> Result<u64> {
        Ok(0)
    }

    /// How many files and directories `sync_dirty` has synced since the start: a long call moves it. Must not wait.
    fn files_synced(&self) -> u64 {
        0
    }

    /// Space of the host file system under the store, for `statfs` (R-MB3-16).
    ///
    /// # Errors
    ///
    /// `Io` if the host cannot answer.
    fn space(&self) -> Result<DataSpace>;

    /// Room on the host file system under the store, to see whether the journal shares it
    /// (OQ-5); `None` if there is no host.
    ///
    /// # Errors
    ///
    /// `Io` if the host cannot answer.
    fn host_room(&self) -> Result<Option<HostRoom>> {
        Ok(None)
    }

    /// The unit in which the host allocates space for a data file, if a write that fails can leave
    /// old contents of the disk in a newly allocated block (see `data_native`). The bytes of such a block that
    /// the write did not cover must then be in the journal as well, or replay could not restore
    /// them. `None` for a store that never shows such a block.
    fn exposed_block(&self) -> Option<u64> {
        None
    }

    /// Whether the host holds data for any byte of `[off, off + len)` of the file. False for a hole,
    /// past the end, and for a missing file. Only asked of a store with an
    /// [`DataStore::exposed_block`].
    ///
    /// # Errors
    ///
    /// `Io` if the host cannot answer.
    fn has_data(&self, _id: InodeId, _off: u64, _len: u64) -> Result<bool> {
        Ok(true)
    }

    /// Replay only: the file ends at `size` after the record just applied. Cuts what a later record
    /// left behind it and makes the rest of the last block zero on the host, where a failed write
    /// may have left old contents that a later extension would show (see `data_native`).
    ///
    /// # Errors
    ///
    /// As [`DataStore::write_at`].
    fn settle_end(&self, _id: InodeId, _size: u64) -> Result<()> {
        Ok(())
    }

    /// Whether file data is kept as a list of chunks: every edit stores new ones, and holes are
    /// entries of the list.
    fn rewrites_chunks(&self) -> bool {
        false
    }

    /// Room, on the host and below its own limit, that writes leave to collections: these have to copy what
    /// is still used before they can free anything.
    ///
    /// # Errors
    ///
    /// As [`DataStore::host_room`].
    fn collection_room(&self) -> Result<u64> {
        Ok(0)
    }

    /// If the store is nearly full: chooses packs that hold much that no file uses, but in chunks that are
    /// still used in part, as many as there is room to empty. The next [`DataStore::sync_dirty`] writes the
    /// used parts of these chunks anew, so that a collection can remove the packs. `live` are the
    /// chunks in use, `kept` those that stay as they are and `pinned` the packs that do. `promised` is as
    /// for [`DataStore::sync_dirty_beside`]. Returns the packs.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    fn choose_packs_to_empty(
        &self,
        live: &BTreeSet<ChunkAddress>,
        kept: &BTreeSet<ChunkAddress>,
        pinned: &BTreeSet<u64>,
        promised: &ReservedBytes<'_>,
    ) -> Result<BTreeSet<u64>> {
        let _ = (live, kept, pinned, promised);
        Ok(BTreeSet::new())
    }

    /// Whether [`DataStore::sync_dirty`] still has something to write anew for that.
    fn has_chunks_to_give_up(&self) -> bool {
        false
    }

    /// The most bytes the store may need to apply an edit that brings `payload` new bytes, 0 for one
    /// that only removes some, before anything is freed (OQ-5).
    fn edit_cost(&self, payload: u64) -> u64 {
        payload
    }

    /// What the metadata engine may need to store the list of the chunks of file `id` again, up to
    /// `size`: every checkpoint after a change of the file does that (OQ-5). 0 for a short list, and for
    /// a store that has none.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    fn chunk_list_room(&self, _id: InodeId, _size: u64) -> Result<u64> {
        Ok(0)
    }

    /// What the metadata engine may need for the entries of a hole of `len` bytes at the end of a file. 0 for
    /// a short list, and for a store that has none.
    fn hole_list_room(&self, _len: u64) -> u64 {
        0
    }

    /// The most file slots of the host a new file takes, with the directories it may need.
    fn files_per_create(&self) -> u64 {
        0
    }

    /// Calls `f` with the inode id of every data file, for the check of a dataset whose metadata was
    /// rebuilt from the journal. A store that cannot list its files by inode (the default) calls it
    /// for none, and the check finds nothing.
    ///
    /// # Errors
    ///
    /// `Io` if the host cannot answer, and any error of `f`, which ends the walk.
    fn for_each_file(&self, _f: &mut dyn FnMut(InodeId) -> Result<()>) -> Result<()> {
        Ok(())
    }

    /// Whether this store persists chunk manifests via the third recovery cursor `V` (`WP-2.1c`).
    fn uses_carve_cursor(&self) -> bool {
        false
    }

    /// Loads persisted `(inode_id, manifest_bytes)` entries from the metadata engine at open
    /// (`WP-2.1c`).
    ///
    /// # Errors
    ///
    /// [`nerofs_core::ErrorKind::Corrupt`] if a manifest is malformed or fails verification.
    fn load_manifests(&self, _manifests: Vec<(InodeId, Vec<u8>)>) -> Result<()> {
        Ok(())
    }

    /// Whether the store can take one more edit of `id`, whose size is `size`, asked before the edit
    /// is logged.
    ///
    /// # Errors
    ///
    /// `FileTooLarge` if the file is in too many pieces already; lock errors.
    fn check_edit(&self, _id: InodeId, _size: u64) -> Result<()> {
        Ok(())
    }

    /// Returns manifest updates produced by the most recent `sync_dirty` carve pass, to be
    /// committed atomically alongside cursor `V` during checkpoint (`WP-2.1c`, `INV-5`).
    ///
    /// `Some(bytes)` replaces the manifest of the file, however long it is; `None` deletes it.
    ///
    /// # Errors
    ///
    /// Lock or encoding errors.
    fn take_manifest_updates(&self) -> Result<Vec<(InodeId, Option<Vec<u8>>)>> {
        Ok(Vec::new())
    }

    /// Whether this store protects file data exactly as a dataset with `crypto` promises: sealed
    /// with those keys, or in clear for `None`. [`crate::Vfs::open`] refuses the store otherwise,
    /// so a dataset stamped as encrypted never holds readable data.
    fn matches_crypto(&self, crypto: Option<&Arc<crate::DatasetCrypto>>) -> bool {
        crypto.is_none()
    }

    /// Whether this store has an attached remote object tier supporting `Durability::RemoteDurable`
    /// (`WP-2.2a`).
    fn supports_remote_durable(&self) -> bool {
        false
    }

    /// Whether the remote tier is currently reachable (health gate allows requests).
    fn is_remote_available(&self) -> bool {
        false
    }

    /// Loads persisted verified remote pack metadata from prefix `O` at open (`WP-2.2a`).
    ///
    /// # Errors
    ///
    /// Lock or catalog errors.
    fn load_remote_packs(&self, _packs: Vec<RemotePackMeta>) -> Result<()> {
        Ok(())
    }

    /// Commits newly persisted [`RemotePackMeta`] records into the in-memory remote catalog
    /// strictly AFTER `Record::RemoteCommit` has been durably applied (`WP-2.2a`, `INV-5`).
    ///
    /// # Errors
    ///
    /// Lock or catalog errors.
    fn commit_remote_packs(&self, _packs: Vec<RemotePackMeta>) -> Result<()> {
        Ok(())
    }

    /// Uploads and verifies the next chunks of `backlog` to the remote tier (`WP-2.2a`, `INV-5`).
    /// Returns newly verified [`RemotePackMeta`] records ready for `Record::RemoteCommit`, with the
    /// failure that kept others back. While chunks are missing after the last batch, cursor `W` must
    /// not advance.
    ///
    /// # Errors
    ///
    /// Lock errors. A failed upload does not trip the local sticky failure latch.
    fn drain_remote(&self, _backlog: &mut DrainBacklog) -> Result<DrainBatch<RemotePackMeta>> {
        Ok(DrainBatch::default())
    }

    /// Leaves out `used` ids, which objects in the store already have, for later local packs.
    ///
    /// # Errors
    ///
    /// Lock errors.
    fn skip_pack_ids(&self, _used: &[u64]) -> Result<()> {
        Ok(())
    }

    /// Local packs outside `keep` whose chunks in `live` all have a verified copy elsewhere, each
    /// with its chunks that have none.
    ///
    /// # Errors
    ///
    /// Lock errors.
    fn spare_local_packs(
        &self,
        _keep: &BTreeSet<u64>,
        _live: &BTreeSet<ChunkAddress>,
    ) -> Result<Vec<(u64, BTreeSet<ChunkAddress>)>> {
        Ok(Vec::new())
    }

    /// Applies GC/compaction updates to the in-memory remote catalog strictly AFTER
    /// `Record::RemoteGc` has been durably applied (`WP-2.2b`, `INV-7`).
    ///
    /// # Errors
    ///
    /// Lock or catalog errors.
    fn apply_remote_gc(
        &self,
        _added: Vec<RemotePackMeta>,
        _removed_pack_ids: Vec<u64>,
    ) -> Result<()> {
        Ok(())
    }

    /// Shared GC hold registry for open-unlinked, snapshot, carve, and drain pins (`WP-2.2b`).
    fn gc_holds(&self) -> Option<Arc<GcHolds>> {
        None
    }

    /// Returns the union of all chunk addresses referenced by committed manifests (`WP-2.2b`).
    ///
    /// # Errors
    ///
    /// `Corrupt` while a manifest or a remote catalog row cannot be decoded, because what it refers
    /// to would look dead (WP-2.5b rule 8); lock poison errors.
    fn live_chunk_addresses(&self) -> Result<BTreeSet<ChunkAddress>> {
        Ok(BTreeSet::new())
    }

    /// Those of `addrs` that committed manifests refer to. Unlike
    /// [`DataStore::live_chunk_addresses`] it builds no set of all chunks.
    ///
    /// # Errors
    ///
    /// As [`DataStore::live_chunk_addresses`].
    fn live_among(&self, _addrs: &BTreeSet<ChunkAddress>) -> Result<BTreeSet<ChunkAddress>> {
        Ok(BTreeSet::new())
    }

    /// Scrub and repair, or `None` for a store that keeps no checksums to compare (WP-2.5b).
    fn scrub_data(&self) -> Option<&dyn ScrubData> {
        None
    }

    /// Returns sealed local pack summaries for GC mark-and-sweep and compaction (`WP-2.2b`).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    fn local_pack_summaries(&self) -> Result<Vec<LocalPackSummary>> {
        Ok(Vec::new())
    }

    /// Stages a copy-before-delete compacted local pack containing live chunks (`WP-2.2b`).
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Corrupt`, or backend I/O errors.
    fn stage_compacted_local_pack(
        &self,
        _source_pack_ids: &[u64],
        _live_chunks: &BTreeSet<ChunkAddress>,
    ) -> Result<CompactionOutcome> {
        Ok(CompactionOutcome::default())
    }

    /// Uploads verified copies of some of `chunks`, from any tier, as one new remote pack. `choose` is
    /// told which of them have no readable copy, and says which others to upload; there is no pack if
    /// it wants none.
    ///
    /// # Errors
    ///
    /// `Unsupported` without a remote tier; `Unavailable` if it cannot be reached.
    fn upload_chunks(
        &self,
        _chunks: &BTreeSet<ChunkAddress>,
        _choose: &mut dyn FnMut(&BTreeSet<ChunkAddress>) -> BTreeSet<ChunkAddress>,
    ) -> Result<Option<RemotePackMeta>> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "remote tier is not configured",
        ))
    }

    /// Removes sealed local packs and returns reclaimed bytes (`WP-2.2b`).
    ///
    /// # Errors
    ///
    /// `ReadOnly` or backend I/O errors.
    fn remove_local_packs(&self, _pack_ids: &[u64]) -> Result<u64> {
        Ok(0)
    }

    /// Links every pack of the local tier into the directory `to`, durably, and returns how many there
    /// are and their size. The caller keeps them from being removed. `go_on` can end it with an error.
    ///
    /// # Errors
    ///
    /// `Unsupported` without packs; `NotFound` if one is missing; what `go_on` returns; I/O errors.
    fn link_local_packs(&self, _to: &Path, _go_on: &dyn Fn() -> Result<()>) -> Result<(u64, u64)> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "this data store has no packs",
        ))
    }

    /// The chunks of a stored manifest that [`Self::link_local_packs`] would leave out, or that are known
    /// to be damaged. None for a file of a domain that is sealed or erased: nobody reads it any more, and
    /// its chunks may be gone.
    ///
    /// # Errors
    ///
    /// `Corrupt` if the manifest is damaged; `Unsupported` without packs; lock errors.
    fn chunks_not_at_hand(&self, _id: InodeId, _manifest: &[u8]) -> Result<Vec<ChunkNotAtHand>> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "this data store has no packs",
        ))
    }

    /// The most that the local packs that could not be indexed may have had in them; 0 if there are none.
    ///
    /// # Errors
    ///
    /// Lock errors.
    fn room_of_damaged_packs(&self) -> Result<u64> {
        Ok(0)
    }

    /// Borrows the attached [`RemoteBridge`], if any (`WP-2.2b`).
    fn remote_bridge(&self) -> Option<Arc<RemoteBridge>> {
        None
    }

    /// The keys that seal its chunks, `None` if they are stored in plain. A store with a carve cursor
    /// has to share them with its `Vfs`: a domain that is sealed or erased in one of two copies would
    /// stay open in the other (`WP-2.5d`).
    fn key_context(&self) -> Option<&Arc<DatasetCrypto>> {
        None
    }

    /// Returns the dataset id owned by this object store, if applicable (`WP-2.2b`).
    fn dataset_id(&self) -> Option<DatasetId> {
        None
    }

    /// Deletes all remote objects owned by this dataset (`WP-2.2b` purge).
    ///
    /// # Errors
    ///
    /// `Unavailable` if the remote tier is offline; backend I/O errors.
    fn purge_remote(&self) -> Result<usize> {
        Ok(0)
    }

    /// Deletes all local pack/data files owned by this dataset (`WP-2.2b` purge).
    /// Returns `(entries_removed, bytes_reclaimed)`.
    ///
    /// # Errors
    ///
    /// Backend I/O errors.
    fn purge_local(&self) -> Result<(usize, u64)> {
        Ok((0, 0))
    }

    /// Drops everything it knows about `files` from memory, so that their chunks are no longer in use.
    /// Their rows are gone from the metadata, durably, and no record names them any more: a purge of
    /// erased domains has removed them (`WP-2.5d`). Files it does not know are left out.
    ///
    /// # Errors
    ///
    /// `Io` if a panic poisoned its state.
    fn forget(&self, _files: &BTreeSet<InodeId>) -> Result<()> {
        Ok(())
    }

    /// Punches a sparse hole `[offset, offset + len)` without changing logical file size
    /// (`WP-2.4a`, `PC-63`).
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Corrupt`, `InvalidArgument`, or backend I/O errors.
    fn punch_hole(&self, id: InodeId, off: u64, len: u64, mode: ApplyMode) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let Some(sz) = self.size(id)? else {
            return match mode {
                ApplyMode::Steady => Err(Error::new(
                    ErrorKind::Corrupt,
                    "data missing for live inode on punch_hole",
                )),
                ApplyMode::Recovery => Ok(()),
            };
        };
        if off >= sz {
            return Ok(());
        }
        let end = off.saturating_add(len).min(sz);
        let zeros = vec![0u8; MAX_IO.min(64 * 1024)];
        let mut cur = off;
        while cur < end {
            let mut next = end.min(cur.saturating_add(zeros.len() as u64));
            if let Some(block) = self.exposed_block() {
                // A block that is only partly in the range and holds no data reads as zeros already.
                // Writing to it would allocate it, and the journal does not have its other bytes
                // (see `data_native`).
                let start = cur - cur % block;
                let stop = start.saturating_add(block);
                if start < cur || stop > end {
                    next = stop.min(end);
                    if !self.has_data(id, start, block)? {
                        cur = next;
                        continue;
                    }
                } else {
                    next = (next - next % block).max(stop);
                }
            }
            while cur < next {
                let n = usize::try_from(next - cur).map_or(zeros.len(), |n| n.min(zeros.len()));
                self.write_at(id, cur, &zeros[..n], mode)?;
                cur = cur.saturating_add(n as u64);
            }
        }
        Ok(())
    }

    /// Returns coalesced non-hole allocated byte ranges `(start, len)` for `id` (`WP-2.4a`,
    /// `PC-63`).
    ///
    /// # Errors
    ///
    /// `NotFound` if the inode does not exist; `Corrupt` or I/O errors.
    fn allocated_ranges(&self, id: InodeId) -> Result<Vec<(u64, u64)>> {
        let Some(sz) = self.size(id)? else {
            return Err(Error::new(ErrorKind::NotFound, "inode data not found"));
        };
        if sz == 0 {
            Ok(Vec::new())
        } else {
            Ok(vec![(0, sz)])
        }
    }

    /// Returns the set of chunk addresses referenced by `id`'s committed manifest (`WP-2.4a`
    /// open-unlinked GC hold).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    fn inode_chunk_addresses(&self, _id: InodeId) -> Result<BTreeSet<ChunkAddress>> {
        Ok(BTreeSet::new())
    }

    /// Chunk addresses referenced by `manifest`, the stored bytes of an `M` row of `id` that a
    /// snapshot preserved (`WP-2.5c`). GC must keep them.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unsupported`] on stores without manifests; `Corrupt` if it does not decode.
    fn manifest_chunk_addresses(
        &self,
        _id: InodeId,
        _manifest: &[u8],
    ) -> Result<BTreeSet<ChunkAddress>> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "this data store has no manifests",
        ))
    }

    /// Whether two stored manifests of `id`, as in [`DataStore::manifest_chunk_addresses`], hold the same bytes.
    /// It compares the tags of the pieces and reads no content, so the same bytes in other pieces count as
    /// different.
    ///
    /// # Errors
    ///
    /// As [`DataStore::manifest_chunk_addresses`].
    fn is_same_content(&self, _id: InodeId, _a: &[u8], _b: &[u8]) -> Result<bool> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "this data store has no manifests",
        ))
    }

    /// The files with applied writes that no manifest has yet.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    fn unsaved_files(&self) -> Result<BTreeSet<InodeId>> {
        Ok(BTreeSet::new())
    }

    /// Reads up to `len` bytes at `off` of the file version described by `manifest` (see
    /// [`DataStore::manifest_chunk_addresses`]), with the checks of [`DataStore::read_at`]. The
    /// current version of the file and staged edits play no part.
    ///
    /// # Errors
    ///
    /// As [`DataStore::manifest_chunk_addresses`]; `Corrupt` for a missing or damaged chunk.
    fn read_manifest(
        &self,
        _id: InodeId,
        _manifest: &[u8],
        _off: u64,
        _len: usize,
    ) -> Result<Vec<u8>> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "this data store has no manifests",
        ))
    }

    /// The parts of the file version `manifest` that hold data, as `(start, length)` in ascending order. The
    /// rest are holes.
    ///
    /// # Errors
    ///
    /// As [`DataStore::manifest_chunk_addresses`].
    fn manifest_ranges(&self, _id: InodeId, _manifest: &[u8]) -> Result<Vec<(u64, u64)>> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "this data store has no manifests",
        ))
    }
}

/// Space of the file system under a data store, in bytes and file slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataSpace {
    /// Total size in bytes.
    pub total_bytes: u64,
    /// Free bytes.
    pub free_bytes: u64,
    /// Free bytes available to an unprivileged caller.
    pub avail_bytes: u64,
    /// Total file slots.
    pub total_files: u64,
    /// Free file slots.
    pub free_files: u64,
    /// Free file slots available to an unprivileged caller.
    pub avail_files: u64,
}

#[cfg(any(test, feature = "test-util"))]
mod sim {
    //! `SimData`: in-memory data files with a crash and fault model (feature `test-util`).
    //!
    //! Each file keeps what the page cache shows (`current`) and what is on disk (`durable`), and
    //! tracks dirty 4 KiB pages. Whether the file exists is dirty state too, until `sync_dirty`.
    //!
    //! `CrashMode::PowerLoss` is harsher than real hardware ordering: every dirty page
    //! independently persists or not, one persisted page may be torn at a 512-byte sector
    //! boundary, the size may or may not persist, and unsynced creations and removals may or may
    //! not persist. `CrashMode::ProcessKill` leaves the page cache as it is: the next process reads
    //! every written byte, but nothing becomes durable by itself, and pages whose writeback
    //! failed never become durable unless rewritten. A crash gives a fresh process: the sticky
    //! failed flag and pending faults are cleared.

    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex, MutexGuard};

    use nerofs_core::id::{DomainId, InodeId};
    use nerofs_core::rand::{Rng, SeededRng};
    use nerofs_core::{Error, ErrorKind, Result};

    use super::{ApplyMode, DataSpace, DataStore};

    const PAGE: usize = 4096;
    const SECTOR: usize = 512;
    /// What a new block holds when its write failed: never a byte of a test pattern by accident.
    const OLD: u8 = 0xEE;
    /// Largest simulated file; keeps a bad size from exhausting memory. Reported by
    /// `DataStore::max_file_size` (R-1.8-6).
    const MAX_FILE: usize = 1 << 30;

    /// How a simulated crash treats unsynced state.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CrashMode {
        /// The process dies; the page cache survives (everything written is visible, none durable).
        ProcessKill,
        /// The machine loses power; unsynced pages, sizes and existence may each be lost.
        PowerLoss,
    }

    #[derive(Debug, Default, Clone)]
    struct SimFile {
        current: Vec<u8>,
        durable: Vec<u8>,
        dirty: BTreeSet<usize>,
        /// Pages whose data a failed sync dropped; they stay as on disk until rewritten.
        lost: BTreeSet<usize>,
        /// Existence as the page cache shows it. A removed file keeps its entry while the
        /// removal is not durable.
        exists: bool,
        durable_exists: bool,
        /// Set when this file was created over a removed, durably existing inode: the old file
        /// is what the disk still holds until the next successful sync.
        prev: Option<Box<SimFile>>,
        /// See [`SimData::expose_old_blocks`]; the fields below are only kept if it is set.
        exposes: bool,
        /// Pages that hold data; the others are holes.
        blocks: BTreeSet<usize>,
        /// `blocks` at the last successful sync.
        durable_blocks: BTreeSet<usize>,
        /// Pages allocated since the last successful sync.
        fresh: BTreeSet<usize>,
        /// The rest of the last page holds old contents of the disk, which growing the file shows.
        stale_tail: bool,
    }

    #[derive(Debug, Default)]
    struct State {
        files: BTreeMap<u64, SimFile>,
        /// Inode ids mutated by the current process (`B-P2-10`). Cleared on both `ProcessKill` and
        /// `PowerLoss`, matching `NativeData`'s empty per-process dirty descriptor table on reopen.
        process_dirty: BTreeSet<u64>,
        exposes: bool,
        failed: bool,
        syncs: u64,
        fail_sync_in: Option<u64>,
        fail_reads: bool,
        fail_write_in: Option<u64>,
        /// Bytes of the next failing `write_at` that still reach the file.
        partial_len: Option<usize>,
    }

    fn io_err(msg: &str) -> Error {
        Error::new(ErrorKind::Io, format!("simulated: {msg}"))
    }

    fn countdown(slot: &mut Option<u64>) -> bool {
        match slot {
            Some(0) => {
                *slot = None;
                true
            }
            Some(n) => {
                *n -= 1;
                false
            }
            None => false,
        }
    }

    fn coin(rng: &mut SeededRng) -> Result<bool> {
        Ok(rng.next_u64()? & 1 == 1)
    }

    fn pick(rng: &mut SeededRng, n: usize) -> Result<usize> {
        let n64 = u64::try_from(n).unwrap_or(u64::MAX).max(1);
        Ok(usize::try_from(rng.next_u64()? % n64).unwrap_or(0))
    }

    fn to_size(v: u64) -> Result<usize> {
        usize::try_from(v)
            .ok()
            .filter(|&n| n <= MAX_FILE)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "simulated: file size beyond the simulator limit",
                )
            })
    }

    impl SimFile {
        fn mark_dirty(&mut self, from: usize, to: usize) {
            if to <= from {
                return;
            }
            for p in from / PAGE..=(to - 1) / PAGE {
                self.dirty.insert(p);
                self.lost.remove(&p);
            }
        }

        /// Empties the file (create or truncate to 0) and marks it present.
        fn reset(&mut self) {
            let old = self.current.len();
            self.current.clear();
            self.mark_dirty(0, old.max(1));
            self.free_blocks(0);
            self.exists = true;
        }

        fn free_blocks(&mut self, len: usize) {
            let keep = len.div_ceil(PAGE);
            self.blocks.retain(|p| *p < keep);
            self.fresh.retain(|p| *p < keep);
            self.stale_tail = false;
        }

        /// Marks the pages of `[from, to)` as holding data.
        fn allocate(&mut self, from: usize, to: usize) {
            if !self.exposes || to <= from {
                return;
            }
            for p in from / PAGE..=(to - 1) / PAGE {
                if self.blocks.insert(p) {
                    self.fresh.insert(p);
                }
            }
        }

        /// Grows the file to `len`.
        fn grow(&mut self, len: usize) {
            let old = self.current.len();
            self.current.resize(len, 0);
            if std::mem::take(&mut self.stale_tail) {
                let end = old.next_multiple_of(PAGE).min(len);
                if let Some(tail) = self.current.get_mut(old..end) {
                    tail.fill(OLD);
                }
            }
        }

        /// Ends the file at `len` with zeros behind it, as [`DataStore::settle_end`].
        fn settle(&mut self, len: usize) {
            self.resize(len);
            self.stale_tail = false;
        }

        fn resize(&mut self, len: usize) {
            let old = self.current.len();
            if len > old {
                self.grow(len);
            } else if len < old {
                self.current.truncate(len);
                self.free_blocks(len);
            }
            let (lo, hi) = (len.min(old), len.max(old));
            self.mark_dirty(lo, hi.max(lo + 1));
        }

        fn sync(&mut self) {
            let mut next = self.current.clone();
            for &p in &self.lost {
                let start = p * PAGE;
                let end = (start + PAGE).min(next.len());
                let old = if self.fresh.contains(&p) { OLD } else { 0 };
                for i in start..end {
                    if let Some(b) = next.get_mut(i) {
                        *b = self.durable.get(i).copied().unwrap_or(old);
                    }
                }
            }
            self.durable = next;
            self.dirty.clear();
            self.fresh.clear();
            self.durable_blocks.clone_from(&self.blocks);
        }

        fn fail_sync(&mut self) {
            self.lost.extend(self.dirty.iter().copied());
            self.dirty.clear();
        }

        fn crash(&mut self, rng: &mut SeededRng) -> Result<()> {
            let len = if self.current.len() != self.durable.len() && coin(rng)? {
                self.current.len()
            } else {
                self.durable.len()
            };
            let mut next = self.durable.clone();
            next.resize(len, 0);
            let pages: Vec<usize> = self.dirty.iter().copied().collect();
            let torn = if pages.is_empty() {
                None
            } else {
                let i = pick(rng, pages.len())?;
                pages.get(i).copied()
            };
            let mut blocks = std::mem::take(&mut self.durable_blocks);
            let mut stale_tail = false;
            for &p in self.dirty.union(&self.lost) {
                if self.fresh.contains(&p) && coin(rng)? {
                    // The block is in the file, its data never arrived.
                    blocks.insert(p);
                    stale_tail |= p == len / PAGE;
                    let start = (p * PAGE).min(len);
                    if let Some(page) = next.get_mut(start..(start + PAGE).min(len)) {
                        page.fill(OLD);
                    }
                }
            }
            for p in pages {
                if !coin(rng)? {
                    continue;
                }
                if self.blocks.contains(&p) {
                    blocks.insert(p);
                }
                if p == len / PAGE && Some(p) != torn {
                    stale_tail = false;
                }
                let start = p * PAGE;
                let mut end = (start + PAGE).min(len).min(self.current.len());
                if Some(p) == torn && end > start {
                    let sectors = (end - start).div_ceil(SECTOR);
                    end = start + pick(rng, sectors + 1)? * SECTOR;
                    end = end.min(len);
                }
                for i in start..end {
                    if let (Some(d), Some(s)) = (next.get_mut(i), self.current.get(i)) {
                        *d = *s;
                    }
                }
            }
            self.current = next.clone();
            self.durable = next;
            self.dirty.clear();
            self.lost.clear();
            self.fresh.clear();
            blocks.retain(|p| *p < len.div_ceil(PAGE));
            self.durable_blocks.clone_from(&blocks);
            self.blocks = blocks;
            self.stale_tail = stale_tail && !len.is_multiple_of(PAGE);
            Ok(())
        }
    }

    impl State {
        /// The failed-store gate shared by every mutation.
        fn writable(&self) -> Result<()> {
            if self.failed {
                Err(Error::new(
                    ErrorKind::ReadOnly,
                    "simulated: data store has failed",
                ))
            } else {
                Ok(())
            }
        }

        /// Makes sure the file exists for a write or truncate, per `mode`.
        fn ensure(&mut self, id: u64, mode: ApplyMode) -> Result<()> {
            if self.files.get(&id).is_some_and(|f| f.exists) {
                return Ok(());
            }
            match mode {
                ApplyMode::Steady => Err(Error::new(
                    ErrorKind::Corrupt,
                    "simulated: data file missing for a live inode",
                )),
                ApplyMode::Recovery => {
                    self.create(id);
                    Ok(())
                }
            }
        }

        /// Creates the file. A live file is truncated to 0 (same inode). Otherwise this is a new
        /// inode: it has no durable bytes of the removed one, which the disk keeps until sync.
        fn create(&mut self, id: u64) {
            let exposes = self.exposes;
            let e = self.files.entry(id).or_default();
            if e.exists {
                e.reset();
                return;
            }
            let old = if e.durable_exists {
                Some(std::mem::take(e))
            } else {
                e.prev.take().map(|p| *p)
            };
            *e = SimFile {
                exists: true,
                prev: old.map(Box::new),
                exposes,
                ..SimFile::default()
            };
        }

        fn live(&self, id: u64) -> Result<&SimFile> {
            self.files
                .get(&id)
                .filter(|f| f.exists)
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "simulated: no such data file"))
        }

        fn live_mut(&mut self, id: u64) -> Result<&mut SimFile> {
            self.files
                .get_mut(&id)
                .filter(|f| f.exists)
                .ok_or_else(|| io_err("data file vanished"))
        }

        /// Consumes one write-fault tick; a hit fails the store.
        fn write_fault(&mut self) -> bool {
            let hit = countdown(&mut self.fail_write_in);
            if hit {
                self.failed = true;
            }
            hit
        }
    }

    /// The in-memory data store; clone it to keep a handle across crashes.
    #[derive(Debug, Clone, Default)]
    pub struct SimData {
        state: Arc<Mutex<State>>,
    }

    impl SimData {
        /// An empty store.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// From now on, a crash after a failed or unfinished write of a new page can leave old
        /// contents of the disk in it, as ext4 does (see `data_native`), also behind the end of the file.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn expose_old_blocks(&self) -> Result<()> {
            self.lock()?.exposes = true;
            Ok(())
        }

        fn lock(&self) -> Result<MutexGuard<'_, State>> {
            self.state.lock().map_err(|_| io_err("state lock poisoned"))
        }

        /// Simulates a crash and a restart: the store is usable again, with its failed flag and
        /// pending faults cleared.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn crash(&self, mode: CrashMode, rng: &mut SeededRng) -> Result<()> {
            let mut s = self.lock()?;
            s.failed = false;
            s.fail_sync_in = None;
            s.fail_write_in = None;
            s.partial_len = None;
            // B-P2-10: a restarted process has no open dirty descriptors from the dead predecessor.
            s.process_dirty.clear();
            if mode == CrashMode::ProcessKill {
                // The page cache survives as it is; what is durable does not change.
                return Ok(());
            }
            let mut gone = Vec::new();
            for (&id, f) in &mut s.files {
                // Which file does the disk hold afterwards: none, the old inode that a
                // create-over replaced, or the file as it is now.
                let chosen = if let Some(prev) = f.prev.take() {
                    match pick(rng, if f.exists { 3 } else { 2 })? {
                        0 => None,
                        1 => Some(*prev),
                        _ => Some(std::mem::take(f)),
                    }
                } else {
                    let keep = if f.exists == f.durable_exists {
                        f.exists
                    } else {
                        coin(rng)?
                    };
                    keep.then(|| std::mem::take(f))
                };
                if let Some(mut file) = chosen {
                    file.crash(rng)?;
                    file.exists = true;
                    file.durable_exists = true;
                    *f = file;
                } else {
                    gone.push(id);
                }
            }
            for id in gone {
                s.files.remove(&id);
            }
            Ok(())
        }

        /// Makes the `sync_dirty` call `n` calls from now fail (0 = the next one).
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn fail_sync_in(&self, n: u64) -> Result<()> {
            self.lock()?.fail_sync_in = Some(n);
            Ok(())
        }

        /// Makes the mutation `n` calls from now fail (0 = the next one). Every `write_at`,
        /// `truncate`, `create_empty` and `remove` that reaches the host counts (a `Corrupt` or
        /// `InvalidArgument` refusal does not); there is no separate remove hook. A failed
        /// `write_at` leaves half of its bytes behind.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn fail_write_in(&self, n: u64) -> Result<()> {
            self.lock()?.fail_write_in = Some(n);
            Ok(())
        }

        /// As [`SimData::fail_write_in`], but a failed `write_at` leaves exactly its first
        /// `prefix` bytes behind (capped at the write length).
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn fail_write_keeping(&self, n: u64, prefix: usize) -> Result<()> {
            let mut s = self.lock()?;
            s.fail_write_in = Some(n);
            s.partial_len = Some(prefix);
            Ok(())
        }

        /// While `on`, every read fails with an I/O error; nothing else does.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn fail_reads(&self, on: bool) -> Result<()> {
            self.lock()?.fail_reads = on;
            Ok(())
        }

        /// A disk that does not answer: every call waits until the returned guard is dropped.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn hang(&self) -> Result<impl Drop + '_> {
            self.lock()
        }

        /// Number of successful `sync_dirty` calls so far.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn syncs(&self) -> Result<u64> {
            Ok(self.lock()?.syncs)
        }

        /// The durable bytes of a file, or `None` if it does not durably exist.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn durable_bytes(&self, id: InodeId) -> Result<Option<Vec<u8>>> {
            let s = self.lock()?;
            Ok(s.files.get(&id.get()).and_then(|f| {
                if f.durable_exists {
                    Some(f.durable.clone())
                } else {
                    f.prev.as_ref().map(|p| p.durable.clone())
                }
            }))
        }

        /// The ids of the files that exist now, in ascending order.
        ///
        /// # Errors
        ///
        /// Only if the simulator's lock is poisoned.
        pub fn files(&self) -> Result<Vec<InodeId>> {
            let s = self.lock()?;
            Ok(s.files
                .iter()
                .filter(|(_, f)| f.exists)
                .filter_map(|(&id, _)| InodeId::new(id))
                .collect())
        }
    }

    impl DataStore for SimData {
        fn matches_crypto(&self, _crypto: Option<&Arc<crate::DatasetCrypto>>) -> bool {
            // A model of the calls; nothing is stored.
            true
        }

        fn max_file_size(&self) -> u64 {
            MAX_FILE as u64
        }

        fn exposed_block(&self) -> Option<u64> {
            self.lock().ok()?.exposes.then_some(PAGE as u64)
        }

        fn has_data(&self, id: InodeId, off: u64, len: u64) -> Result<bool> {
            let s = self.lock()?;
            let Some(f) = s.files.get(&id.get()).filter(|f| f.exists) else {
                return Ok(false);
            };
            let page = |at: u64| usize::try_from(at / PAGE as u64).unwrap_or(usize::MAX);
            let last = page(off.saturating_add(len.max(1) - 1));
            Ok(f.blocks.range(page(off)..=last).next().is_some())
        }

        fn settle_end(&self, id: InodeId, size: u64) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            let len = to_size(size)?;
            s.ensure(id.get(), ApplyMode::Recovery)?;
            s.live_mut(id.get())?.settle(len);
            s.process_dirty.insert(id.get());
            Ok(())
        }

        fn space(&self) -> Result<DataSpace> {
            // A fixed 1 GiB device with 2^20 file slots; the files that exist take their bytes.
            const TOTAL: u64 = 1 << 30;
            const FILES: u64 = 1 << 20;
            let s = self.lock()?;
            let used: u64 = s
                .files
                .values()
                .filter(|f| f.exists)
                .map(|f| u64::try_from(f.current.len()).unwrap_or(u64::MAX))
                .fold(0u64, u64::saturating_add);
            let count = s.files.values().filter(|f| f.exists).count() as u64;
            Ok(DataSpace {
                total_bytes: TOTAL,
                free_bytes: TOTAL.saturating_sub(used),
                avail_bytes: TOTAL.saturating_sub(used),
                total_files: FILES,
                free_files: FILES.saturating_sub(count),
                avail_files: FILES.saturating_sub(count),
            })
        }

        fn purge_local(&self) -> Result<(usize, u64)> {
            let mut s = self.lock()?;
            let mut removed = 0usize;
            let mut reclaimed = 0u64;
            for f in s.files.values() {
                if f.exists {
                    removed += 1;
                    reclaimed = reclaimed.saturating_add(f.current.len() as u64);
                }
            }
            s.files.clear();
            Ok((removed, reclaimed))
        }

        fn create_empty(&self, id: InodeId, _domain: DomainId) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            if s.write_fault() {
                return Err(io_err("injected create failure"));
            }
            s.create(id.get());
            s.process_dirty.insert(id.get());
            Ok(())
        }

        fn write_at(&self, id: InodeId, off: u64, bytes: &[u8], mode: ApplyMode) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            let start = to_size(off)?;
            let _full_end = start
                .checked_add(bytes.len())
                .filter(|&e| e <= MAX_FILE)
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidArgument, "simulated: write beyond limit")
                })?;
            s.ensure(id.get(), mode)?;
            let fail = s.write_fault();
            // A failed write may still have written a prefix.
            let n = if fail {
                let keep = s.partial_len.take().unwrap_or(bytes.len() / 2);
                keep.min(bytes.len())
            } else {
                bytes.len()
            };
            let end = start + n;
            let f = s.live_mut(id.get())?;
            let old_len = f.current.len();
            if old_len < end {
                f.grow(end);
            }
            f.allocate(start, end);
            if let (Some(dst), Some(src)) = (f.current.get_mut(start..end), bytes.get(..n)) {
                dst.copy_from_slice(src);
            }
            // The zero-filled gap old_len..start is part of the change.
            f.mark_dirty(old_len.min(start), end.max(start + 1));
            s.process_dirty.insert(id.get());
            if fail {
                return Err(io_err("injected write failure"));
            }
            Ok(())
        }

        fn truncate(&self, id: InodeId, size: u64, mode: ApplyMode) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            let len = to_size(size)?;
            s.ensure(id.get(), mode)?;
            if s.write_fault() {
                return Err(io_err("injected truncate failure"));
            }
            s.live_mut(id.get())?.resize(len);
            s.process_dirty.insert(id.get());
            Ok(())
        }

        fn remove(&self, id: InodeId, mode: ApplyMode) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            if !s.files.get(&id.get()).is_some_and(|f| f.exists) {
                return match mode {
                    ApplyMode::Steady => Err(Error::new(
                        ErrorKind::Corrupt,
                        "simulated: data file missing for a live inode",
                    )),
                    ApplyMode::Recovery => {
                        // If a durable entry still awaits unlink sync from a killed predecessor,
                        // re-dirty it so the recovery sync persists the removal (B-P2-10).
                        if s.files.contains_key(&id.get()) {
                            s.process_dirty.insert(id.get());
                        }
                        Ok(())
                    }
                };
            }
            if s.write_fault() {
                return Err(io_err("injected remove failure"));
            }
            let keep = s.files.get_mut(&id.get()).is_some_and(|f| {
                f.exists = false;
                f.durable_exists || f.prev.is_some()
            });
            if !keep {
                s.files.remove(&id.get());
            }
            s.process_dirty.insert(id.get());
            Ok(())
        }

        fn read_at(&self, id: InodeId, off: u64, len: usize) -> Result<Vec<u8>> {
            if len > super::MAX_IO {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    "simulated: read length above MAX_IO",
                ));
            }
            let s = self.lock()?;
            if s.fail_reads {
                return Err(io_err("injected read failure"));
            }
            let f = s.live(id.get())?;
            let size = f.current.len();
            let Ok(start) = usize::try_from(off) else {
                return Ok(Vec::new());
            };
            if start >= size {
                return Ok(Vec::new());
            }
            let end = start.saturating_add(len).min(size);
            Ok(f.current
                .get(start..end)
                .map(<[u8]>::to_vec)
                .unwrap_or_default())
        }

        fn size(&self, id: InodeId) -> Result<Option<u64>> {
            let s = self.lock()?;
            Ok(s.files
                .get(&id.get())
                .filter(|f| f.exists)
                .map(|f| u64::try_from(f.current.len()).unwrap_or(u64::MAX)))
        }

        fn sync_dirty(&self) -> Result<()> {
            let mut s = self.lock()?;
            s.writable()?;
            let dirty = std::mem::take(&mut s.process_dirty);
            if countdown(&mut s.fail_sync_in) {
                for id in dirty {
                    if let Some(f) = s.files.get_mut(&id) {
                        f.fail_sync();
                    }
                }
                s.failed = true;
                return Err(io_err("injected fsync failure"));
            }
            // B-P2-10: only files dirtied by this process become durable; unsynced changes from
            // a killed predecessor stay undurable until rewritten (replay from K + 1).
            for id in dirty {
                let remove_entry = if let Some(f) = s.files.get_mut(&id) {
                    if f.exists {
                        f.prev = None;
                        f.sync();
                        f.durable_exists = true;
                        false
                    } else {
                        true
                    }
                } else {
                    false
                };
                if remove_entry {
                    s.files.remove(&id);
                }
            }
            s.syncs += 1;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ApplyMode, CrashMode, DataStore, SimData};
    use nerofs_core::ErrorKind;
    use nerofs_core::id::{DomainId, InodeId};
    use nerofs_core::rand::{Rng, SeededRng};

    use ApplyMode::{Recovery, Steady};

    /// These stores keep plain files and ignore the domain.
    const DOMAIN: DomainId = DomainId::from_bytes([0; 16]);

    fn id(n: u64) -> InodeId {
        InodeId::new(n).unwrap()
    }

    fn kind<T: std::fmt::Debug>(r: nerofs_core::Result<T>) -> ErrorKind {
        r.unwrap_err().kind()
    }

    #[test]
    fn create_write_read_size_truncate_remove() {
        let d = SimData::new();
        assert_eq!(d.size(id(2)).unwrap(), None);
        assert_eq!(kind(d.read_at(id(2), 0, 1)), ErrorKind::NotFound);
        d.create_empty(id(2), DOMAIN).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), Some(0));
        d.write_at(id(2), 2, b"abc", Steady).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), Some(5));
        assert_eq!(d.read_at(id(2), 0, 100).unwrap(), b"\0\0abc");
        assert_eq!(d.read_at(id(2), 3, 100).unwrap(), b"bc");
        assert_eq!(d.read_at(id(2), 1, 2).unwrap(), b"\0a");
        assert_eq!(d.read_at(id(2), 5, 4).unwrap(), b"");
        assert_eq!(d.read_at(id(2), u64::MAX, 4).unwrap(), b"");
        d.truncate(id(2), 3, Steady).unwrap();
        assert_eq!(d.read_at(id(2), 0, 10).unwrap(), b"\0\0a");
        d.truncate(id(2), 5, Steady).unwrap();
        assert_eq!(d.read_at(id(2), 0, 10).unwrap(), b"\0\0a\0\0");
        d.create_empty(id(2), DOMAIN).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), Some(0));
        d.write_at(id(2), 0, b"x", Steady).unwrap();
        assert_eq!(d.files().unwrap(), vec![id(2)]);
        d.remove(id(2), Steady).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), None);
        assert!(d.files().unwrap().is_empty());
        assert_eq!(kind(d.remove(id(2), Steady)), ErrorKind::Corrupt);
        d.remove(id(2), Recovery).unwrap(); // absent is Ok in Recovery
        d.remove(id(99), Recovery).unwrap();
    }

    #[test]
    fn steady_mode_missing_file_is_corrupt_recovery_creates_it() {
        let d = SimData::new();
        assert_eq!(kind(d.write_at(id(5), 0, b"a", Steady)), ErrorKind::Corrupt);
        assert_eq!(kind(d.truncate(id(5), 1, Steady)), ErrorKind::Corrupt);
        // Corrupt is not a data-plane failure: the store stays writable.
        d.write_at(id(5), 1, b"a", Recovery).unwrap();
        assert_eq!(d.read_at(id(5), 0, 9).unwrap(), b"\0a");
        d.remove(id(5), Steady).unwrap();
        d.truncate(id(5), 3, Recovery).unwrap();
        assert_eq!(d.size(id(5)).unwrap(), Some(3));
        // Recovery on an existing file keeps its bytes.
        d.write_at(id(5), 0, b"zz", Recovery).unwrap();
        d.write_at(id(5), 2, b"y", Recovery).unwrap();
        assert_eq!(d.read_at(id(5), 0, 9).unwrap(), b"zzy");
    }

    #[test]
    fn oversized_arguments_are_rejected_without_failing_the_store() {
        let d = SimData::new();
        d.create_empty(id(1), DOMAIN).unwrap();
        assert_eq!(
            kind(d.truncate(id(1), u64::MAX, Steady)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(d.write_at(id(1), u64::MAX, b"a", Steady)),
            ErrorKind::InvalidArgument
        );
        d.write_at(id(1), 0, b"a", Steady).unwrap();
    }

    #[test]
    fn failed_write_leaves_a_prefix_and_the_store_sticky_failed() {
        let d = SimData::new();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.fail_write_in(1).unwrap();
        d.write_at(id(1), 0, b"ok", Steady).unwrap();
        assert_eq!(kind(d.write_at(id(1), 2, b"abcd", Steady)), ErrorKind::Io);
        assert_eq!(d.read_at(id(1), 0, 10).unwrap(), b"okab");
        assert_eq!(
            kind(d.write_at(id(1), 0, b"x", Steady)),
            ErrorKind::ReadOnly
        );
        assert_eq!(kind(d.truncate(id(1), 0, Steady)), ErrorKind::ReadOnly);
        assert_eq!(kind(d.create_empty(id(2), DOMAIN)), ErrorKind::ReadOnly);
        assert_eq!(kind(d.remove(id(1), Steady)), ErrorKind::ReadOnly);
        assert_eq!(kind(d.sync_dirty()), ErrorKind::ReadOnly);
        // Reads are still answered by the store.
        assert_eq!(d.size(id(1)).unwrap(), Some(4));
        // A restart clears the flag.
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        d.write_at(id(1), 0, b"x", Steady).unwrap();
    }

    #[test]
    fn failed_truncate_create_and_sync_are_sticky() {
        let d = SimData::new();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.fail_write_in(0).unwrap();
        assert_eq!(kind(d.truncate(id(1), 5, Steady)), ErrorKind::Io);
        assert_eq!(d.size(id(1)).unwrap(), Some(0), "nothing applied");
        assert_eq!(kind(d.remove(id(1), Steady)), ErrorKind::ReadOnly);

        let d = SimData::new();
        d.fail_write_in(0).unwrap();
        assert_eq!(kind(d.create_empty(id(1), DOMAIN)), ErrorKind::Io);
        assert_eq!(kind(d.create_empty(id(1), DOMAIN)), ErrorKind::ReadOnly);

        let d = SimData::new();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.fail_sync_in(1).unwrap();
        d.sync_dirty().unwrap();
        d.write_at(id(1), 0, b"a", Steady).unwrap();
        assert_eq!(kind(d.sync_dirty()), ErrorKind::Io);
        assert_eq!(kind(d.sync_dirty()), ErrorKind::ReadOnly);
        assert_eq!(
            kind(d.write_at(id(1), 0, b"a", Steady)),
            ErrorKind::ReadOnly
        );
        assert_eq!(d.syncs().unwrap(), 1);
    }

    #[test]
    fn sync_makes_data_and_existence_durable() {
        let d = SimData::new();
        d.create_empty(id(3), DOMAIN).unwrap();
        d.write_at(id(3), 0, b"hello", Steady).unwrap();
        assert_eq!(d.durable_bytes(id(3)).unwrap(), None);
        d.sync_dirty().unwrap();
        assert_eq!(d.durable_bytes(id(3)).unwrap().unwrap(), b"hello");
        d.remove(id(3), Steady).unwrap();
        assert_eq!(
            d.durable_bytes(id(3)).unwrap().unwrap(),
            b"hello",
            "removal is dirty until synced"
        );
        d.sync_dirty().unwrap();
        assert_eq!(d.durable_bytes(id(3)).unwrap(), None);
        assert_eq!(d.syncs().unwrap(), 2);
    }

    #[test]
    fn synced_data_survives_power_loss_and_unsynced_pages_go_page_wise() {
        let (mut kept, mut lost) = (false, false);
        for seed in 0..200 {
            let d = SimData::new();
            d.create_empty(id(1), DOMAIN).unwrap();
            d.write_at(id(1), 0, &[1u8; 12_288], Steady).unwrap();
            d.sync_dirty().unwrap();
            d.write_at(id(1), 0, &[2u8; 12_288], Steady).unwrap();
            d.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
                .unwrap();
            let bytes = d.read_at(id(1), 0, 20_000).unwrap();
            assert_eq!(bytes.len(), 12_288, "size never changed");
            assert!(bytes.iter().all(|&b| b == 1 || b == 2), "seed {seed}");
            for page in bytes.chunks(4096) {
                // A page is all new, all old, or (the one torn page) new sectors then old ones.
                let first_old = page.iter().position(|&b| b == 1).unwrap_or(page.len());
                assert!(
                    page.iter().skip(first_old).all(|&b| b == 1) && first_old % 512 == 0
                        || first_old == page.len(),
                    "seed {seed}"
                );
                kept |= page.iter().all(|&b| b == 2);
                lost |= page.iter().all(|&b| b == 1);
            }
            assert_eq!(d.durable_bytes(id(1)).unwrap().unwrap(), bytes);
        }
        assert!(kept && lost);
    }

    #[test]
    fn unsynced_creation_and_removal_may_or_may_not_persist() {
        let (mut created, mut not_created) = (false, false);
        let (mut removed, mut not_removed) = (false, false);
        for seed in 0..80 {
            let d = SimData::new();
            d.create_empty(id(1), DOMAIN).unwrap();
            d.write_at(id(1), 0, b"x", Steady).unwrap();
            d.sync_dirty().unwrap();
            d.create_empty(id(2), DOMAIN).unwrap();
            d.remove(id(1), Steady).unwrap();
            d.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
                .unwrap();
            let files = d.files().unwrap();
            created |= files.contains(&id(2));
            not_created |= !files.contains(&id(2));
            removed |= !files.contains(&id(1));
            not_removed |= files.contains(&id(1));
            if files.contains(&id(1)) {
                assert_eq!(d.read_at(id(1), 0, 9).unwrap(), b"x", "seed {seed}");
            }
        }
        assert!(created && not_created && removed && not_removed);
    }

    #[test]
    fn process_kill_keeps_the_page_cache_without_making_it_durable() {
        let d = SimData::new();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.write_at(id(1), 0, b"abc", Steady).unwrap();
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        assert_eq!(d.read_at(id(1), 0, 9).unwrap(), b"abc");
        assert_eq!(d.durable_bytes(id(1)).unwrap(), None, "never synced");
        // B-P2-10: a restarted process starts with an empty dirty set, so syncing alone does not
        // persist the killed predecessor's unsynced write until the file is rewritten.
        d.sync_dirty().unwrap();
        assert_eq!(d.durable_bytes(id(1)).unwrap(), None);
        d.write_at(id(1), 0, b"abc", Steady).unwrap();
        d.sync_dirty().unwrap();
        assert_eq!(d.durable_bytes(id(1)).unwrap().unwrap(), b"abc");
        d.write_at(id(1), 0, b"xyz", Steady).unwrap();
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(2))
            .unwrap();
        assert_eq!(d.read_at(id(1), 0, 9).unwrap(), b"xyz");
        assert_eq!(d.durable_bytes(id(1)).unwrap().unwrap(), b"abc");
    }

    #[test]
    fn lost_pages_stay_lost_unless_rewritten() {
        let d = SimData::new();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.write_at(id(1), 0, &[1u8; 10], Steady).unwrap();
        d.sync_dirty().unwrap();
        d.write_at(id(1), 0, &[2u8; 10], Steady).unwrap();
        d.fail_sync_in(0).unwrap();
        assert!(d.sync_dirty().is_err());
        d.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
            .unwrap();
        assert_eq!(
            d.read_at(id(1), 0, 10).unwrap(),
            vec![2u8; 10],
            "page cache still shows it"
        );
        d.sync_dirty().unwrap();
        assert_eq!(
            d.durable_bytes(id(1)).unwrap().unwrap(),
            vec![1u8; 10],
            "but it never reaches the disk"
        );
        d.write_at(id(1), 0, &[2u8; 10], Steady).unwrap();
        d.sync_dirty().unwrap();
        assert_eq!(
            d.durable_bytes(id(1)).unwrap().unwrap(),
            vec![2u8; 10],
            "unless rewritten"
        );
    }

    #[test]
    fn pages_dropped_by_a_failed_sync_cannot_persist_at_power_loss() {
        let d = SimData::new();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.write_at(id(1), 0, &[1u8; 100], Steady).unwrap();
        d.sync_dirty().unwrap();
        d.write_at(id(1), 0, &[2u8; 100], Steady).unwrap();
        d.fail_sync_in(0).unwrap();
        assert!(d.sync_dirty().is_err());
        d.crash(CrashMode::PowerLoss, &mut SeededRng::new(3))
            .unwrap();
        assert_eq!(d.read_at(id(1), 0, 100).unwrap(), vec![1u8; 100]);
    }

    #[test]
    fn steady_write_to_a_missing_file_is_corrupt_and_changes_nothing() {
        // A synced file lost by the host must not be recreated and zero-filled (R-1.5-19).
        let d = SimData::new();
        assert_eq!(
            kind(d.write_at(id(7), 100, b"x", Steady)),
            ErrorKind::Corrupt
        );
        assert_eq!(kind(d.truncate(id(7), 5, Steady)), ErrorKind::Corrupt);
        assert_eq!(kind(d.remove(id(7), Steady)), ErrorKind::Corrupt);
        assert!(d.files().unwrap().is_empty());
        assert_eq!(d.size(id(7)).unwrap(), None);
        assert_eq!(d.durable_bytes(id(7)).unwrap(), None);
        // And the store is not failed by it.
        d.create_empty(id(7), DOMAIN).unwrap();
        d.sync_dirty().unwrap();
    }

    #[test]
    fn remove_failure_is_io_and_sticky() {
        let d = SimData::new();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.sync_dirty().unwrap();
        d.fail_write_in(0).unwrap();
        assert_eq!(kind(d.remove(id(1), Steady)), ErrorKind::Io);
        assert_eq!(d.size(id(1)).unwrap(), Some(0), "nothing applied");
        assert_eq!(kind(d.remove(id(1), Steady)), ErrorKind::ReadOnly);
        assert_eq!(kind(d.sync_dirty()), ErrorKind::ReadOnly);
    }

    #[test]
    fn a_failed_write_keeps_a_random_prefix() {
        let mut rng = SeededRng::new(77);
        for _ in 0..200 {
            let len = usize::try_from(1 + below(&mut rng, 3_000)).unwrap();
            let keep = usize::try_from(below(&mut rng, u64::try_from(len).unwrap() + 1)).unwrap();
            let bytes: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let d = SimData::new();
            d.create_empty(id(1), DOMAIN).unwrap();
            d.fail_write_keeping(0, keep).unwrap();
            assert_eq!(kind(d.write_at(id(1), 0, &bytes, Steady)), ErrorKind::Io);
            assert_eq!(d.read_at(id(1), 0, 10_000).unwrap(), &bytes[..keep]);
            assert_eq!(
                kind(d.write_at(id(1), 0, b"x", Steady)),
                ErrorKind::ReadOnly
            );
        }
    }

    #[test]
    fn remove_then_create_is_a_new_inode_without_the_old_bytes() {
        let (mut absent, mut old, mut new) = (false, false, false);
        for seed in 0..200 {
            let d = SimData::new();
            d.create_empty(id(1), DOMAIN).unwrap();
            d.write_at(id(1), 0, &[0xAA; 8192], Steady).unwrap();
            d.sync_dirty().unwrap();
            d.remove(id(1), Steady).unwrap();
            d.create_empty(id(1), DOMAIN).unwrap();
            d.write_at(id(1), 0, &[0xBB; 100], Steady).unwrap();
            assert_eq!(d.read_at(id(1), 0, 9_000).unwrap(), vec![0xBB; 100]);
            assert_eq!(
                d.durable_bytes(id(1)).unwrap().unwrap(),
                vec![0xAA; 8192],
                "the disk still holds the old file until sync"
            );
            d.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
                .unwrap();
            if d.files().unwrap().is_empty() {
                absent = true;
                assert_eq!(d.durable_bytes(id(1)).unwrap(), None);
                continue;
            }
            let bytes = d.read_at(id(1), 0, 9_000).unwrap();
            if bytes == vec![0xAA; 8192] {
                old = true; // neither the remove nor the create persisted
            } else {
                new = true;
                assert!(bytes.iter().all(|&b| b == 0 || b == 0xBB), "seed {seed}");
                assert!(bytes.len() <= 100);
            }
        }
        assert!(absent && old && new);

        // A sync makes the new inode the only one.
        let d = SimData::new();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.write_at(id(1), 0, &[0xAA; 10], Steady).unwrap();
        d.sync_dirty().unwrap();
        d.remove(id(1), Steady).unwrap();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.sync_dirty().unwrap();
        assert_eq!(d.durable_bytes(id(1)).unwrap().unwrap(), b"");
    }

    #[derive(Debug, Clone)]
    enum Effect {
        Create(u64),
        Write(u64, u64, Vec<u8>),
        Truncate(u64, u64),
        Remove(u64),
    }

    impl Effect {
        fn ino(&self) -> u64 {
            match self {
                Self::Create(i) | Self::Write(i, ..) | Self::Truncate(i, _) | Self::Remove(i) => *i,
            }
        }
    }

    fn apply(d: &SimData, e: &Effect, mode: ApplyMode) {
        match e {
            Effect::Create(i) => d.create_empty(id(*i), DOMAIN).unwrap(),
            Effect::Write(i, off, b) => d.write_at(id(*i), *off, b, mode).unwrap(),
            Effect::Truncate(i, sz) => d.truncate(id(*i), *sz, mode).unwrap(),
            Effect::Remove(i) => d.remove(id(*i), mode).unwrap(),
        }
    }

    /// Replays `seq[from..to]` the way the VFS replayer must: `Recovery` only for ids that a
    /// record at or after the effect (anywhere in `seq`, the journal range) removes.
    fn replay(d: &SimData, seq: &[Effect], from: usize, to: usize) {
        for (i, e) in seq.iter().enumerate().take(to).skip(from) {
            let removed_later = seq
                .iter()
                .skip(i)
                .any(|l| matches!(l, Effect::Remove(r) if *r == e.ino()));
            apply(d, e, if removed_later { Recovery } else { Steady });
        }
    }

    fn below(rng: &mut SeededRng, n: u64) -> u64 {
        rng.next_u64().unwrap() % n
    }

    /// A valid effect sequence: writes, truncates and removes only target live inodes.
    fn generate(rng: &mut SeededRng) -> Vec<Effect> {
        let mut live = [false; 4];
        let mut out = Vec::new();
        for _ in 0..(8 + below(rng, 24)) {
            let slot = usize::try_from(below(rng, 4)).unwrap();
            let ino = u64::try_from(slot).unwrap() + 2;
            let is_live = live.get(slot).copied().unwrap_or(false);
            let e = if is_live {
                match below(rng, 8) {
                    0 => Effect::Remove(ino),
                    1 => Effect::Create(ino),
                    2 | 3 => Effect::Truncate(ino, below(rng, 14_000)),
                    _ => {
                        let len = usize::try_from(1 + below(rng, 6_000)).unwrap();
                        let fill = u8::try_from(1 + below(rng, 250)).unwrap();
                        Effect::Write(ino, below(rng, 12_000), vec![fill; len])
                    }
                }
            } else {
                Effect::Create(ino)
            };
            if let Some(l) = live.get_mut(slot) {
                *l = !matches!(e, Effect::Remove(_));
            }
            out.push(e);
        }
        out
    }

    fn snapshot(d: &SimData) -> Vec<(u64, u64, Vec<u8>)> {
        d.files()
            .unwrap()
            .into_iter()
            .map(|i| {
                let size = d.size(i).unwrap().unwrap();
                (i.get(), size, d.read_at(i, 0, 1 << 20).unwrap())
            })
            .collect()
    }

    #[derive(Debug, Clone, Copy)]
    enum Scenario {
        Crash(CrashMode),
        /// A failed sync, then a process kill.
        FailedSyncThenKill,
        /// A power loss, a partial replay, a second power loss.
        CrashDuringReplay,
    }

    fn idempotency_run(seed: u64, scenario: Scenario) {
        let mut rng = SeededRng::new(seed);
        let seq = generate(&mut rng);
        let n = seq.len();

        let reference = SimData::new();
        for e in &seq {
            apply(&reference, e, Steady);
        }
        reference.sync_dirty().unwrap();

        // Apply a prefix with random sync points, then crash.
        let d = SimData::new();
        let crash_at = usize::try_from(below(&mut rng, u64::try_from(n).unwrap() + 1)).unwrap();
        let mut synced = 0;
        for (i, e) in seq.iter().take(crash_at).enumerate() {
            apply(&d, e, Steady);
            if below(&mut rng, 4) == 0 {
                d.sync_dirty().unwrap();
                synced = i + 1;
            }
        }
        match scenario {
            Scenario::Crash(mode) => d.crash(mode, &mut rng).unwrap(),
            Scenario::FailedSyncThenKill => {
                d.fail_sync_in(0).unwrap();
                assert_eq!(kind(d.sync_dirty()), ErrorKind::Io);
                d.crash(CrashMode::ProcessKill, &mut rng).unwrap();
            }
            Scenario::CrashDuringReplay => {
                d.crash(CrashMode::PowerLoss, &mut rng).unwrap();
                let cut = synced
                    + usize::try_from(below(&mut rng, u64::try_from(n - synced).unwrap() + 1))
                        .unwrap();
                replay(&d, &seq, synced, cut);
                d.crash(CrashMode::PowerLoss, &mut rng).unwrap();
            }
        }

        // Recovery replays the whole journal suffix from the last good sync point (K + 1).
        replay(&d, &seq, synced, n);
        d.sync_dirty().unwrap();
        let ctx = format!("seed {seed} {scenario:?}");
        assert_eq!(snapshot(&d), snapshot(&reference), "{ctx}");
        for ino in 1..=6 {
            assert_eq!(
                d.durable_bytes(id(ino)).unwrap(),
                reference.durable_bytes(id(ino)).unwrap(),
                "{ctx} durable {ino}"
            );
        }
        // Applying the whole sequence a second time changes nothing.
        replay(&d, &seq, 0, n);
        d.sync_dirty().unwrap();
        assert_eq!(snapshot(&d), snapshot(&reference), "{ctx} once more");
    }

    #[test]
    fn replay_from_the_last_sync_point_is_idempotent_after_power_loss() {
        for seed in 0..2_000 {
            idempotency_run(seed, Scenario::Crash(CrashMode::PowerLoss));
        }
    }

    #[test]
    fn replay_from_the_last_sync_point_is_idempotent_after_process_kill() {
        for seed in 0..500 {
            idempotency_run(seed, Scenario::Crash(CrashMode::ProcessKill));
        }
    }

    #[test]
    fn replay_after_a_failed_sync_and_a_kill_restores_the_reference() {
        for seed in 0..1_000 {
            idempotency_run(seed, Scenario::FailedSyncThenKill);
        }
    }

    #[test]
    fn a_second_crash_during_replay_still_converges() {
        for seed in 0..1_000 {
            idempotency_run(seed, Scenario::CrashDuringReplay);
        }
    }

    #[test]
    fn the_trait_is_object_safe_and_thread_safe() {
        fn takes(_: &(dyn DataStore + Send + Sync)) {}
        takes(&SimData::new());
    }

    #[test]
    fn bp210_sync_after_process_kill_does_not_persist_predecessor_dirty_files() {
        let d = SimData::new();
        let f1 = id(1);
        let f2 = id(2);
        d.create_empty(f1, DOMAIN).unwrap();
        d.create_empty(f2, DOMAIN).unwrap();
        d.sync_dirty().unwrap();

        // Both files dirtied by process 1 without syncing.
        d.write_at(f1, 0, b"unsynced-one", Steady).unwrap();
        d.write_at(f2, 0, b"unsynced-two", Steady).unwrap();

        let mut rng = SeededRng::new(0xB210);
        d.crash(CrashMode::ProcessKill, &mut rng).unwrap();
        // Process 2 only replays f2, then syncs; f1 must NOT become durable.
        d.write_at(f2, 0, b"unsynced-two", Steady).unwrap();
        d.sync_dirty().unwrap();

        let mut saw_f1_loss = false;
        for seed in 0..64u64 {
            // Power loss across independent runs of the same post-kill state:
            // f1 was never replayed in process 2, so it can lose its unsynced predecessor write.
            let mut r = SeededRng::new(seed);
            let test = SimData::new();
            test.create_empty(f1, DOMAIN).unwrap();
            test.sync_dirty().unwrap();
            test.write_at(f1, 0, b"unsynced-one", Steady).unwrap();
            test.crash(CrashMode::ProcessKill, &mut r).unwrap();
            test.sync_dirty().unwrap();
            test.crash(CrashMode::PowerLoss, &mut r).unwrap();
            if test.read_at(f1, 0, 32).unwrap().is_empty() {
                saw_f1_loss = true;
                break;
            }
        }
        assert!(
            saw_f1_loss,
            "B-P2-10: unsynced write from a killed predecessor must remain vulnerable to power loss"
        );
        // f2 was replayed in process 2 and synced, so it survives power loss deterministically.
        d.crash(CrashMode::PowerLoss, &mut rng).unwrap();
        assert_eq!(d.read_at(f2, 0, 32).unwrap(), b"unsynced-two");
    }
}
