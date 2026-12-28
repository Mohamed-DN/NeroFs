// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! [`ObjectData`]: the Virtual Object Mode [`DataStore`] over `nerofs-storage::object`
//! (`WP-2.1c`, `ADR-0014` D2–D5, `Q2-07`, `Q2-12`, `Q2-30`).
//!
//! Pure and deterministic (zero `unsafe`, zero OS I/O outside the injected [`PackBackend`], zero
//! `B-P2-04` banned APIs).
//!
//! - Mutations (`create_empty`, `write_at`, `truncate`, `remove`) stage logical updates against
//!   each inode's uncommitted overlay while enforcing `ApplyMode` (`R-1.5-19`) and the bounded
//!   [`LocalTier`] capacity, which the VFS checks before it acknowledges a write (OQ-5). Data that
//!   was acknowledged is always taken, so a full tier never keeps a dataset closed.
//! - `sync_dirty()` performs the background carve pass (`Q2-30`): folds the staged edits of
//!   each file ([`crate::carve`]), takes the rest of each edited block from verified committed
//!   chunks (untouched sparse [`ExtentKind::Hole`] extents stay), re-chunks with seeded [`FastCdc`] (`K_d.cdc` for encrypted domains), seals each
//!   chunk into a fresh `NFCE` envelope (`compression = 0` per `Q2-12`, fresh 32-byte salt), stages
//!   and durably fsyncs `NFPK` packs (`INV-5`), and queues updated `NFMF` manifests (wrapped in
//!   `NFMV` when encrypted) for atomic commit with recovery cursor `V`.
//! - `read_at()` verifies every read end-to-end (`INV-3`, `INV-6`): explicit holes yield zeros;
//!   chunks verify `BLAKE3(envelope) == address`, AEAD tag, dataset/domain/epoch binding,
//!   `keyed_tag(plaintext) == inner.tag == manifest.tag`, and `plain_len`. Unproven or damaged
//!   ranges always return `ErrorKind::Corrupt` (never silent zero-fill).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use nerofs_core::crypto::{
    AEAD_TAG_LEN, AeadAlg, HEADER_LEN, INNER_HEADER_LEN, SealChunkParams, open_chunk, seal_chunk,
};
use nerofs_core::id::{ChunkAddress, DatasetId, DomainId, Generation, InodeId, KeyEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::{
    RemoteChunkSpan, RemotePackMeta, manifest_key, open_meta_value, seal_meta_value,
};
use nerofs_storage::object::cdc::{ChunkPolicy, FastCdc};
use nerofs_storage::object::gc::{CarveHoldGuard, GcHolds};
use nerofs_storage::object::manifest::{
    ChunkRef, Extent, ExtentKind, HOLE_EXTENT_LEN, MANIFEST_HEADER_LEN, MAX_EXTENT_LEN, Manifest,
    ReadSpan,
};
use nerofs_storage::object::pack::{PACK_ENTRY_LEN, PACK_FOOTER_LEN, PACK_HEADER_LEN};
use nerofs_storage::object::remote_tier::{DrainBacklog, DrainBatch, DrainedPack, RemoteBridge};
use nerofs_storage::object::repair::ReservedBytes;
use nerofs_storage::object::tier::{
    CompactionOutcome, LocalPackSummary, LocalTier, PackBackend, QuarantinedPack,
};

use crate::carve::{self, Source};
use crate::crypto::DatasetCrypto;
use crate::data::{ApplyMode, ChunkNotAtHand, ChunkPlace, DataSpace, DataStore, MAX_IO};
use crate::data_scrub::{ScrubData, Unreadable};
use crate::vfs::manifest_room;

mod scrub;

/// Default maximum logical file size for the object plane (16 TiB, matching ext4).
pub const DEFAULT_OBJECT_MAX_FILE_SIZE: u64 = 16 * 1024 * 1024 * 1024 * 1024;
/// About the largest pack: what a compaction puts into one.
const LARGEST_PACK: u64 = 64 << 20;
/// Attempts of a read that changes of the file and collections overtake.
const MAX_OVERTAKEN_READS: u32 = 16;
/// A file with this many extents takes no more edits. Its whole manifest is written, and is in memory
/// several times (up to 90 MB each), whenever a checkpoint finds an edit of it. The carve pass keeps
/// files far below this ([`carve::CROWDED`]) unless most of their extents are holes.
const MAX_EDITABLE_EXTENTS: usize = 1 << 20;
/// The local tier is nearly full once less than one part in this many is free (see [`carve`]).
const CARVE_RESERVE_PART: u64 = 8;
/// What writes leave to collections, see [`DataStore::collection_room`]: one part in this many.
const COLLECTION_ROOM_PART: u64 = 16;
/// Room for one pack at least, unless that is more than one part in [`CARVE_RESERVE_PART`].
const MIN_COLLECTION_ROOM: u64 = 20 << 20;
/// The most of it.
const MAX_COLLECTION_ROOM: u64 = 64 << 20;
/// The most that is written anew to empty packs at a time. Writers wait for it.
const MAX_EMPTIED_BYTES: u64 = 64 << 20;
/// Packs are emptied while less than one part in [`CARVE_RESERVE_PART`] is free, at most this much.
const MAX_EMPTY_BELOW: u64 = 256 << 20;
/// Fixed file-slot count reported in `DataSpace`.
const REPORTED_FILE_SLOTS: u64 = 1 << 24;

/// Whether nothing replaced the manifest `b` that was read.
fn same(a: Option<&Arc<Manifest>>, b: Option<&Arc<Manifest>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (a, b) => a.is_none() && b.is_none(),
    }
}

#[derive(Debug, Clone)]
pub(crate) enum PendingEdit {
    /// `None` if a replayed record touches a file that is not there (see `ensure_live`).
    CreateEmpty {
        domain: Option<DomainId>,
    },
    Write {
        offset: u64,
        /// Shared, so that a read beside the edits does not copy them.
        bytes: Arc<[u8]>,
    },
    Truncate {
        size: u64,
    },
    PunchHole {
        offset: u64,
        len: u64,
    },
}

#[derive(Debug, Default)]
struct State {
    /// Committed manifests (loaded at open and updated after each `sync_dirty` carve).
    committed: BTreeMap<InodeId, Arc<Manifest>>,
    /// Uncommitted edits since the last `sync_dirty` carve.
    staged: BTreeMap<InodeId, Vec<PendingEdit>>,
    /// Inodes deleted since the last `sync_dirty` carve.
    removed: BTreeSet<InodeId>,
    /// Manifest updates awaiting atomic commit alongside cursor `V` in `checkpoint`.
    manifest_updates: BTreeMap<InodeId, Option<Vec<u8>>>,
    /// Approximate bytes held in `staged`.
    staged_bytes: u64,
    /// See [`DataStore::choose_packs_to_empty`].
    unwanted: Option<Arc<Unwanted>>,
    /// Manifests and catalog rows that could not be decoded.
    unreadable: Unreadable,
    /// Sticky failure flag (`INV-2`).
    failed: bool,
}

impl State {
    fn drop_staged(&mut self, id: InodeId) {
        let edits = self.staged.remove(&id).unwrap_or_default();
        let freed = edits.iter().map(|e| match e {
            PendingEdit::Write { bytes, .. } => bytes.len() as u64,
            PendingEdit::CreateEmpty { .. }
            | PendingEdit::Truncate { .. }
            | PendingEdit::PunchHole { .. } => 0,
        });
        self.staged_bytes = self.staged_bytes.saturating_sub(freed.sum());
    }
}

/// Zero-RNG placeholder used only for `AeadAlg::None` unencrypted `NFCE` envelopes.
#[derive(Debug)]
struct NoRng;

impl Rng for NoRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        if dest.is_empty() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::InvalidArgument,
                "unencrypted NFCE envelope must not draw randomness",
            ))
        }
    }
}

/// Virtual Object Mode data store backed by a size-bounded [`LocalTier`].
#[derive(Debug)]
pub struct ObjectData<B: PackBackend> {
    tier: LocalTier<B>,
    dataset_id: DatasetId,
    crypto: Option<Arc<DatasetCrypto>>,
    policy: ChunkPolicy,
    max_file_size: u64,
    max_extents: usize,
    remote: Option<Arc<RemoteBridge>>,
    holds: Arc<GcHolds>,
    state: Mutex<State>,
    /// Whether some manifest is unknown, readable without the lock.
    any_unreadable: AtomicBool,
    /// Whether [`State::unwanted`] is there, readable without the lock.
    any_unwanted: AtomicBool,
    /// Chunks the carve pass found damaged. It does not try them again before the next open.
    damaged: Mutex<BTreeSet<ChunkAddress>>,
    /// See [`Announced`].
    announced: AtomicU64,
}

impl<B: PackBackend> ObjectData<B> {
    /// Creates an `ObjectData` store over `tier`.
    #[must_use]
    pub fn new(
        tier: LocalTier<B>,
        dataset_id: DatasetId,
        crypto: Option<Arc<DatasetCrypto>>,
        policy: ChunkPolicy,
        max_file_size: u64,
    ) -> Self {
        Self {
            tier,
            dataset_id,
            crypto,
            policy,
            max_file_size,
            max_extents: MAX_EDITABLE_EXTENTS,
            remote: None,
            holds: Arc::new(GcHolds::new()),
            state: Mutex::new(State::default()),
            any_unreadable: AtomicBool::new(false),
            any_unwanted: AtomicBool::new(false),
            damaged: Mutex::default(),
            announced: AtomicU64::new(0),
        }
    }

    /// Replaces [`MAX_EDITABLE_EXTENTS`].
    #[cfg(test)]
    pub(crate) fn with_max_extents(mut self, max: usize) -> Self {
        self.max_extents = max;
        self
    }

    /// Attaches a [`RemoteBridge`] for `remote-durable` draining, remote ranged reads, offline
    /// mode, sequential prefetch, and optional local hydration (`WP-2.2a`).
    #[must_use]
    pub fn with_remote(mut self, remote: Arc<RemoteBridge>) -> Self {
        self.remote = Some(remote);
        self
    }

    /// Borrows the attached [`RemoteBridge`], if any.
    #[must_use]
    pub const fn remote(&self) -> Option<&Arc<RemoteBridge>> {
        self.remote.as_ref()
    }

    fn fetch_envelope(
        &self,
        address: nerofs_core::id::ChunkAddress,
        prefetch_addrs: &[nerofs_core::id::ChunkAddress],
    ) -> Result<Vec<u8>> {
        if let Some(remote) = &self.remote {
            remote.get_chunk(&self.tier, self.dataset_id, address, prefetch_addrs)
        } else {
            self.tier.get_chunk(address)
        }
    }

    /// The next `count` chunks after file offset `at`, without holes.
    fn collect_prefetch_addrs(
        manifest: &Manifest,
        at: u64,
        count: usize,
    ) -> Vec<nerofs_core::id::ChunkAddress> {
        if count == 0 {
            return Vec::new();
        }
        let next = manifest.extents.partition_point(|e| e.file_offset <= at);
        let mut seen = BTreeSet::new();
        manifest
            .extents
            .iter()
            .skip(next)
            .filter_map(|ext| ext.chunk_ref().map(|c| c.address))
            .filter(|address| seen.insert(*address))
            .take(count)
            .collect()
    }

    /// Borrows the underlying local pack tier (for capacity inspection and `T-K1` smoke tests).
    #[must_use]
    pub const fn tier(&self) -> &LocalTier<B> {
        &self.tier
    }

    /// Returns a cloned snapshot of an inode's committed manifest (for tests/diagnostics).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn committed_manifest(&self, id: InodeId) -> Result<Option<Manifest>> {
        Ok(self.lock()?.committed.get(&id).map(|m| (**m).clone()))
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "ObjectData lock poisoned"))
    }

    fn writable(st: &State) -> Result<()> {
        if st.failed {
            Err(Error::new(
                ErrorKind::ReadOnly,
                "object data store has failed (INV-2); reopen dataset",
            ))
        } else {
            Ok(())
        }
    }

    fn default_domain(&self) -> DomainId {
        self.crypto
            .as_ref()
            .map_or_else(|| DomainId::from_bytes([0u8; 16]), |c| c.default_domain())
    }

    /// The key epoch for new chunks of `domain`. Without a key the answer does not matter: sealing a
    /// chunk then fails, while an edit that seals nothing still works.
    fn write_epoch(&self, domain: DomainId) -> KeyEpoch {
        self.crypto
            .as_ref()
            .and_then(|c| c.write_epoch(domain).ok())
            .unwrap_or(KeyEpoch::INITIAL)
    }

    fn is_live(st: &State, id: InodeId) -> bool {
        if st.removed.contains(&id) {
            return false;
        }
        st.staged.contains_key(&id) || st.committed.contains_key(&id)
    }

    /// Whether nothing but a damaged manifest says what the file holds.
    fn is_unknown(st: &State, id: InodeId) -> bool {
        !st.removed.contains(&id)
            && !st.staged.contains_key(&id)
            && st.unreadable.manifests.contains(&id)
    }

    fn ensure_live(st: &mut State, id: InodeId, mode: ApplyMode) -> Result<()> {
        if Self::is_live(st, id) {
            return Ok(());
        }
        match mode {
            ApplyMode::Steady => Err(Error::new(
                ErrorKind::Corrupt,
                "object data missing for live inode",
            )),
            ApplyMode::Recovery => {
                st.removed.remove(&id);
                st.staged
                    .entry(id)
                    .or_default()
                    .push(PendingEdit::CreateEmpty { domain: None });
                Ok(())
            }
        }
    }

    fn logical_size(st: &State, id: InodeId) -> Option<u64> {
        if st.removed.contains(&id) {
            return None;
        }
        let has_staged = st.staged.contains_key(&id);
        let base = st.committed.get(&id).map(|m| m.file_size);
        if !has_staged {
            return base;
        }
        let mut size = base.unwrap_or(0);
        if let Some(edits) = st.staged.get(&id) {
            for e in edits {
                match e {
                    PendingEdit::CreateEmpty { .. } => size = 0,
                    PendingEdit::Write { offset, bytes } => {
                        let end = offset.saturating_add(bytes.len() as u64);
                        size = size.max(end);
                    }
                    PendingEdit::Truncate { size: s } => size = *s,
                    PendingEdit::PunchHole { .. } => {}
                }
            }
        }
        Some(size)
    }

    /// Reads and verifies a slice `[off, off + len)` strictly from a committed [`Manifest`]
    /// (`INV-3`, `INV-6`).
    fn read_manifest_slice(&self, manifest: &Manifest, off: u64, len: usize) -> Result<Vec<u8>> {
        let spans = manifest.plan_read(off, len)?;
        let read_end = off.saturating_add(len as u64).min(manifest.file_size);
        let prefetch_count = self
            .remote
            .as_ref()
            .map_or(0, |r| r.cache().record_read(manifest.inode, off, read_end));
        let mut out = Vec::with_capacity(
            len.min(usize::try_from(manifest.file_size.saturating_sub(off)).unwrap_or(len)),
        );
        // Around edits, the slices of one chunk alternate with newer chunks: open it only once.
        let mut sliced: Option<(ChunkAddress, Vec<u8>)> = None;
        for span in spans {
            match span {
                ReadSpan::Hole { len: n } => out.resize(out.len().saturating_add(n), 0),
                ReadSpan::Chunk {
                    address,
                    tag,
                    key_epoch,
                    chunk_offset,
                    slice_len,
                } => {
                    let end = chunk_offset
                        .checked_add(slice_len)
                        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "chunk slice overflow"))?;
                    let part = |plain: &[u8], out: &mut Vec<u8>| {
                        plain
                            .get(chunk_offset..end)
                            .map(|b| out.extend_from_slice(b))
                            .ok_or_else(|| {
                                Error::new(
                                    ErrorKind::Corrupt,
                                    "chunk plaintext shorter than manifest extent",
                                )
                            })
                    };
                    if let Some((_, plain)) = sliced.as_ref().filter(|(a, _)| *a == address) {
                        part(plain, &mut out)?;
                        continue;
                    }
                    let prefetch = Self::collect_prefetch_addrs(
                        manifest,
                        off.saturating_add(out.len() as u64),
                        prefetch_count,
                    );
                    let plain = self.read_verified_full_chunk(
                        manifest.domain_id,
                        key_epoch,
                        address,
                        tag,
                        &prefetch,
                    )?;
                    part(&plain, &mut out)?;
                    if slice_len < plain.len() {
                        sliced = Some((address, plain));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Reads one full committed chunk and verifies it end-to-end (`INV-6`).
    fn read_verified_full_chunk(
        &self,
        domain_id: DomainId,
        expected_epoch: KeyEpoch,
        address: nerofs_core::id::ChunkAddress,
        tag: nerofs_core::id::KeyedTag,
        prefetch: &[ChunkAddress],
    ) -> Result<Vec<u8>> {
        let env = self.fetch_envelope(address, prefetch)?;
        let opened = if let Some(c) = &self.crypto {
            let sub = c.domain_subkeys(domain_id, expected_epoch)?;
            let o = open_chunk(
                &env,
                c.dataset_id(),
                domain_id,
                Some(address),
                Some(tag),
                Some(&sub),
            )?;
            if o.header.aead_alg != AeadAlg::Aes256GcmHkdfSha256 {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "unencrypted NFCE chunk in encrypted object dataset",
                ));
            }
            o
        } else {
            let o = open_chunk(
                &env,
                self.dataset_id,
                domain_id,
                Some(address),
                Some(tag),
                None,
            )?;
            if o.header.aead_alg != AeadAlg::None {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "encrypted NFCE chunk in unencrypted object dataset",
                ));
            }
            o
        };
        if opened.header.key_epoch != expected_epoch {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "chunk envelope key_epoch disagrees with manifest extent",
            ));
        }
        Ok(opened.plaintext)
    }

    /// Chunks `data` starting at `base_offset`, seals fresh `NFCE` envelopes (`Q2-12`, `Q2-30`),
    /// stages them into `self.tier`, and returns the resulting `Extent` list.
    fn carve_and_stage(
        &self,
        domain_id: DomainId,
        key_epoch: KeyEpoch,
        base_offset: u64,
        data: &[u8],
        pin_guards: &mut Vec<CarveHoldGuard>,
    ) -> Result<Vec<Extent>> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let chunker = if let Some(c) = &self.crypto {
            let sub = c.domain_subkeys(domain_id, key_epoch)?;
            FastCdc::from_seed(sub.cdc.as_bytes(), self.policy)
        } else {
            FastCdc::unencrypted(self.policy)
        };
        let ranges = chunker.chunk_ranges(data);
        let mut extents = Vec::with_capacity(ranges.len());
        for range in ranges {
            let slice = data
                .get(range.clone())
                .ok_or_else(|| Error::new(ErrorKind::Corrupt, "FastCDC range out of bounds"))?;
            let (env, addr, tag) = if let Some(c) = &self.crypto {
                let sub = c.domain_subkeys(domain_id, key_epoch)?;
                c.with_rng(|rng| {
                    seal_chunk(
                        SealChunkParams {
                            dataset_id: c.dataset_id(),
                            domain_id,
                            key_epoch,
                            chunk_policy_id: self.policy.id(),
                            aead_alg: AeadAlg::Aes256GcmHkdfSha256,
                            subkeys: Some(&sub),
                        },
                        slice,
                        rng,
                    )
                })?
            } else {
                let mut unused = NoRng;
                seal_chunk(
                    SealChunkParams {
                        dataset_id: self.dataset_id,
                        domain_id,
                        key_epoch,
                        chunk_policy_id: self.policy.id(),
                        aead_alg: AeadAlg::None,
                        subkeys: None,
                    },
                    slice,
                    &mut unused,
                )?
            };
            pin_guards.push(self.holds.pin_carve_chunks(BTreeSet::from([addr])));
            let staged_addr = self.tier.stage_acknowledged_chunk(env)?;
            if staged_addr != addr {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "local tier returned mismatched chunk address",
                ));
            }
            let plain_len = u32::try_from(slice.len())
                .map_err(|_| Error::new(ErrorKind::InvalidArgument, "chunk exceeds u32"))?;
            extents.push(Extent {
                file_offset: base_offset.saturating_add(range.start as u64),
                plain_len,
                kind: ExtentKind::Chunk {
                    address: addr,
                    tag,
                    key_epoch,
                },
            });
        }
        Ok(extents)
    }

    /// The plaintext of a chunk of which an edit leaves a part alone.
    ///
    /// `Ok(None)` means it cannot be read now: damaged everywhere, or only on a remote that is
    /// offline. The edit was acknowledged, so the carve must go on (`INV-1`); the caller keeps that
    /// part as an [`ExtentKind::Slice`] of the same chunk. That gives nothing up: a read of the slice
    /// verifies the chunk as before, fails while it is unreadable, and works again as soon as any copy
    /// verifies.
    ///
    /// # Errors
    ///
    /// Any other failure, such as a missing domain key.
    fn read_chunk_for_carve(&self, m: &Manifest, c: &ChunkRef) -> Result<Option<Vec<u8>>> {
        let read =
            || self.read_verified_full_chunk(m.domain_id, c.key_epoch, c.address, c.tag, &[]);
        let mut res = read();
        if matches!(&res, Err(e) if matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::Io)) {
            // Rule out a transient bad read.
            res = read();
        }
        let e = match res {
            Ok(plain) => return Ok(Some(plain)),
            Err(e) => e,
        };
        if !matches!(
            e.kind(),
            ErrorKind::Corrupt | ErrorKind::Io | ErrorKind::Unavailable
        ) {
            return Err(e);
        }
        if e.kind() == ErrorKind::Corrupt
            && let Ok(mut damaged) = self.damaged.lock()
        {
            damaged.insert(c.address);
        }
        tracing::warn!(
            inode = m.inode.get(),
            kind = ?e.kind(),
            "edit beside an unreadable chunk; its untouched bytes are kept by reference"
        );
        Ok(None)
    }

    /// The catalog rows of these packs were just written or deleted.
    fn forget_damaged_rows(&self, pack_ids: &[u64]) -> Result<()> {
        let mut st = self.lock()?;
        for id in pack_ids {
            st.unreadable.catalog_rows.remove(id);
        }
        Ok(())
    }

    /// Opens and decodes the stored bytes of the `M` row of `ino`.
    fn open_manifest(&self, ino: InodeId, raw: &[u8]) -> Result<Manifest> {
        let m = if let Some(c) = &self.crypto {
            let kv_key = manifest_key(ino, 0);
            let plain = open_meta_value(c.dataset_subkeys(), c.dataset_id(), &kv_key, raw)?;
            Manifest::decode(&plain)?
        } else {
            Manifest::decode(raw)?
        };
        if m.inode != ino {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "manifest inode id disagrees with metadata key",
            ));
        }
        Ok(m)
    }

    /// Plaintext length of a chunk that is in the local tier and not known to be damaged.
    pub(crate) fn usable_len(&self, address: ChunkAddress) -> Option<u64> {
        if self.damaged.lock().is_ok_and(|set| set.contains(&address)) {
            return None;
        }
        let framing = (HEADER_LEN + INNER_HEADER_LEN + AEAD_TAG_LEN) as u64;
        self.tier
            .chunk_len(address)
            .map(|len| u64::from(len).saturating_sub(framing))
    }

    /// Writes the new version of a file: `base` after `edits`, see [`carve`]. At most one
    /// [`carve::Grain::window`] of plaintext is held, and the last two chunks that were read.
    fn carve_file(
        &self,
        base: &Manifest,
        edits: &[PendingEdit],
        pass: &CarvePass<'_, B>,
        pin_guards: &mut Vec<CarveHoldGuard>,
    ) -> Result<Manifest> {
        let (plan, _announced) = pass.plan(base, edits)?;
        let epoch = self.write_epoch(plan.domain);
        let window = plan.grain.window;
        let mut extents: Vec<Extent> = Vec::with_capacity(plan.parts.len());
        let mut opened: VecDeque<(ChunkAddress, Option<Vec<u8>>)> = VecDeque::new();
        // Asked for only once: a remote that is offline can take long to say so.
        let mut lost: BTreeSet<ChunkAddress> = BTreeSet::new();
        let mut buf: Vec<u8> = Vec::new();
        let mut buf_start = 0u64;
        let mut flush = |buf: &mut Vec<u8>, start: u64, extents: &mut Vec<Extent>| {
            extents.extend(self.carve_and_stage(plan.domain, epoch, start, buf, pin_guards)?);
            buf.clear();
            Ok::<(), Error>(())
        };
        for part in &plan.parts {
            let piece = part.piece;
            let ext = match piece.source {
                Source::Base(i) => Some(base.extents.get(i).ok_or_else(|| {
                    Error::new(ErrorKind::Corrupt, "carve plan names a missing extent")
                })?),
                Source::Hole | Source::New(_) => None,
            };
            if !part.rewrite {
                flush(&mut buf, buf_start, &mut extents)?;
                match ext {
                    Some(e) if e.file_offset == piece.start && e.end() == Some(piece.end) => {
                        extents.push(*e);
                    }
                    Some(e) => extents.push(e.slice(piece.start, piece.end)?),
                    None => Manifest::push_hole_span(&mut extents, piece.start, piece.end),
                }
                continue;
            }
            let mut pos = piece.start;
            while pos < piece.end {
                if pos % window == 0 {
                    flush(&mut buf, buf_start, &mut extents)?;
                }
                if buf.is_empty() {
                    buf_start = pos;
                }
                let end = piece.end.min((pos - pos % window).saturating_add(window));
                let cut = piece.cut(pos, end)?;
                let len = usize::try_from(end - pos)
                    .map_err(|_| Error::new(ErrorKind::Corrupt, "carve window overflows usize"))?;
                match (cut.source, ext) {
                    (Source::New(b), _) => buf.extend_from_slice(b),
                    (Source::Hole, _) | (Source::Base(_), None) => {
                        return Err(Error::new(ErrorKind::Corrupt, "carve plan fills a hole"));
                    }
                    (Source::Base(_), Some(e)) => {
                        let slice = e.slice(pos, end)?;
                        let c = slice.chunk_ref().ok_or_else(|| {
                            Error::new(ErrorKind::Corrupt, "slice without a chunk")
                        })?;
                        // Most recently used first.
                        if opened.back().is_some_and(|(a, _)| *a == c.address) {
                            opened.rotate_right(1);
                        } else if opened.front().is_none_or(|(a, _)| *a != c.address) {
                            opened.truncate(1);
                            let plain = if lost.contains(&c.address) {
                                None
                            } else {
                                self.read_chunk_for_carve(base, &c)?
                            };
                            if plain.is_none() {
                                lost.insert(c.address);
                            }
                            opened.push_front((c.address, plain));
                        }
                        debug_assert!(opened.len() <= 2);
                        let from = usize::try_from(c.chunk_offset).unwrap_or(usize::MAX);
                        let bytes = opened
                            .front()
                            .and_then(|(_, plain)| plain.as_deref())
                            .and_then(|p| p.get(from..from.checked_add(len)?));
                        if let Some(b) = bytes {
                            buf.extend_from_slice(b);
                        } else {
                            flush(&mut buf, buf_start, &mut extents)?;
                            extents.push(slice);
                        }
                    }
                }
                pos = end;
            }
        }
        flush(&mut buf, buf_start, &mut extents)?;
        Manifest::from_extents(
            base.inode,
            base.generation,
            plan.domain,
            self.policy.id(),
            extents,
        )
    }

    /// The bytes of a file in the state `base` with `edits` on top.
    fn read_from(
        &self,
        base_opt: Option<&Manifest>,
        edits: Option<&[PendingEdit]>,
        off: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let Some(edits) = edits else {
            let manifest = base_opt.ok_or_else(|| {
                Error::new(
                    ErrorKind::Corrupt,
                    "live object inode has no manifest (INV-3)",
                )
            })?;
            return self.read_manifest_slice(manifest, off, len);
        };
        if len == 0 {
            return Ok(Vec::new());
        }
        // Compute effective logical size and apply staged edits over the requested read window.
        let mut eff_size = base_opt.as_ref().map_or(0, |m| m.file_size);
        let mut base_valid_end = eff_size;
        let mut base_reset = base_opt.is_none();
        for e in edits {
            match e {
                PendingEdit::CreateEmpty { .. } => {
                    eff_size = 0;
                    base_valid_end = 0;
                    base_reset = true;
                }
                PendingEdit::Truncate { size } => {
                    eff_size = *size;
                    base_valid_end = base_valid_end.min(*size);
                }
                PendingEdit::Write { offset, bytes } => {
                    eff_size = eff_size.max(offset.saturating_add(bytes.len() as u64));
                }
                PendingEdit::PunchHole { .. } => {}
            }
        }
        if off >= eff_size {
            return Ok(Vec::new());
        }
        let read_end = off.saturating_add(len as u64).min(eff_size);
        let out_len = usize::try_from(read_end - off)
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "read window overflows usize"))?;
        let mut out = vec![0u8; out_len];

        // Fill committed verified bytes for the portion still surviving before `base_valid_end`.
        if !base_reset
            && off < base_valid_end
            && let Some(manifest) = base_opt
        {
            let take_end = read_end.min(base_valid_end);
            let take_len = usize::try_from(take_end - off).unwrap_or(0);
            let committed_slice = self.read_manifest_slice(manifest, off, take_len)?;
            if let Some(dst) = out.get_mut(..committed_slice.len()) {
                dst.copy_from_slice(&committed_slice);
            }
        }
        // Replay staged edits onto `out` (handling truncate-then-extend zeroing accurately).
        let mut cur_len = base_opt.as_ref().map_or(0, |m| m.file_size);
        for e in edits {
            match e {
                PendingEdit::CreateEmpty { .. } => {
                    out.fill(0);
                    cur_len = 0;
                }
                PendingEdit::Truncate { size } => {
                    if *size < cur_len && *size < read_end {
                        let clear_from = usize::try_from(size.saturating_sub(off)).unwrap_or(0);
                        if let Some(tail) = out.get_mut(clear_from..) {
                            tail.fill(0);
                        }
                    }
                    cur_len = *size;
                }
                PendingEdit::Write { offset, bytes } => {
                    let w_end = offset.saturating_add(bytes.len() as u64);
                    if w_end > off && *offset < read_end {
                        let c_start = (*offset).max(off);
                        let c_end = w_end.min(read_end);
                        let src_off = usize::try_from(c_start - *offset).unwrap_or(0);
                        let dst_off = usize::try_from(c_start - off).unwrap_or(0);
                        let count = usize::try_from(c_end - c_start).unwrap_or(0);
                        if let (Some(dst), Some(src)) = (
                            out.get_mut(dst_off..dst_off + count),
                            bytes.get(src_off..src_off + count),
                        ) {
                            dst.copy_from_slice(src);
                        }
                    }
                    cur_len = cur_len.max(w_end);
                }
                PendingEdit::PunchHole { offset, len } => {
                    let p_end = offset.saturating_add(*len).min(cur_len);
                    if p_end > off && *offset < read_end && p_end > *offset {
                        let c_start = (*offset).max(off);
                        let c_end = p_end.min(read_end);
                        let dst_off = usize::try_from(c_start - off).unwrap_or(0);
                        let count = usize::try_from(c_end - c_start).unwrap_or(0);
                        if let Some(dst) = out.get_mut(dst_off..dst_off + count) {
                            dst.fill(0);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn encode_manifest_for_kv(&self, ino: InodeId, manifest: &Manifest) -> Result<Vec<u8>> {
        let plain = manifest.encode();
        if let Some(c) = &self.crypto {
            let kv_key = manifest_key(ino, 0);
            c.with_rng(|rng| {
                seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &kv_key, &plain, rng)
            })
        } else {
            Ok(plain)
        }
    }
}

/// Upper bound of what sealing and packing add to one chunk, with a whole pack's own framing.
const CHUNK_FRAMING: u64 = (HEADER_LEN
    + INNER_HEADER_LEN
    + AEAD_TAG_LEN
    + PACK_ENTRY_LEN
    + PACK_HEADER_LEN
    + PACK_FOOTER_LEN
    + 4) as u64;

/// What files give up so that packs can be removed, see [`DataStore::choose_packs_to_empty`].
#[derive(Debug, Default)]
struct Unwanted {
    chunks: BTreeSet<ChunkAddress>,
    /// The files that use them.
    files: BTreeSet<InodeId>,
}

/// What it takes to write anew all that files use of each chunk that some file uses in part. Where another
/// uses all of it, that is more than the chunk.
fn cost_of_partly_used(manifests: &[(InodeId, Arc<Manifest>)]) -> BTreeMap<ChunkAddress, u64> {
    let mut out: BTreeMap<ChunkAddress, u64> = BTreeMap::new();
    for (_, m) in manifests {
        let slices = m
            .extents
            .iter()
            .filter(|e| matches!(e.kind, ExtentKind::Slice { .. }));
        out.extend(slices.filter_map(|e| Some((e.chunk_ref()?.address, 0))));
    }
    for (_, m) in manifests {
        for e in &m.extents {
            if let Some(cost) = e.chunk_ref().and_then(|c| out.get_mut(&c.address)) {
                *cost = cost.saturating_add(carve::cost_anew(u64::from(e.plain_len), 1));
            }
        }
    }
    out
}

/// The view of one carve pass on the store, see [`carve::Chunks`].
struct CarvePass<'a, B: PackBackend> {
    data: &'a ObjectData<B>,
    promised: &'a ReservedBytes<'a>,
    /// What the edits of this pass have to store at most.
    mandatory: u64,
    /// See [`DataStore::collection_room`].
    collection: u64,
    /// Room on the host for what is optional in this pass. Half of what there is: the metadata of the
    /// checkpoint may need the same room.
    share: u64,
    /// What the files so far took of it.
    spent: Cell<u64>,
    /// The chunks to give up. If there are any, `share` is the room for them.
    unwanted: Option<Arc<Unwanted>>,
}

impl<'a, B: PackBackend> CarvePass<'a, B> {
    fn new<'e>(
        data: &'a ObjectData<B>,
        promised: &'a ReservedBytes<'a>,
        edits: impl Iterator<Item = &'e PendingEdit>,
    ) -> Self {
        let cost = |edit: &PendingEdit| match edit {
            PendingEdit::Write { bytes, .. } => data.edit_cost(bytes.len() as u64),
            _ => data.edit_cost(0),
        };
        let mut pass = Self {
            data,
            promised,
            mandatory: edits.map(cost).fold(0, u64::saturating_add),
            collection: data.collection_room().unwrap_or(u64::MAX),
            share: 0,
            spent: Cell::new(0),
            unwanted: None,
        };
        pass.share = pass.host_free() / 2;
        pass
    }

    /// The same pass, which only gives up these chunks beside its edits.
    fn giving_up(mut self, unwanted: Option<Arc<Unwanted>>) -> Self {
        if unwanted.is_some() {
            self.share = self.room_to_empty();
            self.collection = 0;
            self.unwanted = unwanted;
        }
        self
    }

    /// Room to empty packs: that of the collection too. A rest is for the framing of what is copied, and
    /// for the metadata.
    fn room_to_empty(&self) -> u64 {
        let free = self.tier_free().min(self.host_free());
        (free - free / 8).min(MAX_EMPTIED_BYTES)
    }

    fn tier_free(&self) -> u64 {
        let tier = &self.data.tier;
        let used = tier.used_bytes().unwrap_or(u64::MAX);
        let free = tier.capacity_bytes().saturating_sub(used);
        free.saturating_sub(self.promised())
    }

    /// What acknowledged changes and copies of packs may still need. Unknown is taken as everything:
    /// what is optional can wait.
    fn promised(&self) -> u64 {
        let others = (self.promised)().unwrap_or(u64::MAX);
        self.mandatory.saturating_add(others)
    }

    /// The edits count twice: if this checkpoint is cut short after its packs were written, the next
    /// open has to store them once more. It may plan them otherwise, for want of the room that is used
    /// here, and then none of the chunks that are there already is the same.
    fn host_free(&self) -> u64 {
        match self.data.tier.host_room() {
            Ok(Some(h)) => {
                let unwritten = self.data.tier.unwritten_bytes().unwrap_or(u64::MAX);
                h.avail_bytes
                    .saturating_sub(h.reserve_bytes())
                    .saturating_sub(unwritten)
                    .saturating_sub(self.promised())
                    .saturating_sub(self.mandatory)
            }
            Ok(None) => u64::MAX,
            Err(_) => 0,
        }
    }

    /// Plans a file. What the plan stores beyond the new bytes shows in
    /// [`DataStore::unwritten_bytes`] until the guard is dropped.
    fn plan<'e>(
        &self,
        base: &Manifest,
        edits: &'e [PendingEdit],
    ) -> Result<(carve::Plan<'e>, Announced<'a>)> {
        let plan = carve::plan(base, edits, self)?;
        let announced = Announced::new(&self.data.announced, plan.optional);
        // A change or a copy that was admitted meanwhile did not see it.
        if plan.optional <= carve::Chunks::free(self) {
            self.spent
                .set(self.spent.get().saturating_add(plan.optional));
            return Ok((plan, announced));
        }
        drop(announced);
        let plan = carve::plan(base, edits, &NothingOptional)?;
        Ok((plan, Announced::new(&self.data.announced, 0)))
    }
}

impl<B: PackBackend> carve::Chunks for CarvePass<'_, B> {
    fn local_len(&self, address: ChunkAddress) -> Option<u64> {
        self.data.usable_len(address)
    }

    fn free(&self) -> u64 {
        self.tier_free()
            .min(self.host_free())
            .saturating_sub(self.collection)
            .min(self.share.saturating_sub(self.spent.get()))
    }

    fn reserve(&self) -> u64 {
        let host = self.data.tier.host_room().ok().flatten();
        let total = host.map_or(u64::MAX, |h| h.total_bytes);
        self.data.tier.capacity_bytes().min(total) / CARVE_RESERVE_PART
    }

    fn unwanted(&self) -> Option<&BTreeSet<ChunkAddress>> {
        self.unwanted.as_ref().map(|u| &u.chunks)
    }
}

/// Without local chunks nothing is written that does not have to be.
struct NothingOptional;

impl carve::Chunks for NothingOptional {
    fn local_len(&self, _: ChunkAddress) -> Option<u64> {
        None
    }

    fn free(&self) -> u64 {
        0
    }

    fn reserve(&self) -> u64 {
        0
    }
}

/// Bytes that are about to be stored although nobody admitted them.
struct Announced<'a> {
    total: &'a AtomicU64,
    bytes: u64,
}

impl<'a> Announced<'a> {
    fn new(total: &'a AtomicU64, bytes: u64) -> Self {
        total.fetch_add(bytes, Ordering::SeqCst);
        Self { total, bytes }
    }
}

impl Drop for Announced<'_> {
    fn drop(&mut self) {
        self.total.fetch_sub(self.bytes, Ordering::SeqCst);
    }
}

impl<B: PackBackend> DataStore for ObjectData<B> {
    fn max_file_size(&self) -> u64 {
        self.max_file_size
    }

    fn uses_carve_cursor(&self) -> bool {
        true
    }

    fn load_manifests(&self, manifests: Vec<(InodeId, Vec<u8>)>) -> Result<()> {
        let mut st = self.lock()?;
        st.committed.clear();
        st.unreadable.manifests.clear();
        for (ino, raw) in manifests {
            match self.open_manifest(ino, &raw) {
                Ok(m) => {
                    st.committed.insert(ino, Arc::new(m));
                }
                // Damage in one manifest keeps one file unreadable, not the dataset closed (WP-2.5b
                // §5.4). A newer format is no damage and still refuses the open.
                Err(e) if e.kind() == ErrorKind::Corrupt && self.tier.is_degraded() => {
                    tracing::error!(inode = ino.get(), error = %e, "a chunk manifest is damaged");
                    st.unreadable.manifests.insert(ino);
                }
                Err(e) => return Err(e),
            }
        }
        self.publish_unreadable(&st);
        Ok(())
    }

    fn check_edit(&self, id: InodeId, size: u64) -> Result<()> {
        let st = self.lock()?;
        // As of the last checkpoint, without what a truncate cut off since. The edits since then can
        // take the file over the limit. That is harmless, a manifest of any size can be stored.
        let extents = st
            .committed
            .get(&id)
            .map_or(0, |m| m.extents.partition_point(|e| e.file_offset < size));
        if extents >= self.max_extents {
            return Err(Error::new(
                ErrorKind::FileTooLarge,
                "file is stored in too many pieces to take more edits",
            ));
        }
        Ok(())
    }

    fn take_manifest_updates(&self) -> Result<Vec<(InodeId, Option<Vec<u8>>)>> {
        let mut st = self.lock()?;
        Ok(std::mem::take(&mut st.manifest_updates)
            .into_iter()
            .collect())
    }

    fn matches_crypto(&self, crypto: Option<&Arc<DatasetCrypto>>) -> bool {
        match (&self.crypto, crypto) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    fn supports_remote_durable(&self) -> bool {
        self.remote.is_some()
    }

    fn is_remote_available(&self) -> bool {
        self.remote.as_ref().is_some_and(|r| r.is_available())
    }

    fn load_remote_packs(&self, packs: Vec<RemotePackMeta>) -> Result<()> {
        // Also without a remote attached: packs written now must not reuse the ids of remote packs
        // that a later open with the remote will see again.
        if let Some(max) = packs.iter().map(|p| p.pack_id).max() {
            self.tier.reserve_pack_ids_through(max)?;
        }
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        let converted = packs
            .into_iter()
            .map(|p| DrainedPack {
                pack_id: p.pack_id,
                pack_len: p.pack_len,
                pack_hash: p.pack_hash,
                etag: p.etag,
                chunks: p
                    .chunks
                    .into_iter()
                    .map(|c| (c.address, c.offset, c.length))
                    .collect(),
            })
            .collect();
        remote.load_catalog(converted)
    }

    fn commit_remote_packs(&self, packs: Vec<RemotePackMeta>) -> Result<()> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        let ids: Vec<u64> = packs.iter().map(|p| p.pack_id).collect();
        let converted = packs
            .into_iter()
            .map(|p| DrainedPack {
                pack_id: p.pack_id,
                pack_len: p.pack_len,
                pack_hash: p.pack_hash,
                etag: p.etag,
                chunks: p
                    .chunks
                    .into_iter()
                    .map(|c| (c.address, c.offset, c.length))
                    .collect(),
            })
            .collect();
        self.forget_damaged_rows(&ids)?;
        remote.commit_catalog(converted)
    }

    fn skip_pack_ids(&self, used: &[u64]) -> Result<()> {
        self.tier.skip_pack_ids(used)
    }

    fn spare_local_packs(
        &self,
        keep: &BTreeSet<u64>,
        live: &BTreeSet<nerofs_core::id::ChunkAddress>,
    ) -> Result<Vec<(u64, BTreeSet<nerofs_core::id::ChunkAddress>)>> {
        self.tier.spare_packs(keep, live)
    }

    fn drain_remote(&self, backlog: &mut DrainBacklog) -> Result<DrainBatch<RemotePackMeta>> {
        let Some(remote) = &self.remote else {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "remote tier is not configured",
            ));
        };
        let pinned: BTreeSet<u64> = self.tier.pack_ids()?.into_iter().collect();
        let _guard = self.holds.pin_drain_packs(pinned);
        let batch = remote.drain_sealed_packs(&self.tier, self.dataset_id, backlog)?;
        Ok(DrainBatch {
            packs: batch.packs.into_iter().map(drained_to_meta).collect(),
            more: batch.more,
            error: batch.error,
        })
    }

    fn apply_remote_gc(
        &self,
        added: Vec<RemotePackMeta>,
        removed_pack_ids: Vec<u64>,
    ) -> Result<()> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        let mut ids: Vec<u64> = added.iter().map(|p| p.pack_id).collect();
        ids.extend_from_slice(&removed_pack_ids);
        self.forget_damaged_rows(&ids)?;
        let converted = added.into_iter().map(meta_to_drained).collect();
        remote.catalog().apply_gc(converted, &removed_pack_ids)
    }

    fn gc_holds(&self) -> Option<Arc<GcHolds>> {
        Some(Arc::clone(&self.holds))
    }

    fn live_chunk_addresses(&self) -> Result<BTreeSet<nerofs_core::id::ChunkAddress>> {
        let st = self.lock()?;
        st.check_references_known()?;
        Ok(st
            .committed
            .values()
            .flat_map(|m| chunk_addresses(m))
            .collect())
    }

    fn live_among(
        &self,
        addrs: &BTreeSet<nerofs_core::id::ChunkAddress>,
    ) -> Result<BTreeSet<nerofs_core::id::ChunkAddress>> {
        if addrs.is_empty() {
            return Ok(BTreeSet::new());
        }
        let st = self.lock()?;
        st.check_references_known()?;
        Ok(st
            .committed
            .values()
            .flat_map(|m| &m.extents)
            .filter_map(|ext| ext.chunk_ref().map(|c| c.address))
            .filter(|address| addrs.contains(address))
            .collect())
    }

    fn scrub_data(&self) -> Option<&dyn ScrubData> {
        Some(self)
    }

    fn local_pack_summaries(&self) -> Result<Vec<LocalPackSummary>> {
        self.tier.pack_summaries()
    }

    fn stage_compacted_local_pack(
        &self,
        source_pack_ids: &[u64],
        live_chunks: &BTreeSet<nerofs_core::id::ChunkAddress>,
    ) -> Result<CompactionOutcome> {
        self.tier.compact_packs(source_pack_ids, live_chunks)
    }

    fn upload_chunks(
        &self,
        chunks: &BTreeSet<nerofs_core::id::ChunkAddress>,
        choose: &mut dyn FnMut(
            &BTreeSet<nerofs_core::id::ChunkAddress>,
        ) -> BTreeSet<nerofs_core::id::ChunkAddress>,
    ) -> Result<Option<RemotePackMeta>> {
        let Some(remote) = &self.remote else {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "remote tier is not configured",
            ));
        };
        let pack = remote.upload_chunks(&self.tier, self.dataset_id, chunks, choose)?;
        Ok(pack.map(drained_to_meta))
    }

    fn remove_local_packs(&self, pack_ids: &[u64]) -> Result<u64> {
        self.tier.remove_packs(pack_ids)
    }

    fn link_local_packs(&self, to: &Path, go_on: &dyn Fn() -> Result<()>) -> Result<(u64, u64)> {
        self.tier.link_packs(to, go_on)
    }

    fn chunks_not_at_hand(&self, id: InodeId, manifest: &[u8]) -> Result<Vec<ChunkNotAtHand>> {
        let m = self.open_manifest(id, manifest)?;
        if let Some(c) = &self.crypto
            && c.is_domain_sealed(m.domain_id)?
        {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for extent in &m.extents {
            let Some(address) = extent.chunk_ref().map(|c| c.address) else {
                continue;
            };
            let place = if self.tier.has_sealed_chunk(address)? {
                if !self.damaged.lock().is_ok_and(|set| set.contains(&address)) {
                    continue;
                }
                ChunkPlace::Damaged
            } else if match &self.remote {
                Some(remote) => remote.catalog().contains_chunk(address)?,
                None => false,
            } {
                ChunkPlace::Remote
            } else {
                ChunkPlace::Nowhere
            };
            out.push(ChunkNotAtHand {
                address,
                bytes: extent.plain_len,
                place,
            });
        }
        Ok(out)
    }

    fn room_of_damaged_packs(&self) -> Result<u64> {
        // Of a pack that was cut off its size says too little.
        let most = |p: &QuarantinedPack| p.byte_len.max(LARGEST_PACK);
        let packs = self.tier.quarantined_packs()?;
        Ok(packs.iter().map(most).fold(0, u64::saturating_add))
    }

    fn remote_bridge(&self) -> Option<Arc<RemoteBridge>> {
        self.remote.clone()
    }

    fn key_context(&self) -> Option<&Arc<DatasetCrypto>> {
        self.crypto.as_ref()
    }

    fn dataset_id(&self) -> Option<DatasetId> {
        Some(self.dataset_id)
    }

    fn purge_remote(&self) -> Result<usize> {
        let Some(remote) = &self.remote else {
            return Ok(0);
        };
        remote.purge_dataset(self.dataset_id)
    }

    fn purge_local(&self) -> Result<(usize, u64)> {
        let res = self.tier.purge_all()?;
        let mut st = self.lock()?;
        st.committed.clear();
        st.staged.clear();
        st.removed.clear();
        st.manifest_updates.clear();
        st.staged_bytes = 0;
        st.unreadable = Unreadable::default();
        self.publish_unreadable(&st);
        Ok(res)
    }

    fn forget(&self, files: &BTreeSet<InodeId>) -> Result<()> {
        let mut st = self.lock()?;
        for id in files {
            st.drop_staged(*id);
            st.committed.remove(id);
            st.removed.remove(id);
            st.manifest_updates.remove(id);
            // Its rows are gone for good, so it no longer keeps garbage collection from its work.
            st.unreadable.manifests.remove(id);
            st.unreadable.stored_manifests.remove(id);
        }
        self.publish_unreadable(&st);
        Ok(())
    }

    fn punch_hole(&self, id: InodeId, off: u64, len: u64, mode: ApplyMode) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        if off.checked_add(len).is_none_or(|e| e > self.max_file_size) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "punch_hole range exceeds max_file_size",
            ));
        }
        let mut st = self.lock()?;
        Self::writable(&st)?;
        Self::ensure_live(&mut st, id, mode)?;
        st.staged
            .entry(id)
            .or_default()
            .push(PendingEdit::PunchHole { offset: off, len });
        Ok(())
    }

    fn allocated_ranges(&self, id: InodeId) -> Result<Vec<(u64, u64)>> {
        let (base_opt, edits) = {
            let st = self.lock()?;
            if Self::is_unknown(&st, id) {
                return Err(Self::unknown_manifest());
            }
            if !Self::is_live(&st, id) {
                return Err(Error::new(ErrorKind::NotFound, "object inode not found"));
            }
            (st.committed.get(&id).cloned(), st.staged.get(&id).cloned())
        };
        let mut segs: Vec<(u64, u64)> = Vec::new();
        if let Some(m) = base_opt {
            for ext in &m.extents {
                if ext.chunk_ref().is_some() {
                    let start = ext.file_offset;
                    let end = start.saturating_add(u64::from(ext.plain_len));
                    if end > start {
                        segs.push((start, end));
                    }
                }
            }
        }
        if let Some(edits) = edits {
            for e in edits {
                match e {
                    PendingEdit::CreateEmpty { .. } => segs.clear(),
                    PendingEdit::Truncate { size } => {
                        segs.retain_mut(|(s, e)| {
                            if *s >= size {
                                false
                            } else {
                                *e = (*e).min(size);
                                true
                            }
                        });
                    }
                    PendingEdit::Write { offset, bytes } => {
                        if !bytes.is_empty() {
                            segs.push((offset, offset.saturating_add(bytes.len() as u64)));
                        }
                    }
                    PendingEdit::PunchHole { offset, len } => {
                        let p_end = offset.saturating_add(len);
                        let mut next = Vec::with_capacity(segs.len());
                        for (s, e) in segs {
                            if e <= offset || s >= p_end {
                                next.push((s, e));
                            } else {
                                if s < offset {
                                    next.push((s, offset));
                                }
                                if e > p_end {
                                    next.push((p_end, e));
                                }
                            }
                        }
                        segs = next;
                    }
                }
            }
        }
        segs.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (s, e) in segs {
            if let Some(last) = out.last_mut()
                && s <= last.0.saturating_add(last.1)
            {
                let new_end = last.0.saturating_add(last.1).max(e);
                last.1 = new_end.saturating_sub(last.0);
            } else {
                out.push((s, e.saturating_sub(s)));
            }
        }
        Ok(out)
    }

    fn inode_chunk_addresses(
        &self,
        id: InodeId,
    ) -> Result<BTreeSet<nerofs_core::id::ChunkAddress>> {
        let st = self.lock()?;
        Ok(st
            .committed
            .get(&id)
            .into_iter()
            .flat_map(|m| chunk_addresses(m))
            .collect())
    }

    fn manifest_chunk_addresses(
        &self,
        id: InodeId,
        manifest: &[u8],
    ) -> Result<BTreeSet<nerofs_core::id::ChunkAddress>> {
        Ok(chunk_addresses(&self.open_manifest(id, manifest)?).collect())
    }

    fn is_same_content(&self, id: InodeId, a: &[u8], b: &[u8]) -> Result<bool> {
        // Sealing the same bytes again gives another address, and the same tag.
        let pieces = |m: Manifest| -> Vec<_> {
            let piece = |e: &Extent| {
                let start = match e.kind {
                    ExtentKind::Slice { chunk_offset, .. } => chunk_offset,
                    _ => 0,
                };
                let tag = e.chunk_ref().map(|c| (c.tag, start));
                (e.file_offset, e.plain_len, tag)
            };
            m.extents.iter().map(piece).collect()
        };
        Ok(pieces(self.open_manifest(id, a)?) == pieces(self.open_manifest(id, b)?))
    }

    fn unsaved_files(&self) -> Result<BTreeSet<InodeId>> {
        Ok(self.lock()?.staged.keys().copied().collect())
    }

    fn read_manifest(&self, id: InodeId, manifest: &[u8], off: u64, len: usize) -> Result<Vec<u8>> {
        self.read_manifest_slice(&self.open_manifest(id, manifest)?, off, len)
    }

    fn manifest_ranges(&self, id: InodeId, manifest: &[u8]) -> Result<Vec<(u64, u64)>> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for extent in self.open_manifest(id, manifest)?.extents {
            let (start, len) = (extent.file_offset, u64::from(extent.plain_len));
            if extent.chunk_ref().is_none() || len == 0 {
                continue;
            }
            match ranges.last_mut() {
                Some((from, before)) if *from + *before == start => *before += len,
                _ => ranges.push((start, len)),
            }
        }
        Ok(ranges)
    }

    fn create_empty(&self, id: InodeId, domain: DomainId) -> Result<()> {
        let mut st = self.lock()?;
        Self::writable(&st)?;
        st.removed.remove(&id);
        let old = st.staged.insert(
            id,
            vec![PendingEdit::CreateEmpty {
                domain: Some(domain),
            }],
        );
        if let Some(edits) = old {
            let freed: u64 = edits
                .iter()
                .map(|e| match e {
                    PendingEdit::Write { bytes, .. } => bytes.len() as u64,
                    PendingEdit::CreateEmpty { .. }
                    | PendingEdit::Truncate { .. }
                    | PendingEdit::PunchHole { .. } => 0,
                })
                .sum();
            st.staged_bytes = st.staged_bytes.saturating_sub(freed);
        }
        Ok(())
    }

    fn write_at(&self, id: InodeId, off: u64, bytes: &[u8], mode: ApplyMode) -> Result<()> {
        let end = off
            .checked_add(bytes.len() as u64)
            .filter(|&e| e <= self.max_file_size)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "object write exceeds max_file_size",
                )
            })?;
        let _ = end;
        let mut st = self.lock()?;
        Self::writable(&st)?;
        Self::ensure_live(&mut st, id, mode)?;
        // The tier's configured limit was checked before the write was acknowledged (`edit_cost`).
        st.staged_bytes = st.staged_bytes.saturating_add(bytes.len() as u64);
        st.staged.entry(id).or_default().push(PendingEdit::Write {
            offset: off,
            bytes: bytes.into(),
        });
        Ok(())
    }

    fn truncate(&self, id: InodeId, size: u64, mode: ApplyMode) -> Result<()> {
        if size > self.max_file_size {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "object truncate exceeds max_file_size",
            ));
        }
        let mut st = self.lock()?;
        Self::writable(&st)?;
        Self::ensure_live(&mut st, id, mode)?;
        st.staged
            .entry(id)
            .or_default()
            .push(PendingEdit::Truncate { size });
        Ok(())
    }

    fn remove(&self, id: InodeId, mode: ApplyMode) -> Result<()> {
        let mut st = self.lock()?;
        Self::writable(&st)?;
        if !Self::is_live(&st, id) && !Self::is_unknown(&st, id) {
            return match mode {
                ApplyMode::Steady => Err(Error::new(
                    ErrorKind::Corrupt,
                    "object data missing for live inode on remove",
                )),
                ApplyMode::Recovery => Ok(()),
            };
        }
        st.drop_staged(id);
        st.removed.insert(id);
        Ok(())
    }

    fn read_at(&self, id: InodeId, off: u64, len: usize) -> Result<Vec<u8>> {
        if len > MAX_IO {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "read length exceeds MAX_IO",
            ));
        }
        // The chunks are read without the lock. If the file has changed since, a collection may have
        // removed the ones it had: the new state is read then.
        let mut attempts = 0;
        loop {
            let (base, edits) = {
                let st = self.lock()?;
                if Self::is_unknown(&st, id) {
                    return Err(Self::unknown_manifest());
                }
                if !Self::is_live(&st, id) {
                    return Err(Error::new(ErrorKind::NotFound, "object inode not found"));
                }
                (st.committed.get(&id).cloned(), st.staged.get(&id).cloned())
            };
            attempts += 1;
            match self.read_from(base.as_deref(), edits.as_deref(), off, len) {
                Err(e)
                    if attempts < MAX_OVERTAKEN_READS
                        && matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::NotFound)
                        && !same(self.lock()?.committed.get(&id), base.as_ref()) => {}
                other => return other,
            }
        }
    }

    fn size(&self, id: InodeId) -> Result<Option<u64>> {
        let st = self.lock()?;
        if Self::is_unknown(&st, id) {
            return Err(Self::unknown_manifest());
        }
        Ok(Self::logical_size(&st, id))
    }

    fn sync_dirty(&self) -> Result<()> {
        self.sync_dirty_beside(&|| Ok(0))
    }

    fn sync_dirty_beside(&self, promised: &ReservedBytes<'_>) -> Result<()> {
        let (dirty_inodes, removed_inodes, base_manifests, unwanted) = {
            let st = self.lock()?;
            Self::writable(&st)?;
            if st.staged.is_empty() && st.removed.is_empty() && st.unwanted.is_none() {
                return Ok(());
            }
            let mut dirty: Vec<(InodeId, Vec<PendingEdit>)> = st
                .staged
                .iter()
                .map(|(&id, ops)| (id, ops.clone()))
                .collect();
            let unwanted = st.unwanted.clone();
            // After the edits, with what these leave.
            for id in unwanted.iter().flat_map(|u| &u.files) {
                if st.committed.contains_key(id)
                    && !st.staged.contains_key(id)
                    && !st.removed.contains(id)
                {
                    dirty.push((*id, Vec::new()));
                }
            }
            let removed: Vec<InodeId> = st.removed.iter().copied().collect();
            let bases: BTreeMap<InodeId, Arc<Manifest>> = dirty
                .iter()
                .filter_map(|(id, _)| st.committed.get(id).cloned().map(|m| (*id, m)))
                .collect();
            (dirty, removed, bases, unwanted)
        };

        // Carve pass (Q2-30): re-chunk and seal fresh NFCE envelopes before updating manifests.
        // Pin all newly produced chunk addresses until manifests are committed (`WP-2.2b`).
        let mut new_manifests: Vec<(InodeId, Arc<Manifest>, Vec<u8>)> =
            Vec::with_capacity(dirty_inodes.len());
        let mut carved_addrs = BTreeSet::new();
        let mut pin_guards: Vec<CarveHoldGuard> = Vec::new();
        let mut staged_res: Result<()> = Ok(());
        let pass = CarvePass::new(self, promised, dirty_inodes.iter().flat_map(|(_, e)| e))
            .giving_up(unwanted);
        for (ino, edits) in &dirty_inodes {
            if self.crypto.is_some()
                && !base_manifests.contains_key(ino)
                && matches!(
                    edits.first(),
                    Some(PendingEdit::CreateEmpty { domain: None })
                )
            {
                // A replayed record found no file, and no later record created or removed it. The
                // manifest is lost and so is the domain: no key may be guessed for these bytes.
                staged_res = Err(Error::new(
                    ErrorKind::Corrupt,
                    format!("manifest missing for live file {ino} of an encrypted dataset"),
                ));
                break;
            }
            let base = base_manifests.get(ino).cloned().unwrap_or_else(|| {
                Arc::new(Manifest::empty(
                    *ino,
                    Generation::INITIAL,
                    self.default_domain(),
                    self.policy.id(),
                ))
            });
            let m = match self.carve_file(&base, edits, &pass, &mut pin_guards) {
                Ok(m) => m,
                // The key was destroyed since the file was chosen. It can stay as it is.
                Err(e) if edits.is_empty() && e.kind() == ErrorKind::PermissionDenied => continue,
                Err(e) => {
                    staged_res = Err(e);
                    break;
                }
            };
            if edits.is_empty() && m.extents == base.extents {
                continue;
            }
            for ext in &m.extents {
                if let Some(ChunkRef { address, .. }) = ext.chunk_ref() {
                    carved_addrs.insert(address);
                }
            }
            let encoded = match self.encode_manifest_for_kv(*ino, &m) {
                Ok(b) => b,
                Err(e) => {
                    staged_res = Err(e);
                    break;
                }
            };
            new_manifests.push((*ino, Arc::new(m), encoded));
        }
        // Keep per-chunk guards alive until `st.committed` is updated below (G2 Important #3).
        let _carve_guard = self.holds.pin_carve_chunks(carved_addrs);
        let _per_chunk_guards = pin_guards;

        if let Err(e) = staged_res {
            let mut st = self.lock()?;
            st.failed = true;
            return Err(e);
        }

        // INV-5: packs are written and durably fsynced BEFORE manifests are exposed for commit.
        if let Err(e) = self.tier.sync() {
            let mut st = self.lock()?;
            st.failed = true;
            return Err(e);
        }

        let mut st = self.lock()?;
        for ino in removed_inodes {
            st.committed.remove(&ino);
            st.removed.remove(&ino);
            st.unreadable.manifests.remove(&ino);
            st.unreadable.stored_manifests.remove(&ino);
            st.manifest_updates.insert(ino, None);
        }
        for (ino, m, encoded) in new_manifests {
            st.committed.insert(ino, m);
            st.unreadable.manifests.remove(&ino);
            st.unreadable.stored_manifests.remove(&ino);
            st.manifest_updates.insert(ino, Some(encoded));
        }
        st.staged.clear();
        st.staged_bytes = 0;
        st.unwanted = None;
        self.any_unwanted.store(false, Ordering::SeqCst);
        self.publish_unreadable(&st);
        Ok(())
    }

    fn host_room(&self) -> Result<Option<HostRoom>> {
        self.tier.host_room()
    }

    fn unwritten_bytes(&self) -> Result<u64> {
        // In this order: what is announced goes to the open pack.
        let announced = self.announced.load(Ordering::SeqCst);
        Ok(announced.saturating_add(self.tier.unwritten_bytes()?))
    }

    fn rewrites_chunks(&self) -> bool {
        true
    }

    fn collection_room(&self) -> Result<u64> {
        let total = self.tier.host_room()?.map_or(u64::MAX, |h| h.total_bytes);
        let total = self.tier.capacity_bytes().min(total);
        let pack = MIN_COLLECTION_ROOM.min(total / CARVE_RESERVE_PART);
        Ok((total / COLLECTION_ROOM_PART).clamp(pack, MAX_COLLECTION_ROOM))
    }

    fn has_chunks_to_give_up(&self) -> bool {
        self.any_unwanted.load(Ordering::SeqCst)
    }

    fn choose_packs_to_empty(
        &self,
        live: &BTreeSet<ChunkAddress>,
        kept: &BTreeSet<ChunkAddress>,
        pinned: &BTreeSet<u64>,
        promised: &ReservedBytes<'_>,
    ) -> Result<BTreeSet<u64>> {
        let pass = CarvePass::new(self, promised, std::iter::empty());
        let free = pass.tier_free().min(pass.host_free());
        let enough = carve::Chunks::reserve(&pass).min(MAX_EMPTY_BELOW);
        if free.saturating_sub(pass.collection) >= enough {
            return Ok(BTreeSet::new());
        }
        let manifests: Vec<(InodeId, Arc<Manifest>)> = {
            let st = self.lock()?;
            let all = st.committed.iter();
            all.map(|(id, m)| (*id, Arc::clone(m))).collect()
        };
        let mut partly = cost_of_partly_used(&manifests);
        // Files that cannot be written: too many pieces, or their domain is being erased.
        for (_, m) in &manifests {
            let no_key = self
                .crypto
                .as_ref()
                .is_some_and(|c| c.write_epoch(m.domain_id).is_err());
            if m.extents.len() >= MAX_EDITABLE_EXTENTS / 2 || no_key {
                for c in m.extents.iter().filter_map(|e| e.chunk_ref()) {
                    partly.remove(&c.address);
                }
            }
        }
        partly.retain(|address, cost| {
            let len = self.usable_len(*address);
            !kept.contains(address) && len.is_some_and(|len| carve::may_go(*cost, len))
        });
        // What it takes to empty each pack: the rest of these chunks, and a copy of the others. Those that
        // gain most for it go first.
        let mut packs: Vec<(u64, u64, LocalPackSummary)> = Vec::new();
        for pack in self.tier.pack_summaries()? {
            if pinned.contains(&pack.pack_id) {
                continue;
            }
            let in_use = || pack.chunks.iter().filter(|(a, _)| live.contains(a));
            // A pack with a damaged chunk is never copied.
            if in_use().any(|(a, _)| self.usable_len(*a).is_none()) {
                continue;
            }
            let cost = in_use()
                .map(|(a, len)| partly.get(a).copied().unwrap_or(u64::from(*len)))
                .fold(0, u64::saturating_add);
            if cost < pack.byte_len - pack.byte_len / 8 {
                packs.push((cost.saturating_mul(1024) / pack.byte_len, cost, pack));
            }
        }
        packs.sort_unstable_by_key(|(part, cost, pack)| (*part, *cost, pack.pack_id));
        let mut room = pass.room_to_empty();
        let mut chosen = BTreeSet::new();
        let mut unwanted = Unwanted::default();
        for (_, cost, pack) in packs {
            if cost > room {
                continue;
            }
            room -= cost;
            chosen.insert(pack.pack_id);
            let addresses = pack.chunks.iter().map(|(a, _)| *a);
            unwanted
                .chunks
                .extend(addresses.filter(|a| partly.contains_key(a)));
        }
        for (id, m) in &manifests {
            let mut chunks = m.extents.iter().filter_map(|e| e.chunk_ref());
            if chunks.any(|c| unwanted.chunks.contains(&c.address)) {
                unwanted.files.insert(*id);
            }
        }
        let any = !unwanted.chunks.is_empty();
        let mut st = self.lock()?;
        st.unwanted = any.then(|| Arc::new(unwanted));
        self.any_unwanted.store(any, Ordering::SeqCst);
        Ok(chosen)
    }

    fn chunk_list_room(&self, id: InodeId, size: u64) -> Result<u64> {
        let extents = {
            let st = self.lock()?;
            let list = st.committed.get(&id);
            list.map_or(0, |m| m.extents.partition_point(|e| e.file_offset < size))
        };
        let bytes = (extents as u64).saturating_mul(MAX_EXTENT_LEN as u64);
        Ok(manifest_room(
            bytes.saturating_add(MANIFEST_HEADER_LEN as u64),
        ))
    }

    fn hole_list_room(&self, len: u64) -> u64 {
        manifest_room((len / u64::from(u32::MAX)).saturating_mul(HOLE_EXTENT_LEN as u64))
    }

    /// Only the new bytes have to be stored: the rest of a chunk that an edit cuts stays where it is,
    /// and what a checkpoint writes beyond that has to fit into the free space ([`carve`]).
    fn edit_cost(&self, payload: u64) -> u64 {
        if payload == 0 {
            // It can cut a write of the same checkpoint in two.
            return 2 * CHUNK_FRAMING;
        }
        let min_chunk = self
            .policy
            .bounds()
            .map_or(self.policy.max_chunk(), |b| b.0) as u64;
        // The last chunk before a window's end and that of the edit may be below the minimum.
        let chunks = 2 * (payload / min_chunk.min(carve::MIN_WINDOW)) + 3;
        payload.saturating_add(chunks.saturating_mul(CHUNK_FRAMING))
    }

    fn space(&self) -> Result<DataSpace> {
        let total = self.tier.capacity_bytes();
        let used = self
            .tier
            .used_bytes()?
            .saturating_add(self.lock()?.staged_bytes);
        let mut free = total.saturating_sub(used);
        // The host file system may have less room than the configured limit.
        if let Some(host) = self.tier.host_room()? {
            free = free.min(host.avail_bytes);
        }
        let files = self.lock()?.committed.len() as u64;
        Ok(DataSpace {
            total_bytes: total,
            free_bytes: free,
            avail_bytes: free,
            total_files: REPORTED_FILE_SLOTS,
            free_files: REPORTED_FILE_SLOTS.saturating_sub(files),
            avail_files: REPORTED_FILE_SLOTS.saturating_sub(files),
        })
    }
}

/// Every chunk address a manifest refers to, slices of damaged chunks included.
fn chunk_addresses(m: &Manifest) -> impl Iterator<Item = nerofs_core::id::ChunkAddress> + '_ {
    m.extents
        .iter()
        .filter_map(|ext| ext.chunk_ref().map(|c| c.address))
}

fn drained_to_meta(p: DrainedPack) -> RemotePackMeta {
    RemotePackMeta {
        pack_id: p.pack_id,
        pack_len: p.pack_len,
        pack_hash: p.pack_hash,
        etag: p.etag,
        chunks: p
            .chunks
            .into_iter()
            .map(|(address, offset, length)| RemoteChunkSpan {
                address,
                offset,
                length,
            })
            .collect(),
    }
}

fn meta_to_drained(p: RemotePackMeta) -> DrainedPack {
    DrainedPack {
        pack_id: p.pack_id,
        pack_len: p.pack_len,
        pack_hash: p.pack_hash,
        etag: p.etag,
        chunks: p
            .chunks
            .into_iter()
            .map(|c| (c.address, c.offset, c.length))
            .collect(),
    }
}
