// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Size-bounded local pack tier (`LocalTier`, `PackBackend`, `FsPackBackend`, `SimObject`).
//!
//! `SimObject` implements the strict `B-P2-10` crash model (per-process `process_dirty` set cleared
//! on both `ProcessKill` and `PowerLoss`) and `T-K1` raw corruption-injection hooks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "test-util"))]
use std::sync::Arc;
use std::sync::{Mutex, MutexGuard};

use nerofs_core::crypto::{chunk_address, ct_eq};
use nerofs_core::id::{ChunkAddress, DatasetId};
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};

use super::pack::{
    PACK_ENTRY_LEN, PACK_FOOTER_LEN, PACK_HEADER_LEN, PackBuilder, PackIndex, read_verified_chunk,
    verify_pack_bytes,
};

/// Default target size when auto-sealing a local pack file (16 MiB).
pub const DEFAULT_TARGET_PACK_BYTES: usize = 16 << 20;

/// Storage backend for immutable `NFPK` pack files.
pub trait PackBackend: Send + Sync {
    /// Lists all sealed pack ids currently stored in the backend (sorted ascending).
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn list_packs(&self) -> Result<Vec<u64>>;

    /// Writes a sealed pack file atomically and durably (or stages it until `sync_pack`).
    ///
    /// # Errors
    ///
    /// I/O or `NoSpace` errors.
    fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()>;

    /// Reads an entire pack file.
    ///
    /// # Errors
    ///
    /// `NotFound` or I/O errors.
    fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>>;

    /// Reads a byte range `[offset, offset + len)` from a pack file.
    ///
    /// # Errors
    ///
    /// `NotFound`, `Corrupt` (short read), or I/O errors.
    fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>>;

    /// Removes a pack file.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn remove_pack(&self, pack_id: u64) -> Result<()>;

    /// Makes a previously written pack file durable.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn sync_pack(&self, pack_id: u64) -> Result<()>;

    /// Makes pack creations and removals durable.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn sync_dir(&self) -> Result<()>;

    /// Room on the host file system under the packs; `None` if there is no host.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn host_room(&self) -> Result<Option<HostRoom>> {
        Ok(None)
    }
}

/// Real directory-backed [`PackBackend`] writing `<pack_id:016x>.nfpk` files (zero `unsafe`).
#[derive(Debug, Clone)]
pub struct FsPackBackend {
    root: PathBuf,
}

#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "FsPackBackend is the local pack-file filesystem seam (WP-2.1c); filenames are fixed 16-hex-digit pack ids"
)]
impl FsPackBackend {
    /// Opens (creating if needed) a pack directory.
    ///
    /// # Errors
    ///
    /// I/O errors creating or inspecting the directory.
    pub fn open(root: PathBuf) -> Result<Self> {
        fs::create_dir_all(&root).map_err(|e| map_io("create pack dir", e))?;
        // A crash while a pack was written leaves its temporary file; nothing refers to it.
        for entry in fs::read_dir(&root).map_err(|e| map_io("list pack dir", e))? {
            let entry = entry.map_err(|e| map_io("read pack dir entry", e))?;
            let name = entry.file_name();
            if name
                .to_str()
                .and_then(|n| n.strip_suffix(".tmp"))
                .is_some_and(|n| parse_pack_filename(n).is_some())
            {
                fs::remove_file(entry.path()).map_err(|e| map_io("remove temp pack", e))?;
            }
        }
        Ok(Self { root })
    }

    fn pack_path(&self, pack_id: u64) -> PathBuf {
        self.root.join(format!("{pack_id:016x}.nfpk"))
    }

    fn tmp_path(&self, pack_id: u64) -> PathBuf {
        self.root.join(format!("{pack_id:016x}.nfpk.tmp"))
    }
}

fn map_io(what: &str, e: std::io::Error) -> Error {
    let kind = match e.kind() {
        std::io::ErrorKind::NotFound => ErrorKind::NotFound,
        std::io::ErrorKind::StorageFull => ErrorKind::NoSpace,
        _ => ErrorKind::Io,
    };
    Error::new(kind, format!("{what}: {e}"))
}

/// Suffix of every pack file name.
pub const PACK_SUFFIX: &str = ".nfpk";

fn parse_pack_filename(name: &str) -> Option<u64> {
    let hex = name.strip_suffix(PACK_SUFFIX)?;
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "FsPackBackend directory fsync seam (WP-2.1c)"
)]
fn fsync_dir_path(path: &Path) -> Result<()> {
    let dir = File::open(path).map_err(|e| map_io("open pack dir for sync", e))?;
    dir.sync_all().map_err(|e| map_io("sync pack dir", e))
}

#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "FsPackBackend is the local pack-file filesystem seam (WP-2.1c); filenames are fixed 16-hex-digit pack ids"
)]
impl PackBackend for FsPackBackend {
    fn host_room(&self) -> Result<Option<HostRoom>> {
        let dir = fs::File::open(&self.root).map_err(|e| map_io("open pack dir", e))?;
        crate::native::host_room(&dir).map(Some)
    }

    fn list_packs(&self) -> Result<Vec<u64>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|e| map_io("list pack dir", e))? {
            let entry = entry.map_err(|e| map_io("read pack dir entry", e))?;
            if let Some(name) = entry.file_name().to_str()
                && let Some(id) = parse_pack_filename(name)
            {
                out.push(id);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {
        let tmp = self.tmp_path(pack_id);
        let dst = self.pack_path(pack_id);
        let mut file = File::create(&tmp).map_err(|e| map_io("create temp pack", e))?;
        let written = file
            .write_all(bytes)
            .map_err(|e| map_io("write temp pack", e))
            .and_then(|()| file.sync_data().map_err(|e| map_io("sync temp pack", e)))
            .and_then(|()| fs::rename(&tmp, &dst).map_err(|e| map_io("rename pack", e)));
        if written.is_err() {
            // On a full disk the space matters most now.
            let _ = fs::remove_file(&tmp);
        }
        written
    }

    fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
        fs::read(self.pack_path(pack_id)).map_err(|e| map_io("read pack", e))
    }

    fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut f = File::open(self.pack_path(pack_id)).map_err(|e| map_io("open pack", e))?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| map_io("seek pack", e))?;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                Error::new(ErrorKind::Corrupt, "truncated pack read")
            } else {
                map_io("read pack range", e)
            }
        })?;
        Ok(buf)
    }

    fn remove_pack(&self, pack_id: u64) -> Result<()> {
        fs::remove_file(self.pack_path(pack_id)).map_err(|e| map_io("remove pack", e))
    }

    fn sync_pack(&self, pack_id: u64) -> Result<()> {
        let f = File::open(self.pack_path(pack_id)).map_err(|e| map_io("open pack for sync", e))?;
        f.sync_data().map_err(|e| map_io("sync pack", e))
    }

    fn sync_dir(&self) -> Result<()> {
        fsync_dir_path(&self.root)
    }
}

/// Crash mode for [`SimObject`].
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimObjectCrashMode {
    /// Process dies: page cache survives, per-process dirty set is cleared (`B-P2-10`).
    ProcessKill,
    /// Power loss: unsynced packs/modifications can be lost.
    PowerLoss,
}

#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default)]
struct SimPackState {
    current: BTreeMap<u64, Vec<u8>>,
    durable: BTreeMap<u64, Vec<u8>>,
    /// Packs with un-fsynced file contents (`B-P2-10`: cleared on both kill and power loss).
    data_dirty: BTreeSet<u64>,
    /// Packs whose latest contents were fsynced by `sync_pack` and await `sync_dir`.
    data_synced: BTreeSet<u64>,
    /// Pack ids whose directory entry changed since the last `sync_dir`.
    dir_dirty_packs: BTreeSet<u64>,
    dir_dirty: bool,
    failed: bool,
    fail_write_in: Option<u64>,
    fail_sync_in: Option<u64>,
}

#[cfg(any(test, feature = "test-util"))]
fn tick_fault(slot: &mut Option<u64>) -> bool {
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

/// Deterministic in-memory [`PackBackend`] with strict `B-P2-10` crash semantics and `T-K1`
/// corruption-injection hooks.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone, Default)]
pub struct SimObject {
    state: Arc<Mutex<SimPackState>>,
}

#[cfg(any(test, feature = "test-util"))]
impl SimObject {
    /// Creates an empty simulated pack directory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, SimPackState>> {
        self.state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "SimObject lock poisoned"))
    }

    /// Simulates a process kill or power loss (`B-P2-10`).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn crash(&self, mode: SimObjectCrashMode) -> Result<()> {
        let mut s = self.lock()?;
        s.failed = false;
        s.fail_write_in = None;
        s.fail_sync_in = None;
        s.data_dirty.clear();
        if mode == SimObjectCrashMode::PowerLoss {
            s.data_synced.clear();
            s.dir_dirty_packs.clear();
            s.dir_dirty = false;
            s.current = s.durable.clone();
        }
        // After a kill the kernel still holds unsynced directory entries: a later `sync_dir`, by any
        // process, makes them durable for packs whose contents were synced.
        Ok(())
    }

    /// Power loss after the file system wrote back some of the pending directory changes on its
    /// own: each pack created or removed since the last `sync_dir` keeps or loses its new state
    /// independently. `PowerLoss` alone always loses all of them, which hides an order that relies
    /// on a creation reaching the disk before a later removal.
    ///
    /// A created pack appears only if its contents were synced, as `FsPackBackend` syncs a file
    /// before renaming it into place.
    ///
    /// # Errors
    ///
    /// Lock poison errors; the random source's error.
    pub fn crash_reordered(&self, rng: &mut dyn nerofs_core::rand::Rng) -> Result<()> {
        {
            let mut s = self.lock()?;
            for id in std::mem::take(&mut s.dir_dirty_packs) {
                if rng.next_u64()? % 2 == 0 {
                    continue;
                }
                match s.current.get(&id).cloned() {
                    Some(bytes) if s.data_synced.contains(&id) => {
                        s.durable.insert(id, bytes);
                    }
                    Some(_) => {}
                    None => {
                        s.durable.remove(&id);
                    }
                }
            }
        }
        self.crash(SimObjectCrashMode::PowerLoss)
    }

    /// Fails the `n`-th subsequent write call (`0` = next).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn fail_write_in(&self, n: u64) -> Result<()> {
        self.lock()?.fail_write_in = Some(n);
        Ok(())
    }

    /// Fails the `n`-th subsequent sync call (`0` = next).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn fail_sync_in(&self, n: u64) -> Result<()> {
        self.lock()?.fail_sync_in = Some(n);
        Ok(())
    }

    /// `T-K1` corruption hook: XORs one byte in both current and durable images of `pack_id`.
    ///
    /// # Errors
    ///
    /// `NotFound` or `InvalidArgument` if offset is out of range.
    pub fn corrupt_pack_byte(&self, pack_id: u64, offset: usize, xor_mask: u8) -> Result<()> {
        let mut s = self.lock()?;
        let cur = s
            .current
            .get_mut(&pack_id)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "pack not found"))?;
        let byte = cur
            .get_mut(offset)
            .ok_or_else(|| Error::new(ErrorKind::InvalidArgument, "offset out of range"))?;
        *byte ^= xor_mask;
        if let Some(dur) = s.durable.get_mut(&pack_id)
            && let Some(db) = dur.get_mut(offset)
        {
            *db ^= xor_mask;
        }
        Ok(())
    }

    /// `T-K1` corruption hook: truncates `pack_id` in both current and durable images.
    ///
    /// # Errors
    ///
    /// `NotFound` if pack is absent.
    pub fn truncate_pack(&self, pack_id: u64, new_len: usize) -> Result<()> {
        let mut s = self.lock()?;
        let cur = s
            .current
            .get_mut(&pack_id)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "pack not found"))?;
        cur.truncate(new_len);
        if let Some(dur) = s.durable.get_mut(&pack_id) {
            dur.truncate(new_len);
        }
        Ok(())
    }

    /// `T-K1` corruption hook: deletes `pack_id` outright.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn delete_pack_raw(&self, pack_id: u64) -> Result<()> {
        let mut s = self.lock()?;
        s.current.remove(&pack_id);
        s.durable.remove(&pack_id);
        s.data_dirty.remove(&pack_id);
        s.data_synced.remove(&pack_id);
        s.dir_dirty_packs.remove(&pack_id);
        Ok(())
    }
}

#[cfg(any(test, feature = "test-util"))]
impl PackBackend for SimObject {
    fn list_packs(&self) -> Result<Vec<u64>> {
        let s = self.lock()?;
        Ok(s.current.keys().copied().collect())
    }

    fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {
        let mut s = self.lock()?;
        if s.failed {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "SimObject backend has failed",
            ));
        }
        if tick_fault(&mut s.fail_write_in) {
            s.failed = true;
            return Err(Error::new(ErrorKind::Io, "injected pack write failure"));
        }
        s.current.insert(pack_id, bytes.to_vec());
        s.data_dirty.insert(pack_id);
        s.data_synced.remove(&pack_id);
        s.dir_dirty_packs.insert(pack_id);
        s.dir_dirty = true;
        Ok(())
    }

    fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
        let s = self.lock()?;
        s.current
            .get(&pack_id)
            .cloned()
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "simulated pack missing"))
    }

    fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        let s = self.lock()?;
        let data = s
            .current
            .get(&pack_id)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "simulated pack missing"))?;
        let start = usize::try_from(offset)
            .map_err(|_| Error::new(ErrorKind::Corrupt, "offset overflow"))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| Error::new(ErrorKind::Corrupt, "range overflow"))?;
        data.get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| Error::new(ErrorKind::Corrupt, "truncated pack read"))
    }

    fn remove_pack(&self, pack_id: u64) -> Result<()> {
        let mut s = self.lock()?;
        if s.failed {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "SimObject backend has failed",
            ));
        }
        s.current.remove(&pack_id);
        s.data_dirty.remove(&pack_id);
        s.data_synced.remove(&pack_id);
        s.dir_dirty_packs.insert(pack_id);
        s.dir_dirty = true;
        Ok(())
    }

    fn sync_pack(&self, pack_id: u64) -> Result<()> {
        let mut s = self.lock()?;
        if s.failed {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "SimObject backend has failed",
            ));
        }
        if tick_fault(&mut s.fail_sync_in) {
            s.failed = true;
            return Err(Error::new(ErrorKind::Io, "injected pack sync failure"));
        }
        // B-P2-10: only packs dirtied by this process have their contents flushed by sync_pack.
        if s.data_dirty.remove(&pack_id)
            && let Some(bytes) = s.current.get(&pack_id).cloned()
        {
            s.data_synced.insert(pack_id);
            // If the directory entry is already durable, sync_pack makes the overwritten data durable.
            if s.durable.contains_key(&pack_id) {
                s.durable.insert(pack_id, bytes);
            }
        }
        Ok(())
    }

    fn sync_dir(&self) -> Result<()> {
        let mut s = self.lock()?;
        if s.failed {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "SimObject backend has failed",
            ));
        }
        if tick_fault(&mut s.fail_sync_in) {
            s.failed = true;
            return Err(Error::new(ErrorKind::Io, "injected pack dir sync failure"));
        }
        if s.dir_dirty {
            let dirty_entries = std::mem::take(&mut s.dir_dirty_packs);
            for id in dirty_entries {
                if let Some(bytes) = s.current.get(&id).cloned() {
                    // POSIX parity: sync_dir only publishes pack contents already flushed by sync_pack.
                    if s.data_synced.remove(&id) {
                        s.durable.insert(id, bytes);
                    }
                } else {
                    s.data_synced.remove(&id);
                    s.durable.remove(&id);
                }
            }
            s.dir_dirty = false;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocatedChunk {
    pack_id: u64,
    offset: u64,
    length: u32,
}

/// Where a lookup found a chunk: in memory, or in a sealed pack.
enum Found {
    Pending(Vec<u8>),
    Sealed(LocatedChunk),
}

/// Summary of one sealed local `NFPK` pack exposed to GC and compaction (`WP-2.2b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPackSummary {
    /// Pack id.
    pub pack_id: u64,
    /// Total on-disk byte length of the `NFPK` file.
    pub byte_len: u64,
    /// `(chunk_address, stored_envelope_len)` entries contained in this pack.
    pub chunks: Vec<(ChunkAddress, u32)>,
}

/// What [`LocalTier::stage_compacted_pack`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compaction {
    /// The new pack; `None` if it would not have saved space.
    pub copy: Option<CompactedLocalPack>,
    /// Sources that were left out because a live chunk in them cannot be read.
    pub unreadable: Vec<u64>,
}

/// Receipt for the new pack of a copy-before-delete compaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactedLocalPack {
    /// Newly written and durably synced replacement pack id.
    pub new_pack_id: u64,
    /// Total on-disk byte length of the new pack.
    pub byte_len: u64,
    /// Source pack ids whose live chunks were copied into `new_pack_id`.
    pub source_pack_ids: Vec<u64>,
    /// Number of unique live chunks copied into `new_pack_id`.
    pub live_chunks: usize,
}

#[derive(Debug)]
struct TierState {
    next_pack_id: u64,
    sealed_bytes: u64,
    pack_ids: Vec<u64>,
    pack_sizes: BTreeMap<u64, u64>,
    pack_chunks: BTreeMap<u64, Vec<(ChunkAddress, u64, u32)>>,
    chunks: BTreeMap<ChunkAddress, LocatedChunk>,
    pending: BTreeMap<ChunkAddress, Vec<u8>>,
    pending_bytes: u64,
    failed: bool,
}

/// How far above its own pack ids a tier goes to avoid ids that the store names.
const MAX_SKIPPED_PACK_IDS: u64 = 1 << 32;

/// Size-bounded local pack tier storing `NFCE` chunks inside immutable `NFPK` pack files.
#[derive(Debug)]
pub struct LocalTier<B: PackBackend> {
    backend: B,
    dataset_id: DatasetId,
    max_bytes: u64,
    target_pack_bytes: usize,
    state: Mutex<TierState>,
}

impl<B: PackBackend> LocalTier<B> {
    /// Opens a local tier over `backend`, verifying every sealed pack header, footer, and index.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] or [`ErrorKind::UnsupportedFormat`] if any sealed pack fails
    /// validation.
    pub fn open(
        backend: B,
        dataset_id: DatasetId,
        max_bytes: u64,
        target_pack_bytes: usize,
    ) -> Result<Self> {
        // A kill between a pack's rename and its directory sync leaves a pack that reads fine but
        // whose name a power loss can still drop. Everything indexed here can satisfy a later
        // `stage_chunk` without being written again, so make the names durable first (INV-5).
        backend.sync_dir()?;
        let ids = backend.list_packs()?;
        let mut chunks = BTreeMap::new();
        let mut pack_sizes = BTreeMap::new();
        let mut pack_chunks = BTreeMap::new();
        let mut sealed_bytes = 0u64;
        let mut next_pack_id = 1u64;
        for &pid in &ids {
            let bytes = backend.read_pack(pid)?;
            let (_hdr, _ftr, idx): (_, _, PackIndex) = verify_pack_bytes(&bytes, Some(dataset_id))?;
            let blen = bytes.len() as u64;
            sealed_bytes = sealed_bytes.saturating_add(blen);
            pack_sizes.insert(pid, blen);
            let mut summary = Vec::with_capacity(idx.len());
            for (addr, span) in idx {
                summary.push((addr, span.offset, span.length));
                chunks.insert(
                    addr,
                    LocatedChunk {
                        pack_id: pid,
                        offset: span.offset,
                        length: span.length,
                    },
                );
            }
            pack_chunks.insert(pid, summary);
            let next_after = pid
                .checked_add(1)
                .ok_or_else(|| Error::new(ErrorKind::NoSpace, "pack id space exhausted"))?;
            next_pack_id = next_pack_id.max(next_after);
        }
        Ok(Self {
            backend,
            dataset_id,
            max_bytes,
            target_pack_bytes: target_pack_bytes.max(1024),
            state: Mutex::new(TierState {
                next_pack_id,
                sealed_bytes,
                pack_ids: ids,
                pack_sizes,
                pack_chunks,
                chunks,
                pending: BTreeMap::new(),
                pending_bytes: 0,
                failed: false,
            }),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, TierState>> {
        self.state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "LocalTier lock poisoned"))
    }

    /// Makes every later pack id greater than `pack_id`.
    ///
    /// Local and remote packs share one id space. After local packs are lost, ids derived from the
    /// surviving files alone would reuse those of remote packs, and a drain would skip the new
    /// packs as already uploaded (`INV-5`).
    ///
    /// # Errors
    ///
    /// `NoSpace` if the id space is exhausted; lock poison errors.
    pub fn reserve_pack_ids_through(&self, pack_id: u64) -> Result<()> {
        let next = pack_id
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "pack id space exhausted"))?;
        let mut st = self.lock()?;
        st.next_pack_id = st.next_pack_id.max(next);
        Ok(())
    }

    /// Leaves out `used` ids, which objects in the store already have, when later packs are named.
    ///
    /// Object names are not authenticated, so an id far above those of this dataset is ignored: it
    /// would use up the id space.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn skip_pack_ids(&self, used: &[u64]) -> Result<()> {
        let mut st = self.lock()?;
        let limit = st.next_pack_id.saturating_add(MAX_SKIPPED_PACK_IDS);
        let highest = used.iter().copied().filter(|&id| id <= limit).max();
        if let Some(next) = highest.and_then(|id| id.checked_add(1)) {
            st.next_pack_id = st.next_pack_id.max(next);
        }
        Ok(())
    }

    /// Room on the host file system under the packs; see [`PackBackend::host_room`].
    ///
    /// # Errors
    ///
    /// I/O errors.
    pub fn host_room(&self) -> Result<Option<HostRoom>> {
        self.backend.host_room()
    }

    /// As [`Self::stage_chunk`] for a chunk of data that was already acknowledged: `max_bytes` is
    /// not enforced. That limit is checked before the acknowledgement; refusing afterwards could
    /// only fail the dataset, and again at every open.
    ///
    /// # Errors
    ///
    /// As [`Self::stage_chunk`], except `NoSpace` for the configured limit.
    pub fn stage_acknowledged_chunk(&self, envelope: Vec<u8>) -> Result<ChunkAddress> {
        self.stage(envelope, u64::MAX)
    }

    /// Stages one `NFCE` envelope into the pending pack buffer, enforcing `max_bytes`.
    ///
    /// Returns [`ErrorKind::NoSpace`] when the bounded local tier is full (never drops).
    /// An envelope already sealed here is stored once, but only after the sealed copy verified: a
    /// damaged copy is superseded by the new one instead of standing in for it (`INV-6`).
    ///
    /// # Errors
    ///
    /// `ReadOnly` if failed (`INV-2`); `NoSpace` if over capacity; `InvalidArgument` if empty.
    pub fn stage_chunk(&self, envelope: Vec<u8>) -> Result<ChunkAddress> {
        self.stage(envelope, self.max_bytes)
    }

    fn stage(&self, envelope: Vec<u8>, max_bytes: u64) -> Result<ChunkAddress> {
        if envelope.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "cannot stage empty chunk envelope",
            ));
        }
        let addr = chunk_address(&envelope);
        let mut st = self.lock()?;
        if st.failed {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "local tier has failed (INV-2)",
            ));
        }
        if st.pending.contains_key(&addr) {
            return Ok(addr);
        }
        if let Some(&loc) = st.chunks.get(&addr)
            && self.read_located(loc, addr).is_ok()
        {
            return Ok(addr);
        }
        let framing = (PACK_HEADER_LEN + PACK_FOOTER_LEN + 4) as u64;
        let next_entries = (st.pending.len() as u64)
            .saturating_add(1)
            .saturating_mul(PACK_ENTRY_LEN as u64);
        let projected = st
            .sealed_bytes
            .saturating_add(framing)
            .saturating_add(next_entries)
            .saturating_add(st.pending_bytes)
            .saturating_add(envelope.len() as u64);
        if projected > max_bytes {
            return Err(Error::new(
                ErrorKind::NoSpace,
                "local object tier is full; cannot accept chunk",
            ));
        }
        st.pending_bytes = st.pending_bytes.saturating_add(envelope.len() as u64);
        st.pending.insert(addr, envelope);
        let should_flush = st.pending_bytes >= self.target_pack_bytes as u64;
        if should_flush {
            self.flush_locked(&mut st)?;
        }
        Ok(addr)
    }

    /// Flushes all pending chunks into an immutable sealed `NFPK` pack and makes it durable.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if failed (`INV-2`); backend I/O errors (which trip the sticky latch).
    pub fn sync(&self) -> Result<()> {
        let mut st = self.lock()?;
        if st.failed {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "local tier has failed (INV-2)",
            ));
        }
        self.flush_locked(&mut st)
    }

    fn flush_locked(&self, st: &mut TierState) -> Result<()> {
        if st.pending.is_empty() {
            return Ok(());
        }
        let pack_id = st.next_pack_id;
        let next_pack_id = match pack_id.checked_add(1) {
            Some(n) => n,
            None => {
                st.failed = true;
                return Err(Error::new(ErrorKind::NoSpace, "pack id space exhausted"));
            }
        };
        let mut builder = PackBuilder::new(self.dataset_id, pack_id);
        for env in st.pending.values() {
            if let Err(e) = builder.push(env) {
                st.failed = true;
                return Err(e);
            }
        }
        let (bytes, idx) = match builder.finish() {
            Ok(pair) => pair,
            Err(e) => {
                st.failed = true;
                return Err(e);
            }
        };
        if let Err(e) = self
            .backend
            .write_pack(pack_id, &bytes)
            .and_then(|()| self.backend.sync_pack(pack_id))
            .and_then(|()| self.backend.sync_dir())
        {
            st.failed = true;
            return Err(e);
        }
        let blen = bytes.len() as u64;
        st.sealed_bytes = st.sealed_bytes.saturating_add(blen);
        st.pack_ids.push(pack_id);
        st.pack_sizes.insert(pack_id, blen);
        let mut summary = Vec::with_capacity(idx.len());
        st.next_pack_id = next_pack_id;
        for (addr, span) in idx {
            summary.push((addr, span.offset, span.length));
            st.chunks.insert(
                addr,
                LocatedChunk {
                    pack_id,
                    offset: span.offset,
                    length: span.length,
                },
            );
        }
        st.pack_chunks.insert(pack_id, summary);
        st.pending.clear();
        st.pending_bytes = 0;
        Ok(())
    }

    /// Reads one chunk envelope and verifies `BLAKE3(envelope) == address` (`INV-6`).
    ///
    /// # Errors
    ///
    /// `Corrupt` if missing from tier after being referenced, truncated, or failing BLAKE3 check.
    pub fn get_chunk(&self, address: ChunkAddress) -> Result<Vec<u8>> {
        self.get_chunk_if_present(address)?.ok_or_else(|| {
            Error::new(
                ErrorKind::Corrupt,
                "referenced chunk missing from local tier (INV-3/INV-6)",
            )
        })
    }

    /// Reads one chunk envelope if present in the local tier, verifying `BLAKE3(envelope) == address`
    /// (`INV-6`). Returns `Ok(None)` when absent so a remote tier can serve it instead.
    ///
    /// # Errors
    ///
    /// `Corrupt` if present locally but truncated, missing its pack, or failing BLAKE3 check.
    pub fn get_chunk_if_present(&self, address: ChunkAddress) -> Result<Option<Vec<u8>>> {
        let mut failed: Option<(LocatedChunk, Error)> = None;
        loop {
            let Some(loc) = self.locate(address, failed.take())? else {
                return Ok(None);
            };
            match loc {
                Found::Pending(env) => return Ok(Some(env)),
                // The pack is read without the lock, so compaction may move the chunk and remove
                // the pack meanwhile. Only a failure at a place the index still names is damage.
                Found::Sealed(loc) => match self.read_located(loc, address) {
                    Ok(env) => return Ok(Some(env)),
                    Err(e) => failed = Some((loc, e)),
                },
            }
        }
    }

    /// Looks `address` up. If the index still names the place where the last read failed, that
    /// failure is returned.
    fn locate(
        &self,
        address: ChunkAddress,
        failed: Option<(LocatedChunk, Error)>,
    ) -> Result<Option<Found>> {
        let st = self.lock()?;
        if let Some(env) = st.pending.get(&address) {
            let got = chunk_address(env);
            if !ct_eq(got.as_bytes(), address.as_bytes()) {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "pending chunk envelope digest mismatch (INV-6)",
                ));
            }
            return Ok(Some(Found::Pending(env.clone())));
        }
        let Some(&loc) = st.chunks.get(&address) else {
            return Ok(None);
        };
        match failed {
            Some((at, e)) if at == loc => Err(if e.kind() == ErrorKind::NotFound {
                Error::new(
                    ErrorKind::Corrupt,
                    "pack file backing referenced chunk disappeared",
                )
            } else {
                e
            }),
            _ => Ok(Some(Found::Sealed(loc))),
        }
    }

    /// Reads one sealed envelope and verifies `BLAKE3(envelope) == address` (`INV-6`). `NotFound`
    /// if the pack file is not there.
    fn read_located(&self, loc: LocatedChunk, address: ChunkAddress) -> Result<Vec<u8>> {
        let len = usize::try_from(loc.length)
            .map_err(|_| Error::new(ErrorKind::Corrupt, "chunk length overflows usize"))?;
        let env = self.backend.read_pack_range(loc.pack_id, loc.offset, len)?;
        let got = chunk_address(&env);
        if !ct_eq(got.as_bytes(), address.as_bytes()) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "chunk envelope BLAKE3 digest mismatch on read (INV-6)",
            ));
        }
        Ok(env)
    }

    /// Returns whether `address` is indexed in this local tier (pending or sealed).
    #[must_use]
    pub fn has_chunk(&self, address: ChunkAddress) -> bool {
        self.state
            .lock()
            .is_ok_and(|st| st.pending.contains_key(&address) || st.chunks.contains_key(&address))
    }

    /// Reads the raw `NFPK` bytes of one sealed pack (for remote draining).
    ///
    /// # Errors
    ///
    /// `NotFound` or backend I/O errors.
    pub fn read_raw_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
        self.backend.read_pack(pack_id)
    }

    /// Reads a chunk directly via full pack verification (used by scrub/smoke tests).
    ///
    /// # Errors
    ///
    /// As [`verify_pack_bytes`] and [`read_verified_chunk`].
    pub fn get_chunk_full_verify(&self, pack_id: u64, address: ChunkAddress) -> Result<Vec<u8>> {
        let bytes = self.backend.read_pack(pack_id)?;
        let (_h, _f, idx) = verify_pack_bytes(&bytes, Some(self.dataset_id))?;
        read_verified_chunk(&bytes, &idx, address)
    }

    /// Total sealed bytes plus projected bytes of the pending pack (including framing and index).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn used_bytes(&self) -> Result<u64> {
        let st = self.lock()?;
        if st.pending.is_empty() {
            return Ok(st.sealed_bytes);
        }
        let framing = (PACK_HEADER_LEN + PACK_FOOTER_LEN + 4) as u64;
        let entries = (st.pending.len() as u64).saturating_mul(PACK_ENTRY_LEN as u64);
        Ok(st
            .sealed_bytes
            .saturating_add(framing)
            .saturating_add(entries)
            .saturating_add(st.pending_bytes))
    }

    /// Configured capacity cap in bytes.
    #[must_use]
    pub const fn capacity_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Current list of sealed pack ids.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn pack_ids(&self) -> Result<Vec<u64>> {
        Ok(self.lock()?.pack_ids.clone())
    }

    /// Returns per-pack size and chunk membership summaries for GC and compaction (`WP-2.2b`).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn pack_summaries(&self) -> Result<Vec<LocalPackSummary>> {
        let st = self.lock()?;
        Ok(st
            .pack_ids
            .iter()
            .map(|&pid| LocalPackSummary {
                pack_id: pid,
                byte_len: st.pack_sizes.get(&pid).copied().unwrap_or(0),
                chunks: st
                    .pack_chunks
                    .get(&pid)
                    .map(|v| v.iter().map(|&(a, _off, l)| (a, l)).collect())
                    .unwrap_or_default(),
            })
            .collect())
    }

    /// Packs outside `keep` whose chunks in `live` all have a verified copy in a pack that stays,
    /// each with its chunks that have none. A crash during compaction leaves such packs.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn spare_packs(
        &self,
        keep: &BTreeSet<u64>,
        live: &BTreeSet<ChunkAddress>,
    ) -> Result<Vec<(u64, BTreeSet<ChunkAddress>)>> {
        let packs = {
            let st = self.lock()?;
            let entries: usize = st.pack_chunks.values().map(Vec::len).sum();
            if entries <= st.chunks.len() {
                return Ok(Vec::new());
            }
            st.pack_chunks.clone()
        };
        let mut copies: BTreeMap<ChunkAddress, Vec<LocatedChunk>> = BTreeMap::new();
        for (&pack_id, entries) in &packs {
            for &(addr, offset, length) in entries {
                copies.entry(addr).or_default().push(LocatedChunk {
                    pack_id,
                    offset,
                    length,
                });
            }
        }
        let mut spare = Vec::new();
        for (&pid, entries) in packs.iter().rev() {
            let has_other = |addr: &ChunkAddress| {
                copies
                    .get(addr)
                    .is_some_and(|c| c.iter().any(|l| l.pack_id != pid))
            };
            // Whole dead packs are not the subject here.
            let is_live = |addr: &ChunkAddress| live.contains(addr);
            if keep.contains(&pid)
                || !entries.iter().any(|(a, ..)| is_live(a))
                || !entries.iter().all(|(a, ..)| !is_live(a) || has_other(a))
            {
                continue;
            }
            let verified = |addr: &ChunkAddress| {
                copies.get(addr).is_some_and(|c| {
                    c.iter()
                        .any(|&l| l.pack_id != pid && self.read_located(l, *addr).is_ok())
                })
            };
            // Also of dead chunks: one that is stored again before the pack goes may count on the
            // copy in it.
            let only_here: BTreeSet<ChunkAddress> = entries
                .iter()
                .map(|&(a, ..)| a)
                .filter(|a| !verified(a))
                .collect();
            if only_here.iter().any(is_live) {
                continue;
            }
            spare.push((pid, only_here));
            // It does not count as a copy for the packs that follow.
            for (addr, ..) in entries {
                if let Some(c) = copies.get_mut(addr) {
                    c.retain(|l| l.pack_id != pid);
                }
            }
        }
        Ok(spare)
    }

    /// Copy-before-delete compaction (`WP-2.2b`, `INV-5`, `INV-6`, `INV-7`): copies every unique
    /// chunk from `source_pack_ids` that is in `live_chunks` into a brand-new durably fsynced pack,
    /// temporarily allowing `used_bytes > max_bytes` until [`Self::remove_packs`] deletes the
    /// superseded source packs.
    ///
    /// A source pack listing a live chunk that cannot be read is left out and named in
    /// [`Compaction::unreadable`]: damage in one pack must not stop reclamation.
    ///
    /// There is no copy if zero live chunks remain or if the new pack would not save space.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if failed; backend I/O errors on write. Those do not fail the tier: nothing refers
    /// to the new pack yet.
    pub fn stage_compacted_pack(
        &self,
        source_pack_ids: &[u64],
        live_chunks: &BTreeSet<ChunkAddress>,
    ) -> Result<Compaction> {
        if source_pack_ids.is_empty() {
            return Ok(Compaction::default());
        }
        let mut source_pack_ids = source_pack_ids.to_vec();
        let mut unreadable = Vec::new();
        let (source_bytes, envelopes) = loop {
            let (source_bytes, to_copy) = {
                let st = self.lock()?;
                if st.failed {
                    return Err(Error::new(
                        ErrorKind::ReadOnly,
                        "local tier has failed (INV-2)",
                    ));
                }
                let mut source_bytes = 0u64;
                let mut to_copy: BTreeMap<ChunkAddress, LocatedChunk> = BTreeMap::new();
                for pid in &source_pack_ids {
                    source_bytes =
                        source_bytes.saturating_add(st.pack_sizes.get(pid).copied().unwrap_or(0));
                    for (addr, _off, _len) in st.pack_chunks.get(pid).into_iter().flatten() {
                        if live_chunks.contains(addr) {
                            let loc = st.chunks.get(addr).copied().ok_or_else(|| {
                                Error::new(
                                    ErrorKind::Corrupt,
                                    "live chunk missing from local tier index during compaction (INV-6)",
                                )
                            })?;
                            to_copy.insert(*addr, loc);
                        }
                    }
                }
                (source_bytes, to_copy)
            };
            if to_copy.is_empty() {
                return Ok(Compaction {
                    copy: None,
                    unreadable,
                });
            }
            let mut envelopes = Vec::with_capacity(to_copy.len());
            let mut damaged = BTreeSet::new();
            for (addr, loc) in to_copy {
                match self.read_located(loc, addr) {
                    Ok(env) => envelopes.push(env),
                    Err(_) => {
                        damaged.insert(addr);
                    }
                }
            }
            if damaged.is_empty() {
                break (source_bytes, envelopes);
            }
            let st = self.lock()?;
            source_pack_ids.retain(|pid| {
                let bad = st
                    .pack_chunks
                    .get(pid)
                    .is_some_and(|c| c.iter().any(|(addr, _, _)| damaged.contains(addr)));
                if bad {
                    unreadable.push(*pid);
                }
                !bad
            });
        };

        let new_pack_id = self.take_pack_id()?;
        let (bytes, idx) = self.build_pack(new_pack_id, &envelopes)?;
        let new_len = bytes.len() as u64;
        if new_len >= source_bytes {
            return Ok(Compaction {
                copy: None,
                unreadable,
            });
        }

        let live_count = idx.len();
        self.write_and_index_pack(new_pack_id, &bytes, idx)?;
        Ok(Compaction {
            copy: Some(CompactedLocalPack {
                new_pack_id,
                byte_len: new_len,
                source_pack_ids,
                live_chunks: live_count,
            }),
            unreadable,
        })
    }

    /// Builds a pack from verified envelopes under a freshly reserved id, without storing it.
    ///
    /// For copies that go to the remote tier only. Storing them here would take space that
    /// acknowledged writes already count on, and those could then not be replayed (`INV-1`).
    ///
    /// # Errors
    ///
    /// `ReadOnly` if failed; `NoSpace` if the id space is exhausted.
    pub fn build_detached_pack(&self, envelopes: &[Vec<u8>]) -> Result<(u64, Vec<u8>)> {
        let pack_id = self.take_pack_id()?;
        let (bytes, _) = self.build_pack(pack_id, envelopes)?;
        Ok((pack_id, bytes))
    }

    /// Reserves the next pack id, so that concurrent flushes never collide with it.
    fn take_pack_id(&self) -> Result<u64> {
        let mut st = self.lock()?;
        if st.failed {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "local tier has failed (INV-2)",
            ));
        }
        let id = st.next_pack_id;
        st.next_pack_id = id
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "pack id space exhausted"))?;
        Ok(id)
    }

    fn build_pack(&self, pack_id: u64, envelopes: &[Vec<u8>]) -> Result<(Vec<u8>, PackIndex)> {
        let mut builder = PackBuilder::new(self.dataset_id, pack_id);
        for env in envelopes {
            builder.push(env)?;
        }
        builder.finish()
    }

    /// Makes a pack durable, then points the index at it.
    fn write_and_index_pack(&self, pack_id: u64, bytes: &[u8], idx: PackIndex) -> Result<()> {
        if let Err(e) = self
            .backend
            .write_pack(pack_id, bytes)
            .and_then(|()| self.backend.sync_pack(pack_id))
            .and_then(|()| self.backend.sync_dir())
        {
            // The id is not used again. If the file stays, it is a spare copy of chunks that the
            // sources still hold.
            let _ = self.backend.remove_pack(pack_id);
            return Err(e);
        }
        let len = bytes.len() as u64;
        let mut st = self.lock()?;
        st.sealed_bytes = st.sealed_bytes.saturating_add(len);
        st.pack_ids.push(pack_id);
        st.pack_sizes.insert(pack_id, len);
        let mut summary = Vec::with_capacity(idx.len());
        for (addr, span) in idx {
            summary.push((addr, span.offset, span.length));
            st.chunks.insert(
                addr,
                LocatedChunk {
                    pack_id,
                    offset: span.offset,
                    length: span.length,
                },
            );
        }
        st.pack_chunks.insert(pack_id, summary);
        Ok(())
    }

    /// Removes sealed local packs and rebuilds `chunks` from surviving packs so shared chunk
    /// addresses remain reachable (`WP-2.2b`, `INV-7`). Returns reclaimed bytes.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if failed; backend I/O errors (which trip the sticky latch).
    pub fn remove_packs(&self, pack_ids: &[u64]) -> Result<u64> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        let remove_set: BTreeSet<u64> = pack_ids.iter().copied().collect();
        let mut st = self.lock()?;
        if st.failed {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "local tier has failed (INV-2)",
            ));
        }
        let mut reclaimed = 0u64;
        let mut removed_any = false;
        for &pid in &remove_set {
            match self.backend.remove_pack(pid) {
                Ok(()) => {
                    removed_any = true;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    st.failed = true;
                    return Err(e);
                }
            }
            if let Some(sz) = st.pack_sizes.remove(&pid) {
                reclaimed = reclaimed.saturating_add(sz);
            }
            st.pack_chunks.remove(&pid);
        }
        if removed_any && let Err(e) = self.backend.sync_dir() {
            st.failed = true;
            return Err(e);
        }
        st.pack_ids.retain(|pid| !remove_set.contains(pid));
        st.sealed_bytes = st.pack_sizes.values().copied().sum();
        // Rebuild `chunks` strictly in memory while still holding `st` (G2 Important #4). A read
        // that had looked a chunk up before looks again when its pack is gone.
        let mut rebuilt = BTreeMap::new();
        for &pid in &st.pack_ids {
            if let Some(entries) = st.pack_chunks.get(&pid) {
                for &(addr, offset, length) in entries {
                    rebuilt.insert(
                        addr,
                        LocatedChunk {
                            pack_id: pid,
                            offset,
                            length,
                        },
                    );
                }
            }
        }
        st.chunks = rebuilt;
        Ok(reclaimed)
    }

    /// Removes every sealed pack file from this local tier and clears in-memory state (`WP-2.2b`
    /// dataset purge). Returns `(packs_removed, bytes_reclaimed)`.
    ///
    /// # Errors
    ///
    /// Backend I/O errors removing packs or syncing the directory.
    pub fn purge_all(&self) -> Result<(usize, u64)> {
        let mut st = self.lock()?;
        let ids = self.backend.list_packs()?;
        let mut removed = 0usize;
        let mut reclaimed = 0u64;
        for pid in ids {
            if let Some(sz) = st.pack_sizes.remove(&pid) {
                reclaimed = reclaimed.saturating_add(sz);
            } else if let Ok(bytes) = self.backend.read_pack(pid) {
                reclaimed = reclaimed.saturating_add(bytes.len() as u64);
            }
            match self.backend.remove_pack(pid) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    st.failed = true;
                    return Err(e);
                }
            }
        }
        if removed > 0
            && let Err(e) = self.backend.sync_dir()
        {
            st.failed = true;
            return Err(e);
        }
        st.pack_ids.clear();
        st.pack_sizes.clear();
        st.pack_chunks.clear();
        st.chunks.clear();
        st.pending.clear();
        st.pending_bytes = 0;
        st.sealed_bytes = 0;
        Ok((removed, reclaimed))
    }

    /// Number of distinct sealed + pending chunks.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn chunk_count(&self) -> Result<usize> {
        let st = self.lock()?;
        Ok(st.chunks.len() + st.pending.len())
    }

    /// Borrows the underlying backend (for corruption-injection / lab tests).
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DS: DatasetId = DatasetId::from_bytes([0x5A; 16]);

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "looks at the test's own directory"
    )]
    fn opening_a_pack_directory_removes_only_temporary_packs() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FsPackBackend::open(dir.path().to_owned()).unwrap();
        backend.write_pack(1, b"kept").unwrap();
        for name in ["0000000000000002.nfpk.tmp", "notes.tmp", "x.nfpk.tmp"] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        let backend = FsPackBackend::open(dir.path().to_owned()).unwrap();
        assert_eq!(backend.read_pack(1).unwrap(), b"kept");
        let mut left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["0000000000000001.nfpk", "notes.tmp", "x.nfpk.tmp"]);
    }

    #[test]
    fn local_tier_capacity_and_sticky_failure() {
        let backend = SimObject::new();
        let tier = LocalTier::open(backend.clone(), DS, 260, 1024).unwrap();
        let a = tier.stage_chunk(b"first-chunk-bytes".to_vec()).unwrap();
        // Second chunk pushes past 260 bytes -> NoSpace, never drops first chunk.
        let err = tier.stage_chunk(vec![0xAA; 120]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NoSpace);
        assert_eq!(tier.get_chunk(a).unwrap(), b"first-chunk-bytes");

        // Inject sync failure -> sticky ReadOnly.
        backend.fail_sync_in(0).unwrap();
        assert_eq!(tier.sync().unwrap_err().kind(), ErrorKind::Io);
        assert_eq!(tier.sync().unwrap_err().kind(), ErrorKind::ReadOnly);
    }

    #[test]
    fn local_tier_reopen_verifies_and_sim_object_bp210() {
        let backend = SimObject::new();
        let tier = LocalTier::open(backend.clone(), DS, 64 << 10, 1024).unwrap();
        let a = tier.stage_chunk(b"durable-chunk".to_vec()).unwrap();
        tier.sync().unwrap();
        let pids = tier.pack_ids().unwrap();
        assert_eq!(pids.len(), 1);
        drop(tier);

        // Write a raw unsynced pack, process-kill, sync_dir without touching it, then power loss.
        backend.write_pack(99, b"unsynced").unwrap();
        backend.crash(SimObjectCrashMode::ProcessKill).unwrap();
        backend.sync_dir().unwrap();
        backend.crash(SimObjectCrashMode::PowerLoss).unwrap();
        assert_eq!(backend.list_packs().unwrap(), pids);

        // Reopen reads durable pack cleanly.
        let reopened = LocalTier::open(backend.clone(), DS, 64 << 10, 1024).unwrap();
        assert_eq!(reopened.get_chunk(a).unwrap(), b"durable-chunk");

        // Corrupt a pack byte -> reopen fails closed with Corrupt.
        backend.corrupt_pack_byte(pids[0], 0, 0xFF).unwrap();
        assert_eq!(
            LocalTier::open(backend, DS, 64 << 10, 1024)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn sim_object_sync_dir_without_sync_pack_does_not_persist_pack_data() {
        let backend = SimObject::new();
        backend.write_pack(1, b"unsynced-data").unwrap();
        backend.sync_dir().unwrap();
        backend.crash(SimObjectCrashMode::PowerLoss).unwrap();
        assert!(
            backend.list_packs().unwrap().is_empty(),
            "sync_dir without sync_pack must not persist un-fsynced pack bytes"
        );

        backend.write_pack(2, b"synced-data").unwrap();
        backend.sync_pack(2).unwrap();
        backend.sync_dir().unwrap();
        backend.crash(SimObjectCrashMode::PowerLoss).unwrap();
        assert_eq!(backend.list_packs().unwrap(), vec![2]);
        assert_eq!(backend.read_pack(2).unwrap(), b"synced-data");
    }

    /// Runs `hook` once, just before a pack is read.
    type Hook = Box<dyn FnOnce() + Send>;

    #[derive(Clone, Default)]
    struct Hooked {
        inner: SimObject,
        hook: std::sync::Arc<Mutex<Option<Hook>>>,
    }

    impl PackBackend for Hooked {
        fn list_packs(&self) -> Result<Vec<u64>> {
            self.inner.list_packs()
        }
        fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {
            self.inner.write_pack(pack_id, bytes)
        }
        fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
            self.inner.read_pack(pack_id)
        }
        fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
            let hook = self.hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
            self.inner.read_pack_range(pack_id, offset, len)
        }
        fn remove_pack(&self, pack_id: u64) -> Result<()> {
            self.inner.remove_pack(pack_id)
        }
        fn sync_pack(&self, pack_id: u64) -> Result<()> {
            self.inner.sync_pack(pack_id)
        }
        fn sync_dir(&self) -> Result<()> {
            self.inner.sync_dir()
        }
    }

    #[test]
    fn read_follows_a_chunk_that_compaction_moves() {
        let backend = Hooked::default();
        let tier = LocalTier::open(backend.clone(), DS, 64 << 10, 1024).unwrap();
        let tier = std::sync::Arc::new(tier);
        let a = tier.stage_chunk(vec![0x11; 400]).unwrap();
        tier.stage_chunk(vec![0x22; 400]).unwrap();
        tier.sync().unwrap();
        let old = tier.pack_ids().unwrap();
        let mover = std::sync::Arc::clone(&tier);
        let packs = old.clone();
        *backend.hook.lock().unwrap() = Some(Box::new(move || {
            let live = BTreeSet::from([a]);
            let copy = mover.stage_compacted_pack(&packs, &live).unwrap().copy;
            assert!(copy.is_some());
            mover.remove_packs(&packs).unwrap();
        }));
        assert_eq!(tier.get_chunk(a).unwrap(), vec![0x11; 400]);
        assert!(backend.hook.lock().unwrap().is_none());
        assert_ne!(tier.pack_ids().unwrap(), old);

        // Real damage is still reported, and only once per place.
        let pack = tier.pack_ids().unwrap()[0];
        backend.inner.remove_pack(pack).unwrap();
        assert_eq!(tier.get_chunk(a).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    #[test]
    fn local_tier_compaction_remove_overlap_and_purge() {
        let backend = SimObject::new();
        let tier = LocalTier::open(backend, DS, 64 << 10, 1024).unwrap();
        let a = tier.stage_chunk(vec![0x11; 400]).unwrap();
        let b = tier.stage_chunk(vec![0x22; 400]).unwrap();
        tier.sync().unwrap();
        let c = tier.stage_chunk(vec![0x33; 400]).unwrap();
        let d = tier.stage_chunk(vec![0x44; 400]).unwrap();
        tier.sync().unwrap();

        let p_ids = tier.pack_ids().unwrap();
        assert_eq!(p_ids.len(), 2);
        let live = BTreeSet::from([a, c]);
        let comp = tier
            .stage_compacted_pack(&p_ids, &live)
            .unwrap()
            .copy
            .expect("compaction should reclaim dead chunks");
        assert_eq!(comp.live_chunks, 2);
        assert_eq!(comp.source_pack_ids, p_ids);

        // Old packs removed; live chunks still readable from new pack.
        let reclaimed = tier.remove_packs(&p_ids).unwrap();
        assert!(reclaimed > comp.byte_len);
        assert_eq!(tier.get_chunk(a).unwrap(), vec![0x11; 400]);
        assert_eq!(tier.get_chunk(c).unwrap(), vec![0x33; 400]);
        assert!(!tier.has_chunk(b));
        assert!(!tier.has_chunk(d));

        let (purged, pbytes) = tier.purge_all().unwrap();
        assert_eq!(purged, 1);
        assert_eq!(pbytes, comp.byte_len);
        assert_eq!(tier.used_bytes().unwrap(), 0);
        assert_eq!(tier.chunk_count().unwrap(), 0);
    }
}
