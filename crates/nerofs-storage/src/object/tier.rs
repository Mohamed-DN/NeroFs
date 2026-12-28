// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Size-bounded local pack tier (`LocalTier`, `PackBackend`, `FsPackBackend`, `SimObject`).
//!
//! `SimObject` implements the strict `B-P2-10` crash model (per-process `process_dirty` set cleared
//! on both `ProcessKill` and `PowerLoss`) and `T-K1` raw corruption-injection hooks.

#[cfg(any(test, feature = "test-util"))]
use std::collections::VecDeque;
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

#[cfg(any(test, feature = "test-util"))]
use super::damage::RawDamage;
use super::pack::{
    PACK_ENTRY_LEN, PACK_FOOTER_LEN, PACK_HEADER_LEN, PackBuilder, PackIndex, parse_pack_header,
    read_pack_index, read_verified_chunk, verify_pack_bytes,
};

/// Default target size when auto-sealing a local pack file (16 MiB).
pub const DEFAULT_TARGET_PACK_BYTES: usize = 16 << 20;

/// How [`PackBackend::read_pack_range_uncached`] obtained its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadPath {
    /// The page cache was asked to drop the range first. The request is advisory, and the cache
    /// inside the drive is out of reach.
    CacheDropped,
    /// The bytes may have come from the page cache, so they say nothing about the medium.
    MayBeCached,
}

/// Bytes nobody asked for that [`LocalTier::will_need`] has read along, to make one request of two.
const READ_OVER: u64 = 64 << 10;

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

    /// Reads a byte range from the medium instead of the page cache where possible, and says which
    /// (scrub and repair readback, WP-2.5b).
    ///
    /// # Errors
    ///
    /// As [`Self::read_pack_range`].
    fn read_pack_range_uncached(
        &self,
        pack_id: u64,
        offset: u64,
        len: usize,
    ) -> Result<(Vec<u8>, ReadPath)> {
        Ok((
            self.read_pack_range(pack_id, offset, len)?,
            ReadPath::MayBeCached,
        ))
    }

    /// Tells the backend that these byte ranges `(offset, len)` of a pack are read soon, so that the disk
    /// can fetch them together and beforehand. A hint: nothing is returned and no failure is told.
    fn will_need(&self, pack_id: u64, ranges: &[(u64, u64)]) {
        let _ = (pack_id, ranges);
    }

    /// Byte length of a pack file.
    ///
    /// # Errors
    ///
    /// `NotFound` or I/O errors.
    fn pack_len(&self, pack_id: u64) -> Result<u64> {
        Ok(self.read_pack(pack_id)?.len() as u64)
    }

    /// Removes a pack file.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn remove_pack(&self, pack_id: u64) -> Result<()>;

    /// Gives a pack file a second name, the same one in the directory `to`, and returns its size. The
    /// name is not durable yet, the content is. A pack never changes, so this is a copy of it that
    /// outlives [`Self::remove_pack`].
    ///
    /// # Errors
    ///
    /// `NotFound` if there is no such pack; `Unsupported` if the backend has no such names; I/O errors,
    /// also when `to` is on another file system.
    fn link_pack(&self, pack_id: u64, to: &Path) -> Result<u64> {
        let _ = (pack_id, to);
        Err(Error::new(
            ErrorKind::Unsupported,
            "packs of this backend cannot be linked",
        ))
    }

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
        self.root.join(pack_filename(pack_id))
    }

    fn tmp_path(&self, pack_id: u64) -> PathBuf {
        self.root.join(format!("{pack_id:016x}.nfpk.tmp"))
    }

    fn open_pack(&self, pack_id: u64) -> Result<File> {
        File::open(self.pack_path(pack_id)).map_err(|e| map_io("open pack", e))
    }
}

/// `fdatasync` through one syscall. std's `sync_data`/`sync_all` retry `EINTR`, and a retried sync
/// can report success for data whose writeback error the first call consumed (`R-1.8-5`).
#[cfg(target_os = "linux")]
fn sync_data_once(file: &File) -> std::io::Result<()> {
    rustix::fs::fdatasync(file).map_err(std::io::Error::from)
}

#[cfg(not(target_os = "linux"))]
fn sync_data_once(file: &File) -> std::io::Result<()> {
    file.sync_data()
}

/// `fsync` through one syscall, for directories (see [`sync_data_once`]).
#[cfg(target_os = "linux")]
fn sync_all_once(file: &File) -> std::io::Result<()> {
    rustix::fs::fsync(file).map_err(std::io::Error::from)
}

#[cfg(not(target_os = "linux"))]
fn sync_all_once(file: &File) -> std::io::Result<()> {
    file.sync_all()
}

/// Asks the page cache to drop `[offset, offset + len)`, widened because the kernel keeps partly
/// covered pages. Clean pages only: callers read synced packs.
#[cfg(target_os = "linux")]
fn drop_cached_range(file: &File, offset: u64, len: u64) -> ReadPath {
    const ALIGN: u64 = 64 << 10;
    let start = offset - offset % ALIGN;
    let end = offset.saturating_add(len).saturating_add(ALIGN);
    let len = std::num::NonZeroU64::new((end - end % ALIGN).saturating_sub(start));
    match rustix::fs::fadvise(file, start, len, rustix::fs::Advice::DontNeed) {
        Ok(()) => ReadPath::CacheDropped,
        Err(_) => ReadPath::MayBeCached,
    }
}

#[cfg(not(target_os = "linux"))]
fn drop_cached_range(_file: &File, _offset: u64, _len: u64) -> ReadPath {
    ReadPath::MayBeCached
}

#[cfg(target_os = "linux")]
fn fetch_into_cache(file: &File, offset: u64, len: u64) {
    if let Some(len) = std::num::NonZeroU64::new(len) {
        let _ = rustix::fs::fadvise(file, offset, Some(len), rustix::fs::Advice::WillNeed);
    }
}

#[cfg(not(target_os = "linux"))]
fn fetch_into_cache(_file: &File, _offset: u64, _len: u64) {}

fn read_exact_at(file: &mut File, offset: u64, len: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| map_io("seek pack", e))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Error::new(ErrorKind::Corrupt, "truncated pack read")
        } else {
            map_io("read pack range", e)
        }
    })?;
    Ok(buf)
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

fn pack_filename(pack_id: u64) -> String {
    format!("{pack_id:016x}{PACK_SUFFIX}")
}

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
    sync_all_once(&dir).map_err(|e| map_io("sync pack dir", e))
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
            .and_then(|()| sync_data_once(&file).map_err(|e| map_io("sync temp pack", e)));
        drop(file);
        let res =
            written.and_then(|()| fs::rename(&tmp, &dst).map_err(|e| map_io("rename pack", e)));
        if res.is_err() {
            // The next attempt uses another id, so nothing would ever reuse this file's space.
            let _ = fs::remove_file(&tmp);
        }
        res
    }

    fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
        fs::read(self.pack_path(pack_id)).map_err(|e| map_io("read pack", e))
    }

    fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        read_exact_at(&mut self.open_pack(pack_id)?, offset, len)
    }

    fn read_pack_range_uncached(
        &self,
        pack_id: u64,
        offset: u64,
        len: usize,
    ) -> Result<(Vec<u8>, ReadPath)> {
        let mut file = self.open_pack(pack_id)?;
        let path = drop_cached_range(&file, offset, len as u64);
        Ok((read_exact_at(&mut file, offset, len)?, path))
    }

    fn will_need(&self, pack_id: u64, ranges: &[(u64, u64)]) {
        if let Ok(file) = self.open_pack(pack_id) {
            for (offset, len) in ranges {
                fetch_into_cache(&file, *offset, *len);
            }
        }
    }

    fn pack_len(&self, pack_id: u64) -> Result<u64> {
        let meta = self.open_pack(pack_id)?.metadata();
        Ok(meta.map_err(|e| map_io("stat pack", e))?.len())
    }

    fn remove_pack(&self, pack_id: u64) -> Result<()> {
        fs::remove_file(self.pack_path(pack_id)).map_err(|e| map_io("remove pack", e))
    }

    fn link_pack(&self, pack_id: u64, to: &Path) -> Result<u64> {
        let link = to.join(pack_filename(pack_id));
        fs::hard_link(self.pack_path(pack_id), &link).map_err(|e| map_io("link pack", e))?;
        let meta = fs::symlink_metadata(&link).map_err(|e| map_io("stat pack", e))?;
        Ok(meta.len())
    }

    fn sync_pack(&self, pack_id: u64) -> Result<()> {
        let file = self.open_pack(pack_id)?;
        sync_data_once(&file).map_err(|e| map_io("sync pack", e))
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

/// Transient fault on one ranged [`SimObject`] read; the stored bytes stay as they are.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimReadFault {
    /// The read fails with [`ErrorKind::Io`].
    Io,
    /// XORs one byte of the returned bytes.
    FlipByte {
        /// Offset inside the returned bytes.
        offset: usize,
        /// XOR mask.
        xor: u8,
    },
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
    read_faults: VecDeque<SimReadFault>,
}

#[cfg(any(test, feature = "test-util"))]
impl SimPackState {
    fn range_of(data: &[u8], offset: u64, len: usize) -> Result<Vec<u8>> {
        let start = usize::try_from(offset)
            .map_err(|_| Error::new(ErrorKind::Corrupt, "offset overflow"))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| Error::new(ErrorKind::Corrupt, "range overflow"))?;
        data.get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| Error::new(ErrorKind::Corrupt, "truncated pack read"))
    }

    fn cached(&self, pack_id: u64) -> Result<&Vec<u8>> {
        self.current
            .get(&pack_id)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "simulated pack missing"))
    }

    /// The medium's image: dropping the page cache does not drop dirty pages.
    fn medium(&self, pack_id: u64) -> Result<&Vec<u8>> {
        let cached = self.cached(pack_id)?;
        if self.data_dirty.contains(&pack_id) {
            return Ok(cached);
        }
        Ok(self.durable.get(&pack_id).unwrap_or(cached))
    }

    fn apply_read_fault(&mut self, mut out: Vec<u8>) -> Result<Vec<u8>> {
        match self.read_faults.pop_front() {
            Some(SimReadFault::Io) => Err(Error::new(ErrorKind::Io, "injected pack read failure")),
            Some(SimReadFault::FlipByte { offset, xor }) => {
                if let Some(b) = out.get_mut(offset) {
                    *b ^= xor;
                }
                Ok(out)
            }
            None => Ok(out),
        }
    }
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
        s.read_faults.clear();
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

    /// Enqueues one fault for the next `read_pack_range` or `read_pack_range_uncached`.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn queue_read_fault(&self, fault: SimReadFault) -> Result<()> {
        self.lock()?.read_faults.push_back(fault);
        Ok(())
    }

    /// `T-K1` corruption hook: applies `damage` to the current and durable images of `pack_id` and
    /// returns whether the current one changed.
    ///
    /// # Errors
    ///
    /// `NotFound` if pack is absent.
    pub fn inject(&self, pack_id: u64, damage: &RawDamage) -> Result<bool> {
        let mut s = self.lock()?;
        let cur = s
            .current
            .get_mut(&pack_id)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "pack not found"))?;
        let changed = damage.apply(cur);
        if let Some(dur) = s.durable.get_mut(&pack_id) {
            damage.apply(dur);
        }
        Ok(changed)
    }

    /// `T-K1` corruption hook: like [`Self::inject`], but only on the medium. The page cache still
    /// serves the good bytes, so only an uncached read can see the damage.
    ///
    /// # Errors
    ///
    /// `NotFound` if the pack is absent or not durable yet.
    pub fn inject_medium(&self, pack_id: u64, damage: &RawDamage) -> Result<bool> {
        let mut s = self.lock()?;
        let dur = s
            .durable
            .get_mut(&pack_id)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "pack not durable"))?;
        Ok(damage.apply(dur))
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
#[allow(
    clippy::disallowed_methods,
    reason = "a link of a simulated pack is a real file, to be opened by a real backend"
)]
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
        let mut s = self.lock()?;
        let out = SimPackState::range_of(s.cached(pack_id)?, offset, len)?;
        s.apply_read_fault(out)
    }

    fn read_pack_range_uncached(
        &self,
        pack_id: u64,
        offset: u64,
        len: usize,
    ) -> Result<(Vec<u8>, ReadPath)> {
        let mut s = self.lock()?;
        let out = SimPackState::range_of(s.medium(pack_id)?, offset, len)?;
        Ok((s.apply_read_fault(out)?, ReadPath::CacheDropped))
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

    /// Only what a power cut would leave.
    fn link_pack(&self, pack_id: u64, to: &Path) -> Result<u64> {
        let s = self.lock()?;
        let durable = s.durable.get(&pack_id);
        let bytes = durable
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "simulated pack is not durable"))?;
        fs::write(to.join(pack_filename(pack_id)), bytes).map_err(|e| map_io("link pack", e))?;
        Ok(bytes.len() as u64)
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

/// Source pack left alone by [`LocalTier::compact_packs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedPack {
    /// Pack id.
    pub pack_id: u64,
    /// Live chunks of this pack with no readable local copy.
    pub unreadable: Vec<ChunkAddress>,
}

/// Result of [`LocalTier::compact_packs`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactionOutcome {
    /// The replacement pack; `None` if no live chunk was copied or no space would be saved. Only
    /// its `source_pack_ids` may be removed.
    pub compacted: Option<CompactedLocalPack>,
    /// Sources that were not compacted and must be kept.
    pub skipped: Vec<SkippedPack>,
}

/// Pack file that [`LocalTier::open_degraded`] could not index. It is kept for salvage, counts
/// towards the capacity, and its id is never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantinedPack {
    /// Pack id, from the file name.
    pub pack_id: u64,
    /// File length in bytes (0 if it could not be read).
    pub byte_len: u64,
    /// Why the pack could not be indexed.
    pub reason: ErrorKind,
}

/// `(address, offset, length)` of one envelope inside a pack.
pub(super) type ChunkSpan = (ChunkAddress, u64, u32);

/// One indexed pack as scrub and repair see it.
#[derive(Debug, Clone)]
pub(super) struct SealedPack {
    pub(super) pack_id: u64,
    pub(super) byte_len: u64,
    /// Sorted by offset.
    pub(super) spans: Vec<ChunkSpan>,
}

#[derive(Debug, Clone)]
pub(super) enum StoredPack {
    Sealed(SealedPack),
    Quarantined(QuarantinedPack),
}

#[derive(Debug)]
struct TierState {
    next_pack_id: u64,
    sealed_bytes: u64,
    /// Indexed packs only.
    pack_ids: Vec<u64>,
    /// Indexed and quarantined packs.
    pack_sizes: BTreeMap<u64, u64>,
    /// Spans per indexed pack, sorted by address.
    pack_chunks: BTreeMap<u64, Vec<ChunkSpan>>,
    quarantined: BTreeMap<u64, QuarantinedPack>,
    chunks: BTreeMap<ChunkAddress, LocatedChunk>,
    pending: BTreeMap<ChunkAddress, Vec<u8>>,
    pending_bytes: u64,
    /// Space held for repair packs that are being written ([`LocalTier::hold_space`]).
    repair_bytes: u64,
    failed: bool,
}

/// How far above its own pack ids a tier goes to avoid ids that the store names. Anyone with access to
/// the bucket can name an object near the end of the id space, which must not use that space up.
const MAX_SKIPPED_PACK_IDS: u64 = 1 << 32;

impl TierState {
    fn check_writable(&self) -> Result<()> {
        if self.failed {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "local tier has failed (INV-2)",
            ));
        }
        Ok(())
    }

    fn index_sealed(&mut self, pack_id: u64, byte_len: u64, idx: PackIndex) {
        self.sealed_bytes = self.sealed_bytes.saturating_add(byte_len);
        self.pack_ids.push(pack_id);
        self.pack_sizes.insert(pack_id, byte_len);
        let mut spans = Vec::with_capacity(idx.len());
        for (addr, span) in idx {
            spans.push((addr, span.offset, span.length));
            self.chunks.insert(
                addr,
                LocatedChunk {
                    pack_id,
                    offset: span.offset,
                    length: span.length,
                },
            );
        }
        self.pack_chunks.insert(pack_id, spans);
    }

    /// The preferred copy of `address`, or another pack that lists it once that one was `tried`.
    fn locate_untried(&self, address: ChunkAddress, tried: &BTreeSet<u64>) -> Option<LocatedChunk> {
        let preferred = *self.chunks.get(&address)?;
        if !tried.contains(&preferred.pack_id) {
            return Some(preferred);
        }
        self.pack_chunks
            .iter()
            .filter(|(pid, _)| !tried.contains(pid))
            .find_map(|(&pack_id, spans)| {
                let at = spans.binary_search_by(|s| s.0.cmp(&address)).ok()?;
                let &(_, offset, length) = spans.get(at)?;
                Some(LocatedChunk {
                    pack_id,
                    offset,
                    length,
                })
            })
    }

    fn unwritten_bytes(&self) -> u64 {
        if self.pending.is_empty() {
            return 0;
        }
        let framing = (PACK_HEADER_LEN + PACK_FOOTER_LEN + 4) as u64;
        let entries = (self.pending.len() as u64).saturating_mul(PACK_ENTRY_LEN as u64);
        framing
            .saturating_add(entries)
            .saturating_add(self.pending_bytes)
    }
}

/// Size-bounded local pack tier storing `NFCE` chunks inside immutable `NFPK` pack files.
#[derive(Debug)]
pub struct LocalTier<B: PackBackend> {
    backend: B,
    dataset_id: DatasetId,
    max_bytes: u64,
    target_pack_bytes: usize,
    state: Mutex<TierState>,
    degraded: bool,
}

impl<B: PackBackend> LocalTier<B> {
    /// Opens a local tier over `backend`, verifying every sealed pack header, footer, and index. Of each
    /// pack only these are read, not the chunks.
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
        Self::open_with(backend, dataset_id, max_bytes, target_pack_bytes, false)
    }

    /// Opens a local tier like [`Self::open`], but quarantines a pack that cannot be read or fails
    /// validation instead of failing (WP-2.5b §5.4). See [`Self::quarantined_packs`].
    ///
    /// # Errors
    ///
    /// Backend errors listing packs; `NoSpace` if the pack id space is exhausted;
    /// [`ErrorKind::UnsupportedFormat`] for an intact pack of a newer format (`INV-9`), which is
    /// not damage.
    pub fn open_degraded(
        backend: B,
        dataset_id: DatasetId,
        max_bytes: u64,
        target_pack_bytes: usize,
    ) -> Result<Self> {
        Self::open_with(backend, dataset_id, max_bytes, target_pack_bytes, true)
    }

    /// Whether the tier was opened with [`Self::open_degraded`]: what is built on it should then
    /// contain damage in its own metadata too, instead of refusing to open.
    #[must_use]
    pub const fn is_degraded(&self) -> bool {
        self.degraded
    }

    fn open_with(
        backend: B,
        dataset_id: DatasetId,
        max_bytes: u64,
        target_pack_bytes: usize,
        degraded: bool,
    ) -> Result<Self> {
        let mut st = TierState {
            next_pack_id: 1,
            sealed_bytes: 0,
            pack_ids: Vec::new(),
            pack_sizes: BTreeMap::new(),
            pack_chunks: BTreeMap::new(),
            quarantined: BTreeMap::new(),
            chunks: BTreeMap::new(),
            pending: BTreeMap::new(),
            pending_bytes: 0,
            repair_bytes: 0,
            failed: false,
        };
        // A kill between a pack's rename and its directory sync leaves a pack that reads fine but
        // whose name a power loss can still drop. Everything indexed here can satisfy a later
        // `stage_chunk` without being written again, so make the names durable first (INV-5).
        backend.sync_dir()?;
        for pid in backend.list_packs()? {
            let next_after = pid
                .checked_add(1)
                .ok_or_else(|| Error::new(ErrorKind::NoSpace, "pack id space exhausted"))?;
            st.next_pack_id = st.next_pack_id.max(next_after);
            let loaded = backend.pack_len(pid).and_then(|byte_len| {
                let (hdr, _ftr, idx) =
                    read_pack_index(byte_len, Some(dataset_id), |offset, len| {
                        backend.read_pack_range(pid, offset, len)
                    })?;
                if degraded && hdr.pack_id != pid {
                    return Err(Error::new(
                        ErrorKind::Corrupt,
                        "pack header id disagrees with its file name",
                    ));
                }
                Ok((byte_len, idx))
            });
            match loaded {
                Ok((byte_len, idx)) => st.index_sealed(pid, byte_len, idx),
                Err(e) if degraded && !Self::is_newer_format(&backend, pid, &e) => {
                    let byte_len = backend.pack_len(pid).unwrap_or(0);
                    st.sealed_bytes = st.sealed_bytes.saturating_add(byte_len);
                    st.pack_sizes.insert(pid, byte_len);
                    st.quarantined.insert(
                        pid,
                        QuarantinedPack {
                            pack_id: pid,
                            byte_len,
                            reason: e.kind(),
                        },
                    );
                }
                Err(e) => return Err(e),
            }
        }
        Ok(Self {
            degraded,
            backend,
            dataset_id,
            max_bytes,
            target_pack_bytes: target_pack_bytes.max(1024),
            state: Mutex::new(st),
        })
    }

    /// Whether `err` comes from an intact header of a newer format: its hash is checked before its
    /// version, so damage cannot look like this. A footer's version is not protected that way.
    fn is_newer_format(backend: &B, pack_id: u64, err: &Error) -> bool {
        err.kind() == ErrorKind::UnsupportedFormat
            && backend
                .read_pack_range(pack_id, 0, PACK_HEADER_LEN)
                .and_then(|h| parse_pack_header(&h))
                .is_err_and(|e| e.kind() == ErrorKind::UnsupportedFormat)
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
        st.check_writable()?;
        if st.pending.contains_key(&addr) {
            return Ok(addr);
        }
        let mut tried = BTreeSet::new();
        while let Some(loc) = st.locate_untried(addr, &tried) {
            if self.read_located(loc, addr, false).is_ok() {
                st.chunks.insert(addr, loc);
                return Ok(addr);
            }
            tried.insert(loc.pack_id);
        }
        let framing = (PACK_HEADER_LEN + PACK_FOOTER_LEN + 4) as u64;
        let next_entries = (st.pending.len() as u64)
            .saturating_add(1)
            .saturating_mul(PACK_ENTRY_LEN as u64);
        let projected = st
            .sealed_bytes
            .saturating_add(st.repair_bytes)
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
        st.check_writable()?;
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
        st.next_pack_id = next_pack_id;
        st.index_sealed(pack_id, bytes.len() as u64, idx);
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
    /// (`INV-6`). Returns `Ok(None)` when absent so a remote tier can serve it instead. If the copy
    /// in one pack is damaged, the other packs that list the address are tried.
    ///
    /// # Errors
    ///
    /// `Corrupt` or `Io` if listed locally but no copy can be read and verified.
    pub fn get_chunk_if_present(&self, address: ChunkAddress) -> Result<Option<Vec<u8>>> {
        {
            let st = self.lock()?;
            if let Some(env) = st.pending.get(&address) {
                let got = chunk_address(env);
                if !ct_eq(got.as_bytes(), address.as_bytes()) {
                    return Err(Error::new(
                        ErrorKind::Corrupt,
                        "pending chunk envelope digest mismatch (INV-6)",
                    ));
                }
                return Ok(Some(env.clone()));
            }
        }
        self.read_sealed(address, None, false)
    }

    /// Tells the backend that these chunks are read soon, see [`PackBackend::will_need`]. Those that lie
    /// next to each other are asked for together. Chunks that are not in a sealed pack are left out.
    pub fn will_need(&self, addresses: &[ChunkAddress]) {
        let mut packs: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
        {
            let Ok(st) = self.lock() else { return };
            for loc in addresses.iter().filter_map(|a| st.chunks.get(a)) {
                let range = (loc.offset, u64::from(loc.length));
                packs.entry(loc.pack_id).or_default().push(range);
            }
        }
        for (pack_id, mut ranges) in packs {
            ranges.sort_unstable();
            ranges.dedup_by(|next, last| {
                let gap = next.0.saturating_sub(last.0.saturating_add(last.1));
                let joined = gap <= READ_OVER;
                if joined {
                    let end = next.0.saturating_add(next.1);
                    last.1 = last.1.max(end.saturating_sub(last.0));
                }
                joined
            });
            self.backend.will_need(pack_id, &ranges);
        }
    }

    /// Whether a sealed pack holds `address` and its bytes on the medium still verify.
    #[must_use]
    pub fn holds_intact(&self, address: ChunkAddress) -> bool {
        matches!(self.read_sealed(address, None, true), Ok(Some(_)))
    }

    /// Reads a verified envelope from any sealed pack that lists `address`, except `exclude`.
    /// `Ok(None)` if none lists it; the first error if none of the listed copies verifies.
    ///
    /// Later reads prefer the copy that verified.
    pub(super) fn read_sealed(
        &self,
        address: ChunkAddress,
        exclude: Option<u64>,
        uncached: bool,
    ) -> Result<Option<Vec<u8>>> {
        let mut tried: BTreeSet<u64> = exclude.into_iter().collect();
        let mut first_err = None;
        loop {
            // Looked up again after each failure: compaction may have moved the chunk meanwhile.
            let Some(loc) = self.lock()?.locate_untried(address, &tried) else {
                break;
            };
            match self.read_located(loc, address, uncached) {
                Ok(env) => {
                    if first_err.is_some() {
                        let mut st = self.lock()?;
                        if st.pack_chunks.contains_key(&loc.pack_id) {
                            st.chunks.insert(address, loc);
                        }
                    }
                    return Ok(Some(env));
                }
                Err(e) => {
                    tried.insert(loc.pack_id);
                    // A pack removed meanwhile says nothing about the data: the chunk is in another
                    // pack, or only remote now.
                    if first_err.is_none() && self.lock()?.pack_chunks.contains_key(&loc.pack_id) {
                        first_err = Some(e);
                    }
                }
            }
        }
        first_err.map_or(Ok(None), Err)
    }

    /// Reads one sealed envelope and verifies `BLAKE3(envelope) == address` (`INV-6`).
    fn read_located(
        &self,
        loc: LocatedChunk,
        address: ChunkAddress,
        uncached: bool,
    ) -> Result<Vec<u8>> {
        let len = usize::try_from(loc.length)
            .map_err(|_| Error::new(ErrorKind::Corrupt, "chunk length overflows usize"))?;
        let read = if uncached {
            self.backend
                .read_pack_range_uncached(loc.pack_id, loc.offset, len)
                .map(|(env, _path)| env)
        } else {
            self.backend.read_pack_range(loc.pack_id, loc.offset, len)
        };
        let env = read.map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                Error::new(
                    ErrorKind::Corrupt,
                    "pack file backing referenced chunk disappeared",
                )
            } else {
                e
            }
        })?;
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

    /// Whether a pack that this tier could index has `address`.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn has_sealed_chunk(&self, address: ChunkAddress) -> Result<bool> {
        Ok(self.lock()?.chunks.contains_key(&address))
    }

    /// Envelope length of `address`, or `None` if it is not indexed in this local tier.
    #[must_use]
    pub fn chunk_len(&self, address: ChunkAddress) -> Option<u32> {
        let st = self.state.lock().ok()?;
        match st.pending.get(&address) {
            Some(env) => u32::try_from(env.len()).ok(),
            None => st.chunks.get(&address).map(|loc| loc.length),
        }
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

    /// Total sealed bytes plus projected bytes of the pending pack (including framing and index) and
    /// of repair packs being written.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn used_bytes(&self) -> Result<u64> {
        let st = self.lock()?;
        Ok(st
            .sealed_bytes
            .saturating_add(st.repair_bytes)
            .saturating_add(st.unwritten_bytes()))
    }

    /// The part of [`Self::used_bytes`] in the pending pack, which the host does not hold yet.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn unwritten_bytes(&self) -> Result<u64> {
        Ok(self.lock()?.unwritten_bytes())
    }

    /// Configured capacity cap in bytes.
    #[must_use]
    pub const fn capacity_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Packs that [`Self::open_degraded`] could not index and that were not removed since.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn quarantined_packs(&self) -> Result<Vec<QuarantinedPack>> {
        Ok(self.lock()?.quarantined.values().copied().collect())
    }

    /// Current list of sealed pack ids (quarantined packs excluded).
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn pack_ids(&self) -> Result<Vec<u64>> {
        Ok(self.lock()?.pack_ids.clone())
    }

    /// Returns per-pack size and chunk membership summaries for GC and compaction (`WP-2.2b`).
    /// Quarantined packs are not listed, so nothing sweeps them.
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
                        .any(|&l| l.pack_id != pid && self.read_located(l, *addr, true).is_ok())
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
    /// A source pack listing a live chunk that cannot be read is left out, and so is missing from
    /// [`CompactedLocalPack::source_pack_ids`]: damage in one pack must not stop reclamation.
    /// [`Self::compact_packs`] also reports those packs.
    ///
    /// There is no copy if zero live chunks remain or if the new pack would not save space.
    ///
    /// # Errors
    ///
    /// As [`Self::compact_packs`].
    pub fn stage_compacted_pack(
        &self,
        source_pack_ids: &[u64],
        live_chunks: &BTreeSet<ChunkAddress>,
    ) -> Result<Option<CompactedLocalPack>> {
        Ok(self.compact_packs(source_pack_ids, live_chunks)?.compacted)
    }

    /// Like [`Self::stage_compacted_pack`], and reports the sources it skipped: a pack with a live
    /// chunk that no local copy can provide is kept whole for repair, and does not stop the others.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if failed; `NoSpace` if the new pack does not fit on the disk; other backend
    /// errors writing it. One while the pack's name is made durable trips the sticky latch: names of
    /// other packs may be lost with it.
    pub fn compact_packs(
        &self,
        source_pack_ids: &[u64],
        live_chunks: &BTreeSet<ChunkAddress>,
    ) -> Result<CompactionOutcome> {
        let mut out = CompactionOutcome::default();
        let mut sources: Vec<(u64, u64, Vec<ChunkAddress>)> = Vec::new();
        {
            let st = self.lock()?;
            st.check_writable()?;
            let mut seen = BTreeSet::new();
            for &pid in source_pack_ids {
                if !seen.insert(pid) {
                    continue;
                }
                if st.quarantined.contains_key(&pid) {
                    out.skipped.push(SkippedPack {
                        pack_id: pid,
                        unreadable: Vec::new(),
                    });
                    continue;
                }
                let live = st
                    .pack_chunks
                    .get(&pid)
                    .into_iter()
                    .flatten()
                    .map(|&(addr, _, _)| addr)
                    .filter(|addr| live_chunks.contains(addr))
                    .collect();
                sources.push((pid, st.pack_sizes.get(&pid).copied().unwrap_or(0), live));
            }
        }

        let mut source_bytes = 0u64;
        let mut compacted_ids = Vec::with_capacity(sources.len());
        let mut envelopes: BTreeMap<ChunkAddress, Vec<u8>> = BTreeMap::new();
        for (pid, byte_len, live) in sources {
            let mut copied = Vec::with_capacity(live.len());
            let mut unreadable = Vec::new();
            for addr in live {
                if envelopes.contains_key(&addr) {
                    continue;
                }
                match self.read_sealed(addr, None, false) {
                    Ok(Some(env)) => copied.push((addr, env)),
                    Ok(None) | Err(_) => unreadable.push(addr),
                }
            }
            if unreadable.is_empty() {
                envelopes.extend(copied);
                source_bytes = source_bytes.saturating_add(byte_len);
                compacted_ids.push(pid);
            } else {
                out.skipped.push(SkippedPack {
                    pack_id: pid,
                    unreadable,
                });
            }
        }
        if envelopes.is_empty() {
            return Ok(out);
        }

        // Reserved before the write so concurrent flushes never collide with it.
        let new_pack_id = self.reserve_pack_id()?;
        let (bytes, idx) = self.build_pack(new_pack_id, &envelopes)?;
        let byte_len = bytes.len() as u64;
        if byte_len >= source_bytes {
            return Ok(out);
        }
        let live_chunks = idx.len();
        self.write_sealed(new_pack_id, &bytes)?;
        self.index_sealed(new_pack_id, byte_len, idx)?;
        out.compacted = Some(CompactedLocalPack {
            new_pack_id,
            byte_len,
            source_pack_ids: compacted_ids,
            live_chunks,
        });
        Ok(out)
    }

    pub(super) const fn dataset_id(&self) -> DatasetId {
        self.dataset_id
    }

    /// Takes the next id from the space shared by local and remote packs.
    pub(super) fn reserve_pack_id(&self) -> Result<u64> {
        let mut st = self.lock()?;
        st.check_writable()?;
        let pack_id = st.next_pack_id;
        st.next_pack_id = pack_id
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "pack id space exhausted"))?;
        Ok(pack_id)
    }

    pub(super) fn build_pack(
        &self,
        pack_id: u64,
        envelopes: &BTreeMap<ChunkAddress, Vec<u8>>,
    ) -> Result<(Vec<u8>, PackIndex)> {
        let mut builder = PackBuilder::new(self.dataset_id, pack_id);
        for env in envelopes.values() {
            builder.push(env)?;
        }
        builder.finish()
    }

    /// Writes and syncs a pack that nothing refers to yet, without holding the lock.
    pub(super) fn write_sealed(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {
        // Nothing already stored is touched, and a pack that was not written has left nothing.
        self.backend.write_pack(pack_id, bytes)?;
        let res = self
            .backend
            .sync_pack(pack_id)
            .and_then(|()| self.backend.sync_dir());
        if res.is_err() {
            self.lock()?.failed = true;
        }
        res
    }

    /// Makes a pack written by [`Self::write_sealed`] visible and prefers its copies.
    pub(super) fn index_sealed(&self, pack_id: u64, byte_len: u64, idx: PackIndex) -> Result<()> {
        let mut st = self.lock()?;
        st.check_writable()?;
        st.index_sealed(pack_id, byte_len, idx);
        Ok(())
    }

    /// Removes a pack written by [`Self::write_sealed`] that was never indexed.
    pub(super) fn discard_unindexed(&self, pack_id: u64) -> Result<()> {
        let res = match self.backend.remove_pack(pack_id) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            res => res,
        }
        .and_then(|()| self.backend.sync_dir());
        if res.is_err() {
            self.lock()?.failed = true;
        }
        res
    }

    /// Counts `bytes` as used until [`Self::release_space`], so that admission sees them.
    pub(super) fn hold_space(&self, bytes: u64) -> Result<()> {
        let mut st = self.lock()?;
        st.check_writable()?;
        st.repair_bytes = st.repair_bytes.saturating_add(bytes);
        Ok(())
    }

    pub(super) fn release_space(&self, bytes: u64) -> Result<()> {
        let mut st = self.lock()?;
        st.repair_bytes = st.repair_bytes.saturating_sub(bytes);
        Ok(())
    }

    /// The indexed pack `pack_id`, or `None` if there is none.
    pub(super) fn sealed_pack(&self, pack_id: u64) -> Result<Option<SealedPack>> {
        Ok(match self.stored_pack(pack_id, pack_id)? {
            Some(StoredPack::Sealed(pack)) => Some(pack),
            _ => None,
        })
    }

    /// The first stored pack with an id in `from..=through`.
    pub(super) fn stored_pack(&self, from: u64, through: u64) -> Result<Option<StoredPack>> {
        if from > through {
            return Ok(None);
        }
        let st = self.lock()?;
        let Some((&pack_id, &byte_len)) = st.pack_sizes.range(from..=through).next() else {
            return Ok(None);
        };
        if let Some(&q) = st.quarantined.get(&pack_id) {
            return Ok(Some(StoredPack::Quarantined(q)));
        }
        let mut spans = st.pack_chunks.get(&pack_id).cloned().unwrap_or_default();
        drop(st);
        spans.sort_unstable_by_key(|s| s.1);
        Ok(Some(StoredPack::Sealed(SealedPack {
            pack_id,
            byte_len,
            spans,
        })))
    }

    /// Highest stored pack id, or 0.
    pub(super) fn last_pack_id(&self) -> Result<u64> {
        let st = self.lock()?;
        Ok(st.pack_sizes.last_key_value().map_or(0, |(&id, _)| id))
    }

    /// Whether `address` is staged but not yet in a sealed pack.
    pub(super) fn is_pending(&self, address: ChunkAddress) -> Result<bool> {
        Ok(self.lock()?.pending.contains_key(&address))
    }

    /// Removes sealed or quarantined local packs and rebuilds `chunks` from surviving packs so shared chunk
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
        st.check_writable()?;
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
            st.quarantined.remove(&pid);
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
        // Keep the copies already preferred: they may have been chosen over a damaged one.
        for (addr, loc) in std::mem::take(&mut st.chunks) {
            if !remove_set.contains(&loc.pack_id) {
                rebuilt.insert(addr, loc);
            }
        }
        st.chunks = rebuilt;
        Ok(reclaimed)
    }

    /// Links every stored pack, damaged ones included, into the directory `to` and makes the links
    /// durable. Returns how many there are and their size. Before each one it asks `go_on` and ends with
    /// the error that this gives.
    ///
    /// The caller must keep every pack from being removed meanwhile: one that is gone is an error. A
    /// pack that is written while this runs may be left out.
    ///
    /// # Errors
    ///
    /// `NotFound` for a pack that is not there; `Unsupported`; what `go_on` returns; I/O errors. None of
    /// them makes the tier fail.
    pub fn link_packs(&self, to: &Path, go_on: &dyn Fn() -> Result<()>) -> Result<(u64, u64)> {
        // From the index and not from the directory, where a lost pack would not be missed.
        let ids: Vec<u64> = self.lock()?.pack_sizes.keys().copied().collect();
        let mut bytes = 0u64;
        for &id in &ids {
            go_on()?;
            let len = self.backend.link_pack(id, to).map_err(|e| {
                Error::new(e.kind(), format!("pack {id:016x}: {}", e.message())).with_source(e)
            })?;
            bytes = bytes.saturating_add(len);
        }
        fsync_dir_path(to)?;
        Ok((ids.len() as u64, bytes))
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
        st.quarantined.clear();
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
    #[allow(
        clippy::disallowed_methods,
        reason = "inspects the backend's own directory"
    )]
    fn fs_backend_uncached_read_matches_and_leaves_no_temp_file() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = FsPackBackend::open(tmp.path().to_path_buf()).unwrap();
        let bytes: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        backend.write_pack(7, &bytes).unwrap();
        backend.sync_pack(7).unwrap();
        backend.sync_dir().unwrap();
        assert_eq!(backend.list_packs().unwrap(), vec![7]);
        assert_eq!(backend.pack_len(7).unwrap(), 200_000);
        for (offset, len) in [(0, 200_000), (1, 1), (65_535, 70_000), (199_999, 1)] {
            let (got, _path) = backend.read_pack_range_uncached(7, offset, len).unwrap();
            let from = offset as usize;
            assert_eq!(got, bytes[from..from + len]);
        }
        assert_eq!(
            backend
                .read_pack_range_uncached(7, 199_999, 2)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        assert_eq!(backend.pack_len(8).unwrap_err().kind(), ErrorKind::NotFound);
        assert!(!backend.tmp_path(7).exists());
    }

    #[test]
    #[allow(clippy::disallowed_methods, reason = "looks at the real links")]
    fn linked_packs_outlive_the_tier() {
        let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let backend = FsPackBackend::open(from.path().to_owned()).unwrap();
        let tier = LocalTier::open(backend, DS, 1 << 20, 1024).unwrap();
        assert_eq!(tier.link_packs(to.path(), &|| Ok(())).unwrap(), (0, 0));
        let envs: Vec<Vec<u8>> = (1..4u8).map(|n| vec![n; 300]).collect();
        for env in &envs {
            tier.stage_chunk(env.clone()).unwrap();
            tier.sync().unwrap();
        }
        drop(tier);
        // A damaged pack is linked like the others: what can be read of it may be the last copy.
        let bad = from.path().join(pack_filename(2));
        let mut bytes = fs::read(&bad).unwrap();
        bytes[20] ^= 1;
        fs::write(&bad, bytes).unwrap();
        let backend = FsPackBackend::open(from.path().to_owned()).unwrap();
        let tier = LocalTier::open_degraded(backend, DS, 1 << 20, 1024).unwrap();
        assert_eq!(tier.quarantined_packs().unwrap().len(), 1);
        fs::write(from.path().join("0000000000000009.nfpk.tmp"), b"part").unwrap();

        let used = tier.used_bytes().unwrap();
        assert_eq!(tier.link_packs(to.path(), &|| Ok(())).unwrap(), (3, used));
        tier.remove_packs(&[1, 2, 3]).unwrap();
        let copy = FsPackBackend::open(to.path().to_owned()).unwrap();
        let copy = LocalTier::open_degraded(copy, DS, 1 << 20, 1024).unwrap();
        assert_eq!(fs::read_dir(to.path()).unwrap().count(), 3, "packs only");
        for (env, there) in envs.iter().zip([true, false, true]) {
            let read = copy.get_chunk_if_present(chunk_address(env)).unwrap();
            assert_eq!(read, there.then(|| env.clone()));
        }
    }

    #[test]
    #[allow(clippy::disallowed_methods, reason = "looks at the real links")]
    fn a_pack_that_is_gone_is_not_left_out_of_the_links() {
        let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let backend = FsPackBackend::open(from.path().to_owned()).unwrap();
        let tier = LocalTier::open(backend, DS, 1 << 20, 1024).unwrap();
        for n in 0..2 {
            tier.stage_chunk(vec![n; 300]).unwrap();
            tier.sync().unwrap();
        }
        let enough = || Err(Error::new(ErrorKind::Unavailable, "enough"));
        let ended = tier.link_packs(to.path(), &enough).unwrap_err();
        assert_eq!(ended.kind(), ErrorKind::Unavailable);
        fs::remove_file(from.path().join(pack_filename(2))).unwrap();
        let missing = tier.link_packs(to.path(), &|| Ok(())).unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::NotFound);
        assert!(missing.message().contains("0000000000000002"), "{missing}");
        // Neither made it fail.
        tier.stage_chunk(vec![9; 300]).unwrap();
        tier.sync().unwrap();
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
    fn degraded_open_quarantines_only_the_bad_pack() {
        let backend = SimObject::new();
        let tier = LocalTier::open(backend.clone(), DS, 64 << 10, 1024).unwrap();
        let a = tier.stage_chunk(vec![0x11; 300]).unwrap();
        tier.sync().unwrap();
        let b = tier.stage_chunk(vec![0x22; 300]).unwrap();
        tier.sync().unwrap();
        let used = tier.used_bytes().unwrap();
        drop(tier);
        backend.corrupt_pack_byte(2, 20, 0x01).unwrap();

        assert_eq!(
            LocalTier::open(backend.clone(), DS, 64 << 10, 1024)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        let tier = LocalTier::open_degraded(backend.clone(), DS, 64 << 10, 1024).unwrap();
        let bad = tier.quarantined_packs().unwrap();
        assert_eq!(bad.len(), 1);
        assert_eq!((bad[0].pack_id, bad[0].reason), (2, ErrorKind::Corrupt));
        assert_eq!(tier.pack_ids().unwrap(), vec![1]);
        assert_eq!(tier.pack_summaries().unwrap().len(), 1);
        assert_eq!(tier.used_bytes().unwrap(), used, "still counted");
        assert_eq!(tier.get_chunk(a).unwrap(), vec![0x11; 300]);
        assert!(tier.get_chunk_if_present(b).unwrap().is_none());

        // Its id is reserved, compaction leaves it alone, and only an explicit removal drops it.
        tier.stage_chunk(vec![0x33; 300]).unwrap();
        tier.sync().unwrap();
        assert_eq!(tier.pack_ids().unwrap(), vec![1, 3]);
        let out = tier.compact_packs(&[2], &BTreeSet::from([b])).unwrap();
        assert!(out.compacted.is_none());
        assert_eq!(out.skipped.len(), 1);
        assert_eq!(backend.list_packs().unwrap(), vec![1, 2, 3]);
        tier.remove_packs(&[2]).unwrap();
        assert!(tier.quarantined_packs().unwrap().is_empty());
        assert_eq!(backend.list_packs().unwrap(), vec![1, 3]);
    }

    /// Two packs that both hold `env`, the second also `other`.
    fn duplicated(backend: &SimObject, env: &[u8], other: &[u8]) {
        for (pid, envs) in [(1, vec![env]), (2, vec![env, other])] {
            let mut b = PackBuilder::new(DS, pid);
            for e in envs {
                b.push(e).unwrap();
            }
            backend.write_pack(pid, &b.finish().unwrap().0).unwrap();
            backend.sync_pack(pid).unwrap();
        }
        backend.sync_dir().unwrap();
    }

    #[test]
    fn damaged_duplicate_falls_back_to_the_other_pack() {
        for damaged in [1, 2] {
            let backend = SimObject::new();
            duplicated(&backend, &[0x11; 300], &[0x22; 300]);
            let tier = LocalTier::open(backend.clone(), DS, 64 << 10, 1024).unwrap();
            let a = chunk_address(&[0x11; 300]);
            backend
                .corrupt_pack_byte(damaged, PACK_HEADER_LEN + 5, 0x40)
                .unwrap();
            assert_eq!(tier.get_chunk(a).unwrap(), vec![0x11; 300]);
            // Staging it again finds the good copy, so nothing is written.
            tier.stage_chunk(vec![0x11; 300]).unwrap();
            tier.sync().unwrap();
            assert_eq!(tier.pack_ids().unwrap(), vec![1, 2]);
            // With both copies bad the read fails closed.
            backend
                .corrupt_pack_byte(3 - damaged, PACK_HEADER_LEN + 5, 0x40)
                .unwrap();
            assert_eq!(tier.get_chunk(a).unwrap_err().kind(), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn compaction_skips_and_reports_a_pack_with_an_unreadable_live_chunk() {
        let backend = SimObject::new();
        let tier = LocalTier::open(backend.clone(), DS, 64 << 10, 4096).unwrap();
        let mut addrs = Vec::new();
        for fill in 1..=4u8 {
            addrs.push(tier.stage_chunk(vec![fill; 400]).unwrap());
            if fill % 2 == 0 {
                tier.sync().unwrap();
            }
        }
        let live = BTreeSet::from([addrs[0], addrs[2]]);
        // Damage the live chunk of pack 1.
        let raw = backend.read_pack(1).unwrap();
        let at = raw.windows(8).position(|w| w == [1u8; 8]).unwrap();
        backend.corrupt_pack_byte(1, at, 0x80).unwrap();

        let out = tier.compact_packs(&[1, 2], &live).unwrap();
        assert_eq!(
            out.skipped,
            vec![SkippedPack {
                pack_id: 1,
                unreadable: vec![addrs[0]],
            }]
        );
        let done = out.compacted.unwrap();
        assert_eq!(done.source_pack_ids, vec![2]);
        tier.remove_packs(&done.source_pack_ids).unwrap();
        assert_eq!(tier.get_chunk(addrs[2]).unwrap(), vec![3; 400]);
        assert!(tier.pack_ids().unwrap().contains(&1), "kept for repair");
        // A damaged chunk that is dead does not matter.
        let live = BTreeSet::from([addrs[1]]);
        let out = tier.compact_packs(&[1], &live).unwrap();
        assert!(out.skipped.is_empty());
        assert_eq!(out.compacted.unwrap().source_pack_ids, vec![1]);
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
            let copy = mover.stage_compacted_pack(&packs, &live).unwrap();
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
    fn neighbours_are_announced_together() {
        type Ranges = (u64, Vec<(u64, u64)>);
        #[derive(Default)]
        struct Asked(SimObject, Mutex<Vec<Ranges>>);
        impl PackBackend for Asked {
            fn list_packs(&self) -> Result<Vec<u64>> {
                self.0.list_packs()
            }
            fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {
                self.0.write_pack(pack_id, bytes)
            }
            fn read_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
                self.0.read_pack(pack_id)
            }
            fn read_pack_range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
                self.0.read_pack_range(pack_id, offset, len)
            }
            fn will_need(&self, pack_id: u64, ranges: &[(u64, u64)]) {
                self.1.lock().unwrap().push((pack_id, ranges.to_vec()));
            }
            fn remove_pack(&self, pack_id: u64) -> Result<()> {
                self.0.remove_pack(pack_id)
            }
            fn sync_pack(&self, pack_id: u64) -> Result<()> {
                self.0.sync_pack(pack_id)
            }
            fn sync_dir(&self) -> Result<()> {
                self.0.sync_dir()
            }
        }
        let tier = LocalTier::open(Asked::default(), DS, 64 << 20, 32 << 20).unwrap();
        let len = 60 << 10;
        let all: Vec<_> = (0..8u8)
            .map(|i| tier.stage_chunk(vec![i; len]).unwrap())
            .collect();
        tier.sync().unwrap();
        let pack = tier.pack_ids().unwrap()[0];
        let mut spans = tier.sealed_pack(pack).unwrap().unwrap().spans;
        spans.sort_unstable_by_key(|s| s.1);
        let asked = |addrs: &[ChunkAddress]| {
            tier.will_need(addrs);
            std::mem::take(&mut *tier.backend.1.lock().unwrap())
        };
        let len = len as u64;
        let (first, at) = (spans[0], |i: usize| spans[i].1);
        assert_eq!(asked(&all), [(pack, vec![(first.1, 8 * len)])]);
        // One that is left out is read along, two are not. Asking twice changes nothing.
        let some = [spans[5].0, spans[0].0, spans[2].0, spans[0].0];
        let ranges = vec![(first.1, 3 * len), (at(5), len)];
        assert_eq!(asked(&some), [(pack, ranges)]);
        // Neither unknown chunks nor those in memory.
        let waiting = tier.stage_chunk(vec![9; 100]).unwrap();
        assert!(asked(&[waiting, chunk_address(b"none")]).is_empty());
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
