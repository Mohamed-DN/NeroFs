// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! [`NativeData`]: the production [`DataStore`] over the confined native storage plane
//! (`plan/phase-1/WP-1.5.md` §4.5, WP-1.4).
//!
//! # Host names
//!
//! A host file is named from its inode id alone (R-1.5-6); no client-supplied byte ever reaches
//! the host. For the id with low bytes `lo` (bits 0..8) and `mid` (bits 8..16) the file is
//! `<lo>/<mid>/<id>` below the plane root, every part in lowercase hex (two digits, two digits,
//! sixteen digits), for example `ef/cd/000000000000cdef`. The shards come from the **low**
//! bytes because ids are allocated in increasing order: the high bytes would put every file of
//! a small dataset in one directory. Shard directories are created on demand (mode `0700`,
//! files `0600`). Every path is a [`RelPath`] resolved by the plane relative to its root
//! descriptor, so a symlink planted in a shard directory is refused, never followed.
//!
//! # Semantics
//!
//! The effects match [`crate::data::SimData`], the reference behaviour: the same `Steady` and
//! `Recovery` rules (R-1.5-19), the same `Corrupt` for a missing file in `Steady`, the same
//! sticky failure contract (INV-2). One difference: `SimData` refuses sizes above 1 GiB, while
//! the host accepts anything the file system does, up to `i64::MAX`; beyond that the call is an
//! `InvalidArgument` that does not fail the store.
//!
//! # Maximum file size (R-1.8-6)
//!
//! [`DataStore::max_file_size`] is measured once when the store opens: a sparse scratch file in
//! the plane root is sized by bisection to the largest length the host accepts (16 TiB on ext4
//! with 4 KiB blocks), never above the soft `RLIMIT_FSIZE`, so the probe cannot raise `SIGXFSZ`.
//! The VFS refuses a larger size or write end before it logs the record. A limit that changes
//! after open (a remount) is still only caught when the effect is applied. If the
//! scratch file cannot be created or sized for another reason (a read-only or full data root),
//! the open does not fail: it logs a warning and uses the format maximum bounded by the soft
//! `RLIMIT_FSIZE`.
//!
//! # Descriptors
//!
//! A file that has been written, truncated or created since the last sync keeps its open
//! descriptor until the next successful [`DataStore::sync_dirty`]. This is required for
//! correctness, not a cache for speed: the host reports a writeback error once per open file
//! description, so syncing through a descriptor opened *after* the error could succeed and lose
//! data (R-1.4-16). Reads and size queries do not keep descriptors: each `read_at` opens the
//! file read-only (and `size` uses `stat`), so reads never contend with mutations. The set of
//! kept descriptors is bounded: at [`MAX_DIRTY_FILES`] the store runs an internal sync first.
//! That is safe, because data effects are applied only from records already durable in the
//! journal, and replay of any suffix converges (R-1.5-5).
//!
//! # Threading
//!
//! The state mutex is held across I/O: every mutation and `sync_dirty` waits for the backend
//! while holding it, so mutations are serialised (the plane's ordering rules, R-1.4-18, then
//! hold trivially). Use one dedicated applier thread for mutations, and never call them from a
//! backend pool worker (a wait on a worker job can deadlock a saturated pool). Reads take no
//! lock. Writes copy the payload once (`to_vec`) because the storage API takes an owned
//! `Vec<u8>` for a request that outlives the call; a borrowed slice cannot be queued.
//!
//! # New blocks and failed writes
//!
//! When a write to a newly allocated block fails, some file systems (ext4, seen on Linux 6.12)
//! keep the block in the file although its data never arrived. After the failure the dataset is
//! reopened and the journal replayed, which must therefore bring back every byte of such a block:
//!
//! - the VFS pads a write to whole blocks where the block holds no data yet
//!   ([`DataStore::exposed_block`], [`DataStore::has_data`]), so the record has them all;
//! - bytes past the end of the file are not in the record, so replay writes zeros there
//!   ([`DataStore::settle_end`]);
//! - `punch_hole` (the default one) writes zeros, and leaves a block alone that is a hole and only
//!   partly punched.
//!
//! Not covered: when the kernel fails a write in the background and drops the page, a read may show
//! the old contents until the next `sync_dirty` reports the error and fails the store. That is at
//! most one checkpoint interval (30 s by default). Also not covered is a journal of a version that
//! did not pad: a hole older than its last checkpoint cannot be told from data any more.
//!
//! # Durability
//!
//! The first time a process resolves an id by any mutation (create, write, truncate, remove,
//! including a removal that finds nothing), its leaf shard directory, its mid shard directory
//! and the root are marked dirty (R-1.5-22), once per directory per process. Entries that a
//! killed predecessor created in the page cache therefore reach the disk with the next sync,
//! even though replay finds the files already there.
//!
//! `sync_dirty` calls `fdatasync` on every kept descriptor (all submitted first, then awaited),
//! then `fsync` on every directory whose entries changed, deepest first: the leaf shard
//! directory for each create and unlink, the parent of every shard directory this process
//! creates, and the directories covered by R-1.5-22 (above). The dirty sets are empty after a
//! restart; replay from the last checkpoint rewrites every effect after it (see
//! [`crate::data`]). A created file that is there and empty is only synced again. `SimData` does not
//! tell the two apart; the tests of this module do.
//!
//! # Failure
//!
//! Any error other than `Corrupt` and `InvalidArgument` (the two precondition errors) makes the
//! store fail: every later mutation and `sync_dirty` returns `ReadOnly`; reads keep working. A
//! failed file or directory sync additionally trips the plane's own latch (R-1.4-16). The plane
//! does not let a caller trip that latch for a failed `write`, `truncate` or `unlink`, so for
//! those the store's own flag is the gate. `ENOSPC` (and quota exhaustion) arrive from the plane
//! already mapped to `NoSpace`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use nerofs_core::id::{DatasetId, DomainId, InodeId};
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_storage::backend::MAX_READ_BYTES;
use nerofs_storage::{
    Access, FileKind, IoBackend, IoClass, IoContext, NativeFile, NativePlane, RelPath,
    ResolvePolicy, SyncKind,
};

use crate::data::{ApplyMode, DataSpace, DataStore, MAX_IO};

/// Most descriptors kept for unsynced files; reaching it triggers an internal sync.
pub const MAX_DIRTY_FILES: usize = 512;

const FILE_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;
/// Largest offset or size the host takes (`off_t` is signed).
const MAX_HOST: u64 = u64::MAX >> 1;
/// Largest block size that is taken from the host.
const MAX_BLOCK: u64 = crate::record::MAX_BLOCK as u64;
/// Scratch file for the size probe, in the plane root (outside the `<lo>/<mid>/<id>` layout).
const PROBE_NAME: &str = ".max-file-size-probe";

/// The production [`DataStore`] over a [`NativePlane`]; see the module docs.
#[derive(Debug)]
pub struct NativeData {
    plane: NativePlane,
    ctx: IoContext,
    state: Mutex<State>,
    /// The host limit, measured once at open (R-1.8-6).
    max_file_size: u64,
    /// Descriptors kept for unsynced files before an internal sync.
    max_dirty_files: usize,
    /// Block size of the host file system.
    block: u64,
    synced: AtomicU64,
}

#[derive(Debug, Default)]
struct State {
    failed: bool,
    /// Files touched since the last successful sync, with their open descriptors.
    files: BTreeMap<u64, NativeFile>,
    /// Directories (path bytes, empty for the root) whose entries changed since the last sync.
    dirty_dirs: BTreeSet<Vec<u8>>,
    /// Directories this process already marked dirty once (R-1.5-22): entries that a previous
    /// process left in the page cache reach the disk with the first sync after the first resolve.
    covered: BTreeSet<Vec<u8>>,
}

fn zero_bytes(n: u64) -> Vec<u8> {
    vec![0; usize::try_from(n).unwrap_or(0)]
}

fn corrupt() -> Error {
    Error::new(
        ErrorKind::Corrupt,
        "data file missing for a live inode (native store)",
    )
}

fn shard1(id: InodeId) -> String {
    format!("{:02x}", id.get() & 0xff)
}

fn shard2(id: InodeId) -> String {
    format!("{:02x}/{:02x}", id.get() & 0xff, (id.get() >> 8) & 0xff)
}

fn file_name(id: InodeId) -> String {
    format!("{}/{:016x}", shard2(id), id.get())
}

fn rel(s: &str) -> Result<RelPath> {
    RelPath::try_from(s)
}

fn rel_bytes(b: &[u8]) -> Result<RelPath> {
    if b.is_empty() {
        Ok(RelPath::root())
    } else {
        RelPath::new(b)
    }
}

fn depth(b: &[u8]) -> usize {
    if b.is_empty() {
        0
    } else {
        b.iter().filter(|c| **c == b'/').count() + 1
    }
}

fn check_host_range(off: u64, len: usize) -> Result<()> {
    let ok = u64::try_from(len)
        .ok()
        .and_then(|l| off.checked_add(l))
        .is_some_and(|end| end <= MAX_HOST);
    if ok {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidArgument,
            "offset plus length beyond what the host file system takes",
        ))
    }
}

impl NativeData {
    /// Opens the store on the operator-configured `root` (the plane's confinement and ownership
    /// rules apply, see [`NativePlane::open`]).
    ///
    /// # Errors
    ///
    /// As [`NativePlane::open`].
    pub fn open(root: &Path, dataset: DatasetId, backend: Arc<dyn IoBackend>) -> Result<Self> {
        let plane = NativePlane::open(root, ResolvePolicy::Auto, backend)?;
        Self::new(plane, dataset)
    }

    /// A store over an already opened plane. The failure state is two things: this store's own
    /// flag (set by any failed `write`, `truncate`, `create` or `unlink`) and the plane's latch
    /// (tripped by a failed file or directory sync). A mutation is refused if either is set.
    /// It measures the host's maximum file size (see the module docs).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the host takes no size above 0. A probe that cannot run
    /// at all (read-only root, no space, permission) is logged at `warn` and the limit becomes
    /// the format maximum bounded by `RLIMIT_FSIZE`; the open still succeeds.
    pub fn new(plane: NativePlane, dataset: DatasetId) -> Result<Self> {
        let ctx = IoContext::new(dataset, IoClass::Foreground);
        let max_file_size = match plane.probe_max_file_size(ctx.clone(), &rel(PROBE_NAME)?) {
            Ok(max) => max,
            // The host answered "too large" to every size: nothing can be stored here.
            Err(e) if e.kind() == ErrorKind::InvalidArgument => return Err(e),
            // The probe could not run at all (read-only root, no space, no permission, no free
            // inode): open anyway, so a damaged or read-only dataset can still be inspected
            // (M-2). Without a measurement the limit is the format maximum, bounded by the soft
            // `RLIMIT_FSIZE` so a later write cannot raise `SIGXFSZ`.
            Err(e) => {
                let fallback = MAX_HOST.min(NativePlane::fsize_limit());
                tracing::warn!(
                    error = %e,
                    fallback_max_file_size = fallback,
                    "cannot measure the host's maximum file size; using the format maximum \
                     bounded by RLIMIT_FSIZE"
                );
                fallback
            }
        };
        // Anything unusual (a pseudo file system, the large records of a copy-on-write one) falls
        // back to the usual page size.
        let block = Some(plane.statvfs()?.block_bytes)
            .filter(|b| b.is_power_of_two() && (512..=MAX_BLOCK).contains(b))
            .unwrap_or(4096);
        Ok(Self {
            plane,
            block,
            ctx,
            state: Mutex::new(State::default()),
            max_file_size,
            max_dirty_files: MAX_DIRTY_FILES,
            synced: AtomicU64::new(0),
        })
    }

    /// Bounds the descriptors kept for unsynced files to `n` (1 to [`MAX_DIRTY_FILES`]), for a
    /// process whose limit of open files does not leave room for the default. Running out of
    /// descriptors fails the dataset, a lower bound only syncs more often.
    #[must_use]
    pub fn with_max_dirty_files(mut self, n: usize) -> Self {
        self.max_dirty_files = n.clamp(1, MAX_DIRTY_FILES);
        self
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "native data store lock poisoned"))
    }

    fn writable(st: &State) -> Result<()> {
        if st.failed {
            Err(Error::new(
                ErrorKind::ReadOnly,
                "data store has failed; reopen the dataset after recovery",
            ))
        } else {
            Ok(())
        }
    }

    /// Fails the store on every error except `Corrupt`. The adapter's own argument checks
    /// (`InvalidArgument`) run before this and never reach it; any other error from the host
    /// counts, including an `InvalidArgument` that the plane itself reports.
    fn track<T>(st: &mut State, r: Result<T>) -> Result<T> {
        if let Err(e) = &r
            && e.kind() != ErrorKind::Corrupt
        {
            st.failed = true;
        }
        r
    }

    /// Frees descriptors by syncing when the dirty set is full.
    fn make_room(&self, st: &mut State) -> Result<()> {
        if st.files.len() >= self.max_dirty_files {
            self.sync_locked(st)?;
        }
        Ok(())
    }

    fn try_create(&self, path: &RelPath) -> Result<Option<NativeFile>> {
        match self.plane.create(path, FILE_MODE) {
            Ok(f) => Ok(Some(f)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn make_shards(&self, st: &mut State, id: InodeId) -> Result<()> {
        for (dir, parent) in [(shard1(id), String::new()), (shard2(id), shard1(id))] {
            match self.plane.mkdir(&rel(&dir)?, DIR_MODE) {
                Ok(()) => {
                    // The new directory is an entry of its parent.
                    st.dirty_dirs.insert(parent.into_bytes());
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// R-1.5-22: the first time this process resolves an id by any mutation, its leaf shard
    /// directory, its mid shard directory and the root are marked dirty, so entries (or shard
    /// directories) that a killed process left in the page cache reach the disk with the next
    /// sync. Each directory is covered once per process.
    fn cover(st: &mut State, id: InodeId) {
        for dir in [Vec::new(), shard1(id).into_bytes(), shard2(id).into_bytes()] {
            if !st.covered.contains(&dir) {
                st.covered.insert(dir.clone());
                st.dirty_dirs.insert(dir);
            }
        }
    }

    /// As `cover`, for a removal that found no file: only directories that exist.
    fn cover_existing(&self, st: &mut State, id: InodeId) -> Result<()> {
        for dir in [Vec::new(), shard1(id).into_bytes(), shard2(id).into_bytes()] {
            if !dir.is_empty() {
                match self.plane.stat(&rel_bytes(&dir)?) {
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::NotFound => break,
                    Err(e) => return Err(e),
                }
            }
            if !st.covered.contains(&dir) {
                st.covered.insert(dir.clone());
                st.dirty_dirs.insert(dir);
            }
        }
        Ok(())
    }

    /// Opens a data file; anything that is not a regular file is `Corrupt`.
    fn open_regular(&self, id: InodeId, access: Access) -> Result<NativeFile> {
        self.plane
            .open_file(&rel(&file_name(id))?, access)
            .map_err(|e| match e.kind() {
                ErrorKind::InvalidArgument | ErrorKind::IsADirectory => Error::new(
                    ErrorKind::Corrupt,
                    "a data file name holds something that is not a regular file",
                ),
                _ => e,
            })
    }

    /// The kept descriptor of a file that is being created or truncated to 0, creating the file
    /// (and its shard directories) if missing. The flag says whether it is empty for certain.
    fn create_or_open(&self, st: &mut State, id: InodeId) -> Result<(NativeFile, bool)> {
        if let Some(f) = st.files.get(&id.get()) {
            // It may have been written since.
            return Ok((f.clone(), false));
        }
        self.make_room(st)?;
        let path = rel(&file_name(id))?;
        let first = match self.try_create(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                self.make_shards(st, id)?;
                self.try_create(&path)?
            }
            other => other?,
        };
        let (file, created) = match first {
            Some(f) => (f, true),
            None => (self.open_regular(id, Access::ReadWrite)?, false),
        };
        if created {
            st.dirty_dirs.insert(shard2(id).into_bytes());
        }
        Self::cover(st, id);
        st.files.insert(id.get(), file.clone());
        let empty = file.opened_len() == 0;
        Ok((file, empty))
    }

    /// The kept descriptor of a file about to be written or truncated, per `mode`.
    fn mutable_handle(&self, st: &mut State, id: InodeId, mode: ApplyMode) -> Result<NativeFile> {
        if let Some(f) = st.files.get(&id.get()) {
            return Ok(f.clone());
        }
        self.make_room(st)?;
        match self.open_regular(id, Access::ReadWrite) {
            Ok(f) => {
                st.files.insert(id.get(), f.clone());
                Self::cover(st, id);
                Ok(f)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => match mode {
                ApplyMode::Steady => Err(corrupt()),
                ApplyMode::Recovery => Ok(self.create_or_open(st, id)?.0),
            },
            Err(e) => Err(e),
        }
    }

    fn sync_locked(&self, st: &mut State) -> Result<()> {
        let r = self.sync_inner(st);
        if r.is_err() {
            st.failed = true;
        }
        r
    }

    fn sync_inner(&self, st: &mut State) -> Result<()> {
        let mut pending = Vec::with_capacity(st.files.len());
        let mut first_err: Option<Error> = None;
        for file in st.files.values() {
            match self.plane.sync(self.ctx.clone(), file, SyncKind::Data) {
                Ok(p) => pending.push(p),
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        // Await every request, so none is dropped half-way.
        for p in pending {
            if let Err(e) = p.wait() {
                first_err.get_or_insert(e);
            }
            self.synced.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        let mut dirs: Vec<&Vec<u8>> = st.dirty_dirs.iter().collect();
        dirs.sort_by_key(|d| Reverse(depth(d)));
        for d in dirs {
            self.plane.sync_dir(&rel_bytes(d)?)?;
            self.synced.fetch_add(1, Ordering::Relaxed);
        }
        st.files.clear();
        st.dirty_dirs.clear();
        Ok(())
    }

    fn create_empty_locked(&self, st: &mut State, id: InodeId) -> Result<()> {
        let (file, empty) = self.create_or_open(st, id)?;
        // After a crash most files are there and empty already. Leaving them alone is much faster. They are
        // synced all the same: whoever emptied them may have been killed before that.
        if !empty {
            self.plane.set_len(self.ctx.clone(), &file, 0)?.wait()?;
        }
        Ok(())
    }

    fn write_locked(
        &self,
        st: &mut State,
        id: InodeId,
        off: u64,
        bytes: &[u8],
        mode: ApplyMode,
    ) -> Result<()> {
        let file = self.mutable_handle(st, id, mode)?;
        if bytes.is_empty() {
            // As SimData: an empty write past the end still extends the file to `off`.
            let size = self.plane.stat(&rel(&file_name(id))?)?.size;
            if size < off {
                self.plane.set_len(self.ctx.clone(), &file, off)?.wait()?;
            }
            return Ok(());
        }
        self.plane
            .write(self.ctx.clone(), &file, off, bytes.to_vec())?
            .wait()
    }

    fn settle_end_locked(&self, st: &mut State, id: InodeId, size: u64) -> Result<()> {
        let file = self.mutable_handle(st, id, ApplyMode::Recovery)?;
        let set_len = || self.plane.set_len(self.ctx.clone(), &file, size)?.wait();
        set_len()?;
        let start = size - size % self.block;
        if start == size || !self.has_data(id, start, self.block)? {
            return Ok(());
        }
        // Explicit zeros: a file system may skip a size change that changes nothing.
        let end = start.saturating_add(self.block).min(self.max_file_size);
        let Some(zeros) = end.checked_sub(size).filter(|n| *n > 0) else {
            return Ok(());
        };
        self.plane
            .write(self.ctx.clone(), &file, size, zero_bytes(zeros))?
            .wait()?;
        set_len()
    }

    fn remove_locked(&self, st: &mut State, id: InodeId, mode: ApplyMode) -> Result<()> {
        match self.plane.unlink(&rel(&file_name(id))?) {
            Ok(()) => {
                st.files.remove(&id.get());
                st.dirty_dirs.insert(shard2(id).into_bytes());
                Self::cover(st, id);
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                st.files.remove(&id.get());
                self.cover_existing(st, id)?;
                match mode {
                    ApplyMode::Steady => Err(corrupt()),
                    ApplyMode::Recovery => Ok(()),
                }
            }
            // A directory at a data-file name is damage, not a host fault: `Corrupt`, which
            // does not fail the store (as for every other non-regular data file).
            Err(e) if e.kind() == ErrorKind::IsADirectory => Err(Error::new(
                ErrorKind::Corrupt,
                "a data file name holds something that is not a regular file",
            )),
            Err(e) => Err(e),
        }
    }
}

impl DataStore for NativeData {
    fn max_file_size(&self) -> u64 {
        self.max_file_size
    }

    fn space(&self) -> Result<DataSpace> {
        let s = self.plane.statvfs()?;
        Ok(DataSpace {
            total_bytes: s.total_bytes,
            free_bytes: s.free_bytes,
            avail_bytes: s.avail_bytes,
            total_files: s.total_files,
            free_files: s.free_files,
            avail_files: s.avail_files,
        })
    }

    fn host_room(&self) -> Result<Option<HostRoom>> {
        self.plane.host_room().map(Some)
    }

    /// The file and the two directories of [`shard2`].
    fn files_per_create(&self) -> u64 {
        3
    }

    fn create_empty(&self, id: InodeId, _domain: DomainId) -> Result<()> {
        let mut st = self.lock()?;
        Self::writable(&st)?;
        let r = self.create_empty_locked(&mut st, id);
        Self::track(&mut st, r)
    }

    fn write_at(&self, id: InodeId, off: u64, bytes: &[u8], mode: ApplyMode) -> Result<()> {
        check_host_range(off, bytes.len())?;
        let mut st = self.lock()?;
        Self::writable(&st)?;
        let r = self.write_locked(&mut st, id, off, bytes, mode);
        Self::track(&mut st, r)
    }

    fn truncate(&self, id: InodeId, size: u64, mode: ApplyMode) -> Result<()> {
        check_host_range(size, 0)?;
        let mut st = self.lock()?;
        Self::writable(&st)?;
        let r = self.mutable_handle(&mut st, id, mode).and_then(|file| {
            self.plane
                .set_len(self.ctx.clone(), &file, size)
                .and_then(nerofs_storage::Pending::wait)
        });
        Self::track(&mut st, r)
    }

    fn exposed_block(&self) -> Option<u64> {
        Some(self.block)
    }

    fn has_data(&self, id: InodeId, off: u64, len: u64) -> Result<bool> {
        match self.plane.has_data(&rel(&file_name(id))?, off, len) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            other => other,
        }
    }

    fn settle_end(&self, id: InodeId, size: u64) -> Result<()> {
        check_host_range(size, 0)?;
        let mut st = self.lock()?;
        Self::writable(&st)?;
        let r = self.settle_end_locked(&mut st, id, size);
        Self::track(&mut st, r)
    }

    fn remove(&self, id: InodeId, mode: ApplyMode) -> Result<()> {
        let mut st = self.lock()?;
        Self::writable(&st)?;
        let r = self.remove_locked(&mut st, id, mode);
        Self::track(&mut st, r)
    }

    fn read_at(&self, id: InodeId, off: u64, len: usize) -> Result<Vec<u8>> {
        if len > MAX_IO {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "read length above MAX_IO",
            ));
        }
        // A fresh read-only descriptor sees the page cache, so no lock and no kept handle.
        let file = self.open_regular(id, Access::Read)?;
        let mut out = Vec::new();
        let mut at = off;
        let mut remaining = len;
        while remaining > 0 && at <= MAX_HOST {
            let room = usize::try_from(MAX_HOST - at).unwrap_or(usize::MAX);
            let n = remaining.min(MAX_READ_BYTES).min(room);
            if n == 0 {
                break;
            }
            let chunk = self.plane.read(self.ctx.clone(), &file, at, n)?.wait()?;
            let got = chunk.len();
            out.extend_from_slice(&chunk);
            if got < n {
                break;
            }
            remaining -= n;
            at = at.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        }
        Ok(out)
    }

    fn size(&self, id: InodeId) -> Result<Option<u64>> {
        match self.plane.stat(&rel(&file_name(id))?) {
            Ok(a) if a.kind == FileKind::File => Ok(Some(a.size)),
            Ok(_) => Err(Error::new(
                ErrorKind::Corrupt,
                "a data file name holds something that is not a regular file",
            )),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn for_each_file(&self, f: &mut dyn FnMut(InodeId) -> Result<()>) -> Result<()> {
        // `<lo>/<mid>/<id>`; whatever does not follow the layout is not a data file.
        let shards = |path: &RelPath| -> Result<Vec<String>> {
            let names = self.plane.readdir(path)?.into_iter();
            let names = names.filter_map(|e| String::from_utf8(e.name).ok());
            Ok(names
                .filter(|n| n.len() == 2 && n.bytes().all(|b| b.is_ascii_hexdigit()))
                .collect())
        };
        for lo in shards(&RelPath::root())? {
            for mid in shards(&rel(&lo)?)? {
                for entry in self.plane.readdir(&rel(&format!("{lo}/{mid}"))?)? {
                    let id = std::str::from_utf8(&entry.name)
                        .ok()
                        .and_then(|n| u64::from_str_radix(n, 16).ok())
                        .and_then(InodeId::new);
                    if let Some(id) = id
                        && file_name(id).as_bytes()
                            == [lo.as_bytes(), mid.as_bytes(), &entry.name].join(&b'/')
                    {
                        f(id)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn sync_dirty(&self) -> Result<()> {
        let mut st = self.lock()?;
        Self::writable(&st)?;
        self.sync_locked(&mut st)
    }

    fn files_synced(&self) -> u64 {
        self.synced.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests build and inspect host trees directly, outside the plane"
)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use nerofs_core::ErrorKind;
    use nerofs_core::id::{DatasetId, DomainId, InodeId};
    use nerofs_core::rand::{Rng, SeededRng};
    use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};

    use super::{MAX_DIRTY_FILES, NativeData};
    use crate::data::MAX_IO;
    use crate::data::{ApplyMode, DataStore, SimData};
    use nerofs_storage::NativePlane;

    use ApplyMode::{Recovery, Steady};

    /// These stores keep plain files and ignore the domain.
    const DOMAIN: DomainId = DomainId::from_bytes([0; 16]);

    fn id(n: u64) -> InodeId {
        InodeId::new(n).unwrap()
    }

    fn kind<T: std::fmt::Debug>(r: nerofs_core::Result<T>) -> ErrorKind {
        r.unwrap_err().kind()
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        backend: Arc<dyn IoBackend>,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("data");
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let backend: Arc<dyn IoBackend> =
                Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
            Self {
                _tmp: tmp,
                root,
                backend,
            }
        }

        fn open_result(&self) -> nerofs_core::Result<NativeData> {
            NativeData::open(
                &self.root,
                DatasetId::from_bytes([7; 16]),
                Arc::clone(&self.backend),
            )
        }

        fn open(&self) -> NativeData {
            NativeData::open(
                &self.root,
                DatasetId::from_bytes([7; 16]),
                Arc::clone(&self.backend),
            )
            .unwrap()
        }
    }

    /// Every path below `dir`, relative, with `/` separators; directories end in `/`.
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        for n in names {
            let p = dir.join(&n);
            let rel = format!("{prefix}{n}");
            if fs::symlink_metadata(&p).unwrap().is_dir() {
                out.push(format!("{rel}/"));
                walk(&p, &format!("{rel}/"), out);
            } else {
                out.push(rel);
            }
        }
    }

    /// Replaying a CREATE empties the file, and leaves one alone that is empty already.
    #[test]
    fn a_replayed_create_touches_only_files_that_hold_something() {
        let f = Fixture::new();
        let data = f.open();
        for n in 1..4 {
            data.create_empty(id(n), DOMAIN).unwrap();
        }
        data.write_at(id(2), 0, b"later", Steady).unwrap();
        data.sync_dirty().unwrap();
        drop(data);
        let path = |n| f.root.join(super::file_name(id(n)));
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        for n in 1..4 {
            let file = fs::File::options().write(true).open(path(n)).unwrap();
            file.set_modified(old).unwrap();
        }

        let data = f.open();
        for n in 1..4 {
            data.create_empty(id(n), DOMAIN).unwrap();
        }
        // The descriptor of this one is kept, and it was empty when it was opened.
        data.write_at(id(3), 0, b"again", Steady).unwrap();
        data.create_empty(id(3), DOMAIN).unwrap();
        data.sync_dirty().unwrap();
        for n in 1..4 {
            assert_eq!(data.size(id(n)).unwrap(), Some(0), "{n}");
        }
        let modified = |n| fs::metadata(path(n)).unwrap().modified().unwrap();
        assert_eq!(modified(1), old);
        assert!(modified(2) > old);
    }

    #[test]
    fn max_file_size_is_measured_once_and_leaves_no_scratch_file() {
        // R-1.8-6: the host limit is a property of the open store; the probe file is gone.
        let fx = Fixture::new();
        let d = fx.open();
        assert!(d.max_file_size() >= 1 << 30, "{}", d.max_file_size());
        assert!(d.max_file_size() <= super::MAX_HOST);
        let mut seen = Vec::new();
        walk(&fx.root, "", &mut seen);
        assert!(seen.is_empty(), "nothing is left in the root: {seen:?}");
        // A leftover from a killed probe does not stop the next open.
        drop(d);
        fs::write(fx.root.join(super::PROBE_NAME), b"stale").unwrap();
        assert!(fx.open().max_file_size() >= 1 << 30);
        let mut seen = Vec::new();
        walk(&fx.root, "", &mut seen);
        assert!(seen.is_empty(), "{seen:?}");
    }

    #[test]
    fn a_probe_that_cannot_run_falls_back_instead_of_failing_the_open() {
        // M-2: a data root that cannot take the scratch file (here: no write permission) must
        // not stop the open; the limit falls back to the format maximum under RLIMIT_FSIZE.
        let fx = Fixture::new();
        fs::set_permissions(&fx.root, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::File::create(fx.root.join("w")).is_ok() {
            return; // root ignores the permission bits
        }
        let opened = fx.open_result();
        fs::set_permissions(&fx.root, fs::Permissions::from_mode(0o700)).unwrap();
        let d = opened.unwrap();
        assert_eq!(
            d.max_file_size(),
            super::MAX_HOST.min(NativePlane::fsize_limit())
        );
    }

    #[test]
    fn holes_are_told_from_data_and_the_end_is_settled() {
        let fx = Fixture::new();
        let d = fx.open();
        let b = d.exposed_block().unwrap();
        assert!(!d.has_data(id(2), 0, b).unwrap(), "no such file");
        d.create_empty(id(2), DOMAIN).unwrap();
        d.truncate(id(2), 5 * b, Steady).unwrap();
        d.write_at(id(2), 2 * b, &vec![7; b as usize], Steady)
            .unwrap();
        for synced in [false, true] {
            let seen: Vec<bool> = (0..6)
                .map(|i| d.has_data(id(2), i * b, b).unwrap())
                .collect();
            assert_eq!(seen, [false, false, true, false, false, false], "{synced}");
            d.sync_dirty().unwrap();
        }
        // A punch leaves the holes at its two ends alone.
        d.punch_hole(id(2), b + 1, 3 * b, Steady).unwrap();
        assert!(!d.has_data(id(2), b, b).unwrap());
        assert!(!d.has_data(id(2), 4 * b, b).unwrap());
        assert_eq!(
            d.read_at(id(2), 0, MAX_IO).unwrap(),
            vec![0; 5 * b as usize]
        );
        // The end: what is behind it goes away, a hole stays a hole.
        d.write_at(id(2), 0, &vec![9; 2 * b as usize], Steady)
            .unwrap();
        d.settle_end(id(2), b + 10).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), Some(b + 10));
        d.truncate(id(2), 3 * b, Steady).unwrap();
        let mut want = vec![9; b as usize + 10];
        want.resize(3 * b as usize, 0);
        assert_eq!(d.read_at(id(2), 0, MAX_IO).unwrap(), want);
        d.settle_end(id(2), 2 * b + 10).unwrap();
        assert!(!d.has_data(id(2), 2 * b, b).unwrap());
        assert_eq!(d.size(id(2)).unwrap(), Some(2 * b + 10));
        d.sync_dirty().unwrap();
    }

    #[test]
    fn create_write_read_size_truncate_remove() {
        let fx = Fixture::new();
        let d = fx.open();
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
        assert_eq!(d.read_at(id(2), 0, 0).unwrap(), b"");
        d.truncate(id(2), 3, Steady).unwrap();
        assert_eq!(d.read_at(id(2), 0, 10).unwrap(), b"\0\0a");
        d.truncate(id(2), 5, Steady).unwrap();
        assert_eq!(d.read_at(id(2), 0, 10).unwrap(), b"\0\0a\0\0");
        d.create_empty(id(2), DOMAIN).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), Some(0));
        d.write_at(id(2), 0, b"x", Steady).unwrap();
        d.remove(id(2), Steady).unwrap();
        assert_eq!(d.size(id(2)).unwrap(), None);
        assert_eq!(kind(d.remove(id(2), Steady)), ErrorKind::Corrupt);
        d.remove(id(2), Recovery).unwrap();
        d.remove(id(99), Recovery).unwrap();
        d.sync_dirty().unwrap();
    }

    #[test]
    fn steady_mode_missing_file_is_corrupt_recovery_creates_it() {
        let fx = Fixture::new();
        let d = fx.open();
        assert_eq!(kind(d.write_at(id(5), 0, b"a", Steady)), ErrorKind::Corrupt);
        assert_eq!(kind(d.truncate(id(5), 1, Steady)), ErrorKind::Corrupt);
        // Corrupt is a precondition error: the store stays writable.
        d.write_at(id(5), 1, b"a", Recovery).unwrap();
        assert_eq!(d.read_at(id(5), 0, 9).unwrap(), b"\0a");
        d.remove(id(5), Steady).unwrap();
        d.truncate(id(5), 3, Recovery).unwrap();
        assert_eq!(d.size(id(5)).unwrap(), Some(3));
        d.write_at(id(5), 0, b"zz", Recovery).unwrap();
        d.write_at(id(5), 2, b"y", Recovery).unwrap();
        assert_eq!(d.read_at(id(5), 0, 9).unwrap(), b"zzy");
        // Recovery after the shard directories exist but the file does not.
        d.remove(id(5), Steady).unwrap();
        d.write_at(id(5), 0, b"q", Recovery).unwrap();
        assert_eq!(d.read_at(id(5), 0, 9).unwrap(), b"q");
        d.sync_dirty().unwrap();
    }

    #[test]
    fn oversized_arguments_are_rejected_without_failing_the_store() {
        let fx = Fixture::new();
        let d = fx.open();
        d.create_empty(id(1), DOMAIN).unwrap();
        assert_eq!(
            kind(d.truncate(id(1), u64::MAX, Steady)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(d.write_at(id(1), u64::MAX, b"a", Steady)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(d.write_at(id(1), u64::MAX >> 1, b"a", Steady)),
            ErrorKind::InvalidArgument
        );
        // A refused request creates nothing, even in Recovery.
        assert_eq!(
            kind(d.write_at(id(77), u64::MAX, b"a", Recovery)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(d.size(id(77)).unwrap(), None);
        d.write_at(id(1), 0, b"a", Steady).unwrap();
        d.sync_dirty().unwrap();
    }

    #[test]
    fn reads_are_bounded_by_max_io_in_both_stores() {
        let fx = Fixture::new();
        let d = fx.open();
        let sim = SimData::new();
        for s in [&d as &dyn DataStore, &sim] {
            s.create_empty(id(3), DOMAIN).unwrap();
            s.write_at(id(3), MAX_IO as u64, b"end", Steady).unwrap();
            let all = s.read_at(id(3), 0, MAX_IO).unwrap();
            assert_eq!(all.len(), MAX_IO);
            assert_eq!(s.read_at(id(3), MAX_IO as u64, MAX_IO).unwrap(), b"end");
            assert_eq!(
                kind(s.read_at(id(3), 0, MAX_IO + 1)),
                ErrorKind::InvalidArgument
            );
            assert_eq!(
                kind(s.read_at(id(3), 0, usize::MAX)),
                ErrorKind::InvalidArgument
            );
            // The bound is checked before the lookup.
            assert_eq!(
                kind(s.read_at(id(4), 0, MAX_IO + 1)),
                ErrorKind::InvalidArgument
            );
            assert_eq!(kind(s.read_at(id(4), 0, 1)), ErrorKind::NotFound);
            // A refused read does not fail the store.
            s.write_at(id(3), 0, b"x", Steady).unwrap();
        }
    }

    #[test]
    fn entries_left_by_a_killed_process_are_covered_by_the_next_sync() {
        let fx = Fixture::new();
        let dirs = |d: &NativeData| d.state.lock().unwrap().dirty_dirs.clone();
        let want: std::collections::BTreeSet<Vec<u8>> = [&b""[..], b"01", b"01/01"]
            .iter()
            .map(|s| s.to_vec())
            .collect();
        {
            // Process A: creates shard 01/01 and file 0x0101, then is killed before any sync.
            let a = fx.open();
            a.create_empty(id(0x0101), DOMAIN).unwrap();
            a.write_at(id(0x0101), 0, b"abc", Steady).unwrap();
        }
        // Process B replays the same effects; the file is already there.
        for variant in 0..4u64 {
            let b = fx.open();
            assert!(dirs(&b).is_empty());
            match variant {
                0 => b.create_empty(id(0x0101), DOMAIN).unwrap(),
                1 => b.write_at(id(0x0101), 0, b"abc", Steady).unwrap(),
                2 => b.truncate(id(0x0101), 3, Steady).unwrap(),
                _ => b.write_at(id(0x0101), 0, b"abc", Recovery).unwrap(),
            }
            assert_eq!(dirs(&b), want, "variant {variant}");
            b.sync_dirty().unwrap();
            assert!(dirs(&b).is_empty());
            // Covered once per process: a second resolve adds nothing.
            b.write_at(id(0x0101), 1, b"z", Steady).unwrap();
            assert!(dirs(&b).is_empty());
            // Another id in the same shard directories needs no extra coverage either.
            b.create_empty(id(0x1_0101 + variant * 0x1_0000), DOMAIN)
                .unwrap();
            assert_eq!(dirs(&b), std::iter::once(b"01/01".to_vec()).collect());
            b.sync_dirty().unwrap();
        }
        // A removal: the leaf is covered even when the file is already gone (Recovery).
        let c = fx.open();
        c.remove(id(0x0101), Recovery).unwrap();
        assert_eq!(dirs(&c), want);
        c.sync_dirty().unwrap();
        let e = fx.open();
        e.remove(id(0x0101), Recovery).unwrap();
        assert_eq!(dirs(&e), want);
        e.sync_dirty().unwrap();
        // A removal whose shard directories do not exist covers nothing that is missing.
        let g = fx.open();
        g.remove(id(0x0202), Recovery).unwrap();
        assert_eq!(dirs(&g), std::iter::once(Vec::new()).collect());
        g.sync_dirty().unwrap();
        assert_eq!(kind(g.remove(id(0x0203), Steady)), ErrorKind::Corrupt);
    }

    #[test]
    fn a_non_regular_data_file_is_corrupt_and_does_not_fail_the_store() {
        let fx = Fixture::new();
        let d = fx.open();
        d.create_empty(id(0xcdef), DOMAIN).unwrap();
        d.sync_dirty().unwrap();
        fs::remove_file(fx.root.join("ef/cd/000000000000cdef")).unwrap();
        fs::create_dir(fx.root.join("ef/cd/000000000000cdef")).unwrap();
        assert_eq!(kind(d.read_at(id(0xcdef), 0, 1)), ErrorKind::Corrupt);
        assert_eq!(kind(d.size(id(0xcdef))), ErrorKind::Corrupt);
        assert_eq!(
            kind(d.write_at(id(0xcdef), 0, b"a", Steady)),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(d.truncate(id(0xcdef), 1, Recovery)),
            ErrorKind::Corrupt
        );
        assert_eq!(kind(d.remove(id(0xcdef), Steady)), ErrorKind::Corrupt);
        assert_eq!(kind(d.remove(id(0xcdef), Recovery)), ErrorKind::Corrupt);
        d.create_empty(id(1), DOMAIN).unwrap();
    }

    /// A shard directory replaced by a regular file makes the host refuse, a real fault.
    fn shard_replaced_by_file(fx: &Fixture) {
        fs::rename(fx.root.join("ef/cd"), fx.root.join("ef/cd.moved")).unwrap();
        fs::write(fx.root.join("ef/cd"), b"not a directory").unwrap();
    }

    #[test]
    fn a_failed_write_truncate_or_unlink_fails_the_store() {
        for op in 0..3 {
            let fx = Fixture::new();
            let d = fx.open();
            d.create_empty(id(0xcdef), DOMAIN).unwrap();
            d.create_empty(id(1), DOMAIN).unwrap();
            d.write_at(id(1), 0, b"one", Steady).unwrap();
            d.sync_dirty().unwrap();
            shard_replaced_by_file(&fx);
            let e = match op {
                0 => kind(d.write_at(id(0xcdef), 0, b"a", Steady)),
                1 => kind(d.truncate(id(0xcdef), 1, Steady)),
                _ => kind(d.remove(id(0xcdef), Steady)),
            };
            assert_ne!(e, ErrorKind::Corrupt, "op {op}");
            assert_eq!(
                kind(d.create_empty(id(2), DOMAIN)),
                ErrorKind::ReadOnly,
                "op {op}"
            );
            assert_eq!(kind(d.sync_dirty()), ErrorKind::ReadOnly, "op {op}");
            assert_eq!(d.read_at(id(1), 0, 9).unwrap(), b"one");
        }
    }

    #[test]
    fn shard_layout_and_names_stay_inside_the_root() {
        let fx = Fixture::new();
        let d = fx.open();
        let ids = [1u64, 2, 0xcdef, 0x0123_4567_89ab_cdef, u64::MAX, 1 << 40];
        for n in ids {
            d.create_empty(id(n), DOMAIN).unwrap();
            d.write_at(id(n), 0, &n.to_le_bytes(), Steady).unwrap();
        }
        d.sync_dirty().unwrap();
        // The documented example.
        assert_eq!(
            fs::read(fx.root.join("ef/cd/000000000000cdef")).unwrap(),
            0xcdef_u64.to_le_bytes()
        );
        assert!(fx.root.join("ef/cd/0123456789abcdef").exists());
        assert!(fx.root.join("00/00/0000010000000000").exists());
        // Every entry is a shard directory (two hex digits) or an id file (sixteen).
        let mut all = Vec::new();
        walk(&fx.root, "", &mut all);
        let hex = |s: &str, n: usize| {
            s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        let mut files = 0;
        let mut unexpected: Vec<String> = Vec::new();
        for p in &all {
            let parts: Vec<&str> = p.trim_end_matches('/').split('/').collect();
            match (parts.len(), p.ends_with('/')) {
                (1 | 2, true) => assert!(parts.iter().all(|s| hex(s, 2)), "{p}"),
                (3, false) => {
                    assert!(
                        hex(parts[0], 2) && hex(parts[1], 2) && hex(parts[2], 16),
                        "{p}"
                    );
                    files += 1;
                }
                _ => unexpected.push(p.clone()),
            }
        }
        assert!(unexpected.is_empty(), "unexpected entries {unexpected:?}");
        assert_eq!(files, ids.len());
        // Nothing next to the root either.
        let sibling: Vec<_> = fs::read_dir(fx.root.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(sibling, vec![std::ffi::OsString::from("data")]);
        // Removing a file removes only that file.
        d.remove(id(0xcdef), Steady).unwrap();
        assert!(!fx.root.join("ef/cd/000000000000cdef").exists());
        assert!(fx.root.join("ef/cd").is_dir());
    }

    #[test]
    fn a_planted_symlink_is_refused_and_nothing_escapes() {
        let fx = Fixture::new();
        let outside = fx.root.parent().unwrap().join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, fx.root.join("ab")).unwrap();
        let d = fx.open();
        // Low byte 0xab: the shard directory is the planted link.
        assert_eq!(
            kind(d.create_empty(id(0xab), DOMAIN)),
            ErrorKind::PermissionDenied
        );
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        assert_eq!(kind(d.create_empty(id(1), DOMAIN)), ErrorKind::ReadOnly);
    }

    #[test]
    fn durable_after_sync_and_visible_to_a_reopened_plane() {
        let fx = Fixture::new();
        {
            let d = fx.open();
            d.create_empty(id(10), DOMAIN).unwrap();
            d.write_at(id(10), 0, b"hello", Steady).unwrap();
            d.write_at(id(10), 4096, b"tail", Steady).unwrap();
            d.create_empty(id(11), DOMAIN).unwrap();
            d.write_at(id(11), 0, b"gone", Steady).unwrap();
            d.sync_dirty().unwrap();
            d.remove(id(11), Steady).unwrap();
            d.create_empty(id(0x1_0203), DOMAIN).unwrap();
            d.truncate(id(0x1_0203), 9, Steady).unwrap();
            d.sync_dirty().unwrap();
            // A second sync with nothing dirty is fine.
            d.sync_dirty().unwrap();
        }
        let d = fx.open();
        assert_eq!(d.size(id(10)).unwrap(), Some(4100));
        assert_eq!(d.read_at(id(10), 0, 5).unwrap(), b"hello");
        assert_eq!(d.read_at(id(10), 4096, 10).unwrap(), b"tail");
        assert_eq!(d.size(id(11)).unwrap(), None);
        assert_eq!(d.read_at(id(0x1_0203), 0, 99).unwrap(), vec![0u8; 9]);
        // A fresh store (new process) can keep writing and syncing: directories that exist from
        // before are noted as dirty again, which only costs an fsync.
        d.write_at(id(10), 0, b"HE", Steady).unwrap();
        d.create_empty(id(12), DOMAIN).unwrap();
        d.sync_dirty().unwrap();
        assert_eq!(d.read_at(id(10), 0, 5).unwrap(), b"HEllo");
    }

    #[test]
    fn dirty_descriptors_are_bounded_by_internal_syncs() {
        let fx = Fixture::new();
        let d = fx.open();
        let n = u64::try_from(MAX_DIRTY_FILES).unwrap() * 2 + 10;
        for i in 1..=n {
            d.create_empty(id(i), DOMAIN).unwrap();
            d.write_at(id(i), 0, &i.to_le_bytes(), Steady).unwrap();
            assert!(d.state.lock().unwrap().files.len() <= MAX_DIRTY_FILES);
        }
        for i in 1..=n {
            assert_eq!(d.read_at(id(i), 0, 8).unwrap(), i.to_le_bytes());
        }
        d.sync_dirty().unwrap();
        assert!(d.state.lock().unwrap().files.is_empty());
        assert!(d.state.lock().unwrap().dirty_dirs.is_empty());
    }

    #[test]
    fn a_sync_after_many_removals_shows_progress() {
        let fx = Fixture::new();
        let d = fx.open();
        for n in 1..=20 {
            d.create_empty(id(n), DOMAIN).unwrap();
        }
        d.sync_dirty().unwrap();
        for n in 1..=20 {
            d.remove(id(n), Steady).unwrap();
        }
        // Every file was in a directory of its own.
        let before = d.files_synced();
        d.sync_dirty().unwrap();
        assert!(d.files_synced() >= before + 20);
    }

    #[test]
    fn a_failed_sync_fails_the_store_and_reads_keep_working() {
        let fx = Fixture::new();
        let d = fx.open();
        d.create_empty(id(1), DOMAIN).unwrap();
        d.write_at(id(1), 0, b"one", Steady).unwrap();
        d.sync_dirty().unwrap();
        // The leaf shard directory of 0xcdef vanishes under the store: its directory sync fails.
        d.create_empty(id(0xcdef), DOMAIN).unwrap();
        d.write_at(id(0xcdef), 0, b"two", Steady).unwrap();
        fs::rename(fx.root.join("ef/cd"), fx.root.join("ef/moved")).unwrap();
        assert!(d.sync_dirty().is_err());
        for e in [
            kind(d.create_empty(id(2), DOMAIN)),
            kind(d.write_at(id(1), 0, b"x", Steady)),
            kind(d.write_at(id(1), 0, b"x", Recovery)),
            kind(d.truncate(id(1), 0, Steady)),
            kind(d.remove(id(1), Steady)),
            kind(d.sync_dirty()),
        ] {
            assert_eq!(e, ErrorKind::ReadOnly);
        }
        // Reads and sizes still answer, and the refused mutations changed nothing.
        assert_eq!(d.read_at(id(1), 0, 9).unwrap(), b"one");
        assert_eq!(d.size(id(1)).unwrap(), Some(3));
        // A new instance (the dataset reopened) is writable again.
        fs::rename(fx.root.join("ef/moved"), fx.root.join("ef/cd")).unwrap();
        let again = fx.open();
        again.write_at(id(1), 0, b"ONE", Steady).unwrap();
        again.sync_dirty().unwrap();
    }

    #[test]
    fn precondition_errors_do_not_fail_the_store() {
        let fx = Fixture::new();
        let d = fx.open();
        assert_eq!(kind(d.remove(id(8), Steady)), ErrorKind::Corrupt);
        assert_eq!(
            kind(d.truncate(id(8), u64::MAX, Steady)),
            ErrorKind::InvalidArgument
        );
        d.create_empty(id(8), DOMAIN).unwrap();
        d.sync_dirty().unwrap();
    }

    fn pick(rng: &mut SeededRng, n: u64) -> u64 {
        rng.next_u64().unwrap() % n
    }

    fn same_outcome(
        seed: u64,
        step: usize,
        op: &str,
        a: nerofs_core::Result<()>,
        b: nerofs_core::Result<()>,
    ) {
        assert_eq!(
            a.as_ref().map_err(nerofs_core::Error::kind),
            b.as_ref().map_err(nerofs_core::Error::kind),
            "seed {seed} step {step} {op}: sim {a:?} native {b:?}"
        );
    }

    fn equivalence(seed: u64) {
        const IDS: u64 = 5;
        let fx = Fixture::new();
        let mut native = fx.open();
        let sim = SimData::new();
        let mut rng = SeededRng::new(seed);
        for step in 0..300usize {
            let who = id(1 + pick(&mut rng, IDS));
            let mode = if pick(&mut rng, 2) == 0 {
                Steady
            } else {
                Recovery
            };
            match pick(&mut rng, 12) {
                0..=2 => same_outcome(
                    seed,
                    step,
                    "create",
                    sim.create_empty(who, DOMAIN),
                    native.create_empty(who, DOMAIN),
                ),
                3..=6 => {
                    let off = pick(&mut rng, 20_000);
                    let len = usize::try_from(pick(&mut rng, 6_000)).unwrap();
                    let mut buf = vec![0u8; len];
                    rng.fill_bytes(&mut buf).unwrap();
                    same_outcome(
                        seed,
                        step,
                        "write",
                        sim.write_at(who, off, &buf, mode),
                        native.write_at(who, off, &buf, mode),
                    );
                }
                7 | 8 => {
                    let size = pick(&mut rng, 30_000);
                    same_outcome(
                        seed,
                        step,
                        "truncate",
                        sim.truncate(who, size, mode),
                        native.truncate(who, size, mode),
                    );
                }
                9 => same_outcome(
                    seed,
                    step,
                    "remove",
                    sim.remove(who, mode),
                    native.remove(who, mode),
                ),
                _ => same_outcome(seed, step, "sync", sim.sync_dirty(), native.sync_dirty()),
            }
            if step % 60 == 59 {
                // A clean restart: sync, drop, open a new store on the same root.
                native.sync_dirty().unwrap();
                sim.sync_dirty().unwrap();
                drop(native);
                native = fx.open();
            }
            for n in 1..=IDS {
                let (s, h) = (sim.size(id(n)).unwrap(), native.size(id(n)).unwrap());
                assert_eq!(s, h, "seed {seed} step {step} size of {n}");
                if s.is_some() {
                    assert_eq!(
                        sim.read_at(id(n), 0, 1 << 20).unwrap(),
                        native.read_at(id(n), 0, 1 << 20).unwrap(),
                        "seed {seed} step {step} bytes of {n}"
                    );
                }
            }
        }
    }

    #[test]
    fn matches_simdata_on_random_effect_sequences() {
        for seed in 1..=8 {
            equivalence(seed);
        }
    }
}
