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
//! # Durability
//!
//! `sync_dirty` calls `fdatasync` on every kept descriptor (all submitted first, then awaited),
//! then `fsync` on every directory whose entries changed, deepest first: the leaf shard
//! directory for each create and unlink, plus the parent of every shard directory this process
//! has not yet made durable (a shard directory that was just created, or that exists from an
//! earlier process whose sync never ran). The dirty sets are empty after a restart; replay from
//! the last checkpoint rewrites every effect after it (see [`crate::data`]).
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
use std::sync::{Arc, Mutex, MutexGuard};

use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_storage::backend::MAX_READ_BYTES;
use nerofs_storage::{
    Access, FileKind, IoBackend, IoClass, IoContext, NativeFile, NativePlane, RelPath,
    ResolvePolicy, SyncKind,
};

use crate::data::{ApplyMode, DataStore};

/// Most descriptors kept for unsynced files; reaching it triggers an internal sync.
pub const MAX_DIRTY_FILES: usize = 512;

const FILE_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;
/// Largest offset or size the host takes (`off_t` is signed).
const MAX_HOST: u64 = u64::MAX >> 1;

/// The production [`DataStore`] over a [`NativePlane`]; see the module docs.
#[derive(Debug)]
pub struct NativeData {
    plane: NativePlane,
    ctx: IoContext,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    failed: bool,
    /// Files touched since the last successful sync, with their open descriptors.
    files: BTreeMap<u64, NativeFile>,
    /// Directories (path bytes, empty for the root) whose entries changed since the last sync.
    dirty_dirs: BTreeSet<Vec<u8>>,
    /// Shard directories whose own entry in their parent is known to be durable.
    known_dirs: BTreeSet<Vec<u8>>,
    /// Shard directories noted since the last sync; they join `known_dirs` when it succeeds.
    pending_known: BTreeSet<Vec<u8>>,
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
        Ok(Self::new(plane, dataset))
    }

    /// A store over an already opened plane; its sticky failure latch is the plane's.
    #[must_use]
    pub fn new(plane: NativePlane, dataset: DatasetId) -> Self {
        Self {
            plane,
            ctx: IoContext::new(dataset, IoClass::Foreground),
            state: Mutex::new(State::default()),
        }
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

    /// Fails the store on every error except the two precondition errors.
    fn track<T>(st: &mut State, r: Result<T>) -> Result<T> {
        if let Err(e) = &r
            && !matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::InvalidArgument)
        {
            st.failed = true;
        }
        r
    }

    /// Frees descriptors by syncing when the dirty set is full.
    fn make_room(&self, st: &mut State) -> Result<()> {
        if st.files.len() >= MAX_DIRTY_FILES {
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

    fn make_shards(&self, id: InodeId) -> Result<()> {
        for dir in [shard1(id), shard2(id)] {
            match self.plane.mkdir(&rel(&dir)?, DIR_MODE) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Records the directory changes of a created file.
    fn note_created(st: &mut State, id: InodeId) {
        let (s1, s2) = (shard1(id).into_bytes(), shard2(id).into_bytes());
        for (dir, parent) in [(&s1, Vec::new()), (&s2, s1.clone())] {
            if !st.known_dirs.contains(dir) {
                st.dirty_dirs.insert(parent);
                st.pending_known.insert(dir.clone());
            }
        }
        st.dirty_dirs.insert(s2);
    }

    /// The kept descriptor of a file that is being created or truncated to 0, creating the file
    /// (and its shard directories) if missing. The flag says whether it was just created.
    fn create_or_open(&self, st: &mut State, id: InodeId) -> Result<(NativeFile, bool)> {
        if let Some(f) = st.files.get(&id.get()) {
            return Ok((f.clone(), false));
        }
        self.make_room(st)?;
        let path = rel(&file_name(id))?;
        let first = match self.try_create(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                self.make_shards(id)?;
                self.try_create(&path)?
            }
            other => other?,
        };
        let (file, created) = match first {
            Some(f) => (f, true),
            None => (self.plane.open_file(&path, Access::ReadWrite)?, false),
        };
        if created {
            Self::note_created(st, id);
        }
        st.files.insert(id.get(), file.clone());
        Ok((file, created))
    }

    /// The kept descriptor of a file about to be written or truncated, per `mode`.
    fn mutable_handle(&self, st: &mut State, id: InodeId, mode: ApplyMode) -> Result<NativeFile> {
        if let Some(f) = st.files.get(&id.get()) {
            return Ok(f.clone());
        }
        self.make_room(st)?;
        match self
            .plane
            .open_file(&rel(&file_name(id))?, Access::ReadWrite)
        {
            Ok(f) => {
                st.files.insert(id.get(), f.clone());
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
            match self.plane.sync(self.ctx, file, SyncKind::Data) {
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
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        let mut dirs: Vec<&Vec<u8>> = st.dirty_dirs.iter().collect();
        dirs.sort_by_key(|d| Reverse(depth(d)));
        for d in dirs {
            self.plane.sync_dir(&rel_bytes(d)?)?;
        }
        st.files.clear();
        st.dirty_dirs.clear();
        let noted = std::mem::take(&mut st.pending_known);
        st.known_dirs.extend(noted);
        Ok(())
    }

    fn create_empty_locked(&self, st: &mut State, id: InodeId) -> Result<()> {
        let (file, created) = self.create_or_open(st, id)?;
        if !created {
            self.plane.set_len(self.ctx, &file, 0)?.wait()?;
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
                self.plane.set_len(self.ctx, &file, off)?.wait()?;
            }
            return Ok(());
        }
        self.plane
            .write(self.ctx, &file, off, bytes.to_vec())?
            .wait()
    }

    fn remove_locked(&self, st: &mut State, id: InodeId, mode: ApplyMode) -> Result<()> {
        match self.plane.unlink(&rel(&file_name(id))?) {
            Ok(()) => {
                st.files.remove(&id.get());
                st.dirty_dirs.insert(shard2(id).into_bytes());
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                st.files.remove(&id.get());
                match mode {
                    ApplyMode::Steady => Err(corrupt()),
                    ApplyMode::Recovery => Ok(()),
                }
            }
            Err(e) => Err(e),
        }
    }
}

impl DataStore for NativeData {
    fn create_empty(&self, id: InodeId) -> Result<()> {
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
                .set_len(self.ctx, &file, size)
                .and_then(nerofs_storage::Pending::wait)
        });
        Self::track(&mut st, r)
    }

    fn remove(&self, id: InodeId, mode: ApplyMode) -> Result<()> {
        let mut st = self.lock()?;
        Self::writable(&st)?;
        let r = self.remove_locked(&mut st, id, mode);
        Self::track(&mut st, r)
    }

    fn read_at(&self, id: InodeId, off: u64, len: usize) -> Result<Vec<u8>> {
        // A fresh read-only descriptor sees the page cache, so no lock and no kept handle.
        let file = self.plane.open_file(&rel(&file_name(id))?, Access::Read)?;
        let mut out = Vec::new();
        let mut at = off;
        let mut remaining = len;
        while remaining > 0 && at <= MAX_HOST {
            let room = usize::try_from(MAX_HOST - at).unwrap_or(usize::MAX);
            let n = remaining.min(MAX_READ_BYTES).min(room);
            if n == 0 {
                break;
            }
            let chunk = self.plane.read(self.ctx, &file, at, n)?.wait()?;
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

    fn sync_dirty(&self) -> Result<()> {
        let mut st = self.lock()?;
        Self::writable(&st)?;
        self.sync_locked(&mut st)
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "tests build and inspect host trees directly, outside the plane"
)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use nerofs_core::ErrorKind;
    use nerofs_core::id::{DatasetId, InodeId};
    use nerofs_core::rand::{Rng, SeededRng};
    use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};

    use super::{MAX_DIRTY_FILES, NativeData};
    use crate::data::{ApplyMode, DataStore, SimData};

    use ApplyMode::{Recovery, Steady};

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

    #[test]
    fn create_write_read_size_truncate_remove() {
        let fx = Fixture::new();
        let d = fx.open();
        assert_eq!(d.size(id(2)).unwrap(), None);
        assert_eq!(kind(d.read_at(id(2), 0, 1)), ErrorKind::NotFound);
        d.create_empty(id(2)).unwrap();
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
        d.create_empty(id(2)).unwrap();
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
        d.create_empty(id(1)).unwrap();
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
    fn large_reads_are_chunked() {
        let fx = Fixture::new();
        let d = fx.open();
        d.create_empty(id(3)).unwrap();
        d.write_at(id(3), 20 * 1024 * 1024, b"end", Steady).unwrap();
        let all = d.read_at(id(3), 0, usize::MAX).unwrap();
        assert_eq!(all.len(), 20 * 1024 * 1024 + 3);
        assert_eq!(&all[all.len() - 3..], b"end");
        assert!(all[..all.len() - 3].iter().all(|b| *b == 0));
    }

    #[test]
    fn shard_layout_and_names_stay_inside_the_root() {
        let fx = Fixture::new();
        let d = fx.open();
        let ids = [1u64, 2, 0xcdef, 0x0123_4567_89ab_cdef, u64::MAX, 1 << 40];
        for n in ids {
            d.create_empty(id(n)).unwrap();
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
        assert_eq!(kind(d.create_empty(id(0xab))), ErrorKind::PermissionDenied);
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        assert_eq!(kind(d.create_empty(id(1))), ErrorKind::ReadOnly);
    }

    #[test]
    fn durable_after_sync_and_visible_to_a_reopened_plane() {
        let fx = Fixture::new();
        {
            let d = fx.open();
            d.create_empty(id(10)).unwrap();
            d.write_at(id(10), 0, b"hello", Steady).unwrap();
            d.write_at(id(10), 4096, b"tail", Steady).unwrap();
            d.create_empty(id(11)).unwrap();
            d.write_at(id(11), 0, b"gone", Steady).unwrap();
            d.sync_dirty().unwrap();
            d.remove(id(11), Steady).unwrap();
            d.create_empty(id(0x1_0203)).unwrap();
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
        d.create_empty(id(12)).unwrap();
        d.sync_dirty().unwrap();
        assert_eq!(d.read_at(id(10), 0, 5).unwrap(), b"HEllo");
    }

    #[test]
    fn dirty_descriptors_are_bounded_by_internal_syncs() {
        let fx = Fixture::new();
        let d = fx.open();
        let n = u64::try_from(MAX_DIRTY_FILES).unwrap() * 2 + 10;
        for i in 1..=n {
            d.create_empty(id(i)).unwrap();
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
    fn a_failed_sync_fails_the_store_and_reads_keep_working() {
        let fx = Fixture::new();
        let d = fx.open();
        d.create_empty(id(1)).unwrap();
        d.write_at(id(1), 0, b"one", Steady).unwrap();
        d.sync_dirty().unwrap();
        // The leaf shard directory of 0xcdef vanishes under the store: its directory sync fails.
        d.create_empty(id(0xcdef)).unwrap();
        d.write_at(id(0xcdef), 0, b"two", Steady).unwrap();
        fs::rename(fx.root.join("ef/cd"), fx.root.join("ef/moved")).unwrap();
        assert!(d.sync_dirty().is_err());
        for e in [
            kind(d.create_empty(id(2))),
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
        d.create_empty(id(8)).unwrap();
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
                    sim.create_empty(who),
                    native.create_empty(who),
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
