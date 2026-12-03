// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The operations of `WP-1.5.md` §1 with the checks and order of §7.2, the attribute effects of
//! §7.3 and the durability of §6.
//!
//! Mutation path (§4.1): failed dataset → `ReadOnly`; wait while the overlay is over its bound;
//! take the mutation lock; validate against the visible state (overlay over an engine snapshot;
//! a failed validation writes nothing); allocate an id if needed (§3.4); read the clock once and
//! build the post-images; append the record (`volatile`); insert it into the overlay; release the
//! lock; for `local-durable`, `GroupCommit::sync()` outside the lock so concurrent operations
//! share one fsync; wake the applier.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard, RwLockReadGuard};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{Generation, InodeId, Lsn};
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::schema::{
    Dirent, FileType, InodeRecord, Mode, NameUse, dir_range, parse_dirent_key, readdir_start,
    validate_name,
};

use super::overlay::{
    DataOp, Overlay, Pending, View, as_ref, charged, data_ops, get_dirent, get_inode, has_entries,
};
use super::{
    Alloc, ApplierMode, Attr, DirEntry, DirPage, FailureCause, ID_BLOCK, MAX_PARENT_STEPS,
    MAX_READDIR, SetAttr, Vfs, WriteReply, poisoned,
};
use crate::data::{DataStore, MAX_IO};
use crate::record::{self, MAX_FILE_SIZE, NewEntry, Record, Removal, Rename, Setattr, Write};

fn stale(id: InodeId) -> Error {
    Error::new(ErrorKind::Stale, format!("inode {id} does not exist"))
}

fn corrupt(msg: impl Into<std::borrow::Cow<'static, str>>) -> Error {
    Error::new(ErrorKind::Corrupt, msg)
}

/// A directory given by a client: `Stale` if missing, `NotADirectory` if a file.
fn dir_inode<R: ReadTxn>(r: &R, dir: InodeId) -> Result<InodeRecord> {
    let inode = get_inode(r, dir)?.ok_or_else(|| stale(dir))?;
    if inode.file_type != FileType::Directory {
        return Err(Error::new(
            ErrorKind::NotADirectory,
            format!("inode {dir} is not a directory"),
        ));
    }
    Ok(inode)
}

/// An inode the structure itself names: absence is damage.
fn named_inode<R: ReadTxn>(r: &R, id: InodeId) -> Result<InodeRecord> {
    get_inode(r, id)?.ok_or_else(|| corrupt(format!("inode {id} is named but missing")))
}

/// Directory effect of §7.3: mtime = ctime = now, change + 1, size and nlink deltas.
fn touch_dir(d: &mut InodeRecord, now: Timestamp, size_delta: i64, nlink_delta: i32) -> Result<()> {
    d.mtime = now;
    d.ctime = now;
    d.change = d
        .change
        .checked_add(1)
        .ok_or_else(|| corrupt("change counter overflow"))?;
    d.size = d
        .size
        .checked_add_signed(size_delta)
        .ok_or_else(|| corrupt("directory size out of range"))?;
    d.nlink = d
        .nlink
        .checked_add_signed(nlink_delta)
        .ok_or_else(|| corrupt("directory nlink out of range"))?;
    Ok(())
}

fn bump(i: &mut InodeRecord) -> Result<()> {
    i.change = i
        .change
        .checked_add(1)
        .ok_or_else(|| corrupt("change counter overflow"))?;
    Ok(())
}

/// The window `[off, off + n)` of a file being rebuilt from host bytes and pending operations.
struct Window {
    off: u64,
    buf: Vec<u8>,
    known: Vec<bool>,
    /// File length after the operations applied so far.
    len: u64,
}

impl Window {
    /// Indices of the absolute range `[a, b)` inside the window.
    fn span(&self, a: u64, b: u64) -> std::ops::Range<usize> {
        let n = self.buf.len() as u64;
        let lo = a.max(self.off).saturating_sub(self.off).min(n);
        let hi = b
            .min(self.off.saturating_add(n))
            .saturating_sub(self.off)
            .min(n);
        let (lo, hi) = (lo as usize, hi as usize);
        lo..hi.max(lo)
    }

    fn zero(&mut self, a: u64, b: u64) {
        let r = self.span(a, b);
        if let Some(s) = self.buf.get_mut(r.clone()) {
            s.fill(0);
        }
        if let Some(k) = self.known.get_mut(r) {
            k.fill(true);
        }
    }

    fn forget(&mut self, from: u64) {
        let r = self.span(from, u64::MAX);
        if let Some(k) = self.known.get_mut(r) {
            k.fill(false);
        }
    }

    fn apply(&mut self, op: DataOp<'_>) -> Result<()> {
        match op {
            DataOp::Create(_) => {
                self.len = 0;
                self.known.fill(false);
            }
            DataOp::Write(_, at, bytes) => {
                if at > self.len {
                    self.zero(self.len, at);
                }
                let end = at
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| corrupt("pending write ends beyond u64"))?;
                let r = self.span(at, end);
                let skip = usize::try_from(self.off.saturating_sub(at)).unwrap_or(usize::MAX);
                if let (Some(dst), Some(src)) = (
                    self.buf.get_mut(r.clone()),
                    bytes.get(skip..skip.saturating_add(r.len())),
                ) {
                    dst.copy_from_slice(src);
                }
                if let Some(k) = self.known.get_mut(r) {
                    k.fill(true);
                }
                self.len = self.len.max(end);
            }
            DataOp::Truncate(_, size) => {
                if size < self.len {
                    self.forget(size);
                } else {
                    self.zero(self.len, size);
                }
                self.len = size;
            }
            DataOp::Remove(id) => {
                return Err(corrupt(format!("pending removal of live inode {id}")));
            }
        }
        Ok(())
    }
}

/// Bytes `[off, off + n)` of `id`: host bytes, then every pending data operation of the inode in
/// LSN order (§4.2). A byte that no source determines is `Corrupt` (INV-3: never zero-fill).
fn rebuild<S: DataStore>(
    data: &S,
    pending: Option<&VecDeque<(Lsn, Arc<Record>)>>,
    id: InodeId,
    off: u64,
    n: usize,
) -> Result<Vec<u8>> {
    let created = pending.is_some_and(|list| {
        list.iter()
            .any(|(_, r)| data_ops(r).contains(&DataOp::Create(id)))
    });
    let mut w = Window {
        off,
        buf: vec![0; n],
        known: vec![false; n],
        len: 0,
    };
    // PERF (1.7): the host window is always read and a byte map of the window kept, even when
    // a pending operation overwrites the whole window or nothing is pending for the inode.
    match data.read_at(id, off, n) {
        Ok(bytes) => {
            let got = bytes.len().min(n);
            if let (Some(dst), Some(src)) = (w.buf.get_mut(..got), bytes.get(..got)) {
                dst.copy_from_slice(src);
            }
            if let Some(k) = w.known.get_mut(..got) {
                k.fill(true);
            }
            // A short read means the file ended at `off + got` when it was read.
            w.len = off.saturating_add(got as u64);
        }
        Err(e) if e.kind() == ErrorKind::NotFound && created => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(corrupt(format!("data file of live inode {id} is missing")));
        }
        Err(e) => return Err(e),
    }
    for (_, r) in pending.into_iter().flatten() {
        for op in data_ops(r) {
            if op.id() == id {
                w.apply(op)?;
            }
        }
    }
    if w.known.iter().all(|&k| k) {
        Ok(w.buf)
    } else {
        Err(corrupt(format!(
            "bytes of inode {id} at {off}..{} are not known (INV-3)",
            off.saturating_add(n as u64)
        )))
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// The overlay for reading. A poisoned lock (a panic while a writer held it) fails the
    /// dataset and the overlay is still served, so metadata reads keep working as §4.6 requires
    /// (C1-20). That is safe because a writer can only stop in a consistent state: `insert`
    /// computes everything fallible before it changes the maps, and `prune` runs after the
    /// engine commit, so a partly pruned record's keys and data operations are all already in
    /// the engine and on the host. Mutations are refused before they log anything.
    fn overlay_read(&self) -> Result<RwLockReadGuard<'_, Overlay>> {
        match self.inner.overlay.read() {
            Ok(g) => Ok(g),
            Err(poison) => {
                self.inner.fail(FailureCause::Engine, &poisoned("overlay"));
                Ok(poison.into_inner())
            }
        }
    }

    pub(super) fn lock_mutation(&self) -> Result<MutexGuard<'_, Alloc>> {
        self.inner.mutation.lock().map_err(|_| poisoned("mutation"))
    }

    /// First steps of every mutation: `ReadOnly` if failed, back-pressure, then the mutation
    /// lock. The failure state and the overlay bound are checked again under the lock (Minor-1,
    /// Minor-4), so a mutation never logs after a failure and the bound is exceeded by at most
    /// the records of one mutation (an ALLOC and its CREATE).
    fn begin(&self) -> Result<MutexGuard<'_, Alloc>> {
        let max = self.inner.options.max_pending_bytes;
        loop {
            self.inner.failures.check_mutable()?;
            let room = self.wait_for_room()?;
            let lock = self.lock_mutation()?;
            self.inner.failures.check_mutable()?;
            if !room || self.inner.pending_bytes.load(Ordering::SeqCst) <= max {
                return Ok(lock);
            }
        }
    }

    /// Waits while the overlay holds more than `max_pending_bytes` (§4.2 back-pressure).
    /// Returns `false` when no room can be made (hand-driven applier with nothing left to
    /// apply); every wake-up re-checks the failure state, so a failed dataset never leaves a
    /// mutator waiting (R-1.5-23).
    fn wait_for_room(&self) -> Result<bool> {
        let max = self.inner.options.max_pending_bytes;
        loop {
            if self.inner.pending_bytes.load(Ordering::SeqCst) <= max {
                return Ok(true);
            }
            self.inner.failures.check_mutable()?;
            match self.inner.options.applier {
                ApplierMode::Thread => {
                    let mut c = self.inner.lock_control()?;
                    c.flush = true;
                    self.inner.wake.notify_all();
                    // Re-checked on every wake-up; the timeout covers a missed notification.
                    let _ = self
                        .inner
                        .drained
                        .wait_timeout(c, Duration::from_millis(10))
                        .map_err(|_| poisoned("applier control"))?;
                }
                #[cfg(any(test, feature = "test-util"))]
                ApplierMode::Manual => {
                    if super::applier::run_steps(&self.inner, true)? == 0 {
                        // Nothing could be applied (the dataset failed or nothing is pending).
                        self.inner.failures.check_mutable()?;
                        return Ok(false);
                    }
                }
            }
        }
    }

    /// The largest file size and write end this dataset accepts: the format maximum or what the
    /// data plane takes, whichever is lower (R-1.8-6). Checked before anything is logged, because
    /// a durable record that the host refuses for good would fail the dataset at apply time and
    /// at every replay.
    fn max_file_size(&self) -> u64 {
        MAX_FILE_SIZE.min(self.inner.data.max_file_size())
    }

    /// Appends `record` (`volatile`) and inserts it into the overlay. The caller holds the
    /// mutation lock (`_lock`), so LSN order and overlay order are the same.
    pub(super) fn log(&self, _lock: &MutexGuard<'_, Alloc>, record: Record) -> Result<Lsn> {
        // The dataset may have failed during validation (a poisoned overlay, C1-20).
        self.inner.failures.check_mutable()?;
        let (kind, payload) = record::encode(&record)?;
        let lsn = match self
            .inner
            .journal
            .append(kind, &payload, Durability::Volatile)
        {
            Ok(lsn) => lsn,
            Err(e) => {
                self.inner.fail(FailureCause::Journal, &e);
                return Err(Error::new(
                    ErrorKind::ReadOnly,
                    format!("journal append failed: {e}"),
                ));
            }
        };
        self.inner.last_lsn.store(lsn.get(), Ordering::SeqCst);
        let pending = Pending {
            lsn,
            record: Arc::new(record),
            bytes: charged(payload.len()),
            logged: self.inner.clock.monotonic(),
        };
        let Ok(mut ov) = self.inner.overlay.write() else {
            // Logged but cannot be shown: the views would diverge (Minor-7).
            let e = poisoned("overlay");
            self.inner.fail(FailureCause::Precondition, &e);
            return Err(e);
        };
        if let Err(e) = ov.insert(pending) {
            // The record is logged but cannot be shown: stop before the views diverge.
            self.inner.fail(FailureCause::Precondition, &e);
            return Err(e);
        }
        self.inner.pending_bytes.store(ov.bytes(), Ordering::SeqCst);
        Ok(lsn)
    }

    /// Makes every record logged so far durable (`local-durable` acknowledgement, PC-71).
    fn make_durable(&self) -> Result<Lsn> {
        match self.inner.journal.sync() {
            Ok(lsn) => {
                self.inner.kick();
                Ok(lsn)
            }
            Err(e) => {
                self.inner.fail(FailureCause::Journal, &e);
                Err(Error::new(
                    ErrorKind::ReadOnly,
                    format!("journal sync failed: {e}"),
                ))
            }
        }
    }

    /// The next inode id; appends and syncs an ALLOC first when the block is used up (§3.4).
    fn alloc_id(&self, lock: &mut MutexGuard<'_, Alloc>) -> Result<InodeId> {
        if lock.next >= lock.limit {
            let limit = lock
                .limit
                .checked_add(ID_BLOCK)
                .ok_or_else(|| Error::new(ErrorKind::NoSpace, "inode ids are exhausted"))?;
            self.log(lock, Record::Alloc { limit })?;
            // Durable before any id of the block is used: a new inode is visible to readers
            // before its record is durable, so a lost ALLOC must not let an id be reissued.
            self.make_durable()?;
            lock.limit = limit;
        }
        let id = InodeId::new(lock.next).ok_or_else(|| corrupt("inode id 0 reserved"))?;
        lock.next = lock
            .next
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "inode ids are exhausted"))?;
        Ok(id)
    }

    /// `lookup(dir, name)`: `.` is the directory itself, `..` its parent (the root's parent is
    /// the root, PC-2).
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `NotADirectory`, `InvalidArgument`, `NameTooLong`, `NotFound`; engine
    /// errors; `Corrupt` for a dangling entry.
    pub fn lookup(&self, dir: InodeId, name: &[u8]) -> Result<Attr> {
        let ov = self.overlay_read()?;
        let v = View {
            overlay: &ov,
            snap: self.inner.engine.read()?,
        };
        let d = dir_inode(&v, dir)?;
        validate_name(name, NameUse::Lookup)?;
        if name == b"." {
            return Ok(Attr::new(dir, &d));
        }
        if name == b".." {
            let p = d
                .parent
                .ok_or_else(|| corrupt("directory without a parent"))?;
            return Ok(Attr::new(p, &named_inode(&v, p)?));
        }
        let e = get_dirent(&v, dir, name)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such entry"))?;
        Ok(Attr::new(e.child, &named_inode(&v, e.child)?))
    }

    /// `getattr(ino)`.
    ///
    /// # Errors
    ///
    /// `Stale` when the id does not exist; engine errors.
    pub fn getattr(&self, ino: InodeId) -> Result<Attr> {
        let ov = self.overlay_read()?;
        let v = View {
            overlay: &ov,
            snap: self.inner.engine.read()?,
        };
        Ok(Attr::new(
            ino,
            &get_inode(&v, ino)?.ok_or_else(|| stale(ino))?,
        ))
    }

    /// `create(dir, name, mode, uid, gid)`: a regular file, acknowledged `local-durable`.
    ///
    /// # Errors
    ///
    /// §7.2: `ReadOnly`, `Stale`, `NotADirectory`, name errors, `InvalidArgument` (mode),
    /// `AlreadyExists`, `NoSpace`.
    pub fn create(&self, dir: InodeId, name: &[u8], mode: u32, uid: u32, gid: u32) -> Result<Attr> {
        self.make(dir, name, mode, uid, gid, FileType::Regular)
    }

    /// `mkdir(dir, name, mode, uid, gid)`, acknowledged `local-durable`.
    ///
    /// # Errors
    ///
    /// As [`Vfs::create`].
    pub fn mkdir(&self, dir: InodeId, name: &[u8], mode: u32, uid: u32, gid: u32) -> Result<Attr> {
        self.make(dir, name, mode, uid, gid, FileType::Directory)
    }

    fn make(
        &self,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
        file_type: FileType,
    ) -> Result<Attr> {
        let attr = {
            let mut lock = self.begin()?;
            let (parent, mode) = {
                let ov = self.overlay_read()?;
                let v = View {
                    overlay: &ov,
                    snap: self.inner.engine.read()?,
                };
                let parent = dir_inode(&v, dir)?;
                validate_name(name, NameUse::NewName)?;
                let mode = Mode::new(mode)?;
                if get_dirent(&v, dir, name)?.is_some() {
                    return Err(Error::new(ErrorKind::AlreadyExists, "entry exists"));
                }
                (parent, mode)
            };
            let id = self.alloc_id(&mut lock)?;
            let now = self.inner.clock.now();
            let is_dir = file_type == FileType::Directory;
            let child = InodeRecord {
                file_type,
                mode,
                uid,
                gid,
                size: 0,
                nlink: if is_dir { 2 } else { 1 },
                generation: Generation::INITIAL,
                change: 1,
                parent: is_dir.then_some(dir),
                atime: now,
                mtime: now,
                ctime: now,
                btime: now,
            };
            let mut parent_inode = parent;
            touch_dir(&mut parent_inode, now, 1, i32::from(is_dir))?;
            let entry = NewEntry {
                parent: dir,
                name: name.to_vec(),
                child: id,
                child_inode: child,
                parent_inode,
            };
            self.log(
                &lock,
                if is_dir {
                    Record::Mkdir(entry)
                } else {
                    Record::Create(entry)
                },
            )?;
            Attr::new(id, &child)
        };
        self.make_durable()?;
        Ok(attr)
    }

    /// `read(ino, offset, len)`: sees every logged record, durable or not; at or past the end
    /// it returns no bytes.
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `IsADirectory`, `InvalidArgument` (`len > MAX_IO`); `Io` after a
    /// data-plane or engine failure; `Corrupt` for a byte that no source determines.
    pub fn read(&self, ino: InodeId, offset: u64, len: u32) -> Result<Vec<u8>> {
        let ov = self.overlay_read()?;
        let v = View {
            overlay: &ov,
            snap: self.inner.engine.read()?,
        };
        let inode = get_inode(&v, ino)?.ok_or_else(|| stale(ino))?;
        if inode.file_type == FileType::Directory {
            return Err(Error::new(ErrorKind::IsADirectory, "read of a directory"));
        }
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        if len > MAX_IO {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "read length above MAX_IO",
            ));
        }
        if offset >= inode.size {
            return Ok(Vec::new());
        }
        self.inner.failures.check_data()?;
        let n = usize::try_from(inode.size - offset)
            .unwrap_or(usize::MAX)
            .min(len);
        if n == 0 {
            return Ok(Vec::new());
        }
        rebuild(&*self.inner.data, ov.data_of(ino), ino, offset, n)
    }

    /// `write(ino, offset, data, class)` with `class` volatile (NFS UNSTABLE) or
    /// `local-durable`. A write of zero bytes logs nothing (with `local-durable`, earlier records
    /// are synced first, §6).
    ///
    /// # Errors
    ///
    /// §7.2: `ReadOnly`, `Unsupported` (class), `Stale`, `IsADirectory`, `InvalidArgument`
    /// (`len > MAX_IO` or `offset + len` above [`MAX_FILE_SIZE`] or the data store's maximum file
    /// size, R-1.8-6).
    pub fn write(
        &self,
        ino: InodeId,
        offset: u64,
        data: &[u8],
        class: Durability,
    ) -> Result<WriteReply> {
        self.inner.failures.check_mutable()?;
        if !matches!(class, Durability::Volatile | Durability::LocalDurable) {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!("durability class {class} is not available"),
            ));
        }
        let written = {
            let lock = self.begin()?;
            let inode = {
                let ov = self.overlay_read()?;
                let v = View {
                    overlay: &ov,
                    snap: self.inner.engine.read()?,
                };
                get_inode(&v, ino)?.ok_or_else(|| stale(ino))?
            };
            if inode.file_type == FileType::Directory {
                return Err(Error::new(ErrorKind::IsADirectory, "write to a directory"));
            }
            let invalid = || Error::new(ErrorKind::InvalidArgument, "write beyond the limits");
            if data.len() > MAX_IO {
                return Err(invalid());
            }
            let end = offset
                .checked_add(data.len() as u64)
                .filter(|&e| e <= MAX_FILE_SIZE)
                .ok_or_else(invalid)?;
            let written = u32::try_from(data.len()).map_err(|_| invalid())?;
            // R-1.8-6: an empty write logs nothing, so only a write that would be logged is
            // checked against the data plane (before the record exists).
            if written > 0 && end > self.max_file_size() {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    "write beyond the maximum file size of the data store",
                ));
            }
            if written > 0 {
                let now = self.inner.clock.now();
                let mut image = inode;
                image.size = image.size.max(end);
                image.mtime = now;
                image.ctime = now;
                bump(&mut image)?;
                self.log(
                    &lock,
                    Record::Write(Write {
                        id: ino,
                        offset,
                        inode: image,
                        // PERF (1.7): the payload is copied into the record and then encoded, two
                        // copies of up to 8 MiB per write (R-1.5-3 cost, measured in 1.7).
                        data: data.to_vec(),
                    }),
                )?;
            }
            written
        };
        if class == Durability::LocalDurable {
            self.make_durable()?;
        }
        Ok(WriteReply {
            written,
            durability: class,
        })
    }

    /// `setattr(ino, set)`: size (truncate or extend with zeros), mode, atime, mtime;
    /// acknowledged `local-durable`. Setting no field logs nothing.
    ///
    /// # Errors
    ///
    /// §7.2: `ReadOnly`, `Stale`, `InvalidArgument` (mode, size), `IsADirectory` (size of a
    /// directory).
    pub fn setattr(&self, ino: InodeId, set: SetAttr) -> Result<Attr> {
        let attr = {
            let lock = self.begin()?;
            let inode = {
                let ov = self.overlay_read()?;
                let v = View {
                    overlay: &ov,
                    snap: self.inner.engine.read()?,
                };
                get_inode(&v, ino)?.ok_or_else(|| stale(ino))?
            };
            let mode = set.mode.map(Mode::new).transpose()?;
            if let Some(size) = set.size {
                if inode.file_type == FileType::Directory {
                    return Err(Error::new(
                        ErrorKind::IsADirectory,
                        "size of a directory cannot be set",
                    ));
                }
                if size > self.max_file_size() {
                    return Err(Error::new(
                        ErrorKind::InvalidArgument,
                        "size above the maximum file size",
                    ));
                }
            }
            if set == SetAttr::default() {
                Attr::new(ino, &inode)
            } else {
                let now = self.inner.clock.now();
                let size_changed = set.size.is_some_and(|s| s != inode.size);
                let mut image = inode;
                if let Some(s) = set.size {
                    image.size = s;
                }
                if let Some(m) = mode {
                    image.mode = m;
                }
                if let Some(t) = set.atime {
                    image.atime = t;
                }
                match set.mtime {
                    Some(t) => image.mtime = t,
                    None if size_changed => image.mtime = now,
                    None => {}
                }
                image.ctime = now;
                bump(&mut image)?;
                self.log(
                    &lock,
                    Record::Setattr(Setattr {
                        id: ino,
                        inode: image,
                        size_changed,
                    }),
                )?;
                Attr::new(ino, &image)
            }
        };
        self.make_durable()?;
        Ok(attr)
    }

    /// `unlink(dir, name)`: removes a regular file (its host file at apply time).
    ///
    /// # Errors
    ///
    /// §7.2: `ReadOnly`, `Stale`, `NotADirectory`, name errors, `NotFound`, `IsADirectory`.
    pub fn unlink(&self, dir: InodeId, name: &[u8]) -> Result<()> {
        self.remove_entry(dir, name, false)
    }

    /// `rmdir(dir, name)`: removes an empty directory.
    ///
    /// # Errors
    ///
    /// §7.2: `ReadOnly`, `Stale`, `NotADirectory`, name errors, `NotFound`, `NotADirectory`
    /// (target), `DirectoryNotEmpty`.
    pub fn rmdir(&self, dir: InodeId, name: &[u8]) -> Result<()> {
        self.remove_entry(dir, name, true)
    }

    fn remove_entry(&self, dir: InodeId, name: &[u8], want_dir: bool) -> Result<()> {
        {
            let lock = self.begin()?;
            let (parent, victim) = {
                let ov = self.overlay_read()?;
                let v = View {
                    overlay: &ov,
                    snap: self.inner.engine.read()?,
                };
                let parent = dir_inode(&v, dir)?;
                validate_name(name, NameUse::Other)?;
                let e = get_dirent(&v, dir, name)?
                    .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such entry"))?;
                let victim = named_inode(&v, e.child)?;
                match (victim.file_type, want_dir) {
                    (FileType::Directory, false) => {
                        return Err(Error::new(ErrorKind::IsADirectory, "unlink of a directory"));
                    }
                    (FileType::Regular, true) => {
                        return Err(Error::new(ErrorKind::NotADirectory, "rmdir of a file"));
                    }
                    (FileType::Directory, true) if has_entries(&v, e.child)? => {
                        return Err(Error::new(
                            ErrorKind::DirectoryNotEmpty,
                            "directory has entries",
                        ));
                    }
                    _ => {}
                }
                (parent, e.child)
            };
            let now = self.inner.clock.now();
            let mut parent_inode = parent;
            touch_dir(&mut parent_inode, now, -1, -i32::from(want_dir))?;
            let removal = Removal {
                parent: dir,
                name: name.to_vec(),
                victim,
                parent_inode,
            };
            self.log(
                &lock,
                if want_dir {
                    Record::Rmdir(removal)
                } else {
                    Record::Unlink(removal)
                },
            )?;
        }
        self.make_durable()?;
        Ok(())
    }

    /// Descendant check of §7.2: walks parent links from `ddir` to the root.
    fn check_not_inside<R: ReadTxn>(r: &R, moved: InodeId, ddir: InodeId) -> Result<()> {
        let mut cur = ddir;
        let mut steps = 0u32;
        loop {
            if cur == moved {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    "a directory cannot move into itself or below itself",
                ));
            }
            if cur == InodeId::ROOT {
                return Ok(());
            }
            steps += 1;
            if steps > MAX_PARENT_STEPS {
                return Err(corrupt("parent chain longer than the path bound"));
            }
            cur = named_inode(r, cur)?
                .parent
                .ok_or_else(|| corrupt("directory without a parent"))?;
        }
    }

    /// `rename(sdir, sname, ddir, dname)`: one atomic record (PC-6), replacing a file or an
    /// empty directory of the same type; acknowledged `local-durable`. The same directory and
    /// name logs nothing.
    ///
    /// # Errors
    ///
    /// §7.2: `ReadOnly`, `Stale`, `NotADirectory`, name errors, `NotFound`, `InvalidArgument`
    /// (into itself or a descendant), `IsADirectory`, `NotADirectory`, `DirectoryNotEmpty`.
    pub fn rename(&self, sdir: InodeId, sname: &[u8], ddir: InodeId, dname: &[u8]) -> Result<()> {
        {
            let lock = self.begin()?;
            let plan = {
                let ov = self.overlay_read()?;
                let v = View {
                    overlay: &ov,
                    snap: self.inner.engine.read()?,
                };
                let src_dir = dir_inode(&v, sdir)?;
                let dst_dir = dir_inode(&v, ddir)?;
                validate_name(sname, NameUse::Other)?;
                validate_name(dname, NameUse::NewName)?;
                let src = get_dirent(&v, sdir, sname)?
                    .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such entry"))?;
                if sdir == ddir && sname == dname {
                    None
                } else {
                    let moved = named_inode(&v, src.child)?;
                    let moved_is_dir = moved.file_type == FileType::Directory;
                    if moved_is_dir {
                        Self::check_not_inside(&v, src.child, ddir)?;
                    }
                    let replaced: Option<Dirent> = get_dirent(&v, ddir, dname)?;
                    if let Some(r) = replaced {
                        let target = named_inode(&v, r.child)?;
                        match (moved_is_dir, target.file_type) {
                            (false, FileType::Directory) => {
                                return Err(Error::new(
                                    ErrorKind::IsADirectory,
                                    "a file cannot replace a directory",
                                ));
                            }
                            (true, FileType::Regular) => {
                                return Err(Error::new(
                                    ErrorKind::NotADirectory,
                                    "a directory cannot replace a file",
                                ));
                            }
                            (true, FileType::Directory) if has_entries(&v, r.child)? => {
                                return Err(Error::new(
                                    ErrorKind::DirectoryNotEmpty,
                                    "the replaced directory has entries",
                                ));
                            }
                            _ => {}
                        }
                    }
                    Some((
                        src_dir,
                        dst_dir,
                        src.child,
                        moved,
                        replaced.map(|r| r.child),
                    ))
                }
            };
            if let Some((src_dir, dst_dir, moved_id, moved, replaced)) = plan {
                let now = self.inner.clock.now();
                let moved_is_dir = moved.file_type == FileType::Directory;
                let mut moved_inode = moved;
                moved_inode.ctime = now;
                bump(&mut moved_inode)?;
                if moved_is_dir {
                    moved_inode.parent = Some(ddir);
                }
                let cross = moved_is_dir && sdir != ddir;
                let replaced_dir = replaced.is_some() && moved_is_dir;
                let src_nlink = -i32::from(cross);
                let dst_nlink = i32::from(cross) - i32::from(replaced_dir);
                let dst_size = i64::from(replaced.is_none());
                let mut src_dir_inode = src_dir;
                let dst_dir_inode = if sdir == ddir {
                    touch_dir(&mut src_dir_inode, now, dst_size - 1, src_nlink + dst_nlink)?;
                    None
                } else {
                    touch_dir(&mut src_dir_inode, now, -1, src_nlink)?;
                    let mut d = dst_dir;
                    touch_dir(&mut d, now, dst_size, dst_nlink)?;
                    Some(d)
                };
                self.log(
                    &lock,
                    Record::Rename(Rename {
                        src_dir: sdir,
                        src_name: sname.to_vec(),
                        dst_dir: ddir,
                        dst_name: dname.to_vec(),
                        moved: moved_id,
                        moved_inode,
                        src_dir_inode,
                        dst_dir_inode,
                        replaced,
                        entry_type: moved.file_type,
                    }),
                )?;
            }
        }
        self.make_durable()?;
        Ok(())
    }

    /// `readdir(dir, after, limit)`: up to `limit` entries with a name strictly after `after`,
    /// in name byte order (R-1.5-11); `next` is the last name when `limit` entries came back.
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `NotADirectory`, `InvalidArgument` (limit 0 or above [`MAX_READDIR`], a
    /// cursor that is not a valid name shape).
    pub fn readdir(&self, dir: InodeId, after: Option<&[u8]>, limit: u32) -> Result<DirPage> {
        let ov = self.overlay_read()?;
        let v = View {
            overlay: &ov,
            snap: self.inner.engine.read()?,
        };
        dir_inode(&v, dir)?;
        if limit == 0 || limit > MAX_READDIR {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!("readdir limit must be 1..={MAX_READDIR}"),
            ));
        }
        let start = readdir_start(dir, after)
            .map_err(|e| Error::new(ErrorKind::InvalidArgument, e.message().to_owned()))?;
        let (_, end) = dir_range(dir);
        let take = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut entries = Vec::new();
        for (k, val) in v.range(as_ref(&start), as_ref(&end), take)? {
            let (_, name) = parse_dirent_key(&k)?;
            let d = Dirent::decode(&val)?;
            entries.push(DirEntry {
                name: name.to_vec(),
                ino: d.child,
                file_type: d.file_type,
            });
        }
        let next = (entries.len() == take)
            .then(|| entries.last().map(|e| e.name.clone()))
            .flatten();
        Ok(DirPage { entries, next })
    }

    /// `sync()` (NFS COMMIT, SMB FLUSH): every record appended before the call is durable when
    /// it returns. Returns the durable LSN.
    ///
    /// # Errors
    ///
    /// `ReadOnly` after a failure.
    pub fn sync(&self) -> Result<Lsn> {
        self.inner.failures.check_mutable()?;
        self.make_durable()
    }

    /// Runs the applier by hand until nothing more is applied, then the checkpoint cadence
    /// (feature `test-util`; with [`ApplierMode::Manual`] nothing else applies records).
    /// Returns the number of records applied.
    ///
    /// # Errors
    ///
    /// The error of a failed batch (the dataset is failed then).
    #[cfg(any(test, feature = "test-util"))]
    pub fn apply_pending(&self) -> Result<usize> {
        super::applier::run_steps(&self.inner, false)
    }

    /// Runs a checkpoint now (§4.4), after applying what is durable.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the dataset has failed; the error of the failing step (which fails it).
    pub fn checkpoint(&self) -> Result<()> {
        self.run_checkpoint(false)
    }
}
