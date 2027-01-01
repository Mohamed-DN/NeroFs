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

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard, RwLockReadGuard};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{ChunkAddress, Generation, InodeId, Lsn};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::acl::Acl;
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::schema::{
    CREATE_VERIFIER_LEN, FileType, InodeRecord, MAX_SYMLINK_TARGET, Mode, NameUse, RemotePackMeta,
    SmbNameCheck, inode_key, is_smb_representable, validate_name,
};

use nerofs_storage::object::remote_tier::DrainBacklog;

use super::apply::check_operation;
use super::erase::is_domain_root;
use super::file_ops::Logged;
use super::overlay::{
    DataOp, Overlay, Pending, View, charged, data_ops, get_acl, get_acl_for_removal, has_entries,
    live_inode, record_kvs, resolve_dirent,
};
use super::read::Reader;
use super::recovery::check_ids_unused;
use super::{
    Alloc, ApplierMode, Attr, CHANGE_BITS, Change, DirPage, FailureCause, Gone, ID_BLOCK, Limits,
    MAX_PARENT_STEPS, MAX_READDIR, Moved, PathConf, SetAttr, SetTime, StatFs, Vfs, WriteReply,
    XattrBridge, perm, poisoned,
};
use crate::crypto::DatasetCrypto;
use crate::data::{DataStore, MAX_IO};
use crate::record::{
    self, CreateAclKind, CreateWithAcl, LINK_MAX, Link, MAX_FILE_SIZE, MAX_REMOTE_COMMIT_BYTES,
    MAX_REMOTE_COMMIT_PACKS, MIN_COOKIE, NewEntry, OrphanUnlink, Record, Removal, Rename, Replaced,
    Setattr, SetattrAcl, Unlink, Write,
};
use crate::state::{ByteRange, IoMode, ProtocolKind};

// What the store may answer is what the metadata can hold.
const _: () = assert!(
    nerofs_storage::object::remote_tier::MAX_ETAG_LEN == nerofs_metadata::schema::MAX_ETAG_LEN
);

/// Attempts of a read that changes of the file overtake, before it makes writers wait.
const MAX_READ_ATTEMPTS: u32 = 8;

pub(super) fn map_state_conflict(c: &crate::state::StateConflict) -> Error {
    Error::new(ErrorKind::PermissionDenied, c.to_string())
}

pub(super) fn stale(id: InodeId) -> Error {
    Error::new(ErrorKind::Stale, format!("inode {id} does not exist"))
}

pub(super) fn corrupt(msg: impl Into<std::borrow::Cow<'static, str>>) -> Error {
    Error::new(ErrorKind::Corrupt, msg)
}

/// A directory given by a client: `Stale` if missing, `NotADirectory` if a file.
pub(super) fn dir_inode<R: ReadTxn>(
    r: &R,
    dir: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<InodeRecord> {
    let inode = live_inode(r, dir, crypto)?.ok_or_else(|| stale(dir))?;
    if inode.file_type != FileType::Directory {
        return Err(Error::new(
            ErrorKind::NotADirectory,
            format!("inode {dir} is not a directory"),
        ));
    }
    Ok(inode)
}

/// An inode the structure itself names: absence is damage.
pub(super) fn named_inode<R: ReadTxn>(
    r: &R,
    id: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<InodeRecord> {
    live_inode(r, id, crypto)?.ok_or_else(|| corrupt(format!("inode {id} is named but missing")))
}

/// The change counter after one more change. Its upper 16 bits stay free, because the reported
/// value carries the restore epoch there (`WP-2.5c` §7.1).
fn next_change(change: u64) -> Result<u64> {
    change
        .checked_add(1)
        .filter(|&c| c < 1 << CHANGE_BITS)
        .ok_or_else(|| corrupt("change counter overflow"))
}

/// Directory effect of §7.3: mtime = ctime = now, change + 1, size and nlink deltas.
pub(super) fn touch_dir(
    d: &mut InodeRecord,
    now: Timestamp,
    size_delta: i64,
    nlink_delta: i32,
) -> Result<()> {
    d.mtime = now;
    d.ctime = now;
    d.change = next_change(d.change)?;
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

pub(super) fn bump(i: &mut InodeRecord) -> Result<()> {
    i.change = next_change(i.change)?;
    Ok(())
}

/// The ACL a new inode gets from its parent (PC-43): the inherited ACEs with the mode of the call
/// applied on top (R-2.4c-5), or `None` when the parent passes nothing on.
fn inherited_acl(parent_acl: Option<&Acl>, child: &InodeRecord) -> Result<Option<Acl>> {
    let Some(parent_acl) = parent_acl else {
        return Ok(None);
    };
    let is_dir = child.file_type == FileType::Directory;
    parent_acl
        .inherit_for_child(is_dir, child.uid, child.gid)?
        .map(|a| a.apply_chmod(child.mode.get(), is_dir))
        .transpose()
}

/// The record that creates `entry`, with the ACL it inherits, if any.
pub(super) fn creation_record(entry: NewEntry, parent_acl: Option<&Acl>) -> Result<Record> {
    let kind = CreateAclKind::for_type(entry.child_inode.file_type);
    Ok(
        match (inherited_acl(parent_acl, &entry.child_inode)?, kind) {
            (Some(acl), _) => Record::CreateWithAcl(CreateWithAcl { kind, entry, acl }),
            (None, CreateAclKind::Create) => Record::Create(entry),
            (None, CreateAclKind::Mkdir) => Record::Mkdir(entry),
            (None, CreateAclKind::Symlink) => Record::Symlink(entry),
            (None, CreateAclKind::Mknod) => Record::Mknod(entry),
        },
    )
}

/// What `make` creates.
enum Make<'a> {
    /// A regular file, optionally with an exclusive-create verifier.
    File {
        mode: u32,
        verifier: Option<[u8; CREATE_VERIFIER_LEN]>,
    },
    /// A directory.
    Dir { mode: u32 },
    /// A symbolic link to the given target.
    Symlink(&'a [u8]),
}

/// Symlink target rules (R-MB3-7): empty or NUL is `InvalidArgument`, longer than 4 096 bytes is
/// `NameTooLong`. The target is never interpreted.
fn check_target(target: &[u8]) -> Result<()> {
    if target.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "symlink target is empty",
        ));
    }
    if target.len() > MAX_SYMLINK_TARGET {
        return Err(Error::new(
            ErrorKind::NameTooLong,
            "symlink target is longer than 4096 bytes",
        ));
    }
    if target.contains(&0) {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "symlink target holds NUL",
        ));
    }
    Ok(())
}

/// The cookie of an entry the directory with post-image `dir` just gained (R-MB3-4).
pub(super) fn next_cookie(dir: &InodeRecord) -> Result<u64> {
    dir.change
        .checked_add(1)
        .filter(|&c| c >= MIN_COOKIE)
        .ok_or_else(|| corrupt("directory change counter gives no valid cookie"))
}

/// The inode image that stays when one name of `victim` goes (`None` when it was the last).
pub(super) fn survivor_of(mut victim: InodeRecord, now: Timestamp) -> Result<Option<InodeRecord>> {
    if victim.nlink <= 1 {
        return Ok(None);
    }
    victim.nlink -= 1;
    victim.ctime = now;
    bump(&mut victim)?;
    Ok(Some(victim))
}

/// `read` and `write` apply to regular files only.
pub(super) fn check_data_file(inode: &InodeRecord, what: &'static str) -> Result<()> {
    match inode.file_type {
        FileType::Regular => Ok(()),
        FileType::Directory => Err(Error::new(
            ErrorKind::IsADirectory,
            format!("{what} of a directory"),
        )),
        FileType::Symlink => Err(Error::new(
            ErrorKind::InvalidArgument,
            format!("{what} of a symlink"),
        )),
        FileType::Fifo | FileType::Socket | FileType::CharDevice | FileType::BlockDevice => {
            Err(Error::new(
                ErrorKind::InvalidArgument,
                format!("{what} of a special file"),
            ))
        }
    }
}

/// The cookie verifier of a directory: a fixed function of its id and birth time, so it never
/// changes while the directory lives and differs between directories (R-MB3-4). FNV-1a, 64 bit.
/// A restore rolls the directory's cookie allocator back, so old cookies could name other entries:
/// the restore epoch goes in as well, except epoch 0, which keeps the value it always had.
pub(super) fn dir_verifier(dir: InodeId, btime: Timestamp, restore_epoch: u32) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    };
    feed(&dir.to_be_bytes());
    feed(&btime.secs().to_be_bytes());
    feed(&btime.subsec_nanos().to_be_bytes());
    if restore_epoch != 0 {
        feed(&restore_epoch.to_be_bytes());
    }
    // Never 0, which a client sends when it holds no verifier (M-4).
    h.max(1)
}

/// The rights `setattr` needs for the fields in `set`, in the order of R-MB3-11: size, mode,
/// owner, group, times.
fn check_setattr_rights(
    p: &Principal,
    inode: &InodeRecord,
    acl: Option<&Acl>,
    set: &SetAttr,
    flags: AccessFlags,
) -> Result<()> {
    let not_permitted = |what: &'static str| Error::new(ErrorKind::NotPermitted, what);
    let owner = perm::owner_or_root(p, inode);
    let is_owner = p.uid() == inode.uid;
    if set.size.is_some() {
        perm::require_write(p, inode, acl, flags, "write permission denied")?;
    }
    // Not even an ACL's WRITE_ACL allows chmod: it could set the set-user-id bit (R-2.4c-6).
    if set.mode.is_some() && !owner {
        return Err(not_permitted("only the owner may change the mode"));
    }
    if let Some(u) = set.uid
        && !(p.is_root() || (is_owner && u == inode.uid))
    {
        return Err(not_permitted("only uid 0 may change the owner"));
    }
    if let Some(g) = set.gid
        && !(p.is_root() || (is_owner && (g == inode.gid || p.in_group(g))))
    {
        return Err(not_permitted(
            "the owner may only set a group it belongs to",
        ));
    }
    for t in [set.atime, set.mtime].into_iter().flatten() {
        match t {
            SetTime::At(_) if !owner => {
                return Err(not_permitted("only the owner may set explicit times"));
            }
            SetTime::Now if !(owner || perm::may(p, inode, acl, perm::W)) => {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "setting times to now needs ownership or write permission",
                ));
            }
            SetTime::At(_) | SetTime::Now => {}
        }
    }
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
            DataOp::Create(..) => {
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
            DataOp::PunchHole(_, at, len) => {
                let end = at.saturating_add(len).min(self.len);
                if at < end {
                    self.zero(at, end);
                }
            }
        }
        Ok(())
    }
}

/// The visible bytes `[off, off + n)` of `id`, with the overlay held. See [`lay_over`].
fn rebuild<S: DataStore>(
    data: &S,
    overlay: &Overlay,
    id: InodeId,
    off: u64,
    n: usize,
) -> Result<Vec<u8>> {
    let records = overlay.touching(id, off, off.saturating_add(n as u64));
    lay_over(data.read_at(id, off, n), &records, id, off, n)
}

/// What a caller of [`Vfs::read_with`] wants of a file.
struct ReadAsk<'a> {
    p: &'a Principal,
    offset: u64,
    len: usize,
    flags: AccessFlags,
}

impl ReadAsk<'_> {
    /// How many of the bytes the file has.
    fn available(&self, inode: &InodeRecord) -> usize {
        usize::try_from(inode.size.saturating_sub(self.offset))
            .unwrap_or(usize::MAX)
            .min(self.len)
    }
}

/// Bytes `[off, off + n)` of `id`: what the data store answered for them (`host`), then the pending data operations of the inode in
/// `records`, in LSN order (§4.2): all of them, or those that touch these bytes. A byte that no source determines is `Corrupt` (INV-3: never zero-fill).
pub(super) fn lay_over(
    host: Result<Vec<u8>>,
    records: &[Logged],
    id: InodeId,
    off: u64,
    n: usize,
) -> Result<Vec<u8>> {
    let created = records
        .iter()
        .flat_map(|(_, r)| data_ops(r))
        .any(|op| matches!(op, DataOp::Create(new, _) if new == id));
    let mut w = Window {
        off,
        buf: vec![0; n],
        known: vec![false; n],
        len: 0,
    };
    // PERF (1.7): the host window is always read and a byte map of the window kept, even when
    // a pending operation overwrites the whole window or nothing is pending for the inode.
    match host {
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
    for (_, r) in records {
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

/// Whether `record` leaves everything as it was that a snapshot shows.
const fn is_upkeep(record: &Record) -> bool {
    matches!(
        record,
        Record::Alloc { .. }
            | Record::RemoteCommit(_)
            | Record::RemoteGc(_)
            | Record::SnapshotCreate(_)
            | Record::SnapshotDelete(_)
            | Record::SnapshotSeal(_)
            | Record::SnapshotKeep(_)
    )
}

/// Whether the block `[start, start + block)` of `id` holds no data on the host yet when the next
/// record is applied: a hole, or past the end of the file. `records` as in [`lay_over`].
pub(super) fn is_new_block<S: DataStore>(
    data: &S,
    records: &[Logged],
    id: InodeId,
    start: u64,
    block: u64,
) -> Result<bool> {
    let stop = start.saturating_add(block);
    // The newest operation that decides wins, so the search starts there.
    for (_, r) in records.iter().rev() {
        for op in data_ops(r).into_iter().rev().filter(|op| op.id() == id) {
            match op {
                DataOp::Create(..) | DataOp::Remove(_) => return Ok(true),
                DataOp::Truncate(_, size) if size <= start => return Ok(true),
                DataOp::Write(_, at, bytes)
                    if at < stop && at.saturating_add(bytes.len() as u64) > start =>
                {
                    return Ok(false);
                }
                // A punch writes zeros: whole blocks, or into a block that has data. Either way the
                // block is what it was, or replay restores all of it.
                DataOp::Truncate(..) | DataOp::Write(..) | DataOp::PunchHole(..) => {}
            }
        }
    }
    Ok(!data.has_data(id, start, block)?)
}

/// What a write logs, as offset and bytes: `data` at `off`, padded with the visible bytes around it
/// to whole blocks where it touches a block that holds no data yet (see `data_native`). If the
/// write to the host fails, such a block can hold anything, and only the journal can say what the
/// bytes around `data` were. Bytes past the end of the file (`size` before the write) are left out:
/// replay knows them to be zero.
fn pad_to_blocks<S: DataStore>(
    store: &S,
    overlay: &Overlay,
    id: InodeId,
    size: u64,
    off: u64,
    data: &[u8],
) -> Result<(u64, Vec<u8>)> {
    let Some(block) = store.exposed_block() else {
        return Ok((off, data.to_vec()));
    };
    let len = |from: u64, to: u64| usize::try_from(to.saturating_sub(from)).unwrap_or(0);
    let visible = |from: u64, to: u64| -> Result<Vec<u8>> {
        let mut bytes = match len(from, to.min(size)) {
            0 => Vec::new(),
            n => rebuild(store, overlay, id, from, n)?,
        };
        bytes.resize(len(from, to), 0);
        Ok(bytes)
    };
    let end = off.saturating_add(data.len() as u64);
    let (first, last) = (off - off % block, end - end % block);
    let (mut from, mut to) = (off, end);
    let is_new = |start: u64| {
        let records = overlay.touching(id, start, start.saturating_add(block));
        is_new_block(store, &records, id, start, block)
    };
    if first < off && is_new(first)? {
        from = first;
    }
    if last < end && end < size && is_new(last)? {
        to = last.saturating_add(block).min(size);
    }
    let mut bytes = visible(from, off)?;
    bytes.reserve_exact(data.len() + len(end, to));
    bytes.extend_from_slice(data);
    bytes.append(&mut visible(end, to)?);
    Ok((from, bytes))
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// The metadata reads of this dataset, over whatever rows they are given.
    pub(super) fn reader(&self) -> Reader<'_> {
        Reader {
            crypto: self.inner.crypto.as_deref(),
            casefold: self.profile().uses_casefold(),
            bridge_ea: self.inner.options.xattr_bridge == XattrBridge::Ea,
            restore_epoch: self.inner.restore_epoch,
            hides_sealed: false,
        }
    }

    /// The attributes of `ino` as reported to clients.
    pub(super) fn attr(&self, ino: InodeId, inode: &InodeRecord) -> Attr {
        Attr::new(ino, inode, self.inner.restore_epoch)
    }

    /// The overlay for reading. A poisoned lock (a panic while a writer held it) fails the
    /// dataset and the overlay is still served, so metadata reads keep working as §4.6 requires
    /// (C1-20). That is safe because a writer can only stop in a consistent state: `insert`
    /// computes everything fallible before it changes the maps, and `prune` runs after the
    /// engine commit, so a partly pruned record's keys and data operations are all already in
    /// the engine and on the host. Mutations are refused before they log anything.
    pub(super) fn overlay_read(&self) -> Result<RwLockReadGuard<'_, Overlay>> {
        match self.inner.overlay.read() {
            Ok(g) => Ok(g),
            Err(poison) => {
                self.inner.fail(FailureCause::Engine, &poisoned("overlay"));
                Ok(poison.into_inner())
            }
        }
    }

    /// The mutation lock. A poisoned one (a panic while a mutation held it) refuses every later
    /// mutation, so it also fails the dataset: health must not report it as writable.
    pub(super) fn lock_mutation(&self) -> Result<MutexGuard<'_, Alloc>> {
        self.inner.mutation.lock().map_err(|_| {
            let e = poisoned("mutation");
            self.inner.fail(FailureCause::Engine, &e);
            e
        })
    }

    /// First steps of every mutation: `ReadOnly` if failed, back-pressure, then the mutation
    /// lock. The failure state and the overlay bound are checked again under the lock (Minor-1,
    /// Minor-4), so a mutation never logs after a failure and the bound is exceeded by at most
    /// the records of one mutation (an ALLOC and its CREATE).
    pub(super) fn begin(&self) -> Result<Change<'_>> {
        let mut change = self.begin_long()?;
        change._work = Some(self.inner.changing.begin());
        Ok(change)
    }

    /// As [`Self::begin`], for calls that may hold the lock for minutes on a healthy disk because they
    /// apply and checkpoint everything or read the whole dataset.
    pub(super) fn begin_long(&self) -> Result<Change<'_>> {
        loop {
            self.inner.failures.check_mutable()?;
            let room = self.wait_for_room()?;
            let lock = self.lock_mutation()?;
            self.inner.failures.check_mutable()?;
            if !room || !self.inner.is_backlog_full() {
                return Ok(Change {
                    _work: None,
                    alloc: lock,
                });
            }
        }
    }

    /// Waits while the overlay holds more than `max_pending_bytes` or `max_pending_records` (§4.2
    /// back-pressure).
    /// Returns `false` when no room can be made (hand-driven applier with nothing left to
    /// apply); every wake-up re-checks the failure state, so a failed dataset never leaves a
    /// mutator waiting (R-1.5-23).
    fn wait_for_room(&self) -> Result<bool> {
        loop {
            if !self.inner.is_backlog_full() {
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
    pub(super) fn max_file_size(&self) -> u64 {
        MAX_FILE_SIZE.min(self.inner.data.max_file_size())
    }

    /// The LSN of the next record, which only the holder of the mutation lock can append.
    pub(super) fn next_lsn(&self, _lock: &Change<'_>) -> Lsn {
        Lsn::new(self.inner.last_lsn.load(Ordering::SeqCst).saturating_add(1))
    }

    /// Appends `record` (`volatile`) and inserts it into the overlay. The caller holds the
    /// mutation lock (`lock`), so LSN order and overlay order are the same.
    pub(super) fn log(&self, lock: &Change<'_>, record: Record) -> Result<Lsn> {
        // The dataset may have failed during validation (a poisoned overlay, C1-20).
        self.inner.failures.check_mutable()?;
        let crypto = self.inner.crypto.as_deref();
        // The mutation lock makes this the only appender, so the next LSN is known before the
        // payload is sealed for it; `append_at` refuses the record if that ever fails to hold.
        let next = self.next_lsn(lock);
        // A record that cannot be applied must never reach the journal: replay would refuse it on
        // every open. Damaged metadata can get past the checks of an operation, which read only what
        // they need. Data writes are left out: their only check on metadata reads the inode again.
        if !matches!(record, Record::Write { .. }) {
            self.with_view(|v| check_operation(v, &record, next, crypto))?;
        }
        // The same for the object data: a file whose manifest is lost can only be removed.
        if let Some(chunks) = self.inner.data.scrub_data() {
            for op in data_ops(&record) {
                if matches!(op, DataOp::Create(..)) {
                    continue;
                }
                let id = op.id();
                // The applier creates the data before it commits the inode, so the order of these
                // two reads tells a lost manifest from a file that is not applied yet.
                if self.inner.engine.read()?.get(&inode_key(id))?.is_some() {
                    chunks.note_missing_manifest(id)?;
                }
                if !matches!(op, DataOp::Remove(_)) {
                    chunks.check_edit(id)?;
                }
            }
        }
        // The refusals for a quota and for space come before the append: nothing is logged and nothing
        // changes.
        let record = self.count_against_quota(record)?;
        let (kind, payload) = record::encode(&record, next, crypto)?;
        let kvs = Arc::new(record_kvs(&record, crypto, self.profile().uses_casefold())?);
        let bytes = charged(&record, payload.len());
        self.admit_space(&record, bytes, &kvs)?;
        let appending = self.inner.appending.begin();
        let appended = self
            .inner
            .journal
            .append_at(next, kind, &payload, Durability::Volatile);
        drop(appending);
        let lsn = match appended {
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
        if !is_upkeep(&record) {
            self.inner.last_change.store(lsn.get(), Ordering::SeqCst);
        }
        let pending = Pending {
            lsn,
            record: Arc::new(record),
            kvs,
            bytes,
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
        self.inner.pending_records.store(ov.len(), Ordering::SeqCst);
        Ok(lsn)
    }

    /// Makes every record logged so far durable (`local-durable` acknowledgement, PC-71).
    pub(super) fn make_durable(&self) -> Result<Lsn> {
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

    /// Reserves the block of inode ids after those that are reserved (§3.4). Recovery takes an ALLOC for exactly
    /// that, so one must never repeat an old limit.
    pub(super) fn reserve_ids(&self, lock: &mut Change<'_>) -> Result<()> {
        let limit = lock
            .limit
            .checked_add(ID_BLOCK)
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "inode ids are exhausted"))?;
        // Each is in another directory, so on a cold disk all of them take a while.
        let looked = || self.inner.changing.progress();
        let unused = check_ids_unused(&*self.inner.data, lock.limit, limit, looked);
        // A file that could not be looked at says nothing about the others: only this call fails.
        let refused = matches!(&unused, Err(e) if e.kind() == ErrorKind::Corrupt);
        if refused || unused.is_ok() {
            self.inner.ids_refused.store(refused, Ordering::Relaxed);
        }
        unused.inspect_err(|e| tracing::error!(error = %e, "no new file can be created"))?;
        self.log(lock, Record::Alloc { limit })?;
        // Durable before any id of the block is used: a new inode is visible to readers
        // before its record is durable, so a lost ALLOC must not let an id be reissued.
        self.make_durable()?;
        lock.limit = limit;
        Ok(())
    }

    /// The next inode id; appends and syncs an ALLOC first when the block is used up (§3.4).
    pub(super) fn alloc_id(&self, lock: &mut Change<'_>) -> Result<InodeId> {
        if lock.next >= lock.limit {
            self.reserve_ids(lock)?;
        }
        let id = InodeId::new(lock.next).ok_or_else(|| corrupt("inode id 0 reserved"))?;
        lock.next = lock
            .next
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "inode ids are exhausted"))?;
        Ok(id)
    }

    /// Logs the creation of the child [`Self::alloc_id`] just named. A refusal for a quota or for space gives the
    /// id back (nothing was logged and nobody saw it): a client that keeps trying at its limit
    /// must not use up ids, each block of which costs a synced ALLOC record.
    pub(super) fn log_creation(
        &self,
        lock: &mut Change<'_>,
        entry: NewEntry,
        parent_acl: Option<&Acl>,
    ) -> Result<Lsn> {
        let id = entry.child;
        let logged = self.log(lock, creation_record(entry, parent_acl)?);
        if matches!(&logged, Err(e) if matches!(e.kind(), ErrorKind::QuotaExceeded | ErrorKind::NoSpace))
            && self.inner.failures.check_mutable().is_ok()
        {
            lock.next = id.get();
        }
        logged
    }

    /// Runs `f` on the merged view (overlay over an engine snapshot) the reads and the
    /// validations of every operation use.
    pub(super) fn with_view<T>(
        &self,
        f: impl FnOnce(&View<'_, E::Read<'_>>) -> Result<T>,
    ) -> Result<T> {
        let ov = self.overlay_read()?;
        let result = self
            .inner
            .snapshot()
            .and_then(|snap| f(&View { overlay: &ov, snap }));
        self.inner.note_metadata(&result);
        self.inner.checked(result)
    }

    /// The inode `ino` and its ACL from one view; `Stale` when it does not exist.
    pub(super) fn inode_and_acl(&self, ino: InodeId) -> Result<(InodeRecord, Option<Acl>)> {
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| {
            let inode = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
            Ok((inode, get_acl(v, ino, crypto)?))
        })
    }

    /// `lookup(p, dir, name)`: `.` is the directory itself, `..` its parent (the root's parent is
    /// the root, PC-2). The entry itself is returned, a symlink is never followed (TM-PT-02).
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `Stale`, `NotADirectory`, `PermissionDenied` (x on the directory),
    /// `InvalidArgument`, `NameTooLong`, `NotFound`; engine errors; `Corrupt` for a dangling
    /// entry.
    pub fn lookup(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Attr> {
        self.with_view(|v| self.reader().lookup(v, p, dir, name))
    }

    /// `getattr(ino)`; no permission is needed (the protocol adapter has the handle).
    ///
    /// # Errors
    ///
    /// `Stale` when the id does not exist; engine errors.
    pub fn getattr(&self, ino: InodeId) -> Result<Attr> {
        self.with_view(|v| self.reader().getattr(v, ino))
    }

    /// `access(p, ino, requested)`: the subset of `requested` the caller is granted (R-MB3-12).
    ///
    /// # Errors
    ///
    /// `Stale` when the id does not exist; engine errors.
    pub fn access(&self, p: &Principal, ino: InodeId, requested: AccessMask) -> Result<AccessMask> {
        self.access_with(p, ino, requested, AccessFlags::NONE)
    }

    /// [`Vfs::access`] with caller flags (R-MB3-29): with [`AccessFlags::OWNER_OVERRIDE`] the
    /// owner of a regular file is granted `MODIFY` and `EXTEND` whatever the mode says.
    ///
    /// # Errors
    ///
    /// As [`Vfs::access`].
    pub fn access_with(
        &self,
        p: &Principal,
        ino: InodeId,
        requested: AccessMask,
        flags: AccessFlags,
    ) -> Result<AccessMask> {
        self.with_view(|v| self.reader().access(v, p, ino, requested, flags))
    }

    /// `create(p, dir, name, mode)`: a regular file owned by the caller, acknowledged
    /// `local-durable`.
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `ReadOnly`, `Stale`, `NotADirectory`, `PermissionDenied`, name errors,
    /// `InvalidArgument` (mode), `AlreadyExists`, `PermissionDenied` (w+x), `NoSpace`.
    pub fn create(&self, p: &Principal, dir: InodeId, name: &[u8], mode: u32) -> Result<Attr> {
        Ok(self
            .make(
                p,
                dir,
                name,
                Make::File {
                    mode,
                    verifier: None,
                },
            )?
            .0)
    }

    /// `mkdir(p, dir, name, mode)`, acknowledged `local-durable`.
    ///
    /// # Errors
    ///
    /// As [`Vfs::create`].
    pub fn mkdir(&self, p: &Principal, dir: InodeId, name: &[u8], mode: u32) -> Result<Attr> {
        Ok(self.make(p, dir, name, Make::Dir { mode })?.0)
    }

    /// `create_exclusive(p, dir, name, mode, verifier)`: creates the file and keeps `verifier`
    /// durably, or, when the name is a regular file with the same verifier, returns it with
    /// `false` without logging (a retransmission, R-MB3-13).
    ///
    /// # Errors
    ///
    /// As [`Vfs::create`]; `AlreadyExists` for any other existing entry.
    pub fn create_exclusive(
        &self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        verifier: [u8; CREATE_VERIFIER_LEN],
    ) -> Result<(Attr, bool)> {
        self.make(
            p,
            dir,
            name,
            Make::File {
                mode,
                verifier: Some(verifier),
            },
        )
    }

    /// `symlink(p, dir, name, target)`: a symbolic link with mode 0o777 owned by the caller;
    /// the target is stored verbatim and never interpreted (R-MB3-7).
    ///
    /// # Errors
    ///
    /// As [`Vfs::create`]; `InvalidArgument` for an empty target or one with NUL,
    /// `NameTooLong` above 4 096 bytes.
    pub fn symlink(&self, p: &Principal, dir: InodeId, name: &[u8], target: &[u8]) -> Result<Attr> {
        Ok(self.make(p, dir, name, Make::Symlink(target))?.0)
    }

    /// `readlink(ino)`: the target of a symlink; no permission is checked (R-MB3-7).
    ///
    /// # Errors
    ///
    /// `Stale`, `InvalidArgument` for an inode that is not a symlink.
    pub fn readlink(&self, ino: InodeId) -> Result<Vec<u8>> {
        self.with_view(|v| self.reader().readlink(v, ino))
    }

    fn make(
        &self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        what: Make<'_>,
    ) -> Result<(Attr, bool)> {
        let result = {
            let mut lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let (parent, parent_acl, existing) = self.with_view(|v| {
                let parent = dir_inode(v, dir, crypto)?;
                let parent_acl = get_acl(v, dir, crypto)?;
                perm::require(
                    p,
                    &parent,
                    parent_acl.as_ref(),
                    perm::X,
                    "search permission denied on the directory",
                )?;
                validate_name(name, NameUse::NewName)?;
                if self.profile().rejects_windows_illegal()
                    && let SmbNameCheck::Unrepresentable(reason) = is_smb_representable(name)
                {
                    return Err(Error::new(
                        ErrorKind::InvalidArgument,
                        format!("name is not allowed in windows profile (PC-16): {reason:?}"),
                    ));
                }
                match &what {
                    Make::File { mode, .. } | Make::Dir { mode } => {
                        Mode::new(*mode)?;
                    }
                    Make::Symlink(target) => check_target(target)?,
                }
                let casefold = self.profile().uses_casefold();
                let existing = match resolve_dirent(
                    v,
                    dir,
                    parent.domain_id,
                    parent.key_epoch,
                    name,
                    crypto,
                    casefold,
                )? {
                    None => None,
                    Some((_stored, e)) => Some((e.child, named_inode(v, e.child, crypto)?)),
                };
                Ok((parent, parent_acl, existing))
            })?;
            if let Some((child, inode)) = existing {
                // A retransmitted exclusive create finds its own file and needs no new right.
                if let Make::File {
                    verifier: Some(v), ..
                } = &what
                    && inode.file_type == FileType::Regular
                    && inode.create_verifier == Some(*v)
                {
                    return {
                        drop(lock);
                        // The original may still be logged but not durable: make it so.
                        self.make_durable()?;
                        Ok((self.attr(child, &inode), false))
                    };
                }
                return Err(Error::new(ErrorKind::AlreadyExists, "entry exists"));
            }
            perm::require_add(
                p,
                &parent,
                parent_acl.as_ref(),
                match &what {
                    Make::File { .. } => FileType::Regular,
                    Make::Dir { .. } => FileType::Directory,
                    Make::Symlink(_) => FileType::Symlink,
                },
                "write permission denied on the directory",
            )?;
            // N-2: a new subdirectory adds a name (its `..`) to the parent.
            if matches!(what, Make::Dir { .. }) && parent.nlink >= LINK_MAX {
                return Err(Error::new(
                    ErrorKind::TooManyLinks,
                    "the parent directory has the most links",
                ));
            }
            let id = self.alloc_id(&mut lock)?;
            let now = self.inner.clock.now();
            let (file_type, mode, size, target, create_verifier) = match &what {
                Make::File { mode, verifier } => {
                    (FileType::Regular, Mode::new(*mode)?, 0, None, *verifier)
                }
                Make::Dir { mode } => (FileType::Directory, Mode::new(*mode)?, 0, None, None),
                Make::Symlink(target) => (
                    FileType::Symlink,
                    Mode::new(0o777)?,
                    u64::try_from(target.len()).map_err(|_| corrupt("target length"))?,
                    Some(target.to_vec()),
                    None,
                ),
            };
            let is_dir = file_type == FileType::Directory;
            let (gid, mode) = perm::group_of_new(p, &parent, file_type, mode)?;
            let child = InodeRecord {
                file_type,
                mode,
                uid: p.uid(),
                gid,
                size,
                nlink: if is_dir { 2 } else { 1 },
                generation: Generation::INITIAL,
                change: 1,
                parent: is_dir.then_some(dir),
                atime: now,
                mtime: now,
                ctime: now,
                btime: now,
                domain_id: parent.domain_id,
                key_epoch: parent.key_epoch,
                target,
                target_encrypted: false,
                label: None,
                object_locator: false,
                create_verifier,
                rdev: None,
            };
            let mut parent_inode = parent;
            touch_dir(&mut parent_inode, now, 1, i32::from(is_dir))?;
            let cookie = next_cookie(&parent_inode)?;
            let entry = NewEntry {
                parent: dir,
                name: name.to_vec(),
                child: id,
                child_inode: child.clone(),
                parent_inode,
                cookie,
            };
            self.log_creation(&mut lock, entry, parent_acl.as_ref())?;
            (self.attr(id, &child), true)
        };
        self.make_durable()?;
        Ok(result)
    }

    /// `link(p, ino, dir, name)`: a new name for a file or symlink; the directory gains an entry
    /// and the inode a link (R-MB3-6).
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `ReadOnly`, `Stale` (directory, then inode), `NotADirectory`,
    /// `PermissionDenied`, name errors, `AlreadyExists`, `PermissionDenied` (w+x),
    /// `IsADirectory` (target), `Stale` (a removed file that only an open handle keeps),
    /// `TooManyLinks`.
    pub fn link(&self, p: &Principal, ino: InodeId, dir: InodeId, name: &[u8]) -> Result<Attr> {
        let attr = {
            let lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let (parent, target) = self.with_view(|v| {
                let parent = dir_inode(v, dir, crypto)?;
                let target = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
                let parent_acl = get_acl(v, dir, crypto)?;
                perm::require(
                    p,
                    &parent,
                    parent_acl.as_ref(),
                    perm::X,
                    "search permission denied on the directory",
                )?;
                validate_name(name, NameUse::NewName)?;
                if self.profile().rejects_windows_illegal()
                    && let SmbNameCheck::Unrepresentable(reason) = is_smb_representable(name)
                {
                    return Err(Error::new(
                        ErrorKind::InvalidArgument,
                        format!("name is not allowed in windows profile (PC-16): {reason:?}"),
                    ));
                }
                let casefold = self.profile().uses_casefold();
                if resolve_dirent(
                    v,
                    dir,
                    parent.domain_id,
                    parent.key_epoch,
                    name,
                    crypto,
                    casefold,
                )?
                .is_some()
                {
                    return Err(Error::new(ErrorKind::AlreadyExists, "entry exists"));
                }
                perm::require_add(
                    p,
                    &parent,
                    parent_acl.as_ref(),
                    FileType::Regular,
                    "write permission denied on the directory",
                )?;
                if target.file_type == FileType::Directory {
                    return Err(Error::new(
                        ErrorKind::IsADirectory,
                        "a directory cannot have a second name",
                    ));
                }
                // Only an open handle keeps it: there is no way back to a name (PC-7).
                if target.nlink == 0 {
                    return Err(stale(ino));
                }
                if target.domain_id != parent.domain_id {
                    return Err(Error::new(
                        ErrorKind::CrossDevice,
                        "cannot hard-link across erase domains (ADR-0014 D1)",
                    ));
                }
                if target.nlink >= LINK_MAX {
                    return Err(Error::new(
                        ErrorKind::TooManyLinks,
                        "link count at its maximum",
                    ));
                }
                Ok((parent, target))
            })?;
            let now = self.inner.clock.now();
            let mut target_inode = target;
            target_inode.nlink = target_inode
                .nlink
                .checked_add(1)
                .ok_or_else(|| corrupt("nlink overflow"))?;
            target_inode.ctime = now;
            bump(&mut target_inode)?;
            let mut parent_inode = parent;
            touch_dir(&mut parent_inode, now, 1, 0)?;
            let cookie = next_cookie(&parent_inode)?;
            self.log(
                &lock,
                Record::Link(Link {
                    parent: dir,
                    name: name.to_vec(),
                    target: ino,
                    target_inode: target_inode.clone(),
                    parent_inode,
                    cookie,
                }),
            )?;
            self.attr(ino, &target_inode)
        };
        self.make_durable()?;
        Ok(attr)
    }

    /// `read(p, ino, offset, len)`: sees every logged record, durable or not; at or past the end
    /// it returns no bytes.
    ///
    /// # Errors
    ///
    /// `Stale`, `IsADirectory`, `InvalidArgument` (a symlink, or `len > MAX_IO`),
    /// `PermissionDenied` (r); `Io` after a data-plane or engine failure; `Corrupt` for a byte
    /// that no source determines.
    pub fn read(&self, p: &Principal, ino: InodeId, offset: u64, len: u32) -> Result<Vec<u8>> {
        self.read_with(p, ino, offset, len, AccessFlags::NONE)
    }

    /// [`Vfs::read`] with explicit access flags (`AccessFlags::OWNER_OVERRIDE` for stateless
    /// NFSv3 READ: grants owner read and execute-only binary read fallback, R-MB2-49).
    ///
    /// # Errors
    ///
    /// As [`Vfs::read`].
    pub fn read_with(
        &self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        len: u32,
        flags: AccessFlags,
    ) -> Result<Vec<u8>> {
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        let ask = ReadAsk {
            p,
            offset,
            len,
            flags,
        };
        let result = self.read_visible(ino, &ask);
        self.inner.note_metadata(&result);
        result
    }

    /// The record of the file `ino` as `ov` shows it, if this read of it is allowed now.
    fn readable(&self, ov: &Overlay, ino: InodeId, ask: &ReadAsk<'_>) -> Result<InodeRecord> {
        let v = &View {
            overlay: ov,
            snap: self.inner.snapshot()?,
        };
        let crypto = self.inner.crypto.as_deref();
        let inode = self
            .inner
            .checked(live_inode(v, ino, crypto))?
            .ok_or_else(|| stale(ino))?;
        check_data_file(&inode, "read")?;
        let acl = self.inner.checked(get_acl(v, ino, crypto))?;
        perm::require_read(
            ask.p,
            &inode,
            acl.as_ref(),
            ask.flags,
            "read permission denied",
        )?;
        if ask.len > MAX_IO {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "read length above MAX_IO",
            ));
        }
        self.inner.failures.check_data()?;
        if ask.len > 0 {
            // PC-31/PC-32/PC-33: StateManager is a strict leaf lock below overlay/mutation.
            self.inner
                .state
                .check_io(
                    ino,
                    ByteRange::bounded(ask.offset, ask.len as u64),
                    IoMode::Read,
                    None,
                    None,
                    ProtocolKind::NfsV3,
                )
                .map_err(|c| map_state_conflict(&c))?;
        }
        Ok(inode)
    }

    /// The bytes that `ask` gets. The disk, or the remote store, can take long, and writers must not wait
    /// for it, so the data store is asked without the overlay.
    ///
    /// It may answer with any state from the beginning of the read to its end. All records that touch the
    /// range and may be missing in that state are laid over it, those from the beginning and those that came
    /// later, so the result is one state of the file. If one of them is not pending any more, and was not at
    /// the beginning either, the read is done again.
    ///
    /// Bytes that came later are only for a caller who may read the file then, so with them everything is
    /// checked again. And whatever the bytes are, a file that was sealed for an erase meanwhile gives none: the
    /// seal takes the overlay after it closed the domain, so no read ends well after it.
    fn read_visible(&self, ino: InodeId, ask: &ReadAsk<'_>) -> Result<Vec<u8>> {
        let mut attempts = 0;
        let mut ov = self.overlay_read()?;
        let mut inode = self.readable(&ov, ino, ask)?;
        loop {
            let n = ask.available(&inode);
            if n == 0 {
                return Ok(Vec::new());
            }
            let end = ask.offset.saturating_add(n as u64);
            // Only a place that changes all the time is read while writers wait.
            if attempts >= MAX_READ_ATTEMPTS {
                let result = rebuild(&*self.inner.data, &ov, ino, ask.offset, n);
                self.inner.note_read(&result);
                return result;
            }
            attempts += 1;
            let (guard, mut records) = ov.begin_read(ino, ask.offset, end);
            drop(ov);
            let host = self.inner.data.read_at(ino, ask.offset, n);
            ov = self.overlay_read()?;
            // Records leave in the order they came, so what is still there continues the older list.
            let known = records.last().map(|(lsn, _)| *lsn);
            let mut later = ov.touching(ino, ask.offset, end);
            later.retain(|(lsn, _)| known.is_none_or(|known| *lsn > known));
            let has_missed = guard.has_missed();
            drop(guard);
            if has_missed || host.is_err() || !later.is_empty() {
                inode = self.readable(&ov, ino, ask)?;
                if has_missed || ask.available(&inode) != n {
                    continue;
                }
                records.append(&mut later);
            } else if let Some(crypto) = self.inner.crypto.as_deref()
                && crypto.is_domain_sealed(inode.domain_id)?
            {
                return Err(stale(ino));
            }
            let result = lay_over(host, &records, ino, ask.offset, n);
            self.inner.note_read(&result);
            return result;
        }
    }

    /// `write(p, ino, offset, data, class)` with `class` volatile (NFS UNSTABLE) or
    /// `local-durable`. A write of zero bytes logs nothing (with `local-durable`, earlier records
    /// are synced first, §6, and with `remote-durable` they are drained as well). A write by a caller other than uid 0 clears the set-user-id and
    /// set-group-id bits of the file.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Unsupported` (class), `Stale`, `IsADirectory`, `InvalidArgument` (a symlink,
    /// or `len > MAX_IO`), `PermissionDenied` (w), `FileTooLarge` (`offset + len` above
    /// [`MAX_FILE_SIZE`] or the data store's maximum file size, R-1.8-6, B-P3-01).
    pub fn write(
        &self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        data: &[u8],
        class: Durability,
    ) -> Result<WriteReply> {
        self.write_with(p, ino, offset, data, class, AccessFlags::NONE)
    }

    /// [`Vfs::write`] with caller flags (R-MB3-29): with [`AccessFlags::OWNER_OVERRIDE`] the
    /// owner of the file passes the write check whatever the mode says.
    ///
    /// # Errors
    ///
    /// As [`Vfs::write`].
    pub fn write_with(
        &self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        data: &[u8],
        class: Durability,
        flags: AccessFlags,
    ) -> Result<WriteReply> {
        self.inner.failures.check_mutable()?;
        match class {
            Durability::Volatile | Durability::LocalDurable => {}
            Durability::RemoteDurable => {
                if !self.inner.data.supports_remote_durable() {
                    return Err(Error::new(
                        ErrorKind::Unsupported,
                        "durability class remote-durable requires a configured remote tier",
                    ));
                }
                if !self.inner.data.is_remote_available() {
                    return Err(Error::new(
                        ErrorKind::Unavailable,
                        "remote tier is offline; cannot satisfy remote-durable",
                    ));
                }
            }
            Durability::ReplicatedDurable => {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!("durability class {class} is not available"),
                ));
            }
        }
        let (written, write_lsn) = {
            let lock = self.begin()?;
            let (inode, acl) = self.inode_and_acl(ino)?;
            check_data_file(&inode, "write")?;
            perm::require_write(p, &inode, acl.as_ref(), flags, "write permission denied")?;
            if data.len() > MAX_IO {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    "write length above MAX_IO",
                ));
            }
            let too_large = || Error::new(ErrorKind::FileTooLarge, "write beyond the limits");
            let end = offset
                .checked_add(data.len() as u64)
                .filter(|&e| e <= MAX_FILE_SIZE)
                .ok_or_else(too_large)?;
            let written = u32::try_from(data.len()).map_err(|_| too_large())?;
            // R-1.8-6: an empty write logs nothing, so only a write that would be logged is
            // checked against the data plane (before the record exists).
            if written > 0 && end > self.max_file_size() {
                return Err(Error::new(
                    ErrorKind::FileTooLarge,
                    "write beyond the maximum file size of the data store",
                ));
            }
            let mut logged_lsn = self.last_lsn();
            if written > 0 {
                self.inner.data.check_edit(ino, inode.size)?;
                // PC-31/PC-32/PC-33: StateManager is a strict leaf lock below mutation/overlay.
                self.inner
                    .state
                    .check_io(
                        ino,
                        ByteRange::bounded(offset, data.len() as u64),
                        IoMode::Write,
                        None,
                        None,
                        ProtocolKind::NfsV3,
                    )
                    .map_err(|c| map_state_conflict(&c))?;
                let (padded_offset, padded) = {
                    let ov = self.overlay_read()?;
                    let padded =
                        pad_to_blocks(&*self.inner.data, &ov, ino, inode.size, offset, data);
                    if padded.is_err() {
                        // A success need not have read anything.
                        self.inner.note_read(&padded);
                    }
                    padded?
                };
                let now = self.inner.clock.now();
                let mut image = inode;
                image.size = image.size.max(end);
                image.mtime = now;
                image.ctime = now;
                if !p.is_root() {
                    image.mode = Mode::new(image.mode.get() & !perm::SETID)?;
                }
                bump(&mut image)?;
                logged_lsn = self.log(
                    &lock,
                    Record::Write(Write {
                        id: ino,
                        offset: padded_offset,
                        inode: image,
                        // PERF (1.7): the payload was copied for the record and is then encoded, two
                        // copies of up to 8 MiB per write (R-1.5-3 cost, measured in 1.7).
                        data: padded,
                    }),
                )?;
            }
            (written, logged_lsn)
        };
        match class {
            Durability::Volatile => {}
            Durability::LocalDurable => {
                self.make_durable()?;
            }
            Durability::RemoteDurable => {
                // An empty write too: the reply claims the class for all that came before it.
                self.make_durable()?;
                let drained = self.drain_remote()?;
                if drained < write_lsn {
                    return Err(Error::new(
                        ErrorKind::Unavailable,
                        "remote drain did not reach the acknowledged write LSN",
                    ));
                }
            }
            Durability::ReplicatedDurable => {}
        }
        Ok(WriteReply {
            written,
            durability: class,
        })
    }

    /// `setattr(p, ino, set)`: size (truncate or extend with zeros), mode, owner, group, atime,
    /// mtime; acknowledged `local-durable`. Setting no field logs nothing and syncs nothing: it is
    /// a `getattr` that a failed dataset refuses. The rules are
    /// R-MB3-11: `_POSIX_CHOWN_RESTRICTED`, and a caller other than uid 0 clears the set-id
    /// bits on a size or owner change and the set-group-id bit of a mode it sets when the file's
    /// group is not one of its own.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Stale`, `InvalidArgument` (mode above `0o7777`, size of a symlink),
    /// `IsADirectory` (size of a directory), `FileTooLarge`, `PermissionDenied` (size without
    /// w, times `Now` without w), `NotPermitted` (mode, owner, group, explicit times).
    pub fn setattr(&self, p: &Principal, ino: InodeId, set: SetAttr) -> Result<Attr> {
        self.setattr_with(p, ino, set, AccessFlags::NONE)
    }

    /// [`Vfs::setattr`] with caller flags (R-MB3-29): with [`AccessFlags::OWNER_OVERRIDE`] the
    /// owner passes the write check that a size change needs, whatever the mode says. The mode,
    /// owner, group and time rules are unchanged.
    ///
    /// # Errors
    ///
    /// As [`Vfs::setattr`].
    pub fn setattr_with(
        &self,
        p: &Principal,
        ino: InodeId,
        set: SetAttr,
        flags: AccessFlags,
    ) -> Result<Attr> {
        let attr = {
            let lock = self.begin()?;
            let (inode, acl) = self.inode_and_acl(ino)?;
            let mode = set.mode.map(Mode::new).transpose()?;
            if let Some(size) = set.size {
                match inode.file_type {
                    FileType::Directory => {
                        return Err(Error::new(
                            ErrorKind::IsADirectory,
                            "size of a directory cannot be set",
                        ));
                    }
                    FileType::Symlink
                    | FileType::Fifo
                    | FileType::Socket
                    | FileType::CharDevice
                    | FileType::BlockDevice => {
                        return Err(Error::new(
                            ErrorKind::InvalidArgument,
                            "size of a symlink or special file cannot be set",
                        ));
                    }
                    FileType::Regular => {}
                }
                if size > self.max_file_size() {
                    return Err(Error::new(
                        ErrorKind::FileTooLarge,
                        "size above the maximum file size",
                    ));
                }
            }
            if set == SetAttr::default() {
                self.attr(ino, &inode)
            } else {
                check_setattr_rights(p, &inode, acl.as_ref(), &set, flags)?;
                if let Some(size) = set.size {
                    // PC-31/PC-32/PC-33: check truncate range [min(old, new), ∞) against locks/shares.
                    let from = inode.size.min(size);
                    self.inner
                        .state
                        .check_io(
                            ino,
                            ByteRange::unbounded(from),
                            IoMode::Truncate,
                            None,
                            None,
                            ProtocolKind::NfsV3,
                        )
                        .map_err(|c| map_state_conflict(&c))?;
                }
                let now = self.inner.clock.now();
                let size_changed = set.size.is_some_and(|s| s != inode.size);
                let owner_changed = set.uid.is_some() || set.gid.is_some();
                let mut image = inode;
                if let Some(s) = set.size {
                    image.size = s;
                }
                if let Some(u) = set.uid {
                    image.uid = u;
                }
                if let Some(g) = set.gid {
                    image.gid = g;
                }
                let mut bits = mode.map_or(image.mode.get(), Mode::get);
                if !p.is_root() {
                    if mode.is_some() {
                        if !p.in_group(image.gid) {
                            bits &= !perm::SETGID;
                        }
                    } else if image.file_type == FileType::Regular && size_changed {
                        bits &= !perm::SETID;
                    }
                }
                // R-MB3-25: a SETATTR that carries an owner or a group (as chown(2) does, even
                // when equal to the stored one) drops set-uid of a non-directory, and set-gid
                // when group execute is set, for every caller (root included) and after an
                // explicit mode of the same call, as Linux notify_change does.
                if owner_changed && image.file_type != FileType::Directory {
                    bits &= !perm::SETUID;
                    if bits & perm::GROUP_X != 0 {
                        bits &= !perm::SETGID;
                    }
                }
                image.mode = Mode::new(bits)?;
                let resolve = |t: SetTime| match t {
                    SetTime::Now => now,
                    SetTime::At(t) => t,
                };
                if let Some(t) = set.atime {
                    image.atime = resolve(t);
                }
                match set.mtime {
                    Some(t) => image.mtime = resolve(t),
                    None if size_changed => image.mtime = now,
                    None => {}
                }
                image.ctime = now;
                bump(&mut image)?;
                let attrs = Setattr {
                    id: ino,
                    inode: image.clone(),
                    size_changed,
                };
                // chmod rewrites an existing ACL in the same record (PC-40, R-2.4c-4, R-2.4c-9).
                let record = match acl {
                    Some(acl) if mode.is_some() => Record::SetattrAcl(SetattrAcl {
                        attrs,
                        acl: acl.apply_chmod(bits, image.file_type == FileType::Directory)?,
                    }),
                    _ => Record::Setattr(attrs),
                };
                self.log(&lock, record)?;
                self.attr(ino, &image)
            }
        };
        // R-MB3-32: a call that changed nothing has nothing to make durable.
        if set != SetAttr::default() {
            self.make_durable()?;
        }
        Ok(attr)
    }

    /// `unlink(p, dir, name)`: removes a name of a file or symlink. The inode and its host file
    /// go with the last name (R-MB3-6). Returns what the name led to.
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `ReadOnly`, `Stale`, `NotADirectory`, `PermissionDenied`, name errors,
    /// `NotFound`, `PermissionDenied` (w+x), `NotPermitted` (sticky), `IsADirectory`.
    pub fn unlink(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Gone> {
        self.remove_entry(p, dir, name, false, None)
    }

    /// `rmdir(p, dir, name)`: removes an empty directory.
    ///
    /// # Errors
    ///
    /// As [`Vfs::unlink`], with `NotADirectory` (target) and `DirectoryNotEmpty`. `NotPermitted` for
    /// a directory with an erase domain of its own.
    pub fn rmdir(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Gone> {
        self.remove_entry(p, dir, name, true, None)
    }

    /// As [`Self::rmdir`], but only while `name` leads to `ino`; `NotFound` otherwise.
    pub(super) fn rmdir_of(
        &self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        ino: InodeId,
    ) -> Result<()> {
        self.remove_entry(p, dir, name, true, Some(ino)).map(drop)
    }

    fn remove_entry(
        &self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        want_dir: bool,
        only: Option<InodeId>,
    ) -> Result<Gone> {
        let gone = {
            let lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let (parent, stored_name, entry, victim) = self.with_view(|v| {
                let parent = dir_inode(v, dir, crypto)?;
                let parent_acl = get_acl_for_removal(v, p, dir, crypto)?;
                perm::require(
                    p,
                    &parent,
                    parent_acl.as_ref(),
                    perm::X,
                    "search permission denied on the directory",
                )?;
                validate_name(name, NameUse::Other)?;
                let casefold = self.profile().uses_casefold();
                let (stored_name, e) = resolve_dirent(
                    v,
                    dir,
                    parent.domain_id,
                    parent.key_epoch,
                    name,
                    crypto,
                    casefold,
                )?
                .filter(|(_, e)| only.is_none_or(|ino| e.child == ino))
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such entry"))?;
                let victim = named_inode(v, e.child, crypto)?;
                let victim_acl = get_acl_for_removal(v, p, e.child, crypto)?;
                perm::require_delete(
                    p,
                    (&parent, parent_acl.as_ref()),
                    (&victim, victim_acl.as_ref()),
                    "write permission denied on the directory",
                )?;
                perm::require_sticky(p, &parent, &victim)?;
                match (victim.file_type, want_dir) {
                    (FileType::Directory, false) => {
                        return Err(Error::new(ErrorKind::IsADirectory, "unlink of a directory"));
                    }
                    (
                        FileType::Regular
                        | FileType::Symlink
                        | FileType::Fifo
                        | FileType::Socket
                        | FileType::CharDevice
                        | FileType::BlockDevice,
                        true,
                    ) => {
                        return Err(Error::new(ErrorKind::NotADirectory, "rmdir of a file"));
                    }
                    (FileType::Directory, true) if has_entries(v, e.child)? => {
                        return Err(Error::new(
                            ErrorKind::DirectoryNotEmpty,
                            "directory has entries",
                        ));
                    }
                    // Its key would live on with nothing left that names it, and a snapshot may
                    // still need that key: only an erase ends a domain.
                    (FileType::Directory, true) if is_domain_root(v, e.child, &victim, crypto)? => {
                        return Err(Error::new(
                            ErrorKind::NotPermitted,
                            "the directory has an erase domain of its own; erase the domain",
                        ));
                    }
                    _ => {}
                }
                if !want_dir {
                    self.inner
                        .state
                        .check_io(
                            e.child,
                            ByteRange::WHOLE_FILE,
                            IoMode::Delete,
                            None,
                            None,
                            ProtocolKind::NfsV3,
                        )
                        .map_err(|c| map_state_conflict(&c))?;
                }
                Ok((parent, stored_name, e, victim))
            })?;
            let gone = Gone::new(entry.child, &victim);
            let now = self.inner.clock.now();
            let mut parent_inode = parent;
            touch_dir(&mut parent_inode, now, -1, -i32::from(want_dir))?;
            if want_dir {
                self.log(
                    &lock,
                    Record::Rmdir(Removal {
                        parent: dir,
                        name: stored_name,
                        victim: entry.child,
                        cookie: entry.cookie,
                        parent_inode,
                    }),
                )?;
            } else {
                let victim_type = victim.file_type;
                let survivor = survivor_of(victim.clone(), now)?;
                if survivor.is_none()
                    && victim_type == FileType::Regular
                    && self.inner.state.open_count(entry.child) > 0
                {
                    let mut victim_inode = victim;
                    victim_inode.nlink = 0;
                    victim_inode.ctime = now;
                    bump(&mut victim_inode)?;
                    self.log(
                        &lock,
                        Record::OrphanUnlink(OrphanUnlink {
                            parent: dir,
                            name: stored_name,
                            victim: entry.child,
                            cookie: entry.cookie,
                            parent_inode,
                            victim_inode,
                        }),
                    )?;
                    if let Some(holds) = self.inner.data.gc_holds() {
                        let addrs = self.inner.data.inode_chunk_addresses(entry.child)?;
                        holds.add_open_unlinked(entry.child, addrs);
                    }
                } else {
                    self.log(
                        &lock,
                        Record::Unlink(Unlink {
                            parent: dir,
                            name: stored_name,
                            victim: entry.child,
                            victim_type,
                            cookie: entry.cookie,
                            survivor,
                            parent_inode,
                        }),
                    )?;
                }
            }
            gone
        };
        self.make_durable()?;
        Ok(gone)
    }

    /// Descendant check of §7.2: walks parent links from `ddir` to the root.
    fn check_not_inside<R: ReadTxn>(
        r: &R,
        moved: InodeId,
        ddir: InodeId,
        crypto: Option<&DatasetCrypto>,
    ) -> Result<()> {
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
            cur = named_inode(r, cur, crypto)?
                .parent
                .ok_or_else(|| corrupt("directory without a parent"))?;
        }
    }

    /// `rename(p, sdir, sname, ddir, dname)`: one atomic record (PC-6). A non-directory replaces
    /// a non-directory, a directory an empty directory; a rename onto a name of the same inode
    /// (two links) changes nothing, logs nothing (R-MB3-6) and gives `None`. Acknowledged `local-durable`.
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `ReadOnly`, `Stale`, `NotADirectory`, `PermissionDenied` (x on both),
    /// name errors, `NotFound`, `InvalidArgument` (into itself or a descendant),
    /// `PermissionDenied` (w+x on both directories, w on a moved directory), `NotPermitted`
    /// (sticky), `IsADirectory`, `NotADirectory`, `DirectoryNotEmpty`. `CrossDevice` between erase
    /// domains; `NotPermitted` to replace a directory with an erase domain of its own.
    pub fn rename(
        &self,
        p: &Principal,
        sdir: InodeId,
        sname: &[u8],
        ddir: InodeId,
        dname: &[u8],
    ) -> Result<Option<Moved>> {
        self.rename_entry(p, (sdir, sname), (ddir, dname), true, None)
    }

    /// As [`Self::rename`], but `AlreadyExists` if the new name is taken.
    pub(super) fn rename_new(
        &self,
        p: &Principal,
        from: (InodeId, &[u8]),
        to: (InodeId, &[u8]),
    ) -> Result<()> {
        self.rename_entry(p, from, to, false, None).map(drop)
    }

    /// As [`Self::rename_new`], but `NotFound` unless the old name leads to this inode, which did not change since
    /// it had this change counter.
    pub(super) fn rename_new_of(
        &self,
        p: &Principal,
        from: (InodeId, &[u8]),
        to: (InodeId, &[u8]),
        what: (InodeId, u64),
    ) -> Result<()> {
        self.rename_entry(p, from, to, false, Some(what)).map(drop)
    }

    fn rename_entry(
        &self,
        p: &Principal,
        (sdir, sname): (InodeId, &[u8]),
        (ddir, dname): (InodeId, &[u8]),
        replace: bool,
        expected: Option<(InodeId, u64)>,
    ) -> Result<Option<Moved>> {
        let mut told = None;
        {
            let lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let plan = self.with_view(|v| {
                let src_dir = dir_inode(v, sdir, crypto)?;
                let dst_dir = dir_inode(v, ddir, crypto)?;
                let src_dir_acl = get_acl_for_removal(v, p, sdir, crypto)?;
                let dst_dir_acl = get_acl_for_removal(v, p, ddir, crypto)?;
                perm::require(
                    p,
                    &src_dir,
                    src_dir_acl.as_ref(),
                    perm::X,
                    "search permission denied on the source",
                )?;
                perm::require(
                    p,
                    &dst_dir,
                    dst_dir_acl.as_ref(),
                    perm::X,
                    "search permission denied on the target",
                )?;
                validate_name(sname, NameUse::Other)?;
                validate_name(dname, NameUse::NewName)?;
                if self.profile().rejects_windows_illegal()
                    && let SmbNameCheck::Unrepresentable(reason) = is_smb_representable(dname)
                {
                    return Err(Error::new(
                        ErrorKind::InvalidArgument,
                        format!("name is not allowed in windows profile (PC-16): {reason:?}"),
                    ));
                }
                if src_dir.domain_id != dst_dir.domain_id {
                    return Err(Error::new(
                        ErrorKind::CrossDevice,
                        "cannot rename across erase domains (ADR-0014 D1)",
                    ));
                }
                let casefold = self.profile().uses_casefold();
                let (src_stored, src) = resolve_dirent(
                    v,
                    sdir,
                    src_dir.domain_id,
                    src_dir.key_epoch,
                    sname,
                    crypto,
                    casefold,
                )?
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such entry"))?;
                let dst = resolve_dirent(
                    v,
                    ddir,
                    dst_dir.domain_id,
                    dst_dir.key_epoch,
                    dname,
                    crypto,
                    casefold,
                )?;
                if dst.is_some() && !replace {
                    return Err(Error::new(ErrorKind::AlreadyExists, "entry exists"));
                }
                // Same-directory case-only rename updates the stored spelling instead of no-oping;
                // hard-link same-inode rename under a different spelling stays a POSIX no-op (I-1).
                let case_only_rename = dst.as_ref().is_some_and(|(dst_stored, d)| {
                    d.child == src.child
                        && sdir == ddir
                        && *dst_stored == src_stored
                        && dst_stored != dname
                });
                if !case_only_rename && dst.as_ref().is_some_and(|(_, d)| d.child == src.child) {
                    // The same inode under both names (or the exact same name): nothing to do.
                    return Ok(None);
                }
                let dst_replace = if case_only_rename { None } else { dst };
                let moved = named_inode(v, src.child, crypto)?;
                if expected.is_some_and(|what| what != (src.child, moved.change)) {
                    return Err(Error::new(ErrorKind::NotFound, "no such entry"));
                }
                // The entry of a domain root belongs to the domain around it, so the directory can
                // move within that domain although it has another one itself.
                if moved.domain_id != dst_dir.domain_id
                    && !is_domain_root(v, src.child, &moved, crypto)?
                {
                    return Err(Error::new(
                        ErrorKind::CrossDevice,
                        "cannot rename across erase domains (ADR-0014 D1)",
                    ));
                }
                let moved_is_dir = moved.file_type == FileType::Directory;
                if moved_is_dir {
                    Self::check_not_inside(v, src.child, ddir, crypto)?;
                }
                let moved_acl = get_acl_for_removal(v, p, src.child, crypto)?;
                perm::require_delete(
                    p,
                    (&src_dir, src_dir_acl.as_ref()),
                    (&moved, moved_acl.as_ref()),
                    "write permission denied on the source directory",
                )?;
                perm::require_sticky(p, &src_dir, &moved)?;
                perm::require_add(
                    p,
                    &dst_dir,
                    dst_dir_acl.as_ref(),
                    moved.file_type,
                    "write permission denied on the target directory",
                )?;
                let replaced = match dst_replace {
                    Some((dst_stored, d)) => {
                        let target = named_inode(v, d.child, crypto)?;
                        if is_domain_root(v, d.child, &target, crypto)? {
                            return Err(Error::new(
                                ErrorKind::NotPermitted,
                                "a directory with an erase domain of its own cannot be replaced",
                            ));
                        }
                        if target.domain_id != dst_dir.domain_id {
                            return Err(Error::new(
                                ErrorKind::CrossDevice,
                                "cannot replace an entry in another erase domain (ADR-0014 D1)",
                            ));
                        }
                        if target.file_type == FileType::Regular
                            && target.nlink <= 1
                            && self.inner.state.open_count(d.child) > 0
                        {
                            return Err(Error::new(
                                ErrorKind::PermissionDenied,
                                "cannot replace the last link of an open regular file (PC-7)",
                            ));
                        }
                        let target_acl = get_acl_for_removal(v, p, d.child, crypto)?;
                        perm::require_delete(
                            p,
                            (&dst_dir, dst_dir_acl.as_ref()),
                            (&target, target_acl.as_ref()),
                            "no permission to replace the target entry",
                        )?;
                        perm::require_sticky(p, &dst_dir, &target)?;
                        Some((dst_stored, d, target))
                    }
                    None => None,
                };
                if moved_is_dir && sdir != ddir {
                    perm::require(
                        p,
                        &moved,
                        moved_acl.as_ref(),
                        perm::W,
                        "write permission denied on the moved directory",
                    )?;
                }
                if let Some((_dst_stored, d, target)) = &replaced {
                    match (moved_is_dir, target.file_type) {
                        (false, FileType::Directory) => {
                            return Err(Error::new(
                                ErrorKind::IsADirectory,
                                "a file cannot replace a directory",
                            ));
                        }
                        (
                            true,
                            FileType::Regular
                            | FileType::Symlink
                            | FileType::Fifo
                            | FileType::Socket
                            | FileType::CharDevice
                            | FileType::BlockDevice,
                        ) => {
                            return Err(Error::new(
                                ErrorKind::NotADirectory,
                                "a directory cannot replace a file",
                            ));
                        }
                        (true, FileType::Directory) if has_entries(v, d.child)? => {
                            return Err(Error::new(
                                ErrorKind::DirectoryNotEmpty,
                                "the replaced directory has entries",
                            ));
                        }
                        _ => {}
                    }
                }
                if !moved_is_dir {
                    self.inner
                        .state
                        .check_io(
                            src.child,
                            ByteRange::WHOLE_FILE,
                            IoMode::Rename,
                            None,
                            None,
                            ProtocolKind::NfsV3,
                        )
                        .map_err(|c| map_state_conflict(&c))?;
                }
                if let Some((_dst_stored, d, target)) = &replaced
                    && target.file_type != FileType::Directory
                {
                    self.inner
                        .state
                        .check_io(
                            d.child,
                            ByteRange::WHOLE_FILE,
                            IoMode::Delete,
                            None,
                            None,
                            ProtocolKind::NfsV3,
                        )
                        .map_err(|c| map_state_conflict(&c))?;
                }
                Ok(Some((src_dir, dst_dir, src_stored, src, moved, replaced)))
            })?;
            if let Some((src_dir, dst_dir, src_stored, src, moved, replaced)) = plan {
                told = Some(Moved {
                    moved: Gone::new(src.child, &moved),
                    replaced: replaced.as_ref().map(|(_, d, t)| Gone::new(d.child, t)),
                });
                let now = self.inner.clock.now();
                let moved_is_dir = moved.file_type == FileType::Directory;
                let entry_type = moved.file_type;
                let mut moved_inode = moved;
                moved_inode.ctime = now;
                bump(&mut moved_inode)?;
                if moved_is_dir {
                    moved_inode.parent = Some(ddir);
                }
                let cross = moved_is_dir && sdir != ddir;
                let replaced_dir = replaced
                    .as_ref()
                    .is_some_and(|(_, _, t)| t.file_type == FileType::Directory);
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
                let dst_cookie = next_cookie(dst_dir_inode.as_ref().unwrap_or(&src_dir_inode))?;
                let mut replaced_diff_name: Option<Vec<u8>> = None;
                let replaced = match replaced {
                    None => None,
                    Some((dst_stored, d, target)) => {
                        if dst_stored != dname {
                            replaced_diff_name = Some(dst_stored);
                        }
                        let file_type = target.file_type;
                        let survivor = if file_type == FileType::Directory {
                            None
                        } else {
                            survivor_of(target, now)?
                        };
                        Some(Replaced {
                            id: d.child,
                            cookie: d.cookie,
                            file_type,
                            survivor,
                        })
                    }
                };
                let rename = Rename {
                    src_dir: sdir,
                    src_name: src_stored,
                    src_cookie: src.cookie,
                    dst_dir: ddir,
                    dst_name: dname.to_vec(),
                    dst_cookie,
                    moved: src.child,
                    moved_inode,
                    src_dir_inode,
                    dst_dir_inode,
                    replaced,
                    entry_type,
                };
                let rec = match replaced_diff_name {
                    Some(replaced_name) => Record::CasefoldRename {
                        rename,
                        replaced_name,
                    },
                    None => Record::Rename(rename),
                };
                self.log(&lock, rec)?;
            }
        }
        self.make_durable()?;
        Ok(told)
    }

    /// `readdir(p, dir, cookie, verifier, limit)`: up to `limit` entries whose cookie is above
    /// `cookie`, in cookie order (R-MB3-4). Cookie 0 starts at the beginning; any other cookie
    /// needs the `verifier` of an earlier page of this directory. `eof` is true when nothing
    /// follows the last entry returned.
    ///
    /// # Errors
    ///
    /// `Stale`, `NotADirectory`, `PermissionDenied` (r), `InvalidArgument` (limit 0 or above
    /// [`MAX_READDIR`]), `BadCookie` (a non-zero cookie with a non-zero verifier of another directory).
    pub fn readdir(
        &self,
        p: &Principal,
        dir: InodeId,
        cookie: u64,
        verifier: u64,
        limit: u32,
    ) -> Result<DirPage> {
        self.with_view(|v| self.reader().readdir(v, p, dir, cookie, verifier, limit))
    }

    /// `statfs()`: space of the file system under the data plane (R-MB3-16).
    ///
    /// # Errors
    ///
    /// `Io` if the host cannot answer.
    pub fn statfs(&self) -> Result<StatFs> {
        self.inner.data.space()
    }

    /// `pathconf()`: the static limits of the dataset (R-MB3-16).
    #[must_use]
    pub fn pathconf(&self) -> PathConf {
        PathConf {
            link_max: LINK_MAX,
            name_max: 255,
            no_trunc: true,
            chown_restricted: true,
            case_insensitive: self.profile().uses_casefold(),
            case_preserving: true,
            symlink_max: 4096,
        }
    }

    /// `limits()`: the I/O, readdir and file size limits (R-MB3-16).
    #[must_use]
    pub fn limits(&self) -> Limits {
        Limits {
            max_io: u32::try_from(MAX_IO).unwrap_or(u32::MAX),
            max_readdir: MAX_READDIR,
            max_file_size: self.max_file_size(),
        }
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

    /// Drains all un-drained sealed packs to the remote tier (`WP-2.2a`, `INV-5`), commits a
    /// [`Record::RemoteCommit`] advancing cursor `W`, and retires journal segments below
    /// `min(K, V, W) + 1` (when `retain_journal_until_drained` is set).
    ///
    /// Transient remote errors return [`ErrorKind::Unavailable`] without tripping the dataset's
    /// sticky read-only failure latch so local writes can continue while offline (`TM-PA-03`).
    ///
    /// # Errors
    ///
    /// `Unsupported` if no remote tier is configured; `ReadOnly` if failed; `Unavailable` if the
    /// remote tier is offline or transient upload/verify failed; `Corrupt` on verification mismatch.
    pub fn drain_remote(&self) -> Result<Lsn> {
        self.drain_remote_counted().map(|r| r.drained)
    }

    /// As [`Vfs::drain_remote`], with what the drain did.
    ///
    /// # Errors
    ///
    /// As [`Vfs::drain_remote`].
    pub fn drain_remote_counted(&self) -> Result<super::DrainReport> {
        self.drain_remote_until(&|| false)
    }

    /// As [`Vfs::drain_remote_counted`], but `stop` is asked between batches (about a minute each)
    /// and ends the drain early: other work, such as garbage collection, waits for it. What was
    /// uploaded is kept; the report then has `complete == false`.
    ///
    /// # Errors
    ///
    /// As [`Vfs::drain_remote`]. Packs that were uploaded before a failure, or in spite of one
    /// (a damaged pack does not keep the others back), are committed.
    pub fn drain_remote_until(&self, stop: &dyn Fn() -> bool) -> Result<super::DrainReport> {
        let _drain_guard = self.inner.drain_lock.lock();
        let remote_bridge = self.inner.data.remote_bridge();
        self.inner.failures.check_mutable()?;
        if !self.inner.data.supports_remote_durable() {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "remote tier is not configured for this dataset",
            ));
        }
        self.sync()?;
        self.run_checkpoint(true)?;
        let target = self.carved_lsn()?;
        // Taken once: what clients write during a long upload is not needed for `target`, and without
        // this bound W would never move under a constant load.
        let (in_use, unread) = self.chunks_in_use()?;
        let mut backlog = DrainBacklog::new(in_use);
        let mut report = super::DrainReport::default();
        let mut error: Option<Error> = unread;
        loop {
            // Taken for each batch: datasets that share the store take turns.
            let _remote_guard = remote_bridge.as_ref().map(|r| r.lock_remote_ops());
            let batch = self.inner.data.drain_remote(&mut backlog)?;
            report.packs += batch.packs.len();
            if let Some(e) = batch.error {
                error.get_or_insert(e);
            }
            let last = !batch.more;
            if last && error.is_none() && !backlog.missing().is_empty() {
                error = Some(Error::new(
                    ErrorKind::Corrupt,
                    format!(
                        "{} chunks of files or snapshots have no verified copy to upload; remote \
                         durability is on hold",
                        backlog.missing().len()
                    ),
                ));
            }
            let current_drained = self.drained_lsn()?;
            // What was uploaded is recorded either way. Only the end of the backlog moves W: before
            // it, or if something was left out, data below `target` may still be local only (INV-5).
            let drained_lsn = if last && error.is_none() {
                target.max(current_drained)
            } else {
                current_drained
            };
            if !batch.packs.is_empty() || drained_lsn > current_drained {
                for commit in remote_commits(batch.packs, current_drained, drained_lsn)? {
                    let lock = self.begin()?;
                    self.log(&lock, Record::RemoteCommit(commit))?;
                    report.commits += 1;
                }
                self.make_durable()?;
                self.run_checkpoint(true)?;
            }
            if last {
                if let Some(e) = error {
                    return Err(e);
                }
                report.drained = self.drained_lsn()?;
                report.complete = true;
                return Ok(report);
            }
            if stop() {
                report.drained = self.drained_lsn()?;
                return error.map_or(Ok(report), Err);
            }
        }
    }

    /// Chunks of the live files and of everything snapshots preserved. `W` covers both. Those of sealed
    /// and erased domains are left out: nobody may read them, so they are not copied again.
    ///
    /// A damaged manifest leaves the set incomplete and is returned next to it: it holds `W` back, not
    /// the uploads.
    pub(super) fn chunks_in_use(&self) -> Result<(BTreeSet<ChunkAddress>, Option<Error>)> {
        match self.inner.data.scrub_data() {
            Some(data) => {
                // First: what is read again meanwhile is in the set.
                let unread = data.check_references_known().err();
                let (in_use, unknown) = self.named_chunks(data, None)?;
                Ok((in_use, unread.or(unknown)))
            }
            None => Ok((self.inner.data.live_chunk_addresses()?, None)),
        }
    }
}

/// The records of one batch of uploads. Only the last one moves `W` from `before` to `after`:
/// recovery may keep a prefix of them.
fn remote_commits(
    packs: Vec<RemotePackMeta>,
    before: Lsn,
    after: Lsn,
) -> Result<Vec<crate::record::RemoteCommit>> {
    let mut commits: Vec<_> = remote_commit_batches(packs)?
        .into_iter()
        .map(|packs| crate::record::RemoteCommit {
            drained_lsn: before,
            packs,
        })
        .collect();
    if let Some(last) = commits.last_mut() {
        last.drained_lsn = after;
    }
    Ok(commits)
}

/// Splits drained packs into groups that each fit one [`Record::RemoteCommit`]; always at least one
/// group, so that `W` can move when there is nothing to upload.
fn remote_commit_batches(packs: Vec<RemotePackMeta>) -> Result<Vec<Vec<RemotePackMeta>>> {
    let mut batches = vec![Vec::new()];
    let mut bytes = 0usize;
    for pack in packs {
        let len = pack.encode()?.len();
        let last = batches.last().map_or(0, Vec::len);
        if last == MAX_REMOTE_COMMIT_PACKS || (last > 0 && bytes + len > MAX_REMOTE_COMMIT_BYTES) {
            batches.push(Vec::new());
            bytes = 0;
        }
        bytes += len;
        if let Some(batch) = batches.last_mut() {
            batch.push(pack);
        }
    }
    Ok(batches)
}

#[cfg(test)]
mod tests {
    use nerofs_core::id::ChunkAddress;
    use nerofs_metadata::schema::RemoteChunkSpan;

    use super::*;

    fn pack(pack_id: u64, chunks: usize) -> RemotePackMeta {
        RemotePackMeta {
            pack_id,
            pack_len: 1 << 30,
            pack_hash: [0; 32],
            etag: "e".to_owned(),
            chunks: vec![
                RemoteChunkSpan {
                    address: ChunkAddress::from_bytes([1; 32]),
                    offset: 0,
                    length: 1,
                };
                chunks
            ],
        }
    }

    #[test]
    fn only_the_last_record_of_a_batch_moves_the_drained_lsn() {
        let (before, after) = (Lsn::new(5), Lsn::new(9));
        let packs = (1..=2 * MAX_REMOTE_COMMIT_PACKS as u64 + 1).map(|id| pack(id, 0));
        let commits = remote_commits(packs.collect(), before, after).unwrap();
        let lsns: Vec<Lsn> = commits.iter().map(|c| c.drained_lsn).collect();
        assert_eq!(lsns, [before, before, after]);
        let commits = remote_commits(Vec::new(), before, after).unwrap();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].drained_lsn, after);
    }

    #[test]
    fn remote_commit_batches_fit_one_record_each() {
        assert_eq!(remote_commit_batches(Vec::new()).unwrap().len(), 1);
        for (packs, chunks) in [
            (2 * MAX_REMOTE_COMMIT_PACKS + 1, 0),
            (40, 10_000),
            (3, 1 << 18),
        ] {
            let all: Vec<_> = (1..=packs as u64).map(|id| pack(id, chunks)).collect();
            let batches = remote_commit_batches(all.clone()).unwrap();
            assert!(batches.len() > 1);
            for b in &batches {
                let bytes: usize = b.iter().map(|p| p.encode().unwrap().len()).sum();
                assert!(!b.is_empty() && b.len() <= MAX_REMOTE_COMMIT_PACKS);
                assert!(b.len() == 1 || bytes <= MAX_REMOTE_COMMIT_BYTES);
            }
            assert!(
                batches.into_iter().flatten().eq(all),
                "nothing lost or reordered"
            );
        }
    }
}
