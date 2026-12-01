// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Reference model of the VFS (WP-1.5 §8.2, R-1.5-13).
//!
//! A plain in-memory tree: `BTreeMap<InodeId, Node>`, file bytes as `Vec<u8>`, directory children
//! as `BTreeMap<Vec<u8>, InodeId>`. It implements the operations of WP-1.5 §1 with the name rules
//! of §7.1, the errors and precedence of §7.2 and the attribute effects of §7.3, and nothing
//! else. It shares only the core types with production code (no schema, record, overlay or
//! validator code), so one bug cannot hide in both.
//!
//! Durability is ignored, except that a write class other than `volatile` and `local-durable`
//! is `Unsupported` (§6). The model never fails (no `ReadOnly`), so `sync` always succeeds.
//!
//! Limitation: file bytes are really materialised, so a file larger than
//! [`MAX_MATERIALIZED`] bytes is refused with `NoSpace`, a kind the production VFS can also
//! return. All limits of the brief are still checked first.
//!
//! Constraint for the 1.6a harness: [`MAX_MATERIALIZED`] is a limit of the model only. An
//! operation whose outcome depends on it (a write or size change ending above 256 MiB but at most
//! [`MAX_FILE_SIZE`]) must never be generated; [`apply`] reports such a case as
//! [`Outcome::ModelLimit`] and [`Model::model_limit_hits`] counts it. [`generate_op`] never
//! produces one.
//!
//! The module is compiled for tests and under the `test-util` feature only.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use nerofs_core::durability::Durability;
use nerofs_core::error::ErrorKind;
use nerofs_core::id::{Generation, InodeId};
use nerofs_core::time::{Clock, Timestamp};

mod opgen;
#[cfg(test)]
mod tests;

pub use opgen::{Op, Outcome, apply, generate_op};

/// Largest `read` or `write` length of one call (8 MiB).
pub const MAX_IO: u32 = 8 * 1024 * 1024;
/// Largest file size (2^63 - 1).
pub const MAX_FILE_SIZE: u64 = u64::MAX >> 1;
/// Largest number of entries one `readdir` call may return.
pub const MAX_READDIR: u32 = 1024;
/// Longest name in bytes.
pub const MAX_NAME_LEN: usize = 255;
/// Largest permission-bits value (`0o7777`).
pub const MAX_MODE: u32 = 0o7777;
/// Parent-link steps allowed by the descendant check before the tree counts as corrupt.
pub const MAX_PARENT_STEPS: u32 = 2048;
/// Largest file the model materialises in memory (a model limit, not a VFS limit).
pub const MAX_MATERIALIZED: u64 = 256 * 1024 * 1024;

/// Result of a model operation: the error is the protocol-neutral kind of the brief.
pub type MResult<T> = Result<T, ErrorKind>;

/// Type of an inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// Regular file.
    Regular,
    /// Directory.
    Directory,
}

/// Attributes of an inode as the operations return them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    /// Inode id.
    pub ino: InodeId,
    /// Regular file or directory.
    pub file_type: FileType,
    /// Permission bits (at most `0o7777`).
    pub mode: u32,
    /// Owner (stored, not enforced).
    pub uid: u32,
    /// Group (stored, not enforced).
    pub gid: u32,
    /// File: bytes; directory: number of entries.
    pub size: u64,
    /// File: 1; directory: 2 + number of subdirectories.
    pub nlink: u32,
    /// Always the initial generation (ids are never reused).
    pub generation: Generation,
    /// Per-inode change counter, 1 at creation, +1 on every change of this inode.
    pub change: u64,
    /// Directory: parent id (the root's parent is the root); file: `None`.
    pub parent: Option<InodeId>,
    /// Access time.
    pub atime: Timestamp,
    /// Modification time.
    pub mtime: Timestamp,
    /// Change time.
    pub ctime: Timestamp,
    /// Birth time.
    pub btime: Timestamp,
}

/// Fields `setattr` may set; `None` leaves a field alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SetAttr {
    /// New size (truncate or extend with zeros); files only.
    pub size: Option<u64>,
    /// New permission bits (at most `0o7777`).
    pub mode: Option<u32>,
    /// New access time.
    pub atime: Option<Timestamp>,
    /// New modification time.
    pub mtime: Option<Timestamp>,
}

/// One entry of a directory page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Entry name.
    pub name: Vec<u8>,
    /// Inode the entry names.
    pub ino: InodeId,
    /// Type of that inode.
    pub file_type: FileType,
}

/// One page of `readdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirPage {
    /// Entries in byte order of their names.
    pub entries: Vec<DirEntry>,
    /// `Some(last name)` when `limit` entries were returned, else `None`.
    pub next: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
enum Body {
    File(Vec<u8>),
    Dir(BTreeMap<Vec<u8>, InodeId>),
}

#[derive(Debug, Clone)]
struct Node {
    body: Body,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    nlink: u32,
    change: u64,
    parent: Option<InodeId>,
    atime: Timestamp,
    mtime: Timestamp,
    ctime: Timestamp,
    btime: Timestamp,
}

impl Node {
    fn is_dir(&self) -> bool {
        matches!(self.body, Body::Dir(_))
    }

    fn file_type(&self) -> FileType {
        if self.is_dir() {
            FileType::Directory
        } else {
            FileType::Regular
        }
    }

    fn attr(&self, ino: InodeId) -> Attr {
        Attr {
            ino,
            file_type: self.file_type(),
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            size: self.size,
            nlink: self.nlink,
            generation: Generation::INITIAL,
            change: self.change,
            parent: self.parent,
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
            btime: self.btime,
        }
    }

    fn bump(&mut self) {
        self.change = self.change.saturating_add(1);
    }
}

/// Name shape: rules 1 to 3 of §7.1 (empty, too long, NUL or `/`).
fn name_shape(name: &[u8]) -> MResult<()> {
    if name.is_empty() {
        return Err(ErrorKind::InvalidArgument);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(ErrorKind::NameTooLong);
    }
    if name.iter().any(|&b| b == 0 || b == b'/') {
        return Err(ErrorKind::InvalidArgument);
    }
    Ok(())
}

/// All of §7.1 for every operation except `lookup`; `new_name` adds the UTF-8 rule.
fn check_name(name: &[u8], new_name: bool) -> MResult<()> {
    name_shape(name)?;
    if name == b"." || name == b".." {
        return Err(ErrorKind::InvalidArgument);
    }
    if new_name && std::str::from_utf8(name).is_err() {
        return Err(ErrorKind::InvalidArgument);
    }
    Ok(())
}

/// The reference model: the whole state of one dataset.
#[derive(Debug, Clone)]
pub struct Model {
    nodes: BTreeMap<InodeId, Node>,
    /// Next id to hand out; `None` once the id space is exhausted.
    next: Option<InodeId>,
    /// How often an operation hit [`MAX_MATERIALIZED`] (a model limit, not a VFS behaviour).
    limit_hits: u64,
}

impl Model {
    /// A dataset holding only the root directory (inode 1, mode `0o755`, uid and gid 0, all times
    /// `clock.now()`, nlink 2, size 0, change 1).
    #[must_use]
    pub fn new(clock: &dyn Clock) -> Self {
        let now = clock.now();
        let root = Node {
            body: Body::Dir(BTreeMap::new()),
            mode: 0o755,
            uid: 0,
            gid: 0,
            size: 0,
            nlink: 2,
            change: 1,
            parent: Some(InodeId::ROOT),
            atime: now,
            mtime: now,
            ctime: now,
            btime: now,
        };
        let mut nodes = BTreeMap::new();
        nodes.insert(InodeId::ROOT, root);
        Self {
            nodes,
            next: InodeId::ROOT.checked_next(),
            limit_hits: 0,
        }
    }

    /// Number of operations so far that were refused only because of [`MAX_MATERIALIZED`].
    /// A harness must keep this at 0 (see the module docs).
    #[must_use]
    pub fn model_limit_hits(&self) -> u64 {
        self.limit_hits
    }

    /// The id the next `create` or `mkdir` will use (`None` when exhausted).
    #[must_use]
    pub fn next_inode(&self) -> Option<InodeId> {
        self.next
    }

    /// Test hook: continue allocating at `id`. Refused (`false`) unless `id` is above every
    /// existing id (ids are never reused).
    pub fn set_next_inode(&mut self, id: InodeId) -> bool {
        let above = self.nodes.keys().next_back().is_none_or(|&max| id > max);
        if above {
            self.next = Some(id);
        }
        above
    }

    /// Number of live inodes (the root included).
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Always false: the root exists.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Ids of all live inodes in ascending order.
    #[must_use]
    pub fn ids(&self) -> Vec<InodeId> {
        self.nodes.keys().copied().collect()
    }

    /// Attributes of every live inode in ascending id order (for state comparison).
    #[must_use]
    pub fn all_attrs(&self) -> Vec<Attr> {
        self.nodes.iter().map(|(&id, n)| n.attr(id)).collect()
    }

    /// Bytes of a regular file (for state comparison).
    #[must_use]
    pub fn file_bytes(&self, id: InodeId) -> Option<&[u8]> {
        match &self.nodes.get(&id)?.body {
            Body::File(b) => Some(b),
            Body::Dir(_) => None,
        }
    }

    /// Entries of a directory in name byte order (for state comparison).
    #[must_use]
    pub fn dir_entries(&self, id: InodeId) -> Option<Vec<(Vec<u8>, InodeId)>> {
        match &self.nodes.get(&id)?.body {
            Body::Dir(c) => Some(c.iter().map(|(n, &i)| (n.clone(), i)).collect()),
            Body::File(_) => None,
        }
    }

    fn node(&self, id: InodeId) -> MResult<&Node> {
        self.nodes.get(&id).ok_or(ErrorKind::Stale)
    }

    /// An inode the structure itself says exists: absence is an internal inconsistency.
    fn inner(&self, id: InodeId) -> MResult<&Node> {
        self.nodes.get(&id).ok_or(ErrorKind::Corrupt)
    }

    fn inner_mut(&mut self, id: InodeId) -> MResult<&mut Node> {
        self.nodes.get_mut(&id).ok_or(ErrorKind::Corrupt)
    }

    /// Children of a directory given by a client id: `Stale` or `NotADirectory`.
    fn dir_children(&self, id: InodeId) -> MResult<&BTreeMap<Vec<u8>, InodeId>> {
        match &self.node(id)?.body {
            Body::Dir(c) => Ok(c),
            Body::File(_) => Err(ErrorKind::NotADirectory),
        }
    }

    fn children_mut(&mut self, id: InodeId) -> MResult<&mut BTreeMap<Vec<u8>, InodeId>> {
        match &mut self.inner_mut(id)?.body {
            Body::Dir(c) => Ok(c),
            Body::File(_) => Err(ErrorKind::Corrupt),
        }
    }

    /// Directory effect of §7.3: mtime = ctime = now, change + 1, size and nlink deltas.
    fn touch_dir(
        &mut self,
        id: InodeId,
        now: Timestamp,
        size_delta: i64,
        nlink_delta: i32,
    ) -> MResult<()> {
        let n = self.inner_mut(id)?;
        n.mtime = now;
        n.ctime = now;
        n.bump();
        n.size = n.size.saturating_add_signed(size_delta);
        n.nlink = n.nlink.saturating_add_signed(nlink_delta);
        Ok(())
    }

    /// `lookup(dir, name)`: `.` is the directory itself, `..` its parent (root's parent is root).
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `NotADirectory`, `InvalidArgument`, `NameTooLong`, `NotFound`.
    pub fn lookup(&self, dir: InodeId, name: &[u8]) -> MResult<Attr> {
        let children = self.dir_children(dir)?;
        let d = self.inner(dir)?;
        name_shape(name)?;
        if name == b"." {
            return Ok(d.attr(dir));
        }
        if name == b".." {
            let p = d.parent.ok_or(ErrorKind::Corrupt)?;
            return Ok(self.inner(p)?.attr(p));
        }
        let child = *children.get(name).ok_or(ErrorKind::NotFound)?;
        Ok(self.inner(child)?.attr(child))
    }

    /// `getattr(ino)`.
    ///
    /// # Errors
    ///
    /// `Stale` when the id does not exist.
    pub fn getattr(&self, ino: InodeId) -> MResult<Attr> {
        Ok(self.node(ino)?.attr(ino))
    }

    /// `create(dir, name, mode, uid, gid)`: a regular file.
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `NotADirectory`, name errors, `InvalidArgument` (mode), `AlreadyExists`,
    /// `NoSpace`.
    pub fn create(
        &mut self,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
        clock: &dyn Clock,
    ) -> MResult<Attr> {
        self.make(dir, name, mode, uid, gid, false, clock)
    }

    /// `mkdir(dir, name, mode, uid, gid)`.
    ///
    /// # Errors
    ///
    /// As [`Model::create`].
    pub fn mkdir(
        &mut self,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
        clock: &dyn Clock,
    ) -> MResult<Attr> {
        self.make(dir, name, mode, uid, gid, true, clock)
    }

    #[allow(clippy::too_many_arguments, reason = "shared body of create and mkdir")]
    fn make(
        &mut self,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
        is_dir: bool,
        clock: &dyn Clock,
    ) -> MResult<Attr> {
        let children = self.dir_children(dir)?;
        check_name(name, true)?;
        if mode > MAX_MODE {
            return Err(ErrorKind::InvalidArgument);
        }
        if children.contains_key(name) {
            return Err(ErrorKind::AlreadyExists);
        }
        let id = self.next.ok_or(ErrorKind::NoSpace)?;
        let now = clock.now();
        let node = Node {
            body: if is_dir {
                Body::Dir(BTreeMap::new())
            } else {
                Body::File(Vec::new())
            },
            mode,
            uid,
            gid,
            size: 0,
            nlink: if is_dir { 2 } else { 1 },
            change: 1,
            parent: if is_dir { Some(dir) } else { None },
            atime: now,
            mtime: now,
            ctime: now,
            btime: now,
        };
        let attr = node.attr(id);
        self.nodes.insert(id, node);
        self.next = id.checked_next();
        self.children_mut(dir)?.insert(name.to_vec(), id);
        self.touch_dir(dir, now, 1, i32::from(is_dir))?;
        Ok(attr)
    }

    /// `read(ino, offset, len)`; reading at or past the end returns no bytes.
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `IsADirectory`, `InvalidArgument`.
    pub fn read(&self, ino: InodeId, offset: u64, len: u32) -> MResult<Vec<u8>> {
        let bytes = match &self.node(ino)?.body {
            Body::File(b) => b,
            Body::Dir(_) => return Err(ErrorKind::IsADirectory),
        };
        if len > MAX_IO {
            return Err(ErrorKind::InvalidArgument);
        }
        let size = bytes.len();
        let Ok(start) = usize::try_from(offset) else {
            return Ok(Vec::new());
        };
        if start >= size {
            return Ok(Vec::new());
        }
        let want = usize::try_from(len).unwrap_or(usize::MAX);
        let end = start.saturating_add(want).min(size);
        Ok(bytes
            .get(start..end)
            .map(<[u8]>::to_vec)
            .unwrap_or_default())
    }

    /// `write(ino, offset, data, class)`; returns the number of bytes written. A write of zero
    /// bytes changes nothing (no record, §6). A hole before `offset` reads as zeros.
    ///
    /// # Errors
    ///
    /// §7.2: `Unsupported`, `Stale`, `IsADirectory`, `InvalidArgument`; `NoSpace` beyond
    /// [`MAX_MATERIALIZED`] (model limit).
    pub fn write(
        &mut self,
        ino: InodeId,
        offset: u64,
        data: &[u8],
        class: Durability,
        clock: &dyn Clock,
    ) -> MResult<u32> {
        if !matches!(class, Durability::Volatile | Durability::LocalDurable) {
            return Err(ErrorKind::Unsupported);
        }
        if self.node(ino)?.is_dir() {
            return Err(ErrorKind::IsADirectory);
        }
        let len = u64::try_from(data.len()).map_err(|_| ErrorKind::InvalidArgument)?;
        if len > u64::from(MAX_IO) {
            return Err(ErrorKind::InvalidArgument);
        }
        let end = match offset.checked_add(len) {
            Some(e) if e <= MAX_FILE_SIZE => e,
            _ => return Err(ErrorKind::InvalidArgument),
        };
        let written = u32::try_from(len).map_err(|_| ErrorKind::InvalidArgument)?;
        if len == 0 {
            return Ok(written);
        }
        if end > MAX_MATERIALIZED {
            self.limit_hits += 1;
            return Err(ErrorKind::NoSpace);
        }
        let start = usize::try_from(offset).map_err(|_| ErrorKind::NoSpace)?;
        let end = usize::try_from(end).map_err(|_| ErrorKind::NoSpace)?;
        let now = clock.now();
        let node = self.inner_mut(ino)?;
        let Body::File(bytes) = &mut node.body else {
            return Err(ErrorKind::Corrupt);
        };
        if bytes.len() < end {
            bytes.resize(end, 0);
        }
        bytes
            .get_mut(start..end)
            .ok_or(ErrorKind::Corrupt)?
            .copy_from_slice(data);
        node.size = u64::try_from(bytes.len()).map_err(|_| ErrorKind::Corrupt)?;
        node.mtime = now;
        node.ctime = now;
        node.bump();
        Ok(written)
    }

    /// `setattr(ino, set)`. A call that sets no field changes nothing (no record, §6). Otherwise
    /// ctime = now and change + 1; a size that differs from the current one also sets mtime = now
    /// unless `set.mtime` is given.
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `InvalidArgument`, `IsADirectory`; `NoSpace` beyond [`MAX_MATERIALIZED`]
    /// (model limit).
    pub fn setattr(&mut self, ino: InodeId, set: SetAttr, clock: &dyn Clock) -> MResult<Attr> {
        let node = self.node(ino)?;
        if set.mode.is_some_and(|m| m > MAX_MODE) {
            return Err(ErrorKind::InvalidArgument);
        }
        if let Some(size) = set.size {
            if node.is_dir() {
                return Err(ErrorKind::IsADirectory);
            }
            if size > MAX_FILE_SIZE {
                return Err(ErrorKind::InvalidArgument);
            }
        }
        if set == SetAttr::default() {
            return Ok(node.attr(ino));
        }
        let size_changed = set.size.is_some_and(|s| s != node.size);
        let new_len = match set.size {
            Some(s) if s > MAX_MATERIALIZED => {
                self.limit_hits += 1;
                return Err(ErrorKind::NoSpace);
            }
            Some(s) => Some(usize::try_from(s).map_err(|_| ErrorKind::NoSpace)?),
            None => None,
        };
        let now = clock.now();
        let node = self.inner_mut(ino)?;
        if let (Some(len), Body::File(bytes)) = (new_len, &mut node.body) {
            bytes.resize(len, 0);
            node.size = u64::try_from(len).map_err(|_| ErrorKind::Corrupt)?;
        }
        if let Some(m) = set.mode {
            node.mode = m;
        }
        if let Some(t) = set.atime {
            node.atime = t;
        }
        match set.mtime {
            Some(t) => node.mtime = t,
            None if size_changed => node.mtime = now,
            None => {}
        }
        node.ctime = now;
        node.bump();
        Ok(node.attr(ino))
    }

    /// `unlink(dir, name)`: removes a regular file.
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `NotADirectory`, name errors, `NotFound`, `IsADirectory`.
    pub fn unlink(&mut self, dir: InodeId, name: &[u8], clock: &dyn Clock) -> MResult<()> {
        self.remove_entry(dir, name, false, clock)
    }

    /// `rmdir(dir, name)`: removes an empty directory.
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `NotADirectory`, name errors, `NotFound`, `NotADirectory` (target),
    /// `DirectoryNotEmpty`.
    pub fn rmdir(&mut self, dir: InodeId, name: &[u8], clock: &dyn Clock) -> MResult<()> {
        self.remove_entry(dir, name, true, clock)
    }

    fn remove_entry(
        &mut self,
        dir: InodeId,
        name: &[u8],
        want_dir: bool,
        clock: &dyn Clock,
    ) -> MResult<()> {
        let children = self.dir_children(dir)?;
        check_name(name, false)?;
        let victim = *children.get(name).ok_or(ErrorKind::NotFound)?;
        match (&self.inner(victim)?.body, want_dir) {
            (Body::Dir(_), false) => return Err(ErrorKind::IsADirectory),
            (Body::File(_), true) => return Err(ErrorKind::NotADirectory),
            (Body::Dir(c), true) if !c.is_empty() => return Err(ErrorKind::DirectoryNotEmpty),
            _ => {}
        }
        let now = clock.now();
        self.children_mut(dir)?.remove(name);
        self.nodes.remove(&victim);
        self.touch_dir(dir, now, -1, if want_dir { -1 } else { 0 })
    }

    /// Descendant check of §7.2: is `ddir` the directory `moved` or below it?
    fn check_not_inside(&self, moved: InodeId, ddir: InodeId) -> MResult<()> {
        let mut cur = ddir;
        let mut steps = 0u32;
        loop {
            if cur == moved {
                return Err(ErrorKind::InvalidArgument);
            }
            if cur == InodeId::ROOT {
                return Ok(());
            }
            steps += 1;
            if steps > MAX_PARENT_STEPS {
                return Err(ErrorKind::Corrupt);
            }
            cur = self.inner(cur)?.parent.ok_or(ErrorKind::Corrupt)?;
        }
    }

    /// `rename(sdir, sname, ddir, dname)`: moves an entry, replacing a file or an empty
    /// directory of the same kind. Same directory and same name is a no-op.
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `NotADirectory`, name errors, `NotFound`, `InvalidArgument` (into itself or
    /// a descendant), `IsADirectory`, `NotADirectory`, `DirectoryNotEmpty`.
    pub fn rename(
        &mut self,
        sdir: InodeId,
        sname: &[u8],
        ddir: InodeId,
        dname: &[u8],
        clock: &dyn Clock,
    ) -> MResult<()> {
        let src_children = self.dir_children(sdir)?;
        let dst_children = self.dir_children(ddir)?;
        check_name(sname, false)?;
        check_name(dname, true)?;
        let moved = *src_children.get(sname).ok_or(ErrorKind::NotFound)?;
        if sdir == ddir && sname == dname {
            return Ok(());
        }
        let moved_is_dir = self.inner(moved)?.is_dir();
        if moved_is_dir {
            self.check_not_inside(moved, ddir)?;
        }
        let replaced = dst_children.get(dname).copied();
        let replaced_is_dir = match replaced {
            Some(r) => Some(self.inner(r)?.is_dir()),
            None => None,
        };
        match (moved_is_dir, replaced_is_dir) {
            (false, Some(true)) => return Err(ErrorKind::IsADirectory),
            (true, Some(false)) => return Err(ErrorKind::NotADirectory),
            (true, Some(true)) => {
                let r = replaced.ok_or(ErrorKind::Corrupt)?;
                if !self.children_mut(r)?.is_empty() {
                    return Err(ErrorKind::DirectoryNotEmpty);
                }
            }
            _ => {}
        }
        let now = clock.now();
        self.children_mut(sdir)?.remove(sname);
        if let Some(r) = replaced {
            self.nodes.remove(&r);
        }
        self.children_mut(ddir)?.insert(dname.to_vec(), moved);
        {
            let m = self.inner_mut(moved)?;
            m.ctime = now;
            m.bump();
            if moved_is_dir {
                m.parent = Some(ddir);
            }
        }
        let cross_dir = moved_is_dir && sdir != ddir;
        let src_nlink = -i32::from(cross_dir);
        let dst_nlink = i32::from(cross_dir) - i32::from(replaced_is_dir == Some(true));
        let dst_size = i64::from(replaced.is_none());
        if sdir == ddir {
            self.touch_dir(sdir, now, dst_size - 1, src_nlink + dst_nlink)
        } else {
            self.touch_dir(sdir, now, -1, src_nlink)?;
            self.touch_dir(ddir, now, dst_size, dst_nlink)
        }
    }

    /// `readdir(dir, after, limit)`: up to `limit` entries with a name strictly after `after`,
    /// in byte order. `next` is the last name when `limit` entries were returned.
    ///
    /// # Errors
    ///
    /// §7.2: `Stale`, `NotADirectory`, `InvalidArgument` (limit or cursor).
    pub fn readdir(&self, dir: InodeId, after: Option<&[u8]>, limit: u32) -> MResult<DirPage> {
        let children = self.dir_children(dir)?;
        if limit == 0 || limit > MAX_READDIR {
            return Err(ErrorKind::InvalidArgument);
        }
        if let Some(c) = after {
            check_name(c, false).map_err(|_| ErrorKind::InvalidArgument)?;
        }
        let start = after.map_or(Bound::Unbounded, Bound::Excluded);
        let take = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut entries = Vec::new();
        for (name, &ino) in children
            .range::<[u8], _>((start, Bound::Unbounded))
            .take(take)
        {
            entries.push(DirEntry {
                name: name.clone(),
                ino,
                file_type: self.inner(ino)?.file_type(),
            });
        }
        let next = if entries.len() == take {
            entries.last().map(|e| e.name.clone())
        } else {
            None
        };
        Ok(DirPage { entries, next })
    }

    /// `sync()`: every earlier operation is durable. The model has nothing to flush.
    ///
    /// # Errors
    ///
    /// Never fails (the model has no failure state).
    pub fn sync(&self) -> MResult<()> {
        Ok(())
    }

    /// Structural self-check used by the tests and available to the property harness.
    ///
    /// Checks: the root; parent links; `nlink` of every directory = 2 + its subdirectories; file
    /// `nlink` 1; directory size = number of entries; file size = byte count; every inode named
    /// by exactly one entry (no orphans, no hard links); every inode reachable from the root;
    /// every id below the next id to hand out.
    ///
    /// # Errors
    ///
    /// A description of the first violation found.
    pub fn check_invariants(&self) -> Result<(), String> {
        let root = self.nodes.get(&InodeId::ROOT).ok_or("root is missing")?;
        if root.parent != Some(InodeId::ROOT) || !root.is_dir() {
            return Err("root is not a directory under itself".into());
        }
        let mut referenced: BTreeMap<InodeId, u32> = BTreeMap::new();
        for (&id, n) in &self.nodes {
            if n.change == 0 {
                return Err(format!("{id}: change counter is 0"));
            }
            if n.mode > MAX_MODE {
                return Err(format!("{id}: mode above 0o7777"));
            }
            if n.btime > n.ctime {
                return Err(format!("{id}: btime is after ctime"));
            }
            if self.next.is_some_and(|nx| id >= nx) {
                return Err(format!("{id}: id is not below the next id"));
            }
            match &n.body {
                Body::File(bytes) => {
                    if n.parent.is_some() || n.nlink != 1 {
                        return Err(format!("{id}: file with a parent link or nlink != 1"));
                    }
                    if u64::try_from(bytes.len()).ok() != Some(n.size) {
                        return Err(format!("{id}: file size differs from its byte count"));
                    }
                }
                Body::Dir(children) => {
                    if u64::try_from(children.len()).ok() != Some(n.size) {
                        return Err(format!("{id}: directory size differs from entry count"));
                    }
                    let mut subdirs = 0u32;
                    for (name, &child) in children {
                        let c = self
                            .nodes
                            .get(&child)
                            .ok_or_else(|| format!("{id}: entry names missing inode {child}"))?;
                        if name_shape(name).is_err() || name == b"." || name == b".." {
                            return Err(format!("{id}: invalid entry name"));
                        }
                        if c.is_dir() {
                            subdirs += 1;
                            if c.parent != Some(id) {
                                return Err(format!("{child}: parent link is not {id}"));
                            }
                        }
                        let count = referenced.entry(child).or_insert(0);
                        *count += 1;
                    }
                    if n.nlink != 2 + subdirs {
                        return Err(format!("{id}: nlink {} != 2 + {subdirs}", n.nlink));
                    }
                }
            }
        }
        for &id in self.nodes.keys() {
            let refs = referenced.get(&id).copied().unwrap_or(0);
            let want = u32::from(id != InodeId::ROOT);
            if refs != want {
                return Err(format!("{id}: named by {refs} entries, expected {want}"));
            }
        }
        let mut seen: BTreeSet<InodeId> = BTreeSet::new();
        let mut stack = vec![InodeId::ROOT];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(Node {
                body: Body::Dir(children),
                ..
            }) = self.nodes.get(&id)
            {
                stack.extend(children.values().copied());
            }
        }
        if seen.len() != self.nodes.len() {
            return Err("some inodes are not reachable from the root".into());
        }
        Ok(())
    }
}
