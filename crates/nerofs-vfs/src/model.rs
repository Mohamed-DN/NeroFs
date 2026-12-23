// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Reference model of the VFS (WP-1.5 §8.2, R-1.5-13; `plan/mini-beta/WP-MB3.md` R-MB3-18).
//!
//! A plain in-memory tree: `BTreeMap<InodeId, Node>`, file bytes as `Vec<u8>`, symlink targets as
//! `Vec<u8>`, directory children as `BTreeMap<Vec<u8>, Ent>` (inode and readdir cookie). It
//! implements the operations of WP-1.5 §1 and WP-MB3 §2 with the name rules of §7.1, the errors
//! and precedence of §7.2 and R-MB3-9, the attribute effects of §7.3 and R-MB3-11, and nothing
//! else. It shares only the core types (`Principal`, `AccessMask`, ids, time, error kinds) with
//! production code (no schema, record, overlay or validator code), so one bug cannot hide in
//! both.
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
//! [`Outcome::ModelLimit`] and [`Model::model_limit_hits`] counts it. [`generate_call`] never
//! produces one.
//!
//! The module is compiled for tests and under the `test-util` feature only.

use std::collections::{BTreeMap, BTreeSet};

use nerofs_core::durability::Durability;
use nerofs_core::error::ErrorKind;
use nerofs_core::id::{Generation, InodeId};
use nerofs_core::principal::{AccessMask, Principal};
use nerofs_core::time::{Clock, Timestamp};

mod opgen;
#[cfg(test)]
mod tests;

pub use opgen::{Call, Op, Outcome, apply, generate_call, principal_pool};

/// Largest `read` or `write` length of one call (8 MiB).
pub const MAX_IO: u32 = 8 * 1024 * 1024;
/// Largest file size (2^63 - 1).
pub const MAX_FILE_SIZE: u64 = u64::MAX >> 1;
/// Largest number of entries one `readdir` call may return.
pub const MAX_READDIR: u32 = 1024;
/// Longest name in bytes.
pub const MAX_NAME_LEN: usize = 255;
/// Longest symlink target in bytes.
pub const MAX_TARGET_LEN: usize = 4096;
/// Largest permission-bits value (`0o7777`).
pub const MAX_MODE: u32 = 0o7777;
/// Largest link count of a file.
pub const LINK_MAX: u32 = 65_000;
/// Parent-link steps allowed by the descendant check before the tree counts as corrupt.
pub const MAX_PARENT_STEPS: u32 = 2048;
/// Largest file the model materialises in memory (a model limit, not a VFS limit).
pub const MAX_MATERIALIZED: u64 = 256 * 1024 * 1024;

const R: u32 = 4;
const W: u32 = 2;
const X: u32 = 1;
const STICKY: u32 = 0o1000;
const SETID: u32 = 0o6000;
const SETGID: u32 = 0o2000;
/// Group execute bit.
const GROUP_X: u32 = 0o010;
const SETUID: u32 = 0o4000;

/// Result of a model operation: the error is the protocol-neutral kind of the brief.
pub type MResult<T> = Result<T, ErrorKind>;

/// Type of an inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// Regular file.
    Regular,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
}

/// Attributes of an inode as the operations return them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    /// Inode id.
    pub ino: InodeId,
    /// Regular file, directory or symlink.
    pub file_type: FileType,
    /// Permission bits (at most `0o7777`).
    pub mode: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// File: bytes; directory: number of entries; symlink: target length.
    pub size: u64,
    /// File and symlink: number of names; directory: 2 + number of subdirectories.
    pub nlink: u32,
    /// Always the initial generation (ids are never reused).
    pub generation: Generation,
    /// Per-inode change counter, 1 at creation, +1 on every change of this inode.
    pub change: u64,
    /// Directory: parent id (the root's parent is the root); file and symlink: `None`.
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

/// A time `setattr` is asked to set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetTime {
    /// The clock, read once for the operation.
    Now,
    /// An explicit time.
    At(Timestamp),
}

/// Fields `setattr` may set; `None` leaves a field alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SetAttr {
    /// New size (truncate or extend with zeros); files only.
    pub size: Option<u64>,
    /// New permission bits (at most `0o7777`).
    pub mode: Option<u32>,
    /// New owner.
    pub uid: Option<u32>,
    /// New group.
    pub gid: Option<u32>,
    /// New access time.
    pub atime: Option<SetTime>,
    /// New modification time.
    pub mtime: Option<SetTime>,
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
    /// The cookie of the entry.
    pub cookie: u64,
}

/// One page of `readdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirPage {
    /// Entries in cookie order.
    pub entries: Vec<DirEntry>,
    /// Nothing follows the last entry.
    pub eof: bool,
    /// The verifier of the directory.
    pub verifier: u64,
}

/// A directory entry: the inode and the cookie it was given when the entry was added.
#[derive(Debug, Clone, Copy)]
struct Ent {
    ino: InodeId,
    cookie: u64,
}

#[derive(Debug, Clone)]
enum Body {
    File(Vec<u8>),
    Dir(BTreeMap<Vec<u8>, Ent>),
    Link(Vec<u8>),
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
    verifier: Option<[u8; 8]>,
}

impl Node {
    fn is_dir(&self) -> bool {
        matches!(self.body, Body::Dir(_))
    }

    fn file_type(&self) -> FileType {
        match self.body {
            Body::File(_) => FileType::Regular,
            Body::Dir(_) => FileType::Directory,
            Body::Link(_) => FileType::Symlink,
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

    /// The permission bits of the class `p` belongs to.
    fn class_bits(&self, p: &Principal) -> u32 {
        if p.uid() == self.uid {
            (self.mode >> 6) & 7
        } else if p.in_group(self.gid) {
            (self.mode >> 3) & 7
        } else {
            self.mode & 7
        }
    }

    /// Whether `p` holds all of `want` on this inode.
    fn allows(&self, p: &Principal, want: u32) -> bool {
        if p.is_root() {
            return want & X == 0 || self.is_dir() || self.mode & 0o111 != 0;
        }
        self.class_bits(p) & want == want
    }

    fn need(&self, p: &Principal, want: u32) -> MResult<()> {
        if self.allows(p, want) {
            Ok(())
        } else {
            Err(ErrorKind::PermissionDenied)
        }
    }

    fn owner_or_root(&self, p: &Principal) -> bool {
        p.is_root() || p.uid() == self.uid
    }
}

/// The verifier of a directory: FNV-1a (64 bit) over its id and birth time (R-MB3-4).
fn verifier_of(ino: InodeId, btime: Timestamp) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    };
    feed(&ino.get().to_be_bytes());
    feed(&btime.secs().to_be_bytes());
    feed(&btime.subsec_nanos().to_be_bytes());
    // Never 0, which a client sends when it holds no verifier (M-4).
    h.max(1)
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

/// What `make` creates.
#[derive(Debug, Clone, Copy)]
enum Make<'a> {
    File {
        mode: u32,
        verifier: Option<[u8; 8]>,
    },
    Dir {
        mode: u32,
    },
    Symlink(&'a [u8]),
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
            verifier: None,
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

    /// Test hook: pretend `ino` has `nlink` names (to reach [`LINK_MAX`] without 65 000 links).
    /// The structural check then fails; use it only for the `TooManyLinks` rule.
    pub fn force_nlink(&mut self, ino: InodeId, nlink: u32) {
        if let Some(n) = self.nodes.get_mut(&ino) {
            n.nlink = nlink;
        }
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
            Body::Dir(_) | Body::Link(_) => None,
        }
    }

    /// Target of a symlink (for state comparison).
    #[must_use]
    pub fn link_target(&self, id: InodeId) -> Option<&[u8]> {
        match &self.nodes.get(&id)?.body {
            Body::Link(t) => Some(t),
            Body::Dir(_) | Body::File(_) => None,
        }
    }

    /// Entries of a directory in name byte order (for state comparison).
    #[must_use]
    pub fn dir_entries(&self, id: InodeId) -> Option<Vec<(Vec<u8>, InodeId)>> {
        match &self.nodes.get(&id)?.body {
            Body::Dir(c) => Some(c.iter().map(|(n, e)| (n.clone(), e.ino)).collect()),
            Body::File(_) | Body::Link(_) => None,
        }
    }

    /// Cookies of a directory's entries in name byte order (for state comparison).
    #[must_use]
    pub fn dir_cookies(&self, id: InodeId) -> Option<Vec<(Vec<u8>, u64)>> {
        match &self.nodes.get(&id)?.body {
            Body::Dir(c) => Some(c.iter().map(|(n, e)| (n.clone(), e.cookie)).collect()),
            Body::File(_) | Body::Link(_) => None,
        }
    }

    /// The exclusive-create verifier of a file, if it has one (for state comparison).
    #[must_use]
    pub fn create_verifier(&self, id: InodeId) -> Option<[u8; 8]> {
        self.nodes.get(&id)?.verifier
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
    fn dir_children(&self, id: InodeId) -> MResult<&BTreeMap<Vec<u8>, Ent>> {
        match &self.node(id)?.body {
            Body::Dir(c) => Ok(c),
            Body::File(_) | Body::Link(_) => Err(ErrorKind::NotADirectory),
        }
    }

    fn children_mut(&mut self, id: InodeId) -> MResult<&mut BTreeMap<Vec<u8>, Ent>> {
        match &mut self.inner_mut(id)?.body {
            Body::Dir(c) => Ok(c),
            Body::File(_) | Body::Link(_) => Err(ErrorKind::Corrupt),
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

    /// The cookie the next entry added to `dir` gets: its change counter plus one (called after
    /// the directory was touched).
    fn cookie_after_touch(&self, dir: InodeId) -> MResult<u64> {
        Ok(self.inner(dir)?.change.saturating_add(1))
    }

    /// One name of `victim` goes: the inode stays with one link less, or is removed.
    fn drop_name(&mut self, victim: InodeId, now: Timestamp) -> MResult<()> {
        let n = self.inner_mut(victim)?;
        if !n.is_dir() && n.nlink > 1 {
            n.nlink -= 1;
            n.ctime = now;
            n.bump();
        } else {
            self.nodes.remove(&victim);
        }
        Ok(())
    }

    /// `lookup(p, dir, name)`: `.` is the directory itself, `..` its parent (root's parent is
    /// root); a symlink is returned as itself.
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `Stale`, `NotADirectory`, `PermissionDenied`, `InvalidArgument`,
    /// `NameTooLong`, `NotFound`.
    pub fn lookup(&self, p: &Principal, dir: InodeId, name: &[u8]) -> MResult<Attr> {
        let children = self.dir_children(dir)?;
        let d = self.inner(dir)?;
        d.need(p, X)?;
        name_shape(name)?;
        if name == b"." {
            return Ok(d.attr(dir));
        }
        if name == b".." {
            let parent = d.parent.ok_or(ErrorKind::Corrupt)?;
            return Ok(self.inner(parent)?.attr(parent));
        }
        let child = children.get(name).ok_or(ErrorKind::NotFound)?.ino;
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

    /// `access(p, ino, requested)`.
    ///
    /// # Errors
    ///
    /// `Stale` when the id does not exist.
    pub fn access(
        &self,
        p: &Principal,
        ino: InodeId,
        requested: AccessMask,
    ) -> MResult<AccessMask> {
        let n = self.node(ino)?;
        let mut granted = 0u32;
        let mut give = |cond: bool, mask: AccessMask| {
            if cond {
                granted |= mask.bits();
            }
        };
        match n.body {
            Body::File(_) => {
                give(n.allows(p, R), AccessMask::READ);
                give(n.allows(p, W), AccessMask::MODIFY);
                give(n.allows(p, W), AccessMask::EXTEND);
                give(n.allows(p, X), AccessMask::EXECUTE);
            }
            Body::Dir(_) => {
                give(n.allows(p, R), AccessMask::READ);
                give(n.allows(p, X), AccessMask::LOOKUP);
                give(n.allows(p, W | X), AccessMask::MODIFY);
                give(n.allows(p, W | X), AccessMask::EXTEND);
                give(n.allows(p, W | X), AccessMask::DELETE);
            }
            Body::Link(_) => give(n.allows(p, R), AccessMask::READ),
        }
        Ok(AccessMask::from_bits(granted & requested.bits()))
    }

    /// `create(p, dir, name, mode)`: a regular file owned by the caller.
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `Stale`, `NotADirectory`, `PermissionDenied`, name errors,
    /// `InvalidArgument` (mode), `AlreadyExists`, `PermissionDenied` (w+x), `NoSpace`.
    pub fn create(
        &mut self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        clock: &dyn Clock,
    ) -> MResult<Attr> {
        Ok(self
            .make(
                p,
                dir,
                name,
                Make::File {
                    mode,
                    verifier: None,
                },
                clock,
            )?
            .0)
    }

    /// `mkdir(p, dir, name, mode)`.
    ///
    /// # Errors
    ///
    /// As [`Model::create`].
    pub fn mkdir(
        &mut self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        clock: &dyn Clock,
    ) -> MResult<Attr> {
        Ok(self.make(p, dir, name, Make::Dir { mode }, clock)?.0)
    }

    /// `create_exclusive(p, dir, name, mode, verifier)`: `(attr, created)`.
    ///
    /// # Errors
    ///
    /// As [`Model::create`]; `AlreadyExists` for any other existing entry.
    pub fn create_exclusive(
        &mut self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        verifier: [u8; 8],
        clock: &dyn Clock,
    ) -> MResult<(Attr, bool)> {
        self.make(
            p,
            dir,
            name,
            Make::File {
                mode,
                verifier: Some(verifier),
            },
            clock,
        )
    }

    /// `symlink(p, dir, name, target)`.
    ///
    /// # Errors
    ///
    /// As [`Model::create`]; `InvalidArgument` for an empty target or one with NUL,
    /// `NameTooLong` above 4 096 bytes.
    pub fn symlink(
        &mut self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        target: &[u8],
        clock: &dyn Clock,
    ) -> MResult<Attr> {
        Ok(self.make(p, dir, name, Make::Symlink(target), clock)?.0)
    }

    /// `readlink(ino)`.
    ///
    /// # Errors
    ///
    /// `Stale`, `InvalidArgument` for something that is not a symlink.
    pub fn readlink(&self, ino: InodeId) -> MResult<Vec<u8>> {
        match &self.node(ino)?.body {
            Body::Link(t) => Ok(t.clone()),
            Body::File(_) | Body::Dir(_) => Err(ErrorKind::InvalidArgument),
        }
    }

    fn make(
        &mut self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        what: Make<'_>,
        clock: &dyn Clock,
    ) -> MResult<(Attr, bool)> {
        let children = self.dir_children(dir)?;
        self.inner(dir)?.need(p, X)?;
        check_name(name, true)?;
        match what {
            Make::File { mode, .. } | Make::Dir { mode } => {
                if mode > MAX_MODE {
                    return Err(ErrorKind::InvalidArgument);
                }
            }
            Make::Symlink(target) => {
                if target.is_empty() {
                    return Err(ErrorKind::InvalidArgument);
                }
                if target.len() > MAX_TARGET_LEN {
                    return Err(ErrorKind::NameTooLong);
                }
                if target.contains(&0) {
                    return Err(ErrorKind::InvalidArgument);
                }
            }
        }
        if let Some(existing) = children.get(name) {
            if let Make::File {
                verifier: Some(v), ..
            } = what
            {
                let e = self.inner(existing.ino)?;
                if matches!(e.body, Body::File(_)) && e.verifier == Some(v) {
                    return Ok((e.attr(existing.ino), false));
                }
            }
            return Err(ErrorKind::AlreadyExists);
        }
        self.inner(dir)?.need(p, W | X)?;
        if matches!(what, Make::Dir { .. }) && self.inner(dir)?.nlink >= LINK_MAX {
            return Err(ErrorKind::TooManyLinks);
        }
        let id = self.next.ok_or(ErrorKind::NoSpace)?;
        let now = clock.now();
        let is_dir = matches!(what, Make::Dir { .. });
        let (body, mode, size, verifier) = match what {
            Make::File { mode, verifier } => (Body::File(Vec::new()), mode, 0, verifier),
            Make::Dir { mode } => (Body::Dir(BTreeMap::new()), mode, 0, None),
            Make::Symlink(t) => (
                Body::Link(t.to_vec()),
                0o777,
                u64::try_from(t.len()).map_err(|_| ErrorKind::Corrupt)?,
                None,
            ),
        };
        // R-MB3-31: a set-group-ID directory gives its group to what is created in it, and the bit
        // to a subdirectory; a caller outside that group cannot make a set-group-ID program.
        let (mut mode, mut gid) = (mode, p.gid());
        let parent = self.inner(dir)?;
        if parent.mode & SETGID != 0 {
            gid = parent.gid;
            if is_dir {
                mode |= SETGID;
            } else if mode & GROUP_X != 0 && p.uid() != 0 && !p.in_group(gid) {
                mode &= !SETGID;
            }
        }
        let node = Node {
            body,
            mode,
            uid: p.uid(),
            gid,
            size,
            nlink: if is_dir { 2 } else { 1 },
            change: 1,
            parent: if is_dir { Some(dir) } else { None },
            atime: now,
            mtime: now,
            ctime: now,
            btime: now,
            verifier,
        };
        let attr = node.attr(id);
        self.nodes.insert(id, node);
        self.next = id.checked_next();
        self.touch_dir(dir, now, 1, i32::from(is_dir))?;
        let cookie = self.cookie_after_touch(dir)?;
        self.children_mut(dir)?
            .insert(name.to_vec(), Ent { ino: id, cookie });
        Ok((attr, true))
    }

    /// `link(p, ino, dir, name)`: a new name for a file or symlink.
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `Stale` (directory, then inode), `NotADirectory`, `PermissionDenied`, name
    /// errors, `AlreadyExists`, `PermissionDenied` (w+x), `IsADirectory`, `TooManyLinks`.
    pub fn link(
        &mut self,
        p: &Principal,
        ino: InodeId,
        dir: InodeId,
        name: &[u8],
        clock: &dyn Clock,
    ) -> MResult<Attr> {
        let children = self.dir_children(dir)?;
        let target = self.node(ino)?;
        self.inner(dir)?.need(p, X)?;
        check_name(name, true)?;
        if children.contains_key(name) {
            return Err(ErrorKind::AlreadyExists);
        }
        self.inner(dir)?.need(p, W | X)?;
        if target.is_dir() {
            return Err(ErrorKind::IsADirectory);
        }
        if target.nlink >= LINK_MAX {
            return Err(ErrorKind::TooManyLinks);
        }
        let now = clock.now();
        {
            let t = self.inner_mut(ino)?;
            t.nlink += 1;
            t.ctime = now;
            t.bump();
        }
        self.touch_dir(dir, now, 1, 0)?;
        let cookie = self.cookie_after_touch(dir)?;
        self.children_mut(dir)?
            .insert(name.to_vec(), Ent { ino, cookie });
        Ok(self.inner(ino)?.attr(ino))
    }

    /// `read(p, ino, offset, len)`; reading at or past the end returns no bytes.
    ///
    /// # Errors
    ///
    /// `Stale`, `IsADirectory`, `InvalidArgument` (symlink, length), `PermissionDenied`.
    pub fn read(&self, p: &Principal, ino: InodeId, offset: u64, len: u32) -> MResult<Vec<u8>> {
        let n = self.node(ino)?;
        let bytes = match &n.body {
            Body::File(b) => b,
            Body::Dir(_) => return Err(ErrorKind::IsADirectory),
            Body::Link(_) => return Err(ErrorKind::InvalidArgument),
        };
        n.need(p, R)?;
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

    /// `write(p, ino, offset, data, class)`; returns the number of bytes written. A write of zero
    /// bytes changes nothing (no record, §6). A hole before `offset` reads as zeros. A caller
    /// other than uid 0 clears the set-id bits.
    ///
    /// # Errors
    ///
    /// `Unsupported`, `Stale`, `IsADirectory`, `InvalidArgument`, `PermissionDenied`,
    /// `FileTooLarge`; `NoSpace` beyond [`MAX_MATERIALIZED`] (model limit).
    pub fn write(
        &mut self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        data: &[u8],
        class: Durability,
        clock: &dyn Clock,
    ) -> MResult<u32> {
        if !matches!(class, Durability::Volatile | Durability::LocalDurable) {
            return Err(ErrorKind::Unsupported);
        }
        let n = self.node(ino)?;
        match n.body {
            Body::Dir(_) => return Err(ErrorKind::IsADirectory),
            Body::Link(_) => return Err(ErrorKind::InvalidArgument),
            Body::File(_) => {}
        }
        n.need(p, W)?;
        let len = u64::try_from(data.len()).map_err(|_| ErrorKind::InvalidArgument)?;
        if len > u64::from(MAX_IO) {
            return Err(ErrorKind::InvalidArgument);
        }
        let end = match offset.checked_add(len) {
            Some(e) if e <= MAX_FILE_SIZE => e,
            _ => return Err(ErrorKind::FileTooLarge),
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
        if !p.is_root() {
            node.mode &= !SETID;
        }
        node.bump();
        Ok(written)
    }

    /// `setattr(p, ino, set)`. A call that sets no field changes nothing (no record, §6).
    /// Otherwise ctime = now and change + 1; a size that differs from the current one also sets
    /// mtime = now unless `set.mtime` is given. Rights follow R-MB3-11.
    ///
    /// # Errors
    ///
    /// `Stale`, `InvalidArgument`, `IsADirectory`, `FileTooLarge`, `PermissionDenied`,
    /// `NotPermitted`; `NoSpace` beyond [`MAX_MATERIALIZED`] (model limit).
    pub fn setattr(
        &mut self,
        p: &Principal,
        ino: InodeId,
        set: SetAttr,
        clock: &dyn Clock,
    ) -> MResult<Attr> {
        let node = self.node(ino)?;
        if set.mode.is_some_and(|m| m > MAX_MODE) {
            return Err(ErrorKind::InvalidArgument);
        }
        if let Some(size) = set.size {
            match node.body {
                Body::Dir(_) => return Err(ErrorKind::IsADirectory),
                Body::Link(_) => return Err(ErrorKind::InvalidArgument),
                Body::File(_) => {}
            }
            if size > MAX_FILE_SIZE {
                return Err(ErrorKind::FileTooLarge);
            }
        }
        if set == SetAttr::default() {
            return Ok(node.attr(ino));
        }
        // Rights, in the order size, mode, owner, group, times.
        let owner = node.owner_or_root(p);
        let is_owner = p.uid() == node.uid;
        if set.size.is_some() {
            node.need(p, W)?;
        }
        if set.mode.is_some() && !owner {
            return Err(ErrorKind::NotPermitted);
        }
        if let Some(u) = set.uid
            && !(p.is_root() || (is_owner && u == node.uid))
        {
            return Err(ErrorKind::NotPermitted);
        }
        if let Some(g) = set.gid
            && !(p.is_root() || (is_owner && (g == node.gid || p.in_group(g))))
        {
            return Err(ErrorKind::NotPermitted);
        }
        for t in [set.atime, set.mtime].into_iter().flatten() {
            match t {
                SetTime::At(_) if !owner => return Err(ErrorKind::NotPermitted),
                SetTime::Now if !(owner || node.allows(p, W)) => {
                    return Err(ErrorKind::PermissionDenied);
                }
                SetTime::At(_) | SetTime::Now => {}
            }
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
        let at = |t: SetTime| match t {
            SetTime::Now => now,
            SetTime::At(t) => t,
        };
        let node = self.inner_mut(ino)?;
        let owner_changed = set.uid.is_some() || set.gid.is_some();
        if let (Some(len), Body::File(bytes)) = (new_len, &mut node.body) {
            bytes.resize(len, 0);
            node.size = u64::try_from(len).map_err(|_| ErrorKind::Corrupt)?;
        }
        if let Some(u) = set.uid {
            node.uid = u;
        }
        if let Some(g) = set.gid {
            node.gid = g;
        }
        if let Some(m) = set.mode {
            node.mode = m;
            if !p.is_root() && !p.in_group(node.gid) {
                node.mode &= !SETGID;
            }
        } else if !p.is_root() && matches!(node.body, Body::File(_)) && size_changed {
            node.mode &= !SETID;
        }
        if owner_changed && !matches!(node.body, Body::Dir(_)) {
            node.mode &= !SETUID;
            if node.mode & 0o010 != 0 {
                node.mode &= !SETGID;
            }
        }
        if let Some(t) = set.atime {
            node.atime = at(t);
        }
        match set.mtime {
            Some(t) => node.mtime = at(t),
            None if size_changed => node.mtime = now,
            None => {}
        }
        node.ctime = now;
        node.bump();
        Ok(node.attr(ino))
    }

    /// `unlink(p, dir, name)`: removes a name of a file or symlink.
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `Stale`, `NotADirectory`, `PermissionDenied`, name errors, `NotFound`,
    /// `PermissionDenied` (w+x), `NotPermitted` (sticky), `IsADirectory`.
    pub fn unlink(
        &mut self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        clock: &dyn Clock,
    ) -> MResult<()> {
        self.remove_entry(p, dir, name, false, clock)
    }

    /// `rmdir(p, dir, name)`: removes an empty directory.
    ///
    /// # Errors
    ///
    /// As [`Model::unlink`], with `NotADirectory` (target) and `DirectoryNotEmpty`.
    pub fn rmdir(
        &mut self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        clock: &dyn Clock,
    ) -> MResult<()> {
        self.remove_entry(p, dir, name, true, clock)
    }

    fn sticky_ok(p: &Principal, dir: &Node, entry: &Node) -> MResult<()> {
        if dir.mode & STICKY == 0 || p.is_root() || p.uid() == dir.uid || p.uid() == entry.uid {
            Ok(())
        } else {
            Err(ErrorKind::NotPermitted)
        }
    }

    fn remove_entry(
        &mut self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        want_dir: bool,
        clock: &dyn Clock,
    ) -> MResult<()> {
        let children = self.dir_children(dir)?;
        let d = self.inner(dir)?;
        d.need(p, X)?;
        check_name(name, false)?;
        let victim = children.get(name).ok_or(ErrorKind::NotFound)?.ino;
        d.need(p, W | X)?;
        let v = self.inner(victim)?;
        Self::sticky_ok(p, d, v)?;
        match (&v.body, want_dir) {
            (Body::Dir(_), false) => return Err(ErrorKind::IsADirectory),
            (Body::File(_) | Body::Link(_), true) => return Err(ErrorKind::NotADirectory),
            (Body::Dir(c), true) if !c.is_empty() => return Err(ErrorKind::DirectoryNotEmpty),
            _ => {}
        }
        let now = clock.now();
        self.children_mut(dir)?.remove(name);
        self.drop_name(victim, now)?;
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

    /// `rename(p, sdir, sname, ddir, dname)`: moves an entry, replacing a non-directory by a
    /// non-directory or an empty directory by a directory. The same name or two names of one
    /// inode is a no-op.
    ///
    /// # Errors
    ///
    /// R-MB3-9 order: `Stale`, `NotADirectory`, `PermissionDenied`, name errors, `NotFound`,
    /// `InvalidArgument`, `PermissionDenied`, `NotPermitted`, `IsADirectory`, `NotADirectory`,
    /// `DirectoryNotEmpty`.
    pub fn rename(
        &mut self,
        p: &Principal,
        sdir: InodeId,
        sname: &[u8],
        ddir: InodeId,
        dname: &[u8],
        clock: &dyn Clock,
    ) -> MResult<()> {
        let src_children = self.dir_children(sdir)?;
        let dst_children = self.dir_children(ddir)?;
        let sd = self.inner(sdir)?;
        let dd = self.inner(ddir)?;
        sd.need(p, X)?;
        dd.need(p, X)?;
        check_name(sname, false)?;
        check_name(dname, true)?;
        let moved = src_children.get(sname).ok_or(ErrorKind::NotFound)?.ino;
        let replaced = dst_children.get(dname).map(|e| e.ino);
        if replaced == Some(moved) {
            return Ok(());
        }
        let mn = self.inner(moved)?;
        let moved_is_dir = mn.is_dir();
        if moved_is_dir {
            self.check_not_inside(moved, ddir)?;
        }
        sd.need(p, W | X)?;
        Self::sticky_ok(p, sd, mn)?;
        dd.need(p, W | X)?;
        let replaced_node = match replaced {
            Some(r) => {
                let rn = self.inner(r)?;
                Self::sticky_ok(p, dd, rn)?;
                Some(rn)
            }
            None => None,
        };
        if moved_is_dir && sdir != ddir {
            mn.need(p, W)?;
        }
        let replaced_is_dir = replaced_node.map(Node::is_dir);
        match (moved_is_dir, replaced_is_dir) {
            (false, Some(true)) => return Err(ErrorKind::IsADirectory),
            (true, Some(false)) => return Err(ErrorKind::NotADirectory),
            (true, Some(true)) => {
                if let Some(Node {
                    body: Body::Dir(c), ..
                }) = replaced_node
                    && !c.is_empty()
                {
                    return Err(ErrorKind::DirectoryNotEmpty);
                }
            }
            _ => {}
        }
        let now = clock.now();
        self.children_mut(sdir)?.remove(sname);
        if let Some(r) = replaced {
            self.children_mut(ddir)?.remove(dname);
            self.drop_name(r, now)?;
        }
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
            self.touch_dir(sdir, now, dst_size - 1, src_nlink + dst_nlink)?;
        } else {
            self.touch_dir(sdir, now, -1, src_nlink)?;
            self.touch_dir(ddir, now, dst_size, dst_nlink)?;
        }
        let cookie = self.cookie_after_touch(ddir)?;
        self.children_mut(ddir)?
            .insert(dname.to_vec(), Ent { ino: moved, cookie });
        Ok(())
    }

    /// `readdir(p, dir, cookie, verifier, limit)`: up to `limit` entries whose cookie is above
    /// `cookie`, in cookie order.
    ///
    /// # Errors
    ///
    /// `Stale`, `NotADirectory`, `PermissionDenied`, `InvalidArgument` (limit), `BadCookie`.
    pub fn readdir(
        &self,
        p: &Principal,
        dir: InodeId,
        cookie: u64,
        verifier: u64,
        limit: u32,
    ) -> MResult<DirPage> {
        let children = self.dir_children(dir)?;
        let d = self.inner(dir)?;
        d.need(p, R)?;
        if limit == 0 || limit > MAX_READDIR {
            return Err(ErrorKind::InvalidArgument);
        }
        let expect = verifier_of(dir, d.btime);
        if cookie != 0 && verifier != 0 && verifier != expect {
            return Err(ErrorKind::BadCookie);
        }
        let mut after: Vec<(&Vec<u8>, &Ent)> =
            children.iter().filter(|(_, e)| e.cookie > cookie).collect();
        after.sort_by_key(|(_, e)| e.cookie);
        let take = usize::try_from(limit).unwrap_or(usize::MAX);
        let eof = after.len() <= take;
        let mut entries = Vec::new();
        for (name, e) in after.into_iter().take(take) {
            entries.push(DirEntry {
                name: name.clone(),
                ino: e.ino,
                file_type: self.inner(e.ino)?.file_type(),
                cookie: e.cookie,
            });
        }
        Ok(DirPage {
            entries,
            eof,
            verifier: expect,
        })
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
    /// Checks: the root; parent links; `nlink` of every directory = 2 + its subdirectories; the
    /// `nlink` of a file or symlink = the number of entries that name it; directory size = number
    /// of entries; file size = byte count; symlink size = target length (1..=4096, no NUL); a
    /// directory named by exactly one entry; no orphans; every inode reachable from the root;
    /// every id below the next id to hand out; cookies of a directory unique, at least 3 and at
    /// most the directory's change counter plus one.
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
            if n.verifier.is_some() && !matches!(n.body, Body::File(_)) {
                return Err(format!("{id}: create verifier on a non-file"));
            }
            match &n.body {
                Body::File(bytes) => {
                    if n.parent.is_some() {
                        return Err(format!("{id}: file with a parent link"));
                    }
                    if u64::try_from(bytes.len()).ok() != Some(n.size) {
                        return Err(format!("{id}: file size differs from its byte count"));
                    }
                }
                Body::Link(target) => {
                    if n.parent.is_some() {
                        return Err(format!("{id}: symlink with a parent link"));
                    }
                    if target.is_empty() || target.len() > MAX_TARGET_LEN || target.contains(&0) {
                        return Err(format!("{id}: symlink target is invalid"));
                    }
                    if u64::try_from(target.len()).ok() != Some(n.size) {
                        return Err(format!("{id}: symlink size differs from its target"));
                    }
                }
                Body::Dir(children) => {
                    if u64::try_from(children.len()).ok() != Some(n.size) {
                        return Err(format!("{id}: directory size differs from entry count"));
                    }
                    let mut subdirs = 0u32;
                    let mut cookies = BTreeSet::new();
                    for (name, e) in children {
                        let c = self
                            .nodes
                            .get(&e.ino)
                            .ok_or_else(|| format!("{id}: entry names missing inode {}", e.ino))?;
                        if name_shape(name).is_err() || name == b"." || name == b".." {
                            return Err(format!("{id}: invalid entry name"));
                        }
                        if e.cookie < 3 || e.cookie > n.change.saturating_add(1) {
                            return Err(format!("{id}: entry cookie {} out of range", e.cookie));
                        }
                        if !cookies.insert(e.cookie) {
                            return Err(format!("{id}: cookie {} used twice", e.cookie));
                        }
                        if c.is_dir() {
                            subdirs += 1;
                            if c.parent != Some(id) {
                                return Err(format!("{}: parent link is not {id}", e.ino));
                            }
                        }
                        *referenced.entry(e.ino).or_insert(0) += 1;
                    }
                    if n.nlink != 2 + subdirs {
                        return Err(format!("{id}: nlink {} != 2 + {subdirs}", n.nlink));
                    }
                }
            }
        }
        for (&id, n) in &self.nodes {
            let refs = referenced.get(&id).copied().unwrap_or(0);
            let want = if n.is_dir() {
                u32::from(id != InodeId::ROOT)
            } else {
                n.nlink
            };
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
                stack.extend(children.values().map(|e| e.ino));
            }
        }
        if seen.len() != self.nodes.len() {
            return Err("some inodes are not reachable from the root".into());
        }
        Ok(())
    }
}
