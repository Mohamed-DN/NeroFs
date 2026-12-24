// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! One file or folder brought back from a snapshot, while the dataset is in use
//! (`plan/phase-3/WP-3-RECOVER.md`).
//!
//! It is a copy made with the ordinary operations, so quotas, the room on the disks, the journal and other
//! users are respected as for any client. Nothing that exists is changed or replaced: if the name is taken,
//! the copy gets another one. It is built in a folder that only root can enter and appears complete or not
//! at all. A crash can leave that folder behind; the next recovery into the same place removes it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{MutexGuard, TryLockError};

use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::acl::Acl;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::schema::{FileType, InodeRecord, XattrNamespace};
use nerofs_metadata::snapshot::SnapshotRecord;

use super::overlay::get_acl;
use super::perm;
use super::snapshot::SnapshotView;
use super::{Attr, SetAttr, SetTime, SetXattrFlags, SnapshotState, Vfs};
use crate::data::DataStore;

/// Name of the folder in which a copy is built, before a number.
const WORK_PREFIX: &[u8] = b".nerofs-recovering-";
/// Attribute of that folder. Only root can set it there, and only root can make a folder of root.
const WORK_MARK: &[u8] = b"nerofs.recovering";
/// What is read and written at a time.
const STEP: u32 = 1024 * 1024;
/// Entries read from a folder at a time.
const PAGE: u32 = 256;
/// Longest name.
const MAX_NAME: usize = 255;
/// Names tried for the copy before giving up.
const MOST_NAMES: u32 = 100;
const NAMESPACES: [XattrNamespace; 5] = [
    XattrNamespace::User,
    XattrNamespace::Ea,
    XattrNamespace::S3Meta,
    XattrNamespace::S3Tag,
    XattrNamespace::Dav,
];

/// What to bring back, and where to.
#[derive(Debug, Clone, Copy)]
pub struct RecoverRequest<'a> {
    /// The snapshot to take it from.
    pub snapshot: u64,
    /// The names on the way from the root to the file or folder, in the snapshot.
    pub path: &'a [Vec<u8>],
    /// The names on the way to an existing folder; `None` for the one it was in.
    pub to: Option<&'a [Vec<u8>]>,
    /// What is added to the name, in brackets, if the name is taken.
    pub label: &'a str,
}

/// What was brought back.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recovered {
    /// The name it has now, in the folder of the request.
    pub name: Vec<u8>,
    /// Files and symbolic links, each once however many names it has.
    pub files: u64,
    /// Folders.
    pub folders: u64,
    /// Size of the files.
    pub bytes: u64,
    /// Pipes, sockets and devices, which are not copied: they have no content.
    pub left_out: u64,
}

/// One content that a path had, and the snapshots that show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathVersion {
    /// Its attributes then.
    pub attr: Attr,
    /// The newest snapshot with it.
    pub newest: SnapshotRecord,
    /// The oldest snapshot with it, of those next to each other.
    pub oldest: SnapshotRecord,
    /// Whether it is what the path has today.
    pub current: bool,
}

fn mistake(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidArgument, message.into())
}

/// Whether `e` says that a path does not exist.
fn is_missing(e: &Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// `name` with `label` in brackets, before the ending of a file so that programs still know it.
fn labelled(name: &[u8], label: &str, is_folder: bool) -> Vec<u8> {
    let dot = name
        .iter()
        .rposition(|b| *b == b'.')
        .filter(|at| !is_folder && *at > 0 && name.len() - at <= 16);
    let (stem, ending) = name.split_at(dot.unwrap_or(name.len()));
    let added = format!(" ({label})").into_bytes();
    let mut keep = stem
        .len()
        .min(MAX_NAME.saturating_sub(added.len() + ending.len()));
    // Never half a letter.
    while keep > 0 && keep < stem.len() && stem[keep] & 0xC0 == 0x80 {
        keep -= 1;
    }
    [&stem[..keep], &added, ending].concat()
}

/// The part of a tree that is being copied: a folder and what is left to do in it.
struct Level {
    from: InodeId,
    to: InodeId,
    cookie: u64,
}

/// Holds the place of the one recovery that may run, and keeps the schedule from removing its snapshot.
struct Running<'a> {
    _place: MutexGuard<'a, ()>,
    from: &'a AtomicU64,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.from.store(0, Ordering::SeqCst);
    }
}

impl<E, D, S> SnapshotView<'_, E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// The file or folder at `path`, by the names from the root. No symbolic link is followed.
    ///
    /// # Errors
    ///
    /// As [`Self::lookup`].
    pub fn resolve(&self, p: &Principal, path: &[Vec<u8>]) -> Result<Attr> {
        path.iter()
            .try_fold(self.getattr(InodeId::ROOT)?, |at, name| {
                self.lookup(p, at.ino, name)
            })
    }

    /// Row and ACL of `ino`.
    fn inode_and_acl(&self, ino: InodeId) -> Result<(InodeRecord, Option<Acl>)> {
        self.with_inode(ino, |r, inode| {
            Ok((inode, get_acl(r, ino, self.vfs().inner.crypto.as_deref())?))
        })
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    fn resolve_live(&self, path: &[Vec<u8>]) -> Result<Attr> {
        let root = Principal::root();
        path.iter()
            .try_fold(self.getattr(InodeId::ROOT)?, |at, name| {
                self.lookup(&root, at.ino, name)
            })
    }

    /// The versions of the file or folder at `path` that the snapshots show, the newest first. Snapshots
    /// next to each other that show the same one count as one. A folder counts as changed only when a name
    /// directly in it, or its rights, changed. For an administrator: no permission is checked.
    ///
    /// # Errors
    ///
    /// `Unsupported` for a dataset without snapshots; engine errors.
    pub fn path_versions(&self, path: &[Vec<u8>]) -> Result<Vec<PathVersion>> {
        self.require_snapshots()?;
        let root = Principal::root();
        let today = match self.resolve_live(path) {
            Ok(attr) => Some(attr),
            Err(e) if is_missing(&e) => None,
            Err(e) => return Err(e),
        };
        let same = |a: &Attr, b: &Attr| (a.ino, a.change) == (b.ino, b.change);
        let mut found: Vec<PathVersion> = Vec::new();
        // Whether the last snapshot looked at has the last version found.
        let mut goes_on = false;
        let mut snapshots = self.list_snapshots()?;
        snapshots.retain(|s| s.state == SnapshotState::Live);
        for snapshot in snapshots.into_iter().rev() {
            let shown = self
                .snapshot_view(snapshot.snapshot_id)
                .and_then(|view| view.resolve(&root, path));
            let attr = match shown {
                Ok(attr) => attr,
                // Also one that was deleted meanwhile.
                Err(e) if is_missing(&e) || e.kind() == ErrorKind::Stale => {
                    goes_on = false;
                    continue;
                }
                Err(e) => return Err(e),
            };
            match found.last_mut() {
                Some(last) if goes_on && same(&last.attr, &attr) => last.oldest = snapshot,
                _ => found.push(PathVersion {
                    current: today.as_ref().is_some_and(|t| same(t, &attr)),
                    attr,
                    newest: snapshot.clone(),
                    oldest: snapshot,
                }),
            }
            goes_on = true;
        }
        Ok(found)
    }

    /// The snapshot that a recovery reads now, or 0.
    pub(super) fn recovering_from(&self) -> u64 {
        self.inner.recovering_from.load(Ordering::SeqCst)
    }

    /// Copies one file or folder of a snapshot into the live dataset. What exists is never changed: if the
    /// name is taken, the copy is called `name (label).ending`. For an administrator: no permission is
    /// checked.
    ///
    /// Whoever may use a file today keeps deciding who may read its old version: owner, group, mode and ACL
    /// are those of today if the file still exists, otherwise those in the snapshot. Files lose set-uid and
    /// set-gid. Times and extended attributes come from the snapshot. The space counts for the owner.
    ///
    /// `stop` is asked often; once it says yes, the recovery ends with an error and leaves its work folder
    /// to the next one, which removes it.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` if a path is wrong, or if the copy would leave the erase domain of the original,
    /// where a later erase would not reach it; `NotFound` or `Stale` for a snapshot that is gone;
    /// `Unavailable` while another recovery runs or after `stop`; `NoSpace`; `QuotaExceeded`; `Corrupt` for a
    /// damaged file; as the operations it uses. No copy exists then.
    pub fn recover_path(
        &self,
        request: RecoverRequest<'_>,
        stop: &dyn Fn() -> bool,
    ) -> Result<Recovered> {
        self.require_snapshots()?;
        self.inner.failures.check_mutable()?;
        let place = match self.inner.recover_lock.try_lock() {
            Ok(place) => place,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    "another recovery is running in this dataset",
                ));
            }
        };
        let from = &self.inner.recovering_from;
        from.store(request.snapshot, Ordering::SeqCst);
        let _running = Running {
            _place: place,
            from,
        };
        let root = Principal::root();
        let view = self.snapshot_view(request.snapshot)?;
        let Some((name, folder)) = request.path.split_last() else {
            return Err(mistake("name a file or folder, not the whole dataset"));
        };
        let source = view.resolve(&root, request.path).map_err(|e| {
            if is_missing(&e) {
                mistake("the snapshot has no such file or folder").with_source(e)
            } else {
                e
            }
        })?;
        let target = match self.resolve_live(request.to.unwrap_or(folder)) {
            Ok(a) if a.file_type == FileType::Directory => a.ino,
            Err(e) if !is_missing(&e) => return Err(e),
            _ if request.to.is_some() => {
                return Err(mistake("there is no such folder to put it in"));
            }
            _ => {
                return Err(mistake(
                    "the folder it was in no longer exists; recover that folder, or name another to put this in",
                ));
            }
        };
        let mut copy = Copy {
            vfs: self,
            view,
            root,
            domain: self.inode_and_acl(target)?.0.domain_id,
            stop,
            linked: BTreeMap::new(),
            done: Recovered::default(),
        };
        copy.measure(&source)?;
        copy.remove_leftovers(target)?;
        let work = copy.work_folder(target)?;
        let copied = copy.fill(&work, &source, target, name, request.label);
        // Also after an error, which matters more than one here.
        let cleaned = if stop() {
            Ok(())
        } else {
            copy.remove_tree(target, &work.name, work.ino)
        };
        let name = copied?;
        if let Err(e) = cleaned.and_then(|()| self.sync().map(drop)) {
            tracing::warn!(error = %e, "the work folder of a recovery stays behind");
        }
        Ok(Recovered { name, ..copy.done })
    }
}

struct WorkFolder {
    ino: InodeId,
    name: Vec<u8>,
}

struct Copy<'a, E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    vfs: &'a Vfs<E, D, S>,
    view: SnapshotView<'a, E, D, S>,
    root: Principal,
    /// Erase domain of the place the copy goes to.
    domain: DomainId,
    stop: &'a dyn Fn() -> bool,
    /// The copies of files with more than one name.
    linked: BTreeMap<InodeId, InodeId>,
    done: Recovered,
}

impl<E, D, S> Copy<'_, E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    fn go_on(&self) -> Result<()> {
        if (self.stop)() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "the server is stopping; nothing was recovered",
            ));
        }
        Ok(())
    }

    /// Checks that everything can be copied and that there is room, before anything is written.
    fn measure(&self, source: &Attr) -> Result<()> {
        let mut bytes = 0_u64;
        let mut counted = BTreeSet::new();
        let mut folders = Vec::new();
        let mut look = |ino: InodeId, folders: &mut Vec<InodeId>| -> Result<()> {
            let inode = self.view.with_inode(ino, |_, inode| Ok(inode))?;
            if inode.domain_id != self.domain {
                return Err(mistake(
                    "it belongs to a folder that can be erased for good on its own, and the copy would be outside it",
                ));
            }
            match inode.file_type {
                FileType::Directory => folders.push(ino),
                FileType::Regular if inode.nlink < 2 || counted.insert(ino) => {
                    bytes = bytes.saturating_add(inode.size);
                }
                _ => {}
            }
            Ok(())
        };
        look(source.ino, &mut folders)?;
        while let Some(dir) = folders.pop() {
            let mut cookie = 0;
            loop {
                self.go_on()?;
                let page = self.view.readdir(&self.root, dir, cookie, 0, PAGE)?;
                for entry in &page.entries {
                    cookie = entry.cookie;
                    look(entry.ino, &mut folders)?;
                }
                if page.eof {
                    break;
                }
            }
        }
        let free = self.vfs.statfs()?.avail_bytes;
        if bytes > free {
            return Err(Error::new(
                ErrorKind::NoSpace,
                format!("the copy needs {bytes} bytes and the dataset has {free} left"),
            ));
        }
        Ok(())
    }

    /// Removes the work folders of recoveries that a crash or a stop ended.
    fn remove_leftovers(&self, target: InodeId) -> Result<()> {
        let mut left = Vec::new();
        let mut cookie = 0;
        loop {
            let page = self.vfs.readdir(&self.root, target, cookie, 0, PAGE)?;
            for entry in page.entries {
                cookie = entry.cookie;
                if entry.name.starts_with(WORK_PREFIX) && entry.file_type == FileType::Directory {
                    left.push((entry.name, entry.ino));
                }
            }
            if page.eof {
                break;
            }
        }
        for (name, ino) in left {
            let attr = self.vfs.getattr(ino)?;
            let mark = self
                .vfs
                .getxattr(&self.root, ino, XattrNamespace::User, WORK_MARK);
            // Somebody may have called a folder of theirs so.
            if attr.uid == 0 && attr.mode & 0o7777 == 0o700 && mark.is_ok() {
                self.remove_tree(target, &name, ino)?;
            }
        }
        Ok(())
    }

    /// A new folder in `target` that only root can enter.
    fn work_folder(&self, target: InodeId) -> Result<WorkFolder> {
        let first = self.vfs.last_lsn().get();
        for n in 0..u64::from(MOST_NAMES) {
            let number = first.saturating_add(n).to_string();
            let name = [WORK_PREFIX, number.as_bytes()].concat();
            let ino = match self.vfs.mkdir(&self.root, target, &name, 0o700) {
                Ok(made) => made.ino,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            };
            let folder = WorkFolder { ino, name };
            let closed = self.close_to_others(ino).and_then(|()| {
                let flags = SetXattrFlags::Default;
                let ns = XattrNamespace::User;
                self.vfs
                    .setxattr(&self.root, ino, ns, WORK_MARK, b"1", flags)
            });
            if let Err(e) = closed {
                let _ = self.vfs.rmdir(&self.root, target, &folder.name);
                return Err(e);
            }
            return Ok(folder);
        }
        Err(Error::new(
            ErrorKind::AlreadyExists,
            "no name is free for the work folder",
        ))
    }

    /// Takes away what a new folder inherited from the one around it.
    fn close_to_others(&self, ino: InodeId) -> Result<()> {
        match self.vfs.deleteacl(&self.root, ino) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let set = SetAttr {
            mode: Some(0o700),
            uid: Some(0),
            gid: Some(0),
            ..SetAttr::default()
        };
        self.vfs.setattr(&self.root, ino, set).map(drop)
    }

    /// Copies `source` into the work folder, then gives it its name in `target`.
    fn fill(
        &mut self,
        work: &WorkFolder,
        source: &Attr,
        target: InodeId,
        name: &[u8],
        label: &str,
    ) -> Result<Vec<u8>> {
        const INSIDE: &[u8] = b"copy";
        let Some(copy) = self.copy_entry(source.ino, source.file_type, work.ino, INSIDE)? else {
            return Err(mistake(
                "a pipe, socket or device has no content to recover",
            ));
        };
        if source.file_type == FileType::Directory {
            self.copy_folder(source.ino, copy)?;
        }
        // Complete on the disk before anybody can see it.
        self.vfs.sync()?;
        self.go_on()?;
        let is_folder = source.file_type == FileType::Directory;
        for n in 0..=MOST_NAMES {
            let new = match n {
                0 => name.to_vec(),
                1 => labelled(name, label, is_folder),
                _ => labelled(name, &format!("{label}, {n}"), is_folder),
            };
            // A rename would replace a file that somebody makes at this moment.
            let placed = if is_folder {
                self.place_folder(work.ino, INSIDE, target, &new)
            } else {
                self.vfs.link(&self.root, copy, target, &new).map(drop)
            };
            match placed {
                Ok(()) => return Ok(new),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::AlreadyExists | ErrorKind::DirectoryNotEmpty
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        Err(Error::new(
            ErrorKind::AlreadyExists,
            "every name for the copy is taken",
        ))
    }

    /// Makes an empty folder `new`, which fails if the name is taken, and puts the copy in its place.
    fn place_folder(&self, work: InodeId, name: &[u8], target: InodeId, new: &[u8]) -> Result<()> {
        self.vfs.mkdir(&self.root, target, new, 0o700)?;
        let moved = self.vfs.rename(&self.root, work, name, target, new);
        if moved.is_err() {
            // Fails if it is not empty, and then it is somebody else's now.
            let _ = self.vfs.rmdir(&self.root, target, new);
        }
        moved
    }

    /// Everything in `from`, down to the bottom. A folder gets its rights and times after its content.
    fn copy_folder(&mut self, from: InodeId, to: InodeId) -> Result<()> {
        let start = |from, to| Level {
            from,
            to,
            cookie: 0,
        };
        let mut levels = vec![start(from, to)];
        while let Some(level) = levels.last_mut() {
            // One entry at a time: a folder inside is finished before the next entry.
            let page = self
                .view
                .readdir(&self.root, level.from, level.cookie, 0, PAGE)?;
            let mut inner = None;
            for entry in &page.entries {
                level.cookie = entry.cookie;
                let made = self.copy_entry(entry.ino, entry.file_type, level.to, &entry.name)?;
                if let (Some(made), FileType::Directory) = (made, entry.file_type) {
                    inner = Some(start(entry.ino, made));
                    break;
                }
            }
            if let Some(inner) = inner {
                levels.push(inner);
            } else if page.eof {
                let (from, to) = (level.from, level.to);
                levels.pop();
                self.finish(from, to)?;
            }
        }
        Ok(())
    }

    /// The copy of one entry; a folder is empty and still closed. `None` for what is left out.
    fn copy_entry(
        &mut self,
        ino: InodeId,
        file_type: FileType,
        dir: InodeId,
        name: &[u8],
    ) -> Result<Option<InodeId>> {
        self.go_on()?;
        let copy = match file_type {
            FileType::Directory => {
                self.done.folders += 1;
                return Ok(Some(self.vfs.mkdir(&self.root, dir, name, 0o700)?.ino));
            }
            FileType::Regular | FileType::Symlink => {
                if let Some(copy) = self.linked.get(&ino) {
                    self.vfs.link(&self.root, *copy, dir, name)?;
                    return Ok(Some(*copy));
                }
                if file_type == FileType::Symlink {
                    let to = self.view.readlink(ino)?;
                    self.vfs.symlink(&self.root, dir, name, &to)?.ino
                } else {
                    let copy = self.vfs.create(&self.root, dir, name, 0o600)?.ino;
                    self.copy_content(ino, copy)?;
                    copy
                }
            }
            FileType::Fifo | FileType::Socket | FileType::CharDevice | FileType::BlockDevice => {
                self.done.left_out += 1;
                return Ok(None);
            }
        };
        self.finish(ino, copy)?;
        if self.view.getattr(ino)?.nlink > 1 {
            self.linked.insert(ino, copy);
        }
        self.done.files += 1;
        Ok(Some(copy))
    }

    fn copy_content(&mut self, from: InodeId, to: InodeId) -> Result<()> {
        let size = self.view.getattr(from)?.size;
        // First, so that the space counts for the owner from the start.
        let (rights, _) = self.rights(from)?;
        let owner = SetAttr {
            uid: Some(rights.uid),
            gid: Some(rights.gid),
            ..SetAttr::default()
        };
        self.vfs.setattr(&self.root, to, owner)?;
        let mut at = 0;
        while at < size {
            self.go_on()?;
            let bytes = self.view.read(&self.root, from, at, STEP)?;
            if bytes.is_empty() {
                return Err(super::ops::corrupt(format!(
                    "inode {from} ends early in the snapshot"
                )));
            }
            // Empty parts of a sparse file stay empty.
            if bytes.iter().any(|b| *b != 0) {
                self.vfs
                    .write(&self.root, to, at, &bytes, Durability::Volatile)?;
            }
            at += bytes.len() as u64;
        }
        let whole = SetAttr {
            size: Some(size),
            ..SetAttr::default()
        };
        self.vfs.setattr(&self.root, to, whole)?;
        self.done.bytes = self.done.bytes.saturating_add(size);
        Ok(())
    }

    /// Whose rights the copy of `ino` gets: those of today if it still exists, because somebody may have
    /// closed the file since.
    fn rights(&self, ino: InodeId) -> Result<(InodeRecord, Option<Acl>)> {
        match self.vfs.inode_and_acl(ino) {
            Ok((inode, acl)) if inode.nlink > 0 => Ok((inode, acl)),
            Err(e) if e.kind() != ErrorKind::Stale => Err(e),
            _ => self.view.inode_and_acl(ino),
        }
    }

    /// Extended attributes, rights and times of the copy `to`.
    fn finish(&self, from: InodeId, to: InodeId) -> Result<()> {
        for ns in NAMESPACES {
            for name in self.view.listxattr(&self.root, from, ns)? {
                let value = self.view.getxattr(&self.root, from, ns, &name)?;
                self.vfs
                    .setxattr(&self.root, to, ns, &name, &value, SetXattrFlags::Default)?;
            }
        }
        let (rights, acl) = self.rights(from)?;
        let mode = match rights.file_type {
            FileType::Symlink => None,
            // An old program must not get back a right that somebody may have taken from it since.
            FileType::Regular => Some(rights.mode.get() & !perm::SETID),
            _ => Some(rights.mode.get()),
        };
        let set = SetAttr {
            mode,
            uid: Some(rights.uid),
            gid: Some(rights.gid),
            ..SetAttr::default()
        };
        self.vfs.setattr(&self.root, to, set)?;
        // After the mode, which would change it.
        if let Some(acl) = acl {
            self.vfs.setacl(&self.root, to, &acl)?;
        }
        let then = self.view.getattr(from)?;
        let times = SetAttr {
            atime: Some(SetTime::At(then.atime)),
            mtime: Some(SetTime::At(then.mtime)),
            ..SetAttr::default()
        };
        self.vfs.setattr(&self.root, to, times).map(drop)
    }

    /// Removes the folder `ino` called `name` in `dir`, with everything in it. Only for a work folder.
    fn remove_tree(&self, dir: InodeId, name: &[u8], ino: InodeId) -> Result<()> {
        let mut path = vec![(dir, name.to_vec(), ino)];
        while let Some((dir, name, ino)) = path.last().cloned() {
            self.go_on()?;
            // From the start each time, because what was there is gone.
            let page = self.vfs.readdir(&self.root, ino, 0, 0, PAGE)?;
            if page.entries.is_empty() {
                self.vfs.rmdir(&self.root, dir, &name)?;
                path.pop();
                continue;
            }
            for entry in page.entries {
                if entry.file_type == FileType::Directory {
                    path.push((ino, entry.name, entry.ino));
                    break;
                }
                self.vfs.unlink(&self.root, ino, &entry.name)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_name_keeps_the_ending_and_fits() {
        let text = |name: &str, is_folder| {
            String::from_utf8(labelled(name.as_bytes(), "2026-12-24 1005", is_folder)).unwrap()
        };
        assert_eq!(text("a.pdf", false), "a (2026-12-24 1005).pdf");
        assert_eq!(text("a.b.pdf", false), "a.b (2026-12-24 1005).pdf");
        assert_eq!(text(".profile", false), ".profile (2026-12-24 1005)");
        assert_eq!(text("v1.2", true), "v1.2 (2026-12-24 1005)");
        let sentence = "one. And then a long sentence";
        assert_eq!(
            text(sentence, false),
            format!("{sentence} (2026-12-24 1005)")
        );
        for long in ["è".repeat(127), "日".repeat(85), "a".repeat(255)] {
            for name in [long.clone(), format!("{long:.60}.jpeg")] {
                let new = text(&name, false);
                assert!(
                    new.len() <= MAX_NAME && new.contains(" (2026-12-24 1005)"),
                    "{new}"
                );
                assert_eq!(new.ends_with(".jpeg"), name.ends_with(".jpeg"));
            }
        }
    }
}
