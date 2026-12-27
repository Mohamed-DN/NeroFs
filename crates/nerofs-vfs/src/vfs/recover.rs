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
use nerofs_metadata::manifest::read_manifest;
use nerofs_metadata::schema::{FileType, InodeRecord, XattrNamespace};
use nerofs_metadata::snapshot::SnapshotRecord;

use super::my_versions::{Person, is_private, log_private, nothing_there};
use super::overlay::get_acl;
use super::perm;
use super::snapshot::SnapshotView;
use super::{Attr, SetAttr, SetTime, SetXattrFlags, SnapshotState, Vfs};
use crate::data::DataStore;

/// Name of the folder in which a copy is built, before a number.
const WORK_PREFIX: &[u8] = b".nerofs-recovering-";
/// Attribute of that folder, with its inode as the value. Only root can set it.
pub(super) const WORK_MARK: &[u8] = b"nerofs.recovering";
/// What is read and written at a time.
const STEP: u32 = 1024 * 1024;
/// How often the rights are looked at while others keep changing the dataset.
const MOST_PASSES: u32 = 5;
/// Entries read from a folder at a time.
const PAGE: u32 = 256;
/// What a copy for a person leaves free: a hundredth of the room for files, and this much at most.
const MOST_KEPT_FREE: u64 = 4 << 30;
/// Longest name.
const MAX_NAME: usize = 255;
/// Names tried for the copy before giving up.
pub(super) const MOST_NAMES: u32 = 100;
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
    /// Files and folders that others could open in the snapshot or can open today, and that only the owner
    /// can open in the copy.
    pub owner_only: u64,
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

pub(super) fn mistake(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidArgument, message.into())
}

/// Whether `e` says that a path does not exist.
pub(super) fn is_missing(e: &Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// `name` with `label` in brackets, before the ending of a file so that programs still know it.
pub(super) fn labelled(name: &[u8], label: &str, is_folder: bool) -> Vec<u8> {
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

/// A folder on the way down and what is left to do in it.
struct Level {
    from: InodeId,
    to: InodeId,
    /// Whether it and every folder above it are still where they were, with the same rights.
    in_place: bool,
    cookie: u64,
}

/// Who may do what with a copy.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rights {
    uid: u32,
    gid: u32,
    mode: u32,
    acl: Option<Acl>,
}

/// The rights of one copy.
struct Given {
    rights: Rights,
    /// Others lose what the original gave them.
    narrowed: bool,
}

/// What one look at the rights of the whole copy did.
#[derive(Default)]
struct Pass {
    changed: bool,
    narrowed: u64,
    /// The files with more than one name, whether narrowed.
    shared: BTreeMap<InodeId, (Rights, bool)>,
}

impl Rights {
    fn of((inode, acl): (InodeRecord, Option<Acl>)) -> Self {
        // An old program must not get back a right that somebody may have taken from it since.
        let lost = if inode.file_type == FileType::Directory {
            0
        } else {
            perm::SETID
        };
        Self {
            uid: inode.uid,
            gid: inode.gid,
            mode: inode.mode.get() & !lost,
            acl,
        }
    }

    /// The same for the owner alone.
    fn closed(self) -> Self {
        Self {
            mode: self.mode & !0o077,
            acl: None,
            ..self
        }
    }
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

    /// The parts of the file `ino` that hold data.
    fn data_ranges(&self, ino: InodeId) -> Result<Vec<(u64, u64)>> {
        self.with_inode(ino, |r, inode| {
            if inode.size == 0 {
                return Ok(Vec::new());
            }
            let manifest = read_manifest(r, ino)?.ok_or_else(|| {
                super::ops::corrupt(format!("inode {ino} has no manifest in the snapshot"))
            })?;
            self.vfs().inner.data.manifest_ranges(ino, &manifest)
        })
    }

    /// Row and ACL of `ino`.
    pub(super) fn inode_and_acl(&self, ino: InodeId) -> Result<(InodeRecord, Option<Acl>)> {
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
    pub(super) fn resolve_live(&self, path: &[Vec<u8>]) -> Result<Attr> {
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
        let root = Principal::root();
        self.versions(|| self.resolve_live(path), |view| view.resolve(&root, path))
    }

    /// The versions of what `today` finds in the dataset and `then` in a snapshot, the newest first.
    pub(super) fn versions(
        &self,
        today: impl FnOnce() -> Result<Attr>,
        then: impl Fn(&SnapshotView<'_, E, D, S>) -> Result<Attr>,
    ) -> Result<Vec<PathVersion>> {
        self.require_snapshots()?;
        let today = match today() {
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
                .and_then(|view| then(&view));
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
    /// The copy has the owner, group, mode and ACL of the original, if that and every folder above it are still
    /// where they were, with the same rights as in the snapshot. In every other case only the owner can open
    /// the copy, or only root if the original has another owner today: rights that were given or taken since
    /// say nothing about the old content. The same if the copy goes to another folder. Files lose set-uid and set-gid. Times and extended
    /// attributes come from the snapshot. The space counts for the owner.
    ///
    /// `stop` is asked often; once it says yes, the recovery ends with an error and leaves its work folder
    /// to the next one, which removes it.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` if a path is wrong, or if the copy would leave the erase domain of the original,
    /// where a later erase would not reach it; `NotFound` or `Stale` for a snapshot that is gone;
    /// `Unavailable` while another recovery runs, after `stop`, or if a folder it needs went away meanwhile;
    /// `NoSpace`; `QuotaExceeded`; `Corrupt` for a damaged file; as the operations it uses. No copy exists
    /// then.
    pub fn recover_path(
        &self,
        request: RecoverRequest<'_>,
        stop: &dyn Fn() -> bool,
    ) -> Result<Recovered> {
        self.recover_with(request, None, stop)
    }

    /// For the administrator, or for a person and the path from the top of their share.
    pub(super) fn recover_with(
        &self,
        request: RecoverRequest<'_>,
        person: Option<(&Person, &[Vec<u8>])>,
        stop: &dyn Fn() -> bool,
    ) -> Result<Recovered> {
        self.recover_once(request, person, stop).map_err(|e| {
            let there = || self.snapshot_view(request.snapshot)?.getattr(InodeId::ROOT);
            if e.kind() == ErrorKind::Stale && there().is_ok() {
                let message =
                    "a folder that it needs was removed or erased meanwhile; nothing was recovered";
                Error::new(ErrorKind::Unavailable, message).with_source(e)
            } else {
                e
            }
        })
    }

    fn recover_once(
        &self,
        request: RecoverRequest<'_>,
        person: Option<(&Person, &[Vec<u8>])>,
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
        // First, so that no other answer tells a person more.
        if let Some((person, path)) = person {
            allowed(&view, person, path)?;
        }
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
            path: request.path,
            person,
            linked: BTreeMap::new(),
            done: Recovered::default(),
        };
        copy.measure(&source)?;
        copy.remove_leftovers(target)?;
        let work = copy.work_folder(target)?;
        let copied = copy.fill(work, &source, target, name, request.label);
        // Also after an error, which matters more than one here.
        let cleaned = if stop() {
            Ok(())
        } else {
            copy.remove_tree(target, work)
        };
        let name = copied?;
        if let Err(e) = cleaned.and_then(|()| self.sync().map(drop)) {
            tracing::warn!(error = %e, "the work folder of a recovery stays behind");
        }
        Ok(Recovered { name, ..copy.done })
    }
}

/// The folder for the copy of what the person finds at `path` in the snapshot, if that is theirs and they may
/// put it back.
fn allowed<E, D, S>(
    view: &SnapshotView<'_, E, D, S>,
    person: &Person,
    path: &[Vec<u8>],
) -> Result<InodeId>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let (_, folder) = path.split_last().ok_or_else(nothing_there)?;
    let source = view.walk_for(person, path)?;
    if !view.is_theirs(person, source.ino)? {
        return Err(nothing_there());
    }
    let target = view.vfs().target_for(person, folder, source.file_type);
    target.map_err(|e| match e.kind() {
        // It says nothing new: what is in the share today, they see through the share.
        ErrorKind::NotFound => mistake(
            "the folder it was in is no longer there, or you may not add anything to it; bring back that folder instead",
        ),
        _ => e,
    })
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
    /// Where the original was.
    path: &'a [Vec<u8>],
    /// For whom, and the path from the top of their share; `None` for the administrator.
    person: Option<(&'a Person, &'a [Vec<u8>])>,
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
                "it was stopped, because the server stops or the space is closed; nothing was recovered",
            ));
        }
        Ok(())
    }

    /// Whether `ino` may be in the copy: for the administrator, everything.
    fn may_come_back(&self, ino: InodeId) -> Result<bool> {
        self.person
            .map_or(Ok(true), |(person, _)| self.view.is_theirs(person, ino))
    }

    /// Whether a person is not told that a folder has `name`.
    fn is_hidden(&self, name: &[u8]) -> bool {
        self.person.is_some() && is_private(name)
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
                    let ranges = self.view.data_ranges(ino)?;
                    bytes = ranges
                        .iter()
                        .fold(bytes, |n, (_, len)| n.saturating_add(*len));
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
                    if self.is_hidden(&entry.name) {
                        log_private();
                    } else if self.may_come_back(entry.ino)? {
                        look(entry.ino, &mut folders)?;
                    }
                }
                if page.eof {
                    break;
                }
            }
        }
        let space = self.vfs.statfs()?;
        let free = space.avail_bytes;
        // Not even with many copies can a person take the last room from everybody else.
        let kept = match self.person {
            Some(_) => MOST_KEPT_FREE.min(space.total_bytes / 100),
            None => 0,
        };
        if bytes > free.saturating_sub(kept) {
            let kept = if kept > 0 {
                format!(", of which {kept} stay free")
            } else {
                String::new()
            };
            return Err(Error::new(
                ErrorKind::NoSpace,
                format!("the copy needs {bytes} bytes and the dataset has {free} left{kept}"),
            ));
        }
        Ok(())
    }

    /// Every folder directly in `dir`.
    fn folders_in(&self, dir: InodeId) -> Result<Vec<(Vec<u8>, InodeId)>> {
        let mut found = Vec::new();
        let mut cookie = 0;
        loop {
            let page = self.vfs.readdir(&self.root, dir, cookie, 0, PAGE)?;
            for entry in page.entries {
                cookie = entry.cookie;
                if entry.file_type == FileType::Directory {
                    found.push((entry.name, entry.ino));
                }
            }
            if page.eof {
                return Ok(found);
            }
        }
    }

    /// Removes the work folders of recoveries that a crash or a stop ended, whatever they are called now:
    /// whoever may change `target` can rename them.
    fn remove_leftovers(&self, target: InodeId) -> Result<()> {
        for (name, ino) in self.folders_in(target)? {
            self.go_on()?;
            let attr = match self.vfs.getattr(ino) {
                Err(e) if e.kind() == ErrorKind::Stale => continue,
                attr => attr?,
            };
            // Only root can make a folder of root.
            if attr.uid != 0 {
                continue;
            }
            let ns = XattrNamespace::User;
            let marked = attr.mode & 0o7777 == 0o700
                && match self.vfs.getxattr(&self.root, ino, ns, WORK_MARK) {
                    Ok(value) => value == ino.get().to_string().into_bytes(),
                    Err(e) if e.kind() == ErrorKind::NotFound => false,
                    Err(e) => return Err(e),
                };
            // A crash can come before the mark.
            if marked || attr.size == 0 && name.starts_with(WORK_PREFIX) {
                self.remove_tree(target, ino)?;
            }
        }
        Ok(())
    }

    /// A new folder in `target` that only root can enter.
    fn work_folder(&self, target: InodeId) -> Result<InodeId> {
        let first = self.vfs.last_lsn().get();
        for n in 0..u64::from(MOST_NAMES) {
            let number = first.saturating_add(n).to_string();
            let name = [WORK_PREFIX, number.as_bytes()].concat();
            let ino = match self.vfs.mkdir(&self.root, target, &name, 0o700) {
                Ok(made) => made.ino,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            };
            let closed = self.close_to_others(ino).and_then(|()| {
                let flags = SetXattrFlags::Default;
                let ns = XattrNamespace::User;
                let value = ino.get().to_string();
                self.vfs
                    .setxattr(&self.root, ino, ns, WORK_MARK, value.as_bytes(), flags)
            });
            if let Err(e) = closed {
                let _ = self.vfs.rmdir_of(&self.root, target, &name, ino);
                return Err(e);
            }
            return Ok(ino);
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
        work: InodeId,
        source: &Attr,
        target: InodeId,
        name: &[u8],
        label: &str,
    ) -> Result<Vec<u8>> {
        const INSIDE: &[u8] = b"copy";
        let is_folder = source.file_type == FileType::Directory;
        let top = self.top(source.ino, source.ino, target)?;
        let owner = self.rights(&top)?.rights;
        let made = self.copy_entry(source.ino, source.file_type, work, INSIDE, &owner)?;
        let Some(copy) = made else {
            return Err(mistake(
                "a pipe, socket or device has no content to recover",
            ));
        };
        if is_folder {
            self.copy_folder(self.top(source.ino, copy, target)?)?;
        }
        // Somebody may close a file while the rest is copied or gets its rights, so until nothing changes any
        // more. Complete on the disk before anybody can see it.
        for _ in 0..MOST_PASSES {
            let before = self.vfs.last_lsn();
            let pass = self.give_rights(self.top(source.ino, copy, target)?, is_folder)?;
            self.vfs.sync()?;
            let narrowed = pass.shared.values().filter(|(_, narrowed)| *narrowed);
            self.done.owner_only = pass.narrowed.saturating_add(narrowed.count() as u64);
            self.go_on()?;
            if let Some((person, path)) = self.person
                && allowed(&self.view, person, path)? != target
            {
                return Err(nothing_there());
            }
            if !pass.changed && self.vfs.last_lsn() == before {
                break;
            }
        }
        for n in 0..=MOST_NAMES {
            let new = match n {
                0 => name.to_vec(),
                1 => labelled(name, label, is_folder),
                _ => labelled(name, &format!("{label}, {n}"), is_folder),
            };
            match self
                .vfs
                .rename_new(&self.root, (work, INSIDE), (target, &new))
            {
                Ok(()) => return Ok(new),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(Error::new(
            ErrorKind::AlreadyExists,
            "every name for the copy is taken",
        ))
    }

    /// What was asked for, as it is at this moment. `target` is the folder for the copy.
    fn top(&self, from: InodeId, to: InodeId, target: InodeId) -> Result<Level> {
        let (mut folder, mut at) = (InodeId::ROOT, InodeId::ROOT);
        let mut in_place = self.unchanged(at)?;
        for name in self.path {
            folder = at;
            at = self.view.lookup(&self.root, folder, name)?.ino;
            in_place = in_place && self.still_there(folder, name, at)?;
        }
        Ok(Level {
            from,
            to,
            in_place: in_place && folder == target,
            cookie: 0,
        })
    }

    /// Whether `name` in `folder` is still `ino`, with the rights that it had in the snapshot. Another file
    /// that has the name today says nothing: anybody who may write to the folder can put one there.
    fn still_there(&self, folder: InodeId, name: &[u8], ino: InodeId) -> Result<bool> {
        match self.vfs.lookup(&self.root, folder, name) {
            Ok(attr) => Ok(attr.ino == ino && self.unchanged(ino)?),
            Err(e) if is_missing(&e) || e.kind() == ErrorKind::Stale => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Whether `ino` has the rights today that it had in the snapshot. Wider ones may have been given for
    /// what it holds today, and narrower ones because of what it held.
    fn unchanged(&self, ino: InodeId) -> Result<bool> {
        let same = |(a, a_acl): &(InodeRecord, _), (b, b_acl): &(InodeRecord, _)| {
            (a.uid, a.gid, a.mode, a_acl) == (b.uid, b.gid, b.mode, b_acl)
        };
        let then = self.view.inode_and_acl(ino)?;
        Ok(self
            .vfs
            .live_row(ino)?
            .is_some_and(|today| same(&then, &today)))
    }

    /// The rights for the copy of `at.from`: those of the original, if nothing about it changed, and
    /// otherwise its owner alone. If it has another owner today, neither of the two can be asked, so the
    /// copy is for the administrator.
    fn rights(&self, at: &Level) -> Result<Given> {
        let then = self.view.inode_and_acl(at.from)?;
        let before = then.0.uid;
        let row = self.vfs.live_row(at.from)?.unwrap_or(then);
        let mut rights = Rights::of(row);
        if at.in_place {
            return Ok(Given {
                rights,
                narrowed: false,
            });
        }
        let all = rights.clone();
        if rights.uid != before {
            (rights.uid, rights.gid) = (0, 0);
        }
        // What protects it now, or would, is not here.
        let rights = rights.closed();
        Ok(Given {
            narrowed: rights != all,
            rights,
        })
    }

    /// The level of folder `from` in `level`, for a copy at `to`.
    fn below(&self, level: &Level, from: InodeId, name: &[u8], to: InodeId) -> Result<Level> {
        Ok(Level {
            from,
            to,
            in_place: level.in_place && self.still_there(level.from, name, from)?,
            cookie: 0,
        })
    }

    /// Everything in a folder, down to the bottom. A folder gets its times after its content.
    fn copy_folder(&mut self, top: Level) -> Result<()> {
        let mut levels = vec![top];
        while let Some(level) = levels.last_mut() {
            // One entry at a time: a folder inside is finished before the next entry.
            let page = self
                .view
                .readdir(&self.root, level.from, level.cookie, 0, PAGE)?;
            let mut inner = None;
            for entry in &page.entries {
                level.cookie = entry.cookie;
                if self.is_hidden(&entry.name) {
                    continue;
                }
                if !self.may_come_back(entry.ino)? {
                    self.done.left_out += 1;
                    continue;
                }
                let mut next = self.below(level, entry.ino, &entry.name, entry.ino)?;
                let given = self.rights(&next)?;
                let owner = &given.rights;
                let made =
                    self.copy_entry(entry.ino, entry.file_type, level.to, &entry.name, owner)?;
                if let (Some(made), FileType::Directory) = (made, entry.file_type) {
                    next.to = made;
                    inner = Some(next);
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

    /// Gives the copy and everything in it the rights that are right now.
    fn give_rights(&self, top: Level, is_folder: bool) -> Result<Pass> {
        let mut pass = Pass::default();
        self.give(&top, &mut pass)?;
        let mut levels = Vec::from_iter(is_folder.then_some(top));
        while let Some(level) = levels.last_mut() {
            let page = self
                .view
                .readdir(&self.root, level.from, level.cookie, 0, PAGE)?;
            let mut inner = None;
            for entry in &page.entries {
                self.go_on()?;
                level.cookie = entry.cookie;
                let to = match self.vfs.lookup(&self.root, level.to, &entry.name) {
                    // Left out.
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    to => to?.ino,
                };
                let next = self.below(level, entry.ino, &entry.name, to)?;
                self.give(&next, &mut pass)?;
                if entry.file_type == FileType::Directory {
                    inner = Some(next);
                    break;
                }
            }
            if let Some(inner) = inner {
                levels.push(inner);
            } else if page.eof {
                levels.pop();
            }
        }
        Ok(pass)
    }

    /// Gives the copy `at.to` its rights, if it does not have them. Where the names of a file disagree, only
    /// the owner may open it.
    fn give(&self, at: &Level, pass: &mut Pass) -> Result<()> {
        if !self.may_come_back(at.from)? {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "who may open one of the files was changed meanwhile; nothing was recovered",
            ));
        }
        let Given {
            mut rights,
            narrowed,
        } = self.rights(at)?;
        let (now, acl) = self.vfs.inode_and_acl(at.to)?;
        let is_link = now.file_type == FileType::Symlink;
        let narrowed = narrowed && !is_link;
        if now.file_type != FileType::Directory && now.nlink > 1 {
            let shared = pass.shared.entry(at.to);
            let (first, any) = shared.or_insert_with(|| (rights.clone(), narrowed));
            if *first != rights {
                *first = first.clone().closed();
                *any |= !is_link;
            }
            rights = first.clone();
        } else {
            pass.narrowed += u64::from(narrowed);
        }
        let has = Rights {
            uid: now.uid,
            gid: now.gid,
            // That of a link means nothing.
            mode: if is_link { rights.mode } else { now.mode.get() },
            acl,
        };
        if has == rights {
            return Ok(());
        }
        pass.changed = true;
        let mut set = SetAttr {
            uid: Some(rights.uid),
            gid: Some(rights.gid),
            ..SetAttr::default()
        };
        if is_link {
            self.vfs.setattr(&self.root, at.to, set)?;
            return Ok(());
        }
        if has.acl.is_some() {
            self.vfs.deleteacl(&self.root, at.to)?;
        }
        set.mode = Some(rights.mode);
        self.vfs.setattr(&self.root, at.to, set)?;
        // After the mode, which would change it.
        if let Some(acl) = &rights.acl {
            self.vfs.setacl(&self.root, at.to, acl)?;
        }
        Ok(())
    }

    /// The copy of one entry, which only root and its owner could open; a folder is empty. `None` for what
    /// is left out.
    fn copy_entry(
        &mut self,
        ino: InodeId,
        file_type: FileType,
        dir: InodeId,
        name: &[u8],
        owner: &Rights,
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
                    self.copy_content(ino, copy, owner)?;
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

    fn copy_content(&mut self, from: InodeId, to: InodeId, owner: &Rights) -> Result<()> {
        let size = self.view.getattr(from)?.size;
        // First, so that all the space counts for the owner from the start.
        let set = SetAttr {
            uid: Some(owner.uid),
            gid: Some(owner.gid),
            ..SetAttr::default()
        };
        self.vfs.setattr(&self.root, to, set)?;
        let whole = SetAttr {
            size: Some(size),
            ..SetAttr::default()
        };
        self.vfs.setattr(&self.root, to, whole)?;
        for (start, len) in self.view.data_ranges(from)? {
            let end = start.saturating_add(len).min(size);
            let mut at = start;
            while at < end {
                self.go_on()?;
                let step = u32::try_from(end - at).unwrap_or(STEP).min(STEP);
                let bytes = self.view.read(&self.root, from, at, step)?;
                if bytes.is_empty() {
                    return Err(super::ops::corrupt(format!(
                        "inode {from} ends early in the snapshot"
                    )));
                }
                self.vfs
                    .write(&self.root, to, at, &bytes, Durability::Volatile)?;
                at += bytes.len() as u64;
            }
        }
        self.done.bytes = self.done.bytes.saturating_add(size);
        Ok(())
    }

    /// Extended attributes and times of the copy `to`.
    fn finish(&self, from: InodeId, to: InodeId) -> Result<()> {
        for ns in NAMESPACES {
            for name in self.view.listxattr(&self.root, from, ns)? {
                let value = self.view.getxattr(&self.root, from, ns, &name)?;
                self.vfs
                    .setxattr(&self.root, to, ns, &name, &value, SetXattrFlags::Default)?;
            }
        }
        let then = self.view.getattr(from)?;
        let times = SetAttr {
            atime: Some(SetTime::At(then.atime)),
            mtime: Some(SetTime::At(then.mtime)),
            ..SetAttr::default()
        };
        self.vfs.setattr(&self.root, to, times).map(drop)
    }

    /// Removes the work folder `work` in `target`, with everything in it.
    fn remove_tree(&self, target: InodeId, work: InodeId) -> Result<()> {
        let mut path = vec![(target, Vec::new(), work)];
        while let Some((dir, name, ino)) = path.last().cloned() {
            self.go_on()?;
            // From the start each time, because what was there is gone.
            let page = self.vfs.readdir(&self.root, ino, 0, 0, PAGE)?;
            if page.entries.is_empty() {
                if ino == work {
                    break;
                }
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
        // Somebody may have renamed it, and given its name to a folder of theirs.
        for _ in 0..MOST_NAMES {
            let mut all = self.folders_in(target)?.into_iter();
            let Some((name, _)) = all.find(|(_, ino)| *ino == work) else {
                break;
            };
            match self.vfs.rmdir_of(&self.root, target, &name, work) {
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                done => return done,
            }
        }
        Err(Error::new(
            ErrorKind::NotFound,
            "the work folder is not where it was made",
        ))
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
