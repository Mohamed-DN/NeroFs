// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Old versions for the person behind a share, with that person's rights (`plan/phase-3/WP-3-MY-VERSIONS.md`).
//!
//! A snapshot remembers rights that somebody may have taken away since. So whatever is shown or brought back
//! must have been open to the person in the snapshot, and must be open to them today, wherever it is now.
//! What no longer exists has no rights today: it must have been theirs. Everything else looks as if it did
//! not exist.

use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::acl::Acl;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::profile::fold_name_key;
use nerofs_metadata::schema::{FileType, InodeRecord};
use nerofs_metadata::snapshot::SnapshotRecord;

use super::perm::{self, R, X};
use super::recover::{PathVersion, RecoverRequest, Recovered, is_missing};
use super::snapshot::SnapshotView;
use super::{Attr, SnapshotState, Vfs};
use crate::data::DataStore;

/// Where the SMB bridge puts what its users delete, in the folder that they see
/// (`packaging/smb-bridge/nerosmb-deleted`), with a folder for each of them.
pub(super) const BIN: &[u8] = b".nerosmb-deleted";
/// Where it keeps the tags of Apple devices.
const STREAMS: &[u8] = b".nerosmb-streams";

/// Whether `name` is one of those two. Every user of the bridge has the same number in its shared folder, so the
/// rights there do not say whose a deleted file is: nobody is told that these folders exist.
pub(super) fn is_private(name: &[u8]) -> bool {
    // A dataset can take large and small letters for the same.
    let folded = std::str::from_utf8(name).map(fold_name_key);
    folded.is_ok_and(|name| name == BIN || name == STREAMS)
}

/// For the administrator, who can see the folder on the disk.
pub(super) fn log_private() {
    tracing::info!(
        "the deleted files and the tags of the SMB bridge are left out: the rights do not say whose they are"
    );
}

/// The one person that a share acts for, and where the share begins.
#[derive(Debug, Clone)]
pub struct Person {
    /// Whom the share takes everybody for. Never root.
    who: Principal,
    /// The names from the root of the dataset to the top of the share.
    share: Vec<Vec<u8>>,
}

impl Person {
    /// `who` in the share that begins at `share`.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for root, who has every right and is no person.
    pub fn new(who: Principal, share: Vec<Vec<u8>>) -> Result<Self> {
        if who.is_root() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a share that acts for root is nobody's own",
            ));
        }
        Ok(Self { who, share })
    }

    pub(super) fn who(&self) -> &Principal {
        &self.who
    }

    pub(super) fn share(&self) -> &[Vec<u8>] {
        &self.share
    }
}

/// Names with what they name, and the cookie for more; none at the end.
pub type Shown = (Vec<(Vec<u8>, Attr)>, Option<u64>);

/// The one answer for what does not exist and for what the person may not see.
pub(super) fn nothing_there() -> Error {
    Error::new(ErrorKind::NotFound, "there is no such file or folder")
}

/// Refuses the names that lead out of a share, and those that nobody is told about.
fn inside(path: &[Vec<u8>]) -> Result<()> {
    let is_refused = |name: &Vec<u8>| matches!(&name[..], b"." | b"..") || is_private(name);
    if path.iter().any(is_refused) {
        return Err(nothing_there());
    }
    Ok(())
}

/// Anything that says "not for you" becomes [`nothing_there`].
fn hide(e: Error) -> Error {
    match e.kind() {
        ErrorKind::NotFound
        | ErrorKind::NotADirectory
        | ErrorKind::Stale
        | ErrorKind::PermissionDenied => nothing_there(),
        _ => e,
    }
}

impl<E, D, S> SnapshotView<'_, E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// The top of the share, if it is the same folder as today. After a space was closed, its path may belong to
    /// somebody else.
    fn top_for(&self, person: &Person) -> Result<Attr> {
        let then = self.resolve(&Principal::root(), &person.share)?;
        let now = self.vfs().resolve_live(&person.share)?;
        if then.ino != now.ino || then.file_type != FileType::Directory {
            return Err(nothing_there());
        }
        Ok(then)
    }

    /// Whether `who` could do `want` with `ino` in the snapshot, and can today. What is gone counts only if it
    /// was theirs.
    fn open_to(&self, who: &Principal, ino: InodeId, want: u32) -> Result<bool> {
        let may =
            |(inode, acl): &(InodeRecord, Option<Acl>)| perm::may(who, inode, acl.as_ref(), want);
        let then = self.inode_and_acl(ino)?;
        Ok(may(&then)
            && match self.vfs().live_row(ino)? {
                Some(today) => may(&today),
                None => then.0.uid == who.uid(),
            })
    }

    /// Whether `ino` was theirs in the snapshot, still is unless it is gone, and is open to them. Only such things
    /// come back: with anything else they would fill the limit of somebody else, or get what was taken from them.
    pub(super) fn is_theirs(&self, person: &Person, ino: InodeId) -> Result<bool> {
        let who = &person.who;
        let (then, _) = self.inode_and_acl(ino)?;
        let today = self.vfs().live_row(ino)?;
        if then.uid != who.uid() || today.is_some_and(|(t, _)| t.uid != who.uid()) {
            return Ok(false);
        }
        match then.file_type {
            FileType::Directory => self.open_to(who, ino, R | X),
            FileType::Regular => self.open_to(who, ino, R),
            // The rights of a link mean nothing.
            FileType::Symlink => Ok(true),
            _ => Ok(false),
        }
    }

    /// Whether a list shows `ino`: a folder that the person can look into, or something of theirs.
    pub(super) fn is_shown(
        &self,
        person: &Person,
        ino: InodeId,
        file_type: FileType,
    ) -> Result<bool> {
        if file_type == FileType::Directory {
            self.open_to(&person.who, ino, R | X)
        } else {
            self.is_theirs(person, ino)
        }
    }

    /// What the person finds at `path`, from the top of the share, whether or not they may open it.
    pub(super) fn walk_for(&self, person: &Person, path: &[Vec<u8>]) -> Result<Attr> {
        inside(path)?;
        let root = Principal::root();
        let mut at = self.top_for(person).map_err(hide)?;
        for name in path {
            if at.file_type != FileType::Directory || !self.open_to(&person.who, at.ino, X)? {
                return Err(nothing_there());
            }
            at = self.lookup(&root, at.ino, name).map_err(hide)?;
        }
        Ok(at)
    }

    /// Up to `limit` entries of the folder at `path`, after the one with the cookie `after`, and the cookie for
    /// more. Entries that the person may not see are missing, so a page can be short, or empty, before the last.
    ///
    /// # Errors
    ///
    /// `NotFound` for what does not exist or is not for the person; engine errors.
    pub fn folder_for(
        &self,
        person: &Person,
        path: &[Vec<u8>],
        after: u64,
        limit: u32,
    ) -> Result<Shown> {
        let folder = self.walk_for(person, path)?;
        let is_folder = folder.file_type == FileType::Directory;
        if !is_folder || !self.is_shown(person, folder.ino, FileType::Directory)? {
            return Err(nothing_there());
        }
        let page = self.readdir(&Principal::root(), folder.ino, after, 0, limit)?;
        let last = page.entries.last().map(|e| e.cookie);
        let mut shown = Vec::new();
        for entry in page.entries {
            if is_private(&entry.name) {
                log_private();
                continue;
            }
            if self.is_shown(person, entry.ino, entry.file_type)? {
                shown.push((entry.name, self.getattr(entry.ino)?));
            }
        }
        Ok((shown, last.filter(|_| !page.eof)))
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Row and ACL of `ino` today; `None` if it is gone.
    pub(super) fn live_row(&self, ino: InodeId) -> Result<Option<(InodeRecord, Option<Acl>)>> {
        match self.inode_and_acl(ino) {
            Ok(row) => Ok(Some(row).filter(|(inode, _)| inode.nlink > 0)),
            Err(e) if e.kind() == ErrorKind::Stale => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// What the person finds at `path` today, as through the share.
    pub(super) fn walk_live_for(&self, person: &Person, path: &[Vec<u8>]) -> Result<Attr> {
        inside(path)?;
        path.iter()
            .try_fold(self.resolve_live(&person.share)?, |at, name| {
                self.lookup(&person.who, at.ino, name)
            })
            .map_err(hide)
    }

    /// The folder at `path` today, if the person may put something like `file_type` there.
    pub(super) fn target_for(
        &self,
        person: &Person,
        path: &[Vec<u8>],
        file_type: FileType,
    ) -> Result<InodeId> {
        let folder = self.walk_live_for(person, path)?;
        let (row, acl) = self.live_row(folder.ino)?.ok_or_else(nothing_there)?;
        let is_folder = row.file_type == FileType::Directory;
        if is_folder && perm::may_add(&person.who, &row, acl.as_ref(), file_type) {
            Ok(folder.ino)
        } else {
            Err(nothing_there())
        }
    }

    /// The snapshots that show the share of the person, the oldest first.
    ///
    /// # Errors
    ///
    /// `Unsupported` for a dataset without snapshots; engine errors.
    pub fn days_for(&self, person: &Person) -> Result<Vec<SnapshotRecord>> {
        self.require_snapshots()?;
        let mut days = Vec::new();
        for snapshot in self.list_snapshots()? {
            if snapshot.state != SnapshotState::Live {
                continue;
            }
            let shown = self
                .snapshot_view(snapshot.snapshot_id)
                .and_then(|view| view.top_for(person));
            match shown {
                Ok(_) => days.push(snapshot),
                Err(e) if is_missing(&e) || e.kind() == ErrorKind::Stale => {}
                Err(e) => return Err(e),
            }
        }
        Ok(days)
    }

    /// As [`Self::path_versions`], for a path from the top of the share of the person and with their rights.
    /// Empty for what does not exist and for what is not for them.
    ///
    /// # Errors
    ///
    /// `Unsupported` for a dataset without snapshots; engine errors.
    pub fn versions_for(&self, person: &Person, path: &[Vec<u8>]) -> Result<Vec<PathVersion>> {
        self.versions(
            || self.walk_live_for(person, path),
            |view: &SnapshotView<'_, E, D, S>| {
                let at = view.walk_for(person, path)?;
                if view.is_shown(person, at.ino, at.file_type)? {
                    Ok(at)
                } else {
                    Err(nothing_there())
                }
            },
        )
    }

    /// As [`Self::recover_path`], with the rights of the person: `request.path` begins at the top of their share,
    /// and `request.to` is not used. What comes back is theirs, and so is everything in it; what is not is left out
    /// and counted. All this is looked at again right before the copy gets its name.
    ///
    /// # Errors
    ///
    /// `NotFound` for what does not exist or is not for the person; `InvalidArgument` if the folder it was in is gone
    /// or they may not add anything to it; the rest as [`Self::recover_path`].
    pub fn recover_for(
        &self,
        person: &Person,
        request: RecoverRequest<'_>,
        stop: &dyn Fn() -> bool,
    ) -> Result<Recovered> {
        let path = [&person.share, request.path].concat();
        let full = RecoverRequest {
            path: &path,
            to: None,
            ..request
        };
        self.recover_with(full, Some((person, request.path)), stop)
    }
}
