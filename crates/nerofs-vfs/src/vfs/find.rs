// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What a person deleted or looks for by name, in the bin of the SMB bridge and in the snapshots together
//! (`plan/phase-3/WP-3-MY-VERSIONS.md`, section 4).
//!
//! In the bin everything is done with the rights of the person, as if they did it through their share. For the
//! snapshots the rules of [`super::my_versions`] hold.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::rc::Rc;

use nerofs_core::id::InodeId;
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::profile::fold_name_key;
use nerofs_metadata::schema::FileType;
use nerofs_metadata::snapshot::SnapshotRecord;

use super::my_versions::{BIN, Person, is_private, nothing_there};
use super::recover::{MOST_NAMES, is_missing, labelled, mistake};
use super::snapshot::SnapshotView;
use super::{Attr, DirEntry, Vfs};
use crate::data::DataStore;

/// Rows that are kept in memory for one search.
const MOST_FOUND: usize = 5_000;
/// Bytes of their paths. A path can be thousands of times longer than a usual one.
const MOST_BYTES: usize = 4 << 20;
/// Folders inside each other that a search follows. A person can nest them thousands deep.
const MOST_DEEP: usize = 100;
/// Entries read from a folder at a time.
const PAGE: u32 = 256;

type Names = Vec<Vec<u8>>;

/// Something in the bin, for bringing back exactly that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InBin {
    /// Where it was, from the top of the share. This is also where it is in the bin.
    pub path: Names,
    /// Its inode.
    pub ino: InodeId,
    /// The change counter of that.
    pub change: u64,
}

/// Where something was found, for bringing it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoundIn {
    /// In the bin.
    Bin(InBin),
    /// In a snapshot, the newest that shows it, under [`Found::path`].
    Day(SnapshotRecord),
}

/// A file or folder that was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Where it was, from the top of the share.
    pub path: Names,
    /// What it is.
    pub file_type: FileType,
    /// Size of a file; for a folder in the bin, of all files in it; for one in a snapshot, 0.
    pub size: u64,
    /// For a folder in the bin, the files in it.
    pub files: Option<u64>,
    /// When it was deleted; for a snapshot, when that was taken.
    pub at: Timestamp,
    /// Whether something with that path exists today.
    pub there_today: bool,
    /// Where it is.
    pub place: FoundIn,
}

/// The answer of [`Vfs::find_for`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FoundList {
    /// What exists today first, then the newest first.
    pub found: Vec<Found>,
    /// Files in the bin that have no row yet, because the bridge has still to give them a readable name.
    pub nameless: u64,
    /// Whether everything was looked at.
    pub complete: bool,
}

/// What one search looks for and has found.
struct Search<'a> {
    person: &'a Person,
    /// Folded; empty for everything that was deleted.
    wanted: Vec<u8>,
    stop: &'a dyn Fn() -> bool,
    rows: BTreeMap<Names, Found>,
    /// Of the paths in `rows`.
    bytes: usize,
    nameless: u64,
    complete: bool,
}

impl Search<'_> {
    fn wants(&self, name: &[u8]) -> bool {
        // What is no text has no small and large letters.
        let name = std::str::from_utf8(name).map_or_else(|_| name.to_vec(), fold_name_key);
        self.wanted.is_empty()
            || name
                .windows(self.wanted.len())
                .any(|part| part == self.wanted)
    }

    /// Whether the search has to end now, incomplete.
    fn is_over(&mut self) -> bool {
        if self.rows.len() >= MOST_FOUND || self.bytes >= MOST_BYTES || (self.stop)() {
            self.complete = false;
        }
        !self.complete
    }

    /// Keeps the first one that was found with a path: it is the newest.
    fn add(&mut self, found: Found) {
        let length = found.path.iter().map(|name| name.len() + 1).sum::<usize>();
        if let Entry::Vacant(row) = self.rows.entry(found.path.clone()) {
            row.insert(found);
            self.bytes += length;
        }
    }
}

/// Whether a file in the bin has no name that its owner could know: an Apple device gives a file such a name right
/// before it deletes it, and the bridge gives it a readable one within the hour.
fn is_nameless(name: &[u8]) -> bool {
    let numbered = name.strip_prefix(b"Copy #").and_then(|rest| {
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        rest[digits..].strip_prefix(b" of ")
    });
    numbered.unwrap_or(name).starts_with(b".smbdelete")
}

/// What is in a folder of the bin.
#[derive(Default)]
struct Pile {
    files: u64,
    size: u64,
    newest: Option<Timestamp>,
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// What the person deleted, if `name` is empty; otherwise everything whose name contains it, however large and
    /// small letters are written. `bin` is the name under which the bridge keeps what this person deletes: only for a share
    /// whose files all belong to them, because otherwise the rights do not say whose a deleted file is.
    ///
    /// `stop` is asked often; once it says yes, the answer has what was found until then.
    ///
    /// # Errors
    ///
    /// `NotFound` if the share does not exist; engine errors.
    pub fn find_for(
        &self,
        person: &Person,
        bin: Option<&[u8]>,
        name: &str,
        stop: &dyn Fn() -> bool,
    ) -> Result<FoundList> {
        let mut search = Search {
            person,
            wanted: fold_name_key(name),
            stop,
            rows: BTreeMap::new(),
            bytes: 0,
            nameless: 0,
            complete: true,
        };
        self.walk_live_for(person, &[])?;
        if let Some(bin) = bin
            && let Some(bin) = self.bin(person, bin)?
        {
            self.find_in_bin(&mut search, bin)?;
        }
        match self.days_for(person) {
            Ok(days) => self.find_in_days(&mut search, &days)?,
            Err(e) if e.kind() == ErrorKind::Unsupported => {}
            Err(e) => return Err(e),
        }
        let mut found = Vec::from_iter(search.rows.into_values());
        // Stable: what has the same time stays in the order of the paths.
        found.sort_by_key(|f| (!f.there_today, std::cmp::Reverse(f.at)));
        Ok(FoundList {
            found,
            nameless: search.nameless,
            complete: search.complete,
        })
    }

    /// What the bridge keeps for `name`; `None` if there is nothing.
    fn bin(&self, person: &Person, name: &[u8]) -> Result<Option<InodeId>> {
        let mut at = self.walk_live_for(person, &[])?;
        for name in [BIN, name] {
            // A link is no folder, and is not followed.
            at = match self.lookup(person.who(), at.ino, name) {
                Ok(next) if next.file_type == FileType::Directory => next,
                Ok(_) => return Ok(None),
                Err(e) if is_closed(&e) => return Ok(None),
                Err(e) => return Err(e),
            };
        }
        Ok(Some(at.ino))
    }

    /// The entries of a folder, as the person sees them and as far as there is time; none if they may not look into
    /// it or it is gone.
    fn entries_now(&self, search: &mut Search<'_>, dir: InodeId) -> Result<Vec<DirEntry>> {
        let mut all: Vec<DirEntry> = Vec::new();
        let (mut cookie, mut verifier) = (0, 0);
        loop {
            let page = match self.readdir(search.person.who(), dir, cookie, verifier, PAGE) {
                Ok(page) => page,
                Err(e) if is_closed(&e) => return Ok(Vec::new()),
                Err(e) => return Err(e),
            };
            verifier = page.verifier;
            cookie = page.entries.last().map_or(cookie, |e| e.cookie);
            all.extend(page.entries);
            if page.eof || search.is_over() {
                return Ok(all);
            }
        }
    }

    fn is_there(&self, person: &Person, path: &[Vec<u8>]) -> Result<bool> {
        match self.walk_live_for(person, path) {
            Ok(_) => Ok(true),
            Err(e) if is_missing(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn find_in_bin(&self, search: &mut Search<'_>, bin: InodeId) -> Result<()> {
        // Folders to look at: where they were, and whether they are in a deleted folder.
        let mut folders = vec![(bin, Names::new(), false)];
        while let Some((dir, was, in_deleted)) = folders.pop() {
            for entry in self.entries_now(search, dir)? {
                if search.is_over() {
                    return Ok(());
                }
                let is_folder = entry.file_type == FileType::Directory;
                if is_private(&entry.name) || !(is_folder || entry.file_type == FileType::Regular) {
                    continue;
                }
                let Some((row, _)) = self.live_row(entry.ino)? else {
                    continue;
                };
                if row.uid != search.person.who().uid() {
                    continue;
                }
                if !is_folder && is_nameless(&entry.name) {
                    search.nameless += 1;
                    continue;
                }
                let path: Names = [&was[..], std::slice::from_ref(&entry.name)].concat();
                let is_wanted = search.wants(&entry.name);
                // The folders of the bin stay when a file is deleted in one that is still there.
                let is_deleted =
                    is_folder && !in_deleted && !self.is_there(search.person, &path)?;
                if is_wanted && (!is_folder || is_deleted) {
                    let attr = self.getattr(entry.ino)?;
                    // The rename into the bin changed the file.
                    let (mut size, mut files, mut at) = (attr.size, None, Some(attr.ctime));
                    if is_folder {
                        let pile = self.pile(search, entry.ino)?;
                        (size, files, at) = (pile.size, Some(pile.files), pile.newest);
                    }
                    if let Some(at) = at {
                        search.add(Found {
                            path: path.clone(),
                            file_type: entry.file_type,
                            size,
                            files,
                            at,
                            there_today: !is_folder && self.is_there(search.person, &path)?,
                            place: FoundIn::Bin(InBin {
                                path: path.clone(),
                                ino: entry.ino,
                                change: attr.change,
                            }),
                        });
                    }
                }
                // Without a name to look for, a deleted folder is one row.
                if !is_folder || (is_deleted && search.wanted.is_empty()) {
                    continue;
                }
                if path.len() < MOST_DEEP {
                    folders.push((entry.ino, path, in_deleted || is_deleted));
                } else {
                    search.complete = false;
                }
            }
        }
        Ok(())
    }

    /// What is in a folder of the bin, as far as there is time.
    fn pile(&self, search: &mut Search<'_>, folder: InodeId) -> Result<Pile> {
        let mut pile = Pile::default();
        let mut folders = vec![(folder, 0)];
        while let Some((dir, deep)) = folders.pop() {
            for entry in self.entries_now(search, dir)? {
                if search.is_over() {
                    return Ok(pile);
                }
                if is_private(&entry.name) {
                    continue;
                }
                match entry.file_type {
                    FileType::Directory if deep < MOST_DEEP => folders.push((entry.ino, deep + 1)),
                    FileType::Regular => {
                        let Some((row, _)) = self.live_row(entry.ino)? else {
                            continue;
                        };
                        if row.uid != search.person.who().uid() {
                            continue;
                        }
                        pile.files += 1;
                        pile.size = pile.size.saturating_add(row.size);
                        pile.newest = pile.newest.max(Some(self.getattr(entry.ino)?.ctime));
                    }
                    _ => {}
                }
            }
        }
        Ok(pile)
    }

    /// The days from the newest to the oldest. A folder that did not change between two of them is read once.
    fn find_in_days(&self, search: &mut Search<'_>, days: &[SnapshotRecord]) -> Result<()> {
        let mut read: BTreeMap<(InodeId, u64), Rc<Vec<DirEntry>>> = BTreeMap::new();
        for day in days.iter().rev() {
            let view = match self.snapshot_view(day.snapshot_id) {
                Ok(view) => view,
                // Deleted meanwhile.
                Err(e) if is_closed(&e) => continue,
                Err(e) => return Err(e),
            };
            match self.find_in_day(search, &view, day, &mut read) {
                Err(e) if is_closed(&e) => {}
                done => done?,
            }
            if search.is_over() {
                break;
            }
        }
        Ok(())
    }

    fn find_in_day(
        &self,
        search: &mut Search<'_>,
        view: &SnapshotView<'_, E, D, S>,
        day: &SnapshotRecord,
        read: &mut BTreeMap<(InodeId, u64), Rc<Vec<DirEntry>>>,
    ) -> Result<()> {
        let person = search.person;
        let top = view.walk_for(person, &[])?;
        let mut folders: Vec<(Attr, Names)> = vec![(top, Vec::new())];
        while let Some((folder, path)) = folders.pop() {
            // Of a folder that was read as it is here, only the folders in it can hold something new.
            let key = (folder.ino, folder.change);
            let before = read.get(&key).cloned();
            let is_new = before.is_none();
            let entries = match before {
                Some(entries) => entries,
                None => {
                    if !view.is_shown(person, folder.ino, FileType::Directory)? {
                        continue;
                    }
                    self.entries_then(search, view, folder.ino)?
                }
            };
            for entry in entries.iter() {
                if search.is_over() {
                    return Ok(());
                }
                let is_folder = entry.file_type == FileType::Directory;
                if is_private(&entry.name) {
                    continue;
                }
                let at: Names = [&path[..], std::slice::from_ref(&entry.name)].concat();
                // The rights are looked at only for what may get a row.
                let is_named = is_new && search.wants(&entry.name);
                let mut is_gone = false;
                if is_named && !search.rows.contains_key(&at) {
                    let lives = self.live_row(entry.ino)?.is_some();
                    // What was only moved was not deleted, and what the bin has is there.
                    let is_row = !(search.wanted.is_empty() && lives);
                    if is_row && view.is_theirs(person, entry.ino)? {
                        let there_today = self.is_there(person, &at)?;
                        is_gone = !there_today;
                        if is_gone || !search.wanted.is_empty() {
                            let attr = view.getattr(entry.ino)?;
                            search.add(Found {
                                path: at.clone(),
                                file_type: entry.file_type,
                                size: if is_folder { 0 } else { attr.size },
                                files: None,
                                at: day.created,
                                there_today,
                                place: FoundIn::Day(day.clone()),
                            });
                        }
                    }
                }
                if !is_folder || (is_gone && search.wanted.is_empty()) {
                    continue;
                }
                // A deleted folder that has its row already.
                if search.wanted.is_empty() && search.rows.get(&at).is_some_and(|r| !r.there_today)
                {
                    continue;
                }
                if at.len() < MOST_DEEP {
                    folders.push((view.getattr(entry.ino)?, at));
                } else {
                    search.complete = false;
                }
            }
            if is_new {
                // Later only the folders count.
                let folders = entries
                    .iter()
                    .filter(|e| e.file_type == FileType::Directory);
                read.insert(key, Rc::new(folders.cloned().collect()));
            }
        }
        Ok(())
    }

    fn entries_then(
        &self,
        search: &mut Search<'_>,
        view: &SnapshotView<'_, E, D, S>,
        dir: InodeId,
    ) -> Result<Rc<Vec<DirEntry>>> {
        let root = nerofs_core::principal::Principal::root();
        let (mut all, mut cookie) = (Vec::new(), 0);
        loop {
            let page = view.readdir(&root, dir, cookie, 0, PAGE)?;
            cookie = page.entries.last().map_or(cookie, |e| e.cookie);
            all.extend(page.entries);
            if page.eof || search.is_over() {
                return Ok(Rc::new(all));
            }
        }
    }

    /// Moves something out of the bin `bin` ([`Self::find_for`]) to where it was, with the rights of the person. Folders
    /// on the way that are gone are made again, for them alone. Nothing is replaced: if the name is taken, it gets
    /// `label` in brackets. Returns where it is now, from the top of the share.
    ///
    /// # Errors
    ///
    /// `NotFound` for what is not in the bin any more, is another file by now, or is not for the person;
    /// `InvalidArgument` if a file has the name of a folder on the way; as [`Self::rename`] and [`Self::mkdir`].
    pub fn take_from_bin(
        &self,
        person: &Person,
        bin: &[u8],
        what: &InBin,
        label: &str,
    ) -> Result<Names> {
        let who = person.who();
        let is_odd = |n: &Vec<u8>| matches!(&n[..], b"" | b"." | b"..") || is_private(n);
        let Some((name, folders)) = what.path.split_last() else {
            return Err(nothing_there());
        };
        if what.path.len() > MOST_DEEP || what.path.iter().any(is_odd) {
            return Err(nothing_there());
        }
        let mut from = self.bin(person, bin)?.ok_or_else(nothing_there)?;
        for folder in folders {
            let next = self.lookup(who, from, folder).map_err(hidden)?;
            if next.file_type != FileType::Directory {
                return Err(nothing_there());
            }
            from = next.ino;
        }
        let found = self.lookup(who, from, name).map_err(hidden)?;
        let is_folder = found.file_type == FileType::Directory;
        if (found.ino, found.change) != (what.ino, what.change)
            || found.uid != who.uid()
            || !(is_folder || found.file_type == FileType::Regular)
        {
            return Err(nothing_there());
        }
        let mut made = Vec::new();
        let done = self
            .folder_again(person, folders, &mut made)
            .and_then(|to| {
                for n in 0..=MOST_NAMES {
                    let new = match n {
                        0 => name.clone(),
                        1 => labelled(name, label, is_folder),
                        _ => labelled(name, &format!("{label}, {n}"), is_folder),
                    };
                    match self.rename_new_of(who, (from, name), (to, &new), (what.ino, what.change))
                    {
                        Ok(()) => return Ok(new),
                        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(hidden(e)),
                    }
                }
                Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "every name for it is taken",
                ))
            });
        match done {
            Ok(name) => {
                self.sync()?;
                Ok([folders, &[name]].concat())
            }
            Err(e) => {
                for (dir, name, ino) in made.into_iter().rev() {
                    // One that somebody uses by now stays.
                    if self.rmdir_of(who, dir, &name, ino).is_err() {
                        break;
                    }
                }
                Err(e)
            }
        }
    }

    /// The folder at `path` from the top of the share. What is missing is made, and written to `made`.
    fn folder_again(
        &self,
        person: &Person,
        path: &[Vec<u8>],
        made: &mut Vec<(InodeId, Vec<u8>, InodeId)>,
    ) -> Result<InodeId> {
        let who = person.who();
        let mut at = self.walk_live_for(person, &[])?.ino;
        for name in path {
            let next = match self.lookup(who, at, name) {
                Err(e) if e.kind() == ErrorKind::NotFound => match self.mkdir(who, at, name, 0o700)
                {
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => self.lookup(who, at, name)?,
                    Err(e) => return Err(e),
                    Ok(new) => {
                        made.push((at, name.clone(), new.ino));
                        new
                    }
                },
                found => found?,
            };
            if next.file_type != FileType::Directory {
                return Err(mistake(
                    "something else has the name of a folder it was in; rename that first",
                ));
            }
            at = next.ino;
        }
        Ok(at)
    }
}

/// Whether `e` says that something is gone or not for them, while a search goes on.
fn is_closed(e: &Error) -> bool {
    is_missing(e) || matches!(e.kind(), ErrorKind::Stale | ErrorKind::PermissionDenied)
}

/// In the bin, what is gone and what is not for them look the same.
fn hidden(e: Error) -> Error {
    if is_closed(&e) { nothing_there() } else { e }
}
