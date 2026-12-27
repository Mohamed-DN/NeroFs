// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What changed below one folder between two snapshots, and between a snapshot and today
//! (`plan/phase-3/WP-3-STORY.md`).
//!
//! The rows that a snapshot preserved are exactly those that changed after it, so one range read finds them. An
//! entry of a folder names its folder; the row of a file does not, so today's folder is read once to know where
//! the files are. From there the snapshots are visited from the newest to the oldest, each time by undoing what
//! changed.
//!
//! For a person the answer depends only on what they can see at each of the two moments, by the rules of
//! [`super::my_versions`]. What they cannot see at one of them is, for that moment, not there.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

use nerofs_core::id::{DomainId, InodeId, Lsn};
use nerofs_core::principal::Principal;
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::cow::{SnapRead, SnapshotSet, preserved_range};
use nerofs_metadata::engine::{Entry, MetadataEngine, ReadTxn};
use nerofs_metadata::manifest::read_manifest;
use nerofs_metadata::schema::{
    CookieEntry, EncryptedCookieEntry, FileType, InodeRecord, PREFIX_ACL, PREFIX_COOKIE,
    PREFIX_INODE, cookie_key, parse_cookie_key,
};
use nerofs_metadata::snapshot::{
    SnapshotRecord, SnapshotState, decode_preserved, is_protected_prefix, parse_preserved_key,
    preserved_key, protected_inode,
};

use super::my_versions::{Person, is_private, nothing_there};
use super::ops::corrupt;
use super::overlay::{
    Overlay, View, as_ref, data_ops, decode_cookie_entry, get_acl, get_inode_row,
};
use super::perm::{self, R, X};
use super::read::Reader;
use super::recover::is_missing;
use super::snapshot::{live_snapshot, load_snapshot_records, load_snapshot_set};
use super::{ApplierState, Vfs, poisoned};
use crate::data::DataStore;

/// Preserved rows that are looked at for one answer, those of the newest snapshots first.
const MOST_ROWS: usize = 500_000;
/// Folders below the folder, and files with a change somewhere in time, that are kept in memory.
const MOST_KEPT: usize = 300_000;
/// Things that differ between two moments.
const MOST_FOUND: usize = 100_000;
/// Bytes of the paths of an answer.
const MOST_BYTES: usize = 16 << 20;
/// Folders inside each other below the folder. A person can nest them thousands deep.
const MOST_DEEP: usize = 100;
/// Folders on the way up from a thing that is somewhere else.
const MOST_UP: usize = 4_096;
/// Pairs of snapshots of which the numbers are remembered.
const MOST_STORIES: usize = 4_096;
/// Between two tries for the applier's lock, if nobody says earlier that it is free.
const NAP: Duration = Duration::from_millis(5);
/// Rows read at a time.
const PAGE: usize = 512;

type Names = Vec<Vec<u8>>;
/// The row of a thing that the person sees.
type Shown = Option<Rc<InodeRecord>>;

/// How many things differ between two moments; see [`FolderChange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FolderChanges {
    /// Were not there before.
    pub new: u64,
    /// Files with another content, also if it is another file in the old one's place.
    pub changed: u64,
    /// Have another path. What is in a moved folder does not count.
    pub moved: u64,
    /// Are there no more, everything in them included.
    pub gone: u64,
}

impl FolderChanges {
    fn add(&mut self, change: FolderChange) {
        *match change {
            FolderChange::Gone => &mut self.gone,
            FolderChange::Changed => &mut self.changed,
            FolderChange::Moved => &mut self.moved,
            FolderChange::New => &mut self.new,
        } += 1;
    }
}

/// What happened to a thing, in the order of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FolderChange {
    /// It is there no more.
    Gone,
    /// It has another content, and perhaps another path too.
    Changed,
    /// It has another path only.
    Moved,
    /// It was not there.
    New,
}

/// The answer of [`Vfs::folder_story`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FolderStory {
    /// The snapshots that show the folder, the oldest first, each with what differs from the one before. `None` for
    /// the oldest, and where nobody looked.
    pub moments: Vec<(SnapshotRecord, Option<FolderChanges>)>,
    /// Today against the newest of them; `None` where nobody looked.
    pub today: Option<FolderChanges>,
    /// Whether the folder has this path today.
    pub there_today: bool,
}

/// A thing at one of two moments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderSide {
    /// From the top of the dataset, or of the share of the person.
    pub path: Names,
    /// Size of a file; 0 for anything else.
    pub size: u64,
    /// When its content was changed.
    pub mtime: Timestamp,
}

/// One difference between two moments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderDifference {
    /// What happened.
    pub change: FolderChange,
    /// What it is.
    pub file_type: FileType,
    /// Its number; that of the new file if another one took its place.
    pub ino: InodeId,
    /// As it was; `None` for what is new.
    pub then: Option<FolderSide>,
    /// As it is; `None` for what is gone.
    pub now: Option<FolderSide>,
    /// For a folder that is gone or new, what is in it and is no folder.
    pub files: Option<u64>,
}

impl FolderDifference {
    fn path(&self) -> Option<&Names> {
        self.then.as_ref().or(self.now.as_ref()).map(|s| &s.path)
    }
}

/// The answer of [`Vfs::folder_changes`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FolderCompared {
    /// How many of each, also of those that stand in one line with their folder.
    pub total: FolderChanges,
    /// By what happened, then by path.
    pub differences: Vec<FolderDifference>,
    /// Whether everything was looked at. If not, there can be more.
    pub complete: bool,
}

/// Why a comparison ends early.
enum Halt {
    /// There is no time left, or too much to look at.
    Stopped,
    Failed(Error),
}

impl From<Error> for Halt {
    fn from(e: Error) -> Self {
        Self::Failed(e)
    }
}

type Step<T> = std::result::Result<T, Halt>;

/// A snapshot, or today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Moment {
    id: u64,
    /// The first inode that did not exist.
    next: u64,
}

const TODAY: Moment = Moment {
    id: u64::MAX,
    next: u64::MAX,
};
/// Stands among the snapshots for what is logged and not applied yet: later than all of them, and before today.
const PENDING: u64 = u64::MAX - 1;

/// The changes of the rows that decide who sees what where, by the snapshot that preserved the old row.
struct Kept {
    /// All changes from this snapshot on are known.
    from: u64,
    /// For each inode or ACL that changed, the snapshots with an old row of it, the newest first.
    rows: HashMap<(u8, u64), Vec<u64>>,
    /// The same for the entries of folders, by folder and cookie.
    entries: BTreeMap<(u64, u64), Vec<u64>>,
    rows_in: BTreeMap<u64, Vec<u64>>,
    entries_in: BTreeMap<u64, Vec<(u64, u64)>>,
}

/// The snapshot of `list` through which the one with the number `id` reads.
fn first(list: Option<&Vec<u64>>, id: u64) -> Option<u64> {
    list?.iter().rev().copied().find(|epoch| *epoch >= id)
}

impl Kept {
    fn new() -> Self {
        Self {
            from: u64::MAX,
            rows: HashMap::new(),
            entries: BTreeMap::new(),
            rows_in: BTreeMap::new(),
            entries_in: BTreeMap::new(),
        }
    }

    /// `key` changed after the snapshot `epoch`. The newest come first.
    fn add(&mut self, epoch: u64, key: &[u8]) -> Result<()> {
        match key.first() {
            Some(&PREFIX_COOKIE) => {
                let (dir, cookie) = parse_cookie_key(key)?;
                let place = (dir.get(), cookie);
                self.entries.entry(place).or_default().push(epoch);
                self.entries_in.entry(epoch).or_default().push(place);
            }
            Some(&prefix @ (PREFIX_INODE | PREFIX_ACL)) => {
                let ino = protected_inode(key).ok_or_else(|| corrupt("row without an inode"))?;
                self.rows.entry((prefix, ino)).or_default().push(epoch);
                self.rows_in.entry(epoch).or_default().push(ino);
            }
            _ => {}
        }
        Ok(())
    }

    /// Where the row that `at` shows for `key` was preserved, `Some(None)` if nowhere; `None` if that is not known.
    fn find(&self, at: Moment, key: &[u8]) -> Option<Option<u64>> {
        if at.id < self.from {
            return None;
        }
        let list = match *key.first()? {
            PREFIX_COOKIE => {
                let (dir, cookie) = parse_cookie_key(key).ok()?;
                self.entries.get(&(dir.get(), cookie))
            }
            prefix @ (PREFIX_INODE | PREFIX_ACL) => self.rows.get(&(prefix, protected_inode(key)?)),
            _ => return None,
        };
        Some(first(list, at.id))
    }

    /// Whether the row of `ino` changed at any time that is known. Only of such files the place is kept.
    fn is_restless(&self, ino: u64) -> bool {
        self.rows.contains_key(&(PREFIX_INODE, ino)) || self.rows.contains_key(&(PREFIX_ACL, ino))
    }

    fn rows_between(&self, [a, b]: [Moment; 2]) -> BTreeSet<u64> {
        let lists = self.rows_in.range(a.id..b.id);
        lists.flat_map(|(_, l)| l.iter().copied()).collect()
    }

    fn entries_between(&self, [a, b]: [Moment; 2]) -> BTreeSet<(u64, u64)> {
        let lists = self.entries_in.range(a.id..b.id);
        lists.flat_map(|(_, l)| l.iter().copied()).collect()
    }
}

/// The dataset at one moment. As [`SnapRead`], but a row costs one look and not one for each newer snapshot.
struct Past<'l, 'o, T> {
    view: &'l View<'o, T>,
    set: &'l SnapshotSet,
    kept: &'l Kept,
    at: Moment,
}

impl<T: ReadTxn> Past<'_, '_, T> {
    fn preserved(&self, epoch: u64, key: &[u8]) -> Result<Option<Option<Vec<u8>>>> {
        let raw = self.view.snap.get(&preserved_key(epoch, key))?;
        raw.map(|raw| Ok(decode_preserved(&raw)?.map(<[u8]>::to_vec)))
            .transpose()
    }
}

impl<T: ReadTxn> ReadTxn for Past<'_, '_, T> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let is_kept = key.first().is_some_and(|p| is_protected_prefix(*p));
        if self.at == TODAY || !is_kept {
            return self.view.get(key);
        }
        if protected_inode(key).is_none_or(|ino| ino >= self.at.next) {
            return Ok(None);
        }
        match self.kept.find(self.at, key) {
            Some(Some(PENDING) | None) => {}
            Some(Some(epoch)) => {
                let old = self.preserved(epoch, key)?;
                return old.ok_or_else(|| corrupt("a preserved row vanished during a read"));
            }
            None => {
                for epoch in self.set.epochs().iter().filter(|e| e.id >= self.at.id) {
                    if let Some(old) = self.preserved(epoch.id, key)? {
                        return Ok(old);
                    }
                }
            }
        }
        // What is only logged came later.
        self.view.snap.get(key)
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if self.at == TODAY {
            return self.view.range(start, end, limit);
        }
        SnapRead::new(&self.view.snap, self.set, self.at.id)?.range(start, end, limit)
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        self.view.applied_lsn()
    }
}

/// A name that a thing has: the folder, the cookie in it, and the name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Name {
    dir: u64,
    cookie: u64,
    name: Rc<[u8]>,
}

impl Name {
    /// Whether it is the same name in the same folder. A cookie is another one after there and back.
    fn is_same(&self, other: &Self) -> bool {
        self.dir == other.dir && self.name == other.name
    }
}

/// A stored entry of a folder. Its name may still be sealed.
struct Row {
    dir: u64,
    cookie: u64,
    child: u64,
    file_type: FileType,
    raw: Vec<u8>,
}

/// A folder below the folder of the question.
#[derive(Debug, Clone)]
struct Folder {
    /// The folder of the question has the parent 0 and no name.
    place: Name,
    /// Whether the person sees it and what is in it. For the owner always.
    is_open: bool,
    /// Whether what is in it is known.
    is_read: bool,
}

type Folders = HashMap<u64, Folder>;

fn opens(folders: &Folders, dir: u64) -> bool {
    folders.get(&dir).is_some_and(|f| f.is_open)
}

/// The folders below the folder at one moment, and the files in them whose row changed at any time.
#[derive(Default)]
struct Tree {
    root: Option<u64>,
    folders: Folders,
    files: HashMap<u64, Vec<Name>>,
    /// Something was too deep to look at.
    is_cut: bool,
}

/// Where a thing is that is not below the folder at a moment. The path is `None` where the person may not look.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fate {
    /// It does not exist, or not for the person, or it is in the bin.
    Nowhere,
    /// It went with a folder around it.
    Carried(Option<Names>),
    /// It has a new place of its own.
    Elsewhere(Option<Names>),
}

/// Two moments, the older one first, and what may differ between them.
struct Pair<'t> {
    at: [Moment; 2],
    folders: [&'t Folders; 2],
    /// The names of files in open folders.
    names: [HashMap<u64, Vec<Name>>; 2],
    /// Folders that are not the same at both.
    dirs: BTreeSet<u64>,
    /// Entries of files with a place outside, for those that are missing at a moment.
    outside: [HashMap<u64, Vec<Row>>; 2],
}

/// A folder and a name in it.
type Spot = (u64, Rc<[u8]>);

/// What was found, before it is put in order.
struct Found {
    with_lines: bool,
    total: FolderChanges,
    /// Each with the moment at which it is there, if only at one, and the folder around it then.
    lines: Vec<(FolderDifference, Option<(usize, u64)>)>,
    bytes: usize,
    /// By moment, the folders that are only there then. Whatever is in them has no line of its own.
    whole: [HashSet<u64>; 2],
    /// How many files are in those that have a line.
    files: [HashMap<u64, u64>; 2],
    /// The files that are only there at one moment and whose spot has another file at the other, each with its line.
    loose: [BTreeMap<Spot, Option<usize>>; 2],
}

impl Found {
    fn new(with_lines: bool) -> Self {
        Self {
            with_lines,
            total: FolderChanges::default(),
            lines: Vec::new(),
            bytes: 0,
            whole: [HashSet::new(), HashSet::new()],
            files: [HashMap::new(), HashMap::new()],
            loose: [BTreeMap::new(), BTreeMap::new()],
        }
    }

    /// Makes one change of a file that is gone and another one that is new in its spot: so do programs that save by
    /// writing a new file and giving it the old name. If the look ended early (`is_whole` is not set), the new one may
    /// not have been reached: then nothing is said of the one that is gone.
    fn pair(&mut self, is_whole: bool) {
        let [gone, mut new] = std::mem::take(&mut self.loose);
        let mut dropped = BTreeSet::new();
        for (spot, old) in gone {
            let other = new.remove(&spot);
            if other.is_none() && is_whole {
                continue;
            }
            self.total.gone -= 1;
            if other.is_some() {
                self.total.new -= 1;
                self.total.changed += 1;
            }
            let Some(old) = old else {
                continue;
            };
            let Some(other) = other.flatten() else {
                dropped.insert(old);
                continue;
            };
            let now = self.lines.get(other).map(|(l, _)| (l.ino, l.now.clone()));
            if let (Some((ino, now)), Some((line, only))) = (now, self.lines.get_mut(old)) {
                (line.change, line.ino, line.now) = (FolderChange::Changed, ino, now);
                *only = None;
                dropped.insert(other);
            }
        }
        let mut at = 0..;
        self.lines
            .retain(|_| at.next().is_none_or(|i| !dropped.contains(&i)));
    }

    fn compared(self, complete: bool) -> FolderCompared {
        let (whole, files) = (self.whole, self.files);
        let own = self.lines.into_iter().filter_map(|(mut line, only)| {
            if let Some((i, around)) = only {
                if whole[i].contains(&around) {
                    return None;
                }
                if line.file_type == FileType::Directory {
                    line.files = Some(files[i].get(&line.ino.get()).copied().unwrap_or(0));
                }
            }
            Some(line)
        });
        let mut differences = Vec::from_iter(own);
        differences.sort_by(|a, b| (a.change, a.path()).cmp(&(b.change, b.path())));
        FolderCompared {
            total: self.total,
            differences,
            complete,
        }
    }
}

/// Two snapshots, each with the folder of the question in it.
type Between = [(u64, u64); 2];

/// What the administrator was told about two snapshots. It never changes, until something is erased for good. It
/// holds numbers only, no name and no path, and nothing that was worked out for a person.
#[derive(Default)]
pub(super) struct Stories(Mutex<BTreeMap<Between, FolderChanges>>);

impl Stories {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Between, FolderChanges>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn between(moments: &[(Moment, u64)]) -> impl Iterator<Item = Between> {
        let both =
            |w: &[(Moment, u64)]| Some([w.first()?, w.get(1)?].map(|(at, dir)| (at.id, *dir)));
        moments.windows(2).filter_map(both)
    }

    /// What is known of each of `moments` and the next one. Of the last and today nothing is.
    fn of(&self, moments: &[(Moment, u64)]) -> Vec<Option<FolderChanges>> {
        let all = self.lock();
        let mut known: Vec<_> = Self::between(moments)
            .map(|b| all.get(&b).copied())
            .collect();
        known.resize(moments.len(), None);
        known
    }

    /// Keeps `known` if nothing was erased meanwhile. That is asked under the lock, and an erase empties this after
    /// it closed its domains, so nothing old can come in behind it.
    fn keep(
        &self,
        moments: &[(Moment, u64)],
        known: &[Option<FolderChanges>],
        is_same: impl FnOnce() -> Result<bool>,
    ) -> Result<()> {
        let mut all = self.lock();
        if is_same()? {
            let new = Self::between(moments).zip(known);
            all.extend(new.filter_map(|(b, known)| Some((b, (*known)?))));
            while all.len() > MOST_STORIES {
                all.pop_first();
            }
        }
        Ok(())
    }

    /// Something was erased, or a snapshot was deleted.
    pub(super) fn clear(&self) {
        self.lock().clear();
    }
}

/// What one answer reads. All of it is one state of the dataset: later changes play no part.
struct Look<'a, E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    vfs: &'a Vfs<E, D, S>,
    view: View<'a, E::Read<'a>>,
    set: SnapshotSet,
    kept: Kept,
    /// Files with content that is in no manifest yet.
    unsaved: &'a BTreeSet<InodeId>,
    /// The erase domains that were closed when the look began.
    closed: &'a [DomainId],
    person: Option<&'a Person>,
    /// Where paths begin.
    top: u64,
    /// The path of the question.
    path: &'a [Vec<u8>],
    stop: &'a dyn Fn() -> bool,
    /// The time was over before the work began.
    is_late: bool,
    shown: RefCell<HashMap<(u64, u64), Shown>>,
    ways: RefCell<HashMap<(u64, u64), Fate>>,
}

fn inode(ino: u64) -> Result<InodeId> {
    InodeId::new(ino).ok_or_else(|| corrupt("inode number 0"))
}

fn joined(path: &[Vec<u8>], name: &[u8]) -> Names {
    [path, &[name.to_vec()]].concat()
}

impl<'a, E, D, S> Look<'a, E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    fn past(&self, at: Moment) -> Past<'_, 'a, E::Read<'a>> {
        Past {
            view: &self.view,
            set: &self.set,
            kept: &self.kept,
            at,
        }
    }

    /// Reads which rows changed since the snapshot `oldest`, as far as there is time and room.
    fn read_kept(&mut self, oldest: u64) -> Step<()> {
        let epochs = self.set.epochs().iter().map(|e| e.id);
        let mut left = MOST_ROWS;
        for epoch in Vec::from_iter(epochs.filter(|id| *id >= oldest))
            .into_iter()
            .rev()
        {
            for prefix in [PREFIX_INODE, PREFIX_ACL, PREFIX_COOKIE] {
                let (mut from, end) = preserved_range(epoch, prefix);
                loop {
                    self.go_on()?;
                    let rows = self.view.snap.range(as_ref(&from), as_ref(&end), PAGE)?;
                    let Some((last, _)) = rows.last() else {
                        break;
                    };
                    from = Bound::Excluded(last.clone());
                    left = left.checked_sub(rows.len()).ok_or(Halt::Stopped)?;
                    for (key, _) in &rows {
                        self.kept.add(epoch, parse_preserved_key(key)?.1)?;
                    }
                }
            }
            self.kept.from = epoch;
        }
        Ok(())
    }

    fn go_on(&self) -> Step<()> {
        if self.is_late || (self.stop)() {
            Err(Halt::Stopped)
        } else {
            Ok(())
        }
    }

    // What there is at a moment, and who sees it.

    /// The row of `ino`, if it has a name and its erase domain is open.
    fn row(&self, at: Moment, ino: u64) -> Result<Option<InodeRecord>> {
        let crypto = self.vfs.inner.crypto.as_deref();
        let row = get_inode_row(&self.past(at), inode(ino)?, crypto)?;
        let Some(row) = row.filter(|r| r.nlink > 0) else {
            return Ok(None);
        };
        let is_closed = crypto.map_or(Ok(false), |c| c.is_domain_sealed(row.domain_id))?;
        Ok((!is_closed).then_some(row))
    }

    fn may(
        &self,
        who: &Principal,
        at: Moment,
        ino: u64,
        row: &InodeRecord,
        want: u32,
    ) -> Result<bool> {
        let acl = get_acl(
            &self.past(at),
            inode(ino)?,
            self.vfs.inner.crypto.as_deref(),
        )?;
        Ok(perm::may(who, row, acl.as_ref(), want))
    }

    /// Whether a list shows it at that moment: as [`super::snapshot::SnapshotView::is_shown`].
    fn is_listed(&self, who: &Principal, at: Moment, ino: u64, row: &InodeRecord) -> Result<bool> {
        let is_theirs = row.uid == who.uid();
        match row.file_type {
            FileType::Directory => self.may(who, at, ino, row, R | X),
            FileType::Regular => Ok(is_theirs && self.may(who, at, ino, row, R)?),
            FileType::Symlink => Ok(is_theirs),
            _ => Ok(false),
        }
    }

    /// The row of `ino` at a moment, if the person could see it then and can today. What does not exist today must
    /// have been theirs.
    fn shown(&self, at: Moment, ino: u64) -> Result<Option<Rc<InodeRecord>>> {
        if let Some(known) = self.shown.borrow().get(&(at.id, ino)) {
            return Ok(known.clone());
        }
        let row = self.shown_now(at, ino)?.map(Rc::new);
        self.shown.borrow_mut().insert((at.id, ino), row.clone());
        Ok(row)
    }

    fn shown_now(&self, at: Moment, ino: u64) -> Result<Option<InodeRecord>> {
        let Some(row) = self.row(at, ino)? else {
            return Ok(None);
        };
        let Some(person) = self.person else {
            return Ok(Some(row));
        };
        let who = person.who();
        if !self.is_listed(who, at, ino, &row)? {
            return Ok(None);
        }
        let is_open_today = match (at == TODAY, self.row(TODAY, ino)?) {
            (true, _) => true,
            (_, Some(today)) => self.is_listed(who, TODAY, ino, &today)?,
            (_, None) => row.uid == who.uid(),
        };
        Ok(is_open_today.then_some(row))
    }

    /// Whether the person could go through the folder `ino`, and can today.
    fn is_passed(&self, at: Moment, ino: u64) -> Result<bool> {
        let (Some(person), Some(row)) = (self.person, self.row(at, ino)?) else {
            return Ok(self.person.is_none());
        };
        let who = person.who();
        Ok(self.may(who, at, ino, &row, X)?
            && match self.row(TODAY, ino)? {
                Some(today) => self.may(who, TODAY, ino, &today, X)?,
                None => row.uid == who.uid(),
            })
    }

    fn lookup(&self, at: Moment, dir: u64, name: &[u8]) -> Result<Option<u64>> {
        let reader = Reader {
            hides_sealed: true,
            ..self.vfs.reader()
        };
        // An erase waits for this lock to know that nobody uses a key any more.
        let _operation = self.vfs.overlay_read()?;
        match reader.lookup(&self.past(at), &Principal::root(), inode(dir)?, name) {
            Ok(found) => Ok(Some(found.ino.get())),
            Err(e) if is_missing(&e) || e.kind() == ErrorKind::Stale => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The top of the share, or of the dataset.
    fn share(&self, at: Moment) -> Result<Option<u64>> {
        let share = self.person.map_or(&[][..], |p| p.share());
        let mut dir = InodeId::ROOT.get();
        for name in share {
            match self.lookup(at, dir, name)? {
                Some(next) => dir = next,
                None => return Ok(None),
            }
        }
        let row = self.row(at, dir)?;
        Ok(row
            .is_some_and(|r| r.file_type == FileType::Directory)
            .then_some(dir))
    }

    /// The folder of the question at a moment, if the person can look into it. The top of a share must be the
    /// same folder as today.
    fn folder(&self, at: Moment) -> Result<Option<u64>> {
        if self.share(at)? != Some(self.top) {
            return Ok(None);
        }
        let mut dir = self.top;
        for name in self.path {
            if !self.is_passed(at, dir)? {
                return Ok(None);
            }
            match self.lookup(at, dir, name)? {
                Some(next) => dir = next,
                None => return Ok(None),
            }
        }
        let row = self.shown(at, dir)?;
        Ok(row
            .is_some_and(|r| r.file_type == FileType::Directory)
            .then_some(dir))
    }

    // Entries of folders.

    fn decode(&self, dir: u64, cookie: u64, raw: Vec<u8>) -> Result<Row> {
        let (child, file_type) = if self.vfs.inner.crypto.is_some() {
            let entry = EncryptedCookieEntry::decode(&raw)?;
            (entry.child, entry.file_type)
        } else {
            let entry = CookieEntry::decode(&raw)?;
            (entry.child, entry.file_type)
        };
        Ok(Row {
            dir,
            cookie,
            child: child.get(),
            file_type,
            raw,
        })
    }

    /// The name of an entry; `None` for those that nobody is told about.
    fn name(&self, at: Moment, row: &Row) -> Result<Option<Name>> {
        let crypto = self.vfs.inner.crypto.as_deref();
        let dir = inode(row.dir)?;
        let name = if crypto.is_some() {
            let Some(folder) = get_inode_row(&self.past(at), dir, crypto)? else {
                return Ok(None);
            };
            // As in `lookup`.
            let _operation = self.vfs.overlay_read()?;
            decode_cookie_entry(&row.raw, dir, row.cookie, folder.domain_id, crypto)?.name
        } else {
            CookieEntry::decode(&row.raw)?.name
        };
        Ok((!is_private(&name)).then(|| Name {
            dir: row.dir,
            cookie: row.cookie,
            name: name.into(),
        }))
    }

    fn entry(&self, at: Moment, (dir, cookie): (u64, u64)) -> Result<Option<Row>> {
        let raw = self.past(at).get(&cookie_key(inode(dir)?, cookie))?;
        raw.map(|raw| self.decode(dir, cookie, raw)).transpose()
    }

    /// Calls `f` with every entry of the folders from `dirs.0` to before `dirs.1`, until it says that it is enough.
    fn each_entry(
        &self,
        at: Moment,
        dirs: (u64, u64),
        mut f: impl FnMut(Row) -> Step<bool>,
    ) -> Step<()> {
        let past = self.past(at);
        let start = |dir: u64| [&[PREFIX_COOKIE][..], &dir.to_be_bytes()].concat();
        let (low, high) = (dirs.0, dirs.1.min(at.next));
        if low >= high {
            return Ok(());
        }
        let end = start(high);
        let mut from = Bound::Included(start(low));
        loop {
            self.go_on()?;
            let end = Bound::Excluded(&end[..]);
            let rows = if at == TODAY {
                self.view.range(as_ref(&from), end, PAGE)?
            } else {
                self.view.snap.range(as_ref(&from), end, PAGE)?
            };
            let Some((last, _)) = rows.last() else {
                break;
            };
            from = Bound::Excluded(last.clone());
            for (key, raw) in rows {
                // One that changed since is found below.
                if at != TODAY && self.kept.find(at, &key) != Some(None) {
                    continue;
                }
                let (dir, cookie) = parse_cookie_key(&key)?;
                if f(self.decode(dir.get(), cookie, raw)?)? {
                    return Ok(());
                }
            }
        }
        if at != TODAY {
            for (place, list) in self.kept.entries.range((low, 0)..(high, 0)) {
                self.go_on()?;
                if first(Some(list), at.id).is_none() {
                    continue;
                }
                let raw = past.get(&cookie_key(inode(place.0)?, place.1))?;
                if let Some(raw) = raw
                    && f(self.decode(place.0, place.1, raw)?)?
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Whether `ino` had this name at both moments.
    fn is_kept_name(&self, at: [Moment; 2], name: &Name, ino: u64) -> Result<bool> {
        let list = self.kept.entries.get(&(name.dir, name.cookie));
        if first(list, at[0].id).is_none_or(|epoch| epoch >= at[1].id) {
            return Ok(name.dir < at[0].next);
        }
        // It can have been away in between.
        for at in at {
            if name.dir >= at.next || self.lookup(at, name.dir, &name.name)? != Some(ino) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Where a folder is, from where paths begin.
    fn way(&self, at: Moment, ino: u64) -> Step<Fate> {
        if let Some(known) = self.ways.borrow().get(&(at.id, ino)) {
            return Ok(known.clone());
        }
        let way = self.climb(at, ino)?;
        self.ways.borrow_mut().insert((at.id, ino), way.clone());
        Ok(way)
    }

    fn climb(&self, at: Moment, ino: u64) -> Step<Fate> {
        let (mut names, mut is_seen, mut dir) = (Names::new(), true, ino);
        for _ in 0..MOST_UP {
            self.go_on()?;
            is_seen = is_seen && self.shown(at, dir)?.is_some();
            if dir == self.top {
                names.reverse();
                return Ok(Fate::Elsewhere(is_seen.then_some(names)));
            }
            let Some(row) = self.row(at, dir)? else {
                return Ok(Fate::Nowhere);
            };
            if dir == InodeId::ROOT.get() {
                break;
            }
            let parent = row
                .parent
                .ok_or_else(|| corrupt("directory without a parent"))?;
            let mut entry = None;
            self.each_entry(at, (parent.get(), parent.get().saturating_add(1)), |row| {
                let is_it = row.child == dir;
                if is_it {
                    entry = Some(row);
                }
                Ok(is_it)
            })?;
            let name = entry.map(|row| self.name(at, &row)).transpose()?;
            let Some(name) = name.flatten() else {
                return Ok(Fate::Nowhere);
            };
            names.push(name.name.to_vec());
            dir = parent.get();
        }
        Ok(Fate::Elsewhere(None))
    }

    // The folder at one moment, and from one to the one before.

    fn has_room(tree: &Tree) -> Step<()> {
        if tree.folders.len() + tree.files.len() < MOST_KEPT {
            Ok(())
        } else {
            Err(Halt::Stopped)
        }
    }

    fn deep(tree: &Tree, mut dir: u64) -> usize {
        let mut deep = 0;
        while deep <= MOST_DEEP
            && let Some(folder) = tree.folders.get(&dir)
        {
            deep += 1;
            dir = folder.place.dir;
        }
        deep
    }

    /// Puts the folder `ino` in its place, with everything in it. `loose` has those that were taken out of another
    /// place: what is in them is known.
    fn put(
        &self,
        tree: &mut Tree,
        loose: &mut Folders,
        at: Moment,
        ino: u64,
        place: Name,
    ) -> Step<()> {
        let mut left = vec![(ino, Some(place))];
        while let Some((ino, place)) = left.pop() {
            self.go_on()?;
            Self::has_room(tree)?;
            if let Some(place) = place {
                let known = loose.remove(&ino).or_else(|| tree.folders.remove(&ino));
                let folder = match known {
                    Some(known) => Folder { place, ..known },
                    None => Folder {
                        place,
                        is_open: self.shown(at, ino)?.is_some(),
                        is_read: false,
                    },
                };
                tree.folders.insert(ino, folder);
            }
            let deep = Self::deep(tree, ino);
            let Some(folder) = tree.folders.get_mut(&ino) else {
                continue;
            };
            if !folder.is_open || folder.is_read {
                continue;
            }
            folder.is_read = true;
            if deep > MOST_DEEP {
                tree.is_cut = true;
                continue;
            }
            self.each_entry(at, (ino, ino.saturating_add(1)), |row| {
                let is_folder = row.file_type == FileType::Directory;
                if (is_folder || self.kept.is_restless(row.child))
                    && let Some(name) = self.name(at, &row)?
                {
                    if is_folder {
                        left.push((row.child, Some(name)));
                    } else {
                        let names = tree.files.entry(row.child).or_default();
                        names.push(name);
                    }
                    if left.len() + tree.files.len() > MOST_KEPT {
                        return Err(Halt::Stopped);
                    }
                }
                Ok(false)
            })?;
        }
        Ok(())
    }

    /// Takes away what cannot be reached from the folder any more.
    fn prune(tree: &mut Tree) {
        let mut known: HashMap<u64, bool> = HashMap::new();
        for start in tree.folders.keys() {
            let (mut way, mut at) = (Vec::new(), *start);
            let is_in = loop {
                if let Some(known) = known.get(&at) {
                    break *known;
                }
                if tree.root == Some(at) {
                    break true;
                }
                // Before the rest, so that a circle in damaged rows ends.
                known.insert(at, false);
                way.push(at);
                match tree.folders.get(&at) {
                    Some(f) if opens(&tree.folders, f.place.dir) => at = f.place.dir,
                    _ => break false,
                }
            };
            known.extend(way.into_iter().map(|ino| (ino, is_in)));
        }
        let root = tree.root;
        let is_in = |ino: &u64| root == Some(*ino) || known.get(ino) == Some(&true);
        tree.folders.retain(|ino, _| is_in(ino));
        let folders = &tree.folders;
        tree.files.retain(|_, names| {
            names.retain(|n| opens(folders, n.dir));
            !names.is_empty()
        });
    }

    /// Turns `tree` from the moment `at[1]` into that of `at[0]`, when `root` was the folder, and finds what differs.
    fn compare(
        &self,
        tree: &mut Tree,
        at: [Moment; 2],
        root: Option<u64>,
        found: &mut Found,
    ) -> Step<()> {
        self.shown.borrow_mut().clear();
        self.ways.borrow_mut().clear();
        let old = tree.folders.clone();
        let rows = self.kept.rows_between(at);
        let mut dirs = BTreeSet::new();
        let mut names = [HashMap::new(), HashMap::new()];
        // The names at the later moment of the files that lose or get one.
        let mut before: HashMap<u64, Vec<Name>> = HashMap::new();
        let (mut loose, mut places) = (Folders::new(), Vec::new());

        for place in self.kept.entries_between(at) {
            self.go_on()?;
            if !opens(&old, place.0) {
                continue;
            }
            let mut sides = [None, None];
            for (side, at) in sides.iter_mut().zip(at) {
                if let Some(row) = self.entry(at, place)? {
                    *side = self.name(at, &row)?.map(|n| (n, row.child, row.file_type));
                }
            }
            if sides[0] == sides[1] {
                continue;
            }
            for (i, side) in sides.into_iter().enumerate().rev() {
                let Some((name, child, file_type)) = side else {
                    continue;
                };
                if file_type == FileType::Directory {
                    dirs.insert(child);
                    if i == 0 {
                        places.push((child, name));
                    } else if let Some(folder) = tree.folders.remove(&child) {
                        loose.insert(child, folder);
                    }
                    continue;
                }
                let now = tree.files.entry(child).or_default();
                before.entry(child).or_insert_with(|| now.clone());
                if i == 0 {
                    now.push(name.clone());
                } else {
                    now.retain(|n| (n.dir, n.cookie) != place);
                }
                add(&mut names[i], child, name);
            }
        }
        for ino in &rows {
            for folders in [&mut tree.folders, &mut loose] {
                if let Some(folder) = folders.get_mut(ino) {
                    self.go_on()?;
                    folder.is_open = self.shown(at[0], *ino)?.is_some();
                    folder.is_read &= folder.is_open;
                }
            }
        }
        if root != tree.root {
            if let Some(ino) = tree.root
                && let Some(folder) = tree.folders.remove(&ino)
            {
                loose.insert(ino, folder);
            }
            tree.root = root;
            places.extend(root.map(|ino| (ino, root_place())));
        }
        for (ino, place) in places {
            self.put(tree, &mut loose, at[0], ino, place)?;
        }
        let opened = |ino: &&u64| {
            let folder = tree.folders.get(*ino);
            folder.is_some_and(|f| f.is_open && !f.is_read)
        };
        for ino in Vec::from_iter(rows.iter().filter(opened)) {
            let place = tree.folders.get(ino).map(|f| f.place.clone());
            if let Some(place) = place {
                self.put(tree, &mut loose, at[0], *ino, place)?;
            }
        }
        Self::prune(tree);

        let folders = [&tree.folders, &old];
        for i in 0..2 {
            for (ino, folder) in folders[i] {
                let other = folders[1 - i].get(ino);
                // A new folder around it has no old rows.
                if other.is_some_and(|f| !f.place.is_same(&folder.place)) {
                    dirs.insert(*ino);
                }
                if folder.is_open && !other.is_some_and(|f| f.is_open) {
                    dirs.insert(*ino);
                    self.each_entry(at[i], (*ino, ino.saturating_add(1)), |row| {
                        if row.file_type != FileType::Directory
                            && let Some(name) = self.name(at[i], &row)?
                        {
                            add(&mut names[i], row.child, name);
                            if names[i].len() > MOST_FOUND {
                                return Err(Halt::Stopped);
                            }
                        }
                        Ok(false)
                    })?;
                }
            }
        }
        // All names of a file, also those that are the same at both moments.
        let mut files: BTreeSet<u64> = rows.iter().chain(before.keys()).copied().collect();
        files.extend(names.iter().flat_map(|n| n.keys()));
        for ino in &files {
            let now = tree.files.get(ino);
            for (i, list) in [now, before.get(ino).or(now)].into_iter().enumerate() {
                for name in list.into_iter().flatten() {
                    if opens(folders[i], name.dir) {
                        add(&mut names[i], *ino, name.clone());
                    }
                }
            }
        }
        // An entry can have changed in a folder that was somewhere else at the first moment.
        names[0].retain(|_, list: &mut Vec<Name>| {
            list.retain(|n| opens(folders[0], n.dir));
            !list.is_empty()
        });
        if dirs.len() + names[0].len().max(names[1].len()) > MOST_FOUND {
            return Err(Halt::Stopped);
        }
        let mut pair = Pair {
            at,
            folders,
            names,
            dirs,
            outside: [HashMap::new(), HashMap::new()],
        };
        self.look_for_links(&mut pair)?;
        self.look_outside(&mut pair)?;
        self.judge(&pair, found)
    }

    /// Adds the other names of hard links that never changed: nothing is kept of those.
    fn look_for_links(&self, pair: &mut Pair<'_>) -> Step<()> {
        let mut linked = HashSet::new();
        for i in 0..2 {
            for ino in pair.names[i].keys() {
                self.go_on()?;
                if !self.kept.is_restless(*ino)
                    && self.shown(pair.at[i], *ino)?.is_some_and(|r| r.nlink > 1)
                {
                    linked.insert(*ino);
                }
            }
        }
        if linked.is_empty() {
            return Ok(());
        }
        for i in 0..2 {
            for (dir, folder) in pair.folders[i] {
                if !folder.is_open {
                    continue;
                }
                self.each_entry(pair.at[i], (*dir, dir.saturating_add(1)), |row| {
                    if linked.contains(&row.child)
                        && let Some(name) = self.name(pair.at[i], &row)?
                    {
                        add(&mut pair.names[i], row.child, name);
                    }
                    Ok(false)
                })?;
            }
        }
        Ok(())
    }

    /// Finds the names of the files that seem to be missing at one of the moments.
    fn look_outside(&self, pair: &mut Pair<'_>) -> Step<()> {
        for i in 0..2 {
            let at = pair.at[i];
            let mut missing = HashSet::new();
            for ino in pair.names[1 - i].keys() {
                self.go_on()?;
                if !pair.names[i].contains_key(ino) && self.shown(at, *ino)?.is_some() {
                    missing.insert(*ino);
                }
            }
            if missing.is_empty() {
                continue;
            }
            let (folders, outside) = (pair.folders[i], &mut pair.outside[i]);
            let mut keep = |row: Row| {
                if missing.contains(&row.child) && !opens(folders, row.dir) {
                    outside.entry(row.child).or_default().push(row);
                }
                Ok(false)
            };
            for place in self.kept.entries_between(pair.at) {
                self.go_on()?;
                if !opens(folders, place.0)
                    && let Some(row) = self.entry(at, place)?
                {
                    keep(row)?;
                }
            }
            // What is in a folder that is newer than the first moment has no old rows.
            if i == 1 {
                self.each_entry(at, (pair.at[0].next, at.next), &mut keep)?;
            }
        }
        Ok(())
    }

    /// Reads the folder as it is today.
    fn begin(&self, tree: &mut Tree, root: Option<u64>) -> Step<()> {
        tree.root = root;
        match root {
            Some(ino) => self.put(tree, &mut Folders::new(), TODAY, ino, root_place()),
            None => Ok(()),
        }
    }

    /// Fills `known`: what differs between each of `moments` and the next one, and between the last and today. What is
    /// there already is right and costs nothing.
    fn story(
        &mut self,
        now: Option<u64>,
        moments: &[(Moment, u64)],
        known: &mut [Option<FolderChanges>],
    ) -> Step<()> {
        let missing = |(_, known): &(_, &Option<FolderChanges>)| known.is_none();
        let Some(((oldest, _), _)) = moments.iter().zip(&*known).find(missing) else {
            return Ok(());
        };
        // With too many rows the newer snapshots are still known.
        match self.read_kept(oldest.id) {
            Ok(()) | Err(Halt::Stopped) => {}
            failed => return failed,
        }
        let mut tree = Tree::default();
        self.begin(&mut tree, now)?;
        // The moment of the tree, and that after the pair.
        let (mut stands, mut next) = (TODAY, (TODAY, now));
        for ((at, root), known) in moments.iter().zip(known).rev() {
            let (later, later_root) = std::mem::replace(&mut next, (*at, Some(*root)));
            if known.is_some() {
                continue;
            }
            if at.id < self.kept.from {
                break;
            }
            if stands != later {
                let mut passed = Found::new(false);
                self.compare(&mut tree, [later, stands], later_root, &mut passed)?;
            }
            let mut found = Found::new(false);
            self.compare(&mut tree, [*at, later], Some(*root), &mut found)?;
            if tree.is_cut {
                break;
            }
            *known = Some(found.total);
            stands = *at;
        }
        Ok(())
    }

    // What the differences mean.

    fn path_of(&self, folders: &Folders, dir: u64) -> Names {
        let (mut names, mut at) = (Names::new(), dir);
        while let Some(folder) = folders.get(&at).filter(|_| names.len() <= MOST_UP)
            && folder.place.dir != 0
        {
            names.push(folder.place.name.to_vec());
            at = folder.place.dir;
        }
        names.reverse();
        [self.path, &names].concat()
    }

    /// Where a name leads that is the same at the other moment `i`: its folder is somewhere else then.
    fn carried(&self, pair: &Pair<'_>, i: usize, name: &Name) -> Step<Fate> {
        if opens(pair.folders[i], name.dir) {
            let path = joined(&self.path_of(pair.folders[i], name.dir), &name.name);
            return Ok(Fate::Carried(Some(path)));
        }
        Ok(match self.fate_of_folder(pair, i, name.dir)? {
            Fate::Nowhere => Fate::Nowhere,
            Fate::Carried(path) | Fate::Elsewhere(path) => {
                Fate::Carried(path.map(|p| joined(&p, &name.name)))
            }
        })
    }

    /// Where a folder is at the moment `i`, at which it is not below the folder and open.
    fn fate_of_folder(&self, pair: &Pair<'_>, i: usize, ino: u64) -> Step<Fate> {
        let (mut names, mut dir) = (Names::new(), ino);
        let way = loop {
            self.go_on()?;
            if self.shown(pair.at[i], dir)?.is_none() {
                return Ok(Fate::Nowhere);
            }
            if dir != ino && opens(pair.folders[i], dir) {
                break Fate::Elsewhere(Some(self.path_of(pair.folders[i], dir)));
            }
            let place = pair.folders[1 - i].get(&dir).map(|f| &f.place);
            match place {
                Some(place)
                    if place.dir != 0
                        && names.len() <= MOST_UP
                        && self.is_kept_name(pair.at, place, dir)? =>
                {
                    names.push(place.name.to_vec());
                    dir = place.dir;
                }
                _ => break self.way(pair.at[i], dir)?,
            }
        };
        names.reverse();
        Ok(match way {
            Fate::Elsewhere(path) if dir == ino => Fate::Elsewhere(path),
            Fate::Elsewhere(path) | Fate::Carried(path) => {
                Fate::Carried(path.map(|p| [p, names].concat()))
            }
            Fate::Nowhere => Fate::Nowhere,
        })
    }

    /// The same for a file with these names at the other moment.
    fn fate_of_file(&self, pair: &Pair<'_>, i: usize, ino: u64, names: &[Name]) -> Step<Fate> {
        if self.shown(pair.at[i], ino)?.is_none() {
            return Ok(Fate::Nowhere);
        }
        // Of several places the first one in the order of paths, and one that is seen before all others.
        let mut best: Option<Option<Names>> = None;
        for name in names {
            if self.is_kept_name(pair.at, name, ino)?
                && let Fate::Carried(path) = self.carried(pair, i, name)?
            {
                best = Some(first_path(best.take(), path));
            }
        }
        if let Some(path) = best {
            return Ok(Fate::Carried(path));
        }
        for row in pair.outside[i].get(&ino).into_iter().flatten() {
            let Some(name) = self.name(pair.at[i], row)? else {
                continue;
            };
            // Where it was linked all the time says nothing about what happened.
            let other = pair.at[1 - i];
            if row.dir < other.next && self.lookup(other, row.dir, &name.name)? == Some(ino) {
                continue;
            }
            if let Fate::Elsewhere(path) = self.way(pair.at[i], row.dir)? {
                let path = path.map(|p| joined(&p, &name.name));
                best = Some(first_path(best.take(), path));
            }
        }
        Ok(best.map_or(Fate::Nowhere, Fate::Elsewhere))
    }

    /// Whether the content of a file is another one.
    fn is_changed(&self, at: [Moment; 2], ino: u64, rows: [&InodeRecord; 2]) -> Result<bool> {
        let [a, b] = rows;
        if a.file_type != FileType::Regular
            || (a.size, a.mtime, a.change) == (b.size, b.mtime, b.change)
        {
            return Ok(false);
        }
        if a.size != b.size {
            return Ok(true);
        }
        if a.size == 0 {
            return Ok(false);
        }
        let ino = inode(ino)?;
        if at[1] == TODAY && self.unsaved.contains(&ino) {
            return Ok(true);
        }
        // The times are not to be trusted: whoever writes can set them back.
        let [a_bytes, b_bytes] = [at[0], at[1]].map(|at| read_manifest(&self.past(at), ino));
        Ok(match (a_bytes?, b_bytes?) {
            (Some(a), Some(b)) => a != b && !self.vfs.inner.data.is_same_content(ino, &a, &b)?,
            _ => a.mtime != b.mtime,
        })
    }

    fn judge(&self, pair: &Pair<'_>, found: &mut Found) -> Step<()> {
        for ino in &pair.dirs {
            self.go_on()?;
            let sides = pair.folders.map(|f| f.get(ino).filter(|f| f.is_open));
            let place = |i: usize| sides[i].map(|f| &f.place);
            let path = |i: usize| Some(self.path_of(pair.folders[i], *ino));
            let fates = match (place(0), place(1)) {
                (None, None) => continue,
                (Some(a), Some(b)) if a.is_same(b) => continue,
                (Some(_), Some(_)) => [0, 1].map(|i| Fate::Elsewhere(path(i))),
                (Some(_), None) => [
                    Fate::Elsewhere(path(0)),
                    self.fate_of_folder(pair, 1, *ino)?,
                ],
                (None, Some(_)) => [
                    self.fate_of_folder(pair, 0, *ino)?,
                    Fate::Elsewhere(path(1)),
                ],
            };
            self.tell(pair, *ino, fates, None, found)?;
        }
        let all: BTreeSet<u64> = pair.names.iter().flat_map(|n| n.keys().copied()).collect();
        let spots: [HashSet<Spot>; 2] = [0, 1].map(|i| {
            let names = pair.names[i].values().flatten();
            HashSet::from_iter(names.map(|n| (n.dir, Rc::clone(&n.name))))
        });
        for ino in all {
            self.go_on()?;
            let mut lists: [&[Name]; 2] = [&[], &[]];
            for i in 0..2 {
                if self.shown(pair.at[i], ino)?.is_some() {
                    lists[i] = pair.names[i].get(&ino).map_or(&[], |l| l);
                }
            }
            // The path of the first one, in the order of paths.
            let path = |i: usize, name: &Name| {
                let folder = self.path_of(pair.folders[i], name.dir);
                let spot = (name.dir, Rc::clone(&name.name));
                (joined(&folder, &name.name), spot)
            };
            let one = |i: usize| lists[i].iter().map(|n| path(i, n)).min();
            let (mut spot, mut fates) = (None, [Fate::Nowhere, Fate::Nowhere]);
            match (one(0), one(1)) {
                (None, None) => continue,
                (Some(a), Some(b)) => {
                    let mut kept = lists[0].iter().filter_map(|a| {
                        let same = lists[1].iter().find(|b| a.is_same(b))?;
                        Some([path(0, a).0, path(1, same).0])
                    });
                    fates = match kept.next() {
                        Some(first) => kept
                            .fold(first, |best, next| best.min(next))
                            .map(|p| Fate::Carried(Some(p))),
                        None => [a.0, b.0].map(|p| Fate::Elsewhere(Some(p))),
                    };
                }
                (Some(a), None) => {
                    fates[1] = self.fate_of_file(pair, 1, ino, lists[0])?;
                    (spot, fates[0]) = (Some(a.1), Fate::Elsewhere(Some(a.0)));
                }
                (None, Some(b)) => {
                    fates[0] = self.fate_of_file(pair, 0, ino, lists[1])?;
                    (spot, fates[1]) = (Some(b.1), Fate::Elsewhere(Some(b.0)));
                }
            }
            // Only what has another file in its spot can be paired.
            let is_taken = |s: &Spot| spots.iter().all(|all| all.contains(s));
            self.tell(pair, ino, fates, spot.map(|s| (is_taken(&s), s)), found)?;
        }
        found.pair(true);
        Ok(())
    }

    /// Counts what happened to a thing that is below the folder at one of the moments at least, and writes its line.
    /// `spot`: for a file that is missing at one of them, where it is at the other, and whether another one is there.
    fn tell(
        &self,
        pair: &Pair<'_>,
        ino: u64,
        fates: [Fate; 2],
        spot: Option<(bool, Spot)>,
        found: &mut Found,
    ) -> Step<()> {
        let rows = [self.shown(pair.at[0], ino)?, self.shown(pair.at[1], ino)?];
        let is_own = !fates.iter().any(|f| matches!(f, Fate::Carried(_)));
        let (change, [then, now]) = match (fates, &rows) {
            ([Fate::Elsewhere(Some(path)), Fate::Nowhere], [Some(row), _]) => {
                if self.person.is_some_and(|p| p.who().uid() != row.uid) {
                    return Ok(());
                }
                (FolderChange::Gone, [Some(path), None])
            }
            (
                [
                    Fate::Elsewhere(Some(a)) | Fate::Carried(Some(a)),
                    Fate::Elsewhere(Some(b)) | Fate::Carried(Some(b)),
                ],
                [Some(row), Some(today)],
            ) => {
                if self.is_changed(pair.at, ino, [row, today])? {
                    (FolderChange::Changed, [Some(a), Some(b)])
                } else if is_own {
                    (FolderChange::Moved, [Some(a), Some(b)])
                } else {
                    return Ok(());
                }
            }
            // It lives on where the person may not look. It is not gone, and that it is somewhere is not told.
            ([_, Fate::Elsewhere(None)], _) if self.person.is_some() => return Ok(()),
            // It came from where the person cannot look: they do not hear that it was there.
            (
                [
                    Fate::Nowhere | Fate::Elsewhere(None) | Fate::Carried(None),
                    Fate::Elsewhere(Some(path)),
                ],
                _,
            ) => (FolderChange::New, [None, Some(path)]),
            _ => return Ok(()),
        };
        found.total.add(change);
        let whole = match change {
            FolderChange::Gone => Some(0),
            FolderChange::New => Some(1),
            _ => None,
        };
        let file_type = rows.iter().flatten().next().map(|r| r.file_type);
        let file_type = file_type.ok_or_else(|| corrupt("a difference without a row"))?;
        let dir = spot.as_ref().map_or(0, |(_, spot)| spot.0);
        if let (Some(i), FileType::Regular, Some((true, spot))) = (whole, file_type, spot) {
            let line = found.with_lines.then_some(found.lines.len());
            found.loose[i].insert(spot, line);
        }
        if !found.with_lines {
            return Ok(());
        }
        let is_folder = file_type == FileType::Directory;
        let mut only = None;
        if let Some(i) = whole {
            let place = pair.folders[i].get(&ino).map(|f| f.place.dir);
            let around = if is_folder { place.unwrap_or(0) } else { dir };
            only = Some((i, around));
            if is_folder {
                found.whole[i].insert(ino);
            } else if found.whole[i].contains(&around) {
                // All folders were told before the first file.
                let mut top = around;
                while let Some(folder) = pair.folders[i].get(&top)
                    && found.whole[i].contains(&folder.place.dir)
                {
                    top = folder.place.dir;
                }
                *found.files[i].entry(top).or_default() += 1;
                return Ok(());
            }
        }
        let side = |path: Option<Names>, row: &Option<Rc<InodeRecord>>| {
            let row = row.as_ref()?;
            Some(FolderSide {
                path: path?,
                size: if file_type == FileType::Regular {
                    row.size
                } else {
                    0
                },
                mtime: row.mtime,
            })
        };
        let line = FolderDifference {
            change,
            file_type,
            ino: inode(ino)?,
            then: side(then, &rows[0]),
            now: side(now, &rows[1]),
            files: None,
        };
        for side in [&line.then, &line.now].into_iter().flatten() {
            found.bytes += side.path.iter().map(|n| n.len() + 32).sum::<usize>();
        }
        found.lines.push((line, only));
        if found.bytes > MOST_BYTES {
            return Err(Halt::Stopped);
        }
        Ok(())
    }
}

fn root_place() -> Name {
    Name {
        dir: 0,
        cookie: 0,
        name: [].into(),
    }
}

fn add(names: &mut HashMap<u64, Vec<Name>>, ino: u64, name: Name) {
    let list = names.entry(ino).or_default();
    if !list.contains(&name) {
        list.push(name);
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// The applier's lock; `None` if there is no time left before a checkpoint lets it go.
    fn applier_until(
        &self,
        stop: &dyn Fn() -> bool,
    ) -> Result<Option<MutexGuard<'_, ApplierState>>> {
        loop {
            match self.inner.applier.try_lock() {
                Ok(applier) => return Ok(Some(applier)),
                Err(TryLockError::Poisoned(_)) => return Err(poisoned("applier")),
                Err(TryLockError::WouldBlock) if stop() => return Ok(None),
                // The applier says when it is through with a step. Others that hold the lock do not.
                Err(TryLockError::WouldBlock) => {
                    let control = self.inner.lock_control()?;
                    let woken = self.inner.drained.wait_timeout(control, NAP);
                    drop(woken.map_err(|_| poisoned("applier control"))?);
                }
            }
        }
    }

    /// Runs `f` on one state of the dataset: that of now, with what is logged and not applied yet. No lock is held
    /// meanwhile, except for a moment for each name.
    fn look<T>(
        &self,
        person: Option<&Person>,
        path: &[Vec<u8>],
        stop: &dyn Fn() -> bool,
        f: impl FnOnce(&mut Look<'_, E, D, S>) -> Result<T>,
    ) -> Result<T> {
        self.require_snapshots()?;
        if path
            .iter()
            .any(|n| matches!(&n[..], b"" | b"." | b"..") || is_private(n))
        {
            return Err(nothing_there());
        }
        let crypto = self.inner.crypto.as_deref();
        let closed = self.closed_domains()?;
        let (mut overlay, mut keys) = (Overlay::default(), BTreeSet::new());
        let mut unsaved = BTreeSet::new();
        let is_late;
        let (pending, snap) = {
            // No checkpoint runs meanwhile, so what is unsaved is so in this state too. Without the lock nothing is
            // compared.
            let applier = self.applier_until(stop)?;
            is_late = applier.is_none();
            let logged = self.overlay_read()?;
            unsaved.append(&mut self.inner.data.unsaved_files()?);
            (
                logged.take(Lsn::new(0), Lsn::new(u64::MAX), usize::MAX, u64::MAX),
                self.inner.snapshot()?,
            )
        };
        for logged in pending {
            unsaved.extend(data_ops(&logged.record).iter().map(|op| op.id()));
            keys.extend(logged.kvs.iter().map(|(key, _)| key.clone()));
            // Of a write only the rows are needed. Its content is not held while the answer is made.
            overlay.hide(logged.lsn, logged.kvs.to_vec());
        }
        let mut kept = Kept::new();
        for key in &keys {
            kept.add(PENDING, key)?;
        }
        kept.from = PENDING;
        let set = load_snapshot_set(&snap, crypto)?;
        let mut look = Look {
            vfs: self,
            view: View {
                overlay: &overlay,
                snap,
            },
            set,
            kept,
            unsaved: &unsaved,
            closed: &closed,
            person,
            top: 0,
            path,
            stop,
            is_late,
            shown: RefCell::default(),
            ways: RefCell::default(),
        };
        look.top = look.share(TODAY)?.ok_or_else(nothing_there)?;
        let done = f(&mut look);
        // Of an erase that began meanwhile nothing may be told, and half of it is no answer.
        if self.closed_domains()? != closed {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "the files changed while the server looked at them",
            ));
        }
        done
    }

    /// What changed below the folder at `path` from each snapshot to the next, and from the newest to today. For
    /// `person` with their rights, and `path` from the top of their share; without one for the administrator, and
    /// from the top of the dataset. The bin of the SMB bridge is nowhere.
    ///
    /// `stop` is asked often; once it says yes, the older snapshots have no numbers.
    ///
    /// # Errors
    ///
    /// `NotFound` if the folder is there neither today nor in a snapshot, or not for the person; `Unsupported` for a
    /// dataset without snapshots; `Unavailable` if an erase began meanwhile; engine errors.
    pub fn folder_story(
        &self,
        person: Option<&Person>,
        path: &[Vec<u8>],
        stop: &dyn Fn() -> bool,
    ) -> Result<FolderStory> {
        self.look(person, path, stop, |look| {
            let now = look.folder(TODAY)?;
            let mut moments = Vec::new();
            let records = load_snapshot_records(&look.view.snap, self.inner.crypto.as_deref())?;
            for record in records {
                let at = Moment {
                    id: record.snapshot_id,
                    next: record.alloc_next,
                };
                if record.state == SnapshotState::Live
                    && let Some(root) = look.folder(at)?
                {
                    moments.push((record, at, root));
                }
            }
            if moments.is_empty() && now.is_none() {
                return Err(nothing_there());
            }
            let places: Vec<_> = moments.iter().map(|(_, at, root)| (*at, *root)).collect();
            // For a person the rights of today decide also about what was between two snapshots: nothing is kept.
            let mut known = if person.is_none() {
                self.inner.stories.of(&places)
            } else {
                vec![None; places.len()]
            };
            match look.story(now, &places, &mut known) {
                Ok(()) | Err(Halt::Stopped) => {}
                Err(Halt::Failed(e)) => return Err(e),
            }
            let mut story = FolderStory {
                moments: moments
                    .into_iter()
                    .map(|(record, ..)| (record, None))
                    .collect(),
                today: known.last().copied().flatten(),
                there_today: now.is_some(),
            };
            if person.is_none() {
                let is_same = || Ok(self.closed_domains()? == look.closed);
                self.inner.stories.keep(&places, &known, is_same)?;
            }
            for ((_, since), change) in story.moments.iter_mut().skip(1).zip(known) {
                *since = change;
            }
            Ok(story)
        })
    }

    /// Every difference below the folder at `path` between the snapshot `id` and today. The rest is as in
    /// [`Self::folder_story`], and the folder must be in the snapshot.
    ///
    /// # Errors
    ///
    /// As there; `Stale` if there is no such snapshot.
    pub fn folder_changes(
        &self,
        person: Option<&Person>,
        path: &[Vec<u8>],
        id: u64,
        stop: &dyn Fn() -> bool,
    ) -> Result<FolderCompared> {
        self.look(person, path, stop, |look| {
            let record = live_snapshot(&look.view.snap, id, self.inner.crypto.as_deref());
            let record = record.map_err(|e| match e.kind() {
                ErrorKind::NotFound => Error::new(ErrorKind::Stale, "no such snapshot"),
                _ => e,
            })?;
            let at = Moment {
                id,
                next: record.alloc_next,
            };
            let root = look.folder(at)?.ok_or_else(nothing_there)?;
            let now = look.folder(TODAY)?;
            let (mut tree, mut found) = (Tree::default(), Found::new(true));
            let done = look
                .read_kept(id)
                .and_then(|()| look.begin(&mut tree, now))
                .and_then(|()| look.compare(&mut tree, [at, TODAY], Some(root), &mut found));
            match done {
                Ok(()) => Ok(found.compared(!tree.is_cut)),
                Err(Halt::Stopped) => {
                    found.pair(false);
                    Ok(found.compared(false))
                }
                Err(Halt::Failed(e)) => Err(e),
            }
        })
    }
}

/// The first of the places so far and one more; a place that is seen comes before one that is not.
fn first_path(best: Option<Option<Names>>, path: Option<Names>) -> Option<Names> {
    match (best.flatten(), path) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
