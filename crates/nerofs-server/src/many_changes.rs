// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Notices when one user deletes or rewrites many old files at once, and keeps a snapshot from before
//! (`plan/phase-3/WP-3-BRAKE.md`). Nobody is ever blocked: the calls count in memory, and a thread for each dataset
//! does the rest. Keeping a snapshot makes everybody who writes wait for a moment, as the schedule does. Whatever goes
//! wrong in the counting, the call of the client has its own result.
//!
//! Two locks. `state` is held for moments only and never during work on a disk. `desk` is held by whoever changes the
//! file or the mark of a snapshot: the thread, `changes ok`, and somebody who keeps or deletes that snapshot by hand.
//! `desk` is always taken first.

use std::collections::HashMap;
use std::io::ErrorKind as IoKind;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use nerofs_core::config::ManyChangesConfig;
use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::time::{Clock, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_vfs::vfs::{SnapshotOrigin, SnapshotRecord, SnapshotState};
use nerofs_vfs::{Attr, FileType, Gone, Moved};
use serde::{Deserialize, Serialize};

use crate::alerts::{read_small, save};
use crate::maintenance::attempt;

/// Only files at least so old count, in seconds.
const OLD: i64 = 3600;
/// A birth time may be ahead of the clock by so much and still be one of just now.
const CLOCK_SLACK: i64 = 300;
/// The two windows, each as parts of so many seconds.
const MINUTES: (u64, usize) = (60, 10);
const HOURS: (u64, usize) = (3600, 24);
/// A file that was counted is not counted again for this long, in seconds.
const ONE_WINDOW: u64 = 86_400;
/// Most users whose changes are counted at a time.
const MAX_USERS: usize = 256;
/// Most users that an incident names. The changes of others are not added to it.
const MAX_NAMED: usize = 16;
/// Most snapshots of an incident: two for each user.
const MAX_KEPT: usize = 2 * MAX_NAMED;
/// Places for files that were counted, in groups of [`WAYS`].
const COUNTED: usize = 8192;
const WAYS: usize = 4;
/// Folders of which is known whether they are in a bin, how long that is believed, in seconds, and how far up it is
/// looked for.
const MAX_FOLDERS: usize = 1024;
const FOLDER_KNOWN: u64 = 60;
const MAX_CLIMB: usize = 64;
/// A new file may begin a little before the old end and still only be longer: some clients write whole pages.
const PAGE: u64 = 64 << 10;
/// How often the thread looks at an open incident.
const TICK: Duration = Duration::from_secs(60);
/// The largest file that is read.
const MAX_FILE: u64 = 16 << 10;
const VERSION: u32 = 1;

/// Where the SMB bridge keeps what people deleted.
const BIN: &[u8] = b".nerosmb-deleted";

/// What happened to an old file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum What {
    Deleted,
    Rewritten,
    Replaced,
}

/// A change that counts once the call has succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) struct Change {
    uid: u32,
    ino: InodeId,
    what: What,
    /// The file is still there and may change again.
    stays: bool,
    /// The number of the last journal record before the call. A snapshot has the number of its own record, so this tells
    /// without any clock which snapshots are older.
    before: u64,
}

/// What this module asks a dataset about its folders.
pub(crate) trait Folders {
    /// The folder above; the top is above itself.
    fn above(&self, folder: InodeId) -> Option<InodeId>;
    /// What has `name` in `folder`.
    fn child(&self, folder: InodeId, name: &[u8]) -> Option<InodeId>;
}

/// What this module does with the snapshots of a dataset.
pub(crate) trait Keeper {
    /// `Unsupported` if the dataset can have none.
    fn list(&self) -> Result<Vec<SnapshotRecord>>;
    fn keep(&self, id: u64, keep: bool) -> Result<(SnapshotRecord, bool)>;
    fn take(&self, name: &str) -> Result<SnapshotRecord>;
    /// The number of the last journal record.
    fn journal_end(&self) -> u64;
}

/// Files of the last hour, known by their numbers: those are given in order and never again.
#[derive(Debug, Default)]
struct Young {
    /// Every file from this number on is young until `until`, in seconds of the clock that nobody sets.
    from: AtomicU64,
    until: AtomicU64,
    change: Mutex<()>,
}

impl Young {
    fn covers(&self, ino: InodeId, now: u64) -> bool {
        let until = self.until.load(Ordering::SeqCst);
        now < until
            && ino.get() >= self.from.load(Ordering::SeqCst)
            && self.until.load(Ordering::SeqCst) == until
    }

    /// `ino` is young until `until`, and so is every later one.
    fn learn(&self, ino: InodeId, now: u64, until: u64) {
        let _guard = lock(&self.change);
        if self.covers(ino, now) {
            return;
        }
        // Nobody may see the new number with the old time.
        self.until.store(0, Ordering::SeqCst);
        self.from.store(ino.get(), Ordering::SeqCst);
        self.until.store(until, Ordering::SeqCst);
    }
}

/// The files that were counted lately. Looking takes no lock; only whoever holds `state` changes it.
#[derive(Debug)]
struct Counted(Box<[(AtomicU64, AtomicU64)]>);

impl Counted {
    fn new() -> Self {
        Self((0..COUNTED).map(|_| Default::default()).collect())
    }

    /// One number for a file and a user. Two that share one are as good as impossible.
    fn key(uid: u32, ino: InodeId) -> u64 {
        const fn mix(mut x: u64) -> u64 {
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            x ^ (x >> 31)
        }
        mix(ino.get().wrapping_add(mix(u64::from(uid).wrapping_add(1)))).max(1)
    }

    fn group(&self, key: u64) -> &[(AtomicU64, AtomicU64)] {
        let groups = COUNTED / WAYS;
        let at = usize::try_from(key % groups as u64).unwrap_or(0) * WAYS;
        self.0.get(at..at + WAYS).unwrap_or_default()
    }

    fn holds(&self, key: u64, now: u64) -> bool {
        self.group(key).iter().any(|(k, at)| {
            k.load(Ordering::Acquire) == key && {
                // One second more, so that 0 is an empty place.
                let at = at.load(Ordering::Acquire);
                at != 0 && now.saturating_add(1).saturating_sub(at) < ONE_WINDOW
            }
        })
    }

    fn add(&self, key: u64, now: u64) {
        let oldest = self
            .group(key)
            .iter()
            .min_by_key(|(_, at)| at.load(Ordering::Acquire));
        if let Some((k, at)) = oldest {
            at.store(0, Ordering::Release);
            k.store(key, Ordering::Release);
            at.store(now.saturating_add(1), Ordering::Release);
        }
    }

    fn clear(&self) {
        for (_, at) in &self.0 {
            at.store(0, Ordering::Release);
        }
    }
}

/// How many files were changed, and the first change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Tally {
    deleted: u64,
    rewritten: u64,
    replaced: u64,
    /// See [`Change::before`].
    before: u64,
    /// When, by the wall clock.
    since: i64,
}

impl Tally {
    const fn all(&self) -> u64 {
        self.deleted
            .saturating_add(self.rewritten)
            .saturating_add(self.replaced)
    }

    fn add(&mut self, what: What) {
        let n = match what {
            What::Deleted => &mut self.deleted,
            What::Rewritten => &mut self.rewritten,
            What::Replaced => &mut self.replaced,
        };
        *n = n.saturating_add(1);
    }
}

/// The last parts of a window, each with its number since the start of the clock.
#[derive(Debug)]
struct Window {
    secs: u64,
    parts: Box<[(u64, Tally)]>,
}

impl Window {
    fn new((secs, parts): (u64, usize)) -> Self {
        Self {
            secs,
            parts: vec![(0, Tally::default()); parts].into(),
        }
    }

    fn add(&mut self, now: u64, c: &Change, wall: i64) {
        let part = now / self.secs;
        let place = usize::try_from(part % self.parts.len() as u64).unwrap_or(0);
        let Some((number, tally)) = self.parts.get_mut(place) else {
            return;
        };
        // One that looked at the clock before the others may come after them.
        if *number < part || tally.all() == 0 {
            *number = part;
            *tally = Tally {
                before: c.before,
                since: wall,
                ..Tally::default()
            };
        }
        // Two calls at once may end in another order than they began.
        tally.before = tally.before.min(c.before);
        tally.add(c.what);
    }

    /// Everything in the window that ends at `now`.
    fn sum(&self, now: u64) -> Tally {
        let last = now / self.secs;
        let long = self.parts.len() as u64;
        let mut parts: Vec<_> = self
            .parts
            .iter()
            .filter(|(n, t)| t.all() > 0 && last.saturating_sub(*n) < long)
            .collect();
        parts.sort_by_key(|(n, _)| *n);
        let mut all = Tally::default();
        for (i, (_, t)) in parts.into_iter().enumerate() {
            if i == 0 {
                all = *t;
                continue;
            }
            all.deleted = all.deleted.saturating_add(t.deleted);
            all.rewritten = all.rewritten.saturating_add(t.rewritten);
            all.replaced = all.replaced.saturating_add(t.replaced);
            all.before = all.before.min(t.before);
        }
        all
    }
}

#[derive(Debug)]
struct User {
    minutes: Window,
    hours: Window,
    last: u64,
}

impl User {
    fn new() -> Self {
        Self {
            minutes: Window::new(MINUTES),
            hours: Window::new(HOURS),
            last: 0,
        }
    }
}

/// A snapshot of an incident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Held {
    id: u64,
    name: String,
    /// It has its mark from here, so it is given back here. One that somebody else keeps is not.
    marked: bool,
}

/// Why an incident has no snapshot, or not all that it should have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NoSnapshot {
    /// The dataset can have none.
    PlainFiles,
    /// It did not work; it is tried again.
    Failed,
    /// Somebody deleted one or gave it back to the schedule. Then no other one is kept.
    ByHand,
}

/// Many files were changed, and nobody has said yet that it was meant. Also the file of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Incident {
    version: u32,
    /// The first change of the day, by the wall clock.
    since: i64,
    /// See [`Change::before`]. The first change of all users that are named.
    before: u64,
    deleted: u64,
    rewritten: u64,
    replaced: u64,
    /// Who did it, in the order in which each went over a limit.
    users: Vec<u32>,
    /// There are more users over a limit. Their changes are not in the numbers.
    others: bool,
    /// The oldest first.
    kept: Vec<Held>,
    /// From before each of these records a snapshot is still to be kept.
    wanted: Vec<u64>,
    no_snapshot: Option<NoSnapshot>,
    /// The end of the journal when the server was stopped in order; only in the file. If it is another one at the start,
    /// somebody may have kept a snapshot meanwhile, and nobody would know here.
    stopped: Option<u64>,
}

impl Incident {
    fn new() -> Self {
        Self {
            version: VERSION,
            since: i64::MAX,
            before: u64::MAX,
            deleted: 0,
            rewritten: 0,
            replaced: 0,
            users: Vec::new(),
            others: false,
            kept: Vec::new(),
            wanted: Vec::new(),
            no_snapshot: None,
            stopped: None,
        }
    }

    /// `uid` went over a limit: `day` is what it changed in 24 hours, and `burst` where the journal was before a fast
    /// beginning. Whether another snapshot is to be kept: one for each, unless the ones there are old enough.
    fn join(&mut self, uid: u32, day: &Tally, burst: Option<u64>) -> bool {
        self.users.push(uid);
        self.add(day);
        self.since = self.since.min(day.since);
        let first = self.before;
        self.before = first.min(day.before);
        let older = |at: &u64| *at < first;
        let count = self.wanted.len();
        self.wanted.extend(Some(day.before).filter(older));
        self.wanted
            .extend(burst.filter(|at| *at != day.before).filter(older));
        self.wanted.len() > count
    }

    fn add(&mut self, t: &Tally) {
        self.deleted = self.deleted.saturating_add(t.deleted);
        self.rewritten = self.rewritten.saturating_add(t.rewritten);
        self.replaced = self.replaced.saturating_add(t.replaced);
    }

    fn parse(bytes: &[u8]) -> std::result::Result<Self, String> {
        let i: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if i.version != VERSION {
            return Err(format!("it has version {}", i.version));
        }
        let named = |s: &Held| nerofs_metadata::snapshot::validate_snapshot_name(&s.name).is_ok();
        if !(1..=MAX_NAMED).contains(&i.users.len())
            || i.kept.len() > MAX_KEPT
            || i.wanted.len() > MAX_KEPT
            || !i.kept.iter().all(named)
            || (i.kept.is_empty() && i.no_snapshot.is_none())
        {
            return Err("its values do not fit together".to_owned());
        }
        Ok(i)
    }
}

/// An open incident, for whoever shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentShown {
    /// The first change, in seconds since 1970.
    pub since: i64,
    /// So many old files were deleted, or moved into the bin of the SMB bridge.
    pub deleted: u64,
    /// So many were written over or made shorter.
    pub rewritten: u64,
    /// So many had another file moved to their name.
    pub replaced: u64,
    /// Who did it, by number.
    pub users: Vec<u32>,
    /// More users did the same, and their changes are not in the numbers.
    pub others: bool,
    /// The snapshots that are kept, the oldest first: name, and whether it is from before the first change.
    pub snapshots: Vec<(String, bool)>,
    /// Why there is none, or one is missing.
    pub no_snapshot: Option<NoSnapshot>,
}

/// What is known now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManyChangesSample {
    /// The open incident.
    pub incident: Option<IncidentShown>,
    /// There is one from an earlier run whose file cannot be read.
    pub unreadable: bool,
    /// Old files that were deleted, rewritten and replaced since the start, whoever did it.
    pub totals: [u64; 3],
}

impl ManyChangesSample {
    pub(crate) const fn is_open(&self) -> bool {
        self.incident.is_some() || self.unreadable
    }

    /// What it means and what to do, for the owner.
    pub(crate) fn explain(&self, dataset: &str) -> Option<(String, String)> {
        let end = format!("sudo nerofs changes ok {dataset}");
        let Some(i) = &self.incident else {
            return self.unreadable.then(|| {
                (
                    "many of its older files had been deleted or rewritten, but the server's note about it cannot be read"
                        .to_owned(),
                    format!(
                        "A snapshot may be kept from that time: sudo nerofs snapshot list {dataset}. The reason is in the \
                         server's log: journalctl -u nerofs. When you have looked: {end}"
                    ),
                )
            });
        };
        let who: Vec<_> = i.users.iter().map(ToString::to_string).collect();
        let message = format!(
            "{} older files were deleted, {} overwritten and {} replaced by another file, by user number {}{}",
            i.deleted,
            i.rewritten,
            i.replaced,
            who.join(", "),
            if i.others {
                "; more users did the same, and their changes are not in these numbers"
            } else {
                ""
            }
        );
        let mut kept = Vec::new();
        if let Some((name, before)) = i.snapshots.first() {
            kept.push(format!("Snapshot {name} is kept."));
            kept.push(
                match (before, i.others) {
                    (true, false) => "It was taken before the first of these changes.",
                    (true, true) => {
                        "It was taken before the first of these changes, but maybe not before those of the other users."
                    }
                    (false, _) => "It was taken after they had begun: what was gone by then is not in it.",
                }
                .to_owned(),
            );
            let newer: Vec<_> = i
                .snapshots
                .iter()
                .skip(1)
                .map(|(n, _)| n.as_str())
                .collect();
            if !newer.is_empty() {
                kept.push(format!(
                    "Also kept: {}, for newer work; what was changed or gone by then is not in it as it was.",
                    newer.join(", ")
                ));
            }
            kept.push(format!(
                "What is in it: sudo nerofs snapshot files {dataset} {name}. To bring a file or folder back: sudo nerofs \
                 snapshot recover {dataset} {name} PATH."
            ));
        }
        let some = !kept.is_empty();
        let missing = match i.no_snapshot {
            None => "",
            Some(NoSnapshot::PlainFiles) => {
                "This dataset has no snapshots, so what is gone comes back only from a backup: delete none now."
            }
            Some(NoSnapshot::Failed) if some => {
                "One more could not be kept yet; the server tries again every minute."
            }
            Some(NoSnapshot::Failed) => {
                "No snapshot could be kept or taken for it yet. The server tries again every minute; the reason is in its \
                 log: journalctl -u nerofs. Delete no backup now."
            }
            Some(NoSnapshot::ByHand) if some => "Another one was deleted or given back by hand.",
            Some(NoSnapshot::ByHand) => {
                "The snapshot that was kept for it was deleted or given back by hand."
            }
        };
        kept.extend(Some(missing.to_owned()).filter(|m| !m.is_empty()));
        let kept = kept.join(" ");
        Some((
            message,
            format!(
                "If this was meant: {end}. If not, first stop the device or program that does it, or its share. {kept} More: \
                 docs/OPERATIONS.md, section 5.19"
            ),
        ))
    }
}

/// How `changes ok` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// `false`: there was nothing to end.
    pub changed: bool,
    /// The snapshots of the incident as they are now, the oldest first.
    pub snapshots: Vec<SnapshotRecord>,
}

#[derive(Debug, Default)]
struct State {
    users: HashMap<u32, User>,
    incident: Option<Incident>,
    /// Its snapshot was seen to, and the file written if that was possible. Before, nobody is told.
    open: bool,
    unreadable: bool,
    totals: [u64; 3],
}

/// See the head of this file.
#[derive(Debug, Default)]
struct Desk {
    /// What is in the file.
    saved: Option<Incident>,
    /// The log has the error, until it works again.
    save_failed: bool,
}

#[derive(Debug, Default)]
struct Signal {
    stop: bool,
    hurry: bool,
}

/// What is counted of one dataset.
#[derive(Debug)]
pub(crate) struct ManyChanges {
    dataset: String,
    files: u64,
    files_a_day: u64,
    clock: Arc<dyn Clock>,
    /// `None` without a directory of the server's own: then a restart forgets.
    file: Option<PathBuf>,
    young: Young,
    counted: Counted,
    /// Whether a folder is in a bin, and since when that is known.
    folders: Mutex<HashMap<InodeId, (bool, u64)>>,
    state: Mutex<State>,
    desk: Mutex<Desk>,
    signal: Mutex<Signal>,
    wake: Condvar,
    /// The log has the first panic.
    failed: AtomicBool,
    sync: fn(&Path) -> std::io::Result<()>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ManyChanges {
    /// Reads what an earlier run left in `state_dir`. A damaged file is said and stops nothing.
    pub(crate) fn new(
        dataset: &str,
        id: DatasetId,
        config: &ManyChangesConfig,
        state_dir: Option<&Path>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let file = state_dir.map(|d| note_file(d, id));
        let mut state = State::default();
        match file.as_deref().map(load) {
            None => tracing::warn!(
                dataset,
                "the server has no directory of its own (STATE_DIRECTORY): after a restart nothing is known of many files that \
                 were changed at once"
            ),
            Some(Ok(None)) => {}
            Some(Ok(Some(incident))) => {
                state.incident = Some(incident);
                state.open = true;
            }
            Some(Err(why)) => {
                tracing::error!(
                    dataset,
                    reason = why,
                    "cannot read the note about many files that were changed at once; `nerofs changes ok` removes it"
                );
                state.unreadable = true;
            }
        }
        let desk = Desk {
            saved: state.incident.clone(),
            save_failed: false,
        };
        Self {
            dataset: dataset.to_owned(),
            files: config.files.into(),
            files_a_day: config.files_a_day.into(),
            clock,
            file,
            young: Young::default(),
            counted: Counted::new(),
            folders: Mutex::default(),
            state: Mutex::new(state),
            desk: Mutex::new(desk),
            signal: Mutex::default(),
            wake: Condvar::new(),
            failed: AtomicBool::new(false),
            sync: sync_folder,
        }
    }

    /// Seconds of the clock that nobody sets.
    fn now(&self) -> u64 {
        self.clock.monotonic().as_nanos() / 1_000_000_000
    }

    /// Counting never fails the call that it belongs to, which may have changed the dataset already.
    fn safely<T: Default>(&self, count: impl FnOnce() -> T) -> T {
        catch_unwind(AssertUnwindSafe(count)).unwrap_or_else(|_| {
            if !self.failed.swap(true, Ordering::Relaxed) {
                tracing::error!(
                    dataset = self.dataset,
                    "a changed file could not be counted because of a mistake in the program; the change itself was made. This is \
                     said once"
                );
            }
            T::default()
        })
    }

    /// A file was made.
    pub(crate) fn made(&self, ino: InodeId) {
        self.safely(|| {
            let now = self.now();
            if now >= self.young.until.load(Ordering::SeqCst) {
                let until = now.saturating_add(OLD.unsigned_abs());
                self.young.learn(ino, now, until);
            }
        });
    }

    fn is_old(&self, ino: InodeId, btime: Timestamp) -> bool {
        let now = self.now();
        if self.young.covers(ino, now) {
            return false;
        }
        let age = self.clock.now().secs().saturating_sub(btime.secs());
        // One that is far ahead was made before somebody set the clock back.
        if !(-CLOCK_SLACK..OLD).contains(&age) {
            return true;
        }
        let left = OLD.saturating_sub(age.max(0)).unsigned_abs();
        self.young.learn(ino, now, now.saturating_add(left));
        false
    }

    /// Whether a write of `len` bytes at `offset` changes what an old file holds. `attr` is asked only if nothing else tells,
    /// and before the write.
    pub(crate) fn writes(
        &self,
        uid: u32,
        ino: InodeId,
        offset: u64,
        len: usize,
        before: u64,
        attr: impl FnOnce() -> Option<Attr>,
    ) -> Option<Change> {
        let end = offset.saturating_add(len as u64);
        self.rewrites(uid, ino, before, attr, |size| {
            let only_longer =
                offset >= size || (offset > 0 && size.saturating_sub(offset) < PAGE && end > size);
            len > 0 && !only_longer
        })
    }

    /// The same for a new size.
    pub(crate) fn resizes(
        &self,
        uid: u32,
        ino: InodeId,
        new: u64,
        before: u64,
        attr: impl FnOnce() -> Option<Attr>,
    ) -> Option<Change> {
        self.rewrites(uid, ino, before, attr, |size| new < size)
    }

    fn rewrites(
        &self,
        uid: u32,
        ino: InodeId,
        before: u64,
        attr: impl FnOnce() -> Option<Attr>,
        loses: impl FnOnce(u64) -> bool,
    ) -> Option<Change> {
        self.safely(|| self.is_rewritten(uid, ino, before, attr, loses))
    }

    fn is_rewritten(
        &self,
        uid: u32,
        ino: InodeId,
        before: u64,
        attr: impl FnOnce() -> Option<Attr>,
        loses: impl FnOnce(u64) -> bool,
    ) -> Option<Change> {
        let now = self.now();
        if self.young.covers(ino, now) || self.counted.holds(Counted::key(uid, ino), now) {
            return None;
        }
        let a = attr()?;
        let counts = a.file_type == FileType::Regular && loses(a.size) && self.is_old(ino, a.btime);
        counts.then_some(Change {
            uid,
            ino,
            what: What::Rewritten,
            stays: true,
            before,
        })
    }

    /// Whether the last name of an old file is gone, whatever the folder.
    fn is_lost(&self, gone: &Gone) -> bool {
        gone.file_type == FileType::Regular && gone.names <= 1 && self.is_old(gone.ino, gone.btime)
    }

    /// `name` was deleted from `folder`.
    pub(crate) fn unlinked(
        &self,
        uid: u32,
        (folder, name): (InodeId, &[u8]),
        gone: &Gone,
        before: u64,
        folders: &impl Folders,
    ) {
        self.safely(|| {
            if self.is_lost(gone) && !is_stream(name) && !self.in_bin(folder, folders) {
                self.count(Change {
                    uid,
                    ino: gone.ino,
                    what: What::Deleted,
                    stays: false,
                    before,
                });
            }
        });
    }

    /// Something got the name `to`.
    pub(crate) fn renamed(
        &self,
        uid: u32,
        from: InodeId,
        (to, name): (InodeId, &[u8]),
        moved: &Moved,
        before: u64,
        folders: &impl Folders,
    ) {
        self.safely(|| self.is_renamed(uid, from, (to, name), moved, before, folders));
    }

    fn is_renamed(
        &self,
        uid: u32,
        from: InodeId,
        (to, name): (InodeId, &[u8]),
        moved: &Moved,
        before: u64,
        folders: &impl Folders,
    ) {
        if moved.moved.file_type == FileType::Directory {
            lock(&self.folders).clear();
            return;
        }
        if is_stream(name) {
            return;
        }
        if let Some(gone) = &moved.replaced
            && self.is_lost(gone)
            && !self.in_bin(to, folders)
        {
            self.note(Change {
                uid,
                ino: gone.ino,
                what: What::Replaced,
                stays: false,
                before,
            });
        }
        if from != to
            && self.is_lost(&moved.moved)
            && self.in_bin(to, folders)
            && !self.in_bin(from, folders)
        {
            self.note(Change {
                uid,
                ino: moved.moved.ino,
                what: What::Deleted,
                stays: true,
                before,
            });
        }
    }

    /// Whether `folder` is a bin of the SMB bridge or below one. If nobody can say, it is none, and the file counts.
    fn in_bin(&self, folder: InodeId, folders: &impl Folders) -> bool {
        self.safely(|| self.climb(folder, folders))
    }

    fn climb(&self, folder: InodeId, folders: &impl Folders) -> bool {
        let now = self.now();
        let mut passed = Vec::new();
        let mut at = folder;
        let mut found = false;
        while passed.len() < MAX_CLIMB {
            let known = lock(&self.folders).get(&at).copied();
            if let Some((is, _)) =
                known.filter(|(_, since)| now.saturating_sub(*since) < FOLDER_KNOWN)
            {
                found = is;
                break;
            }
            passed.push(at);
            let Some(above) = folders.above(at).filter(|a| *a != at) else {
                break;
            };
            if folders.child(above, BIN) == Some(at) {
                found = true;
                break;
            }
            at = above;
        }
        let mut known = lock(&self.folders);
        if known.len() + passed.len() > MAX_FOLDERS {
            known.clear();
        }
        known.extend(passed.into_iter().map(|f| (f, (found, now))));
        found
    }

    /// Counts a change that was made.
    pub(crate) fn note(&self, c: Change) {
        self.safely(|| self.count(c));
    }

    fn count(&self, c: Change) {
        let now = self.now();
        let wall = self.clock.now().secs();
        let key = Counted::key(c.uid, c.ino);
        let mut state = lock(&self.state);
        if self.counted.holds(key, now) {
            return;
        }
        if c.stays {
            self.counted.add(key, now);
        }
        let State {
            users,
            incident,
            totals,
            open,
            ..
        } = &mut *state;
        let [deleted, rewritten, replaced] = totals;
        let total = match c.what {
            What::Deleted => deleted,
            What::Rewritten => rewritten,
            What::Replaced => replaced,
        };
        *total = total.saturating_add(1);
        if let Some(i) = incident.as_mut().filter(|i| i.users.contains(&c.uid)) {
            let mut one = Tally::default();
            one.add(c.what);
            i.add(&one);
            return;
        }
        if users.len() >= MAX_USERS && !users.contains_key(&c.uid) {
            let quiet = users
                .iter()
                .min_by_key(|(_, u)| u.last)
                .map(|(uid, _)| *uid);
            quiet.and_then(|uid| users.remove(&uid));
        }
        let user = users.entry(c.uid).or_insert_with(User::new);
        user.last = now;
        user.minutes.add(now, &c, wall);
        user.hours.add(now, &c, wall);
        // The day has more than the ten minutes: what was changed slowly before belongs to it.
        let (burst, day) = (user.minutes.sum(now), user.hours.sum(now));
        let fast = burst.all() >= self.files;
        if !fast && day.all() < self.files_a_day {
            return;
        }
        if incident.is_none() {
            *open = false;
        }
        let i = incident.get_or_insert_with(Incident::new);
        if i.users.len() >= MAX_NAMED {
            i.others = true;
            return;
        }
        let more = i.join(c.uid, &day, fast.then_some(burst.before));
        users.remove(&c.uid);
        drop(state);
        if more {
            self.hurry();
        }
    }

    fn hurry(&self) {
        lock(&self.signal).hurry = true;
        self.wake.notify_all();
    }

    /// Never waits for a disk.
    pub(crate) fn sample(&self) -> ManyChangesSample {
        let state = lock(&self.state);
        let incident = state.incident.as_ref().filter(|_| state.open);
        ManyChangesSample {
            incident: incident.map(|i| IncidentShown {
                since: i.since,
                deleted: i.deleted,
                rewritten: i.rewritten,
                replaced: i.replaced,
                users: i.users.clone(),
                others: i.others,
                snapshots: i
                    .kept
                    .iter()
                    .map(|s| (s.name.clone(), s.id <= i.before))
                    .collect(),
                no_snapshot: i.no_snapshot,
            }),
            unreadable: state.unreadable,
            totals: state.totals,
        }
    }

    /// The work of the thread: sees to the snapshot of an incident, then writes the file, then lets it be shown.
    pub(crate) fn work(&self, keeper: &impl Keeper) {
        self.look(&mut lock(&self.desk), keeper);
    }

    /// Somebody kept snapshot `id`, gave it back or deleted it.
    pub(crate) fn by_hand(&self, id: u64, kept: bool, keeper: &impl Keeper) {
        let mut desk = lock(&self.desk);
        if let Some(i) = &mut lock(&self.state).incident
            && let Some(s) = i.kept.iter_mut().find(|s| kept && s.id == id)
        {
            // From now on it is theirs.
            s.marked = false;
        }
        self.look(&mut desk, keeper);
    }

    fn look(&self, desk: &mut Desk, keeper: &impl Keeper) {
        let (incident, open) = {
            let state = lock(&self.state);
            (state.incident.clone(), state.open)
        };
        let Some(first) = incident else { return };
        let (kept, why, done) = self.see_to(&first, keeper);
        let now = {
            let mut state = lock(&self.state);
            // Only whoever has the desk ends an incident, so it is the same one. More may be wanted by now.
            let Some(i) = &mut state.incident else { return };
            i.wanted.retain(|at| !done.contains(at));
            (i.kept, i.no_snapshot) = (kept, why);
            i.clone()
        };
        if !open || first.kept.len() < now.kept.len() {
            tracing::warn!(
                dataset = self.dataset,
                users = ?now.users,
                deleted = now.deleted,
                rewritten = now.rewritten,
                replaced = now.replaced,
                snapshots = ?now.kept.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
                "many old files were changed at once"
            );
        }
        let saved = self.save(desk, &now);
        let mut state = lock(&self.state);
        state.open = true;
        // The new one is in its place.
        state.unreadable &= !saved;
    }

    /// Which snapshots `i` has now, what is missing, and which of its wishes are settled.
    fn see_to(
        &self,
        i: &Incident,
        keeper: &impl Keeper,
    ) -> (Vec<Held>, Option<NoSnapshot>, Vec<u64>) {
        let mut kept = i.kept.clone();
        let mut wanted = i.wanted.clone();
        if let Ok(all) = keeper.list() {
            kept.retain(|h| stays(&all, h.id));
        }
        // What somebody decided holds for the whole incident.
        if kept.len() < i.kept.len() || i.no_snapshot == Some(NoSnapshot::ByHand) {
            return (kept, Some(NoSnapshot::ByHand), wanted);
        }
        if i.no_snapshot == Some(NoSnapshot::PlainFiles) {
            return (kept, i.no_snapshot, wanted);
        }
        let (mut why, mut done) = (None, Vec::new());
        // The oldest first: it has everything.
        wanted.sort_unstable();
        for at in wanted {
            match find(keeper, at, &kept, self.clock.now()) {
                Ok(held) => {
                    kept.extend(held);
                    kept.sort_by_key(|h| h.id);
                    done.push(at);
                }
                Err(e) if e.kind() == ErrorKind::Unsupported && !can_have(keeper) => {
                    return (kept, Some(NoSnapshot::PlainFiles), i.wanted.clone());
                }
                Err(e) => {
                    if i.no_snapshot.is_none() && why.is_none() {
                        tracing::warn!(
                            dataset = self.dataset, error = %e,
                            "a snapshot could not be kept or taken for many files that were changed at once; it is tried again"
                        );
                    }
                    why = Some(NoSnapshot::Failed);
                }
            }
        }
        (kept, why, done)
    }

    /// Whether the file holds `incident` now.
    fn save(&self, desk: &mut Desk, incident: &Incident) -> bool {
        if desk.saved.as_ref() == Some(incident) {
            return true;
        }
        let Some(file) = &self.file else { return false };
        let written = serde_json::to_vec(incident)
            .map_err(std::io::Error::from)
            .and_then(|bytes| save(file, &bytes))
            .and_then(|()| (self.sync)(file));
        match written {
            Ok(()) => {
                desk.saved = Some(incident.clone());
                desk.save_failed = false;
                true
            }
            Err(e) => {
                desk.saved = None;
                if !std::mem::replace(&mut desk.save_failed, true) {
                    tracing::warn!(
                        dataset = self.dataset, error = %e,
                        "cannot write the note about many files that were changed at once; a restart would forget them"
                    );
                }
                false
            }
        }
    }

    /// The marks of an earlier run are ours only if the journal is where that run left it. Otherwise the server may have
    /// run without this module, and a person may have kept one of the snapshots: then all stay.
    fn begin(&self, journal_end: u64) {
        if let Some(i) = &mut lock(&self.state).incident
            && i.stopped.take() != Some(journal_end)
        {
            i.kept.iter_mut().for_each(|h| h.marked = false);
        }
    }

    /// The last turn, when nobody changes the dataset any more: also for an incident of the last moment.
    fn finish(&self, keeper: &impl Keeper) {
        let mut desk = lock(&self.desk);
        self.look(&mut desk, keeper);
        let incident = lock(&self.state).incident.clone();
        if let Some(mut i) = incident {
            i.stopped = Some(keeper.journal_end());
            self.save(&mut desk, &i);
        }
    }

    /// It was meant: ends the incident, and gives its snapshots back unless `keep`. Counting begins anew.
    ///
    /// The file goes first. A stop in between leaves a snapshot that is kept without reason, and no incident that names one
    /// that is not.
    ///
    /// # Errors
    ///
    /// `Io` if the file cannot be removed; then the incident is still open.
    pub(crate) fn end(&self, keep: bool, keeper: &impl Keeper) -> Result<Ended> {
        let mut desk = lock(&self.desk);
        {
            let state = lock(&self.state);
            // One that is not shown yet was not meant by whoever says this.
            if !state.unreadable && !(state.open && state.incident.is_some()) {
                return Ok(Ended {
                    changed: false,
                    snapshots: Vec::new(),
                });
            }
        }
        // Even if this fails the file may be gone, and then it is written again.
        *desk = Desk::default();
        if let Some(file) = &self.file
            && let Err(e) = remove(file, self.sync)
        {
            self.hurry();
            let text = format!("cannot remove {}, so nothing was ended", file.display());
            return Err(Error::new(ErrorKind::Io, text).with_source(e));
        }
        let held = {
            let mut state = lock(&self.state);
            state.unreadable = false;
            // With an unreadable file there may be a new one that nobody was told about.
            let ended = if state.open {
                state.open = false;
                state.users.clear();
                self.counted.clear();
                state.incident.take()
            } else {
                None
            };
            ended.map(|i| i.kept).unwrap_or_default()
        };
        for held in held.iter().filter(|h| h.marked && !keep) {
            if let Err(e) = keeper.keep(held.id, false) {
                tracing::warn!(
                    dataset = self.dataset, snapshot = held.name, error = %e,
                    "the snapshot could not be given back to the schedule; it stays until somebody does it"
                );
            }
        }
        let mut snapshots = keeper.list().unwrap_or_default();
        snapshots.retain(|s| is_live(s) && held.iter().any(|h| h.id == s.snapshot_id));
        Ok(Ended {
            changed: true,
            snapshots,
        })
    }

    /// Waits for the next turn. `false` ends the thread.
    fn wait(&self) -> bool {
        let (mut signal, _) = self
            .wake
            .wait_timeout_while(lock(&self.signal), TICK, |s| !s.stop && !s.hurry)
            .unwrap_or_else(PoisonError::into_inner);
        signal.hurry = false;
        !signal.stop
    }
}

/// Tags that the SMB bridge keeps for a file: they go with it, also when its timer empties the bin.
fn is_stream(name: &[u8]) -> bool {
    name.starts_with(b":") && name.ends_with(b":$DATA")
}

fn is_live(s: &SnapshotRecord) -> bool {
    s.state == SnapshotState::Live
}

/// Whether the snapshot `id` is there and stays.
fn stays(all: &[SnapshotRecord], id: u64) -> bool {
    let found = all.iter().find(|s| s.snapshot_id == id && is_live(s));
    found.is_some_and(|s| s.origin != SnapshotOrigin::Schedule || s.is_kept())
}

fn can_have(keeper: &impl Keeper) -> bool {
    !matches!(keeper.list(), Err(e) if e.kind() == ErrorKind::Unsupported)
}

/// Makes sure that a snapshot stays: the newest one from before the change after record `before`; if there is none, the
/// oldest one since, which holds more than a new one; if there is none either, a new one. `None` if it is in `kept`.
fn find(keeper: &impl Keeper, before: u64, kept: &[Held], now: Timestamp) -> Result<Option<Held>> {
    // The schedule may remove one between the look and the mark.
    for _ in 0..3 {
        let mut all = keeper.list()?;
        // Whoever took one for a backup removes it when that is done.
        all.retain(|s| is_live(s) && s.origin != SnapshotOrigin::Backup);
        let earlier = all.iter().filter(|s| s.snapshot_id <= before);
        let earlier = earlier.max_by_key(|s| s.snapshot_id);
        let Some(best) = earlier.or_else(|| all.iter().min_by_key(|s| s.snapshot_id)) else {
            let name = jiff::Timestamp::from_second(now.secs())
                .unwrap_or_default()
                .strftime("many-changes-%Y-%m-%d-%H%M%SZ")
                .to_string();
            match keeper.take(&name) {
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                taken => {
                    let s = taken?;
                    return Ok(Some(Held {
                        id: s.snapshot_id,
                        name: s.name,
                        marked: false,
                    }));
                }
            }
        };
        if kept.iter().any(|h| h.id == best.snapshot_id) {
            return Ok(None);
        }
        let marked = if best.origin == SnapshotOrigin::Schedule {
            match keeper.keep(best.snapshot_id, true) {
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::Stale) => continue,
                kept => kept?.1,
            }
        } else {
            false
        };
        return Ok(Some(Held {
            id: best.snapshot_id,
            name: best.name.clone(),
            marked,
        }));
    }
    Err(Error::new(
        ErrorKind::Unavailable,
        "the snapshots change too fast",
    ))
}

/// The incident in the file; `None` if there is none.
fn load(file: &Path) -> std::result::Result<Option<Incident>, String> {
    match read_small(file, MAX_FILE + 1) {
        Ok(bytes) if bytes.len() as u64 > MAX_FILE => Err("it is too large".to_owned()),
        Ok(bytes) => Incident::parse(&bytes).map(Some),
        Err(e) if e.kind() == IoKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn note_file(state_dir: &Path, id: DatasetId) -> PathBuf {
    let name = format!("many-changes-{id}.json");
    state_dir.join("state").join(name)
}

/// For a dataset that is not watched in this run: whoever keeps a snapshot now is not noticed, so a later run gives none
/// back.
pub(crate) fn not_watched(dataset: &str, id: DatasetId, state_dir: &Path) {
    let file = note_file(state_dir, id);
    let Ok(Some(mut i)) = load(&file) else { return };
    if i.stopped.is_none() {
        return;
    }
    i.stopped = None;
    let written = serde_json::to_vec(&i)
        .map_err(std::io::Error::from)
        .and_then(|bytes| save(&file, &bytes))
        .and_then(|()| sync_folder(&file));
    if let Err(e) = written {
        tracing::warn!(dataset, error = %e, "cannot write the note about many files that were changed at once");
    }
}

/// So that a power cut does not undo a change of the name of `file`.
fn sync_folder(file: &Path) -> std::io::Result<()> {
    file.parent()
        .map_or(Ok(()), |dir| std::fs::File::open(dir)?.sync_all())
}

fn remove(file: &Path, sync: fn(&Path) -> std::io::Result<()>) -> std::io::Result<()> {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() == IoKind::NotFound => {}
        done => done?,
    }
    match sync(file) {
        // Without the folder there was no file.
        Err(e) if e.kind() == IoKind::NotFound => Ok(()),
        done => done,
    }
}

/// The running thread. It must end before the dataset is closed: it holds a reference to it.
pub(crate) struct Watching {
    pub(crate) changes: Arc<ManyChanges>,
    thread: Option<JoinHandle<()>>,
    finish: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl Watching {
    /// Starts the thread, which is not that of the other background work: a collection there can take hours, and a dataset of
    /// plain files has none.
    pub(crate) fn start<K: Keeper + Send + Sync + 'static>(
        changes: ManyChanges,
        keeper: Arc<K>,
    ) -> Result<Self> {
        changes.begin(keeper.journal_end());
        let changes = Arc::new(changes);
        let theirs = Arc::clone(&changes);
        let (last, at_last) = (Arc::clone(&changes), Arc::clone(&keeper));
        let thread = std::thread::Builder::new()
            .name("nerofs-changes".to_owned())
            .spawn(move || {
                loop {
                    let done = attempt(|| {
                        theirs.work(&*keeper);
                        Ok(())
                    });
                    if let Err(e) = done {
                        tracing::error!(dataset = theirs.dataset, error = %e, "the watch over changed files failed");
                    }
                    if !theirs.wait() {
                        return;
                    }
                }
            })
            .map_err(|e| {
                Error::new(
                    ErrorKind::Io,
                    "cannot start the thread that watches for many changed files",
                )
                .with_source(e)
            })?;
        Ok(Self {
            changes,
            thread: Some(thread),
            finish: Some(Box::new(move || last.finish(&*at_last))),
        })
    }

    pub(crate) fn request_stop(&self) {
        lock(&self.changes.signal).stop = true;
        self.changes.wake.notify_all();
    }
}

impl Drop for Watching {
    fn drop(&mut self) {
        self.request_stop();
        if let Some(t) = self.thread.take()
            && t.join().is_err()
        {
            tracing::error!(
                dataset = self.changes.dataset,
                "the thread that watches for many changed files panicked"
            );
        }
        if let Some(finish) = self.finish.take()
            && let Err(e) = attempt(|| {
                finish();
                Ok(())
            })
        {
            tracing::error!(dataset = self.changes.dataset, error = %e, "the watch over changed files failed");
        }
    }
}

#[cfg(test)]
#[path = "many_changes/tests.rs"]
mod tests;
