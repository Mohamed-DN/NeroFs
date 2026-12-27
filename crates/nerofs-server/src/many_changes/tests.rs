// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

use std::cell::Cell;
use std::os::unix::fs::PermissionsExt as _;
use std::panic::{AssertUnwindSafe, catch_unwind};

use nerofs_core::id::Generation;
use nerofs_core::time::ManualClock;
use nerofs_metadata::schema::SemanticProfile;
use nerofs_metadata::snapshot::{HoldMode, KEPT_FOR_GOOD};

use super::*;

/// 2026-12-27, in seconds.
const NOW: i64 = 1_798_329_600;
const ID: DatasetId = DatasetId::from_bytes([7; 16]);
const ANNA: u32 = 1000;
/// Folders: the top, one below it, the bin in that, and one in the bin.
const TOP: u64 = 1;
const PHOTOS: u64 = 2;
const THE_BIN: u64 = 3;
const IN_BIN: u64 = 4;

fn ino(n: u64) -> InodeId {
    InodeId::new(n).unwrap()
}

/// Folders without a dataset. Counts the questions.
#[derive(Default)]
struct Tree(Cell<u32>);

impl Folders for Tree {
    fn above(&self, folder: InodeId) -> Option<InodeId> {
        self.0.set(self.0.get() + 1);
        Some(ino(match folder.get() {
            PHOTOS => TOP,
            THE_BIN => PHOTOS,
            IN_BIN => THE_BIN,
            // A folder that is one level deeper than the one before it.
            n if n > 100 => n - 1,
            _ => TOP,
        }))
    }

    fn child(&self, folder: InodeId, name: &[u8]) -> Option<InodeId> {
        assert_eq!(name, BIN);
        (folder.get() == PHOTOS).then(|| ino(THE_BIN))
    }
}

/// The snapshots of a dataset. They outlive the server, as on a disk.
#[derive(Default)]
struct Store {
    all: Mutex<Vec<SnapshotRecord>>,
    plain: bool,
    /// Every change fails with this.
    fails: Mutex<Option<ErrorKind>>,
    /// The server stops before, or after, the next change.
    stops: Mutex<Option<bool>>,
    /// The file of the incident, which must not be there during a change.
    file: Option<PathBuf>,
}

impl Store {
    fn add(&self, id: u64, origin: SnapshotOrigin) {
        self.push(id, origin, &format!("s{id}"));
    }

    fn push(&self, id: u64, origin: SnapshotOrigin, name: &str) {
        lock(&self.all).push(SnapshotRecord {
            state: SnapshotState::Live,
            origin,
            keep_until: None,
            snapshot_id: id,
            alloc_next: 9,
            created: Timestamp::UNIX_EPOCH,
            hold_mode: HoldMode::None,
            hold_until: None,
            profile: SemanticProfile::Posix,
            sealed: None,
            name: name.to_owned(),
        });
    }

    fn with(ids: &[u64]) -> Self {
        let store = Self::default();
        ids.iter()
            .for_each(|id| store.add(*id, SnapshotOrigin::Schedule));
        store
    }

    fn kept(&self) -> Vec<String> {
        let all = lock(&self.all);
        let kept = all.iter().filter(|s| s.is_kept());
        kept.map(|s| s.name.clone()).collect()
    }

    fn change<T>(&self, change: impl FnOnce() -> T) -> Result<T> {
        if let Some(file) = &self.file {
            assert!(!file.exists(), "a change of a snapshot beside the file");
        }
        if let Some(kind) = *lock(&self.fails) {
            return Err(Error::new(kind, "no"));
        }
        let stop = lock(&self.stops).take();
        assert_ne!(stop, Some(true), "the power is gone");
        let done = change();
        assert_ne!(stop, Some(false), "the power is gone");
        Ok(done)
    }
}

impl Keeper for Store {
    fn list(&self) -> Result<Vec<SnapshotRecord>> {
        if self.plain {
            return Err(Error::new(ErrorKind::Unsupported, "plain files"));
        }
        Ok(lock(&self.all).clone())
    }

    fn keep(&self, id: u64, keep: bool) -> Result<(SnapshotRecord, bool)> {
        self.change(|| {
            let mut all = lock(&self.all);
            let s = all.iter_mut().find(|s| s.snapshot_id == id);
            let s = s.ok_or_else(|| Error::new(ErrorKind::NotFound, "gone"))?;
            let changed = s.origin == SnapshotOrigin::Schedule && s.is_kept() != keep;
            if changed {
                s.keep_until = keep.then_some(KEPT_FOR_GOOD);
            }
            Ok((s.clone(), changed))
        })?
    }

    fn take(&self, name: &str) -> Result<SnapshotRecord> {
        self.change(|| {
            self.push(5000, SnapshotOrigin::Alarm, name);
            lock(&self.all).last().unwrap().clone()
        })
    }
}

struct Rig {
    dir: tempfile::TempDir,
    clock: Arc<ManualClock>,
    changes: ManyChanges,
    next: Cell<u64>,
}

impl Rig {
    fn new(files: u32, files_a_day: u32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(NOW * 1_000_000_000));
        let changes = open(dir.path(), files, files_a_day, &clock);
        Self {
            dir,
            clock,
            changes,
            next: Cell::new(1000),
        }
    }

    fn file(&self) -> PathBuf {
        file_in(self.dir.path())
    }

    fn restart(&mut self) {
        self.changes = open(self.dir.path(), 10, 100, &self.clock);
    }

    /// A file that is `age` seconds old, never the same one. Numbers are given in order, so a young
    /// file has a higher one than all old files.
    fn gone(&self, age: i64) -> Gone {
        self.next.set(self.next.get() + 1);
        let young = if age < OLD { 1_000_000 } else { 0 };
        Gone {
            ino: ino(young + self.next.get()),
            file_type: FileType::Regular,
            uid: 0,
            btime: Timestamp::new(self.clock.now().secs() - age, 0).unwrap(),
            names: 1,
        }
    }

    fn delete(&self, uid: u32, n: u64, before: u64) {
        for _ in 0..n {
            let at = (ino(PHOTOS), &b"x"[..]);
            let gone = self.gone(OLD);
            self.changes
                .unlinked(uid, at, &gone, before, &Tree::default());
        }
    }

    fn totals(&self) -> [u64; 3] {
        self.changes.sample().totals
    }

    fn incident(&self) -> Option<IncidentShown> {
        self.changes.sample().incident
    }

    /// `n` deletions by one user are over a limit.
    fn is_over(&self, uid: u32) -> bool {
        let state = lock(&self.changes.state);
        state
            .incident
            .as_ref()
            .is_some_and(|i| i.users.contains(&uid))
    }
}

fn file_in(dir: &Path) -> PathBuf {
    dir.join(format!("state/many-changes-{ID}.json"))
}

fn open(dir: &Path, files: u32, files_a_day: u32, clock: &Arc<ManualClock>) -> ManyChanges {
    let mut config = ManyChangesConfig::default();
    (config.files, config.files_a_day) = (files, files_a_day);
    ManyChanges::new("d", ID, &config, Some(dir), Arc::clone(clock) as _)
}

fn attr(of: &Gone, size: u64) -> Attr {
    let t = of.btime;
    Attr {
        ino: of.ino,
        file_type: of.file_type,
        mode: 0o600,
        uid: 0,
        gid: 0,
        size,
        nlink: of.names,
        generation: Generation::INITIAL,
        change: 1,
        parent: None,
        atime: t,
        mtime: t,
        ctime: t,
        btime: t,
        rdev: None,
    }
}

#[test]
fn a_deleted_file_counts_if_it_is_old_and_really_gone() {
    let r = Rig::new(10, 100);
    let tree = Tree::default();
    let unlink = |folder, name: &[u8], gone: &Gone| {
        let before = r.totals()[0];
        r.changes
            .unlinked(ANNA, (ino(folder), name), gone, 1, &tree);
        r.totals()[0] - before
    };
    assert_eq!(unlink(PHOTOS, b"a", &r.gone(OLD)), 1);
    assert_eq!(unlink(TOP, b"a", &r.gone(OLD)), 1);
    let linked = Gone {
        names: 2,
        ..r.gone(OLD)
    };
    assert_eq!(unlink(PHOTOS, b"a", &linked), 0);
    let link = Gone {
        file_type: FileType::Symlink,
        ..r.gone(OLD)
    };
    assert_eq!(unlink(PHOTOS, b"a", &link), 0);
    // The timer of the bridge empties the bin, and removes the tags of a file with it.
    assert_eq!(unlink(THE_BIN, b"a", &r.gone(OLD)), 0);
    assert_eq!(unlink(IN_BIN, b"a", &r.gone(OLD)), 0);
    assert_eq!(unlink(PHOTOS, b":AFP_AfpInfo:$DATA", &r.gone(OLD)), 0);
    assert_eq!(unlink(PHOTOS, b"a", &r.gone(OLD - 1)), 0);
}

#[test]
fn a_rename_counts_what_it_replaces_and_what_it_puts_into_the_bin() {
    let r = Rig::new(10, 100);
    let tree = Tree::default();
    let rename = |from, to, moved: Gone, replaced: Option<Gone>| {
        let [d, _, o] = r.totals();
        let moved = Moved { moved, replaced };
        let to = (ino(to), &b"x"[..]);
        r.changes.renamed(ANNA, ino(from), to, &moved, 1, &tree);
        let [deleted, _, replaced] = r.totals();
        (deleted - d, replaced - o)
    };
    let old = || r.gone(OLD);
    let new = || r.gone(5);
    // An editor writes a new file and moves it over the old one.
    assert_eq!(rename(PHOTOS, PHOTOS, new(), Some(old())), (0, 1));
    assert_eq!(rename(PHOTOS, PHOTOS, new(), Some(new())), (0, 0));
    assert_eq!(rename(TOP, PHOTOS, old(), None), (0, 0));
    assert_eq!(rename(PHOTOS, PHOTOS, old(), None), (0, 0));
    // Into the bin, within it, and out of it.
    assert_eq!(rename(PHOTOS, IN_BIN, old(), None), (1, 0));
    assert_eq!(rename(PHOTOS, IN_BIN, new(), None), (0, 0));
    assert_eq!(rename(IN_BIN, THE_BIN, old(), Some(old())), (0, 0));
    assert_eq!(rename(IN_BIN, PHOTOS, old(), None), (0, 0));
    let folder = Gone {
        file_type: FileType::Directory,
        ..old()
    };
    assert_eq!(rename(PHOTOS, IN_BIN, folder, None), (0, 0));
    let linked = Gone { names: 2, ..old() };
    assert_eq!(rename(TOP, PHOTOS, new(), Some(linked)), (0, 0));
    assert_eq!(rename(PHOTOS, IN_BIN, linked, None), (0, 0));
}

#[test]
fn a_folder_is_looked_up_once_and_again_after_a_folder_moved() {
    let r = Rig::new(10, 100);
    let tree = Tree::default();
    assert!(r.changes.in_bin(ino(IN_BIN), &tree));
    assert!(!r.changes.in_bin(ino(PHOTOS), &tree));
    let asked = tree.0.get();
    for _ in 0..9 {
        assert!(r.changes.in_bin(ino(IN_BIN), &tree));
        assert!(!r.changes.in_bin(ino(PHOTOS), &tree));
    }
    assert_eq!(tree.0.get(), asked);
    r.clock.advance(Duration::from_secs(FOLDER_KNOWN));
    assert!(r.changes.in_bin(ino(IN_BIN), &tree));
    assert!(tree.0.get() > asked);
    let moved = Moved {
        moved: Gone {
            file_type: FileType::Directory,
            ..r.gone(0)
        },
        replaced: None,
    };
    let to = (ino(TOP), &b"x"[..]);
    r.changes.renamed(ANNA, ino(TOP), to, &moved, 1, &tree);
    assert!(lock(&r.changes.folders).is_empty());
    // Nobody can make one deletion cost thousands of questions, nor fill the memory.
    let asked = tree.0.get();
    assert!(!r.changes.in_bin(ino(1_000_000), &tree));
    assert!(tree.0.get() - asked <= 64);
    for n in 0..100 {
        r.changes.in_bin(ino(1_000_000 + n * 1000), &tree);
    }
    assert!(lock(&r.changes.folders).len() <= MAX_FOLDERS);
}

#[test]
fn a_write_counts_if_something_old_is_lost_and_once_for_each_file() {
    let r = Rig::new(10, 100);
    let write = |f: &Gone, size, offset, len| {
        let c = r
            .changes
            .writes(ANNA, f.ino, offset, len, 1, || Some(attr(f, size)));
        let counts = c.is_some();
        if let Some(c) = c {
            r.changes.note(c);
        }
        counts
    };
    const K: u64 = 1024;
    assert!(write(&r.gone(OLD), 100 * K, 0, 1));
    assert!(write(&r.gone(OLD), 100 * K, 20 * K, 100 * 1024));
    assert!(write(&r.gone(OLD), 100, 0, 500));
    // Longer only, also by a client that writes the last page again.
    assert!(!write(&r.gone(OLD), 100 * K, 100 * K, 10));
    assert!(!write(&r.gone(OLD), 100 * K, 96 * K, 5000));
    assert!(write(&r.gone(OLD), 100 * K, 96 * K, 4096));
    assert!(!write(&r.gone(OLD), 0, 0, 500));
    assert!(!write(&r.gone(OLD), 100, 0, 0));
    let f = r.gone(OLD);
    assert!(write(&f, 100, 0, 5));
    assert!(!write(&f, 100, 0, 5));
    // Then nobody asks for the attributes any more.
    let ask = || -> Option<Attr> { unreachable!("asked again") };
    assert!(r.changes.writes(ANNA, f.ino, 0, 5, 1, ask).is_none());
    assert!(r.changes.resizes(ANNA, f.ino, 0, 1, ask).is_none());
    // Deleting it afterwards is the same loss; somebody else's write is another one.
    let at = (ino(PHOTOS), &b"x"[..]);
    r.changes.unlinked(ANNA, at, &f, 1, &Tree::default());
    assert_eq!(r.totals(), [0, 5, 0]);
    let other = r
        .changes
        .writes(1001, f.ino, 0, 5, 1, || Some(attr(&f, 100)));
    assert!(other.is_some());
    // A day later it is another window.
    r.clock.advance(Duration::from_secs(ONE_WINDOW));
    assert!(write(&f, 100, 0, 5));

    let resize = |f: &Gone, size, new| {
        let attr = || Some(attr(f, size));
        r.changes.resizes(ANNA, f.ino, new, 1, attr).is_some()
    };
    assert!(resize(&r.gone(OLD), 100, 99));
    assert!(!resize(&r.gone(OLD), 100, 100));
    assert!(!resize(&r.gone(OLD), 100, 101));
    // Attributes that cannot be read count nothing and disturb nobody.
    let f = r.gone(OLD);
    assert!(r.changes.writes(ANNA, f.ino, 0, 5, 1, || None).is_none());
}

#[test]
fn a_new_file_costs_one_comparison_until_it_is_an_hour_old() {
    let r = Rig::new(10, 100);
    let first = r.gone(0);
    r.changes.made(first.ino);
    let (second, third) = (r.gone(0), r.gone(0));
    r.changes.made(second.ino);
    let ask = || -> Option<Attr> { unreachable!("asked for a new file") };
    let hour = Duration::from_secs(OLD.unsigned_abs());
    r.clock.advance(hour - Duration::from_secs(1));
    for f in [&first, &second, &third] {
        assert!(r.changes.writes(ANNA, f.ino, 0, 5, 1, ask).is_none());
    }
    r.clock.advance(Duration::from_secs(1));
    let write = |f: &Gone, age| {
        let btime = Timestamp::new(r.clock.now().secs() - age, 0).unwrap();
        let f = Gone { btime, ..*f };
        let attr = || Some(attr(&f, 9));
        r.changes.writes(ANNA, f.ino, 0, 5, 1, attr).is_some()
    };
    assert!(write(&first, OLD));
    // One that is still young says so for all later ones, for the rest of its hour.
    assert!(!write(&second, OLD - 60));
    assert!(r.changes.writes(ANNA, third.ino, 0, 5, 1, ask).is_none());
    r.clock.advance(Duration::from_secs(60));
    assert!(write(&second, OLD));
}

#[test]
fn a_clock_that_jumps_neither_makes_files_old_nor_forgets_the_window() {
    let mut r = Rig::new(10, 100);
    let new = r.gone(0);
    r.changes.made(new.ino);
    // Forward by a year: the files of the last hour are still new.
    let jump = |secs: i64| r.clock.set_wall((NOW + secs) * 1_000_000_000);
    jump(365 * 86_400);
    let write = |f: &Gone| {
        let attr = || Some(attr(f, 9));
        r.changes.writes(ANNA, f.ino, 0, 5, 1, attr).is_some()
    };
    assert!(!write(&new));
    // Back by a year: a file from "the future" is an old one, unless it is from just now.
    let (far, near) = (r.gone(0), r.gone(0));
    jump(0);
    r.clock.advance(Duration::from_secs(3600));
    assert!(write(&far));
    let soon = Timestamp::new(r.clock.now().secs() + 200, 0).unwrap();
    assert!(!write(&Gone {
        btime: soon,
        ..near
    }));
    // The windows do not see any of it.
    r.restart();
    r.delete(ANNA, 5, 1);
    r.clock.set_wall(0);
    r.delete(ANNA, 4, 1);
    assert!(!r.is_over(ANNA));
    r.clock.set_wall((NOW + 9_999_999) * 1_000_000_000);
    r.delete(ANNA, 1, 1);
    assert!(r.is_over(ANNA));
}

#[test]
fn the_windows_end_after_ten_minutes_and_a_day() {
    let at = |files, a_day, first: u64, pause: u64, second: u64| {
        let r = Rig::new(files, a_day);
        r.delete(ANNA, first, 1);
        r.clock.advance(Duration::from_secs(pause));
        r.delete(ANNA, second, 1);
        r.is_over(ANNA)
    };
    assert!(!at(10, 100, 9, 0, 0));
    assert!(at(10, 100, 9, 0, 1));
    assert!(at(10, 100, 9, 599, 1));
    assert!(!at(10, 100, 9, 600, 1));
    // The place of a part that is over is used again.
    assert!(!at(10, 100, 9, 6000, 9));
    // Slowly: only the second rule sees it.
    let slow = |every: u64| {
        let r = Rig::new(10, 48);
        for _ in 0..48 {
            r.delete(ANNA, 1, 1);
            r.clock.advance(Duration::from_secs(every));
        }
        r.is_over(ANNA)
    };
    assert!(slow(1790));
    assert!(!slow(1900));
}

#[test]
fn each_user_is_counted_alone_and_the_quietest_makes_room() {
    let r = Rig::new(10, 100);
    r.delete(ANNA, 9, 1);
    r.delete(1001, 9, 1);
    assert!(!r.is_over(ANNA) && !r.is_over(1001));
    for uid in 2000..2300 {
        r.clock.advance(Duration::from_millis(100));
        // She goes on, the other one does not.
        if uid == 2100 {
            r.delete(1001, 0, 1);
        }
        r.delete(uid, 1, 1);
    }
    let state = lock(&r.changes.state);
    assert_eq!(state.users.len(), MAX_USERS);
    assert!(!state.users.contains_key(&1001) && state.users.contains_key(&2299));
    drop(state);
    // Root is a user like others.
    r.delete(0, 10, 1);
    assert!(r.is_over(0));
}

#[test]
fn the_newest_snapshot_from_before_is_kept_and_given_back() {
    let mut r = Rig::new(10, 100);
    let mut store = Store::with(&[10, 20, 30]);
    store.file = Some(r.file());
    r.clock.advance(Duration::from_secs(30));
    r.delete(ANNA, 4, 25);
    r.clock.advance(Duration::from_secs(120));
    r.delete(ANNA, 5, 35);
    assert!(r.incident().is_none());
    r.changes.work(&store);
    assert!(store.kept().is_empty() && r.incident().is_none());

    r.delete(ANNA, 1, 36);
    // Nobody is told before the snapshot is kept.
    assert!(r.incident().is_none() && r.changes.wait());
    r.changes.work(&store);
    let shown = r.incident().unwrap();
    assert_eq!(shown.snapshot, Ok(("s20".to_owned(), true)));
    assert_eq!((shown.deleted, shown.since), (10, NOW + 30));
    assert_eq!(shown.users, [ANNA]);
    assert_eq!(store.kept(), ["s20"]);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&r.file()), 0o600);
    assert_eq!(mode(r.file().parent().unwrap()), 0o700);

    // It grows with whoever did it, and with others only once they are over a limit too.
    store.file = None;
    r.delete(ANNA, 7, 40);
    r.delete(1001, 9, 40);
    assert_eq!(r.incident().unwrap().deleted, 17);
    r.delete(1001, 1, 40);
    r.changes.work(&store);
    r.restart();
    let shown = r.incident().unwrap();
    assert_eq!((shown.deleted, shown.users), (27, vec![ANNA, 1001]));
    assert_eq!(store.kept(), ["s20"], "one snapshot for each incident");
    r.delete(1001, 1, 40);
    assert_eq!(r.incident().unwrap().deleted, 28);

    store.file = Some(r.file());
    let ended = r.changes.end(false, &store).unwrap();
    assert!(ended.changed && !ended.snapshot.unwrap().is_kept());
    assert!(store.kept().is_empty() && r.incident().is_none());
    let again = r.changes.end(false, &store).unwrap();
    assert_eq!((again.changed, again.snapshot), (false, None));
    // Counting begins anew, and the next one is another incident.
    r.delete(ANNA, 9, 41);
    r.changes.work(&store);
    assert!(r.incident().is_none());
    r.delete(ANNA, 1, 41);
    r.changes.work(&store);
    assert_eq!(r.incident().unwrap().deleted, 10);
    let ended = r.changes.end(true, &store).unwrap();
    assert!(ended.snapshot.unwrap().is_kept());
    assert_eq!(store.kept(), ["s30"]);
    r.restart();
    assert!(r.incident().is_none());
}

#[test]
fn what_a_person_keeps_is_never_given_back() {
    // Kept before the incident.
    let r = Rig::new(10, 100);
    let store = Store::with(&[10]);
    store.keep(10, true).unwrap();
    r.delete(ANNA, 10, 11);
    r.changes.work(&store);
    let ended = r.changes.end(false, &store).unwrap();
    assert!(ended.snapshot.unwrap().is_kept());
    // Kept while it is open, also over a restart.
    let mut r = Rig::new(10, 100);
    let store = Store::with(&[10]);
    r.delete(ANNA, 10, 11);
    r.changes.work(&store);
    r.changes.by_hand(10, true, &store);
    r.restart();
    let ended = r.changes.end(false, &store).unwrap();
    assert!(ended.snapshot.unwrap().is_kept());
}

#[test]
fn a_snapshot_that_somebody_deletes_or_gives_back_is_named_no_more() {
    for delete in [true, false] {
        let mut r = Rig::new(10, 100);
        let store = Store::with(&[10, 20]);
        r.delete(ANNA, 10, 25);
        r.changes.work(&store);
        if delete {
            lock(&store.all).retain(|s| s.snapshot_id != 20);
        } else {
            store.keep(20, false).unwrap();
        }
        r.changes.by_hand(20, false, &store);
        assert_eq!(r.incident().unwrap().snapshot, Err(NoSnapshot::ByHand));
        // It was their decision, so no other one is kept.
        r.changes.work(&store);
        assert!(store.kept().is_empty());
        r.restart();
        assert_eq!(r.incident().unwrap().snapshot, Err(NoSnapshot::ByHand));
        let ended = r.changes.end(false, &store).unwrap();
        assert!(ended.changed && ended.snapshot.is_none());
    }
}

#[test]
fn without_one_from_before_the_oldest_since_is_kept_or_one_is_taken() {
    let r = Rig::new(10, 100);
    let store = Store::with(&[30, 20]);
    // Whoever made this one removes it.
    store.add(5, SnapshotOrigin::Backup);
    r.delete(ANNA, 10, 15);
    r.changes.work(&store);
    let shown = r.incident().unwrap();
    assert_eq!(shown.snapshot, Ok(("s20".to_owned(), false)));

    let mut r = Rig::new(10, 100);
    let store = Store::default();
    r.delete(ANNA, 10, 15);
    r.changes.work(&store);
    let (name, before) = r.incident().unwrap().snapshot.unwrap();
    assert_eq!(name, "many-changes-2026-12-27-000000Z");
    assert!(!before);
    r.delete(ANNA, 500, 15);
    r.changes.work(&store);
    r.restart();
    r.changes.work(&store);
    assert_eq!(lock(&store.all).len(), 1);
    // It is no snapshot of the schedule, so it stays.
    let ended = r.changes.end(false, &store).unwrap();
    assert_eq!(ended.snapshot.unwrap().origin, SnapshotOrigin::Alarm);
}

#[test]
fn an_incident_without_a_snapshot_says_why_and_tries_again() {
    let r = Rig::new(10, 100);
    let store = Store::with(&[10]);
    *lock(&store.fails) = Some(ErrorKind::NoSpace);
    r.delete(ANNA, 10, 15);
    r.changes.work(&store);
    assert_eq!(r.incident().unwrap().snapshot, Err(NoSnapshot::Failed));
    *lock(&store.fails) = None;
    r.changes.work(&store);
    assert_eq!(r.incident().unwrap().snapshot, Ok(("s10".to_owned(), true)));
    // The dataset has failed: the alert ends, and the snapshot is left as it is.
    *lock(&store.fails) = Some(ErrorKind::ReadOnly);
    let ended = r.changes.end(false, &store).unwrap();
    assert!(ended.snapshot.unwrap().is_kept() && r.incident().is_none());

    let r = Rig::new(10, 100);
    let store = Store {
        plain: true,
        ..Store::default()
    };
    r.delete(ANNA, 10, 15);
    r.changes.work(&store);
    assert_eq!(r.incident().unwrap().snapshot, Err(NoSnapshot::PlainFiles));
    assert!(r.changes.end(false, &store).unwrap().changed);
}

/// The power goes before and after each change of a snapshot. The file is written between them.
#[test]
fn no_stop_leaves_an_alert_that_names_a_snapshot_that_is_not_kept() {
    let check = |r: &mut Rig, store: &Store| {
        r.restart();
        let named = r.incident().map(|i| i.snapshot.unwrap().0);
        if let Some(name) = named {
            let all = lock(&store.all).clone();
            let s = all.iter().find(|s| s.name == name).unwrap();
            assert!(s.is_kept() || s.origin != SnapshotOrigin::Schedule);
        }
    };
    for scheduled in [true, false] {
        for before in [true, false] {
            let mut r = Rig::new(10, 100);
            let mut store = Store::with(if scheduled { &[10] } else { &[] });
            store.file = Some(r.file());
            r.delete(ANNA, 10, 15);
            *lock(&store.stops) = Some(before);
            assert!(catch_unwind(AssertUnwindSafe(|| r.changes.work(&store))).is_err());
            assert!(r.incident().is_none());
            check(&mut r, &store);
            assert!(r.incident().is_none());

            // It goes on: another incident, and never a second snapshot that is taken.
            r.delete(ANNA, 10, 16);
            r.changes.work(&store);
            check(&mut r, &store);
            assert!(r.incident().is_some());
            assert_eq!(lock(&store.all).len(), 1);

            // The same at the end.
            *lock(&store.stops) = Some(before);
            let marked = scheduled && before;
            let end = catch_unwind(AssertUnwindSafe(|| r.changes.end(false, &store)));
            assert_eq!(end.is_err(), marked, "{scheduled} {before}");
            check(&mut r, &store);
            assert!(r.incident().is_none());
        }
    }
}

#[test]
fn a_damaged_file_is_said_and_ends_by_a_person() {
    let mut r = Rig::new(10, 100);
    let store = Store::with(&[10]);
    r.delete(ANNA, 10, 15);
    r.changes.work(&store);
    let good = std::fs::read_to_string(r.file()).unwrap();
    let bad = [
        String::new(),
        "{".to_owned(),
        good.replace("\"version\":1", "\"version\":2"),
        good.replace("[1000]", "[]"),
        good.replace("[1000]", &format!("{:?}", [1u32; 17])),
        good.replace("s10", "s\\n10"),
        good.replace("\"no_snapshot\":null", "\"no_snapshot\":\"failed\""),
        good.replace("\"since\"", "\"more\":1,\"since\""),
        good.clone() + &" ".repeat(20_000),
    ];
    for text in bad {
        assert_ne!(text, good);
        std::fs::write(r.file(), &text).unwrap();
        r.restart();
        let sample = r.changes.sample();
        assert!(sample.unreadable && sample.is_open(), "{text}");
        assert!(sample.incident.is_none());
        let (_, step) = sample.explain("d").unwrap();
        assert!(step.contains("nerofs changes ok d"), "{step}");
        // Nothing is written over it before there is something new.
        r.changes.work(&store);
        assert_eq!(std::fs::read_to_string(r.file()).unwrap(), text);
        let ended = r.changes.end(false, &store).unwrap();
        assert!(ended.changed && ended.snapshot.is_none() && !r.file().exists());
        assert!(!r.changes.sample().is_open());
    }
    // A new incident takes its place.
    std::fs::write(r.file(), "{").unwrap();
    r.restart();
    r.delete(ANNA, 10, 15);
    r.changes.work(&store);
    let sample = r.changes.sample();
    assert!(!sample.unreadable && sample.incident.is_some());
    // Something that is no file stops neither the start nor an alert.
    std::fs::remove_file(r.file()).unwrap();
    std::fs::create_dir(r.file()).unwrap();
    r.restart();
    assert!(r.changes.sample().unreadable);
    let e = r.changes.end(false, &store).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io);
    r.delete(ANNA, 10, 15);
    r.changes.work(&store);
    let sample = r.changes.sample();
    assert!(sample.unreadable && sample.incident.is_some());
    assert!(r.changes.end(false, &store).is_err());
    assert!(r.incident().is_some(), "nothing was ended");
}

/// `changes ok` at the same moment as new changes: each file is in the old incident, in a new one, or
/// counts towards the next.
#[test]
fn ending_and_counting_at_once_lose_nothing_and_mark_nothing_for_good() {
    let r = Rig::new(10, 100_000);
    let changes = &r.changes;
    let store = &Store::with(&[10]);
    let done = &std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let writers: Vec<_> = (0..3u64)
            .map(|t| {
                s.spawn(move || {
                    for n in 0..3000 {
                        changes.note(Change {
                            uid: ANNA,
                            ino: ino(1 + t * 10_000 + n),
                            what: What::Deleted,
                            stays: false,
                            before: 15,
                        });
                    }
                })
            })
            .collect();
        s.spawn(move || {
            while !done.load(Ordering::Acquire) {
                changes.work(store);
            }
        });
        for _ in 0..200 {
            let ended = changes.end(false, store).unwrap();
            assert!(ended.snapshot.is_none_or(|s| !s.is_kept()));
        }
        for w in writers {
            w.join().unwrap();
        }
        done.store(true, Ordering::Release);
    });
    assert_eq!(r.totals(), [9000, 0, 0]);
    changes.work(store);
    changes.end(false, store).unwrap();
    assert!(store.kept().is_empty());
}

#[test]
fn many_users_make_one_incident() {
    let r = Rig::new(10, 100);
    let store = Store::with(&[10]);
    for uid in 1..=300 {
        r.delete(uid, 10, 15);
    }
    r.changes.work(&store);
    let shown = r.incident().unwrap();
    assert_eq!(shown.users.len(), MAX_NAMED);
    assert_eq!(shown.deleted, 10 * MAX_NAMED as u64);
    assert_eq!(store.kept(), ["s10"]);
}

#[test]
fn the_text_names_the_snapshot_and_the_way_out() {
    let of = |snapshot| {
        let incident = IncidentShown {
            since: 0,
            deleted: 214,
            rewritten: 3,
            replaced: 0,
            users: vec![1000, 1001],
            snapshot,
        };
        let sample = ManyChangesSample {
            incident: Some(incident),
            ..ManyChangesSample::default()
        };
        sample.explain("main").unwrap()
    };
    let (message, step) = of(Ok(("auto-x".to_owned(), true)));
    assert_eq!(
        message,
        "214 older files were deleted, 3 overwritten and 0 replaced by another file, by user number 1000, 1001"
    );
    assert!(step.contains("sudo nerofs changes ok main"), "{step}");
    assert!(step.contains("snapshot recover main auto-x PATH"), "{step}");
    let mut said = vec![step];
    for snapshot in [
        Ok(("auto-x".to_owned(), false)),
        Err(NoSnapshot::PlainFiles),
        Err(NoSnapshot::Failed),
        Err(NoSnapshot::ByHand),
    ] {
        let (_, step) = of(snapshot);
        assert!(!said.contains(&step), "{step}");
        said.push(step);
    }
    assert!(ManyChangesSample::default().explain("main").is_none());
}
