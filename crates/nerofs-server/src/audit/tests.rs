// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The recorder over a real dataset.

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use nerofs_core::config::Config;
use nerofs_core::id::{DomainId, KeyEpoch};
use nerofs_core::time::{ManualClock, SystemClock};
use nerofs_journal::chain::{Fault, chain_name};
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};
use nerofs_vfs::vfs::{EraseCapability, EraseOptions};

use super::*;
use crate::datasets::{ObjectVfs, OpenDataset};
use crate::storage::{StorageServices, generate_kek_file};

const DATASET: DatasetId = DatasetId::from_bytes([7; 16]);
/// The only erase domain of [`Flat`].
const CLOSES: DomainId = DomainId::from_bytes([1; 16]);
/// Longer than any look here takes.
const LONG: Duration = Duration::from_secs(600);
const NOW: i64 = 1_800_000_000;

fn fast() -> Timing {
    Timing {
        collect: Duration::from_millis(1),
        tick: Duration::from_millis(5),
        again: (Duration::from_millis(5), Duration::from_millis(5)),
        ..TIMING
    }
}

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn settings(dir: &Path) -> AuditSettings {
    AuditSettings {
        dir: dir.join("audit"),
        opened: true,
        strict: false,
        keep_days: 90,
        max_bytes: 1 << 30,
    }
}

fn who(uid: u32) -> Arc<Actor> {
    Arc::new(Actor {
        export: "home".to_owned(),
        uid,
        gid: 100,
        claimed_uid: None,
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        caller: None,
    })
}

fn at(folder: InodeId, name: &[u8]) -> Option<Place<'_>> {
    Some(Place { folder, name })
}

fn everything() -> AuditQuery {
    AuditQuery {
        limit: usize::MAX,
        ..AuditQuery::default()
    }
}

fn is_about_the_record(kind: EventKind) -> bool {
    kind as u16 >= EventKind::Started as u16
}

/// The events of files, oldest first, once the queue is empty.
fn read(r: &Recorder, record: Record) -> Vec<(EventKind, ShownName, ShownName, AuditEvent)> {
    wait(r);
    let mut page = r.list(record, &everything()).unwrap();
    assert_eq!(page.next, None);
    page.lines.reverse();
    let lines = page.lines.into_iter();
    lines
        .map(|l| (l.event.unwrap(), l.name, l.to_name))
        .filter(|(e, ..)| !is_about_the_record(e.kind))
        .map(|(e, a, b)| (e.kind, a, b, e))
        .collect()
}

fn wait(r: &Recorder) {
    let last = lock(&r.shared.queue).last;
    for _ in 0..2000 {
        let durable = r.shared.progress.borrow().durable;
        let status = lock(&r.shared.status);
        // The heads are there when the first round is over.
        if durable >= last && status.busy.is_none() && status.heads[0].is_some() {
            return;
        }
        drop(status);
        std::thread::sleep(Duration::from_millis(5));
    }
    unreachable!("the record was not written: {:?}", r.sample());
}

fn known(name: &str) -> ShownName {
    ShownName::Known(name.as_bytes().to_vec())
}

/// A dataset without folders of its own: every name is in the root or in a folder that somebody has named.
#[derive(Default)]
struct Flat {
    asked: AtomicUsize,
    closed: AtomicUsize,
}

impl Names for Flat {
    fn names_of(&self, folder: InodeId) -> Result<NamesOf> {
        // As if folder 60 were in a domain of its own.
        Ok(if folder.get() == 60 {
            NamesOf::Domain(CLOSES, KeyEpoch::INITIAL)
        } else {
            NamesOf::Plain
        })
    }
    fn folder_name(&self, ino: InodeId) -> Result<Option<(InodeId, Vec<u8>)>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Ok((ino.get() == 50).then(|| (InodeId::ROOT, b"found".to_vec())))
    }
    fn event_name(&self, name: &[u8], of: NamesOf, _: &NameContext) -> Result<Option<EventName>> {
        let gone = of != NamesOf::Plain && self.closed.load(Ordering::SeqCst) > 0;
        Ok((!gone).then(|| EventName::Plain(name.to_vec())))
    }
    fn read_event_name(&self, name: &EventName, _: &NameContext) -> Result<Option<Vec<u8>>> {
        Ok(match name {
            EventName::Plain(n) => Some(n.clone()),
            EventName::Sealed { .. } => None,
        })
    }
    fn closed_domains(&self) -> Result<Vec<DomainId>> {
        Ok(vec![CLOSES; self.closed.load(Ordering::SeqCst)])
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    clock: Arc<ManualClock>,
    names: Arc<Flat>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: private_tempdir(),
            clock: Arc::new(ManualClock::new(NOW * 1_000_000_000)),
            names: Arc::default(),
        }
    }

    fn start(&self, settings: AuditSettings, timing: Timing) -> Arc<Recorder> {
        let names: Arc<dyn Names> = Arc::clone(&self.names) as Arc<dyn Names>;
        let clock = Arc::clone(&self.clock) as Arc<dyn Clock>;
        Recorder::with_timing(
            "d",
            DATASET,
            settings,
            Arc::downgrade(&names),
            clock,
            timing,
        )
        .unwrap()
    }

    fn begin(&self) -> Arc<Recorder> {
        self.start(settings(self.dir.path()), fast())
    }

    fn gone(&self, ino: u64, uid: u32, age: i64) -> Gone {
        Gone {
            ino: InodeId::new(ino).unwrap(),
            file_type: FileType::Regular,
            uid,
            btime: Timestamp::new(self.clock.now().secs() - age, 0).unwrap(),
            names: 1,
        }
    }
}

fn ino(n: u64) -> InodeId {
    InodeId::new(n).unwrap()
}

#[test]
fn an_event_has_the_whole_path_if_somebody_knows_it() {
    let f = Fixture::new();
    let r = f.begin();
    let who = who(1000);
    r.learn(InodeId::ROOT, b"photos", ino(2), FileType::Directory);
    r.learn(ino(2), b"2026", ino(3), FileType::Directory);
    r.learn(ino(3), b"a.jpg", ino(9), FileType::Regular);
    let made = FileEvent {
        place: at(ino(3), b"b.jpg"),
        inode: Some(ino(10)),
        ..FileEvent::new(EventKind::Created)
    };
    assert_eq!(r.record(&who, &made), 1);
    let read_it = FileEvent {
        inode: Some(ino(9)),
        bytes: 5,
        ..FileEvent::new(EventKind::Read)
    };
    r.record(&who, &read_it);
    // Found by looking into the folder above, and a folder that nobody can name.
    for folder in [50, 51, 51] {
        let e = FileEvent {
            place: at(ino(folder), b"x"),
            before: Some(f.gone(20, 1000, 90_000)),
            ..FileEvent::new(EventKind::Deleted)
        };
        r.record(&who, &e);
    }
    let renamed = FileEvent {
        place: at(ino(3), b"a.jpg"),
        to: at(InodeId::ROOT, b"c.jpg"),
        before: Some(f.gone(9, 1000, 90_000)),
        inode: Some(ino(9)),
        ..FileEvent::new(EventKind::Renamed)
    };
    r.record(&who, &renamed);
    let got = read(&r, Record::Changes);
    let names: Vec<_> = got
        .iter()
        .map(|(k, a, b, e)| (*k, a, b, e.partial))
        .collect();
    let none = &ShownName::None;
    assert_eq!(
        names,
        vec![
            (
                EventKind::Created,
                &known("/photos/2026/b.jpg"),
                none,
                false
            ),
            (EventKind::Deleted, &known("/found/x"), none, false),
            (EventKind::Deleted, &known("x"), none, true),
            (EventKind::Deleted, &known("x"), none, true),
            (
                EventKind::Renamed,
                &known("/photos/2026/a.jpg"),
                &known("/c.jpg"),
                false
            ),
        ]
    );
    assert_eq!(
        f.names.asked.load(Ordering::SeqCst),
        2,
        "asked once for each folder"
    );
    let e = &got[0].3;
    assert_eq!(
        (e.uid, e.gid, e.inode),
        (Some(1000), Some(100), Some(ino(10)))
    );
    assert_eq!((e.export.as_deref(), e.at.secs()), (Some("home"), NOW));
    // The new name of a file is known at once.
    let rest = read(&r, Record::Rest);
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].3.bytes, Some(5));
    r.record(&super::tests::who(5), &read_it);
    assert_eq!(read(&r, Record::Rest)[1].1, known("/c.jpg"));
    r.stop();
}

#[test]
fn many_calls_are_one_event_and_one_summary() {
    let f = Fixture::new();
    let r = f.begin();
    let write = |uid, n| {
        let e = FileEvent {
            inode: Some(ino(n)),
            bytes: 10,
            ..FileEvent::new(EventKind::Written)
        };
        r.record(&who(uid), &e)
    };
    assert_eq!(write(1, 9), 1);
    for _ in 0..500 {
        assert_eq!(write(1, 9), 1, "the number of the first one");
    }
    write(2, 9);
    write(1, 8);
    assert_eq!(read(&r, Record::Changes).len(), 3);
    f.clock.advance(Duration::from_secs(301));
    std::thread::sleep(Duration::from_millis(50));
    let got = read(&r, Record::Changes);
    assert_eq!(got.len(), 4);
    let e = &got[3].3;
    assert_eq!((e.count, e.bytes, e.uid), (Some(500), Some(5000), Some(1)));
    assert_eq!((e.since.unwrap().secs(), e.at.secs()), (NOW, NOW));
    // After the rest the next one is a first one, and what is open at the end is written then.
    write(1, 9);
    write(1, 9);
    r.stop();
    let got = r.list(Record::Changes, &everything()).unwrap().lines;
    let kinds: Vec<_> = got.iter().map(|l| l.event.as_ref().unwrap().kind).collect();
    assert_eq!(
        kinds[..3],
        [EventKind::Ended, EventKind::Written, EventKind::Written]
    );
    assert_eq!(got[1].event.as_ref().unwrap().count, Some(1));
}

#[test]
fn nobody_hides_a_deletion_behind_noise() {
    let f = Fixture::new();
    let r = f.start(
        AuditSettings {
            // 3 MiB for changes: 384 KiB for a user and a day.
            max_bytes: 4 << 20,
            ..settings(f.dir.path())
        },
        fast(),
    );
    let delete = |uid, name: &[u8], gone| {
        let e = FileEvent {
            place: at(InodeId::ROOT, name),
            inode: Some(ino(5)),
            before: Some(gone),
            ..FileEvent::new(EventKind::Deleted)
        };
        r.record(&who(uid), &e);
    };
    // They make and delete files of their own.
    for i in 0..20_000 {
        delete(6, format!("noise{i}").as_bytes(), f.gone(5, 6, 10));
    }
    // Then something that was there, and something that another user has just made.
    delete(6, b"old", f.gone(5, 6, 4000));
    delete(6, b"theirs", f.gone(5, 7, 10));
    wait(&r);
    f.clock.advance(Duration::from_secs(61));
    std::thread::sleep(Duration::from_millis(50));
    let got = read(&r, Record::Changes);
    let detail = got.iter().filter(|g| g.3.count.is_none()).count();
    assert!((500..3000).contains(&detail), "{detail}");
    assert!(!r.sample().crowded, "only their own");
    let counted: Vec<_> = got.iter().filter(|g| g.3.count.is_some()).collect();
    assert_eq!(counted.len(), 1);
    let all = u64::try_from(detail).unwrap() - 2 + counted[0].3.count.unwrap();
    assert_eq!(all, 20_000);
    assert_eq!(counted[0].2, known("/noise19999"), "the last name");
    // Whoever asks for one of those that were only counted sees that they were counted.
    let of = |uid| AuditQuery {
        name: Some(b"/noise15000".to_vec()),
        uid: Some(uid),
        kinds: vec![EventKind::Deleted],
        ..everything()
    };
    let lines = r.list(Record::Changes, &of(6)).unwrap().lines;
    assert_eq!(lines.len(), 1);
    assert_eq!(
        lines[0].event.as_ref().unwrap().count,
        counted[0].3.count,
        "the bundle"
    );
    assert_eq!(r.list(Record::Changes, &of(7)).unwrap().lines, vec![]);
    assert!(got.iter().any(|g| g.1 == known("/old")));
    assert!(got.iter().any(|g| g.1 == known("/theirs")));
    // The next day they are recorded in detail again.
    f.clock.advance(Duration::from_secs(86_400));
    delete(6, b"tomorrow", f.gone(5, 6, 10));
    assert!(
        read(&r, Record::Changes)
            .iter()
            .any(|g| g.1 == known("/tomorrow"))
    );
    r.stop();
}

/// Two users of one person: one makes, the other deletes.
#[test]
fn what_was_there_has_a_part_of_its_own_and_even_that_has_an_end() {
    let f = Fixture::new();
    let set = AuditSettings {
        max_bytes: 4 << 20,
        ..settings(f.dir.path())
    };
    let small = Timing {
        segment: 64 << 10,
        clean: Duration::ZERO,
        ..fast()
    };
    let r = f.start(set, small);
    let delete = |uid, name: &[u8], gone| {
        let e = FileEvent {
            place: at(InodeId::ROOT, name),
            inode: Some(ino(5)),
            before: Some(gone),
            ..FileEvent::new(EventKind::Deleted)
        };
        r.record(&who(uid), &e);
    };
    delete(9, b"the real one", f.gone(5, 8, 4000));
    for _day in 0..2 {
        for i in 0..60_000 {
            delete(6, format!("noise{i}").as_bytes(), f.gone(5, 7, 1));
            if i % 5000 == 0 {
                wait(&r);
            }
        }
        wait(&r);
        assert!(r.sample().crowded);
        // Somebody else still has room, also for what is new.
        let made = FileEvent {
            place: at(InodeId::ROOT, b"new"),
            ..FileEvent::new(EventKind::Created)
        };
        r.record(&who(1), &made);
        f.clock.advance(Duration::from_secs(43_200));
        std::thread::sleep(Duration::from_millis(100));
        let got = read(&r, Record::Changes);
        assert!(got.iter().any(|g| g.1 == known("/the real one")));
        assert!(got.iter().any(|g| g.1 == known("/new")));
        let counted: Vec<_> = got.iter().filter(|g| g.3.count.is_some()).collect();
        assert!(counted.iter().all(|g| g.3.uid == Some(6)));
        f.clock.advance(Duration::from_secs(43_200));
        // The writer looks at the day in its next round, whenever that is.
        for _ in 0..2000 {
            if !r.sample().crowded {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!r.sample().crowded);
    }
    r.stop();
}

#[test]
fn who_reads_very_much_takes_the_place_of_nobody() {
    let f = Fixture::new();
    let r = f.begin();
    let call = |uid, kind, n: u64| {
        let e = FileEvent {
            inode: Some(ino(n)),
            bytes: 1,
            ..FileEvent::new(kind)
        };
        r.record(&who(uid), &e);
    };
    for _ in 0..2 {
        call(8, EventKind::Read, 5);
        call(7, EventKind::Written, 5);
        call(6, EventKind::Written, 5);
    }
    for i in 0..40_000 {
        call(6, EventKind::Read, 100 + i);
        if i % 4000 == 0 {
            wait(&r);
        }
    }
    let open = [0, 1].map(|i| lock(&r.shared.tallies[i]).len());
    assert_eq!(open, [2, 1 + 4096]);
    for i in 0..4096 {
        call(6, EventKind::Written, 100 + i);
    }
    call(7, EventKind::Written, 5);
    r.stop();
    let mut got = r.list(Record::Changes, &everything()).unwrap().lines;
    got.reverse();
    let of = |uid| {
        let events = got.iter().filter_map(|l| l.event.as_ref());
        let theirs = events.filter(move |e| e.uid == Some(uid) && e.inode == Some(ino(5)));
        theirs.map(|e| e.count).collect::<Vec<_>>()
    };
    assert_eq!(of(7), [None, Some(2)], "one summary at the end");
    assert_eq!(of(6), [None, Some(1)], "their oldest made room");
    let events = got.iter().map(|l| l.event.as_ref().unwrap());
    let mut calls = events.filter(|e| !is_about_the_record(e.kind));
    assert!(calls.all(|e| e.uid.is_some() && e.address.is_some()));
}

#[test]
fn a_broken_record_keeps_no_names_of_an_erased_domain() {
    let f = Fixture::new();
    let audit = f.dir.path().join("audit");
    std::fs::write(&audit, "in the way").unwrap();
    let r = f.begin();
    let made = |folder, name: &'static [u8]| {
        let e = FileEvent {
            place: at(folder, name),
            to: at(folder, name),
            ..FileEvent::new(EventKind::Renamed)
        };
        r.record(&who(1), &e);
    };
    r.learn(ino(60), b"Secret", ino(9), FileType::Regular);
    made(ino(60), b"Secret");
    made(InodeId::ROOT, b"other");
    f.names.closed.store(1, Ordering::SeqCst);
    let secrets = || {
        let q = lock(&r.shared.queue);
        let files = q.entries.iter().filter_map(|e| match e {
            Entry::File(p) => Some(p),
            _ => None,
        });
        let names = files.flat_map(|p| [&p.place, &p.to]).flatten();
        names.filter(|p| *p.name == *b"Secret").count()
    };
    let gone = || {
        while secrets() > 0 || lock(&r.shared.known).len() > 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    gone();
    // One that was under way.
    made(ino(60), b"Secret");
    gone();
    std::fs::remove_file(&audit).unwrap();
    let got = read(&r, Record::Changes);
    let names: Vec<_> = got.into_iter().map(|g| g.1).collect();
    assert_eq!(names, [ShownName::None, known("/other"), ShownName::None]);
    r.stop();
}

#[test]
fn a_record_that_cannot_be_written_says_so_and_loses_nothing_that_fits() {
    let f = Fixture::new();
    let audit = f.dir.path().join("audit");
    std::fs::write(&audit, "in the way").unwrap();
    for strict in [false, true] {
        let set = AuditSettings {
            strict,
            ..settings(f.dir.path())
        };
        let r = f.start(set, fast());
        while r.sample().broken.is_none() {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(r.admit().is_none());
        let e = FileEvent {
            place: at(InodeId::ROOT, b"x"),
            ..FileEvent::new(EventKind::Created)
        };
        for n in 1..=100 {
            assert_eq!(r.record(&who(1), &e), n);
        }
        std::fs::remove_file(&audit).unwrap();
        assert_eq!(read(&r, Record::Changes).len(), 100);
        assert_eq!(r.sample().broken, None);
        assert!(r.admit().is_some());
        r.stop();
        assert!(r.admit().is_none(), "nothing begins after the end");
        std::fs::remove_dir_all(&audit).unwrap();
        std::fs::write(&audit, "in the way").unwrap();
    }
}

#[test]
fn a_full_queue_counts_what_is_lost() {
    let f = Fixture::new();
    std::fs::write(f.dir.path().join("audit"), "in the way").unwrap();
    let r = f.begin();
    let e = FileEvent {
        place: at(InodeId::ROOT, b"x"),
        before: Some(f.gone(5, 9, 4000)),
        ..FileEvent::new(EventKind::Deleted)
    };
    let who = who(1);
    for _ in 0..QUEUE + 30 {
        r.record(&who, &e);
    }
    assert_eq!(r.sample().lost, 30);
    std::fs::remove_file(f.dir.path().join("audit")).unwrap();
    wait(&r);
    r.stop();
    // More than one page takes, whatever the limit.
    let (mut events, mut query) = (Vec::new(), everything());
    loop {
        let page = r.list(Record::Changes, &query).unwrap();
        events.extend(page.lines.into_iter().map(|l| l.event.unwrap()));
        query.before = page.next;
        if page.next.is_none() {
            break;
        }
    }
    let lost: Vec<_> = events
        .iter()
        .filter(|e| e.kind == EventKind::Lost)
        .collect();
    assert_eq!((lost.len(), lost[0].count), (1, Some(30)));
    assert_eq!(lost[0].what, Some(EventKind::Deleted));
    // Nobody can say whose they were or how they were called, so no question for deletions hides that they are missing.
    let mut nobody = AuditQuery {
        name: Some(b"none".to_vec()),
        uid: Some(777),
        kinds: vec![EventKind::Deleted],
        ..everything()
    };
    let missing = |q: &AuditQuery| {
        let mut q = q.clone();
        let mut lines = Vec::new();
        loop {
            let page = r.list(Record::Changes, &q).unwrap();
            lines.extend(page.lines);
            q.before = page.next;
            if q.before.is_none() {
                break lines.len();
            }
        }
    };
    assert_eq!(missing(&nobody), 1);
    nobody.kinds = vec![EventKind::Written];
    assert_eq!(missing(&nobody), 0, "none of those is missing");
    nobody.kinds.clear();
    nobody.until = Timestamp::new(NOW - 1, 0);
    assert_eq!(missing(&nobody), 0, "not at that time");
    let deleted = events
        .iter()
        .filter(|e| e.kind == EventKind::Deleted)
        .count();
    assert_eq!(deleted, QUEUE);
}

#[test]
fn reads_leave_room_for_changes_in_the_queue() {
    let f = Fixture::new();
    let audit = f.dir.path().join("audit");
    std::fs::write(&audit, "in the way").unwrap();
    let r = f.begin();
    let who = who(1);
    for i in 0..QUEUE {
        let e = FileEvent {
            inode: Some(ino(1000 + u64::try_from(i).unwrap())),
            ..FileEvent::new(EventKind::Read)
        };
        r.record(&who, &e);
    }
    let lost = r.sample().lost;
    assert_eq!(usize::try_from(lost).unwrap(), QUEUE - QUEUE_REST);
    let gone = FileEvent {
        place: at(InodeId::ROOT, b"x"),
        before: Some(f.gone(5, 9, 4000)),
        ..FileEvent::new(EventKind::Deleted)
    };
    assert_ne!(r.record(&who, &gone), 0);
    assert_eq!(r.sample().lost, lost, "the deletion has a place");
    std::fs::remove_file(&audit).unwrap();
    r.stop();
}

#[test]
fn a_strict_write_without_room_is_a_first_one_again() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let f = Fixture::new();
    let audit = f.dir.path().join("audit");
    std::fs::write(&audit, "in the way").unwrap();
    let set = AuditSettings {
        strict: true,
        ..settings(f.dir.path())
    };
    let r = f.start(set, fast());
    for _ in 0..QUEUE + QUEUE_KEPT {
        r.note(EventKind::AdminStarted, None, None, String::new());
    }
    let write = || {
        let e = FileEvent {
            inode: Some(ino(5)),
            ..FileEvent::new(EventKind::Written)
        };
        r.durable(r.record(&who(1), &e))
    };
    for _ in 0..3 {
        assert!(!rt.block_on(write()), "told at once");
    }
    std::fs::remove_file(&audit).unwrap();
    wait(&r);
    assert!(rt.block_on(write()));
    assert!(rt.block_on(write()), "counted with the one before");
    r.stop();
    let got = r.list(Record::Changes, &everything()).unwrap();
    let kinds = got.lines.iter().map(|l| l.event.as_ref().unwrap().kind);
    assert_eq!(kinds.filter(|k| *k == EventKind::Written).count(), 2);
}

#[test]
fn a_start_says_whether_something_may_be_missing() {
    let f = Fixture::new();
    let started = |r: &Recorder| {
        wait(r);
        let q = AuditQuery {
            kinds: vec![EventKind::Started],
            ..everything()
        };
        let mut page = r.list(Record::Changes, &q).unwrap();
        page.lines
            .remove(0)
            .event
            .unwrap()
            .since
            .map(Timestamp::secs)
    };
    let r = f.begin();
    assert_eq!(started(&r), None);
    r.stop();
    f.clock.advance(Duration::from_secs(100));
    let r = f.begin();
    assert_eq!(started(&r), None, "after an orderly end");
    r.note(
        EventKind::AdminStarted,
        Some(0),
        None,
        "snapshot".to_owned(),
    );
    wait(&r);
    // As after a crash: the files as they are now.
    let copy = private_tempdir();
    let from = f.dir.path().join("audit");
    for record in ["changes", "rest"] {
        let to = copy.path().join("audit").join(record);
        std::fs::create_dir_all(&to).unwrap();
        for e in std::fs::read_dir(from.join(record)).unwrap() {
            let e = e.unwrap();
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
        for d in [&to, to.parent().unwrap()] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    r.stop();
    f.clock.advance(Duration::from_secs(100));
    let r = f.start(settings(copy.path()), fast());
    assert_eq!(started(&r), Some(NOW + 100), "the time of the last event");
    // The time in between counts, whatever is asked; an orderly start hides nothing.
    let between = AuditQuery {
        kinds: vec![EventKind::Deleted],
        uid: Some(777),
        since: Timestamp::new(NOW + 150, 0),
        until: Timestamp::new(NOW + 160, 0),
        ..everything()
    };
    let always = AuditQuery {
        since: None,
        until: None,
        ..between.clone()
    };
    for q in [between, always] {
        let lines = r.list(Record::Changes, &q).unwrap().lines;
        assert_eq!(lines.len(), 1);
        let event = lines[0].event.as_ref().unwrap();
        assert_eq!(
            (event.kind, event.at.secs()),
            (EventKind::Started, NOW + 200)
        );
    }
    r.stop();
    for record in [Record::Changes, Record::Rest] {
        assert_eq!(r.verify(record, None, &|| false).unwrap().0.faults, vec![]);
    }
}

#[test]
fn a_start_that_was_cut_off_hides_behind_no_orderly_end() {
    let f = Fixture::new();
    f.begin().stop();
    f.clock.advance(Duration::from_secs(100));
    f.begin().stop();
    // The power failed just after the second start had begun its segment.
    let mut files: Vec<_> = std::fs::read_dir(f.dir.path().join("audit/changes"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.metadata().unwrap().len() > 0)
        .collect();
    files.sort();
    let newest = std::fs::File::options()
        .write(true)
        .open(files.last().unwrap())
        .unwrap();
    newest.set_len(10).unwrap();
    f.clock.advance(Duration::from_secs(100));
    let r = f.begin();
    wait(&r);
    let q = AuditQuery {
        kinds: vec![EventKind::Started],
        ..everything()
    };
    let event = r.list(Record::Changes, &q).unwrap().lines.remove(0).event;
    assert!(event.unwrap().since.is_some());
    r.stop();
}

#[test]
fn a_quiet_record_gives_signs_of_life() {
    let f = Fixture::new();
    let r = f.begin();
    wait(&r);
    let quiet = || {
        let q = AuditQuery {
            kinds: vec![EventKind::Quiet],
            ..everything()
        };
        r.list(Record::Changes, &q).unwrap().lines.len()
    };
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(quiet(), 0);
    for n in 1..=3 {
        // Not in the middle of a round: the time of the last writing is taken at its end.
        wait(&r);
        f.clock.advance(Duration::from_secs(300));
        while quiet() < n {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    r.stop();
    assert_eq!(quiet(), 3);
}

#[test]
fn old_parts_go_and_the_record_says_how_far_it_reaches() {
    let f = Fixture::new();
    let small = Timing {
        segment: 16 << 10,
        clean: Duration::ZERO,
        ..fast()
    };
    let set = AuditSettings {
        max_bytes: 1 << 20,
        ..settings(f.dir.path())
    };
    // By the clock of the files.
    f.clock
        .set_wall(i64::try_from(SystemClock::new().now().as_unix_nanos()).unwrap());
    let r = f.start(set.clone(), small);
    let old = f.gone(5, 9, 90_000);
    for i in 0..12_000 {
        let name = format!("file{i}");
        let e = FileEvent {
            place: at(InodeId::ROOT, name.as_bytes()),
            before: Some(old),
            ..FileEvent::new(EventKind::Deleted)
        };
        r.record(&who(1), &e);
        if i % 500 == 0 {
            // A new day, because one day never fills the record.
            wait(&r);
            f.clock.advance(Duration::from_secs(86_400));
        }
    }
    wait(&r);
    std::thread::sleep(Duration::from_millis(50));
    let size = |record: &str| -> u64 {
        std::fs::read_dir(set.dir.join(record))
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum()
    };
    assert!(
        size("changes") <= (768 << 10) + (1 << 20),
        "{}",
        size("changes")
    );
    assert!(r.sample().short, "90 days were asked for");
    let page = r.list(Record::Changes, &everything()).unwrap();
    assert!(page.lines.iter().any(|l| l.name == known("/file11999")));
    assert!(!page.lines.iter().any(|l| l.name == known("/file0")));
    let retired = |l: &AuditLine| l.event.as_ref().unwrap().kind == EventKind::Retired;
    assert!(page.lines.iter().any(retired));
    assert_eq!(
        r.verify(Record::Changes, None, &|| false).unwrap().0.faults,
        vec![]
    );
    r.stop();

    // By age. A clock that has jumped far takes nothing before a day has passed.
    f.clock.advance(Duration::from_secs(100 * 86_400));
    let r = f.start(set.clone(), small);
    wait(&r);
    std::thread::sleep(Duration::from_millis(50));
    let segments = || std::fs::read_dir(set.dir.join("changes")).unwrap().count();
    assert!(segments() > 2);
    f.clock.advance(Duration::from_secs(86_400));
    while segments() > 2 {
        std::thread::sleep(Duration::from_millis(5));
    }
    r.stop();
}

#[test]
fn a_page_ends_where_the_next_one_begins() {
    let f = Fixture::new();
    let r = f.begin();
    for i in 0..95u32 {
        let name = format!("Name{i}");
        let e = FileEvent {
            place: at(InodeId::ROOT, name.as_bytes()),
            inode: Some(ino(u64::from(i) + 10)),
            ..FileEvent::new(EventKind::Created)
        };
        r.record(&who(i % 2), &e);
    }
    wait(&r);
    let mut query = AuditQuery {
        limit: 10,
        uid: Some(1),
        ..AuditQuery::default()
    };
    let mut got = Vec::new();
    loop {
        let page = r.list(Record::Changes, &query).unwrap();
        assert!(page.lines.len() <= 10);
        got.extend(
            page.lines
                .iter()
                .map(|l| l.event.as_ref().unwrap().inode.unwrap().get()),
        );
        query.before = page.next;
        if page.next.is_none() {
            break;
        }
    }
    assert_eq!(
        got,
        (10..105).rev().filter(|i| i % 2 == 1).collect::<Vec<_>>()
    );
    let find = |q: AuditQuery| {
        r.list(Record::Changes, &AuditQuery { limit: 99, ..q })
            .unwrap()
            .lines
            .len()
    };
    let named = |n: &str| AuditQuery {
        name: Some(n.as_bytes().to_vec()),
        ..AuditQuery::default()
    };
    assert_eq!((find(named("name7")), find(named("nam_"))), (11, 0));
    let of_file = AuditQuery {
        inode: Some(ino(12)),
        ..AuditQuery::default()
    };
    assert_eq!(find(of_file), 1);
    let later = AuditQuery {
        since: Timestamp::new(NOW + 1, 0),
        ..AuditQuery::default()
    };
    assert_eq!(find(later), 0);
    r.stop();
}

#[test]
fn a_strict_change_waits_for_the_disk_and_their_number_is_limited() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let f = Fixture::new();
    let set = AuditSettings {
        strict: true,
        ..settings(f.dir.path())
    };
    let r = f.start(set, fast());
    wait(&r);
    let e = FileEvent {
        place: at(InodeId::ROOT, b"x"),
        ..FileEvent::new(EventKind::Created)
    };
    let n = r.record(&who(1), &e);
    assert!(rt.block_on(r.durable(n)));
    let found = r.list(Record::Changes, &everything()).unwrap();
    assert!(found.lines.iter().any(|l| l.name == known("/x")));
    let places: Vec<_> = (0..WAITING).map(|_| r.admit().unwrap()).collect();
    assert!(r.admit().is_none());
    drop(places);
    assert!(r.admit().is_some());
    // An event that never reaches the disk ends the wait with the thread, and one that comes after it is never there.
    let never = r.durable(n + 1000);
    r.stop();
    assert!(!rt.block_on(never));
    let late = r.record(&who(1), &e);
    assert!(!rt.block_on(r.durable(late)));
    let refused = FileEvent::new(EventKind::Refused);
    assert_eq!(
        r.record(&who(1), &refused),
        0,
        "nothing was done, so it is not waited for"
    );
}

fn object_dataset(root: &Path) -> (OpenDataset, StorageServices) {
    let at = |name: &str| root.join(name);
    let config = Config::from_toml_str(&format!(
        "config_version = 2\n[[dataset]]\nname = \"tank\"\nmode = \"object\"\nlocal_capacity_gib = 1\n\
         key_holder = \"disk\"\njournal_dir = {:?}\nmetadata_dir = {:?}\ndata_dir = {:?}\n\
         [[key_holder]]\nname = \"disk\"\nkind = \"local-file\"\ndir = {:?}\nkek_file = {:?}\n",
        at("j"),
        at("m"),
        at("d"),
        at("holder"),
        at("kek"),
    ))
    .unwrap();
    generate_kek_file(&at("kek")).unwrap();
    let services = StorageServices::open(&config).unwrap();
    let backend: Arc<dyn IoBackend> =
        Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
    let open = OpenDataset::open(&config.datasets[0], &backend, &services, 64).unwrap();
    (open, services)
}

fn raw(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for record in ["changes", "rest"] {
        for e in std::fs::read_dir(dir.join("audit").join(record)).unwrap() {
            out.extend(std::fs::read(e.unwrap().path()).unwrap());
        }
    }
    out
}

fn erase(vfs: &ObjectVfs, domain: DomainId) {
    let root = Principal::root();
    let cap = EraseCapability::for_administrator(&root).unwrap();
    let now = EraseOptions {
        delay: Duration::ZERO,
    };
    vfs.request_erase(&cap, domain, now).unwrap();
    for _ in 0..200 {
        vfs.advance_erases().unwrap();
        if vfs
            .list_domains()
            .unwrap()
            .iter()
            .any(|d| d.id == domain && d.state as u8 >= 4)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    unreachable!("{:?}", vfs.list_erases());
}

#[test]
fn names_of_an_encrypted_dataset_are_sealed_and_go_with_their_domain() {
    let dir = private_tempdir();
    let (open, _services) = object_dataset(dir.path());
    let vfs = Arc::clone(open.object_vfs().unwrap());
    let names: Arc<dyn Names> = Arc::clone(&vfs) as Arc<dyn Names>;
    let r = Recorder::with_timing(
        "tank",
        open.id(),
        settings(dir.path()),
        Arc::downgrade(&names),
        Arc::new(SystemClock::new()),
        fast(),
    )
    .unwrap();
    let root = Principal::root();
    let cap = EraseCapability::for_administrator(&root).unwrap();
    let secret = vfs
        .mkdir(&root, InodeId::ROOT, b"Secretfolder", 0o700)
        .unwrap();
    let domain = vfs.set_directory_domain(&cap, secret.ino).unwrap();
    let inner = vfs.mkdir(&root, secret.ino, b"Innerfolder", 0o700).unwrap();
    let made = |folder, name: &'static [u8]| {
        let e = FileEvent {
            place: at(folder, name),
            ..FileEvent::new(EventKind::Created)
        };
        r.record(&who(0), &e)
    };
    // Nobody has told the recorder what the folders are called.
    made(inner.ino, b"Secretname.txt");
    made(InodeId::ROOT, b"Openname.txt");
    let shown = |r: &Recorder| {
        let got = read(r, Record::Changes);
        got.into_iter().map(|g| g.1).collect::<Vec<_>>()
    };
    assert_eq!(
        shown(&r),
        vec![
            known("/Secretfolder/Innerfolder/Secretname.txt"),
            known("/Openname.txt")
        ]
    );
    let bytes = raw(dir.path());
    for name in ["Secretfolder", "Innerfolder", "Secretname", "Openname"] {
        assert!(
            !bytes.windows(name.len()).any(|w| w == name.as_bytes()),
            "{name}"
        );
    }
    assert!(lock(&r.shared.known).len() > 0);

    erase(&vfs, domain);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(lock(&r.shared.known).len(), 0, "no name stays in memory");
    // A call that was under way when the domain was closed.
    r.learn(secret.ino, b"Late.txt", ino(999), FileType::Regular);
    made(inner.ino, b"Late.txt");
    assert_eq!(
        shown(&r),
        vec![ShownName::Erased, known("/Openname.txt"), ShownName::None]
    );
    assert!(!raw(dir.path()).windows(4).any(|w| w == b"Late"));
    assert_eq!(
        r.verify(Record::Changes, None, &|| false).unwrap().0.faults,
        vec![]
    );
    r.stop();
    drop((names, vfs, r));
    open.close().unwrap();
}

/// However short a look is, the next one goes on, and it reads no more than it needs to find its place.
#[test]
fn a_long_record_is_read_in_short_looks() {
    let f = Fixture::new();
    let r = f.start(
        settings(f.dir.path()),
        Timing {
            segment: 4 << 10,
            ..fast()
        },
    );
    for i in 0..600u32 {
        let name = format!("Name{i}");
        let e = FileEvent {
            place: at(InodeId::ROOT, name.as_bytes()),
            inode: Some(ino(u64::from(i) + 10)),
            ..FileEvent::new(EventKind::Created)
        };
        r.record(&who(1), &e);
        if i % 10 == 0 {
            wait(&r);
        }
    }
    wait(&r);
    let all = |look: Duration, first: AuditQuery| {
        let (mut got, mut query, mut looks) = (Vec::new(), first, 0);
        loop {
            let page = r.list_for(Record::Changes, &query, look).unwrap();
            looks += 1;
            assert!(page.next.is_none_or(|n| query.before.is_none_or(|b| n < b)));
            got.extend(page.lines.into_iter().map(|l| l.number));
            query.before = page.next;
            if page.next.is_none() {
                return (got, looks);
            }
        }
    };
    let whole = all(LONG, everything()).0;
    assert!(whole.len() >= 600);
    let dir = f.dir.path().join("audit/changes");
    let parts = std::fs::read_dir(&dir).unwrap().count();
    assert!(parts > 10, "{parts}");
    let (got, looks) = all(Duration::ZERO, everything());
    assert_eq!(got, whole);
    assert!(looks >= 600);
    // Nothing is found, and yet each look ends.
    let nobody = AuditQuery {
        uid: Some(77),
        ..everything()
    };
    assert_eq!(all(Duration::ZERO, nobody).0, Vec::<u64>::new());
    // From every place on, also when the header of a part in the middle is damaged.
    for damaged in [false, true] {
        if damaged {
            let path = dir.join(format!("{:016x}.nfal", parts / 2));
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[20] ^= 1;
            std::fs::write(&path, bytes).unwrap();
        }
        let whole = all(LONG, everything()).0;
        for before in (1..=whole[0] + 1).step_by(7) {
            let query = AuditQuery {
                before: Some(before),
                ..everything()
            };
            let older: Vec<u64> = whole.iter().copied().filter(|n| *n < before).collect();
            assert_eq!(all(LONG, query).0, older, "{before}");
        }
    }
    r.stop();
}

/// "Deleted" is also what a rename made disappear.
#[test]
fn what_is_gone_is_found_however_it_went() {
    let f = Fixture::new();
    let r = f.begin();
    let rename = |to: &[u8], over: bool| {
        r.record(
            &who(1),
            &FileEvent {
                inode: Some(InodeId::new(9).unwrap()),
                place: at(InodeId::ROOT, b"old"),
                to: at(InodeId::ROOT, to),
                before: Some(f.gone(9, 9, 4000)),
                replaced: over.then(|| f.gone(5, 9, 4000)),
                ..FileEvent::new(EventKind::Renamed)
            },
        );
    };
    rename(b"new", false);
    rename(b"over", true);
    r.record(
        &who(1),
        &FileEvent {
            place: at(InodeId::ROOT, b"x"),
            before: Some(f.gone(6, 9, 4000)),
            ..FileEvent::new(EventKind::Deleted)
        },
    );
    wait(&r);
    let names = |kinds: Vec<EventKind>, gone| -> Vec<ShownName> {
        let query = AuditQuery {
            kinds,
            gone,
            ..everything()
        };
        let lines = r.list(Record::Changes, &query).unwrap().lines;
        lines.into_iter().map(|l| l.name).collect()
    };
    assert_eq!(
        names(vec![EventKind::Deleted], true),
        [known("/x"), known("/old")]
    );
    assert_eq!(names(vec![EventKind::Deleted], false), [known("/x")]);
    assert_eq!(names(vec![EventKind::Renamed], true).len(), 2);
    r.stop();
}

#[test]
fn a_rename_into_the_bin_of_the_bridge_is_a_deletion() {
    let line = |kind, name: &str, to: &str| AuditLine {
        number: 1,
        event: Some(AuditEvent::new(kind, Timestamp::new(NOW, 0).unwrap())),
        name: known(name),
        to_name: known(to),
    };
    let bin = "/s/.nerosmb-deleted/1000/a";
    assert!(line(EventKind::Renamed, "/s/a", bin).into_bin());
    assert!(!line(EventKind::Renamed, bin, "/s/a").into_bin());
    assert!(!line(EventKind::Renamed, bin, bin).into_bin());
    assert!(!line(EventKind::Renamed, "/s/a", "/s/b").into_bin());
    assert!(!line(EventKind::Linked, "/s/a", bin).into_bin());
}

/// The place of a damaged part is in every answer about its time, once, however the pages are cut.
#[test]
fn a_damaged_part_has_a_line_at_its_place() {
    let f = Fixture::new();
    let r = f.begin();
    // Three parts, an hour apart.
    for part in 0..3 {
        for i in 0..4 {
            let name = format!("Name{part}{i}");
            let e = FileEvent {
                place: at(InodeId::ROOT, name.as_bytes()),
                ..FileEvent::new(EventKind::Created)
            };
            r.record(&who(1), &e);
            wait(&r);
        }
        f.clock.advance(Duration::from_secs(3600));
    }
    r.stop();
    let dir = f.dir.path().join("audit/changes");
    let ask = |r: &Recorder, query: &AuditQuery, limit| {
        let (mut got, mut query) = (Vec::new(), query.clone());
        query.limit = limit;
        loop {
            let page = r.list(Record::Changes, &query).unwrap();
            assert!(page.lines.len() <= limit);
            got.extend(page.lines);
            query.before = page.next;
            if page.next.is_none() {
                return got;
            }
        }
    };
    let nobody = AuditQuery {
        uid: Some(777),
        kinds: vec![EventKind::Deleted],
        ..everything()
    };
    let sound = ask(&r, &everything(), 99);
    assert_eq!(ask(&r, &nobody, 99), vec![]);

    let path = dir.join(chain_name(1));
    let good = std::fs::read(&path).unwrap();
    // The first event of the second hour cannot be read any more.
    let mut bytes = good.clone();
    let hit = bytes.windows(6).position(|w| w == b"Name10").unwrap();
    bytes[hit] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    for limit in 1..7 {
        let lines = ask(&r, &nobody, limit);
        assert_eq!(lines.len(), 1, "{limit}");
        let e = lines[0].event.as_ref().unwrap();
        assert_eq!((e.kind, e.count), (EventKind::Lost, None));
        assert_eq!(e.since.map(Timestamp::secs), Some(NOW));
        assert_eq!(e.at.secs(), NOW + 3600);
        let numbers = |l: &[AuditLine]| l.iter().map(|l| l.number).collect::<Vec<_>>();
        let all = ask(&r, &everything(), limit);
        assert_eq!(
            numbers(&all),
            numbers(&sound),
            "one line in the place of one"
        );
    }
    let when = |since, until| AuditQuery {
        since: Timestamp::new(NOW + since, 0),
        until: Timestamp::new(NOW + until, 0),
        ..nobody.clone()
    };
    assert_eq!(ask(&r, &when(100, 200), 9).len(), 1, "between the two");
    assert_eq!(ask(&r, &when(3700, 9000), 9).len(), 0, "later");
    assert_eq!(ask(&r, &when(-200, -100), 9).len(), 0, "earlier");

    // Its header: nothing older can be read, and with nothing newer nobody knows a time.
    bytes = good;
    bytes[20] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    for query in [&nobody, &everything()] {
        let lines = ask(&r, query, 1);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].event, None);
    }
    let r = f.begin();
    wait(&r);
    r.stop();
    for limit in 1..4 {
        for (query, more) in [(&when(-200, -100), 0), (&everything(), 2)] {
            let lines = ask(&r, query, limit);
            assert_eq!(lines.len(), 1 + more, "{limit}");
            let e = lines[more].event.as_ref().unwrap();
            assert_eq!((e.kind, e.count, e.since), (EventKind::Lost, None, None));
        }
    }
}

#[test]
fn a_changed_file_is_found() {
    let f = Fixture::new();
    let r = f.begin();
    r.note(
        EventKind::AdminStarted,
        Some(0),
        None,
        "snapshot_delete monday".to_owned(),
    );
    r.stop();
    let path = f.dir.path().join("audit/changes/0000000000000001.nfal");
    let mut bytes = std::fs::read(&path).unwrap();
    let place = bytes.windows(6).position(|w| w == b"monday").unwrap();
    bytes[place] = b'M';
    std::fs::write(&path, bytes).unwrap();
    let faults = r.verify(Record::Changes, None, &|| false).unwrap().0.faults;
    assert!(
        faults.iter().any(|f| matches!(f, Fault::Damaged { .. })),
        "{faults:?}"
    );
    // It is read all the same, and the next start says so.
    let r = f.begin();
    wait(&r);
    r.stop();
}
