// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Snapshots by schedule on a real dataset: what is taken, what is removed and what is left alone.

use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::time::{Clock, Timestamp};
use nerofs_storage::object::cdc::ChunkPolicy;

use super::object::{ObjStack, ObjVfs};
use super::{manual_options, root};
use crate::vfs::{
    Expired, Expiry, MAX_LIVE_SNAPSHOTS, ScheduleReport, SnapshotOrigin, SnapshotSchedule, Taken,
};

const HOUR: Duration = Duration::from_secs(3600);
const MINUTE: Duration = Duration::from_secs(60);
const SCHEDULE: SnapshotSchedule = SnapshotSchedule {
    hourly: 2,
    daily: 2,
    weekly: 0,
    monthly: 0,
};

const fn hourly(hourly: u16) -> SnapshotSchedule {
    SnapshotSchedule {
        hourly,
        daily: 0,
        weekly: 0,
        monthly: 0,
    }
}

fn open(s: &ObjStack) -> ObjVfs {
    s.open_with_options(64 << 20, manual_options()).unwrap()
}

fn change(v: &ObjVfs, n: usize) {
    let f = v
        .create(&root(), InodeId::ROOT, format!("f{n}").as_bytes(), 0o644)
        .unwrap();
    v.write(&root(), f.ino, 0, &[7; 5000], Durability::LocalDurable)
        .unwrap();
}

fn names(v: &ObjVfs) -> Vec<String> {
    let live = v.list_snapshots().unwrap().into_iter();
    live.filter(|s| s.state == crate::vfs::SnapshotState::Live)
        .map(|s| s.name)
        .collect()
}

fn run(v: &ObjVfs, schedule: &SnapshotSchedule) -> ScheduleReport {
    v.run_snapshot_schedule(schedule, Expiry::Allowed).unwrap()
}

const fn is_new(r: &ScheduleReport) -> bool {
    matches!(r.taken, Taken::New(_))
}

/// One hour, one change, one run; `n` names the file.
fn an_hour(s: &ObjStack, v: &ObjVfs, n: usize, schedule: &SnapshotSchedule) -> ScheduleReport {
    s.clock.advance(HOUR);
    change(v, n);
    run(v, schedule)
}

#[test]
fn a_schedule_takes_and_removes_only_its_own() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    let soon = Timestamp::new(s.clock.now().secs() + 60, 0);
    v.create_snapshot("mine").unwrap();
    v.create_snapshot("auto-2023-01-01-0000Z").unwrap();
    v.create_snapshot_for("copy", SnapshotOrigin::Backup, None)
        .unwrap();
    // A clock that is wrong for a moment must not end this, so the schedule leaves it to others.
    v.create_snapshot_for("wanted", SnapshotOrigin::Schedule, soon)
        .unwrap();
    s.clock.advance(HOUR);

    let mut taken = Vec::new();
    for n in 0..60 {
        change(&v, n);
        let Taken::New(new) = run(&v, &SCHEDULE).taken else {
            unreachable!("one for each hour");
        };
        assert_eq!(new.origin, SnapshotOrigin::Schedule);
        taken.push(new.name);
        // Asked again in the same hour, also after a change.
        change(&v, 1000 + n);
        let again = run(&v, &SCHEDULE);
        assert!(matches!(again.taken, Taken::NotDue));
        assert_eq!(again.removed, Vec::<u64>::new());
        let next = v.next_scheduled_snapshot(&SCHEDULE).unwrap().unwrap();
        assert_eq!(next.secs(), (s.clock.now().secs() / 3600 + 1) * 3600);
        s.clock.advance(HOUR);
    }
    // 2023-11-14 22:13 plus an hour is the first: the last two hours and the end of the day before.
    let now = names(&v);
    assert_eq!(
        now[..4],
        ["mine", "auto-2023-01-01-0000Z", "copy", "wanted"]
    );
    assert_eq!(
        now[4..],
        [
            "auto-2023-11-16-2313Z",
            "auto-2023-11-17-0913Z",
            "auto-2023-11-17-1013Z"
        ]
    );
    assert!(now[4..].iter().all(|n| taken.contains(n)));

    // A restart remembers what was taken: nothing new in an hour that has one.
    s.clock.advance(HOUR);
    change(&v, 2000);
    assert!(is_new(&run(&v, &SCHEDULE)));
    v.close().unwrap();
    let v = open(&s);
    change(&v, 2001);
    assert!(matches!(run(&v, &SCHEDULE).taken, Taken::NotDue));
    v.close().unwrap();
}

/// What a person keeps stays, takes no place of the others, and still counts as the last one that was taken.
#[test]
fn a_kept_snapshot_stays_beside_what_the_schedule_keeps() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    let two = hourly(2);
    let take = |n: usize| {
        let r = an_hour(&s, &v, n, &two);
        let Taken::New(new) = r.taken else {
            unreachable!("one for each hour");
        };
        new
    };
    let wanted = take(0);
    v.keep_snapshot(wanted.snapshot_id, true).unwrap();
    // The hour has its snapshot.
    change(&v, 100);
    assert!(matches!(run(&v, &two).taken, Taken::NotDue));
    let taken: Vec<_> = (1..6).map(|n| take(n).name).collect();
    assert_eq!(names(&v), [wanted.name.as_str(), &taken[3], &taken[4]]);
    // Given back, it goes like any other.
    v.keep_snapshot(wanted.snapshot_id, false).unwrap();
    assert_eq!(v.expired_snapshots(&two).unwrap(), [wanted.snapshot_id]);
    let last = take(6).name;
    s.clock.advance(HOUR);
    run(&v, &two);
    assert_eq!(names(&v), [taken[4].as_str(), &last]);
    v.close().unwrap();
}

#[test]
fn an_unchanged_dataset_gets_no_new_snapshot_and_loses_none() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let mut v = open(&s);
    let mut removed = 0;
    for n in 0..5 {
        let r = an_hour(&s, &v, n, &SCHEDULE);
        assert!(is_new(&r));
        removed = r.removed.len();
    }
    assert_eq!(removed, 1, "its own removals are no change either");
    let kept = names(&v);
    for n in 0..100 {
        s.clock.advance(HOUR);
        // What a backup does is no change to the files either, and neither is a restart.
        let copy = v
            .create_snapshot_for("copy", SnapshotOrigin::Backup, None)
            .unwrap();
        v.delete_snapshot(copy.snapshot_id).unwrap();
        if n % 10 == 0 {
            v.close().unwrap();
            v = open(&s);
            s.clock.advance(HOUR);
        }
        let r = run(&v, &SCHEDULE);
        assert!(matches!(r.taken, Taken::Unchanged), "{:?}", r.taken);
        assert_eq!(r.removed, Vec::<u64>::new());
    }
    assert_eq!(names(&v), kept);
    v.close().unwrap();

    // Each kind of change counts, also if the server starts again before the schedule runs.
    let r = root();
    let known = |v: &ObjVfs, name: &str| v.lookup(&r, InodeId::ROOT, name.as_bytes()).unwrap();
    let changes: [&dyn Fn(&ObjVfs); 5] = [
        &|v| change(v, 9),
        &|v| {
            v.write(&r, known(v, "f9").ino, 9, b"x", Durability::LocalDurable)
                .unwrap();
        },
        &|v| {
            v.rename(&r, InodeId::ROOT, b"f9", InodeId::ROOT, b"g")
                .unwrap();
        },
        &|v| {
            let to_600 = crate::vfs::SetAttr {
                mode: Some(0o600),
                ..Default::default()
            };
            v.setattr(&r, known(v, "g").ino, to_600).unwrap();
        },
        &|v| {
            v.unlink(&r, InodeId::ROOT, b"g").unwrap();
        },
    ];
    for (n, change) in changes.iter().enumerate() {
        let v = open(&s);
        change(&v);
        v.close().unwrap();
        s.clock.advance(HOUR);
        let v = open(&s);
        assert!(is_new(&run(&v, &SCHEDULE)), "change {n}");
        v.close().unwrap();
        s.clock.advance(HOUR);
        let v = open(&s);
        assert!(matches!(run(&v, &SCHEDULE).taken, Taken::Unchanged));
        v.close().unwrap();
    }
}

/// A refused new snapshot does not keep old ones from being removed, and the report has both.
#[test]
fn old_ones_go_also_when_no_new_one_can_be_taken() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    for n in 0..4 {
        change(&v, n);
        assert!(is_new(&run(&v, &hourly(10))));
        s.clock.advance(HOUR);
    }
    // Somebody already uses the name.
    v.create_snapshot("auto-2023-11-15-0213Z").unwrap();
    change(&v, 7);
    let r = run(&v, &hourly(2));
    assert!(matches!(&r.taken, Taken::Failed(e) if e.kind() == ErrorKind::AlreadyExists));
    assert_eq!(r.removed.len(), 2);
    assert_eq!(names(&v).len(), 3, "two of the schedule and that one");
    // A minute later there is a free name.
    s.clock.advance(MINUTE);
    assert!(is_new(&run(&v, &hourly(2))));
    let e = v
        .run_snapshot_schedule(&SnapshotSchedule::default(), Expiry::Allowed)
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    v.close().unwrap();
}

/// People may use all the room that the schedule leaves; it then replaces its own snapshots.
#[test]
fn a_full_list_does_not_stop_the_schedule() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    // It needs one place more than it keeps, because no old one goes before the new one is there.
    for n in 0..MAX_LIVE_SNAPSHOTS - 4 {
        v.create_snapshot(&format!("mine{n}")).unwrap();
    }
    for n in 0..6 {
        let r = an_hour(&s, &v, n, &hourly(3));
        assert!(is_new(&r), "hour {n}");
        assert_eq!(r.removed.len(), usize::from(n >= 3), "hour {n}");
        assert_eq!(names(&v).len(), MAX_LIVE_SNAPSHOTS - 4 + (n + 1).min(3));
    }
    // With none to spare it says so and removes nothing.
    v.create_snapshot("the last place").unwrap();
    let before = names(&v);
    let r = an_hour(&s, &v, 9, &hourly(3));
    assert!(matches!(r.taken, Taken::ListFull));
    assert_eq!(r.removed, Vec::<u64>::new());
    assert_eq!(names(&v), before);
    // One that is not needed any more makes room.
    let r = run(&v, &hourly(2));
    assert!(is_new(&r));
    assert_eq!(r.removed.len(), 2);
    v.close().unwrap();
}

#[test]
fn two_callers_take_one_snapshot() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    for n in 0..20 {
        s.clock.advance(HOUR);
        change(&v, n);
        let once = || is_new(&run(&v, &SCHEDULE));
        let (a, b) = std::thread::scope(|t| {
            let other = t.spawn(once);
            (once(), other.join().unwrap())
        });
        assert!(a != b, "hour {n}");
    }
    v.close().unwrap();
}

/// Somebody writes 1 instead of 20: the history goes two an hour, the oldest first, and the right number
/// saves the rest.
#[test]
fn a_wrong_number_costs_two_an_hour() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    for n in 0..20 {
        an_hour(&s, &v, n, &hourly(20));
    }
    let all = names(&v);
    assert_eq!(all.len(), 20);
    assert_eq!(v.expired_snapshots(&hourly(20)).unwrap(), Vec::<u64>::new());
    let too_many = v.expired_snapshots(&hourly(1)).unwrap();
    assert_eq!(too_many.len(), 19);
    assert_eq!(names(&v), all, "asking changes nothing");

    let mut removed = Vec::new();
    for _ in 0..59 {
        s.clock.advance(MINUTE);
        removed.extend(run(&v, &hourly(1)).removed);
    }
    assert_eq!(removed, too_many[..2]);
    for _ in 0..60 {
        s.clock.advance(MINUTE);
        run(&v, &hourly(1));
    }
    assert_eq!(names(&v), all[4..]);
    s.clock.advance(HOUR);
    assert_eq!(run(&v, &hourly(20)).removed, Vec::<u64>::new());
    assert_eq!(names(&v), all[4..]);
    v.close().unwrap();
}

/// A server that starts again and again, with a wrong number or another wrong clock each time.
#[test]
fn restarts_do_not_age_the_history_out() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    for n in 0..12 {
        an_hour(&s, &v, n, &hourly(12));
    }
    let all = names(&v);
    v.close().unwrap();
    for n in 0..20 {
        let v = open(&s);
        s.clock.advance(50 * MINUTE);
        change(&v, 100 + n);
        let secs = s.clock.now().secs() + 40 * 24 * 3600;
        s.clock.set_wall(secs * 1_000_000_000);
        let r = run(&v, &hourly(1));
        assert!(is_new(&r));
        assert_eq!(r.removed, Vec::<u64>::new());
        v.close().unwrap();
    }
    let v = open(&s);
    assert_eq!(names(&v)[..12], all);
    // In a server that stays up it begins after an hour.
    s.clock.advance(HOUR);
    assert_eq!(run(&v, &hourly(1)).removed.len(), 2);
    v.close().unwrap();
}

/// Each run sees a clock that is hours or years further, while minutes pass.
#[test]
fn a_clock_that_runs_wild_does_not_age_the_history_out() {
    const DAY: i64 = 24 * 3600;
    for (step, left) in [(3600, 10), (DAY, 10), (400 * DAY, 10), (-31 * DAY, 12)] {
        let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
        let v = open(&s);
        for n in 0..12 {
            an_hour(&s, &v, n, &hourly(12));
        }
        let before = names(&v);
        let right = s.clock.now().secs();
        s.clock.advance(HOUR);
        let jump = |n: usize| {
            let secs = s.clock.now().secs() + step;
            s.clock.set_wall(secs * 1_000_000_000);
            change(&v, 100 + n);
            run(&v, &hourly(12))
        };
        // One jump costs one place at most.
        let r = jump(0);
        assert!(is_new(&r));
        assert_eq!(r.removed.len(), usize::from(step > 0));
        assert!(matches!(r.expired, Expired::WrongClock) == (step < 0));
        let mut too_soon = 0;
        for n in 1..60 {
            s.clock.advance(Duration::from_secs(59));
            too_soon += usize::from(matches!(jump(n).taken, Taken::TooSoon));
        }
        assert_eq!(too_soon, 58);
        let still_there = |v: &ObjVfs| {
            let now = names(v);
            before.iter().filter(|name| now.contains(name)).count()
        };
        assert_eq!(still_there(&v), left, "step {step}");

        // With steps of an hour the two that it took are soon in the past, like any other.
        // The clock is right again. What it took meanwhile is dated in the future and does not push out
        // the rest, until somebody deletes it.
        s.clock.set_wall((right + 2 * 3600) * 1_000_000_000);
        if step > 3600 {
            for n in 0..5 {
                let r = an_hour(&s, &v, 200 + n, &hourly(12));
                assert!(matches!(r.expired, Expired::WrongClock));
            }
            assert_eq!(still_there(&v), left, "step {step}");
            for wrong in v.list_snapshots().unwrap() {
                if wrong.created > s.clock.now() {
                    v.delete_snapshot(wrong.snapshot_id).unwrap();
                }
            }
            let r = an_hour(&s, &v, 300, &hourly(12));
            assert!(matches!(r.expired, Expired::Done));
        }
        v.close().unwrap();
    }
}

/// After a backup was restored the schedule goes on, but the history stays whole until it may expire.
#[test]
fn paused_expiry_removes_nothing() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    let paused = || v.run_snapshot_schedule(&hourly(1), Expiry::Paused).unwrap();
    for n in 0..5 {
        s.clock.advance(HOUR);
        change(&v, n);
        let r = paused();
        assert!(is_new(&r) && matches!(r.expired, Expired::Paused));
        assert_eq!(r.removed, Vec::<u64>::new());
    }
    assert_eq!(v.expired_snapshots(&hourly(1)).unwrap().len(), 4);
    for n in names(&v).len()..MAX_LIVE_SNAPSHOTS {
        v.create_snapshot(&format!("mine{n}")).unwrap();
    }
    s.clock.advance(HOUR);
    change(&v, 9);
    let before = names(&v);
    assert!(matches!(paused().taken, Taken::ListFull));
    assert_eq!(names(&v), before);
    // Allowed again: room is made first.
    let r = run(&v, &hourly(1));
    assert!(is_new(&r));
    assert_eq!(r.removed.len(), 2);
    v.close().unwrap();
}

/// The schedule finds one that is not needed; before it gets the lock, somebody deletes the one that made
/// it superfluous.
#[test]
fn what_is_needed_is_decided_when_nothing_can_come_in_between() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    an_hour(&s, &v, 0, &hourly(5));
    an_hour(&s, &v, 1, &hourly(5));
    let one = hourly(1);
    let old = v.expired_snapshots(&one).unwrap()[0];
    let new = v.list_snapshots().unwrap()[1].snapshot_id;
    v.delete_snapshot(new).unwrap();
    let still = |_: &_| Ok(v.expired_snapshots(&one)?.contains(&old));
    assert!(!v.delete_snapshot_if(old, still).unwrap());
    assert_eq!(names(&v).len(), 1);
    v.close().unwrap();
}

/// While a directory is being erased none can be taken, and none goes to make room for it.
#[test]
fn an_unfinished_erase_costs_no_snapshot() {
    let s = super::wp25d_domains::Setup::new(0x5C_4ED0);
    let v = s.open();
    let t = super::wp25d_erase::tree(&v);
    for n in 0..3 {
        s.s.clock.advance(HOUR);
        change(&v, n);
        assert!(is_new(&run(&v, &hourly(3))));
    }
    for n in 3..MAX_LIVE_SNAPSHOTS {
        v.create_snapshot(&format!("mine{n}")).unwrap();
    }
    s.s.clock.advance(HOUR);
    change(&v, 9);
    let before = names(&v);
    assert!(matches!(run(&v, &hourly(3)).taken, Taken::ListFull));
    v.delete_snapshot(v.list_snapshots().unwrap()[5].snapshot_id)
        .unwrap();
    // Asked right after the seal, and again later.
    super::wp25d_erase::seal(&v, t.domain);
    let r = run(&v, &hourly(3));
    assert!(matches!(r.taken, Taken::Erasing));
    assert!(matches!(run(&v, &hourly(3)).taken, Taken::Erasing));
    assert_eq!(r.removed, Vec::<u64>::new());
    assert_eq!(names(&v).len(), before.len() - 1);
    v.close().unwrap();
}
