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
use crate::vfs::{Expiry, MAX_LIVE_SNAPSHOTS, SnapshotOrigin, SnapshotSchedule};

const HOUR: Duration = Duration::from_secs(3600);
const SCHEDULE: SnapshotSchedule = SnapshotSchedule {
    hourly: 2,
    daily: 2,
    weekly: 0,
    monthly: 0,
};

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

#[test]
fn a_schedule_takes_and_removes_only_its_own() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    let keep = |t: Timestamp| Timestamp::new(t.secs() + 30 * 24 * 3600, 0);
    v.create_snapshot("mine").unwrap();
    v.create_snapshot_for("copy", SnapshotOrigin::Backup, None)
        .unwrap();
    v.create_snapshot_for("wanted", SnapshotOrigin::Schedule, keep(s.clock.now()))
        .unwrap();
    s.clock.advance(HOUR);

    let mut taken = Vec::new();
    for n in 0..60 {
        change(&v, n);
        let r = v.run_snapshot_schedule(&SCHEDULE, Expiry::Allowed).unwrap();
        let new = r.taken.expect("one for each hour");
        assert_eq!(new.origin, SnapshotOrigin::Schedule);
        taken.push(new.name);
        // Asked again in the same hour, also after a change.
        change(&v, 1000 + n);
        let again = v.run_snapshot_schedule(&SCHEDULE, Expiry::Allowed).unwrap();
        assert_eq!((again.taken, again.removed), (None, vec![]));
        let next = v.next_scheduled_snapshot(&SCHEDULE).unwrap().unwrap();
        assert_eq!(next.secs(), (s.clock.now().secs() / 3600 + 1) * 3600);
        s.clock.advance(HOUR);
    }
    // 2023-11-14 22:13 plus an hour is the first: the last two hours and the end of the day before.
    let now = names(&v);
    assert_eq!(now[..3], ["mine", "copy", "wanted"]);
    assert_eq!(
        now[3..],
        [
            "auto-2023-11-16-2313Z",
            "auto-2023-11-17-0913Z",
            "auto-2023-11-17-1013Z"
        ]
    );
    assert!(now[3..].iter().all(|n| taken.contains(n)));

    // A restart remembers what was taken: nothing new in an hour that has one.
    s.clock.advance(HOUR);
    change(&v, 2000);
    assert!(
        v.run_snapshot_schedule(&SCHEDULE, Expiry::Allowed)
            .unwrap()
            .taken
            .is_some()
    );
    v.close().unwrap();
    let v = open(&s);
    change(&v, 2001);
    assert!(
        v.run_snapshot_schedule(&SCHEDULE, Expiry::Allowed)
            .unwrap()
            .taken
            .is_none()
    );
    v.close().unwrap();
}

#[test]
fn an_unchanged_dataset_gets_no_new_snapshot_and_loses_none() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    let mut removed = 0;
    for n in 0..5 {
        change(&v, n);
        s.clock.advance(HOUR);
        let r = v.run_snapshot_schedule(&SCHEDULE, Expiry::Allowed).unwrap();
        assert!(r.taken.is_some());
        removed = r.removed.len();
    }
    assert_eq!(removed, 1, "its own removals are no change either");
    let kept = names(&v);
    for _ in 0..100 {
        s.clock.advance(HOUR);
        // What a backup does is no change to the files either.
        let copy = v
            .create_snapshot_for("copy", SnapshotOrigin::Backup, None)
            .unwrap();
        v.delete_snapshot(copy.snapshot_id).unwrap();
        let r = v.run_snapshot_schedule(&SCHEDULE, Expiry::Allowed).unwrap();
        assert_eq!((r.taken, r.removed), (None, vec![]));
    }
    assert_eq!(names(&v), kept);
    change(&v, 9);
    assert!(
        v.run_snapshot_schedule(&SCHEDULE, Expiry::Allowed)
            .unwrap()
            .taken
            .is_some()
    );
    v.close().unwrap();
}

/// A refused new snapshot does not keep old ones from being removed.
#[test]
fn old_ones_go_also_when_no_new_one_can_be_taken() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    for n in 0..4 {
        change(&v, n);
        let wide = SnapshotSchedule {
            hourly: 10,
            ..SnapshotSchedule::default()
        };
        v.run_snapshot_schedule(&wide, Expiry::Allowed).unwrap();
        s.clock.advance(HOUR);
    }
    // Somebody already uses the name.
    v.create_snapshot("auto-2023-11-15-0213Z").unwrap();
    let narrow = SnapshotSchedule {
        hourly: 2,
        ..SnapshotSchedule::default()
    };
    change(&v, 7);
    let e = v
        .run_snapshot_schedule(&narrow, Expiry::Allowed)
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AlreadyExists);
    assert_eq!(names(&v).len(), 3, "two of the schedule and that one");
    // A minute later there is a free name.
    s.clock.advance(Duration::from_secs(60));
    assert!(
        v.run_snapshot_schedule(&narrow, Expiry::Allowed)
            .unwrap()
            .taken
            .is_some()
    );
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
    for n in 0..MAX_LIVE_SNAPSHOTS - 3 {
        v.create_snapshot(&format!("mine{n}")).unwrap();
    }
    let three = SnapshotSchedule {
        hourly: 3,
        ..SnapshotSchedule::default()
    };
    for n in 0..6 {
        s.clock.advance(HOUR);
        change(&v, n);
        let r = v.run_snapshot_schedule(&three, Expiry::Allowed).unwrap();
        assert!(r.taken.is_some(), "hour {n}");
        assert_eq!(r.removed.len(), usize::from(n >= 3), "hour {n}");
        assert_eq!(names(&v).len(), MAX_LIVE_SNAPSHOTS - 3 + (n + 1).min(3));
    }
    // With none to spare it says so and removes nothing.
    let four = SnapshotSchedule { hourly: 4, ..three };
    s.clock.advance(HOUR);
    change(&v, 9);
    let before = names(&v);
    let e = v.run_snapshot_schedule(&four, Expiry::Allowed).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    assert_eq!(names(&v), before);
    v.close().unwrap();
}

#[test]
fn two_callers_take_one_snapshot() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    for n in 0..20 {
        s.clock.advance(HOUR);
        change(&v, n);
        let run = || {
            v.run_snapshot_schedule(&SCHEDULE, Expiry::Allowed)
                .unwrap()
                .taken
                .is_some()
        };
        let (a, b) = std::thread::scope(|t| {
            let other = t.spawn(run);
            (run(), other.join().unwrap())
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
    let keep = |hourly| SnapshotSchedule {
        hourly,
        ..SnapshotSchedule::default()
    };
    for n in 0..20 {
        s.clock.advance(HOUR);
        change(&v, n);
        v.run_snapshot_schedule(&keep(20), Expiry::Allowed).unwrap();
    }
    let all = names(&v);
    assert_eq!(all.len(), 20);
    assert_eq!(v.expired_snapshots(&keep(20)).unwrap(), []);
    let too_many = v.expired_snapshots(&keep(1)).unwrap();
    assert_eq!(too_many.len(), 19);
    assert_eq!(names(&v), all, "asking changes nothing");

    let minute = Duration::from_secs(60);
    let mut removed = Vec::new();
    for _ in 0..59 {
        s.clock.advance(minute);
        let r = v.run_snapshot_schedule(&keep(1), Expiry::Allowed).unwrap();
        removed.extend(r.removed);
    }
    assert_eq!(removed, too_many[..2]);
    for _ in 0..60 {
        s.clock.advance(minute);
        v.run_snapshot_schedule(&keep(1), Expiry::Allowed).unwrap();
    }
    assert_eq!(names(&v), all[4..]);
    s.clock.advance(HOUR);
    let r = v.run_snapshot_schedule(&keep(20), Expiry::Allowed).unwrap();
    assert_eq!(r.removed, []);
    assert_eq!(names(&v), all[4..]);
    v.close().unwrap();
}

/// Each run sees a clock that is hours or years further, while minutes pass.
#[test]
fn a_clock_that_runs_wild_does_not_age_the_history_out() {
    for step in [3600, 24 * 3600, 400 * 24 * 3600, -31 * 24 * 3600] {
        let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
        let v = open(&s);
        let schedule = SnapshotSchedule {
            hourly: 12,
            ..SnapshotSchedule::default()
        };
        for n in 0..12 {
            s.clock.advance(HOUR);
            change(&v, n);
            v.run_snapshot_schedule(&schedule, Expiry::Allowed).unwrap();
        }
        let before = names(&v);
        // One jump costs one place.
        s.clock.advance(HOUR);
        let jump = |n: usize| {
            let secs = s.clock.now().secs() + step;
            s.clock.set_wall(secs * 1_000_000_000);
            change(&v, 100 + n);
            v.run_snapshot_schedule(&schedule, Expiry::Allowed).unwrap()
        };
        let r = jump(0);
        assert!(r.taken.is_some());
        assert_eq!(r.removed.len(), 1);
        for n in 1..60 {
            s.clock.advance(Duration::from_secs(59));
            jump(n);
        }
        let after = names(&v);
        let left = before.iter().filter(|name| after.contains(name)).count();
        assert_eq!((left, after.len()), (10, 12), "step {step}");
        v.close().unwrap();
    }
}

/// After a backup was restored the schedule goes on, but the history stays whole until it may expire.
#[test]
fn paused_expiry_removes_nothing() {
    let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
    let v = open(&s);
    let one = SnapshotSchedule {
        hourly: 1,
        ..SnapshotSchedule::default()
    };
    for n in 0..5 {
        s.clock.advance(HOUR);
        change(&v, n);
        let r = v.run_snapshot_schedule(&one, Expiry::Paused).unwrap();
        assert_eq!((r.taken.is_some(), r.removed), (true, vec![]));
    }
    assert_eq!(v.expired_snapshots(&one).unwrap().len(), 4);
    for n in names(&v).len()..MAX_LIVE_SNAPSHOTS {
        v.create_snapshot(&format!("mine{n}")).unwrap();
    }
    s.clock.advance(HOUR);
    change(&v, 9);
    let before = names(&v);
    let e = v.run_snapshot_schedule(&one, Expiry::Paused).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    assert_eq!(names(&v), before);
    // Allowed again: room is made first.
    let r = v.run_snapshot_schedule(&one, Expiry::Allowed).unwrap();
    assert_eq!((r.taken.is_some(), r.removed.len()), (true, 2));
    v.close().unwrap();
}
