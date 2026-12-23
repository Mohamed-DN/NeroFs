// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `Journal::rotate` followed by retirement (WP-2.5b §6.3): what remains is a journal without
//! records, and a crash at any point loses nothing.
//!
//! Crash points: `NEROFS_ROTATE_CRASH_POINTS` (default 2000).

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::Lsn;
use nerofs_core::rand::{Rng, SeededRng};

use super::{DATASET, kind, open_sim, payload, small};
use crate::dir::JournalDir;
use crate::group::GroupCommit;
use crate::journal::{Journal, segment_name};
use crate::scrub::ScrubOutcome;
use crate::sim::{CrashMode, Damage, SimDir};

fn append(j: &mut Journal<SimDir>, n: u64, class: Durability) {
    for _ in 0..n {
        let lsn = Lsn::new(j.last_lsn().get() + 1);
        j.append(kind(lsn), &payload(lsn), class).unwrap();
    }
}

#[test]
fn rotate_is_a_no_op_without_records() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    assert!(!j.rotate().unwrap());
    append(&mut j, 1, Durability::Volatile);
    assert!(j.rotate().unwrap());
    let syncs = dir.syncs().unwrap();
    assert!(!j.rotate().unwrap(), "the new segment is empty");
    assert_eq!((j.segment_count(), dir.syncs().unwrap()), (2, syncs));
}

#[test]
fn rotate_makes_records_durable_and_the_whole_log_retirable() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    append(&mut j, 30, Durability::Volatile);
    assert!(j.rotate().unwrap());
    assert_eq!(j.durable_lsn(), Lsn::new(30));
    let segments = j.segment_count();
    assert_eq!(j.retire_before(Lsn::new(31)).unwrap(), segments - 1);
    assert_eq!(dir.list().unwrap(), vec![segment_name(Lsn::new(31))]);
    assert_eq!((j.first_lsn(), j.last_lsn()), (Lsn::new(31), Lsn::new(30)));
    assert_eq!(j.scrub().unwrap().outcome(), ScrubOutcome::Clean);
    drop(j);

    // A journal without records keeps its position over a restart.
    dir.crash(CrashMode::PowerLoss, &mut SeededRng::new(1))
        .unwrap();
    let (mut j, report) = Journal::open(dir, DATASET, small(), Lsn::new(30)).unwrap();
    assert_eq!((report.initialized, report.records), (false, 0));
    assert_eq!((j.first_lsn(), j.last_lsn()), (Lsn::new(31), Lsn::new(30)));
    assert!(j.replay_all(Lsn::new(31)).unwrap().is_empty());
    assert_eq!(
        j.append(1, b"next", Durability::LocalDurable).unwrap(),
        Lsn::new(31)
    );
    assert_eq!(j.replay_all(Lsn::new(31)).unwrap().len(), 1);
}

#[test]
fn a_damaged_lone_empty_segment_is_refused_and_kept() {
    // Its name is the only trace of LSN 1 to 30: it was never a half-created segment.
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    append(&mut j, 30, Durability::LocalDurable);
    j.rotate().unwrap();
    j.retire_before(Lsn::new(31)).unwrap();
    drop(j);
    let name = segment_name(Lsn::new(31));
    let flip = Damage::BitFlip { offset: 20, bit: 3 };
    assert!(dir.damage_media(&name, &flip).unwrap());
    dir.drop_caches().unwrap();
    for known in [Lsn::ZERO, Lsn::new(30)] {
        let e = Journal::open(dir.clone(), DATASET, small(), known).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        assert_eq!(dir.list().unwrap(), vec![name.clone()]);
    }
}

#[test]
fn rotate_through_group_commit_publishes_the_durable_lsn() {
    let dir = SimDir::new();
    let gc = GroupCommit::new(open_sim(&dir, Lsn::ZERO));
    gc.append(1, b"a", Durability::Volatile).unwrap();
    assert_eq!(gc.durable_lsn(), Lsn::ZERO);
    assert!(gc.rotate().unwrap());
    assert_eq!(gc.durable_lsn(), Lsn::new(1));
    assert!(!gc.rotate().unwrap());
    gc.with_journal(|j| j.retire_before(Lsn::new(2))).unwrap();
    assert_eq!(
        gc.append(1, b"b", Durability::LocalDurable).unwrap(),
        Lsn::new(2)
    );
}

#[test]
fn a_failed_rotation_is_sticky() {
    for step in 0..5 {
        let dir = SimDir::new();
        let mut j = open_sim(&dir, Lsn::ZERO);
        append(&mut j, 2, Durability::Volatile);
        inject(&dir, step);
        assert_eq!(j.rotate().unwrap_err().kind(), ErrorKind::ReadOnly);
        for e in [
            j.rotate().map(|_| ()),
            j.sync().map(|_| ()),
            j.retire_before(Lsn::new(1)).map(|_| ()),
        ] {
            assert_eq!(e.unwrap_err().kind(), ErrorKind::ReadOnly, "step {step}");
        }
        // What the journal still promises is on the media.
        assert_eq!(j.scrub().unwrap().outcome(), ScrubOutcome::Clean);
    }
}

/// Fails one I/O step: 0 to 4 are those of a rotation (sync of the old segment, creation, header
/// write, header sync, directory sync), 5 and 6 those of the first retirement after it.
fn inject(dir: &SimDir, step: u64) {
    match step {
        0 => dir.fail_sync_in(0),
        1 => dir.fail_dir_op_in(0),
        2 => dir.fail_write_in(0),
        3 => dir.fail_sync_in(1),
        n => dir.fail_dir_op_in(n - 3),
    }
    .unwrap();
}

#[test]
fn rotate_and_retire_crash_points() {
    let points: u64 = std::env::var("NEROFS_ROTATE_CRASH_POINTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);
    let mut interrupted = 0u64;
    let mut emptied = 0u64;
    for seed in 0..points {
        let ctx = format!("seed {seed}");
        let mut rng = SeededRng::new(seed);
        let mut draw = |n: u64| rng.next_u64().unwrap() % n;
        let dir = SimDir::new();
        let mut j = open_sim(&dir, Lsn::ZERO);
        let durable = 1 + draw(40);
        append(&mut j, durable, Durability::Volatile);
        j.sync().unwrap();
        append(&mut j, draw(5), Durability::Volatile);
        let written = j.last_lsn();
        let mut acked = j.durable_lsn();

        // Steps past the last one of this case are not reached: the crash follows a full run.
        inject(&dir, draw(10));
        let mut done = false;
        if j.rotate().is_ok() {
            acked = written;
            done = j.retire_before(Lsn::new(written.get() + 1)).is_ok();
        }
        interrupted += u64::from(!done);
        drop(j);
        let mut crash = SeededRng::new(seed ^ 0xC4A5);
        let kill = draw(3) == 0;
        if kill {
            dir.crash(CrashMode::ProcessKill, &mut crash).unwrap();
        }
        if !kill || draw(2) == 0 {
            dir.crash(CrashMode::PowerLoss, &mut crash).unwrap();
        }

        let (mut j, _) = Journal::open(dir.clone(), DATASET, small(), acked)
            .unwrap_or_else(|e| unreachable!("{ctx}: {e}"));
        assert!(
            j.last_lsn() >= acked && j.last_lsn() <= written,
            "{ctx}: ends at {} with {acked} acknowledged and {written} written",
            j.last_lsn()
        );
        let first = j.first_lsn();
        let records = j.replay_all(first).unwrap();
        assert_eq!(
            records.len() as u64,
            j.last_lsn().get() + 1 - first.get(),
            "{ctx}"
        );
        for r in &records {
            assert_eq!(
                (r.kind, &r.payload),
                (kind(r.lsn), &payload(r.lsn)),
                "{ctx}"
            );
        }
        if records.is_empty() {
            emptied += 1;
        }
        if acked < written {
            assert_eq!(first, Lsn::new(1), "{ctx}: retired before the rotation");
        }
        append(&mut j, 3, Durability::LocalDurable);
        assert_eq!(j.scrub().unwrap().outcome(), ScrubOutcome::Clean, "{ctx}");
    }
    assert!(
        interrupted > points / 4 && emptied > points / 20,
        "{interrupted} interrupted, {emptied} emptied of {points}"
    );
    println!(
        "rotate and retire: {points} crash points, {interrupted} interrupted, {emptied} emptied"
    );
}
