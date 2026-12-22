// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Scrub of a running journal (WP-2.5b §6.3): the running digest, resumption, the confirming
//! second read, and what is not damage. The `T-K1` campaign is in `tk1.rs`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::Lsn;
use nerofs_core::rand::SeededRng;

use super::recovery::tag_of;
use super::{DATASET, kind, open_sim, payload, small};
#[cfg(unix)]
use crate::dir::FsDir;
use crate::dir::{JournalDir, ReadSource};
use crate::format::SEGMENT_HEADER_LEN;
use crate::group::GroupCommit;
use crate::journal::{Journal, segment_name};
use crate::scrub::{
    DamageClass, InconclusiveReason, JournalScrub, ScrubOutcome, ScrubProgress, ScrubReport,
};
use crate::sim::{CrashMode, Damage, SimDir};

fn append<D: JournalDir>(j: &mut Journal<D>, n: u64) {
    for _ in 0..n {
        let lsn = Lsn::new(j.last_lsn().get() + 1);
        j.append(kind(lsn), &payload(lsn), Durability::Volatile)
            .unwrap();
    }
}

fn filled(n: u64) -> (SimDir, Journal<SimDir>) {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    append(&mut j, n);
    j.sync().unwrap();
    (dir, j)
}

fn finish(j: &Journal<SimDir>, mut s: JournalScrub<SimDir>, max_bytes: usize) -> ScrubReport {
    while j.scrub_step(&mut s, max_bytes).unwrap() == ScrubProgress::More {}
    s.into_report()
}

fn first_segment() -> String {
    segment_name(Lsn::new(1))
}

#[test]
fn a_healthy_journal_is_clean_at_any_step_size() {
    let (dir, mut j) = filled(60);
    append(&mut j, 5); // checked only as far as a roll made them durable
    let durable = j.durable_lsn();
    let segments = j.segment_count();
    assert!(segments > 3);
    for max_bytes in [1, 63, 64, 100, 4096, usize::MAX] {
        let r = finish(&j, j.begin_scrub().unwrap(), max_bytes);
        assert_eq!(r.outcome(), ScrubOutcome::Clean, "{max_bytes}: {r:?}");
        assert_eq!((r.segments, r.verified), (segments, segments));
        assert_eq!((r.records, r.durable_lsn), (durable.get(), durable));
        assert_eq!(r.source, Some(ReadSource::Medium));
    }
    drop(j);
    dir.crash(CrashMode::PowerLoss, &mut SeededRng::new(9))
        .unwrap();
    let mut j = open_sim(&dir, durable);
    assert_eq!(
        j.scrub().unwrap().outcome(),
        ScrubOutcome::Clean,
        "digests seeded by recovery"
    );
    append(&mut j, 40);
    j.sync().unwrap();
    assert_eq!(
        j.scrub().unwrap().outcome(),
        ScrubOutcome::Clean,
        "and continued by appends and rolls"
    );
}

#[test]
fn an_empty_journal_is_verified_by_its_header() {
    let (dir, j) = filled(0);
    let r = j.scrub().unwrap();
    assert_eq!((r.outcome(), r.verified), (ScrubOutcome::Clean, 1));
    let flip = Damage::BitFlip { offset: 40, bit: 0 };
    assert!(dir.damage_media(&first_segment(), &flip).unwrap());
    let r = j.scrub().unwrap();
    assert_eq!(r.damaged.len(), 1, "{r:?}");
    assert_eq!(r.damaged[0].class, DamageClass::Header);
}

#[test]
fn records_larger_than_a_step_are_checked() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    j.append(1, &vec![7u8; 100_000], Durability::LocalDurable)
        .unwrap();
    j.append(1, b"after", Durability::LocalDurable).unwrap();
    let r = finish(&j, j.begin_scrub().unwrap(), 4096);
    assert_eq!((r.outcome(), r.records), (ScrubOutcome::Clean, 2));
}

#[test]
fn damage_is_classified_with_the_last_good_lsn() {
    // One segment with 5 records; the third one starts here.
    let third = SEGMENT_HEADER_LEN
        + (1..=2)
            .map(|l| crate::format::record_len(payload(Lsn::new(l)).len()))
            .sum::<usize>();
    let old = crate::format::record_len(payload(Lsn::new(3)).len());
    let cases = [
        (
            Damage::BitFlip { offset: 9, bit: 0 },
            DamageClass::Header,
            Lsn::ZERO,
        ),
        (
            Damage::BitFlip {
                offset: third + 12,
                bit: 7,
            },
            DamageClass::Record,
            Lsn::new(2),
        ),
    ];
    for (damage, class, known_good) in cases {
        let (dir, j) = filled(5);
        assert_eq!(j.segment_count(), 1);
        assert!(dir.damage_media(&first_segment(), &damage).unwrap());
        let r = j.scrub().unwrap();
        assert_eq!(r.outcome(), ScrubOutcome::Damaged, "{damage:?}");
        let d = &r.damaged[0];
        assert_eq!((d.class, d.known_good), (class, known_good), "{damage:?}");
        assert_eq!((d.first_lsn, d.last_lsn), (Lsn::new(1), Lsn::new(5)));
        assert!(!d.sealed);
    }

    let (dir, j) = filled(5);
    let len = dir.durable_bytes(&first_segment()).unwrap().unwrap().len() as u64;
    let cut = Damage::Truncate { len: third };
    assert!(dir.damage_media(&first_segment(), &cut).unwrap());
    let d = j.scrub().unwrap().damaged.remove(0);
    assert_eq!(
        d.class,
        DamageClass::Length {
            expected: len,
            found: third as u64
        }
    );
    assert_eq!(d.known_good, Lsn::new(2), "a cut at a record boundary");

    // Same LSN, valid checksum and tag, other content of another size.
    let (dir, j) = filled(5);
    let tag = tag_of(&dir.durable_bytes(&first_segment()).unwrap().unwrap());
    let mut foreign = Vec::new();
    crate::format::encode_record(tag, Lsn::new(3), Lsn::ZERO, 5, b"foreign", &mut foreign).unwrap();
    let swap = Damage::Swap {
        offset: third,
        len: old,
        with: foreign,
    };
    assert!(dir.damage_media(&first_segment(), &swap).unwrap());
    assert_eq!(j.scrub().unwrap().outcome(), ScrubOutcome::Damaged);
}

#[test]
fn a_valid_record_that_was_never_written_is_found_by_the_digest() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    j.append(1, b"mine", Durability::LocalDurable).unwrap();
    j.append(1, b"next", Durability::LocalDurable).unwrap();
    // Even with the tag of the segment.
    let tag = tag_of(&dir.durable_bytes(&first_segment()).unwrap().unwrap());
    let mut other = Vec::new();
    crate::format::encode_record(tag, Lsn::new(1), Lsn::ZERO, 1, b"ours", &mut other).unwrap();
    let swap = Damage::Swap {
        offset: SEGMENT_HEADER_LEN,
        len: other.len(),
        with: other,
    };
    assert!(dir.damage_media(&first_segment(), &swap).unwrap());
    let r = j.scrub().unwrap();
    let d = &r.damaged[0];
    assert_eq!((d.class, d.known_good), (DamageClass::Digest, Lsn::ZERO));
}

#[test]
fn a_missing_live_segment_is_damage_and_a_retired_one_is_not() {
    let (dir, mut j) = filled(60);
    dir.remove(&first_segment()).unwrap();
    let r = j.scrub().unwrap();
    assert_eq!(r.damaged.len(), 1, "{r:?}");
    assert_eq!(r.damaged[0].class, DamageClass::Missing);
    assert_eq!(r.verified, r.segments - 1);
    drop(j);

    let (dir, k) = filled(60);
    j = k;
    // Damaged and retired between two steps: nobody needs it any more.
    let flip = Damage::BitFlip {
        offset: 200,
        bit: 1,
    };
    assert!(dir.damage_media(&first_segment(), &flip).unwrap());
    let mut s = j.begin_scrub().unwrap();
    assert_eq!(
        j.scrub_step(&mut s, usize::MAX).unwrap(),
        ScrubProgress::More
    );
    let removed = j.retire_before(Lsn::new(50)).unwrap();
    assert!(removed > 0);
    let r = finish(&j, s, usize::MAX);
    assert_eq!(r.outcome(), ScrubOutcome::Clean, "{r:?}");
    assert_eq!(r.retired, removed);
}

#[test]
fn a_scrub_in_which_everything_was_retired_is_not_called_clean() {
    let (_dir, mut j) = filled(3);
    let s = j.begin_scrub().unwrap();
    j.rotate().unwrap();
    j.retire_before(Lsn::new(4)).unwrap();
    let r = finish(&j, s, usize::MAX);
    assert_eq!((r.retired, r.verified), (1, 0));
    assert_eq!(r.outcome(), ScrubOutcome::Inconclusive);
}

#[test]
fn appends_rolls_and_rotation_during_a_scrub_are_not_damage() {
    let (_dir, mut j) = filled(10);
    let mut s = j.begin_scrub().unwrap();
    loop {
        append(&mut j, 3);
        j.sync().unwrap();
        if j.last_lsn().get().is_multiple_of(5) {
            j.rotate().unwrap();
        }
        if j.scrub_step(&mut s, 50).unwrap() == ScrubProgress::Done {
            break;
        }
    }
    let r = s.into_report();
    assert_eq!(r.outcome(), ScrubOutcome::Clean, "{r:?}");
    assert_eq!((r.durable_lsn, r.records), (Lsn::new(10), 10));
}

#[test]
fn a_differing_second_read_is_unstable_not_damaged() {
    let (dir, j) = filled(5);
    dir.garble_medium_read_in(0).unwrap();
    let r = j.scrub().unwrap();
    assert_eq!(r.outcome(), ScrubOutcome::Inconclusive);
    assert!(r.damaged.is_empty());
    assert_eq!(r.inconclusive[0].reason, InconclusiveReason::UnstableRead);
    assert_eq!(dir.medium_reads().unwrap(), 2);

    // Bad both times, but not the same way: the medium may still be good.
    dir.garble_medium_read_in(0).unwrap();
    dir.fail_medium_read_in(1).unwrap();
    let r = j.scrub().unwrap();
    assert!(r.damaged.is_empty(), "{r:?}");
    assert_eq!(r.inconclusive[0].reason, InconclusiveReason::UnstableRead);

    // One unreadable sector that reads on the second try is the same case.
    dir.fail_medium_read_in(0).unwrap();
    let r = j.scrub().unwrap();
    assert_eq!(r.outcome(), ScrubOutcome::Inconclusive, "{r:?}");
    assert_eq!(j.scrub().unwrap().outcome(), ScrubOutcome::Clean);
}

#[test]
fn the_digest_stays_correct_after_a_failed_append_or_sync() {
    for fault in 0..4 {
        let (dir, mut j) = filled(4);
        append(&mut j, 1);
        match fault {
            0 => dir.fail_write_in(0).unwrap(),
            1 => dir.fail_sync_in(0).unwrap(),
            2 => dir.fail_dir_op_in(0).unwrap(),
            _ => {}
        }
        let e = if fault == 2 {
            j.append(1, &[0; 900], Durability::LocalDurable)
        } else {
            j.append(1, b"x", Durability::LocalDurable)
        };
        assert_eq!(e.is_err(), fault != 3);
        let r = j.scrub().unwrap();
        assert_eq!(r.outcome(), ScrubOutcome::Clean, "fault {fault}: {r:?}");
        // The roll synced the old segment before the creation failed.
        let durable = [4, 4, 5, 6][fault];
        assert_eq!(r.durable_lsn, Lsn::new(durable), "fault {fault}");
        assert_eq!(r.records, durable, "fault {fault}");
        // The latched journal still sees damage to what it promised.
        let flip = Damage::BitFlip {
            offset: SEGMENT_HEADER_LEN + 6,
            bit: 2,
        };
        assert!(dir.damage_media(&first_segment(), &flip).unwrap());
        assert_eq!(j.scrub().unwrap().outcome(), ScrubOutcome::Damaged);
    }
}

#[test]
fn rotate_and_retire_clear_a_damaged_active_segment() {
    // The repair of §6.3; the checkpoint is the caller's.
    let (dir, j) = filled(5);
    let gc = GroupCommit::new(j);
    let run = Damage::ByteRun {
        offset: 100,
        bytes: vec![0xEE; 40],
    };
    assert!(dir.damage_media(&first_segment(), &run).unwrap());
    let r = gc.scrub().unwrap();
    assert_eq!(r.outcome(), ScrubOutcome::Damaged);
    assert!(gc.rotate().unwrap());
    let after = Lsn::new(r.damaged[0].last_lsn.get() + 1);
    assert_eq!(gc.with_journal(|j| j.retire_before(after)).unwrap(), 1);
    assert_eq!(gc.scrub().unwrap().outcome(), ScrubOutcome::Clean);
}

#[test]
fn a_purged_journal_cannot_be_scrubbed() {
    let (_dir, mut j) = filled(5);
    let s = j.begin_scrub().unwrap();
    j.purge_all_segments().unwrap();
    assert_eq!(j.scrub().unwrap_err().kind(), ErrorKind::ReadOnly);
    let r = finish(&j, s, usize::MAX);
    assert_eq!((r.retired, r.outcome()), (1, ScrubOutcome::Inconclusive));
}

#[test]
fn scrub_runs_beside_concurrent_appends_and_retirement() {
    let dir = SimDir::new();
    let gc = Arc::new(GroupCommit::new(open_sim(&dir, Lsn::ZERO)));
    let stop = Arc::new(AtomicBool::new(false));
    let writers: Vec<_> = (0..3u8)
        .map(|t| {
            let (gc, stop) = (Arc::clone(&gc), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut n = 0u32;
                while !stop.load(Ordering::SeqCst) && n < 20_000 {
                    let lsn = gc.append(1, &[t; 50], Durability::LocalDurable).unwrap();
                    n += 1;
                    if t == 0 && n.is_multiple_of(50) {
                        gc.rotate().unwrap();
                        gc.with_journal(|j| j.retire_before(lsn)).unwrap();
                    }
                }
            })
        })
        .collect();
    let mut reports = Vec::new();
    for i in 0..100usize {
        let mut s = gc.begin_scrub().unwrap();
        while gc.scrub_step(&mut s, 16 + i * 37).unwrap() == ScrubProgress::More {}
        reports.push(s.into_report());
    }
    stop.store(true, Ordering::SeqCst);
    for w in writers {
        w.join().unwrap();
    }
    for r in reports {
        assert!(r.damaged.is_empty() && r.inconclusive.is_empty(), "{r:?}");
        assert_eq!(r.verified + r.retired, r.segments);
    }
}

#[cfg(unix)]
#[test]
fn scrub_of_real_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = FsDir::new(tmp.path()).unwrap();
    let (mut j, _) = Journal::open(dir, DATASET, small(), Lsn::ZERO).unwrap();
    append(&mut j, 40);
    j.sync().unwrap();
    let r = j.scrub().unwrap();
    assert_eq!((r.outcome(), r.records), (ScrubOutcome::Clean, 40));
    if cfg!(target_os = "linux") {
        assert_eq!(r.source, Some(ReadSource::CacheDropAdvised));
    }
    let path = tmp.path().join(first_segment());
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[SEGMENT_HEADER_LEN + 6] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    let r = j.scrub().unwrap();
    assert_eq!(r.outcome(), ScrubOutcome::Damaged);
    assert_eq!(r.damaged[0].name, first_segment());
    std::fs::remove_file(&path).unwrap();
    let r = j.scrub().unwrap();
    assert_eq!(r.damaged[0].class, DamageClass::Missing);
}
