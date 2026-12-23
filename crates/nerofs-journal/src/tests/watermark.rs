// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The durable mark: damage to the last synced batch is refused, and nothing that happens to the
//! mark itself keeps a healthy journal closed.

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Lsn};
use nerofs_core::rand::SeededRng;

use super::{DATASET, kind, open_sim, payload, segment_names, settle_mark, small};
use crate::dir::{JournalDir, JournalFile};
use crate::group::GroupCommit;
use crate::journal::{Journal, RecoveryReport};
use crate::sim::{CrashMode, Damage, SimDir};
use crate::watermark::{self, MARK_NAME, MarkState};

fn append(j: &mut Journal<SimDir>, n: u64, class: Durability) {
    for _ in 0..n {
        let lsn = j.next_lsn().unwrap();
        j.append(kind(lsn), &payload(lsn), class).unwrap();
    }
}

fn open(dir: &SimDir, known: Lsn) -> nerofs_core::Result<(Journal<SimDir>, RecoveryReport)> {
    Journal::open(dir.clone(), DATASET, small(), known)
}

fn power_loss(dir: &SimDir, seed: u64) {
    dir.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
        .unwrap();
}

/// Three records in one last batch, a quiet moment, a power cut.
fn quiet_then_cut() -> SimDir {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    append(&mut j, 3, Durability::Volatile);
    j.sync().unwrap();
    settle_mark(&mut j);
    drop(j);
    power_loss(&dir, 1);
    dir
}

fn flip_last_byte(dir: &SimDir, name: &str) {
    let len = dir.durable_bytes(name).unwrap().unwrap().len();
    let flip = Damage::BitFlip {
        offset: len - 1,
        bit: 0,
    };
    assert!(dir.damage_media(name, &flip).unwrap());
    dir.drop_caches().unwrap();
}

#[test]
fn damage_to_the_last_confirmed_batch_is_refused_and_nothing_is_changed() {
    let dir = quiet_then_cut();
    let name = segment_names(&dir).pop().unwrap();
    flip_last_byte(&dir, &name);
    let before: Vec<_> = [name.as_str(), MARK_NAME]
        .map(|n| dir.durable_bytes(n).unwrap())
        .into();
    for _ in 0..2 {
        let e = open(&dir, Lsn::ZERO).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        assert!(e.message().contains("docs/OPERATIONS.md"), "{e}");
    }
    let after: Vec<_> = [name.as_str(), MARK_NAME]
        .map(|n| dir.durable_bytes(n).unwrap())
        .into();
    assert_eq!(before, after);

    // The owner's way out: without the mark the damage counts as a torn tail.
    dir.remove(MARK_NAME).unwrap();
    let (j, report) = open(&dir, Lsn::ZERO).unwrap();
    assert_eq!(j.last_lsn(), Lsn::new(2));
    assert_eq!(report.mark, MarkState::Missing);
    // From then on the shorter journal is the confirmed one.
    drop(j);
    let (_, report) = open(&dir, Lsn::ZERO).unwrap();
    assert_eq!(report.mark, MarkState::Read(Lsn::new(2)));
}

#[test]
fn a_cut_or_removed_last_segment_is_refused_and_stays() {
    let dir = quiet_then_cut();
    let name = segment_names(&dir).pop().unwrap();
    let good = dir.durable_bytes(&name).unwrap().unwrap();
    // Down to a header, and to less than one: that looks like a segment being created.
    for len in [good.len() / 2, 80, 30, 0] {
        dir.put_durable(&name, good[..len].to_vec()).unwrap();
        let e = open(&dir, Lsn::ZERO).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{len}: {e}");
        assert_eq!(
            dir.durable_bytes(&name).unwrap().unwrap().len(),
            len,
            "a refusal removes nothing"
        );
    }
    dir.remove(&name).unwrap();
    let e = open(&dir, Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
}

/// The same with an earlier segment that is whole: the half segment used to go before the refusal.
#[test]
fn a_half_segment_stays_when_the_journal_is_refused() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    append(&mut j, 2, Durability::LocalDurable);
    j.rotate().unwrap();
    append(&mut j, 1, Durability::LocalDurable);
    drop(j);
    let name = segment_names(&dir).pop().unwrap();
    dir.put_durable(&name, vec![0; 20]).unwrap();
    for known in [Lsn::ZERO, Lsn::new(3)] {
        assert!(open(&dir, known).is_err());
        assert_eq!(segment_names(&dir).len(), 2);
        // The second time by the caller's knowledge alone.
        let _ = dir.remove(MARK_NAME);
    }
}

#[test]
fn no_state_of_the_mark_keeps_a_healthy_journal_closed() {
    let dir = quiet_then_cut();
    let good = dir.durable_bytes(MARK_NAME).unwrap().unwrap();
    assert_eq!(watermark::read(&dir, DATASET), MarkState::Read(Lsn::new(3)));
    let foreign = {
        let other = SimDir::new();
        let id = DatasetId::from_bytes([9; 16]);
        let (mut j, _) = Journal::open(other.clone(), id, small(), Lsn::ZERO).unwrap();
        append(&mut j, 50, Durability::LocalDurable);
        settle_mark(&mut j);
        other.durable_bytes(MARK_NAME).unwrap().unwrap()
    };
    let mut newer = good.clone();
    for slot in [0, 4096] {
        newer[slot + 11] = 2;
        let crc = crc32c::crc32c(&newer[slot..slot + 36]);
        newer[slot + 36..slot + 40].copy_from_slice(&crc.to_be_bytes());
    }
    let bad = [
        Vec::new(),
        vec![0; 8192],
        vec![0xff; 8192],
        good[..100].to_vec(),
        [good.clone(), vec![0]].concat(),
        foreign,
        newer,
    ];
    for bytes in bad {
        dir.put_durable(MARK_NAME, bytes).unwrap();
        let (j, report) = open(&dir, Lsn::ZERO).unwrap();
        assert!(matches!(report.mark, MarkState::Unusable(_)), "{report:?}");
        assert_eq!(j.last_lsn(), Lsn::new(3));
        assert!(j.has_mark() && report.mark_error.is_none());
        assert!(report.ignored_entries.is_empty());
        assert_eq!(
            watermark::read(&dir, DATASET),
            MarkState::Read(Lsn::new(3)),
            "it is put right"
        );
    }
}

#[test]
fn a_damaged_slot_leaves_the_other_one() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    append(&mut j, 2, Durability::LocalDurable);
    settle_mark(&mut j);
    let good = dir.durable_bytes(MARK_NAME).unwrap().unwrap();
    // One slot says 1, the other 2.
    for byte in 0..40 {
        for (slot, left) in [(0, 2), (4096, 1)] {
            let mut b = good.clone();
            b[slot + byte] ^= 0x10;
            dir.put_durable(MARK_NAME, b).unwrap();
            assert_eq!(
                watermark::read(&dir, DATASET),
                MarkState::Read(Lsn::new(left)),
                "byte {byte} of the slot at {slot}"
            );
        }
    }
}

#[test]
fn a_mark_that_cannot_be_written_does_not_stop_the_journal() {
    // At open: the file cannot be created.
    let dir = SimDir::new();
    drop(open_sim(&dir, Lsn::ZERO));
    dir.remove(MARK_NAME).unwrap();
    dir.fail_dir_op_in(1).unwrap();
    let (mut j, report) = open(&dir, Lsn::ZERO).unwrap();
    assert!(!j.has_mark() && report.mark_error.is_some(), "{report:?}");
    append(&mut j, 2, Durability::LocalDurable);
    settle_mark(&mut j);

    // While running: the write after the sync of a record, then the sync of the mark.
    let dir = SimDir::new();
    let gc = GroupCommit::new(open_sim(&dir, Lsn::ZERO));
    dir.fail_write_in(1).unwrap();
    for want in 1..=3 {
        let got = gc.append(1, b"x", Durability::LocalDurable).unwrap();
        assert_eq!(got, Lsn::new(want));
    }
    assert_eq!(gc.sync_mark().unwrap_err().kind(), ErrorKind::Io);
    gc.sync_mark().unwrap();
    assert!(!gc.with_journal(|j| Ok(j.has_mark())).unwrap());

    let dir = SimDir::new();
    let gc = GroupCommit::new(open_sim(&dir, Lsn::ZERO));
    gc.append(1, b"x", Durability::LocalDurable).unwrap();
    dir.fail_sync_in(0).unwrap();
    assert_eq!(gc.sync_mark().unwrap_err().kind(), ErrorKind::Io);
    gc.sync_mark().unwrap();
    gc.append(1, b"x", Durability::LocalDurable).unwrap();
    drop(gc);
    power_loss(&dir, 3);
    assert_eq!(open(&dir, Lsn::ZERO).unwrap().0.last_lsn(), Lsn::new(2));
}

#[test]
fn the_mark_follows_syncs_and_rolls_but_never_an_unsynced_record() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    let seen = |dir: &SimDir| {
        // What the page cache shows, durable or not.
        let bytes = dir.open(MARK_NAME).unwrap().read_all().unwrap();
        let copy = SimDir::new();
        copy.put_durable(MARK_NAME, bytes).unwrap();
        watermark::read(&copy, DATASET)
    };
    append(&mut j, 2, Durability::Volatile);
    assert_eq!(seen(&dir), MarkState::Read(Lsn::ZERO));
    j.sync().unwrap();
    assert_eq!(seen(&dir), MarkState::Read(Lsn::new(2)));
    append(&mut j, 1, Durability::Volatile);
    j.rotate().unwrap();
    assert_eq!(seen(&dir), MarkState::Read(Lsn::new(3)));
    append(&mut j, 1, Durability::Volatile);
    dir.fail_sync_in(0).unwrap();
    assert!(j.sync().is_err());
    assert_eq!(seen(&dir), MarkState::Read(Lsn::new(3)));
}

/// A record that another thread appends during a group sync is not covered by that sync, so the mark
/// must not claim it: after a power cut that would keep a healthy journal closed.
#[test]
fn the_mark_does_not_claim_a_record_appended_during_the_sync() {
    let mut lost = 0;
    for seed in 0..20 {
        let dir = SimDir::new();
        let mut j = open_sim(&dir, Lsn::ZERO);
        append(&mut j, 1, Durability::Volatile);
        let (target, handle) = j.begin_sync().unwrap().unwrap();
        let synced = handle.sync_data();
        append(&mut j, 1, Durability::Volatile);
        j.finish_sync(target, synced).unwrap();
        settle_mark(&mut j);
        drop(j);
        power_loss(&dir, seed);
        let (j, report) = open(&dir, Lsn::ZERO).unwrap();
        assert_eq!(report.mark, MarkState::Read(Lsn::new(1)));
        lost += u32::from(j.last_lsn() == Lsn::new(1));
    }
    assert!(lost > 0, "the second record never got lost");
}

#[test]
fn a_mark_costs_no_sync_until_it_is_asked_for() {
    let dir = SimDir::new();
    let gc = GroupCommit::new(open_sim(&dir, Lsn::ZERO));
    let before = dir.syncs().unwrap();
    for _ in 0..5 {
        gc.append(1, b"x", Durability::LocalDurable).unwrap();
    }
    assert_eq!(dir.syncs().unwrap(), before + 5);
    gc.sync_mark().unwrap();
    gc.sync_mark().unwrap();
    assert_eq!(dir.syncs().unwrap(), before + 6);
}

/// A purge that stops half way never leaves a mark without its records.
#[test]
fn a_purge_removes_the_mark_first() {
    for step in 0..4 {
        let dir = SimDir::new();
        let mut j = open_sim(&dir, Lsn::ZERO);
        append(&mut j, 20, Durability::LocalDurable);
        settle_mark(&mut j);
        dir.fail_dir_op_in(step).unwrap();
        assert!(j.purge_all_segments().is_err());
        let left = dir.list().unwrap();
        if step == 0 {
            assert!(left.contains(&MARK_NAME.to_owned()));
            assert_eq!(left, dir.list().unwrap());
        } else {
            assert!(!left.contains(&MARK_NAME.to_owned()), "step {step}");
        }
        if step > 1 {
            power_loss(&dir, step);
            assert_eq!(dir.durable_bytes(MARK_NAME).unwrap(), None, "step {step}");
        }
    }
}
