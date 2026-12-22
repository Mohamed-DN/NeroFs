// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Append, durability classes, segment roll, replay, retirement, group commit (criteria 2, 3, 6).

use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::Lsn;
use nerofs_core::rand::SeededRng;

use super::{DATASET, kind, open_sim, payload, small};
use crate::group::GroupCommit;
use crate::journal::{Journal, JournalOptions, segment_name};
use crate::sim::{CrashMode, SimDir};

#[test]
fn empty_directory_starts_a_journal() {
    let dir = SimDir::new();
    let (j, report) = Journal::open(dir.clone(), DATASET, small(), Lsn::ZERO).unwrap();
    assert!(report.initialized);
    assert_eq!((j.last_lsn(), j.durable_lsn()), (Lsn::ZERO, Lsn::ZERO));
    assert_eq!(
        dir.durable_bytes(&segment_name(Lsn::new(1)))
            .unwrap()
            .unwrap()
            .len(),
        crate::format::SEGMENT_HEADER_LEN
    );
}

#[test]
fn durable_append_syncs_and_volatile_does_not() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    let base = dir.syncs().unwrap();
    let a = j.append(1, b"v", Durability::Volatile).unwrap();
    assert_eq!((a, j.durable_lsn()), (Lsn::new(1), Lsn::ZERO));
    assert_eq!(dir.syncs().unwrap(), base);
    let b = j.append(1, b"d", Durability::LocalDurable).unwrap();
    assert_eq!((b, j.durable_lsn()), (Lsn::new(2), Lsn::new(2)));
    assert_eq!(dir.syncs().unwrap(), base + 1);
    // the volatile record became durable with the later sync, so it survives power loss
    dir.crash(CrashMode::PowerLoss, &mut SeededRng::new(3))
        .unwrap();
    let j = open_sim(&dir, Lsn::new(2));
    let got: Vec<_> = j
        .replay_all(Lsn::ZERO)
        .unwrap()
        .into_iter()
        .map(|r| r.payload)
        .collect();
    assert_eq!(got, vec![b"v".to_vec(), b"d".to_vec()]);
}

#[test]
fn append_at_writes_only_at_the_next_lsn() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    let v = Durability::Volatile;
    let first = j.next_lsn().unwrap();
    assert_eq!(j.append_at(first, 1, b"a", v).unwrap(), first);
    let gc = GroupCommit::new(j);
    for wrong in [first, Lsn::ZERO, Lsn::new(3)] {
        assert_eq!(
            gc.append_at(wrong, 1, b"x", v).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }
    let next = Lsn::new(2);
    let durable = Durability::LocalDurable;
    assert_eq!(gc.append_at(next, 1, b"b", durable).unwrap(), next);
    let mut j = gc.into_inner().unwrap();
    assert!(j.append_at(next, 1, b"x", v).is_err());
    assert_eq!(j.replay_all(Lsn::ZERO).unwrap().len(), 2);
}

#[test]
fn stronger_classes_are_refused_until_they_exist() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    for d in [Durability::ReplicatedDurable, Durability::RemoteDurable] {
        assert_eq!(
            j.append(1, b"x", d).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
    }
    assert_eq!(j.last_lsn(), Lsn::ZERO, "no LSN consumed");
    assert_eq!(
        j.append(0, b"x", Durability::Volatile).unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
    assert!(
        j.check_failed().is_ok(),
        "argument errors do not fail the journal"
    );
}

#[test]
fn segments_roll_and_replay_returns_everything_in_order() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    for i in 1..=200u64 {
        let lsn = Lsn::new(i);
        assert_eq!(
            j.append(kind(lsn), &payload(lsn), Durability::Volatile)
                .unwrap(),
            lsn
        );
    }
    j.sync().unwrap();
    assert!(j.segment_count() > 10, "{}", j.segment_count());
    let all = j.replay_all(Lsn::ZERO).unwrap();
    assert_eq!(all.len(), 200);
    for (i, r) in all.iter().enumerate() {
        let lsn = Lsn::new(i as u64 + 1);
        assert_eq!((r.lsn, r.kind, &r.payload), (lsn, kind(lsn), &payload(lsn)));
    }
    let tail = j.replay_all(Lsn::new(150)).unwrap();
    assert_eq!(tail.first().map(|r| r.lsn), Some(Lsn::new(150)));
    assert_eq!(tail.len(), 51);
    // reopen sees the same log
    drop(j);
    let j = open_sim(&dir, Lsn::new(200));
    assert_eq!(j.replay_all(Lsn::ZERO).unwrap(), all);
}

#[test]
fn oversized_record_gets_its_own_segment() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    j.append(1, b"a", Durability::Volatile).unwrap();
    j.append(1, &vec![9u8; 5000], Durability::LocalDurable)
        .unwrap();
    j.append(1, b"b", Durability::LocalDurable).unwrap();
    assert_eq!(j.segment_count(), 3);
    assert_eq!(j.replay_all(Lsn::new(2)).unwrap()[0].payload.len(), 5000);
}

#[test]
fn retirement_removes_only_whole_old_segments() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    for i in 1..=100u64 {
        let lsn = Lsn::new(i);
        j.append(kind(lsn), &payload(lsn), Durability::Volatile)
            .unwrap();
    }
    // segment rolls made part of the log durable, but not all of it
    let beyond = Lsn::new(j.durable_lsn().get() + 2);
    assert!(beyond <= Lsn::new(101));
    assert_eq!(
        j.retire_before(beyond).unwrap_err().kind(),
        ErrorKind::InvalidArgument,
        "cannot retire past the durable log"
    );
    j.sync().unwrap();
    let before = j.segment_count();
    let removed = j.retire_before(Lsn::new(50)).unwrap();
    assert!(removed > 0);
    assert_eq!(j.segment_count(), before - removed);
    assert!(j.first_lsn() <= Lsn::new(50), "segment holding 50 kept");
    assert!(j.replay_all(Lsn::new(50)).is_ok());
    assert_eq!(
        j.replay_all(Lsn::new(1)).unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
    // retiring everything keeps the active segment
    j.retire_before(Lsn::new(101)).unwrap();
    assert_eq!(j.segment_count(), 1);
    assert_eq!(
        j.replay_all(j.first_lsn()).unwrap().last().map(|r| r.lsn),
        Some(Lsn::new(100))
    );
    drop(j);
    let j = open_sim(&dir, Lsn::new(100));
    assert_eq!(j.last_lsn(), Lsn::new(100));
}

#[test]
fn group_commit_batches_fsyncs_and_every_ack_is_durable() {
    let dir = SimDir::new();
    let j = open_sim(&dir, Lsn::ZERO);
    let gc = Arc::new(GroupCommit::new(j));
    dir.set_sync_delay(std::time::Duration::from_millis(2))
        .unwrap();
    let base = dir.syncs().unwrap();
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let gc = Arc::clone(&gc);
            std::thread::spawn(move || {
                let mut acks = Vec::new();
                for i in 0..50u8 {
                    acks.push(gc.append(1, &[t, i], Durability::LocalDurable).unwrap());
                }
                acks
            })
        })
        .collect();
    let mut acks: Vec<Lsn> = threads
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    acks.sort();
    assert_eq!(acks.len(), 400);
    acks.dedup();
    assert_eq!(acks.len(), 400, "unique LSNs");
    let syncs = dir.syncs().unwrap() - base;
    // segment rolls add their own fsyncs; batching must still save most of them
    assert!(
        syncs < 200,
        "group commit used {syncs} fsyncs for 400 records"
    );
    // every ack survives power loss
    dir.crash(CrashMode::PowerLoss, &mut SeededRng::new(11))
        .unwrap();
    let j = open_sim(&dir, Lsn::new(400));
    assert_eq!(j.replay_all(Lsn::ZERO).unwrap().len(), 400);
}

#[test]
fn exclusive_access_is_not_starved_by_durable_load() {
    // Re-review finding N2: with_journal gets in between batches under sustained load.
    let dir = SimDir::new();
    let gc = Arc::new(GroupCommit::new(open_sim(&dir, Lsn::ZERO)));
    dir.set_sync_delay(std::time::Duration::from_micros(500))
        .unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writers: Vec<_> = (0..4u8)
        .map(|t| {
            let (gc, stop) = (Arc::clone(&gc), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    gc.append(1, &[t; 16], Durability::LocalDurable).unwrap();
                }
            })
        })
        .collect();
    for _ in 0..20 {
        let durable = gc.with_journal(|j| {
            let d = j.durable_lsn();
            j.retire_before(Lsn::new(d.get().max(1)))?;
            Ok(d)
        });
        assert!(durable.is_ok());
    }
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    for w in writers {
        w.join().unwrap();
    }
}

#[test]
fn group_commit_sync_and_access() {
    let dir = SimDir::new();
    let gc = GroupCommit::new(open_sim(&dir, Lsn::ZERO));
    gc.append(1, b"a", Durability::Volatile).unwrap();
    assert_eq!(gc.sync().unwrap(), Lsn::new(1));
    assert_eq!(
        gc.with_journal(|j| Ok(j.durable_lsn())).unwrap(),
        Lsn::new(1)
    );
    let j = gc.into_inner().unwrap();
    assert_eq!(j.last_lsn(), Lsn::new(1));
}

#[test]
fn tiny_segment_size_is_rejected() {
    let r = Journal::open(
        SimDir::new(),
        DATASET,
        JournalOptions { segment_bytes: 10 },
        Lsn::ZERO,
    );
    assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidArgument);
}

#[test]
fn durable_lsn_is_readable_without_the_lock_and_never_ahead() {
    // R-1.5-15: the VFS applier polls this between batches.
    let dir = SimDir::new();
    let gc = GroupCommit::new(open_sim(&dir, Lsn::ZERO));
    assert_eq!(gc.durable_lsn(), Lsn::ZERO);
    gc.append(1, b"v", Durability::Volatile).unwrap();
    assert_eq!(
        gc.durable_lsn(),
        Lsn::ZERO,
        "a volatile append is not durable"
    );
    gc.append(1, b"d", Durability::LocalDurable).unwrap();
    assert_eq!(gc.durable_lsn(), Lsn::new(2));
    gc.append(1, b"v2", Durability::Volatile).unwrap();
    gc.sync().unwrap();
    assert_eq!(gc.durable_lsn(), Lsn::new(3));
    let inner = gc.with_journal(|j| Ok(j.durable_lsn())).unwrap();
    assert_eq!(gc.durable_lsn(), inner);
}
