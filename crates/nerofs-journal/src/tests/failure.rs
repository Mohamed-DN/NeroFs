// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Sticky failure (criterion 4, ROADMAP A5, INV-2).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::Lsn;
use nerofs_core::rand::SeededRng;

use super::open_sim;
use crate::group::GroupCommit;
use crate::journal::Journal;
use crate::sim::{CrashMode, SimDir};

fn assert_read_only<T: std::fmt::Debug>(r: nerofs_core::Result<T>) {
    assert_eq!(r.unwrap_err().kind(), ErrorKind::ReadOnly);
}

fn everything_fails_after(j: &mut Journal<SimDir>) {
    assert_read_only(j.append(1, b"x", Durability::LocalDurable));
    assert_read_only(j.append(1, b"x", Durability::Volatile));
    assert_read_only(j.sync());
    assert_read_only(j.retire_before(Lsn::new(1)));
}

#[test]
fn failed_fsync_is_sticky_and_acked_records_survive() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    for _ in 0..3 {
        j.append(1, b"ok", Durability::LocalDurable).unwrap();
    }
    dir.fail_sync_in(0).unwrap();
    assert_read_only(j.append(1, b"lost", Durability::LocalDurable));
    everything_fails_after(&mut j);
    assert_eq!(j.durable_lsn(), Lsn::new(3));
    dir.crash(CrashMode::PowerLoss, &mut SeededRng::new(5))
        .unwrap();
    let j = open_sim(&dir, Lsn::new(3));
    let got = j.replay_all(Lsn::ZERO).unwrap();
    assert_eq!(got.iter().filter(|r| r.payload == b"ok").count(), 3);
    assert!(
        j.check_failed().is_ok(),
        "reopening (recovery) clears the failure"
    );
}

#[test]
fn failed_write_is_sticky() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    j.append(1, b"ok", Durability::LocalDurable).unwrap();
    dir.fail_write_in(0).unwrap();
    assert_read_only(j.append(1, b"partial", Durability::Volatile));
    everything_fails_after(&mut j);
    // the half-written record is a torn tail for recovery
    dir.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
        .unwrap();
    let (j, report) = Journal::open(dir, super::DATASET, super::small(), Lsn::new(1)).unwrap();
    assert_eq!(j.last_lsn(), Lsn::new(1));
    assert!(report.truncated_bytes > 0);
}

#[test]
fn failed_segment_creation_is_sticky() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    j.append(1, &[0u8; 900], Durability::LocalDurable).unwrap();
    dir.fail_dir_op_in(0).unwrap();
    assert_read_only(j.append(1, &[0u8; 900], Durability::LocalDurable));
    everything_fails_after(&mut j);
}

#[test]
fn restart_after_failed_fsync_rewrites_what_it_keeps() {
    // G2 finding F1: after an fsync error the page cache still shows the records but will never
    // write them back. Recovery must rewrite what it keeps, or a later power loss loses records
    // it acknowledged after the restart.
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    j.append(1, b"one", Durability::LocalDurable).unwrap();
    j.append(1, b"two", Durability::Volatile).unwrap();
    dir.fail_sync_in(0).unwrap();
    assert_read_only(j.sync());
    dir.crash(CrashMode::ProcessKill, &mut SeededRng::new(1))
        .unwrap();
    let mut j = open_sim(&dir, Lsn::new(1));
    assert_eq!(j.last_lsn(), Lsn::new(2), "recovery sees the cached record");
    j.append(1, b"three", Durability::LocalDurable).unwrap();
    for seed in 0..20 {
        let d = dir.clone();
        d.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
            .unwrap();
        let j = open_sim(&d, Lsn::new(3));
        let got: Vec<Vec<u8>> = j
            .replay_all(Lsn::ZERO)
            .unwrap()
            .into_iter()
            .map(|r| r.payload)
            .collect();
        assert_eq!(
            got,
            vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()],
            "seed {seed}"
        );
    }
}

#[test]
fn group_commit_survives_crashes_with_faults_and_rolls() {
    // G2 finding F8: crash coverage for the concurrent path, with segment rolls.
    for seed in 0..40u64 {
        let dir = SimDir::new();
        dir.set_sync_delay(std::time::Duration::from_micros(100))
            .unwrap();
        let gc = Arc::new(GroupCommit::new(open_sim(&dir, Lsn::ZERO)));
        match seed % 4 {
            0 => dir.fail_sync_in(2 + seed % 7).unwrap(),
            1 => dir.fail_write_in(20 + seed % 30).unwrap(),
            2 => dir.fail_dir_op_in(1 + seed % 3).unwrap(),
            _ => {}
        }
        let threads: Vec<_> = (0..4u8)
            .map(|t| {
                let gc = Arc::clone(&gc);
                std::thread::spawn(move || {
                    let mut acked = Vec::new();
                    for i in 0..60u8 {
                        let body = [t, i, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE];
                        if let Ok(lsn) = gc.append(1, &body, Durability::LocalDurable) {
                            acked.push((lsn, body));
                        }
                    }
                    acked
                })
            })
            .collect();
        let acked: Vec<(Lsn, [u8; 8])> = threads
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        let max = acked.iter().map(|(l, _)| *l).max().unwrap_or(Lsn::ZERO);
        let mut rng = SeededRng::new(seed);
        if seed % 2 == 0 {
            dir.crash(CrashMode::ProcessKill, &mut rng).unwrap();
        }
        dir.crash(CrashMode::PowerLoss, &mut rng).unwrap();
        let j = open_sim(&dir, max);
        let present: std::collections::BTreeMap<Lsn, Vec<u8>> = j
            .replay_all(Lsn::ZERO)
            .unwrap()
            .into_iter()
            .map(|r| (r.lsn, r.payload))
            .collect();
        for (lsn, body) in acked {
            assert_eq!(
                present.get(&lsn).map(Vec::as_slice),
                Some(&body[..]),
                "seed {seed}: {lsn}"
            );
        }
    }
}

#[test]
fn failed_directory_fsync_during_retirement_is_sticky() {
    // G2 finding F4.
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    for _ in 0..60 {
        j.append(1, &[0u8; 200], Durability::Volatile).unwrap();
    }
    j.sync().unwrap();
    dir.fail_dir_op_in(1).unwrap(); // the remove succeeds, its directory fsync fails
    assert_read_only(j.retire_before(Lsn::new(40)));
    everything_fails_after(&mut j);
}

#[test]
fn failed_retirement_never_leaves_an_lsn_gap() {
    // Regression for a G4 finding: a failed removal must not drop the segment from the list, or
    // the next retirement removes a newer segment and leaves a gap behind the old one.
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    for _ in 1..=120u64 {
        j.append(1, &[0u8; 200], Durability::Volatile).unwrap();
    }
    j.sync().unwrap();
    let segments = j.segment_count();
    dir.fail_dir_op_in(0).unwrap();
    assert!(j.retire_before(Lsn::new(60)).is_err());
    assert_eq!(
        j.segment_count(),
        segments,
        "nothing removed after the failure"
    );
    j.retire_before(Lsn::new(60)).unwrap();
    drop(j);
    let j = open_sim(&dir, Lsn::new(120));
    assert_eq!(
        j.replay_all(j.first_lsn()).unwrap().last().map(|r| r.lsn),
        Some(Lsn::new(120))
    );
}

#[test]
fn concurrent_waiters_never_see_success_after_a_failed_fsync() {
    for seed in 0..20u64 {
        let dir = SimDir::new();
        dir.set_sync_delay(std::time::Duration::from_micros(300))
            .unwrap();
        let gc = Arc::new(GroupCommit::new(open_sim(&dir, Lsn::ZERO)));
        dir.fail_sync_in(3 + seed % 5).unwrap();
        let failed = Arc::new(AtomicBool::new(false));
        let threads: Vec<_> = (0..6u8)
            .map(|t| {
                let gc = Arc::clone(&gc);
                let failed = Arc::clone(&failed);
                std::thread::spawn(move || {
                    let mut acked = Vec::new();
                    for i in 0..40u8 {
                        let seen_failure_before = failed.load(Ordering::SeqCst);
                        match gc.append(1, &[t, i], Durability::LocalDurable) {
                            Ok(lsn) => {
                                assert!(
                                    !seen_failure_before,
                                    "success after a failure was observed"
                                );
                                acked.push(lsn);
                            }
                            Err(e) => {
                                assert_eq!(e.kind(), ErrorKind::ReadOnly, "{e}");
                                failed.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                    acked
                })
            })
            .collect();
        let acked: Vec<Lsn> = threads
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        assert!(
            failed.load(Ordering::SeqCst),
            "seed {seed}: the injected failure was hit"
        );
        assert_read_only(gc.sync());
        let max = acked.iter().copied().max().unwrap_or(Lsn::ZERO);
        dir.crash(CrashMode::PowerLoss, &mut SeededRng::new(seed))
            .unwrap();
        let j = open_sim(&dir, max);
        let present: std::collections::BTreeSet<Lsn> = j
            .replay_all(Lsn::ZERO)
            .unwrap()
            .iter()
            .map(|r| r.lsn)
            .collect();
        for lsn in acked {
            assert!(
                present.contains(&lsn),
                "seed {seed}: acknowledged {lsn} lost"
            );
        }
    }
}

/// Runs `f` on a thread and waits at most `secs`; a hang fails the test instead of the run.
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(secs))
        .expect("a waiter hung instead of getting ReadOnly")
}

#[test]
#[allow(clippy::panic, reason = "the test injects a panicking closure")]
fn panic_in_with_journal_wakes_a_queued_waiter() {
    // CJ-2 / R-1.8-7: a leader is fsyncing, appenders queue behind it, then a checkpoint-like
    // `with_journal` queues too, and its closure panics. The appenders went back to sleep because
    // the exclusive caller was waiting; every one must get ReadOnly instead of sleeping forever.
    // The leader's sync is held at a gate until everyone is queued, so no timing margin matters.
    let dir = SimDir::new();
    dir.hold_syncs().unwrap();
    let gc = Arc::new(GroupCommit::new(open_sim(&dir, Lsn::ZERO)));
    let leader = {
        let gc = Arc::clone(&gc);
        std::thread::spawn(move || gc.append(1, b"leader", Durability::LocalDurable))
    };
    wait_until(|| dir.syncs_started() >= 1);
    let waiters: Vec<_> = (0..4u8)
        .map(|i| {
            let gc = Arc::clone(&gc);
            let t = std::thread::spawn(move || gc.append(1, &[i], Durability::LocalDurable));
            // Time for the thread to reach its wait on the condvar (microseconds in practice).
            std::thread::sleep(std::time::Duration::from_millis(300));
            t
        })
        .collect();
    let exclusive = {
        let gc = Arc::clone(&gc);
        std::thread::spawn(move || {
            let _ = gc.with_journal(|_| -> nerofs_core::Result<()> {
                panic!("closure panics");
            });
        })
    };
    wait_until(|| gc.exclusive_waiting() == 1);
    dir.release_syncs().unwrap();
    assert!(
        leader.join().unwrap().is_ok(),
        "the leader's own fsync finished"
    );
    assert!(
        exclusive.join().is_err(),
        "the panic propagates to its caller"
    );
    for w in waiters {
        assert_read_only(within(10, move || w.join().unwrap()));
    }
    assert_read_only(within(10, move || {
        gc.append(1, b"x", Durability::LocalDurable)
    }));
}

#[test]
fn panic_in_the_leader_fsync_fails_the_journal_and_wakes_waiters() {
    // CJ-2 / R-1.8-7: the leader's fsync panics outside the lock; `syncing` must not stay set.
    let dir = SimDir::new();
    dir.hold_syncs().unwrap();
    let gc = Arc::new(GroupCommit::new(open_sim(&dir, Lsn::ZERO)));
    dir.panic_sync_in(0).unwrap();
    let leader = {
        let gc = Arc::clone(&gc);
        std::thread::spawn(move || gc.append(1, b"leader", Durability::LocalDurable))
    };
    wait_until(|| dir.syncs_started() >= 1);
    let waiter = {
        let gc = Arc::clone(&gc);
        std::thread::spawn(move || gc.append(1, b"waiter", Durability::LocalDurable))
    };
    std::thread::sleep(std::time::Duration::from_millis(300));
    dir.release_syncs().unwrap();
    assert!(leader.join().is_err(), "the leader's panic propagates");
    assert_read_only(within(10, move || waiter.join().unwrap()));
    assert_read_only(within(10, {
        let gc = Arc::clone(&gc);
        move || gc.sync()
    }));
    assert_read_only(within(10, move || gc.with_journal(|j| j.sync())));
}

/// Polls `cond` for up to 20 s; a condition that never comes true fails the test.
fn wait_until(cond: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !cond() {
        assert!(
            std::time::Instant::now() < deadline,
            "condition not reached in 20 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}
