// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! G4 crash injection (criterion 7, ROADMAP A4): random workloads with injected faults, simulated
//! power loss or process kill at random points, crashes during recovery, and after every recovery:
//!
//! 1. every record acknowledged as `local-durable` is present with identical bytes;
//! 2. the recovered log is an exact prefix of what was written (no gap, no partial or foreign
//!    record), so no partially applied record is ever visible.
//!
//! Crash points: `NEROFS_CRASH_POINTS` (default 10 000).

use std::collections::BTreeMap;

use nerofs_core::durability::Durability;
use nerofs_core::id::Lsn;
use nerofs_core::rand::{Rng, SeededRng};

use super::{DATASET, kind, payload};
use crate::journal::{Journal, JournalOptions};
use crate::sim::{CrashMode, SimDir};

const BIG_KIND: u16 = 9;
const BIG_LEN: usize = 1500;

fn below(rng: &mut SeededRng, n: u64) -> u64 {
    rng.next_u64().unwrap() % n.max(1)
}

#[derive(Default)]
struct Model {
    /// Highest LSN appended; every record up to it is in `contents`.
    written: Lsn,
    /// Highest LSN acknowledged as durable.
    acked: Lsn,
    /// Lowest LSN that must stay replayable (the last retirement point).
    checkpoint: Lsn,
    /// Incarnation counter, mixed into every payload: a record left over from an earlier
    /// incarnation with the same LSN is then told apart from the new one (G2 finding F8).
    epoch: u8,
    /// Exact kind and payload written at each LSN by the current history.
    contents: BTreeMap<u64, (u16, Vec<u8>)>,
}

impl Model {
    fn make(&self, lsn: Lsn, big: bool) -> (u16, Vec<u8>) {
        if big {
            (BIG_KIND, vec![0xA5 ^ self.epoch; BIG_LEN])
        } else {
            let mut p = payload(lsn);
            p.push(self.epoch);
            (kind(lsn), p)
        }
    }
}

fn inject_fault(dir: &SimDir, rng: &mut SeededRng) {
    let n = below(rng, 3);
    match below(rng, 3) {
        0 => dir.fail_sync_in(n).unwrap(),
        1 => dir.fail_write_in(n).unwrap(),
        _ => dir.fail_dir_op_in(n).unwrap(),
    }
}

fn workload(j: &mut Journal<SimDir>, dir: &SimDir, m: &mut Model, rng: &mut SeededRng) {
    for _ in 0..1 + below(rng, 60) {
        // Now and then a fault; after it the journal stays read-only until the crash.
        if below(rng, 40) == 0 {
            inject_fault(dir, rng);
        }
        let next = Lsn::new(m.written.get() + 1);
        match below(rng, 10) {
            0..=7 => {
                let durable = below(rng, 8) >= 5;
                let big = !durable && below(rng, 6) == 0;
                let (k, body) = m.make(next, big);
                let class = if durable {
                    Durability::LocalDurable
                } else {
                    Durability::Volatile
                };
                if let Ok(got) = j.append(k, &body, class) {
                    assert_eq!(got, next);
                    if durable {
                        m.acked = next;
                    }
                }
                // A record is "written" once its bytes reached the file, even if the call failed
                // afterwards (for example the fsync); it may or may not survive a crash, but it is
                // never acknowledged.
                if j.last_lsn() == next {
                    m.written = next;
                    m.contents.insert(next.get(), (k, body));
                }
            }
            8 => {
                // Sometimes the journal is quiet long enough for the mark to be synced.
                if below(rng, 2) == 0
                    && let Ok(Some((lsn, handle))) = j.begin_mark_sync()
                {
                    let _ = j.finish_mark_sync(lsn, handle.sync_data());
                }
                if let Ok(d) = j.sync() {
                    assert_eq!(d, m.written);
                    m.acked = d;
                }
            }
            _ => {
                if m.acked > Lsn::ZERO {
                    let cp = Lsn::new(1 + below(rng, m.acked.get()));
                    if j.retire_before(cp).is_ok() && cp > m.checkpoint {
                        m.checkpoint = cp;
                    }
                }
            }
        }
    }
}

fn reopen(dir: &SimDir, m: &Model, rng: &mut SeededRng, ctx: &str) -> Journal<SimDir> {
    let options = JournalOptions {
        segment_bytes: 512 + below(rng, 3000),
    };
    loop {
        // Sometimes a fault hits recovery itself, followed by another crash.
        let faulty = below(rng, 4) == 0;
        if faulty {
            inject_fault(dir, rng);
        }
        // The caller knows what it applied, not all that was acknowledged; the durable mark, which
        // may be behind, must never claim more than what the crash left.
        let retired = m.checkpoint.get().saturating_sub(1);
        let applied = Lsn::new(retired + below(rng, m.acked.get() + 1 - retired));
        match Journal::open(dir.clone(), DATASET, options, applied) {
            Ok((j, _)) => return j,
            Err(e) => {
                assert!(faulty, "{ctx}: recovery failed without a fault: {e}");
                dir.crash(CrashMode::PowerLoss, rng).unwrap();
            }
        }
    }
}

fn check(j: &Journal<SimDir>, m: &mut Model, ctx: &str) {
    let last = j.last_lsn();
    assert!(
        last >= m.acked,
        "{ctx}: acknowledged {} but the log ends at {last}",
        m.acked
    );
    assert!(
        last <= m.written,
        "{ctx}: the log ends at {last}, only {} written",
        m.written
    );
    let from = m.checkpoint.max(j.first_lsn()).max(Lsn::new(1));
    let records = j.replay_all(from).unwrap();
    let mut next = from;
    for r in &records {
        assert_eq!(r.lsn, next, "{ctx}: gap or reorder");
        let want = m.contents.get(&r.lsn.get());
        assert_eq!(
            Some((r.kind, &r.payload)),
            want.map(|(k, p)| (*k, p)),
            "{ctx}: record {} differs from what this history wrote",
            r.lsn
        );
        next = Lsn::new(next.get() + 1);
    }
    assert_eq!(
        next.get() - 1,
        last.get().max(from.get() - 1),
        "{ctx}: replay end"
    );
    // Records past the recovered end are gone; new appends reuse their LSNs. Recovery made the
    // rest durable (rewrite, fsync, directory fsync), which later crashes check.
    m.contents.retain(|&l, _| l <= last.get());
    m.written = last;
    m.acked = last;
    m.epoch = m.epoch.wrapping_add(1);
}

#[test]
fn crash_points_never_lose_acknowledged_records() {
    let points: u64 = std::env::var("NEROFS_CRASH_POINTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    let per_seed = 10;
    let mut crashes = 0u64;
    let mut lost_tails = 0u64;
    for seed in 0..points.div_ceil(per_seed) {
        let mut rng = SeededRng::new(seed);
        let dir = SimDir::new();
        let mut m = Model::default();
        let mut j = reopen(&dir, &m, &mut rng, &format!("seed {seed} start"));
        for cycle in 0..per_seed {
            let ctx = format!("seed {seed} cycle {cycle}");
            workload(&mut j, &dir, &mut m, &mut rng);
            // A third of the crashes are process kills (page cache survives, possibly with
            // pages whose writeback failed); some of those are followed by a power loss before
            // the restart.
            if below(&mut rng, 3) == 0 {
                dir.crash(CrashMode::ProcessKill, &mut rng).unwrap();
                if below(&mut rng, 3) == 0 {
                    dir.crash(CrashMode::PowerLoss, &mut rng).unwrap();
                }
            } else {
                dir.crash(CrashMode::PowerLoss, &mut rng).unwrap();
            }
            crashes += 1;
            let before = m.written;
            j = reopen(&dir, &m, &mut rng, &ctx);
            if j.last_lsn() < before {
                lost_tails += 1;
            }
            check(&j, &mut m, &ctx);
        }
    }
    assert!(crashes >= points, "{crashes} crash points");
    // The model must really lose unsynced tails, or the test would prove nothing.
    assert!(
        lost_tails > crashes / 20,
        "only {lost_tails} of {crashes} crashes lost a tail"
    );
    println!("G4 crash injection: {crashes} crash points, {lost_tails} lost an unsynced tail");
}
