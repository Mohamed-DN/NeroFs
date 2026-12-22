// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `T-K3` for the journal device alone (WP-2.5b §10.3, `B-P2-06`): the device under a real
//! `FsDir` journal starts failing writes. `tools/crash/power-cut.sh --error-writes journal` sets
//! the device up and runs this test; without its environment the test does nothing.
//!
//! Each run: the first failed sync latches the journal; nothing succeeds afterwards, also once the
//! device works again; after a remount every acknowledged record is present and a scrub is clean.
//! A run in which the kernel reported no injected error does not count and is repeated.

use std::process::Command;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::Lsn;
use nerofs_core::rand::{Rng, SeededRng};

use super::{DATASET, kind, payload};
use crate::dir::FsDir;
use crate::journal::{Journal, JournalOptions};
use crate::scrub::ScrubOutcome;

/// Exit status of the check command when the kernel log shows no injected error.
const NOT_INJECTED: i32 = 3;

/// Runs one helper of the script with the run number; returns its exit status.
fn helper(var: &str, run: u64) -> i32 {
    let cmd = std::env::var(var).unwrap();
    let out = Command::new("sh")
        .arg("-c")
        .arg(&cmd)
        .env("NEROFS_TK3_RUN", run.to_string())
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    assert!(
        code == 0 || (code == NOT_INJECTED && var == "NEROFS_TK3_CHECK_CMD"),
        "{var} failed in run {run} with {code}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    code
}

fn append(j: &mut Journal<FsDir>, class: Durability) -> nerofs_core::Result<Lsn> {
    let lsn = Lsn::new(j.last_lsn().get() + 1);
    j.append(kind(lsn), &payload(lsn), class)
}

fn assert_read_only<T: std::fmt::Debug>(r: nerofs_core::Result<T>, ctx: &str) {
    assert_eq!(r.unwrap_err().kind(), ErrorKind::ReadOnly, "{ctx}");
}

#[test]
fn error_writes_latch_the_journal_and_lose_nothing_acknowledged() {
    let Some(base) = std::env::var_os("NEROFS_VFS_KILL_JOURNAL_DIR") else {
        return;
    };
    if std::env::var_os("NEROFS_TK3_INJECT_CMD").is_none() {
        return;
    }
    let env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
    let runs = env("NEROFS_TK3_RUNS").unwrap_or(100);
    let mut rng = SeededRng::new(env("NEROFS_TK3_SEED").unwrap_or(1));
    let root = std::path::PathBuf::from(base).join("tk3-journal");
    let open = |known: Lsn| {
        let dir = FsDir::create(&root).unwrap();
        let options = JournalOptions {
            segment_bytes: 64 * 1024,
        };
        Journal::open(dir, DATASET, options, known).unwrap().0
    };

    let mut j = open(Lsn::ZERO);
    let mut acked = Lsn::ZERO;
    let (mut counted, mut attempts) = (0u64, 0u64);
    while counted < runs {
        attempts += 1;
        assert!(
            attempts <= runs * 2 + 10,
            "only {counted} of {attempts} runs saw an injected error"
        );
        let ctx = format!("run {attempts}");
        for _ in 0..1 + rng.next_u64().unwrap() % 200 {
            acked = append(&mut j, Durability::LocalDurable).unwrap();
        }
        for _ in 0..rng.next_u64().unwrap() % 20 {
            append(&mut j, Durability::Volatile).unwrap();
        }
        // A volatile append may have rolled, which syncs.
        acked = acked.max(j.durable_lsn());

        helper("NEROFS_TK3_INJECT_CMD", attempts);
        // Half of the runs meet the error in a rotation, the others in a commit.
        let first = if rng.next_u64().unwrap().is_multiple_of(2) {
            append(&mut j, Durability::LocalDurable).map(|_| ())
        } else {
            append(&mut j, Durability::Volatile)
                .and_then(|_| j.rotate())
                .map(|_| ())
        };
        assert_read_only(first, &ctx);
        assert_eq!(j.durable_lsn(), acked, "{ctx}: nothing more was promised");
        let injected = helper("NEROFS_TK3_CHECK_CMD", attempts) == 0;
        assert_read_only(append(&mut j, Durability::Volatile), &ctx);

        helper("NEROFS_TK3_RECOVER_CMD", attempts);
        assert_read_only(append(&mut j, Durability::LocalDurable), &ctx);
        assert_read_only(j.sync(), &ctx);
        assert_read_only(j.rotate(), &ctx);
        assert_read_only(j.retire_before(Lsn::new(1)), &ctx);
        drop(j);

        helper("NEROFS_TK3_REMOUNT_CMD", attempts);
        j = open(acked);
        for r in j.replay(j.first_lsn()).unwrap() {
            let r = r.unwrap();
            assert_eq!(
                (r.kind, r.payload),
                (kind(r.lsn), payload(r.lsn)),
                "{ctx}: record {}",
                r.lsn
            );
        }
        assert!(j.last_lsn() >= acked, "{ctx}");
        assert_eq!(j.scrub().unwrap().outcome(), ScrubOutcome::Clean, "{ctx}");
        acked = j.last_lsn();
        // Keep the log short, as a checkpoint would.
        j.rotate().unwrap();
        j.retire_before(Lsn::new(acked.get() + 1)).unwrap();
        counted += u64::from(injected);
    }
    println!("T-K3 journal: {counted} runs counted of {attempts}, last LSN {acked}");
}
