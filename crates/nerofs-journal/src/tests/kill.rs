// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Real process-kill loop on a real filesystem (criterion 7, ROADMAP A4).
//!
//! The parent starts this test binary again as a child that appends `local-durable` records to an
//! [`FsDir`] journal and prints `ACK <lsn>` after each acknowledgement. The parent kills the child
//! with `SIGKILL` at a random moment (every other time counted from its first acknowledgement, so that a
//! slow machine also kills a child that is writing, not only one that is starting), reopens the journal and checks that every acknowledged
//! record is present with the expected bytes.
//!
//! - `NEROFS_KILL_ITERS`: number of kills (default 20; the lab VM gate uses 10 000).
//! - `NEROFS_KILL_DIR`: parent directory for the journal (default: a temporary directory); the
//!   lab VM uses its dedicated ext4 journal disk.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::Lsn;
use nerofs_core::rand::{Rng, SeededRng};

use super::{DATASET, kind, payload};
use crate::dir::FsDir;
use crate::journal::{Journal, JournalOptions};

const CHILD_ENV: &str = "NEROFS_KILL_CHILD_DIR";

fn options() -> JournalOptions {
    JournalOptions {
        segment_bytes: 64 * 1024,
    }
}

/// The child: append durable records forever. A no-op when run as an ordinary test.
#[test]
fn kill_child() {
    let Some(path) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    let dir = FsDir::new(path).unwrap();
    let (mut j, _) = Journal::open(dir, DATASET, options(), Lsn::ZERO).unwrap();
    let mut out = std::io::stdout().lock();
    loop {
        let next = Lsn::new(j.last_lsn().get() + 1);
        let lsn = j
            .append(kind(next), &payload(next), Durability::LocalDurable)
            .unwrap();
        writeln!(out, "ACK {}", lsn.get()).unwrap();
        out.flush().unwrap();
    }
}

#[test]
fn sigkill_never_loses_acknowledged_records() {
    let iterations: u64 = std::env::var("NEROFS_KILL_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let base = std::env::var_os("NEROFS_KILL_DIR").map(std::path::PathBuf::from);
    let tmp = match &base {
        Some(b) => tempfile::tempdir_in(b).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    let exe = std::env::current_exe().unwrap();
    let mut rng = SeededRng::new(0x5EED);
    let mut acked_max = Lsn::ZERO;
    let mut total_acks = 0u64;
    for i in 0..iterations {
        let mut child = Command::new(&exe)
            .args([
                "tests::kill::kill_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, tmp.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let acks = Arc::new(Mutex::new(Vec::new()));
        let (first, first_ack) = mpsc::channel();
        let reader = {
            let acks = Arc::clone(&acks);
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if let Some(n) = line
                        .strip_prefix("ACK ")
                        .and_then(|n| n.parse::<u64>().ok())
                    {
                        acks.lock().unwrap().push(n);
                        let _ = first.send(());
                    }
                }
            })
        };
        if i % 2 == 0 {
            first_ack
                .recv_timeout(Duration::from_secs(30))
                .expect("the child acknowledges something");
        }
        std::thread::sleep(Duration::from_micros(
            1_000 + rng.next_u64().unwrap() % 60_000,
        ));
        child.kill().unwrap(); // SIGKILL on Unix
        child.wait().unwrap();
        reader.join().unwrap();
        let acks = acks.lock().unwrap().clone();
        total_acks += acks.len() as u64;
        if let Some(&max) = acks.iter().max() {
            acked_max = acked_max.max(Lsn::new(max));
        }

        let dir = FsDir::new(tmp.path()).unwrap();
        let (mut j, _) = Journal::open(dir, DATASET, options(), acked_max)
            .map_err(|e| format!("iteration {i}: {e}"))
            .unwrap();
        assert!(
            j.last_lsn() >= acked_max,
            "iteration {i}: lost acknowledged records"
        );
        for r in j.replay_all(j.first_lsn()).unwrap() {
            assert_eq!(
                (r.kind, &r.payload),
                (kind(r.lsn), &payload(r.lsn)),
                "iteration {i}: record {} differs",
                r.lsn
            );
        }
        // keep the journal small: retire what the "checkpoint" no longer needs
        let keep_from = Lsn::new(j.last_lsn().get().saturating_sub(2_000).max(1));
        j.retire_before(keep_from).unwrap();
    }
    assert!(total_acks > 0, "the child never acknowledged anything");
    println!("kill loop: {iterations} SIGKILLs, {total_acks} acknowledgements, last {acked_max}");
}
