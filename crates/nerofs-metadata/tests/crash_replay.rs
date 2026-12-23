// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Crash-replay test of the journal + redb engine protocol (WP-1.3 criterion 4, R-1.3-3,
//! R-1.2-13), with real files and SIGKILL.
//!
//! The child appends durable journal records (record `n` puts key `n % KEYS` = value of `n`),
//! applies each durable batch to the engine with lazy commits, checkpoints now and then and
//! retires the journal below the checkpoint, and prints `ACK <lsn>` after each durable batch. The
//! parent kills it at random moments, then recovers exactly as the server will: open the engine,
//! read the applied LSN `L`, open the journal with `known_durable = L`, replay from `L + 1`, apply,
//! checkpoint. The recovered state must equal the model for the recovered journal end, and that end
//! must cover every acknowledged record.
//!
//! `NEROFS_REPLAY_ITERS` sets the number of kills (default 15), `NEROFS_CREATE_KILLS` that of the test
//! which kills the child while it makes a new engine (default 60).

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "test helpers spawn real child processes and exercise SIGKILL crash replay"
)]

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Lsn};
use nerofs_journal::dir::FsDir;
use nerofs_journal::{Journal, JournalOptions};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::redb_engine;

const DATASET: DatasetId = DatasetId::from_bytes([0x33; 16]);
const KEYS: u64 = 2_000;
const BATCH: u64 = 64;
const CHECKPOINT_EVERY: u64 = 20;
/// Records replayed per lazy commit during recovery (bounds the write overlay).
const REPLAY_CHUNK: u64 = 4096;
const CHILD_ENV: &str = "NEROFS_REPLAY_CHILD_DIR";
const CREATE_ENV: &str = "NEROFS_CREATE_CHILD_DIR";

fn key(n: u64) -> Vec<u8> {
    format!("k{:06}", n % KEYS).into_bytes()
}

fn value(n: u64) -> Vec<u8> {
    let mut v = n.to_be_bytes().to_vec();
    v.resize(48, (n % 251) as u8);
    v
}

fn options() -> JournalOptions {
    JournalOptions {
        segment_bytes: 256 * 1024,
    }
}

/// Opens both stores and brings the engine up to the journal's end (the recovery protocol).
fn recover(
    root: &Path,
) -> (
    nerofs_metadata::batch::BatchEngine<redb_engine::RedbBackend>,
    Journal<FsDir>,
) {
    let engine = redb_engine::open(&root.join("meta")).unwrap();
    let applied = engine.read().unwrap().applied_lsn().unwrap();
    let journal_dir = FsDir::create(root.join("journal")).unwrap();
    let (mut journal, _) = Journal::open(journal_dir, DATASET, options(), applied).unwrap();
    let mut w = engine.write().unwrap();
    let mut pending = 0u64;
    for record in journal.replay(Lsn::new(applied.get() + 1)).unwrap() {
        let r = record.unwrap();
        assert_eq!(
            r.payload,
            value(r.lsn.get()),
            "journal record {} corrupted",
            r.lsn
        );
        w.put(&key(r.lsn.get()), &r.payload).unwrap();
        w.set_applied_lsn(r.lsn).unwrap();
        pending += 1;
        if pending.is_multiple_of(REPLAY_CHUNK) {
            // bound the overlay: commit lazily every chunk, then take a new transaction
            w.commit(Commit::Lazy).unwrap();
            w = engine.write().unwrap();
        }
    }
    w.commit(Commit::Checkpoint).unwrap();
    let checkpoint = engine.read().unwrap().applied_lsn().unwrap();
    journal
        .retire_before(Lsn::new(checkpoint.get() + 1))
        .unwrap();
    (engine, journal)
}

/// The child: append, make durable, apply, checkpoint, forever.
#[test]
fn replay_child() {
    let Some(root) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    let root = Path::new(&root);
    let (engine, mut journal) = recover(root);
    let mut out = std::io::stdout().lock();
    let mut batches = 0u64;
    loop {
        let first = journal.last_lsn().get() + 1;
        for n in first..first + BATCH {
            journal.append(1, &value(n), Durability::Volatile).unwrap();
        }
        let durable = journal.sync().unwrap();
        writeln!(out, "ACK {}", durable.get()).unwrap();
        out.flush().unwrap();
        // Write-ahead rule: only records that are durable in the journal are applied.
        let mut w = engine.write().unwrap();
        for n in first..=durable.get() {
            w.put(&key(n), &value(n)).unwrap();
        }
        w.set_applied_lsn(durable).unwrap();
        batches += 1;
        let checkpoint = batches.is_multiple_of(CHECKPOINT_EVERY);
        w.commit(if checkpoint {
            Commit::Checkpoint
        } else {
            Commit::Lazy
        })
        .unwrap();
        if checkpoint {
            journal.retire_before(Lsn::new(durable.get() + 1)).unwrap();
            writeln!(out, "CKPT {}", durable.get()).unwrap();
            out.flush().unwrap();
        }
    }
}

#[test]
fn sigkill_then_replay_rebuilds_the_exact_state() {
    let iterations: u64 = std::env::var("NEROFS_REPLAY_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(15);
    let tmp = match std::env::var_os("NEROFS_REPLAY_DIR") {
        Some(base) => tempfile::tempdir_in(base).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    std::fs::create_dir_all(tmp.path().join("meta")).unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut acked = 0u64;
    let mut checkpointed = 0u64;
    let mut seed = 0x1234_5678_u64;
    for i in 0..iterations {
        let mut child = Command::new(&exe)
            .args(["replay_child", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, tmp.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let seen = Arc::new(Mutex::new((0u64, 0u64)));
        let reader = {
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    let parse = |p: &str| line.strip_prefix(p).and_then(|n| n.parse::<u64>().ok());
                    let mut s = seen.lock().unwrap();
                    if let Some(n) = parse("ACK ") {
                        s.0 = s.0.max(n);
                    }
                    if let Some(n) = parse("CKPT ") {
                        s.1 = s.1.max(n);
                    }
                }
            })
        };
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        std::thread::sleep(Duration::from_millis(200 + seed % 1500));
        assert!(
            child.try_wait().unwrap().is_none(),
            "iteration {i}: child exited early"
        );
        child.kill().unwrap();
        child.wait().unwrap();
        reader.join().unwrap();
        let (seen_ack, seen_ckpt) = *seen.lock().unwrap();
        acked = acked.max(seen_ack);
        checkpointed = checkpointed.max(seen_ckpt);

        // Crash contract: right after open, before any replay, the engine is at or after the
        // last checkpoint the child reported.
        let first = redb_engine::open(&tmp.path().join("meta")).unwrap();
        let at_open = first.read().unwrap().applied_lsn().unwrap().get();
        assert!(
            at_open >= checkpointed,
            "iteration {i}: engine opened at {at_open}, last checkpoint was {checkpointed}"
        );
        drop(first);

        let (engine, journal) = recover(tmp.path());
        let end = journal.last_lsn().get();
        // recover() ends with a checkpoint at the journal end
        checkpointed = end;
        assert!(
            end >= acked,
            "iteration {i}: acknowledged {acked}, journal ends at {end}"
        );
        let r = engine.read().unwrap();
        assert_eq!(
            r.applied_lsn().unwrap().get(),
            end,
            "iteration {i}: not fully applied"
        );
        for j in 0..KEYS {
            // the last record n <= end with n % KEYS == j, if any
            let want = (end >= j.max(1))
                .then(|| end - ((end - j) % KEYS))
                .filter(|&n| n >= 1)
                .map(value);
            let got = r.get(&key(j)).unwrap();
            assert_eq!(got, want, "iteration {i}: key {j} at journal end {end}");
        }
    }
    assert!(acked > 0, "the child never acknowledged anything");
    println!("crash replay: {iterations} SIGKILLs, last acknowledged LSN {acked}");
}

/// The child of the test below: makes a new engine.
#[test]
fn create_child() {
    if let Some(dir) = std::env::var_os(CREATE_ENV) {
        println!("START");
        std::io::stdout().flush().unwrap();
        drop(redb_engine::open(Path::new(&dir)).unwrap());
        println!("DONE");
    }
}

/// A process killed at any moment of the first open leaves a directory that opens.
#[test]
fn sigkill_while_the_engine_is_created_leaves_a_directory_that_opens() {
    let kills: u64 = std::env::var("NEROFS_CREATE_KILLS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    let tmp = match std::env::var_os("NEROFS_REPLAY_DIR") {
        Some(base) => tempfile::tempdir_in(base).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    let exe = std::env::current_exe().unwrap();
    let run = |i: u64, wait: Option<Duration>| {
        let dir = tmp.path().join(i.to_string());
        std::fs::create_dir(&dir).unwrap();
        let mut child = Command::new(&exe)
            .args(["create_child", "--exact", "--nocapture", "--test-threads=1"])
            .env(CREATE_ENV, &dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok);
        // The harness prints the name of the test on the same line.
        assert!(lines.any(|l| l.ends_with("START")), "run {i}");
        let start = std::time::Instant::now();
        if let Some(wait) = wait {
            std::thread::sleep(wait);
            child.kill().unwrap();
        }
        let done = lines.any(|l| l == "DONE");
        let took = start.elapsed();
        child.wait().unwrap();
        (dir, done, took)
    };
    // Spread the kills over the time that a whole creation takes here. The median, because after one
    // slow sync in the longest run nearly every kill would come too late.
    let mut times: Vec<Duration> = (0..5).map(|i| run(i, None).2).collect();
    times.sort_unstable();
    let whole = times[times.len() / 2];
    let (mut cut, mut half_made) = (0, 0);
    for i in 0..kills {
        let wait = whole.mul_f64(i as f64 / kills as f64);
        let (dir, done, _) = run(5 + i, Some(wait));
        cut += u64::from(!done);
        half_made += u64::from(!done && std::fs::read_dir(&dir).unwrap().next().is_some());
        let engine = redb_engine::open(&dir)
            .map_err(|e| format!("killed after {wait:?} of {whole:?}: {e}"))
            .unwrap();
        assert_eq!(engine.read().unwrap().applied_lsn().unwrap(), Lsn::ZERO);
    }
    println!(
        "creation: {kills} SIGKILLs over {whole:?}, {cut} before the end, {half_made} with a file"
    );
    assert!(half_made > 0, "no kill came while the file was being made");
}
