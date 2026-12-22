// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `SIGKILL` during garbage collection on real files (`T-C2`): encrypted `ObjectData`,
//! `RedbEngine`, `FsDir`, `FsPackBackend`, compaction and sweep.
//!
//! The child rewrites files, which leaves dead chunks behind, and runs one GC pass after another.
//! It reports on stdout what it is about to do and what is done: `PUT <file> <version>` and
//! `ACK <file> <version>` around each durable write, `GC` and `END <micros> <compacted> <swept>`
//! around each pass. The parent waits for a `GC` line, kills the child at a random moment of the
//! usual pass length, and calls it a kill inside GC only if no `END` followed. After **every** kill
//! it reopens the dataset and compares every file with the last acknowledged version (or, for the
//! write that was in flight, the one after it). A child that fails by itself fails the test, with
//! its stderr.
//!
//! `gc_sigkill_smoke` runs a few kills in every `cargo test`. The campaign takes its number of
//! kills **inside GC** from `NEROFS_GC_SIGKILL_CYCLES` (default 1,000) and its directory from
//! `NEROFS_GC_SIGKILL_BASE` (default: the system temporary directory):
//! ```bash
//! cargo test --release -p nerofs-vfs --test gc_sigkill --locked -- \
//!   --ignored --nocapture --exact gc_sigkill_1000_cycles_on_ext4
//! ```

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "integration test drives real ext4 files and SIGKILL child processes"
)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::SystemClock;
use nerofs_journal::JournalOptions;
use nerofs_journal::dir::FsDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::tier::{FsPackBackend, LocalTier};
use nerofs_vfs::crypto::DatasetCrypto;
use nerofs_vfs::data_object::ObjectData;
use nerofs_vfs::vfs::{Vfs, VfsOptions};

const DS: DatasetId = DatasetId::from_bytes([0x22; 16]);
const DOM: DomainId = DomainId::from_bytes([0x33; 16]);
const ROOT: InodeId = InodeId::ROOT;

/// The same keys on every open; `session` seeds the nonces, which must never repeat.
fn crypto(session: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(0x22B0_0001);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DS,
            DOM,
            &dk,
            &domk,
            Box::new(SeededRng::new(0x22B0_0002_0000_0000 | session)),
        )
        .unwrap(),
    )
}

type RealVfs = Vfs<BatchEngine<RedbBackend>, FsDir, ObjectData<FsPackBackend>>;

fn open_real(root: &Path, session: u64) -> RealVfs {
    let jdir = root.join("journal");
    let mdir = root.join("meta");
    let pdir = root.join("packs");
    fs::create_dir_all(&jdir).unwrap();
    fs::create_dir_all(&mdir).unwrap();
    fs::create_dir_all(&pdir).unwrap();

    let engine = Arc::new(redb_engine::open(&mdir).unwrap());
    let dir = FsDir::create(jdir).unwrap();
    let backend = FsPackBackend::open(pdir).unwrap();
    let tier = LocalTier::open(backend, DS, 64 << 20, 64 << 10).unwrap();
    let c = crypto(session);
    let data = Arc::new(ObjectData::new(
        tier,
        DS,
        Some(Arc::clone(&c)),
        ChunkPolicy::TestSmallFastCdc,
        16 << 20,
    ));
    let opts = VfsOptions {
        journal: JournalOptions {
            segment_bytes: 32 << 10,
        },
        crypto: Some(c),
        ..VfsOptions::default()
    };
    Vfs::open(engine, dir, data, DS, Arc::new(SystemClock::new()), opts).unwrap()
}

const FILES: u64 = 24;
const DIR_ENV: &str = "NEROFS_GC_SIGKILL_DIR";
const CYCLE_ENV: &str = "NEROFS_GC_SIGKILL_CYCLE";
/// Last acknowledged version of every file, as the child starts.
const VERSIONS_ENV: &str = "NEROFS_GC_SIGKILL_VERSIONS";

/// Content of `file` at `version`: pseudo-random, so nothing deduplicates, and of one size per file,
/// so a rewrite replaces all of it.
fn content(file: u64, version: u64) -> Vec<u8> {
    let len = 600 + usize::try_from(file * 677 % 13_000).unwrap();
    let mut out = vec![0u8; len];
    SeededRng::new(file << 40 | version)
        .fill_bytes(&mut out)
        .unwrap();
    out
}

fn name(file: u64) -> Vec<u8> {
    format!("file-{file}").into_bytes()
}

fn put(vfs: &RealVfs, file: u64, version: u64) {
    let p = Principal::root();
    let ino = vfs.lookup(&p, ROOT, &name(file)).unwrap().ino;
    let bytes = content(file, version);
    vfs.write(&p, ino, 0, &bytes, Durability::LocalDurable)
        .unwrap();
}

fn read_all(vfs: &RealVfs, file: u64) -> Vec<u8> {
    let p = Principal::root();
    let ino = vfs.lookup(&p, ROOT, &name(file)).unwrap().ino;
    let mut out = Vec::new();
    loop {
        let b = vfs.read(&p, ino, out.len() as u64, 64 << 10).unwrap();
        if b.is_empty() {
            return out;
        }
        out.extend_from_slice(&b);
    }
}

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").unwrap();
    out.flush().unwrap();
}

/// The child: rewrite three files, collect, forever. Does nothing in a normal test run.
#[test]
fn gc_sigkill_child_worker() {
    let Ok(dir) = std::env::var(DIR_ENV) else {
        return;
    };
    let cycle: u64 = std::env::var(CYCLE_ENV).unwrap().parse().unwrap();
    let mut versions: Vec<u64> = std::env::var(VERSIONS_ENV)
        .unwrap()
        .split(',')
        .map(|v| v.parse().unwrap())
        .collect();
    let mut rng = SeededRng::new(0x6C1D ^ cycle);
    let vfs = open_real(Path::new(&dir), 2 * cycle + 1);
    loop {
        for _ in 0..3 {
            let file = rng.next_u64().unwrap() % FILES;
            let slot = &mut versions[usize::try_from(file).unwrap()];
            *slot += 1;
            say(&format!("PUT {file} {slot}"));
            put(&vfs, file, *slot);
            say(&format!("ACK {file} {slot}"));
        }
        say("GC");
        let start = Instant::now();
        let r = vfs
            .run_gc(&GcPolicy {
                grace_period: Duration::ZERO,
                compaction_dead_ratio_pct: 50,
                max_orphan_reclaim_per_pass: 64,
            })
            .unwrap();
        say(&format!(
            "END {} {} {}",
            start.elapsed().as_micros(),
            r.compacted_packs_created,
            r.local_packs_swept
        ));
    }
}

#[derive(Debug)]
enum Said {
    Put(u64, u64),
    Ack(u64, u64),
    Gc,
    End {
        micros: u64,
        compacted: u64,
        swept: u64,
    },
}

/// Parses one line; the test harness may print its own text before the child's first one.
fn parse(line: &str) -> Option<Said> {
    let at = ["PUT ", "ACK ", "END "]
        .iter()
        .find_map(|k| line.find(k))
        .or_else(|| line.ends_with("GC").then(|| line.len() - 2))?;
    let mut words = line[at..].split(' ');
    let kind = words.next()?;
    let mut num = || words.next()?.parse::<u64>().ok();
    match kind {
        "PUT" => Some(Said::Put(num()?, num()?)),
        "ACK" => Some(Said::Ack(num()?, num()?)),
        "GC" => Some(Said::Gc),
        "END" => Some(Said::End {
            micros: num()?,
            compacted: num()?,
            swept: num()?,
        }),
        _ => None,
    }
}

/// Kills children until `wanted` kills have landed inside `run_gc`. With `quotas`, accounting is on and
/// after every kill the counters equal a recount (`WP-2.5a`).
fn campaign(wanted: u64, quotas: bool) {
    let base = std::env::var_os("NEROFS_GC_SIGKILL_BASE");
    let tmp = match &base {
        Some(b) => tempfile::tempdir_in(b).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    let root = tmp.path().join("dataset");
    let stderr_path = tmp.path().join("child-stderr");

    let mut versions = vec![0u64; usize::try_from(FILES).unwrap()];
    let vfs = open_real(&root, 0);
    if quotas {
        vfs.set_quota_accounting(true).unwrap();
    }
    for file in 0..FILES {
        vfs.create(&Principal::root(), ROOT, &name(file), 0o644)
            .unwrap();
        put(&vfs, file, 0);
    }
    vfs.close().unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut rng = SeededRng::new(0x5163_1711);
    let (mut inside, mut outside, mut acks) = (0u64, 0u64, 0u64);
    let (mut passes, mut compacted, mut swept) = (0u64, 0u64, 0u64);
    let mut usual_micros = 2_000u64;
    let mut cycle = 0u64;
    while inside < wanted {
        cycle += 1;
        assert!(
            cycle <= wanted * 4 + 20,
            "only {inside} of {cycle} kills landed inside GC"
        );
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                "gc_sigkill_child_worker",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(DIR_ENV, &root)
            .env(CYCLE_ENV, cycle.to_string())
            .env(
                VERSIONS_ENV,
                versions
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
            .stdout(Stdio::piped())
            .stderr(fs::File::create(&stderr_path).unwrap())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(said) = parse(&line)
                    && tx.send(said).is_err()
                {
                    break;
                }
            }
        });

        // Let some passes finish, then kill at a random moment of the next one.
        let let_finish = rng.next_u64().unwrap() % 4;
        let mut said = Vec::new();
        let mut started = 0;
        while started <= let_finish {
            match rx.recv_timeout(Duration::from_secs(60)) {
                Ok(s) => {
                    if matches!(s, Said::Gc) {
                        started += 1;
                    }
                    if let Said::End { micros, .. } = s {
                        usual_micros = (usual_micros * 7 + micros) / 8;
                    }
                    said.push(s);
                }
                Err(e) => {
                    let _ = child.kill();
                    let status = child.wait().unwrap();
                    panic!(
                        "cycle {cycle}: the child stopped reporting ({e}), {status}:\n{}",
                        fs::read_to_string(&stderr_path).unwrap()
                    );
                }
            }
        }
        std::thread::sleep(Duration::from_micros(
            rng.next_u64().unwrap() % usual_micros.max(1),
        ));
        child.kill().unwrap();
        let status = child.wait().unwrap();
        reader.join().unwrap();
        said.extend(rx.try_iter());
        assert_eq!(
            status.signal(),
            Some(9),
            "cycle {cycle}: the child ended by itself ({status}):\n{}",
            fs::read_to_string(&stderr_path).unwrap()
        );
        if matches!(said.last(), Some(Said::Gc)) {
            inside += 1;
        } else {
            outside += 1;
        }

        let mut in_flight = None;
        for s in said {
            match s {
                Said::Put(file, version) => in_flight = Some((file, version)),
                Said::Ack(file, version) => {
                    versions[usize::try_from(file).unwrap()] = version;
                    in_flight = None;
                    acks += 1;
                }
                Said::Gc => passes += 1,
                Said::End {
                    compacted: c,
                    swept: s,
                    ..
                } => {
                    compacted += c;
                    swept += s;
                }
            }
        }

        let vfs = open_real(&root, 2 * cycle);
        for file in 0..FILES {
            let slot = &mut versions[usize::try_from(file).unwrap()];
            let got = read_all(&vfs, file);
            if got == content(file, *slot) {
                continue;
            }
            // Only the unacknowledged write may differ, and only by being complete.
            assert!(
                in_flight == Some((file, *slot + 1)) && got == content(file, *slot + 1),
                "cycle {cycle}: file {file} is not at its acknowledged version {slot}"
            );
            *slot += 1;
        }
        assert_eq!(vfs.quota_accounting(), quotas, "cycle {cycle}");
        if quotas {
            assert_eq!(vfs.verify_quotas().unwrap(), [], "cycle {cycle}");
        }
        vfs.close().unwrap();
    }
    assert!(
        compacted > 0 && swept > 0,
        "GC had nothing to do: {compacted} compactions, {swept} packs swept"
    );
    println!(
        "T-C2 PASS: {inside} SIGKILLs inside run_gc ({outside} more outside), all {FILES} files \
         verified after each, quotas {quotas}; children: {acks} acknowledged writes, {passes} GC passes started, \
         {compacted} compactions, {swept} packs swept"
    );
}

#[test]
fn gc_sigkill_smoke() {
    campaign(10, false);
}

#[test]
fn quota_gc_sigkill_smoke() {
    campaign(10, true);
}

#[test]
#[ignore = "SIGKILL campaign (1,000 kills inside GC); nightly CI and the lab VM's ext4 disks"]
fn gc_sigkill_1000_cycles_on_ext4() {
    campaign(cycles(), false);
}

/// The same with quota accounting on.
#[test]
#[ignore = "SIGKILL campaign (1,000 kills inside GC); nightly CI and the lab VM's ext4 disks"]
fn quota_gc_sigkill_1000_cycles_on_ext4() {
    campaign(cycles(), true);
}

fn cycles() -> u64 {
    std::env::var("NEROFS_GC_SIGKILL_CYCLES")
        .map_or(1000, |s| s.parse().expect("NEROFS_GC_SIGKILL_CYCLES"))
}
