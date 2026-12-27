// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Phase 2 baseline benchmark driver (WP-2.6, thresholds T-B1 to T-B5): calls the VFS API in
//! process on the real stack (file journal, redb, Native File Mode or the object plane) and prints
//! one CSV row per measurement. Not shipped; run through `tools/bench/phase2.py`, which records
//! the environment, schedules the jobs inside a lab window and keeps the raw rows.
//!
//! ```text
//! vfs_bench header
//! vfs_bench <job> --store native|object-plain|object-enc --journal DIR --meta DIR --data DIR
//!           [--run N] [--threads 1,8,32] [--secs N] [--files N] [--dirs N] [--size-mib N]
//!           [--max-ops N] [--pool N] [--tier-gib N] [--kind data|meta]
//! ```
//!
//! Jobs:
//!
//! - `small-populate`: creates the T-B1 data set (every file: create, then one `local-durable`
//!   write), with the first thread count.
//! - `small-run`: for each thread count, the phases `stat`, `read`, `readdir` on the data set and
//!   `create`, `rename`, `delete` on extra files, each for `--secs` seconds.
//! - `small-full`: every phase over every file with the first thread count, starting from an empty
//!   data set (`--secs` is ignored).
//! - `small-delete`: deletes the whole data set.
//! - `large-prepare`, `large-run`: the T-B2/T-B3 file and its sequential and random phases.
//! - `busy-read`: one thread reads random 4 KiB of that file while the first thread count writes random
//!   4 KiB `volatile` as fast as it can, as the disk of a virtual machine is used. One row for each.
//! - `crash`, `reopen`: leaves one full checkpoint interval in the journal and aborts; then times
//!   the recovering open (T-B5).
//! - `gc`: one garbage-collection pass over packs that are two thirds dead, while another thread
//!   writes 4 KiB `local-durable` at a fixed pace (object stores only).
//! - `drain` (feature `s3`): times `Vfs::drain_remote` of fresh data to the lab S3 server.
//!
//! What a row means:
//!
//! - `seconds` is the time in which the operations were acknowledged; `tail_s` is the time the
//!   final journal sync, apply and checkpoint took after the last acknowledgement. A mutation is
//!   only finished in both, so sustained throughput is `ops / (seconds + tail_s)`.
//! - `cpu_s`, `applier_cpu_s`, `disk_read_bytes` and `disk_write_bytes` cover both, for the whole
//!   process (`applier_cpu_s`: the applier thread alone, which carves and seals chunks).
//! - Dirty pages are written back and the page cache is dropped before every phase (`sudo -n`;
//!   without it the program stops). The caches inside the process (redb's page cache) stay warm
//!   from one phase to the next, as they do in a running server. `small-run` first looks up every
//!   file once, unmeasured, so that every thread count starts with the same warm cache.
//! - A read checks a stamp in the data it gets; a mismatch fails the run.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "a benchmark program, not production code: it times with Instant and reads /proc"
)]

use std::error::Error;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::{OsRng, SeededRng};
use nerofs_core::time::SystemClock;
use nerofs_journal::dir::FsDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_storage::object::{ChunkPolicy, FsPackBackend, GcPolicy, LocalTier};
use nerofs_vfs::data::DataStore;
use nerofs_vfs::data_object::{DEFAULT_OBJECT_MAX_FILE_SIZE, ObjectData};
use nerofs_vfs::{DatasetCrypto, Vfs, VfsOptions};

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;
type BenchVfs<S> = Vfs<BatchEngine<RedbBackend>, FsDir, S>;

const DS: DatasetId = DatasetId::from_bytes([0x26; 16]);
const DOM: DomainId = DomainId::from_bytes([0x62; 16]);
const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
/// `VfsOptions::default().checkpoint_bytes`: one full checkpoint interval (T-B5).
const CHECKPOINT_BYTES: u64 = 64 * MIB as u64;
const BIG_FILE: &[u8] = b"big";
/// Upper bound on the extra files of one time-boxed create phase.
const EXTRA_LIMIT: u64 = 1 << 32;
/// `utime`/`stime` ticks per second in `/proc/self/stat` (USER_HZ, 100 on x86-64 and aarch64).
const USER_HZ: f64 = 100.0;

const HEADER: &str = "store,phase,threads,run,pool,seconds,tail_s,ops,bytes,ops_per_s,mib_per_s,p50_us,p99_us,p999_us,max_us,cpu_s,applier_cpu_s,disk_read_bytes,disk_write_bytes";

struct Args {
    job: String,
    store: String,
    journal: PathBuf,
    meta: PathBuf,
    data: PathBuf,
    run: u64,
    threads: Vec<usize>,
    secs: u64,
    files: u64,
    dirs: u64,
    size_mib: u64,
    max_ops: u64,
    pool: usize,
    tier_gib: u64,
    kind: String,
}

impl Args {
    fn parse(argv: &[String]) -> Res<Self> {
        let (job, rest) = argv
            .split_first()
            .ok_or("usage: see the module docs of vfs_bench")?;
        let mut a = Self {
            job: job.clone(),
            store: String::new(),
            journal: PathBuf::new(),
            meta: PathBuf::new(),
            data: PathBuf::new(),
            run: 1,
            threads: vec![1],
            secs: 30,
            files: 1_000_000,
            dirs: 10_000,
            size_mib: 16 * 1024,
            max_ops: u64::MAX,
            pool: 4,
            tier_gib: 56,
            kind: "data".to_owned(),
        };
        for pair in rest.chunks(2) {
            let [key, value] = pair else {
                return Err(format!("option {pair:?} needs a value").into());
            };
            match key.as_str() {
                "--store" => a.store.clone_from(value),
                "--journal" => a.journal = value.into(),
                "--meta" => a.meta = value.into(),
                "--data" => a.data = value.into(),
                "--run" => a.run = value.parse()?,
                "--threads" => {
                    a.threads = value
                        .split(',')
                        .map(str::parse)
                        .collect::<Result<Vec<usize>, _>>()?;
                }
                "--secs" => a.secs = value.parse()?,
                "--files" => a.files = value.parse()?,
                "--dirs" => a.dirs = value.parse()?,
                "--size-mib" => a.size_mib = value.parse()?,
                "--max-ops" => a.max_ops = value.parse()?,
                "--pool" => a.pool = value.parse()?,
                "--tier-gib" => a.tier_gib = value.parse()?,
                "--kind" => a.kind.clone_from(value),
                _ => return Err(format!("unknown option {key}").into()),
            }
        }
        if a.threads.is_empty() || a.threads.contains(&0) || a.secs == 0 || a.size_mib == 0 {
            return Err("threads, seconds and sizes must be above 0".into());
        }
        // 10 because the size mix and the renamed tenth repeat every 10 files.
        if a.dirs == 0
            || a.files == 0
            || !a.files.is_multiple_of(a.dirs)
            || !a.files.is_multiple_of(10)
        {
            return Err("--files must be a multiple of --dirs and of 10".into());
        }
        for dir in [&a.journal, &a.meta, &a.data] {
            if dir.as_os_str().is_empty() {
                return Err("--journal, --meta and --data are required".into());
            }
        }
        Ok(a)
    }

    fn first_threads(&self) -> usize {
        self.threads.first().copied().unwrap_or(1)
    }
}

// --- measuring ---------------------------------------------------------------------------------

/// Writes back dirty pages and drops the page cache; a cold phase is invalid without it.
fn drop_caches() -> Res<()> {
    let ok = Command::new("sudo")
        .args(["-n", "sh", "-c", "sync; echo 3 > /proc/sys/vm/drop_caches"])
        .status()?
        .success();
    if ok {
        Ok(())
    } else {
        Err("dropping the page cache needs passwordless sudo; refusing to run".into())
    }
}

/// Process counters at one point in time.
#[derive(Clone, Copy)]
struct Usage {
    cpu_s: f64,
    applier_s: f64,
    read: u64,
    write: u64,
}

impl Usage {
    fn now() -> Res<Self> {
        let stat = std::fs::read_to_string("/proc/self/stat")?;
        // The command name may hold spaces: the fixed fields start after its closing parenthesis,
        // with field 3; utime and stime are fields 14 and 15.
        let (_, after) = stat.rsplit_once(')').ok_or("malformed /proc/self/stat")?;
        let mut ticks = 0u64;
        for field in after.split_whitespace().skip(11).take(2) {
            ticks += field.parse::<u64>()?;
        }
        let mut applier_ns = 0u64;
        for task in std::fs::read_dir("/proc/self/task")? {
            let task = task?.path();
            // The kernel keeps the first 15 bytes of "nerofs-vfs-applier".
            if std::fs::read_to_string(task.join("comm"))
                .is_ok_and(|c| c.trim_end().starts_with("nerofs-vfs-appl"))
            {
                let s = std::fs::read_to_string(task.join("schedstat"))?;
                applier_ns += s.split_whitespace().next().unwrap_or("0").parse::<u64>()?;
            }
        }
        let (mut read, mut write) = (0, 0);
        for line in std::fs::read_to_string("/proc/self/io")?.lines() {
            if let Some(v) = line.strip_prefix("read_bytes: ") {
                read = v.trim().parse()?;
            } else if let Some(v) = line.strip_prefix("write_bytes: ") {
                write = v.trim().parse()?;
            }
        }
        Ok(Self {
            cpu_s: ticks as f64 / USER_HZ,
            applier_s: applier_ns as f64 / 1e9,
            read,
            write,
        })
    }
}

struct Outcome {
    seconds: f64,
    tail_s: f64,
    ops: u64,
    bytes: u64,
    lat_us: Vec<u32>,
    before: Usage,
    after: Usage,
}

fn percentile(sorted: &[u32], p: f64) -> u32 {
    let last = sorted.len().saturating_sub(1);
    let idx = (last as f64 * p).round() as usize;
    sorted.get(idx.min(last)).copied().unwrap_or(0)
}

fn print_row(a: &Args, phase: &str, threads: usize, mut o: Outcome) {
    o.lat_us.sort_unstable();
    let rate = |v: f64| if o.seconds > 0.0 { v / o.seconds } else { 0.0 };
    println!(
        "{},{phase},{threads},{},{},{:.6},{:.6},{},{},{:.2},{:.3},{},{},{},{},{:.3},{:.6},{},{}",
        a.store,
        a.run,
        a.pool,
        o.seconds,
        o.tail_s,
        o.ops,
        o.bytes,
        rate(o.ops as f64),
        rate(o.bytes as f64 / MIB as f64),
        percentile(&o.lat_us, 0.50),
        percentile(&o.lat_us, 0.99),
        percentile(&o.lat_us, 0.999),
        o.lat_us.last().copied().unwrap_or(0),
        o.after.cpu_s - o.before.cpu_s,
        o.after.applier_s - o.before.applier_s,
        o.after.read.saturating_sub(o.before.read),
        o.after.write.saturating_sub(o.before.write),
    );
}

/// Prints a row for one timed step (an open, a drain) that has no operation latencies.
fn print_step(a: &Args, phase: &str, took: Duration, bytes: u64, before: Usage) -> Res<()> {
    let us = u32::try_from(took.as_micros()).unwrap_or(u32::MAX);
    print_row(
        a,
        phase,
        1,
        Outcome {
            seconds: took.as_secs_f64(),
            tail_s: 0.0,
            ops: 1,
            bytes,
            lat_us: vec![us],
            before,
            after: Usage::now()?,
        },
    );
    Ok(())
}

/// What [`load`] measured.
struct Load {
    seconds: f64,
    ops: u64,
    bytes: u64,
    lat_us: Vec<u32>,
}

/// Runs `op(worker, n)` for n = 0, 1, 2, … on `threads` threads until `limit` calls were handed
/// out or `box_for` is over. Every handed-out call completes. `op` returns the bytes it moved.
fn load<F>(threads: usize, limit: u64, box_for: Option<Duration>, op: F) -> Res<Load>
where
    F: Fn(usize, u64) -> Res<u64> + Sync,
{
    let next = AtomicU64::new(0);
    let start = Instant::now();
    let work = |worker: usize| -> Res<(u64, u64, Vec<u32>)> {
        let (mut ops, mut bytes, mut lat) = (0u64, 0u64, Vec::new());
        while box_for.is_none_or(|b| start.elapsed() < b) {
            let n = next.fetch_add(1, Ordering::Relaxed);
            if n >= limit {
                break;
            }
            let t = Instant::now();
            match op(worker, n) {
                Ok(moved) => bytes += moved,
                Err(e) => {
                    // Stop the other workers: a failed operation invalidates the phase.
                    next.store(limit, Ordering::Relaxed);
                    return Err(e);
                }
            }
            lat.push(u32::try_from(t.elapsed().as_micros()).unwrap_or(u32::MAX));
            ops += 1;
        }
        Ok((ops, bytes, lat))
    };
    let work = &work;
    let parts = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads).map(|w| s.spawn(move || work(w))).collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("a worker thread panicked".into()))
            })
            .collect::<Res<Vec<_>>>()
    })?;
    let mut out = Load {
        seconds: start.elapsed().as_secs_f64(),
        ops: 0,
        bytes: 0,
        lat_us: Vec::new(),
    };
    for (ops, bytes, lat) in parts {
        out.ops += ops;
        out.bytes += bytes;
        out.lat_us.extend(lat);
    }
    Ok(out)
}

/// Makes everything durable, applied and checkpointed.
fn quiesce<S: DataStore + 'static>(vfs: &BenchVfs<S>) -> Res<()> {
    vfs.sync()?;
    vfs.checkpoint()?;
    Ok(())
}

/// One measured phase: quiesce and drop the page cache, run the load, time the tail, print.
fn phase<S, F>(
    a: &Args,
    vfs: &BenchVfs<S>,
    name: &str,
    threads: usize,
    limit: u64,
    box_for: Option<Duration>,
    op: F,
) -> Res<u64>
where
    S: DataStore + 'static,
    F: Fn(usize, u64) -> Res<u64> + Sync,
{
    quiesce(vfs)?;
    drop_caches()?;
    let before = Usage::now()?;
    let l = load(threads, limit, box_for, op)?;
    let tail = Instant::now();
    quiesce(vfs)?;
    let tail_s = tail.elapsed().as_secs_f64();
    let after = Usage::now()?;
    let ops = l.ops;
    print_row(
        a,
        name,
        threads,
        Outcome {
            seconds: l.seconds,
            tail_s,
            ops,
            bytes: l.bytes,
            lat_us: l.lat_us,
            before,
            after,
        },
    );
    Ok(ops)
}

// --- data set ----------------------------------------------------------------------------------

/// SplitMix64 output function: a stateless pseudo-random value per index.
fn mix(n: u64) -> u64 {
    let mut z = n.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// A fixed pseudo-random order of `0..n` in which no index repeats (an affine permutation).
struct Shuffle {
    n: u64,
    step: u64,
    offset: u64,
}

impl Shuffle {
    fn new(n: u64, seed: u64) -> Self {
        let mut step = mix(seed) % n;
        while gcd(step, n) != 1 {
            step = (step + 1) % n.max(2);
        }
        Self {
            n,
            step,
            offset: mix(seed ^ 0x5bd1) % n,
        }
    }

    fn at(&self, i: u64) -> u64 {
        let v = u128::from(i % self.n) * u128::from(self.step) + u128::from(self.offset);
        u64::try_from(v % u128::from(self.n)).unwrap_or(0)
    }
}

/// Size of file `i`: 50 % 4 KiB, 30 % 16 KiB, 20 % 64 KiB (T-B1).
fn size_of_file(i: u64) -> usize {
    match i % 10 {
        0..=4 => 4 * KIB,
        5..=7 => 16 * KIB,
        _ => 64 * KIB,
    }
}

/// Incompressible bytes; every 4 KiB block starts with `stamp`, then a value made of `salt` and the
/// block's index, so new content never equals old content (the object plane stores an identical
/// chunk only once, which would make a write look cheap).
struct Payload(Vec<u8>);

impl Payload {
    fn new(len: usize) -> Self {
        let mut buf = vec![0u8; len];
        for (i, word) in buf.chunks_mut(8).enumerate() {
            let v = mix(i as u64).to_le_bytes();
            for (d, s) in word.iter_mut().zip(v) {
                *d = s;
            }
        }
        Self(buf)
    }

    fn stamped(&self, len: usize, stamp: u64, salt: u64) -> Vec<u8> {
        let mut out: Vec<u8> = self.0.iter().copied().take(len).collect();
        for (i, block) in out.chunks_mut(4 * KIB).enumerate() {
            let head = stamp
                .to_le_bytes()
                .into_iter()
                .chain(salt.wrapping_add(i as u64).to_le_bytes());
            for (d, s) in block.iter_mut().zip(head) {
                *d = s;
            }
        }
        out
    }
}

/// The T-B1 tree: `dirs` directories, `files / dirs` files each.
struct Tree {
    files: u64,
    per_dir: u64,
    dirs: Vec<InodeId>,
    payload: Payload,
}

fn dir_name(d: u64) -> Vec<u8> {
    format!("d{d:06}").into_bytes()
}

impl Tree {
    fn dir(&self, d: u64) -> Res<InodeId> {
        let n = self.dirs.len() as u64;
        let i = usize::try_from(d % n)?;
        Ok(self.dirs.get(i).copied().ok_or("no such directory")?)
    }

    fn home(&self, i: u64) -> Res<InodeId> {
        self.dir(i / self.per_dir)
    }

    fn name(i: u64) -> Vec<u8> {
        format!("f{i:08}").into_bytes()
    }

    /// Resolves the directories of an existing tree (not measured).
    fn open<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>) -> Res<Self> {
        let p = Principal::root();
        let dirs = (0..a.dirs)
            .map(|d| Ok(vfs.lookup(&p, InodeId::ROOT, &dir_name(d))?.ino))
            .collect::<Res<Vec<_>>>()?;
        Ok(Self::with(a, dirs))
    }

    fn with(a: &Args, dirs: Vec<InodeId>) -> Self {
        Self {
            files: a.files,
            per_dir: a.files / a.dirs,
            dirs,
            payload: Payload::new(64 * KIB),
        }
    }

    /// Creates the directories (measured as `mkdir`).
    fn make<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>, threads: usize) -> Res<Self> {
        let p = Principal::root();
        phase(a, vfs, "mkdir", threads, a.dirs, None, |_, d| {
            vfs.mkdir(&p, InodeId::ROOT, &dir_name(d), 0o755)?;
            Ok(0)
        })?;
        Self::open(a, vfs)
    }

    /// One T-B1 file: create, then its content in one write, both `local-durable`.
    fn put<S: DataStore + 'static>(
        &self,
        vfs: &BenchVfs<S>,
        dir: InodeId,
        name: &[u8],
        size: usize,
        stamp: u64,
    ) -> Res<u64> {
        let p = Principal::root();
        let ino = vfs.create(&p, dir, name, 0o644)?.ino;
        let data = self.payload.stamped(size, stamp, 0);
        vfs.write(&p, ino, 0, &data, Durability::LocalDurable)?;
        Ok(size as u64)
    }
}

fn verify_stamp(data: &[u8], stamp: u64) -> Res<()> {
    let head: [u8; 8] = data.get(..8).ok_or("short read")?.try_into()?;
    if u64::from_le_bytes(head) == stamp {
        Ok(())
    } else {
        Err("a read returned the wrong data".into())
    }
}

// --- small files (T-B1, T-B4) --------------------------------------------------------------------

/// `stat`, `read` and `readdir` over the data set, in a random order that differs per run.
fn small_read_phases<S: DataStore + 'static>(
    a: &Args,
    vfs: &BenchVfs<S>,
    t: &Tree,
    threads: usize,
    box_for: Option<Duration>,
) -> Res<()> {
    let p = Principal::root();
    let seed = a.run * 1000 + threads as u64;
    // One pass can end in milliseconds, too short to measure: a time-boxed phase goes round again,
    // in the same order, until its time is over.
    let rounds = |n: u64| {
        if box_for.is_some() {
            n.saturating_mul(1 << 20)
        } else {
            n
        }
    };
    let order = Shuffle::new(t.files, seed);
    phase(a, vfs, "stat", threads, rounds(t.files), box_for, |_, n| {
        let i = order.at(n);
        let attr = vfs.lookup(&p, t.home(i)?, &Tree::name(i))?;
        if attr.size == size_of_file(i) as u64 {
            Ok(0)
        } else {
            Err("a file has the wrong size".into())
        }
    })?;
    let order = Shuffle::new(t.files, seed + 1);
    phase(a, vfs, "read", threads, rounds(t.files), box_for, |_, n| {
        let i = order.at(n);
        let ino = vfs.lookup(&p, t.home(i)?, &Tree::name(i))?.ino;
        let size = size_of_file(i);
        let data = vfs.read(&p, ino, 0, u32::try_from(size)?)?;
        if data.len() != size {
            return Err("a read returned the wrong length".into());
        }
        verify_stamp(&data, i)?;
        Ok(size as u64)
    })?;
    // One operation is one directory listed to its end.
    let dirs = t.dirs.len() as u64;
    let order = Shuffle::new(dirs, seed + 2);
    phase(a, vfs, "readdir", threads, rounds(dirs), box_for, |_, n| {
        let dir = t.dir(order.at(n))?;
        let (mut cookie, mut verifier) = (0, 0);
        loop {
            let page = vfs.readdir(&p, dir, cookie, verifier, 1024)?;
            verifier = page.verifier;
            match page.entries.last() {
                Some(last) if !page.eof => cookie = last.cookie,
                _ => return Ok(0),
            }
        }
    })?;
    Ok(())
}

fn small_populate<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>) -> Res<Tree> {
    let threads = a.first_threads();
    let t = Tree::make(a, vfs, threads)?;
    phase(a, vfs, "create-all", threads, t.files, None, |_, i| {
        t.put(vfs, t.home(i)?, &Tree::name(i), size_of_file(i), i)
    })?;
    Ok(t)
}

fn small_run<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>) -> Res<()> {
    let p = Principal::root();
    let t = Tree::open(a, vfs)?;
    let box_for = Some(Duration::from_secs(a.secs));
    // Unique per process, so files left by a killed run never collide with new ones.
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    // Unmeasured: without it the first thread count alone would pay for filling the metadata cache.
    let order = Shuffle::new(t.files, a.run);
    load(32, t.files, None, |_, n| {
        let i = order.at(n);
        vfs.lookup(&p, t.home(i)?, &Tree::name(i))?;
        Ok(0)
    })?;
    for &threads in &a.threads {
        small_read_phases(a, vfs, &t, threads, box_for)?;

        let name = |tag: char, n: u64| format!("{tag}{nonce:x}-{threads}-{n}").into_bytes();
        // High bit: a stamp no base file has.
        let stamp = |n: u64| (1 << 63) | mix(n ^ nonce as u64 ^ threads as u64);
        let made = phase(a, vfs, "create", threads, EXTRA_LIMIT, box_for, |_, n| {
            t.put(
                vfs,
                t.dir(mix(n))?,
                &name('x', n),
                size_of_file(n),
                stamp(n),
            )
        })?;
        // Every call that was handed out completed, so exactly 0..made exist.
        let moved = phase(a, vfs, "rename", threads, made, box_for, |_, n| {
            let to = t.dir(mix(n).wrapping_add(1))?;
            vfs.rename(&p, t.dir(mix(n))?, &name('x', n), to, &name('y', n))?;
            Ok(0)
        })?;
        let remove = |n: u64| -> Res<u64> {
            if n < moved {
                vfs.unlink(&p, t.dir(mix(n).wrapping_add(1))?, &name('y', n))?;
            } else {
                vfs.unlink(&p, t.dir(mix(n))?, &name('x', n))?;
            }
            Ok(0)
        };
        let gone = phase(a, vfs, "delete", threads, made, box_for, |_, n| remove(n))?;
        // What the time box left over goes unmeasured, so every phase sees the same data set.
        load(32, made - gone, None, |_, n| remove(gone + n))?;
        reclaim(vfs)?;
    }
    Ok(())
}

fn small_full<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>) -> Res<()> {
    let p = Principal::root();
    let threads = a.first_threads();
    let t = small_populate(a, vfs)?;
    small_read_phases(a, vfs, &t, threads, None)?;
    let tenth = Shuffle::new(t.files / 10, a.run);
    phase(a, vfs, "rename-all", threads, t.files / 10, None, |_, n| {
        let i = tenth.at(n) * 10;
        let to = t.dir(i / t.per_dir + 1)?;
        vfs.rename(
            &p,
            t.home(i)?,
            &Tree::name(i),
            to,
            &format!("r{i:08}").into_bytes(),
        )?;
        Ok(0)
    })?;
    delete_all(a, vfs, &t, true)
}

fn delete_all<S: DataStore + 'static>(
    a: &Args,
    vfs: &BenchVfs<S>,
    t: &Tree,
    renamed: bool,
) -> Res<()> {
    let p = Principal::root();
    let threads = a.first_threads();
    let order = Shuffle::new(t.files, a.run + 7);
    phase(a, vfs, "delete-all", threads, t.files, None, |_, n| {
        let i = order.at(n);
        if renamed && i.is_multiple_of(10) {
            let dir = t.dir(i / t.per_dir + 1)?;
            vfs.unlink(&p, dir, &format!("r{i:08}").into_bytes())?;
        } else {
            vfs.unlink(&p, t.home(i)?, &Tree::name(i))?;
        }
        Ok(0)
    })?;
    Ok(())
}

// --- one large file (T-B2, T-B3) -----------------------------------------------------------------

/// Removes packs without any live chunk. No compaction (it would rewrite live data between two
/// measurements), so a pack with one live chunk stays. Native File Mode has nothing to reclaim.
fn reclaim<S: DataStore + 'static>(vfs: &BenchVfs<S>) -> Res<()> {
    vfs.run_gc(&GcPolicy {
        grace_period: Duration::ZERO,
        compaction_dead_ratio_pct: 100,
        max_orphan_reclaim_per_pass: 1024,
    })?;
    Ok(())
}

fn large_prepare<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>) -> Res<()> {
    let p = Principal::root();
    let ino = vfs.create(&p, InodeId::ROOT, BIG_FILE, 0o644)?.ino;
    let payload = Payload::new(MIB);
    phase(a, vfs, "large-prepare", 1, a.size_mib, None, |_, n| {
        let data = payload.stamped(MIB, n, 0);
        vfs.write(&p, ino, n * MIB as u64, &data, Durability::Volatile)?;
        Ok(MIB as u64)
    })?;
    Ok(())
}

fn large_run<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>) -> Res<()> {
    let p = Principal::root();
    let big = vfs.lookup(&p, InodeId::ROOT, BIG_FILE)?;
    let ino = big.ino;
    if big.size != a.size_mib * MIB as u64 {
        return Err("the large file does not have --size-mib; prepare it again".into());
    }
    let box_for = Some(Duration::from_secs(a.secs));
    let m = payload_pair();
    // Each run starts at another place of the file, so runs do not repeat the same blocks.
    let first = mix(a.run) % a.size_mib;
    let block = |n: u64| (first + n) % a.size_mib * MIB as u64;
    let fresh = |n: u64, tag: u64| mix(n ^ (a.run << 40) ^ (tag << 56));

    phase(a, vfs, "seq-read-1m", 1, a.size_mib, box_for, |_, n| {
        let len = vfs.read(&p, ino, block(n), MIB as u32)?.len();
        if len == MIB {
            Ok(len as u64)
        } else {
            Err("short read".into())
        }
    })?;
    for (name, class, tag) in [
        ("seq-write-1m-volatile", Durability::Volatile, 1),
        ("seq-write-1m-durable", Durability::LocalDurable, 2),
    ] {
        phase(a, vfs, name, 1, a.size_mib, box_for, |_, n| {
            let data = m.1.stamped(MIB, fresh(n, tag), 0);
            vfs.write(&p, ino, block(n), &data, class)?;
            Ok(MIB as u64)
        })?;
        reclaim(vfs)?;
    }
    let blocks = a.size_mib * 256;
    for &threads in &a.threads {
        let order = Shuffle::new(blocks, a.run * 100 + threads as u64);
        phase(a, vfs, "rand-read-4k", threads, blocks, box_for, |_, n| {
            let at = order.at(n) * 4096;
            let len = vfs.read(&p, ino, at, 4096)?.len();
            if len == 4096 {
                Ok(4096)
            } else {
                Err("short read".into())
            }
        })?;
        let order = Shuffle::new(blocks, a.run * 100 + threads as u64 + 50);
        let limit = blocks.min(a.max_ops);
        phase(a, vfs, "rand-write-4k", threads, limit, box_for, |_, n| {
            let data = m.0.stamped(4096, fresh(n, 2 + threads as u64), 0);
            vfs.write(&p, ino, order.at(n) * 4096, &data, Durability::LocalDurable)?;
            Ok(4096)
        })?;
        reclaim(vfs)?;
    }
    Ok(())
}

/// The job `busy-read`. The files stay as large as they were, so it can run again.
fn busy_read<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>) -> Res<()> {
    let p = Principal::root();
    let ino = vfs.lookup(&p, InodeId::ROOT, BIG_FILE)?.ino;
    let blocks = a.size_mib * 256;
    let threads = a.first_threads();
    let payload = Payload::new(4 * KIB);
    let time = Some(Duration::from_secs(a.secs));
    quiesce(vfs)?;
    drop_caches()?;
    let before = Usage::now()?;
    let (reads, writes) = std::thread::scope(|s| -> Res<_> {
        let writer = s.spawn(|| {
            load(threads, u64::MAX, time, |_, n| {
                let at = mix(n ^ (a.run << 40)) % blocks * 4096;
                let data = payload.stamped(4 * KIB, n, a.run);
                vfs.write(&p, ino, at, &data, Durability::Volatile)?;
                Ok(4096)
            })
        });
        let reads = load(1, u64::MAX, time, |_, n| {
            let at = mix(n ^ (a.run << 40) ^ (1 << 63)) % blocks * 4096;
            Ok(vfs.read(&p, ino, at, 4096)?.len() as u64)
        });
        let writes = writer
            .join()
            .unwrap_or_else(|_| Err("the writers panicked".into()));
        Ok((reads?, writes?))
    })?;
    let after = Usage::now()?;
    let tail = Instant::now();
    quiesce(vfs)?;
    let tail_s = tail.elapsed().as_secs_f64();
    // The counters cover both, so they are in the row of the writes only.
    for (name, threads, l, tail_s, before) in [
        ("busy-read-4k", 1, reads, 0.0, after),
        ("busy-write-4k", threads, writes, tail_s, before),
    ] {
        print_row(
            a,
            name,
            threads,
            Outcome {
                seconds: l.seconds,
                tail_s,
                ops: l.ops,
                bytes: l.bytes,
                lat_us: l.lat_us,
                before,
                after,
            },
        );
    }
    Ok(())
}

fn payload_pair() -> (Payload, Payload) {
    (Payload::new(4 * KIB), Payload::new(MIB))
}

// --- garbage collection ---------------------------------------------------------------------------

/// Pause between two paced writes, so the load is the same whatever the store does.
const PACE: Duration = Duration::from_millis(2);
/// Paced writes before and after the pass, to compare with.
const GC_MARGIN: Duration = Duration::from_secs(2);

/// `Vfs::run_gc` holds the mutation lock for the whole pass, so writers wait for it. The rows:
/// `gc-pass` (`bytes` = reclaimed), `paced-write-idle` and `paced-write-during-gc` (writes that
/// overlap the pass; `max_us` is the longest pause). The writer has a 4 KiB file of its own: a
/// write into the large file would add the cost of its chunks and hide the wait. CPU and disk counters
/// are in the `gc-pass` row and cover the writer too.
fn gc_pause<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>) -> Res<()> {
    let p = Principal::root();
    let big = vfs.create(&p, InodeId::ROOT, BIG_FILE, 0o644)?.ino;
    let small = vfs.create(&p, InodeId::ROOT, b"paced", 0o644)?.ino;
    let (block, mib) = payload_pair();
    for salt in [0, 1] {
        for n in 0..a.size_mib {
            // The second pass leaves every third MiB as it is, so no pack is dead as a whole.
            if salt == 0 || !n.is_multiple_of(3) {
                let data = mib.stamped(MIB, n, salt);
                vfs.write(&p, big, n * MIB as u64, &data, Durability::Volatile)?;
            }
        }
        quiesce(vfs)?;
    }
    drop_caches()?;

    let done = AtomicBool::new(false);
    let start = Instant::now();
    let (writes, pass) = std::thread::scope(|s| {
        let writer = s.spawn(|| -> Res<Vec<(Duration, Duration)>> {
            let mut spans = Vec::new();
            let mut n = 0;
            while !done.load(Ordering::Relaxed) {
                let data = block.stamped(4 * KIB, n, a.run);
                let from = start.elapsed();
                vfs.write(&p, small, 0, &data, Durability::LocalDurable)?;
                spans.push((from, start.elapsed()));
                n += 1;
                std::thread::sleep(PACE);
            }
            Ok(spans)
        });
        let pass = || -> Res<(Duration, Duration)> {
            std::thread::sleep(GC_MARGIN);
            let before = Usage::now()?;
            let from = start.elapsed();
            let report = vfs.run_gc(&GcPolicy {
                grace_period: Duration::ZERO,
                ..GcPolicy::default()
            })?;
            let to = start.elapsed();
            if report.compacted_source_packs_removed == 0 {
                return Err("the pass compacted nothing; it measured no real work".into());
            }
            print_step(
                a,
                "gc-pass",
                to - from,
                report.local_bytes_reclaimed,
                before,
            )?;
            std::thread::sleep(GC_MARGIN);
            Ok((from, to))
        }();
        // Also after an error: the writer would never stop otherwise.
        done.store(true, Ordering::Relaxed);
        let writes = writer
            .join()
            .unwrap_or_else(|_| Err("the writer panicked".into()));
        (writes, pass)
    });
    let ((from, to), writes) = (pass?, writes?);
    let total = start.elapsed();
    let now = Usage::now()?;
    type Spans<'a> = Vec<&'a (Duration, Duration)>;
    let (during, idle): (Spans<'_>, Spans<'_>) =
        writes.iter().partition(|w| w.0 < to && w.1 > from);
    for (name, spans, seconds) in [
        ("paced-write-idle", idle, total - (to - from)),
        ("paced-write-during-gc", during, to - from),
    ] {
        let lat_us: Vec<u32> = spans
            .iter()
            .map(|w| u32::try_from((w.1 - w.0).as_micros()).unwrap_or(u32::MAX))
            .collect();
        print_row(
            a,
            name,
            1,
            Outcome {
                seconds: seconds.as_secs_f64(),
                tail_s: 0.0,
                ops: lat_us.len() as u64,
                bytes: lat_us.len() as u64 * 4 * KIB as u64,
                lat_us,
                before: now,
                after: now,
            },
        );
    }
    // What the pass kept must still be readable.
    for n in 0..a.size_mib {
        let data = vfs.read(&p, big, n * MIB as u64, MIB as u32)?;
        if data.len() != MIB {
            return Err("short read after the pass".into());
        }
        verify_stamp(&data, n)?;
    }
    Ok(())
}

// --- recovery (T-B5) -----------------------------------------------------------------------------

/// Leaves one checkpoint interval in the journal, applied but not checkpointed, and aborts the
/// process: `data` = 64 MiB of 64 KiB overwrites, `meta` = the most a crash can leave to replay in file
/// creations: what `--secs` allow (the default interval is 30 s), 64 MiB of journal payload, or the
/// records of one checkpoint and of a full backlog, whichever comes first.
fn crash<S: DataStore + 'static>(a: &Args, vfs: &BenchVfs<S>) -> Res<()> {
    let p = Principal::root();
    let t = Tree::open(a, vfs)?;
    // The row says how much the next open has to replay; without it that time means little.
    let before = Usage::now()?;
    let done = match a.kind.as_str() {
        "data" => {
            let salt = mix(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64);
            let writes = CHECKPOINT_BYTES / (64 * KIB as u64);
            // Files with index 8 or 9 modulo 10 are 64 KiB.
            let order = Shuffle::new(t.files / 10, a.run + 11);
            load(8, writes, None, |_, n| {
                let i = order.at(n) * 10 + 8;
                let ino = vfs.lookup(&p, t.home(i)?, &Tree::name(i))?.ino;
                let data = t.payload.stamped(64 * KIB, i, salt);
                vfs.write(&p, ino, 0, &data, Durability::Volatile)?;
                Ok(data.len() as u64)
            })?
        }
        "meta" => {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
            // A create record holds two inode images (121 bytes and more each) and a name, so it
            // is a little above 256 bytes and the journal ends slightly above one interval.
            let most = VfsOptions::default();
            let records = most.checkpoint_records + most.max_pending_records as u64;
            let limit = records.min(CHECKPOINT_BYTES / 256);
            load(32, limit, Some(Duration::from_secs(a.secs)), |_, n| {
                vfs.create(
                    &p,
                    t.dir(mix(n))?,
                    &format!("z{nonce:x}-{n}").into_bytes(),
                    0o644,
                )?;
                Ok(0)
            })?
        }
        other => return Err(format!("unknown crash kind {other}").into()),
    };
    let threads = if a.kind == "data" { 8 } else { 32 };
    let tail = Instant::now();
    let last = vfs.sync()?;
    let deadline = Instant::now() + Duration::from_secs(600);
    while vfs.applied_lsn()? < last {
        if Instant::now() > deadline || !vfs.failures().is_empty() {
            return Err("the applier did not catch up".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    if vfs.stats().checkpoints != 0 {
        return Err("a checkpoint ran before the crash; the measurement would be too short".into());
    }
    let outcome = Outcome {
        seconds: done.seconds,
        tail_s: tail.elapsed().as_secs_f64(),
        ops: done.ops,
        bytes: done.bytes,
        lat_us: done.lat_us,
        before,
        after: Usage::now()?,
    };
    print_row(a, &format!("crash-fill-{}", a.kind), threads, outcome);
    std::io::Write::flush(&mut std::io::stdout())?;
    eprintln!("vfs_bench: aborting on purpose with the journal unretired");
    std::process::abort()
}

// --- opening -------------------------------------------------------------------------------------

fn crypto() -> Res<Arc<DatasetCrypto>> {
    // Fixed keys, so every process opens the same data set; salts come from the OS, because a
    // seeded salt stream would repeat across processes under the same key.
    let mut rng = SeededRng::new(0x26);
    let dataset_key = DatasetKey::random(&mut rng)?;
    let domain_key = DomainKey::random(&mut rng)?;
    Ok(Arc::new(DatasetCrypto::new_single_domain(
        DS,
        DOM,
        &dataset_key,
        &domain_key,
        Box::new(OsRng),
    )?))
}

fn options(a: &Args, crypto: Option<Arc<DatasetCrypto>>) -> VfsOptions {
    let mut o = VfsOptions {
        crypto,
        ..VfsOptions::default()
    };
    if a.job == "crash" {
        // The interval is filled by hand; no checkpoint may run before the abort.
        o.checkpoint_bytes = u64::MAX;
        o.checkpoint_records = u64::MAX;
        o.max_pending_records = usize::MAX;
        o.checkpoint_interval = Duration::from_secs(24 * 3600);
    }
    o
}

/// Opens the stack over `make_data` with a cold page cache and prints one row per layer:
/// `open-metadata`, `open-data` (the object plane reads its packs here) and `open-vfs` (loads the
/// manifests and replays the journal).
fn open<S: DataStore + 'static>(
    a: &Args,
    crypto: Option<Arc<DatasetCrypto>>,
    make_data: impl FnOnce() -> Res<S>,
) -> Res<BenchVfs<S>> {
    let kind = if a.job == "reopen" {
        a.kind.as_str()
    } else {
        "clean"
    };
    drop_caches()?;
    let before = Usage::now()?;
    let t = Instant::now();
    let engine = Arc::new(redb_engine::open(&a.meta)?);
    print_step(a, &format!("open-metadata-{kind}"), t.elapsed(), 0, before)?;

    let before = Usage::now()?;
    let t = Instant::now();
    let data = Arc::new(make_data()?);
    print_step(a, &format!("open-data-{kind}"), t.elapsed(), 0, before)?;

    let before = Usage::now()?;
    let t = Instant::now();
    let vfs = Vfs::open(
        engine,
        FsDir::create(a.journal.clone())?,
        data,
        DS,
        Arc::new(SystemClock::new()),
        options(a, crypto),
    )?;
    print_step(a, &format!("open-vfs-{kind}"), t.elapsed(), 0, before)?;
    Ok(vfs)
}

fn run_job<S: DataStore + 'static>(a: &Args, vfs: BenchVfs<S>) -> Res<()> {
    match a.job.as_str() {
        "small-populate" => {
            small_populate(a, &vfs)?;
        }
        "small-run" => small_run(a, &vfs)?,
        "small-full" => small_full(a, &vfs)?,
        "small-delete" => delete_all(a, &vfs, &Tree::open(a, &vfs)?, false)?,
        "large-prepare" => large_prepare(a, &vfs)?,
        "large-run" => large_run(a, &vfs)?,
        "busy-read" => busy_read(a, &vfs)?,
        "gc" => gc_pause(a, &vfs)?,
        "crash" => crash(a, &vfs)?,
        "reopen" => {
            // The files a `meta` crash left are removed, so every repetition starts equal.
            let t = Tree::open(a, &vfs)?;
            load(32, t.dirs.len() as u64, None, |_, d| {
                remove_leftovers(&vfs, t.dir(d)?)
            })?;
        }
        #[cfg(feature = "s3")]
        "drain" => return s3::drain(a, vfs),
        other => return Err(format!("unknown job {other}").into()),
    }
    vfs.close()?;
    Ok(())
}

fn remove_leftovers<S: DataStore + 'static>(vfs: &BenchVfs<S>, dir: InodeId) -> Res<u64> {
    let p = Principal::root();
    let (mut cookie, mut verifier) = (0, 0);
    let mut names = Vec::new();
    loop {
        let page = vfs.readdir(&p, dir, cookie, verifier, 1024)?;
        verifier = page.verifier;
        if let Some(last) = page.entries.last() {
            cookie = last.cookie;
        }
        let eof = page.eof || page.entries.is_empty();
        names.extend(page.entries.into_iter().map(|e| e.name));
        if eof {
            break;
        }
    }
    for name in names.iter().filter(|n| n.first() == Some(&b'z')) {
        vfs.unlink(&p, dir, name)?;
    }
    Ok(0)
}

fn open_object(a: &Args, crypto: Option<Arc<DatasetCrypto>>) -> Res<ObjectData<FsPackBackend>> {
    let tier = LocalTier::open(
        FsPackBackend::open(a.data.clone())?,
        DS,
        a.tier_gib << 30,
        nerofs_storage::object::tier::DEFAULT_TARGET_PACK_BYTES,
    )?;
    let data = ObjectData::new(
        tier,
        DS,
        crypto,
        ChunkPolicy::DefaultFastCdc,
        DEFAULT_OBJECT_MAX_FILE_SIZE,
    );
    #[cfg(feature = "s3")]
    if a.job == "drain" {
        return Ok(data.with_remote(s3::bridge()?));
    }
    Ok(data)
}

#[cfg(target_os = "linux")]
fn open_native(a: &Args) -> Res<nerofs_vfs::data_native::NativeData> {
    use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};
    let pool: Arc<dyn IoBackend> = Arc::new(BlockingPool::new(BlockingPoolConfig {
        threads: a.pool.try_into()?,
        ..BlockingPoolConfig::default()
    })?);
    Ok(nerofs_vfs::data_native::NativeData::open(
        &a.data, DS, pool,
    )?)
}

/// Drain throughput to a live S3 server, configured as in `nerofs-storage/tests/s3_lab.rs`.
#[cfg(feature = "s3")]
mod s3 {
    use super::{
        Arc, Args, BIG_FILE, BenchVfs, DataStore, Durability, Duration, InodeId, Instant, MIB,
        Payload, Principal, Res, SystemClock, Usage, drop_caches, print_step, quiesce,
    };
    use nerofs_storage::object::{
        RemoteBridge, RemoteSecret, RemoteTierConfig, S3Config, S3RemoteStore,
    };

    fn env(name: &str) -> Res<String> {
        std::env::var(name).map_err(|_| format!("{name} is not set").into())
    }

    pub(super) fn bridge() -> Res<Arc<RemoteBridge>> {
        let store = S3RemoteStore::open(&S3Config {
            endpoint: env("NEROFS_LAB_S3_ENDPOINT")?,
            bucket: env("NEROFS_LAB_S3_BUCKET")?,
            region: std::env::var("NEROFS_LAB_S3_REGION").unwrap_or_else(|_| "us-east-1".into()),
            prefix: format!("wp26-bench-{}", std::process::id()),
            access_key_id: RemoteSecret::new(env("NEROFS_LAB_S3_ACCESS_KEY")?),
            secret_access_key: RemoteSecret::new(env("NEROFS_LAB_S3_SECRET_KEY")?),
            session_token: None,
            allow_insecure_http_lab: true,
            force_path_style: true,
            request_timeout: Duration::from_secs(60),
            ca_pem: None,
        })?;
        Ok(Arc::new(RemoteBridge::new(
            Arc::new(store),
            Arc::new(SystemClock::new()),
            RemoteTierConfig::default(),
        )))
    }

    /// Writes `--size-mib` of new data, carves it, then times the drain alone. The dataset and
    /// its remote objects are purged afterwards.
    pub(super) fn drain<S: DataStore + 'static>(a: &Args, vfs: BenchVfs<S>) -> Res<()> {
        let p = Principal::root();
        let ino = vfs.create(&p, InodeId::ROOT, BIG_FILE, 0o644)?.ino;
        let payload = Payload::new(MIB);
        for n in 0..a.size_mib {
            let data = payload.stamped(MIB, n, 0);
            vfs.write(&p, ino, n * MIB as u64, &data, Durability::Volatile)?;
        }
        quiesce(&vfs)?;
        drop_caches()?;
        let before = Usage::now()?;
        let t = Instant::now();
        vfs.drain_remote()?;
        print_step(a, "drain", t.elapsed(), a.size_mib * MIB as u64, before)?;
        vfs.purge()?;
        Ok(())
    }
}

/// Creates a store directory for the owner alone, whatever the umask is: NeroFS refuses a data
/// directory that others can write to.
fn private_dir_all(dir: &std::path::Path) -> Res<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        b.mode(0o700);
    }
    Ok(b.create(dir)?)
}

fn dispatch(a: &Args) -> Res<()> {
    for dir in [&a.journal, &a.meta, &a.data] {
        private_dir_all(dir)?;
    }
    match a.store.as_str() {
        #[cfg(target_os = "linux")]
        "native" => run_job(a, open(a, None, || open_native(a))?),
        "object-plain" => run_job(a, open(a, None, || open_object(a, None))?),
        "object-enc" => {
            let c = crypto()?;
            let data_crypto = Some(Arc::clone(&c));
            run_job(a, open(a, Some(c), || open_object(a, data_crypto))?)
        }
        other => Err(format!("unknown or unavailable store {other}").into()),
    }
}

fn main() -> Res<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().is_some_and(|j| j == "header") {
        println!("{HEADER}");
        return Ok(());
    }
    dispatch(&Args::parse(&argv)?)
}
