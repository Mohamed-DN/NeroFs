// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! I/O backend benchmark (WP-1.7b, R-1.7b-9): drives an [`IoBackend`] directly and prints one CSV
//! row per run. Not shipped; run through `tools/bench/io-backend.sh`, which records the
//! environment and the raw rows.
//!
//! ```text
//! io_backend_bench header
//! io_backend_bench prepare <dir> <file_mib>
//! io_backend_bench <backend> <scenario> <queue_depth> <seconds> <dir> <file_mib> <run>
//! ```
//!
//! Backends: `pool4` (the default blocking pool, 4 threads), `pool16` (16 threads), `uring`
//! (feature `io-uring`). Scenarios: `rand-read-4k` and `rand-write-4k` (uniform random 4 KiB
//! blocks of the prepared file), `seq-read-1m` (the prepared file in 1 MiB blocks, wrapping),
//! `seq-write-1m` (a fresh file, 1 MiB blocks, one `fdatasync` at the end, counted), and
//! `journal-4k` (append 4 KiB, then `fdatasync`, one at a time: the journal's pattern; the queue
//! depth must be 1). `queue_depth` requests are kept in flight; a request's latency is the time
//! from its submission to the return of its wait, waited in submission order. Waiting in submission
//! order adds head-of-line time to a request that finished before an older one, so p99 and
//! p99.9 at queue depths above 1 overstate service latency; throughput and depth-1 latency are
//! not affected. `rand-write-4k` is buffered and never synced: it measures the page-cache copy
//! and dirty-page throttling of each backend, not the disk.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "a benchmark program, not production code: it times with Instant and writes files"
)]

use std::collections::VecDeque;
use std::error::Error;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nerofs_core::id::DatasetId;
use nerofs_storage::{
    BlockingPool, BlockingPoolConfig, IoBackend, IoClass, IoContext, IoFile, Pending, SyncKind,
};

type Res<T> = Result<T, Box<dyn Error>>;

const BLOCK_4K: usize = 4096;
const BLOCK_1M: usize = 1024 * 1024;

fn ctx() -> IoContext {
    IoContext::new(DatasetId::from_bytes([1; 16]), IoClass::Foreground)
}

fn backend(name: &str) -> Res<Arc<dyn IoBackend>> {
    let pool = |threads: usize| -> Res<Arc<dyn IoBackend>> {
        Ok(Arc::new(BlockingPool::new(BlockingPoolConfig {
            threads: threads.try_into()?,
            ..BlockingPoolConfig::default()
        })?))
    };
    match name {
        "pool4" => pool(4),
        "pool16" => pool(16),
        #[cfg(all(target_os = "linux", feature = "io-uring"))]
        "uring" => Ok(Arc::new(nerofs_storage::UringBackend::new(
            nerofs_storage::UringConfig::default(),
        )?)),
        _ => Err(format!("unknown or unavailable backend {name}").into()),
    }
}

/// xorshift64*: deterministic per run, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// Requests in flight, oldest first, with their submission time.
struct Window<T> {
    depth: usize,
    queue: VecDeque<(Instant, Pending<T>)>,
    lat_us: Vec<u32>,
}

impl<T> Window<T> {
    fn new(depth: usize) -> Self {
        Self {
            depth,
            queue: VecDeque::with_capacity(depth),
            lat_us: Vec::new(),
        }
    }

    /// Waits for the oldest request if the window is full, then submits one more, so at most
    /// `depth` requests are ever outstanding (WP-1.7b G2 I-8).
    fn submit(&mut self, f: impl FnOnce() -> Res<Pending<T>>) -> Res<()> {
        if self.queue.len() >= self.depth {
            self.pop()?;
        }
        let submitted = Instant::now();
        let p = f()?;
        self.queue.push_back((submitted, p));
        Ok(())
    }

    fn pop(&mut self) -> Res<()> {
        if let Some((at, p)) = self.queue.pop_front() {
            p.wait()?;
            let us = at.elapsed().as_micros();
            self.lat_us.push(u32::try_from(us).unwrap_or(u32::MAX));
        }
        Ok(())
    }

    fn drain(&mut self) -> Res<()> {
        while !self.queue.is_empty() {
            self.pop()?;
        }
        Ok(())
    }
}

struct Outcome {
    ops: u64,
    bytes: u64,
    elapsed: Duration,
    lat_us: Vec<u32>,
}

fn open_rw(path: &Path, create: bool) -> Res<std::fs::File> {
    Ok(std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(create)
        .open(path)?)
}

fn prepare(dir: &Path, file_mib: u64) -> Res<()> {
    use std::io::Write as _;
    let mut f = open_rw(&dir.join("bench.dat"), true)?;
    let mut block = vec![0u8; BLOCK_1M];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..file_mib {
        for chunk in block.chunks_mut(8) {
            let v = rng.next().to_ne_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        f.write_all(&block)?;
    }
    f.sync_all()?;
    Ok(())
}

fn run(
    b: &dyn IoBackend,
    scenario: &str,
    qd: usize,
    secs: u64,
    dir: &Path,
    file_mib: u64,
    run_no: u64,
) -> Res<Outcome> {
    let deadline = Duration::from_secs(secs);
    let blocks_4k = file_mib * (BLOCK_1M / BLOCK_4K) as u64;
    let mut rng = Rng(0x1234_5678_9abc_def0 ^ run_no.wrapping_mul(0x9e37_79b9));
    let (mut ops, mut bytes) = (0u64, 0u64);
    let start = Instant::now();
    let lat_us = match scenario {
        "rand-read-4k" | "seq-read-1m" => {
            let file = IoFile::new(open_rw(&dir.join("bench.dat"), false)?);
            let seq = scenario == "seq-read-1m";
            let blocks_1m = file_mib;
            let mut w = Window::new(qd);
            let mut next = 0u64;
            while start.elapsed() < deadline {
                let (at, len) = if seq {
                    let a = (next % blocks_1m) * BLOCK_1M as u64;
                    next += 1;
                    (a, BLOCK_1M)
                } else {
                    ((rng.next() % blocks_4k) * BLOCK_4K as u64, BLOCK_4K)
                };
                w.submit(|| Ok(b.read_at(ctx(), &file, at, len)?))?;
                ops += 1;
                bytes += len as u64;
            }
            w.drain()?;
            w.lat_us
        }
        "rand-write-4k" => {
            let file = IoFile::new(open_rw(&dir.join("bench.dat"), false)?);
            let mut w = Window::new(qd);
            while start.elapsed() < deadline {
                let at = (rng.next() % blocks_4k) * BLOCK_4K as u64;
                let data = vec![(ops % 251) as u8; BLOCK_4K];
                w.submit(|| Ok(b.write_at(ctx(), &file, at, data)?))?;
                ops += 1;
                bytes += BLOCK_4K as u64;
            }
            w.drain()?;
            w.lat_us
        }
        "seq-write-1m" => {
            let file = IoFile::new(open_rw(&dir.join("seq.dat"), true)?);
            let mut w = Window::new(qd);
            let mut at = 0u64;
            while start.elapsed() < deadline {
                let data = vec![(ops % 251) as u8; BLOCK_1M];
                w.submit(|| Ok(b.write_at(ctx(), &file, at, data)?))?;
                at += BLOCK_1M as u64;
                ops += 1;
                bytes += BLOCK_1M as u64;
            }
            w.drain()?;
            b.sync(ctx(), &file, SyncKind::Data)?.wait()?;
            w.lat_us
        }
        "journal-4k" => {
            if qd != 1 {
                return Err("journal-4k runs at queue depth 1".into());
            }
            let file = IoFile::new(open_rw(&dir.join("journal.dat"), true)?);
            let mut lat = Vec::new();
            let mut at = 0u64;
            while start.elapsed() < deadline {
                let t = Instant::now();
                b.write_at(ctx(), &file, at, vec![(ops % 251) as u8; BLOCK_4K])?
                    .wait()?;
                b.sync(ctx(), &file, SyncKind::Data)?.wait()?;
                lat.push(u32::try_from(t.elapsed().as_micros()).unwrap_or(u32::MAX));
                at += BLOCK_4K as u64;
                ops += 1;
                bytes += BLOCK_4K as u64;
            }
            lat
        }
        _ => return Err(format!("unknown scenario {scenario}").into()),
    };
    Ok(Outcome {
        ops,
        bytes,
        elapsed: start.elapsed(),
        lat_us,
    })
}

fn percentile(sorted: &[u32], p: f64) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("header") => {
            println!(
                "backend,scenario,queue_depth,run,seconds,ops,bytes,ops_per_s,mib_per_s,p50_us,p99_us,p999_us,max_us"
            );
            Ok(())
        }
        Some("prepare") if args.len() == 3 => prepare(Path::new(&args[1]), args[2].parse()?),
        Some(_) if args.len() == 7 => {
            let (name, scenario) = (&args[0], &args[1]);
            let qd: usize = args[2].parse()?;
            let secs: u64 = args[3].parse()?;
            let dir = Path::new(&args[4]);
            let file_mib: u64 = args[5].parse()?;
            let run_no: u64 = args[6].parse()?;
            if qd == 0 || secs == 0 || file_mib == 0 {
                return Err("queue depth, seconds and file size must be above 0".into());
            }
            let b = backend(name)?;
            let mut o = run(&*b, scenario, qd, secs, dir, file_mib, run_no)?;
            drop(b);
            o.lat_us.sort_unstable();
            let s = o.elapsed.as_secs_f64();
            println!(
                "{name},{scenario},{qd},{run_no},{s:.3},{},{},{:.1},{:.2},{},{},{},{}",
                o.ops,
                o.bytes,
                o.ops as f64 / s,
                o.bytes as f64 / s / BLOCK_1M as f64,
                percentile(&o.lat_us, 0.50),
                percentile(&o.lat_us, 0.99),
                percentile(&o.lat_us, 0.999),
                o.lat_us.last().copied().unwrap_or(0),
            );
            Ok(())
        }
        _ => Err("usage: see the module docs of io_backend_bench".into()),
    }
}
