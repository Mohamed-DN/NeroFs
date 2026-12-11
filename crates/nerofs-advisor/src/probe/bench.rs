// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Built-in benchmarks: `bench.fsync` (the journal's write pattern) and `bench.checksum`.

use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;
use std::time::Instant;

use nerofs_core::{Error, ErrorKind, Result};

use super::{Probe, ProbeCtx, Stage, skipped};
use crate::facts::{ChecksumResult, FactSet, FsyncResult};
use crate::scratch::ScratchDir;

/// Bytes per fsync benchmark operation: one journal record.
pub const BLOCK_BYTES: u64 = 4096;

/// A small deterministic generator for benchmark data (not a source of security randomness).
#[derive(Debug, Clone)]
pub struct XorShift(u64);

impl XorShift {
    /// A generator from a non-zero `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    /// The next value.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// Fills `buf` with pseudo-random bytes.
    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(bytes) {
                *dst = src;
            }
        }
    }
}

/// Nearest-rank percentile of an ascending slice.
#[must_use]
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (p / 100.0 * sorted.len() as f64).ceil() as usize;
    sorted
        .get(rank.saturating_sub(1).min(sorted.len() - 1))
        .copied()
        .unwrap_or(0.0)
}

/// Summarises latencies given in nanoseconds.
#[must_use]
pub fn summarise(store: &str, latencies_ns: &[u64], elapsed_secs: f64) -> FsyncResult {
    let mut us: Vec<f64> = latencies_ns.iter().map(|n| *n as f64 / 1000.0).collect();
    us.sort_by(f64::total_cmp);
    let n = us.len() as f64;
    FsyncResult {
        store: store.to_owned(),
        iterations: latencies_ns.len() as u64,
        block_bytes: BLOCK_BYTES,
        p50_us: percentile(&us, 50.0),
        p99_us: percentile(&us, 99.0),
        max_us: us.last().copied().unwrap_or(0.0),
        mean_us: if n > 0.0 {
            us.iter().sum::<f64>() / n
        } else {
            0.0
        },
        ops_per_s: if elapsed_secs > 0.0 {
            n / elapsed_secs
        } else {
            0.0
        },
    }
}

/// Appends 4 KiB and calls `fdatasync` once per operation at queue depth 1, like the journal
/// (single-shot `fdatasync`, R-1.8-5), and stops early when the byte budget is used up.
///
/// # Errors
///
/// [`ErrorKind::Io`] when a write or sync fails; [`ErrorKind::InvalidArgument`] when the budget
/// allows fewer than 10 operations (a percentile of fewer is meaningless).
pub fn fsync_bench(dir: &ScratchDir, iterations: u32) -> Result<FsyncResult> {
    let path = dir.path().join("fsync.bench");
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    let mut block = vec![0u8; usize::try_from(BLOCK_BYTES).unwrap_or(4096)];
    XorShift::new(0x5EED).fill(&mut block);
    let mut latencies = Vec::with_capacity(iterations as usize);
    let started = Instant::now();
    for i in 0..u64::from(iterations) {
        if !dir.budget().try_reserve(BLOCK_BYTES) {
            break;
        }
        let t = Instant::now();
        file.write_all_at(&block, i * BLOCK_BYTES)?;
        rustix::fs::fdatasync(&file).map_err(std::io::Error::from)?;
        latencies.push(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }
    let elapsed = started.elapsed().as_secs_f64();
    drop(file);
    std::fs::remove_file(&path)?;
    if latencies.len() < 10 {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            format!(
                "--max-bytes allows only {} fsync operations on store {} (need at least 10)",
                latencies.len(),
                dir.name()
            ),
        ));
    }
    Ok(summarise(dir.name(), &latencies, elapsed))
}

/// `bench.fsync`.
#[derive(Debug)]
pub struct FsyncProbe;

impl Probe for FsyncProbe {
    fn name(&self) -> &'static str {
        "bench.fsync"
    }
    fn stage(&self) -> Stage {
        Stage::Bench
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        if ctx.scratch.is_empty() {
            return skipped(
                "no --scratch directory (benchmarks write only to a scratch directory)",
            );
        }
        let mut out = Vec::new();
        for dir in &ctx.scratch {
            out.push(fsync_bench(dir, ctx.fsync_iterations)?);
        }
        Ok(FactSet::Fsync(out))
    }
}

/// CRC32C throughput on the calling thread over a 1 MiB buffer for about 200 ms.
#[must_use]
pub fn checksum_bench() -> ChecksumResult {
    let mut buf = vec![0u8; 1 << 20];
    XorShift::new(0xC0FFEE).fill(&mut buf);
    let mut crc = 0u32;
    let mut bytes = 0u64;
    let started = Instant::now();
    while started.elapsed().as_millis() < 200 {
        crc = crc32c::crc32c_append(crc, &buf);
        bytes += buf.len() as u64;
    }
    let secs = started.elapsed().as_secs_f64();
    // Keeps the checksum result alive so the loop is not optimised away.
    std::hint::black_box(crc);
    ChecksumResult {
        algorithm: "crc32c".to_owned(),
        mb_per_s: if secs > 0.0 {
            bytes as f64 / 1e6 / secs
        } else {
            0.0
        },
        bytes,
    }
}

/// Why the CRC32C benchmark must not run, when it must not: an unoptimised build measures the
/// build profile, not the CPU, and would make `cpu.no_simd` fire (R-PA1-23).
#[must_use]
pub fn checksum_skip_reason(debug_build: bool) -> Option<&'static str> {
    debug_build.then_some(
        "debug build: the CRC32C throughput of an unoptimised build says nothing about the CPU (build with --release)",
    )
}

/// `bench.checksum`.
#[derive(Debug)]
pub struct ChecksumProbe;

impl Probe for ChecksumProbe {
    fn name(&self) -> &'static str {
        "bench.checksum"
    }
    fn stage(&self) -> Stage {
        Stage::Bench
    }
    fn collect(&self, _ctx: &ProbeCtx) -> Result<FactSet> {
        if let Some(reason) = checksum_skip_reason(cfg!(debug_assertions)) {
            return skipped(reason);
        }
        Ok(FactSet::Checksum(checksum_bench()))
    }
}
