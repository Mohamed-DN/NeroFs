// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The built-in workload generator for `run --workload <name>`.
//!
//! It writes only inside the scratch directories, and every write is reserved against the
//! store's byte budget first; when the budget is used up the writers stop and the report says so.
//!
//! Per store it runs one **journal thread** (append 4 KiB, single-shot `fdatasync`, one at a time:
//! the journal pattern) and `threads` **random threads** doing 4 KiB reads and writes at random
//! offsets of a small file:
//!
//! - `journal-mixed`: one write in four, and the page cache is dropped for the file every few
//!   operations, so reads reach the device;
//! - `cached-mixed`: one write in 64 and the cache is kept, so the random threads run flat out
//!   from memory. This is a CPU stress variant, used to show the CPU rules.

use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use nerofs_core::Result;
use serde::{Deserialize, Serialize};

use crate::probe::bench::{BLOCK_BYTES, XorShift};
use crate::scratch::ScratchDir;

/// Which workload fills the sampling window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadKind {
    /// Real clients generate the load; the advisor only samples.
    External,
    /// Journal pattern plus random reads and writes that reach the device.
    JournalMixed,
    /// Journal pattern plus random reads and writes served from the page cache.
    CachedMixed,
}

impl WorkloadKind {
    /// Parses the `--workload` value.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "external" => Some(Self::External),
            "journal-mixed" => Some(Self::JournalMixed),
            "cached-mixed" => Some(Self::CachedMixed),
            _ => None,
        }
    }

    /// The name as printed in the report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::JournalMixed => "journal-mixed",
            Self::CachedMixed => "cached-mixed",
        }
    }
}

/// What the generator did on one store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreWorkload {
    /// Store role.
    pub store: String,
    /// Bytes reserved (written) on the store, including the preparation of the random file.
    pub bytes_written: u64,
    /// The `--max-bytes` cap.
    pub cap_bytes: u64,
    /// Whether the cap stopped any writer.
    pub capped: bool,
    /// Milliseconds after the load started when the cap first stopped a writer; the rest of the
    /// window no longer matched the named workload. `None` when the cap was never reached.
    #[serde(default)]
    pub cap_reached_at_ms: Option<u64>,
    /// Journal appends with `fdatasync`.
    pub journal_ops: u64,
    /// Random 4 KiB reads.
    pub random_reads: u64,
    /// Random 4 KiB writes.
    pub random_writes: u64,
    /// Why the random threads did not run, when they did not.
    pub note: Option<String>,
}

/// Largest random file per store.
const MAX_REGION: u64 = 16 << 20;
/// Smallest random file worth running.
const MIN_REGION: u64 = 1 << 20;

struct Counters {
    started: Instant,
    journal_ops: AtomicU64,
    reads: AtomicU64,
    writes: AtomicU64,
    capped: AtomicBool,
    /// Milliseconds after `started` of the first cap hit, plus one; 0 means never.
    capped_at_ms: AtomicU64,
}

impl Counters {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            journal_ops: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            capped: AtomicBool::new(false),
            capped_at_ms: AtomicU64::new(0),
        }
    }

    /// Records that the cap stopped a writer; the first call also stamps the time.
    fn cap_hit(&self) {
        self.capped.store(true, Ordering::Release);
        let ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let _ = self.capped_at_ms.compare_exchange(
            0,
            ms.saturating_add(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

/// Runs the generator on every store until `stop` is set; returns what it did. `ready` is set once
/// the files are prepared and the load starts, so the sampler does not count the preparation.
///
/// # Errors
///
/// An I/O error while preparing a store's files. Errors inside a running thread end that thread
/// and are not fatal for the run.
pub fn run(
    scratch: &[ScratchDir],
    kind: WorkloadKind,
    threads: u32,
    ready: &AtomicBool,
    stop: &AtomicBool,
) -> Result<Vec<StoreWorkload>> {
    if kind == WorkloadKind::External {
        ready.store(true, Ordering::Release);
        return Ok(Vec::new());
    }
    let write_every: u64 = if kind == WorkloadKind::JournalMixed {
        4
    } else {
        64
    };
    let drop_cache = kind == WorkloadKind::JournalMixed;
    let mut prepared = Vec::new();
    for dir in scratch {
        prepared.push(prepare(dir)?);
    }
    let counters: Vec<Counters> = scratch.iter().map(|_| Counters::new()).collect();
    ready.store(true, Ordering::Release);
    std::thread::scope(|scope| {
        for ((dir, region), c) in scratch.iter().zip(&prepared).zip(&counters) {
            scope.spawn(move || journal_thread(dir, c, stop));
            if *region > 0 {
                for t in 0..threads {
                    scope.spawn(move || {
                        random_thread(dir, *region, u64::from(t), write_every, drop_cache, c, stop);
                    });
                }
            }
        }
    });
    Ok(scratch
        .iter()
        .zip(&prepared)
        .zip(&counters)
        .map(|((dir, region), c)| StoreWorkload {
            store: dir.name().to_owned(),
            bytes_written: dir.budget().used(),
            cap_bytes: dir.budget().cap(),
            capped: c.capped.load(Ordering::Acquire),
            cap_reached_at_ms: match c.capped_at_ms.load(Ordering::Acquire) {
                0 => None,
                ms => Some(ms - 1),
            },
            journal_ops: c.journal_ops.load(Ordering::Acquire),
            random_reads: c.reads.load(Ordering::Acquire),
            random_writes: c.writes.load(Ordering::Acquire),
            note: (*region == 0).then(|| {
                "--max-bytes too small for the random file: only the journal pattern ran".to_owned()
            }),
        })
        .collect())
}

/// Writes the random file; returns its size, or 0 when the budget is too small for one.
fn prepare(dir: &ScratchDir) -> Result<u64> {
    let region = (dir.budget().remaining() / 8).min(MAX_REGION) & !(MIN_REGION - 1);
    if region < MIN_REGION || !dir.budget().try_reserve(region) {
        return Ok(0);
    }
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dir.path().join("workload-random.dat"))?;
    let mut rng = XorShift::new(0xDA7A);
    let mut chunk = vec![0u8; 1 << 20];
    for i in 0..(region / MIN_REGION) {
        rng.fill(&mut chunk);
        file.write_all_at(&chunk, i * MIN_REGION)?;
    }
    rustix::fs::fdatasync(&file).map_err(std::io::Error::from)?;
    Ok(region)
}

fn journal_thread(dir: &ScratchDir, c: &Counters, stop: &AtomicBool) {
    let Ok(file) = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dir.path().join("workload-journal.log"))
    else {
        return;
    };
    let mut block = vec![0u8; usize::try_from(BLOCK_BYTES).unwrap_or(4096)];
    XorShift::new(0x10C).fill(&mut block);
    let mut offset = 0u64;
    while !stop.load(Ordering::Acquire) {
        if !dir.budget().try_reserve(BLOCK_BYTES) {
            c.cap_hit();
            return;
        }
        let done =
            file.write_all_at(&block, offset).is_ok() && rustix::fs::fdatasync(&file).is_ok();
        if !done {
            return;
        }
        offset += BLOCK_BYTES;
        c.journal_ops.fetch_add(1, Ordering::AcqRel);
    }
}

fn random_thread(
    dir: &ScratchDir,
    region: u64,
    index: u64,
    write_every: u64,
    drop_cache: bool,
    c: &Counters,
    stop: &AtomicBool,
) {
    let Ok(file) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.path().join("workload-random.dat"))
    else {
        return;
    };
    let blocks = region / BLOCK_BYTES;
    let mut rng = XorShift::new(0xBEEF + index);
    let mut buf = vec![0u8; usize::try_from(BLOCK_BYTES).unwrap_or(4096)];
    rng.fill(&mut buf);
    let mut ops = 0u64;
    while !stop.load(Ordering::Acquire) {
        let offset = (rng.next_u64() % blocks) * BLOCK_BYTES;
        let want_write = rng.next_u64().is_multiple_of(write_every);
        if want_write && dir.budget().try_reserve(BLOCK_BYTES) {
            if file.write_all_at(&buf, offset).is_err() {
                return;
            }
            c.writes.fetch_add(1, Ordering::AcqRel);
        } else {
            if want_write {
                c.cap_hit();
            }
            if file.read_exact_at(&mut buf, offset).is_err() {
                return;
            }
            c.reads.fetch_add(1, Ordering::AcqRel);
        }
        ops += 1;
        if drop_cache && index == 0 && ops.is_multiple_of(64) {
            // Clean pages only: after the journal's and writers' flushes this makes reads reach
            // the device. A failure just means the reads may be served from cache.
            let _ = rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed);
        }
    }
}
