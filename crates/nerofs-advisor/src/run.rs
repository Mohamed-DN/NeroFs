// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Orchestration: probes, then the sampling window around the workload, then rules and report.
//!
//! Order of a `run`: prepare and check the scratch directories (nothing is written if one is
//! refused), inventory probes, benchmarks on the idle machine, the sampling window with the
//! workload, the sample probes, cleanup, rules.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nerofs_core::{Error, ErrorKind, Result};

use crate::facts::{FactSet, Facts, ProbeStatus};
use crate::probe::{FioMode, ProbeCtx, Stage, StoreSpec, all_probes, sample};
use crate::report::{Report, RunInfo, WorkloadInfo, utc_timestamp};
use crate::roots::Roots;
use crate::rules;
use crate::scratch::ScratchDir;
use crate::thresholds::Thresholds;
use crate::workload::{self, WorkloadKind};

/// Options of a sampling run.
#[derive(Debug)]
pub struct RunOptions {
    /// Where `/proc` and `/sys` are.
    pub roots: Roots,
    /// Scratch directories by store role.
    pub stores: Vec<StoreSpec>,
    /// Byte cap per store.
    pub max_bytes: u64,
    /// Sampling window.
    pub duration: Duration,
    /// Sampling interval.
    pub interval: Duration,
    /// The workload.
    pub workload: WorkloadKind,
    /// Random-I/O threads per store.
    pub threads: u32,
    /// fio mode.
    pub fio: FioMode,
    /// iperf3 peer.
    pub peer: Option<String>,
    /// fsync benchmark operations per store.
    pub fsync_iterations: u32,
    /// Thresholds in force.
    pub thresholds: Thresholds,
    /// Whether they came from a file.
    pub thresholds_file: bool,
    /// Optional label.
    pub label: Option<String>,
}

/// A finished report and the problems that did not stop the run (a failed cleanup).
#[derive(Debug)]
pub struct Outcome {
    /// The report.
    pub report: Report,
    /// Problems to show the operator; a non-empty list makes the exit status non-zero.
    pub warnings: Vec<String>,
}

fn now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    utc_timestamp(secs)
}

fn run_stage(ctx: &mut ProbeCtx, facts: &mut Facts, statuses: &mut Vec<ProbeStatus>, stage: Stage) {
    for probe in all_probes().iter().filter(|p| p.stage() == stage) {
        let outcome = probe.collect(ctx);
        statuses.push(facts.absorb(probe.name(), outcome));
        ctx.facts = facts.clone();
    }
}

/// Collects the inventory only. Read-only: nothing is written and nothing is sampled.
#[must_use]
pub fn inventory(
    roots: Roots,
    stores: Vec<StoreSpec>,
    thresholds: &Thresholds,
    label: Option<String>,
) -> Report {
    let mut ctx = ProbeCtx::new(roots);
    let names: Vec<String> = stores.iter().map(|s| s.name.clone()).collect();
    ctx.stores = stores;
    let mut facts = Facts::default();
    let mut statuses = Vec::new();
    run_stage(&mut ctx, &mut facts, &mut statuses, Stage::Inventory);
    for probe in all_probes()
        .iter()
        .filter(|p| p.stage() != Stage::Inventory)
    {
        let skipped = Ok(FactSet::Skipped("not run in inventory mode".to_owned()));
        statuses.push(facts.absorb(probe.name(), skipped));
    }
    let findings = rules::evaluate(&facts, thresholds);
    Report::new(
        RunInfo {
            mode: "inventory".to_owned(),
            label,
            duration_secs: None,
            interval_secs: None,
            stores: names,
            max_bytes: None,
            workload: None,
            thresholds_file: false,
        },
        facts,
        statuses,
        thresholds.table(),
        findings,
        now_utc(),
    )
}

/// Runs the whole advisor: probes, the sampling window with the workload, rules and report.
///
/// # Errors
///
/// A refused scratch directory ([`ErrorKind::InvalidArgument`]) before anything is written, or
/// a failure of the workload's own setup.
pub fn run(opts: RunOptions) -> Result<Outcome> {
    let mut seen = std::collections::BTreeSet::new();
    for s in &opts.stores {
        if !seen.insert(s.name.as_str()) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!(
                    "store name {} is used twice; give each --scratch its own NAME=DIR",
                    s.name
                ),
            ));
        }
    }
    // Check every directory before any of them is touched: a refusal leaves nothing behind.
    let mut scratch = Vec::new();
    for s in &opts.stores {
        match ScratchDir::prepare(&s.name, &s.path, opts.max_bytes) {
            Ok(dir) => scratch.push(dir),
            Err(e) => {
                // Nothing was written yet; the refusal says more than a failed cleanup would.
                cleanup(&mut scratch, &mut Vec::new());
                return Err(e);
            }
        }
    }
    let mut ctx = ProbeCtx::new(opts.roots.clone());
    ctx.stores = opts.stores.clone();
    ctx.scratch = scratch;
    ctx.fsync_iterations = opts.fsync_iterations;
    ctx.fio = opts.fio;
    ctx.peer = opts.peer.clone();

    let mut facts = Facts::default();
    let mut statuses = Vec::new();
    run_stage(&mut ctx, &mut facts, &mut statuses, Stage::Inventory);
    run_stage(&mut ctx, &mut facts, &mut statuses, Stage::Bench);

    let stop = AtomicBool::new(false);
    let ready = AtomicBool::new(false);
    let (series, workload_result) = std::thread::scope(|scope| {
        let scratch = &ctx.scratch;
        let (stop, ready) = (&stop, &ready);
        let handle = scope.spawn(move || {
            let result = workload::run(scratch, opts.workload, opts.threads, ready, stop);
            // A failed setup must not leave the sampler waiting.
            ready.store(true, Ordering::Release);
            result
        });
        while !ready.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let series = sample::collect(&opts.roots, opts.duration, opts.interval);
        stop.store(true, Ordering::Release);
        let result = handle
            .join()
            .unwrap_or_else(|_| Err(Error::new(ErrorKind::Io, "the workload thread panicked")));
        (series, result)
    });
    let workload_stats = match workload_result {
        Ok(stats) => stats,
        Err(e) => {
            let mut warnings = Vec::new();
            cleanup(&mut ctx.scratch, &mut warnings);
            return Err(Error::new(
                ErrorKind::Io,
                format!(
                    "the workload could not start: {e}{}",
                    if warnings.is_empty() {
                        String::new()
                    } else {
                        " (cleanup also failed)".to_owned()
                    }
                ),
            ));
        }
    };

    ctx.series = Some(series);
    run_stage(&mut ctx, &mut facts, &mut statuses, Stage::Sample);

    let mut warnings = Vec::new();
    cleanup(&mut ctx.scratch, &mut warnings);

    let findings = rules::evaluate(&facts, &opts.thresholds);
    let report = Report::new(
        RunInfo {
            mode: "run".to_owned(),
            label: opts.label.clone(),
            duration_secs: Some(opts.duration.as_secs()),
            interval_secs: Some(opts.interval.as_secs()),
            stores: opts.stores.iter().map(|s| s.name.clone()).collect(),
            max_bytes: Some(opts.max_bytes),
            workload: Some(WorkloadInfo {
                kind: opts.workload,
                threads_per_store: opts.threads,
                stores: workload_stats,
            }),
            thresholds_file: opts.thresholds_file,
        },
        facts,
        statuses,
        opts.thresholds.table(),
        findings,
        now_utc(),
    );
    Ok(Outcome { report, warnings })
}

fn cleanup(scratch: &mut [ScratchDir], warnings: &mut Vec<String>) {
    // The last one first: one may have been made inside another.
    for dir in scratch.iter_mut().rev() {
        if let Err(e) = dir.cleanup() {
            warnings.push(format!(
                "cleanup of the scratch directory of store {} failed: {e}",
                dir.name()
            ));
        }
    }
}
