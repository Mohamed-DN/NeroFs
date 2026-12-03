// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Probes collect facts. Each probe is one type implementing [`Probe`]; the registry
//! [`all_probes`] lists them, so adding a probe is one file and one line there.
//!
//! A probe that cannot run (missing tool, missing file, no permission, not Linux, not asked for)
//! returns [`FactSet::Skipped`] with the reason. The runner records it and no rule fires on the
//! missing data.

pub mod bench;
pub mod external;
pub mod inventory;
pub mod sample;

use std::path::PathBuf;

use nerofs_core::Result;

use crate::facts::{FactSet, Facts};
use crate::roots::Roots;
use crate::scratch::ScratchDir;

/// When in a run a probe executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Static facts, before any load.
    Inventory,
    /// Benchmarks on an idle machine, before the workload starts.
    Bench,
    /// Computed from the sampling window, after the workload ran.
    Sample,
}

/// A named store the advisor looks at (`journal`, `metadata`, `data`, or `scratch`).
#[derive(Debug, Clone)]
pub struct StoreSpec {
    /// Role name.
    pub name: String,
    /// A directory on the store. Never written in inventory mode.
    pub path: PathBuf,
}

/// How much fio to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FioMode {
    /// Do not run fio.
    Off,
    /// Short jobs.
    Quick,
    /// Full jobs.
    Full,
}

impl FioMode {
    /// Parses the `--fio` value.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "off" => Some(Self::Off),
            "quick" => Some(Self::Quick),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Everything a probe may use.
#[derive(Debug)]
pub struct ProbeCtx {
    /// Where `/proc` and `/sys` are.
    pub roots: Roots,
    /// The stores to look at (the scratch directories in a run).
    pub stores: Vec<StoreSpec>,
    /// Prepared scratch directories (empty in inventory mode: nothing is written).
    pub scratch: Vec<ScratchDir>,
    /// Facts collected so far, for probes that need an earlier probe's result.
    pub facts: Facts,
    /// The sampling window, once it ran.
    pub series: Option<sample::SampleSeries>,
    /// Operations of the fsync benchmark per store.
    pub fsync_iterations: u32,
    /// fio mode.
    pub fio: FioMode,
    /// iperf3 peer (`HOST` or `HOST:PORT`); never written to a report.
    pub peer: Option<String>,
    /// iperf3 test length in seconds.
    pub iperf_secs: u32,
}

impl ProbeCtx {
    /// A context over `roots` with no stores and nothing optional switched on.
    #[must_use]
    pub fn new(roots: Roots) -> Self {
        Self {
            roots,
            stores: Vec::new(),
            scratch: Vec::new(),
            facts: Facts::default(),
            series: None,
            fsync_iterations: 2000,
            fio: FioMode::Off,
            peer: None,
            iperf_secs: 5,
        }
    }
}

/// One source of facts.
pub trait Probe {
    /// Stable name (`inventory.cpu`), used in the report.
    fn name(&self) -> &'static str;
    /// When the probe runs.
    fn stage(&self) -> Stage;
    /// Collects the facts.
    ///
    /// # Errors
    ///
    /// An unexpected failure; the runner turns it into a skipped probe with the error text.
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet>;
}

/// A skipped result with a reason.
pub(crate) fn skipped(reason: impl Into<String>) -> Result<FactSet> {
    Ok(FactSet::Skipped(reason.into()))
}

/// Every probe, in the order they run.
#[must_use]
pub fn all_probes() -> Vec<Box<dyn Probe>> {
    vec![
        Box::new(inventory::CpuProbe),
        Box::new(inventory::MemoryProbe),
        Box::new(inventory::StorageProbe),
        Box::new(inventory::NetworkProbe),
        Box::new(inventory::PlatformProbe),
        Box::new(bench::FsyncProbe),
        Box::new(external::FioProbe),
        Box::new(bench::ChecksumProbe),
        Box::new(external::IperfProbe),
        Box::new(sample::CpuSampleProbe),
        Box::new(sample::PressureProbe),
        Box::new(sample::DiskSampleProbe),
        Box::new(sample::MemorySampleProbe),
        Box::new(sample::NetworkSampleProbe),
    ]
}
