// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Rule thresholds. Defaults live in code, each with its source (a section of
//! `research/perf/2026-12-03-speedups.md`, `PERF-ADVISOR.md` §4, or the label "heuristic"), and an
//! `advisor.toml` given with `--thresholds` may override any of them. A key exists only when a rule
//! reads it (R-1.1-3); an unknown key is an error, so a typo never silently changes nothing.

use nerofs_core::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};

/// One threshold as shown in the report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThresholdInfo {
    /// Key in `advisor.toml`.
    pub key: String,
    /// Value in force.
    pub value: f64,
    /// Where the default comes from.
    pub source: String,
    /// Whether `advisor.toml` changed it.
    pub overridden: bool,
}

macro_rules! thresholds {
    ($( $(#[$doc:meta])* $key:ident = $default:expr, $source:expr; )+) => {
        /// The numeric limits the rules compare against.
        #[derive(Debug, Clone, PartialEq)]
        pub struct Thresholds {
            $( $(#[$doc])* pub $key: f64, )+
            overridden: Vec<&'static str>,
        }

        impl Default for Thresholds {
            fn default() -> Self {
                Self { $( $key: $default, )+ overridden: Vec::new() }
            }
        }

        /// The shape of `advisor.toml`: every key optional, unknown keys rejected.
        #[derive(Debug, Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ThresholdsFile {
            $( $key: Option<f64>, )+
        }

        impl Thresholds {
            /// Applies the overrides of a parsed file.
            fn apply(&mut self, file: &ThresholdsFile) -> Result<()> {
                $(
                    if let Some(v) = file.$key {
                        if !v.is_finite() || v < 0.0 {
                            return Err(Error::new(
                                ErrorKind::InvalidConfig,
                                format!("threshold {} must be a finite number >= 0", stringify!($key)),
                            ));
                        }
                        self.$key = v;
                        self.overridden.push(stringify!($key));
                    }
                )+
                Ok(())
            }

            /// Every threshold with its value and source, for the report.
            #[must_use]
            pub fn table(&self) -> Vec<ThresholdInfo> {
                vec![ $( ThresholdInfo {
                    key: stringify!($key).to_owned(),
                    value: self.$key,
                    source: $source.to_owned(),
                    overridden: self.overridden.contains(&stringify!($key)),
                }, )+ ]
            }
        }
    };
}

thresholds! {
    /// `hypervisor.steal`: steal share of all CPU time, percent.
    steal_pct = 10.0, "PERF-ADVISOR §4; rule of thumb from a hosting vendor, research §1.2 (heuristic)";
    /// `cpu.saturated`: PSI cpu `some avg10`, percent.
    cpu_psi_some_pct = 20.0, "PERF-ADVISOR §4; PSI doc gives no saturation value, research §1.1 (heuristic)";
    /// `cpu.saturated`: user plus system share of all vCPUs, percent.
    cpu_busy_pct = 85.0, "PERF-ADVISOR §4 (heuristic)";
    /// `cpu.saturated`: a single CPU at or above this running share counts as hot, percent.
    cpu_hot_core_pct = 95.0, "advisor addition for workloads confined to some CPUs (heuristic)";
    /// `memory.pressure`: PSI memory `some avg10`, percent.
    memory_psi_some_pct = 10.0, "PERF-ADVISOR §4; research §1.1 (heuristic)";
    /// `memory.pressure`: available memory below this share of total, percent.
    memory_available_pct = 10.0, "PERF-ADVISOR §4 (heuristic)";
    /// `memory.pressure`: major faults per second that count as paging.
    memory_majfault_per_s = 10.0, "advisor addition (heuristic)";
    /// `disk.journal_fsync`: fdatasync p99 on the journal store, milliseconds.
    fsync_p99_ms = 2.0, "PERF-ADVISOR §4; research §2.1: about 1 ms fsync was seen on a drive marketed as having PLP and 3.5 ms (300 per second) on a consumer drive (blog sources)";
    /// `disk.journal_fsync`: below this p99 a volatile write cache is not counted against the store, milliseconds.
    plp_evidence_p99_ms = 0.5, "advisor addition: a fast flush is the only evidence of power-loss protection visible from the guest (heuristic)";
    /// `disk.saturated`: device utilisation, percent.
    disk_util_pct = 90.0, "PERF-ADVISOR §4; research §1.3: %util near 100 is only meaningful for single-queue devices, so it is used with queue size and await (R-PA1-17)";
    /// `disk.saturated`: average queue size.
    disk_queue = 4.0, "PERF-ADVISOR §4; research §1.3 (heuristic)";
    /// `disk.saturated`: mean read or write latency that makes a busy queue a backlog, milliseconds.
    disk_await_ms = 5.0, "R-PA1-17; research §1.3 and §7.4 (queue depth high, await rising) (heuristic)";
    /// `disk.saturated`: the same for a rotational device, milliseconds.
    disk_await_rotational_ms = 20.0, "R-PA1-17; a rotational device answers in milliseconds even unloaded (heuristic)";
    /// `disk.saturated`: PSI io `full avg10`, percent.
    io_psi_full_pct = 10.0, "PERF-ADVISOR §4; research §1.1 (heuristic)";
    /// `disk.virtual_settings`: a flush faster than this median on a virtual disk means the host does not make it durable, microseconds.
    virtual_fast_flush_p50_us = 100.0, "advisor addition (R-PA1-19); UNVERIFIED heuristic for a flush the host answers from memory; confirm with a power-cut test, research §8";
    /// `network.saturated`: throughput over link speed, percent.
    net_util_pct = 80.0, "PERF-ADVISOR §4 (heuristic)";
    /// `network.saturated`: drops per second on an interface.
    net_drops_per_s = 1.0, "PERF-ADVISOR §4 (heuristic)";
    /// `network.saturated`: iperf3 retransmits per second.
    net_retransmits_per_s = 10.0, "PERF-ADVISOR §4 (heuristic)";
    /// `network.single_queue`: share of `NET_RX` events on one CPU, percent.
    softirq_concentration_pct = 80.0, "PERF-ADVISOR §4; research §1.4 (heuristic)";
    /// `network.single_queue`: fewest `NET_RX` events in the window for the share to mean anything.
    softirq_min_events = 1000.0, "advisor addition (heuristic)";
    /// `cpu.no_simd`: CRC32C throughput on one core below this is a missing SIMD path, MB/s.
    crc32c_floor_mb_s = 1000.0, "PERF-ADVISOR §4; research §4.2 gives no figure (heuristic)";
}

impl Thresholds {
    /// The defaults with the overrides of an `advisor.toml` text applied.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidConfig`] when the text is not valid TOML, has an unknown key or a
    /// value that is not a finite number of at least zero.
    pub fn from_toml(text: &str) -> Result<Self> {
        let file: ThresholdsFile = toml::from_str(text).map_err(|e| {
            Error::new(
                ErrorKind::InvalidConfig,
                format!("invalid thresholds file: {}", e.message()),
            )
        })?;
        let mut t = Self::default();
        t.apply(&file)?;
        Ok(t)
    }
}
