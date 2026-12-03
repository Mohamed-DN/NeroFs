// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The NeroFS bottleneck advisor (WP-PA1, `plan/perf/PERF-ADVISOR.md`).
//!
//! It probes a Linux machine, samples it while a workload runs, decides which resource limits
//! the workload and recommends what to change, cheapest first. It **observes and recommends**: it
//! never changes the data path, system settings or the hypervisor, and it writes only inside
//! scratch directories that it checked and empties again.
//!
//! Status: **Implemented** (tool). Only the lab VM has been measured; every threshold is a
//! labelled starting point, not a standard.
//!
//! ```text
//! probes (collect facts) -> facts (typed, JSON) -> rules (verdicts) -> report (JSON + Markdown)
//! ```
//!
//! # Modules
//!
//! - [`probe`]: the [`probe::Probe`] trait and the registry [`probe::all_probes`]; `inventory.*`,
//!   `sample.*`, `bench.*` probes. A probe that cannot run is skipped with its reason.
//! - [`facts`]: the typed facts ([`facts::Facts`]) every probe fills.
//! - [`rules`]: the [`rules::Rule`] trait and the registry [`rules::all_rules`]. A rule never fires
//!   on a missing or skipped fact.
//! - [`thresholds`]: defaults with their sources, overridable with `--thresholds advisor.toml`.
//! - [`scratch`]: the safety rules for everything written (empty directory, byte budget, cleanup).
//! - [`workload`]: the built-in workload generator.
//! - [`report`]: JSON and Markdown output and the scrubber.
//! - [`parse`]: the pure `/proc` and `/sys` parsers, tested on committed fixtures.
//!
//! # JSON report, schema 1
//!
//! `report.json` is one object; `schema` is `1`. A reader must reject another value. New optional
//! fields may be added within schema 1; renaming or removing one needs schema 2.
//!
//! ```text
//! {
//!   "schema": 1,
//!   "tool": { "name": "nerofs-advisor", "version": "<crate version>" },
//!   "generated_utc": "YYYY-MM-DDTHH:MM:SSZ",
//!   "run": {
//!     "mode": "inventory" | "run",
//!     "label": string | null,
//!     "duration_secs": number | null,  "interval_secs": number | null,
//!     "stores": [store role names],    "max_bytes": number | null,
//!     "workload": null | { "kind": "external" | "journal-mixed" | "cached-mixed",
//!                          "threads_per_store": number,
//!                          "stores": [ { "store", "bytes_written", "cap_bytes", "capped",
//!                                        "cap_reached_at_ms": number | null,
//!                                        "journal_ops", "random_reads", "random_writes", "note" } ] },
//!     "thresholds_file": bool
//!   },
//!   "verdict": { "rule": string | null, "bottleneck": string | null,
//!                "confidence": "low" | "medium" | "high" | null, "summary": string },
//!   "findings": [ {
//!       "rule": "hypervisor.steal" | "cpu.saturated" | "memory.pressure" | "disk.journal_fsync"
//!             | "disk.saturated" | "disk.virtual_settings" | "network.saturated"
//!             | "network.single_queue" | "cpu.no_simd" | "none",
//!       "bottleneck": "hypervisor" | "cpu" | "memory" | "journal_latency" | "journal_durability" | "disk" | "network"
//!                   | "nic_irq" | "cpu_features" | "hypervisor_io_path" | "none",
//!       "subject": string | null,
//!       "summary": string,
//!       "confidence": "low" | "medium" | "high",
//!       "evidence": [ { "fact", "value", "threshold": string | null, "crossed": bool } ],
//!       "recommendations": [ { "tier": "T0".."T4", "action", "expected_gain",
//!                              "durability_risk", "research", "commands": [string] } ]
//!   } ],
//!   "facts": {
//!     "cpu" | "memory" | "storage" | "network" | "platform" | "cpu_sample" | "pressure"
//!     | "disk_sample" | "memory_sample" | "network_sample" | "fsync" | "fio" | "checksum"
//!     | "iperf": { "ok": <fact> } | { "skipped": { "reason": string } }
//!   },
//!   "probes": [ { "probe": "inventory.cpu", "status": "ok" | "skipped", "reason": string | null } ],
//!   "thresholds": [ { "key", "value", "source", "overridden" } ],
//!   "not_recommended": [ { "what", "why", "research" } ]
//! }
//! ```
//!
//! `findings` are sorted by confidence, then rule priority; `verdict` repeats the first one.
//! Recommendations are sorted cheapest tier first. The field types of every fact are the structs
//! of [`facts`]. `cpu_sample` carries, besides the busy share of each CPU, its user and system split
//! (`per_cpu_ids`, `per_cpu_busy_pct`, `per_cpu_user_pct`, `per_cpu_system_pct`, same order).
//!
//! Scrubbing: the host name and the user name (whole words), `/home/<name>` paths and IPv4
//! addresses are replaced in string **values** (never in keys) and the output is checked again; a
//! leftover refuses the output. The advisor never reads serial numbers, MAC addresses or mount
//! points, writes no scratch path, and never records the `--peer` address.

pub mod cli;
pub mod facts;
pub mod parse;
pub mod probe;
pub mod report;
pub mod roots;
pub mod rules;
pub mod run;
pub mod scratch;
pub mod thresholds;
pub mod workload;
