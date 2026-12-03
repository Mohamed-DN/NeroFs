// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Rules turn facts into verdicts. A rule reads [`Facts`] and [`Thresholds`] and returns a
//! [`Finding`] or nothing. **A rule never fires on a fact that is missing or skipped**: it returns
//! `None` unless every fact it needs for the arm that would fire is present.
//!
//! Every recommendation carries its tier, an expected gain only when the research document gives
//! a sourced figure (otherwise "unquantified"), the durability risk and the research section it
//! rests on. Rules are registered in [`all_rules`]; adding one is one type and one line there.

use serde::{Deserialize, Serialize};

use crate::facts::{DeviceKind, Facts, IoUringState, StorageDevice, WriteCache};
use crate::thresholds::Thresholds;

/// How cheap a change is; recommendations are ordered `T0` first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Tier {
    /// Configuration or client side.
    T0,
    /// A NeroFS feature.
    T1,
    /// A VM resize or hypervisor setting (printed as operator commands, never run).
    T2,
    /// Hardware.
    T3,
    /// Host migration.
    T4,
}

/// How sure the rule is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// One weak signal or a heuristic.
    Low,
    /// One signal.
    Medium,
    /// Two independent signals agree.
    High,
}

/// The resource a finding blames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bottleneck {
    /// The host is short of CPU for this VM.
    Hypervisor,
    /// CPU.
    Cpu,
    /// Memory.
    Memory,
    /// Journal commit latency (`fdatasync`).
    JournalLatency,
    /// A disk (the finding names the store).
    Disk,
    /// Network throughput or loss.
    Network,
    /// NIC queue or interrupt distribution.
    NicIrq,
    /// Missing CPU features (no SIMD checksum).
    CpuFeatures,
    /// The virtual disk path of the hypervisor.
    HypervisorIoPath,
    /// Nothing is limiting at this load.
    None,
}

/// One measurement and the limit it was compared with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// The fact (`sample.cpu steal_pct`).
    pub fact: String,
    /// The measured value, with its unit.
    pub value: String,
    /// The threshold, with its key, when one applies.
    pub threshold: Option<String>,
    /// Whether the value crossed the threshold.
    pub crossed: bool,
}

impl Evidence {
    fn new(fact: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            fact: fact.into(),
            value: value.into(),
            threshold: None,
            crossed: false,
        }
    }

    fn vs(mut self, key: &str, limit: f64, unit: &str, crossed: bool) -> Self {
        self.threshold = Some(format!("{key} = {}{unit}", num(limit)));
        self.crossed = crossed;
        self
    }
}

/// One thing to change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recommendation {
    /// Cost tier.
    pub tier: Tier,
    /// What to do.
    pub action: String,
    /// Expected gain: a sourced figure or "unquantified".
    pub expected_gain: String,
    /// What it risks for durability.
    pub durability_risk: String,
    /// Research section the recommendation rests on.
    pub research: String,
    /// Commands for the operator to run (templates; the advisor never runs them).
    pub commands: Vec<String>,
}

impl Recommendation {
    fn new(tier: Tier, action: &str, gain: &str, risk: &str, research: &str) -> Self {
        Self {
            tier,
            action: action.to_owned(),
            expected_gain: gain.to_owned(),
            durability_risk: risk.to_owned(),
            research: research.to_owned(),
            commands: Vec::new(),
        }
    }

    fn cmd(mut self, command: &str) -> Self {
        self.commands.push(command.to_owned());
        self
    }
}

/// A verdict of one rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Rule id (`disk.saturated`).
    pub rule: String,
    /// The blamed resource.
    pub bottleneck: Bottleneck,
    /// The store, interface or device the finding is about.
    pub subject: Option<String>,
    /// One sentence.
    pub summary: String,
    /// How sure the rule is.
    pub confidence: Confidence,
    /// The measurements behind it.
    pub evidence: Vec<Evidence>,
    /// What to do, cheapest first.
    pub recommendations: Vec<Recommendation>,
}

/// Something the advisor deliberately does not recommend.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NotRecommended {
    /// The thing.
    pub what: String,
    /// Why not.
    pub why: String,
    /// Research section.
    pub research: String,
}

/// One bottleneck rule.
pub trait Rule {
    /// Stable id (`hypervisor.steal`).
    fn id(&self) -> &'static str;
    /// The finding, or `None` when the rule does not fire or lacks the facts to decide.
    fn evaluate(&self, facts: &Facts, thresholds: &Thresholds) -> Option<Finding>;
}

/// Every rule, in priority order for equal confidence.
#[must_use]
pub fn all_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(HypervisorSteal),
        Box::new(CpuSaturated),
        Box::new(MemoryPressure),
        Box::new(JournalFsync),
        Box::new(DiskSaturated),
        Box::new(DiskVirtualSettings),
        Box::new(NetworkSaturated),
        Box::new(NetworkSingleQueue),
        Box::new(CpuNoSimd),
    ]
}

/// Runs every rule; the findings come sorted by confidence (high first), then rule order. When
/// nothing fires and the CPU was sampled, the single `none` finding is returned.
#[must_use]
pub fn evaluate(facts: &Facts, thresholds: &Thresholds) -> Vec<Finding> {
    let mut findings: Vec<Finding> = all_rules()
        .iter()
        .filter_map(|r| r.evaluate(facts, thresholds))
        .collect();
    findings.sort_by_key(|f| std::cmp::Reverse(f.confidence));
    for f in &mut findings {
        f.recommendations.sort_by_key(|r| r.tier);
    }
    if findings.is_empty() && facts.cpu_sample.get().is_some() {
        findings.push(none_finding());
    }
    findings
}

fn none_finding() -> Finding {
    Finding {
        rule: "none".to_owned(),
        bottleneck: Bottleneck::None,
        subject: None,
        summary: "No resource is limiting at this load.".to_owned(),
        confidence: Confidence::Medium,
        evidence: Vec::new(),
        recommendations: vec![Recommendation::new(
            Tier::T0,
            "Raise the load, or look at latency inside NeroFS (per-stage metrics, planned).",
            "unquantified",
            "none",
            "PERF-ADVISOR §4",
        )],
    }
}

/// What the advisor never recommends, with the reason.
#[must_use]
pub fn not_recommended() -> Vec<NotRecommended> {
    let item = |what: &str, why: &str, research: &str| NotRecommended {
        what: what.to_owned(),
        why: why.to_owned(),
        research: research.to_owned(),
    };
    vec![
        item(
            "Write-back cache modes that acknowledge fsync before the data is durable (Proxmox cache=writeback or unsafe, a host or device cache without power-loss protection)",
            "fsync returns before the data is on stable media: a power cut loses acknowledged writes. Verify with a power-cut test, not a benchmark.",
            "§8, §1.5",
        ),
        item(
            "bcache or dm-cache in write-back mode under the journal",
            "Losing the cache device can corrupt the file system. Write-through only, and only for read caching of the data plane.",
            "§2.7, §8",
        ),
        item(
            "io_uring SQPOLL",
            "No raw-IOPS win in the one 2026 preprint on virtual NVMe (not peer reviewed), and it burns a vCPU.",
            "§2.4",
        ),
        item(
            "GPU, GPUDirect Storage, DPU",
            "No source shows a GPU speeding up NFS, SMB or S3 serving; data crosses PCIe twice for little work per byte.",
            "§4.6",
        ),
        item(
            "Intel QAT or DSA offload",
            "Vendor claims only, special CPU SKUs and passthrough; no independent storage benchmark found.",
            "§4.5",
        ),
        item(
            "SPDK, NFS over RDMA, io_uring zero-copy receive, ZNS, persistent memory or CXL",
            "Need dedicated devices or NICs that a virtio VM does not offer, or have no modern evidence for a file server.",
            "§2.5, §2.6, §2.8, §3",
        ),
    ]
}

fn num(v: f64) -> String {
    if (v - v.round()).abs() < 1e-9 {
        format!("{v:.0}")
    } else {
        format!("{v:.1}")
    }
}

fn store_device<'a>(facts: &'a Facts, store: &str) -> Option<&'a StorageDevice> {
    facts
        .storage
        .get()?
        .iter()
        .find(|d| d.store.as_deref() == Some(store))
}

fn io_uring_usable(facts: &Facts) -> bool {
    facts
        .platform
        .get()
        .is_none_or(|p| p.io_uring != IoUringState::Disabled)
}

// ---------------------------------------------------------------------------------------------

/// `hypervisor.steal`.
#[derive(Debug)]
pub struct HypervisorSteal;

impl Rule for HypervisorSteal {
    fn id(&self) -> &'static str {
        "hypervisor.steal"
    }
    fn evaluate(&self, facts: &Facts, t: &Thresholds) -> Option<Finding> {
        let cpu = facts.cpu_sample.get()?;
        if cpu.steal_pct < t.steal_pct {
            return None;
        }
        let mut evidence = vec![
            Evidence::new("sample.cpu steal_pct", format!("{}%", num(cpu.steal_pct))).vs(
                "steal_pct",
                t.steal_pct,
                "%",
                true,
            ),
            Evidence::new(
                "sample.cpu max_interval_steal_pct",
                format!("{}%", num(cpu.max_interval_steal_pct)),
            ),
        ];
        let waiting = facts
            .pressure
            .get()
            .and_then(|p| p.cpu.as_ref())
            .map(|p| p.some_avg10_mean);
        let confirmed = waiting.is_some_and(|w| w >= t.cpu_psi_some_pct);
        if let Some(w) = waiting {
            evidence.push(
                Evidence::new(
                    "sample.pressure cpu some_avg10_mean",
                    format!("{}%", num(w)),
                )
                .vs("cpu_psi_some_pct", t.cpu_psi_some_pct, "%", confirmed),
            );
        }
        Some(Finding {
            rule: self.id().to_owned(),
            bottleneck: Bottleneck::Hypervisor,
            subject: None,
            summary: "The host takes CPU time this VM needs (steal): contention on the hypervisor, not a NeroFS problem.".to_owned(),
            confidence: if confirmed { Confidence::High } else { Confidence::Medium },
            evidence,
            recommendations: vec![
                Recommendation::new(
                    Tier::T4,
                    "Move the VM to a less loaded host, or reduce the other guests on this host.",
                    "unquantified",
                    "none",
                    "§1.2",
                ),
                Recommendation::new(
                    Tier::T2,
                    "Give the VM more scheduling weight or dedicated cores (operator action on the hypervisor; the advisor does not run it).",
                    "unquantified",
                    "none",
                    "§1.2",
                )
                .cmd("qm set <vmid> --cpuunits <higher weight>   # template; check the syntax for your Proxmox version"),
            ],
        })
    }
}

// ---------------------------------------------------------------------------------------------

/// `cpu.saturated`.
#[derive(Debug)]
pub struct CpuSaturated;

impl Rule for CpuSaturated {
    fn id(&self) -> &'static str {
        "cpu.saturated"
    }
    fn evaluate(&self, facts: &Facts, t: &Thresholds) -> Option<Finding> {
        let cpu = facts.cpu_sample.get()?;
        let psi = facts.pressure.get()?.cpu.as_ref()?;
        let waiting = psi.some_avg10_mean >= t.cpu_psi_some_pct;
        let all_busy = cpu.busy_pct >= t.cpu_busy_pct;
        let hot = cpu
            .per_cpu_busy_pct
            .iter()
            .filter(|b| **b >= t.cpu_hot_core_pct)
            .count();
        if !waiting || !(all_busy || hot > 0) {
            return None;
        }
        let evidence = vec![
            Evidence::new(
                "sample.pressure cpu some_avg10_mean",
                format!("{}%", num(psi.some_avg10_mean)),
            )
            .vs("cpu_psi_some_pct", t.cpu_psi_some_pct, "%", waiting),
            Evidence::new(
                "sample.cpu busy_pct (user+system, all vCPUs)",
                format!("{}%", num(cpu.busy_pct)),
            )
            .vs("cpu_busy_pct", t.cpu_busy_pct, "%", all_busy),
            Evidence::new(
                format!(
                    "sample.cpu CPUs at or above the hot-core limit (of {})",
                    cpu.vcpus
                ),
                hot.to_string(),
            )
            .vs("cpu_hot_core_pct", t.cpu_hot_core_pct, "%", hot > 0),
        ];
        let summary = if all_busy {
            "The CPUs are saturated: tasks wait for CPU while the vCPUs are busy.".to_owned()
        } else {
            format!(
                "{hot} of {} CPUs are saturated and tasks wait for CPU: the load is confined to part of the machine (CPU affinity, a cpuset, a cgroup quota or a single-threaded stage).",
                cpu.vcpus
            )
        };
        Some(Finding {
            rule: self.id().to_owned(),
            bottleneck: Bottleneck::Cpu,
            subject: None,
            summary,
            confidence: if all_busy {
                Confidence::High
            } else {
                Confidence::Medium
            },
            evidence,
            recommendations: vec![
                Recommendation::new(
                    Tier::T0,
                    "Tune the blocking I/O pool size (backlog item B-P2-14) and check the affinity or cgroup limits of the workload.",
                    "unquantified",
                    "none",
                    "§3 (thread-count analogue), PERF-ADVISOR §4",
                ),
                Recommendation::new(
                    Tier::T2,
                    "Add vCPUs to the VM (operator action; printed, not run).",
                    "unquantified",
                    "none",
                    "§1.2",
                )
                .cmd("qm set <vmid> --cores <more>   # template; needs a VM restart"),
                Recommendation::new(
                    Tier::T1,
                    "Profile the hot paths (perf) before buying CPU; checksum or compression at the top points to a SIMD crate or a cheaper algorithm.",
                    "unquantified",
                    "none",
                    "§4.1, §4.2",
                ),
            ],
        })
    }
}

// ---------------------------------------------------------------------------------------------

/// `memory.pressure`.
#[derive(Debug)]
pub struct MemoryPressure;

impl Rule for MemoryPressure {
    fn id(&self) -> &'static str {
        "memory.pressure"
    }
    fn evaluate(&self, facts: &Facts, t: &Thresholds) -> Option<Finding> {
        let psi = facts.pressure.get().and_then(|p| p.memory.as_ref());
        let mem = facts.memory_sample.get();
        let psi_arm = psi.map(|p| p.some_avg10_mean >= t.memory_psi_some_pct);
        let fault_arm = mem.and_then(|m| {
            let avail = m.available_pct_min?;
            let rising = m.majfault_per_s_second_half > m.majfault_per_s_first_half
                && m.majfault_per_s_second_half >= t.memory_majfault_per_s;
            Some(rising && avail < t.memory_available_pct)
        });
        if psi_arm != Some(true) && fault_arm != Some(true) {
            return None;
        }
        let mut evidence = Vec::new();
        if let Some(p) = psi {
            evidence.push(
                Evidence::new(
                    "sample.pressure memory some_avg10_mean",
                    format!("{}%", num(p.some_avg10_mean)),
                )
                .vs(
                    "memory_psi_some_pct",
                    t.memory_psi_some_pct,
                    "%",
                    psi_arm == Some(true),
                ),
            );
        }
        if let Some(m) = mem {
            evidence.push(
                Evidence::new(
                    "sample.memory major faults per s (first half, second half)",
                    format!(
                        "{}, {}",
                        num(m.majfault_per_s_first_half),
                        num(m.majfault_per_s_second_half)
                    ),
                )
                .vs(
                    "memory_majfault_per_s",
                    t.memory_majfault_per_s,
                    "/s",
                    fault_arm == Some(true),
                ),
            );
            if let Some(a) = m.available_pct_min {
                evidence.push(
                    Evidence::new("sample.memory lowest MemAvailable", format!("{}%", num(a))).vs(
                        "memory_available_pct",
                        t.memory_available_pct,
                        "%",
                        a < t.memory_available_pct,
                    ),
                );
            }
        }
        let both = psi_arm == Some(true) && fault_arm == Some(true);
        Some(Finding {
            rule: self.id().to_owned(),
            bottleneck: Bottleneck::Memory,
            subject: None,
            summary: "Memory is short: tasks stall on memory or the system pages from disk."
                .to_owned(),
            confidence: if both {
                Confidence::High
            } else {
                Confidence::Medium
            },
            evidence,
            recommendations: vec![
                Recommendation::new(
                    Tier::T0,
                    "Reduce cache sizes (metadata cache, other services on the host) if more RAM is not available.",
                    "unquantified",
                    "none",
                    "§5",
                ),
                Recommendation::new(
                    Tier::T2,
                    "Add RAM to the VM (operator action; printed, not run).",
                    "unquantified",
                    "none",
                    "§5, §2.3 (L2ARC guidance: RAM first)",
                )
                .cmd("qm set <vmid> --memory <MiB>   # template"),
            ],
        })
    }
}

// ---------------------------------------------------------------------------------------------

/// Store roles the journal fsync rule looks at: the journal, or the single unnamed scratch store.
fn is_journal_role(store: &str) -> bool {
    store == "journal" || store == "scratch"
}

/// `disk.journal_fsync`.
#[derive(Debug)]
pub struct JournalFsync;

impl Rule for JournalFsync {
    fn id(&self) -> &'static str {
        "disk.journal_fsync"
    }
    fn evaluate(&self, facts: &Facts, t: &Thresholds) -> Option<Finding> {
        let results = facts.fsync.get()?;
        let r = results.iter().find(|r| is_journal_role(&r.store))?;
        let p99_ms = r.p99_us / 1000.0;
        let slow = p99_ms >= t.fsync_p99_ms;
        let dev = store_device(facts, &r.store);
        let volatile = dev
            .and_then(|d| d.write_cache)
            .map(|w| w == WriteCache::WriteBack);
        // No PLP evidence: a volatile cache and a flush that is not fast.
        let no_plp = volatile == Some(true) && p99_ms >= t.plp_evidence_p99_ms;
        if !slow && !no_plp {
            return None;
        }
        let confidence = match (slow, volatile) {
            (true, Some(true)) => Confidence::High,
            (true, _) => Confidence::Medium,
            _ => Confidence::Low,
        };
        let mut evidence = vec![
            Evidence::new(
                format!("bench.fsync p99 on store {}", r.store),
                format!(
                    "{} ms (p50 {} ms, {} ops/s)",
                    num(p99_ms),
                    num(r.p50_us / 1000.0),
                    num(r.ops_per_s)
                ),
            )
            .vs("fsync_p99_ms", t.fsync_p99_ms, " ms", slow),
        ];
        if let Some(d) = dev {
            evidence.push(Evidence::new(
                format!("inventory.storage write_cache of {}", d.device),
                match d.write_cache {
                    Some(WriteCache::WriteBack) => "write back (volatile)".to_owned(),
                    Some(WriteCache::WriteThrough) => "write through".to_owned(),
                    None => "unknown".to_owned(),
                },
            ));
        }
        if !slow {
            evidence.push(
                Evidence::new(
                    "volatile write cache with no sign of power-loss protection (p99 above the fast-flush limit)",
                    format!("{} ms", num(p99_ms)),
                )
                .vs("plp_evidence_p99_ms", t.plp_evidence_p99_ms, " ms", true),
            );
        }
        let shared = facts.storage.get().is_some_and(|devs| {
            dev.is_some_and(|me| {
                devs.iter()
                    .any(|o| o.store.is_some() && o.store != me.store && o.disk == me.disk)
            })
        });
        let mut recs = vec![Recommendation::new(
            Tier::T3,
            "Put the journal (and the metadata store) on an NVMe SSD with power-loss protection (PLP): it makes fsync fast without giving up durability.",
            "unquantified (fsync of about 3.5 ms, 300 per second, reported on a consumer drive without PLP)",
            "none: it lowers risk",
            "§2.1, §2.3",
        )];
        recs.push(Recommendation::new(
            Tier::T1,
            if shared {
                "Give the journal its own device: another store shares this disk, so its writes queue behind the journal's flushes."
            } else {
                "Keep the journal on a device of its own (separate stores); the layout already supports it."
            },
            "unquantified (design precedent: Ceph BlueStore WAL/DB, ZFS SLOG)",
            "a separate journal device needs a mirror or an accepted journal-loss window",
            "§2.3",
        ));
        if dev.and_then(|d| d.virtual_disk) == Some(true) {
            recs.push(
                Recommendation::new(
                    Tier::T2,
                    "On the hypervisor use cache=none with an iothread for the journal disk; never a write-back cache mode.",
                    "unquantified (iothreads help most workloads in one forum benchmark, PVE 7.2)",
                    "write-back cache modes fake fast fsync: do not use them",
                    "§1.5, §8",
                )
                .cmd("qm set <vmid> --scsihw virtio-scsi-single")
                .cmd("qm set <vmid> --scsi<N> <storage>:<volume>,cache=none,aio=io_uring,iothread=1   # template; check the syntax for your Proxmox version"),
            );
        }
        Some(Finding {
            rule: self.id().to_owned(),
            bottleneck: Bottleneck::JournalLatency,
            subject: Some(r.store.clone()),
            summary: "Journal commits are limited by the device's fsync latency.".to_owned(),
            confidence,
            evidence,
            recommendations: recs,
        })
    }
}

// ---------------------------------------------------------------------------------------------

/// `disk.saturated`.
#[derive(Debug)]
pub struct DiskSaturated;

impl Rule for DiskSaturated {
    fn id(&self) -> &'static str {
        "disk.saturated"
    }
    fn evaluate(&self, facts: &Facts, t: &Thresholds) -> Option<Finding> {
        let rows = facts.disk_sample.get();
        let psi_full = facts
            .pressure
            .get()
            .and_then(|p| p.io.as_ref())
            .and_then(|p| p.full_avg10_mean);
        let busy_rows: Vec<_> = rows
            .map(|r| {
                r.iter()
                    .filter(|d| !d.stores.is_empty())
                    .filter(|d| d.util_pct >= t.disk_util_pct && d.aqu_sz >= t.disk_queue)
                    .collect()
            })
            .unwrap_or_default();
        let psi_arm = psi_full.is_some_and(|p| p >= t.io_psi_full_pct);
        if busy_rows.is_empty() && !psi_arm {
            return None;
        }
        let mut evidence = Vec::new();
        for d in &busy_rows {
            evidence.push(
                Evidence::new(
                    format!(
                        "sample.disk {} utilisation (queue {})",
                        d.device,
                        num(d.aqu_sz)
                    ),
                    format!("{}%", num(d.util_pct)),
                )
                .vs("disk_util_pct", t.disk_util_pct, "%", true),
            );
        }
        if let Some(p) = psi_full {
            evidence.push(
                Evidence::new("sample.pressure io full_avg10_mean", format!("{}%", num(p))).vs(
                    "io_psi_full_pct",
                    t.io_psi_full_pct,
                    "%",
                    psi_arm,
                ),
            );
        }
        let mut subjects: Vec<String> = busy_rows.iter().flat_map(|d| d.stores.clone()).collect();
        if subjects.is_empty() {
            // PSI alone: blame the busiest mapped device if there is one.
            if let Some(d) = rows.and_then(|r| {
                r.iter()
                    .filter(|d| !d.stores.is_empty())
                    .max_by(|a, b| a.util_pct.total_cmp(&b.util_pct))
            }) {
                subjects = d.stores.clone();
            }
        }
        subjects.sort();
        subjects.dedup();
        let subject = if subjects.is_empty() {
            None
        } else {
            Some(subjects.join(", "))
        };
        let rotational = subjects
            .iter()
            .any(|s| store_device(facts, s).is_some_and(|d| d.kind == DeviceKind::Rotational));
        let mut recs = vec![
            Recommendation::new(
                Tier::T1,
                "Put the journal, metadata and data on separate devices so one store's load does not queue behind another's.",
                "unquantified",
                "a separate journal device needs a mirror or an accepted journal-loss window",
                "§2.3",
            ),
            Recommendation::new(
                Tier::T3,
                if rotational {
                    "Replace the rotational disk with an SSD, or add disks: striping helps only once one device is saturated, not for a single fsync stream."
                } else {
                    "Use a faster device or add disks: striping helps only once one device is saturated, not for a single fsync stream."
                },
                "unquantified",
                "RAID 0 loses everything on one failure; keep redundancy",
                "§2.2",
            ),
        ];
        if io_uring_usable(facts) {
            recs.push(Recommendation::new(
                Tier::T1,
                "Try the io_uring backend (opt-in) for many small concurrent I/Os; it does not shorten one fsync. No SQPOLL.",
                "10 to 25 percent with fixed buffers on NVMe passthrough in a 2022 kernel patch series on bare-metal Optane; not measured on virtio",
                "keep the fsync path explicit; O_DIRECT alone does not make data durable",
                "§2.4",
            ));
        }
        Some(Finding {
            rule: self.id().to_owned(),
            bottleneck: Bottleneck::Disk,
            subject,
            summary: "A disk is saturated: high utilisation with a queue, or tasks stalled on I/O."
                .to_owned(),
            confidence: if !busy_rows.is_empty() && psi_arm {
                Confidence::High
            } else {
                Confidence::Medium
            },
            evidence,
            recommendations: recs,
        })
    }
}

// ---------------------------------------------------------------------------------------------

/// `disk.virtual_settings`.
#[derive(Debug)]
pub struct DiskVirtualSettings;

impl Rule for DiskVirtualSettings {
    fn id(&self) -> &'static str {
        "disk.virtual_settings"
    }
    fn evaluate(&self, facts: &Facts, t: &Thresholds) -> Option<Finding> {
        if facts.platform.get()?.virtualised != Some(true) {
            return None;
        }
        let results = facts.fsync.get()?;
        let r = results.iter().find(|r| is_journal_role(&r.store))?;
        let dev = store_device(facts, &r.store)?;
        if dev.virtual_disk != Some(true) || dev.write_cache != Some(WriteCache::WriteBack) {
            return None;
        }
        // A flush this fast on a virtual disk means the host answers from memory.
        if r.p50_us >= t.virtual_fast_flush_p50_us {
            return None;
        }
        Some(Finding {
            rule: self.id().to_owned(),
            bottleneck: Bottleneck::HypervisorIoPath,
            subject: Some(r.store.clone()),
            summary: "fdatasync returns faster than a real device can make data durable: the host probably caches the virtual disk. Fast, but acknowledged writes may be lost on a host power cut.".to_owned(),
            confidence: Confidence::Low,
            evidence: vec![
                Evidence::new(
                    format!("bench.fsync p50 on store {}", r.store),
                    format!("{} us", num(r.p50_us)),
                )
                .vs("virtual_fast_flush_p50_us", t.virtual_fast_flush_p50_us, " us", true),
                Evidence::new(
                    format!("inventory.storage {}", dev.device),
                    "virtual disk with a write-back cache".to_owned(),
                ),
                Evidence::new(
                    "iothread of the virtual disk",
                    "not detectable from inside the guest".to_owned(),
                ),
            ],
            recommendations: vec![
                Recommendation::new(
                    Tier::T2,
                    "Check the disk's cache mode on the hypervisor: use cache=none, never writeback or unsafe, and prove durability with a power-cut test, not a benchmark. Report-only: the advisor never contacts the hypervisor.",
                    "unquantified",
                    "with a host-side write cache, acknowledged fsyncs can be lost on a host power cut",
                    "§1.5, §8",
                )
                .cmd("qm config <vmid>   # look at the cache= and iothread= options of the disk; template")
                .cmd("qm set <vmid> --scsi<N> <storage>:<volume>,cache=none,aio=io_uring,iothread=1   # template; check the syntax for your Proxmox version"),
            ],
        })
    }
}

// ---------------------------------------------------------------------------------------------

/// `network.saturated`.
#[derive(Debug)]
pub struct NetworkSaturated;

impl Rule for NetworkSaturated {
    fn id(&self) -> &'static str {
        "network.saturated"
    }
    fn evaluate(&self, facts: &Facts, t: &Thresholds) -> Option<Finding> {
        let mut evidence = Vec::new();
        let mut util_hit = false;
        let mut loss_hit = false;
        let mut names = Vec::new();
        if let Some(net) = facts.network_sample.get() {
            for nic in &net.nics {
                let util = nic.util_pct.filter(|u| *u >= t.net_util_pct);
                let drops = nic.drops_per_s >= t.net_drops_per_s;
                if let Some(u) = util {
                    util_hit = true;
                    evidence.push(
                        Evidence::new(
                            format!("sample.network {} throughput over link speed", nic.name),
                            format!("{}%", num(u)),
                        )
                        .vs("net_util_pct", t.net_util_pct, "%", true),
                    );
                }
                if drops {
                    loss_hit = true;
                    evidence.push(
                        Evidence::new(
                            format!("sample.network {} drops", nic.name),
                            format!("{}/s", num(nic.drops_per_s)),
                        )
                        .vs(
                            "net_drops_per_s",
                            t.net_drops_per_s,
                            "/s",
                            true,
                        ),
                    );
                }
                if util.is_some() || drops {
                    names.push(nic.name.clone());
                }
            }
        }
        if let Some(ip) = facts.iperf.get().filter(|ip| ip.secs > 0.0) {
            let rate = ip.retransmits as f64 / ip.secs;
            if rate >= t.net_retransmits_per_s {
                loss_hit = true;
                evidence.push(
                    Evidence::new("bench.network retransmits", format!("{}/s", num(rate))).vs(
                        "net_retransmits_per_s",
                        t.net_retransmits_per_s,
                        "/s",
                        true,
                    ),
                );
            }
        }
        if !util_hit && !loss_hit {
            return None;
        }
        names.sort();
        names.dedup();
        let confidence = match (util_hit, loss_hit) {
            (true, true) => Confidence::High,
            (true, false) => Confidence::Medium,
            _ => Confidence::Low,
        };
        Some(Finding {
            rule: self.id().to_owned(),
            bottleneck: Bottleneck::Network,
            subject: (!names.is_empty()).then(|| names.join(", ")),
            summary: "The network is the limit: throughput near the link speed, or packets dropped."
                .to_owned(),
            confidence,
            evidence,
            recommendations: vec![
                Recommendation::new(
                    Tier::T0,
                    "On NFS clients mount with nconnect=4: several TCP connections to one server (a single stream can cap below the NIC rate).",
                    "2 to 4 times read and about 3 times some write throughput on Azure Files, no gain beyond 4 (cloud service, not a NeroFS measurement)",
                    "none; the server must handle parallel connections",
                    "§3",
                )
                .cmd("mount -t nfs -o nconnect=4 <server>:<export> <mountpoint>   # client side; template"),
                Recommendation::new(
                    Tier::T3,
                    "Move to a 10 or 25 GbE NIC with multiqueue and RSS. Use jumbo frames only when every device on the path has the same MTU.",
                    "unquantified",
                    "an MTU mismatch breaks connectivity, not data",
                    "§3",
                ),
            ],
        })
    }
}

// ---------------------------------------------------------------------------------------------

/// `network.single_queue`.
#[derive(Debug)]
pub struct NetworkSingleQueue;

impl Rule for NetworkSingleQueue {
    fn id(&self) -> &'static str {
        "network.single_queue"
    }
    fn evaluate(&self, facts: &Facts, t: &Thresholds) -> Option<Finding> {
        let nics = facts.network.get()?;
        let single: Vec<&str> = nics
            .iter()
            .filter(|n| !n.loopback && n.rx_queues == 1)
            .map(|n| n.name.as_str())
            .collect();
        if single.is_empty() {
            return None;
        }
        let softirq = facts.network_sample.get()?.softirq_net_rx.as_ref()?;
        let cpus = facts
            .cpu_sample
            .get()
            .map(|c| c.vcpus)
            .or_else(|| facts.cpu.get().map(|c| c.logical_cpus))?;
        if cpus < 2
            || (softirq.events as f64) < t.softirq_min_events
            || softirq.max_cpu_share_pct < t.softirq_concentration_pct
        {
            return None;
        }
        Some(Finding {
            rule: self.id().to_owned(),
            bottleneck: Bottleneck::NicIrq,
            subject: Some(single.join(", ")),
            summary: format!(
                "One receive queue and {}% of NET_RX softirq work on CPU {}: receive processing is pinned to one CPU.",
                num(softirq.max_cpu_share_pct),
                softirq.max_cpu
            ),
            confidence: Confidence::High,
            evidence: vec![
                Evidence::new(
                    "inventory.network receive queues",
                    format!("1 on {}", single.join(", ")),
                ),
                Evidence::new(
                    format!(
                        "sample.network NET_RX share on CPU {} ({} events)",
                        softirq.max_cpu, softirq.events
                    ),
                    format!("{}%", num(softirq.max_cpu_share_pct)),
                )
                .vs(
                    "softirq_concentration_pct",
                    t.softirq_concentration_pct,
                    "%",
                    true,
                ),
            ],
            recommendations: vec![
                Recommendation::new(
                    Tier::T2,
                    "Enable multiqueue on the virtual NIC and use as many queues as vCPUs (operator action on the hypervisor; printed, not run).",
                    "unquantified",
                    "none",
                    "§3 (UNVERIFIED in the research)",
                )
                .cmd("qm set <vmid> --net0 virtio,bridge=<bridge>,queues=<n>   # template; keep the existing MAC and options")
                .cmd("ethtool -L <nic> combined <n>   # inside the guest"),
                Recommendation::new(
                    Tier::T3,
                    "On physical NICs use RSS with several queues.",
                    "unquantified",
                    "none",
                    "§3",
                ),
            ],
        })
    }
}

// ---------------------------------------------------------------------------------------------

/// `cpu.no_simd`.
#[derive(Debug)]
pub struct CpuNoSimd;

impl Rule for CpuNoSimd {
    fn id(&self) -> &'static str {
        "cpu.no_simd"
    }
    fn evaluate(&self, facts: &Facts, t: &Thresholds) -> Option<Finding> {
        let flag_missing = facts.cpu.get().and_then(|c| c.hardware_crc32c) == Some(false);
        let slow = facts
            .checksum
            .get()
            .filter(|c| c.mb_per_s < t.crc32c_floor_mb_s);
        if !flag_missing && slow.is_none() {
            return None;
        }
        let mut evidence = Vec::new();
        if let Some(c) = facts.cpu.get() {
            evidence.push(Evidence {
                fact: "inventory.cpu hardware CRC32C flag (sse4_2 on x86-64, crc32 on aarch64)"
                    .to_owned(),
                value: match c.hardware_crc32c {
                    Some(true) => "present".to_owned(),
                    Some(false) => "missing".to_owned(),
                    None => "unknown".to_owned(),
                },
                threshold: None,
                crossed: flag_missing,
            });
        }
        if let Some(c) = facts.checksum.get() {
            evidence.push(
                Evidence::new(
                    "bench.checksum crc32c on one core",
                    format!("{} MB/s", num(c.mb_per_s)),
                )
                .vs(
                    "crc32c_floor_mb_s",
                    t.crc32c_floor_mb_s,
                    " MB/s",
                    slow.is_some(),
                ),
            );
        }
        Some(Finding {
            rule: self.id().to_owned(),
            bottleneck: Bottleneck::CpuFeatures,
            subject: None,
            summary: "The CPU does not expose (or the build does not use) a fast CRC32C path: every journal record and block checksum costs more CPU than it should.".to_owned(),
            confidence: if flag_missing && slow.is_some() { Confidence::High } else { Confidence::Medium },
            evidence,
            recommendations: vec![
                Recommendation::new(
                    Tier::T2,
                    "If this is a VM, check the virtual CPU type: a generic type can hide instruction sets (operator action; printed, not run).",
                    "unquantified",
                    "none",
                    "§4.4 (UNVERIFIED in the research)",
                )
                .cmd("qm set <vmid> --cpu host   # template; affects live migration between different CPUs"),
                Recommendation::new(
                    Tier::T4,
                    "Run on a host with a CPU that has the instructions (SSE4.2 on x86-64, the CRC extension on aarch64).",
                    "unquantified",
                    "none",
                    "§4.2",
                ),
            ],
        })
    }
}
