// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Rule tests on synthetic facts: every rule fires, does not fire, and never fires on missing
//! or skipped facts. Also the ordering of findings and recommendations and the thresholds file.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]
// Facts are built field by field so each test shows exactly which facts a rule sees.
#![allow(clippy::field_reassign_with_default)]

use nerofs_advisor::facts::{
    Arch, ChecksumResult, CpuInventory, CpuSample, DeviceKind, DiskSample, Facts, FsyncResult,
    IoUringState, IperfResult, MemorySample, NetworkSample, NicInventory, NicSample,
    PlatformInventory, PressureSample, Probed, PsiResource, SoftirqNetRx, StorageDevice,
    WriteCache,
};
use nerofs_advisor::rules::{
    Bottleneck, Confidence, Finding, Rule, Tier, all_rules, evaluate, not_recommended,
};
use nerofs_advisor::thresholds::Thresholds;

// ---- builders -----------------------------------------------------------------------------

fn cpu(steal: f64, busy: f64, hot: usize) -> CpuSample {
    let mut per_cpu = vec![10.0; 8];
    for c in per_cpu.iter_mut().take(hot) {
        *c = 99.0;
    }
    CpuSample {
        window_secs: 10.0,
        vcpus: 8,
        user_pct: busy * 0.7,
        system_pct: busy * 0.3,
        iowait_pct: 0.0,
        steal_pct: steal,
        idle_pct: 100.0 - busy - steal,
        busy_pct: busy,
        max_interval_steal_pct: steal,
        per_cpu_ids: (0..8).collect(),
        per_cpu_user_pct: per_cpu.iter().map(|b| b * 0.7).collect(),
        per_cpu_system_pct: per_cpu.iter().map(|b| b * 0.3).collect(),
        per_cpu_busy_pct: per_cpu,
    }
}

fn psi(some: f64, full: Option<f64>) -> PsiResource {
    PsiResource {
        some_avg10_mean: some,
        some_avg10_max: some,
        some_window_pct: some,
        full_avg10_mean: full,
        full_avg10_max: full,
        full_window_pct: full,
    }
}

fn pressure(cpu_some: f64, mem_some: f64, io_full: f64) -> PressureSample {
    PressureSample {
        cpu: Some(psi(cpu_some, None)),
        memory: Some(psi(mem_some, Some(0.0))),
        io: Some(psi(0.0, Some(io_full))),
    }
}

fn device(
    store: &str,
    name: &str,
    disk: &str,
    cache: WriteCache,
    virtual_disk: bool,
) -> StorageDevice {
    StorageDevice {
        store: Some(store.to_owned()),
        device: name.to_owned(),
        disk: disk.to_owned(),
        kind: if virtual_disk {
            DeviceKind::VirtualScsi
        } else {
            DeviceKind::Nvme
        },
        rotational: Some(false),
        scheduler: Some("none".to_owned()),
        write_cache: Some(cache),
        queue_depth: None,
        nr_requests: None,
        logical_block_size: None,
        physical_block_size: None,
        vendor: None,
        model: None,
        virtual_disk: Some(virtual_disk),
        fs_type: None,
        mount_options: None,
        total_bytes: None,
        free_bytes: None,
        note: None,
    }
}

fn fsync(store: &str, p50_us: f64, p99_us: f64) -> FsyncResult {
    FsyncResult {
        store: store.to_owned(),
        iterations: 1000,
        block_bytes: 4096,
        p50_us,
        p95_us: None,
        p99_us,
        p999_us: None,
        max_us: p99_us * 2.0,
        mean_us: p50_us,
        ops_per_s: 1e6 / p50_us,
    }
}

fn disk(device: &str, store: &str, util: f64, queue: f64) -> DiskSample {
    DiskSample {
        device: device.to_owned(),
        stores: vec![store.to_owned()],
        util_pct: util,
        r_await_ms: Some(12.0),
        w_await_ms: Some(12.0),
        aqu_sz: queue,
        read_iops: 100.0,
        write_iops: 100.0,
        read_mb_s: 1.0,
        write_mb_s: 1.0,
    }
}

fn nic_inv(name: &str, rx_queues: u32) -> NicInventory {
    NicInventory {
        name: name.to_owned(),
        speed_mbit: Some(1000),
        mtu: Some(1500),
        rx_queues,
        tx_queues: rx_queues,
        driver: None,
        operstate: None,
        loopback: false,
    }
}

fn nic_sample(name: &str, util: Option<f64>, drops: f64) -> NicSample {
    NicSample {
        name: name.to_owned(),
        speed_mbit: Some(1000),
        rx_mbit_s: util.unwrap_or(1.0) * 10.0,
        tx_mbit_s: 1.0,
        util_pct: util,
        drops_per_s: drops,
        errors_per_s: 0.0,
    }
}

fn mem_sample(first: f64, second: f64, avail: Option<f64>) -> MemorySample {
    MemorySample {
        window_secs: 10.0,
        majfault_per_s: (first + second) / 2.0,
        majfault_per_s_first_half: first,
        majfault_per_s_second_half: second,
        swap_pages_per_s: 0.0,
        available_pct_min: avail,
        page_cache_kib: None,
        dirty_kib_max: None,
        writeback_kib_max: None,
    }
}

fn platform(virtualised: Option<bool>) -> PlatformInventory {
    PlatformInventory {
        kernel: "6.12.0".to_owned(),
        kernel_version: Some((6, 12)),
        io_uring: IoUringState::Enabled,
        virtualised,
        vendor: None,
        product: None,
    }
}

fn cpu_inv(crc: Option<bool>) -> CpuInventory {
    CpuInventory {
        arch: Arch::X86_64,
        model: "test".to_owned(),
        logical_cpus: 8,
        notable_flags: Vec::new(),
        hardware_crc32c: crc,
        numa_nodes: Some(1),
    }
}

/// The finding of `rule` as the engine returns it (recommendations sorted cheapest first).
fn run(rule: &dyn Rule, facts: &Facts) -> Option<Finding> {
    evaluate(facts, &Thresholds::default())
        .into_iter()
        .find(|f| f.rule == rule.id())
}

fn rule(id: &str) -> Box<dyn Rule> {
    all_rules()
        .into_iter()
        .find(|r| r.id() == id)
        .expect("rule is registered")
}

fn has_tier_order(f: &Finding) -> bool {
    f.recommendations.windows(2).all(|w| w[0].tier <= w[1].tier)
}

// ---- the registry -------------------------------------------------------------------------

#[test]
fn rule_ids_are_unique_and_match_the_design() {
    let ids: Vec<&str> = all_rules().iter().map(|r| r.id()).collect();
    assert_eq!(
        ids,
        [
            "hypervisor.steal",
            "cpu.saturated",
            "memory.pressure",
            "disk.journal_fsync",
            "disk.saturated",
            "disk.virtual_settings",
            "network.saturated",
            "network.single_queue",
            "cpu.no_simd",
        ]
    );
}

#[test]
fn no_rule_fires_on_facts_that_are_missing_or_skipped() {
    let empty = Facts::default();
    for r in all_rules() {
        assert!(
            run(r.as_ref(), &empty).is_none(),
            "{} fired on empty facts",
            r.id()
        );
        assert!(
            r.evaluate(&empty, &Thresholds::default()).is_none(),
            "{} fired on empty facts",
            r.id()
        );
    }
    // Every slot explicitly skipped is the same as empty.
    let mut skipped = Facts::default();
    skipped.cpu_sample = Probed::skipped("no /proc/stat");
    skipped.pressure = Probed::skipped("no psi");
    skipped.fsync = Probed::skipped("no scratch");
    for r in all_rules() {
        assert!(
            run(r.as_ref(), &skipped).is_none(),
            "{} fired on skipped facts",
            r.id()
        );
    }
    // And with nothing sampled there is not even a `none` verdict.
    assert!(evaluate(&empty, &Thresholds::default()).is_empty());
}

#[test]
fn rules_do_not_fire_on_one_missing_half_of_their_evidence() {
    // cpu.saturated needs PSI as well as utilisation.
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(0.0, 99.0, 8));
    assert!(run(rule("cpu.saturated").as_ref(), &f).is_none());
    // network.single_queue needs the softirq distribution as well as the queue count.
    let mut g = Facts::default();
    g.network = Probed::Ok(vec![nic_inv("eth0", 1)]);
    assert!(run(rule("network.single_queue").as_ref(), &g).is_none());
    // disk.virtual_settings needs the platform fact.
    let mut h = Facts::default();
    h.fsync = Probed::Ok(vec![fsync("journal", 5.0, 9.0)]);
    h.storage = Probed::Ok(vec![device(
        "journal",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        true,
    )]);
    assert!(run(rule("disk.virtual_settings").as_ref(), &h).is_none());
}

// ---- hypervisor.steal ---------------------------------------------------------------------

#[test]
fn steal_fires_at_the_threshold_and_not_below() {
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(10.0, 50.0, 0));
    let found = run(rule("hypervisor.steal").as_ref(), &f).expect("fires at 10 percent");
    assert_eq!(found.bottleneck, Bottleneck::Hypervisor);
    assert_eq!(found.confidence, Confidence::Medium, "no PSI confirmation");
    assert!(
        found
            .evidence
            .iter()
            .any(|e| e.crossed && e.threshold.as_deref() == Some("steal_pct = 10%"))
    );
    assert!(found.recommendations.iter().any(|r| r.tier == Tier::T4));
    assert!(has_tier_order(&found));
    f.cpu_sample = Probed::Ok(cpu(9.9, 50.0, 0));
    assert!(run(rule("hypervisor.steal").as_ref(), &f).is_none());
}

#[test]
fn steal_is_high_confidence_when_tasks_also_wait_for_cpu() {
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(25.0, 60.0, 0));
    f.pressure = Probed::Ok(pressure(30.0, 0.0, 0.0));
    let found = run(rule("hypervisor.steal").as_ref(), &f).expect("fires");
    assert_eq!(found.confidence, Confidence::High);
}

// ---- cpu.saturated ------------------------------------------------------------------------

#[test]
fn cpu_saturated_fires_when_busy_and_waiting() {
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(0.0, 90.0, 8));
    f.pressure = Probed::Ok(pressure(25.0, 0.0, 0.0));
    let found = run(rule("cpu.saturated").as_ref(), &f).expect("fires");
    assert_eq!(
        (found.bottleneck, found.confidence),
        (Bottleneck::Cpu, Confidence::High)
    );
    assert!(has_tier_order(&found));
}

#[test]
fn cpu_saturated_does_not_fire_when_only_one_signal_is_present() {
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(0.0, 95.0, 0));
    f.pressure = Probed::Ok(pressure(5.0, 0.0, 0.0)); // busy but nobody waits
    assert!(run(rule("cpu.saturated").as_ref(), &f).is_none());
    f.cpu_sample = Probed::Ok(cpu(0.0, 40.0, 0));
    f.pressure = Probed::Ok(pressure(50.0, 0.0, 0.0)); // waiting but CPUs not busy, none hot
    assert!(run(rule("cpu.saturated").as_ref(), &f).is_none());
}

#[test]
fn cpu_saturated_fires_for_a_workload_confined_to_one_cpu() {
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(0.0, 12.5, 1));
    f.pressure = Probed::Ok(pressure(60.0, 0.0, 0.0));
    let found =
        run(rule("cpu.saturated").as_ref(), &f).expect("fires on one hot CPU with waiting tasks");
    assert_eq!(found.confidence, Confidence::Medium);
    assert!(found.summary.contains("1 of 8 CPUs"));
}

// ---- memory.pressure ----------------------------------------------------------------------

#[test]
fn memory_pressure_psi_arm() {
    let mut f = Facts::default();
    f.pressure = Probed::Ok(pressure(0.0, 12.0, 0.0));
    let found = run(rule("memory.pressure").as_ref(), &f).expect("fires");
    assert_eq!(
        (found.bottleneck, found.confidence),
        (Bottleneck::Memory, Confidence::Medium)
    );
    f.pressure = Probed::Ok(pressure(0.0, 9.0, 0.0));
    assert!(run(rule("memory.pressure").as_ref(), &f).is_none());
}

#[test]
fn memory_pressure_fault_arm_needs_rising_faults_and_low_available() {
    let mut f = Facts::default();
    f.memory_sample = Probed::Ok(mem_sample(10.0, 50.0, Some(5.0)));
    assert!(run(rule("memory.pressure").as_ref(), &f).is_some());
    // Not rising.
    f.memory_sample = Probed::Ok(mem_sample(50.0, 40.0, Some(5.0)));
    assert!(run(rule("memory.pressure").as_ref(), &f).is_none());
    // Rising but plenty of memory.
    f.memory_sample = Probed::Ok(mem_sample(10.0, 50.0, Some(60.0)));
    assert!(run(rule("memory.pressure").as_ref(), &f).is_none());
    // Available memory unknown: no decision.
    f.memory_sample = Probed::Ok(mem_sample(10.0, 50.0, None));
    assert!(run(rule("memory.pressure").as_ref(), &f).is_none());
    // Both arms: high confidence.
    f.memory_sample = Probed::Ok(mem_sample(10.0, 50.0, Some(5.0)));
    f.pressure = Probed::Ok(pressure(0.0, 30.0, 0.0));
    assert_eq!(
        run(rule("memory.pressure").as_ref(), &f)
            .expect("fires")
            .confidence,
        Confidence::High
    );
}

// ---- disk.journal_fsync -------------------------------------------------------------------

#[test]
fn journal_fsync_slow_p99_fires_and_fast_does_not() {
    let mut f = Facts::default();
    f.fsync = Probed::Ok(vec![fsync("journal", 1500.0, 2000.0)]);
    let found = run(rule("disk.journal_fsync").as_ref(), &f).expect("fires at 2 ms");
    assert_eq!(found.bottleneck, Bottleneck::JournalLatency);
    assert_eq!(found.subject.as_deref(), Some("journal"));
    assert_eq!(
        found.confidence,
        Confidence::Medium,
        "no storage fact: one signal"
    );
    f.fsync = Probed::Ok(vec![fsync("journal", 30.0, 300.0)]);
    f.storage = Probed::Ok(vec![device(
        "journal",
        "nvme0n1",
        "nvme0n1",
        WriteCache::WriteThrough,
        false,
    )]);
    assert!(run(rule("disk.journal_fsync").as_ref(), &f).is_none());
}

#[test]
fn journal_fsync_slow_with_volatile_cache_is_high_and_recommends_plp_first_in_tier_order() {
    let mut f = Facts::default();
    f.fsync = Probed::Ok(vec![fsync("journal", 3000.0, 3500.0)]);
    f.storage = Probed::Ok(vec![
        device("journal", "sda1", "sda", WriteCache::WriteBack, true),
        device("data", "sda2", "sda", WriteCache::WriteBack, true),
    ]);
    // A volatile cache alone is a precondition, not a second signal: one latency signal is Medium.
    let found = run(rule("disk.journal_fsync").as_ref(), &f).expect("fires");
    assert_eq!(found.confidence, Confidence::Medium);
    // The journal device's own write latency under load is the second signal (R-PA1-19).
    f.disk_sample = Probed::Ok(vec![disk("sda1", "journal", 50.0, 1.0)]);
    let found = run(rule("disk.journal_fsync").as_ref(), &f).expect("fires");
    assert_eq!(found.confidence, Confidence::High);
    assert!(has_tier_order(&found));
    let tiers: Vec<Tier> = found.recommendations.iter().map(|r| r.tier).collect();
    assert_eq!(tiers, [Tier::T1, Tier::T2, Tier::T3]);
    let t1 = &found.recommendations[0];
    assert!(t1.action.contains("shares this disk"), "{}", t1.action);
    // Every recommendation names its research section and a durability statement.
    assert!(
        found
            .recommendations
            .iter()
            .all(|r| !r.research.is_empty() && !r.durability_risk.is_empty())
    );
    // The virtual-disk advice never recommends a write-back mode.
    let t2 = &found.recommendations[1];
    assert!(t2.commands.iter().any(|c| c.contains("cache=none")));
    assert!(t2.commands.iter().all(|c| !c.contains("writeback")));
}

#[test]
fn journal_fsync_no_plp_evidence_arm_is_low_confidence() {
    let mut f = Facts::default();
    f.fsync = Probed::Ok(vec![fsync("scratch", 400.0, 800.0)]);
    f.storage = Probed::Ok(vec![device(
        "scratch",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        false,
    )]);
    let found = run(rule("disk.journal_fsync").as_ref(), &f).expect("volatile cache and 0.8 ms");
    assert_eq!(found.confidence, Confidence::Low);
    // The same latency with a write-through device is fine.
    f.storage = Probed::Ok(vec![device(
        "scratch",
        "sda1",
        "sda",
        WriteCache::WriteThrough,
        false,
    )]);
    assert!(run(rule("disk.journal_fsync").as_ref(), &f).is_none());
    // Only the journal (or the single unnamed scratch store) is judged.
    f.fsync = Probed::Ok(vec![fsync("data", 5000.0, 9000.0)]);
    assert!(run(rule("disk.journal_fsync").as_ref(), &f).is_none());
}

// ---- disk.saturated -----------------------------------------------------------------------

#[test]
fn disk_saturated_needs_utilisation_and_a_queue() {
    let mut f = Facts::default();
    f.disk_sample = Probed::Ok(vec![disk("sdd", "data", 95.0, 6.0)]);
    let found = run(rule("disk.saturated").as_ref(), &f).expect("fires");
    assert_eq!(found.bottleneck, Bottleneck::Disk);
    assert_eq!(found.subject.as_deref(), Some("data"));
    assert_eq!(found.confidence, Confidence::Medium);
    // Busy device but no queue: a single-queue illusion, not saturation.
    f.disk_sample = Probed::Ok(vec![disk("sdd", "data", 99.0, 1.0)]);
    assert!(run(rule("disk.saturated").as_ref(), &f).is_none());
    f.disk_sample = Probed::Ok(vec![disk("sdd", "data", 80.0, 8.0)]);
    assert!(run(rule("disk.saturated").as_ref(), &f).is_none());
}

#[test]
fn disk_saturated_psi_arm_names_the_busiest_store_and_both_arms_are_high() {
    let mut f = Facts::default();
    f.disk_sample = Probed::Ok(vec![
        disk("sdb", "journal", 40.0, 1.0),
        disk("sdd", "data", 70.0, 2.0),
    ]);
    f.pressure = Probed::Ok(pressure(0.0, 0.0, 15.0));
    let found = run(rule("disk.saturated").as_ref(), &f).expect("PSI io full arm");
    // PSI is system-wide: it names no store (R-PA1-17), and the finding is Low.
    assert_eq!(found.subject, None);
    assert_eq!(found.confidence, Confidence::Low);
    assert!(
        found
            .evidence
            .iter()
            .any(|e| e.fact.contains("busiest store device")),
        "the busiest device is shown as context only"
    );
    f.disk_sample = Probed::Ok(vec![disk("sdd", "data", 97.0, 7.0)]);
    assert_eq!(
        run(rule("disk.saturated").as_ref(), &f)
            .expect("both")
            .confidence,
        Confidence::High
    );
    // PSI below the limit and no busy device.
    f.disk_sample = Probed::Ok(vec![disk("sdd", "data", 50.0, 1.0)]);
    f.pressure = Probed::Ok(pressure(0.0, 0.0, 9.0));
    assert!(run(rule("disk.saturated").as_ref(), &f).is_none());
}

#[test]
fn disk_saturated_recommends_io_uring_only_when_it_is_usable() {
    let mut f = Facts::default();
    f.disk_sample = Probed::Ok(vec![disk("sdd", "data", 95.0, 6.0)]);
    let mut p = platform(Some(true));
    f.platform = Probed::Ok(p.clone());
    let with = run(rule("disk.saturated").as_ref(), &f).expect("fires");
    assert!(
        with.recommendations
            .iter()
            .any(|r| r.action.contains("io_uring"))
    );
    p.io_uring = IoUringState::Disabled;
    f.platform = Probed::Ok(p);
    let without = run(rule("disk.saturated").as_ref(), &f).expect("fires");
    assert!(
        without
            .recommendations
            .iter()
            .all(|r| !r.action.contains("io_uring"))
    );
    assert!(has_tier_order(&without));
}

// ---- disk.virtual_settings ----------------------------------------------------------------

#[test]
fn virtual_settings_fires_on_an_implausibly_fast_flush_only() {
    let mut f = Facts::default();
    f.platform = Probed::Ok(platform(Some(true)));
    f.storage = Probed::Ok(vec![device(
        "journal",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        true,
    )]);
    f.fsync = Probed::Ok(vec![fsync("journal", 8.0, 15.0)]);
    let found = run(rule("disk.virtual_settings").as_ref(), &f).expect("fires");
    assert_eq!(
        (found.bottleneck, found.confidence),
        (Bottleneck::HypervisorIoPath, Confidence::Low)
    );
    assert!(
        found
            .evidence
            .iter()
            .any(|e| e.value.contains("not detectable"))
    );
    let advice = &found.recommendations[0];
    assert_eq!(advice.tier, Tier::T2);
    assert!(advice.action.contains("never writeback"));
    // A normal flush on a virtual disk: nothing to report.
    f.fsync = Probed::Ok(vec![fsync("journal", 900.0, 1500.0)]);
    assert!(run(rule("disk.virtual_settings").as_ref(), &f).is_none());
    // Not virtualised, or a physical device: nothing to report.
    f.fsync = Probed::Ok(vec![fsync("journal", 8.0, 15.0)]);
    f.platform = Probed::Ok(platform(Some(false)));
    assert!(run(rule("disk.virtual_settings").as_ref(), &f).is_none());
    f.platform = Probed::Ok(platform(Some(true)));
    f.storage = Probed::Ok(vec![device(
        "journal",
        "nvme0n1",
        "nvme0n1",
        WriteCache::WriteBack,
        false,
    )]);
    assert!(run(rule("disk.virtual_settings").as_ref(), &f).is_none());
    f.platform = Probed::Ok(platform(None));
    assert!(run(rule("disk.virtual_settings").as_ref(), &f).is_none());
}

// ---- network.saturated --------------------------------------------------------------------

fn net(nics: Vec<NicSample>) -> NetworkSample {
    NetworkSample {
        nics,
        softirq_net_rx: None,
    }
}

#[test]
fn network_saturated_by_utilisation_or_drops() {
    let mut f = Facts::default();
    f.network_sample = Probed::Ok(net(vec![nic_sample("eth0", Some(85.0), 0.0)]));
    let found = run(rule("network.saturated").as_ref(), &f).expect("fires");
    assert_eq!(
        (found.bottleneck, found.confidence),
        (Bottleneck::Network, Confidence::Medium)
    );
    assert_eq!(found.subject.as_deref(), Some("eth0"));
    assert_eq!(found.recommendations[0].tier, Tier::T0);
    assert!(found.recommendations[0].action.contains("nconnect=4"));
    assert!(
        found.recommendations[0].expected_gain.contains("Azure"),
        "the gain cites its source"
    );
    f.network_sample = Probed::Ok(net(vec![nic_sample("eth0", Some(85.0), 5.0)]));
    assert_eq!(
        run(rule("network.saturated").as_ref(), &f)
            .expect("fires")
            .confidence,
        Confidence::High
    );
    f.network_sample = Probed::Ok(net(vec![nic_sample("eth0", Some(10.0), 5.0)]));
    assert_eq!(
        run(rule("network.saturated").as_ref(), &f)
            .expect("drops only")
            .confidence,
        Confidence::Low
    );
    f.network_sample = Probed::Ok(net(vec![nic_sample("eth0", Some(79.0), 0.5)]));
    assert!(run(rule("network.saturated").as_ref(), &f).is_none());
}

#[test]
fn network_saturated_unknown_link_speed_never_fires_on_utilisation() {
    let mut f = Facts::default();
    f.network_sample = Probed::Ok(net(vec![nic_sample("eth0", None, 0.0)]));
    assert!(run(rule("network.saturated").as_ref(), &f).is_none());
}

#[test]
fn network_saturated_by_iperf_retransmits() {
    let mut f = Facts::default();
    f.iperf = Probed::Ok(IperfResult {
        mbit_s: 900.0,
        retransmits: 500,
        secs: 5.0,
    });
    assert!(run(rule("network.saturated").as_ref(), &f).is_some());
    f.iperf = Probed::Ok(IperfResult {
        mbit_s: 900.0,
        retransmits: 5,
        secs: 5.0,
    });
    assert!(run(rule("network.saturated").as_ref(), &f).is_none());
}

// ---- network.single_queue -----------------------------------------------------------------

fn single_queue_facts(queues: u32, events: u64, share: f64) -> Facts {
    let mut f = Facts::default();
    f.network = Probed::Ok(vec![nic_inv("eth0", queues)]);
    f.cpu_sample = Probed::Ok(cpu(0.0, 20.0, 0));
    f.network_sample = Probed::Ok(NetworkSample {
        nics: Vec::new(),
        softirq_net_rx: Some(SoftirqNetRx {
            events,
            max_cpu_share_pct: share,
            max_cpu: 3,
        }),
    });
    f
}

#[test]
fn single_queue_fires_on_one_queue_and_concentrated_softirq() {
    let found = run(
        rule("network.single_queue").as_ref(),
        &single_queue_facts(1, 50_000, 95.0),
    )
    .expect("fires");
    assert_eq!(
        (found.bottleneck, found.confidence),
        (Bottleneck::NicIrq, Confidence::High)
    );
    assert_eq!(found.subject.as_deref(), Some("eth0"));
    assert!(
        found
            .recommendations
            .iter()
            .any(|r| r.commands.iter().any(|c| c.contains("queues=")))
    );
    assert!(
        run(
            rule("network.single_queue").as_ref(),
            &single_queue_facts(4, 50_000, 95.0)
        )
        .is_none()
    );
    assert!(
        run(
            rule("network.single_queue").as_ref(),
            &single_queue_facts(1, 50_000, 40.0)
        )
        .is_none()
    );
    assert!(
        run(
            rule("network.single_queue").as_ref(),
            &single_queue_facts(1, 200, 100.0)
        )
        .is_none(),
        "too few events to mean anything"
    );
}

#[test]
fn single_queue_ignores_loopback_and_single_cpu_machines() {
    let mut f = single_queue_facts(1, 50_000, 95.0);
    f.network = Probed::Ok(vec![NicInventory {
        loopback: true,
        ..nic_inv("lo", 1)
    }]);
    assert!(run(rule("network.single_queue").as_ref(), &f).is_none());
    let mut g = single_queue_facts(1, 50_000, 95.0);
    let mut one = cpu(0.0, 20.0, 0);
    one.vcpus = 1;
    g.cpu_sample = Probed::Ok(one);
    assert!(run(rule("network.single_queue").as_ref(), &g).is_none());
}

// ---- cpu.no_simd --------------------------------------------------------------------------

#[test]
fn no_simd_fires_on_missing_flag_or_slow_crc_and_not_otherwise() {
    let slow = ChecksumResult {
        algorithm: "crc32c".to_owned(),
        mb_per_s: 300.0,
        bytes: 1,
    };
    let fast = ChecksumResult {
        algorithm: "crc32c".to_owned(),
        mb_per_s: 12_000.0,
        bytes: 1,
    };
    let mut f = Facts::default();
    f.cpu = Probed::Ok(cpu_inv(Some(false)));
    f.checksum = Probed::Ok(slow.clone());
    assert_eq!(
        run(rule("cpu.no_simd").as_ref(), &f)
            .expect("both")
            .confidence,
        Confidence::High
    );
    f.checksum = Probed::Ok(fast.clone());
    assert_eq!(
        run(rule("cpu.no_simd").as_ref(), &f)
            .expect("flag only")
            .confidence,
        Confidence::Medium
    );
    f.cpu = Probed::Ok(cpu_inv(Some(true)));
    assert!(run(rule("cpu.no_simd").as_ref(), &f).is_none());
    f.checksum = Probed::Ok(slow);
    assert_eq!(
        run(rule("cpu.no_simd").as_ref(), &f)
            .expect("slow only")
            .confidence,
        Confidence::Medium
    );
    f.cpu = Probed::Ok(cpu_inv(None));
    f.checksum = Probed::Ok(fast);
    assert!(
        run(rule("cpu.no_simd").as_ref(), &f).is_none(),
        "unknown flag and fast CRC"
    );
}

// ---- engine -------------------------------------------------------------------------------

#[test]
fn none_verdict_only_when_the_cpu_was_sampled_and_nothing_fired() {
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(0.0, 30.0, 0));
    f.pressure = Probed::Ok(pressure(1.0, 1.0, 1.0));
    let found = evaluate(&f, &Thresholds::default());
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].rule.as_str(), found[0].bottleneck),
        ("none", Bottleneck::None)
    );
}

#[test]
fn findings_are_sorted_by_confidence_and_recommendations_by_tier() {
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(0.0, 50.0, 0));
    f.fsync = Probed::Ok(vec![fsync("scratch", 400.0, 800.0)]); // low: no-PLP arm
    f.storage = Probed::Ok(vec![device(
        "scratch",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        false,
    )]);
    f.pressure = Probed::Ok(pressure(0.0, 40.0, 0.0)); // medium: memory
    f.network_sample = Probed::Ok(net(vec![nic_sample("eth0", Some(90.0), 5.0)])); // high
    let found = evaluate(&f, &Thresholds::default());
    let confs: Vec<Confidence> = found.iter().map(|x| x.confidence).collect();
    assert_eq!(
        confs,
        [Confidence::High, Confidence::Medium, Confidence::Low]
    );
    assert!(found.iter().all(has_tier_order));
}

#[test]
fn an_override_changes_the_decision() {
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(6.0, 50.0, 0));
    assert!(run(rule("hypervisor.steal").as_ref(), &f).is_none());
    let strict = Thresholds::from_toml("steal_pct = 5.0\n").expect("valid file");
    assert!(rule("hypervisor.steal").evaluate(&f, &strict).is_some());
}

#[test]
fn every_gain_is_unquantified_or_cites_a_source() {
    // A figure without a source is the thing the design forbids: any gain that is not
    // "unquantified" must say where it comes from, in the text or through the research section.
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(30.0, 95.0, 8));
    f.pressure = Probed::Ok(pressure(40.0, 40.0, 40.0));
    f.fsync = Probed::Ok(vec![fsync("journal", 3000.0, 4000.0)]);
    f.storage = Probed::Ok(vec![device(
        "journal",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        true,
    )]);
    f.disk_sample = Probed::Ok(vec![disk("sda1", "journal", 99.0, 9.0)]);
    f.network_sample = Probed::Ok(net(vec![nic_sample("eth0", Some(95.0), 9.0)]));
    for finding in evaluate(&f, &Thresholds::default()) {
        for r in &finding.recommendations {
            assert!(
                r.research.contains('§') || r.research.starts_with("PERF"),
                "{}: {}",
                finding.rule,
                r.action
            );
            if !r.expected_gain.starts_with("unquantified") {
                let g = &r.expected_gain;
                assert!(
                    g.contains("Azure") || g.contains("kernel patch series"),
                    "unsourced gain: {g}"
                );
            }
        }
    }
}

#[test]
fn the_not_recommended_list_covers_writeback_and_accelerators() {
    let list = not_recommended();
    let text = format!("{list:?}");
    for needle in ["Write-back cache", "SQPOLL", "GPU", "QAT", "SPDK"] {
        assert!(text.contains(needle), "{needle}");
    }
    assert!(
        list.iter()
            .all(|n| !n.why.is_empty() && n.research.contains('§'))
    );
}

// ---- review fixes (G2 fix round 1) --------------------------------------------------------

fn with_await(mut d: DiskSample, r: f64, w: f64) -> DiskSample {
    d.r_await_ms = Some(r);
    d.w_await_ms = Some(w);
    d
}

#[test]
fn a_busy_but_fast_device_is_not_saturated() {
    // The lab normal run: utilisation 99.8 %, queue 7, await 0.1 ms reads and 0.3 ms writes.
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(0.0, 20.0, 0));
    f.disk_sample = Probed::Ok(vec![with_await(
        disk("sda1", "journal", 99.8, 7.0),
        0.1,
        0.3,
    )]);
    assert!(run(rule("disk.saturated").as_ref(), &f).is_none());
    // The verdict is `none`, and it says why: busy but fast.
    let all = evaluate(&f, &Thresholds::default());
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].rule, "none");
    assert!(
        all[0].summary.contains("busy but answers fast"),
        "{}",
        all[0].summary
    );
    assert!(
        all[0]
            .evidence
            .iter()
            .any(|e| e.fact.contains("busy but fast"))
    );
    // The same numbers with a slow answer are a backlog.
    f.disk_sample = Probed::Ok(vec![with_await(
        disk("sda1", "journal", 99.8, 7.0),
        0.1,
        8.0,
    )]);
    let found = run(rule("disk.saturated").as_ref(), &f).expect("slow and busy");
    assert_eq!(found.subject.as_deref(), Some("journal"));
    assert!(
        found
            .evidence
            .iter()
            .any(|e| e.fact.contains("await") && e.crossed)
    );
    // No latency figure at all (no I/O completed): utilisation and queue alone never fire.
    let mut quiet = disk("sda1", "journal", 99.8, 7.0);
    quiet.r_await_ms = None;
    quiet.w_await_ms = None;
    f.disk_sample = Probed::Ok(vec![quiet]);
    assert!(run(rule("disk.saturated").as_ref(), &f).is_none());
}

#[test]
fn the_await_limit_is_higher_for_a_rotational_device() {
    let mut f = Facts::default();
    let mut hdd = device("data", "sdd1", "sdd", WriteCache::WriteBack, false);
    hdd.kind = DeviceKind::Rotational;
    f.storage = Probed::Ok(vec![hdd]);
    f.disk_sample = Probed::Ok(vec![with_await(
        disk("sdd1", "data", 97.0, 6.0),
        10.0,
        12.0,
    )]);
    assert!(
        run(rule("disk.saturated").as_ref(), &f).is_none(),
        "12 ms is normal for a disk that rotates"
    );
    f.disk_sample = Probed::Ok(vec![with_await(
        disk("sdd1", "data", 97.0, 6.0),
        10.0,
        25.0,
    )]);
    assert!(run(rule("disk.saturated").as_ref(), &f).is_some());
}

#[test]
fn a_hot_core_finding_never_recommends_more_vcpus() {
    // The lab constrained run: one CPU at 99 %, the rest idle, PSI 33 %.
    let mut f = Facts::default();
    f.cpu_sample = Probed::Ok(cpu(0.0, 27.6, 1));
    f.pressure = Probed::Ok(pressure(33.0, 0.0, 0.0));
    let found = run(rule("cpu.saturated").as_ref(), &f).expect("fires");
    assert_eq!(found.confidence, Confidence::Medium);
    let text = format!("{found:?}");
    assert!(!text.contains("--cores"), "{text}");
    assert!(
        found.recommendations.iter().all(|r| r.tier != Tier::T2),
        "no VM resize for a confined load"
    );
    assert!(
        found.recommendations[0].action.contains("confinement"),
        "{}",
        found.recommendations[0].action
    );
    assert!(has_tier_order(&found));
    // When every vCPU is busy the resize advice stays.
    f.cpu_sample = Probed::Ok(cpu(0.0, 92.0, 8));
    let all_busy = run(rule("cpu.saturated").as_ref(), &f).expect("fires");
    assert!(format!("{all_busy:?}").contains("--cores"));
}

#[test]
fn a_flush_that_is_not_slow_recommends_a_measurement_not_a_purchase() {
    let mut f = Facts::default();
    f.fsync = Probed::Ok(vec![fsync("scratch", 400.0, 800.0)]);
    f.storage = Probed::Ok(vec![device(
        "scratch",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        false,
    )]);
    let found = run(rule("disk.journal_fsync").as_ref(), &f).expect("volatile cache and 0.8 ms");
    assert_eq!(found.confidence, Confidence::Low);
    assert!(
        found.recommendations.iter().all(|r| r.tier != Tier::T3),
        "no purchase"
    );
    assert!(
        found
            .recommendations
            .iter()
            .all(|r| r.tier != Tier::T1 && r.tier != Tier::T2)
    );
    let advice = &found.recommendations[0];
    assert_eq!(advice.tier, Tier::T0);
    assert!(advice.action.contains("power-cut") && advice.action.contains("--fsync-iterations"));
    // A slow flush still recommends the PLP device (the arm that crossed the threshold).
    f.fsync = Probed::Ok(vec![fsync("scratch", 3000.0, 3500.0)]);
    let slow = run(rule("disk.journal_fsync").as_ref(), &f).expect("slow");
    assert!(slow.recommendations.iter().any(|r| r.tier == Tier::T3));
}

#[test]
fn a_fast_flush_on_a_virtual_disk_between_the_floors_asks_to_confirm_the_cache_mode() {
    let mut f = Facts::default();
    f.platform = Probed::Ok(platform(Some(true)));
    f.storage = Probed::Ok(vec![device(
        "journal",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        true,
    )]);
    // p50 60 us: under the 100 us floor, the host answers from memory.
    f.fsync = Probed::Ok(vec![fsync("journal", 60.0, 90.0)]);
    let fast = run(rule("disk.virtual_settings").as_ref(), &f).expect("fast flush");
    assert!(fast.summary.contains("probably caches"));
    // p50 300 us, p99 400 us: neither slow nor clearly host-cached.
    f.fsync = Probed::Ok(vec![fsync("journal", 300.0, 400.0)]);
    let confirm = run(rule("disk.virtual_settings").as_ref(), &f).expect("between the floors");
    assert_eq!(confirm.confidence, Confidence::Low);
    assert!(
        confirm.summary.contains("confirm the host cache mode"),
        "{}",
        confirm.summary
    );
    assert!(
        run(rule("disk.journal_fsync").as_ref(), &f).is_none(),
        "not a journal-latency case"
    );
    // p99 above 0.5 ms is `disk.journal_fsync`'s arm, not this one.
    f.fsync = Probed::Ok(vec![fsync("journal", 300.0, 900.0)]);
    assert!(run(rule("disk.virtual_settings").as_ref(), &f).is_none());
    assert!(run(rule("disk.journal_fsync").as_ref(), &f).is_some());
}

#[test]
fn the_io_uring_advice_needs_the_platform_fact() {
    let mut f = Facts::default();
    f.disk_sample = Probed::Ok(vec![disk("sdd", "data", 95.0, 6.0)]);
    let found = run(rule("disk.saturated").as_ref(), &f).expect("fires");
    assert!(
        found
            .recommendations
            .iter()
            .all(|r| !r.action.contains("io_uring"))
    );
}

#[test]
fn a_rule_called_directly_returns_recommendations_in_tier_order() {
    let t = Thresholds::default();
    let mut f = Facts::default();
    f.fsync = Probed::Ok(vec![fsync("journal", 3000.0, 3500.0)]);
    f.storage = Probed::Ok(vec![device(
        "journal",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        true,
    )]);
    f.cpu_sample = Probed::Ok(cpu(0.0, 92.0, 8));
    f.pressure = Probed::Ok(pressure(40.0, 0.0, 0.0));
    f.disk_sample = Probed::Ok(vec![disk("sda1", "journal", 99.0, 8.0)]);
    for id in ["disk.journal_fsync", "cpu.saturated", "disk.saturated"] {
        let found = rule(id).evaluate(&f, &t).expect("fires");
        assert!(has_tier_order(&found), "{id}: {:?}", found.recommendations);
    }
}

#[test]
fn drops_are_not_presented_as_proof_of_congestion() {
    let mut f = Facts::default();
    f.network_sample = Probed::Ok(net(vec![nic_sample("eth0", Some(10.0), 5.0)]));
    let found = run(rule("network.saturated").as_ref(), &f).expect("drops");
    assert!(
        found
            .evidence
            .iter()
            .any(|e| e.fact.contains("other than congestion")),
        "{:?}",
        found.evidence
    );
}

// ---- re-review round 1 (R-PA1-26) ---------------------------------------------------------

#[test]
fn every_rule_called_directly_returns_its_recommendations_in_tier_order() {
    // One set of facts that makes every rule fire.
    let t = Thresholds::default();
    let mut f = Facts::default();
    f.cpu = Probed::Ok(cpu_inv(Some(false)));
    f.platform = Probed::Ok(platform(Some(true)));
    f.storage = Probed::Ok(vec![device(
        "journal",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        true,
    )]);
    f.network = Probed::Ok(vec![nic_inv("eth0", 1)]);
    f.cpu_sample = Probed::Ok(cpu(15.0, 92.0, 8));
    f.pressure = Probed::Ok(pressure(40.0, 20.0, 15.0));
    f.memory_sample = Probed::Ok(mem_sample(1.0, 50.0, Some(5.0)));
    f.fsync = Probed::Ok(vec![fsync("journal", 50.0, 3000.0)]);
    f.disk_sample = Probed::Ok(vec![disk("sda1", "journal", 99.0, 8.0)]);
    f.network_sample = Probed::Ok(NetworkSample {
        nics: vec![nic_sample("eth0", Some(90.0), 5.0)],
        softirq_net_rx: Some(SoftirqNetRx {
            events: 100_000,
            max_cpu_share_pct: 95.0,
            max_cpu: 0,
        }),
    });
    f.checksum = Probed::Ok(ChecksumResult {
        algorithm: "crc32c".to_owned(),
        mb_per_s: 100.0,
        bytes: 1,
    });
    let rules = all_rules();
    assert_eq!(rules.len(), 9);
    for r in &rules {
        let found = r
            .evaluate(&f, &t)
            .unwrap_or_else(|| panic!("{} must fire on these facts", r.id()));
        assert!(
            has_tier_order(&found),
            "{}: {:?}",
            r.id(),
            found
                .recommendations
                .iter()
                .map(|x| x.tier)
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn the_psi_only_disk_finding_recommends_a_measurement_and_nothing_else() {
    let mut f = Facts::default();
    f.platform = Probed::Ok(platform(Some(true)));
    f.disk_sample = Probed::Ok(vec![disk("sdd", "data", 40.0, 1.0)]);
    f.pressure = Probed::Ok(pressure(0.0, 0.0, 15.0));
    let found = run(rule("disk.saturated").as_ref(), &f).expect("PSI io full arm");
    assert_eq!(found.confidence, Confidence::Low);
    assert_eq!(
        found.recommendations.len(),
        1,
        "{:?}",
        found.recommendations
    );
    let advice = &found.recommendations[0];
    assert_eq!(advice.tier, Tier::T0);
    assert!(advice.action.contains("iostat") && advice.action.contains("pidstat"));
    let text = format!("{found:?}");
    assert!(!text.contains("io_uring") && !text.contains("separate devices"));
    assert!(found.recommendations.iter().all(|r| r.tier != Tier::T3));
    // With a busy and slow store device the full advice returns.
    f.disk_sample = Probed::Ok(vec![disk("sdd", "data", 97.0, 7.0)]);
    let busy = run(rule("disk.saturated").as_ref(), &f).expect("both arms");
    assert!(busy.recommendations.iter().any(|r| r.tier == Tier::T3));
}

#[test]
fn the_not_slow_fsync_finding_is_a_durability_question_not_a_latency_one() {
    let mut f = Facts::default();
    f.fsync = Probed::Ok(vec![fsync("scratch", 400.0, 800.0)]);
    f.storage = Probed::Ok(vec![device(
        "scratch",
        "sda1",
        "sda",
        WriteCache::WriteBack,
        false,
    )]);
    let found = run(rule("disk.journal_fsync").as_ref(), &f).expect("volatile cache and 0.8 ms");
    assert_eq!(found.bottleneck, Bottleneck::JournalDurability);
    f.fsync = Probed::Ok(vec![fsync("scratch", 3000.0, 3500.0)]);
    let slow = run(rule("disk.journal_fsync").as_ref(), &f).expect("slow");
    assert_eq!(slow.bottleneck, Bottleneck::JournalLatency);
}

// ---- round 3 (R-PA1-28, R-PA1-29) ----------------------------------------------------------

fn separate_stores() -> Vec<StorageDevice> {
    vec![
        device("journal", "sdb1", "sdb", WriteCache::WriteBack, true),
        device("metadata", "sdc1", "sdc", WriteCache::WriteBack, true),
        device("data", "sdd1", "sdd", WriteCache::WriteBack, true),
    ]
}

#[test]
fn the_own_device_advice_appears_only_when_the_journal_shares_a_disk() {
    let mut f = Facts::default();
    f.fsync = Probed::Ok(vec![fsync("journal", 1500.0, 2500.0)]);
    // Shared: the journal and the data store sit on one disk.
    f.storage = Probed::Ok(vec![
        device("journal", "sda1", "sda", WriteCache::WriteBack, true),
        device("data", "sda2", "sda", WriteCache::WriteBack, true),
    ]);
    let shared = run(rule("disk.journal_fsync").as_ref(), &f).expect("fires");
    assert!(
        shared
            .recommendations
            .iter()
            .any(|r| r.action.contains("Give the journal its own device"))
    );
    // One disk per store: the advice is left out, whatever its wording.
    f.storage = Probed::Ok(separate_stores());
    let alone = run(rule("disk.journal_fsync").as_ref(), &f).expect("fires");
    assert!(
        alone
            .recommendations
            .iter()
            .all(|r| !r.action.to_lowercase().contains("own device")
                && !r.action.contains("separate stores")),
        "{:?}",
        alone.recommendations
    );
    assert!(alone.recommendations.iter().any(|r| r.tier == Tier::T3));
    assert!(has_tier_order(&alone));
    // Unknown layout or unresolved empty-disk entries: nothing to claim either.
    f.storage = Probed::skipped("no storage");
    let unknown = run(rule("disk.journal_fsync").as_ref(), &f).expect("fires");
    assert!(
        unknown
            .recommendations
            .iter()
            .all(|r| !r.action.to_lowercase().contains("own device"))
    );
    f.storage = Probed::Ok(vec![
        device("journal", "unresolved", "", WriteCache::WriteBack, true),
        device("data", "unresolved", "", WriteCache::WriteBack, true),
    ]);
    let unresolved = run(rule("disk.journal_fsync").as_ref(), &f).expect("fires");
    assert!(
        unresolved
            .recommendations
            .iter()
            .all(|r| !r.action.to_lowercase().contains("own device"))
    );
}

#[test]
fn a_slow_metadata_flush_fires_when_the_journal_is_fine() {
    let mut f = Facts::default();
    f.storage = Probed::Ok(separate_stores());
    f.fsync = Probed::Ok(vec![
        fsync("journal", 300.0, 900.0),
        fsync("metadata", 1500.0, 3000.0),
        fsync("data", 300.0, 900.0),
    ]);
    // With write-back at 0.9 ms, the journal hits the Low no-PLP arm while metadata crosses the
    // slow threshold: the summary names only metadata as slow.
    let found = run(rule("disk.journal_fsync").as_ref(), &f).expect("metadata is slow");
    assert_eq!(found.bottleneck, Bottleneck::JournalLatency);
    assert!(found.subject.as_deref().unwrap().contains("metadata"));
    assert!(found.summary.contains("metadata") && !found.summary.contains("journal"));
    assert!(
        found
            .evidence
            .iter()
            .any(|e| e.fact.contains("p99 on store metadata") && e.crossed)
    );
    assert!(
        found
            .evidence
            .iter()
            .all(|e| !e.fact.contains("p99 on store journal") || !e.crossed)
    );
    assert!(has_tier_order(&found));

    // With write-through on the journal (or flush < 0.5 ms), the journal does not fire at all:
    // only metadata is named.
    let mut wt = f;
    wt.storage = Probed::Ok(vec![
        device("journal", "sdb1", "sdb", WriteCache::WriteThrough, true),
        device("metadata", "sdc1", "sdc", WriteCache::WriteBack, true),
        device("data", "sdd1", "sdd", WriteCache::WriteBack, true),
    ]);
    let meta_only = run(rule("disk.journal_fsync").as_ref(), &wt).expect("metadata alone fires");
    assert_eq!(meta_only.subject.as_deref(), Some("metadata"));
    assert!(
        meta_only
            .evidence
            .iter()
            .all(|e| !e.fact.contains("store journal"))
    );
    assert!(has_tier_order(&meta_only));

    // Metadata-only volatile cache without PLP evidence gives JournalDurability.
    wt.fsync = Probed::Ok(vec![
        fsync("journal", 100.0, 200.0),
        fsync("metadata", 400.0, 900.0),
    ]);
    let meta_dur = run(rule("disk.journal_fsync").as_ref(), &wt).expect("metadata no_plp fires");
    assert_eq!(meta_dur.bottleneck, Bottleneck::JournalDurability);
    assert_eq!(meta_dur.subject.as_deref(), Some("metadata"));
}

#[test]
fn both_commit_path_stores_are_named_when_both_cross() {
    let mut f = Facts::default();
    f.storage = Probed::Ok(separate_stores());
    f.fsync = Probed::Ok(vec![
        fsync("journal", 1500.0, 2500.0),
        fsync("metadata", 1500.0, 3000.0),
        fsync("data", 300.0, 900.0),
    ]);
    let found = run(rule("disk.journal_fsync").as_ref(), &f).expect("both slow");
    assert_eq!(found.subject.as_deref(), Some("journal, metadata"));
    for store in ["journal", "metadata"] {
        assert!(
            found
                .evidence
                .iter()
                .any(|e| e.fact.contains(&format!("p99 on store {store}")) && e.crossed),
            "{store}"
        );
    }
    // The data store appears as context and is not judged.
    assert!(
        found
            .evidence
            .iter()
            .any(|e| e.fact.contains("store data") && e.threshold.is_none() && !e.crossed)
    );
}

#[test]
fn a_slow_data_flush_alone_never_fires() {
    let mut f = Facts::default();
    f.storage = Probed::Ok(separate_stores());
    f.fsync = Probed::Ok(vec![
        fsync("journal", 100.0, 200.0),
        fsync("metadata", 100.0, 200.0),
        fsync("data", 5000.0, 9000.0),
    ]);
    assert!(run(rule("disk.journal_fsync").as_ref(), &f).is_none());
}
