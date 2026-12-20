// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Probe and parser tests on the committed fixtures: real lab captures (`fixtures/lab`) and
//! hand-written edge cases (`fixtures/synthetic`).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use std::path::Path;

use nerofs_advisor::facts::{
    Arch, DeviceKind, FactSet, Facts, IoUringState, Probed, StorageDevice, WriteCache,
};
use nerofs_advisor::parse::{
    active_scheduler, find_mount, parse_cpuinfo, parse_diskstats, parse_kernel_version,
    parse_meminfo, parse_mounts, parse_net_dev, parse_psi, parse_softirqs, parse_stat,
    parse_vmstat,
};
use nerofs_advisor::probe::inventory::{device_info, nic_info, parent_disk};
use nerofs_advisor::probe::sample::{
    cpu_sample, disk_sample, memory_sample, network_sample, pressure_sample,
};
use nerofs_advisor::probe::{ProbeCtx, Stage, all_probes};
use nerofs_advisor::roots::Roots;

fn run_probe(name: &str, ctx: &ProbeCtx) -> FactSet {
    let probe = all_probes()
        .into_iter()
        .find(|p| p.name() == name)
        .expect("probe is registered");
    probe.collect(ctx).expect("probe does not error")
}

// ---- parsers on real lab files ------------------------------------------------------------

#[test]
fn cpuinfo_lab_x86() {
    let t = common::tree("lab");
    let info = parse_cpuinfo(&t.roots.read_proc("cpuinfo").unwrap()).unwrap();
    assert_eq!(info.arch, Arch::X86_64);
    assert_eq!(info.logical_cpus, 8);
    assert!(info.model.contains("Xeon"));
    for f in ["sse4_2", "avx2", "aes", "pclmulqdq", "hypervisor"] {
        assert!(info.flags.iter().any(|x| x == f), "missing flag {f}");
    }
}

#[test]
fn cpuinfo_aarch64_synthetic() {
    let t = common::tree("synthetic/aarch64");
    let info = parse_cpuinfo(&t.roots.read_proc("cpuinfo").unwrap()).unwrap();
    assert_eq!(info.arch, Arch::Aarch64);
    assert_eq!(info.logical_cpus, 2);
    assert_eq!(info.model, "arm implementer 0x41 part 0xd0c");
    assert!(info.flags.iter().any(|f| f == "crc32") && info.flags.iter().any(|f| f == "pmull"));
}

#[test]
fn cpuinfo_garbage_is_none() {
    assert!(parse_cpuinfo("").is_none());
    assert!(parse_cpuinfo("nothing useful here\n").is_none());
}

#[test]
fn meminfo_lab() {
    let t = common::tree("lab");
    let m = parse_meminfo(&t.roots.read_proc("meminfo").unwrap());
    assert_eq!(m.get("MemTotal"), Some(&8_137_508));
    assert_eq!(m.get("HugePages_Total"), Some(&0));
    assert_eq!(m.get("Hugepagesize"), Some(&2048));
}

#[test]
fn stat_lab_has_total_and_per_cpu() {
    let t = common::tree("lab/samples/1");
    let s = parse_stat(&t.roots.read_proc("stat").unwrap()).unwrap();
    assert_eq!(s.per_cpu.len(), 8);
    assert!(s.total.total() > 0 && s.total.steal == 28124);
}

#[test]
fn stat_short_or_missing_cpu_line_is_none() {
    assert!(parse_stat("intr 1 2 3\n").is_none());
    assert!(parse_stat("cpu  1 2\n").is_none());
    // Old kernels have fewer fields: missing ones count as zero.
    let s = parse_stat("cpu  1 2 3 4\ncpu0 1 2 3 4\n").unwrap();
    assert_eq!((s.total.steal, s.total.iowait, s.per_cpu.len()), (0, 0, 1));
}

#[test]
fn psi_lab_and_no_full_line() {
    let t = common::tree("lab/samples/2");
    let io = parse_psi(&t.roots.read_proc("pressure/io").unwrap()).unwrap();
    assert!(io.full.is_some());
    assert_eq!(io.some.total, 3_128_444_507);
    let cpu_old = parse_psi("some avg10=1.50 avg60=0.00 avg300=0.00 total=10\n").unwrap();
    assert!(cpu_old.full.is_none());
    assert!((cpu_old.some.avg10 - 1.5).abs() < 1e-9);
    assert!(parse_psi("").is_none());
}

#[test]
fn diskstats_lab_and_short_lines() {
    let t = common::tree("lab/samples/2");
    let disks = parse_diskstats(&t.roots.read_proc("diskstats").unwrap());
    let sdd = disks.iter().find(|d| d.name == "sdd").expect("sdd");
    assert!(sdd.reads > 0 && sdd.sectors_written > 0);
    assert!(disks.iter().any(|d| d.name == "sda1"));
    // A line with fewer than 11 counters is skipped, not guessed.
    let partial = parse_diskstats("   8   0 sda 1 2 3\n   8   1 sda1 1 0 8 1 0 0 0 0 0 1 1\n");
    assert_eq!(partial.len(), 1);
    assert_eq!(partial[0].name, "sda1");
}

#[test]
fn vmstat_net_dev_softirqs_lab() {
    let t = common::tree("lab/samples/0");
    let v = parse_vmstat(&t.roots.read_proc("vmstat").unwrap()).unwrap();
    assert_eq!(v.pgmajfault, 150_313);
    assert!(parse_vmstat("nr_free_pages 1\n").is_none());
    let nets = parse_net_dev(&t.roots.read_proc("net/dev").unwrap());
    assert!(nets.iter().any(|n| n.name == "eth0" && n.rx_bytes > 0));
    assert!(nets.iter().any(|n| n.name == "lo"));
    let sirq = parse_softirqs(&t.roots.read_proc("softirqs").unwrap()).unwrap();
    assert_eq!(sirq.rows.get("NET_RX").map(Vec::len), Some(8));
    assert!(parse_softirqs("not a softirq file").is_none());
}

#[test]
fn mounts_lab_and_find_mount() {
    let t = common::tree("lab");
    let mounts = parse_mounts(&t.roots.read_proc("mounts").unwrap());
    let m = find_mount(&mounts, Path::new("/srv/nerofs/journal/scratch/x")).expect("mount");
    assert_eq!(
        (m.source.as_str(), m.fs_type.as_str(), m.options.as_str()),
        ("/dev/sdb", "ext4", "rw,noatime")
    );
    // Longest prefix wins; an unrelated path falls back to the root file system.
    let root = find_mount(&mounts, Path::new("/home/someone")).expect("root");
    assert_eq!(root.source, "/dev/sda1");
    // A sibling of a mount point is not inside it (path components, not string prefixes).
    let sibling = find_mount(&mounts, Path::new("/srv/nerofs/journal2")).expect("root");
    assert_eq!(sibling.source, "/dev/sda1");
}

#[test]
fn mounts_unescape_spaces() {
    let m = parse_mounts("/dev/sdx1 /mnt/my\\040disk ext4 rw 0 0\n");
    assert_eq!(m[0].mount_point, "/mnt/my disk");
}

#[test]
fn scheduler_and_kernel_version() {
    assert_eq!(
        active_scheduler("mq-deadline [none] kyber\n").as_deref(),
        Some("none")
    );
    assert_eq!(active_scheduler("none mq-deadline"), None);
    assert_eq!(
        parse_kernel_version("6.12.118+deb13-cloud-amd64"),
        Some((6, 12))
    );
    assert_eq!(parse_kernel_version("5.4.0-1"), Some((5, 4)));
    assert_eq!(parse_kernel_version("garbage"), None);
}

// ---- inventory probes on fixtures ---------------------------------------------------------

#[test]
fn inventory_cpu_lab() {
    let t = common::tree("lab");
    let ctx = ProbeCtx::new(t.roots.clone());
    let FactSet::Cpu(cpu) = run_probe("inventory.cpu", &ctx) else {
        panic!("expected cpu facts")
    };
    assert_eq!(cpu.arch, Arch::X86_64);
    assert_eq!(cpu.logical_cpus, 8);
    assert_eq!(cpu.hardware_crc32c, Some(true));
    assert_eq!(cpu.numa_nodes, Some(1));
    for f in ["sse4_2", "avx2", "aes", "pclmulqdq"] {
        assert!(cpu.notable_flags.iter().any(|x| x == f));
    }
}

#[test]
fn inventory_cpu_aarch64_uses_crc32_flag() {
    let t = common::tree("synthetic/aarch64");
    let ctx = ProbeCtx::new(t.roots.clone());
    let FactSet::Cpu(cpu) = run_probe("inventory.cpu", &ctx) else {
        panic!("expected cpu facts")
    };
    assert_eq!(cpu.arch, Arch::Aarch64);
    assert_eq!(cpu.hardware_crc32c, Some(true));
    assert_eq!(cpu.numa_nodes, None, "no node directory: unknown, not 1");
}

#[test]
fn inventory_memory_lab() {
    let t = common::tree("lab");
    let FactSet::Memory(m) = run_probe("inventory.memory", &ProbeCtx::new(t.roots.clone())) else {
        panic!("expected memory facts")
    };
    assert_eq!(m.total_kib, 8_137_508);
    assert_eq!(m.available_kib, Some(7_505_388));
    assert_eq!(m.dirty_kib, Some(5988));
    assert_eq!(m.hugepage_size_kib, Some(2048));
}

#[test]
fn inventory_platform_lab() {
    let t = common::tree("lab");
    let FactSet::Platform(p) = run_probe("inventory.platform", &ProbeCtx::new(t.roots.clone()))
    else {
        panic!("expected platform facts")
    };
    assert_eq!(p.kernel_version, Some((6, 12)));
    assert_eq!(p.io_uring, IoUringState::Enabled);
    assert_eq!(p.virtualised, Some(true));
    assert_eq!(p.vendor.as_deref(), Some("QEMU"));
}

#[test]
fn inventory_network_lab_nic_with_unknown_speed() {
    let t = common::tree("lab");
    let FactSet::Network(nics) = run_probe("inventory.network", &ProbeCtx::new(t.roots.clone()))
    else {
        panic!("expected network facts")
    };
    let eth0 = nics.iter().find(|n| n.name == "eth0").expect("eth0");
    assert_eq!(
        eth0.speed_mbit, None,
        "the driver reports -1: unknown, not a speed"
    );
    assert_eq!(
        (eth0.rx_queues, eth0.tx_queues, eth0.mtu),
        (1, 1, Some(1500))
    );
    assert_eq!(eth0.driver.as_deref(), Some("virtio_net"));
    assert!(!eth0.loopback);
    assert!(nics.iter().find(|n| n.name == "lo").expect("lo").loopback);
}

#[test]
fn inventory_network_synthetic_multiqueue_and_missing_speed_file() {
    let t = common::tree("synthetic/nic");
    let ens = nic_info(&t.roots, "ens1");
    assert_eq!(
        (ens.speed_mbit, ens.rx_queues, ens.tx_queues, ens.mtu),
        (Some(10_000), 4, 4, Some(9000))
    );
    assert_eq!(ens.driver.as_deref(), Some("mlx5_core"));
    let bond = nic_info(&t.roots, "bond0");
    assert_eq!(
        (bond.speed_mbit, bond.rx_queues, bond.driver),
        (None, 0, None)
    );
}

#[test]
fn storage_device_lab_virtual_scsi() {
    let t = common::tree("lab");
    let d = device_info(&t.roots, "sda1", Some("journal"));
    assert_eq!(d.store.as_deref(), Some("journal"));
    assert_eq!((d.device.as_str(), d.disk.as_str()), ("sda1", "sda"));
    assert_eq!(d.kind, DeviceKind::VirtualScsi);
    assert_eq!(d.write_cache, Some(WriteCache::WriteBack));
    assert_eq!(d.scheduler.as_deref(), Some("none"));
    assert_eq!(d.rotational, Some(false));
    assert_eq!(d.vendor.as_deref(), Some("QEMU"));
    assert_eq!(d.model.as_deref(), Some("QEMU HARDDISK"));
    assert_eq!(d.virtual_disk, Some(true));
    assert!(d.nr_requests.is_some() && d.logical_block_size.is_some());
}

#[test]
fn storage_listing_without_stores_skips_loop_and_optical() {
    let t = common::tree("lab");
    let FactSet::Storage(devs) = run_probe("inventory.storage", &ProbeCtx::new(t.roots.clone()))
    else {
        panic!("expected storage facts")
    };
    let names: Vec<&str> = devs.iter().map(|d| d.device.as_str()).collect();
    assert_eq!(names, ["sda", "sdb", "sdc", "sdd"]);
    assert!(devs.iter().all(|d| d.store.is_none()));
}

#[test]
fn storage_device_without_queue_directory() {
    let t = common::tree("synthetic/noqueue");
    let d: StorageDevice = device_info(&t.roots, "dm-0", None);
    assert_eq!(d.kind, DeviceKind::DeviceMapper);
    assert!(d.write_cache.is_none() && d.scheduler.is_none() && d.nr_requests.is_none());
    assert!(d.rotational.is_none() && d.queue_depth.is_none());
    assert_eq!(d.virtual_disk, None);
}

#[test]
fn storage_nvme_partition_uses_parent_queue() {
    let t = common::tree("synthetic/noqueue");
    assert_eq!(parent_disk(&t.roots, "nvme0n1p2"), "nvme0n1");
    assert_eq!(parent_disk(&t.roots, "nvme0n1"), "nvme0n1");
    assert_eq!(parent_disk(&t.roots, "unknown9"), "unknown9");
    let d = device_info(&t.roots, "nvme0n1p2", Some("data"));
    assert_eq!(d.disk, "nvme0n1");
    assert_eq!(d.kind, DeviceKind::Nvme);
    assert_eq!(d.write_cache, Some(WriteCache::WriteThrough));
    assert_eq!(d.scheduler.as_deref(), Some("none"));
    assert_eq!(d.nr_requests, Some(1023));
    assert_eq!(d.virtual_disk, Some(false));
}

#[test]
fn storage_probe_with_a_real_directory_never_panics_and_never_leaks_the_path() {
    let t = common::tree("lab");
    let scratch = tempfile::tempdir().expect("tempdir");
    let mut ctx = ProbeCtx::new(t.roots.clone());
    ctx.stores = vec![nerofs_advisor::probe::StoreSpec {
        name: "journal".to_owned(),
        path: scratch.path().to_owned(),
    }];
    let FactSet::Storage(devs) = run_probe("inventory.storage", &ctx) else {
        panic!("expected storage facts")
    };
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0].store.as_deref(), Some("journal"));
    // Either resolved against the fixture tree or unresolved with a reason; no local path.
    let shown = format!("{devs:?}");
    assert!(!shown.contains(scratch.path().to_str().unwrap()));
}

#[test]
fn every_inventory_probe_is_skipped_on_an_empty_tree() {
    let t = common::tree("synthetic/empty");
    let ctx = ProbeCtx::new(t.roots.clone());
    let mut facts = Facts::default();
    for probe in all_probes()
        .iter()
        .filter(|p| p.stage() == Stage::Inventory)
    {
        let status = facts.absorb(probe.name(), probe.collect(&ctx));
        assert_eq!(status.status, "skipped", "{}", probe.name());
        assert!(status.reason.is_some());
    }
    assert!(matches!(facts.cpu, Probed::Skipped { .. }));
    assert!(facts.storage.get().is_none() && facts.network.get().is_none());
}

#[test]
fn sample_probes_are_skipped_without_a_window() {
    let t = common::tree("lab");
    let ctx = ProbeCtx::new(t.roots.clone());
    for probe in all_probes().iter().filter(|p| p.stage() == Stage::Sample) {
        assert!(
            matches!(probe.collect(&ctx), Ok(FactSet::Skipped(_))),
            "{}",
            probe.name()
        );
    }
}

#[test]
fn bench_probes_without_scratch_or_tools_are_skipped_with_a_reason() {
    let t = common::tree("lab");
    let ctx = ProbeCtx::new(t.roots.clone());
    for name in ["bench.fsync", "bench.fio", "bench.network"] {
        let FactSet::Skipped(reason) = run_probe(name, &ctx) else {
            panic!("{name} should be skipped")
        };
        assert!(!reason.is_empty());
    }
}

// ---- sample probes: real lab series -------------------------------------------------------

#[test]
fn lab_series_cpu_sample() {
    let series = common::lab_series();
    let c = cpu_sample(&series).expect("cpu sample");
    assert_eq!(c.vcpus, 8);
    assert!((c.window_secs - 4.04).abs() < 0.01);
    // From the two cpu lines: user +773, system +40, softirq +2, idle +2417, iowait +1 ticks.
    assert!(
        (c.user_pct - 773.0 * 100.0 / 3233.0).abs() < 0.01,
        "{}",
        c.user_pct
    );
    assert!((c.idle_pct - 2417.0 * 100.0 / 3233.0).abs() < 0.01);
    assert_eq!(c.steal_pct, 0.0);
    let sum = c.user_pct + c.system_pct + c.iowait_pct + c.steal_pct + c.idle_pct;
    assert!((sum - 100.0).abs() < 0.01, "{sum}");
    assert_eq!(c.per_cpu_busy_pct.len(), 8);
    // The per-CPU user/system split is kept, in the same order as the busy list.
    assert_eq!(c.per_cpu_ids, (0..8).collect::<Vec<u32>>());
    assert_eq!(c.per_cpu_user_pct.len(), 8);
    assert_eq!(c.per_cpu_system_pct.len(), 8);
    for i in 0..8 {
        let split = c.per_cpu_user_pct[i] + c.per_cpu_system_pct[i];
        assert!((split - c.per_cpu_busy_pct[i]).abs() < 1e-9, "cpu {i}");
    }
}

#[test]
fn per_cpu_figures_are_paired_by_cpu_number_not_by_position() {
    let full = cpu_sample(&common::lab_series()).expect("cpu sample");
    // CPU 3 is missing from the first snapshot (it came online during the window).
    let mut series = common::lab_series();
    series.snapshots[0]
        .stat
        .as_mut()
        .expect("stat")
        .per_cpu
        .retain(|(id, _)| *id != 3);
    let c = cpu_sample(&series).expect("cpu sample");
    assert_eq!(
        c.per_cpu_ids,
        [0, 1, 2, 4, 5, 6, 7],
        "CPU 3 cannot be paired"
    );
    for (i, id) in c.per_cpu_ids.iter().enumerate() {
        let j = full.per_cpu_ids.iter().position(|x| x == id).expect("id");
        assert_eq!(c.per_cpu_busy_pct[i], full.per_cpu_busy_pct[j], "cpu {id}");
    }
}

#[test]
fn lab_series_pressure_memory_disk_network() {
    let series = common::lab_series();
    let p = pressure_sample(&series).expect("pressure");
    let io = p.io.expect("io");
    assert!(io.full_avg10_mean.is_some());
    assert!(io.some_window_pct >= 0.0 && io.some_window_pct < 100.0);

    let m = memory_sample(&series).expect("memory");
    // pgmajfault 150313 -> 150317 over 4.04 s.
    assert!(
        (m.majfault_per_s - 4.0 / 4.04).abs() < 0.05,
        "{}",
        m.majfault_per_s
    );
    assert!(m.available_pct_min.expect("available") > 50.0);

    let stores = vec![("journal".to_owned(), "sdb".to_owned(), "sdb".to_owned())];
    let rows = disk_sample(&series, &stores).expect("disks");
    let sdb = rows
        .iter()
        .find(|r| r.device == "sdb")
        .expect("mapped row is kept even if idle");
    assert_eq!(sdb.stores, ["journal"]);
    assert!(rows.iter().all(|r| !r.device.starts_with("loop")));
    assert!(rows.iter().all(|r| (0.0..=100.0).contains(&r.util_pct)));

    let mut speeds = std::collections::BTreeMap::new();
    speeds.insert("eth0".to_owned(), 1000);
    let n = network_sample(&series, &speeds).expect("network");
    assert!(n.nics.iter().all(|x| x.name != "lo"));
    let eth0 = n.nics.iter().find(|x| x.name == "eth0").expect("eth0");
    assert!(eth0.util_pct.is_some());
    assert!(n.softirq_net_rx.is_some());
}

#[test]
fn network_sample_without_speed_has_no_utilisation() {
    let series = common::lab_series();
    let n = network_sample(&series, &std::collections::BTreeMap::new()).expect("network");
    assert!(n.nics.iter().all(|x| x.util_pct.is_none()));
}

#[test]
fn series_with_one_snapshot_gives_no_samples() {
    let mut series = common::lab_series();
    series.snapshots.truncate(1);
    assert!(cpu_sample(&series).is_none());
    assert!(pressure_sample(&series).is_none());
    assert!(memory_sample(&series).is_none());
    assert!(disk_sample(&series, &[]).is_none());
    assert!(network_sample(&series, &std::collections::BTreeMap::new()).is_none());
}

#[test]
fn snapshot_of_an_empty_tree_has_no_counters() {
    let t = common::tree("synthetic/empty");
    let s = nerofs_advisor::probe::sample::Snapshot::read(&Roots::under(t.dir.path()), 0.0);
    assert!(s.stat.is_none() && s.psi_cpu.is_none() && s.disks.is_none() && s.vmstat.is_none());
    assert!(s.meminfo.is_none() && s.net.is_none() && s.softirqs.is_none());
}

#[test]
fn summarise_uses_hdrhistogram_and_is_schema1_compatible() {
    use nerofs_advisor::facts::{Facts, FsyncResult, Probed};
    use nerofs_advisor::probe::bench::summarise;
    use nerofs_advisor::report::{Report, RunInfo, render_markdown};

    // Empty slice produces zeros and None for optional tail percentiles.
    let empty = summarise("journal", &[], 1.0);
    assert_eq!(empty.iterations, 0);
    assert_eq!(empty.p95_us, None);
    assert_eq!(empty.p999_us, None);

    // Single-element and extreme u64::MAX samples never drop or invert quantiles.
    let single = summarise("journal", &[42_000], 1.0);
    assert_eq!(single.iterations, 1);
    assert!(
        single.p50_us <= single.p95_us.expect("p95")
            && single.p95_us.expect("p95") <= single.p99_us
            && single.p99_us <= single.p999_us.expect("p99.9")
            && single.p999_us.expect("p99.9") <= single.max_us
    );
    let huge = summarise("journal", &[u64::MAX], 1.0);
    let huge_us = u64::MAX as f64 / 1000.0;
    assert!((huge.max_us - huge_us).abs() / huge_us < 1e-6);
    assert!((huge.p99_us - huge_us).abs() / huge_us < 1e-3);
    assert!(huge.p99_us <= huge.max_us);

    // 1000 samples from 1 us to 1000 us.
    let samples_ns: Vec<u64> = (1u64..=1000).map(|us| us * 1000).collect();
    let r = summarise("journal", &samples_ns, 2.0);
    assert_eq!(r.iterations, 1000);
    let p95 = r.p95_us.expect("p95_us populated");
    let p999 = r.p999_us.expect("p999_us populated");
    assert!(
        r.p50_us <= p95 && p95 <= r.p99_us && r.p99_us <= p999 && p999 <= r.max_us,
        "non-monotonic percentiles: p50={} p95={} p99={} p99.9={} max={}",
        r.p50_us,
        p95,
        r.p99_us,
        p999,
        r.max_us
    );
    assert!((r.p50_us - 500.0).abs() <= 5.0, "p50={}", r.p50_us);
    assert!((p95 - 950.0).abs() <= 10.0, "p95={p95}");
    assert!((r.p99_us - 990.0).abs() <= 10.0, "p99={}", r.p99_us);
    assert!((p999 - 999.0).abs() <= 10.0, "p99.9={p999}");
    assert!((r.ops_per_s - 500.0).abs() < 1e-6);

    // Backward-compatible deserialization of legacy schema-1 JSON without p95_us/p999_us.
    let legacy_json = r#"{"store":"journal","iterations":1000,"block_bytes":4096,"p50_us":1500.0,"p99_us":3000.0,"max_us":5000.0,"mean_us":1600.0,"ops_per_s":625.0}"#;
    let legacy: FsyncResult = serde_json::from_str(legacy_json).expect("legacy parse");
    assert_eq!(legacy.p95_us, None);
    assert_eq!(legacy.p999_us, None);
    // Optional None fields are omitted on re-serialization.
    let reencoded = serde_json::to_string(&legacy).expect("serialize");
    assert!(!reencoded.contains("p95_us"));
    assert!(!reencoded.contains("p999_us"));

    // Markdown table renders both populated values and "-" for legacy None values.
    let facts = Facts {
        fsync: Probed::Ok(vec![r, legacy]),
        ..Facts::default()
    };
    let report = Report::new(
        RunInfo {
            mode: "run".to_owned(),
            label: None,
            duration_secs: Some(5),
            interval_secs: Some(1),
            stores: vec!["journal".to_owned()],
            max_bytes: None,
            workload: None,
            thresholds_file: false,
        },
        facts,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        "2026-12-20T00:00:00Z".to_owned(),
    );
    let md = render_markdown(&report);
    assert!(md.contains(
        "| Store | fsync p50 us | p95 us | p99 us | p99.9 us | max us | ops/s | iterations |"
    ));
    assert!(md.contains("| journal | 1500.0 | - | 3000.0 | - | 5000.0 | 625.0 | 1000 |"));
}
