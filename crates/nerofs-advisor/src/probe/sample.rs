// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `sample.*` probes: the machine under load. The sampler reads the kernel counters every
//! interval for the whole window and keeps the parsed snapshots; each sample probe then turns
//! the series into facts (deltas between snapshots, never absolute counters).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use nerofs_core::Result;

use super::{Probe, ProbeCtx, Stage, skipped};
use crate::facts::{
    CpuSample, DiskSample, FactSet, MemorySample, NetworkSample, NicSample, PressureSample,
    PsiResource, SoftirqNetRx,
};
use crate::parse::{
    DiskStat, NetDev, ProcStat, Psi, SoftIrqs, VmStat, parse_diskstats, parse_meminfo,
    parse_net_dev, parse_psi, parse_softirqs, parse_stat, parse_vmstat,
};
use crate::roots::Roots;

/// All counters at one instant. A counter file that could not be read is `None`.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// Seconds since the start of the window.
    pub t: f64,
    /// `/proc/stat`.
    pub stat: Option<ProcStat>,
    /// `/proc/pressure/cpu`.
    pub psi_cpu: Option<Psi>,
    /// `/proc/pressure/memory`.
    pub psi_memory: Option<Psi>,
    /// `/proc/pressure/io`.
    pub psi_io: Option<Psi>,
    /// `/proc/diskstats`.
    pub disks: Option<Vec<DiskStat>>,
    /// `/proc/vmstat`.
    pub vmstat: Option<VmStat>,
    /// `/proc/meminfo`.
    pub meminfo: Option<BTreeMap<String, u64>>,
    /// `/proc/net/dev`.
    pub net: Option<Vec<NetDev>>,
    /// `/proc/softirqs`.
    pub softirqs: Option<SoftIrqs>,
}

impl Snapshot {
    /// Reads every counter file below `roots` and stamps the result with `t`.
    #[must_use]
    pub fn read(roots: &Roots, t: f64) -> Self {
        Self {
            t,
            stat: roots.read_proc("stat").and_then(|s| parse_stat(&s)),
            psi_cpu: roots.read_proc("pressure/cpu").and_then(|s| parse_psi(&s)),
            psi_memory: roots
                .read_proc("pressure/memory")
                .and_then(|s| parse_psi(&s)),
            psi_io: roots.read_proc("pressure/io").and_then(|s| parse_psi(&s)),
            disks: roots.read_proc("diskstats").map(|s| parse_diskstats(&s)),
            vmstat: roots.read_proc("vmstat").and_then(|s| parse_vmstat(&s)),
            meminfo: roots.read_proc("meminfo").map(|s| parse_meminfo(&s)),
            net: roots.read_proc("net/dev").map(|s| parse_net_dev(&s)),
            softirqs: roots.read_proc("softirqs").and_then(|s| parse_softirqs(&s)),
        }
    }
}

/// The snapshots of one sampling window, oldest first.
#[derive(Debug, Clone, Default)]
pub struct SampleSeries {
    /// The snapshots.
    pub snapshots: Vec<Snapshot>,
}

impl SampleSeries {
    /// First and last snapshot and the seconds between them; `None` unless the window is positive.
    #[must_use]
    pub fn window(&self) -> Option<(&Snapshot, &Snapshot, f64)> {
        let first = self.snapshots.first()?;
        let last = self.snapshots.last()?;
        let dt = last.t - first.t;
        (dt > 0.0).then_some((first, last, dt))
    }
}

/// Samples for `duration`, one snapshot per `interval`, blocking the calling thread.
#[must_use]
pub fn collect(roots: &Roots, duration: Duration, interval: Duration) -> SampleSeries {
    let start = Instant::now();
    let mut snapshots = vec![Snapshot::read(roots, 0.0)];
    let mut tick: u32 = 1;
    loop {
        let target = interval.saturating_mul(tick).min(duration);
        let elapsed = start.elapsed();
        if target > elapsed {
            std::thread::sleep(target - elapsed);
        }
        snapshots.push(Snapshot::read(roots, start.elapsed().as_secs_f64()));
        if target >= duration {
            break;
        }
        tick = tick.saturating_add(1);
    }
    SampleSeries { snapshots }
}

fn pct(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        (part as f64) * 100.0 / (whole as f64)
    }
}

/// `sample.cpu` from a series.
#[must_use]
pub fn cpu_sample(series: &SampleSeries) -> Option<CpuSample> {
    let (first, last, dt) = series.window()?;
    let (a, b) = (first.stat.as_ref()?, last.stat.as_ref()?);
    let d = b.total.since(&a.total);
    let total = d.total();
    if total == 0 {
        return None;
    }
    let max_interval_steal_pct = series
        .snapshots
        .windows(2)
        .filter_map(|w| {
            let (x, y) = (w.first()?.stat.as_ref()?, w.get(1)?.stat.as_ref()?);
            let step = y.total.since(&x.total);
            Some(pct(step.steal, step.total()))
        })
        .fold(0.0_f64, f64::max);
    // Pair CPUs by number, so a CPU hot-plugged during the window cannot shift the others.
    let mut per_cpu_ids = Vec::new();
    let mut per_cpu_busy_pct = Vec::new();
    let mut per_cpu_user_pct = Vec::new();
    let mut per_cpu_system_pct = Vec::new();
    for (id, y) in &b.per_cpu {
        let Some((_, x)) = a.per_cpu.iter().find(|(n, _)| n == id) else {
            continue;
        };
        let step = y.since(x);
        let whole = step.total();
        per_cpu_ids.push(*id);
        per_cpu_busy_pct.push(pct(step.busy(), whole));
        per_cpu_user_pct.push(pct(step.user.saturating_add(step.nice), whole));
        per_cpu_system_pct.push(pct(
            step.system
                .saturating_add(step.irq)
                .saturating_add(step.softirq),
            whole,
        ));
    }
    Some(CpuSample {
        window_secs: dt,
        vcpus: u32::try_from(b.per_cpu.len()).unwrap_or(u32::MAX),
        user_pct: pct(d.user.saturating_add(d.nice), total),
        system_pct: pct(
            d.system.saturating_add(d.irq).saturating_add(d.softirq),
            total,
        ),
        iowait_pct: pct(d.iowait, total),
        steal_pct: pct(d.steal, total),
        idle_pct: pct(d.idle, total),
        busy_pct: pct(d.busy(), total),
        max_interval_steal_pct,
        per_cpu_busy_pct,
        per_cpu_ids,
        per_cpu_user_pct,
        per_cpu_system_pct,
    })
}

fn psi_resource(series: &SampleSeries, pick: fn(&Snapshot) -> Option<&Psi>) -> Option<PsiResource> {
    let (first, last, dt) = series.window()?;
    let (a, b) = (pick(first)?, pick(last)?);
    let readings: Vec<&Psi> = series.snapshots.iter().filter_map(pick).collect();
    let mean = |f: &dyn Fn(&Psi) -> Option<f64>| -> Option<f64> {
        let v: Vec<f64> = readings.iter().filter_map(|p| f(p)).collect();
        (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
    };
    let max = |f: &dyn Fn(&Psi) -> Option<f64>| -> Option<f64> {
        readings.iter().filter_map(|p| f(p)).reduce(f64::max)
    };
    let window_pct = |x: u64, y: u64| (y.saturating_sub(x) as f64) / (dt * 1e6) * 100.0;
    Some(PsiResource {
        some_avg10_mean: mean(&|p| Some(p.some.avg10))?,
        some_avg10_max: max(&|p| Some(p.some.avg10))?,
        some_window_pct: window_pct(a.some.total, b.some.total),
        full_avg10_mean: mean(&|p| p.full.map(|f| f.avg10)),
        full_avg10_max: max(&|p| p.full.map(|f| f.avg10)),
        full_window_pct: a
            .full
            .zip(b.full)
            .map(|(x, y)| window_pct(x.total, y.total)),
    })
}

/// `sample.pressure` from a series.
#[must_use]
pub fn pressure_sample(series: &SampleSeries) -> Option<PressureSample> {
    let s = PressureSample {
        cpu: psi_resource(series, |s| s.psi_cpu.as_ref()),
        memory: psi_resource(series, |s| s.psi_memory.as_ref()),
        io: psi_resource(series, |s| s.psi_io.as_ref()),
    };
    (s.cpu.is_some() || s.memory.is_some() || s.io.is_some()).then_some(s)
}

/// `sample.disk` from a series; `stores` maps store roles to `(device, disk)`.
#[must_use]
pub fn disk_sample(
    series: &SampleSeries,
    stores: &[(String, String, String)],
) -> Option<Vec<DiskSample>> {
    let (first, last, dt) = series.window()?;
    let (a, b) = (first.disks.as_ref()?, last.disks.as_ref()?);
    let before: BTreeMap<&str, &DiskStat> = a.iter().map(|d| (d.name.as_str(), d)).collect();
    // The row a store belongs to: its own device when diskstats lists it, else its whole disk.
    let mut owner: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (store, device, disk) in stores {
        let name = if b.iter().any(|d| &d.name == device) {
            device
        } else {
            disk
        };
        owner.entry(name.as_str()).or_default().push(store.clone());
    }
    let mut rows = Vec::new();
    for now in b {
        let Some(then) = before.get(now.name.as_str()) else {
            continue;
        };
        let reads = now.reads.saturating_sub(then.reads);
        let writes = now.writes.saturating_sub(then.writes);
        let mapped = owner.get(now.name.as_str());
        if reads == 0 && writes == 0 && mapped.is_none() {
            continue;
        }
        if now.name.starts_with("loop") || now.name.starts_with("ram") {
            continue;
        }
        let ms = |x: u64, y: u64| y.saturating_sub(x) as f64;
        let io_ms = ms(then.io_ms, now.io_ms);
        let await_ms = |ms_total: f64, n: u64| (n > 0).then(|| ms_total / n as f64);
        rows.push(DiskSample {
            device: now.name.clone(),
            stores: mapped.cloned().unwrap_or_default(),
            util_pct: (io_ms / (dt * 1000.0) * 100.0).min(100.0),
            r_await_ms: await_ms(ms(then.ms_reading, now.ms_reading), reads),
            w_await_ms: await_ms(ms(then.ms_writing, now.ms_writing), writes),
            aqu_sz: ms(then.weighted_ms, now.weighted_ms) / (dt * 1000.0),
            read_iops: reads as f64 / dt,
            write_iops: writes as f64 / dt,
            read_mb_s: now.sectors_read.saturating_sub(then.sectors_read) as f64 * 512.0 / 1e6 / dt,
            write_mb_s: now.sectors_written.saturating_sub(then.sectors_written) as f64 * 512.0
                / 1e6
                / dt,
        });
    }
    Some(rows)
}

/// `sample.memory` from a series.
#[must_use]
pub fn memory_sample(series: &SampleSeries) -> Option<MemorySample> {
    let (first, last, dt) = series.window()?;
    let (a, b) = (first.vmstat?, last.vmstat?);
    // The snapshot closest to the middle of the window splits it in two halves.
    let mid = series
        .snapshots
        .iter()
        .filter(|s| s.vmstat.is_some())
        .min_by(|x, y| {
            let (dx, dy) = (
                (x.t - first.t - dt / 2.0).abs(),
                (y.t - first.t - dt / 2.0).abs(),
            );
            dx.total_cmp(&dy)
        })?;
    let m = mid.vmstat?;
    let rate = |x: u64, y: u64, span: f64| {
        if span > 0.0 {
            y.saturating_sub(x) as f64 / span
        } else {
            0.0
        }
    };
    let metas: Vec<(&BTreeMap<String, u64>, u64)> = series
        .snapshots
        .iter()
        .filter_map(|s| s.meminfo.as_ref())
        .filter_map(|m| m.get("MemTotal").map(|t| (m, *t)))
        .collect();
    let available_pct_min = metas
        .iter()
        .filter_map(|(m, t)| {
            m.get("MemAvailable")
                .map(|a| *a as f64 * 100.0 / (*t).max(1) as f64)
        })
        .reduce(f64::min);
    let max_of = |key: &str| metas.iter().filter_map(|(m, _)| m.get(key).copied()).max();
    Some(MemorySample {
        window_secs: dt,
        majfault_per_s: rate(a.pgmajfault, b.pgmajfault, dt),
        majfault_per_s_first_half: rate(a.pgmajfault, m.pgmajfault, mid.t - first.t),
        majfault_per_s_second_half: rate(m.pgmajfault, b.pgmajfault, last.t - mid.t),
        swap_pages_per_s: rate(
            a.pswpin.saturating_add(a.pswpout),
            b.pswpin.saturating_add(b.pswpout),
            dt,
        ),
        available_pct_min,
        page_cache_kib: last.meminfo.as_ref().and_then(|m| m.get("Cached").copied()),
        dirty_kib_max: max_of("Dirty"),
        writeback_kib_max: max_of("Writeback"),
    })
}

/// `sample.network` from a series; `speeds` maps interface names to link speed in Mbit/s.
#[must_use]
pub fn network_sample(
    series: &SampleSeries,
    speeds: &BTreeMap<String, u64>,
) -> Option<NetworkSample> {
    let (first, last, dt) = series.window()?;
    let nics = match (first.net.as_ref(), last.net.as_ref()) {
        (Some(a), Some(b)) => {
            let before: BTreeMap<&str, &NetDev> = a.iter().map(|n| (n.name.as_str(), n)).collect();
            b.iter()
                .filter(|n| n.name != "lo")
                .filter_map(|now| {
                    let then = before.get(now.name.as_str())?;
                    let mbit = |x: u64, y: u64| y.saturating_sub(x) as f64 * 8.0 / 1e6 / dt;
                    let (rx, tx) = (
                        mbit(then.rx_bytes, now.rx_bytes),
                        mbit(then.tx_bytes, now.tx_bytes),
                    );
                    let speed = speeds.get(&now.name).copied();
                    let count = |x: u64, y: u64| y.saturating_sub(x);
                    Some(NicSample {
                        name: now.name.clone(),
                        speed_mbit: speed,
                        rx_mbit_s: rx,
                        tx_mbit_s: tx,
                        util_pct: speed.map(|s| rx.max(tx) / s as f64 * 100.0),
                        drops_per_s: count(then.rx_drop, now.rx_drop)
                            .saturating_add(count(then.tx_drop, now.tx_drop))
                            as f64
                            / dt,
                        errors_per_s: count(then.rx_errs, now.rx_errs)
                            .saturating_add(count(then.tx_errs, now.tx_errs))
                            as f64
                            / dt,
                    })
                })
                .collect()
        }
        _ => return None,
    };
    let softirq_net_rx = softirq_net_rx(first.softirqs.as_ref(), last.softirqs.as_ref());
    Some(NetworkSample {
        nics,
        softirq_net_rx,
    })
}

fn softirq_net_rx(a: Option<&SoftIrqs>, b: Option<&SoftIrqs>) -> Option<SoftirqNetRx> {
    let (x, y) = (a?.rows.get("NET_RX")?, b?.rows.get("NET_RX")?);
    let deltas: Vec<u64> = y.iter().zip(x).map(|(n, o)| n.saturating_sub(*o)).collect();
    let events: u64 = deltas.iter().sum();
    let (max_cpu, max) = deltas.iter().copied().enumerate().max_by_key(|(_, v)| *v)?;
    Some(SoftirqNetRx {
        events,
        max_cpu_share_pct: pct(max, events),
        max_cpu: u32::try_from(max_cpu).unwrap_or(u32::MAX),
    })
}

fn need_series(ctx: &ProbeCtx) -> std::result::Result<&SampleSeries, String> {
    ctx.series
        .as_ref()
        .ok_or_else(|| "no sampling window (inventory mode)".to_owned())
}

/// `sample.cpu`.
#[derive(Debug)]
pub struct CpuSampleProbe;

impl Probe for CpuSampleProbe {
    fn name(&self) -> &'static str {
        "sample.cpu"
    }
    fn stage(&self) -> Stage {
        Stage::Sample
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        match need_series(ctx) {
            Err(why) => skipped(why),
            Ok(s) => cpu_sample(s).map_or_else(
                || skipped("/proc/stat gave no usable CPU deltas"),
                |v| Ok(FactSet::CpuSample(v)),
            ),
        }
    }
}

/// `sample.pressure`.
#[derive(Debug)]
pub struct PressureProbe;

impl Probe for PressureProbe {
    fn name(&self) -> &'static str {
        "sample.pressure"
    }
    fn stage(&self) -> Stage {
        Stage::Sample
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        match need_series(ctx) {
            Err(why) => skipped(why),
            Ok(s) => pressure_sample(s).map_or_else(
                || skipped("/proc/pressure is not available (kernel without PSI or psi=0)"),
                |v| Ok(FactSet::Pressure(v)),
            ),
        }
    }
}

/// `sample.disk`.
#[derive(Debug)]
pub struct DiskSampleProbe;

impl Probe for DiskSampleProbe {
    fn name(&self) -> &'static str {
        "sample.disk"
    }
    fn stage(&self) -> Stage {
        Stage::Sample
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        let series = match need_series(ctx) {
            Err(why) => return skipped(why),
            Ok(s) => s,
        };
        let stores: Vec<(String, String, String)> = ctx
            .facts
            .storage
            .get()
            .map(|devs| {
                devs.iter()
                    .filter_map(|d| Some((d.store.clone()?, d.device.clone(), d.disk.clone())))
                    .collect()
            })
            .unwrap_or_default();
        disk_sample(series, &stores).map_or_else(
            || skipped("/proc/diskstats gave no usable deltas"),
            |v| Ok(FactSet::DiskSample(v)),
        )
    }
}

/// `sample.memory`.
#[derive(Debug)]
pub struct MemorySampleProbe;

impl Probe for MemorySampleProbe {
    fn name(&self) -> &'static str {
        "sample.memory"
    }
    fn stage(&self) -> Stage {
        Stage::Sample
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        match need_series(ctx) {
            Err(why) => skipped(why),
            Ok(s) => memory_sample(s).map_or_else(
                || skipped("/proc/vmstat gave no usable deltas"),
                |v| Ok(FactSet::MemorySample(v)),
            ),
        }
    }
}

/// `sample.network`.
#[derive(Debug)]
pub struct NetworkSampleProbe;

impl Probe for NetworkSampleProbe {
    fn name(&self) -> &'static str {
        "sample.network"
    }
    fn stage(&self) -> Stage {
        Stage::Sample
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        let series = match need_series(ctx) {
            Err(why) => return skipped(why),
            Ok(s) => s,
        };
        let speeds: BTreeMap<String, u64> = ctx
            .facts
            .network
            .get()
            .map(|n| {
                n.iter()
                    .filter_map(|i| i.speed_mbit.map(|s| (i.name.clone(), s)))
                    .collect()
            })
            .unwrap_or_default();
        network_sample(series, &speeds).map_or_else(
            || skipped("/proc/net/dev gave no usable deltas"),
            |v| Ok(FactSet::NetworkSample(v)),
        )
    }
}
