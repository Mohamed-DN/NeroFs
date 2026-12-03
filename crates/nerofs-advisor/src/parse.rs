// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Pure parsers for the `/proc` and `/sys` text formats the probes read. They take text and
//! return typed values; nothing here touches the file system, so each one is tested on
//! committed, scrubbed fixtures (real lab captures plus synthetic edge cases).
//!
//! The parsers are lenient on purpose: a line they do not understand is skipped, because the
//! kernel adds fields over time. A parser returns `None` only when the file has no usable data.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// CPU architecture as far as `/proc/cpuinfo` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// x86-64 (`flags` line).
    X86_64,
    /// 64-bit Arm (`Features` line, `CPU architecture: 8`).
    Aarch64,
    /// Anything else.
    Unknown,
}

/// What `/proc/cpuinfo` says about the CPUs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuInfo {
    /// Architecture.
    pub arch: Arch,
    /// Model name (x86) or an implementer/part description (Arm).
    pub model: String,
    /// Number of `processor` entries.
    pub logical_cpus: u32,
    /// Feature flags of the first CPU.
    pub flags: Vec<String>,
}

/// Parses `/proc/cpuinfo` (x86 `flags` and Arm `Features` layouts).
#[must_use]
pub fn parse_cpuinfo(text: &str) -> Option<CpuInfo> {
    let mut logical = 0u32;
    let mut model_name: Option<String> = None;
    let mut hardware: Option<String> = None;
    let mut flags: Option<Vec<String>> = None;
    let mut features: Option<Vec<String>> = None;
    let mut implementer: Option<String> = None;
    let mut part: Option<String> = None;
    let mut arm_arch: Option<String> = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "processor" => logical = logical.saturating_add(1),
            "model name" | "Model Name" | "Model name" => {
                model_name.get_or_insert_with(|| value.to_owned());
            }
            "Hardware" => {
                hardware.get_or_insert_with(|| value.to_owned());
            }
            "flags" => {
                flags.get_or_insert_with(|| split_words(value));
            }
            "Features" => {
                features.get_or_insert_with(|| split_words(value));
            }
            "CPU implementer" => {
                implementer.get_or_insert_with(|| value.to_owned());
            }
            "CPU part" => {
                part.get_or_insert_with(|| value.to_owned());
            }
            "CPU architecture" => {
                arm_arch.get_or_insert_with(|| value.to_owned());
            }
            _ => {}
        }
    }
    if logical == 0 {
        return None;
    }
    let (arch, flags) = match (flags, features) {
        (Some(f), _) => (Arch::X86_64, f),
        (None, Some(f)) if arm_arch.as_deref() == Some("8") => (Arch::Aarch64, f),
        (None, Some(f)) => (Arch::Unknown, f),
        (None, None) => (Arch::Unknown, Vec::new()),
    };
    let model = model_name.or(hardware).unwrap_or_else(|| {
        match (implementer.as_deref(), part.as_deref()) {
            (Some(i), Some(p)) => format!("arm implementer {i} part {p}"),
            _ => "unknown".to_owned(),
        }
    });
    Some(CpuInfo {
        arch,
        model,
        logical_cpus: logical,
        flags,
    })
}

fn split_words(value: &str) -> Vec<String> {
    value.split_whitespace().map(str::to_owned).collect()
}

/// Parses `/proc/meminfo` into `name -> value` (kB for sizes, plain counts otherwise).
#[must_use]
pub fn parse_meminfo(text: &str) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let number = rest.split_whitespace().next().and_then(|n| n.parse().ok());
        if let Some(n) = number {
            map.insert(key.trim().to_owned(), n);
        }
    }
    map
}

/// Cumulative CPU time in clock ticks, as in a `cpu` line of `/proc/stat`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimes {
    /// Normal user time.
    pub user: u64,
    /// Niced user time.
    pub nice: u64,
    /// Kernel time.
    pub system: u64,
    /// Idle time.
    pub idle: u64,
    /// Waiting for I/O.
    pub iowait: u64,
    /// Servicing interrupts.
    pub irq: u64,
    /// Servicing soft interrupts.
    pub softirq: u64,
    /// Time the hypervisor gave to another guest.
    pub steal: u64,
}

impl CpuTimes {
    /// All accounted time (guest time is already inside `user`).
    #[must_use]
    pub fn total(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    /// Time spent running (user, nice, system, irq, softirq): not idle, not waiting, not stolen.
    #[must_use]
    pub fn busy(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
    }

    /// The change from `earlier` to `self`; counters that went backwards count as zero.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            user: self.user.saturating_sub(earlier.user),
            nice: self.nice.saturating_sub(earlier.nice),
            system: self.system.saturating_sub(earlier.system),
            idle: self.idle.saturating_sub(earlier.idle),
            iowait: self.iowait.saturating_sub(earlier.iowait),
            irq: self.irq.saturating_sub(earlier.irq),
            softirq: self.softirq.saturating_sub(earlier.softirq),
            steal: self.steal.saturating_sub(earlier.steal),
        }
    }
}

/// `/proc/stat`: the aggregate and the per-CPU times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStat {
    /// The `cpu` line.
    pub total: CpuTimes,
    /// The `cpuN` lines as `(N, times)`, in order.
    pub per_cpu: Vec<(u32, CpuTimes)>,
}

fn parse_cpu_line(rest: &str) -> Option<CpuTimes> {
    let n: Vec<u64> = rest
        .split_whitespace()
        .map_while(|w| w.parse().ok())
        .collect();
    if n.len() < 4 {
        return None;
    }
    let get = |i: usize| n.get(i).copied().unwrap_or(0);
    Some(CpuTimes {
        user: get(0),
        nice: get(1),
        system: get(2),
        idle: get(3),
        iowait: get(4),
        irq: get(5),
        softirq: get(6),
        steal: get(7),
    })
}

/// Parses `/proc/stat` (only the `cpu` lines).
#[must_use]
pub fn parse_stat(text: &str) -> Option<ProcStat> {
    let mut total = None;
    let mut per_cpu = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        if name == "cpu" {
            total = parse_cpu_line(rest);
        } else if let Some(id) = name
            .strip_prefix("cpu")
            .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|d| d.parse::<u32>().ok())
            && let Some(t) = parse_cpu_line(rest)
        {
            per_cpu.push((id, t));
        }
    }
    total.map(|total| ProcStat { total, per_cpu })
}

/// One line of a pressure file.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiLine {
    /// Share of the last 10 s, in percent.
    pub avg10: f64,
    /// Share of the last 60 s, in percent.
    pub avg60: f64,
    /// Share of the last 300 s, in percent.
    pub avg300: f64,
    /// Total stall time in microseconds since boot.
    pub total: u64,
}

/// `/proc/pressure/{cpu,memory,io}`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Psi {
    /// Some tasks stalled.
    pub some: PsiLine,
    /// All non-idle tasks stalled (absent for `cpu` before Linux 5.13 on some kernels).
    pub full: Option<PsiLine>,
}

/// Parses one pressure file.
#[must_use]
pub fn parse_psi(text: &str) -> Option<Psi> {
    let mut some = None;
    let mut full = None;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let kind = words.next();
        let mut parsed = PsiLine::default();
        for word in words {
            let Some((k, v)) = word.split_once('=') else {
                continue;
            };
            match k {
                "avg10" => parsed.avg10 = v.parse().unwrap_or(0.0),
                "avg60" => parsed.avg60 = v.parse().unwrap_or(0.0),
                "avg300" => parsed.avg300 = v.parse().unwrap_or(0.0),
                "total" => parsed.total = v.parse().unwrap_or(0),
                _ => {}
            }
        }
        match kind {
            Some("some") => some = Some(parsed),
            Some("full") => full = Some(parsed),
            _ => {}
        }
    }
    some.map(|some| Psi { some, full })
}

/// One line of `/proc/diskstats`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskStat {
    /// Device name (`sda`, `sda1`, `nvme0n1`).
    pub name: String,
    /// Reads completed.
    pub reads: u64,
    /// Sectors read (512 bytes each).
    pub sectors_read: u64,
    /// Milliseconds spent reading.
    pub ms_reading: u64,
    /// Writes completed.
    pub writes: u64,
    /// Sectors written (512 bytes each).
    pub sectors_written: u64,
    /// Milliseconds spent writing.
    pub ms_writing: u64,
    /// Milliseconds the device had I/O in flight.
    pub io_ms: u64,
    /// Weighted milliseconds in flight (integral of the queue size).
    pub weighted_ms: u64,
}

/// Parses `/proc/diskstats`.
#[must_use]
pub fn parse_diskstats(text: &str) -> Vec<DiskStat> {
    let mut out = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.len() < 14 {
            continue;
        }
        let nums: Vec<u64> = words.iter().skip(3).map_while(|w| w.parse().ok()).collect();
        if nums.len() < 11 {
            continue;
        }
        let name = words.get(2).map_or("", |n| *n).to_owned();
        out.push(DiskStat {
            name,
            reads: nums.first().copied().unwrap_or(0),
            sectors_read: nums.get(2).copied().unwrap_or(0),
            ms_reading: nums.get(3).copied().unwrap_or(0),
            writes: nums.get(4).copied().unwrap_or(0),
            sectors_written: nums.get(6).copied().unwrap_or(0),
            ms_writing: nums.get(7).copied().unwrap_or(0),
            io_ms: nums.get(9).copied().unwrap_or(0),
            weighted_ms: nums.get(10).copied().unwrap_or(0),
        });
    }
    out
}

/// The `/proc/vmstat` counters the advisor uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmStat {
    /// Major page faults (needed disk I/O).
    pub pgmajfault: u64,
    /// Pages swapped in.
    pub pswpin: u64,
    /// Pages swapped out.
    pub pswpout: u64,
}

/// Parses `/proc/vmstat`; `None` when `pgmajfault` is missing.
#[must_use]
pub fn parse_vmstat(text: &str) -> Option<VmStat> {
    let mut v = VmStat::default();
    let mut seen = false;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let (Some(k), Some(n)) = (words.next(), words.next()) else {
            continue;
        };
        let n: u64 = n.parse().unwrap_or(0);
        match k {
            "pgmajfault" => {
                v.pgmajfault = n;
                seen = true;
            }
            "pswpin" => v.pswpin = n,
            "pswpout" => v.pswpout = n,
            _ => {}
        }
    }
    seen.then_some(v)
}

/// One interface of `/proc/net/dev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetDev {
    /// Interface name.
    pub name: String,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Receive errors.
    pub rx_errs: u64,
    /// Receive drops.
    pub rx_drop: u64,
    /// Bytes transmitted.
    pub tx_bytes: u64,
    /// Transmit errors.
    pub tx_errs: u64,
    /// Transmit drops.
    pub tx_drop: u64,
}

/// Parses `/proc/net/dev`.
#[must_use]
pub fn parse_net_dev(text: &str) -> Vec<NetDev> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let n: Vec<u64> = rest
            .split_whitespace()
            .map_while(|w| w.parse().ok())
            .collect();
        if n.len() < 12 {
            continue;
        }
        let get = |i: usize| n.get(i).copied().unwrap_or(0);
        out.push(NetDev {
            name: name.trim().to_owned(),
            rx_bytes: get(0),
            rx_errs: get(2),
            rx_drop: get(3),
            tx_bytes: get(8),
            tx_errs: get(10),
            tx_drop: get(11),
        });
    }
    out
}

/// `/proc/softirqs`: per-CPU counts by softirq name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftIrqs {
    /// Counts per CPU, by name (`NET_RX`, `NET_TX`, ...).
    pub rows: BTreeMap<String, Vec<u64>>,
}

/// Parses `/proc/softirqs`.
#[must_use]
pub fn parse_softirqs(text: &str) -> Option<SoftIrqs> {
    let mut lines = text.lines();
    let header = lines.next()?;
    if !header.contains("CPU") {
        return None;
    }
    let mut rows = BTreeMap::new();
    for line in lines {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let counts: Vec<u64> = rest
            .split_whitespace()
            .map_while(|w| w.parse().ok())
            .collect();
        if !counts.is_empty() {
            rows.insert(name.trim().to_owned(), counts);
        }
    }
    Some(SoftIrqs { rows })
}

/// One line of `/proc/mounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// Source (`/dev/sda1`, `tmpfs`).
    pub source: String,
    /// Mount point.
    pub mount_point: String,
    /// File system type.
    pub fs_type: String,
    /// Mount options.
    pub options: String,
}

fn unescape_mount(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let octal = (b == b'\\')
            .then(|| bytes.get(i + 1..i + 4))
            .flatten()
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        if let Some(v) = octal {
            out.push(v);
            i += 4;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `/proc/mounts`.
#[must_use]
pub fn parse_mounts(text: &str) -> Vec<MountEntry> {
    text.lines()
        .filter_map(|line| {
            let mut w = line.split_whitespace();
            let (source, mount_point, fs_type, options) =
                (w.next()?, w.next()?, w.next()?, w.next()?);
            Some(MountEntry {
                source: unescape_mount(source),
                mount_point: unescape_mount(mount_point),
                fs_type: fs_type.to_owned(),
                options: options.to_owned(),
            })
        })
        .collect()
}

/// The mount whose mount point is the longest prefix of `path` (later entries win a tie, as an
/// over-mount hides the earlier one).
#[must_use]
pub fn find_mount<'a>(mounts: &'a [MountEntry], path: &Path) -> Option<&'a MountEntry> {
    let mut best: Option<(&MountEntry, usize)> = None;
    for m in mounts {
        let mp = Path::new(&m.mount_point);
        if path.starts_with(mp) {
            let depth = mp.components().count();
            if best.is_none_or(|(_, d)| depth >= d) {
                best = Some((m, depth));
            }
        }
    }
    best.map(|(m, _)| m)
}

/// Parses a `uevent` file into `KEY -> value`.
#[must_use]
pub fn parse_uevent(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

/// The active I/O scheduler from `queue/scheduler` (`mq-deadline [none] kyber` gives `none`).
#[must_use]
pub fn active_scheduler(text: &str) -> Option<String> {
    let start = text.find('[')?;
    let end = text.get(start..)?.find(']')? + start;
    text.get(start + 1..end).map(str::to_owned)
}

/// Major and minor version from a kernel release string (`6.12.118+deb13` gives `(6, 12)`).
#[must_use]
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}
