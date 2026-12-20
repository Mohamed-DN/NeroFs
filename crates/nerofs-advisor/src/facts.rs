// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The typed facts the probes produce and the rules read. These types are the `facts` object of
//! the JSON report (schema 1, see the crate docs). A probe that cannot run leaves its slot as
//! [`Probed::Skipped`] with the reason; a rule never fires on a skipped slot.

use serde::{Deserialize, Serialize};

pub use crate::parse::Arch;

/// A probe result: the data, or the reason the probe did not run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Probed<T> {
    /// The probe ran.
    Ok(T),
    /// The probe could not run (missing tool, missing file, not Linux, no permission, not asked).
    Skipped {
        /// Why it did not run.
        reason: String,
    },
}

impl<T> Probed<T> {
    /// A skipped slot with a reason.
    #[must_use]
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self::Skipped {
            reason: reason.into(),
        }
    }

    /// The data when the probe ran.
    #[must_use]
    pub fn get(&self) -> Option<&T> {
        match self {
            Self::Ok(v) => Some(v),
            Self::Skipped { .. } => None,
        }
    }
}

impl<T> Default for Probed<T> {
    fn default() -> Self {
        Self::skipped("not run")
    }
}

/// `inventory.cpu`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuInventory {
    /// Architecture.
    pub arch: Arch,
    /// Model name.
    pub model: String,
    /// Logical CPUs.
    pub logical_cpus: u32,
    /// Notable feature flags present (sse4_2, avx2, aes, vaes, sha_ni, pclmulqdq, pmull, crc32, ...).
    pub notable_flags: Vec<String>,
    /// Whether the CPU has hardware CRC32C (`sse4_2` on x86-64, `crc32` on aarch64); `None` when unknown.
    pub hardware_crc32c: Option<bool>,
    /// NUMA nodes; `None` when `/sys/devices/system/node` is absent.
    pub numa_nodes: Option<u32>,
}

/// `inventory.memory`, sizes in KiB.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryInventory {
    /// `MemTotal`.
    pub total_kib: u64,
    /// `MemAvailable` (absent on kernels before 3.14).
    pub available_kib: Option<u64>,
    /// `Dirty`.
    pub dirty_kib: Option<u64>,
    /// `Writeback`.
    pub writeback_kib: Option<u64>,
    /// `HugePages_Total`.
    pub hugepages_total: Option<u64>,
    /// `HugePages_Free`.
    pub hugepages_free: Option<u64>,
    /// `Hugepagesize`.
    pub hugepage_size_kib: Option<u64>,
}

/// What kind of block device a store sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    /// NVMe.
    Nvme,
    /// virtio-blk (`vd*`).
    VirtioBlk,
    /// A SCSI disk that reports a hypervisor vendor (virtio-scsi, emulated SCSI).
    VirtualScsi,
    /// A SCSI/SATA disk that is not rotational.
    Sata,
    /// A rotational disk.
    Rotational,
    /// Device-mapper (LVM, crypt).
    DeviceMapper,
    /// Linux software RAID.
    Md,
    /// Loop device.
    Loop,
    /// Anything else.
    Other,
}

/// The write cache a block device reports in `queue/write_cache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteCache {
    /// Volatile cache: the kernel must send flushes, so `fdatasync` pays for them.
    WriteBack,
    /// No volatile cache is reported.
    WriteThrough,
}

/// One block device, optionally tied to a named store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageDevice {
    /// The store role this device serves (`journal`, `metadata`, `data`, ...); `None` in a plain listing.
    pub store: Option<String>,
    /// Device name as in `/proc/diskstats` (`sda1`).
    pub device: String,
    /// The whole disk that owns the queue (`sda`).
    pub disk: String,
    /// Kind.
    pub kind: DeviceKind,
    /// Rotational flag.
    pub rotational: Option<bool>,
    /// Active I/O scheduler.
    pub scheduler: Option<String>,
    /// Reported write cache.
    pub write_cache: Option<WriteCache>,
    /// Per-device queue depth (`device/queue_depth`).
    pub queue_depth: Option<u32>,
    /// Block-layer `nr_requests`.
    pub nr_requests: Option<u32>,
    /// Logical block size in bytes.
    pub logical_block_size: Option<u32>,
    /// Physical block size in bytes.
    pub physical_block_size: Option<u32>,
    /// SCSI vendor string (no serial number is ever read).
    pub vendor: Option<String>,
    /// Model string (no serial number is ever read).
    pub model: Option<String>,
    /// Whether the disk is a hypervisor-provided virtual disk.
    pub virtual_disk: Option<bool>,
    /// File system type of the store (stores only).
    pub fs_type: Option<String>,
    /// Mount options of the store (stores only).
    pub mount_options: Option<String>,
    /// File system size in bytes (stores only).
    pub total_bytes: Option<u64>,
    /// Free bytes available to unprivileged users (stores only).
    pub free_bytes: Option<u64>,
    /// Why the store could not be resolved to a device, when it could not.
    pub note: Option<String>,
}

/// One network interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NicInventory {
    /// Interface name.
    pub name: String,
    /// Link speed in Mbit/s; `None` when the driver reports none (virtio often does not).
    pub speed_mbit: Option<u64>,
    /// MTU.
    pub mtu: Option<u32>,
    /// Receive queues.
    pub rx_queues: u32,
    /// Transmit queues.
    pub tx_queues: u32,
    /// Driver name (from the device `uevent`).
    pub driver: Option<String>,
    /// `operstate`.
    pub operstate: Option<String>,
    /// Loopback interface.
    pub loopback: bool,
}

/// How far `io_uring` is usable here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IoUringState {
    /// `io_uring_disabled` is 0.
    Enabled,
    /// `io_uring_disabled` is 1: only a privileged group may create rings.
    RestrictedToGroup,
    /// `io_uring_disabled` is 2.
    Disabled,
    /// The sysctl does not exist: kernel older than 6.6 (io_uring exists from 5.1) or built without it.
    SysctlAbsent,
}

/// `inventory.platform`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlatformInventory {
    /// Kernel release string.
    pub kernel: String,
    /// Parsed `(major, minor)` of the kernel.
    pub kernel_version: Option<(u32, u32)>,
    /// `io_uring` availability.
    pub io_uring: IoUringState,
    /// Running under a hypervisor; `None` when neither the CPU flag nor the DMI vendor says.
    pub virtualised: Option<bool>,
    /// DMI system vendor (`QEMU`), when readable.
    pub vendor: Option<String>,
    /// DMI product name, when readable.
    pub product: Option<String>,
}

/// `sample.cpu`: percentages of all CPU time over the window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuSample {
    /// Window length in seconds.
    pub window_secs: f64,
    /// Logical CPUs seen in `/proc/stat`.
    pub vcpus: u32,
    /// `user + nice`.
    pub user_pct: f64,
    /// `system + irq + softirq`.
    pub system_pct: f64,
    /// `iowait`.
    pub iowait_pct: f64,
    /// `steal`.
    pub steal_pct: f64,
    /// `idle`.
    pub idle_pct: f64,
    /// Running time (user + system) over all CPUs.
    pub busy_pct: f64,
    /// Highest steal percentage of any one sampling interval.
    pub max_interval_steal_pct: f64,
    /// Running percentage of each CPU over the window (CPUs present at both ends of the window).
    pub per_cpu_busy_pct: Vec<f64>,
    /// The CPU numbers behind the three per-CPU lists, in the same order.
    #[serde(default)]
    pub per_cpu_ids: Vec<u32>,
    /// `user + nice` share of each CPU, in percent.
    #[serde(default)]
    pub per_cpu_user_pct: Vec<f64>,
    /// `system + irq + softirq` share of each CPU, in percent.
    #[serde(default)]
    pub per_cpu_system_pct: Vec<f64>,
}

/// Pressure over the window for one resource.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PsiResource {
    /// Mean of the `some avg10` readings taken during the window, in percent.
    pub some_avg10_mean: f64,
    /// Highest `some avg10` reading.
    pub some_avg10_max: f64,
    /// Stall share over the whole window from the `total` counter, in percent.
    pub some_window_pct: f64,
    /// Mean of the `full avg10` readings; `None` when the file has no `full` line.
    pub full_avg10_mean: Option<f64>,
    /// Highest `full avg10` reading.
    pub full_avg10_max: Option<f64>,
    /// `full` stall share over the window, in percent.
    pub full_window_pct: Option<f64>,
}

/// `sample.pressure`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PressureSample {
    /// CPU pressure.
    pub cpu: Option<PsiResource>,
    /// Memory pressure.
    pub memory: Option<PsiResource>,
    /// I/O pressure.
    pub io: Option<PsiResource>,
}

/// `sample.disk` row for one device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskSample {
    /// Device name.
    pub device: String,
    /// Store roles that live on this device.
    pub stores: Vec<String>,
    /// Share of the window with I/O in flight, in percent.
    pub util_pct: f64,
    /// Mean read latency in ms; `None` without reads.
    pub r_await_ms: Option<f64>,
    /// Mean write latency in ms; `None` without writes.
    pub w_await_ms: Option<f64>,
    /// Average queue size.
    pub aqu_sz: f64,
    /// Reads per second.
    pub read_iops: f64,
    /// Writes per second.
    pub write_iops: f64,
    /// Read throughput in MB/s (10^6 bytes).
    pub read_mb_s: f64,
    /// Write throughput in MB/s (10^6 bytes).
    pub write_mb_s: f64,
}

/// `sample.memory`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemorySample {
    /// Window length in seconds.
    pub window_secs: f64,
    /// Major faults per second over the window.
    pub majfault_per_s: f64,
    /// Major faults per second over the first half of the window.
    pub majfault_per_s_first_half: f64,
    /// Major faults per second over the second half of the window.
    pub majfault_per_s_second_half: f64,
    /// Swap-in plus swap-out pages per second.
    pub swap_pages_per_s: f64,
    /// Lowest `MemAvailable` over `MemTotal` seen, in percent.
    pub available_pct_min: Option<f64>,
    /// Page cache (`Cached`) at the end, KiB.
    pub page_cache_kib: Option<u64>,
    /// Highest `Dirty` seen, KiB.
    pub dirty_kib_max: Option<u64>,
    /// Highest `Writeback` seen, KiB.
    pub writeback_kib_max: Option<u64>,
}

/// `sample.network` row for one interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NicSample {
    /// Interface name.
    pub name: String,
    /// Link speed in Mbit/s when known.
    pub speed_mbit: Option<u64>,
    /// Receive rate in Mbit/s.
    pub rx_mbit_s: f64,
    /// Transmit rate in Mbit/s.
    pub tx_mbit_s: f64,
    /// The larger direction over the link speed, in percent; `None` when the speed is unknown.
    pub util_pct: Option<f64>,
    /// Receive plus transmit drops per second.
    pub drops_per_s: f64,
    /// Receive plus transmit errors per second.
    pub errors_per_s: f64,
}

/// `NET_RX` softirq distribution over the window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftirqNetRx {
    /// `NET_RX` events in the window, all CPUs.
    pub events: u64,
    /// Share of the events on the busiest CPU, in percent.
    pub max_cpu_share_pct: f64,
    /// Index of the busiest CPU.
    pub max_cpu: u32,
}

/// `sample.network`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkSample {
    /// Per interface (loopback excluded).
    pub nics: Vec<NicSample>,
    /// `NET_RX` softirq distribution; `None` when `/proc/softirqs` is unreadable.
    pub softirq_net_rx: Option<SoftirqNetRx>,
}

/// `bench.fsync`: 4 KiB append plus `fdatasync` at queue depth 1 (the journal pattern).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FsyncResult {
    /// Store role.
    pub store: String,
    /// Operations measured.
    pub iterations: u64,
    /// Bytes written per operation.
    pub block_bytes: u64,
    /// Median latency in microseconds.
    pub p50_us: f64,
    /// 95th percentile latency in microseconds (`HdrHistogram`), when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_us: Option<f64>,
    /// 99th percentile latency in microseconds.
    pub p99_us: f64,
    /// 99.9th percentile latency in microseconds (`HdrHistogram`), when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p999_us: Option<f64>,
    /// Slowest operation in microseconds.
    pub max_us: f64,
    /// Mean latency in microseconds.
    pub mean_us: f64,
    /// Operations per second.
    pub ops_per_s: f64,
}

/// `bench.fio` row for one job on one store (`fio --output-format=json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FioResult {
    /// Store role.
    pub store: String,
    /// Job (`rand-read-4k`, `rand-write-4k`, `seq-write-1m`).
    pub job: String,
    /// IOPS.
    pub iops: f64,
    /// Bandwidth in MB/s (10^6 bytes).
    pub bw_mb_s: f64,
    /// 99th percentile completion latency in microseconds, when fio reports it.
    pub clat_p99_us: Option<f64>,
}

/// `bench.checksum`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChecksumResult {
    /// Algorithm (`crc32c`).
    pub algorithm: String,
    /// Throughput on one core in MB/s (10^6 bytes).
    pub mb_per_s: f64,
    /// Bytes hashed.
    pub bytes: u64,
}

/// `bench.network`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IperfResult {
    /// Throughput in Mbit/s.
    pub mbit_s: f64,
    /// TCP retransmits during the test.
    pub retransmits: u64,
    /// Test length in seconds.
    pub secs: f64,
}

/// Every fact, one slot per probe.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Facts {
    /// `inventory.cpu`.
    pub cpu: Probed<CpuInventory>,
    /// `inventory.memory`.
    pub memory: Probed<MemoryInventory>,
    /// `inventory.storage`.
    pub storage: Probed<Vec<StorageDevice>>,
    /// `inventory.network`.
    pub network: Probed<Vec<NicInventory>>,
    /// `inventory.platform`.
    pub platform: Probed<PlatformInventory>,
    /// `sample.cpu`.
    pub cpu_sample: Probed<CpuSample>,
    /// `sample.pressure`.
    pub pressure: Probed<PressureSample>,
    /// `sample.disk`.
    pub disk_sample: Probed<Vec<DiskSample>>,
    /// `sample.memory`.
    pub memory_sample: Probed<MemorySample>,
    /// `sample.network`.
    pub network_sample: Probed<NetworkSample>,
    /// `bench.fsync`.
    pub fsync: Probed<Vec<FsyncResult>>,
    /// `bench.fio`.
    pub fio: Probed<Vec<FioResult>>,
    /// `bench.checksum`.
    pub checksum: Probed<ChecksumResult>,
    /// `bench.network`.
    pub iperf: Probed<IperfResult>,
}

/// What one probe returns: its data, or an explicit skip.
#[derive(Debug, Clone, PartialEq)]
pub enum FactSet {
    /// `inventory.cpu`.
    Cpu(CpuInventory),
    /// `inventory.memory`.
    Memory(MemoryInventory),
    /// `inventory.storage`.
    Storage(Vec<StorageDevice>),
    /// `inventory.network`.
    Network(Vec<NicInventory>),
    /// `inventory.platform`.
    Platform(PlatformInventory),
    /// `sample.cpu`.
    CpuSample(CpuSample),
    /// `sample.pressure`.
    Pressure(PressureSample),
    /// `sample.disk`.
    DiskSample(Vec<DiskSample>),
    /// `sample.memory`.
    MemorySample(MemorySample),
    /// `sample.network`.
    NetworkSample(NetworkSample),
    /// `bench.fsync`.
    Fsync(Vec<FsyncResult>),
    /// `bench.fio`.
    Fio(Vec<FioResult>),
    /// `bench.checksum`.
    Checksum(ChecksumResult),
    /// `bench.network`.
    Iperf(IperfResult),
    /// The probe cannot run; the reason is shown in the report.
    Skipped(String),
}

/// Outcome of one probe in the report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeStatus {
    /// Probe name (`inventory.cpu`).
    pub probe: String,
    /// `ok` or `skipped`.
    pub status: String,
    /// The reason when skipped.
    pub reason: Option<String>,
}

impl Facts {
    /// Stores the outcome of the probe called `name` and returns its status line.
    pub fn absorb(&mut self, name: &str, outcome: nerofs_core::Result<FactSet>) -> ProbeStatus {
        let set = match outcome {
            Ok(set) => set,
            Err(e) => FactSet::Skipped(e.to_string()),
        };
        let reason = match set {
            FactSet::Skipped(reason) => {
                self.mark_skipped(name, &reason);
                Some(reason)
            }
            FactSet::Cpu(v) => {
                self.cpu = Probed::Ok(v);
                None
            }
            FactSet::Memory(v) => {
                self.memory = Probed::Ok(v);
                None
            }
            FactSet::Storage(v) => {
                self.storage = Probed::Ok(v);
                None
            }
            FactSet::Network(v) => {
                self.network = Probed::Ok(v);
                None
            }
            FactSet::Platform(v) => {
                self.platform = Probed::Ok(v);
                None
            }
            FactSet::CpuSample(v) => {
                self.cpu_sample = Probed::Ok(v);
                None
            }
            FactSet::Pressure(v) => {
                self.pressure = Probed::Ok(v);
                None
            }
            FactSet::DiskSample(v) => {
                self.disk_sample = Probed::Ok(v);
                None
            }
            FactSet::MemorySample(v) => {
                self.memory_sample = Probed::Ok(v);
                None
            }
            FactSet::NetworkSample(v) => {
                self.network_sample = Probed::Ok(v);
                None
            }
            FactSet::Fsync(v) => {
                self.fsync = Probed::Ok(v);
                None
            }
            FactSet::Fio(v) => {
                self.fio = Probed::Ok(v);
                None
            }
            FactSet::Checksum(v) => {
                self.checksum = Probed::Ok(v);
                None
            }
            FactSet::Iperf(v) => {
                self.iperf = Probed::Ok(v);
                None
            }
        };
        ProbeStatus {
            probe: name.to_owned(),
            status: if reason.is_some() { "skipped" } else { "ok" }.to_owned(),
            reason,
        }
    }

    fn mark_skipped(&mut self, name: &str, reason: &str) {
        match name {
            "inventory.cpu" => self.cpu = Probed::skipped(reason),
            "inventory.memory" => self.memory = Probed::skipped(reason),
            "inventory.storage" => self.storage = Probed::skipped(reason),
            "inventory.network" => self.network = Probed::skipped(reason),
            "inventory.platform" => self.platform = Probed::skipped(reason),
            "sample.cpu" => self.cpu_sample = Probed::skipped(reason),
            "sample.pressure" => self.pressure = Probed::skipped(reason),
            "sample.disk" => self.disk_sample = Probed::skipped(reason),
            "sample.memory" => self.memory_sample = Probed::skipped(reason),
            "sample.network" => self.network_sample = Probed::skipped(reason),
            "bench.fsync" => self.fsync = Probed::skipped(reason),
            "bench.fio" => self.fio = Probed::skipped(reason),
            "bench.checksum" => self.checksum = Probed::skipped(reason),
            "bench.network" => self.iperf = Probed::skipped(reason),
            _ => {}
        }
    }
}
