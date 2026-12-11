// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `inventory.*` probes: what the machine is. Read-only; `/proc` and `/sys` with std, plus
//! `stat`/`statvfs` on the store paths.

use std::path::Path;

use nerofs_core::Result;

use super::{Probe, ProbeCtx, Stage, skipped};
use crate::facts::{
    Arch, CpuInventory, DeviceKind, FactSet, IoUringState, MemoryInventory, NicInventory,
    PlatformInventory, StorageDevice, WriteCache,
};
use crate::parse::{
    MountEntry, active_scheduler, find_mount, parse_cpuinfo, parse_kernel_version, parse_meminfo,
    parse_mounts, parse_uevent,
};
use crate::roots::Roots;

/// Feature flags worth showing (research §4.2, §4.4).
const NOTABLE_FLAGS: &[&str] = &[
    "sse4_2",
    "avx2",
    "avx512f",
    "aes",
    "vaes",
    "sha_ni",
    "pclmulqdq",
    "pmull",
    "crc32",
    "sha1",
    "sha2",
    "asimd",
];

/// Vendor strings of hypervisor-provided disks and machines.
const VIRTUAL_VENDORS: &[&str] = &[
    "qemu",
    "kvm",
    "vmware",
    "xen",
    "microsoft",
    "innotek",
    "virtualbox",
    "amazon",
    "google",
    "parallels",
    "bochs",
    "openstack",
    "red hat",
];

fn is_virtual_vendor(vendor: &str) -> bool {
    let v = vendor.trim().to_ascii_lowercase();
    VIRTUAL_VENDORS.iter().any(|known| v.contains(known))
}

/// `inventory.cpu`.
#[derive(Debug)]
pub struct CpuProbe;

impl Probe for CpuProbe {
    fn name(&self) -> &'static str {
        "inventory.cpu"
    }
    fn stage(&self) -> Stage {
        Stage::Inventory
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        let Some(text) = ctx.roots.read_proc("cpuinfo") else {
            return skipped("/proc/cpuinfo is not readable");
        };
        let Some(info) = parse_cpuinfo(&text) else {
            return skipped("/proc/cpuinfo has no processor entries");
        };
        let notable_flags: Vec<String> = NOTABLE_FLAGS
            .iter()
            .filter(|f| info.flags.iter().any(|have| have == *f))
            .map(|f| (*f).to_owned())
            .collect();
        let has = |flag: &str| info.flags.iter().any(|f| f == flag);
        let hardware_crc32c = match info.arch {
            Arch::X86_64 => Some(has("sse4_2")),
            Arch::Aarch64 => Some(has("crc32")),
            Arch::Unknown => None,
        };
        Ok(FactSet::Cpu(CpuInventory {
            arch: info.arch,
            model: info.model,
            logical_cpus: info.logical_cpus,
            notable_flags,
            hardware_crc32c,
            numa_nodes: numa_nodes(&ctx.roots),
        }))
    }
}

/// Counts `node<N>` directories; `None` when the directory is absent.
fn numa_nodes(roots: &Roots) -> Option<u32> {
    let dir = std::fs::read_dir(roots.sys_path("devices/system/node")).ok()?;
    let count = dir
        .filter_map(std::result::Result::ok)
        .filter(|e| {
            let name = e.file_name();
            name.to_str()
                .and_then(|n| n.strip_prefix("node"))
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        })
        .count();
    u32::try_from(count).ok()
}

/// `inventory.memory`.
#[derive(Debug)]
pub struct MemoryProbe;

impl Probe for MemoryProbe {
    fn name(&self) -> &'static str {
        "inventory.memory"
    }
    fn stage(&self) -> Stage {
        Stage::Inventory
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        let Some(text) = ctx.roots.read_proc("meminfo") else {
            return skipped("/proc/meminfo is not readable");
        };
        let m = parse_meminfo(&text);
        let Some(total) = m.get("MemTotal").copied() else {
            return skipped("/proc/meminfo has no MemTotal");
        };
        Ok(FactSet::Memory(MemoryInventory {
            total_kib: total,
            available_kib: m.get("MemAvailable").copied(),
            dirty_kib: m.get("Dirty").copied(),
            writeback_kib: m.get("Writeback").copied(),
            hugepages_total: m.get("HugePages_Total").copied(),
            hugepages_free: m.get("HugePages_Free").copied(),
            hugepage_size_kib: m.get("Hugepagesize").copied(),
        }))
    }
}

/// `inventory.network`.
#[derive(Debug)]
pub struct NetworkProbe;

impl Probe for NetworkProbe {
    fn name(&self) -> &'static str {
        "inventory.network"
    }
    fn stage(&self) -> Stage {
        Stage::Inventory
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        let Ok(dir) = std::fs::read_dir(ctx.roots.sys_path("class/net")) else {
            return skipped("/sys/class/net is not readable");
        };
        let mut names: Vec<String> = dir
            .filter_map(std::result::Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        Ok(FactSet::Network(
            names.iter().map(|n| nic_info(&ctx.roots, n)).collect(),
        ))
    }
}

/// Reads one interface from `/sys/class/net/<name>`.
#[must_use]
pub fn nic_info(roots: &Roots, name: &str) -> NicInventory {
    let base = format!("class/net/{name}");
    let speed_mbit = roots
        .read_sys(&format!("{base}/speed"))
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|v| u64::try_from(v).ok())
        .filter(|v| *v > 0);
    let mtu = roots
        .read_sys(&format!("{base}/mtu"))
        .and_then(|s| s.parse().ok());
    let count_queues = |prefix: &str| -> u32 {
        std::fs::read_dir(roots.sys_path(&format!("{base}/queues")))
            .map(|d| {
                let n = d
                    .filter_map(std::result::Result::ok)
                    .filter(|e| {
                        e.file_name()
                            .to_str()
                            .is_some_and(|f| f.starts_with(prefix))
                    })
                    .count();
                u32::try_from(n).unwrap_or(u32::MAX)
            })
            .unwrap_or(0)
    };
    let driver = roots
        .read_sys(&format!("{base}/device/uevent"))
        .and_then(|t| parse_uevent(&t).remove("DRIVER"));
    let loopback =
        name == "lo" || roots.read_sys(&format!("{base}/type")).as_deref() == Some("772");
    NicInventory {
        name: name.to_owned(),
        speed_mbit,
        mtu,
        rx_queues: count_queues("rx-"),
        tx_queues: count_queues("tx-"),
        driver,
        operstate: roots.read_sys(&format!("{base}/operstate")),
        loopback,
    }
}

/// `inventory.platform`.
#[derive(Debug)]
pub struct PlatformProbe;

impl Probe for PlatformProbe {
    fn name(&self) -> &'static str {
        "inventory.platform"
    }
    fn stage(&self) -> Stage {
        Stage::Inventory
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        let Some(kernel) = ctx
            .roots
            .read_proc("sys/kernel/osrelease")
            .map(|s| s.trim().to_owned())
        else {
            return skipped("/proc/sys/kernel/osrelease is not readable");
        };
        let io_uring = match ctx
            .roots
            .read_proc("sys/kernel/io_uring_disabled")
            .map(|s| s.trim().to_owned())
            .as_deref()
        {
            Some("0") => IoUringState::Enabled,
            Some("1") => IoUringState::RestrictedToGroup,
            Some("2") => IoUringState::Disabled,
            _ => IoUringState::SysctlAbsent,
        };
        let vendor = ctx.roots.read_sys("class/dmi/id/sys_vendor");
        let product = ctx.roots.read_sys("class/dmi/id/product_name");
        let cpu = ctx
            .roots
            .read_proc("cpuinfo")
            .and_then(|t| parse_cpuinfo(&t));
        let hypervisor_flag = cpu
            .as_ref()
            .map(|c| c.flags.iter().any(|f| f == "hypervisor"));
        let virtualised = match (hypervisor_flag, vendor.as_deref()) {
            (Some(true), _) => Some(true),
            (_, Some(v)) if is_virtual_vendor(v) => Some(true),
            (Some(false), _) if cpu.as_ref().is_some_and(|c| c.arch == Arch::X86_64) => Some(false),
            _ => None,
        };
        Ok(FactSet::Platform(PlatformInventory {
            kernel_version: parse_kernel_version(&kernel),
            kernel,
            io_uring,
            virtualised,
            vendor,
            product,
        }))
    }
}

/// `inventory.storage`.
#[derive(Debug)]
pub struct StorageProbe;

impl Probe for StorageProbe {
    fn name(&self) -> &'static str {
        "inventory.storage"
    }
    fn stage(&self) -> Stage {
        Stage::Inventory
    }
    fn collect(&self, ctx: &ProbeCtx) -> Result<FactSet> {
        if !ctx.roots.sys_path("block").is_dir() {
            return skipped("/sys/block is not readable");
        }
        if ctx.stores.is_empty() {
            return Ok(FactSet::Storage(list_block_devices(&ctx.roots)));
        }
        let mounts = ctx
            .roots
            .read_proc("mounts")
            .map(|t| parse_mounts(&t))
            .unwrap_or_default();
        let mut out = Vec::new();
        for store in &ctx.stores {
            match store_device(&ctx.roots, &mounts, &store.name, &store.path) {
                Ok(dev) => out.push(dev),
                Err(reason) => {
                    // One unusable store must not hide the others; the reason is shown.
                    out.push(StorageDevice {
                        store: Some(store.name.clone()),
                        device: "unresolved".to_owned(),
                        disk: String::new(),
                        kind: DeviceKind::Other,
                        rotational: None,
                        scheduler: None,
                        write_cache: None,
                        queue_depth: None,
                        nr_requests: None,
                        logical_block_size: None,
                        physical_block_size: None,
                        vendor: None,
                        model: None,
                        virtual_disk: None,
                        fs_type: None,
                        mount_options: None,
                        total_bytes: None,
                        free_bytes: None,
                        note: Some(reason),
                    });
                }
            }
        }
        Ok(FactSet::Storage(out))
    }
}

/// The disks in `/sys/block`, minus loop, ram, optical and floppy devices.
fn list_block_devices(roots: &Roots) -> Vec<StorageDevice> {
    let Ok(dir) = std::fs::read_dir(roots.sys_path("block")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = dir
        .filter_map(std::result::Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            !["loop", "ram", "zram", "sr", "fd", "nbd"]
                .iter()
                .any(|p| n.starts_with(p))
        })
        .collect();
    names.sort();
    names.iter().map(|n| device_info(roots, n, None)).collect()
}

/// Finds the device under a store directory and describes it with mount and space information.
fn store_device(
    roots: &Roots,
    mounts: &[MountEntry],
    store: &str,
    path: &Path,
) -> std::result::Result<StorageDevice, String> {
    let canonical = std::fs::canonicalize(path)
        .map_err(|e| format!("store {store}: cannot resolve the directory ({e})"))?;
    let name = resolve_device_name(roots, mounts, &canonical)
        .map_err(|why| format!("store {store}: {why}"))?;
    let mut dev = device_info(roots, &name, Some(store));
    if let Some(m) = find_mount(mounts, &canonical) {
        dev.fs_type = Some(m.fs_type.clone());
        dev.mount_options = Some(m.options.clone());
    }
    if let Ok(v) = rustix::fs::statvfs(&canonical) {
        let unit = if v.f_frsize == 0 {
            v.f_bsize
        } else {
            v.f_frsize
        };
        dev.total_bytes = Some(v.f_blocks.saturating_mul(unit));
        dev.free_bytes = Some(v.f_bavail.saturating_mul(unit));
    }
    Ok(dev)
}

/// The block device name behind a directory: `stat` device number first, then the mount source.
fn resolve_device_name(
    roots: &Roots,
    mounts: &[MountEntry],
    canonical: &Path,
) -> std::result::Result<String, String> {
    let st = rustix::fs::stat(canonical).map_err(|e| format!("cannot stat the directory ({e})"))?;
    let (major, minor) = (rustix::fs::major(st.st_dev), rustix::fs::minor(st.st_dev));
    if major != 0
        && let Some(text) = roots.read_sys(&format!("dev/block/{major}:{minor}/uevent"))
        && let Some(name) = parse_uevent(&text).remove("DEVNAME")
    {
        return Ok(name);
    }
    let mount = find_mount(mounts, canonical).ok_or("no mount entry found")?;
    let source = Path::new(&mount.source);
    if source.starts_with("/dev")
        && let Some(name) = std::fs::canonicalize(source)
            .ok()
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
    {
        return Ok(name.to_owned());
    }
    Err(format!(
        "the directory is on {} which is not a block device",
        mount.fs_type
    ))
}

/// Name of the whole disk that owns the queue of `name` (`sda1` gives `sda`).
#[must_use]
pub fn parent_disk(roots: &Roots, name: &str) -> String {
    if roots.sys_path(&format!("block/{name}")).is_dir() {
        return name.to_owned();
    }
    let stripped = name.trim_end_matches(|c: char| c.is_ascii_digit());
    let base = if stripped.len() < name.len() {
        // nvme0n1p2 -> nvme0n1 (the `p` separates the partition number after a digit).
        match stripped.strip_suffix('p') {
            Some(b) if b.ends_with(|c: char| c.is_ascii_digit()) => b,
            _ => stripped,
        }
    } else {
        name
    };
    if !base.is_empty() && roots.sys_path(&format!("block/{base}")).is_dir() {
        base.to_owned()
    } else {
        name.to_owned()
    }
}

/// Describes a block device from `/sys/block`. A device without a `queue/` directory gets `None`
/// for every queue attribute.
#[must_use]
pub fn device_info(roots: &Roots, name: &str, store: Option<&str>) -> StorageDevice {
    let disk = parent_disk(roots, name);
    let q = |attr: &str| roots.read_sys(&format!("block/{disk}/queue/{attr}"));
    let rotational = q("rotational").map(|v| v == "1");
    let write_cache = q("write_cache").and_then(|v| match v.as_str() {
        "write back" => Some(WriteCache::WriteBack),
        "write through" => Some(WriteCache::WriteThrough),
        _ => None,
    });
    let vendor = roots.read_sys(&format!("block/{disk}/device/vendor"));
    let model = roots.read_sys(&format!("block/{disk}/device/model"));
    let queue_depth = roots
        .read_sys(&format!("block/{disk}/device/queue_depth"))
        .and_then(|v| v.parse().ok());
    let kind = device_kind(&disk, vendor.as_deref(), rotational);
    let virtual_disk = match kind {
        DeviceKind::VirtioBlk | DeviceKind::VirtualScsi => Some(true),
        DeviceKind::Nvme | DeviceKind::Sata | DeviceKind::Rotational => {
            Some(vendor.as_deref().is_some_and(is_virtual_vendor))
        }
        _ => None,
    };
    StorageDevice {
        store: store.map(str::to_owned),
        device: name.to_owned(),
        disk: disk.clone(),
        kind,
        rotational,
        scheduler: q("scheduler").and_then(|s| active_scheduler(&s)),
        write_cache,
        queue_depth,
        nr_requests: q("nr_requests").and_then(|v| v.parse().ok()),
        logical_block_size: q("logical_block_size").and_then(|v| v.parse().ok()),
        physical_block_size: q("physical_block_size").and_then(|v| v.parse().ok()),
        vendor,
        model,
        virtual_disk,
        fs_type: None,
        mount_options: None,
        total_bytes: None,
        free_bytes: None,
        note: None,
    }
}

fn device_kind(disk: &str, vendor: Option<&str>, rotational: Option<bool>) -> DeviceKind {
    if disk.starts_with("nvme") {
        DeviceKind::Nvme
    } else if disk.starts_with("vd") {
        DeviceKind::VirtioBlk
    } else if disk.starts_with("dm-") {
        DeviceKind::DeviceMapper
    } else if disk.starts_with("md") {
        DeviceKind::Md
    } else if disk.starts_with("loop") {
        DeviceKind::Loop
    } else if disk.starts_with("sd") || disk.starts_with("xvd") {
        if vendor.is_some_and(is_virtual_vendor) {
            DeviceKind::VirtualScsi
        } else if rotational == Some(true) {
            DeviceKind::Rotational
        } else {
            DeviceKind::Sata
        }
    } else {
        DeviceKind::Other
    }
}
