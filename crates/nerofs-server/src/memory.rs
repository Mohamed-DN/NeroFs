// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! How much memory this process may use, for limits that depend on it.

use std::fs;
use std::path::Path;

/// Bytes of memory of the machine, or fewer where a control group (`MemoryMax=`, `MemoryHigh=` of
/// systemd, a container) allows fewer. `None` when the system does not say.
pub(crate) fn usable() -> Option<u64> {
    let read = |path: &Path| fs::read_to_string(path).ok();
    usable_with(&read)
}

fn usable_with(read: &dyn Fn(&Path) -> Option<String>) -> Option<u64> {
    let machine = read(Path::new("/proc/meminfo")).and_then(|text| mem_total(&text));
    let group = read(Path::new("/proc/self/cgroup")).and_then(|text| {
        // Version 2 only: its line begins with "0::". A group is bound by those above it too.
        let own = text
            .lines()
            .find_map(|l| l.strip_prefix("0::/"))?
            .to_owned();
        Path::new(&own)
            .ancestors()
            .flat_map(|dir| ["memory.max", "memory.high"].map(|file| dir.join(file)))
            .filter_map(|file| read(&Path::new("/sys/fs/cgroup").join(file)))
            // "max" is no limit.
            .filter_map(|text| text.trim().parse().ok())
            .min()
    });
    machine.into_iter().chain(group).min()
}

fn mem_total(meminfo: &str) -> Option<u64> {
    let value = meminfo.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
    let kib: u64 = value.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn with(files: &[(&str, &str)]) -> Option<u64> {
        usable_with(&|path| {
            let found = files.iter().find(|(name, _)| Path::new(name) == path)?;
            Some(found.1.to_owned())
        })
    }

    #[test]
    fn the_smallest_limit_counts() {
        let machine = (
            "/proc/meminfo",
            "MemTotal:        2097152 kB\nMemFree: 1 kB\n",
        );
        let own = ("/proc/self/cgroup", "0::/system.slice/nerofs.service\n");
        assert_eq!(with(&[machine]), Some(2048 * MIB));
        assert_eq!(with(&[machine, own]), Some(2048 * MIB));

        let none = (
            "/sys/fs/cgroup/system.slice/nerofs.service/memory.max",
            "max\n",
        );
        assert_eq!(with(&[machine, own, none]), Some(2048 * MIB));
        let high = (
            "/sys/fs/cgroup/system.slice/nerofs.service/memory.high",
            "1073741824\n",
        );
        assert_eq!(with(&[machine, own, none, high]), Some(1024 * MIB));
        let above = ("/sys/fs/cgroup/system.slice/memory.max", "536870912\n");
        assert_eq!(with(&[machine, own, none, high, above]), Some(512 * MIB));
        // The root of a container's own view.
        let root = ("/proc/self/cgroup", "0::/\n");
        let container = ("/sys/fs/cgroup/memory.max", "268435456\n");
        assert_eq!(with(&[machine, root, container]), Some(256 * MIB));
    }

    #[test]
    fn what_cannot_be_read_is_unknown() {
        assert_eq!(with(&[]), None);
        assert_eq!(with(&[("/proc/meminfo", "MemTotal: many kB\n")]), None);
        assert_eq!(with(&[("/proc/self/cgroup", "4:memory:/old\n")]), None);
        assert!(
            usable().is_some_and(|bytes| bytes > 0),
            "this machine says it"
        );
    }
}
