# NeroFS bottleneck advisor report

Generated 2026-12-03T10:55:22Z by nerofs-advisor 0.0.0 (schema 1). Mode: run, label lab-constrained-1vcpu.

## Verdict

**Cpu** (rule `cpu.saturated`, confidence Medium). 1 of 8 CPUs are saturated and tasks wait for CPU: the load is confined to part of the machine (CPU affinity, a cpuset, a cgroup quota or a single-threaded stage). (1 more finding(s) below.)

Window: 60 s at 1 s intervals. Workload: `cached-mixed` (4 random thread(s) per store).

- store `journal`: 8372 journal fsyncs, 11408870 random reads, 116604 random writes, 536870912 of 536870912 bytes written (cap reached, writers stopped)
- store `metadata`: 8466 journal fsyncs, 11309047 random reads, 116510 random writes, 536870912 of 536870912 bytes written (cap reached, writers stopped)
- store `data`: 8129 journal fsyncs, 12173617 random reads, 116847 random writes, 536870912 of 536870912 bytes written (cap reached, writers stopped)

## Findings

### `cpu.saturated` - Cpu, confidence Medium

1 of 8 CPUs are saturated and tasks wait for CPU: the load is confined to part of the machine (CPU affinity, a cpuset, a cgroup quota or a single-threaded stage).

| Evidence | Value | Threshold | Crossed |
|---|---|---|---|
| sample.pressure cpu some_avg10_mean | 33.1% | cpu_psi_some_pct = 20% | yes |
| sample.cpu busy_pct (user+system, all vCPUs) | 27.6% | cpu_busy_pct = 85% | no |
| sample.cpu CPUs at or above the hot-core limit (of 8) | 1 | cpu_hot_core_pct = 95% | yes |

Recommendations, cheapest first:

1. **T0 configuration / client**: Tune the blocking I/O pool size (backlog item B-P2-14) and check the affinity or cgroup limits of the workload.
   - Expected gain: unquantified
   - Durability risk: none
   - Research: §3 (thread-count analogue), PERF-ADVISOR §4
2. **T1 NeroFS feature**: Profile the hot paths (perf) before buying CPU; checksum or compression at the top points to a SIMD crate or a cheaper algorithm.
   - Expected gain: unquantified
   - Durability risk: none
   - Research: §4.1, §4.2
3. **T2 VM resize**: Add vCPUs to the VM (operator action; printed, not run).
   - Expected gain: unquantified
   - Durability risk: none
   - Research: §1.2
   - Operator command (not run by the advisor): `qm set <vmid> --cores <more>   # template; needs a VM restart`

### `disk.journal_fsync` on `journal` - JournalLatency, confidence Low

Journal commits are limited by the device's fsync latency.

| Evidence | Value | Threshold | Crossed |
|---|---|---|---|
| bench.fsync p99 on store journal | 1.9 ms (p50 1.3 ms, 778.3 ops/s) | fsync_p99_ms = 2 ms | no |
| inventory.storage write_cache of sda1 | write back (volatile) | - | no |
| volatile write cache with no sign of power-loss protection (p99 above the fast-flush limit) | 1.9 ms | plp_evidence_p99_ms = 0.5 ms | yes |

Recommendations, cheapest first:

1. **T1 NeroFS feature**: Give the journal its own device: another store shares this disk, so its writes queue behind the journal's flushes.
   - Expected gain: unquantified (design precedent: Ceph BlueStore WAL/DB, ZFS SLOG)
   - Durability risk: a separate journal device needs a mirror or an accepted journal-loss window
   - Research: §2.3
2. **T2 VM resize**: On the hypervisor use cache=none with an iothread for the journal disk; never a write-back cache mode.
   - Expected gain: unquantified (iothreads help most workloads in one forum benchmark, PVE 7.2)
   - Durability risk: write-back cache modes fake fast fsync: do not use them
   - Research: §1.5, §8
   - Operator command (not run by the advisor): `qm set <vmid> --scsihw virtio-scsi-single`
   - Operator command (not run by the advisor): `qm set <vmid> --scsi<N> <storage>:<volume>,cache=none,aio=io_uring,iothread=1   # template; check the syntax for your Proxmox version`
3. **T3 hardware**: Put the journal (and the metadata store) on an NVMe SSD with power-loss protection (PLP): it makes fsync fast without giving up durability.
   - Expected gain: unquantified (fsync of about 3.5 ms, 300 per second, reported on a consumer drive without PLP)
   - Durability risk: none: it lowers risk
   - Research: §2.1, §2.3

## Measurements

- CPU: 8 x Intel(R) Xeon(R) CPU E5-2630 v4 @ 2.20GHz (X86_64), notable flags: sse4_2 avx2 aes pclmulqdq; hardware CRC32C: true; NUMA nodes: 1
- Memory: 7946 MiB total, 6906 MiB available
- Platform: kernel 6.12.118+deb13-cloud-amd64, io_uring Enabled, virtualised true, vendor QEMU
- Storage store `journal`: `sda1` (VirtualScsi, disk `sda`), scheduler none, write cache write back (volatile), fs ext4, free 6699 MiB
- Storage store `metadata`: `sda1` (VirtualScsi, disk `sda`), scheduler none, write cache write back (volatile), fs ext4, free 6699 MiB
- Storage store `data`: `sda1` (VirtualScsi, disk `sda`), scheduler none, write cache write back (volatile), fs ext4, free 6699 MiB
- NIC `eth0`: speed unknown Mbit/s, MTU 1500, queues rx 1 tx 1, driver virtio_net

CPU over 60.0 s (8 vCPUs): user 15.2%, system 12.4%, iowait 2.5%, steal 0.0%, idle 69.9%.

- PSI cpu: some avg10 mean 33.1% (max 45.4%), some over window 42.3%, full avg10 mean 0.0%
- PSI memory: some avg10 mean 0.0% (max 0.0%), some over window 0.0%, full avg10 mean 0.0%
- PSI io: some avg10 mean 4.5% (max 6.5%), some over window 3.8%, full avg10 mean 2.7%

| Device | Stores | util % | r await ms | w await ms | queue | read IOPS | write IOPS | read MB/s | write MB/s |
|---|---|---|---|---|---|---|---|---|---|
| sda |  | 8.1 | - | 0.3 | 0.4 | 0.0 | 802.6 | 0.0 | 8.6 |
| sda1 | journal, metadata, data | 8.6 | - | 0.3 | 0.3 | 0.0 | 802.6 | 0.0 | 8.6 |

| Store | fsync p50 us | p99 us | max us | ops/s | iterations |
|---|---|---|---|---|---|
| journal | 1259.8 | 1944.2 | 5045.0 | 778.3 | 2000 |
| metadata | 1153.4 | 2319.2 | 11074.7 | 835.8 | 2000 |
| data | 1146.1 | 1590.0 | 4619.3 | 856.4 | 2000 |

- CRC32C on one core: 16614.2 MB/s

- Memory sample: major faults 0.0/s (halves 0.0 and 0.0), lowest available 85.8%

- Network `eth0`: rx 0.0 Mbit/s, tx 0.0 Mbit/s, drops 0.0/s

- bench.fio skipped: fio is not installed (not found in PATH)
- bench.network skipped: no --peer given

## Probes

| Probe | Status | Reason |
|---|---|---|
| inventory.cpu | ok |  |
| inventory.memory | ok |  |
| inventory.storage | ok |  |
| inventory.network | ok |  |
| inventory.platform | ok |  |
| bench.fsync | ok |  |
| bench.fio | skipped | fio is not installed (not found in PATH) |
| bench.checksum | ok |  |
| bench.network | skipped | no --peer given |
| sample.cpu | ok |  |
| sample.pressure | ok |  |
| sample.disk | ok |  |
| sample.memory | ok |  |
| sample.network | ok |  |

## Thresholds in force

| Key | Value | Source | Overridden |
|---|---|---|---|
| steal_pct | 10.0 | PERF-ADVISOR §4; rule of thumb from a hosting vendor, research §1.2 (heuristic) | no |
| cpu_psi_some_pct | 20.0 | PERF-ADVISOR §4; PSI doc gives no saturation value, research §1.1 (heuristic) | no |
| cpu_busy_pct | 85.0 | PERF-ADVISOR §4 (heuristic) | no |
| cpu_hot_core_pct | 95.0 | advisor addition for workloads confined to some CPUs (heuristic) | no |
| memory_psi_some_pct | 10.0 | PERF-ADVISOR §4; research §1.1 (heuristic) | no |
| memory_available_pct | 10.0 | PERF-ADVISOR §4 (heuristic) | no |
| memory_majfault_per_s | 10.0 | advisor addition (heuristic) | no |
| fsync_p99_ms | 2.0 | PERF-ADVISOR §4; fsync of 1 ms to 3.5 ms seen on drives without PLP, research §2.1 | no |
| plp_evidence_p99_ms | 0.5 | advisor addition: a fast flush is the only evidence of power-loss protection visible from the guest (heuristic) | no |
| disk_util_pct | 90.0 | PERF-ADVISOR §4; %util is only meaningful together with queue size on parallel devices, research §1.3 | no |
| disk_queue | 4.0 | PERF-ADVISOR §4; research §1.3 (heuristic) | no |
| io_psi_full_pct | 10.0 | PERF-ADVISOR §4; research §1.1 (heuristic) | no |
| virtual_fast_flush_p50_us | 20.0 | advisor addition; confirm with a power-cut test, research §8 (heuristic) | no |
| net_util_pct | 80.0 | PERF-ADVISOR §4 (heuristic) | no |
| net_drops_per_s | 1.0 | PERF-ADVISOR §4 (heuristic) | no |
| net_retransmits_per_s | 10.0 | PERF-ADVISOR §4 (heuristic) | no |
| softirq_concentration_pct | 80.0 | PERF-ADVISOR §4; research §1.4 (heuristic) | no |
| softirq_min_events | 1000.0 | advisor addition (heuristic) | no |
| crc32c_floor_mb_s | 1000.0 | PERF-ADVISOR §4; research §4.2 gives no figure (heuristic) | no |

## Not recommended

- **Write-back cache modes that acknowledge fsync before the data is durable (Proxmox cache=writeback or unsafe, a host or device cache without power-loss protection)**: fsync returns before the data is on stable media: a power cut loses acknowledged writes. Verify with a power-cut test, not a benchmark. (research §8, §1.5)
- **bcache or dm-cache in write-back mode under the journal**: Losing the cache device can corrupt the file system. Write-through only, and only for read caching of the data plane. (research §2.7, §8)
- **io_uring SQPOLL**: No raw-IOPS win in the one 2026 preprint on virtual NVMe (not peer reviewed), and it burns a vCPU. (research §2.4)
- **GPU, GPUDirect Storage, DPU**: No source shows a GPU speeding up NFS, SMB or S3 serving; data crosses PCIe twice for little work per byte. (research §4.6)
- **Intel QAT or DSA offload**: Vendor claims only, special CPU SKUs and passthrough; no independent storage benchmark found. (research §4.5)
- **SPDK, NFS over RDMA, io_uring zero-copy receive, ZNS, persistent memory or CXL**: Need dedicated devices or NICs that a virtio VM does not offer, or have no modern evidence for a file server. (research §2.5, §2.6, §2.8, §3)
