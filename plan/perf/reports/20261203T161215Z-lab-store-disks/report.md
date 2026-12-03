# NeroFS bottleneck advisor report

Generated 2026-12-03T16:13:33Z by nerofs-advisor 0.0.0 (schema 1). Mode: run, label lab-store-disks.

## Verdict

**JournalLatency** (rule `disk.journal_fsync`, confidence Medium). Journal commits are limited by the device's fsync latency. (1 more finding(s) below.)

Window: 60 s at 1 s intervals. Workload: `journal-mixed` (2 random thread(s) per store).

- store `journal`: 11681 journal fsyncs, 1719453 random reads, 179855 random writes, 1073741824 of 1073741824 bytes written (cap reached 23.7 s into the load, writers stopped; the rest of the window did not match the named workload)
- store `metadata`: 11941 journal fsyncs, 1730891 random reads, 179595 random writes, 1073741824 of 1073741824 bytes written (cap reached 23.5 s into the load, writers stopped; the rest of the window did not match the named workload)
- store `data`: 11992 journal fsyncs, 1678141 random reads, 179544 random writes, 1073741824 of 1073741824 bytes written (cap reached 24.2 s into the load, writers stopped; the rest of the window did not match the named workload)

## Findings

### `disk.journal_fsync` on `journal` - JournalLatency, confidence Medium

Journal commits are limited by the device's fsync latency.

| Evidence | Value | Threshold | Crossed |
|---|---|---|---|
| bench.fsync p99 on store journal | 2.5 ms (p50 1.5 ms, 646.6 ops/s) | fsync_p99_ms = 2 ms | yes |
| sample.disk sdb write latency under load | 0.34 ms | disk_await_ms = 5 ms | no |
| inventory.storage write_cache of sdb | write back (volatile) | - | no |

Recommendations, cheapest first:

1. **T1 NeroFS feature**: Keep the journal on a device of its own (separate stores); the layout already supports it.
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

### `disk.saturated` - Disk, confidence Low

Tasks stall on I/O (PSI), but no store device is both busy and slow: the cause may be a device that is not one of the stores, or another process.

| Evidence | Value | Threshold | Crossed |
|---|---|---|---|
| sample.pressure io full_avg10_mean | 47.9% | io_psi_full_pct = 10% | yes |
| sample.disk sdc (busiest store device, for context) | utilisation 94.4%, queue 2.8, await 0.33 ms | - | no |

Recommendations, cheapest first:

1. **T0 configuration / client**: Find what stalls on I/O before changing anything: look at the await of every device (iostat -x 1, /proc/diskstats) and at the processes doing I/O (pidstat -d 1, iotop). Re-run the advisor with the load that matters, and with a --scratch directory on the suspected device.
   - Expected gain: unquantified
   - Durability risk: none
   - Research: §1.1, §1.3

## Measurements

- CPU: 8 x Intel(R) Xeon(R) CPU E5-2630 v4 @ 2.20GHz (X86_64), notable flags: sse4_2 avx2 aes pclmulqdq; hardware CRC32C: true; NUMA nodes: 1
- Memory: 7946 MiB total, 7435 MiB available
- Platform: kernel 6.12.118+deb13-cloud-amd64, io_uring Enabled, virtualised true, vendor QEMU
- Storage store `journal`: `sdb` (VirtualScsi, disk `sdb`), scheduler none, write cache write back (volatile), fs ext4, free 15117 MiB
- Storage store `metadata`: `sdc` (VirtualScsi, disk `sdc`), scheduler none, write cache write back (volatile), fs ext4, free 15117 MiB
- Storage store `data`: `sdd` (VirtualScsi, disk `sdd`), scheduler none, write cache write back (volatile), fs ext4, free 60648 MiB
- NIC `eth0`: speed unknown Mbit/s, MTU 1500, queues rx 1 tx 1, driver virtio_net

CPU over 60.0 s (8 vCPUs): user 1.6%, system 24.4%, iowait 52.8%, steal 0.3%, idle 20.8%.

| CPU | user | system |
|---|---|---|
| 0 | 1.8% | 24.4% |
| 1 | 1.9% | 24.7% |
| 2 | 1.7% | 24.8% |
| 3 | 1.5% | 24.7% |
| 4 | 1.4% | 24.1% |
| 5 | 1.4% | 24.2% |
| 6 | 1.4% | 24.5% |
| 7 | 1.5% | 23.7% |

- PSI cpu: some avg10 mean 3.4% (max 4.4%), some over window 4.5%, full avg10 mean 0.0%
- PSI memory: some avg10 mean 0.0% (max 0.0%), some over window 0.0%, full avg10 mean 0.0%
- PSI io: some avg10 mean 51.3% (max 63.2%), some over window 56.9%, full avg10 mean 47.9%

| Device | Stores | util % | r await ms | w await ms | queue | read IOPS | write IOPS | read MB/s | write MB/s |
|---|---|---|---|---|---|---|---|---|---|
| sdc | metadata | 94.4 | 0.1 | 0.3 | 2.8 | 28403.2 | 3539.0 | 116.6 | 17.8 |
| sdb | journal | 94.3 | 0.1 | 0.3 | 2.9 | 28217.2 | 3533.1 | 115.9 | 17.7 |
| sdd | data | 94.3 | 0.1 | 0.3 | 2.9 | 27539.9 | 3543.2 | 113.1 | 17.8 |
| sda |  | 0.0 | - | 1.2 | 0.0 | 0.0 | 0.4 | 0.0 | 0.0 |
| sda1 |  | 0.0 | - | 1.2 | 0.0 | 0.0 | 0.4 | 0.0 | 0.0 |

| Store | fsync p50 us | p99 us | max us | ops/s | iterations |
|---|---|---|---|---|---|
| journal | 1497.6 | 2461.3 | 4144.7 | 646.6 | 2000 |
| metadata | 1500.1 | 3010.1 | 10187.5 | 641.4 | 2000 |
| data | 1548.6 | 2499.0 | 3835.0 | 626.9 | 2000 |

- CRC32C on one core: 16996.4 MB/s

- Memory sample: major faults 0.0/s (halves 0.0 and 0.0), lowest available 92.6%

- Network `eth0`: rx 0.0 Mbit/s, tx 0.0 Mbit/s, drops 0.0/s

- fio journal / rand-read-4k: 31255.8 IOPS, 128.0 MB/s
- fio journal / rand-write-4k: 10937.9 IOPS, 44.8 MB/s
- fio journal / seq-write-1m: 320.6 IOPS, 336.2 MB/s
- fio metadata / rand-read-4k: 38537.6 IOPS, 157.9 MB/s
- fio metadata / rand-write-4k: 11893.8 IOPS, 48.7 MB/s
- fio metadata / seq-write-1m: 330.7 IOPS, 346.8 MB/s
- fio data / rand-read-4k: 23527.4 IOPS, 96.4 MB/s
- fio data / rand-write-4k: 11005.1 IOPS, 45.1 MB/s
- fio data / seq-write-1m: 333.3 IOPS, 349.5 MB/s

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
| bench.fio | ok |  |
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
| fsync_p99_ms | 2.0 | PERF-ADVISOR §4; research §2.1: about 1 ms fsync was seen on a drive marketed as having PLP and 3.5 ms (300 per second) on a consumer drive (blog sources) | no |
| plp_evidence_p99_ms | 0.5 | advisor addition: a fast flush is the only evidence of power-loss protection visible from the guest (heuristic) | no |
| disk_util_pct | 90.0 | PERF-ADVISOR §4; research §1.3: %util near 100 is only meaningful for single-queue devices, so it is used with queue size and await (R-PA1-17) | no |
| disk_queue | 4.0 | PERF-ADVISOR §4; research §1.3 (heuristic) | no |
| disk_await_ms | 5.0 | R-PA1-17; research §1.3 and §7.4 (queue depth high, await rising) (heuristic) | no |
| disk_await_rotational_ms | 20.0 | R-PA1-17; a rotational device answers in milliseconds even unloaded (heuristic) | no |
| io_psi_full_pct | 10.0 | PERF-ADVISOR §4; research §1.1 (heuristic) | no |
| virtual_fast_flush_p50_us | 100.0 | advisor addition (R-PA1-19); UNVERIFIED heuristic for a flush the host answers from memory; confirm with a power-cut test, research §8 | no |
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
