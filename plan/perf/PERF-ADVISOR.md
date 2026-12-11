# PERF lane — bottleneck advisor (WP-PA1) and the speed-up roadmap

- Status: Accepted by the controller under the owner's delegation (R-1.8-19), 2026-12-03
- Owner request (2026-12-03, paraphrased from Italian): find how to make NeroFS faster — more RAM,
  faster SSDs, data spread over several disks, more CPU, a GPU, new technologies found on the web;
  everything modular; first a job on the VM that says where the bottleneck is, what to increase and
  how; when the hardware is the limit it says which component to change, up to migrating the VM to a
  faster host or adding a 10 GbE network.
- Evidence base: `research/perf/2026-12-03-speedups.md` (web survey, every claim with a source,
  unconfirmed items labelled UNVERIFIED). Section numbers below (§n) refer to it.
- Scope boundary: the advisor **observes and recommends**. It never changes the data path, the
  durability rules or the hypervisor. Speed-up features it recommends are built in their own work
  packages (§6 below) and pass the normal gates.

## 1. What the advisor answers

1. Which resource limits this workload on this machine now: CPU, memory, disk (per store: journal,
   metadata, data), network, or the hypervisor (steal time, virtual-disk settings).
2. How sure it is (the measurements behind the verdict and the threshold each crossed).
3. What to do, cheapest first, in five tiers:
   - **T0 configuration / client** — e.g. NFS `nconnect` on the client, mount options, pool size.
   - **T1 NeroFS feature** — e.g. the io_uring backend, separate journal/metadata/data stores.
   - **T2 VM resize** — more vCPUs or RAM, an iothread, `cache=none`, `aio=io_uring|native`
     (Proxmox settings printed as operator commands; §1.5).
   - **T3 hardware** — a power-loss-protected NVMe for the journal and metadata (§2.1, §2.3),
     more disks, a 10/25 GbE NIC with multiqueue (§3).
   - **T4 host migration** — when steal time or the host's devices are the limit (§1.2, §1.5).
4. What not to do, with the reason: writeback cache modes that acknowledge `fsync` before the data
   is durable (§8), and accelerators with no evidence for a file server (GPU, DPU, QAT/DSA, SPDK,
   §4.5, §4.6).

## 2. Architecture (modular)

New workspace crate `nerofs-advisor`, binary `nerofs-advisor`. Edges: `nerofs-core` only (version,
error model); it does not link the storage stack, so it can run on a machine before NeroFS is
installed. Allowed edge added to `scripts/check-crate-graph.sh`.

```
probes (collect facts)  ->  facts (typed, JSON)  ->  rules (verdicts)  ->  report (JSON + Markdown)
```

- **Probe** trait: `name()`, `collect(&ProbeCtx) -> Result<FactSet>`. A probe that cannot run
  (missing tool, missing permission, not Linux) returns a `Skipped { reason }` fact; the report
  shows it and no rule fires on missing data.
- **Rule** trait: `id()`, `evaluate(&Facts, &Thresholds) -> Option<Finding>`. A `Finding` has the
  bottleneck, the evidence (the facts and thresholds used), a confidence (`high` when two
  independent signals agree, otherwise `medium`/`low`) and ordered `Recommendation`s, each with tier,
  action, expected gain (only with a source from the research doc, otherwise "unquantified"),
  durability risk and the research section it rests on.
- **Thresholds** come from defaults in code, each with its source or the label "heuristic", and can
  be overridden by an `advisor.toml` given with `--thresholds`. Config keys exist only when read.
- Probes and rules are registered in one list each; adding one is one file plus one line.

## 3. Probes (first set)

| Probe | Source | Facts |
|---|---|---|
| `inventory.cpu` | `/proc/cpuinfo`, `/sys/devices/system/cpu` | model, count, flags (sse4_2, avx2, aes, vaes, sha_ni, pmull/crc on aarch64), NUMA nodes |
| `inventory.memory` | `/proc/meminfo` | total, available, dirty, writeback, huge pages |
| `inventory.storage` | `stat()` of each store path → `/sys/dev/block/M:m`, `/sys/block/*/queue/*`, `/proc/mounts` | device, kind (nvme, virtio, sata, rotational), scheduler, `write_cache` (volatile or not), queue depth, file system and mount options, free space |
| `inventory.network` | `/sys/class/net/*` | speed, MTU, queues, driver |
| `inventory.platform` | `/proc/sys/kernel/osrelease`, `/sys/class/dmi/id`, `/proc/cpuinfo` hypervisor flag | kernel version, io_uring availability (`/proc/sys/kernel/io_uring_disabled`), virtualised or not, vendor string |
| `sample.cpu` | `/proc/stat` deltas | user, system, iowait, **steal** per interval |
| `sample.pressure` | `/proc/pressure/{cpu,memory,io}` | `some`/`full` avg10 and totals (§1.1) |
| `sample.disk` | `/proc/diskstats` deltas | per device: utilisation, r/w await, average queue size, IOPS, MB/s |
| `sample.memory` | `/proc/vmstat`, `/proc/meminfo` | major faults, page-cache size, dirty |
| `sample.network` | `/proc/net/dev` deltas, `/proc/softirqs` | per NIC: throughput vs link speed, drops, NET_RX softirq share |
| `bench.fsync` | built-in, in a scratch directory on each store | 4 KiB write + `fdatasync` latency at QD1 (p50/p99), the journal pattern (§2.1) |
| `bench.fio` (optional) | `fio` if installed | random 4 KiB read/write and 1 MiB sequential per store, short (`--quick`) or full |
| `bench.checksum` | built-in | CRC32C throughput on one core (§4.2) |
| `bench.network` (optional) | `iperf3` to a peer given with `--peer` | throughput, retransmits |

Sampling runs for `--duration` (default 60 s, 1 s interval) while a workload runs: either an
external one (real clients) or `--workload <name>`, which runs a built-in generator (first: the
journal pattern and random reads/writes on the scratch directories). The advisor records which.

## 4. Rules (first set; thresholds are starting points, labelled in the report)

| Rule | Fires when | Verdict | Recommendations (cheapest first) |
|---|---|---|---|
| `hypervisor.steal` | steal ≥ 10 % of CPU time (§1.2) | host contention | T4 move the VM or reduce neighbours; T2 dedicated cores (operator, Proxmox) |
| `cpu.saturated` | PSI cpu some avg10 ≥ 20 % and user+system ≥ 85 % of vCPUs; or one CPU saturated while the others are not (hot core, R-PA1-5) | CPU bound | all vCPUs: T0 pool size (B-P2-14); T2 more vCPUs; T1 profile hot paths. Hot core: remove the confinement (affinity, cpuset, quota) or parallelise the hot stage, never more vCPUs (R-PA1-18) |
| `memory.pressure` | PSI memory some avg10 ≥ 10 % or major faults rising with available < 10 % | memory bound | T2 more RAM; T0 cache sizes |
| `disk.journal_fsync` | fsync p99 on the journal or metadata store ≥ 2 ms, or `write_cache` volatile with no PLP evidence (R-PA1-19, R-PA1-29); data store is context only | commit-path latency bound | T1 separate stores (only when the journal shares a disk with another store, R-PA1-28); T3 PLP NVMe for journal + metadata only when p99 crossed (§2.1, §2.3); otherwise a measurement first; never writeback cache (§8) |
| `disk.saturated` | utilisation ≥ 90 %, queue ≥ 4 **and** r/w await ≥ 5 ms (20 ms rotational) on a store (§1.3, §7.4; R-PA1-17), or PSI io full ≥ 10 % (Low, no store named) | disk bound (names the store) | T1 separate the stores; T1 io_uring backend; T3 faster or more disks (§2.2) |
| `disk.virtual_settings` | virtualised and the virtual disk shows a host-side cache or no iothread (when detectable); a flush faster than the "flush ignored" floor gives a durability hazard, a flush between that floor and p99 0.5 ms a Low "confirm the host cache mode" finding (R-PA1-7, R-PA1-19) | hypervisor I/O path | T2 `cache=none`, iothread, `aio=io_uring` (report-only, §1.5); a measurement before any change |
| `network.saturated` | NIC throughput ≥ 80 % of link speed, or drops/retransmits rising | network bound | T0 client `nconnect=4` (§3); T3 10/25 GbE with multiqueue/RSS; jumbo frames only end to end |
| `network.single_queue` | one RX queue and NET_RX softirq concentrated on one CPU | NIC/IRQ bound | T2 multiqueue virtio-net; RSS |
| `cpu.no_simd` | CRC32C below a floor or `sse4_2`/crc flags missing | CPU features | T4 host with modern CPU |
| `none` | nothing fires | not resource bound at this load | raise the load or look at latency inside NeroFS (per-stage metrics, later) |

## 5. Safety rules

- Read-only by default. Benchmarks write only under `--scratch <dir>` per store, refuse a directory
  that contains a NeroFS dataset or is not empty, cap the bytes written (`--max-bytes`, default
  1 GiB per store), and remove what they wrote.
- No root needed for the default probes; anything that needs more is skipped with the reason.
- The advisor never runs `qm`, never edits system settings and never contacts the hypervisor; T2/T4
  recommendations are printed as operator commands. The controller applies them only to NeroFS VMs
  under the owner's authorisation and logs each change in `plan/DECISIONS.md`.
- Reports contain no host names, user names, IP addresses or serial numbers (scrubbed like
  `tools/bench/scrub.sh`), so they can be committed as evidence.

## 6. The speed-up roadmap the advisor feeds (from the research, §9)

| Item | Bottleneck | Phase | Notes |
|---|---|---|---|
| Advisor (this WP) | all | now | WP-PA1 |
| Client `nconnect=4` guidance | network/RPC concurrency | with MB-4 | documentation + advisor rule |
| Separate journal / metadata / data devices | journal fsync | Phase 2 (2.6) | supported by layout already; advisor rule |
| PLP NVMe for journal + metadata | journal fsync | hardware, owner | advisor recommendation |
| io_uring fixed buffers/files, batching | submission cost | Phase 2 | ADR-0013 re-open conditions; no SQPOLL |
| Pool size tuning | CPU/queueing | Phase 2 (2.6) | B-P2-14 |
| Compression (zstd/lz4) | disk bandwidth | Phase 2 object plane | only behind a measured win |
| SIMD checksums | CPU | when profiled | crate choice per §10 |
| Striping / per-disk shards | disk bandwidth | Phase 3+ | object plane pack files |
| Kernel TLS, MSG_ZEROCOPY, SMB multichannel | network CPU | Phase 3+ | |
| GPU, DPU, QAT/DSA, SPDK, NFS over RDMA, ZNS, PMem/CXL | — | not recommended | no evidence for a file server (§4.5, §4.6) |

## 7. Acceptance criteria (WP-PA1)

1. `nerofs-advisor inventory`, `nerofs-advisor run --scratch … --duration …` and
   `nerofs-advisor report <file>` work on the lab VM; JSON schema 1 documented in the crate docs.
2. Every probe has a parser test on committed, scrubbed fixtures (real `/proc` and `/sys` samples
   from the lab VM and synthetic edge cases: missing files, aarch64 `cpuinfo`, a NIC with unknown
   speed, a device with no `queue/` directory).
3. Every rule has a test with synthetic facts that fires and one that does not, and a test that a
   missing fact never fires a rule.
4. A run on the lab VM is committed under `plan/perf/reports/` with the verdict, and a second run
   with a deliberately limited resource (e.g. the workload pinned to one vCPU with `taskset`, or a
   cgroup memory limit) shows the matching rule firing.
5. The safety rules of §5 are tested (refuses a non-empty scratch, caps bytes, cleans up).
6. Lane gate: fmt, clippy (`-D warnings`, also `--all-features`), tests, headers, unsafe (no new
   `unsafe`), crate graph, cargo-deny on both manifests, shellcheck on scripts touched.
