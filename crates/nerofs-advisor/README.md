# nerofs-advisor

The NeroFS bottleneck advisor (WP-PA1). It probes a Linux machine, samples it while a workload
runs, decides which resource limits the workload and recommends what to change, cheapest first.

Design and requirements: `plan/perf/PERF-ADVISOR.md`. Evidence for every rule and recommendation:
`research/perf/2026-12-03-speedups.md` (the report cites sections as `§n`). Decisions of this work
package: `plan/perf/WP-PA1.md`.

Status: **Implemented** (tool). Only the lab VM has been measured; every threshold is a labelled
starting point, not a standard.

The advisor **observes and recommends**. It never changes the data path, system settings or the
hypervisor, never runs `qm`, and prints Proxmox changes as templates for the operator. It depends on
`nerofs-core` only, so it can run on a machine before NeroFS is installed.

## Build

```sh
cargo build --release -p nerofs-advisor     # use a release build: the CRC32C benchmark is meaningless in debug
```

Linux only (it reads `/proc` and `/sys` with std and uses `fdatasync` and `statvfs` through
`rustix`). No root is needed. fio and iperf3 are optional and detected at run time.

## Use

```sh
# What the machine is. Read-only: nothing is written, nothing is sampled, no verdict.
nerofs-advisor inventory [--store journal=/path/on/the/journal/disk] [--json] [--out DIR]

# Probe, benchmark, sample under load, decide, recommend.
nerofs-advisor run \
    --scratch journal=/mnt/journal/advisor --scratch metadata=/mnt/meta/advisor \
    --scratch data=/mnt/data/advisor \
    --duration 60 --workload journal-mixed --out ./advisor-report

# Print a saved report again.
nerofs-advisor report ./advisor-report/report.json
```

`run` options:

| Option | Meaning |
|---|---|
| `--scratch [NAME=]DIR` | One scratch directory per store (repeatable). `NAME` is `journal`, `metadata`, `data` or any word; without `NAME` the store is called `scratch` and is judged as the journal. |
| `--duration S`, `--interval S` | Sampling window (default 60 s) and interval (default 1 s). |
| `--workload NAME` | `external` (default): real clients generate the load and the advisor only samples. `journal-mixed`: the journal pattern (4 KiB append + `fdatasync`, one at a time) plus random 4 KiB reads and writes that reach the device. `cached-mixed`: the same with the page cache kept, a CPU stress variant. The report records which. |
| `--workload-threads N` | Random-I/O threads per store for a built-in workload (default 2). |
| `--max-bytes SIZE` | Bytes the advisor may write per store, benchmarks and workload together (default 1GiB). |
| `--thresholds FILE` | `advisor.toml` overriding rule thresholds (below). |
| `--fsync-iterations N` | fsync benchmark operations per store (default 2000). |
| `--quick`, `--no-fio` | Short fio jobs; skip fio. |
| `--peer HOST[:PORT]` | iperf3 server for the network benchmark. The address is never written to the report. |
| `--out DIR`, `--json`, `--label TEXT` | Write `report.json` and `report.md` (scrubbed) into `DIR`; print JSON instead of Markdown; store a label in the report. |

Exit status: 0 success; 1 failure or a cleanup warning; 2 usage error.

To pin a workload to one vCPU (the constrained evidence run), start the advisor itself under
`taskset`, which also pins the built-in workload: `taskset -c 0 nerofs-advisor run ...`.

## What it does, in order

1. Checks every scratch directory before touching any of them (see Safety).
2. `inventory.*` probes: CPU, memory, storage (device, kind, scheduler, write cache, queue depth,
   file system, free space), network (speed, MTU, queues, driver), platform (kernel, io_uring,
   virtualised).
3. `bench.*` probes on the idle machine: fsync latency at queue depth 1 per store (`bench.fsync`,
   the journal pattern, single-shot `fdatasync` as the journal uses), CRC32C throughput
   (`bench.checksum`), optional fio and iperf3.
4. The sampling window with the workload: `/proc/stat`, pressure (PSI), `/proc/diskstats`,
   `/proc/vmstat`, `/proc/meminfo`, `/proc/net/dev`, `/proc/softirqs`, deltas between snapshots.
5. Rules turn facts into findings; the report is written; scratch files are removed.

A probe that cannot run (missing tool, missing file, no permission, not asked for) is listed as
`skipped` with the reason, and **no rule fires on a missing fact**.

## Rules

| Rule | Fires when | Blames |
|---|---|---|
| `hypervisor.steal` | steal >= 10 % of CPU time | host contention |
| `cpu.saturated` | PSI cpu some avg10 >= 20 % and (user+system >= 85 % of vCPUs, or a CPU at >= 95 %) | CPU |
| `memory.pressure` | PSI memory some avg10 >= 10 %, or major faults rising with available memory < 10 % | memory |
| `disk.journal_fsync` | fsync p99 on the journal store >= 2 ms, or a volatile write cache and p99 >= 0.5 ms | journal latency |
| `disk.saturated` | utilisation >= 90 % with queue >= 4 on a store, or PSI io full >= 10 % | a disk, by store |
| `disk.virtual_settings` | virtualised, virtual disk with a volatile cache, fsync p50 below 20 us | hypervisor I/O path |
| `network.saturated` | throughput >= 80 % of link speed, drops, or iperf3 retransmits | network |
| `network.single_queue` | one RX queue and NET_RX softirq concentrated on one CPU | NIC/IRQ |
| `cpu.no_simd` | no hardware CRC32C flag, or CRC32C below 1000 MB/s on one core | CPU features |
| `none` | nothing fires and the CPU was sampled | not resource bound at this load |

Each finding has a confidence (`high` when two independent signals agree), the evidence with the
threshold each value was compared with, and recommendations in five tiers, cheapest first: T0
configuration or client, T1 NeroFS feature, T2 VM resize (operator commands, never run), T3
hardware, T4 host migration. Each recommendation states an expected gain **only** when the research
document gives a sourced figure (otherwise "unquantified"), the durability risk and the research
section. The report also lists what the advisor never recommends, with the reason (write-back cache
modes that acknowledge fsync early, SQPOLL, GPU, DPU, QAT, SPDK and others).

Adding a probe or a rule is one file plus one line in `probe::all_probes` or `rules::all_rules`.

## Thresholds

Defaults live in code, each with its source or the label `heuristic`, and are printed in every
report. Override any of them with `--thresholds advisor.toml`; an unknown key, a negative number or
a non-number is an error:

```toml
steal_pct = 5.0
fsync_p99_ms = 1.5
```

Keys: `steal_pct`, `cpu_psi_some_pct`, `cpu_busy_pct`, `cpu_hot_core_pct`, `memory_psi_some_pct`,
`memory_available_pct`, `memory_majfault_per_s`, `fsync_p99_ms`, `plp_evidence_p99_ms`,
`disk_util_pct`, `disk_queue`, `io_psi_full_pct`, `virtual_fast_flush_p50_us`, `net_util_pct`,
`net_drops_per_s`, `net_retransmits_per_s`, `softirq_concentration_pct`, `softirq_min_events`,
`crc32c_floor_mb_s`.

## Safety

- Read-only by default. `inventory` writes nothing.
- `run` writes only inside `--scratch` directories. A directory is **refused** (before any byte is
  written, for all stores) when it is not empty, is a symbolic link or a file, contains a NeroFS
  dataset (`metadata.redb`, `*.nerojrnl`), or sits in a directory that does. A missing directory is
  created (its parent must exist) and removed again.
- Every write, by the benchmarks, fio and the workload, is first reserved against `--max-bytes` per
  store; when it is used up the writers stop and the report says so.
- Everything written is removed at the end, and also when the run fails (`Drop`).
- No root is needed; anything that needs more is skipped with the reason.
- The advisor never runs `qm`, never edits system settings and never contacts the hypervisor.
- Reports contain no host name, user name, IP address, mount point, scratch path or serial number
  (`report::scrub_text`, same rules as `tools/bench/scrub.sh`), so they can be committed as
  evidence. The `--peer` address is never recorded.

## JSON report, schema 1

`report.json` is one object with `"schema": 1`; a reader must reject any other value. The full
layout is in the crate documentation (`cargo doc -p nerofs-advisor --open`, module `nerofs_advisor`);
in short:

```text
schema, tool{name,version}, generated_utc,
run{mode,label,duration_secs,interval_secs,stores,max_bytes,workload,thresholds_file},
verdict{rule,bottleneck,confidence,summary},
findings[ {rule,bottleneck,subject,summary,confidence,evidence[],recommendations[]} ],
facts{ cpu, memory, storage, network, platform, cpu_sample, pressure, disk_sample, memory_sample,
       network_sample, fsync, fio, checksum, iperf },        each {"ok": ...} or {"skipped": {"reason": ...}}
probes[ {probe,status,reason} ], thresholds[ {key,value,source,overridden} ], not_recommended[]
```

Findings are sorted by confidence, then rule priority; the verdict repeats the first one. New
optional fields may be added within schema 1; renaming or removing one needs schema 2.

## Limits (read before trusting a verdict)

- Thresholds are heuristics; the PSI doc, for example, gives no saturation value.
- From inside a VM the advisor cannot see the host: whether a virtual disk has an iothread is not
  detectable, and a fast flush on a virtual disk is only a hint that the host caches it. Prove
  durability with a power-cut test, not a benchmark.
- The fio and iperf3 JSON parsers follow the tools' documentation and are **UNVERIFIED** against
  real output: neither tool is installed on the lab VM. They return an error rather than guess.
- `disk.saturated` uses the device queue and utilisation together because `%util` alone is
  misleading on parallel devices (research §1.3, UNVERIFIED there).
- A run measures one workload on one machine. No gain in the report is a NeroFS measurement unless
  the report says so.

## Tests

`cargo test -p nerofs-advisor`: parser and probe tests on committed fixtures (`tests/fixtures/lab`,
real files from the lab VM, and `tests/fixtures/synthetic`, hand-written edge cases: aarch64
`cpuinfo`, a NIC with unknown speed, a device with no `queue/` directory, an empty tree); a firing,
a non-firing and a missing-fact test for every rule; the safety tests (refuses a non-empty scratch
directory, caps the bytes, cleans up); an end-to-end run on the real `/proc` and `/sys`.
