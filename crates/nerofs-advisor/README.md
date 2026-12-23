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
cargo build --release -p nerofs-advisor     # a debug build skips the CRC32C benchmark (it would measure the build, not the CPU)
```

Linux only (it reads `/proc` and `/sys` with std and uses `fdatasync` and `statvfs` through
`rustix`). No root is needed. fio and iperf3 are optional and detected at run time.

## Use

```sh
# What the machine is. Read-only: nothing is written, nothing is sampled, no verdict.
nerofs-advisor inventory [--store journal=/path/on/the/journal/disk] [--json] [--out DIR]

# Probe, benchmark, sample under load, decide, recommend.
nerofs-advisor run \
    --scratch journal=/mnt/journal/advisor-scratch/run \
    --scratch metadata=/mnt/meta/advisor-scratch/run \
    --scratch data=/mnt/data/advisor-scratch/run \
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
| `--fio MODE` | `off` (default), `quick` or `full`: run fio on every store. fio may reserve at most a quarter of `--max-bytes`, so the built-in workload keeps the rest. |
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
| `cpu.saturated` | PSI cpu some avg10 >= 20 % and (user+system >= 85 % of vCPUs, or a CPU at >= 95 %). With one hot CPU the advice is to remove the confinement, never more vCPUs | CPU |
| `memory.pressure` | PSI memory some avg10 >= 10 %, or major faults rising with available memory < 10 % | memory |
| `disk.journal_fsync` | fsync p99 on the journal or metadata store >= 2 ms (High with the device's write latency under load also >= 5 ms; the PLP purchase is advised only on this arm; data store figures are context only), or a volatile write cache and p99 >= 0.5 ms (Low; asks for a measurement). Separate-device advice appears only when the journal shares a disk with another store | commit-path latency |
| `disk.saturated` | utilisation >= 90 %, queue >= 4 **and** read or write await >= 5 ms (20 ms rotational) on a store; or PSI io full >= 10 % alone (Low, names no store). A busy device that answers fast is not saturated | a disk, by store |
| `disk.virtual_settings` | virtualised, virtual disk with a volatile cache, fsync p50 below 100 us; or p50 above that with p99 below 0.5 ms (Low: confirm the host cache mode) | hypervisor I/O path |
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
`disk_util_pct`, `disk_queue`, `disk_await_ms`, `disk_await_rotational_ms`, `io_psi_full_pct`, `virtual_fast_flush_p50_us`, `net_util_pct`,
`net_drops_per_s`, `net_retransmits_per_s`, `softirq_concentration_pct`, `softirq_min_events`,
`crc32c_floor_mb_s`.

## Safety

- Read-only by default. `inventory` writes nothing.
- `run` writes only inside `--scratch` directories. A directory is **refused** (before any byte is
  written, for all stores) when it is not empty (so also when it has a dataset anywhere below it),
  is a symbolic link or a file, or is in a NeroFS dataset at any depth. A dataset is known by the
  files of its journal, metadata and data directories (`*.nerojrnl`, `metadata.redb`, `dataset-id`,
  `data-dir-marked`, `nfs-handle-keys`, `.nerofs-dataset`), by the key stores of an encrypted one
  (`keystore.nfks`, `weks.sealed`), and by the shard directories of an older data directory. The check follows
  links in the path. It cannot see a dataset that has never been started or whose disk is not
  mounted, so keep scratch directories outside the stores' own trees anyway (for example
  `advisor-scratch/run` next to the data directory, as in the example above).
- Inside that directory the advisor makes one of its own, with a random name and mode 0700, and
  works only there. Two stores need two directories. A missing `--scratch` directory is created (its
  parent must exist) and removed again.
- Every write, by the benchmarks, fio and the workload, is first reserved against `--max-bytes` per
  store; when it is used up the writers stop and the report says so.
- Everything the advisor made is removed at the end, and also when the run fails (`Drop`): the files
  it knows by name and inode, then its empty directories. It deletes nothing else, follows no link,
  and never deletes a directory with something in it. If somebody else put a file there, the file stays
  and the run ends with a warning. A run that is killed leaves its `nerofs-advisor-...` directory behind.
- No root is needed; anything that needs more is skipped with the reason.
- The advisor never runs `qm`, never edits system settings and never contacts the hypervisor.
- The advisor never reads serial numbers, MAC addresses or mount points and writes no scratch path.
  The host name and user name (whole words), `/home/<name>` paths and IPv4 addresses are replaced in
  string values only, never in JSON keys, and the output is checked again: a leftover refuses to
  write it (`report::scrub_json`, `scrub_leftovers`; the name `nerofs` itself is public and kept).
  Reports can then be committed as evidence. The `--peer` address is never recorded.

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
- The fio and iperf3 JSON parsers are tested on real output captured on the lab VM (fio 3.39,
  Debian iperf3; `tests/fixtures/tools`). Other versions are not checked; the parsers return an
  error rather than guess.
- `disk.saturated` needs utilisation, queue size and await together: `%util` alone is misleading
  on parallel and virtual devices, and a busy queue of a fast device is the generator's own
  concurrency (research §1.3, §7.4; R-PA1-17).
- A run measures one workload on one machine. No gain in the report is a NeroFS measurement unless
  the report says so.

## Tests

`cargo test -p nerofs-advisor`: parser and probe tests on committed fixtures (`tests/fixtures/lab`,
real files from the lab VM, and `tests/fixtures/synthetic`, hand-written edge cases: aarch64
`cpuinfo`, a NIC with unknown speed, a device with no `queue/` directory, an empty tree); a firing,
a non-firing and a missing-fact test for every rule; the safety tests (refuses a non-empty scratch
directory and one in a dataset, caps the bytes, removes its own files and no others); an end-to-end run on the real `/proc` and `/sys`.
