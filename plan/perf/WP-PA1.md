# WP-PA1 — the bottleneck advisor (`nerofs-advisor`)

- Status: Implemented (tool), 2026-12-03
- Requirements: `plan/perf/PERF-ADVISOR.md`. Evidence: `research/perf/2026-12-03-speedups.md`.
- Crate: `crates/nerofs-advisor`; usage and JSON schema in its `README.md`.

## Rulings

- **R-PA1-1 Dependencies.** The crate depends on `nerofs-core` only inside the workspace
  (`scripts/check-crate-graph.sh`). External: `serde`, `serde_json`, `toml`, `rustix` (fs only, for
  `fdatasync` and `statvfs`), and `crc32c` at the version the workspace already uses. No CLI crate
  exists in the workspace, so arguments are parsed by hand, as `nerofs-server` does.
- **R-PA1-2 Scratch naming.** `--scratch [NAME=]DIR`. A directory without a name is called
  `scratch`. The journal rules apply to the store named `journal` or `scratch`.
- **R-PA1-3 Probe design.** A `Probe` returns a typed `FactSet` or `Skipped(reason)`. Stages run in
  order: inventory, benchmarks on the idle machine, the sampling window with the workload, sample
  probes computed from the recorded series. A rule never fires on a skipped fact.
- **R-PA1-4 PSI.** Pressure rules use the mean of the `avg10` readings over the window, not one
  reading.
- **R-PA1-5 cpu.saturated, second arm.** Besides "user+system >= 85 % of all vCPUs", the rule fires
  when one CPU is at or above `cpu_hot_core_pct` (95) and PSI cpu some is above its threshold. This
  deviates from the literal brief: a workload pinned to one vCPU never reaches 85 % of eight.
- **R-PA1-6 journal_fsync without PLP evidence.** Defined as a volatile write cache together with
  fsync p99 >= `plp_evidence_p99_ms` (0.5 ms). Low confidence, and the recommendation asks for a
  measurement, not a purchase.
- **R-PA1-7 disk.virtual_settings.** Limited to what a guest can see: a virtual disk with a volatile
  cache and an fsync p50 below `virtual_fast_flush_p50_us`. An iothread is not detectable from
  inside the VM and the report says so.
- **R-PA1-8 `none`.** The engine adds the "not resource bound" finding only when the CPU was
  sampled and no rule fired.
- **R-PA1-9 Scrubbing.** Reports contain no mount point, scratch path, host, user, `/home/x` path or
  IPv4 address, and the `--peer` address is not recorded. A user name that is part of the word
  `nerofs-advisor` (the lab user is `nerofs`) is not replaced.
- **R-PA1-10 External tools.** fio and iperf3 are optional and detected at run time. Neither is
  installed on the lab VM, so their JSON parsers are **UNVERIFIED** against real output and return
  an error rather than guess. fio runs `direct=1`, `psync`, and reserves its bytes up front.
- **R-PA1-11 Built-in workloads.** `journal-mixed` (4 KiB append + `fdatasync`, one at a time, plus
  random 4 KiB reads and writes that reach the device) and `cached-mixed` (same with the page cache
  kept). Both are bounded by `--max-bytes`. `external` only samples.
- **R-PA1-12 Scratch safety.** A directory is refused when non-empty, a symlink, a file, a NeroFS
  dataset (`metadata.redb`, `*.nerojrnl`) or beside one (its parent). A missing directory is
  created only if its parent exists. All writes are reserved against a shared byte budget. Cleanup
  runs explicitly and in `Drop`. All stores are checked before any is touched.
- **R-PA1-13 Architecture doc.** `docs/ARCHITECTURE.md` section 6 gained a `nerofs-advisor` row,
  because the crate-graph script requires an ARCHITECTURE change for a new edge. Not in the brief.
- **R-PA1-14 Fixtures.** `tests/fixtures/lab` holds real, scrubbed lab-VM captures;
  `tests/fixtures/synthetic` holds hand-written edge cases. Directories whose names contain a colon
  are stored with `%3A` (Windows cannot create them); the test helper decodes it.
- **R-PA1-15 Release builds only for evidence.** A debug build measures CRC32C near 790 MB/s, below
  the 1000 MB/s floor, so `cpu.no_simd` fires. Committed evidence runs use `--release`.
- **R-PA1-16 JSON floats.** `serde_json` is built with `float_roundtrip` so a saved report reads
  back exactly equal.

### G2 fix-round rulings (controller, 2026-12-03; review record `reports/reviews/pa1-g2.md`)

- **R-PA1-17 `disk.saturated` needs latency (I1, M2).** Utilisation and queue size alone measure
  the load generator's concurrency, not a backlog (research §1.3, §7.4). The rule fires on a store
  only when util ≥ 90 %, queue ≥ 4 **and** r_await or w_await ≥ `disk_await_ms` (heuristic default
  5 ms; `disk_await_rotational_ms` 20 ms for rotational devices). A device that is busy but answers
  under the await threshold produces no finding; the `none` verdict notes it. The PSI-only arm is
  Low confidence and names no store unless that device's own util and await are in the evidence.
  PERF-ADVISOR §4 is amended to match. Cost if wrong: a real backlog on a very fast device is
  missed until await rises, which it does as the queue grows.
- **R-PA1-18 Hot-core arm (I3).** When one CPU is saturated while the others are not, the advice is
  to remove the confinement (affinity, cpuset, cgroup quota) or parallelise the hot stage (T0/T1).
  Adding vCPUs is recommended only on the all-vCPUs arm.
- **R-PA1-19 Journal flush (I4, M1, M6, M8).** The T3 purchase (PLP NVMe) is recommended only when
  the measured fsync p99 crosses the threshold. The volatile-cache arms recommend a measurement
  (repeat `bench.fsync` with more iterations; a power-cut test per research §8). High confidence
  needs two latency signals (fsync p99 and the journal device's w_await under load); a volatile
  cache is a precondition, not a second signal. On a virtualised platform the "flush ignored" floor
  rises from p50 < 20 µs to p50 < 100 µs (UNVERIFIED heuristic, labelled), and a flush between that
  floor and p99 0.5 ms gives a Low-confidence "confirm the host cache mode" finding. The §2.1 source
  label is corrected.
- **R-PA1-20 fio is opt-in (I5, N4).** fio runs only with `--fio quick|full`. It may reserve at
  most a quarter of `--max-bytes`; the split is a pure, tested function. Results already gathered
  for one store are kept when a later store is refused.
- **R-PA1-21 Evidence on the store disks (I2, M7).** A third evidence run uses scratch
  directories two levels below each `/srv/nerofs/{journal,metadata,data}` mount, so per-store
  attribution has real evidence. It runs only on a quiet lab (outside the nightly bench window, no
  other build or test running, checked and recorded). The report records when the byte cap was
  reached and the per-CPU user/system split. The reports README says why the first two runs used
  the root disk and that their "separate device" advice is an artifact of that layout.
- **R-PA1-22 Scrubber (M3).** Scrubbing replaces whole words in values only, never JSON keys; the
  exemption covers the exact word `nerofs` only; the output is checked again after scrubbing, and
  the README claims only what the code does.
- **R-PA1-23 Smaller fixes.** Relative scratch paths are made absolute before the dataset check
  (M4); a debug build skips `bench.checksum` with the reason (M5, replaces the R-PA1-15 workaround);
  real `fio` and `iperf3 -J` outputs captured on the lab are committed as fixtures (M9);
  `network.saturated` says that receive drops may not be congestion (M10); the io_uring advice needs
  the platform fact (N1); `Rule::evaluate` returns recommendations already in tier order (N2); the
  per-CPU pairing uses CPU ids (N3); the README scratch example sits two levels down (N5).
- **R-PA1-25 Lab quiet check.** "Quiet" means load1 below 1.0 for the whole check, whatever the
  process name (fuzz binaries are not named cargo or nerofs), outside the nightly bench window and
  with no `~/BENCH-RUNNING`. The controller schedules the run after other lanes release the lab.
- **R-PA1-26 Re-review round 1 (Approved).** The minor follow-ups are fixed before merge: every
  rule returns its recommendations in tier order, with a test over all rules (R1-M1); the PSI-only
  arm of `disk.saturated` recommends a measurement only, no purchase and no store change (R1-M2);
  the not-slow fsync finding gets its own kind; the scrubber works on unescaped values. A data-only
  store holds no dataset marker file, so a scratch directory inside a running data store is not
  detected (rest of M4): accepted as a residual risk, stated in the crate README.
- **R-PA1-27 Store-disk evidence (R-PA1-21 done).** Run `20261203T161215Z-lab-store-disks` on
  the three dedicated lab disks: flush p99 journal 2.46 ms, metadata 3.0 ms, data 2.5 ms, p50
  about 1.5 ms each, volatile write cache; `disk.journal_fsync` Medium (w_await under load 0.34 ms),
  `disk.saturated` Low with no store named (busy but fast; measurement only). Not a NeroFS
  measurement.
- **R-PA1-28 Layout-aware advice.** "Give the journal its own device" is recommended only when the
  journal shares a device with another store; with one device per store it is left out.
- **R-PA1-29 Metadata flush too.** The flush rule evaluates the journal and the metadata stores
  (both are on the commit path, research §2.1, §2.3) and names every store that crosses; the data
  store's flush figures stay in the evidence only.
- **R-PA1-24 Architecture doc accepted (N6).** The R-PA1-13 row in `docs/ARCHITECTURE.md` §6 is
  accepted by the controller: it records an existing edge and changes no rule.

## Limits

Only the lab VM has been measured. Thresholds are heuristics with a printed source label. No
number in a report is a NeroFS measurement unless the report says so.
