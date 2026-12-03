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

## Limits

Only the lab VM has been measured. Thresholds are heuristics with a printed source label. No
number in a report is a NeroFS measurement unless the report says so.
