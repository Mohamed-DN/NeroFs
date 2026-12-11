# Changelog

All notable changes to NeroFS are recorded here. Format: Keep a Changelog; versions follow SemVer.

## [Unreleased]

### Added
- 2026-11-29 — Phase 0 started: project folder, research reports (`research/raw/`), master
  specification, product vision, competitor matrix, DittoFS feature inventory, architecture and
  design documents, ADRs, roadmap and first milestone definition. No code yet.
- 2026-11-29 — License: AGPL-3.0-only (ADR-0009, `LICENSE`).
- 2026-11-29 — Owner review: ADRs 0002–0008 accepted; SMB default minimum dialect raised to 3.1.1;
  off-network access only through a Remote Access plugin disabled by default; plugin architecture
  and Remote Access plugin design (ADR-0010, ADR-0011, proposed).
- 2026-11-30 — Owner decisions D13–D18: DCO sign-off for contributions (no CLA); Apache-2.0 for
  client apps, client SDKs, plugin interface files and the plugin conformance kit; ADR-0010 (plugin
  model) and ADR-0011 (Remote Access plugin) accepted; enabling remote access needs one
  owner-role admin, with second-admin approval as an optional policy that is off by default.
- 2026-11-30 — Owner reconfirmed AGPL-3.0-only for the server after considering MIT/Apache-2.0.
- 2026-11-30 — NeroFS Plugin Exception 1.0 (`LICENSE-EXCEPTION.md`, ADR-0012): WebAssembly and
  out-of-process plugins that use only the published plugin interface may use any license.
- 2026-11-30 — Phase 0 closed; Phase 1 started. `docs/EXECUTION_PLAN.md`: work-package life cycle
  and gates G1–G6 (automated, review, checkpoint, non-waivable data integrity, security, phase
  exit) with step plans for Phases 1–7.
- 2026-11-30 — WP-1.0: Cargo workspace (9 crates, Rust 1.100.1 pinned, edition 2024), strict
  workspace lints, `nerofs-server --version/--help`, CI gate (fmt, clippy, tests on x86_64 and
  aarch64, cargo-deny, header/unsafe/crate-graph checks, gitleaks, link check, DCO), Dependabot,
  dev container, lab VM on the owner's Proxmox.
- 2026-11-30 — WP-1.1 (`nerofs-core`):
  - Identifiers: `InodeId`, `Generation`, `DatasetId`, `Lsn`.
  - Error model.
  - Format stamps that refuse newer formats and unknown incompatible features.
  - Injectable `Clock`/`Rng` seams. Clippy forbids direct clock, filesystem and environment access in the core.
  - Durability classes.
  - Strict `nerofs.toml` decoder: unknown keys rejected, newer schema refused, line and column in errors. It has a fuzz target, and CI runs a 60 s smoke test of it.
  - Metrics registry in OpenMetrics format.
  - New commands: `nerofs-server check --config <path>` and `nerofs-server --config <path>`, which sets up logging and still refuses to start because no service exists yet.
  - `docs/CONFIGURATION.md`.
  - The Prometheus HTTP endpoint moved to step 3.0, after the network gate (ADR-0008).
- 2026-11-30 — WP-1.2 (`nerofs-journal`), the per-dataset write-ahead log:
  - On-disk format version 1: segment header with format stamp, dataset id and checksum-algorithm id; records with CRC32C and bounded lengths.
  - Append with `volatile` or `local-durable`; stronger classes are refused until they exist.
  - Group commit: concurrent writers share one fsync per batch.
  - Sticky failure: after any failed write or fsync, every later call fails until the journal is reopened.
  - Crash recovery: torn tail cut in the last segment only, damage elsewhere refused, a log ending before a known-durable LSN refused before anything is changed, kept bytes rewritten and fsynced.
  - Streaming replay and checkpoint retirement.
  - Gate G4: simulated power-loss and process-kill crashes with faults, and a real SIGKILL loop on an ext4 disk. Gate G5: fuzz targets for the record decoder and for recovery.
  - `plan/DECISIONS.md` records every controller decision.
- 2026-11-30 — WP-1.3 (`nerofs-metadata`):
  - Metadata engine contract: transactional ordered key-value store with an applied journal LSN; lazy and checkpoint commits; write-ahead rule (only durable journal records are applied).
  - `BatchEngine`: one implementation of the single-writer, overlay and atomic-commit rules for every engine, with a compare-and-set on the applied LSN.
  - Conformance suite (14 checks plus clean-reopen persistence) and an in-memory reference engine with a crash model.
  - Spike: redb, SQLite, RocksDB and fjall measured on the lab VM (raw data in `plan/phase-1/reports/`); **redb 5 chosen** (ADR-0004 amendment).
  - Production engine on redb 5 with its own format stamp and bounded cache; crash-replay test with the journal under SIGKILL.
- 2026-11-30 — CI: `actions/checkout` 7.0.1 and `gitleaks-action` 3.0.0 (Dependabot PRs #1 and #2, reviewed).
- 2026-11-30 — WP-1.7a benchmark harness skeleton (`tools/bench/`): `fio` scenarios for sequential,
  random and fsync-bound I/O, an `mdtest` slot, environment capture, a scrub that keeps host
  identifiers out of results, a summary tool, and a dev-VM smoke run (not publishable).
- 2026-11-30 — WP-1.4 (`nerofs-storage`): `IoBackend` with completion handles and a bounded blocking
  pool; the confined native plane (`openat2` beneath the dataset root, verified-walk fallback, no
  symlink ever followed, descriptor-only `setattr`, set-id modes refused); one failure latch per
  plane and a per-file sync barrier; explicit errno table; fuzz target `storage_path`.
- 2026-11-30 — Metadata engine: fail-stop after any redb error, damaged-file panic caught at open,
  optional integrity check on open (review of WP-1.3c).
- 2026-12-01 — WP-1.5 (`nerofs-vfs`): the VFS core for one dataset — create, mkdir, lookup, getattr,
  setattr, read, write, unlink, rmdir, rename, readdir, sync — over the journal, the redb metadata
  engine and the confined storage plane; write-ahead applier with an overlay for logged but
  unapplied records, checkpoints, two-cursor crash recovery, inode ids never reused; schema v1 and
  journal record v1 with strict decoders (fuzz target `vfs_record_decode`); `NativeData` and
  `SimData`; an independent reference model with property, crash-sweep and SIGKILL tests.
- 2026-12-02 — WP-1.6 (harnesses): power-cut harness (`tools/crash/power-cut.sh`): the VFS
  SIGKILL loop in a mode where each kill is a dm-flakey power cut on three separate ext4 devices
  (journal, metadata, data), with the page cache lost; 1 000 cuts on the lab VM without a lost
  acknowledgement. Nightly CI workflow (`.github/workflows/nightly.yml`) running the long crash
  and property harnesses. Reports for A3 (property test vs model) and A4 (crash evidence) in
  `plan/phase-1/reports/`.
- 2026-12-02 — WP-1.6 (evidence): property test against the reference model (A3, 10 000 sequences ×
  60 and × 400 operations, zero divergence) and the 24 h fuzz run of the five decoder targets
  (A6, started at `0ec2a2e`; report in `plan/phase-1/reports/a6-fuzz.md`: 9 885 001 094 executions, zero crashes); the nightly workflow has not run yet.
- 2026-12-02 — WP-1.7b (`nerofs-storage`, `tools/bench/`): opt-in io_uring `IoBackend`
  (`UringBackend`, cargo feature `io-uring`, Linux only, off by default) with the contract of the
  blocking pool (ordering, sticky sync failure, back-pressure, drain on drop); the first `unsafe`
  code, three blocks in `uring.rs`, the only module in `scripts/unsafe-allowlist.txt` and listed in
  `docs/SECURITY_ARCHITECTURE.md` §9; threat TM-SC-08. The backend test suite runs on both backends,
  plus 15 io_uring-specific tests; CI runs the storage suite and the VFS real-file tests on io_uring
  without a skip. Benchmark program `io_backend_bench` and runner `tools/bench/io-backend.sh`
  (pool with 4 and 16 threads against io_uring).
- 2026-12-02 — Phase 1 exit review (G6), documentation and tooling: `plan/phase-1/reports/m1-evidence.md`
  (evidence per exit criterion); `cargo deny check advisories` stands in for `cargo audit` and the
  SBOM moves to the first release (R-1.8-9); licence headers on scripts and workflows, checked by
  `scripts/check-headers.sh`; `tools/bench/run.sh` no longer records the device name and
  `scrub.sh` catches dash-doubled volume names; the owner's direct commits are exempt from the DCO
  check (R-1.8-11); corrected claims about redb's recovery and point reads in the spike report and
  ADR-0004; Phase 2/3 backlog items B-P2-01…11 and B-P3-01…02.
- 2026-12-02 — Phase 1 exit review (G6), code: journal recovery logs every truncation (R-1.8-4);
  replay checks each segment header against what recovery validated, and a panic in a journal
  closure or in the leader's fsync fails the journal for every waiter (R-1.8-7); file syncs are
  issued once through rustix, with no retry on `EINTR` (R-1.8-5); the native data plane probes the
  file system's maximum file size and the VFS refuses writes past it (VF-1, R-1.8-6); exit-commit
  evidence reruns at `72862fa` (A3, A4).
- 2026-12-03 — WP-PA1 (`nerofs-advisor`): a bottleneck advisor tool. It probes a Linux machine
  (CPU, memory, disks, network, hypervisor signs), benchmarks fsync latency and CRC32C, samples
  the machine under a workload, names the limiting resource and recommends changes cheapest first
  (configuration, NeroFS feature, VM resize, hardware, host migration). JSON (schema 1) and
  Markdown reports are scrubbed of host identifiers. It writes only inside scratch directories it
  checked and removes, never runs hypervisor commands, and depends on `nerofs-core` only.
  `plan/perf/WP-PA1.md` records the decisions.
- 2026-12-03 — WP-PA1 G2 fix round 1 (`nerofs-advisor`, R-PA1-17..24): `disk.saturated` also needs
  read or write latency (a busy device that answers fast is no longer a finding); a hot CPU with idle
  vCPUs no longer recommends more vCPUs; the PLP purchase is advised only when the fsync p99 crossed
  its threshold and High confidence needs two latency signals; fio is opt-in (`--fio quick|full`) and
  limited to a quarter of `--max-bytes`; the scrubber replaces whole words in values only, never JSON
  keys, and checks its output; relative scratch paths are made absolute before the dataset check;
  debug builds skip the CRC32C benchmark; the report carries the per-CPU user/system split and the
  time the byte cap was reached; real fio and iperf3 output is committed as parser fixtures.
- 2026-12-03 — A6 and A8 closed: 24 h fuzz report (`plan/phase-1/reports/a6-fuzz.md`, five targets,
  zero crashes, two targets re-fuzzed at the exit candidate, R-1.8-14); pool-vs-io_uring benchmark on
  the lab VM (`plan/phase-1/reports/bench-1.7b/`, 162 runs) and ADR-0013: io_uring did not meet the
  ≥ 15 % rule, the blocking pool stays the default and ADR-0003 is confirmed; pool size tuning moves
  to step 2.6 (B-P2-14).
- 2026-12-11 — WP-PA1 (`nerofs-advisor`, R-PA1-28, R-PA1-29): `disk.journal_fsync` now evaluates
  both commit-path stores (`journal` and `metadata`, keeping `data` in evidence as context only)
  and emits the separate-device advice only when the journal actually shares a disk with another
  store.
