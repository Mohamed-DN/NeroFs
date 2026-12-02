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
