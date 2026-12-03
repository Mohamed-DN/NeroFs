# M1 evidence — Phase 1 exit criteria A1–A11

- Milestone: M1 Foundation (`docs/ROADMAP.md`), gate G6 (`docs/EXECUTION_PLAN.md` §3.6)
- Status of this document: **Draft** until the whole-phase review is closed and the owner has signed off.
- Every row links evidence that is committed in the repository or published by CI. A row marked
  pending is not counted.
- The whole-phase review record is `plan/phase-1/reports/reviews/phase-1-g6.md` (G6 item 2).
- "Exit candidate" means `72862fa`, where the lab G1 and the exit-commit reruns ran. The tree to be
  tagged differs from it only in documentation, `Cargo.lock` (pin-project-lite 0.2.19), `fuzz/Cargo.lock`
  two shell scripts (`scripts/check-headers.sh`, `tools/bench/io-backend.sh`) and one test-only file,
  the VFS SIGKILL harness (`crates/nerofs-vfs/src/vfs/tests/real.rs`, R-1.8-21); the GitHub CI run on
  the final main covers that difference (R-1.8-18). The scoped re-review of the work after the
  whole-phase review is `plan/phase-1/reports/reviews/phase-1-g6-rereview.md`.

| # | Criterion | Evidence | Status |
|---|---|---|---|
| A1 | Build and tests on Linux x86_64 and aarch64 in CI | `ci` workflow on the final main `38c71ab`: `test (x86_64)` and `test (aarch64)` green, both io_uring steps (`nerofs-storage` and the VFS real-file tests with `--features io-uring`) green on both architectures, every other job green (DCO skipped on push, R-1.8-11): https://github.com/Mohamed-DN/NeroFs/actions/runs/47010586460. Failures on the way, each fixed: `92b325b` (fmt), `4650d40` (stale `fuzz/Cargo.lock`), `aa86b3d` (shellcheck SC2209); ledger rows | ✅ |
| A2 | Zero clippy warnings with `-D warnings`; `cargo deny` passes | `ci` workflow `clippy` (default and, from WP-1.7b, `--all-features`) and `cargo-deny` (root and fuzz workspace) jobs; lab G1 rows in `plan/phase-1/LEDGER.md`. `cargo deny check advisories` stands in for `cargo audit` (R-1.8-9). G1 for the WP-1.7b tip is re-run at the exit commit | ✅ |
| A3 | 10 000 random sequences match the reference model | `plan/phase-1/reports/a3-property.md` (10 000 × 60 and 10 000 × 400 operations, zero divergence, lab VM at `0ec2a2e`; 10 000 × 60 rerun at the exit candidate `72862fa`). The first nightly run (`.github/workflows/nightly.yml`, 2026-12-03) passed its 100 000 sequences; it is not cited as evidence | ✅ |
| A4 | ≥ 10 000 crash points; every `local-durable` acknowledgement present; nothing partial | `plan/phase-1/reports/a4-crash.md` (131 200 crash points, kills and cuts, including 1 000 dm-flakey power cuts). io_uring: 300 kills and 200 cuts ran at `db9afbd`, before the sync change of `53ad400`; they are repeated at the exit commit and the numbers are added to `a4-crash.md` | ✅ (exit-commit repeat at `72862fa`: pool 1 000 kills + 200 cuts, io_uring 300 kills + 200 cuts, sim sweep 10 000 points, all green) |
| A5 | After an injected fsync error no later write succeeds; dataset read-only | Journal: `failed_fsync_is_sticky_and_acked_records_survive`, `concurrent_waiters_never_see_success_after_a_failed_fsync` (`crates/nerofs-journal/src/tests/failure.rs`); storage: `crates/nerofs-storage/src/tests/fsync.rs` (INV-2 suite, both backends), `crates/nerofs-storage/src/tests/hardening.rs` (shared latch); VFS: `journal_failure_with_a_waiting_sync_reports_read_only` (`crates/nerofs-vfs/src/vfs/tests/unit.rs`), `a_failed_write_truncate_or_unlink_fails_the_store` (`crates/nerofs-vfs/src/data_native.rs`) | ✅ |
| A6 | 24 h fuzzing of the journal and config decoders without a crash | `plan/phase-1/reports/a6-fuzz.md` — five targets × 24 h at `0ec2a2e` (9 885 001 094 executions, zero crashes) plus `journal_recover` and `storage_path` re-fuzzed 4 h 50 min at the exit candidate `72862fa` (R-1.8-14, zero crashes) | ✅ |
| A7 | Engine spike report; ADR-0004 accepted; engine passes conformance | `plan/phase-1/reports/metadata-engine-spike.md` (+ raw data); ADR-0004 Accepted, amended 2026-11-30 (redb 5, R-1.3-5; owner review pending); key-value conformance suite `crates/nerofs-metadata/src/conformance.rs`, run against the redb engine | ✅ amendment awaits the owner |
| A8 | Blocking pool vs io_uring benchmark on the lab VM, raw data; ADR-0003 confirmed or amended | `plan/phase-1/reports/bench-1.7b/` and ADR-0013 (Accepted 2026-12-03: the blocking pool stays the default, ADR-0003 confirmed; io_uring opt-in; it also records the `unsafe` decision, B-M1-27); 162 runs, 6 per point | ✅ |
| A9 | Fuzzed paths never escape the dataset root | `crates/nerofs-storage/src/tests/confinement.rs`, `race.rs`, `props.rs` (10 000 sequences, both resolvers); fuzz target `storage_path` (10 min in WP-1.4, 24 h in the A6 run) | ✅ |
| A10 | Docs updated; unsafe inventory lists every `unsafe` block | `docs/PROJECT_STATUS.md`, `README.md`, `CHANGELOG.md`, `tools/bench/README.md` (updated in step 1.8); `docs/SECURITY_ARCHITECTURE.md` §9 lists `uring.rs` (three blocks), the only module in `scripts/unsafe-allowlist.txt`, enforced by `scripts/check-unsafe.sh` in CI | ✅ |
| A11 | Time and randomness through `Clock`/`Rng`; versioned on-disk structures; checksum-algorithm id in journal records | `nerofs-core` seams with `disallowed-methods`/`disallowed-types` (`crates/nerofs-core/clippy.toml`, negative test in the lab gate); `FormatStamp` (`crates/nerofs-core/src/format.rs`); journal segment header with checksum algorithm id 1 = CRC32C (`crates/nerofs-journal/src/format.rs`; the id is per segment, not per record: R-1.2-2, owner review pending); schema `FormatRecord` (R-1.5); record codec v1 | ✅ interpretation awaits the owner |

## Open before G6

Done since the whole-phase review: the A6 report (`a6-fuzz.md`), the A8 benchmark and ADR-0013,
and the exit-commit reruns (G1 at `72862fa`, the 10 000-point simulated sweep, pool and io_uring
kill and power-cut samples; `a4-crash.md`), the scoped re-review (R-1.8-18) and a green CI run on
the final main (A1).

1. Owner sign-off in `docs/PROJECT_STATUS.md`, then the annotated tag `phase-1-exit` (owner decision).
2. Items flagged for the owner during Phase 1 (listed in `docs/PROJECT_STATUS.md` §4): the ADR-0004
   amendment (redb 5, R-1.3-5), R-1.5-17 (host tree in place), the A11 per-segment checksum
   interpretation (R-1.2-2), the deferrals of R-1.8-4 and R-1.8-8, the "Researching" vs "Proposed
   (research)" label conflict, ADR-0013 (the I/O backend default).
3. **The first nightly run (scheduled, 2026-12-03 01:05 UTC, at `65f4b98`) failed one harness**: the
   journal crash points, journal and metadata SIGKILL loops, the 100 000-point VFS crash sweep and the
   100 000-sequence property test passed; the VFS SIGKILL loop (1 000 kills) failed after 5 s: the
   harness's own bound on the parent's resident memory tripped at iteration 3 (1 051 MiB against
   1 024 MiB); it is not a lost acknowledgement. The same seed (`0x4d72e3980`) passes
   on the lab VM (40 kills on 8 vCPU, 150 kills each on 4 and 2 vCPU). The lab runs peaked at 992 MiB, so the bound was nearly reached everywhere (https://github.com/Mohamed-DN/NeroFs/actions/runs/47008639870).
   **Fixed in the harness** (R-1.8-21, `9b546b2`, `d7667a3`, review `reviews/vfs-sigkill-rss.md`, approved
   after one round): a planned write now keeps only its parameters, not its bytes, and the checks compare the same state as before without building second copies.
   1 000 kills with the nightly seed on the lab VM: peak (`VmHWM`) 534 MiB against the unchanged 1 024 MiB
   bound, pass in 1 797 s. Not yet confirmed on the 4-vCPU GitHub runner: the next nightly run is the check.
