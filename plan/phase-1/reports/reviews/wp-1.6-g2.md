# WP-1.6 G2 review records

## Batch N (nightly workflow) — Sonnet reviewer, round 1


Spec compliance: PASS (all R-1.6-6 and section 5 items met; one comment/ruling inconsistency below)
Quality: approved (no Critical, no Important; Minor items only)

## Verified
- Triggers: only `schedule` (daily cron) and `workflow_dispatch`; no push or pull_request. `permissions: contents: read`. Release mode, `--locked` on every cargo call, `timeout-minutes: 120`, `runs-on: ubuntu-24.04`.
- Pinned checkout SHA `3d3c42e5...` and `rustup toolchain install` are identical to ci.yml (rust-toolchain.toml 1.100.1 is honored).
- Every filter matches a real test and the env var is the one the harness reads:
  - `crash_points_never_lose_acknowledged_records` (nerofs-journal src/tests/crash.rs:176) reads NEROFS_CRASH_POINTS.
  - `sigkill_never_loses_acknowledged_records` (journal src/tests/kill.rs:57, cfg(unix)) reads NEROFS_KILL_ITERS.
  - `--test crash_replay sigkill_then_replay` matches `sigkill_then_replay_rebuilds_the_exact_state` (metadata tests/crash_replay.rs:140), NEROFS_REPLAY_ITERS.
  - `crash_random_workload` (vfs tests/crash.rs:798) reads NEROFS_VFS_CRASH_POINTS and NEROFS_VFS_CRASH_SEED.
  - `vfs_agrees_with_the_model` (prop.rs:84) reads NEROFS_VFS_PROPTEST_CASES and NEROFS_VFS_PROPTEST_SEED.
  - `sigkill_then_recover` matches `sigkill_then_recover_keeps_every_acknowledged_operation` (real.rs:553), NEROFS_VFS_KILL_ITERS and NEROFS_VFS_KILL_SEED. The child test `kill_child` does not match the filter, so nothing is double-run. Each of these tests has exactly one function; none is `#[ignore]`.
- Seeds: the harness uses base+p for p in 0..count, so a day stride of 1 000 000 is non-overlapping for 100 000 counts. The kill-loop seed is a xorshift state, fine for 2e10-sized values. The seed is echoed before every seeded step and the tests print their own seed in failure context.
- Timing arithmetic: 5000x0.039 s = 3.3 min, 1000x0.93 s = 15.5 min, 1000x1.76 s = 29 min, plus about 3 min for the three 100 000 sweeps = about 51 min. With a 10 min build this leaves about 29 min before the 90 min line. Consistent with the report.
- No IPs, host names, user names or local paths in the diff. English only. SPDX header present (check-headers.sh is Rust-only, so not required; N-3 is right). No forbidden files edited (DECISIONS, LEDGER, CHANGELOG, PROJECT_STATUS, README untouched). TESTING_STRATEGY row updated as section 5.3 requires.

## Findings

### Critical
none

### Important
none

### Minor
1. `.github/workflows/nightly.yml:24` The header table says journal crash points cost "~6.5 s per 10 000 points", but the measurement and ruling N-1 say 0.65 s per 10 000 (report: 0.66 s). Failure scenario: a later maintainer who tunes counts from the table over-estimates this step 10x. Fix: change to "~0.65 s per 10 000 points".
2. `.github/workflows/nightly.yml:41-44, 74-79` The dispatch `seed` input is not validated. `env_count` silently falls back to the default seed when the value does not parse (crates/nerofs-vfs/src/vfs/tests/mod.rs:292-297). Failure scenario: someone dispatches with `0xdead` or `-5`; the log prints "base seed: 0xdead" but the harnesses run with their built-in default seeds, so a "reproduction" run reproduces nothing. Fix: after the `-n` branch add `case "$INPUT_SEED" in ''|*[!0-9]*) echo "seed must be decimal"; exit 1;; esac`.
3. `.github/workflows/nightly.yml:82-112` Steps run in sequence with no `if: !cancelled()` or `continue-on-error`. Failure scenario: the 3.3 min journal step fails, so the property, sweep and 29 min kill loop never run that night, and the next night repeats the same fixed-seed failure and hides later harness regressions. Fix (optional): `if: ${{ !cancelled() }}` on steps after the first (the job still ends red), or split into jobs. Acceptable as is for a first version.
4. `.github/workflows/nightly.yml:65-66` The pre-build uses `-p journal -p metadata -p vfs` together, while each run step uses a single `-p`. With resolver 3 the feature sets can differ per invocation (journal's own `test-util` feature is enabled only through vfs's dev-dependency), so a crate may be rebuilt silently inside a "test" step. Failure scenario: extra build minutes land inside step timings; low impact against the 29 min headroom. Fix: run the pre-build step once per `-p` or accept it. Not verifiable without a build.
5. `.github/workflows/nightly.yml` (no cache, no artifact upload) The report notes it; the seed is in the log, which meets R-1.6-6. Not required.
6. The schedule also fires on forks if the workflow is copied; add `if: github.repository == '<owner>/NeroFS'` only if forks are a concern. Not required.

## Cannot verify from diff
- Real hosted-runner wall time (the taskset approximation on a dev VM is the only evidence). The A4 criterion "green on its first manual dispatch" is the true check. The VFS kill loop was measured at 200 kills (below the 250-kill dataset epoch), so the dataset-reset path and the 1024 MiB RSS bound (peak 947 MiB seen at 30 kills) are not exercised at the nightly's 1 000 kills; a failure there would show as "the parent holds N MiB, above the bound" on the first dispatch. Worth watching on the first dispatch.
- Workflow YAML was not run here (actionlint and the YAML parse are claimed in the report only).
- Journal crash points, journal kill loop and metadata replay loop have fixed seeds (disclosed in N-2), so they add no new coverage per night beyond kill timing.

### Controller disposition

Minors 1–3 fixed in the follow-up commit (timing note, decimal seed check, `if: ${{ !cancelled() }}` on later steps; actionlint clean). Minors 4–6 accepted as is (pre-build feature sets, no artifacts, fork schedule). Cannot-verify items: the first scheduled run on GitHub is the check (R-1.6-6).
