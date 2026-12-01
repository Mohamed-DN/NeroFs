# WP-1.6 — Harnesses: property report, power-cut harness, nightly kill loops, 24 h fuzz

- Phase / step: 1.6 (`docs/EXECUTION_PLAN.md` §4) · Tags: `integrity`
- Gates: G1, G2 (Opus reviewer for the power-cut harness: integrity tag), G3, **G4**, G5
- Document status: **Accepted** 2026-12-01 by the controller (owner delegation R-P-1)
- Acceptance criteria served: A3, A4, A6 (`docs/ROADMAP.md`)
- Depends on: WP-1.5 (VFS, reference model, crash sweep, SIGKILL loop)

## Goal

Close the Phase 1 evidence for A3, A4 and A6 with harnesses that stay in the repository and keep
running: the property test and crash harnesses of WP-1.5 become the A3/A4 evidence, a power-cut
harness covers what a process kill cannot (lost page cache, separate disks), a scheduled CI
workflow runs the long harnesses every night, and every decoder gets a 24 h fuzz run.

## 1. What already exists (from WP-1.2 … WP-1.5)

| Harness | Location | Knobs |
|---|---|---|
| Journal crash points, journal SIGKILL loop | `nerofs-journal` tests | `NEROFS_CRASH_POINTS`, `NEROFS_KILL_ITERS`, `NEROFS_KILL_DIR` |
| Metadata replay SIGKILL loop | `nerofs-metadata/tests/crash_replay.rs` | `NEROFS_REPLAY_ITERS`, `NEROFS_REPLAY_DIR` |
| VFS property test vs reference model | `nerofs-vfs` `vfs::tests::prop` | `NEROFS_VFS_PROPTEST_CASES/OPS/SEED` |
| VFS simulated crash sweep | `nerofs-vfs` `vfs::tests::crash` | `NEROFS_VFS_CRASH_POINTS/SEED` |
| VFS SIGKILL loop on real files | `nerofs-vfs` `vfs::tests::real` | `NEROFS_VFS_KILL_ITERS/DIR/SEED/EPOCH/MAX_RSS_MIB` |

CI runs all of them with their small defaults on every push.

## 2. Work packages

| Sub-WP | Content | Owner |
|---|---|---|
| 1.6a | A3 report: 10 000 property sequences on the lab VM with a recorded seed; report in `plan/phase-1/reports/a3-property.md` | controller |
| 1.6b-P | Power-cut harness: the VFS SIGKILL loop gains a power-cut mode driven by dm-flakey, with journal, metadata and data on three separate block devices; script `tools/crash/power-cut.sh`; lab run | implementer (batch P) |
| 1.6b-N | Nightly CI workflow running the long harnesses with larger counts | implementer (batch N) |
| 1.6b-R | A4 report collecting the crash evidence of steps 1.2–1.6 in `plan/phase-1/reports/a4-crash.md` | controller |
| 1.6c | 24 h fuzz run of every decoder target on the lab VM; report in `plan/phase-1/reports/a6-fuzz.md` | controller |

## 3. Rulings (logged in `plan/DECISIONS.md` as R-1.6-n)

- **R-1.6-1 (A3 harness).** The WP-1.5 property test (own generator in `model/opgen.rs`, seeded
  `SeededRng`, no `proptest` crate) is the A3 harness. It compares names, sizes, contents and the
  directory structure (full state after every step). Why: it already meets A3's wording and
  shares the model with the crash harnesses; adding `proptest` would duplicate it. Cost if wrong:
  shrinking of failing cases is manual (seed + `NEROFS_VFS_PROPTEST_OPS`).
- **R-1.6-2 (A6 scope and budget).** 24 h wall-clock per target, all five decoder targets
  (`config_decode`, `journal_record`, `journal_recover`, `storage_path`, `vfs_record_decode`) in
  parallel on the lab VM, one core each, `-rss_limit_mb=768`, seeded from the existing corpora,
  at main `0ec2a2e`. A6 names the journal and config decoders; the other two run because they
  parse untrusted input too. Cost if wrong: none beyond lab CPU time.
- **R-1.6-3 (power-cut model).** A power cut is simulated with dm-flakey `drop_writes` on three
  devices (journal, metadata, data), each an ext4 file system on a loop file: the harness
  suspends all three devices (`--nolockfs`, so the file systems are not frozen and synced),
  loads `drop_writes` tables, resumes them, SIGKILLs the child, unmounts (the dirty page cache is
  dropped by the device), restores the normal tables and mounts again. After this, the file
  systems hold exactly what reached the devices before the cut. Why: it is the standard
  xfstests technique and needs no extra hardware; three devices test that durability does not
  depend on ordering across disks. Cost if wrong: a cut point between two device suspends is a
  state a real independent-cache power loss can also produce, so no false failures; missed
  states are those inside one device's write cache (covered in Phase 2 by dm-log-writes).
- **R-1.6-4 (power-cut invariant).** After a cut the recovered state must equal the model after
  a prefix of the issued operations that contains every operation acknowledged as
  `local-durable` before the cut; every check of the SIGKILL loop applies unchanged (journal end
  covers every durable acknowledgement, next inode id above every id handed out, no orphans,
  host files equal live files with the model's bytes). Operations acknowledged with a weaker
  durability class may be lost, but only as a suffix.
- **R-1.6-5 (power-cut evidence).** 1 000 cuts on the lab VM count as the 1.6b evidence (A4's
  10 000 crash points are already met by the step 1.2–1.5 runs; the cut cycle includes an
  unmount and a mount, so it is two orders of magnitude slower than a kill). The harness is
  root-only and never runs in GitHub CI.
- **R-1.6-6 (nightly CI).** A scheduled workflow (`.github/workflows/nightly.yml`, daily plus
  `workflow_dispatch`) runs, in release mode, the long harnesses with counts that fit a
  90-minute job on a GitHub-hosted runner; the counts are chosen from timings measured on the
  dev VM and written in the workflow. Failures keep the seed in the log. Cost if wrong: a
  nightly run that times out; the counts are then halved.

## 4. Batch P — power-cut harness (brief)

1. `vfs::tests::real`: the stores may live on three directories
   (`NEROFS_VFS_KILL_JOURNAL_DIR`, `NEROFS_VFS_KILL_META_DIR`, `NEROFS_VFS_KILL_DATA_DIR`; each
   falls back to `NEROFS_VFS_KILL_DIR`). With `NEROFS_VFS_CUT_CMD` and `NEROFS_VFS_RESTORE_CMD`
   set, each kill becomes: run the cut command, SIGKILL the child, run the restore command, then
   recover and check exactly as today (R-1.6-4). A non-zero exit of either command fails the
   test with its output. The child, the generator and the checks are shared with the kill mode.
2. `tools/crash/power-cut.sh` (root, Linux, shellcheck-clean, SPDX header): arguments: backing
   directory, iterations, optional seed. Creates three loop files (default 2 GiB each), dm-flakey
   devices in the "up" state, ext4 file systems, mounts, writes the cut and restore helpers,
   runs the prebuilt test binary (path given by `NEROFS_VFS_TEST_BIN`) with the environment
   above, and tears everything down on exit (trap), also after a failure. It refuses to run if
   the device names are already in use.
3. A short (≥ 20 cuts) run on the dev VM before review; the 1 000-cut lab run after review.
4. Documentation: module docs in `real.rs`, a usage section in `tools/crash/README.md`,
   `docs/TESTING_STRATEGY.md` crash-recovery row.

## 5. Batch N — nightly CI (brief)

1. `.github/workflows/nightly.yml`: `schedule` (one daily cron) and `workflow_dispatch`; one
   x86_64 job, `timeout-minutes: 120`, release profile, `--locked`; steps for the journal crash
   points and kill loop, the metadata replay loop, the VFS crash sweep (10 000 points), the VFS
   property test (10 000 sequences) and the VFS SIGKILL loop (count from timings); each step
   prints its seed. Same pinned actions and toolchain setup as `ci.yml`.
2. Timings of each step measured on the dev VM (2 cores pinned with `taskset` to approximate a
   hosted runner) and recorded in the batch report; counts set so the job ends in ≤ 90 minutes.
3. `docs/TESTING_STRATEGY.md`: the nightly row names the workflow.

## 6. Acceptance criteria

- A3: report with seed, count (≥ 10 000), operation mix, and zero divergence.
- A4: power-cut harness merged and reviewed; 1 000-cut lab run with zero failures; nightly
  workflow green on its first manual dispatch; A4 report links all crash evidence.
- A6: all five targets ran 24 h with no crash (or every crash fixed with a regression test).

## Batch N rulings

- **N-1 (counts).** Release mode on two pinned cores, per unit: journal crash points 0.65 s per
  10 000; VFS crash sweep 4.5 s per 10 000; VFS property test 7 s per 10 000 sequences; journal
  SIGKILL 0.039 s per kill; metadata replay 0.93 s per kill; VFS SIGKILL 1.76 s per kill. The
  three 10 000 targets cost seconds, so the nightly runs 100 000 of each (about 3 minutes in all)
  and puts the remaining time into the kill loops: 5 000 journal kills, 1 000 metadata kills,
  1 000 VFS kills. Test time is about 51 minutes; with an assumed 10-minute build the job ends in
  about 61 minutes, leaving 29 minutes (a 1.5x slowdown) before the 90-minute line. Why: cheap
  coverage should not stay at the floor. Cost if wrong: a timed-out night; halve the kill loops.
- **N-2 (seeds).** The VFS crash sweep, property test and SIGKILL loop take one base seed per
  day, `days since the epoch * 1 000 000`, printed in the log (or the `seed` dispatch input). The
  property test and sweep use base+0 … base+count-1, so counts below 1 000 000 never overlap
  between days. The journal crash points and the journal and metadata kill loops have no seed
  knob (fixed seeds in the harness), so they repeat the same schedule each night; only the
  timing of the kills varies. Cost if wrong: less novelty from those three; a seed knob is a
  small change in the harness if wanted.
- **N-3 (no SPDX header).** `ci.yml` carries none and `scripts/check-headers.sh` checks Rust
  files only; `nightly.yml` carries the repository's comment-form header anyway.
