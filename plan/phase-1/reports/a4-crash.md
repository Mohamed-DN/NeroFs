# A4 — crash evidence for Phase 1

- Acceptance criterion: A4 (`docs/ROADMAP.md`): ≥ 10 000 randomized crash points (process kill
  during writes, renames, checkpoints); after recovery every operation acknowledged as
  `local-durable` is present, no partially applied operation is visible.
- Gate: G4 of steps 1.2, 1.3, 1.5 and 1.6 (`docs/EXECUTION_PLAN.md` §3.4).
- Result: **zero lost acknowledgements and zero partially applied operations** in every run below.
- Sources: `plan/phase-1/LEDGER.md` (one row per run), the harness module docs, and the review
  records under `plan/phase-1/reports/reviews/`.

## What every harness checks

After each crash the system is recovered exactly as the server does it, and compared with a
reference: the journal end covers every `local-durable` acknowledgement; the recovered state
equals the reference after a prefix of the issued operations (so no operation is partially
applied, and weaker durability classes are lost only as a suffix); for the VFS also: no inode id
is handed out twice, the metadata engine holds no orphan inode or entry, and the host data files
are exactly the live files with the model's bytes.

## Runs

| Layer | Harness | Crash model | Count | Where | Result |
|---|---|---|---|---|---|
| Journal (1.2) | `nerofs-journal` simulated crash points | power loss with out-of-order and torn pages, process kill, kill followed by power loss, faults during workload and recovery | 100 000 points (35 260 lost an unsynced tail) | lab VM | ✅ 0 lost acknowledgements, 0 non-prefix logs |
| Journal (1.2) | `nerofs-journal` SIGKILL loop | process kill on ext4 | 10 000 kills, 237 298 acknowledged records | lab VM, journal disk | ✅ all present with identical bytes |
| Metadata (1.3) | `nerofs-metadata/tests/crash_replay.rs` | process kill of a writer applying the journal to redb | 200 kills | lab VM, metadata disk | ✅ exact model state after each |
| VFS (1.5) | `vfs::tests::crash` simulated sweep | crash at a random I/O of the simulated journal, engine and data plane | 10 000 points | dev VM | ✅ |
| VFS (1.5) | `vfs::tests::real` SIGKILL loop | process kill of the full stack (redb, `FsDir`, `NativeData`) | 10 000 kills, 11 869 055 operations, 302 744 checkpoints, 613 776 segment retirements | lab VM, ext4 data disk (R-1.5-25) | ✅ |
| VFS (1.6b) | `tools/crash/power-cut.sh` (dm-flakey) | power cut: page cache lost, three separate ext4 devices (journal, metadata, data), cut inside in-flight syncs, six device orders | **1 000 cuts**, 1 052 883 operations, 26 691 checkpoints, 53 652 segment retirements | lab VM, loop-backed ext4 on dm-flakey | ✅ |
| All (1.6b) | `.github/workflows/nightly.yml` | the simulated and kill harnesses above, daily | 100 000 + 100 000 points, 5 000 + 1 000 + 1 000 kills per night (configured, not run) | GitHub-hosted runner | **has not run**: the first scheduled run did not start (ledger, 2026-12-02); not evidence for A4 |

Crash points across the table: 100 000 + 10 000 + 200 + 10 000 + 10 000 + 1 000 = 131 200,
above the 10 000 of A4.

## The power-cut run (step 1.6b)

- Code: branch `wp-1.6p-powercut` at `f96e5a1` (merged into main with step 1.6). Seed 20261202,
  a fresh dataset every 100 cuts (10 datasets), 2 GiB loop file per device.
- Command (as root, on the lab VM; see `tools/crash/README.md`):
  `NEROFS_VFS_TEST_BIN=<test binary> NEROFS_VFS_KILL_EPOCH=100 tools/crash/power-cut.sh <dir> 1000 20261202`
- Output: `vfs power cut: 1000 cuts, 35 cuts lost reported operations (108 in all), 84 of 3000
  unsynced canary files survived; cut command min 54 ms, mean 81 ms, max 137 ms; restore
  command min 167 ms, mean 247 ms, max 349 ms; stop to restored min 235 ms, mean 335 ms, max
  460 ms`, then `test result: ok`, 2 066 s in all, peak parent memory 742 MiB, teardown clean.
- Reading: the cut drops the page cache (97.2 % of the unsynced canaries were gone, bound
  ≤ 10 % surviving); 35 cuts lost reported operations, none of them acknowledged `local-durable`
  (the check `journal end >= every durable acknowledgement` held at every cut): `volatile`
  writes after the last durable operation and the reads that followed them, a loss the
  durability contract allows; no `local-durable` acknowledgement was ever lost.
- Negative checks (fix round 1, lab VM): with cut and restore commands that do nothing, the run
  fails ("30 of 30 unsynced canary files survived"); with a journal that acknowledges without
  `fdatasync`, it fails at cut 7 ("acknowledged 4762, journal ends at 4754"). The same
  no-fsync build passes the kill loop, which shows what the power cut adds.

## Limits

- Torn sectors and reordering inside one device's write cache are not simulated (dm-log-writes
  replay, Phase 2; R-1.6-3).
- The VFS simulated sweep's 10 000-point run was on the dev VM (destroyed 2026-12-02); the
  nightly workflow is configured to repeat it with 100 000 points every day, but it has not run yet.
  The 10 000-point sweep is rerun on the lab VM at the exit commit.
  Exit-commit rerun (lab VM, `72862fa`, seed 20261202): 10 000 crash points passed (4.3 s).
- Retained logs: most rows above have no committed run log; their source is this report and the
  ledger (`plan/phase-1/LEDGER.md`). Only the power-cut output (above) is quoted verbatim.
- The io_uring runs (300 kills, 200 power cuts, WP-1.7b) were made at `db9afbd`, before the sync
  change of `53ad400`. They were repeated at the exit commit `72862fa` (lab VM, 2026-12-02), after
  the G6 fixes, together with the pool:
  - pool, SIGKILL: 1 000 kills, 1 144 716 operations checked, 40 858 checkpoints, 58 936
    retirements, peak 755 MiB; zero lost acknowledgements;
  - io_uring, SIGKILL: 300 kills, 341 850 operations checked, 11 900 checkpoints, 17 569
    retirements, peak 672 MiB; zero lost acknowledgements;
  - pool, dm-flakey: 200 cuts (seed 20261204), 9 cuts lost reported non-durable operations (25),
    21 of 600 unsynced canaries survived (bound 10 %), cut mean 80 ms, restore mean 229 ms;
  - io_uring, dm-flakey: 200 cuts (seed 20261204), 8 cuts lost reported non-durable operations
    (35), 15 of 600 unsynced canaries survived, cut mean 81 ms, restore mean 238 ms;
  - property test (A3): 10 000 sequences of 60 operations agree with the model.
- Hard links, symlinks and xattrs are not in Phase 1's VFS and so not in these harnesses.
