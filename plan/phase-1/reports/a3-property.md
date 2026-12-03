# A3 — property test of the VFS against the reference model

- Acceptance criterion: A3 (`docs/ROADMAP.md`): 10 000 random operation sequences on the VFS match
  the in-memory reference model (names, sizes, contents, directory structure).
- Harness: `crates/nerofs-vfs/src/vfs/tests/prop.rs` with the model in
  `crates/nerofs-vfs/src/model.rs` and the generator in `crates/nerofs-vfs/src/model/opgen.rs`
  (ruling R-1.6-1: own seeded generator, no `proptest` crate).
- Code: main `0ec2a2e` (WP-1.5 merged). Machine: lab VM (8 vCPU, ext4), release build.
- Result: **zero divergence** in both runs below.

## What is compared

The same operation sequence runs on the production VFS (in-memory engine, simulated journal
directory and simulated data plane, applier driven by hand) and on the reference model, under one
manual clock that only moves forward. For every operation the outcome is compared, including the
ids of created inodes and every error kind. After every operation the **full state** is compared:
every directory with its entries (names, directory structure), every inode's attributes (type,
mode, owner, size, times) and every regular file's bytes (contents). After the last operation the
VFS is closed and reopened, and the state is compared again.

Operations generated: `lookup`, `getattr`, `create`, `mkdir`, `read`, `write` (with every
durability class), `setattr` (size down and up, mode, times), `unlink`, `rmdir`, `rename` (same and
cross directory, replacing files and empty directories), `readdir` with cursor, `sync`, including
operations expected to fail (missing names, non-empty directories, wrong types). Applier steps and
checkpoints run at random points between operations, so reads see the overlay in every mix of
applied and pending records; one sequence in three checkpoints every 2 000 journal bytes (with
segment retirement), the others never; applier batches hold 1–5 records.

## Runs

| Seed | Sequences | Operations per sequence | Wall time | Peak RSS | Result |
|---|---|---|---|---|---|
| 20261201 | 10 000 | 60 | 7.4 s (test) / 1 min 16 s (with build) | 590 MiB (incl. build) | ✅ all agree |
| 20261202 | 10 000 | 400 | 116 s | — | ✅ all agree |

Commands (from the repository root):

```text
NEROFS_VFS_PROPTEST_CASES=10000 NEROFS_VFS_PROPTEST_SEED=20261201 \
  cargo test -p nerofs-vfs --release --locked --lib vfs::tests::prop -- --nocapture
NEROFS_VFS_PROPTEST_CASES=10000 NEROFS_VFS_PROPTEST_OPS=400 NEROFS_VFS_PROPTEST_SEED=20261202 \
  cargo test -p nerofs-vfs --release --locked --lib vfs::tests::prop -- --nocapture
```

Output lines: `property test: 10000 sequences of 60 operations agree with the model` and
`property test: 10000 sequences of 400 operations agree with the model`.

Exit-candidate rerun (step 1.8): 10 000 sequences of 60 operations at `72862fa`, zero divergence
(`plan/phase-1/LEDGER.md`, row "Exit-commit evidence"; `a4-crash.md`).
## Limits

- Hard-link counts are out of scope until Phase 2 (A3 wording).
- The model caps materialized file sizes (`MAX_MATERIALIZED`); the generator never produces an
  operation that reaches the cap.
- The property test uses simulated stores; the same model checks the real stores (redb, `FsDir`,
  `NativeData`) in the SIGKILL loop and the power-cut harness (A4 report).
- CI runs 1 000 sequences on every push; the nightly workflow is configured to run 100 000 (R-1.6-6) but has not run yet.
