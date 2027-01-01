# E1, crash half: no confirmed change is lost and none is half done

- Criterion: crash suites with at least 10 000 points cover every operation of the phase, with no violation
  (`PHASE-2-PLAN.md`, E1). Thresholds: T-C1 (10 000 points, 1 000 with each kind of record in flight), T-C2
  (1 000 kills), T-C3 (the exit run), T-C4 (erase), T-C5 (remote faults).
- Result: **no violation in any run below. T-C1, T-C2, T-C4 and T-C5 are met. T-C3 is met for its simulated part
  only;** the kills against a real S3 server and the power cuts of the exit run are not recorded yet, see the
  last section.

Where the numbers come from:

- **Nightly**: GitHub run `53124242422` of 2027-01-01 at `480604ea`, base seed 20819000000, all four jobs green.
  Every scheduled run from 2026-12-23 to 2027-01-01 passed, ten of ten. Later commits up to `621a2992` change
  documents only.
- **Here**: commit `4232b1525676`, cloud container with 4 cores, release build.

## Random crash points

A crash makes one I/O call of the journal, the metadata engine, the data or the remote store fail, and every call
after it. Then the stores lose what a killed process or a power cut would lose, and the dataset is opened again.
What is found must be the state before or after the interrupted operation; a confirmed one must be there.

| Suite | Plane | Points | Where |
|---|---|---|---|
| Journal: append, and rotate and retire | | 100 000 and 100 000 | Nightly |
| `crash_random_workload` | native | 100 000 | Nightly |
| `encrypted_v2_crash_recovery_sweep` | native, encrypted | 20 000 | Nightly |
| `object_model_crash_sweep`, 40 operations | object, half encrypted | 99 713, and 17 784 more inside the recovery | Nightly |
| `object_model_crash_sweep`, 300 operations | object, half encrypted | 20 000 sequences | Nightly |
| `extended_ops_crash_sweep` (new) | native, half encrypted | 120 000 | Here |
| `extended_ops_crash_sweep` (new) | object, half encrypted | 120 000 | Here |
| `gc_crash_at_every_io_call` | object | 156 000 inside a collection, 27 851 inside the recovery | Nightly |
| `drain_crash_at_every_io_call` (T-C5) | object | 123 828 inside a drain, 21 568 inside the recovery | Nightly |
| `quota_recount_after_crash_t_c1` | native | 10 000, of them 6 324 inside an operation | Here |
| `object_crashes_keep_the_quota_counters` | object | 20 000 sequences | Nightly |
| `erase_crash_matrix` and `…_in_one_call` (T-C4) | object, encrypted | 200 seeds for each of the 4 calls an erase takes (the purge comes with the deletion of the keys), and 200 with all in one call | Here |

Crashes inside each kind of operation, `crash_random_workload` (the run fails below 1 000):

| Record | Points | Record | Points | Record | Points |
|---|---|---|---|---|---|
| create | 10 485 | link | 7 649 | setattr (with truncate) | 1 478 |
| create, exclusive | 6 036 | rename | 6 248 | chown | 2 460 |
| mkdir | 9 686 | rename over a file | 2 383 | unlink, last name | 1 846 |
| symlink | 2 205 | rename over a link | 3 118 | unlink, name left | 3 363 |
| write | 1 487 | rename over a directory | 2 416 | rmdir | 2 892 |

And inside the operations that this workload does not know, `extended_ops_crash_sweep`:

| Operation | Native | Object |
|---|---|---|
| create | 8 155 | 8 132 |
| mknod | 6 996 | 6 973 |
| write | 8 300 | 7 523 |
| truncate | 6 317 | 6 471 |
| punch_hole | 6 634 | 6 719 |
| allocate | 4 689 | 4 731 |
| setxattr | 8 177 | 8 090 |
| removexattr | 5 066 | 5 062 |
| close | 1 715 | 1 711 |
| setacl | 7 064 | 7 072 |
| deleteacl | 4 655 | 4 685 |
| switch_profile | 11 298 | 9 718 |
| link | 5 612 | 5 508 |
| rename | 5 362 | 5 312 |
| unlink | 6 452 | 6 422 |
| the server's own work between them, and restarts | 23 508 | 25 871 |

`open` writes nothing, so no crash can fall inside it. Before this sweep existed, these operations had fixed
scripts only: `extended_ops_crash_at_every_io_call` (696 crashes, every I/O call of 29 steps) and
`acl_crash_points_and_delete_cleanup` (116). Both still pass.

Snapshots are crashed at every I/O call of creating, deleting and cleaning up, sealing and restoring, and again at
every call of the recovery after it (`wp25c::crash_during_…`, 4 tests, all passed here; details in `e5-snapshot-quota.md`).

## Killed processes

Real files on ext4, real `SIGKILL`.

| Suite | Kills | Where |
|---|---|---|
| Journal | 5 000 | Nightly |
| Metadata engine with replay | 1 000 | Nightly |
| Whole native stack, `sigkill_then_recover` | 1 000, with 1 818 735 operations checked | Nightly |
| Whole object stack inside a collection, `gc_sigkill` | 2 000, and 2 000 with quotas | Nightly |
| Whole stack with quotas, `quota_sigkill` | 1 000 | `e5-snapshot-quota.md` |

## What the tests can notice

Three faults were put into the code, one at a time, to see whether the new suite notices them. It did each time:
`setacl` confirmed before it is durable; a hole that does not change the counter of the file; removed files that
are not cleaned up after a crash.

The new suite found one wrong answer, no loss: a link to a removed file that is still open was refused as
`Corrupt` instead of `Stale`. Repaired in the same change.

## Still open for the exit run (T-C3)

| Part | State |
|---|---|
| 10 000 simulated points over all operations on both planes | Done, above |
| 10 000 kills on an encrypted object dataset with the store on the lab's S3 server | Not recorded. The kills above use a local store |
| 1 000 power cuts with dm-flakey on the Phase 2 stack | Not recorded for this phase. The method and the 1 000 cuts of Phase 1 are in `plan/phase-1/reports/a4-crash.md` |
| 200 power cuts on io_uring | Not recorded |

They need the lab machine. Until then the claim about real devices rests on Phase 1 and on the error tables of
`e2-corruption.md` (T-K3).

## Commands

```text
# the nightly ones: .github/workflows/nightly.yml, with the seed above
NEROFS_VFS_EXT_CRASH_POINTS=15000 NEROFS_VFS_EXT_CRASH_OPS=60 NEROFS_VFS_EXT_CRASH_SEED=<20270000, 20370000, 20470000, 20570000> \
  cargo test -p nerofs-vfs --release --locked --lib extended_ops_crash_sweep -- --nocapture
NEROFS_VFS_QUOTA_CRASH_POINTS=10000 \
  cargo test -p nerofs-vfs --release --locked --lib quota_recount_after_crash_t_c1 -- --nocapture
cargo test -p nerofs-vfs --release --locked --lib -- wp25d_crash wp25c::crash_during --nocapture
```
