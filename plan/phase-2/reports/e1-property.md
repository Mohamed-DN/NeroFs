# E1, property half: the VFS does what its model says

- Criterion: 10 000 random sequences cover every operation of the phase, with no violation (`PHASE-2-PLAN.md`,
  E1). Threshold T-P1: 10 000 sequences of 60 and 10 000 of 400 operations, for each data plane and each setting
  of encryption, every operation with at least 5 % of the calls.
- Result: **no difference between the VFS and its models in any run below.** The counts of T-P1 are met for the
  base operations and, since this change, for the extended ones. Two things that T-P1 asks are not met as
  written; they are in the last section.
- Code: commit `4232b1525676`. Machine: cloud container, 4 cores, release build. Nightly
  means GitHub run `53124242422` of 2027-01-01 at `480604ea`.

## Runs

| Test | Plane | Encrypted | 60 operations | 400 operations | Nightly |
|---|---|---|---|---|---|
| `vfs_agrees_with_the_model` | native | no | 10 000 | 10 000 | 100 000 of 60 |
| `encrypted_v2_matches_reference_model_property` | native | yes | 10 000 | 10 000 | 50 000 of 60 |
| `object_v2_matches_reference_model_property` | object | no | 10 000 | 10 000 | 50 000 of 55 |
| same | object | yes | 10 000 | 10 000 | 50 000 of 55 |
| `extended_ops_agree_with_their_model` (new) | native | no | 10 000 | 10 000 | from now on |
| same | native | yes | 10 000 | 10 000 | from now on |
| same | object | no | 10 000 | 10 000 | from now on |
| same | object | yes | 10 000 | 10 000 | from now on |
| `random_operations_under_limits_agree_with_the_model` | native | both | 10 000 | | |
| `…_on_objects` | object | both | 10 000 | | |

The first three ran at `621a2992` with seed 20270101. The quota models refused 2 554 and 2 548 of 600 000
operations each because of a limit, as the model said. Snapshots: `snapshots_keep_every_view_through_any_history`,
1 000 histories of 300 operations, passed.

## The base operations

The generator is `crates/nerofs-vfs/src/model/opgen.rs`: lookup, getattr, access, create, exclusive create, mkdir,
symlink, readlink, link, read, write, setattr with truncation, unlink, rmdir, rename, readdir, sync. Every answer is
compared with the model, errors and ids included.

Successful changes in the 10 000 native sequences of 400 operations: create 29 843, exclusive create 19 953, mkdir
23 165, symlink 18 756, link 67 225, write 94 342, setattr 33 252, chown 48 905, rename 10 552, rename over a file
7 007, over a link 24 831, over a directory 189, unlink 23 217 with and 27 961 without the last name, rmdir 1 929.

## The extended operations

The model above does not know special files, extended attributes, holes, preallocation, open and removed files,
ACLs or the switch of the profile. They had fixed scripts and one sequence of 80 steps, which is less than E1
asks. `crates/nerofs-vfs/src/vfs/tests/extended_model.rs` closes this: a small model, written from the documented
rules, runs 16 operations together with collections, drains, checkpoints and restarts. After **every** step it
compares:

- the answer, with the kind of error;
- every name, type, mode, link count, device number, content, attribute and ACL;
- removed files through the handles that still hold them, and that the others are gone;
- that the change counter of a file grew if anything about it changed (PC-60).

At the end the dataset is opened again and compared, and no row of a file that is gone is left.

Calls and successes, the same in all four settings because the sequences are the same:

| Operation | Called, 60 | Succeeded | Called, 400 | Succeeded |
|---|---|---|---|---|
| create | 45 603 (7.6 %) | 36 043 | 247 806 (6.2 %) | 136 951 |
| mknod | 32 969 (5.5 %) | 24 199 | 222 648 (5.6 %) | 116 739 |
| write | 37 994 (6.3 %) | 31 340 | 253 835 (6.3 %) | 230 732 |
| truncate | 33 178 (5.5 %) | 27 304 | 222 441 (5.6 %) | 202 269 |
| punch_hole | 38 220 (6.4 %) | 31 463 | 253 326 (6.3 %) | 230 332 |
| allocate | 33 184 (5.5 %) | 27 242 | 222 479 (5.6 %) | 202 228 |
| setxattr | 52 334 (8.7 %) | 39 122 | 348 753 (8.7 %) | 261 378 |
| removexattr | 33 553 (5.6 %) | 16 113 | 222 609 (5.6 %) | 150 141 |
| open | 56 604 (9.4 %) | 51 081 | 387 846 (9.7 %) | 362 135 |
| close | 36 307 (6.1 %) | 33 746 | 285 008 (7.1 %) | 262 439 |
| setacl | 33 313 (5.6 %) | 33 276 | 222 105 (5.6 %) | 221 886 |
| deleteacl | 33 375 (5.6 %) | 14 493 | 221 773 (5.5 %) | 130 813 |
| switch_profile | 33 340 (5.6 %) | 29 455 | 221 797 (5.5 %) | 124 411 |
| link | 33 445 (5.6 %) | 20 826 | 222 928 (5.6 %) | 111 069 |
| rename | 33 295 (5.5 %) | 26 651 | 222 416 (5.6 %) | 198 502 |
| unlink | 33 286 (5.5 %) | 27 611 | 222 230 (5.6 %) | 206 325 |

## Not as T-P1 says

- **5 % for each operation.** The extended operations have it: the test fails if one falls below. In the base
  generator `getattr` and `sync` have 1 % and `rmdir` 4 %. `getattr` also runs on every file after every
  step, and every `local-durable` change syncs; `rmdir` succeeded 1 929 times.
- **The whole state after every step.** `vfs_agrees_with_the_model` and the new test do that. The encrypted and the
  object runs of the base operations compare every answer, and the whole state at the end and after opening again.

## Commands

```text
NEROFS_VFS_PROPTEST_SEED=20270101 NEROFS_VFS_PROPTEST_CASES=10000 NEROFS_VFS_PROPTEST_OPS=<60, 400> \
  cargo test -p nerofs-vfs --release --locked --lib vfs_agrees_with_the_model -- --nocapture
NEROFS_OBJ_PROPTEST_SEED=20270101 NEROFS_OBJ_PROPTEST_CASES=10000 NEROFS_OBJ_PROPTEST_OPS=<60, 400> \
  cargo test -p nerofs-vfs --release --locked --lib object_v2_matches -- --nocapture
NEROFS_VFS_ENC_PROPTEST_SEED=20270101 NEROFS_VFS_ENC_PROPTEST_CASES=10000 NEROFS_VFS_ENC_PROPTEST_OPS=<60, 400> \
  cargo test -p nerofs-vfs --release --locked --lib encrypted_v2_matches -- --nocapture
NEROFS_VFS_EXT_PROPTEST_CASES=2500 NEROFS_VFS_EXT_PROPTEST_OPS=<60, 400> NEROFS_VFS_EXT_PROPTEST_SEED=<see below> \
  cargo test -p nerofs-vfs --release --locked --lib extended_ops_agree -- --nocapture
NEROFS_VFS_QUOTA_MODEL_CASES=10000 NEROFS_VFS_QUOTA_OBJ_MODEL_CASES=10000 \
  cargo test -p nerofs-vfs --release --locked --lib random_operations_under_limits_agree -- --nocapture
NEROFS_SNAP_PROPTEST_CASES=1000 NEROFS_SNAP_PROPTEST_OPS=300 \
  cargo test -p nerofs-vfs --release --locked --lib snapshots_keep_every_view -- --nocapture
```

The extended runs were split in four, with seeds from 20270000, 20370000, 20470000 and 20570000 for 60 operations
and 50 000 higher for 400.
