# G2 review: metadata snapshots (WP-2.5c)

Three independent reviews by agents that did not write the code, 2026-12-22. All runs were in a cloud
container with simulated or temporary stores; no lab run, real disk or real S3 store.

## Round 1, at 60f50d6

Verdict and results are in `../e5-snapshot-quota.md`. All findings were fixed.

## Round 2, everything from 60f50d6 to b3f326c

Scope: the merges of `main`, the damage fixes, quotas, the encrypted record fix and erase domains, and the
change that makes the remote copy cover chunks that only a snapshot holds. Verdict: **changes required**.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| F1 | Important | With a snapshot, changes that are never refused (`unlink`, `chmod`) copied rows until the metadata device was full; the dataset failed and did not open again | Copies are counted before the change is logged and it can be refused; small durable cleanup and restore steps; a restore is refused before it starts; an orphan waits for room |
| F2 | Minor | One unreadable preserved row stopped the upload of the chunks that later rows name | The other rows are still read; `W` stays held and GC still stops |
| F3 | Minor | `verify_snapshot` called a snapshot clean although a file had lost its manifest | Such files are reported as damaged |
| F4 | Minor | After an interrupted upload one GC pass ends with an error | N-1 of `damage-fixes-g2.md`, fixed with the encryption work |
| F5 | Minor | An inaccurate code comment | Corrected |

The reviewer found no way for the remote cursor `W` to pass data without a remote copy. After the fixes the
reviewer's random histories (40 seeds of 150 steps with crashes, remote faults, GC and restores) and the
concurrent drain test passed again.

Tests of the fixes are `tests/wp25c_space.rs` (needs a small
file system, see its header) and three tests in `tests/damage.rs`. Six faults were inserted, one at a time:

| Fault | Noticed by |
|---|---|
| A change that copies rows stays unrefusable | `copies_for_a_snapshot_never_fill_the_metadata` |
| Cleanup in large lazy steps | `a_deleted_snapshot_hands_its_copies_on_without_room` |
| No check of room before a restore | `a_restore_without_room_changes_nothing` |
| Recovery removes an orphan without room | `a_removed_open_file_waits_for_room` |
| The last close reports `NoSpace` | `a_removed_open_file_waits_for_room` |
| Verification skips files without a manifest | `a_snapshot_reports_a_file_without_a_manifest` |

## Round 3, the fixes of round 2 (d2ef78d)

A third reviewer read only that commit. Verdict: **changes required**. The review was not completed: a
permission check of the tool stopped its random test. The author wrote and ran such a test afterwards.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| R1 | Critical | With a snapshot, several files removed while open could fill the metadata device at the next open; the dataset then never opened again. Each file was checked alone against the same free space | Recovery subtracts what it promised and takes a checkpoint before it measures again |
| R2 | Important | Deleting the newer of two snapshots could fail the dataset while a large manifest moved to the older one | A row without room stays with its deleted snapshot and waits |
| R3 | Important | A restore without a safety snapshot that only removes files was refused on a full device | Only copies that are really made are counted, and a restore that adds next to nothing may use the reserve |
| R4 | Minor | A change could be refused for a copy that an earlier, waiting change had made | The copies are looked up again after the checkpoint |
| R5 | Minor | An orphan left at a close is tried again only at the next open | Kept, documented in the brief |
| R6 | Minor | The cost of small durable steps and of looking for copies is not measured | Listed for WP-2.6 |

Tests: three more in `tests/wp25c_space.rs`, one in `cow_tests.rs`, and `random_histories_with_little_room`
(random changes, snapshots, restores and restarts on a nearly full file system). Faults inserted, one at a
time:

| Fault | Noticed by |
|---|---|
| Recovery measures without a checkpoint | `many_removed_open_files_never_keep_the_dataset_closed` |
| Cleanup moves rows of any size | `a_large_row_that_cannot_move_waits` |
| The restore counts copies as if a safety snapshot were taken | `a_restore_that_only_removes_files_needs_no_room` |

## Merge with quotas (WP-2.5a), erase domains (WP-2.5d) and long manifests

The merge changed how snapshots work in these places:

- manifests in several rows: `nerofs-metadata/src/manifest.rs`, `cow.rs` (`cleanup_units`);
- sealed domains in a view: `vfs/read.rs` (`hides_sealed`), `snapshot.rs`;
- admission: rows that need several pages are counted apart (`cow::Growth`, `admit.rs`);
- the order at open: a pending restore, then the erases, then the recount, then removed open files.

## Round 4, the fixes of round 3 and the merge (aeef184)

A fourth reviewer read both. Verdict: **changes required**. No finding loses data, and no way was found for GC
to delete a chunk that is still needed.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| S1 | Critical | A restore interrupted between two rows of one manifest left a dataset that never opened: the manifests were loaded before the restore was completed | A pending restore is completed first; a read-only open says that it waits for it |
| S2 | Important | Metadata lost or older than a snapshot in the journal ended with a misleading error | A clear refusal that says what to do; documented as a limit in the brief and ADR-0016 |
| S3 | Minor | A restore preserved only the changed rows of a long manifest, so a later GC could report false damage while a snapshot was being deleted | A restore writes all rows of such a manifest; preserved rows are joined without a view |
| S4 | Minor | A seal did not wait for reads through a snapshot | Views and the deep check hold the lock that a seal waits for |
| S5 | Minor | An erase could be refused for the copies a snapshot needs | It uses the reserve |

The same commit adds `origin` and `keep_until` to the snapshot record, at the request of the roadmap review.

Faults inserted, one at a time:

| Fault | Noticed by |
|---|---|
| The manifests are loaded before the pending restore is completed | `a_restore_stopped_within_a_manifest_is_completed` |
| A read-only open does not look for a pending restore first | the same |
| No check for metadata older than a snapshot | `metadata_older_than_a_snapshot_is_refused` |
| A restore leaves equal rows of a long manifest alone | `a_restore_preserves_whole_manifests` |
| A view reads without the lock | `a_seal_waits_for_readers_of_a_snapshot` |
| The deep check reads without the lock | the same |
| The deep check opens files of a sealed domain | the same |
| An erase is refused for its copies | `an_erase_needs_no_room` |
| A `keep_until` in the past is accepted | `origin_and_end_of_a_snapshot_are_kept` |

The same reviewer then read the fixes (deb4f7d). S1 to S5 are closed and the new record fields are correct. One
finding, Minor: a manifest that grew past 16 MiB while a newer snapshot was being deleted was reported as
damaged by GC and the space report until the cleanup had run. Fixed in the next commit with the test
`a_manifest_that_grows_before_a_cleanup_is_whole`, which fails without the fix.

Last look at 86b78b2, the merge with `main` 048ef04, by reading only: **clean**. One Minor finding is left to the
purge step of WP-2.5d, which already plans table version 2: the erase receipt does not list what snapshots keep
(ADR-0014 D9 row 13), nor that the name of the erased directory stays in snapshots of its parent. It must be
fixed before snapshots and erase domains are offered together; no configuration key offers either today.

`copies_for_a_snapshot_never_fill_the_metadata` failed once on a 24 MiB file system and passed three times with
the same program: with 20 % free, the room was sometimes enough for removing every file. The test now
starts with 15 % free for that case.
