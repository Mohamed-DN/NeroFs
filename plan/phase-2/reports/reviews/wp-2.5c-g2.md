# G2 review: metadata snapshots (WP-2.5c)

Two independent reviews by agents that did not write the code, 2026-12-22. All runs were in a cloud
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
| F4 | Minor | After an interrupted upload one GC pass ends with an error | N-1 of `damage-fixes-g2.md`, owned by WP-2.5b |
| F5 | Minor | An inaccurate code comment | Corrected |

The reviewer found no way for the remote cursor `W` to pass data without a remote copy. After the fixes the
reviewer's random histories (40 seeds of 150 steps with crashes, remote faults, GC and restores) and the
concurrent drain test passed again.

The fixes have not been read by a second reviewer. Their tests are `tests/wp25c_space.rs` (needs a small
file system, see its header) and three tests in `tests/damage.rs`. Six faults were inserted, one at a time:

| Fault | Noticed by |
|---|---|
| A change that copies rows stays unrefusable | `copies_for_a_snapshot_never_fill_the_metadata` |
| Cleanup in large lazy steps | `a_deleted_snapshot_hands_its_copies_on_without_room` |
| No check of room before a restore | `a_restore_without_room_changes_nothing` |
| Recovery removes an orphan without room | `a_removed_open_file_waits_for_room` |
| The last close reports `NoSpace` | `a_removed_open_file_waits_for_room` |
| Verification skips files without a manifest | `a_snapshot_reports_a_file_without_a_manifest` |
