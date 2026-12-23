# G2 review: WP-2.5b, scrub and repair

- Reviewer: independent review agent (data integrity), 2026-12-22.
- Scope: `git diff 9cef104 915f142` (round 1) and the fixes `5390839` (round 2).
- Method: code reading, adversarial tests, switched-off parts of the fixes, and random campaigns on simulated
  backends in a cloud container. No lab run, real disk or real S3 store.
- Verdict: round 1 changes required; round 2 **approved with minors**. Round 3, on the
  merges with the quotas and erase step 7 (`f6ca632`): **approved**, one minor point, fixed. Round 5, on the
  merge with the snapshots (`d279bbe`): changes required, all fixed in `ac78b13`.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| I-1 | Important | A file whose manifest rows were all gone was not noticed: GC took its chunks and scrub said clean | Inodes are compared with manifests at open and in the manifest pass |
| I-2 | Important | A lost manifest and one journal record for the file kept the dataset closed | On a degraded open the change is given up, logged, and the old manifest dropped |
| I-3 | Important | Repair made new copies of erased data, also remotely | Sealed and erased domains are left out of repair, drain and findings |
| M-2 | Minor | A wall clock stepping back dropped the findings of a pass | The start of the pass is the lower bound |
| M-3 | Minor | Erase deleted keys on a checkpoint that might not be protected yet | It protects the checkpoint first. No test fails without this: hardening |
| M-4 | Minor | Listing findings scanned every manifest once per finding | One scan per page. The cost of repair per pack is still open |
| R2-2 | Minor | The manifest check of erased files had no test that fails without it | `erased_data_is_not_copied_again` covers it |
| R3-1 | Minor | A compaction that failed at open was reported as a lost commit (298 of 754 images; the state was complete in all) | The reopen in the same process compares the applied LSN; the reviewer approved the fix at `27f62fc`. A crash during a compaction can still be reported as a rollback |

## Round 3

- Compaction with a fault or crash at every change: 1,727 reopened images, all with the full state.
- Campaigns with quotas, 300 seeds each: plain, with manifest damage, and with a small tier. With erases, key
  rolls and pack damage: 2,000 seeds, 20,045 crashes, 3,855 rolls. No wrong read, quotas always right. The limit
  itself was hit once only, so these test the accounting more than the refusal.
- Scrubs beside a key holder that fails or hangs: 2,911 rounds, 104 rolls, no false finding, no deadlock.
- 108 restarts across an erase and its key roll, half of them with the newest metadata commit lost: right each time.
- The rolls used the simulated key store.

## Round 5, after the merge with the snapshots

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| R5-I1 | Important | The manifests that snapshots preserved could use up a whole step of the manifest pass. It then ended as clean without looking for files that had lost their manifest | The step goes on with those files. `a_lost_manifest_is_found_behind_those_of_a_snapshot` |
| R5-M1 | Minor | With little room, the cleanup of a deleted snapshot was not protected against an engine that falls back to its older commit | Every cleanup is protected before anything relies on it |
| R5-M2 | Minor | `verify_snapshot` reported files of an erased domain as damaged once their chunks were gone | Sealed domains are left out. `erased_files_are_no_damage_of_a_snapshot` |
| R5-M3 | Minor | The scrub does not find a preserved manifest that is gone completely | Documented below: `verify_snapshot` finds it |
| R5-M4 | Minor | No test fails without the applier lock that repair holds while it collects references | Hardening, kept |
| R5-5 | Minor | A damaged catalog row stayed for ever if nothing in its pack was live and the object was lost too | The row goes. `a_damaged_catalog_row_of_a_dead_pack_is_dropped` |

The merge with the purge (WP-2.5d) needed three more changes, made by the author:

- A purge removes the manifest of a file before its inode row. A crash in between looked like a lost manifest
  and stopped garbage collection. Files of sealed domains no longer count (`erase_crash_matrix`).
- The rows removed by a purge are protected against a fallback of the engine before the purge is recorded.
- A purge also ends the damage of the files it removes, which was open
  before (M-1; `a_purge_ends_the_damage_of_erased_files`).

## Round 6, of `ac78b13` and the merge with the purge (`e4de391`)

Changes required, all fixed in `03c47e8`.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| R6-1 | Important | The fix of R5-5 could delete an intact remote object, possibly the only copy, if the store answered wrongly while its catalog row was rebuilt and rightly just after | Row and object go only if nothing in the pack is in use; otherwise the repair tries again. `a_catalog_row_repair_never_deletes_an_object_in_use` |
| R6-2 | Minor | After a purge, garbage collection stayed stopped if the damage was found while the dataset ran | The purge clears that too. `a_purge_ends_the_damage_of_erased_files` |
| R6-3 | Minor | No test failed without the protection of a purge against a fallback of the engine | `a_purge_survives_the_loss_of_the_newest_commit` |

Also run by the reviewer: 48 purges on redb, reopened intact and with the newest commit lost (43 went back, 5 were
refused, see R5-6), and 10 rounds with 250 erases beside writers, snapshots, GC, drain, repair and
scrub: no wrong read, no false finding, no deadlock.

## Round 7, of `62749e5`

Changes required, all fixed.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| R7-1 | Important | A catalog row that was damaged before the open, with an object that is damaged too or that the store denied once: the repair deleted the object if every chunk was *listed* locally, although a local copy was damaged | The good chunks of the object are saved first, and it goes only if every other chunk that is not in the remote catalog verifies locally. One denial is no longer taken as proof. `a_catalog_row_damaged_at_rest_costs_no_chunk` |
| R7-2 | Minor | The note for owners read as if a clean stop allowed going back to an older build | Corrected |
| R7-3 | Minor | R5-6 is not rare | Figure added below |

Found by the author in the same round: a drain beside a checkpoint could report chunks that were just being stored
as having no copy. Nothing was lost, but the error was false (`a_drain_beside_a_checkpoint_reports_no_damage`).

## Round 8, of `a279992`

Changes required, all fixed. The first fix of R7-1 gave the damaged object a new catalog row with the chunks that
could be read. Everything else then took that row for the full contents.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| R8-1 | Important | With such a row, the repair deleted a quarantined local pack that had the only good copy of a chunk the row did not name | The good chunks go into a new pack, and the damaged row and object stay until nothing needs them. Same test, more cases |
| R8-2 | Important | One wrong read while the row was made could cost a chunk later | The same |
| R8-3 | Minor | The object was no longer kept for a chunk without a good copy | The same. `an_object_is_kept_for_a_chunk_without_a_good_copy` |
| R8-4 | Minor | Side effects of the row on the local scrub and on garbage collection | Gone with the row |
| R8-5 | Minor | A chunk that the remote catalog lists elsewhere is not read again before the object goes. Losing it takes three faults at once | The object is read twice before it may go. `an_object_that_was_misread_once_is_kept` |

The reviewer **approved** the fix (`7e44817`) with R8-5 in its present form as the one suggestion. Also run by the reviewer: 60 stops and
crashes between the new pack and the removal of the object, 128 runs with journal faults inside the repair, 72
with a store that took no uploads: all ended with clean scrubs and every file readable from the remote tier alone.

## Still open

None loses acknowledged data or serves wrong bytes.

| ID | Severity | Point | Owner |
|---|---|---|---|
| R2-1 | Minor | GC compaction still moves chunks of erased domains to new packs. They are unreadable without the key. GC must not drop them by itself; the purge must, holding `drain_lock` | Purge (WP-2.5d) |
| R2-3 | Minor | Changes that were given up are only in the log | Server wiring of scrub |
| M-4 | Minor | Every damaged pack builds the live set of the dataset, and packs that cannot be repaired do not count for the limit of rule 7 | Before scrub is scheduled |
| R3-2 | Minor | Scrub rows are not part of the admission of space. With thousands of findings on a very small, full disk a checkpoint could run out of space and stop the dataset. Estimated, not tested | Before scrub is scheduled |
| R9-2 | Minor | While one chunk anywhere has no good copy, a damaged catalog row with a damaged object stays, and garbage collection waits, because nobody knows what the row named. It ends when the affected file is deleted | By design; to be said in the operator guide with the scrub commands |
| R5-M3 | Minor | A preserved manifest that is gone completely is found by `verify_snapshot`, not by the scrub | Before scrub is scheduled |
| R5-6 | Minor | When the newest commit of the metadata file is lost, redb may refuse the file instead of going back to the older one (78 of 240 opens in a test). Nothing is served wrongly; the dataset needs its backup | Known limit of the engine |
| M-5 | Minor | `object_model_crash_sweep` can miss its own coverage target with an unlucky seed | Tests |
