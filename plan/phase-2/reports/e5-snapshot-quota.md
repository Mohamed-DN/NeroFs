# E5 evidence: snapshots (WP-2.5c)

> Status: **cloud container only, not the lab gate.** The rest of the quota half, the power cuts of T-C3 and the
> lab run are still to be added.

Environment: Linux container, rustc 1.100.1, 2026-12-22. Simulated journal, packs and engine unless a
line says redb. The code is the branch commit that contains this file, after merging `main` at
0fb3fcc, the security hardening branch at ae31add and the quota branch (WP-2.5a) at d2f86b5. Runs marked
(a) were made before these merges.

| Check | Command or test | Result |
|---|---|---|
| Whole workspace, debug | `cargo test --workspace --no-fail-fast` | 1064 passed, 0 failed, 2 ignored |
| Random histories against a model (a) | `NEROFS_SNAP_PROPTEST_CASES=300 NEROFS_SNAP_PROPTEST_OPS=300 cargo test --release -p nerofs-vfs --lib -- snapshots_keep` | 300 seeds × 300 operations passed |
| Applier thread, writers, drain, GC, create, seal, verify, delete, restore at once (a) | `snapshots_under_load_in_memory`, `snapshots_under_load_on_redb` (release and debug) | passed, plain and encrypted |
| Crash at every I/O call and again during recovery | `crash_during_create_…`, `…delete_and_cleanup_and_gc`, `…seal`, `…restore_and_during_its_completion` | passed, process kill and power loss |
| Usage equals a recount after restore, crash and switching accounting on and off | `snapshots_keep_…`, `crash_during_restore_…` | passed |
| Full tier: refusal, reopen after a crash, delete, GC, write | `deleting_a_snapshot_frees_a_full_tier` | passed, plain and encrypted |
| Fuzz `vfs_record_v2_decode` (a) | 121 s | 2 764 393 runs, no crash |
| Fuzz `snapshot_record` (a) | 121 s | 13 231 164 runs, no crash |

## Inserted faults

Each was put into the code alone (a). All were noticed by the named test or more.

| Fault | Noticed by |
|---|---|
| Checkpoint writes without copy-before-write | 14 tests |
| Create and restore accepted away from a checkpoint | `preconditions_refuse_records_that_do_not_fit` |
| Preserved manifests missing from the GC mark set | `crash_during_delete_and_cleanup_and_gc` and 2 more |
| Cleanup not made durable before the sweep | `finished_cleanup_survives_a_power_cut` |
| Manifests not loaded again after a resumed restore | `format_flag_and_read_only_open`, `crash_during_restore_…` |
| Restore epoch missing from `change` | `restore_epoch_separates_change_values_and_cookies` and 3 more |
| View answers from the live dataset | 10 tests |
| Preflight skips the preserved rows | `restore_finds_unusable_rows_before_it_starts` |
| A refused restore closes the dataset | 5 tests |
| Read does not follow a chunk that compaction moved | `read_follows_a_chunk_that_compaction_moves` |
| Usage not recounted after a restore | `crash_during_restore_…`, `snapshots_keep_…` |

The faults of `WP-2.5c.md` §12.3 inside `nerofs-metadata` (state `Deleting`, `alloc_next`, drop instead
of move) are covered by an earlier run at 34120ff: 12 of 12 noticed.

## Independent review

One reviewer that did not write the code, at 60f50d6. It found no lost chunk, no wrong view and no write
past the copy step. Fixed since: the refused restore, the preflight, false damage during compaction, the
answers on Native File Mode, missing tests, cleanup under constant load.

Its last finding, a full local tier that could not be emptied, is closed by the space admission of WP-2.5a.
