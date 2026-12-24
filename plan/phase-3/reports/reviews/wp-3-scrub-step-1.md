# Review of WP-3-SCRUB, step 1

> **Cloud container only, not the lab gate.** Independent review by a second Claude agent that did not write the code, in two rounds on 2026-12-23.
> "Reproduced" means that the reviewer ran it.

## Round 1, commit c1e1e88: changes needed

No loss of stored bytes and no gap in the authorization was found.

| ID | Finding | Reproduced | What was done |
|---|---|---|---|
| H1 | The runbook sent the owner to an old backup for damaged metadata where a restart is often enough | Yes | `OPERATIONS.md` 5.10 rewritten: save what is new, look at the disk, restart, backup last |
| H2 | `Vfs::close` could loop for ever when findings cannot be stored | Yes | It ends without progress, or after 5 seconds. Test `a_close_ends_although_findings_cannot_be_stored` |
| H3 | A disk that dies in the middle of a step gave false damage | Yes | The probe also runs after good reads. Test `a_disk_that_dies_during_a_step_is_not_damage_either` |
| H4 | The guide said that the server repairs the name index. It does not | Yes | Corrected; the way by hand is described and was run with the real binary. Test `a_switch_of_the_profile_and_back_puts_the_name_index_right` |
| M1 | A full read of S3 went on after it was switched off | Yes | It needs the schedule or a request that still holds. Test `an_unfinished_remote_pass_needs_the_schedule_or_the_owner` |
| M2 | On a nearly full metadata disk each restart read S3 again | No | The full read waits. Test `a_full_remote_read_waits_while_findings_have_no_room` |
| M3 | A finding of a clock that was ahead stayed after the damage was gone | Yes | Test `a_finding_of_a_clock_that_was_ahead_ends_with_the_damage` |
| M4 | The check of 512 names in one step could hold up writers | No | 16 names, charged with 8 KiB each. **Not measured on a hard disk**: open for WP-2.6 |
| M5 | Not every finding was in the log in the same words, or with its dataset | No | One line for each, `scrub finding`, inside a span with the dataset |
| M6 | Damage in the metadata leaves no trace after a restart | Yes | Documented. A note outside the metadata belongs to step 2 |
| Low 1 to 8 | Metric for what cannot be checked; clock not set; lost start request; a step that panics; texts of the status; S3 pace and start line; small file system in CI | In part | All corrected |

## Round 2, commit d47d1e9: small changes needed

The four High findings are solved. New ones, all corrected afterwards:

| ID | Finding | What was done |
|---|---|---|
| N1 | Damage that did not fit into the list was shown as repaired | Test `damage_outside_the_list_counts_for_its_part` |
| N2 | With a single pack, a bad sector in its header looked like a silent disk | A good read after the failure ends the suspicion. Test `a_bad_header_of_the_only_pack_is_damage` |
| N3 | A line about S3 in the log of datasets without S3 | Asks for the store |
| N4 | The way to build the name index did not say what to do when the switch back is refused | Added |
| N5 | A start time noted by a clock that was ahead stayed | Test `a_start_noted_by_a_clock_that_was_ahead_is_put_right` |

## Round 3, commit 2e45685: small changes needed

A third agent read the corrections of round 2 and the merge of `main`, which lost nothing. All corrected afterwards:

| ID | Finding | What was done |
|---|---|---|
| R1 | N1 came back after a restart: whose findings did not fit was not stored | A mark in the row of the part. `damage_outside_the_list_counts_for_its_part` now goes over a restart |
| R2 | N2 was left when the last chunk of the only pack is bad too | The disk is also asked for the end and some chunks of a pack; wrong bytes count as an answer. Test `a_bad_end_of_the_only_pack_is_damage` |
| R3 | N5 was solved at the start only | Corrected whenever the state is read |
| R4 | Low: the log at the end of a pass left out what did not fit; text of `scrub stop`; last step of the runbook | Corrected |

The reviewer saw `bad_requests_are_refused_and_do_no_harm` (older than this work, it waits a fixed 200 ms) fail once and pass in 9 later runs. The cause was not proven.

## Round 4, commit 49a1238: small changes needed

A fourth agent read the corrections of round 3 and the merge with the scheduled snapshots, which lost nothing. All corrected afterwards. The new tests fail without the corrections:

| ID | Finding | What was done |
|---|---|---|
| S1 | A disk that died gave false damage when one pack had been cut or lost before (from R2) | Only bytes that were returned count as an answer. Test `a_dead_disk_with_one_damaged_pack_is_still_silent` |
| S2 | With a restart in every pass, "findings lost" never ended | The pass that lost some has its own mark. Test `lost_findings_end_although_every_pass_is_interrupted` |
| S3 | "Findings lost" never ended when only their number had been stored | It ends after a pass of each part. Test `lost_findings_without_an_owner_end_after_a_round` |
| S4 | Low: a clock that was behind for a moment made a check late at once (from R3) | The start is corrected after one hour. Test `a_start_noted_by_a_clock_that_was_ahead_is_put_right` |
| S5 | Low: a mark without a number stayed; a refused profile change named no files but asked to rename them | Corrected |

## Open

- M4 on a cold hard disk (WP-2.6), M6 (step 2).
- No test used a real S3 store or a real failing disk.
