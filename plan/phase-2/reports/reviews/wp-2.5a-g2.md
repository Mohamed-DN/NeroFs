# WP-2.5a — Independent G2 Review (Integrity & Security)

- Branch: `claude/project-thread-hd1tj7`
- Reviewer: independent subagent, read only on the branch, with no part in writing the code. It wrote
  its own tests in a separate worktree. The same reviewer did all rounds.
- Scope: the brief `plan/phase-2/WP-2.5a.md` and everything the branch changes in `crates/` and `fuzz/`.
- Final verdict (round 9, `236cb09`): **mergeable once W-1 is closed** with the line the reviewer tried,
  and a test. Both are in the commit after it; the line is the reviewer's, the test is the author's.

| Round | Commit | Critical | Important | Minor | Verdict |
| --- | --- | --- | --- | --- | --- |
| 1 | `9b98941` | 0 | 3 | 7 | changes required |
| 2 | `8795788` | 0 | 2 | 6 | changes required |
| 3 | `d2f86b5` | 0 | 1 | 3 | changes required |
| 4 | `5b33cc8` | 0 | 2 | 1 | changes required |
| 5 | `d13a697` | 0 | 1 | 3 | changes required |
| 6 | `0daf469` | 0 | 0 | 2 | mergeable |
| 7 | `9ac5d34` (`cc4afcc` and two merges) | 0 | 0 | 2 | mergeable |
| 8 | `39491ca` | 0 | 1 | 1 | mergeable |
| 9 | `236cb09` | 0 | 1 | 0 | mergeable once W-1 is closed |

`5b33cc8` and `e0ccaaf` carry the defect R-1 below and must not be used alone.

## Findings and resolutions

| ID | Severity | Finding | Resolution |
| --- | --- | --- | --- |
| Round 1 | 3 Important, 7 Minor | Findings on the first complete version. | Closed in round 2, except M-2 (accepted: a damaged usage row with an unapplied `CHARGED` record for it keeps the dataset closed) and M-7 (cost measurement, goes to WP-2.6). |
| N-1 | Important | With data and metadata on separate disks the wrong one was checked, so the other could fill. | A reserve on every file system of every store, in bytes and file slots; test `each_store_may_be_the_full_one`. |
| N-2 | Important | Endless attribute changes, never refused, could eat the reserve. | Their cost is counted and the backlog settled after a quarter of the reserve. |
| N-3..N-8 | Minor | Smaller gaps of the same check. | Fixed, except N-6 (documented: a small overwrite in object mode needs room for the whole chunks it cuts). |
| P-1 | Important | After removals on a full metadata disk, creating files stayed refused until a reopen. | Room inside the metadata file counts, for small rows; the file is compacted at open; test `removed_metadata_makes_room_again`. |
| P-2..P-4 | Minor | Details of the same path. | Fixed. |
| R-1 | Important | The first fix for P-1 let large rows take the last space; the dataset did not open again. | Large rows never count on room inside the file; a hard floor of half the reserve; test `large_rows_in_a_fragmented_engine_leave_room_to_reopen`. |
| R-2 | Important | A new test failed now and then. | Rewritten. |
| R-3 | Minor | Detail of the same path. | Fixed. |
| S-1 | Important | One unreadable chunk turned merging off for its group of writes: many small writes beside it stored a healthy chunk once each and filled the disk. | Writes are merged between the unreadable chunks, and over them only the written bytes are joined; test `many_small_edits_beside_a_damaged_chunk_do_not_fill_the_tier` (43,836,311 bytes for a 262,144 byte file before). |
| S-2 | Minor | The compaction at open had no log line. | Start, end, sizes and failure are logged; described in `OPERATIONS.md` 5.3. |
| S-3 | Minor | One reopen did not always give the room back. | The compaction also runs when less is free than it can give back. Closed by reading only. |
| S-4 | Minor | No test exchanged parts of `CHARGED` records in the journal. | Test `exchanged_charged_content_fails_replay`. |
| T-1 | Minor | Every open walked the whole metadata tree, also with plenty of room. | The size of the file is compared with the free room first (`cc4afcc`). |
| T-2 | Minor | A large write over a damaged chunk in many slices was cut at each slice and stored 5 % more than admission had counted. | Chunks that the writes cover completely are neither read nor a border (`cc4afcc`); test `a_large_write_over_many_damaged_slices_stays_whole` (447,388 bytes for 65,536 without the change). |
| U-1 | Minor | No test covered the start check for lost metadata with quotas on. | Test `lost_metadata_is_rebuilt_with_the_usage_or_refused`. |
| U-2 | Minor | The nightly workflow did not run the GC kill campaign with quotas. | Added. |
| V-1 | Important | Metadata lost, or older than an erase, with attributes in the erased domain and a recount in the journal: the replay refused the next `CHARGED` record, so the dataset stayed closed. | From the first record of an erased domain on, the replay takes usage rows as logged and counts everything again at its end; live operations are always checked strictly. Test `metadata_older_than_an_erase_is_rebuilt_with_the_usage`. |
| V-2 | Minor | The same rebuild without a recount in the journal opened with counters that were too high. | Same fix, same test. |
| W-1 | Important | An open that failed after the replay but before that recount left the wrong counters for good, or a dataset that did not open. | The replay also looks at records that are already in the engine; the journal is kept until a recovery is complete. The same test now fails every journal write of the open once. |

## What the reviewer ran in the last rounds

- Round 5: kills, a full disk and power cuts during the compaction at open; no data lost.
- Round 6: a random comparison of merged writes with a model, 600 seeds and 96,065 edits, with holes, up
  to 31 unreadable packs, several checkpoints and reopens: 683,503 reads right, 27,567 refused beside
  unreadable bytes, and every file equal to the model once the damage was undone.
- Not repeated in round 6: real full disks, ext4, fuzzing, the long campaigns. One command, a timing of
  the open before and after the change, was refused by the tool's permission check; T-1 has no timing.
- Round 7: 150 seeds and 5,592 writes on chunk and window borders, 272,564 reads right; a dataset with
  lost metadata, quotas on and off, whole journal and 23 cuts.
- Round 8: random histories with 2 to 3 erase domains, 200 seeds, quotas on and off, 272 restored opens and
  128 normal erases: no failed open, counters equal a recount every time.
- Round 9, with the line for W-1: 820 combinations of quotas, attributes, lost or older metadata and the
  point where the open stopped, all right. In-memory engine only.

## Accepted limits

- Another program, or another dataset, on the same file system can take the last space.
- Large metadata rows stay refused after a full metadata disk until the dataset is opened again.
- The walk for reusable room runs under the mutation lock; its cost is measured in WP-2.6.
- Shard directories are never removed.

## Round 10 (`ed2f417`)

Mergeable: 0 Critical, 0 Important, 3 Minor. W-1 is closed and its test fails without the fix. The merges of
main bring nothing that breaks the quotas.

- X-1 (Minor): the lab commands missed the crash points per record kind, and the report did not say that the
  model runs on the native plane only. Corrected in the evidence report.
- X-2 (Minor): the io_uring lab commands did not select the io_uring backend. Corrected.
- X-3 (Minor): no log was kept of the fuzz and small file system runs. The lab run keeps them.

## Round 11 (tests of the object plane)

Mergeable: 0 Critical, 0 Important, 3 Minor. The reviewer broke the code in three ways; the new tests failed each
time.

- Y-1 (Minor): the crash sweep could fail by chance at 1,000 points, for want of a crash inside an `rmdir`. The
  kinds are now required from 20,000 points on.
- Y-2 (Minor): the lab commands left the new tests out. Added.
- Y-3 (Minor): two limits of the new tests were not stated. Added to the evidence report.
