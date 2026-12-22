# Security hardening — Independent G2 Review (Integrity & Security)

- Branch: `claude/project-thread-7ktru7`
- Reviewer: independent subagent, read only, with no part in writing the code.
- Scope: journal segment format 3, checkpoint cadence, NFS export options and stricter checks, connection
  handling, process hardening, ownership of the data directory.
- First verdict: 0 Critical, 0 High, 3 Medium, 5 Low; changes needed. It found no way for the change to lose
  acknowledged data.

## Findings and resolutions

| ID | Severity | Finding | Resolution |
| --- | --- | --- | --- |
| M1 | Medium | The owner file of `data_dir` was written at every start, so a full or read-only disk stopped the start. | Written only when missing; a failure is logged. The lock is on the directory and needs no write. |
| M2 | Medium | The owner file was written before the dataset id was confirmed, so a lost `dataset-id` or a wrong `data_dir` claimed the data for the wrong dataset. | Written after the VFS opened. A dataset without metadata and journal is refused over existing data. Tests `a_lost_dataset_id_does_not_change_the_owner_of_the_data`, `a_data_directory_serves_one_dataset_and_one_server`. |
| M3 | Medium | `require_reserved_port` defaults to true and no document said so; the guide said the opposite; no word on downgrade. | Secure default kept, documented as a change that may need action; downgrade stated. |
| L1 | Low | `..` of a file handle answered STALE instead of NOTDIR. | Fixed and tested. |
| L2 | Low | After an error the socket stayed open until running requests ended. | The reading half is dropped at once; tested. |
| L3 | Low | An empty version 2 segment still took one untagged record. | Created again as version 3 at open. Limit: when it is the only segment and does not start at LSN 1, it takes one record first. |
| L4 | Low | Missing tests: lock, torn version 3 header, version 2 in the structured fuzz targets, umask and descriptor limit. | The first three added. Umask, the dump flag and the descriptor limit stay without a direct test. |
| L5 | Low | Under steady load the applier loop never returned to serve a requested checkpoint. | Both loops stop at the newest record of the time they started. |

Found by another reviewer of the project and closed with M2: a start while the data disk was not mounted
replayed the journal into the empty mount point. `data-dir-marked` in `metadata_dir` now refuses that before
the replay; test `an_empty_mount_point_is_refused_before_the_journal_is_replayed_into_it`.

## Second pass (commit 7b72364)

0 Critical, 0 High, 2 Medium, 5 Low, all in or around the ownership of the data directory; the journal and
the applier were found correct at every crash point.

| ID | Severity | Finding | Resolution |
| --- | --- | --- | --- |
| N1 | Medium | With a matching owner file, a dataset that lost its metadata was created again over its old data. | The check runs with or without the owner file; test `data_without_its_metadata_and_metadata_without_its_data_are_refused`. |
| N2 | Medium | The first start after an upgrade could claim an empty mount point and then refuse the real disk. | An empty data directory is refused before the replay when the metadata knows files; same test. |
| N3 | Low | No way out when only the owner file is lost. | Documented in `CONFIGURATION.md`. |
| N4 | Low | Documents and `check` differed from `serve`. | `check` runs the owner check; documents corrected. |
| N5 | Low | The directory lock could go before the last user of the VFS. | Every user of the dataset holds the lock. |
| N6 | Low | All three directories on one unmounted disk cannot be noticed. | Documented. |
| N7 | Low | `..` answers STALE below 4096 levels in the export of a sub-directory. | Comment corrected; a depth limit stays open. |

The two Medium fixes of the second pass were checked by tests, not by a third review.
