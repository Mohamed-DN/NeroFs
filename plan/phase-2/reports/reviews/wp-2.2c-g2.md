# G2 review: WP-2.2c, object mode, encryption and S3 copies in the server

- Reviewers: independent review agents, one for the data path and one for the server, keys, S3 and documents,
  2026-12-22 and 2026-12-23. A separate security review read the branch at `b8d02f9`, `cf18d4f` and `46d707b`.
- Method: code reading, adversarial and randomised tests, changes made to the code on purpose to see whether a test
  notices, killed processes, and fake S3 and OpenBao servers, all in cloud containers. The lab run came after the
  reviews.

## Rounds

| Round | Commit | Verdict |
|---|---|---|
| 3 | `c9d5edb` | Changes required: one Critical, five Important |
| 4 | `b8d02f9` | Changes required |
| 5 | `cf18d4f` | Changes required: four Important |
| 6, server | `46d707b` | **Approved**, four Minor |
| 6, data path | `46d707b` | Changes required: three Important |
| Security | `b8d02f9` | Changes required: two High |
| Security | `46d707b` | **Approved** for the lab, may merge after it. Object mode must not be offered before the change for small writes |
| 7, data path | `d71ae76` | **Approved**, one Minor |
| 7, server | `d71ae76` | Changes required in documents only: one Important |
| Security | `d71ae76` | **Approved**, two Low |

## Critical and Important findings

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| A-1 (3) | Critical | A chunk manifest was one metadata value. A write that made it larger than 16 MiB was acknowledged and the dataset never opened again | `manifest-size-g2.md` |
| A-2 (3) | Important | Small writes beside a damaged chunk were stored one by one and took more than was admitted, so that the replay met a full disk | They are stored together again: `small_writes_beside_a_damaged_chunk_stay_within_what_was_admitted` |
| A-3 (3) | Important | A store that refuses uploads held the locks of the drain without a time limit | `a_slowly_refusing_store_ends_the_batch` |
| A-4 (3) | Important | Local fragments were not reclaimed while the store was down | The local tier is collected first and without the store: `local_fragments_are_reclaimed_without_the_store` |
| A-5 (3) | Important | A spare pack could go although the other copy of a chunk was damaged | The other copy is verified: `a_spare_pack_stays_with_the_only_good_copy_of_a_revived_chunk` |
| B-1 (3) | Important | An interruption between the format record and the name profile left a dataset that opened with the wrong name rules | The change is finished at the next start |
| R4 | Important | Local compaction made the bucket grow, and the chunk lists that a checkpoint writes were not counted | `the_store_holds_each_chunk_once`; the space admission counts the lists |
| H1 (security) | High | Each read copied the whole chunk list of a file, so that many reads at once of a file in many pieces took gigabytes | Readers share the list, and an edit finds its place by binary search |
| H2 (security) | High | The chunk lists were not counted against the metadata disk | The same as R4 |
| R5A-1 to 3 | Important | The list of a file that grows by holes, changes logged during a checkpoint, and a refused truncate were counted wrongly, so that a full metadata disk failed the dataset | Counted: `large_manifests.rs` |
| R5B-1 | Important | One answer of the S3 store with a huge length stopped the server | Every answer, errors and listings too, has a byte limit before memory is taken |
| R6-A1 | Important | Growth below about 1.2 TiB for each file was still neither counted nor refused | A file that grows is refused without room, also with a short list: `files_that_grow_by_holes_never_fail_the_dataset` with 20,000 files |
| R6-A2 | Important | A merge left two functions that create the metadata file. The second one failed on a file system without hard links | One is left, that of `main` |
| R6-A3 | Important | A nearly full metadata disk with snapshots sometimes failed the dataset | Two causes, both also on `main`: the cleanup of a deleted snapshot beside a long read, and a compaction at the open that filled gaps in the file. The tests in `wp25c_space.rs` cover both |

| R7-B1 | Important | `nerofs-backup` refused the whole configuration if one dataset was encrypted, in object mode or copied to S3, so the other datasets lost their backup too. The documents did not say so | It leaves out only that dataset, saves the others and then fails: `test_a_dataset_with_other_settings_does_not_cost_the_others_their_backup`; documents and alerts say it |

## Minor points of rounds 6 and 7 and of the security reviews

- Two names for one directory are noticed also while the key holder or the store of one dataset is refused.
- A key holder whose disk is not mounted stays closed if a dataset has its keys there. Before, a new key file was started
  with a warning only.
- A key file or key-store record that a newer version changed is refused, instead of being written again without what that
  version added.
- After a failed write of the key file, memory and file hold the same keys.
- A pack that is recorded a second time leaves no places of its old content in the catalog, and an older pack with the same
  chunk serves it.
- A key that is destroyed again after a failed sync is reported as gone only once the directory is synced.
- An OpenBao server that never answers is named, with the time limit.
- New tests where a deliberate change went unnoticed: uploads of what only a snapshot has, and room for the chunk list
  when a hole is punched or a file is cut. A test of an erase with a store was added: the erased data leaves the bucket.

Accepted as they are:

- An encrypted dataset made by a build of this branch from before the change of the name hash (ADR-0014 A2) opens and hides
  its old names. No release wrote one, and none was offered.
- `RemoteTurns` wakes all waiters. No test fails if it wakes one, because the system happens to wake the longest waiter.
- After an erase, an object whose dead part is below one percent is not written again, so encrypted data without its key can
  stay there. This is the rule of the remote collection for every object.

Open, for a later change:

- An object dataset that has filled its `local_capacity_gib` raises no alert; writes get "no space".
- An S3 error such as HTTP 400 while data that only the store has is read counts as a disk error in the health report.
- No test fails without the room that a repair holds for its new pack, without the key store being held open while a dataset is
  open, or without the warning for a new key file.

## Measurements

Cloud container, single runs, so orders of magnitude only. Object mode, 300 small writes in the journal, time to open
after a crash, before and after the change that searches the chunk list instead of walking it:

| Chunks in the file | Before | After |
|---|---|---|
| 200,000 | 2.1 s | 0.38 s |
| 1,000,000 | 33.6 s | 2.0 s |

A read of 4 KiB takes about 8 µs with 1,000,000 chunks.

## Runs

Cloud container, all features, with the tests for a full disk on file systems of 16, 24 and 512 MiB: 1763 passed, 0 failed, 12
ignored. In the first run 14 of them failed because they filled the same 16 MiB file system at the same time; each
passed with one of its own, three of them in the release build. After the fixes of round 7 the storage, security, server and
backup tests and the related tests of `nerofs-vfs` ran again and passed; the whole suite runs in CI.

Lab, 2026-12-23, on the tree of the merge `b7e6c67`, as its operator reported it:

- Whole suite: 1833 passed in release and 1816 in debug, 0 failed. `s3` 114, `io-uring` 127 and 15, package 26 checks of 26.
- Small file systems: 12 of 12 on 16 MiB and 15 of 15 on 24 MiB; "accepted 123, refused 101" on 512 MiB. Full datasets: 4 of 4.
- 2,000 SIGKILLs inside the garbage collection, every file checked after each.
- The live tests for OpenBao and S3, and three runs of the server with both, 60 SIGKILLs in all: no readable content on disk or in
  the bucket, and every file read back from S3 after the local packs were deleted.
- At first 20 server tests and the first runs with both services failed, because the keys lay in directories that the group
  could write to or that another user owned; the server refuses those on purpose. They passed after the permissions were
  corrected. The tests now set the permissions of their directories themselves.
  (A later run in a cloud container with umask 0002 found 21 such tests.)

## Open

- Small writes still store about 1 MiB each. Until that change is in, object mode is not offered.
