# G2 review: damage fixes ahead of WP-2.5b

- Reviewer: independent review agent (data integrity), 2026-12-22, three rounds.
- Scope: `nerofs-storage/src/object/{manifest,tier,remote_tier}.rs`, `nerofs-vfs/src/{data,data_object,record}.rs`,
  `nerofs-vfs/src/vfs/{ops,gc}.rs`.
- Method: code reading, adversarial tests and a randomised model with injected damage, crashes and remote
  faults, all on simulated backends in a cloud container. No lab run, real disk or real S3 store.
- Verdict: round 1 (`d2ee72f`) and round 2 (`cdfedaf`) changes required; round 3 (`f3b7589`)
  **approved with minors**. Later merges of `main` do not change the reviewed files.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| C-1 | Critical | Pack ids reused after an open without the remote; GC then deleted a referenced remote pack | Ids reserved through the catalog; GC retires a remote pack by its chunks, not its id |
| C-2 | Critical | Recovery relied on a pack whose directory entry was not durable | The directory is synced at open, before indexing |
| I-1 | Important | A remote refusing access failed the dataset | Reported as `Unavailable` |
| I-2, I-3 | Important | One damaged pack stopped the drain; `W` could pass missing data | Coverage judged by live chunk; `W` held while any chunk has no copy |
| I-4 | Important | A damaged live chunk stopped GC | Its pack is left out of compaction |
| R-1 | Important | Copies made by the drain used local capacity that acknowledged writes needed | Copies exist only remotely |
| R-2 | Important | A backlog above one record's limits never drained | Several commit records; only the last moves `W` |
| R-3 | Important | Each GC pass during an outage left a copy behind | The copy is removed when its upload fails |
| R-6, M-1 | Minor | A remote object left by a crash blocked the drain | The drain takes the next free id |

Round 3 evidence, observed: model with 700 seeds, 6 configurations and 120 steps, 0 failures, and 0 with
kills between rename and directory sync; 13,606 crashes between upload, commit records and checkpoint
without a violation.

## Still open

None can lose acknowledged data except as stated. Nothing outside the tests calls `run_gc` yet.

| ID | Severity | Point | Owner |
|---|---|---|---|
| I-5 | Important | A write can be acknowledged although the local tier has no room for it; the dataset then does not open until the capacity is raised | WP-2.5a |
| N-1 | Important | Compaction whose pack id is taken by an uncommitted remote object ends the GC pass | WP-2.5b, before GC is scheduled |
| N-2 | Important | One `Unavailable` discards the packs already uploaded in that drain; on a flaky remote, copies of damaged packs accumulate as orphans | WP-2.5b |
| N-4 | Important | A read that races with pack removal can fail although the data is intact (older than these fixes) | WP-2.5b, before GC is scheduled |
| N-5 | Minor | An object of ours that rots before the upload is retried is accepted by size and footer, and `W` moves over it (F6, older) | WP-2.5b |
| N-3, M-2, R-4 | Minor | More than 64 leftover objects give `Corrupt` instead of `Unavailable`; an acknowledged overwrite of a damaged chunk is unreadable until the next checkpoint; drain cost grows with the number of live chunks | WP-2.5b |
