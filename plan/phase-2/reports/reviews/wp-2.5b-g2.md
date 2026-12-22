# G2 review: WP-2.5b, scrub and repair

- Reviewer: independent review agent (data integrity), 2026-12-22.
- Scope: `git diff 9cef104 915f142` (round 1) and the fixes `5390839` (round 2).
- Method: code reading, adversarial tests, switched-off parts of the fixes, and random campaigns on simulated
  backends in a cloud container. No lab run, real disk or real S3 store.
- Verdict: round 1 changes required; round 2 **approved with minors**.@R3@

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| I-1 | Important | A file whose manifest rows were all gone was not noticed: GC took its chunks and scrub said clean | Inodes are compared with manifests at open and in the manifest pass |
| I-2 | Important | A lost manifest and one journal record for the file kept the dataset closed | On a degraded open the change is given up, logged, and the old manifest dropped |
| I-3 | Important | Repair made new copies of erased data, also remotely | Sealed and erased domains are left out of repair, drain and findings |
| M-2 | Minor | A wall clock stepping back dropped the findings of a pass | The start of the pass is the lower bound |
| M-3 | Minor | Erase deleted keys on a checkpoint that might not be protected yet | It protects the checkpoint first. No test fails without this: hardening |
| M-4 | Minor | Listing findings scanned every manifest once per finding | One scan per page. The cost of repair per pack is still open |
| R2-2 | Minor | The manifest check of erased files had no test that fails without it | `erased_data_is_not_copied_again` covers it |

## Still open

None loses acknowledged data or serves wrong bytes.

| ID | Severity | Point | Owner |
|---|---|---|---|
| M-1 | Minor | A lost manifest inside a sealed domain stops GC and drain, and the file cannot be removed by a client | Purge (WP-2.5d) |
| R2-1 | Minor | GC compaction still moves chunks of erased domains to new packs. They are unreadable without the key. GC must not drop them by itself; the purge must, holding `drain_lock` | Purge (WP-2.5d) |
| R2-3 | Minor | Changes that were given up are only in the log | Server wiring of scrub |
| M-4 | Minor | Every damaged pack builds the live set of the dataset, and packs that cannot be repaired do not count for the limit of rule 7 | Before scrub is scheduled |
| M-5 | Minor | `object_model_crash_sweep` can miss its own coverage target with an unlucky seed | Tests |
