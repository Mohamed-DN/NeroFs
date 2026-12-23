# G2 review: WP-2.5b, scrub and repair

- Reviewer: independent review agent (data integrity), 2026-12-22.
- Scope: `git diff 9cef104 915f142` (round 1) and the fixes `5390839` (round 2).
- Method: code reading, adversarial tests, switched-off parts of the fixes, and random campaigns on simulated
  backends in a cloud container. No lab run, real disk or real S3 store.
- Verdict: round 1 changes required; round 2 **approved with minors**. Round 3, on the
  merges with the quotas and erase step 7 (`f6ca632`): **approved**, one minor point, fixed.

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

## Still open

None loses acknowledged data or serves wrong bytes.

| ID | Severity | Point | Owner |
|---|---|---|---|
| M-1 | Minor | A lost manifest inside a sealed domain stops GC and drain, and the file cannot be removed by a client | Purge (WP-2.5d) |
| R2-1 | Minor | GC compaction still moves chunks of erased domains to new packs. They are unreadable without the key. GC must not drop them by itself; the purge must, holding `drain_lock` | Purge (WP-2.5d) |
| R2-3 | Minor | Changes that were given up are only in the log | Server wiring of scrub |
| M-4 | Minor | Every damaged pack builds the live set of the dataset, and packs that cannot be repaired do not count for the limit of rule 7 | Before scrub is scheduled |
| R3-2 | Minor | Scrub rows are not part of the admission of space. With thousands of findings on a very small, full disk a checkpoint could run out of space and stop the dataset. Estimated, not tested | Before scrub is scheduled |
| M-5 | Minor | `object_model_crash_sweep` can miss its own coverage target with an unlucky seed | Tests |
