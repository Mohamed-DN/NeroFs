# WP-2.5d — Independent G2 Review (Integrity & Security), part A

- Branch: `claude/project-thread-m8olbr`
- Reviewer: independent subagent, three rounds (2026-12-22), read-only
- Scope: key store, key holders, erase ledger codec, `DatasetCrypto` erase calls, fuzz target, ledger check,
  and the brief `plan/phase-2/WP-2.5d.md`. **Part B (the VFS wiring) does not exist yet and needs its own review.**
- Verdicts: round 1 **CHANGES REQUIRED** (1 Critical, 10 Important, 13 Minor); round 2 **CHANGES REQUIRED** (1 Critical,
  4 Important, 9 Minor); round 3 no Critical, no blocking finding in the code, 2 Important in the brief, 6 Minor.
- The fixes for round 3 changed the brief, one doc comment and one test. They were not reviewed again.

## Critical and Important findings in the code

| ID | Severity | Finding | Resolution |
| --- | --- | --- | --- |
| C1 | Critical | After a reopen, an old wrapping key was destroyed although the rename that replaced the store might not be durable. A power loss could bring back the file that needs it | The store is written again in full before any destruction. Test `nothing_is_destroyed_before_the_opened_store_is_written_again` |
| N1 | Critical | The same gap one step earlier: a reopened store reported a tombstone that a power loss could undo, so an erased key could return | `open` makes what it read durable or fails. Test `open_refuses_a_store_that_it_cannot_make_durable` |
| I1 | Important | Two instances, or a clone, could overwrite each other's store file | Exclusive directory lock, no `Clone`; the local sealed holder is locked too |
| I2 | Important | One positive receipt could be read as "everything is destroyed" | `RollOutcome::all_destroyed`; test `one_confirmed_receipt_is_not_enough_for_destroyed` |
| I3 | Important | A failed destruction after a committed roll was an error, so callers would roll again and record wrong epochs | Destruction result is part of the outcome; `deletion_epoch` tells which roll served a deletion |
| N2 | Important | A job could never be confirmed after another erase had rolled further | `EraseJob::confirm_destroyed` keeps the epochs of its own roll |
| N4 | Important | A rebuilt job took the lowest domain id as its root | The caller passes the root |

## Important findings in the brief

All are fixed in the text; the code belongs to part B.

| ID | Finding | Section |
| --- | --- | --- |
| I4 | Access check missed operations by handle | 5.2 |
| I5, N3 | Replay of records of an erased domain | 5.5 |
| I6 | Rebuilding jobs after a metadata restore | 5.5 |
| I7 | Dataset erase could not be finished after a restart | 5.2 |
| I8 | Purge could not be resumed | 5.4 |
| I9 | Erase after a restore could remove a directory outside the domain | 5.3 |
| I10 | Exposure between a roll and the next key store backup | 5.2 |
| N5 | Format flag collision with WP-2.4c and WP-2.5a | 4 |
| R1 | The final sweep could remove a manifest that a snapshot still needs | 5.4 |
| R2 | A key store from a copy of the dataset could seal live domains before any check | 5.5 |

Minor findings were fixed, or documented as limits in the module documentation and the brief. One stays open: the
ledger check accepts the "Not defined yet" rows of `S`, `Q`, `P` and `U`, so the packages that define them must edit them.

## Security review of 19d6362

A second independent reviewer (security thread, reading only) asked for changes: 5 Medium, 8 Low.

| ID | Finding | Resolution |
| --- | --- | --- |
| M1 | Records that prove an erase were not authenticated | MAC over the whole `NFKB` file under a `K_ds` subkey (version 2); epoch 0 refused; test changes every byte |
| M2 | OpenBao: a deletion that failed half way was confirmed on retry | An absent key is created again and deleted; only a deletion that succeeded in the call is confirmed |
| M3 | Rolling a copy taken inside a roll destroyed the key in use | `InterruptedWek` record; destroyed only by `destroy_interrupted_weks` |
| M4 | A store without a directory destroyed keys with nothing saved | A decoded copy is read-only; `init` requires a directory |
| M5 | `create_domain` did not prove the holder | It unwraps `K_ds` first |
| Test gap | Directory sync failing after the rename | Fault injection; `directory_sync_that_fails_after_the_rename_loses_no_key` |
| L1 | Lock file opened without `O_NOFOLLOW`, and removable | `O_NOFOLLOW` added. Still a file: the store and the local holder may share a directory and need two locks |
| L2 | Writer could exceed the size the reader accepts | Same limit for both |
| L3 | Rewrapped keys not checked before the old epoch goes | Unwrapped and compared before the commit |
| L4 | OpenBao answers 400 for a missing key | The key is looked up, and `NotFound` reported; the mock answers 400 too |
| L6 | Removal of a failed store not synced | Synced before `WEK_1` is destroyed |
| L7 | No directory sync outside Linux | Done on all Unix systems; still nothing on others |
| L5, L8 | Two `init` calls for one dataset in different directories; audit findings F10 and F12; confirmation over lab HTTP | Open. L8 belongs to the OpenBao transport work |

Second look at 38daf22: M1 to M5 confirmed fixed, no Critical, High or Medium finding, seven Low. A follow-up commit
fixes three of them: an unclear `create_wek` error is cleaned up (N1), `init` and `create_domain` verify the wrapped
key (N5), and a store with an unknown `ro_compat` flag is refused (N7). N2, N3, N4 and N6 are listed in the brief,
§5.2, to be settled before automatic retries exist.

## Checks by the author

Run in a cloud container, not on the lab VM, so this is **not** the G1/G3 gate:

- `cargo fmt --check` and `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo test --workspace`: 910 passed, 3 failed, 1 ignored. The 3 failures are in `nerofs-server/tests/process.rs`; they
  read `/proc/net/tcp6`, which the container lacks, and fail the same way on `main` at `a3524e2`.
- `cargo fuzz run`, 60 s each: `erase_record` 8,433,035 runs (before the security review; its code did not change since),
  `key_store_record` 9,544,915 runs, no crash.
- Mutants by hand, first round: five, one of which survived until its test was strengthened. After the security review:
  eight (no MAC check, no rewrite at open, no rewrite before destroying, destroy or ignore an interrupted epoch, forget
  an unconfirmed one, no holder proof, absent counts as confirmed), all killed.

## Part B, first slice (F5 and the key store interface)

Reviewed: `717730d` and `30e1270`, as merged in `2fb3344`. Independent reviewer, own copy of the repository.
Verdict: **approve**, no Critical or Important finding, seven Minor ones. All seven are fixed in the commit that
adds this section; that commit itself was checked by its author only.

| # | Finding | Fix |
|---|---|---|
| M1 | Chunks were sealed under the default key epoch, whatever epochs the domain had (not reachable yet) | `DatasetCrypto::write_epoch`: the newest registered epoch of the domain; tested with epoch 2 |
| M2 | The limit of interrupted rolls was reported as a retryable error, and the trait did not show the state | `NotPermitted`; `DomainKeyStore::interrupted_epochs` |
| M3 | One interrupted epoch that failed kept the retired ones from being tried | Both steps run, then the first error is returned |
| M4 | Six mutants survived | Tests for each; all are killed, and so is one for M1 (seven run, cloud) |
| M5 | Comments that claimed more than the code does; truncate, punch and the journal were not tested | Comments corrected, tests extended |
| M6 | No way back from a failed commit through the trait | `reopen`, which keeps the directory lock |
| M7 | The error for a lost manifest did not name the file | It names the inode |

Open from M6: the hook between the commit of a roll and the destruction (brief §5.2) comes with the roll step.

### Second look at the first slice

The fixes above were reviewed again, up to `33c4618`. Verdict: **approve**, with four remarks, all fixed in `ccdd9d1`:
`reopen` refuses an older copy of the store and another directory at the same path, `needs_reopen` shows a
store that is blocked although its roll stands, and a test covers a failure after the rename.

## Part B, steps 3 to 6 (records, domains, seal, key deletion, old backups)

Reviewed: `ccdd9d1..5ec793a`. Independent reviewer, own copy of the repository, with tests of their own: random histories
with an old backup, random crashes, four threads against running erases. Verdict: **changes required**: no Critical, two
Important and nine Minor findings. No way was found to read or change sealed or erased data, or to bring a key back.

| # | Finding | Fix |
|---|---|---|
| I1 | A directory of an erased domain that the replay removes left `R` rows behind. A profile switch, in the journal or later, then failed, or the backup did not open | The removal takes every `D`, `R` and `C` row of the directory along, also in a read-only open. `directories_removed_in_an_old_backup_leave_no_names` |
| I2 | A live domain inside an erased one, which two backups of different age can produce, was refused after the open had written, and the backup could never be opened | It is erased with the domain around it (ADR-0014 D1). `a_domain_inside_an_erased_one_goes_with_it` |
| M1 | Nothing checked that the data store and the `Vfs` share one key context | `DataStore::key_context`, compared at open |
| M2 | A key context without a live key of the store was accepted | Compared at open |
| M3 | Only the key deletion opened a blocked store again | One helper for every change of the store; the simulated store is as strict as the real one |
| M4 | Unused keys fill the key store, with no way to see or delete them | `unused_keys`, `delete_unused_key` |
| M5 | A read-only open listed the root of an erased domain and answered `Corrupt` for it | The entry is hidden |
| M6 | A dataset whose first domain is only in the journal opened without its key store | The journal is checked too |
| M7 | One job that could not be sealed stopped all others | Reported for that job; only a failed dataset ends the call |
| M8 | Six guards had no test: the wait for running operations at the seal, the second check of the directory, a key that is back after `Destroyed`, the limit of domains, the open directory, the rename over a domain root | One test for each |
| M9 | The status line of the brief was out of date | Corrected |

For the next steps, noted in the brief (§5.4, §8): the purge must not lose the receipt, and a key that was deleted
again needs a new roll.

Checks by the author, in a cloud container and not on the lab VM: `cargo test --workspace` 1018 passed, 0 failed,
1 ignored; `cargo fmt --check`, `cargo clippy -D warnings` and the four policy scripts clean. 22 mutants of the new
code by hand, all killed. The reviewer's random tests, run again on the fixed code: no failure.

### Second look

The same reviewer checked `c65f27f`. Verdict: **approve**, no Critical or Important finding, six Minor ones, all fixed in
the commit that adds this section. That commit was checked by its author only: five mutants, all killed.

| # | Finding | Fix |
|---|---|---|
| N1 | A directory of an erased domain that becomes a live domain during the replay kept rows of old names, and an index rebuild over it failed. Needs an engine copy older than the journal | `SET_DOMAIN` takes them along too |
| N2 | A read-only open still served, by inode, a live domain nested in an erased one | Barred with it |
| N3 | No test for the lock that keeps `delete_unused_key` away from a domain under creation | Test added |
| N4 | No test that a failed dataset ends `advance_erases` | Test added |
| N5 | After a write in doubt, `unused_keys` could miss a key | It reopens the store first |
| N6 | The rule that an erase is recursive is in ADR-0014 D1, not D6 | Corrected |

### Third look

The same reviewer checked `c42e48d` and the merge of `main`, `7bad99f`. Verdict: **approve**, N1 to N6 resolved, nothing of
either side lost in the merge. Three Minor notes: the errors of `unused_keys` were not all documented (fixed); no test
with the real key store for a key whose *creation* was in doubt (open, step 9); a caller that polls `unused_keys` without a
pause slows down writers (to limit when the server offers that call).

## Part B, step 7 (key roll, receipt)

Reviewed: `b0ee74b`, by another independent reviewer, with faults injected at every call of the key holder and random
faults on the real key store file. Verdict: **changes required**: no Critical, four Important and nine Minor findings. No
false `Destroyed`, no lost wrapping key and no state without a way out was found.

| # | Finding | Fix |
|---|---|---|
| I1 | With a holder that cannot confirm, a failed copy or destruction was never tried again, and the receipt did not say so | An error of the holder is no answer: it is reported, tried again and named (`WrappingKeyNotDestroyed`), and the roll is recorded only after an answer |
| I2 | A clock that was ahead when the keys were deleted delayed the roll until it caught up | A deletion in the future makes the roll due |
| I3 | An erase that waited for a confirmation delayed the roll of new ones by up to 24 h | Separate pauses |
| I4 | The receipt said "no key opens" before `Destroyed`; a cancelled erase had no gap; the interrupted rolls that block a new one were not named; a rebuilt erase showed an invented request time | Text of row 5, `EraseGap::Cancelled`, interrupted rolls named while a roll is due, own wording for rebuilt erases |
| M1 | After a commit in doubt the wrapping key was rolled twice | The store is reopened before anything is read from it |
| M2, M3 | Times were taken before the holder's work: too early in the receipt, and too short a pause | Taken after it |
| M4 | A restart hid that no copy of the key store had been saved | The server saves one at the next call and names the gap until then |
| M5 | A failed seal or deletion gave no time for the next try | After one minute |
| M6 | Error texts of the copy hook went into the receipt | Errors are no longer recorded |
| M7 | The copy hook runs under locks, undocumented | Documented |
| M8 | `EraseJob::next_action` was a second, unused schedule | Removed |
| M9 | Missing tests | Added |

Checks of the fixes by the author, in a cloud container and not on the lab VM: `cargo test --workspace` 1059 passed, 0 failed,
1 ignored. 29 mutants of the reworked code by
hand: 27 killed. One survivor was an equivalent condition, which is gone. The other asks whether *any* instead of *all*
domains of an erase are destroyed; after a roll the key store gives the same answer for all of them.
`crates/nerofs-server/tests/erase.rs` runs an erase on real files with the real key store: a full copy from before the
erase opens the data until the roll and not after it.

Not reviewed or tested yet: OpenBao, and crashes inside
`set_directory_domain` and `delete_unused_key`. They belong to step 9 of the brief.

The merge of `main` = `79eba71` (damage fixes) needed no change by hand: `keep_part` there already uses the newest key of the
file's own domain. Checked by the author in a cloud container: 1060 passed, 0 failed, 1 ignored. The reviewer has also
looked at `c42e48d` and `7bad99f` and approved them; the one open remark, incomplete error documentation of
`unused_keys`, is fixed with step 7.

### Second look at step 7

The same reviewer checked `54c786a`. Verdict: **changes required**: no Critical, one Important and four Minor findings, 12 of the
first 13 resolved. All five are fixed in the commit that adds this section.

| # | Finding | Fix |
|---|---|---|
| N1 | With a holder that cannot confirm, the answer to an old roll stood in for one that never came: after a restore of key store and holder together, or a confirmation that failed half way | The key store says whether an answer is missing (`destruction_pending`), also after a restart. The holder is asked and the receipt names it until then |
| N2 | A saved copy of the key store lacks domains created later, and the dataset does not open with it | A new domain makes the copy count as missing, so the next call saves one |
| N3 | The receipt called for the administrator although the next roll could still work alone | Only when a roll is refused, or when one has passed the interrupted ones |
| N4 | With a holder that cannot confirm, one confirmation was not always enough | An interrupted epoch that the holder does not have is forgotten after the next roll |
| N5 | A failing copy was tried twice in a call and also blamed on another erase | Once, for the erase that needs it |

Checks by the author, in a cloud container and not on the lab VM: `cargo test --workspace` 1086 passed, 0 failed,
1 ignored, with `main` = `79eba71` merged in. 12 mutants of these fixes by hand, all killed.

### Third look at step 7

The same reviewer checked `745d9d1`. Verdict: **approve**, N1 to N5 resolved. Two Minor findings, fixed in the commit that adds this
section and checked by the author only (six mutants, all killed): a dataset that runs from the copy that a roll saved now has
the old epoch destroyed and gets a new copy although no erase waits, and a new erase names an interrupted roll that an earlier
one has already passed.

## Crash matrix of the first four transitions

Reviewed afterwards, see the next section. `erase_crash_matrix` lets the process die at a random access to the journal, the metadata engine, the
packs, the key store or its holder while an erase is requested, sealed, loses its keys, or has its wrapping key rolled. Every
other run dies again while it opens. The key store is simulated here. By the author, in a cloud container and not on the lab VM:
5000 seeds for each transition in a release build without a failure (200 in the normal test run). Mutants that log the
deletion before it happens, that do not make a request or a step durable, or that always claim `Destroyed` are killed by it;
a deletion without the checkpoint before it is only caught by its own unit test, because recovery copes with that
as well. `cargo test --workspace`: 1089 passed, 0 failed, 1 ignored.

### Crash matrix and `2d15fb9`: independent look at `db5a2a4`

Verdict: approved, with no Critical or Important finding and four Minor ones. The fixes are checked by their author only.

| # | Finding | Fix |
|---|---|---|
| M1 | The matrix took each step in a call of its own. Production takes them all in one, and a deletion moved before the seal there went unnoticed | `erase_crash_matrix_in_one_call`: one call, then up to three more crashes while the dataset opens, the erase goes on and an administrator confirms the key store |
| M2 | The matrix did not check where its crashes landed: without any crash in the key store it still passed | Each kind of access must be the last one in at least 2 % of the runs. Survivors are also looked up by name |
| M3 | A key store that cannot be reopened was not reported when no erase waits | It is reported for the last rolled erase |
| M4 | The simulated key store was stricter or looser than the real one in three rules | Aligned |

Mutants for these: no report (M3), deletion before the seal (M1), no crash in the key store (M2). All killed.

### A real OpenBao server

`erase_key_holder_destroy_confirmed`, run by `scripts/openbao-lab.sh` with OpenBao 2.7.4 on PostgreSQL. Code and script were
read and approved in the review of steps 8 and 9 below; the reviewer had no Docker and did not run them. A
database trigger makes the server fail between the two writes of a key deletion.

- The server answers 400 to the deletion and 404 for the key from then on, while the bytes of the key are still stored.
- The erase stays at `KeysDeleted`, also after a restart and a second failure. That second try replaces the stored bytes.
- When the server works again, both entries go, and only then does the receipt say `Destroyed`. The old copy of the dataset does not open.
- `encrypt` with a missing key creates it if the token may. `wrap` now looks the key up first, and the policy in the script
  refuses the creation (403).

A mutant that takes the 404 as proof is killed by the live test, and one without the lookup by the mock test.

Checks by the author, in a cloud container and not on the lab VM, with the quotas (`b942b07`) and the backup tool (`2c5dec0`)
merged in: `cargo test --workspace` 1171 passed, 0 failed, 3 ignored; both matrices with 1000 seeds in a release build.

## Part B, steps 8 and 9 (purge, restore after an erase, reachability)

An independent reviewer checked `9da2fef`, and with it `c1f8303` and the OpenBao test. Verdict: **approved after fixes**. No loss
of data outside the erased domains, no erased data that comes back and no wrong claim about keys. No Critical, three Important
and five Minor findings.

| # | Finding | Fix (`9757bc5`) |
|---|---|---|
| I1 | `Purged` read as if the chunks were gone too, while GC removes them later | ADR-0014 D7 and D9 row 15, table 2 of the receipt and the brief say that the encrypted chunks go with later GC |
| I2 | One damaged inode row stopped every purge, and with it every restore | The purge goes past it, removes everything readable, then names the inode. A restore is let through if the keys are gone and nothing readable is left |
| I3 | A step could read any number of rows while it held the mutation lock | Rows only looked at count against a budget, a file that is done is jumped over, root directories are read by pages |
| M4 | No test noticed when the cleanup of snapshots ran during a purge | A test that holds the guard, and a debug assertion in each step |
| M5 | Neither half of the check of stored roots had its own test | `a_changed_root_is_noticed_after_an_erase` |
| M6 | Two precautions can be removed without a failing test | The brief no longer claims a test for them. The code stays |
| M7 | Rows without an inode after a replay could not be reproduced | Wording of the brief |
| M8 | Names and wording in the documents | Corrected |

The reviewer's stress test with writers, snapshots and GC around erases was taken over
(`erases_among_writers_snapshots_and_gc`).

### Second look at steps 8 and 9

The same reviewer checked `9757bc5`, compiled at `fb76593`. Verdict: **approved**, the Important findings resolved. Five Minor
findings, handled in `329e615` and in the merge that adds this section, and checked by the author only:

| # | Finding | Fix |
|---|---|---|
| 1 | No test with the keys gone and readable rows left before a restore | Added to `a_restore_waits_for_the_purge` |
| 2 | Pages of root directories were never crossed in the model test | Small pages in the tests of the crate, and a harder case for the budget test, which small pages had weakened |
| 3 | With quotas on, a damaged live row also stops the recount, without a name | The error names the inode, the test runs with quotas too, the brief says that the usage stays until the repair |
| 4 | A short page counted as the end of a prefix | Only an empty page does |
| 5 | The search for rows without an inode has no budget | Known limit, stated in the brief |

Mutants by the author: 12 against `9757bc5`, nine killed. The three alive were the two of findings 1 and 2, which the new tests
kill, and a restore that does not look whether the state is still `Sealed`: the readable rows of such a domain refuse it anyway.
At `329e615` one more is alive, with the same answer in the end: a restore that searches again although the purge is recorded.

Checks by the author, in a cloud container and not on the lab VM, at `329e615`: `cargo test --workspace` 1294 passed, 0 failed,
3 ignored; the three crash matrices with 1000 seeds in a release build passed.

### Lab run and merge of steps 8 and 9

Merged as `42fcfc5`. On the lab VM, on exactly that tree: `cargo test --workspace` 1316 passed, 0 failed, 3 ignored; release
`nerofs-vfs` 493 passed; the crash matrices with 1000 seeds, 3 passed.

By the author, in a cloud container: `cargo fuzz run` for 600 s each, without a crash: `erase_record` 94,978,279 runs,
`key_store_record` 125,810,788, `vfs_record_v2_decode` 7,280,694. A roll of the key store with 4 096 domains took at most 26 ms in
five runs with the sealed key file. The same roll on the lab VM (T-B7) belongs to WP-2.6.

On the lab VM at `87a70a7` (T-F1), without a crash: `erase_record` 29,317,111 runs, `key_store_record` 34,819,925,
`vfs_record_v2_decode` 1,958,826.
