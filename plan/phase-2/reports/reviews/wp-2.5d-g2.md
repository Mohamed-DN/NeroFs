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

## Checks by the author

Run in a cloud container, not on the lab VM, so this is **not** the G1/G3 gate:

- `cargo fmt --check` and `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo test --workspace`: 906 passed, 3 failed, 1 ignored. The 3 failures are in `nerofs-server/tests/process.rs`; they
  read `/proc/net/tcp6`, which the container lacks, and fail the same way on `main` at `a3524e2`.
- `cargo fuzz run`, 60 s each: `erase_record` 8,433,035 runs, `key_store_record` 10,444,751 runs, no crash.
- Five mutants of the key store by hand: open or destroy without writing again, destroy a later epoch, forget an
  unconfirmed epoch, `all_destroyed` always true. One survived at first (later epoch); its test was strengthened, and
  all five are now killed.
