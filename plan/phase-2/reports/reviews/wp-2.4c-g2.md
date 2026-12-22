# WP-2.4c — Independent G2 Review (Integrity & Security)

- Branch: `wp-2.4c-acl-model`
- Reviewer: independent subagent, read only, with no part in writing the code; a second pass checked the
  fixes.
- Scope: `plan/phase-2/WP-2.4c.md`, `crates/nerofs-metadata/src/{acl,schema}.rs`,
  `crates/nerofs-core/src/principal.rs`, `crates/nerofs-storage/src/{backend,native}.rs`,
  `crates/nerofs-vfs/src/{record,data_native}.rs`,
  `crates/nerofs-vfs/src/vfs/{acl,perm,ops,ext,profile,overlay,apply,mod}.rs`,
  `crates/nerofs-vfs/src/vfs/tests/wp24c.rs`, `fuzz/fuzz_targets/acl_decode.rs`.
- First verdict: 0 Critical, 2 Important, 7 Minor. Second pass: both Important closed, no new Critical or
  Important, 3 Minor gaps.
- Final disposition: every finding is fixed or, where the behaviour is intended, documented.

## Findings and resolutions

| ID | Severity | Location | Finding | Resolution |
| --- | --- | --- | --- | --- |
| I-1 | Important | `acl.rs`, `apply_chmod` | A chmod that leaves the owner without a right others have (0044) kept its own earlier `OWNER@` DENY when a named grant followed: the ACL grew by one ACE per call until chmod failed at 128. Three unit tests failed on it as well. | An `OWNER@` DENY is kept only for rights that the new front ACEs do not decide; test `chmod_never_revives_a_named_grant` repeats 0044 and alternates 0077/0000. |
| I-2 | Important | `schema.rs`, `vfs/apply.rs` | No format feature bit: an older binary would open the dataset and enforce the mode instead of the ACL (TM-PE-07). | `INCOMPAT_ACL = 1 << 3`, set in the transaction that stores the first ACL row, never cleared (R-2.4c-13); test `first_acl_marks_the_format`, live and by replay. |
| M-1 | Minor | `acl.rs`, R-2.4c-4 | "chmod never revives a named grant" does not hold over two chmods when the first gives the class the right. | Intended; ruling and doc comment limited to one chmod, consequence stated. |
| M-2 | Minor | `acl.rs`, R-2.4c-6 | `READ_ATTRIBUTES` is stored but not enforced and not listed; `S-1-3-2..4` were stored as plain SIDs although Windows gives them a meaning. | Ruling completed; the three SIDs are refused (`UnsupportedSid`). |
| M-3 | Minor | `perm.rs`, R-2.4c-7 | An owner can grant itself `DELETE` and remove its file from a directory it cannot write. | Intended (RFC 7530 §6.2.1.3.2); residual risk recorded in the ruling and TM-PE-07. |
| M-4 | Minor | brief | Recursive propagation (PC-43) neither done nor deferred. | Deferred to the SMB adapter (Phase 3) in the brief. |
| M-5 | Minor | `wp24c.rs` | Hole punching, allocation, xattr list and removal, `lookup_smb_compat`, truncate, times and cross-parent directory moves had no test with an ACL. | Test `acl_covers_the_extended_operations`; `posix` compat lookup in `acl_directory_rights`. |
| M-6 | Minor | tests | Read-only open, preconditions, rmdir and replacing rename crash points, casefold rename cleanup and `deleteacl` by a delegate untested. | Tests `read_only_open_enforces_unapplied_acls`, `acl_record_preconditions`, `casefold_rename_removes_the_replaced_acl`; two more crash steps; delegate case added. |
| M-7 | Minor | tests, docs | The plaintext scan had no positive control; the design document listed `A` as reserved. | The scan must find the marker on a plain dataset; document updated. |
| R-1 | Minor | second pass | The format bit was not tested on the replay path. | Added to `first_acl_marks_the_format`. |
| R-2 | Minor | second pass | Casefold rename cleanup untested; orphan reclaim is not a crash-point step. | Casefold test added. Orphan reclaim stays covered by its normal path only (`acl_replay_and_cleanup_on_object_data`). |
| R-3 | Minor | second pass | A sequence of chmods can add 6 ACEs, not 5; 122 + 6 = 128 just fits. | Stated next to `MAX_MODE_ACES` and in R-2.4c-2. |

## Checked and found correct

Inode and ACL are read from one view, and under the mutation lock for changes; a corrupt ACL row is an
error, never a fallback to the mode; only uid 0 bypasses an ACL; ACL and inode travel in one record; every
final removal deletes the row; rows and journal bodies are sealed on encrypted datasets with the key in the
associated data; the codec is strict and canonical.
