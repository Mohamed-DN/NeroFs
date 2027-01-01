# E3: the Phase 2 rules of `PROTOCOL_COMPATIBILITY.md` and their tests

- Criterion: every PC rule marked "Phase 2" has a passing test at the level of the VFS
  (`PHASE-2-PLAN.md`, E3). The list of rules is ruling Q2-16, accepted on 2026-12-20; the rows are marked
  "(Phase 2)" in `docs/PROTOCOL_COMPATIBILITY.md` since this report.
- Code: commit `4232b1525676`. Machine: cloud container, 4 cores, release build. The same
  tests run in CI on every push.
- Result: **32 rules, each with at least one passing test.** The command below ran 235 tests, 0 failed;
  `extended_model` ran by itself, see `e1-property.md`. Three rules are kept with a limit that is named in the last section; what a protocol answers on the wire is
  Phase 3 for all of them.

```text
cargo test -p nerofs-vfs --release --locked --lib -- state::tests vfs::tests::wp24a vfs::tests::wp24b \
  vfs::tests::wp24c vfs::tests::mb3 vfs::tests::v2 vfs::tests::unit vfs::tests::reads vfs::tests::damage \
  vfs::tests::object vfs::tests::wp25a vfs::tests::crash restore_epoch_separates --nocapture
```

## Rule by rule

Files are under `crates/nerofs-vfs/src/vfs/tests/`, `state` is `crates/nerofs-vfs/src/state/tests.rs`.

| Rule | What must hold in the VFS | Test |
|---|---|---|
| PC-2 | No path string; `..` at the root is the root; `.`, `..`, empty, `/`, NUL refused for new names | `unit`: `name_rules_in_order` |
| PC-3 | A name has at most 255 bytes | `unit`: `name_rules_in_order` |
| PC-4 | Cookies hold while entries come and go; a verifier of another directory is refused | `v2`: `pc4_readdir_stability_under_concurrent_mutations`; `mb3`: `cookies_are_stable_under_delete_and_insert`, `cookies_survive_reopen_and_checkpoint`, `cookie_verifier_and_bad_cookie` |
| PC-6 | A rename is all or nothing after a crash; across a boundary it is refused | `crash`: `crash_rename_is_atomic` (every I/O call, five kinds of rename); `wp24a`: `xdev_across_domains_link_and_rename` |
| PC-7 | A removed file stays readable through open handles and goes with the last one; delete-pending refuses new opens; no delete or rename against a handle that does not share it | `wp24a`: `open_unlinked_gc_hold_close_delete_pending_and_crash_reclaim`, `a_link_to_an_open_unlinked_file_is_refused`; `state`: `vfs_pc32_share_mode_blocks_conflicting_write_and_allows_read`; `extended_model` |
| PC-8 | One read never shows a mix of two writes, and never an old state | `reads`: `reads_beside_writes_give_one_state_that_is_never_old`, `a_write_during_a_read_is_seen_whole`, `a_file_cut_during_a_read_gives_its_new_end` |
| PC-10 | New names are UTF-8 without NUL; unpaired surrogates are refused | `wp24b`: `pc10_utf8_and_utf16_surrogate_rules` |
| PC-11, 12, 13 | Casefold index on NFD, spelling kept, second form of a name refused | `wp24b`: `pc11_pc12_pc13_casefold_nfd_collision_and_zero_plaintext`, `case_only_rename_and_cross_case_replace_rename`, `prop_casefold_idempotent_and_sec_unicode_collision` |
| PC-14, 88 | A switch to a casefold profile is refused while names collide, and lists them | `wp24b`: `pc14_pc88_profile_switch_preflight_refusal_and_migration`; `crash`: `crash_during_switch_profile_is_atomic`; `extended_model` |
| PC-15 | On `posix`, SMB finds the exact name, else the only match, else nothing | `wp24b`: `pc15_posix_smb_lookup_exact_unique_and_ambiguous_not_found` |
| PC-16 | The predicate for names that Windows cannot hold, and the mapping there and back | `wp24b`: `pc16_windows_illegal_names_predicate_mapping_and_refusal` |
| PC-18 | No hard link to a directory; the link count is right | `mb3`: `link_to_directory_is_refused`, `link_counts_and_last_unlink`, `rename_over_hard_link_keeps_the_other_name` |
| PC-19, 19a | The server gives the text of a symlink and never follows it | `mb3`: `symlink_roundtrip_and_limits`, `lookup_does_not_follow` |
| PC-30 | SMB locks are released exactly, POSIX locks join and split | `state`: `pc30_smb_exact_unlock_and_posix_coalesce_split`; matrix in `e4-state-manager.md` |
| PC-31 | I/O of every protocol is checked against locks | `state`: `pc31_enforcement_modes_across_protocols` |
| PC-32 | One matrix of share modes, also for requests without an open | `state`: `vfs_pc32_share_mode_blocks_conflicting_write_and_allows_read` |
| PC-33 | A conflict breaks the lease; a silent holder loses it at the deadline | `state`: `pc33_lease_break_deadline_and_pc36_webdav_expiry` |
| PC-35 | A POSIX lock breaks a write lease first, then is judged | `state`: `pc35_posix_lock_breaks_smb_write_lease_first` |
| PC-36 | A WebDAV lock covers the whole file and ends by the server's clock | `state`: `pc33_lease_break_deadline_and_pc36_webdav_expiry` |
| PC-40 | With an ACL the ACL decides, and the mode bits are its summary | `wp24c`: `pc40_mode_ignored_when_acl_present_and_chmod_sync`, `sec_acl_matrix`, `acl_crash_points_and_delete_cleanup` |
| PC-41 | What cannot be stored or enforced is refused, never dropped | `wp24c`: `pc41_fidelity_classes_and_windows_roundtrip`, `t_o3_acl_bounds_and_zero_plaintext` |
| PC-50 | Separate namespaces, SMB names without case, the optional bridge, the limits | `wp24a`: `xattrs_namespaces_casefold_bridge_limits_encryption_and_cleanup`; `extended_model` |
| PC-60 | The change counter grows with every change and never goes back | `unit`: `attribute_effects_of_create_write_setattr_and_remove`; compared after every step in `prop` and `extended_model`; `wp25c`: `restore_epoch_separates_change_values_and_cookies` |
| PC-63 | Zeros come only from recorded holes; what cannot be read is an error | `wp24a`: `sparse_punch_hole_allocated_ranges_and_allocate_policy`; `object`: `object_inv3_explicit_holes_and_unproven_range_refusal`; `unit`: `a_missing_host_range_is_corrupt_never_zeros`; `damage`: `edit_over_damaged_chunk_keeps_dataset_writable_and_reopenable` |
| PC-64 | FIFO and socket entries, device nodes only for root and only if allowed | `wp24a`: `mknod_special_files_policy_rdev_and_reopen` |
| PC-65 | `best_effort` extends with zeros, `strict` refuses | `wp24a`: `sparse_punch_hole_allocated_ranges_and_allocate_policy` |
| PC-66 | Over the quota or without room: an explicit error and no part of the write | `wp25a_limits`: `sec_quota_enforce`, `a_full_tier_refuses_writes_and_recovers` |
| PC-73 | After a crash what was confirmed is there, and no operation is half done | `e1-crash.md` |

## What the tests do not show

- **PC-7, replacing an open file.** A rename onto the only name of an open file is refused even if the handle
  shares deletion. The rule would allow it. It is refused, not done wrongly, and is settled with the SMB adapter
  (`WP-2.4c.md`). Also there: the VFS reports at the last close that the file was delete-pending, and the
  adapter removes the name.
- **PC-6, two datasets.** The test crosses the border between two erase domains. An inode id belongs to one
  dataset, so a rename between two datasets cannot be expressed in the VFS; the adapter answers it.
- **PC-33, waiting.** The state manager breaks and revokes. Holding back the request meanwhile, and the answer
  of each protocol, belongs to the adapters.
- No client took part. The parity cases (PCT-n) are Phase 3.
