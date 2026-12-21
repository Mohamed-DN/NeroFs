# WP-2.4a G2 Integrity & Security Review

- Branch: `wp-2.4a-vfs-extended` (vs `main` at `5218236`)
- Reviewer: independent read-only `research` subagent (`4573b72d-da42-485b-a739-a5489dd40da9`)
- Initial Verdict: **Changes Requested** (3 Critical, 6 Important, 8 Minor)
- Resolution: **All Critical, all Important, and applicable Minor findings fixed before lab verification.**

## Findings & Resolutions

### Critical
1. **C-1 — `open_read_only` invoked `reclaim_orphans`** (`vfs/recovery.rs`): removed the unintended `reclaim_orphans` call from `open_read_only`; retained strictly in writable `open` after replay finishes.
2. **C-2 — `Vfs::allocate` TOCTOU could truncate files** (`vfs/ext.rs`): moved validation, `StateManager::check_io`, `end <= inode.size` check, set-id clearing, and `Record::Setattr` logging inside a single `self.begin()` (`mutation`) critical section.
3. **C-3 — `Vfs::rename` could destroy an open replacement target (`PC-7`)** (`vfs/ops.rs`): refused replacing the final link of an open regular file (`target.nlink <= 1 && open_count > 0`) with `ErrorKind::PermissionDenied` without altering the frozen `Record::Rename` wire layout.

### Important
1. **I-1 — `open_handle` vs `unlink` TOCTOU** (`vfs/ext.rs`): serialized `open_handle` under `self.lock_mutation()?` (`mutation -> overlay -> StateManager`).
2. **I-2 — `GcHolds::add_open_unlinked` before `self.log`** (`vfs/ops.rs`): moved `holds.add_open_unlinked` to immediately after `self.log(&lock, Record::OrphanUnlink(...))?` succeeds while still holding `mutation`.
3. **I-3 — `T-O4` xattr row count / metadata overhead DoS** (`vfs/ext.rs`): added `MAX_XATTR_COUNT_PER_INODE = 256`, bounded `v.range` scans to `MAX_XATTR_COUNT_PER_INODE + 1` in both `setxattr` and `listxattr`, and rejected new rows past the cap with `ErrorKind::FileTooLarge`.
4. **I-4 — `allocated_ranges` permission & unconditional checkpoint** (`vfs/ext.rs`): added `p: &Principal` + `perm::R` check, skipped `run_checkpoint(false)` when `applied_lsn == last_lsn`, and mapped `NotFound` to `Stale`.
5. **I-5 — `PendingEdit::PunchHole` chunk plaintext length check & double decrypt** (`data_object.rs`): verified `pt.len() == ext.plain_len` (returning `Corrupt` on mismatch) and read/decrypted overlapping chunks at most once.
6. **I-6 — Unbounded `orphan_range()` scan in `reclaim_orphans`** (`vfs/recovery.rs`): switched to bounded batches of 1024 entries per loop iteration.

### Minor
1. **M-1** (`vfs/apply.rs`, `record.rs`): added domain/epoch checks in `Mknod`, `PunchHole`, and `OrphanUnlink` preconditions; tightened `check_image` so `CharDevice`/`BlockDevice` require `rdev.is_some()`.
2. **M-2** (`vfs/ext.rs`, `record.rs`): verified `open_domain_xattr` returned key epoch matches `inode.key_epoch`.
3. **M-3** (`vfs/overlay.rs`): accounted `PutXattr` name + value bytes in `charged()`.
4. **M-4** (`vfs/ext.rs`): rejected `setxattr`/`removexattr` on orphan (`nlink == 0` / `Z` marker) inodes with `Stale`; required `owner_or_root` (`NotPermitted`) for symlink xattr mutations.
5. **M-5** (`vfs/ext.rs`): added `names.dedup()` after `names.sort()` in `listxattr`.
6. **M-6** (`vfs/ops.rs`): moved `src_dir.domain_id != dst_dir.domain_id` check before the `dst.child == src.child` fast return and added `target.domain_id != dst_dir.domain_id` check for replaced entries.
7. **M-7** (noted, kept): shared NFDV label/context for `SetXattr`/`RemoveXattr` is already domain-separated by outer `seal_meta_value` binding `kind` and `XattrValue` framing; kept unchanged to preserve frozen wire layout.
8. **M-8** (`vfs/ext.rs`, `vfs/tests/mod.rs`): `allocate` rejects `len == 0` with `InvalidArgument`; fixed `unreachable!` indentation in `vfs/tests/mod.rs`.

## Verified Clean
- Exact 3-line SPDX AGPL-3.0 + Plugin Exception headers on all new files; zero `unsafe`.
- `PREFIX_ORPHAN = b'Z'` has no collisions; `NFS3ERR_XDEV = 18` and `ftype` mappings match RFC 1813.
- Strict exact-consumption `XattrValue` decoding and zero plaintext leakage for encrypted xattrs and symlink targets.
- `StateManager` remains strictly a leaf lock; no lock-order inversions found.
