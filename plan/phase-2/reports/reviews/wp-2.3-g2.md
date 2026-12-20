# G2 Review — WP-2.3 Unified State Manager

- Branch: `wp-2.3-state-manager`
- Date: 2026-12-20
- Reviewer: independent read-only subagent (`716fb695`)
- Initial verdict: `NEEDS-FIX` (3 Critical, 6 Important, 6 Minor, 2 Nit)
- Final disposition: **Approved after fixes** (verified on `nerofs-lab`: `nerofs-vfs` 222/222,
  all workspace tests, clippy default + `--all-features`, rustfmt, cargo-deny, repo checks,
  shellcheck green)

## Findings & Dispositions

### Critical
1. **`MonoInstant` does not implement `Add<Duration>` (`state/mod.rs`, `state/leases.rs`)** —
   **Fixed.** Replaced `now + d` / `now + break_deadline` with `checked_add`, saturating to
   `MonoInstant::from_nanos(u64::MAX)` on overflow.
2. **`state/tests.rs` used non-existent `MemDir`, stale `Vfs` signatures, and lacked test-module lint allows** —
   **Fixed.** Added `#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "state manager unit tests")]`;
   switched to `SimDir::new()` passed by value; fixed `Vfs::create` (4 args) and `Vfs::setattr` (3 args).
3. **`rename` omitted `IoMode::Delete` check on replaced non-directory target (`vfs/ops.rs`)** —
   **Fixed.** Added `check_io(d.child, ByteRange::WHOLE_FILE, IoMode::Delete, ...)` when `replaced`
   is a non-directory; covered by `vfs_pc32_share_mode_blocks_conflicting_write_and_allows_read`.

### Important
4. **`T-O8` `max_locks` bypass on `PosixRange` middle unlock (`state/locks.rs`)** —
   **Fixed.** `LockTable::unlock` now takes `max_locks` and rejects a split that would exceed
   `max_locks` with `ErrorKind::NoSpace` without dropping the existing lock; covered by
   `posix_middle_unlock_split_respects_max_locks`.
5. **`setattr_with` called `check_io` before `check_setattr_rights` (`vfs/ops.rs`)** —
   **Fixed.** Moved `IoMode::Truncate` `check_io` after `check_setattr_rights`; covered by
   non-owner assertion in `vfs_pc32_share_mode_blocks_conflicting_write_and_allows_read`.
6. **`SmbRange` fell back to `LockOwner` when `open_id` is `None` (`state/locks.rs`)** —
   **Fixed.** Removed `LockOwner` fallback for `SmbRange` when `open_id` is `None`; covered by
   `smb_same_owner_different_open_and_none_open_id_conflict`.
7. **Lease holder could clear a pending break via `grant_lease` (`state/leases.rs`)** —
   **Fixed.** `grant` refuses to wipe out an in-flight break (`breaking_to.is_some()` returns
   `StateConflict::LeaseBreakPending`); covered by
   `grant_lease_during_pending_break_preserves_break`.
8. **Poisoned mutex failed open in `check_io` and `test_lock` (`state/mod.rs`)** —
   **Fixed.** `check_io` fails closed with `Err(StateConflict::ShareViolation)` on mutex poison.
9. **Zero-length `read_with`/`write_with` triggered lease breaks; `read_with` ran `check_io` before `failures.check_data()` (`vfs/ops.rs`)** —
   **Fixed.** In `read_with`, moved `self.inner.failures.check_data()?` before `check_io` and
   skipped `check_io` when `len == 0`. In `write_with`, skipped `check_io` when `written == 0`.
   Zero-byte assertions added in `vfs_pc32_share_mode_blocks_conflicting_write_and_allows_read`.

### Minor
10. **`lock_range` missing `OpenEntry.owner == owner` check for `SmbRange` (`state/mod.rs`)** — **Fixed.**
11. **`ack_lease_break` did not purge expired deadlines first (`state/mod.rs`)** — **Fixed.**
12. **`ByteRange::bounded` overflow behaved as unbounded (`state/types.rs`)** — **Fixed** (clamps
    overflowing length cleanly).
13. **`tp4_exhaustive_lock_conflict_matrix` omitted same-owner different-`OpenId` (`state/tests.rs`)** —
    **Fixed** via dedicated `smb_same_owner_different_open_and_none_open_id_conflict` test.
14. **`StateConfig` hardcoded to `Default` in `Vfs::open` / `open_read_only` (`vfs/recovery.rs`)** —
    **Deferred** to Phase 3/5 protocol wiring (tracked in `e4-state-manager.md`).
15. **Structured `StateConflict` flattened to `ErrorKind::PermissionDenied` in `ops.rs` / `lock_range`** —
    **Deferred** to Phase 3/5 protocol adapters (tracked in `e4-state-manager.md`).

### Nit
16. **`unreachable_pub` inside private `state` submodules (`leases.rs`, `locks.rs`, `opens.rs`)** —
    **Fixed.** Tightened internal item visibility to `pub(super)`.
17. **`PC-35` lease-break-first only runs for `PosixRange`** —
    **Accepted** per `PC-35` scope; revisit for `SmbRange`/`WebDavWholeFile` in Phase 3/5.

## Verified Clean Checks (Reviewer)
- `StateManager` holds only `Arc<dyn Clock>`, `StateConfig`, `Mutex<StateInner>` (strict leaf lock).
- `PC-32` bidirectional deny matrix exact.
- `PC-33` monotonic break tightening and original deadline preservation verified.
- `PC-35` break-before-lock ordering verified.
- Zero `unsafe`, zero panics/`unwrap`/`expect` in non-test `state/*.rs`, zero new dependencies,
  SPDX 3-line headers on all 6 new files.
