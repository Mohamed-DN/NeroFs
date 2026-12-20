# WP-2.3 — Unified State Manager

- Phase / step: 2.3 (`plan/phase-2/PHASE-2-PLAN.md` §2.2)
- Exit criterion: **E4** (lock/lease conflict matrix for `SmbRange` and `PosixRange`, async break, deadline expiry)
- Tags: `integrity`
- Gates: G1, G2, G3, **G4** (B-P2-09 concurrent model)
- Protocol rules covered: `PC-30`, `PC-31`, `PC-32`, `PC-33`, `PC-35`, `PC-36` (`docs/PROTOCOL_COMPATIBILITY.md`)
- Bounds: `T-O2` (35 s default lease-break deadline), `T-O8` (1,048,576 locks, 65,536 leases, 262,144 opens)

## 1. Goal

Implement a single protocol-neutral, in-memory (`Q2-19`), runtime-free (`I-34`), `Clock`-driven
[`StateManager`] per dataset in `crates/nerofs-vfs/src/state/`:
- Byte-range locks: `SmbRange` (per `OpenId`, mandatory, exact-range unlock), `PosixRange` (per
  `LockOwner`, coalescing/splitting, advisory for NFS unless `nfs_lock_enforcement = mandatory`,
  mandatory against SMB I/O), and `WebDavWholeFile` (whole-file mandatory lock with clock timeout).
- Open / share-mode table enforcing the unified `PC-32` deny matrix, with implicit short-lived
  deny-none checks for stateless protocols (`NFSv3`, `S3`, `WebDAV`, `SFTP`).
- Unified lease / oplock / delegation table with asynchronous breaks, explicit `ack_lease_break`,
  and deadline revocation under `Clock` (`PC-33`).
- `PC-35` ordering: a `PosixRange` lock breaks conflicting write-caching leases before evaluating
  the byte-range lock conflict.
- `check_io` wired into `Vfs` as a strict leaf lock (never takes any VFS lock) on `read_with`,
  `write_with`, `setattr_with` (when `size` is set), `remove_entry` (`unlink`/`rmdir`), and `rename`.
- Read-only inspector snapshot (`StateSnapshot`) for future diagnostics (`I-19`).

## 2. Lock Ordering

`StateManager` owns only its internal `Mutex<StateInner>` and `Arc<dyn Clock>`. It holds **no**
reference to `Vfs`, journal, metadata, or storage, so it is strictly a **leaf lock** below every
VFS lock (`mutation`, `overlay`, `applier`).

## 3. Acceptance Criteria

1. **`T-P4` exhaustive conflict matrix**: all `LockClass × LockMode × OverlapRelation × {SameOwner, DiffOwner}` and all `LeaseState × IoMode` transitions verified.
2. `PC-30`: SMB exact-range unlock rejects partial/non-matching unlocks; POSIX locks coalesce and split cleanly.
3. `PC-31`: SMB/WebDAV locks block conflicting NFSv3 I/O; advisory vs mandatory `nfs_lock_enforcement` verified.
4. `PC-32`: Share-mode deny matrix verified both directly and end-to-end through `Vfs`.
5. `PC-33`: Async lease break transitions, `ack_lease_break`, and 35 s deadline revocation verified under `ManualClock`.
6. `PC-35`: `PosixRange` lock initiates break on a conflicting write-caching lease before evaluating conflicts.
7. `PC-36`: `WebDavWholeFile` lock expires automatically under `ManualClock`.
8. `T-O8`: `max_locks`, `max_leases`, and `max_opens` return `ErrorKind::NoSpace`.
9. Concurrent multi-thread stress test completes cleanly with empty state after release.
10. Evidence recorded in `plan/phase-2/reports/e4-state-manager.md`.
