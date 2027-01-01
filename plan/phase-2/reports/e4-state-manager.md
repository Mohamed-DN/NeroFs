# Phase 2 Exit Criterion E4 — Unified State Manager Evidence

- Work package: `WP-2.3` (`plan/phase-2/WP-2.3.md`, branch `wp-2.3-state-manager`)
- Date: 2026-12-20
- Criterion: `ROADMAP.md` Phase 2 **E4** — lock/lease conflict matrix tests pass for `SmbRange` and
  `PosixRange`, with async break and deadline expiry.
- Review: `plan/phase-2/reports/reviews/wp-2.3-g2.md` (independent G2 review `716fb695`, all
  Critical and Important findings resolved before merge).

## Coverage Matrix

| Rule / Threshold | Test | Status |
|---|---|---|
| `T-P4` lock conflict matrix (648 combos: 3×3 classes × 2×2 modes × 9 overlap relations × 2 owner settings) | `state::tests::tp4_exhaustive_lock_conflict_matrix` | Pass (`nerofs-vfs` 222/222) |
| `T-P4` lease-state × I/O-mode break matrix (30 combos: 6 states × 5 ops + ack verification) | `state::tests::tp4_exhaustive_lease_break_transitions` | Pass (`nerofs-vfs` 222/222) |
| `PC-30` SMB exact-range unlock vs POSIX coalesce/split | `state::tests::pc30_smb_exact_unlock_and_posix_coalesce_split` | Pass (`nerofs-vfs` 222/222) |
| `PC-31` Advisory vs mandatory `nfs_lock_enforcement` + SMB blocking NFSv3 | `state::tests::pc31_enforcement_modes_across_protocols` | Pass (`nerofs-vfs` 222/222) |
| `PC-32` Share-mode deny matrix end-to-end through `Vfs` (`read`, `write`, `setattr`, `unlink`, `rename` source and replaced target, zero-length bypass, `setattr` permission-first ordering) | `state::tests::vfs_pc32_share_mode_blocks_conflicting_write_and_allows_read` | Pass (`nerofs-vfs` 222/222) |
| `PC-33` / `T-O2` 35 s lease-break deadline revocation under `ManualClock` | `state::tests::pc33_lease_break_deadline_and_pc36_webdav_expiry` | Pass (`nerofs-vfs` 222/222) |
| `PC-35` POSIX lock breaks SMB write lease before conflict check | `state::tests::pc35_posix_lock_breaks_smb_write_lease_first` | Pass (`nerofs-vfs` 222/222) |
| `PC-36` WebDAV whole-file lock timeout expiry under `ManualClock` | `state::tests::pc33_lease_break_deadline_and_pc36_webdav_expiry` | Pass (`nerofs-vfs` 222/222) |
| `T-O8` `max_locks`, `max_leases`, `max_opens` bounds return `ErrorKind::NoSpace` | `state::tests::to8_table_bounds_return_no_space` | Pass (`nerofs-vfs` 222/222) |
| `T-O8` POSIX middle-unlock split exceeding `max_locks` fails without dropping lock | `state::tests::posix_middle_unlock_split_respects_max_locks` | Pass (`nerofs-vfs` 222/222) |
| SMB same-owner different-`OpenId` conflict and `open_id = None` non-fallback | `state::tests::smb_same_owner_different_open_and_none_open_id_conflict` | Pass (`nerofs-vfs` 222/222) |
| Pending lease break preserved across `grant_lease` re-request | `state::tests::grant_lease_during_pending_break_preserves_break` | Pass (`nerofs-vfs` 222/222) |
| `B-P2-09` concurrent multi-thread stress (8 threads × 250 lock/check/unlock cycles) | `state::tests::concurrent_lock_unlock_stress_leaves_clean_state` | Pass (`nerofs-vfs` 222/222) |

The rows above are of 2026-12-20. T-P2 was done on 2027-01-01, in a cloud container:

| Test | Where | Histories | Result |
|---|---|---|---|
| `T-P2` 4 clients with 12 calls each (50 in every tenth history), checked for linearizability against the model, and the last state after a close and an open | `vfs::tests::concurrent`, native files, simulated | 20 000 | Pass |
| The same, object store, plain and encrypted in turn | as above | 20 000 | Pass |
| The same with redb, `FsDir` and `NativeData` on files | as above | 2 000 | Pass |
| `B-P2-09` power cut or kill while the 4 clients work (12 050 of them before the end, 10 612 in a call): the state found lies on such an order, after every durable answer | as above | 20 000 | Pass |

Command: `NEROFS_VFS_LINEAR_CASES=20000 NEROFS_VFS_LINEAR_SEED=20270101 cargo test --release -p nerofs-vfs
--all-features --locked --lib tests::concurrent`. CI runs 1 000 of each and 100 on files at every push, the
nightly run 20 000. Two defects put in by hand were found in the first history: an overlay emptied before the
commit, and a durable answer without the sync of the journal. The calls are those of the base model; the clock
stands still, so times prove nothing about the order.

## Verification Summary (`nerofs-lab`, 2026-12-20)

- `cargo fmt --all -- --check`: exit 0
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: 0 warnings
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: 0 warnings
- `cargo test --workspace --locked`: all green (`nerofs-advisor` 30+33+43+18, `nerofs-core` 92,
  `nerofs-journal` 52, `nerofs-metadata` 37+2, `nerofs-nfs` 79+28, `nerofs-security` 19+7+1,
  `nerofs-server` 2+4+18+16+4+3+14+8, `nerofs-storage` 53, `nerofs-vfs` 222 incl. 12/12
  `state::tests::*`)
- `cargo test -p nerofs-storage --features io-uring --locked`: 70 passed, 0 failed
- `NEROFS_VFS_IO_BACKEND=uring cargo test -p nerofs-vfs --features io-uring --lib vfs::tests::real --locked`: 7 passed, 0 failed
- `cargo deny check` (root and `fuzz/`): advisories ok, bans ok, licenses ok, sources ok
- `scripts/check-headers.sh`: 169 files OK
- `scripts/check-unsafe.sh`: OK (159 files, 1 allow-listed)
- `scripts/check-crate-graph.sh`: OK (10 crates)
- `shellcheck scripts/*.sh`: exit 0

## Residual / Follow-up
- `loom` model checking (`T-P3`) is deferred until state-manager concurrency moves beyond the
  single coarse `Mutex<StateInner>`.
- Persistence of locks/leases across restart is intentionally deferred per `Q2-19` (NLM/NFSv4
  Phase 3; SMB durable handles Phase 5).
- Protocol wire mapping (`STATUS_PENDING`, `NFS3ERR_JUKEBOX`, `NFS4ERR_DELAY`, `423 Locked`) and
  exposing `StateConfig` through `VfsOptions` complete when the respective Phase 3/5 protocol
  adapters land.
