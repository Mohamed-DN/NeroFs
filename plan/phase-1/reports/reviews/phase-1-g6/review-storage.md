# G6 review — storage (`crates/nerofs-storage`, ID prefix `ST`)

Reviewer model: Claude Opus 5.5 (`claude-opus-5-5`); commit reviewed: `d9cbb9c00118efdd899318b8e8bb40e2ec40fc6d` (branch `wp-1.7b`)

Scope read in full: `src/backend.rs`, `src/pool.rs`, `src/uring.rs`, `src/native.rs`, `src/path.rs`,
`src/errno.rs`, `src/testing.rs`, `src/lib.rs`, `Cargo.toml`, `clippy.toml`, `src/tests/uring.rs`,
`src/tests/props.rs` (and the test index of every other test module), `fuzz/fuzz_targets/storage_path.rs`,
`scripts/check-unsafe.sh`, `scripts/unsafe-allowlist.txt`, `docs/SECURITY_ARCHITECTURE.md` §9,
`docs/THREAT_MODEL.md` TM-PT-01/03/07 and TM-SC-08, ADR-0003, `docs/STORAGE_ENGINE_DESIGN.md` §5,
`plan/DECISIONS.md` R-1.4-16..18 and R-1.7b-1..14, `plan/phase-1/reports/reviews/wp-1.7b-g2.md`
(both rounds), CI workflow, and the storage callers in `crates/nerofs-vfs/src/data_native.rs`.
No code was built or run (no toolchain). The Rust standard library behaviour behind ST-1 was
checked against the upstream source (`library/std/src/sys/fs/unix.rs`, `sys/pal/unix/mod.rs`).

## Verdict

**Approved with findings.** No Critical finding. The `unsafe` core of `uring.rs` is sound on
every path I traced, confinement holds, and the cross-backend sync slot and barrier are correct
(including the absence of cross-backend deadlock; see "Checked and fine"). One Important contract
violation on the *default* backend (ST-1) needs a fix or a ruling before exit.

Counts: Critical 0 · Important 1 · Minor 3 · Nit 4.

## Findings

### ST-1 Important — The blocking pool retries a failed `fdatasync`/`fsync` on `EINTR` (inside std), breaking R-1.7b-14 "a sync is never retried on any backend"

- Where: `crates/nerofs-storage/src/backend.rs:157-163` (`impl HostFile for std::fs::File`:
  `sync_data`/`sync_all` delegate to `std::fs::File::sync_data`/`sync_all`), used by
  `backend.rs:609-612` (`exec_sync_claimed`, the pool's and the ring's inline sync path).
  Contrast `uring.rs:1105-1110` (ring: every negative result fails the file) and
  `native.rs:889` (`sync_dir`: `rustix::fs::fsync`, no retry).
- What: std implements `File::sync_data`/`sync_all` as
  `cvt_r(|| unsafe { os_datasync(fd) })` / `cvt_r(|| unsafe { os_fsync(fd) })`, and `cvt_r` loops
  while the error is `Interrupted` (upstream `library/std/src/sys/fs/unix.rs`,
  `library/std/src/sys/pal/unix/mod.rs`). So on the default backend an `EINTR` from the host sync
  is silently retried and never reaches `FailOnUnwind`/`sync_io_error`. This is exactly the
  "fsyncgate class" behaviour that G2 round 1 (I-2) found on the ring and that R-1.7b-14 forbids
  "on any backend". The two backends now behave differently for the same host event (ring: file
  failed, error returned; pool: retried, possibly `Ok`), and the plane itself is inconsistent
  (directory syncs do not retry, file syncs do). The G2 contract table ("Any sync error is final —
  pool: yes") is therefore wrong.
- Failure scenario: native root on a FUSE or network filesystem; a pool worker thread receives a
  non-fatal process-directed signal during `fdatasync`; the filesystem reports the writeback error
  through the first call's error cursor and then returns `EINTR` (the I-2 scenario). std calls
  `fdatasync` again, it sees no new error and returns 0, `exec_sync_claimed` returns `Ok(())`, the
  `IoFile` and the plane latch stay clean, and the VFS acknowledges data that was lost (INV-2/A5
  violated). Likelihood is low on ext4/xfs (uninterruptible waits), but the ruling is absolute.
- Why the tests cannot see it: every INV-2 test injects errors with `FaultyFile`
  (`testing.rs:91-107`, `on_sync`), which sits *above* std, so an injected `EINTR` fails the file
  as expected while a real one from the kernel never would.
- Suggested fix: implement `HostFile::sync_data`/`sync_all` for `File` with
  `rustix::fs::fdatasync`/`rustix::fs::fsync` (one call, no retry; `EINTR` mapped through
  `sync_io_error` like any other error), add a unit test that the `File` impl calls the host once
  (e.g. a pipe descriptor already gives `EINVAL`; for `EINTR` a comment plus a review check is
  probably the realistic level), and correct the G2 table. Alternatively, rule explicitly that
  std's EINTR loop is accepted and narrow R-1.7b-14. Cross-area note for the journal reviewer:
  `crates/nerofs-journal/src/dir.rs:310` and `:331` (`FsDir`) also use `std::fs::File::sync_data`,
  so the journal's sticky-fsync path has the same retry.

### ST-2 Minor — The io_uring backend's read memory is bounded only by `entries × 16 MiB` (about 4 GiB by default), versus `threads × 16 MiB` (64 MiB) on the pool

- Where: `crates/nerofs-storage/src/uring.rs:788-796` (`buf: vec![0; len]` allocated when a read
  *starts*), `:85-87` (default 256 entries, so `limit` = 255 reads in flight),
  `backend.rs:45` (`MAX_READ_BYTES` = 16 MiB). Pool: `backend.rs:537` allocates only on one of the
  4 worker threads.
- What: the ring starts up to `limit` reads at once and allocates each read's full buffer at
  start. With default sizing that is 255 × 16 MiB ≈ 4 GiB of zeroed heap; the pool's
  equivalent bound is 64 MiB. Nothing in the design documents states a memory bound for the
  backend, but WP-1.4 ruling 3's back-pressure idea (and THREAT_MODEL resource-exhaustion
  entries) assume the backend does not multiply the caller's memory by the queue depth.
- Failure scenario: once protocol adapters exist, many clients issue large reads concurrently
  (or one client with a deep queue); with `io_backend = io_uring` the server's RSS jumps by
  gigabytes and the OOM killer ends the process, where the pool would have used 64 MiB. Today
  `NativeData::read_at` reads one chunk at a time per caller, so the exposure is latent.
- Suggested fix: keep a byte budget for in-flight read buffers (for example `queue_depth ×
  256 KiB` or a `UringConfig` field) and leave reads in `ready` while it is exhausted; document the
  bound next to `UringConfig`.

### ST-3 Minor — `setattr(mode)` cannot change the mode of an object whose owner read bit is clear (non-root server)

- Where: `crates/nerofs-storage/src/native.rs:747-768` (the `fchmod` descriptor is opened
  `O_RDONLY | O_NONBLOCK | O_NOCTTY`).
- What: POSIX `chmod` needs only ownership; opening for reading needs the read permission. For a
  file created with mode `0o000`/`0o200`, or set to such a mode through `setattr`, or a directory
  with mode `0o300`/`0o100`, the open fails with `EACCES` and `setattr` returns
  `PermissionDenied` forever (the server runs as the owner, not as root, per TM-PT-03). No test
  covers it: `ops.rs`, `hardening.rs` and `props.rs` only use modes with the owner read bit, and
  `props.rs:166-168` keeps owner `rwx` on purpose so the harness can reset the tree.
- Failure scenario: a client does `chmod 000 f` (accepted) then `chmod 644 f`: the second call
  fails with `PermissionDenied`; the file is stuck until an administrator fixes it on the host.
  The VFS currently keeps client modes in metadata, so this bites only direct `NativePlane` users
  (Native File Mode adapters later), hence Minor.
- Suggested fix: change the mode on an `O_PATH` descriptor: `fchmodat2(fd, "", mode,
  AT_EMPTY_PATH)` on Linux ≥ 6.6, else `chmod("/proc/self/fd/N")` of the `O_PATH` descriptor
  (needs a reviewed `#[allow]` in `clippy.toml`'s ban list), keeping the type check on the same
  descriptor. Add a `0o000 → 0o644` round-trip test under both resolvers.

### ST-4 Minor — A10/A8 documentation for the io_uring work package is not in place

- Where: `docs/PROJECT_STATUS.md:3` ("1.7b next") and §1 table (no row for `UringBackend`);
  `CHANGELOG.md` (entries stop at WP-1.6, line 71; no WP-1.7b entry); `docs/adr/` (no ADR-0013);
  `plan/phase-1/WP-1.7b.md:81-85` (acceptance criterion 3 open).
- What: A10 requires `PROJECT_STATUS.md` and `CHANGELOG.md` to be updated, and ADR-0003's
  acceptance criterion requires a follow-up ADR after the benchmark. The code, the unsafe
  inventory (`SECURITY_ARCHITECTURE.md` §9) and TM-SC-08 are in place; the status and changelog
  documents do not mention that an `unsafe` io_uring backend now exists, and A8 has no raw data or
  ADR-0013 yet.
- Failure scenario: the phase is closed while the project status page still says the backend is
  "next", and ADR-0003's provisional default is never confirmed by measurement.
- Suggested fix: add the `UringBackend` row (Implemented, Experimental/opt-in, with test
  evidence) and a CHANGELOG entry; commit the benchmark raw data and ADR-0013 before G6 signs A8.

### ST-5 Nit — Across backends, a ring sync can be starved by pool syncs of the same `IoFile`

- Where: `backend.rs:491-508` (`claim_sync`: pool waiters sleep on `sync_free` and are woken by
  `notify_all` at release), `uring.rs:750-770` and `:970-977` (the ring retries `try_claim_sync`
  at most every 1 ms).
- What: when a slot is released, a waiting pool worker reacquires it within microseconds; the
  ring only looks again on its next 1 ms tick. Under a steady stream of pool syncs on one file the
  ring's sync can wait indefinitely. Correctness (INV-2, R-1.4-18) is unaffected and no production
  code shares an `IoFile` between backends (VFS uses one backend per `NativeData`), so this is
  only a liveness note for R-1.7b-10's "shared by every backend" claim.
- Suggested fix: document it, or make the slot FIFO (a ticket counter) if mixed use ever becomes
  real.

### ST-6 Nit — `truncate` to a size above `i64::MAX` is reported as `Io`, not `InvalidArgument`

- Where: `backend.rs:630-636` with `errno.rs:66-69`; std's `File::set_len` rejects sizes above
  `i64::MAX` with an `InvalidInput` error that carries no OS errno, so `kind_of_io` falls back to
  `ErrorKind::Io` (offsets above `i64::MAX` on write/allocate get `EINVAL`/`EFBIG` from the
  kernel and map to `InvalidArgument`).
- What / scenario: `NativePlane::set_len(file, 1 << 63)` returns `Io`; a caller that treats `Io`
  as a host fault (as `NativeData` does) would fail the store. `NativeData` pre-checks with
  `check_host_range`, so nothing in Phase 1 reaches it.
- Suggested fix: reject `len > i64::MAX` in `IoBackend::truncate` implementations (or in
  `exec_truncate`) with `InvalidArgument`, as `check_write`/`check_allocate` do for ranges.

### ST-7 Nit — The `storage_path` fuzz target's oracle sees only modifications outside the root

- Where: `fuzz/fuzz_targets/storage_path.rs:180-182` (read result dropped), `:189-190` (stat and
  readdir results dropped), `:253-257` (the only oracle: the outside tree is unchanged).
- What: a read-side escape (open/read, `stat`, `readdir` reaching `outside/`) would not fail the
  fuzz target. A9's read side is covered by the deterministic suites and by the property test,
  which asserts read contents and listings (`props.rs:108-128`, `:147-160`), so this is a gap in
  the fuzz evidence only.
- Suggested fix: port the property test's read assertions (no `top secret`/`inner` bytes, listing
  equals the host listing inside the root, `stat` ino/dev not in the outside set) into the fuzz
  target.

### ST-8 Nit — No test shows a ring sync held back by an in-flight *ring* write on a real descriptor

- Where: `src/tests/uring.rs:135-164` (the barrier test uses an external `begin_mutation` guard),
  `:108-133` (2 000 writes then a sync: checks only contents, which would also pass if the sync
  overtook the writes).
- What: by reading, the barrier holds (`InFlight::Write` keeps its `MutationGuard` until its CQE,
  `uring.rs:248-256`, `:1068-1096`), so this is a test gap, not a bug. A cheap check: in the
  many-writes test, assert from the sync's completion that `barrier_passed` was true at start
  (e.g. via a `cfg(test)` counter of syncs started while mutations of their ticket were in flight,
  which must stay 0).

## Checked and fine

- **`unsafe` soundness (A10, R-1.7b-5):** three `unsafe` blocks (`uring.rs:620`, `:733`, `:917`),
  each with a `SAFETY` comment; `scripts/check-unsafe.sh` patterns match them; the allow-list and
  `SECURITY_ARCHITECTURE.md` §9 list exactly `uring.rs`; no other `unsafe` token anywhere in
  `crates/` or `fuzz/` (workspace `unsafe_code = "deny"`). Buffers live in `Vec` heap blocks owned
  by the table from insert to reap; table growth moves only headers; slots are freed only after
  their single CQE; resubmission happens only after the previous CQE; descriptors come only from a
  `std::fs::File` downcast at registration and the owning `IoFile` is held (and leaked on abnormal
  exit); `WakeBuf` is a raw allocation freed only when no read is queued. The panic-in-batch case
  (CQEs collected but not processed) only makes the table leak more, never free early.
- **Offset `-1`:** io_uring treats `off == u64::MAX` as "current position"; `check_read`/
  `check_write` plus the early returns for empty requests guarantee every submitted offset is
  `< offset + len ≤ u64::MAX`, so `-1` is never sent.
- **Ring capacity:** in flight ≤ `limit` + wake = SQ entries < CQ entries; no SQ push failure, no
  CQ overflow; `entries < 2` refused.
- **Cross-backend ordering and deadlock:** mutation sequence numbers and sync tickets are taken
  under the barrier lock inside the queue/inbox lock, so every "registered after" relation is a
  happens-before; a wait cycle across any number of FIFO backends (pool + ring, or two pools, one
  or several files) would need a cycle in happens-before, which is impossible. The ring never
  blocks on a barrier or a slot; its inline paths never wait on another backend. Lock order is
  always queue/inbox → barrier, never the reverse; the slot mutex is held only for flag flips.
- **INV-2 on the ring and across backends:** slot claimed after the barrier and before
  `check_usable` on both backends; outcome (`mark_failed`, latch) recorded before the slot is
  released and before the waiter is answered on every path (`complete`, `fail`, `Table::drop`,
  `Ring::drop`, `fail_op`, `FailOnUnwind`). Only ST-1 breaks "never retried".
- **Drain/shutdown and lost wake-ups:** `run` exits only when idle, closed and empty; the idle
  `continue` makes progress; the eventfd counter persists between a signal and the next armed
  read; after close every wait has a completion source or the 1 ms timer. G2 N-1 and N-2 fixes are
  present (`Ring::drop` closes the inbox first; `room` subtracts `ready`).
- **Confinement (A9):** `RelPath` rejects empty, absolute, NUL, empty components, `.`/`..`,
  over-long names/paths before any syscall; both resolvers refuse every symlink and magic link;
  every final step is a single-name `*at` call with `O_NOFOLLOW`/`AT_SYMLINK_NOFOLLOW`;
  `open_regular` checks type on `O_PATH`, compares (dev, ino), clears `O_NONBLOCK`; root refused
  if a symlink, not owned by the effective user, or group/other-writable; set-id rules applied on
  the `fchmod` descriptor. Residuals (hard links, device-node open side effect, directory moved
  out of the root by a local writer) are documented in TM-PT-07.
- **errno mapping:** one table (`errno.rs`), used by both backends; `EROFS` from a sync is `Io`;
  ring results converted with `from_raw_os_error`.
- **Pool:** registration under the queue lock, bounded queue, drain on drop, self-join avoided,
  unwinding jobs caught.
- **CI:** storage suite runs on both backends (`NEROFS_TEST_BACKEND=uring`), VFS real-file tests
  on the ring (`NEROFS_VFS_IO_BACKEND=uring`), clippy with `--all-features`; no skip on refusal.
- **Licence headers:** present on every file read.

## Criteria evidence notes

- **A5 (storage side):** evidence is real for the plane latch and per-file sticky failure
  (`fsync.rs`, `hardening.rs`: a failed sync makes fresh files and directory syncs read-only, on
  both backends via `FaultyFile`) and for the ring's own sync path (`uring.rs` tests with
  pipe-backed `EINVAL`, 64 concurrent syncs, ring + pool race). Caveat: `FaultyFile` injects
  above std, so the suite cannot detect ST-1 (std's EINTR retry on the production `File` path).
- **A9:** real and substantial: deterministic hostile-tree suites under both resolvers
  (`confinement.rs`, `race.rs` with concurrent `RENAME_EXCHANGE`), a 10 000-sequence
  differential property test that also checks read contents and listings, and the `storage_path`
  fuzz target (both resolvers, write-side oracle only, ST-7). PROJECT_STATUS cites a 10-minute
  fuzz run for this target; a longer campaign report is pending under 1.6 (24 h fuzz report), not
  in this area's code.
- **A10 (unsafe inventory, storage side):** accurate: the only `unsafe` is in `uring.rs`, inventoried
  with reason, mitigation, tests and review record, enforced by `check-unsafe.sh` and the
  allow-list. The status/changelog half of A10 is not yet done for WP-1.7b (ST-4).
- **A8 (touches ADR-0003, listed for completeness):** open: no committed raw benchmark data and no
  ADR-0013; ADR-0003's acceptance criterion is therefore unmet (ST-4).
