# WP-1.7b — io_uring I/O backend and the backend benchmark

- Phase / step: 1.7b (`docs/EXECUTION_PLAN.md` §4) · Tags: `integrity` `security` (first `unsafe`)
- Gates: G1, G2 (Opus reviewer: integrity and security tags), G3; benchmark evidence for A8
- Document status: **Accepted** 2026-12-02 by the controller (owner delegation R-P-1)
- Acceptance criterion served: A8 (`docs/ROADMAP.md`): I/O backend benchmark (blocking pool vs
  io_uring) on the lab VM with published raw data; ADR-0003 confirmed or amended
- Depends on: WP-1.4 (`IoBackend`, `IoFile`, R-1.4-16/17/18), ADR-0003

## Goal

An opt-in io_uring implementation of `IoBackend` with exactly the contract of the blocking pool
(ordering, sticky sync failure, back-pressure, drain on drop), and a benchmark that compares the
two on the lab VM, so that ADR-0003's default is confirmed or amended by measurement (ADR-0013).

## 1. Scope

| Item | Content |
|---|---|
| 1.7b-1 | `UringBackend` in `crates/nerofs-storage/src/uring.rs` (Linux, cargo feature `io-uring`) |
| 1.7b-2 | The backend test suite runs against both backends; io_uring-specific tests |
| 1.7b-3 | Benchmark program `crates/nerofs-storage/examples/io_backend_bench.rs` and runner `tools/bench/io-backend.sh`; raw data under `plan/phase-1/reports/bench-1.7b/` |
| 1.7b-4 | ADR-0013 (I/O backend default after the Phase 1 benchmark) |
| 1.7b-5 | Unsafe inventory, threat model, docs |

## 2. Rulings (logged in `plan/DECISIONS.md` as R-1.7b-n)

- **R-1.7b-1 (crate and feature).** `io-uring` 0.7.17 (tokio-rs, MIT OR Apache-2.0), pinned with
  `=` (pre-1.0), optional, Linux only, behind the `nerofs-storage` feature `io-uring` (off by
  default, ADR-0003 "opt-in"). `uring.rs` is the only module allowed to contain `unsafe`
  (`scripts/unsafe-allowlist.txt`, `SECURITY_ARCHITECTURE.md` §9). Why: the most used io_uring
  binding, maintained by the Tokio project; raw syscalls through rustix would need more
  `unsafe`. Cost if wrong: a crate swap behind the same module.
- **R-1.7b-2 (threads and queue).** One ring per backend, driven by one named thread
  (`nerofs-uring-N` for ring N; one ring in this WP). Submitters push to a bounded inbox under a
  lock, registering the mutation guard or the sync ticket under that lock exactly as the pool
  does (R-1.4-18); a full inbox blocks the submitter (WP-1.4 ruling 3). An `eventfd` with a read
  always queued on the ring wakes the thread for new requests.
- **R-1.7b-3 (operations).** `read_at`, `write_at` and `sync` (`fdatasync`/`fsync`) go through the
  ring; short transfers are resubmitted for the remainder, `EINTR` on a transfer is retried
  (never on a sync; fix round 1), a zero-byte write is `WriteZero`, every other errno goes
  through the WP-1.4 table (`errno.rs`).
  `truncate`, `allocate`, and every operation on a host file without a file descriptor (test
  doubles), run inline on the ring thread with the same `exec_*` code as the pool. Why: they are
  rare in the data path, and `IORING_OP_FTRUNCATE` needs kernel 6.9. Cost if wrong: a slow
  truncate stalls the ring for its duration.
- **R-1.7b-4 (sync ordering and failure).** A sync waits in the ring thread (never blocking it)
  until every mutation registered before its ticket has finished and it holds its file's sync
  slot, which syncs on every backend share (fix round 1); then the failed state is checked and
  the sync is submitted. A sync error,
  or a sync whose outcome is lost (thread exit, panic), fails the file and its latch (INV-2,
  R-1.4-16). While some sync waits on mutations of another backend, the ring wakes at least
  every millisecond to re-check.
- **R-1.7b-5 (memory safety).** Every buffer and file handle used by a submitted entry is owned
  by the in-flight table until its completion has been reaped; nothing in flight is freed or
  moved. If the table is dropped with entries still in flight (unwinding), it leaks their
  buffers and file handles instead of freeing what the kernel may still use, and fails the files
  of in-flight writes and syncs (fix round 1). The ring thread never unwinds by design (no `unwrap`, `expect` or panics; per-request
  work runs under `catch_unwind`).
- **R-1.7b-6 (shutdown).** Dropping the backend closes the inbox, wakes the thread, which runs
  every queued request and reaps every completion before it exits; the drop joins it (not from
  the ring thread itself, as the pool).
- **R-1.7b-7 (no silent fallback).** `UringBackend::new` returns `Unsupported` when the kernel
  refuses io_uring (`ENOSYS`, `EPERM`, `io_uring_disabled`); the caller chooses the pool. The
  backend never silently degrades to blocking calls for file-descriptor files.
- **R-1.7b-8 (tests in CI).** The backend suite (round trip, ranges, back-pressure, drain,
  ordering, sticky failure, errno mapping) runs against both backends; CI runs it with
  `--features io-uring`. The VFS real-file tests (SIGKILL loop with its default count) also run on io_uring
  (`NEROFS_VFS_IO_BACKEND=uring`). If io_uring is unavailable on a runner, these tests fail;
  they never skip.
- **R-1.7b-9 (benchmark).** The benchmark drives `IoBackend` directly (not fio): random 4 KiB
  reads and writes at queue depths 1, 8 and 32, 1 MiB sequential writes and reads at depth 8,
  and a write+`fdatasync` loop (the journal's pattern), on the lab VM's ext4 data disk; dirty
  pages written back and the page cache dropped before every run, the backend order rotated per
  run, 6 runs per point (a multiple of the 3 backend orders; fix round 2), alone on the VM (no fuzz or other run).
  Output: one CSV row per run (ops/s, MiB/s, p50/p99/p99.9 latency) plus the environment capture
  of `tools/bench/` (R-1.7a). The default backend changes only if io_uring wins by ≥ 15 % on the
  journal pattern or the random-read pattern without losing > 5 % elsewhere (ADR-0013 records
  the numbers either way).

## 3. Acceptance criteria

1. All backend tests pass on both backends (lab VM and CI).
2. G2: Opus review with integrity and security tags; every `unsafe` block justified.
3. Benchmark raw data committed; ADR-0013 Accepted by the controller (owner delegation); A8 row
   in the ledger.

## 4. Fix round 1 rulings (G2 review of `6714b8a`, controller)

The Opus G2 review (Spec ❌, Integrity/Security: changes needed; 0 Critical, 9 Important,
13 Minor) found the memory-safety core sound and the contract divergent in places. Rulings
(logged as R-1.7b-10…13; the others amend the text above):

- **I-1** The ring exits only when the inbox is closed *and* empty; with requests left in the
  inbox and nothing in flight it loops without waiting (a consumed wake-up must not stall it).
- **I-2** A ring sync is never retried: every negative result fails the file, as the pool.
- **I-3 → R-1.7b-10.** Each `IoFile` has one sync slot (`sync_busy` + condvar) shared by every
  backend: the pool claims it blocking, the ring with `try_claim_sync` (parking the sync while
  it is held). The outcome is recorded before the slot is released.
- **I-4 → R-1.7b-11.** `NativePlane::open_regular` clears `O_NONBLOCK` once the regular file is
  verified; `EAGAIN` on a ring transfer is an error, only `EINTR` is retried.
- **I-5** `UringBackend::new` returns `Unsupported` unless the kernel has `IORING_FEAT_EXT_ARG`
  (5.11) and the read, write and fsync opcodes (probe); `ENOMEM` at setup (older kernels'
  `RLIMIT_MEMLOCK`) is `Unsupported` too (M-13); fewer than 2 entries is `InvalidArgument` (M-2);
  a failing eventfd read backs off instead of spinning.
- **I-6 → R-1.7b-12.** The descriptor is no longer a `HostFile` method: `IoFile` records it at
  registration only when the host is a `std::fs::File` (downcast), so no safe implementation
  can hand the ring an arbitrary number.
- **I-7** New ring tests: 64 concurrent ring syncs on a failing file (one error, 63 `ReadOnly`),
  a ring and a pool syncing one failing file (serialised), a sync that unwinds on the ring
  thread, a drop with inline requests queued behind a full ring (nothing failed, latch clean),
  the abnormal exit through a test hook (every waiter answered, the file failed, later submits
  refused), and the blocking descriptors of the native plane. Short writes on a regular file
  cannot be provoked portably; their path is the short-read path's twin.
- **I-8, I-9, M-8, M-10 → R-1.7b-13.** The benchmark waits for the oldest request *before*
  submitting (depth exactly as stated); dirty pages are written back and the cache dropped
  before every run (no `sudo -n`, no run); the backend order rotates per run; the mount capture
  omits the device; the latency method and what `rand-write-4k` measures are documented.
- **M-1, M-3, M-5, M-6, M-12** A request whose entry cannot be built is failed, never left
  counted in flight; a zero-length read completes without a request; the table leaks the file
  handle of an in-flight request too and fails only writes and syncs; the eventfd buffer is a raw
  allocation, freed only after its read was reaped; tests assert the mapped error kinds.
- **M-4** The ring takes from the inbox only what it can start soon (`limit − live + 8`, bounded
  by the queue depth minus what it already holds), and `queued()` documents the remainder.
- **M-7, M-9, M-11** Documented (module docs, R-1.7b-9 text); the threat-model entry and
  ADR-0013 come with the benchmark results.

## 5. Fix round 2 (G2 re-review of `db9afbd`, controller)

The Opus re-review approved the round (Spec ✅, Integrity/Security approved; 18 findings
resolved, M-4 partially, M-7/M-8/M-11 accepted as ruled; new: 2 Minor, 3 Nit). All five were
fixed: `Ring::drop` closes the inbox before it answers any waiter (N-1, a test race); the ring
takes from the inbox at most `limit − live + 8 − ready`, so what it holds stays near what it can
start (N-2, completing M-4); the documentation drift is corrected and R-1.7b-14 records that a
sync is never retried (N-3); `exec_sync_claimed` asserts in debug builds that the claim is its
own file's (N-4); the benchmark default is 6 runs, a multiple of the three backend orders (N-5).
