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
  ring; short transfers are resubmitted for the remainder, `EINTR` and `EAGAIN` are retried, a
  zero-byte write is `WriteZero`, every other errno goes through the WP-1.4 table (`errno.rs`).
  `truncate`, `allocate`, and every operation on a host file without a file descriptor (test
  doubles), run inline on the ring thread with the same `exec_*` code as the pool. Why: they are
  rare in the data path, and `IORING_OP_FTRUNCATE` needs kernel 6.9. Cost if wrong: a slow
  truncate stalls the ring for its duration.
- **R-1.7b-4 (sync ordering and failure).** A sync waits in the ring thread (never blocking it)
  until every mutation registered before its ticket has finished and no other sync of the same
  file is in flight; then the failed state is checked and the sync is submitted. A sync error,
  or a sync whose outcome is lost (thread exit, panic), fails the file and its latch (INV-2,
  R-1.4-16). While some sync waits on mutations of another backend, the ring wakes at least
  every millisecond to re-check.
- **R-1.7b-5 (memory safety).** Every buffer and file handle used by a submitted entry is owned
  by the in-flight table until its completion has been reaped; nothing in flight is freed or
  moved. If the table is dropped with entries still in flight (unwinding), it leaks their
  buffers instead of freeing memory the kernel may still write, and fails the files of in-flight
  syncs. The ring thread never unwinds by design (no `unwrap`, `expect` or panics; per-request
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
  reads and writes at queue depths 1, 8 and 32, 1 MiB sequential writes and reads, and a
  write+`fdatasync` loop (the journal's pattern), on the lab VM's ext4 data disk, page cache
  dropped before each read scenario, 3 runs per point, alone on the VM (no fuzz or other run).
  Output: one CSV row per run (ops/s, MiB/s, p50/p99/p99.9 latency) plus the environment capture
  of `tools/bench/` (R-1.7a). The default backend changes only if io_uring wins by ≥ 15 % on the
  journal pattern or the random-read pattern without losing > 5 % elsewhere (ADR-0013 records
  the numbers either way).

## 3. Acceptance criteria

1. All backend tests pass on both backends (lab VM and CI).
2. G2: Opus review with integrity and security tags; every `unsafe` block justified.
3. Benchmark raw data committed; ADR-0013 Accepted by the controller (owner delegation); A8 row
   in the ledger.
