# WP-1.7b G2 review records

## Round 1 — Opus reviewer (integrity, security), `6714b8a`


- Reviewer: G2 (Opus), independent of the author
- Date: 2026-12-02
- Scope: the WP-1.7b package (one commit, `feat(storage): opt-in io_uring IoBackend with the
  pool's contract (WP-1.7b)`), read against `plan/phase-1/WP-1.7b.md` R-1.7b-1…9, the blocking
  pool (`pool.rs`), `backend.rs` (INV-2, R-1.4-16/18), `errno.rs`, `AGENTS.md` and ADR-0003.
  Key files: `crates/nerofs-storage/src/uring.rs`, `src/tests/uring.rs`, `src/tests/mod.rs`,
  `examples/io_backend_bench.rs`, `tools/bench/io-backend.sh`, `.github/workflows/ci.yml`,
  `docs/SECURITY_ARCHITECTURE.md` §9.
- Method: line-by-line reading of every path that pushes an entry or reaps a completion,
  comparison with the pool's behavior request by request, and reasoning about kernel
  io_uring semantics (no code was run by the reviewer; lab evidence is the author's).

### Verdicts

- **Spec compliance: ❌** — R-1.7b-4 (sync exclusion), R-1.7b-6 (drain on drop), R-1.7b-7
  (refuse kernels the backend cannot run on) and R-1.7b-9 (queue depth, fairness, run count)
  are not met as written; details below.
- **Integrity/Security: changes needed** — the memory-safety core is sound (no use-after-free
  or premature reuse found on any path), but the backend diverges from the pool's integrity
  contract in two places (a retried sync; syncs not excluded against other backends), can
  fail queued requests on a normal drop, and can spin forever on production descriptors.

Count: Critical 0 · Important 9 · Minor 13.

### Memory-safety assessment (central question 1)

The soundness argument of R-1.7b-5 holds on every path examined:

- **Normal path.** `Ring::push` inserts the request into `Table` before building the entry from
  the stored request, so the pointer is to the `Vec`'s heap block, which is never touched or
  freed until `complete` takes the request out after its CQE. Table growth (`slots.push`) moves
  `Vec` headers, not heap blocks. A slot is put on `free` only in `Table::take`, that is after its
  only CQE was reaped (no multishot, no links), so `user_data` reuse cannot alias a live entry.
- **Short transfers.** The resubmission is built from the request re-inserted into the table
  (possibly into a different slot) after the previous CQE was reaped; there is exactly one entry
  per request in the kernel at any time.
- **Descriptors.** Every `InFlight` holds an `IoFile` clone, so the host `File` (and its
  descriptor) lives until the CQE; the kernel takes its own file reference when it issues a
  non-linked, non-`IOSQE_ASYNC` request inside `io_uring_enter`.
- **eventfd buffer.** `wake_buf` is a `Box` whose address survives the move of `Ring` into
  `run`; on a normal exit `disarm_wake` signals and reaps the read before `Ring` drops; on an
  abnormal exit `Ring::drop` forgets the box if the read may still be queued.
- **Unwind.** `Ring::drop`'s body runs before its fields drop; then `ring` (`IoUring`: munmap and
  close) drops first and `table` last. Closing the ring fd does not wait for requests: the
  kernel cancels or completes them asynchronously (ring exit work), possibly writing into user
  buffers afterwards — which is why `Table::drop` must leak them, and it does. The leak decision
  does not depend on the field order. Requests taken out of the table and being processed when a
  panic hits have already been reaped.
- **Ring capacity.** In flight ≤ `limit` + 1 (wake) ≤ SQ entries < CQ entries (2×), so the SQ
  push cannot fail and the CQ cannot overflow (for `entries ≥ 2`, see M-2).

Residual soundness concerns are I-6 (the descriptor comes from a safe, public trait method with
no contract), M-5 and M-6 (defence in depth).

### Contract-equivalence summary (central question 2)

| Property | Pool | io_uring | Status |
|---|---|---|---|
| R-1.4-18 sync after earlier mutations | `wait_for` on worker | non-blocking `barrier_passed` + 1 ms re-check | ✅ |
| Registration under the queue lock | `Queue::push` | `Inbox::push` | ✅ |
| Syncs of one file serialised | `FileInner::sync_lock` (all backends) | per-ring `syncing` set only | ❌ I-3 |
| Failed sync fails file + latch before the waiter | `FailOnUnwind` | `mark_failed` then `complete` | ✅ |
| Any sync error is final | yes | EINTR/EAGAIN retried | ❌ I-2 |
| Lost sync outcome fails the file | `FailOnUnwind` | `Table::drop`, `Ring::drop`, `fail_op` | ✅ |
| Bounded inbox, submitter blocks | yes | yes (effective bound 2×, M-4) | ✅ (M-4) |
| Drain on drop | yes | may stop with requests still queued | ❌ I-1 |
| No waiter left forever after thread death | n/a | `fail_remaining`, dropped completers | ✅ |
| errno through `errno.rs` | yes | `io_error`, `sync_io_error` | ✅ |
| Short read/write, EOF, `WriteZero` | yes | yes | ✅ |
| Zero-length read | no syscall | submitted to the kernel | ⚠️ M-3 |
| EAGAIN on a read/write | error (`Io`) | retried without bound | ❌ I-4 |

### Findings

#### Critical

None.

#### Important

**I-1 — Drain on drop can stop with requests still in the inbox; they are failed instead of
run, and queued syncs fail their file and latch.**
`crates/nerofs-storage/src/uring.rs:166-176` (`take`), `:575-595` (`run`), `:190-200`, `:218-221`.
`take` moves at most `room = capacity - ready.len()` requests and returns only `closed`. `run`
breaks when `closed && ready.is_empty() && waiting.is_empty() && table.live == 0` — it never
checks that the inbox is empty. Scenario (capacity 16, `limit` 7): iteration W has `ready` =
7 descriptor writes followed by 9 truncates; the 7 writes start, the 9 truncates stay in `ready`
(live = limit); the inbox fills with 16 more requests and the backend is dropped (closed). W reaps
all 7. Iteration X takes only 7 (room = 16 − 9), leaving 9 in the inbox; every request in `ready`
is inline (truncate/allocate, a write refused on a failed file, an empty write, any request on a
descriptor-less file), so after `start_ready` `ready` is empty and `live` is 0 → break. The thread
then calls `fail_remaining`, which fails the 9 queued requests ("the io_uring backend stopped")
and, for each queued sync, marks the file and its shared latch failed — a healthy plane latch is
tripped on a normal shutdown. Violates R-1.7b-6; `dropping_the_backend_completes_every_queued_request`
does not reach it (only descriptor writes, depth 1024).
*Fix:* have `take` report whether the inbox is empty after the take and break only when it is
closed **and** empty. Careful: when the inbox still has work and nothing is in flight, loop
again without calling `wait()` (with the wake disarmed after close, `submit_and_wait(1)` would
block forever). Add a test with a small ring, a saturating burst of descriptor writes followed
by many truncates, and a drop.

**I-2 — A ring sync that completes with EINTR or EAGAIN is resubmitted instead of failing the
file (fsyncgate class; the pool never retries a sync).**
`uring.rs:938-942`, `:537-540`; compare `backend.rs:512-542` (any error leaves `FailOnUnwind`
armed). `file_write_and_wait_range` consumes the file's writeback-error cursor even when it
returns a different, earlier error; a filesystem (FUSE, a network filesystem) may report
`EINTR`/`EAGAIN` from fsync after the error was consumed. The ring then resubmits, the second
fsync sees no new error and returns 0, and the waiter is told the data is durable — the exact
outcome INV-2 exists to prevent. Unlikely on ext4/xfs, but the fix costs nothing and R-1.7b-3's
"EINTR and EAGAIN are retried" should apply to transfers only.
*Fix:* for `InFlight::Sync`, treat every negative `res` as a failure: `mark_failed`, then the
error (as `exec_sync`). Amend the R-1.7b-3 wording.

**I-3 — Ring syncs do not take the file's `sync_lock`, so a ring fsync can run concurrently with
a sync of the same `IoFile` on another backend.**
`uring.rs:713-716`, `:743-761`, `:524`; `backend.rs:230-231`, `:514-519`. The pool serialises
all syncs of a `FileInner` through `sync_lock`, documented as what makes "no sync that starts
after a failed one can succeed" true (`backend.rs:15-16`). The ring only excludes its own syncs
(`syncing`). With one file used through the pool and the ring (R-1.7b-4 and
`a_sync_waits_for_every_mutation_registered_before_it` explicitly contemplate "another
backend"): pool sync S1 and ring sync S2 both pass `check_usable`; the kernel reports the
writeback error to S1 only (one report per open file description); S2 returns 0 while S1 fails.
S2's waiter is told "durable" for data that was lost. No production code shares a file across
backends today (⚠️ below), so this is latent, but it breaks "exactly the contract of the pool".
*Fix:* replace the per-ring `HashSet` by a per-file "sync in progress" flag in `FileInner`
(an `AtomicBool` claimed with compare-exchange) that both `exec_sync` and the ring claim before
the failed check and release after the outcome (and failed state) is recorded; the ring parks
the sync in `waiting` while the flag is held. Add a test that syncs the same pipe-backed file
through a pool and a ring concurrently.

**I-4 — Production descriptors are `O_NONBLOCK`, and the ring retries `EAGAIN` without bound:
on a filesystem without `FMODE_NOWAIT` every read/write returns `EAGAIN` and is resubmitted
forever.**
`crates/nerofs-storage/src/native.rs:538-543` (`open_regular` adds `O_NONBLOCK` and never clears
it); `uring.rs:880-897`, `:908-936`, `:537-540`. For a file opened `O_NONBLOCK` whose filesystem
does not set `FMODE_NOWAIT` and is not pollable, io_uring sets `REQ_F_NOWAIT` and completes a
would-block read or write with `-EAGAIN` instead of punting it to io-wq. The ring resubmits
immediately, the kernel answers `-EAGAIN` again: 100 % CPU on the ring thread, the request never
completes, a sync behind it never starts, and `Drop` never returns. `pwrite`/`pread` (the pool)
ignore `O_NONBLOCK` on regular files, so the pool works on the same files. Files created by
`NativePlane::create` are not `O_NONBLOCK`; files reopened through `open_file` (and `setattr`'s
truncate descriptor) are.
*Fix:* clear `O_NONBLOCK` (`fcntl(F_SETFL)`) once `open_regular` has verified the regular file;
additionally treat `EAGAIN` on a transfer as an error (as the pool) or bound the retries, and
add a test that `open_file` descriptors are blocking.

**I-5 — `UringBackend::new` does not refuse kernels whose io_uring lacks what the ring needs;
on them the ring hangs or busy-loops instead of returning `Unsupported` (R-1.7b-7,
`DEPLOYMENT_ARCHITECTURE.md` §15 "kernel feature missing").**
`uring.rs:355-357`, `:830-849`, `:859-861`, `:598-609`. The ring uses `IORING_OP_READ`/`WRITE`
(kernel 5.6) and `IORING_ENTER_EXT_ARG` waits with a timeout (5.11). On 5.1–5.5 the eventfd read
completes with `-EINVAL`; `reap` clears `wake_armed` for any WAKE CQE regardless of `res`, the
loop re-arms, `submit_and_wait(1)` returns at once with the same error: a busy loop; every
read/write fails with `InvalidArgument`. On 5.6–5.10 `submit_with_args` fails with `EINVAL`
before submitting anything; `wait` sleeps 1 ms and retries, so while a sync waits nothing is
ever submitted again — writes that sync depends on sit in the SQ forever. NeroFS documents no
minimum kernel.
*Fix:* in `new`, require `params().is_feature_ext_arg()` and probe `IORING_OP_READ`, `WRITE` and
`FSYNC` (`Probe`), returning `Unsupported` otherwise; in `reap`, treat a WAKE CQE with
`res < 0` as fatal for the ring (or back off) instead of re-arming in a tight loop.

**I-6 — The `SAFETY` argument rests on a contract of a public, safe trait method that is not
written down or enforced.**
`backend.rs:145-151` (`HostFile::raw_fd`, default `None`), `:172-174`; `uring.rs:770-776`. The
comment says the descriptor "stays open while the `IoFile` lives", but any safe `HostFile`
implementation may return an arbitrary integer, a descriptor it does not own, or close and
reopen its descriptor. The ring then reads from or writes the caller's data to whatever open
file has that number (an I/O-safety violation the unsafe block is meant to exclude; with a
descriptor on `/proc/self/mem` it becomes a memory write). Today only `std::fs::File` returns
`Some`, so nothing is exploitable, but this is the soundness boundary of the project's first
`unsafe`.
*Fix:* return `Option<BorrowedFd<'_>>` and document the requirement (the descriptor stays open
and refers to the same open file description for the life of `self`), or seal the capability
(a crate-private trait implemented only for `std::fs::File`, or a downcast), and quote that
contract in the `SAFETY` comment.

**I-7 — The tests do not exercise the paths that carry the safety and INV-2 argument on the
ring.**
`src/tests/uring.rs`; `src/tests/mod.rs:80-86`; `src/testing.rs:132-160` (`FaultyFile` has no
descriptor); `src/tests/fsync.rs:98-133`; `src/tests/pool.rs:275` (pool only). With
`NEROFS_TEST_BACKEND=uring` every fault-injecting test (the whole INV-2 suite, including
`concurrent_syncs_report_the_error_exactly_once…`) runs *inline* on the ring thread with the
pool's `exec_sync`, not through `InFlight::Sync`; the ring's sync path is covered by one
pipe-`EINVAL` test. Untested: `Table::drop`, `Ring::drop`, `fail_remaining` (the leak and
fail-on-unknown-outcome logic of R-1.7b-5), concurrent ring syncs after a failure (the `syncing`
exclusion), write resubmission after a short write, and the unwinding-sync test against the
ring. The "3×60/60 on io_uring" evidence therefore says less about INV-2 on the ring than it
appears to, and `SECURITY_ARCHITECTURE.md` §9 overstates the coverage.
*Fix:* add (a) a `HostFile` test double that returns a real descriptor and panics in
`raw_fd`/`Drop` on demand, to drive the unwind path and assert that waiters get errors, the
files are failed, and later submits are refused; (b) 64 concurrent ring syncs on a pipe-backed
file asserting one `Io` and 63 `ReadOnly` (the ring version of the fsync test); (c) a
short-write test (a pipe with a reader thread); (d) run `pool.rs`'s unwinding test against
both backends.

**I-8 — Benchmark: the queue depth is one more than stated.**
`crates/nerofs-storage/examples/io_backend_bench.rs:98-104` with callers at `:184`, `:197`,
`:210`. `w.push(Instant::now(), b.read_at(...)?)` submits the new request *before* `push` waits
for the oldest when the window is full, so up to `depth + 1` requests are outstanding: "QD 1"
is QD 2, "QD 8" is 9, "QD 32" is 33. QD 1 random read is one of the two patterns that decide
ADR-0013 (R-1.7b-9), and the overlap favours backends with several workers.
*Fix:* make room first (`if window full { pop() }`), then submit and push.

**I-9 — Benchmark: runs are not independent and the order is fixed.**
`tools/bench/io-backend.sh:70-79`, `:95-108`; `io_backend_bench.rs:191-203`. Backends always run
in the order pool4 → pool16 → uring, with no `sync`/settle before write scenarios: the dirty
pages of one backend's 10 s buffered `rand-write-4k` are written back during the next backend's
run, so the last backend (io_uring) is systematically penalised on writes — the direction of
the ">5 % elsewhere" veto in R-1.7b-9. `rand-write-4k` is buffered with no sync, so it measures
page-cache copy and dirty throttling rather than the disk (state it in ADR-0013). The page cache
is dropped only when `sudo -n` works; `page_cache_dropped_before_reads` records the first
attempt only, and a later failure is ignored (`drop_caches || true`).
*Fix:* `sync` and drop caches before every run (fail the run, not just record it, when that is
impossible), rotate or randomise the backend order per run, record per-row whether the cache was
dropped, and describe what `rand-write-4k` measures.

#### Minor

**M-1 — Two "cannot happen" branches leave a request counted in flight forever, which would
hang `Drop`.** `uring.rs:271-283` (`insert` drops the op when the free slot is missing but still
increments `live`), `:765-769` (`push` returns when `entry()` is `None`, leaving the request
in the table, unsubmitted, and a sync's id in `syncing`). `entry()` returns `None` e.g. if a
`HostFile` returns `Some` then `None` from `raw_fd` (I-6). *Fix:* on `None`, take the request
back out and `fail` it (as the push-error branch does).

**M-2 — `UringConfig { entries: 1 }` is accepted but breaks the SQ-room argument.**
`uring.rs:557-560`, `:777-781`. With one SQ entry, `limit` is 1, so request + wake need two
slots; after a failed `io_uring_enter` leaves the wake entry in the SQ, the next request push
fails and `fail` marks a sync's file failed spuriously. *Fix:* reject `entries < 2` in `new`
(or compute `limit = sq_entries - 1` with a minimum of two entries).

**M-3 — A zero-length read is submitted to the kernel (with a dangling pointer); the pool returns
`Ok(empty)` without a syscall.** `uring.rs:655-666`. Results differ on descriptors whose read
fails (write-only, directory): the ring returns `EBADF`/`EISDIR`, the pool succeeds; a zero
length at offset `u64::MAX` is "current file position" for io_uring. *Fix:* complete
`len == 0` with `Ok(Vec::new())` before submitting, as empty writes already are.

**M-4 — Back-pressure is looser than the pool's.** `uring.rs:577-578`, `:626-636`, `:397-400`.
The ring moves up to `capacity` requests into `ready` regardless of `live`, so up to
2 × `queue_depth` requests are queued before submitters block; syncs parked in `waiting` do not
count at all (a caller issuing syncs on a file whose barrier is held elsewhere is never
throttled); `queued()` reports only the inbox. *Fix:* take only `limit - live` plus a small
margin, count `waiting` against the bound, and document `queued()`.

**M-5 — `Table::drop` drops the `IoFile` of an in-flight request.** `uring.rs:299-313`. If it is
the last clone, the host descriptor is closed while the request is in flight. Today this is safe
because the kernel resolved the file at submission; it would stop being safe with linked,
drained or `IOSQE_ASYNC` requests, whose file is looked up lazily. It also fails files of
in-flight *reads* (harmless, over-conservative). *Fix:* also `mem::forget` the `IoFile` clone
(leaking one `Arc` is cheap and closes the argument); fail the file only for writes and syncs.

**M-6 — The eventfd buffer is a `Box` while the kernel writes it.** `uring.rs:526`, `:600`,
`:976`. `Box` carries uniqueness (`noalias`) assumptions; moving it into `mem::forget` while a
read may still be queued is outside what the language guarantees for memory written behind its
back. *Fix:* allocate with `Box::into_raw` and keep a raw pointer (freed in `disarm_wake`,
leaked otherwise).

**M-7 — On an abnormal exit every never-started sync trips the shared latch.** `uring.rs:218-221`,
`:981-987`. Over-conservative but safe; combined with I-1 it happens on a normal shutdown.
Document it in R-1.7b-5 once I-1 is fixed.

**M-8 — Latency is measured in submission order.** `io_backend_bench.rs:106-113`. A request that
completes early is timed when the older ones ahead of it have been waited for (head-of-line), so
p99/p99.9 at QD 8/32 overstate service latency, more for backends that complete out of order.
*Fix:* timestamp in the completion path (or say so in ADR-0013; throughput and QD-1 numbers are
unaffected).

**M-9 — R-1.7b-9 is inconsistent between documents.** `plan/phase-1/WP-1.7b.md:69-76` says
3 runs per point; `plan/DECISIONS.md` R-1.7b-9 and `tools/bench/io-backend.sh:14,19` use 5; the
sequential queue depth (8) is only in `DECISIONS.md`. *Fix:* align the WP text.

**M-10 — The environment capture may put host-derived names into committed raw data.**
`tools/bench/io-backend.sh:61-63`: `findmnt -o SOURCE` records the device path, which for LVM
installs often contains a volume-group name derived from the machine name. *Fix:* record only
`FSTYPE,OPTIONS` (or scrub `SOURCE`) and check the raw data before committing it.

**M-11 — Scope items not in the package.** 1.7b-5 names the threat model, which has no
io_uring entry (`docs/THREAT_MODEL.md`); 1.7b-3 raw data and 1.7b-4 ADR-0013 are absent
(acceptance criterion 3 open). Expected later in the WP; noted so it is not closed without them.

**M-12 — Weak assertions on ring errors.** `src/tests/uring.rs:177`, `:203` assert only
`!= ReadOnly`. *Fix:* assert the mapped kind (`InvalidArgument` for `EINVAL`, `Io` for `EBADF`)
so a mapping regression is caught.

**M-13 — `ENOMEM` at setup is `Io`, not `Unsupported`.** `uring.rs:332-345`. Kernels before
5.12 charge rings to `RLIMIT_MEMLOCK` and fail with `ENOMEM`; the caller then sees a hard error
instead of the documented "choose the pool" outcome. *Fix:* map `ENOMEM` at setup to
`Unsupported` (with the message) or document it.

### Liveness notes (central question 3)

Checked and found sound, apart from I-1, I-4, I-5 and M-1/M-2: no lost wake-up (the eventfd
counter persists between a signal and the next armed read, and the inbox is re-read after every
completion); `submit_and_wait(1)` is never called with nothing that can complete while the
inbox is open (the wake read is armed whenever not closed); after close, every wait has either a
request in flight or the 1 ms timeout (`waiting` non-empty); `ETIME`/`EINTR`/`EAGAIN`/`EBUSY` are
expected and do not sleep; CQ overflow is impossible; the 1 ms timer only runs while a sync is
parked. A sync whose barrier is held forever (by another backend or a leaked guard) keeps the
ring waking every millisecond and makes `Drop` wait forever — the same as the pool, whose worker
blocks in `wait_for`. Inline operations block the ring for their duration (R-1.7b-3 cost); an
inline `exec_sync` can additionally block on `sync_lock` while another backend syncs the same
descriptor-less file (test doubles only).

### ⚠️ Cannot verify

- Results of the VFS SIGKILL loop (300 kills) and the 200 dm-flakey power cuts on io_uring
  (still running; not assumed).
- io-uring 0.7.17 internals: whether `submit_with_args` checks `FEAT_EXT_ARG` itself (believed
  not), and `IoUring`'s `Drop` (believed: munmap, then close of the ring fd, no wait).
- Exact kernels and filesystems without `FMODE_NOWAIT` (I-4: believed FUSE, vfat/exfat and some
  out-of-tree filesystems; ext4/xfs/btrfs set it) and older-kernel handling of `O_NONBLOCK`
  regular files.
- Whether the eventfd read is served by internal poll (eventfd sets `FMODE_NOWAIT` on current
  kernels) or by a blocked io-wq worker on older ones; either works, but cancellation on ring
  close differs.
- That GitHub's `ubuntu-24.04` and `ubuntu-24.04-arm` runners permit io_uring (the new CI steps
  were not run in this package).
- Whether any present or planned caller shares one `IoFile` across two backends (I-3); none
  found in production code today.
- The kernel's file lookup timing for non-linked requests (M-5): believed at issue time inside
  `io_uring_enter`.

### What is good

Registration under the inbox lock mirrors `Queue::push` exactly; INV-2 ordering on the ring
(`mark_failed` before `complete`) is right; the unwind design (`catch_unwind` around the ring,
leak in `Table::drop`, `fail_remaining` for the inbox) leaves no waiter hanging after a thread
death; the unsafe surface is two small blocks with accurate comments; the no-skip rule for CI
and the opt-in feature follow ADR-0003 and R-1.7b-7/8.

### Controller disposition

All findings handled in `db9afbd` (section 4 of `plan/phase-1/WP-1.7b.md`, R-1.7b-10…13).

## Round 2 — Opus reviewer (integrity, security), `db9afbd`


- Reviewer: G2 (Opus), independent of the author
- Date: 2026-12-02
- Scope: commit `db9afbd` (`fix(storage): io_uring backend G2 round 1 (WP-1.7b)`) against the
  round-1 review of `6714b8a` (I-1…I-9, M-1…M-13), the controller rulings (`plan/phase-1/WP-1.7b.md`
  §4, R-1.7b-10…13) and the rewritten parts: the shared sync slot (`SyncClaim`, `try_claim_sync`,
  `claim_sync`, `exec_sync_claimed`), the descriptor recognised by downcast at registration, the
  new `run` loop, `WakeBuf`, `Table::drop`, `check_kernel`, the test hook `with_panic_after`, and
  `NativePlane::open_regular` clearing `O_NONBLOCK`. Untouched code was not re-reviewed.
- Method: reading of the diff and of the resulting `uring.rs`, `backend.rs`, `native.rs` and
  `src/tests/uring.rs`; reasoning about every exit, wait and release path. No code was run by the
  reviewer. Lab evidence is the author's and the controller's (below).

### Verdicts

- **Spec compliance: ✅** — R-1.7b-4 (sync exclusion, now across backends), R-1.7b-6 (drain on
  drop), R-1.7b-7 (refusal of unfit kernels) and the R-1.7b-9 fairness points are met as amended
  by §4. Acceptance criterion 3 (raw benchmark data, ADR-0013, threat-model entry) is still open,
  as ruled for M-11; the WP cannot close without it.
- **Integrity/Security: approved** — every Important finding is resolved; INV-2 and R-1.4-18 hold
  on all paths examined, including across backends; the three `unsafe` blocks are justified by
  invariants that the code now enforces rather than assumes. Two Minor findings and three nits
  below; none blocks.

Count: new findings Critical 0 · Important 0 · Minor 2 · Nit 3. Round-1 findings: 18 Resolved,
1 Partially (M-4), 3 Accepted-differently (M-7, M-8, M-11).

### Evidence considered (author's and controller's, lab VM, kernel 6.12, on `db9afbd`)

fmt, clippy `-D warnings` (default and `--all-features`), shellcheck, `check-unsafe`,
`check-headers` clean; nerofs-storage 66/66 on the pool and 3×66/66 with
`NEROFS_TEST_BACKEND=uring` (15 io_uring-specific tests, including the abnormal-exit hook);
nerofs-vfs 158/158 on io_uring; a 2-run benchmark smoke showing the rotated order and the
device-free mount capture; the VFS SIGKILL loop on io_uring, 300 kills passed (355 597 operations,
8 871 checkpoints, 18 144 retirements); 200 dm-flakey power cuts on io_uring passed (7 cuts lost
only operations reported non-durable; 20 of 600 canaries survived).

### Per-finding status

| Finding | Status | Notes |
|---|---|---|
| I-1 drain on drop | Resolved | `Inbox::take` returns `(closed, left)` read under one lock; `run` breaks only when idle, closed **and** empty; when idle with work left it `continue`s without waiting (no reliance on a consumed wake-up). Liveness re-checked below. Regression test `dropping_the_backend_runs_inline_requests_queued_behind_a_full_ring` (ring of 4, writes then truncates and syncs, latch stays clean). |
| I-2 sync retried on EINTR/EAGAIN | Resolved | Every negative sync result fails the file, then releases the slot, then answers the waiter. `is_eintr` is used for transfers only. |
| I-3 syncs not excluded across backends | Resolved | One slot per `FileInner` (`sync_busy` + `sync_free`), claimed blocking by `exec_sync` and without blocking by the ring; the outcome is recorded before release on every path (see below). Test `ring_and_pool_syncs_of_one_file_are_serialised` would fail without the shared slot. |
| I-4 `O_NONBLOCK` + unbounded EAGAIN | Resolved | `open_regular` clears `O_NONBLOCK` after the type/identity check (`native.rs:550-557`); this covers `open_file`, the reopen path and setattr's truncate descriptor. The remaining `O_NONBLOCK` open (setattr's `fchmod` descriptor) does no I/O. EAGAIN on a transfer is now an error. Test reads the flags from `/proc/self/fdinfo`. |
| I-5 kernel check | Resolved | `check_kernel` (`uring.rs:389`) requires `IORING_FEAT_EXT_ARG` and probes READ, WRITE, FSYNC; a failing wake read backs off 1 ms instead of spinning. The EXT_ARG check precedes the probe, so `register_probe` is only called on ≥ 5.11. |
| I-6 descriptor from a safe trait method | Resolved | `HostFile::raw_fd` removed; `IoFile` records the descriptor only when `downcast_ref::<std::fs::File>()` succeeds at registration. The `File` is owned by the private `host` box and never replaced, so the number is valid while any clone lives; closing it behind `File`'s back requires `unsafe` elsewhere (I/O safety). Native-plane files are plain `File`s, so production descriptors still reach the ring. |
| I-7 test coverage | Resolved (item c accepted differently) | Added: 64 concurrent ring syncs (one error, 63 `ReadOnly`), ring + pool on one file, a sync unwinding on the ring thread, the drain test, the abnormal exit through the test hook, blocking descriptors. A short-write test was ruled impractical; accepted, the path mirrors the short-read path. See N-1 for one race in the hook test. |
| I-8 queue depth + 1 | Resolved | `Window::submit` waits for the oldest before submitting; the timestamp is taken before the submit. |
| I-9 run independence and order | Resolved | `settle` (sync + drop caches) before every run; the script refuses without passwordless sudo, and under `set -e` a failing settle stops it; the order rotates per run; `rand-write-4k` is documented as page-cache throughput. See N-5. |
| M-1 "cannot happen" branches | Resolved | `Table::insert` never drops the op; `push` takes back and fails a request whose entry cannot be built. |
| M-2 `entries: 1` | Resolved | `< 2` is `InvalidArgument` before setup. |
| M-3 zero-length read | Resolved | Completed with an empty buffer before queueing, after `check_read`. |
| M-4 back-pressure | Partially | `waiting` now counts against the bound and `queued()` documents "about twice the queue depth", but the code comment's goal ("only what can start soon") is not met; see N-2. |
| M-5 `IoFile` dropped while in flight | Resolved | `Table::drop` forgets the `IoFile` of every in-flight entry and fails only writes and syncs. |
| M-6 `Box` written by the kernel | Resolved | `WakeBuf` is a raw allocation; no reference to it exists while a read is queued; it is freed only when `wake_armed` is false (the read's CQE was reaped or never pushed) and leaked otherwise. |
| M-7 never-started syncs trip the latch on abnormal exit | Accepted-differently | Documented in the module docs; with I-1 fixed it no longer happens on a normal drop. |
| M-8 head-of-line latency | Accepted-differently | Documented in the example's docs (p99/p99.9 at QD > 1 overstate service latency). |
| M-9 runs per point | Resolved | WP text now says 5 runs and sequential depth 8. |
| M-10 device name in capture | Resolved | `findmnt -o FSTYPE,OPTIONS` only. |
| M-11 threat model, raw data, ADR-0013 | Accepted-differently | Deferred to the benchmark step; acceptance criterion 3 stays open. |
| M-12 weak assertions | Resolved | `InvalidArgument` for EINVAL, `Io` for EBADF. |
| M-13 ENOMEM at setup | Resolved | Mapped to `Unsupported` with the source attached. |

### Checks of the rewritten parts

**Shared sync slot and INV-2** (`backend.rs:279-294`, `:475-508`, `:589-623`; `uring.rs`
`start_waiting_syncs`, `start`, `start_sync`, `complete`, `fail`, `Table::drop`).
- Claim order is barrier first, then slot, then `check_usable`, on both backends, so the failed
  check is always made by the slot holder. A ring sync waiting for the slot is parked in
  `waiting`, which forces the 1 ms timed wait, so a slot freed by another backend is seen.
- Release after outcome on every path: `exec_sync_claimed` binds the claim before `FailOnUnwind`,
  so on error or unwind the guard (fail) drops before the claim (release); ring completion,
  `Ring::fail` and `Table::drop` call `mark_failed` before `drop(claim)` and before the completer.
  The `check_usable` refusal releases without marking (correct: already failed).
- On an abnormal exit `Table::drop` releases the claim of a sync whose kernel fsync may still be
  running; a later sync on any backend then claims the slot but is refused by `check_usable`,
  because the file was failed first. INV-2 holds.
- No claim is held outside the in-flight table or a running inline call (`waiting` holds none),
  so no path leaks a claim and leaves syncs blocked forever. The ring thread never blocks on the
  slot (only `try_claim_sync`), and the inline descriptor-less path no longer calls `wait_for`,
  which removes the round-1 note about the ring blocking on another backend's sync.
- The slot mutex is held only for flag flips; the old `sync_lock` held across the host call could
  be poisoned by an unwinding sync, the new design cannot.
- R-1.4-18 is unchanged: tickets are monotonic and taken under the inbox lock, and the
  non-blocking `barrier_passed` is evaluated before the claim.

**`run` loop** (`uring.rs:687-720`).
- Exit only when idle (ready, waiting, table empty), `left == 0` and closed, read atomically with
  the take; after close nothing more can be pushed.
- `continue` when idle with work left: the next iteration has `held == 0`, so `room ≥ 1` and the
  loop makes progress; no busy spin.
- Not idle implies a completion source: after `start_ready`, a non-empty `ready` means
  `live == limit ≥ 1`; otherwise `live > 0` or `waiting` is non-empty (timed wait). With the wake
  disarmed after close, `submit_and_wait(1)` is therefore never called with nothing that can
  complete.
- `room` may be 0 when `waiting` alone fills the queue depth; those syncs depend only on
  mutations ahead of them (FIFO registration under the inbox lock) or on another backend, so they
  drain without taking more from the inbox. No deadlock.

**`WakeBuf`** (`uring.rs:605-622`): the third `unsafe` block frees a pointer from `Box::into_raw`
exactly once (`free` takes `self`; `wake_buf` is an `Option` taken before freeing). Both callers
(end of `run` after `disarm_wake`, `Ring::drop` when not armed) only free with no read queued.
`*mut` makes `Ring` `!Send`; it is built inside the thread closure, so that is fine.

**`Table::drop`** (`uring.rs:307-345`): leaks buffer and `IoFile` of every in-flight entry (the
descriptor stays open for a kernel that may still use it), releases guards and claims after
failing the file, drops completers so waiters get an error. Reads fail nothing. Field order
(`ring` first, `table` last) still puts the ring close before the leak decision, which does not
depend on it.

**Test hook** (`with_panic_after`, `count_completion`): `cfg(test)` only; the production variant
is a no-op over two inert fields. The panic fires before the completed op is taken out of the
table, so the abnormal-exit test deterministically has a write in the table (file failed,
`failures > 0`).

**`open_regular`**: `F_GETFL`/`F_SETFL` after the regular-file check; on failure the `OwnedFd` is
closed and an error returned. The FIFO-swap protection of the open is kept.

### New findings

### Critical

None.

### Important

None.

### Minor

**N-1 — The abnormal-exit test can race with `fail_remaining` on its last assertion.**
`crates/nerofs-storage/src/tests/uring.rs:519-551`; `uring.rs:463-467`, `:216-226`. Wake-up CQEs
do not count toward `panic_after`, and `room` lets `ready` grow by up to `limit − live + 8` per
iteration, so the ring can take all 40 writes and the sync before the fourth completion. Then
every waiter is answered inside `Ring::drop` (ready, waiting) and `Table::drop` (in flight),
*before* the thread reaches `fail_remaining`, which is what sets `closed`. The test thread can
wake from its last `wait`, call `b.write_at(...)`, find the inbox still open and get `Ok`, so
`assert!(b.write_at(...).is_err())` fails. The window is small (it passed 3×), but it is a flake,
not a product defect: the accepted request is failed by `fail_remaining` a moment later, no
waiter hangs. *Fix:* mark the inbox closed at the start of `Ring::drop` (before any waiter is
answered), or relax the test to "the submit fails or its wait fails".

**N-2 — `room` does not subtract `ready`, so back-pressure is not "close to the pool's" as the
comment says.** `uring.rs:689-695`. `room = min(limit − live + 8, capacity − held)`; when the ring
is saturated, each iteration reaps k completions, starts k from `ready` and takes k + 8 more, so
`ready` grows by about 8 per iteration until `held` reaches the queue depth; under sustained load
the total queued is still about 2 × queue depth, as before the fix. Not an integrity issue, and
`queued()` now documents the factor, but the code comment and the §4 M-4 ruling text describe a
tighter bound than the code gives. *Fix:* `room = (limit − live + 8).saturating_sub(ready.len())`
bounded by `capacity − held` (idle still gives `limit + 8 > 0`, so the I-1 `continue` keeps making
progress), or reword the comment and ruling.

### Nits

**N-3 — Documentation drift.** `plan/phase-1/WP-1.7b.md` R-1.7b-5 still says the table leaks
"buffers" and fails "in-flight syncs" (now: buffers and file handles; writes and syncs);
`plan/DECISIONS.md` R-1.7b-3 still says "EINTR/EAGAIN retried" and no row records "a sync is never
retried" (I-2) — R-1.7b-11 covers EAGAIN only. §4 says it amends the text above, so this is
traceability only; a one-line DECISIONS row for I-2 would close it. `Inbox::fail_remaining`'s doc
says "after the ring thread ended abnormally" but it runs after every exit (a no-op on a normal
one).

**N-4 — `exec_sync_claimed` does not check that the claim belongs to `self`.**
`backend.rs:597-599`. A claim of another file would silently bypass serialisation. The only caller
passes the claim taken from the same `IoFile`, so nothing is wrong today; a
`debug_assert!(Arc::ptr_eq(&claim.inner, &self.inner))` would make the precondition explicit.

**N-5 — Rotation is uneven over 5 runs.** `tools/bench/io-backend.sh` rotates modulo 3, so with
the default 5 runs `pool4` and `pool16` lead twice and `uring` once. With a settle before every
run the carry-over the rotation guards against is mostly gone; mention it in ADR-0013 or use a
multiple of 3 runs.

### Outside scope

Nothing serious noticed in untouched code.

### ⚠️ Cannot verify

- io-uring 0.7.17 internals (`register_probe`, `params().is_feature_ext_arg()`) beyond their
  documented behavior; the lab build and tests exercise them on 6.12 only — the refusal branches
  on older kernels are untested.
- That GitHub's `ubuntu-24.04` and `ubuntu-24.04-arm` runners permit io_uring (CI not observed).
- The EAGAIN-as-error choice on kernels with historical spurious `-EAGAIN` on blocking regular
  files (believed fixed before 5.11, the new minimum).

### Controller disposition

N-1…N-5 fixed in the next commit (section 5 of `plan/phase-1/WP-1.7b.md`, R-1.7b-14); the abnormal-exit test passed 200 of 200 repetitions and the io_uring test module 30 of 30 afterwards. WP-1.7b code accepted; acceptance criterion 3 (benchmark raw data, ADR-0013, threat-model entry) open.
