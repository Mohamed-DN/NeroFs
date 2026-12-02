# G6 review — VFS (`crates/nerofs-vfs`)

Reviewer model: Claude Opus 5.5; commit reviewed: `725d7672546d1fb1209ac5fe2a832e7456b234fc` (branch
`wp-1.7b`; HEAD moved from `d9cbb9c` to `725d767` during the review, a docs-only plan commit; the
production VFS code is byte-identical to `0ec2a2e`, where the A3 runs were made: since then only
`src/vfs/tests/real.rs` and `Cargo.toml` changed under `crates/nerofs-vfs`).

## Verdict

**Changes needed**: one Important finding (VF-1), which must be fixed or ruled on before exit. The
write-ahead core held up under review: journal → engine/data ordering, overlay, applier, checkpoint
order, two-cursor recovery, the R-1.5-19 removal set, rename atomicity and failure stickiness all
check out (see "Checked and fine"). The other findings are Minor or Nit.

Counts: Critical 0 · Important 1 · Minor 3 · Nit 2.

## Findings

### VF-1 Important — A size or offset the VFS accepts but the host file system cannot store makes the dataset permanently unopenable

- Where: `crates/nerofs-vfs/src/vfs/ops.rs:649-662` (setattr accepts any `size <= MAX_FILE_SIZE`),
  `ops.rs:595-598` (write accepts any `offset + len <= MAX_FILE_SIZE`), `record.rs:72`
  (`MAX_FILE_SIZE = 2^63 - 1`); `vfs/apply.rs:255-258` (any data-plane error fails the dataset);
  `vfs/recovery.rs:174-186` and `recovery.rs:291-298` (a replay error fails `Vfs::open`);
  `data_native.rs:454-464` and `data_native.rs:213-220` (the host error fails the store);
  `nerofs-storage/src/errno.rs:39` (`EFBIG` → `InvalidArgument`); `data.rs:175`, `data.rs:240-250`
  (`SimData` refuses more than 1 GiB with `InvalidArgument`).
- What: the mutation path checks sizes and write ends only against `MAX_FILE_SIZE` (2^63 − 1).
  ext4 with 4 KiB blocks (the lab and target file system, R-P-2) caps a file at 16 TiB
  (`s_maxbytes`), and `ftruncate` or `pwrite` past that fails with `EFBIG`. The record is valid, so
  it is logged, synced and acknowledged `local-durable` (setattr is always `local-durable`). Then:
  1. The applier's `truncate`/`write_at` gets `EFBIG`, which the plane maps to `InvalidArgument`.
     `NativeData::track` fails the store (only `Corrupt` is exempt), and `apply_batch` fails the
     dataset with `DataPlane`: every later mutation is `ReadOnly` and data reads return `Io`.
  2. On reopen, recovery replays the same durable record from `K + 1`, hits the same `EFBIG`, and
     `Vfs::open` returns the error. The dataset can no longer be opened. The journal cannot be
     retired past the record and the record cannot be applied. The operator cannot fix this (it is
     not like `ENOSPC`, where space can be freed); it needs journal surgery or a move to another
     file system.
  3. If the server runs with `RLIMIT_FSIZE` set (for example systemd `LimitFSIZE=`), the `pwrite`
     raises `SIGXFSZ`. Its default action terminates the process, at apply time and again on every
     replay: a crash loop. This depends on the environment; it is the POSIX behaviour, not observed
     here.
- Failure scenario: any client with write access runs `truncate -s 20T f` (NFS SETATTR size =
  20 TiB, well below `MAX_FILE_SIZE`) on an ext4-backed dataset. The reply is success
  (`local-durable`), the applier fails the dataset within one tick, and every later `Vfs::open`
  fails. A `write(f, 1 << 45, b"x", Volatile)` does the same once the applier syncs it. With
  `SimData` the threshold is 1 GiB, which is why no test sees it: the generator never produces a
  valid size or offset above 65 536 (`model/opgen.rs:483-497`, `opgen.rs:536-545` produce either
  small values or values above `MAX_FILE_SIZE`). The model's 256 MiB `MAX_MATERIALIZED` cap makes
  such ops an `Outcome::ModelLimit` the harness avoids, and the real loop writes at offsets
  below 70 000. So A3 and A4 never cover sizes between "small" and "invalid".
- Suggested fix: refuse before logging. Give `DataStore` a `max_file_size()`, probed once at open
  (for example `fpathconf(_PC_FILESIZEBITS)` on the data root, or a one-time `ftruncate` probe on a
  scratch file), and check `size` / `offset + len` against `min(MAX_FILE_SIZE, max_file_size)` in
  `write` and `setattr`. Return a "file too large" kind (NFS3ERR_FBIG / `STATUS_DISK_FULL`
  mapping for Phase 3), or `InvalidArgument` until such a kind exists. Add a model and real-stack
  test with a size above the host limit. Also decide (a ruling is enough) what recovery does with a
  durable record whose data effect the host refuses permanently: today `ENOSPC` at replay (accepted
  by OQ-5/R-1.5-10 as "data safe in the journal") has the same refuse-to-open shape, and the brief's
  §4.6 restart column ("replay data from K + 1") assumes the replay can succeed.

### VF-2 Minor — The overlay's memory bound counts payload bytes, not memory held

- Where: `vfs/ops.rs:329-334` (`bytes: payload.len()`), `vfs/overlay.rs:110-131`, `overlay.rs:146-158`,
  `vfs/mod.rs:93-94` (`max_pending_bytes`, 256 MiB).
- What: each pending record is charged its encoded payload length. For a small record (a 1-byte
  WRITE is 123 payload bytes), the memory held is much larger. The `Arc<Record>` allocation is the
  size of the largest `Record` variant (RENAME holds three or four `InodeRecord`s plus two name
  `Vec`s, several hundred bytes). On top of that come the `keys` B-tree entry (a 9-byte key and a
  99-byte encoded inode value, plus node overhead), the per-inode `VecDeque` entry and the `Pending`
  in the queue. By this reading (estimated, not measured), memory per small record is around 5–6×
  the charged bytes, so the 256 MiB bound can mean well over 1 GiB per dataset under back-pressure
  (a slow data disk with a stream of small volatile writes or creates).
- Failure scenario: many datasets on one server, a data disk that stalls the applier, and clients
  issuing small unstable writes. Each dataset's overlay grows to its "256 MiB" bound with several
  times that in RSS, and the server is OOM-killed instead of applying back-pressure.
- Suggested fix: charge a per-record constant (for example `size_of::<Record>()` plus the key and
  value sizes of its engine effects) on top of the payload, or count records as well as bytes.
  Measure with step 1.7's tooling.

### VF-3 Minor — A4 evidence: the WP-1.6 nightly acceptance is unmet, and the A4 report is stale on it

- Where: `plan/phase-1/WP-1.6.md:109` (A4 acceptance: "nightly workflow green on its first manual
  dispatch"); `plan/phase-1/reports/a4-crash.md:27`, `a4-crash.md:30`, `a4-crash.md:59-60`;
  `plan/phase-1/LEDGER.md:88` ("The first scheduled run … did not start on GitHub (0 runs
  listed)").
- What: the only 10 000-point run of the VFS *simulated* crash sweep was on the dev VM, which has
  since been destroyed. The report says the nightly "repeats it with 100 000 points every day" and
  lists it as "first run pending at the time of writing". The ledger records that the run never
  started and that no manual dispatch was made. A4's 10 000-point floor is still met by the lab
  runs (10 000 real SIGKILLs and 1 000 power cuts, plus the journal's 100 000 simulated points).
  But WP-1.6 §6 makes the nightly's first green dispatch an acceptance criterion, and the A4
  report describes a repetition that has not happened.
- Failure scenario: the G6 exit relies on "the nightly repeats the sim sweep" while no nightly
  run exists. A regression in the simulated sweep (which alone exercises torn data pages and
  engine-commit loss) would go unseen until someone runs it by hand.
- Suggested fix: dispatch the nightly once and record the run in the ledger and the A4 report.
  Failing that, rerun `NEROFS_VFS_CRASH_POINTS=10000` on the lab VM at the exit commit, and
  correct `a4-crash.md` lines 30 and 59-60.

### VF-4 Minor — Test gap: no test runs concurrent client threads against the model, or under crashes

- Where: `vfs/tests/prop.rs:344-388` (single thread, `ApplierMode::Manual`); `vfs/tests/crash.rs`
  (single-threaded sweep); `vfs/tests/real.rs:405-447` (the child runs one operation at a time).
  The only multi-mutator tests are `fail_then_reopen_journal_concurrent_waiters` (`crash.rs:1186`)
  and the deterministic `a_reader_never_misses_a_change_between_commit_and_prune` (`unit.rs:494`).
- What: production is concurrent (many protocol threads, the applier thread, group commit). The
  interleavings that carry the durability argument are covered by reasoning and two narrow tests
  only: append, then overlay insert, both under the mutation lock; `sync()` outside the lock;
  `durable_lsn()` read by the applier before the record is in the overlay; prune after commit
  while readers hold the read lock; `wait_for_room` and `drained`. I checked these by hand and
  found them correct (see below). But no harness compares concurrent histories against the model,
  and no crash test has more than one client thread in flight.
- Failure scenario: a future change, for example inserting into the overlay outside the mutation
  lock or moving `make_durable` before the insert, breaks the LSN-contiguity or ack-ordering
  argument. Every current test still passes, because each runs one mutator at a time.
- Suggested fix (Phase 2 is fine, but record it): a stress test with N client threads on
  `ApplierMode::Thread`. Each thread works in its own subdirectory, so the per-thread model stays
  sequential. Crash or kill the stack at random, then check the R-1.6-4 prefix rule per thread plus
  global `journal end ≥ max acknowledged LSN`. Add a `loom` model of the overlay insert/prune/read
  protocol (TESTING_STRATEGY.md row "Concurrency").

### VF-5 Nit — `SimData` is more lenient than `NativeData` across a process kill

- Where: `data.rs:463-470` (`ProcessKill` keeps the `dirty` page sets), `data.rs:668-685`
  (`sync_dirty` syncs every file in the store), against `data_native.rs:56-61` ("the dirty sets
  are empty after a restart"), and R-1.5-22.
- What: after a simulated process kill, the next "process" `sync_dirty` makes durable every file
  the *previous* process dirtied, whether or not replay touched it again. `NativeData` syncs only
  what the new process touched (plus the R-1.5-22 directory cover). Today this is harmless:
  replay from `K + 1` touches every effect after the last checkpoint again. But the simulated
  sweep cannot detect a regression of that rule, for example a future replay that skips the data
  effects of some records, or a lost `cover`. Only the real SIGKILL and power-cut loops can.
- Suggested fix: on `ProcessKill`, have `SimData` move the dirty pages into a "kernel writeback"
  set that a later `sync_dirty` does not cover (a power loss then still decides them page by
  page). Or document the limit in the `sim` module docs.

### VF-6 Nit — PC-72 needs a VFS-level "unstable data may have been lost" epoch, which does not exist yet

- Where: `docs/PROTOCOL_COMPATIBILITY.md:421` (PC-72: the write verifier changes "whenever UNSTABLE
  data may have been lost, including after a sticky fsync failure"); `vfs/mod.rs` has no such
  counter or generation (only `failures()` and `stats()`).
- What: a forward contract gap, not a Phase 1 bug. The protocol layer (Phase 3) can derive a
  verifier only from something the VFS exposes: a per-open generation, bumped when the dataset
  is reopened or fails with a journal or data-plane cause.
- Suggested fix: note it in the Phase 3 backlog, or add `Vfs::epoch()` now; it costs one atomic.

## Checked and fine

- **Write-ahead (R-1.3-3, R-1.5-4):** the applier takes only records `≤ journal.durable_lsn()`
  (`applier.rs:388-394`); the batch must be contiguous with `applied` (`apply.rs:226-237`); data
  effects come only from applier batches or recovery replay of durable records. `INIT` is appended
  `LocalDurable` before it is applied (`recovery.rs:232-237`).
- **Ack ordering:** each record is appended and inserted into the overlay under the mutation lock
  (`ops.rs:310-348`), and `make_durable` runs after the lock is released. `GroupCommit::sync`
  targets `last_lsn` at call time (`nerofs-journal/src/group.rs:119-124`), so every ack covers its
  own record and everything earlier. A record that is durable but not yet inserted is never
  skipped: the applier's `take` stops at the queue's contiguous tail.
- **ALLOC before use (§3.4):** the ALLOC is synced under the mutation lock before the id is used
  (`ops.rs:368-386`); after reopen `next = limit = N` (`recovery.rs:315-326`).
- **Checkpoint order:** `sync_dirty` → `K = C` with `Commit::Checkpoint` → `retire_before(C + 1)`,
  under the applier lock so that no apply can interleave (`apply.rs:281-313`). It is refused while
  the dataset is failed. The recovery checkpoint uses the same order (`recovery.rs:310-314`).
- **Recovery (§5):** `F`/`L`/`K` come from one snapshot; `K > L` and `K + 1 < first_lsn` are
  `Corrupt`; `known_durable = L`. Pass 1 builds the removal set as "highest LSN that removes the
  id"; `Recovery` mode is used exactly when `removed[id] ≥ lsn` (`recovery.rs:167-173`).
  Preconditions are checked before data effects for records above `L`, commits are bounded, the
  INIT stamp and dataset are checked before any write, and `applied == last` is asserted.
  Idempotence: every data effect is a "set" and every engine effect a blind put or delete of a
  post-image. The replay of `(K, L]` is data-only, using the same mode function.
- **INV-3:** a missing host file is `Corrupt` in `Steady` mode, in apply, replay and reads alike.
  `rebuild` marks every byte as known or unknown and never zero-fills (`ops.rs:176-228`). I walked
  through host-ahead and host-behind states (truncate shrink and extend, writes past EOF, create
  reset); the `len` estimate from a short read is either exact or at or after the window end, so it
  is safe.
- **Overlay and reader consistency:** readers take the overlay read lock, then the engine snapshot,
  then host bytes. Insert and prune take the write lock; prune runs after commit; host effects of
  records still in the reader's overlay are replayed over the host bytes. A record cannot be
  applied to the host without being in the overlay of every reader that holds the lock.
- **Rename atomicity:** one record, one engine transaction, one overlay insert under the write
  lock. The nlink and size arithmetic is correct for same-directory and cross-directory moves,
  replacing a file and replacing a directory. The descendant walk is bounded (2 048 steps).
  `record::validate_rename` forbids moving or replacing the root or either directory. The applier
  checks the source and replaced entries and the emptiness of a replaced directory.
- **Failure stickiness (§4.6, A5 VFS side):** `check_mutable` runs in `begin` and again in `log`.
  The journal refuses appends after a failure (`nerofs-journal/src/journal.rs:557`). The applier
  stops on data-plane, engine or precondition failures, and keeps applying records up to the
  durable LSN after a journal failure. Data reads return `Io` only for causes in `DATA_UNTRUSTED`.
  `NativeData` keeps its descriptors until a successful sync (R-1.4-16). The store's failed flag
  and the VFS cause are both sticky until reopen.
- **R-1.5-23:** the applier runs under `catch_unwind` with an `ExitGuard`. Every waiter (`drained`,
  `served`, `wake`) has a 10 ms timeout and re-checks the failure state, so a failed or dead
  applier cannot hang a mutator.
- **Lock order:** mutation → overlay, and applier → engine write → data → overlay write. Readers
  take overlay read → engine read → host. The applier never holds the engine write transaction
  while it waits for the overlay lock (prune runs after commit). No path re-enters an overlay read
  lock, so the writer-preferring `RwLock` cannot deadlock. I found no thread that blocks on another
  while holding a lock the other needs.
- **Record codec (hostile input):** every length is bounded by the remaining input
  (`split_at_checked`); WRITE data is checked against `MAX_IO` before the copy; names are 1..=255
  bytes with no NUL, `/`, `.` or `..`; exact consumption; unknown kind or version →
  `UnsupportedFormat`; `validate` is shared by encode and decode. No panics on decode paths.
- **Read-only (`ro_compat`) open:** no replay and no writes beyond the journal's own tail repair
  (C1-4); the overlay from `K + 1` serves the logged state, bounded by `max_pending_bytes`.
- **Confinement:** host names come only from ids (`data_native.rs:122-132`); `RelPath` is resolved
  by the plane; directories at data-file names are `Corrupt`. No `unsafe` in the crate.
- **A11:** no `Instant::now` or `SystemTime` in production VFS code; times come from the `Clock`
  and from records during replay; intervals use `Clock::monotonic` (the 10 ms condvar tick is real
  time by ruling C1-12).
- **Model independence (R-1.5-13):** `model.rs` and `opgen.rs` import only `nerofs_core`.
- **Power-cut and kill hooks (`real.rs`):** the stop-before-cut rule (P-1/P-10) makes every
  `DONE` line an acknowledgement. The prefix check (`covered`, or `covered + 1` only when nothing
  was lost), the orphan-key, host-file and id-reuse checks, and acknowledgements carried across
  iterations (`last_acked = end`) are sound.

## Criteria evidence notes

- **A3 (property test vs model): real.** `prop.rs` compares every outcome, including created ids
  and error kinds, and the full state (attributes, names, structure, bytes) after every step and
  after close and reopen. Applier steps and checkpoints run at random points, so reads go through
  the overlay. The 10 000 × 60 and 10 000 × 400 lab runs (`a3-property.md`) were made at
  `0ec2a2e`; the production VFS code is unchanged since, so they apply to HEAD. Limits: single
  thread, manual applier, simulated stores, and only small or invalid sizes (VF-1, VF-4).
- **A4 (≥ 10 000 crash points, acknowledgements kept, nothing partial): real, with one gap.** The
  checks (journal end ≥ every acknowledgement; state equals the model after a prefix; no orphan
  `I`/`D` keys; host files exactly the live files with their bytes; ids never reused; post-recovery
  extend exposes no stale bytes) are in `crash.rs:576-703` and `real.rs:803-880` and do what the
  report claims. `every_point` crashes before every I/O call of each transition in both crash
  modes. Lab evidence: 10 000 real SIGKILLs and 1 000 dm-flakey power cuts on the current
  production code. The 10 000-point simulated VFS sweep exists only as a ledger row from the
  destroyed dev VM, and the nightly that should repeat it has never run (VF-3). The kill loop
  asserts that checkpoints and retirements happened in the children, not that kills landed inside
  them; that is statistical, which is acceptable given 302 744 checkpoints over 10 000 kills.
- **A5 (VFS side): real.** `fail_then_reopen_journal`, `fail_then_reopen_journal_concurrent_waiters`
  (six writers in a group commit when the fsync fails, all get `ReadOnly`, and every acknowledged
  write survives the reopen) and `fail_then_reopen_data` (write and fsync failure) cover it; the
  code paths are confirmed above. One window is acceptable: a `volatile` write whose append
  linearizes before the failure is recorded can still return success. It promises no durability,
  and the journal refuses appends once failed.
