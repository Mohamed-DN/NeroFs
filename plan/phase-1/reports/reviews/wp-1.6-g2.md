# WP-1.6 G2 review records

## Batch N (nightly workflow) — Sonnet reviewer, round 1


Spec compliance: PASS (all R-1.6-6 and section 5 items met; one comment/ruling inconsistency below)
Quality: approved (no Critical, no Important; Minor items only)

## Verified
- Triggers: only `schedule` (daily cron) and `workflow_dispatch`; no push or pull_request. `permissions: contents: read`. Release mode, `--locked` on every cargo call, `timeout-minutes: 120`, `runs-on: ubuntu-24.04`.
- Pinned checkout SHA `3d3c42e5...` and `rustup toolchain install` are identical to ci.yml (rust-toolchain.toml 1.100.1 is honored).
- Every filter matches a real test and the env var is the one the harness reads:
  - `crash_points_never_lose_acknowledged_records` (nerofs-journal src/tests/crash.rs:176) reads NEROFS_CRASH_POINTS.
  - `sigkill_never_loses_acknowledged_records` (journal src/tests/kill.rs:57, cfg(unix)) reads NEROFS_KILL_ITERS.
  - `--test crash_replay sigkill_then_replay` matches `sigkill_then_replay_rebuilds_the_exact_state` (metadata tests/crash_replay.rs:140), NEROFS_REPLAY_ITERS.
  - `crash_random_workload` (vfs tests/crash.rs:798) reads NEROFS_VFS_CRASH_POINTS and NEROFS_VFS_CRASH_SEED.
  - `vfs_agrees_with_the_model` (prop.rs:84) reads NEROFS_VFS_PROPTEST_CASES and NEROFS_VFS_PROPTEST_SEED.
  - `sigkill_then_recover` matches `sigkill_then_recover_keeps_every_acknowledged_operation` (real.rs:553), NEROFS_VFS_KILL_ITERS and NEROFS_VFS_KILL_SEED. The child test `kill_child` does not match the filter, so nothing is double-run. Each of these tests has exactly one function; none is `#[ignore]`.
- Seeds: the harness uses base+p for p in 0..count, so a day stride of 1 000 000 is non-overlapping for 100 000 counts. The kill-loop seed is a xorshift state, fine for 2e10-sized values. The seed is echoed before every seeded step and the tests print their own seed in failure context.
- Timing arithmetic: 5000x0.039 s = 3.3 min, 1000x0.93 s = 15.5 min, 1000x1.76 s = 29 min, plus about 3 min for the three 100 000 sweeps = about 51 min. With a 10 min build this leaves about 29 min before the 90 min line. Consistent with the report.
- No IPs, host names, user names or local paths in the diff. English only. SPDX header present (check-headers.sh is Rust-only, so not required; N-3 is right). No forbidden files edited (DECISIONS, LEDGER, CHANGELOG, PROJECT_STATUS, README untouched). TESTING_STRATEGY row updated as section 5.3 requires.

## Findings

### Critical
none

### Important
none

### Minor
1. `.github/workflows/nightly.yml:24` The header table says journal crash points cost "~6.5 s per 10 000 points", but the measurement and ruling N-1 say 0.65 s per 10 000 (report: 0.66 s). Failure scenario: a later maintainer who tunes counts from the table over-estimates this step 10x. Fix: change to "~0.65 s per 10 000 points".
2. `.github/workflows/nightly.yml:41-44, 74-79` The dispatch `seed` input is not validated. `env_count` silently falls back to the default seed when the value does not parse (crates/nerofs-vfs/src/vfs/tests/mod.rs:292-297). Failure scenario: someone dispatches with `0xdead` or `-5`; the log prints "base seed: 0xdead" but the harnesses run with their built-in default seeds, so a "reproduction" run reproduces nothing. Fix: after the `-n` branch add `case "$INPUT_SEED" in ''|*[!0-9]*) echo "seed must be decimal"; exit 1;; esac`.
3. `.github/workflows/nightly.yml:82-112` Steps run in sequence with no `if: !cancelled()` or `continue-on-error`. Failure scenario: the 3.3 min journal step fails, so the property, sweep and 29 min kill loop never run that night, and the next night repeats the same fixed-seed failure and hides later harness regressions. Fix (optional): `if: ${{ !cancelled() }}` on steps after the first (the job still ends red), or split into jobs. Acceptable as is for a first version.
4. `.github/workflows/nightly.yml:65-66` The pre-build uses `-p journal -p metadata -p vfs` together, while each run step uses a single `-p`. With resolver 3 the feature sets can differ per invocation (journal's own `test-util` feature is enabled only through vfs's dev-dependency), so a crate may be rebuilt silently inside a "test" step. Failure scenario: extra build minutes land inside step timings; low impact against the 29 min headroom. Fix: run the pre-build step once per `-p` or accept it. Not verifiable without a build.
5. `.github/workflows/nightly.yml` (no cache, no artifact upload) The report notes it; the seed is in the log, which meets R-1.6-6. Not required.
6. The schedule also fires on forks if the workflow is copied; add `if: github.repository == '<owner>/NeroFS'` only if forks are a concern. Not required.

## Cannot verify from diff
- Real hosted-runner wall time (the taskset approximation on a dev VM is the only evidence). The A4 criterion "green on its first manual dispatch" is the true check. The VFS kill loop was measured at 200 kills (below the 250-kill dataset epoch), so the dataset-reset path and the 1024 MiB RSS bound (peak 947 MiB seen at 30 kills) are not exercised at the nightly's 1 000 kills; a failure there would show as "the parent holds N MiB, above the bound" on the first dispatch. Worth watching on the first dispatch.
- Workflow YAML was not run here (actionlint and the YAML parse are claimed in the report only).
- Journal crash points, journal kill loop and metadata replay loop have fixed seeds (disclosed in N-2), so they add no new coverage per night beyond kill timing.

### Controller disposition

Minors 1–3 fixed in the follow-up commit (timing note, decimal seed check, `if: ${{ !cancelled() }}` on later steps; actionlint clean). Minors 4–6 accepted as is (pre-build feature sets, no artifacts, fork schedule). Cannot-verify items: the first scheduled run on GitHub is the check (R-1.6-6).

## Batch P (power-cut harness) — Opus reviewer, round 1 (`bb321b2`)


- Commit under review: `bb321b2` `test(vfs): power-cut mode for the SIGKILL loop (WP-1.6b)`, base `ae7c08a`
- Files: `crates/nerofs-vfs/src/vfs/tests/real.rs`, `tools/crash/power-cut.sh` (new),
  `tools/crash/README.md` (new), `docs/TESTING_STRATEGY.md`, `plan/phase-1/WP-1.6.md` (Batch P rulings)
- Inputs read: WP-1.6 §3 (R-1.6-3..5), §4, Batch P rulings P-1..P-7; implementer report; full diff;
  `vfs/{ops,mod,applier,recovery}.rs`, `vfs/tests/{mod,crash}.rs`, `nerofs-journal/src/dir.rs`,
  `redb_engine::open`.

#### Verdicts

- **Spec compliance: ✅**
- **Integrity/Quality: changes needed** (2 Important, 8 Minor)

#### Central question

*Can the harness pass while the system loses acknowledged data, or fail while the system is
correct?*

Soundness (no false failure for a correct system) holds, with one residual case that is negligible
(M1). The checks are:

- **P-1 cut-off.** A report read before the cut command starts was written after its `fsync`
  returned. Its bios completed through the "up" table before any suspend, so they are on the
  device.
- **Fallback to the operation running at the kill.** It is still correct in cut mode. Reports are
  in LSN order, and `Vfs::last_lsn` is set only by `log()` under the mutation lock
  (`ops.rs:328`). The applier never appends records. So `take_while(lsn <= end)` gives the exact
  prefix.
- **Sequential suspends cannot cause a false failure.** After the journal is suspended its I/O is
  held, not completed. `durable_lsn` therefore cannot advance until resume. The applier applies
  only durable records, so meta and data writes made between two suspends belong to records that
  were already durable.

Sensitivity, the false-pass side, has one real gap (I1). Every cut leaves a window of acks that
really were durable but are never checked: the time from the snapshot to the journal suspend
(`sh` → `bash` → `dmsetup` start), plus the reader thread's lag. At about 1.4 ms per operation,
that is several acknowledgements per cut, and they are exactly the most recent ones. An
"ack before the fsync completes" race shorter than that window cannot be seen. The negative check
in the report (no fsync at all) is caught only because ext4 writeback takes seconds. That says
nothing about short races.

Kill-mode checks that assume the page cache survives (the implementer's question), check by check:

| Check | Verdict |
|---|---|
| `end >= acked` | Assumes survival. Adapted by P-1 in cut mode. |
| Prefix/fallback | Valid as is (see above). |
| I-2 (`next >= model_next(candidate)`) | Valid only because `Create`/`Mkdir` always acknowledge `local-durable` (`tests/mod.rs:186-201`). Every create reported before the cut is then in `candidate`. See M8. |
| M-5 orphans / host files | Valid. They check the recovered engine and the files on disk. |
| Final `checkpoints > 0` / `retired > 0` | Silently counts work that was lost (M3). |

Kill mode is unchanged. There are no new RNG calls, and the sleeps and xorshift are untouched.
`acked_reports = usize::MAX` keeps the old acknowledgement set. With one base directory the
layout is `<tmp>/dataset/{journal,meta,data}` as before. The only differences are extra
directory fsyncs, and an epoch now removes the three store directories instead of `dataset/`,
which is equivalent.

#### Findings

#### Critical

None.

#### Important

**I1. The acknowledgement snapshot is taken too early, so the most recent durable acks are never
checked.** `crates/nerofs-vfs/src/vfs/tests/real.rs:854-862` (P-1).

- **Scenario.** The VFS has a group-commit race: it returns the `local-durable` ack a few ms
  before the leader's `fdatasync` is submitted. The parent reads that `DONE` line, takes the
  snapshot, and spawns `sh -c cut.sh`. 5–20 ms later the journal suspend holds the late fsync.
  After resume the fsync is dropped and the record is lost.
- **What happens.** Two cases:
  - The line was read before the snapshot: it is in `acked`, and the cut lands after its fsync
    would have been submitted. The race can only be seen if the suspend lands inside δ after the
    ack. The fixed spawn latency makes that impossible for any δ shorter than that latency.
  - The line was read after the snapshot (the usual case): it counts as "issued", the loss is
    allowed, and the run passes.
- **Result.** The harness is blind to every ack-ordering race shorter than the hook start-up time
  plus the pipe lag. The P-1 text calls this "the last instant before the cut". The measured cut
  command (61–133 ms for 9 `dmsetup` calls) suggests the window is roughly 10–20 ms, not an
  instant. The run also does not report this window.
- **Suggested fix (small, no `unsafe`).** In cut mode, stop the child before the cut:
  1. Run `kill -STOP <pid>` through `Command`.
  2. Run the cut command.
  3. SIGKILL the child.
  4. Run the restore command.
  5. After `reader.join()`, count **every** reported line as acknowledged
     (`acked_reports = done.len()`).

  Why this is sound: a stopped child runs no user code, so it cannot write a `DONE` line. Every
  line it did write followed a completed fsync, which therefore finished before the suspend. An
  fsync held by the suspend returns only after resume, and the stop takes effect at that syscall
  exit, before any `DONE` line. Kernel writeback of dirty pages keeps running until the suspend,
  so random partial persistence is still explored.

  This makes the cut-off exact. It also removes the "late reports" and the P-2 false-failure risk
  (M1) altogether.

  A smaller alternative is to split the helper. The parent would take the snapshot between "the
  journal is suspended" and "resume", because no fsync can complete in that interval.

  Either way, update P-1/P-2 in `WP-1.6.md`, the module docs and the README.

**I2. A cut helper that fails mid-way hangs the test instead of failing it with its output.**
`real.rs:667-690` (`run_hook`), `tools/crash/power-cut.sh:140-154` (`cut.sh`).

- **Scenario.** `cut.sh` suspends the journal device, then a later `dmsetup suspend`/`load`
  fails, for example a udev-sync timeout or a table error. `set -e` exits non-zero with the
  journal still suspended and nothing resumes it. `run_hook` then calls `child.kill()` and
  `child.wait()` before it prints anything. The child is almost certainly in uninterruptible
  sleep on a held `fdatasync`, so SIGKILL cannot take effect and `wait()` blocks forever.
- **Result.**
  - The test hangs with no message, and the script's `wait` hangs with it.
  - An unattended 1 000-cut lab run (R-1.6-5) stalls until someone signals it.
  - Brief §4.1 says "a non-zero exit of either command fails the test with its output", and that
    does not hold here.
  - The failure-path check in the report used `echo out; exit 3`, which never suspends anything,
    so it did not cover this case.
- **Fix.**
  - Give `cut.sh` its own `trap … EXIT`/`ERR` that runs `dmsetup resume` on all three devices
    when it exits non-zero. An inactive drop table, if loaded, becomes active, which is harmless:
    the test fails anyway.
  - Independently, make `run_hook` `eprintln!` the status and output *before* `kill`/`wait`, so
    the diagnosis is visible even if the wait blocks.

#### Minor

**M1. P-2 residual risk (implementer concern 1): negligible, but the ruling overstates the
window.** `real.rs:874-879`, `WP-1.6.md` P-2.

- Writes are not dropped while the devices are suspended; they are held. Reads in that interval
  block and then return the real device content, so they are not stale.
- Writes are dropped only from each device's `resume`, the last lines of `cut.sh`, until the
  SIGKILL that follows at once. For the journal that is about two `dmsetup` calls; for data it
  is near zero.
- A dropped write, eviction of the now-clean page, and a re-read all inside that interval is
  implausible.
- Keeping the hash check on late reports is acceptable. Correct P-2's "~0.1 s between cut and
  kill" to "from each device's resume to the kill".
- With the I1 fix there are no late reports at all.

**M2. Suspend order is always journal → meta → data (implementer concern 2).**
`power-cut.sh:140-154`.

- This cannot produce a false failure (see "Central question").
- Coverage is one-sided, though. The order never explores "metadata or data stopped before the
  journal". An example bug that order would reveal: segment retirement or a data-plane rewrite
  that relies on unsynced ordering across disks in the other direction. In this order, a meta
  write in flight can still land after the journal stopped, but never the reverse.
- R-1.6-3 accepts sequential suspends, so this is a coverage note.
- Cheap fix: derive the suspend order per cut from the iteration (pass it as an argument to
  `cut.sh`, or write the three permutations). Alternatively, document the bias in the README's
  "What it does not cover".

**M3. Counters include lost post-cut work (implementer concern 4): not only cosmetic.**
`real.rs:884-887`, `real.rs:987-990`.

- `checkpoints`/`retired` are taken from `done.last()`, which includes checkpoints and
  retirements the child ran after the cut. All of that work was dropped.
- The final assertions `checkpoints > 0` and `retired > 0` exist to prove that the crash states
  included checkpoints and retirements. In cut mode they can be satisfied by work that never
  reached a device.
- Fix: in cut mode, take the counters from the last report before the cut
  (`done[acked_reports - 1]`), or from the last report the recovery covered (`done[matched - 1]`).
- With the I1 fix, `done.last()` is already correct.

**M4. Nothing asserts that the cut actually cuts.** `real.rs:916-929`, `real.rs:994-998`.

- If the cut does not reach the stores, power-cut mode becomes a kill loop and passes. Possible
  causes:
  - the commands are set by hand to something that does not drop writes;
  - the three directories are not on the flakey devices;
  - a future script change breaks the cut.
- P-7 relies on a person reading `N cuts lost reported operations`.
- Fix (no `unsafe`):
  - In cut mode, assert that the three store directories have three distinct `st_dev` values
    (`MetadataExt::dev`), different from the parent's temp directory.
  - Assert that `lossy_cuts > 0` once `iterations >= 20`. The evidence run had 200/200 lossy
    cuts, so this cannot cause a false failure in practice.

**M5. Teardown race with orphaned hook and child processes.** `power-cut.sh:80-117`,
`power-cut.sh:199-201`.

- The trap sends SIGTERM and then SIGKILL to the test PID only.
- A `sh -c restore.sh` running at that moment survives as an orphan. Its `unmount` retry loop
  can run for up to about 5 s, longer than the trap's `sleep 1`. It can then race the trap's
  `umount`/`dmsetup remove`, or remount a store after the trap unmounted it.
- An orphaned `cut.sh` can re-suspend a device after the trap resumed it. Any later `umount` then
  blocks.
- The probability is low: the hooks take about 0.3 s per 1.7 s cycle, and only on an abnormal
  exit.
- Fix: start the test with `setsid`, then signal the whole process group
  (`kill -TERM -- -"$pgid"`). That also covers the orphaned `kill_child` process without relying
  on `fuser`, which is optional in the script.

**M6. A failing dataset is deleted before anyone can look at it.** `real.rs:730` (`_tmps`).

- On a panic, unwinding drops the `TempDir`s and removes the dataset on the stores.
  `NEROFS_PC_KEEP_IMAGES=1` then keeps images of an emptied dataset.
- Cut failures are not reproducible from the seed, because writeback timing varies. The
  recovered on-disk state is the only evidence.
- Fix: in cut mode, keep the tempdirs on failure, for example with `TempDir::keep()` or
  `disable_cleanup`, or an opt-in variable. Have the README pair it with `KEEP_IMAGES`.

**M7. Script and setup nits.**

- `power-cut.sh:41` accepts `ITERATIONS=0`, which gives a trivially passing run.
- `power-cut.sh:196-197`: `printf %q` makes bash-specific quoting (`$'…'`), which is then parsed
  by `sh -c`, often dash. This only matters for unusual paths.
- A `noexec` backing directory fails at the first cut. Using `bash <helper>` avoids both of these
  problems.
- `real.rs:208`: `ancestors().take(3)` stops at the tempdir, so the tempdir's own entry in the
  mount root is not fsynced. ext4's global jbd2 commit makes this work in practice. One more
  level would be portable.
- `dmsetup targets | grep -q` under `pipefail` may report a SIGPIPE failure and trigger a
  spurious `modprobe`, which is harmless.

**M8. The I-2 check in cut mode depends on an unstated assumption.** `real.rs:933-938`.

- It holds only because every id-allocating operation acknowledges `local-durable`.
- If a weaker-class create is ever added, an id handed out by an operation reported before the
  cut and then lost would not be checked against the recovered `next`.
- Note the assumption in the module docs, or check against the highest id handed out by any
  report made before the cut.

### ⚠️ Cannot verify from diff

- Gate results: fmt, clippy `-D warnings`, the 158 tests, shellcheck and the header check. Also
  the dev-VM runs (200 cuts, the 50-kill kill mode, both negative checks, SIGTERM teardown) and
  the byte-identical binary claim. All of these come from the report.
- How the kernel treats empty flushes, FUA and discards under `drop_writes` on kernel 6.12. That
  `dm suspend` without `--noflush` waits for in-flight bios (the soundness argument above
  depends on it). How udev and `dmsetup` interact on the lab VM.
- That no other process (udev `blkid`, monitoring) holds the devices across `restore.sh`. The
  `blockdev --flushbufs` cache drop assumes the restore runs as the last close.
- The ext4 `errors=` behaviour under the lab's `mke2fs.conf`, and whether any ext4 error after a
  cut would show up anywhere except as a VFS check failure (implementer concern 3; no `dmesg`
  scan).
- The batch N merge conflict in `docs/TESTING_STRATEGY.md` (implementer concern 6).

#### Checked and fine

- R-1.6-3 sequence: suspend all `--nolockfs` → load the `drop_writes` tables → resume all →
  SIGKILL → unmount with the drop tables loaded → `--flushbufs` → up tables → mount. The
  xfstests tables are correct: `0 180 0` is always up, and `0 0 180 1 drop_writes` is always
  down with writes dropped.
- R-1.6-4: acks are checked against `end`. The state is the model after a prefix of the
  reports, plus the operation in flight, so weaker classes can be lost only as a suffix. I-2,
  orphan keys and host files are checked after every cut.
- R-1.6-5 and the brief:
  - root-only, Linux-only;
  - not wired into CI;
  - refuses when the device names or mount points are in use;
  - uses only `losetup --find` and its own `dm` names;
  - the trap is installed after the refusal checks, so a refused run does not tear down another
    run's resources.
- SPDX header on the new script; mode 100755; no `unsafe`; panics only in test code; English
  only; no IPs, host names or local paths in committed files. Forbidden files are untouched;
  `plan/phase-1/WP-1.6.md` only gains the rulings section.

### Controller disposition

All findings fixed by the controller in `805d3f4` (rulings P-1 replaced, P-2/P-6/P-7 amended, P-8, P-9 in `plan/phase-1/WP-1.6.md`). M4 resolved differently: unsynced canary files instead of a loss count (the lab run showed lost reported operations are rare).

## Batch P — Opus reviewer, round 2 (`805d3f4`)


- Fix under review: `805d3f4` `test(vfs): exact acknowledgement cut-off and safer teardown in the
  power-cut harness (WP-1.6b G2 round 1)`, on top of `bb321b2`.
- Scope: whether each round-1 finding (I1, I2, M1–M8) is resolved, and whether the fix introduced
  a defect. Untouched code is not re-reviewed.
- Inputs read: the round-1 review, the full fix diff, the "Batch P fix round 1 rulings" in
  `plan/phase-1/WP-1.6.md`, the controller's evidence notes, and for context
  `crates/nerofs-vfs/src/vfs/tests/real.rs` (child, layout, kill loop), `tools/crash/power-cut.sh`
  and `tools/crash/README.md`.

### Verdicts

- **Spec compliance: ✅** (R-1.6-3/4/5 still met; kill mode unchanged when the new variables are
  unset; no `unsafe`; no IPs, host names, user names or local paths in the committed files.)
- **Integrity/Quality: changes needed**: 1 new Important finding (N1), 3 new Minor (N2–N4).
  All ten round-1 findings are resolved.

### Per-finding status

| Finding | Status | Note |
|---|---|---|
| I1 ack snapshot too early | **Resolved** | The cut-off is now exact (see "Judgement: I1"). But waiting for every thread to reach `T` also removes a class of crash states (N1). |
| I2 failing cut helper hangs the test | **Resolved** | `cut.sh` resumes all three devices on a non-zero exit. `run_hook` prints before `kill`/`wait`. |
| M1 P-2 residual risk | **Resolved** | No report can follow the stop, so there are no late reports. |
| M2 suspend order fixed | **Resolved** as written | Six orders, chosen by the cut index. N1 makes the order matter much less. |
| M3 counters include lost work | **Resolved** | `done.last()` now precedes the cut. |
| M4 nothing asserts the cut cuts | **Resolved** (alternative accepted) | The three devices are distinct and none is the temp directory's, plus the canary bound. See "Judgement: M4". |
| M5 teardown races with orphans | **Resolved** | `setsid` and a signal to the whole group. The test is the group leader (see "Judgement: setsid"). |
| M6 failing dataset deleted | **Resolved** | `disable_cleanup(true)` in cut mode; explicit `remove_dir_all` on a pass; README paired with `KEEP_IMAGES`. |
| M7 script and setup nits | **Resolved** | All five items: `ITERATIONS > 0`; a shell-safe backing path plus `bash <helper>`; `ancestors().take(4)`; `dmsetup targets` read into a variable. |
| M8 I-2 assumption unstated | **Resolved** | Stated in the module docs. |

### Judgement on the points raised

### I1: SIGSTOP, then wait until every thread is `T`

**Every reported `DONE` line counting as an acknowledgement: sound.** The argument, checked step by
step:

- **Stop semantics.** `SIGSTOP` cannot be blocked or caught. A thread in group stop runs no user
  code until `SIGCONT`, and the only signal that follows here is `SIGKILL`. The child is never
  reaped before `child.kill()`, so its pid cannot be reused during the poll.
- **What `T` everywhere means.** Once every thread in `/proc/<pid>/task` shows `T`, every system
  call that was in flight has returned. The devices were still in the "up" state at that point.
  Every `DONE` line the child wrote was therefore written, in program order, after its operation's
  `fdatasync` returned, and so before the cut started.
- **Uninterruptible sleep (`D`).** A thread in `D` (inside `fdatasync`, or in a page fault) keeps
  the loop waiting until the call returns. That return is guaranteed because the devices still
  accept writes. The only risk is the 10 s deadline on a very slow host, and that fails loudly.
- **Interruptible sleep (`S`).** Futex waits, the libtest main thread blocked in `join`, and the
  child's `stdin` read are all woken by the stop and move to `T`.
- **Thread layout.** The child has the libtest main thread, the test thread `kill_child`, the
  applier thread, and possibly the recovery thread pool, which has exited by then. All of them are
  ordinary threads. A thread that exits between the listing and the read is skipped. A transient
  `Z`/`X` is simply polled again. A child that died before the stop leaves a zombie leader, and
  that fails at the deadline, which is correct.
- **No partial reports.** A `DONE` line is far smaller than `PIPE_BUF`, so its `write` to the pipe
  is atomic. A report cannot be cut in half by the stop.
- **Reader drain.** After `SIGKILL`, the write end of the pipe is closed. The parent's pipes are
  `CLOEXEC`, so the `sh -c` helpers do not inherit them. The reader thread therefore sees EOF after
  every byte the child wrote, and `reader.join()` collects every line.
- **Killing a stopped process.** `SIGKILL` wakes and kills a stopped process. No thread is in `D`
  on a held bio, because none was in a system call when the cut began. `child.wait()` cannot block.
- **Negative check.** Negative B (acknowledging without `fdatasync`) fails at cut 7. That is the
  check I1 asked for.

Waiting for *every* thread to be `T`, rather than only sending the stop as round 1 suggested, has a
cost. See N1.

### M4: unsynced canaries instead of "some cut lost an operation"

**Valid as a proof that the cut and restore drop unsynced page-cache state on each of the three
file systems.**

What the canary shows:

- A canary file exists after the restore only if its create reached the device before that
  device's suspend. An unsynced create reaches it only through a jbd2 commit.
- The canary therefore catches each way the mechanism can be broken:
  - a no-op cut (the unmount writes the canary back);
  - a restore that does not unmount (the cached dirty page is still visible);
  - one device not cut (a third of the canaries survive, well above 10 %);
  - stores not on the flakey devices (also caught by the `st_dev` asserts).
- Negative A shows 30 of 30 canaries surviving with no-op commands.
- The canaries sit at `<tempdir>/power-cut-canary`, outside `dataset/<store>`. They cannot
  disturb the journal directory scan or the host-file check. The epoch removal does not touch them.

**Spurious failure at 1 000 cuts × 3 files: practically impossible.**

- A canary survives only if a jbd2 commit of the running transaction is submitted between the
  canary's create and that device's suspend. That window is a few tens of ms.
- No commit is forced in that window. The child is stopped, and the parent does no `fsync` there.
- The periodic commit fires 5 s after the running transaction started. Each restore remounts, and
  the child's own fsyncs keep forcing commits. The running transaction is therefore usually much
  younger than 5 s.
- Background writeback of 30 s-old pages does not carry the create either, because it lives in
  metadata.
- A commit timer that fires after the suspend is held and then dropped.
- The per-canary probability is well under 2 %. The evidence shows 0 of 180. The bound allows 300
  of 3 000 survivors.

The only weak spot is very small runs. With 3 cuts or fewer, `canaries_kept * 10 <= 3 * cuts`
allows no survivor at all (N4, nit).

### The cut helper's failure trap and the six orders

- **On a non-zero exit, `on_exit` resumes every device.** This includes a `set -e` failure in a
  `suspend` or `load`, and the index check.
- **Resuming is harmless in every state.**
  - On an active device that is not suspended, it is a no-op, and `|| true` covers any error.
  - On a device that already has an inactive drop table loaded, it activates that table. The test
    is failing anyway.
- **Signals.** Under teardown's group `SIGTERM`, bash runs the EXIT trap after the current
  `dmsetup` returns. Under `SIGKILL` the trap cannot run, but the script's own `cleanup` resumes
  every device after the group kill. No path leaves a device suspended.
- **The six orders.** They are correct: `10#$index % 6`, one array per order, all three loads in a
  fixed order, and resumes in the suspend order. The `%q`-quoted drop tables expand to one element
  each. The index comes from the parent's `iter` (0-based), so every order appears within 6 cuts.
  See N1 for why the order now has little effect.

### `setsid` and process-group teardown

**The test is the group and session leader, as the script assumes.**

1. The script is non-interactive and never enables job control (`set -m`). Its `&` child therefore
   inherits the script's process group and is not a group leader.
2. util-linux `setsid` forks only when the caller is a group leader. Busybox tries `setsid()`
   first. So `setsid` calls `setsid()` in place and `exec`s the test binary under the same pid.
3. The result: `$!` = test pid = pgid = sid.
4. The test's child and the `sh -c` helpers inherit that group. `kill -TERM/-KILL -- -$test_pid`
   reaches all of them before the script resumes, unmounts and removes the devices.
5. Since the test has its own session, Ctrl-C and SIGHUP from the terminal no longer reach it
   directly. They reach the script, whose traps run `cleanup`, and `cleanup` signals the group.
   That is correct.

Residual (not a finding): if the script were ever run with job control on (`bash -i`, `set -m`),
`setsid` would fork and `$!` would name a wrapper that exits at once. The script would then tear
down under a running test. Nothing in the script or the README does that.

### New findings

### Critical

None.

### Important

**N1. Waiting for every thread to be `T` before the cut removes every "cut during a sync" crash
state, and the docs still describe them.**
`crates/nerofs-vfs/src/vfs/tests/real.rs:729-747` (`stop_child`), the module docs at
`real.rs:52-56`, `plan/phase-1/WP-1.6.md:170`, and `tools/crash/README.md:64`.

- **What changed.** `stop_child` returns only when every thread shows `T`/`t`. A thread inside
  `fdatasync`, or inside an applier checkpoint's fsyncs, therefore runs that call to completion
  while the devices are still up. The cut always lands with **no system call of the child in
  flight**.
- **What the old harness explored.** Before the fix, the cut landed at a random moment while the
  child ran, and often inside a journal `fdatasync` (it is a large part of each ~1.4 ms
  operation). Bios already submitted completed, and later ones were held and then dropped. That
  produced:
  - partially persisted unacknowledged records;
  - a journal tail torn across pages;
  - ext4 data written but its i_size or commit not written;
  - checkpoints and segment retirements interrupted between their own fsyncs.

  These are exactly the states where the recovery's tail handling and the checkpoint/retire
  ordering matter.
- **What the new harness explores.** The only disk state not produced by a completed sync is what
  kernel writeback or a jbd2 timer commit pushes out in the ~80 ms stop-and-cut window. The child's
  dirty pages are at most ~1.7 s old, far below `dirty_expire_centisecs` (30 s), so that is almost
  nothing. The recovered journal ends almost always exactly at the last completed sync.
- **Scenario.** A recovery bug that mishandles a torn last record, for example by refusing to open
  instead of truncating, or by replaying a half-written record. Or a checkpoint that retires a
  segment before the metadata fsync it depends on has completed. Before the fix, the 1 000-cut run
  would have produced such states regularly. Now it essentially never does, and the run passes.
- **Inconsistent text.** Three texts describe something that cannot happen or no longer happens:
  - The module docs (`real.rs:55`) and ruling P-1 (`WP-1.6.md:170`) say "a sync the cut catches
    returns only after the devices drop writes". With the wait, no sync can be caught.
  - The README (`:64`) says "kernel writeback still runs, so the set of dirty pages that reach the
    devices before the cut varies". In practice it barely runs in that window.
  - P-8's "every 'one device stops first' case is covered" now orders only kernel-side I/O. The
    child issues none during the cut.
  - P-1's "the stop adds about a millisecond" is also not a bound: the wait lasts as long as any
    in-flight sync or checkpoint.
- **Fix (small, sound, no `unsafe`).** Return from `stop_child` once at least one thread is `T`
  and every thread is `T`, `t` or `D`. Keep waiting while any thread is `R` or `S`. This is sound
  for three reasons:
  1. The first thread to enter group stop flags every other thread with the stop before it sleeps
     (`do_signal_stop`). From then on, no thread returns to user mode without stopping.
  2. A thread seen in `D` inside a sync can report its operation only after that call returns,
     which happens after the drop starts. It stops at that return, so no `DONE` line follows.
  3. A thread seen in `D` inside the report's own `write` (pipe mutex) acknowledges a sync that
     returned before that `write` began, which was before the observation and therefore before the
     cut.

  The I2 trap then really matters. A thread in `D` on a held bio needs the devices resumed, and
  the trap and `cleanup` already do that.

  If the controller prefers to keep the stricter wait, the narrowing must be ruled and documented
  instead. In that case, state in the README "What it does not cover" that a cut never interrupts
  a sync or a checkpoint, and correct the module docs, P-1 and P-8.

### Minor

**N2. A panic between the stop and the kill leaves the child stopped.** `real.rs:733-745` (the
`kill -STOP` status and the deadline assert in `stop_child`), `real.rs:940` (canary
`write(...).unwrap()`).

- These panics do not kill the child, which `run_hook` does.
- Under `power-cut.sh` the effect is harmless: when the test exits, its process group becomes
  orphaned with a stopped member, so the kernel sends `SIGHUP` + `SIGCONT` and the child dies.
- Run directly, for example under `cargo test`, the group is not orphaned. The child stays stopped
  indefinitely, holding its files open on the stores.
- Fix: `let _ = child.kill(); let _ = child.wait();` before these panics (pass `&mut Child`), as
  `run_hook` does.

**N3. The summary labels the cut timing "stop and cut", but `cut_time` measures only the cut
command.** `real.rs:950` (`cut_time.add(run_hook(...))`) and `real.rs:1074`.

- The stop, the thread poll and the canary writes are outside that measurement.
- The evidence note's "stop+cut mean 80 ms" repeats the mislabel.
- `cycle_time` ("stop to restored") is correct.
- Fix: either time the stop together with the cut, or label the field "cut command".

**N4. The canary bound allows no survivor in runs of 1–3 cuts.** `real.rs:1080`.

- `kept * 10 <= 3 * cuts` gives a tolerance of `floor(0.3 × cuts)`, which is 0 for 3 cuts or
  fewer.
- With the probability analysed above this is very unlikely to bite. Still, a 1-cut smoke run can
  fail on a single unlucky jbd2 timer.
- Fix (optional): allow `max(1, cuts / 10)`, or skip the bound below some minimum, for example 20
  cuts, and say so in the README.

### Outside scope (seen in passing, not reviewed)

- `kill_child` loops in `sleep` forever after stdin EOF (pre-existing). A child orphaned by a
  parent panic in kill mode therefore never exits by itself.
- `nerofs-storage` plans an io_uring backend (step 1.7). io_uring worker threads appear in
  `/proc/<pid>/task` but may never enter group stop. If the VFS child ever uses them,
  `stop_child` (current or N1 form) will hit its 10 s deadline. Exclude `PF_IO_WORKER` threads
  (`/proc/<pid>/task/<tid>/stat` flags), or revisit then.

### Cannot verify from the diff

- The gate results and lab runs in the evidence note: fmt, clippy, the 158 tests, shellcheck, the
  50-kill kill mode, the 60-cut cut mode, and Negatives A and B.
- That the lab's ext4 mounts use the default `commit=5`. A much shorter commit interval would
  raise the canary survival rate, though still far below 10 % at the measured window.
- The `tempfile` version that provides `TempDir::disable_cleanup` (the build succeeded, per the
  evidence).

### Controller disposition

N1–N4 fixed in `f96e5a1` (rulings P-10, P-11).

## Batch P — Sonnet reviewer, round 3 (`f96e5a1`, scoped)


- Fix under review: `f96e5a1` (805d3f4..HEAD). Scope: N1-N4 of the previous re-review and defects the
  fix introduces. Untouched code not reviewed.

### Verdicts

- **Spec compliance: ✅**
- **Integrity/Quality: approved** (0 Critical, 0 Important, 2 Minor/nit, neither blocking).

### Per-finding status

| Finding | Status | Note |
|---|---|---|
| N1 cut never lands inside a sync | **Resolved** | Acknowledgement rule stays sound (see below). Module docs, `stop_child` doc, P-1, P-10 and the README step 1 match the behaviour. One stale README sentence (R1). |
| N2 child left stopped on harness panic | **Resolved** | `fail_with_child` kills and reaps before panicking: used for `kill -STOP` failure, the 10 s deadline and the canary write. `&mut Child` threads through; `-> !` coerces in the `match` arm and the `if`. |
| N3 `cut_time` mislabelled | **Resolved** | Summary now says "cut command"; `cycle_time` stays "stop to restored". |
| N4 canary bound at 1-3 cuts | **Resolved** | `kept <= max(canaries_written / 10, 1)`. Identical to the old bound from 10 cuts up (60 cuts: 18; 1 000 cuts: 300). |

### Key question: is it still true that no thread runs user code after `stop_child` returns?

**Yes.** The condition is "at least one thread `T`/`t`, all threads `T`/`t`/`D`". The safety argument
rests on the first `T`, not on the states of the others.

- **Why one `T` is enough.** The thread that dequeues `SIGSTOP` runs `do_signal_stop` under the
  signal lock. In that one critical section it sets the stop-pending job control bit on every other
  thread and wakes it (`TIF_SIGPENDING`), and only then goes to sleep in `TASK_STOPPED`. So when
  `/proc` shows a `T` thread, every thread that existed at that moment is already flagged. A flagged
  thread cannot return to user mode without passing the signal loop, where it enters the group stop.
  The flag survives `recalc_sigpending` because it is part of the job control pending mask.
- **Thread in `D` at sampling.** It is flagged (the `T` thread was seen after the flagging). When
  its call returns (for example `fdatasync` after the drop starts, or a held bio released after
  resume), it stops on the way back to user mode and writes nothing. A `D` thread inside the pipe
  `write` of a `DONE` line is reporting a sync that returned before that `write` began, so before the
  observation and before the cut. That line is a valid acknowledgement.
- **Thread that was `R` or `S` in an earlier sample.** Each poll takes a fresh sample. The `R` or `S`
  thread is flagged just like the rest (an `S` thread is woken and goes to `T`). Even if a sample
  were stale, flagging means it cannot run user code once it leaves the kernel.
- **Thread created after sampling.** The creator can only be a flagged thread. `copy_process` checks
  `signal_pending(current)` under the same signal lock that guards the thread list, and returns
  `ERESTARTNOINTR`, so the creator stops and the clone never happens. A clone completed before the
  flagging is on the thread list when the flagging runs, so it is flagged too (even if the `/proc`
  listing missed it).
- **Failure modes.** A child that died leaves a `Z` leader and no `T`, so the 10 s deadline fires
  loudly. A `D` thread blocked on a held bio needs the devices resumed. The cut helper's EXIT trap
  and the script `cleanup` already do that. After the drop starts, `drop_writes` completes bios
  successfully, so `D` threads return.
- **Consequence.** Every `DONE` line the parent reads was written after a sync that completed before
  the cut. A sync caught by the cut returns after the drop starts, then the thread stops before
  reporting. This is exactly what the docs claim. The cut can now land inside an `fdatasync`, a
  checkpoint or a retirement, which restores the torn-tail and half-checkpoint crash states that N1
  said were lost. The lab evidence (3 of 60 cuts lost reported operations, 17 in all) is consistent
  with this, but cannot be checked from the diff.

### New findings

### Critical / Important

None.

### Minor

**R1. The README still says "kernel writeback still runs" as the source of variation.**
`tools/crash/README.md:66-67`. With the cut now landing inside in-flight syncs, the main source of
variation is where the cut falls inside a sync, checkpoint or retirement. Writeback in the 80 ms
window is marginal. The sentence is not false but misleads about what the harness explores. Suggest:
"The cut can land inside an in-flight sync, checkpoint or retirement, so the amount of the last
operations that reaches the devices varies from cut to cut." Docs only.

**R2 (nit). Wording "stopped or inside a system call" is slightly wider than the code.**
`real.rs` module docs (stop sentence), `WP-1.6.md:166`, `README.md` step 1. The code accepts only `D`
(uninterruptible sleep) alongside `T`; a thread in an interruptible syscall (`S`, for example a futex
wait) is polled until it stops, and an `R` thread in a syscall is polled until it leaves `R`. The
`stop_child` doc comment is exact ("stopped or in uninterruptible sleep"). No effect on behaviour.

### Checks on the diff

- `P-1` text and its "about a millisecond" cost claim: now plausible, since only `R`/`S` threads are
  waited for (they stop within microseconds), no longer any in-flight sync.
- `P-8` "every one-device-stops-first case is covered": meaningful again, because a child sync can be
  in flight during the suspend ordering.
- No `unsafe`, no new dependencies, no IPs, host names or machine paths in the diff.

### Cannot verify from the diff

- fmt, clippy, the 158 tests, shellcheck, and the kill and cut lab runs reported in the evidence.
- That no kernel in use predates the flag-before-sleep ordering of `do_signal_stop` (it has been the
  behaviour for many years).

### Controller disposition

R1 and R2 (wording only) fixed in `eab896c`. Batch P accepted.
