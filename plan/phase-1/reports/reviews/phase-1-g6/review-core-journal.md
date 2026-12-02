# G6 review — core + journal + server + config/journal fuzz targets (area CJ)

Reviewer model: Claude Opus 5.5 (claude-opus-5-5); commit reviewed: `d9cbb9c00118efdd899318b8e8bb40e2ec40fc6d`

Scope read in full: `crates/nerofs-core/src/*` (config, durability, error, format, id, metrics,
rand, time, clippy.toml, Cargo.toml), `crates/nerofs-journal/src/*` (dir, format, group, journal,
sim, lib) and all of `src/tests/*`, `crates/nerofs-server/src/main.rs` and `tests/cli.rs`,
`config/nerofs.example.toml`, `fuzz/Cargo.toml` and `fuzz/fuzz_targets/{config_decode,
journal_record,journal_recover}.rs`, the CI fuzz job, `scripts/check-crate-graph.sh`. Checked
against ROADMAP A5/A6/A11, WP-1.1, WP-1.2, R-1.1-*, R-1.2-*, R-1.5-15, STORAGE_ENGINE_DESIGN §2–§3,
CONFIGURATION.md, THREAT_MODEL TM-CF-01/TM-JR-01, and the WP-1.1/1.2 rows of the ledger (G2
findings F1–F9, N1–N3 are not re-reported; their fixes are present and look correct).

## Verdict

**Approved with findings.** No Critical finding. The journal's write-ahead, group-commit and
sticky-failure logic holds up under a line-by-line read (details under "Checked and fine"). One
Important finding needs a ruling before exit: acknowledged records that are damaged on the media
are silently cut off as a "torn tail", and the recovery report that would show it is thrown away.
The rest are Minor or Nit.

Counts: Critical 0 · Important 1 · Minor 5 · Nit 3

## Findings

### CJ-1 Important — Damaged acknowledged records past the applied LSN are cut off silently, and the cut is not reported

- Where: `crates/nerofs-journal/src/journal.rs:413-444` (scan of the last segment, truncation);
  `crates/nerofs-vfs/src/vfs/recovery.rs:275-276` (`known_durable = start.applied`,
  `let (mut journal, _report) = ...`); `docs/THREAT_MODEL.md:212` (TM-JR-01 residual risk);
  `plan/phase-1/WP-1.2.md:40-43` (ruling 4: "later also the highest acknowledged LSN").
- What: `Journal::open` treats the first invalid record in the last segment as the end of the log
  and truncates there. The only guard against losing synced records is `known_durable`. The VFS
  passes the metadata engine's applied LSN. That value can lag the journal's durable end by up to a
  checkpoint interval: the applier commits lazily, and after a crash only the last durable engine
  commit counts. Every record between the applied LSN and the real durable end was acknowledged
  `local-durable`, but nothing protects it. Ruling 4 deferred the "highest acknowledged LSN" bound,
  and no backlog item or later ruling tracks it. The VFS also drops the `RecoveryReport`
  (`_report`), so the cut never appears in a log or metric.
- Failure scenario: records 1..5 000 are acknowledged `local-durable` and fsynced in segment S (the
  last one). The engine's last durable commit has applied LSN 4 200. The process dies. On the
  journal disk, one bit flips in record 4 300 (TM-JR-01 lists bit flips as an in-scope threat).
  On restart, `Journal::open(.., known_durable = 4 200)` scans to 4 299, sees "record checksum
  mismatch", passes the check (4 299 ≥ 4 200), truncates, rewrites and fsyncs. Records
  4 300..5 000 are gone for good. The dataset opens read-write with no error and no log line. A
  later append reuses LSN 4 300. This is acknowledged data loss reported as success. TM-JR-01's
  residual-risk text says only damage "inside the unsynced tail" is cut, which understates the
  risk: synced, acknowledged records are cut too.
- Suggested fix: two parts, both needed before exit.
  1. Now: surface the report. The VFS logs `RecoveryReport.truncated_bytes` and
     `truncation_reason`, and exposes them in `Vfs::failures` or something similar. Correct the
     TM-JR-01 residual text.
  2. A ruling on how to protect acknowledged records. One option is a durable high-water mark: for
     example, the LSN at each segment roll stored in the next segment header (free), plus a
     periodic "durable up to" record or small side file. Another is accepting the risk
     explicitly, with a BACKLOG item. Neither the code nor the plan states which applies today.

### CJ-2 Minor — A panic in `with_journal`'s closure or in the leader's out-of-lock fsync hangs waiters forever

- Where: `crates/nerofs-journal/src/group.rs:132-141` (`wait_durable`), `164-178`
  (`with_journal`), `96-104` (rolling append).
- What: waiters block on `synced` while `syncing || exclusive_waiting > 0`. Two paths never send
  the `notify_all` they are waiting for:
  - (a) `with_journal` decrements `exclusive_waiting` and then runs `f`. If `f` panics, the
    guard unwinds and poisons the lock without `notify_all`. A waiter that went back to sleep
    because `exclusive_waiting > 0` (lines 132-133) is never woken. A condvar wait returns the
    poison error only after a wake-up.
  - (b) The leader sets `syncing = true`, drops the lock and calls `handle.sync_data()` (139-141).
    If that panics, the lock is not even poisoned. `syncing` stays `true`, so every later durable
    append, `sync()` and `with_journal` waits forever.

  The workspace uses `panic = "unwind"` (redb relies on it, `Cargo.toml:32-33`), so these paths can
  be reached. F7 fixed only the case where the leader fails to re-lock.
- Failure scenario: a leader is fsyncing. The VFS checkpoint calls `with_journal(|j|
  j.retire_before(..))`, increments `exclusive_waiting` and waits. Appender W waits too. The leader
  finishes and calls `notify_all`. W wakes first, sees `exclusive_waiting > 0` and sleeps again.
  The checkpoint closure panics (any bug, today or later). W's client request hangs forever
  instead of getting `ReadOnly`.
- Suggested fix: a small drop guard. On unwind it sets `syncing = false` (for path b), marks the
  journal failed and calls `notify_all`. Or wrap `f` and `sync_data` in `catch_unwind` and turn a
  panic into a sticky `ReadOnly`. Add a test that panics inside `with_journal` while a waiter is
  queued.

### CJ-3 Minor — A11 clock/randomness bans are enforced only in `nerofs-core`

- Where: `clippy.toml` (workspace: no `disallowed-methods`); `crates/nerofs-core/clippy.toml:10-65`
  (the only bans); `crates/nerofs-storage/clippy.toml` (path bans only, and it shadows the
  workspace file); `crates/nerofs-core/src/time.rs:7-10` ("All NeroFS code reads time through a
  `Clock`").
- What: A11 says "all time and randomness go through injectable `Clock`/`Rng`". Today nothing
  breaks this: a grep finds `SystemTime`/`Instant::now`/`getrandom` only in core's seams, tests,
  benches and examples. But no check stops `nerofs-journal`, `nerofs-vfs`, `nerofs-metadata` or
  `nerofs-storage` from calling `SystemTime::now()` or `getrandom` directly. Clippy reads the
  nearest `clippy.toml`, so a workspace-level ban would also need repeating in
  `nerofs-storage/clippy.toml`.
- Failure scenario: a later WP stamps an mtime in the VFS with `SystemTime::now()`. CI stays green,
  deterministic replay and simulation then differ between runs, and A11's "code review" evidence
  depends on someone noticing.
- Suggested fix: move the time and random bans (`SystemTime::now`, `Instant::now`, `getrandom::*`)
  into the workspace `clippy.toml` and repeat them in every crate-level `clippy.toml`. Keep the
  `#[allow]` on the two seams.

### CJ-4 Minor — The journal fuzz targets cover only one segment and have no seed corpus

- Where: `fuzz/fuzz_targets/journal_recover.rs:19-40`; `.github/workflows/ci.yml:119-122`;
  `fuzz/.gitignore` (corpus not committed).
- What: `journal_recover` always builds exactly one segment named LSN 1, with a fixed dataset and
  `known_durable = 0`. Fuzzing never reaches these parts of `Journal::open`: the sealed-segment
  refusal, the LSN-gap check across segments, the first-LSN and foreign-dataset checks, a
  newer-format non-last segment, removal of a half-created segment after other segments, the
  `known_durable` refusal, and `Replay::load` across segments. The CI smoke run (60 s) starts
  without a corpus. Every record needs a matching CRC32C, so in 60 s the fuzzer mostly exercises
  header rejection and "checksum mismatch". Deeper scanner states are reached only through
  libFuzzer's comparison tracing. The lab runs use "existing corpora" (R-1.6-2), but the
  repository does not contain them.
- Failure scenario: a future change adds a panic or an unbounded allocation in the multi-segment
  part of `open`, for example in the gap check. The CI fuzz smoke and the A6 run would not find it.
- Suggested fix: use a structured input (segment count, first LSN per segment, `known_durable`,
  and bytes per segment, with the option to seal each segment with valid record CRCs), or add a
  second target. Commit a small seed corpus generated with `SimDir`, so CI starts with valid
  multi-record segments.

### CJ-5 Minor — A5 on the journal side rests only on the simulator; the Linux behaviour behind it is never exercised

- Where: `crates/nerofs-journal/src/dir.rs:188-218` (R-1.2-12: separate open file descriptions so
  each sees the writeback error); `journal.rs:445-453` (R-1.2-11: rewrite because failed pages
  stay cached but clean); `src/tests/failure.rs` (all on `SimDir`).
- What: every A5 test injects faults into `SimDir`. Its fault model is per file and global (the
  `fail_sync_in` countdown counts any sync on any handle; lost pages belong to the file). So it
  cannot tell one open file description from two, and it does not model errseq. The two Linux
  assumptions that R-1.2-11 and R-1.2-12 rely on have never run against a real kernel: an error
  reported once per open file description, and pages left clean in the cache after a failed
  writeback. The lab VM already has dm-flakey (power-cut harness, WP-1.6b). dm-flakey's
  `error_writes` or a dm-error target would inject a real EIO under `FsDir`.
- Failure scenario: someone changes `open_pair` to `file.try_clone()` (same open file
  description), or the kernel's errseq semantics change. All sim tests still pass, and nobody
  notices whether a real EIO still makes the journal sticky.
- Suggested fix: add a lab-only test (nightly or a G4 step). Run an `FsDir` journal on a dm-flakey
  device, switch it to `error_writes`, and check that the next durable append and every later call
  return `ReadOnly`. Then switch it back, reopen, and check that recovery rewrites and keeps every
  acknowledged record. At minimum, record in the A5 evidence that it is simulator-only.

### CJ-6 Minor — STORAGE_ENGINE_DESIGN §3 describes a journal format the code does not have

- Where: `docs/STORAGE_ENGINE_DESIGN.md:30-43` against `crates/nerofs-journal/src/format.rs:5-16`,
  `journal.rs:593-618` and R-1.2-2/R-1.2-5.
- What: the design doc still says records have a header {len, type, lsn, **dataset**, crc32c}, and
  that segments are of **fixed size, preallocated, sealed with a footer** (record count, last LSN,
  segment checksum). The code puts the dataset id only in the 64-byte segment header. Segments
  grow by appending, have no footer, and are not preallocated (R-1.2-5 defers both). The WP-1.5 G3
  sync updated other sections but not §3. This is a G3 doc/code mismatch on an on-disk format.
- Suggested fix: update §3 to the v1 format (or link `WP-1.2.md` "On-disk format") and mark the
  footer and preallocation as deferred (R-1.2-5).

### CJ-7 Minor — Replay re-reads segment headers without checking them against the list `open` validated

- Where: `crates/nerofs-journal/src/journal.rs:176-191` (`Replay::load`).
- What: `load` re-opens and re-reads each segment and uses the re-read header's `first_lsn` as
  `expected`. It does not check that this equals `seg.first_lsn` or that the dataset still
  matches. Nothing checks continuity across segments during replay. `open` validated those
  properties, but replay reads the files again later and trusts whatever it finds then.
- Failure scenario: between `open` and replay, a segment file is replaced. This takes an operator
  mistake or local attacker X6 with write access to the journal directory (TM-JR-01). The
  replacement is a CRC-valid segment of another dataset, or has a different first LSN. Replay then
  yields its records as if they belonged to this dataset's LSN range, and the VFS applies them.
- Suggested fix: in `load`, refuse with `Corrupt` when `header.first_lsn != seg.first_lsn` or
  `header.dataset != self.journal.dataset`. That is two comparisons.

### CJ-8 Nit — PROJECT_STATUS says the journal is not yet used

- Where: `docs/PROJECT_STATUS.md:18`, "Not yet used by a file service (VFS, step 1.5)". Step 1.5 is
  merged and `nerofs-vfs` runs on the journal (`vfs/recovery.rs:276`, `GroupCommit`).

### CJ-9 Nit — WP-1.1 ruling 7 wording does not match the stamp layout

- Where: `plan/phase-1/WP-1.1.md` ruling 7 says the stamp carries the three feature sets "plus a
  `min_version`, with a fixed 26-byte big-endian encoding". The 26 bytes are version (2) +
  3 × u64 (`crates/nerofs-core/src/format.rs:121-133`). `min_version` lives in `FormatSupport`
  (the reader side), not in the stamp. The code is right; the ruling text is not.

### CJ-10 Nit — The newer-config message depends on `config_version` staying an integer

- Where: `crates/nerofs-core/src/config.rs:185-188, 217`.
- What: the probe reads `config_version` as `i64`. If a future schema made it a string or a float,
  a v1 binary would report a type error instead of "newer than this binary supports". This is not
  a defect today; note it in CONFIGURATION.md as a fixed rule ("`config_version` is an integer in
  every schema").

## Checked and fine

- **Write-ahead / INV-1:** `append(LocalDurable)` returns only after `sync()`; `begin_sync`
  captures `last_lsn` before the fsync and `finish_sync` raises `durable_lsn` only on success and
  only if not failed meanwhile. `roll` fsyncs the old segment before advancing `durable_lsn` and
  before creating the next segment; header + directory fsynced before any record goes in (R-1.2-3).
- **INV-2 (sticky):** every write, fsync, segment creation and retirement directory-fsync failure
  calls `fail()`; `append_unsynced`, `begin_sync`, `finish_sync(Ok)`, `retire_before` all check
  `failed`; `wait_durable` checks `failed` before comparing `durable_lsn`, so a waiter never gets
  `Ok` after a failure even when its LSN was already covered. No fsync result is ignored anywhere.
- **Group commit:** no roll while a leader fsyncs (rolling appender waits and holds back new
  leaders); `with_journal` excludes leaders; I walked the `syncing`/`exclusive_waiting` interleavings
  (leader finish vs exclusive waiter vs ordinary waiter) and found no lost wake-up or deadlock
  absent a panic (CJ-2). `durable` shadow (R-1.5-15) is only raised via `fetch_max` from the
  journal's `durable_lsn` under the lock, so it never runs ahead.
- **errseq:** `open_pair` gives the writer and the sync handle separate open file descriptions,
  both opened before any write to the file (created or reopened in recovery), so a later writeback
  error is reported to both.
- **Recovery:** half-created removal only for `len <= 64 && Corrupt` header (newer valid headers
  refused, F5); known-durable refusal before truncation; truncation + full rewrite + `fdatasync` +
  directory fsync (F1/F3); sealed-segment damage, LSN gaps, foreign dataset, first-LSN mismatch,
  newer format (kind preserved) all refused; `scan` cannot underflow (`first_lsn >= 1` enforced by
  both the name parser and the header decoder); LSN overflow is `Corrupt`/`NoSpace`.
- **Retirement:** oldest-first, one durable removal at a time, list updated only after the unlink,
  failed directory fsync sticky (F4, R-1.2-8); bound `lsn <= durable + 1`.
- **Decoders:** `decode_record` and `SegmentHeader::decode` use only `get`/checked offsets, length
  capped (16 MiB) before slicing, never allocate; `read_segment` caps file size (1 GiB + one record)
  before `read_all`; replay holds one segment. `FormatStamp::decode` exact-length; `check` refuses
  newer/older versions and unknown incompat bits; journal refuses unknown ro_compat (it writes).
  Checksum-algorithm id at header byte 58, unknown → `UnsupportedFormat`.
- **SimDir model:** power loss drops/keeps/tears dirty pages independently, size may or may not
  persist, unsynced names may vanish; process kill keeps page cache including failed-writeback
  pages that never reach disk unless rewritten; handles die across crashes. Crash test uses
  epoch-tagged payloads, faults during workload and recovery, exact-prefix and byte-equality checks.
- **Config:** 1 MiB cap before UTF-8/TOML; server reads at most limit + 1 bytes; version probe
  before schema (newer refused with line); `deny_unknown_fields` on every table; recursion limit
  tested at ~1 MiB; `line_col` clamps; no panics on any path.
- **Core:** `InodeId` non-zero, `Generation`/`Lsn` checked increments, `DatasetId` parse is strict
  hex; `From<io::Error>` → `Io` only (R-1.1-4); `Durability::satisfies` partial order, no `Ord`;
  `Timestamp` pre-1970 and saturating epoch conversion; `SeededRng` matches SplitMix64 reference;
  `ManualClock`/`SeededRng`/`SimDir` gated by `test-util`, and `check-crate-graph.sh` fails on a
  non-dev `test-util` edge (positive self-test in the ledger).
- **Server:** composition root installs the tracing subscriber (no global in core, R-1.1-2), refuses
  to run with exit 1, `check` exit codes as documented; argument parsing has no panics.
- **Licence headers:** all reviewed `.rs` files carry the three-line AGPL header.

## Criteria evidence notes

- **A5 (journal side):** real and meaningful in the simulator. `tests/failure.rs` covers fsync
  failure (single thread and concurrent waiters), write failure, directory-op failure during roll
  and retirement, restart after a failed fsync (the rewrite), and group commit with faults and
  rolls. `tests/crash.rs` injects random faults during the workload and during recovery. The
  ledger records a mutation check: removing the F1 rewrite, the F3 directory fsync or the F4
  stickiness makes the tests fail. Gap: no real-kernel EIO test (CJ-5), and panic paths (CJ-2).
- **A6:** the targets exist and assert real properties. `config_decode` checks that an accepted
  config has the supported version. `journal_record` checks an exact re-encode round trip.
  `journal_recover` checks that a recovered log replays, that its count matches `last_lsn`, and
  that it accepts a new durable record. Recorded runs: config 900 s and journal 600 s per target
  on the lab VM, plus a 60 s CI smoke. The 24 h A6 report is not in the tree at `d9cbb9c`
  (R-1.8-1 says it is still running), so A6 cannot be confirmed yet. Reach is limited (CJ-4).
- **A11:** the `Clock`/`Rng` seams exist. Core bans direct clock, random, fs and env use through
  clippy. The journal and server use no clock or random source; `SimDir` uses `SeededRng` only
  under `test-util`. Enforcement outside core is missing (CJ-3). Format version: every journal
  segment carries a `FormatStamp` and the config carries `config_version`. Checksum-algorithm id:
  one per segment, not per record. R-1.2-2 made that ruling deliberately; it meets the intent of
  "journal records carry a checksum-algorithm id", because each record's algorithm is set by its
  segment header.
- **A4 (journal part, for context):** the 100 000 simulated crash points and the 10 000 real
  SIGKILLs in the ledger match what the harness code does. The SIGKILL child uses the
  single-threaded `Journal`, not `GroupCommit`. Group commit gets crash coverage only from the
  simulator (`group_commit_survives_crashes_with_faults_and_rolls`, 40 seeds).
