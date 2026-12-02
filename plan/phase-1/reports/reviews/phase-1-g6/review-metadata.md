# G6 review — metadata engine (`crates/nerofs-metadata`, ADR-0004, spike report)

Reviewer model: Claude Opus 5.5 (claude-opus-5-5); commit reviewed: `d9cbb9c00118efdd899318b8e8bb40e2ec40fc6d`

Scope read in full: `crates/nerofs-metadata/{Cargo.toml, src/lib.rs, engine.rs, batch.rs, mem.rs,
conformance.rs, redb_engine.rs, schema.rs, tests/crash_replay.rs}`, `crates/nerofs-core/src/format.rs`,
`docs/METADATA_ENGINE_DESIGN.md`, `docs/adr/0004-metadata-engine-spike.md`,
`plan/phase-1/WP-1.3.md`, `plan/phase-1/WP-1.5.md` §2, §4.4, §5, §7.1, R-1.3-1…10 and R-1.5 rows in
`plan/DECISIONS.md`, `plan/phase-1/reports/metadata-engine-spike.md` and both raw files,
`spikes/metadata-engine/{Cargo.toml, src/redb_backend.rs, src/bin/bench.rs (crash part),
tests/conformance.rs}`, the earlier review record `reports/reviews/wp-1.3c-g2.md`, and the VFS call
sites of the schema and engine (`nerofs-vfs/src/vfs/recovery.rs` `read_start`, `apply.rs`
`write_checkpoint`). No toolchain: review by reading only.

## Verdict

**Approved with findings.** No Critical finding. The engine contract, `BatchEngine`, the redb
backend, the fail-stop latch and the schema v1 codecs are correct as far as reading can establish.
One Important item: two follow-ups that rulings R-1.3-9 and R-1.3-10 committed to step 1.6 were
neither delivered nor re-ruled, and the redb module docs still describe the missing scrub as if it
existed. The rest are Minor/Nit, mostly doc and evidence accuracy.

Counts: Critical 0 · Important 1 · Minor 5 · Nit 3.

## Findings

### MD-1 Important — R-1.3-9 scrub and R-1.3-10 recovery-time follow-ups not delivered or re-ruled; docs claim the scrub exists

- Where: `crates/nerofs-metadata/src/redb_engine.rs:166-170` ("covered by `check_integrity_on_open`
  and the periodic scrub of step 1.6"), `redb_engine.rs:64-66,72-73` (integrity check off by
  default), `plan/DECISIONS.md:52` (R-1.3-9: "a periodic scrub with `Database::check_integrity` is
  planned for step 1.6"), `plan/DECISIONS.md:53` (R-1.3-10: "recovery time after a crash is measured
  at realistic file sizes in step 1.6b, and quick-repair is enabled if recovery exceeds the target").
- What: no scrub of the metadata file exists anywhere in the tree (`check_integrity` appears only in
  `redb_engine.rs`), nothing passes `check_integrity_on_open: true` (the VFS and the tests use
  `redb_engine::open`, i.e. the default `false`), there is no config key for it, and neither
  `WP-1.6.md`, `a4-crash.md`, the ledger nor `BACKLOG.md` re-plans or records either follow-up. The
  1.6b power-cut report records cut/restore times of the harness, not engine open time against file
  size, and no quick-repair decision is logged. `catch_unwind` covers only `Database::create`
  (`redb_engine.rs:183-188`); `check_or_init_format` and every later read/write are unguarded.
- Failure scenario: `metadata.redb` is closed cleanly; a sector of a B-tree page later rots on disk
  (or the file is altered outside redb). On restart redb trusts the cleanly closed file, the open and
  the stamp check succeed because they only touch the `meta` table, and the first applier or reader
  access to the damaged page may panic (the module doc concedes this) instead of returning `Corrupt`.
  The ruling's stated mitigation (a periodic scrub that detects it first) does not exist, so the
  phase exits with an accepted risk whose mitigation silently disappeared. Separately, recovery time
  at realistic file sizes, the trigger for quick-repair, was never measured, so the "recovery
  < 0.1 s" basis of R-1.3-5 still rests on spike-size files only.
- Suggested fix: either implement the scrub now (or at least run `check_integrity` when the open
  follows an unclean shutdown and expose `check_integrity_on_open` as a config key), or log a new
  ruling that moves both items to a named later step (for example 2.5 "scrub") with the accepted
  risk, and change `redb_engine.rs:168-170` to say what is actually in place. Record the R-1.3-10
  measurement or its new home in the ledger.

### MD-2 Minor — engine contract says every data-changing commit advances the applied LSN; the VFS checkpoint does not

- Where: `crates/nerofs-metadata/src/engine.rs:20-22`; contradicted by
  `crates/nerofs-vfs/src/vfs/apply.rs:320-325` (`write_checkpoint` puts `K` and commits with
  `set_applied_lsn(c)` where `c` is already the applied LSN) and by `check_lsn`
  (`engine.rs:179-187`), which allows an equal LSN (the conformance suite commits one,
  `conformance.rs:297-298`).
- What: the doc states the backends' compare-and-set "relies on" every data-changing commit moving
  the LSN to detect a second writer. The checkpoint commit changes data (`K`) without moving it, so a
  second writer that only checkpoints is invisible to the CAS.
- Failure scenario: two writers on the same files both commit a checkpoint at the same `c`: neither
  sees an LSN conflict. Impact is limited today because redb's exclusive file lock and the writer
  mutex already stop a second writer (`redb_engine.rs:18-20`, test at `:450-461`), and both writes are
  identical, so this is contract drift, not data loss.
- Suggested fix: reword `engine.rs:20-22` to "every commit that applies journal records advances the
  applied LSN; the CAS is defence in depth behind redb's file lock", or make the CAS cover a commit
  counter stored with the LSN.

### MD-3 Minor — the fail-stop test never exercises a real redb failure; "reads keep working" is unverified

- Where: `crates/nerofs-metadata/src/redb_engine.rs:13-16` (module doc), `:100-103` (`PreviousIo` →
  `ReadOnly`), `:366-370` (test seam), `:463-498` (test).
- What: the injected failure drops the redb transaction before `tx.commit()`, so redb itself never
  sees an error. What redb 5 does after a real commit/fsync failure (whether `begin_read` and page
  reads keep working or return `PreviousIo`, whether the in-memory state already shows the batch) is
  not tested. If reads also return `PreviousIo`, they surface to read callers as
  `ErrorKind::ReadOnly`, contrary to the module doc and R-1.3-8 ("reads continue"), and the VFS
  "serve reads from a poisoned overlay" path would get an unexpected error kind.
- Failure scenario: the disk returns EIO on the `fsync` of a `Checkpoint` commit; the latch is set as
  designed, but the next `engine.read()` fails with `ReadOnly` (if redb poisons reads), so `stat`
  and `readdir` fail with EROFS-like errors while the docs promise they keep working. Not confirmed
  either way without redb's source; the point is that no test pins it.
- Suggested fix: add a test that opens redb over a fault-injecting storage backend (redb's
  `StorageBackend` trait via the builder, if 5.0 still offers it) failing `sync_data` once, and assert
  the failing kind, the latch, the behaviour of later reads, and that reopen + replay restores the
  state. Adjust the doc to what the test shows.

### MD-4 Minor — spike report, ADR amendment and R-1.3-5 overstate redb's recovery and point-read advantages

- Where: `plan/phase-1/reports/metadata-engine-spike.md:63-64` ("fastest recovery, the best readdir
  and point reads"), `:72-74`; `docs/adr/0004-metadata-engine-spike.md:16`; `plan/DECISIONS.md:43`
  ("fastest recovery (< 0.1 s)").
- What (against the raw files):
  - Recovery: run B max open after SIGKILL is SQLite 88 ms vs redb 94 ms; average 44 vs 46 ms. redb is
    tied with SQLite, not fastest. "< 0.1 s" holds (94 ms).
  - "Recovery" is engine open only. In both redb crash runs `crash_final_lsn == crash_last_checkpoint`
    (1 200 000 / 1 400 000): redb's `Durability::None` commits never survive a kill, so a real
    recovery must also replay the journal for up to one whole checkpoint interval. SQLite, RocksDB and
    fjall kept lazy commits (final LSN above the checkpoint in every run), so the comparison favours
    redb on a measure that leaves out its replay cost.
  - Point reads: run B `stat` p50/p99 redb 7.3/201 µs vs fjall 5.6/58 and RocksDB 7.6/63; run A p99
    redb 2 122 vs fjall 1 694. redb is not the best on point reads.
  - "WAL grew to 4.6 GiB" (`:61-62`): the raw data only has the directory total
    (`disk_after_delete_mib 4642`); the WAL attribution is not in the evidence.
- Failure scenario: the owner signs off the engine choice (A7) on reasons that the raw data does not
  support; the replay cost after every crash is absent from the decision record.
- Suggested fix: correct the three sentences, add a line that redb loses every lazy commit on a
  process kill (replay bounded by the checkpoint cadence, WP-1.5 §4.4: 64 MiB or 30 s), and keep the
  decision if the remaining reasons (pure Rust, one file, build time, readdir, tied fastest open)
  still carry it. Readdir "best" is supported (27/63 µs).

### MD-5 Minor — `METADATA_ENGINE_DESIGN.md` and status docs describe what the code does not have

- Where: `docs/METADATA_ENGINE_DESIGN.md:3` (status still "Proposed (Phase 0)"); `:45-47` (conformance
  suite at `nerofs-metadata/tests/conformance` covering namespace operations, rename cycles, hard
  links, readdir with concurrent mutation, xattr limits, crash-and-replay, format refusal);
  `:30-32` and `:18` (catalog keys written "through a separate transaction path" on the same engine);
  `docs/PROJECT_STATUS.md:17` ("Schema and VFS use come in step 1.5"); `plan/phase-1/WP-1.3.md:31`
  ("Crash contract (checked by the suite)").
- What: the header note supersedes only the trait sketch. The implemented suite is
  `src/conformance.rs`, a KV-level suite (14 checks + `run_reopen`) without namespace, crash or
  format checks (those live in per-engine tests and the VFS tests, as WP-1.3 criterion 2 says). A
  second transaction path on the same engine would break the single-writer mutex and the applied-LSN
  CAS of R-1.3-2. Schema v1 is done (in `nerofs-metadata::schema`, while `PROJECT_STATUS.md:15` lists
  it under `nerofs-vfs`).
- Failure scenario: a later phase builds the catalog or a second engine against the doc's suite
  description and contract, not the code's.
- Suggested fix: mark the doc's implemented parts (status line), replace `:45-47` with a pointer to
  `src/conformance.rs` plus where crash/format checks live, add a note that the catalog path must go
  through the journal applier or a separate engine instance, fix `PROJECT_STATUS.md:15,17` and
  `WP-1.3.md:31`.

### MD-6 Minor — A7: the ADR-0004 amendment still awaits the owner review it was flagged for

- Where: `docs/adr/0004-metadata-engine-spike.md:15` ("controller decision … flagged for owner
  review"), `plan/DECISIONS.md:43`, `docs/EXECUTION_PLAN.md:134` ("→ ADR-0004 decision (owner)").
- What: the base ADR was accepted by the owner on 2026-11-29; the engine choice itself was made under
  R-P-1 delegation and no owner confirmation is recorded in the ADR, the decisions log or the ledger.
- Failure scenario: A7 ("ADR-0004 accepted") is marked met while the decision that A7 is about is
  formally still pending owner review.
- Suggested fix: put the amendment (with MD-4 corrected) on the G6 owner sign-off list and record the
  outcome in the ADR status line.

### MD-7 Nit — duplicate `# Errors` heading in `FormatRecord::decode`

- Where: `crates/nerofs-metadata/src/schema.rs:402-412`.
- What: two `# Errors` sections; the first is a description, not an error list.
- Suggested fix: merge into one section.

### MD-8 Nit — `single_writer` conformance check can pass without testing blocking

- Where: `crates/nerofs-metadata/src/conformance.rs:463-488`.
- What: the first writer commits after a fixed 50 ms sleep. If the spawned thread reaches
  `e.write()` only after that, it never blocks and the check still passes.
- Suggested fix: have the second thread signal "about to call write" and wait for that signal (plus a
  short delay) before the first commits; or assert the second thread was observed blocked.

### MD-9 Nit — small test gaps in the redb backend

- Where: `crates/nerofs-metadata/src/redb_engine.rs:346-348` (CAS conflict), `:228-233` (ro_compat
  refusal), `:413-433` (stamp tests).
- What: the LSN compare-and-set conflict is tested only on the test `MapBackend`
  (`batch.rs:343-356`), never on `RedbBackend`; the stamp tests cover newer version, unknown incompat
  and a short stamp, but not an unknown `ro_compat` bit (refused per R-1.3-7) or a version below
  `min_version`.
- Suggested fix: add the three cases to `redb_engine.rs` tests.

## Checked and fine

- `engine.rs`: `check_kv` (empty/oversized key, oversized value), `check_lsn` monotonicity,
  `bounds_valid` (every inverted or empty `(s,e)` combination that would make `BTreeMap::range` panic
  is refused, including `(Excluded(c), Excluded(c))`), `in_bounds`.
- `batch.rs`: single-writer mutex held for the whole write txn including `apply` (guard dropped only
  after `commit` returns); snapshot taken under the mutex, so the overlay's base is the committed
  state; `BatchWrite::range` over-fetch of `limit + overlay-entries-in-range` is sufficient (entries
  ≤ the last fetched base key are at least `limit` after deletions, so no unfetched base key can be
  skipped); dropped txn leaves no trace; backend is private, so the lock cannot be bypassed (earlier
  G2 finding 2 stays fixed); a panic inside `apply` poisons the mutex, which also stops writes.
- `redb_engine.rs`: CAS and data in one redb write txn; `Lazy` = `Durability::None`, `Checkpoint` =
  `Immediate`; any redb error inside `apply` latches (R-1.3-8), the CAS/decode errors that abort
  without committing do not need to; latched kind preserved; `kv` and `meta` from one read txn;
  stamp written with an `Immediate` commit before any data, plain reopen does not commit; data
  without a stamp refused; newer/incompat/ro_compat refused (R-1.3-7); `UpgradeRequired` →
  `UnsupportedFormat`; panic in `Database::create` → `Corrupt` with message; workspace release
  profile keeps `panic = unwind` with a comment (`Cargo.toml:32-33`).
- `mem.rs`: crash model keeps the last checkpoint at index 0 of the kept history and a second crash
  can return to it (G2 finding 3 stays fixed); commit takes both locks before changing anything.
- `conformance.rs`: covers WP-1.3 criterion 2 (get/put/delete, order, limits incl. 0 and
  `usize::MAX`, inverted bounds, snapshot isolation incl. across a checkpoint, rollback, LSN
  monotonicity, binary key order, paging, same key twice, writer range under deletes, single writer,
  `run_reopen` atomicity of data + LSN).
- `tests/crash_replay.rs`: recovery follows R-1.3-3 (`known_durable` = applied LSN, replay from
  `L + 1`, chunked lazy commits, final checkpoint, retirement only below the checkpoint); asserts the
  crash contract at open (`at_open >= checkpointed`), `end >= acked`, and the exact model state; the
  model formula `end - ((end - j) % KEYS)` is correct, including `j = 0` and `end < KEYS`.
- `schema.rs` against WP-1.5 §2/§2.1/§2.2/§7.1: prefixes, 42-byte `F` (stamp checked before length
  and dataset, ro_compat → read-only only at the v1 length), 99-byte inode record offsets match the
  table exactly (golden test), version byte → `UnsupportedFormat`, flags/locator length zero,
  type↔locator pairing, mode ≤ 0o7777, nanos < 10^9, dirent 9 bytes, child 0 refused, key parsing
  refuses parent 0 and illegal names, `dir_range` end for `u64::MAX` is `[0x45]`, readdir start
  bounds, name rules in the specified order; every decoder consumes exactly; 30 000-round
  no-panic/round-trip test of all decoders.
- VFS use of the schema stamp (`recovery.rs:62-91`): `F` absent requires applied LSN 0, `F` checked
  with dataset id, `K ≤ L`, read-only path on unknown ro_compat — as WP-1.5 §5 says.
- Spike report numbers: every figure in the results table matches the raw files (including the RSS
  conversion from KiB); the crash check in `bench.rs` does what the report says (batch boundary, at or
  after the last reported checkpoint, exhaustive last two batches and their deletes, random probes,
  child liveness before the kill); the spike redb backend uses the same durability mapping as
  production.
- No `unsafe`, no `unwrap`/`expect`/indexing outside tests in the crate; licence headers on every
  file in scope; `MemEngine::crash` takes the injectable `Rng`.

## Criteria evidence notes

- **A7** (spike report published; ADR-0004 accepted; chosen engine passes the conformance suite):
  - Spike report: published with raw data; the numbers are real, but three stated reasons for the
    choice do not match the data (MD-4).
  - ADR-0004: base ADR accepted by the owner; the engine-choice amendment is a delegated controller
    decision still flagged for owner review (MD-6). Treat A7 as met only after the G6 owner sign-off
    covers it.
  - Conformance: `redb_engine_passes_the_conformance_suite` (`redb_engine.rs:389-401`) runs `run`
    and `run_reopen` on the production engine; the crash-replay test (200 kills on the lab VM per
    `a4-crash.md`) and the 1.6b power-cut run over the full stack (redb included) back the crash
    contract. Real evidence.
- **A11** (every on-disk structure carries a format version), for this area:
  - The redb file carries `REDB_FORMAT` in `meta`/`format`, checked at every open, with data-without-
    stamp refused.
  - The schema carries `F` (`SCHEMA_FORMAT` + dataset id), checked by the VFS before any record is
    decoded.
  - The inode record carries its own version byte. Dirent, `N` and `K` values are fixed-size and
    covered by the `F` stamp, which is acceptable under one schema version.
  - Golden-byte tests pin every layout. Met.
  - Nothing in this crate reads time. The only randomness (the `MemEngine` crash model) goes through
    `Rng`.
