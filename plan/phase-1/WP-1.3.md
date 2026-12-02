# WP-1.3 — Metadata engine: contract, conformance suite, spike, chosen engine

- Phase / step: 1.3 (`docs/EXECUTION_PLAN.md` §4) · Tags: `integrity`
- Gates: G1, G2 (Opus reviewer for 1.3a/1.3c), G3, **G4**
- Implementer: controller (Opus)
- Design sources: `METADATA_ENGINE_DESIGN.md` §1–§4, ADR-0004, ADR-0005, `STORAGE_ENGINE_DESIGN.md`
  §2–§3, journal checkpoint convention R-1.2-13
- Batches: **A** = 1.3a (contract + in-memory reference engine + conformance suite) · **B** = 1.3b
  (spike: redb, SQLite, RocksDB, fjall on the lab VM; report with raw data; engine decision) ·
  **C** = 1.3c (chosen engine in `nerofs-metadata`, conformance + crash-replay)

## Goal

A metadata engine contract that the VFS (1.5) can build on, proven by a conformance suite that any
engine must pass, and one production engine chosen by measurement rather than by taste.

## Contract (1.3a)

The engine is a **transactional ordered key-value store** with an applied-LSN marker
(`METADATA_ENGINE_DESIGN.md` §2–§3: the key layout prefixes `I`, `D`, `C`, … belong to the schema
layer above the engine, not to the engine).

| Operation | Meaning |
|---|---|
| `read()` | consistent snapshot: `get`, ordered `range` with a limit, `applied_lsn` |
| `write()` | single writer (the journal applier); `put`, `delete`, `set_applied_lsn`; uncommitted changes invisible to readers |
| `commit(Commit::Lazy)` | atomic, visible at once, may be lost by a crash (the journal replays it) |
| `commit(Commit::Checkpoint)` | atomic and durable together with every earlier commit |
| `format()` | the engine's `FormatStamp`; a newer stamp is refused at open (INV-9) |

Crash contract (checked by each engine's own crash test, not by the shared suite; acceptance criterion 2): after a crash the engine shows **exactly the state after some
commit** (never a partial transaction), and that commit is at or after the last checkpoint. Because
`applied_lsn` is written in the same transaction as the data, replaying the journal from
`applied_lsn + 1` restores the state (INV-8; checkpoint convention R-1.2-13).

## Spike (1.3b)

Workload modelled on metadata operations (`METADATA_ENGINE_DESIGN.md` §4), run on the lab VM's
dedicated ext4 metadata disk:

1. **create** 1 000 000 files in 10 000 directories: per file one inode record (~200 bytes) and one
   directory entry, applied by one writer in batches of 1 000 operations (`Lazy` commits, a
   `Checkpoint` every 64 MiB of applied journal, modelled as every 100 000 operations);
2. **stat** by 64 concurrent reader threads while the writer runs: random inode lookups, latency
   percentiles p50/p99/p999;
3. **rename** 100 000 files across directories (delete + put dirent, update inode);
4. **readdir** 1 000 random directories with a 128-entry cursor;
5. **delete** 100 000 files;
6. **recovery**: `kill -9` the writer during a create storm, measure open time and check the
   state is a committed prefix with a consistent `applied_lsn`;
7. disk use after each phase, release binary size and clean build time.

Candidates: redb 5 (pure Rust), SQLite via rusqlite (bundled C), RocksDB via rust-rocksdb (C++),
fjall 3 (pure Rust LSM). Spike code lives in `spikes/metadata-engine/` (its own Cargo workspace, not
shipped). Report: `plan/phase-1/reports/metadata-engine-spike.md` with raw numbers.

Decision rule (from `METADATA_ENGINE_DESIGN.md` §4): the engine that meets the targets with the
lowest operational risk; ties go to pure Rust. Targets for this spike: create ≥ 20 000 ops/s
sustained, stat p99 ≤ 1 ms under write load, recovery ≤ 10 s, no partial-transaction state.

## Rulings (logged as R-1.3-n in `plan/DECISIONS.md`)

1. Engine contract is ordered KV + applied LSN; the schema (key layout) lives above it (R-1.3-1).
2. All engines share `BatchEngine` with a compare-and-set on the applied LSN (R-1.3-2).
3. Write-ahead rule: only durable journal records are applied (R-1.3-3).
4. Power-cut tests of the engine move to step 1.6b (R-1.3-4).
5. Engine decision is taken by the controller under the owner's delegation (R-P-1), recorded as an
   amendment to ADR-0004 and flagged for owner review.

## Acceptance criteria

1. Contract documented in code; in-memory reference engine passes the conformance suite.
2. Conformance suite covers: get/put/delete, range order and limits, snapshot isolation, uncommitted
   invisibility, atomic commit, applied-LSN monotonicity, single writer, and (`run_reopen`) data
   and applied LSN persisted atomically across a reopen. Crash consistency (prefix of commits, at
   least the last checkpoint) is checked by each engine's crash test; format refusal at open by the
   chosen engine's own test (1.3c), since the stamp location is engine-specific.
3. Spike report with raw data for every candidate that builds; decision recorded.
4. Chosen engine passes the suite, a crash-replay test with the journal (state after replay equals
   the reference model), and `cargo deny` with the license policy.
5. G1 green on the lab VM and GitHub.
