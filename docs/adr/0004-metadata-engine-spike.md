# ADR-0004: Metadata engine chosen by spike; journal is the durability source

- Status: Accepted (2026-11-29, owner review); amended 2026-11-30 (engine: redb 5, R-1.3-5; controller decision, owner review pending). Benchmark-dependent defaults are confirmed or amended by a follow-up ADR after the Phase 1 measurements
- Phase: 1

## Context
DittoFS uses Badger only (Postgres/SQLite metadata stores removed in v0.35.0). NeroFS candidates (T3): redb 5, RocksDB, SQLite via rusqlite; fjall 3 as a watch item; sled excluded.

## Decision
The unified journal (ADR-0005) is the source of durability; the metadata engine is a checkpointed materialized view behind `MetadataEngine` with a conformance suite. Pick the engine after the spike in `METADATA_ENGINE_DESIGN.md` §4. PostgreSQL may return later as an optional engine.

## Acceptance criteria
Spike report with throughput, p99, disk use, recovery time and build cost for each candidate; chosen engine passes the conformance suite and the crash-replay test.

## Amendment 2026-11-30: engine chosen (controller decision under the owner's delegation R-P-1; flagged for owner review)
The spike (`plan/phase-1/reports/metadata-engine-spike.md`, raw data alongside) measured redb 5, SQLite, RocksDB and fjall behind the same contract. All four passed the conformance suite and 20 SIGKILL crash checks. **redb 5 is the metadata engine**: it meets the targets (create 47–65 k ops/s, stat p99 ≤ 1 ms at 8 readers, recovery under 0.1 s) with the lowest operational risk (pure Rust, one file, the best readdir, an engine open after a kill tied with SQLite at under 0.1 s, 14 s build). RocksDB was faster on writes and smaller on disk but needs a C++ toolchain and a 12.6 MiB binary; fjall was fast on writes and has lower point-read p99 than redb, but opens in 2–3 s after a kill. Two limits, found by the G6 review: the open time excludes the journal replay that redb needs after a kill (it loses every lazy commit, so replay covers up to one checkpoint interval), and redb is not the best engine on point reads. Revisit triggers and limits are listed in the report (decision R-1.3-5).
