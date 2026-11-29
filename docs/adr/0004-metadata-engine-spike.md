# ADR-0004: Metadata engine chosen by spike; journal is the durability source

- Status: Accepted (2026-11-29, owner review) — benchmark-dependent defaults are confirmed or amended by a follow-up ADR after the Phase 1 measurements
- Phase: 1

## Context
DittoFS uses Badger only (Postgres/SQLite metadata stores removed in v0.35.0). NeroFS candidates (T3): redb 5, RocksDB, SQLite via rusqlite; fjall 3 as a watch item; sled excluded.

## Decision
The unified journal (ADR-0005) is the source of durability; the metadata engine is a checkpointed materialized view behind `MetadataEngine` with a conformance suite. Pick the engine after the spike in `METADATA_ENGINE_DESIGN.md` §4. PostgreSQL may return later as an optional engine.

## Acceptance criteria
Spike report with throughput, p99, disk use, recovery time and build cost for each candidate; chosen engine passes the conformance suite and the crash-replay test.
