# ADR-0005: One write-ahead journal per dataset for data and metadata; explicit durability classes

- Status: Accepted (2026-11-29, owner review)
- Phase: 1 (M1); replicated-durable Phase 6

## Context
DittoFS fsyncs data in its journal but keeps size/mtime in memory and namespace ops under relaxed (~100 ms) Badger sync, then reconciles size at start; `io.go:221-224` admits a data/metadata inconsistency window.

## Decision
Journal records carry data and the metadata intent together; one group-commit fsync makes both durable. Every reply declares a class: `volatile`, `local-durable`, `replicated-durable`, `remote-durable`. Namespace operations default to `local-durable` (strict). Keep sticky fsync failure, CRC per record, torn-tail truncation. The journal is one ordered log per dataset with a single LSN sequence (parallelism comes from group commit and multiple datasets; see `STORAGE_ENGINE_DESIGN.md` §3).

## Consequences
Simpler recovery (replay from checkpoint); write amplification for metadata-heavy workloads must be measured.

## Acceptance criteria
Crash harness: ≥ 10 000 randomized crash points with zero acknowledged-durable loss and no torn visibility (`TESTING_STRATEGY.md` §2).
