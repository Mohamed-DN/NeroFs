# ADR-0002: Clean Rust reimplementation of DittoFS behavior, verified by a parity harness

- Status: Proposed (2026-11-29) — needs owner approval
- Phase: 0

## Context
DittoFS v0.37.0 (MIT, commit 2ba702e3) is the functional reference. The spec forbids mechanical translation (§5). Static analysis (`UPSTREAM_CODE_ANALYSIS.md`) found structural debts worth not inheriting (handle format, data/metadata non-atomicity, three stores to back up, NFSv3 I/O not checked against SMB locks). The GitHub default branch `feat/storage-v2` is a diverged, incomplete rewrite.

## Options considered
1. Direct port Go → Rust — fastest, but violates §5 and imports the debts.
2. Incremental replacement behind a Go front door (rust-anything whole-app style) — cgo on the I/O path, a hybrid stateful server; poor fit for NFS/SMB wire protocols.
3. **Clean reimplementation + record/replay parity harness + external conformance suites.**
4. Reuse Rust components — combined with 3 per component.

## Decision
Option 3 combined with 4. Parity reference pinned to v0.37.0 at `2ba702e3`. rust-anything's record → diff → gate discipline is applied at the system edges (CLI, REST, protocol replies), not to Go units.

## Consequences
A longer path to first parity; a parity harness and DittoFS lab instance are Phase 1–3 deliverables. Code may be copied from DittoFS only via an ADR and with MIT attribution.

## Acceptance criteria
`tests/parity/` exists with recorded DittoFS cases before the first protocol is declared Experimental.
