# ADR-0003: Tokio for networking; pluggable storage I/O backend

- Status: Accepted (2026-11-29, owner review) — benchmark-dependent defaults are confirmed or amended by a follow-up ADR after the Phase 1 measurements; **confirmed by ADR-0013 (2026-12-03): the blocking pool stays the default**
- Phase: 0 → confirmed in 1

## Context
Spec §5 asks to evaluate Tokio, Monoio, Glommio, Compio, io_uring and thread-per-core, and to work without io_uring. T3 (crates.io, 2026-11-29): tokio 1.54.1 active; glommio last release 2024-03 (Linux only); monoio 2024-08; tokio-uring 2024-05; compio 0.19 active but small ecosystem; io-uring 0.7.16 active.

## Decision
Tokio multi-thread runtime for protocol servers, control plane and agents. Storage I/O behind `IoBackend` with a portable blocking-pool implementation (default) and an io_uring implementation on dedicated threads (Linux, opt-in). The VFS API exposes no tokio types, so a thread-per-core data path can be tried later.

## Consequences
No hard dependency on a kernel feature. Possible performance left on the table until io_uring is measured.

## Acceptance criteria
Phase 1 benchmark (`BENCHMARK_STRATEGY.md` §5) run on the lab VM with both backends; the default is set by the result and recorded in a follow-up ADR.
