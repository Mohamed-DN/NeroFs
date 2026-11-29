# Contributing to NeroFS

Read `AGENTS.md` first: its rules bind every contributor, human or AI.

## Before you write code

1. Check `docs/PROJECT_STATUS.md` and `docs/ROADMAP.md` for the current phase and milestone.
2. Architectural changes need an ADR in `docs/adr/` (copy `docs/adr/0000-template.md`).
3. Every change states its acceptance criteria and how they are tested.

## Code standards (from Phase 1)

- Rust stable, edition 2024, MSRV recorded in the workspace `Cargo.toml`.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo deny check`
  must pass locally and in CI.
- Errors: typed errors (`thiserror`) in libraries, context-rich errors at binaries; no `unwrap`,
  `expect` or `panic!` on paths a client or disk can trigger.
- `unsafe` only as described in `AGENTS.md`.
- New protocol code ships with a fuzz target in `fuzz/`.
- Every source file starts with an SPDX header once the license is approved.

## Commits and reviews

- Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `perf:`, `chore:`).
- One logical change per commit; keep pull requests reviewable (target under 500 changed lines).
- A pull request that changes behavior updates the relevant doc and `CHANGELOG.md`.

## Licensing of contributions

No license has been chosen yet (owner decision pending). Until then, do not accept outside
contributions. A contributor agreement (DCO or CLA) will be chosen with the license.
