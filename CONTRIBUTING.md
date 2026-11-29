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
- Every source file starts with `// SPDX-License-Identifier: AGPL-3.0-only` and
  `// Copyright (C) 2026 Mohamed-DN and NeroFS contributors`.

## Commits and reviews

- Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `perf:`, `chore:`).
- One logical change per commit; keep pull requests reviewable (target under 500 changed lines).
- A pull request that changes behavior updates the relevant doc and `CHANGELOG.md`.

## Licensing of contributions

NeroFS is licensed under `AGPL-3.0-only` (see `LICENSE` and `docs/LICENSE_COMPLIANCE.md`).
Contributions are accepted under the same license. Until the owner chooses the contributor
agreement (decision D13: DCO sign-off, or a CLA that also allows the owner to offer commercial
licenses), external pull requests are not merged.
