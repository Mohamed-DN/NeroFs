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
- Every AGPL source file starts with:

  ```rust
  // SPDX-License-Identifier: AGPL-3.0-only
  // Copyright (C) 2026 Mohamed-DN and NeroFS contributors
  // Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
  ```

  Files in the Apache-2.0 paths (`docs/LICENSE_COMPLIANCE.md` §5) use
  `// SPDX-License-Identifier: Apache-2.0` and the same copyright line.

## Commits and reviews

- Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `perf:`, `chore:`).
- One logical change per commit; keep pull requests reviewable (target under 500 changed lines).
- A pull request that changes behavior updates the relevant doc and `CHANGELOG.md`.

## Licensing of contributions

NeroFS is licensed under `AGPL-3.0-only` (see `LICENSE` and `docs/LICENSE_COMPLIANCE.md`).
Client apps, client SDKs and plugin interface files are `Apache-2.0`
(`docs/LICENSE_COMPLIANCE.md` §5). A contribution is licensed under the license of the files it
changes, including the NeroFS Plugin Exception (`LICENSE-EXCEPTION.md`) for AGPL files.

Contributions use the **Developer Certificate of Origin 1.1** (https://developercertificate.org).
By adding a sign-off line you certify that you wrote the change or otherwise have the right to
submit it under the project's license:

```text
Signed-off-by: Your Name <your-email@example.com>
```

`git commit -s` adds it. Every commit of a pull request from a contributor must be signed off; CI
rejects pull request commits without it. There is no CLA, and you keep the copyright of your
contribution.

The project owner holds the copyright of the project and needs no certification for the owner's own
commits: commits pushed directly to `main` by the owner are exempt from the DCO check, which runs
on pull requests only (R-1.8-11). The owner signs off anyway (`git commit -s`).
