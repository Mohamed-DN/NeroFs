# WP-1.0 — Build environment, workspace skeleton and CI

- Phase / step: 1.0 (`docs/EXECUTION_PLAN.md` §4)
- Tags: `infrastructure`
- Implementer: controller (Opus) · Reviewer: independent agent (Sonnet)

## Goal

A Rust workspace that builds and tests on Linux, plus the automated integrity gate G1, so every
later work package is checked from its first commit.

## Scope

| Sub-WP | Deliverable |
|---|---|
| 1.0a | `rust-toolchain.toml` pinning one stable toolchain with `rustfmt` and `clippy`; `rust-version` (MSRV) in the workspace equals that toolchain |
| 1.0b | Root `Cargo.toml` (resolver 3, edition 2024) with the 9 crates of `ARCHITECTURE.md` §6, workspace lints; `Cargo.lock` committed. Ruling (G2 finding I1): the §6 dependency rule is enforced by `scripts/check-crate-graph.sh` (allowed-edge table) instead of declaring unused edges, because cargo 1.100 warns on every unused dependency; edges appear when code first uses them |
| 1.0c | `.github/workflows/ci.yml` running every G1 check (actions pinned by SHA, timeouts, weekly advisory run); `deny.toml`; `scripts/check-headers.sh`; `scripts/check-unsafe.sh`; `scripts/check-crate-graph.sh`; Dependabot for actions and cargo |
| 1.0d | `.devcontainer/devcontainer.json` for contributors without a Linux machine |
| lab | Lab VM `nerofs-lab` on the owner's Proxmox (authorized 2026-11-30): Debian 13, 8 vCPU, 8 GiB, separate virtual disks for journal (16 GiB), metadata (16 GiB) and data (64 GiB), per `DEPLOYMENT_ARCHITECTURE.md` §2.1 |

Out of scope: any NeroFS logic (WP-1.1 onward).

## Rules

- Crates contain crate documentation only until their work package lands. No placeholder logic.
- `nerofs-server` is a real binary: `--version` and `--help` work; with no arguments it exits with
  status 1 and says that no service is implemented yet. No fake listener.
- Library code denies `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `dbg!` and `unsafe`.

## Acceptance criteria

1. On the lab VM: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`,
   `cargo test --workspace --locked`, `cargo deny check` and both scripts pass.
2. `nerofs-server --version` prints `nerofs-server 0.0.0` and exits 0; an unknown argument exits 2;
   no argument exits 1 (integration test `crates/nerofs-server/tests/cli.rs`).
3. `scripts/check-headers.sh` fails on a file without the header and passes on the tree (tested by
   running it against a temporary bad file).
4. `scripts/check-unsafe.sh` fails on an `unsafe` block without `// SAFETY:` or outside the
   allow-list, and passes on the tree.
5. gitleaks finds nothing in the full history.
6. CI on GitHub runs all jobs; results linked in `LEDGER.md` after the first push.
