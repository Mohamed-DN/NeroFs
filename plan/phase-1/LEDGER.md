# Phase 1 ledger

One line per work package, checkpoint and gate (`docs/EXECUTION_PLAN.md` §5). Newest last.
After an interruption, resume from this file and `git log`, never from memory.

| Date | Item | Result | Evidence |
|---|---|---|---|
| 2026-11-30 | Phase 1 start | Owner chose the Proxmox lab VM as build environment and authorized VM/CT creation | `PROJECT_STATUS.md` §6 |
| 2026-11-30 | Lab VM `nerofs-lab` | Created: Debian 13, kernel 6.12, 8 vCPU, 8 GiB, disks 60 GiB OS + 16 GiB journal + 16 GiB metadata + 64 GiB data (unformatted); Rust 1.100.1 | WP-1.0 "lab" row |
| 2026-11-30 | WP-1.0 G1 (local, lab VM) | fmt ✅ · clippy `-D warnings` ✅ · build `--locked` ✅ · tests 8/8 ✅ · check-headers ✅ (fails on bad file ✅) · check-unsafe ✅ (fails outside allow-list ✅, fails without `// SAFETY:` ✅) · shellcheck ✅ · gitleaks history + tree: no leaks ✅ · cargo-deny 0.22.2: advisories, bans, licenses, sources ok ✅ | run on lab VM, this entry |
| 2026-11-30 | WP-1.0 G2 review round 1 (Sonnet, independent) | Spec FAIL (I1 crate edges), Quality PASS with fixes; Important I1–I5, Minor M1–M12 | review report in session |
| 2026-11-30 | Ruling I1 | Enforce ARCHITECTURE §6 with `scripts/check-crate-graph.sh` instead of unused edges — cargo 1.100 warns on unused dependencies — cost if wrong: one script to replace by declared edges | WP-1.0.md row 1.0b |
| 2026-11-30 | WP-1.0 fix round 1 | Fixed I1–I5, M1–M4, M6, M7, M9; not taken: M5 (fail-closed false positives acceptable), M8 (Apache paths confirmed when created), M10 (no impact now), M11 (fragment check later), M12 (verified when the dev container is first built) | gate re-run on lab VM: all checks ✅, 7 negative tests ✅ |
| 2026-11-30 | WP-1.0 G2 scoped re-review | Spec PASS, Quality PASS; remaining minors noted (one-line `/* */ unsafe` skip, `# Safety` window heuristic) | review report in session |
| 2026-11-30 | WP-1.0 G1 on GitHub (commit 47dee5d) | fmt ✅ · clippy ✅ · test x86_64 ✅ · test aarch64 ✅ · cargo-deny ✅ · headers/unsafe/crate graph ✅ · secret scan ✅ · docs links ✅ · DCO skipped (push, not a PR); pinned action SHAs resolved and ran | https://github.com/Mohamed-DN/NeroFs/actions/runs/46363684168 |
| 2026-11-30 | **WP-1.0 complete** | Step 1.0 checkpoint (G3): workspace, CI and lab VM in place; next: WP-1.1 (core) | this ledger |
| 2026-11-30 | WP-1.1 brief | Two review batches: A = 1.1a/b/d, B = 1.1c/e; rulings 1–7 in the brief | `plan/phase-1/WP-1.1.md` |
| 2026-11-30 | Ruling 1 (WP-1.1) | Prometheus HTTP endpoint moves to step 3.0: ADR-0008 allows no listener without a bound zone and the network gate comes first; Phase 1 ships the registry and exposition format — cost if wrong: one small WP earlier | EXECUTION_PLAN §4, ROADMAP Phase 1 item 2 |
| 2026-11-30 | WP-1.1 batch A G2 round 1 (Sonnet) | Spec ❌ (I1 incomplete clippy bans, I2 format stamp wider than brief), Quality ✅ (I3 untested pre-1970 branch); Minor 4–12 | review report in session |
| 2026-11-30 | Ruling 7 (WP-1.1) | Keep the ext4-style `compat`/`ro_compat`/`incompat` stamp with a fixed 26-byte layout; changeable until the journal (1.2) persists it — cost if wrong: one layout change before 1.2 | `WP-1.1.md` ruling 7 |
| 2026-11-30 | WP-1.1 batch A fix round 1 + scoped re-review | Findings 1–10 fixed (bans for fs/env/process/net, epoch-offset tests, signed Display, Arc/Box seams, exhaustive `ErrorKind`, golden bytes); re-review: Spec ✅ Quality ✅ | review report in session |
| 2026-11-30 | WP-1.1 batch B G2 round 1 (Opus, `security` tag) | Spec ❌ (no threat-model reference), Quality ✅ conditional on I1 (deep nesting unproven); Minor 3–9 | review report in session |
| 2026-11-30 | WP-1.1 batch B fix round 1 + scoped re-review | Measured: toml 1.2.3 stops dotted keys, table headers, arrays and inline tables with "max recursion depth met"; permanent test at ~1 MiB. THREAT_MODEL TM-CF-01 added; serde round trip; `line_col` clamp; top-level version message; fuzz lock checked in CI; cargo-deny on the fuzz workspace (NCSA exception for `libfuzzer-sys` only); log-level test; crash artifacts kept. Re-review: Spec ✅ Quality ✅ | review report in session |
| 2026-11-30 | WP-1.1 G1 (local, lab VM) | fmt ✅ · clippy `-D warnings` ✅ (core also `--all-features`) · build ✅ · tests: core 51, server unit 4, CLI 12 ✅ · cargo-deny root + fuzz ✅ · headers/unsafe/crate graph ✅ · shellcheck ✅ · gitleaks ✅ · clippy negative test (fs/env/clock in core rejected) ✅ | run on lab VM, this entry |
| 2026-11-30 | WP-1.1 G5 fuzz (config decoder) | `config_decode`, nightly-2026-11-28, 900 s on the lab VM, seed = example config: 4 420 857 runs in 901 s, no crash, no artifact (coverage 3046 edges, corpus 3895 inputs); deep inputs up to 1 MiB covered by `deep_nesting_is_bounded_by_the_parser` (libFuzzer's default length limit is lower); 24 h run is step 1.6c | lab VM log, this entry |
