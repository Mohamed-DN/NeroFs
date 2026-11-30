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
