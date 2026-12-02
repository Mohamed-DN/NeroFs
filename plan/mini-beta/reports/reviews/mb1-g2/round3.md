# G2 re-review, round 3: MB-1 fix round 2 (scoped)

**Overall: Approved.** All round-2 items are resolved, and this round adds no new defect.

- **Scope:** commit 173e835, compared with c27aba9.
- **What I checked:** only the R2 items and whether this round adds a defect.
- **How:** by reading the code. I could not run anything here. The worktree is clean and HEAD = 173e835, the commit the implementer reports the gate ran on.

| Item | Resolved | Evidence |
|---|---|---|
| R2-I1: /64 per-peer key | **Yes** | `peer_key` is removed, and `try_acquire` keys by the full canonical address. The unit test now proves that two hosts in the same /64 have separate budgets and that the listener limit still applies. The /64 rotation residual is recorded in R-MB1-25 and in TM-MP-02. No config key was added. CONFIGURATION.md and CHANGELOG no longer mention /64. |
| R2-I2: rustfmt and gate on the exact commit | **Yes** | The fragments I flagged are now in rustfmt shape: the `server.rs` arm body, `conn.rs::timeout_error`, the long arrays in the config test, and the test imports. The long `tracing::debug!(listener = %…)` line is fine: rustfmt does not reformat macro arguments that use `%` sigils. The report records fmt check exit 0 and a full gate run (446 tests) on 173e835. Fuzz was not re-run; acceptable, because no decoder or fuzz-target code changed (the `config.rs` change is formatting inside tests only). |
| R2-M1: ruling references | **Yes** | `DENY_LOG_BURST` cites R-MB1-24, NERONET_INTEGRATION cites R-MB1-27, and `peer_key` (which cited the wrong ruling) is gone. `conn.rs:122` correctly cites R-MB1-22. |
| R2-M2: write-side slow reader | **Yes (residual)** | Added to the TM-MP-02 residual with the reason: a total bound needs request boundaries, so it belongs to MB-2's per-request time limit. The reasoning is sound and the item is recorded in the fix-round-2 notes of the WP. |
| R2-N1: prefix-matching audit filter | **Yes** | `log_filter` is a `filter_fn` that matches the target exactly against `"audit"`. The level comparison `*meta.level() <= limit` is the standard `Level`-vs-`LevelFilter` idiom, and the audit target's limit is `max(configured, INFO)`. A negative test covers `audit_other` and `audit::nested` at level `error`, and the level tests from round 1 are kept. |
| R2-N4: public `with_deny_log_rate`, burst 0 | **Yes** | The constructor is now `pub(crate)`, and `burst.max(1)` clamps a zero burst. A unit test shows a zero burst still logs a denial. The external test that used it moved into `gate.rs`; nothing outside the crate references it. |
| R2-N2 (not ruled, fixed anyway) | Yes | Per-connection accept errors are logged at `debug` with no pause. Other errors log at `warn` and pause 50 ms. Classification is unchanged. |
| R2-N3 | Accepted | Recorded as a known low-probability test flake. |

## New findings

None.

Points checked for regressions:
- **Exact-match filter:** it has no level hint. The only cost is performance (every callsite is evaluated against metadata once, then cached). Behaviour is unaffected.
- **Moved gate unit tests:** they use `tracing-subscriber`, which is already a dev-dependency of `nerofs-security`.
- **Full-address keying:** `Slot` releases the same key it acquired.
