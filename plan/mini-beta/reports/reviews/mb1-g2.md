# WP-MB1 — G2 review record (security)

- Reviewer: Claude Opus 5.5, not the implementer; implementer: Claude Sonnet 5.5.
- Round 1 (`c72c5a5`): Spec ✅ 10/10; Security changes needed — 0 Critical, 3 Important (I-1 audit
  record dropped by `log.level`, I-2 trusted link-local prefixes, I-3 pre-auth write stall), 10
  Minor, 8 Nit. Fixed in `2345ed3`/`c27aba9` (R-MB1-21…28).
- Round 2 (scoped): all three Important resolved; new R2-I1 (per-peer limit keyed by /64 throttles a
  LAN segment) and R2-I2 (commit not rustfmt-clean), 2 Minor, 4 Nit. Fixed in `173e835`; full G1 on
  that exact commit on the lab VM (fmt-check 0, clippy both 0, 446/446 tests, scripts and
  cargo-deny clean).
- Round 3 (scoped): **Approved**; residuals recorded in TM-MP-02 (address rotation inside a /64,
  write-side slow reader until MB-2's per-request deadline).
- Verbatim reports: `mb1-g2/round1.md`, `round2.md`, `round3.md`.
