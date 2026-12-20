# Phase 2 Ledger — Filesystem core

One line per work package, checkpoint and gate (`docs/EXECUTION_PLAN.md` §5).
Plan: `plan/phase-2/PHASE-2-PLAN.md` (accepted 2026-12-20, `R-2.0-2`).

| Step / WP | Date | Status | Commit(s) | Gates | Evidence / notes |
|---|---|---|---|---|---|
| 2.0 Phase plan | 2026-12-20 | Done | merged below | owner approval | `Q2-01..Q2-30` & §3 thresholds accepted (`R-2.0-2`); `ADR-0014` Accepted (amended with `Q2-07`, `Q2-12`, `Q2-30`); sequential execution on `nerofs-lab` |
| WP-2.1a Keys, key holders, chunk envelope | 2026-12-20 | Done | `wp-2.1a-crypto-envelope` | G1 ✅, G2 (`security`) ✅, G4/G5 smoke ✅ | `plan/phase-2/WP-2.1a.md`; review `plan/phase-2/reports/reviews/wp-2.1a-g2.md`; `nerofs-core` 92/92, `nerofs-security` 19+7+1/27, `s07` 9/9, `cargo deny` root+fuzz ok, fuzz 60s `chunk_envelope` 733,106 / `key_store_record` 3,546,543 (0 crashes) |
