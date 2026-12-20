# Phase 2 Ledger — Filesystem core

One line per work package, checkpoint and gate (`docs/EXECUTION_PLAN.md` §5).
Plan: `plan/phase-2/PHASE-2-PLAN.md` (accepted 2026-12-20, `R-2.0-2`).

| Step / WP | Date | Status | Commit(s) | Gates | Evidence / notes |
|---|---|---|---|---|---|
| 2.0 Phase plan | 2026-12-20 | Done | merged below | owner approval | `Q2-01..Q2-30` & §3 thresholds accepted (`R-2.0-2`); `ADR-0014` Accepted (amended with `Q2-07`, `Q2-12`, `Q2-30`); sequential execution on `nerofs-lab` |
| WP-2.1a Keys, key holders, chunk envelope | 2026-12-20 | Done | `wp-2.1a-crypto-envelope` (merged `dc12254`) | G1 ✅, G2 (`security`) ✅, G4/G5 smoke ✅ | `plan/phase-2/WP-2.1a.md`; review `plan/phase-2/reports/reviews/wp-2.1a-g2.md`; `nerofs-core` 92/92, `nerofs-security` 19+7+1/27, `s07` 9/9, `cargo deny` root+fuzz ok, fuzz 60s `chunk_envelope` 733,106 / `key_store_record` 3,546,543 (0 crashes); CI `50639093564` 9/9 green |
| WP-2.3 Unified state manager | 2026-12-20 | Done | `wp-2.3-state-manager` (merged `b26f438`, fix `4c70449`) | G1 ✅, G2 ✅, E4 ✅ | `plan/phase-2/WP-2.3.md`; evidence `plan/phase-2/reports/e4-state-manager.md`; review `plan/phase-2/reports/reviews/wp-2.3-g2.md`; `nerofs-vfs` 222/222 (incl. 12 `state::tests::*`), `nerofs-storage --features io-uring` 70/70, `nerofs-vfs` uring 7/7, `cargo deny` root+fuzz ok, headers 169 / unsafe 159 (1 allow-listed) / crate-graph 10 ok; CI `50642666355` 9/9 green |
| WP-2.1b Formats v2, journal `B-P2-01`, VFS records v3 | 2026-12-20 | Done | `wp-2.1b-formats-v2` | G1 ✅, G2 (`security`, `integrity`) ✅, G4 ✅, G5 smoke ✅ | `plan/phase-2/WP-2.1b.md`; review `plan/phase-2/reports/reviews/wp-2.1b-g2.md`; `docs/METADATA_ENGINE_DESIGN.md` §3 rewritten for v2; `B-P2-04` clippy bans in journal/metadata/vfs; workspace 769/769 (`nerofs-journal` 56, `nerofs-metadata` 41, `nerofs-vfs` 200), `io-uring` 70/70 + 7/7, release `v2` 8/8 (24 encrypted crash points), headers 175 / unsafe 165 (1 allow-listed) / crate-graph 10 ok, `cargo deny` root+fuzz ok; 6 × 60 s fuzz (11.5M+ runs, 0 crashes) |
