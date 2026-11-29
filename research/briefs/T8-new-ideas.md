# T8 — New product and engineering ideas for NeroFS (judgment, creative)

Read COMMON.md in this folder first. Output: <root>\research\raw\T8-ideas.md

Read first: <root>\docs\PRODUCT_VISION.md, <root>\docs\ARCHITECTURE.md, <root>\docs\COMPETITOR_FEATURE_MATRIX.md
(sections 6–8), <root>\docs\UPSTREAM_CODE_ANALYSIS.md (sections 1–3 and appendix §9–10).

Generate 25–40 ideas that could make NeroFS measurably better than existing products. Be ambitious but
engineering-honest. Cover: integrity (e.g. verifiable storage, Merkle-tree snapshots, continuous scrub),
security (authenticated handles, device attestation, policy-as-code, per-file crypto-erase, ransomware
canaries and write-entropy detection, immutable snapshots with time-locks), cross-protocol semantics,
performance (zero-copy paths, adaptive chunking, per-share QoS), operations (declarative GitOps config,
dry-run policy simulation, explainable access decisions "why was this denied"), NeroNet integration
(zone-aware policies, LAN-preferred path selection, revocation fan-out), client experience (on-demand
files on all OSes, offline policy-bounded cache, instant share discovery), AI-adjacent features for
NeroBrain (semantic search index, anomaly detection) only where they do not compromise privacy,
and developer experience (embeddable library mode, test harness as product).

For each idea: ID (I-01…) | title | problem it solves | how it would work (3–6 lines) | which phase it fits
(1–7) | effort (S/M/L/XL) | risk | dependencies | how to measure success | "prior art to check" (names of
products/papers that might already do it, for the verification worker). Then rank the top 10 by
value/effort and say which ones change the architecture now (must be designed in Phase 0–2) versus
can be added later. Mark speculation as such. Do not spawn subagents. Reply in at most 10 lines.
