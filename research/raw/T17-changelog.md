# T17 change log (applies T15 review fixes; rulings R1-R11)

Paths relative to the NeroFS root. Item ids refer to `research/raw/T15-review.md`.

| # | File | Change | Item / ruling |
|---|---|---|---|
| 1 | docs/adr/0005-unified-journal-and-durability-classes.md | Phase field now "1 (M1); replicated-durable Phase 6" | C-07, R3 |
| 2 | same | Removed the network sentence; added "one ordered log per dataset, single LSN sequence" | C-08, R3, R7 |
| 3 | docs/adr/0008-network-zones-deny-by-default.md | New ADR (Proposed), template layout, source spec §7 and SA §1 | C-08, R3 |
| 4 | docs/ARCHITECTURE.md | Header: ADR-0001 accepted, ADR-0002..0008 proposed; link to MANAGEMENT_PLANE.md | C-21, R3, R11b |
| 5 | same | System context: split desktop agent and mobile apps (HTTPS API), new edge M; §2 text cites ADR-0008 and states mobile uses the HTTPS API | C-25, C-08, R3 |
| 6 | same | §4.2 `remote-durable` row: opt-in `commit_ack = remote`, S3 PUT default `local-durable` | C-05 |
| 7 | same | §4.6: blocking pool default until follow-up ADR; Glommio/Monoio stale, Compio young | C-20, C-19 |
| 8 | same | §4.7: PostgreSQL and SQLite engines Phase 6 | C-12, R5 |
| 9 | same | New §4.10 "Native vs delegated features" (all spec §10 items) | R11a |
| 10 | same | §6: `nerofs-gss` lives inside `nerofs-security` until GSS ADR; network gate with StaticFabric Phase 3 | C-24, R9, R2 |
| 11 | same | §7: dedicated disks for journal, metadata, data (DEPLOYMENT §2.1) | C-15 |
| 12 | same | §8: licence blocking "first public code commit or first external contribution" | C-22 |
| 13 | docs/ROADMAP.md | Phase 0 lists ADRs 0001-0008; mermaid labels (network gate, mobile apps) | R3, R2 |
| 14 | same | Phases 2-7 rewritten: dependencies and 5-6 measurable exit criteria each | R11c |
| 15 | same | Phase 3: network gate (StaticFabric, ADR-0008) first, NFS trusted-zone rule, SMB staging (3.1.1, signing, encryption, oplocks, leases V1/V2, local+LDAP; durable handles, directory leases, CHANGE_NOTIFY, multichannel Phase 5), NFSv4.1 Phase 3, v4.0/v4.2 Phase 5 | C-09, C-11, C-10, R2, R4 |
| 16 | same | Phase 4: NeroNetFabric only; Phase 5 and 6 scope (PostgreSQL/SQLite Phase 6); new mobile-apps line referencing CROSS_PLATFORM_STRATEGY.md | R2, R5, R11c |
| 17 | docs/PROJECT_STATUS.md | D8 reworded (3.0.2 default, 2.1 opt-in with warning, 2.0.2 and SMB1 never); new D12 (ADR-0008); ADR range 0001-0008; doc status vs feature status wording | C-01, C-02, R1, L-09, R3 |
| 18 | docs/PROTOCOL_COMPATIBILITY.md | SMB dialect table: 2.0.2 Unsupported/never, 2.1 opt-in per share with warning, 3.0.2 default minimum, 3.0 note | C-01, C-02, R1 |
| 19 | same | DittoFS SMB parity text marked as README/guide claim, max dialect UNVERIFIED | C-23 |
| 20 | same | SMB feature rows: oplocks and leases V1/V2 Phase 3; directory leases, durable handles, CHANGE_NOTIFY, multichannel Phase 5; auth providers row | C-10, R4 |
| 21 | same | NFSv4.0 and v4.2 Phase 5; NFS over TLS Phase 5; intro phase sentence | R4, C-11 |
| 22 | same | Label note (Unsupported = scope decision); §7.1 heading "Guarantees NeroFS will provide (all Planned)" | L-08, L-06 |
| 23 | same | §5 table: S3 on `mixed` is RW with PC-5 refusal on write; Disagreements 2, 4, 5 rewritten; open question 1 | R6, C-13, C-05, C-01 |
| 24 | docs/BACKLOG.md | Phase 3: network gate, NFSv4.1 only, SMB 2.1 opt-in/3.x, oplocks and leases V1/V2, LDAP identity; Phase 5: NFSv4.0, directory leases, durable handles, CHANGE_NOTIFY, multichannel | C-02, C-10, R1, R4 |
| 25 | same | Added B-OWN-18 security contact channel | C-27, R9 |
| 26 | docs/THREAT_MODEL.md | TM-CX-03 mitigation/test rewritten (per-dataset encryption, ARCH §4.9); open question 3 deleted | C-03 |
| 27 | same | SECURITY.md reference now "contact channel still open, B-OWN-18"; TM-AC-04 residual risk matches D8 | C-04, C-01 |
| 28 | docs/NERONET_INTEGRATION.md | StaticFabric Phase 3 (before first listener), NeroNetFabric Phase 4 | C-09, R2 |
| 29 | docs/SECURITY_ARCHITECTURE.md | §4 NFS row: trusted-zone rule until krb5/NFS-over-TLS; network gate before first listener | C-11, R2 |
| 30 | same | New §11 "Certificate and secret lifecycle" | R11d |
| 31 | docs/STORAGE_ENGINE_DESIGN.md | §3: inode-hash sharding removed; one ordered log per dataset, single LSN; sharding may be revisited by ADR; rename stays one record; recovery text | C-18, R7 |
| 32 | docs/METADATA_ENGINE_DESIGN.md | Writer comment: single writer per dataset keyspace; catalog keys via separate control-plane transaction path | C-17, R8 |
| 33 | same | PostgreSQL engine Phase 6 | C-12, R5 |
| 34 | docs/COMPETITOR_FEATURE_MATRIX.md | Legend `Y[n]` reworded; two "production" phrases replaced ("mature") | L-01, R10 |
| 35 | docs/RUST_TECHNOLOGY_EVALUATION.md | RustFS status: removed "Treat as Production-ready", label Experimental | L-02, R10 |
| 36 | docs/PRODUCT_VISION.md | "production-grade" -> "mature"; differentiators in future tense under "Planned differentiators ... none implemented" | L-03, L-07, U-16, R10 |
| 37 | same | C5 wording: FFI boundary must run out-of-process | C-14 |
| 38 | same | New "Ecosystem integration points" (NeroCloud, NeroDB, NeroBrain; run without them; proposals UNVERIFIED) | R11f |
| 39 | docs/DEPLOYMENT_ARCHITECTURE.md | Blocking pool default wording; "production" wording replaced (4 places); D8 "ARM64 support claim" | C-20, L-04, L-05, R10 |
| 40 | same | Compose: S3/WebDAV (9443) and management (8443) split; port table S3/WebDAV 9443; SMB and NFS rows reflect staging and 2.1 opt-in | C-16, R1, R4 |
| 41 | docs/GLOSSARY.md | Durability classes list has four; added three vocabulary rows (feature status, upstream classification, document status) | C-06, L-08 |
| 42 | AGENTS.md | `known-diffs.jsonl`; paragraph naming the three label sets | C-26, L-08 |
| 43 | SECURITY.md | Contact channel tracked as B-OWN-18 | C-27, R-03 |
| 44 | README.md | Link to docs/MANAGEMENT_PLANE.md | R11b |
| 45 | docs/MANAGEMENT_PLANE.md | New (Proposed): CLI, REST/OpenAPI, TOML dry-run/diff/apply, IaC, CSI/Operator, dashboard | R11b |
| 46 | THIRD_PARTY_NOTICES.md | New: empty table, "No third-party code copied yet" | R11e, R-01 |

## Not applied or partly applied

- U-01..U-22 (unevidenced claims) were not in rulings R1-R11; not edited. Only U-16 was addressed through R10.
- L-09 applied only to PROJECT_STATUS (document status vs feature status wording); ADR headers already use "Proposed" as document status.
- R-08 (D8..D11 have no PRODUCT_VISION C8 row) not in the rulings; not applied.
- ARCH §4.2 "no startup reconcile" claim (U-17) left unmarked.
- Reuse-category values for THIRD_PARTY_NOTICES.md are not defined in LICENSE_COMPLIANCE.md; the column is empty by design.
