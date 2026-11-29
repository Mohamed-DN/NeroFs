# T6 — Write docs/DITTOFS_FEATURE_INVENTORY.md (synthesis, judgment)

Read COMMON.md in this folder first. Output: <root>\docs\DITTOFS_FEATURE_INVENTORY.md

Inputs (read fully):
- <root>\research\raw\T1-dittofs-source-inventory.md (code-level inventory of v0.37.0)
- <root>\research\raw\T2-dittofs-history.md (all 73 releases, removed features)
- <root>\docs\PRODUCT_VISION.md (section "Engineering challenges", especially C1, C4, C6)
You may spot-check facts in the DittoFS source (read-only) when T1 and T2 disagree; record which one you checked.

Document structure:
1. Header: status "Researching", reference = DittoFS v0.37.0, commit 2ba702e30678d4fb3659780708c1c17ea8af78b9
   (main HEAD, tag commit "chore(release): v0.37.0", 2026-11-27), license MIT. State the evidence rules.
2. Summary: what DittoFS is, counts (files, lines, tests), the 10 most important findings for NeroFS.
3. One table per area, in this order: Protocols (one row per protocol version and per notable sub-feature:
   NLM, NSM, portmap/rpcbind, RPCSEC_GSS, NFS-over-TLS, SMB signing, SMB encryption, leases, oplocks,
   durable handles, CHANGE_NOTIFY, srvsvc, server-side copy, multichannel, etc.), VFS and core abstractions,
   Metadata storage, Data/block storage backends, Caching and journal, Authentication, Authorization and
   identity mapping, Share management, CLI (every command), Management API (every route group),
   Admin UI, Deployment, Kubernetes, Observability, Security mechanisms, Testing infrastructure.
   Columns: Feature | Status (Production-ready / Experimental / Planned / Abandoned-Removed / Unsupported / Unknown) |
   Evidence (source path, test path, or release tag) | Since / removed in | NeroFS strategy | NeroFS phase.
   Status rules: DittoFS's own README says the project is experimental and pre-1.0, so NOTHING in DittoFS is
   "Production-ready"; use "Experimental" for code+tests present, "Unknown" when only code without tests,
   and keep T1/T2's UNVERIFIED notes.
4. NeroFS strategy vocabulary (use exactly): "Reimplement (parity)" | "Reimplement (improved: <how>)" |
   "Reuse crate <name>" | "Delegate to backend" | "Restore (removed upstream)" | "Drop (safety)" |
   "Drop (no value)" | "Defer". NeroFS phases: 1 Foundation, 2 Filesystem core, 3 Protocols,
   4 NeroNet+management, 5 Parity, 6 Enterprise, 7 Production.
   Guidance: protocol work starts Phase 3 (NFSv3 first, then SMB 3.1.1, then NFSv4.x); storage/metadata/journal
   Phase 2; CLI/API Phase 4; K8s operator Phase 6.
5. "Removed upstream — rulings": every item from T2 §2 with a ruling: Restore / Drop (safety) / Drop (no value),
   and one-line reason. Behaviors removed because they were insecure (anonymous fallback, admin-as-root over SMB,
   silent ACE drop, share removal leaving data) are "Drop (safety)". Storage backends removed for scope
   (PostgreSQL, SQLite metadata stores) are candidates for "Restore" behind the NeroFS metadata trait.
6. "Not in DittoFS, required by NeroFS": S3 server, WebDAV, SFTP, OIDC/SAML, web admin UI (DittoFS UI is
   proprietary PRO per README), audit log (if absent), HA metadata, etc. — one line each with evidence of absence.
7. "Contradictions and open checks" (e.g. SMB max dialect conflict across files) with file paths.

No marketing wording. Cite evidence in every row. Do not spawn subagents. Reply in at most 10 lines.
