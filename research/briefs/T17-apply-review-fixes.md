# T17 — Apply the consistency-review fixes (editing worker)

Read COMMON.md in this folder first. Input: <root>\research\raw\T15-review.md (read fully: §1 contradictions C-01…C-27,
§2 unevidenced claims, §3 status-label issues, §4 broken refs, §5 spec gaps, §6 top 10).
You EDIT documents under <root>\docs\, <root>\AGENTS.md, <root>\SECURITY.md. Keep edits minimal and precise; never
delete evidence or UNVERIFIED marks. Use the Edit tool (read each file before editing). Write a change log to
<root>\research\raw\T17-changelog.md listing every edit (file, what changed, which review item).

## Controller rulings (binding — apply exactly)

R1 (C-01, C-02) SMB dialects: default minimum **3.0.2**; **2.1 opt-in per share with a warning**; **2.0.2 and SMB1 never**.
   Update THREAT_MODEL, PROTOCOL_COMPATIBILITY, PROJECT_STATUS D8, BACKLOG.
R2 (C-09, C-11) Network gate + StaticFabric + deny-by-default listener zone binding move to **Phase 3, before the first
   protocol listener**; NeroNetFabric stays Phase 4. Until krb5 or NFS-over-TLS exists, NFS listeners are allowed only in
   zones the admin marks trusted. Update ROADMAP, NERONET_INTEGRATION, SECURITY_ARCHITECTURE §4.
R3 (C-07, C-08, C-21) ADR-0005 "Phase: 1 (M1); replicated-durable Phase 6"; remove its network sentence and create
   **ADR-0008 "Network zones: deny by default, no public listeners"** (Proposed, source spec §7, SA §1) using the template;
   ARCHITECTURE header: "ADR-0001 is accepted; ADR-0002…0008 are proposed and bind nobody until the owner accepts them";
   ARCHITECTURE §2 cites ADR-0008.
R4 (C-10) SMB staging: Phase 3 = SMB 3.1.1 with signing, encryption, oplocks, lease V1/V2, local + LDAP auth;
   **durable handles, directory leases, CHANGE_NOTIFY, multichannel in Phase 5**. LDAP Phase 3. Make ROADMAP, BACKLOG,
   PROTOCOL_COMPATIBILITY agree. Add NFSv4.0 and NFSv4.2 explicitly to ROADMAP (v4.1 Phase 3, v4.0 and v4.2 Phase 5).
R5 (C-12) PostgreSQL and SQLite metadata engines: **Phase 6** everywhere.
R6 (C-13) `mixed` profile: S3 writes allowed; keys not representable as file names are refused on write.
R7 (C-18) Journal: **one ordered log per dataset with a single LSN sequence**; parallelism comes from group commit and
   multiple datasets, not from sharding the log. Remove inode-hash sharding from STORAGE_ENGINE_DESIGN §3 (replace with
   this rule and "sharding of the log may be revisited by ADR after benchmarks"). Cross-directory rename stays one record.
R8 (C-17) METADATA_ENGINE_DESIGN: single writer per dataset keyspace (journal applier); catalog keys written by the
   control plane through a separate transaction path.
R9 Apply C-03, C-04, C-05, C-06, C-14, C-15, C-16, C-19, C-20, C-22, C-23, C-24 (`nerofs-gss` lives inside
   `nerofs-security` until the GSS ADR, listed in ARCH §6), C-25 (ARCH: desktop agent vs mobile apps over HTTPS API),
   C-26, C-27 (add B-OWN-18 security contact) using the review's proposed fix text.
R10 Status labels (§3): fix every item; COMPETITOR_FEATURE_MATRIX legend: "`Y[n]` = supported per vendor source n
   (vendor claim, not verified by NeroFS)"; PRODUCT_VISION capabilities in future tense ("will"). No "production-ready"
   wording except in the definition of the label itself.
R11 Spec gaps (§5):
   a. Add to ARCHITECTURE a new §4.10 "Native vs delegated features" table covering every spec §10 item
      (native in NeroFS / delegated to backend / phase).
   b. Create docs/MANAGEMENT_PLANE.md (Proposed): CLI surface outline, REST/OpenAPI conventions (versioning, idempotency
      keys, audit of every admin op, RBAC roles from SECURITY_ARCHITECTURE), declarative TOML config with dry-run/diff/apply,
      IaC targets (Terraform provider, Ansible module — Planned), CSI driver and Operator (Phase 6), web dashboard scope.
      Link it from ARCHITECTURE and README.
   c. ROADMAP: give Phases 2–7 measurable exit criteria (3–6 bullets each, testable) and list dependencies per phase;
      add a mobile-apps line (iOS/Android, after Phase 4) referencing CROSS_PLATFORM_STRATEGY.
   d. SECURITY_ARCHITECTURE: add "Certificate and secret lifecycle" (internal CA or ACME for server certs, device cert
      enrolment, rotation, revocation via CRL/OCSP or short-lived certs, secret store options).
   e. Create <root>\THIRD_PARTY_NOTICES.md (empty table with columns: component, version, license, files, reuse category)
      and note "no third-party code copied yet".
   f. PRODUCT_VISION: add one line per ecosystem product (NeroCloud, NeroDB, NeroBrain) stating the planned integration
      point (API, events, metrics) and that NeroFS runs without them.

Do not change research/raw files except your changelog. Do not spawn subagents. Reply in at most 10 lines:
status, number of edits, anything you could not apply and why.
