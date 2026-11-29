# T14 - Round-2 ideas (R2-01 .. R2-12)

Status: DONE. Date: 2026-11-29. Author: T14 backlog worker. For verification by the next worker.

## 0. Method and honesty rules

- Judgment work, not evidence work. Nothing below is verified externally. "Prior art to check" entries
  are names to look up, not claims about what those products do (all UNVERIFIED).
- **[SPECULATION]** = feasibility or value unproven. **[FIRM]** = follows directly from a documented
  design element or documented finding.
- Effort scale as in T8: S (<1 engineer-month), M (1-3), L (3-9), XL (>9). Phases follow `docs/ROADMAP.md`
  (1 Foundation, 2 Filesystem core, 3 Protocols, 4 NeroNet+management, 5 Parity+S3/WebDAV/SFTP,
  6 Enterprise, 7 Production).
- Inputs: T8, T9, `docs/BACKLOG.md`, `docs/ROADMAP.md`, `docs/ARCHITECTURE.md`,
  `docs/PROJECT_STATUS.md` (risks R1-R8), `docs/COMPETITOR_FEATURE_MATRIX.md` §7.
- Constraints respected (AGENTS.md): no custom cryptography, no weakening of durability, no mocks on
  production paths, license-clean reuse only.

## 1. Coverage map

| Target | Where addressed |
|---|---|
| (a) T9 redesign findings: I-12, I-13, I-18, I-20, I-25 | R2-01, R2-02, R2-03, R2-04, R2-05 |
| (b) Matrix §7 gaps not covered by T8 | Gap 2 (AD and OIDC together): R2-07. Gap 3 (cross-protocol ACL fidelity, T8 only touches it through I-17): R2-06. Gap 10 (tiered semantics visible to SMB/NFS clients): R2-08. Gaps 1, 4 are the product itself; 5 = I-13/I-14; 6 = I-06/I-10; 7 = I-24; 8 = I-02/I-03; 9 = I-20 |
| (c) Risks R1-R8 | R1: R2-09. R2: R2-10 (with R2-06). R3: covered by T8 I-05/I-35 plus R2-10. R4: R2-05, R2-06, R2-10. R5: R2-12. R6: no new idea (existing `cargo deny` and clean-room rules suffice, UNVERIFIED sufficiency). R7: R2-11. R8: no new idea; see §3 concern 3 |

---

## 2. Ideas

### R2-01 Erase-scope ledger: enumerated residual copies and a post-erase scanner
- **Targets:** T9 redesign of I-12; risk R6/R4 indirectly. [FIRM on the need: fscrypt docs (per T9) say residual plaintext remains in caches and userspace copies.]
- **Problem:** I-12 promises crypto-erase, but plaintext and ciphertext live in many places: page cache, journal segments, metadata engine files, local chunk tier, remote objects, snapshots, search index shards (I-32), backups, process memory, core dumps, swap. An unscoped "erased" claim would be false for some of them.
- **How:** A versioned document (the ledger) lists every location where file content, names or keys can persist, and for each one: erased by key destruction (yes/no), erased by overwrite or TTL (yes/no), residual risk. A test tool (`nerofs erase verify <domain>`) runs after an erase in CI: scans the local tier, journal, metadata files, remote bucket and a restored snapshot for known plaintext markers, and checks that the wrapped DEK is gone. The admin UI and API return the ledger row set as the erase receipt. Memory and swap rows are handled by documented host settings (locked memory, no swap, no core dumps), not by claims.
- **Phase:** 1 (ledger skeleton and format fields, with S-07), 2 (verify tool), 6 (receipt in admin UI). **Effort:** M. **Risk:** the ledger can go stale when a new tier is added (needs a CI check that every `DataPlane` implementation has a ledger entry); marker scanning cannot prove absence of derived data (e.g. lengths, names in the journal).
- **Dependencies:** S-07 (erase-domain format ADR), key hierarchy in `SECURITY_ARCHITECTURE.md` §5, I-01 root semantics.
- **Measure:** after erase of a seeded domain, 0 plaintext markers found in all scanned locations; every storage component has a ledger row (CI check); wrapped DEK unrecoverable in a restore-from-backup test.
- **Prior art to check:** Linux fscrypt documentation (key removal limits), ZFS native encryption key unload, NetApp secure purge, AWS KMS key deletion semantics, NIST SP 800-88 (media sanitization), GDPR erasure guidance on backups.

### R2-02 Ransomware detection in shadow mode with an evidence-first action ladder
- **Targets:** T9 redesign of I-13 (alert-first, false positives).
- **Problem:** T9 reports that entropy-based detection (CryptoDrop research) cannot tell who changed data and mis-fires on legitimate compression or encryption. An automatic lockout can itself cause an outage.
- **How:** Detection runs first in **shadow mode**: it scores and logs would-be actions without taking any. The shadow log is kept per share and shown as "would have triggered N times, M confirmed by admin as false". Actions are enabled per share only after an admin accepts the shadow report. The default ladder is: alert, then protective snapshot with a lock hold (I-14); throttle and read-only session are opt-in; session or device revocation is never automatic by default. Each trigger writes an evidence bundle (principal, device, zone, ops per minute, extension changes, entropy samples as numbers only, no content). Per-file-type entropy baselines are learned locally (speculation on usefulness).
- **Phase:** 6 (as in ROADMAP). Hooks in audit and change feed from Phase 4. **Effort:** M. **Risk:** shadow mode delays protection; baselines can be gamed by slow encryption [SPECULATION]; evidence bundles contain behavioral data about users (B-OWN-17).
- **Dependencies:** I-14 snapshot hold, I-18 change feed (R2-03), I-22 throttling hook, audit schema.
- **Measure:** false-positive rate in shadow mode on a corpus of normal workloads (compiles, backups, media imports, archive creation); files modified before the first alert in a set of public ransomware-emulation scripts; zero automatic outages caused by default settings.
- **Prior art to check:** NetApp ONTAP Autonomous Ransomware Protection (learning mode), CryptoDrop paper, Windows FSRM file screening, Synology/QNAP ransomware features, Elastic/Wazuh canary rules.

### R2-03 Change-feed consumer contract: bounded lag, consumer classes, resync on overflow
- **Targets:** T9 redesign of I-18 (Debezium-style unconsumed slot growth).
- **Problem:** A durable per-consumer cursor on the journal pins journal segments. One stalled consumer (a dead webhook, an offline agent) can fill the disk or block truncation.
- **How:** Every consumer registers with a **class**: `must-not-lose` (audit, replication: the journal is retained and a hard alarm fires, plus a documented size cap that puts the dataset into a degraded state instead of silently dropping), `resumable` (SMB change notify, S3 events, agent hydration: retention bounded by size and age; beyond it the cursor is invalidated and the consumer receives a `RESYNC` token meaning "re-list from a snapshot, then continue"), and `best-effort` (UI, anomaly detector: in-memory ring, no retention). A global retention budget is a config value shown in metrics (`consumer_lag_bytes`, `consumer_state`). The journal record fields for the feed (principal, protocol of origin, parent id, path-at-time) are fixed in M1 (B-M1-12).
- **Phase:** 1 (record fields), 2 (contract and budget), 3-5 (consumers). **Effort:** M. **Risk:** `RESYNC` semantics differ per protocol (SMB clients tolerate a full re-enumeration; S3 event consumers may see duplicates); the disk-cap behavior for `must-not-lose` consumers needs an explicit owner decision [SPECULATION: degrade vs block writes].
- **Dependencies:** B-M1-12 journal format, I-01 snapshot as resync base, audit design.
- **Measure:** disk use stays below the budget when a consumer stalls for N hours in a simulation (S-05); `RESYNC` delivered in 100% of invalidated-cursor cases; zero silent event loss for `must-not-lose` consumers across crash tests.
- **Prior art to check:** Debezium/PostgreSQL replication slots (`max_slot_wal_keep_size`), Kafka retention and consumer offsets, Linux fanotify overflow event (`FAN_Q_OVERFLOW`), inotify `IN_Q_OVERFLOW`, WebDAV sync-collection invalid-token handling (RFC 6578).

### R2-04 Copy-count accounting: a zero-copy claim gate per protocol and transport
- **Targets:** T9 redesign of I-20 (ksmbd limits over RDMA); matrix §7 gap 9.
- **Problem:** "Zero-copy" claims are easy to make and hard to check. SMB signing/encryption and userspace TLS must read the bytes, so only some paths qualify.
- **How:** A capability table lists, per protocol and transport (plain TCP, kTLS, userspace TLS, SMB signed, SMB encrypted, RDMA), whether payload may avoid a copy and why. The data path counts bytes copied versus bytes served (`payload_copy_bytes_total`, `payload_served_bytes_total`) as metrics. A CI benchmark asserts a ratio floor on the paths marked zero-copy-eligible and fails when a change regresses it. No documentation or marketing text may say "zero-copy" for a path unless the table marks it and the gate passes.
- **Phase:** 2 (buffer model, metrics), 5-7 (kTLS, io_uring buffers, RDMA only if measured). **Effort:** S-M. **Risk:** counting adds hot-path cost (use sampled counters); kernel behavior differs by version [SPECULATION].
- **Dependencies:** `IoBackend` and codec buffer design (borrow from request buffer), `BENCHMARK_STRATEGY.md`, S-04 (does the SMB crate borrow?).
- **Measure:** copy ratio per eligible path versus ineligible paths on the same hardware; CPU cycles per byte with and without the zero-copy path.
- **Prior art to check:** Linux `MSG_ZEROCOPY` and `splice` documentation, kTLS, ksmbd SMB Direct feature table, Seastar network stack, Chimera NAS talk material, `bytes::Bytes` ownership model.

### R2-05 Canonical snapshot naming spec with per-client conformance fixtures
- **Targets:** T9 redesign of I-25 (Samba shadow_copy2 mismatch threads); matrix §7 gap 10; risk R4.
- **Problem:** T9 found that previous-versions failures in practice come from naming, prefix and enumeration mismatches, not from storage.
- **How:** Write one spec: snapshot id, timestamp form (UTC, second resolution, the `@GMT-YYYY.MM.DD-HH.MM.SS` token for SMB), uniqueness when two snapshots share a second, ordering, and per-protocol mapping (SMB token and FSCTL enumeration, NFS hidden directory name, S3 version id, WebDAV path, SFTP directory). Generate fixtures from the spec: a client-side test (Windows Explorer scripted check, `smbclient`, Linux NFS mount, an S3 client) that creates N snapshots with adversarial times (same second, DST change, leap day, year 2038 boundary) and asserts identical listings and byte-identical content through every protocol. A mismatch fails CI.
- **Phase:** 2 (spec, with S-08), 3 and 5 (fixtures as each protocol lands). **Effort:** M. **Risk:** Windows client automation is fragile; timestamp precision limits differ per protocol [FIRM that differences exist, SPECULATION on the worst ones].
- **Dependencies:** S-08, snapshot catalog design, protocol edges.
- **Measure:** number of adversarial cases passing on each protocol; zero listing differences between protocols for the same catalog.
- **Prior art to check:** Samba `vfs_shadow_copy2` man page and bug threads, ZFS `.zfs/snapshot` conventions, MS-SMB2 FSCTL_SRV_ENUMERATE_SNAPSHOTS, S3 versioning semantics, NetApp `.snapshot`.

### R2-06 ACL translation matrix with lossless round-trip properties and a refuse-don't-drop rule
- **Targets:** Matrix §7 gap 3; risk R4 (silent inconsistencies), R2; DittoFS lesson (silent ACE dropping, inventory §5 #16).
- **Problem:** NFSv4 ACL, Windows security descriptor and POSIX mode/ACL are not isomorphic. Mapping errors silently widen or narrow access. T8 treats this only through the profile linter (I-17).
- **How:** Define the canonical internal ACL form (`ARCHITECTURE.md` §4.4 names NFSv4 ACL as canonical for `mixed`). Document a total translation table for each direction, with every non-representable ACE class listed (inherit-only flags, object ACEs, SACLs, DENY ordering, owner@/group@/everyone@ vs SIDs). Property tests generate random ACLs in each representation, translate, translate back, and assert either exact round-trip or an explicit refusal with the protocol error code; a result that changes effective access is a test failure. An access-equivalence checker evaluates effective rights for sample principals before and after translation.
- **Phase:** 2 (canonical form, tests), 3 (SMB and NFS edges). **Effort:** M-L. **Risk:** effective-rights equivalence needs the same evaluation order that Windows uses (verify against WPTS/MS-DTYP); group expansion may differ per protocol; possible need to restrict what `mixed` allows [FIRM that risk exists, SPECULATION on the size].
- **Dependencies:** ADR-0006, VFS ACL evaluation, WPTS/MS-DTYP reference, I-10 (explain trace shows translation steps).
- **Measure:** round-trip pass rate over N random ACLs per direction (target 100% exact-or-refuse); zero cases where effective access differs without a refusal; each refusal documented in `PROTOCOL_COMPATIBILITY.md`.
- **Prior art to check:** MS-DTYP security descriptor evaluation, RFC 8881 §6 (NFSv4 ACL) and the POSIX-draft mapping notes, Samba `vfs_nfs4acl_xattr`/`acl_xattr`, Linux `nfs4-acl-tools`, Isilon/OneFS permission model, ksmbd ACL limits (matrix).

### R2-07 One principal model linking AD SID, POSIX id, OIDC subject and S3 key identity
- **Targets:** Matrix §7 gap 2 (AD and OIDC in one product); inventory §6 (OIDC/SAML absent upstream).
- **Problem:** Each protocol identifies users differently: SMB by SID, NFS by uid/gid or Kerberos principal, S3 by access key, web/agent by OIDC subject. Without a canonical `Principal` plus explicit links, the same person can get two identities with different rights, and revocation (I-16) misses one.
- **How:** A `Principal` record holds a stable internal id and a set of **identity links** (SID, uid/gid, Kerberos principal, OIDC issuer+subject, S3 access key id), each with its source, validity and who created it. Links are created by deterministic rules (DittoFS-compatible SID/RID formula, inventory §3.7) or by an audited admin action; a conflict (two principals claiming one SID) is refused and logged. Group membership is resolved once per session and cached under the revocation epoch. OIDC login produces an agent/web session and may be linked to an AD account through a verified claim (e.g. `upn`); no automatic linking by display name.
- **Phase:** 3 (SID/uid links), 4 (API tokens, agent), 6 (OIDC/SAML). **Effort:** M. **Risk:** claim-based linking can be abused if the OIDC provider is weaker than AD; group mapping from nested AD groups is a known edge case [SPECULATION on size].
- **Dependencies:** policy engine input shape, I-16 revocation bus, idmap design.
- **Measure:** the same human maps to one principal across SMB, NFS, S3, web in an integration test; link-conflict test refuses 100%; revoking the principal ends sessions on every protocol within the I-16 bound.
- **Prior art to check:** Samba idmap backends (`rid`, `ad`), SSSD, Keycloak/Authentik user federation, MinIO/RustFS OIDC role mapping, Windows Kerberos PAC SID handling, SPIFFE ids.

### R2-08 Cold-tier recall semantics visible to SMB and NFS clients
- **Targets:** Matrix §7 gap 10 (tiered file semantics onto S3); inventory §3.4 remote tier; risk R4.
- **Problem:** When a file's chunks are only in the remote tier, a read may take seconds or fail. Clients see a hang or a timeout and may retry in ways that amplify load. Cloud file gateways expose "offline" state to the client, but no open server in the matrix is shown to do it for SMB and NFS together.
- **How:** The state manager and VFS mark a file `remote-only` / `recalling` / `local`. SMB: report the offline / recall-on-data-access file attributes so Explorer shows the state, and answer long recalls with interim responses (async STATUS_PENDING) up to a configured limit. NFS: return `NFS3ERR_JUKEBOX` / `NFS4ERR_DELAY` for recalls that exceed the limit, so clients retry with backoff. S3 edge: a restore-style status. A recall is a scheduled job in the QoS "background-recall" class, deduplicated per chunk, with a concurrency cap and a metric of queued recalls. Admin can pin paths as always-local.
- **Phase:** 5 (with remote backends), design hooks in Phase 2 (file state in metadata). **Effort:** M. **Risk:** client behavior on offline attributes varies by Windows/macOS version [UNVERIFIED]; NFS clients may treat JUKEBOX differently; interplay with backup tools that scan every file (recall storms).
- **Dependencies:** remote tier, I-22 QoS classes, metadata state field, protocol edges.
- **Measure:** recall-storm test (backup tool walking 100k cold files) keeps foreground p99 within budget; clients retry correctly on Windows, Linux, macOS test matrix; no data served before verification (BLAKE3 at fill).
- **Prior art to check:** AWS Storage Gateway / FSx File Gateway behavior, Windows `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` and Cloud Files API, NFS `NFS3ERR_JUKEBOX` use in HSM systems (e.g. DMF/StorNext), Lustre HSM, OneDrive Files On-Demand.

### R2-09 Isolated GSS acceptor with a captured-exchange corpus and fuzzed IPC
- **Targets:** Risk R1 (no mature Rust acceptor), THREAT_MODEL TM-SC-04.
- **Problem:** Both options in `ARCHITECTURE.md` §4.8 have a weak point: Rust Kerberos/SPNEGO crates are young; system GSSAPI is C running with server privilege. The spike (S-03) decides the implementation, but the interface and the test assets should not depend on that decision.
- **How:** Define the `nerofs-gss` boundary now as a narrow request/response protocol (accept-context token in, token or established-context out, session key handling, MIC and wrap/unwrap for krb5i/krb5p) over a local socket, so the in-process Rust acceptor and the out-of-process FFI helper implement the same IPC. Collect a **captured-exchange corpus** (SPNEGO/Kerberos for SMB and RPCSEC_GSS for NFS, from AD and FreeIPA lab runs, with keys from test realms only) used for replay tests and as fuzz seeds. Helper runs with seccomp or an equivalent sandbox and no network except KDC (config), and the server treats helper crash as authentication failure, never as success.
- **Phase:** 1 (interface), 3 (acceptor and corpus). **Effort:** M-L. **Risk:** session keys cross the IPC boundary (kept in the helper where possible, only MIC/wrap operations exposed); corpus needs a lab AD (B-OWN-04); DittoFS's pcap corpus (`test/pcap-corpus/kerberos`) is behavioral reference only, not copied.
- **Dependencies:** S-03, lab authorization, `SECURITY_ARCHITECTURE.md` unsafe inventory.
- **Measure:** both implementations pass the same corpus; helper survives 24 h of IPC fuzzing; kill-the-helper test yields zero accepted contexts after the kill.
- **Prior art to check:** Samba `gensec`/winbind process split, `gssproxy` (privilege separation for GSSAPI), `sspi-rs`, `libgssapi` crate, Heimdal/MIT acceptor APIs, DittoFS Kerberos tests (behavior only).

### R2-10 Cross-protocol lock/lease state machine model checked before implementation
- **Targets:** Risks R2 (NeroFS owns NFSv4 state and SMB leases/durable handles), R3, R4.
- **Problem:** Lease breaks, delegations, share modes and grace periods interact across SMB, NLM and NFSv4. These races are hard to find by testing alone, and the state manager is the heart of C1.
- **How:** Before implementing the state manager (Phase 2), write an executable model of its states and transitions (a model-checker spec in TLA+ or Quint, or a Rust model with `stateright`/`shuttle`) covering: lease request/break/ack/timeout, share mode conflicts, byte-range locks with SMB vs POSIX semantics, NFSv4 delegation recall, reclaim during grace, session revocation (I-16). Invariants: no two conflicting grants, no grant without recall completing, no lock survives its owner session. Model traces are exported as test cases that the real implementation replays (and in S-05's simulator).
- **Phase:** 2 (model before code), 3 (replay tests per protocol). **Effort:** M. **Risk:** model/implementation drift (mitigate by trace replay); learning cost of the tool; model checking may not scale to all combinations [SPECULATION].
- **Dependencies:** S-05, state manager interface, DittoFS lock conformance cases as inputs, I-16.
- **Measure:** number of invariants checked and distinct states explored; defects found in the model before code; 100% of model-derived traces pass on the implementation.
- **Prior art to check:** TLA+ at AWS and other storage projects, FoundationDB and TigerBeetle simulators, `stateright`, Quint, MS-SMB2 lease state tables, RFC 8881 delegation rules, smbtorture lease tests.

### R2-11 Upstream-canary CI and wrapper-trait budget for pre-1.0 dependencies
- **Targets:** Risk R7 (pre-1.0 dependency churn: s3s, russh, opendal, openraft, smb-*).
- **Problem:** "Pin, upgrade monthly, wrapper traits" is a policy with no test; breakage is discovered only at upgrade time, and a dependency can be abandoned silently.
- **How:** A scheduled CI job builds and runs the contract tests against the **latest** release (and optionally the git head) of each pre-1.0 dependency in a throwaway branch, and records pass/fail and the diff in public API. Each such dependency sits behind one wrapper trait in one crate (enforced by the crate-graph check, B-M1-04), and a table in the repo tracks: version pinned, last upstream release, open security advisories (`cargo audit`), license at that version (`cargo deny`), swap cost estimate. A threshold (e.g. no upstream release for N months with open advisories) opens a "replace or fork" decision item.
- **Phase:** 1 (job and table skeleton), continuous. **Effort:** S. **Risk:** CI cost; wrapper traits can leak the dependency's types if designed carelessly; fork decisions still need license care.
- **Dependencies:** B-M1-02/03/04, `cargo deny` config.
- **Measure:** time between upstream breaking release and NeroFS knowing about it (target: next scheduled run); number of dependency types leaked outside their wrapper crate (target 0).
- **Prior art to check:** Renovate/Dependabot grouping, `cargo-semver-checks`, `cargo vet`, Rust "crater" runs, Debian/Fedora packaging policies for pre-1.0 crates.

### R2-12 Feature-admission gate: every backlog item declares phase, format impact and capacity cost
- **Targets:** Risk R5 (scope explosion: catalogue much larger than team capacity); T8 §12 concern 2.
- **Problem:** The backlog already holds 36 ideas, 17 of them format-impacting, plus all DittoFS parity items. Without a rule, ideas leak into early phases.
- **How:** A short template each backlog item must fill before it can be scheduled: phase, FORMAT-IMPACT yes/no and which format, owner-approved ADR link, test and conformance cases, measure, rollback path, and a capacity estimate in the same units as the phase plan. A check script (CI) fails when code under a crate refers to an idea id that is not admitted for the current milestone, or when a FORMAT-IMPACT idea has no format-version stamp. Admission reviews happen at phase boundaries; at M1 exit, velocity from B-M1 items (measured, not guessed) replaces the S/M/L guesses in `BACKLOG.md`.
- **Phase:** 1 (template, check), continuous. **Effort:** S. **Risk:** process overhead can slow a small team; the gate is only as good as honest estimates [SPECULATION on how much it will help].
- **Dependencies:** `BACKLOG.md`, B-OWN-16 (accepted FORMAT-IMPACT list), CI.
- **Measure:** share of merged changes tied to an admitted item; estimate error (planned vs actual size) per phase; count of items re-scoped at phase gates.
- **Prior art to check:** Rust RFC process and feature gates, Kubernetes KEP process and enhancement tracking, Ceph/ZFS feature-flag discipline, Shape Up appetite/betting.

---

## 3. Concerns for the verification worker

1. Prior-art checks matter most for R2-02 (ONTAP learning mode details), R2-08 (what gateways expose to SMB/NFS clients; Windows offline-attribute behavior), and R2-07 (idmap behavior in Samba/SSSD).
2. R2-03 and R2-05 each need an owner decision (degrade vs block writes for `must-not-lose` consumers; timestamp precision and snapshot naming), recorded as ADRs.
3. **Risk R8** (mobile materialized files cannot be guaranteed inaccessible when off-network) has no new idea here: the honest position is already documented in `PROJECT_STATUS.md` (no new access, encrypted bounded cache, remote eviction). The open question is the owner's tolerance for the residual risk, which is B-OWN input, not a research gap.
4. **R6** (license contamination) has no new idea; the existing controls (`cargo deny`, clean-room rule, notices) were not tested here, so their sufficiency is UNVERIFIED.
5. R2-09 and R2-10 add Phase 1-2 work that is not in `ROADMAP.md`; admit them through R2-12 or the owner.
6. R2-01, R2-02, R2-07 handle personal data or behavioral profiles; B-OWN-17 (privacy stance) should precede their design.
