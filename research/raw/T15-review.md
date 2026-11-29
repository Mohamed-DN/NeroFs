# T15 - Cross-document consistency review (read-only)

Date: 2026-11-29. Reviewer: T15 worker. Scope: every file in `docs/` (incl. `docs/adr/`, `docs/BACKLOG.md`, which exists now) plus `README.md`, `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`. No document was edited. Nothing was verified against external sources (COMMON rule: list, do not verify).

Authority order used (AGENTS.md): 1 MASTER_SPECIFICATION, 2 Accepted ADRs, 3 ARCHITECTURE and the design docs it links, 4 PROJECT_STATUS. Observation: only ADR-0001 is Accepted; ADR-0002..0007 are all "Proposed", so in practice rank 2 is empty beyond ADR-0001 and ARCHITECTURE decides (see C-21). BACKLOG.md and RULES.md are not ranked in AGENTS; treated as derived from ROADMAP/ARCHITECTURE.

Short names: ARCH = ARCHITECTURE.md, PC = PROTOCOL_COMPATIBILITY.md, TM = THREAT_MODEL.md, PS = PROJECT_STATUS.md, SA = SECURITY_ARCHITECTURE.md, SE = STORAGE_ENGINE_DESIGN.md, ME = METADATA_ENGINE_DESIGN.md, DEP = DEPLOYMENT_ARCHITECTURE.md, NN = NERONET_INTEGRATION.md, CP = CROSS_PLATFORM_STRATEGY.md, RTE = RUST_TECHNOLOGY_EVALUATION.md, INV = DITTOFS_FEATURE_INVENTORY.md, LC = LICENSE_COMPLIANCE.md.

---

## 1. Contradictions between documents

| # | Topic | Statement A | Statement B | Winner (authority) | Proposed fix text |
|---|---|---|---|---|---|
| C-01 | SMB minimum dialect (security default) | TM.md:138 (TM-AC-04): "Minimum dialect SMB 3.0.2 by default"; legacy 2.x clients "refused, not accommodated". | PC.md:48-49, 514, 539 and PS.md:52 (D8): `min_dialect = 2.1` default, 2.1 "Enabled by default: Yes". | No accepted authority; both rank 3, PS rank 4 only records a proposal. Owner decision. Recommend A: ARCH driver 2 (security) and PC.md:48 itself says dialects below 3.0 lack pre-auth integrity/encryption. | PC.md:49 "2.1 ... Enabled by default: No (opt-in per share, warning shown)"; PC.md:514 "SMB default `min_dialect`: 3.0.2 proposed; 2.1 and 2.0.2 opt-in per share"; PS.md:52 D8 "SMB default minimum dialect 3.0.2; 2.1 opt-in; 2.0.2 and SMB1 never". |
| C-02 | SMB 2.0.2 | PS.md:52 D8: "no 2.0.2". | PC.md:48: 2.0.2 "Planned (Phase 3)", opt-in; BACKLOG.md:118 lists "SMB 2.0.2/2.1 dialects" as Phase 3 parity. | PC (rank 3) over PS (rank 4), but D8 is the owner-facing statement. | Align all three to one sentence: "2.0.2: Unsupported by default; implemented only if the owner approves opt-in." Fix BACKLOG.md:118 accordingly. |
| C-03 | At-rest encryption of journal and metadata | TM.md:216 (TM-CX-03): journal/metadata encryption "delegated" to host, NeroFS encryption "Planned, not in v1"; TM.md:314 open question 3; TM.md:350-351 says it was "applied". | ARCH.md:224-230 (§4.9) and SA.md:58 and SE.md:64: per-dataset encryption covers journal, metadata and local tier. | ARCH (rank 3, later and explicit; TM's own resolution note agrees). | Rewrite TM-CX-03 mitigation: "Per-dataset encryption of journal, metadata files and local chunk tier (ARCH §4.9); LUKS/dm-crypt remains an additional layer." Delete open question 3 at TM.md:314. |
| C-04 | Stale reference to SECURITY.md | TM.md:343: "`SECURITY.md` to be created". | SECURITY.md exists. | Fact. | TM.md:343: "... disclosure process (TM-SC-07, `SECURITY.md`; contact channel still open)". |
| C-05 | S3 PUT durability class | ARCH.md:154: `remote-durable` row "Used by ... S3 PUT on object-profile shares" but same row says "Opt-in per share". | PS.md:55 (D11), PC.md:405, 531-533: S3 PUT default `local-durable`, `remote-durable` only via `commit_ack = remote`. | Intent is consistent; ARCH row is self-contradictory (rank 3). | ARCH.md:154: "Opt-in per share (`commit_ack = remote`), including S3 PUT/CompleteMultipartUpload; default for S3 PUT is `local-durable`". Then drop PC.md:531-533. |
| C-06 | Number of durability classes | GLOSSARY.md:18: 3 classes (`volatile`, `local-durable`, `remote-durable`). | ARCH.md:149-154, ADR-0005:10, PC.md:24-25: 4 classes (adds `replicated-durable`). | ARCH/ADR-0005. | GLOSSARY.md:18: "`volatile`, `local-durable`, `replicated-durable`, `remote-durable`". |
| C-07 | Phase of the journal / durability work | ADR-0005:4 "Phase: 2". | ROADMAP.md:38-39, 61 (M1 A4, A5) and BACKLOG.md:31-33, 42: journal, group commit, crash harness are Phase 1; ADR-0005:16 acceptance (>= 10 000 crash points) equals M1 A4. | ROADMAP + ADR acceptance text; the "Phase: 2" field is the outlier (ADR rank 2 formally, but Proposed). | ADR-0005:4 "Phase: 1 (implementation in M1); replicated-durable in Phase 6". |
| C-08 | ADR-0005 scope creep and mis-citation | ADR-0005:10 last sentence adds "public listeners disabled, every zone denied" to a journal ADR. | ARCH.md:46 cites "ADR-0005" as the source of "Public Internet listeners off by default"; no other ADR covers it; spec §7 is the real source. | ARCH (cite should be correct). | Move the sentence to a new ADR-0008 "Network zones: deny by default, no public listeners", or change ARCH.md:46 to cite spec §7 and SA.md §1. |
| C-09 | Phase of the network gate / StaticFabric | NN.md:46: `StaticFabric` "Phase 1". ARCH.md:274: network gate lives in `nerofs-security` (Phase 1-3 crate); ARCH.md:46-47: every connection classified before any protocol byte is parsed. | ROADMAP.md:83-84: "Network gate with `StaticFabric`" in Phase 4. M1 scope (ROADMAP.md:34-52) contains no gate. | ROADMAP is the plan, but Phase 4 is too late: Phase 3 opens NFS/SMB listeners without the zone classifier that ARCH and SA §1 require. | ROADMAP.md Phase 3: add "Network gate with `StaticFabric` and listener zone binding (deny by default)". ROADMAP.md Phase 4: "NeroNet adapter (`NeroNetFabric`) after interface docs". NN.md:46: "StaticFabric (config-only CIDR rules; Phase 3)". |
| C-10 | Phase of SMB leases, durable handles, LDAP | BACKLOG.md:140, 143: SMB leases V2, directory leases, oplocks, durable handles v1/v2, LDAP identity all Phase 5. | ROADMAP.md:79-80 and ADR-0007:10: SMB 3.1.1 and "authentication providers (local, LDAP)" in Phase 3; ROADMAP.md:75 leases as data structures in Phase 2; PC.md:49-50: leases V1 for 2.1, V2 for 3.0 are part of the Phase 3 dialect rows. | ROADMAP / ADR-0007 / PC (rank 3) over BACKLOG (derived). | Decide the staging explicitly. Suggested text for ROADMAP Phase 3: "SMB 3.1.1 with signing, encryption, oplocks and lease V1/V2; durable handles, directory leases and CHANGE_NOTIFY follow in Phase 5." Then correct BACKLOG.md:140 and PC.md so each says the same. |
| C-11 | NFS transport security for untrusted zones | SA.md:52: NFS needs krb5i/krb5p or NFS-over-TLS (RFC 9289) for untrusted zones; AUTH_SYS only in trusted zones. | BACKLOG.md:138: NFS-over-TLS is Phase 5; Kerberos waits for the GSS ADR in Phase 3 (ADR-0007:10-13). NFSv3 ships first (Phase 3). | SA (rank 3). BACKLOG shows a gap, not a contradiction of text. | SA.md:52 add: "Until krb5 (Phase 3, after GSS ADR) or NFS-over-TLS (Phase 5) exists, NFS listeners are enabled only in zones the admin marks trusted." |
| C-12 | PostgreSQL/SQLite metadata engine phase | ME.md:72: PostgreSQL "optional engine in Phase 5". | BACKLOG.md:152-153: PostgreSQL and SQLite Restore items are Phase 6. ROADMAP.md:90 Phase 5 says "Remaining inventory items marked Restore". ARCH.md:213 and ADR-0004:10 give no phase. | ROADMAP (rank 3) is silent on the split; INV phase column says Phase 6. | Pick Phase 6 everywhere: ME.md:72 "Phase 6"; ROADMAP.md:90 "(except PostgreSQL/SQLite engines, Phase 6)". |
| C-13 | `mixed` profile and S3 | ARCH.md:184 and PC.md:176-177: `mixed` writable via all protocols, read-only via none. | PC.md:536-538 (Disagreement 4): "S3 read-only on `posix`, `windows` and `mixed`". | ARCH + PC table (rank 3). The note is wrong or the table is. | PC.md:536-538: "On `mixed`, S3 writes are allowed; PC-5 (unrepresentable keys) becomes a refusal rule on write." (or change both tables to S3 read-only on `mixed` and update ARCH.md:184). Needs owner confirmation. |
| C-14 | Out-of-process GSSAPI helper | PRODUCT_VISION.md:79 (C5): "process-isolated if possible". | ARCH.md:220-224 (§4.8) and TM.md:361-362: FFI variant "must" run out-of-process. | ARCH. | PRODUCT_VISION.md:79: "... through a narrow FFI boundary that must run out-of-process (ARCH §4.8)". |
| C-15 | Disks in the first lab target | ARCH.md:289-290 (§7): one disk for the journal and one for data. | DEP.md:18, 62-65: separate disks for journal, metadata and data; catalog shares the metadata disk. | DEP is the detailed doc, ARCH §7 is a summary; ARCH wins formally. | ARCH.md §7: "dedicated virtual disks for journal, metadata and data (see DEPLOYMENT_ARCHITECTURE.md §2.1)". |
| C-16 | HTTPS listener ports | DEP.md:332-334: S3 and WebDAV on 443 or 8443; management REST on 8443, "management interface only". | DEP.md:209 (Compose): `"8443:8443"` for "S3/WebDAV/management HTTPS" on one port. DEP.md:333 says a shared listener is "not decided". | DEP internal. | DEP.md:209: split into separate mappings with a comment that S3/WebDAV and management must not share a listener until decided; assign distinct proposed ports in §9. |
| C-17 | Metadata engine writers | ME.md:28: "Single writer per dataset; the journal applier is the only caller." | ME.md:16-18 and ARCH.md:111: the control-plane catalog uses the same engine, written by the control plane. | ARCH.md:111 (lists control plane as second writer). | ME.md:28: "Single writer per dataset keyspace (the journal applier); catalog keys are written by the control plane through a separate transaction path." |
| C-18 | Journal sharding vs "one journal per dataset" | ARCH.md:140, ADR-0005:10: one WAL per dataset, one group-commit fsync. | SE.md:45, 34: records sharded by inode hash, "one fdatasync per shard"; SE.md:49: cross-directory rename is "one record (atomic)"; SE.md:39 truncation by min(checkpoint, drained) lsn. Not stated how a record touching two inode shards is ordered or made atomic across shard fsyncs. | Unresolved design gap, not a wording issue. | Add to SE §3: "A rename touching two shards is written to the shard of the lowest inode id with a cross-shard dependency list; recovery applies it only when all dependencies are durable" OR "one journal file per dataset; sharding only of fsync queues". Needs ADR text. |
| C-19 | Thread-per-core runtimes | ARCH.md:206: Glommio, Monoio, Compio "Linux-centric". | RTE.md:12, 43: compio is maintained and cross-platform, kept on the watch list. | RTE (evidence-backed). | ARCH.md:206: "Glommio and Monoio are Linux-centric and stale; Compio is cross-platform but young. None is adopted for v1." |
| C-20 | Default I/O backend wording | ARCH.md:201-205 and DEP.md:19: blocking pool is "the default". | ARCH.md:205 and ADR-0003:15: the default "is chosen by benchmark". | Same intent, loose wording. | "Blocking pool is the default until a follow-up ADR (after the Phase 1 benchmark) changes it." |
| C-21 | Status of ADRs | ARCH.md:3-4: "Decisions that are final are ADRs in `adr/`". AGENTS.md rank 2: "Accepted ADRs". | ADR-0002..0007 are all "Proposed" (only ADR-0001 Accepted); ARCH.md:4 and PS.md §4 call them proposals awaiting D1-D11. | AGENTS. | ARCH.md:3-4: "ADR-0001 is accepted; ADR-0002..0007 are proposed and bind nobody until the owner accepts them (PROJECT_STATUS §4)." |
| C-22 | When the license must be chosen | ARCH.md:299: blocking for "First public release". | PS.md:33, LC.md:57, BACKLOG.md:67, CONTRIBUTING.md:30-31: before the first public code commit / before accepting contributions. | PS/LC/CONTRIBUTING are stricter and correct (DCO/CLA depends on it); ARCH rank 3 wins formally. | ARCH.md:299: "First public code commit or first external contribution". |
| C-23 | DittoFS SMB capabilities stated as fact | PC.md:54-57: "DittoFS parity: 2.0.2-3.1.1 negotiated, ... durable handles V1/V2, ... CHANGE_NOTIFY" (from `docs/guide/smb.md`, i.e. documentation). | INV.md:51, 461-466: maximum dialect is contradictory in source, UNVERIFIED at runtime; INV.md:474 persistent handles Unknown. COMPETITOR_FEATURE_MATRIX.md:28 says README claim only. | INV (rank 3, evidence-first rule). | PC.md:54: "DittoFS README/guide claims 2.0.2-3.1.1 ...; maximum dialect is UNVERIFIED (INV §8.1)". |
| C-24 | `crate` list incomplete | ARCH.md:219 introduces `nerofs-gss`; PC.md:90 depends on it. | ARCH.md:267-281 (§6) crate tables do not list `nerofs-gss` (9 crates, plus "Later"). | ARCH. | Add `nerofs-gss` to the "Later" list at ARCH.md:279 (Phase 3) with its dependency rule, or state it lives inside `nerofs-security` until the GSS ADR. |
| C-25 | Mobile client assumption | CP.md:338-339: mobile clients use HTTPS APIs (REST/WebDAV), "Note for ARCHITECTURE §2/§3". | ARCH.md:30: `nerofs-agent` "desktop + mobile"; ARCH.md:281 lists `apps/nerofs-ios`, `apps/nerofs-android`. ARCH not updated. | CP's note is a proposal; ARCH wins until updated. | ARCH.md:30 split "nerofs-agent (desktop)" and "mobile apps (HTTPS API)", and add an edge from mobile to `nerofs-api`/WebDAV. |
| C-26 | Test path for known diffs | AGENTS.md:~"tests/parity/known-diffs". | TESTING_STRATEGY.md:54, PC.md:506: `tests/parity/known-diffs.jsonl`. | TESTING (more precise). | AGENTS.md: `tests/parity/known-diffs.jsonl`. |
| C-27 | Security-contact tracking | SECURITY.md:10-11: contact channel "Tracked in `docs/BACKLOG.md`". | BACKLOG.md has no B-OWN item or task for the security mailbox/PGP key (items B-OWN-01..17 reviewed). | SECURITY.md promise unmet. | Add `B-OWN-18 | Security contact channel (mailbox + key or forge private reporting) | First public release, SECURITY.md`. |

---

## 2. Claims stated as fact without evidence or UNVERIFIED mark

(Listed, not verified. "partly marked" = the document has a blanket caveat but the row is not marked.)

| # | Location | Claim | Gap |
|---|---|---|---|
| U-01 | ADR-0003.md:7; RTE.md:12 | tokio 1.54.1 (2026-10-21), glommio last release 2024-03, monoio 2024-08, tokio-uring 2024-05, compio 0.19, io-uring 0.7.16 | Source is "T3 (crates.io, 2026-11-29)" with no URL or raw-file path in the ADR; ADR must be self-contained. |
| U-02 | TM.md:138, 150 and other TM rows | MS-SMB2 sections (`§3.3.5.4`, `§3.2.5.2`), RFC 4120 §3.2.3, etc. | Only a blanket UNVERIFIED at TM.md:318-321; rows carry no mark. |
| U-03 | SA.md:52 | NFS-over-TLS = RFC 9289; krb5i/krb5p | No mark, no link (TM.md:320 lists RFC 9289 but marks section numbers unverified). |
| U-04 | SA.md:21, 51 | Argon2id; SMB AES-128/256-GCM; "guest disabled by default" | Design choices, but stated flatly; cite RTE crate evidence or mark Planned. |
| U-05 | SA.md:40 | "DittoFS added [access-based enumeration] for srvsvc in v0.37.0" | No release tag or file path. |
| U-06 | SE.md:64 vs RTE.md:14 | XChaCha20-Poly1305 as an AEAD option while RTE names `aws-lc-rs` as the single crypto provider | Availability of XChaCha20-Poly1305 in `aws-lc-rs` not shown. UNVERIFIED. |
| U-07 | SE.md:71 | "idea taken from OCI FSS per-file keys" | No source (spec §3 lists OCI; matrix may hold it, but no footnote cited). |
| U-08 | SE.md:82-86 | `FICLONE` on XFS/Btrfs; `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS` on Linux >= 5.6; `SEEK_HOLE` | Kernel facts stated without source; mark UNVERIFIED or cite man pages. |
| U-09 | ME.md:68-71 | redb "single writer; CoW write amplification"; SQLite "best crash-safety record"; RocksDB "proven for metadata at scale" | Opinions with no source; spike is meant to measure. Mark as hypotheses. |
| U-10 | ME.md:53 | xattr bound "256 KiB total per inode as DittoFS v0.34" | No file reference. |
| U-11 | LC.md:53 | open-core examples "SeaweedFS, JuiceFS, DittoFS PRO UI" | Commercial structure of each unsourced (INV.md:57 cites README for PRO UI only). |
| U-12 | LC.md:17, 25-26 | SeaweedFS/JuiceFS Apache-2.0; OpenZFS CDDL-1.0; Ceph LGPL mix | Some rows say "repo reports NOASSERTION"; others have no verification note. |
| U-13 | BENCHMARK_STRATEGY.md:40 | MinIO `warp` is AGPL | LC.md:23 marks MinIO license UNVERIFIED; BENCHMARK states it unmarked. |
| U-14 | BENCHMARK_STRATEGY.md:22 | DittoFS "ships its own harness (`bench/`, dfsbench)" | No path/tag. (INV.md:46 mentions `dfsbench`.) |
| U-15 | PRODUCT_VISION.md:19-20, 57-62 | "no single product ... production-grade ..."; C1-C6 factual premises (S3 has no atomic rename; OS caches keep copies; no mature Rust Kerberos acceptor) | Depends on COMPETITOR_FEATURE_MATRIX cells marked `†` (UNVERIFIED). State that dependency. |
| U-16 | PRODUCT_VISION.md:34-48 | Differentiators in present tense: "Integrity first. End-to-end checksums...", "Memory-safe core", "Operable from day one" | Nothing exists; should read "Planned". Also a status-label risk (section 3). |
| U-17 | ARCH.md:142-144, 156-157 | "group commit amortizes the cost" of strict durability; "no startup reconcile" | Performance/behavior claim before any measurement; ADR-0005:14 says write amplification "must be measured". Mark UNVERIFIED until A4/benchmark. |
| U-18 | PC.md:48-52 | Dialect feature deltas (2.1 leases V1/multi-credit; 3.0 AES-CCM, lease V2; "Windows 7/2008 R2 class") | Only the 3.0.2 delta is marked; others unmarked. |
| U-19 | TESTING_STRATEGY.md:26-27 | pynfs, Connectathon, smbtorture, WPTS (MIT "to verify") | WPTS marked; pynfs/Connectathon status and licenses not (LC.md:28 says "to verify per tool"). |
| U-20 | DEP.md:36-37, 344 | IANA ports, ARM64 | Marked UNVERIFIED (good). Listed only so the reviewer of record knows the blanket mark exists. |
| U-21 | ROADMAP.md:38; STORAGE_ENGINE_DESIGN.md:42-60 | CRC32C "hardware-accelerated", segment 64-256 MiB, chunk 1/4/16 MiB | Marked "(tune)" (good); CRC32C acceleration claim unsourced. |
| U-22 | BACKLOG.md:175-210 | T9 prior-art verdicts per idea | Marked "leads, not verified" at BACKLOG.md:8 (good); I-17 additionally "prior art not searched". |

---

## 3. Status-label violations

| # | Location | Problem | Fix |
|---|---|---|---|
| L-01 | COMPETITOR_FEATURE_MATRIX.md:13 | `Y[n]` "Maps to Production-ready unless the source or the product itself says otherwise." Production-ready wording; also lets a vendor-doc footnote raise status, against COMMON rule 3 and AGENTS "Nothing is Production-ready before Phase 7". | "`Y[n]` = supported per vendor/source footnote n (vendor claim, not verified by NeroFS). Not a maturity grade." |
| L-02 | RTE.md:86 | "Treat as Production-ready for S3 per project claim only with caveat ... Label: **Experimental**" - mixed wording. | Delete the first clause: "Label: Experimental (project claims S3 'Available'; 1.0 line is about 2 months old)". |
| L-03 | PRODUCT_VISION.md:19 | "production-grade" (about competitors). | "mature". |
| L-04 | DEP.md:172, 178, 188, 209 | "for the lab and production", "Rootless engine only for production", "production image" imply a production deployment exists. | "operator deployments" / "release image". |
| L-05 | DEP.md:429 (D8) | "ARM64 production claim". | "ARM64 support claim". |
| L-06 | PC.md:461 (section 7.1) | "Things NeroFS guarantees (positive list)" for unimplemented behavior. | "Guarantees NeroFS will provide (all Planned)". |
| L-07 | PRODUCT_VISION.md:34-48 | Present-tense capability statements (see U-16). | Prefix section with "Planned differentiators; none implemented." |
| L-08 | Vocabulary | Three label sets are in use: AGENTS/spec §18 (Planned, Researching, Experimental, Implemented, Tested, Production-ready); COMMON/INV/COMPETITOR/PC (adds Abandoned/Removed, Unsupported, Unknown); document statuses (Proposed, Draft for owner review, Accepted, "Proposed, blocked on input"). AGENTS.md defines only the first. PC.md:10-11 claims its labels "follow AGENTS.md" but uses `Unsupported` (PC.md:43, 114, 154). | Add to GLOSSARY/AGENTS: (a) NeroFS feature status = AGENTS set; (b) upstream/competitor classification = COMMON set; (c) document status = Draft / Proposed / Accepted / Superseded. |
| L-09 | ARCH.md:3, ADR headers | "Proposed" is used as if it were a feature label in PS.md:10 ("Architecture and design docs | Proposed"). | Use the document-status vocabulary of L-08(c). |

No document claims anything is Implemented, Tested or Experimental for NeroFS itself. README.md:10-11, PS.md:3, ARCH.md:3, TM.md:3, DEP.md:3-4, CP.md:3 are correct.

---

## 4. Broken internal references

| # | Reference (file:line) | Target | Result |
|---|---|---|---|
| R-01 | AGENTS.md:27 (rule "Licenses"), LC.md:34, BACKLOG.md:67 | `THIRD_PARTY_NOTICES.md` | Does not exist anywhere (root or docs). Not a stub-risk before Phase 1, but AGENTS makes it mandatory for any copied code. Create an empty-register file when the license is chosen, or state "created with first copied code". |
| R-02 | LC.md:16, RTE.md:144 | `LICENSE.md` (of smb-rs / upstream) | Refers to upstream files; fine. Root `LICENSE` is intentionally absent (spec §19: after approval). README.md:36-38 is consistent. |
| R-03 | SECURITY.md:10-11 | "Tracked in `docs/BACKLOG.md`" | File exists, but no item tracks it (C-27). |
| R-04 | README.md:22 | `docs/BACKLOG.md` | OK now. (Was missing before this review began; if README was read earlier, mark resolved.) |
| R-05 | ARCH.md:3-6 | Evidence base files | All exist. |
| R-06 | ARCH.md:219 | `nerofs-gss` crate | Not in the crate tables (C-24). |
| R-07 | ARCH.md:46 | ADR-0005 as source of "public listeners off" | ADR-0005 text covers it only in an out-of-scope last sentence (C-08). |
| R-08 | PS.md:45 | "`PRODUCT_VISION.md`" C1-C7 | OK. But D8, D9, D10, D11 (PS.md:52-55) have no counterpart in PRODUCT_VISION; D8 changes spec §8 ("SMB 2.x") without a challenge row. Add C8 or note it in PC. |
| R-09 | PS.md:17-25 | `research/raw/T1-...` etc. | Not checked (outside scope; names truncated in the doc). |
| R-10 | Automated scan of all `NAME.md` and `FILE.md §N` references in docs | All `§N` section numbers cited from one doc to another resolved (UPSTREAM §4, §7, §9.5, §10.2; ARCH §4.1-4.9, §6, §7; SA §5; LC §3; NN §5; TESTING §2; BENCH §5; ME §4; PC sections). Remaining "missing" names (`durability.md`, `acl-design.md`, `identity.md`, `cli.md`, `encryption-design.md`, `BENCHMARKS.md`, `COMMON.md`) are upstream DittoFS or research files, not NeroFS docs. | No further broken NeroFS references found. |

---

## 5. Spec coverage: MASTER_SPECIFICATION section 1-21

| Spec | Addressed in | Gap (requirement with no document, or only a stub) |
|---|---|---|
| 1 Role | AGENTS.md | none |
| 2 Vision, ecosystem | PRODUCT_VISION.md, README.md | NeroCloud/NeroOS/NeroDB/NeroBrain appear once (PRODUCT_VISION.md:30); "must run without any of them and integrate natively" is only covered for NeroNet (NN) and NeroOS (DEP.md:34). No statement for NeroCloud/NeroDB/NeroBrain integration points. |
| 3 Research list | COMPETITOR_FEATURE_MATRIX, RTE, LC | Covered (Taildrive, OMV, CephFS, OCI present). AWS/OCI storage services only as matrix columns; no per-service gap analysis. |
| 4 DittoFS parity | INV, UPSTREAM_CODE_ANALYSIS, ADR-0002 | Covered. Caveat: INV.md:454-475 lists UNVERIFIED items to re-baseline. |
| 5 Language/engineering | RTE, ADR-0003, CONTRIBUTING | Covered. |
| 6 Cross-platform | CP | Covered; **no roadmap phase for iOS/Android apps** (ROADMAP has none; CP.md:314 X6 undated; BACKLOG I-30 defers). Spec requires "document OS restrictions": done in CP. |
| 7 Networking/NeroNet | NN, TM 4.14, CP | Covered at interface level; blocked by missing docs (declared). Network gate phase mismatch (C-09). "Safe handling of interrupted writes": NN.md:62 one-liner. |
| 8 Unified multiprotocol FS | PC, ARCH 4.3-4.4, ADR-0006 | Covered. Spec targets "SMB 2.x" and "NFSv4" explicitly: ROADMAP lists only NFSv3, SMB 3.1.1, NFSv4.1 in Phase 3 (ROADMAP.md:78-81); NFSv4.0 and NFSv4.2 appear only in BACKLOG.md:117, 139 and PC. Add to ROADMAP. |
| 9 Storage architecture | SE, ME, ARCH 4.1 | Gaps: "distributed transactional stores" are not evaluated beyond a TiKV mention (ME.md:83); Ceph RADOS/CephFS as a backend only "later if measured" (SE.md:67); no backend-capability matrix per backend (`BackendCaps` named in ARCH.md:122, never tabulated). |
| 10 Enterprise catalogue | ARCH 4.1, SA 6, SE 6-7, ROADMAP 6 | **No document gives the native-vs-delegated table the spec demands** ("document what is native and what is delegated"). Missing or only named: thin provisioning, tiering (one ARCH mention), compression/dedup (SE only), data residency (no hit), backend migration (no hit), lifecycle management, federation and unified namespaces (ROADMAP one line each), incremental/immutable backups and replication/DR for user data (DEP §12 covers server state only), erasure coding (delegation asserted in PRODUCT_VISION C3 only). |
| 11 Identity and security | SA, TM | Covered. Gaps: secret and certificate lifecycle (CA, enrolment, rotation, CRL/OCSP: no hit for "certificate rotation"/"ACME"/"CRL"); SID/UID/GID mapping covered; device policies in NN. Fuzzing plan is only a table row (TM.md:342 admits "not yet written"). |
| 12 Deployment | DEP | Covered. NeroOS interface UNKNOWN (declared). AMD64/ARM64 declared Planned. |
| 13 Management | ROADMAP Phase 4, DEP, BACKLOG | **No design document for the management plane**: web dashboard, CLI surface, REST/OpenAPI, declarative YAML/TOML, IaC (no Terraform/Ansible/Pulumi mention), CSI and Operator (DEP.md:242 "out of scope"; BACKLOG.md:154 Phase 6), idempotency and audit of admin ops (TM only). Spec section 19 does not list such a doc, so the gap is in the spec's own doc set; still unaddressed. |
| 14 Workspace | ARCH 6 | Covered (revised to 9 crates, ownership table in ARCH §3). |
| 15 Performance | BENCHMARK_STRATEGY | Covered. Baseline list matches spec; NIC speeds listed (1/2.5/10/25 GbE). |
| 16 Integrity/testing | TESTING_STRATEGY, SE invariants | Covered. "Microsoft SMB test suites" and NFS suites listed (license marks pending). |
| 17 Licensing | LC, AGENTS, CONTRIBUTING | Covered. Missing artifacts: `THIRD_PARTY_NOTICES.md`, SBOM/SPDX policy is stated, not instantiated (Phase 1). |
| 18 Workflow | AGENTS, CONTRIBUTING, ROADMAP M1 | Covered. Reproducible builds and CI gates appear in ROADMAP.md:48 and SA.md:77-82. |
| 19 Documentation set | docs/ | All 21 listed files now exist (BACKLOG present). Root `LICENSE` pending approval (correct). Mermaid diagrams: ARCH, DEP, PC, TESTING, ROADMAP, STORAGE_ENGINE present; no diagram of data flow for NeroNet/agent interactions beyond TM DFD. |
| 20 Roadmap phases | ROADMAP | **"Every phase has measurable acceptance criteria"** is met only for Phase 1 (M1 A1-A10). Phases 2-7 have prose exit lines (ROADMAP.md:76, 81, 86, 91, 95, 100); Phase 6 "Exit per feature ADR" and Phase 7 have no measurable criterion. Dependencies documented for Phase 1 only. |
| 21 First assignment | PS, ROADMAP | Covered, except PDF unread (declared). "Explain technology choices" in RTE; "challenge owner assumptions" in PRODUCT_VISION C1-C7 (plus D8-D11 not mirrored there, R-08). |

---

## 6. Top 10 fixes, ranked

1. **SMB minimum-dialect and 2.0.2 policy (C-01, C-02).** Security default conflicts between THREAT_MODEL (3.0.2) and PC/PS (2.1); BACKLOG also schedules 2.0.2. Pick one default (recommend 3.0.2, 2.1 opt-in) and update TM:138, PC:48-49/514, PS:52, BACKLOG:118.
2. **Move the network gate / StaticFabric to Phase 3 (C-09, C-11).** As written, NFS/SMB listeners ship in Phase 3 without the zone classifier that ARCH §2 and SA §1 make mandatory, and NFS-over-TLS arrives in Phase 5. Edit ROADMAP Phase 3/4, NN:46, SA:52.
3. **Fix ADR hygiene (C-07, C-08, C-21).** ADR-0005 "Phase: 2" contradicts M1; its last sentence is an unrelated network decision cited by ARCH:46; ARCH says ADRs are "final" while all but ADR-0001 are Proposed.
4. **Reconcile BACKLOG phase placement with ROADMAP/ADR-0007/PC (C-10, C-12).** SMB leases, durable handles, LDAP, PostgreSQL/SQLite engine phases differ across four documents; state one staging per feature.
5. **Purge stale TM text (C-03, C-04).** TM-CX-03 still says journal/metadata encryption is delegated; ARCH §4.9 superseded it. Also fix TM:343.
6. **Make durability vocabulary uniform (C-05, C-06).** ARCH:154 S3 PUT row, GLOSSARY:18 three classes vs four; PC already flags the first.
7. **Single status vocabulary and remove "production" wording (L-01..L-09, U-16).** COMPETITOR:13 maps footnotes to Production-ready; RTE:86; PRODUCT_VISION:19, 34-48 present-tense capabilities; DEP "production" phrasing. Define three label sets in GLOSSARY/AGENTS.
8. **Close unmet promises and missing artifacts (R-01, C-27, C-24).** `THIRD_PARTY_NOTICES.md` (required by AGENTS), a BACKLOG item for the security contact, `nerofs-gss` in the crate table.
9. **Spec coverage gaps (section 5).** Add a native-vs-delegated feature table (spec §10), a management-plane/IaC/CSI design stub (spec §13), measurable exit criteria for Phases 2-7 (spec §20), mobile-client phase, NFSv4.0/4.2 in ROADMAP, certificate lifecycle in SA.
10. **Resolve profile and journal design ambiguities (C-13, C-18, C-17).** `mixed` + S3 write rule (PC:536 vs table), cross-shard rename atomicity in the sharded journal (SE:45-49), single-writer wording in ME:28. Also mark the evidence gaps U-06 (XChaCha20 vs aws-lc-rs), U-02/U-03 (RFC/MS-SMB2 section numbers) before any ADR is accepted.
