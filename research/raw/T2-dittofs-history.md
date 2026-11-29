# T2 - DittoFS feature history across all releases

Status: DONE_WITH_CONCERNS
Scope: 73 GitHub releases, v0.1.0 (2025-12-19) to v0.37.0 (2026-11-27), plus CHANGELOG.md of the v0.37.0 source tree.
Sources:
- `research/dittofs-releases.json` (73 entries: tag_name, published_at, body). Every body was read programmatically; headings, bold bullets, commit-prefix lines and removal/security keywords were extracted per release.
- `<dittofs-v0.37.0-src>\CHANGELOG.md` (read in full; it covers 0.13.0, 0.15.0, 0.30.0, 0.34.0 to 0.37.0 only).
- Directory listing of `internal/adapter` in the v0.37.0 source (read-only check, see Protocol timeline).
No network access was used. No tag zips were downloaded (not needed: bodies were present).

Evidence labels used below: [CL] = CHANGELOG.md entry; [REL vX] = release body of tag X; [CMT] = commit-prefix line inside a release body (subject only, no code checked).

Important limitation: the CHANGELOG says it lapsed after 0.13.0 and resumed at 0.34.0. For 0.14.x to 0.33.x the only evidence is the GitHub release body, which is mostly a commit list (conventional-commit subjects). Feature cells for those releases are therefore approximate. No code or test was inspected for this report; all status labels are left at Unknown unless stated otherwise.

---

## 1. Per-release table

Cell rule: short paraphrase; "-" means no usable item in the body. "commit-list only" means the body is only conventional-commit subjects (no prose notes).

| Tag | Date | Features added | Features changed | Removed / deprecated | Breaking changes |
|---|---|---|---|---|---|
| v0.1.0 | 2025-12-19 | NFS version negotiation [CMT]; SMB2 protocol support [CMT]; PostgreSQL metadata store [CMT]; complete BadgerDB store [CMT]; S3 write cache [CMT]; LRU read cache for NFS [CMT]; OpenTelemetry + JSON logging [CMT]; Dockerfiles; LGTM stack [CMT] | metadataStore rename of metadata repository [CMT]; commit-list only, heavy refactor | "remove cache" [CMT, meaning unclear, UNVERIFIED]; "clean legacy memory implementation" [CMT] | - |
| v0.2.0 | 2026-01-02 | SMB2 oplocks, byte-range locks, HMAC-SHA256 signing, CHANGE_NOTIFY, SRVSVC share enumeration [CMT]; NFSv3 RFC 1813 verifiers [CMT]; gathered COMMIT writes; EAGAIN retry [CMT] | NFS nlink exposed; SETATTR size split (RFC 5661) [CMT]; internal/ops renamed to internal/cache [CMT] | - | - |
| v0.3.0 | 2026-01-16 | REST API server with health endpoints (#95) [CMT]; Nix flake [CMT]; POSIX compliance, 99.99% pjdfstest (#97) [CMT]; SMB adapter in operator [CMT]; Chunk/Slice/Block storage model with WAL cache (#103) [CMT] | ContentService and metadata layer centralized [CMT] | "remove Windows from release builds" [CMT] (Windows binaries dropped) | - |
| v0.3.1 | 2026-01-16 | - (checksums and Docker only) | - | - | - |
| v0.3.2 | 2026-01-16 | SMB mount docs [CMT] | Default SMB port changed to 12445 [CMT] | - | Default SMB port change (operational) |
| v0.3.3 | 2026-01-20 | - | Fix OOM on large copy via block buffer model (#106) [CMT] | - | - |
| v0.3.4 | 2026-01-20 | JWT authentication for REST APIs (#98) [CMT] | - | - | - |
| v0.4.0 | 2026-02-07 | Cobra-based CLI redesign (#109) [CMT]; pkg/controlplane consolidation (#108) [CMT]; NFSv3 unit tests (#77) [CMT]; re-lists the 0.2/0.3 items | Internal package moves [CMT] | "remove Windows from release builds" repeated [CMT] | CLI redesign is not labelled breaking; UNVERIFIED impact on scripts |
| v0.4.1 | 2026-02-09 | Kubernetes operator update for controlplane (#113) [CMT] | - | - | - |
| v0.4.2 | 2026-02-12 | Dynamic adapter management in operator (#115) [CMT] | - | - | - |
| v0.5.0 | 2026-02-16 | RPCSEC_GSS Kerberos for NFS (#121) [CMT]; NFSv4 stateful protocol phases 6-11 (#116) [CMT]; Unified Locking, NLM + SMB cross-protocol (#112) [CMT]; Control Plane v2 with netgroups and security policies (#129) [CMT] | - | - | - |
| v0.5.1 | 2026-02-19 | NFSv4 E2E suite (#132) [CMT] | GSS framework moved to IdentityMapper (#135) [CMT] | - | - |
| v0.6.0 | 2026-02-19 | dfsctl added to Nix flake (#138) [CMT] | - | - | - |
| v0.6.1 | 2026-02-19 | - | SMB FSCTL_SRV_ENUMERATE_SNAPSHOTS stub; FileStreamInformation; FS attribute fixes [CMT] | - | - |
| v0.7.0 | 2026-02-27 | Windows dfs and dfsctl builds (returned after 0.3.0) [REL v0.7.0]; dfsctl Windows mount/unmount/list (#176) [CMT]; NFSv4.1 backchannel multiplexing (#164) [CMT]; NFSv4.1 directory delegations with CB_NOTIFY (#166) [CMT]; connection binding model, BIND_CONN_TO_SESSION [CMT]; NFS portmapper port in operator (#155) [CMT]; benchmark infrastructure [CMT] | Cross-platform paths (#175) [CMT] | - | - |
| v0.7.1 | 2026-02-27 | - | Operator binary path fix; Percona backups disabled (#229) [CMT] | - | - |
| v0.8.0 | 2026-02-28 | POSIX-to-DACL synthesis; shared SID package; ACL source tracking [CMT]; Windows integration testing (Phase 32) [CMT] | Security descriptor building, DACL size handling [CMT] | - | - |
| v0.8.1 | 2026-03-03 | - | Windows/SMB fixes [CMT] | - | - |
| v0.8.2 | 2026-03-05 | - | Fixes only [CMT] | - | - |
| v0.8.3 | 2026-03-05 | Log rotation; file output by default (#256) [CMT] | - | - | Default log destination changed to file [CMT] (UNVERIFIED as breaking) |
| v0.9.0 | 2026-03-12 | Block store data model, REST API and CLI (#269) [CMT]; per-share BlockStore wiring (#271) [CMT]; benchmark infrastructure with Pulumi [CMT] | Block-store terminology overhaul (#275) [CMT] | Phase 42: DirectWriteStore and filesystem payload store removed (#266) [CMT]; stale cache/offloader config removed from install scripts [CMT] | - |
| v0.9.1 | 2026-03-15 | Same set as 0.9.0 (commit list) | Same | Same as 0.9.0 | - |
| v0.9.2 | 2026-03-15 | Same set as 0.9.0 (commit list) | Same | Same as 0.9.0 | - |
| v0.9.3 | 2026-03-16 | Same set as 0.9.0 (commit list) | Same | Same as 0.9.0 | - |
| v0.9.4 | 2026-03-20 | Offline read/write paths with health-gated syncer (#283) [CMT] | "cache" terminology removed from block storage (#284) [CMT] | - | - |
| v0.9.5 | 2026-03-20 | NTLM flag cleanup; share hot-reload tests; S3-backed offline edge tests (#286) [CMT] | - | - | - |
| v0.9.6 | 2026-03-23 | SMB protocol foundation: signing, credits, sequence window (#289) [CMT]; storage observability and per-share quota (#290) [CMT]; unified client registry [CMT] | - | - | - |
| v0.9.7 | 2026-03-25 | Store health check endpoints (#304) [CMT]; groups field on user create (#300) [CMT]; SMB conformance deep dive (#295) [CMT] | - | - | - |
| v0.9.8 | 2026-04-03 | - | SMB WPTS conformance round 6, security notify, query-info stubs (#309) [CMT] | - | - |
| v0.9.9 | 2026-04-03 | - | Fixes only [CMT] | - | - |
| v0.10.0 | 2026-04-09 | pkg/health Checker, CachedChecker; health.Checker on Adapter, NFS, SMB and stores (#326-#330) [CMT] | Per-entity status routes [CMT] | - | - |
| v0.11.0 | 2026-04-13 | Cross-protocol uid/gid identity mapping (#333) [CMT]; centralized pluggable identity resolution for NFS and SMB (#345) [CMT]; Linux native packages and curl installer (#343) [CMT] | - | - | - |
| v0.11.1 | 2026-04-13 | - | - | - | - |
| v0.11.2 | 2026-04-14 | Cosign keyless signing of release checksums (#351) [CMT] | GitHub Actions pinned to commit SHAs (#350) [CMT] | GoReleaser deprecated fields migrated (#348) [CMT] | - |
| v0.12.0 | 2026-04-14 | Server-side copy: CopyBlock, CopyPayload, FSCTL_SRV_COPYCHUNK (#355-#357) [CMT] | Release workflow hardened (#352) [CMT] | - | - |
| v0.13.0 | 2026-04-18 | [CL] Metadata backup and restore: `dfsctl store metadata <store> backup` (run, list, show, pin, unpin, restore, repo, job); REST backup/restore endpoints; repos on local FS or S3 with AES-256-GCM; share `disable`/`enable` verbs; share list/show ENABLED field; scheduler and retention [CMT] | - | - | [CL] listed under "Breaking Changes": new backup/restore/repo CLI surface; restore requires every share on that store to be disabled (409) |
| v0.14.0 | 2026-04-22 | FSCTL_QUERY_NETWORK_INTERFACE_INFO (#407) [CMT]; per-channel break notification dispatch (#408) [CMT] | SMB fixes (Kerberos SESSION_SETUP restored, #389) [CMT] | - | - |
| v0.14.1 | 2026-04-22 | - | Fixes only [CMT] | - | - |
| v0.14.2 | 2026-04-22 | Typed error codes on endpoints and records (#415) [CMT] | - | - | - |
| v0.15.0 | 2026-05-27 | [CL] Opt-in block-level compression on remote stores (zstd, lz4) via `compression` key; [CMT] client-side block encryption; CREATOR_OWNER/CREATOR_GROUP substitution; Cache RAM-only (#516) | Unified BlockStore interface, legacy delete, migration tool (#527) [CMT]; `blocks/` parent dropped from layout (#556) [CMT]; non-canonical DACLs accepted on SET_INFO (#510) [CMT] | [CMT] mmap read path removed (Phase 16, #516); [CMT] "v0.13.0 backup removal" (Phase 08, #437): the 0.13.0 backup feature was removed; legacy block-store delete path | - |
| v0.16.0 | 2026-06-01 | [CMT] ClientRecoveryStore for NFSv4 reboot recovery; Backupable interface and per-engine backup drivers for all metadata stores (backup returns, Phase 25 CLI+REST+apiclient+docs); conformance suite | Performance improvements; lossless Postgres timestamps (#882) [CMT]; transaction atomicity fixes (RemoveFile TOCTOU, Move rollback) [CMT]; per-share store deregistration on RemoveShare (#897) [CMT] | [CMT] HealthCheck deprecated in favour of Healthcheck (#785); ignored SweepConcurrency dropped (#757); empty stats fields deprecated; dead exports dropped (#682, #756); Revert of CREATE AllocationSize fix (#849) | - |
| v0.17.0 | 2026-06-03 | Concurrent (a)-(d) blockstore workloads and storm mix [CMT]; latency percentiles, remote infra orchestrator [CMT] | Never evict unsynced chunks before mirror, fixes silent pending drop (#933, data loss) [CMT]; NFS compound reply presize and bounded connections [CMT]; SMB dir lease release on CLOSE (#951) [CMT] | Dead `jwt.issuer` config key dropped (#972) [CMT] | - |
| v0.18.0 | 2026-06-16 | Bounded local cache and observable write backpressure [CMT]; UUID-based PayloadID for new files (PR-3 of #1166) [CMT] | File.Path derived on read across backends [CMT]; Postgres `files` table renamed to `inodes` [CMT]; NFSv4 SUPPORTED_ATTRS fix [CMT] | Move path mutation dropped [CMT]; Postgres path columns and path_hash index dropped (#1165) [CMT]; legacy link_counts table dropped (#1206) [CMT]; dead SMBAuthenticator removed (#1094) [CMT]; vestigial cache config removed (#1137) [CMT] | - |
| v0.19.0 | 2026-06-16 | [CMT] Client-side TLS (custom CA, mTLS client cert, skip-verify); NFS-over-TLS per RFC 9289 (opportunistic AUTH_TLS, mTLS) | Default SMB3 encryption set to `preferred`, hardened and documented [CMT] | - | Default changed to SMB3 `preferred` encryption [CMT] (behavioural) |
| v0.20.0 | 2026-06-22 | Per-store durability and honest CLOSE/COMMIT (#1274) [CMT]; max_log_bytes append-log budget [CMT] | Kerberos export policy enforced on NFSv4 with auth-denial mapping (#1281) [CMT]; COMMIT/CLOSE decision logged at DEBUG [CMT] | Inert max_pending_size / MaxMemory removed (#1271) [CMT]; max_pe removed [CMT]; retired EA-storage docs [CMT] | - |
| v0.20.1 | 2026-06-22 | - | Fixes only [CMT] | - | - |
| v0.21.0 | 2026-06-23 | Control-plane API to configure LDAP and Kerberos providers [CMT]; scoped AD-DC domain-join LoadBalancer and Windows join guide [CMT]; macOS/BSD NFSv3 locking (NLM v1/v3 over UDP, RPCBIND v3/v4, async NLM) [CMT]; spec.logging and spec.identity.kerberos in CRD [CMT] | - | - | - |
| v0.22.0 | 2026-06-24 | Async share warm with pin startup warning [CMT]; pure-Go SQLite metadata store [CMT]; hot-reload machine credential [CMT]; DC located via DNS SRV [CMT] | - | - | - |
| v0.22.1 | 2026-06-24 | SACL preserved across SET_INFO/QUERY_INFO round-trip [CMT] | Netlogon DB Kerberos row fix (#1392) [CMT] | Hard-coded S3 credentials removed from demo script; gitleaks CI added (#1395) [CMT] | - |
| v0.22.2 | 2026-06-24 | - | Fixes only [CMT] | Vestigial dead surface removed: ListPending, IsDirty, IsLocal (#1399) [CMT]; vestigial dedup layer removed (#1387) [CMT] | - |
| v0.23.0 | 2026-06-25 | - | - | - | - (checksum-only body) |
| v0.23.1 | 2026-06-25 | - | - | - | - (checksum-only body) |
| v0.23.2 | 2026-06-26 | - | Default share permission set to `none` (#1419) [CMT] | - | Default change: share permission `none` [CMT] |
| v0.24.0 | 2026-07-06 | Blocks-only storage foundation (RemoteBlockStore, block codec) [CMT]; local log-blob compaction [CMT]; read-only reconcile reporter [CMT] | Per-user read-only denial returns EACCES; read-only returns ROFS to NFSv3 (#1508, #1516) [CMT]; default_permission honoured over NFSv3 (#1459) [CMT] | Legacy CAS path deleted (#1493) [CMT]; FileChunk legacy fields dropped [CMT]; "standardize deletion verb on 'remove' across CLI + API" (#1422) [CMT] | CLI and API verb renamed from delete to remove (#1422). UNVERIFIED whether `delete` remains as alias |
| v0.25.0 | 2026-07-07 | Grant share access directly to AD principals by SID [CMT] | - | - | - |
| v0.25.1 | 2026-07-08 | - | Parent-dir mtime coalesced out of create/remove txn (#1573) [CMT] | - | - |
| v0.26.0 | 2026-07-10 | zerofs added as native NFSv3 competitor; dfsbench harness skeleton; backend x protocol matrix [CMT] | Windows Security tab fixes; AD grants surfaced (#1607, #1608) [CMT] | Broken Microsoft apt repos dropped from packaging CI (#1598) [CMT] | - |
| v0.27.0 | 2026-07-20 | `--timeout` on system drain-uploads [CMT]; `--squash` on share create for NFS export squash mode [CMT]; local-only snapshot restore via segment pinning [CMT]; opt-in per-read integrity check and self-heal on durable tiers [CMT] | Pending write state discarded on truncate and remove (#1754) [CMT] | Legacy per-chunk CAS path deleted (#1688) [CMT]; inert fs-store rollup/append-log knobs dropped (#1794) [CMT]; IsRemote dual-read removed (#1731); dead postgres pending_writes table dropped [CMT] | - |
| v0.28.0 | 2026-07-21 | Async log-only migration for uncompacted local-only pre-journal shares [CMT]; smooth remote-backed upgrade off the pre-journal layout [CMT] | - | - | - |
| v0.28.1 | 2026-07-21 | - | Legacy payload materialized before mutating ops during local-only migration (#1831) [CMT] | - | - |
| v0.29.0 | 2026-07-24 | Share security descriptor served via srvsvc NetrShareGetInfo level 502 (#1837) [CMT] | - | Dead badger keyspace removed; ShareSession relocated (#1838) [CMT] | - |
| v0.29.1 | 2026-07-27 | - | Fixes only [CMT] | - | - |
| v0.29.2 | 2026-07-29 | - | Legacy rows indexed once, not per lookup (#1886) [CMT] | - | - |
| v0.30.0 | 2026-08-22 | [CL] Journal record CRC now covers the FileID; [CMT] store check (metadata-only manifest coverage scan); repair of recoverable manifest damage; master-key rotation via retired-key set (#1951); KMIP client validated in CI | [CL] Journal framing change: older builds read new records as torn tail; [CMT] LOW-severity audit findings closed (#1971) | Restore orchestrator scaffold deleted, never built (#2019) [CMT]; memory-store lock sub-store dropped (#2018) [CMT]; legacy cas/ purge blocked (#1955) [CMT] | [CL] Downgrading after this change is one-way |
| v0.31.0 | 2026-09-02 | Structural manifest scan on a schedule [CMT]; per-share remote-only bytes; offline read safety report [CMT] | Journal repack eviction counting fix (#2246) [CMT]; SMB CHANGE_NOTIFY answered for every removed registration (#2131) [CMT] | CI and test rows removed (test-only) [CMT] | - |
| v0.31.1 | 2026-09-10 | NFSv4.1 delegations to clients on a verified callback path [CMT] | Access replies narrowed; DELETE dropped for non-directories (#2273) [CMT]; RealIP dropped so the request log records an unforgeable address (#2291) [CMT]; REMOVE now frees payload bytes (#2286) [CMT] | Dead hash-keyed CAS surface deleted (#2422) [CMT]; cas-to-blocks migration removed (#2305) [CMT]; CreateShare metadata surface deleted (#2344) [CMT]; unimplemented LockQuery.IsLease filter dropped (#2315) [CMT] | - |
| v0.32.0 | 2026-09-21 | Compose stack for the install guide [CMT]; journal "lane F" engine closure [CMT] | Directory-delegation notifications on create, remove, rename, link (#2537) [CMT]; DOS attribute bits preserved on Mode write (#2752) [CMT]; SET_INFO split by info class [CMT] | Four ShareOptions fields nothing reads removed (#2773) [CMT]; carve path retired [CMT]; dead auth provider chain deleted (#2704) [CMT] | - |
| v0.33.0 | 2026-09-22 | - | ListFileChunks stops dropping undecodable rows (#2800) [CMT]; ContentHash base64 read path dropped [CMT] | - | - |
| v0.34.0 | 2026-09-24 | - | [CL] Chunk list held in segments; xattr total bounded at 256 KiB (NFS4ERR_XATTR2BIG / STATUS_EA_TOO_LARGE); sparse-read scan fix; serialization conflicts retried with randomised backoff; rename into own subtree refused with EINVAL | [CL] Old whole-list key retired on first write | [CL] Metadata store on-disk format is now version 2, one-way: 0.33.0 and earlier refuse to open a Badger store written by 0.34.0 |
| v0.34.1 | 2026-10-02 | - | GC keeps its claim on a segment its repack retired (#2908) [CMT] | Callerless CopyPayload helper deleted (#2902) [CMT] | - |
| v0.35.0 | 2026-10-12 | [CL] Dedicated "memory" metadata store now recreated as a Badger store kept in RAM (`dfsctl store metadata add --in-memory`) | [CL] Writes refused for a full local store now reach clients as no-space (STATUS_DISK_FULL, NFS3ERR_NOSPC, NFS4ERR_NOSPC); 30 s default deadline at block store; CLONE ownership; directory remove/rename ordering; new SMB files get the user's primary GID | [CL] "Removed": PostgreSQL, SQLite and legacy memory metadata stores removed (#2914); the control-plane database is unaffected | [CL] Breaking: a configuration naming postgres, sqlite or memory now refuses to start ("unsupported metadata store type"); no conversion tool, migrate by copying files |
| v0.36.0 | 2026-10-19 | JUnit per cell for the harness [CMT]; NFS mounts in fixture [CMT] | [CL] SMB adapter refuses an encryption object it cannot apply; TREE_CONNECT refused when permission cannot be resolved; SD with unstorable ACE type refused instead of dropped; NetBIOS-only Kerberos addresses accepted; operator shows an Authorized condition; truncate fix (ObjectID removal) | [CL] `allowed_ciphers` can no longer be set (SMB cipher set fixed); [CMT] ObjectID layer removed (#3107) | [CL] SMB config with a non-object or misspelt `encryption` is refused at store time and boot; stored rows that 0.35.0 accepted can keep the SMB adapter down |
| v0.37.0 | 2026-11-27 | [CMT] Nightly summary MiB/s; DittoFS vs Samba nightly run; generated dt command reference; history diff tool [CMT] (mostly harness/test tooling) | [CL] SMB applies share squash mode and access policy (NFS-only before); SMB no longer grants all rights on files without ACL; srvsvc lists only allowed shares; PreviousSessionId logoff only after same-user sign-in; NFS AUTH_BADCRED for unusable credentials; share removal purges metadata, journal and local blocks; `dfs start` background mode waits for /health; GETATTR during COMMIT fixed; seekdir fixed on Linux NFS clients; Go 1.26.10 build | [CL] Share removal no longer leaves old root behind (previously a second share with same name inherited files) | [CL] Breaking-relevant: SMB default squash `root_to_guest` (admin no longer root over SMB by default); `dfs start` fails if NFS options cannot be read; Homebrew casks and Scoop bucket moved to `cubbit`; Go module path now `github.com/cubbit/dittofs`; Docker images keep `marmos91c/` |

---

## 2. Removed or deprecated features

This is the most important list for NeroFS. Each item: what it was, introduced in, removed or deprecated in, reason if stated, evidence. Items marked UNVERIFIED need a code check (T1 inventory or a follow-up grep in the v0.37.0 tree).

1. **Windows binaries in release builds.** Introduced in: v0.1.0 to v0.2.0 (implied by earlier release pipeline; UNVERIFIED exact first tag). Removed in: v0.3.0 ("fix: remove Windows from release builds") [REL v0.3.0]. Reason: not stated. Re-added in v0.7.0 with dfs and dfsctl Windows zips and dfsctl Windows mount/unmount [REL v0.7.0]. Status: restored.

2. **Backup and restore of metadata (v0.13.0 feature).** Introduced in: v0.13.0 ([CL] CLI `dfsctl store metadata <store> backup`, REST endpoints, S3 and local repos, AES-256-GCM). Removed in: v0.15.0 (Phase 08 "v0.13.0 backup removal", #437) [REL v0.15.0]. Reason: pre-refactor cleanup, not otherwise stated. Restored in: v0.16.0 (Backupable interface, per-engine backup drivers for all metadata stores, Phase 25 CLI/REST) [REL v0.16.0]. Status: restored; the v0.13 to v0.15 gap is a clear example of an upstream feature that disappeared and came back. Code not verified.

3. **Share `disable` / `enable` verbs (v0.13.0).** Introduced in: v0.13.0 [CL]. Removed or changed: not seen in later notes; restore precondition (all shares on a store disabled) is recorded in [CL] 0.13.0 only. Status: UNKNOWN (no later removal evidence; not re-checked in code).

4. **Filesystem payload store and DirectWriteStore.** Introduced in: early 0.x (UNVERIFIED tag). Removed in: v0.9.0 (Phase 42, #266) [CMT]. Reason: not stated; replaced by the block store data model (#269) [CMT].

5. **Legacy CAS (content-addressed) storage path.** Introduced in: v0.3.0 era Chunk/Slice/Block model context (UNVERIFIED tag for CAS introduction). Removed in stages: v0.24.0 (#1493, legacy CAS path deleted) [CMT]; v0.27.0 (#1688, per-chunk CAS deleted) [CMT]; v0.31.1 (#2422 hash-keyed CAS surface, #2305 cas-to-blocks migration) [CMT]; v0.30.0 blocked legacy cas/ purge (#1955) [CMT]. Reason: migration to blocks complete (inferred from commit titles; not stated in notes).

6. **Content-addressed dedup layer (vestigial).** Removed in: v0.22.2 (#1387, vestigial dedup layer removed) [CMT]. Note for NeroFS: the dedup layer was dropped as dead code, not as a deliberate product decision. Evidence limited to commit title.

7. **mmap read path for cache.** Introduced in: early (UNVERIFIED). Removed in: v0.15.0 (Phase 16 "Cache RAM-only (remove mmap read path)", #516) [CMT].

8. **Cache terminology and cache/offloader config.** Removed in: v0.9.0 (stale cache/offloader config removed from install scripts) [CMT]; v0.9.4 ("remove cache terminology from block storage domain", #284) [CMT]; v0.18.0 (vestigial cache config removed, #1137) [CMT]. Renaming, not a capability loss. UNVERIFIED whether behaviour changed.

9. **CLI and API `delete` verb.** Introduced in: v0.1.0 to v0.23.x (UNVERIFIED exact name in early releases). Renamed in: v0.24.0 ("standardize deletion verb on 'remove' across CLI + API", #1422) [CMT]. Reason: consistency (title only). Impact: breaks scripts that call `delete`; UNVERIFIED whether an alias remains.

10. **Move path mutation and Postgres path columns.** Removed in: v0.18.0 ("drop Move path mutation"; path columns and path_hash index dropped, #1165; legacy link_counts table dropped, #1206) [CMT]. Reason: File.Path now derived on read (same release) [CMT].

11. **PostgreSQL metadata store.** Introduced in: v0.1.0 (#54, "full feature parity") [CMT]. Removed in: v0.35.0 (#2914) [CL]. Reason: BadgerDB is the only metadata store now; migration by copying files to a new instance. Control-plane database (SQLite or PostgreSQL) unaffected [CL]. This is the largest removal relevant to NeroFS multi-node ambitions.

12. **SQLite metadata store.** Introduced in: v0.22.0 (pure-Go SQLite) [CMT]. Removed in: v0.35.0 [CL]. Reason as in item 11.

13. **Memory metadata store.** Introduced in: v0.1.0 (MemoryStore and in-memory metadata) [CMT]. Removed in: v0.35.0 as a store type [CL]; the in-RAM capability is kept as a Badger store with `--in-memory` [CL]. Status: type removed, capability kept.

14. **ObjectID layer used for truncate identifiers.** Introduced in: early (UNVERIFIED). Removed in: v0.36.0 (#3107, "remove the ObjectID layer, which made truncate fail forever") [CMT]; index keys dropped at store open with a log line [CL 0.36.0].

15. **`allowed_ciphers` SMB config key.** Accepted in: v0.19.0 era SMB3 encryption work (UNVERIFIED). Removed/refused in: v0.36.0 [CL]. Reason: key was accepted but never applied; cipher set is now fixed.

16. **SMB silent ACE dropping.** Behaviour removed in v0.36.0: unsupported ACE types were skipped; now SET_INFO answers INVALID_PARAMETER [CL 0.36.0]. Behavioural change, not a feature.

17. **Anonymous fallback for unusable NFS RPC credentials.** Removed in v0.37.0: AUTH_SHORT, AUTH_DH, unknown flavours and AUTH_TLS on data calls were served as anonymous; now AUTH_BADCRED [CL 0.37.0].

18. **NFS share-options fallback to defaults at boot.** Removed in v0.37.0: a share whose NFS options cannot be read now stops `dfs start` [CL 0.37.0].

19. **Admin as root over SMB by default.** Removed in v0.37.0: default squash `root_to_guest` now applies to SMB; admin must opt into `root_to_admin` [CL 0.37.0].

20. **Share removal leaving data behind.** Behaviour removed in v0.37.0: removal now purges metadata, journal and local blocks; before, a re-created share inherited old files [CL 0.37.0].

21. **Inert config keys.** Removed over several releases with no feature loss: max_pe (v0.20.0), max_pending_size and MaxMemory (v0.20.0, #1271), SweepConcurrency (v0.16.0, #757), fs-store rollup and append-log knobs (v0.27.0, #1794), four ShareOptions fields (v0.32.0, #2773), dead jwt.issuer (v0.17.0, #972) [CMT].

22. **Restore orchestrator scaffold.** Deleted in v0.30.0 (#2019) [CMT], "never built". Not a feature loss; relevant if NeroFS plans its own restore orchestration.

23. **Carve path (journal).** Retired in v0.32.0 [CMT].

24. **Dead auth provider chain.** Deleted in v0.32.0 (#2704) [CMT] and SMBAuthenticator dead code in v0.18.0 (#1094) [CMT]. UNVERIFIED that no auth capability was lost.

25. **HealthCheck method.** Deprecated in v0.16.0 in favour of Healthcheck (#785) [CMT]. Health endpoints themselves persist (v0.9.7, v0.10.0).

26. **Default SMB port 445 to 12445.** Changed in v0.3.2 [CMT]. Not removed; default changed. UNVERIFIED that 445 was the default before 0.3.2.

27. **Homebrew tap, Scoop bucket and Go module path.** Moved in v0.37.0 to the `cubbit` organisation [CL]. Old `marmos91/tap` and bucket receive no new releases [CL]. Not a feature removal, but an upstream distribution break.

28. **Removed by upstream but noted in CHANGELOG as breaking: store CLI verbs.** See item 2 (v0.13.0 verbs) and item 11 (store types).

Features the owner may want to preserve from this list (ranked by my judgement, for T5 and the architecture): (a) metadata backup and restore, removed and re-added (item 2); (b) PostgreSQL metadata store, removed (item 11); (c) SQLite metadata store, removed (item 12); (d) mmap read path (item 7, performance-related, UNVERIFIED value); (e) share disable/enable drain semantics (item 3).

---

## 3. Protocol timeline

Status column: all Unknown. "Release-note evidence only" means only a release body or CHANGELOG line was read, not code and tests.

| Protocol or version | First seen | Major milestones | Status |
|---|---|---|---|
| NFSv3 (RFC 1813) | v0.1.0 | Version negotiation (#62); UUID file handles (#40); verifiers (v0.2.0 #74); EAGAIN retry (v0.2.0); gathered COMMIT (v0.2.0); ROFS/EACCES fixes (v0.24.0); CREATE UNCHECKED fix (v0.36.0) | Unknown |
| NFSv4 (stateful) | v0.5.0 | Phases 6-11 (#116); E2E suite (v0.5.1); ClientRecoveryStore for reboot (v0.16.0); Kerberos export policy on NFSv4 (v0.20.0); seekdir fix (v0.37.0) | Unknown |
| NFSv4.1 | v0.7.0 | Backchannel multiplexing (#164); directory delegations and CB_NOTIFY (#166); delegations on verified callback path (v0.31.1); dir-delegation notifications (v0.32.0) | Unknown |
| NFS over TLS (RFC 9289) | v0.19.0 | Opportunistic AUTH_TLS and mTLS; AUTH_TLS on data calls refused (v0.37.0) | Unknown |
| RPCSEC_GSS / Kerberos for NFS | v0.5.0 | RPCSEC_GSS Kerberos (#121); GSS framework on IdentityMapper (v0.5.1) | Unknown |
| NLM and RPCBIND (macOS/BSD locking) | v0.5.0 (unified locking) | Unified locking NLM + SMB (#112); macOS/BSD NFSv3 locking with NLM v1/v3 and RPCBIND (v0.21.0) | Unknown |
| SMB2 | v0.1.0 | SMB2 protocol support (#58); oplocks, byte-range locks, signing, CHANGE_NOTIFY, SRVSVC (v0.2.0) | Unknown |
| SMB3 encryption | v0.19.0 (default preferred) | Encryption config validation (v0.36.0); encryption mode honoured from adapter config (v0.36.0) | Unknown |
| SMB ACLs and DACL synthesis | v0.8.0 | POSIX-to-DACL synthesis, SID package (v0.8.0); SACL preserved (v0.22.1); AD grants by SID (v0.25.0) | Unknown |
| SMB share squash and access policy | v0.37.0 | Applied to SMB as to NFS; Kerberos-only and netgroup policies enforced on SMB | Unknown |
| SMB Windows client support | v0.7.0 | dfsctl Windows mount (#176); Windows integration testing (v0.8.0 Phase 32) | Unknown |
| REST API | v0.3.0 | Health endpoints (v0.3.0); JWT (v0.3.4); typed error codes (v0.14.2) | Unknown |
| Kubernetes operator | v0.4.0 | Operator for controlplane (v0.4.1); dynamic adapter management (v0.4.2); portmapper port (v0.7.0) | Unknown |
| S3 protocol frontend (object API) | NOT FOUND | No release note announces an S3 server adapter. S3 appears only as a block-store backend (S3 content store v0.1.0; S3 write cache v0.1.0; S3-backed offline tests v0.9.5). The v0.37.0 source has adapters only for `internal/adapter/nfs` and `internal/adapter/smb` (plus common, pool, testruntime). | Not present in release notes or adapter tree |
| WebDAV | NOT FOUND | No occurrence in any of the 73 release bodies or in the CHANGELOG. | Not present |
| SFTP | NOT FOUND | No occurrence in any of the 73 release bodies or in the CHANGELOG. | Not present |

Note for NeroFS: the two protocols DittoFS actually ships are NFS (v3, v4, v4.1) and SMB2/3. S3, WebDAV and SFTP are absent from the evidence checked here. The adapter directory check is a single listing, not a code search; T1 should confirm.

---

## 4. Storage backend timeline

| Item | First seen | Changes | Status |
|---|---|---|---|
| In-memory metadata store | v0.1.0 | Removed as a type in v0.35.0; kept as Badger with `--in-memory` [CL] | Type removed |
| BadgerDB metadata store | v0.1.0 | Complete implementation with Move and HardLink (#41) [CMT]; only metadata store from v0.35.0 [CL]; on-disk format v2 one-way (v0.34.0) [CL]; journal record CRC change, one-way downgrade (v0.30.0) [CL]; derived caches dropped on Reset (v0.30.0) [CMT] | Unknown |
| PostgreSQL metadata store | v0.1.0 (#54) | Path columns dropped, files renamed to inodes (v0.18.0); pending_writes dropped (v0.27.0); removed (v0.35.0) [CL] | Abandoned/Removed |
| SQLite metadata store | v0.22.0 | Removed (v0.35.0) [CL]; control-plane DB still SQLite or Postgres [CL] | Abandoned/Removed (metadata); control-plane unaffected |
| S3 content store and write cache | v0.1.0 | Write cache with incremental flush (#42); S3 offset types and configurable retry (v0.1.0 [CMT]); S3-backed offline edge tests (v0.9.5 [CMT]) | Unknown |
| Filesystem payload store (DirectWriteStore) | Early 0.x (UNVERIFIED) | Removed v0.9.0 (#266) [CMT] | Abandoned/Removed |
| Chunk/Slice/Block model with WAL cache | v0.3.0 (#103) | Block store data model (v0.9.0 #269); unified BlockStore interface (v0.15.0); blocks-only foundation (v0.24.0); legacy CAS removed (v0.24.0 to v0.31.1) | Unknown |
| Remote block compression (zstd, lz4) | v0.15.0 [CL] | Per-remote opt-in decorator; CAS key stays plaintext BLAKE3 [CL] | Unknown |
| Client-side block encryption | v0.15.0 [CMT] | Master-key rotation with retired-key set (v0.30.0 #1951); KMIP validated in CI (v0.30.0) | Unknown |
| Metadata backup and restore | v0.13.0 [CL] | Removed v0.15.0 (#437); restored v0.16.0 (per-engine drivers) [CMT] | Restored |
| Metadata store check and repair | v0.30.0 | Manifest coverage scan; scheduled scan (v0.31.0); remote-only bytes per share (v0.31.0) | Unknown |
| Local snapshot restore | v0.27.0 | Segment pinning and re-materialize [CMT] | Unknown |
| Pre-journal layout migration | v0.28.0 | Async log-only migration, remote-backed upgrade [CMT] | Unknown |
| Block offline read and write | v0.9.4 | Health-gated syncer (#283) [CMT]; offline read safety report (v0.31.0) | Unknown |
| Server-side copy | v0.12.0 | CopyBlock, CopyPayload, FSCTL_SRV_COPYCHUNK (#355-#357) [CMT] | Unknown |

---

## 5. Auth timeline

| Item | First seen | Changes | Status |
|---|---|---|---|
| Mount auth and root bypass | v0.1.0 | "add auth to mount", "add root user bypass", memory authentication [CMT]; `all_squash` export option [CMT] (v0.2.0 or v0.3.0) | Unknown |
| JWT for REST API | v0.3.4 | Also in v0.4.0 notes (#98) [CMT]; forced admin password change made configurable (v0.18.0) [CMT]; admin.password_hash first-run bootstrap (v0.20.0) [CMT] | Unknown |
| Kerberos (RPCSEC_GSS) for NFS | v0.5.0 (#121) | Kerberos export policy on NFSv4 (v0.20.0); DC via DNS SRV (v0.22.0); hot-reload machine credential (v0.22.0); domain-join LB (v0.21.0) | Unknown |
| Control-plane netgroups and security policies | v0.5.0 (#129) | Netgroup allowlist enforced on SMB (v0.37.0) | Unknown |
| Pluggable identity resolution (NFS and SMB) | v0.11.0 (#345) | IdentityMapper (v0.5.1); cross-protocol uid/gid mapping (#333) | Unknown |
| TLS, custom CA, mTLS (client side) | v0.19.0 | Client-side TLS and mTLS; NFS-over-TLS (RFC 9289) | Unknown |
| LDAP and Kerberos provider config via control-plane API | v0.21.0 | Config API and CRD fields [CMT] | Unknown |
| AD principals granted share access by SID | v0.25.0 | AD grants surfaced in Windows Security tab (v0.26.0) [CMT] | Unknown |
| Default share permission `none` | v0.23.2 (#1419) | Security default change [CMT] | Unknown |
| SMB TREE_CONNECT permission failure refuses | v0.36.0 | Refuses instead of falling back to default permission [CL] | Unknown |
| SMB squash and access policy, NTLM and guest refusal under require_kerberos | v0.37.0 | Squash applies to SMB; require_kerberos refuses NTLM, guest, anonymous; krb5p refuses unencryptable session [CL] | Unknown |
| PreviousSessionId logoff rules | v0.37.0 | Only logs off the previous session after same-user successful sign-in [CL] | Unknown |
| AUTH_BADCRED for unusable RPC credentials | v0.37.0 | [CL] | Unknown |

---

## 6. Notable security fixes (tag and one line each)

- v0.11.2: GitHub Actions pinned to commit SHAs for supply-chain security (#350) [CMT].
- v0.12.0: Release workflow hardened with least privilege and post-upload verification (#352) [CMT].
- v0.17.0: Operator pod hardened (SA token automount off, secure default SecurityContext); Wave-2 security verification report (#1010, #1023) [CMT].
- v0.18.0: CIFS credentials-file mount fixed to stop option injection [CMT].
- v0.20.0: Kerberos export policy enforced on NFSv4 with auth denials mapped (#1281) [CMT].
- v0.22.1: Hard-coded S3 credentials removed from a demo script; gitleaks CI added (#1395) [CMT].
- v0.23.2: Default share permission changed to `none` (#1419) [CMT].
- v0.30.0: LOW-severity bug and security findings across block, metadata and control plane closed (#1971) [CMT]; journal CRC now covers FileID [CL].
- v0.31.1: RealIP dropped so request log records an unforgeable address (#2291) [CMT].
- v0.34.0: Serialization conflict retry with randomised backoff; rename-into-subtree refused (cycle leak) [CL].
- v0.36.0: SMB refuses SD with unstorable ACE types instead of silently dropping them [CL].
- v0.37.0: SMB delete-without-ACL hole closed; srvsvc listing filtered; PreviousSessionId abuse closed; AUTH_BADCRED for bad RPC creds; Go 1.26.10 for crypto/x509 security fixes [CL]. Also share purge to stop cross-user data exposure on share re-creation [CL].

---

## 7. Concerns and limits

1. The release bodies for v0.1.0 to v0.4.2 and most of v0.9.x to v0.33.x are commit lists. Feature labels there are inferred from commit subjects. Treat them as UNVERIFIED until T1 checks code.
2. The CHANGELOG is only present for 0.13.0, 0.15.0, 0.30.0 and 0.34.0 to 0.37.0. Everything else is release-body evidence.
3. No status label above is backed by code or tests. Only the removals stated explicitly in [CL] or in a release-body sentence are marked as removed. Everything else is Unknown.
4. Several "removed" items are by inference from commit titles (e.g. legacy CAS, dedup layer, ObjectID layer). Confirm in code before relying on them.
5. The v0.37.0 release body reports 524 commit-list lines (harness and test tooling). Those were not counted as product features.
6. Absence of WebDAV, SFTP and an S3 protocol frontend is based on release notes, the CHANGELOG and a listing of `internal/adapter`. A code search for `webdav`, `sftp` and `s3` adapters in the source tree was not run.
7. The `.claude`, `.pi` and `.planning` directories exist in the downloaded DittoFS tree. Their contents were not read or followed, per the data-not-instructions rule.
8. No network request was made. The brief allowed a tag-zip diff only when bodies were missing; they were present for all 73 releases.
