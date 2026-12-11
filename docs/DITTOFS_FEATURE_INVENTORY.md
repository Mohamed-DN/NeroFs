# DittoFS Feature Inventory (reference for NeroFS parity)

| Field | Value |
|---|---|
| Status | Researching (label harmonized 2026-12-11 per `R-1.8-22`) |
| Date | 2026-11-29 |
| Reference | DittoFS v0.37.0 |
| Commit | `2ba702e30678d4fb3659780708c1c17ea8af78b9` (main HEAD, tag commit "chore(release): v0.37.0", 2026-11-27) |
| License | MIT (`LICENSE`, "Copyright 2025 Marco Moschettini") |
| Upstream | github.com/cubbit/dittofs (Go module path since v0.37.0) |
| Inputs | `research/raw/T1-dittofs-source-inventory.md` (T1, code level), `research/raw/T2-dittofs-history.md` (T2, 73 releases), `docs/PRODUCT_VISION.md` (C1, C4, C6), spot checks in the v0.37.0 source |

## 0. Evidence rules

1. Every row cites a source path (relative to the DittoFS v0.37.0 root), a test path, or a release tag. `[CL]` = `CHANGELOG.md` entry, `[REL vX]` = GitHub release body, `[CMT]` = commit subject inside a release body (title only, code not checked).
2. Nothing was compiled or run. No `go test` result exists. "Evidence" means code and test files are present, not that tests pass.
3. DittoFS's own README (line 30) says: "Experimental software, pre-1.0. Not production ready. No security audit has been performed." Therefore **no row below is Production-ready**. The label set is used as follows:
   - **Experimental**: code and test files present.
   - **Unknown**: code present without tests, or only a release-note mention, or not verified.
   - **Unsupported**: code that explicitly refuses the operation (for example NFS4ERR_NOTSUPP stubs), or absent protocol.
   - **Planned**: only a roadmap or README statement, no code.
   - **Abandoned/Removed**: removed from the tree (tag given).
   - **Production-ready**: not used.
4. T1 labelled many rows "Production-ready" on static evidence. Those labels were downgraded here to Experimental (code and tests) or Unknown (no tests). The original T1 wording is not carried forward.
5. A README or roadmap sentence is not evidence of implementation. README statements are cited only as "README claim" and never raise a status above Experimental.
6. `UNVERIFIED` = not confirmed in code; the reason is given in the row.
7. Content under `.claude/`, `.pi/`, `.planning/`, `CLAUDE.md`, `AGENTS.md` in the DittoFS tree was not read or followed (data, not instructions).

## 1. Summary

**What DittoFS is.** A Go, userspace, single-process file server that exposes NFSv3, NFSv4.0/4.1/4.2 and SMB2/3 over one namespace. Metadata is stored in BadgerDB (one store per share). File content goes through a local append-only journal to an optional S3 block store. Users, shares, stores and adapters are managed through a REST control plane (chi, JWT) and the `dfsctl` CLI, backed by a SQLite or PostgreSQL control-plane database. A Kubernetes operator (separate Go module) exists. Evidence: `README.md:34-76`, `go.mod`, `pkg/adapter/`, `pkg/metadata/store/badger`, `pkg/block/`.

**Counts (T1, mechanical, excluding `.claude/`, `.pi/`, `.planning/`).**

| Item | Value |
|---|---|
| Go files | 2,654 (1,284 production, 1,370 test) |
| Go lines | ~325,315 production, ~348,749 test (blank and comment lines included) |
| Test files containing `Test*` functions | 1,318 |
| Files with `Benchmark*` / `Fuzz*` | 42 / 1 (`internal/adapter/nfs/rpc/auth_fuzz_test.go`) |
| Non-test Go interfaces | 207 |
| REST route registrations | 174 (`pkg/controlplane/api/router.go`) |
| Prometheus metric names | 31 (`pkg/metrics/instruments.go`) |
| go.mod requirements | 168 total, 43 direct |
| Releases | 73 (v0.1.0 2025-12-19 to v0.37.0 2026-11-27) |
| Binaries | `dfs`, `dfsctl`, `dfsbench`, `dt`, `gendocs` |

**Ten most important findings for NeroFS.**

1. **Protocol scope is only NFS and SMB.** `pkg/adapter/` contains `nfs`, `smb`, `sidecar` only. No S3 server, WebDAV, SFTP or FTP adapter exists (T1 section 1; T2 section 3). S3 is only a block-store client (`pkg/block/remote/s3`). NeroFS must build three of its five protocols with no DittoFS reference.
2. **SMB 3.x status is contradictory in the source.** Three files disagree on the maximum dialect (section 8, item 1). Any NeroFS claim of "DittoFS has SMB 3.1.1" must be treated as UNVERIFIED until a runtime check.
3. **Single metadata backend.** Since v0.35.0 only BadgerDB remains; PostgreSQL, SQLite and the memory type were removed for scope (`CHANGELOG.md` 0.35.0, #2914). This matches the C6 rule: SQL backends are candidates to restore behind the NeroFS metadata trait.
4. **Metadata backup was removed, "restored", and is absent from v0.37.0.** T2 reports removal in v0.15.0 and restoration in v0.16.0. T1's CLI and route extraction and a source grep show no backup verb, route or `Backupable` interface in v0.37.0 (only snapshots). Restore it as a NeroFS requirement.
5. **Several security fixes landed in the last three releases** (v0.36.0, v0.37.0): anonymous fallback on bad RPC credentials, admin-as-root over SMB, silent ACE drop, share removal leaving data, SMB delete without ACL, `PreviousSessionId` logoff abuse. These are the C6 "do not restore" set (section 5). They also show the upstream was insecure by default until weeks before the reference date.
6. **Cross-protocol coordination is real code**: unified lock manager (byte-range, oplock, lease; 52 methods, `pkg/metadata/lock/manager.go:28`), NLM plus SMB lock interaction (v0.5.0), SMB-NFS lease and delegation breaks (README claim; code paths in `pkg/adapter/smb/lease_notifier.go`, `internal/adapter/smb/lease/`). This is the closest reference for C1.
7. **Data plane is a journal plus remote block store** with GC, repack, eviction, integrity self-heal and optional AEAD encryption with KMIP keys (`pkg/block/journal`, `pkg/block/gc`, `pkg/block/middleware/encryption`). It is the main reference for NeroFS storage Phase 2. One-way on-disk format changes occurred in v0.30.0 and v0.34.0 `[CL]`, so upstream format stability is low.
8. **No audit log, no tracing, no OIDC/SAML, no HA metadata, no web UI in the open-source tree.** README: "web management UI" is part of proprietary DittoFS PRO (`README.md:90-101`). README states multi-node metadata (TiKV) is "planned ... not yet implemented" (`README.md:70`). All must be designed from scratch (section 6).
9. **Heavy test and conformance investment**: 1,370 test files, pjdfstest results, smbtorture/WPTS runs, pcap corpus, knfsd baseline in CI, `dt` harness (T1 section 15). This is the best reusable asset for NeroFS test design, as behavior reference, not code (Go is not reusable).
10. **Upstream churn is high and documentation lags**: 73 releases in about 11 months, the CHANGELOG covers only 0.13.0, 0.15.0, 0.30.0 and 0.34.0 to 0.37.0, and 0.14 to 0.33 are commit lists. Parity must be defined against v0.37.0 behavior, not release notes, and re-baselined before each phase.

## 2. Strategy vocabulary and phases

Strategy values (exact): `Reimplement (parity)` | `Reimplement (improved: <how>)` | `Reuse crate <name>` | `Delegate to backend` | `Restore (removed upstream)` | `Drop (safety)` | `Drop (no value)` | `Defer`.

Phases: 1 Foundation, 2 Filesystem core, 3 Protocols, 4 NeroNet+management, 5 Parity, 6 Enterprise, 7 Production.

Guidance applied: protocol work starts Phase 3 (NFSv3 first, then SMB 3.1.1, then NFSv4.x); storage, metadata and journal Phase 2; CLI and API Phase 4; Kubernetes operator Phase 6. No `Reuse crate` value is assigned in this document because crate selection is the output of T3 and was not an input here; where a crate may apply the row says "crate choice per T3".

Column "Since / removed in" comes from T2 unless T1 says otherwise. "n/d" = not determined.

## 3. Feature tables

### 3.1 Protocols

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| NFSv3, 22 procedures (NULL..COMMIT) | Experimental | `internal/adapter/nfs/v3/dispatch.go`, `procedures.go`; tests: `internal/adapter/nfs/v3` 35 `_test.go`, `pkg/adapter/nfs` 33 | v0.1.0 | Reimplement (parity) | 3 (first protocol) |
| MOUNT v3 (6 procs) | Experimental | `internal/adapter/nfs/mount/dispatch.go`; 5 `_test.go` | v0.1.0 (n/d) | Reimplement (parity) | 3 |
| Portmap / rpcbind v2 (embedded, plus system-portmap registration) | Experimental | `internal/adapter/nfs/portmap/dispatch.go`, `pkg/adapter/nfs/portmap.go:195`; 6 `_test.go` | n/d; RPCBIND v3/v4 added v0.21.0 | Reimplement (parity) | 3 |
| RPCBIND v3/v4 (macOS/BSD clients) | Unknown | T2 v0.21.0 `[CMT]`; T1 lists only "Portmap v2", v3/v4 not confirmed in code | v0.21.0 | Reimplement (parity) | 3 |
| NLM v1/v3/v4 (23 procs, TCP and UDP) | Experimental | `internal/adapter/nfs/nlm/dispatch.go`, `types/constants.go:60-129`; 12 `_test.go` | v0.5.0 (unified locking), v0.21.0 (UDP, async) | Reimplement (parity) | 3 |
| NSM status monitor | Experimental | `internal/adapter/nfs/nsm/dispatch.go`, `callback/notify.go`; 5 `_test.go` | v0.5.0 (n/d) | Reimplement (parity) | 3 |
| ONC RPC layer, UDP transport, duplicate request cache | Experimental | `internal/adapter/nfs/rpc/*.go` (11 tests, 1 fuzz), `pkg/adapter/nfs/udp.go`, `drc.go`, `drc_v40.go`; `drc_test.go` | v0.1.0 | Reimplement (improved: fuzzed XDR/RPC parsers from day one, per vision "memory-safe core") | 3 |
| AUTH_NULL, AUTH_UNIX | Experimental | `internal/adapter/nfs/auth/unix.go`, `advertised_flavors.go:41`; 8 `_test.go` | v0.1.0 | Reimplement (parity) | 3 |
| RPCSEC_GSS (krb5, krb5i, krb5p) | Experimental | `internal/adapter/nfs/rpc/gss/*.go` (8 tests), `internal/auth/kerberos/*`; integration build tag `integration` (not run) | v0.5.0 (#121) | Reimplement (improved: system GSSAPI via narrow audited FFI, PRODUCT_VISION C5) | 5 |
| NFS-over-TLS (RFC 9289, opportunistic AUTH_TLS, mTLS) | Experimental | `pkg/adapter/nfs/tls_test.go`, `internal/tlsconfig/tlsconfig.go` | v0.19.0; AUTH_TLS refused on data calls v0.37.0 | Reimplement (parity) | 5 |
| NFSv4.0 COMPOUND, ~35 implemented ops incl. OPEN, LOCK, delegations | Experimental | `internal/adapter/nfs/v4/handlers/compound.go:341`, `handlers/*.go`; v4 tree 131 `_test.go` | v0.5.0 (phases 6-11, #116) | Reimplement (parity) | 3 (after SMB) |
| NFSv4.0 DELEGPURGE, OPENATTR | Unsupported | `v4/handlers/stubs.go:17-46` return NFS4ERR_NOTSUPP; OPEN_DOWNGRADE body UNVERIFIED (`stubs.go:55`, not read) | n/a | Defer | 5 |
| NFSv4 ACLs | Unknown | README claim only ("Compound ops, ACLs", `README.md:58`); T1 has no ACL row; SUPPORTED_ATTRS fix v0.18.0 `[CMT]` | n/d | Reimplement (parity) | 3 |
| NFSv4.1 sessions (EXCHANGE_ID, CREATE_SESSION, SEQUENCE, BIND_CONN_TO_SESSION, RECLAIM_COMPLETE, ...) | Experimental | `v4/handlers/register_v41.go:14-95`, `v4/v41/handlers/*.go`; only 2 `_test.go` in `v41/handlers` | v0.7.0 | Reimplement (parity) | 3 |
| NFSv4.1 backchannel, directory delegations, CB_NOTIFY | Experimental | `v41/handlers/backchannel_ctl.go`, `get_dir_delegation.go`, `create_session_backchannel_test.go` | v0.7.0 (#164, #166); dir-delegation notifications v0.32.0 | Reimplement (parity) | 5 |
| NFSv4.1 delegations on verified callback path | Unknown | T2 v0.31.1 `[CMT]` only; `stubs.go` and `delegreturn.go` comments say no persistent delegation state (T1 concern 3) | v0.31.1 | Reimplement (improved: persist delegation state in journal) | 5 |
| pNFS (GETDEVICEINFO, LAYOUTGET, ...), SET_SSV, WANT_DELEGATION | Unsupported | `register_v41.go:41-88,103-119` NFS4ERR_NOTSUPP | n/a | Defer | 6 |
| NFSv4.2 (ALLOCATE, DEALLOCATE, SEEK, READ_PLUS, CLONE, xattrs RFC 8276) | Experimental | `v4/handlers/register_v42.go`, `allocate.go`, `clone.go:165-182` (may return NOTSUPP by design) | n/d | Reimplement (parity) | 5 |
| SMB2 command set (19 commands) | Experimental | `internal/adapter/smb/dispatch.go:28-142`; 219 + 156 `_test.go` | v0.1.0 | Reimplement (parity) | 3 |
| SMB 2.0.2 / 2.1 dialects | Experimental | `internal/adapter/smb/handlers/negotiate.go`, `handler.go:162-166` | v0.1.0 | Reimplement (parity) | 3 |
| SMB 3.0 / 3.0.2 / 3.1.1 dialects, preauth integrity, negotiate contexts | Experimental | `types/constants.go:262-278`, `handlers/negotiate.go:96-112`; default max dialect conflict, see section 8 item 1 | v0.9.6 (SMB3 foundation) | Reimplement (parity) | 3 (3.1.1 is target) |
| SMB signing (HMAC-SHA256 for 2.x; AES-CMAC/GMAC 3.x) | Experimental | `internal/adapter/smb/signing/`; README claim for algorithms (`README.md:63`) | v0.2.0 (HMAC); v0.9.6 | Reimplement (parity) | 3 |
| SMB encryption (AES-128/256 GCM and CCM) | Experimental | `internal/adapter/smb/encryption/{ccm,gcm_encryptor,encryptor,middleware}.go`; `encryption_required_test.go`; cipher set fixed in v0.36.0 | v0.19.0 default `preferred` | Reimplement (improved: encryption mandatory option per share, refuse unapplied config) | 3 |
| SMB leases (V2) and directory leases | Experimental | `internal/adapter/smb/lease/*.go`, `pkg/adapter/smb/lease_notifier.go` | v0.2.0 oplocks; dir lease release v0.17.0 | Reimplement (parity) | 5 |
| SMB oplocks, oplock break timeout | Experimental | `pkg/adapter/smb/oplock_timeout_test.go`; handlers tests | v0.2.0 | Reimplement (parity) | 5 |
| SMB durable handles v1/v2 | Experimental | `internal/adapter/smb/handlers/durable_*.go`, `pkg/metadata/store/badger/durable_handles.go`; route `/api/v1/durable-handles` | n/d | Reimplement (parity) | 5 |
| SMB CHANGE_NOTIFY | Experimental | `internal/adapter/smb/changenotify/registry.go`; `handlers/close_notify_test.go`, `changenotify_handler_test.go` | v0.2.0; fix v0.31.0 | Reimplement (parity) | 5 |
| SMB byte-range locks | Experimental | `pkg/metadata/lock/manager.go:28` (34 tests); `handlers/` lock handler | v0.2.0 | Reimplement (parity) | 3 |
| SMB srvsvc share enumeration (NetrShareEnum/GetInfo 502) | Experimental | `internal/adapter/smb/rpc/` (3 tests); v0.37.0 filters list to allowed shares `[CL]` | v0.2.0; level 502 v0.29.0 | Reimplement (improved: only shares the caller may access) | 3 |
| SMB LSARPC and netlogon-related pipes | Experimental | `internal/adapter/smb/rpc/lsarpc.go`, `pipe.go` | n/d | Reimplement (parity) | 5 |
| SMB server-side copy (FSCTL_SRV_COPYCHUNK) | Unknown | T2 v0.12.0 `[CMT]` (#355-#357); not in T1 | v0.12.0 | Reimplement (parity) | 5 |
| SMB multichannel (CapMultiChannel, FSCTL_QUERY_NETWORK_INTERFACE_INFO) | Unknown | capability constant `types/constants.go:373`; `negotiate.go:310` sets CapMultiChannel; T2 v0.14.0 per-channel break dispatch; no multichannel session binding test identified | v0.14.0 | Defer | 6 |
| SMB persistent handles | Unknown | constant only (`types/constants.go:376`); no handler found by T1 | n/a | Defer | 6 |
| SMB1 | Unsupported | only NEGOTIATE upgrade to SMB2: `response.go:1417-1431`, `framing.go:97-99` | n/a | Drop (safety) | n/a |
| SMB ACL / security descriptors, DACL synthesis | Experimental | `internal/adapter/smb/handlers/security.go:155`, `create_dacl_enforcement_test.go`; unstorable ACE refused v0.36.0 | v0.8.0 | Reimplement (improved: never drop ACEs silently) | 3 |
| SMB FSCTL_SRV_ENUMERATE_SNAPSHOTS | Unknown | T2 v0.6.1 says "stub" | v0.6.1 | Defer | 5 |
| mDNS discovery | Experimental | `pkg/discovery/mdns/*` (3 tests) | n/d | Reimplement (parity) | 4 |
| WS-Discovery | Experimental | `pkg/discovery/wsd/*` (3 tests) | n/d | Reimplement (parity) | 5 |
| S3 server API | Unsupported (no implementation) | `pkg/adapter/` has only nfs, smb, sidecar (T1 section 1) | n/a | Reimplement (improved: new, no DittoFS reference) | 3 |
| WebDAV | Unsupported (no implementation) | grep `webdav` in `*.go`: 5 hits, all comments or log keys (T1 section 1) | n/a | Reimplement (improved: new, no DittoFS reference) | 3 |
| SFTP | Unsupported (no implementation) | no adapter directory, no grep hits (T1) | n/a | Reimplement (improved: new, no DittoFS reference) | 3 |
| FTP | Unsupported (no implementation) | one example string in `pkg/adapter/adapter.go:88` | n/a | Drop (no value) | n/a |
| Cross-protocol lock and lease coordination | Experimental | `pkg/metadata/lock/`, `pkg/adapter/adapter.go:148` (OplockBreaker), `pkg/adapter/smb/lease_notifier.go`; README claim "bidirectional lease/delegation breaks" | v0.5.0 (#112) | Reimplement (improved: documented guarantee table per semantic profile, PRODUCT_VISION C1) | 3 |
| NFS grace period and reboot recovery (ClientRecoveryStore) | Experimental | `pkg/adapter/nfs/grace_coordinator.go` + test; T2 v0.16.0 | v0.16.0 | Reimplement (parity) | 3 |

### 3.2 VFS and core abstractions

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Metadata `Store` trait (Files 20, Shares 6, ServerConfig 5, Transactor, quotas, chunk enumeration) | Experimental | `pkg/metadata/store.go:24,187,234,275,342,368,430`; conformance in `pkg/metadata/storetest/` | v0.1.0 | Reimplement (improved: Rust trait with capability negotiation per backend, PRODUCT_VISION C4) | 2 |
| `LockManager` (byte-range, oplock, lease; 52 methods) | Experimental | `pkg/metadata/lock/manager.go:28`; 34 `_test.go` | v0.5.0 | Reimplement (parity) | 2 |
| `LocalStore` journal interface (36 methods; hole semantics) | Experimental | `pkg/block/journal/localstore.go:30`; 38 `_test.go` | v0.24.0 | Reimplement (parity) | 2 |
| `RemoteStore` / `RemoteBlockStore` / `ChunkReader` / `ChunkSealer` | Experimental | `pkg/block/remote/remote.go:44,72,125,148` | v0.24.0 | Reimplement (parity) | 2 |
| Block engine (composes metadata, local, remote) | Experimental | `pkg/block/engine/engine.go:18,68`; 83 `_test.go` | v0.9.0 | Reimplement (parity) | 2 |
| `Adapter` contract (Serve, SetRuntime, Stop) and sidecar `Service` | Experimental | `pkg/adapter/adapter.go:30`, `pkg/adapter/sidecar/sidecar.go:47` | v0.3.0 (n/d) | Reimplement (improved: protocol-agnostic adapter trait incl. S3, WebDAV, SFTP) | 2 |
| POSIX semantic conformance (pjdfstest) | Experimental | `test/posix/` results (badger and memory, 2026-01); README claim 99.99% (8,788/8,789) | v0.3.0 (#97) | Reimplement (parity) | 2 |
| Per-share semantic profile (`posix`, `windows`, `object`, `mixed`) | Unknown | not present in DittoFS (no row in T1) | n/a | Reimplement (improved: new, PRODUCT_VISION C1) | 2 |
| Identity abstractions (`Translator`, `IdentityProvider`) | Experimental | `pkg/auth/auth.go:60`, `pkg/identity/identity.go:73` | v0.11.0 | Reimplement (parity) | 3 |

### 3.3 Metadata storage

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| BadgerDB metadata store (MVCC, chunk index, durable handles, locks, xattrs, quotas) | Experimental | `pkg/metadata/store/badger/store.go:298`; 48 `_test.go`, `badger_conformance_test.go` | v0.1.0; format v2 one-way v0.34.0 | Reimplement (improved: embedded transactional KV behind the metadata trait; engine choice per T3) | 2 |
| In-memory Badger store | Experimental | `store.go:794 NewInMemoryBadgerMetadataStore`; `dfsctl store metadata add --in-memory` `[CL]` v0.35.0 | v0.35.0 | Reimplement (parity) | 2 |
| Separate memory metadata store type | Abandoned/Removed | `[CL]` 0.35.0 (#2914); no `package memory` under `pkg/metadata` (T1 section 3) | v0.1.0 to removed v0.35.0 | Restore (removed upstream) | 2 |
| PostgreSQL file-metadata store | Abandoned/Removed | `[CL]` 0.35.0 (#2914) | v0.1.0 (#54) to removed v0.35.0 | Restore (removed upstream) | 6 |
| SQLite file-metadata store | Abandoned/Removed | `[CL]` 0.35.0 | v0.22.0 to removed v0.35.0 | Restore (removed upstream) | 6 |
| Metadata on-disk format versioning and one-way upgrades | Experimental | `[CL]` 0.34.0 ("version 2, one-way"), 0.30.0 | v0.30.0, v0.34.0 | Reimplement (improved: versioned format with tested downgrade or export path) | 2 |
| Metadata store check and repair (manifest scan, scheduled) | Experimental | `dfsctl store check`, v0.30.0, v0.31.0; `pkg/block/gc/check.go` | v0.30.0 | Reimplement (parity) | 5 |
| Metadata backup and restore (repos on local FS or S3, AES-256-GCM, scheduler) | Abandoned/Removed (in v0.37.0 source; T2 claims restored in v0.16.0, not found) | `[CL]` 0.13.0 lines 496-528; no backup route in `router.go` extraction, no backup verb in T1 CLI list, `Backupable` found only in snapshot-related files (grep, this document) | v0.13.0, removed v0.15.0 (#437) | Restore (removed upstream) | 5 |
| HA / replicated metadata (TiKV planned) | Planned | `README.md:70` ("planned for multi-node, not yet implemented"); no code | n/a | Defer (replicated log, PRODUCT_VISION C3) | 6 |
| Extended attributes (256 KiB bound) | Experimental | `pkg/metadata/store/badger/xattr.go`; `[CL]` 0.34.0 | v0.34.0 | Reimplement (parity) | 3 |
| Quota counters (share, user, group) | Experimental | `badger/quota_counters.go` + test; `pkg/metadata/store/basestore/quota.go` | v0.9.6 | Reimplement (parity) | 2 |
| Control-plane database (SQLite or PostgreSQL via gorm) | Experimental | `pkg/controlplane/store/gorm.go:14-15,248,251`; 23 `_test.go` | v0.4.0 | Reimplement (improved: single declarative config store, can reuse the metadata trait) | 4 |

### 3.4 Data and block storage backends

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Local journal (segments, shards, index, recovery, repack, GC, evict) | Experimental | `pkg/block/journal/*.go`; 38 `_test.go` | v0.24.0 blocks-only; journal "lane F" v0.32.0 | Reimplement (improved: documented durability per reply, PRODUCT_VISION "integrity first") | 2 |
| S3 remote block store (aws-sdk-go-v2) | Experimental | `pkg/block/remote/s3/store.go:73,107`; 8 `_test.go`; localstack in `docker-compose.yml` | v0.1.0 | Delegate to backend | 2 |
| In-memory remote block store (test backend) | Experimental | `pkg/block/remote/memory/store.go`; 4 `_test.go` | n/d | Reimplement (parity) | 2 |
| Local filesystem payload store, DirectWriteStore | Abandoned/Removed | T2 v0.9.0 (#266) `[CMT]` | early 0.x to removed v0.9.0 | Restore (removed upstream) | 2 |
| Block codec and sealer | Experimental | `pkg/block/blockcodec/codec.go:42`; test count not taken (UNVERIFIED) | v0.24.0 | Reimplement (parity) | 2 |
| Content chunking, carver | Unknown | `pkg/block/chunker/`, `pkg/block/carver/`; test counts not taken; carve path retired v0.32.0 `[CMT]` | n/d | Defer | 6 |
| Compression middleware (zstd, lz4), opt-in on remote | Experimental | `pkg/block/middleware/compression/` (7 tests); `[CL]` 0.15.0 | v0.15.0 | Reimplement (parity) | 5 |
| Encryption at rest (AEAD, local key or KMIP, master-key rotation) | Experimental | `pkg/block/middleware/encryption/` (12 tests), `keyprovider/kmip.go:46`, `test/kmip` (PyKMIP in CI) | v0.15.0; rotation v0.30.0 | Reimplement (improved: keys outside the data tree; established crypto libs only) | 6 |
| Content-addressed dedup | Abandoned/Removed | T2 v0.22.2 (#1387) vestigial layer; legacy CAS deleted v0.24.0 to v0.31.1 | removed v0.22.2 to v0.31.1 | Defer | 6 |
| mmap read path | Abandoned/Removed | T2 v0.15.0 (#516) `[CMT]` | removed v0.15.0 | Drop (no value) | n/a |
| Native file mode (data stays in a host filesystem, out-of-band edits allowed) | Unknown | not present in v0.37.0; spec feature (PRODUCT_VISION C4) | n/a | Reimplement (improved: "compatibility mode" with documented weaker guarantees) | 2 |
| Erasure coding, replication across sites | Unsupported | no code in `pkg/block/` (T1) | n/a | Delegate to backend | 6 |

### 3.5 Caching and journal

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Read cache with prefetch and sequence tracking | Experimental | `pkg/block/engine/cache.go:74,96-173`, `readahead.go` | v0.15.0 (RAM-only) | Reimplement (parity) | 2 |
| Write path: WriteAt buffers, Commit is the durability point | Experimental | `pkg/block/journal/store.go:518,560`, `flush.go`; honest CLOSE/COMMIT per-store durability v0.20.0 (#1274) | v0.20.0 | Reimplement (improved: durability documented and tested per reply) | 2 |
| Bounded local cache, write backpressure, no-space mapping | Experimental | `pkg/metrics/instruments.go` (`localstore_backpressure_*`); `[CL]` 0.35.0 (STATUS_DISK_FULL, NFS3ERR_NOSPC) | v0.18.0, v0.35.0 | Reimplement (parity) | 2 |
| Remote sync (syncer, SyncQueue, health-gated offline mode) | Experimental | `pkg/block/engine/syncer.go:25`, `sync_queue.go:22`, `sync_health.go:35`; component named "offloader" not found (UNVERIFIED mapping) | v0.9.4 (#283) | Reimplement (parity) | 2 |
| Eviction of synced chunks | Experimental | `pkg/block/journal/evict.go:27`; "never evict unsynced chunks" fix v0.17.0 (#933, data loss) | v0.17.0 | Reimplement (improved: invariant tested, no unsynced eviction) | 2 |
| Garbage collection, reconcile, orphan reclaim, compaction | Experimental | `pkg/block/gc/*.go` (13 tests), `journal/gc.go`, `repack.go` | v0.24.0 | Reimplement (parity) | 2 |
| Integrity check on read, self-heal | Experimental | `pkg/metrics/instruments.go` (`datapath_*_corruption_total`, `datapath_self_heal_total`); T2 v0.27.0 | v0.27.0 | Reimplement (improved: end-to-end checksums plus scrub) | 2 |
| Cold seeding and warm-up | Experimental | `pkg/block/journal/cold.go`, `pkg/block/engine/warm.go`; CLI `share warm` | v0.22.0 | Reimplement (parity) | 5 |
| NFS duplicate request cache | Experimental | `pkg/adapter/nfs/drc.go` + tests | v0.1.0 | Reimplement (parity) | 3 |
| Local-only snapshot restore, journal pre-layout migration | Unknown | T2 v0.27.0, v0.28.0 `[CMT]`; not in T1 | v0.27.0 | Defer | 5 |

### 3.6 Authentication

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| NTLMv2 (SMB), MIC | Experimental | `internal/adapter/smb/auth/ntlm.go:368,658,853,1011-1102`; 7 `_test.go` | v0.1.0 (n/d) | Reimplement (parity) | 3 |
| SPNEGO | Experimental | `internal/adapter/smb/auth/spnego.go`; 3 test files | n/d | Reimplement (parity) | 3 |
| Kerberos on SMB | Experimental | `internal/adapter/smb/handlers/kerberos_auth.go`; build-tagged tests | v0.14.0 fix (#389) | Reimplement (improved: system GSSAPI via audited FFI, PRODUCT_VISION C5) | 5 |
| Kerberos service keytab and level policy | Experimental | `pkg/auth/kerberos/*`, `internal/adapter/nfs/auth/kerberos_level.go:8-36` | v0.5.0 | Reimplement (improved: same FFI boundary) | 5 |
| Netlogon machine account, domain join, rotation | Experimental | `internal/auth/netlogon/*.go` (10 tests); CLI `dfs netlogon test`, `dfsctl netlogon` | v0.21.0, v0.22.0 | Defer | 6 |
| LDAP identity (idmap_ad / idmap_rid style) | Experimental | `pkg/identity/ldap/*` (4 tests) | v0.21.0 | Reimplement (parity) | 5 |
| JWT bearer for REST | Experimental | `pkg/controlplane/api/router.go`, `server.go`; 13 `_test.go` | v0.3.4 | Reimplement (improved: short-lived tokens plus revocation) | 4 |
| Local user passwords (change, reset) | Experimental | `cmd/dfsctl/commands/user/password.go`; hashing scheme UNVERIFIED | n/d | Reimplement (improved: argon2id-class hash; verify no weaker upstream scheme) | 4 |
| API tokens / keys | Unknown | none found: no code hits in `pkg/controlplane/api` (T1) | n/a | Reimplement (improved: scoped, revocable tokens) | 4 |
| Anonymous fallback for unusable RPC credentials | Abandoned/Removed | `[CL]` 0.37.0 (AUTH_SHORT, AUTH_DH, unknown flavours, AUTH_TLS on data calls now AUTH_BADCRED) | removed v0.37.0 | Drop (safety) | n/a |
| NTLM, guest and anonymous under `require_kerberos` | Experimental | `[CL]` 0.37.0 (refused); T2 section 5 | v0.37.0 | Reimplement (parity) | 5 |
| OIDC / SAML sign-in | Unsupported | no provider code; only strings in `cmd/dfsctl/commands/idmap/add.go:21,34,42` and `pkg/controlplane/models/identity_mapping.go:10` | n/a | Reimplement (improved: new, see section 6) | 6 |

### 3.7 Authorization and identity mapping

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Share permission check (NFS: uid, gid, SID, anonymous) | Experimental | `internal/adapter/nfs/auth/share_permission.go:43-97`; 2 test files | v0.5.0 | Reimplement (parity) | 3 |
| Export access policy (refuse weak flavors on Kerberos shares) | Experimental | `internal/adapter/nfs/auth/export_access.go:32-54`; `v3_export_auth_policy_test.go` | v0.5.0; NFSv4 v0.20.0 | Reimplement (parity) | 3 |
| Share permission on SMB TREE_CONNECT (SID-based; refuse if unresolved) | Experimental | `internal/adapter/smb/handlers/tree_connect.go:563`; `[CL]` 0.36.0 | v0.36.0 | Reimplement (parity) | 3 |
| Default share permission `none` | Experimental | T2 v0.23.2 (#1419) `[CMT]` | v0.23.2 | Reimplement (parity) | 3 |
| Permission grants (user, group, SID per share) | Experimental | `pkg/controlplane/store/interface.go:278` (17 methods); routes `/shares/{name}/permissions/*`; 23 store tests | v0.4.0 (n/d) | Reimplement (parity) | 4 |
| Squash modes (root, all, root_to_guest, root_to_admin) | Experimental | `[CL]` 0.37.0; term in 4 files (T1); exact NFS modes UNVERIFIED | NFS v0.2.0 `all_squash` `[CMT]`; SMB v0.37.0 | Reimplement (parity) | 3 |
| Admin as root over SMB by default | Abandoned/Removed | `[CL]` 0.37.0 (default now `root_to_guest`) | removed v0.37.0 | Drop (safety) | n/a |
| UID/GID identity mapping (static, store, reverse resolver) | Experimental | `pkg/adapter/nfs/identity/*`, `pkg/identity/*`; routes `/identity-mappings` | v0.11.0 | Reimplement (parity) | 3 |
| SID mapping, well-known SIDs, AD grants by SID | Experimental | `pkg/auth/sid/*`; routes `/sid-mappings`; CLI `idmap sid` | v0.8.0, v0.25.0 | Reimplement (parity) | 3 |
| Netgroups (host and network groups, DNS cache) | Experimental | `pkg/controlplane/runtime/netgroups.go:57,63`; routes `/netgroups` | v0.5.0 (#129); enforced on SMB v0.37.0 | Reimplement (parity) | 4 |
| Quotas (share and per identity) | Experimental | `pkg/controlplane/store/interface.go:236`; `quota_routes_test.go` | v0.9.6 | Reimplement (parity) | 4 |
| POSIX-to-DACL synthesis, CREATOR_OWNER substitution | Experimental | T2 v0.8.0, v0.15.0 `[CMT]`; `security.go:155` | v0.8.0 | Reimplement (parity) | 3 |
| SMB "no ACL means all rights" behavior | Abandoned/Removed | `[CL]` 0.37.0 | removed v0.37.0 | Drop (safety) | n/a |

### 3.8 Share management

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Share CRUD, enable, disable, status | Experimental | `pkg/controlplane/store/interface.go:171`; `pkg/controlplane/runtime/shares/service.go`; CLI `share *` | v0.4.0; enable/disable v0.13.0 | Reimplement (parity) | 4 |
| Share removal purges metadata, journal and local blocks | Experimental | `[CL]` 0.37.0 | v0.37.0 | Reimplement (parity) | 2 |
| Per-share NFS export config | Experimental | routes `/shares/{name}/adapters/nfs/config`; CLI `share nfs-config` | n/d | Reimplement (parity) | 4 |
| Adapter enable, disable, settings | Experimental | `pkg/controlplane/models/adapter_settings.go:160,299`; CLI `adapter *` | v0.4.2 | Reimplement (parity) | 4 |
| Share snapshots (reference holds, restore) | Experimental | `pkg/snapshot` (6 tests), `pkg/controlplane/store` SnapshotStore (:561) | v0.27.0 | Reimplement (parity) | 5 |
| Snapshot policies (schedule) | Experimental | `pkg/controlplane/runtime/snapshotsched`; routes `/snapshot-policy` | n/d | Reimplement (parity) | 5 |
| Trash / recycle bin | Experimental | `pkg/metadata/trash.go:50`, `pkg/controlplane/runtime/trash/service.go` | n/d | Reimplement (parity) | 5 |
| Mounts listing, client sessions, eviction | Experimental | routes `/mounts`, `/clients`; CLI `client`, `share mount` | v0.9.6 (client registry) | Reimplement (parity) | 4 |
| Durable handle listing and delete | Experimental | routes `/durable-handles` | n/d | Reimplement (parity) | 5 |
| Grace control | Experimental | `grace_coordinator.go`; route `/grace` | v0.16.0 | Reimplement (parity) | 4 |
| Share hot reload | Unknown | T2 v0.9.5 tests `[CMT]`; code not checked | v0.9.5 | Reimplement (parity) | 4 |

### 3.9 CLI (every command)

Source: `cmd/dfs/commands/*`, `cmd/dfsctl/commands/*` (T1 section 9). Tests: `cmd/` has 51 test files; per-command tests not counted (status Experimental unless noted). NeroFS strategy for all CLI rows: `Reimplement (improved: own noun-verb vocabulary, `remove` not `delete`, JSON output, stable exit codes)`; phase 4 unless stated. The upstream command set is the parity checklist.

| Binary / group | Commands | Status | Since |
|---|---|---|---|
| `dfs` | `start`, `stop`, `status`, `init`, `logs`, `migrate`, `version`, `completion` | Experimental | v0.4.0 |
| `dfs config` | `show`, `validate`, `edit`, `schema` | Experimental | n/d |
| `dfs netlogon` | `test` | Experimental | v0.21.0 |
| `dfsctl` top | `login`, `logout`, `switch-user`, `status`, `version`, `completion` | Experimental | v0.4.0 |
| `dfsctl context` | `current`, `list`, `remove`, `rename`, `use` | Experimental | v0.4.0 |
| `dfsctl adapter` | `list`, `enable`, `disable`, `edit`, `settings` (`nfs`, `smb`, `show`, `update`, `reset`) | Experimental | v0.4.2 |
| `dfsctl client` | `list`, `disconnect`, `sessions list`, `sessions destroy` | Experimental | v0.9.6 |
| `dfsctl grace` | `status`, `end` | Experimental | v0.16.0 |
| `dfsctl group` | `create`, `edit`, `get`, `list`, `remove`, `add-user`, `remove-user` | Experimental | v0.4.0 |
| `dfsctl identity-provider` | `list`, `get`, `set`, `test`, `configure kerberos` | Experimental | v0.21.0 |
| `dfsctl idmap` | `add`, `list`, `remove`, `sid`, `sid list`, `sid remove` | Experimental | v0.11.0 |
| `dfsctl netgroup` | `create`, `list`, `show`, `add-member`, `remove-member`, `remove` | Experimental | v0.5.0 |
| `dfsctl netlogon` | `status`, `rotate` | Experimental | v0.21.0 |
| `dfsctl quota` | `set`, `list`, `remove` | Experimental | v0.9.6 |
| `dfsctl settings` | `get`, `list`, `set` | Experimental | n/d |
| `dfsctl share` | `create`, `edit`, `enable`, `disable`, `list`, `show`, `remove`, `mount`, `unmount`, `list-mounts`, `warm`, `nfs-config show|set` | Experimental | v0.4.0 |
| `dfsctl share permission` | `grant`, `list`, `revoke` | Experimental | n/d |
| `dfsctl share snapshot` | `create`, `list`, `show`, `restore`, `remove` | Experimental | v0.27.0 |
| `dfsctl share snapshot-policy` | `set`, `show`, `list`, `run`, `remove` | Experimental | n/d |
| `dfsctl store` | `check` | Experimental | v0.30.0 |
| `dfsctl store block` | `add`, `list`, `edit`, `remove`, `health`, `stats`, `evict`, `gc`, `gc-status`, `audit-refcounts`, `reclaim`, `reconcile` | Experimental | v0.9.0 |
| `dfsctl store metadata` | `add`, `list`, `edit`, `remove`, `health`, `recompute-usage` (no `backup`, see 3.3) | Experimental | v0.9.0 |
| `dfsctl system` | `drain-uploads` (`--timeout` v0.27.0) | Experimental | n/d |
| `dfsctl trash` | `list`, `restore`, `empty`, `status` | Experimental | n/d |
| `dfsctl user` | `create`, `list`, `get`, `edit`, `remove`, `password`, `change-password` | Experimental | v0.4.0 |
| `dfsbench` (`cmd/bench`) | fio benchmark across DittoFS and competitors | Experimental | v0.7.0 | 
| `dt` (`cmd/dt`) | `run`, `plan`, `list`, `report`, `history` (`prune`, `diff`), `import`, `baseline`, `docs`, `doctor` | Experimental | v0.36.0 (JUnit), n/d |
| `gendocs` (`cmd/gendocs`) | UNVERIFIED (no `Use:` string matched) | Unknown | n/d |
| Shell completion (bash, zsh, fish, powershell) | listed for `dfs` and `dfsctl` | Experimental | n/d |

NeroFS notes: `dfsbench` and `dt` map to the NeroFS benchmark harness (phase 1) and test harness (phase 1), strategy `Reimplement (parity)`. Upstream renamed `delete` to `remove` in v0.24.0 (#1422); NeroFS fixes its verb set once and does not keep aliases for upstream names.

### 3.10 Management API (every route group)

Source: `pkg/controlplane/api/router.go` (174 route registrations; T1 section 10). All groups: Experimental (13 test files in `pkg/controlplane/api` plus handler tests, route-level coverage not measured). NeroFS strategy for all: `Reimplement (improved: OpenAPI 3.1 generated from code, typed error codes, per-token scopes)`; phase 4. Upstream: REST introduced v0.3.0, typed error codes v0.14.2.

| Route group | Methods and subpaths (as registered) |
|---|---|
| `/health` | GET `/`, GET `/ready` |
| `/debug/pprof` | GET `/`, `/cmdline`, `/profile`, `/symbol`, `/trace`; POST `/symbol` (NeroFS: Drop (safety) unless admin-only and off by default) |
| `/api/v1/auth` | POST `/login`, `/refresh`; GET `/me` |
| `/api/v1/users/me/password` | POST `/` |
| `/api/v1/users` | POST, GET `/`; GET, PUT, DELETE `/{username}`; POST `/{username}/password` |
| `/api/v1/groups` | POST, GET `/`; GET, PUT, DELETE `/{name}`; GET, POST `/{name}/members`; DELETE `/{name}/members/{username}` |
| `/api/v1/shares` | POST, GET `/`; GET, PUT, DELETE `/{name}`; GET `/{name}/status`; POST `/{name}/disable`, `/enable` |
| `/api/v1/shares/{name}/snapshots` | POST, GET `/`; GET, DELETE `/{id}`; POST `/{id}/restore` |
| `/api/v1/shares/{name}/snapshot-policy` | PUT, GET, DELETE `/`; POST `/run` |
| `/api/v1/shares/{name}/trash` | GET `/`; POST `/restore`, `/empty`; GET `/status` |
| `/api/v1/shares/{name}/adapters/nfs/config` | GET, PATCH `/` |
| `/api/v1/shares/{name}/quotas` | GET `/`; `/{scope}` GET, PUT, DELETE; `/{scope}/{id}` GET, PUT, DELETE |
| `/api/v1/shares/{name}/permissions` | GET `/`; `/users/{username}`, `/groups/{groupname}`, `/sids/{sid}` each PUT, DELETE |
| `/api/v1/shares/{name}/blockstore` | GET `/stats`; POST `/evict`, `/warm`, `/gc`; GET `/warm/{job_id}`, `/gc/{job_id}`, `/gc-status` |
| `/api/v1/shares/{name}/audit`, `/usage` | POST `/refcounts`, `/manifest`; POST `/usage/recompute` (block-store refcount audit, not a security audit log) |
| `/api/v1/snapshot-policies` | GET `/` |
| `/api/v1/blockstore` | GET `/stats`, `/reconcile-report`; POST `/evict`, `/reconcile/reclaim` |
| `/api/v1/store/block`, `/api/v1/store/metadata` | POST, GET `/`; GET, PUT, DELETE `/{name}`; GET `/{name}/health`, `/{name}/status` |
| `/api/v1/adapters` | GET `/ports`, `/`; POST `/`; `/{type}` GET, PUT, DELETE, GET `/status` |
| `/api/v1/settings` (two registrations) | GET, PUT, PATCH `/`; GET `/defaults`; POST `/reset`; store-backed GET `/`, GET, PUT, DELETE `/{key}` |
| `/api/v1/mounts` | GET `/` |
| `/api/v1/clients`, `/clients/{id}/sessions` | GET `/`; DELETE `/{id}`; GET `/`, DELETE `/{sid}` on sessions |
| `/api/v1/grace` | POST `/end` (GET mounting UNVERIFIED, T1 note) |
| `/api/v1/netgroups` | POST, GET `/`; GET, DELETE `/{name}`; POST `/{name}/members`; DELETE `/{name}/members/{id}` |
| `/api/v1/identity-mappings` | GET, POST `/`; DELETE `/{principal}`, `/by-provider/{provider}/{principal}`; GET `/users/{username}` |
| `/api/v1/sid-mappings` | GET `/`; DELETE `/{sid}` |
| `/api/v1/system` | POST `/drain-uploads` |
| `/api/v1/identity-providers` | GET `/`; GET, PUT `/{type}/config`; POST `/{type}/test` |
| `/api/v1/netlogon` | GET `/status`; POST `/rotate` |
| `/api/v1/durable-handles` | GET `/`; DELETE `/{id}` |
| Backup / restore endpoints under `/api/v1/store/metadata/{name}/` | Abandoned/Removed in v0.37.0 router (`[CL]` 0.13.0 lines 526-528); NeroFS: Restore (removed upstream), phase 5 |

### 3.11 Admin UI

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Web management UI | Unsupported (proprietary DittoFS PRO) | `README.md:90-101`; no web asset directory in repo root listing (T1 layout), only `assets/pro-dashboard.png` | n/a | Reimplement (improved: part of the base product, vision "operable from day one") | 6 |
| TUI or interactive CLI prompts | Experimental | `github.com/manifoldco/promptui` in go.mod direct deps (T1 section 16); usage in `dfsctl` not checked | n/d | Defer | 4 |

### 3.12 Deployment

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Single static binary, userspace, no FUSE | Experimental | `README.md:43,76`; `Dockerfile` ENTRYPOINT `/app/dfs` | v0.1.0 | Reimplement (parity) | 7 |
| Docker images (multi-stage, alpine 3.21); ports 12049, 12445, 8080, 9090, 5353/udp, 3702/udp, 5357 | Experimental | `Dockerfile`, `Dockerfile.goreleaser`, `Dockerfile.prebuilt` | v0.1.0 | Reimplement (improved: private-by-default listeners, PRODUCT_VISION) | 7 |
| docker-compose stack (dittofs, bootstrap, localstack) | Experimental | `docker-compose.yml`, `docker/bootstrap.sh`, `docker/config.yaml` | v0.32.0 | Reimplement (parity) | 7 |
| goreleaser (linux, darwin, windows, amd64 and arm64) | Experimental | `.goreleaser.yml`; Windows removed v0.3.0, back v0.7.0 | v0.3.0 | Reimplement (parity) | 7 |
| cosign keyless release signing, SHA-pinned Actions | Experimental | `.github/workflows/release.yml`; T2 v0.11.2 | v0.11.2 | Reimplement (parity) | 7 |
| Linux packages (deb, rpm, Arch), installer script | Unknown | T2 v0.11.0 `[CMT]` (#343); packaging dir `scripts/packaging/` (only `dfs.service` seen) | v0.11.0 | Reimplement (parity) | 7 |
| systemd unit | Unknown | `scripts/packaging/dfs.service`; no test | n/d | Reimplement (parity) | 7 |
| Nix flake | Experimental | `flake.nix`, `flake.lock`, `.github/workflows/nix-update-hash.yml` | v0.3.0 | Defer | 7 |
| Homebrew tap, Scoop bucket | Experimental | `[CL]` 0.37.0 (moved to `cubbit`) | v0.37.0 | Drop (no value) | n/a |
| YAML config with schema, renamed-key migration | Experimental | `pkg/config/config.go`, `renamed_keys.go`; `dfs config schema` (invopop/jsonschema) | v0.4.0 | Reimplement (improved: reject unknown or inert keys at load) | 4 |

### 3.13 Kubernetes

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Operator for CRD `DittoServer` (group `dittofs.dittofs.com`) | Experimental | `k8s/dittofs-operator/` (separate module, 22 prod + 24 test `.go`), `config/crd/bases/` | v0.4.0 (#113) | Reimplement (parity) | 6 |
| Helm chart v0.1.0 | Experimental | `k8s/dittofs-operator/chart/` | n/d | Reimplement (parity) | 6 |
| Dynamic adapter management, portmapper port, logging and Kerberos in spec | Experimental | T2 v0.4.2, v0.7.0, v0.21.0 `[CMT]`; `dittoserver_types.go` | v0.4.2 | Reimplement (parity) | 6 |
| Operator hardening (SA token off, secure SecurityContext) | Unknown | T2 v0.17.0 `[CMT]` only | v0.17.0 | Reimplement (parity) | 6 |
| Operator "Authorized" condition | Unknown | `[CL]` 0.36.0 only | v0.36.0 | Reimplement (parity) | 6 |
| Samba AD DC test manifests | Experimental (test only) | `k8s/samba-ad-dc/*.yaml` | v0.21.0 | Defer | 6 |

### 3.14 Observability

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Prometheus metrics (31 names, port 9090) | Experimental | `pkg/metrics/instruments.go`, `collectors.go`, `metrics.go` | v0.1.0 (OpenTelemetry then) | Reimplement (improved: per-protocol and per-share labels, documented SLO metrics) | 4 |
| Health endpoints and per-adapter, per-store health | Experimental | `pkg/health/{types,cache}.go`, `pkg/adapter/healthcheck.go`; routes `/health` | v0.10.0 | Reimplement (parity) | 4 |
| Structured logging with rotation (lumberjack) | Experimental | `internal/logger/logger.go`, `fields.go`; `logger_test.go` | v0.8.3 (file default) | Reimplement (parity) | 1 |
| pprof endpoints on API | Experimental | `router.go` | n/d | Drop (safety) as default; allow behind admin flag | 4 |
| Distributed tracing | Unknown | none found; OpenTelemetry only indirect in `go.mod` (T1 section 13) | v0.1.0 OpenTelemetry `[CMT]`, no longer used | Reimplement (improved: OpenTelemetry traces) | 6 |
| Audit log of access decisions | Unsupported | none found (grep `audit log|AuditLog|audit trail` in `*.go`: 16 hits, in NFS xdr errors, adapter settings, LDAP config; the "audit" API is block refcount audit, `pkg/block/gc/audit.go`) | n/a | Reimplement (improved: one audit stream for every protocol decision, PRODUCT_VISION) | 4 |
| Benchmarks and CI nightly summary | Experimental | `cmd/bench`, 42 files with `Benchmark*`; T2 v0.37.0 | v0.7.0 | Reimplement (parity) | 1 |

### 3.15 Security mechanisms

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| TLS config helper (client-side custom CA, mTLS) | Experimental | `internal/tlsconfig/tlsconfig.go` | v0.19.0 | Reimplement (parity) | 4 |
| Encryption at rest, SMB wire encryption, NFS RPCSEC_GSS privacy | Experimental | see 3.4, 3.1, 3.6 | see rows | Reimplement (parity) | 3 to 6 |
| `AUTH_BADCRED`, refusal on unusable credentials | Experimental | `[CL]` 0.37.0 | v0.37.0 | Reimplement (parity) | 3 |
| Refuse unapplied or misspelt config (SMB encryption object) | Experimental | `[CL]` 0.36.0 | v0.36.0 | Reimplement (improved: applies to all config keys) | 1 |
| Journal record CRC covering FileID | Experimental | `[CL]` 0.30.0 | v0.30.0 | Reimplement (parity) | 2 |
| Request log with unforgeable address (RealIP dropped) | Unknown | T2 v0.31.1 `[CMT]` only | v0.31.1 | Reimplement (parity) | 4 |
| CI secret scanning (gitleaks 8.30.1), CodeQL, govulncheck | Experimental | `.github/workflows/secret-scan.yml`, `codeql.yml`; `Makefile` vulncheck targets | v0.22.1 (gitleaks) | Reimplement (improved: cargo-audit, cargo-deny, fuzz in CI) | 1 |
| Security audit by third party | Unsupported | README: "No security audit has been performed" (`README.md:30`) | n/a | Reimplement (improved: external audit before Phase 7) | 7 |
| Hardcoded secrets review | Unknown | `.envrc` present; not reviewed (T1 section 14) | n/a | Drop (no value) | n/a |

### 3.16 Testing infrastructure

| Feature | Status | Evidence | Since / removed in | NeroFS strategy | NeroFS phase |
|---|---|---|---|---|---|
| Unit tests | Experimental | 1,318 files with `Test*` (T1) | v0.1.0 | Reimplement (parity) | 1 |
| E2E tests (NFS/SMB real clients) | Experimental | `test/e2e` 100 files (66 tagged `e2e`) | v0.5.1 (NFSv4 suite) | Reimplement (parity) | 3 |
| Integration, Kerberos, AD DC | Experimental | `test/integration` (11 `_test.go`), tag `ad_dc` (9 files), `test/pcap-corpus/kerberos` | v0.21.0 | Reimplement (parity) | 5 |
| pjdfstest POSIX conformance | Experimental | `test/posix/` (`known.yaml`, results) | v0.3.0 | Reimplement (parity) | 2 |
| NFS conformance, knfsd baseline in CI | Experimental | `test/nfs-conformance`, `test/nfs-mount`, `.github/workflows/nfs-knfsd-baseline.yml` | n/d | Reimplement (parity) | 3 |
| SMB conformance (smbtorture, WPTS) | Experimental | `test/smb-conformance` (11 files, non-Go); README claim of pass status (not verified) | v0.9.7, v0.9.8 | Reimplement (parity) | 3 |
| Fuzzing | Experimental | 1 Go `Fuzz` func, `test/smbfuzz` (17 prod + 7 test `.go`) | n/d | Reimplement (improved: cargo-fuzz targets for every wire parser) | 1 |
| Crash tests, scenarios, clients, pcap corpus, spec citations | Experimental | `test/crash` (3), `test/scenarios` (56), `test/clients` (5), `test/pcap-corpus` (20), `test/spec-citations` (10) | n/d | Reimplement (parity) | 3 |
| KMIP tests (PyKMIP) | Experimental | `test/kmip` (3 files), `tests.yml` | v0.30.0 | Defer | 6 |
| `dt` harness (suites, known-issue tracking, history diff) | Experimental | `cmd/dt`, `test/harness` (160 files) | v0.36.0, v0.37.0 | Reimplement (improved: own harness, same suite names) | 1 |
| CI (matrix, PostgreSQL, PyKMIP, codecov, ci-health, combined-tree) | Experimental | `.github/workflows/*.yml` (T1 section 15) | n/d | Reimplement (parity) | 1 |
| Operator tests (envtest) | Experimental | `k8s/dittofs-operator` 24 test `.go` | v0.4.0 | Reimplement (parity) | 6 |

## 4. Parity target in plain terms

C6 (`PRODUCT_VISION.md`) defines parity as "current behavior plus removed capabilities dropped for scope, not safety". Applying that to the tables above:

- **Required current behavior**: everything with strategy `Reimplement (parity)` or `Reimplement (improved: ...)`.
- **Required restored capabilities**: PostgreSQL, SQLite and memory metadata backends (behind a trait), metadata backup and restore, share enable/disable semantics, a filesystem-backed data plane (native mode).
- **Explicitly not restored**: the insecure behaviors in section 5 marked `Drop (safety)`.
- **Not relevant**: dead code, renamed concepts, upstream distribution channels (`Drop (no value)`).

## 5. Removed upstream: rulings

One row per T2 section 2 item (numbering matches T2). Rulings: Restore (removed upstream) / Drop (safety) / Drop (no value).

| # | Item | Removed in | Ruling | Reason |
|---|---|---|---|---|
| 1 | Windows binaries in release builds | v0.3.0 (back in v0.7.0) | Restore (removed upstream) | Already restored upstream; NeroFS ships Windows builds of the CLI client only, server stays Linux first |
| 2 | Metadata backup and restore (v0.13.0 feature) | v0.15.0 (T2: back in v0.16.0; not found in v0.37.0) | Restore (removed upstream) | Needed for recovery and ransomware story; absent in the reference tree, so no code to compare against |
| 3 | Share `disable` / `enable` verbs | not removed (UNKNOWN per T2) | Restore (removed upstream) | Present in v0.37.0 CLI (T1); keep, restore precondition (disabled shares) is a safety property |
| 4 | Filesystem payload store, DirectWriteStore | v0.9.0 | Restore (removed upstream) | Native file mode (C4) needs a filesystem data plane; removed upstream for scope, not safety |
| 5 | Legacy CAS storage path | v0.24.0 to v0.31.1 | Drop (no value) | Migration finished upstream; NeroFS has no legacy layout to migrate |
| 6 | Content-addressed dedup layer | v0.22.2 | Drop (no value) | Removed as dead code; dedup is a separate later decision (`Defer` in 3.4) |
| 7 | mmap read path | v0.15.0 | Drop (no value) | Reason not stated, value UNVERIFIED; NeroFS decides on read path by its own benchmarks |
| 8 | Cache and offloader terminology/config | v0.9.0 to v0.18.0 | Drop (no value) | Rename only, no capability lost |
| 9 | CLI/API `delete` verb | v0.24.0 | Drop (no value) | NeroFS fixes its own verb set |
| 10 | Move path mutation, Postgres path columns | v0.18.0 | Drop (no value) | Path derived on read; NeroFS inode model does the same |
| 11 | PostgreSQL metadata store | v0.35.0 | Restore (removed upstream) | Removed for scope; basis for HA metadata (C3); behind the NeroFS metadata trait |
| 12 | SQLite metadata store | v0.35.0 | Restore (removed upstream) | Removed for scope; low-cost second implementation of the trait |
| 13 | Memory metadata store type | v0.35.0 | Restore (removed upstream) | Needed for tests; upstream kept the capability as in-memory Badger |
| 14 | ObjectID layer (truncate) | v0.36.0 | Drop (no value) | Layer caused truncate to fail forever |
| 15 | `allowed_ciphers` SMB key | v0.36.0 | Drop (safety) | A key accepted but never applied misleads operators about their security posture |
| 16 | SMB silent ACE dropping | v0.36.0 | Drop (safety) | Silent loss of access control entries; refuse with INVALID_PARAMETER instead |
| 17 | Anonymous fallback on unusable NFS credentials | v0.37.0 | Drop (safety) | Bad credentials were served as anonymous; AUTH_BADCRED is correct |
| 18 | NFS share-options fallback to defaults at boot | v0.37.0 | Drop (safety) | Falling back to defaults can widen access; refuse to start |
| 19 | Admin as root over SMB by default | v0.37.0 | Drop (safety) | Default squash `root_to_guest`; admin must opt in |
| 20 | Share removal leaving data behind | v0.37.0 | Drop (safety) | A re-created share inherited old files; removal must purge |
| 21 | Inert config keys (max_pe, max_pending_size, SweepConcurrency, jwt.issuer, others) | v0.16.0 to v0.32.0 | Drop (no value) | Keys never read; NeroFS rejects unknown keys |
| 22 | Restore orchestrator scaffold | v0.30.0 | Drop (no value) | Never built |
| 23 | Journal carve path | v0.32.0 | Drop (no value) | Retired, no capability loss |
| 24 | Dead auth provider chain, dead SMBAuthenticator | v0.18.0, v0.32.0 | Drop (no value) | Dead code; UNVERIFIED that no capability was lost |
| 25 | `HealthCheck` method (deprecated for `Healthcheck`) | v0.16.0 | Drop (no value) | Naming |
| 26 | Default SMB port 445 to 12445 | v0.3.2 | Drop (no value) | Not removed, default moved; NeroFS default follows vision (private listeners, privileged port via config) |
| 27 | Homebrew tap, Scoop bucket, module path moved | v0.37.0 | Drop (no value) | Upstream distribution only |
| 28 | Store CLI verbs (pointer to items 2 and 11) | see items 2, 11 | Restore (removed upstream) | Follows items 2 and 11 |

T2 section 2 adds, outside its 28 items, the unconfirmed removal "remove cache" and "clean legacy memory implementation" (v0.1.0 commit subjects). Ruling: Drop (no value), meaning UNVERIFIED.

## 6. Not in DittoFS, required by NeroFS

| Required feature | Evidence of absence in DittoFS v0.37.0 | NeroFS strategy | Phase |
|---|---|---|---|
| S3 server (object API, SigV4, multipart) | `pkg/adapter/` has only nfs, smb, sidecar; S3 appears only as `pkg/block/remote/s3` client (T1) | Reimplement (improved: new, per-share semantic profile `object`) | 3 |
| WebDAV | 5 `webdav` grep hits, all comments or log fields (T1) | Reimplement (improved: new) | 3 |
| SFTP | no adapter, no hits (T1) | Reimplement (improved: new) | 3 |
| OIDC and SAML sign-in | no provider code; OIDC appears only as a string in `cmd/dfsctl/commands/idmap/add.go:21,34,42` and `pkg/controlplane/models/identity_mapping.go:10`; SAML no hits (grep, this document) | Reimplement (improved: new) | 6 |
| Web admin UI | README: web UI belongs to proprietary DittoFS PRO (`README.md:90-101`) | Reimplement (improved: new) | 6 |
| Access audit log (one stream, all protocols) | grep for audit-log terms finds no log of access decisions; the "audit" API is block refcount audit (`pkg/block/gc/audit.go`) | Reimplement (improved: new) | 4 |
| HA / replicated metadata | `README.md:70` says planned, not implemented; only Badger remains | Defer (replicated log, C3) | 6 |
| Distributed tracing | `go.opentelemetry.io/otel` is indirect only in `go.mod` (T1 section 13) | Reimplement (improved: new) | 6 |
| API tokens / service accounts | no code hits (T1 section 6) | Reimplement (improved: new) | 4 |
| Device identity and NeroNet integration (private by default, session revocation) | no occurrence in T1 or T2 | Reimplement (improved: new) | 4 |
| Per-share semantic profile and documented guarantee table (C1) | no occurrence in T1 or T2 | Reimplement (improved: new) | 2 |
| Native file mode with capability negotiation (C4) | filesystem payload store removed v0.9.0 (T2) | Restore (removed upstream) | 2 |
| Erasure coding, geo-replication | no code in `pkg/block/` | Delegate to backend | 6 |
| Windows server | goreleaser builds Windows binaries (T1); server behavior on Windows not verified | Defer | 7 |
| Third-party security audit | README line 30 | Reimplement (improved: new) | 7 |

## 7. Counts to re-verify before Phase 2

- File and line counts come from T1's mechanical scan. They should be recomputed against commit `2ba702e` if this document is cited externally.
- Interface method counts (T1 appendix A) are regex estimates, accurate to a few methods.

## 8. Contradictions and open checks

1. **SMB maximum dialect (checked, unresolved at runtime).** Three sources in the v0.37.0 tree disagree:
   - `pkg/controlplane/models/adapter_settings.go:160` declares `MaxDialect ... default:SMB3.1.1` and `:299` sets `MaxDialect: "SMB3.1.1"`; valid values listed at `:406`.
   - `internal/adapter/smb/handlers/handler.go:162-166` comment says defaults are `MinDialect=0x0202`, `MaxDialect=0x0210`, "Configurable to 0x0311 ... when SMB3 is ready".
   - `internal/adapter/smb/doc.go:~16` says "DittoFS implements SMB2 dialect 0x0202 (SMB 2.0.2)".
   - `README.md:61` claims SMB 2.0.2 to 3.1.1. `handlers/negotiate.go:96-112,265,310` contains full 3.x and 3.1.1 negotiation logic.
   - Checked by T1 and by this document (T1 vs T2 are not in conflict here). Most likely the handler comment and `doc.go` are stale and the setting default wins, but that is UNVERIFIED. Action: Phase 3 reference run of `smbclient`/Windows against a built DittoFS, or read where `SMBAdapterSettings` populates `Handler.MaxDialect`.
2. **Metadata backup: T2 says restored in v0.16.0; v0.37.0 has no trace.** T2 section 2 item 2 and section 4 say "Restored (Backupable interface, per-engine drivers, Phase 25 CLI+REST)" from commit subjects. T1's CLI list and route extraction contain no backup verb or route, and a grep for `Backupable|BackupRepo|backup_repo` under `pkg/` finds only `pkg/metadata/store/badger/snapshot_store.go` and `pkg/metadata/storetest/snapshot_conformance.go`. Checked: T1 and own grep sided with each other against T2. This document records the feature as Abandoned/Removed in v0.37.0. Possible explanation: replaced by share snapshots; UNVERIFIED. Action: grep v0.16.0 to v0.36.0 tags if the history matters.
3. **Status labels.** T1 uses "Production-ready" in many rows; README (`README.md:30`) says the project is experimental and not production ready. This document uses Experimental or Unknown throughout (rule 3).
4. **NFSv3 procedure count.** README says "All 28 core procedures" (`README.md:57`); T1 counts 22 NFSv3 procedures in `NfsDispatchTable` plus 6 MOUNT. 22 + 6 = 28, which fits, but this is an inference. UNVERIFIED.
5. **In-memory metadata store.** T1 reports "none found as a separate backend" and notes `test/posix/results/memory-*.txt`; T2 reports removal as a type in v0.35.0 with an in-memory Badger replacement; README says "on disk or fully in memory". These agree once the v0.35.0 note is applied (type removed, capability kept via `NewInMemoryBadgerMetadataStore`, `store.go:794`). The pjdfstest "memory" results files predate v0.35.0 and may refer to the removed type. UNVERIFIED.
6. **NFSv4.1 delegations.** T2 reports delegations on a verified callback path (v0.31.1) and dir-delegation notifications (v0.32.0); T1 reports `WANT_DELEGATION` NOTSUPP and "no persistent delegation state" (`stubs.go`, `delegreturn.go` comments). Not necessarily conflicting (WANT_DELEGATION is a client-requested form); status Unknown for delegations beyond directory delegations.
7. **NFSv4.2 CLONE.** README claims CLONE/reflink; T1 notes `clone.go:165-182` may return NOTSUPP by design for some cases. Which cases is UNVERIFIED.
8. **Grace route.** `GET /api/v1/grace` mounting is uncertain in T1's extraction; CLI `dfsctl grace status` exists, so the route exists, but the group assignment is UNVERIFIED.
9. **SMB multichannel and persistent handles.** Capability constants and negotiate flags exist; README does not claim either feature; T1 found no dedicated handler for persistent handles. Treat as Unknown, not supported.
10. **CHANGELOG coverage.** `CHANGELOG.md` covers 0.13.0, 0.15.0, 0.30.0 and 0.34.0 to 0.37.0 only (T2). Release bodies for the other 66 releases are commit subjects; any "Since" cell sourced from them is approximate.
11. **Security posture of the reference.** Seven insecure defaults were fixed in v0.36.0 and v0.37.0 alone (section 5, items 15 to 20, plus AUTH_BADCRED). Other defaults are not audited. NeroFS should not assume the remaining v0.37.0 behavior is safe merely because it passes upstream tests; the README confirms no security audit.
12. **Unread components.** Not read in this pass: `docs/`, `.planning/`, `.claude/`, `.pi/` (not followed, per rule 7); `bench/`; test pass results (none exist, nothing was run).
13. **Names.** The Go module is `github.com/cubbit/dittofs`, while Docker images keep the `marmos91c/` prefix (`[CL]` 0.37.0). License copyright holder in `LICENSE` is "Marco Moschettini". Ownership and contribution status should be confirmed before any code-level reuse; NeroFS plans behavior parity, not code reuse, so MIT obligations are not triggered by this inventory.
