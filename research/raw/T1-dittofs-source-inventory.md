# T1 - DittoFS v0.37.0 source inventory (mechanical)

Status: DONE_WITH_CONCERNS
Scope: source tree at `<dittofs-v0.37.0-src>` (read-only extract). Module `github.com/cubbit/dittofs`, `go 1.26.0`, toolchain `go1.26.10` (go.mod:3,9).

Base path convention: every path below is relative to the DittoFS root above unless it is absolute.

## Method and limits

- Tools: Glob, Grep, Read, and PowerShell (`Get-ChildItem`, `Select-String`, `Get-Content`) for counts and extraction. Nothing was compiled, executed or tested. No `go` toolchain was run.
- Status labels are static assessments only: code presence, dispatch wiring, presence of test files, stubs returning NFS4ERR_NOTSUPP, and CI workflow presence. They are not test-pass results. Each row is labelled by this basis. "UNVERIFIED" marks claims I did not confirm in code.
- Go file and line counts: `Get-ChildItem -Recurse -Filter *.go`, split into `*_test.go` and everything else. Line counts come from `Get-Content` and include blank lines and comments. `.claude/`, `.pi/` and `.planning/` were excluded from counts (they exist, and were only noted).
- Interface method counts are a regex count of tab-indented method lines inside each `type X interface {...}` block (non-test files). Embedded interfaces are counted separately. Treat as approximate (+/- a few on multi-line signatures).
- Route, CLI and metric lists are regex extractions of registration sites (router.go, `Use:` strings, `Name:` fields). They are complete for those patterns, but I did not review each handler's behaviour.
- Test evidence column: a directory-level count of `_test.go` files, or a named test file where I read the name. "none found" is written only when a grep returned nothing.

## Repo-level layout

Top level: `.claude/ .githooks/ .github/ .pi/ .planning/ assets/ bench/ cmd/ docker/ docs/ internal/ k8s/ pkg/ scripts/ test/` and files `.dockerignore .envrc .gitattributes .gitignore .gitleaks.toml .golangci.yml .goreleaser.yml .graphifyignore .markdownlint.yaml AGENTS.md CHANGELOG.md CLAUDE.md codecov.yml CONTRIBUTING docker-compose.yml Dockerfile Dockerfile.goreleaser Dockerfile.prebuilt flake.lock flake.nix go.mod go.sum gopls.yaml LICENSE Makefile README.md REVIEW.md`.

`pkg/`: adapter, apiclient, auth, block, config, controlplane, discovery, health, identity, metadata, metrics, netutil, schedule, snapshot.
`internal/`: adapter, auth, bench, bytesize, cli, controlplane, dfsbench, logger, mfsymlink, pathutil, sysinfo, tlsconfig.
`pkg/adapter/`: nfs, sidecar, smb. `cmd/`: bench, dfs, dfsctl, dt, gendocs.
`k8s/`: `dittofs-operator/` (separate Go module, own go.mod, Helm chart, CRDs), `samba-ad-dc/` (YAML only).

### Go file and line counts (mechanical)

| Top-level dir | Prod .go files | Prod lines | Test .go files | Test lines |
|---|---|---|---|---|
| cmd | 170 | 19,816 | 51 | 9,677 |
| pkg | 472 | 123,061 | 630 | 134,805 |
| internal | 525 | 141,465 | 527 | 158,875 |
| test | 93 | 24,757 | 138 | 37,826 |
| k8s (operator module) | 22 | 8,177 | 24 | 7,566 |
| bench | 1 | 12 | 0 | 0 |
| scripts | 1 | 127 | 0 | 0 |
| docker, docs, assets | 0 | 0 | 0 | 0 |
| **Total (excl. .claude/.pi/.planning)** | **1,284** | **~325,315** | **1,370** | **~348,749** |

Total Go files: 2,654. Test files with `Test*` funcs: 1,318. Files with `Benchmark*`: 42. Files with `Fuzz*`: 1 (`internal/adapter/nfs/rpc/auth_fuzz_test.go`).

---

## 1. Protocol implementations

| Item | What it does (1 line) | Source path(s) | Evidence of tests | Status label |
|---|---|---|---|---|
| NFSv3 procedures (22) | NULL, GETATTR, SETATTR, LOOKUP, ACCESS, READLINK, READ, WRITE, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, RENAME, LINK, READDIR, READDIRPLUS, FSSTAT, FSINFO, PATHCONF, COMMIT (table in `NfsDispatchTable`) | internal/adapter/nfs/v3/dispatch.go, internal/adapter/nfs/v3/procedures.go, pkg/adapter/nfs/nfs_v3_dispatch.go | internal/adapter/nfs/v3: 35 _test.go; pkg/adapter/nfs: 33 _test.go | Production-ready (code + tests; not run) |
| MOUNT v3 (6 procs) | NULL, MNT, DUMP, UMNT, UMNTALL, EXPORT | internal/adapter/nfs/mount/dispatch.go, internal/adapter/nfs/mount/handlers/*.go | internal/adapter/nfs/mount: 5 _test.go (incl. mount_test.go, umount_test.go) | Production-ready (code + tests; not run) |
| NFSv4.0 COMPOUND | COMPOUND dispatcher with per-op handlers (see op list below) | internal/adapter/nfs/v4/handlers/compound.go (ProcessCompound, l.341), handler.go | internal/adapter/nfs/v4: 131 _test.go | Production-ready for implemented ops; stubs see below |
| NFSv4.0 implemented ops | ACCESS, CLOSE, COMMIT, CREATE, GETATTR, GETFH, LINK, LOCK, LOCKT, LOCKU, LOOKUP, LOOKUPP, NVERIFY, OPEN (claims NULL/FH/PREVIOUS/DELEGATE_CUR/DELEGATE_CUR_FH), OPEN_CONFIRM, PUTFH, PUTPUBFH, PUTROOTFH, READ, READDIR, READLINK, REMOVE, RENAME, RENEW, RESTOREFH, SAVEFH, SECINFO, SETATTR, SETCLIENTID, SETCLIENTID_CONFIRM, VERIFY, WRITE, RELEASE_LOCKOWNER, DELEGRETURN, READ_PLUS, GETXATTR/SETXATTR/LISTXATTRS/REMOVEXATTR | internal/adapter/nfs/v4/handlers/*.go (access.go, close.go, commit.go, create.go, getattr.go, getfh.go, link.go, lock.go, lookup.go, lookupp.go, nverify.go, open.go, putfh.go, putpubfh.go, putrootfh.go, read.go, read_plus.go, readdir.go, readlink.go, remove.go, rename.go, renew.go, restorefh.go, savefh.go, secinfo.go, setattr.go, setclientid.go, verify.go, write.go, delegreturn.go, getxattr.go, setxattr.go, listxattrs.go, removexattr.go) | internal/adapter/nfs/v4 (131 _test.go). xattr ops return NFS4ERR_NOTSUPP on pseudo-fs handles (getxattr.go:45, listxattrs.go:51) | Production-ready (implemented core ops, code + tests) |
| NFSv4.0 stubs (NOTSUPP) | DELEGPURGE and OPENATTR always return NFS4ERR_NOTSUPP | internal/adapter/nfs/v4/handlers/stubs.go:17-46. OPEN_DOWNGRADE handler also in stubs.go:55 (body not read: UNVERIFIED) | none found specific to stubs | Unsupported |
| NFSv4.1 sessions/clientid | BACKCHANNEL_CTL, BIND_CONN_TO_SESSION, CREATE_SESSION, DESTROY_SESSION, EXCHANGE_ID, FREE_STATEID, GET_DIR_DELEGATION, RECLAIM_COMPLETE, SEQUENCE, SECINFO_NO_NAME, TEST_STATEID, DESTROY_CLIENTID | internal/adapter/nfs/v4/handlers/register_v41.go:14-95; internal/adapter/nfs/v4/v41/handlers/*.go (backchannel_ctl.go, bind_conn_to_session.go, create_session.go, destroy_session.go, exchange_id.go, free_stateid.go, get_dir_delegation.go, reclaim_complete.go, sequence.go, test_stateid.go, destroy_clientid.go) | internal/adapter/nfs/v4/v41/handlers: 2 _test.go (create_session_backchannel_test.go, destroy_clientid_test.go); v4 total 131 | Experimental |
| NFSv4.1 pNFS / delegation stubs (NOTSUPP) | GETDEVICEINFO, GETDEVICELIST, LAYOUTCOMMIT, LAYOUTGET, LAYOUTRETURN, SET_SSV, WANT_DELEGATION return NFS4ERR_NOTSUPP via `v41StubHandler` (decode then fail) | internal/adapter/nfs/v4/handlers/register_v41.go:41-88, 103-119; op types internal/adapter/nfs/v4/types/getdeviceinfo.go, layoutget.go, layoutcommit.go, layoutreturn.go | none found for stub behaviour beyond general v4 tests | Unsupported (pNFS not implemented) |
| NFSv4.2 ops | ALLOCATE, DEALLOCATE, SEEK, READ_PLUS, CLONE, GETXATTR, SETXATTR, LISTXATTRS, REMOVEXATTR (RFC 7862/8276) | internal/adapter/nfs/v4/handlers/register_v42.go; allocate.go, deallocate.go, seek.go, read_plus.go, clone.go, getxattr.go, setxattr.go, listxattrs.go, removexattr.go | internal/adapter/nfs/v4 (131 _test.go). clone.go:165-182 may return NFS4ERR_NOTSUPP by design | Experimental |
| NLM v1/v3/v4 (lock manager, 23 procs) | NULL, TEST, LOCK, CANCEL, UNLOCK, GRANTED, *_MSG and *_RES variants, SHARE, UNSHARE, NM_LOCK, FREE_ALL | internal/adapter/nfs/nlm/dispatch.go, internal/adapter/nfs/nlm/types/constants.go (NLMProc* at :60-129), internal/adapter/nfs/nlm/handlers/*.go, internal/adapter/nfs/nlm/callback/*.go, pkg/adapter/nfs/nlm.go, pkg/adapter/nfs/nlm_dispatch.go | internal/adapter/nfs/nlm: 12 _test.go; pkg/adapter/nfs/nlm_*_test.go | Experimental |
| NSM (status monitor) | NSM notify and client store | internal/adapter/nfs/nsm/dispatch.go, internal/adapter/nfs/nsm/handlers/, internal/adapter/nfs/nsm/callback/notify.go; pkg/adapter/nfs/nsm_dispatch.go | internal/adapter/nfs/nsm: 5 _test.go; pkg/adapter/nfs/nsm_client_store_test.go | Experimental |
| Portmap v2 | Portmapper registration and lookup; system portmap sidecar | internal/adapter/nfs/portmap/dispatch.go, portmap/types/constants.go, pkg/adapter/nfs/portmap.go (sysregRegistrar at :195) | internal/adapter/nfs/portmap: 6 _test.go; pkg/adapter/nfs/portmap_sysreg_race_test.go | Experimental |
| RPC layer / RPCSEC_GSS | ONC RPC message parse, AUTH_NULL/AUTH_UNIX/AUTH_GSS framing, GSS context, integrity, privacy, verifier | internal/adapter/nfs/rpc/*.go, internal/adapter/nfs/rpc/gss/{context,framework,integrity,privacy,sequence,types,verifier}.go; pkg/adapter/nfs/udp.go (UDP transport) | internal/adapter/nfs/rpc: 11 _test.go (incl. auth_fuzz_test.go); rpc/gss: 8 _test.go | Experimental |
| SMB2 command set (19) | NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE, FLUSH, READ, WRITE, QUERY_DIRECTORY, QUERY_INFO, SET_INFO, ECHO, IOCTL, CANCEL, CHANGE_NOTIFY, LOCK, OPLOCK_BREAK (DispatchTable) | internal/adapter/smb/dispatch.go:28-142 (DispatchTable), internal/adapter/smb/handlers/*.go | internal/adapter/smb: 219 _test.go; internal/adapter/smb/handlers: 156 _test.go | Production-ready for SMB 2.0.2/2.1 code paths (code + tests; not run) |
| SMB 3.x dialects (0x0300, 0x0302, 0x0311) | Signing and encryption (AES-GCM and CCM), crypto state, 3.1.1 preauth/signing rules. Constants defined at internal/adapter/smb/types/constants.go:262-278 | internal/adapter/smb/crypto_state.go, internal/adapter/smb/encryption/{ccm,gcm_encryptor,encryptor,middleware}.go, internal/adapter/smb/handlers/negotiate.go:96-104,309, session_setup.go:2138-2186, internal/adapter/smb/signing/ | internal/adapter/smb/encryption: 2 _test.go; crypto_state_conformance_test.go; encryption_required_test.go | Experimental (handler.go:165 comment: "Configurable to 0x0311 ... when SMB3 is ready"; see Concern 2) |
| SMB 1 NEGOTIATE upgrade | Accepts legacy SMB1 NEGOTIATE only to answer with SMB2 upgrade | internal/adapter/smb/response.go:1417-1431 (HandleSMB1Negotiate), internal/adapter/smb/framing.go:97-99, internal/adapter/smb/header/parser.go:101 | internal/adapter/smb tests | Experimental (negotiate only; no SMB1 file ops) |
| SMB RPC over named pipes | LSARPC, netlogon-related pipe handlers | internal/adapter/smb/rpc/lsarpc.go, rpc/pipe.go; pkg/adapter/smb/lsarpc_foreign.go | internal/adapter/smb/rpc: 3 _test.go | Experimental |
| SMB durable handles, leases, oplocks, change notify | Durable handles, lease break, oplock break, change notification registry | internal/adapter/smb/lease/*.go, internal/adapter/smb/changenotify/registry.go, internal/adapter/smb/handlers/durable_*.go, pkg/adapter/smb/lease_notifier.go, oplock_timeout_test.go | internal/adapter/smb/lease, changenotify, handlers (many _test.go, e.g. handlers/close_notify_test.go, changenotify_handler_test.go) | Experimental |
| SMB server-side auth (see section 6) | NTLMSSP, SPNEGO, Kerberos on SMB | internal/adapter/smb/auth/*.go, handlers/session_setup.go, handlers/kerberos_auth.go | see section 6 | Experimental |
| WebDAV | none found in v0.37.0 source | grep for `webdav` (case-insensitive, *.go): 5 hits, all comments or log field names (internal/logger/fields.go:21,58,152; pkg/adapter/adapter.go:88; pkg/metadata/auth_identity.go:194) | none | Unknown (no implementation) |
| SFTP | none found | same grep, no SFTP adapter directory | none | Unknown (no implementation) |
| S3 server API (protocol) | none found; S3 appears only as a block backend client (section 4) | pkg/adapter/ has only nfs, smb, sidecar; no S3 handler found | none | Unknown (no implementation) |
| FTP | none found (only an example string in a comment) | pkg/adapter/adapter.go:88 | none | Unknown (no implementation) |
| Discovery: mDNS | mDNS responder and query for the server | pkg/discovery/mdns/{responder,query,records,service,sidecar,reuseport_unix,reuseport_other}.go | pkg/discovery/mdns: 3 _test.go | Experimental |
| Discovery: WS-Discovery | WSD (Windows network discovery) responder | pkg/discovery/wsd/{responder,messages,metadata,uuid}.go; pkg/discovery/hostinfo/hostinfo.go | pkg/discovery/wsd: 3 _test.go | Experimental |
| Control-plane REST API | chi router, REST and JSON API for management (section 10) | pkg/controlplane/api/{router,server,config}.go, pkg/controlplane/api/handlers (internal/controlplane/api/handlers/*.go) | pkg/controlplane/api: 13 _test.go; internal/controlplane/api: not counted separately | Production-ready (code + tests; not run) |

Note: `pkg/adapter/` contains the adapter glue (`adapter.go`, `base.go`, `healthcheck.go`, `identity.go`, sidecars). `internal/adapter/nfs` and `internal/adapter/smb` hold the protocol code. Both trees are part of v0.37.0.

## 2. Virtual filesystem and core abstractions

Go interface inventory (207 non-test interfaces; full list in Appendix A). Key ones:

| Item | What it does (1 line) | Source path(s) | Evidence of tests | Status label |
|---|---|---|---|---|
| metadata `Store` | Composite metadata backend: 8 direct and 7 embedded interfaces (Files 20 methods, Shares 6, ServerConfig 5, Transactor 1, Transaction 4 + 7 embedded, EnumerateFileChunks, EnumerateLivePayloadIDs, CommitBlock, usage and quota methods) | pkg/metadata/store.go:430 (Store), :24 (Files), :187 (Shares), :234 (ServerConfig), :275 (Transaction), :342 (Transactor), :368 (RelaxedTransactor) | pkg/metadata/store/badger (48 _test.go), pkg/metadata/store/basestore | Production-ready |
| `LockManager` | Byte-range, oplock and lease lock management (52 methods) | pkg/metadata/lock/manager.go:28 | pkg/metadata/lock: 34 _test.go | Production-ready |
| `LocalStore` (journal) | Local data plane: WriteAt, ReadAt (with hole semantics), Commit, flush, evict (36 methods) | pkg/block/journal/localstore.go:30; impl pkg/block/journal/store.go | pkg/block/journal: 38 _test.go | Production-ready |
| `RemoteStore` | Remote block store contract: RemoteBlockStore + ChunkReader + ChunkSealer + Close + HealthCheck/Healthcheck (3 direct + 3 embedded) | pkg/block/remote/remote.go:44 | pkg/block/remote/s3 (8 _test.go), pkg/block/remote/memory (4) | Production-ready |
| `RemoteBlockStore` | PutBlock, GetBlock, GetBlockRange, DeleteBlock, WalkBlocks (5 methods) | pkg/block/remote/remote.go:72 | as above | Production-ready |
| `ChunkReader` / `ChunkSealer` | ReadChunk / SealChunk (1 method each) | pkg/block/remote/remote.go:125, :148 | as above | Production-ready |
| Engine `Store` | Block engine composed over metadata and remote (BlockStoreConfig, Store struct) | pkg/block/engine/engine.go:18, :68 | pkg/block/engine: 83 _test.go | Production-ready |
| `Transform` (middleware) | Per-chunk compression or encryption decorator (2 methods) | pkg/block/middleware/middleware.go:37; compression/decorator.go:32; encryption/decorator.go:34 | pkg/block/middleware/compression: 7; encryption: 12 _test.go | Experimental |
| `KeyProvider` | Encryption key source, local or KMIP (4 methods) | pkg/block/middleware/encryption/keyprovider/provider.go:30; local.go:77; kmip.go:46 | test/kmip (3 files, PyKMIP in CI) | Experimental |
| `Adapter` | Protocol server contract: Serve, SetRuntime, Stop (6 methods) | pkg/adapter/adapter.go:30 | pkg/adapter: adapter_interface_test.go, base_stop_test.go | Production-ready |
| `Translator` | Identity translation for auth (2 methods) | pkg/auth/auth.go:60 | pkg/auth (kerberos, sid) | Experimental |
| `IdentityProvider` | LDAP and Kerberos identity source (3 methods) | pkg/identity/identity.go:73 | pkg/identity/ldap: 4 _test.go | Experimental |
| `Service` (sidecar) | Start and Stop for adapter sidecars (3 methods) | pkg/adapter/sidecar/sidecar.go:47 | pkg/adapter/sidecar/sidecar_test.go | Production-ready |

## 3. Metadata stores

| Item | What it does (1 line) | Source path(s) | Evidence of tests | Status label |
|---|---|---|---|---|
| Badger (persistent) | Primary and only file-metadata backend. Badger v4 KV, MVCC transactions, chunk index, durable handles, client store, lock store | pkg/metadata/store/badger/store.go:298 (NewBadgerMetadataStore), :788 (WithDefaults), :810 (WithDefaultsAndCaches), files.go, shares.go, objects.go, locks.go, durable_handles.go, clients.go, quota_counters.go, xattr.go | pkg/metadata/store/badger: 48 _test.go, incl. badger_conformance_test.go, badger_integration_test.go | Production-ready |
| Badger in-memory variant | Same Badger engine with in-memory option (`NewInMemoryBadgerMetadataStore`) | pkg/metadata/store/badger/store.go:794 | pkg/metadata/store/badger tests; test/posix/results/memory-pjdfstest-*.txt | Experimental (naming in results suggests a "memory" store; no separate memory metadata store found) |
| Memory metadata store (separate) | None found as a separate backend | grep for `package memory` under pkg/ finds only pkg/block/remote/memory/store.go:2 (block store, not metadata) | none | Unknown (none found) |
| Postgres / SQLite | Used for the control-plane database (users, shares, adapters, settings), not for file metadata. Driver: gorm postgres and glebarez/sqlite | pkg/controlplane/store/gorm.go:14-15, :248 (sqlite.Open), :251 (postgres.Open) | pkg/controlplane/store: 23 _test.go; .github/workflows/tests.yml ("Start PostgreSQL and PyKMIP") | Production-ready (control-plane DB only) |
| basestore | Shared helpers: capabilities, handle, quota cache | pkg/metadata/store/basestore/{capabilities,handle,quota}.go | pkg/metadata/store/basestore: 1 _test.go (quota_test.go) | Production-ready |

## 4. Data, block and payload storage backends

| Item | What it does (1 line) | Source path(s) | Evidence of tests | Status label |
|---|---|---|---|---|
| Local tier: journal | Log-structured local data store: segments, shards, record headers, index, recovery, repack, GC, cold seeding, evict | pkg/block/journal/{store,segment,record,index,shard,flush,evict,gc,repack,recovery,cold,format,state,localstore}.go | pkg/block/journal: 38 _test.go | Production-ready |
| Local filesystem backend (separate) | None found as a separate "fs" block backend. Local bytes are held by the journal | no `fs` backend directory under pkg/block | none | Unknown (none found) |
| Remote: S3 | S3-compatible object store client using aws-sdk-go-v2 (PutBlock, GetBlock, GetBlockRange, DeleteBlock, WalkBlocks, ReadChunk, SealChunk) | pkg/block/remote/s3/store.go (Config :73, Store :107) | pkg/block/remote/s3: 8 _test.go (call_deadline_test.go, checksum_config_test.go, ds3_consistency_probe_test.go). docker-compose.yml runs localstack 4.13.1 | Production-ready |
| Remote: memory | In-memory remote block store for tests | pkg/block/remote/memory/store.go | pkg/block/remote/memory: 4 _test.go | Production-ready (test backend) |
| Block codec | Block framing (blockcodec) with Sealer interface | pkg/block/blockcodec/codec.go:42 | pkg/block/blockcodec (no test count taken) | Experimental |
| Content chunking | Chunker and carver for CAS packing | pkg/block/chunker/, pkg/block/carver/ | not counted per dir | Experimental |
| Compression middleware | Per-chunk compression decorator (`codec` interface) | pkg/block/middleware/compression/{codec,decorator}.go | pkg/block/middleware/compression: 7 _test.go | Experimental |
| Encryption at rest | AEAD per-chunk encryption with local or KMIP key providers | pkg/block/middleware/encryption/{decorator,keyprovider/{provider,local,kmip}}.go | pkg/block/middleware/encryption: 12 _test.go; test/kmip: 3 files | Experimental |

## 5. Caching, write-back, WAL and offload

| Item | What it does (1 line) | Source path(s) | Evidence of tests | Status label |
|---|---|---|---|---|
| Read cache | LRU-style block cache with prefetch and sequence tracking (`Cache`, `NewCache`, `newCacheNoWorkers`) | pkg/block/engine/cache.go:74, :96-173 (cacheEntry, seqTracker, prefetchReq), pkg/block/engine/readahead.go (raState) | pkg/block/engine: 83 _test.go | Production-ready |
| Metadata share caches | Generic generation cache and share cache | pkg/metadata/store/internal/gencache/cache.go, internal/sharecache/cache.go | gencache/cache_test.go; badger share_read_cache_test.go | Production-ready |
| NFS duplicate request cache (DRC) | NFS request replay cache, including v4.0 variant | pkg/adapter/nfs/drc.go, drc_v40.go; internal/adapter/nfs/rpc (replay) | pkg/adapter/nfs/drc_test.go, drc_v40_test.go, drc_decorator_test.go | Production-ready |
| Write-back buffering | `WriteAt` buffers dirty writes and never fsyncs; `Commit` is separate | pkg/block/journal/store.go:518 (WriteAt), :560 (WriteVersion); pkg/block/journal/flush.go | pkg/block/journal: 38 _test.go | Production-ready |
| WAL-like segment log | Append-only segment records with recovery and corruption ranges | pkg/block/journal/{record,segment,recovery,shard}.go (CorruptRangeError record.go:149) | pkg/block/journal: 38 _test.go | Production-ready |
| Offloader (naming) | No component named "offloader" found. The equivalent upload path is the remote sync: RemoteSync, SyncQueue, syncer, HealthMonitor, and engine flush/carve | pkg/block/engine/syncer.go:25 (RemoteSync), sync_queue.go:22 (SyncQueue), sync_health.go:35 (HealthMonitor), flush.go, flush_closure.go, warm.go | pkg/block/engine: 83 _test.go | Production-ready (UNVERIFIED that this is the intended "offloader") |
| Eviction | Local tier eviction to remote, `EvictResult` | pkg/block/journal/evict.go:27; pkg/block/engine (evict API) | pkg/block/journal tests | Production-ready |
| Garbage collection | Mark and sweep of unreferenced blocks, reconcile, reclaim, orphan reclaim, compaction | pkg/block/gc/{gc,gc_block,reconcile,orphan_reclaim,compaction,sweepguard}.go; pkg/block/journal/gc.go, repack.go | pkg/block/gc: 13 _test.go | Production-ready |
| Cold tier and warm | Cold seeding of local tier; warm-up jobs | pkg/block/journal/cold.go, store.go:706 (ColdSeed); pkg/block/engine/warm.go; pkg/controlplane/runtime/shares/cold_seed.go | pkg/block/engine tests | Experimental |

## 6. Authentication

| Item | What it does (1 line) | Source path(s) | Evidence of tests | Status label |
|---|---|---|---|---|
| AUTH_NULL and AUTH_UNIX (NFS) | Anonymous and UNIX UID/GID credentials, parsed to identity | internal/adapter/nfs/auth/unix.go (UnixTranslator), auth_context.go, advertised_flavors.go (AdvertisedAuthFlavors, l.41) | internal/adapter/nfs/auth: 8 _test.go (unix_test.go, auth_context_test.go, advertised_flavors_test.go) | Production-ready |
| RPCSEC_GSS / Kerberos (NFS) | GSS context, integrity and privacy services on NFS RPC; Kerberos service level policy | internal/adapter/nfs/rpc/gss/*.go, internal/adapter/nfs/auth/kerberos_level.go:8-36, pkg/auth/kerberos/{provider,keytab,identity,doc}.go, internal/auth/kerberos/{service,gsswrap,replay}.go | internal/auth/kerberos: 4 _test.go (gsswrap_test.go, pac_test.go, replay_test.go); pkg/auth/kerberos: 2; test/integration/kerberos (build tag integration; 11 files in test/integration); test/pcap-corpus/kerberos | Experimental |
| NTLMv2 (SMB) | NTLMSSP negotiate, challenge, authenticate, NTLMv2 validation, MIC | internal/adapter/smb/auth/ntlm.go (BuildChallenge l.368, ParseAuthenticate l.658, ValidateNTLMv2Response l.853, MIC l.1011-1102); wired from internal/adapter/smb/handlers/session_setup.go:820, :1143, :1314, :1402 | internal/adapter/smb/auth: 7 _test.go (ntlm_test.go, ntlmv2_crossvalidation_test.go, ntlm_mic_test.go) | Experimental |
| SPNEGO (SMB) | SPNEGO token wrapping for NTLM and Kerberos mech negotiation | internal/adapter/smb/auth/spnego.go; session_setup.go:333, :558, :757 (auth.Parse) | spnego_test.go, spnego_roundtrip_test.go, spnego_mechlistmic_test.go | Experimental |
| Kerberos (SMB) | Kerberos session setup on SMB | internal/adapter/smb/handlers/kerberos_auth.go (connDialect default 0x0300 at :466) | handlers tests (kerberos-tagged test files) | Experimental |
| Netlogon / machine account | Netlogon secure channel, join, password rotation, secret store | internal/auth/netlogon/{authenticator,credential,discovery,join,online,password,securechannel,secretstore,sid,status}.go; CLI `dfsctl netlogon`, `dfs netlogon test` | internal/auth/netlogon: 10 _test.go | Experimental |
| LDAP identity | LDAP principal resolution and group lookup (go-ldap v3) | pkg/identity/ldap/provider.go (conn interface :42), config.go, resolve_principal.go | pkg/identity/ldap: 4 _test.go | Experimental |
| JWT (control-plane API) | Bearer JWT for REST login, refresh, /me (golang-jwt v5) | pkg/controlplane/api/router.go, server.go, config.go (mention of jwt); routes `/api/v1/auth/login|refresh|me` | pkg/controlplane/api: 13 _test.go | Production-ready (code + tests; not run) |
| API tokens / API keys | None found (grep `apikey|api_key|APIKey` in pkg/controlplane/api: no code hits, README only) | pkg/controlplane/api/README.md (mention) | none | Unknown (none found) |
| Local user passwords | Password change and reset via API and CLI (`dfsctl user password`, `change-password`; route `/users/{username}/password`) | cmd/dfsctl/commands/user/password.go, change_password.go; pkg/controlplane/api routes | cmd/dfsctl tests (login_test.go, identityprovider_test.go) | Experimental (hashing scheme UNVERIFIED) |

## 7. Authorization (share permissions, ACLs, identity mapping, squash)

| Item | What it does (1 line) | Source path(s) | Evidence of tests | Status label |
|---|---|---|---|---|
| Share-level permissions (NFS) | Per-share access check for UID, GID, anonymous and SID callers | internal/adapter/nfs/auth/share_permission.go (l.43-97), share_permission_sid_test.go | internal/adapter/nfs/auth: share_permission_test.go, share_permission_sid_test.go | Production-ready |
| Export access and auth policy | Decides export access per auth flavor; refuses weak flavors on Kerberos shares | internal/adapter/nfs/auth/export_access.go (l.32-54) | export_access_test.go; pkg/adapter/nfs/v3_export_auth_policy_test.go | Production-ready |
| Share permissions (SMB) | SID-based share permission resolver on tree connect | internal/adapter/smb/handlers/tree_connect.go:563 (sidSharePermissionResolver) | internal/adapter/smb/handlers tests | Experimental |
| SMB DACL and security descriptors | DACL enforcement on create and query security | internal/adapter/smb/handlers/security.go:155 (DirectorySIDBridge), create_dacl_enforcement_test.go, create_doc_perms_test.go | handlers tests | Experimental |
| Permission store and API | User, group and SID permission grants per share | pkg/controlplane/store (PermissionStore, 17 methods, store/interface.go:278); routes `/shares/{name}/permissions/users|groups|sids`; CLI `dfsctl share permission grant|list|revoke` | pkg/controlplane/store: 23 _test.go; pkg/controlplane/api: quota_routes_test.go and others | Production-ready |
| Identity mapping (UID/GID) | Static mapper, identity-mapping store, reverse resolver | pkg/adapter/nfs/identity/{mapper,static}.go; pkg/identity/{resolver,store,cache}.go; routes `/identity-mappings` | pkg/adapter/nfs/identity: mapper_test.go, static_test.go; pkg/identity tests | Production-ready |
| SID mapping | SID to UID mapping; well-known SIDs | pkg/auth/sid/{sid,mapper,wellknown}.go; routes `/sid-mappings`; CLI `dfsctl idmap sid ...` | pkg/auth tests | Experimental |
| Squash (root and anonymous mapping) | Squash handling appears in auth context and handler helpers (term present in 4 files) | internal/adapter/nfs/auth/auth_context.go, internal/adapter/nfs/mount/handlers/constants.go, internal/adapter/nfs/v3/handlers/auth_helper.go, internal/adapter/nfs/v4/handlers/helpers.go | internal/adapter/nfs/auth tests | Experimental (exact squash modes UNVERIFIED) |
| Netgroups | Host and network groups for export ACLs, with DNS cache | pkg/controlplane/runtime/netgroups.go (dnsResolver :57, newDNSCache :63); routes `/netgroups`; CLI `dfsctl netgroup ...` | pkg/controlplane/runtime tests (netgroups tests) | Production-ready |
| Quotas (per share and per identity) | Share quota and per-user/per-group quotas; usage counters | pkg/controlplane/store (QuotaStore, 10 methods, store/interface.go:236); pkg/metadata/store/badger/quota_counters.go; routes `/shares/{name}/quotas/{scope}[/{id}]`; CLI `dfsctl quota` | pkg/metadata/store/badger/quota_counters_test.go; pkg/controlplane/api: quota_routes_test.go | Production-ready |

## 8. Share and export management

| Item | What it does (1 line) | Source path(s) | Evidence of tests | Status label |
|---|---|---|---|---|
| Share CRUD and lifecycle | Create, get, list, update, delete, enable, disable shares; share status | pkg/controlplane/store (ShareStore 15 methods, store/interface.go:171); pkg/controlplane/runtime/shares/service.go (ShareStore :282); routes `/shares`, `/shares/{name}`, `/{name}/disable|enable|status`; CLI `dfsctl share *` | pkg/controlplane/runtime/shares tests; pkg/controlplane/api tests | Production-ready |
| Per-share NFS export config | NFS-specific share options | routes `/shares/{name}/adapters/nfs/config` (GET, PATCH); CLI `dfsctl share nfs-config show|set` | pkg/controlplane/api tests | Experimental |
| Adapter enable and settings | Enable, disable, edit protocol adapters and their settings (nfs, smb); defaults and reset | pkg/controlplane/models/adapter_settings.go (SMB defaults, :160, :299); pkg/controlplane/store/adapters.go; routes `/adapters`, `/adapters/{type}`, `/settings`; CLI `dfsctl adapter *` | pkg/controlplane/store: 23 _test.go | Production-ready |
| Share snapshots | Create, list, show, restore, remove snapshots per share | pkg/snapshot (7 prod files, 6 test files); pkg/controlplane/store (SnapshotStore 9 methods, store/interface.go:561); routes `/shares/{name}/snapshots[...]`; CLI `dfsctl share snapshot *` | pkg/snapshot: 6 _test.go | Experimental |
| Snapshot policies | Scheduled snapshot policy per share, run on demand | pkg/controlplane/store (SnapshotPolicyStore 5 methods, :638); routes `/shares/{name}/snapshot-policy` (PUT, GET, DELETE, POST /run); pkg/controlplane/runtime/snapshotsched | pkg/controlplane/runtime tests | Experimental |
| Trash / recycle bin | List, restore, empty trash per share | pkg/metadata/trash.go:50 (TrashPolicy); pkg/controlplane/runtime/trash/service.go; routes `/shares/{name}/trash[/restore|/empty|/status]`; CLI `dfsctl trash *` | trash tests in pkg/controlplane/runtime | Experimental |
| Mounts | List and manage client mounts (`/mounts`), `dfsctl share mount|unmount|list-mounts` | cmd/dfsctl/commands/share/mount.go, unmount.go, list_mounts.go; routes `/mounts` | not counted per item | Experimental |
| Grace period | NFS grace status and end-of-grace control | pkg/adapter/nfs/grace_coordinator.go; routes `/grace` (POST /end, GET /api/v1/grace); CLI `dfsctl grace ...` | pkg/adapter/nfs/grace_coordinator_test.go | Production-ready |
| Client sessions and eviction | List, disconnect and destroy client sessions | routes `/clients`, `/clients/{id}`, `/clients/{id}/sessions`; CLI `dfsctl client ...` | pkg/controlplane/api tests | Production-ready |

## 9. CLI commands

Binaries: `dfs` (server daemon, cmd/dfs), `dfsctl` (admin client, cmd/dfsctl), `dfsbench` (cmd/bench), `dt` (test harness, cmd/dt), `gendocs` (cmd/gendocs; no `Use:` string matched, UNVERIFIED).

`dfs` (cmd/dfs/commands/root.go and subcommands):
- `start`, `stop`, `status`, `init`, `logs`, `migrate`, `version`, `completion [bash|zsh|fish|powershell]`
- `config` with `show`, `validate`, `edit`, `schema` (cmd/dfs/commands/config/*.go)
- `netlogon` with `test` (cmd/dfs/commands/netlogon_cmd.go)

`dfsctl` (cmd/dfsctl/commands/root.go and subcommands):
- Top: `login`, `logout`, `switch-user <username>`, `status`, `version`, `completion`
- `context`: `current`, `list`, `remove <name>`, `rename <old> <new>`, `use <name>`
- `adapter`: `list`, `enable <type>`, `disable <type>`, `edit <type>`, `settings <type>` with `nfs`, `smb`, `show`, `update`, `reset`
- `client`: `list`, `disconnect <client-id>`, `sessions list <client-id>`, `sessions destroy <client-id> <session-id>`
- `grace`: `status`, `end`
- `group`: `create`, `edit <name>`, `get <name|id>`, `list`, `remove <name|id>`, `add-user <group> <username>`, `remove-user <group> <username>`
- `identity-provider`: `list`, `get <ldap|kerberos>`, `set <ldap|kerberos> --config '<json>'`, `test <ldap|kerberos> --config '<json>'`, `configure kerberos`
- `idmap`: `add`, `list`, `remove`, `sid`, `sid list`, `sid remove <sid>`
- `netgroup`: `create`, `list`, `show <name>`, `add-member <name>`, `remove-member <name>`, `remove <name>`
- `netlogon`: `status`, `rotate`
- `quota`: `set <share>`, `list <share>`, `remove <share>`
- `settings`: `get <key>`, `list`, `set <key> <value>`
- `share`: `create`, `edit <name>`, `enable <name>`, `disable <name>`, `list`, `show <name>`, `remove <name>`, `mount [share] [mountpoint]`, `unmount [mountpoint]`, `list-mounts [share]`, `warm <name>`, `nfs-config` (`show <name>`, `set <name>`)
  - `share permission`: `grant <share>`, `list <share>`, `revoke <share>`
  - `share snapshot`: `create <share>`, `list <share>`, `show <share> <id>`, `restore <share> <id>`, `remove <share> <id>`
  - `share snapshot-policy`: `set <share>`, `show <share>`, `list`, `run <share>`, `remove <share>`
- `store`: `check [share]`
  - `store block`: `add`, `list`, `edit <name>`, `remove <name>`, `health`, `stats`, `evict`, `gc <share>`, `gc-status <share>`, `audit-refcounts <share>`, `reclaim`, `reconcile`
  - `store metadata`: `add`, `list`, `edit <name>`, `remove <name>`, `health`, `recompute-usage <share>`
- `system`: `drain-uploads`
- `trash`: `list <share>`, `restore <share> <bin-path>`, `empty <share>`, `status <share>`
- `user`: `create`, `list`, `get <username|id>`, `edit <username>`, `remove <username|id>`, `password <username>`, `change-password`

`dfsbench` (cmd/bench/main.go): benchmark harness (fio across DittoFS and competitors).

`dt` (cmd/dt): `run SUITE|GROUP[/CELL]`, `plan`, `list`, `report [RUN...]`, `history [SUITE[/TEST]]`, `history prune SUITE`, `history diff [A B]`, `import FILE.md KNOWN.yaml`, `baseline SUITE/CELL [RUN]`, `docs [--check]`, `doctor`.

## 10. Management and control-plane REST API

Source: pkg/controlplane/api/router.go (174 route registrations; `ROUTE` below is a mount prefix). Listing is grouped by mount. Methods are as registered.

- `/debug/pprof`: GET `/`, `/cmdline`, `/profile`, `/symbol`, POST `/symbol`, GET `/trace`
- `/health`: GET `/`, GET `/ready`
- `/api/v1/auth`: POST `/login`, POST `/refresh`, GET `/me`
- `/api/v1/users/me/password`: POST `/`
- `/api/v1/users`: POST `/`, GET `/`, GET `/{username}`, PUT `/{username}`, DELETE `/{username}`, POST `/{username}/password`
- `/api/v1/groups`: POST `/`, GET `/`, GET `/{name}`, PUT `/{name}`, DELETE `/{name}`, GET `/{name}/members`, POST `/{name}/members`, DELETE `/{name}/members/{username}`
- `/api/v1/shares`: POST `/`, GET `/`, GET `/{name}`, PUT `/{name}`, DELETE `/{name}`, GET `/{name}/status`, POST `/{name}/disable`, POST `/{name}/enable`
- `/api/v1/shares/{name}/snapshots`: POST `/`, GET `/`, GET `/{id}`, DELETE `/{id}`, POST `/{id}/restore`
- `/api/v1/shares/{name}/snapshot-policy`: PUT `/`, GET `/`, DELETE `/`, POST `/run`
- `/api/v1/shares/{name}/trash`: GET `/`, POST `/restore`, POST `/empty`, GET `/status`
- `/api/v1/shares/{name}/adapters/nfs/config`: GET `/`, PATCH `/`
- `/api/v1/shares/{name}/quotas`: GET `/`; `/{scope}`: GET, PUT, DELETE; `/{scope}/{id}`: GET, PUT, DELETE
- `/api/v1/shares/{name}/permissions`: GET `/`; `/users/{username}`: PUT, DELETE; `/groups/{groupname}`: PUT, DELETE; `/sids/{sid}`: PUT, DELETE
- `/api/v1/shares/{name}/blockstore`: GET `/stats`, POST `/evict`, POST `/warm`, GET `/warm/{job_id}`, POST `/gc`, GET `/gc/{job_id}`, GET `/gc-status`
- `/api/v1/shares/{name}/audit`: POST `/refcounts`, POST `/manifest`; `/usage`: POST `/recompute`
- `/api/v1/snapshot-policies`: GET `/`
- `/api/v1/blockstore`: GET `/stats`, POST `/evict`, GET `/reconcile-report`, POST `/reconcile/reclaim`
- `/api/v1/store/block`: POST `/`, GET `/`, GET `/{name}`, PUT `/{name}`, DELETE `/{name}`, GET `/{name}/health`, GET `/{name}/status`
- `/api/v1/store/metadata`: POST `/`, GET `/`, GET `/{name}`, PUT `/{name}`, DELETE `/{name}`, GET `/{name}/health`, GET `/{name}/status`
- `/api/v1/adapters`: GET `/ports`, GET `/`, POST `/`; `/{type}`: GET `/`, PUT `/`, DELETE `/`, GET `/status`
- `/api/v1/settings`: GET `/`, PUT `/`, PATCH `/`, GET `/defaults`, POST `/reset`
- `/api/v1/mounts`: GET `/`
- `/api/v1/clients/{id}/sessions`: GET `/`, DELETE `/{sid}`
- `/api/v1/grace`: POST `/end`
- `/api/v1/netgroups`: POST `/`, GET `/`, GET `/{name}`, DELETE `/{name}`, POST `/{name}/members`, DELETE `/{name}/members/{id}`
- `/api/v1/identity-mappings`: GET `/`, POST `/`, DELETE `/{principal}`, DELETE `/by-provider/{provider}/{principal}`, GET `/users/{username}`
- `/api/v1/sid-mappings`: GET `/`, DELETE `/{sid}`
- `/api/v1/system`: POST `/drain-uploads`
- `/api/v1/settings` (store-backed): GET `/`, GET `/{key}`, PUT `/{key}`, DELETE `/{key}`
- `/api/v1/identity-providers`: GET `/`, GET `/{type}/config`, PUT `/{type}/config`, POST `/{type}/test`
- `/api/v1/netlogon`: GET `/status`, POST `/rotate`
- `/api/v1/clients`: GET `/`, DELETE `/{id}`
- `/api/v1/durable-handles`: GET `/`, DELETE `/{id}`

Note: `GET /api/v1/grace` is listed as a `/health`-section line in the regex output; it is registered under `/api/v1` per the extraction order. Exact mounting UNVERIFIED for this one route.

## 11. Configuration

- Format: YAML (docker/config.yaml; viper v1.21.0 in go.mod). Schema generator: `dfs config schema` (cmd/dfs/commands/config/schema.go, invopop/jsonschema).
- Top-level keys in the config struct (pkg/config/config.go, fields with yaml or mapstructure tags): `logging`, `shutdown_timeout`, `database`, `controlplane`, `admin`, `kerberos`, `blockstore`, `metadata`, `gc`, `integrity`, `snapshot`, `metrics`, `identity`, `ldap`.
- Example file top-level keys (docker/config.yaml): `logging`, `controlplane`, `database`, `blockstore`.
- Other config sources: pkg/config/{defaults,validation,renamed_keys,init,blockstore,metadata,metrics}.go. `renamed_keys.go` exists, so key migrations are handled.
- Settings in DB: adapter and share settings live in the control-plane DB (section 8), not only in the file.
- Example path for a key: `blockstore` (see docker/config.yaml). Sub-key shapes were not enumerated (mechanical limit).

## 12. Deployment

| Item | What it does | Source path(s) | Status label |
|---|---|---|---|
| Dockerfile (multi-stage) | Build stage `golang:1.26.10-alpine`, runtime `alpine:3.21`; EXPOSE 12049/tcp (NFS), 12445/tcp (SMB), 8080/tcp (API), 9090/tcp (metrics), 5353/udp (mDNS), 3702/udp (WSD), 5357/tcp (WSD HTTP); ENTRYPOINT `/app/dfs` | Dockerfile | Production-ready (static evidence) |
| Dockerfile.goreleaser | Runtime-only image, `alpine:3.21`, same EXPOSE and ENTRYPOINT | Dockerfile.goreleaser | Production-ready (static evidence) |
| Dockerfile.prebuilt | Runtime-only image for prebuilt binaries | Dockerfile.prebuilt | Production-ready (static evidence) |
| docker-compose.yml | Services: `dittofs` (image dittofs:compose), `bootstrap` (curlimages/curl 8.11.1), `localstack` (localstack 4.13.1, S3 test backend), volumes `dittofs-state`, `dittofs-metadata`, `dittofs-journal` | docker-compose.yml; docker/bootstrap.sh; docker/config.yaml | Experimental (not run) |
| goreleaser | Builds for linux, darwin, windows x amd64, arm64 (windows excluded for some build IDs) | .goreleaser.yml | Production-ready (static evidence) |
| Release signing | cosign keyless OIDC signing in release workflow | .github/workflows/release.yml | Production-ready (static evidence) |
| Helm chart | `dittofs-operator` chart v0.1.0 / appVersion 0.1.0 | k8s/dittofs-operator/chart/{Chart.yaml,values.yaml,templates/*.yaml,crds/dittoservers.yaml} | Experimental (version 0.1.0) |
| Kubernetes operator | Operator for CRD `DittoServer` (group `dittofs.dittofs.com`, plural `dittoservers`), own Go module with 22 prod and 24 test .go files | k8s/dittofs-operator/{config/crd/bases/dittofs.dittofs.com_dittoservers.yaml, config/rbac/*.yaml, config/samples/*.yaml, docs/*.md, Dockerfile, Makefile} | Experimental |
| k8s samples and AD | Samba AD DC test manifests for Kerberos testing | k8s/samba-ad-dc/*.yaml | Experimental (test-only) |
| systemd | Unit file `dfs.service` | scripts/packaging/dfs.service | Experimental (static evidence) |
| Nix | Flake with lock file and hash-update workflow | flake.nix, flake.lock, .github/workflows/nix-update-hash.yml | Experimental |
| Makefile | Targets: setup-hooks, check-hooks, fmt, lint, vet, vulncheck, vulncheck-main, vulncheck-operator, build, bench-phase12, bench-blockstore | Makefile | Production-ready (static evidence) |

## 13. Observability

| Item | What it does | Source path(s) | Status label |
|---|---|---|---|
| Prometheus metrics (31 names) | Namespace prefix in `Namespace` constant; subsystems and names below | pkg/metrics/instruments.go | Production-ready |
| Metric names | adapter_requests_total, adapter_request_duration_seconds, adapter_connections_total, adapter_connections_closed_total, auth_attempts_total, auth_failures_total, localstore_backpressure_total, localstore_backpressure_wait_seconds, localstore_evictions_total, localstore_evicted_bytes_total, gc_runs_total, gc_running, gc_last_run_timestamp_seconds, gc_swept_objects_total, gc_freed_bytes_total, gc_duration_seconds, gc_stranded_rows_reaped_total, snapshot_operations_total, snapshot_duration_seconds, datapath_uploads_total, datapath_upload_duration_seconds, datapath_upload_bytes, datapath_uploads_inflight, datapath_upload_queue_depth, datapath_upload_window, datapath_upload_goodput_bytes_per_second, datapath_rehash_duration_seconds, datapath_local_corruption_total, datapath_remote_corruption_total, datapath_self_heal_total, datapath_block_range_reads_total, datapath_block_range_read_bytes_total | pkg/metrics/instruments.go | Production-ready |
| Metrics HTTP endpoint | Exposed port 9090 (Dockerfile EXPOSE); collectors in pkg/metrics/collectors.go, metrics.go | pkg/metrics/metrics.go, collectors.go | Production-ready |
| Health endpoints | `GET /health/`, `GET /health/ready` on the control-plane API; per-adapter health in pkg/adapter/healthcheck.go and nfs/healthcheck.go, smb/healthcheck.go | pkg/controlplane/api/router.go; pkg/health/{types,cache}.go | Production-ready |
| pprof | `/debug/pprof/` and cmdline, profile, symbol, trace routes | pkg/controlplane/api/router.go | Experimental (debug surface) |
| Logging | Structured logging package with field keys (protocol, username, ...); log rotation via gopkg.in/natefinch/lumberjack.v2 in go.mod | internal/logger/logger.go, internal/logger/fields.go | Production-ready |
| Tracing | None found. OpenTelemetry appears only as indirect module requirements in go.mod (go.opentelemetry.io/otel v1.47.0, indirect) | go.mod | Unknown (none found) |

## 14. Security mechanisms

| Item | What it does | Source path(s) | Status label |
|---|---|---|---|
| TLS | Shared TLS config helper used by 3 non-test files; NFS TLS test | internal/tlsconfig/tlsconfig.go, pkg/adapter/nfs/tls_test.go | Experimental |
| Encryption at rest | Per-chunk AEAD (section 4), key from local file or KMIP server | pkg/block/middleware/encryption/*.go | Experimental |
| SMB wire encryption | AES-GCM and AES-CCM per session (smb 3.x) | internal/adapter/smb/encryption/*.go | Experimental |
| Kerberos and RPCSEC_GSS | Integrity and privacy on NFS; Kerberos for SMB | section 6 | Experimental |
| Secret scanning (CI) | gitleaks 8.30.1 on push and PR, config .gitleaks.toml | .github/workflows/secret-scan.yml, .gitleaks.toml | Production-ready (static evidence) |
| Static analysis (CI) | CodeQL workflow | .github/workflows/codeql.yml | Production-ready (static evidence) |
| Vulnerability check | govulncheck targets for main and operator modules | Makefile (vulncheck, vulncheck-main, vulncheck-operator) | Production-ready (static evidence) |
| Release signing | cosign keyless | .github/workflows/release.yml | Production-ready (static evidence) |
| Pre-commit hooks | Git hook setup targets and githooks dir | Makefile (setup-hooks, check-hooks), .githooks/ | Production-ready (static evidence) |
| Secret handling in code | Hardcoded secrets not reviewed; `.envrc` present | .envrc | UNVERIFIED |

## 15. Testing infrastructure

Counts are `_test.go` files per directory, from the mechanical scan. Build tags are from `//go:build` lines.

| Test type | Path | Count and evidence | Status label |
|---|---|---|---|
| Unit tests (Go) | pkg/, internal/, cmd/ | 1,318 test files with `Test*` funcs across repo; many have no build tag | Production-ready (code present; not run) |
| E2E tests | test/e2e | 100 files; 66 files tagged `e2e`; 3 files tagged `e2e && linux`, 1 `e2e && stress` | Experimental (requires root, NFS/SMB clients; see tests.yml) |
| Integration tests | test/integration | 11 _test.go; 39 repo files tagged `integration`; Kerberos sub-dir | Experimental |
| Kerberos integration | test/integration/kerberos, test/pcap-corpus/kerberos | Samba AD DC test manifests in k8s/samba-ad-dc | Experimental |
| AD DC tests | build tag `ad_dc` | 9 files | Experimental |
| pjdfstest (POSIX conformance) | test/posix (known.yaml, README.md, results/*.txt, POSIX_RESULTS.md) | Results files for badger and memory variants (2026-01) | Experimental |
| NFS conformance | test/nfs-conformance (2 files), test/nfs-mount (20 files), .github/workflows/nfs-knfsd-baseline.yml | Kernel knfsd baseline in CI | Experimental |
| SMB conformance | test/smb-conformance (11 files) | Non-Go | Experimental |
| Fuzz tests | internal/adapter/nfs/rpc/auth_fuzz_test.go (Go fuzz); test/smbfuzz (17 prod + 7 test .go); test/fuzz (1 non-Go file) | 1 Go Fuzz func total | Experimental |
| Benchmarks | 42 files with `Benchmark*`; bench/ (1 Go file); cmd/bench (dfsbench); Makefile bench-phase12, bench-blockstore | | Experimental |
| KMIP tests | test/kmip (3 files); PyKMIP started in tests.yml | | Experimental |
| Crash tests | test/crash (3 files) | non-Go | Experimental |
| Scenario tests | test/scenarios (56 files) | non-Go | Experimental |
| Harness (dt) | test/harness (160 files), cmd/dt | test runner and known-issue tracking | Experimental |
| Client tests | test/clients (5 files) | non-Go | Experimental |
| PCAP corpus | test/pcap-corpus (20 files) | Wire captures | Experimental |
| Spec citations | test/spec-citations (10 files, 1 .go) | RFC citation checks | Experimental |
| Operator tests | k8s/dittofs-operator (24 test .go) | separate module | Experimental |
| CI workflows | .github/workflows: tests.yml (matrix, PostgreSQL, PyKMIP, NFS/SMB clients, envtest, codecov), nfs-knfsd-baseline.yml, codeql.yml, secret-scan.yml, release.yml, combined-tree.yml, ci-health.yml, pr-title.yml, nix-update-hash.yml, assign-reviewers.yml, close-linked-issues.yml | .github/workflows/*.yml | Production-ready (static evidence) |

## 16. Direct Go dependencies (go.mod)

go.mod declares 168 module requirements (regex count). Direct requirements (no `// indirect`) count is 43. Full direct list, with versions, from go.mod:

- github.com/rasky/go-xdr v0.0.0-20170124162913-1a41d1a06c93
- github.com/aws/aws-sdk-go-v2 v1.48.0
- github.com/aws/aws-sdk-go-v2/config v1.33.19
- github.com/aws/aws-sdk-go-v2/credentials v1.21.1
- github.com/aws/aws-sdk-go-v2/service/s3 v1.114.10
- github.com/aws/smithy-go v1.28.9
- github.com/dgraph-io/badger/v4 v4.9.6
- github.com/gemalto/kmip-go v0.1.0
- github.com/glebarez/sqlite v1.11.0
- github.com/go-chi/chi/v5 v5.5.0
- github.com/go-ldap/ldap/v3 v3.4.15
- github.com/go-playground/validator/v10 v10.30.6
- github.com/golang-jwt/jwt/v5 v5.3.1
- github.com/hirochachacha/go-smb2 v1.1.0
- github.com/invopop/jsonschema v0.14.0
- github.com/jcmturner/gofork v1.7.6
- github.com/jcmturner/gokrb5/v8 v8.4.4
- github.com/manifoldco/promptui v0.9.0
- github.com/oiweiwei/go-msrpc v1.6.6
- github.com/oiweiwei/gokrb5.fork/v9 v9.0.8
- github.com/oklog/ulid/v2 v2.1.2
- github.com/olekukonko/tablewriter v1.1.5
- github.com/pierrec/lz4/v4 v4.1.33
- github.com/prometheus/client_golang v1.25.0
- github.com/spf13/cobra v1.10.2
- github.com/spf13/viper v1.21.0
- github.com/testcontainers/testcontainers-go v0.45.0
- golang.org/x/sync v0.25.0
- golang.org/x/term v0.48.0
- gopkg.in/natefinch/lumberjack.v2 v2.2.1
- gorm.io/driver/postgres v1.6.3
- gorm.io/gorm v1.31.2
- lukechampine.com/blake3 v1.4.1
- github.com/fsnotify/fsnotify v1.10.1
- github.com/go-viper/mapstructure/v2 v2.5.0
- github.com/google/uuid v1.6.0
- github.com/klauspost/compress v1.20.4
- github.com/spf13/pflag v1.1.0
- golang.org/x/crypto v0.59.0
- golang.org/x/net v0.62.0
- golang.org/x/sys v0.50.0
- github.com/stretchr/testify v1.12.1 (test)
- gopkg.in/yaml.v3 v3.0.1 (test)

Notable indirect (// indirect) modules include: github.com/Azure/go-ntlmssp v0.1.1, github.com/jackc/pgx/v5 v5.11.0, github.com/glebarez/go-sqlite v1.23.0, github.com/docker/go-connections v0.8.2, go.opentelemetry.io/otel v1.47.0, modernc.org/sqlite v1.55.0.

Note: go-smb2 is `hirochachacha/go-smb2` (client-side) and `oiweiwei/go-smb2.fork` (indirect). The go-smb2 direct dependency is likely used by the test harness or client code (UNVERIFIED which package imports it).

---

## Appendix A. Go interfaces (non-test; name, direct methods, embedded count, file:line)

Format: name | methods | embedded | file:line. Counts approximate (see Method and limits).

```
Adapter | 6 | 0 | pkg/adapter/adapter.go:30
OplockBreaker | 3 | 0 | pkg/adapter/adapter.go:148
ConnectionHandler | 1 | 0 | pkg/adapter/base.go:38
ConnectionFactory | 1 | 0 | pkg/adapter/base.go:45
lockAccessChecker | 1 | 0 | pkg/adapter/nfs/nlm.go:29
sysregRegistrar | 3 | 0 | pkg/adapter/nfs/portmap.go:195
IdentityMapper | 1 | 0 | pkg/adapter/nfs/identity/mapper.go:28
Service | 3 | 0 | pkg/adapter/sidecar/sidecar.go:47
durableHandleStoreProvider | 1 | 0 | pkg/adapter/smb/adapter.go:999
sessionHandlerAPI | 1 | 0 | pkg/adapter/smb/lease_notifier.go:36
Translator | 2 | 0 | pkg/auth/auth.go:60
DurabilityReporter | 1 | 0 | pkg/block/blockstore.go:65
SystemDetector | 2 | 0 | pkg/block/defaults.go:13
FileChunkStore | 7 | 0 | pkg/block/filechunk.go:34
EngineFileChunkStore | 3 | 1 | pkg/block/filechunk.go:137
Sealer | 2 | 0 | pkg/block/blockcodec/codec.go:42
cacheInterface | 6 | 0 | pkg/block/engine/cache.go:33
MetadataCoordinator | 4 | 0 | pkg/block/engine/coordinator.go:34
Deduper | 1 | 0 | pkg/block/engine/flush.go:34
BlockSink | 1 | 0 | pkg/block/engine/flush.go:55
SupersededReaper | 1 | 0 | pkg/block/engine/flush.go:69
ManifestRowEnder | 1 | 0 | pkg/block/engine/flush.go:81
ClobberGuard | 1 | 0 | pkg/block/engine/flush.go:104
DataplaneMetrics | 11 | 0 | pkg/block/engine/metrics.go:16
coldRangeReporter | 3 | 0 | pkg/block/engine/offline.go:60
manifestLister | 2 | 0 | pkg/block/engine/offline.go:69
chunkAtOffsetResolver | 1 | 0 | pkg/block/engine/read_internal.go:137
chunkAtOrAfterOffsetResolver | 1 | 0 | pkg/block/engine/read_internal.go:252
blockCommitter | 0 | 3 | pkg/block/engine/syncer.go:173
syncingEnumerator | 1 | 0 | pkg/block/engine/sync_lifecycle.go:164
CompactMetaView | 2 | 2 | pkg/block/gc/compaction.go:75
SyncedHashIndex | 2 | 0 | pkg/block/gc/gc.go:275
MetadataReconciler | 1 | 0 | pkg/block/gc/gc.go:297
MultiShareReconciler | 1 | 1 | pkg/block/gc/gc.go:305
HoldProvider | 1 | 0 | pkg/block/gc/gc.go:319
BlockReclaimer | 1 | 0 | pkg/block/gc/gc_block.go:29
blockSyncedMarkerGC | 2 | 0 | pkg/block/gc/gc_block.go:53
blockRecordGC | 3 | 0 | pkg/block/gc/gc_block.go:60
ReclaimMetaView | 1 | 1 | pkg/block/gc/orphan_reclaim.go:37
ReconcileMetaView | 3 | 0 | pkg/block/gc/reconcile.go:20
DedupView | 2 | 0 | pkg/block/gc/sweepguard.go:120
LocalStore | 36 | 0 | pkg/block/journal/localstore.go:30
MetricsRecorder | 2 | 0 | pkg/block/journal/metrics.go:8
Transform | 2 | 0 | pkg/block/middleware/middleware.go:37
codec | 2 | 0 | pkg/block/middleware/compression/codec.go:17
KeyProvider | 4 | 0 | pkg/block/middleware/encryption/keyprovider/provider.go:30
RemoteStore | 3 | 3 | pkg/block/remote/remote.go:44
RemoteBlockStore | 5 | 0 | pkg/block/remote/remote.go:72
ChunkReader | 1 | 0 | pkg/block/remote/remote.go:125
ChunkSealer | 1 | 0 | pkg/block/remote/remote.go:148
UserStore (models) | 8 | 0 | pkg/controlplane/models/store_interfaces.go:9
IdentityStore (models) | 3 | 1 | pkg/controlplane/models/store_interfaces.go:46
dnsResolver | 2 | 0 | pkg/controlplane/runtime/netgroups.go:57
OpenFileEnumerator | 1 | 0 | pkg/controlplane/runtime/openhandle_hold.go:27
ProtocolAdapter | 6 | 0 | pkg/controlplane/runtime/adapters/service.go:33
RuntimeSetter | 1 | 0 | pkg/controlplane/runtime/adapters/service.go:47
clientDisconnecter | 1 | 0 | pkg/controlplane/runtime/adapters/service.go:585
ShareProvider | 1 | 0 | pkg/controlplane/runtime/identity/service.go:18
AuxiliaryServer | 3 | 0 | pkg/controlplane/runtime/lifecycle/service.go:16
SettingsInitializer | 3 | 0 | pkg/controlplane/runtime/lifecycle/service.go:22
AdapterLoader | 2 | 0 | pkg/controlplane/runtime/lifecycle/service.go:28
MetadataFlusher | 1 | 0 | pkg/controlplane/runtime/lifecycle/service.go:33
StoreCloser | 1 | 0 | pkg/controlplane/runtime/lifecycle/service.go:37
SnapshotDrainer | 1 | 0 | pkg/controlplane/runtime/lifecycle/service.go:48
BlockStoreCloser | 1 | 0 | pkg/controlplane/runtime/lifecycle/service.go:71
BackgroundWorkerStopper | 1 | 0 | pkg/controlplane/runtime/lifecycle/service.go:84
MachineSIDStore | 2 | 0 | pkg/controlplane/runtime/lifecycle/service.go:93
BlockStoreConfigProvider | 2 | 0 | pkg/controlplane/runtime/shares/blockstore_config.go:35
durableOverrideSetter | 1 | 0 | pkg/controlplane/runtime/shares/blockstore_config.go:828
coldSeedTracker | 2 | 0 | pkg/controlplane/runtime/shares/cold_seed.go:88
payloadSizer | 1 | 0 | pkg/controlplane/runtime/shares/lifecycle.go:211
MetadataStoreProvider | 1 | 0 | pkg/controlplane/runtime/shares/service.go:245
MetadataServiceRegistrar | 1 | 0 | pkg/controlplane/runtime/shares/service.go:250
MetadataServiceDeregistrar | 1 | 0 | pkg/controlplane/runtime/shares/service.go:258
MetadataWritebackSetter | 1 | 0 | pkg/controlplane/runtime/shares/service.go:265
MetadataDurableExtentSetter | 1 | 0 | pkg/controlplane/runtime/shares/service.go:274
ShareStore (runtime) | 2 | 0 | pkg/controlplane/runtime/shares/service.go:282
Deps (snapshotsched) | 6 | 0 | pkg/controlplane/runtime/snapshotsched/service.go:37
Deps (trash) | 4 | 0 | pkg/controlplane/runtime/trash/service.go:58
UserStore (store) | 15 | 0 | pkg/controlplane/store/interface.go:26
GroupStore | 13 | 0 | pkg/controlplane/store/interface.go:101
ShareStore (store) | 15 | 0 | pkg/controlplane/store/interface.go:171
QuotaStore | 10 | 0 | pkg/controlplane/store/interface.go:236
PermissionStore | 17 | 0 | pkg/controlplane/store/interface.go:278
MetadataStoreConfigStore | 7 | 0 | pkg/controlplane/store/interface.go:364
BlockStoreConfigStore | 8 | 0 | pkg/controlplane/store/interface.go:400
AdapterStore | 13 | 0 | pkg/controlplane/store/interface.go:441
SettingsStore | 4 | 0 | pkg/controlplane/store/interface.go:505
AdminStore | 2 | 0 | pkg/controlplane/store/interface.go:526
SnapshotStore | 9 | 0 | pkg/controlplane/store/interface.go:561
SnapshotPolicyStore | 5 | 0 | pkg/controlplane/store/interface.go:638
RestoreMarkerStore | 4 | 0 | pkg/controlplane/store/interface.go:672
HealthStore | 2 | 0 | pkg/controlplane/store/interface.go:693
NetgroupStore | 10 | 0 | pkg/controlplane/store/interface.go:707
IdentityMappingStore | 5 | 0 | pkg/controlplane/store/interface.go:757
SIDMappingStore | 5 | 0 | pkg/controlplane/store/interface.go:784
IdentityProviderConfigStore | 4 | 0 | pkg/controlplane/store/interface.go:815
Store (controlplane) | 0 | 16 | pkg/controlplane/store/interface.go:843
Checker | 1 | 0 | pkg/health/types.go:89
IdentityProvider | 3 | 0 | pkg/identity/identity.go:73
ReverseResolver | 2 | 0 | pkg/identity/resolver.go:161
SIDReverseResolver | 2 | 0 | pkg/identity/resolver.go:172
LinkStore | 5 | 0 | pkg/identity/store.go:17
conn (ldap) | 3 | 0 | pkg/identity/ldap/provider.go:42
BlockRecordStore | 5 | 0 | pkg/metadata/block_record_store.go:213
createCacheStore | 3 | 0 | pkg/metadata/file_create.go:20
Resetable | 1 | 0 | pkg/metadata/resetable.go:21
GraceCoordinator | 2 | 0 | pkg/metadata/service.go:116
QuotaGracePersister | 2 | 0 | pkg/metadata/service.go:145
fileForReadStore | 1 | 0 | pkg/metadata/service.go:373
Snapshotable | 2 | 0 | pkg/metadata/snapshotable.go:44
DegradableSnapshotter | 1 | 0 | pkg/metadata/snapshotable.go:91
Files | 20 | 0 | pkg/metadata/store.go:24
Shares | 6 | 0 | pkg/metadata/store.go:187
ServerConfig | 5 | 0 | pkg/metadata/store.go:234
Transaction | 4 | 7 | pkg/metadata/store.go:275
Transactor | 1 | 0 | pkg/metadata/store.go:342
RelaxedTransactor | 1 | 0 | pkg/metadata/store.go:368
Store (metadata) | 8 | 7 | pkg/metadata/store.go:430
SyncedHashStore | 4 | 0 | pkg/metadata/synced_hash_store.go:33
TrashPolicy | 1 | 0 | pkg/metadata/trash.go:50
BreakCallbacks | 4 | 0 | pkg/metadata/lock/break.go:29
ClientRecoveryStore | 4 | 0 | pkg/metadata/lock/client_recovery_store.go:70
ClientRegistrationStore | 6 | 0 | pkg/metadata/lock/client_store.go:59
DirChangeNotifier | 1 | 0 | pkg/metadata/lock/directory.go:58
DurableHandleStore | 11 | 0 | pkg/metadata/lock/durable_store.go:214
LockManager | 52 | 0 | pkg/metadata/lock/manager.go:28
HandleChecker | 1 | 0 | pkg/metadata/lock/manager.go:336
LockStore | 11 | 0 | pkg/metadata/lock/store.go:218
ClientRecoveryStoreProvider | 1 | 0 | pkg/metadata/storetest/client_recovery.go:14
ClientRegistrationStoreProvider | 1 | 0 | pkg/metadata/storetest/client_registration.go:15
DurableHandleStoreProvider | 1 | 0 | pkg/metadata/storetest/durable_handles.go:14
fileChunkStoreLegacy | 2 | 0 | pkg/metadata/storetest/file_block_ops.go:22
chunkAtOffsetProbe | 1 | 0 | pkg/metadata/storetest/file_block_ops.go:541
chunkAtOrAfterProbe | 1 | 0 | pkg/metadata/storetest/file_block_ops.go:758
syncedHashEnumerating | 1 | 1 | pkg/metadata/storetest/synced_hash_suite.go:255
Provider (metrics) | 1 | 0 | pkg/metrics/snapshot.go:16
HashLocatorResolver | 1 | 0 | pkg/snapshot/verify.go:22
CacheInvalidator | 1 | 0 | internal/adapter/common/cache_invalidator.go:25
BlockStoreRegistry | 1 | 0 | internal/adapter/common/resolve.go:15
ShareIdentityRuntime | 3 | 0 | internal/adapter/nfs/auth/auth_context.go:15
sidUnixSharePermissionResolver | 1 | 0 | internal/adapter/nfs/auth/share_permission.go:21
mountResponse | 1 | 0 | internal/adapter/nfs/mount/dispatch.go:105
mountRuntime | 9 | 0 | internal/adapter/nfs/mount/handlers/runtime_iface.go:16
NLMLockService | 4 | 0 | internal/adapter/nfs/nlm/handlers/handler.go:20
notifyDispatcher | 1 | 0 | internal/adapter/nfs/nsm/handlers/handler.go:20
PortmapRegistry | 4 | 0 | internal/adapter/nfs/portmap/handlers/handler.go:16
Serializable | 2 | 0 | internal/adapter/nfs/rpc/parser.go:16
Verifier | 1 | 0 | internal/adapter/nfs/rpc/gss/framework.go:55
rpcRequest | 0 | 0 | internal/adapter/nfs/v3/helpers.go:8
rpcResponse | 2 | 0 | internal/adapter/nfs/v3/helpers.go:33
Releaser | 1 | 0 | internal/adapter/nfs/v3/handlers/nfs_response.go:52
nfsRuntime (v3) | 6 | 1 | internal/adapter/nfs/v3/handlers/runtime_iface.go:15
NFS4StatusError | 1 | 1 | internal/adapter/nfs/v4/attrs/decode.go:456
PseudoFSAttrSource | 5 | 0 | internal/adapter/nfs/v4/attrs/encode.go:172
authCall | 2 | 0 | internal/adapter/nfs/v4/handlers/context.go:16
nfsRuntime (v4) | 7 | 1 | internal/adapter/nfs/v4/handlers/runtime_iface.go:22
XattrBackend | 4 | 0 | internal/adapter/nfs/v4/handlers/xattr_backend.go:22
XdrEncoder | 1 | 0 | internal/adapter/nfs/xdr/core/union.go:14
XdrDecoder | 1 | 0 | internal/adapter/nfs/xdr/core/union.go:20
MetricsRecorder (smb) | 2 | 0 | internal/adapter/smb/conn_types.go:28
SessionTracker | 4 | 0 | internal/adapter/smb/conn_types.go:164
SigningVerifier | 1 | 0 | internal/adapter/smb/framing.go:52
smbResponse | 2 | 0 | internal/adapter/smb/helpers.go:40
Encryptor | 5 | 0 | internal/adapter/smb/encryption/encryptor.go:11
EncryptableSession | 8 | 0 | internal/adapter/smb/encryption/middleware.go:33
EncryptionMiddleware | 3 | 0 | internal/adapter/smb/encryption/middleware.go:58
identityMapper (smb) | 1 | 0 | internal/adapter/smb/handlers/auth_helper.go:247
CryptoState | 28 | 0 | internal/adapter/smb/handlers/context.go:17
attrReadChecker | 1 | 0 | internal/adapter/smb/handlers/query_directory.go:1189
smbRuntime | 12 | 1 | internal/adapter/smb/handlers/runtime_iface.go:22
DirectorySIDBridge | 4 | 0 | internal/adapter/smb/handlers/security.go:155
sidSharePermissionResolver | 1 | 0 | internal/adapter/smb/handlers/tree_connect.go:563
LockManagerResolver | 1 | 0 | internal/adapter/smb/lease/manager.go:139
LeaseBreakNotifier | 1 | 0 | internal/adapter/smb/lease/notifier.go:13
OplockFileIDRegistrar | 2 | 0 | internal/adapter/smb/lease/notifier.go:25
AllSharesResolver | 1 | 1 | internal/adapter/smb/lease/notifier.go:207
IdentityResolver | 2 | 0 | internal/adapter/smb/rpc/lsarpc.go:77
ForeignSIDResolver | 3 | 0 | internal/adapter/smb/rpc/lsarpc.go:93
PipeHandler | 2 | 0 | internal/adapter/smb/rpc/pipe.go:20
ChannelTransport | 1 | 0 | internal/adapter/smb/session/channel.go:15
Signer | 3 | 0 | internal/adapter/smb/signing/signer.go:21
NetlogonAuthenticator | 1 | 0 | internal/auth/netlogon/authenticator.go:109
secureChannel | 4 | 0 | internal/auth/netlogon/authenticator.go:120
MachineCredentialProvider | 1 | 0 | internal/auth/netlogon/credential.go:59
ldapConn | 5 | 0 | internal/auth/netlogon/join.go:128
encryptor (netlogon) | 3 | 0 | internal/auth/netlogon/password.go:51
SecretStore | 2 | 0 | internal/auth/netlogon/secretstore.go:14
TableRenderer | 2 | 0 | internal/cli/output/table.go:12
BlockStoreRuntime | 4 | 0 | internal/controlplane/api/handlers/blockstore.go:23
BlockAuditRuntime | 1 | 0 | internal/controlplane/api/handlers/blockstore_audit.go:22
ManifestCheckRuntime | 1 | 0 | internal/controlplane/api/handlers/blockstore_manifest_check.go:21
BlockGCRuntime | 5 | 0 | internal/controlplane/api/handlers/block_gc.go:28
durableHandleStoreProvider (api) | 1 | 0 | internal/controlplane/api/handlers/durable_handle.go:19
QuotaHandlerStore | 0 | 1 | internal/controlplane/api/handlers/quotas.go:21
ShareHandlerStore | 0 | 6 | internal/controlplane/api/handlers/shares.go:35
ShareNFSConfigHandlerStore | 0 | 2 | internal/controlplane/api/handlers/share_adapter_config.go:20
SnapshotRuntime | 6 | 0 | internal/controlplane/api/handlers/snapshot.go:29
SnapshotPolicyRuntime | 5 | 0 | internal/controlplane/api/handlers/snapshot_policy.go:29
drainRuntime | 3 | 0 | internal/controlplane/api/handlers/system.go:27
trashService | 4 | 0 | internal/controlplane/api/handlers/trash.go:22
UsageRecomputeRuntime | 1 | 0 | internal/controlplane/api/handlers/usage_recompute.go:20
userStore (api) | 0 | 4 | internal/controlplane/api/handlers/users.go:27
Provider (dfsbench) | 2 | 0 | internal/dfsbench/cloud/provider.go:14
Executor | 3 | 0 | internal/dfsbench/exec/ssh.go:20
Detector | 3 | 0 | internal/sysinfo/sysinfo.go:10
```

Note: duplicate names (ShareStore, UserStore, Store, Deps, MetricsRecorder, nfsRuntime, smbRuntime, durableHandleStoreProvider, identityMapper, encryptor) exist in different packages. Names above carry package qualifiers where they collide.

---

## Concerns (for the controller)

1. Protocol scope gap for NeroFS: v0.37.0 source has NFSv3/v4.0/v4.1 (no pNFS), NLM/NSM, SMB 2.x (3.x present but flagged experimental), and no WebDAV, SFTP, S3-server or FTP adapter. S3 exists only as a block backend client (pkg/block/remote/s3). Evidence: pkg/adapter contains only nfs, smb, sidecar; WebDAV/SFTP grep hits are comments or log keys.
2. SMB dialect default is inconsistent across sources: pkg/controlplane/models/adapter_settings.go:160 and :299 default `MaxDialect` to "SMB3.1.1"; internal/adapter/smb/handlers/handler.go:164-165 comment says defaults are 0x0202 to 0x0210 and 3.1.1 is "when SMB3 is ready"; internal/adapter/smb/doc.go:16 says only 0x0202 is implemented. Runtime behaviour UNVERIFIED. This matters for any SMB 3.1.1 security claim.
3. Stubs returning NFS4ERR_NOTSUPP: DELEGPURGE and OPENATTR (v4/handlers/stubs.go:17-46); pNFS ops and WANT_DELEGATION (v4/handlers/register_v41.go:41-88). No persistent delegation state (handlers/delegreturn.go, stubs.go comment).
4. Only one file-metadata backend (Badger, pkg/metadata/store/badger). SQL (sqlite and postgres) is control-plane only (pkg/controlplane/store/gorm.go). No separate memory metadata store found; the "memory" name in test/posix/results is UNVERIFIED as to whether it means in-memory Badger.
5. No tracing implementation found (OpenTelemetry only as indirect deps). Metrics are fixed at 31 names (pkg/metrics/instruments.go).
6. Test evidence is file presence, not pass results. No `go test`, `go build` or `golangci-lint` was run. Labels should be re-checked by a runtime pass before any production claim.
7. Some counts are approximate: interface method counts (regex), line counts (blank and comment lines included), and REST route mounts (one route under /health in regex output, flagged in section 10).
8. `docs/`, `.planning/`, `.claude/`, `.pi/` were not walked for content (brief says skip except note existence). They exist at the repo root.

## Output file

This report: `<repo-root>\research\raw\T1-dittofs-source-inventory.md`
