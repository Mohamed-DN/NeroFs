# NeroFS — Upstream Code Analysis (DittoFS)

> Status: **Proposed (research)** (Phase 0, 2026-11-29). Static reading of source only; no DittoFS binary,
> build or test suite was run. Every claim carries a `file:line` from the reference tree.

## 1. Reference selection (decision)

| Candidate | Commit | State | Use |
|---|---|---|---|
| **v0.37.0 (tag)** | `2ba702e30678d4fb3659780708c1c17ea8af78b9` (annotated tag object `027bd6de…`), 2026-11-27, equals `main` HEAD | Latest stable release; CHANGELOG present; security fixes of 0.36–0.37 included | **Behavioral reference for parity and for the record/replay harness** |
| `feat/storage-v2` (GitHub default branch) | head `d6df731a1ca29d2b3b8229389188bd4a9fe32210`, 2026-11-29 | Diverged: 1 233 commits ahead, 628 behind v0.37.0; new transform chain (AES-GCM), syncer pool and carver landing "behind stub bodies" | **Design input only** (RFCs, storage ideas). Not a parity target: unreleased and incomplete |
| Older tags (v0.13–v0.34) | see `research/dittofs-releases.json` | Contain capabilities removed later (SQL metadata stores, v0.13 backup format) | Consulted per feature; rulings in `DITTOFS_FEATURE_INVENTORY.md` |

Ruling: parity is measured against **v0.37.0 at `2ba702e3`**. Re-baseline only by ADR when a newer
upstream release ships, after re-running the parity recorder. Evidence: GitHub API compare
`v0.37.0...feat/storage-v2` and `git/ref/tags/v0.37.0`, queried 2026-11-29.

License: MIT (`LICENSE` in the tree). Porting is legally allowed with the notice kept; the
strategy is still behavioral reimplementation (spec §5), so code is copied only where an ADR says so.

## 2. Strategy comparison

| Strategy | Pros | Cons | Verdict |
|---|---|---|---|
| Direct port (Go → Rust, file by file) | Fastest path to parity; MIT allows it | Spec forbids mechanical translation; imports Go idioms that map badly (§10.3 below); inherits known debts (handle format, data/metadata non-atomicity, three stores to back up) | Rejected |
| Incremental replacement (Rust units behind a Go front door, rust-anything style) | Always runnable; measured parity per unit | DittoFS is a stateful network server: units share locks, journal and metadata state; cgo bridges on the I/O path add cost and unsafe FFI; result is a hybrid nobody wants to ship | Rejected for the core; used only for the CLI/REST surface comparisons |
| **Clean reimplementation with behavioral parity harness** | Rust-native architecture, fixes the structural debts, keeps observable behavior via record/replay and conformance suites | Longest path; needs strong test harness early | **Selected** |
| Reuse Rust components | Saves years on protocol codecs and storage primitives | Candidates are young or narrow (see `RUST_TECHNOLOGY_EVALUATION.md`) | **Combined with the selected strategy**, per component |

## 3. What NeroFS keeps, changes and drops (summary of §10 below)

Keep as **invariants** (each becomes a property test): journal in front of the object store with
explicit commit points; sticky fsync-failure state and group commit; "uncertainty resolves to
hole=true, never zero-fill"; fail-closed checksum verification; PutBlock-before-metadata-commit;
mark-sweep GC with holds and grace; one lock manager for all protocols with explicit break
orchestration; NFSv4 ACL as canonical ACL model; file size never ahead of durable data; per-op
export-policy re-check.

Change: binary, versioned file handles (no share name inside, no 27-byte limit); casefolded
secondary index instead of directory scans for SMB lookups; size/mtime as journal records so one
fsync covers data and metadata (removes the reconcile-on-start step); one catalog story instead of
three stores; real 64-bit inode allocation (no hash truncation); end-to-end strong checksums on
the local tier too (DittoFS uses CRC32 locally, BLAKE3 only remote); cross-protocol mandatory
lock check on NFS I/O paths (DittoFS checks only on SMB, UNVERIFIED by test).

Drop: anything removed upstream for safety (see inventory rulings).

---

# Appendix — full technical analysis (research report T5)
Scope: source tree `<dittofs-v0.37.0-src>` (tag v0.37.0, published 2026-11-27 per `repo-metadata.json`). Paths below are relative to that root unless noted. All line numbers are from that tree.
Evidence rule: "Code + tests" = Experimental at best, because the project labels itself "Experimental software, pre-1.0. Not production ready" (`README.md:30`). Anything only in an RFC/README is "Planned" or "Unknown". Items I could not confirm are marked UNVERIFIED.

## 0. Scale and maturity snapshot (measured)

| Fact | Value | Evidence |
|---|---|---|
| Go files | 2,654 (1,284 non-test, 1,370 test) | PowerShell count over `*.go`, excluding `third-party`/`vendor` |
| Non-test LOC / test LOC | 317,415 / 348,749 | same scan |
| Packages under `pkg/` and `internal/` | 142; 15 have zero test files, all small or helper packages (largest: `internal/adapter/nfs/nlm/types` 639 LOC, `internal/adapter/nfs/v3/handlers/testing`, `pkg/block/blockstoretest`) | same scan |
| `t.Skip(` in tests | 268 | same scan |
| Release history | 73 releases, v0.1.0 2025-12-19 to v0.37.0 2026-11-27 (about 11 months) | `dittofs-releases.json` |
| Default branch | `feat/storage-v2` (not `main`), 59 stars | `repo-metadata.json` |
| Largest source files | `internal/adapter/smb/handlers/session_setup.go` 2,426 LOC; `smb/changenotify/registry.go` 2,237; `smb/handlers/set_info_file.go` 2,097; `pkg/controlplane/runtime/snapshot.go` 2,058; `pkg/metadata/file_modify.go` 1,780 | same scan |
| Self-declared conformance | pjdfstest 8,788/8,789 on the Badger store; smbtorture and WPTS "on the implementable surface" | `README.md:78-88`, `docs/guide/faq.md:759-787`. Reported by the authors; I did not run them. |

Note the storage layer was rewritten recently: `docs/internals/architecture.md:248-249` says the journal "replaces the earlier two-tier design (a per-file append-only log plus a separate rolled-up log-blob tier)". The durability guide still contains migration text for the old `durability` enum (`docs/guide/durability.md:24-29`). Treat the storage layer as young code with a heavy test suite, not as battle-tested.

## 1. Layering and request flow

### 1.1 Layers (verified)

```
Protocol adapters     pkg/adapter/{nfs,smb} (listeners, connections, dispatch)
                      internal/adapter/{nfs,smb}/... (XDR/SMB codecs, handlers, v4 state, SMB sessions/leases)
                      internal/adapter/common (shared helpers: WriteToBlockStore, CommitBlockStore, FlushStableWrite)
Runtime               pkg/controlplane/runtime (composition: adapters, stores, shares, mounts, identity)
Metadata service      pkg/metadata (Service: permission checks, file ops, pending writes, lock managers)
Metadata store        pkg/metadata/store/badger (only backend; on disk or in-memory)
Block engine          pkg/block/engine (Store = journal + remote + syncer + cache + GC)
Local tier            pkg/block/journal (append-only segment log, per share)
Remote tier           pkg/block/remote/{s3,memory} + middleware (compression, encryption)
Control-plane DB      pkg/controlplane/store (GORM; SQLite or PostgreSQL) - users, shares, stores, adapter settings
```
Source: `docs/internals/architecture.md:26-153`, confirmed against the package tree. The adapters reach the Runtime via `SetRuntime(rt any)` (type-asserted to avoid an import cycle), architecture.md:109-113.

Concurrency entry points: one accept loop per adapter, then a goroutine per request bounded by a per-connection semaphore.
- NFS: `pkg/adapter/nfs/connection.go:87` (`requestSem`), `:262-282` (`dispatchRequest` spawns a goroutine per RPC; replies serialized by `writeMu`; the comment says it mirrors the kernel nfsd thread pool and lets WRITE and COMMIT overlap on one TCP connection).
- SMB: `pkg/adapter/smb/connection.go:69` (`requestSem`), `:384` (slot acquire), `:432` and `:440` (goroutine per request or compound chain). It also pre-acquires a per-FileID in-flight counter on the read loop to preserve wire order (`:387-407`).

### 1.2 NFSv3 WRITE (sequence)

```mermaid
sequenceDiagram
    autonumber
    participant C as NFS client
    participant Conn as NFSConnection (pkg/adapter/nfs/connection.go)
    participant Disp as handleRPCCall/handleNFSProcedure (dispatch.go:28, nfs_v3_dispatch.go:29)
    participant H as v3 Handler.Write (v3/handlers/write.go:119)
    participant MS as metadata.Service (pkg/metadata)
    participant BS as engine.Store (pkg/block/engine)
    participant J as journal.Store (per share)
    participant R as remote S3 (async)
    C->>Conn: RPC WRITE (handle, offset, data, stable)
    Conn->>Conn: acquire requestSem, spawn goroutine (connection.go:262-282)
    Conn->>Disp: handleRPCCall: credential check, RPCSEC_GSS unwrap (dispatch.go:44-140)
    Disp->>Disp: share from handle, share enabled?, export auth-flavor policy, DRC bypass for idempotent ops (nfs_v3_dispatch.go:84-141)
    Disp->>H: Write(ctx, req)
    H->>H: oplock/lease break for write (write.go:215)
    H->>MS: PrepareWrite(authCtx, handle, newSize) - permission check, no mutation (write.go:239)
    H->>BS: common.WriteToBlockStore -> engine.WriteAt (write.go:262, engine/readwrite.go:89)
    BS->>J: local.WriteAt: append record to shard segment, NO fsync (readwrite.go:98, journal/store.go:518)
    H->>MS: CommitWrite (write.go:270) -> deferredCommitWrite: size/mtime kept in memory only (io.go:229-240)
    alt stable >= DATA_SYNC (write.go:302)
        H->>BS: FlushStableWrite -> CommitBlockStore -> engine.Flush (write_payload.go:188)
        BS->>J: local.Commit -> group-commit fsync of shard (flush.go:546, journal/store.go:775-852)
        Note over BS,R: default: returns without waiting for remote (flush.go:560-562)
        H->>MS: FlushPendingWriteForFile (durable only if FILE_SYNC) (write_payload.go:199)
    else UNSTABLE
        Note over H: reply committed=UNSTABLE; client must COMMIT later
    end
    H-->>C: WRITE3res (count, committed, verf=server boot time ns) (write.go:313-327, verf.go:9-25)
    Note over J,R: background: carve tick every 2s, FastCDC chunk, BLAKE3, pack block, PutBlock, then metadata txn (architecture.md:278-287)
```
Failure: if `FlushStableWrite` fails, the reply downgrades `committed` to UNSTABLE and does not fail the WRITE (write.go:301-309).

### 1.3 SMB2 WRITE (sequence)

```mermaid
sequenceDiagram
    autonumber
    participant C as SMB client
    participant Conn as SMBConnection (pkg/adapter/smb/connection.go)
    participant P as ProcessSingleRequest (internal/adapter/smb/response.go:80)
    participant H as smb Handler.Write (smb/handlers/write.go:183)
    participant MS as metadata.Service
    participant BS as engine.Store
    participant J as journal.Store
    C->>Conn: SMB2 WRITE (FileId, offset, data, flags)
    Conn->>Conn: read loop pre-acquires per-FileID op counter, spawns goroutine (connection.go:387-452)
    Conn->>P: decrypt/verify signature, credits (smb/session/credit_validation.go:90)
    P->>H: Write
    H->>H: GetOpenFile(FileId) (write.go:193)
    H->>MS: CheckLockForIO - SMB byte-range conflict check (write.go:380)
    H->>H: break conflicting leases/oplocks, purge disconnected durable handles (write.go:420-426)
    H->>MS: PrepareWrite (write.go:456)
    H->>BS: WriteToBlockStore -> journal append, no fsync (write.go:468)
    H->>MS: CommitWrite (deferred, in memory) (write.go:482)
    alt flags has WRITE_THROUGH (dialect != 2.0.2) (write.go:494)
        H->>BS: blockStore.Flush -> journal group-commit fsync (write.go:512)
        H->>MS: FlushPendingWriteForFile(durable=true) (write.go:515)
    else
        H->>MS: FlushPendingWriteForFile(durable=false): metadata visible to other sessions, fsync deferred (write.go:520-529)
    end
    H->>H: restore frozen timestamps, arm 2s delayed-write mtime window (write.go:534-538)
    H-->>C: WRITE response; CHANGE_NOTIFY fired
    Note over C,H: SMB FLUSH and CLOSE are the durability points (write.go:523-526, smb/handlers/flush.go)
```
Note the SMB path calls `FlushPendingWriteForFile` on every WRITE (non-durable) so other sessions see size and mtime immediately; NFS keeps it pending until COMMIT or the next flush.

### 1.4 READ (NFSv3 and SMB2, same core)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant H as v3 Read (v3/handlers/read.go) / smb Read (smb/handlers/read.go)
    participant MS as metadata.Service
    participant BS as engine.Store.ReadAt (engine/readwrite.go:21)
    participant J as journal.Store.ReadAt
    participant S as syncer/RemoteSync (engine/fetch.go)
    participant R as remote S3
    C->>H: READ(handle or FileId, offset, count)
    H->>MS: permission (CheckReadPermissionFile, read.go:194) [SMB: CheckLockForIO, read.go:348]
    H->>H: break write oplocks/leases for read (NFS read.go:208)
    H->>BS: common.ReadFromBlockStore (NFS read.go:256, SMB read.go:420)
    BS->>J: ReadAt -> (n, ReadState Warm | Cold | Hole)
    alt warm
        J-->>BS: bytes (per-record CRC32 verified unless relaxed_metadata_commit) (durability.md:166-175)
    else cold or hole (journal cannot tell never-written from evicted)
        BS->>MS: resolve FileChunk manifest rows covering range
        BS->>S: dispatchRemoteFetch -> readChunkVerified (fetch.go:339)
        S->>R: ranged GET blocks/<id> (remote.go:93)
        S->>S: decode, BLAKE3 verify, fail closed (fetch.go:346)
        S->>J: Hydrate (born clean, evictable) (journal/store.go:541)
        Note over BS: range with no manifest row = sparse hole, zero-filled; unknown-offset row -> ErrManifestInconsistent (architecture.md:329-335)
    end
    BS->>BS: scheduleReadahead(payload, offset, len) (readwrite.go:31)
    BS-->>H: bytes
    H-->>C: READ reply
```

## 2. Core abstractions: contracts, ownership, concurrency

### 2.1 Metadata store (`pkg/metadata/store.go`)
- `Store` (line 430) composes `Files` (24), `Shares` (187), `ServerConfig` (234), `Transactor` (342), `block.EngineFileChunkStore`, `SyncedHashStore`, `BlockRecordStore`. `Transaction` (275) additionally embeds `lock.LockStore` so locks, durable handles and chunk manifests commit atomically with namespace changes.
- Key contract points:
  - `WithTransaction(ctx, fn)`: commit on nil, rollback on error, nested transactions unsupported (store.go:342-355).
  - Optional `RelaxedTransactor` (368): namespace-only commits may become durable with bounded lag; data-paired writes (size, manifest) must use the strict path. Fallback to strict when not implemented (store.go:375-380).
  - `ListChildren(dir, cursor, limit, attrs)` is cursor-paged (line 90). `GenerateHandle`, `GetFileByPayloadID`, `EnumerateFileChunks` (stream with cursor, never load whole set, store.go:449), quota and usage accessors.
- Ownership: the Badger store owns namespace, attrs, hard-link counts, parent links, xattr/EAs, FileChunk manifests, synced-hash index, block records, persisted locks (`badger/locks.go:83`), durable handles (`badger/durable_handles.go:84`), NFSv4 client recovery (`badger/client_recovery.go:41`), quota counters. One store per share (README:40), but one store can be shared by shares (faq.md:387).
- Stale comment: store.go:411-413 says locks are "ephemeral (in-memory)", yet persistence interfaces exist and are implemented. Treat the comment as stale (UNVERIFIED which is authoritative at runtime; the interfaces and Badger implementations exist with tests under `pkg/metadata/lock/*_test.go`).

### 2.2 Metadata service (`pkg/metadata/service.go`)
- `Service` (line 39): one `sync.RWMutex` (45) for registries, plus three arrays of sharded mutexes: `parentLinkShards` (66), `createNameShards` (77), `namespaceShards` (82, RWMutex). `PendingWritesTracker` has a per-file flush mutex (`pending_writes.go:52`). All business logic (permissions, ACL evaluation, trash, quota, rename cycle checks) lives here; protocol handlers are supposed to call it, not the store (architecture.md:130).
- `deferredCommit` is on by default (`service.go:136`).

### 2.3 Lock manager (`pkg/metadata/lock/manager.go`)
- `LockManager` interface (line 28, about 300 lines of contract): unified byte-range locks, SMB leases (V2, directory leases, epochs), NFSv4 delegations, break orchestration, grace period, reclaim, connection cleanup. Implemented by `Manager` (826). One manager per share (`service.go` `lockManagerForHandle`).
- State is in memory with a write-behind persistence queue (`lock/persistqueue.go:36`: "fixed 16 lanes, hashed by file").

### 2.4 Block engine
- `engine.Store` (pkg/block/engine) composes `journal.LocalStore`, `remote.RemoteStore`, the syncer (`RemoteSync`), a CAS-keyed LRU `Cache`, GC. Public surface: `ReadAt`, `WriteAt`, `Truncate`, `PunchHole`, `Delete`, `CopyPayload`, `Flush`, `DrainAllUploads`, `DataExtents` (readwrite.go:21-585, flush.go:539-808). Every call goes through `enterPayload` (a per-payload scope guard that makes share removal and snapshot restore safe, readwrite.go:22).
- `journal.LocalStore` (`journal/localstore.go:30`) is one wide interface: data plane (`WriteAt`, `ReadAt` returning `ReadState`, `Hydrate`, `Commit`, `Truncate`, `Delete`, `DataExtents`), flush seam (`Flush(ctx,id,opts,fn)`), eviction, snapshot pinning (`SetPinVersion`, `RestoreToVersion`), durability reporting (`Durable`, `DurableExtent`). Its comment states the asymmetry that matters for correctness: uncertainty must resolve to "Hole true" (forces a manifest check), never "Hole false" (localstore.go:42-72). Worth copying verbatim as a NeroFS invariant.
- `remote.RemoteStore` (`remote/remote.go:44`) = `RemoteBlockStore` (PutBlock, GetBlock, GetBlockRange, DeleteBlock, WalkBlocks; lines 72-109) + `ChunkReader` + `ChunkSealer` (compress/encrypt per chunk, symmetric). Backends: S3 and memory only (README:71).
- Journal concurrency: sharded (`ShardCount`), per-shard `sync.Mutex` for append and index (`shard.go`), `flushMu` per shard serializes flush passes (shard.go:87), group-commit with `sync.Cond` (shard.go:102-106, store.go:796-852), atomics for `syncedVersion` and `syncFailed` (shard.go:76-82). Background goroutines: `syncLoop` (dirty-expiry commit, store.go:479), carve dispatcher (2 s tick, architecture.md:278), eviction, repack, GC scheduler.

### 2.5 Control plane
- `Runtime` (`pkg/controlplane/runtime/runtime.go`, 1,619 LOC) is the single owner of adapters, share registry, per-share `*engine.Store`, mounts, identity mapping; `shares.Service` creates and closes per-share block stores (architecture.md:85-100, 161-173). Config persisted in SQLite or PostgreSQL via GORM (architecture.md:102-107).

## 3. File handle design

NFS (v3, v4 share the same encoding):
- `FileHandle` is `[]byte` containing the ASCII string `"<shareName>:<uuid>"` (`pkg/metadata/types.go:27-33, 55-66`). Max 64 bytes (RFC 1813), so share names are limited to 27 bytes (`MaxShareNameLen`, types.go:44-48; faq.md:585-595). `DecodeFileHandle` (76-97) maps malformed handles to `ErrInvalidHandle` (NFS BADHANDLE / SMB INVALID_HANDLE).
- Stable across restart: the UUID is the persisted file ID; the handle is derived, not stored in memory. The NFSv3 dispatch comment confirms "a file handle stays valid across restarts" (`nfs_v3_dispatch.go:64-68`).
- The inode number is `SHA-256(handle)[:8]` big-endian (`types.go:108-114`), a 64-bit truncation with no collision handling (UNVERIFIED whether collisions are checked elsewhere; none seen).
- Handle embeds the share name, so renaming a share invalidates handles. UNVERIFIED whether share rename is supported at all.

SMB:
- `FileId` is 16 bytes: persistent half = monotonic counter (little-endian uint64), volatile half = 8 random bytes (`smb/handlers/handler.go:659-675`). The counter starts at 1 on process start (`:579`) and is reseeded from the maximum persisted durable-handle FileId (`smb/handlers/share_state.go:105-109`, tests in `durable_restart_survival_test.go`, `fileid_seed_test.go`), which closes the restart-collision hole.
- Durable handles persist only the persistent half with volatile zeroed (`durable_context.go:1592-1597`) and store path, access, share, `MetadataHandle`, `PayloadID` in the metadata store.
- Directory-entry FileIds (FileIndex) are `LE uint64(uuid[:8])` (`query_directory.go:692-700`), so the 64-bit index is half a UUID. Collision handling UNVERIFIED.

## 4. Durability semantics (what is acked when)

Default configuration (`docs/guide/durability.md`, confirmed in code):

| Event | Reply is sent after | Not yet guaranteed at reply | Code |
|---|---|---|---|
| NFSv3/v4 WRITE UNSTABLE | bytes appended to journal segment (page cache); size/mtime in memory (pending state) | everything: no fsync | write.go:262-270, journal/store.go:516-520, io.go:240 |
| NFS WRITE DATA_SYNC/FILE_SYNC, NFS COMMIT, SMB FLUSH/CLOSE, SMB WRITE_THROUGH | journal shard group-commit `fsync` | remote upload (async by default) | write_payload.go:110-172, flush.go:546,560-562, store.go:796-852 |
| FILE_SYNC / SMB FLUSH / CLOSE metadata | inline Badger `Sync` (strict) unless `relaxed_metadata_commit` or share "writeback" tier downgrades it to the ~100 ms ticker | last ~100 ms of size/mtime | io.go:370-383, badger/store.go:509-513 |
| create/unlink/rename/mkdir/rmdir/setattr | Badger commit without fsync when `relaxed_durability` (default on for on-disk Badger); background `Sync` every 100 ms | last ~100 ms on power loss; none on SIGKILL (WAL is mmap'd page cache) | durability.md:76-119, badger/store.go:321-352, 513 |
| `commit_ack=block-store` | upload of the data to S3 | nothing | durability.md:31-41, write_payload.go:151-171 |

Is there a WAL? The journal is the data write-ahead log: an append-only record log in shared segment files, framed records with CRC, version stamps, tombstone and truncate markers (`journal/segment.go:276-525`, `recovery.go`). Badger has its own LSM WAL. There is no separate WAL for namespace operations beyond Badger.

fsync usage (verified):
- Active segment `fd.Sync()` per group commit (`shard.go:141`, `store.go:832`); segment header and directory fsync at create (`segment.go:171-177`, directory fsync skipped on Windows, `:201-206`); seal does fsync, set sealed bit, fsync again (`segment.go:221-241`); tombstone and truncate markers fsync immediately (`:426-525`).
- fsync-failure handling is exemplary: `syncFailed` is sticky, `errSeq/syncErr` are sticky so a covered waiter never reads a later batch's success (shard.go:77-116; store.go:801-847). This is the "fsyncgate" lesson and must be kept.
- Dirty-age ceiling: `syncLoop` commits any shard with unfsynced records every `dirty_expire` (default 30 s, floor 1 s) (`store.go:121-123, 479-500`; durability.md:121-164).

Crash behavior (what is lost):
- Process crash (SIGKILL/OOM/panic): acked writes in the page cache survive; journal recovery scans segments, drops a torn tail on the active segment, fsyncs the truncation, rebuilds the interval index (`recovery.go:51-60, 182-250`). Dirty-but-uncarved ranges are re-marked dirty at open and re-uploaded (architecture.md:397-403).
- Power loss / kernel panic: lose journal bytes written since the last commit or `dirty_expire` pass (up to about 30 s for never-fsyncing writers), up to about 100 ms of namespace ops and relaxed metadata.
- Device loss of the journal disk: loses everything not yet uploaded. With default `commit_ack=journal`, "acknowledged" does not mean "in S3" (durability.md:33-36). There is no replication (faq.md:748-753).
- Metadata/data skew repair: on share start `reconcileMetadataSizeFromJournal` grows each file's persisted size up to the journal's durable high-water mark (max only, never shrinks) (`shares/lifecycle.go:124, 301-330`; `io.go:422-423`). Commit-time half: a flushed size is clamped to the block store's `DurableExtent` so a persisted size never describes bytes a crash would drop (`io.go:425-429`, `lifecycle.go:196-206`). This is a clever invariant and a likely source of subtle bugs; port it as an explicit invariant with property tests.
- Atomicity gap between data and metadata (explicitly acknowledged): `PrepareWrite` -> journal append -> `CommitWrite`; if `CommitWrite` fails "the file is in an inconsistent state (content newer than metadata)" (`io.go:221-224`; NFS write.go:272-278; SMB write.go:484-487). Status is an error to the client; the journal bytes remain.
- Fail-closed reads: warm read CRC32 mismatch is self-healed from S3 if already offloaded, else EIO, never zeros (durability.md:166-197). With `relaxed_metadata_commit=true` per-read verification is switched off (coupling is by design, durability.md:199-215).
- NFS write verifier: nanosecond process start time (`verf.go:9-25`), differs on any restart so clients re-send UNSTABLE writes.

## 5. Locking, leases, oplocks

| Mechanism | Status | Evidence |
|---|---|---|
| SMB byte-range locks (shared/exclusive, async waiters, deadlock graph) | Experimental | `smb/handlers/lock.go`, `lock_async.go`, `metadata/lock/deadlock.go`; tests in `lock/*_test.go` |
| SMB leases V1/V2, directory leases, oplocks (batch, level II), durable handles V1/V2 | Experimental (project claims smbtorture/WPTS pass) | `lock/leases.go`, `oplock.go`, `smb/handlers/lease_context.go`, `durable_context.go` (1,637 LOC), `disconnected_state_machine.go` |
| NFSv3 NLM v1/v3/v4 + NSM (opt-in: needs UDP and portmapper) | Experimental | `pkg/adapter/nfs/nlm.go`, `internal/adapter/nfs/nlm`, `nsm`; faq.md:58-79 |
| NFSv4.0/4.1/4.2 locks, open state, delegations (file and directory), CB_NOTIFY, sessions, backchannel | Experimental | `internal/adapter/nfs/v4/state` (backchannel.go 1,624 LOC), `lock/delegation.go`; faq.md:50-57 |
| Grace period and lock reclaim (NFS and SMB lease reclaim) | Experimental | `lock/grace.go`, `lock/reclaim.go`, `pkg/adapter/nfs/grace_coordinator.go` |
| Persistence of locks, client registrations, durable handles, v4 client recovery in Badger | Experimental | `badger/locks.go`, `clients.go`, `durable_handles.go`, `client_recovery.go` |

Cross-protocol sharing: one `LockManager` per share keyed by `handleKey = string(FileHandle)`. NFSv4 lock acquisition cross-checks the SMB byte-range map via `TestUnifiedLock` (`v4/state/lockowner.go:903-907`, `lock/manager.go:42-44`). NLM conflicts against SMB leases are translated into NLM holder info (`lock/cross_protocol.go:21-83`). NFS WRITE breaks SMB write leases (`v3/handlers/write.go:215`), SMB WRITE breaks NFS delegations (`manager.go:206-216`, `BreakLeasesForByteRangeLock` 223-240).
Asymmetry (important): SMB WRITE/READ call `CheckLockForIO` (`smb/handlers/write.go:380`, `read.go:348`; the only non-test callers of `CheckLockForIO` under `internal/` are SMB handlers per grep). NFSv3 READ/WRITE handlers do not; NFSv4 WRITE validates the stateid and share reservations (`v4/handlers/write.go:117`). So an SMB mandatory lock does not block an NFSv3 write (UNVERIFIED by test; I read only the handler code and a probe test named `lock/cross_protocol_mandatory_probe_test.go` exists but I did not read it).

## 6. Cross-protocol consistency (same share over NFS and SMB)

- Supported by design: both adapters call the same `metadata.Service` and `engine.Store`; README:39 says all dialects run "over the same data". Handles are shared (a path resolves to the same UUID).
- Permissions: single model = Unix mode + optional NFSv4-style ACL. `pkg/metadata/acl` has no protocol imports (`docs/internals/acl-design.md:22-24`). NFSv4 ACE bits equal Windows bits (acl-design.md:7-20), so SMB security descriptors are built by direct mapping (`smb/handlers/security.go`). Evaluation is process-first-match with canonical ordering validation, max 128 ACEs, nil ACL = mode bits, empty ACL = deny all (acl-design.md:72-114). `chmod` rewrites only OWNER@/GROUP@/EVERYONE@ ACEs (acl-design.md:108-109). Fidelity limits are documented in `docs/guide/smb-acl-fidelity.md` (not read in full: UNVERIFIED).
- Case sensitivity: the store is case-sensitive and case-preserving (`basestore/capabilities.go:30-31`). SMB gets case-insensitive semantics by an exact lookup first and, on miss, a case-insensitive scan of the directory's children (`file_modify.go:109-147`; "NFS callers must keep using Lookup", :124). Consequences: O(n) scan on every SMB miss in a large directory (performance risk) and two names differing only by case (created over NFS) become ambiguous for SMB; behavior in that case is UNVERIFIED. EA names are case-insensitive (`file_types.go:82`).
- Other reconciliations: DOS attributes stored with mode (`service_dos_attr_mode_test.go`), SMB delayed-write mtime window (2 s) vs NFS frozen timestamps per write session (`faq.md:672-717`, write.go:534-538), xattr namespace shared between NFSv4.2 `user.*` and SMB EAs/streams (faq.md:640-641), special files metadata-only (faq.md:735-744), hard links supported.
- Known divergence: NFSv4 `change` attribute is derived from ctime and frozen during a write session, a deliberate RFC 7530 violation (faq.md:672-717).

## 7. Caching and offload to object storage

- Tiers: in-memory CAS-keyed LRU `Cache` (per share, volatile) -> journal on local disk -> S3 (`architecture.md:182-239`).
- Chunking happens at carve time, not on the write path: FastCDC min 1 MiB / avg 4 MiB / max 16 MiB (`pkg/block/chunker/params.go:18-20`), BLAKE3 per chunk, dedup against the synced-hash oracle, optional compress then encrypt per chunk (`SealChunk`, `remote.go:129-150`), packed into blocks of 4 MiB by default (`journal.Config.CarveBlockSize`, architecture.md:282-284), `PutBlock` to `blocks/<id>`, then one metadata transaction commits the block record, synced locators and FileChunk manifest rows (`engine/flush.go:372-534`, `DefaultCommitBlock`). PutBlock-before-commit means a crash leaves an orphan object (GC reclaims), never an unbacked record (architecture.md:284-287).
- Carve cadence: dispatcher tick 2 s default with age/size gate; per-shard carve lock serializes; adaptive upload window controls concurrent PutBlock (architecture.md:278-315).
- Eviction: whole fully-synced segments approx-LRU under disk pressure; unsynced data is never evicted so a full journal back-pressures writes (`backpressure_max_wait`); eviction paused while remote unhealthy (architecture.md:237-240, 344-352). `journal/evict.go:150` notes the shard lock is held across the seal's fsyncs; `:272` notes waiting out a whole carve pass including uploads.
- Read: journal warm, else manifest -> ranged GET -> BLAKE3 verify -> hydrate; sequential prefetch ("3-trigger threshold", `DefaultPrefetchBlocks = 64`, engine/types.go:56).
- Consistency: single writer node, so S3 is eventually a mirror; the metadata store is the source of truth for which chunks exist. GC is fail-closed mark-sweep keyed by remote identity with a 1 h grace period, snapshot hold manifests, open-unlinked hold, refcounted packed-block reclaim and optional compaction (architecture.md:410-528). A reader that resolved a locator before compaction moved the chunk re-resolves once on `ErrChunkNotFound` (architecture.md:493-499).
- Implication for NeroFS: remote objects are not self-describing. Without the Badger metadata (manifests, locators) the S3 bucket is not readable as files. DR means backing up the metadata store (snapshots hold manifests on local disk; RFC-26 catalog backups is design-only: Planned, UNVERIFIED implementation).

## 8. Identity mapping

- NFS: AUTH_UNIX (client-asserted UID/GID, trusted network only), AUTH_NULL, RPCSEC_GSS Kerberos (`security.md:75-110`). Squash modes per share: `none`, `root_to_admin`, `root_to_guest`, `all_to_admin`, `all_to_guest`, applied after share grant resolution and before file checks (`security.md:323-355`).
- SMB: NTLM (including guest fallback) and Kerberos via SPNEGO; optional AD join and NETLOGON pass-through (`internal/auth/netlogon`).
- UID/GID <-> SID: local users use a machine SID `S-1-5-21-a-b-c`; user RID = uid*2+1000, group RID = gid*2+1001 (`pkg/auth/sid/mapper.go:13-30, 97-115`). The machine SID is persisted and must be shared by nodes ("LOCKED, NODE-SHARED INVARIANT", mapper.go:24-29). Unknown SIDs map to a hash-based fallback SID (`mapper.go:314`).
- AD users: LDAP idmap via `idmap_ad` (RFC2307 attributes) or `idmap_rid` algorithmic fallback so the same AD user gets the same UID over SMB and NFS (`docs/guide/identity.md:29-50`, `pkg/identity/ldap`). Kerberos principals map to control-plane users. ACE "Who" strings are `user@domain` or `OWNER@/GROUP@/EVERYONE@` (acl-design.md:41-49).
- Group membership comes from the control plane or LDAP, not from AUTH_UNIX supplementary GIDs alone (UNVERIFIED precedence; see `pkg/metadata/auth_identity.go`, not read in detail).

## 9. Weak points

### 9.1 Data-integrity risks
1. Data/metadata non-atomicity on the write path, acknowledged in code (`io.go:221-224`). Mitigated by size reconcile and durable-extent clamp, which together are subtle invariants.
2. Default acks are local-only: "committed" means journal fsync, not offloaded. Remote unhealthy means eviction paused, journal fills, writes back-pressure (architecture.md:344-352). RPO to S3 is unbounded under outage.
3. Namespace ops default to relaxed durability (about 100 ms loss on power loss) and `relaxed_metadata_commit` disables per-read verification (durability.md:76-119, 199-215). The "writeback tier" can downgrade FILE_SYNC and SMB CLOSE/FLUSH metadata durability (`io.go:379-381`).
4. Local integrity is CRC32 only; BLAKE3 only on remote fetch (durability.md:166-190). A journal-only (not yet offloaded) corruption fails with EIO, there is no second copy.
5. The durability knobs changed meaning recently (single enum split into two axes with upgrade carry-over, durability.md:24-29): migration code paths are high risk.
6. Kernel dirty-page semantics: designers handled fsync-error stickiness (good), but a default `dirty_expire` of 30 s still leaves never-fsyncing writers exposed (durability.md:128-135).
7. 64-bit inode/FileIndex derived by hashing/truncating UUIDs (types.go:108-114, query_directory.go:692-700): no collision handling seen.
8. The Badger-only metadata store means the integrity of the whole namespace rests on one embedded LSM directory with a process lock (`badger/store.go:357` comment: directory lock).

### 9.2 Test gaps (measured)
- Test code is larger than source (348,749 vs 317,415 LOC). 15 of 142 packages have no tests, all small. 268 `t.Skip` calls (reasons not categorized; UNVERIFIED how many are environmental).
- Conformance claims (pjdfstest, smbtorture, WPTS, pynfs WRT18 divergence) are external harnesses driven from `test/`; I did not run them. Real clients (Linux kernel NFS, Windows, macOS) are exercised by e2e under `test/e2e` which needs Linux and root (README:309-311).
- No chaos or power-failure testing harness verified (durability tests inject fsync failures via `segSync` seam, `shard.go:117-121`, which is good but not a real power-loss test). UNVERIFIED for dm-flakey style tests.

### 9.3 TODO/FIXME hotspots
Only 5 literal `TODO|FIXME|XXX|HACK` hits in 1,284 non-test Go files, and 2 of those are false positives (`internal/dfsbench/backend/zerofs.go:12` matches the word "hack"; `test/harness/run/readers.go:61` matches `# TODO` in a TAP parser). The project instead uses `ponytail:` comments (102 occurrences; they document known costs/trade-offs) and cites issue numbers (654 `#NNNN` references in non-test code). So I list the top 20 debt hotspots by those markers:

| # | Location | Marker and meaning (quoted from source where short) |
|---|---|---|
| 1 | `pkg/controlplane/models/adapter_settings.go:75` | TODO: NFSv4.1 session limits "not yet active" (settings not wired) |
| 2 | `pkg/adapter/smb/adapter.go:1021` | TODO: resolve DurableHandleStore per share for multi-store topologies |
| 3 | `internal/adapter/smb/changenotify/registry.go` (6 ponytails, 2,237 LOC) | change-notify registry, concurrency-sensitive |
| 4 | `pkg/block/engine/offline.go:88,187,245,318,354` (5) | O(live ranges) scans, per-payload manifest reads, time-window instead of invalidation |
| 5 | `pkg/metadata/block_record_store.go:126,365,428,553,558` (5) | O(n log n) per carve run; read-coherence fix noted as separate from refcount correction |
| 6 | `pkg/block/journal/evict.go:150,272,335` | shard lock held across four fsyncs; eviction waits whole carve pass incl. uploads; full index walk |
| 7 | `pkg/block/journal/store.go:636,724,1574` | cold-log fsync under shard lock stalls that shard |
| 8 | `pkg/block/journal/segment.go:90,278` | membership hint not yet implemented; shard lock held across three writes |
| 9 | `pkg/adapter/nfs/drc.go:93` | DRC entry has no owner token |
| 10 | `pkg/adapter/nfs/connection.go:301` | "last writer wins" race on reported NFS version |
| 11 | `pkg/metadata/pending_writes.go:109` | pending-write state "keyed by file handle alone" (no per-open notion) |
| 12 | `pkg/block/gc/sweepguard.go:39,79` | sweep guard ceilings bounded by age (an hour of dedup adoptions) |
| 13 | `pkg/block/engine/syncer.go:17` | one struct and one mutex span cover fetch-dedup, readahead, health |
| 14 | `pkg/block/engine/fetch.go:515` | no per-hash local-presence probe (journal not hash-keyed) |
| 15 | `pkg/block/engine/readahead.go:10` | arbitrary eviction of readahead state |
| 16 | `pkg/metadata/dir_times.go:40` | no background evictor for directory-time bumps |
| 17 | `pkg/controlplane/runtime/netgroups.go:24` | package-scoped state, a second Runtime in one process would share it |
| 18 | `pkg/controlplane/runtime/shares/cold_seed.go:45` | O(files) manifest scan once per local tier at share start |
| 19 | `pkg/metadata/store/badger/store.go:677` | serial decode pass; realign on a ten-million-file store is slow |
| 20 | `pkg/metadata/store/badger/objects.go:557,637` | O(n) key scans per read or per hole |

Other size/complexity risks: `session_setup.go` 2,426 LOC, `set_info_file.go` 2,097, `durable_context.go` 1,637, `create.go` 1,634 (SMB state machines), `backchannel.go` 1,624 (NFSv4.1).
Documented known divergences: pynfs WRT18 (frozen change attribute), `utimensat/09.t:test5` (NFSv3 2106 limit), NFSv3 ETXTBSY, special files metadata-only (faq.md:577-785).

### 9.4 Security concerns
- README says "No security audit" (`README.md:30,321`); `docs/guide/security.md:66-71` lists: no encryption at rest, no audit logging for file operations. (Inconsistency: README:72 advertises client-side envelope encryption of block content in the remote store; the local journal and Badger metadata are plaintext, per encryption-design.md:5-14 and security.md:70.)
- AUTH_UNIX is trusted as-is (security.md:95-103); NFSv3 has no transport encryption unless NFS-over-TLS (RFC 9289) or krb5p; SMB guest fallback exists (security.md:119).
- Opt-in `InsecureSkipVerify` exists in LDAP, netlogon, CLI/apiclient (nolint:gosec annotated, "off by default"): `pkg/identity/ldap/config.go:55`, `pkg/apiclient/client.go:62-107`, `internal/auth/netlogon/join.go:338,385`, `cmd/dfs/commands/daemon_wait.go:105` (unconditional `InsecureSkipVerify: true` for a local daemon-wait probe; endpoint not verified, UNVERIFIED whether localhost only).
- Handle is the credential for NFSv3 ("the handle is the credential and it outlives restarts", `nfs_v3_dispatch.go:94-101`); export policy re-checked on every op, which is good.
- Control plane: REST + JWT, initial admin password flow at first run (README:134). Not reviewed.
- Positive: RPC credential validation rejects unverified RPCSEC_GSS (`pkg/adapter/nfs/dispatch.go:50-82`), SMB signing/encryption/preauth/validate-negotiate implemented (security.md:48-65).

### 9.5 Scalability and HA
- Single node only: "No clustering or high availability, no replication (except via S3 bucket replication), single point of failure" (`faq.md:748-753`). A distributed transactional KV (TiKV) is Planned, "not yet implemented" (`README.md:70`). RFC-10 (journal replication), RFC-11 (ownership/shards), RFC-15 (topology), RFC-12 (snapshots), RFC-14 (open state) exist as design documents under `docs/internals/rfcs/` (31 RFC files, rfc-0 to rfc-30, several MB). RFCs are design intent, Planned status, not implementation.
- Single-process-per-metadata-dir (Badger directory lock). Per-share stores let multi-share scale on one host only.
- Memory: Badger block cache tuning FAQ (`faq.md:119`), in-memory lock/lease/open-file state, whole-directory scans for SMB case-insensitive misses.
- Carve fan-out limited by per-shard carve lock; "with many small files that shard count, not the window, is usually the real ceiling" (architecture.md:313-315).

## 10. Port-vs-reimplement assessment for NeroFS (Rust)

### 10.1 Preserve behaviorally (good designs)
1. Journal-in-front-of-object-store model with explicit commit points (WriteAt never fsyncs; Commit does; ack policy separate from upload policy). Preserve the two-axis durability vocabulary (`commit_ack`, relaxed metadata) and the honest reporting (`Durable()`, `DurableExtent()`).
2. fsync-failure stickiness and group commit (`shard.go:77-116`, `store.go:796-852`).
3. Never-zero-fill-on-uncertainty rule (`localstore.go:42-72`) and fail-closed BLAKE3 verification on remote fetch.
4. Content-defined chunking + packed blocks + metadata-transaction commit after PutBlock, with the three reconcile classes for orphans (architecture.md:284-287, 484-499).
5. Mark-sweep GC with holds (snapshots, open-unlinked), per-remote serialization and grace period.
6. Single unified lock manager across NFS/NLM/NFSv4/SMB with explicit break orchestration and grace/reclaim; cross-protocol holder translation.
7. NFSv4 ACL as the canonical ACL model (bit-identical with Windows) plus mode sync rules.
8. Size-never-ahead-of-durable-data invariant (commit-time clamp + startup reconcile).
9. Per-share isolation of journal and cache; ref-counted shared remote.
10. Per-op re-check of export policy even for stateless NFSv3 (dispatch.go:64-123).
11. Test strategy: store conformance suite (`pkg/metadata/storetest`), block-store conformance (`blockstoretest`), fsync-fault injection seam, pjdfstest/smbtorture/WPTS/pynfs as external truth.

### 10.2 Accidental or fixable
- Handle format `share:uuid` (ASCII, 27-byte share limit, share name embedded). Use a fixed binary handle (share id + file id + generation) and keep it stable.
- Case-insensitive SMB lookup by scanning children; use a casefolded secondary index.
- Deferred in-memory pending-write state plus durable-extent clamp is intricate; consider making size/mtime a first-class log record in the same journal so one fsync covers both.
- Two separate sync policies (Badger `SyncWrites` vs journal fsync vs 100 ms ticker) invite skew; a unified WAL or single transactional store would remove the reconcile step.
- Locks described as ephemeral in `store.go` yet persisted; state placement is inconsistent across docs.
- Control plane via GORM with SQLite/Postgres plus Badger per share is three stores to back up; NeroFS should decide one catalog story up front (DittoFS RFC-26 only a design).
- Documentation drift (security.md says no encryption at rest, README says envelope encryption; durability.md and architecture.md still mention the vestigial knobs, architecture.md:266-270).
- Hash-truncated 64-bit file IDs.

### 10.3 Go idioms that map badly to Rust
| Go idiom in DittoFS | Rust mapping problem |
|---|---|
| Goroutine per request + semaphore, blocking handlers that call into locks/IO | Choose async (tokio) or thread-per-core deliberately; blocking `fsync` and Badger calls must go to `spawn_blocking`/dedicated threads; SMB lease breaks that block a request while waiting for a client ack need async parking (see `lock_async.go`, "park" logic) |
| `sync.Cond` group-commit, `sync.RWMutex` held across fsync (`journal/evict.go:150`) | Holding locks across `.await` or blocking calls; use actor/channel batching for group commit |
| `any`-typed `SetRuntime(rt any)` to dodge import cycles | Use traits plus dependency injection; no cycle problem in crate graph if layered |
| Wide interfaces with optional capabilities via type assertion (`RelaxedTransactor`, `payloadSizer`, `DurabilityReporter`) | Model as traits with default methods or capability enums; `dyn Any` downcasts are unidiomatic |
| `context.Context` cancellation everywhere | Per-request cancellation tokens; `Drop` semantics differ; make cancel-safety explicit for fsync and metadata txn |
| Panics recovered per request (`handleRequestPanic`, 30 `panic(` calls) | Rust `panic` unwinding policy; prefer `Result` and catch_unwind only at task boundary |
| Package-global state (netgroups.go:24, serverBootTime global) | Explicit state objects |
| `[]byte` aliasing and pool-backed buffers (`pool.Put(rawMessage)`) | Lifetimes/ownership: `Bytes` with refcount or arena; XDR/SMB codecs would borrow from the request buffer safely if designed up front |
| Struct embedding for interface composition (`Transaction` embeds `Files`+`Shares`+...) | Trait inheritance/supertraits or a transaction struct with sub-handles |
| Badger (Go LSM) | No equivalent; candidates are redb, fjall, RocksDB bindings, or an own log. The embedded LSM choice drives the durability design (SyncWrites=false + explicit Sync). Evaluate separately (T3) |
| Reflection/struct-tag config (`mapstructure`, GORM models) | serde-based config; schema migration needs explicit design |
| Sticky atomics and generation counters (`syncedVersion`, `errSeq`) | Direct translation works with `AtomicU64`; keep the semantics, not the code |

### 10.4 Port-effort estimate by area (qualitative)
- Highest value / moderate effort: journal + engine + carve + GC (about 100 non-test files under `pkg/block`), keeping format versioning (`pkg/block/README.md` format stamp).
- Highest risk / highest effort: SMB handlers (session_setup, create, durable, leases, change notify), NFSv4 state and backchannel, NLM/NSM. These are protocol-conformance-driven; reuse the external suites and the project's test inventory as the acceptance list rather than porting Go tests line by line.
- Cheap to redo better: control plane API, CLI, k8s operator (outside scope for parity).

## 11. UNVERIFIED items (explicit)
- Whether NFSv3 I/O is gated by SMB byte-range locks in any other path (only static reading; no run).
- Behavior when two names differ only by case on an SMB-visible share.
- Collision handling for hashed 64-bit inode/FileIndex.
- Contents of 268 `t.Skip` sites; which CI jobs run which suites; real-world power-loss testing.
- Defaults for SMB signing/encryption modes and guest access (config reference not read in full).
- Stale-vs-live status of the store.go "locks are ephemeral" comment.
- Anything in RFC files (31 documents, several MB): read only the index-level and the architecture doc; RFC statements are not treated as implementation.


