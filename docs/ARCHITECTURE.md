# NeroFS — Architecture

> Status: **Proposed** (Phase 0, 2026-11-29; updated 2026-11-30). Feature status: `PROJECT_STATUS.md` §1.
> ADR-0001–0012 are Accepted (see `adr/` for each one's status). Management plane: `MANAGEMENT_PLANE.md`.
> Evidence base: `UPSTREAM_CODE_ANALYSIS.md` (DittoFS internals), `COMPETITOR_FEATURE_MATRIX.md`,
> `RUST_TECHNOLOGY_EVALUATION.md`, `DITTOFS_FEATURE_INVENTORY.md`.

## 1. Architectural drivers (ranked)

1. **Integrity:** an acknowledged write has a documented durability class and survives what that
   class promises; corruption is detected and never served.
2. **Security:** deny by default; authentication, authorization and network context are separate,
   explicit inputs to every decision; memory-safe parsers for every wire protocol.
3. **Cross-protocol correctness:** one namespace, one lock/lease state, one permission model, with
   the limits written down (`PROTOCOL_COMPATIBILITY.md`).
4. **Operability:** single static binary for small sites; same binary scales to a cluster later.
5. **Performance:** measured, never assumed (`BENCHMARK_STRATEGY.md`).
6. **Evolvability:** new protocols, backends and identity providers plug in without touching the core.

## 2. System context

```mermaid
flowchart LR
  subgraph Clients
    W[Windows / macOS<br/>SMB 3.1.1]
    L[Linux / BSD<br/>NFSv3 / v4.x]
    O[Apps, backup tools<br/>S3 API]
    B[Browsers<br/>WebDAV / HTTPS]
    M[Mobile apps iOS / Android<br/>HTTPS API: REST / WebDAV]
    S[Scripts, admins<br/>SFTP]
    A[nerofs-agent<br/>desktop only]
  end
  subgraph Networks
    LAN[(Private LAN)]
    NN[(NeroNet fabric)]
  end
  N[NeroFS server]
  ID[(Identity: local / LDAP / AD+Kerberos / OIDC)]
  ST[(Storage: local FS, NVMe, S3, RustFS, Ceph)]
  OPS[(Ops: Prometheus, OTel, SIEM)]
  W & L & O & B & M & S & A --> LAN & NN --> N
  N --> ID
  N --> ST
  N --> OPS
```

Public Internet listeners are **off by default** (ADR-0008). Every connection is classified into a
network zone (`lan`, `neronet`, `public`, `unknown`) before any protocol byte is parsed. Mobile apps
(iOS, Android) are not protocol clients of the file servers: they use the HTTPS API (`nerofs-api`
REST and WebDAV; `CROSS_PLATFORM_STRATEGY.md`). `nerofs-agent` is desktop only.

## 3. Logical architecture

```mermaid
flowchart TB
  subgraph Edge["Edge (per protocol, untrusted input)"]
    NFS[nerofs-nfs<br/>ONC RPC, NFSv3, NLM/NSM, NFSv4.x]
    SMB[nerofs-smb<br/>SMB2/3, signing, encryption, leases]
    S3[nerofs-s3<br/>S3 REST, SigV4]
    DAV[nerofs-webdav]
    SFTP[nerofs-sftp]
    API[nerofs-api<br/>REST/OpenAPI, admin auth]
  end
  NET[Network gate<br/>zone classification, listener policy<br/>NeroNet adapter]
  subgraph Security
    AUTHN[AuthN providers<br/>local, LDAP, Kerberos/GSS, NTLM, OIDC, SigV4]
    POL[Policy engine<br/>principal × device × zone × share × op → Decision]
    AUD[Audit log<br/>append-only, hash-chained]
  end
  subgraph Core["Filesystem core (protocol-neutral)"]
    VFS[VFS<br/>ops, semantic profiles, ACL eval]
    LCK[State manager<br/>byte-range locks, share modes,<br/>leases, oplocks, delegations, grace]
  end
  subgraph Persistence
    META[Metadata engine<br/>inodes, dirents, casefold index,<br/>ACLs, xattrs, manifests, persisted state]
    JNL[Journal<br/>unified WAL: data + metadata intents]
    DP{Data plane}
    NAT[Native File Mode<br/>host filesystem]
    OBJ[Virtual Object Mode<br/>chunks: local tier + remote objects]
  end
  CP[Control plane<br/>catalog, config, jobs, health]
  OBS[Observability<br/>tracing, metrics, health]

  NFS & SMB & S3 & DAV & SFTP --> NET
  API --> NET
  NET --> AUTHN --> POL
  POL --> VFS
  POL --> AUD
  AUTHN --> AUD
  CP --> AUD
  VFS --> LCK
  VFS --> META
  VFS --> JNL
  JNL --> META
  JNL --> DP
  DP --> NAT
  DP --> OBJ
  API --> CP
  CP --> META
  Core -.-> OBS
  Edge -.-> OBS
```

### Responsibilities and ownership of shared state

| Component | Owns (single writer) | Reads | Must never |
|---|---|---|---|
| Edge adapters | Connection and session state of their protocol (SMB sessions/channels, NFSv4 client records until persisted, RPC DRC) | Decisions, VFS results | Touch metadata or data directly; make authorization decisions |
| Network gate | Zone classification per connection; listener binding | NeroNet adapter, static CIDR config | Grant access by itself (membership is an input, not a permit) |
| AuthN | Credential verification, principal construction | Identity providers, secret store | Decide access |
| Policy engine | Nothing persistent; pure function over policy snapshot | Policy snapshot from control plane, ACLs from metadata | Cache a decision beyond a revocation epoch |
| VFS | Operation semantics, semantic-profile enforcement | Metadata, state manager | Bypass the journal for durable changes |
| State manager | Locks, share modes, leases, oplocks, delegations, grace periods (in memory, persisted through the journal) | — | Block a reactor thread while waiting for a lease break ack |
| Metadata engine | Namespace and all persisted file state | — | Be written by anything but VFS/journal apply and control plane (catalog keys) |
| Journal | Ordering and durability of every acknowledged change | — | Report durable before fsync completed; forget a failed fsync |
| Data plane | Bytes of file content | Journal (to drain) | Serve unverified bytes |
| Control plane | Catalog: shares, users, groups, policies, backends, jobs | Metadata (stats) | Live in a different durability domain without a backup story |

## 4. Key design decisions

### 4.1 One core, two data planes (answers spec §9)

Native File Mode and Virtual Object Mode share the VFS, metadata engine, journal, state manager and
policy engine. They differ only in the data plane behind `DataPlane`, which advertises
`BackendCaps` (snapshots, reflink/clone, sparse, checksums, compression, encryption, dedup,
immutability). The VFS exposes a feature only if the dataset's plane has the capability or the
core can provide it on top.

- **Virtual Object Mode** (planned default for new datasets; today the server creates a native dataset
  unless `mode = "object"` is set, Experimental): NeroFS owns layout. Content-defined chunks
  (FastCDC, as DittoFS), each chunk checksummed (BLAKE3), optional compress-then-encrypt, packed
  into blocks on a local tier, drained to remote object stores. All enterprise features (snapshots,
  versioning, dedup, tiering, immutability) are native here.
- **Native File Mode** ("compatibility mode"): bytes are ordinary files on ext4/XFS/Btrfs/ZFS so
  existing data can be shared in place. Out-of-band edits are possible, so NeroFS watches with
  fanotify/inotify, re-validates on access (mtime/size/inode generation) and **downgrades
  guarantees**: no NeroFS checksums or dedup; snapshots only if the host FS provides them
  (Btrfs/ZFS); cross-protocol locks only protect NeroFS clients. The admin UI shows the reduced
  guarantee set.

### 4.2 Unified journal (improves on DittoFS)

DittoFS fsyncs data in its journal but keeps size/mtime in memory and namespace ops under a
separate, relaxed Badger sync, then reconciles at start (`UPSTREAM_CODE_ANALYSIS.md` §4, §10.2).
NeroFS uses **one write-ahead journal per dataset** whose records carry both data and the metadata
intent (size, mtime, namespace change). One group-commit fsync makes both durable; the metadata
engine is a materialized, checkpointed view of the journal. Consequences: no data/metadata skew,
no startup reconcile, crash recovery = replay from last checkpoint. Kept from DittoFS: sticky
fsync failure, group commit, CRC per record, torn-tail truncation.

Durability classes (every reply declares one):

| Class | Meaning | Used by |
|---|---|---|
| `volatile` | In server memory/page cache only | NFS `UNSTABLE` WRITE, SMB WRITE without WRITE_THROUGH |
| `local-durable` | Journal record fsynced on local media | NFS FILE_SYNC/COMMIT, SMB FLUSH/WRITE_THROUGH, namespace ops (default: **strict**, not relaxed) |
| `replicated-durable` | Also on N ≥ 2 independent devices or nodes (Phase 6) | Opt-in per share |
| `remote-durable` | Also stored in the remote object tier | Opt-in per share (`commit_ack = remote`), including S3 PUT/CompleteMultipartUpload; the default for S3 PUT is `local-durable` |

Default namespace durability is **strict** (`local-durable`), unlike DittoFS's relaxed 100 ms
default; group commit amortizes the cost. Relaxing it is an explicit per-share setting shown as a
warning.

**Implemented in Phase 1 (WP-1.5, `crates/nerofs-vfs`), for one `posix` dataset; the native data
plane adapter `NativeData` is Linux only.** The metadata flow is:

1. *Write-ahead.* Every mutation is one self-contained journal record that holds post-images
   (resulting values, never deltas), so applying it is a blind put or delete and replay is idempotent
   (R-1.5-2). The data bytes of a `write` travel inside the WRITE record together with the inode
   post-image (R-1.5-3); a request above `MAX_IO` (8 MiB) is refused. Data and metadata therefore
   share one fsync.
2. *Overlay.* A record that is logged but not yet applied lives in an in-memory overlay; readers see
   the engine plus the overlay, so a `volatile` write is readable before it is durable (R-1.5-7). The
   overlay is bounded (`max_pending_bytes` and `max_pending_records`; mutators wait above them).
3. *Applier.* One thread per dataset, the only writer of the metadata engine and of the data plane,
   applies only records at or below the durable LSN: data effects first, then one engine transaction
   committed `Lazy` (R-1.5-4, C1-2). A data-plane or engine failure fails the dataset: mutations
   return `ReadOnly`, data reads `Io`, metadata reads stay served (R-1.5-10).
4. *Checkpoint,* in this order: sync the dirty host files and directories; put key `K` = applied LSN
   and commit `Checkpoint` in the engine; retire journal segments below `K + 1`. Cadence: 64 MiB of
   applied payload, 50,000 applied records or 30 s, after recovery and at `close`. With the bounds of the
   overlay this limits what a crash leaves to replay to about 100,000 records, but not while the disk of the
   metadata is full: a checkpoint is then put off until there is room or 64 MiB have been applied.
5. *Recovery with two cursors* (R-1.5-5). The engine replays from its applied LSN + 1; the data plane
   replays from `K + 1`, because a kept lazy engine commit can be ahead of host pages that a power cut
   dropped. A missing host file for a live inode is `Corrupt`; only a file that the replayed range
   itself removes may be absent (R-1.5-19).

Tests: `vfs_agrees_with_the_model` (property test against an independent reference model), the crash
sweep `crash_random_workload` and the targeted crash tests in `crates/nerofs-vfs/src/vfs/tests/`
(`TESTING_STRATEGY.md` §2). The lab evidence for G4 is recorded in the phase ledger.

### 4.3 File identity and handles

- Inode ids are allocated (64-bit, never reused within a dataset) plus a 32-bit generation.
  Implemented in WP-1.5: ids come from blocks of 1 024 reserved by an ALLOC record that is synced
  *before* any id of the block is used, so an id a reader may have seen is never reissued after a
  crash (R-1.5-8); the generation is always `Generation::INITIAL` in Phase 1 because ids are never
  reused. In the native data plane the host file is named from the inode id alone, never from a
  client-supplied name (R-1.5-6, `STORAGE_ENGINE_DESIGN.md` §5).
- NFS file handle (≤ 64 bytes, opaque): `version | dataset_id | inode | generation | MAC`, where
  MAC is a truncated keyed MAC over the preceding fields. Key rotation: two active keys (current +
  previous) with an overlap period; the version field carries the key id, so handles minted before a
  rotation stay valid until the previous key retires. This stops
  NFSv3 handle forging/guessing, which matters because "the handle is the credential" in NFSv3
  (DittoFS comment `nfs_v3_dispatch.go:94-101`). Handles survive restarts and share renames.
- SMB FileId persistent half = inode-derived stable id; volatile half random per open.

### 4.4 Cross-protocol state and semantic profiles

One state manager per dataset holds every lock, share mode, lease, oplock and delegation. All
protocols ask it before I/O (`check_io(range, mode, owner)`), including NFSv3 (fixing the
asymmetry found in DittoFS). Break orchestration is asynchronous: the requesting operation parks
on a future with a deadline; no thread blocks.

Each share has a **semantic profile** (`PROTOCOL_COMPATIBILITY.md`):

| Profile | Case | ACL authority | Writable via | Read-only via |
|---|---|---|---|---|
| `posix` | sensitive | POSIX mode + NFSv4 ACL | NFS, SFTP, WebDAV | SMB (optional RW with documented limits), S3 |
| `windows` | insensitive, preserving (casefold index) | NFSv4/Windows ACL | SMB, WebDAV | NFS (optional RW), S3 |
| `object` | sensitive, flat keys | bucket/object policy | S3 | WebDAV, NFS, SMB |
| `mixed` | insensitive, preserving; refuses names colliding by case | NFSv4 ACL canonical | all, with documented restrictions | — |

### 4.5 Identity and policy (AuthN ≠ AuthZ)

`Principal` (from AuthN) + `DeviceContext` (agent attestation, mTLS client cert, NeroNet device id)
+ `NetworkZone` + `Share` + `Operation` + object ACL → `Decision{allow|deny, reason, audit_id}`.
Deny by default; the policy snapshot carries a revocation epoch, so revoking a session or device
invalidates cached decisions within a bounded time (target ≤ 5 s, to be tested).
Identity mapping keeps DittoFS's stable SID/UID/GID scheme (machine SID, RID formula, idmap_ad /
idmap_rid) so data migrated from DittoFS keeps ownership.

### 4.6 Runtime and I/O model (provisional, ADR-0003)

- **Network and protocol state machines:** Tokio multi-threaded runtime. Reason: mature, portable,
  ecosystem (rustls, hyper/axum, tonic), and cross-connection shared state (one lock manager per
  dataset) fits a work-stealing runtime better than thread-per-core sharding.
- **Storage I/O:** behind an `IoBackend` trait with two implementations: (a) portable blocking
  pool (`pread`/`pwrite`/`fsync` on dedicated threads) — works everywhere, including
  without io_uring as the spec requires; (b) io_uring on Linux on dedicated ring threads. The
  blocking pool is the default until a follow-up ADR (after the Phase 1 benchmark) changes it.
- Thread-per-core runtimes are **not** adopted for v1: Glommio and Monoio are Linux-centric and
  stale; Compio is cross-platform but young (`RUST_TECHNOLOGY_EVALUATION.md`); all of them force
  sharding of state that NeroFS needs shared. Revisit with benchmark evidence.

### 4.7 Metadata engine (provisional, ADR-0004)

Embedded, transactional, crash-safe KV under a NeroFS-owned schema, behind a `MetadataEngine`
trait with a conformance test suite (as DittoFS's `storetest`). Single-node engine candidates and
the HA path (replicated journal + Raft-replicated metadata, Phase 6) are evaluated in
`METADATA_ENGINE_DESIGN.md` and `RUST_TECHNOLOGY_EVALUATION.md`. PostgreSQL returns as an optional
engine (Phase 6) for operators who want it (DittoFS removed it in v0.35.0 for scope reasons);
SQLite is likewise Phase 6.

### 4.8 Kerberos, NTLM and GSSAPI

Pure-Rust SPNEGO/Kerberos/NTLM exist but are young; MIT/Heimdal GSSAPI is mature but C. Proposal:
an `nerofs-gss` boundary crate with two implementations, evaluated in Phase 3: a Rust one and a
system-GSSAPI FFI one. The FFI variant **must** run out-of-process (small helper speaking a local
socket, sandboxed) so a bug in C code cannot corrupt the server (THREAT_MODEL TM-SC-04). Decision
by interop tests against AD and FreeIPA.

### 4.9 Encryption at rest covers every tier

Per-dataset encryption applies to the journal, the metadata engine files and the local chunk tier,
not only to remote chunks (DittoFS encrypts remote blocks only). It exists for Virtual Object Mode only
(Experimental, `CONFIGURATION.md`); a Native File Mode dataset is not encrypted by NeroFS. Keys and KMS options are in
`SECURITY_ARCHITECTURE.md` §5. This supersedes THREAT_MODEL TM-CX-03's assumption that journal and
metadata encryption is delegated to the host in v1; host-level disk encryption (LUKS) remains a
supported additional layer.

### 4.10 Native vs delegated features (spec §10)

"Native" = NeroFS implements it in its own data/metadata plane. "Delegated" = NeroFS relies on the
backend or host and only reports what the backend offers (`BackendCaps`, §4.1). All entries are
**Planned**; phases follow `ROADMAP.md`. Where the answer depends on the plane, both are given
(VOM = Virtual Object Mode, NFM = Native File Mode).

| Spec §10 item | Native in NeroFS | Delegated to backend/host | Phase |
|---|---|---|---|
| Pools | Dataset placement over local paths and remote backends (VOM) | NFM: the host filesystem or volume manager (ZFS pool, LVM) | 2 |
| Shares / exports | Native (control-plane catalog, per-protocol exports) | — | 1–3 |
| Multi-tenancy | Native (tenant-scoped catalog, policy, quotas) | — | 6 |
| Quotas | Native counters (share, user, group) | NFM: host quotas are not used | 2 |
| Snapshots | VOM: native, metadata-level | NFM: only if host FS provides them (Btrfs/ZFS) | 2 (immutable: 6) |
| Versioning | VOM: native (object manifests) | NFM: not provided | 5–6 |
| Recycle bin | Native (namespace-level trash) | — | 5 |
| Compression | VOM: native (compress-then-encrypt) | NFM: host FS compression | 5 |
| Dedup | VOM: native, scoped per erase domain (BACKLOG S-07), if accepted | NFM: not provided | 5+ (deferred) |
| Checksums and integrity | VOM: native (BLAKE3 per chunk, scrub) | NFM: host FS checksums only; downgrade shown | 2 |
| Encryption at rest | Native per dataset, all tiers (§4.9) | NFM: LUKS/dm-crypt as an additional layer | 2 |
| Encryption in transit | Native (TLS, SMB encryption, RPCSEC_GSS) | — | 3 |
| Tiering | VOM: native local tier + remote drain | NFM: not provided | 2 |
| SSD/NVMe caching | Native cache layer (VOM) | Host page cache / bcache / dm-cache | 2 |
| Read-ahead and write batching | Native (read-ahead, journal group commit) | Kernel readahead | 1–2 |
| Thin provisioning | Native for VOM datasets (allocation on write; quotas are limits, not reservations) | NFM: sparse files of the host FS | 2 |
| Incremental / immutable backups | Native export of snapshots (Planned) | Backend snapshots and object lock | 6 |
| Point-in-time recovery | Native from snapshots plus journal retention (Planned) | — | 6 |
| Replication | Native journal replication (HA, §4.2) | Remote-backend replication (S3 CRR, Ceph) is delegated (`PRODUCT_VISION.md` C3) | 6 |
| Erasure coding | — (not implemented) | Delegated to Ceph/RustFS/object store (`PRODUCT_VISION.md` C3) | — |
| HA | Native (Raft-replicated metadata and journal) | — | 6 |
| DR | Native (replication, backup export) | Backend DR | 6 |
| Backend migration | Native copy/drain job between backends (Planned) | — | 6 |
| Federation | Native (Planned) | — | 6 |
| Unified namespaces | Native (virtual namespace across datasets, Planned) | — | 6 |
| Ransomware detection and protection | Native detection (alert-first, BACKLOG I-13) and immutable snapshots | Backend object lock | 6 |
| Data residency | Native placement policy per dataset/backend (Planned) | Region of the remote backend | 6 |
| Complete auditing | Native (append-only, hash-chained audit log) | SIEM export | 3–4 |
| Lifecycle management | Native policy jobs (expiry, tiering; Planned) | Backend lifecycle rules (S3) | 6 |

### 4.11 Plugins and remote access

Extensions use three plugin kinds — built-in (compiled in, off at runtime until enabled),
WebAssembly components (sandboxed hooks and sinks) and out-of-process gRPC plugins (heavy
integrations) — all behind capability grants that default to deny (`PLUGIN_ARCHITECTURE.md`,
ADR-0010). Off-network access is a built-in **Remote Access plugin, disabled by default**; when an
admin enables it, only encrypted, certificate-authenticated remote paths are allowed and the admin
API is never exposed (`REMOTE_ACCESS_PLUGIN.md`, ADR-0011, owner decision D15).

## 5. Write path (Virtual Object Mode, NFS FILE_SYNC example)

```mermaid
sequenceDiagram
  autonumber
  participant C as NFS client
  participant E as nerofs-nfs
  participant P as Policy
  participant V as VFS
  participant S as State manager
  participant J as Journal
  participant M as Metadata view
  participant D as Data plane (drain)
  C->>E: WRITE(fh, off, data, FILE_SYNC)
  E->>E: verify handle MAC, decode, map credential
  E->>P: decide(principal, device, zone, share, WRITE, inode)
  P-->>E: allow (audit id)
  E->>V: write(inode, off, data, Durability::LocalDurable)
  V->>S: check_io(inode, range, write, owner)
  S-->>V: ok (breaks conflicting leases first, async)
  V->>J: append(DataRecord + SizeMtimeIntent)
  J->>J: group commit → fsync
  J-->>V: durable(lsn)
  V->>M: apply(lsn) (in memory, checkpointed later)
  V-->>E: ok, attrs, durability=local-durable
  E-->>C: WRITE3resok (committed=FILE_SYNC, verf)
  Note over J,D: later: carve → chunk (FastCDC) → BLAKE3 → compress → encrypt → pack → PUT → metadata commit → journal truncation
```

## 6. Crate layout (revised from spec §14)

The spec's 19 crates are a fine end state but premature now: several boundaries are not yet proven
and cross-crate trait churn is expensive. Start with **9 crates** and split when a boundary is
stable (each split is an ADR).

| Crate (Phase 1–3) | Contains (future split) | Depends on |
|---|---|---|
| `nerofs-core` | ids, errors, config types, durability classes, glossary types, observability glue (→ `nerofs-observability`) | — |
| `nerofs-journal` | WAL, group commit, recovery, checkpoints | core |
| `nerofs-metadata` | `MetadataEngine` trait, schema, engines, conformance suite | core, journal |
| `nerofs-storage` | `DataPlane`, native plane, object plane, chunker, cache (→ `nerofs-cache`), remote drivers | core, journal |
| `nerofs-vfs` | operations, semantic profiles, ACL evaluation, state manager (→ `nerofs-locking`) | core, metadata, storage, journal |
| `nerofs-security` | authn providers, policy engine, audit (→ `nerofs-auth`, `nerofs-policy`, `nerofs-audit`), network gate with `StaticFabric` (Phase 3) + NeroNet adapter trait (→ `nerofs-neronet`); the GSS boundary (`nerofs-gss`, §4.8) lives inside this crate until the GSS ADR (Phase 3) decides whether to split it | core |
| `nerofs-nfs` | ONC RPC, XDR, NFSv3, MOUNT, NLM/NSM; later v4.x | core, vfs, security |
| `nerofs-api` | REST/OpenAPI, control-plane services | core, vfs, security, metadata |
| `nerofs-advisor` (tool) | bottleneck advisor: probes a Linux machine, samples it under load, names the limiting resource, recommends what to change (`plan/perf/PERF-ADVISOR.md`); observes only, never links the storage stack | core |
| `nerofs-console` (app) | the owner's web page: sign-in, roles, pages (ADR-0022); a process of its own that knows the server only through its view socket, never links the storage stack | api |
| `nerofs-server` (app) | composition root, listeners, lifecycle | all |

Later: `nerofs-smb` (Phase 3), `nerofs-s3`, `nerofs-webdav`, `nerofs-sftp` (Phase 5),
`nerofs-replication` (Phase 6), `apps/nerofs-cli`, `apps/nerofs-agent`, `apps/nerofs-web`,
`apps/nerofs-ios` (Swift), `apps/nerofs-android` (Kotlin).

Dependency rule: edges depend on the core, never the reverse; the core never imports a protocol
crate; only `nerofs-server` sees everything. Enforced with `cargo deny` bans plus a CI check of the
crate graph.

## 7. Deployment views

See `DEPLOYMENT_ARCHITECTURE.md`. The first lab target is a single Debian/Ubuntu VM on Proxmox with
dedicated virtual disks for the journal, metadata and data (see `DEPLOYMENT_ARCHITECTURE.md` §2.1),
never the hypervisor itself.

## 8. What is explicitly not decided yet

| Topic | Where it is decided | Blocking for |
|---|---|---|
| I/O backend default | ADR-0003 after benchmark | Phase 2 |
| Kerberos/GSS implementation | ADR in Phase 3 | SMB, NFS krb5 |
| NeroNet interface | Needs NeroNet docs from owner | Phase 4 |
| HA design | Phase 6 RFC | Phase 6 |
