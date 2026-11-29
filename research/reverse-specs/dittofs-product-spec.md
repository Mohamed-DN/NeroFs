# DittoFS - Product-Level Specification (reverse-engineered)

Provenance: inferred from source review of DittoFS v0.37.0 (MIT, Go) plus its operator documentation, not claimed by its authors. Method: the "reverse" skill (outside-in, implementation-agnostic). Technical evidence with file:line is in `research/raw/T5-dittofs-architecture.md`. Status labels per capability follow the Phase 0 scheme (Production-ready | Experimental | Planned | Abandoned/Removed | Unsupported | Unknown). DittoFS describes itself as "Experimental, pre-1.0, not production ready", so no capability below is labelled Production-ready.

Purpose for NeroFS: this is the feature-parity acceptance baseline. Requirement IDs (R-xxx) are stable handles for acceptance tests. "MUST" = parity requirement observed in DittoFS. "SHOULD" = observed but optional or improvable. Wire-protocol and on-disk specifics are intentionally excluded (see Implementation Leakage).

## 1. Problem statement

Organizations keep files in storage that is welded to one access protocol and one storage layer: Windows clients need SMB, Linux and HPC clients need NFS, and capacity lives either on local disks (fast, bounded, single machine) or in object storage (cheap, elastic, slow, no POSIX semantics). Running separate gateways duplicates data, creates inconsistent permissions and locking, and makes low-latency writes depend on object-store latency.

The product is a self-hosted file server that presents one namespace to NFS and SMB clients simultaneously, acknowledges writes at local-disk speed, and keeps the bulk of the data in S3-compatible object storage, with a unified user, permission and lock model across protocols.

## 2. Actors and goals

| Actor | Wants to do | Can trigger | Can observe | Depends on the system to preserve |
|---|---|---|---|---|
| Storage operator/admin | Stand up shares, attach storage backends, manage users, groups, quotas, snapshots, retention | Create/edit/delete shares, metadata stores, block stores, adapters; set per-share durability, squash, quotas, trash; run GC; trigger snapshots/restores | Share/adapter/store health, usage, sync backlog, GC results, mounts, logs, metrics | Acknowledged data survives the failure classes it promised; config changes apply without data loss |
| Linux/Unix NFS client user | Mount an export, read/write/lock files with POSIX semantics | Standard NFS operations (v3, v4.0, v4.1, v4.2) | POSIX attributes, errors, lock results | POSIX-correct behavior, stable handles across server restarts, data after COMMIT |
| Windows/macOS SMB client user | Map a share, use Explorer/Office/apps with Windows semantics | SMB2/3 operations incl. leases, durable handles, change notification | NTFS-like attributes, ACLs, notifications | Case-insensitive naming, mandatory locks, reconnect after network blip |
| Mixed-protocol user | Edit the same file from both OS families | Same files via both protocols | Consistent content, permissions, locks | Cross-protocol cache and lock coherence |
| Directory/identity administrator (AD, LDAP, Kerberos) | Use corporate identities for both protocols | Join domain, configure keytab/LDAP | Same user maps to same UID/GID/SID everywhere | Consistent identity mapping |
| Automation/integrator | Script administration | REST control API, CLI | Resource state, metrics (Prometheus), structured logs | Stable API |
| Backing object store | Hold bulk data | Receives block put/get/delete | n/a | n/a |

## 3. Operator value

- One copy of data reachable through NFS and SMB (and multiple protocol dialects) at the same time, in user space, without kernel modules.
- Local-disk write latency with asynchronous offload to object storage, and elastic capacity in the object store.
- Operators choose, per share, how far a write must travel before it is acknowledged (local durability vs. object-store durability) and whether metadata fsync is relaxed.
- Deduplication, optional compression and optional client-side encryption of data stored remotely.
- Point-in-time share snapshots without copying data; recycle-bin and quotas.
- Directory-service integration so one identity works over both protocols.

## 4. Core capabilities

Status column = observed implementation maturity in v0.37.0 (code plus tests), not production readiness.

### 4.1 Protocol access
| ID | Capability | Status | Limits and prerequisites |
|---|---|---|---|
| C-NFS3 | The system serves NFSv3 over TCP (all 28 procedures), including mount protocol and portmapper | Experimental | Share name limited to 27 bytes; timestamps beyond year 2106 not representable; no ETXTBSY; special files created as metadata only |
| C-NLM | NFSv3 byte-range locking via the lock-manager side protocol | Experimental | Opt-in: requires UDP transport and a portmapper on the well-known port for BSD/macOS clients |
| C-NFS4 | NFSv4.0, v4.1 (sessions, backchannel) and v4.2 (xattr, sparse: ALLOCATE/DEALLOCATE/SEEK/READ_PLUS, CLONE) with in-protocol locking, ACLs, delegations | Experimental | xattrs only `user.*`, 64 KiB per value, 256 KiB per file; ALLOCATE is best-effort (no physical reservation) |
| C-SMB | SMB 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1 with multi-dialect negotiation, compound requests, signing, AES-GCM/CCM encryption, leases, oplocks, durable handles (v1, v2), change notification, security descriptors, named streams/EAs | Experimental | Server-side clustering features (witness, RSVD, DFS, storage QoS) unsupported |
| C-S3, C-WEBDAV, C-SFTP | Serving the namespace over S3, WebDAV or SFTP | Unsupported | DittoFS uses S3 only as a backend, it does not export S3/WebDAV/SFTP (README feature table lists none). Relevant gap for NeroFS scope |

### 4.2 Namespace and metadata
| ID | Capability | Status |
|---|---|---|
| C-POSIX | POSIX file semantics: create/remove/rename/link/symlink/mkdir/rmdir, permissions, setuid clearing, timestamps, hard links, sparse files, truncate | Experimental (reported 8,788/8,789 pjdfstest, authors' claim, not rerun) |
| C-ACL | Unified ACL model with Unix mode sync, NFSv4 ACL on NFS, Windows security descriptors on SMB, inheritance | Experimental |
| C-QUOTA | Per-share usage limits (user/group scopes in counters) enforced at write time with usage reporting | Experimental |
| C-TRASH | Optional per-share recycle bin with list/restore/empty and retention by days or size | Experimental |
| C-XATTR | Extended attributes shared between NFSv4.2 `user.*` and SMB EAs/streams | Experimental |
| C-CASE | Names are case-sensitive and case-preserving over NFS; SMB clients see case-insensitive lookup | Experimental |

### 4.3 Data path and storage
| ID | Capability | Status |
|---|---|---|
| C-WB | Writes are absorbed by a local persistent write-back tier and offloaded to S3-compatible object storage asynchronously | Experimental |
| C-ACK | Per-share acknowledgement policy: "local" (default: survive process/host crash and power loss, not loss of the local device) or "object-store" (survive node loss) | Experimental |
| C-REL | Per-share relaxed metadata commit (bounded-loss size/mtime) | Experimental |
| C-DIRTY | Server-wide ceiling on how long unflushed writes may stay unsynced (default 30 s) | Experimental |
| C-DEDUP | Content-defined chunking, content hashing, cross-file and cross-share (same backend) deduplication | Experimental |
| C-INTEG | End-to-end verified reads from object storage; local read verification; self-heal from object store | Experimental |
| C-XFORM | Optional compression and client-side envelope encryption (master key from local file or KMIP) of remote data | Experimental |
| C-CACHE | Memory read cache, sequential read-ahead, local disk cache with eviction under pressure that never evicts unflushed data | Experimental |
| C-GC | Automatic and on-demand garbage collection of unreferenced remote data with holds for snapshots and open-but-unlinked files, plus compaction of sparse blocks | Experimental |
| C-SNAP | Share snapshots (reference holds, no data copy) with restore | Experimental |
| C-CLONE | Server-side copy / reflink (NFS CLONE, SMB copychunk) | Experimental |
| C-OFFLINE | Reads keep working for locally cached data when the object store is unavailable; others fail with an I/O-class error | Experimental (UNVERIFIED end-to-end; engine has offline handling, `engine/offline.go`) |

### 4.4 Concurrency and cross-protocol coordination
| ID | Capability | Status |
|---|---|---|
| C-LOCK | One lock domain per share shared by NFS (NLM, NFSv4) and SMB byte-range locks, leases, oplocks, delegations; conflicts across protocols are detected and reported to the requester | Experimental |
| C-BREAK | A change by one protocol revokes or downgrades another client's cached state (SMB lease or NFS delegation) before the change completes | Experimental |
| C-GRACE | After restart, a grace period lets NFS/SMB clients reclaim locks, leases and durable handles | Experimental |
| C-NOTIFY | SMB clients receive directory change notifications, including for changes made via NFS | Experimental (UNVERIFIED cross-protocol coverage in tests) |
| C-DURABLE | SMB durable handles survive client disconnect and server restart | Experimental |

### 4.5 Identity, security, administration
| ID | Capability | Status |
|---|---|---|
| C-AUTH-NFS | AUTH_UNIX (trusted network), Kerberos (integrity/privacy), per-export client allow-lists and auth-flavor policy, root/all squash | Experimental |
| C-AUTH-SMB | NTLM (incl. guest fallback) and Kerberos | Experimental |
| C-IDMAP | Same user maps to the same UID/GID/SID across protocols; local deterministic mapping plus LDAP/AD idmap | Experimental |
| C-TLS | Transport confidentiality: SMB3 encryption, NFS-over-TLS, Kerberos privacy | Experimental |
| C-ADMIN | REST control API with token auth, CLI, per-resource lifecycle (users, groups, shares, stores, adapters, settings), hot reload of most settings | Experimental |
| C-OBS | Prometheus metrics, structured logs, per-component health | Experimental |
| C-DEPLOY | Single static binary, container images, Kubernetes operator | Experimental |
| C-ENC-REST | Encryption at rest of the local journal and metadata | Unsupported (listed as planned in security docs) |
| C-AUDIT | Audit log of file operations | Unsupported (planned) |
| C-HA | Clustering, replication, failover, distributed metadata | Planned (single node only today; design documents exist but no implementation) |
| C-RBAC | Role-based administration beyond admin vs user | Planned |

## 5. Observable behaviors

Each behavior is phrased as trigger -> response -> persistent effect -> failure.

### 5.1 Write acknowledgement and durability
- B-W1: A client WRITE with "unstable" semantics returns success without waiting for a durable flush; the reply tells the client the write is not yet stable and carries a server-instance verifier. A later COMMIT/FLUSH makes it durable.
- B-W2: A client request for stable write (data-sync or file-sync), or an NFS COMMIT, or an SMB FLUSH/CLOSE/write-through write returns only after the bytes (and, for file-sync/flush, the metadata) are durable per the share's acknowledgement policy. If durability cannot be achieved, the reply either reports the weaker level honestly (NFS WRITE) or returns an error (SMB write-through, COMMIT).
- B-W3: With the default policy, "durable" means survives process crash, kernel crash and power loss but not loss of the local storage device. With the "object-store" policy it means the data reached the object store.
- B-W4: After a server process restart, the server instance verifier changes, so NFS clients re-send uncommitted writes.
- B-W5: After a crash, no file reads back with silently zero-filled data where data had been acknowledged durable; a file may read back shorter, but not with fabricated zeros inside its reported size.
- B-W6: Namespace operations (create, remove, rename, mkdir, setattr) may, by default, lose up to about 100 ms of acknowledged operations on power loss (not on process kill) and the result is "never created", never "half-created". Operators can require strict persistence per metadata store at lower throughput.
- B-W7: A never-synced writer's exposure window is bounded by a server-wide dirty-age ceiling (default 30 s; can be disabled).

### 5.2 Read and integrity
- B-R1: Reads return data written earlier by any protocol, including data written but not yet uploaded.
- B-R2: A read of data present only in object storage fetches, verifies, and caches it; later reads are served locally.
- B-R3: If stored data fails verification and a good copy exists remotely, the read returns the good copy; if no good copy exists the read fails with an I/O error. It never returns wrong or fabricated bytes.
- B-R4: Reading a never-written range of a sparse file returns zeros; sparse-aware clients can discover data/hole boundaries.
- B-R5: Sequential reads trigger read-ahead.

### 5.3 Namespace, naming, attributes
- B-N1: A file handle or open ID obtained before a restart remains usable after restart (NFS handles; SMB durable handles).
- B-N2: Over NFS, names are case-sensitive; over SMB, a lookup that differs only in case resolves to the existing entry and reports the stored spelling.
- B-N3: Removing a file that is held open keeps its data readable until the last close (stateful protocols); NFSv3 relies on client silly-rename.
- B-N4: While a client writes a file, modification and change times are held steady within that write session, and applied at session end (documented divergence from strict NFSv4 change semantics).
- B-N5: Unix mode changes update owner/group/everyone ACEs while preserving explicit ACEs; ACL changes update displayed mode.
- B-N6: New files inherit parent ACEs per inheritance flags.
- B-N7: Names longer than 255 bytes and paths over 4096 bytes are rejected; hard links limited to 32,767 per file.

### 5.4 Locking and cross-protocol coherence
- B-L1: An exclusive byte-range lock obtained over one protocol causes a conflicting lock request over the other protocol to be denied, with holder information in the denial where the protocol allows.
- B-L2: A write over NFS to a file for which an SMB client holds a caching lease causes that lease to be broken (client gets notified and acknowledges) before the write is applied; likewise for SMB writes against NFS delegations.
- B-L3: On SMB, I/O that conflicts with another open's byte-range lock fails with a lock-conflict status. Whether NFSv3 I/O is subject to SMB mandatory locks is UNVERIFIED and must be specified explicitly for NeroFS.
- B-L4: After server restart, clients reclaiming within the grace period get their locks/leases back; new conflicting requests during grace are refused with a retry-later status.
- B-L5: Deadlock among waiting lock requests is detected and one request is failed.

### 5.5 Identity and access
- B-I1: A Kerberos-authenticated or directory-backed user gets the same numeric identity over SMB and NFS; a Windows SID shown on the NFS side as `user@domain`.
- B-I2: Squash settings apply after share-level authorization and before per-file checks.
- B-I3: Tightening a share's authentication policy or disabling the share takes effect on the next operation of already-connected clients (they receive stale-handle or access-denied).
- B-I4: Unauthenticated RPCSEC_GSS credentials are rejected, not downgraded.

### 5.6 Administration
- B-A1: Creating a share requires a metadata store and a block store; a share name too long for a handle is rejected at creation.
- B-A2: Share, adapter and setting changes apply to a running server without restart where documented; deleting an adapter stops it and removes its config.
- B-A3: `share show` reports the effective durability promise in words.
- B-A4: GC can be run automatically (default every 15 min) or on demand with dry-run; it never deletes data referenced by any share on the same backend, any snapshot, or any open-but-unlinked file, and keeps recently created objects for a grace period (default 1 h).
- B-A5: Snapshot create/list/restore/delete via API and CLI; restoring rebuilds namespace and data references from the snapshot.
- B-A6: Quota exhaustion returns the protocol's out-of-space/quota error and stops growth.

## 6. Edge cases and failure behavior

| Situation | Required observable behavior (as observed in DittoFS) |
|---|---|
| Object store unreachable | New writes continue to be accepted until the local tier fills; uploads retry; local-tier eviction is paused; once the local tier is full writes are back-pressured (wait then fail), reads of non-resident data fail with an I/O error. Health reports degraded. |
| Local device full | Writes back-pressure, then fail with out-of-space; unflushed data is never evicted to make room. |
| Local storage corruption detected | Self-heal from object store if already uploaded, else I/O error. Corruption detected at startup recovery truncates only a torn tail. |
| Failure of an fsync | Treated as sticky failure: all callers covered by that sync see the error; subsequent syncs do not mask it. |
| Metadata commit fails after data accepted | Client gets an error; file content may be ahead of metadata; startup repair grows size up to durable data. |
| Server crash with pending uploads | Pending data is re-uploaded after restart; orphan remote objects are reclaimed by GC. |
| Duplicate RPC (retransmit) of a non-idempotent NFS operation | Cached reply is replayed, not re-executed. |
| Client disconnect during SMB open | Durable open is preserved for the timeout, client may reconnect and reclaim; other clients' conflicting opens are delayed or refused per MS-SMB2 rules. |
| Share disabled/removed while mounted | NFS returns stale handle; SMB tree connects are dropped. |
| Master key unavailable (encrypted share) | Remote reads/writes of encrypted data fail; ciphertext is never accepted as plaintext, plaintext is not accepted on encrypted stores. |
| Hash mismatch from object store | Fail closed, counted in metrics, never returned. |
| Unsupported operation (e.g. xattr on NFSv3) | Protocol-appropriate not-supported error. |
| Second server process on same metadata directory | Refused at startup. |

## 7. Non-functional constraints

- N-1 Deployment: single node, single process serving all protocols; no clustering. (Observed; HA absent.)
- N-2 Platform: Linux/macOS/Windows binaries; production-grade e2e testing assumes Linux.
- N-3 Resource model: per-share isolation of local cache and journal; backend storage may be shared between shares and is reference counted.
- N-4 Performance indicators published by the authors (not verified): about 900 create+4 KiB write ops/s at default durability (8 threads, NFSv3), about 1,680 with relaxed metadata commit, about 5,700 with relaxed metadata plus deferred journal commit (diagnostic, not supported) (`docs/guide/durability.md:221-232`). NeroFS targets should be measured on its own benchmark, not copied.
- N-5 Capacity limits observed: file size up to 2^63-1, read/write transfer size 1 MiB, chunk size 1-16 MiB, block 4 MiB, filename 255, path 4096, ACL 128 entries, xattr 64 KiB value.
- N-6 Conformance: POSIX (pjdfstest), SMB (smbtorture, Microsoft WPTS), NFS (pynfs) are the external test authorities; documented divergences are listed in `faq.md` Known Limitations.
- N-7 Security posture: no independent audit; no encryption at rest locally; no file audit log; AUTH_UNIX trusts client UID.
- N-8 Observability: metrics endpoint, structured logs, health reports per component, GC/sync/integrity statistics.
- N-9 Availability: restart recovers state; no continuous availability.
- N-10 Upgradability: on-disk format versions are stamped and a newer-format state is refused on older binaries; format migrations exist but formats "may change without notice" pre-1.0.

## 8. Non-goals (as observed)

- Not a distributed or highly available storage system (today).
- Not an S3/WebDAV/SFTP server, not an object-store gateway for third-party S3 clients (S3 is only a backend).
- Not a kernel filesystem: no FUSE, no kernel modules.
- Not a general backup product or catalog (DR relies on backing up metadata and the backend bucket).
- No physical space reservation (thin provisioned; ALLOCATE is best-effort).
- No device or FIFO functionality for special files.
- No server-side clustering features of SMB (witness, RSVD, DFS, storage QoS).
- No RBAC beyond admin and user (planned).

## 9. Acceptance requirements for NeroFS parity (testable)

Priority: P0 = needed for any claim of parity; P1 = needed for enterprise readiness; P2 = differentiator or later.

| ID | Requirement | Pri |
|---|---|---|
| R-001 | The system MUST export one share concurrently over NFSv3, NFSv4.x and SMB2/3 with a single, consistent namespace and content. | P0 |
| R-002 | An UNSTABLE write MUST NOT be reported stable; a stable write, COMMIT, FLUSH, CLOSE or write-through write MUST NOT succeed unless data is durable per the share's acknowledgement policy. | P0 |
| R-003 | After SIGKILL of the server at any point, every write acknowledged as durable MUST be readable after restart, and no file MUST read back zero-filled bytes within its reported size where acknowledged data existed. | P0 |
| R-004 | The server instance verifier MUST change on every restart. | P0 |
| R-005 | NFS file handles MUST remain valid across restarts and across metadata-neutral maintenance (GC, snapshot, eviction). | P0 |
| R-006 | Per share, operators MUST be able to choose local-durable vs. object-store-durable acknowledgement; the effective setting MUST be queryable in human-readable form; an invalid value MUST be refused rather than defaulted. | P0 |
| R-007 | Read data from the object store MUST be integrity-verified before being returned; mismatch MUST fail closed. | P0 |
| R-008 | Local read corruption MUST be detected (or the lack of detection explicitly documented per policy) and healed from the object store when possible, otherwise surfaced as an I/O error. | P1 |
| R-009 | Data MUST be deduplicated by content within a backend, and unreferenced data MUST be reclaimed by GC without ever deleting referenced, snapshot-held or open-unlinked content. | P0 |
| R-010 | The local tier MUST never evict data that has not been made durable remotely, and MUST back-pressure writers when full. | P0 |
| R-011 | Byte-range locks, leases/oplocks and delegations MUST be coordinated across protocols for the same file, with break-and-acknowledge semantics before conflicting I/O proceeds. | P0 |
| R-012 | After restart, lock/lease/durable-handle reclaim MUST be supported within a grace period. | P1 |
| R-013 | The system MUST pass an agreed POSIX suite (pjdfstest-class) over NFS and an agreed SMB conformance suite (smbtorture/WPTS-class subset) over SMB, with documented, justified exceptions. | P0 |
| R-014 | A single ACL model MUST be rendered as NFSv4 ACLs and Windows security descriptors with identical access evaluation, inheritance and mode synchronization. | P1 |
| R-015 | A user authenticated via Kerberos/AD MUST resolve to the same effective identity over NFS and SMB. | P1 |
| R-016 | Authentication policy changes (squash, flavor, client lists, share disable) MUST apply to already-connected clients on their next operation. | P1 |
| R-017 | The system MUST support Kerberos for NFS and SMB, SMB signing and encryption, and NFS transport security (TLS or Kerberos privacy). | P1 |
| R-018 | Share snapshots MUST be creatable without copying data and restorable; snapshot-held data MUST survive GC. | P1 |
| R-019 | Per-share quotas MUST be enforced and reported through filesystem-statistics calls. | P1 |
| R-020 | Optional per-share recycle bin with retention policy and restore. | P2 |
| R-021 | Optional client-side encryption of remote data with key rotation; ciphertext/plaintext downgrade MUST be rejected. | P1 |
| R-022 | Administration via authenticated REST API and CLI; Prometheus metrics; per-component health. | P0 |
| R-023 | The system MUST publish and test its documented divergences (e.g. NFSv3 2106 limit, ETXTBSY). | P1 |
| R-024 | Running NFS and SMB over the same share MUST define the case-collision policy (two names differing only in case) explicitly. | P1 (new: gap in DittoFS) |
| R-025 | The system MUST specify whether NFSv3 I/O is blocked by SMB mandatory byte-range locks. | P1 (new: unclear in DittoFS) |
| R-026 | Serving S3, WebDAV and SFTP over the same namespace MUST be supported for NeroFS. | P0 for NeroFS scope (not in DittoFS) |
| R-027 | HA, replication and distributed metadata. | P2 (Planned in DittoFS, not implemented) |
| R-028 | Encryption at rest of local journal/metadata and a file-operation audit log. | P1 for enterprise (Unsupported in DittoFS) |

## 10. Implementation Leakage (statements that belong in interface or technical specs, not the product spec)

The following items appear in DittoFS docs or code and were deliberately kept out of the requirements above. They are candidates for NeroFS technical or interface specs, or are accidental.

Technical-spec material (mechanisms):
- Embedded BadgerDB for per-share metadata; SQLite/PostgreSQL via GORM for control-plane state.
- Append-only segmented journal with shared shards, CRC32 per record, group-commit fsync, tombstone/truncate markers, sealed segments; sharded locks.
- FastCDC (1/4/16 MiB), BLAKE3 hashing, packed 4 MiB blocks under a `blocks/<id>` key space, FileChunk manifest rows, synced-hash index, block records, refcounts.
- Three-state block lifecycle (pending/syncing/remote) and janitor claim timeout.
- Mark-sweep GC with Badger-backed temp live set, `gc-state` directory layout and `incomplete.flag` files.
- AES-256-GCM/ChaCha20-Poly1305/XChaCha20-Poly1305 envelope scheme with a `DFENC` frame, KMIP provider fetching the master key into process memory.
- Goroutine-per-request with per-connection semaphores, sync.Cond group commit, per-shard mutexes, package-global state.
- Deferred in-memory pending-write tracker, size reconcile at share start, durable-extent clamp.
- Per-share journal directory layout `shares/<name>/journal`, snapshot manifests on local disk under `<localStoreDir>/snapshots`.
- JWT-protected REST API, cobra CLI (`dfs`, `dfsctl`), Kubernetes operator CRD.

Interface-spec material (wire/compatibility promises that NeroFS must match only where client compatibility requires):
- NFS: RFC 1813, RFC 7530/7531/8881/7862/8276, RFC 2203 (RPCSEC_GSS), RFC 9289 (NFS over TLS), NLM v1/v3/v4, NSM, portmapper, mount protocol; write verifier semantics.
- SMB: MS-SMB2 dialects 2.0.2-3.1.1, signing algorithms, encryption ciphers, preauth integrity, lease V2, durable handle V1/V2, FSCTLs (copychunk, sparse, validate negotiate), MS-DTYP security descriptors, SID mapping formula.
- NFS file handle format `"<share>:<uuid>"` and SMB FileId layout (counter + random) are accidental wire-visible choices, not product promises; NeroFS may choose its own provided stability holds.
- The SID derivation formula (RID = uid*2+1000, gid*2+1001) is observable to Windows clients and persistent in ACLs; if migrating existing DittoFS data to NeroFS it becomes a compatibility promise, otherwise accidental.

Accidental or doc-inconsistent items (do not carry forward):
- 27-byte share-name limit (handle format).
- SMB case-insensitive lookup by directory scan.
- Hash-truncated 64-bit inode and file-index values.
- "Locks are ephemeral" comment vs. persisted locks.
- Security docs say "no encryption at rest" while README advertises envelope encryption of remote content (different scopes; the product statement must state scope precisely: remote content only).
- Vestigial config knobs (rollup, stabilization, orphan log) and the legacy three-valued durability enum.
- Frozen NFSv4 change attribute during write sessions (a deliberate divergence; NeroFS should decide whether to match, fix, or document).
