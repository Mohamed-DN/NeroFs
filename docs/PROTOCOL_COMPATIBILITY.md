# NeroFS — Protocol Compatibility and Cross-Protocol Semantics

> Status: **Updated 2026-12-20** (originally Proposed, Phase 0, 2026-11-29). ONC RPC v2/XDR, MOUNT v3,
> minimal rpcbind, and NFSv3 (21/22 procedures; `MKNOD` returns `NFS3ERR_NOTSUPP`) are
> **Implemented** (mini-beta lane MB-1..MB-4, `plan/phase-2/reports/mini-beta-evidence.md`); every
> other protocol row remains **Planned**. This document implements `ARCHITECTURE.md` §4.4 (semantic profiles) and answers
> challenge C1 of `PRODUCT_VISION.md`. Inputs: `UPSTREAM_CODE_ANALYSIS.md` (DittoFS v0.37.0 at
> `2ba702e3`), `DITTOFS_FEATURE_INVENTORY.md`, DittoFS guides under `docs/guide/` (read-only tree
> of the v0.37.0 source). Phase 0 wrote no code and ran no client, so every statement about how a
> real client behaves is a design assumption to be proven by the tests in section 9.
>
> Status labels follow `AGENTS.md`: Planned · Researching · Experimental · Implemented · Tested ·
> Production-ready; `Unsupported` is used here only as a scope decision ("refused by design", see
> `GLOSSARY.md`), not as a maturity label. Anything I could not confirm from a primary source is marked `UNVERIFIED`.
> Unimplemented operations return an explicit protocol error and are listed here (section 7).

## 0. Reading guide and non-negotiable principles

1. **One namespace, many views.** A dataset has one inode graph. Each protocol is a *view* with its
   own naming, locking and attribute vocabulary. The VFS owns semantics; adapters only translate.
2. **Refuse, do not degrade.** If a request cannot be honoured with the semantics the client
   expects, NeroFS returns the protocol's most specific error. It does not accept the request and
   quietly do something weaker (section 7 lists every refusal and the error per protocol).
3. **Declared, not discovered.** Each share has a semantic profile (section 2). Behaviour that
   differs between protocols is a property of the profile, never of the order in which clients
   happened to connect.
4. **Every reply has a durability class** (`ARCHITECTURE.md` §4.2): `volatile`, `local-durable`,
   `replicated-durable`, `remote-durable`. Section 6 states the class for every acknowledging reply.
5. **Non-guarantees are documented too** (section 8): things no server can promise on these
   protocols (for example `ETXTBSY` over NFS).

Rule IDs `PC-n` are stable and referenced from tests (`tests/protocol/…`) and ADRs.

---

## 1. Per-protocol support targets

All rows are **Planned** unless a row says otherwise. "DittoFS" is the v0.37.0 reference status from
`UPSTREAM_CODE_ANALYSIS.md` (project self-labels "Experimental software, pre-1.0", `README.md:30`);
it is context, not evidence about NeroFS. Phases follow `ROADMAP.md` and spec §20:
NFSv3, NFSv4.1 and SMB 3.1.1 (core) in Phase 3; NFSv4.0, NFSv4.2, SMB durable handles, directory
leases, CHANGE_NOTIFY, multichannel, and S3/WebDAV/SFTP in Phase 5.

### 1.1 SMB

Specification: [MS-SMB2] <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5606ad47-5ee0-437a-817e-70c366052962>,
[MS-FSCC], [MS-FSA], [MS-DTYP], [MS-SMB2] §3.3 (server behaviour). SMB1/CIFS is **Unsupported**
(never negotiated; a SMB1 negotiate gets a SMB2 NEGOTIATE response or a closed connection).

| Dialect | NeroFS status | Enabled by default | Notes |
|---|---|---|---|
| 2.0.2 | Unsupported (never implemented or negotiated) | No | Vista/Server 2008. DittoFS offers it. No leasing, no large MTU, no pre-auth integrity, no encryption (owner ruling R1, D8). |
| 2.1 | Planned (Phase 3) | No: opt-in per share, with a warning shown | Windows 7 / Server 2008 R2 class. Leases V1, multi-credit large reads/writes. Enabling lowers the security floor: no pre-auth integrity, no encryption. |
| 3.0 | Planned (Phase 3) | Below the default minimum (3.1.1); opt-in per share with a warning | Encryption (AES-CCM), secure negotiate validation, lease V2; directory leases arrive in Phase 5. |
| 3.0.2 | Planned (Phase 3) | Opt-in per share with a warning (below the 3.1.1 default) | Windows 8.1 dialect. Specific delta from 3.0 not re-verified here: `UNVERIFIED`. |
| 3.1.1 | Planned (Phase 3, preferred) | Yes | Pre-auth integrity (SHA-512), negotiate contexts, AES-GCM, optional AES-256 ciphers, signing algorithm negotiation. |

DittoFS parity (DittoFS README/guide claims, `docs/guide/smb.md`; the maximum dialect is `UNVERIFIED`,
see `DITTOFS_FEATURE_INVENTORY.md` §8.1): 2.0.2–3.1.1 negotiated, signing, encryption, leases V1/V2,
directory leases, durable handles V1/V2, cross-protocol breaks, server-side copy (`SRV_COPYCHUNK`),
`VALIDATE_NEGOTIATE_INFO`, CHANGE_NOTIFY. DittoFS lists as **not supported**: compression,
multichannel, RDMA/SMB Direct, QUIC, DFS referrals (DittoFS: `smb.md:120-131`).

| SMB feature | NeroFS target | Status | Decision |
|---|---|---|---|
| Signing (HMAC-SHA256 / AES-CMAC / AES-GMAC) and encryption | Required to be implemented | Planned | Defaults in `SECURITY_ARCHITECTURE.md`. |
| Oplocks (batch, level II), leases V1/V2 | Yes | Planned (Phase 3) | Section 4.5. |
| Directory leases | Yes | Planned (Phase 5) | Section 4.5. |
| Durable handles V1/V2 | Yes | Planned (Phase 5) | PC-34. |
| Authentication providers | local and LDAP (Phase 3); Kerberos after the GSS ADR | Planned | `ROADMAP.md` Phase 3. |
| **Persistent handles** / continuous availability | No | Unsupported until HA (Phase 6) | Needs replicated state; not advertised (`SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY` never set); a persistent request degrades to **durable only if the client set the durable flag**, otherwise `STATUS_NOT_SUPPORTED`. |
| Multichannel | Phase 5 (after evaluation) | Researching | Needs per-channel state in the session model (`ARCHITECTURE.md` §3 edge adapters own session state). Not promised. |
| SMB Direct (RDMA) | No | Unsupported (revisit after benchmarks) | Spec §5 asks to evaluate; no evidence yet. |
| SMB over QUIC | No | Unsupported (revisit) | Windows-centric; revisit with NeroNet. |
| Compression (3.1.1) | No | Unsupported | Not negotiated; negotiate contexts for compression are ignored. |
| DFS referrals | No | Unsupported | `FSCTL_DFS_GET_REFERRALS` → `STATUS_FS_DRIVER_REQUIRED` or `STATUS_NOT_SUPPORTED` (exact code `UNVERIFIED`; pick the one Windows clients treat as "not DFS"). |
| Named pipes / RPC (`srvsvc`, `wkssvc`) | Minimal | Planned | Enough for share enumeration (`NetShareEnumAll`) and access-based enumeration. |
| Change notify | Yes | Planned (Phase 5) | Needs the inode watch registry in the VFS; a known complexity hot spot in DittoFS (`changenotify/registry.go`, 2,237 LOC). |
| Reparse points | Symlink only | Planned | Section 4.8. |
| Named streams (ADS), EAs | Yes, `windows`/`mixed` profile | Planned | Section 4.9. |
| Quota information (`FileFsFullSizeInformation`, `FileQuotaInformation`) | Yes | Planned | Ties to `nerofs` quotas. |

### 1.2 NFS

| Item | Spec | NeroFS status | Notes |
|---|---|---|---|
| ONC RPC v2, XDR | RFC 5531, RFC 4506 | Implemented (MB-2a) | `https://www.rfc-editor.org/rfc/rfc5531`, `.../rfc4506`. TCP only by default; UDP only to serve NLM/NSM for legacy clients (section 1.2.1). |
| NFSv2 | RFC 1094 | Unsupported | `PROG_MISMATCH` with supported range 3–3 (version 3 only). |
| NFSv3 | RFC 1813 | Implemented (MB-2b), see 1.2.0 | Procedures 0–21 including `READDIRPLUS`, `COMMIT`, `PATHCONF`, `FSINFO`. `MKNOD`: section 4.8. |
| MOUNT v3 | RFC 1813 App. I | Implemented (MB-2a) | Needed only for NFSv3. Export list filtered by policy engine (deny by default). |
| NLM v4 + NSM | X/Open XNFS (not an RFC) | Planned (Phase 3) | v4 (64-bit offsets) required; v1/v3 (32-bit) only if a measured client needs them: `UNVERIFIED` which clients still use them. Needs rpcbind (111) on UDP/TCP for macOS/BSD clients, as DittoFS documents (`faq.md`, "File Locking (NFSv3)"). Optional listener. |
| NFSv4.0 | RFC 7530 | Planned (Phase 5) | Stateful, ACLs, RPCSEC_GSS, delegations, lease-based state. |
| NFSv4.1 | RFC 8881 | Planned (Phase 3) | Sessions (exactly-once semantics), backchannel, `RECLAIM_COMPLETE`, directory delegations with `CB_NOTIFY`, session trunking. |
| NFSv4.2 | RFC 7862 | Planned (Phase 5, after 4.1) | `ALLOCATE`, `DEALLOCATE`, `SEEK`, `READ_PLUS`, `CLONE`; xattrs RFC 8276. |
| NFSv4.2 `COPY` intra-server | RFC 7862 | Planned (after `CLONE`) | DittoFS states inter-server `OP_COPY` is not implemented (`nfs.md:70`). Intra-server `COPY`: `UNVERIFIED` in DittoFS. NeroFS: intra-dataset only (section 7). |
| NFSv4.2 `IO_ADVISE`, labeled NFS (RFC 7204), `COPY_NOTIFY`, inter-server copy | — | Unsupported | `NFS4ERR_NOTSUPP` / `NFS4ERR_OP_ILLEGAL` as the RFC requires for unsupported optional ops. |
| RPCSEC_GSS (krb5, krb5i, krb5p) | RFC 2203, RFC 7861 | Planned (Phase 3 with `nerofs-gss`, `ARCHITECTURE.md` §4.8) | Weakest flavour allowed is a per-export setting. |
| AUTH_SYS | RFC 5531 §8.2 | Implemented (MB-2a), **only in zones marked `trusted`** | A listener or an export in any other zone is a configuration error. Section 3.1 (DittoFS lesson). |
| NFS over TLS | RFC 9289 | NFSv3, off by default (`OPERATIONS.md` 5.18); tried in the lab with the client of Linux | `https://www.rfc-editor.org/rfc/rfc9289`. DittoFS documents it (`security.md`). |
| NFS over RDMA | RFC 8166 | Unsupported | |
| Ports | | | 2049 (v4 and v3), rpcbind 111 (optional), MOUNT/NLM/NSM on fixed ports when v3 is enabled. DittoFS defaults to 12049/10111 for rootless operation (`nfs.md:64`); NeroFS: configurable with 2049 as the documented default. |

#### 1.2.0 NFSv3 as implemented (MB-2b)

Procedures 0-21 are served over TCP. Refusals and known gaps, one line each:

| Item | Behaviour | Why |
|---|---|---|
| `MKNOD` (11) | `NFS3ERR_NOTSUPP` for block, character, socket and FIFO types; regular file, directory and symlink types get `NFS3ERR_BADTYPE`. No device, socket or FIFO node is ever created. | Out of scope for the first beta (R-MB2-17). |
| Procedures 22 and above | `PROC_UNAVAIL`. | RFC 5531. |
| Procedures 1, 3 and 21 with empty arguments | `GARBAGE_ARGS`. | Truncated XDR is never guessed at. |
| NFSv2, NFSv4, NLM, NSM, ACL side-band | Not served on the NFS port (`PROG_MISMATCH` or `PROG_UNAVAIL`); mounts use `nolock`. | Later phases. |
| `READ` and owner override | `READ` grants `OWNER_OVERRIDE` for regular files and, when read is denied, falls back to execute permission (`MAY_EXEC`) for mode-`0111` binaries (Linux v6.12 `fs/nfsd/vfs.c:1276`, `vfs.c:2561-2572`, `filecache.c:1032-1033`). `ACCESS` keeps no override (`R-MB2-30`). `WRITE` and `SETATTR` with a size use the override (`R-MB2-30`). | R-MB2-49 (I-2). |
| `FSSTAT` / `FSINFO` | Report the data store (`statfs`). A full journal or metadata file system is invisible there; it turns the dataset read-only (sticky, `NFS3ERR_ROFS`). Known gap (R-MB2-32). | MB-3 M-3. |
| Sticky `NFS3ERR_ROFS` | After a failed durability step every mutating procedure answers `NFS3ERR_ROFS` until restart; reads keep working. | MB-3 sticky failure. |
| Error mapping | One table, `nfs3::status_of`, exhaustive over the VFS error kinds: file too large is `NFS3ERR_FBIG`, cross-export or cross-dataset `LINK`/`RENAME` is `NFS3ERR_XDEV`, too many links is `NFS3ERR_MLINK`, a stale cookie is `NFS3ERR_BAD_COOKIE`. | R-MB2-31. |
| WCC data | `pre_op_attr` is sent as `FALSE` rather than a non-atomic pre-operation `getattr`, while `post_op_attr` is returned (PC-60, R-MB2-50). | RFC 1813 section 2.6 permits omitting `pre_op_attr`. |
| `WRITE` stability | `UNSTABLE` is acknowledged as `UNSTABLE` with the write verifier; `DATA_SYNC` and `FILE_SYNC` are made durable and answered `FILE_SYNC`. `COMMIT` syncs the dataset and, on purpose, asks for no permission on the file: a client that wrote legally must be able to commit after the file changed owner or mode, or it would drop its data. Whoever has a handle can therefore cause a sync, which changes no data. The verifier is the boot nonce XOR the VFS epoch, so it changes on restart and after a failed sync. | R-MB2-35. |
| A dataset whose disk hangs | A call that has started is waited for, however long it takes. A call that finds the dataset full of calls that do not end is not started and answers `NFS3ERR_JUKEBOX` after at most 5 s, so the client waits and tries again; it is not kept in the duplicate request cache. `MNT` answers `MNT3ERR_SERVERFAULT`. Other datasets go on, also on the same connection. | Waiting instead would use up the connection's 16 requests, which all mounts of a client share. |
| `CREATE` | `UNCHECKED` truncates an existing file when a size is given and keeps it otherwise; `GUARDED` refuses an existing name; `EXCLUSIVE` is durable and survives a restart with the same verifier. | R-MB2-36. |
| `READDIR`, `READDIRPLUS` | 64-bit cookies and a cookie verifier. `.` is cookie 1 and `..` cookie 2 (at the export root `..` is the root itself); VFS cookies start at 3. Only a cookie verifier belonging to another directory gives `NFS3ERR_BAD_COOKIE`; removed entries are skipped and iteration continues. `READDIRPLUS` leaves out attributes and handles when the caller may not search the directory (both are optional in RFC 1813). | R-MB2-37. |
| `FSINFO` maxima | `rtmax`, `wtmax` = 1 MiB or the VFS maximum if smaller; `dtpref` 32 KiB. | T-L6. |
| Duplicate request cache | Retransmitted `SETATTR`, `CREATE`, `MKDIR`, `SYMLINK`, `MKNOD`, `REMOVE`, `RMDIR`, `RENAME`, `LINK` get the first reply; see `THREAT_MODEL.md` TM-RP-01. Other procedures are idempotent and re-executed. | R-MB2-12. |
| Handles | 50 bytes (version 2). An export renamed in the configuration makes its old handles stale; reusing the old name revives them under the new export's policy (R-MB2-20 residual, N-5). | Export id derives from the name. |
| Hard links in the metadata directory | The key files are created with a hard link; the metadata directory's file system must support hard links (N-4). | R-MB2-23. |

Threat model entries: TM-MP-01, TM-MP-02, TM-MP-03, TM-AC-03, TM-RP-01, TM-RP-03
(`THREAT_MODEL.md`).

#### 1.2.1 pNFS stance

**No pNFS in Phases 1–6.** NeroFS is single-node until Phase 6 (HA), and pNFS (RFC 8881 chapters 12–13;
flex files RFC 8435; block RFC 5663) only pays off with separate data servers. Concrete behaviour:
`EXCHANGE_ID` returns `EXCHGID4_FLAG_USE_NON_PNFS` (RFC 8881 §18.35) and no `PNFS_MDS`/`PNFS_DS` flag;
`GETDEVICEINFO`, `LAYOUTGET`, `LAYOUTCOMMIT`, `LAYOUTRETURN` are not offered
(`NFS4ERR_NOTSUPP`). Revisit as an ADR if Phase 6 introduces multiple data nodes. Status: **Unsupported**.
DittoFS: no pNFS evidence found in the docs I read (`UNVERIFIED` by grep of code).

### 1.3 WebDAV

Specification: RFC 4918 <https://www.rfc-editor.org/rfc/rfc4918>; compliance classes §18.

| Class | Meaning (RFC 4918 §18) | NeroFS status | Notes |
|---|---|---|---|
| 1 | Methods `OPTIONS GET HEAD PUT DELETE MKCOL COPY MOVE PROPFIND PROPPATCH` | Planned (Phase 5) | `PROPFIND` `Depth: infinity` rejected with `403` + `propfind-finite-depth` precondition (RFC 4918 §9.1 permits this). |
| 2 | Adds `LOCK`/`UNLOCK` (exclusive and shared write locks) | Planned (Phase 5) | Maps to state manager (section 4.4). Some clients treat a server without class 2 as read-only (Apple Finder is widely reported to; `UNVERIFIED` against Apple documentation), so class 2 is in scope. |
| 3 | Claims RFC 4918 (not RFC 2518) conformance | Planned (Phase 5) | Advertise `DAV: 1, 2, 3`. |
| Extensions | RFC 3744 ACL, RFC 3253 versioning, RFC 5842 BIND, RFC 5323 SEARCH, CalDAV/CardDAV | Unsupported | `501 Not Implemented`, never silently ignored. |
| Dead properties | RFC 4918 §4, §9.2 | Planned | Stored in namespace `dav.*` (section 4.9). Setting live properties → `403` with `cannot-modify-protected-property`. |

DittoFS: no WebDAV adapter (`DITTOFS_FEATURE_INVENTORY.md` line 116: 5 grep hits, all comments). No reference.
Microsoft's WebClient quirks (MS-WDVME) are `UNVERIFIED` and tracked as an interop test item.

### 1.4 S3 operation subset

References: AWS S3 API <https://docs.aws.amazon.com/AmazonS3/latest/API/Welcome.html>, SigV4
<https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html>. DittoFS has **no S3 server**
(S3 only as a block-store client, DittoFS: `pkg/block/remote/s3`); there is no reference behaviour to port.
Compatibility is measured against a client matrix and the Ceph `s3-tests` suite
(<https://github.com/ceph/s3-tests>, license to verify).

| Tier | Operations | Status | Notes |
|---|---|---|---|
| A (Phase 5 minimum) | `ListBuckets`, `HeadBucket`, `ListObjectsV2` (+ legacy `ListObjects` v1), `HeadObject`, `GetObject` (ranges, `If-Match`/`If-None-Match`/`If-(Un)Modified-Since`), `PutObject`, `DeleteObject`, `DeleteObjects`, `CopyObject`, multipart (`CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListParts`, `ListMultipartUploads`) | Planned | SigV4 only: header auth, presigned URLs, `aws-chunked` streaming payload signatures, `UNSIGNED-PAYLOAD`. SigV2 Unsupported. Path-style and virtual-hosted-style addressing (the latter needs wildcard private DNS: section 4.1 of `NERONET_INTEGRATION.md`, not yet written). |
| A+ | Conditional writes on `PutObject`/`CompleteMultipartUpload` (`If-None-Match: *`, `If-Match`) | Planned | AWS announced these in 2024 (exact dates `UNVERIFIED`): <https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html>. Natural fit: one inode-level compare in the state manager. |
| A+ | Checksums (`x-amz-checksum-crc32/-crc32c/-sha1/-sha256`, `-crc64nvme`) | Planned | Request-supplied checksum is verified and stored; mismatch → `400 BadDigest`/`InvalidRequest`. MD5 is computed only for the S3 `ETag` and `Content-MD5` compatibility, never as the integrity mechanism (BLAKE3, `ARCHITECTURE.md` §4.1). |
| B (Phase 5/6) | Tagging, bucket versioning + `ListObjectVersions` (tied to snapshots/versioning), Object Lock (tied to immutability), bucket policy, lifecycle subset | Planned | Each is accepted **only when actually enforced** (PC-90). |
| C | Object/bucket ACL APIs, website hosting, replication configuration, inventory, analytics, `SelectObjectContent`, BitTorrent, Glacier `RestoreObject`, requester-pays, S3 event notifications | Unsupported | `501 NotImplemented`. Replication is delegated to the backend (`PRODUCT_VISION.md` C3). |
| Bucket lifecycle | `CreateBucket`/`DeleteBucket` | Planned, **admin-only** | A bucket is the root of an `object`-profile share. Creating one is a control-plane action authorized by policy (`AccessDenied` for ordinary identities). |

Properties NeroFS commits to for S3: strong read-after-write consistency for `PutObject`, `DeleteObject`
and list-after-write (AWS has offered this since Dec 2020, <https://aws.amazon.com/s3/consistency/>; a
single-node server gets it for free from the journal); per-key atomic replace; key length ≤ 1024 bytes of UTF-8
(AWS limit, `UNVERIFIED` against the current doc); user metadata ≤ 2 KB (AWS limit, `UNVERIFIED`);
lexicographic UTF-8 byte order for listings (section 4.1, listing order).

### 1.5 SFTP

SFTP is **protocol version 3** only, the de-facto version implemented by OpenSSH; the IETF drafts
(`draft-ietf-secsh-filexfer-02` for v3, later drafts to v13) never became RFCs
(<https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-02>). Transport is SSH-2
(RFC 4251–4254). A client that proposes v4–v6 gets a `SSH_FXP_VERSION` of 3.

| Item | NeroFS status | Notes |
|---|---|---|
| Core requests (`INIT, OPEN, CLOSE, READ, WRITE, LSTAT, FSTAT, SETSTAT, FSETSTAT, OPENDIR, READDIR, REMOVE, MKDIR, RMDIR, REALPATH, STAT, RENAME, READLINK, SYMLINK`) | Planned (Phase 5) | Names are byte strings in v3 (no charset in the draft); NeroFS requires UTF-8 in profiles that need it (section 4.2). |
| OpenSSH extensions `posix-rename@openssh.com`, `statvfs@openssh.com`, `fstatvfs@openssh.com`, `hardlink@openssh.com`, `fsync@openssh.com`, `limits@openssh.com`, `lsetstat@openssh.com`, `expand-path@openssh.com` | Planned | Documented in OpenSSH `PROTOCOL` (<https://github.com/openssh/openssh-portable/blob/master/PROTOCOL>, `UNVERIFIED` which extensions exist in which release). `posix-rename@openssh.com` is the only way to get atomic replace-rename (v3 `SSH_FXP_RENAME` must fail if the target exists). |
| Locking, ACLs, xattrs | Unsupported | v3 has none; `SSH_FX_OP_UNSUPPORTED`. |
| Attributes | uid/gid numeric, permissions, atime/mtime as `uint32` seconds, size | Times beyond 2106 saturate (PC-62). |
| `SSH_FXP_SYMLINK` argument order | Follow OpenSSH behaviour | OpenSSH's order differs from the draft (documented in OpenSSH `PROTOCOL`; exact wording `UNVERIFIED`). Needs an interop test with OpenSSH `sftp`. |

DittoFS: no SFTP adapter (`DITTOFS_FEATURE_INVENTORY.md` line 117). No reference.

---

## 2. Semantic profiles (detail of `ARCHITECTURE.md` §4.4)

A profile is set at share creation and fixes the rules below. Changing it later is a **migration job**
with a pre-flight report (for example, switching `posix` → `windows` fails if any directory contains
two names that collide under the casefold rule; PC-14). The control plane shows the effective
guarantee set per share, including the reduced set for Native File Mode (`ARCHITECTURE.md` §4.1).

| Rule | `posix` | `windows` | `object` | `mixed` |
|---|---|---|---|---|
| Name comparison | Exact bytes (valid UTF-8 required for new names, PC-10) | Casefold key, case preserved (PC-11) | Exact bytes of key, flat | Casefold key, case preserved |
| Normalization | None stored; names are byte-exact | None stored; casefold key uses NFD (PC-12) | None | As `windows` |
| New name that collides with existing (by the profile's rule) | Cannot happen for case; NFC/NFD pairs are distinct names | Refused `EEXIST` equivalent (PC-13) | Replace (S3 semantics) | Refused (PC-13) |
| ACL authority | POSIX mode + NFSv4 ACL | NFSv4/Windows ACL | Bucket/object policy | NFSv4 ACL canonical |
| Mode bits | Authoritative when no ACL | Derived summary of the ACL (PC-40) | Not applicable (synthetic `0644`/`0755` for file views) | Derived summary |
| Writable via | NFS, SFTP, WebDAV | SMB, WebDAV | S3 | all, with the restrictions in this document |
| Read-only via | SMB (optional RW with documented limits), S3 | NFS (optional RW), S3 | WebDAV, NFS, SMB | none |
| Symlinks | Native | Native, exposed as SMB reparse points (4.8) | Not representable; none exist | As `windows` |
| Hard links | Yes | Yes | No (S3 has none; `CopyObject` copies) | Yes |
| xattrs / EAs / streams | `user.*` xattrs; EAs/streams only if SMB RW enabled | EAs and streams | S3 user metadata, tags | all namespaces |
| Special files (FIFO/socket/device) | FIFO, socket; devices refused by default (PC-64) | Same | none | Same |
| Directories | Real | Real | **Synthesized** from key prefixes plus explicit directory markers (4.1) | Real |

Visibility of a share through a read-only protocol never grants write: read-only views refuse
mutating operations with the protocol's read-only error (`NFS3ERR_ROFS`, `NFS4ERR_ROFS`,
`STATUS_MEDIA_WRITE_PROTECTED` for tree connects that are read-only or `STATUS_ACCESS_DENIED` per
operation, `403` for S3/WebDAV, `SSH_FX_PERMISSION_DENIED` for SFTP).

```mermaid
flowchart LR
  subgraph Views["Protocol views (edge adapters translate only)"]
    SMBv[SMB path, UTF-16,<br/>case-insensitive]
    NFSv[NFS fh + name bytes]
    S3v[S3 key, flat]
    DAVv[WebDAV URL]
    SFTPv[SFTP path]
  end
  Views --> PN[Profile name rules<br/>validate · fold · refuse]
  PN --> VFS[VFS ops on inode ids]
  VFS --> ST[State manager<br/>locks · share modes · leases]
  VFS --> META[(Metadata + journal)]
```

---

## 3. DittoFS lessons that shape this document

| # | DittoFS fact (evidence) | NeroFS rule |
|---|---|---|
| L1 | NFSv4 `change` is derived from `ctime` and **frozen for the write session**, a knowing RFC 7530 §5.8.1.4/§10.3.1 divergence; pynfs `WRT18` listed as expected failure (DittoFS: `faq.md` "Concurrent Writers and the Change Attribute"; `UPSTREAM_CODE_ANALYSIS.md` §6) | `change` is a dedicated per-inode counter incremented by the journal on every data or metadata change (PC-60). No freeze. Client cache retention relies on atomic WCC/pre-op attributes (test PCT-60). |
| L2 | SMB case-insensitive lookup = exact match, then **O(n) scan** of children; two names differing only by case created over NFS are ambiguous for SMB, behaviour `UNVERIFIED` (DittoFS: `file_modify.go:109-147`) | Casefold secondary index (PC-11); ambiguity is prevented (windows/mixed) or resolved deterministically (posix + SMB, PC-15). |
| L3 | Handle = `"<share>:<uuid>"`, 27-byte share-name limit, no MAC; "the handle is the credential and it outlives restarts" (DittoFS: `types.go:27-66`, `nfs_v3_dispatch.go:94-101`) | Binary handle with MAC (`ARCHITECTURE.md` §4.3); malformed or forged → `BADHANDLE`, never `STALE` (PC-1). |
| L4 | SMB checks mandatory byte-range locks on read/write via `CheckLockForIO`; NFSv3 handlers do not (DittoFS: `write.go:380`, `read.go:348`; NFSv4 validates stateids) — enforcement asymmetry, `UNVERIFIED` by test | All protocols call `check_io` (PC-30, PC-31). |
| L5 | AUTH_UNIX trusted as-is, SMB guest fallback exists (DittoFS: `security.md:95-119`) | AUTH_SYS only from allow-listed zones with identity binding; bad credentials never fall back to guest (PC-80, PC-81). |
| L6 | Special files created by `MKNOD` are metadata-only and do nothing (DittoFS: `faq.md` "Special Files") | Refuse device nodes by default; FIFO/socket entries are documented as client-interpreted (PC-64). |
| L7 | `ALLOCATE` is best-effort, no physical reservation (DittoFS: `faq.md` "fallocate") | Keep as the default but declared and visible; `strict` mode refuses (PC-65). |
| L8 | `NFSv4 xattr namespace is shared with SMB EAs/streams` (DittoFS: `faq.md:640-641`); EA names case-insensitive (`file_types.go:82`) | Separate namespaces with an explicit bridge (PC-50). |
| L9 | Unrecognized SMB ACE types are **refused**, not silently dropped (DittoFS: `smb-acl-fidelity.md`: `STATUS_INVALID_PARAMETER`); upstream fixed an earlier silent drop (`PRODUCT_VISION.md` C6) | Keep refusal (PC-41). |
| L10 | Inode and SMB FileIndex derived by truncating SHA-256 / UUID, no collision handling (DittoFS: `types.go:108-114`, `query_directory.go:692-700`) | Allocated 64-bit inode ids, never reused within a dataset (`ARCHITECTURE.md` §4.3). |
| L11 | NFS WRITE with a failed stable flush is **downgraded to UNSTABLE** and succeeds (DittoFS: `write.go:301-309`) | Allowed by RFC 1813 (the client re-sends after `COMMIT` mismatch) but only if the verifier changes (PC-72). |
| L12 | Timestamps frozen per write session, SMB 2 s delayed-write window (DittoFS: `write.go:534-538`) | Per-open `-1` freeze semantics from MS-FSCC instead (PC-61). |
| L13 | `InsecureSkipVerify` opt-in in LDAP/netlogon/CLI clients, unconditional in one probe (`UPSTREAM_CODE_ANALYSIS.md` §9.4) | Out of scope here; see `SECURITY_ARCHITECTURE.md`. Mentioned because protocol-level TLS (NFS over TLS, WebDAV/S3 HTTPS) must verify peers by default. |

---

## 4. Cross-protocol semantics matrix

Legend: **N** native and equivalent, **T** translated by the VFS (lossless within stated limits),
**L** lossy (rule says refuse or hide), **—** not available in that protocol, **R** refused.
Columns: SMB = SMB 2/3; v3 = NFSv3 (+MOUNT, NLM); v4 = NFSv4.0/4.1/4.2; S3; DAV = WebDAV; SFTP = v3.

### 4.1 Identity, names, traversal

| Topic | SMB | v3 | v4 | S3 | DAV | SFTP | NeroFS rule |
|---|---|---|---|---|---|---|---|
| **File handles** | `FileId` 16 B: persistent half (inode-derived) + volatile half (random per open) (MS-SMB2 §2.2.14.1) | opaque ≤ 64 B (RFC 1813 §2.5) | opaque ≤ 128 B (RFC 7530 §4.2 / `NFS4_FHSIZE`) | none (key) | URL | opaque string handle per open | **PC-1** NFS handle = `version | dataset_id | inode | generation | MAC` (`ARCHITECTURE.md` §4.3). Forged/garbled → `NFS3ERR_BADHANDLE`/`NFS4ERR_BADHANDLE`; correct MAC but inode freed or generation mismatch → `STALE`. Handles survive restart. NFSv3 handles also carry an export id made from the export's name (section 1.2.0), so renaming an export makes its handles stale. SMB persistent half is stable across restart for durable reconnect. |
| **Path traversal** | Path string with `\`; `..` is not a legal component | Component-wise LOOKUP, `.` and `..` allowed as names | same, `LOOKUPP` for parent | key; `..` has no meaning | URL path, `..` normalized by client | path, `..` allowed | **PC-2** (Phase 2) After the edge adapter, **no path string reaches the VFS**: resolution is component by component from the share root inode. `..` at the share root resolves to the root itself (no escape). Names `.`, `..`, empty, containing `/` or NUL are rejected on create/rename/link (`NFS3ERR_INVAL`, `NFS4ERR_BADNAME`, `STATUS_OBJECT_NAME_INVALID`, `400 InvalidArgument`, `400 Bad Request`, `SSH_FX_FAILURE`). SMB paths containing a `..` component → `STATUS_OBJECT_PATH_SYNTAX_BAD`. |
| **Component and path length** | NTFS-style 255 UTF-16 units | `NAME_MAX` bytes by server | server-defined | key ≤ 1024 B UTF-8 | URL-length bound by server | server-defined | **PC-3** (Phase 2) Component ≤ **255 UTF-8 bytes** in every profile (Linux `NAME_MAX`; ext4/XFS native mode). Longer → `NFS3ERR_NAMETOOLONG`/`NFS4ERR_NAMETOOLONG`/`STATUS_OBJECT_NAME_INVALID` (or `STATUS_NAME_TOO_LONG`, code to confirm `UNVERIFIED`)/`400 KeyTooLongError`. Windows users with long CJK names hit the limit earlier than on NTFS: a documented restriction. Total path ≤ 4096 bytes. In `object` profile the key (≤ 1024 B) bounds the path. |
| **Name character set** | UTF-16; may contain unpaired surrogates and characters illegal in other OSes | bytes (v3) | UTF-8 required (RFC 7530 §1.4) | UTF-8 | UTF-8, XML-safe | bytes | **PC-10** (Phase 2) New names must be valid UTF-8 without NUL; unpaired surrogates from SMB → `STATUS_OBJECT_NAME_INVALID`. Existing non-UTF-8 names (possible in `posix` via NFSv3/SFTP in Native File Mode) are visible only to NFSv3, NFSv4 gets `NFS4ERR_INVAL`-class handling by omitting them from READDIR with a counter, others hide them (reported in the admin "unrepresentable names" report). |
| **Windows-illegal names in posix shares** (`\ : * ? " < > |`, trailing space/dot, reserved device names, control chars) | would be rejected by Windows clients | allowed | allowed | allowed | allowed | allowed | **PC-16** (Phase 2) On a `posix` share exposed to SMB: names illegal for Windows are **hidden from SMB** (not renamed, not mapped) and opening them returns `STATUS_OBJECT_NAME_NOT_FOUND`; a per-share option `smb_name_mapping = private_use` maps them reversibly into the Unicode private-use area as DittoFS' RFC 22 does for `:` (U+F022, per its RFC-20/22 text; `UNVERIFIED` as implemented). Default is hide, because mapping can collide with real private-use names. |
| **Case sensitivity** | insensitive, preserving | server reports via `PATHCONF` (`case_insensitive`, `case_preserving`; RFC 1813 §3.3.20) | attrs `case_insensitive`, `case_preserving` (RFC 7530 §5.8.2) | sensitive | sensitive (URL path per RFC 3986 and server) | sensitive | **PC-11** (Phase 2) `windows`/`mixed`: store the name as given; keep a **casefold index** keyed by `fold(NFD(name))` (simple case folding from Unicode `CaseFolding.txt` statuses C+S; Unicode version pinned per dataset in metadata and changed only by migration, as ext4 casefold pins a version (Linux kernel `Documentation/filesystems/unicode.rst`, `UNVERIFIED`)). Every protocol's lookup in these profiles uses the index. NFS `case_insensitive=true` / `case_preserving=true` are reported truthfully. `posix`: exact bytes. |
| **Unicode normalization (NFC/NFD, macOS)** | NTFS compares code units via an upcase table; `é` (U+00E9) ≠ `e`+U+0301 | none | none required | none | none | none | **PC-12** (Phase 2) `posix`: names are never normalized; NFC and NFD forms of the "same" name are two files. `windows`/`mixed`: collision key uses NFD, so NeroFS is **stricter than NTFS** (refuses to hold both forms; PC-13). This avoids the macOS duplicate-name problem (HFS+ stored NFD; APFS preserves the creator's form but is normalization-insensitive, per Apple's APFS reference: <https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf>, `UNVERIFIED` wording). Which form each macOS SMB/NFS/WebDAV client version sends is `UNVERIFIED`: test item PCT-12 on real macOS. |
| **Collision refusal** | `STATUS_OBJECT_NAME_COLLISION` | `NFS3ERR_EXIST` | `NFS4ERR_EXIST` | n/a (replace) | `405` for MKCOL on existing, PUT resolves to existing | `SSH_FX_FAILURE` (v3 has no EXISTS code) | **PC-13** (Phase 2) In casefold profiles, creating a name whose key equals an existing different-case name is refused; opening for create/overwrite resolves to the existing entry and **keeps its stored spelling**. |
| **Profile switch with collisions** | | | | | | | **PC-14** (Phase 2) Switching to a casefold profile is blocked until collisions are renamed; the preflight lists them. |
| **Ambiguity in `posix` exposed to SMB** | SMB lookup: exact match first, else a unique casefold match, else not found | | | | | | **PC-15** (Phase 2) If two entries fold to the same key and no exact match, SMB returns `STATUS_OBJECT_NAME_NOT_FOUND`; both names remain listable and openable by exact spelling; collisions appear in the admin report. Resolves DittoFS' `UNVERIFIED` case. |
| **Directory listing order and paging** | `QUERY_DIRECTORY` with restart/index (any order) | cookie + verifier | cookie + verifier | **lexicographic by key bytes** | any | any | **PC-4** (Phase 2) Cookies are stable across concurrent modification (a deleted cursor target does not break the listing); verifier changes only when the directory is renamed or recreated (`NFS3ERR_BAD_COOKIE` rules). S3 listing order is by full key bytes (`'-' 0x2D < '/' 0x2F`), which is **not** the same as walking directories in name order; the metadata engine needs a key-ordered scan (design requirement for `METADATA_ENGINE_DESIGN.md`). |
| **Object-profile directories** | synthesized | synthesized | synthesized | prefix + delimiter | collections | dirs | **PC-5** `a/b/c` implies directories `a`, `a/b`. A zero-byte key ending in `/` is an explicit empty directory. Keys with empty segments (`a//b`), `.` or `..` segments, a leading `/`, or that are both an object and a prefix (`a/b` and `a/b/c`) are valid in S3 but **not representable as a hierarchy**: they stay S3-only, hidden from file views, and are listed in the admin report. |

### 4.2 Operations

| Topic | SMB | v3 | v4 | S3 | DAV | SFTP | NeroFS rule |
|---|---|---|---|---|---|---|---|
| **Atomic rename** | `FileRenameInformation` with `ReplaceIfExists` (MS-FSCC §2.4.37; Ex variants `UNVERIFIED`) | `RENAME` atomic within one filesystem (RFC 1813 §3.3.14) | `RENAME` atomic (RFC 7530 §16.26) | **none**: `CopyObject` + `DeleteObject` | `MOVE` (RFC 4918 §9.9); atomicity of collection MOVE `UNVERIFIED` in RFC text | v3 `RENAME` fails if target exists; `posix-rename@openssh.com` replaces | **PC-6** (Phase 2) One VFS `rename` = one journal record: after a crash the result is entirely old or entirely new. Same dataset only; cross-dataset → `NFS3ERR_XDEV`/`NFS4ERR_XDEV`/`STATUS_NOT_SAME_DEVICE`/`SSH_FX_FAILURE` (client falls back to copy). S3 has no rename API and NeroFS does not emulate one: `CopyObject` is a copy (possibly cheap through shared chunk references) followed by a separate delete issued by the client; prefix "rename" is N independent operations. WebDAV `MOVE` within a dataset maps to the single atomic rename; across datasets → `502 Bad Gateway`-class refusal (RFC 4918 §9.9.4 allows `502` for cross-server). Rename replacing a directory: only an empty target directory (POSIX); SMB `ReplaceIfExists` onto a directory → `STATUS_ACCESS_DENIED`. Rename of a directory into its own subtree → `NFS3ERR_INVAL`/`STATUS_INVALID_PARAMETER` (cycle check). |
| **Delete of an open file** | Delete-pending until last close; new opens → `STATUS_DELETE_PENDING` | Unlink immediately; open handles keep the inode (client "silly rename") | same | `DeleteObject` immediate; in-flight GET sees its pinned version | `DELETE` | `REMOVE` | **PC-7** (Phase 2) Namespace removal via NFS/SFTP/WebDAV/S3 is immediate; data stays reachable by handles that were open (open-unlinked hold, as DittoFS GC "open-unlinked hold" in `UPSTREAM_CODE_ANALYSIS.md` §7). SMB delete-on-close / `FileDispositionInformation` marks **delete-pending**; the name disappears at last close. Cross-protocol: an NFS/WebDAV/SFTP delete or replace of a file that an SMB open holds **without `FILE_SHARE_DELETE`** is refused (`NFS3ERR_ACCES`, `NFS4ERR_FILE_OPEN`, `409`/`423`, `SSH_FX_PERMISSION_DENIED`). |
| **Concurrent access / read-write atomicity** | per-request | per-request | per-request | single object atomic | | | **PC-8** (Phase 2) Each read or write request of ≤ the negotiated max transfer is atomic with respect to other requests on the same inode (no torn mix of two writes inside one READ). Larger logical operations have no atomicity (they are many requests). Close-to-open consistency (NFS) and lease-based coherence (SMB) are the client-visible models (section 4.5). Page-cache coherence of NFSv3 clients depends on attribute correctness (PC-60). |
| **S3 PUT visibility** | read-only handles on `object` shares pin the object **version at open** | READ by handle sees the current version; one READ never mixes two versions | same | strong read-after-write | | | **PC-9** Object content is an immutable manifest; PUT swaps the manifest atomically and keeps the inode id for the same key. A request sees the old or the new manifest, never a mix. File-protocol opens on `object` shares are read-only and pin their manifest at open. |
| **Interrupted writes** | partial file visible (it is a file) | same | same | **never partial**: bytes are staged and installed on completion | **never partial** for `PUT` | partial file visible | **PC-17** `S3 PutObject`, `UploadPart`, `CompleteMultipartUpload` and WebDAV `PUT` become visible only when the full body (and any checksum) is verified; a dropped connection discards the staging object. File protocols have no such notion. Staging objects are garbage-collected with a grace period. |

### 4.3 Locking and open state

Terminology: **advisory** = locks conflict only with other lock requests; **mandatory** = the server
refuses conflicting I/O. SMB byte-range locks are mandatory (MS-SMB2 §3.3.5.14: reads/writes by other
opens fail with `STATUS_FILE_LOCK_CONFLICT`). POSIX/NFS locks are advisory by convention (Linux NFS
client implements `fcntl` locks as advisory; `UNVERIFIED` per kernel version).

| Topic | SMB | NFSv3 + NLM | NFSv4.x | S3 | DAV | SFTP v3 | NeroFS rule |
|---|---|---|---|---|---|---|---|
| **Byte-range locks** | Open-based, shared/exclusive, **exact-range unlock** (MS-SMB2 §3.3.5.14; unlock of a non-matching range → `STATUS_RANGE_NOT_LOCKED`), mandatory | Owner-based (`NLM_LOCK/UNLOCK/TEST/CANCEL`), POSIX-style (coalesce/split), advisory | Owner-based, POSIX-style, `LOCK/LOCKT/LOCKU`, state via stateids; server **may** enforce | none | whole-resource `LOCK` | none | **PC-30** (Phase 2) The state manager has two lock classes with a defined conflict relation: `SmbRange` (per open, exact-match unlock, mandatory) and `PosixRange` (per lock-owner, coalescing, advisory). Any SMB lock conflicts with any overlapping NFS lock request and vice versa (`NFS4ERR_DENIED`, `NLM4_DENIED`, `STATUS_LOCK_NOT_GRANTED`). An exclusive SMB lock that overlaps any lock of the same open is refused too; shared locks of one open stack, and an unlock takes the exclusive lock of the range first (MS-FSA 2.1.4.10 and the unlock of a byte range). |
| **Enforcement against I/O** | server refuses conflicting read/write (`STATUS_FILE_LOCK_CONFLICT`) | `READ/WRITE` carry no lock context | `READ/WRITE` carry a stateid; `NFS4ERR_LOCKED` is defined for conflicts (RFC 7530 §13.1) | PUT/DELETE on a locked object | `423 Locked` | `SSH_FX_FAILURE` | **PC-31** (Phase 2) Every I/O path from every protocol calls `check_io(inode, range, mode, owner)`. An **SMB lock is enforced against NFSv3/NFSv4/WebDAV/SFTP/S3 I/O** (refusals: `NFS3ERR_ACCES`, `NFS4ERR_LOCKED`, `423`/`409 OperationAborted` for S3 (S3 has no standard lock error; mapping `UNVERIFIED`), `SSH_FX_PERMISSION_DENIED`). **NFS locks are enforced against other NFS lock owners' I/O only if** the share sets `nfs_lock_enforcement = mandatory` (default `advisory`); they are always enforced against SMB I/O. Closes the DittoFS asymmetry (L4). |
| **Share modes / deny modes** | `FILE_SHARE_READ/WRITE/DELETE` on open (MS-SMB2 CREATE; MS-FSA §2.1.5.1.2.2) | none | `OPEN` `share_access` / `share_deny` (RFC 7530 §9.7); Linux client uses deny-none; deprecated in 4.1 (`want` flags) | none | none | `OPEN` flags only | **PC-32** (Phase 2) One deny matrix in the state manager. NFSv3, S3, WebDAV and SFTP have no open state: each request is an implicit short-lived open with deny-none and an access mode derived from the operation, and is **checked against existing deny modes** (so an SMB open with `FILE_SHARE_READ` only blocks an NFSv3 WRITE with `NFS3ERR_ACCES`). Delete/rename conflicts follow PC-7. Per-stream: opens are checked against opens of the same stream; between a file and its streams only delete is judged (matches MS-FSA 2.1.5.1.2.2 as summarized in DittoFS RFC 14 §6, `UNVERIFIED` against the primary text). |
| **Leases / oplocks / delegations** | Oplocks (batch, level II, exclusive), leases V1/V2 (R/W/H), directory leases | none (only attribute cache) | read/write **delegations** (4.0), directory delegations + `CB_NOTIFY` (4.1) | none (HTTP cache headers only) | none | none | **PC-33** (Phase 2) Conflicting access by **any** client or protocol breaks cached state held by others: SMB leases and NFS delegations are different views of one table in the state manager. Break orchestration is asynchronous (the requesting operation is parked on a future with a deadline, `ARCHITECTURE.md` §4.4; no thread blocks). While a break is pending: SMB returns `STATUS_PENDING` (async response); NFSv3 `NFS3ERR_JUKEBOX`; NFSv4 `NFS4ERR_DELAY`; S3 `503 SlowDown`; WebDAV `503` with `Retry-After`; SFTP holds the request until the deadline, then `SSH_FX_FAILURE`. After the deadline (proposal: configurable, default 35 s as Windows Server's oplock break timeout, `UNVERIFIED`; delegation recall bounded by the NFSv4 lease time) the holder is revoked server-side. NFSv3 clients **cannot be broken**: they cache by attributes (`actimeo`), so only protocol-neutral attribute correctness helps (PC-60). |
| **Durable / persistent handles** | Durable v1/v2 (reconnect within timeout, MS-SMB2 §3.3.5.9.x, `UNVERIFIED` section), persistent (CA shares) | `NSM` reboot notification; client re-requests locks in grace | State lives in server; after restart a **grace period** allows `reclaim` (RFC 7530 §9.6, RFC 8881 §8.4.2) | none | none | none | **PC-34** Durable v1/v2 handles are persisted through the journal (state, lock set, lease state, path/inode, access, share modes) and reclaimable after restart for a configurable window; a reconnect for a handle whose file changed in the meantime is checked against the lease epoch/`CreateGuid` rules (MS-SMB2). Persistent handles: Unsupported until HA (section 1.1). NFSv4 state and NLM locks are persisted through the journal (`ARCHITECTURE.md` §3 state manager) so that a restart enters a grace period during which only reclaims succeed; non-reclaim lock requests get `NFS4ERR_GRACE`/`NLM4_DENIED_GRACE_PERIOD`. NFSv3 clients without NSM support lose locks across restart: documented. |
| **SMB lock vs lease** | | | | | | | **PC-35** (Phase 2) An NFS lock request on a file with a write-caching SMB lease first breaks the lease to a level that allows the byte-range check, then evaluates the conflict against the (now flushed) SMB locks. |
| **WebDAV LOCK** | | | | | | | **PC-36** (Phase 2) A WebDAV lock (token, scope exclusive/shared, depth 0 or infinity, timeout) is stored as a whole-file range lock owned by the lock token; `If:` header validation is the protocol's job, the conflict relation with other protocols is the same as for `SmbRange` (mandatory). Lock timeouts are enforced by the server clock; expiry releases the lock. |
| **SFTP** | | | | | | | **PC-37** v3 has no locking; the adapter cannot take locks but is subject to `check_io`. |

### 4.4 Attributes, metadata, ACLs

| Topic | SMB | v3 | v4 | S3 | DAV | SFTP | NeroFS rule |
|---|---|---|---|---|---|---|---|
| **Timestamps** | `FILETIME` (100 ns ticks since 1601, signed 64-bit); create, access, write, change times | `nfstime3` unsigned 32-bit seconds + ns (limit 2106-02-07) | `nfstime4` signed 64-bit seconds + ns; `time_create` optional | `LastModified` (1 s granularity in HTTP; ms in XML listings) | `getlastmodified` (HTTP-date, 1 s), `creationdate` | v3: `uint32` atime/mtime seconds | **PC-60/61/62** Store `(i64 seconds, u32 ns)` per time plus a birth time. **Out of range**: NFSv3/SFTP report values outside 1970..2106 saturated (pre-1970 → 0, post-2106 → `0xFFFFFFFF`) and **refuse** SETATTR that cannot be represented (`NFS3ERR_INVAL`); DittoFS documents the same Y2106 limit (`faq.md`). SMB rounds to 100 ns when reporting. Setting `LastWriteTime = -1` (MS-FSCC §2.4.7 FileBasicInformation) freezes that attribute **for that open only** (replaces DittoFS' 2 s delayed-write window and frozen session timestamps, L12). `atime`: default `relatime`-style (update at most daily or when older than mtime); `off`/`strict` configurable. |
| **Change attribute** | `ChangeTime` | none (clients use mtime/ctime/size + WCC) | `change` (RFC 7530 §5.8.1.4): must differ after every modification | `ETag` | `getetag` (RFC 4918 §15.6) | none | **PC-60** (Phase 2) NFSv4 `change` = 64-bit per-inode monotonic counter bumped by the journal for every data or metadata change; never derived from ctime, never frozen (L1). `getetag` = strong ETag derived from `(inode, generation, change)`; S3 `ETag` for S3-written objects = MD5 of the body (or `md5-N` for multipart) for client compatibility; for objects created by file protocols the S3 ETag is opaque and **not an MD5** (clients that verify MD5 against such ETags will fail: documented). NFSv3 WCC pre-op attributes (size, mtime, ctime) must be captured atomically with the operation or left out, which RFC 1813 permits and NeroFS does today (section 1.2.0) (PCT-60 verifies Linux client page-cache retention under single-writer load; cost of per-write attribute churn is measured in `BENCHMARK_STRATEGY.md`). |
| **Extended attributes / EAs / ADS / metadata** | EAs (`FILE_FULL_EA_INFORMATION`), named streams `name:stream:$DATA`, alternate data streams can be large | none | NFSv4.2 `user.*` xattrs (RFC 8276); value ≤ 64 KiB, file total ≤ 256 KiB in DittoFS (`faq.md` "Extended Attributes") | `x-amz-meta-*` user metadata, tags, system headers | dead properties | none | **PC-50** (Phase 2) Separate namespaces in the metadata engine: `user.*` (xattr), `ea.*` (SMB EA, name case-insensitive, stored upper-cased per NTFS), `stream.*` (named stream, a content object of arbitrary size), `s3.meta.*`, `s3.tag.*`, `dav.*`. **Bridge** setting `xattr_bridge = off | ea` (default `ea` on `windows`/`mixed`): NFSv4.2 sees SMB EAs read/write as `user.nerofs.ea.<NAME>`; streams are **never** exposed as xattrs (size); non-SMB protocols do not see streams, so copying a file with a non-SMB client **silently drops its streams**, which is inherent in those protocols and documented here and in the admin UI. DittoFS shares one namespace (L8); NeroFS does not (collision with case rules). Limits: xattr value ≤ 64 KiB, per-file xattr+EA total ≤ 256 KiB; larger → `NFS4ERR_XATTR2BIG` / `STATUS_EA_TOO_LARGE` (name `UNVERIFIED`) / `400 MetadataTooLarge` (S3 user metadata ≤ 2 KB per AWS). |
| **ACL model** | Security descriptor: owner SID, group SID, DACL (allow/deny ACEs, inheritance flags), SACL (audit), control flags | Mode bits only (`ACCESS` proc); no ACL (NFS_ACL side-protocol for POSIX draft ACLs is **not** supported) | NFSv4 ACL (`ACE4_*` allow/deny/audit/alarm; RFC 7530 §6) | Bucket policy (JSON), legacy ACLs | none (RFC 3744 not supported) | permissions bits | **PC-40** (Phase 2) **NFSv4 ACL is the canonical model** (identical access-mask bit positions to Windows; RFC 7530 §6.2.1.3.1), plus mode bits kept in sync by the rules of RFC 7530 §6.4.1 (`chmod` rewrites only `OWNER@`/`GROUP@`/`EVERYONE@` ACEs, as DittoFS does, `acl-design.md`). With an ACL present, **enforcement never uses mode bits**; mode is a lossy summary (exported computed). No ACL: mode authoritative. Empty ACL = deny all; no "null DACL" fall-through except an explicit Windows null DACL (everyone full control) which is stored as such. Evaluation: first-match in stored order, as the client sent it, never sorted (RFC 7530 §6.2.1), ≤ 128 ACEs, DACL ≤ 64 KiB (DittoFS limits; adopt as a start, `UNVERIFIED` as the right numbers). |
| **ACL translation rules** | See PC-41…44 | | | | | | **PC-41** (Phase 2) Fidelity classes: *exact* (round trips unchanged), *approximated* (shown in a derived form, never used for enforcement), *refused*. A SET that would lose information is **refused** (SMB `STATUS_INVALID_PARAMETER`, NFSv4 `NFS4ERR_ATTRNOTSUPP`/`NFS4ERR_INVAL`, never silently dropped). Refused today: object ACEs, callback ACEs, mandatory-label (integrity level) ACEs (DittoFS refuses the same, `smb-acl-fidelity.md`). **PC-42** Principals: NFSv4 `who@domain`, SID, UID/GID mapped through the stable scheme of `ARCHITECTURE.md` §4.5 (machine SID, RID formula, `idmap_ad`/`idmap_rid`). Unknown SID on write: **refused** with `STATUS_INVALID_PARAMETER`/`NFS4ERR_BADOWNER`, not ignored (DittoFS ignores an unrecognized owner SID: `smb-acl-fidelity.md` "Owner SID write"). **PC-43** Inheritance: flag translation including `INHERITED_ACE` (Windows `0x10` ↔ NFSv4 `0x80`); `CREATOR_OWNER`/`CREATOR_GROUP` substitution at create time; recursive propagation on parent change. **PC-44** S3: bucket/object policy documents are evaluated by the **policy engine** (`ARCHITECTURE.md` §3), in addition to (not instead of) share-level and ACL checks for any share that is also visible to file protocols; S3 object/bucket ACL APIs are Unsupported (`501`). POSIX draft ACLs (`setfacl`) have no NFS wire path in NeroFS; on a local Native File Mode dataset they are read as additional input to the canonical ACL (`UNVERIFIED` design choice, Researching). |
| **Hard links** | `FileLinkInformation` (MS-FSCC §2.4.27); link count in `FileStandardInformation` | `LINK` | `LINK` | none (`CopyObject` copies) | none (BIND unsupported) | `hardlink@openssh.com` | **PC-18** (Phase 2) Hard links within one dataset only (`XDEV` otherwise); never to directories (`NFS3ERR_ISDIR`/`NFS4ERR_ISDIR`, `STATUS_FILE_IS_A_DIRECTORY`); link count is a first-class inode field; case-fold and name rules apply to the new name. The S3 view lists each name as a separate key with equal content; deleting a key deletes one name. |
| **Symlinks** | **Reparse points** `IO_REPARSE_TAG_SYMLINK` (MS-FSCC §2.1.2.4); server returns `STATUS_STOPPED_ON_SYMLINK` with a symlink error response and the **client** evaluates it (MS-SMB2 §2.2.2.2.1) | `SYMLINK`/`READLINK` (client resolves) | `CREATE` (NF4LNK)/`READLINK` | **absent** | absent | `SYMLINK`/`READLINK`/`LSTAT` | **PC-19** (Phase 2) See section 4.8. |
| **Sparse files** | `FSCTL_SET_SPARSE`, `FSCTL_QUERY_ALLOCATED_RANGES`, `FSCTL_SET_ZERO_DATA` (MS-FSCC §2.3) | none; holes read as zero | `ALLOCATE`, `DEALLOCATE`, `SEEK`, `READ_PLUS` (4.2, RFC 7862) | none; sparse content materializes as zeros | none | none | **PC-63** (Phase 2) Each inode stores a hole map in its extent/manifest. `FSCTL_SET_SPARSE` only sets the attribute (any file may have holes; DittoFS RFC 22 says the same). Zero-filled ranges come only from **recorded holes**; if the engine cannot prove a range is a hole and cannot read verified data, the read fails (`NFS3ERR_IO`, `STATUS_DATA_ERROR`/`STATUS_UNEXPECTED_IO_ERROR`, `500`, `SSH_FX_FAILURE`), **never zeros** (DittoFS invariant `localstore.go:42-72`; `ARCHITECTURE.md` §4). Allocation size reported = bytes actually allocated. |
| **Preallocation** | `FileAllocationInformation`/`EndOfFile` set | none | `ALLOCATE` | none | none | none | **PC-65** (Phase 2) `prealloc_policy = best_effort` (default, DittoFS parity: extends size, range reads as zeros, no space reservation, out-of-space surfaces at write time) or `strict` (refuses `ALLOCATE` with `NFS4ERR_NOTSUPP` unless the backend can reserve). The admin UI states the active policy. Whether Windows Explorer/robocopy tolerate a refused allocation hint is `UNVERIFIED` (test PCT-65). |
| **Special files** | not representable | `MKNOD` (chr/blk/fifo/sock) | `CREATE` with NF4BLK/NF4CHR/NF4SOCK/NF4FIFO | none | none | v3 shows types via mode | **PC-64** (Phase 2) FIFO and socket entries may be created (clients interpret them locally); character and block device nodes are **refused** (`NFS3ERR_NOTSUPP`/`NFS4ERR_NOTSUPP`) unless `allow_device_nodes = true` on the share (needs `root_squash` off and the clients' `nodev` policy; documented risk). Non-regular files are hidden from SMB, S3, WebDAV, and opening them through SFTP is refused (`SSH_FX_PERMISSION_DENIED`). DittoFS stores metadata-only nodes that do nothing (L6); NeroFS refuses instead. |
| **Quota / space** | `FileFsFullSizeInformation`, quota info | `FSSTAT`, `FSINFO` | `space_*` attrs, `quota_*` (RFC 7530 §5.8) | none | RFC 4331 quota props (not supported) | `statvfs@openssh.com` | **PC-66** (Phase 2) Out-of-quota is an explicit error: `NFS3ERR_DQUOT`/`NFS4ERR_DQUOT`, `STATUS_DISK_FULL` (or `STATUS_QUOTA_EXCEEDED`, `UNVERIFIED` which Windows prefers), `507 Insufficient Storage` for WebDAV (RFC 4918 §11.5), S3 `403 AccessDenied`-class with an `x-nerofs-reason` header (no standard S3 code, `UNVERIFIED`), `SSH_FX_FAILURE`. No short silent writes on quota. |

### 4.5 Cache coherence and leases per client class

| Client class | Coherence mechanism the client relies on | What NeroFS provides |
|---|---|---|
| Windows/macOS/Linux SMB client with lease | Lease R/W/H state; breaks on conflict | State manager breaks (PC-33); `CHANGE_NOTIFY` on directory changes from any protocol. |
| Linux NFSv4 client with delegation | Delegation recall | PC-33; recall via NFSv4.0 callback channel or v4.1 backchannel. Firewalled callback → no delegations granted (the server probes `CB_NULL` as RFC 7530 §10.4 describes). |
| Linux NFSv3 client | Attribute cache (`actimeo`), close-to-open consistency | Correct `ctime/mtime/size`, WCC data, stable write verifier (PC-60, PC-72). |
| macOS NFSv3 | Same, plus NLM over UDP/rpcbind | Optional NLM listener (section 1.2). |
| S3 / WebDAV / SFTP | None beyond ETag/If-* | `ETag` changes on every change; conditional requests honoured. |

### 4.6 Crash recovery summary

Section 6 has the per-reply table. Invariants (`UPSTREAM_CODE_ANALYSIS.md` §3, kept):
file size never ahead of durable data; torn-tail truncation; sticky fsync failure; PutBlock before
metadata commit. Recovery = replay of the journal from the last checkpoint (`ARCHITECTURE.md` §4.2).
After recovery NeroFS enters a **grace period** for NFSv4/NLM reclaim and an SMB durable-handle
reconnect window; the NFS write verifier changes (PC-72).

### 4.7 Case-insensitive and Unicode flow (create)

```mermaid
flowchart TD
  A[create name N on share S via protocol P] --> B{valid UTF-8,<br/>no NUL, no / ., .., len ≤ 255 B?}
  B -- no --> R1[refuse: NAME_INVALID / BADNAME / 400]
  B -- yes --> C{profile of S}
  C -- posix --> D{exact byte match exists?}
  C -- windows or mixed --> E{key = fold NFD N<br/>in casefold index?}
  C -- object --> F[S3 only: replace key atomically]
  D -- yes --> G[EXIST or open-existing per op flags]
  D -- no --> H[create]
  E -- yes, same spelling --> G
  E -- yes, other spelling --> I[refuse collision PC-13]
  E -- no --> H
  H --> J{P is SMB on posix share<br/>and N illegal on Windows?}
  J -- yes --> K[allowed from NFS/SFTP, hidden from SMB PC-16]
  J -- no --> L[done: journal record, durability per section 6]
```

### 4.8 Symlinks and SMB reparse points

- **PC-19a (Phase 2) Symlinks never resolve outside the share root, and are never followed outside the VFS.** Server-side
  resolution (SFTP `STAT`/`REALPATH`, WebDAV `GET` of a link target, SMB when the server follows) treats an absolute
  target as relative to the **share root**, not the host filesystem. Server-side following has a depth limit
  (40, the Linux `MAXSYMLINKS` value; `UNVERIFIED` for current kernels) → `ELOOP`/`NFS3ERR_IO`-class error.
  (Samba's classic `wide links` issue, CVE-2010-0926, is the failure NeroFS avoids; the CVE text is
  `UNVERIFIED` here.)
- **NFS** (v3 and v4) returns the link text; the client resolves it. NeroFS does not rewrite targets.
- **SMB** reports a symlink as a reparse point with tag `IO_REPARSE_TAG_SYMLINK`. A `CREATE` that traverses it
  returns `STATUS_STOPPED_ON_SYMLINK` with `SYMBOLIC_LINK_ERROR_RESPONSE`; whether the Windows client then follows it
  depends on its own symlink-evaluation policy (`fsutil behavior set SymlinkEvaluation`, defaults restrict
  remote-to-remote and remote-to-local; Microsoft doc `UNVERIFIED` here). Targets are translated: relative targets
  stay relative; absolute POSIX targets are shown as a share-relative absolute path or refused as unrepresentable,
  decided per ADR (**Researching**).
- **Creating a symlink over SMB** (`FSCTL_SET_REPARSE_POINT` with `IO_REPARSE_TAG_SYMLINK`) is allowed on
  `windows`/`mixed` shares and on `posix` shares exposed read/write over SMB.
- **Other reparse tags** (mount points/junctions, dedup, cloud-files, WSL tags, etc.) are **refused**:
  `STATUS_IO_REPARSE_TAG_NOT_HANDLED` when reading a file that has one (only possible if a file was imported with
  one), `STATUS_NOT_A_REPARSE_POINT`/`STATUS_INVALID_PARAMETER` when setting one.
- **macOS/Windows MFsymlinks** (1067-byte `XSym` files): by default stored as ordinary files; per-share
  `allow_mfsymlink` converts them to real symlinks on close, parity with DittoFS' off-by-default flag
  (`cli.md:3894`).
- **S3 and WebDAV and the `object` profile** have no symlinks: symlink inodes in a dataset are invisible to S3 (not
  listed; `GET` → `404 NoSuchKey`) and WebDAV (not listed). They are never dereferenced for these protocols.
- **SFTP** supports `SYMLINK`/`READLINK`/`LSTAT`; `STAT` follows within the share (rule above).
- Symlink target: bytes, no NUL, ≤ 4096; stored verbatim; never normalized.

### 4.9 xattr / EA / stream namespace map

| Namespace key | Created by | Visible to |
|---|---|---|
| `user.<name>` | NFSv4.2 `SETXATTR`, Linux `setfattr` on Native mode | NFSv4.2, SFTP (no), SMB (no) |
| `ea.<NAME>` (uppercase) | SMB `SET_INFO` EA | SMB; NFSv4.2 as `user.nerofs.ea.<NAME>` when bridge enabled |
| `stream.<name>` | SMB create `file:stream` | SMB only |
| `s3.meta.<name>`, `s3.tag.<k>`, `s3.sys.*` (Content-Type, Content-Encoding, Cache-Control, Content-Disposition, Content-Language, Expires) | S3 | S3, optionally WebDAV (`getcontenttype`) |
| `dav.<ns-hash>.<name>` | WebDAV `PROPPATCH` | WebDAV |
| Windows DOS attributes (hidden, system, archive, readonly, `FILE_ATTRIBUTE_*`) | SMB | SMB; stored as a typed field, not an xattr; NFS sees none; `readonly` is **not** mapped to mode bits except as a derived hint (DittoFS stores DOS attributes with mode, `service_dos_attr_mode_test.go`; exact mapping `UNVERIFIED`) |

Content type for file-created objects shown over S3/WebDAV is derived from the extension by a fixed table
(a heuristic; clients must not trust it): `UNVERIFIED` as the right default.

---

## 5. Share-profile behaviour of each protocol (what each protocol sees on each profile)

| Protocol | `posix` | `windows` | `object` | `mixed` |
|---|---|---|---|---|
| SMB | RO by default; RW opt-in with PC-16, PC-15 limits | RW | RO, directory synthesized | RW |
| NFSv3 / v4.x | RW | RO default, RW opt-in (collision refusal PC-13, case attrs reported) | RO | RW with PC-13 |
| S3 | RO (listing is a key-ordered view of the tree, PC-5 rules apply in reverse: only regular files) | RO | RW | RW; keys not representable as file names are refused on write (PC-5) |
| WebDAV | RW | RW | RO | RW |
| SFTP | RW | RW (casefold lookups) | not offered | RW |

"RW opt-in" is a deliberate admin choice shown with the list of limits. A protocol that is not
offered on a profile is not bound to that share at all (no listener route), rather than bound and failing.

---

## 6. Durability and crash behaviour per reply

Classes are defined in `ARCHITECTURE.md` §4.2. "Strict" is the NeroFS default for namespace operations.
A relaxed setting is an explicit per-share option shown as a warning (it reintroduces the DittoFS ~100 ms
loss window on power loss, `UPSTREAM_CODE_ANALYSIS.md` §4).

| Protocol / operation | Reply sent after | Class | Lost on power loss / crash if not yet at that class |
|---|---|---|---|
| NFS WRITE `UNSTABLE` | Applied to in-memory state | `volatile` | Everything since last `COMMIT`; client re-sends when the verifier changes (PC-72) |
| NFS WRITE `DATA_SYNC`/`FILE_SYNC`, `COMMIT` | Journal group-commit fsync | `local-durable` | Nothing acknowledged. NeroFS answers `FILE_SYNC` for both (data + metadata are one journal record). |
| NFS `CREATE/MKDIR/SYMLINK/MKNOD/REMOVE/RMDIR/RENAME/LINK/SETATTR` | Journal fsync (strict default) | `local-durable` | Nothing. RFC 1813 expects these to be stable at reply (§ for non-WRITE procedures; section number `UNVERIFIED`). |
| NFSv4 `OPEN`/`CLOSE`/`LOCK`/`SETATTR` etc. | Journal fsync for namespace and state that must survive restart; lock state persisted | `local-durable` | Nothing acknowledged |
| SMB `WRITE` without `WRITE_THROUGH` | Applied to in-memory state | `volatile` | Since last `FLUSH`/`CLOSE` |
| SMB `WRITE` with `WRITE_THROUGH`, `FLUSH`, `CLOSE` of a handle that wrote | Journal fsync | `local-durable` | Nothing (CLOSE-as-durability-point is a NeroFS choice mirroring DittoFS; MS-SMB2 requires it only for `FLUSH`/write-through: `UNVERIFIED` text) |
| SMB namespace (create, rename, set-info, delete-on-close completion) | Journal fsync (strict) | `local-durable` | Nothing |
| S3 `PutObject` / `CompleteMultipartUpload` / `DeleteObject` | Journal fsync; full body verified | `local-durable`, or `remote-durable` when `commit_ack = remote` is set on the share | Nothing at the stated class |
| S3 `UploadPart` | Part staged and journaled | `local-durable` | Nothing; part list survives restart |
| WebDAV `PUT/MKCOL/DELETE/MOVE/COPY/PROPPATCH` | Journal fsync | `local-durable` | Nothing |
| SFTP `WRITE` | Applied to in-memory state | `volatile` | Since `fsync@openssh.com` or `CLOSE` |
| SFTP `CLOSE`, `fsync@openssh.com`, namespace ops | Journal fsync | `local-durable` | Nothing |
| Any operation on a share with `replicated-durable` | Also on ≥ 2 devices/nodes | `replicated-durable` (Phase 6) | Nothing within that fault domain |

Rules:

- **PC-70** An ack never claims a stronger class than reached. NFS `committed` is `FILE_SYNC` only after fsync completed.
- **PC-71** fsync failure is sticky (the dataset's journal goes read-only/failed, `ARCHITECTURE.md` §3); all covered and subsequent waiters get an error: `NFS3ERR_IO`/`NFS4ERR_IO`, `STATUS_UNEXPECTED_IO_ERROR`, `500 InternalError`, `SSH_FX_FAILURE`. Not downgraded silently to success. (DittoFS downgrades `FILE_SYNC` to `UNSTABLE` on flush failure, `write.go:301-309`; NeroFS may do the same **only** for the NFS WRITE reply and only with PC-72.)
- **PC-72** The NFS write verifier (`writeverf3`/`verifier4`, RFC 1813 §3.3.7, RFC 8881 §18.32) is derived from boot id **and journal generation** and changes whenever UNSTABLE data may have been lost, including after a sticky fsync failure that dropped dirty pages. (DittoFS uses nanosecond process start time, `verf.go:9-25`: restart only.)
- **PC-73** (Phase 2) After a crash: acked-durable data present; volatile data lost; every namespace operation applied entirely or not at all; file size never exceeds durable data; no half-applied multi-step operation (rename, delete+create replace, `CompleteMultipartUpload`) visible.
- **PC-74** Interrupted writes of whole objects (S3/WebDAV) are discarded (PC-17).
- **PC-75** The reply's durability class is recorded in the audit/trace span so the crash tests (`TESTING_STRATEGY.md` §2) can assert it.

---

## 7. Guarantees and refusals

"Refusal" means NeroFS answers with an error and changes nothing. Error codes are the protocol's
standard names; the exact SMB `NTSTATUS` choices need confirmation against MS-ERREF and real clients
(`UNVERIFIED` where marked). Unimplemented operations (not on this list because they are simply not yet
built) return `NFS3ERR_NOTSUPP`/`NFS4ERR_NOTSUPP`, `STATUS_NOT_SUPPORTED`, `501`, `SSH_FX_OP_UNSUPPORTED`
and must be listed in the status table of this document when built (`AGENTS.md`).

| ID | NeroFS refuses… | …instead of silently… | SMB | NFS v3 / v4 | S3 | WebDAV | SFTP | Test |
|---|---|---|---|---|---|---|---|---|
| PC-80 | A request with bad credentials | Falling back to guest/anonymous | `STATUS_LOGON_FAILURE` | `AUTH_ERROR` / `NFS4ERR_WRONGSEC` | `403 SignatureDoesNotMatch` | `401` | auth failure | PCT-80 |
| PC-81 | AUTH_SYS/UID assertions from a zone or client not on the export's allow-list; any NFSv3 in zone `public`; root without explicit mapping (root squash on by default) | Trusting client-asserted UID/GID | — | `AUTH_TOOWEAK` (v3; **MB-2a deviation:** MOUNT answers `MNT3ERR_NOENT` for an export the caller's zone may not see, the same as for a missing one, and audits `zone_not_allowed`, see 7.1), `NFS4ERR_WRONGSEC` (v4) | — | — | — | PCT-81 |
| PC-82 | Unencrypted/unsigned SMB where the share requires it (`encrypt-data`) | Serving plaintext | `STATUS_ACCESS_DENIED` (MS-SMB2 §3.3.5.7 behaviour for `EncryptData`, `UNVERIFIED` section) | `krb5p`/TLS required by export → `NFS4ERR_WRONGSEC` | HTTPS only | HTTPS only | SSH always | PCT-82 |
| PC-13 | A new name that collides by case/normalization (casefold profiles) | Creating a duplicate that SMB cannot address | `STATUS_OBJECT_NAME_COLLISION` | `NFS3ERR_EXIST` / `NFS4ERR_EXIST` | n/a | `405`/`412` as appropriate | `SSH_FX_FAILURE` | PCT-13 |
| PC-10 | Invalid names (non-UTF-8 for new names, NUL, unpaired surrogates, `.`/`..`/`/`) | Storing a name another protocol cannot read | `STATUS_OBJECT_NAME_INVALID` | `NFS3ERR_INVAL` / `NFS4ERR_BADNAME` | `400 InvalidArgument` | `400` | `SSH_FX_FAILURE` | PCT-10 |
| PC-3 | Component > 255 bytes | Truncating or mangling | `STATUS_OBJECT_NAME_INVALID` (or `STATUS_NAME_TOO_LONG`, `UNVERIFIED`) | `NAMETOOLONG` | `400 KeyTooLongError` | `414`/`400` | `SSH_FX_FAILURE` | PCT-3 |
| PC-41 | ACL content it cannot store or enforce (object/callback/label ACEs, unknown SID, >128 ACEs) | Dropping ACEs | `STATUS_INVALID_PARAMETER` | `NFS4ERR_ATTRNOTSUPP` / `NFS4ERR_BADOWNER` / `NFS4ERR_INVAL` | `501 NotImplemented` for ACL APIs | `501` (RFC 3744) | `SSH_FX_OP_UNSUPPORTED` | PCT-41 |
| PC-31 | I/O that conflicts with a mandatory (SMB) lock or deny mode, from any protocol | Letting NFSv3/S3/SFTP bypass it | `STATUS_FILE_LOCK_CONFLICT` / `STATUS_SHARING_VIOLATION` | `NFS3ERR_ACCES` / `NFS4ERR_LOCKED`, `NFS4ERR_SHARE_DENIED` | `409 OperationAborted` (`UNVERIFIED`) | `423 Locked` | `SSH_FX_PERMISSION_DENIED` | PCT-31 |
| PC-7 | Delete/rename/replace of a file open by SMB without `FILE_SHARE_DELETE` | Removing the name under a Windows client | `STATUS_SHARING_VIOLATION` | `NFS3ERR_ACCES` / `NFS4ERR_FILE_OPEN` | `409` | `423`/`409` | `SSH_FX_PERMISSION_DENIED` | PCT-7 |
| PC-6 | Rename/link across datasets | Emulating with copy+delete | `STATUS_NOT_SAME_DEVICE` | `NFS3ERR_XDEV` / `NFS4ERR_XDEV` | no rename API | `502` | `SSH_FX_FAILURE` | PCT-6 |
| PC-18 | Hard link to a directory | — | `STATUS_FILE_IS_A_DIRECTORY` | `NFS3ERR_ISDIR` / `NFS4ERR_ISDIR` | — | — | `SSH_FX_FAILURE` | PCT-18 |
| PC-19 | A symlink resolved outside the share or with depth > limit | Reading host files | `STATUS_STOPPED_ON_SYMLINK` → client, never an escape | link text only | hidden | hidden | within-share only; `SSH_FX_NO_SUCH_FILE` on escape | PCT-19 |
| PC-19b | Reparse points other than symlink | Pretending they work | `STATUS_IO_REPARSE_TAG_NOT_HANDLED` | — | — | — | — | PCT-19b |
| PC-64 | `MKNOD` of character/block devices (default) | Creating inert metadata-only nodes | — | `NFS3ERR_NOTSUPP` / `NFS4ERR_NOTSUPP` | — | — | `SSH_FX_PERMISSION_DENIED` on open | PCT-64 |
| PC-62 | Timestamps unrepresentable in the protocol (NFSv3/SFTP outside 1970–2106) | Wrapping | n/a | `NFS3ERR_INVAL` on set; read saturates | — | — | `SSH_FX_FAILURE` | PCT-62 |
| PC-63 | Reading a range it cannot verify | Returning zeros or stale data | `STATUS_DATA_ERROR` (`UNVERIFIED`) | `NFS3ERR_IO` / `NFS4ERR_IO` | `500` | `500` | `SSH_FX_FAILURE` | PCT-63 |
| PC-65 | `ALLOCATE`/preallocation when `prealloc_policy = strict` and no reservation possible | Claiming reserved space | allocation hint accepted, `AllocationSize` honest | `NFS4ERR_NOTSUPP` | — | — | — | PCT-65 |
| PC-66 | Writes beyond quota or free space | Short silent writes | `STATUS_DISK_FULL` | `NFS3ERR_DQUOT`/`NOSPC` | explicit error (`UNVERIFIED` code) | `507` | `SSH_FX_FAILURE` | PCT-66 |
| PC-90 | S3 features it does not enforce (versioning, Object Lock, lifecycle, SSE, storage class other than STANDARD, ACLs) | Returning 200 and ignoring the request | — | — | `501 NotImplemented` / `400 InvalidStorageClass` | — | — | PCT-90 |
| PC-83 | WebDAV extensions (RFC 3744/3253/5842/5323), `Depth: infinity` PROPFIND, setting live properties | Ignoring | — | — | — | `501`; `403 propfind-finite-depth`; `403 cannot-modify-protected-property` | — | PCT-83 |
| PC-84 | SFTP versions > 3, locks, ACLs, xattrs, unknown extensions | Pretending | — | — | — | — | `SSH_FX_OP_UNSUPPORTED` | PCT-84 |
| PC-85 | SMB persistent handles, compression, multichannel, DFS (until implemented) | Advertising capabilities not supported | capability bits not set; request → `STATUS_NOT_SUPPORTED` | — | — | — | — | PCT-85 |
| PC-86 | Cross-dataset server-side copy (`COPY`, `CLONE`, `SRV_COPYCHUNK` across shares of different datasets) | Falling back to a hidden full copy | `STATUS_NOT_SAME_DEVICE` | `NFS4ERR_XDEV` | `CopyObject` across buckets is allowed (a real copy, advertised as such) | `COPY` across datasets: `502` | — | PCT-86 |
| PC-87 | NFSv4 `change`-less (frozen) attributes | Hiding a change from other clients | — | change counter always advances | — | — | — | PCT-60 |
| PC-1 | Handles with bad MAC | Treating as stale/guessing | — | `BADHANDLE` (MB-2a: handle layout v2 carries a MAC-covered export id; a genuine handle whose export is gone, hidden from the caller's zone or in another dataset is `STALE`, audited; see 7.1 and WP-MB2 R-MB2-20) | — | — | — | PCT-1 |
| PC-88 (Phase 2) | Profile change with unresolved collisions or unrepresentable names | Changing semantics under existing data | admin API error | | | | | PCT-88 |
| PC-89 | Unauthorized `CreateBucket`/`DeleteBucket` (bucket = share root) | Creating shares from the data plane | — | — | `403 AccessDenied` | — | — | PCT-89 |

PC-66 status (WP-2.5a): NFSv3 answers `NFS3ERR_DQUOT` over a quota and `NFS3ERR_NOSPC` without room
(Tested, `crates/nerofs-server/tests/nfs3.rs`). For SMB, `STATUS_DISK_FULL` is also the answer over a
quota: Samba maps `EDQUOT` to it for Windows applications (`source3/lib/errmap_unix.c`); not tested with
a Windows client. File system statistics keep reporting physical space, not quotas (RFC 1813 FSSTAT).

### 7.1 Guarantees NeroFS will provide (all Planned)

1. Every acknowledged write has a stated durability class and survives what that class promises (PC-70, PC-73).
2. No protocol sees a stronger consistency than another protocol's writes allow: any change by any protocol bumps `change`/ETag/`ChangeTime` and triggers lease/delegation breaks and change notifications (PC-33, PC-60).
3. A name is either addressable by every protocol allowed to see the share, or hidden from the ones that cannot address it, with an admin report (PC-5, PC-10, PC-16).
4. Rename is atomic within a dataset and crash-atomic (PC-6, PC-73).
5. ACL information is never silently dropped (PC-41).
6. Locks and share modes are one table, enforced on I/O from all protocols (PC-31, PC-32).
7. No zero-fill on uncertainty; no unverified bytes served (PC-63).

### 7.2 VFS semantics that the protocol adapters will inherit (Phase 1, WP-1.5)

Status: **Implemented** in `nerofs-vfs` (`plan/phase-1/WP-1.5.md` §7, §7.3, §6; no protocol adapter
exists yet, so every protocol row above stays Planned). The protocol-neutral VFS fixes the following;
a Phase 3 adapter maps these kinds to its protocol's codes and may not widen them. Whether each rule
matches the clients' expectations is `UNVERIFIED` until the Phase 3 parity cases (PCT-n) run.

- **Names (PC-2, PC-3), `posix` profile only.** Checked in this order: empty → `InvalidArgument`;
  longer than 255 bytes → `NameTooLong`; containing NUL or `/` → `InvalidArgument`. `.` and `..` resolve in `lookup` only (root's parent is root);
  every other operation and any readdir cursor refuses them with `InvalidArgument`. A name that is not
  valid UTF-8 is refused only when it would be created (create, mkdir, rename destination);
  elsewhere it is simply `NotFound`. Case folding and the `windows`/`mixed` profiles are absent
  (§2 stays Planned). Test: `name_rules_in_order` (`crates/nerofs-vfs/src/vfs/tests/unit.rs`).
- **Error kinds per operation.** The VFS checks in a fixed order (WP-1.5 §7.2) and the reference model
  uses the same order. `Stale` means the inode id does not exist (a handle to a removed object,
  R-1.5-14); `NotFound` means the name is absent; host I/O errors stay `Io` and never become
  `NotFound`. Others: `AlreadyExists`, `NotADirectory`, `IsADirectory`, `DirectoryNotEmpty`,
  `InvalidArgument` (rename into itself or a descendant, mode above `0o7777`, request above
  `MAX_IO` = 8 MiB), `Unsupported` for the durability classes `replicated-durable` and
  `remote-durable`, `ReadOnly` after a sticky journal, data-plane or engine failure (PC-71),
  `Corrupt` for a byte that cannot be verified (never zero-filled, PC-63).
- **`readdir` (PC-4, R-MB3-4).** Entries come in cookie order (the creation order of each entry; a
  renamed entry gets a new cookie). Every entry carries a stable 64-bit cookie of at least 3 (0, 1
  and 2 are the adapter's "start", `.` and `..`). The cookie of a new entry is the post-image `change`
  counter of the directory plus one, written into the journal record, so replay reproduces it. A
  cursor is a cookie: the call returns the entries with a greater cookie, so a cursor whose entry was
  deleted keeps working. The page carries a verifier (FNV-1a over the directory's inode id and birth
  time, constant while the directory lives, never 0); a non-zero cookie with a non-zero verifier of
  another directory is `BadCookie` (`NFS3ERR_BAD_COOKIE`); verifier 0 means "none held" and is
  accepted with any cookie (G2 M-4, the Linux client resets it on cache invalidation). `eof` is true when no entry follows. At most 1 024 entries per call. Tests:
  `cookies_are_stable_under_delete_and_insert`, `cookie_verifier_and_bad_cookie`
  (`crates/nerofs-vfs/src/vfs/tests/mb3.rs`).
- **Directory size = entry count; directory `nlink` = 2 + subdirectories** (WP-1.5 §2.1, §7.3).
  Both are `UNVERIFIED` against Linux and DittoFS behaviour until the Phase 3 parity cases.
- **Hard links and symlinks (MB-3, R-MB3-6, R-MB3-7).** `link` adds a name to a file or symlink
  (`nlink` + 1, `ctime` = now, `change` + 1; at most `LINK_MAX` = 65 000, then `TooManyLinks`; a
  directory is `IsADirectory`, PC-18). `unlink` of one of several names keeps the inode; the inode and
  its host file go with the last name. `rename` onto a name of the same inode succeeds and changes
  nothing; over a name of a file with other names it keeps that inode with `nlink` - 1; a non-directory
  may replace a non-directory of another type. A symlink stores a target of 1..=4 096 bytes verbatim
  (empty or NUL is `InvalidArgument`, longer is `NameTooLong`), has mode 0o777, `size` = target length,
  and is never followed by the server: `lookup` returns the symlink, `readlink` its target, `read`,
  `write` and a size change are `InvalidArgument` (PC-19). Tests: `symlink_roundtrip_and_limits`,
  `lookup_does_not_follow`, `link_counts_and_last_unlink`, `rename_over_hard_link_keeps_the_other_name`,
  `rename_same_inode_is_a_noop`, `link_to_directory_is_refused`.
- **Permissions (MB-3, R-MB3-8..12).** Every operation takes the caller (`Principal`: uid, gid, up to 32
  supplementary gids). The class is owner, else group (primary or supplementary), else other, with no
  fall-through; uid 0 reads, writes and searches everything and executes a non-directory only when some
  `x` bit is set (root squash is the protocol adapter's). The check order per operation is Linux's
  (`may_create`, `may_delete`), the sticky bit gives `NotPermitted`, and `access` returns the subset of
  the requested rights that the same predicates grant (`ACCESS3` bit values). `setattr`: chmod and the
  explicit times need owner or root, chown follows `_POSIX_CHOWN_RESTRICTED`, `SetTime::Now` also
  accepts a writer. A write or size change by a non-root clears set-uid and set-gid. A SETATTR that carries a
  uid or a gid clears set-uid of a non-directory, and set-gid when group execute is set, for every caller
  (root included) and after an explicit mode of the same call, as Linux `notify_change` does (R-MB3-25).
  A new entry takes the group of a set-gid directory, whoever creates it, and a subdirectory takes the bit
  too; in any other directory it takes the caller's primary group. A non-directory created there with
  set-gid and group execute loses set-gid when the caller is neither root nor in that group (R-MB3-31, as
  Linux `inode_init_owner` and `mode_strip_sgid`). Over NFS only root may name an owner or a group in the
  attributes of CREATE, MKDIR and SYMLINK; for everyone else both are ignored and the other attributes
  apply (R-MB2-53, as knfsd `nfsd_create_setattr`). A SETATTR that sets nothing logs nothing and syncs
  nothing: its reply is stable because it changed nothing (R-MB3-32).
  The owner override of knfsd is an explicit flag: `AccessFlags::OWNER_OVERRIDE` on `write_with`,
  `setattr_with` (size) and `access_with` lets the owner of the inode write or truncate whatever the
  mode says; read, execute and search checks are unchanged and a non-owner gains nothing (R-MB3-29; the
  NFS adapter sets it for WRITE and SETATTR with a size, as knfsd does).
  Errors: `NotPermitted` is EPERM (`NFS3ERR_PERM`), `PermissionDenied` is EACCES (`NFS3ERR_ACCES`).
  Tests: `access_table`, `access_agrees_with_operations`, `chown_rules`, `chmod_rules`, `times_rules`,
  `sticky_directory`, `permission_order_per_operation`, `setid_bits_cleared_for_non_root`,
  `chown_to_root_drops_setid_for_every_caller`, `a_setgid_directory_gives_its_group_to_new_entries`,
  `an_empty_setattr_syncs_nothing`, `owner_override_lets_the_owner_write_a_read_only_file`.
- **Extended VFS semantics (WP-2.4a, `PC-7`, `PC-50`, `PC-60`, `PC-63`, `PC-64`, `PC-65`, `T-O4`, `ADR-0014` D1).**
  `Vfs::mknod` creates `Fifo`/`Socket` nodes and root-only `CharDevice`/`BlockDevice` nodes gated
  by `VfsOptions::allow_device_nodes` (default `false`; `NotPermitted` otherwise), storing `rdev`
  under `FLAG_RDEV`. `Vfs::{setxattr, getxattr, listxattr, removexattr}` isolate 5 namespaces
  (`User`, `Ea` with ASCII upper-casing, `S3Meta`, `S3Tag`, `Dav`), enforce `T-O4` caps (64 KiB
  value, 256 KiB total, `MAX_XATTR_COUNT_PER_INODE = 256`), support optional `XattrBridge::Ea`
  (`user.nerofs.ea.<NAME>`), domain-encrypt values/names under `NFDV` (`K_d.data`), and delete all
  `X` rows atomically on final unlink/rmdir/rename-replace/orphan-reclaim. `Vfs::{punch_hole,
  allocate, allocated_ranges}` implement sparse holes (`ObjectData` `ExtentKind::Hole`) and
  `PreallocPolicy::{BestEffort, Strict}`. `Vfs::{open_handle, set_delete_pending, close_handle}`
  preserve open-unlinked files via `OrphanUnlink` (`Z ‖ ino`) and `GcHolds::add_open_unlinked`
  until last close (`ReclaimOrphan`) or recovery, and block new opens on `delete_pending` inodes.
  `Vfs::link` and `Vfs::rename` reject cross-domain operations with `ErrorKind::CrossDevice`
  (`NFS3ERR_XDEV = 18`). `change` bumps on `mknod`, `setxattr`, `removexattr`, `punch_hole`, and
  `allocate` (`PC-60`).
- **Semantic profiles and casefold/NFD index (WP-2.4b, `PC-10..PC-16`, `PC-88`, `TM-PT-05`, `ADR-0015`).**
  Datasets persist `SemanticProfile::{Posix, Windows, Mixed}` in key `G` (`ProfileRecord`) alongside
  `UNICODE_CASEFOLD_VERSION = 1800` (pinned ICU4X `icu_casemap = "=2.4.0"` +
  `icu_normalizer = "=2.4.0"`, Unicode 18.0) and format flag `INCOMPAT_CASEFOLD_INDEX = 1 << 2`.
  In `windows` and `mixed`, the VFS maintains index `C` keyed by `NFD(simple_fold(NFD(name)))`
  (or `BLAKE3-keyed(K_d.name, folded)` with `NFDV`-sealed stored spelling on encrypted datasets),
  reports `pathconf().case_insensitive = true`, refuses collisions (`PC-13`), and handles
  case-only and cross-case replacing renames (`KIND_CASEFOLD_RENAME = 0x0121`) while preserving
  hard-link same-inode rename no-op semantics. `validate_utf16_name` rejects unpaired surrogates,
  NUL, `/`, empty names, and > 255 UTF-8 bytes (`PC-10`). `is_smb_representable` flags non-UTF-8,
  control chars, `\ : * ? " < > |`, trailing space/dot, and Windows reserved device names
  (including `CONIN$`/`CONOUT$`, trailing space before extension, and superscript `COM`/`LPT`
  digits), enforced on create/rename/link/mknod in `windows` (`PC-16`), with reversible PUA mapping
  helpers (`smb_map_private_use`/`smb_unmap_private_use`). `Vfs::lookup_smb_compat` implements
  `PC-15` in a single snapshot (exact match first, unique casefold match, else `NotFound`,
  including non-UTF-8). `Vfs::preflight_profile_switch` and `Vfs::switch_profile` enforce `PC-14`
  and `PC-88` atomically under the mutation lock (`KIND_SET_PROFILE = 0x0120`), checking immutable
  `FormatRecord` fields and rebuilding/clearing index `C`.
- **ACLs (WP-2.4c, `PC-40`, `PC-41`, `PC-43`, `T-O3`).** The canonical NFSv4 ACL (`nerofs_metadata::acl`)
  is stored under key `A ‖ ino`, in the same journal record as the inode (`KIND_SET_ACL = 0x0130`,
  `KIND_DELETE_ACL = 0x0131`, `KIND_SETATTR_ACL = 0x0132`, `KIND_CREATE_WITH_ACL = 0x0133`), and sets
  format flag `INCOMPAT_ACL = 1 << 3`. With an ACL the permission checks of the VFS evaluate it (`readlink`
  checks nothing, changing xattrs of a symlink needs ownership) in
  stored order (first match per right, undecided is denied) and the mode is only its summary. `chmod`
  rewrites the special ACEs, never revokes a named grant and never revives one that a special DENY
  overrides. New files, directories, symlinks and special files inherit, with the mode of the call on
  top. `Vfs::{getacl, setacl, deleteacl, check_acl_access}` are the API for the adapters; `getacl`
  marks a stored ACL `Exact` and the one derived from a mode `Approximated`. Refused, never dropped:
  more than 128 ACEs, inheritance flags on a non-directory, object, callback and label ACEs, and
  `S-1-3-2..4`. An unknown SID is stored, not refused as `PC-42` will ask: no ALLOW for it matches, and
  a DENY for it applies to every caller without SIDs. A DENY for a group applies to an AUTH_SYS caller
  that lists all 16 groups. Not yet: recursive propagation of a changed parent ACL and SID mapping (`PC-42`), both
  Phase 3. Rulings: `plan/phase-2/WP-2.4c.md` §4.
- **Other MB-3 behaviour.** `create_exclusive` stores the client verifier durably in the inode; a
  retransmission with the same verifier returns the file and `created = false` without a record and
  without a permission check. `FileTooLarge` (`NFS3ERR_FBIG`) replaces `InvalidArgument` for a size or
  write end above the limit. `Vfs::epoch()` changes at every open and after every new failure, for the
  NFS write verifier. `statfs`, `pathconf` and `limits` report the data plane's file system (not the journal or metadata
  file systems: if one of those fills first the dataset fails read-only, fail-stop, G2 M-3), link_max
  65 000 (it also bounds the subdirectories of a directory: `mkdir` in a directory with `LINK_MAX` links
  is `TooManyLinks`), name_max 255, no_trunc, chown_restricted, case-preserving, and the I/O, readdir and file size
  limits. Known gaps, left to MB-4 (R-MB3-19): no atime update on read, no
  `XDEV` in the VFS (the adapter compares the datasets of both handles of LINK and RENAME, an MB-2
  acceptance criterion).
- **Format (MB-3, R-MB3-1).** MB-3 datasets carry `incompat` bit 1 in the `F` stamp and journal payload
  version 2; a Phase 1 dataset or a binary without the bit is `UnsupportedFormat` and is not upgraded
  (recreate it). Journal kinds `0x010A` (symlink) and `0x010B` (link) are new, `0x010C` and above stay
  reserved. Tests: `phase1_stamp_and_payload_v1_are_refused`, golden bytes in `record.rs` and `schema.rs`.
- **Durability per operation (section 6).** create, mkdir, symlink, link, unlink, rmdir, rename and setattr
  are acknowledged `local-durable`, always; `write` is acknowledged `volatile` or `local-durable` as
  the caller chooses; `sync()` makes every earlier record `local-durable` (NFS `COMMIT`, SMB `FLUSH`).
  A no-op (write of 0 bytes, setattr with no field, rename onto the same name) logs nothing. Readers
  see logged state before it is durable. Tests: `crash_random_workload`, `crash_rename_is_atomic`,
  `crash_during_recovery` (`crates/nerofs-vfs/src/vfs/tests/crash.rs`).

---

### 7.1 Status of the RPC, MOUNT and rpcbind layer (MB-2a)

Implemented in `nerofs-nfs` and wired by `nerofs-server` (WP-MB2). NFSv3 procedures 0–21 were
implemented in MB-2b (`MKNOD` returns `NFS3ERR_NOTSUPP`, `R-MB2-17`) and validated over LAN against
a Linux Debian 13 client in MB-4 (`plan/phase-2/reports/mini-beta-evidence.md`). The golden bytes
in `crates/nerofs-nfs/tests/wire.rs` follow RFC 5531, RFC 1813 appendix I and RFC 1833.

| Item | Behaviour | Test |
|---|---|---|
| ONC RPC v2 over TCP only | Record marking (1 MiB + 64 KiB cap, 256 fragments); UDP is not offered | `record.rs`, `wire.rs` |
| Replies | `PROG_UNAVAIL`, `PROG_MISMATCH` (with the supported range), `PROC_UNAVAIL`, `GARBAGE_ARGS`, `RPC_MISMATCH` (2..2), `AUTH_ERROR` | `wire.rs` golden replies |
| Credentials (PC-80, PC-81) | AUTH_NULL gives the anonymous principal, AUTH_SYS is parsed strictly, root and gid 0 are squashed by default per export; every other flavour (RPCSEC_GSS included) gets `AUTH_BADCRED`, with no fallback | `wire.rs`, `rpc.rs` |
| MOUNT v3 | NULL, MNT, UMNT, UMNTALL, EXPORT, DUMP. MNT of a missing or a zone-hidden export both answer `MNT3ERR_NOENT` (PC-1 family: no probing of hidden names); the real reason is audited. Only `/<name>` mounts (one trailing slash tolerated); a sub-directory mount is refused | `wire.rs`, `nerofs-server/tests/nfs.rs` |
| Source port | An export with `require_reserved_port` (the default) answers a client port of 1024 or above with `MNT3ERR_ACCES` or `NFS3ERR_PERM` | `nerofs-server/tests/nfs3.rs` |
| MOUNT v1, v2 | Refused: `PROG_MISMATCH` | `wire.rs` |
| rpcbind v2 | NULL, GETPORT. v3 and v4: NULL, GETADDR. Only NFS v3 and MOUNT v3 over TCP are known; the answer is the port of the `nfs` listener bound to the caller's zone, else 0 | `wire.rs`, `nerofs-server/tests/nfs.rs` |
| rpcbind SET, UNSET, DUMP, CALLIT, GETVERSADDR, GETSTAT | Refused: `PROC_UNAVAIL` (no registration by clients, no reflection or amplification) | `wire.rs` |
| File handle | 50 bytes (layout v2): version, key id, dataset id, export id, inode, generation, 16-byte HMAC-SHA-256 tag; per-dataset keys. The export id is covered by the MAC; a handle is only accepted on a connection whose zone sees its export and for the export's dataset (R-MB2-20). **Residual:** an inode moved out of the export's subtree by a client of another export stays reachable through the first export's handle; a subtree check is deferred (`BACKLOG.md` B-P3-03). `..` from such a directory answers `NFS3ERR_STALE`, so nothing above it is reachable | `handle.rs`, `wire.rs` |

## 8. Non-guarantees (inherent to the protocols)

| Item | Why | Evidence |
|---|---|---|
| `ETXTBSY` (executing a file that is open for write) | NFS servers cannot know which client executes a file | DittoFS lists it as not supported (`faq.md` "ETXTBSY"); same for every NFS server |
| NFSv3 lock recovery without a working NSM | Client must run `rpc.statd`-equivalent | RFC 1813 side protocols; X/Open NLM |
| Cache consistency between two NFSv3 clients without locking | Attribute-cache based (`actimeo`) | RFC 1813 §? (close-to-open conventions; `UNVERIFIED` section) |
| Streams (ADS) survive copying by non-SMB clients | NFS/SFTP/S3/WebDAV have no stream concept | PC-50 |
| Atomic directory/prefix rename over S3 | S3 has no rename | AWS S3 API |
| Physical space reservation on `ALLOCATE` in `best_effort` mode | Thin provisioning | PC-65; DittoFS `faq.md` |
| Case-insensitive behaviour for pre-existing colliding names in Native File Mode edited out-of-band | NeroFS does not own the layout (`ARCHITECTURE.md` §4.1) | Reduced guarantee set shown in the UI |
| Timestamp ranges beyond NFSv3/SFTP v3 (2106) | 32-bit protocol fields | RFC 1813 `nfstime3`; PC-62 |
| That a Windows or macOS client follows a server-reported symlink | Client policy | Section 4.8 |

---

## 9. Verification plan (how each rule is proven)

Tools listed are candidates (`TESTING_STRATEGY.md`). Licenses and exact versions are decided in Phase 1.

| Suite | Covers | Notes / link |
|---|---|---|
| pjdfstest | POSIX semantics over a real NFS mount | <https://github.com/saidsay-so/pjdfstest> (the fork DittoFS uses, `faq.md`) |
| pynfs | NFSv4.0/4.1 protocol correctness (state, locks, delegations, change attribute) | linux-nfs.org; repository URL `UNVERIFIED` here. `WRT18` must **pass** (PC-60), unlike DittoFS where it is a documented divergence |
| Connectathon (cthon04), `xfstests` subset, `fsx` | basic and general NFS/FS tests | kernel.org / nfs-utils ecosystems (URLs `UNVERIFIED`) |
| `smbtorture` (Samba) | SMB2/3 semantics, leases, durable handles, locks | Run as an external tool only (GPL); see `LICENSE_COMPLIANCE.md` |
| Microsoft WindowsProtocolTestSuites (FileServer, MS-SMB2/MS-FSA) | SMB2/3 protocol conformance | <https://github.com/microsoft/WindowsProtocolTestSuites> (license to verify) |
| Ceph `s3-tests`, MinIO `mint` | S3 subset | <https://github.com/ceph/s3-tests> |
| `litmus` | WebDAV class 1/2/3 | <http://www.webdav.org/neon/litmus/> |
| OpenSSH `sftp`/`sshfs` interop + custom cases | SFTP v3 and extensions | |
| Real clients: Windows 10/11 + Server, macOS (Finder, `mount_smbfs`, `mount_nfs`, `mount_webdav`), Linux (cifs-utils, NFS client), iOS/Android clients | name normalization, case, symlink, lease behaviour | PCT-12, PCT-65, section 4.8 |
| Custom cross-protocol matrix | Every `PC-*` rule: two clients on two protocols against one dataset, scripted, run on every commit (subset) and nightly (full) | `tests/protocol/` (new) |
| Crash harness | Section 6 table at 10 000 randomized crash points | `TESTING_STRATEGY.md` §2 |
| Parity (record → replay vs DittoFS v0.37.0) | Behaviour NeroFS promises to keep; deliberate deviations (L1–L13) go to `tests/parity/known-diffs.jsonl` (not yet created) with owner approval | `TESTING_STRATEGY.md` §3 |

Rules marked **(Phase 2)** are the ones that the VFS and its state manager must already keep without an adapter
(ruling Q2-16 of `plan/phase-2/PHASE-2-PLAN.md`). The mark is about the VFS part: what a protocol answers on the
wire is proven in Phase 3. Rule by rule, with the tests: `plan/phase-2/reports/e3-semantics.md`.

Test ID `PCT-n` corresponds to rule `PC-n`; details are written when the rule is implemented.

---

## 10. Open questions (owner or ADR)

1. SMB default `min_dialect`: **3.1.1** (D8, accepted 2026-11-29); 3.0/3.0.2 and 2.1 opt-in per share with a warning; 2.0.2 and SMB1 never. Windows 7/Server 2008 R2 are out of support (`UNVERIFIED` dates); owner decision.
2. ~~Casefold algorithm and Unicode version pin (PC-11/12)~~: **resolved 2026-12-21** in `docs/adr/0015-unicode-casefolding.md` (`ADR-0015`, ICU4X `=2.4.0`, Unicode 18.0, `NFD(simple_fold(NFD(name)))`).
3. SMB symlink representation of absolute POSIX targets (section 4.8): ADR after a real-client experiment.
4. `nfs_lock_enforcement` default (advisory) and whether to offer `mandatory` at all.
5. `prealloc_policy` default (best_effort, DittoFS parity) versus strict.
6. xattr bridge default (`ea` on windows/mixed).
7. S3 `CreateBucket` ↔ share mapping and virtual-host addressing (needs `NERONET_INTEGRATION.md` for private DNS).
8. Whether NLM v1/v3 (32-bit offsets) are needed.

## Disagreements with ARCHITECTURE.md

None that contradict a decision. Points where this document **adds to or narrows** `ARCHITECTURE.md`
and needs owner confirmation:

1. §4.4 says the `windows` profile has "NFS (optional RW)". This document requires **collision refusal** (PC-13)
   and truthful `case_insensitive`/`case_preserving` reporting, which means NFS writers see refusals that
   a POSIX-only user would find surprising. Alternative: keep NFS read-only on `windows` shares. Recommended: keep optional RW with PC-13.
2. (Resolved: `ARCHITECTURE.md` §4.2 now states the S3 PUT default is `local-durable`, with `remote-durable` per-share opt-in via `commit_ack = remote`.)
3. §4.3 states an NFS handle of ≤ 64 bytes. NFSv3 requires ≤ 64 bytes (RFC 1813), NFSv4 allows up to 128
   (RFC 7530 `NFS4_FHSIZE`); the 64-byte form works for both. No change requested; noted for completeness.
4. S3 is read-only on `posix` and `windows` and writable on `object` and `mixed` (owner ruling R6). On `mixed`,
   S3 writes are allowed and PC-5 (unrepresentable keys) is a refusal rule on write.
5. The default of 35 s lease/oplock break timeout and the default `min_dialect = 3.1.1` are owner-accepted defaults (D8, D9), not in `ARCHITECTURE.md`.

## Primary sources (not exhaustive)

- RFC 1813 (NFSv3) <https://www.rfc-editor.org/rfc/rfc1813> · RFC 7530 (NFSv4.0) <https://www.rfc-editor.org/rfc/rfc7530> ·
  RFC 8881 (NFSv4.1) <https://www.rfc-editor.org/rfc/rfc8881> · RFC 7862 (NFSv4.2) <https://www.rfc-editor.org/rfc/rfc7862> ·
  RFC 8276 (NFS xattrs) <https://www.rfc-editor.org/rfc/rfc8276> · RFC 2203 (RPCSEC_GSS) <https://www.rfc-editor.org/rfc/rfc2203> ·
  RFC 9289 (NFS over TLS) <https://www.rfc-editor.org/rfc/rfc9289> · RFC 4918 (WebDAV) <https://www.rfc-editor.org/rfc/rfc4918>
- Microsoft Open Specifications: MS-SMB2, MS-FSCC, MS-FSA, MS-DTYP, MS-ERREF <https://learn.microsoft.com/en-us/openspecs/windows_protocols/>
- AWS S3 API reference <https://docs.aws.amazon.com/AmazonS3/latest/API/Welcome.html>
- SFTP v3 draft <https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-02>; OpenSSH `PROTOCOL`
- DittoFS v0.37.0 source: `docs/guide/faq.md`, `smb.md`, `nfs.md`, `smb-acl-fidelity.md`, `security.md`, `durability.md`; paths cited inline.
- Section numbers cited from memory of the RFC/MS texts were not re-opened in Phase 0 (no network research was performed
  for this document); every such citation is a pointer, not a quotation, and a reviewer should confirm it before it is relied on.
