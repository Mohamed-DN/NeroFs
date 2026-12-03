# Mini-beta lane — NFSv3 over the Native File Mode VFS

- Decision: controller ruling R-1.8-15 (2026-12-02, owner delegation of the choice), to be logged
  in `plan/DECISIONS.md` by the controller
- Document status: **Draft** (summary-level briefs; each MB WP gets a full brief
  `plan/phase-2/MB-n.md` with rulings before work starts, as in `plan/phase-1/WP-1.5.md`)
- Runs: after the Phase 1 exit (tag `phase-1-exit`), **before** Phase 2 proper
  (`plan/phase-2/PHASE-2-PLAN.md`, entry condition C2)
- Pulls forward: step 3.0 (network gate), most of step 3.1 (ONC RPC/XDR, MOUNT, NFSv3, without
  NLM/NSM), and the part of step 2.4 that NFSv3 needs at once
- Nothing in this document is implemented. Numbers are **proposed**.

## 0. Goal and non-goals

**Goal.** A Linux client on the LAN mounts a NeroFS share over NFSv3 and copies files, with the
Phase 1 durability guarantees: every operation acknowledged `local-durable` (namespace operations,
`FILE_SYNC` writes, writes covered by a `COMMIT`) survives a server crash or power cut; nothing is
half-applied (PC-73); after a restart the write verifier changes, so the client resends its
unstable writes (PC-72).

**Status label at the end of the lane.** NFSv3 can be called **Experimental** only if ADR-0007's
criterion holds: pjdfstest pass rate recorded through a Linux client, no data-integrity failure in
the crash harness, parity cases recorded from DittoFS. If parity recording is not possible
(MB-Q5), the label is **Implemented** and the gap is stated. "Beta" is a lane name, not a status
label (`AGENTS.md`).

**Not in the lane.** SMB, S3, WebDAV, SFTP; the object plane, encryption, remote tier; locks and
leases (no NLM/NSM: clients mount with `nolock` or local locking); snapshots, quotas, xattrs, ACLs;
Kerberos and NFS-over-TLS (so NFS listens only in zones the admin marks trusted, ADR-0008); the
Prometheus endpoint (MB-Q6); `MKNOD` (refused).

## 1. Entry conditions

| # | Condition | Source |
|---|---|---|
| L1 | M1 accepted and tagged `phase-1-exit` | `PHASE-2-PLAN.md` C1 |
| L2 | ADR-0007 and ADR-0008 Accepted | both Accepted 2026-11-29 |
| L3 | Owner answers MB-Q1 … MB-Q8 (§7), or the controller rules on them under the delegation | §7 |
| L4 | A second NeroFS lab container or VM for the Linux NFS client (covered by the 2026-11-30 lab authorization for NeroFS VMs and containers) | `PROJECT_STATUS.md` §6 |

## 2. Work packages

| WP | Pulled from | Title | Tags | Gates | Depends on | Absorbs |
|---|---|---|---|---|---|---|
| MB-1 | step 3.0 | Network gate and server lifecycle | `security` | G1 G2 (Opus) G3 G5 | L1–L3 | BACKLOG §3 Phase 3 "Network gate with `StaticFabric`" |
| MB-2 | step 3.1 (no NLM/NSM) | ONC RPC/XDR, MOUNT v3, NFSv3 | `security` `integrity` | G1 G2 (Opus) G3 **G4** G5 | MB-1, MB-3 API (§3 MB-3 "interfaces first") | B-P3-01, B-P3-02 (adapter half), parity items NFSv3/MOUNT/DRC/AUTH_SYS |
| MB-3 | step 2.4 (subset) | VFS subset NFSv3 needs | `integrity` `security` | G1 G2 (Opus) G3 **G4** G5 | L1 | B-P2-08, B-P3-01, B-P3-02 (VFS half), ROADMAP A3 note (hard-link counts) |
| MB-4 | steps 3.1/3.6 (subset) | Interop, parity, crash and fuzz evidence | `integrity` `security` | G3 **G4** G5, lane review | MB-1, MB-2, MB-3 | BACKLOG §3 Phase 2 "POSIX conformance, pjdfstest" (first run) |

Order: MB-3 defines its VFS interfaces first (signatures and error kinds, reviewed), then MB-1 and
MB-3 implementation run in parallel (different crates), then MB-2 (needs both), then MB-4.

### MB-1 — Network gate and server lifecycle

- **Scope.** Config schema 2 (keys exist only when code reads them, R-1.1-3): `[[zone]]` with CIDR
  rules and a `trusted` flag; `[[listener]]` with protocol, address, port and bound zones;
  `[[dataset]]` with the journal, metadata and data directories; `[[export]]` (filled by MB-2).
  `StaticFabric` classifies the peer address of every accepted connection **before any byte is
  read**; an address no rule matches is zone `unknown`, which nothing can bind. A listener with no
  bound zone does not start; an NFS listener bound to a zone not marked trusted is refused at config
  check (ADR-0008). Default configuration opens no listener. `nerofs-server serve --config` (today
  the server refuses to start): Tokio runtime in `nerofs-server` (ADR-0003), SIGTERM stops
  accepting, drains in-flight requests, closes the VFS (checkpoint). Connection limits and a
  pre-authentication idle timeout (TM-MP-02).
- **Proposed rulings.** (1) Gate code in `nerofs-security` (allowed edge: core only), listeners in
  `nerofs-server`. (2) Most specific prefix wins; ties are a config error. (3) IPv4-mapped IPv6
  addresses are classified as IPv4. (4) Classification is logged as a structured `tracing` event
  with target `audit` until the hash-chained audit stream exists (MB-Q2). (5) The `Fabric` trait is
  the one `NeroNetFabric` implements in Phase 4, so nothing here is replaced later.
- **Acceptance criteria.** ADR-0008's four tests: a connection from an unbound or unknown zone is
  closed with zero protocol bytes parsed (asserted with a parser-entry counter); a listener without
  binding does not start; the default configuration opens no listener; classification is logged.
  Plus: property test of classification against a reference implementation over random CIDR tables
  (T-L4); config decoder fuzz extended to schema 2 (T-L1); `THREAT_MODEL.md` TM-NW-01…04 linked to
  tests.
- **Risks.** AUTH_SYS trust then rests on the network: any host in a trusted zone can claim any
  uid (documented; root squash by default, PC-81). IPv6 scope ids and link-local addresses.

### MB-2 — ONC RPC/XDR, MOUNT v3, NFSv3

- **Scope.** NeroFS-owned XDR codec and ONC RPC v2 over TCP with record marking (RFC 5531,
  RFC 4506); nfsserve/nfs3_server studied, not depended on (`RUST_TECHNOLOGY_EVALUATION.md` NFS
  row). AUTH_NULL and AUTH_SYS only; `AUTH_BADCRED` on unusable credentials; root squash on by
  default, anonymous uid/gid per export (PC-81). MOUNT v3 (MNT, UMNT, UMNTALL, EXPORT filtered by
  the caller's zone, DUMP). NFSv3 procedures 0–21 (RFC 1813) except `MKNOD` (`NFS3ERR_NOTSUPP`,
  listed in `PROTOCOL_COMPATIBILITY.md` §7). Minimal rpcbind if MB-Q1 says so. File handle of PC-1:
  `version | dataset_id | inode | generation | MAC`, ≤ 64 bytes, MAC per MB-Q7; bad MAC →
  `NFS3ERR_BADHANDLE`, removed inode → `NFS3ERR_STALE`. Durability as `PROTOCOL_COMPATIBILITY.md`
  §6: `UNSTABLE` → `volatile`; `DATA_SYNC`/`FILE_SYNC` → `local-durable`, answered `FILE_SYNC`;
  `COMMIT` → `Vfs::sync`; namespace procedures `local-durable`. Write verifier from a boot nonce and
  the VFS write epoch (PC-72, B-P3-02): it changes on every restart and after a sticky failure. One
  explicit table from VFS error kinds to `nfsstat3`, including `NFS3ERR_FBIG` (B-P3-01) and
  `NFS3ERR_ROFS` after a sticky failure (PC-71). WCC attributes captured with the operation (PC-60).
  Exclusive `CREATE` keeps `createverf3` durably so a retransmission is idempotent. A bounded
  duplicate request cache keyed by xid, client address, procedure and argument checksum, bound to
  the principal (TM-RP-01). `READDIR`/`READDIRPLUS` over MB-3's 64-bit cookies with a
  `cookieverf`. `FSINFO` maxima ≤ `MAX_IO`.
- **Proposed rulings.** (1) `nerofs-nfs` depends only on `nerofs-core`, `nerofs-vfs`,
  `nerofs-security` (already enforced by `scripts/check-crate-graph.sh`). (2) Each connection is a
  Tokio task; VFS calls run on a bounded blocking pool, because the VFS is synchronous (I-34);
  in-flight requests per connection are bounded (back-pressure, never drop). (3) `rtmax`/`wtmax`
  1 MiB (T-L6), below `MAX_IO` (8 MiB) so every request is one VFS call and one record (PC-8).
  (4) Decoders consume exactly and bound every length before allocating.
- **Acceptance criteria.** Golden tests for every procedure's arguments and results; fuzz targets
  `rpc_call` (record marking, call header, credentials), `nfs3_args`, `mount3_args` (and
  `rpcbind_args` with MB-Q1) at T-L1 and T-L2; forged, garbled and foreign-dataset handles refused;
  verifier changes across restart and after an injected sync failure; a retransmitted `CREATE`,
  `REMOVE` or `RENAME` returns the cached reply; every refused procedure listed in
  `PROTOCOL_COMPATIBILITY.md`; `THREAT_MODEL.md` TM-MP-01…03, TM-AC-03, TM-RP-01, TM-RP-03 linked.
- **Risks.** Linux client expectations (rpcbind, `nolock`, `READDIRPLUS` sizing) are UNVERIFIED
  until MB-4; record-marking fragment handling is a classic parser bug site; blocking-pool bridging
  limits throughput (measured, not a gate).

### MB-3 — VFS subset that NFSv3 needs at once

- **Scope.** Moved here from WP-2.4a/2.4c. Symlinks: `symlink`, `readlink`; the target is ≤ 4 096
  bytes, no NUL, stored verbatim in metadata, never followed by the server (TM-PT-02). Hard links:
  `link`, a link count for files, the inode removed at its last unlink, links to directories refused
  (PC-18), `XDEV` across datasets (PC-6). Ownership: `setattr` gains uid and gid (POSIX rules: only
  uid 0 changes the owner; the owner may change the group to one of its own groups). Access checks:
  every operation takes a caller `Principal` (uid, gid, supplementary gids) and checks owner and mode
  bits (search on each directory, write+search to create or remove, read/write on data);
  `access(ino, mask)` answers NFS `ACCESS`. `statfs` (bytes total, free, available; files) from the
  dataset's host file systems, and the fixed limits `PATHCONF` and `FSINFO` report (name max 255,
  `no_trunc`, `chown_restricted`, `case_insensitive` false, `case_preserving` true). Stable 64-bit
  readdir cookies (MB-Q8). Durable exclusive-create verifier. A VFS write epoch that changes when
  unstable data may have been lost (B-P3-02). A `FileTooLarge` error kind (B-P3-01). B-P2-08
  (`setattr(mode)` on a file whose owner read bit is clear on a non-root server): NFS `SETATTR`
  reaches it on day one. The reference model gains link counts (the A3 note "hard-link counts join
  in Phase 2").
- **Format.** Schema v1 is extended and the VFS record payload moves to v2, which replaces the namespace record layouts (R-MB3-30; free because MB-Q3 gives lane datasets no upgrade path): a new `incompat`
  feature bit in the `F` stamp (so a Phase 1 binary refuses such a dataset, INV-9), inode type 3
  (symlink) in use, new record kinds in 0x010A–0x010F (unknown kinds are already refused), a cookie
  index. Every new record and key is laid out in the shape WP-2.1b carries into schema v2, so the
  later move is a re-encoding, not a redesign.
- **Proposed rulings.** (1) Interfaces first: the new VFS signatures and error kinds are reviewed
  before MB-1/MB-2 code depends on them. (2) Access checks live in the VFS, never in the adapter
  (Q2-20); WP-2.4c later adds ACL evaluation behind the same `Principal` argument. (3) Symlink
  targets in metadata, not in host files or host symlinks (the native plane follows no symlink,
  R-1.4 ruling 6).
- **Acceptance criteria.** T-L3 property and crash counts with the new operations; unit tests for
  the access table (owner, group, other, uid 0 after squash) and for every PC-18 and PC-19 refusal;
  golden bytes for the extended records; fuzz `vfs_record_decode` and the schema decoders updated
  (T-L1); `PROTOCOL_COMPATIBILITY.md` §7.2 updated (hard links and symlinks no longer "absent").
- **Risks.** The cookie index adds a write per create and remove (cost measured in MB-4, not
  gated); `ACCESS` answers that disagree with what later operations enforce confuse client caches;
  the v1 extension adds a format the Phase 2 binary will refuse (MB-Q3).

### MB-4 — Interop, parity, crash and fuzz evidence

- **Scope.** A Linux NFS client in its own lab container or VM on the lab network (a loopback
  mount on the server host is avoided: kernel client and user-space server under memory pressure
  on one host can deadlock, UNVERIFIED for current kernels). Mount options documented
  (`vers=3,proto=tcp,nolock` plus whatever MB-Q1 requires). Workloads: copy of a generated corpus
  (many small files and a few multi-GiB files), `cp -a`, `tar x`, `rsync`, with checksum manifests.
  NFS-level kill loop: the server is killed during a client copy, restarted, the client resumes;
  every file the client closed or synced before the kill must match its checksum (T-L5). pjdfstest
  through the mount: pass rate recorded, each failure classified as bug, refusal by design, or
  candidate known-diff. Parity: DittoFS v0.37.0 built from source in a separate lab container
  (MB-Q5), cases recorded into `tests/parity/` (created here) and replayed; deviations go to
  `tests/parity/known-diffs.jsonl` only with owner approval. 24 h fuzz of the lane's decoders
  (T-L2). Interop matrix with client kernel and `nfs-utils` versions.
- **Secondary NFSv3 clients (R-1.8-20, best effort, not gate blockers).** In the owner's platform
  order, after Linux: Windows "Client for NFS" (NFSv3 only; Windows 11 Pro offers it as the optional features
  `ServicesForNFS-ClientOnly` and `ClientForNFS-Infrastructure`, checked 2026-12-03;
  `CROSS_PLATFORM_STRATEGY.md` §3 said Server/Enterprise/Education only), then macOS `mount_nfs` (NFSv3). Each runs the copy
  workload with checksum manifests and records client version, mount options and every failure.
  Where they need: a Windows client host (a dedicated NeroFS test VM, or the feature enabled on the
  owner's own PC) and a Mac. Both are owner decisions; until then each row says "not run". Known
  issues to check first: Windows maps AUTH_SYS identities through its own anonymous/UID settings,
  and macOS may use non-reserved source ports (`resvport`/`noresvport`).
- **Acceptance criteria.** The goal of §0 shown end to end with raw logs; evidence report
  `plan/phase-2/reports/mini-beta-evidence.md`; T-L2, T-L3, T-L5 met; pjdfstest and parity results
  recorded; the status label set per §0.
- **Risks.** pjdfstest and Connectathon licenses and their exact upstream are UNVERIFIED
  (`PROTOCOL_COMPATIBILITY.md` §9); DittoFS may not build reproducibly in the lab; NFS-level crash
  checks depend on client caching behaviour (close-to-open), which is why only closed or synced
  files are checked.

## 3. Thresholds for the lane (proposed)

| Id | Threshold | Proposed value | Reason |
|---|---|---|---|
| T-L1 | Fuzz per new or changed decoder at its WP | ≥ 10 min on the lab VM, CI smoke 60 s | Same as WP-1.4 and `PHASE-2-PLAN.md` T-F1 |
| T-L2 | Fuzz before any LAN exposure | 24 h per pre-authentication decoder (`rpc_call`, `nfs3_args`, `mount3_args`, `rpcbind_args` if built, config schema 2) | These parse bytes from the network before any check; same budget as A6 |
| T-L3 | VFS evidence with the MB-3 operations | Property 10 000 × 60 and 10 000 × 400 (each new operation ≥ 5 %); 10 000 simulated crash points with ≥ 1 000 per new record kind in flight; 1 000 SIGKILLs; 1 000 dm-flakey power cuts | Phase 1 evidence shape (A3, A4); 1 000 cuts took 34 min in WP-1.6b |
| T-L4 | Zone classification property | 10 000 random CIDR tables × 100 addresses against a reference classifier | Cheap; classification errors open a listener to the wrong network |
| T-L5 | NFS-level kill loop | ≥ 200 server kills during client copies; zero closed-or-synced files lost or damaged | A first protocol-level check; the VFS-level counts above carry the statistical weight |
| T-L6 | Protocol limits | `rtmax`/`wtmax` 1 MiB; 256 connections per listener; 16 per peer address; 64 in-flight requests per connection; 30 s pre-authentication idle timeout *(tune)* | Bounded memory under hostile clients (TM-MP-02); 1 MiB is a common Linux client maximum (UNVERIFIED per kernel) |

## 4. How the lane avoids rework

1. **NFS talks only to the VFS API.** `nerofs-nfs` may depend only on core, vfs and security; the
   crate-graph check fails the build otherwise. Everything Phase 2 changes below the VFS (schema v2,
   journal v2, object plane, encryption, remote tier, GC, snapshots) does not touch the adapter.
2. **The VFS additions take their final shape now.** The `Principal` argument is the one ACL
   evaluation (WP-2.4c) and `IoContext` (I-22) use later; the 64-bit cookie contract is kept by
   schema v2 (WP-2.1b); link, symlink, ownership, `statfs` and the new error kinds keep their
   signatures; `check_io` (WP-2.3) is called inside the VFS I/O path, not by the adapter.
3. **Tests go through the VFS API**, so the MB-3 property and crash suites rerun unchanged on
   schema v2 and on the object plane: Phase 2 reruns the evidence, it does not rewrite the tests.
4. **The gate is the real one.** MB-1 implements ADR-0008 as designed for step 3.0, behind the
   `Fabric` trait that `NeroNetFabric` implements in Phase 4.
5. **Accepted rework:** beta datasets are not upgraded to Phase 2 formats (MB-Q3, Q2-15); NLM/NSM
   is added later as its own listener and state, with no change to the NFSv3 procedures.

## 5. What the Phase 2 and Phase 3 exits still require after the lane

- **Phase 2:** every criterion E1–E6 of `PHASE-2-PLAN.md`. The lane contributes evidence for E1
  (symlinks, hard links) and E3 (PC-18, PC-19), which is rerun on schema v2 and the object plane.
- **Phase 3:** step 3.0's Prometheus endpoint (MB-Q6); NLM/NSM; NFSv3 parity cases complete or
  approved known-diffs; NFS conformance logs (pynfs for v4.1, Connectathon) and the interop list
  with versions; NFSv3 rerun on the object plane (pjdfstest again); the auth providers and GSS
  (3.2); SMB 3.1.1 (3.3); NFSv4.1 (3.4); cross-protocol tests (3.5); the complete refusal list; the
  network-gate exit tests rerun at the Phase 3 exit commit.

## 6. Lane exit

G3 for the lane; G4 and G5 evidence of §3; an independent review of the whole lane diff by a
reviewer who implemented none of it (Opus); docs synced (`PROTOCOL_COMPATIBILITY.md` §1.2 status
rows, §7 refusals, `THREAT_MODEL.md`; `PROJECT_STATUS.md` and `CHANGELOG.md` by the controller);
**owner approval before an NFS listener is bound to any zone outside the lab network**
(`EXECUTION_PLAN.md` §1 principle 6: outward-facing). A tag such as `mini-beta` is the owner's
choice.

## 7. Decisions for the lane

| Id | Decision | Recommendation | Cost if wrong |
|---|---|---|---|
| MB-Q1 | rpcbind | Minimal rpcbind v2/v3/v4 (`GETPORT`, `GETADDR`, `NULL`) on port 111, same zone binding (a BACKLOG §3 Phase 3 parity item), so a default Linux `mount` works; needs `CAP_NET_BIND_SERVICE` | Without it every client needs `port=`, `mountport=` and `mountproto=tcp` options; with it, one more pre-authentication decoder to fuzz |
| MB-Q2 | Audit of zone classification | Structured `tracing` event now; the hash-chained audit stream later; ADR-0008's "logged in the audit record" counted as met for the lane by written ruling and re-proven when the stream exists | The criterion is proven twice |
| MB-Q3 | Beta data and Phase 2 | No upgrade path: Phase 2 binaries refuse lane datasets; users are told before mounting to keep copies elsewhere (same as Q2-15) | If the data must survive: an offline converter WP in Phase 2 |
| MB-Q4 | Exposure | NFS only in zones the admin marks trusted; owner approval before binding beyond the lab network | Exposure of AUTH_SYS on an untrusted network |
| MB-Q5 | DittoFS parity recording | Build DittoFS v0.37.0 from source at the reference commit in its own lab container | Without it NFSv3 stays Implemented, not Experimental (ADR-0007) |
| MB-Q6 | Prometheus endpoint (rest of step 3.0) | After the lane | None for the goal; metrics only in logs meanwhile |
| MB-Q7 | Handle MAC | HMAC-SHA-256 through aws-lc-rs (the single crypto provider), truncated to 16 bytes; key in a 0600 file in the server's state directory; key id in the handle's version field for the two-key rotation of `ARCHITECTURE.md` §4.3 | A later change makes old handles `STALE`; clients remount |
| MB-Q8 | Readdir cookies | Persistent per-directory 64-bit cookies in a cookie index, journaled with create, link, rename and remove, kept in schema v2 | A server-side cookie table is simpler but returns `NFS3ERR_BAD_COOKIE` after eviction or restart (client behaviour UNVERIFIED) |

## 8. ROADMAP and EXECUTION_PLAN text that must change (for the controller; not edited here)

`docs/ROADMAP.md`:

1. Diagram: a mini-beta box between Phase 1 and Phase 2, with an edge to Phase 3 for the network
   gate and NFSv3.
2. M1 criterion A3: "hard-link counts join in Phase 2" → "join in the mini-beta lane (MB-3)".
3. Phase 2 "Dependencies": add "mini-beta lane exit (R-1.8-15)".
4. Phase 2 scope: hard links, symlinks and owner/mode access checks are delivered by the lane
   (MB-3); their exit evidence is rerun on Phase 2 formats. If the owner accepts Q2-07 and Q2-12:
   dedup and compression are formats only in Phase 2.
5. Phase 3 "Dependencies: Phase 2 exit" → "Phase 2 exit, except the network gate and the NFSv3 core
   (MOUNT and NFSv3 without NLM/NSM), delivered earlier by the mini-beta lane (R-1.8-15)".
6. Phase 3 scope, network gate bullet: delivered by the lane; the Prometheus endpoint stays in 3.0.

`docs/EXECUTION_PLAN.md` §4:

1. Phase 2 table: a row (or subsection) "Mini-beta lane MB-1…MB-4" before 2.1, with its gates; 2.0
   decisions may be taken while the lane runs.
2. Step 2.1: "compression" → "compression format byte only (implementation Phase 5)" if Q2-12 is
   accepted; add keys, envelope, schema v2, journal v2 (B-P2-01 moved here, Q2-23).
3. Step 2.2: drop B-P2-01 if Q2-23 is accepted.
4. Step 2.3 gates: "G3 (+ loom)" → "G3 (+ loom), G4 for the concurrent crash test (B-P2-09)".
5. Step 2.4: remove hard links and symlinks (moved to MB-3); add special files, open-unlinked hold.
6. Step 2.5: add erase domains (ADR-0014, WP-2.5d).
7. Phase 3 table: 3.0 "delivered in the mini-beta lane except the Prometheus endpoint"; 3.1 "NFSv3
   and MOUNT delivered in the lane; NLM/NSM, parity completion and conformance logs remain".

Other documents the controller updates when the lane runs (not ROADMAP/EXECUTION_PLAN):
`PROTOCOL_COMPATIBILITY.md` §1.2 status rows and §7.2; `THREAT_MODEL.md`; `docs/CONFIGURATION.md`
(schema 2); `PROJECT_STATUS.md`. ADR-0007's decision is unaffected; its context sentence ("journal,
metadata, VFS, locks must be proven before protocol complexity") no longer holds for locks, which
the lane does not need (no NLM).
