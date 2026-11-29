# NeroFS — Product Vision

> Status: **Draft for owner review** (Phase 0, 2026-11-29).
> Inputs: `MASTER_SPECIFICATION.md`, `COMPETITOR_FEATURE_MATRIX.md`. The vision PDF was not provided.

## One line

**One filesystem. Every device. Your infrastructure.** A self-hosted, memory-safe storage server
that serves the same data over SMB, NFS, S3, WebDAV and SFTP, with identity-aware, deny-by-default
access over LAN and NeroNet.

## Problem

Organisations that want to keep data on their own hardware today assemble several products:
Samba for Windows, kernel NFS or Ganesha for Linux, MinIO/RustFS/SeaweedFS for S3, Nextcloud for
browser and mobile, ZFS for integrity, a VPN for remote access, and scripts to keep users,
permissions and audit consistent across them. Each piece has its own identity model, its own
permission model and its own failure modes. The competitor research found no single product that
is mature, self-hosted, memory-safe and covers SMB 3.1.1 + NFSv4.x + S3 + WebDAV + SFTP
over one namespace on a single node or small cluster (`COMPETITOR_FEATURE_MATRIX.md` §7, gap 1).

## Who it is for

| Actor | Wants | Today they use |
|---|---|---|
| Small/medium IT team | One server for Windows, Linux and Mac users with AD/LDAP | Samba + NFS + scripts, or TrueNAS |
| Platform / DevOps team | S3 + file access to the same data, IaC, Kubernetes | MinIO/RustFS + separate NAS |
| Security officer | Audit, deny-by-default, no public exposure, ransomware recovery | Bolt-on tools per protocol |
| Remote / mobile user | Open files from laptop or phone without syncing everything | Nextcloud, VPN + SMB |
| Nero ecosystem | A storage service NeroNet, NeroCloud and NeroOS can drive by API | n/a |

## Ecosystem integration points (planned; NeroFS runs without them)

NeroFS must run without any other Nero product. These are the planned integration points; no
NeroCloud, NeroDB or NeroBrain documentation was provided, so each is a proposal (`UNVERIFIED` against those products).

- **NeroCloud:** planned integration through the REST/OpenAPI management API and an event stream (`MANAGEMENT_PLANE.md`). NeroFS runs without NeroCloud.
- **NeroDB:** planned integration through the S3 API (as a storage backend or data location) and Prometheus/OpenTelemetry metrics. NeroFS runs without NeroDB.
- **NeroBrain:** planned integration through change events from the journal feed (BACKLOG I-18) and an ACL-faithful read API, opt-in per share (BACKLOG B-OWN-17). NeroFS runs without NeroBrain.
- NeroNet and NeroOS: see `NERONET_INTEGRATION.md` and `DEPLOYMENT_ARCHITECTURE.md`.

## Planned differentiators (measurable, not slogans; none implemented)

1. **One identity and permission model across every protocol.** A user, group or device policy
   will be defined once and enforced identically on SMB, NFS, S3, WebDAV and SFTP, and every decision will be
   in one audit stream. Acceptance: the cross-protocol permission test matrix passes
   (`TESTING_STRATEGY.md`).
2. **Explicit cross-protocol semantics.** Instead of pretending SMB, NFS and S3 are equivalent,
   every share will declare a semantic profile and NeroFS will document exactly what is guaranteed between
   protocols (`PROTOCOL_COMPATIBILITY.md`).
3. **Integrity first.** End-to-end checksums, a journal with documented durability per reply,
   scrub and repair will be provided, without requiring ZFS underneath.
4. **Private by default.** There will be no listener on a public interface unless an administrator enables it;
   network membership will never grant access on its own; device identity will be part of every decision.
5. **Memory-safe core.** Protocol parsers and the storage engine will be Rust; `unsafe` will be isolated,
   documented and fuzzed.
6. **Operable from day one.** CLI, REST/OpenAPI, declarative config and Prometheus metrics will be in
   the base product, not an enterprise add-on.

## Engineering challenges to the specification

The spec asks us to challenge it. These are the points where we recommended a different framing.
**Owner review 2026-11-29:** C1 and C3–C7 accepted; C2 revised by the owner (see the C2 row).

| # | Spec statement | Problem | Recommendation |
|---|---|---|---|
| C1 | All protocols on the same dataset with consistent behavior | Not achievable in full: S3 has no atomic directory rename, no byte-range locks and a flat key space; SMB is case-insensitive with share modes and leases; NFSv3 is stateless. A dataset cannot carry every protocol's full semantics at once. | Per-share **semantic profile** (`posix`, `windows`, `object`, `mixed`) that fixes case handling, ACL authority and which protocols may write. Document a guarantee table; refuse operations instead of silently degrading. |
| C2 | Remote storage becomes inaccessible when the client leaves authorized networks | Only partially enforceable. OS page caches, Windows offline files, Apple File Provider and Android SAF keep materialized copies the server cannot erase; a compromised client can copy anything it could read. | **Owner decision (2026-11-29):** by default storage is reachable only from authorized networks, and leaving them means **no new access** (server-side session revocation within a bounded time; agent unmounts/evicts where the OS allows; encrypted, policy-bounded mobile cache; residual risk per OS in `CROSS_PLATFORM_STRATEGY.md`). Access from outside is possible **only through the Remote Access plugin, disabled by default**, because enabling it puts the network at risk; enabling it is explicit, audited and reversible (`REMOTE_ACCESS_PLUGIN.md`, ADR-0011). |
| C3 | Enterprise catalogue (erasure coding, HA, federation, geo-replication) | Building Ceph-class distribution and a multiprotocol server at the same time is the most common way such projects fail. DittoFS itself is still single-node. | Single-node excellence first; HA metadata later (replicated log); delegate erasure coding and multi-site replication to object backends (RustFS, Ceph, S3) until there is a measured need to own them. |
| C4 | Native File Mode and Virtual Object Mode | Native mode allows out-of-band edits by other processes, so NeroFS cannot promise snapshots, dedup, checksums or cross-protocol locks unless the underlying filesystem provides them. | One VFS, metadata and policy core with two data planes; features are **capabilities negotiated per backend** and shown to the admin. Native mode is labelled "compatibility mode" with weaker, documented guarantees. |
| C5 | Rust everywhere | Correct, but Kerberos/GSSAPI and AD join have no mature pure-Rust implementation; reimplementing them is high-risk crypto work. | Use the system MIT/Heimdal GSSAPI through a narrow FFI boundary that must run out-of-process (`ARCHITECTURE.md` §4.8) until a Rust option is proven. Same rule for any crypto: established libraries only. |
| C6 | Feature parity with every DittoFS release, including removed features | Some removals were deliberate fixes (silent ACE drop, admin-as-root over SMB, anonymous fallback on bad NFS credentials). Restoring them would reintroduce vulnerabilities. | Parity target = **current behavior plus removed capabilities that were dropped for scope, not safety** (for example SQL metadata backends, metadata backup). Each one gets a ruling in `DITTOFS_FEATURE_INVENTORY.md`. |
| C7 | Benchmark against DittoFS, Samba, KSMBD, Chimera, rocketsmbd early | Benchmarks before a durable core exist measure the wrong thing and invite durability shortcuts. | Benchmark harness in Phase 1, comparative runs from Phase 3, always with identical durability settings (`BENCHMARK_STRATEGY.md`). |

## Non-goals (for now)

- A general-purpose distributed object store competing with Ceph at petabyte scale.
- A sync-and-share collaboration suite (Nextcloud-style document editing, calendars).
- A kernel module. NeroFS runs in userspace; kernel help is limited to standard interfaces
  (io_uring, fanotify, RDMA verbs) behind fallbacks.
- Public-Internet file serving as a default deployment.

## License and commercial model

**Decided by the owner on 2026-11-29: NeroFS is free software under `AGPL-3.0-only`** (ADR-0009).
Anyone who modifies NeroFS and distributes it, or offers it to others over a network, must share
those changes under the same license — the owner's goal is that improvements flow back.
Commercial options that remain open to the owner, as copyright holder: support and services and
hosted offerings. External contributions come in under the DCO (decision D13), so code that
contains them stays AGPL-3.0-only. Client apps, SDKs and plugin interfaces are Apache-2.0
(decisions D14, D18). Details: `LICENSE_COMPLIANCE.md`.
