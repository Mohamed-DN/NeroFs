# NeroFS — Master Project Specification

> Status: **authoritative input** from the project owner, received 2026-11-29.
> This file is a faithful, condensed restatement of the owner's requirements (same sections,
> same obligations; wording shortened). Where wording matters, the owner's original text wins. Engineering responses, challenges
> and decisions live in `ARCHITECTURE.md`, `adr/` and `PROJECT_STATUS.md`, never here.
> Changes to this file require the owner's approval.
>
> Missing input: the spec refers to an attached `NeroFS_Architecture_and_Vision.pdf`.
> It was **not provided** in the Phase 0 session. See `PROJECT_STATUS.md` → Missing information.

## 1. Role

The engineering team acts as senior specialists in Rust systems programming, Linux kernel and
userspace, distributed filesystems, enterprise storage, SMB/NFS/S3/WebDAV/SFTP, high-performance
networking, cybersecurity and Zero Trust, LDAP/AD/Kerberos, cloud-native infrastructure,
distributed systems and HA, and commercial product development.

NeroFS is a long-term commercial product, not a demo or prototype.

## 2. Vision

NeroFS is a universal, high-performance, cross-platform, self-hosted and cloud-native file storage
service with a modular, secure, predominantly Rust-native architecture, positioned as a modern
alternative to traditional NAS, network filesystems and private cloud storage.

Ecosystem (NeroFS must run without any of them, and integrate natively with them):

| Product | Role | State at spec time |
|---|---|---|
| NeroNet | Private distributed VPN / networking fabric | Under development |
| NeroFS | Universal file storage | This project |
| NeroCloud | Private cloud orchestration | Future |
| NeroOS | Declarative distributed Linux OS | Future |
| NeroDB | Database as a Service | Future |
| NeroBrain | Infrastructure intelligence and AI | Future |

Philosophy: **One filesystem. Every device. Your infrastructure.**

## 3. Research before implementation

Investigate source code, docs, architecture, releases, tests, dependencies, security advisories and
licenses of: DittoFS (primary), Chimera NAS, RustFS, rocketsmbd, Samba, nfsserve, Ceph, SeaweedFS,
JuiceFS, TrueNAS, OpenMediaVault, Nextcloud, Tailscale Taildrive, Linux KSMBD, OpenZFS, relevant
AWS and OCI storage services, and others as needed. Verify URLs, versions, licenses, maintenance
and functionality. A README or roadmap is not proof of implementation. Classify every feature as
production-ready, experimental, planned, abandoned or unsupported.

## 4. DittoFS feature parity

DittoFS is the primary functional reference. Investigate the development branch, stable and
historical releases. Preserve and improve every relevant capability, including valuable features
removed in newer releases. Build a complete feature inventory (protocols, VFS, metadata, data
backends, caching, authn, authz, shares, CLI, management APIs, admin UI, deployment, Kubernetes,
observability, security, testing), each with status, source location, version, license and NeroFS
strategy. Do not select a base release before this analysis. Evaluate direct port, incremental
replacement, clean reimplementation, or reuse of Rust components.

## 5. Language and engineering

- Rust is the primary language for core, protocol adapters, storage engine, security engine and
  management services where technically appropriate.
- No mechanical line-by-line translation from Go, C or C++. Preserve externally observable
  behavior; improve the internal architecture.
- C, C++, Zig or native libraries only with a measurable advantage or an interoperability need.
- Never assume Rust is faster. Evaluate Tokio, Monoio, Glommio, Compio, io_uring, thread-per-core,
  NUMA-aware allocation, zero-copy I/O, SIMD, hardware crypto, RDMA, SMB Multichannel, SMB Direct,
  PGO and LTO, selecting on reproducible benchmarks, maintainability, platform support and security.
- Prefer safe Rust. Every `unsafe` is justified, isolated, documented and tested.

## 6. Cross-platform clients

Linux, Windows, macOS, iOS/iPadOS, Android. Access remote files without downloading or syncing the
whole filesystem. Desktop: native OS mounts. Mobile: native file-manager integrations. Evaluate
Windows SMB mapping, Linux CIFS/NFS, macOS Finder, Apple File Provider, Android DocumentsProvider/SAF.
Swift and Kotlin where required. Document OS restrictions on automount, background execution,
caching and disconnection.

## 7. Networking and NeroNet

Modes: private LAN, NeroNet VPN, both. Public Internet exposure disabled by default. Authorized
LAN/NeroNet users discover and access permitted shares; when the client leaves all authorized
networks, remote storage becomes inaccessible (unmount/hide where supported). Design: discovery,
automount and reconnection, private DNS, device authentication, network-based policies,
device-based authorization, LAN preference, direct VPN, authorized relays, session revocation,
safe handling of interrupted writes. Network membership never grants unrestricted access. NeroNet
integration goes through a documented adapter interface; do not invent NeroNet APIs; request its
repository or interface documentation when needed.

## 8. Unified multiprotocol filesystem

Targets: SMB 2.x, 3.x, 3.1.1; NFSv3, v4, v4.1, v4.2; WebDAV; S3-compatible API; SFTP; HTTPS
management API. All protocols run through one filesystem abstraction that explicitly addresses
file handles, traversal, atomic rename, concurrency, byte-range locks, SMB leases/oplocks, NFS
locking and state, durable handles, case sensitivity, Unicode names, xattrs, ACL translation, hard
and symbolic links, sparse files, crash recovery, transaction durability and cache consistency.
SMB, NFS and S3 semantics are not equivalent: define explicit cross-protocol guarantees and
restrictions. Prevent unauthorized access, silent corruption and inconsistent behavior.

## 9. Storage architecture

Modular backends. Local: Linux filesystems, ext4, XFS, Btrfs, ZFS on HDD/SSD/NVMe. Remote:
S3-compatible, RustFS, CephFS, Ceph object, AWS S3, OCI Object Storage, others. Metadata: evaluate
embedded transactional Rust DBs, redb, SQLite, PostgreSQL, distributed transactional stores.
Clear interfaces between data, metadata, locking, journaling, caching and drivers.
Two models: **Native File Mode** (files stay ordinary files on an existing filesystem) and
**Virtual Object Mode** (chunks/objects with independent metadata, caching and advanced features).
Decide whether they share one core.

## 10. Enterprise storage features (long-term catalogue)

Pools; shares/exports; multi-tenancy; quotas; snapshots; versioning; recycle bin; compression;
dedup; checksums and integrity verification; encryption at rest and in transit; tiering; SSD/NVMe
caching; read-ahead and write batching; thin provisioning; incremental and immutable backups;
point-in-time recovery; replication; erasure coding; HA; DR; backend migration; federation;
unified namespaces; ransomware detection and protection; data residency; complete auditing;
lifecycle management. Delegate to a backend when it already does it reliably; document what is
native and what is delegated.

## 11. Identity and security

Local users/groups, LDAP, OpenLDAP, FreeIPA, AD, Kerberos, OIDC, SAML where appropriate, RBAC,
ACLs, user/group quotas, access-based enumeration, tenant isolation, device policies, service
identities, secret and certificate management, audit logging. AuthN and AuthZ are separate.
Correct SID/UID/GID mapping. No custom crypto primitives. Deny by default.
Threat model: unauthorized access, credential theft, privilege escalation, path traversal, symlink
attacks, cross-tenant leakage, malicious protocol requests, ransomware, cache exposure, metadata
corruption, replay, network partitions, compromised clients, supply chain. Include security
testing, fuzzing, dependency auditing and a vulnerability disclosure process.

## 12. Deployment

Standalone Linux binary, systemd service, Docker, Podman, Compose, Kubernetes, Proxmox VM,
bare metal, future NeroOS service. AMD64 and ARM64. Minimal dependencies for standalone.
Persistent data, config, metadata and journal locations. Non-root, minimal container privileges,
no privileged containers unless documented. Health checks, graceful shutdown, backup, upgrades.
Secure operation without io_uring or other advanced kernel features. Kubernetes not required for
small installs. Initial test environment: Proxmox, physical Lenovo servers, local storage, NeroNet.
Prefer an isolated Linux VM over modifying the Proxmox hypervisor.

## 13. Management

Web dashboard, CLI, REST API, OpenAPI, declarative YAML/TOML, IaC integration, future NeroCloud,
CSI and Operator. Manage users/groups, shares, permissions, network policies, backends, quotas,
sessions, replication, snapshots, backups, metrics, audit, health, upgrades. CLI fit for CI/CD.
Admin operations authenticated, audited and idempotent where appropriate.

## 14. Proposed workspace

A proposal, not mandatory: `crates/` (core, vfs, metadata, storage, journal, locking, cache, smb,
nfs, s3, webdav, sftp, auth, policy, neronet, replication, audit, observability, api), `apps/`
(server, agent, cli, web, ios, android), `tests/`, `benchmarks/`, `fuzz/`, `deployments/`,
`packaging/`, `scripts/`, `docs/`. Avoid premature fragmentation; document dependency boundaries
and ownership of shared state.

## 15. Performance engineering

Baselines against DittoFS, Samba, KSMBD, Chimera, rocketsmbd and distributed systems. Measure
sequential throughput, random IOPS, small files, metadata ops, concurrency, latency p50/p95/p99/
p99.9, CPU, memory, CPU per GB, encryption overhead, network latency, VPN and relay overhead, cache
effectiveness, HDD/SSD/NVMe, recovery after unexpected termination; 1/2.5/10/25+ GbE where
possible. Identical hardware, durability, encryption and workloads. No performance claim without
reproducible evidence.

## 16. Integrity and testing

Integrity before performance and features. Unit, integration, property-based, protocol
conformance, cross-platform interop, fuzz, concurrency, fault injection, crash recovery,
partition, disk failure, corruption detection, permission isolation, upgrade/rollback,
backup/restore validation. Investigate Microsoft SMB test suites and NFS conformance suites.
Every successful write has documented durability semantics. Never weaken consistency for
benchmarks. Never test with valuable production data.

## 17. Commercialization and licensing

Full license compatibility assessment before reuse or porting. Maintain SPDX identifiers,
third-party notices, original copyright notices, dependency license inventory, SBOM, attribution.
Distinguish direct reuse, modified upstream code, independent implementation, external
integration and architectural inspiration. No GPL/AGPL code in proprietary components without
understanding obligations. A Rust rewrite does not remove license obligations. Evaluate
open-source, open-core and commercial models; **no irreversible licensing decision without the
owner's approval.**

## 18. Workflow

Before major components: research, compare alternatives, identify security/consistency risks,
write an ADR, define interfaces and acceptance criteria, implement the smallest testable piece,
add tests, benchmark when relevant, update docs, review. Git with small commits. CI with fmt,
clippy, tests, dependency audit, reproducible builds. Statuses: Planned, Researching,
Experimental, Implemented, Tested, Production-ready. Never call incomplete work production-ready.
No fake implementations or mocks in production paths. Do not modify NeroNet repositories or
production infrastructure without explicit authorization.

## 19. Documentation set

`docs/`: MASTER_SPECIFICATION, PRODUCT_VISION, COMPETITOR_FEATURE_MATRIX, DITTOFS_FEATURE_INVENTORY,
UPSTREAM_CODE_ANALYSIS, ARCHITECTURE, RUST_TECHNOLOGY_EVALUATION, PROTOCOL_COMPATIBILITY,
STORAGE_ENGINE_DESIGN, METADATA_ENGINE_DESIGN, SECURITY_ARCHITECTURE, THREAT_MODEL,
NERONET_INTEGRATION, CROSS_PLATFORM_STRATEGY, DEPLOYMENT_ARCHITECTURE, TESTING_STRATEGY,
BENCHMARK_STRATEGY, LICENSE_COMPLIANCE, ROADMAP, BACKLOG, PROJECT_STATUS, `adr/`.
Root: README, AGENTS, CONTRIBUTING, SECURITY, CHANGELOG, LICENSE (after approval).
Mermaid diagrams for architecture, interactions, data flows and deployments. Docs stay in sync
with code.

## 20. Roadmap phases

0 Research and architecture · 1 Foundation · 2 Filesystem core · 3 Protocol support ·
4 NeroNet and management · 5 DittoFS feature parity · 6 Enterprise extensions ·
7 Production readiness. Never the whole product in one session. Every phase has measurable
acceptance criteria and documented dependencies.

## 21. First assignment (Phase 0)

Read the PDF; inspect the workspace; investigate DittoFS and competitors; verify code, features
and licenses; produce the competitor matrix; pick the upstream reference release/commit; evaluate
reusable Rust implementations; compare strategies; propose an architecture with diagrams; list
risks, missing information and open decisions; create the initial docs; define the first
milestone and its acceptance criteria. Explain technology choices. Challenge the owner's
assumptions. Flag impossible, unsafe or commercially unreasonable requirements with alternatives.
Never fabricate benchmarks, repository contents, guarantees or completed work.
