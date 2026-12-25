# NeroFS

**One filesystem. Every device. Your infrastructure.**

NeroFS is a self-hosted, memory-safe storage server written in Rust, in development. Today it serves
files to Linux clients over **NFSv3**. The goal is to serve **the same data** over **SMB 3.1.1, NFSv3/v4.x, S3, WebDAV and SFTP**, with one identity and permission
model, deny-by-default access over private LAN and the NeroNet fabric, and a documented durability
promise for every acknowledged write.

> **Status: beta, Phase 2 (filesystem core) in progress. Not for the only copy of your data.**
>
> | You can use it today | Experimental: off unless you configure it | In the code and tested, but the server cannot turn it on yet | Not written yet |
> |---|---|---|---|
> | NFSv3 server for Linux clients, network zones that deny by default, crash-tested journal, offline backup and restore, health checks and metrics | SMB through a [bridge](docs/SMB_BRIDGE.md), a [web console](docs/OPERATIONS.md#58-the-web-console), encryption, object mode with copies in S3, garbage collection, case-insensitive names ([guide](docs/USER_GUIDE.md#13-encrypted-datasets-and-s3-copies-experimental)) | Access control lists (ACLs), extended attributes, file locks | NFSv4, a built-in SMB server, an S3 server, WebDAV, SFTP, users and groups, high availability |
>
> There is no release yet, and the on-disk format may still change without a converter
> ([upgrade policy](docs/OPERATIONS.md#8-upgrade)).
>
> **Start here:** [install and operate](docs/OPERATIONS.md) · [user guide](docs/USER_GUIDE.md) ·
> [what is true right now](docs/PROJECT_STATUS.md). The rest of this page describes the design,
> including parts that are still planned.

---

## Contents

1. [Why NeroFS](#1-why-nerofs)
2. [The Nero ecosystem](#2-the-nero-ecosystem)
3. [System context](#3-system-context)
4. [Logical architecture](#4-logical-architecture)
5. [How a request flows](#5-how-a-request-flows)
6. [Storage: one core, two data planes](#6-storage-one-core-two-data-planes)
7. [Durability: what an "OK" means](#7-durability-what-an-ok-means)
8. [Security: every access is a decision](#8-security-every-access-is-a-decision)
9. [One dataset, many protocols](#9-one-dataset-many-protocols)
10. [Code layout (Rust workspace)](#10-code-layout-rust-workspace)
11. [Deployment](#11-deployment)
12. [Roadmap](#12-roadmap)
13. [How this project is built](#13-how-this-project-is-built)
14. [Document map](#14-document-map)

---

## 1. Why NeroFS

Keeping data on your own hardware today means assembling Samba (Windows), an NFS server (Linux),
an S3 store, a sync tool for mobile, ZFS for integrity, a VPN for remote access, and scripts to keep
users and permissions aligned across all of them. Research for this project
([competitor matrix](docs/COMPETITOR_FEATURE_MATRIX.md)) found no single product that is
self-hosted, memory-safe and production-grade across SMB + NFSv4 + S3 + WebDAV + SFTP on one
namespace for small and medium sites.

What NeroFS is designed to do differently:

| Goal | How it will be checked |
|---|---|
| One identity and permission model on every protocol | Cross-protocol permission test matrix |
| Explicit cross-protocol semantics instead of silent degradation | Per-share semantic profiles + refusal tests |
| Integrity first: checksums, journal, scrub — without requiring ZFS | Crash harness (≥ 10 000 crash points) and corruption injection |
| Private by default: no public listener, network membership never grants access | Zone-gate tests, revocation latency tests |
| Memory-safe protocol parsers | Safe Rust + continuous fuzzing |
| Operable from day one: CLI, REST/OpenAPI, declarative config, metrics | M1 / Phase 4 acceptance criteria |

The primary functional reference is **DittoFS v0.37.0** (Go, MIT, commit `2ba702e3`). NeroFS
reimplements its *observable behavior* in Rust with a new architecture; it does not translate the
code line by line ([why](docs/UPSTREAM_CODE_ANALYSIS.md)).

## 2. The Nero ecosystem

NeroFS runs **on its own**; every integration is optional.

```mermaid
flowchart LR
  FS[NeroFS<br/>file storage]:::main
  NN[NeroNet<br/>private VPN fabric]
  NC[NeroCloud<br/>orchestration]
  NOS[NeroOS<br/>declarative OS]
  NDB[NeroDB<br/>DBaaS]
  NB[NeroBrain<br/>infra intelligence]
  NN -- "zone + device identity<br/>revocation events" --> FS
  NC -- "REST/OpenAPI<br/>declarative config" --> FS
  NOS -- "native service unit" --> FS
  FS -- "volumes / backups" --> NDB
  FS -- "metrics, audit stream<br/>(opt-in, privacy-bounded)" --> NB
  classDef main fill:#1f6feb,color:#fff,stroke:#0b3d91
```

The NeroNet adapter is defined as an interface only. No NeroNet API is assumed until its
documentation is available ([NeroNet integration](docs/NERONET_INTEGRATION.md)).

## 3. System context

```mermaid
flowchart LR
  subgraph Clients
    W[Windows / macOS<br/>SMB 3.1.1]
    L[Linux / BSD<br/>NFSv3 / NFSv4.x]
    O[Apps, backup tools<br/>S3 API]
    B[Browsers<br/>WebDAV / HTTPS]
    S[Admins, scripts<br/>SFTP]
    AG[Desktop agent<br/>discovery + automount]
    MO[Mobile apps<br/>HTTPS API]
  end
  subgraph Networks["Allowed networks (deny by default)"]
    LAN[(Private LAN)]
    NNF[(NeroNet)]
  end
  N[[NeroFS server]]
  ID[(Identity<br/>local · LDAP · AD/Kerberos · OIDC)]
  ST[(Storage<br/>local disks · NVMe · S3 · RustFS · Ceph)]
  OPS[(Operations<br/>Prometheus · OpenTelemetry · SIEM)]
  W & L & O & B & S & AG & MO --> LAN & NNF --> N
  N --> ID
  N --> ST
  N --> OPS
```

Public-Internet listeners are **off by default** (ADR-0008). Access from outside the authorized
networks exists only through the optional **Remote Access plugin, which is disabled by default**:
enabling it is an explicit, audited, expiring admin action with a one-command kill switch, and it
allows only encrypted, certificate-authenticated paths (NeroNet/WireGuard, HTTPS with mTLS + MFA,
SMB over QUIC, NFS over TLS) — never raw SMB or NFS on a public port
([remote access plugin](docs/REMOTE_ACCESS_PLUGIN.md), [plugin architecture](docs/PLUGIN_ARCHITECTURE.md)). Each connection is classified into a
network zone (`lan`, `neronet`, `public`, `unknown`) **before any protocol byte is parsed**.

## 4. Logical architecture

```mermaid
flowchart TB
  subgraph Edge["Edge — one adapter per protocol (untrusted input, fuzzed parsers)"]
    NFS[NFS<br/>ONC RPC · NFSv3 · NLM · NFSv4.x]
    SMB[SMB<br/>2/3 · signing · encryption · leases]
    S3[S3<br/>REST · SigV4]
    DAV[WebDAV]
    SFTP[SFTP]
    API[Management API<br/>REST / OpenAPI]
  end
  GATE{{Network gate<br/>zone classification · listener policy}}
  subgraph Security
    AUTHN[Authentication<br/>local · LDAP · Kerberos · NTLM · OIDC · SigV4]
    POL[Policy engine<br/>principal × device × zone × share × op]
    AUD[(Audit log<br/>append-only, hash-chained)]
  end
  subgraph Core["Filesystem core (protocol-neutral)"]
    VFS[VFS<br/>operations · semantic profiles · ACLs]
    STATE[State manager<br/>locks · share modes · leases · delegations]
  end
  subgraph Persistence
    JNL[Journal<br/>one ordered WAL per dataset]
    META[(Metadata engine<br/>inodes · dirents · ACLs · manifests)]
    DP{Data plane}
    NAT[Native File Mode<br/>host filesystem]
    OBJ[Virtual Object Mode<br/>chunks · local tier · remote objects]
  end
  CP[Control plane<br/>catalog · config · jobs · health]

  NFS & SMB & S3 & DAV & SFTP & API --> GATE
  GATE --> AUTHN --> POL
  POL -->|allow| VFS
  POL --> AUD
  AUTHN --> AUD
  CP --> AUD
  VFS --> STATE
  VFS --> JNL
  JNL -->|apply in LSN order| META
  JNL -->|drain| DP
  DP --> NAT
  DP --> OBJ
  API --> CP
  CP --> META
```

Ownership rules (who may write what) are in [ARCHITECTURE §3](docs/ARCHITECTURE.md). The short
version: protocol adapters never touch storage directly, the policy engine is the only place that
decides access, and the journal is the only path to durable change.

## 5. How a request flows

Example: an NFS client writes data and asks for it to be stable (`FILE_SYNC`).

```mermaid
sequenceDiagram
  autonumber
  participant C as NFS client
  participant E as NFS adapter
  participant G as Network gate
  participant P as Policy engine
  participant V as VFS
  participant S as State manager
  participant J as Journal
  participant M as Metadata view
  C->>G: TCP connect
  G-->>E: zone = lan, device = known (else connection refused)
  C->>E: WRITE(handle, offset, data, FILE_SYNC)
  E->>E: verify handle MAC, decode, map credential
  E->>P: decide(principal, device, zone, share, WRITE, inode)
  P-->>E: allow (+ audit record)
  E->>V: write(inode, offset, data, local-durable)
  V->>S: check_io(range, write)
  S-->>V: ok (conflicting SMB leases broken first)
  V->>J: append(data + size/mtime intent)
  J->>J: group commit → fsync
  J-->>V: durable at LSN n
  V->>M: apply(n)
  V-->>E: ok, attributes
  E-->>C: WRITE OK (committed = FILE_SYNC)
  Note over J: later: chunk → checksum → compress → encrypt → upload → truncate journal
```

The same core path serves SMB, S3, WebDAV and SFTP. Only the edge adapter changes.

## 6. Storage: one core, two data planes

```mermaid
flowchart LR
  VFS[VFS + Journal + Metadata<br/>shared by both modes] --> SEL{Dataset mode}
  SEL -->|Native File Mode<br/>one host file per file| HFS[(Host filesystem<br/>ext4 · XFS · Btrfs · ZFS)]
  SEL -->|Virtual Object Mode<br/>not selectable from the server yet| CH[Chunker<br/>FastCDC]
  CH --> SUM[BLAKE3 checksum]
  SUM --> CMP[compress<br/>zstd / lz4]
  CMP --> ENC[encrypt<br/>AEAD per chunk]
  ENC --> LOC[(Local tier<br/>SSD / NVMe)]
  LOC -->|drain| REM[(Remote objects<br/>S3 · RustFS · Ceph RGW · OCI)]
```

| | Native File Mode | Virtual Object Mode |
|---|---|---|
| Data layout | one host file per file, named by an internal number (`ef/cd/000000000000cdef`) | content-defined chunks owned by NeroFS |
| Checksums, scrub | from the host FS (ZFS/Btrfs) | always, every tier |
| Snapshots, versioning | only if the host FS supports them | native, metadata-level |
| Dedup, tiering, immutability | no | yes (per dataset) |
| Out-of-band edits | must not be made; detection is planned | not possible |

**Names, folders and permissions live only in the metadata directory, in both modes.** If it is lost,
the host files of Native File Mode still hold the contents, but not what they were called or where
they were. Always back up the journal, metadata and data together
([how](docs/OPERATIONS.md#6-backup)). Serving a directory tree that already exists, in place, is
planned for Phase 5.

The table shows the design. Today the server's default is Native File Mode; object mode is Experimental
and has checksums, encryption and an S3 copy of file data, but no compression, dedup or snapshots yet, and it
never frees local space by moving data to S3.

Details: [storage engine](docs/STORAGE_ENGINE_DESIGN.md) · [metadata engine](docs/METADATA_ENGINE_DESIGN.md).

## 7. Durability: what an "OK" means

Every reply that acknowledges data declares one class:

| Class | Promise | Typical use |
|---|---|---|
| `volatile` | in server memory only | NFS `UNSTABLE` write, SMB write without write-through |
| `local-durable` | journal record fsynced on local media | NFS `FILE_SYNC`/`COMMIT`, SMB `FLUSH`, every namespace change (default) |
| `replicated-durable` | also on a second device or node | opt-in per share (Phase 6) |
| `remote-durable` | also stored in the remote object tier | opt-in per share (`commit_ack = remote`) |

Invariants enforced by tests: a failed fsync is never forgotten; uncertain data is never served
as zeros; file size is never ahead of durable data; corrupted bytes are never returned.

## 8. Security: every access is a decision

```mermaid
flowchart LR
  CONN[Connection] --> Z{Zone allowed<br/>for this listener?}
  Z -- no --> X1[refuse + audit]
  Z -- yes --> A[Authenticate<br/>→ Principal]
  A -- fail --> X2[refuse + audit]
  A --> D[Device context<br/>cert / NeroNet id]
  D --> PE{Policy engine<br/>principal · device · zone · share · op · ACL}
  PE -- deny --> X3[protocol error + audit + reason for admins]
  PE -- allow --> OP[Execute operation]
  OP --> AU[(Audit)]
```

- **Deny by default**, authentication and authorization are separate steps.
- **Transport:** SMB 3.1.1 with pre-auth integrity, signing and encryption (3.0.x and 2.1 only by explicit per-share opt-in), NFS with
  Kerberos or NFS-over-TLS outside trusted zones, TLS 1.3 for HTTP.
- **At rest:** per-dataset encryption of journal, metadata and every data tier (Experimental, object mode
  only; a native dataset is not encrypted); crypto-erase on delete (Planned).
- **NFS file handles are signed** (keyed MAC), so they cannot be guessed or forged.
- **Ransomware:** time-locked immutable snapshots, then detection signals (Phase 6).
- **Supply chain:** `cargo deny`, SBOM, signed releases.

Details: [security architecture](docs/SECURITY_ARCHITECTURE.md) · [threat model](docs/THREAT_MODEL.md) · [policy](SECURITY.md).

## 9. One dataset, many protocols

SMB, NFS and S3 do not share the same semantics (case, locks, rename, ACLs). Each share picks a
**semantic profile**, and NeroFS refuses an operation rather than silently corrupting meaning:

| Profile | Names | ACL authority | Write via |
|---|---|---|---|
| `posix` | case-sensitive | POSIX mode + NFSv4 ACL | NFS, SFTP, WebDAV |
| `windows` | case-insensitive, case-preserving | NFSv4 / Windows ACL | SMB, WebDAV |
| `object` | flat keys | bucket / object policy | S3 |
| `mixed` | case-insensitive; refuses names colliding by case | NFSv4 ACL | all, with documented limits |

One state manager per dataset holds every lock, lease and delegation, and **every** protocol checks
it before I/O. Full guarantees and refusals: [protocol compatibility](docs/PROTOCOL_COMPATIBILITY.md).

## 10. Code layout (Rust workspace)

The spec proposes 19 crates. NeroFS started with 9 (10 today, with `nerofs-advisor`) and splits a crate only when its boundary is
proven (each split needs an ADR).

```mermaid
flowchart BT
  core[nerofs-core<br/>ids · errors · config · durability · telemetry]
  journal[nerofs-journal<br/>WAL · group commit · recovery]
  meta[nerofs-metadata<br/>engine trait · schema · conformance]
  storage[nerofs-storage<br/>data planes · chunks · cache · remotes]
  vfs[nerofs-vfs<br/>operations · profiles · ACLs · state manager]
  sec[nerofs-security<br/>authn · policy · audit · network gate]
  nfs[nerofs-nfs<br/>RPC · NFSv3 · NLM · NFSv4.x]
  advisor[nerofs-advisor<br/>rules · findings]
  api[nerofs-api<br/>REST · OpenAPI · control plane]
  server[nerofs-server<br/>composition root]
  journal --> core
  meta --> core
  meta --> journal
  storage --> core
  storage --> journal
  vfs --> meta
  vfs --> storage
  sec --> core
  advisor --> core
  nfs --> vfs
  nfs --> sec
  api --> vfs
  api --> sec
  server --> nfs
  server --> api
```

The arrows are the dependencies that `scripts/check-crate-graph.sh` allows. Not every one is in use: `nerofs-nfs` does
not depend on `nerofs-security` today, because the server runs the network gate before it hands over a connection.

Later crates: `nerofs-smb` (Phase 3), `nerofs-s3`, `nerofs-webdav`, `nerofs-sftp` (Phase 5),
`nerofs-replication` (Phase 6), plus apps (`cli`, desktop `agent`, `web`, iOS in Swift, Android in Kotlin).

Main technology choices (provisional until benchmarked): **tokio** for networking, a pluggable I/O
backend (thread pool by default, io_uring optional), **aws-lc-rs + rustls** for crypto, metadata
engine **redb 5** (Phase 1 spike, ADR-0004 amendment, owner review pending). Reasons and rejected options:
[technology evaluation](docs/RUST_TECHNOLOGY_EVALUATION.md).

## 11. Deployment

Today: a Debian package or a plain binary, run by systemd as an unprivileged user
([install and operate](docs/OPERATIONS.md)). The picture below is the design target.

```mermaid
flowchart TB
  subgraph PVE["Proxmox host (unchanged)"]
    subgraph VM["Isolated Linux VM — first lab target"]
      SVC[nerofs-server<br/>systemd, non-root, sandboxed]
    end
    D1[(vdisk: journal<br/>fast SSD/NVMe)]
    D2[(vdisk: metadata + catalog)]
    D3[(vdisk: data / local tier)]
  end
  SVC --- D1
  SVC --- D2
  SVC --- D3
  SVC -. optional .-> S3[(S3-compatible store)]
  CL[LAN / NeroNet clients] --> SVC
```

Planned targets: standalone binary · systemd · Docker/Podman (rootless) · Compose · Kubernetes ·
Proxmox VM · bare metal · future NeroOS service, on AMD64 and ARM64. Kubernetes is never required
for small installs. Details: [deployment architecture](docs/DEPLOYMENT_ARCHITECTURE.md).

## 12. Roadmap

```mermaid
flowchart LR
  P0[0 · Research and<br/>architecture] --> P1[1 · Foundation<br/>M1: durable local core]
  P1 --> P2[2 · Filesystem core<br/>+ NFSv3 beta]:::now
  P2 --> P3[3 · Protocols<br/>NFSv4.1 → SMB 3.1.1 → NLM/NSM]
  P3 --> P4[4 · NeroNet +<br/>management]
  P3 --> P5[5 · DittoFS parity<br/>S3 · WebDAV · SFTP]
  P4 --> P6[6 · Enterprise<br/>HA · snapshots+ · tenancy]
  P5 --> P6
  P6 --> P7[7 · Production<br/>readiness]
  classDef now fill:#2da44e,color:#fff
```

Phases 0 and 1 are done (Phase 1 was signed off on 2026-12-11), and the NFSv3 beta is merged. Phase 2
is in progress; its plan and evidence are in [`plan/phase-2/`](plan/phase-2/LEDGER.md).
Measurable acceptance criteria: [roadmap](docs/ROADMAP.md) · work items: [backlog](docs/BACKLOG.md).

## 13. How this project is built

- **Research first, then decide.** Every major choice is an ADR in [`docs/adr/`](docs/adr/).
- **Evidence over claims.** Anything not verified is marked `UNVERIFIED`; no benchmark number
  appears without a reproducible result file.
- **Behavioral parity, not translation.** DittoFS behavior is recorded at the edges and replayed
  against NeroFS (record → diff → gate).
- **Exact status labels:** Planned · Researching · Experimental · Implemented · Tested ·
  Production-ready. Nothing is production-ready before Phase 7.
- **Licenses:** NeroFS is AGPL-3.0-only; copied code comes from compatible licenses with notices
  kept, preferably permissive ones ([license compliance](docs/LICENSE_COMPLIANCE.md)).
- Rules for every contributor and AI agent: [`AGENTS.md`](AGENTS.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md).

## 14. Document map

| Topic | Document |
|---|---|
| Owner requirements | [MASTER_SPECIFICATION](docs/MASTER_SPECIFICATION.md) |
| Vision and challenges to the spec | [PRODUCT_VISION](docs/PRODUCT_VISION.md) |
| Architecture (full) | [ARCHITECTURE](docs/ARCHITECTURE.md) |
| Storage · metadata | [STORAGE_ENGINE_DESIGN](docs/STORAGE_ENGINE_DESIGN.md) · [METADATA_ENGINE_DESIGN](docs/METADATA_ENGINE_DESIGN.md) |
| Protocols | [PROTOCOL_COMPATIBILITY](docs/PROTOCOL_COMPATIBILITY.md) |
| Security · threats | [SECURITY_ARCHITECTURE](docs/SECURITY_ARCHITECTURE.md) · [THREAT_MODEL](docs/THREAT_MODEL.md) |
| Networking · clients | [NERONET_INTEGRATION](docs/NERONET_INTEGRATION.md) · [CROSS_PLATFORM_STRATEGY](docs/CROSS_PLATFORM_STRATEGY.md) |
| Management · deployment | [MANAGEMENT_PLANE](docs/MANAGEMENT_PLANE.md) · [DEPLOYMENT_ARCHITECTURE](docs/DEPLOYMENT_ARCHITECTURE.md) |
| Plugins · remote access | [PLUGIN_ARCHITECTURE](docs/PLUGIN_ARCHITECTURE.md) · [REMOTE_ACCESS_PLUGIN](docs/REMOTE_ACCESS_PLUGIN.md) |
| Research | [COMPETITOR_FEATURE_MATRIX](docs/COMPETITOR_FEATURE_MATRIX.md) · [DITTOFS_FEATURE_INVENTORY](docs/DITTOFS_FEATURE_INVENTORY.md) · [UPSTREAM_CODE_ANALYSIS](docs/UPSTREAM_CODE_ANALYSIS.md) · [RUST_TECHNOLOGY_EVALUATION](docs/RUST_TECHNOLOGY_EVALUATION.md) · [`research/`](research/) |
| Testing · benchmarks | [TESTING_STRATEGY](docs/TESTING_STRATEGY.md) · [BENCHMARK_STRATEGY](docs/BENCHMARK_STRATEGY.md) |
| Install, back up, upgrade · use · configure | [OPERATIONS](docs/OPERATIONS.md) · [USER_GUIDE](docs/USER_GUIDE.md) · [CONFIGURATION](docs/CONFIGURATION.md) |
| Plan · status | [ROADMAP](docs/ROADMAP.md) · [EXECUTION_PLAN](docs/EXECUTION_PLAN.md) (phases, review and integrity gates) · [Phase 1 ledger](plan/phase-1/LEDGER.md) · [BACKLOG](docs/BACKLOG.md) · [PROJECT_STATUS](docs/PROJECT_STATUS.md) · [CHANGELOG](CHANGELOG.md) |
| Licensing | [LICENSE_COMPLIANCE](docs/LICENSE_COMPLIANCE.md) · [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES.md) |
| Glossary · rules | [GLOSSARY](docs/GLOSSARY.md) · [RULES](docs/RULES.md) |

## License

NeroFS is free software licensed under the **GNU Affero General Public License v3.0 only**
([`LICENSE`](LICENSE)). If you modify NeroFS and distribute it, or let others use your modified
version over a network, you must share your changes under the same license. Client apps, client
SDKs and plugin interface files (WIT, protobuf) are **Apache-2.0**, so apps can ship in app stores
and anyone can write plugins. The **NeroFS Plugin Exception** ([`LICENSE-EXCEPTION.md`](LICENSE-EXCEPTION.md))
lets WebAssembly and out-of-process plugins that use only the published plugin interface choose
any license, while NeroFS itself stays AGPL. Contributions use the DCO sign-off ([`CONTRIBUTING.md`](CONTRIBUTING.md)).
Details and what may enter the codebase: [license compliance](docs/LICENSE_COMPLIANCE.md).

Copyright (C) 2026 Mohamed-DN and NeroFS contributors.

<!-- BEGIN MOHAMED-DN PROJECT CONTEXT -->
## Project context

NeroFS is the storage project in my NERO vision. It has a working NFSv3 beta; the project status ledger defines current scope.

Related work: [NeroNet](https://github.com/Mohamed-DN/neronet-proxy) (networking under development; adapter integration planned) · [NeroOS](https://github.com/Mohamed-DN/NeroOS) (long-term vision only).

[About Mohamed and the full project map](https://github.com/Mohamed-DN)
<!-- END MOHAMED-DN PROJECT CONTEXT -->
