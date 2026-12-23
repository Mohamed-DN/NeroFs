# NeroFS — Deployment Architecture

> **To install NeroFS today, read [`OPERATIONS.md`](OPERATIONS.md).** This document is the design,
> most of it not built yet; where the two differ, `OPERATIONS.md` describes what exists.
>
> Status: **Proposed** (Phase 0, 2026-11-29). Targets marked Implemented in §1 are verified; the others
> are Planned. Example unit and Compose files are marked "illustrative, untested".
> Binding inputs: `ARCHITECTURE.md` §3 (trust boundaries), §4.2 (durability classes), §4.6 (runtime and
> I/O model), §4.1 (native vs virtual object mode), §7 (deployment views); `MASTER_SPECIFICATION.md` §12.
> Related: `PROTOCOL_COMPATIBILITY.md` (protocol ports and semantics), `THREAT_MODEL.md` (exposure),
> `CROSS_PLATFORM_STRATEGY.md` (client side), `TESTING_STRATEGY.md`, `BENCHMARK_STRATEGY.md`.
> Upstream evidence: `UPSTREAM_CODE_ANALYSIS.md` §4 (DittoFS durability), §9.5 (single node, no HA),
> §7 (remote objects are not self-describing).

## 0. Scope and rules applied

- Deployment shapes only. Protocol semantics, threat analysis and storage internals are referenced, not repeated.
- Rules from `ARCHITECTURE.md` that constrain deployment:
  1. Public Internet listeners are **off by default** (§2). Every listener binds to a zone-scoped address.
  2. NeroFS is a **single writer per dataset** in v1 (§4.2, UPSTREAM §9.5). No deployment shape runs two active writers on one dataset. HA is Phase 6.
  3. The journal, metadata and data are **separate durability domains** and must be placed on separate storage (§3, §4.2). A single shared disk is allowed only for the smallest lab, and then flagged as reduced.
  4. io_uring is optional. The blocking pool is the default I/O backend until a follow-up ADR (after the Phase 1 benchmark) changes it (§4.6, ADR-0003, spec §12).
- Kubernetes is never required. The standalone binary is the reference deployment (spec §12).

## 1. Deployment targets

| Target | Status | Intended use | Minimum shape | Notes |
|---|---|---|---|---|
| Standalone binary (`nerofs-server`) | Planned | Reference path; all other targets wrap it | Static binary, config file, 4 state directories | Minimal runtime dependencies (spec §12) |
| systemd service | Implemented (`packaging/`, `OPERATIONS.md`) | Debian/Ubuntu/RHEL-family servers, Proxmox lab VM | Unit file + dedicated user | Primary lab target (section 4) |
| Docker (rootless) | Planned | Single host, CI and test | One container, 4 volumes | No privileged mode (section 5) |
| Podman (rootless) | Planned | Same as Docker, RHEL-family hosts | Same as Docker | Same image and unit semantics; verify separately |
| Docker Compose | Planned | Small multi-service stacks (NeroFS + optional object store) | One service, optional MinIO/RustFS-type backend | Illustrative file in section 5.3 |
| Kubernetes | Planned | Teams that already run Kubernetes | StatefulSet with `replicas: 1`, 3 PVCs | Optional; section 6 |
| Proxmox VM | Implemented (lab VM, WP-1.0, 2026-11-30) | **First lab target** | One Linux VM, separate virtual disks | Section 7 |
| Bare metal | Planned | Physical Lenovo servers (spec §12 test environment) | As systemd target | Same unit; direct disks |
| NeroOS service | Planned (future) | Declarative OS image | Service unit shipped by NeroOS | Depends on NeroOS, not started; interface UNKNOWN until owner provides docs |

Architectures: **AMD64** and **ARM64**. CI builds and tests both (WP-1.0 gate); release packages for both are Planned.
Performance on ARM64 is UNVERIFIED and must be measured under `BENCHMARK_STRATEGY.md` before any claim.

## 2. Filesystem layout

The layout is the same on every systemd-based target. Containers mount the same paths as volumes.

```text
/usr/local/bin/nerofs-server            binary (root-owned, read-only to the service)
/etc/nerofs/                            configuration (root:nerofs 0750; files 0640)
  nerofs.toml                           main config (declarative, section 2.2)
  tls/                                  server certificates and keys (0600, owner nerofs)
  policy/                               policy snapshot source files (optional)
/var/lib/nerofs/                        state root (nerofs:nerofs 0700)
  journal/                              unified WAL segments (ARCHITECTURE §4.2); own disk
  metadata/                             metadata engine files (redb 5, ADR-0004, amendment 2026-11-30); own disk
  data/                                 Virtual Object Mode local chunk tier and cache; own disk
  catalog/                              control-plane catalog (shares, users, policies, backends); on metadata disk
/var/log/nerofs/                        log files if not using journald only (nerofs:nerofs 0750)
/run/nerofs/                            runtime: admin socket and its lock (tmpfs, nerofs:nerofs 0700, ADR-0020)
```

### 2.1 Ownership and separation rules

| Path | Owner durability domain | Backed up as | Placement | Notes |
|---|---|---|---|---|
| `journal/` | journal (`local-durable`) | Yes, with metadata and catalog as one set (section 12) | Dedicated virtual disk, ext4 (`data=ordered`, the default) or XFS; never ext4 `data=writeback`, which can expose stale blocks after a crash (decision R-1.2-10) | Fsync-heavy; must honor flush |
| `metadata/` | metadata engine | Yes, same checkpoint as journal | Dedicated virtual disk | Checkpointed view of journal |
| `catalog/` | control plane | Yes, same set | Same disk as `metadata/` | ARCHITECTURE §3: catalog must not sit in a separate durability domain without a backup story |
| `data/` | data plane (local tier) | Cache is not backed up; chunk tier is | Dedicated virtual disk | Losing `data/` without the remote tier loses data |
| `/etc/nerofs` | config | Yes (config as code, in IaC) | Root disk | Secrets are not stored here in plaintext (see section 2.2) |
| Native File Mode shares | User data, host filesystem | As for any host filesystem | Path from share config; mounted via `ReadWritePaths` | Compatibility mode: weaker guarantees (ARCHITECTURE §4.1) |

### 2.2 Configuration

- One declarative file, `/etc/nerofs/nerofs.toml`, validated by `nerofs-server check --config <path>` (Implemented in WP-1.1; keys in `CONFIGURATION.md`).
- Secrets (remote object-store keys, LDAP bind password, KDC keytab) are referenced by path to files under `/etc/nerofs/secrets/` (0600) or by an environment reference, never inlined. Secret store design: `THREAT_MODEL.md` (UNVERIFIED final design).
- The config directory is read-only to the service (`ReadOnlyPaths=`).

## 3. Process model and runtime

- One process per dataset set on one host. The process owns the journal and metadata directory with an exclusive lock (UPSTREAM §9.5 notes the equivalent Badger lock in DittoFS).
- Two instances on one dataset are refused at start (lock). Two instances on different datasets are allowed.
- The runtime is Tokio multi-threaded for network state (ARCHITECTURE §4.6). Blocking fsync and metadata calls go to a dedicated blocking pool. Thread counts are config, defaults set by benchmark.

## 4. Standalone binary and systemd

### 4.1 Installation steps (Planned)

1. Create the service user: `nerofs` (system, no login shell, no home).
2. Create directories from section 2 with the listed owners and modes.
3. Attach and mount the dedicated virtual disks (section 7.2) by UUID in `/etc/fstab`, with `nofail` off for journal and metadata (the service must not start on a missing journal disk).
4. Install the binary root-owned at `/usr/local/bin/nerofs-server`.
5. Install the unit, `systemctl daemon-reload`, then `systemctl enable --now nerofs`.

### 4.2 Hardening rules (requirements)

- Service runs as a **dedicated static user** (`User=nerofs`). See section 4.4 for why `DynamicUser=` is not the default.
- `ProtectSystem=strict` with explicit `ReadWritePaths=`.
- `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` only if the process binds ports below 1024 itself. Otherwise empty (`CapabilityBoundingSet=`). Section 4.3 recommends socket activation to avoid the capability.
- `NoNewPrivileges=yes`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`.
- No `AF_NETLINK` unless required for interface discovery (NeroNet and LAN discovery need to be specified; UNVERIFIED).

### 4.3 Illustrative unit (illustrative, untested)

```ini
# /etc/systemd/system/nerofs.service
# illustrative, untested: not validated on any host. Directive names per systemd.exec(5); verify against the target systemd version.
[Unit]
Description=NeroFS server (illustrative, untested)
Wants=network-online.target
After=network-online.target
RequiresMountsFor=/var/lib/nerofs

[Service]
Type=exec
User=nerofs
Group=nerofs
ExecStart=/usr/local/bin/nerofs-server serve --config /etc/nerofs/nerofs.toml
Restart=on-failure
RestartSec=5s
TimeoutStartSec=300s
TimeoutStopSec=120s
KillMode=mixed
KillSignal=SIGTERM

UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

# Only when the process binds ports below 1024 itself (see 4.3 for socket activation).
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

ConfigurationDirectory=nerofs
RuntimeDirectory=nerofs
RuntimeDirectoryMode=0750
LogsDirectory=nerofs
ReadWritePaths=/var/lib/nerofs /var/log/nerofs /run/nerofs
ReadOnlyPaths=/etc/nerofs

[Install]
WantedBy=multi-user.target
```

Notes on the unit:
- The unit is `Type=exec` until the server can send `READY=1` (sd_notify, not implemented in WP-MB1). `Type=notify` then requires the server to send `READY=1` only after journal recovery and listener bind (section 10). This is a requirement on the binary.
- `TimeoutStopSec=120s` must be at least the drain budget in section 11. Otherwise systemd sends SIGKILL during checkpoint.
- `MemoryDenyWriteExecute=` is intentionally not set here; enable it after the binary is verified not to need it.

### 4.4 Why not `DynamicUser=yes` by default

`DynamicUser=` allocates a UID per service start. Journal and data files on a persistent virtual disk keep the UID they were written with. A restart can therefore lose access to the data, or a later re-allocation can give another service's data to this one. Use a static `nerofs` user for every persistent deployment. `DynamicUser=` is acceptable only for stateless test runs.

### 4.5 Socket activation (recommended, open decision)

Ports 445, 2049, 111, 443 and 22 are all below 1024. Options:
- (a) Grant `CAP_NET_BIND_SERVICE` to the service process (shown above). Simple; the capability is held by the whole process.
- (b) Systemd `.socket` units bind the ports as root and pass file descriptors to the service, which then needs no capability. The server must accept inherited sockets (`LISTEN_FDS`). Requires a design decision in `NERONET_INTEGRATION.md`/listener code (not yet written).

Recommendation: (b) for the lab and operator deployments; (a) is the fallback. Decision owner: project lead; see section 14.

## 5. Containers (Docker and Podman, rootless)

### 5.1 Rules

- Rootless engine only for operator deployments. Non-root user inside the container, UID mapped to an unprivileged host UID.
- `--read-only` root filesystem. Writable paths: the four state volumes and a `tmpfs` at `/run/nerofs`.
- No `--privileged`, no host network, no host PID or IPC namespace, no added capabilities unless documented per port (section 9).
- Journal and metadata on named volumes or bind mounts on storage with flush semantics. Overlay filesystems for state are **not** supported.
- Ports below 1024 under rootless engines need the host sysctl `net.ipv4.ip_unprivileged_port_start` lowered, or the container uses a high port published through a proxy. Both are operator decisions; the default is high ports (section 9).
- The default seccomp profile of the engine must allow the syscalls NeroFS uses. io_uring is not required (section 12). Whether the engine default profile blocks io_uring is UNVERIFIED and must be checked in the image test.

### 5.2 Image (Planned)

- Multi-arch image: `linux/amd64` and `linux/arm64`, built reproducibly, SBOM attached (spec §17, §18).
- Base: distroless or equivalent minimal base with CA certificates. No shell in the release image (UNVERIFIED that the health probe can run without a shell; the probe subcommand is part of section 10).

### 5.3 Compose (illustrative, untested)

```yaml
# docker-compose.yaml
# illustrative, untested: image tag and health subcommand do not exist yet.
services:
  nerofs:
    image: registry.example.invalid/nerofs:0.0.0   # placeholder, no image is published
    user: "10001:10001"
    read_only: true
    tmpfs:
      - /run/nerofs:mode=0750,uid=10001,gid=10001
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "10445:445"     # SMB, high host port for rootless engines
      - "12049:2049"    # NFS
      - "9443:9443"     # S3/WebDAV HTTPS (proposed port, section 9); must not share a listener with management until decided
      - "8443:8443"     # management REST HTTPS; bind to a management interface in operator deployments
    volumes:
      - ./config:/etc/nerofs:ro
      - nerofs-journal:/var/lib/nerofs/journal
      - nerofs-metadata:/var/lib/nerofs/metadata
      - nerofs-data:/var/lib/nerofs/data
      - nerofs-catalog:/var/lib/nerofs/catalog
    stop_grace_period: 120s
    healthcheck:
      test: ["CMD", "/usr/local/bin/nerofs-server", "health", "--ready"]  # hypothetical subcommand
      interval: 10s
      timeout: 3s
      retries: 3
      start_period: 120s
    restart: on-failure

volumes:
  nerofs-journal: {}
  nerofs-metadata: {}
  nerofs-data: {}
  nerofs-catalog: {}
```

Notes: `start_period` must cover journal recovery on a large journal. Named volumes on a single disk are a reduced-guarantee lab setup; they do not give the separate durability domains of section 2.1.

## 6. Kubernetes (optional)

- Workload: **StatefulSet, `replicas: 1`** (single writer, section 0). Update strategy: `OnDelete` or a rolling update with downtime, since two pods must never write one dataset.
- Storage: one PVC per durability domain (`journal`, `metadata` incl. catalog, `data`), `ReadWriteOnce`, with a StorageClass that honors flush. Zone-local storage: the pod is pinned to the node that owns the volume.
- Security: pod security at `restricted` level, `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, all capabilities dropped, seccomp `RuntimeDefault`. Privileged pods are not allowed (spec §12).
- Network: a `NetworkPolicy` allows ingress only from the LAN/NeroNet CIDRs and the admin namespace. Default deny. Enforcement depends on the CNI plugin (UNVERIFIED for each CNI).
- Service exposure: SMB and NFS are L4 TCP services and need a `LoadBalancer` or host-level exposure with a fixed address. HTTPS services can use an ingress, but S3 and WebDAV bypassing the ingress must be an explicit decision (edge rules in `THREAT_MODEL.md`).
- Probes: `startupProbe` covers journal recovery; `readinessProbe` and `livenessProbe` per section 10.
- Operator/CSI: out of scope for Phase 0 (spec §13 lists them as future).

```mermaid
flowchart TB
  C["LAN and NeroNet clients"] --> LB["LoadBalancer Service: TCP 445, 2049, HTTPS"]
  subgraph NS["namespace: nerofs (default deny NetworkPolicy)"]
    LB --> POD["Pod nerofs-0: non-root, read-only rootfs, RuntimeDefault seccomp"]
    POD --> PVCJ[("PVC journal: RWO, flush-honoring class")]
    POD --> PVCM[("PVC metadata and catalog: RWO")]
    POD --> PVCD[("PVC data: RWO")]
  end
  POD -. "replicas: 1 (single writer)" .-> POD
  POD --> OBJ["Remote object tier (optional, outbound HTTPS)"]
  POD --> ID["Identity: LDAP/AD/KDC (outbound)"]
```

## 7. Proxmox VM (first lab target)

Principle: an isolated Linux VM. The Proxmox hypervisor is not modified (spec §12, ARCHITECTURE §7).

### 7.1 VM shape

| Item | Value | Status |
|---|---|---|
| Guest OS | Debian or Ubuntu LTS, current point release | Planned (version choice open) |
| vCPU / RAM | Sized by benchmark; no default claimed | UNVERIFIED |
| OS disk | Separate small virtual disk | Planned |
| Journal disk | Dedicated virtual disk, ext4 or XFS | Planned |
| Metadata + catalog disk | Dedicated virtual disk, ext4 or XFS | Planned |
| Data disk | Dedicated virtual disk, XFS or ext4 | Planned |
| Disk controller | virtio-scsi (single-queue or multi-queue per benchmark) | Planned; choice UNVERIFIED for NeroFS workloads |
| Guest agent | QEMU guest agent installed for consistent snapshots (section 12) | Planned |
| Cache mode | Must not hide guest fsync from durable media; see 7.3 | Open, see section 14 |
| NICs | One on the LAN, one on the NeroNet bridge if NeroNet is used | Planned; NeroNet interface not yet specified |

### 7.2 Disk-to-path mapping

| Virtual disk (guest device) | Mount | Contents |
|---|---|---|
| `scsi1` | `/var/lib/nerofs/journal` | WAL segments |
| `scsi2` | `/var/lib/nerofs/metadata` | metadata engine, catalog |
| `scsi3` | `/var/lib/nerofs/data` | local chunk tier and cache |

Mount by UUID, not by device name. Verify the mapping in the guest after each change.

### 7.3 Flush semantics (open risk)

NeroFS acknowledges `local-durable` writes only after an fsync that must reach stable storage (ARCHITECTURE §4.2). A hypervisor cache mode that acknowledges guest flushes before the host disk is durable would weaken that claim. The safe choice is a cache mode that bypasses the host page cache (for example `cache=none`) on the journal and metadata disks, plus a test that kills power or the VM mid-write. The effect of each cache mode on NeroFS durability is UNVERIFIED and is a test item in `TESTING_STRATEGY.md`, not a settled fact.

### 7.4 Lab network

- LAN for SMB/NFS/S3/WebDAV clients; NeroNet adapter when available. No port forwarding from the Internet (spec §7).
- Management interface bound separately; admin API not reachable from the LAN user subnet.

```mermaid
flowchart TB
  subgraph PVE["Proxmox VE host (not modified)"]
    subgraph VM["Linux VM: dedicated, NeroFS only"]
      SVC["nerofs-server (systemd, user nerofs)"]
      J[("scsi1: journal")]
      M[("scsi2: metadata and catalog")]
      D[("scsi3: data")]
      OS[("scsi0: OS and binary")]
      SVC --> J
      SVC --> M
      SVC --> D
    end
  end
  LAN["LAN clients: SMB, NFS, S3, WebDAV"] --> SVC
  NN["NeroNet clients (adapter, future)"] -. "after adapter spec" .-> SVC
  SVC -. "optional outbound HTTPS" .-> REMOTE["Remote object tier"]
```

## 8. Bare metal

- Same unit and directory layout as section 4. Journal and metadata on separate physical devices (NVMe or SSD recommended; device choice by benchmark, not assumption).
- Disk write cache: the device must honor flush, or the controller must have battery/flash protection. Verify per model; UNVERIFIED for the Lenovo models in the lab.
- Firmware and RAID: a hardware RAID controller in write-back mode without protection breaks the durability claim. Document the chosen controller mode per host.

## 9. Ports

Ports are proposals. Listener defaults are decided per protocol in `PROTOCOL_COMPATIBILITY.md`; this table is the deployment view.

| Service | Port / proto | Bind default | Privilege | Exposure | Notes |
|---|---|---|---|---|---|
| SMB 3.x (2.1 opt-in per share) | 445/TCP | LAN and NeroNet zones only | <1024 | Internal | Direct TCP, RFC/MS-SMB2 |
| NFSv4.x (4.1 Phase 3; 4.0 and 4.2 Phase 5) | 2049/TCP | LAN and NeroNet zones only | <1024 | Internal | RFC 7530, RFC 8881, RFC 7862 |
| NFSv3 + MOUNT | 2049/TCP (NFS); MOUNT port pinned, 20048 proposed | LAN and NeroNet only | <1024 for 2049 | Internal | RFC 1813; MOUNT port must be pinned (not dynamic) |
| rpcbind / portmapper | 111/TCP+UDP | Optional, LAN only | <1024 | Internal | Needed only for NFSv3 portmap-based discovery and NLM/NSM; NFSv4 does not need it |
| NLM / NSM (NFSv3 locking) | UDP and TCP, ports pinned | LAN only | Depends | Internal | Opt-in; needs UDP and portmapper (UPSTREAM §5, DittoFS FAQ). Pinning to be designed |
| S3 API | 443/TCP or 9443/TCP (HTTPS) | Management or LAN zone; public off | <1024 for 443 | Internal by default | SigV4 over HTTPS |
| WebDAV | 443/TCP or 9443/TCP (HTTPS) | LAN and NeroNet | <1024 for 443 | Internal by default | Same listener as S3 is a design option, not decided |
| Management REST/OpenAPI | 8443/TCP (HTTPS) | Management interface only | Not privileged | Admin only | Authenticated, audited |
| Health and metrics | Management interface only (port to be set; not decided) | Management only | Not privileged | Internal | Section 10 |
| SFTP v3 | 22/TCP or 2222/TCP | LAN only | 22 <1024 | Internal | 22 collides with host sshd; 2222 is the default proposal |
| NeroNet adapter | UNVERIFIED | Per NeroNet spec | UNVERIFIED | NeroNet only | Interface not provided by owner |
| Outbound: S3 endpoint | 443/TCP | n/a | n/a | Outbound | Remote object tier |
| Outbound: Kerberos KDC | 88/TCP+UDP | n/a | n/a | Outbound | Identity |
| Outbound: LDAP / LDAPS | 389/TCP, 636/TCP | n/a | n/a | Outbound | Identity |
| Outbound: DNS | 53/TCP+UDP | n/a | n/a | Outbound | Resolver |
| Outbound: NTP | 123/UDP | n/a | n/a | Outbound | Time for Kerberos and audit |

Port numbers for well-known services follow the IANA registry (https://www.iana.org/assignments/service-names-port-numbers/, not fetched this session; UNVERIFIED).

## 10. Health checks

| Check | Meaning | Pass condition | Used by |
|---|---|---|---|
| Startup | Recovery finished | Journal replayed to last durable LSN, metadata opened, catalog loaded | systemd `READY=1`, K8s `startupProbe`, Compose `start_period` |
| Liveness | Process not wedged | Event loop responds; journal writer thread alive | K8s `livenessProbe`, systemd watchdog (optional, `WatchdogSec=`) |
| Readiness | Can serve | Listeners bound, not draining, no sticky fsync failure, remote tier reachable or explicitly degraded | K8s `readinessProbe`, load balancer removal, Compose `healthcheck` |

Rules:
- A **sticky fsync failure** (UPSTREAM §4; kept from DittoFS) makes readiness fail and must not be cleared without a restart and recovery. Whether liveness should also fail (causing a restart and recovery) is an open decision (section 14).
- Remote-tier outage does not fail readiness for local-durable service. It sets a degraded flag and back-pressures writes when the journal fills (ARCHITECTURE §4.2; UPSTREAM §9.1 item 2).
- Endpoints live on the management interface, not on protocol ports: a listener with `protocol = "metrics"` (`CONFIGURATION.md`, **Implemented**) serves `/healthz` (liveness: the event loop responds; it does not check the journal writer), `/readyz` (readiness: any sticky dataset failure fails it, and new probes are refused once shutdown starts) and `/metrics`. Listeners bind only after recovery, so startup is "`/readyz` answers". The remote tier is not part of it yet, and systemd notification stays Planned.
- Metrics: Prometheus format (spec §13, PRODUCT_VISION point 6); names are listed in `CONFIGURATION.md` and may change before the first release.

## 11. Graceful shutdown order

Budget: `TimeoutStopSec` (section 4.3) and `stop_grace_period` (section 5.3) must be at least this budget. Initial value proposed: 120 s, to be measured.

1. **Stop accepting.** Close listeners for new connections on all protocols. Mark readiness false. Refuse new sessions with the protocol's "unavailable" error (for example `NFS3ERR_JUKEBOX` or `STATUS_SHUTDOWN_IN_PROGRESS` per protocol; exact codes to be checked against `PROTOCOL_COMPATIBILITY.md`, UNVERIFIED).
2. **Drain.** Let in-flight requests finish, up to a drain deadline. Requests past the deadline are cancelled and return an error; no reply is sent before its durability class is reached.
3. **Journal checkpoint.** Flush and fsync all open journal segments. Write the checkpoint record. Nothing acknowledged may be lost after this step.
4. **Metadata checkpoint.** Apply and persist the metadata view up to the checkpoint LSN.
5. **Lock and lease state.** Persist lock and lease state, or mark it as reclaimable under the grace period (ARCHITECTURE §4.4; design in `PROTOCOL_COMPATIBILITY.md`).
6. **Optional remote drain.** If the operator requests it, upload dirty chunks to the remote tier until the deadline. Not required for local durability.
7. **Close.** Release the directory lock, close files, notify systemd `STOPPING=1` then exit 0.

If step 3 fails (fsync error), the process exits non-zero and the next start runs recovery. It must not report a clean shutdown.

## 12. Backup and restore

### 12.1 What must be backed up together

- `journal/`, `metadata/`, `catalog/` as **one consistent set** at one checkpoint. Backing up only metadata or only data is not a valid backup.
- `data/` local chunk tier, unless the remote tier holds every chunk (then `data/` is cache and can be rebuilt; UNVERIFIED for NeroFS).
- `/etc/nerofs` (config, without secret values) and the secret store contents through a separate, encrypted channel.
- Remote object tier: back up with the object store's own tooling. Objects alone are not sufficient to read the namespace. DittoFS keeps manifests and locators in its metadata store, and its objects are not self-describing (UPSTREAM §7). NeroFS's design keeps the same dependency unless the object layout changes (UNVERIFIED, decision pending in `STORAGE_ENGINE_DESIGN.md`).

### 12.2 Procedure (proposed)

1. Admin requests backup through the management API (authenticated, audited, idempotent: spec §13).
2. NeroFS enters a **quiesce** point: new writes are blocked briefly, journal and metadata are checkpointed to LSN `N`, and a manifest of files and checksums is written.
3. Take a storage-level snapshot of the journal, metadata, catalog and data volumes at LSN `N` (LVM, ZFS, Btrfs, or a hypervisor snapshot with guest freeze via the QEMU guest agent; freeze support UNVERIFIED on the lab guest).
4. Release quiesce. Copy the snapshot to the backup target. Copy the remote-tier metadata reference in the same step.
5. Verify: checksum of the manifest, then a scrub of a sample of chunks against BLAKE3 records (ARCHITECTURE §4.1 Virtual Object Mode).
6. **Restore test** on a separate VM on a schedule: restore the full set, start NeroFS, run the scrub, read a sample of files over each protocol. A backup without a passed restore test is not counted as a backup.

RPO and RTO targets: not defined. Owner decision (section 14).

## 13. Upgrade, rollback and on-disk format versioning

### 13.1 Versioning rules (proposed)

- Each dataset carries a **superblock** in `catalog/` with `format_version` (integer, incremented on any on-disk change) and `written_by` (binary version).
- The binary refuses to open a dataset whose `format_version` is **higher** than it supports. It never guesses.
- The binary opens an older `format_version` only through an explicit offline migration: `nerofs-server upgrade --dataset <id> --dry-run`, then the real run. Migrations are forward-only and tested in the upgrade test suite (`TESTING_STRATEGY.md`).
- Journal records carry the format version per segment (ARCHITECTURE §4.2 CRC per record); mixed-version segments are allowed only as defined by the migration.

### 13.2 Upgrade procedure

1. Read the release notes and the migration plan. Confirm the lab VM has passed the same upgrade.
2. Take a backup (section 12). Upgrades without a verified backup are refused unless the operator sets an explicit override that is audited.
3. Stop the service (section 11).
4. Install the new binary alongside the old one (keep the previous package available).
5. Run `upgrade --dry-run`, then the migration.
6. Start the service. Check startup, readiness, a protocol smoke test, and the audit stream.

### 13.3 Rollback

- Rollback restores the **pre-upgrade backup** and starts the previous binary. There is no in-place downgrade of on-disk format, because forward-only migrations do not reverse.
- Changes made after the upgrade and before rollback are lost unless they were exported. The operator is told this before rollback is allowed.
- Single-writer means a rolling upgrade across two binaries on one dataset is not possible (section 0).

## 14. Open decisions and concerns

| # | Item | Why it matters | Proposed resolution | Owner |
|---|---|---|---|---|
| D1 | Privileged ports: capability vs socket activation (section 4.5) | Capability is held by the whole process; socket activation keeps the service capability-free | Socket activation as default; capability as fallback | Project lead |
| D2 | `DynamicUser=` rejected for persistent data (section 4.4) | Ownership drift on restart | Static `nerofs` user | Done in this doc; confirm |
| D3 | Hypervisor cache mode for journal and metadata disks (section 7.3) | Could weaken the `local-durable` claim | Bypass host cache; prove with power-cut test | Lab owner |
| D4 | Liveness on fsync failure (section 10) | Restart vs stay up in degraded state | Fail liveness; recovery on restart | Project lead |
| D5 | RPO and RTO targets (section 12.2) | No backup SLA stated in spec | Owner to set | Owner |
| D6 | MOUNT, NLM and NSM port pinning (section 9) | Dynamic ports break firewalls and rootless publishing | Pin in config | Protocol owner |
| D7 | Object tier self-description (section 12.1) | Backing up objects alone is not a restore | Keep metadata in backup set; revisit in `STORAGE_ENGINE_DESIGN.md` | Architecture |
| D8 | ARM64 support claim | No build, test or benchmark yet | Planned; benchmark before any claim | Release owner |
| D9 | NeroNet discovery, interface and ports | Interface not provided | Request docs from owner (spec §7) | Owner |
| D10 | Whether the default seccomp profile of the engine blocks io_uring | Affects the io_uring-absent path test | Test in image CI | Release owner |

### 14.1 Disagreements with ARCHITECTURE.md

None recorded. This document adds deployment detail that ARCHITECTURE.md §7 leaves open (metadata disk, socket activation, probe design, backup set). Those are additions, not contradictions.

## 15. io_uring-absent fallback

- The default `IoBackend` is the portable blocking pool (ARCHITECTURE §4.6). Every deployment target must run with it. io_uring is an optional acceleration.
- Selection: config `io_backend = "blocking" | "io_uring" | "auto"`. Default `blocking`. `auto` tries io_uring at start, and on any failure (kernel feature missing, seccomp deny, `EPERM`/`ENOSYS`) logs a warning, uses blocking, and exports a metric.
- No deployment target requires a kernel feature, capability or syscall beyond the filter in section 4.2. Containers and systemd filters are not loosened for io_uring.
- Test: CI runs the full protocol and durability suite with io_uring disabled (both by config and by seccomp), on both architectures.
- The choice between backends is made by benchmark (ARCHITECTURE §4.6, ADR-0003), not by this document.

Reference: `io_uring_setup(2)` (https://man7.org/linux/man-pages/man2/io_uring_setup.2.html, not fetched this session; UNVERIFIED).

## 16. Sources

Repository documents (read in full for this task): `docs/ARCHITECTURE.md`, `docs/MASTER_SPECIFICATION.md` (§2, §7, §9, §12, §13, §17, §18), `docs/PRODUCT_VISION.md`, `docs/UPSTREAM_CODE_ANALYSIS.md` (§1, §4, §5, §7, §9).

External references, cited from memory and **not fetched in this session**. Treat every URL below as UNVERIFIED until checked against the live page:
- systemd exec and service options: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
- systemd socket activation: https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html
- Linux capabilities: https://man7.org/linux/man-pages/man7/capabilities.7.html
- Docker rootless mode: https://docs.docker.com/engine/security/rootless/
- Compose file reference: https://docs.docker.com/compose/compose-file/
- Kubernetes StatefulSet: https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/
- Kubernetes NetworkPolicy: https://kubernetes.io/docs/concepts/services-networking/network-policies/
- Kubernetes Pod Security Standards: https://kubernetes.io/docs/concepts/security/pod-security-standards/
- Kubernetes probes: https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/
- Proxmox VE admin guide (VM disks, cache modes): https://pve.proxmox.com/pve-docs/chapter-qm.html
- RFC 1813 (NFSv3), RFC 7530 (NFSv4.0), RFC 8881 (NFSv4.1), RFC 7862 (NFSv4.2): https://www.rfc-editor.org/
- IANA service names and port numbers: https://www.iana.org/assignments/service-names-port-numbers/
- io_uring_setup(2): https://man7.org/linux/man-pages/man2/io_uring_setup.2.html
