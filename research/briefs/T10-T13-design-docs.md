# T10–T13 — Design documents (one worker per document)

Read COMMON.md in this folder first. Every worker reads, before writing:
<root>\docs\ARCHITECTURE.md (binding design; do not contradict it — if you disagree, add a section
"Disagreements with ARCHITECTURE.md" at the end instead), <root>\docs\PRODUCT_VISION.md (challenges C1–C7),
<root>\docs\UPSTREAM_CODE_ANALYSIS.md (DittoFS facts). Status header of each doc: "Proposed (Phase 0, 2026-11-29)".
Use Mermaid where a diagram helps. Cite sources (RFCs, vendor docs URLs). No marketing words. Mark UNVERIFIED.

## T10 — docs/THREAT_MODEL.md (sonnet)
STRIDE per trust boundary from ARCHITECTURE §3 (edge adapters, network gate, authn, policy, VFS, state manager,
journal/metadata, data plane incl. remote object store, control plane/API, agent on client devices, supply chain,
NeroNet adapter). Must cover every threat listed in MASTER_SPECIFICATION §11 (unauthorized access, credential theft,
privilege escalation, path traversal, symlink attacks, cross-tenant leakage, malicious protocol requests,
ransomware, cache exposure, metadata corruption, replay, partitions, compromised clients, supply chain).
Table per threat: ID | asset | attacker | attack | likelihood | impact | mitigation (design ref) | test that proves it | residual risk.
Include DittoFS lessons (NFSv3 handle = credential, AUTH_UNIX trust, guest fallback, InsecureSkipVerify).
Add a data-flow diagram with trust boundaries.

## T11 — docs/CROSS_PLATFORM_STRATEGY.md (sonnet)
Per OS (Windows 10/11 + Server, macOS, Linux, iOS/iPadOS, Android): native access mechanism (SMB mapping, CIFS/NFS
mounts, Finder, Apple File Provider (NSFileProviderReplicatedExtension), Android DocumentsProvider/SAF), what the
nerofs-agent must do (discovery, automount, reconnection, unmount/hide on network loss), and documented OS
restrictions on background execution, automount, caching and disconnection — with Apple/Microsoft/Android doc URLs.
State precisely what "inaccessible after leaving the network" can and cannot guarantee per OS (PRODUCT_VISION C2).
Languages: Rust core for agents where possible; Swift for File Provider; Kotlin for SAF. Include a feasibility table
and a phased plan (desktop first). Mark Apple/Google policy facts you could not verify as UNVERIFIED.

## T12 — docs/PROTOCOL_COMPATIBILITY.md (sonnet)
Implement ARCHITECTURE §4.4 semantic profiles in detail. Sections: per-protocol support target and status
(SMB 2.0.2/2.1/3.0/3.0.2/3.1.1, NFSv3+MOUNT+NLM/NSM, NFSv4.0/4.1/4.2 incl. pNFS stance, WebDAV class 1/2/3, S3
operation subset, SFTP v3) — all "Planned"; a cross-protocol semantics matrix for: file handles, traversal, atomic
rename, concurrent access, byte-range locks (advisory NFS vs mandatory SMB), share modes, leases/oplocks/delegations,
durable/persistent handles, case sensitivity and Unicode normalization (NFC/NFD, macOS), xattrs vs EAs vs ADS
vs S3 metadata, ACL translation (POSIX ↔ NFSv4 ↔ Windows SD; S3 policies), hard links, symlinks (incl. SMB
reparse points and S3 absence), sparse files, timestamps and change attributes, crash recovery and durability per
reply; and an explicit "guarantees and refusals" table (what NeroFS refuses rather than silently degrading).
Use DittoFS's documented divergences (frozen change attribute, case-insensitive scan) as input.

## T13 — docs/DEPLOYMENT_ARCHITECTURE.md (haiku)
Deployment targets from MASTER_SPECIFICATION §12: standalone binary, systemd unit (hardened: DynamicUser or
dedicated user, ProtectSystem=strict, capabilities only CAP_NET_BIND_SERVICE when binding <1024, ReadWritePaths),
Docker/Podman (rootless, read-only rootfs, no privileged), Compose, Kubernetes (StatefulSet, PVCs, NetworkPolicy,
no Kubernetes required for small installs), Proxmox VM (isolated VM, separate virtual disks for journal/data/metadata,
virtio-scsi, no hypervisor changes), bare metal, future NeroOS. AMD64 + ARM64.
Define the filesystem layout: /etc/nerofs (config), /var/lib/nerofs/{journal,metadata,data,catalog},
/var/log/nerofs, /run/nerofs. Health checks (liveness/readiness), graceful shutdown order (stop accepting →
drain → journal checkpoint → close), backup procedure, upgrade/rollback with on-disk format versioning, ports table
(SMB 445, NFS 2049, rpcbind 111 optional, S3/WebDAV/API on 443/8443, SFTP 22/2222), and the io_uring-absent fallback.
Include Mermaid deployment diagrams for: single VM on Proxmox (first lab), Compose, Kubernetes.
Provide example (not runnable-claimed) systemd unit and compose snippets, clearly labelled "illustrative, untested".

Each worker writes only its own document. Do not spawn subagents. Reply in at most 10 lines.
