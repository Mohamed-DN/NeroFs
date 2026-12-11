# NeroFS — Competitor Feature Matrix

> Status: **Researching** (Phase 0, 2026-11-29; label harmonized 2026-12-11 per `R-1.8-22`). Source: research report T4 (`research/raw/T4-competitor-matrix.md`),
> reviewed by the architecture lead. Cells marked `†` are background knowledge **not re-verified** in this pass and must
> not be quoted as fact. The DittoFS column is superseded by the code-verified DITTOFS_FEATURE_INVENTORY.md.
> Licensing notes are engineering guidance, not legal advice.
## 0. Method and legend (read first)

Sources: vendor docs fetched during this task (numbered footnotes below), plus `research/repo-metadata.json` (GitHub API, 2026-11-29) for language/license/latest-release of repos it covers.

**Evidence tiers used in cells**
- `Y[n]` = supported per vendor source n (vendor claim, not verified by NeroFS). Not a maturity grade.
- `Y†` = supported according to long-standing public product knowledge, **NOT re-verified in this session. Treat as UNVERIFIED** until a Phase 0 follow-up checks it.
- `Exp[n]` = Experimental/preview/alpha. `Plan[n]` = Planned (roadmap only, not implementation evidence). `No` = no evidence of support / documented as unsupported (`No†` = absent per general knowledge, not verified). `?` = Unknown (not found in sources read).
- A README/roadmap mention is not implementation evidence (COMMON rule 3); "Plan" cells are roadmap statements only.
- The DittoFS column is filled **only** from repo-metadata.json and the DittoFS v0.37.0 README ("see T1" for code-verified status). README claims are therefore README-level, not code-verified.
- Cloud services are managed services (no source); "maintenance status" = vendor-operated.

Known research limits: many vendor docs landing pages do not enumerate features (Nextcloud, JuiceFS, Ceph FS, TrueNAS release notes returned no usable detail via the fetch tool). Those cells are `†` or `?` rather than guessed. Version/date for TrueNAS, Samba 4.25.x etc. are given where a source stated them.

---

## 1. Meta (language, license, version, status, deployment)

| Product | Language | License (SPDX) | Latest version + date | Maintenance | Deployment model |
|---|---|---|---|---|---|
| DittoFS (see T1) | Go [m1] | MIT [m1] | v0.37.0, 2026-11-27 [m1] | Active; README says "Experimental software, pre-1.0, not production ready" [r1] | Single static binary, Docker, K8s operator [r1] |
| Samba | C [m1] | GPL-3.0-or-later (repo "GPL-3.0") [m1] | 4.25.0 on 2026-09-24; 4.25.1 on 2026-10-23 [1] | Active (push 2026-11-28) [m1] | Daemon on Linux/BSD; AD DC or member server |
| Linux KSMBD | C (kernel) | GPL-2.0 (kernel module; docs page states none [2], so SPDX is `†`) | Ships with Linux kernel (no separate version) | Active, in-kernel [2] | Kernel module + userspace ksmbd-tools |
| Ceph (CephFS+RGW) | C++ [m1] | Repo shows NOASSERTION [m1]; Ceph is publicly LGPL-2.1/3.0 mix `†` | No GitHub release in metadata ("none") [m1]; docs page is "development version" [3] | Active (push 2026-11-29) [m1] | Cluster, cephadm/Rook; multi-node only |
| SeaweedFS | Go [m1] | Apache-2.0 [m1,6] | 4.55, 2026-11-23 [m1] | Active; Enterprise edition sold separately [6] | Cluster or single binary; Docker, K8s operator/CSI [6] |
| JuiceFS | Go [m1] | Apache-2.0 [m1] | v1.4.2, 2026-10-22 [m1] | Active; separate proprietary Enterprise edition [7,8] | FUSE client + external metadata DB + object store |
| OpenZFS | C [m1] | CDDL-1.0 `†` (repo reports NOASSERTION [m1]) | zfs-2.4.4, 2026-08-21 [m1] (2.4.0 released Dec 2025 [9]) | Active | Kernel module (Linux/FreeBSD) |
| TrueNAS (SCALE/Community) | Python middleware [m1] (Debian base) | Middleware LGPL-3.0 [m1]; OS = mix of GPL etc. `†` | 25.10.x "Goldeye" (25.10.2 notes exist) [10] | Active | Appliance OS (bare metal/VM) |
| OpenMediaVault | PHP/Debian [m1] | GPL-3.0 [11] (repo shows NOASSERTION [m1]) | OMV 8 "Synchrony" on Debian 13, released ~2025-12-26 [11]; point version UNVERIFIED (sources conflict: 8.5.12 vs 8.3.1) [11] | Active (push 2026-11-29) [m1] | Debian-based appliance; targets home/small office [m1] |
| Nextcloud | PHP [m1] | AGPL-3.0 [m1] | Server v35.0.3 tag 2026-11-12 [m1]; Hub 26 Summer announced 2026-09-16 [12] | Active | PHP app + DB + object/external storage |
| Tailscale Taildrive | Go (inside tailscaled) `†` | Tailscale client BSD-3-Clause `†` | Part of Tailscale >= 1.64.0 [13] | **Experimental** (the vendor calls it Alpha) [13] | Embedded in client; WebDAV on 100.100.100.100:8080 [13] |
| Chimera NAS | C [m1] | LGPL-2.1 [m1] | No release ("none") [m1] | Active (push 2026-11-27) but README says "experimental" [14] | Userspace daemon, io_uring, Docker [14] |
| RustFS | Rust [m1] | Apache-2.0 [m1,15] | 1.0.7, 2026-11-26 [m1] | Very active (36.6k stars) [m1] | Single/distributed; Helm chart [15] |
| AWS (EFS, FSx, S3, Storage Gateway) | n/a | Proprietary service | n/a | Vendor-managed | Managed cloud / gateway VM appliance [20] |
| OCI (File Storage, Object Storage) | n/a | Proprietary service | n/a | Vendor-managed | Managed cloud |

---

## 2. Protocols

| Feature | DittoFS (see T1) | Samba | KSMBD | Ceph | SeaweedFS | JuiceFS | OpenZFS |
|---|---|---|---|---|---|---|---|
| SMB2 | Y[r1] | Y† | Y (2.1) [2] | Y via Samba, SMB2/3 only [4] | No | No (re-export only) | No (FS only) |
| SMB3 | Y[r1] (3.0, 3.0.2) | Y† | Y [2] | Y [4] | No | No | No |
| SMB3.1.1 | Y[r1] | Y† | Y [2] | Y† (Samba-based) | No | No | No |
| SMB multichannel | ? (not in README) | Y† | Y (+RSS) [2] | ? | No | No | No |
| SMB Direct (RDMA) | ? | No† | Y (encryption over RDMA yes, signing over RDMA in development) [2] | ? | No | No | No |
| NFSv3 | Y[r1] | No | No | Y† via NFS-Ganesha | ? (not on features page [6]) | No (kernel re-export of FUSE mount) | Y† via kernel NFS export (`sharenfs`) |
| NFSv4.0 | Y[r1] | No | No | Y† | ? | No | Y† |
| NFSv4.1 | Y[r1] | No | No | Y† | ? | No | Y† |
| NFSv4.2 | Y[r1] | No | No | ? | ? | No | Y† |
| pNFS | ? | No | No | ? | ? | No | No† |
| S3 API | No (S3 only as a backend) | No | No | Y: RGW [5] | Y [6] | Y gateway [7] | No |
| WebDAV | No | No | No | No | Y [6] | Y† (`juicefs webdav`, UNVERIFIED) | No |
| SFTP | No | No | No | No | Y [6] | No | No |
| FUSE client | No ("no FUSE" by design) [r1] | No | No | Y† (ceph-fuse; kernel client also) | Y (Linux/macOS/Windows) [6] | Y (primary client) [7] | No |

| Feature | TrueNAS | OMV | Nextcloud | Taildrive | Chimera | RustFS |
|---|---|---|---|---|---|---|
| SMB2/3/3.1.1 | Y† (Samba) | Y [11] (SMB/CIFS) | Client-side only (external storage via SMB `†`) | No | Exp: SMB2/3 [14] | No |
| SMB multichannel | Y [10] (listed in Feb-2026 features table; version introduced UNVERIFIED) | Y† (via Samba) | No | No | Exp: `smb_multichannel` option [14] | No |
| SMB Direct | ? | No† | No | No | ? (RDMA transport option exists, scope UNVERIFIED) [14] | No |
| NFSv3 / v4.x | Y† / Y† (NFS 4.2 Y†) | Y: NFS v3 and v4 [11] | No | No | Exp: NFS3 and NFS4 [14] | No (not on features page [15]) |
| NFS over RDMA | Y, Enterprise only [10] | No† | No | No | ? | No |
| pNFS | No† | No† | No | No | ? | No |
| S3 API | Y† (MinIO listed in Feb-2026 features table [10]; current status UNVERIFIED) | No† (plugin only `†`) | No (S3 as external/primary storage backend `†`) | No | Exp: S3 on port 5000 [14] | Y [15] |
| WebDAV | No† | No† | Y† (core) | Y, alpha [13] | No | Y (default build) [15] |
| SFTP | Y† (SSH/SFTP service) | Y [11] | Y† (external storage) | No | No | Y, opt-in build feature [15] |
| FUSE client | No | No | No | No (rclone/OS WebDAV client) [13] | No | No |

Other protocols: RustFS also has Swift and FTPS [15]; Nextcloud has desktop sync clients (proprietary-protocol over WebDAV `†`).

| Feature | AWS EFS | FSx Windows | FSx ONTAP | FSx OpenZFS | AWS S3 | AWS S3 File Gateway | OCI File Storage | OCI Object Storage |
|---|---|---|---|---|---|---|---|---|
| SMB2/SMB3/3.1.1 | No (Windows clients unsupported) [16] | Y: 2.0 to 3.1.1 [17] | Y [18] | No [19] | No | Y: SMB 2 and 3 [20] | No [21] | No |
| SMB multichannel | No | Y† (FSx Windows supports multichannel `†`) | Y† | No | No | ? | No | No |
| SMB Direct | No | No† | No† | No | No | No | No | No |
| NFSv3 | No | No | Y [18] | Y [19] | No | Y [20] | Y [21] | No |
| NFSv4.0 / 4.1 | Y both [16] | No | Y† | Y both [19] | No | 4.1 [20] | ? (page only documents v3 [21]; UNVERIFIED) | No |
| NFSv4.2 | No | No | Y† (ONTAP supports 4.2 `†`) | Y [19] | No | No | ? | No |
| pNFS | No | No | Y† (ONTAP pNFS) | No† | No | No | No† | No |
| S3 API | No | No | Y† (S3 access to ONTAP volumes `†`) | Y: S3 Access Points on volumes [19] | Y (native) | Backs onto S3 [20] | No | Y: S3 compat API + Swift [22] |
| WebDAV / SFTP | No | No | No | No | No (Transfer Family is a separate service `†`) | No | No | No |
| FUSE client | n/a (mount helper only) | n/a | n/a | n/a | Mountpoint for S3 `†` | n/a | n/a | n/a |

---

## 3. Storage

| Feature | DittoFS (see T1) | Samba | KSMBD | Ceph | SeaweedFS | JuiceFS | OpenZFS |
|---|---|---|---|---|---|---|---|
| Local FS backend | Y: BadgerDB metadata + on-disk journal; content store S3/memory only [r1] | Y† (POSIX FS) | Y† | No (RADOS) | Y† (volume servers) | Y (SQLite/Redis meta; local/obj data) [7] | Y (native) |
| Object backend | Y: S3 [r1] | Y: RGW buckets as shares (`vfs_ceph_rgw`, 4.25) [1] | No | Y (RGW) [5] | Y: cloud tier [6] | Y (primary design) [7] | No |
| Erasure coding | No | No | No | Y† | Y (warm data); custom EC in Enterprise [6] | Via backing object store | RAIDZ/dRAID (parity, not EC) `†` |
| Replication | No (planned distributed metadata: TiKV "not yet implemented") [r1] | Cluster via CTDB [1] | No | Y (CRUSH replication + multisite) [5] | Y (rack/DC aware, active-active) [6] | Via backing store / metadata engine `†` | Send/receive `†` |
| Tiering | Y journal-to-S3 sync [r1] | No | No | Y† | Y: cloud tier [6] | Cache + object store [7] | L2ARC/special vdev `†` |
| Dedup | ? | No | No | No† | No† | No | Y: fast dedup in OpenZFS 2.3+ [9] |
| Compression | ? | No† (SMB3.1.1 wire compression only recently `†`) | Y wire compression [2] | Y (RGW/BlueStore `†`; RGW page mentions compression [5]) | Y† | Y: LZ4, Zstd [7] | Y† |
| Checksums | ? | No† | No | Y† (BlueStore) | Y† | Y† (via object store) | Y (end-to-end) `†` |
| Snapshots | Y: reference holds, no data copy [r1] | Y† (VSS via `shadow_copy2` on ZFS/btrfs) | No | Y† (CephFS snapshots; not shown on page fetched [3b]) | ? | Y† (clone/snapshot features; not confirmed on pages fetched [7,8]) | Y |
| Versioning (object) | No | No | No | Y† | ? | No | No |
| Recycle bin | ? | Y† (`vfs_recycle`) | No | No† | ? | Y: Trash [8] | No (snapshots instead) |
| Encryption at rest | Y: client-side envelope per remote [r1] | No† | No | Y† | Y: AES256-GCM [6] | Y [7] | Y† (native) |
| Quotas | ? | Y† (via FS quotas) | No† | Y† | ? | Y† (dir quotas, edition split UNVERIFIED [8]) | Y; default user/group/project quotas new in 2.4 [9] |
| Thin provisioning | ? | n/a | n/a | Y† (RBD; subvols) | Y† | Y† | Y† |

| Feature | TrueNAS | OMV | Nextcloud | Taildrive | Chimera | RustFS |
|---|---|---|---|---|---|---|
| Local FS | Y (ZFS) [10] | Y† (ext4/XFS/btrfs `†`) | Y (data dir) | Y† (host dir) [13] | Y: memfs, linux (io_uring), diskfs (raw block) [14] | Y† (erasure-set drives) [15] |
| Object backend | Y† (S3 app) | No | Y† (primary S3 storage) | No | No | Y (native) [15] |
| Erasure coding | No (RAIDZ/dRAID `†`) | No | No | No | No | Y: erasure sets, bitrot healing [15] |
| Replication | Y† (ZFS replication tasks) | Y† (rsync) [11] | No | No | No | Y: bucket + site replication [15] |
| Tiering | No† | No | No | No | No | Y: remote S3 tiering/ILM [15] |
| Dedup | Y: ZFS fast dedup [9] | No | No | No | No | No† |
| Compression | Y† | No† | No | No | No | ? |
| Checksums | Y† (ZFS) | Y† (btrfs optional) | Y† (file hashing, app level) | No | ? | Y: bitrot protection [15] |
| Snapshots | Y† | Y† (btrfs/ZFS plugin) | No | No | No | No (object versioning instead) |
| Versioning | No† | No | Y† (file versions app) | No | No | Y [15] |
| Recycle bin | Y† (SMB recycle) | Y† | Y† (trash app) | No | No | No (delete markers) |
| Encryption at rest | Y† (ZFS native) | Y† (LUKS) | Y† (server-side + E2EE) | n/a | No | Y: SSE + KMS (Vault/AWS KMS prod; local/static dev only) [15] |
| Quotas | Y† | Y† | Y† | No | No | Y: bucket quota [15] |
| Thin provisioning | Y† (zvols/datasets) | No | n/a | n/a | No | n/a |

| Feature | EFS | FSx Win | FSx ONTAP | FSx OpenZFS | S3 | S3 File GW | OCI FSS | OCI OS |
|---|---|---|---|---|---|---|---|---|
| Replication/redundancy | Y multi-AZ [16] | Y multi-AZ [17] | Y SnapMirror [18] | Y multi-AZ [19] | Y† | Y† cross-region via S3 [20] | Y: 5-way across fault domains, erasure encoded [21] | Y replication [22] |
| Erasure coding | Y† (internal) | n/a | n/a | n/a | Y† (internal) | n/a | Y [21] | Y† |
| Tiering | Y† (IA/Archive classes) | No (SSD/HDD choice) [17] | Y: auto capacity pool [18] | Y: Intelligent-Tiering class [19] | Y† (classes) | Y† (lifecycle) [20] | No (page silent) | Y: tiers, Archive [22] |
| Dedup | No | Y† (Windows dedup) | Y [18] | No | No | No | No | No |
| Compression | No | No† | Y [18] | Y [19] | No | No | No | No |
| Snapshots | No (backup instead `†`) | Shadow copies/VSS backups [17] | Y [18] | Y [19] | No | No | Y [21] | No |
| Clones | No | No | Y [18] | Y [19] | No | No | ? | No |
| Versioning | n/a | n/a | n/a | n/a | Y† | Y (via S3) [20] | n/a | Y [22] |
| Recycle bin | No | Y† (shadow copy previous versions) | Y† | No† | No | No | No | No |
| Encryption at rest | Y (KMS) [16] | Y (KMS) [17] | Y (KMS) [18] | Y (KMS) [19] | Y† | Y (KMS) [20] | Y: per-file key [21] | Y: AES-256 [22] |
| Quotas | No† | Y† | Y† | Y: user and group [19] | n/a | n/a | Compartment-level only [21] | n/a |
| Thin provisioning | Y (elastic) [16] | No (provisioned) [17] | Y† | Y [19] | n/a | n/a | Y† | n/a |
| WORM / retention | No | No† | Y: SnapLock [18] | No | Y† Object Lock | Via S3 | No | Y: retention rules [22] |

---

## 4. Identity

| Feature | DittoFS (see T1) | Samba | KSMBD | Ceph | SeaweedFS | JuiceFS | OpenZFS |
|---|---|---|---|---|---|---|---|
| Local users | Y: unified users/groups [r1] | Y† (passdb) | Y† (ksmbd.addshare/users) | Y: SMB `user` mode [4]; RGW users `†` | Y† (IAM users/groups) [6] | n/a (POSIX uid/gid) | n/a |
| LDAP | Y: idmap via LDAP [r1] | Y† | No† | Y: RGW LDAP auth [5] | Y: STS LDAP [6] | n/a | n/a |
| AD join | Y: keytab + optional machine account [r1] | Y (member and DC) [1] | Plan/under dev: AD/DC "under development" [2] | Y: SMB `active-directory` mode [4] | No | n/a | n/a |
| Kerberos | Y: RPCSEC_GSS and SPNEGO [r1] | Y; AES default for new domains in 4.25 [1] | Y [2] | Y (via Samba) [4] | No | n/a | n/a |
| OIDC | ? | No | No | Y† (RGW STS web identity; page only lists STS [5]) | Y: STS OIDC [6] | n/a | n/a |
| SAML | ? | No | No | No† | ? | n/a | n/a |
| RBAC | Y: share permissions [r1]; role model UNVERIFIED | No | No | Y† (caps / RGW policies) | Y: IAM policies [6] | Y† (Enterprise tokens `†` [8]) | n/a |
| ACL model | Cross-protocol model: NFSv4 ACL + Windows SD + POSIX [r1] | Windows NT ACLs + POSIX `†` | Windows DACL only, standalone servers only; SACL planned [2] | POSIX / NTFS-style via Samba [4] | POSIX `†` + S3 IAM [6] | POSIX | POSIX and NFSv4 ACLs `†` |
| ID mapping | Y: idmap_ad / idmap_rid style [r1] | Y (idmap backends) `†` | No† | Via Samba [4] | No | n/a | n/a |

| Feature | TrueNAS | OMV | Nextcloud | Taildrive | Chimera | RustFS |
|---|---|---|---|---|---|---|
| Local users | Y† | Y† | Y† | No (Tailscale identity) [13] | ? (guest in examples) [14] | Y: IAM [15] |
| LDAP | Y† | Y† (plugin `†`) | Y† | No | No | ? |
| AD join | Y† (also IPA, LDAP; AUTORID idmap removed in 25.10, migrated to RID [10]) | Y† (via Samba, manual) | Y† (LDAP/AD user backend) | No | No | No |
| Kerberos | Y† | Y† | Y† (via SSO apps) | No | ? | No |
| OIDC | ? | No | Y† (app) | No | No | Y (incl. Entra roles claim) [15] |
| SAML | ? | No | Y† (app) | No | No | ? |
| RBAC | Y† | Limited† | Y† (groups, admin delegation) | Y: tailnet policy grants, ro/rw [13] | No | Y: IAM policies, multi-tenancy [15] |
| ACL model | POSIX + NFSv4 + Windows (ZFS acltype) `†` | POSIX ACL `†` | App-level share ACLs | Tailnet grants, folder-level [13] | None documented [14] | S3 IAM policy |
| ID mapping | Y† (idmap rid/ad) [10] | ? | n/a | n/a | ? | n/a |

| Feature | EFS | FSx Win | FSx ONTAP | FSx OpenZFS | S3 | S3 File GW | OCI FSS | OCI OS |
|---|---|---|---|---|---|---|---|---|
| Local users | POSIX uid/gid [16] | n/a | n/a | Unix perms [19] | IAM [20] | IAM [20] | IAM (mgmt only) [21] | IAM [22] |
| LDAP | No | via AD | via AD | No | No | No† | Not documented on page [21] | n/a |
| AD join | No | Y [17] | Y [18] | No | No | Y† | No | No |
| Kerberos | No | Y: SMB Kerberos [17] | Y [18] | No† | n/a | n/a | Not documented [21] (AUTH_SYS only) | n/a |
| OIDC / SAML | IAM via AWS (federation `†`) | via AD | via AD | n/a | IAM federation† | n/a | IAM federation† | IAM federation† |
| RBAC | IAM policies [16] | IAM + AD [17] | IAM + AD [18] | IAM [19] | IAM [20] | IAM [20] | IAM [21] | IAM [22] |
| ACL model | POSIX [16] | Windows ACL [17] | NTFS + UNIX + NFSv4† | Unix [19] | bucket/object ACL+policy | Mapped `†` | POSIX/export options [21] | IAM policy |
| ID mapping | n/a | AD native | Y† | No | n/a | n/a | n/a | n/a |

---

## 5. Operations

| Feature | DittoFS (see T1) | Samba | KSMBD | Ceph | SeaweedFS | JuiceFS | OpenZFS |
|---|---|---|---|---|---|---|---|
| Web UI | Only in proprietary DittoFS PRO [r1] | No (SWAT removed `†`) | No | Y† (Ceph Dashboard) | Y† (basic master/filer UI) | Enterprise console `†` | No |
| CLI | Y: `dfs`, `dfsctl` [r1] | Y† (`net`, `smbcontrol`) | Y† (`ksmbd.control`) | Y: `ceph smb ...` [4] | Y† (`weed`) | Y† (`juicefs`) | Y (`zfs`, `zpool`) |
| REST API | Y: control plane, JWT [r1] | No | No | Y† (mgr REST) | Y† (admin/filer HTTP) | ? | No |
| K8s CSI / operator | Operator Y [r1]; CSI ? | No† (Samba containers `†`) | No | Y† (ceph-csi; CephFS CSI page linked [3b]) | Y: CSI + Operator [6] | Y: CSI [7] | No (via OpenEBS etc. `†`) |
| HA | Not in README (single node; multi-node planned) [r1] | Y: CTDB clustering [1] | No (CA under development) [2] | Y [4] | Y: replication [6] | Y† (depends on metadata engine) | Via pool/HA setups `†` |
| Multi-tenancy | Y† (shares/users) | Y† (shares) | Limited | Y† | Y† (IAM) | Y† | Datasets/delegation `†` |
| Audit log | ? | Y: `full_audit`; JSON audit logging [1] | No (SACL auditing planned) [2] | Y† (RGW ops log) | Y† | Y† (access log) | No |
| Metrics | Y: Prometheus [r1] | Y† | No | Y† (Prometheus module) | Y† | Y† (Prometheus) | Y† (exporters) |
| Ransomware protection | ? | No† | No | No† | No† | No | Snapshots only `†` |

| Feature | TrueNAS | OMV | Nextcloud | Taildrive | Chimera | RustFS |
|---|---|---|---|---|---|---|
| Web UI | Y† | Y [m1,11] | Y | No | No | Y: console [15] |
| CLI | Y† | Y† (`omv-*`) | Y† (`occ`) | Y† (`tailscale drive`) | No | Y† |
| REST API | Y† (JSON-RPC/WebSocket middleware) | Y† (JSON-RPC) | Y† (OCS/WebDAV APIs) | No | Y: admin REST on 8080 [14] | Y (S3, admin `†`) |
| K8s | Y† (apps) | No | Y† (Helm, community) | No | No | Helm Y; operator not mentioned [15] |
| HA | Enterprise only† | No | Y† (clustered web tier) | n/a | No | Y: distributed [15] |
| Multi-tenancy | Y† | No | Y† | tailnet | No | Y [15] |
| Audit log | Y† | Limited† | Y† (admin_audit app) | No | No | Y [15] |
| Metrics | Y† | Y† (collectd) | Y† | No | Y: Prometheus on 9000 [14] | Y [15] |
| Ransomware protection | Snapshots† | No | Y† (ransomware-protection app, UNVERIFIED) | No | No | Object Lock (WORM) [15] |

| Feature | EFS | FSx Win | FSx ONTAP | FSx OpenZFS | S3 | S3 File GW | OCI FSS | OCI OS |
|---|---|---|---|---|---|---|---|---|
| Web UI | Y (console) | Y | Y | Y | Y | Y | Y | Y |
| CLI / REST | Y | Y [17] | Y + ONTAP CLI/REST [18] | Y [19] | Y | Y [20] | Y† | Y [22] |
| K8s CSI | Y† (EFS CSI) | Y† | Y† (Trident) | Y† | Y† (Mountpoint CSI) | No | Y† | No |
| HA | Y [16] | Y: multi-AZ [17] | Y [18] | Y [19] | Y | Via VM host | Y: sync replication within AD [21] | Y |
| Audit log | Y: CloudTrail API [17] | Y: file access via Windows `†` | Y: file access auditing [18] | API audit only [19] | Y† | Y: CloudTrail [20] | Y† | Y† |
| Metrics | Y: CloudWatch [20] | Y | Y [18] | Y [19] | Y | Y [20] | Y† | Y† |
| Ransomware protection | Backup only `†` | Backup only `†` | Y†: snapshots, SnapLock WORM [18], antivirus [18] | Snapshots | Object Lock† | Via S3 | Snapshots [21] | Retention rules [22] |

---

## 6. Per-product assessment

**DittoFS (see T1).** Closest functional reference: one process serving NFSv3/4.0/4.1/4.2 and SMB 2.0.2-3.1.1 with cross-protocol lease/delegation breaks, AD/Kerberos/idmap, client-side encryption, snapshots, K8s operator, in Go/MIT [r1]. Weak spots per its own README: "Experimental, pre-1.0, no security audit," single-node metadata (BadgerDB; distributed store "planned, not yet implemented"), no S3/WebDAV/SFTP front-ends, web UI only in the PRO tier [r1]. NeroFS should treat it as a protocol-coverage and cross-protocol-semantics benchmark, not as an architecture to copy; code claims must come from T1.

**Samba.** Strengths: the de facto SMB implementation; AD DC and member, CTDB clustering, JSON audit logging, mature VFS module ecosystem; 4.25 (2026-09-24) adds experimental SMB3 persistent handles, cluster-wide rate limiting and an RGW-backed VFS module [1]. SMB over QUIC is only waiting on kernel QUIC modules in 4.23 `†` (search results, low confidence). Weaknesses: GPL-3.0 (cannot embed), C code with long CVE history `†`, no NFS, no object API, administration is config-file/`net` driven (no REST/UI). Learn: SMB feature semantics (leases, durable/persistent handles, VFS stackability), the conformance test corpus (smbtorture), CTDB-style cluster-level versioning gate ("cluster functional level") [1].

**Linux KSMBD.** In-kernel SMB3 server: 2.1/3.0/3.1.1, multichannel, SMB Direct (RDMA), encryption incl. 256-bit, compression, Kerberos [2]. Weaknesses: ACLs only DACL and only on standalone servers, no AD/DC, persistent handles, notify, continuous availability still "under development," QUIC/MSDFS/GMAC signing planned [2]; in-kernel means a bug is a kernel bug. Learn: the feature gaps it has not filled are exactly the enterprise ones (AD, CA, notify), and RDMA/multichannel are table stakes for performance-sensitive NeroFS positioning.

**Ceph (CephFS + RGW).** Strengths: unified scale-out storage with one RADOS cluster serving file, S3/Swift (RGW: STS, LDAP, multisite) and now SMB via a manager module (user or AD mode, QoS, CTDB clustering, optional persistent handles) [4,5]; NFS via Ganesha `†`. Weaknesses: heavy to operate (needs cephadm for the SMB module [4]), multi-node minimum, SMB module docs are for a development version so maturity UNVERIFIED [4]. Learn: declarative resource model (`ceph smb apply` YAML/JSON), per-share QoS, a gRPC remote-control side channel for client inspection/disconnect [4].

**SeaweedFS.** Strengths: Apache-2.0 Go, many front-ends from one stack (S3 incl. IAM/STS with OIDC/LDAP, WebDAV, SFTP, HDFS, FUSE on three OSes), EC for warm data, cloud tier, AES256-GCM at rest, CSI + Operator [6]. Weaknesses: no SMB and no NFS listed on its feature page [6]; enterprise-only features (self-healing, custom EC) [6]. Learn: tiered hot-replicated/warm-EC lifecycle, filer-level encryption, open-core boundary: it ships real S3 IAM in OSS and holds back self-healing/EC tuning.

**JuiceFS.** Strengths: Apache-2.0, POSIX/HDFS/S3-compatible, CSI, LZ4/Zstd, encryption at rest and in transit, flock/fcntl locks, pluggable metadata (Redis, MySQL, TiKV, SQLite) [7]; Trash in both editions [8]. Weaknesses: requires FUSE client everywhere; no native SMB/NFS server; Enterprise adds distributed cache, proprietary metadata engine, tokens [8]. Learn: pluggable metadata-engine abstraction and the chunk/slice-over-object-store model; the open-core split (caching and auth in paid edition).

**OpenZFS.** Strengths: end-to-end checksums, snapshots/clones, native encryption, compression, fast dedup (2.3), RAIDZ expansion (2.3), quotas incl. default user/group/project quotas (2.4) [9]. Weaknesses: CDDL (not GPL-compatible for kernel linking `†`), 2.4.0 had a bumpy start with encryption and block-cloning issues [9], not a network protocol server. Learn: NeroFS needs either a ZFS-class integrity story or to delegate it; its failure modes (block cloning bugs) show the cost of rushing copy-on-write features.

**TrueNAS (SCALE / Community).** Strengths: ZFS appliance with SMB (multichannel in Feb-2026 features table), NFS (NFS-over-RDMA Enterprise since 25.04), NVMe-oF (TCP in Community, RDMA Enterprise) in 25.10, preset-based SMB shares, apps platform [10]. Weaknesses: protocol servers are Samba/kernel NFS bolted behind a middleware, enterprise features gated (NFS RDMA, HA) [10]. Learn: preset-based SMB share templates, and which features users accept behind a paid wall.

**OpenMediaVault.** Strengths: GPL-3 Debian NAS with plugin ecosystem, SMB, NFS v3/v4, (S)FTP, rsync; OMV 8 on Debian 13 [11]. Weaknesses: aimed at home/small office per its own description [m1]; no enterprise identity story evident. Learn: the plugin model (omv-extras) and ease-of-install bar for the small-site segment.

**Nextcloud.** Strengths: very large ecosystem, WebDAV-based sync, external storage, apps for LDAP/SSO/versions/trash/ransomware-protection `†`. Weaknesses: AGPL-3.0, PHP, not a general NFS/SMB server; throughput and metadata scale limited `†`. Learn: end-user collaboration/sync UX and app-store extensibility; NeroFS should integrate (WebDAV/S3 external storage) rather than compete.

**Tailscale Taildrive.** Strengths: zero-config, identity-based sharing over the tailnet via WebDAV, ACL via grants (`rw`/`ro`) in the policy file [13]. Weaknesses: alpha status, no ability to share from iOS/Android, Windows WebDAV 50 MB limit by default, rclone version caveats [13]. Learn: policy-as-code sharing tied to identity is attractive; WebDAV-over-private-network is a low-friction client story for NeroFS.

**Chimera NAS.** Closest architectural cousin: userspace io_uring VFS serving NFS3/4, SMB2/3 (optional multichannel), S3, optional RDMA, plus a raw block-device backend (`diskfs`) and Prometheus/REST [14]. Weaknesses: README says "experimental"; auth undocumented, guest by default; no release; LGPL-2.1 C [14,m1]. Learn: io_uring + RDMA userspace design and a VFS-module abstraction (memfs/linux/diskfs), and that no mature release of this class of server was found in this matrix.

**RustFS.** Strengths: Rust, Apache-2.0, S3 with versioning, Object Lock, bitrot healing, site replication, ILM tiering, SSE+KMS (Vault/AWS), OIDC/IAM/multi-tenancy, console, Helm; WebDAV/FTPS default, SFTP/Swift opt-in [15]. Weaknesses: S3 only (no SMB/NFS evident), S3 Tables and MinIO-disk compatibility are Preview, "compatibility tracked, not guaranteed," default credentials `rustfsadmin` [15]. Learn: Rust object-store feature bar and its honest per-feature Available/Preview table; a possible backend or peer, license-compatible.

**AWS (EFS, FSx, S3, Storage Gateway).** EFS: NFSv4.0/4.1, elastic, no Windows [16]. FSx Windows: SMB 2.0-3.1.1, AD, VSS backups, KMS [17]. FSx ONTAP: NFS+SMB+iSCSI+NVMe, snapshot/clone/SnapMirror, dedup/compression, tiering, SnapLock, antivirus, file access auditing [18]. FSx OpenZFS: NFS v3-4.2, S3 access points on volumes, quotas, no SMB [19]. S3 File Gateway: NFS 3/4.1 and SMB 2/3 in front of S3 [20]. Weaknesses: lock-in, cost, no on-prem sovereignty, EFS lacks SMB/Windows. Learn: the target feature checklist for "enterprise file": snapshots, clones, replication, antivirus hooks, WORM, audit, KMS; and the S3 File Gateway pattern (cache + sync to object store).

**Oracle Cloud (File Storage, Object Storage).** FSS: NFS (v3 documented [21]; v4 UNVERIFIED), AUTH_SYS, snapshots, 5-way replicated erasure-coded storage, per-file keys, TLS in transit, no SMB [21]. Object Storage: S3 compat API, Swift, versioning, lifecycle, replication, retention rules, AES-256 [22]. Weaknesses: no SMB, no documented Kerberos/LDAP for FSS [21]. Learn: per-file encryption keys with key destruction on delete is a clean crypto-erase design.

---

## 7. Gaps no product fills well (differentiation opportunities for NeroFS)

Evidence-based; each line says which sources back the claim.

1. **One mature, self-hosted, memory-safe server speaking SMB3.1.1 + NFSv4.2 + S3 + WebDAV + SFTP over one namespace.** In this matrix, the SMB+NFS single-process products are DittoFS (README: experimental, no S3/WebDAV/SFTP [r1]) and Chimera (experimental, no release [14,m1]). SeaweedFS/RustFS cover S3/WebDAV/SFTP but not SMB/NFS [6,15]. Samba/ksmbd have no NFS or S3 [1,2]. Ceph covers all of SMB/NFS/S3 but needs a multi-node cluster and cephadm [4,5].
2. **Single-node/small-cluster enterprise identity**: AD join + Kerberos + idmap + OIDC/SAML + RBAC in a lightweight server. Samba has AD but no OIDC/REST; ksmbd's AD/CA is under development [2]; RustFS has OIDC but no SMB/AD [15]; DittoFS has AD/Kerberos but OIDC/SAML unknown [r1]. Gap: AD **and** OIDC in one product.
3. **Cross-protocol ACL fidelity** (NFSv4 ACL <-> Windows SD <-> POSIX with lease/delegation coordination). Only DittoFS claims this [r1] and ksmbd explicitly limits ACLs [2]; verify via T1 before claiming it as a gap.
4. **Memory-safe SMB server.** Samba (C), ksmbd (kernel C), Chimera (C) are all C [m1,2]; the Rust SMB candidate in repo-metadata (`rocketsmbd`, MIT, 5 stars, v1.4.1) is tiny [m1] and unassessed.
5. **Ransomware/immutability at the file protocol level** (WORM + anomaly detection + snapshot lock for SMB/NFS). Only ONTAP (SnapLock, antivirus) [18] and object-lock S3 (RustFS [15], OCI retention rules [22]) offer immutability; OSS file servers in the matrix list none (Nextcloud's app UNVERIFIED).
6. **Audit log as a first-class, protocol-neutral feature**: ksmbd has none (SACL planned) [2]; Samba has audit modules [1]; no OSS NFS/S3 server audited uniformly. DittoFS: unknown.
7. **Modern ops surface out of the box (REST API + web UI + K8s operator + Prometheus) in the open-source tier.** DittoFS keeps the web UI proprietary [r1]; JuiceFS and SeaweedFS keep advanced items in paid editions [6,8]; Samba/ksmbd have no API.
8. **Built-in data integrity (end-to-end checksums, scrub/heal) without requiring ZFS.** Only ZFS [9] and RustFS (bitrot, objects only) [15] offer it; Samba/NFS servers delegate to the underlying FS.
9. **SMB multichannel + SMB Direct + NFS-over-RDMA in userspace**: ksmbd does SMB Direct in-kernel [2]; Chimera has options [14]; TrueNAS gates NFS/RDMA to Enterprise [10]. No OSS userspace server demonstrated all three (UNVERIFIED for Chimera).
10. **Tiered file semantics onto S3 with snapshots/versioning/recycle bin visible to SMB and NFS clients** (S3 File Gateway-style, but self-hosted and open): AWS offers it only as a gateway to S3 [20]; DittoFS has S3 block store but no file-level versioning [r1].

---

## 8. Licensing notes (not legal advice; confirm with counsel)

Premise: NeroFS is a proprietary or open-core product, written in Rust.

| Project | License | Reuse of code in a proprietary/open-core product |
|---|---|---|
| DittoFS | MIT [m1] | Yes, with copyright notice kept. Note PRO UI is separate proprietary (not part of MIT repo) [r1]. |
| SeaweedFS | Apache-2.0 [m1] | Yes (notice + NOTICE file, patent grant). Enterprise parts are not in the OSS repo [6]. |
| JuiceFS | Apache-2.0 [m1] | Yes. Enterprise edition is proprietary and unavailable [8]. |
| RustFS | Apache-2.0 [m1] | Yes; best Rust reuse candidate (S3 front-end/erasure set ideas). |
| huggingface/nfsserve | BSD-3-Clause [m1] | Yes; candidate NFSv3 library (Rust). |
| rocketsmbd | MIT [m1] | Yes legally; project is tiny (5 stars), quality UNVERIFIED. |
| Chimera | LGPL-2.1 [m1] | Only as dynamically linked library or reimplementation; modifications to the library must be shared; static linking into a Rust binary triggers relinking obligations. Treat as idea source, not code source. |
| TrueNAS middleware | LGPL-3.0 [m1] | Same cautions as LGPL; Python, not useful to embed. |
| Ceph | LGPL-2.1/3.0 mix `†` (repo NOASSERTION [m1]) | Library-level reuse only (librados); do not copy code into a proprietary core. Verify per-file. |
| Samba | GPL-3.0 [m1] | No code reuse in a proprietary product; may be used as a separate process (arms-length), but its docs/behaviour can guide a clean-room implementation. Do not copy code or test fixtures without checking license. |
| Linux ksmbd | GPL-2.0 `†` | No (kernel GPL). |
| OpenMediaVault | GPL-3.0 [11] | No. |
| Nextcloud | AGPL-3.0 [m1] | No, and network use triggers source-offer duties. Integrate over WebDAV/OIDC only. |
| OpenZFS | CDDL-1.0 `†` | File-level copyleft; usable as separate module but not mixable with GPL kernel; avoid copying code. |
| Tailscale client | BSD-3-Clause `†` | Yes; coordination server is proprietary (Headscale is the OSS alternative, not examined). |
| AWS / OCI | Proprietary | No code. Public docs may be used to guide feature/behaviour design; do not copy text. |

Practical rule for NeroFS: take **behaviour and protocol knowledge** from GPL/AGPL projects (specs and conformance tests such as smbtorture/WPTS are separate artifacts; check each one's license before bundling), take **code** only from MIT/BSD/Apache projects, and keep any LGPL code behind a dynamic-link/process boundary.

---

## Footnotes and sources

Repo metadata: [m1] `research/repo-metadata.json` (GitHub API, 2026-11-29). DittoFS README: [r1] `<dittofs-v0.37.0-src>\README.md` (lines 19-90, status badge "experimental", pre-1.0 warning at lines 30-32).

1. Samba 4.25 features: https://wiki.samba.org/index.php/Samba_4.25_Features_added/changed (4.25.0 2026-09-24; 4.25.1 2026-10-23; persistent handles experimental; vfs_ceph_rgw; CTDB). Release index: https://wiki.samba.org/index.php/Samba_Features_added/changed_(by_release)
2. ksmbd status: https://docs.kernel.org/filesystems/smb/ksmbd.html
3. Ceph docs: https://docs.ceph.com/en/latest/mgr/smb/ ; 3b: https://docs.ceph.com/en/latest/cephfs/ (CSI linked; snapshots/quotas not shown on that page)
4. Ceph SMB manager module: https://docs.ceph.com/en/latest/mgr/smb/
5. Ceph RGW: https://docs.ceph.com/en/latest/radosgw/
6. SeaweedFS: https://github.com/seaweedfs/seaweedfs
7. JuiceFS intro: https://juicefs.com/docs/community/introduction/
8. JuiceFS editions: https://juicefs.com/en/blog/solutions/juicefs-enterprise-edition-features-vs-community-edition
9. OpenZFS 2.4: https://github.com/openzfs/zfs/releases/tag/zfs-2.4.0 ; https://heise.de/-11138501 ; https://www.theregister.com/2025/01/23/openzfs_23_raid_expansion/
10. TrueNAS: https://www.truenas.com/docs/scale/25.10/gettingstarted/versionnotes ; Feb-2026 table https://www.truenas.com/wp-content/uploads/2026/03/TrueNAS_Features_Table_February_2026.pdf (cited via search summary; not read directly) ; https://www.truenas.com/blog/truenas-25-10-1
11. OpenMediaVault: https://www.cnx-software.com/2025/12/26/openmediavault-8-omv8-synchrony-released-for-64-bit-x86-amd64-and-arm-arm64-platforms-only/ ; https://en.wikipedia.org/wiki/OpenMediaVault (version conflict noted)
12. Nextcloud Hub 26 Summer: https://nextcloud.com/blog/nextcloud-hub26-summer/ ; admin manual https://docs.nextcloud.com/server/latest/admin_manual/ (no feature detail returned)
13. Taildrive: https://tailscale.com/kb/1369/taildrive
14. Chimera: https://github.com/chimera-nas/chimera
15. RustFS: https://github.com/rustfs/rustfs
16. AWS EFS: https://docs.aws.amazon.com/efs/latest/ug/whatisefs.html
17. FSx for Windows: https://docs.aws.amazon.com/fsx/latest/WindowsGuide/what-is.html
18. FSx for ONTAP: https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/what-is-fsx-ontap.html
19. FSx for OpenZFS: https://docs.aws.amazon.com/fsx/latest/OpenZFSGuide/what-is-fsx.html
20. S3 File Gateway: https://docs.aws.amazon.com/filegateway/latest/files3/what-is-file-s3.html ; (EFS CloudWatch/CloudTrail integration is stated on [16]/[17] pages for FSx; EFS CloudWatch is `†`)
21. OCI File Storage: https://docs.oracle.com/en-us/iaas/Content/File/Concepts/filestorageoverview.htm
22. OCI Object Storage: https://docs.oracle.com/en-us/iaas/Content/Object/Concepts/objectstorageoverview.htm
23. Samba SMB over QUIC context (search summary, low confidence): https://www.samba.org/samba/history/samba-4.23.0.html ; https://www.snia.org/sites/default/files/2025-10/SNIA-SDC25-Boehme-Samba-2025-Enterprise-Ready.pdf

## Items for a follow-up verification pass (all marked UNVERIFIED above)

- Every `†` cell. Highest value: Samba multichannel/QUIC status; Ceph NFS (Ganesha) versions and CephFS snapshots/quotas; SeaweedFS NFS/SMB (a newer NFS gateway may exist, not on the features page); JuiceFS WebDAV/snapshot/quota edition split; TrueNAS 25.10.x current patch and S3/MinIO status; Nextcloud ransomware/SAML/OIDC; OCI FSS NFSv4 support; FSx Windows multichannel; DittoFS multichannel/audit/OIDC (T1).
- OMV current version (sources conflict).
- Whether the TrueNAS Feb-2026 features PDF lists SMB multichannel as GA (read via search summary only).

