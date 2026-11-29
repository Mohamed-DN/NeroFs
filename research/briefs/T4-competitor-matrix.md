# T4 — Competitor feature matrix (judgment + web research)

Read COMMON.md in this folder first. Output: <root>\research\raw\T4-competitor-matrix.md
Use web search and official documentation pages (vendor docs, GitHub docs folders, man pages).
Do not download large repos (Samba, Ceph) — use their official docs.

Products: Samba, Linux KSMBD, Ceph (CephFS + RGW), SeaweedFS, JuiceFS, OpenZFS, TrueNAS (SCALE/Community),
OpenMediaVault, Nextcloud, Tailscale Taildrive, Chimera NAS, RustFS, AWS (EFS, FSx for Windows/ONTAP/OpenZFS,
S3, Storage Gateway), Oracle Cloud Infrastructure (File Storage, Object Storage). DittoFS is covered by another
worker; include a DittoFS column but fill it only from <root>\research\repo-metadata.json and its README
(DittoFS source folder README.md) and mark it "see T1".

Matrix rows (feature dimensions), at least:
Protocols: SMB2, SMB3, SMB3.1.1, SMB multichannel, SMB Direct, NFSv3, NFSv4.0, 4.1, 4.2, pNFS, S3 API, WebDAV, SFTP, FUSE client.
Storage: local FS, object backend, erasure coding, replication, tiering, dedup, compression, checksums, snapshots,
versioning, recycle bin, encryption at rest, quotas, thin provisioning.
Identity: local users, LDAP, AD join, Kerberos, OIDC, SAML, RBAC, ACL model (POSIX/NFSv4/Windows), ID mapping.
Ops: web UI, CLI, REST API, Kubernetes CSI/operator, HA, multi-tenancy, audit log, metrics, ransomware protection.
Meta: language, license (SPDX), latest version + date, maintenance status, deployment model.

Cell values: Yes (Production-ready) | Exp | Planned | No | Unknown — each non-trivial cell needs a source;
put sources as numbered footnotes with URLs below the matrix. Split the matrix into several tables if wide.

Then write: (1) 1 paragraph per product: strengths, weaknesses, what NeroFS should learn from it;
(2) "Gaps no product fills well" — evidence-based list of differentiation opportunities for NeroFS;
(3) Licensing notes: which of these NeroFS can legally reuse code from in a proprietary/open-core product.
