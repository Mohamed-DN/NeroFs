# T7 - Additional projects relevant to NeroFS (mechanical search)

Date of research: 2026-11-29. Method: web search only (WebSearch). The GitHub API was not used.
Sources are search-result snippets and aggregator pages unless stated. Anything not confirmed on the
project's own repository or release page is marked UNVERIFIED. Version and date claims from
aggregators (versio.io, enterprisedna, lib.rs, docs.rs) are secondary evidence only.
Already-covered projects (DittoFS, Chimera, RustFS, rocketsmbd, Samba, nfsserve, Ceph, SeaweedFS,
JuiceFS, OpenZFS, TrueNAS, OpenMediaVault, Nextcloud, Taildrive, KSMBD, AWS/OCI) are not repeated,
except JuiceFS appears once as a license cross-check for Alluxio.

Columns: name | URL | bucket | language | license | latest version + date | activity | NeroFS takeaway | reuse verdict

## Table (32 projects)

| # | Name | URL | Bucket | Language | License (source) | Latest version + date | Activity | NeroFS takeaway | Reuse verdict |
|---|------|-----|--------|----------|------------------|-----------------------|----------|-----------------|---------------|
| 1 | NFS-Ganesha | https://github.com/nfs-ganesha/nfs-ganesha | A | C | LGPL (Debian copyright: LGPL-3, some GPL-3+ files; Oracle EPEL: LGPLv3+). Mirror metadata on Gitee says "Not specified" (UNVERIFIED on upstream LICENSE) | 6.5 per wiki/Debian (6.5-6~bpo13+1); newer tag not confirmed | Active (Debian packaging 2025-2026) | Reference for NFSv3/v4 export model, FSAL plugin split, and NFSv4 state handling | Behavior only (LGPL, C) |
| 2 | ZeroFS | https://github.com/Barre/ZeroFS | A, C | Rust | AGPL-3.0 (search snippet from README/crates.io; LICENSE not fetched) | crates.io 0.19.1 (2025-12-02); upd.dev mirror shows v2.0.x tags mid-2026 (UNVERIFIED which is latest) | Active | Closest architectural neighbour: S3 as backend, NFS + 9P + NBD in one process; pjdfstest and xfstests run in CI (8,662 pjdfstest cases claimed in README). Use its test matrix as a model | Behavior only (AGPL) |
| 3 | SFTPGo | https://github.com/drakkan/sftpgo | A | Go | AGPL-3.0-only for community edition; separate commercial license for Enterprise (README) | v2.7.5 (release page; year not shown in snippet, UNVERIFIED date) | Active | SFTP/FTP/WebDAV front end with virtual folders and quota/permission model; useful for NeroFS SFTP and access-control design | Behavior only (AGPL) |
| 4 | rclone (serve sftp/webdav/ftp/restic) | https://github.com/rclone/rclone | A | Go | MIT (general knowledge; license line not verified in results) UNVERIFIED | v1.76.0 (one article, 2026-11-06; GitHub "Latest" per article); v1.75.0 2026-07-31 | Very active | Multi-backend serve layer; 1.75.0 notes security fixes found by AI agents in rc and serve sftp/webdav: good test-corpus idea for protocol fuzzing | Tool only (run as test client); code reuse OK if MIT confirmed |
| 5 | s3s | https://github.com/Nugine/s3s | C (S3 framework) | Rust | Apache-2.0 (crate README) | 0.14.1 (docs.rs); lib.rs lists 0.13.0 Mar 2026 (dates disagree) | Active | Rust S3 HTTP/service layer (hyper), with s3s-fs sample backend. Candidate for NeroFS S3 protocol front end instead of hand-rolling; marked experimental by its authors | Code reuse OK (Apache-2.0, keep NOTICE) |
| 6 | MooseFS | https://github.com/moosefs/moosefs | B | C | GPLv2 (Community Edition; GitHub README). Pro edition is commercial | 4.59.2, 2026-05-18 (Wikipedia, SourceForge); Pro 5.x opened Apr 2026 | Active | Metadata-server + chunkserver split, chunk replication/goal model, trash and snapshot semantics | Behavior only (GPL) |
| 7 | CubeFS | https://github.com/cubefs/cubefs | B | Go (some Rust-free) | Apache-2.0 (awesome list and mirrors) | Conflicting: 3.5.3 (versio.io, undated) vs v2.5.2 (Go index). UNVERIFIED | Unknown; check GitHub releases | Multi-protocol (FUSE, S3, HDFS) with metadata subsystem and erasure coding ideas | Code reuse OK (Apache-2.0), but Go |
| 8 | BeeGFS | https://www.beegfs.io | B | C/C++ | Server proprietary; client GPLv2 (Wikipedia). Community Edition moved to a new BeeGFS License Agreement in Feb 2026 that restricts commercial services (beegfs.io announcement) | 8.4.1, 2026-08-19 (Wikipedia, may be stale); 8.2 announced | Active (vendor) | Useful only as an HPC performance reference; license makes it a no-go for code | Avoid (license restrictions; server proprietary) |
| 9 | Lustre | https://www.lustre.org | B | C | GPLv2 (Feb 2026 coverage; lustre.org) | 2.15.8 (2025-12-03) listed; 2.18 planned, not confirmed GA. UNVERIFIED | Active (Lustre Collective steward, 2026) | Striped layout, MDS/OSS split, and distributed lock manager ideas for NeroFS metadata scaling | Behavior only (GPL) |
| 10 | Longhorn | https://github.com/longhorn/longhorn | B | Go | Not confirmed in snippets (UNVERIFIED; expected Apache-2.0) | 1.12.0 (listed as newest; date not found); 1.11.3 patch | Active; CNCF Incubating per repo | Kubernetes block storage with replicas and snapshot/backup to S3; reference for replica rebuild and snapshot semantics | Behavior only until license is checked |
| 11 | Alluxio | https://github.com/Alluxio/alluxio | B | Java | Apache-2.0 (JuiceFS comparison page; UNVERIFIED on upstream LICENSE) | Not confirmed | Active | Caching tier between compute and object store; relevant to NeroFS cache design | Code reuse OK if Apache-2.0 confirmed (Java, low fit) |
| 12 | 3FS (Fire-Flyer File System) | https://github.com/deepseek-ai/3FS | B | C++ / Rust (client bits) UNVERIFIED | MIT (LinuxLinks, LinuxAdictos, mirror; LICENSE file not opened) | Announced 2025-02-28; no release version verified | Unknown | Chunk-engine and meta-service split on SSD + RDMA; a stripe/chunk design reference for NeroFS at scale. DeepSeek's 7.3 TB/s figure is a company claim, not benchmark | Code reuse OK if MIT confirmed (verify LICENSE) |
| 13 | Garage | https://git.deuxfleurs.fr/Deuxfleurs/garage (GitHub mirror: https://github.com/deuxfleurs-org/garage) | C | Rust | AGPL-3.0 (mirror and lib.rs component) | 2.4.1 (docs.rs); release date not confirmed | Active | Rust, self-hosted, zone-aware S3 with CRDT-style metadata: strong reference for self-hosted multi-node NeroFS | Behavior only (AGPL) |
| 14 | MinIO (community) | https://github.com/minio/minio | C | Go | AGPLv3 (repo About; third-party reports) | Community edition archived on GitHub 2026-04-25; no binaries since Oct 2025 (ItsFOSS, repo README) | Archived, read-only | Do not depend on it: upstream CE is end-of-life. Use as behavior reference for S3 API edge cases only | Behavior only; do not adopt |
| 15 | Apache Ozone | https://ozone.apache.org | C | Java | Apache-2.0 (release catalog) | 2.2.1, 2026-08-27 (release catalog); 2.2.0 and 2.1.1 (2026-06-21) also listed. Download page stale (2.1.0) | Active | Object + file namespace split (OM/SCM) on HDFS lineage; reference for namespace/block separation and snapshot defragmentation | Code reuse OK (Apache-2.0), low fit (Java) |
| 16 | fuser | https://github.com/cberner/fuser | D | Rust | MIT (README, Cargo.toml; a few examples differ) | 0.18.0 (docs.rs latest) | Maintainer no longer accepts PRs (README); forks exist (async-fuser, mountpoint-s3-fuser) | Direct building block for a FUSE client/mount of NeroFS | Code reuse OK (MIT) |
| 17 | redb | https://github.com/cberner/redb | D | Rust | Apache-2.0 OR MIT (README) | 4.1.0 / 4.3.0 / 4.4.0 pages seen; newest not settled (UNVERIFIED) | Active | Embedded pure-Rust KV store (ACID, copy-on-write B-tree): candidate metadata store for NeroFS. Fits the "data integrity first" rule | Code reuse OK (dual permissive) |
| 18 | fjall | https://github.com/fjall-rs/fjall (fork seen: github.com/beckend/fjall) | D | Rust | MIT OR Apache-2.0 (fork listing; upstream UNVERIFIED) | No version verified | Active (UNVERIFIED) | LSM-tree embedded engine: alternative to redb for write-heavy metadata or chunk index | Code reuse OK if upstream confirmed |
| 19 | TiKV | https://github.com/tikv/tikv | D | Rust | Apache-2.0 expected; TiKV-specific license NOT confirmed (UNVERIFIED) | 8.5.7 / 8.5.8 per aggregators (conflicting, UNVERIFIED) | Active (TiDB release notes 2026) | Raft + MVCC distributed KV in Rust: reference for NeroFS metadata cluster design (Raft groups, region split) | Code reuse OK if Apache-2.0 confirmed; behavior-first |
| 20 | Firecracker | https://github.com/firecracker-microvm/firecracker | D | Rust | Apache-2.0 (secondary overview; UNVERIFIED on LICENSE) | v1.16.0, 2026-06-04 (third party); directory lists v1.15.1 (2026-04-07). CVE-2026-1386 jailer symlink issue (AWS bulletin 2026-003) | Active | Isolation idea for untrusted agent or plugin code. Relevant to "Hyperlight-style isolation" bucket. Keep version pinned above the CVE fix | Tool only / code reuse OK if Apache-2.0 confirmed |
| 21 | Headscale | https://github.com/juanfont/headscale | D | Go | BSD-3-Clause (Go index; LICENSE mirror) | 0.29.7 (2026-10-30, enterprisedna; GitHub not verified); 0.29.2 (2026-07-01, opentechhub) | Active | Control-plane idea for a self-hosted mesh/zero-trust overlay for NeroFS nodes and clients | Code reuse OK (BSD-3, keep notice) |
| 22 | NetBird | https://github.com/netbirdio/netbird | D | Go | Mixed: BSD-3 root, AGPLv3 in management/, signal/, relay/, combined/ (per one source; UNVERIFIED on repo LICENSE) | v0.82.0 (2026-10-29, one source; UNVERIFIED) | Active | Mesh VPN with SSO; same role as Tailscale/Headscale. Watch the AGPL parts | Behavior only (mixed licence); avoid copying AGPL dirs |
| 23 | Netmaker | https://github.com/gravitl/netmaker | D | Go | Apache-2.0 for server/gateway/clients (one comparison; UNVERIFIED) + Pro | v1.6.0, 2026-06-12 (one comparison) | Active | Alternative WireGuard orchestration | Code reuse OK if Apache-2.0 confirmed |
| 24 | innernet | https://github.com/tonarino/innernet | D | Rust | UNVERIFIED (no reliable license found) | UNVERIFIED | Slow cadence per one source | CIDR-based WireGuard mesh in Rust; could inform CLI and peer model | Unknown; behavior only until checked |
| 25 | DatenLord | https://github.com/datenlord/datenlord | D | Rust (UNVERIFIED) | UNVERIFIED (not found) | UNVERIFIED | UNVERIFIED | Cloud-native SDS with FUSE-based cache; only forks were found in search, so the upstream was not verified | Unknown: do not use until verified |
| 26 | Syncthing | https://github.com/syncthing/syncthing | E | Go | MPL-2.0 (README mirror; file-level copyleft) | 2.1.7 (2026-10-21, enterprisedna); 2.1.5 (versio.io). Conflicting | Active | Block-exchange and version-vector sync design; reference for NeroFS sync and conflict handling | Behavior only (MPL file-level obligations if copied) |
| 27 | Seafile | https://github.com/haiwen/seafile | E | C / Python | Server core AGPLv3; Seahub (web UI) Apache-2.0; Pro is proprietary (GitHub wiki, Seafile blog). Wikipedia still says GPLv2 (stale) | 13.0.25, 2026-07-13 (Wikipedia; UNVERIFIED) | Active | Content-defined chunking, library/block model and dedup: reference for NeroFS sharing and version model | Behavior only (AGPL) |
| 28 | Cryptomator | https://github.com/cryptomator/cli, https://cryptomator.org | E | Java | AGPLv3 (CLI and cryptofs; dual-licensed with commercial option) | Desktop 1.17.0 to 1.19.x RC (conflicting; UNVERIFIED stable) | Active | Client-side encryption vault format (format 8 in CLI). NeroFS must not invent its own crypto (AGENTS.md "No custom cryptography"); use as a model for file-name and content encryption design | Behavior only (AGPL) |
| 29 | pjdfstest | https://github.com/pjd/pjdfstest | F | C / sh | BSD-style (FreeBSD copy: BSD 2-clause; the upstream repo LICENSE not opened, aggregator says "other") | No version (UNVERIFIED) | Maintained in FreeBSD tree | POSIX metadata conformance; must-run for NeroFS NFS/SMB/POSIX gates | Tool only (run it; do not copy code) |
| 30 | xfstests (fstests) | https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git | F | C / sh | GPL-2.0 (LICENSES/ directory via mirror; SPDX conversion 2018) | Current tag UNVERIFIED | Maintained (Zorro Lang per 2023 MAINTAINERS patch) | Broadest Linux fs test suite; use over NFS and FUSE mounts | Tool only |
| 31 | pynfs | https://github.com/ffilz/pynfs | F | Python | COPYING file in ffilz/pynfs (exact licence text not confirmed; forks show GPL-2+ headers) | No version (UNVERIFIED) | Maintained by Frank Filz (UNVERIFIED current) | NFSv4.0/4.1 conformance tests; required for NFS front end gates | Tool only |
| 32 | Windows Protocol Test Suites | https://github.com/microsoft/WindowsProtocolTestSuites | F | C# | MIT (repo license section and forks) | 4.21.9.0 release tag (date UNVERIFIED) | Active | SMB2/SMB3 and other MS-* conformance tests against a server under test. Smbtorture replacement was NOT found; this is a closest alternative only | Tool only (MIT, can be run) |

Additional names checked only in passing (not counted as 25+): Connectathon NFS tests (old 2004 suite, trademark notice; license not found) and fio/mdtest/warp were not searched.

## Not searched (T7 scope items left open)

- GlusterFS, LizardFS, OrangeFS, XtreemFS (bucket B): not searched in this run.
- OpenIO, Zenko/CloudServer, Riak CS (bucket C): not searched in this run.
- Neon pageserver, Databend storage (bucket D): not searched in this run.
- Apple File Provider samples, Android SAF samples (bucket E): not searched in this run.
- smbtorture current status (bucket F): not confirmed; WPTS was the only SMB test suite confirmed.
- fsx, fio, mdtest, warp (bucket F): not searched in this run.
- Rust SMB server libraries beyond rocketsmbd (bucket A): not searched in this run.

## Top 10 most useful for NeroFS

1. pjdfstest (29): mandatory POSIX metadata gate for every NeroFS protocol front end.
2. xfstests (30): broadest Linux fs regression suite; run over NFS and FUSE mounts.
3. pynfs (31): NFSv4.0/4.1 conformance gate for the NFS front end.
4. ZeroFS (2): closest architecture: S3-backed, NFS + 9P + NBD, CI with pjdfstest and xfstests. Behavior reference only (AGPL).
5. s3s (5): Apache-2.0 Rust S3 HTTP layer; candidate to avoid hand-writing S3 protocol parsing.
6. redb (17): Apache/MIT embedded Rust KV for NeroFS metadata; fits the integrity-first rule.
7. fuser (16): MIT FUSE binding for a NeroFS mount client (note: no new PRs accepted upstream).
8. Garage (13): Rust self-hosted S3 with multi-node replication; direct design reference for the self-hosted goal.
9. TiKV (19): Raft/MVCC reference for a distributed metadata layer (license needs confirmation).
10. Windows Protocol Test Suites (32): MIT SMB2/3 conformance harness; the only SMB conformance suite confirmed in this run.

## Concerns

- MinIO CE is archived (2026-04-25) and ships source only: do not depend on it.
- BeeGFS license changed in Feb 2026 and restricts commercial use: avoid code reuse.
- Many "latest version" values conflict across aggregators. Every version marked UNVERIFIED must be checked on the project's GitHub releases page before it is cited as fact.
- Several license claims (TiKV, Longhorn, Alluxio, 3FS, rclone, Firecracker, Netmaker, innernet, DatenLord) come from secondary sources. Check the LICENSE file before any code reuse.
- ZeroFS, Garage, SFTPGo, Seafile, Cryptomator and MinIO are AGPL: behavior and design only, no code copy, per AGENTS.md licence rules.
- Firecracker CVE-2026-1386 (jailer symlink) is relevant to any isolation plan: pin a fixed version.
- Smbtorture replacement and a Rust SMB server beyond rocketsmbd are still gaps.
