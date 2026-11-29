# T7 — Discover additional relevant projects (mechanical search)

Read COMMON.md in this folder first. Output: <root>\research\raw\T7-more-projects.md

Already covered (do not repeat): DittoFS, Chimera, RustFS, rocketsmbd, Samba, nfsserve, Ceph, SeaweedFS,
JuiceFS, OpenZFS, TrueNAS, OpenMediaVault, Nextcloud, Taildrive, KSMBD, AWS/OCI storage services.

Find at least 25 more projects relevant to NeroFS in these buckets, using web search and project pages:
A. File/NAS servers: NFS-Ganesha, knfsd, zerofs (DittoFS benchmarks against it), sftpgo, rclone serve, Samba alternatives, any Rust SMB/NFS servers or libraries.
B. Distributed/cluster filesystems: GlusterFS, MooseFS, LizardFS, BeeGFS, Lustre, CubeFS, 3FS (DeepSeek), XtreemFS, Alluxio, Longhorn, OrangeFS.
C. Object stores: MinIO, Garage, Ozone, OpenIO, Zenko/CloudServer, Riak CS, any Rust S3 servers (s3s-based, etc.).
D. Rust storage/fs building blocks used in production: FUSE libs (fuser), Datenlord, CubeFS Rust parts, Fjall/redb users, TiKV, Databend storage, Neon pageserver (Rust), sled, Hyperlight-style isolation, Firecracker (for agent ideas), Tailscale/Headscale/NetBird/innernet for networking ideas.
E. Sync/sharing and client-side: Syncthing, Seafile, ownCloud Infinite Scale (Go), Apple File Provider samples, Android SAF samples, Cryptomator (client-side encryption).
F. Test suites: pjdfstest, xfstests, pynfs, Connectathon, smbtorture, Microsoft WindowsProtocolTestSuites, fsx, fio, mdtest, warp.

For each project: name | URL | bucket | language | license (SPDX, from the repo LICENSE or official page) |
latest version + date | activity (last commit/release date) | one line: what NeroFS can learn or reuse |
reuse verdict (code reuse OK / behavior only / tool only / avoid). Mark anything you could not verify UNVERIFIED.
GitHub API quota is nearly exhausted: use web search and the HTML project pages, not api.github.com.
Finish with a short "Top 10 most useful for NeroFS" list with reasons. Do not spawn subagents. Reply in at most 10 lines.
