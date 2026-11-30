# NeroFS — Rust Technology Evaluation

> Status: **Proposed** (Phase 0, 2026-11-29). Versions and licenses from the crates.io API and
> repository LICENSE files on 2026-11-29 (research report T3). The metadata engine is decided by the Phase 1 spike (redb 5, ADR-0004, amendment 2026-11-30); other
> performance-dependent choices stay provisional until the Phase 1 spikes (`BENCHMARK_STRATEGY.md` §5).

## 1. Decisions and why

| Area | Choice | Why | Rejected / deferred, and why | Status |
|---|---|---|---|---|
| Language | Rust stable, edition 2024 | spec §5; memory safety at protocol edges | — | Accepted (spec) |
| Async runtime (network, control plane) | **tokio** multi-thread | every needed building block targets it (rustls, axum, tonic, russh, dav-server, s3s, openraft, turmoil); portable; actively released (1.54.1, 2026-10-21) | glommio (last release 2024-03, Linux-only), monoio (2024-08), tokio-uring (2024-05): stale and force state sharding; compio: maintained and cross-platform but 0.x with a small ecosystem — keep as a candidate for a later data-path experiment | Provisional (ADR-0003) |
| Storage I/O | `IoBackend` trait: **blocking thread pool** default + **io_uring** (raw `io-uring` 0.7.x on dedicated threads) opt-in on Linux | spec requires operation without io_uring; distro kernels and container policies may disable io_uring (UNVERIFIED per distro, to check) | A runtime-wide io_uring bet | Provisional (ADR-0003), benchmark decides default |
| Crypto | **aws-lc-rs** as the single provider (via rustls and directly for SMB3 AES-GCM/CMAC, SigV4 HMAC) | rustls default, FIPS build option (certificate status must be checked before any compliance claim), actively released | ring: no release in ~20 months; NTLM needs MD4/MD5 → NTLM gated behind a feature, off in FIPS builds | Proposed |
| TLS | rustls 0.23 | memory-safe, pluggable provider | OpenSSL bindings | Proposed |
| Metadata engine | **spike between redb, RocksDB and SQLite (rusqlite)** behind `MetadataEngine` | see `METADATA_ENGINE_DESIGN.md` | sled (alpha for years) | **redb 5 chosen** by the spike (ADR-0004, amendment 2026-11-30, `plan/phase-1/reports/metadata-engine-spike.md`) |
| Consensus (Phase 6) | openraft 0.10 | maintained, async, used in production systems | raft-rs (crate release stale since 2023) | Deferred |
| Checksums / content hash | BLAKE3 (integrity + dedup key); CRC32C for journal records | fast with SIMD; DittoFS precedent | xxHash3 (BSL-1.0, fine) for non-crypto hot paths if profiling shows need; SHA-256 in FIPS builds | Proposed |
| Compression | zstd (C libzstd binding) and lz4_flex (pure Rust) | standard, per-chunk | — | Proposed |
| Chunking | fastcdc 5.x | maintained, matches DittoFS FastCDC params for comparability | — | Proposed |
| Erasure coding (Phase 6) | reed-solomon-simd | maintained; used by RustFS | reed-solomon-erasure (unmaintained since 2022) | Deferred |
| Object-store client | object_store (simpler, 117M dl) first; opendal if more backends are needed | fewer moving parts | aws-sdk-s3 only for tests (heavy compile) | Proposed |
| S3 server layer | **s3s** (Apache-2.0) | trait-based, SigV4 included, used by RustFS | writing SigV4/XML from scratch | Proposed (Phase 5) |
| WebDAV | **dav-server** (Apache-2.0) | filesystem trait; lock support must be checked for Windows/macOS clients | — | Proposed (Phase 5) |
| SFTP | russh (Apache-2.0) + russh-sftp (license to verify) | maintained, pure Rust | — | Proposed (Phase 5), license check first |
| SMB wire types | evaluate **smb-msg / smb-dtyp / smb-fscc** (MIT, 0 `unsafe`, client project) for message structs; server state machines are NeroFS-owned | saves parser work, safe binrw parsing | rocketsmbd (MIT, single maintainer, own VFS, Linux-only): study only; gfeh-smb: AGPL, avoid | Proposed (Phase 3 spike) |
| NFS | NeroFS-owned ONC RPC/XDR + NFSv3; study nfsserve / nfs3_server (BSD-3) for structure | nfsserve has no COMMIT, LINK, MKNOD, NLM, NFSv4 and no tests | depend on nfsserve as-is | Proposed |
| Kerberos / GSS | spike: **sspi** (pure Rust, acceptor side UNVERIFIED) vs **libgssapi** (system MIT/Heimdal, acceptor supported by the C library) | highest-risk area (T3 risk 1); no Rust RPCSEC_GSS server crate exists | writing Kerberos ourselves | Open (Phase 3 ADR) |
| LDAP | ldap3 | async, TLS | — | Proposed |
| HTTP / REST | axum + utoipa (OpenAPI generation; to evaluate) | tokio-native | — | Proposed |
| gRPC (cluster, agent) | tonic | — | — | Deferred |
| Observability | tracing + opentelemetry (OTLP) + prometheus-client | standard; DittoFS has no tracing (T1) | — | Proposed |
| Testing | proptest, loom, turmoil, cargo-fuzz (libfuzzer-sys), cargo-mutants | see `TESTING_STRATEGY.md` | — | Proposed |
| Allocator | system allocator first; mimalloc/jemalloc only if profiling shows benefit | avoid premature C dependency | — | Proposed |
| Build | LTO (thin) for release, PGO evaluated in Phase 7 | measurable later | — | Deferred |

## 2. Answering the spec's technology list (§5)

| Technology | Position |
|---|---|
| Tokio | Adopted for network/control plane |
| Monoio, Glommio | Not adopted: stale releases, Linux-centric, state-sharding cost |
| Compio | Watch list; candidate for a data-path experiment |
| io_uring | Opt-in storage backend on Linux; never required |
| Thread-per-core | Not for v1; revisit with benchmark evidence on the SMB/NFS data path |
| NUMA-aware allocation | Phase 7 tuning on multi-socket hardware, only with measurements |
| Zero-copy I/O | `bytes::Bytes` end to end in parsers; `sendfile`/`splice` for unencrypted NFS READ where measured useful; encrypted SMB cannot be zero-copy |
| SIMD | via BLAKE3, CRC32C, reed-solomon-simd, zstd — no hand-written SIMD |
| Hardware crypto | AES-NI / ARMv8 CE through aws-lc-rs |
| RDMA | Phase 6+: NFS over RDMA and SMB Direct need verbs (rdma-core FFI); scoped only after TCP paths are correct |
| SMB Multichannel | Phase 5 (after single-channel conformance) |
| SMB Direct | Phase 6+, with RDMA |
| PGO / LTO | LTO from Phase 1 release profile; PGO Phase 7 |

## 3. Dependency policy

- New dependency checklist: license (NeroFS is AGPL-3.0-only; allowed without review: MIT,
  Apache-2.0, BSD-2/3, ISC, Zlib, CC0, BSL-1.0, Unicode, MPL-2.0; allowed after review: LGPL,
  GPL-3.0, AGPL-3.0), last release < 12 months or a clear owner, `unsafe` count reviewed,
  transitive tree size, MSRV.
- `cargo deny` denies GPL-2.0-only, CDDL-1.0, SSPL-1.0, BUSL-1.1 and unknown licenses (incompatible
  with AGPL-3.0); copyleft crates such as `gfeh-*` or `zerofs_nfsserve` (AGPL) are compatible but
  need review (`LICENSE_COMPLIANCE.md` §2–3).
- Pre-1.0 crates are pinned with `=` versions in `Cargo.toml` and upgraded on a monthly cadence.

---

# Appendix — research report T3 (candidate projects and crate table)
Date of research: 2026-11-29. Sources: source zips of default branches downloaded to `<research-download-dir>\` (rf2 = rustfs main, nfs = nfsserve main, rk = rocketsmbd main, ch = chimera main, smbrs = smb-rs main), crates.io API (queried 2026-11-29), repo-metadata.json. Nothing was built or run; all "implemented" claims are from reading source, not executing it. Test counts are `#[test]`/`#[tokio::test]` grep counts, not pass rates.

Status labels are used as defined in COMMON.md.

---

## Part A - Candidate projects

### A1. rustfs/rustfs - S3 object store (Apache-2.0)

| Item | Finding | Evidence |
|---|---|---|
| License | Apache-2.0. Root LICENSE is Apache 2.0 text; workspace `license = "Apache-2.0"`; no per-crate license override found in any non-vendor Cargo.toml. `vendor/hyper` and `vendor/openidconnect` are vendored forks carrying their own LICENSE (hyper's is MIT, "Sean McArthur"; openidconnect license not read - UNVERIFIED). | `rustfs-main/LICENSE`, `Cargo.toml`, `vendor/*/LICENSE` |
| Version / activity | GitHub release 1.0.7 (2026-11-26); Cargo workspace on main says 1.0.5 (main is not tagged at 1.0.7 in the zip - mismatch unexplained); pushed 2026-11-29; 36,636 stars; not archived. crates.io `rustfs`, `rustfs-ecstore`, `rustfs-protocols` are at 1.0.1 (2026-10-03), i.e. crates.io lags main by several releases. | repo-metadata.json; crates.io API |
| Size | 2,854 .rs files, about 2.36M lines, 59 workspace crates, edition 2024, MSRV 1.99.0. | grep/count on zip; `Cargo.toml` |
| Quality signals | `unsafe ` occurrences: 327. Test attributes: 28,975. About 80 GitHub workflow files (CI, fuzz, coverage, minio-interop, s3-tests, heal, fault-tolerance, windows-filesystem). | `.github/workflows/` listing |
| Protocols actually present | S3 (core product, using `s3s` from a git rev, not crates.io: `s3s = { git = ".../s3s-project/s3s", rev = 5761ddf }`), plus in `crates/protocols/src/`: **FTPS** (libunftp), **SFTP** (russh + russh-sftp), **WebDAV** (dav-server), **Swift API**. All backed by an S3-style `storage_api`, i.e. they are gateways onto objects, not POSIX file semantics. **No SMB, no NFS** found. README marks Swift/SFTP as opt-in cargo features. | `crates/protocols/Cargo.toml`, `crates/protocols/src/{sftp,ftps,webdav,swift}/` |
| Architecture | tokio (1.54.1), hyper, rustls with aws-lc-rs; erasure coding via `reed-solomon-simd` 3.1.0 in `ecstore`; metadata via rmp/rmp-serde (MessagePack xl.meta-style files); distributed mode, heal, scanner, replication, lifecycle, KMS, IAM. Layered binary crate (`rustfs/src/`). | root `Cargo.toml`; `ARCHITECTURE.md` |
| Embedded use | `rustfs/src/embedded.rs` exposes `RustFSServerBuilder` ("Embedded RustFS server for integration testing", in-process S3 endpoint). `[lib] name="rustfs"` exists. This is documented for tests, not as a supported production library API. Library crates (`rustfs-ecstore`, etc.) are published on crates.io but are internal-structure crates with no API stability promise stated (UNVERIFIED whether any promise exists elsewhere). | `rustfs/src/embedded.rs:15-40`, `rustfs/Cargo.toml` |
| Status | S3 core, distributed, FTPS/WebDAV, SFTP, Swift marked "Available" by README (README claim; backed by CI workflow names, not independently run). Label: **Experimental** (project claims S3 "Available"; version 1.0.x is about 2 months old at the 1.0 mark, README mentions `1.0.0-beta.11`, so field history is short) until independently validated by NeroFS. | README lines 51-75, 204 |

**Verdict: study only (plus optionally a sidecar/service).** Reasons: (1) it is a whole distributed storage system with its own on-disk format and erasure-coded layout - NeroFS's metadata/VFS model (POSIX-like multiprotocol) is different, and its protocol crates are object-gateway shims; (2) 2.4M LOC, MSRV 1.99/edition 2024, and a git-pinned `s3s` fork make it a heavy dependency; (3) crates.io versions lag main. License is permissive (Apache-2.0), so copying ideas, reading `ecstore`/heal/bitrot code and even forking pieces is legally fine for a proprietary/open-core product (retain notices; Apache-2.0 patent clause). As an S3 front end for NeroFS it is not usable as a thin library; for S3 prefer `s3s` (crates.io) over a fixed VFS trait.

### A2. huggingface/nfsserve - NFSv3 server library (BSD-3-Clause)

| Item | Finding | Evidence |
|---|---|---|
| License | BSD-3-Clause, "Copyright (c) 2023, XetData" - matches Cargo.toml. | `nfsserve-main/LICENSE`, `Cargo.toml` |
| Version / activity | crates.io 0.11.0 (2026-04-01), 1.6M downloads; repo pushed 2026-10-20; 775 stars. | crates.io; repo-metadata.json |
| Size | 19 .rs files, 5,753 lines; deps: tokio (net, io-util, sync, fs, rt), async-trait, byteorder, tracing, anyhow. | `Cargo.toml` |
| MOUNT | MOUNT v3 only: NULL, MNT, DUMP (enum present but **not routed** in `handle_mount` match: only NULL/MNT/UMNT/UMNTALL/EXPORT are dispatched), UMNT, UMNTALL, EXPORT. | `src/mount_handlers.rs:29-53` |
| NFSv3 procedures dispatched | NULL, GETATTR, LOOKUP, READ, FSINFO, ACCESS, PATHCONF, FSSTAT, READDIR, READDIRPLUS, WRITE, CREATE, SETATTR, REMOVE, RMDIR (routed to the remove handler), RENAME, MKDIR, SYMLINK, READLINK. **Missing: COMMIT, LINK, MKNOD** - they fall to `warn!("Unimplemented message")` + PROC_UNAVAIL. | `src/nfs_handlers.rs:130-154` |
| Portmap | portmap module exists (`portmap.rs`, `portmap_handlers.rs`); procedure coverage not read in detail - UNVERIFIED. | `src/lib.rs:12-13` |
| NFSv4 | **No.** No v4 program handling; README states "More things in Mount Protocol and NFS Protocol has to be implemented" and calls itself "incomplete but very functional". Version mismatch replies via `prog_mismatch_reply_message`. | `src/nfs_handlers.rs:127`; README |
| Locking / auth | No NLM (clients must mount `nolock`, per README mount lines). RPC auth: AUTH_NULL / AUTH_UNIX parsed (`auth_flavor`), no RPCSEC_GSS/Kerberos. | DittoFS: `src/rpc.rs:94-111`; README |
| VFS abstraction | Trait `NFSFileSystem` (`src/vfs.rs`), fileid-based (inode-number style) async trait using `async_trait`; examples `demo.rs`, `mirrorfs.rs`. | `src/vfs.rs`; `examples/` |
| Quality | `unsafe`: 1 real occurrence (`vfs.rs:53`; the other grep hit was a comment). **Test count: 0** (`#[test]`). CI present (fmt, build/test linux), inherited from xet-core workflow naming. | grep; `.github/workflows/ci.yml` |

Forks noted on crates.io: `nfs3_server` 0.11.1 (BSD-3-Clause, Vaiz/nfs3, 2026-10-21), `nfs-mamont` 0.4.0 (MIT, "complete MOUNT and NFSv3 stack, pluggable VFS", only 182 downloads, hand-written RPC/XDR), `zerofs_nfsserve` 0.19.1 (**AGPL-3.0**, avoid), `nfs-v3`/`nfs-v4`/`nfs-mount` 1.3.1 (wire types only, from the nfswolf pentest toolkit family; license not verified). Ethical/license note: `nfswolf` is a red-team toolkit; not relevant.

**Verdict: fork or study only. Do not depend as-is.** It is NFSv3-only, no COMMIT (significant: write durability semantics rely on COMMIT/stable-how), no LINK/MKNOD, no NLM, no v4, zero tests. BSD-3-Clause makes forking trivial for proprietary use (keep notice). Since the product needs NFSv4.x eventually and DittoFS-class feature parity, its realistic value is as a compact reference for RPC/XDR framing and the fileid-based VFS shape. A NeroFS-owned RPC/XDR layer (possibly generated from .x files) is likely better.

### A3. glennswest/rocketsmbd - SMB2/3 server (MIT)

| Item | Finding | Evidence |
|---|---|---|
| License | MIT, "Copyright (c) 2026 Glenn West". | `rocketsmbd-main/LICENSE`, `Cargo.toml` |
| Version / activity | Release v1.4.1 (2026-10-06); Cargo.toml on main says 1.4.0 (CHANGELOG has `[Unreleased]` with Kerberos etc.); pushed 2026-11-21; 5 stars; single author as far as the repo shows (UNVERIFIED: contributor list not checked). First release v0.4.0 on 2026-06-10, v1.0.0 2026-06-11, i.e. the whole history spans about 6 months. Crate listed on crates.io per README badge (not queried). | CHANGELOG.md; repo-metadata.json |
| Size | 33 .rs files, 16,174 lines. Main files: `smb2/handlers.rs` 3,093, `smb2/mod.rs` 2,684, `uring.rs` 1,595. | file listing |
| Dialects | 2.0.2 (0x0202), 2.1 (0x0210), 3.0 (0x0300), 3.0.2 (0x0302), 3.1.1 (0x0311). **No SMB1** (README says explicit SMB1-only clients rejected). | `src/smb2/handlers.rs:78` |
| Commands | All 19 SMB2 commands defined (NEGOTIATE .. OPLOCK_BREAK = 0..18). Handlers for all main ones; leases/oplocks (`lease.rs`), byte-range locks, share modes (`sharemode.rs`), change notify, IPC$ named pipes forwarded to an external RPC backend (`ipc.rs`, `pipe.rs`; srvsvc/ACL via backend, not built-in). | `src/smb2/mod.rs:21-40`; README |
| Signing / encryption | SMB2/3 signing, 3.1.1 preauth integrity, encryption AES-128/256-GCM and -CCM. RustCrypto default backend, optional OpenSSL backend for FIPS (`backend-openssl`). | `Cargo.toml`; `src/crypto*.rs`; README |
| Auth | NTLMv2 (default; uses md4/md5). Kerberos via GSS-API/SPNEGO (`src/krb5.rs`, `pac.rs`, `spnego.rs`) behind `kerberos` feature using system MIT krb5/Heimdal (`gssapi-sys`), **off by default and unreleased as of v1.4.1** (README says v1.4.0 and its packages are NTLMv2-only). Authorization per share only (valid_users etc.); all file I/O runs as one Unix service user - no per-client file identity (issue #53). | README "Status"; `Cargo.toml` features |
| Not implemented / roadmap | SMB Direct/RDMA (planned), multichannel is implemented; durable handle persistence "documented future item"; compression: no hits in `src/smb2` (grep returned no compression match - treat as Unsupported/Unknown); DFS/ACL (NT security descriptors): BENCHMARKS notes security-descriptor QUERY_INFO was unsupported at one point (now status unknown). | ROADMAP.md; docs/BENCHMARKS.md:78 |
| Architecture | Linux-only (`io-uring` crate 0.7 under `cfg(target_os="linux")`), kernel >= 5.15 per README, one ring and one thread per core, no tokio, zero-copy splice for reads, own VFS in `src/vfs.rs` (554 lines, direct POSIX fs). | `Cargo.toml`; `docs/ARCHITECTURE.md`; README "Install" |
| Quality | `unsafe`: 106 grep hits (mostly io_uring/libc). `#[test]`: 99 across modules; fuzz targets in `fuzz/` (process_frame, NTLMSSP) with `fuzz.yml`; CI: cargo test + clippy -D warnings on musl, aarch64 cross-check. Live Kerberos test file `tests/krb5_live.rs`. Interop claims vs cifs.ko and Windows Server 2025 are README claims, not verified here. | grep; `.github/workflows/` |
| Status | **Experimental** (young, single maintainer, README says "Stable 1.4" but code history is months old). | |

**Verdict: study only; possibly fork parts (MIT).** Valuable as a compact, readable Rust reference for SMB2/3 negotiate, signing, 3.1.1 preauth, encryption, leases, multichannel, and SPNEGO/NTLM/PAC parsing. Not suitable as a dependency: it is a binary with its own POSIX-only VFS and an io_uring-only runtime (Linux >= 5.15), which conflicts with a shared VFS across protocols, and NeroFS would need a different VFS interface, identity mapping (per-user), NT ACLs, durable handles. MIT permits proprietary reuse with notice. Treat all interoperability claims as UNVERIFIED until tested against Windows/macOS/Linux clients.

### A4. chimera-nas/chimera - C userspace NAS VFS (LGPL-2.1)

| Item | Finding | Evidence |
|---|---|---|
| License | LGPL-2.1 for the project (LICENSE is the LGPL 2.1 text; `LICENSES/` directory has REUSE-style texts including GPL-2.0-only, GPL-3.0-only, LGPL-2.1-only, Apache-2.0, BSD, MIT, Unlicense; `.reuse` metadata present and a `reuse-compliance.yml` workflow). **Some files may be under other licenses** (the `.gitmodules` header says Unlicense; GPL-2.0/3.0 texts being present means at least some component/tool/test files may carry those licenses - which files was NOT audited, so UNVERIFIED). Submodules: libevpl, xdrzcc, ndrzcc, specs. | `chimera-main/LICENSE`, `LICENSES/`, `.gitmodules` |
| Version / activity | No releases; pushed 2026-11-27; 82 stars. | repo-metadata.json |
| Size | About 1,144 C/H files, about 460k lines; 172 C files with "test" in the name. | count on zip |
| Protocols present in tree | NFS3 (all 22 procedures as individual files incl. COMMIT, LINK, MKNOD, plus DRC), NFS4 (many files incl. callbacks, DRC), SMB2/3 (negotiate, session setup, create, durable handles, notify, copychunk/copyoffload, oplock break, lsarpc, NTLM, GSS-API/Kerberos, signing, secure send), S3, REST, FUSE. VFS backends: linux, io_uring, memfs, memkv, sqlite, cairn, diskfs, nfs, smb. SMB compression capabilities context built in negotiate. | `src/server/{nfs,smb,s3}`, `src/vfs/` |
| Status | README: "currently in an experimental state ... none are complete." Label: **Experimental**. Documentation: "there is none beyond this README". | README "Status" |
| Architecture | C, event-driven via libevpl (io_uring/RDMA/XLIO), thread pool + RCU caches, zero-copy, dispatch/callback VFS API. | README |

**Verdict: study only; avoid linking.** The scope (NFS3+4, SMB3 with durable handles, S3 behind one VFS) is the closest functional peer to NeroFS and a very useful design reference (protocol-oriented VFS API: compound-friendly operations, handle model). But LGPL-2.1 obligations for a proprietary/open-core product: dynamic linking is allowed if users can relink/replace the library and the product's own license does not forbid reverse engineering for debugging modifications; static linking requires providing object files/relinking means. Mixed-in GPL/AGPL-style components (if any exist - unaudited) would be worse. Linking C from a Rust product also adds FFI unsafe surface and a CMake/vcpkg build. Recommendation: read for design only; do not copy code (LGPL derivative = LGPL); a clean-room approach is advisable for any ideas that reach NeroFS code. This is not legal advice - get counsel to review.

### A5. Other Rust SMB / protocol crates discovered (crates.io search 2026-11-29)

| Crate | Version / date | License | What it is | Notes |
|---|---|---|---|---|
| `smb` (afiffon/smb-rs) | 0.12.1 / 2026-09-20; ~76k dl | MIT (LICENSE.md is a copyright notice "Copyright 2025 AVIV N", MIT per Cargo.toml) | **Client** only, SMB2/3 all dialects, compression, encryption, NTLM+Kerberos via `sspi`, TCP/NetBIOS/QUIC | Workspace crates `smb-msg`, `smb-dtyp`, `smb-fscc`, `smb-rpc`, `smb-transport` (all MIT, ~118k dl). 161 .rs files, about 33k lines, **0 `unsafe`**, 62 tests, binrw-based safe parsing. **High reuse value**: `smb-msg`/`smb-dtyp`/`smb-fscc` give typed SMB2 message and FSCC structures that a server can reuse for parsing/serialization. Pre-1.0 API churn risk. Verdict: **depend as crate (for wire types, evaluate) / study**; also useful as a test client. |
| `smb2` | 0.43.2 / 2026-11-28; 124k dl | not verified | Pure-Rust SMB2/3 client with pipelined I/O | Client only; license UNVERIFIED. |
| `smolder-smb-core` | 0.4.0 / 2026-08-16 | not verified | SMB2/3 client primitives | low adoption. |
| `ixr-smb-server` | 0.5.1 / 2026-07-22; 3.9k dl | MIT | "Fork of smb-server" for internxt-cli | Server crate, small; maturity UNVERIFIED; upstream `smb-server` crate not found in search. |
| `gfeh-smb` / `gfeh-core` | 0.2.0 / 2026-08-17 | **AGPL-3.0-only** | SMB2 server over an ObjectStore | **Avoid** (AGPL; tiny adoption). |
| `pavao` | 0.3.1 | not verified | Client via libsmbclient (C) | Not relevant. |
| `nfs3_server` | 0.11.1 | BSD-3-Clause | nfsserve successor/fork (Vaiz/nfs3) | Worth a look if NFSv3 fork base; maintained 2026-10-21; contents not audited here. |
| `nfs-rs` | 0.13.2 / 2026-11-25 | not verified | async NFS client, v3 + experimental v4.0/4.1/4.2 | Useful as **test client**. |
| `dav-server` | 0.12.0 / 2026-11-09 | Apache-2.0 | WebDAV server with filesystem trait (used by RustFS) | **Depend as crate** for WebDAV. |
| `russh` + `russh-sftp` | 0.65.4 / 2026-11-21; russh-sftp 4.0.0 / 2026-11-21 | Apache-2.0 (russh); russh-sftp license not verified | SSH server/client + SFTP subsystem | **Depend as crate** for SFTP (verify russh-sftp license and server-side handler API). |
| `s3s` | 0.17.0 / 2026-09-24; 2.0M dl | Apache-2.0 | S3 service framework (trait + SigV4 + XML); `s3s-fs` example | **Depend as crate** for S3 protocol layer. RustFS uses a git rev, implying release lag. |
| `thirtys3-*`, `fakes3` | 0.1.x, Nov 2026 | not verified | tiny new S3 crates | Ignore (immature). |

---

## Part B - Rust building blocks (crates.io API, queried 2026-11-29)

"Last release" is the `created_at` of the newest version listed by the API (note: pre-releases can be newest; a stable version is given in the second column where different). "Maintained?" is my reading of release recency: Yes (< 6 months), Slow (6-24 months), No (> 24 months).

| Crate | Version (stable / newest) | Last release | License | Maintained? | Role in NeroFS | Notes / risks |
|---|---|---|---|---|---|---|
| tokio | 1.54.1 | 2026-10-21 | MIT | Yes | Default async runtime (protocol servers, control plane) | 1.26B downloads; ubiquitous; no native io_uring file I/O (uses blocking pool for files). |
| monoio | 0.2.4 | 2024-08-20 | MIT OR Apache-2.0 | Slow (no release in ~27 months) | Thread-per-core alternative | io_uring needs Linux 5.6+; legacy epoll driver on Linux/macOS; "experimental Windows support on the way" (README). Ecosystem (hyper/tonic/rustls) support thinner than tokio. |
| glommio | 0.9.0 | 2024-03-25 | Apache-2.0 OR MIT | Slow (no release in ~32 months) | Thread-per-core io_uring | **Linux-only**, min kernel 5.8, needs >= 512 KiB locked memory (README); compio README states "Glommio doesn't support Windows". |
| compio | 0.19.2 (0.20.0-beta.1) | 2026-09-29 | MIT | Yes | Cross-platform completion-based runtime | IOCP + io_uring + polling fallback; inspired by monoio; smaller ecosystem; 0.x API. Only candidate that is both completion-based and Windows-capable. |
| io-uring | 0.7.16 | 2026-11-09 | MIT OR Apache-2.0 | Yes | Low-level io_uring bindings | 75M downloads; used by rocketsmbd; Linux only; unsafe-heavy API. |
| tokio-uring | 0.5.0 | 2024-05-27 | MIT | Slow | (not recommended) | README: needs "very recent linux kernel", 5.4.0 does not work, 5.11 works; runs its own runtime, not integrated with tokio's work stealing. |
| redb | 5.0.0 | 2026-11-18 | MIT OR Apache-2.0 | Yes | Metadata KV candidate (embedded, pure Rust, copy-on-write B-tree, ACID) | Single-writer; v5.0 stable file format guarantee is a project claim (not verified here). |
| rusqlite | 0.43.0 | 2026-11-15 | MIT | Yes | Metadata engine candidate (SQLite) | Bundles C SQLite (public domain); mature and well-fuzzed engine; single-writer, WAL mode; sync API. |
| sqlx | 0.9.1 | 2026-11-18 | MIT OR Apache-2.0 | Yes | Async DB access (e.g. PostgreSQL for cluster metadata) | Overkill for embedded; relevant if a remote SQL metadata store is offered. |
| sled | 0.34.7 (1.0.0-alpha.124) | 2024-10-11 | MIT OR Apache-2.0 | No (stuck at alpha for years) | - | **Avoid**: long-running rewrite alpha, known stability/space concerns. |
| fjall | 3.1.13 | 2026-10-25 | MIT OR Apache-2.0 | Yes | LSM KV candidate (pure Rust) | Younger than RocksDB; LSM write-amp/compaction tuning needed; 2.4M dl. |
| rocksdb (rust-rocksdb) | 0.25.0 | 2026-08-16 | Apache-2.0 | Yes | LSM KV candidate (C++ RocksDB) | Heavy C++ build (clang/cmake), cross-compile burden, but battle-tested; used for metadata in many storage systems. |
| heed (LMDB) | 0.23.1 | 2026-10-26 | MIT | Yes | B-tree KV candidate, read-heavy | LMDB C lib (OpenLDAP license), memory-mapped: single writer, map-size management, risk with network FS; strong read performance. |
| openraft | 0.10.1 | 2026-11-19 | MIT OR Apache-2.0 | Yes | Raft for clustered metadata | Pre-1.0 API changes between 0.9->0.10; need own log store + state machine + network; 2.6M dl. |
| raft (tikv raft-rs) | 0.7.0 | 2023-03-07 | Apache-2.0 | Slow (3.7+ yrs without release crate; TiKV uses git main) | Alternative Raft core | Library-only (no I/O), you build everything; crates.io release stale. |
| rustls | 0.23.46 (0.24.0-dev.3) | 2026-11-12 | Apache-2.0 OR ISC OR MIT | Yes | TLS for S3/WebDAV/gRPC/admin | Pluggable crypto providers (aws-lc-rs default, ring, FIPS mode via aws-lc-rs). No FIPS-validated claim without aws-lc-fips build. |
| ring | 0.17.14 | 2025-03-11 | Apache-2.0 AND ISC | Slow (no release in ~20 months) | Alt. crypto provider | Not FIPS; fewer algorithms. |
| aws-lc-rs | 1.19.0 | 2026-10-28 | ISC AND (Apache-2.0 OR ISC) | Yes | Crypto provider (FIPS option via `fips` feature; verify validation certificate status before claiming) | C/C++ (AWS-LC) build with cmake/go on some targets; wide use via rustls; 341M dl. |
| libgssapi | 0.11.0 | 2026-05-30 | MIT | Yes | Kerberos/GSS via system MIT krb5 or Heimdal | Needs system lib (Linux/macOS); Windows needs SSPI. Acceptor support (server side) to verify. |
| sspi | 0.23.1 | 2026-10-27 | MIT OR Apache-2.0 | Yes | Pure-Rust SSPI/NTLM/Kerberos/Negotiate (Devolutions) | Used by smb-rs client. Server-side (acceptor) coverage must be verified; heavy dep tree. |
| picky-krb | 0.13.1 | 2026-10-26 | MIT OR Apache-2.0 | Yes | Kerberos message/ASN.1 types | Low-level only, not a KDC/acceptor by itself. |
| ldap3 | 0.12.1 | 2025-09-18 | MIT/Apache-2.0 | Slow-ish (14 months) | AD/LDAP identity lookups | Async, TLS via native-tls/rustls features; SASL/GSSAPI optional. |
| opendal | 0.59.5 | 2026-10-18 | Apache-2.0 | Yes | Cloud/object tier backends (S3, Azure, GCS...) | 0.x API churn; large feature surface. |
| object_store | 0.14.2 | 2026-09-15 | MIT/Apache-2.0 | Yes | Simpler object-store client (S3/GCS/Azure) | Smaller than opendal; 117M dl. |
| aws-sdk-s3 | 1.162.0 | 2026-11-25 | Apache-2.0 | Yes | Tiering client / test client | Very frequent releases; large compile time. |
| s3s | 0.17.0 | 2026-09-24 | Apache-2.0 | Yes | S3 server protocol layer | Trait-based; you implement S3 trait; SigV4 included. |
| dav-server | 0.12.0 | 2026-11-09 | Apache-2.0 | Yes | WebDAV server | Filesystem trait (`DavFileSystem`); lock support (in-memory locksystems) must be checked for Windows/macOS clients' needs. |
| russh | 0.65.4 | 2026-11-21 | Apache-2.0 | Yes | SSH/SFTP server | 0.x; frequent breaking releases; pair with russh-sftp 4.0.0. |
| axum | 0.8.9 | 2026-04-14 | MIT | Yes | Admin/REST/S3 HTTP routing | Tokio-bound. |
| tonic | 0.14.9 | 2026-10-29 | MIT | Yes | gRPC (cluster control, replication) | Now under grpc org (repository URL `grpc/grpc-rust`). |
| tracing | 0.1.44 | 2025-12-18 | MIT | Yes (stable API) | Logging/spans | 1.1B dl. |
| opentelemetry | 0.33.1 | 2026-10-09 | Apache-2.0 | Yes | Traces/metrics export | Pre-1.0; frequent breaking changes. |
| prometheus-client | 0.26.0 | 2026-11-11 | Apache-2.0 OR MIT | Yes | /metrics (official client_rust) | Pre-1.0. |
| blake3 | 1.8.8 | 2026-11-26 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | Yes | Content hash/checksums | SIMD paths; not FIPS-approved (relevant for FIPS builds: use SHA-2 there). |
| xxhash-rust | 0.8.21 | 2026-11-15 | BSL-1.0 | Yes | Fast non-crypto checksum | BSL-1.0 (Boost) permissive. |
| zstd | 0.14.5 (API shows 0.13.6 as newest-by-version ordering) | 2026-11-24 | BSD-3-Clause | Yes | Compression | Wraps C libzstd; RustFS added a `zstd-compat` crate for 0.13 vs newer - indicates version-split friction. |
| lz4_flex | 0.14.2 | 2026-11-15 | MIT | Yes | Fast pure-Rust LZ4 | Safe mode default. |
| reed-solomon-erasure | 6.0.0 | 2022-09-23 | MIT | No (4+ years) | - | Avoid in favor of reed-solomon-simd. |
| reed-solomon-simd | 3.1.0 | 2025-10-14 | MIT AND BSD-3-Clause | Slow-ish (13 months) | Erasure coding (used by RustFS) | SIMD; no GF(2^8) compatibility with MinIO/ISA-L layout (compat not verified). |
| fastcdc | 5.0.0 | 2026-08-22 | MIT | Yes | Content-defined chunking for dedup | Dedup is optional feature; verify algorithm variants. |
| proptest | 1.12.0 | 2026-10-10 | MIT OR Apache-2.0 | Yes | Property tests | |
| libfuzzer-sys (cargo-fuzz) | 0.4.13 | 2026-06-04 | (MIT OR Apache-2.0) AND NCSA | Yes | Fuzzing of parsers (XDR, SMB, S3 XML) | Needs nightly + Linux/macOS toolchains; cargo-fuzz itself not queried. |
| loom | 0.7.3 | 2026-11-08 | MIT | Yes | Concurrency model checking | Only for code written against loom primitives. |
| turmoil | 0.7.2 | 2026-04-24 | MIT | Yes | Deterministic network simulation (tokio) | Tokio-bound; RustFS carries `rustfs-dst-*` vendored crates for deterministic simulation - evidence DST is feasible in this ecosystem. |

Platform-limit evidence:
- glommio: "Linux ... based on io_uring", minimum kernel 5.8, needs 512 KiB locked memory (https://github.com/DataDog/glommio README, fetched 2026-11-29).
- monoio: io_uring on Linux >= 5.6 else epoll legacy driver; macOS kqueue; "Other platforms are currently not supported"; Windows "experimental ... on the way" (https://github.com/bytedance/monoio README).
- compio README: "Glommio doesn't support Windows"; compio supports IOCP/io_uring/polling.
- tokio-uring README: 5.4.0 does not work, 5.11.0 works.
- rocketsmbd README requires kernel io_uring >= 5.15 for its static packages.
- Enterprise distro kernels (RHEL 8 = 4.18 backports, RHEL 9 = 5.14, Ubuntu 22.04 = 5.15/6.x HWE) may disable or restrict io_uring (Google and others have disabled it by default; some distros set `kernel.io_uring_disabled`). These distro-kernel facts are from my background knowledge and are UNVERIFIED in this research; verify against RHEL/SLES/Ubuntu support matrices before committing to io_uring as a hard requirement.

---

## Part C - Recommendation (OPINION, not verified fact)

As of Phase 0, no benchmark numbers were measured or are cited here. The only performance statements in this file are the projects' own claims, quoted as claims.

**(a) Protocol servers runtime: tokio (multi-thread).** Reasons: every candidate building block (rustls, hyper/axum, tonic, russh, dav-server, s3s, sqlx, opendal, openraft, turmoil) targets tokio; NFS/SMB servers are connection-oriented with modest per-connection CPU, so work-stealing is acceptable; Windows/macOS dev builds keep working. Keep protocol code runtime-agnostic at the VFS boundary (traits returning futures, no tokio types in the VFS API) so a thread-per-core front end can be tried later for SMB/NFS hot paths.

**(b) Storage I/O path: tokio + a dedicated blocking/IO thread pool first, io_uring as an opt-in Linux backend behind a trait.** Abstract `BlockStore`/`ObjectIo` so a io-uring (raw `io-uring` crate on dedicated threads, as rocketsmbd does) implementation can be added once measured against NeroFS' own workloads. Avoid binding the whole product to glommio/monoio/tokio-uring: glommio and monoio have had no release for 2.2+ years, and tokio-uring since 2024-05. If a completion-based runtime is ever needed, compio is the only actively released one (but 0.x and small ecosystem).

**Metadata engine shortlist:** (1) **redb** (pure Rust, ACID, simple; fits a single-node/embedded start; single-writer is a scaling limit), (2) **RocksDB** via rust-rocksdb (proven for high-fan-out metadata, tunable; costs: C++ build, compaction tuning), (3) **SQLite via rusqlite** (strongest tooling and crash-safety track record; useful for namespace queries; single-writer). Candidates to watch: fjall 3.x (pure-Rust LSM), heed/LMDB (read-heavy). Exclude sled. For clustering, openraft 0.10 on top of one of the above. Decision should come from a Phase-1 spike with NeroFS's own metadata workload (create/rename/readdir storms), not from this report.

**Crypto provider:** rustls with **aws-lc-rs** (single provider across TLS, SMB signing/encryption where feasible, S3 SigV4 HMAC/SHA-2), because it offers a FIPS build option and is the rustls default. Caveats: C/C++ build requirements, FIPS validation status must be checked against the NIST CMVP certificate before any compliance claim, and NTLM requires MD4/MD5 which FIPS providers do not offer (rocketsmbd gates NTLM behind a feature for exactly this reason - good design to copy). Use `ring` only as fallback.

**Top 5 technical risks**
1. **Auth/identity for SMB/NFS in Rust**: Kerberos acceptor side (SPNEGO/GSS, PAC group SIDs) is only available via system GSS (libgssapi / rocketsmbd's gssapi-sys, Linux-only) or `sspi` (acceptor coverage unverified); NTLM requires legacy primitives; RPCSEC_GSS for NFS has no Rust server crate found at all. Likely the longest pole.
2. **No reusable, complete server stack exists**: nfsserve is v3-only without COMMIT/LINK/MKNOD/NLM/tests; rocketsmbd is a young single-maintainer binary with an incompatible VFS; chimera (the closest peer: NFS3/4 + SMB2/3 + S3) is C and LGPL. NeroFS must own NFSv4.x state (leases, delegations, locks), SMB durable/persistent handles and NT ACL semantics, and a protocol-neutral VFS - high spec and interoperability-testing cost (Windows, macOS, Linux clients).
3. **License/IP contamination**: AGPL crates (`gfeh-*`, `zerofs_nfsserve`) and LGPL C (chimera) must stay out of the dependency tree/source copying for a proprietary/open-core product; need `cargo-deny` license gating and a clean-room policy for LGPL/GPL references. Chimera's mixed licenses (GPL texts present in `LICENSES/`) were not audited.
4. **Runtime/kernel portability**: io_uring availability varies by distro/kernel/container policy; thread-per-core runtimes are largely unmaintained (glommio, monoio, tokio-uring) while the maintained one (compio) is small. Betting the I/O path on one now is risky; mitigated by a trait boundary.
5. **Pre-1.0 dependency churn and supply chain**: many key crates are 0.x with breaking releases (openraft, russh, s3s, opendal, opentelemetry, prometheus-client, compio, smb-*); RustFS pins `s3s` to a git revision, signalling lag between needs and releases; MSRV drift (RustFS requires Rust 1.99 / edition 2024). Need pinning, vendoring policy, and a regular upgrade cadence. Also persistence-layer risk: choosing a metadata engine before measuring (redb single-writer, RocksDB build burden) could force a costly migration; design a storage trait and on-disk format versioning from day one.

## Limits of this report
- Nothing compiled or executed; unsafe/test counts are grep counts (unsafe grep matches `unsafe ` including comments/strings in some cases; rustfs `unsafe` count may include test code).
- Not verified: russh-sftp, smb2, smolder license; vendored openidconnect license; portmap procedure coverage in nfsserve; chimera per-file license mix; RustFS main-vs-1.0.7 tag discrepancy; whether rocketsmbd is published on crates.io; actual interoperability of any server.
- Raw downloads are in `<research-download-dir>\` (rf2, nfs, rk, ch, smbrs, docs). An abandoned first rustfs download folder `rf` is empty (0-byte zip).

