# Feature Finder Round 3 — NeroFS (`R3-01` .. `R3-12`)

> **Date:** 2026-12-11 | **Scope:** 2025–2026 external developments & non-duplicate proposals for NeroFS (`AGPL-3.0-only`, Rust edition 2024, `redb` 5.0.0, WAL journal, Native File Mode + Virtual Object Mode, erase domains).
> **Evidence rules:** Local repository facts (`Cargo.toml`, `Cargo.lock`, `docs/BACKLOG.md`, `docs/ARCHITECTURE.md`, `docs/ROADMAP.md`, `docs/COMPETITOR_FEATURE_MATRIX.md`, `docs/RUST_TECHNOLOGY_EVALUATION.md`, `research/raw/T14-round2-ideas.md`) are distinguished from web-search leads. Any external crate version, license, URL target, or feature not directly inspected in `LICENSE` / `Cargo.toml` / primary RFC text is marked **`UNVERIFIED`**. No benchmarks or features are fabricated.

---

## 1. 2025–2026 Landscape Survey Summary

### 1.1 Rust Storage, Protocol Servers & NFS/SMB/S3 Innovations
- **Rust S3 / multiprotocol ecosystem:**
  - **`s3s`** (`s3s-project/s3s`, Apache-2.0 per `RUST_TECHNOLOGY_EVALUATION.md`) is the standard Rust S3 REST/SigV4 service adapter, used by **`rustfs/rustfs`** (Apache-2.0, verified in `RUST_TECHNOLOGY_EVALUATION.md`). Search leads indicate `s3s` v0.11/v0.12+ added/refined conditional headers (`If-Match`, `If-None-Match`), though downstream RustFS issues revealed strict RFC 9110 ETag quoting failures (`ParseETagError::InvalidFormat` on unquoted ETags) (`UNVERIFIED` in `s3s` source).
  - **`Deuxfleurs/garage`** (AGPL-3.0 `UNVERIFIED`) targets lightweight geo-distributed S3; **`apache/opendal`** (Apache-2.0 `UNVERIFIED`) standardizes client access across 50+ backends including conditional `.if_not_exists(true)` writes (`UNVERIFIED`); **`Barre/ZeroFS`** (dual AGPL-3.0 / commercial `UNVERIFIED`; `zerofs_nfsserve` noted as AGPL-3.0 in `RUST_TECHNOLOGY_EVALUATION.md`) exposes S3 buckets over NFS/9P/NBD (`UNVERIFIED`).
- **S3 Conditional Writes & Directory Buckets:** S3 Express One Zone and general S3 buckets support atomic conditional writes (`If-None-Match: *` for create-if-absent, `If-Match: "<ETag>"` for CAS) on `PutObject`, `CompleteMultipartUpload`, and `CopyObject`, enabling lock-free Iceberg/Delta Lake commits (`UNVERIFIED` beyond search summaries).
- **SMB over QUIC:** Search results report **Samba 4.23** (late 2025, GPL-3.0-or-later per Matrix) added SMB3 over QUIC (`UDP/443`) using Linux `quic.ko` (`lxin/quic`) with userspace `ngtcp2` client fallback, matching Windows Server 2025 expansion (`UNVERIFIED` against Samba 4.23 source).
- **NFS-over-TLS (RFC 9289) & NFSv4.2:** Linux kernels (6.4+ through RHEL 9.6/10) pair `kTLS` with userspace `tlshd` (`ktls-utils`) to encrypt `AUTH_SYS` traffic without Kerberos; NFSv4.2 `READ_PLUS` (default-enabled on modern Linux clients), intra/inter-server `CLONE` and `COPY` (`CB_OFFLOAD`) continue maturing (`UNVERIFIED` exact kernel patch versions).

### 1.2 AI/ML & LLM Dataset Serving over NAS/S3
- **Workload shapes:** Training pipelines (`smallpond`, Ray, Daft) stream columnar **Parquet** shards (footer-first metadata read followed by column byte-ranges), while LLM training checkpoints and inference servers (vLLM) load multi-GB **`safetensors`** (8-byte length + JSON header followed by contiguous/strided tensor slices).
- **Rust & distributed AI storage:** **Hugging Face `xet-core` / `hf-xet`** (Rust `UNVERIFIED` license) replaces Git LFS with CDC chunk deduplication + Merkle trees so incremental `safetensors` checkpoints upload/store only changed chunks; **`treeverse/lakeFS`** (`UNVERIFIED`) brings Git-like branching/atomic commits to S3; **`deepseek-ai/3FS`** (`UNVERIFIED`) uses NVMe+RDMA + async zero-copy APIs for training/KV-cache; **JuiceFS** & **SeaweedFS** (both Apache-2.0 per Matrix §1) remain common POSIX-over-object and small-file O(1) tiers.

### 1.3 Self-Healing, Operational Diagnostics & NAS Ergonomics
- **Architecture note on `nerofs-advisor`:** Currently `NeroFS/crates/` contains the 9 Phase 1 crates (`nerofs-core`, `nerofs-journal`, `nerofs-metadata`, `nerofs-storage`, `nerofs-vfs`, `nerofs-security`, `nerofs-nfs`, `nerofs-api`, `nerofs-server`). `nerofs-advisor` (`WP-PA1`) is now implemented and merged on `main` (commit `8e9b888`); under `ARCHITECTURE.md` §6, it fits cleanly as either a dedicated crate above `nerofs-core`/`nerofs-metadata`/`nerofs-storage` (or a control-plane module in `nerofs-api`/`nerofs-server`) that reads telemetry emitted by edges and core without `core` importing any protocol crate.
- **Industry bar:** NetApp ONTAP Adaptive QoS/Active IQ separates network, protocol, and aggregate latency down to client IP; TrueNAS SCALE pairs `zpool iostat` / ARC telemetry with Prometheus. Open-source multiprotocol NAS servers still lack unified per-request stage latency attribution and automated client mount-option diagnostics (`nconnect`, `rsize`/`wsize`, SMB Multichannel, S3 multipart/keepalive).

### 1.4 Hardware & OS Trends for Linux Storage Servers (2025–2026)
- **`io_uring` evolution:** Registered buffers (`IORING_REGISTER_BUFFERS`) and fixed files (`IORING_REGISTER_FILES`) eliminate per-op `fdget()` and `get_user_pages()` at high IOPS; Linux 6.12 added async discard/TRIM via `io_uring`; Linux 6.15 introduced `io_uring` zero-copy receive (`zcrx`, extended with DMA-BUF in 6.16) (`UNVERIFIED` against kernel commits).
- **`kTLS` + zero-copy nuances:** `rustls/ktls` (MIT/Apache-2.0 `UNVERIFIED`) bridges `rustls` to Linux kTLS. Kernel/Netdev analyses highlight that `MSG_ZEROCOPY` / `IORING_OP_SEND_ZC` requires asynchronous kernel completion tracking (`SO_EE_ORIGIN_ZEROCOPY` / `CQE_F_NOTIF`) before buffer reuse, and standard `kTLS` still traverses memory unless NIC inline crypto-offload is available (`UNVERIFIED`).

---

## 2. Non-Duplication Audit

Checked against `BACKLOG.md` (lines 120–284), `COMPETITOR_FEATURE_MATRIX.md`, `T8-ideas.md` (`I-01`..`I-36`), and `T14-round2-ideas.md` (`R2-01`..`R2-12`):
- **Excluded / not duplicated:** `I-01` (Merkle snapshots), `I-02` (basic continuous scrub), `I-12`/`R2-01` (crypto-erase & ledger), `I-13`/`R2-02` (ransomware shadow mode), `I-14` (WORM), `I-18`/`R2-03` (change feed), `I-20`/`R2-04` (zero-copy policy & copy-count gate), `I-21` (FastCDC adaptive chunking), `I-22` (QoS classes), `I-25`/`R2-05` (snapshot naming), `I-31` (chunk delta transfer), `R2-06` (ACL translation), `R2-07` (principal links), `R2-08` (cold recall semantics), `R2-09` (isolated GSS), `R2-10` (lock model checking), `R2-11` (canary CI), `R2-12` (admission gate).
- **How Round 3 complements existing items:** Where `BACKLOG.md` §3 lists high-level protocol parity items (e.g., RFC 9289, NFSv4.2 `CLONE`/`READ_PLUS`, `FSCTL_SRV_COPYCHUNK`) or `B-P2-07` flags an open bug (`io_uring` ~4 GiB unbounded in-flight reads), Round 3 introduces concrete **cross-protocol mechanisms, 2025–2026 AI/OS capabilities, and `nerofs-advisor` ergonomics** not specified in T8 or T14.

---

## 3. Round-3 Feature & Architecture Ideas (`R3-01` .. `R3-12`)

### R3-01: Atomic S3 Conditional Writes (`If-Match` / `If-None-Match`) Bridged to VFS Leases
- **Target Gap / Risk:** Matrix §7 Gap 1/3 & 2025–2026 S3 data-lake standard (Iceberg, Delta Lake, ML lock-free coordination). In a multiprotocol server, S3 `If-None-Match: *` or `If-Match: "<ETag>"` can silently race with an active SMB/NFS write lease on `object` or `mixed` shares if handled purely in the HTTP layer (`s3s`), and `s3s` has strict RFC 9110 ETag quoting gotchas.
- **Concrete Mechanism & Crate Fit:**
  - Extend `nerofs-metadata` (`redb` inode/object record) with a monotonic `content_etag_epoch` + stored MD5/BLAKE3 ETag digest updated atomically inside the journal applier transaction.
  - Add an atomic `Precondition { if_match, if_none_match }` parameter to `nerofs-vfs` `put_object` / `create` / `rename_exchange` operations: `nerofs-vfs` checks `StateManager` for conflicting SMB/NFS write leases/oplocks (triggering async break or returning `Busy`), evaluates the precondition against the committed + overlay metadata state in one journaled intent, and returns a typed `PreconditionFailed` (`412`) or `Conflict` (`409`).
  - Wire `nerofs-s3` (wrapping `s3s`) to map `PutObject`, `CompleteMultipartUpload`, and `CopyObject` preconditions to `nerofs-vfs`, adding an explicit ETag normalization/compat shim in `nerofs-s3` for unquoted SDK headers while staying compliant with RFC 9110.
- **Target Phase & Effort:** Phase 5 (metadata/VFS hook designed in Phase 2/3, S3 wired in Phase 5) | **Effort:** M.
- **Measurable Acceptance Criteria:**
  1. 100 concurrent S3 writers issuing `If-None-Match: *` against the same key result in exactly 1 `200 OK` and 99 `412 Precondition Failed` responses across crash-recovery boundaries.
  2. Cross-protocol test: an active NFSv4 write delegation or SMB write lease on a `mixed` share blocks or breaks before an S3 `If-Match` overwrite succeeds.
  3. Interop suite passes Iceberg/Delta/AWS CLI conditional-write smoke tests (`UNVERIFIED` test harness availability).
- **Prior Art to Verify:**
  - `s3s-project/s3s` (`https://github.com/s3s-project/s3s`, Apache-2.0 per `RUST_TECHNOLOGY_EVALUATION.md`; `dto/etag.rs` conditional handling `UNVERIFIED`)
  - `rustfs/rustfs` (`https://github.com/rustfs/rustfs`, Apache-2.0 verified in `RUST_TECHNOLOGY_EVALUATION.md`; ETag parsing issue history `UNVERIFIED`)
  - `apache/opendal` (`https://github.com/apache/opendal`, Apache-2.0 `UNVERIFIED` against `Cargo.toml`)
  - Amazon S3 Conditional Writes spec (`If-Match` / `If-None-Match`, `UNVERIFIED` primary AWS doc check).

---

### R3-02: Erase-Domain-Safe Cross-Protocol Server-Side Clone & Sparse Extent Bridge
- **Target Gap / Risk:** Addresses Matrix §6 OpenZFS 2.4.0 block-cloning risk, `BACKLOG.md` §3 Phase 5 (`NFSv4.2 CLONE/COPY/READ_PLUS`, `FSCTL_SRV_COPYCHUNK`), and `ADR-0014` (`S-07` erase domains). Naive CoW cloning breaks per-domain crypto-erase (`I-12`/`R2-01`) if chunks are shared across erase domains, and duplicating sparse/clone logic across NFS, SMB, and S3 invites refcount corruption.
- **Concrete Mechanism & Crate Fit:**
  - Introduce `Vfs::clone_range` and `Vfs::query_allocated_ranges` in `nerofs-vfs` backed by `DataPlane::clone_extents` (`BackendCaps::reflink`) in `nerofs-storage`:
    - **Virtual Object Mode:** Perform metadata-only manifest cloning with journaled chunk refcount increments **only** when source and destination share the same erase domain (`ADR-0014`); cross-domain `CLONE`/`CopyObject` either refuses (`EXDEV`/`InvalidRequest`) or falls back to server-side decrypt-reencrypt deep copy under `IoClass::BackgroundCopy` (`I-22`).
    - **Native File Mode:** Delegate to Linux `FICLONERANGE` / `copy_file_range` (`SEEK_DATA`/`SEEK_HOLE` for sparse maps) when `BackendCaps` reports host support, otherwise deep copy.
  - Bind `nerofs-nfs` (NFSv4.2 `CLONE`, `COPY`, `READ_PLUS`, `SEEK`), `nerofs-smb` (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`, `FSCTL_SRV_COPYCHUNK`, `FSCTL_QUERY_ALLOCATED_RANGES`), and `nerofs-s3` (`CopyObject`) to this single VFS primitive.
- **Target Phase & Effort:** Phase 5 (VFS/storage invariant in Phase 2/S-07, protocol wiring in Phase 5) | **Effort:** M–L.
- **Measurable Acceptance Criteria:**
  1. Crash-injection sweep (`≥ 10,000` crash points during concurrent `clone_range` + `unlink` + `truncate`) preserves exact chunk refcounts and zero orphan/dangling manifests (`redb` + VOM scrub verify).
  2. Cross-erase-domain clone test guarantees zero shared chunk keys between domains after `nerofs erase verify <domain>` (`R2-01`).
  3. `READ_PLUS` on a 1 GiB sparse file with 10 MiB allocated data transfers ≤ 15 MiB over the wire (verified via pcap/byte counters).
- **Prior Art to Verify:**
  - RFC 7862 (NFSv4.2 `CLONE`, `COPY`, `READ_PLUS`, `https://www.rfc-editor.org/rfc/rfc7862`, `UNVERIFIED` section details)
  - MS-SMB2 `FSCTL_DUPLICATE_EXTENTS_TO_FILE` / `FSCTL_QUERY_ALLOCATED_RANGES` (`UNVERIFIED`)
  - OpenZFS 2.4.0 block-cloning regression post-mortems (Matrix §6 ref [9], `UNVERIFIED`).

---

### R3-03: Pure-Rust SMB3 over QUIC (`UDP/443`) Listener Behind the Network Gate
- **Target Gap / Risk:** Samba 4.23+ (2025) and Windows Server 2025 made SMB over QUIC (`UDP/443`) a primary pattern for VPN-less encrypted branch/remote access. NeroFS's `ADR-0011` Remote Access plugin needs firewall-friendly encrypted file access without exposing TCP/445, and Linux `quic.ko` is not yet standard across distro kernels.
- **Concrete Mechanism & Crate Fit:**
  - Add a `QuicListener` transport adapter in `nerofs-security` (Network Gate / `NeroNet` + `RemoteAccess` zone, `ADR-0008`/`ADR-0011`) using pure-Rust `quinn` over `rustls` + `aws-lc-rs` (TLS 1.3, ALPN `smb`).
  - Pass QUIC bidirectional streams into `nerofs-smb` with MS-SMB2 SMB-over-QUIC length framing, gating SMB dialect `3.1.1` and permitting transport-encrypted bypass of redundant SMB payload encryption only when negotiated per spec and permitted by share policy.
  - Because `quinn` runs in userspace over UDP, NeroFS works on unmodified Linux kernels (no out-of-tree `quic.ko` required) and integrates cleanly with `StaticFabric` / `NeroNetFabric` zone classification before any SMB byte is parsed.
- **Target Phase & Effort:** Phase 5 (experimental behind feature/zone flag) / Phase 6 (GA with Remote Access) | **Effort:** M.
- **Measurable Acceptance Criteria:**
  1. Connections from `public`/`unknown` zones or without valid mTLS/client cert (under `ADR-0011` remote-access policy) are dropped at QUIC handshake before any SMB2 `NEGOTIATE` frame reaches `nerofs-smb`.
  2. Windows 11 / Samba `smbclient` SMB-over-QUIC client successfully mounts, reads/writes, and survives client IP migration without dropping active SMB3 leases (`UNVERIFIED` Windows/Samba client lab test matrix).
- **Prior Art to Verify:**
  - `quinn-rs/quinn` (`https://github.com/quinn-rs/quinn`, license `UNVERIFIED` in `Cargo.toml`/`LICENSE`)
  - Samba 4.23 SMB over QUIC (`https://www.samba.org/samba/history/samba-4.23.0.html`, GPL-3.0-or-later; study protocol only, `UNVERIFIED` details)
  - `lxin/quic` (`https://github.com/lxin/quic`, `UNVERIFIED` — study kernel ABI only, avoid GPL-2.0 code)
  - MS-SMB2 SMB over QUIC transport specification (`UNVERIFIED`).

---

### R3-04: In-Process RFC 9289 NFS-over-TLS (`AUTH_TLS`) via `rustls` → `kTLS` Handshake Bridge
- **Target Gap / Risk:** `ADR-0008` restricts NFS listeners to admin-trusted zones until Kerberos or NFS-over-TLS exists, and `BACKLOG.md` §3 schedules RFC 9289 in Phase 5. Linux kernel `nfsd` requires external `tlshd` (`ktls-utils`) upcalls. An in-process Rust bridge decouples transport encryption from Kerberos (`AUTH_SYS` over TLS) without external daemons and unlocks `kTLS` zero-copy eligibility (`R2-04`).
- **Concrete Mechanism & Crate Fit:**
  - Implement RFC 9289 `RPC_AUTH_TLS` (`NULL` procedure TLS upgrade probe + `STARTTLS` reply) directly in `nerofs-nfs`'s ONC-RPC framing layer, using `rustls` (`aws-lc-rs`, mTLS / custom CA config in `nerofs-security`).
  - After the `rustls` TLS 1.3 handshake completes, optionally hand off session keys to Linux kernel TLS via `rustls/ktls` (`SO_TX_TLS` / `SO_RX_TLS`) when `kTLS` is enabled on the host kernel, falling back transparently to userspace `tokio-rustls` when unsupported (preserving portability).
  - Expose TLS state (`tls_verified_peer`, `ktls_offloaded`) into `nerofs-security`'s `NetworkZone` / `PolicyContext` so policy rules can require TLS per share/zone.
- **Target Phase & Effort:** Phase 3–5 (Phase 3/4 experimental `rustls` path to lift `AUTH_SYS` zone risk early; Phase 5 full RFC 9289 + `kTLS` offload) | **Effort:** M.
- **Measurable Acceptance Criteria:**
  1. Linux kernel NFS client (`mount -o xprtsec=tls` and `xprtsec=mtls`) mounts and runs Connectathon/pynfs suites against `nerofs-nfs` with zero external `tlshd` daemon running on the server.
  2. Policy denial test: `xprtsec=none` client rejected when share requires `tls`; untrusted client cert rejected under `mtls`.
  3. `kTLS` fallback test passes identically on kernels with and without `tls.ko` loaded.
- **Prior Art to Verify:**
  - RFC 9289 (`https://www.rfc-editor.org/rfc/rfc9289`, IETF)
  - `rustls/ktls` (`https://github.com/rustls/ktls`, MIT/Apache-2.0 per search; `UNVERIFIED` in `Cargo.toml`/`LICENSE`)
  - Linux `ktls-utils` / `tlshd` (`UNVERIFIED` behavior comparison).

---

### R3-05: Header-Aware Streaming & Range-Coalescing Prefetch for `safetensors` and `Parquet`
- **Target Gap / Risk:** Standard sequential read-ahead (Phase 2 / `I-21`) fails on two dominant AI/ML file formats: **Parquet** (reads file footer first, then disjoint column-chunk byte ranges) and **`safetensors`** (reads 8-byte header size + JSON tensor map, then parallel strided tensor slices). Against a VOM S3 remote tier, naive read-ahead triggers massive read amplification or hundreds of small-range S3 GET round-trips.
- **Concrete Mechanism & Crate Fit:**
  - Add a lightweight `AccessPatternClassifier` + `PrefetchPlanner` inside `nerofs-storage`'s VOM read cache (`nerofs-cache`):
    - **Tail/Footer Pinning:** Detect read-at-EOF (`offset >= size - 64 KiB` on first open) and automatically pin the tail block in RAM/NVMe cache, avoiding repeated remote S3 GETs across PyArrow/DuckDB/Daft workers.
    - **Header-Hinted Coalescing:** Recognize `safetensors` header reads (or explicit `NFSv4.2 IO_ADVISE` / `POSIX_FADV_WILLNEED` / SMB sequential flags) and coalesce adjacent FastCDC chunk fetches from the remote object driver (`object_store`/`opendal`) into aligned multi-chunk range GETs bounded by `IoClass::BackgroundPrefetch` (`I-22`).
    - Emit `prefetch_hit_bytes`, `prefetch_wasted_bytes`, and `remote_get_coalesced_ops` to `nerofs-core` metrics for `nerofs-advisor` (`R3-08`).
- **Target Phase & Effort:** Phase 5 (Phase 2 trait hook in `nerofs-storage` cache) | **Effort:** M.
- **Measurable Acceptance Criteria:**
  1. Cold-cache PyArrow Parquet column-projection benchmark and `safetensors` weight-load benchmark against an S3-backed VOM share show measurable reduction in remote S3 `GetObject` request count and `prefetch_wasted_bytes / total_prefetched_bytes` below a pre-declared threshold (exact threshold set in Phase 5 benchmark plan, never post-fitted).
  2. Zero speculative prefetch starves foreground writes (`I-22` QoS isolation verified under load).
- **Prior Art to Verify:**
  - `huggingface/xet-core` (`https://github.com/huggingface/xet-core`, license `UNVERIFIED`)
  - `huggingface/safetensors` format spec (`UNVERIFIED`)
  - `JuiceFS` (`https://github.com/juicedata/juicefs`, Apache-2.0 per Matrix §1; prefetch/cache design `UNVERIFIED`)
  - `deepseek-ai/3FS` (`https://github.com/deepseek-ai/3FS`, license `UNVERIFIED`).

---

### R3-06: Content-Addressed Mutable Branches & Pinned Dataset Refs (lakeFS / Xet Semantics Across POSIX + S3)
- **Target Gap / Risk:** `I-01` (Merkle snapshots) and `I-25`/`R2-05` (snapshot catalog) only provide point-in-time read-only snapshots. Modern AI/ML teams (cf. `lakeFS` and Hugging Face `xet-core`) require **reproducible, branchable dataset & checkpoint namespaces**: data-prep jobs write Parquet/safetensors updates to a `staging` branch via S3 while GPU trainers mount an immutable pinned Merkle ref (`@ckpt-5000` / `train-v3`) over NFS/POSIX without duplicating 95%+ unchanged tensor chunks.
- **Concrete Mechanism & Crate Fit:**
  - Extend `nerofs-metadata` (`redb` dataset table) and `nerofs-vfs` with lightweight **named manifest refs**: mutable *branches* (e.g., `refs/heads/staging`) and immutable *content-addressed tags* (`refs/tags/v3` bound to `I-01` Merkle root).
  - Creating a branch or promoting `staging -> main` is an atomic journaled metadata swap (zero data copy in VOM, inheriting `ADR-0014` erase-domain chunk sharing so incremental `safetensors` checkpoints deduplicate automatically within the domain).
  - Expose branch/tag CRUD and atomic `commit/promote` via `nerofs-api` (REST/CLI) and map refs consistently across protocols (`nerofs-nfs` `.nerofs/refs/<name>`, `nerofs-s3` bucket/prefix or version mapping aligned with `R2-05`).
- **Target Phase & Effort:** Phase 5–6 (manifest ref table design in Phase 2/S-07, multi-branch exposed in Phase 5/6) | **Effort:** M–L.
- **Measurable Acceptance Criteria:**
  1. Uploading a simulated fine-tuned checkpoint (95% identical FastCDC chunks, 5% modified) onto a derived branch consumes ≤ 10% incremental object storage in VOM within the same erase domain.
  2. Atomic branch promotion passes crash-injection (`≥ 1,000` kills): clients reading the target ref observe either the complete old Merkle root or the complete new Merkle root, never a torn mix.
- **Prior Art to Verify:**
  - `treeverse/lakeFS` (`https://github.com/treeverse/lakeFS`, license `UNVERIFIED`)
  - `huggingface/xet-core` (`https://github.com/huggingface/xet-core`, license `UNVERIFIED`).

---

### R3-07: Scan-Resistant Hybrid Cache (`S3-FIFO`) & Explicit `ephemeral-scratch` AI Shuffle Profile
- **Target Gap / Risk:** Two distinct ML/analytics failure modes: (1) Full-epoch dataset scans thrash standard LRU caches in `nerofs-storage`, evicting hot model weights/metadata; (2) Intermediate Ray/Spark shuffle files or LLM KV-cache offloads written over NFS/S3 incur unnecessary WAL fsync (`local-durable`) and S3 remote-drain amplification (`ADR-0005` only covers `volatile` per-op flags, not a share-wide scratch tier).
- **Concrete Mechanism & Crate Fit:**
  - Replace/augment LRU in `nerofs-storage`'s VOM local memory+NVMe chunk cache with **S3-FIFO** (scan-resistant FIFO queue architecture, proven in `foyer`) so one-hit epoch scan chunks never evict multi-hit weights or metadata blocks.
  - Add an opt-in `ephemeral-scratch` semantic/durability profile (`ADR-0006` + `nerofs-core` `DurabilityClass`) for VOM shares: writes stay strictly on the bounded local NVMe tier with remote S3 drain disabled and explicit `volatile` crash semantics (on restart, scratch files are cleanly purged rather than blocking recovery, explicitly documented in UI/API and `PROTOCOL_COMPATIBILITY.md`).
- **Target Phase & Effort:** Phase 2 (S3-FIFO cache eviction) & Phase 5 (`ephemeral-scratch` remote-bypass profile) | **Effort:** M.
- **Measurable Acceptance Criteria:**
  1. Scan-pollution benchmark: streaming a 4× cache-size sequential dataset while querying a hot 20% working set maintains ≥ 90% hot-set cache hit ratio (vs baseline LRU thrash measured in the same harness).
  2. `ephemeral-scratch` share generates zero remote S3 `PutObject` calls and recovers cleanly to an empty/consistent state across `kill -9` crash tests with zero `Corrupt` errors.
- **Prior Art to Verify:**
  - `foyer-rs/foyer` (`https://github.com/foyer-rs/foyer`, Apache-2.0 per search; `UNVERIFIED` in `Cargo.toml`/`LICENSE`)
  - Yang et al., *FIFO queues are all you need for cache eviction* (SOSP '23 S3-FIFO paper, `UNVERIFIED`)
  - `deepseek-ai/3FS` KV-cache scratch patterns (`https://github.com/deepseek-ai/3FS`, `UNVERIFIED`).

---

### R3-08: Live Per-Protocol, Per-Stage Latency Attribution (`nerofs-advisor` Latency Waterfall)
- **Target Gap / Risk:** In multiprotocol storage, admins struggle to isolate whether tail latency stems from protocol parsing/TLS/auth, policy evaluation, cross-protocol lease-break waits (`StateManager`), WAL group-commit fsync (`nerofs-journal`), `redb` commit contention (`nerofs-metadata`), or local/remote `DataPlane` I/O. `nerofs-core` has tracing/Prometheus, but lacks end-to-end per-request stage attribution.
- **Concrete Mechanism & Crate Fit:**
  - Define a zero-allocation `StageAttribution` accumulator in `nerofs-core` carried via `VfsContext` (using sampled or lightweight monotonic timestamps via the injectable `Clock` seam or monotonic fast-clock wrapper outside deterministic sim): buckets `edge_wire_auth`, `policy_eval`, `lease_break_wait`, `journal_fsync`, `metadata_apply`, `data_local_io`, `data_remote_recall`.
  - Introduce `nerofs-advisor` (planned crate or `nerofs-api` subsystem; depends only on `nerofs-core`/`nerofs-metadata`/`nerofs-storage` telemetry traits per `ARCHITECTURE.md` §6) to aggregate per-protocol (`nfs3`, `nfs4`, `smb`, `s3`), per-share, and per-client-IP HDR histograms.
  - Expose `/api/v1/advisor/latency` (`nerofs-api`) and `nerofs top --latency-attribution` (`nerofs-cli`) showing live percentage breakdowns and flagging the dominant stage (e.g., `68% lease_break_wait between SMB client A and NFS client B`).
- **Target Phase & Effort:** Phase 3–4 (stage timing struct in Phase 2/3, advisor aggregation & API/CLI in Phase 4) | **Effort:** M.
- **Measurable Acceptance Criteria:**
  1. Fault-injection validation: injecting artificial 50 ms delay in each stage (`journal_fsync`, `lease_break_wait`, `data_remote_recall`) attributes ≥ 85% of observed operation latency to the exact injected stage in `/advisor/latency`.
  2. Hot-path overhead benchmark shows ≤ 2% throughput regression with attribution enabled on 4K random IOPS.
- **Prior Art to Verify:**
  - NetApp ONTAP `qos lat` / Active IQ latency breakdown (`UNVERIFIED`)
  - TrueNAS SCALE Netdata/Prometheus ZFS/protocol exporters (`UNVERIFIED`)
  - `hdrhistogram` crate (`UNVERIFIED` license/version).

---

### R3-09: Automated Client Mount-Option & Protocol Misconfiguration Advisor (`nerofs-advisor`)
- **Target Gap / Risk:** Production NAS incidents frequently stem from client misconfigurations rather than server bugs (e.g., Linux NFS mounted without `nconnect`, tiny `rsize`/`wsize`, `sync` forcing synchronous `FILE_SYNC` per 4KB write, Windows SMB missing Multichannel despite multiple server NICs, or S3 tools issuing unpooled connections / tiny multipart parts).
- **Concrete Mechanism & Crate Fit:**
  - Protocol edges (`nerofs-nfs`, `nerofs-smb`, `nerofs-s3`) emit compact per-session capability/behavior summaries (observed max `rsize`/`wsize`, `FILE_SYNC` ratio, TCP streams per client IP, SMB negotiated dialect/signing/channel count, S3 TCP reuse & part sizes) into a bounded ring in `nerofs-core` / `nerofs-advisor`.
  - `nerofs-advisor` evaluates deterministic diagnostic rules against server NIC/share capabilities and emits ranked, copy-pasteable client remediation advisories (e.g., `"NFS client 10.0.2.15 sends 92% small FILE_SYNC writes over 1 TCP connection; recommend mount -o nconnect=8,rsize=1048576,wsize=1048576"`), surfaced via `nerofs-api`, Web UI, and `nerofs advisor check`. Never silently alters server durability or protocol behavior.
- **Target Phase & Effort:** Phase 4–5 (advisor rule engine in Phase 4, protocol rules added as NFS/SMB/S3 land) | **Effort:** S–M.
- **Measurable Acceptance Criteria:**
  1. Unit/integration matrix triggers exact expected remediation for ≥ 8 seeded client anti-patterns (single-stream NFS, small `rsize`/`wsize`, `FILE_SYNC` storm, `nolock`, disabled SMB Multichannel, non-reused S3 HTTP connections).
  2. Zero PII/content stored in advisor diagnostics; bounded memory footprint (`O(active_clients)` cap) verified under fuzz/churn tests.
- **Prior Art to Verify:**
  - NetApp Active IQ / BlueXP Digital Advisor (`UNVERIFIED`)
  - Linux `nfsiostat` / `mountstats` diagnostic heuristics (`UNVERIFIED`).

---

### R3-10: Risk-Weighted Self-Healing Scrub & Native File Mode Drift Quarantine
- **Target Gap / Risk:** `I-02` defines rate-limited scrub with read-repair, and `ARCHITECTURE.md` §4.1 notes Native File Mode (NFM) watches host edits with `fanotify`. Blind round-robin scrubbing wastes NVMe wear and S3 egress on cold archive data, while NFM `fanotify` queue overflows (`FAN_Q_OVERFLOW`) or host-side permission/EIO anomalies (`B-P2-08`) can silently leave `redb` metadata out of sync with host files.
- **Concrete Mechanism & Crate Fit:**
  - **VOM Priority Scrub (`nerofs-storage` + `nerofs-advisor`):** Replace pure FIFO scrub order with a risk-weighted priority queue scored by `(time_since_last_verify × read_frequency × EIO_or_SMART_proximity)`. On BLAKE3 mismatch, `nerofs-storage` immediately marks the local chunk suspect, heals transparently from the remote S3 object tier (if available), and increments a `nerofs-advisor` media-health warning.
  - **NFM Drift Reconciler (`nerofs-storage` + `nerofs-vfs`):** Handle `fanotify` `FAN_Q_OVERFLOW` (or host `EIO`/stat generation mismatch) by scheduling an incremental subtree re-validation job under `IoClass::BackgroundScrub`, and exposing a `DegradedDrift` health state in `nerofs-advisor` / `nerofs-api` (optionally transitioning the affected NFM share to read-only quarantine if configured by admin) rather than serving stale metadata.
- **Target Phase & Effort:** Phase 2 (priority scrub & NFM re-sync hooks) & Phase 4–5 (advisor integration & remote auto-heal) | **Effort:** M.
- **Measurable Acceptance Criteria:**
  1. Seeded corruption in hot chunks is detected and auto-repaired from the remote tier before cold chunks are scrubbed, with zero corrupted bytes returned to clients.
  2. Simulated `FAN_Q_OVERFLOW` during 10,000 out-of-band host file mutations triggers automatic incremental reconcile and converges `redb` metadata to 100% parity with host directory state.
- **Prior Art to Verify:**
  - `rustfs/rustfs` bitrot heal/scanner (`https://github.com/rustfs/rustfs`, Apache-2.0; implementation details `UNVERIFIED`)
  - OpenZFS scrub/resilver priority scheduling (`UNVERIFIED`)
  - Linux `fanotify(7)` `FAN_Q_OVERFLOW` handling (`UNVERIFIED`).

---

### R3-11: Registered Buffer Slabs (`IORING_REGISTER_BUFFERS`) & Fixed File Tables (`IORING_REGISTER_FILES`) + Async Discard in `io_uring` `IoBackend`
- **Target Gap / Risk:** Directly resolves backlog item **`B-P2-07`** ("Bound on io_uring in-flight read bytes — today ~4 GiB — required before io_uring can become default" per `ADR-0013`) and removes per-I/O `fdget()` and `get_user_pages()` kernel page-pinning overhead at high NVMe IOPS. Also incorporates Linux 6.12+ async discard (`TRIM`) support for VOM local chunk reclamation.
- **Concrete Mechanism & Crate Fit:**
  - Upgrade `nerofs-storage`'s opt-in `io_uring` `IoBackend` (currently using `io-uring` `0.7.17` on dedicated ring threads) with:
    1. A pre-allocated, strictly bounded **Registered Buffer Slab** (`IORING_REGISTER_BUFFERS`, configurable cap e.g. 64–256 MiB aligned to `B-P2-07`), handing out RAII `IoBufLease` handles so in-flight DMA memory is structurally bounded and never exceeds `RLIMIT_MEMLOCK` (falling back gracefully to unregistered `io_uring` or blocking pool if registration returns `ENOMEM`).
    2. An LRU **Fixed File Slot Table** (`IORING_REGISTER_FILES`) for hot `nerofs-journal` segments and VOM local pack files.
    3. Support for async `fallocate(FALLOC_FL_PUNCH_HOLE)` / Linux 6.12+ async discard when reclaiming deleted VOM chunks.
  - Isolate all `unsafe` buffer-slice/pointer plumbing inside `nerofs-storage/src/io/uring/` and document in `SECURITY_ARCHITECTURE.md` unsafe inventory (`A10`).
- **Target Phase & Effort:** Phase 2 (required for `B-P2-07` / `ADR-0013` follow-up) | **Effort:** M.
- **Measurable Acceptance Criteria:**
  1. Under sustained QD128 read saturation, `io_uring` backend RSS/pinned buffer memory never exceeds the configured `IoBackend` budget (`B-P2-07` resolved).
  2. Benchmark harness (`BENCHMARK_STRATEGY.md` / `S-02` follow-up) publishes raw IOPS and CPU/op comparison between blocking pool, unregistered `io_uring`, and registered-buffer/fixed-file `io_uring` on the lab VM.
  3. Containerized CI test with low `RLIMIT_MEMLOCK` falls back cleanly without panic or `unwrap`.
- **Prior Art to Verify:**
  - `tokio-rs/io-uring` (`io-uring` `0.7.17` in `Cargo.lock`; license/API `RegisterBuffers` `UNVERIFIED` in crate docs)
  - `rustfs-uring` / `rustfs-rio` (`https://github.com/rustfs/rustfs`, Apache-2.0; `UNVERIFIED` implementation)
  - Linux 6.12 async discard `io_uring` patches (`UNVERIFIED`).

---

### R3-12: Completion-Tracked `IORING_OP_SEND_ZC` / `splice` Egress & Linux 6.15+ `io_uring` `zcrx` Experiment for Bulk Ingest
- **Target Gap / Risk:** Extends `I-20` / `R2-04` (which define the copy-count metric gate but not the safe kernel buffer-lifetime mechanism). Naive `MSG_ZEROCOPY` / `IORING_OP_SEND_ZC` causes silent data corruption if a buffer is reused before the kernel's asynchronous notification (`SO_EE_ORIGIN_ZEROCOPY` / `CQE_F_NOTIF`) arrives; additionally, Linux 6.15+ `io_uring` `zcrx` unlocks zero-copy network receive for multi-GB AI checkpoint/S3 ingest on plaintext/hardware-offloaded paths.
- **Concrete Mechanism & Crate Fit:**
  - **Safe Zero-Copy Egress (`nerofs-storage` + `nerofs-nfs` / `nerofs-s3`):** For paths marked eligible in `R2-04`'s capability table (plaintext TCP or hardware-offloaded `kTLS`), implement a `ZeroCopyEgressPool` holding arc-counted registered/pinned buffers (`R3-11`). When `IORING_OP_SEND_ZC` (or `MSG_ZEROCOPY`) submits a send, the buffer lease stays pinned until the kernel delivers `IORING_CQE_F_NOTIF` (or `MSG_ERRQUEUE` `SO_EE_ORIGIN_ZEROCOPY`), preventing premature slab reuse. For NFM/decrypted local cache files, support `splice`-based pipe-ring streaming bounded per connection.
  - **Experimental `zcrx` Ingest Watch (Phase 6+):** Gate a prototype `zcrx` receive ring in `nerofs-storage` / `nerofs-s3` behind a runtime Linux ≥ 6.15 capability probe for large `PutObject` / ML checkpoint ingest, verifying BLAKE3 (`I-03`) directly from the `zcrx` user-mapped page before writing to `nerofs-journal`/VOM.
- **Target Phase & Effort:** Phase 5 (completion-tracked `SEND_ZC` / `splice` alongside `R2-04` and `kTLS`); Phase 6+ (`zcrx` spike) | **Effort:** M–L.
- **Measurable Acceptance Criteria:**
  1. Stress test with rapid buffer recycling under `IORING_OP_SEND_ZC` + simulated socket backpressure + abrupt client disconnects produces 0 buffer-use-after-free / data-corruption errors (verified by end-to-end BLAKE3 check on receiver) and passes `R2-04`'s copy-ratio floor gate.
  2. Explicit copy-count table enforces that SMB encrypted and userspace-TLS paths never enter the `SEND_ZC`/`splice` path.
- **Prior Art to Verify:**
  - Linux `io_uring` `IORING_OP_SEND_ZC` & `zcrx` documentation (`https://kernel.org`, `UNVERIFIED` exact kernel API details)
  - Netdev `kTLS` + zero-copy memory-bus analysis (`UNVERIFIED`)
  - `R2-04` (`research/raw/T14-round2-ideas.md`).

---

## 4. Verification Priorities for the Follow-Up Agent

1. **License & Crate Audits (`Cargo.toml` / `LICENSE`):** Directly verify `quinn`, `rustls/ktls`, `foyer`, `opendal`, `xet-core`, `lakeFS`, `3FS`, and `s3s` latest `0.11`/`0.12` conditional-write DTOs (`ParseETagError` fix status) against `docs/LICENSE_COMPLIANCE.md` (`AGPL-3.0-only` compatibility).
2. **ADR / Format-Impact Triage (`R2-12` gate):**
   - `R3-01` (stored ETag/version epoch in `redb`), `R3-02` (VOM erase-domain-scoped chunk refcounts), and `R3-06` (named manifest refs/branches) touch on-disk/metadata formats and should be evaluated before Phase 2 freezes `nerofs-metadata` / `S-07` (`ADR-0014`).
   - `R3-11` directly resolves `B-P2-07` (`ADR-0013` follow-up) and belongs in Phase 2 `WP-2.x`.
   - `R3-08` / `R3-09` / `R3-10` define the initial scope of `nerofs-advisor` while keeping `ARCHITECTURE.md` §6's crate-graph invariant (`core` never imports protocol crates) intact.
