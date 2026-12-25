# NeroFS — Backlog

> Status: **Proposed (Phase 0, 2026-11-29)**. Items are scheduled in `plan/phase-1` work packages; status per `PROJECT_STATUS.md` §1. Sizes are
> author estimates, not measurements (S < 1 engineer-month, M 1–3, L 3–9; not calendar time, since
> team size is unknown, see `ROADMAP.md`). Phases follow `ROADMAP.md` (1 Foundation … 7 Production).
> Sources: `ROADMAP.md`, `ARCHITECTURE.md`, `PROJECT_STATUS.md` §3–5, `DITTOFS_FEATURE_INVENTORY.md`,
> `research/raw/T8-ideas.md` (I-01…I-36), `research/raw/T9-ideas-prior-art.md`.
> Prior-art verdicts come from web-search snippets (T9) and are leads, not verified findings.

Legend: `(+)` = item added to the ROADMAP M1 list because an idea is FORMAT-IMPACT; it needs owner
acceptance (B-OWN-16) before it counts as M1 scope. Acceptance links A1–A10 are the M1 criteria in
`ROADMAP.md` (A1 build/test x86_64+aarch64, A2 clippy+deny, A3 property test, A4 crash test,
A5 fsync-failure, A6 fuzz, A7 metadata spike+ADR-0004, A8 I/O benchmark+ADR-0003, A9 path
confinement, A10 docs).

## 1. M1 work items ("Durable local core skeleton")

| ID | Title | Crate | Acceptance | Depends on | Size |
|---|---|---|---|---|---|
| B-M1-01 | Cargo workspace with the 9 crates; empty crates contain public trait definitions only, no placeholder logic on any execution path | all | A1 | B-OWN-09, B-OWN-13, B-OWN-14, B-OWN-15 | M |
| B-M1-02 | CI: `cargo build/test --workspace` on Linux x86_64 and aarch64 | CI | A1 | B-M1-01, B-OWN-14 | M |
| B-M1-03 | CI gates: fmt, clippy `-D warnings`, `cargo deny` with license allow-list, `cargo audit` (met by `cargo deny check advisories`, R-1.8-9) | CI | A2 | B-M1-02 | S |
| B-M1-04 | SBOM generation (moved to the first release pipeline, R-1.8-9) and crate-graph check (core never imports a protocol crate; `ARCHITECTURE.md` §6) | CI | A2 | B-M1-02 | S |
| B-M1-05 | Core: ids (64-bit inode, never reused in a dataset, plus 32-bit generation) and error model | nerofs-core | A1 | B-M1-01 | S |
| B-M1-06 | Core: TOML config loader, schema-validated, unknown keys rejected | nerofs-core | A1, A6 | B-M1-05 | M |
| B-M1-07 | Core: durability classes (`volatile`, `local-durable`, …), tracing setup, Prometheus endpoint | nerofs-core | A1 | B-M1-05, B-OWN-12 | M |
| B-M1-08 (+) | Core: injectable `Clock`/`Rng` seam and "no globals, no direct `std::time`/`std::fs` in core" rule (I-35, I-34) | nerofs-core | A1, A4 | B-M1-05 | S |
| B-M1-09 (+) | On-disk format version stamp and capability set on every persisted structure; binary refuses newer formats (I-27) | nerofs-core, journal | A4 | B-M1-05 | S |
| B-M1-10 | `IoBackend` trait and blocking-pool backend (`pread`/`pwrite`/`fsync` on dedicated threads); trait carries principal/share/class parameters (I-22) | nerofs-storage | A8 | B-M1-05, B-M1-08 | M |
| B-M1-11 | Simulated `IoBackend`: in-memory, records every write/fsync/rename, injects fsync errors and crash cuts (I-05) | nerofs-storage | A4, A5 | B-M1-10 | M |
| B-M1-12 | Journal: segments and records with CRC32C; record header carries algorithm id and format version (I-03, B-M1-09); records carry the fields a change feed needs (principal, protocol of origin, parent id) (I-18) | nerofs-journal | A3, A4, A6 | B-M1-05, B-M1-09, B-OWN-16 | M |
| B-M1-13 | Journal: group commit, sticky fsync failure (dataset goes read-only) | nerofs-journal | A5 | B-M1-10, B-M1-12 | M |
| B-M1-14 | Journal: recovery with torn-tail truncation, checkpoints | nerofs-journal | A4 | B-M1-12 | L |
| B-M1-15 | Metadata: `MetadataEngine` trait and engine-independent conformance suite | nerofs-metadata | A7 | B-M1-05 | M |
| B-M1-16 | Metadata: engine spike (redb, RocksDB, SQLite) and published report (spike S-01) | nerofs-metadata | A7 | B-M1-15 | L |
| B-M1-17 | Metadata: ADR-0004 accepted; chosen engine implemented and passing the conformance suite | nerofs-metadata | A7 | B-M1-16 | L |
| B-M1-18 | In-memory reference model (and in-memory metadata engine for tests) | nerofs-vfs, metadata | A3 | B-M1-15 | M |
| B-M1-19 | Native File Mode plane restricted to one local directory, `openat2` confinement | nerofs-storage | A9 | B-M1-10 | M |
| B-M1-20 | VFS minimal part 1: create, lookup, read, write, setattr (size, mode, times), all through the journal | nerofs-vfs | A3, A4 | B-M1-08, B-M1-13, B-M1-14, B-M1-17, B-M1-19 | L |
| B-M1-21 | VFS minimal part 2: rename (same and cross directory), unlink, mkdir, rmdir, readdir with cursor | nerofs-vfs | A3, A4 | B-M1-20 | L |
| B-M1-22 | Property tests: 10 000 random operation sequences vs the reference model (names, sizes, contents, link counts) | tests | A3 | B-M1-18, B-M1-21 | M |
| B-M1-23 | Crash-injection harness: kill-9 loops, at least 10 000 randomized crash points; dm-flakey later in lab VM | tests | A4 | B-M1-14, B-M1-21, B-M1-11 | L |
| B-M1-24 | fsync-failure injection test: no later write on the dataset reports success | tests | A5 | B-M1-11, B-M1-13 | S |
| B-M1-25 | Path-confinement test and fuzz (`..`, symlinks, absolute paths, NUL, overlong) | tests | A9 | B-M1-19 | S |
| B-M1-26 | Fuzz targets for journal and config decoders; 24 h run, crashes fixed with regression tests | tests | A6 | B-M1-06, B-M1-12 | M |
| B-M1-27 | io_uring `IoBackend` on dedicated ring threads (Linux); prefer a safe wrapper crate so the unsafe inventory stays empty, else ADR | nerofs-storage | A8, A10 | B-M1-10 | M |
| B-M1-28 | Benchmark harness skeleton; blocking-pool vs io_uring run on the lab VM with raw data published; ADR-0003 confirmed or amended (spike S-02) | bench | A8 | B-M1-10, B-M1-27, B-OWN-04, B-OWN-05 | L |
| B-M1-29 | Dev container (rootless Podman/Docker) and lab VM definition; not deployed without authorization | infra | A1 | B-M1-01, B-OWN-04 | S |
| B-M1-30 | Docs: `PROJECT_STATUS.md`, `CHANGELOG.md`, unsafe inventory (expected empty) | docs | A10 | all of the above | S |

Open points on M1 scope (found while breaking it down):
1. **A3 mentions "link counts" but the M1 VFS list has no `link`**; hard links are Phase 2. Either
   narrow A3 to directory and unlink link-count effects or add `link` to B-M1-21. Owner/ADR call.
2. **A10 "unsafe inventory expected empty" vs io_uring (B-M1-27)**: only holds if a safe wrapper crate
   is used; otherwise the `unsafe` block goes to `SECURITY_ARCHITECTURE.md` inventory (AGENTS.md rule).
3. **CRC32C vs a stronger checksum**: the ROADMAP names CRC32C; I-03 wants an algorithm id so a
   stronger checksum can be added without a format break. B-M1-12 adds only the field, not a new algorithm.
4. **Roadmap dependency "A4 needs lab VM for dm-flakey"**: B-M1-23 is split so the kill-9 part runs in CI
   and the dm-flakey part waits for B-OWN-04.

## 2. Owner-input items (from `PROJECT_STATUS.md` §3–4 and `ROADMAP.md`)

| ID | What is needed | Blocks |
|---|---|---|
| B-OWN-01 | `NeroFS_Architecture_and_Vision.pdf` (status §3.1) | Possible revision of Phase 0 decisions; Phase 0 exit |
| B-OWN-02 | NeroNet interface docs and repository (§3.2): received 2026-12-22, identity built | Phase 4; I-08, I-16 (NeroNet source), I-28; `NERONET_INTEGRATION.md` §5 |
| B-OWN-03 | License direction: open source / open-core / source-available (§3.3, D7) | First public code commit, accepting contributions, `THIRD_PARTY_NOTICES.md` policy |
| B-OWN-04 | Lab authorization: which Proxmox VM(s), storage, network (§3.4) | B-M1-28, B-M1-23 (dm-flakey part), B-M1-29 deployment, spike S-02, A8 |
| B-OWN-05 | Hardware inventory of the Lenovo servers: CPU, RAM, disks, NICs (§3.5) | B-M1-28 and `BENCHMARK_STRATEGY.md` plan |
| B-OWN-06 | Target customers and first use case (§3.6) | D4 order (NFSv3 first vs SMB first), Phase 3 scheduling |
| B-OWN-07 | RPO/RTO targets and supported client OS versions (§3.7) | I-04 checkpoint cadence, Phase 6 HA design, client test matrix |
| B-OWN-08 | D1: accept challenges C1–C7 (`PRODUCT_VISION.md`) | Phase 0 exit |
| B-OWN-09 | D2: ADR-0002 clean reimplementation with parity harness | B-M1-01 (ROADMAP dependency) |
| B-OWN-10 | D3: ADR-0006 per-share semantic profiles | Phase 2 VFS profile work, I-17, I-25 |
| B-OWN-11 | D4: ADR-0007 NFSv3 then SMB 3.1.1 | Phase 3 protocol order |
| B-OWN-12 | D5: ADR-0005 strict namespace durability by default | B-M1-07, B-M1-13 defaults, A4 definition |
| B-OWN-13 | D6: start with 9 crates instead of 19 | B-M1-01 |
| B-OWN-14 | Linux build environment: CI runner or authorized lab VM (§6; this Windows machine has no git/cargo/rustc) | B-M1-01, B-M1-02, everything in M1 |
| B-OWN-15 | Permanent location or git repository for the project files (§6) | Phase 1 start |
| B-OWN-16 | Accept or reject the `(+)` items and the FORMAT-IMPACT list in section 4 for Phase 1 | B-M1-08, B-M1-09, B-M1-12 field set |
| B-OWN-17 | Policy stance on privacy-sensitive features (I-13 detection, I-32 search, I-33 behavioral analytics): opt-in per share, retention, admin visibility | Phase 6 design of those ideas; not M1 |
| B-OWN-18 | Security contact channel (mailbox + key or forge private reporting) | First public release, `SECURITY.md` |

## 3. Parity items (inventory rows ruled "Restore" or "Reimplement (parity)")

Reference: `DITTOFS_FEATURE_INVENTORY.md` section and row title. "Restore" = `Restore (removed
upstream)`. Rows ruled `Reimplement (improved: …)` are not listed here; they are new-design work and
are tracked in the roadmap phases. Phase = inventory phase column (inventory §2 vocabulary).

### Phase 1
- Structured logging with rotation (§3.14)
- Benchmarks and CI nightly summary, `dfsbench` mapping (§3.14, §3.9 note)
- Unit tests (§3.16)
- CI matrix, PostgreSQL, PyKMIP, codecov, ci-health (§3.16; KMIP part is Defer)

### Phase 2
- `LockManager` byte-range, oplock, lease (§3.2)
- `LocalStore` journal interface, hole semantics (§3.2)
- `RemoteStore` / `RemoteBlockStore` / `ChunkReader` / `ChunkSealer` (§3.2)
- Block engine composing metadata, local, remote (§3.2)
- POSIX conformance, pjdfstest (§3.2, §3.16)
- In-memory metadata store (§3.3 "In-memory Badger store") and separate memory metadata store type — **Restore** (§3.3, §5 #13)
- Quota counters (share, user, group) (§3.3)
- In-memory remote block store, test backend (§3.4)
- Local filesystem payload store, DirectWriteStore — **Restore** (§3.4, §5 #4)
- Block codec and sealer (§3.4)
- Read cache with prefetch and sequence tracking (§3.5)
- Bounded local cache, write backpressure, no-space mapping (§3.5)
- Remote sync: syncer, SyncQueue, health-gated offline mode (§3.5)
- Garbage collection, reconcile, orphan reclaim, compaction (§3.5)
- Journal record CRC covering FileID (§3.15)
- Share removal purges metadata, journal and local blocks (§3.8)

### Phase 3
- NFSv3, 22 procedures (§3.1); MOUNT v3; Portmap/rpcbind v2; RPCBIND v3/v4; NLM v1/v3/v4; NSM
- NFS duplicate request cache; NFS grace period and reboot recovery (§3.1, §3.5)
- AUTH_NULL, AUTH_UNIX; `AUTH_BADCRED` refusal on unusable credentials (§3.1, §3.15)
- Network gate with `StaticFabric` and deny-by-default listener-zone binding (ADR-0008), before the first protocol listener; until krb5 or NFS-over-TLS exists, NFS listeners only in zones the admin marks trusted
- NFSv4.1 COMPOUND with ~35 ops and sessions; NFSv4 ACLs (§3.1, scheduled before SMB per ADR-0017). NFSv4.0 is Phase 5 (below)
- SMB2 command set (19 commands); SMB 2.1 dialect (opt-in per share with a warning; 2.0.2 never); SMB 3.0/3.0.2 (opt-in per share) and 3.1.1 with preauth integrity, default minimum 3.1.1 (§3.1)
- SMB signing and encryption; SMB oplocks and leases V1/V2; SMB byte-range locks; SMB LSARPC is Phase 5 (below)
- LDAP identity, idmap_ad / idmap_rid style (§3.6)
- NTLMv2 and MIC; SPNEGO (§3.6)
- Share permission check (NFS); export access policy; share permission on SMB TREE_CONNECT; default share permission `none` (§3.7)
- Squash modes; UID/GID identity mapping; SID mapping and well-known SIDs; POSIX-to-DACL synthesis and CREATOR_OWNER (§3.7)
- Identity abstractions (`Translator`, `IdentityProvider`) (§3.2)
- Extended attributes, 256 KiB bound (§3.3)
- E2E tests with real NFS/SMB clients; NFS conformance and knfsd baseline; SMB conformance (smbtorture, WPTS); crash tests, scenarios, clients, pcap corpus, spec citations (§3.16)

### Phase 4
- mDNS discovery (§3.1)
- Share CRUD, enable, disable, status — enable/disable semantics are **Restore** (§3.8, §5 #3)
- Per-share NFS export config; adapter enable/disable/settings (§3.8)
- Mounts listing, client sessions, eviction; grace control; share hot reload (§3.8)
- Permission grants (user, group, SID per share); netgroups; quotas (share and per identity) (§3.7)
- Per-adapter and per-store health endpoints (§3.14)
- TLS config helper (client-side custom CA, mTLS) (§3.15)
- Request log with unforgeable address (§3.15)

### Phase 5
- NFS-over-TLS RFC 9289 (§3.1)
- NFSv4.0 COMPOUND (~35 ops); NFSv4.1 backchannel, directory delegations, CB_NOTIFY; NFSv4.2 (ALLOCATE, DEALLOCATE, SEEK, READ_PLUS, CLONE, xattrs) (§3.1)
- SMB directory leases; durable handles v1/v2; CHANGE_NOTIFY; multichannel; LSARPC and netlogon-related pipes; server-side copy (FSCTL_SRV_COPYCHUNK) (§3.1)
- WS-Discovery (§3.1)
- NTLM, guest and anonymous refused under `require_kerberos` (§3.6)
- Metadata store check and repair (§3.3)
- Metadata backup and restore, REST routes included — **Restore** (§3.3, §3.10, §5 #2, #28)
- Compression middleware (zstd, lz4) (§3.4)
- Cold seeding and warm-up (§3.5)
- Share snapshots; snapshot policies; trash / recycle bin; durable handle listing and delete (§3.8)
- Integration, Kerberos and AD DC tests (§3.16)

### Phase 6
- PostgreSQL file-metadata store — **Restore** (§3.3, §5 #11)
- SQLite file-metadata store — **Restore** (§3.3, §5 #12)
- Kubernetes operator (CRD), Helm chart, dynamic adapter management, operator hardening, "Authorized" condition, operator tests (§3.13, §3.16)

### Phase 7
- Single static binary, userspace, no FUSE (§3.12)
- docker-compose stack; goreleaser multi-OS builds; cosign keyless signing with SHA-pinned Actions; Linux packages and installer script; systemd unit (§3.12)
- Windows binaries (CLI client only; server stays Linux first) — **Restore** (§5 #1)

Parity items found only through T1/T2 commit subjects (status Unknown in the inventory) must be
re-baselined against DittoFS source before they are promised (inventory §7, §8).

## 4. Ideas backlog (T8 ideas with T9 verdict and NeroFS decision)

Decisions: **Adopt-now-design** = decide the format, trait or schema in Phase 0–2 (implementation may
come later); **Adopt-later** = additive, schedule by demand after the design-in-now set; **Redesign** =
T9 prior art shows a known problem, so the idea changes before adoption; **Drop** = not pursued.
No idea is Drop: T9 found no evidence that justifies dropping one, only the five redesigns below.
FORMAT-IMPACT = on-disk format, handle, journal record, audit record, or a trait/signature that every
crate would have to change later.

| ID | Idea | T9 verdict | Decision | Reason | Flag |
|---|---|---|---|---|---|
| I-01 | Merkle-rooted verifiable snapshots | Table stakes (concept) | Adopt-now-design | Snapshot representation must be the manifest tree; root over a multi-protocol namespace is open | FORMAT-IMPACT |
| I-02 | Continuous scrub with read-repair | Table stakes (ZFS, Btrfs) | Adopt-later | Roadmap puts scrub in Phase 2; needs I-03 checksums and a QoS class; cross-tier repair Phase 6 | |
| I-03 | End-to-end ingest checksums, algorithm agility | Table stakes | Adopt-now-design | One header field now avoids a journal format break (B-M1-12) | FORMAT-IMPACT |
| I-04 | Self-describing remote objects | Table stakes (footer index); namespace rebuild open | Adopt-now-design | Object layout is hard to change once buckets exist; also the basis of the restored metadata backup (§3 Phase 5) | FORMAT-IMPACT |
| I-05 | Power-loss and fault-injection campaign | Table stakes (technique) | Adopt-now-design | Simulated `IoBackend` is part of M1 (B-M1-11); publishing a durability matrix is the open part | FORMAT-IMPACT (trait) |
| I-06 | Hash-chained, externally anchored audit log | Reuse possible (Trillian, Rekor design) | Adopt-now-design | Chain and checkpoint record shape and separate signing key must be fixed with the audit schema; anchors Phase 4–7 | FORMAT-IMPACT |
| I-07 | Capability-bound NFS handles with key epochs | Differentiator (nfsd snippet unverified) | Adopt-now-design | `ARCHITECTURE.md` §4.3 already has two keys; add explicit epoch field and zone tag; handle is a persistence contract | FORMAT-IMPACT |
| I-08 | Device attestation as policy input | Table stakes | Adopt-later | Phase 4; blocked by NeroNet docs (B-OWN-02); TPM and OS attestation APIs vary | |
| I-09 | Policy-as-code, verifiable language | Reuse possible (Cedar, Cedar Analysis) | Adopt-later | Fix the policy-engine interface now; language choice via spike S-06 in Phase 2 | |
| I-10 | Explainable access decisions | Table stakes (simulators) | Adopt-now-design | `Decision` carries a structured trace and audit ids on the wire only; audit record needs the inputs | FORMAT-IMPACT |
| I-11 | Dry-run policy replay against audit history | Differentiator | Adopt-later | Phase 4; only the audit-record inputs (policy version, ACL version, zone, device) are needed now (via I-10) | |
| I-12 | Per-file/per-dataset crypto-erase | Risky (fscrypt residual plaintext) | **Redesign** | Claim only what key destruction removes; list residual copies (caches, snapshots, remote tier, index) and test each; dedup only within an erase domain; ADR before any format freeze (R2-01) | FORMAT-IMPACT |
| I-13 | Ransomware canaries and entropy detection | Table stakes (ONTAP); false positives (CryptoDrop) | **Redesign** | Alert-first, no automatic lockout by default; shadow mode to measure false positives; roadmap places detection in Phase 6 (R2-02) | |
| I-14 | Immutable time-locked snapshots (WORM) | Table stakes (SnapLock, Object Lock) | Adopt-now-design | Hold metadata, "locks only get longer" clock rule and GC holds are core invariants; compliance mode and UI Phase 6 | FORMAT-IMPACT |
| I-15 | Quorum approval for destructive admin ops | Table stakes | Adopt-later | Phase 6; opt-in per operation (single-admin sites) | |
| I-16 | Revocation fan-out with measured bound | Differentiator | Adopt-now-design | Each edge adapter must implement a revoke handler through the adapter trait from the start | FORMAT-IMPACT (trait) |
| I-17 | Semantic-profile linter and protocol lens | Differentiator, PROVISIONAL (prior art not searched) | Adopt-later | Needs the shared name-mapping module and ADR-0006; prior-art search still owed | |
| I-18 | Unified change feed from the journal | Risky (Debezium slot growth) | **Redesign** | Hard cap on cursor lag and journal retention with an alarm; consumer classes; overflow forces resync (R2-03); fields in journal records now | FORMAT-IMPACT |
| I-19 | Lock and lease inspector, forced break | Table stakes | Adopt-later | Phase 3–5; state manager must be queryable by design | |
| I-20 | Zero-copy read/write paths | Risky (ksmbd: no signing/encryption over RDMA) | **Redesign** | Scope to plaintext and kTLS paths; borrow-from-request-buffer codec design now; claims need a copy-count metric (R2-04) | |
| I-21 | Adaptive chunking, content-aware policy | Reuse possible (FastCDC implementations) | Adopt-now-design | Only the variable-descriptor manifest now; heuristics Phase 5 and only if dedup is accepted (inventory §3.4 defers dedup) | FORMAT-IMPACT |
| I-22 | Per-share/principal QoS, background classes | Table stakes | Adopt-now-design | Principal, share and class on every VFS and `IoBackend` call; scheduler later (Phase 4–5) | FORMAT-IMPACT (signature) |
| I-23 | Small-file inline storage, namespace batching | Table stakes | Adopt-later | Value-size limit becomes a metadata-spike criterion (S-01); 1M-small-file benchmark in Phase 2 | |
| I-24 | Declarative GitOps config, plan/apply, drift | Table stakes | Adopt-later | Phase 4; M1 config loader (B-M1-06) should stay schema-first so this is additive | |
| I-25 | One snapshot catalog on every protocol | Risky (Samba/ZFS naming mismatches) | **Redesign** | Write a canonical naming spec and per-protocol conformance tests before committing to the catalog design (R2-05); metadata-level snapshots stay Phase 2 | |
| I-26 | Flight recorder, replayable trace | Differentiator | Adopt-later | Phase 3+; reuses parity-case format (AGENTS.md) | |
| I-27 | Online format migration with dry-run | Table stakes | Adopt-now-design | Version stamps and capability sets from day one (B-M1-09); tooling later | FORMAT-IMPACT |
| I-28 | Zone-aware policy, LAN-preferred paths, discovery | Table stakes | Adopt-later | Phase 4; blocked by B-OWN-02 | |
| I-29 | Data classification labels | Table stakes (Purview) | Adopt-now-design | Reserve the label field and inheritance semantics in metadata schema; policy Phase 4+ | FORMAT-IMPACT |
| I-30 | Cross-OS on-demand files, offline cache | Table stakes (Windows only verified) | Adopt-later | XL effort, Phase 4 desktop only; mobile deferred; see risk R8 | |
| I-31 | Chunk-aware delta transfer | Table stakes (Syncthing); authorization design open | Adopt-later | Phase 4–5; needs I-21 manifest and an existence-oracle design | |
| I-32 | Local ACL-faithful semantic search | Table stakes | Adopt-later | Phase 6+; opt-in, parser sandboxing, B-OWN-17 | |
| I-33 | Metadata-only behavioral anomaly detection | Table stakes | Adopt-later | Phase 6+; lowest priority, candidate to merge into I-13 | |
| I-34 | Embeddable library mode | Table stakes (embedding); VFS-level API open | Adopt-now-design | Costs little only if designed in: no globals, runtime-agnostic core (B-M1-08); publishing later | FORMAT-IMPACT (trait) |
| I-35 | Deterministic simulation testing | Reuse possible (madsim, licence to confirm) | Adopt-now-design | Clock/Rng/IoBackend/Transport seams in Phase 1; Tokio determinism unverified, see spike S-05 | FORMAT-IMPACT (trait) |
| I-36 | Conformance kit as a product | Table stakes | Adopt-now-design | Harness and reason-coded skips from Phase 1; scoreboard grows per phase; run GPL tools (smbtorture, xfstests) as external programs only | |

FORMAT-IMPACT set for Phase 0–2 (formats to fix before data exists): I-01, I-03, I-04, I-05, I-06,
I-07, I-10, I-12, I-14, I-16, I-18, I-21, I-22, I-27, I-29, I-34, I-35. I-12 vs I-21 vs I-31 (dedup,
encryption, per-file erase) conflict and need one ADR before any chunk or manifest format is frozen
(T8 §12 item 4). Cryptographic items (I-06, I-12, I-14, I-31) need security review and only crates
named in `RUST_TECHNOLOGY_EVALUATION.md` (AGENTS.md: no custom crypto).

## 5. Spikes

Exit criteria give the decision rule; numeric thresholds are fixed in the spike plan before the run,
so results cannot be fitted afterwards. All results go to `research/` or `docs/` with raw data.

| ID | Spike | Question | Method | Exit criterion |
|---|---|---|---|---|
| S-01 | Metadata engine (feeds B-M1-16, ADR-0004) | Which embedded transactional KV (redb, RocksDB, SQLite) satisfies the `MetadataEngine` trait with crash safety and acceptable cost? | Implement the trait for each; run the same conformance suite, crash-injection (B-M1-11/23), and a workload of create/stat/readdir/rename on 1M small entries; record write amplification, recovery time, value-size limits (I-23), build/portability cost (aarch64) and licenses | One engine passes conformance and crash tests with zero invariant violations and the published numbers; ADR-0004 states the losing options and why |
| S-02 | I/O backend (B-M1-28, ADR-0003) | Does io_uring beat the blocking pool enough to justify the extra backend on the NeroFS write path, with fsync semantics unchanged? | Same workload through both `IoBackend` implementations on the lab VM (journal append + fsync, random reads); raw data published | ADR-0003 confirmed or amended; default chosen by data; durability behavior identical across backends |
| S-03 | Kerberos/GSS acceptor (R1) | Can a Rust SPNEGO/Kerberos acceptor (sspi) or an isolated system-GSSAPI helper (libgssapi) serve SMB and RPCSEC_GSS acceptor roles? | Build a minimal acceptor for both; test against an AD DC and FreeIPA with krb5, krb5i, krb5p, keytab rotation; helper runs out-of-process (`ARCHITECTURE.md` §4.8, TM-SC-04); fuzz the IPC | Interop matrix recorded; one implementation chosen by ADR (Phase 3); NTLM stays behind a feature. Due before Phase 3 |
| S-04 | smb-msg reuse (R2) | Can `smb-msg`/related crates provide SMB2/3 message types, or must NeroFS own the codec? | Read crate source and licenses; round-trip captured SMB 3.1.1 traffic; fuzz decode; check pre-1.0 stability and maintenance (R7); check zero-copy borrow ability (I-20) | Decision recorded: reuse (pinned, wrapper trait) or own codec; license compatible with `LICENSE_COMPLIANCE.md`. Due before Phase 3 |
| S-05 | Deterministic simulation on Tokio (I-35, I-05) | Can the core run under a seeded scheduler with virtual time (current-thread Tokio plus madsim/turmoil or own seams) without forking the runtime? | Prototype the journal and a toy state manager behind `Clock`/`Rng`/`IoBackend`/`Transport`; replay the same seed twice; inject drops and fsync failures | Two runs of one seed produce byte-identical traces; if not feasible, ADR-0003 records the limit and the fallback (seams only plus shuttle/loom on units) |
| S-06 | Policy language (I-09) | Is Cedar (with Cedar Analysis) fast and expressive enough for per-operation decisions with a revocation epoch? | Encode share, zone, device and ACL-class rules; measure decisions/s per core; try conflict analysis; compare with an in-house rule table | Decision on the engine interface and language; hot-path cost recorded; Phase 2 |
| S-07 | Encryption, dedup and erase-domain format (I-12, I-21, I-31) | What chunk/manifest layout lets key destruction erase a domain without breaking dedup or verification? | Paper design plus a small model: ciphertext-addressed chunks, plaintext hash inside, dedup scoped per domain; enumerate residual copies | One ADR before any manifest format is frozen; states what erase does and does not remove. Due before Phase 2 |
| S-08 | Snapshot naming across protocols (I-25) | Which naming and enumeration scheme do Windows Previous Versions, smbclient, NFS clients and S3 clients all accept? | Test matrix on the lab VM against Samba `vfs_shadow_copy2` as reference behavior and a stub catalog | Canonical naming spec and a per-protocol test list; before the catalog design is accepted |
| S-09 | NFSv4.1 session and restart recovery (ADR-0017) | Can NeroFS keep sessions, opens and locks correct for a Linux client across a server kill? | Sessions plus OPEN and LOCK over an in-memory file system; mount from Linux, take locks, kill the server, reclaim | Reclaim works in repeated kills with no conflicting lock granted, or the NFSv4.1 stage is re-planned. Due before the session engine is written |
| S-11 | iPhone key and pinning (ADR-0018) | Can the app and its File Provider extension sign in to a self-hosted server with a key in the Secure Enclave, also in a background upload, and pin its certificate on a bare IP address? | Extend spike S-10 with TLS client authentication; simulator first, then a real phone | Works on a phone, or the weaker Keychain variant is chosen and stated. Postponed with the app (R-3.0-3); due before the sync interface is written |

## 6. Dependencies and risks of the backlog itself

- Critical path to M1 exit: B-OWN-14 → B-M1-01/02 → B-M1-12 → 13/14 → B-M1-16/17 → B-M1-20/21 → B-M1-22/23. A8 runs parallel but needs B-OWN-04/05.
- R3 (journal durability bugs) is the main schedule risk: B-M1-14 and B-M1-23 are the largest items and gate everything above them.
- The `(+)` items add roughly three S-size tasks to M1; if the owner declines them (B-OWN-16), Phase 1 format work becomes more expensive later (T8 §11).
- Sizes and the critical path are estimates; none was derived from measured velocity. Re-estimate after the first two M1 items finish.

## Phase 2/3 items from the Phase 1 exit review

Source: the G6 whole-phase review (`plan/phase-1/reports/reviews/phase-1-g6.md`) and the rulings
R-1.8-4, R-1.8-6, R-1.8-8 and R-1.8-10; B-P2-12 and B-P2-13 come from R-1.8-13 and B-P2-14 from R-1.8-17
(`plan/DECISIONS.md`). None of these affects an acknowledged
write in Phase 1; each has the step that owns it. "Finding" is the G6 finding id.

| ID | Item | Why it is deferred | Finding | Owner step |
|---|---|---|---|---|
| B-P2-01 | Protect acknowledged journal records past the engine's applied LSN against a bit flip in the last segment: each record batch carries the durable LSN known when it was written, so a valid later record proves an earlier damaged one was acknowledged (journal format v2). Until then recovery logs every truncation (R-1.8-4) | needs a journal format change and its own G4 run; step 2.2 reworks journal truncation anyway; no user data exists in Phase 1 | CJ-1 | 2.2 |
| B-P2-02 | Periodic metadata scrub with `Database::check_integrity` (promised by R-1.3-9) | scrub is Phase 2 scope; until it exists a metadata file damaged after a clean close can panic a read instead of returning `Corrupt` | MD-1 | 2.5 |
| B-P2-03 | Metadata recovery time at realistic sizes and the quick-repair decision (promised by R-1.3-10) | needs the 1M-file baseline, which Phase 1 does not produce | MD-1 | 2.6 |
| B-P2-04 | Extend the clock, randomness, environment and file-system call bans (today only `nerofs-core`) to every crate that must be deterministic | one lint configuration per crate and a decision on which crates are exempt | CJ-3 | 2.1 |
| B-P2-05 | Journal fuzz targets over multi-segment recovery and a committed seed corpus | needs the journal truncation rework of B-P2-01 first | CJ-4 | 2.2 |
| B-P2-06 | Real-kernel `EIO` injection (dm-flakey `error_writes`) for the sticky-failure path, today proven only on the simulator | the Phase 2 corruption-injection gate owns real-kernel fault injection | CJ-5 | 2.5 |
| B-P2-07 | Bound on io_uring in-flight read bytes (today `entries` × 16 MiB, about 4 GiB, against 64 MiB on the pool) | the backend is opt-in; the bound is required before io_uring can become a default | ST-2 | before any default change (ADR-0013 follow-up) |
| B-P2-08 | `setattr(mode)` on a file whose owner read bit is clear (non-root server) | needs the semantics work on mode and ACL handling | ST-3 | 2.4 |
| B-P2-09 | Crash and model test with concurrent client threads | the Phase 1 VFS test drivers are single-client | VF-4 | 2.3 |
| B-P2-10 | `SimData` is more lenient than `NativeData` across a process kill (writeback of unsynced data) | affects test fidelity only, not the real plane | VF-5 | 2.1 |
| B-P2-11 | Metadata test gaps: a real redb failure in the fail-stop test, `single_writer` conformance proving that it blocks, small redb backend cases | test depth, no known defect | MD-3, MD-8, MD-9 | 2.5 |
| B-P2-12 | redb commits sync through std (`File::sync_data`), which retries on `EINTR`; make the metadata engine's fsync single-shot (upstream option, a wrapped storage backend, or a ruling that the fail-stop engine plus journal replay bounds the effect) | R-1.8-5 covers the pool and the journal only | G6 code-wave review | 2.5 |
| B-P2-13 | The data plane's maximum-file-size probe allocates real space on file systems without sparse files (vfat, exfat) | ext4/xfs are the Phase 1 targets (R-P-2) | G6 code-wave review M-2 | 2.1 |
| B-P2-14 | Default size of the blocking I/O pool (4 threads): 16 threads doubled QD32 random reads but lost 26 % on QD1 buffered writes in the A8 run | a tuning value, measured on the Phase 2 workload rather than a micro-benchmark (ADR-0013) | A8 benchmark, ADR-0013 | 2.6 |
| B-P2-15 | Scattered writes into a sparse file of the native store walk the whole list of pending operations of that file, under the mutation lock | slow only with many pending writes to one sparse file | review of `7f405d0` | 2.6 |
| B-P2-16 | A data disk that fails while nothing waits to be written does not mark the dataset as failed: operations get I/O errors, but health checks stay green until the next write | nothing is acknowledged wrongly; the owner learns of it late | T-K3 (WP-2.5b) | 2.6 |
| B-P3-01 | A "file too large" error kind (NFS3ERR_FBIG); until then the VFS answers `InvalidArgument` for a write end or size above the data plane's limit (R-1.8-6) | the NFS protocol layer is Phase 3 | VF-1 | 3.1 |
| B-P3-02 | VFS-level write epoch ("unstable data may have been lost") for PC-72 | needs the NFS write verifier of Phase 3 | VF-6 | 3.1 |
| B-P3-03 | Subtree check for NFS handles: a handle works only while its inode is below the root of its export. Today a directory moved out of an export stays usable for clients that hold a handle (R-MB2-20, `THREAT_MODEL.md` TM-AC-03) | A walk to the export root on every call costs reads, and a file with several hard links has no single parent; needs a design and a measurement | review 2026-12-23, N3 | 3.1 |
| B-P3-04 | Compare the data directory with the end of the journal before a damaged tail is cut, so that a start that this check refuses leaves the journal as it was | Today the journal is repaired first; the owner needs a copy to go back (`OPERATIONS.md` section 5.6) | review 2026-12-23, durable mark | 3.1 |

## Round 2 ideas (R2-01…R2-12) — verification results

Source: `research/raw/T14-round2-ideas.md` (ideas), `research/raw/T16-round2-prior-art.md` (prior art, search snippets — UNVERIFIED until pages are read).

| Idea | Verdict | Decision |
|---|---|---|
| R2-01 erase ledger / deletion receipts | Differentiator for the **ledger and receipt**; the "crypto-erase guarantees no plaintext remains" claim is contradicted by fscrypt prior art (residual plaintext in caches/journals) | Adopt-later, scoped: claim only "keys destroyed + receipt", never "no plaintext anywhere" |
| R2-02 learn-before-act ransomware detection | NetApp ARP already ships learning mode | Adopt-later; differentiate on cross-protocol scope (SMB + NFS + S3 signals in one model) |
| R2-03 bounded change-feed retention | PostgreSQL replication slots retain unlimited WAL by default (known operational failure) | Adopt-now-design: cursor lag bound and slot expiry are part of I-18's design |
| R2-04 copy-ratio claim gate | Differentiator (provisional) | Adopt-later |
| R2-06 exact-or-refuse ACL mapping | IETF drafts confirm NFSv4↔POSIX ACL mapping is lossy | Adopt-now-design (matches ADR-0006 refusal rule) |
| R2-07 principal link model | Differentiator (provisional; only Samba idmap searched) | Adopt-later, needs identity design review |
| I-17 cross-protocol lens | Differentiator (provisional; only vfs_catia and Mountpoint searched) | Adopt-later |
| Other R2 ideas | See T16 table | Triage at Phase 1 planning |

Loop status: round 1 (T7 projects → T8 ideas → T9 verification), round 2 (T14 ideas → T16 verification), and round 3 (T20 ideas → T21 verification) complete.

## Round 3 ideas (R3-01…R3-12) — verification results

Source: `research/raw/T20-round3-ideas.md` (ideas), `research/raw/T21-round3-prior-art.md` (prior art, license checks via `crates.io` / `docs.rs` / primary repos).

| Idea | Prior art / Crates (license) | Decision |
|---|---|---|
| R3-01 Atomic S3 conditional writes (`If-Match`/`If-None-Match`) | `s3s 0.17.0` (`Apache-2.0`), `opendal 0.59.5` (`Apache-2.0`) | Adopt-later (Phase 5 S3 backend enforces CAS) |
| R3-02 Erase-domain-safe server-side `CLONE`/`COPY`/`READ_PLUS` | RFC 7862 (standard) | Adopt-later (Phase 3+ NFSv4.2) |
| R3-03 Pure-Rust SMB3 over QUIC (`UDP/443`) | `quinn 0.11.12` (`MIT OR Apache-2.0`); avoid `lxin/quic` (`LGPL-2.1` libquic / out-of-tree kernel module) | Adopt-later (Phase 3+ SMB) |
| R3-04 In-process RFC 9289 NFS-over-TLS (`AUTH_TLS`) | RFC 9289 (standard), `ktls 6.0.2` (`MIT OR Apache-2.0`) | Adopt-later (Phase 3+ NFS TLS) |
| R3-05 Header-aware `safetensors`/`Parquet` prefetch | AI workload specs | Adopt-later (after Phase 2 object plane) |
| R3-06 Content-addressed mutable branches & pinned refs | `huggingface/xet-core` (`Apache-2.0`); **FORBIDDEN**: `treeverse/lakeFS >= v1.87.0` (`BUSL-1.1`) | Adopt-later, clean-room only (never inspect `lakeFS >= v1.87.0`) |
| R3-07 Scan-resistant hybrid cache (`S3-FIFO`) | `foyer 0.22.3` (`Apache-2.0`, `S3FifoConfig`) | Adopt-later (Phase 2/5 cache tier) |
| R3-08 Per-protocol stage latency attribution (`nerofs-advisor`) | `hdrhistogram 7.6.0` (`MIT OR Apache-2.0`); `WP-PA1` now on `main` | **Adopt-now**: `HdrHistogram` tail-latency upgrade in `nerofs-advisor` |
| R3-09 Automated client mount-option advisor (`nerofs-advisor`) | `WP-PA1` base on `main` | Adopt-later |
| R3-10 Risk-weighted self-healing scrub | `WP-PA1` + VFS scrub | Adopt-later |
| R3-11 `io_uring` registered buffers & `Fallocate` | `io-uring 0.7.17` (`MIT OR Apache-2.0`, already in `Cargo.lock`) | **Adopt-now**: registered buffers + `opcode::Fallocate` fast-path (check `check-unsafe.sh`) |
| R3-12 `IORING_OP_SEND_ZC` / `zcrx` bulk ingest | Linux 6.15+ `io_uring` (`UNVERIFIED` kernel details) | Deferred / research spike |

## Security follow-ups (internal review, 2026-12-22)

| Item | Why |
|---|---|
| One memory bound for requests that wait, above all large writes | The bound today is per connection; replies have one for all since 2026-12-25 |
| Reserve of free space, checked before a write is accepted | A full disk fails the dataset until a restart |
| Checksums for the native data plane | Damage by the disk is not detected |
| Audit trail of file operations, hash-chained | Only connections, mounts and refused handles are recorded |
| Fuzz target for the duplicate request cache and the connection loop | Not covered by fuzzing |
| NFS over TLS (RFC 9289) or Kerberos | Identities and data are cleartext on the network |
