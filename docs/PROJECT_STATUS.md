# NeroFS — Project Status

> Updated: 2026-12-23, single rows 2027-01-01; where each feature stands now: `plan/ROADMAP-REVIEW-2026-12.md`, section 9 · Phase: **1 — Foundation done** (`phase-1-exit` signed off 2026-12-11) + **Mini-Beta Lane (MB-1..MB-4) merged to `main`** (`plan/phase-2/reports/mini-beta-evidence.md`) + `nerofs-advisor` (`WP-PA1`) + Feature Finder Round 3 (`T20`/`T21`) + **Phase 2 WP-2.1a/2.3/2.1b/2.1c/2.2a/2.2b/2.4a/2.4b/2.4c/2.2c** · Code: core, journal, redb 5 metadata, storage (`io_uring` opt-in, Virtual Object Mode + S3 remote tier + GC/compaction), VFS (links/symlinks/perms/cookies/epoch, `remote-durable`, GC/reconcile/purge, `mknod`/xattrs/sparse/open-unlinked/`EXDEV`, semantic profiles + Unicode 18.0 casefold/NFD index, NFSv4 ACLs), network gate (`StaticFabric`), ONC RPC/MOUNT v3/rpcbind/NFSv3 (21/22 procs, `MKNOD` refused), `nerofs-server`, `nerofs-advisor`

## 1. Component status

| Component | Status |
|---|---|
| Every storage, protocol and management feature not listed below | Planned |
| Cargo workspace (10 crates, incl. `nerofs-advisor`), `nerofs-server --version/--help`, CI gate G1 | Implemented and Tested in WP-1.0 / WP-PA1 (CI green on GitHub for x86_64 and aarch64) |
| `nerofs-core`: ids, error model (`ErrorKind::Unavailable`), format stamps, `Clock`/`Rng` seams, durability classes, config decoder (schemas 1 and 2), metrics registry, Phase 2 crypto (`NFCE`/`NFKS`, HKDF-SHA256/AES-256-GCM, BLAKE3, `derive_gear_table`, `zeroize`) | Implemented and Tested in WP-1.1 / WP-MB1 / WP-2.1a / WP-2.1c / WP-2.2a (93 unit tests; `config_decode`, `chunk_envelope`, `key_store_record` fuzzed) |
| `nerofs-server check --config`, `serve --config` (network gate, listeners, datasets, NFSv3/MOUNT v3/rpcbind, SIGTERM drain) | **Implemented** (MB-1..MB-4; `docs/USER_GUIDE.md` verified end-to-end; 205/205 LAN `SIGKILL` recovery cycles in `plan/phase-2/reports/mini-beta-evidence.md`) |
| Object mode in `nerofs-server` (WP-2.2c): `mode = "object"`, encryption with a `local-file` or `openbao` key holder, S3 copies, scheduled garbage collection, space admission (WP-2.5a), `keygen`; `profile` and `switch-profile` for both modes | **Experimental**: can be switched on in the configuration file, off by default. Reviewed, and run on the lab with a real OpenBao server and a real S3 store (`plan/phase-2/reports/reviews/wp-2.2c-g2.md`). Object mode is not offered before the change for small writes. Keep another copy of the data (`plan/phase-2/WP-2.2c.md`, `docs/USER_GUIDE.md` §13) |
| `nerofs-security`: `Fabric`, `StaticFabric`, `NetworkGate`, rate-limited audit events, `KeyHolder` (`Memory`, `LocalSealedFile`, `OpenBaoTransit`), `FlatKeyStore` (`NFKB`) | **Implemented and Tested** in WP-MB1 / WP-2.1a (`gate.rs`, CIDR property tests, G2 crypto review `plan/phase-2/reports/reviews/wp-2.1a-g2.md`, 27 tests) |
| `nerofs-nfs`: XDR, record marking, AUTH_NULL/AUTH_SYS + root squash, v2 HMAC-SHA-256 handles, MOUNT v3, minimal rpcbind, NFSv3 (21/22 procs; `MKNOD` returns `NFS3ERR_NOTSUPP`; `ErrorKind::Unavailable` → `NFS3ERR_JUKEBOX`), DRC, pre-auth byte budget | **Implemented** in MB-2a/MB-2b/WP-2.2a (107 tests; 600 s fuzz smoke: 32.8M runs, 0 crashes; two-VM LAN interop, 2 GiB SHA-256, `pjdfstest`, `fio`, T-L5 205/205 kills; stays `Implemented` until live DittoFS v0.37.0 parity recording per ADR-0007 / MB-Q5) |
| Benchmark harness (`tools/bench/`: `fio` scenarios, environment capture, scrub, summary; `io-backend.sh` compares the blocking pool with io_uring) | Implemented in WP-1.7a and WP-1.7b; the dev-VM smoke run is not publishable; the lab-VM backend comparison (A8, 162 runs) is in `plan/phase-1/reports/bench-1.7b/`, decided in ADR-0013 |
| `nerofs-advisor`: bottleneck advisor (`crates/nerofs-advisor`; probes, rules, JSON and Markdown report; observes and recommends only) | Implemented (tool) in WP-PA1; upgraded with `hdrhistogram` `p95`/`p99.9` tail-latency reporting (`R3-08`, schema-1 compatible); unit and integration tests on lab-VM fixtures; only the lab VM has been measured, thresholds are labelled starting points |
| `nerofs-storage`: `IoBackend`, blocking pool, confined native plane (Linux, `openat2`, `B-P2-13`), failure latch, sync barrier, Virtual Object Mode (`object::{cdc, pack, manifest, tier}`, FastCDC, `NFPK`, `NFMF`, bounded `LocalTier`, `SimObject` `B-P2-10`), remote tier (`object::{remote, remote_object, cache, remote_tier, s3, gc}`, `S3RemoteStore` on `object_store =0.14.3` with `rustls` + `aws-lc-rs`, `NFRO` footer, `ChunkReadCache` + `SeqTracker`, GC/holds/compaction/reconcile) | Implemented and Tested in WP-1.4 / WP-2.1c / WP-2.2a / WP-2.2b (71 pool / 71 `s3` / 88 `io-uring` tests; `storage_path`, `pack_index`, `manifest_extents`, `remote_object_footer` fuzzed; live S3 lab verified in `plan/phase-2/reports/wp-2.2a-s3-lab.md`; `docs/STORAGE_ENGINE_DESIGN.md` §§4, 7, 8) |
| `nerofs-storage` io_uring backend (`UringBackend`, feature `io-uring`, Linux): dedicated ring threads, the first `unsafe` module (`uring.rs`, 8 `// SAFETY:` blocks, listed in `SECURITY_ARCHITECTURE.md` §9) | **Experimental, opt-in**; the blocking pool stays the default (ADR-0003, confirmed by ADR-0013 and `R3-11` buffered QD=32 benchmark). Upgraded with optional `IORING_OP_FALLOCATE` (`KEEP_SIZE`) and `FixedPool` (32 × 64 KiB registered fixed buffers with fallback on exhaustion/`RLIMIT_MEMLOCK`). Verified on lab VM: 70 storage tests (`io-uring` and `NEROFS_TEST_BACKEND=uring`), 7 VFS real-file tests (`NEROFS_VFS_IO_BACKEND=uring`) |
| `nerofs-vfs`: VFS core over the journal, the metadata engine and the storage plane, overlay, applier, checkpoint, recovery (cursors `applied`/`K`/`V`/`W`), record codec v3 (v4 when encrypted) (`NFMV`/`NFDV`/`NFCE`, `DatasetCrypto`, `Mknod`/`SetXattr`/`RemoveXattr`/`PunchHole`/`OrphanUnlink`/`ReclaimOrphan` `0x0110..=0x0115`, `SetProfile`/`CasefoldRename` `0x0120..=0x0121`, `RemoteCommit` `0x0170`, `RemoteGc` `0x0171`), `NativeData`, `ObjectData` (`Q2-07`/`Q2-12`/`Q2-30`, remote tier, `Durability::RemoteDurable`, GC/compaction/reconcile/purge, sparse `punch_hole`), `SimData` (`B-P2-10`), MB-3 links/symlinks/perms/cookies/epoch, `WP-2.3` unified state manager (`PC-30..PC-36`), `WP-2.4a` (`mknod`/`PC-64`, encrypted xattrs/`PC-50`/`T-O4`, sparse/`PC-63`/`PC-65`, open-unlinked & delete-pending/`PC-7`, `EXDEV`), `WP-2.4b` (semantic profiles `posix`/`windows`/`mixed`, Unicode 18.0 casefold/NFD index `C`, `PC-10..PC-16`, `PC-88`, `TM-PT-05`), `WP-2.4c` (NFSv4 ACLs, records `0x0130..=0x0133`, `PC-40`, `PC-41`, `PC-43`) | Implemented and Tested in WP-1.5 / MB-3 / WP-2.3 / WP-2.1b / WP-2.1c / WP-2.2a / WP-2.2b / WP-2.4a / WP-2.4b / WP-2.4c (`plan/phase-2/reports/e4-state-manager.md`, `plan/phase-2/reports/wp-2.2b-gc-evidence.md`, `plan/phase-2/reports/reviews/wp-2.1b-g2.md`, `wp-2.1c-g2.md`, `wp-2.2a-g2.md`, `wp-2.2b-g2.md`, `wp-2.4a-g2.md`, `wp-2.4b-g2.md`, `wp-2.4c-g2.md`; 256/256 + 1 `gc_sigkill`, 7/7 `io-uring` real, 8/8 release `v2`, 7/7 release `object`, 6/6 release `remote`, 8/8 release `gc` [10,000 `T-P5` + 10,000 `T-C1`], 1,000/1,000 ext4 `SIGKILL` `T-C2`, 7/7 release `wp24a`, 9/9 release `wp24b`, 16/16 release `wp24c`; exposed over NFSv3 by `nerofs-nfs`) |
| Packaging (`packaging/`: Debian package and archive for amd64 and arm64, systemd unit, `nerofs-backup` offline backup, restore and drill; `docs/OPERATIONS.md`) | Implemented; 17/17 end-to-end checks on Ubuntu 24.04 x86_64 and aarch64 in CI (run `51060160533`) and 17/17 on the lab VM, both at `27acad1`; review `plan/phase-2/reports/reviews/packaging-g2.md` |
| Local admin channel and the command `nerofs` (`status`, `quota`) | **Implemented** (step A of 3A.2, ADR-0020): a Unix socket for root and the server's own account, on in the packaged configuration, never on the network; `nerofs-server/tests/admin.rs`. `nerofs snapshot` lists, takes and deletes snapshots and brings one file or folder back (`plan/phase-3/WP-3-RECOVER.md`), in object mode. Commands for the restore of a whole dataset, erase and GC wait for what they need (`plan/phase-3/WP-3A.2.md`) |
| Spaces for single persons (ADR-0023): a folder with a limit and an export of its own, made with `nerofs space create` | **Experimental**, off by default: the server, the command, and a share with an account for each in the SMB bridge ([`SMB_BRIDGE.md`](SMB_BRIDGE.md#10-a-space-for-each-person)). Asking for one in NeroNet and a command to delete one come later |
| Web console `nerofs-console` (ADR-0022): alerts, space for each person, shares, backups, people and roles | **Implemented**, shows only: a process and user of its own that knows a read-only socket of the server (`[admin] view_socket`); off by default, private networks only. Password and one-time code, or a shared sign-in such as NeroID if an owner turns it on; passkeys, sign-in through NeroNet and every button that changes the storage come later |
| Old versions for each person (`[admin] versions_socket`, `plan/phase-3/WP-3-MY-VERSIONS.md`) | **Experimental**, off by default: the server's part, with the rights of the one person behind a share, and its pages in the web console |
| Health and metrics endpoint (`protocol = "metrics"`: `/healthz`, `/readyz`, `/metrics`) | **Implemented** (step 3.0 / plan 3A.3): off by default, loopback unless opted out, behind the network gate; `nerofs-server/tests/metrics.rs` drives a real journal failure. No login or TLS |
| `nerofs-metadata`: engine contract (ordered KV + applied LSN), `BatchEngine`, conformance suite, production engine on redb 5, schema v2 (`NFMV`/`NFDV`, `DomainRecord`, keyed-hash `D`, `W` drained cursor, `O ‖ pack_id` remote pack records, `G` `ProfileRecord` + Unicode 18.0 casefold index `C`, ACLs `A`, reserved prefixes) | Implemented and Tested in WP-1.3 / WP-2.1b / WP-2.2a / WP-2.4b / WP-2.4c (conformance suite; crash-replay with the journal under SIGKILL; 64 tests; schema v2 documented in `docs/METADATA_ENGINE_DESIGN.md` §3, fuzzed in `schema_v2_value`, `name_rules` and `acl_decode`, `B-P2-04` clippy bans active) |
| `nerofs-journal`: segments v3 with CRC32C records + `known_durable_lsn` (`B-P2-01` witness scan), durable mark for the last batch, group commit, sticky fsync failure, crash recovery, replay monotonicity, checkpoint retirement, `purge_all_segments` | Implemented and Tested in WP-1.2 / WP-2.1b / WP-2.2b (57 tests incl. `v1_segment_format_is_refused`, `bp201_*`, and `purge_all_segments`; G4 simulated + SIGKILL; fuzzed in `journal_record`, `journal_recover`, `journal_segment_v2`, `journal_recover_multi`; `B-P2-04` clippy bans active) |
| ADRs 0001–0013, ROADMAP, EXECUTION_PLAN | Accepted |
| Secure erase (`ADR-0014`): dataset and directory domains, sealing, key deletion, key roll, receipt, purge in the live dataset and in snapshots, restore without what was erased | Implemented and Tested in WP-2.5d (1000 crash seeds for each state on the lab VM; a live OpenBao server in CI). Library API only: no configuration key and no command. The chunks of erased data are freed by a later garbage collection |
| Other design docs | Document status: Proposed unless their banner says otherwise; not a feature label |
| Research reports | Researching (static analysis only; nothing built or run) |

## 2. What was done in Phase 0 (and how it was verified)

| Item | Evidence | Limits |
|---|---|---|
| Metadata of 13 reference repos (language, license, stars, activity, latest release) | `research/repo-metadata.json` (GitHub API, 2026-11-29) | API metadata; licenses re-checked from LICENSE files only where noted |
| DittoFS v0.37.0 source inventory (2 654 Go files) | `research/raw/T1-…` | Static reading; no build/test run |
| All 73 DittoFS releases analysed | `research/raw/T2-…`, `research/dittofs-releases.json` | Many release bodies are commit lists; one T2 claim (metadata backup restored) was contradicted by source check in T6 |
| DittoFS architecture deep dive | `research/raw/T5-…`, `docs/UPSTREAM_CODE_ANALYSIS.md` | Conformance pass rates are the authors' claims, not re-run |
| Rust components and crates | `research/raw/T3-…`, `docs/RUST_TECHNOLOGY_EVALUATION.md` | crates.io API + source reading; no compile |
| Competitor matrix (15 products + clouds) | `docs/COMPETITOR_FEATURE_MATRIX.md` | Cells marked † are background knowledge, not re-verified |
| Additional projects (32) | `research/raw/T7-…` | Search snippets; several licenses UNVERIFIED |
| Ideas (36) and prior-art check | `research/raw/T8-…`, `research/raw/T9-…` | Ideas are proposals; prior art from web search |
| Design docs, ADRs 0001–0013, roadmap, M1 | `docs/` | ADRs 0001–0013 Accepted; other design docs Proposed unless their banner says otherwise |

## 3. Missing information (blocking or degrading decisions)

1. **`NeroFS_Architecture_and_Vision.pdf`** — referenced by the spec, not provided. Decisions may
   need revisiting once it is read.
2. **NeroNet interface documentation and repository** — needed for Phase 4 (`NERONET_INTEGRATION.md` §5).
3. ~~License direction~~ — **resolved 2026-11-29: AGPL-3.0-only** (ADR-0009); contributor
   agreement (DCO, D13) and client/interface license (Apache-2.0, D14, D18) resolved 2026-11-30.
   Plugin licensing settled by the NeroFS Plugin Exception (ADR-0012, `LICENSE-EXCEPTION.md`).
4. ~~Lab authorization~~ — **resolved 2026-11-30** (§6): NeroFS lab and dev VMs on the owner's Proxmox.
5. **Hardware inventory** of the Lenovo servers (CPU, RAM, disks, NICs) for the benchmark plan.
6. **Target customers and first use case** (SMB-first office NAS vs S3/DevOps vs mixed) — affects
   whether SMB moves ahead of NFSv3 in Phase 3.
7. **RPO/RTO targets** and supported client OS versions.

## 4. Owner decisions

> **Owner review 2026-11-29:** D1–D6 and D8–D12 accepted (D1 with challenge C2 revised by the
> owner: off-network access only through a Remote Access plugin disabled by default; D8 improved to
> SMB 3.1.1 minimum); D7 decided as **AGPL-3.0-only**. ADRs 0002–0009 are Accepted.
>
> **Owner review 2026-11-30:** D13 DCO, D14 Apache-2.0 for clients, D16 plugin model accepted,
> D17 Remote Access design accepted with a single accountable admin, D18 Apache-2.0 for plugin
> interfaces. ADRs 0010 and 0011 are Accepted. **No decision of the D-series is open.**
> The owner reconsidered MIT/Apache-2.0 for the server on 2026-11-30 and **kept AGPL-3.0-only**
> (ADR-0009). A later project-wide license change would need every external contributor's
> consent (`LICENSE_COMPLIANCE.md` §4).

**M1 (Phase 1 exit) sign-off — owner only.** Evidence: `plan/phase-1/reports/m1-evidence.md`
(A1–A11 ✅); whole-phase review `plan/phase-1/reports/reviews/phase-1-g6.md` and scoped re-review
`phase-1-g6-rereview.md` (approved); no ADR Proposed on main. To sign off, the owner replaces the
line below with "Signed off by the owner on <date>", answering or deferring the open items 1–9,
then tags the signed commit: `git tag -a phase-1-exit -m "M1 Foundation"` and pushes the tag.

> M1 sign-off: **Signed off by the owner on 2026-12-11** (`R-1.8-22`).

**Open owner items at the Phase 1 exit — dispositions (2026-12-11, `R-1.8-22`):**

1. **ADR-0004 amendment (redb 5, `R-1.3-5`):** **Confirmed.**
2. **R-1.5-17 (sharing an existing host directory tree in place):** **Confirmed** as Phase 5 parity (per `Q2-24`).
3. **A11 per-segment checksum algorithm id (`R-1.2-2`):** **Confirmed** as meeting criterion A11.
4. **G6 deferrals (`R-1.8-4`, `R-1.8-8`):** `B-P2-01` (journal durable-LSN protection), `B-P2-02` (metadata scrub), and `B-P2-03` (1M-file recovery-time baseline) **accepted into Phase 2**.
5. **Status label conflict:** **Resolved** to `"Researching"` across research reports, `COMPETITOR_FEATURE_MATRIX.md`, and `DITTOFS_FEATURE_INVENTORY.md`.
6. **ADR-0014 (`spike-s07`):** **Confirmed**; merges to `main` after `phase-1-exit` and is decided at step 2.0.
7. **ADR-0013 (blocking pool default):** **Confirmed**; `io_uring` remains opt-in (`B-P2-14` moves pool-size tuning to step 2.6).
8. **Mini-beta lane (`R-1.8-15`, `R-1.8-16`):** **Confirmed**; merges to `main` after `phase-1-exit`.
9. **Nightly VFS SIGKILL harness fix (`R-1.8-21`):** **Confirmed** by seven consecutive green nightly CI runs on GitHub Actions (2026-12-04 through 2026-12-10, runs `47260362345`..`48602475952`).

| # | Decision | Recommendation | Doc |
|---|---|---|---|
| D1 | Accept challenges C1–C7 to the spec | Accept | `PRODUCT_VISION.md` |
| D2 | Clean reimplementation with parity harness | Accept | ADR-0002 |
| D3 | Per-share semantic profiles | Accept | ADR-0006 |
| D4 | NFSv3 first, then SMB 3.1.1 | Accept unless the first customer is Windows-only | ADR-0007 |
| D5 | Strict namespace durability by default | Accept | ADR-0005 |
| D6 | Start with 9 crates instead of 19 | Accept | `ARCHITECTURE.md` §6 |
| D7 | License model | **Decided 2026-11-29: AGPL-3.0-only** | ADR-0009, `LICENSE_COMPLIANCE.md` |
| D8 | SMB default minimum dialect **3.1.1** (improved from the proposed 3.0.2: pre-auth integrity exists only in 3.1.1); 3.0/3.0.2 and 2.1 opt-in per share with a warning; 2.0.2 and SMB1 never. Gate: interop test confirms current Windows, macOS and Linux clients negotiate 3.1.1 (UNVERIFIED for macOS) | **Accepted 2026-11-29** | `PROTOCOL_COMPATIBILITY.md` |
| D9 | Lease/oplock break timeout 35 s; casefold on NFD with pinned Unicode version; device nodes refused | Accept as defaults, revisit after interop tests | `PROTOCOL_COMPATIBILITY.md` |
| D10 | NFS `change` attribute as strict per-inode counter (DittoFS freezes it during writes) | Accept, gated on Linux client cache test PCT-60 | `PROTOCOL_COMPATIBILITY.md` |
| D11 | S3 PUT default durability `local-durable` (opt-in `remote-durable`) | Accept | `ARCHITECTURE.md` §4.2 |
| D12 | Network zones deny by default, no public listeners; network gate with `StaticFabric` in Phase 3 | Accept | ADR-0008 |
| D13 | Contributor agreement | **Decided 2026-11-30: DCO 1.1 sign-off, no CLA.** Contributions cannot be relicensed without their authors' consent | `LICENSE_COMPLIANCE.md` §4, `CONTRIBUTING.md` |
| D14 | License of iOS/Android apps and client SDKs | **Decided 2026-11-30: Apache-2.0** | `LICENSE_COMPLIANCE.md` §5 |
| D15 | Off-network access only via the Remote Access plugin, disabled by default | **Decided by owner 2026-11-29**; design in ADR-0011 | `REMOTE_ACCESS_PLUGIN.md` |
| D16 | Plugin model: built-in (cargo feature, off at runtime) · WebAssembly components · out-of-process gRPC, with capability grants | **Accepted 2026-11-30** | ADR-0010, `PLUGIN_ARCHITECTURE.md` |
| D17 | Remote Access design (ADR-0011): third-party public tunnels only by per-tunnel opt-in; who approves enabling | **Accepted 2026-11-30.** One owner-role admin is sufficient (the admin is the accountable person); second-admin approval is an optional policy, off by default | ADR-0011, `REMOTE_ACCESS_PLUGIN.md` §4 |
| D18 | License of plugin interface files (WIT, protobuf) and the plugin conformance kit | **Decided 2026-11-30: Apache-2.0**, plus the NeroFS Plugin Exception so WASM and out-of-process plugins may use any license | `PLUGIN_ARCHITECTURE.md` §9, ADR-0012 |

## 5. Technical risks (top 8)

| # | Risk | Mitigation |
|---|---|---|
| R1 | Kerberos/GSS acceptor and RPCSEC_GSS have no mature Rust server implementation | Early spike: sspi vs libgssapi (isolated); NTLM behind a feature |
| R2 | No reusable complete Rust SMB/NFS server; NeroFS owns NFSv4 state, SMB leases/durable handles, NT ACLs | Conformance suites from day one; reuse smb-msg types; parity harness |
| R3 | Durability bugs in a young journal | Crash harness gate (M1 A4), sticky fsync, property tests |
| R4 | Cross-protocol semantics produce silent inconsistencies | Semantic profiles + refusal rules + matrix tests |
| R5 | Scope explosion (spec catalogue ≫ team capacity) | Phase gates; single-node first; delegate EC/replication to backends |
| R6 | Incompatible licenses (GPL-2.0-only, CDDL, SSPL, BUSL) or unintended copyleft code blocking future relicensing | `cargo deny` policy from `LICENSE_COMPLIANCE.md` §2, ADR needed to copy copyleft code, notices |
| R7 | Pre-1.0 dependency churn (s3s, russh, opendal, openraft, smb-*) | Pin, monthly upgrades, wrapper traits |
| R8 | Mobile "inaccessible when off-network" cannot be guaranteed for materialized files | Documented guarantee: no new access; encrypted bounded cache; remote eviction |

## 6. Environment notes

- **Build and test environment (2026-12-02):** the lab VM on the owner's Proxmox (authorized by
  the owner on 2026-11-30, for NeroFS VMs and containers only; the hypervisor and other guests are
  never touched; Debian 13, 8 vCPU, 8 GiB RAM, separate virtual disks for journal, metadata and
  data), Rust 1.100.1 pinned in `rust-toolchain.toml`. The temporary second VM used for parallel
  agents (R-P-3) was destroyed on 2026-12-02; implementation and gate runs use the lab VM only.
  GitHub Actions runs the G1 gate on Linux x86_64 and aarch64 on pushes to main and on pull
  requests; the nightly workflow has not run yet (ledger, 2026-12-02).
- The Windows workstation only edits files and pushes; it has no Rust toolchain.
- The durable copy of the project is the GitHub repository.
