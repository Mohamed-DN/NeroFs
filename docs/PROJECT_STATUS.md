# NeroFS — Project Status

> Updated: 2026-12-03 · Phase: **1 — Foundation** (steps 1.0–1.7 done; every exit criterion A1–A11 has evidence; step 1.8, the G6 exit review, is complete and awaits the owner sign-off and the tag `phase-1-exit`) · Code: core types, config, journal, metadata engine, storage plane with an opt-in io_uring backend, VFS core, benchmark and crash harnesses and CI; no network protocol yet

## 1. Component status

| Component | Status |
|---|---|
| Every storage, protocol and management feature | Planned |
| Cargo workspace (9 crates), `nerofs-server --version/--help`, CI gate G1 | Implemented and Tested in WP-1.0 (CI green on GitHub for x86_64 and aarch64) |
| `nerofs-core`: ids, error model, format stamps, `Clock`/`Rng` seams, durability classes, config decoder (schema 1), metrics registry | Implemented and Tested in WP-1.1 (unit tests; config decoder fuzzed, see `plan/phase-1/LEDGER.md`) |
| `nerofs-server check --config`, `--config` (logging setup, then refuses to start: no service yet) | Implemented and Tested in WP-1.1 (CLI integration tests) |
| Benchmark harness (`tools/bench/`: `fio` scenarios, environment capture, scrub, summary; `io-backend.sh` compares the blocking pool with io_uring) | Implemented in WP-1.7a and WP-1.7b; the dev-VM smoke run is not publishable; the lab-VM backend comparison (A8, 162 runs) is in `plan/phase-1/reports/bench-1.7b/`, decided in ADR-0013 |
| `nerofs-advisor`: bottleneck advisor (`crates/nerofs-advisor`; probes, rules, JSON and Markdown report; observes and recommends only) | Implemented (tool) in WP-PA1; unit and integration tests on lab-VM fixtures; only the lab VM has been measured, thresholds are labelled starting points |
| `nerofs-storage`: `IoBackend`, blocking pool, confined native plane (Linux, `openat2`), failure latch, sync barrier | Implemented and Tested in WP-1.4 (confinement and race suites under both resolvers; fuzz `storage_path` 10 min; since WP-1.7b the suite runs on both backends: 66 tests each at `db9afbd`; at `72862fa` 53 storage tests on the pool and 68 on io_uring, per the ledger) |
| `nerofs-storage` io_uring backend (`UringBackend`, feature `io-uring`, Linux): dedicated ring threads, the first `unsafe` module (`uring.rs`, three blocks, listed in `SECURITY_ARCHITECTURE.md` §9) | **Experimental, opt-in**; the blocking pool stays the default (ADR-0003, confirmed by ADR-0013: io_uring did not meet the ≥ 15 % rule). Implemented and Tested in WP-1.7b (at `db9afbd` 66 storage tests and 158 VFS tests on io_uring, 15 io_uring-specific tests; at `72862fa` 68 storage tests and the 5 VFS real-file tests on io_uring; 300 SIGKILL kills and 200 power cuts at `db9afbd`, repeated at the exit commit; threat TM-SC-08); pool-vs-io_uring benchmark done (A8, ADR-0013) |
| `nerofs-vfs`: VFS core (11 operations) over the journal, the metadata engine and the storage plane, overlay, applier, checkpoint, recovery, record codec v1, `NativeData`, `SimData` | Implemented and Tested in WP-1.5 (A3 and A4 evidence: `plan/phase-1/reports/a3-property.md`, `a4-crash.md`, incl. 1 000 dm-flakey power cuts; 372 workspace tests at `72862fa`; 10 000 model sequences; 10 000 simulated crash points; SIGKILL loop on ext4, see LEDGER); no protocol exposes it yet |
| Prometheus HTTP endpoint | Planned for step 3.0 (needs the network gate, ADR-0008) |
| `nerofs-metadata`: engine contract (ordered KV + applied LSN), `BatchEngine`, conformance suite, production engine on redb 5 | Implemented and Tested in WP-1.3 (conformance suite; crash-replay with the journal under SIGKILL on the lab VM; spike report with raw data). Schema v1 (`nerofs-metadata::schema`) and the VFS use it since WP-1.5; the key-value conformance suite is `src/conformance.rs` (namespace, crash and format checks live in the per-engine and VFS tests) |
| `nerofs-journal`: segments with CRC32C records, group commit, sticky fsync failure, crash recovery with torn-tail truncation, replay, checkpoint retirement | Implemented and Tested in WP-1.2 (unit tests; G4: simulated power-loss/kill crash points and a real SIGKILL loop on the lab VM's ext4 journal disk; fuzzed decoders; evidence in `plan/phase-1/LEDGER.md`). Used by the VFS (`GroupCommit`, recovery, replay) since WP-1.5; recovery logs every journal truncation (R-1.8-4) |
| ADRs 0001–0013, ROADMAP, EXECUTION_PLAN | Accepted |
| Other design docs | Document status: Proposed unless their banner says otherwise; not a feature label |
| Research reports | Researching (static analysis only; nothing built or run); the label differs from "Proposed (research)" used by two research-derived documents: open owner item 5 below |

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

> M1 sign-off: **pending (owner)**

**Open owner items at the Phase 1 exit (controller rulings that still need the owner; none blocks work):**

1. **ADR-0004 amendment (2026-11-30): redb 5 as the metadata engine** (R-1.3-5, controller decision under the delegation R-P-1). The G6 review found that the spike data supports "tied for fastest open, best readdir, pure Rust, one file, 14 s build" but not "fastest recovery" or "best point reads", and that redb loses every lazy commit on a process kill, so a real recovery adds journal replay of up to one checkpoint interval (`plan/phase-1/reports/metadata-engine-spike.md`). The decision stands; the owner confirms or amends it.
2. **R-1.5-17: sharing an existing host directory tree in place** is a Phase 2 item, not Phase 1.
3. **A11 checksum-algorithm id is per journal segment, not per record** (R-1.2-2): the owner confirms that this meets criterion A11.
4. **Deferrals flagged by the G6 review:** protection of acknowledged journal records past the engine's applied LSN against a bit flip in the last segment (R-1.8-4, B-P2-01, step 2.2); the periodic metadata scrub and the recovery-time measurement at realistic sizes (R-1.8-8, B-P2-02 and B-P2-03, steps 2.5 and 2.6).
5. **Status label conflict:** research reports are labelled "Researching" here and "Proposed (research)" in `COMPETITOR_FEATURE_MATRIX.md` and `DITTOFS_FEATURE_INVENTORY.md`; the owner picks one label.
6. **ADR-0014 (S-07: encryption, dedup, erase domains)** stays Proposed on branch `spike-s07`; it is decided at step 2.0 and merges to main only after the `phase-1-exit` tag (R-1.8-2, R-1.8-11).
7. **ADR-0013: the blocking pool stays the default I/O backend** (controller decision under R-P-1, 2026-12-03). io_uring missed the rule fixed before the run (journal +0.9 %, needs ≥ 15 %; it loses 7–37 % on buffered writes and sequential reads); io_uring stays opt-in, pool size tuning moves to step 2.6 (B-P2-14). The owner confirms or amends it.
8. **Mini-beta lane (R-1.8-15, R-1.8-16):** network gate, then NFSv3 over the native file mode, before the rest of Phase 2 (`plan/phase-2/MINI-BETA.md` on branch `phase2-plan`); its branches merge only after the tag.
9. **First nightly run: the VFS SIGKILL loop failed** on the GitHub runner after 5 s (2026-12-03, `65f4b98`); every other nightly harness passed and the same seed passes on the lab VM. Cause: the harness's bound on the parent's resident memory (1 051 MiB at iteration 3 against 1 024 MiB), not a lost acknowledgement; the fix of the parent's memory use is in progress (`plan/phase-1/reports/m1-evidence.md`, open item 3). The owner decides whether it blocks the sign-off.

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
