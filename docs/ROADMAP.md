# NeroFS — Roadmap

> Status: **Accepted** (owner review 2026-11-29/30). Phases follow spec §20. Durations are not
> estimated until team size is known; each phase ends on its exit criteria, not on a date.
> Order of the next features, proposed in December 2026: `plan/ROADMAP-REVIEW-2026-12.md`; where each point stands is in its section 9.
> How the work flows, step by step, with review and integrity gates: `EXECUTION_PLAN.md`.

```mermaid
flowchart LR
  P0[Phase 0<br/>Research and architecture] --> P1[Phase 1<br/>Foundation]
  P1 --> MB[Mini-beta lane<br/>Network gate + NFSv3/MOUNT]
  MB --> P2[Phase 2<br/>Filesystem core]
  MB -.-> P3[Phase 3<br/>NFSv4.1 → SMB 3.1.1 → NLM/NSM]
  P2 --> P3
  P3 --> P4[Phase 4<br/>NeroNet + management]
  P3 --> P5[Phase 5<br/>DittoFS parity + S3/WebDAV/SFTP]
  P4 --> P6[Phase 6<br/>Enterprise: HA, snapshots+, multi-tenancy, mobile apps]
  P5 --> P6
  P6 --> P7[Phase 7<br/>Production readiness]
```

## Phase 0 — Research and architecture (done 2026-11-30)

Exit criteria:
- [x] Competitor matrix with sources (`COMPETITOR_FEATURE_MATRIX.md`)
- [x] DittoFS feature inventory and reference commit (`DITTOFS_FEATURE_INVENTORY.md`, `UPSTREAM_CODE_ANALYSIS.md`)
- [x] Rust technology evaluation (`RUST_TECHNOLOGY_EVALUATION.md`)
- [x] Architecture, design docs and ADRs 0001–0012
- [x] **Owner review** of PRODUCT_VISION challenges C1–C7 and ADRs 0002–0012 (2026-11-29/30)
- [x] License direction (AGPL-3.0-only + Plugin Exception, ADR-0009, ADR-0012)
- [ ] Owner provides: vision PDF, NeroNet interface docs (needed by Phase 4) — carried forward, not blocking the start of Phase 1
- [x] Owner provides: lab authorization (needed by M1 A4/A8) (given 2026-11-30)

## Phase 1 — Foundation → Milestone M1 "Durable local core skeleton" (signed off 2026-12-11, tag `phase-1-exit`)

Goal: the smallest testable vertical slice of the storage core, with the safety net (CI, crash
harness, benchmarks) in place before any protocol exists.

Scope:
1. Cargo workspace with the 9 crates of `ARCHITECTURE.md` §6 (empty crates allowed only if they
   compile and contain their public trait definitions — no placeholder logic on any execution path).
2. `nerofs-core`: ids, error model, config loading (TOML, schema-validated, unknown keys rejected),
   durability classes, tracing setup, metrics registry in Prometheus format (the HTTP endpoint
   opens with the network gate in Phase 3, step 3.0, because ADR-0008 allows no listener without a
   bound zone).
3. `nerofs-journal`: segments, records with CRC32C, group commit, sticky fsync failure, recovery
   with torn-tail truncation, checkpoints.
4. `nerofs-metadata`: `MetadataEngine` trait, conformance suite, and the **engine spike** (redb,
   RocksDB, SQLite) → ADR-0004 decision; one engine implemented.
5. `nerofs-storage`: `IoBackend` trait with the blocking-pool backend; Native File Mode plane
   restricted to a single local directory (`openat2` confinement).
6. `nerofs-vfs` (minimal): create, lookup, read, write, setattr(size, mode, times), rename (same
   and cross directory), unlink, mkdir, rmdir, readdir with cursor — through the journal.
7. Test harness: property tests against an in-memory reference model, crash-injection harness
   (kill -9 loops in CI; dm-flakey in the lab VM later), fuzz targets for journal and config decoders.
8. CI: fmt, clippy `-D warnings`, tests, `cargo deny` (its advisories check reads the RustSec
   database and stands in for `cargo audit`, R-1.8-9), aarch64 + x86_64 builds. SBOM generation
   moves to the first release pipeline (B-M1-04, R-1.8-9).
9. Dev container (rootless Podman/Docker) and a lab VM definition (not deployed without owner
   authorization).
10. Benchmark harness skeleton with the I/O backend comparison (ADR-0003) on a VM.

**M1 acceptance criteria (all must hold):**

| # | Criterion | How it is verified |
|---|---|---|
| A1 | `cargo build --workspace` and `cargo test --workspace` pass on Linux x86_64 and aarch64 in CI | CI logs |
| A2 | Zero clippy warnings with `-D warnings`; `cargo deny check` passes with the license allow-list | CI |
| A3 | Property test: 10 000 random operation sequences on the VFS match the in-memory reference model (names, sizes, contents, directory structure; hard-link counts join in the mini-beta lane (MB-3)) | proptest report |
| A4 | Crash test: ≥ 10 000 randomized crash points (process kill during writes, renames, checkpoints); after recovery every operation acknowledged as `local-durable` is present, no partially applied operation is visible | crash harness report |
| A5 | fsync-failure injection: after an injected fsync error, no later write on that dataset reports success; dataset goes read-only | test |
| A6 | Journal and config decoders survive 24 h of fuzzing with no crash, or every crash is fixed with a regression test | fuzz report |
| A7 | Metadata engine spike report published; ADR-0004 accepted; chosen engine passes the conformance suite | report + ADR |
| A8 | I/O backend benchmark (blocking pool vs io_uring) run on the lab VM with published raw data; ADR-0003 confirmed or amended | result files |
| A9 | Path confinement: fuzzed path inputs (`..`, symlinks, absolute paths, NUL, overlong) never escape the dataset root | test |
| A10 | Docs updated: `PROJECT_STATUS.md`, `CHANGELOG.md`; unsafe inventory lists every `unsafe` block (expected: none outside the io_uring backend, which is isolated and tested) | review |
| A11 | Determinism seams: all time and randomness go through injectable `Clock`/`Rng`; every on-disk structure carries a format version; journal records carry a checksum-algorithm id | code review + tests (added from BACKLOG B-M1-08/09/12) |

Dependencies: owner approval of ADR-0002/0005; a Linux build environment (this Windows machine has
no Rust toolchain; CI or a lab VM is needed); lab VM authorization for A4 (dm-flakey) and A8 (given 2026-11-30).

Phases 2–7 below carry measurable exit criteria and dependencies (spec §20). Numeric thresholds
marked "(set in the phase plan)" are fixed before the phase starts, so results cannot be fitted afterwards.

## Phase 2 — Filesystem core (built, exit open)
Open for the exit: reports for the crash, property and semantic-profile criteria; a ruling on the missed targets of the time-limited benchmark of
2026-12-28; the exit crash run and fuzz run; the owner's sign-off and the tag `phase-2-exit`.

Virtual Object Mode plane (chunking, BLAKE3, local tier, one S3 remote driver), state manager
(byte-range locks, share modes, leases as data structures), semantic profiles, ACL evaluation,
hard links, symlinks, xattrs, sparse files, quotas, scrub, snapshots (metadata-level).

Dependencies: M1 accepted (A1–A11); mini-beta lane exit (R-1.8-15, `plan/phase-2/reports/mini-beta-evidence.md`); ADR-0004 (metadata engine) and ADR-0003 (I/O backend) accepted;
ADR-0006 (semantic profiles) accepted; BACKLOG S-07 (encryption/dedup/erase-domain format) decided
before any chunk or manifest format is frozen. Hard links, symlinks, and owner/mode access checks
were delivered earlier by the mini-beta lane (MB-3) and are rerun on Phase 2 formats.

Exit criteria:
- Crash (≥ 10 000 points) and property (10 000 sequences) suites cover every VFS operation in the phase, including hard links, symlinks, xattrs and truncate; zero violations.
- Scrub detects 100 % of injected chunk corruptions in a seeded test and never serves unverified bytes (read returns an error, not zeros).
- Semantic-profile tests: every PC rule marked "Phase 2" in `PROTOCOL_COMPATIBILITY.md` has a passing VFS-level test (casefold collisions, refusal rules, ACL translation round trips).
- State manager: lock/lease conflict matrix tests pass for `SmbRange` and `PosixRange` classes, with async break and deadline expiry.
- Metadata-level snapshot create/list/delete/restore passes the crash suite; quota counters stay exact after crash recovery.
- Benchmark baseline (1M small files, sequential and random I/O) published with raw data.

## Phase 3 — Protocols (stage 3A in progress)
NFS over TLS, the command `nerofs`, a web console and the NeroNet adapter exist already, ahead of their phases, and are off by default where they open anything.

Order: network gate and NFSv3 + MOUNT (both delivered) → a usable server (stage 3A) → NFSv4.1 → SMB 3.1.1 → NLM/NSM
(ADR-0007, amended by ADR-0017). Stages and work packages: `plan/phase-3/PHASE-3-PROPOSAL.md`.
- **Network gate (before the first listener):** `StaticFabric` (config-only CIDR rules) and deny-by-default listener-to-zone binding (ADR-0008). Until krb5 or NFS-over-TLS exists, NFS listeners are allowed only in zones the admin marks trusted.
- **NFS:** NFSv3 + MOUNT + NLM/NSM and NFSv4.1 in Phase 3; NFSv4.0 and NFSv4.2 in Phase 5.
- **SMB 3.1.1** with signing, encryption, oplocks and lease V1/V2. Durable handles, directory leases, CHANGE_NOTIFY and multichannel are Phase 5.
- Authentication providers: local and LDAP in Phase 3; Kerberos after the GSS spike and ADR.
- Policy engine enforcement.

Dependencies: Phase 2 exit, except the network gate and the NFSv3 core (MOUNT and NFSv3 without NLM/NSM), delivered earlier by the mini-beta lane (R-1.8-15); ADR-0007, ADR-0008 and ADR-0017 accepted; GSS ADR (BACKLOG S-03) for krb5; `smb-msg` decision (S-04); lab VM and real clients for interop.

Exit criteria:
- Network gate: a connection from an unbound or unknown zone is closed before any protocol byte is parsed; default configuration opens no public listener (tests).
- Per protocol (NFSv3, SMB 3.1.1, NFSv4.1): the conformance suite results are recorded with raw logs (pynfs/Connectathon for NFS; smbtorture/WPTS subsets for SMB, tool licenses checked first).
- Parity cases recorded from DittoFS (`tests/parity/`) pass, or each diff has an owner-approved `known-diffs.jsonl` (not yet created) entry.
- Interop passes with real clients: Linux NFS (v3, v4.1), Windows 10/11 and macOS SMB, listed with versions.
- Cross-protocol test: an SMB lock or lease conflicts with NFS I/O on the same file (PC-30, PC-31, PC-33).
- Every refused operation returns the documented protocol error and is listed in `PROTOCOL_COMPATIBILITY.md`.

## Phase 4 — NeroNet and management
NeroNet adapter (`NeroNetFabric`, after NeroNet interface docs; `StaticFabric` already exists since Phase 3), REST/OpenAPI, CLI, web dashboard, desktop agents (discovery, automount); design in `MANAGEMENT_PLANE.md`.

Dependencies: Phase 3 exit (network gate and policy engine); NeroNet interface docs (B-OWN-02); RBAC roles from `SECURITY_ARCHITECTURE.md`.

Exit criteria:
- Revocation of a session or device disconnects it within the target (≤ 5 s, `ARCHITECTURE.md` §4.5) in a repeated test.
- Every admin operation in the REST API is idempotent where the spec says so (replay test with the same idempotency key) and produces an audit record (coverage test enumerates all routes).
- CLI covers every REST route, with machine-readable output, verified by a CI script.
- Declarative TOML config: dry-run diff matches the applied result for a test corpus.
- `NeroNetFabric` classification tested against a NeroNet test environment; zone classification falls back to deny if the fabric is unreachable.

## Phase 5 — DittoFS parity and more protocols
Remaining inventory items marked "Reimplement (parity)" or "Restore" (PostgreSQL and SQLite metadata engines are Phase 6), S3 (s3s), WebDAV (dav-server), SFTP (russh), remote backends, caching. SMB durable handles v1/v2, directory leases, CHANGE_NOTIFY and multichannel; NFSv4.0 and NFSv4.2; NFS-over-TLS (RFC 9289).

Dependencies: Phase 3 exit; Phase 4 REST/CLI for share management; ADR for S3 library choice; BACKLOG S-08 for snapshot naming.

Exit criteria:
- Parity harness green for every inventory item promised in `BACKLOG.md` §3 for Phases 1–5, or an approved known-diff.
- S3: Ceph `s3-tests` subset for Tier A operations passes, with the failing list published; AWS CLI, boto3 and rclone smoke tests pass.
- WebDAV class 1, 2 and 3: litmus (or equivalent) results recorded; Windows and macOS clients mount read/write.
- SFTP v3: OpenSSH `sftp` and one GUI client pass the interop list.
- NFSv4.0/4.2 and SMB durable-handle reconnect tests pass, including server restart within the grace window.
- Dedup, compression and recycle bin are either implemented with tests or explicitly deferred by ADR.

## Phase 6 — Enterprise extensions
Journal replication with Raft, HA failover, multi-tenancy, advanced identity (OIDC/SAML), immutable snapshots, ransomware detection, replication/DR, federation, RDMA, PostgreSQL and SQLite metadata engines, Kubernetes operator and CSI driver, Terraform provider and Ansible module (Planned; `MANAGEMENT_PLANE.md`), mobile apps (iOS/Android, after Phase 4; `CROSS_PLATFORM_STRATEGY.md`).

Dependencies: Phase 4 and Phase 5 exits; HA RFC; external review of the replication design.

Exit criteria (per feature, each with its own ADR):
- HA: node kill during a write load loses no `replicated-durable` acknowledged write in ≥ 1 000 randomized failovers; failover time measured and published.
- Immutable snapshots: deletion and modification attempts (including by admin roles) fail until the retention time passes, tested at the VFS and all protocols.
- Multi-tenancy: a cross-tenant access test suite (per `THREAT_MODEL.md`) shows zero leaks.
- PostgreSQL and SQLite engines pass the same `MetadataEngine` conformance suite as the default engine.
- CSI driver passes the Kubernetes CSI sanity tests; Operator install/upgrade/rollback tested on a kind cluster.
- Ransomware detection runs in alert-only mode first with a measured false-positive rate published.

## Mobile apps (after Phase 4)
iOS and Android apps use the HTTPS API (REST/WebDAV) only; plan, OS restrictions and risk R8 are in `CROSS_PLATFORM_STRATEGY.md`. The iPhone app is postponed without a date by owner decision (2026-12-22, R-3.0-3); its design is kept (ADR-0018, `plan/phase-3/IPHONE-PLAN.md`), and an iPhone reaches NeroFS through the SMB bridge (`SMB_BRIDGE.md`). Android stays in Phase 6 above, not before the Phase 4 API exists.

## Phase 7 — Production readiness
External security audit, full compatibility matrix, performance tuning (PGO), upgrade/rollback validation, documentation, commercial readiness review. Only now may anything be called Production-ready.

Dependencies: Phases 1–6 exits (or explicit descoping ADRs); budget for an external auditor.

Exit criteria:
- External security audit report received; every high and critical finding fixed or accepted in writing by the owner.
- Full compatibility matrix published with client versions and test logs for each protocol.
- Upgrade and rollback validated across at least two consecutive releases with data written by the older one.
- A soak test (duration set in the phase plan) at the target workload completes with no data-integrity violation and no unexplained restart.
- Performance results for each `BENCHMARK_STRATEGY.md` baseline are published with raw data and reproduction steps.
- Owner sign-off on the Production-ready label, recorded in `PROJECT_STATUS.md`.
