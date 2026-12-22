# NeroFS — Execution Plan (phases, steps, review and integrity gates)

> Status: **Accepted** as the working method (owner request 2026-11-30). `ROADMAP.md` says *what*
> each phase delivers and its exit criteria; this document says *how* the work flows, in which
> order, and which reviews and integrity checks stop bad work from moving forward.
> Nothing in this plan is implemented unless `PROJECT_STATUS.md` says so.

## 1. Principles

1. **Small steps, each verified.** Work is split into work packages (WP) that fit one reviewable
   pull request (target < 500 changed lines). No WP starts before the one it depends on has passed
   its gates.
2. **Gates, not dates.** A phase ends when its exit gate passes with evidence, never on a deadline.
3. **Integrity first.** Data-integrity gates (durability, crash, corruption) can never be waived,
   not even by the owner. Other gates may be waived only by the owner, in writing, in
   `PROJECT_STATUS.md`, with a reason and an expiry.
4. **Independent review.** The agent or person who wrote a WP never approves it. Phase exits get a
   review by a different, more capable reviewer than the implementers.
5. **Evidence is stored.** Every gate result (CI log, test report, benchmark raw data, review
   notes) is linked from the phase ledger. "It passed" without a link does not count.
6. **Owner gates stay with the owner.** Anything outward-facing or infrastructural (lab VM,
   Proxmox, releases, license changes) waits for explicit owner approval.

## 2. The life of a work package

```mermaid
flowchart LR
  B[Brief<br/>scope, interfaces,<br/>acceptance criteria] --> T[Tests first<br/>failing tests<br/>for the criteria]
  T --> I[Implement<br/>smallest change]
  I --> S[Self-check<br/>fmt, clippy, tests]
  S --> G1{G1 automated<br/>integrity gate}
  G1 -- fail --> I
  G1 -- pass --> R{G2 review<br/>spec + quality}
  R -- changes requested --> I
  R -- approved --> M[Merge to main<br/>DCO, authored by owner]
  M --> L[Ledger entry<br/>WP id, commits,<br/>evidence links]
```

| Step | Output | Who (default model split) |
|---|---|---|
| Brief | `plan/phase-N/WP-N.x.md`: goal, files, interfaces, acceptance criteria, test list, risks | Opus for architecture-heavy WPs, Sonnet otherwise |
| Tests first | Failing tests that encode the acceptance criteria | Sonnet |
| Implement | Code + docs for the WP only | Haiku for mechanical WPs with complete specs; Sonnet for logic; Opus for concurrency, durability, crypto, protocol state machines |
| Self-check | Local fmt, clippy, tests, targeted fuzz smoke | Implementer |
| G1 | CI green (§3.1) | Automated |
| G2 | Review verdict: spec compliance ✅/❌ and quality ✅/❌ with findings | A different agent, at least Sonnet; Opus for WPs tagged `integrity` or `security` |
| Ledger | One line per WP in `plan/phase-N/LEDGER.md` | Controller |

A fix loop has at most 3 rounds with the same implementer; round 4 escalates to a more capable
model; after round 5 the finding is parked with a written ruling in the ledger and flagged to
the owner.

## 3. Gate catalogue

### 3.1 G1 — automated integrity gate (every push and pull request)

| Check | Tool | Fails when |
|---|---|---|
| Format | `cargo fmt --check` | any diff |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` plus workspace lints (`unwrap_used`, `expect_used`, `panic` denied in library code) | any warning |
| Tests | `cargo test --workspace` (Linux x86_64; aarch64 from WP 1.0) | any failure |
| Dependencies | `cargo deny check` (licenses, bans, advisories, sources) | denied license (GPL-2.0-only, CDDL, SSPL, BUSL, unknown), banned crate, known vulnerability, unknown registry |
| Headers | `scripts/check-headers` | a Rust, shell or Python source file, or a workflow, without the SPDX + copyright (+ Plugin Exception for AGPL files) header |
| Unsafe inventory | `scripts/check-unsafe` | an `unsafe` block outside the modules listed in `SECURITY_ARCHITECTURE.md` or without `// SAFETY:` |
| Secrets | gitleaks, whole history | any finding not in `.gitleaksignore` |
| DCO | sign-off check on pull requests | a commit without `Signed-off-by` |
| Docs | Markdown link check | a broken relative link |

### 3.2 G2 — work-package review

The reviewer reads the brief, the diff and the test evidence and answers:

1. **Spec compliance:** does the change do exactly what the brief and the linked ADRs say — no
   less, no more?
2. **Quality:** error handling (no panics on client- or disk-controlled paths), naming, tests that
   would fail if the code were wrong, no placeholder logic on execution paths (`AGENTS.md`).
3. **Integrity tags:** a WP tagged `integrity` (journal, metadata, storage, recovery) also needs a
   passing crash or property test for every new state transition. A WP tagged `security` (parsers,
   auth, policy, crypto, network gate) also needs a fuzz target and a threat-model reference.

### 3.3 G3 — checkpoint (end of each phase step)

Run after each numbered step of a phase (for example 1.2 "Journal"):

- the full test suite, plus the nightly suites that exist so far (property, crash, fuzz for the
  configured time);
- integration across the WPs of the step (the step's demo scenario runs end to end);
- documentation sync: design docs, `PROTOCOL_COMPATIBILITY.md`, `THREAT_MODEL.md` match the code;
- status labels: only what is tested is called Tested (`AGENTS.md` label set);
- benchmark regression check once the benchmark harness exists (no regression above the threshold
  set in the phase plan without an explanation);
- ledger updated with a checkpoint line and evidence links.

### 3.4 G4 — data-integrity gate (non-waivable)

Required at every checkpoint that touches the journal, metadata, storage or VFS:

| Check | Minimum |
|---|---|
| Crash injection (process kill at random points) | ≥ 10 000 points, zero lost `local-durable` acknowledgements, zero partially applied operations |
| fsync-failure injection | after an injected failure no later write reports success; dataset goes read-only |
| Property test vs reference model | ≥ 10 000 random sequences, zero divergence |
| Corruption injection (from Phase 2) | 100 % of injected corruptions detected; corrupt bytes never served |
| Format versioning | every on-disk structure carries a version; unknown newer versions are refused |

### 3.5 G5 — security gate (each phase exit, and each step that adds an attack surface)

Fuzz targets for every new decoder (time budget per phase plan), threat-model entries for every
new surface with a linked test, unsafe review, advisories clean (`cargo deny check advisories`, the RustSec database; R-1.8-9 lets it
stand in for `cargo audit`), and for protocol phases a
default-deny check (no listener opens without a bound zone).

### 3.6 G6 — phase exit audit

1. Every exit criterion in `ROADMAP.md` for the phase has evidence linked in the ledger.
2. An independent whole-phase review (most capable model, not an implementer of the phase) reads
   the full diff of the phase and the design docs, and reports findings by severity. Critical and
   Important findings are fixed or carry an owner ruling.
3. ADRs touched by the phase are Accepted or Superseded — none left Proposed.
4. `PROJECT_STATUS.md`, `CHANGELOG.md` and the README status are updated.
5. **Owner sign-off** recorded in `PROJECT_STATUS.md`; then an annotated tag `phase-N-exit`.

## 4. Phase plans

Each phase is a sequence of steps. Every step ends with G3 (and G4/G5 where marked); every phase
ends with G6. Steps inside a phase run in the listed order unless marked *parallel*.

### Phase 1 — Foundation (milestone M1, criteria A1–A11)

| Step | Work packages | Gates | Depends on |
|---|---|---|---|
| **1.0 Build environment and CI** | 1.0a Rust toolchain pinned (`rust-toolchain.toml`, edition 2024, MSRV); 1.0b Cargo workspace with the 9 crates, workspace lints; 1.0c CI workflow (G1 checks), `deny.toml`, header and unsafe check scripts, gitleaks config; 1.0d dev container definition | G1 working on an empty workspace; G3 | Owner choice of local environment (§6) |
| **1.1 Core** | 1.1a ids and error model; 1.1b `Clock`/`Rng` seams (A11); 1.1c config loading (TOML, schema-validated, unknown keys rejected) + fuzz target; 1.1d durability classes; 1.1e tracing setup + metrics registry (the HTTP endpoint opens with the network gate in 3.0, ADR-0008) | G3, G5 (config decoder fuzz) | 1.0 |
| **1.2 Journal** `integrity` | 1.2a segment and record format with version and CRC32C; 1.2b append + group commit; 1.2c sticky fsync failure (A5); 1.2d recovery with torn-tail truncation; 1.2e checkpoints; 1.2f fuzz target for the record decoder | G3, **G4**, G5 | 1.1 |
| **1.3 Metadata** `integrity` | 1.3a `MetadataEngine` trait + conformance suite; 1.3b engine spike: redb vs RocksDB vs SQLite (report with raw data) → ADR-0004 decision (owner); 1.3c chosen engine implemented, passes conformance | G3, **G4** | 1.1; 1.3b *parallel* with 1.2 |
| **1.4 Storage** `integrity` `security` | 1.4a `IoBackend` trait + blocking-pool backend; 1.4b Native File Mode plane confined to one directory (`openat2`); 1.4c path-confinement fuzz (A9) | G3, **G4**, G5 | 1.1; *parallel* with 1.3 |
| **1.5 Minimal VFS** `integrity` | 1.5a create/lookup/read/write/unlink/mkdir/rmdir; 1.5b setattr (size, mode, times); 1.5c rename (same and cross directory); 1.5d readdir with cursor — all through the journal | G3, **G4** | 1.2, 1.3, 1.4 |
| **1.6 Harnesses** `integrity` | 1.6a in-memory reference model + proptest (A3); 1.6b crash-injection harness, kill loops in CI (A4); 1.6c 24 h fuzz run (A6) | **G4**, G5 | 1.5 (1.6a can start with 1.5a) |
| **1.7 Benchmarks** | 1.7a benchmark harness skeleton; 1.7b blocking pool vs io_uring on a lab VM (A8) → ADR-0003 confirmed or amended | G3 | 1.4; lab VM authorized 2026-11-30 |
| **1.8 M1 exit** | Evidence for A1–A11, whole-phase review, docs, owner sign-off, tag `phase-1-exit` | **G6** | all above |

- **1.7b (traceability gap A8):** io_uring I/O backend behind the `IoBackend` trait (WP-1.4 seam), benchmarked against the native pool; adopted only if it wins on the lab VM (ADR-0003 is the decision it confirms or amends; a follow-up ADR is still to be written).

### Phase 2 — Filesystem core

| Step | Content | Gates |
|---|---|---|
| **Mini-beta lane (MB-1..MB-4)** | `StaticFabric` network gate (config schema 2), ONC RPC/XDR, MOUNT v3, minimal rpcbind, NFSv3 core (21/22 procs, `MKNOD` refused), MB-3 VFS links/symlinks/perms/cookies/epoch, `nerofs-server serve`, two-VM LAN validation (`plan/phase-2/reports/mini-beta-evidence.md`) | G3, **G4**, G5 |
| 2.0 Phase plan | Numeric thresholds fixed (benchmarks, fuzz hours); BACKLOG S-07 (encryption/dedup/erase-domain format) decided before any chunk format is frozen | owner review |
| 2.1 Object plane | chunking (FastCDC), BLAKE3, compression, encryption at rest, pack files, local tier | G3, **G4**, G5 |
| 2.2 Remote tier | one S3 remote driver, drain pipeline, journal truncation after remote commit | G3, **G4** |
| 2.3 State manager | byte-range locks, share modes, leases as data structures, `check_io` | G3 (+ loom tests) |
| 2.4 Semantics | semantic profiles, ACL evaluation, xattrs, sparse files, special files, open-unlinked hold (hard links and symlinks delivered earlier in MB-3) | G3, **G4** |
| 2.5 Data protection | quotas, scrub, metadata-level snapshots | G3, **G4** (corruption injection) |
| 2.6 Baseline | 1M small files, sequential and random I/O, raw data published | G3 |
| 2.7 Exit | `ROADMAP.md` Phase 2 criteria | **G6** |

### Phase 3 — Protocols

| Step | Content | Gates |
|---|---|---|
| 3.0 Network gate | Delivered in the mini-beta lane; the Prometheus HTTP endpoint (moved from 1.1e) is the `metrics` listener protocol | G3, G5 |
| 3A Usable server | Server options, operator commands, health, format promise, multi-protocol seam, first beta (`plan/phase-3/PHASE-3-PROPOSAL.md` §4) | G3, G5; **G4** for the format promise |
| 3.1 NFSv3 | NFSv3 and MOUNT delivered in the mini-beta lane; NLM/NSM (after 3.3, ADR-0017), live DittoFS parity recording and conformance logs remain | G3, G5, parity diff |
| 3.2 Auth | local + LDAP providers; GSS spike → ADR (Kerberos) | G3, G5 |
| 3.4 NFSv4.1 | before 3.3 (ADR-0017): sessions, persisted state, RPCSEC_GSS, later delegations through the unified state manager | G3, **G4**, G5 |
| 3.3 SMB 3.1.1 | negotiate/session/tree, signing, encryption, oplocks, leases V1/V2 | G3, G5, interop |
| 3.5 Cross-protocol | SMB lock/lease vs NFS I/O conflict tests, policy engine on every path | G3, **G4** |
| 3.6 Exit | conformance logs, interop with real clients (owner lab), refusal list complete | **G6** |

### Phase 4 — NeroNet and management

4.0 phase plan (needs NeroNet interface docs) → 4.1 REST/OpenAPI + RBAC + audit coverage → 4.2 CLI
→ 4.3 declarative config with dry-run → 4.4 plugin host K1 (registry, grants, audit, kill;
ADR-0010) → 4.5 `NeroNetFabric` → 4.6 web dashboard and desktop agents → 4.7 exit (**G6**).
Steps 4.1, 4.4 and 4.5 carry G5.

### Phase 5 — DittoFS parity and more protocols

5.0 phase plan → 5.1 remaining parity items → 5.2 S3 (s3s) → 5.3 WebDAV → 5.4 SFTP → 5.5 SMB
durable handles, directory leases, CHANGE_NOTIFY, multichannel → 5.6 NFSv4.0/4.2, NFS-over-TLS →
5.7 Remote Access plugin control piece and paths (a)/(b) (ADR-0011) → 5.8 exit (**G6**). Every
protocol step carries G5; every step that changes persistence carries **G4**.

### Phase 6 — Enterprise extensions

One ADR per feature before its first WP: HA with Raft, multi-tenancy, OIDC/SAML, immutable
snapshots, ransomware detection (alert-only first), replication/DR, PostgreSQL and SQLite engines,
K8s operator/CSI, K2/K3 plugin hosts and conformance kit, Remote Access paths (c)/(d), mobile apps.
Each feature: brief → WPs → G3 (+ **G4** for HA, replication, snapshots, engines) → feature exit
review. Phase exit **G6**.

### Phase 7 — Production readiness

External security audit, full compatibility matrix, upgrade/rollback across two releases, soak
test, performance publication, owner sign-off. Exit **G6** plus the owner's Production-ready
decision.

## 5. Traceability and records

- **IDs.** Requirement (spec section or ROADMAP criterion) → WP id (`WP-1.2c`) → tests (named in the
  brief) → evidence (CI run, report file). The ledger keeps the chain.
- **Files.** `plan/phase-N/WP-*.md` (briefs), `plan/phase-N/LEDGER.md` (one line per WP, checkpoint
  and gate), `plan/phase-N/reports/` (spike reports, gate reports with raw data or links).
- **Commits.** Conventional Commits, DCO sign-off (the owner's direct commits are exempt from the CI check, R-1.8-11), authored by the owner's identity only; no
  co-author trailers; no secrets (G1 gitleaks plus manual scan before each push).
- **Recovery.** After an interruption, work resumes from the ledger and `git log`, never from
  memory.

## 6. Open prerequisites for Phase 1

| Item | Needed for | Status |
|---|---|---|
| Local Linux build environment (choice: WSL2 on this PC, Rust on Windows, or a lab VM) | fast local iteration on 1.0–1.6 | Decided 2026-11-30: lab VM |
| GitHub Actions on the public repository | G1, A1 (x86_64 + aarch64) | Implemented; configured in WP 1.0c |
| Lab VM authorization (Proxmox) | 1.6b dm-flakey, 1.7b io_uring benchmark (A4, A8) | Authorized 2026-11-30 (PROJECT_STATUS §6) |
| ADR-0004 metadata engine decision | 1.3c | Done: redb 5 (ADR-0004, amendment 2026-11-30) |
