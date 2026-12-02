# Phase 2 plan — Filesystem core

- Phase / step: 2.0 (`docs/EXECUTION_PLAN.md` §4, "2.0 Phase plan")
- Document status: **Draft (for owner review at step 2.0)**
- Scope source: `docs/ROADMAP.md` Phase 2 (scope, dependencies, exit criteria E1–E6 below)
- Inputs: `docs/BACKLOG.md` (Phase 2 parity items, spikes, B-P2-01…13, B-P3-01/02), ADR-0014
  (Proposed) and `plan/phase-2/reports/s07-erase-domain.md`, the design docs listed in each WP,
  `plan/phase-1/LEDGER.md` and `plan/DECISIONS.md` (how Phase 1 ran)
- Sequencing change: controller decision R-1.8-15 (2026-12-02, owner delegation) runs a
  **mini-beta lane** (NFSv3 over the Native File Mode VFS) right after the Phase 1 exit and
  **before** Phase 2 proper. The lane is planned in `plan/phase-2/MINI-BETA.md`. This plan starts
  where the lane ends and no longer contains what the lane's MB-3 pulls forward from step 2.4
  (symlinks, hard links, owner and mode access checks, `statfs` data).
- Nothing in this document is implemented. Every number in §3 is **proposed** and becomes binding
  only when the owner accepts it at step 2.0 (`ROADMAP.md`: thresholds are fixed before the phase
  starts, so results cannot be fitted afterwards).

Exit criteria of `ROADMAP.md` Phase 2, as numbered in this plan:

| Id | Criterion (short form) |
|---|---|
| E1 | Crash (≥ 10 000 points) and property (10 000 sequences) suites cover every VFS operation of the phase, including hard links, symlinks, xattrs and truncate; zero violations |
| E2 | Scrub detects 100 % of injected chunk corruptions in a seeded test; unverified bytes are never served (read error, not zeros) |
| E3 | Every PC rule marked "Phase 2" in `PROTOCOL_COMPATIBILITY.md` has a passing VFS-level test |
| E4 | Lock/lease conflict matrix tests pass for `SmbRange` and `PosixRange`, with async break and deadline expiry |
| E5 | Metadata-level snapshot create/list/delete/restore passes the crash suite; quota counters stay exact after crash recovery |
| E6 | Benchmark baseline (1M small files, sequential and random I/O) published with raw data |

## 1. Entry conditions

### 1.1 Conditions and their state on 2026-12-02

| # | Condition | State (2026-12-02) | Evidence or gap | Blocks |
|---|---|---|---|---|
| C1 | M1 accepted (A1–A11), owner sign-off, tag `phase-1-exit` | Not met: A6 report, A8 benchmark, exit-commit reruns and owner sign-off pending | `plan/phase-1/reports/m1-evidence.md` "Open before G6" | the mini-beta lane, and through it all of Phase 2 |
| C2 | Mini-beta lane exit (R-1.8-15) | Not started | `plan/phase-2/MINI-BETA.md` §6 | every WP of this plan |
| C3 | ADR-0003 Accepted, and its follow-up ADR-0013 (I/O backend default after the benchmark) Accepted | ADR-0003 Accepted; ADR-0013 **does not exist yet** (A8 pending) | `docs/adr/` has no 0013 file | nothing in Phase 2 depends on io_uring; C3 is a `ROADMAP.md` dependency and a G6 item ("no ADR left Proposed") |
| C4 | ADR-0004 Accepted, including the redb 5 amendment | ADR-0004 Accepted; the amendment (R-1.3-5) awaits the owner | `docs/PROJECT_STATUS.md` §4, owner item 1 | WP-2.1b (schema v2 is written against redb) |
| C5 | ADR-0006 Accepted | Met (2026-11-29) | `docs/adr/0006-semantic-profiles.md` | — |
| C6 | ADR-0014 decided (S-07) before any chunk or manifest format is frozen | Proposed, 10 open owner questions | `docs/adr/0014-erase-domains-encryption-and-dedup.md`, S-07 report §5 | WP-2.1a, 2.1b, 2.1c, 2.5d |
| C7 | The thresholds of §3 accepted | This draft | §3 | G4/G5 evidence of every WP |
| C8 | The list of "Phase 2" PC rules accepted (Q2-16): today **no PC rule is marked "Phase 2"**, so E3 has no defined content | Gap | §4, §7 item 1 | WP-2.4b, 2.4c, E3 |
| C9 | Build capacity for parallel lanes (Q2-25): the temporary dev VM was destroyed on 2026-12-02; only the lab VM remains | Owner decision | `plan/phase-1/LEDGER.md` row "Parallel-agent window closed" | §6 parallelism; without it the lanes run one after the other |

### 1.2 What waits for which owner answer

| Owner decision (§4) | WPs that cannot start (or cannot freeze their format) without it |
|---|---|
| Q2-01 ADR-0014 accepted (with Q2-02, Q2-30) | 2.1a, 2.1b, 2.1c, 2.5d |
| Q2-06 key holder, Q2-11 FIPS | 2.1a |
| Q2-13 encryption default, Q2-14 metadata encryption granularity, Q2-15 Phase 1 and mini-beta datasets, Q2-23 B-P2-01 placement | 2.1b |
| Q2-07 dedup, Q2-12 compression | 2.1c (scope), ADR-0014 "Phasing" text |
| Q2-21 remote driver, Q2-22 S3 test target | 2.2a |
| Q2-16 PC list, Q2-17 profiles, Q2-18 Unicode | 2.4b, 2.4c |
| Q2-19 state persistence | 2.3 |
| Q2-03, Q2-04, Q2-05, Q2-08, Q2-09 erase rules | 2.5d |
| Q2-26 benchmark platform | 2.6 |
| Q2-25 dev VM | §6 lanes B and C |

Owner decisions that can be taken while the mini-beta lane runs: all of them. Only implementation
waits for C2.

## 2. Work packages

Each WP gets its own brief `plan/phase-2/WP-2.x.md` (goal, files, interfaces, rulings, test list,
acceptance criteria) accepted before work starts, as in Phase 1 (`plan/phase-1/WP-1.4.md`,
`WP-1.5.md`). A `plan/phase-2/LEDGER.md` is opened when this plan is accepted. G1 and G2 apply to
every WP; G2 is an Opus reviewer for every WP tagged `integrity` or `security`
(`EXECUTION_PLAN.md` §2). G3 closes each numbered step.

### 2.1 Overview

| WP | Step | Title | Tags | Gates | Depends on | Absorbs |
|---|---|---|---|---|---|---|
| WP-2.1a | 2.1 | Keys, key holders, chunk envelope | `security` `integrity` | G1 G2 G3 **G4** G5 | C1–C6; Q2-01, Q2-06, Q2-11 | I-12, I-03 (keyed tag) |
| WP-2.1b | 2.1 | Metadata schema v2, journal v2, VFS records v2 | `integrity` `security` | G1 G2 G3 **G4** G5 | 2.1a | B-P2-01 (moved from 2.2, Q2-23), B-P2-04, I-29 (reserved field) |
| WP-2.1c | 2.1 | Virtual Object Mode data plane, local tier | `integrity` | G1 G2 G3 **G4** G5 | 2.1a, 2.1b | B-P2-10, B-P2-13, I-21, parity items (§2.3) |
| WP-2.2a | 2.2 | Remote tier: one S3 driver, drain, `remote-durable` | `integrity` `security` | G1 G2 G3 **G4** G5 | 2.1c; Q2-21, Q2-22 | B-P2-05, I-04, parity items |
| WP-2.2b | 2.2 | GC, reconcile, orphan reclaim, compaction | `integrity` | G1 G2 G3 **G4** | 2.2a | parity items (GC, share removal purge) |
| WP-2.3 | 2.3 | State manager | `integrity` | G1 G2 G3 (+ loom) **G4** (B-P2-09 only) | C1, C2; Q2-19 | B-P2-09, parity item `LockManager` |
| WP-2.4a | 2.4 | Special files, xattrs, sparse files, open-unlinked hold | `integrity` `security` | G1 G2 G3 **G4** G5 | 2.1b, 2.1c, 2.3 | parity items (hole semantics) |
| WP-2.4b | 2.4 | Semantic profiles and name rules | `security` `integrity` | G1 G2 G3 **G4** G5 | 2.1b; Q2-16, Q2-17, Q2-18 | I-17 groundwork |
| WP-2.4c | 2.4 | ACL model and evaluation | `security` | G1 G2 G3 **G4** G5 | 2.1b, 2.4b; mini-beta MB-3 access checks | I-22 (principal on calls), R2-06 |
| WP-2.5a | 2.5 | Quotas | `integrity` | G1 G2 G3 **G4** | 2.4a | parity item quota counters |
| WP-2.5b | 2.5 | Scrub, repair, corruption injection | `integrity` | G1 G2 G3 **G4** | 2.2b | B-P2-02, B-P2-06, B-P2-11, B-P2-12, I-02 (first part) |
| WP-2.5c | 2.5 | Metadata-level snapshots | `integrity` | G1 G2 G3 **G4** | 2.2b, 2.5a | I-01, I-14 (hold fields only) |
| WP-2.5d | 2.5 | Erase domains and erase state machine | `security` `integrity` | G1 G2 G3 **G4** G5 | 2.2b, 2.5c; Q2-03…Q2-09 | ADR-0014 acceptance criteria 2–3, R2-01 |
| WP-2.6 | 2.6 | Baseline benchmark | — | G1 G2 G3 | all feature WPs (harness from 2.1c) | B-P2-03, ADR-0014 name-hash trigger |
| WP-2.7 | 2.7 | Phase exit | — | **G6** (with G4, G5 reruns) | all | — |

Not absorbed by Phase 2: B-P2-07 (io_uring read bound; needed only before io_uring becomes a
default, ADR-0013 follow-up). B-P2-08, B-P3-01 and B-P3-02 are absorbed by the mini-beta lane
(`MINI-BETA.md`), because NFSv3 `SETATTR`, `WRITE` and `COMMIT` reach them on the first day.

### 2.2 Work package details

#### WP-2.1a — Keys, key holders and the chunk envelope

- **Scope.** First task: confirm that the pinned aws-lc-rs exposes HKDF and AES-256-GCM (ADR-0014
  D3 marks it UNVERIFIED); stop and escalate if not. Key hierarchy of ADR-0014 D2 (WEK_n in the key
  holder only, K_ds and K_d wrapped under WEK_n in a flat key store, HKDF subkeys `data`, `tag`,
  `name`, `cdc`, `key_epoch`); a `KeyHolder` trait with two implementations per Q2-06 (local sealed
  file with the receipt capped at `KeysDeleted`, and one destroy-capable holder); versioned
  key-store records; unwrapped keys zeroized on drop; envelope codec (ADR-0014 D3, 84-byte header,
  AAD = header, per-chunk salt and subkey, `aead_alg` 0 = none, unknown values refused); keyed tag.
  An **independent security review of the construction** (reviewer that did not write it) before
  the format is declared frozen, as ADR-0014 D3 requires. Proposed crate placement (ruling for the
  brief): a `crypto` module in `nerofs-core` (no I/O; aws-lc-rs and blake3 wrappers), so that
  `nerofs-metadata` (schema v2 values), `nerofs-storage` (chunks) and `nerofs-vfs` (journal
  payloads) all reach it without a new crate edge; key holder implementations in
  `nerofs-security`; composition in `nerofs-server`.
- **Acceptance criteria.** (1) Golden-byte tests for the envelope and every key-store record.
  (2) Property: `open(seal(x)) == x`; any single-bit change in header, ciphertext or tag fails;
  an envelope moved to another dataset, domain or key epoch fails (AAD). (3) Unknown `aead_alg`,
  format version or `incompat` bit refused (INV-9). (4) Crash points on key-store writes
  (create domain key, roll WEK): §3 T-C1. (5) Fuzz targets `chunk_envelope` and `key_store_record`
  at T-F1. (6) Security review report committed under `plan/phase-2/reports/reviews/`; ADR-0014
  D3's "exact construction" filled in from it. (7) `THREAT_MODEL.md` rows for key storage
  (TM-CX-03 updated, TM-CX-06 `mlock` decision). Serves E2 (verification without a key), E5
  (format under snapshots), ADR-0014 acceptance criterion 1 (spike rerun is already done).
- **Risks.** aws-lc-rs API gap; `mlock` of key pages needs `unsafe` or a new crate (ADR-0014 D9
  row 7: goes to the unsafe inventory); the destroy-capable holder's "destruction confirmed"
  semantics are UNVERIFIED (Q2-06); `zeroize` and any key-holder client crate are new
  dependencies that need the dependency review of `SECURITY_ARCHITECTURE.md` §8.

#### WP-2.1b — Metadata schema v2, journal v2, VFS records v2

- **Scope.** Metadata schema v2 (ADR-0014 D6, Q2-02, Q2-14): domain table; directory-entry key
  `parent ‖ keyed-hash(name)` with the encrypted name padded to 32 bytes; stable 64-bit readdir
  cookies carried over from the mini-beta cookie design (`MINI-BETA.md` MB-3) so the NFS adapter
  keeps its cookie contract; value-level AEAD under K_ds for inode records, manifests and the other
  non-key fields of encrypted datasets; inode record v2 (all file types, link count for files, the
  symlink target and owner fields that MB-3 added in its v1 extension, a reserved label field
  for I-29, a locator for the object plane); the reserved prefixes `C`, `X`, `A`, `M`, `S`, `Q`,
  `P` get their v2 layouts (contents filled by the WPs that use them). Journal segment v2 with
  B-P2-01 (each record batch carries the durable LSN known when it was written, so a valid later
  record proves that an earlier damaged one was acknowledged) — moved here from step 2.2 so the
  journal format changes once (Q2-23). VFS record payload v2 carries `domain_id` and envelope
  payloads (ADR-0014 D10). Record-kind number ranges are reserved per WP (§6) so later WPs add
  kinds without touching each other's code. B-P2-04: the clock, randomness, environment and
  file-system call bans extend to every deterministic crate. The Phase 1 and mini-beta operation
  set is moved onto v2, encrypted and unencrypted. Handling of v1 datasets per Q2-15.
- **Acceptance criteria.** (1) Golden bytes for every v2 key and value. (2) Newer versions and
  unknown `incompat` bits refused; unknown `ro_compat` bits open read-only. (3) The full Phase 1 +
  MB-3 operation set passes T-P1 and T-C1/T-C2 on v2 datasets (encrypted and not) — E1 for the
  operations that exist at this point. (4) B-P2-01: a flipped bit in an acknowledged record past
  the engine's applied LSN is reported as corruption, never truncated as a torn tail (test).
  (5) Readdir cursors stay stable under concurrent mutation with keyed-hash order (PC-4).
  (6) Fuzz targets `schema_v2_value`, `vfs_record_v2_decode`, `journal_segment_v2` at T-F1.
  (7) `erase_log_redaction`: no name or content in logs at `info` and above for encrypted
  datasets (Q2-09). (8) `METADATA_ENGINE_DESIGN.md` §3 rewritten for v2.
- **Risks.** Keyed-hash directory entries and value encryption cost (measured against T-B4 in
  2.6, ADR-0014 trigger); the reference model must abstract readdir order; B-P2-01 is subtle
  (G6 finding CJ-1); this WP is the format bottleneck of the phase, so its brief needs the most
  review.

#### WP-2.1c — Virtual Object Mode data plane (local tier)

- **Scope.** An `ObjectData` implementation of the VFS `DataStore` seam: carve from durable journal
  records into chunks (FastCDC with the gear table seeded from K_d.cdc, `chunk_policy_id`;
  defaults min 1 / avg 4 / max 16 MiB, small-file shares 256 KiB average, *(tune)* in 2.6), the
  ADR-0014 envelope, BLAKE3 address of the stored bytes, versioned pack files for the local tier
  (header, index, footer), manifests with explicit holes (INV-3), the read path with verification
  that fails closed (INV-6, PC-63), a size-bounded local tier with back-pressure that blocks and
  then fails with no-space (never drops), recovery with a carve cursor (the third cursor beside
  the engine's applied LSN and `K`), journal retirement below min(checkpoint, carved).
  Compression: the envelope byte exists and only value 0 is written (Q2-12). Dedup: not
  implemented (Q2-07); the `(domain_id, tag)` index layout is reserved. B-P2-10: `SimData` and the
  new `SimObject` model writeback across a kill as strictly as the real plane. B-P2-13: the
  maximum-file-size probe stops allocating real space on file systems without sparse files.
  Resolve the ADR-0014 D3/D5 inconsistency per Q2-30 (carve decrypts in process to re-chunk).
- **Acceptance criteria.** (1) The full operation set passes T-P1 and T-C1/T-C2 on an object-plane
  dataset (encrypted and not) — E1. (2) INV-3, INV-4, INV-6 tests: after any crash a read returns
  verified bytes, a recorded hole, or an error, never zeros for an unproven range — E2 groundwork.
  (3) A corruption smoke test (one of each kind of T-K1 at small count) passes; the full campaign
  is 2.5b. (4) Fuzz targets `pack_index` and `manifest_extents` at T-F1. (5)
  `STORAGE_ENGINE_DESIGN.md` §4 rewritten from ADR-0014 (chunk id, encryption, crypto-erase text).
- **Risks.** Three recovery cursors; carve CPU cost; pack format and GC interplay (GC is 2.2b, so
  space is not reclaimed until then — acceptable inside the phase, not at its exit).

#### WP-2.2a — Remote tier: one S3 driver, drain, `remote-durable`

- **Scope.** `RemoteStore` trait (`STORAGE_ENGINE_DESIGN.md` §8 sketch); an in-memory remote store
  with fault injection (timeouts, 5xx, partial upload, lost acknowledgement, rollback to an older
  version) for tests; one S3 driver (Q2-21); the drain pipeline (pack upload, verify, journal
  record of the remote commit, INV-5: written and verified before any metadata references it);
  `remote-durable` acknowledgements (R-1.2-6 refuses them today); journal truncation after remote
  commit; health-gated offline mode (non-local reads fail with a retryable error; writes continue
  until the local tier is full, then no-space); ranged reads, verification and optional hydration;
  read cache with prefetch and sequence tracking; self-describing remote objects (I-04 footer);
  rollback detection (TM-RP-02); TLS to the backend required outside an explicit lab flag
  (TM-CX-02); backend credentials handled as secrets (TM-CR-05, never logged, never in the
  repository). B-P2-05: journal fuzz targets over multi-segment recovery, with a committed seed
  corpus (now possible because 2.1b reworked the journal format).
- **Acceptance criteria.** (1) Crash during drain never leaves a dangling reference (INV-5) over
  T-C5. (2) Every `remote-durable` acknowledgement is readable after a crash followed by loss of
  the whole local tier. (3) `sec_remote_ciphertext`: a scan of every object version in the bucket
  finds no canary plaintext and no unkeyed hash of it. (4) Offline mode and back-pressure tests.
  (5) Lab run against the S3 server of Q2-22 with raw logs. (6) Fuzz `remote_object_footer` and
  `journal_recover_multi` at T-F1.
- **Risks.** A tokio-based client inside a crate that has no runtime today (R-1.4-1); behaviour
  differences between S3 implementations; the S3 server competes with NeroFS for the lab VM's
  disks unless it runs in a separate container (Q2-26).

#### WP-2.2b — GC, reconcile, orphan reclaim, compaction

- **Scope.** Mark-and-sweep keyed by object identity with holds for live files, open-unlinked
  files (hook used by 2.4a), in-flight carves and drains, and snapshots (hook used by 2.5c); grace
  period (T-O6) driven by `Clock`; per-remote serialization; pack compaction; orphan reclaim;
  removal of a dataset purges its metadata, journal, local packs and remote objects (parity item).
- **Acceptance criteria.** `gc_never_deletes_referenced` over T-P5; crash during mark, sweep and
  compaction over T-C1/T-C2 with zero reachable objects lost (INV-7); grace period tests under
  `ManualClock`.
- **Risks.** A GC bug destroys data silently (TM-MC-04); every hold must be proven by a test before
  the WP that adds the holder merges.

#### WP-2.3 — State manager

- **Scope.** One state manager per dataset in `nerofs-vfs`: `SmbRange` (per open, exact-range
  unlock, mandatory) and `PosixRange` (per owner, coalescing, advisory) with the conflict relation
  of PC-30; `check_io(inode, range, mode, owner)` with `nfs_lock_enforcement` advisory/mandatory
  (PC-31); one deny-mode matrix with implicit short-lived opens for stateless protocols (PC-32);
  the open table (used by PC-7 delete-pending and the open-unlinked hold in 2.4a); leases, oplocks
  and delegations as one table with asynchronous breaks parked on a deadline (PC-33, default 35 s,
  owner decision D9), PC-35 ordering, PC-36 WebDAV lock as a whole-file `SmbRange`; bounded tables
  (TM-DS-02, T-O8); queryable for the later inspector (I-19). Completion handles, no runtime in the
  VFS (I-34). In memory only (Q2-19). B-P2-09: crash and model tests with concurrent client
  threads. The mini-beta's NFSv3 adapter gets `check_io` wired in at this WP (its I/O calls go
  through the VFS, so the adapter does not change).
- **Acceptance criteria.** E4: the conflict matrix is enumerated exhaustively (T-P4) and passes;
  break with deadline expiry and with acknowledgement under `ManualClock`; loom models of the lock
  table, the break waiters and the deadline path (T-P3); stress test with many threads.
  B-P2-09 evidence (T-P2, plus T-C2 with concurrent clients) recorded under G4.
- **Risks.** Semantics written before any SMB or NFSv4 adapter exists stay UNVERIFIED until
  smbtorture and pynfs run in Phase 3; deadlocks between break waiters and the mutation lock.

#### WP-2.4a — Special files, xattrs, sparse files, open-unlinked hold

Hard links, symlinks, owner/mode access checks and `statfs` data moved to the mini-beta (MB-3).
This WP extends them to the object plane only through the VFS tests of 2.1b/2.1c and adds:

- **Scope.** `mknod` for FIFO and socket; character and block devices refused unless the dataset
  allows them (PC-64; the mini-beta refuses every `MKNOD`); xattrs with the namespaces of PC-50
  and the bounds of T-O4, values encrypted under the domain's subkey; sparse files: hole map in the
  manifest (object plane) and host holes (`SEEK_HOLE`, Native File Mode), punch hole, `allocate`
  per `prealloc_policy` (PC-63, PC-65); the open-unlinked hold and SMB delete-pending (PC-7) on top
  of the 2.3 open table, with reclaim of orphan inodes at recovery; `EXDEV` for link and rename
  across erase domains (ADR-0014 D1, `xdev_across_domains`); the change counter on every change
  (PC-60).
- **Acceptance criteria.** E1: T-P1 and T-C1/T-C2 over the full operation set including the MB-3
  operations, xattrs and truncate/punch, on both planes; orphan reclaim after a crash with
  open-unlinked files; fuzz targets for xattr records at T-F1.
- **Risks.** Large xattr values in the metadata engine (redb value size; may need chunk storage);
  open-unlinked across restart.

#### WP-2.4b — Semantic profiles and name rules

- **Scope.** Profiles `posix`, `windows`, `mixed` at VFS level, set at dataset creation and
  recorded in the format (`object` waits for S3 in Phase 5, Q2-17); casefold index `C` keyed by a
  keyed hash of `fold(NFD(name))` on encrypted datasets; pinned Unicode version (new ADR-0015,
  Q2-18); PC-10 to PC-15; PC-16 as a VFS predicate "representable for SMB" (hiding is the SMB
  adapter's job in Phase 3); profile switch preflight and refusal (PC-14, PC-88).
- **Acceptance criteria.** E3: one VFS-level test per PC rule of the accepted Phase 2 list that
  this WP owns; `prop_casefold_idempotent` and `sec_unicode_collision` (TM-PT-05); crash points on
  create and rename in casefold profiles (index and entry change in one record); fuzz of the name
  rules at T-F1.
- **Risks.** How macOS clients send names is UNVERIFIED until Phase 3 real clients (PCT-12);
  crate choice and license (Q2-18); changing the Unicode version later is a format migration.

#### WP-2.4c — ACL model and evaluation

- **Scope.** NFSv4 ACL as the canonical model (PC-40) on top of the owner/mode checks that MB-3
  introduced: first-match evaluation in canonical order, bounds of T-O3, mode synchronization by
  RFC 7530 §6.4.1, inheritance on create, fidelity classes and refusals (PC-41), principals as
  uid, gids and opaque SIDs (mapping, PC-42, and squash are Phase 3). Structural round trips
  NFSv4 ACL ↔ mode and NFSv4 ACE ↔ Windows ACE (the SMB security-descriptor wire codec is Phase 3).
  The principal joins `IoContext` (R-1.4-2 deferred it to this point; I-22).
- **Acceptance criteria.** E3: evaluation table tests and property tests (an *exact* round trip
  changes nothing; an *approximated* form is never used for enforcement; a refused ACL is never
  stored); crash points on ACL changes; fuzz `acl_decode` at T-F1; `THREAT_MODEL.md` TM-PE rows
  linked to tests.
- **Risks.** Windows behaviour UNVERIFIED until Phase 3; evaluation cost on the hot path (2.6).

#### WP-2.5a — Quotas

- **Scope.** Usage counters per dataset, user and group in logical bytes (ADR-0014 D5) and inodes;
  limits; the explicit out-of-quota error (PC-66, a new error kind the adapters map); counters
  written as post-images in the same journal record as the operation, so recovery cannot drift;
  charging rules for hard links, sparse files, xattrs, ownership changes and snapshot-held data
  fixed in the brief (proposed: charged to the owner at write time, snapshot-held data not charged
  to users, dataset physical usage reported separately).
- **Acceptance criteria.** E5 (quota half): after every recovery in T-C1/T-C2 the counters equal a
  full recount; T-P1 with counters in the model; no short silent write on quota.
- **Risks.** Charging rules are policy, not mechanism: they need owner agreement in the brief.

#### WP-2.5b — Scrub, repair, corruption injection

- **Scope.** Continuous, rate-limited keyless scrub (address check and manifest Merkle root,
  ADR-0014 D4) over local and remote tiers; heal from the other copy; damaged ranges marked, an
  alert metric, reads of the range fail (PC-63); metadata scrub with redb's integrity check
  (B-P2-02) whose failure is `Corrupt`, never a panic (R-1.3-9); the corruption-injection harness
  (T-K1) over local packs, remote objects and journal segments, and metadata pages (T-K2);
  dm-flakey `error_writes` on the three devices (B-P2-06, T-K3); B-P2-11 (real redb failure in the
  fail-stop test, `single_writer` blocking proof, small backend cases); B-P2-12 (redb's `EINTR`
  retry on sync: single-shot sync or a written ruling that fail-stop plus replay bounds it).
- **Acceptance criteria.** E2: T-K1 met (100 % detection, zero unverified bytes served, heal where
  a second verified copy exists); T-K2 and T-K3 met; a repair report readable through the library
  API (CLI in Phase 4).
- **Risks.** redb integrity check cost on large files (run off the hot path); whether redb detects
  every page corruption is UNVERIFIED — misses become findings, not waivers (G4 is non-waivable).

#### WP-2.5c — Metadata-level snapshots

- **Scope.** Object plane only (Native File Mode refuses with `Unsupported`): snapshot epoch and
  copy-on-write manifests; create, list, delete, restore (dataset-level rollback) and a read-only
  snapshot view through the VFS; GC holds; a Merkle root per snapshot (I-01); hold metadata fields
  reserved for time locks (I-14, Phase 6); quota charging per 2.5a. Protocol naming (S-08) is
  Phase 5.
- **Acceptance criteria.** E5 (snapshot half): create/list/delete/restore under T-C1/T-C2 and the
  exit power cuts (T-C3); property: a snapshot view equals the model state at snapshot time; GC
  never deletes snapshot-held chunks; quotas exact after restore and crash.
- **Risks.** Restore with open handles and locks (state manager interaction); inode ids must stay
  never-reused across a restore (`ARCHITECTURE.md` §4.3), so the id reservation limit is not
  rolled back.

#### WP-2.5d — Erase domains and the erase state machine

- **Scope.** Dataset and directory domains (file domains Phase 6), nested erase, `EXDEV` rules;
  the state machine `Requested → Sealed → KeysDeleted → Destroyed → Purged` with the WEK roll,
  batched window (Q2-05), cancellable delay (Q2-04), hold check (Q2-03), tombstone ledger and
  receipt (R2-01); idempotent replay of `ERASE` (INV-8); restore with the current key store; limits
  of Q2-08. Erase is a library/VFS operation; the separate admin role is enforced when RBAC exists
  (Phase 4); until then the caller passes an explicit capability.
- **Acceptance criteria.** Every test of ADR-0014 acceptance criterion 2 that is not marked
  Phase 3 or Phase 6 passes (`erase_key_reachability`, `erase_marker_scan`,
  `erase_survivors_verify`, `erase_crash_matrix` at T-C4, `erase_restore_old_backup`,
  `erase_scrub_without_key`, `erase_audit_chain_verifies` only if the audit chain exists — else
  marked Phase 3 —, `xdev_across_domains`, the D9 row tests); the D9 ledger check runs in CI
  (criterion 3); ADR-0014 D9 and `THREAT_MODEL.md` carry the erase rows.
- **Risks.** The key holder's destruction semantics; a long multi-state process under crashes; a
  receipt that over-promises is a compliance failure (ADR-0014 "Cost if wrong").

#### WP-2.6 — Baseline benchmark

- **Scope.** No protocol is assumed: the driver calls the VFS API in process (the mini-beta's NFS
  numbers, if any, are reported separately and are not E6 evidence). Scenarios T-B1 to T-B3 on
  Native File Mode, object plane unencrypted and object plane encrypted; drain throughput to the
  lab S3 server; recovery time at 1M files (B-P2-03, T-B5); the ADR-0014 name-hash check (T-B4);
  key roll time (T-B7); carve CPU cost; scrub throughput. Method of R-1.7b-9/13/14 (cache drop,
  rotation, 6 runs, raw data, no device names). Results in `plan/phase-2/reports/bench-2.6/`.
- **Acceptance criteria.** E6: raw data and a report committed; every threshold of §3 "B" either
  met or its trigger acted on (ADR or ruling); regressions over T-B6 explained.
- **Risks.** One virtual machine with unverified hypervisor cache mode; no physical hardware
  inventory yet (`PROJECT_STATUS.md` §3 item 5); results are not comparable with later mount-level
  numbers.

#### WP-2.7 — Phase exit

Evidence matrix `plan/phase-2/reports/phase-2-evidence.md` (one row per E1–E6, as
`m1-evidence.md`); 24 h fuzz of every Phase 2 decoder (T-F2); exit-commit reruns (T-C3, T-P1, T-K1);
whole-phase review by reviewers who implemented nothing in the phase; ADR-0014, ADR-0015 and any
new ADR Accepted; `PROJECT_STATUS.md`, `CHANGELOG.md`, README updated; owner sign-off; tag
`phase-2-exit`.

### 2.3 BACKLOG §3 Phase 2 parity items

| Parity item (`BACKLOG.md` §3) | Where |
|---|---|
| `LockManager` byte-range, oplock, lease | WP-2.3 |
| `LocalStore` journal interface, hole semantics | WP-2.1c (object plane), WP-2.4a (holes) |
| `RemoteStore` / `RemoteBlockStore` / `ChunkReader` / `ChunkSealer`; block codec and sealer; block engine | WP-2.1c, WP-2.2a |
| POSIX conformance, pjdfstest | needs a mount: first run in the mini-beta (MB-4), rerun on the object plane in Phase 3 |
| In-memory metadata store (**Restore**) | Phase 1 `MemEngine` exists for tests; a production memory store type is not planned in Phase 2 (owner note in §7 item 9) |
| Quota counters | WP-2.5a |
| In-memory remote block store (test backend) | WP-2.2a |
| Local filesystem payload store, DirectWriteStore (**Restore**) | Native File Mode (`NativeData`, Phase 1) is the candidate equivalent; equivalence UNVERIFIED until re-baselined against DittoFS source (`BACKLOG.md` §3 note) |
| Read cache with prefetch and sequence tracking | WP-2.2a |
| Bounded local cache, write back-pressure, no-space mapping | WP-2.1c |
| Remote sync: syncer, SyncQueue, health-gated offline mode | WP-2.2a |
| GC, reconcile, orphan reclaim, compaction | WP-2.2b |
| Journal record CRC covering FileID | Phase 1 record CRC covers the payload, which holds the inode id (`WP-1.5.md` §3); confirm in 2.1b golden tests |
| Share removal purges metadata, journal and local blocks | WP-2.2b (dataset removal) |

### 2.4 Out of scope for Phase 2

Dedup and compression implementation (Q2-07, Q2-12; formats only); the `object` profile (Q2-17);
persistence of lock and lease state (Q2-19); identity mapping, squash, SID mapping (Phase 3);
file domains and per-file keys (Phase 6); time-locked snapshots (Phase 6); snapshot naming across
protocols (S-08, Phase 5); sharing an existing host tree in place and fanotify change detection
(R-1.5-17, Q2-24); spike S-06 (policy language; Q2-27); FIPS builds (Q2-11).

## 3. Numeric thresholds (all proposed)

| Id | Threshold | Proposed value | Reason |
|---|---|---|---|
| T-F1 | Fuzz per new decoder at its WP's G5 | ≥ 10 min on the lab VM without a crash; CI smoke 60 s | Same as WP-1.4 (`storage_path`); catches shallow bugs before merge |
| T-F2 | Fuzz at the phase exit | 24 h wall-clock per Phase 2 decoder target, one core each, `-rss_limit_mb=768`, at the exit candidate; Phase 1 targets whose decoder changed (`journal_record`, `journal_recover`, `vfs_record_decode`) rerun too | Same budget per decoder as A6 (R-1.6-2); about 13 targets on 8 vCPU means two 24 h windows |
| T-F3 | Seed corpora | Committed for every target, minimized after each long run | B-P2-05 asks for it on the journal; cheap to extend to all |
| T-C1 | Simulated crash points per `integrity` WP | ≥ 10 000 over a mixed workload, and ≥ 1 000 points with each record kind the WP adds in flight (counted by the harness) | 10 000 is the G4 minimum; the per-kind floor stops a rare new kind from being covered only by chance |
| T-C2 | SIGKILL loop per `integrity` WP | ≥ 1 000 kills of the full stack on the lab VM's ext4 disks | 10 000 kills took 4 h 37 min in WP-1.5; 1 000 fits a WP gate, the 10 000 run is kept for the exit |
| T-C3 | Exit crash evidence | 10 000 simulated points over the full operation set on both planes; 10 000 SIGKILLs on an encrypted object-plane dataset with the remote tier on the lab S3 server; 1 000 dm-flakey power cuts (method of R-1.6-3/4); 200 cuts on io_uring while it stays opt-in | Matches the A4 evidence shape of Phase 1 (`a4-crash.md`) |
| T-C4 | Erase crash matrix | A crash at each of the five state transitions × ≥ 200 seeds (≥ 1 000 runs) | Every transition gets the same weight; 200 seeds per transition is affordable because each run is small |
| T-C5 | Remote faults | ≥ 10 000 injected remote failures with crashes on the in-memory remote store; ≥ 100 kills during drain against the real S3 server | Most remote failure modes are only reproducible in the simulator; the real server checks the driver |
| T-P1 | Property per operation set | 10 000 sequences × 60 operations and 10 000 × 400, full state compared after every step; each operation of the set ≥ 5 % of generated operations; run per plane and per encryption setting | A3 method (`a3-property.md`); the weight floor keeps new operations from being drowned by old ones |
| T-P2 | Concurrent model (B-P2-09) | ≥ 1 000 histories × 4 client threads × ≤ 50 operations, each checked for linearizability against the sequential model | Linearizability checking grows quickly with history length; many short histories are the usual trade-off |
| T-P3 | loom | Every state-manager primitive modelled; `LOOM_MAX_PREEMPTIONS=3` in CI, unbounded nightly where it finishes | Bounded preemption keeps CI time predictable |
| T-P4 | Conflict matrix | Exhaustive: lock class × mode × overlap relation (disjoint, adjacent, partial, contains, equal) × same/different owner, plus every lease state against every access | Enumeration, not sampling: E4 names a matrix |
| T-P5 | GC and dedup-scope properties | 10 000 sequences each (`gc_never_deletes_referenced`; tag derivation never equal across domains for equal plaintext) | Same scale as T-P1 |
| T-K1 | Corruption injection (E2) | ≥ 10 000 seeded corruptions per tier (local pack, remote object, journal segment) over ≥ 100 seeds, six kinds evenly (bit flip, byte run, truncation, zeroed 4 KiB, swapped valid envelope from another address or domain, older object version); 100 % detected, 0 unverified bytes served, 100 % healed where a second verified copy exists | E2 asks for 100 %; 10 000 per tier gives each kind about 1 600 cases |
| T-K2 | Metadata page corruption | ≥ 1 000 seeded page corruptions of the redb file; every read returns verified data or `Corrupt`; no panic escapes; no wrong read (model comparison) | B-P2-02 and R-1.3-9; the count is smaller because each case reopens the engine |
| T-K3 | Real-kernel EIO (B-P2-06) | ≥ 100 dm-flakey `error_writes` runs per device (journal, metadata, data); dataset read-only, no later success | Mirrors the simulator proof of A5 on the real kernel |
| T-B1 | 1M small files | 1 000 000 files in 10 000 directories; sizes 50 % 4 KiB, 30 % 16 KiB, 20 % 64 KiB (about 18.7 GiB, fits the 64 GiB data disk); phases create, stat, read, readdir, rename 10 %, delete; threads 1, 8, 32; 6 runs, median and min/max | Same shape as the metadata spike (1M files, 10k dirs); sizes cover `BENCHMARK_STRATEGY.md` "4 KiB–64 KiB" |
| T-B2 | Sequential I/O | 1 MiB reads and writes over a 16 GiB file, `local-durable` and `volatile` | 16 GiB is twice the lab VM's RAM, so the page cache cannot hold the file |
| T-B3 | Random I/O | 4 KiB reads and writes on the T-B2 file, threads 1, 8, 32 | Matches the Phase 1 backend benchmark points (R-1.7b-9) |
| T-B4 | ADR-0014 name-hash trigger | Encrypted-dataset create and lookup throughput in T-B1 ≥ 85 % of the unencrypted dataset; below that, the ADR-0014 trigger fires | A cost below 15 % is within the spread seen between engines in the spike; above it a user notices |
| T-B5 | Recovery time (B-P2-03, R-1.3-10) | Engine open ≤ 10 s and open + replay of one full checkpoint interval ≤ 30 s at 1M files; above that, quick-repair or a shorter checkpoint cadence | 10 s is the WP-1.3 target; 30 s keeps an NFS client inside its usual retry window (UNVERIFIED per client) |
| T-B6 | G3 regression check inside Phase 2 | A tracked scenario's median losing > 10 % against the previous baseline needs a written explanation | `BENCHMARK_STRATEGY.md` §4 sets 5 % from Phase 3; one VM without variance history justifies a wider band now |
| T-B7 | Key roll | Roll with 4 096 domains ≤ 5 s against the lab key holder (measured, reported) | One small AEAD per domain (ADR-0014 Consequences); the key holder round trip dominates |
| T-O1 | Domains per dataset | ≤ 4 096 in Phase 2 | Every roll rewraps all of them; the limit is what the tests cover (S-07 Q7) |
| T-O2 | Lease break deadline | 35 s default (owner decision D9) | Already accepted |
| T-O3 | ACL bounds | ≤ 128 ACEs, ≤ 64 KiB (PC-40 start values) | DittoFS limits, `UNVERIFIED` as the right numbers |
| T-O4 | xattr bounds | ≤ 64 KiB per value, ≤ 256 KiB per inode (PC-50) | DittoFS v0.34 parity |
| T-O5 | Symlinks | Target ≤ 4 096 bytes; server-side follow depth 40 (PC-19a) | Linux `PATH_MAX` and `MAXSYMLINKS` (the latter UNVERIFIED for current kernels) |
| T-O6 | GC grace | ≥ 1 h default *(tune)* | `STORAGE_ENGINE_DESIGN.md` §7 |
| T-O7 | Erase timing | Delay 24 h default (0 allowed); roll window ≤ 24 h | S-07 Q3 and Q4 recommendations |
| T-O8 | State table bounds | 1 048 576 byte-range locks and 65 536 leases per dataset *(tune)*; beyond: a resource error, never an unbounded table | TM-DS-02 lock-table exhaustion |

## 4. Owner decisions needed at step 2.0

S-07's ten questions are Q2-02 to Q2-11 (S-07 numbering in brackets). The others came up while
writing this plan; §7 lists the document conflicts behind several of them.

| Id | Decision | Recommendation | Cost if wrong | Blocks |
|---|---|---|---|---|
| Q2-01 | Accept ADR-0014 | Accept, with the amendments of Q2-07 (phasing), Q2-12 and Q2-30 | Before production data, a format change costs code only; a receipt that over-promises is a compliance failure (ADR-0014) | 2.1a–c, 2.5d |
| Q2-02 | [S-07 Q1] Names in the erase claim | Yes | Yes: schema v2 keyed dirents, changed readdir order, cost checked by T-B4. No: every name becomes a residual (D9 row 4 widens) | 2.1b |
| Q2-03 | [Q2] Erase under snapshot holds | Refuse while a compliance hold exists; a governance hold only through a separate role | Too lax defeats immutable snapshots (I-14); too strict blocks legal erase requests | 2.5d |
| Q2-04 | [Q3] Erase role and delay | Separate role (enforced from Phase 4; a capability argument until then) and a cancellable 24 h delay, 0 allowed | Too short: an irreversible mistake; too long: slower compliance erase | 2.5d |
| Q2-05 | [Q4] WEK roll window | Batched, ≤ 24 h; the receipt shows `KeysDeleted` and `Destroyed` times | Per-erase rolls cost one key-holder round trip each | 2.5d |
| Q2-06 | [Q5] Key holder | Allow the local sealed file with the receipt capped at `KeysDeleted`; implement OpenBao transit as the destroy-capable holder (MPL-2.0, run as an external service in the lab and CI; its destroy confirmation semantics UNVERIFIED, checked first in 2.1a). TPM needs hardware; cloud KMS keys have pending-deletion windows (UNVERIFIED lengths) | A second holder implementation later; a wrong pick delays `Destroyed` receipts, not the format | 2.1a, 2.5d |
| Q2-07 | [Q6] Dedup default, scope and phase | Off by default; scope = one erase domain; **implementation deferred to Phase 5** (ROADMAP Phase 5 and `ARCHITECTURE.md` §4.10 already place it there); Phase 2 freezes the tag and index layout only | If dedup is wanted in Phase 2: one more WP after 2.2b and the `dedup_*` tests move back in | 2.1c, ADR-0014 phasing |
| Q2-08 | [Q7] Domain limits and who creates them | Admin or policy only; ≤ 4 096 per dataset (T-O1); file domains Phase 6 | Raising the limit later is a test change | 2.5d |
| Q2-09 | [Q8] Exported audit and logs | Ids and encrypted names only; plaintext names a later per-share opt-in; Phase 2 rule: no names or content in logs at `info` and above on encrypted datasets | Plaintext exports cannot be erased (D9 row 9) | 2.1b, 2.5d |
| Q2-10 | [Q9] `statfs` free space | Physical, with the same-domain leak documented (matters once dedup exists) | Logical free space misleads admins | 2.5a |
| Q2-11 | [Q10] FIPS | Not a Phase 2 target; algorithm ids stay; FIPS dropped from the 2.1 test matrix | A later FIPS build adds SHA-256/HMAC paths; the format already allows them | 2.1a |
| Q2-12 | Compression in Phase 2 | No: envelope byte only (value 0); zstd/lz4 in Phase 5 (`ARCHITECTURE.md` §4.10, BACKLOG §3) — `EXECUTION_PLAN.md` 2.1 text to be amended | If wanted now: codec work in 2.1c and a larger size leak (D9 row 2) | 2.1c |
| Q2-13 | Encryption default | Object-plane datasets encrypted by default, opt-out only at creation; Native File Mode unencrypted (LUKS) | Off by default creates datasets that can never become erase-capable (ADR-0014 D1) | 2.1b |
| Q2-14 | Metadata at-rest encryption | Value-level AEAD under K_ds for every metadata value of an encrypted dataset; keys are ids or keyed hashes | The alternative (host LUKS only) contradicts `ARCHITECTURE.md` §4.9; value encryption costs CPU (T-B4) | 2.1b |
| Q2-15 | Phase 1 and mini-beta datasets (schema v1, journal v1) | No in-place upgrade; a Phase 2 binary refuses them with `UnsupportedFormat` and a "copy out and re-create" message; the mini-beta documents this up front (`MINI-BETA.md` MB-Q3) | If beta data must survive: an offline converter WP (Native File Mode data stays in place, only metadata and journal are rewritten) | 2.1b |
| Q2-16 | Which PC rules are "Phase 2" (E3) | Mark as Phase 2: PC-2, PC-3, PC-4, PC-6, PC-7, PC-8, PC-10 … PC-15, PC-16 (VFS predicate), PC-18, PC-19/19a, PC-30 … PC-33, PC-35, PC-36, PC-40, PC-41, PC-50, PC-60 (counter), PC-63 … PC-66, PC-73 for the new operations, PC-88. Not Phase 2: PC-1, PC-5, PC-9, PC-17, PC-19b, PC-34, PC-37, PC-42, PC-60/61/62 saturation, PC-70–72 and PC-74/75 wire parts, PC-80 … PC-90. MB-3 already proves PC-18 and PC-19 at VFS level | Too short a list leaves Phase 3 adapters on untested VFS rules | 2.4b, 2.4c, E3 |
| Q2-17 | Profiles in Phase 2 | `posix`, `windows`, `mixed`; `object` with S3 in Phase 5 | None expected: `object` rules are S3-shaped | 2.4b |
| Q2-18 | Unicode case folding | ADR-0015 in 2.4b: crate (ICU4X `icu_casemap`/`icu_normalizer` under the Unicode-3.0 license, or `unicode-normalization` plus a folding table) and the pinned Unicode version; versions UNVERIFIED until the brief | Changing the version later rebuilds every casefold index | 2.4b |
| Q2-19 | State persistence | In memory in Phase 2; persisted lock reclaim and durable handles arrive with NLM/NFSv4 (Phase 3) and SMB durable handles (Phase 5) | Persistence later adds record kinds (additive) | 2.3 |
| Q2-20 | Where access is enforced | In the VFS, for a caller principal (MB-3 starts with owner/mode; 2.4c adds ACLs); identity mapping and squash in Phase 3 | Enforcement in each adapter repeats the DittoFS asymmetry | 2.4c |
| Q2-21 | Remote driver | `object_store` (Proposed in `RUST_TECHNOLOGY_EVALUATION.md`) in a feature-gated module of `nerofs-storage` that owns one private runtime thread and exposes completion handles; no new crate | Splitting into a crate later needs an ADR (`ARCHITECTURE.md` §6) | 2.2a |
| Q2-22 | S3 test target | In-memory remote store in CI; in the lab one S3-compatible server as an external process in its own NeroFS container: RustFS (Apache-2.0) first, MinIO (AGPL, external tool only) as fallback; maturity and distribution status of both UNVERIFIED | Server quirks show up later against AWS or Ceph | 2.2a |
| Q2-23 | B-P2-01 placement | Move from step 2.2 to WP-2.1b (amends R-1.8-12) so the journal format changes once | Two journal format bumps (code only before release) | 2.1b |
| Q2-24 | Host tree in place (R-1.5-17) and fanotify | Not in Phase 2 (not in `ROADMAP.md` Phase 2 scope); schedule with Phase 5 parity | Users who want to export an existing tree wait | — |
| Q2-25 | Build capacity for parallel lanes | Re-authorize a temporary dev VM (as R-P-3) while two or more implementation WPs run in parallel; the lab VM stays reserved for G4 runs, long fuzz and benchmarks | Without it, the §6 lanes run in sequence | §6 |
| Q2-26 | Benchmark platform | The lab VM (8 vCPU, 8 GiB) is the Phase 2 baseline platform, labelled virtual; the S3 server runs in a separate container; physical numbers wait for the hardware inventory | Baseline not comparable with later physical runs | 2.6 |
| Q2-27 | Spike S-06 (policy language) | Phase 3 preparation, not Phase 2 (no Phase 2 exit criterion needs it) | Phase 3 starts with the policy language open | — |
| Q2-28 | Thresholds | Accept §3 as written, or amend before the first WP brief | Thresholds changed after results are in cannot be trusted (`ROADMAP.md`) | all |
| Q2-30 | ADR-0014 carve inconsistency (§7 item 4) | Amend D3: the carve decrypts a journal payload in process, re-chunks with the seeded FastCDC and re-encrypts; "never decrypts" is dropped | Keeping D3 literally means no content-defined chunking at all | 2.1c |

(Q2-29 is intentionally unused: the ADR-0004 amendment is already an open owner item, entry
condition C4.)

## 5. Exit criteria traceability

| Exit criterion | WPs | Evidence that proves it |
|---|---|---|
| E1 crash + property, every operation | 2.1b, 2.1c, 2.4a, 2.4b, 2.4c, 2.5a, 2.5c, 2.5d (each adds operations); mini-beta MB-3 for symlinks and hard links | `plan/phase-2/reports/e1-property.md` (T-P1 per operation set, final run at the exit commit) and `e1-crash.md` (T-C1/T-C2 per WP, T-C3 at exit), ledger rows with seeds and commits |
| E2 scrub, 100 % detection, no unverified bytes | 2.1c (fail-closed read path), 2.5b | `plan/phase-2/reports/e2-corruption.md` (T-K1, T-K2, T-K3 with seeds and counts) |
| E3 PC "Phase 2" rules | 2.4a, 2.4b, 2.4c, 2.3 (PC-30–36), MB-3 (PC-18, PC-19) | `plan/phase-2/reports/e3-semantics.md`: table PC rule → test name → result; `PROTOCOL_COMPATIBILITY.md` rows marked "Phase 2" (after Q2-16) |
| E4 conflict matrix, async break, deadline | 2.3 | `plan/phase-2/reports/e4-state-manager.md` (T-P4 enumeration, loom T-P3, B-P2-09 T-P2) |
| E5 snapshots under crash; quotas exact | 2.5a, 2.5c | `plan/phase-2/reports/e5-snapshot-quota.md` (crash suites with snapshot and quota operations, recount equality after each recovery) |
| E6 baseline with raw data | 2.6 | `plan/phase-2/reports/bench-2.6/` (raw data, configuration, report) |
| Dependency: S-07 decided before a format freeze | 2.0, 2.1a | ADR-0014 Accepted; security review report |
| G6 item 3: no ADR left Proposed | 2.7 | ADR-0013, ADR-0014, ADR-0015 Accepted |

## 6. Parallelism

All lanes start after the mini-beta lane exit (C2). Inside Phase 2:

| Lane | Sequence | Can run beside |
|---|---|---|
| A — format and data | 2.1a → 2.1b → 2.1c → 2.2a → 2.2b → {2.5b ∥ 2.5c} → 2.5d | B, C |
| B — state | 2.3 (from the start) → 2.4a (also needs 2.1b, 2.1c) → 2.5a | A, C |
| C — semantics | 2.4c evaluation core as pure logic (from the start) → 2.4b (after 2.1b) → 2.4c wiring (after 2.4b) | A, B |
| D — measurement | 2.6 driver and scenarios from 2.1c on; the measured runs last, alone on the lab VM | after all feature WPs |

Rules:

1. **One format owner at a time.** WP-2.1b owns schema v2, journal v2 and the record payload v2.
   Later WPs add record kinds only inside ranges reserved now: 0x0110–0x011F WP-2.4a,
   0x0120–0x012F WP-2.4b, 0x0130–0x013F WP-2.4c, 0x0140–0x014F WP-2.5a, 0x0150–0x015F WP-2.5c,
   0x0160–0x016F WP-2.5d, 0x0170–0x017F WP-2.2a/2.2b (the mini-beta's MB-3 kinds sit in
   0x010A–0x010F; the reserved ranges are proposed and confirmed in the 2.1b brief).
2. **Not in parallel:** 2.1a, 2.1b and 2.1c (each freezes what the next one builds on); 2.5d with
   anything that changes the key store or GC; two WPs on the lab VM's G4 runs, the 24 h fuzz
   and the benchmark (measurements disturb each other, R-P-3, R-1.7b-9).
3. **Separate worktrees and branches per WP** (R-P-4); agents never edit `DECISIONS.md`,
   `LEDGER.md`, `CHANGELOG.md`, `PROJECT_STATUS.md` or README; the controller merges and logs.
4. **Capacity:** lanes B and C beside lane A need the dev VM of Q2-25; otherwise they run after
   lane A in the order 2.3, 2.4b, 2.4c, 2.4a, 2.5a.

## 7. Conflicts found in the documents (to resolve at step 2.0)

1. `ROADMAP.md` E3 counts "every PC rule marked Phase 2", but no PC rule in
   `PROTOCOL_COMPATIBILITY.md` is marked Phase 2 (only §7.2 mentions Phase 2 for hard links and
   symlinks). Q2-16.
2. `EXECUTION_PLAN.md` step 2.1 lists compression; `ARCHITECTURE.md` §4.10 and `BACKLOG.md` §3
   place compression in Phase 5. Q2-12.
3. ADR-0014 "Phasing" implements domain-scoped dedup in Phase 2; `ARCHITECTURE.md` §4.10
   ("5+ (deferred)") and `ROADMAP.md` Phase 5 place dedup later. Q2-07.
4. ADR-0014 D3 says a carve copies the ciphertext and never decrypts it, while D4/D5 seed FastCDC
   at carve time from K_d.cdc; content-defined chunking needs the plaintext. Q2-30.
5. ADR-0013 is cited as ADR-0003's follow-up (`PROJECT_STATUS.md`, BACKLOG B-P2-07) but does not
   exist yet. C3.
6. `ARCHITECTURE.md` §4.10 lists pools, SSD/NVMe caching and thin provisioning as Phase 2; the
   ROADMAP scope does not. In this plan they fall out of other WPs (local tier = cache layer,
   allocation on write = thin provisioning, one local path plus one remote = the only pool shape);
   no separate WP.
7. `BACKLOG.md` §3 places the xattr 256 KiB bound in Phase 3 and pjdfstest in Phase 2; the ROADMAP
   places xattrs in Phase 2, and pjdfstest needs a mount (now possible in the mini-beta).
8. `SECURITY_ARCHITECTURE.md` §3 says dedup scope ≤ tenant; ADR-0014 narrows it to one erase
   domain (it lists the `THREAT_MODEL.md` TM-XT-01 change).
9. The in-memory metadata store is a "Restore" parity item (`BACKLOG.md` §3) but no production
   use is described; this plan does not schedule it.
10. B-P2-01's owning step (2.2, R-1.8-12) and the journal format change of 2.1 (ADR-0014 D10).
    Q2-23.
11. ADR-0014 relies on a separate erase role (TM-RW-03), and RBAC arrives in Phase 4. Q2-04.
12. Q2-15 (refuse v1 datasets) meets the mini-beta, which creates schema v1 user data. The lane
    must state "no upgrade path" before any client mounts it (`MINI-BETA.md` MB-Q3).

## 8. Main phase risks

| Risk | Where it bites | Mitigation in this plan |
|---|---|---|
| Format freeze before the erase tests prove it | 2.1a–2.1c vs 2.5d | Formats can still change before the first release at code cost only (ADR-0014); 2.5d's tests are the format's acceptance, so a failure reopens 2.1 by ruling |
| Scope: the phase is much larger than Phase 1 | all | Dedup, compression, `object` profile, persistence and file domains deferred (Q2-07, Q2-12, Q2-17, Q2-19) |
| Crypto mistakes | 2.1a, 2.5d | Single provider (aws-lc-rs), no custom constructions, independent security review before the freeze, G5 fuzz on every decoder |
| GC deletes live data | 2.2b onward | Holds proven by property tests before each holder merges; INV-7 crash tests |
| State-manager semantics unvalidated without SMB/NFSv4 clients | 2.3 | Exhaustive matrix and loom now; smbtorture and pynfs in Phase 3 |
| One lab VM for G4, fuzz and benchmarks | all | Serialized lab use (§6 rule 2); dev VM for builds (Q2-25) |
