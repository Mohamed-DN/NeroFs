# Changelog

All notable changes to NeroFS are recorded here. Format: Keep a Changelog; versions follow SemVer.

## [Unreleased]

### Added
- 2026-11-29 — Phase 0 started: project folder, research reports (`research/raw/`), master
  specification, product vision, competitor matrix, DittoFS feature inventory, architecture and
  design documents, ADRs, roadmap and first milestone definition. No code yet.
- 2026-11-29 — License: AGPL-3.0-only (ADR-0009, `LICENSE`).
- 2026-11-29 — Owner review: ADRs 0002–0008 accepted; SMB default minimum dialect raised to 3.1.1;
  off-network access only through a Remote Access plugin disabled by default; plugin architecture
  and Remote Access plugin design (ADR-0010, ADR-0011, proposed).
- 2026-11-30 — Owner decisions D13–D18: DCO sign-off for contributions (no CLA); Apache-2.0 for
  client apps, client SDKs, plugin interface files and the plugin conformance kit; ADR-0010 (plugin
  model) and ADR-0011 (Remote Access plugin) accepted; enabling remote access needs one
  owner-role admin, with second-admin approval as an optional policy that is off by default.
- 2026-11-30 — Owner reconfirmed AGPL-3.0-only for the server after considering MIT/Apache-2.0.
- 2026-11-30 — NeroFS Plugin Exception 1.0 (`LICENSE-EXCEPTION.md`, ADR-0012): WebAssembly and
  out-of-process plugins that use only the published plugin interface may use any license.
- 2026-11-30 — Phase 0 closed; Phase 1 started. `docs/EXECUTION_PLAN.md`: work-package life cycle
  and gates G1–G6 (automated, review, checkpoint, non-waivable data integrity, security, phase
  exit) with step plans for Phases 1–7.
- 2026-11-30 — WP-1.0: Cargo workspace (9 crates, Rust 1.100.1 pinned, edition 2024), strict
  workspace lints, `nerofs-server --version/--help`, CI gate (fmt, clippy, tests on x86_64 and
  aarch64, cargo-deny, header/unsafe/crate-graph checks, gitleaks, link check, DCO), Dependabot,
  dev container, lab VM on the owner's Proxmox.
- 2026-11-30 — WP-1.1 (`nerofs-core`):
  - Identifiers: `InodeId`, `Generation`, `DatasetId`, `Lsn`.
  - Error model.
  - Format stamps that refuse newer formats and unknown incompatible features.
  - Injectable `Clock`/`Rng` seams. Clippy forbids direct clock, filesystem and environment access in the core.
  - Durability classes.
  - Strict `nerofs.toml` decoder: unknown keys rejected, newer schema refused, line and column in errors. It has a fuzz target, and CI runs a 60 s smoke test of it.
  - Metrics registry in OpenMetrics format.
  - New commands: `nerofs-server check --config <path>` and `nerofs-server --config <path>`, which sets up logging and still refuses to start because no service exists yet (the second became `serve --config` in WP-MB1).
  - `docs/CONFIGURATION.md`.
  - The Prometheus HTTP endpoint moved to step 3.0, after the network gate (ADR-0008).
- 2026-11-30 — WP-1.2 (`nerofs-journal`), the per-dataset write-ahead log:
  - On-disk format version 1: segment header with format stamp, dataset id and checksum-algorithm id; records with CRC32C and bounded lengths.
  - Append with `volatile` or `local-durable`; stronger classes are refused until they exist.
  - Group commit: concurrent writers share one fsync per batch.
  - Sticky failure: after any failed write or fsync, every later call fails until the journal is reopened.
  - Crash recovery: torn tail cut in the last segment only, damage elsewhere refused, a log ending before a known-durable LSN refused before anything is changed, kept bytes rewritten and fsynced.
  - Streaming replay and checkpoint retirement.
  - Gate G4: simulated power-loss and process-kill crashes with faults, and a real SIGKILL loop on an ext4 disk. Gate G5: fuzz targets for the record decoder and for recovery.
  - `plan/DECISIONS.md` records every controller decision.
- 2026-11-30 — WP-1.3 (`nerofs-metadata`):
  - Metadata engine contract: transactional ordered key-value store with an applied journal LSN; lazy and checkpoint commits; write-ahead rule (only durable journal records are applied).
  - `BatchEngine`: one implementation of the single-writer, overlay and atomic-commit rules for every engine, with a compare-and-set on the applied LSN.
  - Conformance suite (14 checks plus clean-reopen persistence) and an in-memory reference engine with a crash model.
  - Spike: redb, SQLite, RocksDB and fjall measured on the lab VM (raw data in `plan/phase-1/reports/`); **redb 5 chosen** (ADR-0004 amendment).
  - Production engine on redb 5 with its own format stamp and bounded cache; crash-replay test with the journal under SIGKILL.
- 2026-11-30 — CI: `actions/checkout` 7.0.1 and `gitleaks-action` 3.0.0 (Dependabot PRs #1 and #2, reviewed).
- 2026-11-30 — WP-1.7a benchmark harness skeleton (`tools/bench/`): `fio` scenarios for sequential,
  random and fsync-bound I/O, an `mdtest` slot, environment capture, a scrub that keeps host
  identifiers out of results, a summary tool, and a dev-VM smoke run (not publishable).
- 2026-11-30 — WP-1.4 (`nerofs-storage`): `IoBackend` with completion handles and a bounded blocking
  pool; the confined native plane (`openat2` beneath the dataset root, verified-walk fallback, no
  symlink ever followed, descriptor-only `setattr`, set-id modes refused); one failure latch per
  plane and a per-file sync barrier; explicit errno table; fuzz target `storage_path`.
- 2026-11-30 — Metadata engine: fail-stop after any redb error, damaged-file panic caught at open,
  optional integrity check on open (review of WP-1.3c).
- 2026-12-01 — WP-1.5 (`nerofs-vfs`): the VFS core for one dataset — create, mkdir, lookup, getattr,
  setattr, read, write, unlink, rmdir, rename, readdir, sync — over the journal, the redb metadata
  engine and the confined storage plane; write-ahead applier with an overlay for logged but
  unapplied records, checkpoints, two-cursor crash recovery, inode ids never reused; schema v1 and
  journal record v1 with strict decoders (fuzz target `vfs_record_decode`); `NativeData` and
  `SimData`; an independent reference model with property, crash-sweep and SIGKILL tests.
- 2026-12-02 — WP-1.6 (harnesses): power-cut harness (`tools/crash/power-cut.sh`): the VFS
  SIGKILL loop in a mode where each kill is a dm-flakey power cut on three separate ext4 devices
  (journal, metadata, data), with the page cache lost; 1 000 cuts on the lab VM without a lost
  acknowledgement. Nightly CI workflow (`.github/workflows/nightly.yml`) running the long crash
  and property harnesses. Reports for A3 (property test vs model) and A4 (crash evidence) in
  `plan/phase-1/reports/`.
- 2026-12-02 — WP-1.6 (evidence): property test against the reference model (A3, 10 000 sequences ×
  60 and × 400 operations, zero divergence) and the 24 h fuzz run of the five decoder targets
  (A6, started at `0ec2a2e`; report in `plan/phase-1/reports/a6-fuzz.md`: 9 885 001 094 executions, zero crashes); the nightly workflow has not run yet.
- 2026-12-02 — WP-1.7b (`nerofs-storage`, `tools/bench/`): opt-in io_uring `IoBackend`
  (`UringBackend`, cargo feature `io-uring`, Linux only, off by default) with the contract of the
  blocking pool (ordering, sticky sync failure, back-pressure, drain on drop); the first `unsafe`
  code, three blocks in `uring.rs`, the only module in `scripts/unsafe-allowlist.txt` and listed in
  `docs/SECURITY_ARCHITECTURE.md` §9; threat TM-SC-08. The backend test suite runs on both backends,
  plus 15 io_uring-specific tests; CI runs the storage suite and the VFS real-file tests on io_uring
  without a skip. Benchmark program `io_backend_bench` and runner `tools/bench/io-backend.sh`
  (pool with 4 and 16 threads against io_uring).
- 2026-12-02 — Phase 1 exit review (G6), documentation and tooling: `plan/phase-1/reports/m1-evidence.md`
  (evidence per exit criterion); `cargo deny check advisories` stands in for `cargo audit` and the
  SBOM moves to the first release (R-1.8-9); licence headers on scripts and workflows, checked by
  `scripts/check-headers.sh`; `tools/bench/run.sh` no longer records the device name and
  `scrub.sh` catches dash-doubled volume names; the owner's direct commits are exempt from the DCO
  check (R-1.8-11); corrected claims about redb's recovery and point reads in the spike report and
  ADR-0004; Phase 2/3 backlog items B-P2-01…11 and B-P3-01…02.
- 2026-12-02 — Phase 1 exit review (G6), code: journal recovery logs every truncation (R-1.8-4);
  replay checks each segment header against what recovery validated, and a panic in a journal
  closure or in the leader's fsync fails the journal for every waiter (R-1.8-7); file syncs are
  issued once through rustix, with no retry on `EINTR` (R-1.8-5); the native data plane probes the
  file system's maximum file size and the VFS refuses writes past it (VF-1, R-1.8-6); exit-commit
  evidence reruns at `72862fa` (A3, A4).
- 2026-12-03 — WP-PA1 (`nerofs-advisor`): a bottleneck advisor tool. It probes a Linux machine
  (CPU, memory, disks, network, hypervisor signs), benchmarks fsync latency and CRC32C, samples
  the machine under a workload, names the limiting resource and recommends changes cheapest first
  (configuration, NeroFS feature, VM resize, hardware, host migration). JSON (schema 1) and
  Markdown reports are scrubbed of host identifiers. It writes only inside scratch directories it
  checked and removes, never runs hypervisor commands, and depends on `nerofs-core` only.
  `plan/perf/WP-PA1.md` records the decisions.
- 2026-12-03 — WP-PA1 G2 fix round 1 (`nerofs-advisor`, R-PA1-17..24): `disk.saturated` also needs
  read or write latency (a busy device that answers fast is no longer a finding); a hot CPU with idle
  vCPUs no longer recommends more vCPUs; the PLP purchase is advised only when the fsync p99 crossed
  its threshold and High confidence needs two latency signals; fio is opt-in (`--fio quick|full`) and
  limited to a quarter of `--max-bytes`; the scrubber replaces whole words in values only, never JSON
  keys, and checks its output; relative scratch paths are made absolute before the dataset check;
  debug builds skip the CRC32C benchmark; the report carries the per-CPU user/system split and the
  time the byte cap was reached; real fio and iperf3 output is committed as parser fixtures.
- 2026-12-03 — A6 and A8 closed: 24 h fuzz report (`plan/phase-1/reports/a6-fuzz.md`, five targets,
  zero crashes, two targets re-fuzzed at the exit candidate, R-1.8-14); pool-vs-io_uring benchmark on
  the lab VM (`plan/phase-1/reports/bench-1.7b/`, 162 runs) and ADR-0013: io_uring did not meet the
  ≥ 15 % rule, the blocking pool stays the default and ADR-0003 is confirmed; pool size tuning moves
  to step 2.6 (B-P2-14).
- 2026-12-11 — WP-PA1 (`nerofs-advisor`, R-PA1-28, R-PA1-29): `disk.journal_fsync` now evaluates
  both commit-path stores (`journal` and `metadata`, keeping `data` in evidence as context only)
  and emits the separate-device advice only when the journal actually shares a disk with another
  store.
- 2026-12-02 — WP-MB1 (mini-beta lane), network gate and server lifecycle:
  - Config schema 2: `[[zone]]` (CIDR rules, `trusted`), `[[listener]]` (protocol, address, port,
    bound zones, connection limits, pre-authentication idle timeout) and `[[dataset]]`; schema 1
    files still load. `check` refuses a listener without zones, an NFS listener on a zone that is
    not trusted, equal prefixes in different zones, unknown zone names and overlapping dataset
    directories. The `config_decode` fuzz target asserts these rules on every accepted input.
  - `nerofs-security`: `Fabric` trait, `StaticFabric` (longest prefix wins, IPv4-mapped IPv6 is
    IPv4, unmatched peers are zone `unknown`) and `NetworkGate`, which writes an `audit` event for
    every decision. Property test over 12 000 random CIDR tables against a naive reference.
  - `nerofs-server serve --config <path>` (Tokio): peers are classified before any byte is read and
    unbound or unknown peers are closed unread; per-listener and per-peer connection limits;
    pre-authentication idle timeout; SIGTERM/SIGINT stop accepting, drain and exit 0. The protocol
    handler seam is in place; no handler exists yet, so a listener is refused and the default
    configuration opens nothing. A bare `--config` is now a usage error.
- 2026-12-02 — WP-MB1 fix round 1 (G2 review): the `audit` log target is always written at `info`
  whatever `log.level` is; a trusted zone may not contain a link-local prefix; reads, writes and
  flushes of an unauthenticated connection share the pre-authentication timeout, which is now
  sticky; deny events are rate limited; a connection closed at a limit is audited as such; per-connection accept errors no longer pause the listener;
  `Fabric::classify` takes both socket addresses (`PeerInfo`).
- 2026-12-02 — WP-MB2a (mini-beta MB-2, first half): `nerofs-nfs` gets the ONC RPC layer. Bounded
  XDR, record marking (1 MiB + 64 KiB, 256 fragments, per-record and per-reply deadlines, at most 16
  requests in flight per connection), AUTH_NULL/AUTH_SYS with root squash, a 46-byte HMAC-SHA-256
  file handle (aws-lc-rs, per-dataset key file, rotation overlap), MOUNT v3 (NULL, MNT, UMNT,
  UMNTALL, EXPORT, DUMP; exports filtered by zone, hidden and missing exports answer alike) and a
  minimal rpcbind (GETPORT/GETADDR, answer bound to the caller's zone). `nerofs-server` opens the
  configured datasets before binding, closes them on SIGTERM, and serves the `nfs` and `rpcbind`
  protocols. New config: `[[export]]` and `protocol = "rpcbind"`. The NFSv3 procedures are MB-2b.
  Three fuzz targets (`rpc_call`, `mount3_args`, `rpcbind_args`); the fuzzer found that an export
  name could contain a NUL byte (harmless, now refused). Linux-client behaviour is UNVERIFIED
  until MB-4.
- 2026-12-03 — WP-MB2a fix round 1 (G2 review): the record deadline is per record (pipelined
  streams are no longer closed after 30 s), a request drops its record before it waits for the
  writer, and before authentication records over 8 KiB are refused; `anon_uid` and `anon_gid` may
  not be 0; file handles are version 2 (50 bytes) and carry a MAC-covered export id, so a handle
  is only accepted for its own export in a zone that sees it (stale otherwise, audited); the key
  file and `dataset-id` are written atomically and read with `O_NOFOLLOW`, owner and directory
  checks; the MNT audit event shows the squashed uid and gid; rpcbind GETADDR names the NFS
  listener's bound address; signal handlers are installed before the datasets open. Known
  residual: a handle stays usable for an inode moved out of its export's subtree (subtree check
  deferred).
- 2026-12-03 — WP-MB3 (VFS subset NFSv3 needs at once): symlinks, hard links (`LINK_MAX` 65 000),
  chown, mode and owner checks for a `Principal` (uid, gid, supplementary gids) in the Linux order
  with the sticky rule and an `access` query, `statfs`/`pathconf`/`limits`, stable 64-bit readdir
  cookies with a verifier, durable exclusive create, `Vfs::epoch()`, new error kinds `NotPermitted`,
  `FileTooLarge`, `TooManyLinks`, `BadCookie`. Breaking: datasets carry `incompat` bit 1 and journal
  payload version 2; Phase 1 datasets are refused and must be recreated. Journal kinds `0x010A`
  (symlink) and `0x010B` (link). Reference model, generator (five principals) and all test
  harnesses extended; `vfs_record_decode` fuzzes the new decoders.
- 2026-12-03 — WP-MB3 fix round 1 (G2 review): a SETATTR that carries a uid or a gid clears set-uid
  (and set-gid with group execute) of a non-directory for every caller, root included, as Linux does;
  `AccessFlags::OWNER_OVERRIDE` and `write_with`, `setattr_with`, `access_with` (knfsd's owner
  override, set by the NFS adapter for WRITE and SETATTR with a size); verifier 0 is accepted by
  `readdir`; `mkdir` honours `LINK_MAX` on the parent; the pending-bytes charge counts the encoded inode
  images; the crash sweep counts crash points per journal record variant and the nightly run asserts a
  floor of 1 000 for each of 15 variants.
- 2026-12-03 — WP-MB2b (NFSv3 procedures): procedures 0-21 over the VFS (`MKNOD` answers
  `NFS3ERR_NOTSUPP`), one VFS-error-to-status table, WCC data, write verifier (boot nonce XOR VFS
  epoch) with `COMMIT` syncing the dataset, durable `EXCLUSIVE` create, READDIR and READDIRPLUS over
  64-bit cookies with a cookie verifier, FSINFO maxima of 1 MiB, a duplicate request cache for
  non-idempotent procedures, a process-wide pre-authentication byte budget (64 MiB) replacing the
  8 KiB record cap, a per-connection share (8 of 64) of the blocking gate, removal of stale
  secret-file temporaries at start, documentation address ranges in all examples and tests. New
  fuzz target `nfs3_args`. No new configuration keys. `docs/PROTOCOL_COMPATIBILITY.md` section 1.2.0
  lists every refusal and known gap.
- 2026-12-20 — Mini-Beta MB-2b fix round & MB-4 Proxmox LAN suite (`615763b`): DRC `InProgress`
  never expires and `finish_at` stamps completion (`R-MB2-48`); `READ` grants `OWNER_OVERRIDE`
  and `MAY_EXEC` fallback (`R-MB2-49`); `WCC` omits non-atomic `pre_op_attr` (`R-MB2-50`);
  `root_uid`/`root_gid`/`root_mode` on `[[dataset]]` (`R-MB2-45`); `--help` synced (`R-MB2-46`);
  `nerofs-server check` validates dataset directories and existing secret files (`R-MB2-47`);
  hand-computed golden reply vectors + real `SimDir` journal sync-failure server test (`M-5`);
  `docs/USER_GUIDE.md` updated and verified end-to-end; 600s fuzz smoke (32.8M runs, 0 crashes);
  two-VM Proxmox LAN validation (500-file tree + 2 GiB SHA-256 across `nconnect=4`, `fio` LAN
  benchmarks, root `pjdfstest`, 205/205 `SIGKILL` crash/recovery cycles). Evidence:
  `plan/phase-2/reports/mini-beta-evidence.md`.
- 2026-12-20 — Phase 4 modernization (`R3-11`, `R3-08`, and CI flake fix):
  - `nerofs-storage` (`uring.rs`, feature `io-uring`): probed optional `IORING_OP_FALLOCATE`
    (`FALLOC_FL_KEEP_SIZE`, `EINTR` retry, `EOPNOTSUPP` inline fallback, INV-2 leak/fail on
    abnormal unwind) and `FixedPool` (32 × 64 KiB registered fixed buffers for `IORING_OP_READ_FIXED`
    / `IORING_OP_WRITE_FIXED`, graceful fallback on `RLIMIT_MEMLOCK` refusal, pool exhaustion, or
    transfers > 64 KiB). Release 4 KiB QD=32 buffered microbenchmark on the lab VM confirmed
    multi-threaded `BlockingPool` remains faster on warm page cache (`79.6–101.0k` write /
    `395–528k` read IOPS vs `77.4–81.0k` / `287–298k` IOPS), keeping `io-uring` opt-in (ADR-0003).
  - `nerofs-advisor`: added `hdrhistogram = "7.6.0"` (`default-features = false`, MIT OR Apache-2.0)
    to `bench.fsync` (`summarise`), adding backward-compatible optional `p95_us` and `p999_us`
    fields to `FsyncResult` (schema 1, omitted when `None`), bucket-upper-bound clamping to
    `max_ns`, fallback on record error, and 8-column Markdown reporting.
  - Fixed `aarch64` CI timing flake in `crates/nerofs-advisor/tests/safety.rs`
    (`the_workload_stops_at_the_cap_and_reports_it` now lets the 256 KiB cap stop the workload
    deterministically instead of racing a 1.5 s sleep).
- 2026-12-20 — Phase 2 Step 2.0 & WP-2.1a (keys, key holders, and chunk envelope):
  - Accepted `plan/phase-2/PHASE-2-PLAN.md` (`Q2-01..Q2-30` & §3 thresholds, `R-2.0-2`) and
    `ADR-0014` (amended with `Q2-07` dedup Phase 5, `Q2-12` compression Phase 5, `Q2-30` carve
    decrypt/re-chunk/re-encrypt). Verified `spikes/s07-erase-domain` (9/9 tests, exits 0).
  - `nerofs-core`: added `DomainId`, `KeyEpoch`, `WekEpoch`, `ChunkAddress`, `KeyedTag` and pure
    zero-`unsafe` `crypto` module (`aws-lc-rs`, `blake3 1.8.9`, `zeroize`): HKDF-SHA256 hierarchy
    (`tag`/`cdc` epoch-invariant per ADR-0014 D2), labeled AEAD derivation, `NFCE` 84-byte chunk
    envelope codec (AES-256-GCM, downgrade refusal, constant-time tag checks), `NFKS` record codec.
  - `nerofs-security`: added `KeyHolder` trait (`MemoryKeyHolder`, `LocalSealedKeyHolder` capped
    at `KeysDeleted`, `OpenBaoTransitKeyHolder` with TLS enforcement and hardened
    `LabHttpTransport`) and `FlatKeyStore` (`NFKB` versioned snapshots, crash-safe WEK rolling
    with orphaned-epoch skip-ahead).
  - Added fuzz targets `chunk_envelope` (733,106 runs / 61 s, 0 crashes) and `key_store_record`
    (3,546,543 runs / 61 s, 0 crashes), updated `TM-CX-03`/`TM-CX-06`, and resolved all G2 crypto
    review findings (`plan/phase-2/reports/reviews/wp-2.1a-g2.md`).
- 2026-12-20 — Phase 2 WP-2.3 (unified state manager, exit criterion E4):
  - `nerofs-vfs`: added zero-`unsafe`, purely in-memory (`Q2-19`), leaf-lock `state` module
    (`StateManager`, `OpenTable`, `LockTable`, `LeaseTable`) implementing `PC-30..PC-36` across
    `SmbRange`, `PosixRange`, and `WebDavWholeFile` locks, bidirectional share-mode deny matrix,
    and async lease breaks with `ManualClock`-driven 35 s deadlines (`T-O2`) and bounded table
    limits (`T-O8`).
  - Wired `StateManager::check_io` into `Vfs::read_with`, `write_with`, `setattr_with`,
    `remove_entry`, and `rename` (source and non-directory replaced target), respecting
    authorization-first ordering and skipping checks on zero-length I/O.
  - Resolved all Critical and Important findings from independent G2 review
    (`plan/phase-2/reports/reviews/wp-2.3-g2.md`). Evidence: `plan/phase-2/reports/e4-state-manager.md`
    (`nerofs-vfs` 222/222 incl. 12 `state::tests::*`, `io-uring` 70/70 + 7/7).
- 2026-12-20 — Phase 2 WP-2.1b (metadata schema v2, journal v2 with `B-P2-01`, VFS records v3):
  - `nerofs-journal`: bumped on-disk format to v2 (32-byte record header with `known_durable_lsn < lsn`,
    v1 refused with copy-out message per `Q2-15`), monotonicity enforced in both `scan` and `Replay::step`,
    and `B-P2-01` forward witness scan refusing truncation with `ErrorKind::Corrupt` when a later
    CRC-verified record proves durability (CRC32C fallback budget capped at `2 * segment_len`).
  - `nerofs-metadata`: added schema v2 (`schema_crypto.rs`, `FormatRecord` 58 B, `InodeRecord` v2
    121 B fixed header with `FileType::{Fifo, Socket}` and `Locator::ObjectManifest`, `DomainRecord`
    40 B, `NFMV`/`NFDV` AES-256-GCM envelopes with 32-byte name zero-padding, keyed-hash `D` keys,
    and reserved prefixes `T`/`C`/`X`/`A`/`M`/`S`/`Q`/`P`/`U`). Rewrote
    `docs/METADATA_ENGINE_DESIGN.md` §3 for v2.
  - `nerofs-vfs`: added zero-`unsafe` `DatasetCrypto` context and VFS record payload v3 (22-byte
    outer header fully bound into `meta_aad_key` and cross-checked against body, `Rename` ordering
    supporting cross-domain moves, `NFCE` write envelopes, downgrade & `default_domain` refusal,
    symmetric `INCOMPAT_*` enforcement, `Q2-09` log redaction, `PC-4` readdir stability, and `v2`
    encrypted crash/property suites).
  - Enforced `B-P2-04` determinism `clippy.toml` bans across `nerofs-journal`, `nerofs-metadata`,
    and `nerofs-vfs` (targeted allows strictly scoped to OS/test seams).
  - Updated/added fuzz targets (`schema_v2_value`, `vfs_record_v2_decode`, `journal_segment_v2`,
    `journal_record`, `journal_recover`, `vfs_record_decode`; 6 × 60 s, 0 crashes). Resolved all
    G2 review findings (`plan/phase-2/reports/reviews/wp-2.1b-g2.md`). Verified on `nerofs-lab`:
    workspace 769/769, `io-uring` 70/70 + 7/7, release `v2` 8/8 (24 encrypted crash points).
- 2026-12-20 — Phase 2 WP-2.1c (Virtual Object Mode data plane, local tier, FastCDC, 3 recovery cursors):
  - `nerofs-core`: added `derive_gear_table(seed)` deriving 256 little-endian `u64` FastCDC gear
    entries via BLAKE3 keyed XOF (`K_d.cdc`).
  - `nerofs-metadata`: added `PREFIX_CARVED = b'V'`, `carved_key()`, `encode_carved_lsn()`, and
    `decode_carved_lsn()` for the third recovery cursor `V`.
  - `nerofs-storage`: added `object` module (`cdc`, `pack`, `manifest`, `tier`) implementing seeded
    FastCDC (`ChunkPolicy` 0..=4), `NFPK` local pack files (86 B header / 48 B sorted index entries /
    64 B `NKPF` footer), `NFMF` chunk manifests with explicit holes (`INV-3`) and keyless Merkle
    roots (`I-01`), bounded `LocalTier` capacity accounting (`ErrorKind::NoSpace`), `FsPackBackend`,
    and `SimObject` with strict `B-P2-10` crash semantics (including POSIX `sync_pack`/`sync_dir`
    separation). Fixed `B-P2-13` non-sparse max-file-size probe guard in `native.rs`.
  - `nerofs-vfs`: added zero-`unsafe` `ObjectData<B>` implementing `DataStore` with `Q2-07` (dedup
    off), `Q2-12` (`compression = 0` only), `Q2-30` (carve re-chunking under `K_d.cdc` with fresh
    32-byte salts), explicit `key_epoch` verification on chunk reads, fail-closed `INV-6` checks,
    and 3-cursor recovery (`applied`, `K`, `V`; journal retirement strictly below `min(K, V) + 1`).
    Fixed `B-P2-10` in `SimData` (`process_dirty` cleared on kill/power loss; recovery re-dirties
    pending unlinks).
  - Rewrote `docs/STORAGE_ENGINE_DESIGN.md` §4 from `ADR-0014`. Added fuzz targets `pack_index`
    (3,170,821 runs / 61 s, 0 crashes) and `manifest_extents` (3,034,333 runs / 61 s, 0 crashes).
    Resolved all G2 review findings (`plan/phase-2/reports/reviews/wp-2.1c-g2.md`). Verified on
    `nerofs-lab`: workspace 788/788, `io-uring` 80/80 + 7/7, release `vfs::tests::object` 7/7.
- 2026-12-21 — Phase 2 WP-2.2a (remote tier, S3 driver `Q2-21`, drain, `remote-durable`, offline
  mode, read cache/prefetch, `I-04` `NFRO`, `TM-RP-02`, `B-P2-05`):
  - `nerofs-core` & `nerofs-nfs`: added `ErrorKind::Unavailable` and mapped it to NFSv3
    `NFS3ERR_JUKEBOX` (`10008`).
  - `nerofs-metadata`: added `PREFIX_DRAINED = b'W'` and `PREFIX_REMOTE_PACK = b'O'` with strict
    v1 encoders/decoders (`RemotePackMeta`, `RemoteChunkSpan`).
  - `nerofs-storage`: added `object::{remote, remote_object, cache, remote_tier}` and feature-gated
    `s3` driver (`S3RemoteStore` on `object_store =0.14.3`, `rustls` + `aws-lc-rs`, zero
    OpenSSL/`ring`, private single-threaded Tokio runtime `nerofs-s3-rt` per `Q2-21`), `RemoteSecret`
    (redacted `Debug`, zeroized on drop), `S3Config::validate()` (TLS required outside lab opt-in,
    zero `InsecureSkipVerify`), `NFRO` 104-byte footer (`I-04`/`TM-RP-02`), `HealthGate` cooldown,
    bounded LRU `ChunkReadCache` + `SeqTracker` prefetch, `SimRemote`, and `s3_lab` integration test.
  - `nerofs-vfs`: added `Record::RemoteCommit` (`0x0170`), `EngineEffect::{PutDrained, PutRemotePack}`,
    `VfsOptions::retain_journal_until_drained`, `Inner::drain_lock`, `Durability::RemoteDurable`,
    post-commit `RemoteCatalog` updates in `apply_batch`, strict preconditions (`W <= lsn`,
    monotonic `W`, conflicting `O` refusal), recovery `drained <= last` check, and 6 remote tests
    incl. `T-C5` (10,000 release iterations) and `multi_pack_partial_drain_failure_never_drops_first_pack`.
  - Added fuzz targets `remote_object_footer` (3,727,131 runs) and `journal_recover_multi`
    (202,360 runs) plus `vfs_record_v2_decode` (523,435 runs, 0 crashes) and committed compact seed
    corpora. Updated `docs/STORAGE_ENGINE_DESIGN.md` (§4, §8) and `docs/THREAT_MODEL.md`.
  - Resolved all G2 findings (`plan/phase-2/reports/reviews/wp-2.2a-g2.md`). Verified on
    `nerofs-lab`: workspace 799/799, `s3` 67/67, `io-uring` 84/84 + 7/7, release `remote` 6/6,
    and live S3 lab test (`plan/phase-2/reports/wp-2.2a-s3-lab.md`).
- 2026-12-21 — Phase 2 WP-2.2b (GC, reconcile, orphan reclaim, copy-before-delete compaction, and
  dataset purge):
  - `nerofs-journal`: added `purge_all_segments` on `Journal` and `GroupCommit` (removes all
    segment files, fsyncs directory, latches journal handle failed).
  - `nerofs-storage`: added `object::gc` (`GcPolicy`, `DEFAULT_GC_GRACE = 3600 s`, `GcHolds` with
    `open-unlinked`, `snapshot`, `CarveHoldGuard`, and `DrainHoldGuard`, `GcTracker` with
    `retain_orphans`, and report types), `remote_dataset_prefix`/`parse_remote_object_key`,
    `ChunkReadCache::clear`, `LocalTier::{pack_summaries, stage_compacted_pack, remove_packs,
    purge_all}` (with in-memory `chunks` rebuild and early `next_pack_id` reservation), and
    `RemoteBridge::{with_remote_lock, lock_remote_ops, upload_and_verify_pack, reconcile,
    delete_packs, delete_orphan_keys, purge_dataset}` (plus Minor #11 re-upload skip in
    `drain_sealed_packs`).
  - `nerofs-vfs`: added `Record::RemoteGc` (`0x0171`) and `EngineEffect::DeleteRemotePack`,
    `Vfs::gc_holds()`, `Vfs::run_gc()` (serialized under `drain_lock → remote_op_lock → mutation`,
    copy-before-delete compaction, grace-gated local/remote sweep, reconcile & orphan reclaim), and
    `Vfs::purge()` (remote first, offline returns `Unavailable` without wiping local state).
    Deduplicated `ObjectData::collect_prefetch_addrs` (WP-2.2a Minor #16) and pinned carved chunks
    individually before `LocalTier::stage_chunk`.
  - Resolved all G2 findings (`plan/phase-2/reports/reviews/wp-2.2b-g2.md`). Verified on
    `nerofs-lab`: workspace 813/813, `s3` 71/71, `io-uring` 88/88 + 7/7, release `gc` 8/8
    (10,000 `T-P5` + 10,000 `T-C1` / 4,322 `RemoteGc`), 1,000/1,000 real ext4 `SIGKILL` cycles
    (`T-C2`), and 477,317 libFuzzer runs of `vfs_record_v2_decode` (0 crashes). Evidence:
    `plan/phase-2/reports/wp-2.2b-gc-evidence.md`.
- 2026-12-21 — Phase 2 WP-2.4a (special files `mknod`/`PC-64`, xattrs `PC-50`/`T-O4`, sparse
  `punch_hole`/`allocate`/`allocated_ranges`/`PC-63`/`PC-65`, open-unlinked & delete-pending `PC-7`,
  and `EXDEV` across erase domains `ADR-0014` D1):
  - `nerofs-core` & `nerofs-nfs`: added `ErrorKind::CrossDevice`, mapped to `NFS3ERR_XDEV` (`18`),
    and added `CharDevice` (`4`) / `BlockDevice` (`3`) `ftype` mappings (`Attr::rdev`).
  - `nerofs-metadata`: added `XattrNamespace` (`User`, `Ea`, `S3Meta`, `S3Tag`, `Dav`),
    `canonical_xattr_name` (ASCII upper-casing for `Ea`), `XattrValue` v1 codec,
    `seal_domain_xattr`/`open_domain_xattr` (`NFDV` under `K_d.data`), `PREFIX_ORPHAN = b'Z'`
    (`orphan_key`/`parse_orphan_key`/`orphan_range`), `FileType::{CharDevice, BlockDevice}`, and
    `InodeRecord::rdev` (`FLAG_RDEV`).
  - `nerofs-vfs`: added `StateManager` `delete_pending`/`open_count`/`CloseOutcome`/`close_open_outcome`;
    VFS record v3 kinds `0x0110..=0x0115` (`Mknod`, `SetXattr`, `RemoveXattr`, `PunchHole`,
    `OrphanUnlink`, `ReclaimOrphan`) with domain encryption and `DeleteAllXattrs` cleanup on final
    removal; `ObjectData` `PendingEdit::PunchHole` overlap slicing and `allocated_ranges`/
    `inode_chunk_addresses`; `Vfs::{mknod, setxattr, getxattr, listxattr, removexattr, punch_hole,
    allocate, allocated_ranges, open_handle, set_delete_pending, close_handle}` (`vfs/ext.rs`);
    recovery `reclaim_orphans()` in bounded batches; `EXDEV` enforcement in `Vfs::link` and
    `Vfs::rename`; `T-O4` value (64 KiB), total (256 KiB), and count (`MAX_XATTR_COUNT_PER_INODE = 256`)
    limits; `XattrBridge::Ea` and `PreallocPolicy::{BestEffort, Strict}`.
  - Added fuzz target `xattr_record` (523,753 runs / 61 s, 0 crashes) and `vfs_record_v2_decode`
    (584,821 runs / 61 s, 0 crashes). Resolved all G2 findings
    (`plan/phase-2/reports/reviews/wp-2.4a-g2.md`). Verified on `nerofs-lab`: workspace 820/820,
    `s3` 71/71, `io-uring` 88/88 + 7/7, release `wp24a` 7/7 (0.01 s).
- 2026-12-21 — Phase 2 WP-2.4b (semantic profiles `posix`/`windows`/`mixed`, Unicode 18.0
  casefold/NFD index `C`, `ADR-0015`, `PC-10..PC-16`, `PC-88`, `TM-PT-05`):
  - `nerofs-metadata`: added `profile` module (`SemanticProfile::{Posix, Windows, Mixed}`,
    `ProfileRecord` stored under key `G` with `UNICODE_CASEFOLD_VERSION = 1800`, pinned
    `icu_casemap = "=2.4.0"` + `icu_normalizer = "=2.4.0"` matching existing `icu_* 2.4.0` in
    `Cargo.lock`), idempotent `fold_name_key`/`fold_name_bytes` (`NFD(simple_fold(NFD(s)))`),
    `validate_utf16_name`, `is_smb_representable` (incl. trailing space before extension,
    `CONIN$`/`CONOUT$`, superscript `COM`/`LPT` digits), reversible `smb_map_private_use`/
    `smb_unmap_private_use`, `INCOMPAT_CASEFOLD_INDEX = 1 << 2`, and `casefold_range`/
    `all_casefold_range`.
  - `nerofs-vfs`: added `KIND_SET_PROFILE = 0x0120` and `KIND_CASEFOLD_RENAME = 0x0121`,
    `EngineEffect::{PutProfile, RebuildCasefoldIndex}`, encrypted/plain `C` index maintenance in
    `overlay`/`apply`/`recovery`, `resolve_dirent`, case-only and cross-case replacing renames
    (preserving hard-link same-inode rename POSIX no-op semantics), `Vfs::profile()`,
    `Vfs::lookup_smb_compat` (`PC-15`), `Vfs::directory_casefold_collisions`,
    `Vfs::preflight_profile_switch`, and `Vfs::switch_profile` (serialized under mutation lock,
    updating `Inner.profile` only after checkpoint succeeds). Updated `open_read_only` to preserve
    post-applied state and decode `G` after encryption-mode/dataset/domain checks.
  - Added `fuzz/fuzz_targets/name_rules.rs` (344,097 runs / 61 s, 0 crashes), fixed missing `rdev`
    initializer in `fuzz/fuzz_targets/nfs3_args.rs`, and ran `vfs_record_v2_decode` (593,595 runs /
    61 s, 0 crashes). Resolved all G2 findings (`plan/phase-2/reports/reviews/wp-2.4b-g2.md`).
    Verified on `nerofs-lab`: workspace 832/832 (`nerofs-metadata` 45, `nerofs-vfs` 238 + 1
    `gc_sigkill`), `s3` 71/71, `io-uring` 88/88 + 7/7, release `wp24b` 9/9 (0.02 s), headers 204 /
    unsafe 194 (1 allow-listed) / crate-graph 10 ok, `cargo deny` root + fuzz ok.
- 2026-12-22 — Phase 2 WP-2.4c (ACL model and evaluation, `PC-40`, `PC-41`, `PC-43`, `T-O3`,
  `TM-PE-01`, `TM-PE-02`, `TM-PE-07`, `I-22`):
  - `nerofs-metadata`: canonical NFSv4 ACL (`acl.rs`) with a strict v1 codec, first-match evaluation,
    mode synchronization, inheritance and structural Windows ACE conversion; format flag
    `INCOMPAT_ACL = 1 << 3`, set with the first stored ACL.
  - `nerofs-core`: `Principal` carries up to 64 opaque SIDs. `nerofs-storage`: `IoContext` can carry the
    principal (`I-22`).
  - `nerofs-vfs`: records `KIND_SET_ACL`, `KIND_DELETE_ACL`, `KIND_SETATTR_ACL`, `KIND_CREATE_WITH_ACL`
    (`0x0130..=0x0133`), ACL evaluation in every permission check, inheritance on create, mkdir, symlink
    and mknod, `Vfs::{getacl, setacl, deleteacl, check_acl_access}`.
  - Added `fuzz/fuzz_targets/acl_decode.rs` (3,168,264 runs / 61 s, 0 crashes). All G2 findings resolved
    or documented (`plan/phase-2/reports/reviews/wp-2.4c-g2.md`). Verified on `nerofs-lab`: workspace
    876/876, `s3` 72/72, `io-uring` 89/89 + 7/7, release `wp24c` 16/16 with 98 crash points.
- 2026-12-22 — Encrypted format hardening (ADR-0014 addendum A1, before any encrypted dataset exists):
  directory entry names are bound to their child, type and cookie (`NFDV` 2), and every encrypted journal
  record to its LSN, with WRITE data bound to its inode and offset (record payload 4, encrypted only).
  Unencrypted formats are unchanged. Older encrypted values are refused as unsupported.
- 2026-12-22 — Phase 2 WP-2.2c (object mode, encryption, S3 copies, garbage collection and name
  profiles in the server; **Experimental**, not yet run on the lab VM):
  - `nerofs-core`: additive schema 2 keys: `[[key_holder]]`, `[[s3]]`, and in `[[dataset]]` `mode`,
    `encryption`, `key_holder`, `s3`, `allow_unencrypted_s3`, `profile`, `local_capacity_gib`,
    `chunking`, `gc_interval_secs`, `gc_grace_secs`, `drain_interval_secs`. Existing files keep their
    meaning; the default is still an unencrypted native dataset.
  - `nerofs-server`: secret files with owner, mode and directory checks; keys created only for a dataset
    that never held data; `data-plane` and `remote-target` files that refuse a changed mode or
    store; a dataset that was restored only in part is refused; one maintenance thread per object dataset
    for uploads and garbage collection, which carries on after errors and damaged packs; commands `keygen` and `switch-profile`; `check`
    also reads the secret files in use. Cargo feature `s3`, on by default.
  - `nerofs-security`: TLS transport for the OpenBao key holder, with an optional private CA and no
    switch to skip the certificate check.
  - `nerofs-storage`, `nerofs-vfs`: uploads are committed in batches; the store is listed page by page, in
    order and with a limit, before writers are stopped; compaction works in bounded groups and removes its new
    pack when the upload fails; private CA for S3; a data plane that does not encrypt as the
    dataset requires is refused, and so is a remote store on an unencrypted dataset without an opt-in.
  - S3 requests run side by side, and readers of the store no longer hold up writers.
  - Garbage collection goes on past leftover objects in the store, objects with a planted name and damaged
    packs, never takes the room of accepted writes, and removes what a crash left. A read that a collection
    overtakes is repeated.
  - Uploads: what was uploaded before an outage counts; ids that are taken in the store are passed over.
  - Local space is freed while the store is down; remote packs are compacted on their own.
  - A first start or a `switch-profile` that is interrupted leaves the dataset with the old or the new name
    rules, never with others than the server says.
  - `verify-copy` also checks object datasets, and reads their files whole, without using the store.
  - **Changed format of encrypted datasets** (no released version wrote any): the hash of a name covers its
    directory, or its inode for an extended attribute, so equal names in two places do not look equal on disk.
  - The space admission also counts the chunk lists that a checkpoint writes, in pieces of 1 MiB; a nearly full
    metadata disk refuses a write instead of failing the dataset later.
  - The store holds each chunk once. Objects that are missing in the store are uploaded again. Datasets that share a
    store take turns in order, and local space is freed without waiting for one.
  - S3: `ca_file` is the only CA trusted for the store, as for OpenBao; credential and certificate errors are named; an
    answer longer than what was asked for is cut off, error answers and listings too.
  - Together with snapshots: uploads and garbage collection count what snapshots keep, and the space admission the
    lists they copy. A key holder or store that is refused closes only the datasets that name it.
  - The directory of a `ca_file`, and of the file it links to, is checked like that of a secret.
  - `verify-copy` and `switch-profile` create nothing for a dataset that was never started.
  - Older servers refuse an object dataset with a chunk list above 1 MiB as damaged.
  - If the disk of a key holder is not mounted, its encrypted datasets stay closed; no new key file is started for a
    dataset that has its keys there. A key file that a newer version changed is refused, not rewritten.
  - `nerofs-backup` leaves out only the datasets it cannot save (encrypted, object mode, S3). It saves the others and then
    fails; before, it saved none.
  - Docs: `CONFIGURATION.md`, `USER_GUIDE.md` §13, `config/nerofs.example.toml`, `THREAT_MODEL.md`.
- 2026-12-22 — Installable package and operations guide:
  - `packaging/`: Debian package and archive for amd64 and arm64 (built against glibc 2.36), sandboxed
    systemd unit, `nerofs` service user, license texts of all linked crates.
  - `nerofs-backup`: offline `create`, `verify`, `drill` and `restore` of whole datasets. It refuses a
    dataset that a server has open, one with settings it does not know, and a target that is not empty.
  - `nerofs-server verify-copy --config <path>`: opens a restored copy and names every file whose data
    is missing or short. The drill uses it, so a backup of an empty data directory fails.
  - `.github/workflows/package.yml`: builds the package and tests install, NFS service, crash,
    backup, restore, upgrade and removal on a clean host; a version tag prepares a draft release.
  - New `docs/OPERATIONS.md`. Corrected `README.md` (NFSv3 exists; files are stored under numbers and
    need the metadata), `docs/USER_GUIDE.md` (no longer checks out an old branch) and `SECURITY.md`
    (no longer says Phase 0). The sample configuration uses `/var/lib/nerofs`.
- 2026-12-22 — Security hardening after an internal review of the whole code (no external audit yet):
  - **Changed, may need action:** an `[[export]]` accepts only clients that connect from a port below 1024
    (`require_reserved_port`, default `true`). Set it to `false` for clients that cannot.
  - **Changed, no downgrade:** journal segment format 3. Every record is bound to a random tag of its
    segment. Older journals are read; an older server refuses the new ones.
  - Added: export option `all_squash`; the uid and gid 4294967295 are always anonymous.
  - Added: `data_dir` names its owner dataset in `.nerofs-dataset` and is locked while in use; a data disk
    that is not mounted now stops the start instead of losing the last writes.
  - Added: umask 077, no memory dumps of the process, open file limit raised and shared among datasets.
  - Fixed: checkpoints run under steady load, so the journal is retired; a failed dataset is logged.
  - Fixed: `..` never leads out of an export; `READDIRPLUS` returns attributes and handles only to callers
    who could look the names up.
  - Fixed: a connection holds at most `max_inflight` replies; a request that runs when its connection
    breaks finishes and its reply is remembered for the retry.
  - Release builds check integer overflow. `docs/THREAT_MODEL.md` §4.0 lists what is and is not built.
- 2026-12-22 — WP-2.4c audit follow-up (`plan/phase-2/WP-2.4c.md` R-2.4c-14..18): a DENY for a SID or a
  group fails closed for callers whose identity is only partly known; `open_handle` checks `DELETE`, a
  handle without access blocks no read, write or delete of others, and `set_delete_pending` needs a `DELETE` handle; an
  unreadable ACL can be replaced by the owner or uid 0 and cleared away by uid 0; the NFS squash maps
  the invalid id `0xffff_ffff` to the anonymous user.
- 2026-12-22 — Step 3.0 / plan 3A.3 (`nerofs-server`, `nerofs-core`): health and metrics endpoint. A
  `[[listener]]` with `protocol = "metrics"` serves `/healthz`, `/readyz` (503 once a dataset is read-only)
  and `/metrics` (OpenMetrics) over HTTP/1 on hyper. Off by default, behind the network gate, trusted zones
  only, loopback unless the new listener key `allow_remote` is set; datasets appear by id only. New direct
  dependencies of the server: `hyper`, `hyper-util`, `http-body-util`, `prometheus-client`.
- 2026-12-23 — Phase 2 WP-2.5d (erase domains, `ADR-0014`; library API, no configuration key yet): a directory of
  an encrypted dataset, or the whole dataset, can be made unreadable for good.
  - An erase is requested with a delay, sealed, loses its keys, and reaches `Destroyed` once the key holder has
    confirmed that the old wrapping key is gone. The receipt names what is not proven.
  - The purge removes the rows of the erased data, live and in every snapshot; garbage collection then frees the
    chunks. Usage is counted again. A restore leaves out what was erased since the snapshot.
  - Any hold on a snapshot refuses an erase. A restore waits for the purge of a running erase.
  - Residual table version 2: snapshots, recycle bins outside the erased directory, and chunks until the next garbage collection.
- 2026-12-23 — SMB bridge (`packaging/smb-bridge`, `docs/SMB_BRIDGE.md`): deleted files can be taken back for 30
  days. Each user finds only their own, in the share `NAME-deleted`; the oldest go earlier when the disk is nearly
  full. New commands `keep-deleted DAYS|off` and `empty-deleted NAME`. On by default, also after an upgrade once
  `install` and `start` are run again. Tags of deleted files are not kept.
- 2026-12-23 — SMB bridge: `status` says when an update of Samba is installed but not in use yet, and the guide names
  the Samba versions with the December security fixes. The tests on Debian 13 now run with the security updates.
- 2026-12-24 — SMB bridge: `install --address ADDRESS` makes the server tell its clients only that address. Without it
  they learn all of them (SMB multichannel), also those that a phone behind a VPN cannot reach. The guide advises one
  saved server on Apple devices, and says what to do when Files hangs.
- 2026-12-23 — SMB bridge: the share `NAME-deleted` is for looking and copying out only, because a photo that was put
  and deleted there was gone for good. A file that an Apple device still had open when it was deleted no longer hides
  there under a name such as `.smbdelete...`.
- 2026-12-22 — NeroNet identity (`nerofs-server`, `nerofs-security`, `nerofs-nfs`, `nerofs-core`): with the new
  `[neronet]` table, the NeroNet node on the host says which person a connecting device stands for, and that
  person's configured uid, gid and groups replace whatever the client claims. Unknown, unassigned and
  forwarding devices are refused, and so is everybody while the node does not answer. Open connections end when
  their device is removed. The zone's listeners accept from the tunnel's interface only (Linux). Off by default.
- 2026-12-23 — Plan 3A.8, item 2 (`nerofs-server`, `nerofs-nfs`): a dataset that does not open no longer stops the
  others. It is an `ERROR` in the log with its name, `not open` in `/readyz` (503) and counted by the new metric
  `nerofs_datasets_not_open`. Its exports refuse a mount; clients that had one mounted get `NFS3ERR_JUKEBOX`, so
  they wait and keep unwritten data until it is repaired and the server restarted. **Changed:** the service now keeps
  running in this case, so watch `/readyz` or the log. With no dataset open the server still does not start, and
  two datasets that share a directory still stop it. `nerofs-backup create` leaves out a dataset it cannot read,
  saves the others and then fails; `status` fails while the newest backup lacks one.
- 2026-12-23 — Step A of 3A.2 (`nerofs-server`, `nerofs-api`, `nerofs-core`): the command `nerofs` shows each dataset's state and free
  space, turns quotas on and off, sets limits for a user, a group or a dataset, and checks or repairs the counters, on a running server. It uses a
  Unix socket that answers only root and the server's own account (ADR-0020). New table `[admin]`: off without it, on in the packaged
  configuration. The service creates `/run/nerofs`. Changes are written to the audit log.
- 2026-12-23 — A dataset with a missing directory is refused before anything is created (`nerofs-server`): no new
  `dataset-id` and no empty directory in place of a disk that is not mounted. `/readyz` names such a dataset by the id
  in its data directory, and `nerofs-server check` finds the case too.
- 2026-12-23 — Plan 3A.4, first part (`nerofs-metadata`, `nerofs-vfs`): places in the disk format for later features
  (`docs/METADATA_ENGINE_DESIGN.md` §3.7). Nothing new is written. A journal record with an unknown header flag is
  now refused as a newer format and no longer as damage; tests check that the journal of a newer server stays as it is.
- 2026-12-23 — Snapshots by schedule (`nerofs-vfs`, library only): `Vfs::run_snapshot_schedule` takes one snapshot an hour (or
  day, week, month) if the dataset changed, and keeps the last one of each of the last N hours, days, weeks and
  months. Clock errors do not use up the history, and
  it never removes a snapshot that a person, a backup or a restore took. The server setting follows with object mode.
- 2026-12-23 — Snapshots by schedule (`nerofs-vfs`, library only), safer removal: at most two are taken and two removed in an
  hour, by a clock that nobody sets, and none is removed in the first hour after an open, while a snapshot is dated in the
  future, or before the new one exists. An unchanged dataset no longer gets a new snapshot at each restart. Removal can be
  paused (`Expiry::Paused`), `Vfs::expired_snapshots` tells what would go, and the report names the cause when nothing was done.
- 2026-12-23 — Files that the metadata does not know (`nerofs-vfs`, `nerofs-server`): the start now also looks for them among
  the ids that were reserved before the last checkpoint, and refuses the dataset instead of opening it without them.
  When they are found only later, so that nothing new can be created, `/readyz` answers 503 with `cannot create new
  files` and the new metric `nerofs_dataset_refuses_new_files` is 1.
- 2026-12-23 — `nerofs-advisor run` deletes only its own files. It used to empty the whole `--scratch` directory at the end,
  with whatever somebody else had put there meanwhile, and it accepted a directory inside a running data directory. Now
  it works in a new directory of its own (random name, mode 0700), removes the files it made and nothing else, and refuses a
  `--scratch` directory in a dataset at any depth. **Changed:** two stores can no longer share one `--scratch` directory.
- 2026-12-23 — `nerofs-backup` checks a backup before it unpacks it (`docs/OPERATIONS.md`, sections 6 and 7).
  - Only what a dataset consists of is taken, and an archive that changes between the check and the copy is refused.
  - A manifest or a dataset name that is not valid is a clear error.
  - `drill` fails when the backup lacks a dataset of its configuration; it said that all was well when the manifest did not list one.
  - New option `--manifest-sha256` for `verify`, `drill` and `restore`: the checksum that `create` now prints. The checksums in a
    backup show damage, not who made it.
  - **Changed:** `create` leaves out a dataset with such a foreign file in its directories, names the file and fails.
  - `restore` creates directories as the service user, and both `restore` and `drill` check the free space for the files as they will
    be on the disk. Archives that need too much memory or nest too deep are refused.
  - New tests: `packaging/test/backup_test.py`.
- 2026-12-23 — A disk that hangs stops only its own dataset (`nerofs-nfs`, `nerofs-server`): each dataset has its own limit of calls that
  run at once and its own I/O threads, and calls that wait for a disk no longer take the places of calls to other
  datasets. When too many calls to one dataset hang, further ones get `NFS3ERR_JUKEBOX` without being started, so clients wait and try
  again. A call that has started is still never given up. A server with many datasets has more threads (4 for each).
- 2026-12-23 — `nerofs-server verify-copy`: a directory with two entries, or inside itself, is reported as damage and the check
  ends; it also needs less memory on large trees.
- 2026-12-23 — Stricter configuration (`nerofs-core`). **Changed:** `check` and `serve` now refuse two listeners of which one uses the wildcard address
  of the same port and family, `max_connections` above 65536, `root_uid` or `root_gid` 4294967295, and trusted zones that together
  contain half of all addresses or more. `check` prints a note for an export below `/` of a dataset that does not exist yet.
- 2026-12-23 — Documents: `COMMIT` without a permission check is recorded as a choice; moving a directory out of an export
  does not take it away from clients that have it open (`docs/CONFIGURATION.md`, B-P3-03); corrected statements on NFSv2, `AUTH_SYS`, handles
  and the crate diagram.
- 2026-12-23 — Set-group-ID directories (`nerofs-vfs`, `nerofs-nfs`): new files, directories, symlinks and special files
  take the group of a set-group-ID directory, and new directories the bit too, as on Linux. Someone outside that group
  cannot create a set-group-ID program there. An owner or group in the attributes of an NFS CREATE, MKDIR or SYMLINK
  counts for root only, as with the Linux server; before, naming a wrong one also lost the other attributes.
- 2026-12-23 — Durability and erase (`nerofs-vfs`): a SETATTR that sets nothing no longer syncs the dataset. An empty write that
  asks for `remote-durable` now uploads what came before it, or fails. If an erase cannot be sealed after it was
  logged, the dataset stops answering until the next start, which finishes the seal.
- 2026-12-23 — State manager (`nerofs-vfs`): locks and lease breaks are searched for expired ones only when one is due, not on
  every operation. A second exclusive SMB lock over a lock of the same open is refused, as on Windows.
- 2026-12-23 — What a start logs itself (the first records of a new dataset, the removal of files that were unlinked while open) is
  checked against the metadata before it goes into the journal, as every operation already was. A record that could not be applied would
  have kept the dataset closed. An unlinked file whose rows are damaged stays in place, with an error in the log, and the dataset opens.
- 2026-12-23 — **Fixed**, please update if the data is on ext4 (`nerofs-vfs`, `nerofs-storage`, `7f405d0`): after a
  write error on the data disk and a restart, a part of a file written at that moment could show old contents of the
  disk. Native mode only, all earlier builds; XFS did not show it, other file systems were not tested. A write into a
  new block is now logged as whole blocks, so the restart can bring all of it back. Stop the service cleanly before
  the update. An older build may refuse the journal of a new one. See
  `docs/OPERATIONS.md` section 8 for what to check and what remains.
- 2026-12-23 — WP-2.5b (`nerofs-vfs`, `nerofs-storage`, `nerofs-journal`, `nerofs-metadata`): scrub and repair, as a library that the
  server does not start yet. Passes over packs, remote objects, manifests, the journal and the metadata find damage;
  repair replaces it from a good second copy and never deletes the last one. The metadata file is checked at
  every open and block by block while it runs. Tests damage every tier (`plan/phase-2/reports/e2-corruption.md`).
- 2026-12-23 — Alerts, step 1 (`nerofs-server`, `plan/phase-3/ALERTS.md`, ADR-0021): the server keeps a list of what needs its
  owner now: a dataset that is closed, read-only, of a newer format or cannot take new files, and a disk that is low,
  full or does not answer. It is in the log and in the new metric `nerofs_alert_open`. Nothing is sent anywhere yet.
- 2026-12-23 — Damage to the last confirmed changes is no longer taken for a normal crash (`nerofs-journal`, ADR-0005, amendment). The
  journal directory has a new small file, `durable-mark`, that says how far the journal was safely on the disk. If the journal ends
  before that, the dataset stays closed and says why, where it opened with a warning before; `docs/OPERATIONS.md` section 5.6 has
  the choices. The file costs no sync while the server is busy, and one when writing stops. Older versions ignore it.
  - A start that refuses a journal no longer removes a half-made last segment first, and a purge removes only the files of the journal.
  - The journal directory is locked like the data directory, so two servers cannot open the same one.
- 2026-12-23 — `nerofs-backup drill` and `create --drill` say at once, before they unpack anything, that the user of the server cannot open
  the `--workdir`, for example below `/root`.
- 2026-12-23 — Disks that give errors (`nerofs-vfs`, `nerofs-server`): when reads of file data keep failing, the alert `disk-errors`
  opens and `/readyz` answers 503 with `a disk gives errors`; `nerofs_dataset_read_errors_total` counts them. A metadata
  engine that stopped at a read error makes the dataset read-only at once, and no longer only at the next write.
- 2026-12-23 — Alerts in `nerofs status` (`nerofs-server`, `nerofs-api`): each dataset shows what needs its owner, since when and
  what to do. The exit status is 4 also when an urgent alert is open.
- 2026-12-23 — **Fixed** (`nerofs-metadata`, `nerofs-vfs`): on a nearly full metadata disk, cleaning up deleted snapshots while
  something reads, or opening the dataset, could use up the last free bytes, and the dataset then became read-only. The
  cleanup now waits for the readers, and the metadata file is compacted only when the disk has the room for it.
- 2026-12-23 — Alerts about backups (`nerofs-server`, `nerofs-backup`): `nerofs status` says when a dataset has no recent backup
  that passed its drill, when the newest backup had to leave it out, and when nobody checks the backups at all. The units of the
  package tell the server by themselves (`nerofs-backup status --note`).
- 2026-12-23 — Web console (`nerofs-console`, ADR-0022): a page for the browser that shows what needs the owner, who uses how much, what is
  shared with whom, and night by night whether a proven backup was made. Several people with roles, invited with a code; password and
  one-time code. It changes nothing in the storage, is off by default and accepts private networks only.
- 2026-12-23 — `[admin] view_socket` (`nerofs-server`): a second local socket that only shows. `GET /v1/overview` gives the status,
  the room on the three disks, the state of the backups and the shares.
- 2026-12-23 — Web console on a public name (`nerofs-console`, `[public]` in `console.toml`): a second door for a Cloudflare tunnel, off
  unless asked for. From outside nobody can invite, change roles or remove somebody.
- 2026-12-23 — Alerts through NeroNet (`nerofs-server`, `nerofs-api`): `sudo nerofs alerts neronet on` sends the list of what needs the
  owner to the NeroNet node on the same machine, at each change and once a minute. Off until somebody turns it on. Names do not
  leave the server; the command shows which made-up id stands for which dataset.
- 2026-12-23 — The server checks its stored data by itself (`nerofs-server`, `nerofs-vfs`, `plan/phase-3/WP-3-SCRUB.md`, step 1): everything once
  in 30 days at 32 MiB per second at most, set in `[dataset.scrub]`. `nerofs scrub status, start, stop` and new metrics show the result. In native mode
  the contents of files are not checked, because they have no checksum. Damage to file data is reported and not repaired yet;
  damage in the metadata makes the dataset read-only at once.
  - **Fixed**: thousands of findings on a small, nearly full metadata disk could use its last room, and the dataset then became read-only.
- 2026-12-23 — Snapshots by schedule in the server (`nerofs-server`, `nerofs-core`): `[dataset.snapshots]` for datasets in object mode. Off without
  the table. Only snapshots of the schedule are ever removed, slowly, and none while `gc_interval_secs = 0`. No command lists or opens them yet.
- 2026-12-24 — Alert `snapshots-stopped` (`nerofs-server`, `nerofs-console`): says so when snapshots by schedule have not worked for a day,
  or when a dataset has no place for another one. `nerofs status` names the cause and what to do. The disk alerts say when snapshots hold
  what is deleted.
- 2026-12-24 — `nerofs snapshot list, create, delete` (`nerofs-server`, `nerofs-api`, `nerofs-console`), for datasets in object mode: what
  there is, who took it and what the schedule does next; deleting asks for the name, and the server compares it with the id. It works when
  the metadata disk is so full that not even files can be deleted, and the disk alerts name it.
- 2026-12-24 — Fix (`nerofs-vfs`): on a disk that something else had filled to the last bytes, taking or deleting a snapshot, or cleaning up after
  one, could make the dataset read-only until a restart; so could any large checkpoint, such as before a collection of unused data. Now it is refused, or
  waits, and the journal keeps the changes for a while until there is room.
- 2026-12-24 — `nerofs-backup` saves datasets in object mode with their snapshots, also those with an S3 store, from `data_dir` alone (encrypted ones: next
  entry). `verify-copy` and the drill also read what only a snapshot has, each old version once.
- 2026-12-24 — Backups of encrypted datasets with a `local-file` key holder (`nerofs-backup`, `nerofs-server`, `nerofs-security`). A backup
  holds no keys. The server keeps the newest ones, sealed under the root key, in `copy_dir` on another disk, and destroys no old wrapping
  key before the new copy has been read back. `nerofs-server key-copy prepare, check, give-up, save, restore`; `nerofs status` shows the copy
  and whether the root key kept elsewhere was tried, and the alert `key-copy-failed` says when there is none. A drill uses a key holder of its own
  and passes only after that try. New file format `NFKC`.
- 2026-12-24 — One file or folder back from a snapshot (`nerofs-vfs`, `nerofs-server`, `nerofs-api`), in object mode: `nerofs snapshot versions` shows
  which versions there are, `files` what a folder held, and `recover` brings one back beside what is there today, which is never replaced. The dataset
  stays in use. The copy has the rights of the original if those are still the same, there and in the folders above; if they were changed, or the original was moved, deleted or replaced, or the copy goes to another folder, only its owner can open the copy (`plan/phase-3/WP-3-RECOVER.md`).
- 2026-12-24 — Fix (`nerofs-vfs`): a power cut right after the repair of a damaged journal had begun could leave a dataset that refused to open.
- 2026-12-24 — Spaces for single persons (`nerofs-server`, `nerofs-nfs`, `nerofs-core`, `nerofs-api`; ADR-0023), Experimental: `nerofs space list, create, limit,
  close, open` makes a folder with a user id, a limit and an NFS export of its own while the server runs. `[spaces]` sets the ceilings, and its optional socket can do only that. An
  export with `all_squash` shows the limit of its user as the size of the disk.
- 2026-12-24 — Spaces in the SMB bridge (`packaging/smb-bridge`), Experimental: each space is a share of its own, with an account that opens nothing else, made
  without a restart. `nerofs-smb-bridge space-password` and `replace-space-passwords` give passwords; a program in the group `nerofs-spaces` gets the first one of a new, empty space
  and no other. New keys `shown_uid` and `shown_gid` in `[spaces]`: whom the clients of a space are told as its owner.
- 2026-12-24 — `nerofs-spaces` (`packaging/spaces`), Experimental: brings the orders for spaces from NeroNet, does them and tells the result. It asks; nobody connects to the file
  server. It touches only spaces that it made. Tried with a real NeroNet in a virtual machine.
- 2026-12-24 — `nerofs alerts neronet` right after a start of the server waits for the setting to be read, 3 seconds at most, instead of
  reporting a problem (exit status 4) that was none.
- 2026-12-24 — **Fixed** (SMB bridge): after a crash or restart NeroFS could stay down until the machine was restarted. The clean-up
  of deleted files, every five minutes, made systemd itself look at the mount of NeroFS and wait for the server that it had to start.
  And when NeroFS died while clients saved more than fits in memory, what they had saved used up the kernel's limit for unwritten
  data, so that the new NeroFS could hardly write. The mount now has a limit of its own, and the mounts of all spaces have one together. Run `nerofs-smb-bridge install` and `start` again.
- 2026-12-24 — Web console with a shared sign-in (`nerofs-console`, `[login]` in `console.toml`): people can come in through NeroID, or another
  server for OpenID Connect with the same rules. Off unless asked for and accepted by an owner. Without a group there nobody comes in, nobody
  becomes an owner from there, and an owner's password here always works.
- 2026-12-24 — Fix (`nerofs-metadata`): a server that was stopped hard twice, the second time in the short moment in which it repaired the
  metadata file after the first, could refuse a sound dataset as damaged. Nothing was lost, but no restart helped. Now it opens.
- 2026-12-25 — One bound for NFS replies that wait to be written (`nerofs-nfs`): when 256 MiB wait in all, or 64 MiB for one client address, further reads
  wait until some are written. Each connection can always have one, so nobody stops for what others do not read. Before, only each connection had a bound, so clients that ask for a lot and do not read could fill the memory of the server.
- 2026-12-25 — **Fixed** (SMB bridge): a power cut during or shortly after `nerofs-smb-bridge install` could damage the files that it writes. Now each
  one is written whole or stays as it was, `install` replaces damaged ones, and `start` refuses them. The bridge also waits for a NeroFS that
  needs minutes until it answers, instead of staying down until somebody starts it.
- 2026-12-25 — Fix (`nerofs-console`): with `[login]` set, a missing or unreadable file with the secret of the shared sign-in stopped the whole
  page, also for an owner with a password here. Now it starts and says what is wrong; who had to come in through the shared sign-in still has to.
- 2026-12-25 — Web console (`nerofs-console`): deciding about people needs the password and a new code each time; everybody can change their
  password under their name; passwords that people try first are refused; an owner gives a new access to somebody who lost phone or password; a
  space is chosen by its name; whoever sees only their own space is told how to open their files (`files` in `console.toml`). Texts are in plain words and the same as in NeroNet and NeroID.
- 2026-12-25 — **Fixed** (metadata engine): when the newest finished commit of the metadata file is damaged, the engine goes back to the one before,
  replays the journal and says so. If the process was killed or the power went during that step back, the next start could say nothing about it. The
  engine now leaves a synced note, `metadata.redb.rolled-back`, beside the file before anything is changed, and removes it when the file itself holds the mark.
- 2026-12-25 — Alerts of NeroFS reach NeroNet also from a machine without a NeroNet node, Experimental: `nerofs-spaces alerts on`, or `connect --alerts-only`
  where nobody orders spaces. Needs a NeroNet that takes them.
- 2026-12-25 — Web console (`nerofs-console`, `versions` in `console.toml`): whoever sees only their own space can look at their files as they were at an earlier
  moment, search by name, also among what they deleted, and bring a file or a folder back. Off by default, for datasets in object mode, at home or through NeroNet only.
  The page of a person says where the SMB bridge keeps what they deleted (`deleted_days`), and the first page says when NeroFS last started.
  Explanations stand behind a small "i" instead of in the pages. `nerofs-console.service` never gives up starting: after a power cut its address can come back late.
- 2026-12-25 — Power cuts around the storage engine (`packaging`, new trial `packaging/test/blackout.py`): the machine loses whatever was not
  synced while NeroFS is installed, upgraded, configured, started, backed up and restored. **Fixed:** the service gave up for good after five
  failed starts, for example when the network came back later than the server; it now goes on trying, with pauses up to a minute. `nerofs-backup`
  left its unfinished copy, as large as the data, on the disk for ever; the next run now removes it. The installation from the archive could
  leave empty files; the guide now ends it with `sync`.
- 2026-12-25 — **Fixed** (SMB bridge): a file that was taken back from the deleted ones in the moment in which its time was over could lose its tags. And
  when the firewall rules are lost while the bridge runs and cannot be loaded again, the bridge stops.
- 2026-12-25 — Old versions for each person (`nerofs-server`, `nerofs-vfs`, `nerofs-api`, `nerofs-core`), Experimental and off by default: with `[admin] versions_socket` the
  web console can let people see and bring back their own files as they were, for spaces and other shares with one person behind them. They get only what was
  theirs and open to them then, and still is (`plan/phase-3/WP-3-MY-VERSIONS.md`). One search covers the snapshots and, for a space, the deleted files of the
  SMB bridge, which are moved back without needing room.
- 2026-12-25 — Web console (`nerofs-console`): a new access closes the old one at once. Before, a lost phone that knew the password could sign in again
  until the code was used. Now password, app and the way through NeroID end when an owner makes the code, and stay closed if it is cancelled or never used.
- 2026-12-26 — Web console (`nerofs-console`): titles, labels and buttons are names and verbs instead of sentences, in Italian and English, and use the words of NeroNet and NeroID. The theme is chosen as light, dark or like the device.
- 2026-12-26 — Web console (`nerofs-console`), page "Log", off without `audit` in `console.toml`: owners see who deleted, made, changed or renamed what, first of all what was
  deleted in the last 7 days, and search by name, person and time. At home or through NeroNet only, after the password and a new code, for a quarter of an hour. The server records who looked.
- 2026-12-26 — Web console (`nerofs-console`), page "Permissions", beside "Log" and behind the same door: for a folder or file, who can read and change it through which share, and which folder on the way is
  closed to the others. The server answers with the check that a client meets (`GET /v1/datasets/{name}/permissions`), and says so where the groups of a user decide that only the client knows.
- 2026-12-26 — **Security** (`nerofs-console`): an owner who is made viewer or person, and is connected with a shared sign-in that everybody must use, is signed out of the sessions with a password: nobody asks
  NeroID about those, so a block there did not end them for up to a day. When NeroID ends a session at the renewal, the new token that came with that answer is given back too,
  as are those of somebody who becomes an owner.
- 2026-12-26 — Web console: turning NeroID off, and disconnecting one's own account, now also give the renewal tokens of the sessions that end back to it; the page of the connection says
  that a block there leaves the password for the files. A space shows the name of whoever has it, to owners, and says when it is chosen for somebody else already. A second
  `nerofs-console` on the same `state_dir` does not start: it would have written old accounts back.
- 2026-12-26 — The view for the web console (`[admin] view_socket`, `GET /v1/overview`) now also tells what each file space is called, its number and whether it is open, so the page can
  show a name instead of a number. The socket shows more than before: such a name is often that of a person. Sizes and limits of spaces stay out of that list.
- 2026-12-26 — **Fixed** (`nerofs-spaces`): an order that took long could use up the only first password of another person, who had stopped waiting.
  A password now goes before all other orders, is made only while somebody waits, and is told for as long. A limit that is not whole GiB is told to
  NeroNet too. `nerofs alerts neronet` names `nerofs-spaces`, not a NeroNet node, where that program brings the alerts.
- 2026-12-25 — **Security** (NFS): large requests, above all writes, have one memory bound for all connections (256 MiB, and 64 MiB for one client
  address), as the replies have. Over it the server reads more slowly and refuses nothing; each connection can always have one large request running.
- 2026-12-25 — **Security** (NFS): a repeated request gets the remembered answer only if its groups are the same too, not only user, main group and content.
- 2026-12-25 — The disks say when they expect to fail (`packaging/nerofs-disks.py`, `nerofs-server`), off until its timer is turned on: a small program asks the disks under the
  datasets four times a day and the server raises the alert `disk-worn`. A disk that does not answer, for example in a virtual machine, is "unknown" and never good. Not tried with a real disk yet.
- 2026-12-26 — A record of who changes what (`nerofs-server`, new table `[audit]`, off without it; `plan/phase-3/WP-3-AUDIT.md`): files and folders that are made,
  written, renamed, changed or deleted over NFS, by which user and from which address, and the administrative changes of the dataset. Reads too with
  `opened = true`. `nerofs audit list` searches it by kind, name, user and time; `nerofs audit verify` says whether it is whole. It survives power cuts: at
  most the last second is missing, and with `strict = true` a change is reported as done only when its record is on disk. Nobody hides a deletion by making noise:
  users and addresses have shares of the room. In an encrypted dataset names are sealed and go with a secure erase. Five new alerts (`audit-...`). `docs/OPERATIONS.md`, section 5.17.
- 2026-12-26 — Fix (`nerofs`): a line break in the name of a file could begin a line of its own in `snapshot files` and `snapshot versions`. It is now shown as `\u{a}`.
- 2026-12-26 — Fix (`nerofs-server`): bringing a file back from a snapshot of an encrypted dataset wrote its path into the system log, where a secure erase does not reach it. The path is now left out there.
- 2026-12-27 — Fix (`nerofs-console`): accepting other keys of the shared sign-in now ends the sessions that came in from there before; password sessions stay. A `login.json` that cannot be read no
  longer keeps the console from starting: the shared sign-in is off, owners come in with their password and read why. The log says "turned on" or "turned off" only after it was done.
- 2026-12-27 — Web console (`nerofs-console`): every text uses the standard terms of enterprise products, in Italian and English, the same as in the other Nero consoles: "People" is now "Users", "Shares" "Shared folders",
  "Log" "Audit log", "Story" "History", "Find a file again" "Restore files", "New access" "Reset sign-in". No function moved. The bar of a phone stays on one line.
- 2026-12-27 — Fix (`nerofs-console`): a second press on a button no longer sends a code twice, which answered "wrong code" to a right one. A form that comes after the session has ended says that nothing was done. A page
  that loads again by itself keeps what was open, the place and the focus. The table of roles is read aloud on a phone too, and the squares of the backups and the bars of the calendar stand out more.
- 2026-12-27 — Fix (`nerofs-console`): a cookie of another program under the same domain that is not ASCII no longer makes a person look signed out.
- 2026-12-27 — Web console (`nerofs-console`): every answer carries `X-Nero-Console: 1`, by which NeroNet knows a console and never opens it through a shared link.
- 2026-12-27 — Web console (`nerofs-console`): the shown names of the products stand in one place, `src/names.rs`, and a test keeps it so. Nothing on a page changes.
- 2026-12-27 — Web console (`nerofs-console`): an alert about a known state, such as "no backup", can be put aside for 30 days (a late backup for 7); it comes back earlier if it gets worse. An invitation is one link, with copy
  and QR code. A page with changes that are not saved names them and asks before it is left. Each share leads to its story and its permissions, and both offer the shares to begin with. Permissions
  say "Read and write" first and the numbers under "Details". Earlier versions say from when to when the file was like that. When something was asked too often, the page says when to try again.
- 2026-12-27 — Web console (`nerofs-console`): the story of a folder. A calendar of six weeks shows how much was deleted, changed, moved and added on each day; a day shows what is different today, and a
  person brings back their own files from there. Owners see it for every folder after password and code. It needs a server that counts; with an older one the days stay as they were.
- 2026-12-27 — Web console (`nerofs-console`): after signing in the page that was asked for opens, also through the shared sign-in and with an invitation; only pages of the console count. The
  language can be chosen, on one's own page and on the sign-in page. A theme is saved when it is pressed. The sign-in page says when a session is over. Words as in NeroNet and NeroID: an open
  invitation is withdrawn, an account is blocked, "My access", "Page not found".
- 2026-12-26 — **Fixed** (keys): a disk for the key copies that hangs no longer holds up NeroFS. A process of its own writes the copies, so a
  restart waits 5 seconds at most and not 8 minutes, and `KillMode=process` in the unit leaves that process behind. If you followed section 6.2 of
  `docs/OPERATIONS.md` before, change `ReadWritePaths=` in your drop-in to the place where the disk is **mounted** (`-/mnt/keys`, not
  `-/mnt/keys/nerofs`): with the old line systemd itself waits for a disk that hangs, and NeroFS does not start.
- 2026-12-26 — The backup (`nerofs-backup`) also holds the record of the orders from NeroNet, so after a restore NeroNet still manages the spaces that it made.
  It comes back only where there is none. `docs/OPERATIONS.md`, section 6.3.
- 2026-12-26 — `nerofs-backup create` reads each dataset with the rights of the user it belongs to, no longer as root. A file in there that this user cannot read, for example one that root
  copied in by hand, now stops the backup of that dataset with its name, before the service is stopped.
- 2026-12-26 — Five new alerts: `damage-found` and `repair-stopped` (urgent), `check-late` and `store-unreachable` (warnings), `damage-repaired` (a notice). They tell of damage that the check
  of the stored data finds, of a check that is overdue, and of an S3 store that does not answer or refuses for an hour. A disk that answers no read of that check now raises `disk-errors`. `docs/CONFIGURATION.md`.
- 2026-12-26 — `nerofs snapshot keep` keeps a snapshot of the schedule until you delete it yourself, `snapshot release` gives it back (`POST /v1/datasets/{name}/snapshots/{id}/keep`).
  The journal has a new record for it, `0x0155`; the rows on disk have no new form. `docs/OPERATIONS.md`, section 5.7.
  **The way back:** a power cut in the middle of one of these commands can leave the record in the journal. An older server then does not open the dataset ("unknown VFS record kind") and changes nothing.
  Start this version once and stop it in order. After a command that ended, or an orderly stop, nothing is in the way.
- 2026-12-26 — Fix (record of who changed what): a power cut just after a start could be written down as an orderly end. Reads and refusals take at most half of the room that events have in
  memory, so they cannot crowd out a change; until now a flood of them could, without `strict`, and the change was then only counted.
- 2026-12-27 — A key copy that may be newer than the one in use and does not open is no longer passed over in silence: `key-copy restore` and `nerofs-backup restore` name the file, and `key-copy check` fails
  and notes nothing, because an older root key would open an older copy too.
- 2026-12-27 — **Many files deleted or rewritten at once** (off until a dataset has `[dataset.many_changes]`): when one user changes 200 files older than an hour in ten minutes, or 1000 in a day, the urgent
  alert `many-changes` opens and the newest snapshot from before is kept, and a second one if many files went fast after a few went slowly. Nobody is blocked. `nerofs changes ok DATASET [--keep]` (`POST /v1/datasets/{name}/changes-ok`) says that it was meant. A dataset in native mode
  only gets the alert. New metric `nerofs_dataset_old_files_changed_total`. An older `nerofs-backup` refuses a configuration with this table, so upgrade the whole package. `docs/OPERATIONS.md`, section 5.19.
- 2026-12-26 — NFS on a small machine: the two memory bounds, for large requests and for replies that wait, are an eighth of the memory each where the server may use less than 2 GiB
  (at least 16 MiB). A limit of the control group, such as `MemoryMax=` of systemd, counts. With 2 GiB or more nothing changes: 256 MiB each.
- 2026-12-27 — The story of a folder (`nerofs-server`, `nerofs-vfs`, `nerofs-api`; `plan/phase-3/WP-3-STORY.md`), Experimental: how many files below it are new, changed, moved
  and gone from one snapshot to the next, and which ones between a snapshot and today. For a person through `versions_socket`, with their rights then and today;
  for owners through the `[audit]` socket, where each question is recorded. A renamed file is one move, a file saved by replacing it is one change, and a whole folder that is gone is one line. The page is the one of the web console above.
- 2026-12-26 — **Fixed** (`nerofs-spaces`): after an older copy of the server came back, a new space could get a number that NeroNet knows as another space. NeroNet then showed it as not
  made while it stayed open here. It is now closed again and the reason is told. A certificate that this machine does not trust is said in plain words. The guide has the steps for spaces after
  a restore of NeroFS or of NeroNet, and the port of the bridge for spaces.
- 2026-12-26 — **Fixed** (`nerofs-spaces`, `nerofs-server`): an order for a new space takes only a space that it made itself, also when it is tried again. An order that finds the server busy
  stays and comes again. A change to a space does not wait for a person who brings back old files, and closing a space ends the recovery that runs in it.
- 2026-12-27 — **Security** (NFS): NFS over TLS 1.3 (RFC 9289), off until a listener has a `[listener.tls]` table with a certificate. By default such a listener then answers no NFS
  call in clear text; with `client_ca_file` only computers with a certificate of that CA get at files. A renewed certificate needs no restart. Users are still what the client claims.
  Tried in the lab with the client of Linux. `docs/OPERATIONS.md`, section 5.18.
- 2026-12-27 — **Changed** (NFS): with NFS over TLS the log names the certificate of each computer that comes in (`tls_client`, SHA-256), shortens the reason of a refusal, and
  warns at each start if another listener gives the same files in clear text.
- 2026-12-27 — **Fixed** (`nerofs-server`): people can bring back their old versions right after a restart. Until now nobody could for an hour, also after a power cut or
  the nightly backup. Each share now has 60 an hour and not 6. A copy for a person never takes the last hundredth of the room for files (4 GiB at most).
- 2026-12-27 — **Changed** (`nerofs-spaces`): a space that is ordered as 20 GB gets 20,000,000,000 bytes, as on the box of a disk and as the web console shows it. Before, it got 20 GiB. Spaces that exist
  keep their limit.
- 2026-12-28 — **New** (`nerofs-server`): a dataset in object mode can be backed up without a stop. `nerofs backup-image make DATASET` keeps it as it is at that moment, in directories that a backup reads
  while everybody goes on working, and `nerofs backup-image release DATASET ID` removes them. Nothing happens unless you ask for it. File data takes no room twice, but what is deleted meanwhile gives its room back
  only when the image is gone: when it is released, when the next one is made, at the next start, after a day, or at once when a disk gets short. There is no image if a part of the
  file data is missing or only in the S3 store; the error says so. If the check of the stored data has found damage, there is one, and the answer says how much is damaged: keep the older backups then. An encrypted dataset needs
  a place for its key copies (`docs/OPERATIONS.md`, section 6.2). `nerofs-server check` says when an image is there, and `nerofs-server verify-packs --dir DIR` tells the backup tool which pack files are damaged.
  **The way back:** an older version serves the dataset as before but never removes an image. Release it before you go back. If you forgot, stop the server and remove `backup-image` in `metadata_dir` and
  `.backup-image` in `data_dir`; nothing else may be removed there.
- 2026-12-28 — **New** (`nerofs-backup create --live`, Experimental): backups of datasets in object mode without a stop, that copy only what is new and go on after an interruption. Each is complete, and
  any other can be deleted. For the nightly one set `NEROFS_BACKUP_LIVE=--live` in `backup.env`. Datasets in native mode still need the backup with a stop. An older tool refuses such a backup
  (format 2). `docs/OPERATIONS.md`, section 6.4.
- 2026-12-28 — **Fixed** (NFS over TLS): a renewed certificate is told from the one in use by what is in the files, no longer by their times. Two writes within a few milliseconds
  can carry the same time; a look at the files between them would have kept the old certificate until the next renewal or restart.
- 2027-01-01 — **New** (`nerofs-backup setup`): the way to the first backup in one command. It names the disks that fit, checks the place, asks, makes the first backup with its drill, and turns
  the nightly one on only if that one passed; with `--once` it leaves that as it is. `docs/OPERATIONS.md`, section 6.1.
- 2027-01-01 — **New** (web console): the Backups page lists every backup with its state and size, the room on the backup disk, and when the next one comes, and shows the steps to the first one while there is none.
  `nerofs-backup` writes this into its note, and `GET /v1/overview` gives it as `backups` and each dataset's `places.native`.
- 2027-01-01 — **Changed** (web console): shorter and calmer texts on every page in both languages. What an action takes away stays in sight: turning off sign-in with NeroID says that
  users without a NeroFS password can no longer sign in. A late backup on the overview names the disk only if it is missing or full.
- 2027-01-01 — **Measured** (SMB bridge): `save-speed.sh` shows how fast a phone can save, with NeroFS on the disk and in memory. Nothing is confirmed from memory: ADR-0024.
- 2027-01-01 — **Fixed** (`nerofs-backup`): very rarely a request to stop was lost, and the backup went on to its end. The signal now comes once more.
- 2027-01-01 — **New** (web console): an owner can decide, for their own account only, that NeroID is enough to sign in, without the code of the app. Off by default. What gives access or shows file names still asks for
  password and code, and the overview shows the last sign-in of this kind. `nerofs-console ask-code` turns it off for everybody. ADR-0022, `docs/OPERATIONS.md` section 5.13.
- 2027-01-01 — **Changed** (web console): "Shared folders" and "Audit log" show more on one screen. Each folder is one block with its networks on single lines. The log has the day in a column of its own, and one line for each event with time, event, folder and address. No function is gone.
