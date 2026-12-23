# NeroFS — Testing Strategy

> Status: **Proposed** (Phase 0). Tool names below are candidates; versions are pinned in Phase 1.
> Principle: data integrity is tested before features and before performance.

## 1. Test pyramid and where each layer lives

```mermaid
flowchart TB
  U[Unit + property tests<br/>crates/*/src, proptest] --> I[Integration tests<br/>tests/integration, real stores in tempdirs]
  I --> S[Deterministic simulation<br/>tests/sim, turmoil + fault injection]
  S --> C[Protocol conformance<br/>pjdfstest, pynfs, smbtorture, WPTS]
  C --> X[Cross-platform interop<br/>Linux / Windows / macOS / iOS / Android clients]
  X --> P[Parity vs DittoFS<br/>tests/parity record/replay]
  P --> E[Endurance, chaos, upgrade/rollback<br/>Proxmox lab VMs]
```

| Layer | What it proves | Tools (candidates) | Runs |
|---|---|---|---|
| Unit | Each function's contract, error paths | `cargo test`, `proptest` | every commit |
| Property-based | Invariants: rename atomicity, link counts, quota accounting, journal replay idempotence | `proptest`, model-based tests against an in-memory reference VFS | every commit |
| Concurrency | No data races or lost updates in locking, leases, cache | `loom` for lock primitives, stress tests with many tasks | every commit (loom: nightly) |
| Deterministic simulation | Crash at any point, network partition, slow disk, reordered messages | `turmoil`, custom fault-injecting storage driver | nightly |
| Fuzzing | Protocol parsers and on-disk decoders never panic or misbehave on hostile input | `cargo-fuzz` (libFuzzer), structure-aware fuzzers per protocol | every push (60 s per target), nightly (12 min per target); OSS-Fuzz later |
| POSIX semantics | Filesystem behavior through a real client mount | pjdfstest (as DittoFS uses), xfstests subset, fsx | nightly |
| NFS conformance | NFSv3/v4.x protocol correctness | pynfs (v4.0/v4.1), Connectathon tests, Linux/macOS/BSD clients | nightly |
| SMB conformance | SMB2/3 protocol correctness | Samba `smbtorture` (run as an external GPL tool, not linked), Microsoft WindowsProtocolTestSuites (MIT license, to verify) | nightly |
| Crash recovery | Every acknowledged write survives power loss per its durability class | kill -9 loops; dm-flakey power cuts on three devices (`tools/crash/power-cut.sh`, Implemented, lab only); dm-log-writes and ALICE-style recorded I/O replay (Planned) | nightly kill loops (`.github/workflows/nightly.yml`), lab VM (power cuts) |
| Corruption | Bit rot and torn writes are detected, never served | fault-injecting block driver flipping bits / truncating chunks | nightly |
| Permission isolation | Cross-share, cross-tenant and cross-protocol access is denied by default | generated matrix: principal × device × network × protocol × operation | every commit (subset), nightly (full) |
| Upgrade / rollback | On-disk format migrations forward and documented-safe rollback | version-matrix job using previous release binaries | per release |
| Backup / restore | A restore reproduces data and metadata exactly | checksum-tree comparison after restore | nightly |
| Parity | NeroFS matches DittoFS observable behavior where parity is promised | `tests/parity` record/replay (see §3) | nightly |

## 2. Durability tests are the first gate

Every reply that acknowledges data (NFS `WRITE` with `FILE_SYNC`, `COMMIT`; SMB `FLUSH`, `CLOSE`
with durability; S3 `PUT` 200) has a documented durability class (`STORAGE_ENGINE_DESIGN.md`).
The crash harness must show, over at least 10 000 randomized crash points per release candidate,
that no acknowledged-durable byte is lost and no unacknowledged write is visible half-applied.
A failure blocks the release; it is never waived for performance.

**Phase 1 status (WP-1.5, VFS core; Implemented).** Three harnesses exist in `crates/nerofs-vfs/src/vfs/tests/`
(brief: `plan/phase-1/WP-1.5.md`, "Batch C1 design"):

- **Model-based property test** `vfs_agrees_with_the_model` (`prop.rs`): the same random operation
  sequence runs on the VFS (`MemEngine`, `SimDir`, `SimData`, hand-driven applier, applier steps and
  checkpoints at random points) and on an independent reference model, and every outcome and the full
  state are compared, including after close and reopen. `NEROFS_VFS_PROPTEST_CASES` sets the number of
  sequences (default 1 000, the CI value; the G4 run uses at least 10 000), `NEROFS_VFS_PROPTEST_OPS`
  their length (default 60) and `NEROFS_VFS_PROPTEST_SEED` the first seed.
- **Simulated crash sweep** `crash_random_workload` (`crash.rs`): a shared I/O countdown fails one call
  and every later one of the journal, engine and data simulators, which then apply their power-loss
  models; the stack reopens (optionally crashing again during recovery) and must hold every operation
  acknowledged `local-durable` and equal the model after the last operation whose record survived.
  `NEROFS_VFS_CRASH_POINTS` sets the number of crash points (default 300; the nightly run uses 100 000)
  and `NEROFS_VFS_CRASH_SEED` the seed. The sweep counts the crash points that fire inside each of 15
  journal record variants (`variant_of`) and `NEROFS_VFS_CRASH_MIN_PER_KIND` is the floor per variant (default 0
  for the CI run; the nightly run sets 1 000). Twelve mixes reach it: five random ones and seven that aim
  at one variant (rmdir, rename onto nothing, a file, a hard link and an empty directory; unlink with a
  surviving name; exclusive create). Targeted tests cover each transition:
  `crash_during_init`, `crash_ids_never_reused`, `crash_rename_is_atomic`,
  `crash_between_data_and_engine_apply`, `crash_engine_ahead_of_data`, `crash_during_checkpoint`,
  `crash_during_recovery` and `fail_then_reopen_*` (journal, data plane, engine).
- **Real SIGKILL loop** `sigkill_then_recover_keeps_every_acknowledged_operation` (`real.rs`): a child
  process runs model-generated operations on the real engine, `FsDir` and `NativeData` and is killed;
  the parent recovers and compares. `NEROFS_VFS_KILL_ITERS` (default 3), `NEROFS_VFS_KILL_DIR` and
  `NEROFS_VFS_KILL_SEED` control it; `NEROFS_VFS_KILL_JOURNAL_DIR`, `NEROFS_VFS_KILL_META_DIR` and
  `NEROFS_VFS_KILL_DATA_DIR` put the three stores on separate disks.
- **Power-cut harness** (WP-1.6 batch P, R-1.6-3/R-1.6-4; Implemented, root-only, not run in GitHub
  CI): `tools/crash/power-cut.sh` puts the journal, the engine and the data plane on three ext4 file
  systems over dm-flakey devices and runs the SIGKILL loop in power-cut mode (`NEROFS_VFS_CUT_CMD`,
  `NEROFS_VFS_RESTORE_CMD`): at each kill all three devices start dropping writes, and the file
  systems are unmounted and mounted again, so the page cache is lost. Only operations acknowledged
  before the cut must survive; the recovered state must be the model after a prefix of the issued
  operations. Usage in `tools/crash/README.md`.

- **Quotas and full stores** (WP-2.5a; Implemented), in `wp25a.rs`, `wp25a_limits.rs` and `real.rs`:
  `quota_recount_after_crash_t_c1` (`NEROFS_VFS_QUOTA_CRASH_POINTS`), `quota_admin_crash_points`
  (`NEROFS_VFS_QUOTA_ADMIN_ROUNDS`), `random_operations_under_limits_agree_with_the_model`
  (`NEROFS_VFS_QUOTA_MODEL_CASES`, `NEROFS_VFS_QUOTA_MODEL_OPS`), `quota_sigkill`
  (`NEROFS_VFS_KILL_ITERS`) and the ignored `quota_gc_sigkill_1000_cycles_on_ext4`. After every
  recovery the counters must equal a recount.
  `a_full_file_system_never_fails_the_dataset`, `each_store_may_be_the_full_one`,
  `removed_metadata_makes_room_again` and `large_rows_in_a_fragmented_engine_leave_room_to_reopen` do
  nothing without a small file system of their own (about 24 MiB) in
  `NEROFS_VFS_SMALL_FS_DIR`; the second also takes one with about 2 000 inodes in `NEROFS_VFS_FEW_FILES_DIR`.
  They leave the file system empty.
  `small_writes_to_long_lists_never_fail_the_dataset` wants one of about 512 MiB in
  `NEROFS_VFS_MEDIUM_FS_DIR`.

**Object data plane (Implemented).** `object_crash.rs` fails the n-th I/O call of a GC pass, a drain
or a scripted operation, for every n, and runs random sequences against the reference model with GC
and drains among them; `crates/nerofs-vfs/tests/gc_sigkill.rs` kills a real process inside GC. The
nightly workflow holds the counts, `plan/phase-2/reports/test-evidence.md` the results.
`tools/posix/` runs pjdfstest every night and gives each failure a cause.

The fuzz target `vfs_record_decode` covers the journal record decoder. The counts that G4 requires are
evidence in the phase ledger, not in this document. Engine power-cut tests and the A3 report belong to
step 1.6.

## 3. Behavioral parity with DittoFS (record → replay)

Adapted from the rust-anything method (see `AGENTS.md`):

1. Run DittoFS v0.37.0 (reference commit in `UPSTREAM_CODE_ANALYSIS.md`) in a lab VM.
2. Drive it with scripted client workloads (Linux NFS client, Windows/Samba SMB client, `dfsctl`,
   REST calls). Capture: CLI stdout/exit codes, REST status and bodies, protocol replies
   (decoded from pcap into a normalized JSON form: opcode, status, attributes).
3. Run each case twice; differing fields are noise (timestamps, ids) and are normalized in the
   case, never in NeroFS.
4. Replay the same workload against NeroFS and diff. Approved deviations live in
   `tests/parity/known-diffs.jsonl` (not yet created) with the owner's approval and a reason (for example "DittoFS
   bug #NNN fixed").

Only behavior NeroFS promises to keep is recorded (see `DITTOFS_FEATURE_INVENTORY.md`, strategy
"Reimplement (parity)").

## 4. Test environments

| Environment | Purpose | Notes |
|---|---|---|
| Developer machine / CI container | unit, property, fuzz smoke, integration | Linux x86_64 and aarch64 runners |
| Proxmox lab VMs | conformance, interop, crash (dm-flakey), endurance | Isolated VMs only; never the hypervisor; **requires owner authorization before first use** |
| Physical Lenovo servers | HDD/SSD/NVMe and NIC-speed benchmarks | Owner-provided; no production data |
| Client fleet | Windows 11, Windows Server, macOS, Linux distros, iOS, Android | Real devices for File Provider / SAF |

## 5. Rules

- Never use valuable production data. Test datasets are generated or public.
- A flaky test is a bug: quarantine with an issue, never silently retry.
- Coverage is reported, not targeted; mutation testing (`cargo-mutants`) on the storage core.
- Each bug fix adds a regression test at the lowest layer that reproduces it.
