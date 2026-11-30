# WP-1.2 — Journal (unified write-ahead log)

- Phase / step: 1.2 (`docs/EXECUTION_PLAN.md` §4) · Tags: `integrity`, `security` (record decoder)
- Gates: G1, G2 (Opus reviewer: integrity tag), G3, **G4**, G5
- Implementer: controller (Opus)
- Design sources: `STORAGE_ENGINE_DESIGN.md` §2–§3 (INV-1, INV-2, INV-8, INV-9), `ARCHITECTURE.md`
  §4.2, ROADMAP A4, A5, A11
- Review batches: **A** = 1.2a + 1.2f (format, decoder fuzz) · **B** = I/O seam, 1.2b, 1.2c ·
  **C** = 1.2d, 1.2e + G4 harness

## Goal

One ordered log per dataset that makes a record durable with one fsync per batch, never reports
success after a failed fsync, and after any crash recovers exactly a prefix of what was written that
contains every acknowledged `local-durable` record.

## Scope (crate `nerofs-journal`)

| Sub-WP | Deliverable |
|---|---|
| 1.2a | `format`: segment header (magic, `FormatStamp`, dataset id, first LSN, checksum-algorithm id, header CRC32C) and record framing (CRC32C, length, kind, flags, LSN, payload) with bounded decoding |
| seam | `dir`: `JournalDir`/`JournalFile`/`SyncHandle` traits; `FsDir` (POSIX: `pwrite`, `fdatasync`, directory fsync); `SimDir` (feature `test-util`): in-memory files with a crash model that drops or partly keeps unsynced pages, and fault injection for fsync and write errors |
| 1.2b | `Journal::append(kind, payload, durability)`, `sync()`, segment roll; `GroupCommit`: concurrent writers share one fsync per batch (leader/follower) |
| 1.2c | Sticky failure (INV-2, A5): any failed write or fsync puts the journal in a failed state; every later append or sync returns `ErrorKind::ReadOnly`; waiters of the failed batch get the error |
| 1.2d | `Journal::open`: validate segments, truncate a torn tail in the last segment only, remove a half-created last segment, fsync the result, refuse if the log ends before a known-durable LSN |
| 1.2e | Checkpoint support: `replay(from)` iterator and `retire_before(lsn)` that deletes whole segments below a checkpoint (the checkpoint LSN itself is stored by the metadata engine, step 1.3) |
| 1.2f | Fuzz targets: record decoder and whole-segment recovery on arbitrary bytes |

## Rulings (logged in `plan/DECISIONS.md` as R-1.2-n)

1. **Storage seam inside the journal crate.** The journal may depend only on core (ARCHITECTURE §6),
   so it cannot use the storage crate's `IoBackend` (1.4). It owns a small file seam; `FsDir` is the
   production implementation, `SimDir` the deterministic crash and fault model.
2. **Checksum-algorithm id per segment, not per record.** The segment header names the algorithm
   (1 = CRC32C) for all its records (A11); a record header stays 24 bytes.
3. **Torn tail only in the last segment.** Rolling to a new segment fsyncs the previous one first and
   creates the new file with its header fsynced and the directory fsynced. So an invalid record in a
   non-last segment is corruption (`ErrorKind::Corrupt`), never a torn tail; an invalid record in the
   last segment ends the log there.
4. **First invalid record ends the log.** Unsynced pages may persist out of order, so valid-looking
   records after an invalid one in the last segment are not trusted. A lower bound passed to `open`
   (the checkpoint LSN, later also the highest acknowledged LSN) turns silent loss of synced data
   into a `Corrupt` error.
5. **Segment footer deferred.** `STORAGE_ENGINE_DESIGN.md` §3 mentions a sealing footer; recovery
   does not need it because of ruling 3. It can be added later as a `compat` feature.
6. **No preallocation yet.** Segments grow by appending (`fdatasync` persists the size). Preallocation
   (`fallocate`) is a benchmark question for step 1.7.
7. **`replicated-durable` and `remote-durable` appends are refused** with `ErrorKind::Unsupported`
   until Phase 6 and Phase 2; the journal never claims a class it cannot deliver (INV-1).
8. **G4 crash evidence at this step:** ≥ 10 000 simulated power-loss crash points (stricter than a
   process kill: unsynced pages may vanish or persist out of order) plus a real `SIGKILL` loop on the
   lab VM's journal disk. The CI-wide kill loop belongs to step 1.6b.

## On-disk format (version 1)

Segment file `<first_lsn as 20 digits>.nerojrnl`, all integers big-endian:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `NEROJRNL` |
| 8 | 26 | `FormatStamp` (version 1, no feature bits) |
| 34 | 16 | dataset id |
| 50 | 8 | first LSN in this segment |
| 58 | 1 | checksum algorithm (1 = CRC32C) |
| 59 | 1 | reserved, 0 |
| 60 | 4 | CRC32C of bytes 0..60 |

Record (repeated after the header):

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | CRC32C of bytes 4..end of payload |
| 4 | 4 | payload length (≤ 16 MiB) |
| 8 | 2 | kind (0 is invalid, so zeroed space never decodes) |
| 10 | 2 | flags (must be 0 in version 1) |
| 12 | 8 | LSN |
| 20 | 4 | reserved, 0 |
| 24 | n | payload |

## Acceptance criteria

1. Encoding has golden-byte tests; every corrupted byte of a record or header is detected; lengths
   above the limit are rejected before any allocation; a newer format version or unknown
   `incompat` bit is refused (INV-9).
2. `append` with `LocalDurable` returns only after the bytes were fsynced; `Volatile` returns
   without fsync; other classes return `Unsupported`.
3. `GroupCommit`: N threads appending durably cause fewer fsyncs than records (test counts fsyncs
   on `SimDir`), and every returned LSN is durable.
4. After an injected fsync or write failure, that call and every later append or sync fail with
   `ReadOnly`, including concurrent waiters (A5); records acknowledged before the failure survive
   recovery.
5. Recovery: torn tail truncated and fsynced; half-created last segment removed; corruption in a
   non-last segment, LSN gaps, a foreign dataset id or an unknown format refused with `Corrupt` or
   `UnsupportedFormat`; ending before the known-durable LSN refused.
6. `replay(from)` yields records in LSN order from `from`; `retire_before` removes only whole
   segments entirely below the LSN and never the active segment.
7. **G4:** ≥ 10 000 simulated crash points with random workloads (appends, syncs, rolls,
   retirement, crashes during recovery): every acknowledged `local-durable` record is present with
   identical bytes, and the recovered log is an exact prefix of the written sequence (no gap, no
   partial or foreign record). Real `SIGKILL` loop on the lab VM's ext4 journal disk with the same
   checks.
8. **G5:** fuzz targets build and run ≥ 10 minutes each on the lab VM without a crash; CI smoke 60 s.
9. G1 green on the lab VM and on GitHub.
