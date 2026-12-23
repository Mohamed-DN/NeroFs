# ADR-0005: One write-ahead journal per dataset for data and metadata; explicit durability classes

- Status: Accepted (2026-11-29, owner review)
- Phase: 1 (M1); replicated-durable Phase 6

## Context
DittoFS fsyncs data in its journal but keeps size/mtime in memory and namespace ops under relaxed (~100 ms) Badger sync, then reconciles size at start; `io.go:221-224` admits a data/metadata inconsistency window.

## Decision
Journal records carry data and the metadata intent together; one group-commit fsync makes both durable. Every reply declares a class: `volatile`, `local-durable`, `replicated-durable`, `remote-durable`. Namespace operations default to `local-durable` (strict). Keep sticky fsync failure, CRC per record, torn-tail truncation. The journal is one ordered log per dataset with a single LSN sequence (parallelism comes from group commit and multiple datasets; see `STORAGE_ENGINE_DESIGN.md` §3).

## Consequences
Simpler recovery (replay from checkpoint); write amplification for metadata-heavy workloads must be measured.

## Acceptance criteria
Crash harness: ≥ 10 000 randomized crash points with zero acknowledged-durable loss and no torn visibility (`TESTING_STRATEGY.md` §2).

## Amendment 2026-12-23: the durable mark

Provisional: chosen during implementation, not yet confirmed by the owner.

**Gap.** `local-durable` promises that a confirmed change is not lost without notice. Damage to the last synced batch
broke that: with no later record to prove that the batch was complete, recovery took the damage for the torn tail of a
crash, cut it with a warning and opened the dataset.

**Decision.** The journal directory holds a small file, `durable-mark`, that says up to which LSN the journal was
durable. It is written after each sync of the journal, without a sync of its own, and synced once the journal has been quiet
for 50 ms. Recovery refuses a journal that ends before the mark, and leaves the journal and the data as they are. The segments keep their
format, and an older version ignores the file.

- The mark is only ever a lower bound. A missing, damaged, foreign or newer mark counts as none, and a failure to write
  it is a warning; neither keeps a dataset closed or stops writes.
- A purge removes the mark before the segments. A backup is made of a closed dataset and holds both. A snapshot
  of a virtual machine is like a power cut, for which the mark is built.
- The owner can try to open without the lost changes, by moving the mark away (`docs/OPERATIONS.md` section 5.6). In native mode that
  fails when they created or extended a file, because the check of the data directory then refuses the dataset, after the
  journal was cut. A backup is the way back in that case. Comparing the data directory before the cut is a follow-up.

**What remains.** A batch that is damaged and was confirmed less than about 50 ms before a power cut, with no record
after it, still looks like a torn tail. Closing that as well needs a second sync for every batch, which was rejected for its cost.
A drive that confirms a sync without doing it is now noticed when the mark reached the disk and the batch did not.

**Cost.** One small write without a sync after each sync of the journal, and one sync when writing pauses for 50 ms. In a cloud container
(ext4 on a virtual disk, 4 KiB records, 6 runs of 8,000 each with and without) the medians with 1 and with 16 writers did not
differ by more than the runs did among themselves.

In the lab (2026-12-23, three virtual disks on one shared ZFS pool of SSDs, ext4, through NFS), without and with the mark:

- Steady writes, 3 runs each: 502 to 541 against 540 to 560 per second with 1 client, 2,197 to 2,789 against 2,525 to 2,838 with 16.
- One write every 30 or 200 ms, 2 runs each: none slower than 20 ms, with or without.
- One write every 60 ms, 8 runs each: a median of 2.7 against 2.6 ms, but the slow writes differ. Without the mark 10 of 8,648 took more
  than 10 ms and 5 more than 20 ms, the slowest 56 ms. With it 34 of 8,603 took more than 10 ms and 19 more than 20 ms, the slowest
  776 ms. Of those 19, 15 fell in one run, in which the shared pool almost stopped for some seconds.

At a pace a little above 50 ms the mark costs one more sync for nearly every write, and that sync often runs at the same time as the next
write. A trace showed that a slow write waits for the sync of its own segment, not for the write or the lock of the mark. Whether the
sync of the mark makes that wait longer is **not known**: the other load of the pool explains the slow run, but does not prove that the
mark has no part. So it is not claimed that the mark adds no delay.

The 50 ms stay. A longer pause moves the effect to another pace and widens the gap above, and so does a limit on how often the mark is synced.
A dedicated disk would settle the question. No mechanical disk was measured.
