# WP-2.5b — Scrub, repair and corruption injection

- Step: 2.5 (`plan/phase-2/PHASE-2-PLAN.md` §2.2, WP-2.5b)
- Branch: `wp-2.5b-scrub`
- Tags: `integrity`
- Gates: G1, G2 (independent integrity review, `reports/reviews/wp-2.5b-g2.md`), G3, **G4**
- Depends on: WP-2.2b (merged). Runs before WP-2.5c and WP-2.5d.
- Absorbs: `B-P2-02`, `B-P2-06`, `B-P2-11`, `B-P2-12`, `I-02` (first part)
- Rules bound here: `INV-1`, `INV-2`, `INV-3`, `INV-5`, `INV-6`, `INV-8`, `PC-63`, `R-1.3-9`,
  `R-1.8-5`, `TM-RP-02`; thresholds `T-K1`, `T-K2`, `T-K3` (`T-C1`, `T-F1`, `T-B5` also apply)
- Status: implemented as a library, reviewed (`reports/reviews/wp-2.5b-g2.md`), measured in the cloud
  (`reports/e2-corruption.md`). Open: the lab run (`T-K3` is done for the data device), D1, and starting scrub from the server.
  The brief below is as planned; code references are to `main` at `2b89d8f`.

Statements about current behaviour in §2 come from **reading the code**. Nothing was built or run
for this brief. Each finding gets a failing regression test before its fix (§11, step 0).
Values marked *(tune)* are starting points to be measured.

## 1. Goal and scope

Find damage before a user does, repair it only from a copy that has been proven good, and when no
such copy exists lose exactly the damaged range and nothing else.

In scope: scrub of local packs, remote objects, manifests, journal and metadata; repair; durable
slice extents; degraded open; a library-level report; the `T-K1` to `T-K3` campaigns.

Out of scope: CLI and API for the report (Phase 4), parity or erasure coding, a second copy of
metadata, snapshot-based manifest recovery (possible after WP-2.5c), and any checksum of file data in
Native File Mode.

## 2. What the current code does with damage

**Update 2026-12-22.** F1, F2, F3, F4, F8 and F9 are fixed ahead of this package, with tests in
`nerofs-vfs/src/vfs/tests/damage.rs` that fail without the fixes. F9 was worse than first described: the
drain skipped a new pack whose id matched a remote one and still acknowledged it as remote-durable. Drain
and GC now judge remote coverage by chunk address, never by pack id. A live chunk with no verified copy
holds `W`, and so `RemoteDurable`, for the whole dataset until its file is rewritten or deleted; other
packs are still uploaded and recorded. The open points left to this package are listed in
`reports/reviews/damage-fixes-g2.md`.

| # | Finding | Where | Consequence |
|---|---|---|---|
| F1 | A partial overwrite, truncate or punch that touches a damaged chunk fails `sync_dirty`, which latches `failed` for any error, even a transient `Unavailable`. Recovery repeats the same carve. | `nerofs-vfs/src/data_object.rs:1319-1353`, `vfs/recovery.rs:841` | One bad chunk makes the dataset read-only, and it then **cannot be reopened**. |
| F2 | Drain checks only pack header, index and footer, then hashes the damaged body into `pack_hash` and commits it. | `nerofs-storage/src/object/remote_tier.rs:554` | Damage is copied to the remote, `W` advances, and `RemoteDurable` is acknowledged for bytes that do not verify. |
| F3 | `get_chunk` returns a local `Corrupt` through `?` and never tries the remote copy. | `remote_tier.rs:614` | A repairable read fails. |
| F4 | `stage_chunk` returns `Ok` without writing when the address is already indexed. | `object/tier.rs:622`, `:637` | Healing through this call is a silent no-op. |
| F5 | One bad pack header, index or footer fails `LocalTier::open`. One undecodable manifest or `O` row fails the dataset open. | `tier.rs:554`, `data_object.rs:773` | The whole dataset is unavailable, even with a good remote copy. |
| F6 | Upload uses `if_not_exists`; on `AlreadyExists` only size and footer are compared. | `remote_tier.rs:459`, `:480` | Re-uploading over a damaged object looks successful and repairs nothing. |
| F7 | `verify_remote_pack` checks HEAD, ETag and footer only. | `remote_tier.rs:703` | Damage in a remote body is not seen. |
| F8 | Compaction of a pack with a damaged live chunk returns `Corrupt`. | `tier.rs:897`, `vfs/gc.rs:47` | All garbage collection stops. |
| F9 | `next_pack_id` comes from local pack files only. | `tier.rs:554` | After total local loss, ids restart and collide with remote objects. |
| F10 | redb 5.0.0 verifies page checksums only in its integrity check and repair, not on ordinary reads. | redb source, `get_page` | A damaged page can give a wrong value or a missing key. `T-K2` is not reachable with redb alone. |
| F11 | redb's `check_integrity` also repairs and commits. `Ok(false)` means "failed, then repaired", and it may fall back to the older commit slot. | redb source | Running it on the only copy destroys evidence and can roll state back. |
| F12 | `catch_unwind` guards the engine open only. | `nerofs-metadata/src/redb_engine.rs` | A panic on a damaged page can escape from reads and commits. |
| F13 | `FsPackBackend` and redb's file backend sync through `std`, which retries `EINTR`. | `tier.rs:141`, `:170`, `:201` | Conflicts with `R-1.8-5`; this is `B-P2-12` plus the same fault in packs. |
| F14 | Scrubbing through ordinary reads is served from the page cache. | `fs::read`, `read_pack_range` | The medium itself is not checked. |

The std `EINTR` behaviour in F13 was read in the 1.90.0 source, not the pinned 1.100.1 toolchain.
Recheck it before closing `B-P2-12`.

## 3. Rules that stop repair from making damage worse

1. **Never overwrite in place.** Repaired bytes go to a new pack id or object key, are synced, read
   back without the page cache, verified and only then referenced. The old copy goes last.
2. **Verify the source, not just the target.** A candidate must match its content address
   (`BLAKE3(envelope) == address`), dataset and domain before it is written. Neither tier is
   presumed good. Matching a stored `pack_hash` is not enough, because F2 can have hashed damage.
3. **Confirm before acting.** A mismatch is read again, uncached. If the two reads differ, report
   `UnstableRead` (suspect RAM, cable or controller) and write nothing.
4. **Classify errors.** `Corrupt`, a media `Io` error and a missing object make a copy bad, so try
   another. `Unavailable` and timeouts are never evidence of damage.
5. **Repair only live addresses.** Liveness is rechecked at publication, so repair cannot
   resurrect garbage-collected or erased data.
6. **Retire the old copy last.** A damaged pack is removed only when each of its live chunks has a
   verified copy elsewhere. Otherwise it is quarantined and kept for salvage.
7. **Stop when the pattern looks systemic.** After 5 repairs in one pass *(tune)*, automatic repair
   pauses and scrub only reports until an operator resumes it. Ceph uses the same idea and number.
8. **Never delete on uncertain knowledge.** If any manifest cannot be decoded, all GC sweeping and
   compaction stop, because the missing manifest's chunks would look dead.
9. **Never repair metadata in place.** redb checks run on a copy-on-write view (§7).
10. **Never report "clean" for something not checked.** Outcomes are `Clean`, `Damaged`,
    `Inconclusive` and `Unverifiable`.

## 4. What can be repaired, and from what

### 4.1 Repairable

| Damaged item | Verified source | Method |
|---|---|---|
| Live chunk in a local pack | Remote copy, read cache, or a duplicate in another local pack | `stage_repair`: write to a new pack, bypassing the F4 check |
| Local pack header, index or footer | The pack's own chunks | Salvage: take offsets from the `O` row, or walk `NFCE` envelopes using `stored_len`; accept a chunk only if its BLAKE3 is a live address |
| Remote object: damaged, missing or rolled back | Verified local chunks | Upload under a **new pack id**, verify by full GET, commit `Record::RemoteGc` (`0x0171`, add new and remove old), then delete the old object |
| Same pack damaged on both tiers, different chunks | Each tier supplies its good chunks | Merge per chunk into a new pack, then as above |
| `O` row (remote catalog) | The remote `NFRO` object | Rebuild after full GET and verification |
| Casefold index `C` | `D` rows | `rebuild_casefold_kvs` |
| Journal damage in a running process | Applied state and staged edits still in memory | Checkpoint, rotate, then retire the damaged segment (§6) |
| Journal damage at rest, only records at or below `min(K, V)` | Metadata and packs already hold the effects | Skip and retire, and report it; only if every later record verifies |
| Metadata damage found while running | None in place | Stop writes, keep the file, reopen; replay repairs it only if the journal still reaches back far enough |

### 4.2 Report only

| Damaged item | Why | What the user sees |
|---|---|---|
| Live chunk with no other verified copy (not drained, or all copies bad) | No redundancy | `EIO` on that range; the rest of the file reads and writes normally |
| Manifest `M` | Exists only in redb | `EIO` on that file; sweeping stops (rule 8) |
| Inode, dirent, xattr and ACL rows | Exist only in redb | `Corrupt` for the affected objects |
| Metadata file whose integrity check fails and which replay cannot cover | No second copy | Dataset refuses to open read-write; file kept |
| Journal records above the cursors, damaged at rest | The journal is the only copy | `Corrupt` on open, as today; never skipped |
| File data in Native File Mode | NeroFS stores no checksum there | Reported as `Unverifiable`, never as clean |
| Dead chunk | Nobody can read it | Counted; removed by normal GC |

The server currently opens only Native File Mode (`nerofs-server/src/datasets.rs:42`, `:236`), so
until Virtual Object Mode is selectable there, a server dataset gets metadata and journal scrub
only. `USER_GUIDE.md` must say so when this package merges.

## 5. Behaviour changes in the object plane

### 5.1 Read path

Order: cache, local, remote. A bad local or cached copy falls through to the next. The first
verified copy is returned, and a repair is queued, never awaited by the reader. Only when every copy
is bad does the read return `Corrupt` (NFS already maps this to `NFS3ERR_IO`). If the local copy is
bad and the remote is unreachable, return `Unavailable`: the data may still be fine.

### 5.2 Writes over a damaged chunk

`sync_dirty` first tries to repair the chunk. If no copy verifies:

- A write that covers the whole chunk replaces it and the damage disappears.
- A partial write keeps the newly acknowledged bytes and refers to **only the remainder** as a slice
  of the old chunk (§5.3).
- `Unavailable` is handled the same way, so an outage does not latch `failed`.
- The open path follows the same rules, so F1 can no longer block recovery.
- Failures to write or sync still latch `failed` exactly as today (`INV-2`).

### 5.3 Frozen layout: `NFMF` slice extent

- Header `flags` bit 0 = `FLAG_HAS_SLICES`, set if and only if a kind-2 extent is present. The
  earlier decoder rejects non-zero flags, so an older binary refuses the manifest, never misreads it.
- Extent kind `2 = Slice` (85 bytes):
  `file_offset(8) | plain_len(4) | kind(1)=2 | address(32) | tag(32) | key_epoch(4) | chunk_offset(4)`.
- The Merkle leaf also commits `chunk_offset`. Manifests without slices keep their current bytes.
- Decoding rejects a flag that disagrees with the extents, zero length, and `chunk_offset + plain_len`
  above the maximum chunk size.
- A slice is a reference, not a verdict. Reads verify the whole chunk as usual, so they fail while it
  is unreadable and succeed as soon as a good copy exists. That also makes slices safe for
  `Unavailable`: an edit over a remote-only chunk during an outage no longer fails the dataset.
- The next edit that can read the chunk merges the slice back into normal chunks.
- `address` stays live for GC. Enumerate live chunks with `Extent::chunk_ref`, never by matching
  `ExtentKind::Chunk`.
- A damaged chunk that nobody writes to needs no change: its address already fails verification.

### 5.4 Degraded open

- A bad pack is quarantined and salvaged in the background, and its chunks are served from the remote.
- A bad or missing manifest or `O` row affects only its own file or pack. Journal records that change such
  a file are given up with an error in the log, and its stored manifest is dropped, so that content from
  before those changes cannot come back. The file reads as `Corrupt` until it is removed.
- Sweeping and compaction remain suspended while an undecodable manifest exists.
- `object_tk1_corruption_injection_smoke` asserts today's fail-on-open behaviour and must be
  updated to assert the new outcome, not removed.
- `next_pack_id` becomes the maximum over local packs, quarantined packs, the remote catalog and
  listed remote keys, plus one. If the remote cannot be listed, use the catalog, and treat an
  `AlreadyExists` with different content as "take another id".

### 5.5 Drain and GC

- Drain verifies **every chunk** of a pack before upload. A bad chunk is repaired first. If it
  cannot be repaired, the pack is not uploaded as is: its good live chunks move to a new pack.
- `W` does not advance past data whose chunks have not verified, so `RemoteDurable` is not
  acknowledged for it. Other files keep draining.
- Compaction skips a pack holding an unrepairable live chunk and continues with the others.

## 6. Scrub

### 6.1 What each scrubber checks

| Target | Check | Keys needed |
|---|---|---|
| Local pack | Header, index, footer, then BLAKE3 of every envelope | No |
| Remote object, shallow | Listing against catalog, HEAD, size, ETag, footer | No |
| Remote object, deep | Full GET, `verify_remote_object_bytes`, BLAKE3 of every envelope | No |
| Manifest | Decode, coverage, Merkle root, every address present in some tier; every regular file has one | No on plain datasets; the `NFMV` wrapper needs the metadata key |
| Journal | Length, LSN sequence, CRC, and a running digest kept in memory since append | No |
| Metadata | §7 | No |

Scrub proves that ciphertext matches its address. It does not decrypt, so it cannot find a chunk
that was sealed wrongly in the first place. The read path still checks the AEAD tag and plaintext tag.

### 6.2 Reading the medium

Local scrub reads bypass the page cache: `fadvise(DONTNEED)` on synced ranges first, or `O_DIRECT`
where supported, both through `rustix`. `DONTNEED` is advisory, so the report records which method was
used. Drive caches are beyond reach, and the evidence report must say this.

### 6.3 Journal

Scan sealed segments completely and the active one up to the durable LSN captured at the start.
Read outside the append lock. On damage in a running process: checkpoint, rotate so that the damaged
segment is no longer active, retire it, then run a new scrub. `roll` is private and the active
segment is never retired today, so `Journal` needs a public `rotate`. If the checkpoint fails, the
dataset fail-stops and the segment is kept.

### 6.4 Rate and order

- Token bucket on `Clock`: 32 MiB/s local, 8 MiB/s remote *(tune)*, burst of one read unit.
- Targets: local pass every 14 days, remote shallow pass daily, remote deep pass over 90 days
  *(tune)*. If the rate cannot meet the target, report it rather than speeding up.
- Work is done in steps of at most 4 MiB so the caller controls scheduling and shutdown. No lock is
  held across I/O. The cursor survives restart.
- Remote scrub respects `HealthGate`; an outage pauses it without creating findings.

### 6.5 State and findings (prefix `B`)

- `B ‖ 0x00 ‖ target(1)`: versioned cursor, pass start and last complete pass.
- `B ‖ 0x01 ‖ target(1) ‖ item id`: versioned finding with class, first and last seen, state
  (`Open`, `Repaired`, `Unrepairable`) and attempts.
- Written in the normal checkpoint transaction, sealed on encrypted datasets, capped at 65 536
  findings with an overflow counter. Losing `B` rows costs a repeated scan and never any data, so no
  incompat bit is needed. A `B` row alone never causes a read to fail or a deletion.
- `B` is unused at `2b89d8f`. WP-2.5c plans `H`.

## 7. Metadata

`T-K2` requires that no read is wrong, and F10 shows that redb alone does not promise it.

1. **Checked backend.** A NeroFS `StorageBackend` wraps redb's file backend and keeps a 16-byte
   truncated BLAKE3 per 4 KiB block in memory (4 MiB per GiB of metadata). Every read is checked and
   every write updates the hash. Growth records the hash of a zero block. Unaligned writes verify the
   existing block first. The wrapper must delegate redb's file lock methods, whose trait defaults
   return `Unsupported`. A mismatch latches the engine and is returned as `Corrupt`, since redb would
   otherwise report a generic previous I/O error.
2. **Checked open.** Before the real open, open an in-memory copy-on-write view over the file, run
   redb's normal recovery and `check_integrity` **on the view**, and seed the block hashes by
   streaming the whole file in the same step. Hold the real file's exclusive lock throughout. Only `Ok(true)` lets the real file open read-write. Otherwise return `Corrupt` with the
   file unchanged. The changed-block memory is bounded; exceeding it means `Inconclusive`, which also
   does not open read-write without an explicit override.
3. **Rollback detection.** redb may silently choose the older commit slot. If the recovered `K` is
   older than the journal's first retained LSN minus one, open returns `Corrupt` (existing check).
   Otherwise replay rebuilds the state, and the event is reported as a finding. Step 1 must confirm
   that every commit which changes state is also covered by a journal record above the older `K`; if
   one is not, a rollback of it would be silent and needs its own check.
4. **Online scrub.** Re-read blocks uncached and compare with the in-memory hashes. A block written
   during the check is retried. This finds damage on the medium without a second engine instance.
   redb's structural check runs at open and on demand while the dataset is closed.
5. **Panics.** Wrap every redb call, including iterator steps, range, apply and commit, in the
   existing `catch_unwind` guard. A caught panic latches the engine and returns `Corrupt`.
6. **Sync (`B-P2-12`).** The wrapper calls `rustix::fs::fdatasync` once. `EINTR` is a failure and
   latches. `FsPackBackend` changes the same way for files and directories.

The checked open reads the whole file, so it may conflict with `T-B5` (engine open within 10 s at one
million files). WP-2.6 measures it. If it fails, the fallback to propose to the owner is a full check
after an unclean shutdown or when the last one is older than a set age.

## 8. Concurrency and crash safety

- **Lock order** is unchanged:
  `drain_lock → remote_op_lock → mutation/applier → ObjectData::state → LocalTier::state`.
- **Repair hold.** `GcHolds` gains `pin_repair(addresses, packs)`. Source and target are pinned
  before I/O, and the guard drops after commit. A hold that cannot be taken aborts the repair.
- **Local repair:** pin, fetch and verify with no lock, write and sync the new pack, read back,
  recheck liveness, then swap the index entry under `LocalTier::state`. A crash before the swap
  leaves a duplicate. Open must therefore prefer a **verified** duplicate over the highest pack id.
- **Remote repair:** upload and full verify, commit `RemoteGc`, then delete. A crash before commit
  leaves an orphan for `reconcile`; a crash after it leaves only the old object to delete.
- **Slices** commit with the manifest and cursor `V` in the checkpoint transaction.
- **No new journal record kind.** Repair does not change user-visible state, and repeating it is safe.
- **Erase (WP-2.5d):** chunks of sealed and erased domains are not live for repair and drain, so no new
  copy is made. A domain sealed while a repair runs may keep one more copy; the purge must take
  `drain_lock`, enumerate packs itself, and delete manifests by the domain of the inode.

## 9. Library API

```rust
impl Vfs {
    fn scrub_step(&self, target: ScrubTarget, budget: ScrubBudget) -> Result<ScrubProgress>;
    fn scrub_pass(&self, target: ScrubTarget, policy: &ScrubPolicy) -> Result<ScrubReport>;
    fn repair_findings(&self, policy: &RepairPolicy) -> Result<RepairReport>;
    fn scrub_findings(&self, after: Option<FindingId>, limit: usize) -> Result<Vec<Finding>>;
    fn resume_auto_repair(&self) -> Result<()>;
}
```

- A `Finding` holds target, class, pack or object id, address, affected `(inode, byte range)` list,
  outcome, source used and timestamps. The inode list is resolved when read, from **one** function
  that enumerates every manifest source, which WP-2.5c extends with snapshots.
- Metrics: bytes scanned, findings by class, repaired, unrepairable, unverifiable, last complete
  pass, auto-repair paused. Alert when unrepairable > 0, repair is paused, or a pass is overdue.
- Logs carry ids and ranges only, never file names, keys or content.

## 10. Test plan

### 10.1 `T-K1`: 10 000 corruptions per tier, at least 100 seeds

The harness is seeded, prints the seed of any failure, and keeps a model of acknowledged bytes.
Each case ends as *detected and healed*, *detected and reported*, or *no live data affected* (counted
separately and replaced by another case, so it never pads the total).

| Kind | Local pack | Remote object | Journal segment |
|---|---|---|---|
| Bit flip, byte run, zeroed 4 KiB | Header, index, body, footer | Same regions | Header, record, tail |
| Truncation | Any offset, including zero | Same | Any offset, including record boundaries |
| Swapped valid item | Envelope from another address and another domain | Same | Record or segment from another LSN and another dataset |
| Older version | Earlier pack bytes | Earlier object version (`TM-RP-02`) | Earlier copy of the segment file |

A zeroed or swapped range that equals the original bytes is not a corruption and must be re-drawn.
Run every kind on plain and encrypted datasets, and in three redundancy states: good second copy,
no second copy, and both copies damaged on different chunks. Detection is measured on both paths,
scrub and ordinary read. Remote cases must drive a **deep** scrub.

**Journal limits.** In a running process all six kinds are detectable, because length and digest are
in memory. At rest, one case cannot be told apart from a normal event in journal format 3, and a
second one remains in segments that an older version left behind:

- **Unwitnessed tail.** After an unclean shutdown, truncation at a record boundary, or damage to the
  last batch that no later record witnesses, looks exactly like a torn tail. This includes a record
  from another segment or another dataset in that batch: the CRC covers the random tag of the
  segment, so the record is invalid there, like any damaged one. With a later witness, below the
  LSN known to be durable, or in a sealed segment it is detected. Since the durable mark (ADR-0005, amendment) this
  is left only for a batch younger than about 50 ms at a power cut, or when the mark is lost too.
- **Format 2 segments only** (no tag; they stay until retired): on an **unencrypted** journal, a
  record from another dataset with the same LSN and a valid CRC. No format 3 segment has this case.
  A lone empty format 2 segment above LSN 1 takes one record before new segments get a tag.

Provisional decision D1 (§13) counts them separately from the percentage. They are always listed by number and seed.

### 10.2 `T-K2`: 1 000 metadata page corruptions

Half at rest and half under a running engine; plain and encrypted; targets include the header, both
commit slots, branch, leaf and free pages. Every key is then read and scanned by range and compared
with the model. A missing key counts as a wrong read. A run in which the checked backend is disabled
must **fail**, which proves that the harness can see F10.

### 10.3 `T-K3`: 100 `error_writes` runs per device (`B-P2-06`)

Extend `tools/crash/power-cut.sh` with an `error_writes` mode on the journal, metadata and data
devices. dm-flakey fails writes in this mode while reads still work. Check: the first failed sync
latches, the dataset becomes read-only, no later write or sync succeeds even after the device
recovers, and after reopening every acknowledged write is present. Confirm from the kernel log or device
counters that an error was really injected; a run without one does not count. Lab only, needs root.

### 10.4 Other tests

- **`B-P2-11`:** replace the fake `fail_next_commit` proof with a failing `StorageBackend` under real
  redb (write, sync, `set_len`). In `single_writer`, use a handshake to prove that the second writer
  is waiting before the first commits. Add the small backend cases.
- **Regression:** one test for each of F1 to F9 and F11 to F13, seen failing before its fix.
- **Crash points:** at least 1 000 for each of: local repair, remote repair, slice extent, salvage,
  journal rotate and retire; plus `T-C1` overall. Extend `gc_sigkill.rs` with repair running.
- **Races:** repair against overwrite, unlink, GC sweep, compaction, drain and checkpoint.
- **Safety:** a wrong remote candidate is never written; a differing second read writes nothing; an
  outage creates no findings; the sixth damage stops auto-repair; one bad manifest stops sweeping.
- **Fuzz (`T-F1`, 10 minutes each):** `manifest_extents` with kind 2, a new `scrub_record` target
  for `B` values, and a new `pack_salvage` target.
- **Cost:** foreground p99 latency with scrub on and off, recorded for WP-2.6.

## 11. Implementation order

Each step leaves the tree green and can be reviewed alone.

0. Failing regression tests for §2, plus the seeded corruption harness.
1. Checked metadata backend, checked open, panic guard, single-shot syncs, `B-P2-11`, `B-P2-12`.
2. Read fall-through, `stage_repair`, pack id fix, drain verification (F2, F3, F4, F6, F9).
3. `NFMF` kind 2, carve over damage, transient errors not latching (F1).
4. Degraded open, quarantine, salvage, GC suspension (F5, F8).
5. Local and remote scrubbers, remote repair, `B` rows, rate limit, circuit breaker, report API.
6. Journal rotate and scrub.
7. Full `T-K1` and `T-K2`, crash points and fuzz; then `T-K3` on the lab.
8. `reports/e2-corruption.md` with observed counts and seeds, then G2 review.

F1 and F2 are the most serious. If this package is delayed, steps 2 and 3 can ship alone as a fix.

| File | Change |
|---|---|
| `nerofs-metadata/src/redb_engine.rs`, new `checked_backend.rs`, `conformance.rs` | §7, `B-P2-11`; `rustix` becomes a dependency of this crate |
| `nerofs-storage/src/object/tier.rs` | Quarantine, salvage, `stage_repair`, pack ids, uncached reads, single-shot sync |
| `nerofs-storage/src/object/remote_tier.rs` | Fall-through, drain verification, deep verify, repair upload |
| `nerofs-storage/src/object/manifest.rs`, `gc.rs` | Kind 2 and flag; `pin_repair` |
| `nerofs-journal/src/journal.rs` | `rotate`, segment digest, bounded scan |
| `nerofs-vfs/src/data_object.rs`, `vfs/recovery.rs`, `vfs/gc.rs` | §5 |
| `nerofs-vfs/src/vfs/scrub.rs` (new), `nerofs-metadata/src/schema*.rs` | Scrub, repair, `B` rows |
| `tools/crash/`, `fuzz/fuzz_targets/` | `T-K3` mode; fuzz targets |

## 12. Acceptance criteria

1. `T-K1`, `T-K2` and `T-K3` met at full count, with any D1 cases listed separately and not hidden.
2. Zero unverified bytes served, and zero wrong or missing keys against the model.
3. Every case with a verified second copy is healed, and a second scrub of it is clean.
4. With no second copy, only the damaged range fails. The dataset stays writable and reopens.
5. No test shows a repair reducing the number of verified copies of any live chunk, at any crash point.
6. Damaged data is never uploaded, and `RemoteDurable` is never acknowledged for it.
7. The report is readable through the library API and distinguishes the four outcomes of rule 10.
8. `B-P2-02`, `B-P2-06`, `B-P2-11` and `B-P2-12` closed with evidence. A miss is a finding, not a
   waiver: G4 cannot be waived.
9. Zero `unsafe` added; SPDX header on every new `.rs` file.

## 13. Decisions

| # | Question | Recommendation | Status |
|---|---|---|---|
| D1 | How do the at-rest journal cases of §10.1 count towards "100 % detected"? | Exclude them from the percentage and report them separately. The alternative for the tail is a durable watermark, at the price of an extra sync for each acknowledged batch. The dataset case is solved by the segment tag of journal format 3 and remains only in format 2 segments. | **Provisional, 2026-12-22**: recommendation adopted for planning; not an owner decision (see below) |
| D2 | Check metadata integrity at every open? | Yes, subject to `T-B5` measured in WP-2.6 | Default |
| D3 | Automatic repair? | On, with the circuit breaker of rule 7 | Default |
| D4 | Remote deep scrub cadence? It downloads every object once per cycle, which some providers charge for. | 90 days, configurable, can be disabled | Default |

**Effect of provisional D1 on `T-K1`.** The approved threshold says that 100 % of injected corruptions
are detected. Under D1 the at-rest journal cases of §10.1 (the unwitnessed tail, and the record of
another dataset in a format 2 segment) leave both the numerator and the
denominator, so "100 %" covers all other cases, and the 10 000 journal cases are counted without
them. `reports/e2-corruption.md` states this next to the percentage and lists the excluded cases by
count and seed. The owner has not approved this reading and can change it. Confirm it with the owner
before implementation starts, and record the answer in `DECISIONS.md` through the integrator.

**2026-12-23:** the durable mark takes most unwitnessed tails out of D1. It needs no extra sync for each acknowledged
batch, only one when the journal falls quiet (ADR-0005, amendment).

## 14. Coordination and follow-ups

- **WP-2.5c (snapshots):** snapshot manifests may contain kind-2 slices, and their addresses must be held.
  Share the "every manifest source" function. The fail-open of `GcHolds` on a poisoned mutex is
  fixed there; whichever package lands first carries the fix, since repair depends on it.
- **WP-2.5a (quotas):** slices keep logical size unchanged. The metadata file is compacted through the
  checked backend. Chunks of acknowledged writes ignore the tier limit; those of a repair do not.
- **WP-2.5d (erase):** a kind-2 slice refers to a chunk that must also become unreadable on erase.
- **Fixed elsewhere:** a manifest above `MAX_VALUE` (16 MiB, about 207 000 chunk extents) could not be
  stored, and the checkpoint failed the dataset. It is now stored in pieces, `M ‖ ino ‖ offset`: see
  `reports/reviews/manifest-size-g2.md`. A scrub must join the pieces before it checks a manifest.

## 15. Risks

- **RAM faults** can corrupt data before it is hashed. Rule 3 reduces the risk and cannot remove it.
- **redb view:** redb must accept a copy-on-write `StorageBackend` for a file of any state. Prove this
  in step 1 before building on it.
- **Block hashes** protect a running engine only. At rest, protection comes from redb's own checksums.
- **Brief size:** this is a large package. The steps in §11 are the natural split points.

## 16. Sources

Read in December 2026:

- dm-flakey: <https://docs.kernel.org/admin-guide/device-mapper/dm-flakey.html>
- ZFS scrub (repairs only replicated data, resumable): <https://manpages.debian.org/trixie/zfsutils-linux/zpool-scrub.8.en.html>
- Btrfs scrub (repairs from a verified replica; `nodatacow` data is not checked): <https://btrfs.readthedocs.io/en/stable/btrfs-scrub.html>
- Ceph repair (automatic repair is off by default and capped at 5 errors): <https://docs.ceph.com/en/latest/rados/operations/pg-repair/>
- redb 5.0.0 source, as published on crates.io
