# NeroFS — Storage Engine Design

> Status: **Proposed** (Phase 0, 2026-11-29). Parameters marked *(tune)* are starting points to be
> set by benchmark (`BENCHMARK_STRATEGY.md`), not claims.

## 1. Scope

The storage engine is everything below the VFS: the per-dataset **journal**, the **data planes**
(Native File Mode, Virtual Object Mode), the **cache**, **remote drivers**, **garbage collection**,
**scrub/repair** and **snapshots**. Metadata layout is in `METADATA_ENGINE_DESIGN.md`.

## 2. Invariants (each one has a property test before code is merged)

| ID | Invariant | Origin |
|---|---|---|
| INV-1 | A reply that claims durability class *D* is sent only after every record it depends on reached *D*. | spec §16 |
| INV-2 | A failed fsync is sticky: no waiter covered by it, and no later batch on that file, reports success until the device is reopened and recovery has run. | DittoFS `shard.go:77-116` (fsyncgate) |
| INV-3 | Uncertainty about whether bytes exist resolves to "hole = unknown, check manifest", never to zero-fill. | DittoFS `localstore.go:42-72` |
| INV-4 | A file's visible size never exceeds its durable data (for the class the share promises). | DittoFS `io.go:425-429` |
| INV-5 | A remote object is written and verified before any metadata references it (orphans are allowed, dangling references are not). | DittoFS architecture.md:284-287 |
| INV-6 | Bytes whose checksum does not verify are never returned; the read fails or is healed from another copy. | spec §16 |
| INV-7 | GC never deletes an object reachable from a live file, a snapshot, an open-unlinked file or an in-flight carve. | DittoFS GC design |
| INV-8 | Journal replay is idempotent: replaying any prefix twice yields the same state as once. | new |
| INV-9 | Every on-disk structure carries a format version; a binary refuses formats it does not know. | DittoFS v0.34 format v2 lesson |

## 3. Journal (unified WAL)

```mermaid
flowchart LR
  W[VFS mutation] --> R[Record: header{crc32c, len, kind, flags, lsn}<br/>payload{data extent and/or metadata intent}]
  R --> A[Append to active segment<br/>one ordered log, single LSN sequence]
  A --> G{Durability requested?}
  G -- volatile --> OK1[reply]
  G -- local-durable --> GC[Group commit:<br/>batch waiters, one fdatasync per batch]
  GC --> OK2[reply with lsn]
  A --> BG[Background]
  BG --> AP[Apply to metadata view<br/>checkpoint every N MiB/T s]
  BG --> CV[Carve data to chunks<br/>Virtual Object Mode]
  CV --> TR[Truncate journal below<br/>min(checkpoint, drained) lsn]
```

- Segments (format version 3, implemented in `nerofs-journal`, `plan/phase-1/WP-1.2.md` "On-disk format"):
  each segment is a file with an 80-byte header (magic, format stamp, **dataset id**, first lsn,
  checksum-algorithm id 1 = CRC32C, header CRC32C, then a random 8-byte **segment tag** with its own
  CRC32C) followed by records of a 32-byte header (CRC32C, payload length, kind, tag mark, lsn, highest
  durable lsn) and the payload. The CRC of every record starts from the tag, so recovery can tell the records of a segment
  from any other bytes, including file data that clients wrote. Version 2 segments (64-byte header, no
  tag) are still read, and the journal moves to a version 3 segment when it is opened (empty segment)
  or at its next append; an empty last segment with no segment before it takes one record first. After that an
  older server refuses the journal: **there is no downgrade**. The dataset id lives only in the segment header,
  not in each record; the checksum-algorithm id is per segment, not per record (R-1.2-2). Segments
  grow by appending, roll at a size limit and have **no footer and no preallocation yet**: both are
  deferred (R-1.2-5; preallocation is a benchmark question). Planned and not yet implemented: fixed
  segment size *(tune: 64–256 MiB)*, preallocation, `O_DIRECT` optional, a footer (record count, last
  lsn, segment checksum) and a BLAKE3 of the extent once data is carved.
- **One ordered log per dataset with a single LSN sequence.** Parallelism comes from group commit and
  from multiple datasets, not from sharding the log. Sharding of the log may be revisited by ADR after
  benchmarks (owner ruling R7).
- **Metadata intents travel in the same record as data** (size, mtime, ctime, allocation), so a
  single fsync covers both; this removes DittoFS's startup size reconcile.
- Namespace operations (create, link, unlink, rename, setattr, ACL change) are journal records too;
  the metadata engine applies them in lsn order. Rename across directories stays one record in the single log (atomic).
- Recovery: find last valid record (CRC + monotonic lsn), truncate torn tail, fsync the
  truncation, replay from last checkpoint. Bounded by the checkpoint cadence (64 MiB, 50,000 records or 30 s) and the
  backlog (256 MiB or 50,000 records) *(tune)*.
- Device placement: the journal can live on a separate fast device (NVMe/SSD) from bulk data.
- Back-pressure: if the journal is full because draining is blocked (remote store down), writes
  wait up to a deadline and then fail with a no-space error (as DittoFS v0.35 does) — never drop.

## 4. Virtual Object Mode data plane (`ADR-0014`, Implemented local tier in WP-2.1c)

| Stage | Design | Default *(tune)* |
|---|---|---|
| Chunking | Normalized FastCDC on carve (never on the write path), 256-entry gear table derived via BLAKE3 keyed XOF from epoch-invariant **`K_d.cdc`** (public seed when unencrypted); `chunk_policy_id` stored per manifest and chunk | Policy 0: min 1 MiB / avg 4 MiB / max 16 MiB; Policy 1 (small-file): 64 KiB / 256 KiB / 1 MiB; Policy 3: fixed 64 KiB; Policy 4: whole file |
| Carve pass | Once per checkpoint and file (`nerofs-vfs::carve`): all staged edits are folded, then each new byte is written once, with the rest of its 64 KiB block if that is in the local tier. What an edit leaves alone stays a `Slice` of the old chunk; once a file uses less than half of a local chunk, that remainder is written anew too. So a file holds at most about twice its data in local chunks. Everything beyond the new bytes is optional and has to fit: above 7/8 of the tier it is also held to 1 MiB and four times the new bytes for each file and checkpoint, and old chunks are given up already below 3/4 used, so that a collection can free space. New chunks never cross a multiple of 1 MiB, more for files with above 256 GiB of data; blocks grow too once a file has over 2^18 extents | 64 KiB block, 1 MiB window *(tune)* |
| Chunk id (address) | **Ciphertext-addressed**: `BLAKE3-256(NFCE_envelope)` (SHA-256 in FIPS builds). Reveals nothing about plaintext and is verifiable **without any key** (`ADR-0014` D3) | Always on |
| Plaintext tag & dedup | `BLAKE3-keyed(K_d.tag, plaintext)` stored **inside** the `NFCE` ciphertext and in the `K_ds`-encrypted manifest (`M`). Dedup is **off** in Phase 2 (`Q2-07`); prefix `U` (`domain_id ‖ tag`) is reserved for domain-scoped dedup in Phase 5 | Dedup off (`Q2-07`) |
| Compression | Header byte frozen in `NFCE` (`compression = 0` = none only in Phase 2 per `Q2-12`); codecs deferred to Phase 5 | `0` (none, `Q2-12`) |
| Encryption at rest | `NFCE` (84-byte header) with AES-256-GCM via `aws-lc-rs`, fresh 32-byte salt per chunk deriving a unique `(key, nonce)` via HKDF-SHA256 from `K_d.data` (epoch-bound). **Local tier encrypted too.** Journal payloads are decrypted in process during carve, re-chunked under `K_d.cdc`, and re-encrypted with fresh salts (`Q2-30`) | Per dataset (immutable at creation, `ADR-0014` D1) |
| Local pack files (`NFPK`) | Immutable versioned packs (`nerofs-storage::object::pack`): 86-byte header (`NFPK`, stamp, `dataset_id`, `pack_id`, BLAKE3 header hash) + raw `NFCE` envelopes + sorted 48-byte-entry index + 64-byte footer (`NKPF`, BLAKE3 over `index ‖ footer[0..32]`) | Target 16 MiB packs *(tune)* |
| Manifests (`NFMF`) | Stored under `M ‖ ino ‖ 0` (wrapped in `NFMV` under `K_ds.metadata` when encrypted). One above 1 MiB − 8 KiB continues under `M ‖ ino ‖ offset`, in pieces of that size keyed by their offset in the stored value (pieces of 16 MiB, written before, are read and replaced); older versions refuse such a dataset. From 2^20 extents on, a file takes no more edits (`FileTooLarge`): the carve pass keeps files far below that, unless most of their extents are holes. 84-byte header + strictly contiguous `Hole` / `Chunk` extents covering `[0..file_size)` with **zero gaps** (`INV-3`). Keyless BLAKE3 `merkle_root` covers identity and `(offset, len, kind, address)` (`I-01`) | Always on |
| Local tier (`LocalTier`) | Size-bounded pack store (`PackBackend` trait, `FsPackBackend`, `SimObject` with `B-P2-10` kill semantics). When full, returns `ErrorKind::NoSpace` (never drops). Sticky-failed (`INV-2`) on I/O errors | Size-bounded |
| Remote tier | S3-compatible via `RemoteStore` (`crates/nerofs-storage/src/object/remote.rs`), `S3RemoteStore` behind feature `s3` on `object_store =0.14.3` (`rustls` + `aws-lc-rs`, zero OpenSSL/`ring`), `NFRO` 104-byte self-describing footer (`I-04`/`TM-RP-02`), `RemoteBridge`, bounded LRU `ChunkReadCache` + `SeqTracker` prefetch, metadata cursor `W` (`PREFIX_DRAINED`) + `O ‖ pack_id` (`PREFIX_REMOTE_PACK`), `Record::RemoteCommit` (`0x0170`), `Durability::RemoteDurable`, offline mode with `ErrorKind::Unavailable` → `NFS3ERR_JUKEBOX` | Implemented and Tested (`WP-2.2a`) |
| Verification (`INV-6`) | Keyless (scrub/GC/pack read): `BLAKE3(envelope) == address` + pack hashes + manifest `merkle_root`. With key (`ObjectData::read_at`): AEAD open + `(dataset_id, domain_id, key_epoch)` AAD + `keyed_tag(pt) == inner.tag == manifest.tag` + `plain_len`. Always fails closed (`Corrupt`, never zero-fill) | Always on |
| Recovery cursors | Three cursors: `applied`, `K` (checkpoint), and `V` (carved, `PREFIX_CARVED = b'V'`). Checkpoint carves and fsyncs packs **before** committing manifests + `V` (`INV-5`). Recovery replays from `min(K, V) + 1`; journal retires strictly below `min(K, V) + 1` | Always on |

**Known limits of object mode:**

- A file of 2^20 extents or more takes no more edits (`FileTooLarge`). In practice only files made of
  very many small pieces with holes between them get there.
- The manifest of a file is written whole at each checkpoint that finds an edit of it: up to about
  45 MB for a file at the 2^18 to 2^19 extents that random edits lead to.
- What was overwritten, punched or cut off stays inside the old chunk while the file still uses at
  least half of it (any part of it, if the chunk is only on the remote), also through collection and
  drain. It is encrypted like the rest and goes with an erase of its domain.
- The bound of twice the data does not hold for chunks that are only on the remote, nor for
  damaged ones. Files edited while the local tier was more than 7/8 full can be left in small
  pieces, which are joined where a later edit touches their block. Each takes about 250 bytes besides
  its data, so a tier that is nearly full of live data still fills up under small overwrites. Collections
  empty packs of which less than 7/8 is used; with more than about three quarters of live data they may
  find none, and then writes are refused until something is removed. Old chunks that a snapshot or an equal
  file still uses whole count as live data here.
- Versions from before manifests could exceed 16 MiB refuse a dataset with such a manifest and call it
  corrupt. The current version opens it.
- A dataset that an older version could no longer open because of such a file may need more local
  capacity for its first start: each failed start left an unused pack behind.

**Crypto-erase (`ADR-0014`):** Destroying a domain's `K_d` (plus rolling the dataset wrapping-epoch
key `WEK_n` inside the key holder) renders all chunks, names, and symlinks of that domain unreadable
on every tier and in snapshots without relying on physical overwrite. Because chunk addresses are
ciphertext hashes and manifests remain under `K_ds`, keyless GC, scrub, and post-erase purge still
verify and reclaim storage cleanly. *(Residual limits are tracked in `ADR-0014`.)*

## 5. Native File Mode data plane

- Maps one NeroFS inode to one host file; NeroFS metadata keeps the mapping (host inode + device +
  generation + mtime/size fingerprint).
- Writes still go through the journal for ordering and durability, then are applied to the host
  file with `pwrite` + `fdatasync` at the class required.
- **Phase 1 as implemented (WP-1.5, status Implemented; Linux only).** The VFS reaches the plane
  through the `DataStore` trait in `nerofs-vfs` (`create_empty`, `write_at`, `truncate`, `remove`,
  `read_at`, `size`, `sync_dirty`; each mutation takes an `ApplyMode`). `NativeData` is the production
  adapter over the confined plane of WP-1.4; `SimData` (feature `test-util`) simulates power loss per
  4 KiB page for the tests. Phase 1 stores one host file per inode, **named from the inode id alone**
  (R-1.5-6): the file of id `i` is `<lo>/<mid>/<i:016x>`, where `lo` and `mid` are the low and the
  next byte of `i` as two lowercase hex digits (for example `ef/cd/000000000000cdef`); directories are
  created with mode 0700 and files with 0600. The namespace lives only in the metadata engine, so the
  mapping above (host inode, device, fingerprint) is not used yet: the locator is "native by id" and
  sharing an existing host tree in place is a Phase 2 item (R-1.5-17). Writes reach the host file only
  from durable journal records (R-1.5-4). `sync_dirty` runs `fdatasync` on every file written since the
  last checkpoint and then `fsync` on every directory whose entries changed, deepest first; because a
  killed process can leave entries in the page cache that replay then finds already present, the first
  mutation of an id in a process also marks its leaf shard directory, its mid shard directory and the
  root dirty (R-1.5-22). In `Steady` mode a missing host file for a live inode is `Corrupt`; `Recovery`
  mode, used only for an id that the replayed range removes, creates it or accepts the missing file
  (R-1.5-19). Tests: `shard_layout_and_names_stay_inside_the_root` (`crates/nerofs-vfs/src/data_native.rs`),
  `crash_engine_ahead_of_data` and `crash_during_checkpoint` (`crates/nerofs-vfs/src/vfs/tests/crash.rs`).
- Out-of-band change detection: fanotify (Linux, preferred: catches all writers) or inotify
  fallback, plus fingerprint checks on open. Detected external change → invalidate leases/cache,
  bump change attribute, log an audit event.
- Capabilities from the host FS: reflink (`FICLONE` on XFS/Btrfs), snapshots (Btrfs subvolumes, ZFS
  datasets via their CLIs), sparse files (`SEEK_HOLE`/`fallocate`). No NeroFS checksums: integrity
  is the host filesystem's (ZFS/Btrfs) — shown to the admin.
- Path traversal and symlink safety: every host access uses `openat2` with `RESOLVE_BENEATH |
  RESOLVE_NO_MAGICLINKS` (Linux ≥ 5.6) or a verified `O_NOFOLLOW` walk fallback. Implemented in
  WP-1.4 with `RESOLVE_NO_SYMLINKS` added: the plane follows no symlink at all (TM-PT-02), which
  makes both resolvers give the same answer (`plan/phase-1/WP-1.4.md` ruling 6, TM-PT-07).

## 6. Snapshots, versioning, recycle bin

- Virtual Object Mode: snapshots are metadata-level (ADR-0016, WP-2.5c): the first change of a row
  after a snapshot keeps its old bytes under `H`, and GC marks the chunks of the kept manifests. The
  remote drain covers those chunks too: cursor `W` stays back while one has no verified copy.
  Create, list, read-only view, verify, delete and whole-dataset restore exist as a library API;
  no protocol or CLI exposes them yet. Optional immutability: a snapshot can be time-locked (cannot be
  deleted before T, even by admins, unless the dataset key-holder quorum agrees — Phase 6).
- File versioning and recycle bin reuse the same mechanism (per-file version chain, trash
  directory per share with retention policy).
- Native File Mode: delegated to Btrfs/ZFS when present, otherwise unavailable.

## 7. Garbage collection, compaction, reconcile, and scrub

- **GC, compaction, reconcile, and dataset purge (`WP-2.2b`, Implemented and Tested):**
  - Mark-and-sweep keyed by object identity (`pack_id` + `ChunkAddress`) in `Vfs::run_gc`
    (`crates/nerofs-vfs/src/vfs/gc.rs`), in the lock order `drain_lock → turn at the store (RemoteTurns) → mutation`.
    `mutation` is held only while a bounded group of packs is checked again and removed, or its
    `Record::RemoteGc` (`0x0171`) is committed (`INV-7`), so writers do not wait for copies or the store.
    The local tier is swept and compacted first and needs nothing from the store (`WP-2.2c`).
  - Shared `GcHolds` registry (`crates/nerofs-storage/src/object/gc.rs`): open-unlinked hook
    (`WP-2.4a`), chunks written while a collection runs, and RAII `CarveHoldGuard` / `DrainHoldGuard` (per-chunk
    carve guards acquired before `LocalTier::stage_chunk`).
  - Chunks that snapshots keep are read from the engine once per mark (`WP-2.5c` §8). What a snapshot adds after it
    was live at the mark, or was written since, so the checks before a deletion need not read them again.
  - Monotonic grace period (`T-O6`, `DEFAULT_GC_GRACE = 3600 s`) via `Clock::monotonic()`,
    conservatively reset on dataset reopen; `GcTracker::retain_orphans` clears disappeared or
    pinned orphan timestamps.
  - Copy-before-delete compaction (`LocalTier::stage_compacted_pack`, `INV-5`/`INV-6` BLAKE3 check,
    in-memory `chunks` rebuild in `remove_packs`), remote upload + `HEAD`/footer verification before
    `Record::RemoteGc` and before deleting superseded remote packs.
  - In a nearly full store (`Vfs::empty_packs`), packs of which files use less than 7/8 are emptied, the least used
    first: files write the parts they use of partly used chunks anew, the other chunks are copied, and the
    pack is removed. Up to 16 rounds of at most 64 MiB each, as long as each leaves less stored than before. Chunks that
    a snapshot or a hold keeps, that another file uses whole, or whose domain has no key any more are copied
    whole.
  - Remote reconcile lists `packs/<dataset_hex_32>/` (`page_len == 0` pagination termination):
    reclaims `NFRO` orphans after grace, surfaces `reconcile_missing_remote_packs` without silent
    deletion, leaves unrecognized keys untouched.
  - Dataset purge (`Vfs::purge`): purges remote objects first (`Unavailable` offline leaves local
    state intact), then local packs, journal segments (`GroupCommit::purge_all_segments`), and
    metadata KV rows (`TM-XT-02`).
- Scrub: continuous, rate-limited verification of every chunk on every tier; mismatch → heal from
  another copy if one exists, else mark the file range damaged, alert, and fail reads of that range.
- Repair report available via CLI/API (`nerofs storage scrub status`).

## 8. Remote driver interface

Implemented in `crates/nerofs-storage/src/object/remote.rs` (`WP-2.2a`). Async S3 I/O lives inside
`S3RemoteStore` (feature `s3`, `object_store =0.14.3`, `rustls` + `aws-lc-rs`), which owns a single
private single-threaded Tokio runtime thread (`nerofs-s3-rt`, bounded `sync_channel(64)`,
`Q2-21`) and exposes this synchronous contract:

```rust
pub trait RemoteStore: Send + Sync {
    fn caps(&self) -> RemoteCaps;
    fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt>;
    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>>;
    fn get_object(&self, key: &str) -> Result<Vec<u8>>;
    fn head_object(&self, key: &str) -> Result<ObjectMeta>;
    fn delete_object(&self, key: &str) -> Result<()>;
    fn list_objects(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ObjectMeta>>;
    fn health(&self) -> RemoteHealth;
}
```

## 9. Failure behavior summary

| Failure | Behavior |
|---|---|
| Process crash | Replay journal from checkpoint; acknowledged-durable data intact (INV-1) |
| Power loss | Same; `volatile` writes may be lost — clients were told (NFS verifier changes, SMB durable handles reconnect) |
| Journal device lost | Data not yet drained is lost unless `replicated-durable`/`remote-durable` was configured; dataset goes read-only, alert |
| Remote store unavailable | Reads of non-local data fail with a retryable error; writes continue until journal/local tier full, then no-space error |
| A store or its file system is full | The change is refused with a no-space error before it is logged, after the backlog was applied and checkpointed; removing files still works, and the dataset opens again (WP-2.5a, below) |
| Bit rot | Detected by checksum (INV-6), healed or range marked damaged |
| fsync error | Dataset switches to read-only, sticky error (INV-2), admin action required |

**Space admission (WP-2.5a, Implemented; `crates/nerofs-vfs/src/vfs/admit.rs`).** Before a change is
logged, the VFS checks that journal, metadata and data have room for it and for everything logged
and not yet applied.

- Each file system under a store keeps a reserve of 1/16 of its size, at most 64 MiB, and 1/16 of
  its file slots, at most 1 024. Removals and most attribute changes are never refused and may use it.
- In Virtual Object Mode a write needs room for its new bytes and their framing, on the host twice until
  everything is settled. The second time is for a checkpoint that is cut short after its packs were
  written: the next open stores the same edits once more, sealed anew or cut otherwise. This covers one
  such interruption, not several in a row on a disk that stays full.
- Writes there also leave 1/16 of the tier and of the host, at most 64 MiB and at least 20 MiB (or 1/8 if that is
  less), to collections, which have to copy what is still used before they can free a pack. Removals may use
  that room. The host is asked for its size at each write.
- What the carve pass stores beyond the new bytes has to fit when it runs: it takes at most half of what the
  host has left after the reserve, `min_free_bytes`, all changes that wait to be applied, copies of packs under way
  and the new bytes twice, and leaves the room of collections alone. The configured limit of the local tier is
  checked at admission only; data that was acknowledged is always stored, also above the limit.
- Free space is asked from the host at least once a second, and for every change below 1 GiB. Other
  programs and other datasets on the same file system can still take the space in between; then the
  dataset turns read-only as for any store failure. `min_free_bytes` keeps more room for them.
- `space_admission = false` also removes the limit of the local tier.
- The file of the metadata engine does not shrink reliably when rows are removed. On a metadata file
  system of its own that ran full, the room inside the file is used for small rows only, because
  large ones need it in one piece; large extended attributes, access lists and symlink targets are
  refused until the dataset is opened again, which compacts the file. The search for that room, and
  the compaction, read the whole file; the start and the end of a compaction are logged.
- Punches and truncates store no data, but a punch can cut a write that waits in two. They are counted
  and not refused for that; when nothing is left they bring the next checkpoint forward.

