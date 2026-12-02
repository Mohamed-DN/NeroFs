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

- Segments (format version 1, implemented in `nerofs-journal`, `plan/phase-1/WP-1.2.md` "On-disk format"):
  each segment is a file with a 64-byte header (magic, format stamp, **dataset id**, first lsn,
  checksum-algorithm id 1 = CRC32C, header CRC32C) followed by records of a 24-byte header (CRC32C,
  payload length, kind, flags, lsn) and the payload. The dataset id lives only in the segment header,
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
  truncation, replay from last checkpoint. Bounded by checkpoint interval *(tune)*.
- Device placement: the journal can live on a separate fast device (NVMe/SSD) from bulk data.
- Back-pressure: if the journal is full because draining is blocked (remote store down), writes
  wait up to a deadline and then fail with a no-space error (as DittoFS v0.35 does) — never drop.

## 4. Virtual Object Mode data plane

| Stage | Design | Default *(tune)* |
|---|---|---|
| Chunking | FastCDC content-defined chunking on carve, not on the write path | min 1 MiB / avg 4 MiB / max 16 MiB (DittoFS values, to re-measure; small-file shares may use 256 KiB avg) |
| Chunk id | BLAKE3-256 of plaintext (dedup key) when dedup is enabled; random id otherwise to avoid confirmation-of-file attacks across tenants | dedup **off** by default, per-dataset opt-in |
| Integrity | BLAKE3 over stored bytes, verified on every read from any tier | always on |
| Compression | zstd (level *tune*) or lz4, skipped if it does not save ≥ 10 % | per dataset |
| Encryption at rest | AEAD per chunk (AES-256-GCM via a vetted provider, or XChaCha20-Poly1305), per-dataset data keys wrapped by a key-encryption key from a KMS/secret store; **local tier encrypted too** (DittoFS encrypts remote only) | per dataset |
| Packing | chunks packed into blocks for the remote tier to limit object count | 4–16 MiB blocks |
| Local tier | block files on local disk; LRU by access with pinning for snapshots and "keep local" shares | size-bounded |
| Remote tier | S3-compatible (AWS, RustFS, Ceph RGW, OCI, MinIO-compatible), via one driver trait; Ceph RADOS native later if measured useful | — |
| Read path | cache → local tier → remote ranged GET → verify → (optionally) hydrate; sequential prefetch | — |

Crypto-erase: deleting a dataset (or a file with per-file keys, Phase 6) destroys its keys, so
remote copies become unreadable even before GC (idea taken from OCI FSS per-file keys).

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

- Virtual Object Mode: snapshots are metadata-level (copy-on-write manifests + a snapshot epoch);
  chunk references are held by GC. Optional immutability: a snapshot can be time-locked (cannot be
  deleted before T, even by admins, unless the dataset key-holder quorum agrees — Phase 6).
- File versioning and recycle bin reuse the same mechanism (per-file version chain, trash
  directory per share with retention policy).
- Native File Mode: delegated to Btrfs/ZFS when present, otherwise unavailable.

## 7. Garbage collection and scrub

- Mark-and-sweep keyed by remote object identity, with holds (snapshots, open-unlinked, in-flight
  carve), a grace period *(tune: ≥ 1 h)* and per-remote serialization (DittoFS design kept).
- Scrub: continuous, rate-limited verification of every chunk on every tier; mismatch → heal from
  another copy if one exists, else mark the file range damaged, alert, and fail reads of that range.
- Repair report available via CLI/API (`nerofs storage scrub status`).

## 8. Remote driver interface (sketch)

```rust
// Illustrative interface sketch, not final API.
#[async_trait::async_trait]
pub trait RemoteStore: Send + Sync {
    fn caps(&self) -> RemoteCaps; // ranged reads, conditional put, object lock, storage classes
    async fn put_block(&self, id: &BlockId, body: Bytes, opts: PutOpts) -> Result<PutReceipt, RemoteError>;
    async fn get_range(&self, id: &BlockId, range: Range<u64>) -> Result<Bytes, RemoteError>;
    async fn delete_block(&self, id: &BlockId) -> Result<(), RemoteError>;
    async fn list_blocks(&self, after: Option<BlockId>, limit: u32) -> Result<Vec<BlockMeta>, RemoteError>;
    async fn health(&self) -> Health;
}
```

## 9. Failure behavior summary

| Failure | Behavior |
|---|---|
| Process crash | Replay journal from checkpoint; acknowledged-durable data intact (INV-1) |
| Power loss | Same; `volatile` writes may be lost — clients were told (NFS verifier changes, SMB durable handles reconnect) |
| Journal device lost | Data not yet drained is lost unless `replicated-durable`/`remote-durable` was configured; dataset goes read-only, alert |
| Remote store unavailable | Reads of non-local data fail with a retryable error; writes continue until journal/local tier full, then no-space error |
| Bit rot | Detected by checksum (INV-6), healed or range marked damaged |
| fsync error | Dataset switches to read-only, sticky error (INV-2), admin action required |
