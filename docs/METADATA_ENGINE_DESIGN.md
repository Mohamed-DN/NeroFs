# NeroFS — Metadata Engine Design

> Status: **Proposed** (Phase 0, 2026-11-29); the parts below marked "Implemented" were built in Phase 1.
> Update 2026-11-30: the Phase 1 spike chose **redb 5** (ADR-0004, amendment 2026-11-30, owner review
> pending, `plan/phase-1/reports/metadata-engine-spike.md`). **Implemented in Phase 1:** the engine
> contract (ordered KV + applied LSN, `crates/nerofs-metadata/src/engine.rs`), `BatchEngine`, the
> redb engine, the in-memory reference engine and the key-value conformance suite, and the schema v1
> key layout of §3 for the VFS records (`crates/nerofs-metadata/src/schema.rs`). **Not implemented:**
> the catalog, `backup_to`, snapshots, quotas, ACL and xattr records, chunk locators. The trait sketch
> in §2 is superseded by the implemented contract.

## 1. What metadata holds

Per dataset: inodes (attrs, generation, link count, allocation), directory entries (name → inode,
plus a **casefolded secondary index** for case-insensitive profiles), ACLs, xattrs/EAs/named
streams, chunk manifests and block locators (Virtual Object Mode), host-file mapping (Native File
Mode), snapshot epochs and holds, quotas and usage counters, persisted protocol state (durable
handles, NFSv4 client records, lock reclaim info), GC state, journal checkpoint LSN.

Catalog (control plane, one per server): shares, datasets, backends, users/groups (local),
identity-provider config, policies, keys metadata (wrapped keys only), jobs, adapter settings.
**Decision:** the catalog uses the same engine type and the same backup mechanism as dataset metadata,
in its own engine instance and journal (one writer per instance, R-1.3-2)
(DittoFS has three stores — Badger, GORM SQLite/Postgres, and remote — which complicates DR;
`UPSTREAM_CODE_ANALYSIS.md` §10.2).

## 2. Engine contract

```rust
// Illustrative sketch; final API in Phase 1.
pub trait MetadataEngine: Send + Sync + 'static {
    type Txn<'a>: MetadataTxn where Self: 'a;
    /// Read-only snapshot transaction (consistent view).
    fn read(&self) -> Result<Self::Txn<'_>, MetaError>;
    /// Single writer per dataset keyspace (the journal applier). Catalog keys must not be written
    /// through a second transaction path on the same engine instance: that would break the
    /// single-writer rule and the applied-LSN compare-and-set (R-1.3-2). The catalog (Phase 4)
    /// goes through the journal applier or uses its own engine instance.
    fn write(&self) -> Result<Self::Txn<'_>, MetaError>;
    /// Durably record that all journal records <= lsn are applied.
    fn checkpoint(&self, lsn: Lsn) -> Result<(), MetaError>;
    fn checkpoint_lsn(&self) -> Result<Lsn, MetaError>;
    fn format_version(&self) -> FormatVersion;
    fn backup_to(&self, sink: &mut dyn BackupSink) -> Result<BackupManifest, MetaError>;
}
```

Because the journal is the source of durability (`STORAGE_ENGINE_DESIGN.md` §3), the engine does
**not** need to fsync on every transaction: it is a materialized view that must be crash-consistent
at checkpoints. This widens the engine choice and makes engines swappable (rebuild by replay).

A conformance suite runs against every engine. **Implemented:** `crates/nerofs-metadata/src/conformance.rs`, a key-value level suite (14 checks plus `run_reopen` for clean-reopen persistence: visibility, rollback, ranges and paging, snapshot isolation, the applied LSN with compare-and-set, key and value limits, binary keys, the single-writer rule). Namespace operations, rename cycles, readdir with concurrent mutation and crash-then-replay are not engine-level checks: they live in the VFS tests (`crates/nerofs-vfs`) and in `crates/nerofs-metadata/tests/crash_replay.rs` (journal replay under SIGKILL), and format-version refusal in the engine's own tests. Hard links, xattr limits and a conformance suite at the namespace level come with Phase 2 (step 2.4).

## 3. Key layout (KV engines)

| Prefix | Key | Value |
|---|---|---|
| `I` | inode id (u64 BE) | inode record (versioned, serde/bincode-style fixed schema) |
| `D` | parent inode + name bytes | child inode + type |
| `C` | parent inode + casefold(name) | name bytes (for case-insensitive lookup; uniqueness enforced in `mixed`/`windows` profiles) |
| `X` | inode + xattr namespace + name | value (bounded, e.g. 256 KiB total per inode as DittoFS v0.34) |
| `A` | inode | ACL (NFSv4-style ACE list) |
| `M` | inode + offset | chunk locator list (segment-held, not one big value — DittoFS v0.34 lesson) |
| `S` | snapshot id | epoch, holds |
| `Q` | quota subject | limits + usage |
| `P` | protocol + key | persisted protocol state (durable handles, NFSv4 clients) |

**Schema version 1 as implemented (MB-3 extension below) (WP-1.5 §2, `nerofs-metadata::schema`; status Implemented).** All
integers are big-endian. Version 1 writes only five prefixes; the others above stay reserved.

| Prefix | Key | Value |
|---|---|---|
| `F` | (none) | format stamp (26 bytes) + dataset id (16 bytes); refused if newer, an unknown `incompat` bit refuses the open, an unknown `ro_compat` bit opens read-only |
| `N` | (none) | `u64` inode-id reservation limit: ids below it may have been handed out and are never reissued (R-1.5-8) |
| `K` | (none) | `u64` data-synced LSN: the native data plane is durable up to this LSN, which is the last checkpoint (R-1.5-5) |
| `I` | inode id (`u64`) | inode record, 99 bytes, version 1: type (regular or directory), mode, uid, gid, size (file: bytes; directory: entry count), nlink (file 1; directory 2 + subdirectories), generation, change counter, parent (directories; 0 for files), four timestamps, locator tag (none for a directory, native-by-id for a file) |
| `D` | parent id (`u64`) + name bytes | child id (`u64`) + type (`u8`), the same type byte as the inode, so `readdir` needs no inode fetch |

The entries of directory `p` are the keys in `[D‖p, D‖(p+1))`, so a `range` scan returns them in name
byte order; the readdir cursor is the last name returned (exclusive start). `K` is separate from the
engine's applied LSN `L`: `L` moves with every `Lazy` commit, `K` only with a checkpoint, and recovery
replays the data plane from `K + 1` and the engine from `L + 1`. Every decoder consumes its input
exactly (trailing bytes are `Corrupt`). Golden-byte tests live in `nerofs-metadata::schema`.

**MB-3 extension (`plan/mini-beta/WP-MB3.md` §3, Implemented).** The `F` stamp of a new dataset has `incompat` bit 1 and a binary refuses a dataset without it (`UnsupportedFormat`, no upgrade). Version 1 of the inode record gains the symlink type (3) with locator tag 2 (inline: the body is the target, 1..=4 096 bytes, the record is 99 + n bytes) and an optional 8-byte create-verifier tail (flag bit 0, regular files only). The layout is the one WP-2.1b's inode v2 carries, so the later move is a re-encoding. Two keys change or appear:

| Prefix | Key | Value |
|---|---|---|
| `D` | parent id + name bytes | child id (`u64`) + type (`u8`) + cookie (`u64`), 17 bytes |
| `R` | parent id + cookie (`u64`) | child id (`u64`) + type (`u8`) + name: the cookie index, so `readdir` scans `R‖p` in cookie order and a removal knows the key to delete |
| `E` | (none) | `u64` boot counter, bumped with a checkpoint commit at every writable open (the `Vfs::epoch()` high bits) |

The cookie of an entry is the post-image `change` of its directory plus one (at least 3) and is stored in the journal record, so replay is deterministic. Journal kinds `0x010A` (symlink) and `0x010B` (link) are new; the other record layouts carry the cookies and the survivor image of a name removal. The readdir cursor of the Phase 1 paragraph above is replaced by the cookie.

Casefolding uses Unicode full case folding with a fixed Unicode version recorded in the dataset
format (changing it is a format migration). Normalization (NFC vs NFD, macOS clients) policy is in
`PROTOCOL_COMPATIBILITY.md`.

## 4. Candidate engines (spike plan)

| Engine | For | Against | Spike question |
|---|---|---|---|
| redb 5 (pure Rust, CoW B-tree, ACID) | No C toolchain; simple; MVCC readers | single writer; write amplification of CoW on large values | Small-file create/rename storm throughput with one writer fed by the journal applier |
| RocksDB (rust-rocksdb, C++) | Proven for metadata at scale; tunable; good range scans | C++ build, cross-compile burden, compaction tuning | Same, plus p99 under compaction |
| SQLite (rusqlite, bundled C) | Best crash-safety record and tooling; ad-hoc queries for admin/search | single writer; SQL overhead for hot paths | Same, with WAL mode and prepared statements |
| fjall 3 (pure Rust LSM) | Rust-native LSM | younger | Included if time allows |
| PostgreSQL (sqlx) | Operators who want external DB; future multi-node catalog | network latency on hot path | Not in the spike; optional engine in Phase 6 (restores a DittoFS-removed capability) |

Spike acceptance (ADR-0004): workload = 1 M files across 10 k directories created, stat'ed,
renamed and deleted by 64 concurrent clients through the journal applier; measure throughput,
p99, disk usage, recovery time after kill -9, and binary size/build time. Pick the engine that
meets the target with the lowest operational risk; ties go to pure Rust.

## 5. High availability path (Phase 6, not designed yet)

Replicate the **journal** (not the engine) with Raft (openraft): the leader appends, followers
apply into their own engine. Snapshots of the engine bootstrap new followers. This keeps the
single-node design intact and avoids a distributed KV dependency (DittoFS planned TiKV but never
implemented it).
