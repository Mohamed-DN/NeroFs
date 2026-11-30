# NeroFS — Metadata Engine Design

> Status: **Proposed** (Phase 0, 2026-11-29). Update 2026-11-30: the Phase 1 spike chose **redb 5**
> (ADR-0004, amendment 2026-11-30, `plan/phase-1/reports/metadata-engine-spike.md`). The engine contract that was
> implemented (WP-1.3a) is the ordered KV + applied LSN of `crates/nerofs-metadata/src/engine.rs`;
> the trait sketch in §2 is superseded by it.

## 1. What metadata holds

Per dataset: inodes (attrs, generation, link count, allocation), directory entries (name → inode,
plus a **casefolded secondary index** for case-insensitive profiles), ACLs, xattrs/EAs/named
streams, chunk manifests and block locators (Virtual Object Mode), host-file mapping (Native File
Mode), snapshot epochs and holds, quotas and usage counters, persisted protocol state (durable
handles, NFSv4 client records, lock reclaim info), GC state, journal checkpoint LSN.

Catalog (control plane, one per server): shares, datasets, backends, users/groups (local),
identity-provider config, policies, keys metadata (wrapped keys only), jobs, adapter settings.
**Decision:** the catalog uses the same engine and the same backup mechanism as dataset metadata
(DittoFS has three stores — Badger, GORM SQLite/Postgres, and remote — which complicates DR;
`UPSTREAM_CODE_ANALYSIS.md` §10.2).

## 2. Engine contract

```rust
// Illustrative sketch; final API in Phase 1.
pub trait MetadataEngine: Send + Sync + 'static {
    type Txn<'a>: MetadataTxn where Self: 'a;
    /// Read-only snapshot transaction (consistent view).
    fn read(&self) -> Result<Self::Txn<'_>, MetaError>;
    /// Single writer per dataset keyspace (the journal applier); catalog keys are written by the
    /// control plane through a separate transaction path.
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

A conformance suite (`nerofs-metadata/tests/conformance`) runs against every engine: namespace
operations, rename cycles, hard links, readdir pagination with concurrent mutation, xattr limits,
crash at random points then replay, and format-version refusal.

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
