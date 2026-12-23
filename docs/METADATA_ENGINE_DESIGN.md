# NeroFS — Metadata Engine Design

> Status: **Proposed** (Phase 0, 2026-11-29); the parts below marked "Implemented" were built in Phase 1 and Phase 2.
> Update 2026-11-30: the Phase 1 spike chose **redb 5** (ADR-0004, amendment 2026-11-30, owner review
> pending, `plan/phase-1/reports/metadata-engine-spike.md`). **Implemented in Phase 1 / Mini-Beta / Phase 2 WP-2.1b:** the engine
> contract (ordered KV + applied LSN, `crates/nerofs-metadata/src/engine.rs`), `BatchEngine`, the
> redb engine, the in-memory reference engine and the key-value conformance suite, and **schema v2**
> of §3 (`crates/nerofs-metadata/src/schema.rs` and `schema_crypto.rs`, with `NFMV`/`NFDV` AEAD
> envelopes, keyed-hash `D` keys, domain table `T`, casefold index `C`, xattrs `X`, ACLs `A`, and reserved
> prefixes `M`/`S`/`Q`/`P`/`U`).
> **Implemented in WP-2.5a:** usage counters and limits (`Q`, §3.6).
> Snapshots (rows `S` and `H`, WP-2.5c) are implemented for the object plane as a library API.
> **Not implemented:** the catalog, `backup_to`, chunk locators.
> The trait sketch in §2 is superseded by the implemented contract.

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

## 3. Key layout (KV engines — Schema v2, Implemented in WP-2.1b)

All integers are big-endian. Every decoder consumes its input exactly (trailing bytes are
`Corrupt`). Golden-byte tests live in `nerofs-metadata::schema` and `nerofs-metadata::schema_crypto`.
Datasets formatted with schema v1 (Phase 1 or MB-3) are **refused** with
`ErrorKind::UnsupportedFormat` and a message directing the operator to copy data out and recreate;
there is no in-place upgrade (`Q2-15`).

### 3.1 Prefix table

| Prefix | Key | Value | Status |
|---|---|---|---|
| `F` | (none) | `FormatRecord` (58 bytes): `stamp[26]` + `dataset_id[16]` + `default_domain[16]` | Active (v2) |
| `N` | (none) | `u64` inode-id reservation limit (ids below it are never reissued, R-1.5-8) | Active (v2) |
| `K` | (none) | `u64` data-synced LSN (last checkpoint, separate from engine applied LSN `L`, R-1.5-5) | Active (v2) |
| `E` | (none) | `u64` boot counter, bumped with a checkpoint commit at every writable open (R-MB3-14) | Active (v2) |
| `T` | `domain_id[16]` | `DomainRecord` (40 bytes): version, kind (`Dataset`/`Directory`/`File`), state, reserved, `key_epoch`, `parent_domain`, `create_lsn`, `erase_lsn` | Active (v2) |
| `I` | `ino[8]` | `InodeRecord` v2 (121-byte fixed header + optional target / create verifier / label) | Active (v2) |
| `D` | `parent[8]` ‖ `name` (plain) or `BLAKE3-keyed(K_d.name, "D" ‖ parent ‖ name)[32]` (encrypted) | `Dirent` (17 bytes: `child[8]`, `type[1]`, `cookie[8]`) or `EncryptedDirent` (`child[8]`, `type[1]`, `cookie[8]`, `NFDV` name envelope) | Active (v2) |
| `R` | `parent[8]` ‖ `cookie[8]` | `CookieEntry` (`child[8]`, `type[1]`, plain `name`) or `EncryptedCookieEntry` (`child[8]`, `type[1]`, `NFDV` name envelope); drives `readdir` in cookie order (`PC-4`) | Active (v2) |
| `C` | `parent[8]` ‖ `casefold(name)` or `BLAKE3-keyed(K_d.name, "C" ‖ parent ‖ casefold(name))[32]` | canonical name bytes, or an `NFDV` name envelope sealed for this row (for case-insensitive lookup) | Active (WP-2.4b) |
| `X` | `ino[8]` ‖ `ns[1]` ‖ `name` or `BLAKE3-keyed(K_d.name, "X" ‖ ino ‖ ns ‖ name)[32]` | xattr value (bounded per inode) | Active (WP-2.4a) |
| `A` | `ino[8]` | ACL v1 (NFSv4 ACE list, ≤ 128 ACEs, `crates/nerofs-metadata/src/acl.rs`), sealed as `NFMV` on encrypted datasets; the first row sets `INCOMPAT_ACL = 1 << 3` in `F` | Active (WP-2.4c) |
| `M` | `ino[8]` ‖ `offset[8]` | one piece of the manifest of the file, `offset` counted in the stored value (Virtual Object Mode) | Active (WP-2.1c) |
| `S` | (none), or `snapshot_id[8]`, with a sub-row per erase domain | restore state; snapshot record with hold fields; domain roots (`crates/nerofs-metadata/src/snapshot.rs`) | Active (WP-2.5c) |
| `H` | `snapshot_id[8]` ‖ original key | stored bytes of that key before its first change after the snapshot, or an "absent" marker; never re-sealed (ADR-0016) | Active (WP-2.5c) |
| `L` | `kind[1]` ‖ erase id `[8]` or `domain_id[16]` | `EraseJob`, the receipt of an erase; or the root directory of a domain (`crates/nerofs-metadata/src/erase.rs`), sealed as `NFMV`. `INCOMPAT_ERASE_DOMAINS = 1 << 5` in `F` | Active (WP-2.5d) |
| `Q` | `row_kind[1]` ‖ `subject_id[8]` | `QuotaUsage` or `QuotaLimits` (32 bytes each, `crates/nerofs-metadata/src/quota.rs`), sealed as `NFMV` on encrypted datasets; `INCOMPAT_QUOTA = 1 << 4` in `F` while accounting is on (§3.6) | Active (WP-2.5a) |
| `P` | `protocol_kind[1]` ‖ `key` | persisted protocol state (durable handles, NFSv4 clients) | Reserved (Phase 3/5) |
| `U` | `domain_id[16]` ‖ `tag[32]` | domain-scoped dedup index (`ADR-0014` D5, `Q2-07`) | Reserved (WP-2.1c/2.2) |
| `J` | `kind[1]` ‖ `key` | later state that nothing else can rebuild (§3.7) | Reserved (3A.4) |
| `Y` | `kind[1]` ‖ `key` | later indexes that a scan can rebuild (§3.7) | Reserved (3A.4) |

### 3.2 Format stamp and feature bits

- `SCHEMA_FORMAT`: `min_version = 2`, `max_version = 2`,
  `known_ro_compat = RO_COMPAT_SNAPSHOTS (1 << 0)`, set by the first snapshot and never cleared,
  `known_incompat = INCOMPAT_ENCRYPTED_META (1 << 0) | INCOMPAT_NAMES_ENCRYPTED (1 << 1)`.
- `INCOMPAT_NAMES_ENCRYPTED` without `INCOMPAT_ENCRYPTED_META` is rejected as `Corrupt`.
- Unknown `incompat` bits refuse open (`UnsupportedFormat`); unknown `ro_compat` bits force
  `Access::ReadOnly` (and `Vfs::open` enters read-only replay mode).
- `FormatRecord::is_encrypted()` MUST equal `crypto.is_some()` at open (`ADR-0014` D1).

### 3.3 `InodeRecord` v2 (121-byte fixed header)

```text
version(1)=2 | file_type(1) | flags(2) | mode(4) | uid(4) | gid(4) | size(8) | nlink(4) |
generation(4) | change(8) | parent(8) | atime(12) | mtime(12) | ctime(12) | btime(12) |
domain_id(16) | key_epoch(4) | locator(1) | target_len(2) | label_len(2)
```

Optional tails follow in order: symlink target (plaintext or `NFDV` when `FLAG_ENCRYPTED_TARGET` is
set), optional I-29 label (`FLAG_LABEL`), 8-byte create verifier (`FLAG_VERIFIER`), and device numbers
(`FLAG_RDEV`).

- `FileType`: `Regular = 1`, `Directory = 2`, `Symlink = 3`, `Fifo = 4`, `Socket = 5`.
- `Locator`: `None = 0`, `NativeById = 1`, `Inline = 2`, `ObjectManifest = 3`.
- `flags`: `FLAG_VERIFIER (1 << 0)`, `FLAG_LABEL (1 << 1)`, `FLAG_OBJECT_LOCATOR (1 << 2)`,
  `FLAG_ENCRYPTED_TARGET (1 << 3)`, `FLAG_RDEV (1 << 4)`.

### 3.4 Cryptographic value envelopes (`NFMV` and `NFDV`)

- **`NFMV` (dataset metadata value AEAD envelope, `Q2-14`)**:
  `magic "NFMV"(4) | ver=1(1) | alg(1) | reserved=0(2) | salt[32] | ciphertext || tag[16]`.
  AAD = `header[40] || dataset_id[16] || kv_key`.
- **`NFDV` (domain name and symlink AEAD envelope, `Q2-02`, `ADR-0014` D6 and addendum A1)**:
  `magic "NFDV"(4) | ver=2(1) | alg(1) | pad_bucket(1) | reserved=0(1) | key_epoch(4) | salt[32] | ciphertext || tag[16]`.
  AAD = `header[44] || dataset_id[16] || domain_id[16] || context_bytes`.
  - Directory names use `K_d.name`, `pad_bucket = 32` (`u16` length prefix + name + zero-padding to
    a multiple of 32 bytes; non-zero or non-minimal padding is rejected as `Corrupt`). Their
    context names the place of the envelope (integers big-endian):
    - `D` row and its `R` row, which share one envelope:
      `'D' | parent(8) | child(8) | type(1) | cookie(8)`;
    - `C` row: the whole row key, `'C' | parent(8) | keyed_hash(32)`;
    - name inside a journal record: `'J' | parent(8)`.
  - A lookup opens the name envelope of the `D` row and compares the name with the requested one;
    `readdir`, scans and index rebuilds open the `R` row with the cookie of its key. A row whose
    child, type, cookie or key changed is `Corrupt`.
  - Symlink targets use `K_d.data`, `pad_bucket = 0` (exact bytes), and `context = ino_be[8]`.
  - Version 1 bound a directory name to its parent only. It is refused with `UnsupportedFormat`.
- `alg` selects how the 32 `salt` bytes give the AES-256-GCM key and nonce (`ADR-0014` addendum A3):
  - `2`, written for `NFMV` and directory names: XAES-256-GCM. The salt is a random 24-byte nonce
    followed by 8 zero bytes (anything else there is `Corrupt`). The keys are `K_ds.rows` (HKDF
    label `nerofs-dataset-meta-xaes-v1`) and `K_d.name_rows` (`nerofs-domain-name-xaes-v1`).
  - `1`, written for symlink targets and xattrs and still read everywhere: HKDF-SHA256 over a random
    32-byte salt, `derive_labeled_aead(&K_ds.metadata, &salt, b"nerofs-meta-val-v2")` for `NFMV`.
  - Any other value is `UnsupportedFormat`. `alg` is authenticated, and the two use separate keys.
- Encrypted `D` keys store `BLAKE3-keyed(K_d.name, name)[32]`. Readdir scans `R‖parent` in cookie
  order (the post-image `change` of the parent plus one, minimum 3), so cursors remain stable under
  concurrent mutation even when directory keys are keyed hashes (`PC-4`).

*(Superseded history: Phase 1 schema v1 wrote `F`/`N`/`K`/`I` (99 B)/`D` (plain name); MB-3 added
symlinks, create verifiers, `R` cookies, and `E` boot epoch. Both are refused by schema v2 binaries
per `Q2-15`.)*

Casefolding uses Unicode full case folding with a fixed Unicode version recorded in the dataset
format (changing it is a format migration). Normalization (NFC vs NFD, macOS clients) policy is in
`PROTOCOL_COMPATIBILITY.md`.

### 3.6 Quota rows (`Q`, WP-2.5a)

`row_kind` is 0 for the dataset, 1 for a uid and 2 for a gid; bit 7 marks the limits of the same
subject. Usage and limits never share a row: usage follows the namespace, limits are policy.

- Every inode counts as 1 inode and, for a regular file, its logical size, plus the names and values of
  its extended attributes. It counts for the dataset, its uid and its gid, once whatever the link count.
- A record that changes a counter is logged inside `CHARGED` (`0x0142`) with the new usage rows, so
  rows and inode are committed together. Apply computes the rows again and refuses a difference as
  `Corrupt`; it does not enforce limits, because an acknowledged record must always apply.
- `SET_QUOTA_ACCOUNTING` (`0x0140`) switches the counting on or off and recounts; `SET_QUOTA`
  (`0x0141`) stores or removes limits.

### 3.7 Room for later features (plan 3A.4)

Nothing below is written today. The table fixes where each thing goes, so that two features never take the
same place, and says how a dataset gets it later without being converted. A server that does not know
an item must refuse the dataset or open it read-only, and must not change it.

| Later feature | Where | How an existing dataset gets it | A server without it |
|---|---|---|---|
| Version of a file's contents alone (sync, previous versions) | Inode record: flag bit 5 and an 8-byte tail after `rdev` | Written with the next change of the contents. Without the tail the contents version is `change`, which only errs on the side of "changed" | `incompat` bit 6: refuses |
| Dataset incarnation (16 random bytes, new after every restore, of a snapshot or of a backup; not the `restore_epoch` counter in the snapshot rows) | `J`, kind 1 | Made when it is first needed. A restored backup brings the old value along inside the metadata, so `nerofs-backup restore` must leave a mark in the directory that makes the server renew it at the next open | `incompat` bit 7: refuses |
| Original place of a trashed file; position of an incremental backup; results of repeated requests | `J`, kinds 2, 3 and 4 | Rows appear with use | `incompat` bit 7: refuses |
| List of changes; parents of a file; links | `Y`, kinds 1, 2 and 3 | Built by a scan when switched on, dropped when switched off | `ro_compat` bit 1: opens read-only, because its changes would not reach the index |
| Replace the contents and keep the id; copy by reference | Journal kinds `0x0180` to `0x018F` | A new record | Refuses with "unknown VFS record kind", and keeps the journal |
| Who made a change, and over which protocol | Journal payload version 5 (plain) and 6 (encrypted, the caller inside the sealed part) | New records only; older ones say nothing | Refuses with "unsupported VFS record payload version", and keeps the journal |

Rules for whoever builds one of them:

- Set the feature bit in the same transaction as the first row, as ACLs, quotas and snapshots do.
- A row that holds a name, a path or a person is sealed in an encrypted dataset, with the key of the erase
  domain if it speaks about a file in one. Otherwise an erase leaves it behind.
- `J` and `Y` are outside snapshots. What a restored snapshot must bring back with a file belongs in the
  inode record or an extended attribute.
- `B`, manifest flag bit 0 and extent kind 2 belong to scrub (WP-2.5b). Snapshot records already have their origin
  and how long to keep them.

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
