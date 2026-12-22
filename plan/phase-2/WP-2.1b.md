# WP-2.1b — Metadata schema v2, journal v2 (`B-P2-01`), VFS records v3

- Step: 2.1 (`plan/phase-2/PHASE-2-PLAN.md` §2.2)
- Branch: `wp-2.1b-formats-v2`
- Tags: `integrity`, `security`
- Gates: G1, G2 (independent security & integrity review), G3, **G4**, G5
- Owner rulings bound here: `Q2-02`, `Q2-09`, `Q2-13`, `Q2-14`, `Q2-15`, `Q2-23`, `ADR-0014` D6 & D10

## 1. Goal
Freeze and implement the v2 on-disk formats for the journal (with `B-P2-01` known-durable LSN witness
protection), metadata schema (encrypted values under `K_ds`, keyed-hash encrypted directory names
under `K_d.name`, domain table, reserved Phase 2 prefixes), and VFS journal records (payload version
3 carrying `domain_id`, `key_epoch`, `NFCE` write envelopes, `NFDV` names/symlinks, and `NFMV`
metadata bodies), plus `B-P2-04` determinism clippy bans across all deterministic crates.

No in-place upgrade from v1 / MB-3 datasets (`Q2-15`): older formats are refused with
`ErrorKind::UnsupportedFormat` and a message directing the operator to copy data out and recreate.

## 2. Frozen wire layouts

### 2.1 Journal segment v2 (`crates/nerofs-journal/src/format.rs`)
- Segment header: 64 bytes big-endian (`MAGIC` `"NEROJRNL"`, `FormatStamp` v2 `min=2, max=2`,
  `dataset_id[16]`, `first_lsn u64`, `checksum_alg u8 = 1`, `reserved u8 = 0`, `crc32c u32`).
- Record header: **32 bytes** big-endian:
  ```text
  crc32c(4) | payload_len(4) | kind(2) | flags(2) | lsn(8) | known_durable_lsn(8) | reserved(4)
  ```
  - `crc32c` covers bytes `4..32 + payload_len` (including `lsn`, `known_durable_lsn`, and payload).
  - Invariant: `known_durable_lsn < lsn` (enforced on encode and decode).
  - Monotonicity: within replay/scan, `known_durable_lsn` never decreases.
- **`B-P2-01` witness scan**: when `Journal::open` encounters a decode error or incomplete record in
  the last segment at `(corrupt_pos, corrupt_lsn)`, it scans forward for any valid CRC-verified
  record with `r.lsn > corrupt_lsn` and `r.known_durable_lsn >= corrupt_lsn`. If found, the journal
  fails with `ErrorKind::Corrupt` **without truncating** the segment.

### 2.2 Metadata schema v2 (`crates/nerofs-metadata/src/schema/`)
- `SCHEMA_FORMAT`: `min_version = 2`, `max_version = 2`, `known_ro_compat = 0`,
  `known_incompat = INCOMPAT_ENCRYPTED_META (1<<0) | INCOMPAT_NAMES_ENCRYPTED (1<<1)`.
  - `INCOMPAT_NAMES_ENCRYPTED` without `INCOMPAT_ENCRYPTED_META` is `Corrupt`.
- `FormatRecord` (58 bytes): `stamp[26] | dataset_id[16] | default_domain[16]`.
- Prefixes:
  - `F` — `FormatRecord` (58 bytes)
  - `N` — inode-id reservation limit (`u64`)
  - `K` — data-synced LSN (`u64`)
  - `E` — boot epoch (`u64`)
  - `T` ‖ `domain_id[16]` — `DomainRecord` (40 bytes: version, kind, state, reserved, key_epoch, parent_domain, create_lsn, erase_lsn)
  - `I` ‖ `ino[8]` — `InodeRecord` v2 (121-byte fixed header + optional inline/encrypted target + optional create verifier + optional I-29 label)
  - `D` ‖ `parent[8]` ‖ `name` (plain) or `BLAKE3-keyed(K_d.name, name)[32]` (encrypted) — `Dirent` / `EncryptedDirent`
  - `R` ‖ `parent[8]` ‖ `cookie[8]` — `CookieEntry` / `EncryptedCookieEntry`
  - `C` ‖ `parent[8]` ‖ `casefold` / `BLAKE3-keyed(K_d.name, casefold)[32]` (reserved for WP-2.4b)
  - `X` ‖ `ino[8]` ‖ `ns[1]` ‖ `name` / `hash[32]` (reserved for WP-2.4a)
  - `A` ‖ `ino[8]` (reserved for WP-2.4c)
  - `M` ‖ `ino[8]` ‖ `offset[8]` (reserved for WP-2.1c)
  - `S` ‖ `snapshot_id[8]` (reserved for WP-2.5c)
  - `Q` ‖ `subject_kind[1]` ‖ `subject_id[8]` (reserved for WP-2.5a)
  - `P` ‖ `protocol_kind[1]` ‖ `key` (reserved for Phase 3/5)
  - `U` ‖ `domain_id[16]` ‖ `tag[32]` (reserved dedup index per ADR-0014 D5 / Q2-07)
- `InodeRecord` v2 (121-byte fixed header):
  - `version(1)=2 | file_type(1) | flags(2) | mode(4) | uid(4) | gid(4) | size(8) | nlink(4) | generation(4) | change(8) | parent(8) | atime(12) | mtime(12) | ctime(12) | btime(12) | domain_id(16) | key_epoch(4) | locator(1) | target_len(2) | label_len(2)`.
  - `FileType`: `Regular=1`, `Directory=2`, `Symlink=3`, `Fifo=4`, `Socket=5`.
  - `Locator`: `None=0`, `NativeById=1`, `Inline=2`, `ObjectManifest=3`.
  - `flags`: `FLAG_VERIFIER (1<<0)`, `FLAG_LABEL (1<<1)`, `FLAG_OBJECT_LOCATOR (1<<2)`, `FLAG_ENCRYPTED_TARGET (1<<3)`.
- `NFMV` (dataset metadata value AEAD envelope):
  - `magic "NFMV"(4) | ver=1(1) | alg=1(1) | reserved=0(2) | salt[32] | ciphertext || tag[16]`.
  - Key/nonce: `derive_labeled_aead(&dataset_subkeys.metadata, &salt, b"nerofs-meta-val-v2")`.
  - AAD: `header[40] || dataset_id[16] || kv_key`.
- `NFDV` (domain-encrypted name / symlink envelope):
  - `magic "NFDV"(4) | ver=1(1) | alg=1(1) | pad_bucket(1) | reserved=0(1) | key_epoch(4) | salt[32] | ciphertext || tag[16]`.
  - Key/nonce: `derive_labeled_aead(subkey, &salt, label)`.
  - AAD: `header[44] || dataset_id[16] || domain_id[16] || context_bytes`.
  - Names use `pad_bucket = 32` (`u16` plaintext length + name + zero-padding to multiple of 32 bytes; zero-pad validated on open). Symlinks use `pad_bucket = 0` (exact bytes).

> Replaced in part by addendum A1 of ADR-0014: `NFDV` is now version 2 and encrypted record payloads
> are version 4, with more bound fields. Section 2 describes what this package delivered.

### 2.3 VFS record payload v3 (`crates/nerofs-vfs/src/record.rs`)
- Outer 22-byte header: `version(1)=3 | flags(1) (bit 0 = encrypted) | domain_id[16] | key_epoch[4]`.
  - All 22 bytes are authenticated via `meta_aad_key(kind, domain_id, key_epoch)` and cross-checked on decode with `record_domain_and_epoch(&record) == (domain_id, key_epoch)`.
  - `Rename` encodes `src_dir_inode` and `dst_dir_inode` before `dst_dir`/`dst_name`, so cross-domain renames always open `dst_name` with the destination domain's key.
- Downgrade/mismatch refused: encrypted flag must match `crypto.is_some()`, `INCOMPAT_ENCRYPTED_META` and `INCOMPAT_NAMES_ENCRYPTED` must both be set together, and `default_domain` must match `DatasetCrypto::default_domain()`.
- `Write.data` carried inside an `NFCE` chunk envelope (`AeadAlg::Aes256GcmHkdfSha256` when encrypted, `AeadAlg::None` when unencrypted).
- When encrypted, names in records are `NFDV`-sealed under the owning parent's `K_d.name`, symlink targets are `NFDV`-sealed under `K_d.data`, and the record body is `NFMV`-sealed under `K_ds.metadata` (AAD = `dataset_id || kind_be || domain_id`).
- Reserved kind ranges (`PHASE-2-PLAN.md` §6 rule 1):
  - `0x0110..=0x011F` WP-2.4a
  - `0x0120..=0x012F` WP-2.4b
  - `0x0130..=0x013F` WP-2.4c
  - `0x0140..=0x014F` WP-2.5a
  - `0x0150..=0x015F` WP-2.5c
  - `0x0160..=0x016F` WP-2.5d
  - `0x0170..=0x017F` WP-2.2a/2.2b

## 3. Acceptance criteria
1. Golden-byte tests for every v2 key and value (journal, schema, record).
2. Newer versions and unknown `incompat` bits refused (`UnsupportedFormat`); v1 datasets refused with copy-out message; unknown `ro_compat` opens read-only.
3. Full Phase 1 + MB-3 operation set passes `T-P1` and `T-C1` on v2 datasets (encrypted and unencrypted).
4. `B-P2-01`: flipped bit in an acknowledged record past the engine's applied LSN returns `Corrupt` without truncating the segment.
5. `PC-4`: readdir cursors remain stable under concurrent mutation with keyed-hash order.
6. Fuzz targets `schema_v2_value`, `vfs_record_v2_decode`, `journal_segment_v2` (plus updated `journal_record`, `journal_recover`, `vfs_record_decode`) pass smoke fuzzing with 0 crashes.
7. `erase_log_redaction`: zero names or file content in logs at `info` and above for encrypted datasets (`Q2-09`).
8. `docs/METADATA_ENGINE_DESIGN.md` §3 rewritten for v2; `B-P2-04` clippy bans enforced in `nerofs-journal`, `nerofs-metadata`, and `nerofs-vfs`.
