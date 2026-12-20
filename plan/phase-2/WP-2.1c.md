# WP-2.1c — Virtual Object Mode data plane, local tier, FastCDC, 3 recovery cursors

- Step: 2.1 (`plan/phase-2/PHASE-2-PLAN.md` §2.2)
- Branch: `wp-2.1c-object-plane`
- Tags: `integrity`
- Gates: G1, G2 (independent integrity & security review), G3, **G4**, G5
- Owner rulings bound here: `Q2-07`, `Q2-12`, `Q2-30`, `ADR-0014` D2–D5, `B-P2-10`, `B-P2-13`

## 1. Goal
Implement the Virtual Object Mode data plane and size-bounded local pack tier (`nerofs-storage::object`
and `nerofs-vfs::data_object`), seeded FastCDC content-defined chunking (`K_d.cdc`), versioned `NFPK`
local pack files, `NFMF` chunk manifests with explicit holes (`INV-3`) and keyless Merkle roots
(`I-01`), fail-closed read verification (`INV-6`), three recovery cursors (`applied`, `K`
checkpoint, `V` carved) with journal retirement strictly below `min(K, V)`, plus `B-P2-10`
(`SimData` kill writeback fidelity) and `B-P2-13` (non-sparse max-file-size probe guard).

Compression writes byte `0` (`CompressionAlg::None`) only (`Q2-12`). Dedup is off (`Q2-07`); the
`(domain_id, tag)` index prefix `U` remains reserved. Carve decrypts journal payloads in process,
re-chunks under `K_d.cdc`, and re-encrypts each chunk into a fresh `NFCE` envelope with a fresh
32-byte salt (`Q2-30`).

## 2. Frozen wire layouts

### 2.1 FastCDC seeded gear table (`nerofs_core::crypto::derive_gear_table`, `nerofs_storage::object::cdc`)
- Gear table: 256 little-endian `u64` entries derived via `blake3::Hasher::new_keyed(seed)` XOF
  output (2048 bytes).
- Unencrypted datasets use `unkeyed_tag(b"nerofs-fastcdc-unencrypted-v1")`.
- Encrypted datasets seed from `K_d.cdc` (epoch-invariant per `ADR-0014` D2).
- `ChunkPolicy` IDs (`u16`):
  - `0` — `DefaultFastCdc` (min 1 MiB, avg 4 MiB, max 16 MiB)
  - `1` — `SmallFileFastCdc` (min 64 KiB, avg 256 KiB, max 1 MiB)
  - `2` — `TestSmallFastCdc` (min 4 KiB, avg 16 KiB, max 64 KiB; tests)
  - `3` — `FixedBlock` (fixed size, default 64 KiB)
  - `4` — `WholeFile` (single chunk up to `MAX_ENVELOPE_PAYLOAD`)

### 2.2 Local Pack File (`NFPK`, `nerofs_storage::object::pack`)
- `PACK_FORMAT`: `min_version = 1`, `max_version = 1`, `known_ro_compat = 0`, `known_incompat = 0`.
- **Header (86 bytes, BE)**:
  `magic "NFPK"(4) | stamp(26) | dataset_id(16) | pack_id(8) | header_hash(32 = BLAKE3(bytes[0..54]))`.
- **Body**: concatenated raw `NFCE` chunk envelopes.
- **Index**: `entry_count(u32)` + sorted 48-byte entries:
  `address(32) | offset(u64) | length(u32) | flags(u32 = 0)`.
  Entries must be strictly sorted by `address`, non-overlapping, `length > 0`, and bounded inside
  `[PACK_HEADER_LEN, index_offset)`.
- **Footer (64 bytes at EOF)**:
  `magic "NKPF"(4) | version(u16 = 1) | flags(u16 = 0) | pack_id(8) | index_offset(8) | index_len(4) | entry_count(4) | index_hash(32 = BLAKE3(index_bytes || footer[0..32]))`.
- Reads verify `chunk_address(envelope) == address` before returning bytes (`INV-6`).

### 2.3 Chunk Manifest (`NFMF`, `nerofs_storage::object::manifest`)
- Stored under metadata prefix `M ‖ ino[8] ‖ offset[8]` (`offset = 0` for the single-segment v1
  manifest; wrapped in `NFMV` under `K_ds.metadata` on encrypted datasets).
- **Header (84 bytes, BE)**:
  `magic "NFMF"(4) | version(u16 = 1) | flags(u16 = 0) | hash_alg(u8 = 1) | tag_alg(u8 = 1) | chunk_policy_id(u16) | inode(u64) | generation(u32) | domain_id(16) | file_size(u64) | extent_count(u32) | merkle_root(32)`.
- **Extent entry**:
  - Common prefix: `file_offset(u64) | plain_len(u32) | kind(u8)` (13 bytes).
  - `kind = 0` (`Hole`): no extra bytes.
  - `kind = 1` (`Chunk`): `address(32) | tag(32) | key_epoch(u32)` (68 bytes).
- **Total coverage invariant (`INV-3`)**: extents must be strictly contiguous with no gaps or
  overlaps covering `[0..file_size)`, `plain_len > 0`, and `merkle_root` must match the keyless
  BLAKE3 commitment over `(inode, generation, domain_id, file_size)` and each extent's
  `(file_offset, plain_len, kind_byte, address_or_zeros)` (`I-01`).

### 2.4 Third recovery cursor (`V`, `nerofs_metadata::schema`)
- Metadata key `PREFIX_CARVED = b'V'` holds an 8-byte big-endian `u64` carved LSN (`V`).
- Absent `V` defaults to `K` (backward compatible with Native File Mode datasets).
- Invariant: `V <= applied`.
- Recovery replays from `min(K, V) + 1`.
- Checkpoint carves and fsyncs packs **before** updating manifests and `V` (`INV-5`), then retires
  journal segments strictly below `min(K, V) + 1`.

## 3. Acceptance criteria
1. Full operation set passes `T-P1` and `T-C1` on `ObjectData<SimObject>` (encrypted & unencrypted).
2. `INV-3`, `INV-4`, `INV-6`: explicit holes return zeros; unproven/corrupt/missing ranges or chunks
   fail closed with `Corrupt` (never zero-fill).
3. `T-K1` corruption smoke test covers every corruption kind (pack header/index/footer/envelope,
   truncated pack, deleted pack, manifest Merkle/NFMV tamper, swapped chunk address/tag).
4. Bounded `LocalTier` enforces capacity with `ErrorKind::NoSpace` (never drops).
5. 3-cursor test proves journal segments are NOT retired below `min(K, V)` and replay converges.
6. `B-P2-10` (`SimData` and `SimObject` clear per-process dirty sets on kill) and `B-P2-13`
   (non-sparse `probe_max_file_size` guard) covered by unit tests.
7. `Q2-30` carve test proves pack envelopes have fresh salts distinct from journal `NFCE` envelopes.
8. Fuzz targets `pack_index` and `manifest_extents` pass 60 s smoke with 0 crashes.
9. `docs/STORAGE_ENGINE_DESIGN.md` §4 rewritten from `ADR-0014`.
