# G2 Integrity & Security Review — WP-2.1c (Virtual Object Mode Data Plane, Local Tier, FastCDC, 3 Recovery Cursors)

- Date: 2026-12-20
- Branch: `wp-2.1c-object-plane` (vs `main` `bd7f7eb`)
- Reviewer: Independent read-only integrity reviewer (`research` subagent `057d91b1-8c74-4c6b-bf1b-24d5b4db632d`)
- Verdict: **PASS WITH FINDINGS** → **All Critical/Important and applicable Minor findings resolved & re-verified**

## 1. Summary

No Critical issues were found. Five Important findings (`I-1..I-5`) and eight Minor items (`M-1..M-8`)
were reported against the initial WP-2.1c implementation. `I-1`, `I-2`, `I-3`, `I-5`, and applicable
Minors (`M-2`, `M-3`, `M-4`, `M-5`, `M-6`, `M-8` lowercase pack filenames, plus `#[cfg]` import
gates in `tier.rs`) were fixed locally and re-verified across the full test suite, `io-uring`,
release `vfs::tests::object`, policy scripts, `cargo deny` (root + `fuzz/`), and both 60 s
libFuzzer targets with **0 warnings** and **0 crashes**. `I-4` was verified as already handled by
the `overlay` + `rebuild` read path.

## 2. Findings and Dispositions

| ID | Severity | Location | Finding | Disposition |
|---|---|---|---|---|
| I-1 | Important | `crates/nerofs-vfs/src/data_object.rs` (`apply_edit_to_manifest`, `PendingEdit::Truncate`) | `.unwrap_or_default()` silently truncated chunk plaintext when shorter than `keep` instead of failing closed with `ErrorKind::Corrupt` (`INV-3`/`INV-6`). | **Fixed.** Replaced with `.ok_or_else(|| Error::new(ErrorKind::Corrupt, ...))?`. |
| I-2 | Important | `crates/nerofs-vfs/src/data_object.rs` (`ObjectData::write_at`) | `self.tier.used_bytes().unwrap_or(0)` swallowed lock-poison errors as `0`, and `projected` omitted minimum `NFCE`/`NFPK` framing overhead. *(Note: `Vfs::write` logs before the applier enforces `NoSpace`; `object_local_tier_capacity_backpressure_nospace` verifies fail-closed `NoSpace` on `apply_pending()` and same-cap reopen plus recovery convergence at higher cap.)* | **Fixed.** Propagated `self.tier.used_bytes()?` and added `(HEADER_LEN + INNER_HEADER_LEN + AEAD_TAG_LEN + PACK_ENTRY_LEN) as u64` to `projected`. Front-end admission/drain back-pressure arrives with the remote tier in `WP-2.2a`. |
| I-3 | Important | `crates/nerofs-vfs/src/data_object.rs` (`read_manifest_slice`, `read_verified_full_chunk`) | `read_verified_full_chunk` looked up `hdr.key_epoch` from the untrusted chunk envelope instead of the manifest extent's `key_epoch`, and neither path explicitly asserted `opened.header.key_epoch == expected_epoch`. | **Fixed.** Passed `expected_epoch: KeyEpoch` into `read_verified_full_chunk`, derived subkeys from `expected_epoch` directly, and asserted `opened.header.key_epoch == expected_epoch` in both read paths. |
| I-4 | Important | `crates/nerofs-vfs/src/vfs/recovery.rs` (`open_read_only`) | Reviewer noted `open_read_only` loads manifests at `V` and replays `(min(K, V), last]` into metadata `overlay` only. | **Verified safe (no change needed).** `Vfs::read` calls `rebuild(&*self.inner.data, ov.data_of(ino), ...)`, which overlays uncarved `Create`/`Write`/`Truncate` records on top of committed manifests at `V`. No binary in Phase 2.1c sets an unknown `ro_compat` bit. |
| I-5 | Important | `crates/nerofs-storage/src/object/tier.rs` (`SimObject`) | `SimObject::sync_dir()` published un-fsynced pack data into `durable` without requiring `sync_pack()`. | **Fixed.** Separated `data_dirty`, `data_synced`, `dir_dirty_packs`, and `dir_dirty` (all cleared on both `ProcessKill` and `PowerLoss` per `B-P2-10`); `sync_dir()` only publishes packs previously flushed by `sync_pack()`. Added `sim_object_sync_dir_without_sync_pack_does_not_persist_pack_data`. |
| M-1 | Minor | `crates/nerofs-vfs/src/data_object.rs` (`space`) | `space()` can double-count bytes during an in-flight `sync_dirty()` carve because `st.staged_bytes` is cleared after `tier.sync()`. | **Accepted (note).** Conservative over-report only (never admits over capacity); tracked for `WP-2.2a` accounting polish. |
| M-2 | Minor | `crates/nerofs-vfs/src/data_object.rs` (`sync_dirty`) | `sync_dirty()` skipped setting `st.failed = true` when `staged_res` returned `ErrorKind::Corrupt`. | **Fixed.** Set `st.failed = true` unconditionally on any `staged_res` error. |
| M-3 | Minor | `crates/nerofs-storage/src/object/manifest.rs` (`Manifest::decode`) | Unknown `chunk_policy_id` values above `4` were accepted on decode. | **Fixed.** Rejected `chunk_policy_id > 4` with `ErrorKind::UnsupportedFormat`. |
| M-4 | Minor | `crates/nerofs-storage/src/object/tier.rs` (`LocalTier::open`, `flush_locked`) | `saturating_add(1)` on `next_pack_id` could theoretically reuse `u64::MAX`. | **Fixed.** Switched both sites to `checked_add(1)` returning `ErrorKind::NoSpace` (setting `st.failed = true` before writing in `flush_locked`). |
| M-5 | Minor | `crates/nerofs-vfs/src/data_object.rs` (`apply_edit_to_manifest`, `PendingEdit::Write`) | Overlay copy used unchecked `w_rel + bytes.len()` and silently skipped on `None`. | **Fixed.** Used `checked_add` and returned `ErrorKind::Corrupt` on `None`. |
| M-6 | Minor | `crates/nerofs-storage/src/object/pack.rs` (`parse_pack_index`) | Direct callers of `parse_pack_index` with `entry_count == 0` did not check `index_offset >= PACK_HEADER_LEN`. | **Fixed.** Added explicit `footer.index_offset < PACK_HEADER_LEN as u64` check inside `parse_pack_index`. |
| M-7 | Minor | `crates/nerofs-storage/src/object/{pack,manifest}.rs` | `compute_index_hash` and `compute_merkle` allocate a temporary `Vec<u8>` instead of streaming BLAKE3. | **Deferred (note).** Avoiding the allocation requires exposing a streaming helper in `nerofs-core` (no direct `blake3` dep in `nerofs-storage`); tracked for perf tuning. |
| M-8 | Minor | `crates/nerofs-storage/src/object/tier.rs`, `pack.rs`, `native.rs`, `data_object.rs`, `recovery.rs` | Small polish notes: uppercase hex in `parse_pack_filename`, `.nfpk.tmp` cleanup, `fstat` handle reuse in `native.rs`, carving discarded pre-`CreateEmpty` writes, multi-domain manifest cross-check against `I` records, unencrypted `ChunkAddress` coalescing, `PackBuilder::sealed_size` checked math. | **Partially fixed.** Restricted `parse_pack_filename` to lowercase ASCII hex (`0-9a-f`); remaining items noted for `WP-2.2a`/future hardening. |

Also gated `BTreeSet` and `Arc` imports in `crates/nerofs-storage/src/object/tier.rs` with
`#[cfg(any(test, feature = "test-util"))]` to eliminate unused-import warnings in release/fuzz builds.

## 3. Checklist Confirmations

- `INV-3` (total extent coverage `[0..file_size)`, explicit holes, no zero-fill on missing/corrupt ranges): **PASS**.
- `INV-4` / `INV-5` (packs fsynced before manifest/`V` commit, atomic commit of `K`+`M`+`V`, journal retirement strictly below `min(K, V) + 1`): **PASS**.
- `INV-6` (`BLAKE3(envelope) == address` on every read, dataset/domain/epoch/AEAD/tag binding, encrypted/unencrypted mode confusion refused, manifest inode vs KV key check): **PASS**.
- `INV-8` / `INV-9` (`NFPK` header/footer and `NFMF` header stamps, versions, flags, `chunk_policy_id`, reserved bits): **PASS**.
- `Q2-07` / `Q2-12` / `Q2-30` (dedup off, `CompressionAlg::None` only, `K_d.cdc` re-chunk & fresh 32-byte salt on carve): **PASS**.
- `B-P2-10` (`SimData` and `SimObject` per-process dirty sets cleared on kill/power loss; POSIX `sync_pack` vs `sync_dir` separation; recovery re-dirtying of pending unlinks) and `B-P2-13` (non-sparse `probe_max_file_size` guard): **PASS**.
- 3-cursor recovery (`applied`, `K`, `V`; absent `V` defaults to `K`; `K <= applied`, `V <= applied`; `replay_floor = min(K, V)`): **PASS**.
- Zero `unsafe` outside `crates/nerofs-storage/src/uring.rs`; `B-P2-04` allows strictly scoped to `FsPackBackend`; SPDX headers on all 184 files: **PASS**.

## 4. Post-Fix Verification Evidence (`nerofs-lab`)

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS** (0 warnings)
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS** (0 warnings)
- `cargo test --workspace --locked`: **788 passed, 0 failed**
  - `nerofs-advisor`: 124 (30 + 33 + 43 + 18)
  - `nerofs-api`: 0
  - `nerofs-core`: 93 (incl. `derive_gear_table`)
  - `nerofs-journal`: 56
  - `nerofs-metadata`: 41 (39 + 2 crash_replay)
  - `nerofs-nfs`: 107 (79 + 28 wire)
  - `nerofs-security`: 27 (19 + 7 gate + 1 property)
  - `nerofs-server`: 69 (2 + 4 + 18 + 16 + 4 + 3 + 14 + 8)
  - `nerofs-storage`: 63 (incl. `bp213_*`, `fastcdc_*`, `pack_*`, `manifest_*`, `local_tier_*`, `sim_object_sync_dir_without_sync_pack_does_not_persist_pack_data`)
  - `nerofs-vfs`: 208 (incl. `bp210_*` and 7 `vfs::tests::object::*`)
- `cargo test -p nerofs-storage --features io-uring --locked`: **80 passed, 0 failed**
- `NEROFS_VFS_IO_BACKEND=uring cargo test -p nerofs-vfs --features io-uring --lib vfs::tests::real --locked`: **7 passed, 0 failed**
- `cargo test --release -p nerofs-vfs --lib vfs::tests::object --locked`: **7 passed, 0 failed** (0.03 s)
- Policy scripts: `check-headers: 184 files OK`, `check-unsafe: OK (174 files, 1 allow-listed)`, `check-crate-graph: OK (10 crates)`
- `cargo deny check` (root & `fuzz/`): `advisories ok, bans ok, licenses ok, sources ok`
- Nightly libFuzzer smoke (`-max_total_time=60 -rss_limit_mb=768`, **0 crashes**, **0 compiler warnings**):
  - `pack_index`: **3,170,821 runs** in 61 s (`cov: 121`, `ft: 128`, `51,980 exec/s`, `rss: 420Mb`)
  - `manifest_extents`: **3,034,333 runs** in 61 s (`cov: 203`, `ft: 285`, `49,743 exec/s`, `rss: 389Mb`)
