# G2 Security & Integrity Review — WP-2.1b (Formats v2, Journal `B-P2-01`, VFS Records v3)

- Date: 2026-12-20
- Branch: `wp-2.1b-formats-v2` (vs `main` `4c70449`)
- Reviewer: Independent read-only security reviewer (`research` subagent `792cf7b7-88a4-4366-8254-7ee5607ba20d`)
- Verdict: **PASS WITH FINDINGS** → **All Critical/Important and applicable Minor findings resolved & re-verified**

## 1. Summary

No Critical vulnerabilities were found. Three Important findings (`I-1`, `I-2`, `I-3`) and seven Minor
findings (`M-1..M-7`) were reported before freezing the v2/v3 wire layouts. All Important findings
and `M-1`, `M-2`, `M-4`, `M-5`, `M-7` (plus two Informational items) were fixed locally and
re-verified across the full test suite, `io-uring`, release `v2` tests, policy scripts, `cargo deny`
(root + `fuzz/`), and 6 × 60 s libFuzzer targets with **0 crashes**.

## 2. Findings and Dispositions

| ID | Severity | Location | Finding | Disposition |
|---|---|---|---|---|
| I-1 | Important | `crates/nerofs-vfs/src/record.rs` (`encode_rename`/`decode_rename`) | Cross-domain `Rename` sealed `dst_name` under `dst_dir_inode.domain_id`, but decoded `dst_name` before `dst_dir_inode` using `src_dir`'s outer domain ID. | **Fixed.** Reordered v3 `Rename` wire format so `src_dir_inode` and `dst_dir_inode` precede `dst_dir`/`dst_name`. Added `v3_cross_domain_rename_round_trip_and_outer_header_consistency`. |
| I-2 | Important | `crates/nerofs-vfs/src/record.rs` (`decode`) | Outer 22-byte header `(domain_id, key_epoch)` was bound into `NFMV` AAD, but not cross-checked against decoded body fields (also caught by `vfs_record_v2_decode` fuzz target on unencrypted `Alloc`). | **Fixed.** Enforced `record_domain_and_epoch(&record) == (domain_id, key_epoch)` right after `validate(&record)?` for all 11 variants (including `Write` → `NFCE` transitivity). |
| I-3 | Important | `crates/nerofs-journal/src/journal.rs` (`has_proven_durable_witness`) | Unbounded fallback CRC32C scan permitted `O(segment_bytes * MAX_PAYLOAD)` CPU DoS; unencrypted payloads could theoretically craft a non-cryptographic CRC32C witness. | **Fixed.** Capped fallback CRC32C scan budget at `2 * bytes.len()` bytes with early break and documented the CRC32C threat model (encrypted datasets are authenticated by AES-256-GCM). |
| M-1 | Minor | `crates/nerofs-journal/src/journal.rs` (`Replay::step`) | `scan()` enforced `known_durable_lsn` monotonicity, but `Replay::step` did not. | **Fixed.** Added `prev_known_durable` tracking to `Replay` and return `ErrorKind::Corrupt` on regression. |
| M-2 | Minor | `crates/nerofs-vfs/src/vfs/recovery.rs` (`Vfs::open`) | `default_domain` was not cross-checked against `DatasetCrypto::default_domain()` on open. | **Fixed.** Verified `default_domain` against both stored `FormatRecord` and empty-engine `INIT`, returning `ErrorKind::InvalidConfig` on mismatch. |
| M-3 | Minor | `crates/nerofs-metadata/src/schema_crypto.rs`, `crates/nerofs-vfs/src/record.rs` | Intermediate decrypted `Vec<u8>` buffers are dropped without explicit zeroization (`aead_open` already zeroizes on failure; `SecretKey` zeroizes on drop). | **Deferred (note).** `zeroize` is not yet a direct dependency of `nerofs-metadata`/`nerofs-vfs`; tracked for follow-up hardening. |
| M-4 | Minor | `crates/nerofs-metadata/src/schema.rs`, `crates/nerofs-vfs/src/vfs/overlay.rs` | Encrypted symlink `NFDV` envelope length was not checked against `NFDV_HEADER_LEN + size + AEAD_TAG_LEN` in `InodeRecord::decode` or `pt.len() == inode.size` in `overlay::get_inode`. | **Fixed.** Added both exact-length checks returning `ErrorKind::Corrupt` on mismatch. |
| M-5 | Minor | `crates/nerofs-metadata/src/schema.rs`, `crates/nerofs-vfs/src/record.rs` | `INCOMPAT_ENCRYPTED_META` without `INCOMPAT_NAMES_ENCRYPTED` was accepted even though `FormatRecord::is_encrypted()` treats bit 0 as full encryption. | **Fixed.** Rejected asymmetric `INCOMPAT_ENCRYPTED_META` / `INCOMPAT_NAMES_ENCRYPTED` bits in both `schema.rs` and `record.rs`. |
| M-6 | Minor | `crates/nerofs-metadata/src/schema_crypto.rs`, `schema.rs` | `u16::try_from(...).unwrap_or(u16::MAX)` in encoders (unreachable via validated constructors). | **Accepted (note).** Unreachable via validated paths; constructors reject lengths > `MAX_NAME` / `MAX_SYMLINK_TARGET`. |
| M-7 | Minor | `crates/nerofs-journal/src/tests/recovery.rs`, `fuzz/fuzz_targets/vfs_record_v2_decode.rs` | Missing `B-P2-01` corrupt-`lsn` / cross-segment regression tests, cross-domain `Rename` test, and encrypted decode-back assertion in `vfs_record_v2_decode`. | **Fixed.** Added `bp201_corrupt_lsn_and_known_durable_regression_are_refused`, `v3_cross_domain_rename_round_trip_and_outer_header_consistency`, and encrypted decode-back `assert_eq!` in `vfs_record_v2_decode.rs`. |

Informational updates applied: updated stale `B-P2-01` doc comment in `crates/nerofs-vfs/src/vfs/recovery.rs`, added `format.is_encrypted() == crypto.is_some()` check in `record::encode` for `Record::Init`, and bound `key_epoch` directly inside `meta_aad_key(kind, domain_id, key_epoch)` (discovered by `v3_encrypted_tamper_and_crc_covers_inode_id`).

## 3. Checklist Confirmations

- Journal v2 32-byte header, CRC32C coverage (`4..32 + payload_len`), `known_durable_lsn < lsn`, monotonicity in both `scan` and `Replay::step`, `Q2-15` v1 refusal: **PASS**.
- `NFMV`/`NFDV`/`NFCE` magic/version/alg/reserved checks, salt/nonce uniqueness, key separation (`K_ds.metadata`, `K_d.name`, `K_d.data`), AAD completeness, 32-byte name zero-padding validation, `SecretKey`/`DatasetCrypto` redacted `Debug`: **PASS**.
- Keyed-hash `D` keys (`BLAKE3-keyed(K_d.name, name)`), 16 distinct prefixes, `PC-4` cookie-order readdir stability, reserved kind range `0x0110..=0x017F` (`UnsupportedFormat`): **PASS**.
- Downgrade & mode-mismatch refusal (`FormatRecord::is_encrypted() == crypto.is_some()`, `default_domain`, `FLAG_ENCRYPTED`, `NFCE` `AeadAlg`, `target_encrypted`, outer-header consistency): **PASS**.
- `Q2-09` log redaction verified (`erase_log_redaction` + audit of `tracing::` calls): **PASS**.
- `B-P2-04` clippy bans enforced identically in `nerofs-journal`, `nerofs-metadata`, and `nerofs-vfs` (allows strictly scoped to OS/test seams): **PASS**.
- Zero `unsafe` outside `crates/nerofs-storage/src/uring.rs`; zero panics in production code; SPDX headers present on all 175 files: **PASS**.

## 4. Post-Fix Verification Evidence (`nerofs-lab`)

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS** (0 warnings)
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS** (0 warnings)
- `cargo test --workspace --locked`: **769 passed, 0 failed**
  - `nerofs-advisor`: 124 (30 + 33 + 43 + 18)
  - `nerofs-api`: 0
  - `nerofs-core`: 92
  - `nerofs-journal`: 56 (incl. `v1_segment_format_is_refused` and `bp201_*`)
  - `nerofs-metadata`: 41 (39 + 2 crash_replay)
  - `nerofs-nfs`: 107 (79 + 28 wire)
  - `nerofs-security`: 27 (19 + 7 gate + 1 property)
  - `nerofs-server`: 69 (2 + 4 + 18 + 16 + 4 + 3 + 14 + 8)
  - `nerofs-storage`: 53 (pool)
  - `nerofs-vfs`: 200 (incl. `v2::*`, `state::tests::*`, `crash::*`, `prop::*`, `real::*`)
- `cargo test -p nerofs-storage --features io-uring --locked`: **70 passed, 0 failed**
- `NEROFS_VFS_IO_BACKEND=uring cargo test -p nerofs-vfs --features io-uring --lib vfs::tests::real --locked`: **7 passed, 0 failed**
- `cargo test --release -p nerofs-vfs --lib vfs::tests::v2 --locked`: **8 passed, 0 failed** (incl. `encrypted_v2_crash_recovery_sweep`: 24 crash points in 0.06 s)
- Policy scripts: `check-headers: 175 files OK`, `check-unsafe: OK (165 files, 1 allow-listed)`, `check-crate-graph: OK (10 crates)`, `shellcheck scripts/*.sh`: exit 0
- `cargo deny check` (root & `fuzz/`): `advisories ok, bans ok, licenses ok, sources ok`
- Nightly libFuzzer smoke (`-max_total_time=60 -rss_limit_mb=768`, **0 crashes**):
  - `schema_v2_value`: **3,247,615 runs** in 61 s (`cov: 1129`, `ft: 1363`, `53,239 exec/s`, `rss: 396Mb`)
  - `vfs_record_v2_decode`: **536,192 runs** in 61 s (`cov: 826`, `ft: 900`, `8,790 exec/s`, `rss: 406Mb`)
  - `journal_segment_v2`: **297,338 runs** in 61 s (`cov: 754`, `ft: 1656`, `4,874 exec/s`, `rss: 399Mb`)
  - `journal_record`: **3,864,834 runs** in 61 s (`cov: 110`, `ft: 118`, `63,357 exec/s`, `rss: 400Mb`)
  - `journal_recover`: **259,219 runs** in 61 s (`cov: 908`, `ft: 1607`, `4,249 exec/s`, `rss: 419Mb`)
  - `vfs_record_decode`: **3,321,149 runs** in 61 s (`cov: 898`, `ft: 941`, `54,445 exec/s`, `rss: 395Mb`)
