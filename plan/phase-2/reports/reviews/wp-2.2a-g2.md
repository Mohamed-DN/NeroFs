# WP-2.2a — G2 Security & Integrity Review

- **Work package:** `WP-2.2a` — Remote tier (S3 driver `Q2-21`, drain, `remote-durable`, offline mode, read cache/prefetch, `I-04` `NFRO`, `TM-RP-02`, `B-P2-05`)
- **Branch:** `wp-2.2a-remote-tier`
- **Reviewer:** Independent G2 security & integrity review subagent (`9dcb6c29-534e-402e-9950-e426920fbf8c`)
- **Date:** 2026-12-20 / 2026-12-21
- **Verdict:** All Critical, Important, and applicable Minor findings resolved and re-verified on `nerofs-lab`.

## Findings and Dispositions

### Critical

| # | Finding | Disposition |
|---|---|---|
| C1 | Premature `RemoteCatalog::insert` inside `drain_sealed_packs` could silently drop pack 1 on a later pack 2 failure before the journal commit persisted `O ‖ pack_id` and `W`. | **Fixed.** Removed catalog mutation from `drain_sealed_packs`. The catalog is now updated strictly via `DataStore::commit_remote_packs` after `Record::RemoteCommit` commits in `apply_batch` (and reloaded in `recovery.rs`). Added regression test `multi_pack_partial_drain_failure_never_drops_first_pack` in `crates/nerofs-vfs/src/vfs/tests/remote.rs`. |

### Important

| # | Finding | Disposition |
|---|---|---|
| I2 | Concurrent `drain_remote` could race; `check_preconditions` lacked `drained_lsn <= lsn`, monotonicity (`drained_lsn >= current_W`), and conflicting `O ‖ pack_id` overwrite refusal; recovery lacked post-replay `drained <= last`. | **Fixed.** Added `Inner::drain_lock`; updated `check_preconditions(..., lsn, ...)` to enforce `drained_lsn <= lsn`, `drained_lsn >= current_W`, and identical `O` metadata on overwrite; enforced `drained <= last` post-replay in `recovery.rs`. |
| I3 | `S3RemoteStore::healthy` latch permanently blocked `Durability::RemoteDurable` after cooldown elapsed. | **Fixed.** `RemoteBridge::is_available()` now delegates to `HealthGate::allow_request()` so probes resume automatically after the cooldown window. |
| I4 | `handle_list` lacked pagination cycle detection and memory caps against a malicious or buggy S3 endpoint. | **Fixed.** Added `visited: BTreeSet` cycle detection, `MAX_LIST_PAGES = 10_000`, and incremental `sort_by` + `truncate(limit)`. |
| I5 | Clarify ranged-read `BLAKE3` verification vs full-pack `verify_remote_pack` (`TM-RP-02`) separation. | **Fixed (documented).** Documented explicitly that ranged GETs verify the addressed chunk's ciphertext `BLAKE3` digest (`INV-6`), while full-pack `verify_remote_pack` validates the `NFRO` footer and pack framing against rollback (`TM-RP-02`). |
| I6 | `map_os_err` mapped permanent S3 errors to `ErrorKind::Unavailable`. | **Fixed.** Added explicit mappings for `PermissionDenied`/`Unauthenticated`, `InvalidPath`, `NotSupported`, HTTP `429` → `Unavailable`, and defaulted other errors to `Io`. |

### Minor

| # | Finding | Disposition |
|---|---|---|
| M7 | Inaccurate comment in `crates/nerofs-storage/tests/s3_lab.rs`. | **Fixed.** Updated comment to match implemented behavior. |
| M8 | Double pack verification during remote object encoding. | **Fixed.** Added `encode_remote_object_with_index` to reuse the already-verified index. |
| M9 | Empty `RemoteDurable` write triggered an unnecessary remote drain. | **Fixed.** Skips drain when no sealed packs are pending. |
| M10 | Digest mismatch on cached chunk did not evict the bad entry. | **Fixed.** Added `cache.evict` on digest mismatch. |
| M11 | `hydrate_local` re-upload amplification risk. | **Noted** for follow-up / `WP-2.2b`. |
| M12 | Duplicate timeouts in `handle_get` and missing cancellation signal on `S3RemoteStore::drop`. | **Fixed.** Single timeout in `handle_get` and `cancelled` flag + thread join in `S3RemoteStore::drop`. |
| M13 | `reject_ctl_or_ws` only checked part of the endpoint string. | **Fixed.** Applied `reject_ctl_or_ws` to the full endpoint URL. |
| M14 | `PartialUpload` key wedge scenario in simulator/edge path. | **Noted** for follow-up / `WP-2.2b`. |
| M15 | Potential `u64::MAX` overflow in `fuzz/fuzz_targets/journal_recover_multi.rs`. | **Fixed.** Added `u64::MAX` guard. |
| M16 | Duplicate chunk entries possible in `collect_prefetch_addrs`. | **Noted** for follow-up / `WP-2.2b`. |

## Post-Fix Verification (`nerofs-lab`)

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS (0 warnings)**
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace --locked`: **799/799 PASS**
  - `nerofs-advisor`: 124 (30 + 33 + 43 + 18)
  - `nerofs-api`: 0
  - `nerofs-core`: 93
  - `nerofs-journal`: 56
  - `nerofs-metadata`: 42 (40 + 2)
  - `nerofs-nfs`: 107 (79 + 28)
  - `nerofs-security`: 27 (19 + 7 + 1)
  - `nerofs-server`: 69 (2 + 4 + 18 + 16 + 4 + 3 + 14 + 8)
  - `nerofs-storage`: 67
  - `nerofs-vfs`: 214
- `cargo test -p nerofs-storage --features s3 --locked`: **67/67 PASS** (2 ignored live-S3 tests, verified live in `plan/phase-2/reports/wp-2.2a-s3-lab.md`)
- `cargo test -p nerofs-storage --features io-uring --locked`: **84/84 PASS**
- `NEROFS_VFS_IO_BACKEND=uring cargo test -p nerofs-vfs --features io-uring --lib vfs::tests::real --locked`: **7/7 PASS**
- `cargo test --release -p nerofs-vfs --lib vfs::tests::remote --locked`: **6/6 PASS in 1.78 s** (includes 10,000 `T-C5` iterations and `multi_pack_partial_drain_failure_never_drops_first_pack`)
- Policy checks: `check-headers` 183 files OK, `check-unsafe` 175 files (1 allow-listed `crates/nerofs-storage/src/uring.rs`), `check-crate-graph` 10 crates OK, `shellcheck scripts/*.sh` exit 0
- `cargo deny check` (root and `fuzz/`): `advisories ok, bans ok, licenses ok, sources ok`
- Nightly libFuzzer (`-max_total_time=60 -rss_limit_mb=768`, 0 crashes):
  - `remote_object_footer`: **3,727,131 runs** in 61 s (`cov: 94`, `ft: 98`, `corp: 4/313b`, `61,100 exec/s`, `rss: 417Mb`)
  - `journal_recover_multi`: **202,360 runs** in 61 s (`cov: 1017`, `ft: 2330`, `corp: 223/50Kb`, `3,317 exec/s`, `rss: 414Mb`)
  - `vfs_record_v2_decode`: **523,435 runs** in 61 s (`cov: 907`, `ft: 984`, `corp: 186/11981b`, `8,580 exec/s`, `rss: 420Mb`)
