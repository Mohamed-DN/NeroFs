# WP-2.2b — G2 Integrity & Security Review

- **Work package:** `WP-2.2b` — GC, reconcile, orphan reclaim, copy-before-delete compaction, and dataset purge
- **Branch:** `wp-2.2b-gc-compaction`
- **Reviewer:** Independent G2 integrity reviewer (`fda71851-57ee-4ace-90cd-ed851fc37a0d`)
- **Date:** 2026-12-21
- **Verdict:** All Critical, Important, and applicable Minor findings fixed and re-verified on `nerofs-lab`.

## Findings and Dispositions

### Critical

| # | Finding | Disposition |
|---|---|---|
| C1 | `run_gc` used a stale `mark_set` and `gc_holds` snapshot without serializing against concurrent writers/applier (`TM-MC-04`, `INV-7`). | **Fixed.** `Vfs::run_gc` now acquires `mutation` (`self.begin()?`) strictly beneath `drain_lock` → `remote_op_lock` and holds it across `sync()`, `run_checkpoint(true)`, mark, compaction, local/remote sweep, and `Record::RemoteGc` logging/commit. `applier` never locks `mutation`, keeping the lock order strictly acyclic. |

### Important

| # | Finding | Disposition |
|---|---|---|
| I2 | `LocalTier::stage_compacted_pack` dropped `state` lock before incrementing `next_pack_id`, risking concurrent pack-id collision. | **Fixed.** `st.next_pack_id = next_pid` is now reserved before dropping `st`. |
| I3 | `ObjectData::sync_dirty` called `pin_carve_chunks` after `carve_and_stage` could auto-flush sealed packs. | **Fixed.** Added `pin_guards: &mut Vec<CarveHoldGuard>` passed into `apply_edit_to_manifest` and `carve_and_stage`, pinning each chunk strictly *before* `self.tier.stage_chunk(env)` and holding guards alive until `st.committed` is updated. |
| I4 | `LocalTier::remove_packs` dropped `state` lock before rebuilding `st.chunks`, opening a transient `NotFound`/`Corrupt` window on concurrent reads. | **Fixed.** Stored `(addr, offset, length)` in `TierState::pack_chunks` and rebuilt `st.chunks` completely in memory while still holding `st`. |
| I5 | `GcTracker` never cleared disappeared or pinned `RemoteOrphan` entries (`T-O6` grace shortening / leak). | **Fixed.** Added `GcTracker::retain_orphans(&seen_orphans)` and called it after each reconcile pass in `Vfs::run_gc`. |
| I6 | `T-C2` (`gc_sigkill.rs`) used `abort()` post-GC rather than real `SIGKILL` mid-GC, and `T-C1` (`tests/gc.rs`) lacked `SimObject` write/sync faults, `ProcessKill`, and multi-file verification. | **Fixed.** Updated `gc_sigkill.rs` to loop GC/compaction in the child while the parent sends real `SIGKILL` via `std::process::Child::kill()` (zero `unsafe`), verifying the anchor every 10 cycles and on the final cycle. Strengthened `T-C1` with `SimRemote` `queue_put_fault`/`queue_head_fault`, `SimObject` `fail_write_in`/`fail_sync_in`, `ProcessKill` + `PowerLoss`, and two live files (`keep`, `keep2`). Remote `RemoteGc` on ext4 remains covered by `T-C1` (10,000 simulated crash points, 4,322 with `RemoteGc`) and `s3_lab`. |

### Minor

| # | Finding | Disposition |
|---|---|---|
| M1 | `stage_compacted_pack` silently dropped missing live chunks via `filter_map`. | **Fixed.** Now returns `ErrorKind::Corrupt`. |
| M2 | `reconcile` and `purge_dataset` stopped pagination on `page_len < 1024`, risking truncation on backends capping `max-keys` at 1000. | **Fixed.** Now stops only on `page_len == 0` or `last_key == after`. |
| M3 | `check_preconditions` for `Record::RemoteGc` did not compare `existing.chunks == p.chunks`. | **Fixed.** Added `&& existing.chunks == p.chunks`. |
| M4 | Edge-case `RemoteGc` decode tests (truncated, trailing, missing key). | **Fixed** in `crates/nerofs-vfs/src/record.rs`. Additional coverage notes (mid-grace re-ref via VFS, `rename`/encryption in `T-P5`, direct `remote_op_lock` contention assertion) noted for Phase 2 exit (`WP-2.7`). |

## Post-Fix Verification (`nerofs-lab`)

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS (0 warnings)**
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace --locked`: **813/813 PASS** (1 ignored `gc_sigkill_1000_cycles_on_ext4`)
  - `nerofs-advisor`: 124 (30 + 33 + 43 + 18)
  - `nerofs-api`: 0
  - `nerofs-core`: 93
  - `nerofs-journal`: 57
  - `nerofs-metadata`: 42 (40 + 2)
  - `nerofs-nfs`: 107 (79 + 28)
  - `nerofs-security`: 27 (19 + 7 + 1)
  - `nerofs-server`: 69 (2 + 4 + 18 + 16 + 4 + 3 + 14 + 8)
  - `nerofs-storage`: 71
  - `nerofs-vfs`: 223 (222 lib + 1 `gc_sigkill_child_worker`)
- `cargo test -p nerofs-storage --features s3 --locked`: **71/71 PASS** (2 ignored live-S3 tests)
- `cargo test -p nerofs-storage --features io-uring --locked`: **88/88 PASS**
- `NEROFS_VFS_IO_BACKEND=uring cargo test -p nerofs-vfs --features io-uring --lib vfs::tests::real --locked`: **7/7 PASS**
- `cargo test --release -p nerofs-vfs --lib vfs::tests::gc --locked`: **8/8 PASS in 7.72 s** (10,000 `T-P5` sequences; `T-C1`: 10,000 crash points, **4,322 with `RemoteGc`**)
- `cargo test --release -p nerofs-vfs --test gc_sigkill --locked -- --ignored`: **1,000/1,000 real ext4 `SIGKILL` cycles PASS in 3.77 s**
- Policy: `check-headers` 182 files OK, `check-unsafe` 179 files (1 allow-listed `uring.rs`), `check-crate-graph` 10 crates OK, `shellcheck scripts/*.sh` OK
- `cargo deny check` (root & `fuzz/`): `advisories ok, bans ok, licenses ok, sources ok`
- Nightly libFuzzer `vfs_record_v2_decode` (60 s, `-rss_limit_mb=768`): **477,317 runs** in 61 s (`cov: 792`, `ft: 831`, `corp: 166/4412b`, `7,824 exec/s`, `rss: 411Mb`, **0 crashes**)
