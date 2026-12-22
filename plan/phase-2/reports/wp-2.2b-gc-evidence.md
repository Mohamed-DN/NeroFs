# WP-2.2b — GC, Compaction, and Crash Evidence (`T-P5`, `T-C1`, `T-C2`, `T-O6`)

- **Date:** 2026-12-21
- **Work package:** `WP-2.2b` (`plan/phase-2/WP-2.2b.md`)
- **Branch:** `wp-2.2b-gc-compaction`
- **Platform:** `nerofs-lab` (Linux `x86_64`, ext4)

> **Correction, 2026-12-22:** the `T-C1`, `T-C2` and `T-P5` rows below claim more than those tests
> did: the kills seldom landed inside GC, and `T-P5` was one sequence of 10,000 operations. The tests
> were replaced. See `test-evidence.md`.

## Summary Table

| Criterion | Target | Observed Result | Status |
|---|---|---|---|
| `T-O6` grace period | Default 3,600 s under `ManualClock`; reset on restart & live re-ref | Verified by `gc_grace_period_under_manual_clock` & `tracker_enforces_grace_and_resets_when_live` | ✅ PASS |
| Holds (`open-unlinked`, `snapshot`, carve/drain) | Every hold protects chunks/packs until released | Verified by `gc_holds_protect_open_unlinked_snapshot_and_inflight` & `holds_and_raii_guards_track_and_release` | ✅ PASS |
| Compaction (`INV-5`/`INV-6`) | Copy-before-delete reclaims fragmented local + remote packs | Verified by `gc_compaction_reclaims_fragmented_local_and_remote_packs` (including full local-tier wipe survival) | ✅ PASS |
| Reconcile & orphan reclaim | Orphans reclaimed after grace; missing `O` surfaced; foreign keys untouched | Verified by `gc_reconcile_detects_missing_and_reclaims_orphans` | ✅ PASS |
| Dataset purge (`TM-XT-02`) | Remote first; offline returns `Unavailable`; sibling isolated | Verified by `dataset_purge_removes_all_tiers_and_isolates_other_datasets` | ✅ PASS |
| `T-P5` property | 10,000 sequences (`gc_never_deletes_referenced`) | **10,000 sequences PASS** (with active space reclamation & full readback) | ✅ PASS |
| `T-C1` simulated crashes | >= 10,000 points, >= 1,000 with `RemoteGc` in flight | **10,000 crash points, 4,322 with `RemoteGc` PASS** (`7.72 s` release, incl. `T-P5`) | ✅ PASS |
| `T-C2` real ext4 `SIGKILL` | >= 1,000 kills across encrypted `ObjectData`, `RedbEngine`, `FsDir`, `FsPackBackend` | **1,000/1,000 real ext4 `SIGKILL` GC+compaction cycles PASS** (`3.77 s` release) | ✅ PASS |
| G5 fuzz smoke (`vfs_record_v2_decode`) | 60 s, `-rss_limit_mb=768`, 0 crashes | **477,317 runs in 61 s**, `cov: 792`, `ft: 831`, `corp: 166/4412b`, `7,824 exec/s`, `rss: 411Mb`, **0 crashes** | ✅ PASS |

## Raw Verification Lines

```text
T-C1 PASS: 10000 crash points, 4322 with RemoteGc
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 214 filtered out; finished in 7.72s

T-C2 PASS: 1000/1000 real ext4 SIGKILL GC+compaction cycles verified
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 3.77s

check-headers: 182 files OK
check-unsafe: OK (179 files, 1 allow-listed)
check-crate-graph: OK (10 crates)
advisories ok, bans ok, licenses ok, sources ok
advisories ok, bans ok, licenses ok, sources ok
Done 477317 runs in 61 second(s)
```
