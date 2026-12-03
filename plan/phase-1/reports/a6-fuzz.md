# A6 — 24 h fuzzing of the decoders

- Acceptance criterion: A6 (`docs/ROADMAP.md`): 24 h of fuzzing of the journal and config decoders
  without a crash. WP-1.6 ruling R-1.6-2 runs all five decoder targets for 24 h; R-1.8-14 adds a
  re-run at the exit candidate of the two targets whose reached code changed afterwards.
- Machine: lab VM (8 vCPU, Linux 6.12, ext4), one core per target, cargo-fuzz with libFuzzer,
  toolchain `nightly-2026-11-28`, release build with debug assertions as cargo-fuzz builds them,
  `-rss_limit_mb=768`, `-print_final_stats=1`.
- Result: **zero crashes, zero timeouts, zero out-of-memory reports, empty artifact directories** in
  every run below.

## Targets

| Target | What it checks | Source |
|---|---|---|
| `config_decode` | any input yields `Ok` or `Err`, never a panic, abort or hang; an accepted config has the supported schema version | `fuzz/fuzz_targets/config_decode.rs` |
| `journal_record` | record and segment-header decoders never panic; a decoded record re-encodes to exactly its bytes | `fuzz/fuzz_targets/journal_record.rs` |
| `journal_recover` | journal recovery on arbitrary segment contents succeeds or fails with an error, never panics; a recovered log replays and accepts a new durable record | `fuzz/fuzz_targets/journal_recover.rs` |
| `storage_path` | a byte string becomes a `RelPath` with every invariant or is refused; plane operations on a root full of hostile symlinks never escape the root (A9) | `fuzz/fuzz_targets/storage_path.rs` |
| `vfs_record_decode` | VFS journal record decoder never panics; a decoded record re-encodes exactly and its effects can be computed | `fuzz/fuzz_targets/vfs_record_decode.rs` |

## Run 1 — 24 h, all five targets, main `0ec2a2e`

Started 2026-12-01 22:26:43 UTC, every target exited 0 at 2026-12-02 22:28:47 UTC (86 401 s each),
seeded from the corpora of the earlier short runs.

| Target | Executions | Exec/s | Final coverage (cov / ft) | Corpus | New units | Peak RSS |
|---|---|---|---|---|---|---|
| `config_decode` | 150 690 099 | 1 744 | 3 496 / 21 648 | 6 038 (2 147 KiB) | 148 407 | 575 MiB |
| `journal_record` | 4 779 572 712 | 55 318 | 187 / 261 | 46 (11 220 B) | 160 | 400 MiB |
| `journal_recover` | 369 280 394 | 4 274 | 793 / 1 105 | 35 (1 960 B) | 93 | 396 MiB |
| `storage_path` | 73 623 317 | 852 | 1 489 / 7 343 | 920 (62 KiB) | 9 591 | 394 MiB |
| `vfs_record_decode` | 4 511 834 572 | 52 219 | 763 / 1 014 | 233 (35 KiB) | 637 | 405 MiB |
| **Total** | **9 885 001 094** | | | | | |

Crash, timeout or OOM reports in the logs: 0 for every target. Artifact files: 0 for every target.

## Run 2 — exit candidate `72862fa`, the two targets whose reached code changed (R-1.8-14)

After `0ec2a2e` the G6 code wave and WP-1.7b changed code that `journal_recover` reaches (replay
header check CJ-7, group-commit panic guards, single-shot sync) and code that `storage_path` reaches
(native plane: size probe, sync path). The three pure decoders (`config_decode`, `journal_record`,
`vfs_record_decode`) are byte-identical in their reached code since `0ec2a2e`. The two targets ran
again for 17 400 s each, seeded with a snapshot of run 1's corpus taken at about 17:00 UTC, while run 1 was still running
(78 and 1 547 files), from 2026-12-02 17:01:54 to 21:52:13 UTC; the two runs shared the 8-vCPU VM
(five fuzzers and two, one core each).

| Target | Executions | Exec/s | Final coverage (cov / ft) | Corpus | New units | Peak RSS |
|---|---|---|---|---|---|---|
| `journal_recover` | 71 439 911 | 4 105 | 847 / 1 193 | 41 (17 KiB) | 122 | 396 MiB |
| `storage_path` | 14 730 773 | 846 | 1 517 / 7 332 | 794 (55 KiB) | 444 | 391 MiB |

Crash, timeout or OOM reports: 0. Artifact files: 0. The coverage rise of `journal_recover` (793 →
847 edges) comes from the grown seed corpus and the changed replay code (which part is which is UNVERIFIED).

## Limits

- Coverage plateaus: `journal_record` stayed at 187 edges for most of the run; the decoder is small
  and the plateau is expected. `journal_recover` fuzzes one segment at LSN 1 only; multi-segment
  recovery and a committed seed corpus are backlog B-P2-05 (G6 CJ-4).
- Corpora are not committed (`fuzz/.gitignore`); they stay on the lab VM.
- Logs are kept on the lab VM; the numbers above are copied from libFuzzer's final statistics
  (`stat::number_of_executed_units`, `stat::average_exec_per_sec`, `stat::new_units_added`,
  `stat::peak_rss_mb`) and the final status line of each log.
- Decoders added after Phase 1 (config schema 2, RPC/XDR, MOUNT, rpcbind in the mini-beta lane) are
  not covered by this report; they have their own targets and budgets (lane thresholds).
