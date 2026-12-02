# Metadata engine spike report (WP-1.3b)

- Date: 2026-11-30 · Author: controller · Decision: **redb 5** (ADR-0004 amendment, R-1.3-5)
- Code: `spikes/metadata-engine/` (backends, benchmark `src/bin/bench.rs`, conformance test)
- Raw data (every number below comes from these files):
  [`run-a-64-readers.txt`](metadata-engine-spike/run-a-64-readers.txt),
  [`run-b-8-readers.txt`](metadata-engine-spike/run-b-8-readers.txt)

## Setup

| Item | Value |
|---|---|
| Machine | lab VM on the owner's Proxmox: 8 vCPU (host CPU type), 7 GiB RAM, Debian 13, kernel 6.12 |
| Disk | dedicated 16 GiB virtual disk, ext4 `rw,noatime`, hypervisor cache mode not verified (DEPLOYMENT D3) |
| Engines | redb 5.0.0 · SQLite 3 via rusqlite 0.43.0 (bundled, WAL) · RocksDB via rust-rocksdb 0.25.0 · fjall 3.1.13 |
| Contract | every engine runs behind the same `BatchEngine` (single writer, overlay, atomic apply with applied LSN and compare-and-set) and passes the conformance suite (`run` + `run_reopen`) |
| Workload | per engine: 10 000 directories; create 1 000 000 files (inode record 200 B + directory entry) in batches of 1 000 lazy commits, checkpoint every 100 000; concurrent random `stat` readers; 100 000 cross-directory renames; 1 000 readdirs with a 128-entry cursor; 100 000 deletes |
| Crash test | 20 × SIGKILL of a writer (creates + deletes, checkpoints reported) at random moments; after each: open time, applied LSN at or after the last reported checkpoint, exact alive/absent check of the last batches (creates and deletes) plus random probes |
| Runs | run A: 64 readers; run B: 8 readers and the stricter crash check. One run each — no variance data |

## Results

Throughput in operations per second, latencies in microseconds, disk in MiB.

| Metric | redb | SQLite | RocksDB | fjall | Source |
|---|---:|---:|---:|---:|---|
| create, 64 readers running | 47 184 | 4 910 | 27 179 | 101 817 | run A |
| create, 8 readers running | 65 231 | 26 396 | 215 319 | 126 743 | run B |
| stat p50 / p99, 64 readers | 8.4 / 2 122 | 19.1 / 4 371 | 12.9 / 2 134 | 9.3 / 1 694 | run A |
| stat p50 / p99, 8 readers | 7.3 / 201 | 18.7 / 223 | 7.6 / 63 | 5.6 / 58 | run B |
| rename (run A) | 26 927 | 10 713 | 117 829 | 64 209 | run A |
| delete (run A) | 36 789 | 14 688 | 225 044 | 159 394 | run A |
| readdir p50 / p99 (run B) | 27 / 63 | 85 / 188 | 134 / 249 | 166 / 263 | run B |
| disk after create / after rename+delete | 544 / 1 088 | 2 688 / 4 642 | 90 / 51 | 550 / 606 | run A |
| open after SIGKILL, max (ms), run B | 94 | 88 | 1 179 | 2 626 | run B |
| crash checks: kills / files checked / violations | 20 / 158 060 / 0 | 20 / 160 060 / 0 | 20 / 160 060 / 0 | 20 / 160 060 / 0 | run B |
| peak RSS, run A (MiB, from KiB) | 704 | 275 | 294 | 336 | run A (`full_peak_rss_mib` is in KiB, mislabelled) |
| clean release build of the bench binary (s) | 14 | 83 | 346 | 15 | run A, build section |
| bench binary size (KiB) | 2 047 | 2 862 | 12 857 | 2 496 | run A, build section |

Targets from `WP-1.3.md`: create ≥ 20 000/s sustained, stat p99 ≤ 1 ms under write load, recovery
≤ 10 s, no partial-transaction state.

| Target | redb | SQLite | RocksDB | fjall |
|---|---|---|---|---|
| create ≥ 20 000/s | ✅ (47–65 k) | ❌ with 64 readers (4.9 k), ✅ with 8 (26 k) | ✅ | ✅ |
| stat p99 ≤ 1 ms with 8 readers | ✅ | ✅ | ✅ | ✅ |
| stat p99 ≤ 1 ms with 64 readers | ❌ | ❌ | ❌ | ❌ |
| recovery ≤ 10 s | ✅ | ✅ | ✅ | ✅ |
| no partial state in 20 kills | ✅ | ✅ | ✅ | ✅ |

## Reading the numbers

- **64 readers on 8 vCPU saturate the CPU**: every engine misses the p99 target in run A and meets
  it in run B, so run A's p99 measures scheduler queueing, not the engines. The 1 ms target stays,
  measured at realistic concurrency per core in step 1.7.
- **RocksDB is the fastest writer and the most compact on disk**, but costs a C++ toolchain
  (346 s clean build, cross-compiling for aarch64), a 12.6 MiB binary and about 1.2 s recovery.
- **fjall writes fast and is pure Rust**, but recovery takes 2–3 s per open and it is the youngest
  candidate; its readdir is the slowest.
- **SQLite** has the best tooling and opens as fast as redb after a kill, but its write throughput is
  the lowest and its directory grew to 2 688 MiB after the creates and 4 642 MiB after the renames
  and deletes (`disk_after_create_mib`, `disk_after_delete_mib`). The raw data records only the
  directory total, so this report does not say how much of it is the WAL.
- **redb** opens as fast as SQLite after a kill (maximum 94 ms against 88 ms, average 46 against
  44 ms, run B: a tie; RocksDB 1 179 ms, fjall 2 626 ms), has the best readdir (p50 27 µs, p99 63 µs,
  run B), one file, pure Rust and the shortest build (14 s); its writes (47–65 k/s) clear the target
  with margin. It is **not** the best on point reads: in run B fjall (p99 58 µs) and RocksDB (p99
  63 µs) beat redb (p99 201 µs), and in run A fjall's p99 is lower (1 694 against 2 122 µs); the
  p50 values (5.6 to 7.6 µs) are close. Weak points: the file grows
  after deletes (544 → 1 088 MiB; copy-on-write pages are reused only after durable commits) and
  its default cache drives memory use (704 MiB peak; the production engine bounds the cache to
  256 MiB, R-1.3-6).
- **"Recovery" in this table is the time to open the engine after a kill, not the time to recover
  the dataset.** In both redb crash runs the final applied LSN equals the last checkpoint (run B:
  1 400 000 and 1 400 000): redb loses every lazy commit on a process kill. SQLite, RocksDB and fjall
  kept lazy commits past the last checkpoint in every run (run B final LSN above the checkpoint:
  1 674 000 over 1 600 000, 3 874 000 over 3 800 000, 221 000 over 200 000). With redb a real
  recovery therefore replays the journal for up to one checkpoint interval (64 MiB or 30 s,
  `WP-1.5.md` §4.4) on top of the open time; that replay cost is not in these numbers and is
  measured at realistic sizes in step 2.6 (B-P2-03).

## Decision

**redb 5** becomes the metadata engine (R-1.3-5, ADR-0004 amendment). Rule applied from
`METADATA_ENGINE_DESIGN.md` §4: the engine that meets the targets with the lowest operational risk;
ties go to pure Rust. redb and fjall both meet the targets in pure Rust; redb wins on engine
open time after a kill (2.6 s for fjall, 94 ms for redb; a tie with SQLite), readdir, simplicity
(one file, no background compaction threads), build time and maturity of its file format. Point
reads and write throughput do not decide it: fjall and RocksDB are better on both. The cost of
redb's lost lazy commits (journal replay, see above) is accepted because the journal is the source
of durability (ADR-0005) and the replay is bounded by the checkpoint cadence. Because every engine sits behind `BatchEngine`, switching later is a contained change.

Revisit triggers: create throughput limits the Phase 2 baseline (1 M small files), the file growth
after deletes is not bounded by redb's page reuse in the 1.7 runs, or the power-loss tests of step
1.6b find a problem.

## Limits of this spike (do not quote the numbers without them)

- One run per configuration; no variance. Single VM; hypervisor cache mode unverified.
- SIGKILL keeps the page cache, so power loss is **not** tested (R-1.3-4: step 1.6b).
- The workload is a key-value model of metadata operations through `BatchEngine`, not NeroFS's
  VFS; real record sizes and access patterns come with step 1.5.
- Engines run with default tuning except redb's cache in production; RocksDB and fjall could be
  tuned further.
