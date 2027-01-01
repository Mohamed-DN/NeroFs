# NeroFS reference benchmark (WP-2.6), 28 December 2026: TIME-LIMITED

Time-limited means: the small-file phases ran for 30 s each on a data set of one million files and did not visit every file, as T-B1 of the accepted plan does. The owner still has to confirm this at the phase exit.

Commit `309ba3ecb67f0d050d743e6b57d644de6ee759af`, clean tree. 148 of 148 selected jobs finished, one attempt each, six runs per measured phase. This commit is older than PR 109: the read figures of the object stores below do not describe today's `main`.

## Outcome

| Target | Needed | Measured | Verdict |
|---|---|---|---|
| T-B4 create, encrypted / plain, 1 thread | at least 0.85 | 0.870 | met, thin margin |
| T-B4 create, 8 threads | at least 0.85 | 1.024 | met |
| T-B4 create, 32 threads | at least 0.85 | **0.658** (1,490.5 against 2,264.6 files/s) | **missed** |
| T-B4 lookups over NFS, 1 thread (provisional measure) | at least 0.85 | 0.895 (0.863 to 0.913) | met |
| T-B4 lookups over NFS, 8 threads (provisional measure) | at least 0.85 | 0.850 (0.846 to 0.857) | **undecided** |
| T-B4 lookups over NFS, 32 threads (provisional measure) | at least 0.85 | 0.891 (0.876 to 0.898) | met |
| T-B4 lookups inside the process, 1 / 8 / 32 threads | at least 0.85 | **0.265 / 0.464 / 0.539** | **not reached** |
| T-B5 engine open, native | at most 10 s | 4.70 s | met |
| T-B5 engine open, object store, plain | at most 10 s | 7.84 s | met |
| T-B5 engine open, object store, encrypted | at most 10 s | **13.40 s** | **missed** |
| T-B5 open and replay, native | at most 30 s | 15.26 s | met |
| T-B5 open and replay, object store, plain | at most 30 s | 21.40 s | met |
| T-B5 open and replay, object store, encrypted, after data writes | at most 30 s | 22.00 s | met |
| T-B5 open and replay, object store, encrypted, after creates | at most 30 s | **31.97 s** | **missed** |
| T-B6 loss against the previous baseline | at most 10 % | first baseline, nothing to compare | no verdict |
| T-B7 key roll, 4,096 domains, local key holder | at most 5 s | 0.09 s | met |
| T-B7 key roll, OpenBao | at most 5 s | not run | no verdict |

T-B4 create is judged on medians, T-B5 and T-B7 on the slowest of six runs. T-B1 to T-B3 are measurements without a limit; their figures are in the last section. The lookups are judged over NFS because the ratio inside the process had already missed the target; the owner confirms that choice, or not, at the phase exit. Brackets are 98.75 % intervals.

What the plan attaches to a miss: T-B4 fires the name-hash trigger of ADR-0014; T-B5 asks for quick-repair or a shorter checkpoint cadence. No such decision is taken here.

## Can the pause or the update of the other machine have touched a result?

No verdict depends on either.

**The update of another virtual machine on the same host, 06:03 to 06:05 UTC.** It overlaps only recovery jobs of the encrypted object store: run 5 after creates, run 6 after data writes and, since the end is known only to the minute, perhaps run 6 after creates. Those include the slowest values in the table, so the exact 13.40 s and 31.97 s may contain some of it. The misses do not:

| Encrypted object store, six runs in order | Values (s) | Without the runs that may be touched (5 and 6) |
|---|---|---|
| engine open, after data writes | 11.62, 12.09, 12.52, 13.17, 11.72, 13.40 | all four above 10 s |
| engine open, after creates | 11.62, 11.28, 12.91, 12.43, 13.17, 11.79 | all four above 10 s |
| open and replay, after creates | 28.78, 28.77, 30.71, 30.85, 31.97, 30.04 | runs 3 and 4 above 30 s |
| open and replay, after data writes | 18.69, 19.33, 20.38, 21.41, 18.57, 22.00 | all below 30 s |

The last-but-one line is a narrow miss: two of six runs were inside the limit.

**The pause, about 07:00 to 09:09 UTC.** It lies between runs 3 and 4 of the small files in native mode; the test suite of another commit ran meanwhile, never beside a measured job. No target is judged on those files.

- Create, rename and delete: median of runs 4 to 6 between 0.93 and 1.08 times that of runs 1 to 3. No clear shift.
- Read with 32 threads: 0.84 times. Lookups: 1.11 to 1.46 times. Both scatter widely inside each half too, so the cause cannot be told; read these medians as rough.
- The encrypted / plain comparisons of small files and the recovery runs of the object stores had all ended before the pause. What ran after it, recovery in native mode and the key roll, meets its limits with about half of the limit or more to spare.

The NFS lookups ran before the benchmark, from 02:34 UTC, and were touched by neither.

## How steady the encrypted / plain create figures are

| Threads | Plain, six runs (files/s) | Encrypted, six runs (files/s) |
|---:|---|---|
| 1 | 324, 291, 286, 293, 270, 315 | 256, 243, 256, 289, 235, 252 |
| 8 | 937, 955, 684, 1,033, 919, 646 | 909, 868, 1,031, 1,033, 978, 923 |
| 32 | 2,326, 2,164, 2,276, 2,212, 2,253, 2,304 | 1,390, 1,353, 1,514, 1,521, 1,467, 1,518 |

With 32 threads the two groups are far apart: the miss is real. With 1 thread the ranges overlap and the margin is small. With 8 threads the plain store had two slow runs, so 1.024 does not show that encryption is free.

## Other figures worth knowing

- **Database page pool (B-P2-14), native, random 4 KiB reads:** 32 threads 25,858 per second with a pool of 4, 39,269 with 8, 57,287 with 16; 8 threads 24,419, 31,520, 33,653. Writes and sequential work do not change. The choice of the size stays open.
- **Large files, MiB/s, native / object plain / object encrypted:** sequential read 194.6 / 186.6 / 178.1; volatile write 142.0 / 93.7 / 86.9; durable write 86.4 / 78.0 / 70.0.
- **Random 4 KiB writes on an object store, 32 threads:** 6,774 (plain) and 6,082 (encrypted) per second as accepted, but only 233 and 206 once the time until everything is checkpointed is counted. About 18.5 bytes reach the disk for each byte written.
- **Garbage collection of one pass:** about 5.5 s; a paced writer beside it saw at most 174 ms (encrypted) and 182 ms (plain).
- **Rough figures:** delete with 32 threads on the plain object store went from 1,289 to 8,499 per second between runs.

## PR 109, before and after (not part of the baseline)

Encrypted store, 60 s of random reads beside writes, two runs each on the lab disk. Before is `309ba3ec`, after is `480604ea`, which also holds PR 110, 111 and 112.

| | Before | After |
|---|---|---|
| Reads per second | 1,740 / 1,796 | 7,242 / 6,876 |
| Writes per second | 6,191 / 6,223 | 6,158 / 5,949 |
| Longest wait of a writer | 8.03 / 5.36 s | 5.97 / 6.80 s |
| Write wait, 99.9 % | 126 / 133 ms | 169 / 172 ms |

Reads are about four times faster. The longest wait of a writer did not get reliably shorter; the cause is not known.

## Conditions and limits

- One virtual machine: 8 virtual CPUs pinned to host CPUs 1 to 8, 8 GiB of memory, Intel Xeon E5-2630 v4, kernel 6.12.122, virtual disks on an SSD pool, ext4. Pinning makes runs steadier; unpinned machines may be slower. The cache mode of the hypervisor was not verified.
- Four sessions between 03:47 and 11:48 UTC. The second was ended on purpose between two jobs; no job was lost.
- NFS lookups: one million files, server and client on the same machine with 4 CPUs each, one data set. A real network was not measured.
- Not run: `drain` and `key-roll-openbao`, which need servers. Scrub throughput has no job in the harness.
- Open after this report: the three misses, the undecided lookup value, the pool size, and the two confirmations of the owner (time-limited runs, lookups over NFS).

Raw data: `raw/` (benchmark), `nfs-lookup/`, `pr-109-pair/`. The verdict table and the tables below come from `tools/bench/phase2_report.py`, the NFS figures from `tools/bench/nfs_lookup.py report`; the per-run values were read from the job files in `raw/jobs/`. Jobs without messages have no `.stderr` file.

## Generated tables (time-limited)

Commit `309ba3ecb67f0d050d743e6b57d644de6ee759af` (dirty: false), profile `timed`, virtual machine; hypervisor cache mode not verified.

**Time-limited run:** the small-file phases run for 30 s each on a data set of 1,000,000 files; they do not visit every file, as T-B1 in the accepted plan does. `create`, `rename` and `delete` work on extra files made for the phase.

### Thresholds

| threshold | what | measured | runs | verdict |
|---|---|---:|---:|---|
| T-B4 | encrypted / plain create, 1 threads, >= 0.85 | 0.870 | 6 | pass |
| T-B4 | encrypted / plain create, 8 threads, >= 0.85 | 1.024 | 6 | pass |
| T-B4 | encrypted / plain create, 32 threads, >= 0.85 | 0.658 | 6 | FAIL |
| T-B4 | encrypted / plain lookup, 1 threads, >= 0.85 | 0.265 | 6 | FAIL |
| T-B4 | encrypted / plain lookup, 8 threads, >= 0.85 | 0.464 | 6 | FAIL |
| T-B4 | encrypted / plain lookup, 32 threads, >= 0.85 | 0.539 | 6 | FAIL |
| T-B5 | native, data interval: engine open <= 10 s (slowest) | 4.70 s | 6 | pass |
| T-B5 | native, data interval: open and replay <= 30 s (slowest) | 7.06 s | 6 | pass |
| T-B5 | native, meta interval: engine open <= 10 s (slowest) | 4.53 s | 6 | pass |
| T-B5 | native, meta interval: open and replay <= 30 s (slowest) | 15.26 s | 6 | pass |
| T-B5 | object-plain, data interval: engine open <= 10 s (slowest) | 7.84 s | 6 | pass |
| T-B5 | object-plain, data interval: open and replay <= 30 s (slowest) | 13.64 s | 6 | pass |
| T-B5 | object-plain, meta interval: engine open <= 10 s (slowest) | 7.56 s | 6 | pass |
| T-B5 | object-plain, meta interval: open and replay <= 30 s (slowest) | 21.40 s | 6 | pass |
| T-B5 | object-enc, data interval: engine open <= 10 s (slowest) | 13.40 s | 6 | FAIL |
| T-B5 | object-enc, data interval: open and replay <= 30 s (slowest) | 22.00 s | 6 | pass |
| T-B5 | object-enc, meta interval: engine open <= 10 s (slowest) | 13.17 s | 6 | FAIL |
| T-B5 | object-enc, meta interval: open and replay <= 30 s (slowest) | 31.97 s | 6 | FAIL |
| T-B7 | roll with 4096 domains, local holder <= 5 s (slowest) | 0.09 s | 6 | pass |
| T-B7 | roll with 4096 domains, openbao holder <= 5 s (slowest) | not measured | 0 | no verdict |

### Phases (median over runs)

`sustained` counts the time until everything is applied and checkpointed. `disk w/B` is bytes the process wrote to disk per byte of file data written (journal, metadata and data together). `max us` is the slowest of all runs.

| group | store | phase | threads | pool | runs | ops/s | min | max | sustained ops/s | MiB/s | p50 us | p99 us | p99.9 us | max us | CPU us/op | applier CPU us/op | disk w/B |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| gc | object-enc | gc-pass | 1 | 4 | 6 | 0.2 | 0.2 | 0.2 | 0.2 | 369.6 | 5,542,445 | 5,542,445 | 5,542,445 | 6,261,449 | 2,675,000.0 | 131,060.0 | n/a |
| gc | object-enc | paced-write-during-gc | 1 | 4 | 6 | 144.9 | 137.9 | 152.5 | 144.9 | 0.6 | 2,135 | 116,606 | 152,592 | 173,916 | 0.0 | 0.0 | n/a |
| gc | object-enc | paced-write-idle | 1 | 4 | 6 | 234.9 | 221.7 | 238.8 | 234.9 | 0.9 | 2,038 | 3,904 | 5,393 | 12,055 | 0.0 | 0.0 | n/a |
| gc | object-plain | gc-pass | 1 | 4 | 6 | 0.2 | 0.1 | 0.2 | 0.2 | 363.2 | 5,639,950 | 5,639,950 | 5,639,950 | 6,722,906 | 2,725,000.0 | 122,706.5 | n/a |
| gc | object-plain | paced-write-during-gc | 1 | 4 | 6 | 146.6 | 138.3 | 150.7 | 146.6 | 0.6 | 2,139 | 108,905 | 155,664 | 181,542 | 0.0 | 0.0 | n/a |
| gc | object-plain | paced-write-idle | 1 | 4 | 6 | 233.0 | 229.4 | 237.0 | 233.0 | 0.9 | 2,082 | 4,088 | 5,680 | 9,562 | 0.0 | 0.0 | n/a |
| large-native | native | large-prepare | 1 | 4 | 1 | 137.1 | 137.1 | 137.1 | 136.5 | 137.1 | 3,571 | 188,796 | 255,680 | 499,470 | 5,571.9 | 425.0 | 2.00 |
| large-native | native | rand-read-4k | 1 | 4 | 6 | 2,553.9 | 2,063.9 | 3,085.6 | 2,553.9 | 10.0 | 265 | 1,116 | 2,220 | 13,692 | 105.8 | 1.0 | n/a |
| large-native | native | rand-read-4k | 8 | 4 | 6 | 14,786.4 | 7,759.5 | 21,711.5 | 14,786.3 | 57.8 | 504 | 1,141 | 1,986 | 32,431 | 75.0 | 0.1 | n/a |
| large-native | native | rand-read-4k | 32 | 4 | 6 | 15,288.9 | 11,498.1 | 16,478.7 | 15,288.8 | 59.7 | 1,984 | 3,460 | 5,546 | 17,872 | 78.8 | 0.1 | n/a |
| large-native | native | rand-write-4k | 1 | 4 | 6 | 646.8 | 527.4 | 680.2 | 637.0 | 2.5 | 1,465 | 3,522 | 5,674 | 60,770 | 320.0 | 107.8 | 3.08 |
| large-native | native | rand-write-4k | 8 | 4 | 6 | 2,146.1 | 1,882.7 | 2,387.6 | 2,115.2 | 8.4 | 3,318 | 9,374 | 27,256 | 123,164 | 207.9 | 34.6 | 2.31 |
| large-native | native | rand-write-4k | 32 | 4 | 6 | 6,588.1 | 6,422.2 | 6,978.9 | 6,485.8 | 25.7 | 3,415 | 15,040 | 110,072 | 137,701 | 152.0 | 18.7 | 2.13 |
| large-native | native | seq-read-1m | 1 | 4 | 6 | 194.6 | 186.3 | 340.3 | 194.6 | 194.6 | 5,076 | 6,594 | 7,816 | 17,512 | 3,574.5 | 13.9 | n/a |
| large-native | native | seq-write-1m-durable | 1 | 4 | 6 | 86.3 | 83.2 | 87.0 | 86.0 | 86.4 | 8,927 | 112,555 | 167,315 | 207,934 | 4,809.0 | 456.9 | 2.01 |
| large-native | native | seq-write-1m-volatile | 1 | 4 | 6 | 142.0 | 134.8 | 144.1 | 140.1 | 142.0 | 3,416 | 198,424 | 257,006 | 391,134 | 5,118.3 | 425.1 | 2.00 |
| large-object-enc | object-enc | large-prepare | 1 | 4 | 1 | 81.6 | 81.6 | 81.6 | 80.7 | 81.6 | 4,474 | 300,541 | 521,401 | 865,626 | 9,804.7 | 5,601.3 | 2.01 |
| large-object-enc | object-enc | rand-read-4k | 1 | 4 | 6 | 245.3 | 179.0 | 273.4 | 245.3 | 1.0 | 4,046 | 6,737 | 7,882 | 16,075 | 2,857.9 | 10.6 | n/a |
| large-object-enc | object-enc | rand-read-4k | 8 | 4 | 6 | 1,522.5 | 1,236.0 | 2,116.1 | 1,522.5 | 5.9 | 4,361 | 15,311 | 20,430 | 74,509 | 3,591.2 | 1.8 | n/a |
| large-object-enc | object-enc | rand-read-4k | 32 | 4 | 6 | 1,740.6 | 1,428.0 | 1,984.6 | 1,740.6 | 6.8 | 16,540 | 50,644 | 89,478 | 447,085 | 4,033.8 | 2.0 | n/a |
| large-object-enc | object-enc | rand-write-4k | 1 | 4 | 6 | 508.7 | 483.6 | 535.0 | 144.6 | 2.0 | 1,888 | 3,698 | 5,818 | 12,905 | 3,735.4 | 3,494.1 | 19.41 |
| large-object-enc | object-enc | rand-write-4k | 8 | 4 | 6 | 2,028.4 | 1,774.8 | 2,086.8 | 187.2 | 7.9 | 3,811 | 8,454 | 11,035 | 11,682 | 3,491.2 | 3,285.6 | 18.75 |
| large-object-enc | object-enc | rand-write-4k | 32 | 4 | 6 | 6,081.7 | 5,569.2 | 6,603.8 | 206.3 | 23.8 | 4,637 | 12,444 | 13,778 | 22,499 | 3,369.1 | 3,197.0 | 18.53 |
| large-object-enc | object-enc | seq-read-1m | 1 | 4 | 6 | 178.1 | 146.6 | 187.2 | 178.1 | 178.1 | 5,402 | 8,690 | 11,124 | 22,355 | 3,977.1 | 14.1 | n/a |
| large-object-enc | object-enc | seq-write-1m-durable | 1 | 4 | 6 | 70.0 | 69.1 | 71.0 | 69.0 | 70.0 | 11,411 | 55,106 | 59,126 | 83,160 | 10,142.6 | 5,684.3 | 2.04 |
| large-object-enc | object-enc | seq-write-1m-volatile | 1 | 4 | 6 | 86.9 | 85.5 | 89.6 | 80.4 | 86.9 | 4,466 | 276,989 | 501,332 | 557,780 | 9,849.0 | 5,557.0 | 2.03 |
| large-object-plain | object-plain | large-prepare | 1 | 4 | 1 | 86.0 | 86.0 | 86.0 | 85.0 | 86.0 | 3,525 | 369,371 | 601,550 | 798,708 | 8,997.8 | 5,315.6 | 2.01 |
| large-object-plain | object-plain | rand-read-4k | 1 | 4 | 6 | 263.3 | 192.7 | 317.9 | 263.3 | 1.0 | 3,722 | 6,561 | 8,021 | 73,220 | 2,507.3 | 10.0 | n/a |
| large-object-plain | object-plain | rand-read-4k | 8 | 4 | 6 | 1,443.2 | 563.5 | 2,330.2 | 1,443.2 | 5.6 | 4,832 | 18,564 | 26,312 | 88,459 | 3,282.8 | 2.0 | n/a |
| large-object-plain | object-plain | rand-read-4k | 32 | 4 | 6 | 1,585.1 | 896.5 | 2,199.7 | 1,585.1 | 6.2 | 16,030 | 59,842 | 87,768 | 349,182 | 3,594.3 | 2.4 | n/a |
| large-object-plain | object-plain | rand-write-4k | 1 | 4 | 6 | 516.9 | 484.2 | 609.4 | 146.9 | 2.0 | 1,846 | 3,420 | 5,814 | 18,623 | 3,305.7 | 3,088.6 | 19.38 |
| large-object-plain | object-plain | rand-write-4k | 8 | 4 | 6 | 2,092.3 | 1,915.9 | 2,303.6 | 201.9 | 8.2 | 3,607 | 8,878 | 9,904 | 12,653 | 2,998.0 | 2,817.8 | 18.71 |
| large-object-plain | object-plain | rand-write-4k | 32 | 4 | 6 | 6,774.2 | 1,641.9 | 7,357.4 | 232.6 | 26.5 | 3,854 | 10,449 | 11,096 | 372,711 | 2,817.4 | 2,676.8 | 18.50 |
| large-object-plain | object-plain | seq-read-1m | 1 | 4 | 6 | 186.6 | 143.2 | 209.2 | 186.6 | 186.6 | 5,109 | 8,518 | 12,292 | 106,915 | 3,640.8 | 14.0 | n/a |
| large-object-plain | object-plain | seq-write-1m-durable | 1 | 4 | 6 | 78.0 | 76.3 | 80.9 | 76.5 | 78.0 | 9,969 | 53,233 | 57,976 | 104,997 | 9,724.7 | 5,585.6 | 2.04 |
| large-object-plain | object-plain | seq-write-1m-volatile | 1 | 4 | 6 | 93.7 | 89.4 | 96.8 | 87.3 | 93.7 | 3,434 | 366,937 | 556,867 | 670,406 | 8,657.5 | 5,093.7 | 2.03 |
| pool | native | rand-read-4k | 8 | 4 | 6 | 24,419.3 | 17,301.2 | 31,706.1 | 24,419.1 | 95.4 | 269 | 842 | 1,164 | 16,017 | 69.9 | 0.1 | n/a |
| pool | native | rand-read-4k | 8 | 8 | 6 | 31,519.9 | 28,406.5 | 39,152.8 | 31,519.8 | 123.1 | 186 | 713 | 1,033 | 13,098 | 82.1 | 0.0 | n/a |
| pool | native | rand-read-4k | 8 | 16 | 6 | 33,653.2 | 29,078.4 | 36,609.9 | 33,653.1 | 131.5 | 184 | 700 | 1,042 | 10,060 | 83.6 | 0.0 | n/a |
| pool | native | rand-read-4k | 32 | 4 | 6 | 25,857.6 | 17,220.3 | 30,419.7 | 25,857.4 | 101.0 | 1,143 | 2,102 | 2,961 | 13,155 | 76.6 | 0.1 | n/a |
| pool | native | rand-read-4k | 32 | 8 | 6 | 39,269.0 | 35,813.7 | 48,440.5 | 39,268.9 | 153.4 | 701 | 1,578 | 2,280 | 16,632 | 74.4 | 0.0 | n/a |
| pool | native | rand-read-4k | 32 | 16 | 6 | 57,287.3 | 50,890.1 | 74,128.3 | 57,287.0 | 223.8 | 481 | 1,285 | 2,228 | 19,545 | 72.6 | 0.0 | n/a |
| pool | native | rand-write-4k | 8 | 4 | 6 | 2,136.5 | 1,894.6 | 2,240.7 | 2,128.5 | 8.3 | 3,362 | 9,153 | 30,954 | 114,574 | 214.3 | 34.7 | 2.31 |
| pool | native | rand-write-4k | 8 | 8 | 6 | 2,126.5 | 1,982.0 | 2,309.2 | 2,115.7 | 8.3 | 3,366 | 9,638 | 22,540 | 124,610 | 207.2 | 34.4 | 2.31 |
| pool | native | rand-write-4k | 8 | 16 | 6 | 2,083.1 | 1,770.3 | 2,413.9 | 2,045.0 | 8.1 | 3,354 | 9,640 | 20,436 | 129,141 | 208.8 | 34.8 | 2.31 |
| pool | native | rand-write-4k | 32 | 4 | 6 | 6,677.9 | 6,063.9 | 7,236.4 | 6,591.5 | 26.1 | 3,484 | 14,382 | 112,790 | 134,841 | 152.3 | 18.7 | 2.14 |
| pool | native | rand-write-4k | 32 | 8 | 6 | 6,611.9 | 6,049.4 | 6,901.5 | 6,469.8 | 25.8 | 3,662 | 14,240 | 111,334 | 140,725 | 152.4 | 18.8 | 2.14 |
| pool | native | rand-write-4k | 32 | 16 | 6 | 6,604.6 | 5,800.0 | 7,465.0 | 6,519.1 | 25.8 | 3,634 | 13,922 | 111,298 | 141,895 | 155.2 | 19.1 | 2.13 |
| pool | native | seq-read-1m | 1 | 4 | 6 | 212.2 | 206.2 | 310.8 | 212.2 | 212.2 | 4,665 | 5,840 | 7,896 | 10,970 | 3,379.1 | 12.1 | n/a |
| pool | native | seq-read-1m | 1 | 8 | 6 | 244.5 | 186.6 | 309.9 | 244.4 | 244.5 | 4,104 | 5,546 | 7,350 | 18,355 | 2,910.2 | 10.5 | n/a |
| pool | native | seq-read-1m | 1 | 16 | 6 | 231.4 | 192.4 | 297.7 | 231.4 | 231.4 | 4,348 | 5,617 | 7,126 | 18,314 | 2,943.7 | 11.1 | n/a |
| pool | native | seq-write-1m-durable | 1 | 4 | 6 | 81.3 | 72.4 | 84.5 | 80.9 | 81.3 | 9,324 | 120,450 | 167,714 | 195,697 | 4,945.6 | 478.6 | 2.01 |
| pool | native | seq-write-1m-durable | 1 | 8 | 6 | 82.1 | 79.8 | 84.1 | 81.8 | 82.1 | 9,358 | 118,570 | 176,067 | 197,655 | 4,947.2 | 471.4 | 2.01 |
| pool | native | seq-write-1m-durable | 1 | 16 | 6 | 81.9 | 76.8 | 84.5 | 81.6 | 81.9 | 9,425 | 117,961 | 174,414 | 217,453 | 4,872.8 | 470.6 | 2.01 |
| pool | native | seq-write-1m-volatile | 1 | 4 | 6 | 142.1 | 137.7 | 144.0 | 137.8 | 142.1 | 3,444 | 193,660 | 249,980 | 319,111 | 5,205.6 | 438.4 | 2.00 |
| pool | native | seq-write-1m-volatile | 1 | 8 | 6 | 141.2 | 126.0 | 145.0 | 137.5 | 141.2 | 3,468 | 199,714 | 256,449 | 388,548 | 5,198.3 | 441.2 | 2.00 |
| pool | native | seq-write-1m-volatile | 1 | 16 | 6 | 139.0 | 127.7 | 140.7 | 135.2 | 139.0 | 3,448 | 200,224 | 274,408 | 354,743 | 5,196.0 | 441.6 | 2.00 |
| recovery-native | native | crash-fill-data | 8 | 4 | 6 | 2,372.8 | 1,581.8 | 2,775.9 | 799.8 | 148.3 | 403 | 34,430 | 95,504 | 259,236 | 752.0 | 236.4 | n/a |
| recovery-native | native | crash-fill-meta | 32 | 4 | 6 | 5,462.6 | 5,374.6 | 5,521.4 | 5,371.7 | n/a | 2,880 | 129,510 | 145,041 | 172,880 | 266.2 | 102.5 | n/a |
| recovery-native | native | delete-all | 32 | 4 | 1 | 3,293.2 | 3,293.2 | 3,293.2 | 3,257.5 | n/a | 4,479 | 55,845 | 450,453 | 3,848,588 | 339.5 | 177.3 | n/a |
| recovery-object | object-enc | crash-fill-data | 8 | 4 | 6 | 1,668.6 | 1,459.0 | 1,952.2 | 1,479.4 | 104.3 | 3,288 | 21,969 | 144,832 | 195,369 | 566.4 | 98.3 | n/a |
| recovery-object | object-enc | crash-fill-meta | 32 | 4 | 6 | 6,429.0 | 6,259.0 | 6,592.1 | 6,429.0 | n/a | 4,694 | 10,847 | 37,412 | 119,530 | 271.1 | 107.1 | n/a |
| recovery-object | object-enc | delete-all | 32 | 4 | 1 | 2,832.1 | 2,832.1 | 2,832.1 | 2,830.0 | n/a | 7,127 | 46,519 | 449,573 | 3,305,491 | 455.7 | 216.2 | n/a |
| recovery-object | object-plain | crash-fill-data | 8 | 4 | 6 | 2,143.9 | 1,583.9 | 2,570.7 | 1,601.0 | 134.0 | 411 | 43,398 | 120,875 | 240,161 | 498.0 | 96.2 | n/a |
| recovery-object | object-plain | crash-fill-meta | 32 | 4 | 6 | 9,190.5 | 8,515.6 | 9,608.6 | 9,190.5 | n/a | 3,185 | 8,450 | 19,278 | 55,110 | 206.5 | 86.7 | n/a |
| recovery-object | object-plain | delete-all | 32 | 4 | 1 | 3,630.2 | 3,630.2 | 3,630.2 | 3,628.4 | n/a | 5,174 | 45,151 | 332,189 | 2,446,559 | 351.9 | 171.0 | n/a |
| small-native | native | create | 1 | 4 | 6 | 288.9 | 267.2 | 321.1 | 286.8 | 5.5 | 3,166 | 7,118 | 90,644 | 171,206 | 1,039.1 | 443.1 | 3.11 |
| small-native | native | create | 8 | 4 | 6 | 943.0 | 855.5 | 987.1 | 887.3 | 18.0 | 6,722 | 48,204 | 152,556 | 194,320 | 722.8 | 186.8 | 2.68 |
| small-native | native | create | 32 | 4 | 6 | 1,272.1 | 1,167.0 | 1,290.2 | 928.8 | 24.3 | 10,103 | 335,658 | 531,040 | 648,990 | 707.2 | 177.8 | 2.55 |
| small-native | native | create-all | 32 | 4 | 1 | 904.8 | 904.8 | 904.8 | 896.8 | 17.3 | 10,357 | 371,200 | 501,519 | 1,267,579 | 631.5 | 126.6 | 2.11 |
| small-native | native | delete | 1 | 4 | 6 | 799.1 | 767.8 | 841.8 | 747.6 | n/a | 1,209 | 2,262 | 5,336 | 22,138 | 554.8 | 406.9 | n/a |
| small-native | native | delete | 8 | 4 | 6 | 3,404.5 | 3,098.0 | 3,545.4 | 3,030.2 | n/a | 2,228 | 5,228 | 12,691 | 59,549 | 349.7 | 220.0 | n/a |
| small-native | native | delete | 32 | 4 | 6 | 9,198.2 | 8,813.5 | 9,845.9 | 3,891.8 | n/a | 3,130 | 10,334 | 15,306 | 30,191 | 280.1 | 160.6 | n/a |
| small-native | native | mkdir | 32 | 4 | 1 | 11,638.9 | 11,638.9 | 11,638.9 | 11,324.7 | n/a | 2,553 | 7,360 | 11,485 | 13,684 | 120.0 | 27.0 | n/a |
| small-native | native | read | 1 | 4 | 6 | 1,432.5 | 841.1 | 1,563.6 | 1,432.5 | 27.4 | 639 | 1,562 | 3,148 | 18,524 | 232.4 | 1.7 | n/a |
| small-native | native | read | 8 | 4 | 6 | 14,050.4 | 8,932.0 | 16,081.1 | 14,050.4 | 268.9 | 522 | 1,248 | 1,986 | 16,524 | 181.2 | 0.1 | n/a |
| small-native | native | read | 32 | 4 | 6 | 14,180.2 | 11,378.2 | 15,312.4 | 14,180.1 | 271.4 | 2,214 | 3,320 | 4,970 | 51,371 | 171.7 | 0.1 | n/a |
| small-native | native | readdir | 1 | 4 | 6 | 23,027.3 | 19,355.8 | 23,594.1 | 23,027.2 | n/a | 36 | 218 | 473 | 10,700 | 41.1 | 0.1 | n/a |
| small-native | native | readdir | 8 | 4 | 6 | 184,545.5 | 183,250.4 | 186,116.8 | 184,545.2 | n/a | 41 | 60 | 334 | 20,052 | 42.9 | 0.0 | n/a |
| small-native | native | readdir | 32 | 4 | 6 | 186,700.8 | 185,062.3 | 189,126.3 | 186,700.4 | n/a | 41 | 5,993 | 16,064 | 110,013 | 42.6 | 0.0 | n/a |
| small-native | native | rename | 1 | 4 | 6 | 693.8 | 577.6 | 711.2 | 659.9 | n/a | 1,370 | 2,968 | 7,342 | 28,267 | 500.9 | 312.1 | n/a |
| small-native | native | rename | 8 | 4 | 6 | 2,986.1 | 2,664.6 | 3,030.4 | 2,838.2 | n/a | 2,515 | 6,107 | 14,099 | 194,009 | 342.1 | 168.7 | n/a |
| small-native | native | rename | 32 | 4 | 6 | 6,408.7 | 5,663.4 | 6,681.6 | 5,811.6 | n/a | 4,490 | 11,946 | 38,702 | 215,395 | 288.3 | 138.8 | n/a |
| small-native | native | stat | 1 | 4 | 6 | 69,755.8 | 51,213.6 | 116,682.8 | 69,755.6 | n/a | 11 | 134 | 271 | 8,898 | 12.4 | 0.0 | n/a |
| small-native | native | stat | 8 | 4 | 6 | 678,919.1 | 523,998.3 | 906,130.3 | 678,917.0 | n/a | 8 | 26 | 152 | 24,835 | 11.5 | 0.0 | n/a |
| small-native | native | stat | 32 | 4 | 6 | 557,114.3 | 468,365.0 | 843,721.5 | 557,112.6 | n/a | 14 | 944 | 7,581 | 40,802 | 13.8 | 0.0 | n/a |
| small-object | object-enc | create | 1 | 4 | 6 | 253.9 | 234.6 | 288.5 | 247.1 | 4.9 | 3,648 | 9,483 | 41,509 | 126,831 | 1,176.6 | 626.2 | 3.33 |
| small-object | object-enc | create | 8 | 4 | 6 | 950.4 | 868.4 | 1,033.5 | 929.6 | 18.2 | 7,205 | 47,934 | 106,204 | 138,900 | 877.6 | 364.8 | 2.89 |
| small-object | object-enc | create | 32 | 4 | 6 | 1,490.5 | 1,352.6 | 1,520.5 | 1,461.5 | 28.5 | 18,618 | 100,349 | 124,717 | 160,103 | 814.2 | 320.8 | 2.80 |
| small-object | object-enc | create-all | 32 | 4 | 1 | 1,564.8 | 1,564.8 | 1,564.8 | 1,564.2 | 30.0 | 12,286 | 106,663 | 192,000 | 668,569 | 672.9 | 250.8 | 2.19 |
| small-object | object-enc | delete | 1 | 4 | 6 | 688.0 | 641.5 | 722.6 | 627.1 | n/a | 1,368 | 3,384 | 6,076 | 22,510 | 538.3 | 353.9 | n/a |
| small-object | object-enc | delete | 8 | 4 | 6 | 2,866.9 | 2,682.1 | 3,166.8 | 2,439.9 | n/a | 2,536 | 7,334 | 12,844 | 50,844 | 394.6 | 186.4 | n/a |
| small-object | object-enc | delete | 32 | 4 | 6 | 3,622.6 | 3,374.4 | 3,868.2 | 3,290.2 | n/a | 8,128 | 19,556 | 103,945 | 411,992 | 370.8 | 162.8 | n/a |
| small-object | object-enc | mkdir | 32 | 4 | 1 | 10,849.0 | 10,849.0 | 10,849.0 | 10,395.6 | n/a | 2,673 | 5,550 | 6,988 | 8,840 | 147.0 | 37.3 | n/a |
| small-object | object-enc | read | 1 | 4 | 6 | 992.4 | 979.2 | 1,547.2 | 992.4 | 19.0 | 988 | 1,688 | 2,378 | 22,903 | 242.1 | 2.6 | n/a |
| small-object | object-enc | read | 8 | 4 | 6 | 12,419.8 | 11,464.9 | 15,268.3 | 12,419.8 | 237.7 | 625 | 1,402 | 2,096 | 101,732 | 219.9 | 0.1 | n/a |
| small-object | object-enc | read | 32 | 4 | 6 | 20,647.8 | 15,769.6 | 32,157.7 | 20,647.7 | 395.2 | 1,308 | 4,912 | 6,690 | 37,038 | 222.8 | 0.1 | n/a |
| small-object | object-enc | readdir | 1 | 4 | 6 | 5,476.4 | 5,170.0 | 5,938.1 | 5,476.4 | n/a | 142 | 971 | 1,267 | 15,238 | 158.5 | 0.4 | n/a |
| small-object | object-enc | readdir | 8 | 4 | 6 | 41,283.1 | 40,816.4 | 41,994.8 | 41,283.0 | n/a | 185 | 454 | 1,124 | 58,370 | 189.5 | 0.0 | n/a |
| small-object | object-enc | readdir | 32 | 4 | 6 | 40,421.6 | 40,019.0 | 41,429.0 | 40,421.5 | n/a | 186 | 12,936 | 22,040 | 64,336 | 190.6 | 0.0 | n/a |
| small-object | object-enc | rename | 1 | 4 | 6 | 539.3 | 348.4 | 578.9 | 504.2 | n/a | 1,766 | 3,903 | 9,782 | 133,359 | 704.3 | 396.4 | n/a |
| small-object | object-enc | rename | 8 | 4 | 6 | 2,273.4 | 1,681.3 | 2,363.5 | 2,133.0 | n/a | 3,274 | 7,411 | 17,976 | 406,054 | 517.2 | 233.6 | n/a |
| small-object | object-enc | rename | 32 | 4 | 6 | 2,619.9 | 2,067.4 | 2,696.7 | 2,414.3 | n/a | 11,646 | 25,648 | 99,508 | 771,940 | 490.4 | 218.4 | n/a |
| small-object | object-enc | stat | 1 | 4 | 6 | 18,821.6 | 13,523.1 | 31,778.8 | 18,821.5 | n/a | 21 | 304 | 474 | 15,378 | 30.2 | 0.1 | n/a |
| small-object | object-enc | stat | 8 | 4 | 6 | 318,992.0 | 278,572.3 | 399,511.6 | 318,991.3 | n/a | 20 | 131 | 326 | 92,115 | 23.4 | 0.0 | n/a |
| small-object | object-enc | stat | 32 | 4 | 6 | 303,118.7 | 276,451.4 | 435,984.3 | 303,117.5 | n/a | 24 | 2,818 | 9,250 | 57,174 | 25.1 | 0.0 | n/a |
| small-object | object-plain | create | 1 | 4 | 6 | 291.9 | 270.2 | 324.5 | 289.5 | 5.6 | 3,250 | 6,640 | 40,820 | 279,515 | 967.1 | 548.9 | 3.15 |
| small-object | object-plain | create | 8 | 4 | 6 | 928.0 | 645.6 | 1,033.3 | 917.5 | 17.8 | 7,448 | 46,570 | 87,460 | 136,491 | 721.9 | 317.4 | 2.73 |
| small-object | object-plain | create | 32 | 4 | 6 | 2,264.6 | 2,163.6 | 2,325.9 | 2,220.7 | 43.3 | 11,120 | 73,760 | 92,374 | 128,928 | 610.2 | 254.3 | 2.60 |
| small-object | object-plain | create-all | 32 | 4 | 1 | 2,020.9 | 2,020.9 | 2,020.9 | 2,019.5 | 38.7 | 8,922 | 99,157 | 196,998 | 499,292 | 534.5 | 198.6 | 2.14 |
| small-object | object-plain | delete | 1 | 4 | 6 | 754.8 | 713.8 | 803.2 | 704.4 | n/a | 1,282 | 2,538 | 4,429 | 14,436 | 449.4 | 301.5 | n/a |
| small-object | object-plain | delete | 8 | 4 | 6 | 3,068.4 | 1,922.5 | 3,318.0 | 2,712.8 | n/a | 2,500 | 6,040 | 11,184 | 515,461 | 308.6 | 158.0 | n/a |
| small-object | object-plain | delete | 32 | 4 | 6 | 2,052.0 | 1,289.1 | 8,498.8 | 1,975.8 | n/a | 4,202 | 50,200 | 109,340 | 1,347,136 | 330.5 | 165.8 | n/a |
| small-object | object-plain | mkdir | 32 | 4 | 1 | 12,544.8 | 12,544.8 | 12,544.8 | 12,199.4 | n/a | 2,460 | 5,017 | 7,037 | 8,313 | 118.0 | 27.3 | n/a |
| small-object | object-plain | read | 1 | 4 | 6 | 1,286.3 | 1,226.2 | 1,851.8 | 1,286.3 | 24.6 | 740 | 1,450 | 1,962 | 67,139 | 186.2 | 2.2 | n/a |
| small-object | object-plain | read | 8 | 4 | 6 | 16,116.9 | 13,247.8 | 18,153.8 | 16,116.8 | 308.5 | 475 | 1,280 | 1,936 | 26,202 | 165.9 | 0.1 | n/a |
| small-object | object-plain | read | 32 | 4 | 6 | 17,966.5 | 16,136.3 | 38,112.8 | 17,966.5 | 343.9 | 1,555 | 5,478 | 7,053 | 69,923 | 178.3 | 0.1 | n/a |
| small-object | object-plain | readdir | 1 | 4 | 6 | 23,232.9 | 21,512.4 | 25,047.5 | 23,232.9 | n/a | 34 | 242 | 500 | 11,598 | 40.4 | 0.1 | n/a |
| small-object | object-plain | readdir | 8 | 4 | 6 | 186,087.9 | 183,209.4 | 187,919.3 | 186,087.4 | n/a | 41 | 59 | 334 | 29,392 | 42.4 | 0.0 | n/a |
| small-object | object-plain | readdir | 32 | 4 | 6 | 185,631.7 | 182,698.5 | 188,030.3 | 185,631.1 | n/a | 41 | 5,999 | 16,066 | 418,031 | 42.9 | 0.0 | n/a |
| small-object | object-plain | rename | 1 | 4 | 6 | 678.0 | 628.7 | 707.2 | 644.3 | n/a | 1,404 | 2,924 | 5,212 | 18,743 | 502.0 | 316.2 | n/a |
| small-object | object-plain | rename | 8 | 4 | 6 | 2,685.6 | 712.7 | 2,999.3 | 2,551.6 | n/a | 2,790 | 6,780 | 15,525 | 768,744 | 356.6 | 177.7 | n/a |
| small-object | object-plain | rename | 32 | 4 | 6 | 5,672.5 | 2,169.1 | 6,204.8 | 5,384.0 | n/a | 4,953 | 14,034 | 83,480 | 287,868 | 290.2 | 136.2 | n/a |
| small-object | object-plain | stat | 1 | 4 | 6 | 70,920.3 | 50,419.1 | 95,706.3 | 70,920.1 | n/a | 10 | 148 | 284 | 30,561 | 11.5 | 0.0 | n/a |
| small-object | object-plain | stat | 8 | 4 | 6 | 687,123.5 | 538,277.0 | 906,593.3 | 687,121.1 | n/a | 8 | 26 | 162 | 82,233 | 11.3 | 0.0 | n/a |
| small-object | object-plain | stat | 32 | 4 | 6 | 562,598.1 | 463,455.8 | 852,763.1 | 562,596.5 | n/a | 14 | 990 | 7,317 | 72,416 | 13.6 | 0.0 | n/a |

