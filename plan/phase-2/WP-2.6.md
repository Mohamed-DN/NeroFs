# WP-2.6 — Baseline benchmark

- Step: 2.6 (`plan/phase-2/PHASE-2-PLAN.md` §2.2, WP-2.6)
- Branch: `claude/project-thread-q37k4b` (harness and brief)
- Gates: G1, G2, G3
- Depends on: every feature WP of the phase (2.4c, the two data-safety fixes, 2.5a to 2.5d) merged
- Absorbs: `B-P2-03` (recovery time), `B-P2-14` (blocking pool size), the ADR-0014 name-hash trigger
- Rules bound here: `T-B1` to `T-B7`, `Q2-26`, `R-1.3-10`, `R-1.7b-9`, `R-1.7b-13`, `R-1.7b-14`,
  `BENCHMARK_STRATEGY.md` §1
- Status: harness checked against `main` at `e2c09a2`; §6 was read at `2b89d8f`. Trial-run in a cloud
  container (§7); **no result has been measured on the lab.** Times below
  marked "estimate" come from `phase2.py plan`; statements marked "by reading" come from the code.

## 1. Goal

Publish the Phase 2 baseline (exit criterion E6) with raw data: 1M small files, sequential and random
I/O, on Native File Mode, the plain object plane and the encrypted object plane; recovery time; drain,
key roll and scrub throughput. Meet each "B" threshold or act on its trigger.

The driver calls the VFS in process. No protocol is involved, so results are not comparable with the
mini-beta's NFS numbers.

## 2. Deviation from the accepted plan: time-limited small-file phases

**Provisional choice (2026-12-22), made by the project coordinator, not by the owner. It can be
changed until the first measured run.** `T-B1` as accepted has every phase visit all 1,000,000 files, at
1, 8 and 32 threads, 6 runs, on three stores. That does not fit the lab:

- By reading, create, write, rename and delete each wait for one journal sync. One round over 1M
  files is about 3.1M syncs. The mini-beta measured 579 syncs/s on the lab's journal disk
  (`reports/mini-beta-evidence.md` §6.2). One round at 1 thread is then about 90 minutes of syncs, and
  the 18 rounds at 1 thread about 27 hours.
- At 8 and 32 threads, perfect group commit still needs about 3.4 and 0.8 hours. The floor for `T-B1`
  alone is about 31 hours, before any data I/O.
- A lab window needs the owner's Immich VM stopped, with a 3 h restart failsafe.

| | `T-B1` as accepted (`--profile full`) | Provisional (`--profile timed`) |
|---|---|---|
| Data set | 1M files, 10,000 directories | the same |
| stat, read, readdir | every file or directory | random order, 30 s per phase, starting again when every one was visited |
| create, rename, delete | every file (rename 10 %) | extra files on top of the 1M, 30 s per phase |
| Threads, runs, stores | 1, 8, 32; 6 runs; 3 stores | the same |
| Create over all 1M files | 6 runs per thread count | once per store, 32 threads (population) |
| Delete over all 1M files | 6 runs per thread count | once per store, 32 threads, after the recovery runs |

What is lost: medians over a complete create or delete of 1M files, and rename and delete of files that
are not in any cache (the timed phases use files made moments before). Every table and report made from
this profile must say "time-limited"; `phase2_report.py` prints it. Both profiles are implemented.

## 3. What is measured

| Threshold | Group in `phase2.py` | Measurement |
|---|---|---|
| T-B1 | `small-object`, `small-native` | stat (one lookup), read, readdir (a whole directory), create (create + one write), rename (to another directory), delete |
| T-B2 | `large-*` | 1 MiB sequential reads, `volatile` writes, `local-durable` writes on a 16 GiB file |
| T-B3 | `large-*` | 4 KiB random reads and `local-durable` writes, 1, 8, 32 threads |
| T-B4 | `small-object` | encrypted / plain ratio of median create and lookup throughput inside the process, per thread count, ≥ 0.85. For lookups see §3.1 |
| T-B4, lookups | `nfs_lookup.py` | the same ratio for LOOKUP over NFS, ≥ 0.85, per thread count (§3.1) |
| T-B5 | `recovery-*` | engine open and total open after an abort that leaves the most there can be to replay: 64 MiB of data, or 30 s of creates (at most 100,000, the records of one checkpoint and a full backlog) |
| T-B6 | report, `--baseline` | loss above 10 % against an earlier result of the same profile; the first baseline has nothing to compare with |
| T-B7 | `key-roll`, `key-roll-openbao` | roll with 4,096 domains, one erased, on the sealed file and on the lab OpenBao |
| B-P2-14 | `pool` | large-file phases with 4, 8 and 16 pool threads on Native File Mode, 15 s per phase |
| — | `gc` | one GC pass over a 2 GiB file whose packs are two thirds dead: its duration, and the latency of 4 KiB `local-durable` writes sent every 2 ms before, during and after it. Object stores only; no remote tier |
| — | `drain` | `drain_remote` of 4 GiB to the lab S3 server |
| — | every group | CPU per operation, applier-thread CPU (this is where carving and sealing run), bytes written to disk per byte of data |
| — | **not implemented** | scrub throughput: the scrub API arrives with WP-2.5b, which has to come first |

Verdict rules, fixed before any run:

- `T-B4` compares medians. At 1 thread the disk sync hides most CPU cost, so CPU per operation is
  reported next to it.
- `T-B5` and `T-B7` judge the **slowest** run, because a restart that is sometimes too slow is too slow.
- Fewer than 5 runs, a smoke run, an unclean tree or shared disks give "no verdict", never a pass.

### 3.1 Lookups of T-B4 are judged over NFS (provisional)

**This changes a target after its result was seen.** Proposed on 2026-12-23, after the lab had measured
the ratio inside the process; accepted under the owner's general authorisation of 23 December, which did not
name this point; **to be confirmed by the owner at the phase exit.** Until then it is provisional.

- What was seen: about 0.60 at 1 thread in a short lab run (median of 3), against a target of 0.85. An
  encrypted lookup opens three sealed values, and an unencrypted one does little else than read them.
  In a cloud container the shared read transaction then moved it from 0.62 to 0.54 (no lab figure yet).
- Why change it: nobody meets a lookup inside the process. A client also pays for the request, which costs both
  datasets the same. Making the unencrypted path faster also makes the old ratio worse, although every user gains.
- What stays: the number 0.85, the thread counts, and the ratio inside the process. `phase2_report.py`
  still prints that ratio and still says FAIL below 0.85; the published report must say "not reached".
  Create is judged as before.
- What is new: `tools/bench/nfs_lookup.py` runs one server with a plain and an encrypted object dataset and
  sends LOOKUP calls over loopback, one call in flight per connection. The client has no cache. Server and
  client each have half of the CPUs for themselves, so the client's work does not hide the cost of encryption
  when the server is busy; loopback adds no wire delay, which would hide it when the server is idle. The report
  prints the ratio of server CPU per lookup beside the throughput. Results from a second machine may be reported
  beside it but do not decide.
- The verdict rule (12 to 40 alternated rounds and a 95 % interval) is in the script and was fixed before
  any lab run. What was known by then: two rounds of a smoke run in a cloud container (20,000 files, 4 shared
  CPUs) printed 0.85, 0.91 and 0.89 at 1, 8 and 32 threads. The CPUs were separated after that, because sharing
  them favoured encryption; the same try-out then printed 0.91, 0.96 and 0.89. These numbers are no result.
- One measured run per commit. Every run that was started is reported, also one that failed or was given up:
  repeating a run until it passes would void the interval.
- Limits: each run has one data set, so the interval covers the variation between rounds only. The warm-up looks
  up every file, but with 1M files the metadata may not fit redb's 256 MiB cache; the report prints the file sizes.
  The two halves of the CPUs may be threads of the same cores: record `lscpu -e` of the lab beside the run.
- The files are empty, because a lookup reads the directory entry and the attributes and no content.
- It can fail too. Then T-B4 has failed, and the target is not moved a second time.

## 4. Method

1. Real stack: file journal, redb, `NativeData` or `ObjectData` on three separate ext4 disks, default
   `VfsOptions`.
2. Before every phase everything is checkpointed, dirty pages are written back and the page cache is
   dropped. The program stops if it cannot do that. redb's own 256 MiB cache stays warm between phases
   of a process, as in a running server; an unmeasured lookup of every file fills it before
   the first thread count, and thread counts rotate per run.
3. An acknowledged mutation is not finished work: the time to apply and checkpoint afterwards is
   recorded separately (`tail_s`) and included in "sustained".
4. Reads check a stamp in the data. Written content is always new, because the object plane stores an
   identical chunk only once.
5. The two object stores live side by side and alternate, so the `T-B4` pair is measured minutes apart.
6. Raw rows of every attempt are kept. Failed and interrupted attempts never count and are listed in the
   report. No device names, host names or paths are recorded; `scrub.sh` checks before a commit.
7. Limits: one virtual machine whose hypervisor cache mode is not verified, and examples are built with
   the workspace's `test-util` features, which by reading add types and hooks but no work on these paths.

## 5. Lab time

Estimates from `phase2.py plan`, to be replaced by the trial run's observations:

| Group | Minutes |
|---|---:|
| `small-object` | 157 |
| `recovery-object` | 98 |
| `small-native` | 83 |
| `recovery-native` | 31 |
| `large-native`, `pool` | 101 |
| `large-object-plain`, `large-object-enc` | 96 |
| `gc`, `drain`, `key-roll`, `key-roll-openbao` | 67 |
| **Total** | **about 10.6 h: 6 windows** |

A window is 130 minutes of measuring by default, which leaves 50 of the failsafe's 180 minutes for
shutting VMs down, starting them, the upload, the build and restarting VM 110. `phase2.py` starts a job
only if it should end inside the window, stops with exit code 10 otherwise and continues with the
same command. Data sets stay on the lab disks between windows. Start each window's clock after the build:
if less than 130 minutes remain before the failsafe fires, pass a smaller `--window-min`, because VM 110
starting next to VM 250 would spoil the measurement.

`--profile full` is estimated at about 47 h (26 windows).

## 6. Expected trouble, by reading the code

By reading; none of this is measured on the lab. The benchmark is built to show it, and not to be stopped by it.

| # | Observation | Where | Effect on the baseline |
|---|---|---|---|
| R1 | Fixed: opening the object plane reads only the header, footer and index of each local pack. Before, it read every pack in full, although it checked nothing more: a chunk is verified when it is read, and scrub reads all of them. | `nerofs-storage/src/object/pack.rs`, `read_pack_index` | Whether `T-B5` holds on both object stores has to be measured on the lab. |
| R2 | Fixed: small writes are folded per checkpoint and stored once, with the rest of their 64 KiB block (`STORAGE_ENGINE_DESIGN.md`, "Carve pass"). Before, each stored a whole chunk again. | `nerofs-vfs/src/carve.rs` | The harness still caps the phase at 1,024 writes on the object plane; the cap can be raised once the lab has measured the change. |
| R3 | Fixed: space is checked before a write is acknowledged (`WP-2.5a`), so a full tier refuses writes with `NoSpace` and the dataset stays usable. | `vfs/admit.rs` | A random-write load can still fill the tier; the driver collects between phases. |
| R4 | Outdated: the server collects on a schedule since `WP-2.2c`. The benchmark runs without the server. | `nerofs-server/src/maintenance.rs` | The driver reclaims dead packs itself between phases, outside the measured time. |
| R5 | A file written in 1 MiB pieces is chunked piece by piece, so its chunks are at most 1 MiB, not the 4 MiB average of the policy. | `carve_and_stage` | Chunk size and pack index size differ from the design values. |
| R6 | Every read clones the file's whole manifest. | `ObjectData::read_at` | For a 16 GiB file of 1 MiB chunks that is about 16,000 extents per 4 KiB read. |
| R7 | A GC pass holds the mutation lock from start to end, so every write waits for it, and it builds one compacted pack of all live chunks in memory. | `nerofs-vfs/src/vfs/gc.rs`, `run_gc`; `LocalTier::stage_compacted_pack` | In the cloud trial a write waited as long as the whole pass took. The `gc` group shows the pause as the largest write latency. With much fragmented data the pass may also need more memory than the lab has. |

R1 and R2 are worth fixing before the baseline: they would otherwise dominate the object-plane numbers.
That is a scheduling decision for the controller, not part of this package.

## 7. Work left

Done: trial run in a cloud container (2026-12-22, commit `dbfeb5a`, shared disk), a check of function
only. All 34 smoke jobs completed, among them six aborts each followed by a reopen, `drain` against
RustFS and `key-roll` against OpenBao, both in throwaway containers. Its speeds say nothing about the lab.
The `gc` group was added afterwards and tried in the same way. On 2026-12-22 all 36 smoke jobs also completed
there on this branch merged with `main` at `e2c09a2`, with umask 000. A lab trial of `430c32e` had stopped after
14 of 32 jobs, because NeroFS now refuses a data directory that its group can write to; the harness creates
its directories with mode 0700 since then.

Done: lab trial of `d08bbda` (2026-12-22), 32 of 32 jobs in 19 minutes, one run per value, so nothing in it is a
result. It showed what the harness had to change, and what the measured run should expect:

- More than half of the time went into waiting for the load average to fall after the harness's own jobs. The
  check now looks at the CPU in use at that moment.
- Lookups of 20,000 files ended in 26 to 811 ms, with a cold metadata cache at 1 thread only. They now run for the
  full time, after an unmeasured warm-up.
- A recovery row did not say how much was replayed. The crash job now prints a `crash-fill-*` row.
- Encrypted lookups cost about twice the CPU of plain ones and encrypted listings about twelve times, so the
  lookup half of `T-B4` will probably fail.
- Native recovery after 3 s of creates took 5.9 s. The measured run creates for 30 s (at most 262,144 files), so
  `T-B5` may fail on Native File Mode as well.
  It did in the lab trial of 24 December 2026 on bf0ef205: up to 46.1 s against 30 s in all six runs. The replay truncated
  and synced every file of the interval, although nearly all were there and empty. It now leaves those alone, and the
  look at the file sizes before the replay uses several threads. On the lab: 24.2 to 29.9 s, almost without
  margin. The rest of the time is spread over the whole replay, so a checkpoint now also runs after 50,000 records and
  writers wait above 50,000 unapplied ones; before, 30 s of creates or 262,144 of them could pile up. That is the
  shorter cadence that `T-B5` names as its remedy. The effect has to be measured on the lab.
- On the object plane, ops/s of `rand-write-4k` is only the journal's speed: 1,024 writes were acknowledged in 0.13
  to 1.7 s and applied in 11 s more. Only the sustained rate may be quoted.
- `drain` and `key-roll-openbao` have not run on the lab yet.

Done: measured run on the lab (2026-12-28, `309ba3ec`, 148 of 148 jobs), see `reports/bench-2.6/report.md`. Missed: `T-B4`
create with 32 threads, and on the encrypted object store `T-B5` engine open and, narrowly, open and replay. Each
needs a repair with a new measurement or a ruling (§9, point 2).

1. **Trial run** (`--profile smoke`, about 36 minutes estimated) in a lab window that is open anyway,
   on any commit that has this branch. It checks the harness; its numbers are never published.
2. After each feature merge, rebuild. Expected touch points: `Principal` and `IoContext` (2.4c),
   `VfsOptions` and record kinds (2.5a, 2.5c), dataset creation with domains (2.5d).
3. After WP-2.5b: add the scrub job and its row in §3.
4. Set up the S3 and OpenBao servers on the lab and try `drain` and `key-roll-openbao` there.
5. Decide R1 and R2 (§6) before the measured run.
6. Measured run on the merged Phase 2 commit with a clean tree, in 5 or 6 windows.
7. Report and scrubbed raw data in `plan/phase-2/reports/bench-2.6/`; a ruling or ADR for every
   threshold that fails; the pool-size decision for B-P2-14.
8. Package wrap-up: `LEDGER.md`, `CHANGELOG.md`, `PROJECT_STATUS.md`.

## 8. Lab commands

```bash
# On nerofs-lab, in the extracted tree. The tree has no .git, so name the commit under test.
export PATH="$HOME/.cargo/bin:$PATH" NEROFS_COMMIT=<sha> NEROFS_TREE_DIRTY=false
cargo build --release --locked -p nerofs-vfs --features s3 --example vfs_bench
cargo build --release --locked -p nerofs-security --example key_roll_bench
python3 -m unittest discover -s tools/bench -p 'test_*.py'

# Trial: every group except the two that need lab servers.
python3 -I tools/bench/phase2.py run --profile smoke --out ~/bench-smoke --window-min 60 \
    --group small-object --group recovery-object --group small-native --group recovery-native \
    --group large-native --group pool --group large-object-plain --group large-object-enc \
    --group gc --group key-roll
python3 -I tools/bench/phase2_report.py ~/bench-smoke   # exits 1: a smoke run has no verdicts

# Measured run: the same line in every window, with the same tree and build directory.
python3 -I tools/bench/phase2.py run --out ~/bench-2.6 --window-min 130
```

Lookups over NFS (§3.1). The server must have object mode and encryption:

```bash
cargo build --release --locked -p nerofs-server --bin nerofs-server
cargo build --release --locked -p nerofs-nfs --example nfs_lookup_bench
python3 -I tools/bench/nfs_lookup.py run --smoke --server-commit <sha> --out ~/nfs-lookup-smoke
python3 -I tools/bench/nfs_lookup.py run --server-commit <sha> --out ~/nfs-lookup   # repeat to continue
python3 -I tools/bench/nfs_lookup.py report ~/nfs-lookup
```

Build the server in the same step and log its SHA-256; a verdict needs the server and the script from one commit.
Build it by itself, as shown: together with the examples it would get their `test-util` features.
Do not commit `server.log`; it holds paths.

`drain` needs an S3 server (as in `reports/wp-2.2a-s3-lab.md`) and `key-roll-openbao` an OpenBao server with the
Transit engine. `Q2-26` asks for the S3 server in a separate container; if it shares the lab VM, the
report must say so. Credentials go in environment variables only.

## 9. Acceptance criteria

1. Raw rows, `meta.json`, session captures and the report are committed and scrubbed; every number in
   the report comes from `phase2_report.py`.
2. Every "B" threshold reads "pass", or its trigger has an ADR or a ruling (`T-B4`: ADR-0014 and §3.1; `T-B5`:
   quick-repair or a shorter checkpoint cadence, `R-1.3-10`).
3. The report states the time limit of §2, the platform limits of §4 and the attempts that did not count.
4. B-P2-03 and B-P2-14 are closed with a ruling.
5. G2 review of the harness and the report by someone who wrote neither.
