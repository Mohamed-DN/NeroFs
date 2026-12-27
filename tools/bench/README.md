# NeroFS benchmark harness (skeleton)

Status: **Experimental**. Implements WP-1.7a (`plan/phase-1/WP-1.7a.md`) from
`docs/BENCHMARK_STRATEGY.md`. It currently measures the **hardware ceiling** of a target
directory with `fio` (`run.sh`) and compares the NeroFS I/O backends on one target directory
(`io-backend.sh`, WP-1.7b). The Phase 2 baseline (`phase2.py`, WP-2.6) measures the VFS as a whole,
in process and without a network protocol; it is prepared and **has not been run yet**.

## Rule: no number without its raw files

No number may appear in any NeroFS document unless it links to a result directory produced by
this harness, and that directory (raw tool output plus `meta.json`) is committed or stored as a CI
artifact (ROADMAP, "no fabricated numbers"; `AGENTS.md`). The summary script only reads raw files.
Publishing also needs at least 5 runs per scenario and matching durability across systems
(`docs/BENCHMARK_STRATEGY.md` section 1). A single run, such as the committed smoke run, is a
check that the harness works and not a result.

## Run

```sh
tools/bench/run.sh -l                                  # list scenarios
tools/bench/run.sh -t 30 -o ./bench-results rand-write-4k-fsync /mnt/journal-disk
python3 -I tools/bench/summarize.py ./bench-results    # Markdown tables
tools/bench/scrub.sh ./bench-results/<result>          # before committing results; fails on leftovers
```

`run.sh SCENARIO TARGET_DIR` creates `<outdir>/<scenario>-<UTC stamp>/` with:

| File | Content |
|---|---|
| `fio.json` / `mdtest.txt` | raw tool output, untouched |
| `scenario.fio` / `scenario.mdtest` | copy of the scenario definition that ran (for mdtest: the argument line) |
| `fio.stderr` / `mdtest.stderr` | raw tool diagnostics |
| `env/` | `uname`, `lscpu`, `meminfo`, target mount line (file system type, options and device number, no device name), `df` of the target, tool version (`unknown` if the version command fails) |
| `meta.json` | scenario, runtime, kernel, CPU model and count, memory, CPU governor, target filesystem type, mount options, free space and I/O scheduler (no device name: it can carry the host name), NeroFS commit (with its source: `git` or `env`) and dirty flag, tool version, tool exit code, requested runtime. A capture that fails is `null`, never 0. The measured runtime is read from fio's `job_runtime` by `summarize.py` |

The job runs inside a scratch directory in the target (relative file names, so fio never echoes a
path) and removes it afterwards. The target path itself is not recorded. An existing result
directory is an error. When the harness is copied without `.git`, pass the commit under test as
`NEROFS_COMMIT=<hash>` (and `NEROFS_TREE_DIRTY=true|false`); otherwise `meta.json` has no commit. Exit codes: 2 usage error, 3 required tool missing (nothing is run and no
result directory is created), 4 the tool failed.

## I/O backend comparison (`io-backend.sh`)

Status: **Experimental** (WP-1.7b, R-1.7b-9). Compares the blocking pool (4 and 16 threads, `pool4`
and `pool16`) with the opt-in io_uring backend (`uring`) of `nerofs-storage`, through the
`io_backend_bench` example (built in release mode with the `io-uring` feature). It is the A8
measurement (ADR-0003 follow-up); it needs Linux, `cargo` and passwordless `sudo` to drop the page
cache.

```sh
tools/bench/io-backend.sh [-t SECONDS] [-r RUNS] [-s FILE_MIB] [-o OUTDIR] TARGET_DIR
```

Defaults: 10 s per run, 6 runs (a multiple of the 3 backend orders), an 8 GiB data file, output
under `./bench-results`. It creates `<OUTDIR>/io-backend-<UTC stamp>/` with:

| File | Content |
|---|---|
| `results.csv` | one raw row per run: `backend,scenario,queue_depth,run,seconds,ops,bytes,ops_per_s,mib_per_s,p50_us,p99_us,p999_us,max_us` |
| `env/` | `uname`, `lscpu`, `meminfo`, target mount line (file system type and options only), `df` numbers, `rustc` version |
| `meta.json` | schema, runtime per run, runs, data file size, kernel, CPU count, NeroFS commit and dirty flag |

Scenarios: `rand-read-4k` and `rand-write-4k` (queue depths 1, 8, 32), `seq-read-1m` and
`seq-write-1m` (depth 8), `journal-4k` (append 4 KiB then `fdatasync`, depth 1: the journal's
pattern). Before every run the dirty pages are written back and the page cache is dropped (the
script stops without `sudo -n`), and the backend order rotates from run to run. The commit comes
from `NEROFS_COMMIT` when set, otherwise from git (as `run.sh`). Scrub the directory with
`scrub.sh` before committing it, as for `run.sh` results. The target should be the disk under test
and nothing else should run on the machine; `rand-write-4k` is buffered and never synced, so it
measures the page-cache copy and not the disk.

## Phase 2 baseline (`phase2.py`, `phase2_report.py`)

Status: **Experimental** (WP-2.6, `plan/phase-2/WP-2.6.md`: what is measured, why, and how long it
takes). The driver is `crates/nerofs-vfs/examples/vfs_bench.rs`; its module docs define every column.

```sh
cargo build --release --locked -p nerofs-vfs --features s3 --example vfs_bench
cargo build --release --locked -p nerofs-security --example key_roll_bench
python3 -I tools/bench/phase2.py plan                      # jobs, estimated time, lab windows
python3 -I tools/bench/phase2.py run --profile smoke --out ./bench-results/smoke
python3 -I tools/bench/phase2.py run --out ./bench-results/phase2   # repeat in every window
python3 -I tools/bench/phase2_report.py ./bench-results/phase2 > report.md
tools/bench/scrub.sh ./bench-results/phase2                # before committing results
```

`nfs_lookup.py` compares lookups of a plain and an encrypted object dataset over NFS, in alternated
rounds with a fixed verdict rule. Commands and the reason: `plan/phase-2/WP-2.6.md` §3.1 and §8.

Its client, `nfs_lookup_bench`, also times how long a large directory takes to open (job `list`), at rest
or while `--creators` connections create files in it. Start the server by hand, `populate` with
`--dirs 1`, then `list`; the options are at the top of the program.

`run` works only inside `nerofs-bench/` on the three store disks. It stops with exit code 10 before a
job that would not fit in `--window-min` (default 130); the same command continues later. It
refuses a busy machine (`--max-busy-cores`), a rebuilt binary, another commit or another profile in the same `--out`.
The groups `drain` and `key-roll-openbao` need lab servers: `NEROFS_LAB_S3_ENDPOINT`, `_BUCKET`,
`_ACCESS_KEY`, `_SECRET_KEY` and `NEROFS_LAB_BAO_ADDR`, `NEROFS_LAB_BAO_TOKEN`; use `--group` to run
the others without them. The scheduler and the report have tests
(`python3 -m unittest discover -s tools/bench -p 'test_*.py'`).

## Scenarios of `run.sh`

All `fio` scenarios use one job, a 1 GiB file, 2 s ramp time and `-t` seconds of measured time.

| Scenario | Pattern | Durability |
|---|---|---|
| `seq-read-1m` | sequential read 1 MiB, O_DIRECT, QD 4 | n/a |
| `seq-write-1m` | sequential write 1 MiB, buffered, wraps over 1 GiB | one `fdatasync` at the end; the flush tail is inside the measured time (it exceeds the requested runtime), so bandwidth mixes cache speed and the final flush, not a durable ceiling |
| `rand-read-4k-qd1` | random read 4 KiB, O_DIRECT, QD 1 | n/a |
| `rand-read-4k-qd32` | random read 4 KiB, O_DIRECT, QD 32 | n/a |
| `rand-write-4k-fsync` | random 4 KiB overwrite, buffered | `fdatasync` after every write |
| `rand-write-4k-group16` | random 4 KiB overwrite, buffered | one `fdatasync` per 16 writes |
| `seq-write-4k-fsync` | sequential 4 KiB writes wrapping over 1 GiB (overwrite, not a true append), buffered | `fdatasync` after every write |
| `seq-write-4k-group16` | sequential 4 KiB writes wrapping over 1 GiB (overwrite, not a true append), buffered | one `fdatasync` per 16 writes |
| `mdtest-small` | small-file create/stat/read/remove via `mdtest` | none; metadata only |

The `*-fsync` versus `*-group16` pairs show what batching buys (the journal's group commit,
WP-1.2). The `group16` scenarios are a single-threaded stand-in: a real group commit shares one
fsync among concurrent writers. `mdtest-small` needs the `mdtest` binary (part of IOR); if it is
missing, `run.sh` prints that and exits with 3. Its argument line was not exercised yet
(UNVERIFIED) because `mdtest` is not installed on the dev VM.

Not covered yet: network protocols, multi-client runs, encryption overhead, recovery time,
S3 tools, host CPU and NIC metrics, comparison systems. They arrive with their steps.

## What `summarize.py` prints

Per run: IOPS, MiB/s, completion latency p50/p99/p99.9 in microseconds, fsync latency p99 when
`fio` reports it (in the `*-fsync` and `*-group16` scenarios the completion latency covers only
the buffered `write` call, so the durable cost is the fsync column and the IOPS), filesystem, runtime and commit. Per configuration (scenario, filesystem, kernel,
requested runtime and commit): run count, median, min and max IOPS, median MiB/s and median p99. Missing values print `n/a`. A failed run is listed under
"Not summarised" and the script exits 1.

## Caveats

- Results depend on the target's filesystem, mount options and, in a VM, the hypervisor cache
  mode. A cache mode that acknowledges flushes early makes the fsync scenarios look better than the
  disk is (`docs/DEPLOYMENT_ARCHITECTURE.md` section 7). The effect is UNVERIFIED on the lab VM.
- `tmpfs` rejects O_DIRECT; use a real disk.
- Requires `fio` (3.x), bash, `python3`, and optionally `findmnt`/`lscpu`; CI runs
  `shellcheck tools/bench/*.sh`.

## See also: the bottleneck advisor

`nerofs-advisor` (`crates/nerofs-advisor/README.md`, WP-PA1) answers a different question: not how
fast a directory is, but which resource limits a workload on this machine and what to change. It
samples the machine while a workload runs and recommends changes cheapest first. Its reports follow
the same rule as this harness: scrubbed of host identifiers, committed under `plan/perf/reports/`.
