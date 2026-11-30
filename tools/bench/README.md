# NeroFS benchmark harness (skeleton)

Status: **Experimental**. Implements WP-1.7a (`plan/phase-1/WP-1.7a.md`) from
`docs/BENCHMARK_STRATEGY.md`. It currently measures the **hardware ceiling** of a target
directory with `fio`; it does not benchmark NeroFS itself yet.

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
| `env/` | `uname`, `lscpu`, `meminfo`, target mount line, `df` of the target, tool version (`unknown` if the version command fails) |
| `meta.json` | scenario, runtime, kernel, CPU model and count, memory, CPU governor, target filesystem type, mount options, source device, free space and I/O scheduler, NeroFS commit (with its source: `git` or `env`) and dirty flag, tool version, tool exit code, requested runtime. A capture that fails is `null`, never 0. The measured runtime is read from fio's `job_runtime` by `summarize.py` |

The job runs inside a scratch directory in the target (relative file names, so fio never echoes a
path) and removes it afterwards. The target path itself is not recorded. An existing result
directory is an error. When the harness is copied without `.git`, pass the commit under test as
`NEROFS_COMMIT=<hash>` (and `NEROFS_TREE_DIRTY=true|false`); otherwise `meta.json` has no commit. Exit codes: 2 usage error, 3 required tool missing (nothing is run and no
result directory is created), 4 the tool failed.

## Scenarios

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
