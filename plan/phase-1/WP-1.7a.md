# WP-1.7a — Benchmark harness skeleton

- Phase / step: 1.7a (`docs/EXECUTION_PLAN.md` §4) · Tags: none (tooling, no on-disk or protocol change)
- Gates: G1 (shellcheck of `tools/bench/*.sh` joins the hygiene job), G3
- Implementer: sub-agent (Sonnet)
- Design sources: `BENCHMARK_STRATEGY.md` §1, §3, §4; ROADMAP A8 and "no fabricated numbers";
  `DEPLOYMENT_ARCHITECTURE.md` §7 (lab VM, cache modes) and the `io_backend` section
- Feeds: 1.7b (blocking pool vs io_uring on the lab VM, A8, needs owner authorization)

## Goal

A small, honest harness that records the environment, runs one scenario against a directory,
keeps the raw tool output, and turns result directories into tables whose every number comes from
raw files. First use: measure the raw device ceilings (`fio`) of a target, so later NeroFS numbers
can be compared against the hardware.

## Scope

| Item | Deliverable |
|---|---|
| Runner | `tools/bench/run.sh SCENARIO TARGET_DIR`: environment capture, run, one result directory (`fio.json`, `env/`, `meta.json`) |
| Scenarios | `tools/bench/scenarios/*.fio`: sequential 1 MiB read/write; random 4 KiB read at QD 1 and 32; 4 KiB random and sequential writes with `fdatasync` after every write versus every 16 writes; `mdtest-small.mdtest` (needs `mdtest`) |
| Summary | `tools/bench/summarize.py` (run with `python3 -I`): Markdown tables with units, median and spread |
| Hygiene | `tools/bench/scrub.sh` removes home path, host name, user name, IPv4 addresses before results are committed |
| Docs | `tools/bench/README.md` |
| CI | `shellcheck tools/bench/*.sh` in the hygiene job (only change to `ci.yml`) |
| Evidence | smoke run on the dev VM in `plan/phase-1/reports/bench-smoke/` |

Out of scope: running NeroFS or any other system under test, network protocols, multi-client runs,
host metrics sampling, the TOML scenario format and VM provisioning described in
`BENCHMARK_STRATEGY.md` §4, the regression gate (Phase 3), and the lab VM run (1.7b).

## Rulings (to be logged in `plan/DECISIONS.md` as R-1.7a-n by the controller)

1. **Scenarios are plain `fio` job files plus one argument-line file for `mdtest`, not TOML.**
   Why: `fio` job files are the tool's own documented format, need no parser, and diff well; the
   TOML runner of §4 only pays off once NeroFS scenarios need provisioning. Cost if wrong: port
   about nine small files to TOML later.
2. **`run.sh` is bash and `summarize.py` is Python 3 run with `python3 -I`.** Why: bash matches
   `scripts/*.sh` and the shellcheck gate; JSON parsing in bash would need `jq`, which is one more
   dependency, while `python3` is on every Debian/Ubuntu lab image and `-I` ignores the working
   directory and environment. Cost if wrong: rewrite the 150-line summary in Rust (`xtask`) later.
3. **Fail loudly, never fake.** A missing tool exits 3 before anything is created; a failing tool
   exits 4 and its `meta.json` records the exit code; `summarize.py` lists such runs as failed and
   prints `n/a` for any value absent from the raw file. Why: AGENTS.md "never fabricate". Cost if
   wrong: none worth naming.
4. **Durable-write scenarios use buffered writes with `fdatasync`**, matching how the journal
   persists (`pwrite` then `fdatasync`, WP-1.2), not `O_DIRECT|O_DSYNC`. Read scenarios use
   `O_DIRECT` to measure the device, not the page cache. Why: the ceiling that matters for 1.2 is the
   cost of `fdatasync` on the journal filesystem. Cost if wrong: add `O_DSYNC` scenarios; the
   existing ones stay valid.
5. **"Group commit" here means one `fdatasync` per 16 writes from a single thread.** It shows what
   batching buys, nothing more. The concurrent-writer leader/follower pattern is measured by the
   journal's own benchmark once 1.7b needs it. Why: honest naming and a minimal job file. Cost if
   wrong: add a multi-job scenario; the name `group16` is explicit about what it is.
6. **The recorded environment contains no host name, user name, address or path.** `run.sh` runs the
   tool inside the scratch directory with relative file names, so `fio` never echoes a path, and
   `scrub.sh` (required before committing) also fails on any leftover identifier, IPv4 address or
   absolute path outside `/dev`, `/proc`, `/sys` (review finding, fix round 1). Why:
   repository rule on identifiers. Cost if wrong: an identifier is committed and history needs a
   rewrite, which is why the scrub checks and fails.
7. **One run per result directory; repeats are separate directories.** `summarize.py` aggregates
   runs of the same scenario and warns below 5 runs. Why: the append-only result rule of §4, and
   the 5-run rule of §1 stays enforceable. Cost if wrong: add a `-n` loop to `run.sh`.
8. **`mdtest-small` ships untested.** `mdtest` is not installed on the dev VM, so the scenario
   cannot have run; its argument line is UNVERIFIED. It exists so the missing-tool path is real
   and the metadata family from §3 has a defined slot. Cost if wrong: fix the argument line when
   IOR is installed.
9. **The smoke run is committed under `plan/phase-1/reports/bench-smoke/` with a README saying it
   is a dev-VM smoke run.** Why: the CI gate and reviewers need evidence that the harness works;
   labelling prevents the numbers being quoted. Cost if wrong: delete the directory.

## Acceptance criteria

1. `run.sh` records kernel, CPU model and count, memory, the target's filesystem type, mount
   options and source device, the NeroFS commit and dirty flag (empty outside a checkout), and the
   tool version in `meta.json`; raw tool output is stored unmodified next to it.
2. Every `fio` scenario listed in Scope runs on the dev VM for 10 s and produces a result
   directory; the exit code of `fio` is stored; a nonzero code makes `run.sh` exit 4.
3. A scenario whose tool is missing (`mdtest-small` on the dev VM) exits 3 with a message and
   creates no result.
4. `summarize.py` prints a table with units whose numbers are all read from `fio.json`/`meta.json`;
   absent values show `n/a`; failed runs are listed and the exit code is 1.
5. `shellcheck tools/bench/*.sh` is clean locally and runs in CI.
6. The committed smoke results contain no IP address, host name, user name or home path
   (`scrub.sh` passes) and are labelled as a dev-VM smoke run.
7. Nothing in the repository quotes a benchmark number outside `plan/phase-1/reports/bench-smoke/`.

## Fix round 1 (G2 review) rulings

10. **The commit under test may be passed as `NEROFS_COMMIT`** (with `NEROFS_TREE_DIRTY`) when the
    harness runs from a copy without `.git`; `meta.json` records whether the commit came from `git`
    or `env`. Why: the dev and lab VMs receive tarballs. Cost if wrong: a caller passes a wrong
    hash, which is why the source is recorded and the smoke run uses the hash of the committed harness.
11. **Result directories are append-only (`mkdir` without `-p`); failed captures are `null`.**
    Why: a reused directory or a fake `0` would silently mix or invent data. Cost if wrong: none.
12. **Runs are grouped by scenario, filesystem, kernel, requested runtime and commit** in the
    summary, and the measured runtime comes from fio's `job_runtime`. Why: medians across different
    configurations are meaningless. Cost if wrong: finer or coarser grouping later.
13. **The 4 KiB "sequential" scenarios are wrap-around overwrites, not appends**, and `seq-write-1m`
    bandwidth is not a durable ceiling; the descriptions say so. A true append scenario
    (`create_on_open`, `fallocate=none`) is left to 1.7b if the journal needs it. Cost if wrong: add one scenario.
14. **`docs/BENCHMARK_STRATEGY.md` line 3 points to the dev-VM smoke run** (only that sentence
    changed); the "not publishable" caveat stays.

## Fix round 2 rulings

15. **`target-df.txt` keeps only total, used and available KiB**, never the mount point, and the
    scrub treats any absolute path, including single-component ones such as `/srv`, as a leftover
    (except `/dev`, `/proc`, `/sys`). Why: the first round left a mount point in a raw file. Cost if
    wrong: none.
16. **The scratch directory is created before the result directory**, so a failed setup leaves no
    empty result behind.