# Advisor evidence reports

Real `nerofs-advisor` runs on the lab VM (8 vCPUs, QEMU, kernel 6.12), release build of
commit `db5f2ea`, scrubbed by the advisor itself (no host, user, IP, path). Both runs used three
scratch directories on the same disk, `--duration 60`, `--max-bytes 512MiB`, and an idle machine
at start (load average 0.00 one minute before the normal run, no other agent's builds or tests).

- `20261203T105314Z-lab-normal`: `--workload journal-mixed`. Verdict: `disk.journal_fsync`
  (fsync p99 2.4 ms against the 2 ms threshold, volatile write cache).
- `20261203T105522Z-lab-constrained-1vcpu`: `taskset -c 0 ... --workload cached-mixed
  --workload-threads 4`. Verdict: `cpu.saturated` through the hot-core arm (1 of 8 CPUs at or
  above 95 %, PSI cpu some 33 %, total busy 27.6 %). The 1-minute load average was 4.24 when this
  run started, the residue of the first run, which is the advisor's own load.

Not a NeroFS measurement: the workload is the advisor's built-in generator.

## Read this before using the two runs above

- **Why the root disk.** At the time of these runs the `/srv/nerofs/{journal,metadata,data}` mounts
  of the lab VM were in use by other lanes' tests, so the scratch directories were put on the root
  disk, which also holds the operating system. All three stores therefore shared one device.
- **The "separate device" advice is an artifact of that layout.** The normal run's first
  recommendation (give the journal its own device because other stores share its disk) describes the
  test layout, not the lab VM, which already has one disk per store. The per-store attribution that
  the design promises was not exercised: the same disk gave fsync p99 of 2.35 ms (journal, fires),
  2.68 ms (metadata) and 1.75 ms (data, would not fire) in one run.
- **The normal run's `disk.saturated` finding came from the generator.** Utilisation 99.8 %, queue 7
  and read/write latency of 0.1 / 0.3 ms: the queue was the generator's own concurrency, not a
  backlog. The fix of the G2 round (R-PA1-17) requires latency as well, so the current tool does
  not report it. These two reports were made by the earlier tool version (`db5f2ea`) and are kept as
  they are; they were not regenerated.
- **Per-CPU split.** The constrained run's report has no per-CPU user/system split (added in
  the G2 fix round), so it cannot show which share of CPUs 1-7 (11-28 % busy) was kernel work.

## Third run (R-PA1-21): scratch on the store disks

Scratch directories two levels below each store mount, for example
`/srv/nerofs/journal/advisor-scratch/run`, so the per-store attribution has real evidence and the
`advisor-scratch` trees are removed afterwards. **Pending:** the lab was not quiet for 30 minutes:
another lane's fuzz runs kept load1 at 1.0. The run needs load1 below 1.0, no other build, test or
fuzz run, and no `~/BENCH-RUNNING`.
