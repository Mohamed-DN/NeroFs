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
