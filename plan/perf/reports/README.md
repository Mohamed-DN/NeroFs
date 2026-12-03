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
`advisor-scratch` trees are removed afterwards.

Run `20261203T161215Z-lab-store-disks`: release build of commit `d960216`, `--workload
journal-mixed --fio quick --duration 60`, default byte cap (1 GiB per store), scratch on
`/srv/nerofs/{journal,metadata,data}/advisor-scratch/run` (three separate virtual disks); the
`advisor-scratch` trees were removed afterwards. Quiet check: the first attempt at 16:07 UTC was
refused (load1 1.48, the residue of the build and test gate on the same VM); the second, five
minutes later, passed (load1 0.01, no `~/BENCH-RUNNING`, outside 22:00-23:45 UTC) and the run
started at 16:12 UTC.

Verdict on the store disks: **the three disks look alike, and fsync latency is the one finding
worth acting on.** `disk.journal_fsync` fires with Medium confidence on the journal disk: fsync p99
2.5 ms against the 2 ms threshold (p50 1.5 ms, 647 ops/s), volatile write cache. The metadata disk
(p99 3.0 ms, p50 1.5 ms) and the data disk (p99 2.5 ms, p50 1.5 ms) behave the same, so the journal
disk is not slower than the others; the rule only looks at the journal. Confidence is Medium, not
High, because the second signal is absent: the journal device's write await under load was 0.34 ms,
below the 5 ms limit. Each store is a QEMU virtual SCSI disk with a write-back (volatile) cache, so
a p50 of 1.5 ms is the host's flush cost; whether the host disk has power-loss protection cannot be
seen from the guest. The report still lists "keep the journal on a device of its own" as its first
recommendation although the lab already has one disk per store: that advice is generic and does not
check the layout.

`disk.saturated` fires at Low with no store named: PSI io full 47.9 %, but every store disk is busy
and fast (utilisation 94 %, queue 2.8 to 2.9, read/write await 0.1/0.3 ms). That is the advisor's
own generator keeping three disks busy, not a backlog, and the finding recommends only a
measurement. All three stores reached the byte cap 23.5 to 24.2 s into the load, so the rest of the
60 s window no longer matched the named workload (the report says so). Not a NeroFS measurement:
the workload is the advisor's built-in generator, and the three stores were loaded at the same
time, so the figures do not isolate one disk from the others.
