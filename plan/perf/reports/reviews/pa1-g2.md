# G2 review: WP-PA1 `nerofs-advisor` (branch perf-advisor, 60c3e73..322a761)

Reviewer: G2 task reviewer (spec compliance + quality). Read-only; no test suites re-run (as instructed).
Inputs read: `plan/perf/PERF-ADVISOR.md`, `plan/perf/WP-PA1.md`, the research doc (§1.1-1.5, §2.1, §2.3, §2.4, §3, §7-9),
the implementer report, all of `crates/nerofs-advisor/src/**`, the test files (`rules.rs`, `probes.rs`, `misc.rs`, `safety.rs`, by
name and the relevant bodies), every committed fixture, both evidence reports (`report.json` and `report.md`) and the reports README.

## Verdicts

- **Spec compliance: ✅** (all six acceptance criteria are met in letter; AC4 holds only through the R-PA1-5 deviation; AC6 rests on the implementer's gate log)
- **Quality: Changes needed** (0 Critical, 5 Important, 10 Minor, 6 Nit)

## Spec compliance, per acceptance criterion (PERF-ADVISOR §7)

| # | Criterion | Result | Evidence |
|---|---|---|---|
| 1 | `inventory`, `run --scratch … --duration …`, `report <file>` work on the lab VM; JSON schema 1 documented in the crate docs | ✅ | `cli.rs:187-287` (three commands), `run.rs:82-226`; both lab reports were produced by `run` and are schema 1; the `report` round trip is tested (`safety.rs:337`); schema documented in `lib.rs:32-` and `README.md:136-153`. ⚠️ The `inventory` and `report` commands have no committed lab output, so only the implementer's word covers them on the VM. |
| 2 | Every probe has a parser test on committed, scrubbed fixtures (real lab samples + synthetic: missing files, aarch64 cpuinfo, NIC with unknown speed, device with no `queue/`) | ✅ | `tests/probes.rs:40-452`: lab cpuinfo/meminfo/stat/PSI/diskstats/vmstat/net-dev/softirqs/mounts; `cpuinfo_aarch64_synthetic`, `inventory_network_lab_nic_with_unknown_speed` (lab `speed` = -1), `storage_device_without_queue_directory`, `every_inventory_probe_is_skipped_on_an_empty_tree`; truncated-input cases `stat_short_or_missing_cpu_line_is_none`, `diskstats_lab_and_short_lines`, `cpuinfo_garbage_is_none`. fio/iperf3 parsers are tested only on hand-written JSON fragments (`misc.rs:351-391`; Minor M9). |
| 3 | Every rule: a firing test, a non-firing test, a missing-fact test | ✅ | `tests/rules.rs:226-277` (empty facts, skipped facts, one missing half of the evidence) plus fire/no-fire pairs for all nine rules and `none` (`rules.rs:282-782`). |
| 4 | A lab-VM run committed with its verdict, and a run with a deliberately limited resource that shows the matching rule firing | ✅ (with caveats) | `plan/perf/reports/20261203T105314Z-lab-normal` (verdict `disk.journal_fsync`) and `…105522Z-lab-constrained-1vcpu` (`taskset -c 0`, verdict `cpu.saturated`). The second run fires only through the R-PA1-5 hot-core arm: the literal design rule (busy ≥ 85 % of the vCPUs) shows 27.6 % and would not fire. Both runs measure the root disk, not the NeroFS store disks the lab VM has (Important I2). |
| 5 | Safety rules of §5 tested (refuses a non-empty scratch, caps bytes, cleans up) | ✅ | `tests/safety.rs:35-337`: non-empty, dataset, inside a dataset, symlink/file/bad name, cap under many writers, fsync bench and workload stop at the cap, cleanup on success and in `Drop`, refusal before any write when one store is unsafe. |
| 6 | Lane gate | ✅ per the implementer's log, ⚠️ not re-run | Implementer report: fmt, clippy `-D warnings` (also `--all-features`), 467 tests, headers, unsafe, crate graph, cargo-deny on both manifests, shellcheck. My own checks: every new `.rs` file has the three-line header; no `unsafe`, `unwrap(`, `expect(`, `panic!` in `src/`; crate edge to `nerofs-core` only (`Cargo.toml`, `scripts/check-crate-graph.sh`). |

Global constraints:

| Constraint | Result | Evidence |
|---|---|---|
| Rules fire only on present facts; every verdict carries evidence and threshold | ✅ (two gaps) | Every rule returns `None` on a missing input (`rules.rs:302, 372-373, 462-471, 567-577, 676-692, 796-801, 860-910, 958-978, 1041-1048`). Gaps: a PSI-only `disk.saturated` names a store without evidence (M2); the io_uring recommendation is given when the platform fact is missing (N1). |
| Tier order; a gain only with a research source, otherwise "unquantified" | ✅ | `rules.rs:199-201` sorts by tier; the only quantified gains are §3 nconnect (Azure) and §2.4 fixed buffers, both of which match the research text (`research …:62, 87, 169`); test `rules.rs:814`. |
| Writeback never recommended; GPU/DPU/QAT/DSA/SPDK "not recommended" | ✅ | `rules.rs:228-266`; T2 recommendations say "cache=none, never writeback" (`rules.rs:644, 833`). |
| Read-only by default; scratch empty, not a dataset; `--max-bytes` 1 GiB default; cleanup | ✅ | `cli.rs:21-22`, `scratch.rs:100-209`, `run.rs:140-144, 200-201`. Gaps: M4 (a relative path skips the parent check), I5 (fio uses up the shared budget). |
| No hypervisor action; operator commands only printed | ✅ | The only `Command::new` calls are for fio and iperf3 (`external.rs:191, 252`); `qm` strings are data in `Recommendation::commands`. |
| Reports scrubbed (host, user, IP, MAC, serial) | ✅ for the committed files | I searched both reports and every fixture for IPv4, IPv6, MAC, `/home/`, absolute paths, host-name and serial-like strings, and found none. DMI `product_serial`, NIC `address` and disk `serial` are never read. The scrubber itself has weaknesses (M3). |
| fsync bench uses rustix single-shot `fdatasync` | ✅ | `bench.rs:118`, `workload.rs:175, 196`. |
| Config keys only where code reads them | ✅ | All 19 keys in `thresholds.rs` are read in `rules.rs`; `deny_unknown_fields`, negative and non-finite values refused (`thresholds.rs:43-56`). |
| /proc and /sys parsers never panic | ✅ | `parse.rs` uses no indexing, no unwrap and no arithmetic that can overflow on input; short and garbage lines are skipped (`parse.rs:197-216, 317-342, 400-425`). aarch64 is handled through `Features` + `CPU architecture: 8` (`parse.rs:87-92`). |

Rulings that weaken a PERF-ADVISOR requirement:
- **R-PA1-6** narrows the design's second arm ("volatile write cache with no PLP evidence") by counting a fast flush (p99 < 0.5 ms) as PLP evidence, and it promises that the recommendation "asks for a measurement, not a purchase". The code does not keep that promise (I4), and a gap is left between it and R-PA1-7 (M6).
- **R-PA1-9** exempts any user or host name that is a substring of `nerofs-advisor` from scrubbing. That is broader than the lab case it was written for (M3).
- **R-PA1-15** documents a false positive (debug build → `cpu.no_simd` → T4 host migration) instead of preventing it (M5).
- R-PA1-5 widens a rule, R-PA1-7 limits a rule to what a guest can detect (the design says "when detectable"), and R-PA1-12 is stricter than §5. None of these weakens a requirement.

## Findings

### Important

**I1. `disk.saturated` ignores await, so the normal run's verdict comes from the generator, not the disk** (`src/rules.rs:686`, `src/thresholds.rs:100`; design PERF-ADVISOR §4)
Answer to "is the normal-run `disk.saturated` plausible or a rule bug?": the rule is implemented exactly as the design states, and the numbers cross its literal thresholds (sda1 util 99.8 %, queue 7.0, PSI io full 50.1 %). It is not a code bug. The verdict is still wrong about the device:
- r_await is 0.1 ms and w_await 0.3 ms at 67.8 k read IOPS and 6.6 k write IOPS (`report.md` device table). By Little's law, 74 k IOPS × ~0.1 ms ≈ 7 requests in flight. That queue of 7 is the generator's concurrency (3 journal threads + 6 random threads, all closed loop with no think time), not a backlog. 0.1 ms reads on a virtual SCSI disk mean the host is serving them from its cache.
- Research §1.3 says `%util` near 100 % "is only meaningful for single-queue devices; NVMe/virtual disks serve parallel requests, so use await and queue depth". §7.4 says "queue depth high, await rising". The threshold's source label at `thresholds.rs:100` turns this into "%util is only meaningful together with queue size", which drops the await half. The design table made the same omission, and the code inherited it.
- PSI io full of 50 % is what any I/O-bound closed-loop generator produces: almost every non-idle task is blocked on its own I/O.

Failure scenario: any `--workload journal-mixed` run with ≥ 4 threads on a store, on any device however fast, satisfies util ≥ 90 % and queue ≥ 4. The advisor then recommends separate devices, io_uring, and "a faster device or more disks" (T3) for a device that answers in 100 µs.
Fix: add an await arm, for example `r_await`/`w_await` at or above a threshold, or await rising between the two halves of the window. At minimum, lower the confidence when await is low and say so in the evidence. Correct the source label. The same correction belongs in PERF-ADVISOR §4 (a controller or design change).

**I2. The evidence runs use the root disk, though the lab VM has dedicated journal, metadata and data disks, and the reports README does not say so** (`plan/perf/reports/README.md:4-6`; fixtures `tests/fixtures/lab/proc/mounts:24-27`)
The committed lab capture shows `/dev/sdb /srv/nerofs/journal`, `/dev/sdd /srv/nerofs/data` and `/dev/sdc /srv/nerofs/metadata`. Both runs put all three scratch stores on `sda1`: the root file system (`rw,relatime,discard,errors=remount-ro`, shared with the OS). Answer to concern (c): the README honestly says "three scratch directories on the same disk", and the per-store tables show that all three map to `sda1`, so nothing is hidden. But a reader of the evidence will take "Give the journal its own device: another store shares this disk" (normal run, T1, first recommendation) as advice for the lab VM, which already has that layout. Meanwhile the store-level attribution, the design's main per-store feature ("names the store"), is not exercised: `disk.journal_fsync` judges whichever directory was called `journal`. On the same device, in the same run, the fsync p99 was 2.35 ms (journal, fires), 2.68 ms (metadata) and 1.75 ms (data, would not fire).
Fix: state in the reports README why `/srv/nerofs/*` were not used (for example datasets present, the parent-dataset refusal, permissions, or the nightly bench owning them) and that the "separate device" advice is an artifact of the test layout. Preferably add a run with scratch subdirectories two levels below `/srv/nerofs/{journal,metadata,data}` so that per-store attribution has real evidence.

**I3. The hot-core arm of `cpu.saturated` recommends adding vCPUs while 7 of 8 are idle** (`src/rules.rs:431-438`; R-PA1-5)
Answer to concern (e): the detection is sound. Per-CPU busy and PSI are both window averages over 60 s. System-wide PSI cpu `some` is weighted by non-idle time, so it dilutes on large machines (here about 1/(1+1.2) ≈ 45 % at most). The risk is a false negative, not a false positive, and Medium confidence suits it. The recommendation list, however, is the one written for the 85 % arm. In the committed constrained report, with idle at 69.9 % and one CPU at 99.8 %, the advisor prints "T2 VM resize: Add vCPUs to the VM … `qm set <vmid> --cores <more>`". More vCPUs cannot help a workload confined by affinity, a cpuset or a single-threaded stage, and this is the only resize advice in the finding.
Fix: when `!all_busy`, replace the T2 vCPU recommendation with "remove the confinement (affinity, cpuset, cgroup quota) or parallelise the hot stage", and keep the vCPU recommendation for the 85 % arm only. Add a test that the hot-core finding does not recommend `--cores`.

**I4. The low-confidence "no PLP evidence" arm recommends buying hardware, contrary to R-PA1-6** (`src/rules.rs:576-628`)
R-PA1-6 says that for this arm "the recommendation asks for a measurement, not a purchase". The code builds one recommendation list for every arm, with T3 "Put the journal … on an NVMe SSD with power-loss protection" always included. The committed constrained report shows it: `disk.journal_fsync`, confidence Low, fsync p99 1.9 ms with "Crossed: no" against the 2 ms threshold, and the T3 purchase is still recommended. No measurement is proposed (a power-cut test, a repeated fsync run, or fio `--fsync=1`). Scenario: on a VM whose flush p99 is 0.6 ms (healthy), the advisor recommends a PLP NVMe purchase at Low confidence.
Fix: when `!slow`, replace the T3 recommendation with a measurement step (repeat `bench.fsync` with more iterations, or run a power-cut test as in §8). Keep T3 for the slow arm only. Add a test for it.

**I5. With fio installed, fio takes almost the whole `--max-bytes` budget, and the built-in workload then barely runs** (`src/probe/external.rs:174-189`, `src/cli.rs:405-411`)
fio defaults to `Full` whenever it is installed (`--no-fio` turns it off). It reserves `2 × 3 jobs × 2 numjobs × size`, with `size = remaining / 12` rounded down to whole MiB (cap 128 MiB). With the default 1 GiB, the bench stage first reserves about 7.8 MiB for `bench.fsync` (2000 × 4 KiB). fio then reserves 12 × 84 MiB = 1008 MiB, which leaves about 8 MiB. `workload::prepare` gets a 1 MiB random file, the journal thread and the random writers exhaust the remaining ~7 MiB within seconds, and the rest of the 60 s window samples random reads of a 1 MiB file with no journal pattern. Scenario: an operator installs fio (as the README suggests for richer data) and runs `run --workload journal-mixed`. The verdict is drawn from a window that is mostly idle or read-only, and the report says only "cap reached, writers stopped". This path is untested because fio is absent on the lab VM.
Fix: give fio its own fraction of the budget (for example at most a quarter), or refuse fio when the remaining budget cannot also hold the workload. Add a unit test of the budget split, for example by making the size calculation a pure function.

### Minor

**M1. `disk.journal_fsync` reports High confidence when only one signal crossed, on a p99 that varies around the threshold** (`src/rules.rs:580-605`)
High is given for `(slow, volatile)`, but the volatile-cache evidence row is printed with "Crossed: no": it is a precondition, not a second measurement agreeing. The p99 of 2000 samples is the 20th-slowest operation, and on the same disk it ranged from 1.59 to 2.68 ms across stores and runs (normal 2.35 / 2.68 / 1.75 ms; constrained 1.94 / 2.32 / 1.59 ms). The normal run's headline verdict therefore depends on which directory was named `journal` and on run-to-run noise. Suggest Medium unless a second latency signal (for example `w_await` under load) agrees, and print the p99 spread or a repeat.

**M2. A PSI-only `disk.saturated` blames a store without evidence** (`src/rules.rs:719-728`)
PSI io is system-wide. If the root disk (not a store) is saturated by another process, PSI io full ≥ 10 % fires the rule, and the subject becomes "the busiest mapped device", which could be a store at 2 % utilisation. Its row is not in the evidence, so the store attribution carries no evidence. Either leave `subject` empty and say "an unmapped device may be the cause", or add the chosen device's util and await as evidence.

**M3. The scrubber replaces bare substrings, and the exemption and claims are broader than the code** (`src/report.rs:216-228`, `README.md:132-133`; R-PA1-9)
- `out.replace(n, label)` is a plain substring replace over the serialized JSON, unlike `scrub.sh`, which uses `\b…\b` and then re-checks. A host named `storage` or `data`, plausible names for a NeroFS VM, rewrites JSON keys (`"storage"`, `"disk_sample"`), so `nerofs-advisor report report.json` fails with "missing field". A user `root` (≥ 3 characters) rewrites every `root` substring.
- `is_project_word` exempts any name contained in `nerofs-advisor` (`ner`, `rofs`, `adv`, `visor`, `sor`, …), not only `nerofs`.
- README says "same rules as tools/bench/scrub.sh" and "no … serial number". There is no serial rule. Serials, MACs and IPv6 are absent only because they are never collected, and the scrubber does not check its own output afterwards, as `scrub.sh` does.
Fix: match on word boundaries, scrub before serialising (or only values, never keys), restrict the exemption to the exact project word, and add a post-scrub check.

**M4. Dataset detection has gaps: a relative path and a data-only store** (`src/scratch.rs:78-87, 117-121`)
For `--scratch journal=advisor` run from inside `/srv/nerofs/journal`, `Path::parent()` is `""`, which the code filters out, so the "beside a dataset" refusal of R-PA1-12 is skipped and the directory is created next to live `*.nerojrnl` segments. A data-only store directory has neither marker, so a scratch directory created inside a running data store is accepted too. In both cases the advisor writes up to 1 GiB on a device NeroFS is using. §5 is still met (a directory holding a dataset is refused), but R-PA1-12's stricter promise is not. Fix: run `std::path::absolute` (or canonicalise the parent) before the check.

**M5. A debug build produces a false `cpu.no_simd` with a T4 host-migration recommendation** (`src/probe/bench.rs:162-186`; R-PA1-15)
Documenting "use `--release`" leaves the trap for anyone who runs `cargo run -p nerofs-advisor`. Fix: in a debug build, mark `bench.checksum` skipped with the reason "debug build" (`cfg!(debug_assertions)`). The rule then cannot fire on a measurement that reflects the build profile.

**M6. A volatile cache with a flush between 20 µs (p50) and 0.5 ms (p99) fires nothing** (`src/rules.rs:576, 806`)
R-PA1-7 needs p50 < 20 µs and R-PA1-6 needs p99 ≥ 0.5 ms. A virtio round trip with a host cache that ignores flushes (Proxmox `cache=unsafe`) can plausibly take 30-100 µs (UNVERIFIED). That disk would then be reported as neither a durability hazard nor slow, which is exactly the §8 case. Suggest a Low-confidence "fast flush on a virtual disk: verify the cache mode" finding for the whole band, or raising the 20 µs heuristic with a note.

**M7. When the byte cap is hit, the report does not say what share of the window ran the declared workload** (`src/workload.rs:140-156, 191-194, 229-237`)
Both lab runs reached the cap. In the normal run the read:write ratio is 11.6:1 against the configured 3:1, so the writers and the journal thread stopped part-way and the rest of the window was random reads only. The report says "cap reached, writers stopped" but not when. Record the time the cap was reached (seconds into the window), so a reader knows how much of the window matched the named workload.

**M8. The `fsync_p99_ms` source label misquotes research §2.1** (`src/thresholds.rs:96`)
It says "fsync of 1 ms to 3.5 ms seen on drives without PLP". The research says the ~1 ms figure was on a drive *marketed as having PLP*, and 3.5 ms on a consumer drive. Reword it (I1 covers the misquoted §1.3 label).

**M9. The fio and iperf3 parsers are tested only on minimal hand-written fragments** (`tests/misc.rs:351-391`; concern a)
The field paths used (`jobs[0].read|write.iops`, `bw_bytes`, `clat_ns.percentile."99.000000"`; `end.sum_sent.retransmits`, `seconds`, `end.sum_received.bits_per_second`) match the tools' JSON as I know it, and the parsers fail closed. But no realistic full output is committed: a complete `fio --output-format=json` document with `--group_reporting` and `numjobs=2`, or an `iperf3 -J` document. Committing one captured sample of each would close most of the UNVERIFIED gap at no cost; any machine with the tools can produce them.

**M10. `network.saturated` counts every receive drop as congestion** (`src/rules.rs:863`)
`/proc/net/dev` `rx_drop` also counts frames dropped for an unknown protocol or VLAN; the lab NIC already shows 5180 cumulative rx drops in the fixture. On a chatty bridge, ≥ 1 drop/s fires "the network is the limit" (Low) on an idle link. The design said "drops/retransmits rising"; a rate threshold is a reasonable reading, but the evidence text should say that drops may not be congestion.

### Nit

- **N1** `src/rules.rs:284-289`: `io_uring_usable` returns true when the platform fact is missing, so the io_uring recommendation rests on an absent fact.
- **N2** `src/rules.rs:199-201`: only the engine sorts recommendations by tier; a caller using `Rule::evaluate` directly gets T3 before T1 (`JournalFsync`).
- **N3** `src/probe/sample.rs:137-145`: the per-CPU `zip` pairs CPUs by position; a CPU hot-plugged during the window misaligns the busy figures.
- **N4** `src/probe/external.rs:184-189`: a budget refusal on the second store returns `skipped` and drops the fio results already gathered for the first store.
- **N5** `crates/nerofs-advisor/README.md:33-35`: the example `--scratch journal=/mnt/journal/advisor` is refused by the advisor's own parent-dataset rule when the journal segments sit at the mount root, as on the lab VM. Show a path two levels down.
- **N6** `docs/ARCHITECTURE.md` §6 (concern d): the one added row is accurate (tool, edge `core`) and matches the crate-graph script. It is acceptable, but it changes an authority-order document outside the brief, so the controller should record the acceptance in `plan/DECISIONS.md`.

## Answers to the implementer concerns

- **(a) fio/iperf3 parsers.** Correct field names, fail-closed, but tested only on minimal fragments (M9). The bigger risk on that path is the budget split, not the parser (I5).
- **(b) Thresholds are heuristics.** They are labelled, overridable and printed in every report, which meets the design. Two source labels misquote the research (I1 for §1.3, M8 for §2.1).
- **(c) Three stores on one disk.** The README is honest about it, but it omits that the lab VM has dedicated store disks, and the store-level advice misleads about the lab VM (I2). The `disk.saturated` attribution to "data, journal, metadata" is correct for one shared partition.
- **(d) ARCHITECTURE §6 edit.** Acceptable; record it (N6).
- **(e) Hot-core arm.** The detection is sound; the recommendations are wrong (I3).
- **(f) Load average 4.24 at the start of the constrained run.** It does not taint the verdict. The 1-minute load average decays exponentially: about 11 tasks × e^-1 ≈ 4.2 sixty seconds after the first run ends, so it shows past load, not live load. The rules use PSI avg10, which forgets in about 10 s, and the first run's PSI cpu was only 2.3 %. The verdict's signals (CPU 0 at 99.8 %, PSI some mean 33.1 %, max 45.4 %) match 15 threads pinned on one CPU under non-idle-weighted PSI. See the ⚠️ item on CPUs 1-7.

## ⚠️ Cannot verify

1. The lane gate (AC6) and the 95 / 467 test counts: not re-run, per instructions.
2. fio and iperf3 behaviour and output against the real tools.
3. **Constrained run, CPUs 1-7 at 11-28 % busy** (`report.json` `per_cpu_busy_pct`: about 1.2 CPUs in total, user_pct 15.2 % overall) for a process pinned to CPU 0. Some is kernel writeback, jbd2 and I/O completion. But the user-time share suggests that some user-space work ran outside CPU 0, which does not fit "no other processes". The report does not carry per-CPU user/system splits, so I cannot tell.
4. Normal run: `sda` shows 71.9 % utilisation and `sda1` 99.8 %. The partition is above its whole disk, which is probably kernel `io_ticks` accounting. I cannot check it against `iostat` without the raw counters.
5. When the byte cap was reached in either run (M7).
6. The Proxmox cache mode and iothread setting of the lab disk, which decide whether 1.3-1.5 ms fsync p50 is the host's flush path (the guest cannot see them; the report says so).
7. That `inventory` and `report` were run on the lab VM (AC1); only `run` output is committed.

---

# Re-review round 1 (ae31cea..ea8f775; rulings R-PA1-17..24 at 6720d8a)

Scope: the fix diff (`pa1-fix1-package.txt`), the implementer's findings table, the new tool fixtures (`tests/fixtures/tools/*`) and the current source in the worktree for context. No tests re-run; the implementer's gate on ea8f775 is clean (115 advisor tests, 487 in the workspace, all lints). The R-PA1-21 store-disk evidence run is pending on purpose, and N4 has no test; both are known and not counted as gaps.

## Overall verdict: **Approved**

All 5 Important findings are fixed, each in line with its ruling and each with a test that fails on the old behaviour. No regression in the changed lines reaches Important. Two Minor items remain open (one ruling only partly carried out, one new) plus two Nits. I recommend fixing both Minors before merge; each is a few lines.

## Per-finding verdicts

| Item | Verdict | Follows ruling | Test | Note |
|---|---|---|---|---|
| I1 `disk.saturated` ignores await | **Fixed** | R-PA1-17 yes: util ≥ 90, queue ≥ 4 **and** max(r,w) await ≥ `disk_await_ms` 5 (rotational 20); a busy but fast device gives no finding and the `none` verdict notes it; the `disk_util_pct` label now quotes §1.3 correctly | `a_busy_but_fast_device_is_not_saturated` (the lab numbers 99.8 / 7 / 0.1 / 0.3 give `none` with the note; await 8 ms fires; no await never fires), `the_await_limit_is_higher_for_a_rotational_device` | The `disk()` test helper now sets 12 ms await, so the older tests still exercise the firing path. |
| I2 evidence on root disk, README silent | **Fixed (documentation)** | R-PA1-21 yes for the README part | n/a | `plan/perf/reports/README.md` explains the layout, calls the "separate device" advice and the generator-made `disk.saturated` artifacts, and flags the missing per-CPU split. The store-disk run is pending (known). |
| I3 hot core recommends more vCPUs | **Fixed** | R-PA1-18 yes: T0 remove the confinement and T1 parallelise; T2 `--cores` only on the all-busy arm | `a_hot_core_finding_never_recommends_more_vcpus` (both arms) | |
| I4 PLP purchase on the not-slow arm | **Fixed** | R-PA1-19 yes: T3 only when p99 crossed; the volatile arm has a single T0 measurement step (`--fsync-iterations 20000`, power-cut test) and its own summary | `a_flush_that_is_not_slow_recommends_a_measurement_not_a_purchase` | See Nit R1-N1 on the bottleneck label. |
| I5 fio uses up the budget | **Fixed** | R-PA1-20 yes: `--fio off\|quick\|full`, default off; `fio_file_size` is pure and keeps fio within cap/4 | `fio_budget_split_is_a_quarter_of_the_cap_and_leaves_the_rest` (1 GiB cap: 21 MiB files, at most cap/4, workload keeps ≥ cap/2), CLI tests reject `--quick`/`--no-fio` | |
| M1 High from one signal | **Fixed** | R-PA1-19 yes: High needs the journal device's `w_await` under load ≥ the await limit; the volatile cache is a precondition | `journal_fsync_slow_with_volatile_cache_is_high…` now asserts Medium without the second signal and High with it | |
| M2 PSI-only blames a store | **Fixed** | R-PA1-17 yes: no subject, Low, the busiest store device shown as context | `disk_saturated_psi_arm_…` | See new Minor R1-M2 on its recommendations. |
| M3 scrubber | **Fixed** | R-PA1-22 yes: whole words; values only (`map_json_values` skips any string followed by `:`); exemption is exactly `nerofs`; leftover re-check and refusal in `emit`; README claims only what the code does | `scrubber_never_changes_json_keys` (host `storage`, user `root`, read back OK), `scrubber_replaces_whole_words_only`, `scrub_json_keeps_layout_and_handles_escapes`, `leftovers_…` | No serialised map has dynamic keys (no `BTreeMap`/`HashMap` in `facts`/`report`), so leaving keys unscrubbed cannot leak. See Nit R1-N2. |
| M4 relative path skips the dataset check | **Fixed per ruling** | R-PA1-23 yes: `std::path::absolute` before the checks (`scratch.rs:112`) | `a_relative_path_is_checked_against_its_real_parent` (runs the binary from inside a directory with a `.nerojrnl`; exit 1, nothing created) | The second half of M4 (a data-only store has no marker files) was not ruled on and is unchanged. I accept it as a residual risk; no new finding. |
| M5 debug build `cpu.no_simd` | **Fixed** | R-PA1-23 yes: `checksum_skip_reason(cfg!(debug_assertions))`; the flag arm of `cpu.no_simd` still works | `a_debug_build_skips_the_checksum_benchmark` | |
| M6 gap between the flush floors | **Fixed** | R-PA1-19 yes: floor 100 µs (labelled UNVERIFIED); Low "confirm the host cache mode" arm for p50 ≥ floor and p99 < 0.5 ms, which complements the volatile arm of `journal_fsync` (p99 ≥ 0.5 ms) | `a_fast_flush_on_a_virtual_disk_between_the_floors_asks_to_confirm_the_cache_mode` (checks both sides of the boundary) | |
| M7 cap time and per-CPU split | **Fixed** | R-PA1-21 yes for the tool: `cap_reached_at_ms` (first cap hit, CAS) and `per_cpu_ids/user/system`, optional with `serde(default)`, so schema 1 still reads the old reports | `the_workload_stops_at_the_cap_and_reports_it` (asserts the time), `lab_series_cpu_sample` (user + system = busy) | |
| M8 §2.1 label | **Fixed** | yes | label only | |
| M9 parsers on fragments | **Fixed** | R-PA1-23 yes: real fio 3.39 and iperf3 3.18 output in `tests/fixtures/tools/` | `fio_real_output_random_read`, `…sequential_write…`, `iperf_real_output`, `the_tool_fixtures_are_scrubbed` | Fixture scrubbing checked by hand: no IPv4, IPv6, MAC or real home path; `directory` is `/home/<user>/scratch`, `system_info` carries `<host>`, `local_host`/`remote_host`/`host` are `<ip>`. The iperf3 `cookie` is a random per-test token, not an identifier. |
| M10 drops are not proof | **Fixed** | yes | `drops_are_not_presented_as_proof_of_congestion` | |
| N1 io_uring without the platform fact | **Fixed** | yes (`is_some_and`) | `the_io_uring_advice_needs_the_platform_fact` | |
| N2 tier order outside the engine | **Partially fixed** | R-PA1-23 **not fully**: `JournalFsync`, `CpuSaturated` and `DiskSaturated` sort their recommendations, but `HypervisorSteal` still returns `[T4, T2]` when called directly (`rules.rs:406-421`) | `a_rule_called_directly_returns_recommendations_in_tier_order` covers only those three rules | Open item R1-M1. |
| N3 CPUs paired by position | **Fixed** | yes (`per_cpu: Vec<(u32, CpuTimes)>`, pairing by id) | `per_cpu_figures_are_paired_by_cpu_number_not_by_position` | |
| N4 results lost on a refused store | **Fixed** (no test, known) | R-PA1-20 yes (`continue` with `refused`; `skipped` only when nothing ran) | none (known) | A `run_capture` error (rather than a refusal) on a later store still drops the earlier results through `?`. That is outside N4 and not a finding. |
| N5 README example | **Fixed** | yes (two levels down) | docs | |
| N6 ARCHITECTURE row | **Closed** | R-PA1-24 accepted | n/a | |

## Regressions and new findings (changed lines only)

### Minor

**R1-M1. `hypervisor.steal` still returns T4 before T2 when called directly** (`src/rules.rs:406-421`; R-PA1-23)
R-PA1-23 says `Rule::evaluate` returns recommendations in tier order. Three rules now sort, but `HypervisorSteal` builds `[T4 move host, T2 scheduling weight]` and does not. A caller using the trait directly (the case N2 was about) gets the expensive tier first. The engine still sorts, so reports are unaffected. Fix: add `recs.sort_by_key(|r| r.tier)`, or write the list in order. Then extend `a_rule_called_directly_returns_recommendations_in_tier_order` to every rule (the other five already happen to be in order).

**R1-M2. The PSI-only `disk.saturated` finding still recommends separating the stores and buying a faster disk** (`src/rules.rs:900-929`, summary at `:932`)
The new Low summary says "no store device is both busy and slow: the cause may be a device that is not one of the stores, or another process". The recommendation list is the store-saturation one, unchanged: T1 separate the stores, T1 io_uring, and T3 "Use a faster device or add disks". Scenario: a backup job saturates the root disk (not a store) and PSI io full reaches 15 %. The advisor names no store, says the stores are not the cause, and still advises a hardware purchase for them. This is the same pattern R-PA1-19 corrected for the flush arm. Fix: when `busy_rows.is_empty()`, recommend only a measurement step (find the stalled device or process, for example per-device await of every `/proc/diskstats` row, or `iostat -x` and `pidstat -d`), and keep T1/T3 for the busy-and-slow arm. Add a test that the PSI-only finding has no T3.

### Nit

- **R1-N1** `src/rules.rs:784`: the not-slow arm of `disk.journal_fsync` keeps `bottleneck: JournalLatency`, so its Markdown verdict line reads "**JournalLatency** … Low" while the summary says the flush is not slow. A durability-oriented label (or reusing `HypervisorIoPath` when the disk is virtual) would read better. Cosmetic.
- **R1-N2** `src/report.rs:299` (`map_json_values`): scrubbing runs on the still-escaped string contents. If a host or user name starts with a JSON escape letter (`n`, `t`, `r`, `b`, `f`, `u`) and a value contains that escape just before the name (for example a free-text `--label` with `\n` before it), the replacement splits the escape (`\<host>`), and the JSON no longer parses. The leftover check would not catch this, and `emit` would write an unreadable report. Report values come from the advisor, except the label, so this is unlikely. Fix: unescape, scrub and re-escape, or skip a match right after a backslash.

## Observations for the controller (outside the fix diff, not counted)

- The amended PERF-ADVISOR §4 table (6720d8a) updates `disk.journal_fsync` and `disk.saturated` but not `cpu.saturated`: it still reads "user+system ≥ 85 % of vCPUs" with "T2 more vCPUs", with no hot-core arm (R-PA1-5) and no R-PA1-18 advice split. It also does not update `disk.virtual_settings` for the R-PA1-19 confirm arm. The code and the crate README are correct; only the design table lags.
- The tool fixtures README describes the scrubbing it did; the advisor never writes fio's raw JSON (which includes `directory`) into a report, so the scratch path cannot leak through fio.
