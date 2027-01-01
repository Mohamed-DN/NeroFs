# NeroFS phase 2: what is missing for the exit

1 January 2027, read on main e8678ce3 and pull request 117, which brings this page.
No target is changed here. "Report" means a file in plan/phase-2/reports/.

## The six criteria

| | Criterion | Evidence today | Missing |
|---|---|---|---|
| E1 | Crash and property suites over every operation, zero violations | e1-crash.md and e1-property.md, written on 1 January, come with a pull request of their own: no violation; a new suite covers the operations that the old ones did not know. T-C1, T-C2, T-C4, T-C5 met | Of T-C3 only the simulated part is done: see the runs below. T-P1 is missed in two small points, named in e1-property.md |
| E2 | All injected damage found, no unverified byte served | e2-corruption.md: lab runs passed. At rest in the journal 13,303 of 50,000 cases are not counted (decision D1 in that report) | A rerun of T-K1 at the exit commit; the owner should hear of D1 in plain words |
| E3 | Every protocol rule of phase 2 has a passing test | e3-semantics.md, written on 1 January: met, 32 rules, three limits named | The same pull request |
| E4 | Conflict matrix of locks and leases | e4-state-manager.md: passed. T-P2 DONE in the cloud on 1 January: 20,000 histories of 4 clients on each store and 2,000 on real files, each with an order that explains every result; 20,000 more with a power cut or a kill, all explained. Code: `vfs::tests::concurrent` | T-P3 (loom) was put off with a reason: the owner accepts it or we do it |
| E5 | Snapshots under crashes, exact quotas | e5-snapshot-quota.md: lab results passed | The power cuts of T-C3 with snapshots |
| E6 | Baseline with raw data | bench-2.6/report.md, 28 December, commit 309ba3ec | Time-limited runs, to be confirmed by the owner; rulings on the misses |

## What the numbers reach and what they do not (lab, 28 December, 309ba3ec)

- Reached: creating encrypted files with 1 and 8 threads (0.870 and 1.024 of plain, needed 0.85); lookups over
  NFS with 1 and 32 threads; opening and replay in native mode (4.70 s and 15.26 s) and on the plain object
  store; key roll with the local holder (0.09 s).
- NOT reached: creating encrypted files with 32 threads, 0.658; opening the encrypted object store, 13.40 s
  (limit 10); opening and replay after creates, 31.97 s (limit 30); lookups inside the process (0.265 to 0.539).
- Undecided: lookups over NFS with 8 threads, 0.850.
- No figure: key roll with OpenBao, drain.
- PR 117 goes at the two opening times and at the creates. The lab has to measure it. In the cloud the creates
  got better and stayed below 0.85, so expect that miss to remain.

## Runs that the plan wants at the exit commit

| Run | Size | Where | State |
|---|---|---|---|
| Fuzz of every phase 2 decoder (T-F2) | 24 h for each target, all 30 | GitHub, five parts of 4 h 48 min that hand the inputs on, and a table of the time each target really ran (workflow `fuzz exit`, by hand) | written, tried in small, not run |
| Simulated crash points (T-C3) | 10,000 over the full set of operations, both planes | GitHub or cloud | not run at an exit commit |
| SIGKILL (T-C3) | 10,000 on an encrypted object store with the S3 server | lab; 4 h 37 min in phase 1 | not run |
| Power cuts (T-C3) | 1,000 with dm-flakey, 200 on io_uring | lab | smaller runs at each merge |
| Property (T-P1) | 10,000 x 60 and 10,000 x 400, each plane, plain and encrypted | GitHub or cloud | not run at an exit commit |
| Damage (T-K1) | 10,000 for each tier | GitHub or cloud | not run at an exit commit |

## Papers

- ADR-0016 (snapshots) is still "Proposed", and so are 0020, 0021, 0022 and 0023, built since. The plan wants
  none left open.
- A review of the whole phase by somebody who built nothing in it.
- PROJECT_STATUS.md stands at 23 December; CHANGELOG.md and README.md to be read again.
- At the end: the sign-off of the owner, and the tag `phase-2-exit` with their yes.

## Order

1. This pull request through the lab, with the before and after figures (tools/bench/writer-waits/README.md).
2. Done on 1 January: the three reports of Research, T-P2, the fuzz workflow (.github/workflows/fuzz-exit.yml). Open: the key
   roll with OpenBao and drain in the next lab window.
3. Freeze a candidate. All runs above on that commit, and only repairs after it.
4. Whole-phase review, papers.
5. One question to the owner: does he accept phase 2 with the misses that are left, named one by one?

## What was tried for speed and did not help

For whoever goes on with creating encrypted files from 32 threads (all seen in a cloud container, so only a hint):

- Larger batches of the applier, and more records for each commit of the replay: no gain.
- A strict queue for the writers that wait for room: 32 writers got half the speed.
- What is left there is the single applier thread and the one mutation lock: the encryption of rows and names
  happens under it. That is where to look next, and it needs a design first.
- The pool of blocking threads (`B-P2-14`): reads with 32 threads grew with its size in the lab, 4 to 16.
