# ADR-0013: I/O backend default after the Phase 1 benchmark — the blocking pool stays

- Status: Accepted (2026-12-03, controller under the owner's delegation R-P-1; owner review at the
  Phase 1 sign-off)
- Deciders: controller (WP-1.7b), owner at the M1 sign-off
- Phase: 1
- Follows: ADR-0003 (its acceptance criterion: "the default is set by the result and recorded in a
  follow-up ADR")

## Context

ADR-0003 made the storage I/O backend pluggable: a portable blocking pool (default) and an opt-in
io_uring backend on Linux. WP-1.7b implemented the io_uring backend (`crates/nerofs-storage/src/uring.rs`,
feature `io-uring`, the project's only `unsafe` module, BACKLOG B-M1-27) and a benchmark that drives
`IoBackend` directly (R-1.7b-9, R-1.7b-13): random 4 KiB reads and writes at queue depth 1, 8 and 32,
1 MiB sequential reads and writes at depth 8, and the journal pattern (append 4 KiB + `fdatasync`,
depth 1). Rule fixed before the run (R-1.7b-9): **the default changes only if io_uring wins by ≥ 15 %
on the journal pattern or on random reads without losing more than 5 % anywhere else.**

Run (raw data: `plan/phase-1/reports/bench-1.7b/io-backend-20261202T222938Z/`): lab VM, 8 vCPU,
Linux 6.12, ext4 (`noatime`) on the data disk, 8 GiB data file, 10 s per point, 6 runs per point with
the backend order rotated, dirty pages written back and the page cache dropped before every run, VM
otherwise idle by the operator's schedule (no load capture: UNVERIFIED), NeroFS `cd27140`
(declared by the operator through `NEROFS_COMMIT`, the tree was uploaded without `.git`; this
`meta.json` predates the `nerofs_commit_source` field), 2026-12-02 22:29–23:13 UTC. R-1.7b-9 fixed
5 runs per point; the run used 6 so that each of the three rotated backend orders occurs twice
(R-1.8-17). Backends: `pool4` (the default pool, 4 threads), `pool16` (16 threads), `uring` (one
ring, default depth).

Medians of 6 runs (ops/s; range in brackets; p50/p99 latency in µs; half values are rounded either
way, which moves no conclusion):

| Scenario | pool4 | pool16 | uring | uring vs pool4 |
|---|---|---|---|---|
| journal-4k QD1 | 538.6 [515–568] · 1 722/3 996 | 538.8 [522–546] · 1 706/4 056 | 543.4 [533–565] · 1 696/3 932 | **+0.9 %** |
| rand-read-4k QD1 | 3 945 [2 257–6 388] · 170/872 | 4 453 [1 641–5 873] · 183/788 | 5 395 [2 472–6 625] · 142/732 | +36.8 % |
| rand-read-4k QD8 | 30 071 [12 903–46 618] · 184/848 | 30 615 [15 086–43 320] · 192/752 | 24 480 [18 103–41 050] · 211/801 | **−18.6 %** |
| rand-read-4k QD32 | 33 230 [19 223–47 610] · 688/2 437 | 70 251 [61 929–96 277] · 428/884 | 77 335 [52 610–93 851] · 395/870 | +132.7 % (+10.1 % vs pool16) |
| rand-write-4k QD1 | 28 056 [24 348–29 069] · 30/78 | 20 847 [19 936–21 997] · 37/127 | 17 615 [15 079–19 430] · 50/108 | **−37.2 %** |
| rand-write-4k QD8 | 67 073 [62 838–87 196] · 40/157 | 64 625 [60 463–94 196] · 56/238 | 60 688 [54 999–75 441] · 72/219 | **−9.5 %** |
| rand-write-4k QD32 | 71 273 [61 140–102 016] · 148/14 788 | 65 122 [59 193–102 540] · 206/698 | 64 822 [52 690–92 638] · 195/16 017 | **−9.1 %** |
| seq-read-1m QD8 (MiB/s) | 855 [454–1 830] | 1 179 [519–2 581] | 795 [484–1 259] | **−7.0 %** |
| seq-write-1m QD8 (MiB/s) | 1 035 [564–1 104] | 1 007 [515–1 081] | 1 012 [812–1 106] | −2.2 % |

How to read it:
- The journal pattern — the one that bounds `local-durable` latency — is the same on every backend
  (+0.9 %, inside the run-to-run range): it is bound by the disk's `fdatasync`, not by the submission
  path.
- Random reads are noisy (ranges overlap by a factor of 2–3 between runs). The VM's virtual disk
  may have a host-side cache that the guest's `drop_caches` cannot drop (the disk cache mode was not
  recorded: UNVERIFIED), which would make part of the read results host-cache speed. io_uring wins
  at depth 1 and 32 and loses at depth 8; the
  depth-32 gap to `pool4` is mostly the pool's thread count (pool16 gets 2.1× of pool4 there).
- Buffered random writes (`rand-write-4k`, never synced) measure the page-cache copy: the pool's
  median is higher at every depth (the ranges overlap at QD8 and QD32).
- Latency percentiles at depth > 1 include head-of-line time (the benchmark waits in submission
  order; `examples/io_backend_bench.rs` module docs).

## Options considered

1. **Make io_uring the default.** Rejected: the rule is not met. The journal gain is +0.9 % (needs
   ≥ 15 %); the random-read gain at QD1/QD32 comes with a −18.6 % loss at QD8, and io_uring loses
   more than 5 % on buffered random writes (−9 % to −37 %) and sequential reads (−7 %). It would also
   make the project's only `unsafe` module the default path, and its in-flight read memory is not yet
   bounded (G6 ST-2, B-P2-07).
2. **Keep the blocking pool as the default, io_uring stays opt-in** (chosen).
3. **Keep the pool but raise its default to 16 threads.** Not decided here: pool16 doubles QD32
   random reads but loses 26 % on QD1 buffered writes in this run, and the results are noisy. The
   pool size is a tuning value for the Phase 2 baseline (step 2.6, where the 1M-file workload runs),
   not an architecture decision; recorded as B-P2-14.

## Decision

- The blocking pool (`BlockingPool`, 4 threads by default) stays the default `IoBackend`. ADR-0003 is
  **confirmed**.
- The io_uring backend stays **opt-in** (cargo feature `io-uring`, Linux, `UringBackend::new` returns
  `Unsupported` where the kernel refuses it, no silent fallback, R-1.7b-7). It is kept, tested on
  both backends in CI (R-1.7b-8), and remains the measured alternative.
- The decision to write `unsafe` code for io_uring instead of using a safe wrapper (BACKLOG B-M1-27)
  is recorded here: no maintained safe wrapper offered fsync ordering, buffer ownership and drain on
  drop with the contract of `IoBackend`; the `unsafe` is confined to three blocks in `uring.rs`
  (`docs/SECURITY_ARCHITECTURE.md` §9), reviewed in two G2 rounds and the G6 review.

## Consequences

- No change to the default data path; no new risk enters the default build.
- Re-open this decision when any of these happens: the Phase 2 baseline (step 2.6) shows the pool's
  submission path as the bottleneck for a protocol workload; io_uring's in-flight read memory is
  bounded (B-P2-07) and a rerun on dedicated hardware (no host cache) shows the ≥ 15 % / ≤ 5 % rule
  met; or the object plane's pack-file writes change the I/O mix.
- Pool size tuning moves to step 2.6 (B-P2-14).

## Acceptance criteria

- Raw data and environment committed under `plan/phase-1/reports/bench-1.7b/` (A8). ✅
- The default backend in code is the blocking pool; io_uring only behind the feature. ✅ (unchanged)
- ROADMAP A8 row in `plan/phase-1/LEDGER.md` links this ADR and the raw data. ✅
