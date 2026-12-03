Verdict: CHANGES REQUESTED

# Phase 1 G6 — scoped re-review of d9cbb9c..29967f7 (R-1.8-1)

- Scope: everything after the whole-phase review at `d9cbb9c` up to `29967f7` (main `4650d40`).
  The Rust code of the G6 code wave (`0a59e3d`, `2368c52`, `26120e2`) was not re-reviewed; only the
  docs that describe it were checked against the diff.
- Method: read the diff, the evidence reports, the ledger, DECISIONS, status docs and scripts;
  recomputed every ADR-0013 median, range, latency and percentage from `results.csv` with awk;
  checked the A6 arithmetic; cross-checked the metadata spike corrections against the raw run files;
  ran `scripts/check-headers.sh` in Git Bash (92 files OK); scanned the added lines for IPs, paths,
  host names, e-mails, keys and tokens. No test suites were run.
- Counts: Critical 0 · Important 2 · Minor 9 · Nit 6.

## What was verified and holds

- **ADR-0013 table (A8)**: all 27 cells recomputed from the 162 rows (27 points × 6 runs, backend
  order rotated pool4/pool16/uring → pool16/uring/pool4 → uring/pool4/pool16, as claimed). Every
  median, range, p50/p99 and percentage matches the raw data within rounding: journal +0.9 %
  (543.35 / 538.6), rand-read QD1 +36.8 %, QD8 −18.6 %, QD32 +132.7 % (+10.1 % vs pool16; pool16 is
  2.11× pool4), rand-write QD1 −37.2 %, QD8 −9.5 %, QD32 −9.1 %, seq-read −7.0 %, seq-write −2.2 %;
  pool16 vs pool4 on QD1 writes −25.7 % ("26 %" in ADR-0013 and B-P2-14). meta.json matches the
  Context paragraph (8 GiB file, 10 s, 6 runs, 8 CPUs, Linux 6.12, ext4 `noatime`, 22:29–23:13 UTC,
  `cd27140`).
- **Decision vs R-1.7b-9**: correct. Journal +0.9 % misses the ≥ 15 % bar; random reads clear it at
  QD1/QD32 but io_uring loses > 5 % elsewhere (QD8 reads, all buffered writes, seq reads). The
  decision would be the same under any reading of "random-read pattern".
- **A6**: the five execution counts add up to 9 885 001 094; exec/s = executions / 86 401 s (and
  / 17 400 s for run 2) for every row. The claim that `config_decode`, `journal_record` and
  `vfs_record_decode` reach byte-identical code since `0ec2a2e` holds (`git diff 0ec2a2e..4650d40`
  touches neither `nerofs-core`, `nerofs-journal/src/format.rs`, `nerofs-vfs/src/record.rs` nor
  `fuzz/`). The benchmark started 51 s after fuzz run 1 ended, so it did not share the VM with the
  fuzzers. The one inference is labelled UNVERIFIED (coverage rise).
- **A4 exit reruns**: numbers are consistent across `a4-crash.md`, `m1-evidence.md`, the ledger and
  CHANGELOG (pool 1 000 kills / io_uring 300 kills / 200 + 200 cuts / 10 000 sim points; canaries
  21/600 and 15/600 inside the 10 % bound). The lack of committed run logs is disclosed.
- **Metadata spike corrections (MD-4, MD-6)**: 94/88 ms open, 46/44 ms average, readdir 27/63 µs,
  point-read p99 201 vs 58/63 µs (run B) and 2 122 vs 1 694 µs (run A), redb final LSN = last
  checkpoint in both runs, SQLite 2 688 / 4 642 MiB: all match `metadata-engine-spike/run-*.txt`.
- **Important findings of G6**: CJ-1 (R-1.8-4, `recovery.rs`, TM-JR-01, B-P2-01), ST-1 (R-1.8-5,
  rustix single-shot sync in `backend.rs` and `dir.rs`), VF-1 (R-1.8-6, B-P3-01), MD-1 (R-1.8-8,
  `redb_engine.rs` comment, B-P2-02/03), HX-2 (status docs), HX-3 (R-1.8-9, ROADMAP item 8, G5,
  SECURITY_ARCHITECTURE §8, B-M1-03/04) all landed where the rulings say. HX-1: see I-2.
- **ADRs**: none Proposed on main; ADR-0003 status line names ADR-0013; ADR-0013 Accepted under
  R-P-1 with owner review flagged (PROJECT_STATUS §4 item 7). The three `unsafe` blocks claimed by
  ADR-0013 are the three in `uring.rs` (lines 620, 733, 917).
- **Tooling (5d13849, cd27140)**: `cd27140` removed the second `json_str`, which shadowed the first
  and was mis-escaped (`${1//\/\\}` turned `/` into `\`, tab into `t`); the remaining one is
  identical to `run.sh`'s. The benchmark ran at `cd27140`, after the fix, and meta.json is valid.
  `run.sh` now records MAJ:MIN instead of SOURCE and resolves the scheduler through
  `/sys/dev/block/MAJ:MIN` (regex-guarded); `mount_field` parses the `MAJ:MIN="…"` key correctly.
  `io-backend.sh` usage range 9–16 is right; commit precedence now matches `run.sh`; `set -euo
  pipefail` with `| tee -a` propagates a benchmark failure. `scrub.sh` still substitutes and checks
  home, host, user and IPv4, plus the dash-doubled host/user forms; order of substitutions is safe.
  `check-headers.sh` capture-then-split avoids a silent pipe failure; it passes on the tree.
- **Privacy**: no IPv4 address, host name, user name, local path, e-mail, key or token in any added
  line. The env captures carry no host name (`uname -srvm`, no SOURCE in the mount line); the
  Proxmox host stays a `<proxmox-host>` placeholder. Every non-merge commit after R-1.8-11 carries
  a sign-off.

## Important

### I-1 A1 is marked ✅ although the exit tree has never run on GitHub CI (aarch64 and the io_uring steps); the gap is missing from "Open before G6"

- Where: `plan/phase-1/reports/m1-evidence.md:11` (status "✅ re-check on the final main") and
  `:23-35` (open list); `docs/PROJECT_STATUS.md:3` and `README.md` status block ("every exit
  criterion A1–A11 has evidence").
- What: the last GitHub G1 run recorded in the ledger is `b133884` (`LEDGER.md:84`), before WP-1.7b.
  Main's first-parent history goes `b133884 → 4650d40`: the io_uring backend (the only `unsafe`
  code), the rustix single-shot sync, the VF-1 size probe and the G6 fixes reached main only in
  `4650d40`, and no CI result exists for that tree. The lab G1 at `72862fa` is x86_64 only, so
  A1's aarch64 half has no evidence for the code being tagged. The row itself says the io_uring
  CI steps never ran on a hosted runner, yet it is counted ✅, contrary to the matrix's own rule
  ("A row marked pending is not counted", line 5). HX-4 asked for exactly this run before the merge.
- Failure scenario: the owner signs off from PROJECT_STATUS/README ("every criterion has
  evidence"); CI on `4650d40` then fails on `ubuntu-24.04-arm` (for example the runner kernel
  refuses io_uring and the "no skip" step of R-1.7b-8 fails, or the size probe behaves differently
  on the runner's file system), so `phase-1-exit` is tagged on a red main and A1 is false at the tag.
- Fix: mark A1 pending until the GitHub run on the final main (both architectures, both io_uring
  steps) is green, add its ledger row with the run link, and add the item to "Open before G6"; say
  "every criterion except A1's CI re-run" in PROJECT_STATUS and README until then.

### I-2 HX-1's recorded disposition ("one ledger row per criterion") did not land

- Where: `plan/phase-1/reports/reviews/phase-1-g6.md:38`; `plan/phase-1/LEDGER.md` (rows naming a
  criterion: A3 :73, A4 :81, exit evidence :96, A6 :97, A8 :98 only); `docs/EXECUTION_PLAN.md`
  §3.6 item 1 ("evidence linked in the ledger").
- What: the review record lists HX-1 as fixed with "m1-evidence.md committed; one ledger row per
  criterion". The matrix is committed, but A1, A2, A5, A7, A9, A10 and A11 still have no ledger row;
  the only link to the matrix is in the links column of the docs-wave row (:91). The docs-wave report
  (scratchpad `docs-report.md`) does not claim the rows either. The gate record therefore states a
  fix that is not in the repository.
- Failure scenario: the owner checks G6 item 1 against the ledger, as the record says they can, and
  finds no row for seven criteria; or a later auditor trusts the record and never notices that the
  ledger chain for A5/A9/A10/A11 runs only through the matrix.
- Fix: either add one ledger row "M1 evidence matrix A1–A11" (or one per criterion) linking
  `m1-evidence.md`, or correct the record to "matrix committed and linked from the ledger row of the
  docs wave" and state that this satisfies G6 item 1.

## Minor

### M-1 ADR-0013 states the host-side cache as fact; it is not recorded anywhere
- Where: `docs/adr/0013-io-backend-default-after-phase-1.md:44-46`; also `:22` ("VM otherwise idle").
- What: "The VM's virtual disk has a host-side cache that the guest's `drop_caches` cannot drop" is
  not backed by the raw data or env capture (no disk cache mode, no hypervisor storage type), and
  only the *share* of the effect is labelled UNVERIFIED. With a `cache=none` virtual disk there would
  be no host page cache and the noise would need another explanation. "Otherwise idle" is likewise an
  operator statement (consistent with the fuzz timeline, but not captured, e.g. no load average).
- Scenario: the re-open condition "a rerun on dedicated hardware (no host cache)" rests on an
  unverified premise; a reader takes the read noise as explained when it is not.
- Fix: label both UNVERIFIED or cite the VM's disk configuration in the ledger; optionally capture
  `/proc/loadavg` before each run in `io-backend.sh`.

### M-2 The commit and dirty flag of the A8 run were operator-declared, and meta.json does not say so
- Where: `tools/bench/io-backend.sh:89-96, 137-138`; `bench-1.7b/.../meta.json:13-14`.
- What: `"nerofs_commit": "cd27140"` is a short hash, so it came from `NEROFS_COMMIT` (git would give
  40 hex digits), and `"nerofs_tree_dirty": "false"` from `NEROFS_TREE_DIRTY`, not from `git status`.
  `run.sh` records `nerofs_commit_source`; `io-backend.sh` does not, although the docs wave aligned
  the precedence "as run.sh".
- Scenario: a run from a copied tree with local edits is published as clean `cd27140`; nothing in the
  result directory distinguishes a declared commit from a measured one.
- Fix: add `nerofs_commit_source` (`env`/`git`) to `io-backend.sh`'s meta.json; note in ADR-0013 that
  the commit was declared (or rerun the meta capture from git).

### M-3 The A8 run deviates from the method fixed in R-1.7b-9 without a ruling
- Where: `plan/DECISIONS.md:80` (R-1.7b-9: "5 runs × 10 s"); ADR-0013 `:17-22` ("Rule fixed before the
  run"); R-1.7b-13 (`:84`) covers the cache drop and rotation but not the run count.
- What: 6 runs were made (a multiple of the 3 rotations, which is sensible), but no ruling records
  the change. It does not affect the outcome.
- Fix: one line in R-1.8-17 or ADR-0013: "6 runs instead of 5 so each backend order occurs twice".

### M-4 "Exit commit" evidence is at `72862fa`, but the tree to be tagged differs (Cargo.lock)
- Where: `m1-evidence.md:12,14,16`; `a4-crash.md`; `LEDGER.md:95-96`.
- What: `da90485` bumps `pin-project-lite` 0.2.18 → 0.2.19 after the exit-candidate G1 and reruns;
  no ledger row records `cargo deny`/G1 after the bump (the commit message implies deny was run).
  The tag will be on `4650d40` or later, not on `72862fa`.
- Fix: record a G1 (or at least deny + build + tests) at the final commit in the ledger, which the
  I-1 CI run can provide; say "exit candidate `72862fa`, final tree differs only in Cargo.lock".

### M-5 PROJECT_STATUS test counts are stale after the G6 code wave
- Where: `docs/PROJECT_STATUS.md:14-16` ("66 tests per backend", "66 storage tests and 158 VFS tests on
  io_uring", "359 workspace tests").
- What: the ledger records storage 68 on io_uring and vfs 165 after the code wave (`LEDGER.md:92`)
  and 372/372 workspace tests at `72862fa` (`:95`). A10 cites this file as updated.
- Fix: update the counts or tie them to the commit they were measured at.

### M-6 R-1.8-15/16 cite files and a ROADMAP amendment that are not on main
- Where: `plan/DECISIONS.md:101-102` (links `plan/phase-2/MINI-BETA.md`, `docs/ROADMAP.md`,
  `plan/mini-beta/reports/reviews/mb1-g2.md`).
- What: none of `plan/phase-2/MINI-BETA.md` or `mb1-g2.md` exists at `4650d40`, and `docs/ROADMAP.md`
  on main still has no amendment for steps 3.0/3.1 (the only ROADMAP change in range is item 8).
  PROJECT_STATUS:74 says MINI-BETA.md is on branch `phase2-plan` and the lane branches merge after
  the tag, but no ruling says so (R-1.8-11 covers only `spike-s07`).
- Scenario: a reader of main follows R-1.8-15 to a missing file and finds ROADMAP contradicting the
  ruling ("Phase 3 depends on Phase 2 exit").
- Fix: name the branch in the rulings' links column ("branch `phase2-plan`", "branch `mb-1-gate`"),
  and record in a ruling that the lane branches merge after `phase-1-exit`.

### M-7 `check-headers.sh` strips a leading `#!` line from Rust files too
- Where: `scripts/check-headers.sh:37` (`sed -e '1{/^#!/d}'`, applied to every file type).
- What: in a `.rs` file, `#![no_main]`, `#![forbid(unsafe_code)]` etc. on line 1 match `^#!` and are
  dropped, so a Rust file whose header starts on line 2 now passes. Before this change it failed.
- Scenario: `cargo fuzz add` generates a target starting with `#![no_main]`; the author pastes the
  header below it; G1 passes although LICENSE_COMPLIANCE §5.1 requires the header first.
- Fix: strip the shebang only when the comment prefix is `#` (or match `^#!/`).

### M-8 `io-backend.sh` is not executable, but the README documents direct invocation
- Where: `tools/bench/io-backend.sh` (git mode 100644; `run.sh` and `scrub.sh` are 100755);
  `tools/bench/README.md` ("tools/bench/io-backend.sh [-t SECONDS] …").
- Scenario: following the README on a fresh checkout gives "Permission denied".
- Fix: `git update-index --chmod=+x tools/bench/io-backend.sh`.

### M-9 A6 run 2 says it was seeded with "the corpus grown in run 1", but run 1 was still running
- Where: `plan/phase-1/reports/a6-fuzz.md:43-45`; `plan/DECISIONS.md:100` (R-1.8-14).
- What: run 2 started 2026-12-02 17:01:54 UTC; run 1 ended 22:28:47 UTC. The seed was a snapshot of
  run 1's corpus at about 17:00 (78 and 1 547 files), not the final corpus. The two runs also shared
  the 8-vCPU VM (5 + 2 fuzzers), which explains nothing wrong but is not stated.
- Fix: "seeded with a snapshot of run 1's corpus taken at 17:00 UTC; both runs overlapped on the VM".

## Nit

- N-1 `docs/adr/0013-io-backend-default-after-phase-1.md:30-36`: rounding of half values is
  inconsistent (pool16 journal 538.85 → 538.8 but uring 543.35 → 543.4; pool4 journal p50 1 721.5 →
  1 722 but p99 3 996.5 → 3 996; rand-write QD1 pool4 30.5 → 30 but 77.5 → 78). No conclusion moves.
- N-2 ADR-0013 `:34-36`: ranges are omitted for rand-write QD8/QD32 and pool16 QD1, exactly where the
  pool and io_uring ranges overlap (QD32: 61 140–102 016 vs 52 690–92 638), so "the pool is faster at
  every depth" (`:48-49`) is a median statement; add the ranges.
- N-3 ADR-0013 `:91`: acceptance criterion 3 has no ✅ although `LEDGER.md:98` exists.
- N-4 `plan/DECISIONS.md:92` (R-1.8-7) cites `replay.rs`; `Replay::load` is in
  `crates/nerofs-journal/src/journal.rs:176`.
- N-5 `docs/BACKLOG.md` "Phase 2/3 items" source line names R-1.8-4/6/8/10 only; B-P2-12/13 come from
  R-1.8-13 and B-P2-14 from R-1.8-17.
- N-6 `plan/phase-1/reports/a3-property.md` and `m1-evidence.md:13` do not mention the A3 rerun at
  `72862fa` (10 000 × 60, recorded only in `a4-crash.md` and the ledger).

## Re-review round 1

Verdict: CHANGES REQUESTED

- Scope: fix wave `4ae4985` on branch `g6-final` (diff `main..g6-final`, main at `65f4b98`). Checked
  only that each finding is resolved and that the changed lines add no new error. `check-headers.sh`
  re-run on the `g6-final` tree: 92 files OK. The new regex keeps `#![no_main]` and still drops
  `#!/bin/sh` (tested). The committed copy `phase-1-g6-rereview.md` is identical to this report and
  contains no local paths.
- Verified tree claim (`m1-evidence.md`, R-1.8-18): `git diff 72862fa..g6-final` outside Markdown and
  the bench data touches only `Cargo.lock`, `fuzz/Cargo.lock`, `scripts/check-headers.sh` and
  `tools/bench/io-backend.sh`. True.

| Finding | Status | Note |
|---|---|---|
| I-1 | Resolved (disposition acceptable) | A1 is ⏳ in `m1-evidence.md`. "A green GitHub CI run on the final main" is open item 1. PROJECT_STATUS:3 names A1 as the exception, and README makes the claim conditional on green CI. This is acceptable **on condition** that the run's ledger row (link, both architectures, both io_uring steps green) exists before the owner signs off and before `phase-1-exit` is tagged, and that the run is on the exact commit to be tagged (main after merging `g6-final`). Until then the ledger's "Exit criteria" row points to a "row below" that does not exist yet (Nit R1-N2). |
| I-2 | Resolved | One consolidated ledger row names every criterion's evidence and links the matrix, which meets G6 item 1. R-1.8-18 calls it "one ledger row per exit criterion", but it is one row covering all of them (Nit R1-N1). |
| M-1 | Resolved | Host cache and "otherwise idle" are labelled UNVERIFIED. |
| M-2 | Resolved | `io-backend.sh` writes `nerofs_commit_source` (initialised, so it is safe under `set -u`). ADR-0013 states that the commit was declared through `NEROFS_COMMIT`. |
| M-3 | Resolved | The 6-run deviation is recorded in R-1.8-17 and ADR-0013. |
| M-4 | Resolved | `m1-evidence.md` defines "exit candidate" and lists the difference, which is verified above. The final CI run covers it. |
| M-5 | **Not resolved (new error)** | See R1-M1. |
| M-6 | Resolved | The links column names branches `phase2-plan` and `mb-1-gate`. R-1.8-18 rules that the lane branches and `spike-s07` merge only after the tag. |
| M-7 | Resolved | `sed -e '1{/^#!\//d}'`. |
| M-8 | Resolved | Mode 100755. |
| M-9 | Resolved | The seed is described as a snapshot, and the shared VM is stated. R-1.8-14 still says "seeded with the corpus grown in the 24 h run". That is acceptable as the ruling's intent, since the report carries the detail. |
| N-1 | Resolved | Rounding is disclosed. |
| N-2 | Resolved | Ranges were added and checked against `results.csv`: pool16 QD1 19 936–21 997; QD8 62 838–87 196 / 60 463–94 196 / 54 999–75 441; QD32 61 140–102 016 / 59 193–102 540 / 52 690–92 638. The text now says "median higher, ranges overlap". |
| N-3 | Resolved | |
| N-4 | Resolved | |
| N-5 | Resolved | |
| N-6 | Resolved | |

### R1-M1 Minor — the corrected PROJECT_STATUS test counts contradict the ledger

- Where: `docs/PROJECT_STATUS.md:14` ("68 tests per backend at `72862fa`, run on the pool and on
  io_uring") and `:15` ("68 storage tests and 165 VFS tests on io_uring at `72862fa`").
- What: the ledger row for the code wave (`LEDGER.md:92`) records "storage 53, vfs 165; io_uring
  storage 68, vfs real 5". So the pool ran 53 storage tests, not 68 (68 = 53 + the 15
  io_uring-specific tests). The VFS figure for io_uring at `72862fa` is 5 real-file tests; 165 is the
  default-backend VFS count. No ledger row records 165 VFS tests on io_uring at `72862fa` (the last
  full VFS run on io_uring is 158 at `db9afbd`, `LEDGER.md:87`).
- Scenario: A10 cites PROJECT_STATUS as current, and the owner reads a test count on io_uring that no
  run produced.
- Fix: use the ledger's numbers. For example: storage "53 shared tests on the pool, 68 on io_uring (the
  same 53 plus 15 io_uring-specific) at `72862fa`", and the io_uring row "68 storage tests and the 5 VFS
  real-file tests on io_uring at `72862fa` (full VFS suite on io_uring: 158 at `db9afbd`)". Or record
  a new run.

### Nits

- R1-N1 `plan/DECISIONS.md` R-1.8-18 says "I-2: one ledger row per exit criterion", but the ledger has one row
  covering all criteria. Reword it as "one ledger row naming each criterion's evidence".
- R1-N2 `plan/phase-1/LEDGER.md`, row "Exit criteria, one row each", says A1 is in the "row below", which
  does not exist until the final CI row is added. Add that row as promised (see the I-1 condition).

## Re-review round 2

Verdict: APPROVED

- Scope: commit `2c6991d` on `g6-final`, checked only for R1-M1, R1-N1 and R1-N2 against `plan/phase-1/LEDGER.md`.

| Finding | Status | Note |
|---|---|---|
| R1-M1 | Resolved | `PROJECT_STATUS.md:14-15` now give, at `72862fa`, 53 storage tests on the pool, 68 on io_uring and the 5 VFS real-file tests on io_uring, matching `LEDGER.md:92`. They give 66 per backend, 158 VFS tests on io_uring and 15 io_uring-specific tests for WP-1.7b, matching `LEDGER.md:87`. That row does not name the commit of its test counts; tying them to `db9afbd` (the G2 fix commit of `LEDGER.md:86`, also the commit of its kill/cut runs) is a reasonable reading, and the ledger does not contradict it. |
| R1-N1 | Resolved | R-1.8-18 now says "a ledger row that lists every exit criterion with its evidence (one row for all eleven)". The row's own title still reads "Exit criteria, one row each". That is harmless, and renaming it is optional. |
| R1-N2 | Resolved | The A1 entry now says "its own row, added after the merge of `g6-final`". The I-1 condition from round 1 stands: that row must exist and be green, on the exact commit to be tagged, before the sign-off and the tag. |

No open findings from this re-review.
