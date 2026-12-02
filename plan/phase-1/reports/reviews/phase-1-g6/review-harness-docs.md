# G6 review — harness, CI, tooling and phase-wide documentation (HX)

Reviewer model: Claude Opus 5.5 (`claude-opus-5-5`); commit reviewed: `725d7672546d1fb1209ac5fe2a832e7456b234fc`
(branch `wp-1.7b`; it is `d9cbb9c` plus the step-1.8 rows in `plan/DECISIONS.md` and `plan/phase-1/LEDGER.md`).
Scope: `.github/workflows/`, `scripts/`, `tools/`, `deny.toml`, `clippy.toml` files, `rust-toolchain.toml`,
`.devcontainer/`, workspace `Cargo.toml`, phase-wide docs (README status, CHANGELOG, PROJECT_STATUS,
ROADMAP Phase 1, ADR statuses, LEDGER, DECISIONS), secrets and private data, licence headers, and the
draft evidence matrix `m1-evidence-draft.md`.
Method: read every file in scope and the phase history (`git log 47dee5d^..HEAD`). Ran
`scripts/check-headers.sh` and `scripts/check-unsafe.sh` locally (Git Bash): both pass (82 files,
1 allow-listed). Ran a relative-link check over every tracked `.md` outside `research/`: no broken
links. Ran a backtick-path check over LEDGER, DECISIONS, PROJECT_STATUS, CHANGELOG, WP briefs and
reports: only the pending `a6-fuzz.md` and `bench-1.7b/` are missing. No Rust toolchain, `jq` or
`shellcheck` here, so `check-crate-graph.sh`, clippy and shellcheck were not run.

## Verdict

**Changes needed.** This covers documentation and gate evidence only. I found no defect in the CI,
the harness scripts or the tooling that could hide a lost acknowledgement or let unsafe code in
unchecked. Three Important items are G6 conditions or Phase 1 scope items that are not yet met and
have no ruling. They need a fix or an owner ruling before the `phase-1-exit` tag. A6 and A8 are in
progress and are not counted as findings.

Counts: Critical 0 · Important 3 · Minor 8 · Nit 6.

## Findings

### HX-1 Important — G6 item 1 is not met: most exit criteria have no evidence row in the ledger

- Where: `plan/phase-1/LEDGER.md:73` (A3) and `:81` (A4) are the only criterion rows.
  `docs/EXECUTION_PLAN.md:114` (G6 item 1).
- What: G6 item 1 says every ROADMAP exit criterion must have evidence linked in the ledger. Only A3
  and A4 have rows that name the criterion and link a report. A1, A2, A5, A7, A9, A10 and A11 are
  spread across WP rows that never name the criterion (A5 appears only in row 36, for the journal
  only). The draft matrix (`m1-evidence-draft.md`) is in the session scratchpad, not in the
  repository.
- Failure scenario: the owner signs off from the ledger. For A5 (storage and VFS), A9, A10 and A11
  they would have to rebuild the chain themselves. Two draft claims are already wrong (see the
  evidence notes: A1 "green on every main merge", and the A5 paths), and nothing in the repository
  would catch that.
- Suggested fix: commit the corrected matrix (for example `plan/phase-1/reports/m1-evidence.md`),
  add one ledger row per criterion that links it, and fix the claims listed under "Criteria
  evidence notes" first.

### HX-2 Important — G6 item 4 is not met: README status, PROJECT_STATUS, CHANGELOG and the bench README are stale

- Where:
  - `docs/PROJECT_STATUS.md:3` says "1.7b next", but the io_uring backend is implemented on this branch.
  - `:14`: the `nerofs-storage` row has no io_uring backend, no unsafe module and "51 tests"; the
    ledger (row 87) records 66 per backend.
  - `:17`: "Schema and VFS use come in step 1.5".
  - `:18`: "Not yet used by a file service (VFS, step 1.5)". Both have been false since WP-1.5.
  - `README.md:10-13`: lists only the core and the journal. The metadata engine, storage plane, VFS
    core, crash harnesses and benchmark harness are missing.
  - `CHANGELOG.md:71-76`: the last entry is WP-1.6; there is no WP-1.7b entry (opt-in io_uring
    backend, first `unsafe` module, `io_backend_bench`, `io-backend.sh`, io_uring CI steps).
  - `tools/bench/README.md:3-5`: still says the harness "does not benchmark NeroFS itself yet", and
    it never mentions `io-backend.sh`.
- What: G6 item 4 and A10 ("Docs updated: PROJECT_STATUS.md, CHANGELOG.md") require these. The draft
  marks A10 ✅ "(final update in 1.8)".
- Failure scenario: the tag is cut from documents that claim an unimplemented step is "next" and
  that the journal has no consumer. A reader of the README sees no unsafe code and no VFS.
- Suggested fix: one documentation commit in 1.8, after A6 and A8, that covers all six places. Do
  not mark A10 ✅ until it lands.

### HX-3 Important — Phase 1 scope "CI: … `cargo audit` … SBOM generation" and G5 "`cargo audit` clean" were dropped without a ruling

- Where: `docs/ROADMAP.md:53-54` (scope item 8); `docs/EXECUTION_PLAN.md:108-110` (G5, at each
  phase exit: "`cargo audit` clean"); `docs/BACKLOG.md:22-23` (B-M1-03 `cargo audit`, B-M1-04 SBOM);
  `.github/workflows/ci.yml:72-85` (only `cargo-deny-action`); `plan/phase-1/WP-1.0.md:18` (1.0c
  scope without either).
- What: no workflow, script or ledger row runs `cargo audit` or generates an SBOM. Neither
  `plan/DECISIONS.md` nor a WP brief says that `cargo deny check advisories` replaces `cargo audit`,
  or that the SBOM is deferred to the first release (`LICENSE_COMPLIANCE.md` §3 rule 6 ties SBOMs to
  releases). The G5 phase-exit check names `cargo audit` explicitly.
- Failure scenario: G6 is audited against ROADMAP scope and G5 as written. Both are open, and no
  decision record explains why.
- Suggested fix: record a ruling, for example "R-1.8-x: `cargo deny check advisories` (same RustSec
  database, weekly schedule) satisfies the `cargo audit` lines of ROADMAP Phase 1 item 8 and G5;
  SBOM generation moves to the first release pipeline (B-M1-04 rescheduled)". Then amend ROADMAP item
  8 and the G5 wording, or add a `cargo audit` step and a CycloneDX step to `ci.yml`.

### HX-4 Minor — WP-1.7b has no recorded G1 run, and the final io_uring code has no recorded test run

- Where: `plan/phase-1/LEDGER.md:86-87`. `.github/workflows/ci.yml:6-8` (`push: branches: [main]`)
  against `docs/EXECUTION_PLAN.md:55` (G1 on "every push and pull request").
- What:
  - Row 87 records tests only: no fmt, no clippy `--all-features`, no deny, no
    headers/unsafe/crate-graph, no shellcheck.
  - The io_uring SIGKILL loop and power cuts ran at `db9afbd`. `53ad400` then changed `uring.rs`
    (R-1.7b-14: a sync is never retried), `backend.rs` and `tests/uring.rs`, and nothing records a
    run after that.
  - CI does not run on pushes to WP branches, so the `wp-1.7b` push of R-1.8-3 produced no G1.
  - The new CI steps (`ci.yml:65-70`, io_uring with no skip, R-1.7b-8) have never run on a hosted
    runner (x86_64 or `ubuntu-24.04-arm`).
- Failure scenario:
  - A clippy `--all-features` warning in the new unsafe module, or an io_uring refusal on the arm
    runner, appears only after the merge to main. Main is then red at the commit the phase is
    tagged from.
  - The A4 io_uring numbers describe code before the final sync change.
- Suggested fix: run the full G1 on the lab VM at the WP-1.7b tip and log it. Open a pull request
  (or add `wp-*` to the push trigger) so GitHub runs G1, including both io_uring steps, before the
  merge. Re-run a short io_uring kill and power-cut sample at the final commit, or state in the
  ledger why `53ad400` cannot affect those runs.

### HX-5 Minor — 19 phase commits have no DCO sign-off, and direct pushes are never checked

- Where: `docs/EXECUTION_PLAN.md:202` ("Conventional Commits, DCO sign-off"); `CONTRIBUTING.md:44-52`, `docs/EXECUTION_PLAN.md:66`;
  `.github/workflows/ci.yml:161-164` (the `dco` job runs only for `pull_request`).
- What: 19 non-merge commits in `47dee5d^..HEAD` have no `Signed-off-by:` line: `a7e609e`,
  `b0ef718`, `ae7c08a`, `36ee5a8`, `c6054d7`, `cbe828e`, `41eaf71`, `bb321b2`, `ac20599`, `805d3f4`,
  `f96e5a1`, `eab896c`, `749f02b`, `be9e0dc`, `6714b8a`, `db9afbd`, `53ad400`, `d9cbb9c`, `725d767`.
  Every WP-1.6 and WP-1.7b commit is in this list. Earlier commits are signed off, so the
  convention was lost, probably when the working copy moved (R-1.8-3). Authorship is correct: all
  101 commits are by the owner's noreply identity, with no co-author trailers.
- Failure scenario: the project's own rule fails silently because main is fed by direct pushes. The
  WP-1.6 commits are already on main and cannot be re-signed without rewriting public history.
- Suggested fix: an owner ruling that the owner's own direct commits do not need a DCO line, or
  restore `git commit -s` (`format.signOff`) and sign off the unpushed WP-1.7b commits before the
  merge. Optionally run the DCO check on `push` too.

### HX-6 Minor — the items flagged for owner review are not visible where the owner decides, and the ADR-0004 status line does not mention its amendment

- Where: `docs/PROJECT_STATUS.md:59` ("**No owner decision is open.**") against `plan/DECISIONS.md:43`
  (R-1.3-5, "flagged for owner review") and `:47` (R-1.5-17, "**flagged for owner review**");
  `docs/adr/0004-metadata-engine-spike.md:3` and `:15`.
- What:
  - PROJECT_STATUS §4, where owner decisions live (DECISIONS.md:5), says nothing is open. Yet two
    controller rulings wait for the owner. The draft also lists the A11 per-segment checksum reading
    and the label conflict.
  - The ADR-0004 status line still reads "Accepted (2026-11-29, owner review) — … confirmed or
    amended by a follow-up ADR". The engine was in fact chosen by an in-place amendment, dated
    2026-11-30 and not yet reviewed by the owner, and no follow-up ADR exists.
  - G6 item 3 is met by the status word, but the line does not show that part of the decision is
    still provisional.
- Failure scenario: the owner signs G6 from PROJECT_STATUS without seeing that redb 5, the host-tree
  question and the A11 interpretation still need a yes.
- Suggested fix: list the pending owner reviews in PROJECT_STATUS §4. Change the ADR-0004 status
  line to "Accepted (2026-11-29); amended 2026-11-30 (engine: redb 5, R-1.3-5; owner review
  pending)", and drop the "follow-up ADR" clause or point it at the amendment.

### HX-7 Minor — licence headers are not uniform outside Rust, and the G1 header check covers only `*.rs`

- Where: `scripts/check-headers.sh:45` (`-name '*.rs'`); `scripts/check-crate-graph.sh:2-3`,
  `scripts/check-headers.sh:2-3`, `scripts/check-unsafe.sh:2-3` and
  `.github/workflows/nightly.yml:1-2` (two-line header, no Plugin Exception line);
  `.github/workflows/ci.yml:1` (no header at all). Compare `tools/bench/*.sh`, `tools/bench/summarize.py`
  and `tools/crash/power-cut.sh`, which carry all three lines.
- What: `AGENTS.md:33` and `docs/LICENSE_COMPLIANCE.md:114` say every AGPL source file carries the
  three-line header. The G1 table (`EXECUTION_PLAN.md:63`) describes the check as "a source file
  without the SPDX + copyright (+ Plugin Exception) header", but shell, Python and YAML are never
  checked.
- Failure scenario: a new script or workflow ships without a licence header and G1 stays green. The
  three `scripts/` files already differ from `tools/`.
- Suggested fix: add the exception line to the four files and a header to `ci.yml`. Extend
  `check-headers.sh` to `*.sh` and `*.py` (header after the shebang). If YAML and TOML are exempt,
  say so in LICENSE_COMPLIANCE.

### HX-8 Minor — G2 records of WP-1.0 to WP-1.3a/b and many lab-run results exist only in the ledger text

- Where: `plan/phase-1/LEDGER.md:11,14,19,22,32,37,39,47,48` (evidence "review report in session");
  `:25,36,40,42,51,62,67,69` (evidence "lab VM, this entry", "implementer report"). Compare
  `docs/EXECUTION_PLAN.md:198-200` (reports and gate reports with raw data in
  `plan/phase-N/reports/`).
- What: `plan/phase-1/reports/reviews/` starts at WP-1.3c. The G2 records of WP-1.0, 1.1, 1.2
  (including the two Critical journal findings F1 and F6) and 1.3a are not in the repository. Most
  counts behind A4 and A5 have no committed log, not even a summary line:
  - the 100 000 simulated journal crash points;
  - the 10 000- and 10 000-kill SIGKILL loops;
  - the 200 metadata replay kills;
  - the 10 000-point VFS sweep, whose dev VM has been destroyed.
  `a4-crash.md` cites the ledger as its source.
- Failure scenario: the A4 evidence chain ends in a sentence the controller wrote. An auditor cannot
  check it, and the session that held the review reports no longer exists.
- Suggested fix: commit short reconstructions of the early G2 records (findings and dispositions are
  already summarised in the ledger and DECISIONS), labelled as reconstructions. Rely on the nightly
  workflow logs, or commit the final summary lines of future lab runs. At least say in `a4-crash.md`
  which rows have no retained log.

### HX-9 Minor — `plan/DECISIONS.md` is not complete as a decision log

- Where:
  - `plan/phase-1/LEDGER.md:78` ("Rulings P-1…P-11"), defined only in `plan/phase-1/WP-1.6.md:136-235`.
  - `plan/DECISIONS.md:86-88`: the R-1.8-1…3 rows have 6 cells in a 7-column table; the "Where"
    column is missing.
  - `plan/DECISIONS.md:48`: R-1.2-9 sits after R-1.5-15…18 in a file that says "Newest last".
- What: DECISIONS.md:3-4 promises that "every decision is written here". Batches C1 (R-1.5-24) and
  WP-1.4 (R-1.4-1…15) got an "accepted as written" summary row. Batch P (P-1…P-11), which includes
  the acknowledgement cut-off rule that the A4 power-cut evidence rests on (P-1 and its replacement),
  has none. The bare "P-n" ids are also easy to confuse with "R-P-n".
- Failure scenario: an owner challenging the power-cut acknowledgement rule finds nothing in the
  decision log.
- Suggested fix: add "R-1.6-8 | 2026-12-02 | Batch P rulings P-1…P-11 of WP-1.6.md §4 accepted as
  written (…)" and fill the "Where" cells of R-1.8-1…3 (`plan/phase-1/LEDGER.md`, branch names).

### HX-10 Minor — R-1.8-2 (ADR-0014 stays Proposed) conflicts with G6 item 3 if the S-07 branch reaches main before the tag

- Where: `plan/DECISIONS.md:87`; `docs/EXECUTION_PLAN.md:118` (G6 item 3: "ADRs touched by the phase
  are Accepted or Superseded — none left Proposed").
- What: R-1.8-2 starts Phase 2 spike S-07 during step 1.8, with ADR-0014 kept Proposed for the
  owner. If that branch is merged before `phase-1-exit`, a Proposed ADR appears in the Phase 1 diff.
- Failure scenario: the tag is cut on a main that holds a Proposed ADR, so G6 item 3 fails as
  written. Delaying the merge would instead hold up Phase 2 preparation.
- Suggested fix: state in R-1.8-2 that the S-07 branch merges only after the `phase-1-exit` tag, or
  that G6 item 3 covers only ADRs of the phase's own scope.

### HX-11 Minor — `run.sh` still records the device name that M-10 removed from `io-backend.sh`, and benchmark output defaults to a path inside the repository that is not git-ignored

- Where:
  - `tools/bench/run.sh:106` (`findmnt -o SOURCE,…`), `:153` and `:212` (`"target_source_device"`
    in `meta.json`);
  - `tools/bench/io-backend.sh:64` (the M-10 fix: "No SOURCE: a device or volume name can carry the
    host name");
  - `tools/bench/scrub.sh:40` (`\b$host\b`);
  - `.gitignore` (no `bench-results/`);
  - default output `./bench-results` in `run.sh:157` and `io-backend.sh:21`.
- What: the WP-1.7b review fixed the host-name leak only in the new script. `run.sh` still writes
  SOURCE into raw data. On LVM installs that is `/dev/mapper/<vg>-<lv>`, and device-mapper doubles
  every dash. For a host name with a dash (`nero-lab` becomes `nero--lab--vg-root`), neither the
  `\b…\b` substitution nor the `grep -wF` leftover check in `scrub.sh` matches. Run from the
  repository root, both scripts write unscrubbed results into the working tree, where `git add -A`
  picks them up.
- Failure scenario: an A8 or Phase 2 baseline run with `run.sh` on an LVM host is scrubbed and
  committed with the host name still in `env/target-mount.txt` and `meta.json`.
- Suggested fix: record only `FSTYPE,OPTIONS` in `run.sh` (resolve the scheduler from `MAJ:MIN`
  instead of SOURCE). Teach `scrub.sh` the dash-doubled form. Add `/bench-results/` to `.gitignore`.

### HX-12 Nit — A3 report and nightly workflow disagree on the nightly count

- Where: `plan/phase-1/reports/a3-property.md:55` ("the nightly workflow runs 10 000") against
  `.github/workflows/nightly.yml:101` (`NEROFS_VFS_PROPTEST_CASES=100000`).
- Suggested fix: say 100 000, and that no nightly run has completed yet (LEDGER row 88).

### HX-13 Nit — the dev container is unverified and probably cannot run the io_uring suite

- Where: `.devcontainer/devcontainer.json:3` (tag `1-bookworm`, not pinned by digest) and `:7`
  (`cargo install --locked cargo-deny`, no version; no `jq`, which `check-crate-graph.sh:25` needs);
  `plan/phase-1/LEDGER.md:13` (M12 "verified when the dev container is first built", which never
  happened).
- What: ROADMAP scope item 9 is delivered as a file that has never been built. Docker's default
  seccomp profile has blocked the `io_uring_*` syscalls since Engine 25 (stated from memory, not
  verified here). If so, `NEROFS_TEST_BACKEND=uring` fails inside the container by design
  (R-1.7b-8, no skip).
- Suggested fix: build the container once and log it. Pin the image digest and the cargo-deny
  version. Add `jq`. Note in a comment that the io_uring tests need `--security-opt seccomp=…` or a
  host run.

### HX-14 Nit — small defects in `io-backend.sh`

- Where: `tools/bench/io-backend.sh:24` (`sed -n '9,14p'` cuts the usage text before "on the
  machine. Defaults: …", which is on lines 15-16); `:117-133` (`meta.json` strings are not
  JSON-escaped, unlike `run.sh:255-260`); `:82-89` (git wins over `NEROFS_COMMIT`, the opposite of
  `run.sh:298-310` and its README).
- Suggested fix: print lines 9-16, reuse `json_str`, and use the same commit precedence as `run.sh`.

### HX-15 Nit — the nightly workflow never exercises the io_uring backend

- Where: `.github/workflows/nightly.yml:54-108`.
- What: io_uring durability evidence comes from one lab run (300 kills and 200 cuts, LEDGER row 87).
  This matters only if ADR-0013 makes io_uring the default or recommends it.
- Suggested fix: if it does, add an io_uring variant of the VFS SIGKILL step
  (`--features io-uring`, `NEROFS_VFS_IO_BACKEND=uring`).

### HX-16 Nit — stale environment statements

- Where: `docs/PROJECT_STATUS.md:102-103` ("GitHub Actions runs the G1 gate … for every push"; it
  runs only on pushes to main and on pull requests). `docs/RULES.md:6` still reads "Do not deploy or
  modify anything on the Proxmox host … until the owner says so"; the authorization of 2026-11-30
  (PROJECT_STATUS §6, R-P-3) is not recorded there.
- Suggested fix: reword both lines.

## Checked and fine

- **Secrets and private data:**
  - no private IPv4 (192.168/10/172.16-31), Windows or Unix home path, user name, host name, VM id,
    token, key or e-mail address (other than the owner's noreply and placeholder addresses) anywhere
    in the tree or in the added lines of `git log -p 47dee5d^..HEAD`;
  - `docs/RULES.md:6` uses the `<proxmox-host>` placeholder;
  - the bench-smoke raw data holds `/dev/sda1`, relative file names and no paths;
  - the spike raw data has no paths;
  - `.gitignore` covers `.env`, keys and credentials.
- **Commit identity:** all 101 phase commits are authored and committed by
  `Mohamed-DN <…noreply…>`, with no `Co-Authored-By` trailers.
- **`ci.yml`:**
  - actions are pinned by SHA with the tag in a comment;
  - `permissions: contents: read`, a timeout on every job, and concurrency that cancels only pull
    requests;
  - clippy runs default and `--all-features`;
  - the test matrix covers x86_64 and aarch64;
  - the io_uring steps exist (the `vfs::tests::real` filter matches the module path
    `crates/nerofs-vfs/src/vfs/tests/real.rs`), the env vars are read by
    `storage/src/tests/mod.rs:80-86` and `vfs/tests/real.rs:237-245`, and there is no skip;
  - cargo-deny runs on the root and fuzz workspaces;
  - hygiene runs the three scripts plus shellcheck on `scripts/`, `tools/bench/` and `tools/crash/`;
  - fuzz smoke covers all 5 targets, with the `fuzz/Cargo.lock` freshness check, the nightly
    toolchain pinned, cargo-fuzz pinned, and crash artifacts uploaded;
  - gitleaks runs with full history, the lychee link check runs offline, and the DCO job is there
    (see HX-5).
- **`nightly.yml`:**
  - every test filter matches exactly one test: `crash_points_never_lose_acknowledged_records`,
    `sigkill_never_loses_acknowledged_records`, `sigkill_then_replay` (as a prefix of
    `…_rebuilds_the_exact_state`), `crash_random_workload`, `vfs_agrees_with_the_model`, and
    `sigkill_then_recover` (as a prefix; `kill_child` does not match);
  - every env var it sets is read by the harness;
  - the seed is validated as decimal, the day stride of 10^6 is larger than the counts, the value
    fits in a u64, and `!cancelled()` sits on the later steps;
  - the fixed journal and metadata seeds are already disclosed in the WP-1.6 G2 record, so they are
    not re-reported here.
- **`check-unsafe.sh`:** the regex covers blocks, `fn`, `impl`, `trait`, `extern` and `#[unsafe(`.
  The allow-list holds one file, which matches SECURITY_ARCHITECTURE §9. `uring.rs` has exactly
  three `unsafe` blocks (lines 620, 733, 917), as §9 says. The crate-level `unsafe_code = "deny"` is
  relaxed only in `uring.rs:33-36`, with a reason, and the module is
  `cfg(all(linux, feature = "io-uring"))`.
- **`check-crate-graph.sh`:** the allowed-edge table equals the ARCHITECTURE §6 table. The actual
  path edges in the crate manifests are within it. The `test-util` leak check covers normal and build
  dependencies, and no crate has a `default` feature that could enable `test-util`.
- **`deny.toml`:**
  - `all-features = true`, so `io-uring` 0.7.17 (MIT OR Apache-2.0) is covered;
  - the licence allow-list matches LICENSE_COMPLIANCE §2, with the NCSA exception only for
    `libfuzzer-sys`;
  - git and registry sources are denied apart from crates.io;
  - `libloading` and `abi_stable` are banned.
- **Lints and toolchain:**
  - workspace lints (`unsafe_code`, `unwrap_used`, `expect_used`, `panic`, `todo`,
    `unimplemented`, `dbg_macro` all deny) are inherited by all 9 crates;
  - the `nerofs-core` `clippy.toml` bans clocks, randomness, environment, fs and net (the A11 seam);
    outside core the only `Instant::now` calls are in the benchmark example, which has a reasoned
    `allow`;
  - `rust-toolchain.toml` 1.100.1 equals `rust-version`, and `panic = "unwind"` is kept for R-1.3-9.
- **Fuzz inputs for A6:** `git diff 0ec2a2e HEAD` touches no file in `nerofs-journal`, `nerofs-core`,
  `nerofs-vfs/src/record.rs` or `fuzz/`. In `nerofs-storage/src/native.rs` it adds only the 7-line
  `O_NONBLOCK` clear after path resolution. So the 24 h run at `0ec2a2e` still covers the decoders
  and the resolver at HEAD.
- **Harness scripts:** `power-cut.sh` (argument and prefix validation, teardown on every exit path,
  `%q`-quoted helpers, process-group kill); `run.sh`, `scrub.sh` and `summarize.py` (fail loudly,
  `null` for failed captures, no path in raw output apart from HX-11). The flakey tables (`0 180`
  up, `0 0 180 1 drop_writes` down) match the xfstests usage cited in R-1.6-3.
- **ADR statuses:** ADR-0001 to ADR-0012 are all Accepted. The phase touched only ADR-0004 (the
  amendment, see HX-6). ADR-0003's follow-up is ADR-0013, which is pending with A8.
- **Links and paths:** no broken relative Markdown link outside `research/`. Every backticked repo
  path in the ledger, the decision log, the status docs, the WP briefs and the reports exists, apart
  from the pending `a6-fuzz.md` and `bench-1.7b/`.
- **Spike workspace:** `spikes/metadata-engine` (RocksDB and SQLite dependencies) is not a workspace
  member, is not shipped and is not under cargo-deny. This is acceptable for a spike, and its `.rs`
  files pass the header check.

## Criteria evidence notes (draft matrix `m1-evidence-draft.md`, verified against the repository)

| # | Claim in the draft | Result |
|---|---|---|
| A1 | `ci` test jobs "green on every main merge of Phase 1"; io_uring suites from WP-1.7b | **Inaccurate.** LEDGER:61 records main `92b325b` with **fmt ❌** (fixed in the next merge). Say "green on every main merge since `…`" or list the exception. The io_uring CI steps have **never run on GitHub** (HX-4). Re-check on the final main as planned. |
| A2 | clippy default and `--all-features`, cargo-deny root and fuzz | Real: `ci.yml:42-44` and `:72-85`, plus the lab G1 rows. Open: the G1 run for WP-1.7b (HX-4) and the `cargo audit` wording (HX-3). |
| A3 | `a3-property.md`; nightly 100 000 | The report exists and the filter and env vars match the code (`prop.rs:84-89`). The nightly has **not run yet** (LEDGER:88), so do not cite it as evidence. The report contradicts the nightly count (HX-12). |
| A4 | `a4-crash.md`, 131 200 points; io_uring 300 kills and 200 cuts | The report exists and its arithmetic adds up (100 000 + 10 000 + 200 + 10 000 + 10 000 + 1 000). The io_uring runs were at `db9afbd`, before the `53ad400` sync change (HX-4). Most underlying runs have no committed logs (HX-8). |
| A5 | the four test names; storage `tests/fsync.rs`, `tests/hardening.rs` | All four test functions exist: `nerofs-journal/src/tests/failure.rs:32` and `:212`, `nerofs-vfs/src/vfs/tests/unit.rs:958`, `nerofs-vfs/src/data_native.rs:794`. The storage paths are **wrong**: the files are `crates/nerofs-storage/src/tests/fsync.rs` and `src/tests/hardening.rs`. |
| A6 | `a6-fuzz.md`, five targets × 24 h at `0ec2a2e` | Pending, not counted. The code under fuzz is unchanged since `0ec2a2e` (see "Checked"). |
| A7 | spike report, ADR-0004 accepted with amendment, conformance suite | The report and raw files exist. The status line does not reflect the amendment (HX-6). |
| A8 | `bench-1.7b/` and ADR-0013 | Pending, not counted. When ADR-0013 lands it must be **Accepted** (or carry an owner ruling) to satisfy G6 item 3. BACKLOG B-M1-27 asked for an ADR if no safe io_uring wrapper was used, and `io-uring` needs `unsafe` pushes, so ADR-0013 should also record that decision (R-1.7b-1 today). |
| A9 | `confinement.rs`, `race.rs`, `props.rs` (10 000, both resolvers); `storage_path` | Real: `crates/nerofs-storage/src/tests/{confinement,race,props}.rs`; `props.rs:24` `SEQUENCES = 10_000`, and the test at `:190` compares both resolvers. |
| A10 | PROJECT_STATUS and CHANGELOG; §9 lists `uring.rs` with three blocks; allow-list; CI | The inventory half is real (three blocks, one allow-listed file, CI hygiene job). The docs half is **not done** (HX-2). |
| A11 | core `clippy.toml` seams; `FormatStamp`; journal segment checksum id 1 = CRC32C; `FormatRecord`; codec v1 | Real: `nerofs-core/clippy.toml`, `nerofs-core/src/format.rs:26`, `nerofs-journal/src/format.rs:31` and `:148` (an unknown algorithm is refused), `nerofs-metadata/src/schema.rs:373`. The per-segment rather than per-record id (R-1.2-2) is already on the owner list. |

Not yet in the repository at this commit (expected, not counted): `plan/phase-1/reports/a6-fuzz.md`,
`plan/phase-1/reports/bench-1.7b/`, `docs/adr/0013-*.md`, the owner sign-off in PROJECT_STATUS, and the
`phase-1-exit` tag.
