# Phase 1 — G6 whole-phase review record

- Gate: G6 item 2 (`docs/EXECUTION_PLAN.md` §3.6): an independent whole-phase review of the full
  Phase 1 diff (`47dee5d^..d9cbb9c`, about 44 000 changed lines) and the design docs.
- Method (R-1.8-1): five independent reviewers on the most capable available model (Claude Opus
  5.5), none an implementer of the phase, one per area, each with the same brief (integrity,
  security, concurrency, contract drift, test gaps, cross-cutting rules), reading code by hand.
  The controller consolidated the reports and ruled on every finding (R-1.8-4…11).
- Date: 2026-12-02. Commit reviewed: `d9cbb9c` (the harness/docs and VFS reviewers saw `725d767`,
  which differs only in `plan/`).

## Verdicts

| Area | Prefix | Verdict | Critical | Important | Minor | Nit |
|---|---|---|---|---|---|---|
| Core, journal, server, config/journal fuzz targets | CJ | Approved with findings | 0 | 1 | 6 | 3 |
| Metadata engine, ADR-0004, spike report | MD | Approved with findings | 0 | 1 | 5 | 3 |
| Storage plane incl. io_uring (`unsafe`) | ST | Approved with findings | 0 | 1 | 3 | 4 |
| VFS | VF | Changes needed (VF-1) | 0 | 1 | 3 | 2 |
| Harness, CI, tooling, phase-wide docs | HX | Changes needed (docs and evidence only) | 0 | 3 | 8 | 6 |
| **Total** | | | **0** | **7** | **25** | **18** |

No reviewer found a lost or reordered durable acknowledgement in the tested paths, a write-ahead
violation, an INV-2 hole, a confinement escape, or unsound `unsafe`. The write-ahead core of the
VFS (journal → engine/data ordering, overlay, applier, checkpoint order, two-cursor recovery,
rename atomicity, failure stickiness), the group commit interleavings, the journal decoders and
recovery refusals, path confinement, the errno table and the three `unsafe` blocks were checked
and found sound.

## Important findings and rulings

| Id | Finding | Ruling | Status |
|---|---|---|---|
| CJ-1 | A bit flip in an acknowledged record of the last segment past the engine's applied LSN is treated as a torn tail and cut, silently (the VFS dropped the `RecoveryReport`) | R-1.8-4: the cut is now logged and exposed; the durable-LSN-in-record protection is deferred to Phase 2 step 2.2 (B-P2-01); TM-JR-01 corrected. **Owner flag** | fix in the G6 code wave (part 1); part 2 deferred |
| ST-1 | The blocking pool's file sync went through std, which retries `fdatasync` on `EINTR` (breaks R-1.7b-14); the journal too | R-1.8-5: one rustix call, no retry, on every backend and the journal | fix in the G6 code wave |
| VF-1 | A size or write end the VFS accepts but the host refuses (`EFBIG`, ext4 16 TiB) is logged and acknowledged, then fails the dataset and makes it unopenable | R-1.8-6: refuse before logging against the measured host limit; replay refusal keeps the dataset closed with a clear error | fix in the G6 code wave |
| MD-1 | The metadata scrub (R-1.3-9) and the recovery-time measurement (R-1.3-10) promised for step 1.6 were never delivered | R-1.8-8: moved to Phase 2 steps 2.5 and 2.6 (B-P2-02, B-P2-03); comment corrected. **Owner flag** | deferred with ruling |
| HX-1 | G6 item 1: exit criteria lacked ledger-linked evidence; the evidence matrix was not in the repository | `plan/phase-1/reports/m1-evidence.md` committed; one ledger row per criterion | fix in the G6 docs wave |
| HX-2 | G6 item 4 / A10: PROJECT_STATUS, README status, CHANGELOG, bench README stale | updated | fix in the G6 docs wave |
| HX-3 | `cargo audit` and SBOM (ROADMAP item 8, G5) dropped without a ruling | R-1.8-9: cargo-deny advisories satisfies; SBOM at first release; wording amended | ruled and amended |

## Minor findings and nits

Fixed in the G6 waves: CJ-2 (panic hangs group-commit waiters), CJ-6, CJ-7, CJ-8, CJ-9, CJ-10,
MD-2, MD-4, MD-5, MD-6, MD-7, ST-4, VF-2, VF-3 (report wording; exit-commit rerun of the simulated
sweep), HX-4 (G1 at the exit commit), HX-6, HX-7, HX-9, HX-11 and the HX nits on reports and
`io-backend.sh`. Ruled: HX-5 and HX-10 (R-1.8-11). Deferred with a Phase 2/3 home (R-1.8-10):
CJ-3, CJ-4, CJ-5, ST-2, ST-3, VF-4, VF-5, VF-6, MD-3, MD-8, MD-9. Accepted as noted: ST-5…ST-8,
HX-8 (early review records exist only as ledger rows; run logs not committed), the remaining HX
nits on the dev container and the nightly io_uring variant (both to the backlog with B-P2-04…).

## Full reports

The five reviewer reports are kept verbatim in `phase-1-g6/` next to this file; every
finding id above maps to one finding there, with file:line, failure scenario and suggested fix.
The rulings in `plan/DECISIONS.md` (R-1.8-4…11) are the binding record.

## After this review

The A6 report, the benchmark data, ADR-0013 and the G6 fix waves land after `d9cbb9c`; they get a
scoped re-review before the `phase-1-exit` tag (R-1.8-1).
