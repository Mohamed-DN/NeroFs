# WP-1.3c G2 review record (redb engine and crash-replay)

Reviewer: independent Opus-class agent (did not write the code), tag `integrity`.

## Round 1 (commit ad126ed)

Spec ✅, Integrity ✅ — no blocking defect. Verified: stamp initialised with an `Immediate` commit
before any data, file locked by redb; compare-and-set and data in one write transaction;
`Durability::None` commits persist only with a later `Immediate`, so a crash leaves one whole commit
at or after the last checkpoint; `kv` and `meta` snapshots share one read transaction; retirement
never passes `applied + 1`; the crash-replay model formula is correct.

Findings:
- Important 1 — a failed redb commit may already be durable and blocks later writes, against the
  `Backend::apply` doc. Ruling R-1.3-8 (fail-stop).
- Important 2 — redb may panic when opening a cleanly closed but damaged file. Ruling R-1.3-9.
- Minor 1–6 — per-variant error mapping; no commit on a plain reopen; cache doc overstated the
  memory bound; recovery buffered the whole replay; the test did not assert the crash contract
  directly; recovery time grows with file size (quick-repair off).

## Round 2 (scoped re-review, commit 60dbe68)

All findings Fixed (Minor 6 needs no code). Spec ✅, Integrity ✅, Quality ✅. New Minor items:
latch always reported `Io`; mid-batch errors not latched; panic message dropped; `catch_unwind`
scope and the `panic = "unwind"` dependency undocumented; parent's own recovery not counted as a
checkpoint.

## Round 3 (commit e515362, reviewed by the controller — small follow-up diff)

All round-2 Minor items addressed: latch keeps the classified kind; any redb error inside `apply`
latches; panic message included; scope documented on `open` and `open_with_options`; comment next
to the release profile; `checkpointed = end` after the parent's recovery. 14 tests and 30 SIGKILL
replay iterations pass on the dev VM; clippy clean.

**Verdict: accepted.**
