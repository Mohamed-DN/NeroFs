# WP-1.7a G2 review record

Reviewer: independent Sonnet-class agent (did not write the code). Branch `wp-1.7a-bench`.

## Round 1 (tip a86691f)

Spec ❌, Quality ❌. Findings 1–11 (paths and identifiers in raw results, non-append-only result
directories, fake zeros for failed captures, grouping across configurations, misleading "sequential"
and "durable" wording, commit source not recorded). Fixed in b76c0b0 and 3a09c46; rulings R-1.7a-10…14.

## Round 2 (tip 3a09c46)

Five follow-ups N1–N5: mount point still in `target-df.txt`; scrub missed single-component paths;
`grep -q` in a pipe could hide a match under `pipefail`; `end_fsync` wording; smoke results not
regenerated from the final harness; result directory created before the scratch directory.
Fixed in 586dd3f and 3f34410; rulings R-1.7a-15, 16.

## Round 3 (scoped re-review, tip 3f34410)

- N1 Fixed — `target-df.txt` holds only total/used/available KiB; scrub regex catches `/srv`.
- N2 Fixed — grep output captured in variables, no pipe into `grep -q`.
- N3 Fixed — comment says the `end_fsync` tail is inside the measured time (16.4 s measured for 10 s requested).
- N4 Fixed — every `meta.json` records commit 586dd3f (source `env`, dirty `false`); the controller
  confirmed `git diff 586dd3f 3f34410 -- tools/bench` is empty, so the recorded commit holds the final harness.
- N5 Fixed — scratch directory, then trap, then result directory.
- Grep of committed results: no `/home`, user or host names, IPv4 addresses, or absolute paths other than `/dev/sda1`.
- Open Minor (accepted): summary group key omits the dirty flag and mount options.

**Verdict: Spec ✅, Quality ✅.**
