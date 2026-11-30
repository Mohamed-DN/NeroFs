# WP-1.4 G2 review record (storage plane)

Reviewer: independent Opus-class agent (did not write the code), tags `integrity`, `security`.
Branch `wp-1.4-storage`.

## Round 1 (tip 04f0ad3)

Spec ✅, Integrity ❌. Confinement holds: every parent resolved with `openat2(BENEATH |
NO_MAGICLINKS | NO_SYMLINKS)` or the verified walk; final steps are single validated names on the
parent descriptor; no symlink is followed; no path escape found.

- I-1 Important — INV-2 sticky per descriptor only; a fresh descriptor or `sync_dir` could
  acknowledge lost data. Ruling R-1.4-16.
- I-2 Important — set-id mode bits accepted; root mode could be loosened. Ruling R-1.4-17.
- I-3 Important — a sync could run before an earlier write. Ruling R-1.4-18.
- M-1…M-8 — root owner and symlinked root; device nodes opened before the type check; a resolved
  parent moved out by a host process (documented residual); tests could not detect a read escape;
  incomplete `clippy.toml` bans; pool re-entrancy; rulings not logged; `EROFS` on sync looked like
  the sticky refusal.

## Round 2 (scoped re-review, tip 087b2c8)

I-1, I-2, I-3 and M-1…M-6, M-8 Fixed (M-7 is the controller's). New Important: the sync barrier
could deadlock the pool, because a mutation registered before its job entered the queue. Minor:
`mkdir` accepted set-uid; TM-PT-07 wording; sync re-entrancy undocumented.

## Round 3 (scoped re-review, tip 6ed7305)

Deadlock Fixed: registration and tickets are taken under the queue lock, a blocked submitter holds
nothing, lock order is always queue then barrier, `Drop` drains waiting syncs; test with one
worker, queue depth 2, 8 submitters, 10 s bound. Minors Fixed. Spec ✅, Integrity ✅, Quality ✅.
New Minor: the set-id rule used the kind from the lookup, not from the `fchmod` descriptor.

## Round 4 (tip 63f93d2, reviewed by the controller — small diff)

Set-id rule checked on the descriptor's own type, unit test added; TM-PT-07 mitigation text
corrected. 51 storage tests pass on the dev VM; clippy clean.

Accepted deviations: `rustix::fs::openat` not banned (several confined call sites); rustix feature
`process` for `geteuid`; test hooks `adopt` (`cfg(test)`) and `sync_dir_with`; an empty `setattr`
is not a mutation.

**Verdict: accepted.**
