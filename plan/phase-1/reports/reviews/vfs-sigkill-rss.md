# G2 review: fix-kill-rss (b46170f..9b546b2), SIGKILL harness parent memory

Checking power: weakened
Quality: Changes needed

The weakening is one narrow gap in `host_files_match`, and it is a one-line fix. Every other
path checks exactly what it checked before (details below). Memory is bounded, and nothing
I can find grows with the number of iterations.

Counts: Critical 1, Important 0, Minor 3, Nit 3.

## Findings

### C-1 (Critical): `host_files_match` can miss an absent host file when another id appears twice. The report's "never weaker" claim is false.

`crates/nerofs-vfs/src/vfs/tests/real.rs:1338-1358`

Old predicate: `host_files(data) == want.files`. This is map equality. The host files are
collected into a `BTreeMap<InodeId, _>`, so the set of ids on the host must equal the set of
model file ids, and the bytes must match for each id.

New predicate: every host file `f` must satisfy `m.file_bytes(id(f)) == Some(bytes(f))`, and the
number of host files visited (`seen`) must equal the number of model regular files. Visited host
files are counted, not distinct ids. The count proves a one-to-one match only if no id occurs
twice, and the function never checks for duplicates.

Failure scenario: the model has regular files A and B. Because of a data-plane bug, A exists
twice on the host and B is missing. The two copies of A could be a stale copy in the wrong
shard after a botched move, or a second name that parses to the same id: `from_str_radix`
accepts upper case, a leading `+`, and fewer than 16 digits. Both copies of A hold A's model
bytes.
- Old check: the map has one key (A), the model has two, so the check fails as it should.
- New check: `seen == 2 == model file count`, and each visited file matches A, so the check
  passes. B is lost, which is a missing host file for a live inode, and nobody notices.

The report says the function is "slightly stricter than before (an id found twice under
different shards now fails)". That is true only when the duplicate's bytes differ. When the
duplicate's bytes are equal, the check is weaker. Under the brief's rule ("compares fewer
files"), this is Critical. The scenario needs a data-plane bug plus a coincidence, so it is
unlikely, but the M-5 check exists to catch exactly this kind of bug.

Fix (no memory cost to speak of: 8 bytes per live file): keep a `BTreeSet<InodeId>` of the ids
seen and `return false` when `insert` reports a duplicate. Then `seen == count` really is set
equality, and the function becomes what the report describes: equal to the old check, and also
strict about duplicate ids whose bytes differ.

### M-1 (Minor): the RSS sample is not a high-water mark, though the comment says it is

`real.rs:1245-1252`

`rss_mib()` reads `VmRSS`, which is current residency, not `VmHWM`. The new comment says "this
is the parent's high-water mark". Big buffers above glibc's mmap threshold are returned to the
OS when freed. So the moments when two copies are alive (during `model_after`: previous model
plus the clone; during `state_matches`: candidate plus `state`) can sit above the sampled value.

The sample point has also moved. It used to include `model`, `candidate` and `want`. Now it
includes only `candidate` and the plan. So "peak 519 MiB" and the old "peak 956 MiB" are
samples at different points of the iteration, not true peaks. The bound assertion is a harness
self-limit, not part of A4, so this does not reduce A4's checking power. It does make the
memory evidence weaker.

Scenario: on the runner, the real peak during `state_matches` is about 700 MiB while the
reported peak says 520. The 2x-headroom argument in the report and in the code comment rests on
the lower number.

Suggestion: print `VmHWM` in the progress and final lines, keep the assertion on `VmRSS` (or
move it to `VmHWM` with the same 1 024 MiB bound), and correct the comment.

### M-2 (Minor): `StoredOp::new` duplicates `enc_bytes`'s classification and adds a large allocation per write

`real.rs:728-760` vs `real.rs:298-306`

The Zeros/Pattern test is copied from `enc_bytes`. Correctness holds anyway, because the
rebuilt bytes are compared for equality before the op is stored compactly. But every large
planned write now builds `pattern(len, data[0])` twice in the writer thread (once in
`enc_bytes`, once here). That is two transient buffers of up to `MAX_IO` each. These are
allocations in exactly the thread arena the report names as a source of retained memory.

Scenario: when a run plans a burst of MAX_IO-sized writes (`roll < 2`), the writer arena grows by
about 2 x MAX_IO per write, on top of the payload itself.

Suggestion: one shared classifier, for example `fn bytes_kind(b: &[u8]) -> Kind`, that compares
without allocating (`b.iter().enumerate().all(|(i, &x)| x == ((i * 31 + s) % 251) as u8)`), used
by both `enc_bytes` and `StoredOp::new`. That also guarantees the stored form mirrors the form
the child receives.

### M-3 (Minor): the fallback `panic!` after `assert_eq!` hides a harness bug

`real.rs:1196-1207`

If `state_matches` returns false while `model_state(&candidate) == state` (a bug in
`state_matches` itself), the run fails with "recovered state differs from the model". That
blames the VFS, but the fault is in the harness predicate. Failing is the safe direction, but
the message misleads triage.

Suggestion: change the message to say that `state_matches` and `model_state` disagree (a harness
bug).

### N-1 (Nit): doc comment lines over 100 columns

`real.rs:1335-1336` (146 and 113 columns). The rest of the file wraps at 100. rustfmt does not
wrap comments, so the gate did not catch it.

### N-2 (Nit): the new memory comment's "never more than two copies" does not mention the epoch switch

`real.rs:1010-1020`

The report says the peaks step up at each dataset change because "the parent holds the old and
new dataset states around the switch". The code comment does not say this, and the code does
not show where those states would be held. Either explain the step in the comment, or say it is
allocator retention.

### N-3 (Nit): `host_files_match` rebuilds `all_attrs()` only to count files

`real.rs:1353-1357`

A count over the model's nodes would do. This matters little, because the vector is only
attributes.

## Verified as unchanged (no finding)

- **Generator and determinism.** `plan_op`, `encode_op` and the seed handling are untouched.
  `StoredOp::new` uses no RNG. The struct fields are evaluated in source order, so `acks` and
  `hash` borrow `op` before it is moved. `line` is encoded before the move. The child gets
  byte-identical input. The `ManualClock::set_wall` calls happen in the same order:
  `Model::new(&*clock)` for the placeholder only reads `now()`. Moving `vfs_state` after
  `model_after` (which sets the wall clock) is harmless, because `getattr`, `readdir` and `read`
  (`vfs/ops.rs:430, 534, 930`) never read the clock. Nightly seeds stay meaningful.
- **Rebuilt ops are identical.** `pattern(len, s)[0] == s` for `s < 251`. `Pattern` is stored
  only when `*data == pattern(len, data[0])`, and `Zeros` only when every byte is 0. So `op()`
  returns an `Op` equal to the original by construction. All three uses go through `.op()`:
  replay at `:1304`, the operation that was running at `:1193`, and the failure message at
  `:1158`, whose argument is still evaluated only on failure. Larger writes from `opgen` are
  zero-filled when `len > 64` (`model/opgen.rs:498-502`), and planned large writes are patterns
  (`real.rs:384`). So `Plain` holds only payloads of 64 bytes or less.
- **`state_matches` == `model_state(m) == state`.** `attrs` is compared as a whole `Vec`. Model
  ids come from a `BTreeMap`, so they are unique, and `state.files` and `state.dirs` are maps.
  Each model file or directory must have a matching key with equal value in `state`, and the
  counts must be equal. That makes the mapping one-to-one, which is exact set and value
  equality. `State` has only these three fields (`tests/mod.rs:205-209`).
- **Orphan counts.** They are now taken from `state.attrs.len()` and the sum of `state.dirs`
  instead of from `want`. Equal, because the state was just proven equal to the model.
- **Candidate selection, invariants, I-2, `end >= acked`, the outcome hash per reported op, and
  the power-cut accounting** are unchanged. `model = candidate` is unchanged. The candidate is
  still a clone of the previous model plus the replayed ops (`model_after` clones `start` as
  before).
- **Mismatch reports.** The state mismatch still prints the full `assert_eq!` diff with the same
  message. The host-file and hash messages are unchanged.
- **No `unsafe`.** `unwrap` appears only in test code (`tests/mod.rs` allow attribute).

## Memory

The bound stays at 1 024 MiB. What grows with the number of iterations:
- `plan` is per iteration, capped at `OPS_PER_CHILD` (20 000) small entries, about 2 MB.
- `done` is per iteration.
- The model is capped by `LIVE_CAP` and re-cloned every iteration, so stale `Vec` capacity is
  reset at least once per iteration.
- The counters and `Timing` have fixed size.

I find no term that grows with the iteration count. The report's per-100 lines agree: VmRSS
stays flat between 321 and 402 MiB from kill 100 to kill 1000. What is left is allocator
retention, which the report acknowledges, and the sampling caveat in M-1.

## Re-review round 1 (9b546b2..d7667a3)

Checking power: unchanged (compared with b46170f)
Quality: Approved

Scope: the changed lines of `crates/nerofs-vfs/src/vfs/tests/real.rs` only. I did not re-run
anything; I relied on the gate in the report (167 nerofs-vfs tests passing, 1 000 kills at
VmHWM 534 MiB).

### Per finding

- **C-1: fixed.** `host_files_match` (`real.rs:1385-1413` at d7667a3) now keeps a
  `BTreeSet<InodeId>` of the ids it has seen. A second copy of an id returns false at once, and
  at the end the set of ids seen must equal the set of the model's regular-file ids. With the
  per-file check `file_bytes(id) == Some(bytes)`, this is exactly the old map equality, plus a
  failure for duplicate ids whose bytes differ (which the old map silently collapsed). So the
  check is no longer weaker than before.

  The test `host_files_must_be_exactly_the_models_files` covers five cases: both files present,
  a file missing, my exact case (A twice in two shards with the same bytes, B missing), a wrong
  byte, and an extra id. The duplicate case is a real regression test: at 9b546b2, with `seen`
  as a counter, `2 == 2` and both copies match A, so it would have passed there and fails now.

- **M-1: fixed.** `hwm_mib()` (`VmHWM`) is printed in every progress line and in the final
  line. The bound is still asserted on the `VmRSS` sample, as before. That was one of the two
  options I gave. The comment no longer calls the sample a high-water mark. The reported VmHWM
  of 534 MiB, and up to 564 in the earlier run, is the real peak and stays about 1.8 times
  under 1 024.

- **M-2: fixed.** `bytes_kind` (`real.rs:~152-170`) does not allocate, and `enc_bytes`,
  `StoredOp::new` and `pattern` (through `pattern_byte`) all use it. Its predicate matches the
  old `enc_bytes` exactly:
  - 64 bytes or fewer gives Plain;
  - otherwise all zeros gives Zeros, checked first as before;
  - otherwise `b[0] < 251` and every byte equal to the pattern gives Pattern;
  - anything else gives Plain.

  So the wire text to the child is byte-identical, and seeds and child behaviour are unchanged.
  `pattern_byte` uses the same formula as before. The test `stored_ops_rebuild_the_same_op`
  checks rebuild equality, the encode/decode round trip, and the edges: 64 vs 65 zero bytes, a
  pattern, and non-pattern data of more than 64 bytes.

- **M-3: fixed.** The panic now says it is a harness bug and names both comparisons.

- **N-1 and N-3:** fixed.
- **N-2:** not addressed. It was optional and stays open as a nit.

### Regressions

None found. The new `harness_tests` module sits under the `#[cfg(target_os = "linux")] mod real`
gate, so it runs on Linux only, like the rest of the file. It uses `tempfile`, which is already
a dev-dependency. The `sigkill` filter of the lab command does not select these tests; plain
`cargo test` runs them. The new code has no `unsafe` and no `expect`; `unwrap_or_else(panic!)`
is test code.

### New nits (changed lines; no action required)

- `real.rs:1415`: `#[cfg(test)]` on `harness_tests` is redundant, because the whole `tests`
  tree is already test-only.
- In `host_files_must_be_exactly_the_models_files`, the `keep` directory is created and then
  removed by the first `remove_dir_all(d)`. It has no effect and can go.
- The comment at the bound check says VmHWM "is printed with it". In fact VmHWM is printed only
  on the progress lines (every 100 kills) and on the final line, not in the bound assertion's
  message. Either reword the comment, or add `hwm_mib()` to the assertion message so that a
  bound failure on the runner also reports the true peak.
