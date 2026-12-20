# WP-MB3 G2 review (spec compliance and quality; integrity and security focus)

- Branch `mb-3-vfs`, worktree `wt-mb3`, range `042d881..9b4008d` (6 commits). Read-only review.
- Inputs: `plan/phase-2/MINI-BETA.md` (MB-3 row, §3 MB-3, T-L1, T-L3), `plan/mini-beta/WP-MB3.md`
  (R-MB3-1..23), the implementer report `mb3-report.md`, the package `mb3-package.txt`, and the checkout.
- Test suites were not re-run. Gate numbers come from the report and are marked as such.

## Verdicts

- **Spec compliance: ❌.** Two parts of the MB-3 evidence are missing: the T-L3 crash evidence
  (the per-kind floor is in no committed gate; 300 SIGKILLs and no power cuts instead of 1 000 of
  each) and two AC5 variants that are never counted. The functional scope is delivered.
- **Quality: Changes needed.** No data-loss or write-ahead defect found. One privilege-escalation
  divergence from Linux (a root chown keeps the set-id bits), one interface gap that the
  interfaces-first rule freezes (NFS owner override), and a lane-rule violation (`plan/DECISIONS.md`
  edited by the implementer).

Counts: Critical 0 · Important 5 · Minor 9 · Nit 6.

## Spec compliance per acceptance criterion

### MINI-BETA §3 MB-3 acceptance criteria

| # | Criterion | Verdict | Evidence |
|---|---|---|---|
| A | T-L3 property and crash counts with the new operations | ❌ | Property 10 000 × 60 and × 400 passed (report). Crash: 150 000 points with symlink 7 145 and link 1 720 in flight, run by hand. The scripted 50 000-point run failed the floor (link 588). The floor is not set in any committed gate (I-2). T-L3 also requires 1 000 SIGKILLs and 1 000 dm-flakey power cuts. The brief lowered this to 300 kills and no cuts, and the report does not record that as a deviation (I-3). |
| B | Unit tests for the access table (owner, group, other, uid 0 after squash) and for every PC-18/PC-19 refusal | ✅ | `perm.rs:162-244` (owner-only bits, group via a supplementary gid, root execute rule, sticky). `mb3.rs:314` `access_table`, `:372` `access_agrees_with_operations`, `:219` `link_to_directory_is_refused` (PC-18 `IsADirectory` = `NFS3ERR_ISDIR`), `:54` `symlink_roundtrip_and_limits`, `:117` `lookup_does_not_follow` (PC-19). |
| C | Golden bytes for the extended records | ✅ | `record.rs:1528` `golden()`, `:1763` `golden_bytes_and_round_trip_for_every_kind`, `:2667` mutated-golden loop; schema golden tests (`schema.rs` tests, `epoch_key() == [0x45]` and others). |
| D | Fuzz `vfs_record_decode` and the schema decoders updated (T-L1) | ✅ code / ⚠️ run | `fuzz/fuzz_targets/vfs_record_decode.rs` adds the `InodeRecord`, `CookieEntry`, `Dirent` and `FormatRecord` modes with round-trip asserts. CI smoke runs it for 60 s (`ci.yml:128`). The report gives no output line for the 600 s lab run ("see final line in the handback message"). |
| E | `PROTOCOL_COMPATIBILITY.md` §7.2 updated | ✅ | Hard links, symlinks, permissions, cookies, format and known gaps are documented. |

### MINI-BETA §3 MB-3 scope

| Item | Verdict | Note |
|---|---|---|
| Symlinks: target ≤ 4 096 bytes, no NUL, stored verbatim, never followed | ✅ | `ops.rs:112-132`, `schema.rs:800-815`. The VFS follows no symlink anywhere; host files are named by inode id, so A9 confinement is not affected. |
| Hard links, link count, inode gone at the last unlink, directories refused | ✅ | `ops.rs:799-861`, `:1100-1172`, `record.rs:1158-1172`, `recovery.rs` scan (R-MB3-23). |
| `XDEV` across datasets (PC-6) | ⚠️ moved to the adapter | M-8 |
| Ownership (POSIX chown rules) | ✅ with I-1 | `ops.rs:186-223` matches Linux `chown_ok`/`chgrp_ok`. Set-id handling diverges (I-1). |
| Access checks in the VFS, `access(ino, mask)` | ✅ with I-5 | `perm.rs`; owner override missing from the interface (I-5). |
| `statfs` "from the dataset's host file systems" | ⚠️ weakened | Only the data plane's file system is reported (M-3). |
| `PATHCONF`/`FSINFO` limits | ✅ | `ops.rs:1436-1456`. |
| Stable 64-bit cookies (MB-Q8), journaled | ✅ | The cookie is written in every record and rechecked at decode (`record.rs:730`) and at apply (`apply.rs:50-87`). Cookies are never reused, because `change` only grows. See the cookie section below. |
| Durable exclusive-create verifier | ✅ | Stored in the inode tail, logged in CREATE; a retransmission syncs (`ops.rs:710-724`). |
| Write epoch (B-P3-02) | ✅ | `recovery.rs` `bump_boot` (`Commit::Checkpoint` before the dataset is served); `mod.rs` `Failures::set` counts new causes. |
| `FileTooLarge` (B-P3-01) | ✅ | `ops.rs:936-949`, `:1015-1020`. |
| B-P2-08 | ✅ | R-MB3-17 and `mb3.rs:725`. |
| Model link counts | ✅ | The model is independent: it imports only core types. |
| Format: new incompat bit, kinds 0x010A..0x010F, cookie index | ✅ / M-6 | The `F` stamp needs bit 1 (`schema.rs:466-475`). Kinds above 0x010B decode as `UnsupportedFormat` (`record.rs:449-454`). "Extended, not replaced" is not literally met (M-6). |
| "Laid out in the shape WP-2.1b carries into schema v2" | ⚠️ | Cannot verify; WP-2.1b is outside this package. |

### WP-MB3 §5 acceptance criteria (the brief's own)

| # | Verdict | Evidence / gap |
|---|---|---|
| 1 Golden bytes, structural refusals, replay idempotent per new kind | ✅ / M-5 | The test is weaker than its name (M-5). |
| 2 Phase 1 stamp, unknown incompat bit, payload v1, unknown kind refused | ✅ / M-7 | `mb3.rs:1037`; `schema.rs` tests; `record.rs:449-461`. |
| 3 Behaviour per §4 incl. error precedence; no unwrap/panic; access-table and PC-18/19 tests | ✅ with I-1 | A scan of the non-test parts of the changed library files found no `unwrap`, `expect` or `panic!`. |
| 4 Property 10 000 × 60 / × 400, each new op ≥ 5 % | ✅ (report) / M-9 | Test `generator_mix_gives_every_new_operation_at_least_five_percent`. |
| 5 Crash sweep with ≥ 1 000 points per SYMLINK, LINK, UNLINK-with-survivor, RENAME-over-link in flight, at `NEROFS_VFS_CRASH_POINTS=10000` | ❌ | I-2: the floor is asserted only for `symlink` and `link` (`crash.rs:900`). The two other variants are never counted. At 10 000 points the link count would be about 120. |
| 6 SIGKILL 300 | ✅ (report) | But MINI-BETA T-L3 says 1 000, plus 1 000 power cuts (I-3). |
| 7 Fuzz 10 min | ⚠️ | No output line in the report. |
| 8 Epoch changes across reopen and after a failure | ✅ | `mb3.rs:936-976`. |
| 9 Docs, THREAT_MODEL, G1 | ✅ / M-1 | TM-PE-07's mitigation text overstates what the code does (M-1). |

## Checks the controller asked for

**Integrity invariants.**
- Write-ahead holds. Every new mutation validates, then appends with `volatile`, then inserts
  into the overlay under the mutation lock. It acknowledges only after `make_durable`.
- INV-2 holds. Every mutation passes through `begin()` → `check_mutable` (also under the lock),
  and `log()` checks again. The exclusive-create retransmission path also goes through `begin()`.
- Replay is LSN-gated and the data effects are idempotent. The new kinds keep that.
  `check_preconditions` (`apply.rs:102-234`) verifies the cookie key, the D/R agreement and
  nlink ± 1.
- R-1.8-6 holds: symlink length, name, `LINK_MAX`, readdir limit and setattr size are all checked
  before logging.

**Format refusal.** Clean.
- `read_start` decodes `F` before `Journal::open` (`recovery.rs` `open`), so a Phase 1 stamp gives
  `UnsupportedFormat` ("dataset predates the MB-3 metadata format and is not upgraded"). Nothing
  is touched.
- The redb engine's open does not commit on an initialised file (Phase 1 test
  `reopening_an_initialized_file_does_not_commit`).
- A Phase 1 binary refuses an MB-3 dataset by the incompat bit and again by payload version 2.
- One corner and the missing test: M-7.

**Permission order (Linux).** Matches `may_create`/`may_delete`/`vfs_rename` in the main paths.
- create: exists → EEXIST before w+x.
- unlink: w+x, then sticky, then EISDIR.
- rename: the same-inode no-op comes before the permission checks, as in `vfs_rename`. w on a
  moved directory is required only across parents.
- Small order differences: N-1.

**Escalation checks.**
- chmod by a non-owner → `NotPermitted`. chown → `_POSIX_CHOWN_RESTRICTED`.
- Set-gid is dropped on chmod when the caller is not in the file's group.
- A write, truncate or chown by a non-root clears set-id.
- A **root** chown keeps the set-id bits (I-1).
- Sticky rule: applied on unlink, rmdir, rename source and replaced entry (`perm.rs:74-83`).
- Symlinks are never followed, so they cannot cross the dataset root.
- Hard links: `link` checks no right on the source inode (M-1). Reach is bounded by possession of
  a handle; whether MB-2 makes handles unforgeable is outside this package (⚠️).

**Hard links and replay.**
- LINK carries the post-image with nlink + 1, and apply verifies stored + 1 (`apply.rs:128-139`).
- UNLINK/RENAME carry an optional survivor image, and apply verifies stored − 1 or stored = 1
  (`apply.rs:90-95`).
- The recovery removal set counts only regular files removed without a survivor (`recovery.rs`
  scan), so a host file is never removed while a name remains.
- Rename onto another name of the same inode is a no-op with no record (`ops.rs:1238-1241`), as
  POSIX requires.
- Open-unlinked hold is out of scope (NFS clients silly-rename). A read in progress holds the
  overlay read lock, so the UNLINK cannot be logged, and so not applied, under it.

**Readdir cookies.**
- A cookie is the directory's post-image `change` + 1. `change` grows on every directory mutation
  including setattr, so a new cookie is always above every existing one and never reused. Deleting
  the cursor entry skips nothing, and an insert lands after the cursor, so nothing is listed twice.
- A same-directory rename gives a new cookie, so the entry can be listed twice in one walk. The
  brief records this and POSIX allows it.
- The verifier is fixed per directory (id, btime).
- The crash harness checks that the R and D key counts agree after every recovery
  (`crash.rs:685-696`).
- Interop risk of `BadCookie`: M-4.

**Crash-sweep gate as committed.** See I-2. Expected results:
- CI (300 points, floor 0): passes, and proves nothing about T-L3.
- Nightly (100 000 points, random daily seed, floor 0 because `NEROFS_VFS_CRASH_MIN_PER_KIND` is
  not set): passes without checking the floor. About 1 170 link points would be expected, so it
  would probably pass if the floor were set.
- The brief's AC5 command at 10 000 points: fails the floor (about 120 link).
- The lab "scripted gate" at 50 000 (not in the repository): failed.

**`PER_RECORD_OVERHEAD` 1 024 → 2 048.**
- It is still charged per record in `log()`. Back-pressure is checked in `begin()` before the
  append, as in Phase 1, so the bound is exceeded by at most one mutation.
- What it bounds is still linear in the charge, but the charge now under-counts symlink images
  (M-2).

## Findings

### Important

**I-1 · A root chown (and chown + mode in one SETATTR) keeps set-uid/set-gid: privilege escalation versus Linux and knfsd.**

`crates/nerofs-vfs/src/vfs/ops.rs:1038-1049` clears `SETID` only `if !p.is_root()`, and only when
no mode is set in the same call. `plan/mini-beta/WP-MB3.md:138` (R-MB3-11) says "Non-root
effects". `mb3.rs:711-722` asserts that a root chown keeps `0o6755`.

Linux kills `S_ISUID` (and `S_ISGID` with group-exec) on every chown of a non-directory, whatever
the caller's capabilities: `chown_common` sets `ATTR_KILL_SUID|ATTR_KILL_SGID`, and
`notify_change` applies them. knfsd's `nfsd_setattr` clears them explicitly ("Revoke
setuid/setgid on chown"), also when a mode is set in the same request.

Failure scenario:
1. User 1000 creates `/export/tools/x` as an executable with mode `04755`. That is allowed: it is
   their own file.
2. An admin runs `chown -R root:root /export/tools` through a `no_root_squash` mount, or the
   server's own uid 0 principal does it.
3. On NeroFS, `x` becomes a set-uid-root binary. Every client that mounts without `nosuid` runs
   user-written code as root. On Linux, step 2 clears the bit.

Fix:
- Any uid/gid change of a non-directory clears `S_ISUID`, and `S_ISGID` when `S_IXGRP` is set,
  regardless of the caller. If a mode is set in the same call, clear the bits from that mode
  (nfsd behaviour).
- Update R-MB3-11, the model, `setid_bits_cleared_for_non_root`, PROTOCOL_COMPATIBILITY §7.2 and
  TM-PE-01.

**I-2 · The crash-sweep per-kind floor is not part of any committed gate, cannot pass at the AC's point count, and two required variants are never counted.**

Code:
- `crates/nerofs-vfs/src/vfs/tests/crash.rs:899-906`: the floor defaults to 0 and is asserted only
  for `["symlink", "link"]`.
- `.github/workflows/nightly.yml:95`: 100 000 points and no `NEROFS_VFS_CRASH_MIN_PER_KIND`.
- The CI default is 300 points.

What is missing:
- WP-MB3 AC5 (`WP-MB3.md:163`) requires ≥ 1 000 points each for SYMLINK, LINK,
  UNLINK-with-survivor and RENAME-over-link, at `NEROFS_VFS_CRASH_POINTS=10000`.
- `op_label` (`crash.rs:550-564`) counts by operation, not by record variant, so the last two are
  never counted.
- The link rate is about 1.2 per 100 points (588 at 50 000). At 10 000 points that gives about 120,
  so AC5's own command fails.
- The scripted lab run (50 000) failed. Only a 150 000-point run by hand passed, and its seed is
  not recorded.

Failure scenario: a regression that breaks crash atomicity only for LINK merges green.
- Nightly reaches about 1 170 LINK points but asserts nothing about them.
- CI reaches about 3.
- The every-point tests cover one scripted LINK/UNLINK pair, not random states.

What must change:
1. Count in-flight crashes by record variant: SYMLINK, LINK, UNLINK with and without survivor,
   RENAME with a replaced survivor. Assert the floor for all four.
2. Make the mix reach the floor at the point count the gate uses. For example, add a mix whose
   setup creates files first, so LINK succeeds, or run a targeted share of points that arm the
   crash inside a LINK.
3. Set `NEROFS_VFS_CRASH_MIN_PER_KIND=1000` in `nightly.yml` and in the lab G4 script, with the
   point count that meets it. Record the seed range in the evidence.
4. Correct AC5's point count, through the controller.

**I-3 · The brief weakens MINI-BETA T-L3 (SIGKILL 1 000 → 300; 1 000 dm-flakey power cuts dropped), and the report does not list it as a deviation.**

- `plan/phase-2/MINI-BETA.md` T-L3 asks for "1 000 SIGKILLs; 1 000 dm-flakey power cuts".
- MB-3's acceptance cites "T-L3 property and crash counts".
- `WP-MB3.md:166` (AC6) sets `NEROFS_VFS_KILL_ITERS=300` and has no power-cut criterion. The report
  ran 300 kills and no cuts.

Failure scenario:
- The new records (LINK with its survivor images, the R key in every namespace record) reach MB-4,
  and NFS work, without the power-cut evidence. The power-cut harness has caught ordering bugs
  that SIGKILL cannot (P-1/P-10 history).
- A torn write between the D and R keys in redb, or between the journal and engine file systems,
  is exactly what dm-flakey exercises.

Fix: run 1 000 kills and 1 000 cuts on the MB-3 head. Otherwise the controller records a ruling
that defers them to MB-4, whose acceptance repeats "T-L3 met".

**I-4 · Process: the implementer edited `plan/DECISIONS.md` (R-MB3-24) and self-accepted their own rulings. The interfaces-first review has no record.**

`plan/DECISIONS.md:100`. The lane rule is that only the controller writes DECISIONS. Problems with
the row's content:
- It says "R-MB3-1…23 accepted as committed". The implementer wrote those rulings at `a26582a`,
  and MINI-BETA §2 and R-MB3-22 require the interfaces (signatures and error kinds) to be reviewed
  before code depends on them. `26cf302`/`bb4aea3` follow directly, and no review record exists.
- It names "a fourth crash mix (`links_heavy`)", but there are five mixes. `links_root` (841be51),
  the one that actually lifted LINK coverage, is not mentioned.
- Its "cost if wrong" ("a floor that depends on the seed range is re-run with a larger point
  count") turns an unscripted manual re-run into the gate (see I-2).

Failure scenario: MB-2 codes against an interface no one reviewed, and an approval that does not
exist appears in the decision log.

Fix:
- Revert the row.
- The controller records the MB-3 rulings after this review, with I-1, I-2, I-3 and I-5 resolved,
  and treats this G2 as the interface review that R-MB3-22 requires.

**I-5 · The VFS interface has no way to express the NFS owner override, and R-MB3-19 calls it an "adapter question" although access checks may live only in the VFS.**

`WP-MB3.md:146` (R-MB3-19), `ops.rs:929` (`write` needs w), `ops.rs:191` (size needs w). MINI-BETA
proposed ruling (2) and Q2-20: "access checks live in the VFS, never in the adapter".

knfsd passes `NFSD_MAY_OWNER_OVERRIDE` on WRITE, on SETATTR size and on COMMIT. The reason: a client
that did `open(O_CREAT|O_WRONLY, 0444)` succeeds locally and then sends WRITEs for a file whose
mode forbids the owner from writing.

With this interface, the adapter has only two choices:
- return `EACCES`;
- pass a forged principal (for example root), which bypasses the VFS checks Q2-20 puts in the VFS.

Failure scenario (UNVERIFIED until MB-4):
- `cp`, `tar x` or `rsync` of files with mode 0444 over the mount fail with `Permission denied`
  on the first write. These are the MB-4 goal workloads (`cp -a`, `tar x`).
- Because the interfaces are frozen first (R-MB3-22), fixing it then means changing a reviewed
  signature after MB-2 depends on it.

Fix: decide now. For example, add an explicit owner-override intent flag on `write`/`setattr`
(size) and on `access`, which the model and `access` honour, and document its security effect in
TM-PE-07. Otherwise the controller rules that the lane accepts the failure.

### Minor

**M-1 · `link` checks no right on the source inode, and TM-PE-07 claims a mitigation that does not address the threat it names.**

`ops.rs:799-861`; `docs/THREAT_MODEL.md` TM-PE-07. Linux `protected_hardlinks` (owner, `CAP_FOWNER`,
or read+write on the source) is not applied, which matches knfsd's `nfsd_link` → `vfs_link`.

Scenario: any principal with a handle to a victim's file, for example one cached before the victim
did `chmod 700` on the parent, can pin it with a name in their own directory. The victim's unlink
then leaves the inode alive. A root-owned set-uid binary can be pinned the same way across an
upgrade.

TM-PE-07 says "a hard link gives access to a file through a directory the caller controls" and
lists "`link` needs w+x on the target directory" as the mitigation. That check does not mitigate
it.

Fix: add the `protected_hardlinks` check, or state the residual risk and its dependence on MB-2
handle unforgeability (⚠️) in TM-PE-07.

**M-2 · `PER_RECORD_OVERHEAD` (2 048) does not cover the second copy of each inode image that the overlay key map holds.**

`overlay.rs:153` and the test `unit.rs:1306-1310` (structs + 3 × 128).
- `Overlay::insert` stores every `PutInode` value (the encoded image, now up to 99 + 4 096 + 8
  bytes) in `keys`, besides the `Arc<Record>` that holds the target.
- A RENAME of a symlink over a linked symlink carries two such images: about 8.4 KB uncharged on a
  payload of about 9 KB.

Scenario: a stream of symlink renames holds about 1.9 × `max_pending_bytes` in memory. That is
still bounded, but the comment's claim "errs on the high side" is false.

Fix: charge `payload + Σ encoded effect values`, or `2 × payload + overhead`.

**M-3 · `statfs` reports only the data plane's file system.**

`ops.rs:1430`, R-MB3-16 (`WP-MB3.md:143`). MINI-BETA says "from the dataset's host file systems".
The journal and metadata may be on other file systems: the power-cut harness requires three
distinct ones.

Scenario: the journal file system fills while `FSSTAT` still shows free space. Clients keep
writing, and the journal append fails the dataset (sticky read-only) instead of the clients seeing
`NOSPC` early.

Fix: report the minimum over the three file systems, or record a controller ruling.

**M-4 · `BadCookie` on a verifier mismatch adds interop risk and no safety.**

`ops.rs:1395-1401`. Cookies here never become invalid. knfsd ignores the verifier. The Linux client
resets `cookieverf` to 0 on cache invalidation while a `getdents` position can survive it.

Scenario (UNVERIFIED): a long `rm -rf` or `ls` across an attribute-cache invalidation sends a
non-zero cookie with verifier 0, gets `NFS3ERR_BAD_COOKIE`, and fails or restarts.

Fix: accept verifier 0 with any cookie; refuse only a non-zero verifier that differs. Let MB-4
confirm.

**M-5 · `replay_is_idempotent_for_every_new_kind` tests less than its name says.**

`mb3.rs:1230-1268`. Round 0 recovery replays and then checkpoints (`recovery.rs` writes `K = last`),
so rounds 1 and 2 replay nothing. Engine effects are never applied twice. Replay is LSN-gated by
design, which is safe, but AC1's "replay twice over the same engine/data state" is not shown.

Fix: rename the test and describe it accurately, or add a test that applies `apply_engine` and
`apply_data` of each new record twice to the same state and compares. Also remove the leftover
`let _ = FailureCause::Journal;`.

**M-6 · The format deviates from MINI-BETA's "Schema v1 and VFS record payload v1 are extended, not replaced".**

The brief replaces the CREATE, MKDIR, UNLINK, RMDIR and RENAME layouts under payload v2 and
refuses v1 (R-MB3-1, R-MB3-5). Given MB-Q3 (no upgrade path) the effect is nil, but the deviation
needs a controller ruling, not an implementer one.

**M-7 · The Phase 1 refusal test does not assert "no mutation", and one corner reaches `Journal::open` first.**

- `mb3.rs:1037-1054` checks the error kind only. The code order is right: `read_start` runs before
  `Journal::open`.
- With an empty engine and a Phase 1 journal (a crash between the INIT append and its apply), the
  v1 payload is refused only in `scan`, after `Journal::open` may already have cut a torn tail of
  that Phase 1 journal.

Fix: assert that the journal and engine bytes are unchanged after the refused open. Optionally
check the payload version of the first record before any repair.

**M-8 · `XDEV` (PC-6, in MINI-BETA's MB-3 scope) is moved to the adapter, but the VFS takes a bare `InodeId`.**

`WP-MB3.md` §1 "out of scope". Scenario: an adapter that checks each handle but does not compare the
dataset of LINK's source handle with the dataset of the target directory links whichever inode has
the same id in this dataset.

Fix: make it an explicit MB-2 acceptance criterion (compare both handles' datasets on LINK and
RENAME → `XDEV`), with a test.

**M-9 · The ≥ 5 % mix counts generated operations, not successful ones.**

Test `generator_mix_gives_every_new_operation_at_least_five_percent`. The crash in-flight counts
(link about 1 % of points even in the links mixes) suggest that most generated LINKs fail
validation: the name exists, the source is a directory, or the principal lacks rights. The
property test may then rarely exercise a successful LINK with survivors.

Fix: report, or assert, a floor of successful LINK, SYMLINK, UNLINK-with-survivor and
RENAME-over-link outcomes in the property run.

### Nit

- **N-1.** Order differences from Linux:
  - rename checks w on a moved directory before the ENOTDIR/EISDIR type errors (Linux
    `may_delete` type checks come first);
  - setattr returns `FileTooLarge` before checking write permission (nfsd checks permission
    first);
  - a rename of `.` or `..` is `InvalidArgument` (Linux returns `EBUSY`);
  - a mode above `0o7777` is `InvalidArgument` (Linux masks it).

  pjdfstest in MB-4 will show which of these matter.
- **N-2.** mkdir does not apply `LINK_MAX` to the parent's nlink, while `pathconf.link_max` reports
  65 000.
- **N-3.** A fifth `MIXES` entry changes the mix each earlier seed maps to (`seed % 5`), so earlier
  failing seeds no longer reproduce.
- **N-4.** The WP §6 test list puts the unit tests in `unit.rs`; they are in `mb3.rs`.
- **N-5.** A read-only open (unknown `ro_compat`) reports the previous boot's epoch unchanged. No
  binary of this lane sets `ro_compat`, so it cannot happen today; worth a comment.
- **N-6.** The report's fuzz line is a placeholder ("see final line in the handback message").

## ⚠️ Cannot verify

- All gate output: fmt, clippy, tests (201 lib tests), proptest 10 000 × 60 / × 400, the crash
  sweep at 150 000 points (seed not stated), 300 SIGKILLs (444 351 operations), the fuzz 600 s
  run. This review relies on the report.
- That the 150 000-point run and the failed 50 000-point run used the final tree (9b4008d).
- Where the lab "scripted gate" lives and what it runs: it is not in the repository.
- That the MB-3 keys and records are in the shape WP-2.1b carries into schema v2.
- That MB-2 handles are unforgeable (MAC) and that LINK/RENAME compare datasets (bounds M-1, M-8).
- How the Linux client handles `NFS3ERR_BAD_COOKIE` (M-4) and the owner-override workloads (I-5);
  MB-4 measures both.
- Actual overlay memory per record (M-2 is derived from the structures, not measured).

## Re-review round 1

Range `9b4008d..b259777` (ab76d0d code and tests, 1111ec3 rulings R-MB3-25..29 and docs, b259777 alias and
comment). Inputs: `mb3-fix1-package.txt`, `mb3-fix1-report.md`, controller rulings R-MB3-25..30. Test suites
were not re-run; gate numbers are the report's.

- **Spec compliance: ✅.** The two gaps from round 0 are closed:
  - The crash floor now counts 15 record variants, and `nightly.yml` enforces 1 000 per variant at
    100 000 points.
  - T-L3 was run in full: 1 000 SIGKILLs and 1 000 dm-flakey cuts (report numbers, ⚠️).
  - M-6 is withdrawn under R-MB3-30.
- **Quality: Approved.** All five Important items are resolved. Two new Minor items, both handed
  to MB-2 or the controller, and five Nits; none blocks the merge.

### Important items

| Item | Status | Evidence |
|---|---|---|
| I-1 set-id on chown | ✅ | `ops.rs` `setattr_with`: with `owner_changed`, a non-directory drops `SETUID`, and `SETGID` when group execute is set. This applies to every caller and runs after an explicit mode in the same call. Model: the same rule in `model.rs` `setattr`. Test `chown_to_root_drops_setid_for_every_caller` covers: `chown -R root` of a 04755 file; 02755 versus 02705; mode and owner in one call; a directory keeps its set-gid; an equal uid still clears (the wider reading accepted under Concern 1). TM-PE-01 and PROTOCOL_COMPATIBILITY §7.2 match. |
| I-2 crash floor | ✅ | `variant_of` (`tests/mod.rs`) names the variant the call will log, judged on the model before the call; calls that log nothing return `None`. `step` keeps the variant only if the crash fired during that call **and** the model accepts the call. `sweep_point` counts one variant per point. Only journal writes, syncs, segment create/remove, directory syncs, engine commits and data-plane calls tick the countdown, not reads. In manual applier mode a call does no applier I/O, so the crash fires in the call's own append or sync: the record is in flight. Caveat in R1-N3. `VARIANTS` lists all 15 and the floor applies to each. `nightly.yml` sets `NEROFS_VFS_CRASH_MIN_PER_KIND=1000`. Lowest lab count at 100 000 points is setattr 1 254, about 7σ above the floor, so a random daily seed should not flake. |
| I-3 T-L3 in full | ✅ (report) | 1 000 SIGKILLs (1 303 525 operations checked) and 1 000 cuts. 30 cuts lost 123 reported operations, all of them volatile writes, which the harness allows; Phase 1 had the same shape. Fuzz ran 600 s with 35.6 M runs. Proptest passed 10 000 × 60 and × 400 with counts of successful operations per variant. |
| I-4 DECISIONS | ✅ | The R-MB3-24 row is gone (`plan/DECISIONS.md` diff, −1 line). WP-MB3 §8 states that this G2 serves as the R-MB3-22 interface review. |
| I-5 owner override | ✅ (see R1-M1) | `AccessFlags::OWNER_OVERRIDE` is in core. `perm::may_write` is `(flag && p.uid == inode.uid) || may(W)`. It is used in exactly three places: the w check of `write_with`, the size check in `check_setattr_rights`, and the regular-file MODIFY/EXTEND branch of `access_mask`. The plain `write`, `setattr` and `access` pass `NONE`. |

### Can the override be reached from a path that should not set it?

Inside the VFS, no:
- No other check reads the flag: read, execute, search, directory w+x, sticky, chmod, chown and
  explicit times. `SetTime::Now` already passes for an owner.
- File-type errors come first: `IsADirectory` for a directory, `InvalidArgument` for a symlink.
- A non-owner gains nothing. Root already passes `may`.
- Every caller in the repository passes `NONE`, except the unit test.

The remaining exposure is at the API edge (R1-M1).

### Minor and Nit dispositions from round 0

| Item | Verdict |
|---|---|
| M-1 not changed | Reasonable. It matches knfsd (`nfsd_link` → `vfs_link`; `protected_hardlinks` lives in `linkat(2)`). TM-PE-07 now states the residual risk and that it depends on MB-2 handles being unforgeable and on the `XDEV` comparison. |
| M-2 | ✅ `charged(record, len)` adds every encoded `PutInode` value, at log time and at the read-only open. The test adds a symlink with a 4 096-byte target. |
| M-3 not changed | Reasonable for this WP. The failure mode is fail-stop, not loss, and it is documented in §7.2. The controller should carry it into MB-2 or the deployment layout (WP-MB3 §8 says so). |
| M-4 | ✅ VFS and model: a verifier is never 0 (`h.max(1)`); verifier 0 is accepted with any cookie; a non-zero mismatch is `BadCookie`. |
| M-5 | ✅ The old test is renamed `recovery_is_stable_across_repeated_reopens` with an accurate comment. New test `applying_every_record_twice_changes_nothing` applies the whole record stream twice, blind (`apply_engine` and `apply_data` in Recovery mode), over a fresh MemEngine and SimData, and compares engine rows and durable host bytes. |
| M-6 | Withdrawn (R-MB3-30). |
| M-7 | ✅ Engine rows and journal files are compared byte for byte after the refused open. The corner of a Phase 1 journal beside an empty engine is stated as unchanged. |
| M-8 moved to MB-2 | The disposition is reasonable, but it is recorded only in WP-MB3 §8 and TM-PE-07. No MB-2 brief or MINI-BETA criterion carries it yet (R1-M2). |
| M-9 | ✅ Free names for LINK, unlinks and renames aimed at multi-link files. Floors on successful outcomes in a model test (400 × 60) and in the property run (`cases ≥ 1000`: symlink, link, create_excl 20 %, unlink_survivor 5 %, rename_over_link 2 % per sequence). Report counts at 60 ops: unlink_survivor 1 066, rename_over_link 335 over 10 000 sequences, above the floors. |
| N-1 not changed | Reasonable; pjdfstest in MB-4 decides. |
| N-2 | ✅ for mkdir (`TooManyLinks` after w+x, as in Linux `vfs_mkdir`), with test `link_max_bounds_links_and_subdirectories`. Rename is not covered (R1-N2). |
| N-3 accepted | Reasonable. The seed still reproduces a failure on the current tree, and the old seeds are gone anyway now that there are 12 mixes. |
| N-4, N-5, N-6 | ✅ |

### Regression check of the new code

- **Generator (`opgen.rs`).**
  - Readlink moves from 35..=39 to 35..=40 and write from 40..=47 to 41..=47. The write share drops
    from 8 % to 7 %; write is not a new operation, and the ≥ 5 % test covers the new ones.
  - `free_name_in` draws `n0..n29`, all valid names. `multi_link_entries` and the rename and unlink
    steering only pick live entries.
  - The rename steering excludes the victim inode as the mover, so a same-inode no-op is not
    produced on purpose.
  - The extra draws change the call stream for every seed. That is expected; the property and
    model-limit tests passed on b259777 (report).
- **The 12 mixes.**
  - The five old mixes are unchanged (`want: None`).
  - The seven new ones draw 67 % (90 % for rename_over_link) of their steps from `targeted`.
    `targeted` issues root calls that either produce the variant or build its precondition: an
    empty directory, a second link, a second file.
  - All draws are seeded (`below(rng, …)`), so a point reproduces from its seed.
  - `rename_over_dir` excludes destinations inside the mover (`under`); `rename_plain` excludes
    directories under the moved entry.
  - Indexing such as `dirs[pick(..)]` is test code and `dirs` always holds the root.
  - The targeted calls are root-only, so permission paths come only from the five random mixes,
    which keep the principal pool. That is acceptable: the property test carries the permission
    coverage.
- **`charged` change.** `back_pressure_bounds_the_overlay` is restated with the new charge. The bound
  is still exceeded by at most one mutation.
- **`readdir`, `mkdir` and `setattr` changes.** The model mirrors each one, so the property test
  checks them against the VFS.

### New findings

**R1-M1 (Minor) · `access_with(OWNER_OVERRIDE)` should not be used for NFS ACCESS, but the API and its docs invite it.**

`ops.rs` `access_with`, `perm.rs` `access_mask`. The test
`owner_override_lets_the_owner_write_a_read_only_file` asserts that `access_with` with the flag
grants MODIFY and EXTEND. PROTOCOL_COMPATIBILITY §7.2 says the flag on "`write_with`, `setattr_with`
(size) and `access_with` lets the owner … write".

knfsd's ACCESS table has no owner override. Its `nfsd_permission` comment says the server must
trust the client to check permissions using ACCESS. The override serves only files the client has
already opened.

Scenario: MB-2 answers ACCESS3 through `access_with(…, OWNER_OVERRIDE)` so that ACCESS "agrees
with WRITE". The Linux client then lets an owner open an existing 0444 file for writing:
`echo x > ro_file` succeeds over NFS where local Linux and knfsd return `EACCES`. That silently
weakens POSIX.

Fix (either one):
- Add an MB-2 acceptance criterion: ACCESS3 uses `access` with `NONE`, with a test (owner of a 0444
  file: no MODIFY).
- Or drop the flag from `access_with` and say why in R-MB3-29.

**R1-M2 (Minor) · M-8 and M-3 are handed to MB-2, but no MB-2 brief or MINI-BETA criterion carries them yet.**

Only WP-MB3 §8 and TM-PE-07 mention them. The controller should add three items to the WP-MB2
acceptance list:
- `XDEV` when the datasets of the two handles differ on LINK and RENAME, with a test;
- the ACCESS rule of R1-M1;
- whether FSSTAT reports the journal and metadata file systems.

### Nits

- **R1-N1.** The `setattr` doc comment (`ops.rs` before `setattr`) still says "a caller other than
  uid 0 clears the set-id bits on a size or owner change". The code and R-MB3-25 now clear on any
  owner change, for every caller.
- **R1-N2.** `LINK_MAX` on the parent is enforced for `mkdir` but not when `rename` moves a
  directory into another parent. Linux `vfs_rename` returns `EMLINK` when the new directory's nlink
  is at the maximum. This cannot be reached without 65 000 subdirectories.
- **R1-N3.** In each run, the first id-allocating call (create, mkdir, symlink, create_excl) first
  appends and syncs an ALLOC. A crash on those ticks is counted under the call's variant, although
  the variant's own record is not yet being written. This inflates the create-class counts slightly
  (once per sweep point at most). It does not change the gate outcome, given the margins (smallest
  create-class count: symlink 1 754). To count strictly, take the variant only when the crash tick
  comes after the call's own append starts.
- **R1-N4.** The model has no override flag, so the property test never exercises `*_with`. Only
  the unit test covers it. That is acceptable for a narrow predicate; worth a model case later.
- **R1-N5 (UNVERIFIED).** knfsd also applies owner override on READ (`nfsd_file_acquire` passes
  `NFSD_MAY_OWNER_OVERRIDE`, for the `fchmod(fd, 0)` case). R-MB3-29 covers only write and
  truncate. MB-4 or pjdfstest will show whether this matters.

### ⚠️ Cannot verify (round 1)

- All gate output: lab log `~/gate3.log`, the 100 000-point sweep with seed 0xc0ffee, the
  1 000 kills, the 1 000 cuts and the fuzz run. This review relies on the report.
- The second sweep seed (777000000) ran before b259777. The diff of b259777 is a test-helper
  alias and a comment, so the result should carry over.

Counts round 1: Critical 0 · Important 0 (5 resolved) · Minor 2 new · Nit 5 new.
