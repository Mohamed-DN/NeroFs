# WP-3A.2 step A: independent reviews

Reviewers: agents of this project that did not write the design or the code. Not an external audit.

## Design (2026-12-23)

2 critical and 7 important points, 7 minor ones. All were settled in the text of `WP-3A.2.md` and ADR-0020 before the code was
finished; the open points of the later steps are in section 6 of the work package.

## Code (2026-12-23)

No exploitable hole and no critical defect. 4 important and 13 minor findings:

| Finding | Outcome |
|---|---|
| I1 CI never ran the server's own check of the caller (the test needs root) | Fixed: the package test opens the directory and the socket, then expects 403 and the log line |
| I2 Only one job was remembered, so a command could report failure for work that succeeded | Fixed: 16 per dataset; test |
| I3 Two `status` requests at once made a healthy disk look dead | Fixed: callers share one answer; test |
| I4 An unknown job type from a newer server would break `nerofs status` | Fixed: unknown values are understood as unknown; test |
| M1 The second audit line had no uid and values | Fixed; test |
| M2 `quota-repair` and `quota-check` ignored a request body | Fixed: only an empty body or `{}`; test |
| M3 New work could start after the stop gave up waiting | Fixed; test |
| M4 A full channel looked like a broken server | Fixed: 16 more connections get "too busy", and a waiting command asks again; test of the first part |
| M5 The JSON output dropped fields that the command does not know | Fixed |
| M6 The result of a job could not be seen after Ctrl-C | Fixed: `status` shows the last work |
| M7 "Not available yet" was lost with an option | Fixed; test |
| M8 Output that could not be written still ended with 0 | Fixed |
| M9, M10 Going back, the question of `apt` on upgrade, and a message after an upgrade | Documented; message fixed. An upgrade from a package without `[admin]` has no automatic test |
| M11 Missing tests | Added: half a request, an NFS listener that keeps answering meanwhile. Open: the 60 s limit for a caller that never reads, and a real process stopped during a count of more than 30 s |
| M12 Exit status text, useless `--yes` | Fixed; test |
| M13 Large numbers ran together in the table | Fixed |

## Recheck of the fixes (2026-12-23, at `05982bd`)

All findings fixed or listed as open, with small remainders; no critical or important defect. 6 new minor findings, all settled:

| Finding | Outcome |
|---|---|
| N1 A command that lost sight of its running work said "nothing was done" | Fixed; test |
| N2 `status` blamed the disk while the server stops | Text corrected |
| N3 The test with hostile callers could pass without a real answer | Fixed |
| N4 The package test read the log without waiting for it | Fixed: `journalctl --sync` |
| N5 JSON errors keep four fields only | Documented |
| N6 An unknown action shared the branch that turns quotas off | Fixed |

## Lab run (2026-12-23, reported by the lab, `ef2b7dc` joined with PR 40 and 41)

- Package test 25 of 25; `tests/admin.rs` as root 15 passed, none skipped.
- Dataset of 200,000 files with a writer on a kernel NFS mount: `quota on` took 0.780 s, the writer waited at most 0.502 s, no errors, `status`
  answered 12 times meanwhile (longest 0.017 s), `quota check` found no difference, all files read back whole.
- `systemctl stop` 0.260 s after `quota repair` started: exit 0 in 0.129 s; correct counters after the start. Whether the count was still running
  is not known. The command said "no NeroFS server answers"; it now says that the server stopped and what to do. Test.
- 17 tests failed because the lab user has umask 002, which made their directories writable by the group, and the server refuses those. The tests now set the mode;
  `nerofs-server` passes with umask 002 and 022.
