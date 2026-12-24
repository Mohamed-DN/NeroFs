# Scrub and repair in the server

> Status: **Step 1 built, with the `scrub_health()` of step 2** (2026-12-23). What differs from the proposal is in section 11. The rest is proposed.
> This is step E of `WP-3A.2.md` and the scrub part of step 5 of `ALERTS.md`.

## 1. What an owner should experience

1. The server checks its data by itself, a little at a time. Nothing has to be set up.
2. What has a good second copy is repaired, and the page says so.
3. What cannot be repaired gives one alert. It leads to the names of the files, so that they can be fetched from a backup.
4. The server never says "all files are intact" about something it cannot check.

## 2. What can be checked today

A dataset has plain files (native mode) unless its configuration says `mode = "object"`. This decides what the first step is worth:

| Part | Native mode, the default | Object mode |
|---|---|---|
| Journal, metadata file, name index | Damage is found | The same |
| Contents of files | **No.** There is no checksum to compare with, and the pass ends as `Unverifiable` | Damage is found by BLAKE3 |
| A part of the disk that can no longer be read | Only when a client reads it (`disk-errors`) | Found by the pass |
| Repair | Journal and name index, from what is known otherwise. For the metadata file and for files: the backup | Also from the second copy on S3 |

So the alert for damaged file data is complete only with object mode. For native mode there are two ways to get closer:

- **Reading everything** (step 3 below). The disk itself reports most sectors that went bad, but only when they are read. A pass that
  reads every file finds them while the backup is still good. It does not find wrong bytes that the disk returns without an error.
- **Checksums for quiet files** (step 6, only an idea so far). NeroFS sees every write to a native file. A hash kept for a file that was not written since
  could show a silent change. It costs a second read, room in the metadata, and a rule for files changed directly on the disk. It needs its own
  plan, because the hash of a file is information about its contents (encryption, erase).

## 3. Settings

An optional table in each `[[dataset]]`. Without it the defaults apply, so existing files keep working.

```toml
[dataset.scrub]
enabled = true          # check by itself
interval_days = 30      # everything on local disks once in this time
max_mib_per_second = 32 # never read faster than this
repair = true           # repair what has a good second copy

# only with an S3 store
remote_interval_days = 7       # are the objects there, with the right size and footer?
remote_full_interval_days = 0  # read them completely; 0 = never by itself
```

- **On by default.** A check that must be found and switched on is missing exactly where nobody looks after the server.
- **30 days**, as ZFS on Solaris does by default and as the Btrfs documentation is said to recommend (section 10). The library has 14 days today. At 32 MiB/s,
  4 TB take about 33 hours, so the limit is reached at about 85 TB. Beyond it the pass is late and says so; it never speeds up.
- **Reading S3 completely is off by default**, because it can cost money. Amazon names 0.09 USD per GB sent out in an example for Ireland:
  1 TB would be about 90 USD for each pass. The server cannot know the prices of a store. It says at the start, once, that this check is off. The library's daily shallow
  check becomes weekly, because it makes at least one request for each object.
- Limits: 1 to 365 days (0 only where stated), 1 to 4,096 MiB/s. Unknown keys are errors, as everywhere.
- **No hours of the day yet.** The server knows no time zone, and the snapshot schedule counts in UTC. The pace is the protection of
  the clients until WP-2.6 has measured what a pass costs them. If that is too much on a hard disk, a window comes before anything else.

## 4. The background thread

- One thread for each dataset, `scrub`, so that a disk that hangs holds up no other dataset. It calls `scrub_due_step` with steps of at most 4 MiB and
  waits outside for the time that `retry_after` gives. The first step comes 10 minutes after the start at the earliest, spread at random over an hour, so that a
  restart is not made slower.
- After each pass, and at most once an hour, it calls `repair_findings`, if `repair` is on.
- It holds the dataset only during a step (`Weak`, as the health source does), because `OpenDataset::close` needs to be the last holder. A stop wakes
  it. A step that hangs is treated as a count that runs too long (`WP-3A.2.md`, section 3): the process ends without closing.
- An error of a step is logged once and tried again after 1 minute, then twice as long each time, up to 1 hour. `ReadOnly` ends the
  thread's work until the restart; the alert for that exists.
- It never starts while the owner's `scrub start` runs on the same target (`Unavailable`), and it waits while a quota count or a
  restore runs.

## 5. Alerts

Agreed with the owner of `ALERTS.md`, who adds the codes there and in the server (its step 5) once `scrub_health()` exists. An alert names no
file; it says which command shows them.

The source is a new `Vfs::scrub_health()`. It reads memory only, and its lock is never held during I/O, because the alert thread must not wait. It returns: the
number of confirmed findings that count for `damage-found`, whether findings were lost, whether repair stopped, the last complete pass, since when the scrub is on, when
something was last repaired, and whether the disk does not read (below).

| Code | Severity | Begins | Ends |
|---|---|---|---|
| `damage-found` | urgent | A confirmed finding (two equal reads) that repair gave up on, or that is open for 24 h, or findings that did not fit in the list | None of these is left: repaired, restored, or the file is gone |
| `repair-stopped` (new) | urgent | Repair stopped because too much was damaged at once. This points at the disk, the controller or the memory, not at single files | The owner lets it go on (section 6) |
| `check-late` (new) | warning | The last complete pass is older than two intervals. Without one, the time counts from when the scrub was switched on, so a new server is not late on its first day. Not while the scrub is off | A complete pass |
| `damage-repaired` | notice | Something was repaired, or the metadata file went back to its older commit and the journal brought back the rest | 30 days later |

- The time of the last repair and the time since when the scrub is on are stored with the scrub state of the dataset (a new version of its rows). The list of
  alerts may be deleted at any time, and the next pass removes a repaired finding.
- **One cause, one alert.** Reads of the scrub do not count in `Vfs::read_errors()`, neither the bad nor the good ones: a good one would say that the disk
  answers again. A single bad sector gives `damage-found` with a file. When many reads in a row fail, the disk or its cable is gone and not the files. The pass
  then pauses without a finding for each file, and `scrub_health()` says "the disk does not read", which opens `disk-errors`. A good read of the scrub ends that.
- A commit of the metadata that was lost and replayed (`RolledBack`) is only reported by the repair code today, which then counts it as given
  up. It would be an urgent alert about nothing. It has to end as repaired once the replay is durable.
- Unstable and inconclusive findings give no alert. `scrub status` shows them.
- In native mode none of this says anything about contents of files. `status` says so in one line, and there is no alert for it.
- Also as metrics: bytes read, findings by class, repaired, given up, repair stopped, the last complete pass of each target.

## 6. The command

```text
nerofs scrub status [DATASET]        what was checked, when, with which result; what is still running
nerofs scrub start DATASET [--s3-full]       begin a pass now, at the same pace
nerofs scrub stop DATASET            stop it; it goes on later from the same place
nerofs scrub findings DATASET        what is damaged, with the paths of the files, and what to do
nerofs repair DATASET                try again what was given up, and let repair go on after a stop
```

| Request | Does |
|---|---|
| `GET /v1/datasets/{name}/scrub` | State, schedule, last passes |
| `GET /v1/datasets/{name}/scrub/findings?after=&limit=` | Findings in pages of at most 100, with affected files |
| `POST /v1/datasets/{name}/scrub/start`, `.../stop` | Marks a pass as due, or pauses until the next interval |
| `POST /v1/datasets/{name}/repair` | A job |

- `start` is no job: the thread of section 4 does the work, so quotas and other changes stay possible for the days a pass can take. `repair` is one.
- `--s3-full` says how many bytes will be read and that the store may charge for them, and asks. `--yes` answers for a script.
- `repair` after a stop first shows how much is damaged and says to look at the disk. It asks; `--yes` counts, because repair never deletes the last good copy.
- **Paths:** a finding names inode numbers. Nothing finds a path from an inode today. The command needs one walk over the directory entries for all files of a page. Names are bytes and
  need the encoding that `WP-3A.2.md` section 6 asks for. Paths appear in the answer only, never in the log or an alert.
- Exit status 4 if anything damaged is not repaired.
- What to do is said for each kind: a file: "restore it from a backup, then delete the damaged one"; the metadata file: the way of `OPERATIONS.md` 5.6.

## 7. To settle in the library first

The points left open by the review of WP-2.5b (`../phase-2/reports/reviews/wp-2.5b-g2.md`):

| ID | What to do | When |
|---|---|---|
| M-4, cost | Every damaged pack builds the set of live chunks at least twice, the second time while writes wait. Build it once for a run, and under the lock look only at what changed since. Measure with 1 million files | Before step 4 |
| M-4, limit | Packs that cannot be repaired do not count towards the stop after 5 repairs. A failing disk could be read for hours. They must count | Before step 4 |
| R3-2 | Thousands of findings on a small, full disk could use the last room of a checkpoint. Count the changed scrub rows in the space that is kept free. Test with 65,536 findings on 24 MiB | Before step 1 |
| R5-M3 | A manifest of a snapshot that is gone completely is found by `verify_snapshot` only. The manifest pass calls it for each snapshot, without reading the chunks | Before step 4 |
| R2-3 | A dataset opened although a manifest is lost gives up the last changes to that file, and only the log says so. Keep it as a finding | With step 5 |
| R9-2 | One chunk without a good copy can hold up garbage collection until its file is deleted. `findings` names the file and says this | With step 4 |
| R2-1 | Garbage collection moves chunks of erased domains. Check again now that the purge is on `main` | Before step 4 |
| R5-6 | redb may refuse the file after its newest commit is lost. A limit of the engine; the backup helps | Stays |

New, found while writing this: `RolledBack` (section 5), paths (section 6), and a failed seal (`bar_all`, PR 51), which must stop a manifest pass without a finding.

## 8. Steps

Each step is one pull request with its own review.

| Step | Content | Needs |
|---|---|---|
| 1, built | `[dataset.scrub]`, the thread, `scrub status, start, stop`, metrics. Native mode: journal, metadata, name index. Object mode: also packs, manifests and S3, but it only reports | PR 50, PR 51; R3-2 |
| 2 | `scrub_health()` with the two stored times (built with step 1); then the four alerts, in step 5 of `ALERTS.md` | 1 |
| 3 | Native mode: read every file once in an interval, to find sectors the disk can no longer read. A finding with the file and the range | 1 |
| 4 | Object mode: repair by itself, with the setting `repair`; `findings` with paths; `repair` | Object mode in the server; M-4, R5-M3, R2-1 |
| 5 | Opening a dataset although single manifests are damaged, as a decision of the owner by command, never by itself | 4; R2-3 |
| 6 | Checksums for quiet native files | Its own plan |

Steps 1 to 3 already help every owner of today. `findings` with paths is built in step 3, because that is the first step that can name a file.

## 9. Tests

1. A real server with short intervals: a damaged journal segment and a damaged metadata block give the right alert, status and exit status, and the alert ends after the
   repair or restore.
2. A stop in every phase of a pass ends in time and the dataset closes. A restart goes on from the stored place.
3. A disk that hangs, in one of two datasets: the other is served and checked.
4. A clock that jumps forward or back by a year begins no endless passes and hides no late one.
5. Clients during a pass: latency with and without, on a hard disk and an SSD (WP-2.6). This decides the default pace. Also with `profile = "mixed"`
   and a cold cache: the check of the name index looks up 16 names while writers wait.
6. Step 3: a device that fails reads of chosen sectors (`dm-error` in the lab) gives a finding with the right file and range, and nothing else. A device that
   fails every read gives `disk-errors` and no findings, and the pass goes on when it works again.
7. Step 4: the campaigns `T-K1` run through the server's thread with automatic repair, with clients writing at the same time.
8. An old configuration file starts unchanged, with the defaults.

## 10. Sources and open points

- Scrub every 30 days by default, for ZFS on Solaris 11.4: <https://docs.oracle.com/en/operating-systems/solaris/oracle-solaris/11.4/manage-zfs/scheduled-data-scrubbing.html>
- Monthly for Btrfs, as an article quotes its documentation (the documentation itself was not read): <https://dev.to/lyraalishaikh/scrub-your-btrfs-before-it-scrubs-you-practical-btrfs-scrub-systemd-timer-1dea>
- S3 prices, an example on the page and not a general rate: <https://aws.amazon.com/s3/pricing/>
- Not measured: what a pass costs the clients, and how long the disks of a home server stay awake because of it.
- For the owner: decision D1 of WP-2.5b is still provisional.

## 11. What step 1 changed

- **No key `repair` yet.** It would promise something the server does not do. Until step 4 it is an unknown key and refused. Only damage in the
  journal is put right inside the pass. The name index needs no second copy either, but its rebuild holds up all writes, so it waits for step 4;
  `OPERATIONS.md` 5.10 has the way by hand.
  That way is closed for a dataset with snapshots, whose files with a lost row cannot be opened until step 4: the rebuild of the library, which allows
  snapshots, comes first there.
- **Object mode is checked from the start**, because the server can open such datasets since PR 60. Damage is reported and counts in `scrub_health()`.
- `scrub stop` lasts a day, or until `start` or a restart. A stop without an end would be forgotten.
- The check does not wait for a quota count, a restore or a snapshot (tests `a_scrub_beside_snapshots_finds_nothing_that_is_not_there` and
  `a_check_and_a_scheduled_snapshot_run_together`). Both hold the same lock as a step, so a step waits by itself, and the pace is the protection.
- `scrub_health()` also returns `late_at`, the moment from which `check-late` holds, and `unclear`, the findings without a proof.
- The two stored times are a new key under the prefix `B` and not a new version of the existing rows, so that older rows stay readable.
- A disk that answers nothing any more, also in the middle of a step, is recognised by a probe of other packs before a finding is written.
- An unfinished full read of S3 goes on only while the schedule or the owner asks for it: not after `stop`, a restart or a changed setting.
- Damage in the metadata cannot be stored, because the dataset stops at once. After a restart nothing tells of it. A note outside the metadata file, for the
  alert `damage-found`, belongs to step 2.
- **R3-2 was a real defect:** 65,536 findings on a 24 MiB disk with 20 % free ended in "No space left on device", and the dataset stopped. The rows now count in the space
  that is kept free, and the place of a pass is not stored before its findings, so a restart sees them again (`findings_never_fill_the_metadata`). The full read of S3 waits
  meanwhile, because it would pay twice.
- `RolledBack` ends as repaired once a checkpoint covers what the journal brought back.
