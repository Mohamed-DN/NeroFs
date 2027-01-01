# Alerts to the owner (roadmap review, item 6)

> Status: steps 1, 1b, 2, 3, 4, 5 and 7 **Implemented**, the rest **Proposed** (2026-12-23). Decision record: `docs/adr/0021-alerts-to-the-owner.md`. Code facts are from `main` at `653fd9e`.
> The socket to NeroNet is agreed with the people who build its alerts.

## 1. What an owner should experience

1. The page of the server has a button "Tell me on this phone when something is wrong". No file, no command, no account.
2. A message comes only when there is something to do. It does not say what is stored, because others may see the locked screen.
3. A tap opens the page: what is wrong, since when, what it means for the files, and the next step.
4. When it is over, the alert goes away by itself.

## 2. The codes

Severity: **urgent** = files cannot be written or may be lost, tell now. **warning** = it becomes urgent if nobody acts. **notice** = only on the page and
in the command; it goes to NeroNet with the others, which agreed never to ring for it.

| Code | Severity | Begins | Ends | Source |
|---|---|---|---|---|
| `dataset-closed` | urgent | The dataset did not open at the start, while another one did. With none open the server does not run and cannot tell | Restart that opens it | `NfsStack::failed()` |
| `dataset-read-only` | urgent | Journal, data or metadata failed | Restart | `Vfs::failures()` |
| `dataset-newer-format` | urgent | The dataset needs a newer server | Restart with that version | `FailureCause::ReadOnlyFormat` |
| `new-files-refused` | urgent | Data files that the metadata does not know | Restore | `Vfs::refuses_new_files()` |
| `disk-hangs` | urgent | A disk hangs or is extremely slow: a change, a write to the journal, or a batch or checkpoint to the metadata and data, has made no progress for 120 s (not counted: work that takes long by its nature, such as a recount of the quotas), or a question about free space has had no answer for as long | Progress | `Vfs::disk_work()`, `last_lsn`, `durable_lsn`, free space |
| `disk-errors` | urgent | A disk answers reads of file data, or the question about free space, with errors in two looks within 5 minutes or without a good answer between them, or 10 errors in one look | A good answer, or an hour in which nobody reads (`/readyz` may keep the readers away), and no error for 5 minutes. A restart is no good answer | `Vfs::read_errors()`, free space; also in `/readyz` |
| `disk-full` | urgent | Below 2 % or 1 GiB free, whichever is less, but never later than shortly before the server refuses writes; or the same for the places for files, with 1 % | Above 3 % or 1.5 GiB, whichever is less, and well above the refusal; and the same for the places for files, with 2 % | Free space of the three directories |
| `disk-low` | warning | Below 10 % or 20 GiB, whichever is less | Above 12 % or 24 GiB, the same rule | Same |
| `damage-found` | urgent | A confirmed finding of the scrub that repair gave up on, that is open for 24 h, or at once while repair is left to the owner; or more findings than fit into the list | None of these is left | `ScrubHealth` (WP-3-SCRUB, section 5) |
| `repair-stopped` | urgent | Repair stopped because too much was damaged at once | The owner lets it go on | Same |
| `check-late` | warning | The last complete pass is older than two intervals. In the first 24 h after the start or a sleep only if it is 30 days later than that. Not while the scrub is off | A complete pass | Same |
| `damage-repaired` | notice | Something was repaired | After 30 days | Same |
| `backup-late` | warning | Not while `new-files-refused` is open, whose advice forbids a restart. The dataset has no proven backup within the set age and 6 hours more (the check runs that long after the backup), the check itself has not run for 48 h, a time is in the future, or the note cannot be read. In the first 6 hours after the server started or the machine woke up only if the backup is older than a week: a machine that was off makes the missed one first, with its drill. A new dataset counts from its creation | A newer proven backup | Section 4 |
| `backup-incomplete` | warning | The newest backup had to leave the dataset out | One that holds it | Section 4 |
| `backup-unknown` | notice | There is no note: nobody has set up the check of the backups | The first check, or muted for good | Section 4 |
| `snapshots-stopped` | warning | The snapshot schedule had no good run for 24 h, whether it fails, waits or hangs, or began to fail 24 h ago by the wall clock and has failed for 2 h (hung for 8 h) since the start or since the machine woke up; 5 min after a start if it began a week ago; at once if the list of 256 is full and nothing makes room by itself | A good run: nothing was due, or it was taken, and removal worked. Also when the schedule is switched off | `run_snapshot_schedule`, `SnapshotSample` |
| `key-copy-failed` | warning | The last attempt to have a good copy of the keys of an encrypted dataset failed. Not while the server has not looked yet, and not without a `copy_dir` | A good copy, read back | `KeyCopySample` |
| `audit-broken` | warning | The record of who changes what cannot be written | It can be written, for 5 minutes | `AuditSample` |
| `audit-stops-changes` | urgent | The same with `strict = true`: changes wait | The same | `AuditSample` |
| `audit-damaged` | warning | A part of the record was damaged at the start | Restart | `AuditSample` |
| `audit-crowded` | warning | More was deleted or replaced today than the record lists one by one | A new day (UTC) | `AuditSample` |
| `audit-short` | notice | The record was cut by its size before `keep_days` | It reaches far enough | `AuditSample` |
| `store-unreachable` | warning | Uploads, or reads, of the S3 store have failed for 1 h from the first to the last try. The server asks nothing extra, because a request can cost money | A request of that kind that works, or a day in which none was needed | `StoreSample` |
| `many-changes` | urgent | One user deleted, overwrote or replaced 200 files older than an hour in 10 min, or 1000 in 24 h (both can be set), and the snapshot for it was seen to; or the note about it cannot be read | `nerofs changes ok`, never by itself | `ManyChangesSample` (WP-3-BRAKE) |
| `limit-near` | notice | A user, group or the dataset above 90 % of a limit; a space with less than 5 % or 10 GiB free | Nobody above 85 %; a space 7 % or 14 GiB free | `LimitsSample` (WP-3-LIMITS), every 5 min |
| `limit-gap` | warning | A default limit that does not hold for an `all_squash` user without own limits, or nothing is counted | Own limits, or the count works | `LimitsSample` |
| `disk-worn` | warning | A disk reports that it is failing, or counts new errors | Disk replaced, or 30 days without a new error if that was all. Silence ends nothing | Section 4b |

- A code is about one dataset or about the whole server. Two directories on one disk give one alert for each dataset, not for each directory.
- The numbers are first choices and are to be checked with real use. None can be changed yet; the space limits will be first.
- `disk-low` is not shown while `disk-full` is open. A dataset that is closed keeps the disk alerts it had, because nobody asks its disks.
- Free space means what the server account can use (`f_bavail`), as for the admission of writes.

## 3. How the list is made

- One thread, `alerts`, looks every 15 seconds. It reads health from memory; free space is asked in a separate thread, one question at a
  time for each directory, and a look waits at most a tenth of a second for the answer, so that a disk that hangs stops neither the list nor the shares.
- A pure function gets the state, the earlier list and the time, and returns the new list. All rules, limits and pauses are in it, so
  tests need no clock and no disk.
- **No flutter:** separate limits for beginning and ending, and an alert must be gone for 5 minutes before it is taken off the list. If it comes back in that time it
  is the same alert.
- **Time** is counted with the monotonic clock; the wall clock is only shown. A clock that jumps must not begin or end anything, except for
  the backup age, where a date in the future counts as late, and `snapshots-stopped`, which counts the time in which the machine was off or asleep, but never without some hours of trouble since.
- The list is kept in `/var/lib/nerofs/state/alerts.json` (0600, replaced atomically), so that a restart does not report everything again. If it is missing, damaged or not a regular file the server starts with an
  empty one and says so in the log: one message too many is better than none. If the disk is slow to give it, the alerts begin without it, and it is not overwritten before it was read. If it cannot be written, delivery goes on from memory.
- The list holds at most one entry per code and dataset (64 datasets), so its size is bounded.
- The metric `nerofs_alert_last_look_timestamp_seconds` tells when the list was last looked at: without it a list that nobody keeps looks like "all is well".
- The metric `nerofs_alert_open{dataset, code, severity}` and the log have the list too, for those who do have a monitoring system.

## 4. The backup

The backup tool runs as root in its own service and the server cannot see the backup disk. `nerofs-backup status --note FILE` writes a small file: the time of the check, the age that it
allows, for each dataset the time of its newest proven backup, and the datasets that the newest backup had to leave out. Both backup units do so, the one of
the night also when the backup failed. The file is `/var/lib/nerofs-backup/status.json`, 0640 `root:nerofs` in a directory of root, so the
server can read and not write it. The unit of the server names it in `NEROFS_BACKUP_NOTE`; without that variable there are no backup codes. This way an upgrade of the package is enough and nobody edits a configuration.
The server takes the numbers, checks them (size, type, plausible time), looks up its own names of datasets in the file, and never shows text from it.

The dataset is known by its name in the configuration. A backup of another dataset with the same name in the same directory would count, and one
that is renamed has no backup until the next night. If the check sees no backup at all, usually because the disk is not there,
the times it knew before stay in the note, and so does an open `backup-incomplete`.

## 4b. The health of the disks

`nerofs-disks` runs as root in its own unit, four times a day, once an administrator turned its timer on. It finds the disks below the directories of each dataset through `/sys`, asks each with
`smartctl --json`, and writes for each dataset how many disks warn, say nothing bad, or say nothing at all: `/var/lib/nerofs-disks/status.json`, with the same rights and the same way to the server as the note of the backups
(`NEROFS_DISK_NOTE`). There is no name, model or serial number in it.

| Disk | It warns when |
|---|---|
| All | Its own verdict is "failing" (SATA, SAS) |
| SATA | Sectors wait to be read (197) now; replaced (5), uncorrected (187) or lost (198) ones were counted anew in the last 30 days |
| SAS | Its list of defects grew in the last 30 days |
| NVMe | A critical warning other than the temperature; the planned life is used up; errors of the medium were counted anew in the last 30 days |

- The four numbers of SATA disks are those of the study in section 9. Any count above 0 is a reason to look there, but the disk may live for years with it, and an alert that never ends is not read. So what counts is that it grows. Command timeouts (188),
  its fifth number, are left out: they often come from cables, and some makers pack other numbers into it.
- Unknown is never good: no answer, a virtual disk (some always say that all is well), a file system whose disks cannot be found. An unknown disk raises no alert, because in a virtual machine there is nothing to do about it; the
  command and `GET /v1/overview` show it.
- Silence ends nothing: while a disk of the dataset is unknown, or the note is older than 3 days, the alert neither begins nor ends. A dying disk often just goes silent. Where another disk is always unknown, removing
  `/var/lib/nerofs-disks` ends the alert after the repair.
- If the clock is behind the age of the program, nothing is asked: errors with an old date would never warn.
- The names of disks change at a start of the machine, so what was read belongs to the model and serial number.

## 5. Delivery

| Way | Begins with | Rules |
|---|---|---|
| Admin channel `GET /v1/status`, `nerofs status` | Always | Names appear here only. Exit status 4 of `nerofs status` if an urgent one is open |
| NeroNet node | A button, or `nerofs alerts neronet on` | Unix socket on the same host, guarded by file rights on both sides. The whole list, at each change and every 60 s. At most 64 KiB, 5 s per attempt |
| Web Push from the owner's page | A button on the page, for each browser | Only `urgent` and `warning`. At most one message in 10 minutes, then one for all that is new. Again after 24 h while an urgent one is open |

Message to NeroNet, agreed with that side (`docs/STORAGE_ALERTS.md` there): one line, and one line back, `{"taken": true}` or
`{"taken": false, "reason": "..."}`.

```json
{"version": 1, "server": "<16 hex digits, made for this purpose>", "at": 1798000000,
 "open": [{"code": "disk-low", "severity": "warning", "since": 1797990000, "subject": "<16 hex digits>"}]}
```

- `server` and `subject` are made for this list. The dataset id is part of file handles, so it does not leave the server.
- Unknown fields are ignored, an unknown code is shown in general words. A list that is older than the last one is refused, until none was taken
  for 2 minutes. Within one run `at` never goes back, whatever the clock does.
- `"ends": "off"` says that the owner turned it off or chose another node: the node forgets this server. `"ends": "stopped"` says that the server
  stops in order, as for its nightly backup: the node keeps the problems and waits 2 hours instead of 5 minutes. A server that died says neither. `stopped` is
  sent once and waits 2 s at most; `off` is repeated each minute until it is taken, also after a restart. Each has a newer `at` than any list
  before it. A list without the field cancels them.
- The first list after a start waits until every disk and the note of the backups was asked once, 60 s at most. Otherwise it would report as over
  what was only not looked at yet.
- At most 256 problems, the urgent ones first. A refused list counts as silence there, so the ids and codes stay within its limits (a test checks that).
- If the server no longer looks at its datasets for 2 minutes, it sends nothing, and the command says so. An old list would say that all is well.
- The setting and the ids are in `state/alerts-neronet.json` in the server's own directory. It is not in the configuration, because people turn it
  on with a button or a command and not with an editor.
- When both ways are on in the same browser, the page switches its own off, so nobody gets everything twice.
- NeroNet's node must not be able to change anything in NeroFS through this socket. The answer is only "taken" or "not taken".

## 6. What it does not do

- It does not watch a server that is off. The page says so, and that NeroNet can.
- The server does not ask the disks itself; section 4b does. It does not look at the disk of the backups, and starts no self-tests of a disk (`smartd` can).
- It does not block anybody. `many-changes` (WP-3-BRAKE) only tells, and keeps a snapshot.
- It has no e-mail. Reasons are in the decision record.

## 7. Threats

| Threat | Answer |
|---|---|
| Somebody reads messages on the way or on a locked screen | Codes only; encrypted to the browser; one size |
| A false push address makes the server call machines in the home network | Known push services only, HTTPS, no redirects |
| A flood of alerts hides the important one, or empties a battery | One per code and dataset, one message in 10 minutes, urgent first |
| Somebody with access to the page mutes an attack | Muting is written to the audit log; an urgent one is muted for at most 7 days |
| A tampered state or backup file | Small, strict decoders; the fuzz target `backup_note` reads the backup file. A backup file that cannot be read is an alert by itself (`backup-late`), a state file only a line in the log; neither stops anything |
| Another program puts its socket where NeroNet's should be, gets the codes and says "taken" | Only the node's account may write to that directory; the guide says so. No name goes there. Its answer can change nothing else |
| The alert thread fails | It is outside the data path. `/readyz` and the metrics do not depend on it |

## 8. Steps

| Step | Content | Needs |
|---|---|---|
| 1 | The list: rules, thread, state file, metric. Codes for closed, read-only, newer format, new files refused, disk hangs, full, low | Nothing |
| 1b | `disk-errors`: errors of reads and of the free-space question. A metadata engine that stopped at a read error makes the dataset read-only at once, not at the next write | 1 |
| 2 | The alerts of each dataset in `GET /v1/status` and `nerofs status`, with what to do | 3A.2 step A |
| 2b | Muting | The owner's page, which is where somebody would do it |
| 3 | Backup codes | 1 |
| 4 | Way to the NeroNet node: `nerofs alerts neronet on` | 3A.2 step A; NeroNet's alerts on its main branch to be of use |
| 5 | Codes of scrub, snapshots and S3 store: implemented. **Open:** a key holder on another machine that does not answer. Nothing asks it while the server runs, so nobody learns that the next start would leave the dataset closed. It needs a question of its own | |
| 6 | Button and Web Push | The owner's page (item 8) with a trusted certificate |
| 7 | `disk-worn` | 1 |

Each step is one pull request. Steps 1 to 3 already serve everybody who has the command or a monitoring system.

## 9. Sources and open points

- Web Push on an iPhone, for pages on the Home Screen, asked for by a tap: <https://webkit.org/?p=13878>. Encryption: RFC 8291. Server identity: RFC 8292.
- Microsoft keeps moving the end of plain passwords for sending mail: <https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835>
  (title and date read, not the dates in it).
- What disks say before they fail, 67,814 disks: <https://www.backblaze.com/blog/what-smart-stats-indicate-hard-drive-failures/>. 76.7 % of those that failed had one of the five numbers above 0, and 4.2 % of those that worked.
- UnifiedPush is an open way without the makers of the browsers, on Android, compatible with RFC 8030 and 8291: <https://f-droid.org/is/2026/01/08/unifiedpush-5-years.html>. Whether our messages reach
  it unchanged is not tried.
- Not tried: a real push service, a real iPhone; `nerofs-disks` with a real disk.
- Open: how the page of a server without NeroNet gets a certificate that browsers trust (belongs to item 8).
