# Scheduled snapshots in the server

> Status: **Accepted** (2026-12-23); the numbers in §2 are provisional until the owner has seen them. The part in the library (`Vfs::run_snapshot_schedule`) is on `main` since PR 41; step 1 comes
> with this plan. Steps 2 to 5 also wait for the encryption branch, which brings object mode and
> `maintenance.rs`. Builds on `WP-2.5c.md`, ADR-0016 and `WP-2.5d.md` §5.3. The codes and the command follow `ALERTS.md` and `WP-3A.2.md`.

## 1. What an owner should experience

1. A new object-mode dataset gets a snapshot every hour in which something changed. Nobody has to set it up.
2. A file deleted or overwritten yesterday, or three weeks ago, can still be found.
3. Old automatic snapshots go by themselves. One that a person took never does.
4. If snapshots stop, an alert says so within a day.
5. `nerofs` shows which snapshots exist, who took them, when the next is due and which ones will go.

What it is not: a **backup**. Snapshots are on the same disk, in the same metadata file. They do not survive a broken disk or somebody who is
root on the server. They also need object mode, which is Experimental: a `native` dataset, today's default, gets none, and every page
that mentions snapshots must say so.

## 2. The safe default (provisional)

| | Proposal | Why |
|---|---|---|
| How often | Every hour, only if something changed | An unchanged dataset takes none and loses none |
| Kept | **24 hourly and 30 daily**, no weekly or monthly | At most 54. Undoes a mistake noticed within a month, the same 30 days as the recycle bin of the iPhone bridge |
| Deleted automatically | Only snapshots the schedule took, that nobody holds, and that these numbers no longer need | See §3 |
| Existing configurations | Off. Without the block `[dataset.snapshots]` nothing is taken and nothing deleted | An update must not start to delete or to use space |
| New object-mode datasets | The block is written by the packaged example, with these numbers | It is visible, and can be changed or removed |

Longer histories (weekly, monthly) are one line away but not the default, because of space and privacy: whatever is in a snapshot still
takes up the disk, and a deleted private photo is still readable by an administrator for as long.

These numbers count periods **that have a snapshot**, not days on the calendar. A dataset that changes on two days a week keeps its 30 daily
ones for months. So the text for people is "about a month if you use it every day", never "deleted files are gone after 30 days".

For comparison, the production template of `sanoid`, a widely used tool for ZFS, keeps 36 hourly, 30 daily and 3 monthly ones
([sanoid.conf](https://www.github.com/jimsalterjrs/sanoid/blob/master/sanoid.conf), read 2026-12-23).

## 3. Rules for automatic deletion

Already true in the library, with tests:

- Snapshots by hand, by a backup, by an alarm and before a restore are never counted and never removed.
- One with a hold stays, and so does one with a `keep_until` until that time.
- It goes by the order in which they were taken, not by age. After months without power, or with a wrong clock, the last ones are still there.
- A disk that fills up never shortens the history.

To add:

- **R1, slowly.** At most two snapshots of a dataset are removed in an hour, counted with a clock that cannot be set. In normal use a new
  one replaces at most one on average, so two always keep up. If somebody writes `daily = 3` instead of `30`, most of the history is still
  there an hour later, and correcting the file saves it. A restart allows two more, which is accepted.
- **R2, announced.** At the start, and in `nerofs snapshot list`, the server says how many existing snapshots the present numbers do not need.
- **R3, not after a restored backup.** While `gc_interval_secs = 0`, the schedule takes snapshots but removes none. That setting is what the
  guide asks for after a restore, and it means "delete nothing yet".
  A backup carries its snapshots with it. When expiry is allowed again, it goes by order and slowly, so an old backup does not lose its
  history because of its age. After going back to a snapshot on the same dataset, the automatic ones, newer ones included, stay and count.
- **R4, removing the block removes nothing.** The snapshots stay until a person deletes them, and the listing says that they no longer expire.

- **R5, a wrong clock.** Also at most two are *taken* in an hour of the same clock. One jump, forward or back, costs one place. A clock that
  keeps running wild costs at most two snapshots an hour, so the present history lasts at least a day and not minutes. A `keep_until` that a
  wrong clock makes look past is removed no faster.

## 4. When there is little room

| Situation | Behaviour |
|---|---|
| Disk low (`disk-low`) | The schedule goes on. Stopping would not help: the space is held by the old snapshots, and only the turn of the schedule lets them go |
| No room for a new one | Taking fails and is tried again. Because expiry goes by order, no old one goes in place of the missing one |
| Metadata disk nearly full | As `WP-2.5c.md` says, with a snapshot even deleting a file or `chmod` can be refused with "no space". Deleting a snapshot is always possible and gives room |
| 256 snapshots | The schedule first removes the one that the new one replaces. If it has none to spare, taking fails until somebody deletes one |
| Numbers that cannot fit | The schedule may keep at most 200. If those plus the ones by hand exceed 256, the start and the listing warn before the limit is reached |

No early deletion on a full disk, not even as an option for now: a client that fills the disk, by mistake or on purpose, could otherwise make
the server delete the history that would undo it. The alerts `disk-low` and `disk-full` get one more sentence for such a dataset: space of
deleted files may be held by snapshots; `nerofs snapshot list` shows them; the oldest is the first to delete.

Space comes back after the next garbage collection and its grace time, not at once. The command says that.

## 5. Erase and encryption

- An erase wins. It destroys the key, so no snapshot brings the content back, whoever took it (`WP-2.5d.md` §5.3). The schedule never sets a
  hold, because a hold would block an erase.
- No snapshot can be taken from the seal until the purge. The schedule waits; this is not reported as a failure until 24 h have passed. The
  alert then names the unfinished erase as the cause.
- **An ordinary delete is not an erase.** Without an erase domain, the content stays in the snapshots until they go. Someone who wants a file
  gone now has to delete every snapshot that has it. The guide says this in the same place where it recommends snapshots.
- Names of automatic snapshots hold only the time (`auto-2026-12-23-0400Z`). Logs, metrics and alerts carry numbers and times, no names of files.
- A dataset whose key holder does not answer is not open, so it takes none. `dataset-closed` covers that.

## 6. In the server

- **Configuration**, the only place for these settings (agreed with `WP-3A.2`):

  ```toml
  [dataset.snapshots]
  hourly = 24
  daily = 30
  weekly = 0
  monthly = 0
  ```

  Unknown keys, all zeros, a sum above 200 and `mode = "native"` are refused by `check-config`. `gc_interval_secs = 0` gives a warning.
- **One more task in `maintenance.rs`**, once a minute, in the same thread as uploads and collection. An upload pauses for it, as it does now for
  a collection. A collection does not, so a snapshot can be late by one pass. A panic is a failed attempt.
- **State to read**: last success, last snapshot, last error, next due time ("not before"), numbers by origin, how many will go. Log lines when one is
  taken or removed; metrics `nerofs_snapshots{origin}` and `nerofs_snapshot_schedule_last_success_seconds`.
- **Cost.** Writers wait for one flush and a checkpoint. That is measured before the default is switched on (§8).

### Alert

`snapshots-stopped` (warning) opens when a dataset with a schedule had no successful run for 24 h while it was open. "Nothing changed, none
needed" is a success. The watcher judges by the **time of the last success**, not by the last error: a thread that hangs reports no error. After
a start the 24 h begin again; the text gives the time of the newest automatic snapshot, so that restarts do not hide it.
The advice depends on the cause: list full, no room, unfinished erase, or see the log. It closes with the next success.

### Command (step B of `WP-3A.2`, done with that thread)

| Command | Shows or does |
|---|---|
| `nerofs snapshot list DATASET` | Time in the local zone, name, id, who took it (automatic, by hand, before a restore, backup), hold, "goes next". Above: the schedule, next due time, last error, "54 of 256" |
| `nerofs snapshot create DATASET NAME` | By hand; never removed automatically. Warns from 240 on |
| `nerofs snapshot delete DATASET NAME` | Asks for name and id, also for automatic ones |
| `nerofs snapshot keep DATASET NAME` (step 6) | Turns an automatic one into one that stays. It must not be a hold, because that would block an erase |

People who do not use a terminal get the same from the owner's page later; it uses the same calls.

## 7. Steps

Each is one small pull request with its own review.

| Step | What | Needs |
|---|---|---|
| 1 | Library: R1 and R5 (two an hour), R3 as an argument, and "how many would go" without changing anything | Nothing |
| 2 | Configuration, task, log and metrics; off without the block | Encryption branch on `main` |
| 3 | Alert `snapshots-stopped` and the extra sentence of the disk alerts | 2 |
| 4 | `nerofs snapshot list, create, delete` | 2, with the commands thread |
| 5 | Lab run, then the block in the packaged example; guide for owners | 2 to 4, and the owner's yes to §2 |
| 6 | `snapshot keep` | 4; needs a journal record, so a review of the format first |

Restore from a snapshot stays offline (`WP-3A.2`, step C). Seeing old versions from a computer is the next item of the roadmap.

## 8. Tests that decide

1. **Never the wrong one.** Random sequences of changes, clock jumps, restarts, new numbers and deletions by hand: no snapshot that is not
   the schedule's is ever removed, and the newest automatic one always stays.
2. **Slowly.** From 54 snapshots to `hourly = 1`: at most two fewer after an hour. Putting the numbers back stops it.
3. **Full.** Local tier full, metadata disk full and 256 snapshots: nothing is removed out of turn, the server stays up, and after deleting
   one snapshot the schedule continues by itself.
4. **Erase.** With 54 automatic snapshots: accepted, purged, content in none of them, and the next snapshot is taken afterwards.
5. **Crash** during taking and during removing: open finds every snapshot whole or gone.
6. **Hanging S3 store** or thread: the alert opens after 24 h (clock in the test) and closes with the next success.
7. **Lab**, 1 million files, 54 snapshots, writers running: longest wait of a writer while one is taken, space used by the copies, time of
   a listing. If writers wait longer than 1 s, the default stays off until that is solved.
8. **Update** of an installation without the block: nothing is taken and nothing deleted.
