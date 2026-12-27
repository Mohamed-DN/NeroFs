# When many files are deleted or rewritten at once

Item 9 of `plan/ROADMAP-REVIEW-2026-12.md`. A program that encrypts files, or a mistake with a large folder, is noticed within minutes, and the last good
snapshot is kept without anybody asking for it.

## 1. What people get

- An urgent alert `many-changes` that names the dataset, how many old files were deleted, rewritten or renamed over, since when, and which snapshots are kept.
- The first of them, taken **before** the first of these changes, is kept until somebody decides (`snapshot keep`, record `0x0155`).
- `nerofs changes ok DATASET`: it was meant. The alert goes and its snapshots belong to the schedule again. With `--keep` they stay kept.
- **Nobody is ever blocked.** A backup or a clean-up looks the same as an attack, and a false alarm must not stop work.

It is no protection against somebody with root on the server, and it reads no contents.

## 2. What counts

Only files that are older than an hour, so that imports, downloads and builds count nothing. Each by the user (uid) that the server sees.

| Counts | Does not count |
|---|---|
| A deleted file | A folder; a file that is deleted from the bin of the SMB bridge (`.nerosmb-deleted`), which a timer does |
| A file moved into that bin: for the person it is deleted | Any other move or change of name |
| A rename that replaces another file: the one that was there | |
| A write into what was there, or a shorter size; one time for each user and file in 24 hours | A write at the end, as in a log |

- Links to a file that has other names left count nothing.
- A write that begins in the last 64 KiB of a file, but not at its start, and makes it longer is one at the end: NFS clients write the whole last page again.
- Names of the form `:...:$DATA` do not count when they are deleted or renamed over. They are tags that the SMB bridge keeps beside a file, and its timer deletes them with it.
- uid 0 counts like any other user. What the server does by itself (spaces, recovery, secure erase) does not count.

## 3. When

| Rule | Default |
|---|---|
| So many files of one user in ten minutes | 200 |
| So many files of one user in 24 hours | 1000 |

200 is the number at which OneDrive asks before it deletes. Measured ransomware rewrites hundreds to thousands of files a minute on a local disk (Splunk,
2022), so the first rule sees it within a minute. A slow attack below both limits is not seen. The numbers are a start and no measurement of real homes: they
are settings.

## 4. What happens then

1. The newest usable snapshot that was taken before the first change of the window is kept: one of the schedule gets the mark, another one stays anyway.
   If there is none, the oldest one that was taken since is kept, because it holds more than a new one. Only without that, and if the dataset can have
   snapshots, one is taken now with the origin "alarm": it saves what is left. Snapshots of a backup are not chosen; whoever made them removes them.
   "Before" is decided by the number in the journal, which is also the id of a snapshot, and never by a clock.

   **Which first change.** Whichever limit is reached, the numbers and the first change are those of the last 24 hours. If the limit of ten minutes was reached, a second snapshot is kept: the newest one
   from before those ten minutes. The older one has everything; the newer one has the work of the day, which the older one lacks when somebody deleted a few files in the morning and the
   attack came in the evening. Often both are the same one.

   **Another user** who goes over a limit while the alert is open can have begun earlier. Then the first change of the incident is that one, and an older snapshot is kept too, by the same rule.
   Nobody who began later adds one. So an incident keeps at most two for each user that it names (32), and takes at most one.
2. Then the incident is written to a file of its own in the state directory, and the alert opens. In this order, so that a power cut between the two leaves a
   snapshot that is kept without reason, and never the opposite.
3. As long as the incident is open its numbers grow, and nothing is kept for it but what another user makes necessary. It ends with `changes ok` only.

The work is done by a thread of its own for each dataset, not by the call of a client. No client waits for the decision or the file. But **a change of a snapshot
makes everybody who writes wait** until the metadata is stored, as it does for the schedule. So the thread stores what waits in the journal first, while others go on. In release, with one client that deletes
without a pause, the slowest deletion then took 21 to 30 ms (about 83 ms without that step, about 1 to 3 ms before); taking a snapshot by hand cost 69 to 102 ms (`how_long_a_kept_snapshot_holds_up_writers`). (The maintenance task was planned for it, but a garbage
collection or an upload can keep that busy for long, and a dataset in native mode has none.)

After a restart an open incident is still there, and counting begins anew. A dataset in native mode has no snapshots: there it is only an alert, and says so.

**If no snapshot can be kept or taken** (disk full, 256 snapshots), the alert opens all the same, without one, and says so. It is tried again every minute until one is kept.
An alert that waits for a full disk would help nobody.

**`changes ok`** goes the other way round: first the file is removed, then the mark. If the power goes between the two, a snapshot stays kept without reason. If the mark cannot be removed, for
example because the dataset is read-only, the alert ends anyway and the answer says that the snapshot is still kept. If the file cannot be removed, or the folder cannot be synced, nothing
is ended, and the file is written again.

- Only marks that this incident set are taken away, and all of them. The file says which. A snapshot that somebody had kept before, or keeps with `snapshot keep` while the alert is open, stays kept.
- If somebody deletes one of the snapshots or gives it back while the alert is open, the alert says so and nothing else is kept: it was their decision.
- **When in doubt, a snapshot stays kept.** A person's `snapshot keep` on one that is marked already changes nothing on disk, so a run without this module could miss it. An orderly stop therefore writes
  the end of the journal into the file. The next start believes the marks only if the journal still ends there; else, as after a power cut, the snapshots count as somebody's own, and `changes ok` names the command that
  gives them back. A server that runs without the table takes that number out of the file. One gap is left: an older server, which does not know the file, in whose run nothing at all was written.
- After `changes ok` all counters begin at zero. A limit that is reached at the same moment, and that nobody was told of yet, is not ended by it and opens the next alert.
- A snapshot with the origin "alarm" stays until somebody deletes it.

**The file** is `state/many-changes-<dataset id>.json`, 0600, replaced atomically and synced, at most 16 KiB. Its shape is checked when it is read. If it is damaged, the server starts, the alert is
open and says that the note cannot be read, and `changes ok` removes it. Without a state directory the incident is only in memory, and the log says so.

**Who:** the incident names up to 16 users. Its numbers grow with their changes, and with those of another user once that one is over a limit too. The numbers are saved once a minute and at an orderly stop.
If there are more than 16, the alert says so, and that its snapshot may be newer than what those others did first. An incident that begins at the moment of the stop is still seen to.

## 5. Settings

```toml
[dataset.many_changes]   # without this table nothing is counted
files = 200              # of one user in ten minutes; 10 to 1,000,000
files_a_day = 1000       # of one user in 24 hours; not below `files`
```

Off for existing configurations; in the example it is part of a dataset in object mode, which is a comment there as a whole. If the table is taken away, the alert is gone and the snapshot stays kept.

## 6. Bounds

- One incident takes one snapshot at most and keeps 32 at most, and only a person ends an incident. So no client can fill the 256 places, however often it goes over the limit.
- A mistake in the counting never fails the call of a client: a panic is caught, and the log has the first one.
- Memory: at most 256 users for each dataset, 10 + 24 counters each; when they are used up, the one that was quiet for longest goes. A fixed table of a few
  thousand files avoids counting a file twice.
- Cost: a file that is younger than an hour costs one comparison: numbers of files are given in order, so one number is enough to know the young ones. A write to an old file costs one lookup in
  that table, without a lock, and one read of its attributes the first time. A write at the end of an old file reads them each time. Only a change that counts takes a lock, for moments, and nothing on this path waits for a disk.
- The table holds 8192 files. If more are rewritten in turn, one can count again.
- Time: the windows and the table use the clock that nobody sets. The age of a file needs the other one. If that is set forward, the files of the last hour stay young; if it is set back, some old files can look
  young for up to an hour, and files from more than 5 minutes ahead count as old.
- **What gets past it:** a folder that is moved into the bin as a whole or gets its name, a file that first gets a name of the bridge for its streams, in a file below 64 KiB a write over the old content that also makes it longer, a second link made before a file is deleted, a client that may claim any uid and spreads its changes over many (up to 256 are
  counted, the quiet ones go first), and patience. It notices mistakes and common malware, and is no wall.
- Two servers one day: the counters belong to one server. The mark on the snapshot is in the dataset, the incident is in the state directory of one server.

## 7. Proof

- Rules: each row of section 2 with its opposite, the hour, the windows at their edges, a clock that jumps, 300 users.
- Through the real server over NFS: 200 old files deleted, and rewritten; the schedule would remove the snapshot and does not; `changes ok`, with `--keep`,
  and after a restart.
- A stop at every step of section 4: never an alert that names a snapshot that is not kept.
- Speed: `what_counting_costs` in `crates/nerofs-server/tests/modes/many_changes.rs`, 20,000 files of 4 KiB in object mode without encryption, every other call with the table, one client thread, 4 shared cores
  (2026-12-27). Middle values of one call:

  | Call | Without | With |
  |---|---|---|
  | Create | 161.7 µs | 161.0 µs |
  | Write 4 KiB, new file | 24.8 µs | 24.9 µs |
  | Write 4 KiB, old file, first time | 26.0 µs | 27.7 µs |
  | Write 4 KiB, old file, again | 22.7 µs | 22.9 µs |
  | Delete, new file | 154.5 µs | 154.5 µs |
  | Delete, old file | 161.0 µs | 161.1 µs |

  Only the first write to an old file is slower, by about 2 µs. Many clients at once were not measured.
