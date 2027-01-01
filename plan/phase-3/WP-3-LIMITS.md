# WP-3-LIMITS: one person cannot fill the disk

Design of 1 January 2027. **Sections 3 (default) and 5 (early notice) are built; section 4 (old versions) is not**, and its design is to be read again before it is.

## 1. What is there already

| Who writes | Limit today |
|---|---|
| A person with a space (`[spaces]`) | Always one, for room and number of files. Without it the space is not made. The sum of all is capped (`max_total_gib`). Clients see it as the size of the disk |
| A user of an NFS export | `nerofs quota set DATASET --user N --space SIZE --files N`, `--group`, `--total`. Off until `quota on`, and **who has no limit is not limited** |
| People of the shared folder of the SMB bridge | They are one user for NeroFS, so they can only have one limit together (`--total`) |

So the gate "before others get folders" is met by giving them a **space**, never a user of the shared folder. Nothing has to be built for that.
Conditions of security: no schedule on that dataset, and `max_total_gib` leaves room for the rest of the disk. The lab tries, through SMB:

1. fill a space to its limit: the device is refused, a third person goes on writing; two at their limits at once;
2. at the limit, overwrite one large file for an hour (the room of the old pieces comes back later);
3. very many tiny files, until the number of files is refused;
4. delete when full, and write again at once;
5. a power cut at the limit: afterwards the count is right (`quota check`) and the limit holds.
6. the same filling once with Explorer, Finder and the Files app of an iPhone: the refusal is seen, and no file of full size with missing content stays (the kernel under the bridge takes a write before
   NeroFS has judged it);

## 2. What is missing

- **L1. A limit for whoever has none.** A new number that writes over NFS is unlimited until somebody notices.
- **L2. What lies outside the limit.** Old versions in snapshots, and versions of a file that only they hold, do not count. With a schedule on, one person who overwrites their
  files every hour fills the disk while staying below the limit. This is why the guide says to give a dataset of spaces no schedule. It must be solved before people get old versions in their spaces.
- **L3. Nobody hears of it early.** There are alerts for the disk, none for a person who is near their limit.

## 3. L1: a default, in the configuration

```toml
[dataset.default_limits]
space_gib = 100      # for each user without a limit of their own
files = 1000000
```

- **In the configuration, not in the metadata.** No new row, no change of the format, no feature bit, and the journal is not concerned: a limit is asked when a change is accepted, never when it is replayed.
  So another value after a restart is safe, and an older server ignores nothing it cannot read: it refuses the unknown key at the start, as always.
- It counts for users, not for groups. `quota set --user` wins, in both directions; `--space none` takes the own limit away, so the default is back, and the command says so.
- **Fairness, not a wall:** over NFS without Kerberos a client says by itself which user it is. Such a dataset also wants a limit for all (`--total`), and the guide says so beside the table.
- `root` has none, as today. A user who is over the default when it is switched on keeps everything and only cannot grow.
- The server turns the counting on at the start, as it does for spaces, and refuses `quota off`. The first count makes writers wait: the guide says so.
- **Trap: an export where everybody is one user** (`all_squash`, also the shared folder of the bridge). The default would limit all of them together as one. The server refuses to start
  if such a user has no own limit, and names the command. Since a limit can be set only while it runs: it starts, leaves the default away for this user, and says so as an alert. **This second way is what I propose.**
- A dataset named in `[spaces]` may not have the table: there each has a limit already.
- Clients of an export with many users see the whole disk as before; the refusal says "disk quota exceeded".

Not chosen: a default row in the metadata (can be set while running, but needs a format change and a rule for older servers); a limit for each folder (ours count by owner; folder limits
would be a second kind of counting, and files move between folders).

## 4. L2: a ceiling for what old versions take

- **Who pays:** not the person. If old versions counted, deleting a file would free nothing and nobody would understand why; only an administrator can delete snapshots.
- **The dataset does,** by a number of days that can be promised. Of the snapshots of the schedule, ONE A DAY always stays for the last seven days (`[dataset.snapshots] always_days`, 3 at least).
  When room is short, the schedule first thins out the many within a day, from the oldest day on, and then drops days from the oldest, never below that number. Never those made by hand, kept by the alert
  `many-changes`, or taken for a backup or before a restore.
- **Why this holds:** one snapshot keeps at most what all people may have together. So old versions take at most `always_days` x the sum of the limits, and the server compares that with the disk at the start: if it does
  not fit, it says so then and not when the disk is full. Keeping every snapshot of three days had no such bound.
- **Whoever writes a lot cannot push out the last days.** `many-changes` is no answer to that: it is off until it is set, and it counts files, so one large file written again and again never rings.
- Each time room makes the schedule remove something, there is an alert, with the number of the user who wrote most since the snapshot before.
- **In the dataset of spaces** the sum of the limits is `max_total_gib`, so the check at the start is `always_days` + 1 times that against the disk. Without that room the server takes no schedule there. One person's
  rewriting can still thin out the days of all beyond the ones that always stay: accepted, and the alert names who.
- "Room is short" is measured by the free room of the disk. Whether the chunk index can say cheaply what only snapshots hold is open, and only needed for a nicer number on the page.

## 5. L3: said early

- A notice `limit-near` for a user above 90 % of their limit, ended below 85 %: to the administrator, with the number of the user, not their file names. One for each dataset with a count, not one for each person.
- **A space is different:** deleted files count, and the bridge removes them only when less than a tenth (20 GiB at most) is free, so a healthy space rests near 90 %. There the notice begins at half of that reserve,
  5 % or 10 GiB free, whichever is less, ends at 7 % or 14 GiB, and names the space, not its number.
- For the person of a space: their own page in NeroNet shows it already, and the device shows the free room.

## 6. Order and tests

1. Lab: the five tries of section 1. Enough for the first outsiders, if they get spaces.
2. L1 with L3. Tests: the limit at the exact byte; own limit wins both ways; chown to a user over the default; a crash between the change and the count; restart with a smaller value; the shared-user trap; together with `[neronet]`, where the person comes from the device.
3. L2, before any schedule on a dataset of spaces.
