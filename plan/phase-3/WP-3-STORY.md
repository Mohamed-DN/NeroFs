# The story of one folder

What changed in a folder, from one snapshot to the next and up to today: how many files are new, changed, moved and gone, and which ones. This is the server's
part; the types are in `nerofs-api/src/story.rs`. The core is `nerofs-vfs/src/vfs/story.rs`, one function for both doors with a person or without.

## 1. How it is found

A snapshot keeps the old row of everything that changes after it, under `H`, the number of the snapshot and the old key. So the rows that changed between two
snapshots are one range, and nobody has to compare two trees. Two things are missing there:

- **A file does not know its folder.** The entry of a folder names both, but a file that was only written has nothing but its number. Therefore today's folder is
  read once, with everything below it, and the place of each file with a change is kept.
- **What is new has no old row.** New numbers are larger than those of the snapshot, and the entries that lead to them changed, or stand in a folder that is new itself.

From today the snapshots are visited from the newest to the oldest, each time by undoing the entries that changed. The cost is one walk through the folder, plus the
changes. With a snapshot and today only the first step is needed.

Everything is read in one state: a read transaction and a private copy of what is logged and not applied. Of what is logged only the rows are held, not the contents that were written. No lock is held meanwhile, except for a moment for each name in an
encrypted dataset, as every other request does. If an erase begins meanwhile, there is no answer (`interrupted`).

| Limit | Then |
|---|---|
| 3 seconds of work, and 5 seconds after the question with all waiting (the page waits 6) | `since` is `null` from there to the oldest snapshot; a list says `partial` |
| 500,000 old rows, 300,000 folders and files with a change, 100,000 differences, 16 MiB of paths | the same |
| folders more than 100 deep | the same: a number that is too low would look like an answer |

Seen on a development machine in the cloud (4 cores, release build, encrypted, metadata in redb): 100,000 files in 1,000 folders, 30 snapshots, 1,000 files written after each. The story of
everything takes 2.3 s, the list from the oldest snapshot 1.9 s, from the newest 0.07 s; the story of a folder with one file 0.03 s. A hint, not a result.
Asked a second time by an owner, the story of everything takes 0.06 s.

**What is remembered.** For an owner the numbers between two snapshots never change, so up to 4,096 pairs stay in memory: two numbers of snapshots, the number of the folder in each, and four
counts. No name, no path. An erase and a deleted snapshot empty it, and an answer that was under way when an erase began is not put in. Today is always counted anew.

For a person nothing is remembered. What they may hear of the past depends on the rights of today, of each thing and of every folder on the way, so the numbers between two snapshots do change for them.
They could be kept until the next change anywhere in the dataset, but then a quick answer would tell them that nobody had written since. The range of old rows alone is
not worth keeping: most of the time goes into the comparisons after it. So the limits of section 4 protect the server.

**When the caller has gone** the work ends at its next step, a few rows later: the server sees that the connection is closed. That holds for the search in `WP-3-MY-VERSIONS.md` too.

## 2. What counts

| Case | Answer |
|---|---|
| A thing with several differences | Counts once: changed before moved |
| Another content | The stored pieces decide, not the times, which anybody can set. Written and not stored yet counts as changed |
| Renamed, or in another folder, also outside | Moved. What is in a moved folder has not moved; what was written in it has changed |
| A whole folder gone or new | One line with its number of files. The totals count everything in it |
| Moved out of a folder that is gone | A line of its own, not part of the folder |
| Several names (hard links) | One thing. Moved only if no name in the folder stayed. If the last one in the folder went: moved if it got a new name elsewhere, gone if it only keeps those that it had. The other way round for new |
| Saved by writing another file and renaming it, as most programs do | Changed: a plain file that is gone and a plain file that is new, with the same name in the same folder, are one line, with the old one as `then` and the new one as `now`. For an owner `inode` is that of the new one. The contents are not compared. Not for folders, nor for what is in a folder that is gone or new. If the look ended early and the new one was not reached, the old one is not called gone |
| A number that is used again | Cannot be: numbers are never given twice, also not after going back to a snapshot. What such a restore brings back is the same file |
| `.nerosmb-deleted`, `.nerosmb-streams` | Nowhere, at both doors: what goes there is gone, what comes back is new. No question leads through them |
| Links, pipes, devices | New, moved or gone, never changed. No link is followed |
| Erased for good | Nowhere, in all snapshots |
| The folder of the question | Counts too, if its path is another folder today, or none |

## 3. Rights

For a person all rules of `WP-3-MY-VERSIONS.md`, section 2, for each of the two moments: open to them then and today, theirs if it no longer exists, with every folder on the way. The rights at a snapshot between the two play no part in a list; in the story, which goes from one snapshot to the next, a thing that was closed to them only at one in the middle is gone there and new afterwards. What
does not pass is **not there** at that moment, and the answer is made from the rest. So:

- What somebody opened or gave to them since is `new`, whatever it was before.
- Something of others that is gone is not told. What was closed to them is not told either.
- A thing of theirs that lives on where they may not look is left out altogether: of the lists, of every number and of `files`. It is not gone, and `moved` without a place would say that it is somewhere.
- Snapshots are listed only if they show the folder to them.
- Numbers of files are never told (`inode` is `null`).
- What does not exist, what is not for them and what is no snapshot get the same answer.

What an error says, the log of the server and the record hold no path.

`partial` and `null` come from the time and from the number of changes in the whole dataset. So a person can learn that much is going on in the dataset, as from the time of any answer, but not
what or where.

## 4. The doors

| | A person | An owner |
|---|---|---|
| Socket | `[admin] versions_socket` | `[audit] socket`; as root also the admin socket |
| Story | `/v1/my/SHARE/story?path=P` | `/v1/datasets/D/story?path=P&by=WHO` |
| Differences | `/v1/my/SHARE/days/ID/changes?path=P` | `/v1/datasets/D/snapshots/ID/changes?path=P&by=WHO` |
| Limits | As a search: one at a time for each share, 60 a minute apart from those of the search, 2 in the server together with the searches | The pages of the log: 240 an hour |
| Written down | No | Each question, without the path. Refused if the dataset has no record, or if it cannot be written |

The differences also take `change` (`gone`, `changed`, `moved`, `new`), `after` and `limit` (at most 500). Each page is a comparison of its own.

## 5. Tests

`vfs/tests/story_model.rs`: random histories (create, write, rename, move, link, delete, rights, snapshots, deleted snapshots, restore, erase; with and without encryption)
against a model that keeps a whole copy of the tree for each moment and compares two of them by walking. `vfs/tests/story.rs`: each rule of sections 2 and 3 alone, two worlds that differ only in
what is hidden, a stop at every point, an erase meanwhile, what is remembered, writers beside the questions. `nerofs-server/src/admin/story.rs` and `admin/my/story.rs`: both doors.
