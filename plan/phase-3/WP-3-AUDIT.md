# WP-3-AUDIT: who opened, changed or deleted what

Status: design read by security on 26 December 2026; the file (`nerofs-journal::chain`), the events (`nerofs-core::audit`), the recorder (`nerofs-server::audit`) and its hook in NFS (`nerofs-nfs::recorded`) are built, and so are the command `nerofs audit` and the page of the web console. Closes `TM-AC-06` and `TM-MC-06` for NFS as far as section 8 says. Basis: ADR-0014 D6 (names in the
audit record go with the erased domain), `SECURITY_ARCHITECTURE.md` section 7.

## 1. What people get

- "Who deleted this folder, and when?" answered on a page and by `nerofs audit`, for as long as the record is kept.
- The record survives a power cut. If the last events may be missing, it says after what time.
- **Off by default.** Turned on, it records changes, deletions and refusals. What people only **open** is a switch of its own,
  also off: in a family it tells who looked at what, and it is the part that costs most.

```toml
[audit]
datasets = ["family"]      # which ones; required
opened = false             # also record what is only opened
strict = false             # section 5
keep_days = 90
max_size_mib = 1024        # for each dataset: 3/4 for changes, 1/4 for the rest
socket = "/run/nerofs-audit/audit.sock"   # for the web console; none if left out
```

## 2. What is recorded

| Event | When | With it |
|---|---|---|
| created, folder made, link made | each | name, inode |
| deleted, folder removed | each | name, inode of what was deleted |
| renamed or moved | each | both names, the inode, the inode of a file it replaced |
| rights, owner or size changed | each | the values asked for |
| written, opened | the first one at once; then one summary when nothing came for 5 minutes, or after an hour | number of calls, bytes |
| refused | the first for the same person, file and kind; then as above | the kind of refusal |
| administrative changes of the dataset (the ones with audit lines today) | before and after, as today | as today |
| the record itself: start, orderly end, start after a crash, events lost, old part removed, somebody read it | each | |

**Two records for each dataset**, each with numbers, chain and size of its own: *changes* (created, deleted, renamed, rights, written, administration) and *the rest* (read, refused). Reads and refusals cost nothing and need no right, so they never push out a deletion.

Each event has a number without gaps, the time, the export, uid and gid **after** squashing and the uid that the client claimed if it was another, the address of the client, and
the device when NeroNet names it.

An ACCESS that finds something forbidden changes nothing and is not a refusal here: programs ask it all the time. A failed LOOKUP, READDIR, READ, WRITE or change is.

Doors other than NFS change files too: going back to a snapshot, a file that a person brings back (`versions_socket`), erase, orders for spaces. Each writes its administrative event.

NFSv3 has no "open". The first READ of a file stands for it, and a client that answers from its own memory shows nothing. The
page says "read", not "opened". A client's uid is what the client claims, as everywhere with `AUTH_SYS`: **the record is as good as the export's
rules**, and it shows the address beside the uid for that reason. With the SMB bridge a space is one person, but in a folder that several accounts share
all have one uid: there the record says "SMB bridge", not who. A second source inside the bridge is a later step. The bridge moves
deleted files into its bin, which arrives here as a rename; it is shown as "deleted".

## 3. Where it is made

For a recorded dataset `nerofs-nfs` puts `Recorded` before the dataset for the time of a call. It does what the dataset does and tells the trait `FileAudit` what came of it, before the reply goes out. For the others the cost is one branch. `Dataset::unlink`, `rmdir` and `rename` return the inode that went, so that no second lookup races with
them. Repeated requests answered from the duplicate request cache are not recorded twice.

The call only puts the event into a queue in memory (bounded, 65,536 events; reads and refusals find room only in the first half, so they never crowd out a change). A thread for each dataset takes them, finds the path, seals the names, writes a frame and syncs
it, at the latest after one second. A full queue never holds up a client unless `strict` is on; 8192 more places are kept for administrative changes and for `strict`: events are counted by kind, and the
count is the next thing written.

**Path.** NFS gives the inode of the folder and one name. The thread keeps folder → (parent, name) for up to 65,536 folders and as many
files, learned from LOOKUP, READDIR, MKDIR, CREATE and RENAME. A READ or WRITE names only an inode: its name is taken when the call comes, and a file with several names has the one that was seen last. A folder that it does not know is looked up in its parent, at most 10,000 entries; then the
record has the inode and the name alone and says that the path is not known. It is the path as known when the event was written: a folder renamed in the same second may show its new name.

**Erase.** Queue, folder map and the counts of section 6 hold names in memory. The thread asks at every round, at most 20 seconds apart, and also while the record cannot be written, whether a domain was closed; then all three are emptied of names, and an event of the domain that comes later is written without a name. Only while a call to the disk of the record hangs nobody looks, and the names stay in memory until it returns or the server ends. Summaries hold inodes only.

## 4. On disk

`/var/lib/nerofs/state/audit/<dataset id>/<number>.nfal`, mode 0600, directory 0700. Not inside the dataset: going back to a snapshot or restoring a backup must not take back the record of it.

- One directory for each of the two records below it. A segment starts with magic, version, dataset, the name of the record (16 random bytes, drawn when it begins and the same in all of its segments), which of the two it is, its number, the number of its first event, and the end of the segment before: number, length, hash, and how many bytes behind that could not be read; and 16 random bytes.
- A frame is `length ‖ number of its first event ‖ count ‖ events ‖ BLAKE3(label ‖ random bytes of the segment ‖ hash before ‖ all that)`: one frame for each sync, up to 1 MiB. The hash serves as checksum and as chain. Without the random bytes a client could have a name recorded that a reader behind damage takes for a frame.
- A record that begins anew, because its files were not brought along to another machine or behind a restore, begins at event 1 again. Its name tells it from one that was rewritten: `record_head` and `verify` show it, and a segment with another name inside a chain is a break. Whoever rewrites a record can take a new name too, so `verify --head` calls that a problem and names both reasons.
- The hash of a header is looked at before its version, so a flipped bit is damage and not "a newer NeroFS". Behind a segment whose header is lost the numbers go on with a gap: none stands for two events.
- **Nothing written is changed or cut.** Every start, every failed write, each day and 8 MiB begin a new segment. A frame that a power cut stopped and one that was damaged later look the same, so the bytes stay and the next header names them. Behind damage the reader goes on at the next good frame.
- The start asks the disk and not the page cache what is there: after a failed sync and a killed program the cache shows a frame that the next power cut takes away (found by the test with simulated cuts).
- After a start without an orderly end the first event says "after HH:MM:SS, the last event, something may be missing". A segment or a frame that was only begun behind an orderly end is no orderly end either. Five minutes without any event get a sign of life, so that this time is never old.
- **Names.** In an encrypted dataset paths are sealed with the domain key's own audit key (`nerofs-domain-audit-v1`) in the way of the name rows (XAES, random 192-bit nonce), padded to 32 bytes. Associated data: dataset, record, event number, which of the names, domain, key epoch; the last two stand beside it in clear. The segment is not part of it, because an event whose write failed goes into the next one under the same number. The domain is the innermost one of the folder: a nested domain is erased with its outer one. After an erase the chain still verifies and the names are gone (`erase_audit_chain_verifies`).
  When the keys of a domain are rotated one day, the old epoch must stay readable for `keep_days` or its names are given up. In a dataset without encryption names are plain, like its metadata, and stay for `keep_days` after a deletion.
  Uid, address, times, sizes and inodes are readable in both cases.
- Bounds on every length; fuzz targets `audit_chain` and `audit_event`.

## 5. When it cannot be written

- Normal: files are served, the alert `audit-broken` is raised, the lost events are counted and the count is written once it works again. The record never uses the reserve of its file system (1/16, at most 64 MiB).
- `strict = true`: the reply to a client waits until its event is on disk, so **whatever a client was told is done has a record**, with one exception: the second and later writes of a file by the same person wait only for the event of the first one, which says who and when. Their number and size are in memory until the summary, and a power cut loses them. Waiting requests share one sync. If the record cannot be written, everything that would be recorded is
  answered with "try again later" *before* it is done. A change that was made and has no record yet gets **no answer at all**: never an error, and the duplicate request cache does not answer for it either until the record is durable. If a change is made and even the places kept for `strict` are full (73,728 events), its place in that cache is given back: the client asks again and can be told "not there" or "exists" for what its first request did. Waiting has a limit in number (1024 calls) and time (30 seconds, then the client asks again), a disk that is slow for 10 seconds refuses what is new, and reads that are not recorded go on, also with a disk that hangs. The opposite gap stays open and is written in the guide: a change that a power cut hit between the VFS and the record exists without a
  record, and its client never got an answer. An event beyond the limit of a day (section 6) is only counted in this mode too.
- A disk of the record that hangs must not hold up the end of the server: the thread is left behind after 5 seconds with a line in the log. (Same lesson as with the key copies: a thread in a hung call keeps the process; the system disk hanging stops far more than NeroFS, so no process of its own here.)

## 6. Growing, and hiding by noise

Whole segments are removed when older than `keep_days`, or the oldest when `max_size_mib` is reached; the chain says which, and the first segment that is left names the hash before it. If the size bites before the days,
the page and `status` say how far back the record goes.

Somebody who wants to hide a deletion could make millions of events, with as many uids as they like. So one day never fills the record:

| Class, in the record of changes | All together | One uid, one address |
|---|---|---|
| Deleting or replacing something that the same uid did not make in the last hour, and the first rename of such a thing in a day | 1/4 | 1/8 |
| Everything else, summaries too | 1/8 | 1/16 |

Beyond it events are counted by kind, folder, uid and address, with the first and the last name, once a minute (once an hour when the counts themselves reach 1/32). That is less than half of the record, so two whole days are always in it. When the first class is full, the alert `audit-crowded` is raised at once: a mass deletion is worth a look anyway. In the other record one class has 1/4, and 1/8 for each.

The tables of "first of its kind" are one for writes and one for reads and refusals, with 16,384 entries each: a quarter for one uid, half for one address. Whoever has no room left gets their own oldest entry written as its summary and closed. No call is ever recorded without uid and address for lack of room.
When size removes what `keep_days` promised, the alert `audit-short` is raised. After a week without the server, or a jump of the clock, nothing goes for its age before the server has run for a day: the clock may be wrong.

## 7. Reading

- `nerofs audit list DATASET [--kind] [--path] [--user] [--since] [--until] [--count]`, `nerofs audit verify DATASET [--head RECORD:N:HASH]`. Local admin socket, root only, paged; a page has at most
  1000 events and about 256 KiB of names, and one question looks for 2 seconds: what comes after is another question. It finds its place by the headers of a few files, however long the record is.
- Every question is also answered with what may hide something from it: `lost`, a hole in the numbers (a damaged part of the record; as `lost` without a count), a start after a hard stop, unreadable lines and events counted together. Otherwise "nothing there" says too much.
- `--kind deleted` also finds what a rename made disappear: a file that was replaced, and one that the SMB bridge moved into its bin.
- Reading is an event of its own (`record_read`), once for all pages of one question within ten minutes. It says what was asked, but not the path that was looked for.
- An event that is damaged or from a newer version is a line that says so; the list goes on.
- For the console `[audit] socket`, with group `nerofs-audit`, a reading place and connections of its own. It answers `GET /v1/audit` (which datasets, and how), `GET /v1/datasets/D/audit` and `GET /v1/datasets/D/permissions` (who may open a path, ADR-0022), and
  nothing else, because it shows names of all files; the page is for owners only and asks for a fresh second factor. Each question carries `by`, the person who asks, and `by` and what was asked go into the
  record. The server gives 240 pages of at most 200 events in an hour, for all datasets together. A person's own view ("what happened in my space") is a later step.
- Names are hostile text: escaped on the terminal, text on the page, never in the system log.
- Whoever turns it on is told that the people concerned should know, and the page can say on their own view that their actions are recorded.
- Exports (syslog, OTLP) later, with ids and without names for encrypted datasets (Q2-09).

## 8. What the chain proves

It shows accidental damage, and an edit by somebody who cannot write the whole file anew. It does **not** stop root on this machine, who can write a new chain. For that the name of the record, the newest number and the hash go to the system log at each start, each end and once an hour
(`record_head`): with a copy of that log on another machine, `verify --head` shows a record that was rewritten or shortened after it. The log on the same machine is no such place, and `verify` without `--head` says that it cannot see a shortened or rewritten record. Sealing with a key that is forgotten at every step would protect what was written before somebody became root; a head kept elsewhere does the same and is simpler. An independent place through NeroNet is a later step.

## 9. Proof

- Decoder: round trip, every cut and every flipped byte of a sample; fuzz target.
- Power cut at every write and sync of the file (the crash backend of the storage tests if it fits, otherwise a list of cut images): no frame that was reported durable is lost, none is invented, the note about the missing second is there.
- NFS, real server: each event kind once, with one allowed and one refused; retransmissions once; nothing for a dataset that is not listed; names absent from the raw files of an encrypted dataset; chain good and names gone after an erase.
- `strict`: killed at random under load, every acknowledged change has its event. Full disk and unwritable directory in both modes.
- `packaging/test/blackout.py`: part `audit`.
- The same request again while the record of the first waits (`strict`). A hanging disk with 1,000 waiting calls: reads go on. 100,000 invented uids from one address: memory flat, yesterday's deletions there. An erase while events of the domain wait: no name in the files, the maps empty.
- Speed, with and without, on the same machine, five runs each: 1 MiB reads and writes, 4 KiB files created and deleted, `find` over 100,000 files. Aim: nothing above the noise for large files, at most 3 % for small files with `opened = false`.

  First numbers, 26 December 2026, cloud container with 4 cores that also runs the 8 clients, plain dataset, virtual disk with a very fast sync, median of 9 runs, microseconds for one operation (all clients together); runs of the same kind differ by up to 15 %, large writes by more:

  | | off | changes | and `opened` | `strict` |
  |---|---|---|---|---|
  | create, write 4 KiB, commit | 188.5 | 198.8 (+5 %) | 200.7 (+6 %) | 251.2 (+33 %) |
  | delete | 72.5 | 74.3 (+3 %) | 77.9 (+7 %) | 106.0 (+46 %) |
  | look up a name | 17.7 | 19.2 (+8 %) | 19.4 (+10 %) | 18.9 (+7 %) |
  | read 4 KiB | 29.7 | 27.4 | 31.3 | 28.8 |
  | write 1 MiB | 4153 | 4227 | 4258 | 3611 |
  | read 1 MiB | 657 | 660 | 650 | 645 |

  Counted in instructions (valgrind, in memory, the same mix with little data) `changes` costs 3.1 %. Large files show no difference. For small files the aim is not proven here; the lab measures it again on real disks and with a client on another machine.

## 10. Order

1. Format, writer, reader, retention, chain (`nerofs-core`, `nerofs-security`). 2. Hook in `nerofs-nfs`, `[audit]`, alerts, `nerofs-backup` knows the new table. 3. Command. 4. Socket and page.

## 11. Compared

ONTAP refuses the operation when its record cannot be stored and always waits for it [1]; Azure NetApp Files groups reads and writes of a file and calls its record "best effort", not for compliance [2]. Here the owner chooses, and the default says what it lost.

1. <https://docs.netapp.com/us-en/ontap/nas-audit/auditing-process-concept.html>
2. <https://learn.microsoft.com/en-us/azure/azure-netapp-files/manage-file-access-logs>
