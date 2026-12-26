# WP-3-AUDIT: who opened, changed or deleted what

Status: design, not built. Closes `TM-AC-06` and `TM-MC-06` for NFS as far as section 8 says. Basis: ADR-0014 D6 (names in the
audit record go with the erased domain), `SECURITY_ARCHITECTURE.md` section 7.

## 1. What people get

- "Who deleted this folder, and when?" answered on a page and by `nerofs audit`, for as long as the record is kept.
- The record survives a power cut. If the last second is missing, it says so itself.
- **Off by default.** Turned on, it records changes, deletions and refusals. What people only **open** is a switch of its own,
  also off: in a family it tells who looked at what, and it is the part that costs most.

```toml
[audit]
datasets = ["family"]      # which ones; required
opened = false             # also record what is only opened
strict = false             # section 5
keep_days = 90
max_size_mib = 1024        # for each dataset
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

Each has a number without gaps, the time, the dataset, the export, uid and gid **after** squashing, the address of the client, and
the device when NeroNet names it.

NFSv3 has no "open". The first READ of a file stands for it, and a client that answers from its own memory shows nothing. The
page says "read", not "opened". A client's uid is what the client claims, as everywhere with `AUTH_SYS`: **the record is as good as the export's
rules**, and it shows the address beside the uid for that reason. With the SMB bridge a space is one person, but in a folder that several accounts share
all have one uid: there the record says "SMB bridge", not who. A second source inside the bridge is a later step. The bridge moves
deleted files into its bin, which arrives here as a rename; it is shown as "deleted".

## 3. Where it is made

`nerofs-nfs` calls a trait `FileAudit` after the VFS has answered and before the reply goes out, only for datasets that are
recorded. For the others the cost is one branch. `Dataset::unlink`, `rmdir` and `rename` return the inode that went, so that no second lookup races with
them. Repeated requests answered from the duplicate request cache are not recorded twice.

The call only puts the event into a queue in memory (bounded, 65,536 events). A thread for each dataset takes them, finds the path, seals the names, writes a frame and syncs
it, at the latest after one second. A full queue never holds up a client unless `strict` is on: events are counted by kind, and the
count is the next thing written.

**Path.** NFS gives the inode of the folder and one name. The thread keeps folder → (parent, name) for up to 65,536 folders and as many
files, learned from LOOKUP, MKDIR, CREATE and RENAME. A folder that it does not know is looked up in its parent, at most 10,000 entries; then the
record has the inode and the name alone and says that the path is not known. The path is the one at the time of the event.

## 4. On disk

`/var/lib/nerofs/state/audit/<dataset id>/<number>.nfal`, mode 0600, directory 0700. Not inside the dataset: going back to a snapshot or restoring a backup must not take back the record of it.

- A segment starts with magic, version, dataset, its number and the last hash of the segment before. A new one begins each day and at 64 MiB.
- A frame is `length ‖ payload ‖ BLAKE3(label ‖ hash before ‖ length ‖ payload)`: one frame for each sync, up to 1 MiB, with many events. The hash serves as checksum and as chain.
- New files: write, sync, sync the directory, as everywhere (`TM-CX`). The write position moves only after the sync.
- **Start.** The last segment is read. An unfinished frame at its end is what a power cut leaves: it is cut off, and if there was no orderly end, the next event says "ended without
  notice, up to N seconds before may be missing". Damage anywhere else is no such trace: nothing is changed or removed, a new segment begins with a note, and the alert
  `audit-damaged` is raised.
- **Names.** In an encrypted dataset names and paths are sealed under a key derived from the erase domain of the folder (`nerofs-domain-audit-v1`, random nonce, dataset, domain and
  event number in the associated data), padded to 32 bytes. A nested domain is erased with its outer one, so the innermost is enough. After an erase the chain still verifies and the names are gone (`erase_audit_chain_verifies`).
  If the key is gone when the event is written, the name is left out. In a dataset without encryption they are plain, like its metadata.
  Uid, address, times, sizes and inodes are readable in both cases.
- `nerofs-core` gets the decoder with bounds on every length, and a fuzz target.

## 5. When it cannot be written

- Normal: files are served, the alert `audit-broken` is raised, the lost events are counted and the count is written once it works again. The record never uses the reserve of its file system (1/16, at most 64 MiB).
- `strict = true`: the reply to a client waits until its event is on disk, so **whatever a client was told is done has a record**. Waiting requests share one sync. If the record cannot be written, everything that would be recorded is
  answered with "try again later" *before* it is done. The change that was running at that moment is done and its client hears an error. The opposite gap stays open and is written in the guide: a change that a power cut hit between the VFS and the record exists without a
  record, and its client never got an answer.
- A disk of the record that hangs must not hold up the end of the server: the thread is left behind after 5 seconds with a line in the log. (Same lesson as with the key copies: a thread in a hung call keeps the process; the system disk hanging stops far more than NeroFS, so no process of its own here.)

## 6. Growing, and hiding by noise

Whole segments are removed when older than `keep_days`, or the oldest when `max_size_mib` is reached; the chain says which, and the first segment that is left names the hash before it. If the size bites before the days,
the page and `status` say how far back the record goes.

Somebody who wants to hide a deletion could make millions of events. So one uid gets at most 1/8 of `max_size_mib` in a day in full detail. Beyond it, its events are counted by folder and kind, with the first and the last name, once a minute.

## 7. Reading

- `nerofs audit list DATASET [--since] [--until] [--path] [--user] [--kind] [--deleted]`, `nerofs audit verify [--head N:HASH]`. Local admin socket, root only, paged, bounded in time.
- For the console a socket of its own with group `nerofs-audit`, read-only, because it shows names of all files; only for owners. Each reading by a person is recorded, one for each person and hour. The page comes with the console's next set. A person's own view ("what happened in my space") is a later step.
- Exports (syslog, OTLP) later, with ids and without names for encrypted datasets (Q2-09).

## 8. What the chain proves

It shows accidental damage, and an edit by somebody who cannot write the whole file anew. It does **not** stop root on this machine, who can write a new chain. For that the newest number and hash go to the system log at each start, each end and once an hour
(`audit head`): with a log on another machine, `verify --head` shows a record that was rewritten or shortened after it. Signed checkpoints with a key on the same machine would add nothing against root and are left out. An independent place through NeroNet is a later step.

## 9. Proof

- Decoder: round trip, every cut and every flipped byte of a sample; fuzz target.
- Power cut at every write and sync of the file (the crash backend of the storage tests if it fits, otherwise a list of cut images): no frame that was reported durable is lost, none is invented, the note about the missing second is there.
- NFS, real server: each event kind once, with one allowed and one refused; retransmissions once; nothing for a dataset that is not listed; names absent from the raw files of an encrypted dataset; chain good and names gone after an erase.
- `strict`: killed at random under load, every acknowledged change has its event. Full disk and unwritable directory in both modes.
- `packaging/test/blackout.py`: part `audit`.
- Speed, with and without, on the same machine, five runs each: 1 MiB reads and writes, 4 KiB files created and deleted, `find` over 100,000 files. Aim: nothing above the noise for large files, at most 3 % for small files with `opened = false`. The measured numbers go here, whatever they are.

## 10. Order

1. Format, writer, reader, retention, chain (`nerofs-core`, `nerofs-security`). 2. Hook in `nerofs-nfs`, `[audit]`, alerts, `nerofs-backup` knows the new table. 3. Command. 4. Socket and page.

## 11. Compared

ONTAP refuses the operation when its record cannot be stored and always waits for it [1]; Azure NetApp Files groups reads and writes of a file and calls its record "best effort", not for compliance [2]. Here the owner chooses, and the default says what it lost.

1. <https://docs.netapp.com/us-en/ontap/nas-audit/auditing-process-concept.html>
2. <https://learn.microsoft.com/en-us/azure/azure-netapp-files/manage-file-access-logs>
