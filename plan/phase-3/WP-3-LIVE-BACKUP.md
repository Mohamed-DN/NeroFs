# WP-3 Live backup: without a stop, and only what is new

> Status: design, 27 December 2026. Part C of the backup plan (A and B: PR 83). Nothing here is on unless an administrator
> runs it. The backup with a stop stays, and stays the only way for datasets in native mode.

## 1. What an administrator should experience

1. `nerofs-backup create --live` saves the datasets in object mode while everybody goes on working. Nobody loses a connection.
2. The second backup takes only what is new, in time and in room. Each backup is complete all the same: any other can be deleted.
3. A power cut at any moment costs at most the backup that was being made. The next one goes on from the files that it had finished.
4. `verify`, `drill`, `restore` and `status` work as before, on both kinds.

## 2. The image

The server makes an *image*: directories that are a complete dataset at one moment, ready to be opened, on its own disks.

| Part | Where | What |
|---|---|---|
| metadata | `metadata_dir/backup-image/<id>/metadata` | A new `metadata.redb`, written from one read transaction, and the small files that belong to it. Never `keystore`, never `nfs-handle-keys` |
| journal | `metadata_dir/backup-image/<id>/journal` | One segment without records that starts at `X + 1` |
| data | `data_dir/.backup-image/<id>` | A hard link to every pack, and the owner file |

A pack never changes once it has its name; it is only created and removed. So a link is a copy that costs nothing.

**How, in this order.** (1) Take `drain_lock`: no garbage collection, no repair and no upload that could remove a pack. (2) `quiesce`: every
write that was answered is in the manifests and in packs, and applied, carved and data-synced are all `X`. (3) Under that guard, take the read
transaction, then let the writers go. (4) Look whether the packs have every chunk that the read transaction names, for the files of today and of
every snapshot, then link every pack in the directory. (5) Let `drain_lock` go. (6) Write the metadata from the read
transaction, page by page, then the journal. (7) Sync files and directories; only then is the image given out.

Writers wait for 2 and 3 only, as for a snapshot. Garbage collection waits for 4: one look at every manifest, and about one link for each 16 MiB.
`drain_lock` goes to whoever waited longest, so image after image keeps garbage collection waiting for one of them at most. An image that waits
for it, behind a long upload for example, ends when the server stops.

**What is missing and what is damaged.** A chunk that is only in the S3 store, or nowhere, means no image, with an error that says which. What
nobody can read by design is left out: the manifests of a domain that is sealed or erased. Damage does not keep an image away, because a backup with
one bad file is better than none. The answer then has `damaged_chunks` and `damaged_files`, as far as the check of the stored data has found
them; the image looks at no content itself.

**Why a journal that starts at `X + 1`.** A dataset whose metadata knows an LSN refuses an empty journal, and it must: that is what a lost
journal looks like. The image therefore says itself where it goes on. Nothing in the way a dataset is opened is relaxed.

**Its room.** The metadata copy needs room on the metadata disk, and a full metadata disk stops a dataset. So the server asks first whether the
file fits twice beside the reserve, and gives up in the middle when the room gets short. Beside the reserve, on both disks, stays what is promised to
writes that were answered, twice as admission counts it, and the room that writes leave to collections. What is deleted while an image exists gives its room
back only with the image.

**Its end.** The tool releases it. Otherwise: a new image of the dataset takes the place of the old one, a start of the server removes
all, and so does a thread of its own after 24 hours, or when the data or metadata disk is short of room: it looks every second, and its limit lies one
reserve above the one at which writes are refused. A write that would be refused all the same removes the image first and is tried again. What cannot be
removed is tried again each minute; nothing is removed where something is mounted. The files of people come before a backup.
The tool then finds a file missing, and that backup fails and says so.

## 3. The keys

As in part B, a backup holds no keys. After the metadata was read, the running server makes sure that `copy_dir` has a good copy of the present key
store, and hands out its fingerprint, which the same step reads back from the file of the copy. The order matters: a store that is read later knows every domain that the metadata names, as a living one or as
one that was erased. Without a good copy there is no image, as there is no backup today.

What is erased after the image was made is still in the image in sealed form. Its key is gone from the store and, after the roll, from
the copy, so it opens nowhere. Same residual as today.

## 4. The backup

`create --live` writes format 2; a tool that only knows format 1 refuses it. `journal` and `metadata` stay archives. `data` is a directory of
packs and a list with name, size and SHA-256 of each.

- **What is new.** A pack of the last finished backup is taken over by a hard link if name, size, header and footer are those of the
  image. **Never by the name alone:** a server may give the number of a removed pack to another one after a restart. The footer has the
  digest of the index, and the index names the content of each chunk.
- **Is a pack whole?** `nerofs-server verify-packs --dir DIR` reads names of packs from its standard input and answers with one JSON object,
  `{"checked": n, "damaged": [{"name", "reason"}]}`. It needs no configuration and no keys, and may run beside the server.
- **Rot.** Files shared by links rot together. Each run therefore reads a part of what it takes over again and compares it with the list,
  the ones that were not read for the longest time first, so that all of it is read in about 30 runs. A file that does not agree is
  copied anew from the server, and the older backups that have it are named. `verify` and `drill` read everything.
- **Where links do not work,** or an inode has too many, the file is copied.
- **A cut.** Each finished pack is synced and gets a line in a log before the next. The next run takes over the packs of an unfinished backup
  whose line, size, content and footer all agree.
- **Finished** is what it is today: everything synced, the manifest last, then the rename, then the sync of the directory above.
- A dataset in native mode is left out, with the reason and the way with a stop.

Not in this step: deleting old backups (`prune`), one file straight from a backup (part D), a backup over the network.

## 5. Trust

The server can still not write to the backup disk, and the backup still belongs to root. The tool reads the image with the rights of the
owner of the directories and never as root through a path that they can change; what it reads is an untrusted archive, as today.
The request is only on the administrator's socket.

Links on the same disk protect from nothing that destroys that disk, and malware with root's rights deletes a backup disk that is mounted. Both are in the guide.

## 6. Several servers one day

An image belongs to the server that made it and lies beside its dataset; nothing about it is only in memory. The job that makes it is. Another server
that opens the dataset removes the image like any start.

An older version of the server serves the dataset as before, but does not know images and removes none: what lies in `backup-image` and
`.backup-image` then keeps its room until somebody removes it, or a newer version starts.

## 7. Tests that decide

1. Writers, renames, deletes, snapshots and garbage collection go on while images are made. Each image opens and is exactly the model's state at
   one moment not before the request; every file and every snapshot reads.
2. The process killed and the power cut at every step of making an image: the dataset opens and is complete, and no image is left.
3. Everything deleted and collected after an image: the image still reads completely. Released: the room is back.
4. No room on the metadata disk before and during the copy: the image fails, the dataset goes on.
5. Encrypted: the image opens with the key copy. An erase during the image: what was erased opens nowhere, the rest does.
6. A pack number used twice with other content: copied, not linked.
7. The tool killed at every step: no finished backup is harmed, the next run succeeds and does not copy finished packs again.
8. A pack that rotted in the last backup is found by the part read again, replaced in the new one, and named.
9. Two live backups, the first deleted: the second restores and passes the drill.
10. An old tool refuses format 2 with a clear text.
