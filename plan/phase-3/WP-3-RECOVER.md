# One file or folder back from a snapshot

> Status: steps 1 and 2 **Implemented** (2026-12-24): the library (`vfs/recover.rs`), the admin channel and the command `nerofs snapshot
> versions, files, recover`. Step 3 is open. Object mode only, which is Experimental. Builds on `WP-2.5c.md`, `WP-3-SNAPSHOTS.md` and `WP-3A.2.md`.

## 1. What an owner should experience

1. "I saved over it": see which versions of a file there are, with date and size, and get one back in a minute.
2. The file of today is never touched. The old one lies beside it as `plan (2026-12-24 10.05).txt`. If the name is free, it gets its own name back.
3. A folder comes back whole, with everything in it, or not at all.
4. Nobody else notices: the dataset stays in use, and only what belongs to that file or folder is read.

This is not the restore of a whole dataset (`Vfs::restore_snapshot`), which takes everybody back and closes the dataset.

## 2. Decisions

| Question | Decision | Why |
|---|---|---|
| How it is written | With the ordinary operations of the file system, as a client would | Limits, space admission, journal, encryption and recovery hold without new rules, and there is no new record in the journal |
| Replace the file of today? | Never, and there is no option for it | A second mistake must not cost the newer version. The copy gets its name with a rename that fails when the name is taken (`rename_new`), checked under the lock of all changes |
| While it is made | In a folder `.nerofs-recovering-N` that only root can enter and that inherits nothing | Nobody sees a half copy, nor the content before its rights are set |
| After a crash or a stop | That folder stays, and the next recovery into the same place removes it, whatever it is called by then. It must belong to root, be closed, and carry the attribute `nerofs.recovering` with its own inode number, which `setxattr` refuses to everybody but root; without the attribute, it must belong to root, be empty and have such a name | A user may give a folder of theirs such a name, and may rename this one |
| Rights | Those of the original (the same inode), if it **and every folder above it** are still at their paths with the same owner, group, mode and ACL as in the snapshot. In every other case its owner only: rights were given or taken since, it was moved, deleted or replaced, or the copy goes to another folder. If it has another owner today, root only. That holds for each file and folder in a folder. A file with more than one name, where they disagree: its owner only. Looked at again before the copy appears, until nothing changes any more (five times at most). Files lose set-uid and set-gid | Somebody may have closed it since, because of what it held, or opened it for what it holds now: neither says who may read the old content. Another file that has the path today says nothing: anybody who may write to the folder can put one there. Inode numbers are never used twice, also not after the restore of a whole snapshot (`WP-2.5c.md` §7) |
| Space | Checked before anything is written, without the holes of a sparse file, which stay holes, and counts for the owner of the file from its first byte | A limit stops it early, and all is taken away again |
| Erase domains | A copy must stay in the domain of the original | Otherwise a later erase would not reach it. What was erased for good does not come back |
| Links | Never followed, neither in the path nor in the target | They lead anywhere |
| Pipes, sockets, devices | Left out, and counted | They have no content |
| The schedule | Does not remove the snapshot that is being read | It would fail near the end |
| Stopping the server | Ends the recovery at the next megabyte or file | It can take hours |

## 3. The channel

| Request | Answer |
|---|---|
| `GET /v1/datasets/D/versions?path=P` | The versions of P, the newest first; snapshots next to each other with the same one count as one |
| `GET /v1/datasets/D/snapshots/ID/folder?path=P&after=&limit=` | What a folder held |
| `POST /v1/datasets/D/snapshots/ID/recover` with `{"path": P, "to": folder}` | A job; its result says under which path the copy is |

Paths begin at the top of the dataset, not at that of a share. Every byte except plain letters, digits and `-._~` travels as `%XX`, because names need
not be text (`nerofs-api/src/path.rs`). `.` and `..` are refused.

**Only the administrator.** Names of files are private, and the socket of the owner's page has no login that says who asks. It gets neither these
answers nor the path in the result of a job.

## 4. Steps

1. The library. Done.
2. Channel and command. Done.
3. In the console, and each person for their own files: needs a person who is logged in, and `recover_path` with the rights of that person
   instead of those of root (what they may not read in the snapshot and today, they do not get).

## 5. Tests

`vfs/tests/recover.rs`: encrypted, with erase domains; stopped after every step, with and without loss of power; rights watched from inside and changed while
it runs; clients that rename or remove its work folder. `vfs/tests/wp25c_space.rs`: a full metadata disk. `nerofs-server/tests/modes.rs` and `tests/admin.rs`: by command on a running server, what
the page may not see, and stopping.
