# Old versions for each person, without commands

Step 3 of `plan/phase-3/WP-3-RECOVER.md`: a person sees their own folder as it was on a day, and brings a file or folder back with the mouse. This is the
server's part. The pages are in the web console (ADR-0022), which checks who is signed in.

## 1. Whose rights count

A request names a **share**, never a person or a number. The server acts as the one that the share makes of everybody who opens it over the network:
`all_squash`, `anon_uid`, `anon_gid`. A space (ADR-0023) is such a share.

| Rule | Why |
|---|---|
| Only shares with `all_squash`, an `anon_uid` that no other share has, and no 0 | Exactly one person is behind them, and it is never root |
| Paths begin at the top of the share; `.` and `..` lead nowhere. For a space the top is `files` | Nothing beside the share can be named |
| The top must be the same folder in the snapshot as today, by inode | The path of a closed space may belong to somebody else now |
| Which person may use which share is for the console to check, at each request | It knows who is signed in; the server does not |

## 2. What is shown, and what comes back

All of this must hold. A thing is looked up today by its inode, wherever it is now, so closing it counts also after it was moved or replaced.

| | In the snapshot | Today |
|---|---|---|
| Each folder on the way | They could enter it | The same; if it no longer exists, it was theirs |
| A folder in a list | They could look into it | The same; if it no longer exists, it was theirs |
| A file in a list, a version, and everything that comes back | It was theirs and they could read it | It is theirs and they can read it, or it no longer exists |

- What comes back was theirs and is theirs: otherwise it would use up the limit of somebody else, or return what was taken from them.
- In a folder, what is not theirs is left out and counted.
- The copy goes into the folder where the original was, if they may add to it today. If that folder is gone, they bring back the folder instead.
- All rules are checked again while the copy is made, up to the moment before it gets its name.
- The rest is as in `WP-3-RECOVER.md`: nothing is replaced, the copy is never more open than the original, one recovery at a time.
- Folders named `.nerosmb-deleted` and `.nerosmb-streams` are nowhere: not in a list, by path, or in a folder that comes back, however deep. The SMB bridge
  keeps there what its users delete, under the one number of the share, so the rights do not say whose it is. The server's log says that they were left out.
- What does not exist, what is not for them and what the socket does not answer for get the same answer. Nothing is claimed about how long it takes.

## 3. The channel

`[admin] versions_socket`, off by default, with a directory and group of its own. `versions_shares` lists the shares, or `"spaces"` for all of them. The requests are
in `nerofs-api/src/my.rs`. The socket answers nothing else: no status, no snapshots to take or delete, no content of files.

- 60 recoveries an hour for each share, from the first moment after a start: the hour after a power cut is when people look for what they lost.

  Until 27 December 2026 there were 6, and none in the first hour after a start, because the server did not know how many there had been. That number protected little: one of the 6 could
  be the whole share. What a page that somebody took over could use up is limited for each copy instead, and nothing has to be remembered: one recovery at a time in a dataset, the
  limit of the person, and a hundredth of the room for files (4 GiB at most) that a copy for a person never touches.
  The 60 only keep a program that asks again and again from filling a folder with names; a restart begins them anew. Counting on disk was tried and dropped: whoever had used up their turns before
  the power cut would have had to wait, and a lost file or a wrong clock needed rules of their own.
- A recovery that is cut off leaves nothing that the person sees. What was copied lies in a closed folder, which the next recovery into the same place removes; until then it counts against their limit.
- The number of a job is random and good for its share only.
- Each recovery is in the audit log with its share, as `my_recover`.

**What a console that somebody took over could do:** see names, sizes and dates in the listed shares, also of what was deleted while snapshots or the bin of the bridge
have it, have copies made there that count against the limit of that person, and move their deleted files back to where they were. It could not read or delete a file, replace one, reach another share or open anything to anybody.

## 4. One search: `find`

People do not know whether a lost file is still in the bin of the bridge (30 days) or only in a snapshot. `GET /v1/my/SHARE/find` answers one list of both: without a
name, what was deleted; with a part of a name, also what is still there.

| Rule | Why |
|---|---|
| A row from a day follows all rules of section 2; one from the bin is reached with the person's rights, today | Nothing shows in a list, a count or `partial` that the other requests would hide |
| Only spaces have their bin in the list: `.nerosmb-deleted/NAME` below their files, with NAME from the server's own table | A space has a number of its own; in another folder the bridge can serve several people with one |
| Links are not followed, on no way | They could lead out |
| A row carries inode and change counter; both are compared under the lock of the rename | A second request, or another file with that name, moves nothing |
| From the bin a file is moved, never copied, to where it was. Missing folders are made for the person alone, and removed if the move fails | It needs no room, so it works when the limit is full |
| Nothing is replaced: a taken name gets the date in brackets | As for copies |
| A search ends after 3 seconds, 5,000 rows or 4 MiB of paths, and says `partial`; folders deeper than 100 are not followed | One large folder must not hold the server |
| One search at a time for each share, 20 a minute, and 2 in the whole server; days and folders have their own turns | Nobody keeps the others from their files |
| 60 things an hour from the bin for each share, also right after a start; from a day as in section 3 | A move writes almost nothing |

Apple devices rename a file before they delete it, and the bridge gives it a readable name within the hour. Until then it is only counted (`nameless`). The old name is not
guessed. In a share that is not a space, a file that lies in the bin is found by name in a day, but is not among what was deleted: it still exists.

## 5. Tests

`vfs/tests/my_versions.rs`: closed, moved, given away, replaced and deleted since; folders of others on the way; rights taken at every step of a recovery; another person's space
under the same path; what the bridge keeps for others. `vfs/tests/find.rs`: the list, the way back, links and forged rows, a failed move, a search that is stopped.
`nerofs-server/src/admin/my.rs` and `my/find.rs`: the socket, with a space, a listed share, one that is not listed and a dataset without snapshots. `nerofs-core/src/config.rs`: the
configurations that are refused.
