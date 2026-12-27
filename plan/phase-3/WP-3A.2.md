# WP-3A.2: operator commands

> Status: step A **Implemented** (2026-12-23), of step B `snapshot list, create, delete` (2026-12-24, section 9), the rest **Proposed**. Decision record: `docs/adr/0020-local-admin-channel.md`.
> Code facts are from `main` at `491f808`. An independent review (2026-12-23) found the design sound for step A after the changes that are now in
> the text; steps B to D have the open points of section 6 to settle first.

## 1. Goal

An owner can see and change what Phase 2 built, on a running server, without writing Rust. One small program, `nerofs`,
talks to the server over a local socket. The page for the owner (item 8 of `../ROADMAP-REVIEW-2026-12.md`) will use the same
socket later.

**What worked on `main` when this began.** The server opened every dataset as plain files, without encryption. (Object mode, encryption, snapshots by schedule and garbage collection by itself have come since.) So:

| Feature | Can be offered now? | Why |
|---|---|---|
| Status, space, quotas | Yes | Work on plain files |
| Snapshots, garbage collection | No | They need object mode, which no configuration key turns on yet |
| Erase of a directory | No | It needs object mode, encryption and a key store |
| Scrub | Yes, since step 1 of `WP-3-SCRUB.md` | Repair of file data and the list of damaged files come with its later steps |

A command that cannot work is not offered. `nerofs erase` and `gc` answer with one sentence that says why and
what to use instead, exit status 1, and are not in the help text.

## 2. Steps

| Step | Content | Needs |
|---|---|---|
| **A** (this work package's first pull request) | The channel, `status`, `quota` | Nothing |
| B | `snapshot list, create, delete` (done); `verify, space`; `gc run` | Object mode in the server |
| B2 | `snapshot versions, files, recover`: one file or folder back (done, `WP-3-RECOVER.md`) | B |
| C | `snapshot restore` | B, and a dataset that can leave and rejoin the exports while the server runs (3A.8, item 2) |
| D | `erase protect, list, request, cancel, receipt`, and the task that calls `advance_erases` | Encryption and a key store in the server; the purge of WP-2.5d |
| E | `scrub`, `repair` | WP-2.5b. Its plan is `WP-3-SCRUB.md` |

Each step is its own pull request with tests on a real dataset and a running server.

## 3. The channel

- **A Unix socket, never the network.** `[admin] socket = "/run/nerofs/admin.sock"`. Without the table there is no socket. The
  packaged configuration has it; a file from an older package does not, and `nerofs` then prints the lines to add.
- **Who may use it.** The kernel says who is calling (`SO_PEERCRED`), nothing the caller sends is believed. Allowed: uid 0 and the
  account the server runs as, which can read and change the dataset files anyway. Everybody else gets `403` and an audit
  line. The socket has mode 0600 in a directory of mode 0700, so this check is the second one.
- **No admin group yet.** The server account cannot give the socket to a group it is not in. `sudo` covers one owner. The page
  for the owner will need its own account; it gets a role of its own then, not the rights of root.
- **HTTP/1.1 with JSON, below `/v1/`.** hyper and serde are in the build already, any tool can speak it
  (`curl --unix-socket`), and the later page needs no translation. One request per connection, no keep-alive.
- **Limits.** 16 connections, and 16 more that only hear "too busy"; 64 KiB of body and 8 KiB of head; 10 seconds to send the request; 60 seconds in all, reading the answer
  included. Work that may take longer is a job (section 4), so no connection waits for it.
- **The socket file.** At start: the directory must belong to root or to the server account and must not be writable by group
  or others. The server holds a lock on `<socket>.lock` as long as it runs. With the lock, a socket that is already there is left over from a
  crash and is replaced; without it, another server is running and the start stops. A file that is not a socket is never removed.
- **What it does to the shares.** Requests run on the blocking pool, not on the network threads. Reading is harmless. **Counting a dataset to turn
  quotas on, or to repair the counters, holds back every write of that dataset until it is done** (`Vfs::set_quota_accounting`). A client that has
  8 writes waiting gets no answer to its reads either, and 64 waiting calls stop every share, because that is what the NFS side
  allows at once. `nerofs` says so and asks before it starts. `quota check` counts without holding writes back. A count that does not stop
  writes is work in the engine, for later.
- **Stopping.** New requests are refused. The stop waits up to 30 seconds for running work, beside the drain of the NFS connections. If a count still
  runs then, the process ends without closing that dataset, exit status 1, and the journal is replayed at the next start, as after a crash. Nothing
  acknowledged is lost, and accounting is then either on with correct counters or still off.

## 4. Requests of step A

| Request | Does |
|---|---|
| `GET /v1/status` | Server version, uptime; per dataset: name, id, writable or the causes why not (also that it did not open), size and free space, quota accounting on or off, the last job, and the open alerts with what to do (`ALERTS.md`) |
| `GET /v1/datasets/{name}/quotas?after=&limit=` | Usage and limits, in pages of at most 1,000 |
| `GET /v1/datasets/{name}/quotas/{subject}` | One subject: `dataset`, `user-1000` or `group-1000` |
| `PATCH /v1/datasets/{name}/quotas/{subject}` | Sets limits. A field that is absent stays as it is, `null` removes the limit. The answer has the limits before and after |
| `PUT /v1/datasets/{name}/quota-accounting` | `{"enabled": true}` counts the dataset and turns accounting on; `false` turns it off, refused while limits exist. No change: `200`. Else a job |
| `POST /v1/datasets/{name}/quota-repair` | Counts again and replaces the counters. A job |
| `POST /v1/datasets/{name}/quota-check` | Recounts, reports differences, changes nothing. A job |
| `GET /v1/datasets/{name}/jobs/{id}` | A job: `running`, `done` with its result, or `failed` with an error |

- Unknown fields, unknown query parameters and wrong types are errors. Nothing is guessed.
- An error is `{"error": {"code", "message", "next_step", "request_id"}}`. `code` is stable, `next_step` is a plain sentence that says
  what to do, `request_id` is the one in the log.
- **Sizes in bytes are strings of decimal digits.** Usage may exceed 64 bits (sparse files), and a browser rounds JSON numbers above 2^53 without a word.
- **One piece of work at a time per dataset.** A second change or check is refused with `busy` at once instead of waiting silently. Reading always works.
- **Work belongs to the server, not to the connection.** A job answers `202` with its id and goes on when the caller leaves. The thread that does
  the work also releases the dataset and writes the audit line. The server remembers the last 16 jobs of each dataset, in memory only.
- `status` never waits for a disk that hangs: the health comes from memory, and the space is left out if it does not arrive within
  5 seconds. Only one such question per dataset is ever outstanding; everybody who asks meanwhile gets its answer.

**Audit.** Every change writes two lines with target `audit`, one before it starts and one with the result: request id, uid and pid
of the caller, action, dataset, subject and values. A line without its partner means that the server died in between. Refused callers are logged with
a rate limit. Reads are not logged, because a page will ask for the status every few seconds.

## 5. The command

```text
nerofs status [DATASET]
nerofs quota list DATASET
nerofs quota show DATASET (--total | --user UID | --group GID)
nerofs quota on|off|check|repair DATASET
nerofs quota set DATASET (--total | --user UID | --group GID) [--space SIZE|none] [--files N|none]
```

- Options for all: `--output json`, `--socket PATH`. Exit status: 0 done, 1 refused or failed, 2 wrong usage, 3 the server cannot be
  reached, 4 a check found something wrong or a dataset does not accept writes. Scripts can rely on these.
- `on` and `repair` say that writes wait, and ask; a script passes `--yes`. Nothing is lost by them, so this is not the confirmation of section 6.
- Ctrl-C stops watching a job, not the job. `nerofs` says that.
- Without `sudo`, the socket directory refuses the caller. The text then says "run it with sudo", not "the server cannot be reached".
- With `--output json` the answer of the server goes to standard output with every field, also those `nerofs` does not know; errors have the four fields of section 4. The text form may change, the JSON only grows.
- Sizes need a unit: `500GB` is 500 x 1000^3 and `500GiB` is 500 x 1024^3. `500G` is refused with both spellings, because guessing would be
  wrong by 7 percent.
- `set` prints the limits before and after, and the command that puts the old ones back.
- Users and groups are numbers. NFSv3 clients send numbers, and a name may mean somebody else on the server.
- Text from the server is printed with control characters escaped.

## 6. Destructive actions (steps B to D)

- Delete a snapshot, restore and erase need the exact name of the thing in the request (`"confirm": "main@before-update"`) **and its id** from
  the listing, because a name can be given to something else in between. The **server** checks both, so every client is bound by it. `nerofs` asks
  the person to type the name, or takes `--confirm NAME` in a script. `--yes` does not count here.
- Before asking, `nerofs` shows what will be lost, from a `GET` of a plan: what the snapshot holds, when an erase becomes final.
- **Restore** always takes the safety snapshot; the channel has no field to skip it. The answer names it and the command that undoes
  the restore. Every chunk is read first (`deep_verify`), because the default finds missing chunks only, not damaged ones.
- **Erase** has the delay the engine already has, and `cancel` works until it ends. The receipt lists what is not proven yet, in words. Only uid 0 may
  use it, as `EraseCapability` demands. `protect` works on an empty directory only, and the help says so.
- Keys and key file contents are in no answer and no log line.

To settle before these steps:
- **B:** `run_gc` holds back writes for its whole pass, as counting does. It needs the same warning, or a GC in small pieces first.
- **C:** NFSv3 has no open files, so nobody can say how many are in use. If a restore fails after it began, `RestoreError` does not name the
  safety snapshot; the engine has to report it.
- **D:** a client can rename a directory between the plan and the request, so an erase is bound to the domain id, and the path is only shown.
  `DomainInfo` has no path. File names are bytes, not text: JSON needs a fixed encoding for them, with control characters escaped by the server.
  Two more rules: an erase is not offered for a directory that the SMB bridge shares until it also covers the bridge's recycle bin, which lies
  outside protected directories; and a receipt that holds "until the next GC" is shown with exactly that limit.

## 7. Files

New: `crates/nerofs-api` (the JSON types and a small client; its first content), `crates/nerofs-server/src/admin.rs` (socket, check of the
caller, requests), `crates/nerofs-server/src/bin/nerofs.rs`. Small changes: `[admin]` in `config.rs`, one method in `datasets.rs`, one in
`nfs_stack.rs`, start and stop in `main.rs`, the systemd unit (`RuntimeDirectory=nerofs`, mode 0700), the package. `nerofs-backup` accepts
the new table as it is.

## 8. Tests of step A

1. Real server process, real dataset, real `nerofs` program: turn quotas on, set a limit, write over NFS until it is refused, raise it, write again;
   restart, and the limits are still there.
2. Caller check: another uid gets `403`, writes nothing, and is in the log. Runs where the test may change its uid (root), with the socket opened up for
   it, and in the package test as a normal user without `sudo`.
3. Socket file: left-over socket replaced; second server, plain file, symlink and open directory refused; removed at stop.
4. Hostile requests: too large, too slow, half a request, unknown path, method, field and parameter, 17 connections, a caller that never reads. The
   server answers or closes, and NFS keeps working.
5. A read-only dataset: `status` says why and what to do, changes are refused, reading works.
6. During a count: a second change is `busy`, a caller that leaves changes nothing, reads and a second dataset go on. A stop during a count ends in time, and
   the dataset opens again with correct counters.
7. Repeated `quota on` does nothing. Every help line and error text, read against the actual behavior.

**Not tested, open:** the 60 second limit for a caller that never reads a long answer; an upgrade from a package without `[admin]`; a stop of the real process while a count takes longer than 30 seconds (it needs millions of files). The parts are tested: the
channel gives up in time with a dataset that hangs, and a journal that was not closed is replayed (kill tests of `nerofs-vfs`). The review of the code and what
came of it: `reports/reviews/wp-3a.2-step-a.md`.

**Done when** the tests pass in CI, the package test uses `sudo nerofs status` and a quota, `OPERATIONS.md` has a section on it, and the lab has run
it with a kernel NFS client.

## 9. Step B: snapshots

| Request | Does |
|---|---|
| `GET /v1/datasets/{name}/snapshots` | The usable snapshots, the oldest first: id, name, time, who took it, end of a hold, and whether the schedule removes it in time. Also the most there can be, and the schedule: its numbers, whether it removes any, the next one at the earliest, the last good run, what is in its way. The view socket gives it too |
| `POST /v1/datasets/{name}/snapshots` | `{"name": "before-update"}` takes one. A job |
| `POST /v1/datasets/{name}/snapshots/{id}/keep` | `{"keep": true}` keeps one of the schedule until somebody deletes it, `false` gives it back. A job; `changed` is false for one that no schedule took |
| `DELETE /v1/datasets/{name}/snapshots/{id}` | `{"confirm": "main@before-update"}` deletes it. A job |

- **The server compares id and name** (section 6): `not_confirmed` if they do not belong together, `no_such_snapshot`, `held`. A job that failed after it began ends with `outcome_unknown`: it may have been done. An id is never given twice and a
  snapshot keeps its name, so nothing can change between the comparison and the deletion.
- Ids are strings: they are positions in the journal and may exceed 2^53.
- **Names** are letters without accents, digits, `-`, `_` and `.`, at most 64, so that everybody can type them again; not `auto-`, because such a name could
  keep the schedule from taking its own at that minute. The library allows more, and `delete` takes every name that exists.
- A dataset of plain files answers `needs_object_mode` and says what to do instead.
- Both are jobs with two audit lines, one at a time per dataset, because they may wait for a collection or an upload.
- **On a nearly full disk deleting works.** The test `on_a_full_metadata_disk_a_snapshot_can_be_deleted` (ignored, needs root to mount a small file system) fills the metadata disk under
  snapshots until NFS refuses to delete files, kills the server, starts it, and deletes snapshots by command until files can be made again. In between another file takes
  the last byte: every deletion is then refused with nothing changed, and the dataset stays writable. The same is tested on the engine (`wp25c_space.rs`).
- The list shows a problem only if it still stands beside the snapshots of now, and silence only after 8 hours, because an upload may take long. It says when
  deleting brings no room back (`collects`: false with `gc_interval_secs = 0`).
- Not in it: opening a snapshot, restoring (step C), `verify`, `space`, and how much room one snapshot would free, which needs a walk over all of its rows.
