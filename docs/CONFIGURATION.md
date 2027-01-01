# NeroFS — Configuration reference

> Status: **Accepted**; schema version 1 **Implemented** (WP-1.1c); schema version 2 (zones,
> listeners, datasets, exports, rpcbind) **Implemented** (WP-MB1/MB-2, mini-beta lane). Object mode, encryption, S3 copies
> and scheduled garbage collection **Experimental** (WP-2.2c). Keys are added by the work package
> that first reads them; a key that nothing reads does not exist.

One declarative TOML file, `/etc/nerofs/nerofs.toml` by convention (`DEPLOYMENT_ARCHITECTURE.md`
§2.2). A complete example with every default is in
[`config/nerofs.example.toml`](../config/nerofs.example.toml); as shipped it opens **no** network
listener. The one thing it turns on is the local socket of [`[admin]`](#admin-optional-one).

## Rules

- **Unknown keys are errors**, at every level. A misspelt key never becomes a silently ignored
  setting.
- **`config_version` is required** and must be a top-level key (before the first `[table]`). This
  binary reads versions 1 and 2; new files declare 2. A syntactically valid file written for a
  newer schema is refused with an upgrade message before any schema check, so its new keys are not
  reported as typos.
- **Schema 1 files keep loading.** Schema 1 is exactly `config_version` and `[log]`, which are also
  schema-2 keys with the same meaning. A schema-1 file that contains `[admin]`, `[[zone]]`, `[[listener]]`, `[[export]]`,
  `[[dataset]]`, `[[key_holder]]` or `[[s3]]` is refused with "need config_version = 2".
- **`config_version` is an integer in every schema.** The version probe reads it as an integer
  before any schema check, so a binary that meets a newer schema can say "newer than this binary
  supports". A future schema may change the other keys but not the type of `config_version`.
- The file must be UTF-8 and at most 1 MiB. Errors give the line and column when the problem has
  a position. Rules that span tables (below) have no position; the message names the table and the
  item.
- Secrets are never inlined (`DEPLOYMENT_ARCHITECTURE.md` §2.2). `[[key_holder]]` and `[[s3]]` name
  files that hold secrets ("Secret files" below); no key takes a secret itself.
- Keys added to schema 2 before the first release are additive; after it, a change to an existing
  key bumps the version.

## Commands

| Command | Effect | Exit status |
|---|---|---|
| `nerofs-server check --config <path>` | Validates the file (all rules below), the dataset directories that exist and the secret files that a dataset uses, and prints `configuration is valid`. Creates nothing and uses no network. It does not open a dataset, so a changed `mode`, `encryption`, `profile` or `s3` target is found only by `serve`. Run it as the server's user | 0 valid · 1 invalid or unreadable · 2 usage error |
| `nerofs-server serve --config <path>` | Validates the file, starts logging, binds the configured listeners and serves until SIGTERM or SIGINT; then stops accepting, drains (up to 30 s, then aborts what is left) and exits 0 | 0 clean stop · 1 invalid config or the server could not start (a bind failed, no dataset opened, or no handler exists for a listener's protocol) · 2 usage error |
| `nerofs-server keygen --out <path>` | Creates the root key file of a `local-file` key holder: 64 random hex digits, mode 0600. Never overwrites. The directory must exist | 0 created · 1 the file exists or cannot be written · 2 usage error |
| `nerofs-server key-copy prepare\|save\|check\|give-up\|restore --config <path> ...` | Copies of the keys of encrypted datasets in `copy_dir` ([how to use them](OPERATIONS.md#62-the-keys-of-encrypted-datasets)). The server must be stopped, except for `check`. `save` and `restore` are used by `nerofs-backup` and print one line of JSON, which holds no key | 0 done · 1 refused or failed · 2 usage error |
| `nerofs-server switch-profile --config <path> --dataset <name> --to <profile>` | Changes the file name rules of a dataset to `posix`, `windows` or `mixed` ("Changing the profile" below). The server must be stopped | 0 switched · 1 refused, nothing changed · 2 usage error |
| `nerofs-server verify-copy --config <path>` | For restored copies only, refused for a configuration with a `[[listener]]`: opens every dataset (replaying its journal, creating none), reads the last byte of every regular file (in object mode the whole file, from `data_dir` alone: the S3 store and its credentials are not used, and data that only the store has counts as damaged), lists the first 20 files per dataset whose data is missing or short, and closes them | 0 nothing missing · 1 damage found, invalid config, or a dataset that is missing, in use or does not open · 2 usage error |

The command `nerofs` manages a running server through the socket of `[admin]`; see
[OPERATIONS.md](OPERATIONS.md#57-the-command-nerofs).

A bare `nerofs-server --config <path>` is a usage error: only `serve` starts a network service.
With no `[[listener]]` the server opens nothing, logs "no listener configured; nothing is served"
and waits for a signal. An `nfs` listener serves MOUNT v3 and NFSv3, an `rpcbind` listener the minimal portmapper; a
listener for a protocol without a handler is refused at start, exit status 1, so the server never
accepts connections it cannot serve.

## The network gate (ADR-0008)

A connection is served only if the peer's zone is bound to the listener it reached.

1. The server accepts the TCP connection and classifies the **peer address** (the address of the
   accepted socket; never a header or a claim) before it reads any byte.
2. The zone is the one whose `cidrs` contain the address; the **longest matching prefix wins**.
   An IPv4-mapped IPv6 peer (`::ffff:a.b.c.d`) is classified as `a.b.c.d`. An address that no
   prefix matches is in the zone **`unknown`**, which nothing can bind.
3. If the zone is not in the listener's `zones`, or the peer is `unknown`, the connection is closed
   at once: nothing is read, nothing is written, no protocol code runs. For NFS the zone must also
   be marked `trusted`.
4. Every decision is logged as a structured event with target `audit`, message
   `zone classification` and the fields `event` (`zone_classified`), `listener`, `peer`, `zone`,
   `trusted`, `decision` (`allow` or `deny`) and, for a deny, `reason` (`unknown_zone`,
   `zone_not_bound`, `zone_not_trusted`, or one of the `[neronet]` reasons below). An allowed peer of the `[neronet]` zone also has `person` and `device`. Allow is level `info`, deny is `warn`. The `audit` target is always written at `info` and above, whatever `log.level` is; deny events are rate limited (20 in a burst, then 10 per second) and each carries `suppressed_before`, the number of denials left out since the previous one. A connection closed at a limit is its own event: `event` `connection_limited`, `decision` `deny`, `reason` `per_peer_limit` or `listener_limit`. (This is the
   interim audit record; the hash-chained audit stream replaces it later.)
5. Only then are the per-listener connection limits checked, and the stream handed to the protocol.

Zone membership alone never grants access to data: it only decides whether a listener talks to
the peer (TM-NW-04). NFS with `AUTH_SYS` trusts the network, so any host in a trusted zone can claim
any user id; keep trusted zones to networks you control. The one exception is the `[neronet]` zone below.

## Keys (schema version 2)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `config_version` | integer | required | Schema version; `1` or `2` |
| `log.level` | `error` \| `warn` \| `info` \| `debug` \| `trace` | `info` | Most verbose level written |
| `log.format` | `text` \| `json` | `text` | Log format on standard error; `json` writes one object per line |

### `[admin]` (optional, one)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `socket` | absolute path, at most 107 bytes | required | The Unix socket the server creates for the command `nerofs` (ADR-0020). Without the table there is none |
| `view_socket` | absolute path, at most 107 bytes | none | A second socket that only shows, for the web console (ADR-0022). It answers `GET /v1/overview`, the status, the names of file spaces and the usage of each person, and refuses every other method |
| `versions_socket` | absolute path, at most 107 bytes | none | A third socket, for the web console: people see and bring back their own old versions of files (`OPERATIONS.md` 5.14). In a directory of its own |
| `versions_shares` | array of strings | empty | The shares that `versions_socket` answers for; required with it. Each is an `[[export]]` with `all_squash = true` and an `anon_uid` that no other export has. `"spaces"` stands for all spaces of `[spaces]` |

The socket is never on the network, and only uid 0 and the account the server runs as get an answer; the kernel says who
calls. Its directory must exist, belong to root or to that account, and not be writable by group or others: the packaged service
creates `/run/nerofs` with mode 0700. The server creates `<socket>.lock` beside it. Everything the socket can do, root can already do with the files of the
datasets, so it gives nobody new rights. A change made through it is logged with target `audit` as `admin_started`, then `admin_done` or `admin_failed`; a
refused caller is `admin_refused`.

Whoever may connect to `view_socket` reads the names of datasets, shares and file spaces (often the names of people), the networks they are offered to, room on the disks, alerts and who uses how much; no
file name, no file and no key. For a dataset that did not open it gives the reason, which can name a directory of the server. The permissions of its directory decide who that is: the packaged directory `/run/nerofs-view` belongs
to the group `nerofs-view`, and only the user of the console is in it. The two sockets have connections of their own, so a console that takes all of its own does not keep `nerofs` out.

Whoever may connect to `versions_socket` sees the names, sizes and dates of files in those shares, also of what was deleted while a snapshot has it, and can have copies of old versions made
there. No content of a file goes through it. The server gives each share the rights of its `anon_uid` and never those of root; which person may use which share is for the console to check.

### `[[zone]]` (repeatable, at most 64)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | 1 to 32 characters of `[a-z0-9_-]`, starting with a letter; unique; `unknown` is reserved |
| `cidrs` | array of strings | required | 1 to 256 prefixes written `address/prefix` (`192.0.2.0/24`, `2001:db8::/32`, `198.51.100.5/32`) |
| `trusted` | boolean | `false` | The admin marks the zone trusted; NFS listeners may be bound to trusted zones only |

A prefix needs its length, must have no host bits set (`192.0.2.5/24` is an error and the message
suggests `192.0.2.0/24`), may not carry an IPv6 zone id, and may not be an IPv4-mapped IPv6
network (write the IPv4 network). The same network twice in one zone is accepted; the same network
(equal prefix length) in two different zones is refused as ambiguous. A trusted zone may not contain
a `/0` prefix, or any prefix that overlaps the link-local ranges `fe80::/10` and `169.254.0.0/16` (self-assigned addresses; the arrival interface is not part of the match, so on a host with several networks any on-link neighbour could join), and all trusted zones together may not contain half of the IPv4 or of the IPv6 addresses or more. An untrusted zone may list them.

### `[[listener]]` (repeatable, at most 32)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | Same syntax as zone names; unique |
| `protocol` | `nfs`, `rpcbind`, `metrics` | required | Protocol served: `nfs` (MOUNT v3, NFSv3 from MB-2b), the minimal `rpcbind`, or `metrics` (health and metrics over HTTP, below) |
| `address` | IP address | required | Address to bind. There is no default: `0.0.0.0` and `::` are explicit choices (every peer is classified on every address) |
| `port` | integer 0-65535 | required | TCP port; `0` lets the OS choose (logged) |
| `zones` | array of zone names | required | 1 to 64 zones whose peers may connect; every name must be a `[[zone]]`; every protocol so far needs every named zone to be `trusted` |
| `max_connections` | integer 1-65536 | `256` | Most simultaneous connections on this listener |
| `max_connections_per_peer` | integer ≥ 1, ≤ `max_connections` | `16` | Most simultaneous connections from one peer address on this listener |
| `pre_auth_idle_timeout_secs` | integer 1-3600 | `30` | A connection that stays silent this long, or that a peer stops reading from, before its protocol has authenticated it is closed; once it fires, the connection stays failed |

Two listeners may not use the same address and non-zero port, nor may one use `0.0.0.0` (or `::`) and the other an address of that
family with the same port. `::` together with an IPv4 address is not refused by `check`: whether the system allows it
depends on `net.ipv6.bindv6only`, and if it does not, the start fails. Only connections that passed the gate
count against the limits, so a denied peer never uses a slot. The three limits are starting values
(`(tune)`, `MINI-BETA.md` T-L6). The idle timeout stops silent connections and peers that stop reading (reads and writes are both timed until the protocol marks the connection authenticated; the protocol must keep its own write deadline afterwards); a client that sends one
byte per interval is bounded by the protocol parser's own request limits (MB-2).

### NFS over TLS: `[listener.tls]`

Only for `protocol = "nfs"`, written directly under its `[[listener]]`. Without it NFS goes in clear text. Steps and what clients need:
[OPERATIONS.md](OPERATIONS.md), section 5.18.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `cert_file` | absolute path | required | The server's certificate, then those between it and its CA (PEM). Only root or the server's user may write to it |
| `key_file` | absolute path | required | Its private key (PEM): a secret file, `root:nerofs` with mode `0640` or the server's user with `0600`, no symlink |
| `required` | boolean | `true` | Refuse every NFS call in clear text (`AUTH_TOOWEAK`). Mounting itself (the MOUNT protocol) stays possible in clear text, because Linux clients do it that way. `false` serves both kinds |
| `client_ca_file` | absolute path | none | Only clients with a certificate of one of these CAs (PEM) get at files. Needs `required = true` |

TLS 1.3 only (RFC 9289), on the same port. `check` and the start refuse files that are missing, open to others or do not belong together. Changed
files are taken over within half a minute by new connections; if they cannot be used, the log says so and the old ones stay. Open connections go on with
what they began with, also after a CA was taken out of `client_ca_file`: restart the server to end them.

### Health and metrics: `protocol = "metrics"`

Off unless a listener names it. One more `[[listener]]` key applies to it:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `allow_remote` | boolean | `false` | Lets a `metrics` listener use an address that is not loopback; an error on any other protocol. A wildcard address (`0.0.0.0`, `::`) is refused either way |

The endpoint is plain HTTP, read-only and has **no login and no encryption**: anyone who can connect
can read it, which on a loopback address includes every local user. That is why it answers only what
the table lists: datasets appear by id (the log line `dataset opened` maps a name to its id), and it
never shows a dataset, export or file name, a path, a peer address or an error text. To read it from another
machine prefer a tunnel or a local agent to `allow_remote = true`.

| Request | Answer |
|---|---|
| `GET /healthz` | `200` while the process answers. It says nothing about the datasets |
| `GET /readyz` | `200` when every dataset accepts writes. Otherwise, or when a disk keeps giving errors, `503`, one line per reason, for example `dataset <id>: read-only (journal)`, `dataset <id>: not open`, `dataset <id>: cannot create new files` or `dataset <id>: a disk gives errors` |
| `GET /metrics` | The metrics below in OpenMetrics text format |

A dataset turns read-only when its journal, data directory or metadata engine fails or an internal check does,
and stays so until the server restarts (`read_only_format` is different: the dataset needs a newer
server). The failure shows here as soon as the server itself has noticed it. The endpoint does no disk I/O of its
own, so it cannot report a disk that broke while nothing uses it. A disk that answers reads of file data with errors
does not make the dataset read-only, because other files may be fine: once the errors repeat, `/readyz` says `a disk gives errors` and
`nerofs_alert_open` has `disk-errors`. A disk that hangs without returning an error
does not make the dataset read-only; `nerofs_alert_open` shows it as `disk-hangs` once something has waited for two minutes. While
the server stops, new connections are refused. A dataset that
does not open at the start is not served, while the others are ([what to do](OPERATIONS.md)): it shows here as `not open`
until a restart opens it, and the log gives its name and the reason. If no dataset opens the server does not start,
so then nothing answers: alert on that too.

| Metric | Labels | Meaning |
|---|---|---|
| `nerofs_dataset_writable` | `dataset` | 1 while the dataset accepts writes, else 0. **Alert on 0** |
| `nerofs_datasets_not_open` | | Datasets that did not open at the start, also those whose id cannot be read. **Alert above 0** |
| `nerofs_alert_open` | `dataset`, `code`, `severity` | 1 for each thing that needs you now, absent when it is over: the codes below. **Alert on any** whose severity is not `notice` |
| `nerofs_alert_last_look_timestamp_seconds` | | When the server last looked for alerts, 0 if never. **Alert when it is older than 5 minutes**: then an empty list means nothing |
| `nerofs_dataset_failure` | `dataset`, `cause` | 1 for each cause: `journal`, `data_plane`, `engine`, `precondition`, `read_only_format` |
| `nerofs_dataset_refuses_new_files` | `dataset` | 1 while nothing new can be created, because the data directory holds files that the metadata does not know and a new file would replace one ([what to do](OPERATIONS.md)). Noticed at the first new entry that needs a new block of ids. **Alert above 0** |
| `nerofs_dataset_journal_last_lsn`, `nerofs_dataset_journal_durable_lsn` | `dataset` | Last journal record, and the last one known to be on stable storage |
| `nerofs_dataset_journal_recovery_truncated_bytes` | `dataset` | Bytes cut from the end of the journal at the last start |
| `nerofs_dataset_read_errors_total` | `dataset` | Reads of file data that a disk answered with an error, since the start |
| `nerofs_dataset_scrub_enabled` | `dataset` | 1 while the server checks the stored data by itself (`[dataset.scrub]`) |
| `nerofs_dataset_scrub_open_damage` | `dataset` | Damaged parts that were found and are not repaired ([what to do](OPERATIONS.md), section 5.10). **Alert above 0** |
| `nerofs_dataset_scrub_findings_lost` | `dataset` | 1 while more is damaged than the server can note. **Alert on 1** |
| `nerofs_dataset_scrub_disk_silent` | `dataset` | 1 while the disk of `data_dir` answers no read of the check. **Alert on 1** |
| `nerofs_dataset_scrub_unclear` | `dataset` | Parts that could not be judged, because reads failed or gave different answers |
| `nerofs_dataset_scrub_last_complete_timestamp_seconds` | `dataset`, `check` | When the last complete check of `data`, `s3`, `s3_full`, `file_lists`, `journal`, `metadata` or `name_index` ended; absent before the first, and for what cannot be checked |
| `nerofs_dataset_scrub_read_bytes_total`, `nerofs_dataset_scrub_repaired_total` | `dataset` | Bytes read by the check (for names an estimate) and damage repaired, since the start |
| `nerofs_dataset_old_files_changed_total` | `dataset`, `change` | Files older than an hour that were `deleted`, `rewritten` or `replaced` since the start, by all users together. Only for a dataset with `[dataset.many_changes]` |
| `nerofs_dataset_snapshots` | `dataset`, `origin` | Snapshots by who took them: `manual`, `schedule`, `alarm`, `backup`, `before_restore`. Only for a dataset with a schedule |
| `nerofs_dataset_snapshot_schedule_last_success_timestamp_seconds` | `dataset` | When the schedule last did all it had to, also when nothing was due; 0 if it has not since the start. **Alert when it is older than a day**, and wait a day before you believe a 0. Hours in which the machine sleeps do not count |
| `nerofs_dataset_checkpoints_total`, `nerofs_dataset_journal_segments_retired_total` | `dataset` | Counters since the start |
| `nerofs_connections_accepted_total`, `nerofs_connections_served_total` | | Connections of all listeners before and after the network gate and limits |
| `nerofs_connections_refused_total` | `reason` | `unknown_zone`, `zone_not_allowed`, `not_vouched`, `connection_limit` |
| `nerofs_build_info` | `version` | Always 1 |

Each connection carries one request and has 10 seconds in all. The `Host` header must be an IP
address or `localhost` (a DNS name gets `421`), so that a web page cannot read the endpoint through a browser on
the same machine; configure the scraper with the address, not a host name. Each scrape is a connection
and writes the usual `zone classification` audit line. Metric names may still change before the first
release. A Prometheus rule for the cases that matter (use your own job name):

```yaml
- alert: NeroFSDatasetReadOnly
  expr: nerofs_dataset_writable == 0
- alert: NeroFSDatasetNotOpen
  expr: nerofs_datasets_not_open > 0
- alert: NeroFSRefusesNewFiles
  expr: nerofs_dataset_refuses_new_files > 0
- alert: NeroFSNeedsYou
  expr: nerofs_alert_open{severity!="notice"} > 0
- alert: NeroFSNobodyLooks
  expr: time() - nerofs_alert_last_look_timestamp_seconds > 300
  for: 1m
- alert: NeroFSDown
  expr: up{job="nerofs"} == 0
```

The codes of `nerofs_alert_open`. The log has the same lines (`alert`, `alert is over`) with the name of the dataset.

| Code | Meaning |
|---|---|
| `dataset-closed` | It did not open at the start while another one did; if none opens, the server does not start ([what to do](OPERATIONS.md)) |
| `dataset-read-only` | Its journal, data or metadata failed; `nerofs_dataset_failure` says which |
| `dataset-newer-format` | Only a newer server can change it |
| `new-files-refused` | As `nerofs_dataset_refuses_new_files` |
| `disk-hangs` | Writing or a question about free space has waited two minutes for a disk, which hangs or is extremely slow. Not noticed: a read that hangs alone, and a hang while the server recounts quotas, takes or restores a snapshot or collects garbage |
| `disk-errors` | A disk answers reads of file data, or the question about free space, with errors: again within 5 minutes, again without a good read between them, or 10 times within 15 seconds. It stays until a read succeeds, or nobody has read for an hour, and 5 minutes pass without a new error. Also when the disk answers no read of the check of the stored data, which asks again by itself. The log line `file data cannot be read` has the reason. Look at the disk and its cables, and check your backup |
| `disk-full` | A disk of the dataset has less than 2 % or 1 GiB free, whichever is less, or room for less than 1 % of its files, or so little of either that the server is about to refuse writes |
| `disk-low` | Less than 10 % or 20 GiB, whichever is less; not shown while `disk-full` is |
| `backup-late` | No backup of it that passed its drill is recent enough (the age in `/etc/nerofs/backup.env` and 6 hours more), the backups were not checked for 48 hours, or the note about them cannot be read. In the first 6 hours after a start or a sleep of the machine only if the backup is older than a week |
| `backup-incomplete` | The newest backup had to leave it out |
| `backup-unknown` | A notice: the check of the backups was never set up ([how](OPERATIONS.md)), so the server knows of none |
| `snapshots-stopped` | The snapshot schedule has not done its work for a day, or the dataset has 256 snapshots and none of them may go, which is told at once. Also when new ones are taken and only the removal of old ones is stuck. `sudo nerofs status` names the reason: full list, wrong date, no room, an unfinished erase, or the log. It ends when the schedule has done all it had to |
| `key-copy-failed` | An encrypted dataset has no copy of its keys in `copy_dir` that is sure to open: the disk is away, full or another one, the place was not prepared, or the dataset was restored. `sudo nerofs status` has the reason. The server tries again after a minute, then after longer and longer pauses up to a day. Old wrapping keys are kept meanwhile. Not raised without a `copy_dir` |
| `audit-broken` | The record of who changes what ([`[audit]`](#audit)) cannot be written. Files are served; events that no longer fit into memory are only counted. The server tries again within 15 seconds |
| `audit-stops-changes` | The same with `strict = true`: changes are answered with "try again later" until the record can be written |
| `audit-damaged` | A part of the record was damaged when the server started. Until the next start. `sudo nerofs audit verify` says what is missing |
| `audit-crowded` | So much was deleted or replaced today that the record lists only a part and counts the rest by folder and user. Until the end of the day (UTC) |
| `audit-short` | A notice: `max_size_mib` does not suffice for `keep_days` |
| `disk-worn` | A disk under the dataset says that it is failing, cannot read some of its sectors, is an SSD at the end of its life or spare memory, or has counted new errors in the last 30 days. Everything still works. `sudo nerofs-disks` says which disk and why. It ends when the disk is replaced, or after 30 days without a new error if that was all. Only if `nerofs-disks.timer` runs ([how](OPERATIONS.md)) |
| `damage-found` | The [check of the stored data](OPERATIONS.md) found damage: open for a day where the server repairs by itself, at once where repair is left to you, or more of it than fits into the list. `sudo nerofs scrub status` says what. It ends when nothing damaged is left: repaired, restored, or the file is gone |
| `repair-stopped` | So much was damaged at once that the server repairs nothing more by itself. This points at a disk, its cable, a controller or the memory |
| `check-late` | The stored data was not checked completely for twice the set interval ([`[dataset.scrub]`](#datasetscrub-optional-one-in-each-dataset)). On the first day after a start or a sleep of the machine only if it is 30 days later than that. Not while the check is off |
| `damage-repaired` | A notice, for 30 days: something was damaged, and the server repaired it |
| `store-unreachable` | The S3 store has not answered for an hour, or refuses uploads or reads (keys, bucket, certificate). Known from the requests that are made anyway: the server asks nothing extra, which could cost money. It ends with the next request that works, or when nothing needed the store for a day. The log line `failed; will retry` has the reason |
| `many-changes` | One user deleted, overwrote or replaced many older files in a short time ([`[dataset.many_changes]`](#many-changes)): a program that encrypts files, a mistake, or a big clean-up. `sudo nerofs status` says how many, which user number and which snapshots are kept. Nobody is blocked. It ends only with `sudo nerofs changes ok DATASET` ([what to do](OPERATIONS.md), section 5.19) |
| `limit-near` | A notice: a user, a group or all together have used more than 90 % of their space or number of files; it ends when nobody is above 85 %. For a space, whose deleted files count until the room is needed: less than 5 % free (10 GiB at most), until 7 % (14 GiB). Looked at every five minutes. `sudo nerofs status` says who |
| `limit-gap` | The default of [`[dataset.default_limits]`](#default-limits) leaves somebody out: a user that an export with `all_squash` gives to everybody has no own limit, or nothing could be counted |

The backup codes need the note that the backup units of the package write to `/var/lib/nerofs-backup/status.json`. The unit of the server names that
file in the environment variable `NEROFS_BACKUP_NOTE`. Without the variable these codes do not exist. `disk-worn` needs the note of `nerofs-disks` in the same way, with `NEROFS_DISK_NOTE`.

The list is looked at every 15 seconds, so when a disk fills very quickly the first refused write can come before the alert. The space alerts, `disk-hangs`, `disk-errors`, `audit-broken` and `audit-stops-changes` stay for 5 minutes after the trouble is over, so that a disk
around the limit does not report again and again. Under systemd the open alerts are kept in `/var/lib/nerofs/state/alerts.json`
(with the names of the datasets, mode 600), so a restart does not report them as new. That file can be deleted at any time.

### `[[dataset]]` (repeatable, at most 64)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | Same syntax as zone names; unique |
| `journal_dir` | absolute path | required | Journal directory (`DEPLOYMENT_ARCHITECTURE.md` §2.1) |
| `metadata_dir` | absolute path | required | Metadata directory |
| `data_dir` | absolute path | required | Data directory |
| `root_uid` | integer 0-4294967294 | `0` | Owner uid applied once when the dataset is created; ignored afterwards (warned on mismatch, R-MB2-45) |
| `root_gid` | integer 0-4294967294 | `0` | Owner gid applied once when the dataset is created; ignored afterwards (warned on mismatch, R-MB2-45) |
| `root_mode` | octal string | `"0755"` | 3 or 4 octal digits (permission bits only, `0000`–`0777`) applied once when the dataset is created; ignored afterwards (R-MB2-45) |
| `profile` | `posix`, `windows`, `mixed` | `posix` | File name rules ("Changing the profile" below). Applies to both modes. Changed later only with `switch-profile`; a value that does not match the dataset stops the start |
| `mode` | `native`, `object` | `native` | How file data is stored. `native`: one host file per file. `object`: verified chunks in pack files, needed for encryption and S3 (**Experimental**). Fixed when the dataset is created |

The directories must be absolute, contain no `..`, and be pairwise separate: none may equal or lie
inside another directory of the same or another dataset. `serve` opens every dataset before it
binds a listener (creating the three directories with mode 0700, replaying the journal when the last run did not close) and closes it (journal sync, checkpoint) after the drain on SIGTERM.

#### `[dataset.scrub]` (optional, one in each `[[dataset]]`)

The server reads the stored data again, a little at a time, to find damage while a backup is still good. Without the table
the defaults apply. The command `nerofs scrub` shows the results (`OPERATIONS.md`, section 5.10).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | boolean | `true` | Check by itself. With `false` only `nerofs scrub start` begins a check |
| `interval_days` | integer 1-365 | `30` | Everything on the local disks once in this time |
| `max_mib_per_second` | integer 1-4096 | `32` | Never read faster than this. At 32, 4 TB take about 33 hours |
| `remote_interval_days` | integer 0-365 | `7` | Only with an S3 store: ask for each object whether it is there, with the right size and end. At least one request for each object. `0` is never |
| `remote_full_interval_days` | integer 0-365 | `0` | Only with an S3 store: read the objects completely. **The store may charge for it.** Never faster than 8 MiB per second. `0` is never by itself; `nerofs scrub start DATASET --s3-full` does it once |

With `mode = "native"` the journal, the metadata and the name index are checked, but **not the contents of the files**: a plain file has no
checksum to compare with. With `mode = "object"` the contents are checked too. Damage is reported. Only the
journal is put right by itself. Damage in the metadata makes the dataset read-only at once.

Peers that are IPv4-compatible (`::a.b.c.d`) or NAT64 (`64:ff9b::/96`) addresses are classified as IPv6 and so never match an IPv4 rule (fail closed).

#### Object mode keys (Experimental)

These keys need `mode = "object"`; with `native` they are refused (`encryption = false` is accepted).

| Key | Type | Default | Meaning | Change later? |
|---|---|---|---|---|
| `encryption` | boolean | `true` | Encrypts file data, names, metadata values and the content of the journal. The shape of the directory tree, name lengths rounded up to 32 bytes and the sizes of the chunks stay visible (ADR-0014 D9) | No |
| `key_holder` | string | required when encrypted | A `[[key_holder]]` name. Refused with `encryption = false` | The name may; the holder must still have the dataset's key, and nothing moves a key to another holder |
| `local_capacity_gib` | integer 1-1048576 | required | Most local space for file data, in GiB. Unused data counts until it is collected ("Space" below) | Yes |
| `chunking` | `small`, `large` | `small` | Chunk size: `small` about 256 KiB (64 KiB to 1 MiB), `large` about 4 MiB (1 to 16 MiB) | Yes, for data written afterwards |
| `gc_interval_secs` | integer 0-2592000 | `3600` | Seconds between garbage collections. `0` switches collection off, also when space is low: deleted data then never frees space | Yes |
| `gc_grace_secs` | integer 0-2592000 | `3600` | Seconds a pack that nothing uses is kept before it is deleted. A restart starts the wait again | Yes |
| `s3` | string | none | A `[[s3]]` name. The store receives a second copy of file data | It can be added at any time. It cannot be removed, or point to another store, once set ("S3 target" below) |
| `drain_interval_secs` | integer 1-2592000 | `60` | Seconds between uploads. Needs `s3` | Yes |
| `allow_unencrypted_s3` | boolean | `false` | Must be `true` to use `s3` with `encryption = false`: the store then holds readable data | Not back to `false` while `s3` is set |
| `[dataset.snapshots]` | table | none | Snapshots by schedule ("Snapshots" below) | Yes |

In both modes a dataset can also have the tables [`[dataset.many_changes]`](#many-changes) and [`[dataset.default_limits]`](#default-limits).

A change takes effect at the next start. A dataset that was created in one mode is never opened in
the other, and encryption cannot be switched on or off: make a new dataset and copy the files.

**Space.** The server refuses a write with "no space" before it accepts it, if the data, the journal
or the metadata would not fit. Accepted data is always stored. File data may use all of
`local_capacity_gib`. On the host file systems under the three directories, one sixteenth, at most
64 MiB, stays free for changes that must always work, such as removing files. Cutting a file in the middle
of a chunk stores the rest of that chunk again, so a full dataset may refuse it; removing the file
always works. To get more room, raise `local_capacity_gib` (and enlarge the volume if the host file
system is the limit) and restart.

**Garbage collection.** One thread per object dataset does the uploads and the collections. Deleted
data is noticed by one collection and removed by the first one after `gc_grace_secs`, so with the
defaults space comes back after one to two hours. A pack that is at least half unused is rewritten without
that wait. A collection also starts early, at most once a minute, when less than a
quarter of `local_capacity_gib` (at least 256 MiB, at most 8 GiB) is left. A rewrite needs room for
the new pack first and never takes the room of data that was already accepted: on a full disk it waits.
While it runs, its copy counts as used, so a nearly full dataset may refuse a write that fits a moment later.
A pack that holds a damaged chunk is left as it is, the log names it, and the rest is collected.
Local space is freed whether or not the S3 store answers. Objects in the store are collected and
rewritten by the same rules, at their own time: rewriting one uploads its used data again.
Writers wait for short steps of a collection (`USER_GUIDE.md` 13.7).

**Snapshots.** With this table right after the keys of the dataset, the server takes a snapshot in every hour in which
something changed, and removes old ones of its own. Without it, none is taken and none is removed.

```toml
[dataset.snapshots]
hourly = 24
daily = 30
weekly = 0
monthly = 0
expire = true      # optional; false: take new ones, remove none
```

- `sudo nerofs snapshot list` shows the snapshots, and `snapshot recover` brings one file or folder back from one (`OPERATIONS.md` 5.7).
- The numbers say how many hours, days, weeks and months keep their last snapshot. They count periods *that have a snapshot*: a dataset
  that changes on two days a week keeps its 30 daily ones for months. All four are required and make at most 200 together.
  With `hourly = 0` one is taken each day at most. Days, weeks and months are in UTC.
- **Only snapshots that the schedule took are ever removed**, the oldest first, at most two in an hour and none in the first hour after a
  start. The log says at the start how many the numbers do not need, so there is time to correct a wrong one.
- None is removed while `expire = false` or `gc_interval_secs = 0`, or while one is dated more than an hour in the future.
  That happens when the clock was wrong while one was taken, or when it is wrong now. The log and `sudo nerofs status` name that snapshot. If the
  clock is right now, delete it with `sudo nerofs snapshot delete`. Otherwise removal waits until that date has come, and new ones are taken until there are 256.
- **A snapshot is not a backup.** It is on the same disk. A deleted file takes up space, and can be read again by an administrator, until the last
  snapshot that has it is gone.
- With snapshots and a nearly full metadata disk, even deleting a file can be refused with "no space". **Deleting
  a snapshot still works then**, unless something else has filled that disk to the last byte: the oldest makes room most reliably. Lower numbers make room as well, but slowly: they need a restart, an hour after it the first two go, and only if removal is allowed.
- A snapshot can be late: it waits for a collection, and up to about half an hour for an upload to the S3 store before it interrupts it. If the
  store hangs, or another dataset collects in the same store, it waits longer.
- If it has not worked for a day, or there is no place for another snapshot, the alert `snapshots-stopped` says so ("Health and metrics" above).

<a id="many-changes"></a>
**Many changes at once.** With this table the server counts how many files that are older than an hour each user deletes, overwrites or
replaces. Without it, nothing is counted. It works in both modes, but only a dataset in object mode has a snapshot to keep.

```toml
[dataset.many_changes]
files = 200          # of one user in ten minutes; 10 to 1,000,000
files_a_day = 1000   # of one user in 24 hours; not below `files`, at most 1,000,000
```

- Both numbers have these defaults, so the first line alone is enough. Another key is refused.
- At one of the numbers the alert `many-changes` opens, and a snapshot from before the first of these changes is kept (`OPERATIONS.md` 5.19 says which).
- Lower numbers notice more, and also ring for a normal clean-up. They are a choice, and were not measured in real homes.
- What is open is kept in the server's own directory (`/var/lib/nerofs/state/many-changes-ID.json`), so a restart does not end it. Counting begins anew at each start.
- If you take the table away, the alert goes, but its snapshots stay kept until `sudo nerofs snapshot release`.

<a id="default-limits"></a>
**A limit for everybody.** What each user may use who has no limit of their own. Without this table such a user has none.

```toml
[dataset.default_limits]
space_gib = 100      # 1 to 1,048,576
files = 1000000      # files, folders and links
```

- One of the two is enough. It is for users, not for groups; `root` has no limit.
- `sudo nerofs quota set DATASET --user N` wins, with more or with less, for space and for files each on its own. `--space none` brings the default back.
- The server counts what people use, as after `nerofs quota on`. At the first start with this table it counts all files before it serves them. `quota off` is refused.
- Whoever has more than the default already keeps everything and cannot add to it. Another number takes effect at the next start.
- **It is fairness and no wall.** Over NFS without NeroNet a computer says itself which user it is, and can name another one. Set a limit for all together too: `--total`.
- With `all_squash` everybody is one user, and would share one person's limit. So the default leaves that user out, and the alert `limit-gap` asks for a limit for them: `--user` with the `anon_uid` of the export.
- `root` of other computers becomes `anon_uid` too (`root_squash`); if no export with `all_squash` uses that number, all of them together have one default.
- A dataset of `[spaces]` cannot have the table: each space has a limit already.

**Uploads.** They run in batches of about a minute and make way for a collection that is due. A damaged
pack is not uploaded as it is, but its readable data is. While some data has no readable copy, every
run ends with an error in the log, and the copy does not count as up to date. A failed upload or
collection is logged and tried again; it does not stop the dataset.

**S3 target.** The first start with `s3` writes the endpoint, bucket and prefix to
`<metadata_dir>/remote-target`. From then on a start with another target, or without `s3`, is
refused, because the metadata names objects in that store. This happens even if nothing was uploaded
yet: after a typing error in a dataset that has uploaded nothing, correct the `[[s3]]` table and
delete that file. If data was uploaded, delete the file only after every object was moved to the
new target. The name, region, credentials, CA and timeout of the table may change freely.

An object-mode dataset has more files in `metadata_dir`, all created by the first start: `data-plane`
(marks the mode) and, when encrypted, `keystore/` (the wrapped keys). Keys are created
only for a dataset that has never held data. If a key is missing later, the start is refused and
nothing is created in its place. The mode of a dataset never changes.

While the first start runs, `metadata_dir/first-start` marks that. If the server is stopped in between, the
next start begins again with a **new dataset id**. The first keys are not destroyed: they move to
`keystore.unused-<old id>`, and the key made for the old id stays in the key holder. An attempt that
ended before the keys were in use, for example because the key holder did not answer, leaves nothing. Both open
nothing if no file was stored; delete them only if this was not a copy of a dataset in use.

**After any restore, set `gc_interval_secs = 0`** before the first start, and keep it until the files are
checked. It also stops the snapshot schedule from removing any. If `metadata_dir` and `journal_dir` are older than `data_dir` or the bucket, the newer data looks unused, and a
collection would delete it.

A start is also refused if one of the directories looks new but another shows that the dataset was in
use: a disk is not mounted, or a restore is not complete. This applies to both modes.

#### Changing the profile

| Profile | Names |
|---|---|
| `posix` | Case-sensitive |
| `windows` | Not case-sensitive, the case is kept; names that Windows cannot represent are refused |
| `mixed` | Not case-sensitive, the case is kept; names that Windows cannot represent are allowed |

For a new dataset, set `profile` before the first start. For an existing one:

1. Stop the server.
2. Leave the old `profile` in the file and run
   `nerofs-server switch-profile --config <path> --dataset <name> --to <profile>`.
3. Set `profile` to the new value and start the server.

The switch is refused, and nothing changes, if two names in one directory differ only by case, if a
name is not valid UTF-8, or (for `windows`) if Windows cannot represent a name. The message lists up
to 10 names to rename first. The command also opens the key holders and S3 stores of the file, so
their secret files must be readable.

### `[[key_holder]]` (repeatable, at most 16; Experimental)

Where the keys that open encrypted datasets live. Several datasets may share one holder. A table
that no dataset names is not opened.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | Same syntax as zone names; unique |
| `kind` | `local-file`, `openbao` | required | A sealed file on this machine, or the transit engine of an OpenBao server. A key of the other kind is refused |

`kind = "local-file"`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `dir` | absolute path | required | Directory of the sealed key file `weks.sealed`. Created with mode 0700; must belong to the server's user with no group or other permissions, and not be a symlink. One holder per directory, one server at a time |
| `kek_file` | absolute path | required | The root key (KEK), made with `keygen`. Not inside `dir`: a copy of `dir` would carry the key that opens it. It cannot be replaced by another key: there is no key rotation yet |
| `copy_dir` | absolute path | none | Where the server keeps a sealed copy of the keys of each dataset, without which `nerofs-backup` does not save an encrypted dataset. An existing directory of the server's user with mode 0700, on another file system than `/`, every dataset, `dir` and `kek_file`, not on a network disk or behind FUSE, and made ready once with `key-copy prepare`. When it is not there, the server runs and raises `key-copy-failed`; it never makes the directory. Taking the line away does not end the copies: `key-copy give-up` does ([OPERATIONS.md](OPERATIONS.md#62-the-keys-of-encrypted-datasets)) |

`kind = "openbao"`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `url` | URL | required | `https://host[:port]`, without a path |
| `mount` | string | `transit` | Mount path of the transit engine |
| `token_file` | absolute path | required | File that holds only the access token. The server does not renew it |
| `ca_file` | absolute path | the system's CAs | PEM file. When set, these are the **only** CAs trusted for this server. Only root or the server's user may be able to change it or its directories |
| `allow_insecure_http_lab` | boolean | `false` | Accepts an `http://` URL. For a lab only: keys and token cross the network in clear |

The server offers the post-quantum key exchange `X25519MLKEM768` first. An OpenBao server that does not know it
is still used, with a classical exchange: someone who records that traffic could read the data keys in it
if quantum computers become able to break it. The debug log names the exchange that was used.

OpenBao must be reachable at every start; after it, the keys stay in memory. The key of a dataset is
`nerofs-wek-<dataset id>-1`. The first start of a dataset reads and creates it
(`<mount>/keys/<key>`) and uses `<mount>/encrypt/<key>` and
`<mount>/decrypt/<key>`; later starts use only `decrypt`. The server never deletes the key of a dataset that
was opened once. If a first start creates a key and then cannot use it, it tries to delete that new key;
without the right to do so the unused key stays. If the key of a dataset is deleted in OpenBao, the dataset is
lost. The server does not set `deletion_allowed`, so OpenBao refuses a deletion until an administrator
allows it.

`dir`, `kek_file`, `copy_dir`, `token_file` and the `ca_file` of OpenBao must be outside every dataset directory
and contain no `..`. With `local-file`, someone who takes the whole machine has both the data and the
key; it protects a disk or a backup that does not hold `kek_file`.

### `[[s3]]` (repeatable, at most 16; Experimental)

An S3-compatible object store. Datasets that share a table take turns: uploads and collections of
one wait for the other.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | Same syntax as zone names; unique |
| `endpoint` | URL | required | `https://…`, without user information, query or fragment |
| `bucket` | string | required | Bucket name, no `/`. The bucket must exist |
| `region` | string | `us-east-1` | Region |
| `prefix` | string | empty | Key prefix inside the bucket, no empty or `..` part |
| `credentials_file` | absolute path | required | Credentials file (format below). Outside every dataset directory, no `..` |
| `ca_file` | absolute path | none | PEM file with the CA of a private store. When set, these are the **only** CAs trusted for this store. Same rule for who may change it |
| `path_style` | boolean | `true` | `true`: `endpoint/bucket/key`. `false`: `bucket.endpoint/key` |
| `request_timeout_secs` | integer 1-3600 | `30` | Longest time for one request. A stop of the server may wait that long. Keep it well below the time after which systemd kills the server (120 s in the packaged unit) |
| `allow_insecure_http_lab` | boolean | `false` | Accepts an `http://` endpoint. For a lab only |

Server certificates are always checked; there is no switch to skip it. The start does not contact the
store, so a store that is down does not stop it. A wrong bucket or credential shows only as an
`S3 upload` warning in the log, once there is something to upload.

Objects are named `<prefix>/packs/<dataset id>/<pack number>.nfro`. The credentials need to get, put
and delete objects under `<prefix>/packs/` and to list the bucket for that prefix. Do not set a
lifecycle rule that expires these objects. If the bucket keeps old versions, objects that NeroFS
deletes still use space there.

The store must support a conditional `PUT` (`If-None-Match: *`) and return ETags of at most 256 bytes. Without the
first, an upload could overwrite an object that has the same name; the server does not test for it.

**Never run two servers with the same dataset id on one bucket**, for example a cloned VM or a
restored backup next to the original. Each would delete the objects of the other. Nothing detects
this.

### Secret files

`kek_file`, `token_file` and `credentials_file` are read at start. Each must be a regular file (not a
symlink) of at most 16 KiB, in one of two forms:

| Owner | Mode | Use |
|---|---|---|
| the server's user | no group or other permissions (`0600`) | simplest |
| `root`, server runs as another user | at most `0640`, with the server's group | the service cannot change its own secrets |

Every directory on the way to the file must belong to root or the server's user and must not be writable
by group or others; above the last one, a directory with the sticky bit, such as `/tmp`, is accepted. The
file must have only one name (no hard links). `keygen` follows the same rules. A CA file is not secret,
but it decides which server is trusted: it must be a regular file of at most 1 MiB that belongs to root or the
server's user and is not writable by group or others. Anything else stops the start, and the message names the rule, never the content. Replace a token or
credentials file and restart to use the new values.

`keygen` creates the file for the user who runs it. If root runs it for a service user, hand it over:
`chown root:nerofs <path>` and `chmod 640 <path>`.

**Credentials file.** One `name = value` per line. Empty lines and lines that start with `#` are skipped.
The value is taken as written, without quotes; a comment after it would be part of it.

```text
# /etc/nerofs/secrets/offsite.s3
access_key_id = <access key id>
secret_access_key = <secret access key>
# session_token = <token>        optional, for temporary credentials; not refreshed
```

Other names, a name used twice or a missing required name are errors. The message gives the line
number, not the text.

### `[[export]]` (repeatable, at most 256)

A directory of a dataset offered to NFS clients. A client mounts `/<name>`: the export name is the
only path it can use, and a sub-directory mount is refused.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | Same syntax as zone names; unique; the client path is `/<name>` |
| `dataset` | string | required | A `[[dataset]]` name |
| `path` | string | `"/"` | Directory of the dataset that is exported: absolute, no `.` or `..`, at most 1024 bytes, each component at most 255 bytes |
| `zones` | array of zone names | required | 1 to 64 zones that see and may mount the export; each must be a trusted `[[zone]]` (AUTH_SYS trusts the network). Peers of other zones get the same answer as for an export that does not exist |
| `root_squash` | boolean | `true` | Map uid 0 and gid 0 of AUTH_SYS to the anonymous ids (and drop gid 0 from the supplementary groups) |
| `all_squash` | boolean | `false` | Map every caller to the anonymous ids, for an export where all files belong to one user |
| `require_reserved_port` | boolean | `true` | Refuse mounts and requests from source ports of 1024 and above. On a client only root can use a lower port, so an ordinary user there cannot open a connection of their own and claim another uid. Linux mounts use a reserved port by default, macOS with `resvport`. Set it to `false` only for clients that cannot, such as user-space clients or clients behind a NAT that changes ports |
| `anon_uid` | integer 1 or more | `65534` | uid of the anonymous principal (AUTH_NULL, squashed root); 0 is refused: the anonymous principal is never root |
| `anon_gid` | integer 1 or more | `65534` | gid of the anonymous principal; 0 is refused |

The export's `path` must exist when a client mounts it; otherwise the mount is refused. `check` can only tell for a dataset that does
not exist yet: it then prints a note for every path but `/`. It does not open existing datasets.

An export limits where clients can go by name, not what a handle is good for. **Moving a directory out of an export does not take it
away from clients that had it open**: they keep using it, and what is added to it later, with the rights of their uid. To
take access away, change owner or permissions of the files, or rename the export and restart, which makes all its handles stale.

`protocol = "rpcbind"` (a `[[listener]]` protocol, trusted zones only) serves a minimal rpcbind
(v2 GETPORT, v3 and v4 GETADDR) that tells a client the port of the `nfs` listener bound to its zone;
use it on port 111 only when the clients need it (a mount with `port=` and `mountport=` does not).
The `nfs` listener serves MOUNT v3 and NFSv3 (all procedures except `MKNOD`).

Two small files per dataset are created on first start in `metadata_dir`, with mode 0600, and read
on every later start: `dataset-id` (the dataset's random identity; if it is lost while other parts of the
dataset are still there, the dataset is not opened and nothing is created in its place) and `nfs-handle-keys` (up to four lines `<key id 1-255> <64 hex digits>`;
the first line signs new file handles and every line verifies; to rotate, add a line at the top).
Both files are created atomically (temporary file, sync, link, directory sync). At every start the file must be a regular file (not a symlink) owned by the user running the server, with no group or other permission bits, in a directory that group and others cannot write, and the key file must parse; otherwise the start is refused with a message naming the rule. The `export` names also give the handles their export id: two export names whose ids collide (a 1 in 4 billion chance per pair) stop the start, rename one.
Back up `dataset-id` with the metadata directory. Handles signed with a lost key are refused; `nerofs-backup restore` leaves
`nfs-handle-keys` out on purpose (`OPERATIONS.md`, section 7), and with it any keys added by rotation.

`data_dir` holds a file `.nerofs-dataset` with the id of the dataset that owns it. A start is refused when
it names another dataset, when another server process uses the directory, or when a new dataset would be
created over existing data. It is also refused when the file is missing although it was written before
(`data-dir-marked` in `metadata_dir` records that): the usual cause is a data disk that is not mounted. A
directory from an older version gets the file at its first successful start. A backup must include it. If only this file was lost (for example a
copy that skipped hidden files), first make sure that the directory is the right one, then create it again with the content of
`dataset-id` and mode 600; do not delete `data-dir-marked`. The file systems of both directories must support
hard links and, for `data_dir`, file locks; use a local file system. If all three directories are on one disk that is not
mounted, the server cannot notice: let the service wait for the mount (`RequiresMountsFor=` in systemd).

At start the server sets its umask to 077, disables memory dumps of its process, and raises its limit of
open files to the hard limit. If the log warns that the limit is too low, raise it (`LimitNOFILE` in a
systemd unit).

The NFSv3 procedures read no configuration keys of their own: the exports, zones and listeners above
decide what a client sees. The metadata directory's file system must support hard links, because the
key files and the dataset id file are created with a temporary file and a link (a file system
without them, such as some network mounts, makes the start fail with a message naming the file).
Renaming an `export` makes its old handles stale; giving a later export the old name makes those
handles valid again under the new export's policy (R-MB2-20, `PROTOCOL_COMPATIBILITY.md` 1.2.0).

### `[neronet]` (optional, one)

In one zone, the NeroNet node on this host says which person a device stands for. Every request from that device
is then theirs, with the ids given here: the uid, gid and groups the client sends are ignored, root included.
The export's `all_squash` still applies.

```toml
[[zone]]
name = "neronet"
trusted = true
cidrs = ["100.64.0.0/10"]

[neronet]
zone = "neronet"
socket = "/run/neronet/whois.sock"
interface = "nero0"

[[neronet.person]]
id = "usr-7"
uid = 1000
gid = 1000
groups = [100]
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `zone` | zone name | required | Its `nfs` and `rpcbind` listeners serve no other zone; `metrics` is not served there |
| `socket` | absolute path | required | The node's `-whois-socket`. The NeroFS account needs access (`-whois-group`); only the node's account may write to its directory, because whoever owns the socket decides who everybody is |
| `interface` | string | required | The node's tunnel. The zone's listeners accept from it only, so a source address made up on another network does not count. Linux only |
| `person.id` | string | required | The person's id in NeroNet; unique |
| `person.uid`, `person.gid` | integer | required | Their ids here; not 0. Two people cannot share a uid |
| `person.groups` | array of integers | `[]` | At most 15, none 0 |

A connection is refused, with this `reason`, when the node does not answer (`identity_no_answer`: closed socket or
6 s of silence), has not been able to confirm its list for 45 s (`identity_stale`), does not know the address
(`unknown_device`), says the device carries other machines' traffic (`device_forwards_traffic`) or stands for nobody
(`device_without_person`), or when the person is not listed here (`person_not_configured`). The metric
`nerofs_connections_refused_total` counts them as `not_vouched`.

An open connection is closed as soon as the node reports that the device is gone or stands for somebody else
(audit event `caller_withdrawn`), and after 30 s without a word from the node. Requests already being carried out
finish; nothing more is read or answered, and answers not yet delivered are thrown away. While the node's list is stale, open connections stay and new ones are
refused.

The node may start after NeroFS and restart at any time: the zone's listeners open within about 2 s of its interface
being there (with `port = 0` it must be there first). Programs on the NeroFS host itself
that use its listening address are refused in this zone.
A device is one person: whoever can use its network, any account on it, acts as them. A server or a shared device
has no person and cannot connect in this zone.

### `[spaces]` (optional, one; Experimental)

File spaces of single persons, made while the server runs (ADR-0023; how to use them: [`OPERATIONS.md`](OPERATIONS.md), section 5.11).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `dataset` | name | required | A `[[dataset]]` that is used for nothing else. No `[[export]]` may name it, and `root_uid` and `root_gid` must be 0 |
| `zones` | list of names | required | Who may mount a space: trusted zones inside `127.0.0.0/8` or `::1/128` only, for a program on this machine such as the SMB bridge |
| `max_spaces` | 1 to 1024 | required | Most spaces, closed ones included |
| `max_space_gib` | 1 to 1048576 | required | Largest limit of one space |
| `max_total_gib` | 1 to 1048576 | required | What the limits of all spaces may add up to, closed ones included |
| `first_id` | 100000 to 2000000000 | `1900000000` | The user id of the first space. Each new one gets a higher id, and none is ever used twice. The default is far from the ids that Linux and systemd give to accounts and containers |
| `shown_uid`, `shown_gid` | 1 to 4294967294, both or none | none | Whom the clients of a space are told as owner and group of its files, in place of the id of the space. Samba compares them with the user it runs as and refuses by itself what they may not do, so the SMB bridge needs its own ids here (`nerofs-smb-bridge install` prints them). They change only what is shown, not who may do what |
| `socket` | absolute path, at most 107 bytes | none | A Unix socket that can list, make and close spaces and set their limits, and nothing else. It needs `[admin]` and a directory other than those of its sockets |

**Whoever can mount a space is the person of that space, without a password.** That is why the server refuses to start when a zone holds any other address.

The server counts usage in this dataset from the start, and refuses `quota off` and limits set by hand there. A space may hold one file for each 64 KiB of its limit, and
at least 100,000. The limits bound what people see as used: snapshots, and versions of a file that only they hold, come on top. Do not give this dataset a schedule of snapshots
without watching the room on its disks.

If the dataset holds anything that the server did not make, there are no spaces, and the log and `nerofs space list` say why. The rest of the server works.

### `[audit]` (optional, one)

The record of who changes what in the files, for each dataset by itself. Off without this table. Only what comes over NFS is recorded, and the administrative changes of
the dataset. The SMB bridge comes over NFS too: a space is one person, but accounts that share a folder there are one user for the record.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `datasets` | list of names | required | The `[[dataset]]` tables that are recorded |
| `opened` | bool | `false` | Record also what is only read. It tells who looked at what, so tell the people concerned |
| `strict` | bool | `false` | A change is reported as done only when its record is on disk. While the record cannot be written, clients are told to try again later. The second and later writes of a file wait only for the record of the first, which says who and when: after a power cut their number and size can be missing. It makes many small changes slower |
| `keep_days` | 1 to 3660 | `90` | How long events are kept, if there is room |
| `max_size_mib` | 128 to 1048576 | `1024` | Largest size for each dataset: three quarters for changes, one quarter for reads and refusals. When it is full the oldest go first |
| `socket` | absolute path, at most 107 bytes | none | A socket for the web console, in a directory of its own, for example `/run/nerofs-audit/audit.sock`. It shows the record, and who may open which folder. Needs `[admin]` |

How to read it: [OPERATIONS.md](OPERATIONS.md#517-who-changed-what), section 5.17.

Whoever may connect to `socket` sees who changed what, with the names of all files in these datasets, also of deleted ones. The packaged directory `/run/nerofs-audit` belongs to the group
`nerofs-audit`, and only the user of the web console is in it. Each question has to say for whom it is asked, and that is recorded; the server gives 240 pages of 200 events in an hour,
so that somebody who took over the console does not get it all at once. The same socket tells the names, owners and permissions of folders in these datasets, one path for each question, within the same limit. Which person may read is for the console to check.

The files are in `/var/lib/nerofs/state/audit`, not in the dataset, so going back to a snapshot does not change them. That directory is the server's own (`STATE_DIRECTORY`): a server
started by hand without it refuses this table. A backup by `nerofs-backup` does not hold the record.

Reads, writes and refusals of one file by one user are recorded once at the first, then together: when nothing came for 5 minutes, or once an hour. One day never fills
more than half of the record, so the last two days are in it whatever happens: beyond a limit for each user and address, events are only counted, by folder, user and address. An export with
`all_squash` makes one user of all people, also for the record: only the address tells them apart. In an encrypted dataset the names are encrypted with keys of the dataset, and gone after an erase; users,
addresses and times stay readable. In any other dataset the names of deleted files stay in the record for `keep_days`.

### Not in schema 2 yet

Nothing is reserved at the moment: every key of schema 2 is read by code.

## The web console: `/etc/nerofs/console.toml`

A file of its own for `nerofs-console` (ADR-0022, [OPERATIONS.md](OPERATIONS.md#58-the-web-console)). Unknown keys are errors. An
example is `config/console.example.toml`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `listen` | address and port | required | Where the page listens, TLS 1.3 only |
| `hosts` | names or addresses, without a port | required, at least one | What people type in the browser. A request for any other name is refused, which stops a foreign website from reaching the page through a name of its own |
| `networks` | address prefixes | required, at least one | From where a browser may connect; anybody else is closed before a byte is read. Only loopback, private, link-local and `100.64.0.0/10` (NeroNet) prefixes are accepted |
| `[public]` `host` | a name such as `nerofs.example.org` | none | Opens a second door for this name, behind a Cloudflare tunnel ([OPERATIONS.md](OPERATIONS.md#59-the-web-console-on-a-public-name)). It must not be in `hosts` too |
| `[public]` `socket` | absolute path | `/run/nerofs-public/console.sock` | Where the tunnel connects. The directory belongs to the user that runs the page, and only its group may enter |
| `[login]` `issuer` | `https://` address | none | A shared sign-in such as NeroID, letter by letter as it names itself. It counts once an owner has accepted its keys in the page ([OPERATIONS.md](OPERATIONS.md#513-the-web-console-with-a-shared-sign-in)) |
| `[login]` `page` | `https://name:port` | required in `[login]` | The address of this page to which the browser comes back; its name must be in `hosts`. The shared sign-in has to know it as `page` followed by `/oidc/callback` |
| `[login]` `client_id` | name | `nerofs` | The name of this page there |
| `[login]` `secret_file` | absolute path | `/etc/nerofs/console-login.secret` | The secret that it gave us. Refused if everybody on the machine can read it |
| `[login]` `ca_file` | absolute path | `/etc/ssl/certs/ca-certificates.crt` | The authorities whose certificates count for it |
| `[login]` `server` | address and port | from the name | Where to connect, without asking a name server. The certificate must still be for the name |
| `[login]` `name` | text | `NeroID` | How the page calls it |
| `server` | absolute path | `/run/nerofs-view/view.sock` | The `view_socket` of the server |
| `files` | `smb://host/share` | none | Where people open their files over SMB. Whoever sees only their own space is told how |
| `deleted_days` | days, at least 1 | none | Set it, with `files`, if the SMB bridge keeps deleted files ([SMB_BRIDGE.md](SMB_BRIDGE.md#files-you-deleted)): 30, or what you gave to `keep-deleted`. People are then told where to find what they deleted. The page cannot know it by itself |
| `versions` | absolute path | none | The `versions_socket` of the server. Whoever sees only their own space can then look at earlier versions of their files and bring them back ([OPERATIONS.md](OPERATIONS.md#58-the-web-console)) |
| `audit` | absolute path | none | The `socket` of `[audit]` of the server. Owners can then see who made, changed or deleted what, after their password and a new code ([OPERATIONS.md](OPERATIONS.md#517-who-changed-what)) |
| `state_dir` | absolute path | `/var/lib/nerofs-console` | Accounts, the log, the certificate and 400 days of history. It must belong to the user that runs the page, mode 0700 |
| `certificate`, `key` | paths to PEM files | none | A certificate that browsers trust already. Without them the page makes its own |
| `time_zone` | name such as `Europe/Rome` | that of the system | The clock of the page |
| `language` | `"en"` or `"it"` | `"en"` | For a browser that asks for neither, until somebody chooses one in the page |
| `[names]` | uid = name | none | Names of the people; without one the page shows the number |
