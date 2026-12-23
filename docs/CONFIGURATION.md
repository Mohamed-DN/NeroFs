# NeroFS — Configuration reference

> Status: **Accepted**; schema version 1 **Implemented** (WP-1.1c); schema version 2 (zones,
> listeners, datasets, exports, rpcbind) **Implemented** (WP-MB1/MB-2, mini-beta lane). Keys are added by the work package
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
  schema-2 keys with the same meaning. A schema-1 file that contains `[admin]`, `[[zone]]`, `[[listener]]`, `[[export]]` or
  `[[dataset]]` is refused with "need config_version = 2".
- **`config_version` is an integer in every schema.** The version probe reads it as an integer
  before any schema check, so a binary that meets a newer schema can say "newer than this binary
  supports". A future schema may change the other keys but not the type of `config_version`.
- The file must be UTF-8 and at most 1 MiB. Errors give the line and column when the problem has
  a position. Rules that span tables (below) have no position; the message names the table and the
  item.
- Secrets are never inlined (`DEPLOYMENT_ARCHITECTURE.md` §2.2); schemas 1 and 2 have none.
- Keys added to schema 2 before the first release are additive; after it, a change to an existing
  key bumps the version.

## Commands

| Command | Effect | Exit status |
|---|---|---|
| `nerofs-server check --config <path>` | Validates the file (all rules below) and prints `configuration is valid` | 0 valid · 1 invalid or unreadable · 2 usage error |
| `nerofs-server serve --config <path>` | Validates the file, starts logging, binds the configured listeners and serves until SIGTERM or SIGINT; then stops accepting, drains (up to 30 s, then aborts what is left) and exits 0 | 0 clean stop · 1 invalid config or the server could not start (a bind failed, no dataset opened, or no handler exists for a listener's protocol) · 2 usage error |
| `nerofs-server verify-copy --config <path>` | For restored copies only, refused for a configuration with a `[[listener]]`: opens every dataset (replaying its journal, creating none), reads the last byte of every regular file, lists the first 20 files per dataset whose data is missing or short, and closes them | 0 nothing missing · 1 damage found, invalid config, or a dataset that is missing, in use or does not open · 2 usage error |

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
| `view_socket` | absolute path, at most 107 bytes | none | A second socket that only shows, for the web console (ADR-0022). It answers `GET /v1/overview`, the status and the usage of each person, and refuses every other method |

The socket is never on the network, and only uid 0 and the account the server runs as get an answer; the kernel says who
calls. Its directory must exist, belong to root or to that account, and not be writable by group or others: the packaged service
creates `/run/nerofs` with mode 0700. The server creates `<socket>.lock` beside it. Everything the socket can do, root can already do with the files of the
datasets, so it gives nobody new rights. A change made through it is logged with target `audit` as `admin_started`, then `admin_done` or `admin_failed`; a
refused caller is `admin_refused`.

Whoever may connect to `view_socket` reads the names of datasets and shares, the networks they are offered to, room on the disks, alerts and who uses how much; no
file name, no file and no key. For a dataset that did not open it gives the reason, which can name a directory of the server. The permissions of its directory decide who that is: the packaged directory `/run/nerofs-view` belongs
to the group `nerofs-view`, and only the user of the console is in it. The two sockets have connections of their own, so a console that takes all of its own does not keep `nerofs` out.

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
| `disk-errors` | A disk answers reads of file data, or the question about free space, with errors: again within 5 minutes, again without a good read between them, or 10 times within 15 seconds. It stays until a read succeeds, or nobody has read for an hour, and 5 minutes pass without a new error. The log line `file data cannot be read` has the reason. Look at the disk and its cables, and check your backup |
| `disk-full` | A disk of the dataset has less than 2 % or 1 GiB free, whichever is less, or room for less than 1 % of its files, or so little of either that the server is about to refuse writes |
| `disk-low` | Less than 10 % or 20 GiB, whichever is less; not shown while `disk-full` is |
| `backup-late` | No backup of it that passed its drill is recent enough (the age in `/etc/nerofs/backup.env` and 6 hours more), the backups were not checked for 48 hours, or the note about them cannot be read. In the first 6 hours after a start or a sleep of the machine only if the backup is older than a week |
| `backup-incomplete` | The newest backup had to leave it out |
| `backup-unknown` | A notice: the check of the backups was never set up ([how](OPERATIONS.md)), so the server knows of none |

The backup codes need the note that the backup units of the package write to `/var/lib/nerofs-backup/status.json`. The unit of the server names that
file in the environment variable `NEROFS_BACKUP_NOTE`. Without the variable these codes do not exist.

The list is looked at every 15 seconds, so when a disk fills very quickly the first refused write can come before the alert. The space alerts, `disk-hangs` and `disk-errors` stay for 5 minutes after the trouble is over, so that a disk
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

The directories must be absolute, contain no `..`, and be pairwise separate: none may equal or lie
inside another directory of the same or another dataset. `serve` opens every dataset before it
binds a listener (creating the three directories with mode 0700, replaying the journal when the last run did not close) and closes it (journal sync, checkpoint) after the drain on SIGTERM.

Peers that are IPv4-compatible (`::a.b.c.d`) or NAT64 (`64:ff9b::/96`) addresses are classified as IPv6 and so never match an IPv4 rule (fail closed).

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
| `server` | absolute path | `/run/nerofs-view/view.sock` | The `view_socket` of the server |
| `state_dir` | absolute path | `/var/lib/nerofs-console` | Accounts, the log, the certificate and 400 days of history. It must belong to the user that runs the page, mode 0700 |
| `certificate`, `key` | paths to PEM files | none | A certificate that browsers trust already. Without them the page makes its own |
| `time_zone` | name such as `Europe/Rome` | that of the system | The clock of the page |
| `language` | `"en"` or `"it"` | `"en"` | For a browser that asks for neither |
| `[names]` | uid = name | none | Names of the people; without one the page shows the number |
