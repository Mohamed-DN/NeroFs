# NeroFS — Configuration reference

> Status: **Accepted**; schema version 1 **Implemented** (WP-1.1c); schema version 2 (zones,
> listeners, datasets) **Implemented** (WP-MB1, mini-beta lane). Keys are added by the work package
> that first reads them; a key that nothing reads does not exist.

One declarative TOML file, `/etc/nerofs/nerofs.toml` by convention (`DEPLOYMENT_ARCHITECTURE.md`
§2.2). A complete example with every default is in
[`config/nerofs.example.toml`](../config/nerofs.example.toml); as shipped it opens **no** network
listener.

## Rules

- **Unknown keys are errors**, at every level. A misspelt key never becomes a silently ignored
  setting.
- **`config_version` is required** and must be a top-level key (before the first `[table]`). This
  binary reads versions 1 and 2; new files declare 2. A syntactically valid file written for a
  newer schema is refused with an upgrade message before any schema check, so its new keys are not
  reported as typos.
- **Schema 1 files keep loading.** Schema 1 is exactly `config_version` and `[log]`, which are also
  schema-2 keys with the same meaning. A schema-1 file that contains `[[zone]]`, `[[listener]]` or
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
| `nerofs-server serve --config <path>` | Validates the file, starts logging, binds the configured listeners and serves until SIGTERM or SIGINT; then stops accepting, drains (up to 30 s, then aborts what is left) and exits 0 | 0 clean stop · 1 invalid config or the server could not start (a bind failed, or no handler exists for a listener's protocol) · 2 usage error |

A bare `nerofs-server --config <path>` is a usage error: only `serve` starts a network service.
With no `[[listener]]` the server opens nothing, logs "no listener configured; nothing is served"
and waits for a signal. Until the NFS adapter exists (mini-beta lane MB-2) a config with an NFS
listener is refused at start, exit status 1, so the server never accepts connections it cannot
serve.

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
   `zone_not_bound`, `zone_not_trusted`). Allow is level `info`, deny is `warn`. The `audit` target is always written at `info` and above, whatever `log.level` is; deny events are rate limited (20 in a burst, then 10 per second) and each carries `suppressed_before`, the number of denials left out since the previous one. A connection closed at a limit is its own event: `event` `connection_limited`, `decision` `deny`, `reason` `per_peer_limit` or `listener_limit`. (This is the
   interim audit record; the hash-chained audit stream replaces it later.)
5. Only then are the per-listener connection limits checked, and the stream handed to the protocol.

Zone membership alone never grants access to data: it only decides whether a listener talks to
the peer (TM-NW-04). NFS with `AUTH_SYS` trusts the network, so any host in a trusted zone can claim
any user id; keep trusted zones to networks you control.

## Keys (schema version 2)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `config_version` | integer | required | Schema version; `1` or `2` |
| `log.level` | `error` \| `warn` \| `info` \| `debug` \| `trace` | `info` | Most verbose level written |
| `log.format` | `text` \| `json` | `text` | Log format on standard error; `json` writes one object per line |

### `[[zone]]` (repeatable, at most 64)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | 1 to 32 characters of `[a-z0-9_-]`, starting with a letter; unique; `unknown` is reserved |
| `cidrs` | array of strings | required | 1 to 256 prefixes written `address/prefix` (`192.168.1.0/24`, `fd00::/8`, `10.0.0.5/32`) |
| `trusted` | boolean | `false` | The admin marks the zone trusted; NFS listeners may be bound to trusted zones only |

A prefix needs its length, must have no host bits set (`192.168.1.5/24` is an error and the message
suggests `192.168.1.0/24`), may not carry an IPv6 zone id, and may not be an IPv4-mapped IPv6
network (write the IPv4 network). The same network twice in one zone is accepted; the same network
(equal prefix length) in two different zones is refused as ambiguous. A trusted zone may not contain
a `/0` prefix, or any prefix that overlaps the link-local ranges `fe80::/10` and `169.254.0.0/16` (self-assigned addresses; the arrival interface is not part of the match, so on a host with several networks any on-link neighbour could join). An untrusted zone may list them.

### `[[listener]]` (repeatable, at most 32)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | Same syntax as zone names; unique |
| `protocol` | `nfs` | required | Protocol served (only `nfs` exists) |
| `address` | IP address | required | Address to bind. There is no default: `0.0.0.0` and `::` are explicit choices (every peer is classified on every address) |
| `port` | integer 0-65535 | required | TCP port; `0` lets the OS choose (logged) |
| `zones` | array of zone names | required | 1 to 64 zones whose peers may connect; every name must be a `[[zone]]`; an NFS listener needs every named zone to be `trusted` |
| `max_connections` | integer ≥ 1 | `256` | Most simultaneous connections on this listener |
| `max_connections_per_peer` | integer ≥ 1, ≤ `max_connections` | `16` | Most simultaneous connections from one peer address on this listener (IPv6 peers are counted by their /64) |
| `pre_auth_idle_timeout_secs` | integer 1-3600 | `30` | A connection that stays silent this long, or that a peer stops reading from, before its protocol has authenticated it is closed; once it fires, the connection stays failed |

Two listeners may not use the same address and non-zero port. Only connections that passed the gate
count against the limits, so a denied peer never uses a slot. The three limits are starting values
(`(tune)`, `MINI-BETA.md` T-L6). The idle timeout stops silent connections and peers that stop reading (reads and writes are both timed until the protocol marks the connection authenticated; the protocol must keep its own write deadline afterwards); a client that sends one
byte per interval is bounded by the protocol parser's own request limits (MB-2).

### `[[dataset]]` (repeatable, at most 64)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | Same syntax as zone names; unique |
| `journal_dir` | absolute path | required | Journal directory (`DEPLOYMENT_ARCHITECTURE.md` §2.1) |
| `metadata_dir` | absolute path | required | Metadata directory |
| `data_dir` | absolute path | required | Data directory |

The directories must be absolute, contain no `..`, and be pairwise separate: none may equal or lie
inside another directory of the same or another dataset. In this release the file only declares
datasets: `serve` validates and logs them but does not open them; the NFS composition (MB-2) opens
them and closes them (journal sync, checkpoint) after the drain.

Peers that are IPv4-compatible (`::a.b.c.d`) or NAT64 (`64:ff9b::/96`) addresses are classified as IPv6 and so never match an IPv4 rule (fail closed).

### Not in schema 2 yet

`[[export]]` (which dataset paths NFS exports, with squash options) arrives with MB-2, which is the
first code to read it.
