# WP-MB1 — Network gate and server lifecycle

- Lane / step: mini-beta lane MB-1 (`plan/phase-2/MINI-BETA.md` §2), pulled from step 3.0 ·
  Tags: `security`
- Gates: G1, G2 (Opus reviewer), G3, G5
- Design sources: ADR-0008 (zones, deny by default), ADR-0003 (Tokio for protocol servers),
  `THREAT_MODEL.md` TM-NW-01..04 and TM-MP-02, `SECURITY_ARCHITECTURE.md` §1 and §4,
  `ARCHITECTURE.md` §6 (crate rules), `NERONET_INTEGRATION.md` §3 (the fabric seam),
  `CONFIGURATION.md`, `MINI-BETA.md` §3 threshold T-L6 and §MB-1 proposed rulings 1-5 (accepted)
- Crates: `nerofs-core` (config schema 2, `Cidr`), `nerofs-security` (edge: core only; `Fabric`,
  `StaticFabric`, `NetworkGate`), `nerofs-server` (Tokio, listeners, lifecycle)

## Goal

No listener opens without a bound zone, and no connection reaches a protocol parser before the
network gate has classified its peer address and found the zone bound to that listener. A
connection from an unbound or unknown zone is closed with zero protocol bytes read. The default
configuration opens nothing. The server starts, serves and stops (SIGTERM: stop accepting, drain,
exit 0) with bounded connection counts and a bounded pre-authentication idle time, so that MB-2
plugs the NFS adapter into a finished seam.

## Scope

| Sub-WP | Deliverable |
|---|---|
| MB1-a | `nerofs-core`: `net::Cidr` (strict parse, `contains`); config schema 2 with `[[zone]]`, `[[listener]]`, `[[dataset]]`; schema 1 files still load; `Config::validate` (all cross-table rules); decoder tests; `config_decode` fuzz target asserts the schema-2 invariants |
| MB1-b | `nerofs-security`: `Fabric` trait, `ZoneInfo`, `StaticFabric` (most specific prefix, IPv4-mapped IPv6 as IPv4, unmatched is `unknown`), `NetworkGate::admit` (binding check plus the `audit` event); property test against a naive reference over ≥ 10 000 seeded random CIDR tables |
| MB1-c | `nerofs-server`: library with `ProtocolHandler` seam, `Server::start`/`run`, listeners that classify before any read, connection limits, pre-authentication idle timeout (`ConnStream`), drain; binary `serve --config`; integration tests with a counting test handler (tests only) and a process test (SIGTERM, default config) |
| MB1-d | Docs: `CONFIGURATION.md` (schema 2), `THREAT_MODEL.md` TM-NW-01..04 and TM-MP-02 linked to tests, `config/nerofs.example.toml`, `CHANGELOG.md` Unreleased |

Out of scope: any protocol parser (MB-2), rpcbind (MB-Q1), the hash-chained audit stream (MB-Q2),
the Prometheus endpoint (MB-Q6), `NeroNetFabric` (Phase 4), TLS, per-principal policy, opening
datasets (see R-MB1-12), runtime config reload (a listener change needs a restart).

## Interfaces

```rust
// nerofs-core::net
pub struct Cidr { /* addr: IpAddr, prefix: u8 */ }
impl Cidr { pub fn parse(s: &str) -> Result<Self, CidrError>; pub fn contains(&self, ip: IpAddr) -> bool; }

// nerofs-security
pub struct ZoneInfo { pub name: Arc<str>, pub trusted: bool }   // ZoneInfo::unknown()
pub trait Fabric: Send + Sync + Debug { fn classify(&self, conn: &PeerInfo) -> ZoneInfo; }
pub struct PeerInfo { pub local: SocketAddr, pub peer: SocketAddr } // R-MB1-27
pub struct StaticFabric; // StaticFabric::new(&[ZoneConfig]) -> Result<Self, FabricError>
pub struct NetworkGate;  // NetworkGate::new(Arc<dyn Fabric>)
impl NetworkGate { pub fn admit(&self, listener: &ListenerBinding, conn: &PeerInfo) -> Admission; }
pub enum Admission { Allow(ZoneInfo), Deny { reason: DenyReason /* UnknownZone | ZoneNotBound | ZoneNotTrusted */, zone: ZoneInfo } }

// nerofs-server (library)
pub trait ProtocolHandler: Send + Sync + 'static { fn serve(&self, conn: AcceptedConnection) -> HandlerFuture; }
pub struct HandlerRegistry;                       // register(Protocol, Arc<dyn ProtocolHandler>)
pub struct Server;                                // start(&Config, HandlerRegistry, ServerOptions), run(self)
pub struct AcceptedConnection { pub stream: ConnStream, pub peer: SocketAddr, pub zone: ZoneInfo, pub listener: Arc<str>, .. }
```

## Rulings (to be logged in `plan/DECISIONS.md` as R-MB1-n)

1. **R-MB1-1: schema 2 is the written schema; schema 1 files keep loading.** `CONFIG_VERSION` is 2.
   A binary reads versions 1 and 2. A schema-1 file is exactly the schema-2 keys `config_version`
   and `[log]`, so it decodes to a schema-2 `Config` with no zones, listeners or datasets
   (`config_version` keeps the value the file declared). A schema-1 file that contains `[[zone]]`,
   `[[listener]]` or `[[dataset]]` is refused with "these tables need config_version = 2" (not
   with a bare unknown-key error). Keys added later within schema 2 are additive until the first
   release; after it, a key change bumps the version. *Why:* the only schema-1 file in existence
   is the Phase 1 example; refusing it gains nothing and breaks `check` for nobody. *Cost if wrong:*
   a one-line change to refuse version 1.
2. **R-MB1-2: keys.** `[[zone]]`: `name` (required; `[a-z][a-z0-9_-]{0,31}`; `unknown` is
   reserved), `cidrs` (required, 1..=256 CIDRs), `trusted` (default `false`). `[[listener]]`:
   `name` (same syntax; unique), `protocol` (`"nfs"`, the only value; required), `address` (an IP
   literal; required, no default), `port` (0..=65535; required; 0 means "ephemeral", logged),
   `zones` (required, 1..=64 zone names), `max_connections` (default 256),
   `max_connections_per_peer` (default 16), `pre_auth_idle_timeout_secs` (default 30, 1..=3600).
   `[[dataset]]`: `name` (same syntax; unique), `journal_dir`, `metadata_dir`, `data_dir` (absolute;
   all required). No `[[export]]`: nothing in MB-1 reads it (R-1.1-3); MB-2 adds it additively.
   Bounds: ≤ 64 zones, ≤ 32 listeners, ≤ 64 datasets. *Why:* every key is read by `check`,
   `start` or the listener loop; the limits are T-L6 values as per-listener keys so MB-4 can tune
   them without code. *Cost if wrong:* renaming a key before the first release.
3. **R-MB1-3: all cross-table rules live in `Config::validate` in core**, called by the decoder
   (so `check`, `serve` and the fuzz target share it) and again by `Server::start` (a `Config`
   built or edited in memory is not trusted). Refused: a listener with no zones; an unknown zone
   name in a listener; duplicate zone, listener or dataset names; an NFS listener bound to a zone
   that is not `trusted`; the same network (equal prefix length) listed in two different zones;
   two listeners on the same non-zero address and port; a `trusted` zone containing a `/0`
   prefix (it would trust the whole Internet); a dataset directory that is relative, shared with
   or nested inside another directory of any dataset; limits of 0 or a per-peer limit above
   `max_connections`. Errors name the table, the item and the rule. *Why:* ADR-0008 and
   MINI-BETA §MB-1 acceptance. *Cost if wrong:* a rule relaxed later without harm; a missing rule
   is a security gap, so the list errs strict.
4. **R-MB1-4: CIDR syntax is strict.** `address/prefix` with an explicit prefix, host bits zero
   (`192.168.1.5/24` is an error, not silently `192.168.1.0/24`), no IPv6 zone id, no
   IPv4-mapped IPv6 network (write the IPv4 form), prefix ≤ 32 or ≤ 128. The same network twice in
   one zone is accepted (deduplicated). *Why:* a typo that silently widens a trusted zone is a
   security bug (TM-NW-02). *Cost if wrong:* the admin writes one more character.
5. **R-MB1-5: classification.** The most specific (longest) matching prefix wins; ties are
   impossible after R-MB1-3 (equal-length equal-network entries in different zones are refused,
   also by `StaticFabric::new`). An IPv4-mapped IPv6 peer (`::ffff:a.b.c.d`) is classified as
   `a.b.c.d`. An address no prefix matches is zone `unknown`, `trusted = false`, and no listener
   can bind it (the name is reserved). IPv6 scope ids and link-local addresses: the scope id is
   ignored, `fe80::/10` is matched like any other prefix. *Cost if wrong:* a stricter scope rule
   later (additive).
6. **R-MB1-6: `Fabric` is a synchronous classification seam over an `IpAddr`.** `fn
   classify(&self, peer: IpAddr) -> ZoneInfo`. It takes the address and nothing else, so it cannot
   read the connection (this is the type-level half of "before any byte is read", R-MB1-8).
   `NeroNetFabric` (Phase 4) implements the same trait; the asynchronous adapter of
   `NERONET_INTEGRATION.md` §3 (events, advertise, device identity) is a separate, later trait
   that wraps a `Fabric`. If device identity must influence the zone, a method with a default body
   is added (additive). *Why:* MINI-BETA ruling 5, with no async or I/O in the gate. *Cost if
   wrong:* one defaulted method.
7. **R-MB1-7: where the peer address comes from.** `TcpListener::accept()` returns the stream and
   the peer address together; the loop calls `NetworkGate::admit(listener, peer.ip())` first.
   Only an `Allow` result builds an `AcceptedConnection`; a `Deny` drops the stream unread.
   No `PROXY` protocol and no header-derived address exist (TM-NW-01). The address is the
   TCP peer address of the accepted socket, never a claimed one.
8. **R-MB1-8: "zero protocol bytes parsed" is shown three ways.** (a) By construction: `classify`
   takes an `IpAddr`; the stream is wrapped and handed to a handler only after `Allow`. (b) By
   counter: the test handler counts `serve` entries and bytes read; for a denied connection whose
   client has already sent bytes both stay 0 after the server closed it, while the same client from
   a bound zone gives 1 entry and the bytes sent (positive control, so the counter is proven to
   work). (c) By the server's own counters (`GateStats`): `denied_unknown` and `denied_unbound` (which also counts a zone that is bound but not trusted) rise,
   `handled` does not. *Why:* ADR-0008 acceptance test 1. *Cost if wrong:* none known.
9. **R-MB1-9: a denied or over-limit connection is closed by dropping the socket.** No banner, no
   reply, no read (if the client had sent data the kernel sends a reset). Denials are
   `audit` events, never an answer. *Why:* nothing for an attacker to parse or fingerprint
   (TM-MP-02). *Cost if wrong:* none.
10. **R-MB1-10: limits.** Counted only for connections that passed the gate, so a denied peer
    never occupies a slot. `max_connections` per listener (256) and `max_connections_per_peer`
    per listener, counted by canonical peer IP (16); at a limit the new connection is closed at
    once and an event is logged. Both are `(tune)` values of T-L6, set by MB-4. *Cost if wrong:* a
    key default changes.
11. **R-MB1-11: pre-authentication idle timeout is enforced by the server, on the stream.**
    `ConnStream` wraps the `TcpStream`; until its owner calls `mark_authenticated()`, a read that
    stays pending longer than `pre_auth_idle_timeout_secs` fails with `TimedOut` (the timer restarts
    after every read that returns data). A handler decides what "authenticated" means (MB-2: its
    ruling). Slow-drip clients that send one byte per interval are not stopped by this alone;
    per-request size and time bounds belong to the parser (MB-2) and are listed as a residual in
    TM-MP-02. *Cost if wrong:* an additional total-time bound later (additive).
12. **R-MB1-12: lifecycle and datasets.** `Server::start` binds every listener before any
    accepts (all-or-nothing: a bind failure stops the start, nothing stays open). `run` accepts
    until shutdown is requested; then it drops the listening sockets (nothing new is accepted),
    tells handlers (`AcceptedConnection::shutdown_requested`), waits up to 30 s (constant
    `DRAIN_TIMEOUT`; `ServerOptions` overrides it in tests), aborts what is left (warn, count
    reported) and returns. `serve` maps SIGTERM and SIGINT to this and exits 0. The `[[dataset]]`
    keys are decoded and validated, but opening datasets and the checkpoint on close are done by
    the NFS composition in MB-2: it needs MB-3's VFS interface, and `run` returning after the drain
    is the point where the caller closes them (stated in the docs, and `serve` logs the configured
    datasets as "not opened by this build"). *Why:* MB-3 changes the VFS signatures in parallel;
    opening the VFS here would be rewritten. *Cost if wrong:* the dataset keys are validated before
    anything reads them (a mild breach of R-1.1-3, accepted: the lane scope lists them).
13. **R-MB1-13: no handler, no listener.** The production `main` registers no handler. A listener
    whose protocol has no registered handler makes `start` fail ("no handler for protocol nfs in
    this build"), exit 1: the server never accepts connections it cannot serve and never
    answers with a fake. The counting handler exists in the integration tests only (AGENTS.md: no
    mocks reachable from production). *Cost if wrong:* none.
14. **R-MB1-14: the default configuration opens nothing and the server still runs.** With no
    listener `serve` logs a warning ("no listener configured; nothing is served") and `Server::run` waits
    for the shutdown request like any other server (found by the process test: it first returned at
    once). Tested in process (`local_addrs` empty) and as a process (no LISTEN socket owned by
    it). *Why:* ADR-0008 acceptance test 3. *Cost if wrong:* none.
15. **R-MB1-15: command line.** `nerofs-server serve --config <path>` runs; `check --config` is
    unchanged. A bare `--config <path>` and no arguments are usage errors (exit 2) that name
    `serve`. *Why:* a bare flag should not start a network service. *Cost if wrong:* an alias.
16. **R-MB1-16: audit event.** One `tracing` event per accepted TCP connection, target `audit`,
    message `zone classification`, fields `event="zone_classified"`, `listener`, `peer` (IP only),
    `zone`, `trusted`, `decision` (`allow` | `deny`), `reason` (`unknown_zone` | `zone_not_bound` | `zone_not_trusted`, present on deny; amended by R-MB1-21, R-MB1-24, R-MB1-25). Allow is `info`, deny is `warn`. Counted as met for the lane by MINI-BETA
    MB-Q2 and re-proven when the hash-chained stream exists. The test installs a capturing layer
    and asserts the fields. *Cost if wrong:* field names change with the audit stream.
17. **R-MB1-17: wildcard binds are allowed, there is no default bind.** `address` is required
    (`0.0.0.0` and `::` are explicit choices); the gate classifies every connection on every
    address, so a wildcard bind is as safe as its zone list. TM-NW-03's "refuse a bind to a
    public interface" needs interface classification (Phase 3 `public` zone) and stays open
    there; MB-1 covers "default config opens nothing" and "unmatched peers are `unknown`". *Cost if
    wrong:* a refusal rule later.
18. **R-MB1-18: dependencies.** `tokio` 1.54.1 in `nerofs-server` with `rt-multi-thread`, `net`,
    `time`, `signal`, `sync`, `macros`, `io-util` (no default features); `tracing` in
    `nerofs-security`; no CIDR crate (`Cidr` is 80 lines and fuzzed through the decoder);
    `unsafe` none. *Cost if wrong:* swap a crate.
19. **R-MB1-19: how tests make a peer "come from a zone".** Linux loopback answers on all of
    `127.0.0.0/8`: the client socket binds `127.0.0.2` (zone `lan`), `127.0.0.3` (zone `guest`,
    untrusted), `127.0.0.4` (unmatched, `unknown`) and connects to a listener on `127.0.0.1`. No
    root, no network namespace. *Cost if wrong:* the lab runs them in a namespace.
20. **R-MB1-20: the property test.** A seeded generator (`SeededRng`, as in the VFS property
    tests) draws a table of 1..=12 CIDRs over IPv4 and IPv6 with short prefixes biased to overlap,
    then 16 peers (random, network and broadcast addresses, one past the edges, IPv4-mapped
    forms); the reference checks one bit at a time (naive) and `StaticFabric` uses masks.
    ≥ 10 000 tables; also: construction fails exactly when the reference finds an equal-network
    conflict between zones. *Cost if wrong:* more cases.

### Fix round 1 rulings (G2 review `mb1-g2.md`, controller rulings)

21. **R-MB1-21: the audit record is independent of `log.level`.** The subscriber installs a
    per-target filter: everything at `log.level`, except target `audit`, which is always written at
    `info` and above (`nerofs_server::log_targets`). Tested with the real filter and the real gate for
    levels `error` to `trace`. *Why:* until the hash-chained stream exists (MB-Q2) this event is the
    audit record; an operator quieting a noisy log must not lose it (G2 I-1). *Cost if wrong:* none.
22. **R-MB1-22: the pre-authentication timeout also bounds writes and is sticky.** While a
    connection is not authenticated, a write or flush that stays pending for
    `pre_auth_idle_timeout_secs` fails with `TimedOut` (separate timer, reset by progress), so a peer
    that stops reading is closed. Once the timeout has fired, every later read and write fails with
    `TimedOut` (a handler cannot get a fresh window by retrying). **Obligation for MB-2:** after
    authentication the seam enforces nothing; the NFS handler must keep its own write deadline per
    reply (and test it with a peer that never reads), or a stalled authenticated client holds a
    connection slot. Listed in TM-MP-02. *Cost if wrong:* none (G2 I-3, M-4).
23. **R-MB1-23: no link-local prefix in a trusted zone.** `Config::validate` refuses a trusted zone
    that contains a prefix overlapping `fe80::/10` or `169.254.0.0/16` (the prefix is inside, equal
    to, or contains the range, so `fe00::/8` and `128.0.0.0/1` are refused too); untrusted zones may
    list them. *Why:* link-local addresses are self-assigned and the arrival interface is not part of
    a CIDR match, so on a multi-homed host any on-link neighbour of any interface could join the
    trusted zone (G2 I-2). *Cost if wrong:* an admin who needs link-local NFS waits for an
    interface-aware rule (the `PeerInfo` seam, R-MB1-27, carries the data for it).
24. **R-MB1-24: deny events are rate limited, allow events are not.** A token bucket (burst 20,
    10 per second, one for the gate) limits the deny events; each logged deny carries
    `suppressed_before`, the number of denials not logged since the previous deny event. The
    decision never depends on the limiter. *Why:* a peer that connects and closes at line rate must
    not fill the log or make a log pipeline drop the allow events (G2 M-1). *Cost if wrong:* a
    suppressed denial is counted in the next event and in `GateStats`, not lost.
25. **R-MB1-25: a connection closed at a limit has its own audit event, and the per-peer
    limit is keyed by the full address.** Event: target `audit`, `event="connection_limited"`, `decision="deny"`, `reason` =
    `per_peer_limit` | `listener_limit` (the gate's earlier `allow` event for the same peer stays,
    it was classified). The per-peer limit counts the full peer address (IPv4 and IPv6; round 2 reverted an
    IPv6 /64 key, which let one /64 LAN hold only 16 connections in total). *Residual:* a host that
    owns an IPv6 /64 can rotate source addresses to exceed the per-peer limit; `max_connections`
    still bounds the listener and only trusted zones reach NFS. No new key (R-1.1-3). (G2 M-2,
    R2-I1.)
26. **R-MB1-26: accept errors.** `ConnectionAborted`, `ConnectionReset`, `Interrupted` and
    `TimedOut` belong to one dead connection: no pause. Any other error (out of descriptors or
    memory, unknown) is logged and the loop pauses 50 ms. No escalation for a persistent error
    (G2 N-7, listed, not built).
27. **R-MB1-27: `Fabric::classify` takes `&PeerInfo { local, peer }`** (both socket addresses of the
    accepted connection, IPv6 scope id included, nothing else), amending R-MB1-6; `NetworkGate::admit`
    takes the same. `StaticFabric` uses the canonical peer IP only; the local address and scope id
    are for fabrics that distinguish interfaces (NeroNet) and for a later interface-aware rule.
    `docs/NERONET_INTEGRATION.md` §3 points here. `AcceptedConnection::peer_ip()` returns the
    canonical IP (G2 M-6, N-3).
28. **R-MB1-28: the schema-2 fuzz seeds are not committed**: `fuzz/.gitignore` ignores `corpus/`
    (the repo commits no corpus). The two seeds (the example and a full schema-2 file) are the
    `FULL` constant of the config tests and `config/nerofs.example.toml`. CIDR prefixes with a
    leading zero (`/08`) are refused (G2 N-1).

## Acceptance criteria

1. (ADR-0008 test 1) A connection from an unbound zone and one from `unknown` are closed with
   zero parser entries and zero bytes read although the client sent data; the positive control
   from a bound zone shows 1 entry (R-MB1-8).
2. (test 2) A listener with no zones is refused at `check` and by `Server::start`; so is an NFS
   listener bound to an untrusted zone, an unknown zone name, and overlapping equal-length
   prefixes in different zones.
3. (test 3) The default config opens no listener (in process and as a process).
4. (test 4) Every classification (allow and deny) emits the `audit` event with the fields of
   R-MB1-16.
5. Property test of ≥ 10 000 random CIDR tables agrees with the reference; IPv4-mapped IPv6 and
   most-specific-prefix cases are also fixed examples.
6. Per-listener and per-peer connection limits close the excess connection; the pre-auth idle
   timeout closes an idle connection and does not apply after `mark_authenticated`.
7. SIGTERM: accepting stops, in-flight handlers are told and drained, exit 0; a handler that
   ignores the signal is aborted after the drain timeout.
8. Schema 1 files still load; schema-1 files with the new tables, unknown keys and newer versions
   are refused with clear messages; the fuzz target `config_decode` (schema-2 invariants) ran
   ≥ 10 minutes on the lab VM without a crash.
9. `THREAT_MODEL.md` TM-NW-01..04 and TM-MP-02 list the tests; `CONFIGURATION.md`, the example
   and `CHANGELOG.md` are updated.
10. G1 on the lab VM: fmt, clippy with and without `--all-features` (`-D warnings`), tests, deny,
    headers, unsafe, crate graph, shellcheck for touched scripts.

## Test list (as implemented)

`nerofs-core` (`config::tests`, `net::tests`):
- `net`: `valid_prefixes_round_trip`, `invalid_prefixes_are_refused_with_a_reason` (17 inputs),
  `host_bits_error_suggests_the_network`, `contains_respects_the_prefix_and_the_family`,
  `mapped_peers_are_ipv4`.
- `config`: `schema_two_tables_are_read`, `listener_limits_have_documented_defaults`,
  `default_config_has_no_zone_listener_or_dataset`, `schema_one_files_still_load`,
  `schema_one_with_new_tables_says_to_bump_the_version`,
  `unknown_keys_in_the_new_tables_are_rejected_with_their_line`,
  `missing_and_wrong_listener_keys_are_rejected`, `a_listener_without_zones_is_refused`,
  `a_listener_naming_an_unknown_zone_is_refused`,
  `an_nfs_listener_on_a_zone_that_is_not_trusted_is_refused`,
  `equal_prefixes_in_different_zones_are_refused`, `zone_rules`, `counts_are_bounded`,
  `listener_rules`, `dataset_rules`, `validate_catches_an_edited_config`; the Phase 1 tests kept
  (newer version is now 3, example decodes to the defaults).
- Fuzz target `config_decode`: any input is `Ok` or `Err`; an accepted config has a supported
  version, passes `validate` again and obeys the gate rules (listener zones exist, are non-empty,
  trusted for NFS, none called `unknown`).

`nerofs-security`:
- `fabric::tests`: `most_specific_prefix_wins`, `order_of_the_tables_does_not_matter`,
  `unmatched_peers_are_unknown_and_untrusted`, `mapped_ipv6_is_classified_as_ipv4`,
  `link_local_peers_match_on_the_address`, `equal_networks_in_two_zones_are_refused`,
  `the_name_unknown_is_reserved`.
- `tests/gate.rs`: `a_bound_zone_is_allowed`, `an_unbound_zone_is_denied`,
  `an_unknown_peer_is_denied_whatever_the_binding`,
  `a_protocol_that_needs_trust_refuses_an_untrusted_zone_even_if_bound`,
  `a_binding_needs_a_zone_and_never_binds_unknown`,
  `zone_unknown_is_never_admitted_even_from_a_misbehaving_fabric`,
  `every_decision_writes_an_audit_event` (ADR-0008 test 4).
- `tests/property.rs`: `classification_agrees_with_the_reference_over_random_tables` (12 000
  seeded tables, about 16 peers each, conflict detection checked both ways).

`nerofs-server`:
- `tests/gate.rs` (counting test handler): `unbound_and_unknown_zones_are_closed_with_zero_protocol_bytes_parsed`
  (ADR-0008 test 1, with positive control), `an_ipv4_peer_on_a_dual_stack_listener_is_classified_as_ipv4`,
  `the_default_configuration_opens_no_listener` (test 3), `a_listener_without_a_bound_zone_does_not_start`
  (test 2), `a_listener_without_a_handler_does_not_start`, `a_failed_bind_leaves_no_listener_open`,
  `connection_limits_close_the_excess_connection`,
  `a_silent_connection_is_closed_after_the_pre_auth_idle_timeout`,
  `data_resets_the_timer_and_authentication_ends_it`,
  `shutdown_stops_accepting_and_drains_in_flight_connections`,
  `a_handler_that_ignores_shutdown_is_aborted_after_the_drain_timeout`.
- `tests/process.rs` (the real binary): default config serves nothing, owns no LISTEN socket and
  exits 0 on SIGTERM; SIGINT; a listener is refused (no handler, exit 1); invalid config refused
  before logging; JSON logging; log level filtering.
- `tests/cli.rs`: usage errors (bare `--config`, no command), schema-1 and schema-2 `check` cases,
  one refusal test per ADR-0008 config rule.

### Added by fix round 1

- core: `trusted_zones_may_not_overlap_link_local_ranges`; `/08`-style prefixes refused.
- security: `deny_log_limiter_allows_a_burst_then_counts_what_it_suppresses`,
  `denials_are_rate_limited_and_allows_are_not`.
- server unit: `ipv6_peers_are_counted_by_their_slash_64`,
  `the_per_peer_limit_holds_across_addresses_of_one_slash_64`,
  `only_per_connection_accept_errors_skip_the_pause`.
- server `tests/logging.rs`: level `error`/`warn`/`info`/`debug`/`trace` keep the audit events.
- server `tests/gate.rs`: `denied_peers_are_reset_without_being_read` (data sent before the server
  accepts; a reset, not a clean close, proves nothing was read),
  `data_resets_the_timer_while_unauthenticated`, `authentication_ends_the_idle_timeout`,
  `the_idle_timeout_is_sticky`, `a_peer_that_never_reads_is_closed_by_the_pre_auth_timeout`,
  `start_refuses_an_edited_config_with_an_unknown_or_ambiguous_zone`; the bind-failure test now
  checks that `first` closed; the dual-stack test prints SKIPPED (or fails with
  `NEROFS_REQUIRE_IPV6`).
- server `tests/process.rs`: `the_listening_socket_counter_sees_a_real_listener` (positive control).

### G2 findings not fixed in this round
- N-2 (`check` does not catch wildcard/dual-stack port clashes): needs OS knowledge; `serve` fails
  all-or-nothing with a clear error.
- N-7 (no escalation for a persistent accept error) and N-8 (very short trusted prefixes such as
  `0.0.0.0/1`): policy choices for the owner; only the link-local overlap rule was ruled.
- M-10 (deferred work tracking) is the controller's.

### Fix round 2 (G2 re-review `mb1-g2-r2.md`, controller rulings)

- R2-I1: per-peer limit keyed by the full peer address (R-MB1-25 amended above).
- R2-I2: the tree is formatted with `cargo fmt --all` on the lab VM and the full gate is run on the
  exact final commit (hash in the report).
- R2-M1: ruling references corrected. R2-M2: the write-side slow reader (a pre-auth peer that reads a
  few bytes per interval) is a TM-MP-02 residual. A single absolute pre-auth reply deadline was not
  added: the seam sees partial writes, not replies, so a total bound needs the request boundary
  and belongs to the MB-2 per-request time limit.
- R2-N1: the log filter matches the `audit` target exactly (a `filter_fn`, not a prefix `Targets`).
- R2-N4: `NetworkGate::with_deny_log_rate` is crate-private and refuses (clamps) a burst of 0; its
  test is a unit test in `gate.rs`.
- R2-N2: a per-connection accept error is logged at `debug`, other accept errors at `warn`
  (no flood from aborted handshakes).
- R2-N3 (a small window between releasing the probe port and binding `first` in
  `a_failed_bind_leaves_no_listener_open`) is a known, low-probability test flake; kept.
