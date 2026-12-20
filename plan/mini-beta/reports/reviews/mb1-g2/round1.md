# G2 review: WP-MB1 (network gate and server lifecycle), tag `security`

- Reviewer: G2 (Opus), independent of the implementer. Review by reading only (no Rust toolchain).
- Branch `mb-1-gate`, worktree `wt-mb1`, commits a14a987..c72c5a5 (5 commits, 25 files, +4202/-124).
- Inputs read: `plan/phase-2/MINI-BETA.md` §MB-1, `plan/mini-beta/WP-MB1.md` (R-MB1-1..20), ADR-0008,
  `THREAT_MODEL.md` TM-NW-01..04 / TM-MP-02 / TM-CF-01, `ARCHITECTURE.md` §6,
  `NERONET_INTEGRATION.md` §3, the implementer report and the full diff. Every new or changed source
  file was read in full (net.rs, config.rs, fabric.rs, gate.rs, conn.rs, server.rs, lib.rs x2,
  main.rs, all tests, the fuzz target, manifests, Cargo.lock diff, docs diff).

## Verdicts

| Verdict | Result |
|---|---|
| **Spec compliance** | ✅ all 10 acceptance criteria met (criteria 8 and 10 as reported by the implementer, not re-run here); notes below |
| **Security / Quality** | **Changes needed**: 0 Critical, 3 Important, 10 Minor, 8 Nit |

The core guarantee holds: no path reads, peeks or buffers a byte before the gate decides. The
Important findings are about the audit record being switchable off by `log.level`, link-local
trust that ignores the interface, and a pre-authentication bound that a stalled write gets around.
None of them breaks an acceptance test as written. All three need a fix or an explicit owner
ruling before the seam is called finished for MB-2.

## Spec compliance per acceptance criterion

| # | Criterion | Result | Evidence / note |
|---|---|---|---|
| 1 | ADR-0008 test 1: unbound + unknown closed with 0 parser entries / 0 bytes although client sent data; positive control 1 entry | ✅ | `nerofs-server/tests/gate.rs:214-249`; server path `server.rs:400-452` is synchronous and only drops the stream on deny. Test strength note in M-7 |
| 2 | ADR-0008 test 2: no-zone listener, NFS on untrusted zone, unknown zone name, equal prefixes in two zones refused at `check` and `Server::start` | ✅ | `config.rs:555-625`, `cli.rs` check_refuses_*, `tests/gate.rs:289-318`; `Server::start` re-runs `validate` (`server.rs:158`). Unknown-zone and ambiguous cases are proven for `start` only through `validate`/`StaticFabric::new`, not by a server-level test (M-8) |
| 3 | ADR-0008 test 3: default config opens no listener, in process and as a process | ✅ | `tests/gate.rs:277-287`, `process.rs:128-151` (the `/proc` counter has no positive control, M-8) |
| 4 | ADR-0008 test 4: every allow/deny emits the `audit` event with R-MB1-16 fields | ✅ | `gate.rs:143-168`, `security/tests/gate.rs:186-224`. The event exists, but `log.level` can filter it out (I-1) |
| 5 | Property test ≥ 10 000 tables vs reference; mapped and most-specific fixed examples | ✅ | `security/tests/property.rs` (12 000 tables, independent bit-by-bit reference, conflict detection checked both ways, anti-vacuity asserts); `fabric.rs:193-253` |
| 6 | Per-listener and per-peer limits close the excess; idle timeout closes idle conn, not after `mark_authenticated` | ✅ | `server.rs:293-342, 424-438`, `conn.rs:165-198`, `tests/gate.rs:354-428`. "Data resets the timer" is claimed but not tested (M-8); write-side gap (I-3) |
| 7 | SIGTERM: accepting stops, handlers told and drained, exit 0; ignoring handler aborted after drain timeout | ✅ | `server.rs:216-243, 350-396`, `main.rs:113-163`, `tests/gate.rs:430-479`, `process.rs:128-162`. VFS close/checkpoint deferred to MB-2 under R-MB1-12 (M-10) |
| 8 | Schema 1 loads; schema-1 with new tables, unknown keys, newer versions refused clearly; fuzz `config_decode` ≥ 10 min | ✅ (fuzz as reported: 601 s, 1.42 M runs) | `config.rs:396-454`, tests 950-987, 760-769; schema-2 seed corpus not committed (M-9) |
| 9 | THREAT_MODEL TM-NW-01..04, TM-MP-02 list tests; CONFIGURATION.md, example, CHANGELOG updated | ✅ | Test names cited in TM rows all exist. Link-local risk and the write-stall residual are not documented (I-2, I-3) |
| 10 | G1 on lab VM | ✅ (as reported) | Not re-run (no toolchain). Read-check: headers present on all new files; no `unsafe`; no `unwrap`/`expect`/`panic!` outside tests; crate edges security→core, server→core+security match `ARCHITECTURE.md` §6 and `check-crate-graph.sh` |

Binding constraints from the review brief:

| Constraint | Result |
|---|---|
| No listener without a bound zone | ✅ `validate` (`config.rs:570-575`) + `ListenerBinding::new` (`gate.rs:34-50`) |
| Default config opens no listener | ✅ |
| Unbound/unknown zone closed before any protocol byte is read or parsed | ✅ no `BufReader`, `peek`, TLS, PROXY or header-derived address; `admit` is synchronous and takes `IpAddr` |
| NFS only in trusted zones | ✅ three layers: `validate`, `ListenerBinding.require_trusted`, gate deny `ZoneNotTrusted` |
| Classification logged | ✅ but suppressible (I-1) |
| `Fabric` is the seam `NeroNetFabric` implements | ✅ under R-MB1-6; seam lacks local address / scope (M-6) |
| Config: unknown keys rejected, keys only when read, newer refused, 1 MiB cap | ✅; `[[dataset]]` is the accepted R-MB1-12 exception |
| No `unsafe`, no `unwrap`/`expect`/panics in library code, licence headers | ✅ (`tokio::select!` in `accept_loop` cannot hit its all-branches-disabled panic: two branches always match) |

## Findings

### Critical

None.

### Important

**I-1. `log.level` can switch off the audit record of zone classification.**
`crates/nerofs-server/src/main.rs:94-111` installs one global `with_max_level(level)` filter. The
gate emits allow at `info` and deny at `warn` (`crates/nerofs-security/src/gate.rs:143-168`). With
`[log] level = "warn"` every *allow* decision vanishes; with `level = "error"` every decision
vanishes. `process.rs:202-215` (`log_level_filters_messages`) even asserts that nothing is written
at `error`. Until MB-Q2 this tracing event *is* the audit record that ADR-0008 requires
("zone classification is logged in the audit record").
*Failure scenario:* an operator sees a flood of `warn` deny lines (see M-1) and sets
`level = "error"` to quiet it. From then on, a trusted-zone host that connects to NFS and (after
MB-2) claims uid 0 over AUTH_SYS leaves no classification record. The repudiation control is gone
and nothing tells the operator.
*Fix:* make the subscriber always pass target `audit` at `info` and above, whatever `log.level` is
(a per-target filter, e.g. `tracing_subscriber::filter::Targets` with
`.with_target("audit", Level::INFO).with_default(level)`, which needs no `env-filter`). Add a
process test: `level = "error"` and an `audit` event is still written. If the owner prefers to
allow it, document in CONFIGURATION.md that `level` below `info` disables the interim audit record.

**I-2. A trusted link-local prefix trusts every on-link host on every interface. The scope id is
dropped and link-local addresses are self-assigned.**
`crates/nerofs-server/src/server.rs:409` passes `canonical(peer.ip())` to the gate, so the
`SocketAddrV6` scope id (the arrival interface) is discarded. `fabric.rs:96-100` matches
`fe80::/10` like any prefix (R-MB1-5). `config.rs:534-540` refuses only `/0` in a trusted zone.
`MINI-BETA.md` §MB-1 lists "IPv6 scope ids and link-local addresses" as a risk. Nothing mitigates
or documents it (CONFIGURATION.md, TM-NW-01 residual).
*Failure scenario:* a NAS with `eth0` (office LAN) and `eth1` (guest Wi-Fi or a shared rack VLAN).
The admin adds `fe80::/64` to the trusted `lan` zone so IPv6 clients on `eth0` work, and binds the
NFS listener to `::` (allowed, R-MB1-17). A guest on `eth1` connects from its own link-local
address. The scope id `%eth1` is dropped, the peer is classified `lan`/trusted, and it reaches the
NFS parser (with AUTH_SYS after MB-2, any uid). The same holds for `169.254.0.0/16` in IPv4: that
address is self-assigned too, but IPv4 carries no interface information, so it falls under the
TM-NW-01 residual.
*Fix (any one, cheapest first):* (a) `validate` refuses link-local prefixes (`fe80::/10` and any
prefix inside it, `169.254.0.0/16` and inside it) in a `trusted` zone, with a message like the
`/0` one. (b) Pass the full `SocketAddr` (scope included) to the fabric and let a zone rule name an
interface (bigger change; ties in with M-6). (c) At minimum, state the risk in CONFIGURATION.md and
the TM-NW-01 residual, and log a startup warning when a trusted zone contains a link-local prefix.
(a) fits R-MB1-3's "the list errs strict" principle.

**I-3. The pre-authentication bound covers only pending reads. A peer that stops reading holds a
connection slot without limit, and MB-2 will plug into this seam as is.**
`crates/nerofs-server/src/conn.rs:115-119` ("Writes are not timed here") and `conn.rs:200-228`:
`poll_write`/`poll_flush` have no timer. The read timer runs only while the handler is inside
`poll_read` (`conn.rs:177-195`). The WP goal promises "a bounded pre-authentication idle time", and
the TM-MP-02 residual lists only the slow-drip reader.
*Failure scenario:* a host in the trusted zone opens 16 connections (per-peer limit), or 256 using
16 hosts or rotating IPv6 addresses (M-3). It sends requests that make the MB-2 handler reply
before authentication (NULL, an RPC error reply) and never reads, so its receive window goes to
zero. Each handler blocks in `write_all` with no read pending, so the idle timer never runs, and
`max_connections` stays full until shutdown. Every legitimate client of that listener is then
closed at the limit (`server.rs:424-438`).
*Fix:* while unauthenticated, apply the same idle timer to a `poll_write`/`poll_flush` that stays
`Pending` (separate `Sleep`, reset on progress), or bound total pre-auth time. Otherwise, add the
write stall to the TM-MP-02 residual and write it into the MB-2 brief as a handler obligation with a
test. Make the timeout sticky at the same time (M-4).

### Minor

**M-1. Denied peers produce unlimited `warn` log lines.** `gate.rs:143-155`, called once per
`accept` (`server.rs:369-372`). Denied peers never use a slot (R-MB1-10), so a peer in the
`unknown` zone, possibly on the Internet when `address = "0.0.0.0"`, can connect and close at line
rate. Each connection writes one synchronous stderr line from the accept task. Effects: disk/journal
fill; journald rate limiting then drops *all* lines of the service, including real `allow` audit
events; the accept loop stalls on blocking stderr writes. *Fix:* aggregate denies per
(listener, peer, reason) per interval (first event at once, then a count), or record the residual in
TM-MP-02/TM-NW-03 and hand it to MB-Q2.

**M-2. A connection closed at a limit is audited as `allow`.** `server.rs:424-438`: the audit event
already says `decision = "allow"` and the limit warn has the default target, not `audit`. The audit
trail shows the peer as served. *Fix:* emit the limit closure with `target: "audit"`
(`event = "connection_limited"`, listener, peer, zone, which limit).

**M-3. The per-peer limit is keyed by the full IPv6 address.** `server.rs:409, 424-427`. A peer
with a /64 (privacy addresses, or any address it chooses on-link) has practically unlimited "peers",
so only `max_connections` binds. This only applies within bound (trusted) zones. *Fix:* key IPv6
peers by /64 (or a configurable prefix), or document it in TM-MP-02.

**M-4. The idle timeout is not sticky.** `conn.rs:186-191` clears the timer after returning
`TimedOut`, so a handler that retries the read gets a new 30 s window each time. *Fix:* once timed
out, every later read (and write) returns `TimedOut`, and optionally `shutdown(Both)` the socket.
The bound then no longer depends on handler discipline.

**M-5. Per-connection accept errors pause the whole listener.** `server.rs:374-377` sleeps 50 ms
on *any* accept error. `ConnectionAborted`/`ConnectionReset`/`Interrupted` belong to one connection
and do not need a pause; only `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` do. On platforms that report
handshake-aborted connections, a peer in any zone could slow accepts by 50 ms per reset. *Fix:* pause
only on resource errors. Also consider a sticky escalation (error log, or stop) when the same
non-transient error repeats for minutes (N-7).

**M-6. The `Fabric` seam carries neither the local address nor the scope id, and
`NERONET_INTEGRATION.md` §3 still shows `classify(local, peer)` async.** `fabric.rs:47-50`. TM-NW-01's
mitigation says the zone comes "from the local interface and routing table". A NeroNet fabric that
must tell `wg0` from `eth0` for overlapping ranges, and I-2(b), both need `local: SocketAddr` and
the peer's scope. R-MB1-6 notes a defaulted method can be added later, so this does not block. But
a `#[non_exhaustive] struct PeerInfo { local: SocketAddr, peer: SocketAddr }` argument now costs
one line and avoids a second classify method. Whatever is chosen, update NERONET_INTEGRATION.md §3
to point at R-MB1-6 so the two documents agree.

**M-7. ADR-0008 test 1 does not show that the server itself read nothing.**
`tests/gate.rs:195-212, 214-249`. The counters prove that the *handler* was not entered. A read or
peek added to `accept_loop` before `admit` (for example a PROXY-header sniff) would leave both
counters at 0 and the test green. `assert_closed` accepts EOF or RST. *Fix (deterministic):* call
`Server::start`, connect and `write_all` the payload from the denied source, and only then spawn
`run()`. The data is then in the kernel receive buffer before `accept`. Closing unread data sends
RST, so assert `ConnectionReset` (an RST shows the buffer was unread; a FIN means something read
it). Keep the counters as well.

**M-8. Test gaps where a test name or a TM row claims more than the test proves.**
- `data_resets_the_timer_and_authentication_ends_it` (`tests/gate.rs:410-428`) marks the
  connection authenticated after the first byte, so the reset-on-data behaviour of R-MB1-11 is never
  exercised. Add: unauthenticated, timeout 1 s, send one byte every 600 ms for 3 s, expect no
  error.
- `a_failed_bind_leaves_no_listener_open` (`tests/gate.rs:336-352`) only checks the error. It never
  checks that listener `first` was closed (its port is ephemeral and unknown). Give `first` a known
  free port and assert that `connect` is refused after the failed start.
- `an_ipv4_peer_on_a_dual_stack_listener_is_classified_as_ipv4` (`tests/gate.rs:251-275`) returns
  silently if `::` cannot bind or the connect fails, so it can pass with zero assertions on a host
  without IPv6 or with `bindv6only=1`. TM-NW-01 cites it as evidence. At least print a skip notice;
  better, fail on the lab VM (env flag).
- `listening_sockets` (`process.rs:100-126`) has no positive control. A parsing bug (wrong column)
  would return 0 and make TM-NW-03's process test pass vacuously. Add a test that opens a
  `std::net::TcpListener` in the test process and asserts `listening_sockets(std::process::id()) >= 1`.
- No server-level test makes `Server::start` refuse an in-memory edit that names an unknown zone, or
  two zones with an equal prefix (criterion 2 says "and by `Server::start`"). Both are covered
  indirectly through `validate`.

**M-9. The schema-2 fuzz seed corpus is not committed.** The report says the seeds (example + full
schema-2 file) are kept on the VM. The CI 60 s smoke starts without them and will rarely reach
`[[listener]]`/`[[zone]]` cross-table rules. *Fix:* commit `fuzz/corpus/config_decode/` seeds (the
example and `FULL` from `config.rs:865-892`; they contain no secrets).

**M-10. Deviation tracking (accepted rulings, but they must not get lost).** (a) MINI-BETA §MB-1
scope says SIGTERM "closes the VFS (checkpoint)". R-MB1-12 moves this to MB-2, so the MB-2 brief
must carry it as an acceptance criterion with a process test (SIGTERM with an open dataset, then a
checkpoint and a clean reopen). (b) `[[dataset]]` is validated and logged but not read by any
service (mild breach of R-1.1-3, ruled). (c) The R-MB1-1..20 entries are not yet in
`plan/DECISIONS.md`, and PROJECT_STATUS still describes `--config` (both listed by the implementer
as controller items). (d) The yanked `pin-project-lite` bump in `Cargo.lock` must also reach `main`.

### Nit

- **N-1** `net.rs:66-76`: leading zeros in the prefix are accepted (`10.0.0.0/08`, `/024`). They are
  harmless, but the CIDR syntax is meant to be strict (R-MB1-4); refuse a leading `0` unless the
  prefix is `0`.
- **N-2** `config.rs:617`: `0.0.0.0:2049` + `:::2049`, or `127.0.0.1` + `::ffff:127.0.0.1` on one
  port, pass `check` and fail only at `serve` (dual-stack EADDRINUSE). The error is clear and the
  start is still all-or-nothing, but `check` could catch the wildcard/dual-stack cases.
- **N-3** `conn.rs:72-73`, `server.rs:442`: `AcceptedConnection.peer` keeps the `::ffff:` form while
  the zone was computed on the canonical IP. MB-2 export host matching must canonicalise. Add a
  `peer_ip()` accessor that returns `canonical(peer.ip())`.
- **N-4** The WP brief text is behind the code: Interfaces show `Deny(DenyReason /* Unknown |
  Unbound */)`, R-MB1-16 lists two `reason` values, and R-MB1-8 names two counters. The code has a
  struct variant, a third reason `zone_not_trusted`, and counts it under `denied_unbound`.
  CONFIGURATION.md is already correct; update the brief.
- **N-5** `DEPLOYMENT_ARCHITECTURE.md:110,158`: the (illustrative) unit is `Type=notify`, but
  `serve` never sends `READY=1`. Now that `serve` really runs, that unit would be killed after
  `TimeoutStartSec`. Track the requirement or switch the example to `Type=exec` until sd_notify
  exists.
- **N-6** IPv4-compatible (`::a.b.c.d`) and NAT64 (`64:ff9b::/96`) peers are classified as IPv6 and
  fail closed. Correct, but worth one line in CONFIGURATION.md.
- **N-7** `server.rs:374-377`: a persistent `accept` error loops forever at one `warn` per 50 ms with
  no escalation; the server looks up but serves nothing.
- **N-8** `config.rs:534-540`: the trusted-`/0` rule is easy to sidestep (`0.0.0.0/1` +
  `128.0.0.0/1`, `2000::/3`). Consider a minimum prefix length for trusted zones, or a startup
  warning for very short prefixes. This guards against typos, not against a deliberate admin.

## Points checked and found correct

- **Order of events:** `accept()` returns the stream and peer together → `admit` (synchronous, takes
  the `IpAddr`) → deny drops the `TcpStream` unread → limits → only then the stream is wrapped in
  `ConnStream` and spawned (`server.rs:369-452`). There is no early `BufReader`, `peek`,
  `set_*` read option, TLS or PROXY handling. `ConnStream` exposes no `into_inner`/`peek`, so a
  handler cannot get around the timer.
- **CIDR:** masks are right at prefix 0 (`checked_shl(32/128)` → 0), at /32 and at /128. Host bits
  are refused with a suggestion. `%` zone ids are refused. IPv4-mapped networks are refused because
  `to_ipv4_mapped` is checked on the network address, and any prefix shorter than /96 with
  `::ffff:` set has host bits. The Rust IPv4 parser refuses octal-style leading zeros. Mapped peers
  are canonicalised in `contains`, `classify` and `admit`, so an IPv6 rule (even `::/0`) never
  matches a mapped peer and no cross-family tie is possible.
- **Ties:** equal network + equal length in two zones is refused in `validate` and again in
  `StaticFabric::new`. The same network twice in one zone is deduplicated. Rules are sorted by
  descending length and the first match wins, so nested prefixes resolve correctly. The property
  test's reference is independent (bit-by-bit, its own mapped reduction) and checks conflicts in
  both directions.
- **The `unknown` zone:** reserved in `validate`, `StaticFabric::new` and `ListenerBinding::new`,
  and the gate checks `is_unknown()` first, so even a misbehaving fabric that returns
  `unknown/trusted` is denied (tested).
- **Limits:** a slot is acquired synchronously under the per-peer mutex and released in `Drop`, so it
  is freed on normal return, panic or abort. A full limit never blocks the accept loop: the excess
  is accepted and dropped. Denied peers never take a slot.
- **Lifecycle:** every check (handler present, binding valid) runs before the first bind. A failed
  bind drops the already-bound `Vec<ReadyListener>`, so nothing stays open. Shutdown is a `watch`
  channel, so a request made before `run()` is not lost. The listening socket is dropped before the
  drain. Per-listener drains run in parallel, so the total wait is at most `drain_timeout`; then
  `abort_all` and join. Signal handlers are installed before `Server::start`. With no listener, `run`
  still waits for the signal (R-MB1-14).
- **Config:** every table has `deny_unknown_fields`. The version probe runs before schema decoding,
  so a newer file gets the upgrade message. Schema-1 files with new tables get "need
  config_version = 2". The 1 MiB cap is applied on both bytes and str paths, and the reader reads
  limit + 1. Dataset directories must be absolute, `..` is refused, and overlap is checked by
  component. Error messages name the table, item and rule.
- **Crate rules / hygiene:** security→core(+tracing), server→core+security(+tokio, features as in
  R-MB1-18). Headers are present on all new files. No `unsafe`. No `unwrap`/`expect`/`panic!` outside
  `#[cfg(test)]`/tests (`clippy.toml` allows them in tests only).
