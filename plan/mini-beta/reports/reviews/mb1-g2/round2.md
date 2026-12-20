# G2 re-review, WP-MB1 fix round 1 (scoped)

- Scope: commits 2345ed3 (code + tests) and c27aba9 (rulings R-MB1-21..28, docs) on `mb-1-gate`,
  compared with c72c5a5. This round checks two things only: that each finding of `mb1-g2.md` is
  resolved or carries an acceptable recorded reason, and that the fixes add no new defect. Code the
  fix round did not touch was not reviewed again. This is a read-only review; I could not compile
  or run anything.

## Verdict

**Changes needed.** All three original Important findings are resolved. The fix round brings in
two new Important findings: R2-I1, where the /64 keying throttles a whole IPv6 LAN, and R2-I2, where
the committed tree is not rustfmt-clean, so the reported G1 run cannot be from this commit. It also
brings 2 new Minor findings and 4 new Nits. Both Important fixes are small.

## Original findings

| ID | Resolved? | Evidence / note |
|---|---|---|
| I-1 audit vs `log.level` | **Yes** | `logging.rs::log_targets`: default = level, target `audit` = `max(level, INFO)`. `LevelFilter` ordering is right (more verbose = greater). `main.rs` installs it as a per-layer filter for text and JSON. `tests/logging.rs` drives the real gate under every level. |
| I-2 link-local in trusted zones | **Yes** | `config.rs::link_local_overlap`: two prefixes overlap iff one contains the other's network address, which is correct. Cross-family checks stay false; mapped networks are already refused at parse. The test refuses 9 prefixes (incl. `fe00::/8`, `fc00::/6`, `128.0.0.0/1`) and accepts the neighbours. Documented in CONFIGURATION.md. |
| I-3 pre-auth write stall | **Yes** | `conn.rs`: `poll_write`, `poll_flush` and `poll_write_vectored` share a write timer through `stalled()`. `poll_shutdown` is never `Pending` on a `TcpStream`, so it needs no timer. A test covers a peer that never reads. The MB-2 write-deadline obligation is in R-MB1-22, and TM-MP-02 lists it as a residual. |
| M-1 deny log flood | Yes | One token bucket per gate (burst 20, 10/s), carrying `suppressed_before`. The decision is computed before the limiter and does not depend on it (tested). Allow events are not limited. |
| M-2 limited conn audited as allow | Yes | `connection_limited` audit event with `per_peer_limit`/`listener_limit` (`server.rs` ~463-482). |
| M-3 IPv6 per-peer key | Fixed as proposed, **but see R2-I1** | `peer_key` masks to /64. |
| M-4 sticky timeout | Yes | A `timed_out` flag is checked first in every read/write path (tested). |
| M-5 accept error pause | Yes | `is_per_connection_error` (Aborted/Reset/Interrupted/TimedOut skip the pause; EMFILE still pauses, tested). |
| M-6 Fabric seam | Yes | `Fabric::classify(&self, &PeerInfo)`. `PeerInfo` is `#[non_exhaustive]` and `Copy`, with `local` and `peer` (scope id kept) and nothing that can read the stream. `local` comes from `stream.local_addr()` (getsockname, no read), with `listener.local` as fallback. `NetworkGate::admit` takes the same type. StaticFabric uses `peer_ip()` (canonical), so it behaves as before. The property and security tests were moved to the new signature. NERONET_INTEGRATION.md §3 now has an "as built" note. No defect found. |
| M-7 test 1 strength | Yes | `denied_peers_are_reset_without_being_read`: data is queued before `run()`, and the test asserts a strict `ConnectionReset`. This is deterministic on Linux, and it would fail on a clean FIN if anything read the data. |
| M-8 test gaps | Yes | Data-resets test (unauthenticated), failed-bind check that `first` closed, dual-stack SKIPPED / `NEROFS_REQUIRE_IPV6`, positive control for the `/proc` listener count, server-level unknown/ambiguous refusals. The `listening_sockets` race fix (skip an fd whose `read_link` fails) is sound: `read_dir` errors still propagate, and the positive control runs under the same permission model. |
| M-9 fuzz seeds | Accepted reason | `fuzz/.gitignore` ignores `corpus/`, and R-MB1-28 names the seed sources. |
| M-10 tracking | Controller-owned | Listed in the brief. |
| N-1, N-3, N-4, N-5, N-6 | Fixed | Leading-zero prefixes refused; `peer_ip()`; brief synced; unit `Type=exec`; IPv4-compatible/NAT64 line added. |
| N-2, N-7, N-8 | Accepted reasons | Listed in the brief: OS-specific, or a policy choice for the owner. |

## New findings

### Important

**R2-I1. Keying per-peer limits by /64 throttles a whole IPv6 LAN segment.**
`crates/nerofs-server/src/server.rs:302-308` (`peer_key`) and `:330`. On an ordinary LAN every SLAAC
or DHCPv6 host shares one /64, and the trusted NFS zone is usually exactly that /64. With the
default `max_connections_per_peer = 16`, the whole segment can now hold 16 connections in total.
*Scenario:* an office with 20 Linux NFS clients reaching the server over IPv6 on `2001:db8:1:1::/64`.
Client 17 is closed at once with `per_peer_limit`. One client mounting with `nconnect=16` uses the
whole budget, and every other host on the segment is refused. The TM-MP-02 residual ("limited per
/64, not per address") states the mechanism but not this impact on legitimate users. My M-3
proposal caused this. *Fix:* go back to the full address by default and keep "an IPv6 host can
rotate addresses" as the residual. Only trusted zones reach NFS, and `max_connections` still caps
the total. If an aggregation prefix is wanted, make it a listener key (for example
`per_peer_ipv6_prefix`, default 128) and do not hard-code /64.

**R2-I2. Commit 2345ed3 is not rustfmt-clean, so the reported G1 run ("fmt --check ok") was not
run on this commit.**
Examples: `server.rs:463-482`, where the body of the `Err(kind) => {` arm sits at the same
indentation as the arm (rustfmt always re-indents a block); `conn.rs:141-146`, where
`io::Error::new(..)` fits on one line; `config.rs`, in the test
`trusted_zones_may_not_overlap_link_local_ranges`, a `for cidr in [...]` line of about 150
characters; and in the `server.rs` test module, `use super::..` comes before `use std::sync::Arc`
in one import group. There is no `rustfmt.toml`, so default rustfmt applies. The tree that passed
G1 on the lab VM is therefore not byte-identical to what is committed. *Fix:* run `cargo fmt` and
commit the result, then re-run the full G1 set on the exact commit hash and record that hash in the
report.

### Minor

**R2-M1. Wrong ruling references.** `gate.rs` `DENY_LOG_BURST` doc says R-MB1-21 (it should be
R-MB1-24). The `peer_key` doc says R-MB1-23 (should be R-MB1-25). NERONET_INTEGRATION.md's as-built
note cites "R-MB1-6, R-MB1-22" (it should be R-MB1-6, R-MB1-27).

**R2-M2. The write-side slow reader is not in the TM-MP-02 residual.** The write timer resets on
every write that makes progress. A pre-auth peer that reads a few bytes per interval (a tiny window)
keeps a stalled reply alive indefinitely: the write-side twin of the slow-drip residual, which today
names only "a client that sends one byte per interval". Add one clause. The bound belongs to the
same MB-2 per-request time limit.

### Nit

- **R2-N1** `logging.rs`: `Targets` matches by target *prefix*, so `audit` also lifts any target
  starting with "audit" (a future `auditd`/`audit_*` crate or module) to `info`. This is harmless
  today. A target that cannot collide (for example `nerofs_audit`) would be exact.
- **R2-N2** `server.rs` ~402: per-connection accept errors no longer pause, but each still writes an
  unthrottled `warn`. An abort flood turns into a (non-audit) log flood. The M-1 limiter pattern
  could be reused.
- **R2-N3** `tests/gate.rs` `a_failed_bind_leaves_no_listener_open`: there is a window between
  releasing the probe port and binding `first`. A parallel test can take the port, which makes the
  test flaky (either bind error, or `connect` reaching someone else's listener). The chance is low.
- **R2-N4** `gate.rs` `NetworkGate::with_deny_log_rate` is public, and `burst = 0` turns off every
  deny audit event. Clamp `burst` to at least 1, or hide the constructor from production use
  (`#[doc(hidden)]` or test-util).

## Checked, no defect

- **Token bucket:** saturating time delta, tokens capped at the burst, a poisoned lock recovered.
  One bucket is shared across listeners (an accepted ruling: the suppressed count is carried
  forward and `GateStats` still counts every denial). The unit test covers burst, refill, the cap
  and the carried count.
- **Accept-loop classification:** EMFILE (`raw 24`) maps to a non-per-connection kind and still
  pauses. Linux's pass-through errors (EPROTO, EHOSTUNREACH...) still pause for 50 ms, as before
  (rare, no regression).
- **`ConnStream`:** the read and write timers are independent and both clear on progress or
  authentication. The sticky flag fires even after authentication, which is intended, and nothing
  can bypass it (the field is private).
- **Rate-limit, sticky and write-stall tests:** each would fail if its guarantee were removed. The
  sticky test's < 1.7 s bound separates "immediate" from "fresh window".
