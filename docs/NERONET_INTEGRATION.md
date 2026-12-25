# NeroFS — NeroNet Integration

> Status: **identity and removal implemented** (2026-12-22, `[neronet]` in `CONFIGURATION.md`); discovery, automount,
> path and trust level are not. The interface is NeroNet's whois socket, `docs/WHOIS.md` in
> <https://github.com/Mohamed-DN/neronet-proxy>, protocol version 1. NeroNet's CI runs both programs together.
> The alerts of `nerofs status` can go to NeroNet's administrators through a second socket of the node, off until somebody turns it on:
> `sudo nerofs alerts neronet on` (`OPERATIONS.md`, `plan/phase-3/ALERTS.md` section 5).
> Without a node here, `nerofs-spaces` brings them, Experimental (`OPERATIONS.md` section 5.16).

## 1. Principles

1. NeroFS runs without NeroNet (LAN-only mode is complete on its own).
2. Network membership is an **input** to policy, never a grant. A NeroNet peer with no matching
   policy gets nothing.
3. Public Internet exposure is off by default; enabling it is an explicit, audited admin action.
4. The adapter is read-mostly and event-driven: NeroFS never modifies NeroNet configuration.

## 2. Modes (spec §7)

| Mode | Listeners bound to | Zone of a connection |
|---|---|---|
| LAN only | configured LAN interfaces/CIDRs | `lan` if source in LAN CIDRs, else refused |
| NeroNet only | NeroNet virtual interface address(es) | `neronet` if the fabric vouches for the peer, else refused |
| LAN + NeroNet | both | per connection; LAN preferred when a client can reach both |

## 3. Adapter boundary (fabric-neutral)

```rust
// Illustrative interface sketch; the NeroNet implementation is TBD with NeroNet docs.
#[async_trait::async_trait]
pub trait NetworkFabric: Send + Sync {
    /// Classify a new connection before any protocol parsing.
    async fn classify(&self, local: SocketAddr, peer: SocketAddr) -> Classification;
    /// Stream of membership/revocation events (device removed, session revoked, peer left).
    fn events(&self) -> BoxStream<'static, FabricEvent>;
    /// Optional: private DNS names / service advertisement for share discovery.
    async fn advertise(&self, svc: &ServiceRecord) -> Result<(), FabricError>;
}

pub struct Classification {
    pub zone: NetworkZone,               // Lan | NeroNet | Public | Unknown
    pub device: Option<DeviceIdentity>,  // stable device id + attestation level, if the fabric knows it
    pub path: PathKind,                  // Direct | Relayed | Local
    pub epoch: u64,                      // membership epoch for revocation
}
```

**As built in the mini-beta lane (WP-MB1 R-MB1-6, R-MB1-27): `nerofs_security::Fabric` is the synchronous classification seam, `fn classify(&self, conn: &PeerInfo) -> ZoneInfo`, where `PeerInfo { local, peer }` holds both socket addresses of the accepted connection (peer scope id included) and nothing else, so an implementation cannot read the stream. `StaticFabric` implements it today. The asynchronous `NetworkFabric` above (events, advertise, device identity, path, epoch) is the Phase 4 adapter that wraps a `Fabric`; `Classification` fields beyond the zone are added to `ZoneInfo` or a defaulted method then.**

**As built for NeroNet (2026-12-22):** `ZoneInfo` carries an `Identity` (claimed, vouched for a `Caller`, or refused with
a reason) and `Fabric` has a second method, `withdrawn(conn, zone)`, a future that completes when the answer stops being
true. `nerofs-server/src/neronet.rs` implements both over a table that one task keeps from the node's socket, so the
accept path does no I/O. The network gate refuses, `ConnContext::with_identity` replaces the ids of every call, and the
connection driver closes on withdrawal. What a device is remembered by is its public key, not its address.

Implementations: `StaticFabric` (config-only CIDR rules; Phase 3, before the first protocol listener, ADR-0008),
`NeroNetFabric` (above), and possibly adapters for other fabrics (WireGuard config, Tailscale/Headscale, NetBird) if
the owner wants NeroFS usable outside the Nero ecosystem.

## 4. Behaviors to implement

| Requirement (spec §7) | Design | Depends on fabric providing |
|---|---|---|
| Automatic share discovery | DNS-SD/mDNS on LAN; private DNS records on NeroNet | service advertisement or private DNS (TBD) |
| Automount and reconnection | `nerofs-agent` on clients watches network state and mounts allowed shares | client-side network state API (TBD) |
| Device authentication | mTLS client certificate issued at enrolment, or fabric device identity | device identity in `classify` (TBD) |
| Network-based policies | `zone` and `path` are policy inputs (`allow if zone in [lan, neronet] and device.trust >= managed`) | zone classification |
| LAN preference | agent prefers the LAN endpoint when reachable; server advertises both | — |
| Direct vs relayed | `path` input; policy may deny bulk transfer over relays or apply QoS | path kind (TBD) |
| Session revocation | fabric event → policy epoch bump → sessions of that device torn down; target ≤ 5 s (to be tested) | revocation events (TBD) |
| Leaving all authorized networks | server side: sessions from that device end on event or idle timeout; client side: agent unmounts/hides (limits in `CROSS_PLATFORM_STRATEGY.md`) | events |
| Interrupted writes | durable handles (SMB), NFSv4 state reclaim within grace, NFSv3 COMMIT/verifier semantics; no partial-write visibility beyond protocol rules | — |

## 5. Questions of Phase 0

Answered by NeroNet's whois socket: 1 (a local socket with the table of devices, keyed by public key), 3 (a new table
after each change, about 1 to 3 s after it was made) and 6 (the repository above, by the same owner). Open: 2 for the
trust level, 4 and 5.

1. Does NeroNet expose a local API (socket, gRPC, REST) to query peer identity for an inbound
   connection? If not, can it place identity in the transport (e.g. mTLS certs, WireGuard keys)?
2. Is there a stable device identity and a trust level (managed/unmanaged)?
3. Does NeroNet emit revocation/membership events, and with what latency?
4. Does NeroNet provide private DNS or service discovery?
5. How are relay paths distinguishable from direct paths?
6. Repository URL and license of NeroNet, and who may change its interfaces.
