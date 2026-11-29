# ADR-0011: Remote access plugin: disabled by default, explicit, audited, reversible

- Status: Accepted (2026-11-30, owner decision D17)
- Deciders: owner (Mohamed-DN)
- Phase: 5 (late) to 6; prerequisites in Phase 3-4

## Context
Owner decision (binding, 2026-11-29): NeroFS is reachable only from authorized networks (LAN, NeroNet) by default; access from outside is possible only through a remote-access plugin that is disabled by default, because enabling it puts the network at risk.
ADR-0008 states that public Internet listeners are off and that "a follow-up ADR is needed if a public listener mode is ever added". This ADR is that follow-up.
Evidence: `research/raw/T18-remote-access-options.md` (web search snippets; unverified items stay UNVERIFIED): SMB over QUIC (UDP 443, certificate-based client control; GA status unverified), RFC 9289 RPC-with-TLS (plaintext fallback is a policy choice),
WireGuard (key-only auth, no user identity), Tailscale Funnel (public by design; anecdotal per-path limitation), Cloudflare Tunnel (TLS terminated at third party), frp CVE-2026-40910 and CVE-2026-73564, NetBird AGPL.
Threat references: TM-NW-01..06, TM-AC-04, TM-AC-07, TM-AC-09, TM-CC-01, TM-CC-02, TM-CX-04, TM-MP-01, TM-MP-02, TM-CR-06 (`THREAT_MODEL.md`). Client-side limits: `CROSS_PLATFORM_STRATEGY.md` challenge C2. Plugin framework: ADR-0010. Full design: `REMOTE_ACCESS_PLUGIN.md`.

## Options considered
1. **No remote access feature; admins use their own VPN.** Smallest NeroFS attack surface. Does not meet the owner's intent of an integrated, controlled remote mode; leaves admins to invent unsafe setups. Kept as the baseline when the plugin is off.
2. **Public listeners as a core setting (flag in config).** Simple. Easy to enable by accident, no friction, no expiry; contradicts "explicit, audited, reversible". Rejected.
3. **Plugin, in-process edge.** One process; a memory-safety bug in the public-facing TLS/HTTP/QUIC code exposes metadata, journal and keys. Acceptable only for paths that add no public listener.
4. **Plugin with a separate least-privilege edge process (K1 helper) plus in-process control piece.** Smaller blast radius (T18 also suggests a separate least-privilege process). Cost: an IPC trust boundary to specify and test. Chosen.
5. **Plugin as K2 WASM or K3 third-party process.** The plugin needs `net.listen`, TLS keys and policy-veto in the connection path; these capabilities are K1-only (ADR-0010). Rejected.
6. **Embed a tunnel or overlay (Tailscale, Headscale, NetBird, OpenZiti, frp, Cloudflare).** Adds a large third-party attack surface or SaaS dependency; NetBird is AGPL (behavior reference only); Funnel and Cloudflare Tunnel conflict with data sovereignty or public-by-design; frp had two 2026 CVEs. Rejected as dependencies; NeroNet and admin-managed WireGuard are the supported overlays.

## Decision
1. Remote access is a **K1 built-in plugin** (`plugin-remote-access`), **Disabled by default**, in every install and after every upgrade. A config file, environment variable or restart cannot enable it.
2. **Enabling is a two-step flow** by an `owner`-role admin: arm (preflight, exposure report, cooling-off) then confirm with a typed phrase containing the instance name and a fresh MFA proof bound to the request. **One owner-role admin is sufficient**: the admin is the accountable person (owner decision D17, 2026-11-30). Second-admin approval is an optional policy, **off by default**, that an owner may switch on (`remote.require_second_approval`); switching it off again requires fresh MFA and is audited.
   Preflight requires: MFA enrolled for every admin principal, an off-box audit sink, configured certificates, limits set, kill switch self-tested.
3. **Automatic expiry** (default 7 days, maximum 30; proposals). Extending requires a new confirm. At expiry or on any trip (audit sink down, certificate invalid, clock rollback, anomaly threshold, edge crash loop) all remote listeners close and remote sessions are revoked; it returns to Disabled, never directly to Enabled.
4. **Kill switch:** `nerofs remote kill` works locally without network or IdP, is idempotent, closes remote listeners and revokes remote sessions (targets <= 2 s and <= 5 s, to be measured).
5. **Supported paths, ranked:** (a) NeroNet relay or admin-managed WireGuard, no new NeroFS public port (preferred); (b) HTTPS (WebDAV, S3, REST data routes) with mandatory device mTLS plus OIDC with MFA (WebAuthn preferred); (c) SMB over QUIC where clients support it, client certificate required (Researching); (d) NFS over TLS (RFC 9289) with mandatory mTLS, NFSv4.1+ on one port, no plaintext fallback.
6. **Forbidden:** raw SMB 445/139, NFS 2049 without TLS, rpcbind/mountd/NLM, NFSv3 remotely, plaintext HTTP, wildcard binds, remote admin API/UI/metrics, NTLM/guest/AUTH_SYS/static long-lived keys on remote paths. Third-party public tunnels (Tailscale Funnel, Cloudflare Tunnel, frp, ngrok) are not offered by default; each may be enabled only per tunnel with its own acknowledgement, and never weakens the device-certificate requirement (per-tunnel opt-in accepted by the owner, D17).
7. **Public-zone listeners exist only while the plugin is Enabled**, and only on addresses listed in the plugin's grant. This amends ADR-0008 by adding that single, plugin-governed exception; all other ADR-0008 rules stand.
8. **Per-share and per-principal opt-in**, default deny: `share.remote_access`, `principal.remote_allowed`, plus a remote enrolment flag per device. Zone membership is never a grant (TM-NW-04).
9. **Edge process:** a separate OS process of the same signed build, own user, no access to data directories or server keys, holds only its TLS key; the core assigns zone `public` from the listener the edge holds and never from traffic content.
10. **Full audit** with an off-box sink required, plus rate limiting, brute-force lockout, session TTL, optional IP/geo allow-lists and anomaly hooks (sec. 7 of `REMOTE_ACCESS_PLUGIN.md`).
11. **Client-side guarantee is limited** to the C2 wording; the UI and docs must not claim that remote data is "inaccessible" after leaving authorized networks.
12. **Phase placement:** after the Phase 3 network gate and the Phase 4 management plane; control piece and paths (a)/(b) in late Phase 5; anomaly hooks and paths (c)/(d) in Phase 6; Production-ready only after an external penetration test (Phase 7).

## Consequences
- Rules in: a remote mode the owner can leave off forever with no residual exposure; a documented, testable enable/disable path.
- Rules out: any "just open a port" shortcut; third-party tunnels as defaults; plaintext NFS remotely; remote administration.
- Costs: a separate edge process and IPC boundary; MFA and enrolment prerequisites that can block arming in small sites; friction for admins by design.
- Dependencies and blockers: NeroNet interface documentation (path a1), device enrolment and CA decisions (`SECURITY_ARCHITECTURE.md` sec. 11 open items), a Rust TLS/QUIC stack decision, S3/WebDAV (Phase 5), client support research for paths (c) and (d) (UNVERIFIED).
- Residual risk the owner accepts if enabled: pre-auth exposure of the TLS/HTTP stack to the internet; stolen or compromised remote devices; data already read cannot be recalled.
- New threat IDs TM-RA-01..08 are proposed in `REMOTE_ACCESS_PLUGIN.md` sec. 3 and must be registered in `THREAT_MODEL.md` by its owner.
- A new ADR is triggered if: a pre-auth vulnerability is found in the edge; the owner wants a longer TTL or no cooling-off; a tunnel opt-in is requested as a default; NeroNet's interface changes the design of path (a); client support makes path (c) or (d) worthwhile or obsolete.

## Acceptance criteria
Testable list RA-AC-01..RA-AC-23 in `REMOTE_ACCESS_PLUGIN.md` sec. 12. Minimum bar for accepting this ADR's implementation:
1. Default install and upgrade: no public listener, plugin Disabled, external port scan finds nothing (RA-AC-01, RA-AC-02).
2. Arm/confirm gates (owner, fresh MFA, preflight, cooling-off, phrase, second admin only when that policy is switched on) enforced; with the policy off, a single owner-role admin can complete the flow (RA-AC-03, RA-AC-04).
3. Expiry, kill and trip close all remote listeners and revoke sessions; no re-open after kill (RA-AC-05 to RA-AC-07).
4. No bytes without a valid client certificate; NFS plaintext fallback and forbidden binds refused (RA-AC-08 to RA-AC-10).
5. Share and principal opt-in enforced; admin surfaces unreachable remotely (RA-AC-11 to RA-AC-13).
6. Audit completeness and fail-closed on audit loss (RA-AC-18); edge sandbox verified (RA-AC-19).
