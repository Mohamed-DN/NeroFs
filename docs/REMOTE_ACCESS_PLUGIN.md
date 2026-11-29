# NeroFS - Remote Access Plugin

> Status: **Accepted** design (ADR-0011, owner decision D17, 2026-11-30). Nothing is implemented; every feature is Planned. Decision record: `adr/0011-remote-access-plugin.md`.
> Plugin framework: `PLUGIN_ARCHITECTURE.md`. Evidence: `research/raw/T18-remote-access-options.md` (web search snippets; most facts
> there are UNVERIFIED and stay UNVERIFIED here). Related: `THREAT_MODEL.md` (IDs cited below), `SECURITY_ARCHITECTURE.md`,
> `NERONET_INTEGRATION.md`, `CROSS_PLATFORM_STRATEGY.md`, `adr/0008-network-zones-deny-by-default.md`.

## 1. Owner decision (binding, 2026-11-29)

NeroFS is reachable only from authorized networks (LAN, NeroNet) by default. Access from outside is possible **only through a
remote-access plugin that is disabled by default**, because enabling it puts the network at risk. Design goal: enabling it is
explicit, audited, reversible, and as safe as the evidence allows.

"As safe as the evidence allows" has a limit that this document states plainly: an internet-reachable file server is a higher-risk
system than a LAN-only one. The plugin reduces the risk. It does not remove it. See sec. 3 for the delta and sec. 10 for what cannot be guaranteed.

## 2. Scope

In scope: how an admin enables remote reach, which paths are allowed, what is forbidden, per-share and per-principal opt-in, device
enrolment, limits, kill switch, audit, tests, phase placement.

Out of scope: the NeroNet relay implementation (blocked on NeroNet interface documentation, `NERONET_INTEGRATION.md` banner), the
management API itself (`MANAGEMENT_PLANE.md`), remote *administration*. **The admin API, web UI and metrics are never exposed through this plugin**
(they stay bound to the admin zone, TM-XT-04, TM-CR-06). Remote access is data-plane only.

## 3. Threat model delta when enabled

Baseline (plugin disabled): listeners accept only zones the admin bound (ADR-0008); the `public` zone has no listener (TM-NW-03).
When enabled, a listener may accept traffic from the `public` zone for the listed protocols. ADR-0008 says "a follow-up ADR is needed if a public listener mode is
ever added"; ADR-0011 is that follow-up. The owner accepted ADR-0010 and ADR-0011 on 2026-11-30.

| Threat | Existing IDs | What changes when remote is on | Mitigation in this design |
|---|---|---|---|
| Pre-auth parsing of hostile bytes from anywhere on the internet | TM-MP-01, TM-MP-02, TM-MP-05 | Attacker class moves from "on my LAN" to "any host". Pre-auth attack surface is the TLS stack and the HTTP/QUIC/SMB/RPC parser | Smallest possible pre-auth surface (TLS handshake with required client certificate before any application byte, sec. 5.2); edge in a separate least-privilege process; fuzzing; per-source connection limits (sec. 7.3) |
| Credential brute force and stuffing | TM-AC-09 | Reachable from botnets | No password-only remote auth; client certificate is required before any credential is read; lockout and exponential delay; OIDC + WebAuthn at the IdP |
| Stolen device credential | TM-CC-01 | Stolen certificate now usable from anywhere | Short-lived device certs (days), key in TPM/enclave where available (UNVERIFIED per platform), revocation epoch (target <= 5 s, TM-AC-07), geo/IP allow-list, anomaly hook |
| Compromised device exfiltrates what the user can read | TM-CC-02 | Same, but harder to notice off-LAN | Per-device policy, remote-reachable shares are opt-in and minimal, bulk-read anomaly alerts. Cannot be fully prevented |
| Admin takeover | TM-CR-06, TM-NW-02 | Attacker who gets an admin session can enable exposure | Admin API not remote; enabling needs fresh MFA, typed confirmation, optional second admin; every step audited and exported off-box |
| Downgrade to plaintext or weak auth | TM-AC-04, TM-CR-01, TM-CR-04 | Active attacker on the path | TLS 1.3 only on remote paths; no AUTH_SYS, no NTLM, no SMB signing-off; NFS plaintext fallback forbidden (sec. 6) |
| Relay or tunnel operator reads or alters traffic | TM-NW-05 | New third parties on path | End-to-end TLS/SMB encryption independent of transport; relays are untrusted carriers; third-party tunnels off by default |
| Accidental exposure (wrong bind, router port-forward) | TM-NW-03 | Plugin creates the exposure on purpose, so mistakes become reachable | Exposure report before enabling; self-test from outside optional (sec. 5.1); explicit list of ports; startup refuses unlisted public binds |
| Ransomware from a remote device | TM-RW-01, TM-RW-02 | More compromised endpoints possible | Snapshots and recovery remain the guarantee; remote sessions can be throttled or made read-only by anomaly hook |
| Stale or cached data after revoke | TM-CX-04 | Devices outside the managed LAN are less managed | Server-side revoke is guaranteed; client copies are not (sec. 10) |
| Zone spoofing and reverse proxies hiding the real source | TM-NW-01 | A proxy or tunnel makes all peers look like one address | Zone from local interface plus authenticated identity, never from `X-Forwarded-For`-style headers; PROXY protocol only from a configured peer address (sec. 5.3) |
| Supply chain of the edge and tunnel components | TM-SC-01..04 | New dependencies in the exposed path | Minimal dependency list, `cargo deny`, no third-party tunnel binary bundled, reproducible signed builds |
| Tunnel software vulnerabilities | (T18: frp CVE-2026-40910, CVE-2026-73564) | Using a self-hosted tunnel adds an internet-facing parser | frp is not a dependency; its CVEs are used as test cases (sec. 11) |

New threat IDs proposed for `THREAT_MODEL.md` (**not registered; this task does not edit that file**): TM-RA-01 enable-flow
bypass or silent enablement; TM-RA-02 exposure outliving expiry or kill; TM-RA-03 remote session survives revocation; TM-RA-04 per-share
opt-in bypass; TM-RA-05 forged client identity or claims at the edge/proxy boundary; TM-RA-06 downgrade to plaintext NFS or unsigned SMB;
TM-RA-07 enrolment abuse (token theft, rogue CA); TM-RA-08 audit loss while exposed.

## 4. Admin experience: enabling and the danger acknowledgement

### 4.1 Preconditions (the plugin refuses to arm if any fails)

The plugin runs a **preflight** and shows a pass/fail list. All must pass; there is no override flag.

1. Network gate (ADR-0008) and management plane are running. The admin API is not bound to a zone that the plugin will expose.
2. At least one **remote path** (sec. 6) is configured with valid certificates (mechanisms of `SECURITY_ARCHITECTURE.md` sec. 11).
3. Every principal holding an admin RBAC role has MFA enrolled (WebAuthn preferred, OIDC-asserted MFA accepted, TOTP not accepted for
   admins; proposal) and the acting admin authenticated with MFA within the last 5 minutes.
4. At least one **off-box audit sink** is configured and healthy (syslog/OTLP/SIEM, `SECURITY_ARCHITECTURE.md` sec. 7), because
   an attacker who owns the box can edit local logs (TM-MC-06). Local-only audit blocks arming.
5. Rate limits, lockout and session TTL are set (defaults exist, sec. 7.3).
6. At least one share has `remote_access = allow` and at least one principal or group has `remote_allowed` (otherwise arming has no effect; warn, do not block).
7. The kill switch (sec. 8) has been tested by `nerofs remote selftest` (starts a loopback-only dummy listener, kills it, confirms closure) at least once in the last 30 days (proposal).

### 4.2 Two-step enable with typed confirmation

```mermaid
sequenceDiagram
  autonumber
  actor A1 as Admin (owner role)
  actor A2 as Second admin (if configured)
  participant UI as CLI or management UI
  participant RA as Remote-access plugin
  participant AUD as Audit log (+ off-box sink)

  A1->>UI: nerofs remote arm --paths https --ttl 7d
  UI->>RA: arm(request) with fresh MFA proof
  RA->>RA: preflight (sec. 4.1)
  RA->>AUD: remote.arm.requested
  RA-->>UI: exposure report: ports, protocols, zones, remote-enabled shares and principals, warnings, expiry
  UI-->>A1: danger acknowledgement text and cooling-off timer
  Note over RA: cooling-off: confirm is refused for 10 minutes (proposal)
  A1->>UI: nerofs remote confirm --phrase "ENABLE REMOTE ACCESS FOR <instance-name>"
  UI->>RA: confirm(phrase, fresh MFA proof)
  opt two-person rule (off by default; an owner may switch it on)
    RA->>A2: approval request (out-of-band notification)
    A2->>RA: approve with own MFA
  end
  RA->>RA: bind listeners, load certs, start edge
  RA->>AUD: remote.enabled (actor, approver, expiry, exposure report hash)
  RA-->>UI: enabled until expiry
```

Properties:

- **Step 1 (arm)** only computes and shows the exposure report and starts the cooling-off timer. No listener opens. Arm requests
  expire after 30 minutes.
- **Step 2 (confirm)** requires typing a phrase that contains the instance name, so a pasted command from another host fails. Requires a
  fresh MFA proof (not older than 5 minutes) bound to this action (WebAuthn assertion over the request hash).
- **Danger acknowledgement text** (fixed, not marketing): states that the server will accept connections from the public internet on the listed
  ports, lists the shares and principals reachable, states that client copies of data cannot be recalled, and states the expiry date.
- **Role.** Only the `owner` RBAC role may arm (`SECURITY_ARCHITECTURE.md` sec. 3 lists owner, admin, operator, auditor, share-admin). An `admin`
  may disable, kill, and edit per-share opt-ins; **widening exposure always needs the owner**.
- **Never silent.** Config file edits, API calls or restarts cannot enable the plugin. Enabled state lives in the control-plane catalog with
  a signed record (actor, time, expiry); a config file that sets `enabled = true` is ignored and raises an alarm (TM-NW-02).
- **Expiry and re-confirmation.** Default TTL 7 days, maximum 30 days (proposals). Warnings at 24 h and 1 h before expiry through the audit/alert
  channel. At expiry the plugin disables itself: listeners close, remote sessions are revoked. Extending needs a new confirm with MFA; it is
  a new `remote.enabled` record, not a silent renewal. There is no "never expires" setting.
- **Clock safety.** Expiry uses the monotonic clock since enable plus wall-clock cross-check; a clock rolled back by more than 5 minutes
  disables the plugin (TM-RA-02, proposed).
- **Restart behaviour.** After a restart the plugin re-opens listeners only if the persisted record is unexpired and the preflight passes again;
  otherwise it stays disabled and alerts.

### 4.3 Reversibility

`disable` (graceful: stop accepting, drain sessions up to 60 s, then revoke), `kill` (immediate, sec. 8), expiry (automatic) and uninstall are
all available without the network, through the local Unix socket (sec. 8). Disabling restores the exact baseline: no `public` listener, no remote
sessions, no remote device trust. Per-share opt-in flags are preserved but inert, and are shown in the UI as "remote allowed (plugin off)".

### 4.4 Plugin state machine

```mermaid
stateDiagram-v2
  [*] --> Disabled
  Disabled --> Armed: arm (owner, MFA, preflight ok)
  Armed --> Disabled: arm expires (30 min) or cancel
  Armed --> Enabled: confirm (phrase, MFA, optional 2nd admin, after cooling-off)
  Enabled --> Enabled: re-confirm extends expiry (new record)
  Enabled --> Draining: admin disable
  Draining --> Disabled: sessions revoked
  Enabled --> Disabled: TTL expiry
  Enabled --> Killed: kill switch
  Enabled --> Tripped: automatic trip
  Tripped --> Disabled: admin acknowledges
  Killed --> Disabled: admin acknowledges
  note right of Tripped
    trip causes: audit sink down, cert invalid,
    clock rollback, anomaly threshold,
    edge process crash loop
  end note
```

`Tripped` and `Killed` behave identically (all remote listeners closed, all remote sessions revoked); they differ only in the audit reason.
Leaving them requires an admin acknowledgement, and the plugin returns to `Disabled`, never directly to `Enabled`.

## 5. Architecture of the plugin

### 5.1 Pieces

| Piece | Kind | Role |
|---|---|---|
| Remote-access control | K1 in-process built-in (feature `plugin-remote-access`, runtime-disabled) | State machine (sec. 4.4), preflight, grants, exposure report, per-share/principal opt-in evaluation as a `policy.veto`, session registry for remote sessions, kill switch |
| Remote edge | K1 helper process from the same signed build (`nerofs-remote-edge`), supervised by the control piece | Binds public listeners, terminates TLS/QUIC, enforces client-certificate requirement, rate limits, pre-auth limits, then forwards authenticated traffic to the core |
| Core protocol adapters | existing (`nerofs-webdav`, `nerofs-s3`, `nerofs-api` data routes, `nerofs-smb`, `nerofs-nfs`) | Unchanged parsing and policy path; they receive the connection with a zone and a verified device identity |

Why a separate helper process (decision in ADR-0011): the public-facing code is the part most likely to be fuzzed by attackers. If it
runs inside the main process, a memory-safety bug in the TLS/HTTP/QUIC stack gives access to the metadata engine, journal and keys.
T18 independently suggests a "separate, least-privilege process" for the remote-access plugin. Cost: IPC and a trust boundary to design carefully (sec. 5.3). A second option, running the
edge in-process, is allowed only for path (a) because it adds no new public listener.

### 5.2 Pre-auth order of operations on a public listener

1. Accept. Per-source and global pre-auth limits checked (connection count, handshake rate, bytes, time).
2. TLS 1.3 handshake **requiring a client certificate** that chains to the NeroFS device CA (or an admin-configured CA) and is not revoked or expired. A client without one never
   reaches HTTP/SMB/RPC parsing; the connection closes with a generic TLS alert (TM-MP-04: no banner or version string).
3. Device id extracted from the certificate; revocation epoch check.
4. Only then application bytes are read; user authentication (OIDC token, SigV4, session cookie, Kerberos where relevant) follows.
5. Policy engine evaluates principal x device x zone x share x op, plus the remote-specific rules of sec. 7.

### 5.3 Edge-to-core boundary

- Unix domain socket in a 0700 directory owned by the service user; peer checked with `SO_PEERCRED`.
- The edge sends the core an **authenticated connection descriptor**: device id, certificate fingerprint, remote peer address, path kind, and the byte stream. The core
  does not trust headers in the stream for identity or zone (TM-NW-01, TM-RA-05); the zone for such connections is assigned by the core from the **listener** the edge
  holds (zone `public`, recorded in the edge's grant), not from anything inside the traffic. Descriptor integrity relies on the socket
  being private to the service user.
- The edge process runs as its own user with no access to the data directories, metadata, journal or server keys. It holds only the TLS
  server key for its listeners (`secret.read remote-tls-key`) and the device CA public certificate. systemd sandboxing, seccomp, no write access
  to the filesystem except its own runtime directory (Linux; other OS UNVERIFIED).
- If the edge process dies, the control piece does not respawn it more than the crash budget (5 in 10 minutes, proposal); then `Tripped`.

## 6. Remote paths, ranked

Ranking reflects exposure (lowest first), not popularity. All evidence is from T18 and is **UNVERIFIED** unless marked otherwise
(T18 used web search snippets, no pages in full).

```mermaid
flowchart LR
  subgraph Outside["Outside network"]
    C1[Device with NeroNet client]
    C2[Browser, app, WebDAV, S3 client<br/>with device certificate]
    C3[Windows or other SMB over QUIC client]
    C4[NFS client with RFC 9289 TLS]
  end
  subgraph Net["Untrusted internet"]
    R[NeroNet relay or WireGuard peer]
    I((Internet))
  end
  subgraph Site["Site network"]
    FW[Firewall: only listed ports]
    NNI[NeroNet or WireGuard interface<br/>zone neronet]
    EDGE[nerofs-remote-edge<br/>zone public listeners]
    CORE[NeroFS core<br/>policy engine, shares]
  end
  C1 --> R --> NNI --> CORE
  C2 -->|TCP 443, TLS 1.3, mTLS| I --> FW --> EDGE --> CORE
  C3 -->|UDP 443, QUIC, TLS 1.3| I --> FW --> EDGE
  C4 -->|TCP 2049, TLS, mTLS| I --> FW --> EDGE
```

### Path (a): NeroNet relay or WireGuard - preferred, no new public port from NeroFS

- **What.** The remote device joins the same overlay as the server. NeroFS keeps its listeners on the `neronet` zone and sees an ordinary
  NeroNet peer, possibly with `path = Relayed` (`NERONET_INTEGRATION.md` sec. 3 `Classification.path`).
- **Variants.**
  - (a1) **NeroNet relay.** NeroFS opens nothing new; remote reach is provided by NeroNet. The plugin's job is policy: allow `path = Relayed` and
    peers from outside the LAN for opted-in shares. NeroNet's interface is **unknown** (no documentation, Planned/Unknown); this variant is blocked until
    the owner provides it.
  - (a2) **Externally managed WireGuard** (kernel or userspace) as the overlay: NeroFS only binds to the WireGuard interface. WireGuard has public-key authentication
    only: no user identity, no MFA (T18), so identity and MFA remain NeroFS's job (device certificate plus OIDC/WebAuthn at the protocol layer). One UDP port is exposed by WireGuard, not by NeroFS.
  - (a3) **NeroFS-embedded WireGuard** (BoringTun, BSD-3-Clause per T18 snippet; licensing and maintenance UNVERIFIED; the GotaTun fork is MPL-2.0 after 2026-03-05 and
    needs a licence check before any use): **not planned**; listed so nobody adds it without an ADR.
- **Why preferred.** No NeroFS-owned public listener: the pre-auth surface of NeroFS stays the LAN/NeroNet surface (TM-NW-03 not weakened).
  The WireGuard UDP port or NeroNet relay port is a separate component with its own risk.
- **Residual risk.** "On the VPN means trusted" (TM-NW-04): membership is only an input. Relay nodes are untrusted carriers (TM-NW-05): end-to-end SMB encryption/signing, NFS
  krb5p/TLS and HTTPS still apply.
- **Status.** Planned (a1: blocked on NeroNet docs; a2: documentation and policy only).

### Path (b): HTTPS (WebDAV, S3, REST data routes) behind mTLS device certificates + OIDC + WebAuthn MFA

- **What.** A TCP 443 listener on the edge. Requires (1) device client certificate (sec. 5.2), (2) user authentication via OIDC with MFA asserted
  by the IdP (WebAuthn/passkeys preferred), then (3) an application credential that non-browser clients can use.
- **Clients that cannot do WebAuthn.** WebDAV and S3 clients cannot run a WebAuthn ceremony. Expected design (T18: **UNVERIFIED**, not researched): the user performs the WebAuthn login at the IdP in a browser or in the agent,
  receives a short-lived token (OIDC access token, or STS-style temporary S3 key per `SECURITY_ARCHITECTURE.md` sec. 2), and the client presents it together with its device certificate.
  Long-lived static S3 access keys are **not valid** on the remote path. WebDAV Basic authentication is refused.
- **Mobile.** The mobile apps already use the HTTPS API (`ARCHITECTURE.md` sec. 2; `CROSS_PLATFORM_STRATEGY.md` sec. 6-7), so this is their remote path.
- **Header and proxy rule.** Any reverse proxy in front (identity-aware proxy such as Pomerium, T18: Apache-2.0 per secondary source, UNVERIFIED) is an admin choice outside the plugin; the plugin does not trust
  forwarded identity headers unless the admin lists the proxy's source address and its mTLS identity (TM-RA-05).
- **Evidence.** mTLS device certificates via step-ca: **UNVERIFIED** (not searched in T18); NeroFS's own enrolment is in `SECURITY_ARCHITECTURE.md` sec. 11.
- **Status.** Planned; depends on Phase 5 (S3/WebDAV) and the device enrolment flow (Phase 4).

### Path (c): SMB over QUIC (TLS 1.3, certificate-based), only where clients support it

- **What.** SMB 3.x over QUIC on UDP 443 (T18, Microsoft docs URL; Windows Server 2025 and Windows 11 24H2 or later per search snippet; Windows Server 2025 page still carried
  a PREVIEW notice in T18, so GA status is **UNVERIFIED**). Client certificate access control exists in the Microsoft design (T18).
- **NeroFS requirements.** Client certificate required (not optional); SMB 3.1.1 signing/encryption still mandatory inside the tunnel; no NTLM; Kerberos or NeroFS-issued credentials only; guest disabled.
- **Open items.** A Rust QUIC stack (quinn, s2n-quic) is **UNVERIFIED** (not searched); Samba 4.23+ QUIC client claim is **UNVERIFIED**; Linux and macOS client support **UNVERIFIED**. Implementation also depends on the SMB server (Phase 3) being complete.
  No known SMB-over-QUIC CVE was checked (T18: UNVERIFIED). The listener exposes the SMB parser to the internet, which is the highest-value target in the table (T18).
- **Status.** Researching. Not scheduled; may be dropped if client support does not materialize.

### Path (d): NFS over TLS (RFC 9289) with **mandatory** mTLS

- **What.** ONC RPC with TLS (RFC 9289, Proposed Standard, Sep 2022; T18 corrects the brief: it is a general RPC document, not NFS-only). RFC 9289 allows a policy to fall back
  to plaintext (T18).
- **NeroFS rules.** Plaintext fallback **forbidden**: a connection that does not complete TLS with a valid client certificate is closed before any RPC is processed. AUTH_SYS never accepted from `public` (`SECURITY_ARCHITECTURE.md` sec. 4). NFSv4.1+ only
  on a single TCP port; **NFSv3, MOUNT, NLM/NSM, rpcbind are not exposed remotely** (they need extra ports and carry weak identity, TM-AC-02, TM-AC-03).
- **Open items.** Linux and other client implementation status of RFC 9289 is **UNVERIFIED** (T18). Depends on NeroFS Phase 5 NFS-over-TLS. Mutual authentication
  at the RPC layer vs TLS-layer certificates must be specified; the RFC text was not read in full by T18.
- **Status.** Planned (after Phase 5), lowest priority. Allowed to remain unimplemented if client support is not verified.

### Explicitly forbidden

| Forbidden | Reason | Enforcement |
|---|---|---|
| Raw SMB (TCP 445) on a public interface | Direct pre-auth exposure of the SMB parser; legacy features; TM-AC-04, TM-CR-01 | Edge and listener binder refuse TCP 445 and 139 on zone `public`; startup self-check; test `ra_refuse_smb445_public` |
| Raw NFS (TCP/UDP 2049 without TLS) and rpcbind (111), mountd, NLM | AUTH_SYS identity forgery, handle guessing (TM-AC-02, TM-AC-03), plaintext | Same binder refusal; TLS-less NFS listener has no `public` binding option |
| Plaintext HTTP, FTP, WebDAV Basic over HTTP | TM-CR-04 | HTTP listener on `public` cannot exist; redirect is also not offered |
| Third-party public tunnels **by default**: Tailscale Funnel, Cloudflare Tunnel, frp, ngrok | T18: Funnel makes the service publicly routable by design, and a community report (anecdotal) says Funnel on port 443 exposes all paths behind a reverse proxy with no per-path control; Cloudflare Tunnel terminates TLS at a third party, conflicting with data sovereignty; frp had CVE-2026-40910 (auth bypass in HTTP vhost routing, affected 0.43.0 to 0.68.0, fixed 0.68.1, NVD 9.1) and CVE-2026-73564 (SSH Tunnel Gateway parser, affected 0.53.0 to 0.70.1; the T18 text states "fixed in 0.70.1", which overlaps the affected range, so the fixed version is **UNVERIFIED**) | Not offered as a preset. Optional **per-tunnel admin opt-in**: the admin names the tunnel endpoint and accepts a separate danger acknowledgement stating that a third party sees or terminates traffic; the zone for traffic arriving through it is still `public`; mTLS device certificate and end-to-end application authentication remain mandatory, so the tunnel operator cannot authenticate as a user |
| Wildcard or "any" bind (0.0.0.0, ::) on the edge | TM-NW-03 | Edge binds only addresses listed in its grant |
| Remote admin API, web UI, metrics | TM-CR-06, TM-XT-04 | Not routable through the edge; tested |
| NTLM, guest, anonymous, AUTH_SYS, static long-lived keys on remote paths | TM-AC-05, TM-CR-01, TM-AC-02 | Remote auth profile rejects them |

Other candidate transports from T18 stay as references only: Headscale (self-hosted control plane; operating it is a security-critical service; version claims UNVERIFIED), OpenZiti
(overlay with no inbound ports, complexity cost, UNVERIFIED), NetBird (AGPL since v0.53.0 per its own blog, so behavior reference only), Teleport (licence UNVERIFIED). NeroFS does not depend on any of them.

## 7. Authorization model for remote sessions

A request is allowed on a remote path only if **all** hold (the policy engine implements this as a `policy.veto` plus normal ACL evaluation; any false means deny):

```text
plugin.state == Enabled and now < plugin.expiry
and listener.bound_to(zone) and path in plugin.allowed_paths
and share.remote_access == allow                    # per-share opt-in, default deny
and principal.remote_allowed                        # per-principal or per-group opt-in, default deny
and device.enrolled and device.cert.valid and not revoked(epoch)
and device.remote_trust >= share.remote_min_trust   # attestation level, sec. 7.2
and source_allowed(geo/IP allow-list)               # if configured
and session.age < session_ttl and not anomaly.blocked(principal, device)
and normal policy: principal x device x zone x share x op, and object ACLs
```

Zone membership alone never grants (TM-NW-04; `NERONET_INTEGRATION.md` principle 2).

### 7.1 Per-share and per-principal opt-in

- A share has `remote_access = deny | allow` (default `deny`). Creating a share, restoring a share or importing a share never sets `allow`.
- A principal or group has `remote_allowed = false | true` (default false). Admin roles cannot use remote data access with an admin identity; they need a separate non-admin principal (proposal).
- Per-share `remote_mode = read_only | read_write` (default `read_only`), `remote_min_trust`, `remote_offline_cache = forbid | allow` (advisory for cooperating agents, sec. 10).
- Changing any of these is an audited admin action; widening needs `share-admin` and, while remote is enabled, an MFA step-up.
- The management UI shows a **remote exposure view**: every share and principal reachable remotely right now, derived from the same rule above.

### 7.2 Device enrolment and attestation

- Enrolment uses the flow in `SECURITY_ARCHITECTURE.md` sec. 11: admin-issued one-time token, key generated on the device (TPM/Secure Enclave/Android Keystore where available; availability per
  platform UNVERIFIED, `CROSS_PLATFORM_STRATEGY.md` sec. 8 feasibility table rates attestation Medium on Windows, macOS, iOS and Android and Low-Medium on Linux), CSR, short-lived client certificate (days).
- Remote use needs a separate **remote enrolment flag** granted by an admin per device. A LAN-enrolled device is not remote-capable by default.
- Attestation level is a policy input (`DeviceContext`), never a grant (`CROSS_PLATFORM_STRATEGY.md` sec. 9). A software-key device gets a lower trust level, which a share may refuse.
- Enrolment tokens: single use, expire in 15 minutes (proposal), only creatable while the acting admin has fresh MFA. Enrolling over a remote path is **not allowed**; first enrolment happens on LAN/NeroNet. Re-enrolment of an expiring certificate may happen remotely, authenticated by the old certificate plus a fresh user MFA.
- Revocation: certificate expiry, explicit revoke, or user disable, applied through the revocation epoch (target <= 5 s, TM-AC-07; to be tested).

### 7.3 Session TTL, limits, lockout

All values are proposals, to be tuned by test; every limit is configurable only within safe bounds.

| Control | Default |
|---|---|
| Remote session absolute TTL | 8 h; re-authentication (token refresh with MFA claim age <= 1 h for write sessions) |
| Idle timeout | 15 min for browser/API sessions; protocol sessions per protocol keepalive |
| Pre-auth connections per source address | 20 concurrent, 10 handshakes/s; global cap per listener |
| Failed authentication | exponential delay per source and per principal; lockout after 5 failures in 10 min for 15 min, reset by admin; lockout does not reveal whether the account exists (TM-AC-09, TM-AC-08) |
| Request rates | per device and per principal token buckets; `Depth: infinity` PROPFIND and unbounded listings refused (TM-MP-03) |
| Bulk transfer | per-session daily byte cap, default off, configurable; anomaly hook (sec. 7.4) |
| Max frame and body sizes | as `THREAT_MODEL.md` TM-MP-02 |

### 7.4 Geo/IP allow-lists and anomaly hooks

- **IP/CIDR allow-list** per path and per principal group: exact; evaluated on the connection's real peer address (TM-NW-01).
- **Geo allow-list**: a country-level filter needs a GeoIP database, whose licence, accuracy and update source are **UNVERIFIED** (not researched). Geo is therefore advisory and never the only control; VPN and
  carrier-grade NAT defeat it. Marked Planned, optional.
- **Anomaly hooks** (event stream `remote.*`): impossible travel between sessions of one principal, certificate used from new network, bulk read volume above baseline, spike of
  denied requests, enumeration patterns. Actions per rule: alert, throttle, force re-authentication, make the principal's remote sessions read-only (as `SECURITY_ARCHITECTURE.md` sec. 6 for ransomware), revoke the device, or `Trip` the plugin.
  Third-party detectors are K2 plugins that can only recommend; the core executes. Baselines and thresholds are UNVERIFIED and need data from real use.

## 8. Kill switch

`nerofs remote kill` (alias `nerofs plugin kill org.nerofs.remote-access`):

1. Works from the local console over the Unix socket, authorized by OS group (`nerofs-admin`), with no network, no MFA prompt and no dependency on the management API or the IdP (an attacker flooding the network
   or an admin who lost MFA must still be able to close exposure). It is available in the management UI and API as well (needs `admin` role).
2. Actions in order: (1) stop accepting on all remote listeners (close sockets); (2) mark plugin `Killed`, persisted; (3) revoke all sessions whose zone is `public` or whose path was remote, through a revocation-epoch bump;
   (4) terminate the edge process; (5) deny any remaining remote-flagged connection in the core; (6) write `remote.killed` to the audit log, local and off-box.
3. Targets (UNVERIFIED, to be measured): listeners closed <= 2 s; no new operation served to a revoked remote session <= 5 s (the revocation bound of TM-AC-07).
4. Idempotent; safe to run when the plugin is already off; running it twice changes nothing.
5. Triggers other than an admin: `Tripped` conditions of sec. 4.4 call the same code path.
6. Restart does not re-enable after a kill (state `Killed` persisted until an admin acknowledges).

## 9. Audit

All events go to the append-only, hash-chained audit stream (`SECURITY_ARCHITECTURE.md` sec. 7) and to the required off-box sink. Event names are proposals.

| Event | Fields (besides common chain fields) |
|---|---|
| `remote.arm.requested`, `remote.enabled`, `remote.disabled`, `remote.expired`, `remote.killed`, `remote.tripped` | actor, approver, reason, expiry, exposure-report hash, preflight result |
| `remote.config.changed` | before/after of paths, ports, allow-lists, limits |
| `remote.share.opt_in`, `remote.principal.opt_in` | actor, share or principal, mode |
| `remote.device.enrolled`, `remote.device.revoked` | device id, attestation level, cert fingerprint, actor |
| `remote.conn.accepted`, `remote.conn.rejected` | source address, path, reason (no client cert, bad cert, revoked, rate limit, not allowed), sampled for rejected pre-TLS noise with counters |
| `remote.session.start`, `remote.session.end` | principal, device, path, share list, bytes in/out, end reason |
| `remote.auth.fail`, `remote.lockout` | principal (hashed if unknown), source, count |
| `remote.policy.deny` | machine-readable reason (admin-visible only; the client gets a generic error) |
| `remote.anomaly` | rule, score, action taken |

Data-access events remain those of the core (`SECURITY_ARCHITECTURE.md` sec. 7: deny always, allow sampled or full per share); for remote sessions **full** logging of allows is the default.
If the off-box sink is unreachable beyond its spool limit, the plugin `Trips` (TM-RA-08, proposed).

## 10. Data at rest on remote devices

Reuses the analysis of `CROSS_PLATFORM_STRATEGY.md` sec. 1 and 8 (challenge C2).

**NeroFS can guarantee (server side):** no new access after revocation or zone/authorization loss within the revocation bound (<= 5 s target, to be tested); a stolen handle or URL stops working
once the principal or device is revoked; every decision is audited.

**NeroFS cannot guarantee (client side):**

1. Erasure of bytes already delivered. OS page caches, Windows Offline Files / Cloud Files placeholders, macOS File Provider replicas, mobile app sandboxes, backups and screenshots may keep data.
2. That an OS will unmount, hide or evict on a network change. Feasibility table (`CROSS_PLATFORM_STRATEGY.md` sec. 8): evicting local copies on revoke is Medium on Windows (Cloud Files only), macOS (File Provider only), iOS and Android (own cache only),
   Low on Linux; preventing offline reading of already-synced data is Low on Windows, macOS, Linux and Medium on iOS/Android through an own TTL-key scheme.
3. Anything on a device where the agent is stopped, removed or tampered with. Remote devices are more likely to be unmanaged, so this risk is higher than on LAN.

**Consequences for the plugin:** (i) remote paths (b) with the NeroFS agent or apps are preferred over native mounts for data that must not linger, because only NeroFS-controlled clients can apply `remote_offline_cache = forbid`, short cache TTLs and
eviction on revoke; (ii) native mounts via paths (c) and (d) leave the data to the OS and must be labelled in the UI as "data may remain on the device"; (iii) read-only default for remote shares reduces ransomware impact but not exfiltration; (iv) product wording is the C2 wording: "NeroFS revokes server access
when a device leaves authorized networks, and the NeroFS agent removes or evicts local copies where the operating system permits. Data already read by a device cannot be recalled." The words "inaccessible" or "secure remote access" without this qualification must not appear in UI or marketing.

## 11. Fuzzing and tests of the exposed surface

- Fuzz targets: the edge's TLS configuration and certificate parsing, HTTP request parser path, QUIC packet handling (when path (c) exists), the edge-to-core descriptor decoder, the device-certificate extraction code, the `remote.*` config parser.
- Regression cases modelled on T18's frp findings (not using frp): HTTP routing that selects a backend or auth rule from a client-controlled field (compare CVE-2026-40910 "routeByHTTPUser" bypass class); a tunnel/gateway parser handling an attacker-supplied
  management channel (compare CVE-2026-73564 class). These descriptions are from T18 snippets and the advisories were not read (UNVERIFIED), so they are test ideas, not claims about frp internals.
- Port scan test: with the plugin disabled, an external scan sees no NeroFS port; with it enabled, only the listed ports.

## 12. Acceptance criteria (testable)

IDs `RA-AC-nn`. A criterion passes only with an automated test unless it says "review".

| ID | Criterion | Test |
|---|---|---|
| RA-AC-01 | Default install and every upgrade leave the plugin `Disabled` and open no `public` listener | `ra_default_disabled`; external port scan finds no NeroFS port |
| RA-AC-02 | `enabled = true` in a config file, an environment variable or a restart cannot enable the plugin; an alarm is raised | `ra_config_cannot_enable` |
| RA-AC-03 | Arm without fresh MFA (older than 5 min), by a non-owner, or when any preflight check fails is refused and audited | `ra_arm_requires_owner_mfa`, `ra_preflight_matrix` |
| RA-AC-04 | Confirm is refused before the cooling-off ends, with a wrong phrase, after the arm request expired, or without second-admin approval when the two-person rule is on | `ra_confirm_gates` |
| RA-AC-05 | At TTL expiry all remote listeners are closed and all remote sessions revoked; no operation succeeds after expiry plus the revocation bound | `ra_expiry_closes` (time-mocked); `ra_clock_rollback_disables` |
| RA-AC-06 | Kill switch closes all remote listeners <= 2 s and ends remote sessions <= 5 s (targets; thresholds fixed after the first measurement), works with the network and IdP unavailable, and is idempotent | `ra_kill_latency`, `ra_kill_offline`, `ra_kill_idempotent` |
| RA-AC-07 | After `Killed` or `Tripped`, a restart does not re-open listeners | `ra_no_reopen_after_kill` |
| RA-AC-08 | A TLS client without a valid client certificate gets no application bytes, no banner, and is closed; verified on paths (b), (c), (d) | `ra_no_cert_no_bytes` |
| RA-AC-09 | NFS over the remote path refuses plaintext, refuses TLS without a client certificate, refuses NFSv3/MOUNT/NLM/rpcbind | `ra_nfs_no_plaintext_fallback` |
| RA-AC-10 | Binding TCP 445, 139, 111, 2049 without TLS, plaintext HTTP, or 0.0.0.0/:: on zone `public` is refused at config validation and at startup | `ra_forbidden_binds` |
| RA-AC-11 | A share without `remote_access = allow`, or a principal without `remote_allowed`, is not listed and not accessible remotely, while still accessible on LAN | `ra_share_opt_in`, `ra_principal_opt_in` |
| RA-AC-12 | Remote exposure view equals the set computed by an independent test oracle for random policies | property test `ra_exposure_view_matches_oracle` |
| RA-AC-13 | Admin API, web UI and metrics are unreachable through any remote listener | `ra_admin_not_remote` |
| RA-AC-14 | Revoking a device or principal denies its next operation within the revocation bound (<= 5 s target) | `ra_revoke_latency` |
| RA-AC-15 | NTLM, guest, AUTH_SYS, WebDAV Basic, and long-lived static S3 keys are rejected on remote paths | `ra_weak_auth_rejected` |
| RA-AC-16 | Forwarded-identity headers and claims inside the traffic never change identity or zone | `ra_edge_header_spoof` |
| RA-AC-17 | Rate limit, lockout and pre-auth limits trigger as configured; lockout responses do not reveal account existence | `ra_limits`, `ra_lockout_no_oracle` |
| RA-AC-18 | If the off-box audit sink fails beyond the spool limit, the plugin trips and closes; every state change and every accepted/rejected connection class appears in the audit log | `ra_audit_failure_trips`, `ra_audit_completeness` |
| RA-AC-19 | The edge process cannot read the data directory, metadata, journal or server keys (OS-level test) and a crash loop beyond budget trips the plugin | `ra_edge_sandbox`, `ra_edge_crash_budget` |
| RA-AC-20 | Third-party tunnel presets do not exist; a tunnel endpoint opt-in shows its own acknowledgement and does not weaken RA-AC-08 | `ra_tunnel_opt_in` |
| RA-AC-21 | Fuzz targets of sec. 11 run in CI; no crash open at release | CI report |
| RA-AC-22 | Client-side limits text of sec. 10 appears in the UI and docs; the per-OS residual-data inventory exists (`CROSS_PLATFORM_STRATEGY.md` sec. 11 tests 1-3) | review plus test X4 |
| RA-AC-23 | Independent penetration test of the enabled configuration with no open critical or high finding before the plugin is marked beyond Experimental | review (external); not in this document's control |

## 13. Phase placement

| Step | Content | Depends on |
|---|---|---|
| Phase 3 | Zone gate, `StaticFabric`, listener-zone binding (ADR-0008); nothing remote yet | - |
| Phase 4 | Management plane, device enrolment, MFA for admins, off-box audit sinks, K1 plugin registry, kill command, `NeroNetFabric` (after NeroNet docs) | `MANAGEMENT_PLANE.md`, NeroNet docs |
| Phase 5 (late) | Remote access plugin control piece plus path (a) policy, path (b) HTTPS edge (after WebDAV/S3) | Phase 4 items above, S3/WebDAV |
| Phase 6 | Anomaly hooks, geo list (optional), path (c) SMB over QUIC if clients exist, path (d) NFS over TLS, external pen-test | Phase 5; client support checks |
| Phase 7 | Plugin may be called Production-ready only after RA-AC-23 and sign-off | - |

Status labels (NeroFS set): the plugin, each path and each control above are **Planned**; path (c) is **Researching**. Nothing is Implemented or Tested.

## 14. Open questions and UNVERIFIED list

1. NeroNet interface for relay paths (blocked, owner input).
2. Client support: Linux/macOS SMB over QUIC; Linux RFC 9289; Samba QUIC client claim (T18 UNVERIFIED).
3. SMB over QUIC server GA status and any CVEs (T18: not checked).
4. Rust QUIC and TLS stack choice (quinn, s2n-quic, rustls) goes through `RUST_TECHNOLOGY_EVALUATION.md`.
5. Internal CA implementation vs step-ca (`SECURITY_ARCHITECTURE.md` sec. 11 open item); Authelia/Authentik/WebAuthn flows not researched in T18.
6. GeoIP data source and licence.
7. Defaults in sec. 4 and 7.3 (TTL, cooling-off, lockout, caps) are proposals without measurement.
8. ~~Tunnel opt-in~~ — resolved 2026-11-30 (D17): third-party tunnels stay off by default, per-tunnel opt-in allowed.
9. ~~Two-person rule~~ — resolved 2026-11-30 (D17): one owner-role admin is sufficient because the admin is the accountable person; the second-admin approval is an optional policy, off by default.
10. New threat IDs TM-RA-01..08 need registering in `THREAT_MODEL.md` by the document owner.
