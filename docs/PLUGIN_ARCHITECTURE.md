# NeroFS - Plugin Architecture

> Status: **Accepted** design (ADR-0010, owner decisions D16 and D18, 2026-11-30). Nothing here is implemented; every feature is Planned.
> Decision record: `adr/0010-plugin-model.md`. First consumer: `REMOTE_ACCESS_PLUGIN.md` (`adr/0011-remote-access-plugin.md`).
> Evidence: `research/raw/T18-remote-access-options.md` Part B (web search snippets only; most items there are
> UNVERIFIED and are repeated as UNVERIFIED here). Related: `ARCHITECTURE.md` (sec. 1 driver 6, sec. 3),
> `SECURITY_ARCHITECTURE.md`, `THREAT_MODEL.md` (TM-SC-*), `LICENSE_COMPLIANCE.md`, `adr/0008-network-zones-deny-by-default.md`.

## 1. Goals and non-goals

Goals:

1. Optional or risky features are **off until an admin turns them on**, and turning them on is audited and reversible.
2. A plugin gets only the powers it declares and the admin grants (default deny, least privilege, revocable at runtime).
3. A broken or hostile plugin cannot corrupt data, bypass policy or stop the server. Failure mode is **fail closed**.
4. The plugin contract is versioned, so first-party and third-party plugins can evolve without rebuilding the core.

Non-goals:

- Plugins never replace the policy engine, journal, metadata engine or VFS. They hook into defined points only
  (`ARCHITECTURE.md` sec. 3 "Must never" column still applies to every plugin).
- No in-process native dynamic libraries (no `dlopen`, `abi_stable`, `stabby`, `xabi`). T18 Part B: these give no isolation and
  couple the plugin to the host ABI; not recommended for security-critical servers.
- No plugin marketplace is designed here. Distribution is a signed file or OCI artifact that the admin installs by hand.

## 2. Decision summary: three plugin kinds

| Kind | Name | Loaded how | Isolation | Trust level | Typical use |
|---|---|---|---|---|---|
| **K1** | Built-in plugin | Compiled into the `nerofs` binary behind a cargo feature; **registered at start but runtime-disabled** until enabled | None beyond the Rust module boundary; same process. Reviewed and built with the core | Part of NeroFS (AGPL-3.0-only) | Remote access control logic, NeroNet fabric, core ransomware signals, syslog/OTLP sinks, S3/local backends |
| **K2** | WASM extension | WebAssembly component run by Wasmtime; interfaces in WIT | Wasm sandbox; no ambient authority; host functions only; fuel and memory limits | Untrusted (third-party allowed) | Policy hooks, audit sink transforms, event handlers, extra detectors |
| **K3** | Out-of-process plugin | Separate OS process; gRPC over a Unix domain socket (CSI-style) | Process boundary, separate user, systemd sandbox, cgroups; **not** a sandbox by itself (T18: go-plugin processes run with host-user rights unless the OS restricts them) | Untrusted to semi-trusted | Antivirus scanning, extra storage backends, identity providers, NeroCloud/NeroBrain connectors |

Why three and not one:

- K1 is the only kind that is safe for code that holds TLS private keys, binds sockets or sits on the hot path. T18 ranks cargo features
  the "simplest and safest for first-party modules" because there is no runtime supply-chain surprise. Cost: needs a rebuild to add one.
- K2 gives a typed, language-neutral sandbox (T18 top plugin pattern 1). Cost: runtime overhead, a host-function surface to design and
  keep small. It cannot host heavy native engines.
- K3 is the right shape for things that need native libraries, GPUs, long-lived connections or a different license/language (T18 top
  pattern 2; Kubernetes CSI is the model for a versioned storage contract). Cost: IPC latency, one more process to supervise.
- Choose **one** Wasm runtime, not two (T18: Extism and Wasmtime both build on the same engine; two runtimes double the attack surface).
  Decision: Wasmtime plus WIT. Extism rejected (less typed contracts).

### 2.1 Which kind each feature uses

| Feature | Kind | Reason | Phase (proposed) |
|---|---|---|---|
| Remote access | **K1** control and policy, plus a K1 helper process for the public-facing edge (see `REMOTE_ACCESS_PLUGIN.md` sec. 5) | Needs `net.listen`, TLS keys, policy veto in the connection path; Wasm cannot hold sockets safely; a third-party author must not get these powers | 5-6 (after Phase 4 gate and management plane) |
| Ransomware detection | K1 for the core signals (write-rate, entropy, rename churn, canaries; `SECURITY_ARCHITECTURE.md` sec. 6); K2 for extra detectors that consume events and may only *recommend* an action | The throttle action sits on the write path (K1). Extra detectors are advisory and benefit from sandboxing | 6 |
| Antivirus hook | **K3** | Scanning engines are large native code (ClamAV is GPL-2.0 per general knowledge, UNVERIFIED here; `LICENSE_COMPLIANCE.md` sec. 2 says GPL-2.0-only code never enters NeroFS, so it must stay a separate program) | 6 |
| Extra storage backends | K1 for local filesystem and S3-compatible (already core, `ARCHITECTURE.md` sec. 3 "Data plane"); **K3** for the rest | Backends need credentials and large data flows; CSI-style versioned gRPC contract | 5-6 |
| SIEM sinks | K1 for syslog (RFC 5424), OTLP, JSON files (already in `SECURITY_ARCHITECTURE.md` sec. 7); K2 for custom formatters and filters; K3 when a vendor SDK is required | Audit is security-critical; the built-in sinks must work with zero plugins | 4 (built-in), 6 (K2/K3) |
| NeroNet connector | **K1** (`NetworkFabric` trait, `StaticFabric` Phase 3, `NeroNetFabric` Phase 4; `NERONET_INTEGRATION.md` sec. 3) | The network gate classifies a connection before any protocol byte is parsed, so it cannot be out of process on the hot path. Interface still UNVERIFIED: NeroNet docs not provided | 4 |
| NeroCloud connector | UNKNOWN. Default **K3** | No NeroCloud documentation exists in the project. Speculation: a remote object tier or control-plane peer, which fits K3 | after docs |
| NeroBrain connector | UNKNOWN. Default **K3**, `data.read` read-only and scoped per share | No documentation. Speculation: an AI/indexing service wanting file content; high exfiltration risk, so it needs the strongest grant review | after docs |
| Identity providers beyond built-in | K1 for local/LDAP/Kerberos/OIDC; K3 for others | `SECURITY_ARCHITECTURE.md` sec. 2 lists the built-ins | 3-6 |

Speculation is marked; none of the NeroCloud/NeroBrain rows is a commitment.

## 3. Component view

```mermaid
flowchart TB
  subgraph Host["nerofs process"]
    subgraph PH["Plugin host (nerofs-plugin-host)"]
      REG[Registry<br/>manifests, state, grants]
      CAP[Capability broker<br/>grant check on every host call]
      LCM[Lifecycle manager<br/>verify, enable, health, kill]
      LIM[Limiter<br/>fuel, memory, deadlines, quotas]
    end
    subgraph K1S["K1 built-in plugins (cargo features)"]
      P1[remote-access control]
      P2[neronet fabric]
      P3[core ransomware signals]
      P4[syslog / OTLP sinks]
    end
    subgraph K2S["K2 Wasmtime instances (one per plugin)"]
      W1[policy hook component]
      W2[audit sink component]
      W3[event handler component]
    end
    POL[Policy engine]
    AUD[Audit log]
    CP[Control plane / management API]
    VFS[VFS and events bus]
  end
  subgraph K3S["K3 separate processes"]
    X1[antivirus service]
    X2[storage backend driver]
    X3[identity or connector]
  end
  HELPER[K1 helper process<br/>remote edge, same signed build]

  CP --> LCM
  LCM --> REG
  PH --> AUD
  K1S --> CAP
  K2S -- host functions --> CAP
  K3S -- gRPC over Unix socket --> CAP
  CAP --> POL
  CAP --> VFS
  POL --> PH
  P1 -. spawns and supervises .-> HELPER
  LIM --- K2S
  LIM -. cgroups, systemd .- K3S
```

Rules the diagram encodes:

1. Every call from any kind into NeroFS passes the capability broker. Every call is checked against the grant set and produces an audit
   record (sec. 8). K1 plugins use the same broker interface, even though they could bypass it in Rust; a lint (`clippy` + a
   `cargo deny`-style check on module paths, UNVERIFIED mechanism) forbids K1 plugins from importing core internals outside the broker API.
2. Plugins cannot call each other directly. They communicate only through host-defined events.
3. The plugin host belongs to the **control plane** side of the architecture. It owns plugin state; plugins own nothing persistent
   except what the host stores for them (a per-plugin key-value area, size-limited, wiped on uninstall).

### 3.1 Hook points

| Hook | Kinds allowed | Sync/async | Effect | Default on error |
|---|---|---|---|---|
| `policy.decide` (extra veto) | K1, K2 | sync, deadline 5 ms (proposal, to be measured) | Can only **add a deny**; cannot turn a deny into an allow | deny |
| `audit.emit` (sink) | K1, K2, K3 | async, batched, local spool | Receives a copy of audit records | spool, then alarm; sink marked `required` closes the feature that depends on it |
| `event.subscribe` (file, session, auth events) | K1, K2, K3 | async | Read-only notification | drop event, count, alarm |
| `scan.on_close` (content scan) | K3 | sync with timeout, per share | Allow, quarantine, deny | per-share `fail_closed` (default true on shares marked `scan: required`) |
| `backend` (chunk store) | K1, K3 | sync | Implements `DataPlane` object tier | EIO, never zero-fill (TM-MC-03) |
| `identity` (lookup, verify) | K1, K3 | sync | Produces a `Principal` candidate; the policy engine still decides | authentication fails |
| `network.fabric` | K1 | sync, pre-parse | Classifies a connection | `unknown` zone, refused |

A plugin can never raise its own privileges and can never relax a decision made by the core (the veto rule). "Fail open" is not a setting
anywhere except the `scan.on_close` per-share option, which defaults to closed for required shares and is shown as a warning when relaxed.

## 4. Capability model

A plugin declares the capabilities it needs in its manifest. The admin grants a subset. The default for every capability is **deny**.
The grant is a record in the control-plane catalog, audited, and can be revoked at runtime: revocation takes effect on the next host call
and tears down any resource the capability created (for example a listener).

### 4.1 Capability catalogue (proposed)

| Capability | Parameters (scope) | Allowed for kinds | Risk | Notes |
|---|---|---|---|---|
| `net.listen` | zone, address, port, protocol | K1 only | Critical | Subject to ADR-0008 zone binding. A listener bound to the `public` zone additionally needs an explicit public-listener ADR path (ADR-0011) |
| `net.connect` | list of hosts and ports, protocol; **no wildcards** | K1, K2 (host-mediated), K3 | High | K2 never opens sockets itself: the host performs the connection after checking the allow-list. Resolved IPs re-checked to block DNS rebinding into LAN or loopback |
| `meta.read` | share(s), field set (names only, attributes, ACLs) | K1, K2, K3 | Medium | Access-based enumeration rules apply to the plugin's own acting identity |
| `data.read` | share(s), path prefix, rate limit | K1, K3 (K2 only as bounded streaming reads, size cap) | High | Audit logs byte counts per call; the scan hook uses this implicitly for the one file being scanned |
| `data.write` | share(s), path prefix | K1, K3 | Critical | Goes through VFS and the journal like any client; never bypasses ACLs. No K2 |
| `policy.veto` | scope: operations and shares | K1, K2 | Medium | Add-deny only (sec. 3.1) |
| `audit.emit` | event name prefix for the plugin's own events | all | Low | Events are tagged with plugin id and cannot spoof core event types |
| `audit.sink` | sink name | K1, K2, K3 | Medium | Sees all records, so can read user names and paths |
| `event.subscribe` | event classes | all | Medium | |
| `secret.read` | named secret(s) | K1, K3 | High | Write-only API for admins, read only by the plugin that owns the name; never logged (TM-CR-05) |
| `admin.surface` | UI panel and CLI subcommand names | K1, K2 | Low | Plugin may add a settings page. It cannot add API routes outside `/api/v1/plugins/<id>/` |
| `kill.self` | none | all | Low | Always granted: a plugin can request its own shutdown |

Not offered, deliberately: arbitrary filesystem access, process spawn, raw sockets, access to other plugins, access to server keys
(handle MAC key, dataset KEKs), write access to the audit log, write access to policy or the catalog.

### 4.2 Grant rules

1. Grants are **per plugin version digest**. An upgrade that adds a capability does not inherit the grant; the admin reviews the diff.
2. Grants are scoped (share, host, zone). A scope-less grant is accepted only for `audit.emit`, `event.subscribe`, `kill.self`.
3. A grant can carry an expiry. Capabilities of risk Critical require an expiry (default 90 days, proposal) and re-confirmation.
4. Two-person rule is configurable for Critical grants and **off by default**: one owner-role admin is the accountable person (owner decision D17, 2026-11-30).
5. A grant never bypasses the zone gate, the policy engine or per-share opt-ins. A plugin that has `net.listen` still binds only to
   the zones the admin named.
6. The effective grant set is readable with `nerofs plugin grants <id>` and exported to the audit log at every start.

### 4.3 Manifest (illustrative, not a final schema)

```toml
[plugin]
id        = "org.nerofs.remote-access"
kind      = "builtin"            # builtin | wasm | process
version   = "0.1.0"
api       = ">=1.0, <2.0"        # plugin API range, sec. 6
license   = "AGPL-3.0-only"
digest    = "sha256:..."         # content digest of the artifact (not applicable to builtin: build id)

[requires]                       # what the plugin asks for; the admin grants a subset
capabilities = [
  { name = "net.listen",   scope = "zones=[public,neronet]; protocols=[https,quic]" },
  { name = "policy.veto",  scope = "ops=*" },
  { name = "audit.emit",   scope = "remote.*" },
  { name = "secret.read",  scope = "remote-tls-key" },
]

[limits]                         # requested ceilings; the host may lower them
memory_mib = 256
cpu_quota  = "50%"
```

## 5. Lifecycle

```mermaid
stateDiagram-v2
  [*] --> Available: built-in registered at start
  [*] --> Installed: admin installs artifact
  Installed --> Verified: signature and digest OK
  Installed --> Rejected: verification fails
  Verified --> Reviewed: admin reviews capability diff
  Available --> Reviewed: admin reviews capability diff
  Reviewed --> Enabled: admin grants and enables
  Enabled --> Degraded: health check fails
  Degraded --> Enabled: health recovers
  Degraded --> Disabled: failure budget exhausted (fail closed)
  Enabled --> Disabled: admin disables
  Enabled --> Killed: kill switch
  Degraded --> Killed: kill switch
  Killed --> Disabled: admin acknowledges
  Disabled --> Reviewed: re-enable (review again)
  Disabled --> Uninstalled: admin uninstalls
  Rejected --> [*]
  Uninstalled --> [*]
```

Steps:

1. **Install.** Admin supplies a plugin artifact (K2: `.wasm` component plus manifest; K3: OCI image or tarball plus manifest). Built-in
   (K1) plugins are present in the binary; their state starts `Available` and never runs code beyond registration.
2. **Verify signature.** The artifact must carry a signature that verifies against a trust root the admin configured. Choice of scheme:
   Sigstore/cosign or minisign is **UNVERIFIED** (`THREAT_MODEL.md` TM-SC-03 leaves the same choice open). Proposal: support detached
   minisign-compatible signatures with admin-imported publisher keys as the baseline, because it works offline and air-gapped; add
   cosign verification (keyless needs online Fulcio/Rekor access, so it cannot be the only path). The NeroFS release key is pinned in the
   binary; a third-party publisher key is imported explicitly and audited. Unsigned plugins are refused; there is no "skip verification"
   flag in production builds (same rule as TM-CR-08).
3. **Review capabilities.** The admin UI/CLI shows requested capabilities, risk levels, a diff against the previous version, the
   resource limits, and the plugin's declared outbound hosts. Nothing is granted by installing.
4. **Enable.** Capabilities are granted by an authenticated admin action. Plugins of risk class Critical (`net.listen` on a non-LAN zone,
   `data.write`) use the multi-step flow of sec. 5.1.
5. **Health.** K2: a `health()` export called on a timer under a deadline. K3: gRPC health protocol plus process supervision. K1:
   internal status. Consecutive failures move the plugin to `Degraded`, then `Disabled` when the failure budget is exhausted. For
   policy and security plugins this means the dependent feature closes (fail closed); it does not mean "run without it".
6. **Disable / kill switch.** `nerofs plugin disable <id>` is graceful (drain, then stop). `nerofs plugin kill <id>` is immediate: revoke
   all grants, close all resources the plugin owns, terminate the instance or process, state `Killed`. The kill command works over the
   local Unix socket with OS-level authorization (service group), so it does not depend on the network or on the plugin being healthy.
   A global `nerofs plugin kill --all` exists.
7. **Uninstall.** Revoke grants, delete the plugin's key-value area, remove the artifact, record the removal in the audit log. Audit
   records written by the plugin stay.

### 5.1 Enabling a plugin (sequence)

```mermaid
sequenceDiagram
  autonumber
  actor Admin
  participant API as Management API / CLI
  participant LCM as Lifecycle manager
  participant SIG as Signature verifier
  participant CAP as Capability broker
  participant AUD as Audit log
  participant PL as Plugin instance

  Admin->>API: plugin install artifact
  API->>LCM: install(artifact, manifest)
  LCM->>SIG: verify(signature, trust roots)
  SIG-->>LCM: ok / reject
  LCM->>AUD: plugin.install (digest, signer, result)
  Admin->>API: plugin review id
  API-->>Admin: capability diff, risk levels, limits
  Admin->>API: plugin enable id --grant net.connect=... (fresh MFA)
  API->>LCM: enable(id, grants)
  LCM->>CAP: stage grants
  LCM->>AUD: plugin.enable.requested
  alt risk class Critical
    API-->>Admin: danger acknowledgement challenge
    Admin->>API: typed confirmation (and second admin if configured)
  end
  LCM->>PL: start under limits
  PL-->>LCM: ready, health ok
  LCM->>CAP: activate grants
  LCM->>AUD: plugin.enabled (grants, limits, expiry)
  Note over LCM,PL: any failure before activation leaves the plugin Disabled and grants unstaged
```

## 6. Versioned plugin API and compatibility

- **K2:** WIT packages `nerofs:plugin-<world>@MAJOR.MINOR.PATCH` (worlds: `policy-hook`, `audit-sink`, `event-handler`; names are
  proposals). The component model gives typed, versioned interfaces (T18). Its stability status in the current Wasmtime release
  is **UNVERIFIED** (T18 only has a 2023 snippet saying the feature was judged robust); Phase 1 spike must confirm before ADR-0010 is accepted.
- **K3:** protobuf/gRPC package `nerofs.plugin.<service>.v<MAJOR>` plus a handshake that exchanges `api_version`, plugin id and
  a core-generated nonce. The contract style follows CSI (versioned gRPC services over a Unix socket; T18).
- **K1:** Rust traits in a `nerofs-plugin-api` crate, versioned with the workspace; compiled together, so compatibility is a compile-time
  matter.
- **Semver rules.** Patch: no interface change. Minor: additive only (new optional function, new optional field, new capability that
  existing plugins do not need). Major: anything else. The manifest declares an `api` range.
- **Compatibility policy (proposal).** The host supports the current major and the previous major for at least two minor releases of
  NeroFS after the new major ships, then drops the old one with a deprecation notice in release notes and a startup warning. A plugin whose range the host
  cannot satisfy is not started and is reported as `Rejected: incompatible api`, never run in a best-effort mode.
- **Capability evolution.** A new capability added in a minor version is off for existing plugins by definition (default deny).
- **Stability tiers** for interfaces: `stable`, `preview`, `experimental`, marked in the WIT/proto files. Only `stable` interfaces are
  covered by the policy above.

### 6.1 Conformance kit

A `nerofs-plugin-conformance` tool (Planned) that anyone can run against a plugin:

1. **Contract tests** for each hook: valid inputs, boundary sizes, every error path.
2. **Misbehaviour suite** (host must survive): infinite loop (fuel exhaustion), memory growth beyond limit, panic or trap, slow reply
   beyond deadline, oversized or malformed output, spoofed audit event names, attempts to call ungranted host functions, closed
   or reset gRPC stream, leaked file descriptors.
3. **Fail-closed tests:** with the plugin killed mid-call, a policy hook yields deny and a required scan yields deny/quarantine.
4. **Audit completeness:** every host call by the plugin appears in the audit log with plugin id, capability and result.
5. **Fuzz targets** on the host-function boundary and on every protobuf/WIT decoder (`SECURITY_ARCHITECTURE.md` principle 5).
6. **Version tests:** plugin built against API N-1 still passes on host N.

First-party plugins must pass it in CI. Third-party plugins are not certified by passing it; the report is an input to the admin's review.

## 7. Security: isolation, limits, fail-closed

| Concern | K1 | K2 (Wasmtime) | K3 (process) |
|---|---|---|---|
| Memory isolation | none (same process) | linear memory per instance | separate address space |
| CPU limit | none; code reviewed; tokio task budgets | fuel and/or epoch interruption plus per-call deadline (Wasmtime feature; exact API choice UNVERIFIED here) | cgroup v2 `cpu.max`, systemd `CPUQuota=` |
| Memory limit | none; part of the server budget | store-level resource limiter: max memory, tables, instances | cgroup `memory.max`, `MemoryMax=` |
| Syscalls and files | server's own sandbox (`SECURITY_ARCHITECTURE.md` principle 3) | none: no WASI filesystem, no sockets, no clock beyond host-provided, no env | dedicated user, `NoNewPrivileges`, seccomp filter, read-only root, private tmp, no network namespace unless granted (Linux; other OS UNVERIFIED) |
| Network | by zone binding | only via host-mediated `net.connect` | network namespace or firewall rule allowing only declared hosts |
| Credentials | via `secret.read` | via `secret.read`, handed per call, never persisted by the plugin | secret passed over the socket at start; process runs without the server's keys |
| Crash effect | crashes the server (same as any core bug) | trap contained; instance recreated | process restart under supervisor backoff |
| Supply chain | `cargo deny`, review (TM-SC-01..04) | signature, digest pin, SBOM from publisher (UNVERIFIED availability) | signature, digest pin, image scanning |

Additional rules:

1. **Fail closed.** A policy or security hook that errors, times out, or is unreachable yields deny. A sink marked `required` that cannot
   deliver (local spool full) disables the feature that depends on it. Never "continue without".
2. **Bounded host functions.** Every host function has size, rate and time limits. Output from a plugin is parsed with the same strictness as
   network input (it is untrusted input, TM-MP-01 class).
3. **No plugin sees more than its identity may.** A plugin acts as a service principal, `plugin:<id>`, evaluated by the same policy engine. It
   never inherits the admin who enabled it.
4. **Audit every plugin action** (sec. 8). Audit records are written by the host, not by the plugin.
5. **Restart policy.** Crash loops back off exponentially and stop after a budget (default 5 crashes in 10 minutes, proposal), then `Disabled`.
6. **Resource accounting** per plugin is exported as metrics (labels use plugin id, not user names, TM-XT-04).
7. **Time.** Plugins cannot set the system clock; deadlines use the host's monotonic clock.

New threats introduced by plugins (proposed IDs, **not yet registered in `THREAT_MODEL.md`**; this task may not edit that file):

| Proposed ID | Threat | Mitigation in this design | Test |
|---|---|---|---|
| TM-PL-01 (proposed) | Malicious or trojaned plugin artifact (links to TM-SC-01, TM-SC-03) | signature required, digest pin, admin-held trust roots, capability review | `plugin_unsigned_rejected`, `plugin_digest_mismatch` |
| TM-PL-02 (proposed) | Capability escalation: plugin calls a host function it was not granted | broker checks every call; WIT worlds expose only granted functions | `plugin_ungranted_call_denied` |
| TM-PL-03 (proposed) | Plugin exfiltrates data it can read (`data.read`, `audit.sink`) | scoped grants, `net.connect` allow-list, audit of byte counts, no wildcard hosts | `plugin_egress_blocked` |
| TM-PL-04 (proposed) | Plugin DoS: infinite loop, memory bomb, slow hook on the hot path | fuel, memory and deadline limits; hook deadline; circuit breaker | misbehaviour suite |
| TM-PL-05 (proposed) | Policy hook flips deny into allow | veto-only semantics; core decision computed first | `plugin_cannot_allow` |
| TM-PL-06 (proposed) | Downgrade to an old vulnerable plugin version | grants bound to digest; admin-visible version; minimum-version pin in policy | `plugin_rollback_blocked` |
| TM-PL-07 (proposed) | K3 socket hijack: another local process impersonates the plugin | socket in a directory 0700 owned by the service user, `SO_PEERCRED` check, handshake nonce | `plugin_socket_peer_check` |
| TM-PL-08 (proposed) | Host-function parsing bug (WIT lift/lower, protobuf) | fuzz targets, Wasmtime kept patched (advisories via `cargo audit`) | fuzz CI |

## 8. Audit of plugin actions

Events emitted by the host (names proposed): `plugin.install`, `plugin.verify`, `plugin.review`, `plugin.grant`, `plugin.revoke`,
`plugin.enable`, `plugin.disable`, `plugin.kill`, `plugin.uninstall`, `plugin.health.change`, `plugin.limit.exceeded`,
`plugin.hostcall` (sampled for Low risk capabilities, full for High and Critical), `plugin.crash`, `plugin.api.mismatch`.
Each record carries: plugin id, version digest, signer, kind, capability, parameters (secrets redacted), result, acting admin or
`system`, and the audit hash-chain fields from `SECURITY_ARCHITECTURE.md` sec. 7. A plugin cannot read or write the audit chain except via
`audit.emit` (own namespace) and `audit.sink` (read-only copy).

## 9. Licensing note (UNVERIFIED: counsel required)

This is engineering guidance, **not legal advice** (`LICENSE_COMPLIANCE.md` header).

1. **K1 built-in plugins** are compiled into the NeroFS binary. They are part of NeroFS and are `AGPL-3.0-only` with the SPDX header like
   any other source file. Third-party code linked into them follows `LICENSE_COMPLIANCE.md` sec. 2.
2. **K2 (WASM) and K3 (out-of-process) plugins** exchange data with NeroFS only over defined interfaces (WIT host functions, gRPC messages).
   Whether such a plugin is a derivative or "combined" work of NeroFS under AGPL-3.0 is a **legal question that is UNVERIFIED**. The
   GPL family is generally understood to treat separate programs communicating at arm's length differently from linked code, but the
   boundary is fact-dependent and not settled here.
3. **What NeroFS assumes** until counsel advises otherwise:
   - A K3 plugin is a separate program. Its license is its author's choice.
   - A K2 plugin is a separate work that is loaded as data by the runtime. Its license is its author's choice.
   - NeroFS distributions may bundle first-party K2/K3 plugins, which are then AGPL-3.0-only like the rest of the project, with the notices
     of `LICENSE_COMPLIANCE.md` rule 2.
   - The interface definition files (WIT, `.proto`) and the conformance kit are **Apache-2.0** (owner decision D18, 2026-11-30),
     like the client SDKs (`LICENSE_COMPLIANCE.md` sec. 5), so plugin authors can implement them without taking on AGPL obligations.
   - GPL-2.0-only, CDDL and unknown-license code never enters the NeroFS tree through a plugin either; a plugin that needs such a
     component (for example a GPL-2.0 scanner) ships and runs separately and is never bundled in the NeroFS release.
4. AGPL sec. 13: if someone modifies a K1 plugin and offers it over a network, the source offer applies to the modified NeroFS. A K3 plugin that
   a third party runs next to an unmodified NeroFS does not trigger that obligation by itself (assumption, UNVERIFIED).
5. Wasmtime's license (Apache-2.0 with LLVM exception per T18, UNVERIFIED in that pass) must be confirmed before the dependency is added;
   `cargo deny` gates it.

## 10. Phase placement

| Phase | Plugin deliverable |
|---|---|
| 3 | Plugin-ready seams only: `NetworkFabric` trait and policy hooks exist as Rust traits (no plugin host yet) |
| 4 | K1 registry, runtime enable/disable flag per built-in, capability grant records, audit events, kill command, in the management plane (`MANAGEMENT_PLANE.md`) |
| 4-5 | Remote access plugin (K1), per `REMOTE_ACCESS_PLUGIN.md` |
| 6 | K2 host (Wasmtime plus WIT), K3 supervisor and gRPC contract, conformance kit, signature verification of external artifacts |
| 7 | Plugin API `1.0` declared stable only after the conformance kit and fuzz targets have run clean for a full release cycle |

Rationale: the first consumer (remote access) needs only K1 and the grant and audit machinery, so the heavy parts (Wasm host, process
supervisor) are not on the critical path. Unfinished: a Phase 1 spike must evaluate Wasmtime resource limiting and component-model
maturity (T18 flags both as UNVERIFIED).

## 11. Open questions

1. Signature scheme (cosign vs minisign); same open item as TM-SC-03.
2. Whether Windows servers are a target; the K3 sandbox rows above are Linux-first, other platforms UNVERIFIED.
3. Latency budget for `policy.decide` plugin hooks; needs measurement in Phase 3 (see `BENCHMARK_STRATEGY.md`).
4. ~~Interface-file license~~ — resolved 2026-11-30: Apache-2.0 (D18). Still open: counsel review of the K2/K3 licensing assumptions (sec. 9).
5. NeroCloud and NeroBrain interfaces: no documentation provided; kinds above are defaults only.
6. How K1 "no bypass of broker" is enforced mechanically (lint, crate boundary, or review only).
