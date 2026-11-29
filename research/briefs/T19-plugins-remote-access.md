# T19 — Design the plugin system and the Remote Access plugin (judgment)

Read COMMON.md in this folder first (<root> = the NeroFS folder). Outputs (English, Mermaid diagrams):
- <root>\docs\PLUGIN_ARCHITECTURE.md
- <root>\docs\REMOTE_ACCESS_PLUGIN.md
- <root>\docs\adr\0010-plugin-model.md and <root>\docs\adr\0011-remote-access-plugin.md (use docs\adr\0000-template.md; Status: Proposed)

Read first: <root>\research\raw\T18-remote-access-options.md (evidence), <root>\docs\ARCHITECTURE.md, <root>\docs\SECURITY_ARCHITECTURE.md,
<root>\docs\THREAT_MODEL.md (zones, public exposure threats), <root>\docs\NERONET_INTEGRATION.md, <root>\docs\CROSS_PLATFORM_STRATEGY.md,
<root>\docs\adr\0008-*.md, <root>\docs\LICENSE_COMPLIANCE.md (NeroFS is AGPL-3.0-only).

## Owner decision (binding, 2026-11-29)
NeroFS is reachable only from authorized networks (LAN, NeroNet) by default. Access from outside is possible **only through a
remote-access plugin that is disabled by default**, because enabling it puts the network at risk. Design it so that enabling it
is explicit, audited, reversible, and as safe as the evidence allows.

## PLUGIN_ARCHITECTURE.md must decide and justify
- Plugin kinds: (1) first-party built-in plugins compiled in via cargo features but **runtime-disabled until enabled**;
  (2) sandboxed extension plugins via WebAssembly components (Wasmtime + WIT) for policy hooks, audit sinks, event handlers;
  (3) out-of-process plugins over gRPC/Unix socket (CSI-style) for heavy integrations (backends, identity providers, AV scanning).
  Say which kind each future feature uses (remote access, ransomware detection, antivirus hook, extra storage backends, SIEM sinks,
  NeroNet/NeroCloud/NeroBrain connectors).
- Capability model: a plugin declares capabilities (network listen, outbound hosts, read metadata, read data, write data, policy veto);
  the admin grants them; default deny; least privilege; revocable at runtime.
- Lifecycle: install → verify signature (Sigstore/cosign or minisign) → review capabilities → enable → health → disable/kill switch → uninstall.
- Versioned plugin API (semver, WIT package versions), compatibility policy, and how plugins are tested (conformance kit).
- Security: isolation per kind, resource limits (fuel/memory for WASM, cgroups for processes), audit of every plugin action,
  failure mode = fail closed.
- Licensing note: in-process built-ins are part of NeroFS (AGPL); WASM and out-of-process plugins communicating over defined
  interfaces — state clearly that their license status is a legal question (UNVERIFIED, counsel) and what NeroFS assumes.
- Mermaid: component diagram of the plugin host and the three kinds; sequence diagram of enabling a plugin.

## REMOTE_ACCESS_PLUGIN.md must cover
- Threat model delta when enabled (link THREAT_MODEL IDs), and the "danger acknowledgement" flow for the admin (two-step enable,
  typed confirmation, mandatory MFA for admins, automatic expiry/re-confirmation).
- Supported remote paths, ranked, with evidence from T18: (a) via NeroNet relay or WireGuard (no public port; preferred);
  (b) HTTPS (WebDAV/S3/REST) behind mTLS device certificates + OIDC + WebAuthn MFA; (c) SMB over QUIC (TLS 1.3, cert-based)
  where clients support it; (d) NFS over TLS (RFC 9289) with **mandatory** mTLS — plaintext fallback forbidden.
  Explicitly forbidden: raw SMB 445 / NFS 2049 / rpcbind on public interfaces; third-party public tunnels by default
  (Funnel/Cloudflare/frp — cite the frp CVEs and Funnel per-path limitation from T18) unless an admin opts in per tunnel.
- Per-share and per-principal opt-in (a share is not remote-reachable unless both the plugin and the share allow it),
  device enrolment and attestation, session TTL, rate limiting, brute-force lockout, geo/IP allow-lists, anomaly hooks,
  instant kill switch (one command closes all remote listeners and revokes remote sessions), and full audit.
- Data-at-rest on remote devices: what can and cannot be guaranteed (reuse CROSS_PLATFORM_STRATEGY C2 analysis).
- Phase placement (after Phase 4 network gate + management plane) and acceptance criteria (testable).
- Mermaid: deployment diagram of each remote path; state diagram of plugin enable/disable/expire.

No marketing words. Mark speculation and unverified facts. Do not spawn subagents. Reply in at most 10 lines.
