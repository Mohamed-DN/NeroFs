# ADR-0008: Network zones: deny by default, no public listeners

- Status: Accepted (2026-11-29, owner review); amended by ADR-0011 (Remote Access plugin, Accepted 2026-11-30) for the plugin-enabled case only
- Deciders: owner (Mohamed-DN)
- Phase: 3 (before the first protocol listener); NeroNetFabric Phase 4

## Context
`MASTER_SPECIFICATION.md` §7 requires that NeroFS is never exposed to the public Internet by default and that access depends on network context. `SECURITY_ARCHITECTURE.md` §1 defines the zones (`lan`, `neronet`, `public`, `unknown`). `ARCHITECTURE.md` §2 states that every connection is classified before any protocol byte is parsed. Previously this decision sat in the last sentence of ADR-0005 (a journal ADR) and was mis-cited; it gets its own record here (review item C-08).

## Options considered
1. **Deny by default with explicit listener-to-zone binding** — a listener accepts connections only from zones the admin bound to it; no binding means no listener. Cost: more initial configuration. Risk: low.
2. **Allow on LAN by default, deny public** — easier first run, but depends on correct LAN detection and exposes data on misconfigured networks. Risk: higher.
3. **Firewall only (outside NeroFS)** — no in-process defence; a wrong firewall rule exposes parsers directly. Rejected as the only control.

## Decision
- Public Internet listeners are disabled by default. Every zone is denied until a policy allows it.
- The network gate (zone classification and listener binding) uses `StaticFabric` (config-only CIDR rules) and lands in Phase 3, before the first protocol listener. `NeroNetFabric` stays Phase 4.
- Zone membership is an input to the policy engine, never a permit by itself.
- Until krb5 or NFS-over-TLS exists, NFS listeners are allowed only in zones the admin marks trusted.

## Consequences
First-run configuration must name at least one zone and one listener binding. A listener with no zone binding refuses to start. A follow-up ADR is needed if a public listener mode is ever added.

## Acceptance criteria
Tests show: a connection from an unbound zone is closed before any protocol byte is parsed; a listener without binding does not start; default configuration opens no public listener; zone classification is logged in the audit record.
