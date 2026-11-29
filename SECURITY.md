# Security policy

NeroFS is in **Phase 0 (research and architecture)**. There is no released software yet, so there
is nothing to patch. This file defines the process that will apply from the first release.

## Reporting a vulnerability

- Do not open a public issue for a suspected vulnerability.
- Contact channel: **to be defined by the owner** (a dedicated security mailbox and a PGP key, or
  the forge's private vulnerability reporting). Tracked in `docs/BACKLOG.md` as B-OWN-18.
- Include affected version, configuration, protocol, reproduction steps and impact.

## Our commitments (from the first public release)

| Step | Target |
|---|---|
| Acknowledge report | 3 business days |
| Initial assessment and severity (CVSS v4) | 10 business days |
| Fix for critical issues | as fast as safely possible; coordinated disclosure within 90 days |
| Advisory | GitHub Security Advisory + CVE where applicable, credit to the reporter if wanted |

## Supported versions

None yet. A support matrix will be published with the first release.

## Supply chain

Planned controls (see `docs/SECURITY_ARCHITECTURE.md`): `cargo deny` (licenses, advisories,
bans, sources), `cargo audit` in CI, pinned CI actions by commit SHA, reproducible builds, signed
release artifacts with an SBOM (CycloneDX or SPDX).
