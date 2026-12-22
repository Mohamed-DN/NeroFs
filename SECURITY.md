# Security policy

NeroFS is **beta software without a published release**. Fixes go to `main`; there are no older
versions to patch. What the current code protects against, and what it does not, is in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md); the rules for running it safely are in
[`docs/USER_GUIDE.md`](docs/USER_GUIDE.md#9-security-notes).

## Reporting a vulnerability

- Do not describe a suspected vulnerability in a public issue.
- Report it privately on GitHub: [**Report a vulnerability**](https://github.com/Mohamed-DN/NeroFs/security/advisories/new)
  (the button is on the repository's Security tab). Only the maintainers see it.
- If GitHub does not offer that page, open an issue that says only that you have a security report
  and need a private contact.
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

In place: `cargo deny` in CI (licenses, advisories, bans, sources), CI actions pinned by commit SHA,
a secret scan on every push to `main` and every pull request, `SHA256SUMS` and third-party license
texts with every package. Planned (see `docs/SECURITY_ARCHITECTURE.md`): verified reproducible
builds, signed release artifacts, and an SBOM (CycloneDX or SPDX).
