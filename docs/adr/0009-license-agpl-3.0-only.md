# ADR-0009: License NeroFS under AGPL-3.0-only

- Status: Accepted (2026-11-29, owner decision; reconfirmed 2026-11-30 after reconsidering MIT/Apache-2.0 for the server)
- Deciders: owner (Mohamed-DN)
- Phase: 0

## Context
The spec (§17) requires an owner decision before any licensing step. The owner wants NeroFS to be
open source **and** wants anyone who improves it to share those improvements. NeroFS is a network
server: most modified deployments would be used over a network rather than distributed.

## Options considered
1. **MIT / Apache-2.0** — maximum adoption; no obligation to share changes (rejected: contradicts the owner's goal).
2. **GPL-3.0** — share-alike on distribution only; a hosted modified version need not share (rejected: loophole for SaaS).
3. **MPL-2.0** — file-level copyleft; can be combined with proprietary code (rejected: weaker than wanted).
4. **AGPL-3.0** — share-alike on distribution **and** on network use (§13). **Chosen.**

`-only` instead of `-or-later` keeps the terms fixed at version 3 unless the owner decides otherwise.

## Decision
NeroFS server and libraries: `AGPL-3.0-only`. `LICENSE` holds the official gnu.org text
(SHA-256 `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`). Every source file:
`// SPDX-License-Identifier: AGPL-3.0-only` and `// Copyright (C) 2026 Mohamed-DN and NeroFS contributors`,
plus the Plugin Exception line added by ADR-0012 (`LICENSE-EXCEPTION.md`).
The running server offers its users a link to the corresponding source (`LICENSE_COMPLIANCE.md` §3 rule 6).

## Consequences
- Code from MIT/BSD/Apache/MPL/LGPL/GPL-3.0/AGPL sources is license-compatible; GPL-2.0-only,
  CDDL, SSPL, BUSL are not (`LICENSE_COMPLIANCE.md` §2).
- Copyleft code copied in can never be relicensed by the owner, so permissive sources stay preferred.
- Some companies avoid AGPL software; the owner may offer separate terms only for code the owner
  wrote. Contributions come in under the DCO (D13, decided 2026-11-30), so code with external
  contributions cannot be relicensed without its contributors' consent; a project-wide license
  change must therefore be decided before the first external contribution is merged.
- Client apps, client SDKs and plugin interface files are Apache-2.0 (D14 and D18, decided
  2026-11-30; `LICENSE_COMPLIANCE.md` §5).

## Acceptance criteria
`LICENSE` present; README, AGENTS, CONTRIBUTING and LICENSE_COMPLIANCE state AGPL-3.0-only;
`cargo deny` license policy in Phase 1 matches §2 of `LICENSE_COMPLIANCE.md`.
