# ADR-0012: NeroFS Plugin Exception (AGPL-3.0 section 7 additional permission)

- Status: Accepted (2026-11-30, owner decision)
- Deciders: owner (Mohamed-DN)
- Phase: 0

## Context
NeroFS is AGPL-3.0-only (ADR-0009). The plugin model (ADR-0010) has WebAssembly (K2) and
out-of-process (K3) plugins that talk to NeroFS only over published interfaces, which are
Apache-2.0 (D18). Whether such a plugin is a "combined work" of NeroFS under the AGPL was left as
an UNVERIFIED legal question (`PLUGIN_ARCHITECTURE.md` §9). The owner wants third parties to write
plugins freely while NeroFS itself stays copyleft.

AGPL-3.0 section 7 lets the copyright holder add "additional permissions". Projects use this for
the same purpose (for example the GCC Runtime Library Exception). Before any external contribution
is merged, the owner holds all the copyright and can add one alone.

## Options considered
1. **Leave the question open** and rely on the common reading of "separate programs". Leaves plugin
   authors uncertain; may deter an ecosystem.
2. **Ask counsel** for an opinion. Costs money and still leaves each plugin author to trust it.
3. **Add an explicit plugin exception.** Removes the question for K2/K3 plugins that use only the
   published interface; NeroFS stays AGPL. **Chosen.**
4. **Relicense the server permissively.** Rejected: the owner reconfirmed AGPL on 2026-11-30.

## Decision
- Add `LICENSE-EXCEPTION.md` ("NeroFS Plugin Exception 1.0"). The official `LICENSE` text is not
  modified.
- The exception covers **Independent Plugins**: K2 WebAssembly components and K3 separate processes
  that use only the Plugin Interface (`plugin-interfaces/`, Apache-2.0) and contain no AGPL NeroFS
  code.
- It does **not** cover NeroFS itself or modifications of it, K1 built-in plugins, or native code
  loaded into the NeroFS process.
- Every NeroFS source file carries a third header line naming the exception (`AGENTS.md`,
  `CONTRIBUTING.md`).
- Contributions under the DCO are made under the license of the files they change, including the
  exception.

## Consequences
- Plugin authors may choose any license, including proprietary, for Independent Plugins.
- The AGPL obligations (including §13 network use) still apply to anyone who modifies NeroFS.
- Section 7 lets a downstream modifier remove the exception from their own version; upstream
  NeroFS keeps it.
- The exception wording is engineering drafting, not legal advice; the owner accepted it without a
  legal review. A wording change after external contributions exist needs contributors' consent
  for the parts they wrote, so changes should be rare and versioned (1.0, 1.1, ...).
- `PLUGIN_ARCHITECTURE.md` §9 no longer depends on the UNVERIFIED "separate work" assumption.

## Acceptance criteria
`LICENSE-EXCEPTION.md` present at the repository root next to `LICENSE`; README, AGENTS,
CONTRIBUTING, `LICENSE_COMPLIANCE.md` and `PLUGIN_ARCHITECTURE.md` reference it; from Phase 1 every
source file has the three-line header (checked in CI together with the SPDX line).
