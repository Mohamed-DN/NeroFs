# ADR-0001: Record architecture decisions

- Status: Accepted (2026-11-29)
- Phase: 0

## Context
The spec (§18) requires an ADR before every major component. Work is split across many agents and sessions; decisions must survive context loss.

## Decision
Use numbered ADRs in `docs/adr/` with the template `0000-template.md`. Never renumber; a changed decision gets a new ADR that supersedes the old one. Owner corrections that are not architectural go to `docs/RULES.md`.

## Consequences
Every Phase 1+ pull request that changes architecture links an ADR. Reviews check compliance against accepted ADRs.

## Acceptance criteria
`docs/adr/` contains the template and every decision referenced from `ARCHITECTURE.md`.
