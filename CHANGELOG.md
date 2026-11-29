# Changelog

All notable changes to NeroFS are recorded here. Format: Keep a Changelog; versions follow SemVer
once code exists.

## [Unreleased]

### Added
- 2026-11-29 — Phase 0 started: project folder, research reports (`research/raw/`), master
  specification, product vision, competitor matrix, DittoFS feature inventory, architecture and
  design documents, ADRs, roadmap and first milestone definition. No code yet.
- 2026-11-29 — License: AGPL-3.0-only (ADR-0009, `LICENSE`).
- 2026-11-29 — Owner review: ADRs 0002–0008 accepted; SMB default minimum dialect raised to 3.1.1;
  off-network access only through a Remote Access plugin disabled by default; plugin architecture
  and Remote Access plugin design (ADR-0010, ADR-0011, proposed).
- 2026-11-30 — Owner decisions D13–D18: DCO sign-off for contributions (no CLA); Apache-2.0 for
  client apps, client SDKs, plugin interface files and the plugin conformance kit; ADR-0010 (plugin
  model) and ADR-0011 (Remote Access plugin) accepted; enabling remote access needs one
  owner-role admin, with second-admin approval as an optional policy that is off by default.
- 2026-11-30 — Owner reconfirmed AGPL-3.0-only for the server after considering MIT/Apache-2.0.
- 2026-11-30 — NeroFS Plugin Exception 1.0 (`LICENSE-EXCEPTION.md`, ADR-0012): WebAssembly and
  out-of-process plugins that use only the published plugin interface may use any license.
