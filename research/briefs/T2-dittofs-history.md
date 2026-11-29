# T2 — DittoFS feature history across all releases (mechanical)

Read COMMON.md in this folder first. Output: <root>\research\raw\T2-dittofs-history.md

Inputs: <root>\research\dittofs-releases.json (73 releases, v0.1.0 → v0.37.0, with release bodies)
and CHANGELOG.md in the DittoFS source folder.

Produce:
1. A per-release table: Tag | Date | Features added | Features changed | Features removed/deprecated | Breaking changes.
   Keep each cell short; quote the release note wording briefly (under 15 words per quote) or paraphrase.
2. A "Removed or deprecated features" list: every capability that existed in some release and was later
   removed, renamed or deprecated. For each: introduced in (tag), removed in (tag), reason if stated, evidence.
   This list is the most important output: NeroFS wants to preserve valuable features removed upstream.
3. A "Protocol timeline": when each protocol / protocol version first appeared and major milestones.
4. A "Storage backend timeline" and "Auth timeline" in the same form.
5. Notable security fixes mentioned in release notes (tag + one line).

If release bodies are empty or auto-generated commit lists, extract features from conventional-commit
prefixes (feat:, fix:, refactor!, BREAKING). Say when a release had no usable notes.
Do not use the network unless the JSON lacks bodies; if so you may download individual tag zips
of the DittoFS repo to <research-download-dir>\ to diff directory structure between, at most, 4 chosen tags.
