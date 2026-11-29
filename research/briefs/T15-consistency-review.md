# T15 — Cross-document consistency review (read-only review)

Read COMMON.md in this folder first. Output: <root>\research\raw\T15-review.md. **Do not edit any document.**

Review every file in <root>\docs\ (including docs\adr\) plus <root>\README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md.
Skip docs\BACKLOG.md if it does not exist yet.

Report, as tables with file:line references:
1. Contradictions between documents (numbers, defaults, phases, crate names, durability classes, profile names,
   protocol order, status labels, ports, paths). For each: the two statements, which one should win per the
   authority order in AGENTS.md, and the proposed fix text.
2. Claims stated as fact without evidence or without an UNVERIFIED mark (especially performance, version numbers,
   RFC/MS-SMB2 section numbers, vendor limits). Do not try to verify them yourself; list them.
3. Status-label violations (anything implying Implemented/Tested/Production-ready; any "production-ready" wording).
4. Broken internal references (a doc or section that is referenced but does not exist).
5. Spec coverage: walk MASTER_SPECIFICATION §1–§21 and list any requirement no document addresses.
6. Top 10 fixes ranked by importance.

Be specific and terse. Do not spawn subagents. Reply in at most 10 lines.
