# T14 — Write docs/BACKLOG.md and round-2 ideas (judgment)

Read COMMON.md in this folder first. Outputs:
- <root>\docs\BACKLOG.md
- <root>\research\raw\T14-round2-ideas.md

Inputs (read fully): <root>\research\raw\T8-ideas.md, <root>\research\raw\T9-ideas-prior-art.md,
<root>\docs\ROADMAP.md (phases and M1), <root>\docs\ARCHITECTURE.md, <root>\docs\PROJECT_STATUS.md (sections 3–5).
Skim: <root>\docs\DITTOFS_FEATURE_INVENTORY.md (sections "Removed upstream — rulings" and "Not in DittoFS").

## BACKLOG.md
Status header "Proposed (Phase 0, 2026-11-29)". Sections:
1. M1 work items: break ROADMAP M1 scope into 15–30 items, each: ID (B-M1-nn) | title | crate | acceptance link (A1–A10) | depends on | size S/M/L.
2. Owner-input items (from PROJECT_STATUS §3–4): ID (B-OWN-nn) | what is needed | blocks.
3. Parity items: every inventory row ruled "Restore" or "Reimplement (parity)" grouped by phase (just titles + inventory reference).
4. Ideas backlog: every T8 idea with its T9 verdict, a NeroFS decision (Adopt-now-design / Adopt-later / Redesign / Drop) and
   one-line reason. Apply T9's "redesign or drop" findings (I-12, I-13, I-18, I-20, I-25) explicitly. Ideas that must be designed
   into Phase 0–2 formats (on-disk, handle, journal record) are flagged "FORMAT-IMPACT".
5. Spikes: list of technical spikes (metadata engine, I/O backend, Kerberos/GSS acceptor, smb-msg reuse, deterministic simulation on tokio)
   with question, method, exit criterion.

## T14-round2-ideas.md
Generate 8–12 NEW ideas (R2-01…) that specifically address (a) the redesign/drop findings from T9, (b) the gaps in
COMPETITOR_FEATURE_MATRIX §7 not yet covered by T8, (c) the top risks R1–R8 in PROJECT_STATUS. Same fields as T8
(problem, how, phase, effort, risk, dependencies, measure, prior art to check). These go to a verification worker next.

No marketing words. Mark speculation. Do not spawn subagents. Reply in at most 10 lines.
