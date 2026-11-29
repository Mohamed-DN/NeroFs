# T9 — Verify prior art for the ideas list (mechanical web research)

Read COMMON.md in this folder first. Input: <root>\research\raw\T8-ideas.md (36 ideas, I-01…I-36).
Also use <root>\research\raw\T7-more-projects.md for known projects. Output: <root>\research\raw\T9-ideas-prior-art.md

For EVERY idea I-01…I-36, search the web for prior art and record:
ID | idea title | prior art found (product/project/paper name + URL) | does prior art fully do it? (Yes / Partly / No found) |
license of the prior-art code if open source | what NeroFS would add beyond it (one line, from the idea text) | verdict:
"Differentiator" (no full prior art) / "Table stakes" (common already) / "Reuse possible" (permissive code exists) /
"Risky" (prior art shows known problems — cite).
Use the idea's own "prior art to check" field as a starting point, then one or two searches each.
Only cite what you actually found; if nothing, write "No found (searched: <query>)". Never invent URLs.
GitHub API quota is nearly exhausted: use web search, not api.github.com.
End with: list of ideas whose verdict is "Differentiator", and list of ideas where prior art suggests dropping or redesigning.
Do not spawn subagents. Reply in at most 10 lines.
