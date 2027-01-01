#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Where the longest writes waited. Reads the WAIT lines that the measuring build of vfs_bench prints
on stderr (`busy-read`): start in us, duration in us, thread, stage. Usage: writer-waits.py FILE [N]."""
import collections
import sys

rows = []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    if line.startswith("WAIT,"):
        _, start, us, thread, stage = line.rstrip("\n").split(",", 4)
        rows.append((int(start), int(us), thread, stage))
top = int(sys.argv[2]) if len(sys.argv) > 2 else 5
if not rows:
    sys.exit("no WAIT lines: nothing lasted long, or this is not the measuring build")

print("Every stage that was long (stages lie inside one another, so the sums overlap)")
total = collections.defaultdict(list)
for _, us, _, stage in rows:
    total[stage].append(us)
print(f"{'stage':<46}{'times':>7}{'sum s':>9}{'longest s':>11}")
for stage, all_us in sorted(total.items(), key=lambda kv: -max(kv[1])):
    print(f"{stage:<46}{len(all_us):>7}{sum(all_us) / 1e6:>9.2f}{max(all_us) / 1e6:>11.3f}")

# Writes that wait for the same thing overlap: show each such moment once, with its longest write.
writes = sorted((r for r in rows if r[3] == "WRITE"), key=lambda r: -r[1])
shown = []
for start, us, thread, _ in writes:
    end = start + us
    if any(start < e and s < end for s, e in shown):
        continue
    shown.append((start, end))
    if len(shown) > top:
        break
    print(f"\nWrite of {us / 1e6:.3f} s at {start / 1e6:.2f} s, {thread}")
    for title, mine in (("the same thread", True), ("other threads, at least a fifth of that time", False)):
        print(f"  {title}:")
        inside = []
        for s, d, t, stage in rows:
            shared = min(end, s + d) - max(start, s)
            if (t == thread) != mine or stage == "WRITE" or shared < (1 if mine else us / 5):
                continue
            inside.append((shared, s, d, t, stage))
        seen = set()
        for shared, s, d, t, stage in sorted(inside, key=lambda x: (-x[0], x[1])):
            # Of the many that wait for the same lock one is enough.
            if not mine and stage in seen:
                continue
            seen.add(stage)
            print(f"    {shared / 1e6:7.3f} s of {d / 1e6:7.3f}  {stage}  [{t}]")
