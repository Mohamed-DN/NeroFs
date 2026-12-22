#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Gives every pjdfstest failure a cause, or fails.

    classify.py <tap directory of pjdfstest.sh> [--known tools/posix/known-failures.txt] [--list]

A failed check is explained by the first of these that holds:

  control   the same check fails with the same answer on the Linux kernel NFS server: a limit of
            NFSv3 or of the Linux client
  refused   the check creates a fifo, a device or a socket, and NeroFS answers "not supported"
            (NFSv3 MKNOD, R-MB2-17)
  follows   the same check fails with the same answer on the Linux kernel NFS server when that one
            refuses the same nodes too (refuse-mknod.c): what any server without them answers
  known     the check is listed in the known-failures file, with a reason

A failure that the suite itself marks `# TODO` needs a cause as well (`todo`: it fails with the
same answer on one of the two control runs); `prove` and the totals below count it as passed.

A check that only compares two numbers (`test_check`) prints no answer. For those, "the same answer"
means that the same check fails.

`refused` and `follows` hold in the `full` variant only. In `supported` every use of such a node is
a regular file or left out, so a refusal explains nothing.

The numbers of files, checks and `control` failures are pinned: a run in which the mount, the suite
or the control is broken must not pass. Anything else is unexplained and makes the exit status 1. So
does a test file that ran a different number of checks than on the control, and a known failure that
no longer fails.
"""

import argparse
import pathlib
import re
import sys
from collections import Counter

# At the pinned pjdfstest commit: files, checks, failures of the kernel server itself (unlink/14.t 4,
# the link count of an open unlinked file; utimensat/09.t 5, times are 32-bit in NFSv3).
PINNED = {"full": (238, 8798, 2), "supported": (211, 3064, 2)}
LINE = re.compile(r"^(not ok|ok) (\d+)(.*)$")
TRIED = re.compile(r"^ - tried '(.*)', expected (.*), got (.*)$")
NAME = re.compile(r"[0-9a-f]{8,}|\S{300,}")  # a made-up name, a path near PATH_MAX
# What the Linux client turns NFS3ERR_NOTSUPP into: errno 524 has no name in pjdfstest.
REFUSED = {"EOPNOTSUPP", "ENOTSUPP", "ENOTSUP", "524"}


class Check:
    """One line of TAP."""

    def __init__(self, number, passed, todo, tried, expected, got):
        self.number = number
        self.passed = passed
        self.todo = todo
        self.tried = tried
        self.expected = expected
        self.got = got


def parse(text):
    checks = []
    for line in text.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        rest, todo_mark, _ = m.group(3).partition(" # TODO")
        t = TRIED.match(rest)
        tried, expected, got = t.groups() if t else ("", "", "")
        todo = bool(todo_mark)
        passed = m.group(1) == "ok"
        checks.append(Check(int(m.group(2)), passed, todo, tried, expected, got))
    return checks


def makes_special_node(tried):
    words = tried.split()
    return any(w in ("mkfifo", "mknod", "bind") for w in words)


def answer(c):
    """What the check asked and got, without what differs from run to run: names, inode numbers."""
    got = "refused" if c.got in REFUSED else c.got
    fields = c.tried.split()[-1].split(",") if c.tried else []
    if "inode" in fields and len(fields) == len(got.split(",")):
        got = ",".join(
            "#" if f == "inode" and v.isdigit() else v
            for f, v in zip(fields, got.split(","), strict=True)
        )
    return re.sub(r"\*+", "*", NAME.sub("*", c.tried)), got


def explain(checks, control, refusing, known):
    """Yields (check, cause) for every failed check of one file.

    `refusing` is the control run without special nodes, or None if a refusal explains nothing.
    """
    control_failed = {c.number: answer(c) for c in control if not c.passed}
    refusing_failed = {c.number: answer(c) for c in refusing or [] if not c.passed}
    for c in checks:
        if c.passed:
            continue
        if c.todo:
            there = (control_failed.get(c.number), refusing_failed.get(c.number))
            cause = "todo" if answer(c) in there and (c.got or not c.tried) else "UNEXPLAINED"
        elif c.tried and not c.got:
            cause = "UNEXPLAINED"  # the test program itself did not run
        elif control_failed.get(c.number) == answer(c):
            cause = "control"
        elif refusing is not None and makes_special_node(c.tried) and c.got in REFUSED:
            cause = "refused"
        elif refusing_failed.get(c.number) == answer(c):
            cause = "follows"
        elif c.number in known:
            cause = "known"
        else:
            cause = "UNEXPLAINED"
        yield c, cause


def read_known(path):
    """Lines: `<variant> <file> <check numbers, comma separated> <reason>`."""
    known = {}
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        variant, file, numbers, _reason = line.split(None, 3)
        entry = known.setdefault((variant, file), set())
        entry.update(int(n) for n in numbers.split(","))
    return known


def classify(tap, known, listing):
    bad = 0
    for variant in ("full", "supported"):
        total = failed = 0
        causes = Counter()
        by_directory = Counter()
        root = tap / f"nerofs-{variant}"
        files = sorted(root.rglob("*.tap"))
        if not files:
            print(f"{variant}: no TAP files in {root}")
            return 1
        for path in files:
            rel = path.relative_to(root)
            name = str(rel)[: -len(".tap")]
            checks = parse(path.read_text(errors="replace"))
            control = parse((tap / f"control-{variant}" / rel).read_text(errors="replace"))
            refusing = None
            if variant == "full":
                refusing = parse((tap / "refusing-full" / rel).read_text(errors="replace"))
            total += len(checks)
            counts = {len(run) for run in (checks, control, refusing) if run is not None}
            if len(counts) != 1 or not checks:
                print(f"{variant} {name}: the runs have different numbers of checks: {counts}")
                bad += 1
            expected = known.get((variant, name), set())
            seen = set()
            for c, cause in explain(checks, control, refusing, expected):
                failed += not c.todo
                causes[cause] += 1
                by_directory[(name.split("/")[0], cause)] += 1
                if cause == "known":
                    seen.add(c.number)
                if cause == "UNEXPLAINED":
                    bad += 1
                if listing or cause == "UNEXPLAINED":
                    line = f"{variant} {name} {c.number} [{cause}] {NAME.sub('*', c.tried)}"
                    line += f" | expected {c.expected} | got {c.got}"
                    for label, run in (("kernel", control), ("refusing", refusing)):
                        there = next((x for x in run or [] if x.number == c.number), None)
                        if there:
                            line += f" | {label} {'passed' if there.passed else 'got ' + there.got}"
                    print(line)
            for number in sorted(expected - seen):
                print(f"{variant} {name} {number}: listed as known, but it did not need the entry")
                bad += 1
        found = (len(files), total, causes["control"])
        if found != PINNED[variant]:
            print(f"{variant}: files, checks, control failures: {found}, pinned: {PINNED[variant]}")
            bad += 1
        print(f"== {variant}: {len(files)} files, {total} checks, {total - failed} passed, {failed} failed")
        for cause, n in causes.most_common():
            print(f"   {cause:12} {n}")
        for (directory, cause), n in sorted(by_directory.items()):
            print(f"   {directory:16} {cause:12} {n}")
    return 1 if bad else 0


def self_test():
    a, b = "a" * 32, "b" * 32
    checks = parse(
        "1..14\n"
        "ok 1\n"
        f"not ok 2 - tried 'mkfifo pjdfstest_{a} 0644', expected 0, got EOPNOTSUPP\n"
        f"not ok 3 - tried 'unlink pjdfstest_{a}', expected 0, got ENOENT\n"
        f"not ok 4 - tried 'unlink pjdfstest_{a}', expected 0, got EIO\n"
        "not ok 5 # TODO known to the suite\n"
        "not ok 6\n"
        f"not ok 7 - tried 'open pjdfstest_{a}', expected 0, got EPERM\n"
        f"not ok 8 - tried 'mkfifo pjdfstest_{a} 0644', expected 0, got EIO\n"
        f"not ok 9 - tried 'lstat pjdfstest_{a} inode,uid', expected ENOENT,0, got 77,0\n"
        f"not ok 10 - tried 'lstat pjdfstest_{a} inode,uid', expected ENOENT,0, got 77,1\n"
        f"not ok 11 - tried 'open pjdfstest_{a}', expected 0, got \n"
        "not ok 12 # TODO only here\n"
        f"not ok 13 - tried 'stat pjdfstest_{a} mode', expected 0, got 0644 # TODO same\n"
        f"not ok 14 - tried 'stat pjdfstest_{a} mode', expected 0, got EIO # TODO other answer\n"
    )
    control = parse(
        "not ok 5 # TODO known to the suite\n"
        "not ok 6\n"
        f"not ok 7 - tried 'open pjdfstest_{b}', expected 0, got EACCES\n"
        f"not ok 11 - tried 'open pjdfstest_{b}', expected 0, got \n"
        f"not ok 13 - tried 'stat pjdfstest_{b} mode', expected 0, got 0644 # TODO same\n"
        f"not ok 14 - tried 'stat pjdfstest_{b} mode', expected 0, got 0644 # TODO other answer\n"
    )
    refusing = parse(
        f"not ok 3 - tried 'unlink pjdfstest_{b}', expected 0, got ENOENT\n"
        f"not ok 4 - tried 'unlink pjdfstest_{b}', expected 0, got ENOENT\n"
        f"not ok 8 - tried 'mkfifo pjdfstest_{b} 0644', expected 0, got EOPNOTSUPP\n"
        f"not ok 9 - tried 'lstat pjdfstest_{b} inode,uid', expected ENOENT,0, got 12,0\n"
        f"not ok 10 - tried 'lstat pjdfstest_{b} inode,uid', expected ENOENT,0, got 12,0\n"
    )
    got = [cause for _, cause in explain(checks, control, refusing, {7})]
    bad = "UNEXPLAINED"
    want = ["refused", "follows", bad, "todo", "control", "known", bad, "follows", bad, bad, bad]
    want += ["todo", bad]
    strict = [cause for _, cause in explain(checks, control, None, set())]
    if got != want or strict.count(bad) != 10:
        print(f"self-test failed: {got} {strict}")
        return 1
    print("classify.py: self-test OK")
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tap", nargs="?", type=pathlib.Path)
    parser.add_argument("--known", type=pathlib.Path)
    parser.add_argument("--list", action="store_true", help="print every failure with its cause")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.tap is None:
        parser.error("the TAP directory is missing")
    known = read_known(args.known) if args.known else {}
    return classify(args.tap, known, args.list)


if __name__ == "__main__":
    sys.exit(main())
