#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Gives every pjdfstest failure a cause, or fails.

    classify.py <tap directory of pjdfstest.sh> [--known tools/posix/known-failures.txt] [--list]

A failed check is explained by the first of these that holds:

  control   the same check fails with the same answer on the Linux kernel NFS server: a limit of
            NFSv3 or of the Linux client
  refused   the check asks for a fifo, a device or a socket, and NeroFS answers "not supported"
            (NFSv3 MKNOD, R-MB2-17)
  cascade   the check names a node whose creation was refused earlier in the same file
  indirect  after a refusal in the same file, a check finds no such node under another name (a hard
            link, a rename or a symlink of the refused one) or compares two times that it could
            not read; accepted in the `full` variant only
  known     the check is listed in the known-failures file, with a reason

The `supported` variant holds the same checks without any refused node, so there `cascade` and
`indirect` cannot hide a real bug: a refusal in that variant is unexplained too.

Anything else is unexplained and makes the exit status 1. So does a test file that ran a different
number of checks than on the control, and a known failure that no longer fails.
"""

import argparse
import pathlib
import re
import sys
from collections import Counter

LINE = re.compile(r"^(not ok|ok) (\d+)(.*)$")
TRIED = re.compile(r"^ - tried '(.*)', expected (.*), got (.*)$")
NAME = re.compile(r"[0-9a-f]{32}")
# What the Linux client turns NFS3ERR_NOTSUPP into: errno 524 has no name in pjdfstest.
REFUSED = {"EOPNOTSUPP", "ENOTSUPP", "ENOTSUP", "524"}


class Check:
    """One line of TAP."""

    def __init__(self, number, passed, tried, expected, got):
        self.number = number
        self.passed = passed
        self.tried = tried
        self.expected = expected
        self.got = got


def parse(text):
    checks = []
    for line in text.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        rest = m.group(3)
        t = TRIED.match(rest)
        tried, expected, got = t.groups() if t else ("", "", "")
        # TAP: a failure marked TODO is expected by the suite itself.
        passed = m.group(1) == "ok" or rest.lstrip().startswith("# TODO")
        checks.append(Check(int(m.group(2)), passed, tried, expected, got))
    return checks


def makes_special_node(tried):
    words = tried.split()
    return any(w in ("mkfifo", "mknod", "bind") for w in words)


def explain(checks, control, known, refusals):
    """Yields (check, cause) for every failed check of one file.

    `refusals`: whether refused node types may explain anything (the `full` variant).
    """
    control_failed = {c.number: c.got for c in control if not c.passed}
    refused_names = set()
    for c in checks:
        if c.passed:
            continue
        names = set(NAME.findall(c.tried))
        if c.number in control_failed and control_failed[c.number] == c.got:
            cause = "control"
        elif refusals and makes_special_node(c.tried) and c.got in REFUSED:
            cause = "refused"
            refused_names |= names
        elif names & refused_names:
            cause = "cascade"
        elif c.number in known:
            cause = "known"
        elif refused_names and (c.got == "ENOENT" or not c.tried):
            cause = "indirect"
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
            total += len(checks)
            if len(checks) != len(control) or not checks:
                print(f"{variant} {name}: {len(checks)} checks, {len(control)} on the control")
                bad += 1
            expected = known.get((variant, name), set())
            seen = set()
            for c, cause in explain(checks, control, expected, variant == "full"):
                failed += 1
                causes[cause] += 1
                by_directory[(name.split("/")[0], cause)] += 1
                if cause == "known":
                    seen.add(c.number)
                if cause == "UNEXPLAINED":
                    bad += 1
                if listing or cause == "UNEXPLAINED":
                    print(
                        f"{variant} {name} {c.number} [{cause}] {NAME.sub('*', c.tried)}"
                        f" | expected {c.expected} | got {c.got}"
                    )
            for number in sorted(expected - seen):
                print(f"{variant} {name} {number}: listed as known, but it did not need the entry")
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
        "1..9\n"
        "ok 1\n"
        f"not ok 2 - tried 'mkfifo pjdfstest_{a} 0644', expected 0, got EOPNOTSUPP\n"
        f"not ok 3 - tried 'unlink pjdfstest_{a}', expected 0, got ENOENT\n"
        f"not ok 4 - tried 'unlink pjdfstest_{b}', expected 0, got EIO\n"
        "not ok 5 # TODO known to the suite\n"
        "not ok 6\n"
        f"not ok 7 - tried 'open pjdfstest_{b}', expected 0, got EPERM\n"
        f"not ok 8 - tried 'mkfifo pjdfstest_{b} 0644', expected 0, got EIO\n"
        f"not ok 9 - tried 'unlink pjdfstest_{b}', expected 0, got ENOENT\n"
    )
    control = parse(
        "not ok 6\n" f"not ok 7 - tried 'open pjdfstest_{b}', expected 0, got EACCES\n"
    )
    got = [(c.number, cause) for c, cause in explain(checks, control, {7}, True)]
    want = [
        (2, "refused"),
        (3, "cascade"),
        (4, "UNEXPLAINED"),
        (6, "control"),
        (7, "known"),
        (8, "UNEXPLAINED"),
        (9, "indirect"),
    ]
    strict = [cause for _, cause in explain(checks, control, set(), False)]
    if got != want or strict.count("UNEXPLAINED") != 6:
        print(f"self-test failed: {got}")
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
