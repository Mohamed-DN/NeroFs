#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Writes the license texts of every crate linked into the programs of the package.

A binary package must carry the notices of the code compiled into it. The crate list comes from
`cargo metadata` (normal dependencies only, for the build host), the texts from the crate sources
that cargo downloaded.
Usage: packaging/collect-licenses.py OUTPUT
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXTS = re.compile(r"^(licen[sc]e|copying|copyright|notice|unlicense)", re.IGNORECASE)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    version = subprocess.run(["rustc", "-vV"], check=True, capture_output=True, text=True).stdout
    host = re.search(r"^host: (.+)$", version, re.MULTILINE).group(1)
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", host],
            check=True, capture_output=True, text=True, cwd=ROOT,
        ).stdout
    )
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if p["name"] in ("nerofs-server", "nerofs-console")]
    linked = set()
    while todo:
        current = todo.pop()
        if current in linked:
            continue
        linked.add(current)
        for dep in nodes[current]["deps"]:
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                todo.append(dep["pkg"])

    out = ["Third-party crates compiled into nerofs-server, nerofs and nerofs-console, with their license texts.\n"]
    missing = []
    crates = sorted(
        (packages[i] for i in linked if packages[i]["source"]), key=lambda p: (p["name"], p["version"])
    )
    for p in crates:
        out.append("=" * 80)
        out.append(f"{p['name']} {p['version']}\nLicense: {p['license'] or p['license_file']}")
        out.append(f"Source: {p['repository'] or 'https://crates.io/crates/' + p['name']}\n")
        files = sorted(
            f for f in Path(p["manifest_path"]).parent.iterdir() if f.is_file() and TEXTS.match(f.name)
        )
        if not files:
            missing.append(f"{p['name']} {p['version']}")
            out.append("(the published crate contains no license file)\n")
        for f in files:
            out.append(f"--- {f.name} ---\n{f.read_text(encoding='utf-8', errors='replace')}")
    Path(sys.argv[1]).write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"collect-licenses: {len(crates)} crates, {len(missing)} without a license file: {missing}")
    return 0 if crates else 1


if __name__ == "__main__":
    sys.exit(main())
