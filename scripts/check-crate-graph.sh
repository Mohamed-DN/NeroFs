#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# G1 gate: internal crate dependencies must follow the dependency rule of
# docs/ARCHITECTURE.md §6 (edges depend on the core, never the reverse; the core never imports
# a protocol crate; only nerofs-server sees everything). An edge is allowed only if it is listed
# below; adding a line here needs an ARCHITECTURE.md change (and an ADR for a new boundary).
# Usage: scripts/check-crate-graph.sh   (run from anywhere inside the workspace)
set -euo pipefail

# crate -> space-separated internal crates it MAY depend on (ARCHITECTURE.md §6 table)
declare -A allowed=(
    [nerofs-core]=""
    [nerofs-journal]="nerofs-core"
    [nerofs-metadata]="nerofs-core nerofs-journal"
    [nerofs-storage]="nerofs-core nerofs-journal"
    [nerofs-vfs]="nerofs-core nerofs-metadata nerofs-storage nerofs-journal"
    [nerofs-security]="nerofs-core"
    [nerofs-advisor]="nerofs-core"
    [nerofs-nfs]="nerofs-core nerofs-vfs nerofs-security"
    [nerofs-api]="nerofs-core nerofs-vfs nerofs-security nerofs-metadata"
    [nerofs-console]="nerofs-api"
    [nerofs-server]="nerofs-core nerofs-journal nerofs-metadata nerofs-storage nerofs-vfs nerofs-security nerofs-nfs nerofs-api"
)

metadata="$(cargo metadata --format-version 1 --no-deps --locked)"
members="$(jq -r '.packages[].name' <<<"$metadata")"

failures=0
for crate in $members; do
    if [[ ! -v "allowed[$crate]" ]]; then
        echo "crate not in the dependency rule table: $crate (update ARCHITECTURE.md §6 and this script)"
        failures=$((failures + 1))
        continue
    fi
    deps="$(jq -r --arg c "$crate" \
        '.packages[] | select(.name == $c) | .dependencies[] | select(.path != null) | .name' \
        <<<"$metadata" | sort -u)"
    for dep in $deps; do
        if [[ " ${allowed[$crate]} " != *" $dep "* ]]; then
            echo "forbidden internal edge: $crate -> $dep"
            failures=$((failures + 1))
        fi
    done
done

# Test seams (ManualClock, SeededRng, SimDir) must never reach a production build: the
# `test-util` feature of an internal crate may only be enabled by dev-dependencies
# (WP-1.1 ruling 6, R-1.1-6).
leaks="$(jq -r '.packages[] | .name as $p | .dependencies[]
    | select(.path != null and .kind != "dev" and (.features | index("test-util")))
    | "\($p) -> \(.name)"' <<<"$metadata")"
while IFS= read -r edge; do
    [[ -z "$edge" ]] && continue
    echo "feature test-util enabled by a non-dev dependency: $edge"
    failures=$((failures + 1))
done <<<"$leaks"

if (( failures > 0 )); then
    echo "check-crate-graph: $failures problem(s)"
    exit 1
fi
echo "check-crate-graph: OK ($(wc -w <<<"$members") crates)"
