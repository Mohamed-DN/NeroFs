#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Adds up the results of fuzz-all.sh over several runs, as a Markdown table.
#
#   bash scripts/fuzz-total.sh <directory with the results> <seconds wanted for each target>
#
# Exits with 1 if a target failed, ran for less time than wanted, or has no result at all.
set -euo pipefail

results="${1:?usage: fuzz-total.sh <results> <seconds>}"
wanted="${2:?usage: fuzz-total.sh <results> <seconds>}"
cd "$(dirname "$0")/.."

status=0
echo "Commit $(git rev-parse HEAD), at least ${wanted} s wanted for each target."
echo
echo "| Target | Parts | Seconds | Inputs tried | Result |"
echo "|---|---|---|---|---|"
# The names in fuzz/Cargo.toml: this job has no cargo-fuzz.
while IFS= read -r target; do
    line="$(find "$results" -name "$target.tsv" -exec cat {} + | awk -F '\t' -v wanted="$wanted" '
        { parts++; runs += $3; took += $4; if ($2 != "ok") bad = 1 }
        END {
            verdict = bad ? "FAILED" : took < wanted ? "TOO SHORT" : "ok"
            printf "%d | %d | %.0f | %s", parts, took, runs, verdict
        }')"
    echo "| $target | $line |"
    [[ "$line" == *" ok" ]] || status=1
done < <(sed -n '/^\[\[bin\]\]/,/^$/s/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml | sort)
exit "$status"
