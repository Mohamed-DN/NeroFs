#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# G1 gate (R2-01, ADR-0014 acceptance criterion 3): every persisted structure must say, in
# docs/ERASE_LEDGER.md, what an erase does to it. A structure is one of these constants in crates/:
#   PREFIX_*: u8 = b'X'              a metadata key prefix
#   KIND_*: u16 = 0x....             a VFS journal record kind (range bounds *_START/*_END excluded)
#   *MAGIC*: [u8; N] = *b"...."      a file, object or envelope format
# The ledger lists each one as a table row whose first cell is the constant's value in backticks.
# Rows without a constant fail too, so the ledger cannot go stale.
# Usage: scripts/check-erase-ledger.sh [ROOT]   (default: repository root)
set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
ledger="$root/docs/ERASE_LEDGER.md"

if [[ ! -f "$ledger" ]]; then
    echo "check-erase-ledger: missing $ledger"
    exit 1
fi

# extract SED_SCRIPT: prints the captured value of every matching line in the crates' sources.
extract() {
    find "$root/crates" -path '*/target' -prune -o -type f -name '*.rs' -path '*/src/*' -print0 |
        xargs -0 cat | tr -d '\r' | sed -nE "$1" | sort
}

vis='^[[:space:]]*(pub(\([a-z]+\))? )?const '
prefixes="$(extract "s/${vis}PREFIX_[A-Z0-9_]+: u8 = b'(.)';.*/\3/p")"
kinds="$(extract "/${vis}KIND_[A-Z0-9_]+_(START|END):/d; s/${vis}KIND_[A-Z0-9_]+: u16 = (0x[0-9A-Fa-f]{4});.*/\3/p")"
magics="$(extract "s/${vis}([A-Z0-9_]*_)?MAGIC: \[u8; [0-9]+\] = \*b\"([^\"]+)\";.*/\4/p")"

for group in prefixes kinds magics; do
    if [[ -z "${!group}" ]]; then
        echo "check-erase-ledger: found no $group in $root/crates; the patterns no longer match"
        exit 1
    fi
done

in_code="$(printf '%s\n%s\n%s\n' "$prefixes" "$kinds" "$magics" | sort)"
# shellcheck disable=SC2016 # the backticks are Markdown, not a command substitution
in_ledger="$(tr -d '\r' <"$ledger" | sed -nE 's/^\| `([^`]+)` \|.*/\1/p' | sort)"

failures=0
report() {
    local message=$1 item
    while IFS= read -r item; do
        [[ -z "$item" ]] && continue
        echo "$message: $item"
        failures=$((failures + 1))
    done
}
report "persisted structure without a row in docs/ERASE_LEDGER.md" \
    < <(comm -23 <(uniq <<<"$in_code") <(uniq <<<"$in_ledger"))
report "row in docs/ERASE_LEDGER.md without a constant in crates/" \
    < <(comm -13 <(uniq <<<"$in_code") <(uniq <<<"$in_ledger"))
report "value used twice in the code or listed twice in docs/ERASE_LEDGER.md" \
    < <({ uniq -d <<<"$in_code"; uniq -d <<<"$in_ledger"; } | sort -u)

if ((failures > 0)); then
    echo "check-erase-ledger: $failures problem(s)"
    exit 1
fi
echo "check-erase-ledger: OK ($(uniq <<<"$in_code" | wc -l) structures)"
