#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# G1 gate: `unsafe` code is allowed only in files listed in scripts/unsafe-allowlist.txt
# (which must match the unsafe inventory in docs/SECURITY_ARCHITECTURE.md §9).
# Policy (AGENTS.md "Safe Rust by default"):
#   - every `unsafe { ... }` block, `unsafe impl`, `unsafe extern` block and `#[unsafe(...)]`
#     attribute needs a `// SAFETY:` comment within the 3 lines above it;
#   - every `unsafe fn` / `unsafe trait` needs a `// SAFETY:` comment or a `/// # Safety` doc
#     section within the 15 lines above it.
# Comment-only lines are ignored; strings that contain the word may give false positives,
# which fail loudly (fail closed).
# Usage: scripts/check-unsafe.sh [ROOT]
set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
root="${root%/}"
allowlist="$root/scripts/unsafe-allowlist.txt"

allowed=()
if [[ -f "$allowlist" ]]; then
    while IFS= read -r line; do
        line="${line%%#*}"
        line="$(echo "$line" | tr -d '\r' | xargs)"
        [[ -n "$line" ]] && allowed+=("$line")
    done < "$allowlist"
fi

is_allowed() {
    local f
    for f in "${allowed[@]+"${allowed[@]}"}"; do
        [[ "$1" == "$f" ]] && return 0
    done
    return 1
}

failures=0
scanned=0
while IFS= read -r -d '' file; do
    rel="${file#"$root"/}"
    scanned=$((scanned + 1))
    while IFS=: read -r lineno text; do
        [[ -z "$lineno" ]] && continue
        trimmed="${text#"${text%%[![:space:]]*}"}"
        # `//` line comments and block-comment continuation lines (`* text`, `/*`, `*/`).
        # A dereference such as `*p = unsafe { .. }` has no space after `*` and is still checked.
        [[ "$trimmed" == //* || "$trimmed" == "* "* || "$trimmed" == "/*"* || "$trimmed" == "*/"* ]] && continue
        if ! is_allowed "$rel"; then
            echo "unsafe outside the allow-list: $rel:$lineno"
            failures=$((failures + 1))
            continue
        fi
        if [[ "$text" =~ unsafe[[:space:]]+(fn|trait)([^_[:alnum:]]|$) ]]; then
            window=15; pattern='// SAFETY:|/// # Safety'
        else
            window=3; pattern='// SAFETY:'
        fi
        start=$(( lineno > window ? lineno - window : 1 ))
        if ! sed -n "${start},${lineno}p" "$file" | grep -qE "$pattern"; then
            echo "unsafe without a safety justification: $rel:$lineno"
            failures=$((failures + 1))
        fi
    done < <(grep -nE '(^|[^_[:alnum:]])unsafe[[:space:]]*(\{|\(|fn([^_[:alnum:]]|$)|impl([^_[:alnum:]]|$)|trait([^_[:alnum:]]|$)|extern([^_[:alnum:]]|$))' "$file" || true)
done < <(find "$root" \( -path "$root/target" -o -path "$root/.git" -o -path "$root/*/target" \) -prune -o -type f -name '*.rs' -print0)

if (( scanned == 0 )); then
    echo "check-unsafe: no Rust files found under $root"
    exit 1
fi
if (( failures > 0 )); then
    echo "check-unsafe: $failures problem(s) in $scanned files"
    exit 1
fi
echo "check-unsafe: OK ($scanned files, ${#allowed[@]} allow-listed)"
