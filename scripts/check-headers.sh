#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# G1 gate: every Rust, shell and Python source file and every GitHub workflow starts with the
# license header required by docs/LICENSE_COMPLIANCE.md (§5 for Apache-2.0 paths, §5.1 for AGPL
# files). Rust files use `//` comments; shell, Python and workflow files use `#` comments, and the
# header follows the shebang line when there is one.
# Usage: scripts/check-headers.sh [ROOT]   (default: repository root)
set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
root="${root%/}"

# Paths licensed Apache-2.0 (LICENSE_COMPLIANCE.md §5).
is_apache_path() {
    case "$1" in
        apps/nerofs-ios/*|apps/nerofs-android/*|sdk/*|plugin-interfaces/*|crates/nerofs-plugin-conformance/*) return 0 ;;
        *) return 1 ;;
    esac
}

# check_file FILE COMMENT_PREFIX: the first three lines (after an optional shebang) must be the header.
failures=0
checked=0
check_file() {
    local file=$1 c=$2 rel
    local copyright="$c Copyright (C) 2026 Mohamed-DN and NeroFS contributors"
    local agpl_spdx="$c SPDX-License-Identifier: AGPL-3.0-only"
    local agpl_exception="$c Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)"
    local apache_spdx="$c SPDX-License-Identifier: Apache-2.0"
    local lines line1 line2 line3
    rel="${file#"$root"/}"
    checked=$((checked + 1))
    # Capture first, then split: a failed read must not pass silently.
    # Skip a shebang (`#!/...`) only; `#![...]` in a Rust file is not one and must not hide the header.
    lines="$(sed -e '1{/^#!\//d}' "$file" | sed -n '1,3p' | tr -d '\r')"
    line1="$(printf '%s\n' "$lines" | sed -n '1p')"
    line2="$(printf '%s\n' "$lines" | sed -n '2p')"
    line3="$(printf '%s\n' "$lines" | sed -n '3p')"
    if is_apache_path "$rel"; then
        if [[ "$line1" != "$apache_spdx" || "$line2" != "$copyright" ]]; then
            echo "header missing or wrong (Apache-2.0 path): $rel"
            failures=$((failures + 1))
        fi
    else
        if [[ "$line1" != "$agpl_spdx" || "$line2" != "$copyright" || "$line3" != "$agpl_exception" ]]; then
            echo "header missing or wrong (AGPL file): $rel"
            failures=$((failures + 1))
        fi
    fi
}

prune=( \( -path "$root/target" -o -path "$root/.git" -o -path "$root/*/target" -o -path "$root/research" \) -prune -o )

while IFS= read -r -d '' file; do
    check_file "$file" '//'
done < <(find "$root" "${prune[@]}" -type f -name '*.rs' -print0)

while IFS= read -r -d '' file; do
    check_file "$file" '#'
done < <(find "$root" "${prune[@]}" -type f \( -name '*.sh' -o -name '*.py' \) -print0)

if [[ -d "$root/.github/workflows" ]]; then
    while IFS= read -r -d '' file; do
        check_file "$file" '#'
    done < <(find "$root/.github/workflows" -type f \( -name '*.yml' -o -name '*.yaml' \) -print0)
fi

if (( checked == 0 )); then
    echo "check-headers: no source files found under $root"
    exit 1
fi
if (( failures > 0 )); then
    echo "check-headers: $failures of $checked files failed"
    exit 1
fi
echo "check-headers: $checked files OK"
