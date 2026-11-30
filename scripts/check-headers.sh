#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
#
# G1 gate: every Rust source file starts with the license header required by
# docs/LICENSE_COMPLIANCE.md (§5 for Apache-2.0 paths, §5.1 for AGPL files).
# Usage: scripts/check-headers.sh [ROOT]   (default: repository root)
set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
root="${root%/}"

copyright='// Copyright (C) 2026 Mohamed-DN and NeroFS contributors'
agpl_spdx='// SPDX-License-Identifier: AGPL-3.0-only'
agpl_exception='// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)'
apache_spdx='// SPDX-License-Identifier: Apache-2.0'

# Paths licensed Apache-2.0 (LICENSE_COMPLIANCE.md §5).
is_apache_path() {
    case "$1" in
        apps/nerofs-ios/*|apps/nerofs-android/*|sdk/*|plugin-interfaces/*|crates/nerofs-plugin-conformance/*) return 0 ;;
        *) return 1 ;;
    esac
}

failures=0
checked=0
while IFS= read -r -d '' file; do
    rel="${file#"$root"/}"
    checked=$((checked + 1))
    line1="$(sed -n '1p' "$file" | tr -d '\r')"
    line2="$(sed -n '2p' "$file" | tr -d '\r')"
    line3="$(sed -n '3p' "$file" | tr -d '\r')"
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
done < <(find "$root" \( -path "$root/target" -o -path "$root/.git" -o -path "$root/*/target" \) -prune -o -type f -name '*.rs' -print0)

if (( checked == 0 )); then
    echo "check-headers: no Rust files found under $root"
    exit 1
fi
if (( failures > 0 )); then
    echo "check-headers: $failures of $checked files failed"
    exit 1
fi
echo "check-headers: $checked files OK"
