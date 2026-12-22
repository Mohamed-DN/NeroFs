#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# `cargo test` with a test name, for CI steps that exist for one named test:
#
#   bash scripts/run-tests.sh <least number of passed tests> <cargo test arguments...>
#
# cargo is content with a name that matches nothing ("ok. 0 passed"), so a renamed test would leave
# its step green for ever. This fails if fewer tests than the given number passed.
set -euo pipefail

want="${1:?usage: run-tests.sh <least number of passed tests> <cargo test arguments...>}"
shift
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
cargo test "$@" 2>&1 | tee "$log"
got="$(sed -nE 's/^test result: ok\. ([0-9]+) passed.*/\1/p' "$log" | awk '{ n += $1 } END { print n + 0 }')"
if (( got < want )); then
    echo "run-tests: $got tests passed, at least $want expected"
    exit 1
fi
