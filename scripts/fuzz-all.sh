#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Builds every fuzz target and runs each of them for the given time, a few at once.
#
#   NIGHTLY=nightly-2026-11-28 bash scripts/fuzz-all.sh <seconds per target> [targets at once]
#
# The list comes from `cargo fuzz list`: a new target needs no change here. A failure of one target
# does not stop the others; the script then prints the end of its log and exits with 1. Crashing
# inputs are in fuzz/artifacts/<target>/.
set -euo pipefail

seconds="${1:?usage: fuzz-all.sh <seconds per target> [targets at once]}"
jobs="${2:-$(nproc)}"
nightly="${NIGHTLY:?set NIGHTLY to the pinned nightly toolchain}"
cd "$(dirname "$0")/.."

mkdir -p fuzz/corpus/config_decode
cp config/nerofs.example.toml fuzz/corpus/config_decode/

logs="$(mktemp -d)"
trap 'rm -rf "$logs"' EXIT
export seconds nightly logs

cargo "+$nightly" fuzz build
cargo "+$nightly" fuzz list > "$logs/targets"
[[ -s "$logs/targets" ]] || { echo "fuzz-all: no targets"; exit 1; }

# shellcheck disable=SC2016 # expanded by the inner shell
xargs -P "$jobs" -I{} bash -c '
    if cargo "+$nightly" fuzz run "$1" -- "-max_total_time=$seconds" > "$logs/$1.log" 2>&1; then
        echo "ok    $1: $(grep "^Done " "$logs/$1.log" || echo "no summary line")"
    else
        echo "FAIL  $1"
        touch "$logs/$1.failed"
    fi' _ {} < "$logs/targets"

status=0
while IFS= read -r target; do
    # A run without the "Done" line proved nothing, whatever its exit code says.
    if [[ -e "$logs/$target.failed" ]] || ! grep -q '^Done ' "$logs/$target.log"; then
        echo "--- $target"
        tail -n 60 "$logs/$target.log"
        status=1
    fi
done < "$logs/targets"
echo "fuzz-all: $(wc -l < "$logs/targets") targets, ${seconds} s each, exit $status"
exit "$status"
