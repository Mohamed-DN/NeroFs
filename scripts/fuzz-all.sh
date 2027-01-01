#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Builds every fuzz target and runs each of them for the given time, a few at once.
#
#   NIGHTLY=nightly-2026-11-28 bash scripts/fuzz-all.sh <seconds per target> [targets at once]
#
# FUZZ_SHARD=<k>/<n> takes only every n-th target, from the k-th (from 0) on. FUZZ_RSS_MB is the memory
# limit of each target. FUZZ_RESULTS names a directory that gets a line for each target.
#
# The list comes from `cargo fuzz list`: a new target needs no change here. A failure of one target
# does not stop the others; the script then prints the end of its log and exits with 1. Crashing
# inputs are in fuzz/artifacts/<target>/.
set -euo pipefail

seconds="${1:?usage: fuzz-all.sh <seconds per target> [targets at once]}"
jobs="${2:-$(nproc)}"
nightly="${NIGHTLY:?set NIGHTLY to the pinned nightly toolchain}"
shard="${FUZZ_SHARD:-0/1}"
rss="${FUZZ_RSS_MB:-2048}"
results="${FUZZ_RESULTS:-}"
[[ "$shard" =~ ^[0-9]+/[1-9][0-9]*$ ]] || { echo "FUZZ_SHARD must be <k>/<n>: $shard"; exit 1; }
cd "$(dirname "$0")/.."

mkdir -p fuzz/corpus/config_decode
cp config/nerofs.example.toml fuzz/corpus/config_decode/

logs="$(mktemp -d)"
trap 'rm -rf "$logs"' EXIT
export seconds nightly logs rss

cargo "+$nightly" fuzz build
cargo "+$nightly" fuzz list |
    awk -v k="${shard%/*}" -v n="${shard#*/}" '(NR - 1) % n == k' > "$logs/targets"
[[ -s "$logs/targets" ]] || { echo "fuzz-all: no targets"; exit 1; }

# shellcheck disable=SC2016 # expanded by the inner shell
xargs -P "$jobs" -I{} bash -c '
    if cargo "+$nightly" fuzz run "$1" -- "-max_total_time=$seconds" "-rss_limit_mb=$rss" > "$logs/$1.log" 2>&1; then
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
        verdict=FAIL
    else
        verdict=ok
    fi
    if [[ -n "$results" ]]; then
        mkdir -p "$results"
        # "Done 123 runs in 60 second(s)"
        done_line="$(grep '^Done ' "$logs/$target.log" | tail -n 1 || true)"
        read -r _ runs _ _ took _ <<< "$done_line"
        printf '%s\t%s\t%s\t%s\n' "$target" "$verdict" "${runs:-0}" "${took:-0}" > "$results/$target.tsv"
    fi
done < "$logs/targets"
echo "fuzz-all: $(wc -l < "$logs/targets") targets, ${seconds} s each, exit $status"
exit "$status"
