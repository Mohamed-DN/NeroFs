#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# I/O backend benchmark (WP-1.7b, R-1.7b-9): the blocking pool (4 and 16 threads) against the
# io_uring backend, through the `io_backend_bench` example, on one target directory.
#
# Usage: tools/bench/io-backend.sh [-t SECONDS] [-r RUNS] [-s FILE_MIB] [-o OUTDIR] TARGET_DIR
#
# Writes <OUTDIR>/io-backend-<UTC stamp>/ with results.csv (one row per run, raw), meta.json and
# env/ (as run.sh, without the device name). Before every run the dirty pages are written back and
# the page cache is dropped, which needs `sudo -n`; without it the script stops. The backend order
# rotates from run to run. The target should be the disk under test, and nothing else should run
# on the machine. Defaults: 10 s per run, 6 runs (a multiple of the 3 backend orders), an 8 GiB
# data file.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"
secs=10 runs=6 file_mib=8192 outdir=./bench-results

usage() {
    sed -n "9,16p" "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

while getopts "t:r:s:o:h" opt; do
    case "$opt" in
        t) secs=$OPTARG ;;
        r) runs=$OPTARG ;;
        s) file_mib=$OPTARG ;;
        o) outdir=$OPTARG ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[[ $# -eq 1 ]] || usage
for n in "$secs" "$runs" "$file_mib"; do
    [[ $n =~ ^[1-9][0-9]*$ ]] || { echo "io-backend.sh: -t, -r and -s take positive numbers" >&2; exit 2; }
done
target=$1
[[ -d $target ]] || { echo "io-backend.sh: $target is not a directory" >&2; exit 2; }
command -v cargo >/dev/null || { echo "io-backend.sh: cargo is missing" >&2; exit 3; }

json_str() { # escape a string for JSON (as run.sh)
    local s="${1//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\t'/\\t}"
    printf '"%s"' "$s"
}

json_str() { # escape a string for JSON (as run.sh)
    local s="${1//\/\\}"
    s="${s//\"/\\\"}"
    s="${s//$'	'/\t}"
    printf '"%s"' "$s"
}

echo "io-backend.sh: building the benchmark (release, feature io-uring)"
(cd "$repo_root" && cargo build --release --locked -p nerofs-storage --features io-uring \
    --example io_backend_bench -q)
bench="$repo_root/target/release/examples/io_backend_bench"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
result="$outdir/io-backend-$stamp"
[[ ! -e $result ]] || { echo "io-backend.sh: $result exists" >&2; exit 2; }
mkdir -p "$result/env"
work="$(mktemp -d "$target/nerofs-io-bench.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# --- environment capture (as run.sh; the target path itself is not recorded) -----------------
env_dir="$result/env"
uname -srvm >"$env_dir/uname.txt"
if command -v lscpu >/dev/null 2>&1; then lscpu >"$env_dir/lscpu.txt" || true; fi
cp /proc/meminfo "$env_dir/meminfo.txt" 2>/dev/null || true
if command -v findmnt >/dev/null 2>&1; then
    # No SOURCE: a device or volume name can carry the host name (WP-1.7b G2 M-10).
    findmnt -T "$target" -o FSTYPE,OPTIONS -P >"$env_dir/target-mount.txt" || true
fi
{
    echo "total_kib used_kib available_kib"
    df -Pk "$target" | awk 'NR==2 {print $2, $3, $4}'
} >"$env_dir/target-df.txt" 2>/dev/null || true
rustc --version >"$env_dir/rustc-version.txt" 2>/dev/null || echo unknown >"$env_dir/rustc-version.txt"

settle() { # write back dirty pages and drop the page cache; the run is invalid without it
    sync
    sudo -n sh -c 'echo 3 > /proc/sys/vm/drop_caches'
}
if ! sudo -n true 2>/dev/null; then
    echo "io-backend.sh: dropping the page cache needs passwordless sudo; refusing to run" >&2
    exit 3
fi

commit="" dirty=""
if [[ -n "${NEROFS_COMMIT:-}" ]]; then # same precedence as run.sh: the environment first
    commit=$NEROFS_COMMIT
    dirty=${NEROFS_TREE_DIRTY:-unknown}
elif git -C "$repo_root" rev-parse --git-dir >/dev/null 2>&1; then
    commit="$(git -C "$repo_root" rev-parse HEAD)"
    if [[ -n "$(git -C "$repo_root" status --porcelain --untracked-files=no)" ]]; then dirty=true; else dirty=false; fi
fi

# --- runs ------------------------------------------------------------------------------------
started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "io-backend.sh: preparing a ${file_mib} MiB data file"
"$bench" prepare "$work" "$file_mib"
"$bench" header >"$result/results.csv"
all_backends=(pool4 pool16 uring)
for run in $(seq 1 "$runs"); do
    # Rotate the order, so no backend always runs after another one's writes.
    shift_by=$(( (run - 1) % 3 ))
    backends=("${all_backends[@]:shift_by}" "${all_backends[@]:0:shift_by}")
    for scenario in rand-read-4k rand-write-4k seq-read-1m seq-write-1m journal-4k; do
        case "$scenario" in
            rand-*) depths=(1 8 32) ;;
            seq-*) depths=(8) ;;
            journal-*) depths=(1) ;;
        esac
        for qd in "${depths[@]}"; do
            for b in "${backends[@]}"; do
                settle
                "$bench" "$b" "$scenario" "$qd" "$secs" "$work" "$file_mib" "$run" | tee -a "$result/results.csv"
            done
        done
    done
done
finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

{
    printf '{\n'
    printf '  "schema": 1,\n'
    printf '  "benchmark": "io-backend",\n'
    printf '  "started_utc": "%s",\n' "$started"
    printf '  "finished_utc": "%s",\n' "$finished"
    printf '  "seconds_per_run": %s,\n' "$secs"
    printf '  "runs": %s,\n' "$runs"
    printf '  "file_mib": %s,\n' "$file_mib"
    printf '  "page_cache_dropped_before_every_run": true,\n'
    printf '  "backend_order": "rotated per run",\n'
    printf '  "kernel": %s,\n' "$(json_str "$(cat "$env_dir/uname.txt")")"
    printf '  "cpu_count": %s,\n' "$(nproc)"
    printf '  "nerofs_commit": %s,\n' "$(json_str "$commit")"
    printf '  "nerofs_tree_dirty": %s\n' "$(json_str "$dirty")"
    printf '}\n'
} >"$result/meta.json"
echo "io-backend.sh: wrote $result"
