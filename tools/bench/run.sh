#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Benchmark harness runner (WP-1.7a, docs/BENCHMARK_STRATEGY.md).
# Records the environment, runs one scenario against a target directory and writes one result
# directory holding the raw tool output and a meta.json. It never invents output: a missing tool
# or a failing tool makes the run fail with a non-zero exit code.
#
# Usage: tools/bench/run.sh [-t SECONDS] [-o OUTDIR] [-l] SCENARIO TARGET_DIR
#   -t  runtime per scenario in seconds (default 30)
#   -o  directory that receives the result directory (default ./bench-results)
#   -l  list scenarios and exit
# Environment: NEROFS_COMMIT (and optionally NEROFS_TREE_DIRTY=true|false) names the commit under
# test when the harness runs from a copy without .git; otherwise git is asked.
# Exit codes: 0 ok, 2 usage, 3 required tool missing, 4 tool failed.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
scen_dir="$here/scenarios"
runtime=30
outroot="./bench-results"

usage() {
    sed -n '/^# Usage:/,/^# Exit codes/p' "$0" | sed 's/^# \{0,1\}//'
}

list_scenarios() {
    local f
    for f in "$scen_dir"/*.fio "$scen_dir"/*.mdtest; do
        if [[ -e "$f" ]]; then
            basename "${f%.*}"
        fi
    done
}

while getopts ":t:o:lh" opt; do
    case "$opt" in
        t) runtime="$OPTARG" ;;
        o) outroot="$OPTARG" ;;
        l) list_scenarios; exit 0 ;;
        h) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done
shift $((OPTIND - 1))
if [[ $# -ne 2 ]]; then
    usage >&2
    exit 2
fi
scenario="$1"
target="$2"

if ! [[ "$runtime" =~ ^[0-9]+$ ]] || (( runtime < 1 )); then
    echo "run.sh: -t needs a positive integer" >&2
    exit 2
fi
if ! [[ "$scenario" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
    echo "run.sh: invalid scenario name '$scenario'" >&2
    exit 2
fi
kind=""
if [[ -f "$scen_dir/$scenario.fio" ]]; then
    kind="fio"
elif [[ -f "$scen_dir/$scenario.mdtest" ]]; then
    kind="mdtest"
else
    echo "run.sh: unknown scenario '$scenario'; known:" >&2
    list_scenarios >&2
    exit 2
fi
if [[ ! -d "$target" ]]; then
    echo "run.sh: target directory '$target' does not exist" >&2
    exit 2
fi
target="$(cd "$target" && pwd)"

tool="$kind"
if ! command -v "$tool" >/dev/null 2>&1; then
    echo "run.sh: scenario '$scenario' needs '$tool', which is not installed; nothing was run" >&2
    exit 3
fi

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$outroot"
outroot="$(cd "$outroot" && pwd)"
result="$outroot/$scenario-$stamp"
# The scratch directory is created first and removed by the trap on any failure, so a failed
# setup leaves no empty result directory behind.
work="$target/.bench-work-$scenario-$$"
mkdir "$work"
trap 'rm -rf "$work"' EXIT
# No -p: an existing result directory is an error, results are append-only.
mkdir "$result"

# --- environment capture (raw files first, meta.json summarises them) -----------------------
env_dir="$result/env"
mkdir "$env_dir"
uname -srvm >"$env_dir/uname.txt"
if command -v lscpu >/dev/null 2>&1; then
    lscpu >"$env_dir/lscpu.txt" || true
fi
cp /proc/meminfo "$env_dir/meminfo.txt" 2>/dev/null || true
if command -v findmnt >/dev/null 2>&1; then
    # No SOURCE: a device or volume name can carry the host name (G6 HX-11). MAJ:MIN names the
    # block device for the scheduler lookup and is not an identifier.
    findmnt -T "$target" -o MAJ:MIN,FSTYPE,OPTIONS -P >"$env_dir/target-mount.txt" || true
fi
# Only the numbers are kept (total, used, available in KiB), never the mount point.
{
    echo "total_kib used_kib available_kib"
    df -Pk "$target" | awk 'NR==2 {print $2, $3, $4}'
} >"$env_dir/target-df.txt" 2>/dev/null || true
# Version is recorded only when the version command succeeds.
if "$tool" --version >"$env_dir/tool-version.txt" 2>/dev/null; then
    :
else
    echo "unknown" >"$env_dir/tool-version.txt"
fi
cp "$scen_dir/$scenario.$kind" "$result/scenario.$kind"

json_str() { # escape a string for JSON
    local s="${1//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\t'/\\t}"
    printf '"%s"' "$s"
}
json_num() { # a number, or null when the capture failed
    if [[ "$1" =~ ^[0-9]+$ ]]; then printf '%s' "$1"; else printf 'null'; fi
}
json_opt() { # a string, or null when empty
    if [[ -n "$1" ]]; then json_str "$1"; else printf 'null'; fi
}
mount_field() { # field name from findmnt -P output
    local line v=""
    line="$(cat "$env_dir/target-mount.txt" 2>/dev/null || true)"
    if [[ "$line" =~ (^|\ )$1=\"([^\"]*)\" ]]; then v="${BASH_REMATCH[2]}"; fi
    printf '%s' "$v"
}
read_first() { # first line of a file, empty on failure
    local v=""
    if [[ -r "$1" ]]; then v="$(head -n1 "$1" 2>/dev/null || true)"; fi
    printf '%s' "$v"
}

cpu_model="$(sed -n 's/^Model name:[[:space:]]*//p' "$env_dir/lscpu.txt" 2>/dev/null | head -n1 || true)"
cpu_count="$(nproc 2>/dev/null || true)"
mem_kib="$(sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\) kB/\1/p' "$env_dir/meminfo.txt" 2>/dev/null || true)"
free_kib="$(awk 'NR==2 {print $3}' "$env_dir/target-df.txt" 2>/dev/null || true)"
governor="$(read_first /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"

# I/O scheduler of the block device behind the target (partition or whole disk).
scheduler=""
majmin="$(mount_field MAJ:MIN)"
if [[ "$majmin" =~ ^[0-9]+:[0-9]+$ ]]; then
    sysdev="$(readlink -f "/sys/dev/block/$majmin" 2>/dev/null || true)"
    for cand in "$sysdev/queue/scheduler" "$(dirname "$sysdev")/queue/scheduler"; do
        if [[ -z "$scheduler" && -r "$cand" ]]; then scheduler="$(read_first "$cand")"; fi
    done
fi

scheduler="${scheduler%"${scheduler##*[![:space:]]}"}"
commit="" dirty="" commit_src=""
repo_root="$(cd "$here/../.." && pwd)"
if [[ -n "${NEROFS_COMMIT:-}" ]]; then
    commit="$NEROFS_COMMIT"
    dirty="${NEROFS_TREE_DIRTY:-unknown}"
    commit_src="env"
elif command -v git >/dev/null 2>&1 && git -C "$repo_root" rev-parse --git-dir >/dev/null 2>&1; then
    commit="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || true)"
    if [[ -n "$(git -C "$repo_root" status --porcelain --untracked-files=no 2>/dev/null || true)" ]]; then
        dirty="true"
    else
        dirty="false"
    fi
    commit_src="git"
fi

# --- run -------------------------------------------------------------------------------------
# The tool runs inside the scratch directory with relative file names, so no path is echoed
# into its output.
started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
rc=0
case "$kind" in
    fio)
        (cd "$work" && RUNTIME="$runtime" fio --output-format=json --output="$result/fio.json" \
            "$scen_dir/$scenario.fio") 2>"$result/fio.stderr" || rc=$?
        ;;
    mdtest)
        # The .mdtest file holds the argument line; the working directory is the scratch dir.
        read -r -a margs <"$scen_dir/$scenario.mdtest"
        (cd "$work" && mdtest "${margs[@]}" -d .) >"$result/mdtest.txt" 2>"$result/mdtest.stderr" || rc=$?
        ;;
esac
finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

{
    printf '{\n'
    printf '  "schema": 3,\n'
    printf '  "scenario": %s,\n' "$(json_str "$scenario")"
    printf '  "tool": %s,\n' "$(json_str "$tool")"
    printf '  "tool_exit_code": %s,\n' "$rc"
    printf '  "started_utc": %s,\n' "$(json_str "$started")"
    printf '  "finished_utc": %s,\n' "$(json_str "$finished")"
    printf '  "runtime_requested_s": %s,\n' "$runtime"
    printf '  "kernel": %s,\n' "$(json_str "$(cat "$env_dir/uname.txt")")"
    printf '  "cpu_model": %s,\n' "$(json_opt "$cpu_model")"
    printf '  "cpu_count": %s,\n' "$(json_num "$cpu_count")"
    printf '  "cpu_governor": %s,\n' "$(json_opt "$governor")"
    printf '  "mem_total_kib": %s,\n' "$(json_num "$mem_kib")"
    printf '  "target_fstype": %s,\n' "$(json_opt "$(mount_field FSTYPE)")"
    printf '  "target_mount_options": %s,\n' "$(json_opt "$(mount_field OPTIONS)")"
    printf '  "target_free_kib": %s,\n' "$(json_num "$free_kib")"
    printf '  "io_scheduler": %s,\n' "$(json_opt "$scheduler")"
    printf '  "nerofs_commit": %s,\n' "$(json_opt "$commit")"
    printf '  "nerofs_commit_source": %s,\n' "$(json_opt "$commit_src")"
    printf '  "nerofs_tree_dirty": %s,\n' "$(json_opt "$dirty")"
    printf '  "scenario_file": %s,\n' "$(json_str "scenario.$kind")"
    printf '  "tool_version": %s\n' "$(json_str "$(head -n1 "$env_dir/tool-version.txt")")"
    printf '}\n'
} >"$result/meta.json"

if (( rc != 0 )); then
    echo "run.sh: $tool exited with $rc; see $result" >&2
    exit 4
fi
echo "run.sh: wrote $result"
