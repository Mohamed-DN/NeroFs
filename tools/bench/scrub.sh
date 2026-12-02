#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Scrubs a result directory before it is committed: the home directory becomes <home>, the host
# name <host>, the user name <user>; any IPv4 address is replaced by <ip>. Afterwards the script
# fails if a host name, user name, home path, IPv4 address or any absolute path (other than
# /dev, /proc and /sys) remains. Run it on the machine that produced the results.
# Identifiers shorter than 3 characters are not substituted (too ambiguous); a warning is printed.
# Usage: tools/bench/scrub.sh RESULT_DIR...
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: scrub.sh RESULT_DIR..." >&2
    exit 2
fi

esc() { # escape a literal for use in a sed regex and in the s### replacement delimiter
    printf '%s' "$1" | sed 's/[][\.*^$#/]/\\&/g'
}

host="$(hostname)"
user="$(id -un)"
home="$HOME"
status=0

# device-mapper doubles every dash in a volume name (vg--name-lv--name), so a host name with a
# dash also appears in its doubled form; both forms are substituted and checked.
host2="${host//-/--}"
user2="${user//-/--}"

pairs=("home:$home" "host:$host" "user:$user")
[[ $host2 == "$host" ]] || pairs+=("host:$host2")
[[ $user2 == "$user" ]] || pairs+=("user:$user2")

args=()
for pair in "${pairs[@]}"; do
    name="${pair%%:*}"
    val="${pair#*:}"
    if (( ${#val} < 3 )); then
        echo "scrub: warning: $name '$val' is shorter than 3 characters, not substituted" >&2
        continue
    fi
    e="$(esc "$val")"
    if [[ "$name" == "home" ]]; then
        args+=(-e "s#$e#<home>#g")
    else
        args+=(-e "s#\\b$e\\b#<$name>#g")
    fi
done
args+=(-e 's#\b[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\b#<ip>#g')

abs_path_re='(^|[[:space:]"=:(])/[A-Za-z0-9._-]+[A-Za-z0-9._/-]*'
ip_re='\b[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b'

for dir in "$@"; do
    while IFS= read -r -d '' f; do
        sed -i "${args[@]}" "$f"
        for needle in "$host" "$user" "$home" "$host2" "$user2"; do
            if (( ${#needle} >= 3 )) && grep -qwF -e "$needle" "$f"; then
                echo "scrub: leftover identifier in $f" >&2
                status=1
            fi
        done
        if grep -qE "$ip_re" "$f"; then
            echo "scrub: leftover IP address in $f" >&2
            status=1
        fi
        # Capture first: a pipe into grep -q can SIGPIPE the producer and hide a leftover.
        paths="$(grep -oE "$abs_path_re" "$f" || true)"
        bad="$(printf '%s\n' "$paths" | grep -vE '^[^/]*/(dev|proc|sys)(/|$)' || true)"
        if [[ -n "${bad//[[:space:]]/}" ]]; then
            echo "scrub: leftover absolute path in $f" >&2
            status=1
        fi
    done < <(find "$dir" -type f -print0)
done
exit "$status"
