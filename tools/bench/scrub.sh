#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Scrubs a result directory before it is committed: the home directory becomes <home>, the host
# name <host>, the user name <user>; any IPv4 address is replaced by <ip>. Afterwards the script
# checks that none of these remain. Run it on the machine that produced the results.
# Usage: tools/bench/scrub.sh RESULT_DIR...
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: scrub.sh RESULT_DIR..." >&2
    exit 2
fi

host="$(hostname)"
user="$(id -un)"
home="$HOME"
status=0

for dir in "$@"; do
    while IFS= read -r -d '' f; do
        sed -i \
            -e "s#$home#<home>#g" \
            -e "s#\\b$host\\b#<host>#g" \
            -e "s#\\b$user\\b#<user>#g" \
            -e 's#\b[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\b#<ip>#g' \
            "$f"
        if grep -qwF -e "$host" -e "$user" -e "$home" "$f"; then
            echo "scrub: leftover identifier in $f" >&2
            status=1
        fi
    done < <(find "$dir" -type f -print0)
done
exit "$status"
