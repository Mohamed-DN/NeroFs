#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Opens a folder of photos and videos on a Mac over a slow line, as the Files app of an iPhone would, and shows how
# many requests and how much time each step takes. Compares nothing by itself: run it before and after a change.
# Usage: macos-photos.sh SERVER_PORT USERS_FILE FOLDER_WITH_PICTURES LABEL [RTT_MS]
set -euo pipefail
port="$1" users="$2" media="$3" label="$4" rtt="${5:-60}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
log="$work/messages"
python3 "$here/slow-line.py" 4452 "$port" "$log" --rtt "$rtt" &
line=$!
trap 'umount -f "$work/share" 2>/dev/null; kill $line' EXIT
mkdir "$work/share" "$work/out"
sleep 1
now() { python3 -c 'import time; print(time.time())'; }
fresh() { ! mount | grep -q "/share (smbfs" || umount "$work/share"; mount_smbfs -N "//$(sed -n 1p "$users")@127.0.0.1:4452/NeroFS" "$work/share"; }
step() { # name, command...
    local name="$1" from status=0
    shift
    from="$(now)"
    # perl: macOS has no "timeout"
    perl -e 'alarm shift; exec @ARGV' 60 "$@" > "$work/step.out" 2>&1 || status=$?
    awk -v from="$from" -v to="$(now)" -v name="$label: $name" -v status="$status" '
        $1 >= from && $1 <= to { n[$2]++; b[$2] += $3 }
        END { printf "%-52s %6.1f s %5d requests %8.2f MB received  exit %s\n", name, to - from, n["c"], b["s"] / 1e6, status }
    ' "$log"
}
fresh
folder="$work/share/photos-$label"
step 'copy the folder to the server' cp -R "$media" "$folder"
fresh
step 'list names' ls "$folder"
fresh
step 'list with sizes and extended attributes' ls -l@ "$folder"
step 'list again' ls -l@ "$folder"
fresh
# shellcheck disable=SC2016  # for the inner shell
step 'thumbnails' sh -c 'qlmanage -t -s 256 -o "$1" "$2"/*' - "$work/out" "$folder"
echo "    thumbnails made: $(find "$work/out" -type f | wc -l)"
fresh
first="$(find "$folder" -type f -iname '*.jp*g' | sort | head -n 1)"
step 'open one photo' cat "$first"
smbutil statshares -m "$work/share" | grep -iE 'AAPL|FILE_IDS|OSX|SERVER_CAP|DIR_LEASE|NAMED|READDIR|ATTR' || true
