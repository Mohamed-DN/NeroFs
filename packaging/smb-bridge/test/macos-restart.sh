#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# One Mac has the share open once, or twice under two addresses, and Samba restarts. Does the Mac settle again, or
# does it sign in over and over? Usage: macos-restart.sh SERVER_PORT USERS_FILE LABEL COMMAND_IN_THE_MACHINE...
set -uo pipefail
port="$1" users="$2" label="$3"
shift 3
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
second=192.168.77.1
sudo ifconfig lo0 alias "$second/32"
python3 "$here/slow-line.py" 4455 "$port" "$work/one" --rtt 20 & pids=($!)
python3 "$here/slow-line.py" 4455 "$port" "$work/two" --rtt 20 --address "$second" & pids+=($!)
sleep 1
sign_ins() { "$@" "journalctl -u nerosmb --no-pager -o cat --since '$since' | grep -c 'request_dispatch: opcode.SMB2_OP_SESSSETUP'"; }
for mounts in 1 2; do
    mkdir -p "$work/a" "$work/b"
    mount_smbfs -N "//$(sed -n 1p "$users")@127.0.0.1:4455/NeroFS" "$work/a"
    [[ "$mounts" == 1 ]] || mount_smbfs -N "//$(sed -n 1p "$users")@$second:4455/NeroFS" "$work/b"
    since="$("$@" "date '+%Y-%m-%d %H:%M:%S'")"
    "$@" "systemctl reset-failed; systemctl restart nerosmb"
    good=0 bad=0 end=$((SECONDS + 45))
    ( while ((SECONDS < end)); do for d in a b; do ls "$work/$d" > /dev/null 2>&1 && echo ok || echo bad; date > "$work/$d/restart-$label-$d" 2>/dev/null && echo ok || echo bad; done; sleep 1; done > "$work/tries" ) & loop=$!
    for ((n = 0; n < 70; n++)); do kill -0 "$loop" 2>/dev/null || break; sleep 1; done
    good="$(grep -c ok "$work/tries")" bad="$(grep -c bad "$work/tries")"
    echo "$label, $mounts mounted: after the restart $(sign_ins "$@") sign-in requests in 45 s; uses: $good good, $bad failed$(kill -0 "$loop" 2>/dev/null && echo ', STILL HANGING')"
    (umount -f "$work/a"; umount -f "$work/b") 2>/dev/null & sleep 8
done
{ kill "${pids[@]}"; } 2>/dev/null
exit 0
