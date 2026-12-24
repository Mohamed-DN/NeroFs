#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# One server under two addresses, as "at home" and "through a VPN": does Apple's client still read through the second
# one when the first no longer answers? Usage: macos-two-ways.sh SERVER_PORT USERS_FILE FOLDER_ON_THE_SHARE
set -uo pipefail
port="$1" users="$2" folder="$3"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
home=192.168.77.1 away=100.64.0.1
for ip in "$home" "$away"; do sudo ifconfig lo0 alias "$ip/32"; done
pids=()
way() { # address, log
    python3 "$here/slow-line.py" 4453 "$port" "$work/$2" --address "$1" --rtt 60 &
    pids+=($!)
}
# A command that hangs in the kernel cannot be waited for, so it runs beside this script.
step() { # name, log, command...
    local name="$1" log="$2" from to status=hangs n
    shift 2
    from="$(python3 -c 'import time; print(time.time())')"
    rm -f "$work/done"
    ( "$@" > "$work/out" 2>&1; echo $? > "$work/done" ) &
    for ((n = 0; n < 200; n++)); do [[ ! -s "$work/done" ]] || { status="exit $(cat "$work/done")"; break; }; sleep 0.2; done
    to="$(python3 -c 'import time; print(time.time())')"
    awk -v from="$from" -v to="$to" -v name="$name" -v status="$status" '
        $1 >= from && $1 <= to { n[$2]++; b[$2] += $3 }
        END { printf "%-46s %6.1f s %5d requests %8.2f MB received  %s\n", name, to - from, n["c"], b["s"] / 1e6, status }
    ' "$work/$log"
    [[ "$status" == "exit 0" ]] || head -n 3 "$work/out"
}
# shellcheck disable=SC2317  # both are called through "step"
mnt() { mkdir -p "$work/$1"; mount_smbfs -N "//$(sed -n "${3:-1}p" "$users")@$2:4453/NeroFS" "$work/$1"; }
# shellcheck disable=SC2317
read_all() { find "$work/$1/$folder" -type f -exec cat {} + > /dev/null; }
way "$home" home.log
way "$away" away.log
sleep 1

first_dead() { # label, command before the second mount...
    local label="$1" m="$1-away"
    shift
    echo "== $label"
    step 'mount home' home.log mnt "$label-home" "$home"
    step 'list at home' home.log ls -l@ "$work/$label-home/$folder"
    [[ "$label" == alive ]] || kill -STOP "${pids[0]}"
    "$@"
    step 'mount away' away.log mnt "$m" "$away"
    step 'list away' away.log ls -l@ "$work/$m/$folder"
    step 'read all away' away.log read_all "$m"
    kill -CONT "${pids[0]}"
    sleep 25
    for d in "$m" "$label-home"; do step "umount $d" home.log umount -f "$work/$d"; done
}
# shellcheck disable=SC2317  # called through "first_dead"
rename() { vm/ssh "sed -i '/netbios name/d; s/^    server role.*/&\n    netbios name = $1/' /etc/nerosmb/smb.conf; systemctl reset-failed; systemctl restart nerosmb"; sleep 2; }

first_dead alive true
first_dead dead-other-name rename OTHERNAME
first_dead dead-same-name true
first_dead dead-same-name-restarted vm/ssh systemctl restart nerosmb
first_dead dead-other-name-again rename THIRDNAME
{ kill "${pids[@]}"; } 2>/dev/null
exit 0
