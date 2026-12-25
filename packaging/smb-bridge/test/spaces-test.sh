#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# For a throwaway test machine only (after server.sh): spaces for single persons in the bridge (nerosmb-spaces). Run
# it last: it ends with "uninstall".
# Usage (root): spaces-test.sh PYTHON USERS_FILE
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
python="$1" users="$2"
bridge="$here/../nerofs-smb-bridge"
phone="$(sed -n 1p "$users")"
spaces=/var/lib/nerosmb/spaces
failed=0

check() { # name, command...
    local name="$1"
    shift
    if "$@" > /tmp/spaces.log 2>&1; then echo "  ok    $name"; else
        failed=$((failed + 1))
        echo "  FAIL  $name"
        tail -n 12 /tmp/spaces.log
    fi
}
as() { setpriv --reuid="$1" --regid="$(id -g "$1")" --clear-groups --inh-caps=-all "${@:2}"; }
wait_for() { for _ in $(seq 40); do "$@" && return; sleep 0.5; done; return 1; }

ask() { # one request, as a program in the group nerofs-spaces
    setpriv --reuid=nobody --regid=nerofs-spaces --clear-groups python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(200)
s.connect("/run/nerosmb-spaces.sock")
s.sendall(sys.argv[1].encode() + b"\n")
answer = b""
while piece := s.recv(65536):
    answer += piece
print(answer.decode().strip())' "$1"
}
value() { python3 -c 'import json, sys; print(eval(sys.argv[1], {"a": json.load(sys.stdin)}))' "$1"; }
id_of() { nerofs space list | awk -v name="$1" '$1 == name && /open/ {print}' | grep -oE '19[0-9]{8}' | head -n 1; }
sync() { ask '{"word": "sync"}' | tee /dev/stderr; }
reason() { sync | value "[s['reason'] for s in a['spaces'] if s['name'] == '$1'][0]"; }
first() { ask "{\"word\": \"first-password\", \"name\": \"$1\", \"id\": ${2:-$(id_of "$1")}, \"order\": \"test-1\"}"; }
password() { awk '/^Password:/ {print $2}'; }

client() { # user:password, then list|read|write|delete|free|hold, path, [text]
    "$python" -c '
import sys, time, smbclient
login, what, path, text = (sys.argv[1:] + [""])[:4]
user, password = login.split(":", 1)
smbclient.register_session("127.0.0.1", username=user, password=password, encrypt=True)
path = r"\\\\127.0.0.1\\" + path
if what == "list":
    print(*sorted(smbclient.listdir(path)))
elif what == "read":
    print(smbclient.open_file(path, mode="rb").read().decode())
elif what == "write":
    smbclient.open_file(path, mode="wb").write(text.encode())
elif what == "fill":
    with smbclient.open_file(path, mode="wb") as f:
        for _ in range(int(text)):
            f.write(bytes(1 << 20))
elif what == "free":
    print(smbclient.stat_volume(path).total_size)
elif what == "hold":
    # Writes to an open file for as long as it can, and says so.
    with smbclient.open_file(path, mode="wb", buffering=0) as f:
        while True:
            f.write(b"x")
            open(text, "a").write("x")
            time.sleep(0.1)
else:
    smbclient.remove(path)' "$@"
}
hold() { # user:password path ledger: a device that keeps a file open
    rm -f "$3"
    client "$1" hold "$2" "$3" &
    wait_for test -s "$3"
}
grows() { local before; before="$(stat -c %s "$1")"; sleep 1.5; [[ "$(stat -c %s "$1")" -gt "$before" ]]; }
main_pid() { systemctl show -p MainPID --value nerosmb; }

set_up() {
    getent group nerofs-spaces || groupadd --system nerofs-spaces
    cat >> /etc/nerofs/nerofs.toml <<TEXT

[admin]
socket = "/run/nerofs/admin.sock"

[[dataset]]
name = "people"
journal_dir = "/var/lib/nerofs/people/journal"
metadata_dir = "/var/lib/nerofs/people/metadata"
data_dir = "/var/lib/nerofs/people/data"

[spaces]
dataset = "people"
zones = ["bridge"]
max_spaces = 20
max_space_gib = 8
max_total_gib = 20
shown_uid = $(id -u nerosmb)
shown_gid = $(id -g nerosmb)
TEXT
    systemctl restart nerofs && "$bridge" start && systemctl --quiet is-active nerosmb-spaces.socket || return 1
    # The checks below say when it happens.
    systemctl stop nerosmb-spaces-sync.timer
    [[ "$(sync)" == '{"ok": true, "spaces": []}' ]]
}
only_the_group() {
    ! as nobody python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect("/run/nerosmb-spaces.sock")' \
        && ! as nerosmb python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect("/run/nerosmb-spaces.sock")'
}
made_without_restart() {
    local before
    before="$(main_pid)"
    hold "$phone" 'NeroFS\held' /tmp/held.phone || return 1
    nerofs space create anna --size 200MiB && nerofs space create ben --size 100MiB || return 1
    [[ "$(reason anna)" == None && "$(reason ben)" == None ]] || return 1
    anna="anna:$(first anna | value "a['password']")"
    ben="ben:$(first ben | value "a['password']")"
    client "$anna" write 'anna\hello' 'from anna' && [[ "$(client "$anna" read 'anna\hello')" == 'from anna' ]] || return 1
    client "$anna" write 'anna\hello:tag' red && [[ "$(client "$anna" read 'anna\hello:tag')" == red ]] || return 1
    client "$ben" write 'ben\hello' 'from ben' || return 1
    [[ "$(main_pid)" == "$before" ]] && grows /tmp/held.phone
}
apart() { # each with their own account in their own space only
    [[ "$(client "$ben" read 'ben\hello')" == 'from ben' ]] || return 1
    ! client "$ben" list anna && ! client "$ben" list anna-deleted && ! client "$ben" list NeroFS || return 1
    ! client "$phone" list anna && ! client "$anna" list ben && ! client "$anna" list "${phone%%:*}-deleted" || return 1
    # A file system of its own for each: else Samba mixes up their tags.
    [[ "$(as nerosmb stat -c %d "$spaces/$(id_of anna)")" != "$(as nerosmb stat -c %d "$spaces/$(id_of ben)")" ]] \
        && ! id -nG anna | grep nerosmb-users
}
limit_holds() {
    [[ "$(client "$ben" free ben)" == $((100 * 1024 * 1024)) ]] || return 1
    ! client "$ben" fill 'ben\big' 130 || return 1
    client "$ben" delete 'ben\big'
    # Room is made from what was deleted, and from nobody else's.
    client "$anna" write 'anna\bin-anna' x && client "$anna" delete 'anna\bin-anna' || return 1
    client "$ben" write 'ben\bin-ben' x && client "$ben" delete 'ben\bin-ben' || return 1
    systemctl start nerosmb-deleted.service || return 1
    [[ "$(client "$ben" list ben-deleted)" == bin-ben && "$(client "$anna" list anna-deleted)" == bin-anna ]] || return 1
    client "$ben" fill 'ben\after' 50 || return 1
    # Something was deleted by mistake: it can be copied out, and not be changed there.
    [[ "$(client "$anna" read 'anna-deleted\bin-anna')" == x ]] && ! client "$anna" delete 'anna-deleted\bin-anna' || return 1
    "$bridge" empty-deleted anna && [[ -z "$(client "$anna" list anna-deleted)" ]]
}
password_once() {
    first anna | grep -F '"reason": "used"' || return 1
    first anna 1900000999 | grep -F '"reason": "not_found"' || return 1
    nerofs space create carla --size 10MiB || return 1
    # Something is in it already, by whatever way.
    sync && as nerosmb touch "$spaces/$(id_of carla)/files/x" || return 1
    first carla | grep -F '"reason": "not_empty"' || return 1
    local bad
    for bad in '' x '[]' '{"word": "password", "name": "anna"}' '{"word": "sync", "more": 1}' "$(printf '[%.0s' $(seq 900))" \
            '{"word": "first-password", "name": "../x", "id": 1900000000, "order": "a"}' \
            '{"word": "first-password", "name": "anna", "id": true, "order": "a"}' \
            '{"word": "first-password", "name": "anna", "id": 1900000000, "order": "a\nb"}'; do
        ask "$bad" | grep -F '"reason": "bad_request"' || return 1
    done
    # The order is on record, and no password is.
    grep -q '"order": "test-1"' /etc/nerosmb/private/spaces.json && ! grep -qF "${anna#*:}" /etc/nerosmb/private/spaces.json \
        && ! journalctl --no-pager | grep -F "${anna#*:}"
}
like_the_shared_folder() { # the behaviour tests, with the same person twice in place of two users
    nerofs space create emil --size 6GiB || return 1
    local emil
    sync && emil="emil:$(first emil | value "a['password']")" || return 1
    "$python" "$here/bridge_test.py" --server 127.0.0.1 --share emil --user "$emil" --user "$emil" --large-mib 64 \
        --skip no_guest_no_wrong_password --skip deleted_files_are_private --skip deleted_files_are_read_only suite
}
closing_ends_it() {
    local before
    before="$(main_pid)"
    hold "$anna" 'anna\held' /tmp/held.anna || return 1
    nerofs space close anna && sync || return 1
    ! grows /tmp/held.anna && ! client "$anna" list anna && ! getent passwd anna || return 1
    [[ -z "$(ls -d "$spaces"/*0 2>/dev/null)" ]] || return 1    # the mount point of the first one
    # Nobody else noticed.
    [[ "$(main_pid)" == "$before" ]] && grows /tmp/held.phone && [[ "$(client "$ben" read 'ben\hello')" == 'from ben' ]]
}
opened_again() {
    nerofs space open anna && [[ "$(reason anna)" == None ]] || return 1
    ! client "$anna" list anna && first anna | grep -F '"reason": "used"' || return 1
    anna="anna:$("$bridge" space-password anna | password)"
    [[ "$(client "$anna" read 'anna\hello')" == 'from anna' && "$(client "$anna" read 'anna\hello:tag')" == red ]]
}
same_name_again() { # closed and made again, and the bridge hears of it only afterwards
    local old="$anna" number
    number="$(id_of anna)"
    nerofs space close anna && nerofs space create anna --size 10MiB --beside-closed || return 1
    [[ "$(id_of anna)" != "$number" && "$(reason anna)" == None ]] || return 1
    ! client "$old" list anna || return 1
    first anna "$number" | grep -F '"reason": "not_found"' || return 1
    anna="anna:$(first anna | value "a['password']")"
    [[ -z "$(client "$anna" list anna)" ]]
}
names_in_use() { # by a user of the bridge, a group of the machine, a share that somebody added
    groupadd family && printf '\n[Photos]\n    path = /nowhere\n' >> /etc/nerosmb/share.conf || return 1
    local name
    for name in "${phone%%:*}" family photos; do
        nerofs space create "$name" --size 10MiB && [[ "$(reason "$name")" == name_taken ]] || return 1
        first "$name" | grep -F '"reason": "name_taken"' || return 1
        nerofs space close "$name"
    done
    client "$phone" list NeroFS || return 1
    ! "$bridge" add-user ben && ! "$bridge" remove-user ben && client "$ben" list ben
}
all_replaced() { # the way back after a takeover of the program that brings the orders
    local start new
    client "$ben" list ben || return 1
    sleep 1.1
    start="$(date '+%Y-%m-%d %H:%M:%S')"
    nerofs space create dora --size 10MiB || return 1
    local dora
    dora="dora:$(first dora | value "a['password']")"
    hold "$dora" 'dora\held' /tmp/held.dora || return 1
    new="$("$bridge" replace-space-passwords --since "$start")"
    ! grows /tmp/held.dora && ! client "$dora" list dora && client "$ben" list ben || return 1
    [[ "$(grep -c ^User: <<< "$new")" == 1 ]] && client "dora:$(password <<< "$new")" list dora || return 1
    ! "$bridge" replace-space-passwords --since tomorrow && ! "$bridge" replace-space-passwords --since ''
}
replaced_all_the_same() { # one account cannot be changed: the others are, and nobody stays in
    local start erik frida new status=0
    sleep 1.1
    start="$(date '+%Y-%m-%d %H:%M:%S')"
    nerofs space create erik --size 10MiB && nerofs space create frida --size 10MiB || return 1
    erik="erik:$(first erik | value "a['password']")" frida="frida:$(first frida | value "a['password']")"
    hold "$erik" 'erik\held' /tmp/held.erik && hold "$frida" 'frida\held' /tmp/held.frida || return 1
    mkdir -p /tmp/fake-pdbedit
    # shellcheck disable=SC2016  # for the script
    printf '%s\n' '#!/bin/sh' 'case "$*" in *--create*--user=erik*) echo no >&2; exit 1 ;; esac' \
        "exec $(command -v pdbedit) \"\$@\"" > /tmp/fake-pdbedit/pdbedit
    chmod 755 /tmp/fake-pdbedit/pdbedit
    new="$(PATH="/tmp/fake-pdbedit:$PATH" "$bridge" replace-space-passwords --since "$start")" || status=$?
    [[ "$status" != 0 && "$(grep ^User: <<< "$new")" == *frida ]] || return 1
    ! grows /tmp/held.erik && ! grows /tmp/held.frida && ! client "$erik" list erik && ! client "$frida" list frida || return 1
    client "frida:$(password <<< "$new")" list frida && client "erik:$("$bridge" space-password erik | password)" list erik
}
damaged_record() {
    local record=/etc/nerosmb/private/spaces.json
    cp -p "$record" /tmp/spaces.json && echo '{"1900' > "$record"
    ask '{"word": "status"}' | grep -F '"reason": "failed"' || return 1
    cp -p /tmp/spaces.json "$record" && rm /tmp/spaces.json && ask '{"word": "status"}' | grep -F '"ok": true'
}
restarts() {
    systemctl restart nerofs && client "$ben" read 'ben\hello' || return 1
    "$bridge" start && [[ "$(client "$ben" read 'ben\hello')" == 'from ben' ]] || return 1
    "$bridge" keep-deleted 7 && [[ "$(client "$ben" read 'ben\hello')" == 'from ben' ]] || return 1
    # As after a start of the machine: nothing is mounted. The start above began the timer again, which would mount them.
    systemctl stop nerosmb-spaces-sync.timer
    systemctl stop 'nerosmb-space@*' && ! client "$ben" list ben || return 1
    systemctl start nerosmb-spaces-sync.service && [[ "$(client "$ben" read 'ben\hello')" == 'from ben' ]] || return 1
    # NeroFS is down: nothing is taken away from anybody.
    systemctl stop nerofs
    ask '{"word": "sync"}' | grep -F '"reason": "failed"' || return 1
    systemctl start nerofs && getent passwd ben && [[ "$(client "$ben" read 'ben\hello')" == 'from ben' ]]
}
limited() { # what the kernel holds back for all spaces, in millionths of its limit
    local device sum=0 count=0
    while read -r device; do
        [[ "$(cat "/sys/class/bdi/$device/strict_limit")" == 1 ]] || return 1
        sum=$((sum + $(cat "/sys/class/bdi/$device/max_ratio_fine"))) count=$((count + 1))
    done < <(awk '/ \/var\/lib\/nerosmb\/spaces\// {print $3}' /proc/self/mountinfo)
    echo "$count spaces, $sum"
    [[ "$count" -gt 2 && "$sum" -gt 100000 && "$sum" -le 400000 ]]
}
killed_while_saving() { # as in crash-test.sh: with a small limit, a short copy does what a long one does otherwise
    limited || return 1
    local ratio background copy large status=0
    large="$spaces/$(id_of emil)/files/large"
    ratio="$(cat /proc/sys/vm/dirty_ratio)" background="$(cat /proc/sys/vm/dirty_background_ratio)"
    echo $((48 << 20)) > /proc/sys/vm/dirty_background_bytes
    echo $((96 << 20)) > /proc/sys/vm/dirty_bytes
    as nerosmb dd if=/dev/zero of="$large" bs=64k count=4096 status=none &
    copy=$!
    sleep 1
    systemctl kill --kill-whom=main --signal=KILL nerofs
    for _ in $(seq 120); do kill -0 "$copy" 2>/dev/null || break; sleep 1; done
    kill -0 "$copy" 2>/dev/null && { echo 'the copy still waits'; status=1; }
    echo "$ratio" > /proc/sys/vm/dirty_ratio
    echo "$background" > /proc/sys/vm/dirty_background_ratio
    wait "$copy" || status=1
    [[ "$(timeout 60 stat -c %s "$large")" == $((256 << 20)) ]] || status=1
    return "$status"
}
status_shows() {
    "$bridge" status | tee /dev/stderr | grep -E "^  ben \(19[0-9]{8}\): password of 20.*, by an order$"
}
uninstalled() {
    "$bridge" uninstall && ! getent passwd ben && [[ -z "$(ls "$spaces")" ]] && ! systemctl --quiet is-active nerosmb-spaces.socket \
        && ! systemctl list-units --all --no-legend 'nerosmb-space*' | grep . \
        && nerofs space list | grep ben
}

check 'without a space nothing changes' set_up
check 'only the group nerofs-spaces can ask' only_the_group
check 'two new spaces with a password, without a restart' made_without_restart
check 'nobody opens the space of another, or the shared folder' apart
check 'the limit holds, and deleted files can be taken back' limit_holds
check 'the first password comes once, and only for an empty space' password_once
check 'a space works like the shared folder' like_the_shared_folder
check 'closing ends the sessions of that person only' closing_ends_it
check 'opened again, the space needs a password from root' opened_again
check 'the account of a closed space does not open the next one of that name' same_name_again
check 'names that something else uses are refused' names_in_use
check 'all passwords made since a time are replaced' all_replaced
check 'one account that cannot be changed does not stop the others' replaced_all_the_same
check 'a damaged record is a fault, not a bad request' damaged_record
check 'everything comes back after restarts' restarts
check 'NeroFS comes back when it is killed while a space is written' killed_while_saving
check 'status tells the spaces' status_shows
check 'uninstall takes everything away but the files' uninstalled
pkill -f 'smbclient.register_session' || true
echo "$failed failed"
[[ "$failed" -eq 0 ]]
