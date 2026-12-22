#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# For a throwaway test machine only (after server.sh): what a taken-over Samba, another local user and a
# hostile device must not be able to do, and that a removed user is really out.
# Usage (root): confinement-test.sh PYTHON USERS_FILE
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
python="$1" users="$2"
bridge="$here/../nerofs-smb-bridge"
failed=0

check() { # name, command...
    local name="$1"
    shift
    if "$@" > /tmp/confinement.log 2>&1; then echo "  ok    $name"; else
        failed=$((failed + 1))
        echo "  FAIL  $name"
        tail -n 5 /tmp/confinement.log
    fi
}

as() { setpriv --reuid="$1" --regid="$(id -g "$1")" --clear-groups --inh-caps=-all "${@:2}"; }
own_address="$(ip -4 -o addr show scope global | awk '{sub("/.*", "", $4); print $4; exit}')"

# Exit status 0 only if a connection can be opened.
connects() { # user address port
    as "$1" python3 -c 'import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)' "$2" "$3"
}
no_way_out() {
    connects nobody 127.0.0.1 2049 || return 1    # the test itself works
    ! connects nerosmb 127.0.0.1 2049 && ! connects nerosmb "$own_address" 22 && ! connects nerosmb "$own_address" 445
}
no_accounts() {
    as nerosmb test ! -r /etc/nerosmb/private/passdb.tdb && as nerosmb test ! -w /etc/nerosmb \
        && as nerosmb test ! -w /var/lib/nerosmb && [[ "$(stat -c %U /var/lib/nerosmb)" == root ]]
}
not_root() {
    local pid
    pid="$(systemctl show -p MainPID --value nerosmb)"
    grep -E '^(Uid|CapEff|NoNewPrivs|Seccomp):' "/proc/$pid/status"
    [[ "$(awk '/^Uid:/ {print ($2 && $3 && $4)}' "/proc/$pid/status")" == 1 ]] \
        && grep -q '^CapEff:.*0000000000000400$' "/proc/$pid/status"
}
no_local_services() {
    local pid
    pid="$(systemctl show -p MainPID --value nerosmb)"
    nsenter --target "$pid" --mount setpriv --reuid=nerosmb --regid=nerosmb --clear-groups python3 -c '
import socket, sys
reached = []
for path in ("/run/dbus/system_bus_socket", "/run/rpcbind.sock", "/run/systemd/resolve/io.systemd.Resolve"):
    try:
        socket.socket(socket.AF_UNIX).connect(path)
        reached.append(path)
    except OSError as error:
        print(path, error)
print("reached:", reached)
sys.exit(len(reached))'
}
existing_user() { ! "$bridge" add-user nobody && ! "$bridge" add-user nerofs; }
impostor() {
    systemctl stop nerosmb var-lib-nerosmb-share.mount nerofs
    timeout 8 setpriv --reuid=nobody --clear-groups python3 -c '
import socket
s = socket.create_server(("127.0.0.1", 2049))
c, _ = s.accept()
c.sendall(b"fake")' &
    sleep 1
    local got
    got="$(timeout 5 python3 -c '
import socket
try:
    c = socket.create_connection(("127.0.0.1", 2049), 2)
    print(c.recv(10))
except TimeoutError:
    print("silence")')"
    wait
    systemctl start nerofs nerosmb
    echo "$got"
    [[ "$got" == silence ]]
}
rules_survive() {
    local how
    systemctl stop nftables    # stops the bridge as well: without rules it does not run
    ! systemctl --quiet is-active nerosmb || return 1
    systemctl start nerosmb
    for how in start reload restart; do
        systemctl "$how" nftables
        # systemctl does not wait for what follows from it.
        sleep 2
        timeout 30 bash -c 'until systemctl --quiet is-active nerosmb; do sleep 1; done'
        echo "after $how"
        nft list table inet nerosmb && systemctl --quiet is-active nerosmb && no_way_out || return 1
    done
    nft flush ruleset
    "$bridge" start && nft list table inet nerosmb && no_way_out
}
sessions_listed() { # the operator sees who is connected, and asking gives no rights
    local user listed=0 rights holder
    user="$(sed -n 1p "$users")"
    "$python" -c '
import sys, time, smbclient
user, password = sys.argv[1].split(":", 1)
smbclient.register_session("127.0.0.1", username=user, password=password, encrypt=True)
smbclient.listdir(r"\\127.0.0.1\NeroFS")
time.sleep(60)' "$user" &
    holder=$!
    for _ in $(seq 20); do
        sleep 1
        if "$bridge" status | tee /dev/stderr | grep "^[0-9].*${user%%:*}.*SMB3_11"; then listed=1; break; fi
    done
    kill "$holder"
    [[ "$listed" == 1 ]] || return 1
    # The same way in, with a look at the rights in place of smbstatus.
    mkdir -p /tmp/fake-bin
    printf '%s\n' '#!/bin/sh' 'grep -E "^(Uid|Groups|Cap|NoNewPrivs)" /proc/self/status' \
        'cat /etc/nerosmb/private/passdb.tdb > /dev/null && echo CAN READ THE ACCOUNTS' \
        'touch /var/lib/nerosmb/x && echo CAN WRITE AS ROOT' 'exit 0' > /tmp/fake-bin/smbstatus
    chmod 755 /tmp/fake-bin/smbstatus
    rights="$(PATH="/tmp/fake-bin:$PATH" "$bridge" status)"
    echo "$rights"
    [[ "$(grep -c '^Cap.*0000000000000000$' <<< "$rights")" == 5 ]] && grep -q '^NoNewPrivs:.*1$' <<< "$rights" \
        && ! grep '^CAN ' <<< "$rights"
}
login() { "$python" "$here/bridge_test.py" --server 127.0.0.1 --user "$1" --user "$1" --only free_space suite; }
removed_user() {
    local name=phone-lost password
    password="$("$bridge" add-user "$name" | awk '/^Password:/ {print $2}')"
    login "$name:$password" || return 1
    # An unreadable list must not look like a removed user.
    mv /etc/nerosmb/admin.conf /etc/nerosmb/admin.off
    local status=0
    "$bridge" remove-user "$name" || status=$?
    mv /etc/nerosmb/admin.off /etc/nerosmb/admin.conf
    [[ "$status" -ne 0 ]] || return 1
    # The account is already gone from the list, as after an interrupted removal.
    pdbedit --configfile=/etc/nerosmb/admin.conf --delete --user="$name"
    "$bridge" remove-user "$name" || return 1
    ! getent passwd "$name" && ! login "$name:$password"
}
swapped_folders() { # an NFS client of the dataset puts links in place of the bridge's folders
    local share=/var/lib/nerosmb/share state=/run/nerosmb/state user bad=0 client
    user="$(sed -n 1p "$users")"
    client='
import sys, smbclient
user, password = sys.argv[1].split(":", 1)
smbclient.register_session("127.0.0.1", username=user, password=password, encrypt=True)
name = r"\\127.0.0.1\NeroFS\passdb.tdb"
if sys.argv[2] == "read":
    print(len(smbclient.open_file(name, mode="rb").read()), "bytes")
else:
    smbclient.open_file(name + ":tag", mode="wb").write(b"x")'
    as nerosmb sh -c "echo test > $share/files/passdb.tdb" || return 1
    as nerosmb mv "$share/files" "$share/files.real"
    as nerosmb ln -s "$state" "$share/files"
    as nerosmb mv "$share/.nerosmb-streams" "$share/streams.real"
    as nerosmb ln -s "$state" "$share/.nerosmb-streams"
    find "$state" | sort > /tmp/state.before
    sleep 2
    # The real folder is still served, and not the one behind the link.
    [[ "$("$python" -c "$client" "$user" read)" == '5 bytes' ]] || bad=1
    ! "$python" -c "$client" "$user" write-stream || bad=1
    find "$state" | sort | diff /tmp/state.before - || bad=1
    systemctl stop nerosmb nerosmb-files
    ! systemctl start nerosmb || bad=1
    ! "$python" -c "$client" "$user" read || bad=1
    as nerosmb rm "$share/files"
    # Without the folder the bridge must not offer an empty one.
    ! systemctl start nerosmb || bad=1
    [[ ! -e "$share/files" ]] || bad=1
    as nerosmb rm "$share/.nerosmb-streams" "$share/files.real/passdb.tdb"
    as nerosmb mv "$share/files.real" "$share/files"
    as nerosmb mv "$share/streams.real" "$share/.nerosmb-streams"
    systemctl reset-failed
    systemctl start nerosmb || bad=1
    [[ "$bad" == 0 ]]
}
crowd() { # one address cannot take every session
    python3 -c '
import socket
held, refused = [], 0
for _ in range(60):
    try:
        held.append(socket.create_connection(("127.0.0.1", 445), 2))
    except OSError:
        refused += 1
print(len(held), "held,", refused, "refused")
assert refused >= 20'
}

check 'Samba runs without root, with one capability' not_root
check 'Samba cannot open connections, not even to NeroFS' no_way_out
check 'the firewall rules come back' rules_survive
check 'Samba cannot read or change the list of accounts' no_accounts
check 'Samba cannot reach local services' no_local_services
check 'the names of existing users are refused' existing_user
check 'the connected users are listed' sessions_listed
check 'a removed user is out' removed_user
check 'a program that takes the port of NeroFS is not heard' impostor
check 'links in place of the folders of the bridge lead nowhere' swapped_folders
check 'one address cannot take every session' crowd
sleep 2
check 'both users still get in' login "$(sed -n 1p "$users")"
echo "$failed failed"
[[ "$failed" -eq 0 ]]
