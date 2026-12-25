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
client() { # user command path [text]: list, read, write or delete over SMB
    "$python" -c '
import sys, smbclient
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
else:
    smbclient.remove(path)' "$@"
}
bin_tool() { as nerosmb /etc/nerosmb/nerosmb-deleted "$@"; }
delete_one() { # user name: with a tag on the deleted file, given through a second name for it
    local files=/var/lib/nerosmb/share/files
    client "$1" write "NeroFS\\$2" 'some text' && client "$1" delete "NeroFS\\$2" \
        && as nerosmb ln "$files/.nerosmb-deleted/${1%%:*}/$2" "$files/$2-again" \
        && client "$1" write "NeroFS\\$2-again:tag" red && as nerosmb rm "$files/$2-again"
}
hidden_names() { # many files of the same second, and several runs at once that see them in another order
    local user name bin="/var/lib/nerosmb/share/files/.nerosmb-deleted"
    user="$(sed -n 1p "$users")" name="${user%%:*}"
    # shellcheck disable=SC2016  # for the inner shell
    as nerosmb sh -c 'cd "$1" && for i in $(seq 60); do echo "$i" > ".smbdeleteAAA$i"; done && ln -s x .smbdeleteBBB' \
        - "$bin/$name" || return 1
    for _ in 1 2 3; do bin_tool names "$name" & done
    bin_tool expire --user "$name" --reserve 0 && wait || return 1
    as nerosmb rm "$bin/$name/.smbdeleteBBB"
    [[ "$(client "$user" list "$name-deleted" | grep -o 'Deleted 2' | wc -l)" == 60 ]] || return 1
    [[ "$(as nerosmb sh -c "cat '$bin/$name'/*" | sort -n | uniq | wc -l)" == 60 ]] || return 1
    "$bridge" empty-deleted "$name"
}
deleted_files_expire() {
    local user name streams=/var/lib/nerosmb/share/.nerosmb-streams before
    user="$(sed -n 1p "$users")" name="$(sed -n 1p "$users" | cut -d: -f1)"
    before="$(find "$streams" -type f | wc -l)"
    delete_one "$user" bin-a || return 1
    # The age counts from the deletion, not from the last change of the content.
    touch_old() { as nerosmb touch -m -d '2001-01-01' "/var/lib/nerosmb/share/files/bin-old"; }
    client "$user" write 'NeroFS\bin-old' x && touch_old && client "$user" delete 'NeroFS\bin-old' || return 1
    [[ "$(find "$streams" -type f | wc -l)" == $((before + 1)) ]] || return 1
    bin_tool expire --user "$name" --reserve 0 || return 1
    [[ "$(client "$user" list "$name-deleted")" == 'bin-a bin-old' ]] || return 1
    sleep 6
    delete_one "$user" bin-b || return 1
    bin_tool expire --user "$name" --reserve 0 --days 0.00006 || return 1
    [[ "$(client "$user" list "$name-deleted")" == bin-b ]] || return 1
    [[ "$(find "$streams" -type f | wc -l)" == $((before + 1)) ]] || return 1
    # Nearly full: the oldest goes first, and no more than needed.
    sleep 1
    delete_one "$user" bin-c || return 1
    bin_tool expire --user "$name" --days 30 --reserve $(($(stat -f -c '%a * %S' /var/lib/nerosmb/share) + 1)) || return 1
    [[ "$(client "$user" list "$name-deleted")" == bin-c ]] || return 1
    # Of what a power cut leaves half removed, nothing stays.
    delete_one "$user" bin-d || return 1
    # shellcheck disable=SC2016  # for the inner shell
    as nerosmb sh -c 'cd /var/lib/nerosmb/share/files/.nerosmb-deleted && mkdir -p ".$1-0000000000" && mv "$1/bin-d" ".$1-0000000000/7"' - "$name" || return 1
    [[ "$(client "$user" list "$name-deleted")" == bin-c ]] || return 1
    "$bridge" empty-deleted "$name" || return 1
    [[ -z "$(client "$user" list "$name-deleted")" && "$(find "$streams" -type f | wc -l)" == "$before" ]] || return 1
    systemctl start nerosmb-deleted.service && systemctl --quiet is-active nerosmb-deleted.timer
}
damaged_rules_are_refused() { # as after a power cut during an old install
    local rules=/etc/nerosmb/firewall.nft again=() net address
    cp "$rules" /tmp/rules.keep
    : > "$rules"
    ! systemctl restart nerosmb-firewall && ! systemctl --quiet is-active nerosmb || return 1
    ! "$bridge" start || return 1
    # Lost while the bridge runs.
    cp /tmp/rules.keep "$rules"
    systemctl restart nerosmb-firewall && systemctl start nerosmb || return 1
    : > "$rules"
    nft delete table inet nerosmb
    ! systemctl reload nerosmb-firewall || return 1
    sleep 5
    ! systemctl --quiet is-active nerosmb || return 1
    while read -r net; do again+=(--allow "$net"); done \
        < <(sed -n 's/^IPAddressAllow=\(.*\/.*\)/\1/p' /etc/systemd/system/nerosmb.service.d/10-allow.conf)
    address="$(sed -n 's/^interfaces = //p' /etc/nerosmb/allow.conf)"
    [[ -z "$address" ]] || again+=(--address "$address")
    head -c 500 /dev/zero > /etc/nerosmb/share.conf
    "$bridge" install "${again[@]}" > /dev/null || return 1
    cmp "$rules" /tmp/rules.keep && cmp "$here/../share.conf" /etc/nerosmb/share.conf && "$bridge" start
}
cleanup_needs_the_mount() {
    local result
    systemctl stop nerosmb nerosmb-files var-lib-nerosmb-share.mount
    systemctl start nerosmb-deleted.service
    result="$? $(systemctl show -p Result --value nerosmb-deleted.service)"
    echo "$result"
    systemctl start nerosmb && [[ "$result" == "0 exec-condition" ]]
}
old_samba_is_noticed() { # as after an update of the distribution
    local status
    status="$("$bridge" status)"
    [[ "$status" != *"NOT IN USE"* ]] || return 1
    cp -p /usr/sbin/smbd /usr/sbin/smbd.new && mv /usr/sbin/smbd.new /usr/sbin/smbd
    status="$("$bridge" status)"
    [[ "$status" == *"NOT IN USE"* ]] || return 1
    "$bridge" start && status="$("$bridge" status)" && [[ "$status" != *"NOT IN USE"* ]]
}
deleted_files_setting() {
    local user name was
    user="$(sed -n 1p "$users")" name="$(sed -n 1p "$users" | cut -d: -f1)" was="$(cat /etc/nerosmb/keep-deleted)"
    "$bridge" keep-deleted off && client "$user" write 'NeroFS\bin-off' x && client "$user" delete 'NeroFS\bin-off' || return 1
    [[ -z "$(client "$user" list "$name-deleted")" ]] || return 1
    # More changes in a row than systemd allows starts.
    local days
    for days in 1 2 3 4 5 6; do "$bridge" keep-deleted "$days" || return 1; done
    ! "$bridge" keep-deleted 0 && ! "$bridge" keep-deleted 3651 && ! "$bridge" keep-deleted '30 x' || return 1
    "$bridge" keep-deleted 7 && delete_one "$user" bin-on || return 1
    [[ "$(client "$user" list "$name-deleted")" == bin-on && "$(cat /etc/nerosmb/keep-deleted)" == 7 ]] || return 1
    "$bridge" keep-deleted "${was%% *}" && "$bridge" empty-deleted "$name"
}
deleted_files_of_a_removed_user() {
    local name=phone-gone password
    password="$("$bridge" add-user "$name" | awk '/^Password:/ {print $2}')"
    delete_one "$name:$password" bin-gone || return 1
    "$bridge" remove-user "$name" || return 1
    password="$("$bridge" add-user "$name" | awk '/^Password:/ {print $2}')"
    [[ -z "$(client "$name:$password" list "$name-deleted")" ]] || return 1
    # The same when the bridge is stopped in between.
    delete_one "$name:$password" bin-gone || return 1
    systemctl stop nerosmb
    "$bridge" remove-user "$name" && password="$("$bridge" add-user "$name" | awk '/^Password:/ {print $2}')" || return 1
    systemctl start nerosmb
    [[ -z "$(client "$name:$password" list "$name-deleted")" ]] || return 1
    # The same after a removal that was cut short and left the Unix user.
    delete_one "$name:$password" bin-gone || return 1
    gpasswd --delete "$name" nerosmb-users && pdbedit --configfile=/etc/nerosmb/admin.conf --delete --user="$name"
    password="$("$bridge" add-user "$name" | awk '/^Password:/ {print $2}')"
    [[ -z "$(client "$name:$password" list "$name-deleted")" ]] || return 1
    # Access ends even if the settings cannot be written.
    ln -s /dev/full /etc/nerosmb/deleted.conf.new
    local held=0
    "$bridge" remove-user "$name" || held=1
    rm /etc/nerosmb/deleted.conf.new
    [[ "$held" == 0 ]] && ! client "$name:$password" list NeroFS || return 1
    password="$("$bridge" add-user "$name" | awk '/^Password:/ {print $2}')"
    # A link in place of the folder is not followed, by root or by Samba.
    "$bridge" remove-user "$name" || return 1
    local bin=/var/lib/nerosmb/share/files/.nerosmb-deleted
    as nerosmb rmdir "$bin/$name" 2>/dev/null
    as nerosmb ln -s /run/nerosmb/state "$bin/$name" || return 1
    password="$("$bridge" add-user "$name" | awk '/^Password:/ {print $2}')"
    ! client "$name:$password" list "$name-deleted" | grep passdb || return 1
    as nerosmb rm "$bin/$name"
    find "$bin" -maxdepth 1 -name ".$name-*" -exec setpriv --reuid=nerosmb --regid=nerosmb --clear-groups rm -r -- {} +
    systemctl reset-failed
    "$bridge" remove-user "$name" && "$bridge" start
}
damaged_bin() { # an NFS client can do anything to the folders: the bridge starts, and the other files still expire
    local user name bin=/var/lib/nerosmb/share/files/.nerosmb-deleted
    user="$(sed -n 1p "$users")" name="$(sed -n 1p "$users" | cut -d: -f1)"
    as nerosmb rm -r "$bin" || return 1
    "$bridge" start && delete_one "$user" bin-1 && [[ "$(client "$user" list "$name-deleted")" == bin-1 ]] || return 1
    as nerosmb sh -c "mkdir '$bin/$name/locked' && touch '$bin/$name/locked/x' && chmod 0 '$bin/$name/locked'"
    # Deeper than Python can call.
    as nerosmb python3 -c '
import os, sys
os.chdir(sys.argv[1])
for _ in range(1100):
    os.mkdir("d")
    os.chdir("d")
open("deep", "w").write("x")' "$bin/$name"
    sleep 1
    ! bin_tool expire --user "$name" --reserve 0 --days 0 || return 1    # it says that something was skipped
    [[ -z "$(as nerosmb find "$bin/$name" -name 'bin-1' -o -name deep)" ]] || return 1
    # Control codes in a name do not reach the terminal of the administrator.
    as nerosmb mkdir "$bin/"$'\e[2Jx'
    "$bridge" status > /tmp/status.txt
    as nerosmb rmdir "$bin/"$'\e[2Jx'
    grep -qF '^[[2Jx: 0 files' /tmp/status.txt && ! grep -q $'\e\[2J' /tmp/status.txt || return 1
    as nerosmb chmod 700 "$bin/$name/locked"
    as nerosmb rm -r "$bin/$name/locked" "$bin/$name/d"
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
# bridge_test.py leaves what it deleted, and the checks below look at whole lists.
while IFS=: read -r name _; do
    as nerosmb find "/var/lib/nerosmb/share/files/.nerosmb-deleted/$name" -mindepth 1 -delete
done < "$users"
check 'hidden names of deleted files become visible, and none is lost' hidden_names
check 'deleted files go when they are old, and the oldest first when the disk is nearly full' deleted_files_expire
check 'keeping deleted files can be changed and switched off' deleted_files_setting
check 'nobody inherits the deleted files of a removed user' deleted_files_of_a_removed_user
check 'damaged folders of deleted files stop neither the bridge nor the expiry' damaged_bin
check 'the bridge does not run with damaged rules, and install replaces them' damaged_rules_are_refused
check 'the clean-up of deleted files does nothing without the mount' cleanup_needs_the_mount
check 'status tells that an updated Samba is not in use yet' old_samba_is_noticed
check 'one address cannot take every session' crowd
sleep 2
check 'both users still get in' login "$(sed -n 1p "$users")"
echo "$failed failed"
[[ "$failed" -eq 0 ]]
