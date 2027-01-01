#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# For a throwaway test machine only: how fast an iPhone can save, with the kernel sending what it holds at once
# (write=eager, as the bridge is installed) and late (write=lazy, the kernel's default), and with NeroFS on a disk in
# memory: no buffer in memory can be faster than that one. It prints numbers and judges nothing.
# Usage (root): save-speed.sh PYTHON USERS_FILE
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
python="$1" user="$(sed -n 1p "$2")"
unit=/etc/systemd/system/var-lib-nerosmb-share.mount
data=/var/lib/nerofs

stop() {
    systemctl stop nerosmb.service nerosmb-files.service
    systemctl stop var-lib-nerosmb-share.mount
}
start() {
    systemctl reset-failed
    systemctl start nerosmb.service
}
mode() { # lazy | eager
    stop
    sed -i "s/,write=[a-z]*//; s/^\(Options=.*\)/\1,write=$1/" "$unit"
    systemctl daemon-reload
    start
}
measure() { # TITLE
    local look
    echo "== $1"
    for look in '' --look; do
        "$python" "$here/save-speed.py" --user "$user" --network 0.025 --rounds 3 ${look:+"$look"}
        "$python" "$here/save-speed.py" --user "$user" --network 0.2 --rounds 1 ${look:+"$look"}
    done
    "$python" "$here/save-speed.py" --user "$user" --kind photos --rounds 3
    "$python" "$here/save-speed.py" --user "$user" --kind small --network 0 --rounds 3
    # What the test removed is only put aside.
    "$here/../nerofs-smb-bridge" empty-deleted "${user%%:*}" > /dev/null
}

# In memory first, while there is nothing to copy.
stop
systemctl stop nerofs.service
memory="$(mktemp -d)"
mount -t tmpfs -o mode=0755,size=75% save-speed "$memory"
cp -a "$data/." "$memory/"
chown --reference="$data" "$memory"
chmod --reference="$data" "$memory"
mount --bind "$memory" "$data"
systemctl start nerofs.service
for how in lazy eager; do
    mode "$how"
    measure "$how, NeroFS on a disk in memory"
done
stop
systemctl stop nerofs.service
umount "$data" "$memory"
rmdir "$memory"
systemctl start nerofs.service
# Twice, so that a change of the machine's mood shows.
for turn in 1 2; do
    for how in lazy eager; do
        mode "$how"
        measure "$how, NeroFS on the disk, turn $turn"
    done
done
