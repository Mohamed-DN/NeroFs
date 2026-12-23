#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Runs inside the machine, as root, from the disk that box_test.py attaches. Each answer is a line "@@ NAME JSON" on
# the serial port. The image has no way in for this: the hypervisor hands the unit to systemd.
set -uo pipefail
exec > /dev/ttyS0 2>&1
say() { printf '\n@@ %s %s\n' "$1" "$2"; }
ask() { local name="$1"; shift; say "$name" "$("$@" 2>/dev/null | tr -d '\n')"; }
here="$(dirname "$0")"
box=/usr/sbin/nero-box

case "$(cat "$here/stage")" in
    first)
        say secure_boot "$(od -An -t u1 -j 4 -N 1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | tr -d ' ')"
        say root_login "\"$(passwd --status root | cut -d' ' -f2)\""
        ask before "$box" check
        ask disks "$box" disks
        # Where partition tables, signatures and a small file system live; the whole disk takes minutes without KVM.
        sum() { { head -c 128M "/dev/disk/by-id/virtio-$1"; tail -c 1M "/dev/disk/by-id/virtio-$1"; } | sha256sum | cut -c1-64; }
        copies_before="$(sum COPIES)"
        ask refuse_full "$box" setup --files virtio-FILES --copies virtio-COPIES
        ask refuse_system "$box" setup --files virtio-SYSTEM --copies virtio-COPIES --erase virtio-SYSTEM --erase virtio-COPIES
        ask refuse_same "$box" setup --files virtio-FILES --copies virtio-FILES
        say untouched "$([[ "$(sum COPIES)" == "$copies_before" ]] && echo true || echo false)"
        ask setup "$box" setup --files virtio-FILES --copies virtio-COPIES --erase virtio-COPIES
        ask again "$box" setup --files virtio-FILES --no-copies
        ask device "$box" add-device telefono
        ask check "$box" check
        say listening "\"$(ss -Hltnu | awk '{print $1 "/" $5}' | sort -u | tr '\n' ' ')\""
        say failed "\"$(systemctl --failed --plain --no-legend | awk '{print $1}' | tr '\n' ' ')\""
        ;;
    later)
        for _ in $(seq 60); do systemctl --quiet is-active nerosmb.service && break; sleep 2; done
        ask check "$box" check
        ;;
    without)
        sleep 20 # longer than the wait for the disk that is left
        ask check "$box" check
        say files_active "\"$(systemctl is-active nerofs.service)\""
        say written_beside "$(find /var/lib/nerofs -mindepth 1 | wc -l)"
        ;;
esac
say end true
