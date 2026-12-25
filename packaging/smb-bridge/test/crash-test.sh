#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# For a throwaway test machine only (after server.sh): kills NeroFS, then Samba, while a client copies
# files, and checks that every file whose close was acknowledged is complete. Then kills NeroFS at two bad moments.
# Usage (root): crash-test.sh PYTHON USERS_FILE
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
python="$1" users="$2"
client=("$python" "$here/bridge_test.py" --server 127.0.0.1 --user "$(sed -n 1p "$users")")
failed=0

for unit in nerofs nerosmb; do
    ledger="$(mktemp)"
    "${client[@]}" load "crash-$unit" "$ledger" > "$ledger.log" 2>&1 &
    load=$!
    for round in 1 2 3; do
        sleep 4
        before="$(wc -l < "$ledger")"
        systemctl kill --kill-whom=main --signal=KILL "$unit"
        # RestartSec is 5 s. A client of NeroFS waits; a client of Samba has to connect again.
        sleep 9
        echo "$unit, kill $round: $before files acknowledged before it, $(wc -l < "$ledger") nine seconds later"
        [[ "$unit" == nerofs ]] || break
    done
    if [[ "$unit" == nerofs ]] && ! kill -0 "$load" 2>/dev/null; then
        echo "FAIL: the client did not survive a restart of NeroFS"
        tail -n 3 "$ledger.log"
        failed=1
    fi
    kill "$load" 2>/dev/null || true
    wait "$load" 2>/dev/null || true
    "${client[@]}" verify "crash-$unit" "$ledger" || failed=1
done

# True once NeroFS answers again. timeout: a systemd that waits for the mount answers nobody.
comes_back() { # seconds
    local end=$((SECONDS + $1))
    while ((SECONDS < end)); do
        if timeout 5 systemctl --quiet is-active nerofs && timeout 5 stat /var/lib/nerosmb/share/files > /dev/null; then
            return 0
        fi
        sleep 1
    done
    return 1
}

echo "the clean-up of deleted files starts while NeroFS is down"
systemctl kill --kill-whom=main --signal=KILL nerofs
# Longer than the mount remembers what it was told (actimeo=1), shorter than RestartSec.
sleep 3
timeout 60 systemctl start nerosmb-deleted.service || failed=1
if ! comes_back 60; then
    echo "FAIL: NeroFS did not come back; systemd: $(grep State /proc/1/status) in $(cat /proc/1/wchan)"
    exit 1
fi

# With a small limit for unwritten data, a short copy does what a long one does on a machine with much memory.
echo "NeroFS is killed while a client saves more than the kernel holds back"
ratio="$(cat /proc/sys/vm/dirty_ratio)" background="$(cat /proc/sys/vm/dirty_background_ratio)"
echo $((48 << 20)) > /proc/sys/vm/dirty_background_bytes
echo $((96 << 20)) > /proc/sys/vm/dirty_bytes
large=/var/lib/nerosmb/share/files/crash-large
setpriv --reuid=nerosmb --regid=nerosmb --clear-groups dd if=/dev/zero of="$large" bs=64k count=4096 status=none &
copy=$!
sleep 1
systemctl kill --kill-whom=main --signal=KILL nerofs
for _ in $(seq 90); do
    sleep 1
    kill -0 "$copy" 2>/dev/null || break
done
if kill -0 "$copy" 2>/dev/null; then
    echo "FAIL: 256 MiB are not written 90 s after the kill; $(grep -E '^(Dirty|Writeback):' /proc/meminfo | tr -s ' \n' ' ')"
    failed=1
fi
echo "$ratio" > /proc/sys/vm/dirty_ratio
echo "$background" > /proc/sys/vm/dirty_background_ratio
wait "$copy" || failed=1
[[ "$(timeout 60 stat -c %s "$large")" == $((256 << 20)) ]] || { echo "FAIL: the copy is not complete"; failed=1; }
rm -f "$large"

# As after a power cut that leaves a long journal: the program runs, its port opens later. Longer than TimeoutSec=
# of the mount, which systemd does not try again.
echo "NeroFS needs 75 s until it answers"
systemctl stop nerosmb nerosmb-files var-lib-nerosmb-share.mount nerofs
late=/run/systemd/system/nerofs.service.d
command="$(sed -n 's/^ExecStart=//p' "$(systemctl show -p FragmentPath --value nerofs)")"
mkdir -p "$late"
printf '[Service]\nExecStart=\nExecStart=/bin/sh -c "sleep 75; exec %s"\n' "$command" > "$late/late.conf"
systemctl daemon-reload
systemctl start --no-block nerosmb
sleep 70
[[ "$(systemctl is-active nerosmb)" != active ]] || { echo "FAIL: this test does not test anything"; failed=1; }
for _ in $(seq 60); do
    sleep 1
    systemctl --quiet is-active nerosmb && break
done
systemctl --quiet is-active nerosmb || { echo "FAIL: the bridge did not wait for NeroFS"; failed=1; }
rm "$late/late.conf"
systemctl daemon-reload
exit "$failed"
