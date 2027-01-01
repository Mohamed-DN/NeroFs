#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# End-to-end test of the Debian package on a real systemd host: install, serve over NFS, crash,
# back up, lose the dataset, restore, upgrade, remove, purge.
# It installs and purges packages and writes to /etc/nerofs and /var/lib/nerofs, so run it as root
# on a machine you can throw away. It refuses to start where NeroFS is already present.
# Usage: packaging/test/package-test.sh PACKAGE.deb NEWER_PACKAGE.deb
# Scripts for `client bash -c` are single-quoted on purpose: $1 belongs to the inner shell.
# shellcheck disable=SC2016
set -euo pipefail

if (( $# != 2 )) || (( EUID != 0 )); then
    echo "usage (as root): $0 PACKAGE.deb NEWER_PACKAGE.deb" >&2
    exit 2
fi
package="$(realpath "$1")"
newer="$(realpath "$2")"
if [[ -e /etc/nerofs || -e /var/lib/nerofs ]] || command -v nerofs-server >/dev/null; then
    echo "NeroFS is already on this machine; refusing to touch it" >&2
    exit 2
fi

port=20490
# Not in /tmp: on Debian 13 that is memory, and no place for a dataset or a backup.
work="$(mktemp -d -p /var/tmp)"
chmod 0755 "$work" # user nobody works below it
mnt="$work/mnt"
mkdir "$mnt" "$work/backups"

passed=0
step() { printf '\n== %s\n' "$*"; }
ok() { passed=$((passed + 1)); printf 'ok %d - %s\n' "$passed" "$*"; }
die() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }
# refused TEXT COMMAND...: the command must fail and say why.
refused() {
    local text=$1 output
    shift
    if output="$("$@" 2>&1)"; then die "expected a refusal: $*"; fi
    grep -qF -- "$text" <<< "$output" || die "refused for another reason: $output"
}
finish() {
    local status=$?
    if (( status != 0 )); then
        journalctl -u nerofs --no-pager -n 60 || true
        journalctl -u nerofs-backup -u nerofs-backup-check --no-pager -n 40 || true
        umount -f -l "$mnt" 2>/dev/null || true
    fi
    exit "$status"
}
trap finish EXIT

# What the service has logged since it was last started. Not to be piped into `grep -q`: that one ends at the
# first match, and with `pipefail` the writer it cuts off fails the check.
log_of_this_start() {
    journalctl "_SYSTEMD_INVOCATION_ID=$(systemctl show --property=InvocationID --value nerofs)" --no-pager -o cat
}
wait_ready() {
    local id i
    for (( i = 0; i < 300; i++ )); do
        id="$(systemctl show --property=InvocationID --value nerofs)"
        if systemctl is-active --quiet nerofs && [[ -n "$id" ]] \
            && grep -q 'nerofs-server ready' <<< "$(log_of_this_start)"; then
            return
        fi
        sleep 0.2
    done
    die "the service did not become ready"
}
start_service() {
    systemctl start nerofs
}
mount_share() {
    mount -t nfs -o "vers=3,proto=tcp,nolock,port=$port,mountport=$port" 127.0.0.1:/share "$mnt"
}
client() { runuser -u nobody -- "$@"; }
# Everything a client can see: names, types, modes, owners, link counts, sizes, times, file ids,
# link targets and contents.
snapshot() {
    (cd "$mnt" && client find . -printf '%p|%y|%m|%U|%G|%n|%s|%T@|%i|%l\n' | LC_ALL=C sort)
    (cd "$mnt" && client find . -type f -print0 | LC_ALL=C sort -z | client xargs -0 sha256sum)
}
# same_tree NAME: remounts, so nothing comes from the client's cache, and compares with NAME.
same_tree() {
    mount_share
    snapshot > "$work/now"
    umount "$mnt"
    diff "$work/$1" "$work/now" > "$work/diff" || { head -n 20 "$work/diff"; die "the tree differs from: $1"; }
}

step "install"
apt-get install -y "$package" nfs-common
[[ "$(systemctl is-enabled nerofs || true)" == disabled ]] || die "the service is enabled"
[[ "$(systemctl is-active nerofs || true)" == inactive ]] || die "the service is running"
[[ "$(stat -c %U:%G:%a /usr/bin/nerofs-server)" == root:root:755 ]] || die "binary owner or mode"
[[ "$(stat -c %U:%G:%a /usr/bin/nerofs)" == root:root:755 ]] || die "command owner or mode"
[[ -s /usr/share/doc/nerofs/THIRD_PARTY_LICENSES.txt ]] || die "no third-party licenses"
nerofs-server check --config /etc/nerofs/nerofs.toml
systemd-analyze verify /usr/lib/systemd/system/nerofs.service
ok "installs stopped and disabled, with a valid configuration and unit"

step "configure and start"
cat >> /etc/nerofs/nerofs.toml <<TOML

[[zone]]
name = "local"
trusted = true
cidrs = ["127.0.0.0/8"]

[[listener]]
name = "nfs-local"
protocol = "nfs"
address = "127.0.0.1"
port = $port
zones = ["local"]

[[listener]]
name = "health"
protocol = "metrics"
address = "127.0.0.1"
port = 9464
zones = ["local"]

[[dataset]]
name = "main"
journal_dir = "/var/lib/nerofs/journal/main"
metadata_dir = "/var/lib/nerofs/metadata/main"
data_dir = "/var/lib/nerofs/data/main"
root_uid = $(id -u nobody)
root_gid = $(id -g nobody)

[dataset.many_changes]

[[export]]
name = "share"
dataset = "main"
zones = ["local"]
TOML
runuser -u nerofs -- nerofs-server check --config /etc/nerofs/nerofs.toml
systemctl enable --now nerofs
wait_ready
[[ "$(ps -o user= -p "$(systemctl show --property=MainPID --value nerofs)")" == nerofs ]] || die "wrong user"
[[ "$(stat -c %U:%a /var/lib/nerofs)" == nerofs:700 ]] || die "state directory owner or mode"
systemd-analyze security --no-pager nerofs | tail -n 1
curl -fsS http://127.0.0.1:9464/readyz || die "not ready over HTTP"
[[ "$(stat -c %U:%a /run/nerofs)" == nerofs:700 ]] || die "socket directory owner or mode"
ok "runs as user nerofs inside the sandbox"

step "write through NFS"
mount_share
client bash -euc '
    cd "$1"
    mkdir -p docs/a/b/c many "with space" "perché"
    echo hello > docs/a/b/c/hello.txt
    for i in $(seq 200); do echo "file $i" > "many/$i"; done
    dd if=/dev/urandom of=big.bin bs=1M count=64 status=none
    echo accents > "perché/è così.txt"
    : > empty
    truncate -s 1G sparse.bin
    printf tail | dd of=sparse.bin bs=1 seek=1073741000 conv=notrunc status=none
    ln docs/a/b/c/hello.txt hardlink
    ln -s docs/a/b/c/hello.txt symlink
    chmod 0400 many/1; chmod 0751 docs; touch -d "2020-02-02 02:02:02 UTC" many/2
    mv many/3 "with space/moved"; rm many/4
    sync
' _ "$mnt"
snapshot > "$work/first"
umount "$mnt"
same_tree first
ok "a tree written by a client reads back after a remount"

step "the command nerofs"
nerofs status
grep -q 'State   works' <<< "$(nerofs status main)" || die "status does not say that the dataset works"
[[ "$(nerofs status --output json | python3 -c 'import json, sys; print(json.load(sys.stdin)["datasets"][0]["name"])')" == main ]] \
    || die "no JSON status"
refused "Run the command with sudo" client nerofs status
refused "Run the command with sudo" client nerofs quota off main
# Behind the directory the server checks the caller itself. The restart below brings the modes back.
chmod 0755 /run/nerofs
chmod 0666 /run/nerofs/admin.sock
[[ "$(client curl -sS -o /dev/null -w '%{http_code}' --unix-socket /run/nerofs/admin.sock http://localhost/v1/status || true)" == 403 ]] \
    || die "another user got an answer from the admin socket"
journalctl --sync
grep -q "admin_refused.*uid=$(id -u nobody)" <<< "$(journalctl -u nerofs --no-pager -o cat)" || die "the refusal is not in the log"
refused "quotas are off" nerofs quota list main
refused "Add --yes" nerofs quota on main < /dev/null
nerofs quota on main --yes
nerofs quota check main
owner="$(id -u nobody)"
nerofs quota set main --user "$owner" --files 0
mount_share
touch -r "$mnt" "$work/before" # same_tree compares the times of directories too
refused "quota exceeded" client touch "$mnt/over-the-limit"
nerofs quota set main --user "$owner" --files none
client touch "$mnt/over-the-limit"
client rm "$mnt/over-the-limit"
client touch -r "$work/before" "$mnt"
umount "$mnt"
nerofs quota set main --total --space 1TiB
systemctl restart nerofs
wait_ready
grep -qF '1.0 TiB' <<< "$(nerofs quota show main --total)" || die "a restart lost the limit"
nerofs quota set main --total --space none
nerofs quota off main
grep -q 'admin_done.*quota_set' <<< "$(journalctl -u nerofs --no-pager -o cat)" || die "the change is not in the log"
systemctl stop nerofs
refused "no NeroFS server answers" nerofs status
start_service
wait_ready
same_tree first
ok "nerofs shows and limits a dataset, only for root, and a limit survives a restart"

step "crash"
old_pid="$(systemctl show --property=MainPID --value nerofs)"
systemctl kill --signal=KILL nerofs
sleep 6 # RestartSec=5
wait_ready
[[ "$(systemctl show --property=MainPID --value nerofs)" != "$old_pid" ]] || die "same process"
same_tree first
ok "systemd restarts a killed server and nothing is lost"

step "backup"
refused "is open in a running server" nerofs-backup create --to "$work/backups"
[[ -z "$(ls -A -I .nerofs-lock "$work/backups")" ]] || die "a refused backup left files behind"
ok "refuses to copy a dataset that is in use"
output="$(nerofs-backup create --to "$work/backups" --service nerofs)"
printf '%s\n' "$output"
backup="$(grep "^$work/backups/" <<< "$output")"
wait_ready
same_tree first
nerofs-backup verify --from "$backup"
nerofs-backup drill --from "$backup" --workdir "$work"
[[ "$(stat -c %a "$backup")" == 700 ]] || die "the backup is readable by others"
(( $(stat -c '%b * %B' "$backup/main.data.tar") < 500 * 1024 * 1024 )) || die "holes were not kept"
ok "a backup with --service verifies, passes the drill and leaves the service running"

step "a backup that proves itself"
old_pid="$(systemctl show --property=MainPID --value nerofs)"
refused "is the backup disk mounted?" nerofs-backup create --to /var/tmp --service nerofs --other-disk
mkdir "$work/disk"
mount -t tmpfs -o size=1m tmpfs "$work/disk"
refused "MiB are free" nerofs-backup create --to "$work/disk" --service nerofs --other-disk
umount "$work/disk"
refused "the path is empty" nerofs-backup create --to "" --service nerofs
refused "not found" nerofs-backup create --to "$work/backups" --service nerofs --drill --server /nonexistent
[[ "$(systemctl show --property=MainPID --value nerofs)" == "$old_pid" ]] || die "a refused backup stopped the service"
ok "a missing or full backup disk is refused before the service stops"
mkdir "$work/unproven"
mount -t tmpfs -o size=1m tmpfs "$work/disk"
refused "this drill needs about" nerofs-backup create --to "$work/unproven" --service nerofs --drill --workdir "$work/disk"
umount "$work/disk"
wait_ready
nerofs-backup verify --from "$work"/unproven/nerofs-*
refused "there is no backup that passed its drill" nerofs-backup status --in "$work/unproven"
old_pid="$(systemctl show --property=MainPID --value nerofs)"
ok "a drill without room fails, and the backup is kept"
nerofs-backup status --in "$work/backups" --metrics "$work/nerofs.prom"
grep -Eq '^nerofs_backup_newest_proven_timestamp_seconds [1-9][0-9]+$' "$work/nerofs.prom" || die "no metric"
refused "hours old, more than 0" nerofs-backup status --in "$work/backups" --max-age 0
cp -a "$work/backups" "$work/tampered"
echo >> "$(find "$work/tampered" -name manifest.json)"
refused "there is no backup that passed its drill" nerofs-backup status --in "$work/tampered"
rm "$(find "$work/tampered" -name main.data.tar)"
refused "not a complete backup" nerofs-backup status --in "$work/tampered"
# The guided start refuses a disk that is no second disk, and changes nothing.
cp -p /etc/nerofs/backup.env "$work/backup.env"
refused "on the same disk as" nerofs-backup setup --to "$work/backups" --yes
cmp /etc/nerofs/backup.env "$work/backup.env" || die "a refused setup changed the settings"
! systemctl is-enabled --quiet nerofs-backup.timer || die "a refused setup switched the timer on"
if systemctl start nerofs-backup.service; then die "a backup without a directory reported success"; fi
[[ "$(systemctl show --property=MainPID --value nerofs)" == "$old_pid" ]] || die "it stopped the service"
mount -t tmpfs -o size=2g tmpfs "$work/disk"
sed -i "s|^NEROFS_BACKUP_DIR=.*|NEROFS_BACKUP_DIR=$work/disk|" /etc/nerofs/backup.env
# Of the backup and of what the disks say: the disk of the test machine may be nearly full.
alerts() {
    nerofs status --output json | python3 -c '
import json, sys
status = json.load(sys.stdin)
found = [a["code"] for d in status["datasets"] for a in d["alerts"] if a["code"].startswith("backup-") or a["code"] == "disk-worn"]
print("not looked yet" if not status["alerts_checked_at"] else " ".join(found) or "none")' || true
}
wait_alerts() {
    for (( i = 0; i < 100; i++ )); do
        if [[ "$(alerts)" == "$1" ]]; then return; fi
        sleep 0.5
    done
    die "the alerts are '$(alerts)' and not '$1'"
}
[[ ! -e /var/lib/nerofs-backup/status.json ]] || rm /var/lib/nerofs-backup/status.json
wait_alerts backup-unknown
if systemctl start nerofs-backup-check.service; then die "the check passed without a backup"; fi
[[ "$(stat -c '%a %U %G' /var/lib/nerofs-backup/status.json)" == "640 root nerofs" ]] || die "the note has other rights"
systemctl start nerofs-backup.service || { journalctl -u nerofs-backup --no-pager -n 40; die "the backup unit failed"; }
grep -q '"proven": [1-9]' /var/lib/nerofs-backup/status.json || die "the backup did not tell the server"
systemctl start nerofs-backup-check.service || die "the check failed after a proven backup"
wait_ready
wait_alerts none
echo damaged > /var/lib/nerofs-backup/status.json
wait_alerts backup-late
systemctl start nerofs-backup-check.service
wait_alerts none
same_tree first
# Three older ones, and a rule: after the next backup one of them stays, the one of yesterday.
python3 - "$work/disk" <<'PY'
import datetime, hashlib, json, pathlib, shutil, sys
place = pathlib.Path(sys.argv[1])
[model] = place.glob("nerofs-*")
for days in (1, 2, 3):
    made = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=days)
    copy = place / made.strftime("nerofs-%Y%m%dT%H%M%SZ")
    shutil.copytree(model, copy)
    manifest = json.loads((copy / "manifest.json").read_text())
    manifest["created"] = made.isoformat()
    (copy / "manifest.json").write_text(json.dumps(manifest))
    proof = {"passed": made.isoformat(), "manifest_sha256": hashlib.sha256((copy / "manifest.json").read_bytes()).hexdigest()}
    (copy / "drill-passed.json").write_text(json.dumps(proof))
PY
sed -i "s|^NEROFS_BACKUP_KEEP=.*|NEROFS_BACKUP_KEEP=2d|" /etc/nerofs/backup.env
systemctl start nerofs-backup.service || { journalctl -u nerofs-backup --no-pager -n 40; die "the backup unit failed with a rule for old backups"; }
[[ "$(find "$work/disk" -maxdepth 1 -name 'nerofs-*' | wc -l)" == 2 ]] || { ls -A "$work/disk"; die "the rule for old backups was not followed"; }
grep -q '"keep": {"days": 2, "weeks": 0, "months": 0}' /var/lib/nerofs-backup/status.json || die "the note does not tell the rule"
sed -i "s|^NEROFS_BACKUP_KEEP=.*|NEROFS_BACKUP_KEEP=|" /etc/nerofs/backup.env
wait_ready
systemctl enable --now nerofs-backup.timer nerofs-backup-check.timer
# The timer may begin at once with a backup that it missed, and until that ends nobody knows the next time.
for (( i = 0; i < 20; i++ )); do
    for (( j = 0; j < 120; j++ )); do
        [[ "$(systemctl show --property=ActiveState --value nerofs-backup.service)" == activating ]] || break
        sleep 1
    done
    # systemd stops a unit that is started more than five times in ten seconds.
    systemctl reset-failed nerofs-backup-check.service 2>/dev/null || true
    systemctl start nerofs-backup-check.service
    if grep -Eq '"next": [1-9][0-9]{9}[,}]' /var/lib/nerofs-backup/status.json; then break; fi
    sleep 1
done
(( i < 20 )) || die "the note does not say when the next backup comes: $(cat /var/lib/nerofs-backup/status.json)"
ok "the timer's backup passes its drill, and the check fails without one"

step "the guided start"
systemctl disable --now nerofs-backup.timer nerofs-backup-check.timer
truncate -s 2G "$work/other-disk.img"
mkfs.ext4 -q "$work/other-disk.img"
mkdir "$work/other-disk"
mount -o loop "$work/other-disk.img" "$work/other-disk"
offered="$(nerofs-backup setup 2>&1)"
grep -qF " $work/other-disk " <<< "$offered" || die "the second disk is not offered: $offered"
! grep -qF " $mnt " <<< "$offered" || die "its own share is offered: $offered"
cp -p /etc/nerofs/backup.env "$work/backup.env"
trial=/run/systemd/system/nerofs-backup.service.d
mkdir -p "$trial"
printf '[Service]\nExecStartPre=/bin/false\n' > "$trial/fails.conf"
refused "the settings are as before" nerofs-backup setup --to "$work/other-disk/nerofs" --yes
cmp /etc/nerofs/backup.env "$work/backup.env" || die "a first backup that failed changed the settings"
[[ "$(ls "$trial")" == fails.conf ]] || die "a first backup that failed left its settings behind"
rm -r "$trial"
systemctl daemon-reload
nerofs-backup setup --to "$work/other-disk/nerofs" --yes --once
! systemctl is-enabled --quiet nerofs-backup.timer || die "--once switched the timer on"
grep -qxF "NEROFS_BACKUP_DIR=\"$work/other-disk/nerofs\"" /etc/nerofs/backup.env || die "the settings do not name the new place"
[[ ! -e "$trial" ]] || die "the settings of the first backup are still in /run"
wait_ready
nerofs-backup setup --to "$work/other-disk/nerofs" --yes
systemctl is-enabled --quiet nerofs-backup.timer || die "the nightly backup is not on"
wait_ready
same_tree first
cp -p "$work/backup.env" /etc/nerofs/backup.env
umount "$work/other-disk"
systemctl start nerofs-backup-check.service
wait_alerts none
ok "setup leaves the settings alone until the first backup has passed"

step "a disk that warns"
[[ ! -e /var/lib/nerofs-disks ]] || die "somebody asked the disks without being told to"
systemctl enable --now nerofs-disks.timer
ask_disks() { systemctl start nerofs-disks.service || { journalctl -u nerofs-disks --no-pager -n 20; die "the look at the disks failed"; }; }
ask_disks
[[ "$(stat -c '%a %U %G' /var/lib/nerofs-disks/status.json)" == "640 root nerofs" ]] || die "the note about the disks has other rights"
wait_alerts none
if [[ -e /usr/sbin/smartctl ]]; then
    echo "smartctl is installed: the answer of a failing disk is not tried"
else
    # The disks here are virtual and say nothing, so this one answers for them.
    printf '#!/bin/sh\necho '"'"'{"model_name":"Test","serial_number":"1","smart_status":{"passed":%s}}'"'"'\n' false > /usr/sbin/smartctl
    chmod 0755 /usr/sbin/smartctl
    ask_disks
    wait_alerts disk-worn
    sed -i 's/false/true/' /usr/sbin/smartctl
    ask_disks
    wait_alerts none
    rm /usr/sbin/smartctl
    ask_disks
    grep -q '"quiet": 0' /var/lib/nerofs-disks/status.json || die "a disk that says nothing counts as one that answered"
fi
ok "a disk that expects to fail becomes an alert, and one that says nothing is unknown"

# A slow tar keeps the copy running while it is interrupted.
mkdir "$work/slow"
printf '#!/bin/sh\nsleep 5\nexec /usr/bin/tar "$@"\n' > "$work/slow/tar"
chmod +x "$work/slow/tar"
dropin=/run/systemd/system/nerofs-backup.service.d
mkdir -p "$dropin"
printf '[Service]\nEnvironment=PATH=%s:%s\n' "$work/slow" "$PATH" > "$dropin/slow.conf"
systemctl daemon-reload
for how in "kill --signal=KILL" stop; do
    systemctl start --no-block nerofs-backup.service
    for (( i = 0; i < 200; i++ )); do
        if [[ -e /run/nerofs-backup/stopped ]] && ! systemctl is-active --quiet nerofs; then break; fi
        sleep 0.05
    done
    (( i < 200 )) || die "the backup unit did not stop the service"
    # shellcheck disable=SC2086
    timeout 60 systemctl $how nerofs-backup.service || die "'$how' of the backup unit did not end"
    wait_ready
    while systemctl is-active --quiet nerofs-backup || [[ -e /run/nerofs-backup ]]; do sleep 0.2; done
    # A backup is named after the second it starts in, and the killed one left its directory behind.
    sleep 1
done
rm -r "$dropin"
systemctl daemon-reload
umount "$work/disk"
ok "the service comes back when the backup is killed or stopped"

step "an interrupted backup"
mkdir "$work/interrupted"
PATH="$work/slow:$PATH" nerofs-backup create --to "$work/interrupted" --service nerofs &
tool=$!
for (( i = 0; i < 100; i++ )); do
    if systemctl is-active --quiet nerofs; then sleep 0.2; else break; fi
done
# Both at once, as when a login session is ended.
kill -HUP "$tool"; kill -TERM "$tool"
if wait "$tool"; then die "an interrupted backup reported success"; fi
wait_ready
# The lock stays for the next one who asks.
[[ "$(ls -A "$work/interrupted")" == .nerofs-lock ]] || die "an interrupted backup left files behind"
ok "a hang-up during the copy starts the service again and leaves no partial copy"
nerofs-backup create --to "$work/interrupted" --service nerofs | head -n 1
wait_ready
nerofs-backup verify --from "$work"/interrupted/nerofs-*
ok "a closed pipe neither stops the backup nor leaves the service down"

step "a dataset that lost data"
systemctl stop nerofs
cp -a /var/lib/nerofs "$work/complete"
victim="$(find /var/lib/nerofs/data/main -type f -size +1M | head -n 1)"
rm "$victim"
refused "only for restored copies" nerofs-server verify-copy --config /etc/nerofs/nerofs.toml
mkdir "$work/incomplete"
nerofs-backup create --to "$work/incomplete"
refused "DRILL FAILED" nerofs-backup drill --from "$work"/incomplete/nerofs-*
rm -r "$work"/incomplete/*
refused "DRILL FAILED" nerofs-backup create --to "$work/incomplete" --drill --workdir "$work"
refused "there is no backup that passed its drill" nerofs-backup status --in "$work/incomplete"
rm -r /var/lib/nerofs/data/main/*
rm -r "$work"/incomplete/*
nerofs-backup create --to "$work/incomplete"
refused "DRILL FAILED" nerofs-backup drill --from "$work"/incomplete/nerofs-*
rm -r /var/lib/nerofs
mv "$work/complete" /var/lib/nerofs
start_service
wait_ready
same_tree first
ok "the drill fails when one data file, or all of them, are missing"

step "backup of a crashed server"
mount_share
client bash -euc 'cd "$1"; echo later > later.txt; rm many/5; mv empty docs/empty; sync' _ "$mnt"
snapshot > "$work/second"
umount "$mnt"
systemctl kill --signal=KILL nerofs
systemctl stop nerofs
# As nerofs-spaces.service: a user that exists only while it runs, and a directory that systemd gives it.
as_orders() { systemd-run --wait --pipe --quiet --collect -p DynamicUser=yes -p User=nerofs-orders -p StateDirectory=nerofs-orders -p StateDirectoryMode=0700 -p UMask=0077 "$@"; }
orders='{"address": "https://neronet.example", "orders": {}, "spaces": {"1900000000": "anna"}}'
as_orders sh -c 'cat > /var/lib/nerofs-orders/orders.json' <<< "$orders"
crashed="$(nerofs-backup create --to "$work/backups" | grep "^$work/backups/")"
rm -r /var/lib/nerofs-orders /var/lib/private/nerofs-orders
nerofs-backup drill --from "$crashed" --workdir "$work"
ok "a dataset that needs journal recovery can be backed up"

step "restore after losing the dataset"
refused "is not empty" nerofs-backup restore --from "$crashed"
mv /var/lib/nerofs "$work/lost"
nerofs-backup restore --from "$crashed"
[[ "$(as_orders sh -c 'cat /var/lib/nerofs-orders/orders.json && touch /var/lib/nerofs-orders/orders.json')" == "$orders" ]] \
    || die "the program for NeroNet cannot use the restored record of its orders"
rm -r /var/lib/nerofs-orders /var/lib/private/nerofs-orders
keys=/var/lib/nerofs/metadata/main/nfs-handle-keys
[ ! -e "$keys" ] || die "the restore brought back the handle keys"
start_service
wait_ready
[ -s "$keys" ] || die "the server made no new handle keys"
! cmp -s "$keys" "$work/lost/metadata/main/nfs-handle-keys" || die "the handle keys did not change"
same_tree second
ok "the restored tree is identical, contents and attributes, and the orders of NeroNet are back"
systemctl stop nerofs
rm -r /var/lib/nerofs
nerofs-backup restore --from "$backup" --dataset main
start_service
wait_ready
same_tree first
ok "an older backup brings back the older tree"

step "damaged backups"
cp -a "$backup" "$work/damaged"
# Changes one byte whatever it was: the data is random, so a fixed byte could already be there.
python3 -c '
import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(1_000_000)
    byte = f.read(1)[0]
    f.seek(1_000_000)
    f.write(bytes([byte ^ 0xFF]))' "$work/damaged/main.data.tar"
refused "does not match its checksum" nerofs-backup verify --from "$work/damaged"
rm "$work/damaged/main.metadata.tar"
refused "damaged backup" nerofs-backup restore --from "$work/damaged"
rm "$work/damaged/manifest.json"
refused "not a complete backup" nerofs-backup verify --from "$work/damaged"
ok "a damaged or incomplete backup is refused"

step "settings the tool does not know"
sed 's/^name = "main"$/&\nfuture_setting = true/' /etc/nerofs/nerofs.toml > "$work/future.toml"
refused "future_setting" nerofs-backup create --to "$work/backups" --config "$work/future.toml"
ok "a dataset with unknown settings is refused instead of half saved"

step "one damaged dataset of two"
cat >> /etc/nerofs/nerofs.toml <<TOML

[[dataset]]
name = "extra"
journal_dir = "/var/lib/nerofs/journal/extra"
metadata_dir = "/var/lib/nerofs/metadata/extra"
data_dir = "/var/lib/nerofs/data/extra"
TOML
systemctl restart nerofs
wait_ready
mkdir "$work/two"
nerofs-backup create --to "$work/two" --service nerofs --drill --workdir "$work"
# Directories only: the lock file stays beside the backups.
both="$(find "$work/two" -mindepth 1 -maxdepth 1 -type d)"
systemctl stop nerofs
mv /var/lib/nerofs/metadata/extra "$work/extra-metadata"
start_service
wait_ready
[[ "$(curl -sS http://127.0.0.1:9464/readyz)" == *": not open" ]] || die "readyz does not say it"
grep -q 'NOT OPEN' <<< "$(nerofs status extra || true)" || die "nerofs status does not say it"
grep -q 'dataset not opened.*extra' <<< "$(log_of_this_start)" || die "the log does not say it"
same_tree first
ok "the other dataset is served, and the damaged one is reported"
refused 'dataset "extra" was not backed up' \
    nerofs-backup create --to "$work/two" --service nerofs --drill --workdir "$work"
wait_ready
partial="$(find "$work/two" -mindepth 1 -maxdepth 1 -type d -newer "$both/manifest.json" ! -path "$both")"
[[ -s "$partial/main.data.tar" && -e "$partial/drill-passed.json" ]] || die "the other dataset was not saved"
refused "does not hold extra" nerofs-backup status --in "$work/two"
ok "a backup saves the other dataset and says which one is missing"
[[ ! -e /var/lib/nerofs/metadata/extra ]] || die "the server created a new directory in place of the missing one"
for part in journal data; do mv "/var/lib/nerofs/$part/extra" "$work/extra-$part.damaged"; done
nerofs-backup restore --from "$both" --dataset extra
systemctl restart nerofs
wait_ready
curl -fsS http://127.0.0.1:9464/readyz || die "not ready after the repair"
same_tree first
ok "one dataset is restored while the other stays in service"

step "web console"
sed -i 's,^socket = "/run/nerofs/admin.sock"$,&\nview_socket = "/run/nerofs-view/view.sock",' /etc/nerofs/nerofs.toml
systemctl restart nerofs
wait_ready
[[ "$(stat -c '%U:%G %a' /run/nerofs-view/view.sock)" == "nerofs:nerofs-view 660" ]] || die "wrong rights on the view socket: $(stat -c '%U:%G %a' /run/nerofs-view/view.sock)"
sed -e 's,^listen = .*,listen = "127.0.0.1:9443",' -e 's/^hosts = .*/hosts = ["localhost"]/' \
    -e 's,^networks = .*,networks = ["127.0.0.0/8"],' /usr/share/doc/nerofs/console.example.toml > /etc/nerofs/console.toml
systemctl enable --now nerofs-console
page() { curl -ksS --retry 20 --retry-connrefused --retry-delay 1 "$@"; }
# As it is read, without the tags between the words.
grep -q 'nerofs-console invite --role owner' <<< "$(page https://localhost:9443/sign-in | sed 's/<[^>]*>//g')" || die "the page does not say how to let the first owner in"
[[ "$(page -o /dev/null -w '%{http_code}' https://localhost:9443/)" == 303 ]] || die "the first page is open without a sign-in"
[[ "$(page -o /dev/null -w '%{http_code}' -H 'Host: evil.example' https://localhost:9443/sign-in)" == 421 ]] || die "a foreign name is answered"
invitation="$(runuser -u nerofs-console -- nerofs-console invite --role owner --name Ada | head -n 1)"
joining="$(page -H 'Sec-Fetch-Site: same-origin' --data-urlencode "invitation=$invitation" https://localhost:9443/welcome)"
grep -q 'action="/join"' <<< "$joining" || die "the invitation is not accepted"
shown="$(page --unix-socket /run/nerofs-view/view.sock http://localhost/v1/overview)"
grep -q '"name":"share"' <<< "$shown" || die "the view does not show the share: $shown"
for path in /var/lib/nerofs /run/nerofs/admin.sock; do
    ! runuser -u nerofs-console -- test -r "$path" || die "the user of the console can read $path"
done
runuser -u nerofs-console -- test -w /run/nerofs-view/view.sock || die "the user of the console cannot use the view"
! client curl -sS --unix-socket /run/nerofs-view/view.sock http://localhost/v1/overview 2>/dev/null || die "anybody can use the view"
[[ "$(stat -c '%U:%G %a' /run/nerofs-spaces)" == "nerofs:nerofs-spaces 2750" ]] || die "wrong rights on the directory of the socket for spaces"
[[ "$(stat -c '%U:%G %a' /run/nerofs-versions)" == "nerofs:nerofs-versions 2750" ]] || die "wrong rights on the directory of the socket for old versions"
[[ -z "$(ls -A /run/nerofs-versions)" ]] || die "the socket for old versions is open without being asked for"
[[ "$(stat -c '%U:%G %a' /run/nerofs-audit)" == "nerofs:nerofs-audit 2750" ]] || die "wrong rights on the directory of the socket for the record of changes"
[[ -z "$(ls -A /run/nerofs-audit)" ]] || die "the socket for the record of changes is open without being asked for"
[[ "$(stat -c '%U:%G %a' /run/nerofs-public)" == "nerofs-console:nerofs-public 2750" ]] || die "wrong rights on the directory of the tunnel"
[[ -z "$(ls -A /run/nerofs-public)" ]] || die "the public door is open without being asked for"
printf '\n[public]\nhost = "nerofs.example.org"\n' >> /etc/nerofs/console.toml
systemctl restart nerofs-console
page https://localhost:9443/sign-in > /dev/null
door=/run/nerofs-public/console.sock
[[ "$(stat -c '%U:%G %a' $door)" == "nerofs-console:nerofs-public 660" ]] || die "wrong rights on the public door"
tunnel() { runuser -u nobody -g nerofs-public -- curl -sS -o /dev/null -w '%{http_code}' --unix-socket $door "$@" http://nerofs.example.org/sign-in; }
[[ "$(tunnel -H 'CF-Connecting-IP: 203.0.113.7' -H 'Cf-Access-Jwt-Assertion: x')" == 200 ]] || die "the tunnel is not answered"
[[ "$(tunnel -H 'CF-Connecting-IP: 203.0.113.7')" == 403 ]] || die "a tunnel without its gate is answered"
[[ "$(tunnel)" == 403 ]] || die "a visitor without an address is answered"
! runuser -u nobody -- curl -sS --unix-socket $door http://nerofs.example.org/sign-in 2>/dev/null || die "anybody here can be the tunnel"
same_tree first
ok "the web console runs as its own user, reaches only what the server shows, and lets nobody in without an invitation"

step "alerts to NeroNet without a node"
cat > "$work/neronet.py" <<'PY'
import http.server
import json
import sys


class NeroNet(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        known = self.path == "/api/spaces/provider/storage" and self.headers["Authorization"] == "Bearer nfs_" + "a" * 43
        if known:
            with open(sys.argv[1], "a") as f:
                f.write(json.dumps(body) + "\n")
        self.send_response(204 if known else 401)
        self.end_headers()


http.server.HTTPServer(("127.0.0.1", 9471), NeroNet).serve_forever()
PY
systemd-run --quiet --collect --unit=stand-in-neronet python3 "$work/neronet.py" "$work/lists"
for (( i = 0; i < 100; i++ )); do
    if curl -sS -o /dev/null http://127.0.0.1:9471/ 2>/dev/null; then break; fi
    sleep 0.1
done
bring_alerts() { nerofs-spaces connect http://127.0.0.1:9471 --alerts-only; }
refused 'does not know this token' bring_alerts <<< "nfs_$(printf 'b%.0s' {1..43})"
[[ ! -e /etc/nerofs-spaces/token ]] || die "a refused token was kept"
bring_alerts <<< "nfs_$(printf 'a%.0s' {1..43})"
door=/run/nerofs-alerts/neronet.sock
[[ "$(stat -c '%U:%G %a' $door)" == "nerofs:nerofs 600" ]] || die "wrong rights on the socket for alerts"
! runuser -u nerofs-console -- test -w $door || die "the web console can speak for the server"
grep -q 'It took the last list' <<< "$(nerofs alerts neronet)" || die "NeroFS does not say that the list was taken"
id="$(nerofs --output json alerts neronet | python3 -c 'import json, sys; print(json.load(sys.stdin)["server"])')"
last() { tail -n 1 "$work/lists"; }
grep -q "\"spaces\": false, .*\"server\": \"$id\"" <<< "$(last)" || die "the list did not arrive: $(last)"
systemctl stop nerofs
for (( i = 0; i < 100; i++ )); do
    if grep -q '"ends": "stopped"' <<< "$(last)"; then break; fi
    sleep 0.1
done
(( i < 100 )) || die "NeroNet does not hear of an orderly stop: $(last)"
start_service
wait_ready
nerofs-spaces disconnect
grep -q '"ends": "off"' <<< "$(last)" || die "NeroNet does not hear that it was turned off: $(last)"
[[ ! -e $door && ! -e /etc/nerofs-spaces/token ]] || die "disconnect left something"
grep -q 'do not go to NeroNet' <<< "$(nerofs alerts neronet)" || die "NeroFS still sends"
bring_alerts <<< "nfs_$(printf 'a%.0s' {1..43})"
ok "NeroNet gets the alerts from a machine without a node, and hears of a stop and of the end"

step "upgrade"
old_pid="$(systemctl show --property=MainPID --value nerofs)"
apt-get install -y "$newer"
[[ "$(systemctl show --property=MainPID --value nerofs)" == "$old_pid" ]] || die "the upgrade restarted the server"
grep -q '^name = "share"$' /etc/nerofs/nerofs.toml || die "the upgrade lost the configuration"
systemctl restart nerofs
wait_ready
same_tree first
ok "a package upgrade keeps the configuration and leaves the restart to the operator (same server code)"

step "remove and purge"
apt-get remove -y nerofs
! systemctl is-active --quiet nerofs-backup.timer || die "remove left the backup timer running"
[[ ! -e /var/lib/nerofs-backup ]] || die "remove left the note about the backups"
! systemctl is-active --quiet nerofs-disks.timer || die "remove left the timer for the disks running"
[[ ! -e /var/lib/nerofs-disks ]] || die "remove left the note about the disks"
! systemctl is-active --quiet nerofs || die "still running after removal"
! systemctl is-active --quiet nerofs-console || die "remove left the web console running"
! systemctl is-active --quiet nerofs-spaces nerofs-spaces-alerts.socket || die "remove left the program for NeroNet running"
systemctl stop stand-in-neronet
[[ -s /var/lib/nerofs/metadata/main/metadata.redb ]] || die "removal deleted the dataset"
apt-get install -y "$newer"
systemctl enable --now nerofs
wait_ready
same_tree first
ok "removal keeps the data, and a reinstalled package serves it again"
apt-get purge -y nerofs
[[ ! -e /etc/nerofs/nerofs.toml ]] || die "purge left the configuration"
[[ ! -e /var/lib/nerofs-console && ! -e /etc/nerofs/console.toml ]] || die "purge left the accounts of the web console"
[[ -s /var/lib/nerofs/metadata/main/metadata.redb ]] || die "purge deleted the dataset"
ok "purge removes the configuration and keeps the data"

rm -r /var/lib/nerofs "$work"
printf '\nall %d checks passed\n' "$passed"
