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
work="$(mktemp -d)"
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
        umount -f -l "$mnt" 2>/dev/null || true
    fi
    exit "$status"
}
trap finish EXIT

wait_ready() {
    local id i
    for (( i = 0; i < 300; i++ )); do
        id="$(systemctl show --property=InvocationID --value nerofs)"
        if systemctl is-active --quiet nerofs && [[ -n "$id" ]] \
            && grep -q 'nerofs-server ready' <<< "$(journalctl "_SYSTEMD_INVOCATION_ID=$id" --no-pager -o cat)"; then
            return
        fi
        sleep 0.2
    done
    die "the service did not become ready"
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

[[dataset]]
name = "main"
journal_dir = "/var/lib/nerofs/journal/main"
metadata_dir = "/var/lib/nerofs/metadata/main"
data_dir = "/var/lib/nerofs/data/main"
root_uid = $(id -u nobody)
root_gid = $(id -g nobody)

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
[[ -z "$(ls -A "$work/backups")" ]] || die "a refused backup left files behind"
ok "refuses to copy a dataset that is in use"
output="$(nerofs-backup create --to "$work/backups" --service nerofs)"
printf '%s\n' "$output"
backup="$(tail -n 1 <<< "$output")"
wait_ready
same_tree first
nerofs-backup verify --from "$backup"
nerofs-backup drill --from "$backup" --workdir "$work"
[[ "$(stat -c %a "$backup")" == 700 ]] || die "the backup is readable by others"
(( $(stat -c '%b * %B' "$backup/main.data.tar") < 500 * 1024 * 1024 )) || die "holes were not kept"
ok "a backup with --service verifies, passes the drill and leaves the service running"

step "backup of a crashed server"
mount_share
client bash -euc 'cd "$1"; echo later > later.txt; rm many/5; mv empty docs/empty; sync' _ "$mnt"
snapshot > "$work/second"
umount "$mnt"
systemctl kill --signal=KILL nerofs
systemctl stop nerofs
crashed="$(nerofs-backup create --to "$work/backups" | tail -n 1)"
nerofs-backup drill --from "$crashed" --workdir "$work"
ok "a dataset that needs journal recovery can be backed up"

step "restore after losing the dataset"
refused "is not empty" nerofs-backup restore --from "$crashed"
mv /var/lib/nerofs "$work/lost"
nerofs-backup restore --from "$crashed"
systemctl start nerofs
wait_ready
same_tree second
ok "the restored tree is identical, contents and attributes"
systemctl stop nerofs
rm -r /var/lib/nerofs
nerofs-backup restore --from "$backup" --dataset main
systemctl start nerofs
wait_ready
same_tree first
ok "an older backup brings back the older tree"

step "damaged backups"
cp -a "$backup" "$work/damaged"
printf X | dd of="$work/damaged/main.data.tar" bs=1 seek=1000000 conv=notrunc status=none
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

step "upgrade"
old_pid="$(systemctl show --property=MainPID --value nerofs)"
apt-get install -y "$newer"
[[ "$(systemctl show --property=MainPID --value nerofs)" == "$old_pid" ]] || die "the upgrade restarted the server"
grep -q '^name = "share"$' /etc/nerofs/nerofs.toml || die "the upgrade lost the configuration"
systemctl restart nerofs
wait_ready
same_tree first
ok "an upgrade keeps the configuration and leaves the restart to the operator"

step "remove and purge"
apt-get remove -y nerofs
! systemctl is-active --quiet nerofs || die "still running after removal"
[[ -s /var/lib/nerofs/metadata/main/metadata.redb ]] || die "removal deleted the dataset"
apt-get install -y "$newer"
systemctl enable --now nerofs
wait_ready
same_tree first
ok "removal keeps the data, and a reinstalled package serves it again"
apt-get purge -y nerofs
[[ ! -e /etc/nerofs/nerofs.toml ]] || die "purge left the configuration"
[[ -s /var/lib/nerofs/metadata/main/metadata.redb ]] || die "purge deleted the dataset"
ok "purge removes the configuration and keeps the data"

rm -r /var/lib/nerofs "$work"
printf '\nall %d checks passed\n' "$passed"
