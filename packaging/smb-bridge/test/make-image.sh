#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Builds a throwaway virtual machine (kernel and disk image) with NeroFS and the bridge, so that the
# SMB client of a macOS machine can be tested against it with QEMU.
# MIRROR names another Ubuntu mirror.
# Usage (root): make-image.sh NEROFS_SERVER_BINARY NEROFS_SERVICE_FILE SSH_PUBLIC_KEY OUT_DIR
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
binary="$1" service="$2" key="$3" out="$4"
root="$(mktemp -d)"
trap 'rm -rf -- "${root:?}"' EXIT
mkdir -p "$out"

debootstrap --variant=minbase --components=main,universe \
    --include=systemd,systemd-sysv,udev,dbus,samba,samba-vfs-modules,nfs-common,nftables,iproute2,procps,python3,openssh-server,kmod,linux-image-virtual \
    noble "$root" "${MIRROR:-http://archive.ubuntu.com/ubuntu}"
install -d -m 0700 "$root/root/.ssh"
install -m 0600 "$key" "$root/root/.ssh/authorized_keys"
install -m 0755 "$binary" "$root/root/nerofs-server"
install -m 0644 "$service" "$root/root/nerofs.service"
cp -r "$here/.." "$root/root/smb-bridge"
printf '[Match]\nName=eth* en*\n[Network]\nDHCP=yes\n' > "$root/etc/systemd/network/10.network"
echo '/dev/vda / ext4 defaults 0 1' > "$root/etc/fstab"
echo bridge-test > "$root/etc/hostname"
chroot "$root" systemctl enable systemd-networkd ssh
chroot "$root" systemctl mask smbd nmbd winbind samba-ad-dc

cp "$root"/boot/vmlinuz-* "$out/vmlinuz"
chmod 0644 "$out/vmlinuz"
mke2fs -q -t ext4 -d "$root" "$out/disk.img" 6G
