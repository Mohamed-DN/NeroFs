#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Builds a throwaway virtual machine (kernel and disk image) with NeroFS and the bridge, to test the SMB client
# of a macOS machine against it with QEMU, and to test the bridge on another distribution (run-vm.sh).
# SUITE is noble (Ubuntu 24.04, the default) or trixie (Debian 13). MIRROR names another mirror.
# Usage (root): make-image.sh NEROFS_SERVER_BINARY NEROFS_SERVICE_FILE SSH_PUBLIC_KEY OUT_DIR
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
binary="$1" service="$2" key="$3" out="$4"
root="$(mktemp -d)"
trap 'rm -rf -- "${root:?}"' EXIT
mkdir -p "$out"

packages=systemd,systemd-sysv,udev,dbus,samba,samba-vfs-modules,nfs-common,nftables,iproute2,procps,python3,openssh-server,kmod
suite="${SUITE:-noble}"
case "$suite" in
    noble)
        options=("--components=main,universe" "--include=$packages,linux-image-virtual")
        mirror="${MIRROR:-http://archive.ubuntu.com/ubuntu}"
        ;;
    trixie)
        # AppArmor as on a normal Debian installation; the rest is for the test client, which runs inside.
        options=(--components=main "--include=$packages,linux-image-amd64,initramfs-tools,apparmor,python3-venv,ca-certificates")
        mirror="${MIRROR:-http://deb.debian.org/debian}"
        ;;
    *) echo "unknown SUITE $suite" >&2; exit 2 ;;
esac
debootstrap --variant=minbase "${options[@]}" "$suite" "$root" "$mirror"
if [[ "$suite" == trixie ]]; then
    # debootstrap knows one archive only. A real machine has the security updates too, so test that Samba. The
    # kernel stays as it is: two of them would not fit below.
    echo 'deb http://security.debian.org/debian-security trixie-security main' > "$root/etc/apt/sources.list.d/security.list"
    chroot "$root" apt-get update
    DEBIAN_FRONTEND=noninteractive chroot "$root" apt-get install -y --no-install-recommends samba samba-vfs-modules
fi
install -d -m 0700 "$root/root/.ssh"
install -m 0600 "$key" "$root/root/.ssh/authorized_keys"
install -m 0755 "$binary" "$root/root/nerofs-server"
install -m 0755 "$(dirname "$binary")/nerofs" "$root/root/nerofs"
install -m 0644 "$service" "$root/root/nerofs.service"
cp -r "$here/.." "$root/root/smb-bridge"
printf '[Match]\nName=eth* en*\n[Network]\nDHCP=yes\n' > "$root/etc/systemd/network/10.network"
echo '/dev/vda / ext4 defaults 0 1' > "$root/etc/fstab"
echo bridge-test > "$root/etc/hostname"
echo 'nameserver 10.0.2.3' > "$root/etc/resolv.conf"    # QEMU's own
chroot "$root" systemctl enable systemd-networkd ssh
chroot "$root" systemctl mask smbd nmbd winbind samba-ad-dc

cp "$root"/boot/vmlinuz-* "$out/vmlinuz"
chmod 0644 "$out/vmlinuz"
# Debian's kernel needs it to find the disk.
if [[ "$suite" == trixie ]]; then cp "$root"/boot/initrd.img-* "$out/initrd"; chmod 0644 "$out/initrd"; fi
mke2fs -q -t ext4 -d "$root" "$out/disk.img" 6G
