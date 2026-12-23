#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Builds the ready-made system (docs/BOX.md): one disk image with Debian, NeroFS and the SMB bridge, for a virtual
# machine or for a PC of its own. It starts through UEFI with Secure Boot on. Nobody can sign in to it: no password,
# no SSH, no account. It needs no loop devices and mounts nothing outside its own work directory.
#
# Usage (root): build-image.sh NEROFS_DEB OUT_IMAGE
# SUITE is trixie (Debian 13, the default). resolute (Ubuntu 26.04) only serves to try the build where Debian's
# servers cannot be reached. MIRROR and SECURITY_MIRROR name other mirrors.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[[ $# == 2 && -s "$1" ]] || { echo "usage: $0 NEROFS_DEB OUT_IMAGE" >&2; exit 2; }
[[ "$(id -u)" == 0 ]] || { echo "run it as root" >&2; exit 1; }
for tool in debootstrap mkfs.vfat mmd mcopy mke2fs sfdisk; do
    command -v "$tool" > /dev/null \
        || { echo "$tool is missing; install: apt install debootstrap dosfstools mtools e2fsprogs fdisk" >&2; exit 1; }
done
deb="$(realpath "$1")" out="$(realpath -m "$2")"
suite="${SUITE:-trixie}"
esp_mib=256 root_mib=3584

work="$(mktemp -d)"
root="$work/root"
cleanup() {
    ! mountpoint -q "$root/proc" || umount "$root/proc"
    rm -rf --one-file-system -- "${work:?}"
}
trap cleanup EXIT

common=systemd,systemd-sysv,systemd-resolved,udev,dbus,libpam-systemd,python3,samba,samba-vfs-modules,nfs-common,nftables,iproute2,kmod,e2fsprogs,fdisk,ca-certificates,unattended-upgrades,needrestart,apparmor,shim-signed,grub-efi-amd64-signed,grub-efi-amd64-bin,initramfs-tools,zstd,tzdata
case "$suite" in
    trixie)
        vendor=debian components=main packages="$common,linux-image-amd64"
        mirror="${MIRROR:-http://deb.debian.org/debian}"
        security="${SECURITY_MIRROR:-http://security.debian.org/debian-security}" security_suite=trixie-security
        ;;
    resolute)
        vendor=ubuntu components=main,universe packages="$common,linux-image-generic"
        mirror="${MIRROR:-http://archive.ubuntu.com/ubuntu}"
        security="${SECURITY_MIRROR:-http://security.ubuntu.com/ubuntu}" security_suite=resolute-security
        ;;
    *) echo "unknown SUITE $suite" >&2; exit 2 ;;
esac

script=()
[[ -e "/usr/share/debootstrap/scripts/$suite" ]] || script=(/usr/share/debootstrap/scripts/gutsy)
# Only the base here; the rest comes with apt, together with the security updates.
debootstrap --variant=minbase --components="$components" "$suite" "$root" "$mirror" ${script[@]+"${script[@]}"}
{
    echo "deb $mirror $suite ${components//,/ }"
    echo "deb $mirror $suite-updates ${components//,/ }"
    echo "deb $security $security_suite ${components//,/ }"
} > "$root/etc/apt/sources.list"

mount -t proc proc "$root/proc"
# No service starts while the packages are installed.
printf '#!/bin/sh\nexit 101\n' > "$root/usr/sbin/policy-rc.d"
chmod 0755 "$root/usr/sbin/policy-rc.d"
in_root() { env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive chroot "$root" "$@"; }
[[ ! -e /etc/resolv.conf ]] || cp -L /etc/resolv.conf "$root/etc/resolv.conf"
in_root apt-get update
in_root apt-get -y dist-upgrade
IFS=, read -ra list <<< "$packages"
in_root apt-get install -y --no-install-recommends "${list[@]}"
cp "$deb" "$root/tmp/nerofs.deb"
in_root apt-get install -y --no-install-recommends /tmp/nerofs.deb
rm -f "$root/tmp/nerofs.deb" "$root/usr/sbin/policy-rc.d"

install -D -m 0755 "$here/nero-box" "$root/usr/sbin/nero-box"
install -m 0644 "$here/files/nftables.conf" "$root/etc/nftables.conf"
install -D -m 0644 "$here/files/10-lan.network" "$root/etc/systemd/network/10-lan.network"
install -D -m 0644 "$here/files/mdns.conf" "$root/etc/systemd/resolved.conf.d/nero.conf"
install -D -m 0644 "$here/files/52nero" "$root/etc/apt/apt.conf.d/52nero"
install -D -m 0644 "$here/files/needrestart.conf" "$root/etc/needrestart/conf.d/nero.conf"
install -m 0644 "$here/files/issue" "$root/etc/issue"
install -d -m 0700 "$root/etc/nero"
# Mount points that stay unusable while their disk is missing.
install -d -m 0755 "$root/var/lib/nero"
install -d -m 0000 "$root/var/lib/nero/copies"

echo nero > "$root/etc/hostname"
printf '127.0.0.1 localhost\n127.0.1.1 nero\n::1 localhost ip6-localhost ip6-loopback\n' > "$root/etc/hosts"
# Each machine makes its own at the first start.
: > "$root/etc/machine-id"
rm -f "$root/var/lib/dbus/machine-id" "$root/var/lib/systemd/random-seed"
in_root systemctl enable systemd-networkd systemd-resolved nftables apt-daily.timer apt-daily-upgrade.timer
in_root systemctl mask smbd.service nmbd.service winbind.service samba-ad-dc.service rpcbind.service rpcbind.socket
in_root passwd --lock root
ln -sfn /run/systemd/resolve/stub-resolv.conf "$root/etc/resolv.conf"

root_uuid="$(cat /proc/sys/kernel/random/uuid)" root_part="$(cat /proc/sys/kernel/random/uuid)"
esp_id="$(od -An -N4 -tx4 /dev/urandom | tr -d ' ' | tr a-f A-F)"
printf 'UUID=%s / ext4 errors=remount-ro 0 1\nUUID=%s /boot/efi vfat umask=0077,nofail 0 1\n' \
    "$root_uuid" "${esp_id:0:4}-${esp_id:4}" > "$root/etc/fstab"
install -d "$root/boot/efi" "$root/boot/grub"
in_root update-initramfs -u -k all
kernel="$(basename "$(find "$root/boot" -maxdepth 1 -name 'vmlinuz-*' | sort -V | tail -n 1)")"
# The first start. A kernel update writes this file anew, with grub-mkconfig.
cat > "$root/boot/grub/grub.cfg" <<CFG
set timeout=1
search --no-floppy --fs-uuid --set=root $root_uuid
menuentry "Nero" {
    linux /boot/$kernel root=UUID=$root_uuid ro quiet
    initrd /boot/${kernel/vmlinuz/initrd.img}
}
CFG
sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=1/; s/^GRUB_CMDLINE_LINUX_DEFAULT=.*/GRUB_CMDLINE_LINUX_DEFAULT="quiet"/' "$root/etc/default/grub"

umount "$root/proc"
in_root apt-get clean
rm -rf -- "${root:?}"/var/lib/apt/lists/* "${root:?}"/var/log/*.log "${root:?}"/var/log/apt/*

# The partition that the firmware reads. The path is the one every PC tries by itself.
esp="$work/esp.img"
truncate -s "${esp_mib}M" "$esp"
mkfs.vfat -F 32 -i "$esp_id" -n NERO-EFI "$esp" > /dev/null
# shellcheck disable=SC2016 # GRUB expands these
printf 'search --no-floppy --fs-uuid --set=root %s\nset prefix=($root)/boot/grub\nconfigfile $prefix/grub.cfg\n' \
    "$root_uuid" > "$work/grub.cfg"
# Ubuntu keeps two versions behind a link that leads nowhere outside the image; "latest" sorts first.
shim="$(find "$root/usr/lib/shim" -type f -name 'shimx64.efi.signed*' | sort | head -n 1)"
[[ -n "$shim" ]] || { echo "no signed shim" >&2; exit 1; }
mmd -i "$esp" ::/EFI ::/EFI/BOOT "::/EFI/$vendor"
mcopy -i "$esp" "$shim" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$esp" "$root/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed" ::/EFI/BOOT/grubx64.efi
manager="$root/usr/lib/shim/mmx64.efi.signed"
[[ -f "$manager" ]] || manager="$root/usr/lib/shim/mmx64.efi"
mcopy -i "$esp" "$manager" ::/EFI/BOOT/mmx64.efi
mcopy -i "$esp" "$work/grub.cfg" "::/EFI/$vendor/grub.cfg"

mke2fs -q -t ext4 -L nero-system -U "$root_uuid" -d "$root" "$work/root.img" "${root_mib}M"
mkdir -p "$(dirname "$out")"
rm -f "$out" "$out.part"
truncate -s "$((1 + esp_mib + root_mib + 1))M" "$out.part"
sfdisk --quiet "$out.part" <<TABLE
label: gpt
start=1MiB, size=${esp_mib}MiB, type=U, name="nero-efi"
start=$((1 + esp_mib))MiB, size=${root_mib}MiB, type=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709, uuid=$root_part, name="nero-system"
TABLE
dd if="$esp" of="$out.part" bs=1M seek=1 conv=notrunc,sparse status=none
dd if="$work/root.img" of="$out.part" bs=1M seek="$((1 + esp_mib))" conv=notrunc,sparse status=none
mv "$out.part" "$out"
echo "built $out ($suite, $kernel)"
