#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Builds the installable files from a compiled server: a Debian package and a tar archive, each
# for the architecture of the binary's build host, plus SHA256SUMS.
# Usage: packaging/build-package.sh --binary PATH --licenses PATH --out DIR [--version VERSION]
# PATH is the server; `nerofs` and `nerofs-console` must lie beside it, as cargo builds them.
# Without --version the version is the workspace version plus the commit, which sorts before the
# release of the same number. The compile step is in .github/workflows/package.yml.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
binary='' licenses='' out='' version=''
while (( $# > 0 )); do
    case "$1" in
        --binary) binary=$2; shift 2 ;;
        --licenses) licenses=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[[ -x "$binary" && -s "$licenses" && -n "$out" ]] || {
    echo "usage: $0 --binary PATH --licenses PATH --out DIR [--version VERSION]" >&2
    exit 2
}

commit="$(git -C "$root" rev-parse HEAD)"
SOURCE_DATE_EPOCH="$(git -C "$root" log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
if [[ -z "$version" ]]; then
    base="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)"
    version="${base}~git$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M%S).${commit:0:9}"
fi
version="${version/-/\~}" # 0.1.0-beta.1 must sort before 0.1.0
arch="$(dpkg --print-architecture)"
command="$(dirname "$binary")/nerofs"
[[ -x "$command" ]] || { echo "$command is missing: build the whole nerofs-server package" >&2; exit 1; }
console="$(dirname "$binary")/nerofs-console"
[[ -x "$console" ]] || { echo "$console is missing: build the package nerofs-console too" >&2; exit 1; }

# The oldest glibc that has every symbol the programs need.
glibc="$(objdump -T "$binary" "$command" "$console" | grep -oE 'GLIBC_[0-9.]+' | sed 's/GLIBC_//' | sort -Vu | tail -n 1)"
[[ -n "$glibc" ]] || { echo "cannot read the glibc version of $binary" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tree="$work/tree"

install -D -m 0755 "$binary" "$tree/usr/bin/nerofs-server"
install -D -m 0755 "$command" "$tree/usr/bin/nerofs"
install -D -m 0755 "$console" "$tree/usr/bin/nerofs-console"
install -D -m 0755 "$root/packaging/nerofs-backup.py" "$tree/usr/sbin/nerofs-backup"
install -D -m 0755 "$root/packaging/nerofs-disks.py" "$tree/usr/sbin/nerofs-disks"
install -D -m 0755 "$root/packaging/spaces/nerofs-spaces" "$tree/usr/sbin/nerofs-spaces"
for unit in nerofs.service nerofs-spaces.service nerofs-spaces-alerts.socket nerofs-console.service nerofs-backup.service nerofs-backup.timer nerofs-backup-check.service nerofs-backup-check.timer nerofs-disks.service nerofs-disks.timer; do
    install -D -m 0644 "$root/packaging/systemd/$unit" "$tree/usr/lib/systemd/system/$unit"
done
install -D -m 0644 "$root/packaging/backup.env" "$tree/etc/nerofs/backup.env"
install -D -m 0644 "$root/packaging/sysusers.d/nerofs.conf" "$tree/usr/lib/sysusers.d/nerofs.conf"
install -D -m 0644 "$root/packaging/tmpfiles.d/nerofs.conf" "$tree/usr/lib/tmpfiles.d/nerofs.conf"
install -D -m 0644 "$root/config/nerofs.example.toml" "$tree/etc/nerofs/nerofs.toml"
install -D -m 0644 "$root/packaging/needrestart.conf" "$tree/etc/needrestart/conf.d/nerofs.conf"
# The SMB bridge (docs/SMB_BRIDGE.md) is only copied here; nerofs-smb-bridge installs it on request.
install -D -m 0755 -t "$tree/usr/lib/nerofs/smb-bridge" "$root"/packaging/smb-bridge/{nerofs-smb-bridge,nerosmb-deleted,nerosmb-share,nerosmb-spaces}
install -m 0644 -t "$tree/usr/lib/nerofs/smb-bridge" "$root"/packaging/smb-bridge/{smb.conf,share.conf,admin.conf,firewall.nft,nerosmb.service,nerosmb-files.service,nerosmb-firewall.service,nerosmb-firewall-again.service,nerosmb-wait.service,nerosmb-deleted.service,nerosmb-deleted.timer,nerosmb-space@.service,nerosmb-spaces.socket,nerosmb-spaces@.service,nerosmb-spaces-sync.service,nerosmb-spaces-sync.timer,var-lib-nerosmb-share.mount}
ln -s ../lib/nerofs/smb-bridge/nerofs-smb-bridge "$tree/usr/sbin/nerofs-smb-bridge"
doc="$tree/usr/share/doc/nerofs"
install -d "$doc"
install -m 0644 "$root/docs/OPERATIONS.md" "$root/docs/SMB_BRIDGE.md" "$root/docs/USER_GUIDE.md" "$root/docs/CONFIGURATION.md" \
    "$root/LICENSE-EXCEPTION.md" "$root/THIRD_PARTY_NOTICES.md" "$doc/"
install -m 0644 "$root/config/nerofs.example.toml" "$doc/nerofs.example.toml"
install -m 0644 "$root/config/console.example.toml" "$doc/console.example.toml"
install -m 0644 "$root/crates/nerofs-console/assets/OFL-FamiljenGrotesk.txt" "$doc/OFL-FamiljenGrotesk.txt"
install -m 0644 "$root/LICENSE" "$doc/copyright"
install -m 0644 "$licenses" "$doc/THIRD_PARTY_LICENSES.txt"
{
    echo "version: $version"
    echo "source: https://github.com/Mohamed-DN/NeroFs/tree/$commit"
    echo "toolchain: $(rustc --version)"
    echo "minimum glibc: $glibc"
} > "$doc/BUILD-INFO"
chmod 0644 "$doc/BUILD-INFO"
find "$tree" -exec touch --no-dereference --date="@$SOURCE_DATE_EPOCH" {} +

mkdir -p "$out"
# GitHub renames release files that contain "~", which would break SHA256SUMS.
label="${version//\~/-}"
name="nerofs-${label}-linux-${arch}"
tar --create --gzip --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@$SOURCE_DATE_EPOCH" --transform="s,^\.,$name," --file "$out/$name.tar.gz" -C "$tree" .

install -d "$tree/DEBIAN"
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" -e "s/@GLIBC@/$glibc/" \
    -e "s/@SIZE@/$(du -sk --apparent-size "$tree" | cut -f1)/" \
    "$root/packaging/debian/control.in" > "$tree/DEBIAN/control"
install -m 0644 "$root/packaging/debian/conffiles" "$tree/DEBIAN/conffiles"
install -m 0755 "$root/packaging/debian/postinst" "$root/packaging/debian/prerm" \
    "$root/packaging/debian/postrm" "$tree/DEBIAN/"
dpkg-deb --build --root-owner-group "$tree" "$out/nerofs_${label}_${arch}.deb"

(cd "$out" && sha256sum "nerofs_${label}_${arch}.deb" "$name.tar.gz" > "SHA256SUMS-$label-$arch")
cat "$out/SHA256SUMS-$label-$arch"
