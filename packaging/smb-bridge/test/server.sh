#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# For a throwaway test machine only: installs NeroFS and the bridge the way docs/SMB_BRIDGE.md says,
# with two users, and writes "name:password" lines to the file OUT.
# ADDRESS is the one for install --address, if any.
# Usage (root): server.sh NEROFS_SERVER_BINARY NEROFS_SERVICE_FILE OUT ALLOWED_NETWORK...
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
binary="$1" service="$2" out="$3"
shift 3

install -m 0755 "$binary" /usr/bin/nerofs-server
# The command beside it, for spaces-test.sh.
install -m 0755 "$(dirname "$binary")/nerofs" /usr/bin/nerofs
install -m 0644 "$service" /etc/systemd/system/nerofs.service
getent passwd nerofs >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin nerofs
install -d -m 0755 /etc/nerofs

allow=()
for net in "$@"; do allow+=(--allow "$net"); done
[[ -z "${ADDRESS:-}" ]] || allow+=(--address "$ADDRESS")
"$here/../nerofs-smb-bridge" install "${allow[@]}" > /tmp/bridge-install.txt
{ echo 'config_version = 2'; sed -n '/^\[\[zone\]\]/,/^anon_gid/p' /tmp/bridge-install.txt; } > /etc/nerofs/nerofs.toml
systemctl enable --now nerofs
"$here/../nerofs-smb-bridge" start
umask 077
: > "$out"
for user in phone-a phone-b; do
    "$here/../nerofs-smb-bridge" add-user "$user" \
        | awk '/^User:/ {u=$2} /^Password:/ {print u ":" $2}' >> "$out"
done
