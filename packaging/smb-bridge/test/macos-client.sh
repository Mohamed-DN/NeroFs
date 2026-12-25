#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Uses the bridge through the SMB client of macOS, the closest thing to an iPhone that a test can
# reach. It does not prove that the iPhone works.
# Usage: macos-client.sh HOST:PORT USERS_FILE RESTART_COMMAND
set -uo pipefail
server="$1" users="$2" restart="$3"
work="$(mktemp -d)"
share="$work/share"
mkdir "$share"
failed=0 count=0

check() { # name, command...
    local name="$1"
    shift
    count=$((count + 1))
    # Not inside "if": there the shell would ignore set -e.
    ( set -e; "$@" ) > "$work/log" 2>&1
    local status=$?
    if [[ "$status" -eq 0 ]]; then
        echo "  ok    $name"
    else
        failed=$((failed + 1))
        echo "  FAIL  $name"
        tail -n 15 "$work/log" | sed 's/^/        /'
    fi
}

mounted() { mount | grep -F " on $(cd "$work" && pwd -P)/share (smbfs"; }
# macOS mounts a share only once, so the two users take turns. A new mount also proves that the
# answers come from the server and not from the cache of the client.
mount_as() {
    # After a restart of the server macOS may take the share off by itself, between the look and the umount.
    for _ in 1 2 3 4 5; do
        ! mounted || umount "$share" || { sleep 2; continue; }
        break
    done
    ! mounted || return 1
    mount_smbfs -N "//$(sed -n "$1p" "$users")@$server/NeroFS" "$share" && mounted
}
writable() { echo hello > "$share/hello.txt"; mount_as 2; [[ "$(cat "$share/hello.txt")" == hello ]]; mount_as 1; }
dialect() {
    smbutil statshares -m "$share"
    smbutil statshares -m "$share" | grep -E 'SMB_VERSION +SMB_3\.1\.1'
    smbutil statshares -m "$share" | grep -E 'ENCRYPTION_REQUIRED +TRUE|SMB_ENCRYPT.* +TRUE'
}
names() {
    mkdir "$share/names"
    local n names=('è già perché.txt' '👨‍👩‍👧‍👦 🇮🇹.jpg' '日本語.pdf' 'a:b?c*d"e<f>g|h\i.txt' ' leading' 'trailing.' '.hidden')
    for n in "${names[@]}"; do
        printf '%s' "$n" > "$share/names/$n"
    done
    mount_as 2
    for n in "${names[@]}"; do [[ "$(cat "$share/names/$n")" == "$n" ]]; done
    ls -la "$share/names"
    [[ "$(find "$share/names" -type f | wc -l)" -eq 7 ]]
}
metadata() {
    echo body > "$work/doc.txt"
    xattr -w com.apple.metadata:_kMDItemUserTags 'red tag' "$work/doc.txt"
    xattr -w com.apple.FinderInfo "$(printf 'TEXTttxt%024d' 0)" "$work/doc.txt" || true
    cp -p "$work/doc.txt" "$share/doc.txt"
    mv "$share/doc.txt" "$share/doc2.txt"
    mount_as 1
    xattr -l "$share/doc2.txt"
    [[ "$(xattr -p com.apple.metadata:_kMDItemUserTags "$share/doc2.txt")" == 'red tag' ]]
    ls -la "$share"
    [[ ! -e "$share/._doc2.txt" ]]
}
large() {
    dd if=/dev/urandom of="$work/big" bs=1048576 count=200 2>/dev/null
    time cp "$work/big" "$share/big"
    mount_as 2
    cmp "$work/big" "$share/big"
}
tree() {
    mkdir -p "$work/tree/a/b/c"
    for i in $(seq 60); do echo "$i" > "$work/tree/a/b/f$i"; done
    ditto "$work/tree" "$share/tree"
    mount_as 1
    diff -r "$work/tree" "$share/tree"
    mv "$share/tree/a" "$share/tree/z"
    diff -r "$work/tree/a" "$share/tree/z"
    rm -r "$share/tree"
    [[ ! -e "$share/tree" ]]
}
replace() {
    echo old > "$share/r"; echo new > "$share/r.tmp"; mv -f "$share/r.tmp" "$share/r"
    [[ "$(cat "$share/r")" == new ]]
}
space() { df -h "$share"; [[ "$(df -k "$share" | awk 'NR==2 {print $4}')" -gt 0 ]]; }
truncated_append() { printf abc > "$share/t"; printf def >> "$share/t"; [[ "$(cat "$share/t")" == abcdef ]]; }
survives_restart() {
    ( sleep 1; eval "$restart" ) &
    local status=0
    cp "$work/big" "$share/big2" || status=$?
    wait
    echo "cp ended with $status"
    mount_as 1
    # The copy may fail, but it must not claim success with a damaged file.
    if [[ "$status" -eq 0 ]]; then cmp "$work/big" "$share/big2"; fi
    cp "$work/big" "$share/big3"
    cmp "$work/big" "$share/big3"
}
refused() {
    mkdir "$work/no"
    ! mount_smbfs -N "//$(sed -n 1p "$users" | cut -d: -f1):wrong@$server/NeroFS" "$work/no" || return 1
    ! mount_smbfs -N "//guest:@$server/NeroFS" "$work/no" || return 1
}
no_listing() { ! smbutil view -N "//$(sed -n 1p "$users")@$server"; }

sw_vers
check 'wrong password and guest are refused' refused
check 'the server does not list its shares' no_listing
check 'mount the share' mount_as 1
check 'the share is writable, the other user sees the file' writable
check 'SMB 3.1.1, encrypted' dialect
check 'names with accents, emoji and special characters' names
check 'tags and Finder data, no ._ files' metadata
check 'free space' space
check 'replace and append' replace
check 'append' truncated_append
check '200 MiB file' large
check 'folder tree: copy, move, delete' tree
check 'a restart of the bridge during a copy' survives_restart
mounted
umount "$share"
echo "$count checks, $failed failed"
[[ "$failed" -eq 0 ]]
