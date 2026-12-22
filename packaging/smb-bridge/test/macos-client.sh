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
one="$work/one" two="$work/two"
mkdir "$one" "$two"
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

mount_as() { mount_smbfs -N "//$(sed -n "$1p" "$users")@$server/NeroFS" "$2"; }

mount_both() { mount_as 1 "$one" && mount_as 2 "$two"; }
writable() { echo hello > "$one/hello.txt" && [[ "$(cat "$two/hello.txt")" == hello ]]; }
dialect() {
    smbutil statshares -m "$one"
    smbutil statshares -m "$one" | grep -E 'SMB_VERSION +SMB_3\.1\.1'
    smbutil statshares -m "$one" | grep -E 'ENCRYPTION_REQUIRED +TRUE|SMB_ENCRYPT.* +TRUE'
}
names() {
    mkdir "$one/names"
    local n
    for n in 'è già perché.txt' '👨‍👩‍👧‍👦 🇮🇹.jpg' '日本語.pdf' 'a:b?c*d"e<f>g|h\i.txt' ' leading' 'trailing.' '.hidden'; do
        printf '%s' "$n" > "$one/names/$n"
        [[ "$(cat "$two/names/$n")" == "$n" ]]
    done
    ls -la "$two/names"
    [[ "$(find "$two/names" -type f | wc -l)" -eq 7 ]]
}
metadata() {
    echo body > "$work/doc.txt"
    xattr -w com.apple.metadata:_kMDItemUserTags 'red tag' "$work/doc.txt"
    xattr -w com.apple.FinderInfo "$(printf 'TEXTttxt%024d' 0)" "$work/doc.txt" || true
    cp -p "$work/doc.txt" "$one/doc.txt"
    mv "$one/doc.txt" "$one/doc2.txt"
    xattr -l "$two/doc2.txt"
    [[ "$(xattr -p com.apple.metadata:_kMDItemUserTags "$two/doc2.txt")" == 'red tag' ]]
    ls -la "$one"
    [[ ! -e "$one/._doc2.txt" ]]
}
large() {
    dd if=/dev/urandom of="$work/big" bs=1048576 count=200 2>/dev/null
    time cp "$work/big" "$one/big"
    cmp "$work/big" "$two/big"
}
tree() {
    mkdir -p "$work/tree/a/b/c"
    for i in $(seq 60); do echo "$i" > "$work/tree/a/b/f$i"; done
    ditto "$work/tree" "$one/tree"
    diff -r "$work/tree" "$two/tree"
    mv "$one/tree/a" "$one/tree/z"
    diff -r "$work/tree/a" "$two/tree/z"
    rm -r "$one/tree"
    [[ ! -e "$one/tree" ]]
}
replace() {
    echo old > "$one/r"; echo new > "$one/r.tmp"; mv -f "$one/r.tmp" "$one/r"
    [[ "$(cat "$one/r")" == new ]]
}
space() { df -h "$one"; [[ "$(df -k "$one" | awk 'NR==2 {print $4}')" -gt 0 ]]; }
truncated_append() { printf abc > "$one/t"; printf def >> "$one/t"; [[ "$(cat "$one/t")" == abcdef ]]; }
survives_restart() {
    ( sleep 1; eval "$restart" ) &
    cp "$work/big" "$one/big2"
    wait
    cmp "$work/big" "$one/big2"
}
remount() {
    umount "$one"; umount "$two"
    mount_both
    cmp "$work/big" "$one/big"
    [[ "$(xattr -p com.apple.metadata:_kMDItemUserTags "$one/doc2.txt")" == 'red tag' ]]
}
refused() {
    mkdir "$work/no"
    ! mount_smbfs -N "//$(sed -n 1p "$users" | cut -d: -f1):wrong@$server/NeroFS" "$work/no" || return 1
    ! mount_smbfs -N "//guest:@$server/NeroFS" "$work/no" || return 1
}

sw_vers
check 'wrong password and guest are refused' refused
check 'two users mount the share' mount_both
check 'the share is writable, the other user sees the file' writable
check 'SMB 3.1.1, encrypted' dialect
check 'names with accents, emoji and special characters' names
check 'tags and Finder data, no ._ files' metadata
check 'free space' space
check 'replace and append' replace
check 'append' truncated_append
check '200 MiB file' large
check 'folder tree: copy, move, delete' tree
check 'everything is there after a new mount' remount
check 'a copy survives a restart of the bridge' survives_restart
smbutil statshares -a
umount "$one" "$two"
echo "$count checks, $failed failed"
[[ "$failed" -eq 0 ]]
