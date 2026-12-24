#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Saves photos and a video over a slow line in the ways Apple's programs do it.
# Usage: macos-save.sh SERVER_PORT USERS_FILE FOLDER_WITH_PICTURES LABEL [COMMAND_AFTER_THE_FIRST_PHOTO...]
set -uo pipefail
port="$1" users="$2" media="$3" label="$4"
shift 4
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
log="$work/messages"
python3 "$here/slow-line.py" 4454 "$port" "$log" --rtt 60 &
line=$!
sleep 1
now() { python3 -c 'import time; print(time.time())'; }
step() { # name, command...
    local name="$1" from to status=hangs n
    shift
    from="$(now)"
    rm -f "$work/done"
    ( "$@" > "$work/out" 2>&1; echo $? > "$work/done" ) &
    for ((n = 0; n < 300; n++)); do [[ ! -s "$work/done" ]] || { status="exit $(cat "$work/done")"; break; }; sleep 0.2; done
    to="$(now)"
    awk -v from="$from" -v to="$to" -v name="$label: $name" -v status="$status" '
        $1 >= from && $1 <= to { n[$2]++; b[$2] += $3 }
        END { printf "%-40s %6.1f s %5d requests %8.2f MB sent  %s\n", name, to - from, n["c"], b["c"] / 1e6, status }
    ' "$log"
    [[ "$status" == "exit 0" ]] || head -n 4 "$work/out"
}
cat > "$work/save.swift" <<'S'
import Foundation
// A coordinated copy through a temporary item, as a file provider or a document picker does it.
let from = URL(fileURLWithPath: CommandLine.arguments[1]), to = URL(fileURLWithPath: CommandLine.arguments[2])
var failed: Error?, outer: NSError?
NSFileCoordinator().coordinate(writingItemAt: to, options: .forReplacing, error: &outer) { url in
    do {
        FileManager.default.createFile(atPath: url.path, contents: nil)
        try FileManager.default.removeItem(at: url)
        try FileManager.default.copyItem(at: from, to: url)
        let h = try FileHandle(forWritingTo: url)
        guard fcntl(h.fileDescriptor, F_FULLFSYNC) == 0 else { throw POSIXError(.EIO) }
        try h.close()
        try Data(contentsOf: from).write(to: url.appendingPathExtension("atomic"), options: .atomic)
    } catch { failed = error }
}
if let e = failed ?? outer { print(e); exit(1) }
S
swiftc -o "$work/save" "$work/save.swift" 2>&1 | grep error:
mkdir "$work/share"
mount_smbfs -N "//$(sed -n 1p "$users")@127.0.0.1:4454/NeroFS" "$work/share"
to="$work/share/save-$label"
step 'new folder' mkdir "$to"
photo="$media/IMG_1.JPG"
xattr -w com.apple.FinderInfo "$(printf 'JPEGogle%024d' 0)" "$photo"; xattr -w com.apple.metadata:_kMDItemUserTags tag "$photo"; head -c 3000 /dev/urandom > "$photo/..namedfork/rsrc"
step 'photo with cp' cp -p "$photo" "$to/cp.jpg"
[[ $# -eq 0 ]] || "$@"
step 'photo as a coordinated save' "$work/save" "$photo" "$to/coordinated.jpg"
step 'the same name again' "$work/save" "$photo" "$to/coordinated.jpg"
step 'video as a coordinated save' "$work/save" "$media/IMG_6.MOV" "$to/video.mov"
step 'photo with Finder' osascript -e "with timeout of 55 seconds" -e "tell application \"Finder\" to duplicate (POSIX file \"$photo\" as alias) to (POSIX file \"$to\" as alias)" -e "end timeout"
step 'compare' cmp "$photo" "$to/coordinated.jpg"
step 'names' ls -la "$to"
cat "$work/out"
step 'umount' umount "$work/share"
{ kill "$line"; } 2>/dev/null
exit 0
