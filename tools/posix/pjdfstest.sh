#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Runs pjdfstest over an NFSv3 loopback mount of nerofs-server and, as a control, over the same
# mount of the Linux kernel NFS server on ext4 or whatever holds <work dir>. See README.md.
#
#   sudo bash tools/posix/pjdfstest.sh <nerofs-server binary> <pjdfstest checkout> <empty work dir>
#
# Needs root, autoconf/automake, nfs-common and nfs-kernel-server. It mounts only below the work
# directory, and exports it to 127.0.0.1 only.
set -euo pipefail

(( $# == 3 )) || { echo "usage: pjdfstest.sh <nerofs-server> <pjdfstest checkout> <work dir>"; exit 2; }
(( EUID == 0 )) || { echo "pjdfstest.sh: needs root"; exit 2; }
server="$(realpath "$1")"
suite="$(realpath "$2")"
mkdir -p "$3"
work="$(realpath "$3")"
[[ -z "$(ls -A "$work")" ]] || { echo "pjdfstest.sh: $work is not empty"; exit 2; }
port=20490
server_pid=""

cleanup() {
    set +e
    umount -f "$work/mnt/nerofs" 2>/dev/null
    umount -f "$work/mnt/control" 2>/dev/null
    exportfs -u "127.0.0.1:$work/export" 2>/dev/null
    [[ -n "$server_pid" ]] && kill "$server_pid" 2>/dev/null
}
trap cleanup EXIT

# The suite as it is, and a copy that never needs the node types that NeroFS refuses over NFSv3
# (MKNOD, R-MB2-17). In the first one, one refused mkfifo makes the next twenty checks on that name
# fail and could hide a real bug among them; in the second one nothing depends on a refused node:
# the loops skip those types, single uses become regular files, and the tests about the types
# themselves are left out.
(cd "$suite" && autoreconf -ifs >/dev/null 2>&1 && ./configure >/dev/null && make pjdfstest >/dev/null)
for variant in full supported; do
    mkdir -p "$work/suite/$variant"
    cp -R "$suite/tests" "$suite/pjdfstest" "$work/suite/$variant/"
done
cc -Wall -Wextra -Werror -shared -fPIC -o "$work/suite/refuse-mknod.so" \
    "$(dirname "$0")/refuse-mknod.c" -ldl
# A failed check that the suite marks TODO does not say what it got. Make it say so, or the
# classifier could compare only its number.
for variant in full supported; do
    sed -i "/^expect()/,/^}/s/echo \"not ok \${ntest} # TODO \${todomsg}\"/echo \"not ok \${ntest} - tried '\$*', expected \${e}, got \${r} # TODO \${todomsg}\"/" \
        "$work/suite/$variant/tests/misc.sh"
    grep -q "got \${r} # TODO" "$work/suite/$variant/tests/misc.sh"
done
tests="$work/suite/supported/tests"
rm -r "$tests/mkfifo" "$tests/mknod" "$tests/open/17.t" "$tests/open/24.t"
find "$tests" -name '*.t' -exec sed -i -E \
    -e '/^[[:space:]]*for type[0-9]* in /s/ (fifo|block|char|socket)\b//g' \
    -e '/^expect /s/ mkfifo / create /' \
    -e '/^expect /s/ mknod ([^ ]+) [bc] ([0-7]+) [0-9]+ [0-9]+/ create \1 \2/' \
    -e '/^expect /s/ bind ([^ ]+)/ create \1 0644/' \
    -e 's/^expect (fifo|block|char|socket) lstat /expect regular lstat /' {} +

mkdir -p "$work"/{store,export,mnt/nerofs,mnt/control,tap}
chmod 755 "$work" "$work/export"

cat > "$work/nerofs.toml" <<EOF
config_version = 2
[[zone]]
name = "lan"
trusted = true
cidrs = ["127.0.0.0/8"]
[[dataset]]
name = "tank"
journal_dir = "$work/store/j"
metadata_dir = "$work/store/m"
data_dir = "$work/store/d"
[[export]]
name = "tank"
dataset = "tank"
zones = ["lan"]
root_squash = false
[[listener]]
name = "nfs"
protocol = "nfs"
address = "127.0.0.1"
port = $port
zones = ["lan"]
EOF
"$server" serve --config "$work/nerofs.toml" 2> "$work/tap/nerofs-server.log" &
server_pid=$!
for _ in $(seq 100); do
    grep -q 'nerofs-server ready' "$work/tap/nerofs-server.log" && break
    kill -0 "$server_pid" || { cat "$work/tap/nerofs-server.log"; exit 1; }
    sleep 0.1
done
mount -t nfs -o "vers=3,proto=tcp,nolock,port=$port,mountport=$port,mountproto=tcp" \
    127.0.0.1:/tank "$work/mnt/nerofs"

exportfs -o rw,no_root_squash,no_subtree_check,sync,insecure "127.0.0.1:$work/export"
# noac: with cached attributes, a stat just after a chown can still show the old group here.
mount -t nfs -o vers=3,proto=tcp,nolock,noac "127.0.0.1:$work/export" "$work/mnt/control"

# The third target, `refusing`, is the control mount with a pjdfstest that cannot create fifos,
# devices and sockets: it shows what the rest of the full suite answers after such a refusal.
# One TAP file per test file; the checks of a file run in a directory of their own.
run_suite() {
    local target="$1" variant="$2" mount="$1" preload="" tests file rel
    if [[ "$target" == refusing ]]; then
        mount=control
        preload="$work/suite/refuse-mknod.so"
    fi
    tests="$work/suite/$variant/tests"
    while IFS= read -r file; do
        rel="${file#"$tests/"}"
        mkdir -p "$work/mnt/$mount/$target-$variant/${rel%.t}" "$work/tap/$target-$variant/${rel%/*}"
        (cd "$work/mnt/$mount/$target-$variant/${rel%.t}" && LD_PRELOAD="$preload" timeout 600 sh "$file") \
            > "$work/tap/$target-$variant/$rel.tap" 2> "$work/tap/$target-$variant/$rel.err" ||
            echo "exit status $?" >> "$work/tap/$target-$variant/$rel.err"
    done < <(find "$tests" -name '*.t' | sort)
    echo "$target-$variant: done"
}
pids=()
for run in "nerofs full" "nerofs supported" "control full" "control supported" "refusing full"; do
    run_suite "${run% *}" "${run#* }" &
    pids+=("$!")
done
for pid in "${pids[@]}"; do
    wait "$pid"
done
kill -0 "$server_pid" || { echo "nerofs-server died during the run"; tail "$work/tap/nerofs-server.log"; exit 1; }
umount "$work/mnt/nerofs" "$work/mnt/control"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=""
echo "TAP files: $work/tap"
