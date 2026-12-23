#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Power-cut harness (plan/phase-1/WP-1.6.md section 4, rulings R-1.6-3 and R-1.6-4).
#
# Runs the VFS SIGKILL loop (vfs::tests::real) in power-cut mode: the journal, the metadata
# engine and the data plane each live on their own ext4 file system on a dm-flakey device over
# a loop file. The test stops its child (SIGSTOP); each cut then suspends the three devices
# (--nolockfs, in an order chosen by the cut number), loads drop_writes tables and resumes them,
# and the test SIGKILLs its child; the restore unmounts the three file systems
# (their dirty page cache goes to devices that drop it), loads the normal tables and mounts
# again, so the stores hold exactly what reached the devices before the cut.
#
# With --error-writes it runs T-K3 instead (plan/phase-2/WP-2.5b.md section 10.3, B-P2-06): the
# named device fails every write with an I/O error, while its reads work, until the test
# lets it recover. A run counts only if the kernel log shows an error on that device.
#
# Usage (root, Linux):
#   NEROFS_VFS_TEST_BIN=<nerofs-vfs lib test binary> tools/crash/power-cut.sh BACKING_DIR ITERATIONS [SEED]
#   NEROFS_VFS_TEST_BIN=<...> tools/crash/power-cut.sh --error-writes journal|meta|data BACKING_DIR RUNS [SEED]
#   NEROFS_JOURNAL_TEST_BIN=<nerofs-journal lib test binary> tools/crash/power-cut.sh --error-writes journal BACKING_DIR RUNS [SEED]
#
# BACKING_DIR holds the loop files, the mount points and the helper scripts. SEED is a
# decimal u64 (default: the test's own). Optional environment:
#   NEROFS_PC_PREFIX     device name prefix (default nerofs-pc; devices <prefix>-journal, ...)
#   NEROFS_PC_DATA_FS    file system of the data device: ext4 (default) or xfs
#   NEROFS_PC_SIZE_MIB   size of each loop file in MiB (default 2048; sparse)
#   NEROFS_PC_KEEP_IMAGES=1  keep the loop files after the run (after a failure they hold the dataset)
# Every other NEROFS_VFS_KILL_* variable (for example NEROFS_VFS_KILL_EPOCH) is passed through.
# Everything the script creates is removed on exit, also after a failure or a signal.
set -euo pipefail

die() {
    echo "power-cut: $*" >&2
    exit 2
}

usage() {
    sed -n '/^# Usage/,/^# Everything/p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

error_dev=
if [[ ${1:-} == --error-writes ]]; then
    error_dev=${2:-}
    [[ $error_dev == journal || $error_dev == meta || $error_dev == data ]] || usage
    shift 2
fi
[[ $# -ge 2 && $# -le 3 ]] || usage
backing_arg=$1
iterations=$2
seed=${3:-}
if ! [[ $iterations =~ ^[0-9]+$ ]] || ((10#$iterations == 0)); then
    die "ITERATIONS must be a decimal number above 0"
fi
[[ -z $seed || $seed =~ ^[0-9]+$ ]] || die "SEED must be a decimal number"
[[ $(uname -s) == Linux ]] || die "Linux only"
((EUID == 0)) || die "must run as root (dmsetup, losetup, mount)"
bin=${NEROFS_VFS_TEST_BIN:-}
test_name=vfs::tests::real::sigkill_then_recover_keeps_every_acknowledged_operation
if [[ -n $error_dev ]]; then
    test_name=vfs::tests::real::error_writes_latch_then_recover_keeps_every_acknowledged_operation
    if [[ -n ${NEROFS_JOURNAL_TEST_BIN:-} ]]; then
        [[ -z $bin ]] || die "set NEROFS_VFS_TEST_BIN or NEROFS_JOURNAL_TEST_BIN, not both"
        [[ $error_dev == journal ]] || die "NEROFS_JOURNAL_TEST_BIN covers only the journal device"
        bin=$NEROFS_JOURNAL_TEST_BIN
        test_name=tests::error_writes::error_writes_latch_the_journal_and_lose_nothing_acknowledged
    fi
fi
[[ -n $bin && -x $bin ]] || die "NEROFS_VFS_TEST_BIN must name the prebuilt nerofs-vfs test binary"
bin=$(realpath "$bin")
if [[ -n $error_dev ]]; then
    # A filter that matches nothing passes with 0 tests.
    listed=$("$bin" "$test_name" --exact --list) || die "$bin does not list its tests"
    grep -qxF "$test_name: test" <<<"$listed" || die "$bin has no test $test_name"
fi
prefix=${NEROFS_PC_PREFIX:-nerofs-pc}
[[ $prefix =~ ^[A-Za-z0-9_.-]+$ ]] || die "NEROFS_PC_PREFIX may hold only letters, digits, '_', '.', '-'"
data_fs=${NEROFS_PC_DATA_FS:-ext4}
[[ $data_fs == ext4 || $data_fs == xfs ]] || die "NEROFS_PC_DATA_FS must be ext4 or xfs"
size_mib=${NEROFS_PC_SIZE_MIB:-2048}
if ! [[ $size_mib =~ ^[0-9]+$ ]] || ((size_mib < 64)); then
    die "NEROFS_PC_SIZE_MIB must be a number of at least 64"
fi

for tool in dmsetup losetup mkfs.ext4 blockdev mount umount mountpoint realpath truncate setsid; do
    command -v "$tool" >/dev/null || die "missing tool: $tool"
done
if [[ -n $error_dev ]]; then
    for tool in dmesg e2fsck; do
        command -v "$tool" >/dev/null || die "missing tool: $tool"
    done
fi
targets=$(dmsetup targets)
if ! grep -q '^flakey' <<<"$targets"; then
    modprobe dm_flakey || die "the dm-flakey target is not available"
fi

stores=(journal meta data)
mkdir -p "$backing_arg"
backing=$(realpath "$backing_arg")
# The helpers are run as `bash <path>` through `sh -c`: keep the path free of characters a shell
# would interpret.
[[ $backing =~ ^[A-Za-z0-9_./-]+$ ]] || die "BACKING_DIR may hold only letters, digits, '_', '.', '/', '-'"

# Refuse before touching anything if a name or a mount point is already in use.
for s in "${stores[@]}"; do
    if dmsetup info "$prefix-$s" >/dev/null 2>&1; then
        die "device $prefix-$s already exists; remove it or set NEROFS_PC_PREFIX"
    fi
    if mountpoint -q "$backing/mnt/$s" 2>/dev/null; then
        die "$backing/mnt/$s is already a mount point"
    fi
done

created_devs=()
loops=()
test_pid=
# shellcheck disable=SC2317 # invoked by the EXIT trap
cleanup() {
    local status=$?
    set +e
    trap - EXIT INT TERM
    if [[ -n $test_pid ]] && kill -0 "$test_pid" 2>/dev/null; then
        # The test runs in its own process group (setsid): this also reaches its child and a
        # cut or restore helper that may be running.
        kill -TERM -- "-$test_pid" 2>/dev/null
        sleep 1
        kill -KILL -- "-$test_pid" 2>/dev/null
        wait "$test_pid" 2>/dev/null
    fi
    # A failed cut may leave a device suspended, and an unmount would then hang.
    for d in "${created_devs[@]}"; do
        dmsetup resume "$d" 2>/dev/null
    done
    for s in "${stores[@]}"; do
        local mnt=$backing/mnt/$s
        if mountpoint -q "$mnt" 2>/dev/null; then
            # Children of a killed test may still hold files there.
            command -v fuser >/dev/null && fuser -km "$mnt" >/dev/null 2>&1
            umount "$mnt" 2>/dev/null || { sleep 1; umount "$mnt" || umount -l "$mnt"; }
        fi
    done
    for d in "${created_devs[@]}"; do
        dmsetup remove --retry "$d" || echo "power-cut: could not remove device $d" >&2
    done
    for l in "${loops[@]}"; do
        losetup -d "$l" || echo "power-cut: could not detach $l" >&2
    done
    rm -f "$backing/cut.sh" "$backing/restore.sh" "$backing/inject.sh" "$backing/check.sh" \
        "$backing/recover.sh" "$backing/remount.sh" "$backing/injected.log" \
        "$backing/replayed.log"
    if [[ ${NEROFS_PC_KEEP_IMAGES:-0} != 1 ]]; then
        for s in "${stores[@]}"; do
            rm -f "$backing/$prefix-$s.img"
        done
    fi
    rmdir "$backing/mnt/journal" "$backing/mnt/meta" "$backing/mnt/data" "$backing/mnt" 2>/dev/null
    echo "power-cut: torn down (exit status $status)" >&2
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

declare -A up_table drop_table error_table
for s in "${stores[@]}"; do
    img=$backing/$prefix-$s.img
    rm -f "$img"
    truncate -s "${size_mib}M" "$img"
    loop=$(losetup --find --show "$img")
    loops+=("$loop")
    sectors=$(blockdev --getsz "$loop")
    # Up forever; down forever with every write dropped (the xfstests flakey tables).
    up_table[$s]="0 $sectors flakey $loop 0 180 0"
    drop_table[$s]="0 $sectors flakey $loop 0 0 180 1 drop_writes"
    # Down forever with every write, flushes included, failed with EIO; reads are passed on.
    error_table[$s]="0 $sectors flakey $loop 0 0 180 1 error_writes"
    dmsetup create "$prefix-$s" --table "${up_table[$s]}"
    created_devs+=("$prefix-$s")
    if [[ $s == data && $data_fs == xfs ]]; then
        mkfs.xfs -q -f "/dev/mapper/$prefix-$s"
    else
        mkfs.ext4 -q -F -E lazy_itable_init=0,lazy_journal_init=0 "/dev/mapper/$prefix-$s"
    fi
    mkdir -p "$backing/mnt/$s"
    mount "/dev/mapper/$prefix-$s" "$backing/mnt/$s"
done

# The helpers the test runs as `bash <helper>` (both have the device names and tables written in).
{
    echo '#!/usr/bin/env bash'
    echo '# Power cut: all three devices start dropping writes (R-1.6-3). The suspend (and resume)'
    echo '# order is one of the six orders of the devices, chosen by the cut number'
    echo '# (NEROFS_VFS_CUT_INDEX), so every order of "one device stops before the others" is tried.'
    echo 'set -euo pipefail'
    printf 'devs=(%q %q %q)\n' "$prefix-journal" "$prefix-meta" "$prefix-data"
    printf 'drop=(%q %q %q)\n' "${drop_table[journal]}" "${drop_table[meta]}" "${drop_table[data]}"
    cat <<'EOF'
# On a failure, resume every device: a device left suspended would hang the stopped child's
# reaping and every later unmount. A drop table that was already loaded becomes active, which
# is harmless: the test fails anyway.
on_exit() {
    local status=$? d
    if ((status != 0)); then
        for d in "${devs[@]}"; do
            dmsetup resume "$d" || true
        done
    fi
}
trap on_exit EXIT
orders=("0 1 2" "0 2 1" "1 0 2" "1 2 0" "2 0 1" "2 1 0")
index=${NEROFS_VFS_CUT_INDEX:-0}
[[ $index =~ ^[0-9]+$ ]] || { echo "NEROFS_VFS_CUT_INDEX must be a decimal number" >&2; exit 2; }
read -r -a order <<<"${orders[$((10#$index % 6))]}"
for i in "${order[@]}"; do
    dmsetup suspend --nolockfs "${devs[$i]}"
done
for i in 0 1 2; do
    dmsetup load "${devs[$i]}" --table "${drop[$i]}"
done
for i in "${order[@]}"; do
    dmsetup resume "${devs[$i]}"
done
EOF
} >"$backing/cut.sh"
{
    echo '#!/usr/bin/env bash'
    echo '# Restore: unmount with writes still dropped, normal tables, mount again.'
    cat <<'EOF'
set -euo pipefail
unmount() {
    local i
    for i in $(seq 50); do
        umount "$1" && return 0
        sleep 0.1
    done
    umount "$1"
}
EOF
    for s in "${stores[@]}"; do
        printf 'unmount %q\n' "$backing/mnt/$s"
    done
    for s in "${stores[@]}"; do
        # Drop the block device's own cache too, while writes are still dropped.
        printf 'blockdev --flushbufs %q\n' "/dev/mapper/$prefix-$s"
        printf 'dmsetup suspend %q\n' "$prefix-$s"
        printf 'dmsetup load %q --table %q\n' "$prefix-$s" "${up_table[$s]}"
        printf 'dmsetup resume %q\n' "$prefix-$s"
    done
    for s in "${stores[@]}"; do
        printf 'mount %q %q\n' "/dev/mapper/$prefix-$s" "$backing/mnt/$s"
    done
} >"$backing/restore.sh"
chmod 0755 "$backing/cut.sh" "$backing/restore.sh"

# The helpers of --error-writes. The test passes the number of the run, unique in one invocation
# of this script, in NEROFS_TK3_RUN.
write_error_helpers() {
    local dev=$prefix-$error_dev minor kernel_name marker s
    minor=$(dmsetup info -c --noheadings -o minor "$dev")
    minor=${minor//[[:space:]]/}
    [[ $minor =~ ^[0-9]+$ ]] || die "cannot find the minor number of $dev"
    kernel_name=dm-$minor
    marker="nerofs-power-cut $$ $(date +%s): error_writes on $kernel_name, run"
    switch_table() {
        # --nolockfs: freezing the file system would first write out what the errors must hit, and
        # would hang on one that has already failed. A device left suspended would hang the test.
        printf 'trap %q EXIT\n' "dmsetup resume $dev || true"
        printf 'dmsetup suspend --nolockfs %q\n' "$dev"
        printf 'dmsetup load %q --table %q\n' "$dev" "$1"
        printf 'dmsetup resume %q\n' "$dev"
        printf 'trap - EXIT\n'
        printf 'dmsetup table %q | grep -q %q\n' "$dev" "$2"
    }
    {
        echo '#!/usr/bin/env bash'
        echo '# From here on every write to the device fails.'
        echo 'set -euo pipefail'
        # shellcheck disable=SC2016 # expanded by the script written here, when it runs
        printf 'echo %q"${NEROFS_TK3_RUN:?}." >/dev/kmsg\n' "$marker "
        switch_table "${error_table[$error_dev]}" 'error_writes'
    } >"$backing/inject.sh"
    {
        echo '#!/usr/bin/env bash'
        echo '# Was an error injected since inject.sh of this run? 0: yes, 3: the log shows none.'
        echo 'set -euo pipefail'
        # shellcheck disable=SC2016 # expanded by the script written here, when it runs
        printf 'marker=%q"${NEROFS_TK3_RUN:?}."\n' "$marker "
        printf 'name=%q\nresults=%q\n' "$kernel_name" "$backing/injected.log"
        cat <<'EOF'
for _ in $(seq 20); do
    log=$(dmesg)
    # A marker that the ring buffer has lost is no evidence either.
    if [[ $log == *"$marker"* ]]; then
        lines=$(grep -E "(^|[^[:alnum:]-])$name([^0-9]|\$)" <<<"${log##*"$marker"}" |
            grep -Ei 'error|abort|lost' || true)
        if [[ -n $lines ]]; then
            echo "$NEROFS_TK3_RUN" >>"$results"
            head -n 3 <<<"$lines"
            exit 0
        fi
    fi
    sleep 0.1
done
echo "run $NEROFS_TK3_RUN: no error on $name in the kernel log" >&2
exit 3
EOF
    } >"$backing/check.sh"
    {
        echo '#!/usr/bin/env bash'
        echo '# The device works again; the file system stays mounted, as failed as it is.'
        echo 'set -euo pipefail'
        switch_table "${up_table[$error_dev]}" 'flakey .* 0 180 0'
    } >"$backing/recover.sh"
    {
        echo '#!/usr/bin/env bash'
        echo '# Unmount all three (this drops their page cache), check, mount again. The test has'
        echo '# closed its files.'
        # The unmount function of restore.sh.
        sed -n '/^set -euo/,/^}/p' "$backing/restore.sh"
        printf 'replayed=%q\n' "$backing/replayed.log"
        cat <<'EOF'
# Exit status 1 of e2fsck: errors were corrected, such as the error flag the failed writes set.
# One state it leaves to the administrator: ext4 gave up its journal in the last step of the unmount
# (jbd2_journal_destroy), after ext4_put_super had looked whether it was given up, and so cleared
# the recovery flag. The journal then holds what the failed writes did not bring to its place, so it
# must be replayed; a plain mount would discard it. Anything else that -p refuses fails the run.
check_ext4() {
    local out status=0
    out=$(e2fsck -p "$1" 2>&1) || status=$?
    ((status > 1)) || return 0
    printf '%s\n' "$out" >&2
    [[ $out == *"needs_recovery flag is clear, but journal has data"* ]] || return "$status"
    status=0
    out=$(e2fsck -fy "$1" 2>&1) || status=$?
    printf '%s\n' "$out" >&2
    ((status <= 1)) || return "$status"
    e2fsck -fn "$1" >&2
    printf 'run %s, %s:\n%s\n' "$NEROFS_TK3_RUN" "$1" "$out" >>"$replayed"
}
EOF
        for s in "${stores[@]}"; do
            printf 'unmount %q\n' "$backing/mnt/$s"
            printf 'blockdev --flushbufs %q\n' "/dev/mapper/$prefix-$s"
            # XFS recovers its log at the mount and has no error flag.
            if [[ $s != data || $data_fs != xfs ]]; then
                printf 'check_ext4 %q\n' "/dev/mapper/$prefix-$s"
            fi
            printf 'mount %q %q\n' "/dev/mapper/$prefix-$s" "$backing/mnt/$s"
        done
    } >"$backing/remount.sh"
    chmod 0755 "$backing"/{inject,check,recover,remount}.sh
    : >"$backing/injected.log"
    : >"$backing/replayed.log"
}

echo "power-cut: devices ${created_devs[*]} on ${loops[*]}, ${size_mib} MiB each, under $backing"
if [[ -n $error_dev ]]; then
    write_error_helpers
    echo "power-cut: $iterations error_writes runs on $error_dev${seed:+, seed $seed}; test binary $bin"
else
    echo "power-cut: $iterations cuts${seed:+, seed $seed}; test binary $bin"
fi
started=$(date +%s)
cd /
export NEROFS_VFS_KILL_JOURNAL_DIR=$backing/mnt/journal
export NEROFS_VFS_KILL_META_DIR=$backing/mnt/meta
export NEROFS_VFS_KILL_DATA_DIR=$backing/mnt/data
if [[ -n $error_dev ]]; then
    export NEROFS_TK3_DEVICE=$error_dev
    export NEROFS_TK3_RUNS=$iterations
    if [[ -n $seed ]]; then
        export NEROFS_TK3_SEED=$seed
    fi
    export NEROFS_TK3_INJECT_CMD="bash $backing/inject.sh"
    export NEROFS_TK3_CHECK_CMD="bash $backing/check.sh"
    export NEROFS_TK3_RECOVER_CMD="bash $backing/recover.sh"
    export NEROFS_TK3_REMOUNT_CMD="bash $backing/remount.sh"
else
    export NEROFS_VFS_KILL_ITERS=$iterations
    if [[ -n $seed ]]; then
        export NEROFS_VFS_KILL_SEED=$seed
    fi
    export NEROFS_VFS_CUT_CMD="bash $backing/cut.sh"
    export NEROFS_VFS_RESTORE_CMD="bash $backing/restore.sh"
fi
setsid "$bin" "$test_name" --exact --nocapture --test-threads=1 &
test_pid=$!
status=0
wait "$test_pid" || status=$?
test_pid=
echo "power-cut: test exit status $status after $(($(date +%s) - started)) s"
if [[ -n $error_dev ]]; then
    # Not left to the test alone: a run without an injected error proves nothing.
    injected=$(sort -un "$backing/injected.log" | wc -l)
    echo "power-cut: $injected runs with an error injected on $error_dev"
    if [[ -s $backing/replayed.log ]]; then
        echo "power-cut: ext4 journals replayed by e2fsck -fy, because -p refused:"
        cat "$backing/replayed.log"
    fi
    if ((status == 0 && injected < 10#$iterations)); then
        echo "power-cut: fewer than the $iterations runs asked for" >&2
        status=1
    fi
fi
exit "$status"
