#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Starts the machine that make-image.sh built, with its SSH on 127.0.0.1:2222 and SMB on 127.0.0.1:4450, and
# installs NeroFS and the bridge in it. DIR needs the private key as "key". Afterwards "DIR/ssh COMMAND"
# runs a command in the machine, and DIR/users has the two users.
# Usage: run-vm.sh DIR QEMU_ACCELERATOR
set -euo pipefail
dir="$(cd "$1" && pwd)"
initrd=()
[[ ! -e "$dir/initrd" ]] || initrd=(-initrd "$dir/initrd")
nohup qemu-system-x86_64 -accel "$2" -cpu max -smp 3 -m 3072 -display none \
    -kernel "$dir/vmlinuz" ${initrd[@]+"${initrd[@]}"} -append "root=/dev/vda rw console=ttyS0 net.ifnames=0" \
    -drive "file=$dir/disk.img,if=virtio,format=raw" -serial "file:$dir/serial.log" \
    -netdev user,id=n,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:4450-:445 \
    -device virtio-net-pci,netdev=n > "$dir/qemu.log" 2>&1 &
cat > "$dir/ssh" <<SSH
#!/bin/bash
exec ssh -q -i '$dir/key' -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 root@127.0.0.1 "\$@"
SSH
chmod +x "$dir/ssh"
for _ in $(seq 60); do "$dir/ssh" true && break; sleep 3; done
"$dir/ssh" /root/smb-bridge/test/server.sh /root/nerofs-server /root/nerofs.service /root/users 10.0.2.0/24
"$dir/ssh" cat /root/users > "$dir/users"
