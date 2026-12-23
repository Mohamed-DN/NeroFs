# The ready-made system

> Status: **Experimental**, not published. This is the first piece of `plan/EASY-INSTALL.md`. It has no guide in the browser yet, so
> it is of use only to people who work on it.
>
> **NeroFS is beta software and files are not encrypted on the disk. Never keep the only copy of your data in it.**

One disk image with Debian 13, NeroFS and the [SMB bridge](SMB_BRIDGE.md), x86_64, for UEFI with Secure Boot on. It is meant for a virtual machine
or a PC of its own, with two more disks: one for the files, one for the copies.

## Build and test

```sh
sudo apt install debootstrap dosfstools mtools e2fsprogs fdisk qemu-system-x86 qemu-utils ovmf smbclient
sudo packaging/box/build-image.sh nerofs_*_amd64.deb nero.img
packaging/box/test/box_test.py nero.img work
```

The package comes from `packaging/build-package.sh` ([OPERATIONS.md](OPERATIONS.md#2-get-a-package)). The test starts the image unchanged; the
hypervisor hands the test to systemd, so the image needs no way in for it.

## What is in it

- **No way to sign in:** root is locked, there is no other account, no SSH and no terminal service for the network.
- **Firewall:** only SMB (445), finding `nero.local` (mDNS), DHCP and ICMP come in. Samba admits only the network that the machine had at the setup.
- **Updates:** security updates of the distribution install themselves. NeroFS does not update itself. A new kernel is used after the next restart, which nobody is told about yet.
- **Boot:** the signed shim, GRUB and kernel of the distribution.

## `nero-box`

The guide will call it. Every answer is JSON.

| Command | What it does |
|---|---|
| `nero-box disks` | The disks, with what they hold: `nothing`, `system`, `nero` or `other` |
| `nero-box setup --files DISK --copies DISK [--erase DISK]` | Prepares both disks, NeroFS, the sharing and the nightly copy, and makes the first copy with its drill. `--no-copies` instead of `--copies` does without |
| `nero-box add-device NAME` | A user name and password for one phone or computer |
| `nero-box check` | What is wrong, as a list of codes |

- `setup` looks at both disks before it touches one. A disk that is not empty is refused unless `--erase` names it. The disk of the system and disks of
  a NeroFS are refused always. What failed halfway goes on when it is run again.
- The disks are found by their partition id, so they may change places. Without the disk of the files the machine starts, says so, and NeroFS stays off:
  no empty share appears in its place.

## What was checked

On 2026-12-23 `box_test.py` passed 19 of 19 checks, among them: Secure Boot on; disks told apart and nothing erased unasked; setup with a first proven
copy; a file saved over SMB, the machine killed at once, and the file whole after the restart; without the disk of the files no empty share;
with the disk back, the file again.

What this does **not** show:

- The image was built with **Ubuntu 26.04** (`SUITE=resolute`), because the Debian servers could not be reached there. The one with Debian 13, which is
  the default, has **never been built or started**.
- It ran only in QEMU without KVM, never on Proxmox or on a real PC. The NeroFS package in it was built from commit 88d69a4.
- "Killed" means that the QEMU process was ended. What it had handed to the computer below was kept, so this is **not** a power cut.
- No CI runs it yet, and nobody has reviewed it.

## Not done

- No page and no code on the screen: the setup can only be started from inside, which nobody can reach without the test's trick.
- Every nightly copy is complete and none is deleted: the disk for the copies fills, and `check` then reports `copies_old`.
- The network is fixed at the setup. In another network the files are out of reach.
- A PC with one disk only; arm64; the USB stick; NeroNet.
