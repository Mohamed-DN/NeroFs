#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
"""Starts the image that build-image.sh made, unchanged and with Secure Boot on, and uses it as a person would:
sets it up, saves a file over the network, cuts the machine off, and looks whether the file is still there.

It needs qemu-system-x86, ovmf, smbclient and e2fsprogs. "Cut off" means that QEMU is killed: what the machine had
handed to its disk stays, because this computer goes on running. It is not a power cut of a real disk.

usage: box_test.py IMAGE WORK_DIRECTORY
"""

import base64
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
PORT = 4450
UNIT = """[Unit]
After=multi-user.target
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'mkdir -p /run/nerotest && mount -o ro /dev/disk/by-label/NEROTEST /run/nerotest && exec bash /run/nerotest/guest.sh'
"""
results = []


def expect(what, good, detail=""):
    results.append(good)
    print(f"{'ok  ' if good else 'FAIL'} {what}{'' if good else f': {detail}'}", flush=True)


class Machine:
    def __init__(self, work, stage, files_disk=True):
        self.serial = work / f"serial-{stage}.log"
        self.serial.unlink(missing_ok=True)
        content = work / "guest"
        shutil.rmtree(content, ignore_errors=True)
        content.mkdir()
        shutil.copy(HERE / "guest.sh", content)
        (content / "stage").write_text(stage.split("-")[0])
        subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "NEROTEST", "-d", content, work / "test.img", "16M"], check=True)
        drives = [("system.qcow2", "qcow2", "SYSTEM"), ("copies.img", "raw", "COPIES"), ("test.img", "raw", "TEST")]
        if files_disk:
            drives.append(("files.img", "raw", "FILES"))
        credentials = {
            "systemd.extra-unit.nerotest.service": UNIT,
            "systemd.unit-dropin.multi-user.target": "[Unit]\nWants=nerotest.service\n",
        }
        command = [
            "qemu-system-x86_64", "-machine", "q35,smm=on", "-accel", "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg,thread=multi",
            "-cpu", "max", "-smp", "4", "-m", "3072", "-display", "none", "-serial", f"file:{self.serial}",
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-drive", "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
            "-drive", f"if=pflash,format=raw,unit=1,file={work / 'vars.fd'}",
            "-netdev", f"user,id=n,hostfwd=tcp:127.0.0.1:{PORT}-:445", "-device", "virtio-net-pci,netdev=n",
        ]
        for name, text in credentials.items():
            coded = base64.b64encode(text.encode()).decode()
            command += ["-smbios", f"type=11,value=io.systemd.credential.binary:{name}={coded}"]
        for i, (file, kind, serial) in enumerate(drives):
            command += ["-drive", f"if=none,id=d{i},file={work / file},format={kind}",
                        "-device", f"virtio-blk-pci,drive=d{i},serial={serial}" + (",bootindex=0" if i == 0 else "")]
        self.log = open(work / f"qemu-{stage}.log", "wb")
        self.process = subprocess.Popen(command, stdout=self.log, stderr=self.log)

    def answers(self, seconds=900):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            text = self.serial.read_text(errors="replace") if self.serial.exists() else ""
            if "@@ end true" in text:
                found = {}
                for line in text.splitlines():
                    if line.startswith("@@ "):
                        _, name, value = line.split(" ", 2)
                        try:
                            found[name] = json.loads(value)
                        except ValueError:
                            found[name] = {"unreadable": value}
                return found
            if self.process.poll() is not None:
                raise SystemExit(f"QEMU ended by itself, see {self.log.name}")
            time.sleep(1)
        raise SystemExit(f"no answer from the machine, see {self.serial}")

    def cut_off(self):
        self.process.send_signal(signal.SIGKILL)
        self.process.wait()


def smb(password, command, tries=1):
    for left in range(tries, 0, -1):
        done = subprocess.run(
            ["smbclient", "//127.0.0.1/NeroFS", "-p", str(PORT), "-m", "SMB3", "--client-protection=encrypt", "-U", f"telefono%{password}", "-c", command],
            capture_output=True, text=True)
        if done.returncode == 0 or left == 1:
            return done
        time.sleep(3)


def fingerprint(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest() if Path(path).exists() else None


def main():
    image, work = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    (work / "system.qcow2").unlink(missing_ok=True)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", image, "-F", "raw", work / "system.qcow2"], check=True)
    shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.ms.fd", work / "vars.fd")
    for name in ("files.img", "copies.img"):
        (work / name).unlink(missing_ok=True)
        with open(work / name, "wb") as f:
            f.truncate(3 * 1024**3)
    # The disk for the copies already holds something of the person's.
    old = work / "old"
    old.mkdir(exist_ok=True)
    (old / "thesis.txt").write_text("the only copy\n")
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "holiday", "-d", old, work / "copies.img"], check=True)

    machine = Machine(work, "first")
    a = machine.answers()
    expect("it starts with Secure Boot on", a["secure_boot"] == 1, a["secure_boot"])
    expect("nobody can sign in as root", a["root_login"] in ("L", "LK"), a["root_login"])
    expect("a new machine says that it is not set up", a["before"] == {"ready": False}, a["before"])
    held = {d["id"]: d["holds"] for d in a["disks"]["disks"]}
    expect("it tells the disks apart", held.items() >= {"virtio-SYSTEM": "system", "virtio-FILES": "nothing", "virtio-COPIES": "other"}.items(), held)
    expect("a disk with files is not erased unasked", a["refuse_full"].get("problem") == "disk_not_empty", a["refuse_full"])
    expect("the system's own disk is never erased", a["refuse_system"].get("problem") == "system_disk", a["refuse_system"])
    expect("files and copies need two disks", a["refuse_same"].get("problem") == "same_disk", a["refuse_same"])
    expect("after the refusals the disk is unchanged", a["untouched"] is True, a["untouched"])
    expect("it sets itself up", a["setup"] == {"address": "smb://nero.local/NeroFS", "copies": True}, a["setup"])
    expect("a second setup is refused", a["again"].get("problem") == "already_set_up", a["again"])
    expect("everything runs, with a proven first copy", a["check"] == {"ready": True, "problems": []}, a["check"])
    expect("no service failed", a["failed"].strip() == "", a["failed"])
    print("     listening:", a["listening"])
    password = a["device"].get("password", "")

    sent, back = work / "sent.bin", work / "back.bin"
    sent.write_bytes(os.urandom(48 * 1024 * 1024))
    done = smb(password, f"put {sent} photo.bin", tries=10)
    machine.cut_off()  # at once
    expect("a phone can save a file", done.returncode == 0, done.stdout + done.stderr)

    machine = Machine(work, "later-1")
    a = machine.answers()
    expect("after the cut it runs again by itself", a["check"] == {"ready": True, "problems": []}, a["check"])
    back.unlink(missing_ok=True)
    done = smb(password, f"get photo.bin {back}", tries=10)
    expect("the file saved just before the cut is whole", fingerprint(back) == fingerprint(sent), done.stdout + done.stderr)
    wrong = smb("wrong-password", "ls")
    expect("a wrong password gets nothing", wrong.returncode != 0 and "LOGON_FAILURE" in wrong.stdout + wrong.stderr, wrong.stdout + wrong.stderr)
    machine.cut_off()

    machine = Machine(work, "without", files_disk=False)
    a = machine.answers()
    expect("without the disk of the files it says so", "files_disk_missing" in a["check"].get("problems", []), a["check"])
    expect("... and starts no empty share in its place", a["files_active"] != "active" and a["written_beside"] == 0, a)
    machine.cut_off()

    machine = Machine(work, "later-2")
    a = machine.answers()
    back.unlink(missing_ok=True)
    done = smb(password, f"get photo.bin {back}", tries=10)
    expect("with the disk back, the file is there", fingerprint(back) == fingerprint(sent), done.stdout + done.stderr)
    machine.cut_off()

    print(f"{sum(results)} of {len(results)} checks passed")
    sys.exit(not all(results))


if __name__ == "__main__":
    main()
