#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Cuts the power while NeroFS is installed, upgraded, configured, started and backed up.

usage (as root, with Docker): blackout.py PACKAGE.deb NEWER_PACKAGE.deb PACKAGE.tar.gz [PART...]

The machine on trial is a container with systemd whose files lie on an ext4 of its own. A cut shuts that file
system down as it is on the disk at that moment, without writing its journal first: whatever nobody synced is
lost, and a file may be there with nothing in it. Then everything is killed and the machine starts again.
What the storage engine itself promises about files is tested elsewhere (crates/nerofs-vfs); this is about
everything around it.

Settings: IMAGE (built from blackout.Dockerfile), WORK, ROUNDS, SEED.
"""
import fcntl
import os
import random
import shlex
import struct
import subprocess
import sys
import tarfile
import time
from pathlib import Path

IMAGE = os.environ.get("IMAGE", "nerofs-blackout")
WORK = Path(os.environ.get("WORK", "/tmp/nerofs-blackout"))
ROUNDS = int(os.environ.get("ROUNDS", "6"))
MACHINE = "nerofs-blackout"
DISK, AT = WORK / "disk.img", WORK / "at"
EMPTY, READY = WORK / "empty.img", WORK / "ready.img"
ON_DISK = ("etc", "usr", "var", "root", "opt")
EXT4_IOC_SHUTDOWN = 0x8004587D
WITHOUT_ITS_JOURNAL = 2

INSTALL = "dpkg --force-confold -i /root/package.deb"
UPGRADE = "dpkg --force-confold -i /root/newer.deb"
START = "systemctl enable --now nerofs"
CONFIG = """config_version = 2
[admin]
socket = "/run/nerofs/admin.sock"
[[zone]]
name = "local"
trusted = true
cidrs = ["127.0.0.0/8"]
[[listener]]
name = "nfs-local"
protocol = "nfs"
address = "127.0.0.1"
port = 2049
zones = ["local"]
[[listener]]
name = "health"
protocol = "metrics"
address = "127.0.0.1"
port = 9464
zones = ["local"]
[[dataset]]
name = "main"
journal_dir = "/var/lib/nerofs/journal/main"
metadata_dir = "/var/lib/nerofs/metadata/main"
data_dir = "/var/lib/nerofs/data/main"
root_uid = 1000
root_gid = 1000
[[export]]
name = "share"
dataset = "main"
zones = ["local"]
"""

failures = 0


def run(*command, check=True, **options):
    return subprocess.run(command, check=check, capture_output=True, text=True, **options)


def inside(command, check=False):
    """Runs a command on the machine."""
    return run("docker", "exec", MACHINE, "sh", "-c", f"umask 022; {command}", check=check)


def result(text, good, why=""):
    global failures
    failures += not good
    print("ok    " if good else "FAILED", text, flush=True)
    if not good:
        print("       " + "\n       ".join(why.strip().splitlines()[-25:]), flush=True)


def mount():
    AT.mkdir(parents=True, exist_ok=True)
    run("mount", "-o", "loop", str(DISK), str(AT))


def power_off(cut=True):
    if cut:
        fd = os.open(AT, os.O_RDONLY)
        try:
            fcntl.ioctl(fd, EXT4_IOC_SHUTDOWN, struct.pack("I", WITHOUT_ITS_JOURNAL))
        finally:
            os.close(fd)
    else:
        inside("systemctl stop nerofs nerofs-console; sync")
    run("docker", "rm", "--force", MACHINE, check=False)
    for _ in range(100):
        if run("umount", str(AT), check=False).returncode == 0:
            return
        time.sleep(0.1)
    sys.exit(f"{AT} cannot be unmounted")


def power_on(wait=True):
    if not os.path.ismount(AT):
        mount()
    places = [word for name in ON_DISK for word in ("--volume", f"{AT}/{name}:/{name}")]
    run(
        "docker", "run", "--detach", "--name", MACHINE, "--privileged", "--cgroupns=private", "--network=none",
        "--hostname=blackout", "--tmpfs=/run", "--tmpfs=/tmp", *places, IMAGE,
    )
    if wait:
        # A failed unit makes this end with an error; what counts is checked afterwards.
        for _ in range(100):
            if inside("systemctl is-system-running --wait").stdout.strip() in ("running", "degraded"):
                return
            time.sleep(0.1)
        sys.exit("the machine does not start")


def back_to(image):
    """The disk as it was when `image` was kept, and the power on."""
    if os.path.ismount(AT):
        power_off(cut=False)
    run("cp", "--sparse=always", str(image), str(DISK))
    power_on()


def keep(image):
    power_off(cut=False)
    run("cp", "--sparse=always", str(DISK), str(image))
    power_on()


def cut_during(command, least, most):
    """Cuts the power between `least` and `most` seconds after the start of `command`.

    Returns what it had said until then, and whether it had ended.
    """
    child = subprocess.Popen(
        ["docker", "exec", MACHINE, "sh", "-c", f"umask 022; {command}"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    time.sleep(random.uniform(least, most))
    over = child.poll() is not None
    power_off()
    said = child.communicate()[0].splitlines()
    power_on()
    return said, over


def seconds(command, image):
    """How long a command takes when nobody cuts the power."""
    back_to(image)
    began = time.monotonic()
    inside(command)
    return time.monotonic() - began


def serves(patience=40):
    """Whether the server comes up by itself and every dataset accepts writes."""
    for _ in range(patience * 2):
        if inside("curl -sf http://127.0.0.1:9464/readyz").returncode == 0:
            return True
        time.sleep(0.5)
    return False


def why():
    return inside(
        "systemctl --failed --no-pager --plain --no-legend; systemctl is-enabled nerofs; ls -l /etc/nerofs /var/lib/nerofs;"
        " journalctl --boot --no-pager --output=cat --unit=nerofs --lines=12"
    ).stdout


def configure(text=CONFIG):
    """What the guide says: write the configuration, check it."""
    (AT / "root/nerofs.toml").write_text(text, encoding="utf-8")
    inside("cat /root/nerofs.toml > /etc/nerofs/nerofs.toml; sync", check=True)


def when(over):
    return "after its end" if over else "in the middle"


def damaged(archive):
    """The files of the package that are not on the machine as they are in the package."""
    bad = []
    with tarfile.open(archive) as files:
        for member in files:
            path = member.name.partition("/")[2]
            # The two packages differ only in BUILD-INFO.
            if member.isfile() and path and not path.startswith("etc/") and not path.endswith("/BUILD-INFO"):
                there = AT / path
                if not there.is_file() or there.read_bytes() != files.extractfile(member).read():
                    bad.append(f"{path} is not the one of the package")
    return bad


def prepare(package, newer, archive):
    WORK.mkdir(parents=True, exist_ok=True)
    if os.path.ismount(AT):
        power_off(cut=False)
    DISK.unlink(missing_ok=True)
    run("truncate", "--size=3G", str(DISK))
    run("mkfs.ext4", "-q", str(DISK))
    mount()
    # By a container of the image itself, so that links are not followed here.
    run(
        "docker", "run", "--rm", "--entrypoint=cp", "--volume", f"{AT}:/at", IMAGE,
        "-a", *(f"/{name}" for name in ON_DISK), "/at/",
    )
    for source, name in ((package, "package.deb"), (newer, "newer.deb"), (archive, "package.tar.gz")):
        run("cp", source, str(AT / "root" / name))
    power_on()
    keep(EMPTY)
    inside(INSTALL, check=True)
    configure()
    inside(START, check=True)
    if not serves():
        sys.exit("the server does not start even without a power cut\n" + why())
    keep(READY)


def part_install(archive):
    """The first installation, cut anywhere. The same command again must finish it."""
    whole = seconds(INSTALL, EMPTY)
    for i in range(ROUNDS):
        back_to(EMPTY)
        _, over = cut_during(INSTALL, 0, 1.3 * whole)
        again = inside(f"dpkg --configure -a; {INSTALL}")
        bad = damaged(archive)
        configure()
        inside(START)
        result(f"installation, cut {i + 1} {when(over)}: the second one finishes it", again.returncode == 0 and not bad and serves(),
               again.stderr + "\n".join(bad) + why())


def part_upgrade(archive):
    """An upgrade, cut anywhere. The server must come back alone, and the upgrade can be finished."""
    upgrade = f"{UPGRADE}; systemctl restart nerofs"
    whole = seconds(upgrade, READY)
    for i in range(ROUNDS):
        back_to(READY)
        _, over = cut_during(upgrade, 0, 1.3 * whole)
        alone = serves()
        text = "" if alone else why()
        again = inside(f"dpkg --configure -a; {upgrade}")
        bad = damaged(archive)
        result(f"upgrade, cut {i + 1} {when(over)}: the server comes back alone, and the upgrade can be finished",
               alone and again.returncode == 0 and not bad and serves(), text + again.stderr + "\n".join(bad) + why())


def part_archive(archive):
    """The installation without a package manager, as in the guide, cut after its last command."""
    guide = Path(__file__).resolve().parents[2] / "docs/OPERATIONS.md"
    section = guide.read_text(encoding="utf-8").split("### 3.2 ")[1].split("```sh\n")[1].split("```")[0]
    commands = section.replace("sudo ", "").replace("nerofs-*-linux-amd64.tar.gz", "/root/package.tar.gz")
    whole = seconds(f"cd /root; {commands}", EMPTY)
    for i in range(ROUNDS):
        back_to(EMPTY)
        said, _ = cut_during(f"set -e; cd /root; {commands}\necho done", 0.7 * whole, 2 * whole)
        if "done" not in said:
            result(f"archive, cut {i + 1}: before the end, so the person starts again", True)
            continue
        bad = [line for line in damaged(archive) if line.startswith(("usr/bin/nerofs-server", "usr/bin/nerofs ",
                                                                     "usr/sbin/nerofs-backup"))]
        configure()
        inside(START)
        result(f"archive, cut {i + 1} after its end: everything is there", not bad and serves(), "\n".join(bad) + why())


def part_first_start(_):
    """Switched on for the first time, cut from the first moment on. It must come up alone from then on."""
    for i in range(ROUNDS):
        back_to(EMPTY)
        inside(INSTALL, check=True)
        configure()
        said, _ = cut_during(f"{START} && echo enabled", 0.1, 4)
        if "enabled" not in said:
            inside(START)
        result(f"first start, cut {i + 1}" + (" after the command had ended" if "enabled" in said else ""), serves(), why())


def part_configuration(_):
    """A changed configuration, written the ways editors do, cut soon after the restart."""
    changed = CONFIG.replace('name = "share"', 'name = "other"')
    ways = {
        "in place": "cat /root/changed > /etc/nerofs/nerofs.toml",
        "as a new file": "cat /root/changed > /etc/nerofs/x && mv /etc/nerofs/x /etc/nerofs/nerofs.toml",
        "with sed": "sed -i 's/name = \"share\"/name = \"other\"/' /etc/nerofs/nerofs.toml",
    }
    for i in range(ROUNDS):
        for way, command in ways.items():
            back_to(READY)
            (AT / "root/changed").write_text(changed, encoding="utf-8")
            inside("sync")
            cut_during(f"{command}; systemctl restart nerofs", 0.1, 5)
            content = (AT / "etc/nerofs/nerofs.toml").read_text(encoding="utf-8", errors="replace")
            result(f"configuration written {way}, cut {i + 1}: the old or the new one, and the server is up",
                   content in (CONFIG, changed) and serves(), f"{len(content)} bytes\n" + why())


def part_key(_):
    """A root key made just before: without it the encrypted dataset would be lost."""
    encrypted = CONFIG.replace("root_gid = 1000", 'root_gid = 1000\nmode = "object"\nlocal_capacity_gib = 1\nkey_holder = "disk"') + (
        '[[key_holder]]\nname = "disk"\nkind = "local-file"\ndir = "/var/lib/nerofs/keys"\n'
        'kek_file = "/etc/nerofs/secrets/root.key"\n'
    )
    make = "install -d -o nerofs -m 0700 /etc/nerofs/secrets; cd /; runuser -u nerofs -- nerofs-server keygen --out /etc/nerofs/secrets/root.key"
    for i in range(ROUNDS):
        back_to(EMPTY)
        inside(INSTALL, check=True)
        configure(encrypted)
        said, _ = cut_during(f"{make} >/dev/null && echo made && {START}", 0.1, 4)
        if "made" not in said:
            inside("rm -rf /etc/nerofs/secrets; " + make)
        inside(START)
        result(f"root key, cut {i + 1}" + (" after it was made" if "made" in said else ""), serves(),
               inside("ls -l /etc/nerofs/secrets").stdout + why())


def part_backup(_):
    """Backups one after the other. What was called done is whole, and the server is up again."""
    back_to(READY)
    inside("mkdir -p /var/backups/n; sync")
    create = "nerofs-backup create --to /var/backups/n --service nerofs.service --drill --workdir /var/tmp"
    for i in range(ROUNDS):
        said, _ = cut_during(f"while {create} >/dev/null 2>&1; do ls -d /var/backups/n/nerofs-* | tail -n 1; done", 3, 25)
        up = serves()
        text = "" if up else why()
        # The tool takes what is a minute old for something that nobody works in.
        inside("touch -c -d '2 minutes ago' /var/tmp/nerofs-drill-* /var/backups/n/.nerofs-*; mkdir -p /var/lib/nerofs-backup")
        note = inside("nerofs-backup status --in /var/backups/n --max-age 26 --note /var/lib/nerofs-backup/status.json"
                      " 2>&1; cat /var/lib/nerofs-backup/status.json")
        lost = [backup for backup in said if f"{Path(backup).name}: passed" not in note.stdout]
        left = [line for line in note.stdout.splitlines() if "not a complete" in line]
        again = inside(create + " 2>&1")
        scratch = inside("ls -d /var/tmp/nerofs-drill-* /var/backups/n/.nerofs-2*").stdout
        result(f"backup, cut {i + 1}: up, none of {len(said)} lost, the next one works, nothing left behind",
               up and not lost and not left and again.returncode == 0 and not scratch,
               text + note.stdout + again.stdout + scratch)


def part_restore(_):
    """A restore, cut anywhere. The server must not serve half of it, and the restore can be done again."""
    back_to(READY)
    inside("systemctl stop nerofs; mkdir -p /var/backups/n; nerofs-backup create --to /var/backups/n", check=True)
    keep(WORK / "backup.img")
    away = "rm -rf /var/lib/nerofs/*/main /var/lib/nerofs/*/.main.restoring"
    restore = "nerofs-backup restore --from /var/backups/n/nerofs-*"
    whole = seconds(f"systemctl stop nerofs; {away}; {restore}", WORK / "backup.img")
    for i in range(ROUNDS):
        back_to(WORK / "backup.img")
        inside(f"systemctl stop nerofs; {away}; sync")
        said, _ = cut_during(f"{restore} >/dev/null 2>&1 && echo restored", 0, whole)
        alone = serves(8)
        text = why()
        if "restored" not in said:
            again = inside(f"systemctl stop nerofs; {away}; {restore} 2>&1; systemctl start nerofs")
            text += again.stdout
        result(f"restore, cut {i + 1}" + (" after its end" if "restored" in said else " in the middle"),
               (alone or "restored" not in said) and serves(), text + why())


def part_console(_):
    """The web page: its accounts and invitations, cut while they change."""
    back_to(READY)
    page = 'listen = "127.0.0.1:9443"\nhosts = ["nero.local"]\nnetworks = ["127.0.0.0/8"]\n'
    (AT / "etc/nerofs/console.toml").write_text(page, encoding="utf-8")
    inside("sync; systemctl enable --now nerofs-console; sync")
    invite = "runuser -u nerofs-console -- nerofs-console invite --role viewer --name p$i"
    for i in range(ROUNDS):
        said, _ = cut_during(f"cd /; i={i * 1000}; while {invite} >/dev/null && echo $i; do i=$((i+1)); done", 0.2, 5)
        up = False
        for _ in range(60):
            up = inside("curl -sk --resolve nero.local:9443:127.0.0.1 https://nero.local:9443/").returncode == 0
            if up:
                break
            time.sleep(0.5)
        empty = inside("find /var/lib/nerofs-console -name '*.json' -size 0").stdout
        kept = inside("cat /var/lib/nerofs-console/invitation-*.json").stdout
        lost = [name for name in said if f'"p{name}"' not in kept]
        result(f"web page, cut {i + 1}: up, and none of {len(said)} invitations lost", up and not empty and not lost,
               f"lost: {lost[:5]} empty: {empty}" + inside("journalctl -b --no-pager -o cat -u nerofs-console -n 8").stdout)


def part_bridge(_):
    """The installation of the SMB bridge, cut after it has said that it is installed."""
    empty = "find /etc/nerosmb /etc/systemd/system -type f -size 0 ! -path '*/new-users/*' ! -name spaces.lock"
    install = "nerofs-smb-bridge install --allow 192.168.1.0/24"
    full = seconds(install, READY)
    for i in range(ROUNDS):
        back_to(READY)
        # In turn while it runs, and up to some seconds after its end.
        said, _ = cut_during(install, *((0.02, full) if i % 2 == 0 else (full, full + 6)))
        installed = any(line.startswith("Installed") for line in said)
        bad = inside(empty).stdout if installed else ""
        again = inside("nerofs-smb-bridge install --allow 192.168.1.0/24 2>&1")
        still = inside(empty).stdout
        rules = inside("systemctl restart nerosmb-firewall 2>&1; nft list table inet nerosmb")
        result(f"bridge, cut {i + 1}" + (" after its end: its files are whole" if installed else ": the second run finishes it"),
               not bad and again.returncode == 0 and not still and rules.returncode == 0 and "kept" not in again.stdout,
               again.stdout[-200:] + "\nempty after the cut:\n" + bad + "still empty after a second run:\n" + still
               + "\n".join(line for line in again.stdout.splitlines() if "kept" in line) + rules.stdout[-300:])


def part_audit(_):
    """The record of who changed what goes on after a cut: whole, and without what is older than a moment."""
    back_to(READY)
    configure(CONFIG + '[audit]\ndatasets = ["main"]\n')
    inside("systemctl restart nerofs", check=True)
    serves()
    inside("nerofs quota on main --yes; sync", check=True)
    changes = "nerofs quota set main --user $i --files 9 >/dev/null && echo change $(date +%s) $i"
    heads = "journalctl --boot --unit=nerofs --output=cat | grep -o 'head=[0-9a-f:]*' | sed -n '1,2p;$p'"
    done = 0
    for i in range(ROUNDS):
        said, _ = cut_during(f"{heads}; i={done + 1}; while true; do {changes}; i=$((i + 1)); done", 2, 6)
        up = serves()
        told = [line.split()[1:] for line in said if line.startswith("change ") and len(line.split()) == 3]
        ends = [line.removeprefix("head=") for line in said if line.startswith("head=")]
        last = max((int(at) for at, _ in told), default=0)
        there = inside("nerofs audit list main --kind admin --count 1000000 --output json").stdout
        # What is told is written within a second.
        lost = [n for at, n in told if int(at) < last - 1 and f"user-{n} " not in there]
        checks = [inside(f"nerofs audit verify main --head {end} 2>&1") for end in ends]
        begins = inside("nerofs audit list main --kind record 2>&1").stdout
        result(f"record of changes, cut {i + 1}: up, whole, none of {len(told)} lost, and it says that it was cut",
               up and told and ends and not lost and all(c.returncode == 0 for c in checks)
               and "after a hard stop" in begins,
               f"lost: {lost[:9]}\n" + "".join(c.stdout for c in checks) + begins + ("" if up else why()))
        done += len(told) + 1


def part_boot(_):
    """The power comes and goes while the machine starts."""
    back_to(READY)
    for _ in range(ROUNDS * 2):
        cut_during("sleep 60", 0, 3)
    result(f"{ROUNDS * 2} cuts while the machine starts: up", serves(), why())


def part_late_network(_):
    """After a cut the router starts later than the server, so its address is not there yet."""
    back_to(READY)
    configure(CONFIG.replace('address = "127.0.0.1"\nport = 2049', 'address = "192.0.2.10"\nport = 2049'))
    power_off()
    power_on()
    early = serves(60)
    inside("ip address add 192.0.2.10/24 dev lo", check=True)
    result("the address comes a minute late: up by itself", not early and serves(70), why())


def main():
    if len(sys.argv) < 4 or os.geteuid() != 0:
        sys.exit(__doc__.split("\n\n")[1])
    package, newer, archive, *wanted = sys.argv[1:]
    parts = {name.removeprefix("part_"): f for name, f in globals().items() if name.startswith("part_")}
    if unknown := set(wanted) - set(parts):
        sys.exit(f"no such part: {shlex.join(unknown)}; there are {' '.join(parts)}")
    random.seed(int(os.environ.get("SEED", "1")))
    prepare(package, newer, archive)
    try:
        for name in wanted or parts:
            parts[name](archive)
    finally:
        if os.path.ismount(AT):
            power_off(cut=False)
    if failures:
        sys.exit(f"{failures} failed")


if __name__ == "__main__":
    main()
