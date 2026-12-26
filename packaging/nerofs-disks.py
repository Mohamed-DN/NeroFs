#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Asks the disks under the datasets whether they expect to fail (docs/OPERATIONS.md, section 5.15).

  nerofs-disks [--config FILE] [--state DIR] [--save]

It runs as root, because only root may ask a disk, and the server may not. It changes nothing on a disk. With
--save it leaves a note for the server, with numbers only, which becomes an alert, and remembers what it read.

A disk that says nothing bad is not called good: about a quarter of the disks that fail say nothing before. One
that does not answer, for example inside a virtual machine, is "unknown".

Exit status: 0 no disk warns, 3 one does, anything else: the check itself failed.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

CONFIG = Path("/etc/nerofs/nerofs.toml")
STATE = Path("/var/lib/nerofs-disks")
NOTE = "status.json"
HISTORY = "history.json"
SYS = Path("/sys")
MOUNTS = Path("/proc/self/mountinfo")
PARTS = ("journal_dir", "metadata_dir", "data_dir")
DATASET_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")

DAY = 86_400
# An error count that rose warns for so long. One that was there at the first look counts as risen then.
RECENT = 30 * DAY
# A disk that sleeps is not woken, unless nobody has heard of it for so long.
LET_SLEEP = 7 * DAY
# No clock is right that shows an earlier time than this program is old, and what is dated by it never warns.
EARLIEST = max(1_796_000_000, int(os.stat(__file__).st_mtime))
# What a disk said that is gone since is forgotten.
FORGET = 400 * DAY
# smartctl's exit status for a sleeping disk. No other answer without data has it.
ASLEEP = 192
PATIENCE = 60
MOST_DISKS = 256
# An answer has a few kilobytes.
MOST_OUTPUT = 4 << 20

WARNS, QUIET, UNKNOWN = "warns", "quiet", "unknown"

# What a virtual machine shows as a disk. Some of them always answer that all is well.
VIRTUAL = re.compile(
    r"\b(QEMU|VBOX|VirtualBox|VMware|Virtual|virtio|Msft|Xen|KVM|Bochs)\b|Amazon Elastic|PersistentDisk", re.I
)

# Counters of errors, by the number of the ATA attribute. These went before most failures in a large study.
COUNTERS = {
    5: ("replaced sectors", "sectors that it had to replace"),
    187: ("unread errors", "errors that it could not correct"),
    198: ("lost sectors", "sectors that it cannot read"),
}


class Failure(Exception):
    """The check cannot be done."""


def number(value):
    """A count from an answer, or None."""
    return value if type(value) is int and 0 <= value < 1 << 63 else None


def part(value, name):
    """The table `name` of a table from an answer."""
    inner = value.get(name) if isinstance(value, dict) else None
    return inner if isinstance(inner, dict) else {}


def clean(text):
    """A text from a disk, for a terminal."""
    text = text if isinstance(text, str) else ""
    return "".join(c if c.isascii() and c.isprintable() else "?" for c in text)[:80]


# --- Which disks -------------------------------------------------------------------------------------------------


def block(major, minor):
    link = SYS / "dev/block" / f"{major}:{minor}"
    return link.resolve() if link.exists() else None


def disks_below(device, deep=0):
    """The names of the disks that a block device lies on; None among them for one that cannot be found."""
    if device is None or deep > 16:
        return {None}
    if (device / "partition").exists():
        return disks_below(device.parent, deep + 1)
    slaves = device / "slaves"
    below = sorted(slaves.iterdir()) if slaves.is_dir() else []
    if below:
        return set().union(*(disks_below(s.resolve(), deep + 1) for s in below))
    backing = device / "loop/backing_file"
    if backing.exists():
        return disks_of(backing.read_text(encoding="utf-8", errors="surrogateescape").rstrip("\n"), deep + 1)
    return {device.name} if (device / "device").exists() else {None}


def unnamed(major, minor, deep):
    """The disks of a file system that has no block device of its own, such as btrfs."""
    for line in MOUNTS.read_text(encoding="utf-8", errors="surrogateescape").splitlines():
        fields = line.split(" ")
        if fields[2] != f"{major}:{minor}" or "-" not in fields:
            continue
        kind, source = fields[fields.index("-") + 1 :][:2]
        if kind != "btrfs" or not source.startswith("/dev/"):
            return {None}
        found = os.stat(source).st_rdev
        device = block(os.major(found), os.minor(found))
        for members in (SYS / "fs/btrfs").glob("*/devices"):
            all_of_them = [m.resolve() for m in members.iterdir()]
            if device in all_of_them:
                return set().union(*(disks_below(m, deep + 1) for m in all_of_them))
        return disks_below(device, deep + 1)
    return {None}


def disks_of(path, deep=0):
    """The names of the disks that hold a file or directory; None among them for what cannot be found."""
    try:
        device = os.stat(path).st_dev
        major, minor = os.major(device), os.minor(device)
        return unnamed(major, minor, deep) if major == 0 else disks_below(block(major, minor), deep)
    except (OSError, ValueError):
        return {None}


def read_datasets(path):
    """The datasets of a configuration, with their directories."""
    try:
        config = tomllib.loads(path.read_text(encoding="utf-8"))
        datasets = {d["name"]: [d[p] for p in PARTS] for d in config["dataset"]}
    except (OSError, ValueError, RecursionError) as e:
        raise Failure(f"{path}: {e}") from e
    except (KeyError, TypeError) as e:
        raise Failure(f"{path}: this is no configuration with datasets") from e
    for name, places in datasets.items():
        if not isinstance(name, str) or not DATASET_NAME.fullmatch(name):
            raise Failure(f"{path}: a dataset has no valid name")
        if not all(isinstance(p, str) and p.startswith("/") for p in places):
            raise Failure(f"{path}: the directories of {name} must be absolute paths")
    return datasets


# --- What a disk says --------------------------------------------------------------------------------------------


def ask(tool, name, wake):
    """The answer of smartctl for a disk; None without one, "asleep" for one that sleeps."""
    command = [tool, "--json=c", "--info", "--health", "--attributes"]
    # Only these have to spin up.
    if not wake and not name.startswith("nvme"):
        command.append(f"--nocheck=standby,{ASLEEP}")
    try:
        # A disk that hangs can keep even a killed process: the time limit of the unit is for that.
        done = subprocess.run(
            [*command, f"/dev/{name}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=PATIENCE,
            env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
            check=False,
        )
        answer = json.loads(done.stdout[:MOST_OUTPUT])
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
        return None
    if not isinstance(answer, dict):
        return None
    if done.returncode == ASLEEP and "smart_status" not in answer:
        return "asleep"
    return answer


def model_of(answer):
    names = (answer.get(k) for k in ("model_name", "scsi_model_name", "scsi_vendor", "scsi_product"))
    return clean(next((n for n in names if isinstance(n, str) and n), ""))


def signs_of(answer):
    """What an answer says: whether it is one at all, what is bad now, and the counters of errors."""
    now, counters = [], {}
    passed = part(answer, "smart_status").get("passed")
    if type(passed) is not bool:
        return False, [], {}
    nvme = part(answer, "nvme_smart_health_information_log")
    if nvme:
        # `passed` is false also for one that is only hot.
        warning = number(nvme.get("critical_warning"))
        if warning is None:
            return False, [], {}
        if warning & 0b0000_0001:
            now.append("it has used up nearly all of its spare memory")
        if warning & 0b0011_1100:
            now.append("it reports that it is failing")
        if (number(nvme.get("percentage_used")) or 0) >= 100:
            now.append("it has reached the end of the life that its maker planned")
        lost = number(nvme.get("media_errors"))
        if lost is not None:
            counters["lost blocks"] = lost
        return True, now, counters
    if not passed:
        now.append("it reports that it is failing")
    table = part(answer, "ata_smart_attributes").get("table")
    for row in table if isinstance(table, list) else []:
        if not isinstance(row, dict):
            continue
        which, raw = number(row.get("id")), number(part(row, "raw").get("value"))
        if which in COUNTERS and raw is not None:
            # Some makers keep other numbers in the upper bytes.
            counters[COUNTERS[which][0]] = raw & 0xFFFF_FFFF
        if which == 197 and raw is not None and raw & 0xFFFF_FFFF:
            now.append(f"it has {raw & 0xFFFF_FFFF} sectors that it cannot read at the moment")
    grown = number(answer.get("scsi_grown_defect_list"))
    if grown is not None:
        counters["replaced sectors"] = grown
    return True, now, counters


MEANINGS = {
    "lost blocks": "blocks that it could not read",
    **{name: meaning for name, meaning in COUNTERS.values()},
}


def judge(answer, before, now):
    """The new entry of a disk in the history, from its answer and the entry before."""
    is_answer, reasons, counters = signs_of(answer)
    old, rose = part(before, "counters"), dict(part(before, "rose"))
    if not is_answer:
        return {"state": UNKNOWN}
    read = number(before.get("read"))
    if read is not None and now - read >= RECENT:
        # Nobody looked for a month, or the clock was behind: what was new then has not been told for long enough.
        rose = {n: now if abs(read - (number(t) or 0)) < RECENT else t for n, t in rose.items()}
    for name, count in counters.items():
        if count > (number(old.get(name)) or 0):
            rose[name] = now
        when = number(rose.get(name))
        # A clock that was wrong must not make it warn for years.
        if count and when is not None and abs(now - when) < RECENT:
            reasons.append(f"it has counted {count} {MEANINGS[name]}, the last ones less than a month ago")
    state = WARNS if reasons else QUIET
    return {"state": state, "reasons": reasons, "counters": counters, "rose": rose, "read": now}


def silent(last, reason, model):
    """A disk that says nothing. One that warned until now has not become better."""
    if last and last["state"] == WARNS:
        return WARNS, [*last["reasons"], f"{reason} any more"], last["model"]
    return UNKNOWN, [reason], model


def look(tool, name, history, now):
    """Asks one disk. Returns its state, the reasons and its model, and writes the history."""
    # A disk that says nothing does not say either which one it is, and their names change at a start of the machine.
    recent = min(LET_SLEEP, time.clock_gettime(time.CLOCK_BOOTTIME))
    known = [h for h in history.values() if h["name"] == name and 0 <= now - h["read"] < recent]
    last = max(known, key=lambda h: h["read"], default=None)
    answer = ask(tool, name, wake=False)
    if answer == "asleep":
        if last:
            return last["state"], last["reasons"], f"{last['model']}, asleep".lstrip(", ")
        answer = ask(tool, name, wake=True)
    if not isinstance(answer, dict):
        return silent(last, "it does not answer", "")
    model = model_of(answer)
    if VIRTUAL.search(model):
        return UNKNOWN, ["it is a virtual disk; ask on the machine that has the real one"], model
    serial = answer.get("serial_number")
    key = f"{model}/{clean(serial)}" if isinstance(serial, str) and serial else f"/dev/{name}"
    entry = judge(answer, history.get(key, {}), now)
    if entry["state"] == UNKNOWN:
        return silent(last, "it says nothing about its health", model)
    history[key] = {**entry, "name": name, "model": model}
    return entry["state"], entry["reasons"], model


# --- What is kept ------------------------------------------------------------------------------------------------


def read_history(path, now):
    """What was read earlier. Without it, the first look starts anew."""
    try:
        disks = json.loads(path.read_text(encoding="utf-8"))["disks"]
        good = {}
        for key, h in disks.items():
            is_whole = (
                h["state"] in (WARNS, QUIET)
                and isinstance(h["name"], str)
                and isinstance(h["model"], str)
                and isinstance(h["reasons"], list)
                and all(isinstance(r, str) for r in h["reasons"])
                and number(h["read"]) is not None
            )
            if is_whole and now - h["read"] < FORGET:
                good[key] = h
        return good
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
        print(f"nerofs-disks: {path} cannot be used and is written anew: {type(e).__name__}", file=sys.stderr)
        return {}


def write_file(path, text, mode, group=None):
    """Replaces a file as a whole, so that no reader sees half of it."""
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with open(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            if group is not None:
                os.fchown(f.fileno(), -1, group)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.rename(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def count(names, found):
    """How many of the disks are in which state."""
    states = [found[n][0] if n is not None else UNKNOWN for n in names]
    return {state: states.count(state) for state in (WARNS, QUIET, UNKNOWN)}


def check(args, tool, now):
    if now < EARLIEST:
        raise Failure("the clock of this machine is behind; set it first (timedatectl shows it)")
    datasets = read_datasets(args.config)
    lies_on = {name: set().union(*map(disks_of, places)) for name, places in datasets.items()}
    names = sorted({n for disks in lies_on.values() for n in disks if n is not None})
    if len(names) > MOST_DISKS:
        raise Failure(f"more than {MOST_DISKS} disks")
    history = read_history(args.state / HISTORY, now)
    found = {
        n: look(tool, n, history, now) if tool else (UNKNOWN, ["the program smartctl is not there"], "") for n in names
    }
    for n in names:
        state, reasons, model = found[n]
        used = ", ".join(sorted(d for d, disks in lies_on.items() if n in disks))
        title = f"/dev/{n}" + (f" ({model})" if model else "")
        words = {WARNS: "WARNS", QUIET: "says nothing bad", UNKNOWN: "unknown"}[state]
        print(f"{title}, under {used}: {words}" + "".join(f"\n  - {r}" for r in reasons))
    for d, disks in lies_on.items():
        if None in disks:
            print(f"{d}: unknown: its disk cannot be found, for example with ZFS, a network drive or a container")
    if names and not tool:
        print("To ask the disks: sudo apt install --no-install-recommends smartmontools")
    if args.save:
        note = {"version": 1, "checked": now, "datasets": {d: count(disks, found) for d, disks in lies_on.items()}}
        write_file(args.state / HISTORY, json.dumps({"version": 1, "disks": history}) + "\n", 0o600)
        write_file(args.state / NOTE, json.dumps(note) + "\n", 0o640, group_of_server())
    return 3 if any(state == WARNS for state, _, _ in found.values()) else 0


def group_of_server():
    import grp

    try:
        return grp.getgrnam("nerofs").gr_gid
    except KeyError:
        return None


def main():
    parser = argparse.ArgumentParser(description="Asks the disks under the datasets whether they expect to fail.")
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--state", type=Path, default=STATE, help="directory of the note and of what was read earlier")
    parser.add_argument("--save", action="store_true", help="write both; the timer does it")
    args = parser.parse_args()
    try:
        tool = shutil.which("smartctl", path="/usr/sbin:/usr/bin:/sbin:/bin")
        return check(args, tool, int(time.time()))
    except (Failure, OSError) as e:
        print(f"nerofs-disks: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
