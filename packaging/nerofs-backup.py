#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Offline backup and restore of NeroFS datasets (docs/OPERATIONS.md).

A dataset is its journal, metadata and data directories together; none of them is usable alone.
This tool copies the three while the server is stopped, so they belong to the same moment.

  nerofs-backup create  --to DIR [--config FILE] [--service UNIT] [--other-disk]
                        [--drill] [--workdir DIR] [--server PATH] [--owner USER] [--orders FILE]
  nerofs-backup status  --in DIR [--max-age HOURS] [--metrics FILE] [--note FILE]
  nerofs-backup verify  --from BACKUP [--manifest-sha256 SUM]
  nerofs-backup drill   --from BACKUP [--workdir DIR] [--server PATH] [--owner USER] [--manifest-sha256 SUM]
                        [--keys DIR]
  nerofs-backup restore --from BACKUP [--config FILE] [--dataset NAME] [--owner USER] [--manifest-sha256 SUM]
                        [--original-is-gone] [--server PATH] [--keys DIR] [--orders FILE]

create   writes a new directory below DIR. With --service it stops that systemd unit first and
         starts it again afterwards, also when the backup fails. With --drill it then runs the drill
         on the new backup. --other-disk refuses a DIR on the system disk or on the disk of a
         dataset, for example because the backup disk is not mounted. A dataset that cannot be read,
         or that has settings this tool does not know, is left out, and the command fails after
         it saved the others. So is an encrypted one without a good copy of its keys on another disk
         than this backup. An S3 store is never used: what only the bucket has is not in the backup, and the
         drill then fails.
status   says when the last backup was made and when one last passed its drill, and fails when the
         newest backup, or the newest one that passed, is older than --max-age.
verify   checks every archive against the checksums in the backup, and that it holds only what a dataset
         can hold.
drill    restores into a scratch directory and runs `nerofs-server verify-copy` on it: every dataset
         must open, and every file in the metadata must have its data, also those that only a snapshot
         still has. The result is noted in the
         backup, for status. It fails when a dataset of the saved configuration is not in the backup.
restore  fills the dataset directories named in the configuration. They must be missing or empty:
         this tool never deletes or overwrites a dataset. An encrypted one gets its keys back too.

A backup also holds the record of the orders from NeroNet (--orders), if there is one: which spaces of the
dataset NeroNet made. restore puts it back where there is none.

No backup holds a key. An encrypted dataset opens with three things: the backup, the copy of its keys
in copy_dir (or in --keys, if that disk is somewhere else now), and the root key, which no NeroFS program
copies. Its drill counts only once `nerofs-server key-copy check` has shown that the root key is
kept in another place too.

The checksums in a backup find damage. They do not say who made the backup: whoever can change it can
change them too. create prints the SHA-256 of the manifest; keep it somewhere else and give it back with
--manifest-sha256, and a backup that was changed or exchanged since then is refused.
"""

import argparse
import contextlib
import datetime
import errno
import fcntl
import hashlib
import json
import os
import pwd
import re
import resource
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from pathlib import Path

FORMAT = 1
MANIFEST = "manifest.json"
PROOF = "drill-passed.json"
NAME = "nerofs-%Y%m%dT%H%M%SZ"
CONFIG_COPY = "nerofs.toml"
# What packaging/spaces/nerofs-spaces knows of its spaces, and its name in a backup.
ORDERS = Path("/var/lib/nerofs-orders/orders.json")
ORDERS_COPY = "neronet-orders.json"
MOST_ORDERS = 16 << 20
# In the metadata directory: which keys a restored dataset still has to get. nerofs-server knows it.
RESTORING = "restore-unfinished"
# Also what an interrupted first start left, keystore.unused-<id>.
KEYSTORE = "keystore"
METADATA_FILE = "metadata.redb"
HANDLE_KEYS = "nfs-handle-keys"
# Not every Python build exports the constant; the value is the same on every Linux architecture.
F_OFD_SETLK = getattr(fcntl, "F_OFD_SETLK", 37)
# Free space to leave on a disk that a copy is written to.
RESERVE = 64 << 20
# Bounds on what an archive may make this tool do. A dataset is three directories deep and has no long
# names; the memory is enough for the list of holes of a file in about 15 million pieces.
DEEPEST = 32
LONGEST_HEADER = 1 << 20
MEMORY = 2 << 30
BLOCK = 4096
# Seconds. nerofs-server gives up on the disk of the key copies after one minute.
KEY_COPY_PATIENCE = 90
# What nerofs-server accepts as the name of a dataset. It is also the start of a file name in the backup.
DATASET_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
SHA256 = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[0-9a-f]{32}")
# metadata last: while it is missing, a restore is visibly unfinished.
PARTS = ("journal", "data", "metadata")
# Every key this tool knows how to handle. A dataset with any other key may keep part of its state
# elsewhere, so it is refused, not half saved.
DATASET_KEYS = {
    "name", "journal_dir", "metadata_dir", "data_dir", "root_uid", "root_gid", "root_mode",
    "profile", "mode", "encryption", "key_holder", "s3", "allow_unencrypted_s3", "local_capacity_gib", "chunking",
    "gc_interval_secs", "gc_grace_secs", "drain_interval_secs",
}
# Tables of a dataset. They say what a running server does by itself, so a drill needs none of them.
DATASET_TABLES = {"many_changes", "scrub", "snapshots"}


class Failure(Exception):
    """A problem the operator has to solve; printed without a traceback."""


STOP_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)


def stop(*_):
    """Ends the program through its cleanup code, which a second signal must not interrupt."""
    for s in STOP_SIGNALS:
        signal.signal(s, signal.SIG_IGN)
    sys.exit(1)


def show(text):
    """Prints a line. A closed terminal or pipe must never stop a backup half way."""
    try:
        print(text, flush=True)
    except OSError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def say(text):
    show(f"nerofs-backup: {text}")


def read_config(path, checksum=None):
    """Reads a configuration; with a checksum, only if the file still has it."""
    try:
        content = path.read_bytes()
        config = tomllib.loads(content.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        raise Failure(f"{path}: {e}") from e
    if checksum is not None and hashlib.sha256(content).hexdigest() != checksum:
        raise Failure(f"{path}: changed after it was checked")
    if config.get("config_version") != 2:
        raise Failure(f"{path}: this tool reads config_version 2 only")
    return config


def load_config(path, checksum=None):
    """Reads the datasets of a configuration; with a checksum, only if the file still has it."""
    config = read_config(path, checksum)
    datasets = config.get("dataset", [])
    if not datasets:
        raise Failure(f"{path}: no [[dataset]] is configured")
    if not isinstance(datasets, list) or not all(isinstance(d, dict) for d in datasets):
        raise Failure(f"{path}: dataset must be a list of tables, [[dataset]]")
    names = set()
    for d in datasets:
        name = d.get("name")
        if not isinstance(name, str) or not DATASET_NAME.fullmatch(name):
            raise Failure(
                f"{path}: {name!r} is not a valid dataset name (1 to 32 characters of [a-z0-9_-], "
                "starting with a letter)"
            )
        if name in names:
            raise Failure(f"{path}: the dataset name \"{name}\" is used twice")
        names.add(name)
        for part in PARTS:
            directory = d.get(f"{part}_dir")
            if not isinstance(directory, str) or not os.path.isabs(directory):
                raise Failure(f"{path}: dataset \"{name}\": {part}_dir must be an absolute path")
        for key, value in d.items():
            if key in DATASET_KEYS and not isinstance(value, (str, int)):
                raise Failure(f"{path}: dataset \"{name}\": {key} must be a text or a whole number")
            if key in DATASET_TABLES and not isinstance(value, dict):
                raise Failure(f"{path}: dataset \"{name}\": {key} must be a table")
    return datasets


def is_object(dataset):
    return dataset.get("mode", "native") == "object"


def is_encrypted(dataset):
    # In object mode it is on unless it is switched off.
    return dataset.get("encryption", is_object(dataset)) is not False


def key_holder(path, dataset, checksum=None, place=None):
    """The key holder of an encrypted dataset, and where the copy of its keys is: `place`, or else its copy_dir."""
    holders = read_config(path, checksum).get("key_holder", [])
    named = [
        h for h in (holders if isinstance(holders, list) else [])
        if isinstance(h, dict) and h.get("name") == dataset.get("key_holder")
    ]
    start = f"{path}: dataset \"{dataset['name']}\" is encrypted, and"
    if len(named) != 1:
        raise Failure(f"{start} its key_holder is not in this file")
    holder = named[0]
    if holder.get("kind") != "local-file":
        raise Failure(f"{start} its keys are in another key service, which this tool cannot back up or restore")
    if place is None and "copy_dir" not in holder:
        raise Failure(
            f"{start} its keys have no copy: name a copy_dir on another disk (docs/OPERATIONS.md, section 6.2)"
        )
    for key in ("dir", "kek_file", "copy_dir"):
        value = holder.get(key, "/" if key == "copy_dir" else None)
        if not isinstance(value, str) or not os.path.isabs(value):
            raise Failure(f"{path}: key_holder \"{holder['name']}\": {key} must be an absolute path")
    return holder, holder["copy_dir"] if place is None else os.path.abspath(place)


def check_supported(path, dataset):
    """A dataset with other settings may keep a part of itself where this tool does not look."""
    unknown = set(dataset) - DATASET_KEYS - DATASET_TABLES
    if dataset.get("mode", "native") not in ("native", "object"):
        unknown.add("mode")
    if is_encrypted(dataset) and not (is_object(dataset) and dataset.get("encryption", True) is True):
        unknown.add("encryption")
    unknown = sorted(unknown)
    if unknown:
        raise Failure(
            f"{path}: dataset \"{dataset['name']}\" uses {', '.join(unknown)}, which this tool "
            "cannot back up or restore completely"
        )


def need_space(directory, size, what):
    free = shutil.disk_usage(directory).free
    if free < size + RESERVE:
        raise Failure(
            f"{directory}: {what} needs about {(size + RESERVE) >> 20} MiB, but only {free >> 20} MiB are free"
        )


def same_disk(a, b):
    """Whether two paths are on one file system; btrfs subvolumes of one disk count as one."""
    if os.stat(a).st_dev == os.stat(b).st_dev:
        return True
    sources = [
        subprocess.run(
            ["findmnt", "--noheadings", "--first-only", "--output", "SOURCE", "--target", str(path)],
            capture_output=True, text=True, check=False,
        ).stdout.strip().split("[")[0]
        for path in (a, b)
    ]
    return sources[0].startswith("/dev/") and sources[0] == sources[1]


def not_in_a_dataset(mode):
    """Why a file of this type and mode is not part of a dataset, or None.

    The server makes regular files and directories, 0600 and 0700. The symbolic links, devices and
    set-user-ID bits of its clients are rows in the metadata, never files on the disk. Only a
    directory may have a set-group-ID bit: it inherits that from a directory the operator made.
    """
    if not stat.S_ISREG(mode) and not stat.S_ISDIR(mode):
        return "it is neither a regular file nor a directory"
    if mode & (stat.S_ISUID | (stat.S_ISGID if stat.S_ISREG(mode) else 0)):
        return "it has a set-user-ID or set-group-ID bit"
    return None


def only_way_of(uid, path):
    """Whether nobody but root and that user can change where a path leads, or what is in the directory there."""
    for place, step in way_to(path):
        status = os.stat(place)
        if status.st_uid not in (0, uid):
            return False
        if status.st_mode & 0o022:
            # In a directory such as /tmp nobody can replace what belongs to these two.
            sticky = status.st_mode & stat.S_ISVTX and step is not None
            if not sticky or os.lstat(os.path.join(place, step)).st_uid not in (0, uid):
                return False
    return True


@contextlib.contextmanager
def dataset_directory(path, server_user):
    """Opens a directory of a dataset. Yields a path to exactly that directory, for this process and what it
    starts, and the user to read it as.

    Whoever may change the way to it could lead root elsewhere, for example with a symbolic link. So it is read with
    the rights of its owner, or of the user of the server if somebody else has a hand in the way.
    """
    # The way that way_to() looks at: behind a link, ".." could lead elsewhere.
    path = os.path.abspath(path)
    place = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        reader = None
        if os.geteuid() == 0:
            status = os.fstat(place)
            reader = (status.st_uid, status.st_gid)
            if not only_way_of(status.st_uid, path):
                reader = owner_ids(server_user)
        yield f"/proc/self/fd/{place}", reader
    finally:
        os.close(place)


def archive_size(directory):
    """About how large the archive of a directory gets; the server may be changing it meanwhile.

    Refuses what a restore would refuse, and what this user cannot read, so that it is noticed now.
    """
    size = 0
    lost_and_found = os.path.join(directory, "lost+found")
    pending = [directory]
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    if entry.path == lost_and_found:
                        continue
                    with contextlib.suppress(FileNotFoundError):
                        # Holes take no room in the archive; each entry has a header.
                        status = entry.stat(follow_symlinks=False)
                        size += status.st_blocks * 512 + 1024
                        reason = not_in_a_dataset(status.st_mode)
                        # tar leaves sockets out.
                        if reason is not None and not stat.S_ISSOCK(status.st_mode):
                            raise Failure(f"{entry.path} does not belong in a dataset: {reason}")
                        if reason is None and not os.access(entry.path, os.R_OK) and os.path.lexists(entry.path):
                            raise Failure(f"{entry.path} cannot be read by the user of the server")
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(entry.path)
        except FileNotFoundError:
            if not os.path.isdir(directory):
                raise
    return size


@contextlib.contextmanager
def dataset_lock(dataset):
    """Holds the metadata file's lock, so no server can have the dataset open or open it.

    redb locks byte ranges of the file with open-file-description locks; a write lock on the whole
    file conflicts with every one of them.
    """
    path = Path(dataset["metadata_dir"]) / METADATA_FILE
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise Failure(f"dataset \"{dataset['name']}\": cannot open {path}: {e.strerror}") from e
    try:
        whole_file = struct.pack("hhqqi4x", fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0)
        try:
            fcntl.fcntl(fd, F_OFD_SETLK, whole_file)
        except (BlockingIOError, PermissionError) as e:
            raise Failure(
                f"dataset \"{dataset['name']}\" is open in a running server; stop it first or use --service"
            ) from e
        yield
    finally:
        os.close(fd)


def sha256_copy(source, sink=None):
    digest, size = hashlib.sha256(), 0
    while chunk := source.read(1 << 20):
        digest.update(chunk)
        size += len(chunk)
        if sink is not None:
            sink.write(chunk)
    return digest.hexdigest(), size


def archive(directory, server_user, target, leave_out=()):
    """Archives a directory, keeping holes in sparse files, and returns its checksum and size."""
    command = ["tar", "--create", "--sparse", "--numeric-owner", "--exclude=./lost+found", *leave_out, "--file=-", "."]
    with (
        open(target, "xb") as sink,
        dataset_directory(directory, server_user) as (place, reader),
        subprocess.Popen(command, stdout=subprocess.PIPE, **run_as(reader) | {"cwd": place}) as tar,
    ):
        checksum, size = sha256_copy(tar.stdout, sink)
        # tar exits with 1 when a file changed while it was read: nothing may change here.
        if tar.wait() != 0:
            raise Failure(f"cannot archive {directory}: tar exited with status {tar.returncode}")
        sink.flush()
        os.fsync(sink.fileno())
    return {"file": target.name, "sha256": checksum, "bytes": size}


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def package_version():
    try:
        query = subprocess.run(
            ["dpkg-query", "--show", "--showformat=${Version}", "nerofs"],
            capture_output=True, text=True, check=False,
        )
    except FileNotFoundError:
        return None
    return query.stdout if query.returncode == 0 else None


def unit_state(unit):
    properties = subprocess.run(
        ["systemctl", "show", "--property=LoadState,ActiveState,Job", unit],
        capture_output=True, text=True, check=False,
    ).stdout
    return dict(line.split("=", 1) for line in properties.splitlines())


def has_job(state):
    """Whether systemd has a start or stop of the unit in its queue."""
    return state.get("Job", "0") not in ("", "0")


@contextlib.contextmanager
def stopped_service(unit):
    """Stops a running unit and starts it again afterwards, whatever happened in between.

    Yields a list that receives a message if the unit does not start again: that must not cost
    the operator the finished backup, so it is reported after the backup is in place.
    """
    problems = []
    if unit is None:
        yield problems
        return
    state = unit_state(unit)
    if state.get("LoadState") != "loaded":
        raise Failure(f"{unit}: no such systemd unit")
    # Anything but these two is running or about to run (a crashed server waits in "activating").
    # So does one with a waiting job, for example while the machine starts.
    restart = state["ActiveState"] not in ("inactive", "failed") or has_job(state)
    # If this tool is killed, nerofs-backup.service finds this file and starts the unit again.
    runtime = os.environ.get("RUNTIME_DIRECTORY")
    stopped = Path(runtime) / "stopped" if runtime else None
    try:
        if restart:
            say(f"stopping {unit}")
            if stopped is not None:
                stopped.touch()
            if subprocess.run(["systemctl", "stop", unit], check=False).returncode != 0:
                raise Failure(f"cannot stop {unit}")
        yield problems
    finally:
        if restart:
            # Nothing may come before the start or interrupt it: not a hang-up, not a full pipe.
            handlers = {s: signal.signal(s, signal.SIG_IGN) for s in STOP_SIGNALS}
            # Earlier starts count against the unit's start limit; this one must not be refused for it.
            subprocess.run(["systemctl", "reset-failed", unit], check=False)
            # Never waits for the start: while nerofs-backup.service is being stopped, systemd starts
            # the server only after this program has ended.
            started = subprocess.run(["systemctl", "start", "--no-block", unit], check=False).returncode == 0
            say(f"starting {unit}")
            for _ in range(10):
                if not has_job(unit_state(unit)):
                    break
                time.sleep(0.5)
            # The unit counts as started before the datasets are open; a server that can open none
            # ends at once. One that serves only some of them says so in its log and in /readyz.
            time.sleep(3)
            state = unit_state(unit)
            running = state.get("ActiveState") == "active" or has_job(state)
            if started and stopped is not None:
                stopped.unlink(missing_ok=True)
            for s, handler in handlers.items():
                signal.signal(s, handler)
            if not started or not running:
                problems.append(f"{unit} did not start again: check 'systemctl status {unit}'")
                say(problems[-1])


def readable_size(dataset, server_user):
    """About how large the archives of a dataset get; a Failure if it cannot be backed up."""
    metadata = Path(dataset["metadata_dir"]) / METADATA_FILE
    try:
        os.close(os.open(metadata, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC))
        size = 0
        for part in PARTS:
            directory = dataset[f"{part}_dir"]
            with dataset_directory(directory, server_user) as (place, reader):
                try:
                    size += as_owner(reader, lambda place=place: archive_size(place))
                except Failure as e:
                    raise Failure(str(e).replace(place, directory)) from e
        return size
    except OSError as e:
        raise Failure(f"dataset \"{dataset['name']}\" was not backed up: {e.filename}: {e.strerror}") from e
    except Failure as e:
        raise Failure(f"dataset \"{dataset['name']}\" was not backed up: {e}") from e


def only_waits_for_a_disk(pid):
    """Whether a program has ended but for a thread that cannot, so that nobody is told of its end."""
    try:
        status = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        return status.rpartition(")")[2].split()[0] == "Z" and len(os.listdir(f"/proc/{pid}/task")) > 1
    except (OSError, IndexError):
        return False


def key_copy(server, config, owner, *arguments):
    """Runs `nerofs-server key-copy` as the user of the server. Returns what it says about the keys."""
    action, *rest = arguments
    child = subprocess.Popen(
        [server, "key-copy", action, "--config", os.path.abspath(config), *rest],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **run_as(owner),
    )
    # The server is stopped during a save. A restore opens the dataset, which takes as long as it takes.
    end = time.monotonic() + KEY_COPY_PATIENCE if action == "save" else float("inf")
    try:
        while True:
            try:
                answer, errors = child.communicate(timeout=min(5, max(end - time.monotonic(), 0)))
                break
            except subprocess.TimeoutExpired as e:
                # Never waited for: a process that waits for a dead disk does not end when it is killed.
                if time.monotonic() >= end or only_waits_for_a_disk(child.pid):
                    raise Failure("the disk with the key copies does not answer") from e
    except BaseException:
        child.kill()
        raise
    if child.returncode != 0:
        lines = errors.strip().splitlines() or [f"status {child.returncode}"]
        raise Failure(lines[-1].removeprefix("nerofs-server: "))
    try:
        report = json.loads(answer)
        passed_over = report.get("passed_over", [])
        if (
            valid_keys(report["keys"]) and type(report["root_key_checked"]) in (int, type(None))
            and isinstance(passed_over, list) and all(isinstance(file, str) for file in passed_over)
        ):
            return report
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    raise Failure(f"{server}: key-copy {action} gave an answer that this tool does not understand")


def valid_keys(keys):
    """Whether this says which keys a dataset needs. It holds no key."""
    def ids(value):
        return isinstance(value, list) and all(isinstance(i, str) and ID.fullmatch(i) for i in value)

    return (
        isinstance(keys, dict) and set(keys) == {"dataset_id", "epoch", "hash", "live", "erased"}
        and ids([keys["dataset_id"]]) and ids(keys["live"]) and ids(keys["erased"])
        and type(keys["epoch"]) is int and 0 <= keys["epoch"] < 1 << 64
        and isinstance(keys["hash"], str) and SHA256.fullmatch(keys["hash"]) is not None
    )


def check_key_place(args, dataset, parent):
    """Refuses an encrypted dataset whose keys could not be copied, or not away from this backup."""
    _, place = key_holder(args.config, dataset)
    start = f"dataset \"{dataset['name']}\" was not backed up:"
    if not os.path.isdir(place):
        raise Failure(f"{start} {place}, the place for the copy of its keys, is not there; is its disk mounted?")
    if same_disk(parent, place):
        raise Failure(f"{start} the copy of its keys in {place} must be on another disk than the backup")
    find_server(args.server)


def copy_dataset(args, dataset, partial, owner):
    """Archives a dataset, whose keys are safe before. Returns its entry in the manifest."""
    entry = {}
    if is_encrypted(dataset):
        try:
            report = key_copy(find_server(args.server), args.config, owner, "save", "--dataset", dataset["name"])
        except Failure as e:
            raise Failure(f"there is no good copy of its keys: {e}") from e
        entry["keys"] = report["keys"]
    # An archive lives for years: with keys in it, what was erased since would come back.
    keys = (f"--exclude=./{KEYSTORE}", f"--exclude=./{KEYSTORE}.*")
    for part in PARTS:
        entry[part] = archive(
            dataset[f"{part}_dir"], args.owner, partial / f"{dataset['name']}.{part}.tar", keys if part == "metadata" else ()
        )
    return entry


def check_orders(content):
    """Refuses what is no record of orders."""
    if len(content) > MOST_ORDERS:
        raise Failure("it is too large")
    try:
        record = json.loads(content)
    except (ValueError, RecursionError) as e:
        raise Failure(f"it is damaged: {e}") from e
    if not isinstance(record, dict) or not all(isinstance(record.get(key), dict) for key in ("orders", "spaces")):
        raise Failure("it is no record of orders")


def save_orders(path, partial):
    """Copies the record of the orders. Returns its entry in the manifest, or None if there is no record."""
    try:
        # The program that takes the orders is not trusted by root: a link in its directory could lead to a secret, and
        # the copy goes back to that program one day.
        with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
            file = os.fstat(f.fileno())
            if not stat.S_ISREG(file.st_mode) or file.st_nlink != 1:
                raise Failure("it is not a plain file")
            content = f.read(MOST_ORDERS + 1)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Failure(e.strerror) from e
    check_orders(content)
    with open(partial / ORDERS_COPY, "xb") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    return {"file": ORDERS_COPY, "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}


def restore_orders(source, entry, target, missing):
    """Puts the record of the orders back, unless there is one. `missing`: the datasets of the backup that stay out."""
    with open_regular(source / ORDERS_COPY) as f:
        content = f.read(MOST_ORDERS + 1)
    if hashlib.sha256(content).hexdigest() != entry["sha256"]:
        raise Failure("the copy in the backup was changed just now")
    check_orders(content)
    directory = target.parent
    # systemd gives a new one to the user of the service at its next start.
    with contextlib.suppress(FileExistsError):
        directory.mkdir(mode=0o700)
    owner = directory.stat()
    # Only through what is open: the directory may belong to the program, which can exchange names in it.
    place = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        temporary = f".{target.name}.{os.urandom(8).hex()}"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=place)
        try:
            with open(fd, "wb") as f:
                f.write(content)
                f.flush()
                os.fchown(f.fileno(), owner.st_uid, owner.st_gid)
                os.fsync(f.fileno())
            # Never over a file that is there.
            os.link(temporary, target.name, src_dir_fd=place, dst_dir_fd=place, follow_symlinks=False)
        except FileExistsError:
            say(f"{target} is there already and stays as it is; the backup has its own in {source / ORDERS_COPY}")
        else:
            say(f"restored {target}")
            if missing:
                say(
                    f"warning: it can name spaces in {', '.join(missing)}, which this run does not restore: restore that "
                    "too, before NeroNet is connected again"
                )
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary, dir_fd=place)
        os.fsync(place)
    finally:
        os.close(place)


def create(args):
    configured = load_config(args.config)
    parent = args.to.resolve()
    if not parent.is_dir():
        raise Failure(f"{parent}: not a directory; create it (or mount the backup disk) first")
    datasets, size, left_out = [], 0, {}
    for d in configured:
        try:
            check_supported(args.config, d)
            if is_encrypted(d):
                check_key_place(args, d, parent)
            size += readable_size(d, args.owner)
            datasets.append(d)
        except Failure as e:
            say(f"warning: {e}")
            left_out[d["name"]] = str(e)
    if not datasets:
        raise Failure("; ".join(left_out.values()))
    for d in configured:
        for part in PARTS:
            if parent.is_relative_to(Path(d[f"{part}_dir"]).resolve()):
                raise Failure(f"{parent} is inside the {part} directory of dataset \"{d['name']}\"")
            if args.other_disk and d["name"] not in left_out and same_disk(parent, d[f"{part}_dir"]):
                raise Failure(
                    f"{parent} is on the same disk as the {part} directory of dataset "
                    f"\"{d['name']}\"; is the backup disk mounted?"
                )
    if args.other_disk and same_disk(parent, "/"):
        raise Failure(f"{parent} is on the system disk; is the backup disk mounted?")
    remove_leftovers(parent, ".nerofs-*.partial")
    # All of this before the service is stopped: a mistake must not cost an outage.
    need_space(parent, size, "this backup")
    owner = owner_ids(args.owner) if args.drill or any(map(is_encrypted, datasets)) else None
    if args.drill:
        find_server(args.server)
        workdir = scratch_parent(args.workdir)
        both = workdir.stat().st_dev == parent.stat().st_dev
        try:
            check_workdir(workdir, owner)
            remove_leftovers(workdir, "nerofs-drill-*")
            need_space(workdir, 2 * size if both else size, "this backup with its drill" if both else "the drill")
        except Failure as e:
            # A backup without a proof is better than none; the drill reports the failure in the end.
            say(f"warning: {e}")
    started = datetime.datetime.now(datetime.UTC)
    final = parent / started.strftime(NAME)
    partial = parent / f".{final.name}.partial"
    if final.exists():
        raise Failure(f"{final} already exists")
    partial.mkdir(mode=0o700)
    mark = in_use(partial)
    try:
        manifest = {
            "format": FORMAT,
            "created": started.isoformat(),
            "package_version": package_version(),
            "datasets": {},
        }
        with stopped_service(args.service) as problems, contextlib.ExitStack() as locks:
            for d in datasets:
                locks.enter_context(dataset_lock(d))
            shutil.copyfile(args.config, partial / CONFIG_COPY)
            for d in datasets:
                say(f"copying dataset \"{d['name']}\"")
                try:
                    manifest["datasets"][d["name"]] = copy_dataset(args, d, partial, owner)
                except Failure as e:
                    # Its keys have no good copy, or tar could not read it, for example because its disk fails.
                    for part in PARTS:
                        (partial / f"{d['name']}.{part}.tar").unlink(missing_ok=True)
                    left_out[d["name"]] = f"dataset \"{d['name']}\" was not backed up: {e}"
                    say(f"warning: {left_out[d['name']]}")
            if not manifest["datasets"]:
                raise Failure("; ".join(left_out.values()))
            manifest["left_out"] = sorted(left_out)
            # While the server is stopped no order can be done, so it fits the datasets.
            try:
                if (orders := save_orders(args.orders, partial)) is not None:
                    manifest["orders"] = orders
            except Failure as e:
                problems.append(f"{args.orders}, the record of the orders from NeroNet, was not backed up: {e}")
        with open(partial / CONFIG_COPY, "rb") as f:
            manifest["config_sha256"] = sha256_copy(f)[0]
            os.fsync(f.fileno())
        with open(partial / MANIFEST, "x", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        fsync_dir(partial)
        partial.rename(final)
        fsync_dir(parent)
    except BaseException:
        shutil.rmtree(partial, ignore_errors=True)
        raise
    finally:
        os.close(mark)
    say("done; the backup is in:")
    show(final)
    say(f"SHA-256 of its manifest, to keep in another place: {manifest_checksum(final)}")
    if args.drill:
        try:
            prove(final, args)
        except (Failure, OSError) as e:
            problems.append(f"{final}: {e}")
    else:
        say("run 'nerofs-backup drill' on it before you rely on it")
    problems.extend(left_out.values())
    if problems:
        raise Failure("; ".join(problems))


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
    fsync_dir(path.parent)


def manifest_checksum(backup):
    with open(backup / MANIFEST, "rb") as f:
        return sha256_copy(f)[0]


def read_time(text):
    moment = datetime.datetime.fromisoformat(text)
    if moment.tzinfo is None:
        raise ValueError("no time zone")
    return moment


def read_manifest(source, noted=None):
    """Reads and checks the manifest of a backup; with a noted checksum, only if it still has it."""
    try:
        content = (source / MANIFEST).read_bytes()
    except OSError as e:
        raise Failure(f"{source}: not a complete backup: {MANIFEST}: {e.strerror}") from e
    if noted is not None and hashlib.sha256(content).hexdigest() != noted:
        raise Failure(f"{source}: its {MANIFEST} is not the one you noted: this backup was changed or exchanged")
    try:
        manifest = json.loads(content.decode("utf-8"))
    except (ValueError, RecursionError) as e:
        raise Failure(f"{source}: not a complete backup: {MANIFEST}: {e}") from e
    if not isinstance(manifest, dict):
        raise Failure(f"{source}: not a complete backup: {MANIFEST} is not a JSON object")
    if manifest.get("format") != FORMAT:
        raise Failure(f"{source}: backup format {manifest.get('format')} is not supported by this tool")

    def need(good, what):
        if not good:
            raise Failure(f"{source}: not a complete backup: {MANIFEST} has no valid {what}")

    def is_checksum(value):
        return isinstance(value, str) and SHA256.fullmatch(value) is not None

    try:
        read_time(manifest.get("created"))
    except (TypeError, ValueError):
        need(False, "\"created\"")
    need(is_checksum(manifest.get("config_sha256")), "\"config_sha256\"")
    left_out = manifest.get("left_out", [])
    need(isinstance(left_out, list) and all(isinstance(name, str) for name in left_out), "\"left_out\"")
    if "orders" in manifest:
        entry = manifest["orders"]
        need(
            isinstance(entry, dict)
            and entry.get("file") == ORDERS_COPY
            and is_checksum(entry.get("sha256"))
            and type(entry.get("bytes")) is int and 0 <= entry["bytes"] <= MOST_ORDERS,
            "entry for the orders",
        )
    datasets = manifest.get("datasets")
    need(isinstance(datasets, dict) and datasets, "\"datasets\"")
    for name, parts in datasets.items():
        need(DATASET_NAME.fullmatch(name), f"dataset name: {name!r}")
        need(isinstance(parts, dict), f"entry for dataset \"{name}\"")
        need("keys" not in parts or valid_keys(parts["keys"]), f"entry for the keys of dataset \"{name}\"")
        for part in PARTS:
            entry = parts.get(part)
            need(
                isinstance(entry, dict)
                and entry.get("file") == f"{name}.{part}.tar"
                and is_checksum(entry.get("sha256"))
                and type(entry.get("bytes")) is int and entry["bytes"] >= 0,
                f"entry for the {part} of dataset \"{name}\"",
            )
    return manifest


def proven(backup):
    """When this backup last passed its drill, or None."""
    try:
        proof = json.loads((backup / PROOF).read_text(encoding="utf-8"))
        if proof["manifest_sha256"] != manifest_checksum(backup):
            return None
        return read_time(proof["passed"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def write_note(args, now, backups):
    """Tells the server what the check found: times and names of datasets, for its alerts."""
    datasets = {}
    # One with a date in the future would hide every later one.
    backups = [b for b in backups if b[0] <= now + datetime.timedelta(minutes=5)]
    if not backups:
        # Usually the disk is not there: then what was known before is still the best answer.
        try:
            for name, known in json.loads(args.note.read_text(encoding="utf-8"))["datasets"].items():
                datasets[name] = {"proven": int(known["proven"])}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            datasets = {}
    for made, passed, _, held, _ in backups:
        for name in held:
            proven_at = int(made.timestamp()) if passed else 0
            datasets[name] = {"proven": max(proven_at, datasets.get(name, {"proven": 0})["proven"])}
    newest = max(backups, key=lambda b: b[0], default=None)
    note = {
        "version": 1,
        "checked": int(now.timestamp()),
        # The server takes no more than ten years.
        "max_age": int(min(args.max_age, 10 * 365 * 24) * 3600),
        # Without any backup in sight nobody knows.
        "left_out": newest[4] if newest else None,
        "datasets": datasets,
    }
    owner = owner_ids(args.owner)
    write_file(args.note, json.dumps(note) + "\n", 0o640, owner and owner[1])


def status(args):
    if not args.directory.is_dir():
        if args.note is not None:
            write_note(args, datetime.datetime.now(datetime.UTC), [])
        raise Failure(f"{args.directory}: not a directory; is the backup disk mounted?")
    now = datetime.datetime.now(datetime.UTC)
    # (when it was made, when it passed its drill, where it is, the datasets it holds, those it does not)
    backups = []
    problems = []
    for path in sorted(args.directory.glob("nerofs-*")):
        try:
            datetime.datetime.strptime(path.name, NAME)
        except ValueError:
            continue
        try:
            manifest = read_manifest(path)
            for parts in manifest["datasets"].values():
                for part in PARTS:
                    if (path / parts[part]["file"]).stat().st_size != parts[part]["bytes"]:
                        raise ValueError(f"{parts[part]['file']} has the wrong size")
            backups.append((
                read_time(manifest["created"]), proven(path), path, list(manifest["datasets"]),
                manifest.get("left_out", []),
            ))
        except Failure as e:
            problems.append(str(e))
        except (OSError, ValueError) as e:
            problems.append(f"{path}: not a complete backup: {e}")
    newest = max((b[0] for b in backups), default=None)
    newest_proven = max((b[0] for b in backups if b[1] is not None), default=None)
    if args.metrics is not None:
        lines = []
        for name, text, moment in (
            ("newest", "When the newest backup was made; 0 if there is none.", newest),
            ("newest_proven", "When the newest backup that passed its drill was made; 0 if there is none.",
             newest_proven),
        ):
            metric = f"nerofs_backup_{name}_timestamp_seconds"
            lines += [
                f"# HELP {metric} {text}", f"# TYPE {metric} gauge",
                f"{metric} {int(moment.timestamp()) if moment else 0}",
            ]
        write_file(args.metrics, "\n".join(lines) + "\n", 0o644)
    if args.note is not None:
        write_note(args, now, backups)
    for _, passed, path, _, left_out in backups:
        result = f"passed its drill on {passed:%Y-%m-%d %H:%M} UTC" if passed else "never passed a drill"
        say(f"{path.name}: {result}" + (f"; WITHOUT {', '.join(left_out)}" if left_out else ""))
    for path in sorted(args.directory.glob(".nerofs-*.partial")):
        say(f"{path.name}: a backup that is being made now or was cut off; the next one removes it or says why not")
    limit = datetime.timedelta(hours=args.max_age)
    for what, moment in (("backup", newest), ("backup that passed its drill", newest_proven)):
        if moment is None:
            problems.append(f"{args.directory}: there is no {what}")
        elif moment > now + datetime.timedelta(minutes=5):
            problems.append(f"the newest {what} is from the future ({moment:%Y-%m-%d %H:%M} UTC): check the clock")
        elif now - moment > limit:
            age = int((now - moment).total_seconds() // 3600)
            problems.append(f"the newest {what} is {age} hours old, more than {args.max_age:g}")
    for made, _, path, _, left_out in backups:
        if made == newest and left_out:
            problems.append(f"{path.name} does not hold {', '.join(left_out)}: keep an older backup that does")
    if problems:
        raise Failure("; ".join(problems))
    say(f"the newest backup and the newest proven one are at most {args.max_age:g} hours old")


class HashingReader:
    """Reads a file from its start to its end and knows the checksum of what it has read."""

    def __init__(self, file):
        self.file = file
        self.digest = hashlib.sha256()
        self.size = 0

    def read(self, size):
        chunk = self.file.read(size)
        self.digest.update(chunk)
        self.size += len(chunk)
        return chunk

    def finish(self):
        """Reads the rest; returns the checksum and size of the whole file."""
        while self.read(1 << 20):
            pass
        return self.digest.hexdigest(), self.size


class Member(tarfile.TarInfo):
    """A member of an archive. Its extra headers, for example a long name, are read into memory whole."""

    def _proc_member(self, archive):
        extra = (
            tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
            tarfile.SOLARIS_XHDTYPE,
        )
        if self.type in extra and self.size > LONGEST_HEADER:
            raise Failure("not a readable archive: a header is too long")
        return super()._proc_member(archive)


@contextlib.contextmanager
def limited_memory():
    """Ends a run on an archive that needs far too much memory before the machine has none left."""
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    limits = [limit for limit in (soft, hard, MEMORY) if limit != resource.RLIM_INFINITY]
    resource.setrlimit(resource.RLIMIT_AS, (min(limits), hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))


def member_path(name):
    """The path of a member below the dataset directory.

    This tool archives ".", so every name is "." or starts with "./". Nothing else is taken, also not
    another way to write the same path: `nfs-handle-keys` must have one name only.
    """
    if name == ".":
        return ""
    start, _, path = name.partition("/")
    if start != "." or any(step in ("", ".", "..") for step in path.split("/")):
        raise Failure(f"{name!r} is not a path inside a dataset")
    if path.count("/") >= DEEPEST:
        raise Failure(f"{name[:80]!r}... is deeper than any path inside a dataset")
    return path


def extents(member):
    """Where the bytes that the archive has of a file belong in it; the rest are holes."""
    if member.sparse is None:
        return [(0, member.size)]
    return [(offset, size) for offset, size in member.sparse if size != 0]


def disk_size(member):
    """The room a checked member takes when it is unpacked: every block that it has a byte in."""
    if member.islnk():
        return 0
    # One for the inode, or for the entries of a directory.
    blocks, free = 1, 0
    for offset, size in extents(member):
        if size > 0:
            first, end = max(offset // BLOCK, free), (offset + size - 1) // BLOCK + 1
            blocks += max(end - first, 0)
            free = end
    return blocks * BLOCK


def check_member(member):
    """Refuses a member that no dataset holds; returns its path, and that of the file it links to."""
    path = member_path(member.name)
    target = None
    # Hard links to a file of the same dataset are genuine: a server killed while it names a new file
    # leaves two names for it. They cannot lead outside, because no symbolic link is ever unpacked.
    if member.islnk():
        target = member_path(member.linkname)
    kind = {tarfile.DIRTYPE: stat.S_IFDIR}.get(member.type, 0)
    if member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.GNUTYPE_SPARSE, tarfile.LNKTYPE):
        kind = stat.S_IFREG
    reason = not_in_a_dataset(kind | stat.S_IMODE(member.mode))
    if reason is None and "" in (path, target) and kind != stat.S_IFDIR:
        reason = "the dataset directory itself must be a directory"
    end = 0
    for offset, size in extents(member):
        if offset < end or size < 0:
            reason = "its list of holes is not valid"
        end = offset + size
    if member.size < 0 or end > member.size:
        reason = "its size is not valid"
    if not abs(member.mtime) < 1 << 40:
        reason = "its time is not valid"
    if reason is not None:
        raise Failure(f"{member.name!r} does not belong in a dataset: {reason}")
    return path, target


def read_archive(file, part, unpack=None):
    """Checks every member of an archive and gives it to `unpack`; returns the checksum and size,
    the room that its files need, and what is wrong with it.

    Checking and unpacking use the same parser, so they cannot understand an archive differently.
    """
    reader = HashingReader(file)
    problem = None
    seen_metadata = False
    room = 0
    try:
        with limited_memory(), tarfile.open(
            fileobj=reader, mode="r|", bufsize=1 << 20, tarinfo=Member
        ) as archive:
            while (member := archive.next()) is not None:
                # tarfile keeps every member; a dataset can have millions of files.
                archive.members.clear()
                path, target = check_member(member)
                room += disk_size(member)
                seen_metadata |= path == METADATA_FILE
                for where in (path, target) if part == "metadata" else ():
                    if where is not None and re.split(r"[./]", where)[0] == KEYSTORE:
                        raise Failure(f"{member.name!r} belongs to a key store, and a backup must hold no keys")
                    if where == RESTORING:
                        raise Failure(f"{member.name!r} belongs to a restore that has not ended")
                if unpack is not None:
                    unpack(archive, member, path, target)
        if part == "metadata" and not seen_metadata:
            problem = Failure(f"{METADATA_FILE} is missing")
    except Failure as e:
        problem = e
    except (tarfile.TarError, ValueError, OverflowError, RecursionError) as e:
        problem = Failure(f"not a readable archive: {e}")
    except MemoryError:
        problem = Failure(f"not a readable archive: it needs more than {MEMORY >> 20} MiB of memory")
    return *reader.finish(), room, problem


def open_regular(path):
    """Opens a file of a backup. One that is a pipe or a device could block or never end."""
    file = open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NONBLOCK))
    if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
        file.close()
        raise OSError(errno.EINVAL, "not a regular file", str(path))
    return file


def verify(source, noted=None):
    """Checks every file of a backup. Returns its manifest, with the `room` each part needs on a disk."""
    manifest = read_manifest(source, noted)
    expected = [(CONFIG_COPY, None, {"sha256": manifest["config_sha256"]})]
    for parts in manifest["datasets"].values():
        expected += [(parts[part]["file"], part, parts[part]) for part in PARTS]
    if "orders" in manifest:
        expected.append((ORDERS_COPY, None, manifest["orders"]))
    for name, part, entry in expected:
        try:
            with open_regular(source / name) as f:
                checksum, size, room, problem = read_archive(f, part) if part else (*sha256_copy(f), 0, None)
        except OSError as e:
            raise Failure(f"{source}: damaged backup: {name}: {e.strerror}") from e
        if checksum != entry["sha256"] or size != entry.get("bytes", size):
            raise Failure(f"{source}: damaged backup: {name} does not match its checksum")
        if problem is not None:
            raise Failure(f"{source}: refused, not a backup of a dataset: {name}: {problem}")
        entry["room"] = room
    say(f"{source}: {len(expected)} files match their checksums")
    return manifest


def owner_ids(name):
    """The user and group the server runs as; only root can act for another user."""
    if os.geteuid() != 0:
        return None
    try:
        user = pwd.getpwnam(name)
    except KeyError as e:
        raise Failure(f"no user \"{name}\"; name the user that runs the server with --owner") from e
    return (user.pw_uid, user.pw_gid)


def run_as(owner):
    if owner is None:
        return {}
    return {"user": owner[0], "group": owner[1], "extra_groups": [], "cwd": "/"}


def as_owner(owner, action):
    """Calls `action` as the user the files belong to, never as root in that user's directory.

    Returns what it returns, which must fit in JSON.
    """
    if owner is None:
        return action()
    receive, send = os.pipe()
    child = os.fork()
    if child == 0:
        status = 1
        try:
            os.close(receive)
            os.setgroups([])
            os.setgid(owner[1])
            os.setuid(owner[0])
            os.chdir("/")
            result = json.dumps(action())
            os.write(send, result.encode())
            status = 0
        except BaseException as e:
            os.write(send, str(e).encode("utf-8", "backslashreplace")[:4096])
        finally:
            # Nothing of the cleanup of this program may run twice.
            os._exit(status)
    try:
        os.close(send)
        with open(receive, encoding="utf-8", errors="replace") as f:
            answer = f.read()
        _, status = os.waitpid(child, 0)
    except BaseException:
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
        raise
    if status != 0:
        raise Failure(answer or "the process that works for its owner was killed")
    return json.loads(answer)


def way_to(path):
    """Every directory on the way to an existing one, through symbolic links, with the next step in it."""
    here, steps, links = "/", list(reversed(Path(os.path.abspath(path)).parts[1:])), 0
    while steps:
        step = steps.pop()
        yield here, step
        place = os.path.join(here, step)
        if step == "..":
            here = os.path.dirname(here)
        elif os.path.islink(place):
            links += 1
            if links > 40:
                raise Failure(f"{path}: too many symbolic links")
            target = os.readlink(place)
            here = "/" if target.startswith("/") else here
            steps += reversed([s for s in target.split("/") if s not in ("", ".")])
        else:
            here = place
    yield here, None


def controls(owner, directory):
    """Whether that user can change where the path of an existing directory leads, or what is in it."""
    open_to_all = []
    for place, step in way_to(directory):
        status = os.stat(place)
        if status.st_uid == owner[0]:
            return True
        # In a directory such as /tmp nobody can replace what belongs to root.
        sticky = status.st_mode & stat.S_ISVTX and step is not None
        if not sticky or os.lstat(os.path.join(place, step)).st_uid != 0:
            open_to_all.append(place)

    def check():
        for place in open_to_all:
            if os.access(place, os.W_OK):
                raise Failure(place)

    try:
        as_owner(owner, check)
    except Failure:
        return True
    return False


def existing_parent(directory):
    parent = directory.parent
    while not parent.exists():
        parent = parent.parent
    return parent


def make_directory(directory, owner):
    """Makes a directory and its missing parents for the user the files will belong to.

    Root makes at most the first of them, and only where that user can change nothing. All others are
    made by the user, with no more rights than the user has.
    """
    parent = existing_parent(directory)
    missing = [directory, *directory.parents]
    missing = missing[: missing.index(parent)][::-1]
    if owner is not None and not controls(owner, parent):
        first = missing.pop(0)
        first.mkdir(mode=0o700)
        os.chown(first, *owner, follow_symlinks=False)

    def make():
        for place in missing:
            place.mkdir(mode=0o700)

    try:
        as_owner(owner, make)
    except (Failure, OSError) as e:
        raise Failure(f"cannot create {directory} as the user of the server: {e}") from e


def put_in_place(staging, target, owner):
    def move():
        staging.rename(target)
        fsync_dir(target.parent)

    if owner is not None and controls(owner, target.parent):
        as_owner(owner, move)
    else:
        move()


def remove_staging(staging, owner):
    """Removes an unfinished copy, as its user."""
    with contextlib.suppress(Failure, OSError):
        as_owner(owner, lambda: shutil.rmtree(staging, ignore_errors=True))
    # Only root can remove the directory itself from one of root. It is empty now.
    with contextlib.suppress(OSError):
        staging.rmdir()


def unpack_archive(file, part, checksum, staging, keys=None):
    """Unpacks an archive into an empty directory of its own. `checksum` is that of the checked archive.

    With `keys` it leaves a note there. Until `nerofs-server key-copy restore` has found these keys and removed
    it, the server does not open the dataset.
    """
    directories = []

    def unpack(archive, member, path, target):
        # Files created after the backup give their ids to other files after a restore. Without the
        # old keys the server makes new ones, so a handle that a client still holds is refused
        # instead of reaching another file.
        if part == "metadata" and HANDLE_KEYS in (path, target):
            return
        place = staging / path
        if member.isdir():
            if path:
                place.mkdir(mode=0o700)
            directories.append((place, member.mode & 0o3777, member.mtime))
        elif target is not None:
            os.link(staging / target, place, follow_symlinks=False)
        else:
            # Never through a link and never over another file: O_EXCL refuses both.
            fd = os.open(place, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            with open(fd, "wb", buffering=0) as sink:
                content = archive.fileobj
                content.seek(member.offset_data)
                for offset, size in extents(member):
                    sink.seek(offset)
                    while size > 0:
                        chunk = content.read(min(size, 1 << 20))
                        if not chunk:
                            raise Failure(f"{member.name!r} is cut off")
                        written = 0
                        while written < len(chunk):
                            written += sink.write(memoryview(chunk)[written:])
                        size -= len(chunk)
                sink.truncate(member.size)
                os.fchmod(fd, member.mode & 0o777)
                os.utime(fd, (member.mtime, member.mtime))

    actual, _, _, problem = read_archive(file, part, unpack)
    if problem is not None:
        raise problem
    if actual != checksum:
        raise Failure("it changed after it was checked")
    if keys is not None:
        with open(staging / RESTORING, "x", encoding="utf-8") as note:
            os.fchmod(note.fileno(), 0o600)
            json.dump(keys, note)
    # Last, because a new entry changes the time, and a directory may be read-only.
    for place, mode, mtime in reversed(directories):
        place.chmod(mode)
        os.utime(place, (mtime, mtime))


def restore_into(source, manifest, datasets, owner):
    """Extracts the datasets next to their targets, then moves them into place."""
    moves = []
    for d in datasets:
        for part in PARTS:
            target = Path(d[f"{part}_dir"])
            if target.is_symlink() or (target.exists() and not target.is_dir()):
                raise Failure(f"{target}: not a plain directory")
            if target.is_dir() and os.path.ismount(target):
                raise Failure(f"{target} is a mount point; configure a directory below it instead")
            if target.is_dir() and any(target.iterdir()):
                raise Failure(f"{target} is not empty; move the old dataset away first")
            staging = target.with_name(f".{target.name}.restoring")
            if staging.exists():
                raise Failure(f"{staging} is left over from an interrupted restore; remove it first")
            entry = manifest["datasets"][d["name"]][part]
            keys = manifest["datasets"][d["name"]].get("keys") if part == "metadata" else None
            moves.append((source / entry["file"], staging, target, part, entry["sha256"], keys))
    try:
        for tarball, staging, target, part, checksum, keys in moves:
            say(f"restoring {target}")
            make_directory(staging, owner)
            try:
                with open_regular(tarball) as f:
                    as_owner(owner, lambda: unpack_archive(f, part, checksum, staging, keys))
            except (Failure, OSError) as e:
                raise Failure(f"cannot extract {tarball}: {e}") from e
            if subprocess.run(["sync", "--file-system", str(staging)], check=False).returncode != 0:
                raise Failure(f"cannot write {target} to disk")
    except BaseException:
        for _, staging, *_ in moves:
            remove_staging(staging, owner)
        raise
    for _, staging, target, *_ in moves:
        put_in_place(staging, target, owner)


def check_same_encryption(source, manifest, datasets):
    for d in datasets:
        saved = "keys" in manifest["datasets"][d["name"]]
        if saved != is_encrypted(d):
            raise Failure(
                f"{source}: dataset \"{d['name']}\" is {'encrypted' if saved else 'not encrypted'} in this backup, "
                "but not so in the configuration"
            )


def by_hand(args, action):
    """The start of a command for the administrator to type."""
    user = f"sudo -u {args.owner} " if os.geteuid() == 0 else ""
    return f"{user}nerofs-server key-copy {action} --config {os.path.abspath(args.config)}"


def restore_keys(server, config, owner, dataset, place):
    """Gives an unpacked dataset its keys and opens it once. Returns when the root key was last tried."""
    say(f"looking for the keys of dataset \"{dataset['name']}\" in {place}")
    report = key_copy(server, config, owner, "restore", "--dataset", dataset["name"], "--from", str(place))
    for file in report.get("passed_over", []):
        say(f"warning: a key copy that may be newer does not open and was not used: {file}")
    return report["root_key_checked"]


def restore(args):
    datasets = load_config(args.config)
    if args.dataset is not None:
        datasets = [d for d in datasets if d["name"] == args.dataset]
        if not datasets:
            raise Failure(f"{args.config}: no dataset \"{args.dataset}\"")
    for d in datasets:
        check_supported(args.config, d)
        if "s3" in d and not args.original_is_gone:
            raise Failure(
                f"dataset \"{d['name']}\" uses the bucket of the one it was copied from, and two servers on one "
                "bucket destroy each other's data; if the other one is gone for good, say --original-is-gone"
            )
        if is_encrypted(d) and not args.original_is_gone:
            raise Failure(
                f"dataset \"{d['name']}\" is encrypted, and a copy beside its original would take over the keys of "
                "that; if the original is gone for good, say --original-is-gone (to try a backup, use drill)"
            )
        if "s3" in d and d.get("gc_interval_secs") != 0:
            # What was uploaded after the backup looks unused to it, and would be deleted.
            raise Failure(
                f"{args.config}: set gc_interval_secs = 0 for dataset \"{d['name']}\" before you restore it, "
                "or the server deletes from the bucket what is newer than this backup"
            )
    owner = owner_ids(args.owner)
    manifest = verify(args.source, args.manifest_sha256)
    for d in datasets:
        if d["name"] not in manifest["datasets"]:
            raise Failure(f"{args.source}: no dataset \"{d['name']}\" in this backup")
    check_same_encryption(args.source, manifest, datasets)
    # All of this before anything is written.
    places = {d["name"]: key_holder(args.config, d, place=args.keys)[1] for d in datasets if is_encrypted(d)}
    for place in places.values():
        if not os.path.isdir(place):
            raise Failure(f"{place}: no such directory; is the disk with the key copies mounted? --keys names another")
    server = find_server(args.server) if places else None
    disks = {}
    for d in datasets:
        for part in PARTS:
            place = existing_parent(Path(d[f"{part}_dir"]))
            disk = disks.setdefault(os.stat(place).st_dev, [place, 0])
            disk[1] += manifest["datasets"][d["name"]][part]["room"]
    for place, room in disks.values():
        need_space(place, room, "this restore")
    restore_into(args.source, manifest, datasets, owner)
    problems = []
    if "orders" in manifest:
        try:
            restored = {d["name"] for d in datasets}
            missing = [name for name in manifest["datasets"] if name not in restored]
            restore_orders(args.source, manifest["orders"], args.orders, missing)
        except (Failure, OSError) as e:
            problems.append(
                f"the files are in place, but {args.orders}, the record of the orders from NeroNet, could not be restored: "
                f"{e}. The backup has it in {args.source / ORDERS_COPY}"
            )
    for d in datasets:
        if d["name"] in places:
            place = places[d["name"]]
            try:
                restore_keys(server, args.config, owner, d, place)
            except Failure as e:
                problems.append(
                    f"the files of dataset \"{d['name']}\" are in place, but it has no keys yet: {e}. Solve that and "
                    f"run: {by_hand(args, 'restore')} --dataset {d['name']} --from {place}"
                )
    if problems:
        raise Failure("; ".join(problems))
    say("done; the configuration file was not changed (the backup holds a copy of the old one)")
    if any("s3" in d for d in datasets):
        say("keep gc_interval_secs = 0 until you have checked the files, and never run the original beside this copy")
    if any("snapshots" in d for d in datasets):
        say("the schedule goes on with the old snapshots; 'expire = false' keeps it from removing any")
    if places:
        say(
            "this copy is now the original. Run this before the server starts, or its keys have no copy "
            f"(docs/OPERATIONS.md, section 6.2): {by_hand(args, 'prepare')} --take-over"
        )
    say("clients that had the share mounted must unmount it and mount it again")


def find_server(name):
    server = shutil.which(name)
    if server is None:
        raise Failure(f"{name}: not found; name the server binary with --server")
    return os.path.abspath(server)


def in_use(directory):
    """Marks a directory as one that this run works in, until it ends. See remove_leftovers."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    for _ in range(50):
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            # Another run looks at it, for a moment.
            time.sleep(0.1)
        except OSError:
            # A file system without such marks. There no run removes anything.
            return fd
    os.close(fd)
    raise Failure(f"{directory}: another program holds it")


def only_ours(directory):
    """Whether nobody but root and this user can exchange what lies in a directory, or the directory itself."""
    for place, _ in way_to(directory):
        status = os.stat(place)
        open_to_others = status.st_mode & 0o022 and not status.st_mode & stat.S_ISVTX
        if status.st_uid not in (0, os.geteuid()) or open_to_others:
            return False
    return True


def remove_leftovers(parent, pattern):
    """Removes the unfinished copies of runs that a power cut or a kill ended: each is as large as the data."""
    old = [path for path in sorted(parent.glob(pattern)) if is_old(path)]
    if not old:
        return
    if not only_ours(parent):
        say(f"others can change {parent}: remove by hand what interrupted runs left there: {', '.join(map(str, old))}")
        return
    above = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for path in old:
            remove_leftover(above, path)
    finally:
        os.close(above)


def is_old(path):
    # A run marks its directory right after it has made it.
    try:
        return abs(time.time() - os.lstat(path).st_mtime) >= 60
    except OSError:
        return False


def remove_leftover(above, path):
    # Never through a link, and only what this user made.
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=above)
    except OSError:
        return
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        except OSError:
            say(f"{path} is left from an interrupted run, unless one works there now; remove it by hand")
            return
        # It can have been made anew between the look at its time and the lock.
        there = os.stat(path.name, dir_fd=above, follow_symlinks=False)
        if not os.path.samestat(there, os.fstat(fd)) or abs(time.time() - there.st_mtime) < 60:
            return
        say(f"removing {path}, which an interrupted run left behind")
        shutil.rmtree(path.name, ignore_errors=True, dir_fd=above)
    except OSError as e:
        say(f"warning: {path}, left by an interrupted run, cannot be removed: {e.strerror}")
    finally:
        os.close(fd)


def scratch_parent(workdir):
    """Where a drill unpacks its copy. /tmp is often in memory, so it is not the default."""
    parent = Path(workdir or os.environ.get("TMPDIR") or "/var/tmp").resolve()
    if not parent.is_dir():
        raise Failure(f"{parent}: not a directory; name one with --workdir")
    return parent


def check_workdir(workdir, owner):
    """Refuses a place for a drill that the user of the server cannot open, or where it could exchange the copy."""
    if owner is None:
        return
    with tempfile.TemporaryDirectory(prefix="nerofs-drill-", dir=workdir) as scratch:
        if controls(owner, scratch):
            raise Failure(f"{workdir}: the user of the server can change it; name a --workdir that only root can change")
        os.chmod(scratch, 0o711)
        try:
            as_owner(owner, lambda: os.chdir(scratch))
        except Failure as e:
            raise Failure(f"{workdir}: the user of the server cannot open it; name another --workdir") from e


def prove(source, args):
    """Runs the drill, notes in the backup that it passed and returns the datasets it does not hold."""
    # Whatever an earlier drill found, only this one counts now.
    try:
        (source / PROOF).unlink(missing_ok=True)
        stale = ""
    except OSError as e:
        stale = f"; the note that an earlier drill passed could not be removed, so do not trust 'status': {e.strerror}"
    try:
        return run_drill(source, args)
    except (Failure, OSError) as e:
        raise Failure(f"{e}{stale}") from e


def memory_directory():
    """A directory whose files are never on a disk, where only the caller can exchange what the caller makes."""
    for place in ("/run", "/dev/shm"):
        kind = subprocess.run(
            ["findmnt", "--noheadings", "--first-only", "--output", "FSTYPE", "--target", place],
            capture_output=True, text=True, check=False,
        ).stdout.strip()
        if kind == "tmpfs" and os.access(place, os.W_OK | os.X_OK):
            return place
    raise Failure("the drill of an encrypted dataset needs /run or /dev/shm in memory, so that its keys reach no disk")


def toml_lines(table):
    # A JSON string, integer or boolean is also one of TOML.
    return [f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in table.items()]


def stores(path, checksum, names):
    """The tables of these S3 stores. verify-copy wants to know their names, and never uses them."""
    lines = []
    for store in read_config(path, checksum).get("s3", []) if names else []:
        if store.get("name") in names:
            lines.append("[[s3]]")
            lines += toml_lines({k: v for k, v in store.items() if isinstance(v, (str, int))})
    return lines


def run_drill(source, args):
    server = find_server(args.server)
    workdir = scratch_parent(args.workdir)
    owner = owner_ids(args.owner)
    check_workdir(workdir, owner)
    remove_leftovers(workdir, "nerofs-drill-*")
    checksum = getattr(args, "manifest_sha256", None) or manifest_checksum(source)
    manifest = verify(source, checksum)
    left_out = manifest.get("left_out", [])
    configured = load_config(source / CONFIG_COPY, manifest["config_sha256"])
    saved = [d for d in configured if d["name"] in manifest["datasets"]]
    if len(saved) != len(manifest["datasets"]):
        raise Failure(f"{source}: its configuration does not name the datasets it holds")
    for d in saved:
        check_supported(source / CONFIG_COPY, d)
    check_same_encryption(source, manifest, saved)
    # Only their own keys, in a key holder of their own: the one of the server is not touched.
    holders = {
        d["name"]: key_holder(source / CONFIG_COPY, d, manifest["config_sha256"], args.keys)
        for d in saved if is_encrypted(d)
    }
    missing = {d["name"] for d in configured} - set(manifest["datasets"]) - set(left_out)
    if missing:
        raise Failure(
            f"{source}: its configuration names {', '.join(sorted(missing))}, which it does not hold and "
            "does not list as left out"
        )
    need_space(
        workdir, sum(parts[p]["room"] for parts in manifest["datasets"].values() for p in PARTS), "this drill"
    )
    with contextlib.ExitStack() as directories:
        scratch = directories.enter_context(tempfile.TemporaryDirectory(prefix="nerofs-drill-", dir=workdir))
        directories.callback(os.close, in_use(scratch))
        # What a disk held can be found on it later, and the workdir may be on the backup disk.
        key_directory = directories.enter_context(
            tempfile.TemporaryDirectory(prefix="nerofs-drill-", dir=memory_directory())
        ) if holders else None
        lines = ["config_version = 2"]
        for number, d in enumerate(saved):
            lines.append("[[dataset]]")
            d.update({f"{part}_dir": f"{scratch}/{number}/{part}" for part in PARTS})
            if d["name"] in holders:
                d["key_holder"] = f"drill-{number}"
            lines += toml_lines({key: value for key, value in d.items() if key not in DATASET_TABLES})
        lines += stores(source / CONFIG_COPY, manifest["config_sha256"], {d["s3"] for d in saved if "s3" in d})
        if owner is not None:
            # Root keeps the directory that holds the configuration; the owner only passes through.
            os.chmod(scratch, 0o711)
            if key_directory is not None:
                os.chmod(key_directory, 0o711)
        for d in saved:
            if d["name"] in holders:
                own = Path(key_directory) / d["key_holder"]
                make_directory(own, owner)
                lines.append("[[key_holder]]")
                holder, _ = holders[d["name"]]
                lines += toml_lines({
                    "name": d["key_holder"], "kind": "local-file", "dir": str(own), "kek_file": holder["kek_file"],
                })
        restore_into(source, manifest, saved, owner)
        config = Path(scratch) / CONFIG_COPY
        config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        config.chmod(0o644)
        unproven = []
        for d in saved:
            if d["name"] in holders:
                try:
                    if restore_keys(server, config, owner, d, holders[d["name"]][1]) is None:
                        unproven.append(d["name"])
                except Failure as e:
                    raise Failure(
                        f"DRILL FAILED: the copy of the keys of dataset \"{d['name']}\" does not open this backup: {e}"
                    ) from e
        say("checking the restored copy")
        command = [server, "verify-copy", "--config", str(config)]
        if subprocess.run(command, check=False, **run_as(owner)).returncode != 0:
            raise Failure("DRILL FAILED: this backup does not hold every file; keep your older backups")
    if unproven:
        raise Failure(
            f"{', '.join(unproven)}: this backup and the copy of its keys are good, but it does not count yet, because "
            "nobody has shown that the root key is kept in another place too. Without it no backup opens once this "
            "machine is gone. Bring it from there and run: nerofs-server key-copy check --config FILE --kek FILE"
        )
    say(f"drill passed: {len(saved)} dataset(s) opened and every file has its data")
    if left_out:
        say(f"warning: this backup does not hold {', '.join(left_out)}: keep an older one that does")
    passed = datetime.datetime.now(datetime.UTC).isoformat()
    try:
        write_file(source / PROOF, json.dumps({"passed": passed, "manifest_sha256": checksum}) + "\n", 0o600)
    except OSError as e:
        say(f"cannot note the result in the backup, so 'status' will not count it: {e.strerror}")
    return left_out


def drill(args):
    left_out = prove(args.source, args)
    if left_out:
        raise Failure(
            f"{args.source}: what it holds passed, but it does not hold {', '.join(left_out)}: "
            "keep an older backup that does"
        )


def hours(text):
    value = float(text)
    if not 0 <= value <= 100_000:
        raise argparse.ArgumentTypeError("not a number of hours")
    return value


def filled_path(text):
    # An unset variable in a unit file arrives as an empty text, which Path reads as ".".
    if not text:
        raise argparse.ArgumentTypeError("the path is empty")
    return Path(text)


def noted_checksum(text):
    text = text.strip().lower()
    if not SHA256.fullmatch(text):
        raise argparse.ArgumentTypeError("not a SHA-256 checksum (64 hexadecimal digits)")
    return text


def drill_options(parser):
    parser.add_argument("--workdir", type=filled_path)
    parser.add_argument("--server", default="nerofs-server")
    parser.add_argument("--owner", default="nerofs")


def main():
    parser = argparse.ArgumentParser(
        prog="nerofs-backup", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(dest="command", required=True)
    config = {"type": filled_path, "default": Path("/etc/nerofs/nerofs.toml")}
    source = {"type": filled_path, "required": True, "dest": "source"}
    noted = {"type": noted_checksum, "metavar": "SUM"}
    p = commands.add_parser("create")
    p.add_argument("--to", type=filled_path, required=True)
    p.add_argument("--config", **config)
    p.add_argument("--service")
    p.add_argument("--other-disk", action="store_true")
    p.add_argument("--drill", action="store_true")
    p.add_argument("--orders", type=filled_path, default=ORDERS, metavar="FILE")
    p.set_defaults(keys=None)
    drill_options(p)
    p = commands.add_parser("status")
    p.add_argument("--in", type=filled_path, required=True, dest="directory")
    p.add_argument("--max-age", type=hours, default=26)
    p.add_argument("--metrics", type=filled_path)
    p.add_argument("--note", type=filled_path)
    p.add_argument("--owner", default="nerofs")
    p = commands.add_parser("verify")
    p.add_argument("--from", **source)
    p.add_argument("--manifest-sha256", **noted)
    p = commands.add_parser("drill")
    p.add_argument("--from", **source)
    p.add_argument("--manifest-sha256", **noted)
    p.add_argument("--keys", type=filled_path, metavar="DIR")
    drill_options(p)
    p = commands.add_parser("restore")
    p.add_argument("--from", **source)
    p.add_argument("--manifest-sha256", **noted)
    p.add_argument("--config", **config)
    p.add_argument("--original-is-gone", action="store_true")
    p.add_argument("--dataset")
    p.add_argument("--orders", type=filled_path, default=ORDERS, metavar="FILE")
    p.add_argument("--keys", type=filled_path, metavar="DIR")
    p.add_argument("--server", default="nerofs-server")
    p.add_argument("--owner", default="nerofs")
    args = parser.parse_args()

    os.umask(0o077)
    # Turn these signals into an exception, so the service is started again and partial copies go away.
    for s in STOP_SIGNALS:
        # nohup ignores SIGHUP before it starts us: keep that.
        if signal.getsignal(s) != signal.SIG_IGN:
            signal.signal(s, stop)
    try:
        if args.command == "verify":
            verify(args.source, args.manifest_sha256)
        else:
            {"create": create, "drill": drill, "restore": restore, "status": status}[args.command](args)
    except (Failure, OSError) as e:
        print(f"nerofs-backup: error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
