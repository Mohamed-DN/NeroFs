#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Backup and restore of NeroFS datasets (docs/OPERATIONS.md).

A dataset is its journal, metadata and data directories together; none of them is usable alone.
This tool copies the three while the server is stopped, so they belong to the same moment. With
--live, and only for datasets in object mode, the running server makes an image of one moment instead.

  nerofs-backup setup   [--to DIR] [--live] [--workdir DIR] [--yes] [--once] [--keep 7d,4w,6m]
  nerofs-backup create  --to DIR [--config FILE] [--service UNIT] [--other-disk]
                        [--drill] [--workdir DIR] [--server PATH] [--owner USER] [--orders FILE]
                        [--live] [--cli PATH]
  nerofs-backup status  --in DIR [--max-age HOURS] [--metrics FILE] [--note FILE]
  nerofs-backup prune   --in DIR --keep 7d,4w,6m [--dry-run] [--yes] [--smaller-is-right] [--without-server] [--cli PATH]
  nerofs-backup verify  --from BACKUP [--manifest-sha256 SUM]
  nerofs-backup drill   --from BACKUP [--workdir DIR] [--server PATH] [--owner USER] [--manifest-sha256 SUM]
                        [--keys DIR]
  nerofs-backup restore --from BACKUP [--config FILE] [--dataset NAME] [--owner USER] [--manifest-sha256 SUM]
                        [--original-is-gone] [--server PATH] [--keys DIR] [--orders FILE]

setup    begins nightly backups: without --to it lists the disks that fit. With it, it checks the place, asks,
         writes /etc/nerofs/backup.env, makes the first backup with its drill, and only if that passed switches the
         timers on. If a check fails it changes nothing.
create   writes a new directory below DIR. With --service it stops that systemd unit first and
         starts it again afterwards, also when the backup fails. With --drill it then runs the drill
         on the new backup. --other-disk refuses a DIR on the system disk or on the disk of a
         dataset, for example because the backup disk is not mounted. A dataset that cannot be read,
         or that has settings this tool does not know, is left out, and the command fails after
         it saved the others. So is an encrypted one without a good copy of its keys on another disk
         than this backup. An S3 store is never used: what only the bucket has is not in the backup, and the
         drill then fails.
         With --live nothing is stopped or locked (--service is not used): for each dataset in object mode
         `nerofs backup-image make` makes an image, which is saved and released. Packs that the backup
         before has are taken over by hard link, and a part of them is read again in each run. New ones are
         checked with `nerofs-server verify-packs`; a damaged one comes from an older backup, or is saved as it is, or is
         left out if no dataset would open with it. In the last two cases the command fails after it saved the rest.
         What an interrupted run had copied stays for the next one. A dataset in native mode is left out, which is an
         error if no proven backup of the last 8 days has it. A tool of an older version refuses such a backup.
status   says when the last backup was made and when one last passed its drill, and fails when the
         newest backup, or the newest one that passed, is older than --max-age, when the newest has a file that
         was found damaged, or lacks a dataset that no other proven one of that age has.
prune    removes old backups. --keep 7d,4w,6m keeps one of each of the last 7 days that have any, of the last 4 such
         weeks and of the last 6 such months (UTC), for each dataset by itself, and of a day rather one that passed
         its drill. It always keeps the newest backup, the newest that passed for each dataset, and everything newer than
         that. It never touches what it cannot read, what others can change, or a date in the future. It removes NOTHING while
         the alert many-changes is open, nobody looks for it ([dataset.many_changes]) or the server does not answer
         (--without-server), or if a dataset is less than half as large in its newest backup as in an older one
         (--smaller-is-right, once; it is remembered): then the old ones may be all that is left. An empty --keep removes nothing.
verify   checks every archive against the checksums in the backup, and that it holds only what a dataset
         can hold. What it or drill finds damaged is noted, and no later backup takes it over.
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
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from pathlib import Path

# What `create` writes without --live, and with it. Both are read.
FORMAT = 1
FORMAT_LIVE = 2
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
# Format 2. In the data directory of an image and of a backup: packs, and the file that names the dataset.
OWNER_FILE = ".nerofs-dataset"
PACK_NAME = re.compile(r"[0-9a-f]{16}\.nfpk")
DATASET_ID = re.compile(r"[0-9A-Za-z-]{1,64}")
PACK_HEADER, PACK_FOOTER = 86, 64
# What is larger is not from a healthy server: it writes packs of 64 MiB and one chunk, and two short lines.
MOST_PACK = 256 << 20
MOST_OWNER = 4096
MOST_PACKS = 2_000_000
# Where the server keeps its images, inside the metadata and the data directory of a dataset.
IMAGES = {"metadata": "backup-image", "data": ".backup-image"}
# Of the packs of an unfinished live backup: which were copied completely.
PACK_LOG = "packs.log"
LOG_GROUP = 64
# What an interrupted live backup had copied waits so long for the next one.
KEEP_WORK_DAYS = 30
# New packs are checked in groups of so many, or of so many bytes.
CHECK_FILES, CHECK_BYTES = 256, 1 << 30
# How many seconds a live backup waits, all in all, for a server that does not answer yet.
SERVER_PATIENCE = 120
# A file of a backup that was found damaged gets this bit, which means nothing else on a file. All backups that share
# the file see it, it takes no room on a full disk, and it goes when the file goes.
DAMAGED = stat.S_ISVTX
# In the unit's own directory: which backup this run made and proved. `prune` after it asks for that.
JUST_PROVEN = "proven"
# Damage that could not be noted beside the backup, for example because its disk is read-only.
# systemd names it for the units; it is the same place.
STATE = Path(os.environ.get("STATE_DIRECTORY") or "/var/lib/nerofs-backup")
NOT_NOTED = "damage-not-noted.json"
# The newest backup that `prune` was told is right although it is much smaller: what is older is no measure any more.
SMALLER = "smaller-is-right.json"
# In a directory of backups. A file that only root can open: the directory itself anybody could lock who may read it.
LOCK = ".nerofs-lock"
# Seconds. `prune` has the lock while it looks and renames, which is short.
LOCK_PATIENCE = 300
# Why the last `prune` removed nothing although it should have. It goes with the next one that passes.
PRUNE_REFUSED = "prune-refused.json"
# What a disk says when it does not give something back.
READ_ERRORS = {
    errno.EIO, errno.EBADMSG, errno.EUCLEAN, errno.ENODATA, errno.EILSEQ, errno.EREMOTEIO,
}
# After so many unreadable blocks the rest of a pack is not tried any more: each try can take a minute.
MOST_BAD_BLOCKS = 64
# With more unreadable packs than this, and than a tenth of all, a backup is worth nothing.
MOST_BAD_PACKS = 50
# How `nerofs-server verify-packs` begins when a part of the content is damaged. With any other damage a dataset
# that has the pack does not open at all.
CHUNK_DAMAGED = "chunk envelope "
# The note for the server tells of so many backups, the newest ones.
MOST_TOLD = 60
SERVICE, TIMER, CHECK_TIMER = "nerofs-backup.service", "nerofs-backup.timer", "nerofs-backup-check.timer"
SETTINGS = Path("/etc/nerofs/backup.env")
# The settings of a first backup, until it has passed. In memory: a power cut takes them away.
TRIAL = Path("/run/systemd/system") / f"{SERVICE}.d"
# A backup loses something on these: large files, owners, links or the note of damage.
UNFIT = {"vfat", "msdos", "exfat", "ntfs", "ntfs3", "fuseblk", "iso9660", "squashfs", "tmpfs"}
# What `setup` proposes to keep: one of each of the last so many days, weeks and months.
KEEP = "7d,4w,6m"
# What a removal that was cut off leaves behind; the next one goes on.
REMOVING = ".removing"
# Seconds. The server looks for alerts every minute.
ALERTS_TOO_OLD = 600
# Below this a dataset may shrink as it likes: it says nothing.
SMALL = 64 << 20
# No disk of this machine, or not known to be one. `setup` does not offer them.
REMOTE = ("nfs", "cifs", "smb", "fuse", "9p", "virtiofs", "ceph", "glusterfs", "afs", "ncp")
# So long a backup with a stop is enough for the datasets that a live backup leaves out.
STOP_DAYS = 8
# The largest list of packs that is read.
MOST_LIST = 512 << 20
# Each live backup reads this part of what it takes over again.
READ_AGAIN = 30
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
DATASET_TABLES = {"default_limits", "many_changes", "scrub", "snapshots"}


class Failure(Exception):
    """A problem the operator has to solve; printed without a traceback."""


STOP_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)


class Refused(Failure):
    """Old backups stay, because they may be all that is left: `why` is a code for the server, `dataset` the first one."""

    def __init__(self, text, why, dataset):
        super().__init__(text)
        self.why, self.dataset = why, dataset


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


def archive_size(directory, skip=()):
    """About how large the archive of a directory gets; the server may be changing it meanwhile.

    Refuses what a restore would refuse, and what this user cannot read, so that it is noticed now.
    """
    size = 0
    left_out = {os.path.join(directory, name) for name in ("lost+found", *skip)}
    pending = [directory]
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    if entry.path in left_out:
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


def sha256_copy(source, sink=None, most=None):
    digest, size = hashlib.sha256(), 0
    while chunk := source.read(1 << 20):
        digest.update(chunk)
        size += len(chunk)
        if most is not None and size > most:
            raise Failure("it is larger than the room for it")
        if sink is not None:
            sink.write(chunk)
    return digest.hexdigest(), size


def archive(directory, target, leave_out=(), most=None):
    """Archives a directory, keeping holes in sparse files, and returns its checksum and size.

    `directory` opens it: dataset_directory() or image_directory().
    """
    command = ["tar", "--create", "--sparse", "--numeric-owner", "--exclude=./lost+found", *leave_out, "--file=-", "."]
    with (
        open(target, "xb") as sink,
        directory as (place, reader),
        subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, **run_as(reader) | {"cwd": place}
        ) as tar,
    ):
        try:
            checksum, size = sha256_copy(tar.stdout, sink, most)
        except BaseException:
            tar.kill()
            raise
        # tar exits with 1 when a file changed while it was read: nothing may change here.
        if tar.wait() != 0:
            raise Failure(f"cannot make {target.name}: tar exited with status {tar.returncode}")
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
                    skip = [IMAGES[part]] if part in IMAGES else []
                    size += as_owner(reader, lambda place=place, skip=skip: archive_size(place, skip))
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


NO_KEYS = (f"--exclude=./{KEYSTORE}", f"--exclude=./{KEYSTORE}.*")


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
    for part in PARTS:
        leave_out = [*NO_KEYS] if part == "metadata" else []
        if part in IMAGES:
            leave_out.append(f"--exclude=./{IMAGES[part]}")
        entry[part] = archive(
            dataset_directory(dataset[f"{part}_dir"], args.owner), partial / f"{dataset['name']}.{part}.tar", leave_out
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


def read_orders(path):
    """The record of the orders, or None if there is none."""
    try:
        # The program that takes the orders is not trusted by root: a link in its directory could lead to a secret, and
        # the copy goes back to that program one day.
        with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
            file = os.fstat(f.fileno())
            # No second name. None at all: the program replaced it just now, and this is the whole old one.
            if not stat.S_ISREG(file.st_mode) or file.st_nlink > 1:
                raise Failure("it is not a plain file")
            return f.read(MOST_ORDERS + 1)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Failure(e.strerror) from e


def save_orders(path, partial):
    """Copies the record of the orders. Returns its entry in the manifest, or None if there is no record."""
    if (content := read_orders(path)) is None:
        return None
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


# ---- the live backup -------------------------------------------------------------------------


def unbroken(command, done=lambda status, answer: None):
    """Runs a command to its end also when a signal comes, so that what it did is known; a second signal
    ends it. Returns its status, its output, its errors and whether a signal came. `done` hears the first two
    before a signal can end the program.
    """
    seen = []

    def note(*_):
        if seen:
            stop()
        seen.append(True)
        say("stopping as soon as the server has answered; once more ends it at once")

    def ignore():
        for s in STOP_SIGNALS:
            signal.signal(s, signal.SIG_IGN)

    handlers = {s: signal.signal(s, note) for s in STOP_SIGNALS if signal.getsignal(s) != signal.SIG_IGN}
    try:
        child = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            errors="replace", preexec_fn=ignore,
        )
        try:
            answer, errors = child.communicate()
        except BaseException:
            child.kill()
            child.wait()
            raise
        done(child.returncode, answer)
    finally:
        for s, handler in handlers.items():
            signal.signal(s, handler)
    return child.returncode, answer, errors, bool(seen)


def plain(text, most=500):
    """What a server or its user says, as one line that a terminal or a log can show."""
    return "".join(c if c.isprintable() else " " for c in str(text)[:most])


def why_not(status, answer, errors):
    """What the command `nerofs` said when it failed."""
    with contextlib.suppress(ValueError, KeyError, TypeError, RecursionError):
        return plain(json.loads(answer)["error"]["message"])
    lines = errors.strip().splitlines()
    return plain(lines[0]) if lines else f"status {status}"


def not_yet(status, answer):
    """Whether nothing was done because no server runs yet, it stops, or other work of the dataset goes on. Then the
    same can be asked again.
    """
    with contextlib.suppress(ValueError, KeyError, TypeError, RecursionError):
        return status != 0 and json.loads(answer)["error"]["code"] in ("unreachable", "stopping", "busy")
    return False


class Patience:
    """How long a run still waits for the server, all in all. After a boot it can take a moment until it answers."""

    def __init__(self, seconds):
        self.left = seconds
        self.said = False

    def wait(self, why):
        """Waits a little; False when the time is over."""
        if self.left <= 0:
            return False
        if not self.said:
            say(f"{why}; waiting for it, up to {self.left} seconds")
            self.said = True
        time.sleep(1)
        self.left -= 1
        return True


@contextlib.contextmanager
def server_image(cli, name, problems, patience):
    """Has the server make an image of a dataset, and releases it in the end, whatever happened."""
    image = None

    def made(status, answer):
        nonlocal image
        with contextlib.suppress(ValueError, KeyError, TypeError, RecursionError):
            answered = json.loads(answer)["result"]["image"]
            if status == 0 and isinstance(answered["id"], str) and ID.fullmatch(answered["id"]):
                image = answered

    def release():
        nonlocal image
        status, answer, errors, stopped = unbroken([cli, "backup-image", "release", name, image["id"]])
        image = None
        if status != 0:
            problems.append(
                f"the image of dataset \"{name}\" was not released, so it takes up space until the server removes it: "
                f"{why_not(status, answer, errors)}"
            )
            say(f"warning: {problems[-1]}")
        if stopped:
            stop()

    try:
        while True:
            status, answer, errors, stopped = unbroken([cli, "backup-image", "make", name, "--output", "json"], made)
            if stopped:
                stop()
            if not not_yet(status, answer) or not patience.wait(why_not(status, answer, errors)):
                break
        if image is None:
            raise Failure(f"the server made no image: {why_not(status, answer, errors)}")
        yield image
    finally:
        if image is not None:
            try:
                release()
            except SystemExit:
                # A signal came before the command began. Now no other can.
                if image is not None:
                    release()
                raise


def image_directories(dataset, image):
    """Where the parts of an image are: (the setting of the dataset, the steps below that directory). Refuses any
    place but the one inside the directories of the dataset.
    """
    places = {}
    for part, root, steps in (
        ("journal", "metadata_dir", (IMAGES["metadata"], image["id"], "journal")),
        ("metadata", "metadata_dir", (IMAGES["metadata"], image["id"], "metadata")),
        ("data", "data_dir", (IMAGES["data"], image["id"])),
    ):
        wanted = [os.path.join(way(dataset[root]), *steps) for way in (os.path.normpath, os.path.realpath)]
        if image.get(f"{part}_dir") not in wanted:
            named = plain(repr(image.get(f"{part}_dir")))
            raise Failure(f"the server named {named} as the {part} of its image, not {wanted[0]}")
        places[part] = (dataset[root], steps)
    return places


def drop_rights(owner):
    """For a child process: only the rights of that user are left. Leaving uid 0 also drops every capability."""
    os.setgroups([])
    os.setresgid(owner[1], owner[1], owner[1])
    os.setresuid(owner[0], owner[0], owner[0])


def open_below(place, steps):
    """Opens a directory below another one and follows no link on the way."""
    here = os.open(place, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    for step in steps:
        above = here
        try:
            here = os.open(step, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=above)
        finally:
            os.close(above)
    return here


def opened_by(owner, action):
    """The descriptor that `action` opens in a process with the rights of that user."""
    ours, theirs = socket.socketpair(type=socket.SOCK_SEQPACKET)
    child = os.fork()
    if child == 0:
        try:
            ours.close()
            drop_rights(owner)
            socket.send_fds(theirs, [b"."], [action()])
        except OSError as e:
            theirs.send(str(e.strerror).encode("utf-8", "replace"))
        finally:
            os._exit(0)
    try:
        theirs.close()
        answer, fds, _, _ = socket.recv_fds(ours, 4096, 1)
    finally:
        ours.close()
        os.waitpid(child, 0)
    if not fds:
        raise Failure(answer.decode("utf-8", "replace") or "the process that opens it was killed")
    return fds[0]


@contextlib.contextmanager
def image_directory(place, server_user):
    """Opens a directory of an image, as dataset_directory() does. The server can change every path of an image at any
    time, so root opens none: a process with the rights of the owner of the dataset does.
    """
    configured, steps = place
    with dataset_directory(configured, server_user) as (top, reader):
        def opening():
            return open_below(top, steps)

        try:
            if reader is None or reader[0] == 0:
                fd = opening()
            else:
                # The group of the directory can be one with more rights than the server has.
                with contextlib.suppress(KeyError):
                    reader = (reader[0], pwd.getpwuid(reader[0]).pw_gid)
                fd = opened_by(reader, opening)
        except (OSError, Failure) as e:
            why = e.strerror if isinstance(e, OSError) else e
            raise Failure(f"{os.path.join(configured, *steps)}, a part of the image, cannot be opened: {why}") from e
    try:
        yield f"/proc/self/fd/{fd}", reader
    finally:
        os.close(fd)


def check_archive(path, part):
    """An image that the server removed while it was read can give an archive that lacks everything."""
    files = []
    with open_regular(path) as f:
        *_, problem = read_archive(f, part, lambda _, member, name, target: files.append(member.isdir()))
    if problem is None and all(files):
        problem = "it holds no file"
    if problem is not None:
        raise Failure(f"the {part} of the image: {problem}")


@contextlib.contextmanager
def files_of(place, owner):
    """Yields a function that opens a file of a directory of an image, with the rights of `owner` and never
    through a link. A process of that user opens the files and hands them over.
    """

    def open_in(directory, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise OSError(errno.EINVAL, "not a regular file")
        return fd

    if owner is None:
        directory = os.open(place, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            def open_here(name):
                try:
                    with reading_the_source():
                        return open_in(directory, name)
                except SourceError:
                    raise
                except OSError as e:
                    raise Failure(f"{name} of the image cannot be opened: {e.strerror}") from e

            yield open_here
        finally:
            os.close(directory)
        return
    ours, theirs = socket.socketpair(type=socket.SOCK_SEQPACKET)
    child = os.fork()
    if child == 0:
        try:
            ours.close()
            drop_rights(owner)
            directory = os.open(place, os.O_RDONLY | os.O_DIRECTORY)
            while name := theirs.recv(4096):
                try:
                    fd = open_in(directory, name)
                except OSError as e:
                    theirs.send(str(e.errno).encode())
                else:
                    socket.send_fds(theirs, [b"."], [fd])
                    os.close(fd)
        finally:
            os._exit(0)
    theirs.close()

    def open_file(name):
        try:
            ours.send(os.fsencode(name))
            answer, fds, _, _ = socket.recv_fds(ours, 4096, 1)
        except OSError as e:
            raise Failure(f"{name} of the image cannot be opened: {e.strerror}") from e
        if not fds:
            number = int(answer) if answer.isdigit() else None
            if number in READ_ERRORS:
                raise SourceError(number, os.strerror(number))
            why = "the process that opens it was killed" if number is None else os.strerror(number)
            raise Failure(f"{name} of the image cannot be opened: {why}")
        if not stat.S_ISREG(os.fstat(fds[0]).st_mode):
            os.close(fds[0])
            raise Failure(f"{name} of the image is not a regular file")
        return fds[0]

    try:
        yield open_file
    finally:
        ours.close()
        os.waitpid(child, 0)


def list_image(place, owner):
    """The files of the data directory of an image, as name and size. It holds packs and the owner file only."""

    def scan():
        found = []
        with os.scandir(place) as entries:
            for entry in entries:
                if len(found) > MOST_PACKS:
                    raise Failure(f"the image holds more than {MOST_PACKS} files")
                status = entry.stat(follow_symlinks=False)
                found.append([entry.name, status.st_mode, status.st_size])
        return found

    files = {}
    for name, mode, size in as_owner(owner, scan):
        if not stat.S_ISREG(mode) or not (name == OWNER_FILE or PACK_NAME.fullmatch(name)):
            raise Failure(f"the image holds {plain(repr(name))}, which is no pack")
        if not 0 <= size <= (MOST_OWNER if name == OWNER_FILE else MOST_PACK):
            raise Failure(f"{name} of the image has {size} bytes, more than the server writes")
        files[name] = size
    if OWNER_FILE not in files:
        raise Failure(f"the image has no {OWNER_FILE}")
    return dict(sorted(files.items()))


def pack_ends(fd, name, size):
    """The header and footer of a pack, or None if it does not look like the pack of that number."""
    if not PACK_NAME.fullmatch(name) or size < PACK_HEADER + PACK_FOOTER:
        return None
    header, footer = os.pread(fd, PACK_HEADER, 0), os.pread(fd, PACK_FOOTER, size - PACK_FOOTER)
    number = bytes.fromhex(name[:16])
    if header[:4] != b"NFPK" or footer[:4] != b"NKPF" or header[46:54] != number or footer[8:16] != number:
        return None
    return header, footer


class SourceError(OSError):
    """The disk of the server does not give something back."""


@contextlib.contextmanager
def reading_the_source():
    try:
        yield
    except OSError as e:
        if e.errno in READ_ERRORS:
            raise SourceError(e.errno, e.strerror) from e
        raise


class NotOurs(OSError):
    """A file or directory that somebody else could have made or changed. Its content is not judged."""


class Noted(NotOurs):
    """A file that was found damaged before."""


def only_we_write(status):
    return status.st_uid == os.geteuid() and not status.st_mode & 0o022


def open_backup_directory(path):
    """Opens a directory of a backup, if only this user can change what is in it."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    if not only_we_write(os.fstat(fd)):
        os.close(fd)
        raise NotOurs(errno.EPERM, "others can change it", str(path))
    return fd


def open_ours(directory, name):
    """Opens a plain file of a backup that only this user can change."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    status = os.fstat(fd)
    if not stat.S_ISREG(status.st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, "not a plain file", name)
    if not only_we_write(status):
        os.close(fd)
        raise NotOurs(errno.EPERM, "others can change it", name)
    if status.st_mode & DAMAGED:
        os.close(fd)
        raise Noted(errno.EIO, "it was found damaged", name)
    return fd


def from_the_disk(fd):
    """Has the next read of a file come from the disk: what is in memory proves nothing. Only what is on the disk
    already is dropped, so after an fsync that is all of it.
    """
    with contextlib.suppress(OSError):
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)


def disk_checksum(fd):
    """The SHA-256 of a file of a backup, read from the disk and not from memory."""
    from_the_disk(fd)
    with open(fd, "rb", buffering=0, closefd=False) as f:
        f.seek(0)
        return sha256_copy(f)[0]


def copy_pack(source, size, directory, name):
    """Copies a file of the image into the backup and to the disk; returns its checksum."""
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    digest, left = hashlib.sha256(), size
    with open(fd, "wb") as sink:
        os.lseek(source, 0, os.SEEK_SET)
        while left > 0:
            with reading_the_source():
                chunk = os.read(source, min(left, 1 << 20))
            if not chunk:
                break
            digest.update(chunk)
            sink.write(chunk)
            left -= len(chunk)
        if left or os.read(source, 1):
            raise Failure(f"{name} changed its size while it was read")
        sink.flush()
        os.fsync(sink.fileno())
    return digest.hexdigest()


def salvage(source, size, directory, name):
    """Copies what the disk of the server still gives back of a pack, with zeros for the rest.

    Returns the checksum of the copy and the numbers of the blocks that are missing.
    """
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    digest, missing = hashlib.sha256(), set()

    def read(at, length):
        """The bytes there, or None."""
        try:
            with reading_the_source():
                chunk = os.pread(source, length, at)
        except SourceError:
            return None
        if len(chunk) != length:
            raise Failure(f"{name} changed its size while it was read")
        return chunk

    with open(fd, "wb") as sink:
        for start in range(0, size, 1 << 20):
            length = min(size - start, 1 << 20)
            chunk = read(start, length) if len(missing) < MOST_BAD_BLOCKS else None
            if chunk is None:
                blocks = []
                for at in range(start, start + length, BLOCK):
                    part = min(start + length - at, BLOCK)
                    block = read(at, part) if len(missing) < MOST_BAD_BLOCKS else None
                    if block is None:
                        missing.add(at // BLOCK)
                    blocks.append(block or bytes(part))
                chunk = b"".join(blocks)
            digest.update(chunk)
            sink.write(chunk)
        sink.flush()
        os.fsync(sink.fileno())
    return digest.hexdigest(), missing


def nearly_same(one, other, size, missing):
    """Whether two packs of one number and size are one pack of which a few blocks were damaged. Of two different
    packs hardly any block is the same: each has its own random numbers.
    """
    blocks = -(-size // BLOCK)
    allowed = min(16, blocks // 4)
    if len(missing) > blocks // 2:
        return False
    different = 0
    for number in range(blocks):
        if number not in missing and os.pread(one, BLOCK, number * BLOCK) != os.pread(other, BLOCK, number * BLOCK):
            different += 1
            if different > allowed:
                return False
    return True


def try_link(source, target, name, checked):
    """Takes a file of a backup over by a hard link; False where the file system makes none, or no more.

    The one rule for links: both directories lie in the directory of the backups and only this user can change them
    (open_backup_directory), and the file is a plain one that only this user can change (open_ours): `checked`,
    which is open. How many names it has says nothing, because every backup that shares it adds one.
    """
    try:
        os.link(name, name, src_dir_fd=source, dst_dir_fd=target, follow_symlinks=False)
    except OSError as e:
        if e.errno in (errno.EMLINK, errno.EPERM, errno.EXDEV, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS):
            return False
        raise
    if not os.path.samestat(os.stat(name, dir_fd=target, follow_symlinks=False), os.fstat(checked)):
        os.unlink(name, dir_fd=target)
        raise Failure(f"{name}: somebody else changes the backups")
    return True


class PackLog:
    """Which files of an unfinished backup are copied completely. A file is on the disk before its line is."""

    def __init__(self, partial):
        self.file = open(partial / PACK_LOG, "x", encoding="utf-8")
        self.waiting = 0

    def add(self, directory, **line):
        # At once, so that a killed run loses nothing; to the disk in groups. A line that a power cut leaves
        # without its file is no harm: the next run reads the file before it takes it.
        self.file.write(json.dumps(line) + "\n")
        self.file.flush()
        self.waiting += 1
        if self.waiting >= LOG_GROUP:
            self.sync(directory)

    def sync(self, directory):
        os.fsync(directory)
        os.fsync(self.file.fileno())
        self.waiting = 0


def read_log(partial):
    """What an interrupted run copied and still has: (dataset id, name) to its line, with the `path` of its directory.

    The last line of a file counts, and one that says `damaged` takes the file out. A torn line is no line.
    """
    copied = {}
    try:
        with open_regular(partial / PACK_LOG) as f:
            for line in f:
                try:
                    entry = json.loads(line)
                    dataset, name, identity = entry["dataset"], entry["name"], entry["id"]
                    good = (
                        DATASET_NAME.fullmatch(dataset) and PACK_NAME.fullmatch(name) and DATASET_ID.fullmatch(identity)
                        and type(entry["bytes"]) is int and SHA256.fullmatch(entry["sha256"])
                        and type(entry.get("read", 0)) is int
                    )
                    if good:
                        copied[identity, name] = entry | {"path": partial / f"{dataset}.data"}
                except (ValueError, KeyError, TypeError, RecursionError):
                    pass
    except OSError:
        pass

    def there(entry):
        with contextlib.suppress(OSError):
            status = os.lstat(entry["path"] / entry["name"])
            return stat.S_ISREG(status.st_mode) and status.st_size == entry["bytes"]
        return False

    return {key: entry for key, entry in copied.items() if "damaged" not in entry and there(entry)}


def keep_work(partial):
    """After an interruption: keeps the packs that were copied, for the next run, and removes the rest.

    Returns whether there was anything to keep.
    """
    copied = read_log(partial)
    if not copied:
        return False
    wanted = {partial / PACK_LOG, *(entry["path"] for entry in copied.values())}
    for path in partial.iterdir():
        if path not in wanted:
            shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
    fsync_dir(partial)
    return True


def set_aside(partial, name):
    """Moves what was copied of a dataset that failed out of a backup that goes on without it.

    Returns the mark that says it is in use, or None if there was nothing to keep.
    """
    copied = [entry for entry in read_log(partial).values() if entry["path"].name == f"{name}.data"]
    if not copied:
        return None
    place = partial.with_name(f"{partial.name.removesuffix('.partial')}.{name}.partial")
    place.mkdir(mode=0o700)
    mark = in_use(place)
    try:
        (partial / f"{name}.data").rename(place / f"{name}.data")
        with open(place / PACK_LOG, "x", encoding="utf-8") as f:
            for entry in copied:
                f.write(json.dumps({key: value for key, value in entry.items() if key != "path"}) + "\n")
            f.flush()
            os.fsync(f.fileno())
        fsync_dir(place)
        fsync_dir(place.parent)
    except BaseException:
        os.close(mark)
        raise
    say(f"what was copied of dataset \"{name}\" stays in {place} for the next live backup")
    return mark


@contextlib.contextmanager
def backups_stay(parent, alone=False, makes=False):
    """While a run reads or links older backups, none of them is removed. `alone`: for the run that removes
    them. `makes`: for the one that makes a backup there. In a directory without backups nobody else leaves a file: it
    may be the empty mount point of a disk that is not there.
    """
    fd = None
    try:
        create = os.O_CREAT if alone or makes or any(parent.glob("nerofs-*")) else 0
        fd = os.open(parent / LOCK, os.O_RDWR | create | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode) or status.st_uid != os.geteuid() or status.st_mode & 0o077:
            raise NotOurs(errno.EPERM, "others can change it", str(parent / LOCK))
        end = time.monotonic() + LOCK_PATIENCE
        waits = False
        while True:
            try:
                fcntl.flock(fd, (fcntl.LOCK_EX if alone else fcntl.LOCK_SH) | fcntl.LOCK_NB)
                break
            except BlockingIOError as e:
                if alone:
                    raise Failure(f"{parent}: another backup, drill or restore works there now; nothing was removed") from e
                if time.monotonic() > end:
                    raise Failure(f"{parent}: another run removes old backups there and does not end") from e
                if not waits:
                    say(f"waiting until another run has removed old backups from {parent}")
                waits = True
                time.sleep(0.2)
    except OSError as e:
        # A disk that is read-only or keeps no locks, or another user. Whoever only reads goes on.
        if fd is not None:
            os.close(fd)
            fd = None
        if alone:
            raise Failure(f"{parent / LOCK}: {e.strerror}: a backup could be in use, so nothing was removed") from e
    except BaseException:
        os.close(fd)
        raise
    try:
        yield
    finally:
        if fd is not None:
            os.close(fd)


def finished_backups(parent):
    """The finished backups in a directory, the newest first; those with a date in the future last.

    Only those that nobody but this user can change.
    """
    found = []
    for path in parent.glob("nerofs-*"):
        try:
            datetime.datetime.strptime(path.name, NAME)
            os.close(open_backup_directory(path))
            manifest = read_manifest(path)
        except NotOurs:
            say(f"warning: nothing is taken over from {path.name}: others can change it")
            continue
        except (ValueError, Failure, OSError):
            continue
        found.append((read_time(manifest["created"]), path, manifest))
    soon = datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=5)
    return sorted(found, key=lambda b: (b[0] <= soon, b[0], b[1].name), reverse=True)


def packs_of(earlier, identity):
    """The backups that hold packs of this dataset: (path, dataset name, its entry in the manifest)."""
    for _, path, manifest in earlier:
        if manifest["format"] == FORMAT_LIVE:
            for name, parts in manifest["datasets"].items():
                if parts["id"] == identity:
                    yield path, name, parts


def base_of(earlier, identity):
    """The newest backup of this dataset whose list can be read: (its data directory, the list by name)."""
    for path, name, parts in packs_of(earlier, identity):
        try:
            packs = read_packs(path, parts["data"])
        except (Failure, OSError) as e:
            say(f"warning: nothing is taken over from {path.name}: {e}")
            continue
        # What was damaged on the server is copied again: it may be repaired.
        return path / f"{name}.data", {p["name"]: p for p in packs if "damaged" not in p}
    return None, {}


def lose_proof(backup):
    """What a backup passed is not true any more."""
    with contextlib.suppress(FileNotFoundError):
        (backup / PROOF).unlink()
        fsync_dir(backup)


def mark_damaged(source, relative):
    """Notes on the backup disk that a file of a backup is damaged, for every backup that shares it.

    Returns the backups that have the file, and why the note could not be made, or None.
    """
    path, holders, problem = source / relative, {source}, None
    try:
        status = os.lstat(path)
        inode = (status.st_dev, status.st_ino)
        for backup in source.parent.glob("nerofs-*"):
            for same in (backup / relative, *backup.glob(f"*.data/{path.name}")):
                with contextlib.suppress(OSError):
                    there = os.lstat(same)
                    if (there.st_dev, there.st_ino) == inode:
                        holders.add(backup)
        if stat.S_ISREG(status.st_mode):
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                # Whoever owns the directory can exchange the file meanwhile.
                now = os.fstat(fd)
                if (now.st_dev, now.st_ino) != inode or not stat.S_ISREG(now.st_mode):
                    problem = "another file is in its place now"
                else:
                    os.fchmod(fd, stat.S_IMODE(now.st_mode) | DAMAGED)
                    os.fsync(fd)
                    if not os.fstat(fd).st_mode & DAMAGED:
                        problem = "the file system keeps no such note"
            finally:
                os.close(fd)
    except FileNotFoundError:
        pass
    except OSError as e:
        problem = e.strerror
    for backup in holders:
        try:
            lose_proof(backup)
        except OSError as e:
            problem = e.strerror
    return sorted(holders), problem


def read_waiting():
    """What could not be noted on a backup disk: a list of (file, inode)."""
    try:
        with open_regular(STATE / NOT_NOTED) as f:
            return [(Path(file), int(inode)) for file, inode in json.loads(f.read(1 << 20))]
    except FileNotFoundError:
        return []
    except (OSError, ValueError, TypeError, RecursionError) as e:
        say(f"warning: {STATE / NOT_NOTED} cannot be read: {e}")
        return []


def write_waiting(waiting):
    if waiting:
        write_file(STATE / NOT_NOTED, json.dumps([[str(file), inode] for file, inode in waiting]) + "\n", 0o600)
    else:
        (STATE / NOT_NOTED).unlink(missing_ok=True)


def note_damage(source, relative):
    """Notes that a file of a backup is damaged, so that no later backup takes it over and none that has it counts
    as proven. Returns the names of the other backups that have it.
    """
    source = source.resolve()
    holders, problem = mark_damaged(source, relative)
    if problem is not None:
        path = source / relative
        said = f"WARNING: the damage of {path} could not be noted on the backup disk ({problem})"
        try:
            try:
                inode = os.lstat(path).st_ino
            except OSError:
                inode = 0
            STATE.mkdir(mode=0o755, exist_ok=True)
            waiting = read_waiting()
            if (path, inode) not in waiting:
                write_waiting([*waiting, (path, inode)])
            say(f"{said}; it is in {STATE / NOT_NOTED}, and the next backup or 'status' tries again")
        except OSError as e:
            say(f"{said}, nor in {STATE} ({e.strerror}): run 'nerofs-backup verify' again before the next backup")
    return [backup.name for backup in holders if backup != source]


def note_what_waits(parent):
    """Tries again to note damage in the backups of a directory. Returns the files where it still does not work."""
    waiting, left, still = read_waiting(), [], []
    if not waiting:
        return []
    parent = parent.resolve()
    there = any(parent.glob("nerofs-*"))
    for file, inode in waiting:
        # Beside a backup, or in its directory of packs.
        source = next((above for above in file.parents if above.parent == parent), None)
        if source is None or not there:
            # Of another disk, or this one is not mounted.
            left.append((file, inode))
            continue
        try:
            same = os.lstat(file).st_ino == inode
        except FileNotFoundError:
            same = False
        except OSError:
            same = True
        if same and mark_damaged(source, file.relative_to(source))[1] is not None:
            left.append((file, inode))
            still.append((file, inode))
    if left != waiting:
        try:
            write_waiting(left)
        except OSError as e:
            say(f"warning: {STATE / NOT_NOTED}: {e.strerror}")
    return still


def damaged_files(backup):
    """The files of a backup that were found damaged on the backup disk."""
    found = []
    for directory in (backup, *backup.glob("*.data")):
        with os.scandir(directory) as entries:
            for entry in entries:
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISREG(mode) and mode & DAMAGED:
                    found.append(entry.name)
    return sorted(found)


def name_damaged(earlier, identity, dataset, base, pack, checksum):
    """Notes that a pack in the directory `base` of a backup is damaged, and says loudly which backups have it."""
    shares = [base.parent.name, *note_damage(base.parent, f"{base.name}/{pack}")]
    lists = []
    for path, name, parts in packs_of(earlier, identity):
        if path.name not in shares:
            with contextlib.suppress(Failure, OSError):
                if any(p["name"] == pack and p["sha256"] == checksum for p in read_packs(path, parts["data"])):
                    lists.append(path.name)
    say(f"WARNING: DAMAGED BACKUP FILE: {pack} of dataset \"{dataset}\" does not match its checksum on the backup disk. "
        "It is copied anew from the server. Check the backup disk.")
    say(f"WARNING: these older backups have the damaged file and cannot be restored completely: {', '.join(shares)}")
    if lists:
        say(f"WARNING: these older backups hold the same file; run 'nerofs-backup verify' on them: {', '.join(lists)}")


def reusable(dataset, server_user, earlier, resumable):
    """Before the images are made: about how much room a live backup of a dataset needs on the backup disk,
    and how large all of it is.
    """
    name = dataset["name"]
    known = set()
    for _, path, manifest in earlier:
        if manifest["format"] == FORMAT_LIVE and name in manifest["datasets"]:
            with contextlib.suppress(Failure, OSError):
                packs = read_packs(path, manifest["datasets"][name]["data"])
                known = {(p["name"], p["bytes"]) for p in packs if "damaged" not in p}
                break
    known |= {(file, entry["bytes"]) for (_, file), entry in resumable.items()}

    def sizes(directory):
        found = []
        with os.scandir(directory) as entries:
            for entry in entries:
                if PACK_NAME.fullmatch(entry.name) or entry.name == METADATA_FILE:
                    with contextlib.suppress(FileNotFoundError):
                        found.append([entry.name, entry.stat(follow_symlinks=False).st_size])
        return found

    new = total = 0
    try:
        for part in ("metadata", "data"):
            with dataset_directory(dataset[f"{part}_dir"], server_user) as (place, reader):
                for file, size in as_owner(reader, lambda place=place: sizes(place)):
                    total += size
                    new += 0 if (file, size) in known else size
    except OSError as e:
        raise Failure(f"dataset \"{name}\" was not backed up: {e.filename}: {e.strerror}") from e
    except Failure as e:
        raise Failure(f"dataset \"{name}\" was not backed up: {e}") from e
    return new, total


def verify_new_packs(server, directory, reader, names):
    """Asks `nerofs-server verify-packs` whether packs are whole: their content, not only what a copy has in common
    with them. Returns why not, for each that is not.
    """
    try:
        # The directory is held open, so nobody can put another one in its place.
        done = subprocess.run(
            [server, "verify-packs", "--dir", "."], input="".join(f"{name}\n" for name in names), capture_output=True,
            encoding="utf-8", errors="replace", check=False, **run_as(reader) | {"cwd": directory},
        )
    except OSError as e:
        raise Failure(f"{server}: {e.strerror}") from e
    try:
        report = json.loads(done.stdout)
        damaged = {d["name"]: plain(d["reason"], 200) for d in report["damaged"]}
        if done.returncode == 0 and report["checked"] == len(names) and damaged.keys() <= set(names):
            return damaged
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    lines = done.stderr.strip().splitlines() or [f"an answer that this tool does not understand, status {done.returncode}"]
    raise Failure(plain(lines[-1].removeprefix("nerofs-server: ")))


class DataCopy:
    """Saves the data of one image: takes over what backups have, copies the rest and has it checked."""

    def __init__(self, args, partial, name, log, earlier, resumable):
        self.args, self.partial, self.name, self.log = args, partial, name, log
        self.earlier, self.resumable = earlier, resumable
        self.now = int(time.time())
        # Of each file saved: its line in the list.
        self.records = {}
        # Packs whose content was not checked yet, and why it could not be.
        self.unchecked, self.unchecked_bytes, self.no_check = [], 0, None
        self.damaged, self.taken, self.read_back = [], [], set()
        # Of packs that the disk of the server does not give back completely: the blocks that are missing.
        self.missing = {}
        self.sources = {}
        data = partial / f"{name}.data"
        data.mkdir(mode=0o700)
        self.target = open_backup_directory(data)

    def close(self):
        for fd in (self.target, *self.sources.values()):
            os.close(fd)

    def directory(self, path):
        if path not in self.sources:
            self.sources[path] = open_backup_directory(path)
        return self.sources[path]

    def note(self, file):
        """Writes into the log what the list says about a pack; the time only if it was read back from the disk."""
        record = {key: value for key, value in self.records[file].items() if key != "read" or file in self.read_back}
        self.log.add(self.target, dataset=self.name, id=self.identity, **record)

    def to_check(self, file):
        self.unchecked.append(file)
        self.unchecked_bytes += self.records[file]["bytes"]
        if len(self.unchecked) >= CHECK_FILES or self.unchecked_bytes >= CHECK_BYTES:
            self.check()

    def copy(self, file, source):
        size = self.files[file]
        try:
            checksum = copy_pack(source, size, self.target, file)
        except SourceError:
            if file == OWNER_FILE:
                raise
            os.unlink(file, dir_fd=self.target)
            checksum, self.missing[file] = salvage(source, size, self.target, file)
        self.records[file] = {"name": file, "bytes": size, "sha256": checksum, "read": self.now}
        if file == OWNER_FILE:
            return
        self.records[file]["unchecked"] = True
        if file in self.missing:
            self.too_many_missing()
            self.replace_damaged(file, "the disk does not give all of it back")
        else:
            self.note(file)
            self.to_check(file)

    def too_many_missing(self):
        if len(self.missing) > max(MOST_BAD_PACKS, len(self.files) // 10):
            raise Failure(f"the disk of the server does not give back {len(self.missing)} packs: replace it")

    def ends(self, source, file):
        """The header and footer of a pack of the image, or None if they are damaged."""
        try:
            with reading_the_source():
                return pack_ends(source, file, self.files[file])
        except SourceError:
            return None

    def still_is(self, source, entry):
        """Whether a pack of the image is what an earlier run copied, but did not have checked."""
        os.lseek(source, 0, os.SEEK_SET)
        try:
            with open(source, "rb", buffering=0, closefd=False) as f, reading_the_source():
                return sha256_copy(f)[0] == entry["sha256"]
        except SourceError:
            return False

    def open_source(self, file):
        source = self.open_image(file)
        if os.fstat(source).st_size != self.files[file]:
            os.close(source)
            raise Failure(f"{file} of the image changed its size")
        return source

    def resume(self, file):
        """From an interrupted run: only what agrees in everything. It is read once after the interruption, because a
        disk can have promised more than it had written. What was read back then need not be read by the third run too,
        or the first backup of a large dataset would spend its nights reading.
        """
        size = self.files[file]
        entry = self.resumable.get((self.identity, file))
        if entry is None or entry["bytes"] != size:
            return
        with contextlib.ExitStack() as opened:
            try:
                source = self.open_source(file)
            except SourceError:
                return
            opened.callback(os.close, source)
            ends = self.ends(source, file)
            try:
                directory = self.directory(entry["path"])
                old = open_ours(directory, file)
            except OSError:
                return
            opened.callback(os.close, old)
            if ends is None or os.fstat(old).st_size != size or pack_ends(old, file, size) != ends:
                return
            if entry.get("unchecked") and not self.still_is(source, entry):
                return
            read = entry.get("read")
            if read is None:
                try:
                    if disk_checksum(old) != entry["sha256"]:
                        say(f"{file}, which an interrupted run copied, is not whole and is copied again")
                        return
                except OSError:
                    return
                read = self.now
            self.records[file] = {"name": file, "bytes": size, "sha256": entry["sha256"], "read": read}
            self.read_back.add(file)
            if entry.get("unchecked"):
                self.records[file]["unchecked"] = True
            # The line first: until the file has moved, the older log is the one that counts.
            self.note(file)
            os.rename(file, file, src_dir_fd=directory, dst_dir_fd=self.target)
        if entry.get("unchecked"):
            self.to_check(file)

    def take_over(self, file, ends, source):
        """From the backup before. Never by the name alone: a number can be given to another pack."""
        if (entry := self.listed.get(file)) is None:
            return False
        size = self.files[file]
        damaged, same, old = True, False, None
        try:
            try:
                directory = self.directory(self.base)
                old = open_ours(directory, file)
                status = os.fstat(old)
                if status.st_ino in self.args.not_noted:
                    return False
                if status.st_size == entry["bytes"]:
                    same = status.st_size == size and pack_ends(old, file, size) == ends
                    # If not: another pack under this number, or damage at an end of the file.
                    damaged = not same and disk_checksum(old) != entry["sha256"]
            except NotOurs:
                damaged = False
            except OSError:
                pass
            if damaged:
                name_damaged(self.earlier, self.identity, self.name, self.base, file, entry["sha256"])
            if not same or entry.get("unchecked") and not self.still_is(source, entry):
                return False
            if not try_link(directory, self.target, file, old):
                return False
        finally:
            if old is not None:
                os.close(old)
        self.records[file] = dict(entry)
        self.taken.append(file)
        if entry.get("unchecked"):
            self.to_check(file)
        return True

    def check(self):
        """Has the server's program look into the new packs. A copy has the same checksum as a damaged original."""
        names, self.unchecked, self.unchecked_bytes = self.unchecked, [], 0
        if not names:
            return
        try:
            damaged = verify_new_packs(self.server, self.place, self.reader, names)
        except Failure as e:
            # Perhaps the image is gone.
            for file in names:
                with contextlib.suppress(SourceError):
                    os.close(self.open_source(file))
            if self.no_check is None:
                say(f"warning: new packs of dataset \"{self.name}\" were not checked: {e}")
            self.no_check = str(e)
            return
        for file in names:
            if file in damaged:
                self.replace_damaged(file, damaged[file])
            else:
                del self.records[file]["unchecked"]
                self.note(file)

    def replace_damaged(self, file, reason):
        """The server's own pack is damaged. An older backup may have it from a better time."""
        start = f"DAMAGED ON THE SERVER: {file} of dataset \"{self.name}\": "
        next_step = f"Next: nerofs scrub start {self.name} (docs/OPERATIONS.md, section 5.10)"
        opens = file not in self.missing and reason.startswith(CHUNK_DAMAGED)
        if file in self.missing or "the disk does not give" in reason:
            # The copy can be better than what the server's program could read, or have zeros where they do little harm.
            try:
                with contextlib.closing(open(open_ours(self.target, file), "rb")) as mine:
                    found = self.what_is_wrong(mine.fileno(), file)
                if found is None:
                    self.records[file].pop("unchecked", None)
                    self.note(file)
                    say(f"WARNING: {start}{reason}. This backup has it whole. {next_step}")
                    return
                opens = found.startswith(CHUNK_DAMAGED)
            except (Failure, OSError) as e:
                say(f"warning: the copy of {file} cannot be looked at: {e}")
        if (path := self.whole_one(file)) is not None:
            self.note(file)
            say(f"WARNING: {start}{reason}. {path.name} has it whole, and this backup took it from there. {next_step}")
            return
        self.damaged.append(file)
        self.records[file]["damaged"] = reason
        del self.records[file]["unchecked"]
        self.note(file)
        if opens:
            say(f"WARNING: {start}{reason}. The backup goes on and holds what is left of it.")
            return
        # Without a pack a dataset opens and lacks some files. With one like this it does not open.
        os.unlink(file, dir_fd=self.target)
        del self.records[file]
        say(f"WARNING: {start}{reason}. The backup goes on and leaves it out: no dataset opens with it.")

    def whole_one(self, file):
        """Looks in the older backups for a pack that is whole, and puts it in the place of the damaged one.
        Returns the backup that had it, or None.
        """
        size, tried = self.files[file], {self.records[file]["sha256"]}
        with contextlib.closing(open(open_ours(self.target, file), "rb")) as mine:
            ends = pack_ends(mine.fileno(), file, size)
            for path, name, parts in packs_of(self.earlier, self.identity):
                old = None
                try:
                    entry = next((p for p in read_packs(path, parts["data"]) if p["name"] == file), None)
                    if entry is None or "damaged" in entry or entry["bytes"] != size or entry["sha256"] in tried:
                        continue
                    directory = self.directory(path / f"{name}.data")
                    old = open_ours(directory, file)
                    if os.fstat(old).st_size != size or disk_checksum(old) != entry["sha256"]:
                        continue
                    if (ends is None or pack_ends(old, file, size) != ends) and not nearly_same(
                        mine.fileno(), old, size, self.missing.get(file, ())
                    ):
                        continue
                    tried.add(entry["sha256"])
                    if self.what_is_wrong(old, file) is not None:
                        continue
                    os.unlink(file, dir_fd=self.target)
                    if try_link(directory, self.target, file, old):
                        self.read_back.add(file)
                    else:
                        copy_pack(old, size, self.target, file)
                    self.records[file] = {"name": file, "bytes": size, "sha256": entry["sha256"], "read": self.now}
                    return path
                except (Failure, OSError) as e:
                    if not self.is_here(file, mine.fileno()):
                        # Half of another one lies there, or nothing. An error of this disk ends the backup now.
                        with contextlib.suppress(FileNotFoundError):
                            os.unlink(file, dir_fd=self.target)
                        copy_pack(mine.fileno(), size, self.target, file)
                        return None
                    say(f"warning: {file} of {path.name} cannot be used: {e}")
                finally:
                    if old is not None:
                        os.close(old)
        return None

    def is_here(self, file, pack):
        """Whether a file of this backup is still the open one."""
        try:
            return os.path.samestat(os.stat(file, dir_fd=self.target, follow_symlinks=False), os.fstat(pack))
        except FileNotFoundError:
            return False

    def what_is_wrong(self, pack, file):
        """Has a pack of a backup checked; None if it is whole. The user of the server cannot open the backup, so it
        gets a copy.
        """
        workdir = scratch_parent(self.args.workdir)
        owner = None if self.reader is None or self.reader[0] == 0 else self.reader
        check_workdir(workdir, owner)
        with tempfile.TemporaryDirectory(prefix="nerofs-drill-", dir=workdir) as scratch:
            # From here on by what is open, and through no link.
            above = in_use(scratch)
            try:
                # The outer directory stays ours, so that the next run can remove it after a power cut.
                os.mkdir("pack", 0o700, dir_fd=above)
                place = os.open("pack", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=above)
                try:
                    copy_pack(pack, self.files[file], place, file)
                    if owner is not None:
                        os.chown(file, *owner, dir_fd=place, follow_symlinks=False)
                        # Last: from now on that user can change what is in it.
                        os.fchown(place, *owner)
                    return verify_new_packs(self.server, f"/proc/self/fd/{place}", owner, [file]).get(file)
                finally:
                    os.close(place)
            finally:
                os.close(above)

    def run(self, place, image, kept):
        """Saves everything. Returns the entry of the data in the manifest."""
        self.server = find_server(self.args.server)
        with image_directory(place, self.args.owner) as (self.place, self.reader):
            self.files = list_image(self.place, self.reader)
            packs = [size for file, size in self.files.items() if file != OWNER_FILE]
            if (len(packs), sum(packs)) != (image.get("packs"), image.get("pack_bytes")):
                raise Failure(
                    f"the image has {len(packs)} packs of {sum(packs)} bytes, not as many as the server made: was it "
                    "removed meanwhile?"
                )
            with files_of(self.place, self.reader) as self.open_image:
                self.identity = self.read_identity()
                self.base, self.listed = base_of(self.earlier, self.identity)
                for file in self.files:
                    self.resume(file)
                self.check()
                self.log.sync(self.target)
                # All that is of use of them is here now, and the next run finds it here. What else they hold takes room.
                for path in list(kept):
                    if (path / f"{self.name}.data").is_dir():
                        shutil.rmtree(path / f"{self.name}.data", ignore_errors=True)
                        if not read_log(path):
                            shutil.rmtree(path, ignore_errors=True)
                            kept.remove(path)
                rest = [file for file in self.files if file not in self.records]
                need_space(
                    self.partial,
                    sum(self.files[f] for f in rest if self.listed.get(f, {}).get("bytes") != self.files[f]),
                    f"dataset \"{self.name}\"",
                )
                for file in rest:
                    self.save(file)
                self.check()
                self.read_again(self.taken)
                self.check()
        self.log.sync(self.target)
        return self.write_list()

    def read_identity(self):
        fd = self.open_image(OWNER_FILE)
        try:
            identity = os.pread(fd, 128, 0).decode("utf-8", "replace").split("\n")[0].strip()
        finally:
            os.close(fd)
        if not DATASET_ID.fullmatch(identity):
            raise Failure(f"{OWNER_FILE} of the image names no dataset")
        return identity

    def save(self, file):
        try:
            source = self.open_source(file)
        except SourceError as e:
            if file == OWNER_FILE:
                raise
            self.missing[file] = set()
            self.too_many_missing()
            self.damaged.append(file)
            say(f"WARNING: DAMAGED ON THE SERVER: {file} of dataset \"{self.name}\" cannot be opened ({e.strerror}). The backup "
                "goes on and leaves it out.")
            return
        try:
            ends = self.ends(source, file)
            if ends is None or not self.take_over(file, ends, source):
                self.copy(file, source)
        finally:
            os.close(source)

    def read_again(self, taken):
        """Files that backups share rot together: a part of them is read in every run, so that all are read
        in about 30.
        """
        records = self.records
        # A time in the future counts as never.
        taken.sort(key=lambda file: (records[file]["read"] if records[file]["read"] <= self.now else 0, file))
        due = -(-sum(records[file]["bytes"] for file in taken) // READ_AGAIN)
        for file in taken:
            if due <= 0:
                break
            record = records[file]
            due -= record["bytes"]
            try:
                old = open_ours(self.target, file)
                try:
                    status = os.fstat(old)
                    good = status.st_size == record["bytes"] and disk_checksum(old) == record["sha256"]
                finally:
                    os.close(old)
            except OSError:
                good = False
            if good:
                record["read"] = self.now
                continue
            name_damaged(self.earlier, self.identity, self.name, self.base, file, record["sha256"])
            os.unlink(file, dir_fd=self.target)
            del records[file]
            # This copies it, also if the damage could not be noted.
            del self.listed[file]
            self.save(file)
            if records.get(file, record)["sha256"] != record["sha256"]:
                say(f"WARNING: the server's own {file} of dataset \"{self.name}\" is not what an earlier backup read "
                    f"either: check the dataset (nerofs scrub start {self.name})")

    def write_list(self):
        listing = self.partial / f"{self.name}.packs.json"
        digest, size = hashlib.sha256(), 0
        with open(listing, "xb") as f:
            # Line by line: it can have millions.
            for number, file in enumerate(sorted(self.records)):
                line = (b",\n" if number else b"[\n") + json.dumps(self.records[file]).encode()
                digest.update(line)
                size += f.write(line)
            digest.update(b"\n]\n")
            size += f.write(b"\n]\n")
            f.flush()
            os.fsync(f.fileno())
        entry = {"file": listing.name, "sha256": digest.hexdigest(), "bytes": size}
        # A list that no restore can read must be noticed now.
        read_packs(self.partial, entry)
        return entry


def copy_image(args, dataset, partial, earlier, resumable, kept, log, problems):
    """Has the server make an image of a dataset and saves it. Returns its entry in the manifest."""
    name = dataset["name"]
    with server_image(args.cli, name, problems, args.patience) as image:
        places = image_directories(dataset, image)
        entry = {}
        if is_encrypted(dataset):
            # The server has made sure of a good copy of the keys before it gave the image out.
            if not valid_keys(image.get("keys")) or type(image.get("root_key_checked")) not in (int, type(None)):
                raise Failure("the server did not say which keys the image needs")
            entry["keys"] = image["keys"]
        elif image.get("keys") is not None:
            raise Failure("the server says the image is encrypted, but the configuration does not")
        for key in ("lsn", "taken"):
            if type(image.get(key)) is int and 0 <= image[key] < 1 << 64:
                entry[key] = image[key]
        need = image.get("metadata_bytes")
        need_space(partial, need if type(need) is int and need > 0 else 0, f"the metadata of dataset \"{name}\"")
        for part in ("journal", "metadata"):
            target = partial / f"{name}.{part}.tar"
            entry[part] = archive(
                image_directory(places[part], args.owner), target, NO_KEYS if part == "metadata" else (),
                # Whatever it is given to read, it leaves room on the backup disk.
                most=shutil.disk_usage(partial).free - RESERVE,
            )
            check_archive(target, part)
        data = DataCopy(args, partial, name, log, earlier, resumable)
        try:
            entry["data"] = data.run(places["data"], image, kept)
        finally:
            data.close()
        entry["id"] = data.identity
    next_step = (
        f"keep your older backups, look at the disk of the server, then: nerofs scrub start {name} "
        "(docs/OPERATIONS.md, section 5.10)"
    )
    data.damaged = sorted(set(data.damaged))
    if data.damaged:
        entry["damaged"] = data.damaged
        problems.append(
            f"{len(data.damaged)} pack(s) of dataset \"{name}\" are damaged on the server and not whole in this backup "
            f"({', '.join(entry['damaged'][:5])}{', ...' if len(data.damaged) > 5 else ''}); all else is saved. Next: {next_step}"
        )
    elif any(type(image.get(key)) is int and image[key] > 0 for key in ("damaged_chunks", "damaged_files")):
        problems.append(f"the server knows of damage in dataset \"{name}\", which is in this backup too. Next: {next_step}")
    if data.no_check is not None:
        problems.append(
            f"new packs of dataset \"{name}\" are saved but were not checked, and the next backup tries again: {data.no_check}"
        )
    return entry


def forget_dataset(partial, name):
    """Removes what was saved of a dataset that is left out after all."""
    for part in PARTS:
        (partial / f"{name}.{part}.tar").unlink(missing_ok=True)
    (partial / f"{name}.packs.json").unlink(missing_ok=True)
    shutil.rmtree(partial / f"{name}.data", ignore_errors=True)


def record_orders(args, partial, manifest, problems):
    try:
        if (orders := save_orders(args.orders, partial)) is not None:
            manifest["orders"] = orders
    except Failure as e:
        problems.append(f"{args.orders}, the record of the orders from NeroNet, was not backed up: {e}")


def save_stopped(args, datasets, partial, owner, manifest, left_out, *_):
    """Saves the datasets while the server is stopped. Returns what went wrong beside them."""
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
                forget_dataset(partial, d["name"])
                left_out[d["name"]] = f"dataset \"{d['name']}\" was not backed up: {e}"
                say(f"warning: {left_out[d['name']]}")
        if not manifest["datasets"]:
            raise Failure("; ".join(left_out.values()))
        manifest["left_out"] = sorted(left_out)
        # While the server is stopped no order can be done, so it fits the datasets.
        record_orders(args, partial, manifest, problems)
    return problems


def save_live(args, datasets, partial, owner, manifest, left_out, earlier, resumable, kept):
    """Saves an image of each dataset while the server goes on. Returns what went wrong beside them."""
    problems = []
    shutil.copyfile(args.config, partial / CONFIG_COPY)
    # Before the images: every space that this record says NeroNet made is then in them. The other way round it
    # could name a space that a restored dataset does not have, and whose number it can give to another one.
    record_orders(args, partial, manifest, problems)
    log, marks = PackLog(partial), []
    try:
        fsync_dir(partial)
        for d in datasets:
            say(f"copying dataset \"{d['name']}\"")
            try:
                manifest["datasets"][d["name"]] = copy_image(
                    args, d, partial, earlier, resumable, kept, log, problems
                )
            except (Failure, OSError) as e:
                try:
                    if (mark := set_aside(partial, d["name"])) is not None:
                        marks.append(mark)
                except (Failure, OSError) as problem:
                    say(f"warning: what was copied of it is lost: {problem}")
                forget_dataset(partial, d["name"])
                left_out[d["name"]] = f"dataset \"{d['name']}\" was not backed up: {e}"
                say(f"warning: {left_out[d['name']]}")
    finally:
        log.file.close()
        for mark in marks:
            os.close(mark)
    if not manifest["datasets"]:
        raise Failure("; ".join([*left_out.values(), *problems]))
    manifest["left_out"] = sorted(left_out)
    manifest["saved_with_a_stop"] = sorted(args.saved_with_a_stop)
    if "orders" in manifest:
        with contextlib.suppress(Failure, ValueError, KeyError, TypeError, RecursionError):
            then = json.loads((partial / ORDERS_COPY).read_bytes())["spaces"]
            if json.loads(read_orders(args.orders))["spaces"] != then:
                say("warning: NeroNet made a space during this backup. A restore of it does not know that the space is "
                    "NeroNet's: compare 'nerofs space list' with NeroNet then (docs/OPERATIONS.md, section 5.12)")
    return problems


def saved_lately(parent, name):
    """The newest backup that passed its drill, holds this dataset and is not too old beside live ones, or None."""
    now = datetime.datetime.now(datetime.UTC)
    for made, path, manifest in finished_backups(parent):
        if name in manifest["datasets"] and proven(path) is not None:
            age = now - made
            return path if -datetime.timedelta(minutes=5) <= age <= datetime.timedelta(days=STOP_DAYS) else None
    return None


def create(args):
    configured = load_config(args.config)
    parent = args.to.resolve()
    if not parent.is_dir():
        raise Failure(f"{parent}: not a directory; create it (or mount the backup disk) first")
    cli = args.cli
    if args.live:
        args.cli = shutil.which(cli)
        if args.cli is None:
            raise Failure(f"{cli}: not found; name the command `nerofs` with --cli")
        # It checks the packs.
        find_server(args.server)
        args.patience = Patience(SERVER_PATIENCE)
        if args.service is not None:
            say(f"with --live nothing is stopped: {args.service} stays as it is")
    args.not_noted = {inode for _, inode in note_what_waits(parent)}
    args.saved_with_a_stop = set()
    datasets, size, left_out = [], 0, {}
    for d in configured:
        try:
            check_supported(args.config, d)
            if args.live and not is_object(d):
                if (backup := saved_lately(parent, d["name"])) is not None:
                    args.saved_with_a_stop.add(d["name"])
                    say(f"dataset \"{d['name']}\" is in native mode and not in live backups; {backup.name} has it")
                    left_out[d["name"]] = "it is in native mode"
                    continue
                raise Failure(
                    f"dataset \"{d['name']}\" was not backed up: it is in native mode, which a live backup cannot save, and no "
                    f"backup of the last {STOP_DAYS} days that passed its drill has it. Make one with a stop for all datasets, "
                    f"every week: nerofs-backup create --to {parent} --service nerofs --drill (docs/OPERATIONS.md, section 6.4)"
                )
            if is_encrypted(d):
                check_key_place(args, d, parent)
            if not args.live:
                size += readable_size(d, args.owner)
            datasets.append(d)
        except Failure as e:
            say(f"warning: {e}")
            left_out[d["name"]] = str(e)
    if not datasets:
        raise Failure("; ".join(left_out.values()) + ("; a live backup has nothing to save" if args.live else ""))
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
    # A live backup goes on from what an interrupted one had copied, and removes that only when it is done.
    with backups_stay(parent, makes=True), leftovers(parent, ".nerofs-*.partial", **{"keep": read_log} if args.live else {}) as kept:
        write_backup(args, parent, datasets, size, left_out, kept)


def write_backup(args, parent, datasets, size, left_out, kept):
    """The part of `create` after the datasets are chosen. `size`: what format 1 is about to archive."""
    earlier, resumable, new_size = [], {}, size
    if args.live:
        earlier = finished_backups(parent)
        for path in kept:
            resumable.update(read_log(path))
        sizes = {}
        for d in list(datasets):
            try:
                sizes[d["name"]] = reusable(d, args.owner, earlier, resumable)
            except Failure as e:
                say(f"warning: {e}")
                left_out[d["name"]] = str(e)
                datasets.remove(d)
        if not datasets:
            raise Failure("; ".join(left_out.values()))
        new_size, size = (sum(part) for part in zip(*sizes.values()))
        if kept and shutil.disk_usage(parent).free < new_size + RESERVE:
            # What the dataset has no more takes room there too. Without all of it there may be enough.
            anew = sum(reusable(d, args.owner, earlier, {})[0] for d in datasets)
            if shutil.disk_usage(parent).free + sum(map(own_room, kept)) >= anew + RESERVE:
                say("the backup disk is short of room, so what interrupted runs had copied goes")
                for path in kept:
                    shutil.rmtree(path, ignore_errors=True)
                kept.clear()
                resumable, new_size = {}, anew
    # All of this before the service is stopped: a mistake must not cost an outage.
    need_space(parent, new_size, "this backup")
    owner = owner_ids(args.owner) if args.drill or any(map(is_encrypted, datasets)) else None
    if args.drill:
        find_server(args.server)
        workdir = scratch_parent(args.workdir)
        both = workdir.stat().st_dev == parent.stat().st_dev
        try:
            check_workdir(workdir, owner)
            remove_leftovers(workdir, "nerofs-drill-*")
            need = size + new_size if both else size
            need_space(workdir, need, "this backup with its drill" if both else "the drill")
        except Failure as e:
            # A backup without a proof is better than none; the drill reports the failure in the end.
            say(f"warning: {e}")
    while True:
        started = datetime.datetime.now(datetime.UTC)
        final = parent / started.strftime(NAME)
        partial = parent / f".{final.name}.partial"
        if not final.exists() and not partial.exists():
            break
        # Of a run in this very second.
        time.sleep(0.2)
    partial.mkdir(mode=0o700)
    mark = in_use(partial)
    try:
        manifest = {
            "format": FORMAT_LIVE if args.live else FORMAT,
            "created": started.isoformat(),
            "package_version": package_version(),
            "datasets": {},
        }
        save = save_live if args.live else save_stopped
        problems = save(args, datasets, partial, owner, manifest, left_out, earlier, resumable, kept)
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
        if args.live:
            (final / PACK_LOG).unlink(missing_ok=True)
            fsync_dir(final)
            for path in kept:
                # What they hold of a dataset that failed this time is still wanted.
                if any(entry["path"].name.removesuffix(".data") in left_out for entry in read_log(path).values()):
                    continue
                say(f"removing {path}, which an interrupted run left behind")
                shutil.rmtree(path, ignore_errors=True)
    except BaseException:
        # A first backup of several TB may need more than one night.
        stays = False
        if args.live:
            with contextlib.suppress(OSError):
                stays = keep_work(partial)
        if stays:
            say(f"what was copied stays in {partial}, and the next live backup goes on from there")
        else:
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
            if runtime := os.environ.get("RUNTIME_DIRECTORY"):
                (Path(runtime) / JUST_PROVEN).write_text(str(final), encoding="utf-8")
        except (Failure, OSError) as e:
            problems.append(f"{final}: {e}")
    else:
        say("run 'nerofs-backup drill' on it before you rely on it")
    problems.extend(why for name, why in left_out.items() if name not in args.saved_with_a_stop)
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
    version = manifest.get("format")
    if type(version) is not int or version not in (FORMAT, FORMAT_LIVE):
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
    for names in ("left_out", "saved_with_a_stop"):
        value = manifest.get(names, [])
        need(isinstance(value, list) and all(isinstance(name, str) for name in value), f"\"{names}\"")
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
        if version == FORMAT_LIVE:
            identity = parts.get("id")
            need(isinstance(identity, str) and DATASET_ID.fullmatch(identity), f"id of dataset \"{name}\"")
        damaged = parts.get("damaged", [])
        need(
            isinstance(damaged, list) and all(isinstance(file, str) and PACK_NAME.fullmatch(file) for file in damaged),
            f"list of damaged files of dataset \"{name}\"",
        )
        for part in PARTS:
            entry = parts.get(part)
            file = f"{name}.packs.json" if version == FORMAT_LIVE and part == "data" else f"{name}.{part}.tar"
            need(
                isinstance(entry, dict)
                and entry.get("file") == file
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


def next_run():
    """Whether the nightly backup is on, and when it runs next (seconds since 1970); None for what systemd does not say."""
    try:
        answer = subprocess.run(
            ["systemctl", "show", "--property=ActiveState", TIMER],
            capture_output=True, text=True, check=False, timeout=10,
        )
        # As a number: `systemctl show` writes it as a date, in the words of the version.
        unit = "".join(c if c.isascii() and c.isalnum() else f"_{ord(c):02x}" for c in TIMER)
        when = subprocess.run(
            ["busctl", "get-property", "org.freedesktop.systemd1", f"/org/freedesktop/systemd1/unit/{unit}",
             "org.freedesktop.systemd1.Timer", "NextElapseUSecRealtime"],
            capture_output=True, text=True, check=False, timeout=10,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None, None
    found = dict(line.split("=", 1) for line in answer.stdout.splitlines() if "=" in line)
    if answer.returncode != 0 or "ActiveState" not in found:
        return None, None
    # While the backup itself runs, systemd has not worked out the next time yet.
    # It says 0 then, or the largest number there is.
    moment = re.fullmatch(r"t ([0-9]{7,18})", when.strip())
    on = found["ActiveState"] == "active"
    return on, int(moment[1]) // 1_000_000 if on and moment else None


def told(path, manifest, passed, packed):
    """What the note says about one backup: times, numbers and the names of datasets, never another text from it.

    `packed`: the bytes in its packs, if it is a live one.
    """
    size, damaged = packed, 0
    for parts in manifest["datasets"].values():
        size += sum(parts[part]["bytes"] for part in PARTS)
        damaged += len(parts.get("damaged", []))
    return {
        "made": int(read_time(manifest["created"]).timestamp()),
        "proven": int(passed.timestamp()) if passed else 0,
        "live": manifest["format"] == FORMAT_LIVE,
        # Of a live one: as if it shared nothing with the others.
        "size": size,
        "datasets": list(manifest["datasets"]),
        "damaged": len(damaged_files(path)),
        "damaged_before": damaged,
    }


def write_note(args, now, backups, saved=None, listed=(), unreadable=0):
    """Tells the server what the check found: times, numbers and names of datasets, for its alerts and the console.

    `saved`: for each backup, what it leaves out and another one has. `listed`: see `told`.
    """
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
        "left_out": [name for name in newest[4] if name not in saved[newest[2]]] if newest else None,
        "datasets": datasets,
        # What follows is for the console. A server that does not know it passes it over.
        "disk": None,
        "unfinished": 0,
        "unreadable": unreadable,
        "backups": [],
        "older": 0,
    }
    note["on"], note["next"] = next_run()
    # How many of them stay, if the nightly backup removes old ones.
    note["prune_refused"] = prune_refused()
    with contextlib.suppress(argparse.ArgumentTypeError):
        rule = keep_rule(os.environ.get("NEROFS_BACKUP_KEEP", ""))
        note["keep"] = {"days": rule.get("d", 0), "weeks": rule.get("w", 0), "months": rule.get("m", 0)} if rule else None
    if args.directory.is_dir():
        # An empty mount point looks like an empty backup disk. Only one with a backup, or on a disk of its own, is it.
        with contextlib.suppress(OSError):
            if listed or not same_disk(args.directory, "/"):
                usage = shutil.disk_usage(args.directory)
                note["disk"] = {"total": usage.total, "free": usage.free}
        for path in args.directory.glob(".nerofs-*.partial"):
            with contextlib.suppress(ValueError):
                begun = datetime.datetime.strptime(path.name[1:].removesuffix(".partial"), NAME)
                note["unfinished"] = max(note["unfinished"], int(begun.replace(tzinfo=datetime.UTC).timestamp()))
        listed = [b for b in listed if b["made"] <= now.timestamp() + 300]
        note["backups"] = sorted(listed, key=lambda b: b["made"], reverse=True)[:MOST_TOLD]
        note["older"] = len(listed) - len(note["backups"])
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
    with_a_stop = {}
    listed, unreadable = [], 0
    problems = [
        f"{file} is damaged, which cannot be noted on the backup disk: is that read-only?"
        for file, _ in note_what_waits(args.directory)
    ]
    rotten = {}
    for path in sorted(args.directory.glob("nerofs-*")):
        try:
            datetime.datetime.strptime(path.name, NAME)
        except ValueError:
            continue
        try:
            manifest = read_manifest(path)
            packed = 0
            for name, parts in manifest["datasets"].items():
                for part in PARTS:
                    if (path / parts[part]["file"]).stat().st_size != parts[part]["bytes"]:
                        raise ValueError(f"{parts[part]['file']} has the wrong size")
                if manifest["format"] == FORMAT_LIVE:
                    packs = read_packs(path, parts["data"])
                    packed += sum(pack["bytes"] for pack in packs)
                    with backup_data(path, name, packs):
                        pass
            if damaged := sum(len(parts.get("damaged", [])) for parts in manifest["datasets"].values()):
                say(f"{path.name}: holds {damaged} pack(s) that were damaged on the server already")
            if found := damaged_files(path):
                rotten[path] = found
                say(f"{path.name}: {len(found)} file(s) are damaged on the backup disk: {', '.join(found[:5])}")
            with_a_stop[path] = manifest.get("saved_with_a_stop", [])
            passed = proven(path)
            listed.append(told(path, manifest, passed, packed))
            backups.append((
                read_time(manifest["created"]), passed, path, list(manifest["datasets"]),
                manifest.get("left_out", []),
            ))
        except Failure as e:
            unreadable += 1
            problems.append(str(e))
        except (OSError, ValueError) as e:
            unreadable += 1
            problems.append(f"{path}: not a complete backup: {e}")
    limit = datetime.timedelta(hours=args.max_age)
    # A dataset that is not in live backups on purpose counts as saved if another backup that is young enough and
    # passed its drill has it. One that could not be saved never does: something is wrong with it today.
    held = {
        name for made, passed, _, holds, _ in backups
        if passed and abs(now - made) <= limit for name in holds
    }
    saved = {path: held.intersection(names) for path, names in with_a_stop.items()}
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
        write_note(args, now, backups, saved, listed, unreadable)
    for _, passed, path, _, left_out in backups:
        result = f"passed its drill on {passed:%Y-%m-%d %H:%M} UTC" if passed else "never passed a drill"
        say(f"{path.name}: {result}" + (f"; WITHOUT {', '.join(left_out)}" if left_out else ""))
    for path in sorted(args.directory.glob(".nerofs-*.partial")):
        say(f"{path.name}: a backup that is being made now or was cut off; the next one goes on from it or removes it, or says why not")
    for what, moment in (("backup", newest), ("backup that passed its drill", newest_proven)):
        if moment is None:
            problems.append(f"{args.directory}: there is no {what}")
        elif moment > now + datetime.timedelta(minutes=5):
            problems.append(f"the newest {what} is from the future ({moment:%Y-%m-%d %H:%M} UTC): check the clock")
        elif now - moment > limit:
            age = int((now - moment).total_seconds() // 3600)
            problems.append(f"the newest {what} is {age} hours old, more than {args.max_age:g}")
    for made, _, path, _, left_out in backups:
        if made == newest and (missing := [name for name in left_out if name not in saved[path]]):
            problems.append(f"{path.name} does not hold {', '.join(missing)}: keep an older one that does")
        if made == newest and path in rotten:
            problems.append(f"{path.name} has damaged files: make a new backup now, and check the backup disk")
    if problems:
        raise Failure("; ".join(problems))
    say(f"the newest backup and the newest proven one are at most {args.max_age:g} hours old")


def keep_rule(text):
    """`7d,4w,6m` as {"d": 7, "w": 4, "m": 6}; nothing for an empty text: then all backups stay."""
    rule = {}
    for part in filter(None, (part.strip() for part in text.split(","))):
        match = re.fullmatch(r"([1-9][0-9]{0,3})([dwm])", part)
        if match is None or match[2] in rule:
            raise argparse.ArgumentTypeError(f"{text!r}: write it like {KEEP}: so many days, weeks and months")
        rule[match[2]] = int(match[1])
    if rule and sum(rule.values()) < 2:
        raise argparse.ArgumentTypeError(f"{text!r}: keep two backups at least")
    return rule


def size_of(path, manifest, name):
    """The bytes of the data of a dataset in a backup."""
    entry = manifest["datasets"][name]["data"]
    return sum(pack["bytes"] for pack in read_packs(path, entry)) if manifest["format"] == FORMAT_LIVE else entry["bytes"]


def kept_by(rule, backups):
    """Which backups stay, and why: {path: reasons}. `backups`: (when made, path, manifest, whether it is proven)."""
    reasons = {}
    backups = sorted(backups, key=lambda b: (b[0], b[1].name), reverse=True)
    if backups:
        reasons.setdefault(backups[0][1], set()).add("the newest")
    for name in {name for b in backups for name in b[2]["datasets"]}:
        holding = [b for b in backups if name in b[2]["datasets"]]
        newest = next((i for i, b in enumerate(holding) if b[3]), None)
        if newest is None:
            # Nobody knows which of them is good.
            for b in holding:
                reasons.setdefault(b[1], set()).add(f"no backup of {name} has passed a drill")
            continue
        for b in holding[:newest]:
            reasons.setdefault(b[1], set()).add(f"newer than the newest proven one of {name}")
        reasons.setdefault(holding[newest][1], set()).add(f"the newest proven one of {name}")
        for unit, period, word in (
            ("d", lambda t: t.date(), "day"), ("w", lambda t: t.isocalendar()[:2], "week"), ("m", lambda t: (t.year, t.month), "month"),
        ):
            best = {}
            for b in holding:
                key = period(b[0].astimezone(datetime.UTC))
                if key not in best or (b[3] and not best[key][3]):
                    best[key] = b
            for key in sorted(best, reverse=True)[:rule.get(unit, 0)]:
                reasons.setdefault(best[key][1], set()).add(word)
    return reasons


def much_smaller(backups):
    """The datasets that are less than half as large in their newest backup as in an older one: as after a loss."""
    found, accepted = {}, smaller_is_right()
    for name in sorted({name for b in backups for name in b[2]["datasets"]}):
        holding = sorted((b for b in backups if name in b[2]["datasets"]), key=lambda b: b[0])
        sizes = [size_of(b[1], b[2], name) for b in holding if b[0].timestamp() >= accepted.get(name, 0)]
        if sizes and max(sizes) > SMALL and sizes[-1] < max(sizes) / 2:
            found[name] = holding[-1][0].timestamp()
    return found


def smaller_is_right():
    """For each dataset that somebody said is right although it is smaller: when the newest backup of then was made."""
    try:
        with open_regular(STATE / SMALLER) as f:
            return {str(name): float(made) for name, made in json.loads(f.read(1 << 20)).items()}
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return {}


def changes_known(cli):
    """Whether many files were changed at once and nobody has said yet that it was meant: why old backups have to stay
    (text, code, dataset), or None if they may go; and whether it is worth to ask again."""
    silent = (
        "the server does not answer, has not looked for alerts or has a dataset that did not open, so nobody knows whether many "
        "files were changed at once", "other", None,
    )
    try:
        answer = json.loads(ask_tool(cli, "status", "--output", "json"))
        datasets, looked = answer["datasets"], answer["alerts_checked_at"]
        now = time.time()
        # Without a look since the start, or for long, no alert means nothing. Nor does it for one that is not open.
        if looked <= now - answer["uptime_seconds"] - 2 or now - looked > ALERTS_TOO_OLD:
            return silent, True
        if any(d["state"] not in ("writable", "read_only") for d in datasets):
            return silent, True
        for d in datasets:
            if any(alert["code"] == "many-changes" for alert in d["alerts"]):
                return (
                    f"in {d['name']} many files were changed at once, and nobody has said that it was meant (sudo nerofs status). "
                    "Older backups may be all that is left of them", "many-changes", d["name"],
                ), False
        for d in datasets:
            if d.get("changes_watched") is not True:
                return (
                    f"nobody looks whether many files of {d['name']} are changed at once, so the server could not warn: add "
                    "[dataset.many_changes] to it in the configuration and restart nerofs (docs/OPERATIONS.md, section 5.19)",
                    "not-watched", d["name"],
                ), False
        return None, False
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return silent, True


def prune(args):
    """Removes old backups, and notes for the server when that did not work in a run that nobody watches."""
    # systemd reads its settings anew for each command. If they changed meanwhile, this one would work in another place.
    if (runtime := os.environ.get("RUNTIME_DIRECTORY")) and not just_proven(Path(runtime), args.directory):
        say(f"no old backup is removed: this run has made no proven backup in {args.directory}")
        return
    try:
        prune_directory(args)
    except (Failure, OSError) as e:
        if args.yes and not args.dry_run:
            why, dataset = (e.why, e.dataset) if isinstance(e, Refused) else ("other", None)
            with contextlib.suppress(OSError):
                STATE.mkdir(mode=0o755, exist_ok=True)
                write_file(STATE / PRUNE_REFUSED, json.dumps({"at": int(time.time()), "why": why, "dataset": dataset}) + "\n", 0o600)
        raise
    if not args.dry_run:
        with contextlib.suppress(OSError):
            (STATE / PRUNE_REFUSED).unlink(missing_ok=True)


def just_proven(runtime, directory):
    """Whether the backup that this run of the unit made and proved is in that directory."""
    try:
        backup = Path((runtime / JUST_PROVEN).read_text(encoding="utf-8"))
        return backup.parent == directory.resolve() and proven(backup) is not None
    except (OSError, ValueError):
        return False


def prune_refused():
    """What the last `prune` noted, or None."""
    try:
        with open_regular(STATE / PRUNE_REFUSED) as f:
            noted = json.loads(f.read(4096))
        return {"at": int(noted["at"]), "why": str(noted["why"]), "dataset": noted["dataset"]}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def prune_directory(args):
    parent = args.directory.resolve()
    if not parent.is_dir():
        raise Failure(f"{args.directory}: not a directory; is the backup disk mounted?")
    if not args.keep:
        say("no old backup is removed: nothing says how many to keep (--keep, or NEROFS_BACKUP_KEEP in /etc/nerofs/backup.env)")
        return
    if not only_ours(parent):
        raise Failure(f"others can change {parent}: remove old backups by hand")
    agreed = None
    if args.dry_run or not args.yes:
        # Nobody waits for a question, so the lock comes after it.
        agreed, unfinished, stay = old_backups(args, parent, aloud=True)
        if not agreed and not unfinished:
            say("there is no old backup to remove")
            return
        may_go(args, parent, agreed, unfinished)
        if args.dry_run:
            say(f"--dry-run: {len(agreed)} backup(s) would go, {stay} stay")
            return
        try:
            answer = input(f"Remove {len(agreed)} backup(s) for good? Type yes: ")
        except EOFError:
            answer = ""
        if answer.strip().lower() != "yes":
            raise Failure("nothing was removed")
    above = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with backups_stay(parent, alone=True):
            going, unfinished, stay = old_backups(args, parent, aloud=agreed is None)
            if not going and not unfinished:
                say("there is no old backup to remove")
                return
            if agreed is not None and not set(going) <= set(agreed):
                raise Failure(f"nothing was removed: {parent} has changed since the question; run this again")
            accepted = may_go(args, parent, going, unfinished)
            if accepted:
                STATE.mkdir(mode=0o755, exist_ok=True)
                write_file(STATE / SMALLER, json.dumps({**smaller_is_right(), **accepted}) + "\n", 0o600)
            for path in going:
                # Under another name, a backup that is half removed does not look like one.
                hidden = parent / f".{path.name}{REMOVING}"
                if os.path.lexists(hidden):
                    raise Failure(f"{hidden} is in the way: remove it by hand")
                os.rename(path.name, hidden.name, src_dir_fd=above, dst_dir_fd=above)
                unfinished.append(hidden)
            os.fsync(above)
        remove_hidden(parent, above, unfinished)
    finally:
        os.close(above)
    usage = shutil.disk_usage(parent)
    say(f"{len(going)} old backup(s) removed, {stay} stay; {gib(usage.free)} free of {gib(usage.total)}")


def old_backups(args, parent, aloud):
    """Which backups go by the rule, what a run that was cut off left, and how many backups stay."""
    now = datetime.datetime.now(datetime.UTC)
    backups = []
    tell = say if aloud else lambda text: None
    for path in sorted(parent.glob("nerofs-*")):
        try:
            datetime.datetime.strptime(path.name, NAME)
        except ValueError:
            continue
        try:
            os.close(open_backup_directory(path))
            manifest = read_manifest(path)
            made = read_time(manifest["created"])
            if made > now + datetime.timedelta(minutes=5):
                raise Failure(f"{path}: its date is in the future")
            backups.append((made, path, manifest, proven(path) is not None and not damaged_files(path)))
        except (Failure, OSError) as e:
            tell(f"{path.name}: not touched: {e}")
    args.backups = backups
    reasons = kept_by(args.keep, backups)
    for _, path, _, _ in backups:
        tell(f"{path.name}: " + (f"stays ({', '.join(sorted(reasons[path]))})" if path in reasons else "goes"))
    unfinished = [path for path in sorted(parent.glob(f".nerofs-*{REMOVING}")) if path.is_dir() and not path.is_symlink()]
    return [b[1] for b in backups if b[1] not in reasons], unfinished, len(reasons)


def may_go(args, parent, going, unfinished):
    """Refuses to remove anything while older backups may be all that is left. Returns what is accepted as smaller."""
    # One that was renamed just before a power cut can still be whole.
    still = f". {', '.join(path.name for path in unfinished)} in {parent} can still be whole too" if unfinished else ""
    smaller = much_smaller(args.backups)
    if smaller and not args.smaller_is_right:
        raise Refused(
            f"nothing was removed: {', '.join(smaller)} is less than half as large in the newest backup as in an older one{still}. Look "
            "whether files are missing. If you removed them yourself: the same command with --smaller-is-right, once",
            "much-smaller", next(iter(smaller)),
        )
    if not args.without_server:
        # Right after a backup with a stop, or after the boot, it may not answer yet.
        end = time.monotonic() + (SERVER_PATIENCE if args.yes else 0)
        while True:
            refusal, again = changes_known(args.cli)
            if not again or time.monotonic() >= end:
                break
            time.sleep(2)
        if refusal is not None:
            text, why, dataset = refusal
            # Nobody is told to pass over an alert that is open.
            well = f"If it was meant: sudo nerofs changes ok {dataset}" if why == "many-changes" \
                else "If you know that all is well: the same command with --without-server"
            raise Refused(f"nothing was removed: {text}{still}. {well}", why, dataset)
    return smaller


def remove_hidden(parent, above, hidden):
    """Removes what is no backup any more. Others may work in the directory meanwhile."""
    failed = []
    for path in hidden:
        try:
            # Another run may be at it.
            fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=above)
        except FileNotFoundError:
            continue
        try:
            if not only_we_write(os.fstat(fd)):
                failed.append(f"{path}: others can change it")
                continue
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            shutil.rmtree(path.name, dir_fd=above)
        except BlockingIOError:
            continue
        except OSError as e:
            failed.append(f"{path} could not be removed completely: {e.strerror}")
        finally:
            os.close(fd)
    os.fsync(above)
    if failed:
        raise Failure("; ".join(failed))


def ask_tool(*command):
    """The output of a program that describes disks; empty if it cannot tell."""
    try:
        return subprocess.run(command, capture_output=True, text=True, check=False, timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def mount_of(path):
    """Where the file system of a path is mounted, from which device, and its type."""
    found = ask_tool("findmnt", "--json", "--first-only", "--output", "TARGET,SOURCE,FSTYPE", "--target", str(path))
    try:
        mount = json.loads(found)["filesystems"][0]
        return mount["target"], mount["source"].split("[")[0], mount["fstype"]
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        return None, "", ""


def devices_of(path):
    """The disks under a path, also through partitions, LVM, RAID and encryption. Empty if nobody can tell."""
    _, source, _ = mount_of(path)
    if not source.startswith("/dev/"):
        return set()
    lines = ask_tool("lsblk", "--inverse", "--noheadings", "--list", "--output", "NAME,TYPE", source).splitlines()
    return {line.split()[0] for line in lines if line.split()[1:] == ["disk"]}


def possible_places(datasets):
    """Mounted file systems on other disks than the system and the datasets: (directory, free, total)."""
    found = ask_tool("findmnt", "--json", "--real", "--list", "--output", "TARGET,FSTYPE,OPTIONS")
    try:
        mounts = json.loads(found)["filesystems"]
    except (ValueError, KeyError, TypeError):
        return []
    ours = ["/", *(d[f"{part}_dir"] for d in datasets for part in PARTS)]
    taken = set().union(*map(devices_of, ours))
    places = []
    for mount in mounts:
        target = mount["target"]
        if mount["fstype"] in UNFIT or mount["fstype"].startswith(REMOTE) or "ro" in mount["options"].split(",") or target.startswith(("/boot", "/run", "/snap")):
            continue
        with contextlib.suppress(OSError):
            devices = devices_of(target)
            if devices & taken or any(same_disk(target, place) for place in ours):
                continue
            usage = shutil.disk_usage(target)
            places.append((target, usage.free, usage.total))
    return places


def gib(size):
    return f"{size / (1 << 30):.1f} GiB"


def check_place(args, datasets, parent):
    """What stands against nightly backups in this directory. Returns (problems, warnings)."""
    problems, warnings = [], []
    target, _, kind = mount_of(parent)
    taken = devices_of(parent)
    for what, place in (
        ("the system", "/"),
        *((f"dataset \"{d['name']}\"", d[f"{part}_dir"]) for d in datasets for part in PARTS),
    ):
        try:
            shared = same_disk(parent, place) or taken & devices_of(place)
        except OSError as e:
            problems.append(f"{e.filename}: {e.strerror}")
            continue
        text = f"{parent} is on the same disk as {what}: is the backup disk mounted?"
        if shared and text not in problems:
            problems.append(text)
    if kind in UNFIT:
        problems.append(f"{parent} is on a disk formatted as {kind}: format it with ext4 or XFS, which deletes what is on it")
    # On the way to it a directory like /tmp will do. In the directory itself nobody else may add a backup.
    if not only_ours(parent) or os.stat(parent).st_mode & 0o022:
        problems.append(f"others can change {parent}: sudo chown root: '{parent}' && sudo chmod 0700 '{parent}'")
    fixed = target is None or ask_tool("findmnt", "--fstab", "--noheadings", "--output", "TARGET", "--mountpoint", target)
    if not fixed:
        warnings.append(f"{target} is not in /etc/fstab: after a restart the disk may not be there")
    size = 0
    for d in datasets:
        try:
            check_supported(args.config, d)
            if args.live and not is_object(d):
                raise Failure(f"dataset \"{d['name']}\" is in native mode: run this command without --live")
            if is_encrypted(d):
                check_key_place(args, d, parent)
            size += readable_size(d, args.owner)
        except Failure as e:
            problems.append(str(e))
    for check in (
        lambda: need_space(parent, size, "a backup"),
        lambda: check_workdir(scratch_parent(args.workdir), owner_ids(args.owner)),
        lambda: need_space(
            scratch_parent(args.workdir),
            size * 2 if same_disk(scratch_parent(args.workdir), parent) else size, "the drill (see --workdir)",
        ),
    ):
        try:
            check()
        except (Failure, OSError) as e:
            problems.append(str(e))
    return problems, warnings, size


def check_name(path):
    """Refuses a name that the file of the settings could not hold, or that means something else in there."""
    if not re.fullmatch(r"[\w/.,+:@ -]*", str(path)):
        raise Failure(f"{str(path)!r}: choose a directory whose name has only letters, digits, spaces and . , _ + : @ -")


def with_settings(path, settings):
    """The text of the nightly backup's file with these settings, and the rest of it as it is."""
    for value in settings.values():
        check_name(value)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    lines = [line for line in lines if line.split("=")[0].strip() not in settings]
    lines += [f'{name}="{value}"' if value else f"{name}=" for name, value in settings.items()]
    return "\n".join(lines) + "\n"


@contextlib.contextmanager
def trial(text):
    """The service of the nightly backup runs with these settings until the block ends. The file of the settings is not touched:
    whatever happens in between, a full disk, a signal or a power cut, a nightly backup that was on keeps its place."""
    files = {TRIAL / "setup.env": text, TRIAL / "setup.conf": f"[Service]\nEnvironmentFile=\nEnvironmentFile={TRIAL}/setup.env\n"}
    try:
        TRIAL.mkdir(mode=0o755, parents=True, exist_ok=True)
        for path, content in files.items():
            write_file(path, content, 0o644)
        if subprocess.run(["systemctl", "daemon-reload"], check=False).returncode != 0:
            raise Failure("systemd did not take the settings of the first backup; nothing was changed")
        yield
    finally:
        for path in files:
            path.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            TRIAL.rmdir()
        subprocess.run(["systemctl", "daemon-reload"], check=False)


def runs_already():
    """Refuses while a backup runs: systemd would wait for that one, and setup would take it for its own."""
    state = unit_state(SERVICE)
    if state.get("ActiveState") not in ("inactive", "failed") or has_job(state):
        raise Failure(f"a backup is running: wait for it, or end it with: sudo systemctl stop {SERVICE}. Nothing was changed")


def proven_since(parent, start):
    """Whether the directory holds a backup that was begun since then and passed its drill."""
    for path in parent.glob("nerofs-*"):
        with contextlib.suppress(ValueError):
            made = datetime.datetime.strptime(path.name, NAME).replace(tzinfo=datetime.UTC)
            if made >= start.replace(microsecond=0) and proven(path) is not None:
                return True
    return False


def setup(args):
    """From no backup to one that was proven, and one every night."""
    if os.geteuid() != 0:
        raise Failure("run it as root: sudo nerofs-backup setup")
    datasets = load_config(args.config)
    if args.to is None:
        places = possible_places(datasets)
        if not places:
            raise Failure(
                "no mounted disk but those of the system and of your data. Connect another one, format it with ext4 or XFS, "
                "mount it, and run this command again (docs/OPERATIONS.md, section 6.1)"
            )
        say("disks for the backups:")
        for target, free, total in places:
            show(f"  {target}   {gib(free)} free of {gib(total)}")
        say(f"make a directory there and name it, for example: sudo nerofs-backup setup --to {places[0][0].rstrip('/')}/nerofs")
        return
    parent = args.to.resolve()
    made = not parent.is_dir()
    if made:
        if not parent.parent.is_dir():
            raise Failure(f"{parent.parent}: not a directory; is the backup disk mounted?")
        # Looked at before it is made: on a disk that is not mounted nothing is left behind.
        if same_disk(parent.parent, "/"):
            raise Failure(f"{parent} would be on the system disk; is the backup disk mounted?")
        parent.mkdir(mode=0o700)
    try:
        agree(args, datasets, parent)
    except BaseException:
        if made:
            with contextlib.suppress(OSError):
                parent.rmdir()
        raise
    settings = {
        "NEROFS_BACKUP_DIR": str(parent),
        "NEROFS_BACKUP_WORKDIR": str(scratch_parent(args.workdir)),
        "NEROFS_BACKUP_LIVE": "--live" if args.live else "",
        # A yes to one backup says nothing about those that come later.
        **({} if args.once else {"NEROFS_BACKUP_KEEP": ",".join(f"{n}{unit}" for unit, n in args.keep.items())}),
    }
    text = with_settings(SETTINGS, settings)
    say(f"the first backup and its drill: this can take long. In another terminal: journalctl -fu {SERVICE}")
    passed = False
    try:
        # It removes nothing, whatever the rule is: that begins with the next one.
        with trial(with_settings(SETTINGS, {**settings, "NEROFS_BACKUP_KEEP": ""})):
            # Much time may have gone by with the question.
            runs_already()
            start = datetime.datetime.now(datetime.UTC)
            passed = subprocess.run(["systemctl", "start", SERVICE], check=False).returncode == 0
            if passed and not proven_since(parent, start):
                say(f"a backup ended well, but there is no new one in {parent}")
                passed = False
    except SystemExit:
        say(f"the settings are as before. A backup that has begun goes on by itself; to end it: sudo systemctl stop {SERVICE}")
        raise
    if not passed:
        # The run left a note about the new place. A nightly backup that was on has another one.
        if unit_state(CHECK_TIMER).get("ActiveState") == "active":
            subprocess.run(["systemctl", "start", "--no-block", CHECK_TIMER.replace(".timer", ".service")], check=False)
        raise Failure(
            f"the backup did not pass: the settings are as before, and no timer was switched on. Why: journalctl -u {SERVICE} -n 30. "
            "Then run this command again"
        )
    try:
        write_file(SETTINGS, text, stat.S_IMODE(SETTINGS.stat().st_mode) if SETTINGS.exists() else 0o644)
    except OSError as e:
        raise Failure(f"the first backup passed, but {SETTINGS} could not be written ({e.strerror}): it is as before, and no timer was switched on") from e
    if args.once:
        subprocess.run(["systemctl", "start", "--no-block", CHECK_TIMER.replace(".timer", ".service")], check=False)
        say("the first backup passed its drill; the timers are as before")
        say(f"for one every night: sudo systemctl enable --now {TIMER} {CHECK_TIMER}")
        return
    if subprocess.run(["systemctl", "enable", "--now", TIMER, CHECK_TIMER], check=False).returncode != 0:
        raise Failure(f"the first backup passed, but {TIMER} could not be switched on")
    # The note of the run was written before the timer was on.
    subprocess.run(["systemctl", "start", "--no-block", CHECK_TIMER.replace(".timer", ".service")], check=False)
    say("the first backup passed its drill, and there is one every night from now on")


def agree(args, datasets, parent):
    """Checks everything and asks. Until this returns, nothing was changed."""
    for path in (parent, scratch_parent(args.workdir)):
        check_name(path)
    find_server(args.server)
    for unit in (SERVICE, TIMER, CHECK_TIMER):
        if unit_state(unit).get("LoadState") != "loaded":
            raise Failure(f"{unit}: no such systemd unit; is the package nerofs installed?")
    runs_already()
    problems, warnings, size = check_place(args, datasets, parent)
    for text in warnings:
        say(f"warning: {text}")
    if problems:
        raise Failure("nothing was changed:\n  - " + "\n  - ".join(problems))
    say(f"{len(datasets)} dataset(s), {gib(size)}, {'once, now,' if args.once else 'every night at 02:00'} to {parent}")
    say(
        "nothing is stopped for it" if args.live
        else "THE SHARED FOLDERS ARE NOT AVAILABLE during the copy" + ("" if args.once else ", every night and now for the first one")
    )
    # Without that watch the server could not say that the old backups are needed.
    blind = [d["name"] for d in datasets if "many_changes" not in d]
    if not args.once:
        if args.keep and blind:
            raise Failure(f"nothing was changed: --keep needs the table [dataset.many_changes] for {', '.join(blind)} (docs/OPERATIONS.md, section 5.19)")
        if args.keep is None:
            args.keep = {} if blind else keep_rule(KEEP)
        words = [f"{n} {word}" for unit, word in (("d", "days"), ("w", "weeks"), ("m", "months")) if (n := args.keep.get(unit))]
        if words:
            say(f"OLD BACKUPS ARE REMOVED: one of each of the last {', '.join(words)} stays (--keep)")
            kept, free = sum(args.keep.values()), shutil.disk_usage(parent).free
            if not args.live and kept * size > free:
                say(f"warning: {kept} backups of this size need {gib(kept * size)}, and {gib(free)} are free")
        else:
            say("old backups are never removed, so the disk fills up in the end" + (
                f"; for that, add [dataset.many_changes] to {', '.join(blind)} and say --keep {KEEP} (docs/OPERATIONS.md, section 6.1)" if blind else ""
            ))
    if not args.yes:
        try:
            answer = input("Start now? Type yes: ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("yes", "y"):
            raise Failure("nothing was changed")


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
    # On top of what this program has already.
    now = int(Path("/proc/self/statm").read_text(encoding="ascii").split()[0]) * resource.getpagesize()
    limits = [limit for limit in (soft, hard, now + MEMORY) if limit != resource.RLIM_INFINITY]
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


def read_packs(source, entry):
    """The list of the packs of a dataset in a backup of format 2."""
    with open_regular(source / entry["file"]) as f:
        from_the_disk(f.fileno())
        content = f.read(min(entry["bytes"], MOST_LIST) + 1)
    if len(content) != entry["bytes"] or hashlib.sha256(content).hexdigest() != entry["sha256"]:
        raise Failure(f"{source}: damaged backup: {entry['file']} does not match its checksum")
    try:
        with limited_memory():
            packs = json.loads(content)
        names = [p["name"] for p in packs]
        good = isinstance(packs, list) and names == sorted(set(names)) and OWNER_FILE in names and all(
            {"name", "bytes", "sha256", "read"} <= set(p) <= {"name", "bytes", "sha256", "read", "unchecked", "damaged"}
            and (p["name"] == OWNER_FILE or PACK_NAME.fullmatch(p["name"]))
            and p.get("unchecked", True) is True and isinstance(p.get("damaged", ""), str)
            and type(p["bytes"]) is int and p["bytes"] >= 0 and type(p["read"]) is int
            and SHA256.fullmatch(p["sha256"])
            for p in packs
        )
    except (ValueError, KeyError, TypeError, RecursionError, MemoryError):
        good = False
    if not good:
        raise Failure(f"{source}: damaged backup: {entry['file']} is not a list of packs")
    return packs


@contextlib.contextmanager
def backup_data(source, name, packs):
    """Opens the data directory of a dataset in a backup, which must hold the listed files and nothing else."""
    place = source / f"{name}.data"
    try:
        directory = os.open(place, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise Failure(f"{source}: damaged backup: {place.name}: {e.strerror}") from e
    try:
        found = set(os.listdir(directory))
        listed = {p["name"] for p in packs}
        for what, names in (("is missing", listed - found), ("does not belong there", found - listed)):
            if names:
                raise Failure(f"{source}: damaged backup: {place.name}/{min(names)!r} {what}")
        for pack in packs:
            status = os.stat(pack["name"], dir_fd=directory, follow_symlinks=False)
            if not stat.S_ISREG(status.st_mode) or status.st_size != pack["bytes"]:
                raise Failure(f"{source}: damaged backup: {place.name}/{pack['name']} is not the file that was saved")
        yield directory
    finally:
        os.close(directory)


def open_pack(directory, name):
    """Opens a file of the data directory of a backup."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    file = open(fd, "rb")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        file.close()
        raise OSError(errno.EINVAL, "not a regular file", name)
    return file


def verify_packs(source, name, entry):
    """Reads every file of the data of a dataset. Returns their number; notes the list and its room in `entry`.

    Damage is noted for all of them, so that the next backup takes over none.
    """
    damaged, others, room = [], set(), BLOCK
    try:
        packs = read_packs(source, entry)
        for pack in packs:
            path = source / f"{name}.data" / pack["name"]
            with contextlib.suppress(FileNotFoundError):
                status = os.lstat(path)
                if stat.S_ISREG(status.st_mode) and status.st_size != pack["bytes"]:
                    others.update(note_damage(source, f"{name}.data/{pack['name']}"))
        with backup_data(source, name, packs) as directory:
            for pack in packs:
                try:
                    with open_pack(directory, pack["name"]) as f:
                        good, why = disk_checksum(f.fileno()) == pack["sha256"], "does not match its checksum"
                        noted = os.fstat(f.fileno()).st_mode & DAMAGED
                except OSError as e:
                    good, why = False, f"cannot be read ({e.strerror})"
                if not good:
                    damaged.append(f"{name}.data/{pack['name']} {why}")
                    others.update(note_damage(source, f"{name}.data/{pack['name']}"))
                elif noted:
                    say(f"warning: {name}.data/{pack['name']} was found damaged before. It is good now: check the backup disk")
                room += (pack["bytes"] + 2 * BLOCK - 1) // BLOCK * BLOCK
    except OSError as e:
        raise Failure(f"{source}: damaged backup: {name}: {e.strerror}") from e
    finally:
        if others:
            say(f"WARNING: these backups have a damaged file in common with {source.name}, and what they passed does not count any "
                f"more: {', '.join(sorted(others))}")
    if damaged:
        more = f", and {len(damaged) - 5} more" if len(damaged) > 5 else ""
        raise Failure(
            f"{source}: damaged backup: {', '.join(damaged[:5])}{more}. The next live backup copies this anew from the server: "
            "make one now, and check the backup disk"
        )
    entry["packs"], entry["room"] = packs, room
    return len(packs) + 1


def verify(source, noted=None):
    """Checks every file of a backup. Returns its manifest, with the `room` each part needs on a disk."""
    with contextlib.suppress(OSError), open_regular(source / MANIFEST) as f:
        from_the_disk(f.fileno())
    manifest = read_manifest(source, noted)
    expected = [(CONFIG_COPY, None, {"sha256": manifest["config_sha256"]})]
    packs, failures = 0, []
    for name, parts in manifest["datasets"].items():
        for part in PARTS:
            if part == "data" and manifest["format"] == FORMAT_LIVE:
                try:
                    packs += verify_packs(source, name, parts[part])
                except Failure as e:
                    failures.append(str(e))
            else:
                expected.append((parts[part]["file"], part, parts[part]))
    if "orders" in manifest:
        expected.append((ORDERS_COPY, None, manifest["orders"]))
    for name, part, entry in expected:
        try:
            with open_regular(source / name) as f:
                from_the_disk(f.fileno())
                checksum, size, room, problem = read_archive(f, part) if part else (*sha256_copy(f), 0, None)
        except OSError as e:
            failures.append(f"{source}: damaged backup: {name}: {e.strerror}")
            note_damage(source, name)
            continue
        if checksum != entry["sha256"] or size != entry.get("bytes", size):
            failures.append(f"{source}: damaged backup: {name} does not match its checksum")
            note_damage(source, name)
        elif problem is not None:
            failures.append(f"{source}: refused, not a backup of a dataset: {name}: {problem}")
        entry["room"] = room
    if failures:
        # Also when a file is missing or was exchanged.
        try:
            lose_proof(source)
        except OSError as e:
            say(f"WARNING: the note that this backup passed a drill cannot be removed: {e.strerror}")
        raise Failure("; ".join(failures))
    say(f"{source}: {len(expected) + packs} files match their checksums")
    for name, parts in manifest["datasets"].items():
        if parts.get("damaged"):
            say(f"WARNING: {len(parts['damaged'])} pack(s) of dataset \"{name}\" were damaged on the server when this backup was "
                "made. Files in them cannot be read; an older backup may have them")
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
            result = memoryview(json.dumps(action()).encode())
            while result:
                result = result[os.write(send, result):]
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


def write_packs(files, packs, staging):
    """Copies files of a backup, never links them, into an empty directory."""
    for file, pack in zip(files, packs):
        fd = os.open(staging / pack["name"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with open(fd, "wb") as sink:
            if sha256_copy(file, sink) != (pack["sha256"], pack["bytes"]):
                raise Failure(f"{pack['name']} changed after it was checked")


def restore_packs(source, name, packs, staging, owner):
    with backup_data(source, name, packs) as directory:
        # The user of the server cannot open the backup: the files are opened for it, a few at a time.
        for start in range(0, len(packs), 128):
            some = packs[start:start + 128]
            with contextlib.ExitStack() as opened:
                files = [opened.enter_context(open_pack(directory, p["name"])) for p in some]
                as_owner(owner, lambda: write_packs(files, some, staging))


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
            moves.append((d["name"], staging, target, part, entry, keys))
    try:
        for name, staging, target, part, entry, keys in moves:
            say(f"restoring {target}")
            make_directory(staging, owner)
            try:
                if manifest.get("format") == FORMAT_LIVE and part == "data":
                    restore_packs(source, name, entry["packs"], staging, owner)
                else:
                    with open_regular(source / entry["file"]) as f:
                        as_owner(owner, lambda: unpack_archive(f, part, entry["sha256"], staging, keys))
            except (Failure, OSError) as e:
                raise Failure(f"cannot extract {source / entry['file']}: {e}") from e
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


@contextlib.contextmanager
def leftovers(parent, pattern, keep=lambda path: False):
    """Removes the unfinished copies of runs that a power cut or a kill ended: each is as large as the data.

    Those for which `keep` says so stay, locked, and are yielded; but not for ever.
    """
    old = [path for path in sorted(parent.glob(pattern)) if is_left(path)]
    if old and not only_ours(parent):
        say(f"others can change {parent}: remove by hand what interrupted runs left there: {', '.join(map(str, old))}")
        old = []
    kept, locks = [], []
    try:
        above = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for path in old:
                if (fd := claim_leftover(above, path)) is None:
                    continue
                locks.append(fd)
                if not too_old(path) and keep(path):
                    kept.append(path)
                    continue
                say(f"removing {path}, which an interrupted run left behind")
                try:
                    shutil.rmtree(path.name, ignore_errors=True, dir_fd=above)
                except OSError as e:
                    say(f"warning: {path}, left by an interrupted run, cannot be removed: {e.strerror}")
        finally:
            os.close(above)
        yield kept
    finally:
        for fd in locks:
            os.close(fd)


def remove_leftovers(parent, pattern):
    with leftovers(parent, pattern):
        pass


def is_left(path):
    """Whether a run can have left this: it marks its directory right after it has made it, and then makes the log."""
    try:
        return abs(time.time() - os.lstat(path).st_mtime) >= 60 or stat.S_ISREG(os.lstat(path / PACK_LOG).st_mode)
    except OSError:
        return False


def too_old(path):
    """Whether the run that made this was so long ago that no backup goes on from it any more."""
    try:
        made = datetime.datetime.strptime(path.name.split(".")[1], NAME).replace(tzinfo=datetime.UTC)
    except (IndexError, ValueError):
        return True
    return datetime.datetime.now(datetime.UTC) - made > datetime.timedelta(days=KEEP_WORK_DAYS)


def own_room(directory):
    """The room that a directory gives back when it goes: files that a backup shares stay."""
    return sum(
        status.st_blocks * 512
        for path in directory.rglob("*") if stat.S_ISREG((status := path.lstat()).st_mode) and status.st_nlink == 1
    )


def claim_leftover(above, path):
    """Locks what an interrupted run left, if it may be removed; returns the descriptor that holds the lock."""
    # Never through a link, and only what this user made.
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=above)
    except OSError:
        return None
    ours = False
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        except OSError:
            say(f"{path} is left from an interrupted run, unless one works there now; remove it by hand")
            return None
        # It can have been made anew between the look at its time and the lock.
        there = os.stat(path.name, dir_fd=above, follow_symlinks=False)
        ours = os.path.samestat(there, os.fstat(fd)) and is_left(path)
        return fd if ours else None
    except OSError as e:
        say(f"warning: {path}, left by an interrupted run, cannot be removed: {e.strerror}")
        return None
    finally:
        if not ours:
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
    p.add_argument("--live", action="store_true")
    p.add_argument("--cli", default="nerofs")
    p.set_defaults(keys=None)
    drill_options(p)
    p = commands.add_parser("setup")
    p.add_argument("--to", type=filled_path)
    p.add_argument("--config", **config)
    p.add_argument("--live", action="store_true")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--once", action="store_true")
    p.add_argument("--keep", type=keep_rule, metavar="RULE")
    drill_options(p)
    p = commands.add_parser("prune")
    p.add_argument("--in", type=filled_path, required=True, dest="directory")
    p.add_argument("--keep", type=keep_rule, required=True, metavar="RULE")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--smaller-is-right", action="store_true")
    p.add_argument("--without-server", action="store_true")
    p.add_argument("--cli", default="nerofs")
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
        actions = {
            "setup": setup, "create": create, "drill": drill, "restore": restore, "status": status, "prune": prune,
            "verify": lambda args: verify(args.source, args.manifest_sha256),
        }
        # Those that take backups from a directory and do not have the lock of their own.
        place = {"drill": "source", "restore": "source", "verify": "source", "status": "directory"}.get(args.command)
        place = place and (args.source.resolve().parent if place == "source" else args.directory)
        with backups_stay(place) if place and place.is_dir() else contextlib.nullcontext():
            actions[args.command](args)
    except (Failure, OSError) as e:
        print(f"nerofs-backup: error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
