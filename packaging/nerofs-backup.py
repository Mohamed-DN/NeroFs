#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Offline backup and restore of NeroFS datasets (docs/OPERATIONS.md).

A dataset is its journal, metadata and data directories together; none of them is usable alone.
This tool copies the three while the server is stopped, so they belong to the same moment.

  nerofs-backup create  --to DIR [--config FILE] [--service UNIT]
  nerofs-backup verify  --from BACKUP
  nerofs-backup drill   --from BACKUP [--workdir DIR] [--server PATH] [--owner USER]
  nerofs-backup restore --from BACKUP [--config FILE] [--dataset NAME] [--owner USER]

create   writes a new directory below DIR. With --service it stops that systemd unit first and
         starts it again afterwards, also when the backup fails.
verify   checks every archive against the checksums in the backup.
drill    restores into a scratch directory and runs `nerofs-server verify-copy` on it: every dataset
         must open, and every file in the metadata must have its data.
restore  fills the dataset directories named in the configuration. They must be missing or empty:
         this tool never deletes or overwrites a dataset.
"""

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import pwd
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

FORMAT = 1
MANIFEST = "manifest.json"
CONFIG_COPY = "nerofs.toml"
METADATA_FILE = "metadata.redb"
HANDLE_KEYS = "nfs-handle-keys"
# Not every Python build exports the constant; the value is the same on every Linux architecture.
F_OFD_SETLK = getattr(fcntl, "F_OFD_SETLK", 37)
# metadata last: while it is missing, a restore is visibly unfinished.
PARTS = ("journal", "data", "metadata")
# Every key this tool knows how to handle. A dataset with any other key (a remote tier or a key
# holder, for example) may keep part of its state elsewhere, so it is refused, not half saved.
DATASET_KEYS = {
    "name", "journal_dir", "metadata_dir", "data_dir", "root_uid", "root_gid", "root_mode",
}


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


def load_config(path):
    try:
        config = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise Failure(f"{path}: {e}") from e
    if config.get("config_version") != 2:
        raise Failure(f"{path}: this tool reads config_version 2 only")
    datasets = config.get("dataset", [])
    if not datasets:
        raise Failure(f"{path}: no [[dataset]] is configured")
    for d in datasets:
        unknown = sorted(set(d) - DATASET_KEYS)
        if unknown:
            raise Failure(
                f"{path}: dataset \"{d.get('name')}\" uses {', '.join(unknown)}, which this tool "
                "cannot back up or restore completely"
            )
        for part in PARTS:
            if not os.path.isabs(d.get(f"{part}_dir", "")):
                raise Failure(f"{path}: dataset \"{d.get('name')}\": {part}_dir must be an absolute path")
    return datasets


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


def archive(directory, target):
    """Archives a directory, keeping holes in sparse files, and returns its checksum and size."""
    command = [
        "tar", "--create", "--sparse", "--numeric-owner", "--exclude=./lost+found",
        "--directory", str(directory), "--file=-", ".",
    ]
    with open(target, "xb") as sink, subprocess.Popen(command, stdout=subprocess.PIPE) as tar:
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
    properties = subprocess.run(
        ["systemctl", "show", "--property=LoadState,ActiveState", unit],
        capture_output=True, text=True, check=False,
    ).stdout
    state = dict(line.split("=", 1) for line in properties.splitlines())
    if state.get("LoadState") != "loaded":
        raise Failure(f"{unit}: no such systemd unit")
    # Anything but these two is running or about to run (a crashed server waits in "activating").
    restart = state["ActiveState"] not in ("inactive", "failed")
    try:
        if restart:
            say(f"stopping {unit}")
            if subprocess.run(["systemctl", "stop", unit], check=False).returncode != 0:
                raise Failure(f"cannot stop {unit}")
        yield problems
    finally:
        if restart:
            # Nothing may come before the start or interrupt it: not a hang-up, not a full pipe.
            handlers = {s: signal.signal(s, signal.SIG_IGN) for s in STOP_SIGNALS}
            # Earlier starts count against the unit's start limit; this one must not be refused for it.
            subprocess.run(["systemctl", "reset-failed", unit], check=False)
            started = subprocess.run(["systemctl", "start", unit], check=False).returncode == 0
            say(f"started {unit}")
            # The unit counts as started before the datasets are open; one that cannot open ends
            # the server at once.
            time.sleep(3)
            active = subprocess.run(["systemctl", "is-active", "--quiet", unit], check=False)
            for s, handler in handlers.items():
                signal.signal(s, handler)
            if not started or active.returncode != 0:
                problems.append(f"{unit} did not start again: check 'systemctl status {unit}'")
                say(problems[-1])


def create(args):
    datasets = load_config(args.config)
    parent = args.to.resolve()
    if not parent.is_dir():
        raise Failure(f"{parent}: not a directory; create it (or mount the backup disk) first")
    for d in datasets:
        for part in PARTS:
            if parent.is_relative_to(Path(d[f"{part}_dir"]).resolve()):
                raise Failure(f"{parent} is inside the {part} directory of dataset \"{d['name']}\"")
    started = datetime.datetime.now(datetime.UTC)
    final = parent / started.strftime("nerofs-%Y%m%dT%H%M%SZ")
    partial = parent / f".{final.name}.partial"
    if final.exists():
        raise Failure(f"{final} already exists")
    partial.mkdir(mode=0o700)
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
                manifest["datasets"][d["name"]] = {
                    part: archive(d[f"{part}_dir"], partial / f"{d['name']}.{part}.tar")
                    for part in PARTS
                }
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
    say("done; the backup is in:")
    show(final)
    say("run 'nerofs-backup drill' on it before you rely on it")
    if problems:
        raise Failure(problems[0])


def verify(source):
    """Checks every file of a backup and returns its manifest."""
    try:
        manifest = json.loads((source / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Failure(f"{source}: not a complete backup: {e}") from e
    if manifest.get("format") != FORMAT:
        raise Failure(f"{source}: backup format {manifest.get('format')} is not supported by this tool")
    expected = {CONFIG_COPY: manifest["config_sha256"]}
    for name, parts in manifest["datasets"].items():
        for part in PARTS:
            if parts[part]["file"] != f"{name}.{part}.tar" or "/" in name:
                raise Failure(f"{source}: unexpected file name in the manifest")
            expected[parts[part]["file"]] = parts[part]["sha256"]
    for name, checksum in expected.items():
        try:
            with open(source / name, "rb") as f:
                actual, _ = sha256_copy(f)
        except OSError as e:
            raise Failure(f"{source}: damaged backup: {name}: {e.strerror}") from e
        if actual != checksum:
            raise Failure(f"{source}: damaged backup: {name} does not match its checksum")
    say(f"{source}: {len(expected)} files match their checksums")
    return manifest


def make_parents(directory, owner):
    missing = []
    parent = directory.parent
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for p in reversed(missing):
        p.mkdir(mode=0o700)
        if owner is not None:
            os.chown(p, *owner)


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


def restore_into(source, datasets, owner):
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
            # Files created after the backup give their ids to other files after a restore. Without the
            # old keys the server makes new ones, so a handle that a client still holds is refused
            # instead of reaching another file.
            skip = ["--anchored", f"--exclude=./{HANDLE_KEYS}"] if part == "metadata" else []
            moves.append((source / f"{d['name']}.{part}.tar", staging, target, skip))
    try:
        for tarball, staging, target, skip in moves:
            say(f"restoring {target}")
            make_parents(target, owner)
            staging.mkdir(mode=0o700)
            if owner is not None:
                os.chown(staging, *owner, follow_symlinks=False)
            # Unpacked as the user the files will belong to, never as root in that user's directory.
            command = [
                "tar", "--extract", "--preserve-permissions", "--no-same-owner",
                *skip, "--directory", str(staging), "--file=-",
            ]
            with open(tarball, "rb") as f:
                if subprocess.run(command, stdin=f, check=False, **run_as(owner)).returncode != 0:
                    raise Failure(f"cannot extract {tarball}")
            if subprocess.run(["sync", "--file-system", str(staging)], check=False).returncode != 0:
                raise Failure(f"cannot write {target} to disk")
    except BaseException:
        for _, staging, _, _ in moves:
            shutil.rmtree(staging, ignore_errors=True)
        raise
    for _, staging, target, _ in moves:
        staging.rename(target)
        fsync_dir(target.parent)


def restore(args):
    datasets = load_config(args.config)
    if args.dataset is not None:
        datasets = [d for d in datasets if d["name"] == args.dataset]
        if not datasets:
            raise Failure(f"{args.config}: no dataset \"{args.dataset}\"")
    owner = owner_ids(args.owner)
    manifest = verify(args.source)
    for d in datasets:
        if d["name"] not in manifest["datasets"]:
            raise Failure(f"{args.source}: no dataset \"{d['name']}\" in this backup")
    restore_into(args.source, datasets, owner)
    say("done; the configuration file was not changed (the backup holds a copy of the old one)")
    say("clients that had the share mounted must unmount it and mount it again")


def drill(args):
    server = shutil.which(args.server)
    if server is None:
        raise Failure(f"{args.server}: not found; name the server binary with --server")
    workdir = args.workdir and args.workdir.resolve()
    manifest = verify(args.source)
    saved = [d for d in load_config(args.source / CONFIG_COPY) if d["name"] in manifest["datasets"]]
    with tempfile.TemporaryDirectory(prefix="nerofs-drill-", dir=workdir) as scratch:
        lines = ["config_version = 2"]
        for number, d in enumerate(saved):
            lines.append("[[dataset]]")
            d.update({f"{part}_dir": f"{scratch}/{number}/{part}" for part in PARTS})
            # A JSON string or integer is also a TOML string or integer.
            lines += [f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in d.items()]
        owner = owner_ids(args.owner)
        if owner is not None:
            # Root keeps the directory that holds the configuration; the owner only passes through.
            os.chmod(scratch, 0o711)
        restore_into(args.source, saved, owner)
        config = Path(scratch) / CONFIG_COPY
        config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        config.chmod(0o644)
        say("checking the restored copy")
        command = [os.path.abspath(server), "verify-copy", "--config", str(config)]
        if subprocess.run(command, check=False, **run_as(owner)).returncode != 0:
            raise Failure("DRILL FAILED: this backup does not hold every file; keep your older backups")
    say(f"drill passed: {len(saved)} dataset(s) opened and every file has its data")


def main():
    parser = argparse.ArgumentParser(
        prog="nerofs-backup", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(dest="command", required=True)
    config = {"type": Path, "default": Path("/etc/nerofs/nerofs.toml")}
    source = {"type": Path, "required": True, "dest": "source"}
    p = commands.add_parser("create")
    p.add_argument("--to", type=Path, required=True)
    p.add_argument("--config", **config)
    p.add_argument("--service")
    p = commands.add_parser("verify")
    p.add_argument("--from", **source)
    p = commands.add_parser("drill")
    p.add_argument("--from", **source)
    p.add_argument("--workdir", type=Path)
    p.add_argument("--server", default="nerofs-server")
    p.add_argument("--owner", default="nerofs")
    p = commands.add_parser("restore")
    p.add_argument("--from", **source)
    p.add_argument("--config", **config)
    p.add_argument("--dataset")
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
            verify(args.source)
        else:
            {"create": create, "drill": drill, "restore": restore}[args.command](args)
    except (Failure, OSError) as e:
        print(f"nerofs-backup: error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
