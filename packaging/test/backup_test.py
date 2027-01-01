#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Tests of nerofs-backup with backups that somebody changed. Needs no server and no root.

Run: python3 packaging/test/backup_test.py
As root the restore runs as user nobody, as it runs as user nerofs on a real machine.
"""

import datetime
import errno
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pwd
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import traceback
import unittest
import unittest.mock
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "nerofs-backup.py"
PARTS = ("journal", "data", "metadata")
KEYS = "nfs-handle-keys"
SHARD = "ef/cd/000000000000cdef"


def load_tool():
    loader = importlib.machinery.SourceFileLoader("nerofs_backup", str(TOOL))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("nerofs_backup", loader))
    loader.exec_module(module)
    return module


def member(name, kind=tarfile.REGTYPE, mode=0o600, link="", content=b""):
    info = tarfile.TarInfo(name)
    info.type, info.mode, info.linkname, info.size = kind, mode, link, len(content)
    return info, content


class BackupTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="nerofs-backup-test-", dir="/var/tmp")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.work.chmod(0o711)
        self.config = self.work / "nerofs.toml"
        self.make_dataset("main")
        self.write_config("main")
        (self.work / "backups").mkdir(mode=0o700)
        self.server = self.work / "server"
        self.server.write_text("#!/bin/sh\nexit 0\n")
        self.server.chmod(0o755)

    def directory(self, name, part, base="live"):
        return self.work / base / name / part

    def make_dataset(self, name):
        for part in PARTS:
            self.directory(name, part).mkdir(parents=True, mode=0o700)
        (self.directory(name, "journal") / "00000000000000000001.nerojrnl").write_bytes(b"journal" * 100)
        metadata = self.directory(name, "metadata")
        for file in ("metadata.redb", "dataset-id", "data-dir-marked", KEYS):
            (metadata / file).write_text(file)
        data = self.directory(name, "data")
        (data / ".nerofs-dataset").write_text("id")
        (data / SHARD).parent.mkdir(parents=True, mode=0o700)
        with open(data / SHARD, "wb") as f:
            f.write(b"start")
            f.seek(200 << 20)
            f.write(b"end")
            f.truncate(300 << 20)
        for path in self.directory(name, "").rglob("*"):
            path.chmod(0o700 if path.is_dir() else 0o600)
        os.utime(data / SHARD, (1_500_000_000, 1_500_000_000))

    def write_config(self, *names, base="live", extra=""):
        lines = ["config_version = 2"]
        for name in names:
            lines += ["[[dataset]]", f"name = {json.dumps(name)}"]
            lines += [f'{part}_dir = "{self.directory(name, part, base)}"' for part in PARTS]
        self.config.write_text("\n".join(lines) + "\n" + extra)

    def tool(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True, check=False, timeout=120,
            stdin=subprocess.DEVNULL, env={**os.environ, "STATE_DIRECTORY": str(self.work / "state")},
        )

    def create(self, *args):
        result = self.tool("create", "--to", self.work / "backups", "--config", self.config, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return next((self.work / "backups").glob("*nerofs-2*"))

    def fresh_backup(self):
        """A new backup of "main", without what an earlier case left behind."""
        for name in ("backups", "restored"):
            shutil.rmtree(self.work / name, ignore_errors=True)
        (self.work / "backups").mkdir(mode=0o700)
        self.write_config("main")
        return self.create()

    def restore(self, backup, *args, names=("main",)):
        self.write_config(*names, base="restored")
        return self.tool("restore", "--from", backup, "--config", self.config, "--owner", "nobody", *args)

    def drill(self, backup, *args):
        return self.tool(
            "drill", "--from", backup, "--owner", "nobody", "--workdir", self.work, "--server", self.server, *args
        )

    def change_manifest(self, backup, change):
        """Changes the manifest, as anybody can who may write to the backup disk."""
        manifest = json.loads((backup / "manifest.json").read_text())
        change(manifest)
        (backup / "manifest.json").write_text(json.dumps(manifest))

    def change_archive(self, backup, part, *extra, only=False):
        """Adds members to an archive (or replaces them all) and makes the checksums right again."""
        path = backup / f"main.{part}.tar"
        with tempfile.TemporaryFile() as f:
            with tarfile.open(path) as old, tarfile.open(fileobj=f, mode="w", format=tarfile.GNU_FORMAT) as new:
                for info in [] if only else old:
                    if info.sparse is None:
                        new.addfile(info, old.extractfile(info) if info.isreg() else None)
                for info, content in extra:
                    new.addfile(info, io.BytesIO(content))
            f.seek(0)
            path.write_bytes(f.read())
        self.correct_checksum(backup, part)

    def correct_checksum(self, backup, part):
        content = (backup / f"main.{part}.tar").read_bytes()
        entry = {"file": f"main.{part}.tar", "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
        self.change_manifest(backup, lambda m: m["datasets"]["main"].update({part: entry}))

    def refused(self, result, text):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn(text, result.stderr)

    def nothing_restored(self):
        base = self.work / "restored"
        left = [str(p) for p in base.rglob("*") if not p.is_dir() or p.name.endswith(".restoring")] \
            if base.exists() else []
        self.assertEqual(left, [])

    # ---- what must keep working ------------------------------------------------------------------

    def test_a_backup_restores_the_same_files_without_the_handle_keys(self):
        backup = self.create("--drill", "--owner", "nobody", "--workdir", self.work, "--server", self.server)
        self.assertTrue((backup / "drill-passed.json").exists())
        result = self.restore(backup)
        self.assertEqual(result.returncode, 0, result.stderr)
        for part in PARTS:
            old, new = self.directory("main", part), self.directory("main", part, "restored")
            names = {p.relative_to(old) for p in old.rglob("*")} - {Path(KEYS)}
            self.assertEqual(names, {p.relative_to(new) for p in new.rglob("*")})
            for name in names:
                a, b = (old / name).stat(), (new / name).stat()
                self.assertEqual((a.st_mode, int(a.st_mtime)), (b.st_mode, int(b.st_mtime)), name)
                if os.geteuid() == 0:
                    self.assertNotEqual(b.st_uid, 0)
                if stat.S_ISREG(a.st_mode):
                    self.assertEqual((old / name).read_bytes(), (new / name).read_bytes(), name)
        self.assertLess((self.directory("main", "data", "restored") / SHARD).stat().st_blocks, 2048, "holes were filled")

    def test_long_names_and_inherited_group_bits_restore(self):
        backup = self.create()
        long = "./" + "/".join(["d" * 90] * 3)
        parents = [member("./" + "/".join(["d" * 90] * n), tarfile.DIRTYPE, 0o2750) for n in (1, 2)]
        self.change_archive(backup, "data", *parents, member(long, content=b"x"))
        result = self.restore(backup)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.directory("main", "data", "restored") / long).read_bytes(), b"x")

    def test_a_dataset_whose_first_start_was_killed_restores(self):
        # The server gives a new file its name with a hard link and then removes the other name.
        metadata = self.directory("main", "metadata")
        os.link(metadata / "metadata.redb", metadata / "metadata.redb.new-0")
        os.link(metadata / KEYS, metadata / f".{KEYS}.tmp42")
        result = self.restore(self.create())
        self.assertEqual(result.returncode, 0, result.stderr)
        new = self.directory("main", "metadata", "restored")
        self.assertEqual((new / "metadata.redb").read_text(), "metadata.redb")
        self.assertEqual((new / "metadata.redb.new-0").read_text(), "metadata.redb")
        self.assertFalse((new / KEYS).exists())

    # ---- S2: archives that hold what a dataset cannot hold ---------------------------------------

    def test_a_member_that_no_dataset_holds_is_refused_before_anything_is_written(self):
        outside = self.work / "outside"
        cases = {
            "symlink": [member("./link", tarfile.SYMTYPE, 0o777, "/etc/passwd")],
            "write through a symlink": [
                member("./up", tarfile.SYMTYPE, 0o777, str(self.work)), member("./up/outside", content=b"x"),
            ],
            "hard link to nothing": [member("./hard", tarfile.LNKTYPE, link="./missing")],
            "hard link upwards": [member("./hard", tarfile.LNKTYPE, link="./../main/.nerofs-dataset")],
            "hard link outside": [member("./hard", tarfile.LNKTYPE, link="/etc/passwd")],
            "fifo": [member("./fifo", tarfile.FIFOTYPE)],
            "character device": [member("./null", tarfile.CHRTYPE)],
            "block device": [member("./disk", tarfile.BLKTYPE)],
            "unknown type": [member("./odd", b"Z")],
            "setuid file": [member("./suid", mode=0o4755)],
            "setgid file": [member("./sgid", mode=0o2755)],
            "setuid directory": [member("./dir", tarfile.DIRTYPE, 0o4755)],
            "impossible time": [member("./dir", tarfile.DIRTYPE, 0o700)],
            "absolute": [member(str(outside), content=b"x")],
            "parent": [member("./../outside", content=b"x")],
            "parent in the middle": [member("./ef/../../outside", content=b"x")],
        }
        cases["impossible time"][0][0].mtime = 1 << 62
        for what, extra in cases.items():
            for command in (self.restore, self.drill):
                with self.subTest(what, command=command.__name__):
                    backup = self.fresh_backup()
                    self.change_archive(backup, "data", *extra)
                    self.refused(command(backup), "main.data.tar")
                    self.nothing_restored()
                    self.assertFalse(outside.exists())
                    self.assertFalse((backup / "drill-passed.json").exists())

    def test_handle_keys_from_the_archive_never_reach_the_dataset(self):
        # Whoever knows the keys can sign a handle for any file.
        for name in (KEYS, f".//{KEYS}", f"././{KEYS}", f"./{KEYS}/"):
            with self.subTest(name):
                backup = self.fresh_backup()
                self.change_archive(backup, "metadata", member(name, content=b"known"))
                self.refused(self.restore(backup), "main.metadata.tar")
                self.nothing_restored()

    def test_a_repeated_member_and_broken_archives_are_refused(self):
        backup = self.create()
        self.change_archive(backup, "metadata", member("./metadata.redb", content=b"second"))
        self.refused(self.restore(backup), "main.metadata.tar")
        self.nothing_restored()
        self.change_archive(backup, "metadata", member("./dataset-id", content=b"x"), only=True)
        self.refused(self.restore(backup), "metadata.redb")
        self.nothing_restored()
        for content in (b"", b"not an archive" * 1000):
            (backup / "main.metadata.tar").write_bytes(content)
            self.correct_checksum(backup, "metadata")
            self.refused(self.restore(backup), "main.metadata.tar")
            self.nothing_restored()

    # ---- archives that cost far more than they hold ----------------------------------------------

    def test_an_archive_that_costs_too_much_is_refused(self):
        deep = [member("./" + "/".join(["d"] * n), tarfile.DIRTYPE, 0o700) for n in range(1, 1900, 1)]
        long = [member("./" + "n" * (2 << 20), content=b"x")]
        for what, extra in {"deeper than": deep, "header is too long": long}.items():
            with self.subTest(what):
                backup = self.fresh_backup()
                self.change_archive(backup, "data", *extra)
                self.refused(self.tool("verify", "--from", backup), what)
                self.refused(self.restore(backup), what)
                self.nothing_restored()

    def test_the_memory_for_an_archive_has_a_limit(self):
        tool = load_tool()
        before = resource.getrlimit(resource.RLIMIT_AS)
        backup = self.create()
        tool.disk_size = lambda member: len(bytearray(tool.MEMORY + (64 << 20)))
        with self.assertRaisesRegex(tool.Failure, "of memory"):
            tool.verify(backup)
        self.assertEqual(resource.getrlimit(resource.RLIMIT_AS), before)

    def test_the_space_check_counts_the_blocks_of_a_file_with_holes(self):
        # One byte in every other block takes a block each.
        with open(self.directory("main", "data") / SHARD, "r+b") as f:
            for block in range(0, 4000, 2):
                f.seek(block << 12)
                f.write(b"x")
        tool = load_tool()
        tool.say = lambda text: None
        backup = self.create()
        entry = tool.verify(backup)["datasets"]["main"]["data"]
        self.assertGreater(entry["room"], 2000 << 12)
        self.assertLess(entry["room"], 2100 << 12)
        # Both commands check that number before they write.
        for command in ("restore", "drill"):
            source = TOOL.read_text().replace("RESERVE = 64 << 20", "RESERVE = 1 << 60")
            strict = self.work / "strict.py"
            strict.write_text(source)
            self.write_config("main", base="restored")
            args = ["--config", self.config] if command == "restore" else ["--workdir", self.work, "--server", self.server]
            result = subprocess.run(
                [sys.executable, str(strict), command, "--from", str(backup), "--owner", "nobody", *map(str, args)],
                capture_output=True, text=True, check=False, timeout=120,
            )
            self.refused(result, f"this {command} needs about")
            self.nothing_restored()

    # ---- the directories of a restore ------------------------------------------------------------

    @unittest.skipUnless(os.geteuid() == 0, "only root acts for another user")
    def test_root_makes_directories_only_where_the_user_can_change_nothing(self):
        tool = load_tool()
        owner = tool.owner_ids("nobody")
        theirs, ours = self.work / "theirs", self.work / "ours"
        for place in (theirs, ours, ours / "deep"):
            place.mkdir(mode=0o755)
        os.chown(theirs, *owner)
        (ours / "link").symlink_to(theirs)
        (theirs / "back").symlink_to(ours / "deep")
        shared = self.work / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        (shared / "ours").mkdir()
        sticky = self.work / "sticky"
        sticky.mkdir()
        sticky.chmod(0o1777)
        (sticky / "ours").mkdir()
        (sticky / "theirs").symlink_to(ours / "deep")
        os.lchown(sticky / "theirs", *owner)
        for place, controlled in {
            ours: False, ours / "deep": False, theirs: True, ours / "link": True, theirs / "back": True,
            shared: True, shared / "ours": True, sticky: True, sticky / "ours": False, sticky / "theirs": True,
            Path("/"): False, ours / "deep" / "..": False,
        }.items():
            self.assertEqual(tool.controls(owner, place), controlled, place)

        # Whatever changes hands by root's doing is the first new directory below one of root.
        handed_over = []
        chown = os.chown
        with unittest.mock.patch.object(
            os, "chown", lambda path, *a, **k: (handed_over.append(Path(path)), chown(path, *a, **k))
        ):
            tool.make_directory(ours / "a" / "b" / "c", owner)
            tool.make_directory(theirs / "a" / "b", owner)
            with self.assertRaisesRegex(tool.Failure, "Permission denied"):
                tool.make_directory(theirs / "back" / "new", owner)
        self.assertEqual(handed_over, [ours / "a"])
        for place in (ours / "a", ours / "a/b/c", theirs / "a", theirs / "a/b"):
            self.assertEqual((place.stat().st_uid, place.stat().st_mode & 0o777), (owner[0], 0o700), place)
        self.assertEqual(list((ours / "deep").iterdir()), [])

    @unittest.skipUnless(os.geteuid() == 0, "only root acts for another user")
    def test_a_restore_works_below_directories_of_root_and_of_the_user(self):
        backup = self.create()
        for theirs in (False, True):
            with self.subTest(theirs=theirs):
                base = self.work / "restored"
                shutil.rmtree(base, ignore_errors=True)
                for part in PARTS:
                    self.directory("main", part, "restored").parent.mkdir(parents=True, exist_ok=True)
                # An empty target of root is replaced, too, where root may do that.
                if theirs:
                    shutil.chown(base / "main", "nobody")
                else:
                    self.directory("main", "data", "restored").mkdir()
                result = self.restore(backup)
                self.assertEqual(result.returncode, 0, result.stderr)
                for part in PARTS:
                    self.assertNotEqual(self.directory("main", part, "restored").stat().st_uid, 0)
                self.assertEqual((base / "main").stat().st_uid == 0, not theirs)

    @unittest.skipUnless(os.geteuid() == 0, "only root acts for another user")
    def test_what_a_power_cut_left_behind_is_removed_and_nothing_else(self):
        backups = self.work / "backups"
        cut_off = backups / ".nerofs-20200101T000000Z.partial"
        old = [self.work / "nerofs-drill-old", cut_off]
        kept = [self.work / name for name in ("nerofs-drill-in-use", "nerofs-drill-new", "nerofs-drill-of-another")]
        for place in (*old, *kept):
            place.mkdir(mode=0o700)
            (place / "data").write_text("x")
            if place.name != "nerofs-drill-new":
                os.utime(place, (1_500_000_000, 1_500_000_000))
        os.chown(kept[2], 65534, 65534)
        elsewhere = self.work / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "data").write_text("x")
        os.utime(elsewhere, (1_500_000_000, 1_500_000_000))
        (self.work / "nerofs-drill-link").symlink_to(elsewhere)
        other_run = os.open(kept[0], os.O_RDONLY)
        self.addCleanup(os.close, other_run)
        fcntl.flock(other_run, fcntl.LOCK_EX)
        self.create("--drill", "--owner", "nobody", "--workdir", self.work, "--server", self.server)
        self.assertEqual([place for place in old if place.exists()], [])
        for place in (*kept, elsewhere):
            self.assertTrue((place / "data").exists(), place)
        self.assertEqual(len(list(self.work.glob("nerofs-drill-*"))), 4)

    def test_nothing_is_removed_where_others_could_exchange_it(self):
        backup = self.create()
        open_to_all = self.work / "open"
        inner = open_to_all / "inner"
        inner.mkdir(parents=True)
        victims = [open_to_all / "nerofs-drill-victim", inner / "nerofs-drill-victim"]
        for victim in victims:
            victim.mkdir()
            (victim / "data").write_text("x")
            os.utime(victim, (1_500_000_000, 1_500_000_000))
        open_to_all.chmod(0o777)
        for workdir, victim in zip((open_to_all, inner), victims):
            result = self.tool("drill", "--from", backup, "--owner", "nobody", "--workdir", workdir, "--server", self.server)
            self.assertTrue((victim / "data").exists(), result.stderr)
        open_to_all.chmod(0o1777)
        result = self.tool("drill", "--from", backup, "--owner", "nobody", "--workdir", inner, "--server", self.server)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([v.exists() for v in victims], [True, False])

    def test_a_directory_made_just_now_is_not_removed_and_its_run_waits_for_the_mark(self):
        tool = load_tool()
        place = self.work / "nerofs-drill-a"
        place.mkdir()
        os.utime(place, (1_500_000_000, 1_500_000_000))
        real = fcntl.flock

        def made_anew(fd, how):
            os.utime(place)
            real(fd, how)

        with unittest.mock.patch.object(tool.fcntl, "flock", made_anew):
            tool.remove_leftovers(self.work, "nerofs-drill-*")
        self.assertTrue(place.exists())
        other = os.open(place, os.O_RDONLY)
        real(other, fcntl.LOCK_EX)
        threading.Timer(0.3, os.close, (other,)).start()
        mark = tool.in_use(place)
        self.addCleanup(os.close, mark)
        again = os.open(place, os.O_RDONLY)
        self.addCleanup(os.close, again)
        self.assertRaises(BlockingIOError, real, again, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_a_run_marks_its_unfinished_copy_as_in_use(self):
        self.server.write_text("#!/bin/sh\nsleep 3\n")
        backup = self.create()
        drill = subprocess.Popen(
            [sys.executable, str(TOOL), "drill", "--from", str(backup), "--owner", "nobody", "--workdir", str(self.work),
             "--server", str(self.server)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        marked = False
        while drill.poll() is None and not marked:
            time.sleep(0.05)
            for scratch in self.work.glob("nerofs-drill-*/0"):
                fd = os.open(scratch.parent, os.O_RDONLY)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    marked = True
                finally:
                    os.close(fd)
        self.assertEqual(drill.wait(60), 0)
        self.assertTrue(marked)

    @unittest.skipUnless(os.geteuid() == 0, "only root acts for another user")
    def test_a_drill_refuses_a_workdir_of_the_user_and_says_so(self):
        theirs, sticky = self.work / "theirs", self.work / "sticky"
        theirs.mkdir()
        shutil.chown(theirs, "nobody")
        sticky.mkdir()
        sticky.chmod(0o1777)
        options = ("--drill", "--owner", "nobody", "--server", self.server, "--workdir")
        create = ("create", "--to", self.work / "backups", "--config", self.config, *options)
        # The backup itself is still made.
        self.refused(self.tool(*create, theirs), "name a --workdir that only root can change")
        backup = next((self.work / "backups").glob("*nerofs-2*"))
        self.assertEqual(self.tool("verify", "--from", backup).returncode, 0)
        drill = ("drill", "--from", backup, *options[1:])
        self.refused(self.tool(*drill, theirs), "name a --workdir that only root can change")
        self.assertEqual(list(theirs.iterdir()), [])
        self.assertEqual(self.tool(*drill, sticky).returncode, 0)

    # ---- S2: the manifest and the names in it ----------------------------------------------------

    @unittest.skipUnless(os.geteuid() == 0, "only root acts for another user")
    def test_a_drill_refuses_a_closed_workdir_before_it_unpacks(self):
        backup = self.fresh_backup()
        closed = self.work / "closed"
        inner = closed / "work"
        inner.mkdir(parents=True)
        inner.chmod(0o755)
        closed.chmod(0o700)
        options = ("--owner", "nobody", "--server", self.server, "--workdir", inner)
        result = self.tool("drill", "--from", backup, *options)
        self.refused(result, "cannot open it; name another --workdir")
        self.assertNotIn("checking", result.stdout + result.stderr)
        self.assertEqual(list(inner.iterdir()), [])

    def test_a_malformed_manifest_is_an_error_and_not_a_traceback(self):
        def put(key, value):
            return lambda m: m.update({key: value})

        part = {"file": "main.data.tar", "sha256": "0" * 64, "bytes": 1}
        cases = [
            put("datasets", []), put("datasets", {}), put("datasets", None), put("datasets", {"main": []}),
            put("datasets", {"main": {}}), put("datasets", {"main": {p: None for p in PARTS}}),
            put("config_sha256", 7), put("config_sha256", "zz"), put("left_out", "main"), put("left_out", [1]), put("saved_with_a_stop", "main"),
            put("created", 5), put("created", "yesterday"),
            lambda m: m.pop("config_sha256"), lambda m: m.pop("created"),
            lambda m: m["datasets"]["main"].update(data=part | {"bytes": "1"}),
            lambda m: m["datasets"]["main"].update(data=part | {"bytes": True}),
            lambda m: m["datasets"]["main"].update(data=part | {"sha256": None}),
            lambda m: m["datasets"]["main"].update(data=part | {"file": "../main.data.tar"}),
        ]
        backup = self.create()
        original = (backup / "manifest.json").read_text()
        for number, change in enumerate(cases):
            with self.subTest(number):
                (backup / "manifest.json").write_text(original)
                self.change_manifest(backup, change)
                self.refused(self.tool("verify", "--from", backup), "manifest")
                self.refused(self.restore(backup), "manifest")
                self.refused(self.tool("status", "--in", self.work / "backups"), "manifest")
        for text in ("[]", "7", "null", "{", "[" * 100_000, "\ud800".encode("utf-8", "surrogatepass")):
            (backup / "manifest.json").write_bytes(text if isinstance(text, bytes) else text.encode())
            self.refused(self.tool("verify", "--from", backup), "not a complete backup")

    # ---- The note for the server -----------------------------------------------------------------

    def test_the_note_says_which_dataset_has_a_proven_backup(self):
        note = self.work / "note.json"

        def check(code):
            owner = ("--owner", "nobody") if os.geteuid() == 0 else ()
            result = self.tool("status", "--in", self.work / "backups", "--note", note, *owner)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(stat.S_IMODE(note.stat().st_mode), 0o640)
            found = json.loads(note.read_text())
            self.assertEqual((found["version"], found["max_age"]), (1, 26 * 3600))
            self.assertLess(abs(found["checked"] - time.time()), 60)
            return found["left_out"], found["datasets"]

        self.assertEqual(check(1), (None, {}))
        backup = self.create()
        self.assertEqual(check(1), ([], {"main": {"proven": 0}}))
        self.assertEqual(self.drill(backup).returncode, 0)
        left_out, datasets = check(0)
        self.assertEqual(left_out, [])
        self.assertLess(abs(datasets["main"]["proven"] - time.time()), 600)
        self.change_manifest(backup, lambda m: m.update(left_out=["extra"]))
        self.assertEqual(check(1), (["extra"], {"main": {"proven": 0}}), "a changed backup proves nothing")
        # The backup disk is not there, with or without its mount point: what was known stays.
        self.assertEqual(self.drill(backup).returncode, 1)
        known = check(1)[1]
        self.assertGreater(known["main"]["proven"], 0)
        (self.work / "backups").rename(self.work / "away")
        self.assertEqual(check(1), (None, known))
        (self.work / "backups").mkdir()
        self.assertEqual(check(1), (None, known))
        # A backup from the future hides nothing.
        (self.work / "backups").rmdir()
        (self.work / "away").rename(self.work / "backups")
        future = self.work / "backups" / "nerofs-20990101T000000Z"
        shutil.copytree(backup, future)
        self.change_manifest(future, lambda m: m.update(created="2099-01-01T00:00:00+00:00", left_out=["other"]))
        self.assertEqual(check(1), (["extra"], known))
        note.write_text("[]")
        future.rename(self.work / "future")
        backup.rename(self.work / "gone")
        self.assertEqual(check(1), (None, {}))

    def test_the_note_lists_the_backups_for_the_console(self):
        note = self.work / "note.json"

        def told():
            self.tool("status", "--in", self.work / "backups", "--note", note, "--owner", "nobody")
            return json.loads(note.read_text())

        (self.work / "backups").rename(self.work / "away")
        found = told()
        self.assertEqual((found["disk"], found["backups"], found["unreadable"]), (None, [], 0))
        (self.work / "away").rename(self.work / "backups")
        backup = self.create()
        found = told()
        [one] = found["backups"]
        self.assertEqual((one["proven"], one["live"], one["datasets"], one["damaged"]), (0, False, ["main"], 0))
        self.assertGreater(one["size"], 0)
        self.assertLess(abs(one["made"] - time.time()), 60)
        self.assertGreater(found["disk"]["total"], found["disk"]["free"])
        self.assertEqual(self.drill(backup).returncode, 0)
        self.assertGreater(told()["backups"][0]["proven"], 0)
        # One that is damaged, one that is not complete, and one that is being made.
        (backup / "main.data.tar").chmod(0o1600)
        (self.work / "backups" / "nerofs-20200101T000000Z").mkdir()
        (self.work / "backups" / ".nerofs-20200102T000000Z.partial").mkdir()
        found = told()
        self.assertEqual((found["backups"][0]["damaged"], found["unreadable"]), (1, 1))
        self.assertEqual(found["unfinished"], 1577923200)
        # One with a date in the future is not shown as the newest.
        future = self.work / "backups" / "nerofs-20990101T000000Z"
        shutil.copytree(backup, future)
        self.change_manifest(future, lambda m: m.update(created="2099-01-01T00:00:00+00:00"))
        self.assertEqual([b["made"] for b in told()["backups"]], [one["made"]])

    def test_the_time_of_the_next_backup_comes_from_systemd(self):
        tool = load_tool()
        for answer, expected in (
            (("ActiveState=active\n", "t 1767232800000000\n"), (True, 1767232800)),
            (("ActiveState=active\n", "t 18446744073709551615\n"), (True, None)),
            (("ActiveState=active\n", "t 0\n"), (True, None)),
            (("ActiveState=active\n", ""), (True, None)),
            (("ActiveState=inactive\n", "t 1767232800000000\n"), (False, None)),
            (("", ""), (None, None)),
        ):
            done = [subprocess.CompletedProcess([], 0, text, "") for text in answer]
            with self.subTest(answer), unittest.mock.patch.object(tool.subprocess, "run", side_effect=done):
                self.assertEqual(tool.next_run(), expected)
        with unittest.mock.patch.object(tool.subprocess, "run", side_effect=FileNotFoundError):
            self.assertEqual(tool.next_run(), (None, None))

    def test_no_mount_of_another_machine_is_offered_as_a_disk(self):
        tool = load_tool()
        mounts = [
            {"target": str(self.work / name), "fstype": kind, "options": options}
            for name, kind, options in (
                ("good", "ext4", "rw"), ("share", "nfs4", "rw"), ("nas", "cifs", "rw"), ("old", "ext4", "ro,noatime"),
                ("stick", "vfat", "rw"), ("host", "fuse.sshfs", "rw"),
            )
        ]
        for mount in mounts:
            Path(mount["target"]).mkdir()
        with (
            unittest.mock.patch.object(tool, "ask_tool", lambda *command: json.dumps({"filesystems": mounts})),
            unittest.mock.patch.object(tool, "devices_of", lambda path: set()),
            unittest.mock.patch.object(tool, "same_disk", lambda a, b: False),
        ):
            self.assertEqual([place[0] for place in tool.possible_places([])], [str(self.work / "good")])

    # ---- The first backup ------------------------------------------------------------------------

    def begin(self, *args, devices=None, first=0, answer="yes", units="loaded", ours=True, full=False, running=(), makes=True):
        """Runs `setup` with a systemd of our own. Returns what went wrong, what systemd was asked and the settings.

        `first`: how the first backup ends, or "signal" if one comes meanwhile. `full`: no room for the settings.
        `running`: what the unit says when it is asked, one by one. `makes`: whether a proven backup is there after it.
        """
        tool, asked = load_tool(), []
        settings = self.work / "backup.env"
        if not settings.exists():
            settings.write_text("# Mine.\nNEROFS_BACKUP_DIR=\nNEROFS_BACKUP_MAX_AGE_HOURS=30\n")
        really, tool_only_ours, really_write = subprocess.run, tool.only_ours, tool.write_file
        trial = self.work / "run" / "nerofs-backup.service.d"
        states = list(running)

        def run(command, **options):
            if command[0] != "systemctl":
                return really(command, **options)
            if command[1] == "show":
                state = states.pop(0) if states and command[-1] == tool.SERVICE else "inactive"
                return subprocess.CompletedProcess(command, 0, f"LoadState={units}\nActiveState={state}\n", "")
            if command[1:] == ["daemon-reload"]:
                return subprocess.CompletedProcess(command, 0)
            asked.append(" ".join(command[1:]))
            if command[1:] != ["start", tool.SERVICE]:
                return subprocess.CompletedProcess(command, 0)
            self.tried = (trial / "setup.env").read_text(), settings.read_text(), (trial / "setup.conf").read_text()
            if first == "signal":
                sys.exit(1)
            if makes and first == 0:
                to = Path(re.search('NEROFS_BACKUP_DIR="(.*)"', self.tried[0])[1])
                backup = to / datetime.datetime.now(datetime.UTC).strftime(tool.NAME)
                backup.mkdir(exist_ok=True)
                (backup / "manifest.json").write_text("{}")
                (backup / "drill-passed.json").write_text(json.dumps({
                    "passed": "2026-01-01T00:00:00+00:00", "manifest_sha256": hashlib.sha256(b"{}").hexdigest()}))
            return subprocess.CompletedProcess(command, first)

        def write_file(path, *more):
            if full and path == settings:
                raise OSError(errno.ENOSPC, "No space left on device")
            return really_write(path, *more)

        devices = devices or (lambda path: {"b"} if "backups" in str(path) else {"a"})
        argv = ["nerofs-backup", "setup", "--config", str(self.config), "--owner", "nobody",
                "--server", str(self.server), "--workdir", str(self.work), *map(str, args)]
        self.said = []
        with (
            unittest.mock.patch.object(tool, "SETTINGS", settings),
            unittest.mock.patch.object(tool, "TRIAL", trial),
            unittest.mock.patch.object(tool, "write_file", write_file),
            unittest.mock.patch.object(tool, "devices_of", devices),
            unittest.mock.patch.object(tool, "same_disk", lambda a, b: devices(a) == devices(b)),
            unittest.mock.patch.object(tool, "only_ours", lambda path: True if ours else tool_only_ours(path)),
            unittest.mock.patch.object(tool.os, "geteuid", lambda: 0),
            unittest.mock.patch.object(tool.subprocess, "run", run),
            unittest.mock.patch.object(tool, "show", self.said.append),
            unittest.mock.patch("builtins.input", lambda question: answer),
            unittest.mock.patch.object(sys, "argv", argv),
            unittest.mock.patch.object(sys, "stderr", io.StringIO()) as errors,
        ):
            # It is this process that gets the narrow rights for new files.
            umask = os.umask(0o022)
            try:
                tool.main()
            except SystemExit:
                self.assertEqual(first, "signal")
            finally:
                os.umask(umask)
        self.assertFalse(trial.exists())
        return errors.getvalue(), asked, settings.read_text()

    @unittest.skipUnless(os.geteuid() == 0, "acts for another user")
    def test_the_nightly_backup_is_on_only_after_the_first_one_passed(self):
        place = self.work / "backups" / "nerofs"
        before = self.begin("--to", place, answer="no")
        self.assertIn("nothing was changed", before[0])
        self.assertEqual(before[1], [])
        self.assertIn("NEROFS_BACKUP_DIR=\n", before[2])
        errors, asked, settings = self.begin("--to", place, first=1)
        self.assertIn("no timer was switched on", errors)
        self.assertEqual(settings, before[2])
        # The first backup runs with the new settings, and those of the nightly one are not touched meanwhile.
        self.assertIn(f'NEROFS_BACKUP_DIR="{place}"\n', self.tried[0])
        self.assertEqual(self.tried[1], before[2])
        self.assertIn("EnvironmentFile=\nEnvironmentFile=/", self.tried[2])
        _, asked, settings = self.begin("--to", place, first="signal")
        self.assertEqual((asked, settings), (["start nerofs-backup.service"], before[2]))
        self.assertTrue(any("goes on by itself" in line for line in self.said))
        # It waited for a backup that ran already, or for one that went to another place.
        for state in ("activating", "active"):
            errors, asked, settings = self.begin("--to", place, running=["inactive", state])
            self.assertIn("a backup is running", errors)
            self.assertEqual((asked, settings), ([], before[2]))
        errors, asked, settings = self.begin("--to", place, running=["inactive", "inactive", "activating"])
        self.assertIn("a backup is running", errors)
        self.assertEqual((asked, settings), ([], before[2]))
        errors, asked, settings = self.begin("--to", place, makes=False)
        self.assertIn("no timer was switched on", errors)
        self.assertTrue(any("there is no new one in" in line for line in self.said) or "there is no new one in" in errors)
        self.assertEqual((asked, settings), (["start nerofs-backup.service"], before[2]))
        errors, asked, settings = self.begin("--to", place, full=True)
        self.assertIn("No space left on device", errors)
        self.assertEqual((asked, settings), (["start nerofs-backup.service"], before[2]))
        self.assertEqual(asked, ["start nerofs-backup.service"])
        errors, asked, settings = self.begin("--to", place)
        self.assertEqual(errors, "")
        self.assertEqual(asked, [
            "start nerofs-backup.service",
            "enable --now nerofs-backup.timer nerofs-backup-check.timer",
            "start --no-block nerofs-backup-check.service",
        ])
        # A yes to one backup is no yes to one every night.
        # Nobody watches the dataset, so the rule would trust a guard that is not there.
        self.assertIn("NEROFS_BACKUP_KEEP=", settings.splitlines())
        self.assertTrue(any("never removed" in line and "[dataset.many_changes]" in line for line in self.said))
        errors, asked, _ = self.begin("--to", place, "--keep", "2d")
        self.assertIn("--keep needs the table [dataset.many_changes] for main", errors)
        self.assertEqual(asked, [])
        self.write_config("main", extra="[dataset.many_changes]\n")
        errors, asked, settings = self.begin("--to", place)
        self.assertEqual(errors, "")
        self.assertIn('NEROFS_BACKUP_KEEP="7d,4w,6m"', settings.splitlines())
        self.assertTrue(any("OLD BACKUPS ARE REMOVED" in line for line in self.said))
        # The first run itself removes nothing.
        self.assertIn("NEROFS_BACKUP_KEEP=", self.tried[0].splitlines())
        errors, asked, once = self.begin("--to", place, "--once", "--keep", "2d")
        self.assertEqual(once.count("NEROFS_BACKUP_KEEP"), 1)
        self.assertIn('NEROFS_BACKUP_KEEP="7d,4w,6m"', once.splitlines())
        # The first run itself removes nothing.
        self.assertIn("NEROFS_BACKUP_KEEP=", self.tried[0].splitlines())
        self.assertFalse(any("REMOVED" in line for line in self.said))
        self.assertEqual(errors, "")
        self.assertEqual(asked, ["start nerofs-backup.service", "start --no-block nerofs-backup-check.service"])
        self.assertFalse(any("every night at" in line or "every night and" in line for line in self.said))
        errors, asked, settings = self.begin("--to", place)
        self.assertEqual(settings.count("NEROFS_BACKUP_DIR="), 1)
        for line in ("# Mine.", "NEROFS_BACKUP_MAX_AGE_HOURS=30", f'NEROFS_BACKUP_DIR="{place}"', "NEROFS_BACKUP_LIVE="):
            self.assertIn(line, settings.splitlines())
        self.assertEqual(stat.S_IMODE(place.stat().st_mode), 0o700)
        self.assertTrue(any("NOT AVAILABLE" in line for line in self.said))

    @unittest.skipUnless(os.geteuid() == 0, "acts for another user")
    def test_a_place_that_does_not_fit_changes_nothing(self):
        place = self.work / "backups"
        for devices, more, why in (
            (lambda path: {"a"}, (), "same disk as the system"),
            (lambda path: {"s"} if str(path) == "/" else {"a"}, (), 'same disk as dataset "main"'),
            (None, ("--live",), "native mode"),
            (None, ("--workdir", self.work / "none"), "not a directory"),
        ):
            with self.subTest(why):
                errors, asked, settings = self.begin("--to", place, *more, devices=devices)
                self.assertIn(why, errors)
                self.assertEqual(asked, [])
                self.assertIn("NEROFS_BACKUP_DIR=\n", settings)
        errors, asked, _ = self.begin("--to", place, units="not-found")
        self.assertIn("no such systemd unit", errors)
        # A disk that is not mounted: nothing is made in the place where it should be.
        missing = self.work / "disk"
        missing.mkdir()
        self.assertIn("system disk", self.begin("--to", missing / "nerofs", devices=lambda path: {"a"})[0])
        self.assertEqual(list(missing.iterdir()), [])
        strange = self.work / "backups" / "a$(id)"
        for answer in ("yes", "no"):
            self.assertIn("choose a directory", self.begin("--to", strange, answer=answer)[0])
            self.assertFalse(strange.exists())
        # In a directory like /tmp anybody could add what looks like a newer backup.
        for mode in (0o1777, 0o777, 0o1775):
            place.chmod(mode)
            errors, asked, settings = self.begin("--to", place, ours=None)
            self.assertIn("others can change", errors)
            self.assertEqual(asked, [])

    # ---- Old backups -----------------------------------------------------------------------------

    def old(self, day, *names, proven=True, size=None):
        """A backup of that day (at noon, or with a full date), copied from one that the tool made."""
        if not hasattr(self, "model"):
            self.write_config("main")
            self.model = self.work / "model"
            self.create().rename(self.model)
        made = datetime.datetime.fromisoformat(day if "T" in day else f"{day}T12:00:00").replace(tzinfo=datetime.UTC)
        path = self.work / "backups" / made.strftime("nerofs-%Y%m%dT%H%M%SZ")
        shutil.copytree(self.model, path)

        def change(m):
            m["created"] = made.isoformat()
            main = m["datasets"].pop("main")
            for name in names or ("main",):
                m["datasets"][name] = {
                    part: {**entry, "file": f"{name}.{part}.tar", **({"bytes": size} if size and part == "data" else {})}
                    for part, entry in main.items()
                }
        self.change_manifest(path, change)
        if proven:
            checksum = hashlib.sha256((path / "manifest.json").read_bytes()).hexdigest()
            (path / "drill-passed.json").write_text(json.dumps({"passed": made.isoformat(), "manifest_sha256": checksum}))
        return path

    def server_says(self, *alerts, state="writable", looked=0, text=None, watched=True):
        """A command `nerofs` that answers like the server; `looked`: so many seconds ago it looked for alerts."""
        answer = {"version": "1", "uptime_seconds": 5000, "alerts_checked_at": int(time.time()) - looked, "datasets": [
            {"name": "main", "state": state, "alerts": [{"code": code} for code in alerts]}]}
        if watched is not None:
            answer["datasets"][0]["changes_watched"] = watched
        cli = self.work / "nerofs"
        (self.work / "answer").write_text(json.dumps(answer) if text is None else text)
        cli.write_text(f"#!/bin/sh\n[ \"$*\" = 'status --output json' ] && cat {self.work}/answer\n")
        cli.chmod(0o755)

    def prune(self, keep, *args):
        if not (self.work / "nerofs").exists():
            self.server_says()
        return self.tool("prune", "--in", self.work / "backups", "--keep", keep, "--cli", self.work / "nerofs", *args)

    def left(self):
        return sorted(path.name[7:15] for path in (self.work / "backups").glob("nerofs-*"))

    def test_old_backups_go_by_day_week_and_month(self):
        first = datetime.date(2026, 1, 1)
        for n in range(120):
            self.old((first + datetime.timedelta(days=n)).isoformat())
        everything = self.left()
        result = self.prune("3d,2w,3m", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.left(), everything)
        # Without an answer nothing goes: stdin is closed or says something else.
        self.refused(self.prune("3d,2w,3m"), "nothing was removed")
        self.assertEqual(self.left(), everything)
        result = self.prune("3d,2w,3m", "--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        # 30 April 2026 is a Thursday; the week before ends on the 26th.
        self.assertEqual(self.left(), ["20260228", "20260331", "20260426", "20260428", "20260429", "20260430"])
        self.assertEqual(list((self.work / "backups").glob(".nerofs-2*")), [])
        # Once more changes nothing, and neither does a long time without any backup.
        self.assertEqual(self.prune("3d,2w,3m", "--yes").returncode, 0)
        self.assertEqual(len(self.left()), 6)

    def test_what_is_proven_stands_for_its_day_and_the_newest_always_stays(self):
        self.old("2026-03-01")
        good = self.old("2026-03-02T01:00:00")
        self.old("2026-03-02T05:00:00", proven=False)
        self.old("2026-03-03")
        damaged = self.old("2026-03-04")
        (damaged / "main.data.tar").chmod(0o1600)
        self.old("2026-03-05", proven=False)
        self.assertEqual(self.prune("4d", "--yes").returncode, 0)
        self.assertEqual(self.left(), ["20260302", "20260303", "20260304", "20260305"])
        self.assertTrue(good.exists())
        # Those of the 5th and the 4th are newer than the newest proven one, whatever the rule says.
        self.assertEqual(self.prune("1d,1w", "--yes").returncode, 0)
        self.assertEqual(self.left(), ["20260303", "20260304", "20260305"])

    def test_without_a_proven_backup_nothing_goes(self):
        for day in range(1, 6):
            self.old(f"2026-03-0{day}", proven=False)
        self.assertEqual(self.prune("1d,1w", "--yes").returncode, 0)
        self.assertEqual(len(self.left()), 5)

    def test_each_dataset_keeps_its_own_backups(self):
        """As with a weekly backup with a stop beside nightly live ones: it must not go because of them."""
        for day in range(1, 10):
            self.old(f"2026-03-0{day}", "main", *(["photos"] if day in (1, 2) else []))
        self.assertEqual(self.prune("2d", "--yes").returncode, 0)
        self.assertEqual(self.left(), ["20260301", "20260302", "20260308", "20260309"])

    def test_what_the_tool_does_not_know_is_never_removed(self):
        for day in range(1, 5):
            self.old(f"2026-03-0{day}")
        place = self.work / "backups"
        unreadable, newer_tool = self.old("2026-02-01"), self.old("2026-02-02")
        (unreadable / "manifest.json").write_text("{")
        self.change_manifest(newer_tool, lambda m: m.update(format=3))
        others = self.old("2026-02-03")
        others.chmod(0o777)
        self.old("2099-01-01")
        outside = self.work / "outside"
        outside.mkdir()
        (outside / "file").write_text("mine")
        (place / "nerofs-20260204T120000Z").symlink_to(outside)
        (place / ".nerofs-20260205T120000Z.removing").symlink_to(outside)
        (place / "nerofs-notes").mkdir()
        self.assertEqual(self.prune("2d", "--yes").returncode, 0)
        self.assertEqual(
            self.left(), ["20260201", "20260202", "20260203", "20260204", "20260303", "20260304", "20990101", "notes"]
        )
        self.assertEqual((outside / "file").read_text(), "mine")

    def test_nothing_goes_when_the_old_backups_may_be_all_that_is_left(self):
        for day in range(1, 5):
            self.old(f"2026-03-0{day}", size=200 << 20)
        self.old("2026-03-05", size=90 << 20)
        self.refused(self.prune("2d", "--yes"), "less than half as large")
        self.assertEqual(len(self.left()), 5)
        self.server_says("disk-filling", "many-changes")
        result = self.prune("2d", "--yes", "--smaller-is-right")
        self.refused(result, "many files were changed at once")
        self.assertIn("sudo nerofs changes ok main", result.stderr)
        self.assertNotIn("--without-server", result.stderr)
        self.server_says("disk-filling")
        self.assertEqual(self.prune("2d", "--yes", "--smaller-is-right").returncode, 0)
        self.assertEqual(self.left(), ["20260304", "20260305"])

    def test_nothing_goes_while_nobody_knows_about_the_alert(self):
        for day in range(1, 5):
            self.old(f"2026-03-0{day}")
        tool = load_tool()
        for watched in (False, None):
            # None: a server of before, which cannot say it.
            self.server_says(watched=watched)
            self.refused(self.prune("2d", "--yes"), "nobody looks")
        for why, says in {
            "no answer": {"text": ""}, "not as expected": {"text": "[]"}, "did not open": {"state": "not_open"},
            "no look for long": {"looked": 700}, "no look since the start": {"looked": 5100},
        }.items():
            self.server_says(**says)
            with self.subTest(why):
                self.assertTrue(tool.changes_known(self.work / "nerofs")[1])
                # Without --yes it does not wait for the server.
                self.refused(self.prune("2d"), "nobody knows")
                self.assertEqual(len(self.left()), 4)
        self.assertEqual(self.prune("2d", "--yes", "--without-server").returncode, 0)
        self.assertEqual(len(self.left()), 2)

    def test_old_backups_go_only_while_no_other_run_uses_them(self):
        for day in range(1, 5):
            self.old(f"2026-03-0{day}")
        tool, place = load_tool(), self.work / "backups"
        with tool.backups_stay(place):
            self.refused(self.prune("2d", "--yes"), "works there now")
            # Others may read at the same time.
            self.assertNotIn("works there", self.tool("status", "--in", place).stderr)
        self.assertEqual(len(self.left()), 4)
        # Who may only read the directory can hold up nobody, and the file of the lock belongs to us alone.
        place.chmod(0o755)
        self.assertEqual(stat.S_IMODE((place / ".nerofs-lock").stat().st_mode), 0o600)
        fd = os.open(place, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.assertEqual(self.prune("4d", "--yes").returncode, 0)
        os.close(fd)
        # A wait for another run has an end and says what it waits for.
        said = io.StringIO()
        with (
            tool.backups_stay(place, alone=True), unittest.mock.patch.object(tool, "LOCK_PATIENCE", 0.5),
            unittest.mock.patch.object(sys, "stdout", said), unittest.mock.patch.object(sys, "stderr", said),
            self.assertRaisesRegex(tool.Failure, "does not end"), tool.backups_stay(place),
        ):
            pass
        self.assertIn("waiting until another run", said.getvalue())
        # Nothing is left in what may be the empty mount point of a disk.
        empty = self.work / "empty"
        empty.mkdir()
        self.tool("status", "--in", empty)
        self.assertEqual(list(empty.iterdir()), [])
        # A link in place of the file is not followed.
        (place / ".nerofs-lock").unlink()
        (place / ".nerofs-lock").symlink_to(self.work / "elsewhere")
        self.refused(self.prune("2d", "--yes"), "nothing was removed")
        self.assertFalse((self.work / "elsewhere").exists())
        (place / ".nerofs-lock").unlink()
        place.chmod(0o777)
        self.refused(self.prune("2d", "--yes"), "others can change")
        place.chmod(0o700)
        # Cut off in the middle: what is half gone is no backup any more, and the next run goes on.
        half = place / ".nerofs-20260301T120000Z.removing"
        (place / "nerofs-20260301T120000Z").rename(half)
        (half / "manifest.json").unlink()
        self.assertEqual(self.prune("3d", "--yes").returncode, 0)
        self.assertEqual(self.left(), ["20260302", "20260303", "20260304"])
        self.assertFalse(half.exists())

    def test_smaller_is_right_is_said_once(self):
        for day in range(1, 5):
            self.old(f"2026-01-0{day}", size=900 << 20)
        self.old("2026-02-05", size=400 << 20)
        self.refused(self.prune("2d,3m", "--yes"), "less than half as large")
        self.assertEqual(self.prune("2d,3m", "--yes", "--smaller-is-right").returncode, 0)
        # The large one of January stays by the rule, and is no measure any more.
        self.old("2026-02-06", size=390 << 20)
        self.old("2026-02-07", size=390 << 20)
        self.assertEqual(self.prune("2d,3m", "--yes").returncode, 0)
        self.assertEqual(self.left(), ["20260104", "20260206", "20260207"])
        # Another loss is another question.
        self.old("2026-02-08", size=100 << 20)
        self.refused(self.prune("2d,3m", "--yes"), "less than half as large")
        self.assertEqual(len(self.left()), 4)

    def test_what_a_power_cut_left_whole_stays_while_the_alert_is_open(self):
        for day in range(1, 4):
            self.old(f"2026-03-0{day}")
        place = self.work / "backups"
        hidden = place / ".nerofs-20260301T120000Z.removing"
        (place / "nerofs-20260301T120000Z").rename(hidden)
        self.server_says("many-changes")
        result = self.prune("3d", "--yes")
        self.refused(result, "many files were changed at once")
        self.assertIn(hidden.name, result.stderr)
        self.assertTrue((hidden / "manifest.json").exists())
        self.server_says()
        self.assertEqual(self.prune("3d", "--yes").returncode, 0)
        self.assertFalse(hidden.exists())

    def test_in_the_unit_it_works_only_where_the_run_put_its_backup(self):
        for day in range(1, 5):
            last = self.old(f"2026-03-0{day}")
        runtime = self.work / "runtime"
        runtime.mkdir()
        with unittest.mock.patch.dict(os.environ, RUNTIME_DIRECTORY=str(runtime)):
            for noted in (None, self.work / "other" / last.name, last.parent / "nerofs-20260305T120000Z"):
                if noted is not None:
                    (runtime / "proven").write_text(str(noted))
                result = self.prune("2d", "--yes")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("made no proven backup in", result.stdout + result.stderr)
                self.assertEqual(len(self.left()), 4)
            (runtime / "proven").unlink()
            shutil.rmtree(self.work / "backups")
            (self.work / "backups").mkdir(mode=0o700)
            self.write_config("main")
            made = self.create("--drill", "--owner", "nobody", "--workdir", self.work, "--server", self.server)
            self.assertEqual((runtime / "proven").read_text(), str(made.resolve()))
            shutil.rmtree(made)
            for day in range(1, 5):
                last = self.old(f"2026-03-0{day}")
            (runtime / "proven").write_text(str(last))
            self.assertEqual(self.prune("2d", "--yes").returncode, 0)
        self.assertEqual(self.left(), ["20260303", "20260304"])

    def test_the_server_hears_why_old_backups_stayed(self):
        for day in range(1, 5):
            self.old(f"2026-03-0{day}", size=200 << 20)
        note = self.work / "note.json"

        def told():
            self.tool("status", "--in", self.work / "backups", "--note", note, "--owner", "nobody")
            refused = json.loads(note.read_text())["prune_refused"]
            if refused is not None:
                self.assertLess(abs(refused.pop("at") - time.time()), 60)
            return refused

        self.assertIsNone(told())
        self.server_says("many-changes")
        # Whoever types it sees the answer, and a look changes nothing.
        self.prune("2d")
        self.prune("2d", "--yes", "--dry-run")
        self.assertIsNone(told())
        self.prune("2d", "--yes")
        self.assertEqual(told(), {"why": "many-changes", "dataset": "main"})
        self.old("2026-03-05", size=90 << 20)
        self.prune("2d", "--yes")
        self.assertEqual(told(), {"why": "much-smaller", "dataset": "main"})
        (self.work / "backups").chmod(0o777)
        self.prune("2d", "--yes")
        (self.work / "backups").chmod(0o700)
        self.assertEqual(told(), {"why": "other", "dataset": None})
        self.server_says()
        self.assertEqual(self.prune("2d", "--yes", "--smaller-is-right").returncode, 0)
        self.assertIsNone(told())

    def test_the_rule_for_old_backups(self):
        for rule in ("7", "0d,2w", "7d,7d", "7x", "1d", "-1d", "d", "7d;4w"):
            with self.subTest(rule):
                self.assertEqual(self.prune(rule, "--yes").returncode, 2)
        for _ in range(2):
            self.old(f"2026-03-0{_ + 1}")
        result = self.prune("", "--yes")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(self.left()), 2)
        note = self.work / "note.json"
        for keep, told in (("7d,4w", {"days": 7, "weeks": 4, "months": 0}), ("", None), ("wrong", None)):
            with unittest.mock.patch.dict(os.environ, {"NEROFS_BACKUP_KEEP": keep}):
                self.tool("status", "--in", self.work / "backups", "--note", note, "--owner", "nobody")
            self.assertEqual(json.loads(note.read_text()).get("keep"), told)

    def test_a_dataset_that_could_not_be_saved_is_told_at_once(self):
        """Also while an older backup still has it: something is wrong with it today."""
        self.make_dataset("extra")
        self.write_config("main", "extra")
        whole = self.create()
        self.assertEqual(self.drill(whole).returncode, 0)
        shutil.rmtree(self.directory("extra", "metadata"))
        self.refused(self.tool("create", "--to", self.work / "backups", "--config", self.config), "extra")
        note = self.work / "note.json"
        result = self.tool("status", "--in", self.work / "backups", "--note", note, "--owner", "nobody")
        self.refused(result, "does not hold extra")
        self.assertEqual(json.loads(note.read_text())["left_out"], ["extra"])

    def test_a_dataset_name_cannot_leave_the_backup(self):
        for name in ("../../escaped", "a/b", "..", "", "Main", "a b", 7, ["main"]):
            with self.subTest(name):
                shutil.rmtree(self.work / "backups")
                (self.work / "backups").mkdir()
                self.write_config("main")
                self.config.write_text(self.config.read_text().replace('"main"', json.dumps(name)))
                result = self.tool("create", "--to", self.work / "backups", "--config", self.config)
                self.refused(result, "dataset name")
                self.assertEqual(list((self.work / "backups").glob("*nerofs-2*")), [])
                self.assertEqual([p for p in self.work.iterdir() if "escaped" in p.name], [])
        self.write_config("main", "main")
        self.refused(self.tool("create", "--to", self.work / "backups", "--config", self.config), "twice")

    # ---- S2: a drill that saw only a part --------------------------------------------------------

    def test_a_dataset_with_other_settings_does_not_cost_the_others_their_backup(self):
        self.write_config("main", "extra", extra='mode = "object"\nkeys = "disk"\nencryption = true\n')
        result = self.tool("create", "--to", self.work / "backups", "--config", self.config)
        self.refused(result, 'dataset "extra" uses keys, which')
        backup = next((self.work / "backups").glob("*nerofs-2*"))
        manifest = json.loads((backup / "manifest.json").read_text())
        self.assertEqual((list(manifest["datasets"]), manifest["left_out"]), (["main"], ["extra"]))
        self.refused(self.drill(backup), "it does not hold extra")
        self.assertTrue((backup / "drill-passed.json").exists())
        settings = self.config.read_text()
        self.write_config("main", base="restored")
        self.config.write_text(self.config.read_text() + settings[settings.rindex("[[dataset]]"):])
        self.refused(self.tool("restore", "--from", backup, "--config", self.config, "--owner", "nobody"), "extra")
        self.nothing_restored()
        result = self.tool(
            "restore", "--from", backup, "--config", self.config, "--owner", "nobody", "--dataset", "main"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_settings_that_change_no_place_are_supported(self):
        self.write_config("main", extra='mode = "native"\nencryption = false\nprofile = "windows"\n')
        backup = self.create()
        self.assertEqual(self.drill(backup).returncode, 0)

    OBJECT = 'mode = "object"\nencryption = false\nlocal_capacity_gib = 5\n'

    def test_object_mode_is_saved_with_its_store_and_tables(self):
        """The drill's configuration must be one that the server accepts."""
        kept = self.work / "drill.toml"
        kept.touch()
        kept.chmod(0o666)
        self.server.write_text(f'#!/bin/sh\ncat "$3" > {kept}\n')
        extra = (
            's3 = "far"\nallow_unencrypted_s3 = true\n[dataset.snapshots]\nhourly = 24\ndaily = 30\nweekly = 0\n'
            'monthly = 0\n[dataset.default_limits]\nfiles = 5\n[dataset.scrub]\nenabled = false\n[dataset.many_changes]\nfiles = 200\n'
            '[[s3]]\nname = "far"\nendpoint = "https://s3.example"\npath_style = false\n'
            '[[s3]]\nname = "other"\n[[zone]]\nname = "lan"\n'
        )
        self.write_config("main", extra=self.OBJECT + extra)
        backup = self.create()
        result = self.drill(backup)
        self.assertEqual(result.returncode, 0, result.stderr)
        config = tomllib.loads(kept.read_text())
        self.assertEqual(sorted(config), ["config_version", "dataset", "s3"])
        self.assertEqual(config["s3"], [{"name": "far", "endpoint": "https://s3.example", "path_style": False}])
        dataset = config["dataset"][0]
        self.assertEqual((dataset["mode"], dataset["encryption"], dataset["s3"]), ("object", False, "far"))
        self.assertNotIn("snapshots", dataset)
        self.assertNotIn("many_changes", dataset)

        # Newer objects in the bucket would look unused to the restored dataset.
        def restore(more, *args):
            self.write_config("main", base="restored", extra=self.OBJECT + more + 's3 = "far"\n')
            return self.tool("restore", "--from", backup, "--config", self.config, "--owner", "nobody", *args)

        gone = "--original-is-gone"
        self.refused(restore("", gone), "gc_interval_secs = 0")
        self.refused(restore("gc_interval_secs = 60\n", gone), "gc_interval_secs = 0")
        self.refused(restore("gc_interval_secs = 0\n"), "--original-is-gone")
        self.nothing_restored()
        result = restore("gc_interval_secs = 0\n", gone)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("never run the original beside", result.stdout)

    def test_encryption_that_is_on_by_itself_is_left_out(self):
        incomplete = "cannot back up or restore completely"
        for extra, why in (
            ('mode = "object"\n', "its key_holder is not in this file"),
            ('mode = "other"\nencryption = false\n', incomplete),
            ("encryption = true\n", incomplete),
            ('mode = "object"\nencryption = "no"\n', incomplete),
        ):
            self.write_config("main", extra=extra)
            result = self.tool("create", "--to", self.work / "backups", "--config", self.config)
            self.refused(result, why)
        self.write_config("main", extra=self.OBJECT + "scrub = 3\n")
        result = self.tool("create", "--to", self.work / "backups", "--config", self.config)
        self.refused(result, "scrub must be a table")

    # ---- encrypted datasets ----------------------------------------------------------------------

    NEEDED = {"dataset_id": "0a" * 16, "epoch": 3, "hash": "5e" * 32, "live": ["1b" * 16], "erased": []}

    LOCAL = 'kind = "local-file"\ndir = "/none/holder"\nkek_file = "/none/kek"\n'

    def encrypted(self, *names):
        """Encrypted datasets with a place for the copies of their keys, and a server that says yes to all."""
        # Another file system than that of the backups.
        place = tempfile.TemporaryDirectory(prefix="nerofs-backup-test-", dir="/dev/shm")
        self.addCleanup(place.cleanup)
        self.place = Path(place.name)
        self.place.chmod(0o755)
        self.said = self.work / "said"
        self.said.touch()
        self.said.chmod(0o666)
        self.answer(root_key_checked=1_700_000_000)
        for name in names:
            keystore = self.directory(name, "metadata") / "keystore"
            for directory in (keystore, keystore.with_name("keystore.unused-1")):
                directory.mkdir(mode=0o700)
                (directory / "keystore.nfks").write_text("wrapped keys")
        self.write_encrypted(*names)

    def write_encrypted(self, *names, base="live", holder=None):
        table = holder or f'{self.LOCAL}copy_dir = "{self.place}"\n'
        self.write_config(*names, base=base)
        text = self.config.read_text()
        text = text.replace("[[dataset]]", '[[dataset]]\nmode = "object"\nlocal_capacity_gib = 5\nkey_holder = "disk"')
        self.config.write_text(f'{text}[[key_holder]]\nname = "disk"\n{table}')

    def answer(self, root_key_checked=None, keys=None, fails="nothing", **more):
        """The server notes how it was called and with which configuration; `fails` is what it refuses."""
        report = json.dumps({"keys": keys or self.NEEDED, "root_key_checked": root_key_checked} | more)
        self.server.write_text(
            f'#!/bin/sh\n[ "$1" = key-copy ] || exit 0\n'
            f'{{ echo "== $*"; cat "$4"; }} >> {self.said}\n'
            f'case "$*" in *"{fails}"*) echo "log line" >&2; echo "nerofs-server: it is away" >&2; exit 1;; esac\n'
            f"echo '{report}'\n"
        )

    def calls(self):
        """What the server was asked since the last look, each with the configuration."""
        text = self.said.read_text()
        self.said.write_text("")
        return [(c.split("\n")[0].split(), tomllib.loads(c.split("\n", 1)[1])) for c in text.split("== ")[1:]]

    def save(self):
        place = ("--to", self.work / "backups", "--config", self.config)
        return self.tool("create", *place, "--server", self.server, "--owner", "nobody")

    def newest(self):
        return max((self.work / "backups").glob("nerofs-*"))

    def put_back(self, backup, *args):
        return self.tool(
            "restore", "--from", backup, "--config", self.config, "--owner", "nobody", "--server", self.server, *args
        )

    def test_a_backup_of_an_encrypted_dataset_holds_no_keys_and_says_which_it_needs(self):
        self.encrypted("main")
        result = self.save()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([c[0] for c in self.calls()], [
            ["key-copy", "save", "--config", str(self.config), "--dataset", "main"]
        ])
        backup = self.newest()
        manifest = json.loads((backup / "manifest.json").read_text())
        self.assertEqual(manifest["datasets"]["main"]["keys"], self.NEEDED)
        with tarfile.open(backup / "main.metadata.tar") as archive:
            self.assertFalse([n for n in archive.getnames() if "keystore" in n])

        # Beside its original it would take over the keys, and a backup is not put where it cannot be opened.
        self.write_encrypted("main", base="restored")
        self.refused(self.put_back(backup), "--original-is-gone")
        self.refused(self.put_back(backup, "--original-is-gone", "--keys", self.work / "none"), "no such directory")
        self.write_config("main", base="restored", extra=self.OBJECT)
        self.refused(self.put_back(backup), "is encrypted in this backup, but not so in the configuration")
        self.nothing_restored()
        self.assertEqual(self.calls(), [])

        # Put in place, it waits for its keys.
        self.write_encrypted("main", base="restored")
        self.answer(fails="restore")
        result = self.put_back(backup, "--original-is-gone")
        self.refused(result, "it has no keys yet: it is away. Solve that and run")
        self.assertIn(f"key-copy restore --config {self.config} --dataset main --from {self.place}", result.stderr)
        note = self.directory("main", "metadata", "restored") / "restore-unfinished"
        self.assertEqual(json.loads(note.read_text()), self.NEEDED)
        self.assertEqual(stat.S_IMODE(note.stat().st_mode), 0o600)
        self.assertEqual(note.stat().st_uid, note.parent.stat().st_uid)
        self.calls()

        shutil.rmtree(self.work / "restored")
        self.answer(passed_over=["newer.nfkc: it is cut off"])
        result = self.put_back(backup, "--original-is-gone")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("may be newer does not open and was not used: newer.nfkc: it is cut off", result.stdout + result.stderr)
        self.assertIn(f"nerofs-server key-copy prepare --config {self.config} --take-over", result.stdout)
        self.assertEqual([c[0] for c in self.calls()], [[
            "key-copy", "restore", "--config", str(self.config), "--dataset", "main", "--from", str(self.place)
        ]])

    def test_a_dataset_without_a_good_key_copy_does_not_cost_the_others_their_backup(self):
        self.make_dataset("extra")
        self.encrypted("main", "extra")

        def left_out(why):
            shutil.rmtree(self.work / "backups")
            (self.work / "backups").mkdir(mode=0o700)
            self.refused(self.save(), why)

        self.answer(fails="--dataset main")
        left_out('dataset "main" was not backed up: there is no good copy of its keys: it is away')
        manifest = json.loads((self.newest() / "manifest.json").read_text())
        self.assertEqual((list(manifest["datasets"]), manifest["left_out"]), (["extra"], ["main"]))
        self.assertEqual(sorted(p.name for p in self.newest().glob("main.*")), [])
        for keys in ({}, self.NEEDED | {"epoch": -1}, self.NEEDED | {"live": ["../x"]}, self.NEEDED | {"more": 1}):
            self.answer(keys=keys or {"none": 1})
            left_out("an answer that this tool does not understand")
        # A server that hangs with the disk of the keys.
        self.server.write_text("#!/bin/sh\nexec sleep 300\n")
        tool = load_tool()
        tool.KEY_COPY_PATIENCE = 0.2
        with self.assertRaisesRegex(tool.Failure, "does not answer"):
            tool.key_copy(str(self.server), self.config, None, "save", "--dataset", "main")
        # It has ended, but for a thread that waits for the disk.
        self.server.write_text(
            f"#!{sys.executable}\nimport ctypes, os, threading, time\n"
            "threading.Thread(target=time.sleep, args=(300,)).start()\n"
            "ctypes.CDLL(None).syscall({'x86_64': 60}.get(os.uname().machine, 93), 1)\n"
        )
        with self.assertRaisesRegex(tool.Failure, "does not answer"):
            tool.key_copy(str(self.server), self.config, None, "restore", "--dataset", "main")
        self.answer()
        near = self.work / "near"
        near.mkdir()
        self.calls()
        for holder, why in (
            (self.LOCAL, "name a copy_dir on another disk"),
            (self.LOCAL + 'copy_dir = "keys"\n', "copy_dir must be an absolute path"),
            (self.LOCAL + f'copy_dir = "{self.place}/away"\n', "is not there; is its disk mounted?"),
            (self.LOCAL + f'copy_dir = "{near}"\n', "must be on another disk than the backup"),
            ('kind = "openbao"\n', "in another key service"),
        ):
            self.write_encrypted("main", "extra", holder=holder)
            left_out(why)
        self.assertEqual(self.calls(), [])

    def test_a_drill_of_an_encrypted_dataset_uses_a_key_holder_of_its_own(self):
        self.encrypted("main")
        self.answer()
        self.assertEqual(self.save().returncode, 0)
        backup = self.newest()
        self.calls()
        # Nobody has shown that the root key is anywhere else.
        self.refused(self.drill(backup), "it does not count yet")
        self.assertFalse((backup / "drill-passed.json").exists())
        [(call, config)] = self.calls()
        self.assertEqual(call[:2] + call[4:], [
            "key-copy", "restore", "--dataset", "main", "--from", str(self.place)
        ])
        [holder] = config["key_holder"]
        self.assertEqual(sorted(holder), ["dir", "kek_file", "kind", "name"])
        self.assertEqual(holder["name"], config["dataset"][0]["key_holder"])
        self.assertEqual(holder["kek_file"], "/none/kek")
        # Never on a disk, and gone afterwards.
        self.assertRegex(holder["dir"], "^(/run|/dev/shm)/nerofs-drill-")
        self.assertFalse(Path(holder["dir"]).parent.exists())

        self.answer(root_key_checked=1_700_000_000)
        result = self.drill(backup)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((backup / "drill-passed.json").exists())
        self.answer(root_key_checked=1_700_000_000, fails="restore")
        self.refused(self.drill(backup), "does not open this backup: it is away")
        self.assertFalse((backup / "drill-passed.json").exists())

    def test_keys_in_an_archive_or_a_wrong_note_are_refused(self):
        for name, why in (
            ("./keystore", "must hold no keys"),
            ("./keystore.unused-1", "must hold no keys"),
            ("./restore-unfinished", "a restore that has not ended"),
        ):
            backup = self.fresh_backup()
            self.change_archive(backup, "metadata", member(name, content=b"x"))
            self.refused(self.restore(backup), why)
            self.nothing_restored()
        for keys in (None, [], {"epoch": 1}, self.NEEDED | {"hash": "x"}, self.NEEDED | {"epoch": True}):
            backup = self.fresh_backup()
            self.change_manifest(backup, lambda m, keys=keys: m["datasets"]["main"].update(keys=keys))
            self.refused(self.restore(backup), "no valid entry for the keys")
        # Said to be encrypted, or the other way round: the configuration decides.
        backup = self.fresh_backup()
        self.change_manifest(backup, lambda m: m["datasets"]["main"].update(keys=self.NEEDED))
        self.refused(self.drill(backup), "not so in the configuration")
        self.refused(self.restore(backup), "not so in the configuration")
        self.nothing_restored()

    def test_the_drill_fails_on_a_subset(self):
        self.make_dataset("extra")
        self.write_config("main", "extra")
        backup = self.create()
        self.assertEqual(self.drill(backup).returncode, 0)
        self.change_manifest(backup, lambda m: m["datasets"].pop("extra"))
        self.refused(self.drill(backup), "extra")
        self.assertFalse((backup / "drill-passed.json").exists())
        # Said openly, the part that is there is proven, but the command still fails.
        self.change_manifest(backup, lambda m: m.update(left_out=["extra"]))
        self.refused(self.drill(backup), "does not hold extra")
        self.assertTrue((backup / "drill-passed.json").exists())

    # ---- S2: who made it -------------------------------------------------------------------------

    def test_the_noted_checksum_of_the_manifest_tells_a_changed_backup(self):
        result = self.tool("create", "--to", self.work / "backups", "--config", self.config)
        noted = next(line.split()[-1] for line in result.stdout.splitlines() if "SHA-256" in line)
        backup = next((self.work / "backups").glob("*nerofs-2*"))
        for command in (self.drill, self.restore):
            result = command(backup, "--manifest-sha256", noted.upper())
            self.assertEqual(result.returncode, 0, result.stderr)
        self.change_archive(backup, "data", member("./ef/planted", content=b"x"))
        self.assertEqual(self.tool("verify", "--from", backup).returncode, 0, "the checksums alone are right")
        shutil.rmtree(self.work / "restored")
        for result in (
            self.tool("verify", "--from", backup, "--manifest-sha256", noted),
            self.drill(backup, "--manifest-sha256", noted),
            self.restore(backup, "--manifest-sha256", noted),
        ):
            self.refused(result, "is not the one you noted")
        self.nothing_restored()
        self.assertEqual(self.tool("verify", "--from", backup, "--manifest-sha256", "abc").returncode, 2)

    def test_an_archive_changed_after_its_check_is_not_put_in_place(self):
        tool = load_tool()
        tool.say = lambda text: None
        backup = self.create()
        parts = tool.verify(backup)["datasets"]["main"]
        self.change_archive(backup, "data", member("./ef/planted", content=b"x"))
        target = self.work / "swapped"
        dataset = {"name": "main"} | {f"{part}_dir": str(target / part) for part in PARTS}
        with self.assertRaisesRegex(tool.Failure, "changed"):
            tool.restore_into(backup, {"datasets": {"main": parts}}, [dataset], None)
        self.assertEqual(list(target.iterdir()), [])

    ORDERS = json.dumps({"address": "https://neronet.example", "orders": {}, "spaces": {"1900000000": "anna"}})

    def test_a_dataset_is_read_with_the_rights_of_its_owner(self):
        if os.geteuid() != 0:
            self.skipTest("needs root")
        nobody = pwd.getpwnam("nobody")
        self.work.chmod(0o755)
        for path in (self.work / "live", *(self.work / "live").rglob("*")):
            os.chown(path, nobody.pw_uid, nobody.pw_gid)
        backup = self.create("--owner", "nobody")
        self.assertIn("data", json.loads((backup / "manifest.json").read_text())["datasets"]["main"])

        # The server's user puts a link in place of a directory, or of the one above it.
        secret = self.work / "secret"
        (secret / "data").mkdir(parents=True, mode=0o700)
        (secret / "data" / "key").write_text("SECRET")
        (secret / "data" / "key").chmod(0o600)
        secret.chmod(0o700)
        for other in (0, 1234):
            os.chown(secret, other, other)
            os.chown(secret / "data", other, other)
            os.chown(secret / "data" / "key", other, other)
            for place, target in (
                (self.directory("main", "data"), secret / "data"), (self.directory("main", "").parent / "main", secret),
            ):
                with self.subTest(owner=other, place=place):
                    aside = place.with_name("aside")
                    place.rename(aside)
                    place.symlink_to(target)
                    shutil.rmtree(self.work / "backups")
                    (self.work / "backups").mkdir(mode=0o700)
                    result = self.tool(
                        "create", "--to", self.work / "backups", "--config", self.config, "--owner", "nobody"
                    )
                    self.refused(result, "main")
                    self.assertEqual(list((self.work / "backups").glob("*nerofs-2*")), [])
                    place.unlink()
                    aside.rename(place)

        # The operator's link to a larger disk is followed, and what the owner cannot read is noticed at once.
        place, larger = self.directory("main", "data"), self.work / "larger"
        place.rename(larger)
        place.symlink_to(larger)
        self.create("--owner", "nobody")
        os.chown(larger / SHARD, 0, 0)
        result = self.tool("create", "--to", self.work / "backups", "--config", self.config, "--owner", "nobody")
        self.refused(result, "cannot be read by the user of the server")

    def test_the_record_of_the_orders_comes_back_only_where_there_is_none(self):
        orders = self.work / "orders" / "orders.json"
        orders.parent.mkdir(mode=0o700)
        orders.write_text(self.ORDERS)
        backup = self.create("--orders", orders)
        self.assertEqual((backup / "neronet-orders.json").read_text(), self.ORDERS)
        self.assertEqual(stat.S_IMODE((backup / "neronet-orders.json").stat().st_mode), 0o600)
        self.assertEqual(self.drill(backup).returncode, 0)

        # Where the program ran before, the directory is its own, and a newer record stays.
        if os.geteuid() == 0:
            os.chown(orders.parent, 1234, 1234)
        for before, after in ((None, self.ORDERS), ("newer", "newer")):
            orders.unlink() if before is None else orders.write_text(before)
            shutil.rmtree(self.work / "restored", ignore_errors=True)
            result = self.restore(backup, "--orders", orders)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(orders.read_text(), after)
            self.assertEqual("stays as it is" in result.stdout, before is not None)
            self.assertEqual(orders.stat().st_uid, orders.parent.stat().st_uid)
            self.assertEqual(stat.S_IMODE(orders.stat().st_mode), 0o600)
            self.assertEqual(os.listdir(orders.parent), ["orders.json"])
        # A new machine has no directory yet.
        shutil.rmtree(self.work / "restored")
        new = self.work / "new" / "orders.json"
        self.assertEqual(self.restore(backup, "--orders", new).returncode, 0)
        self.assertEqual((new.read_text(), stat.S_IMODE(new.parent.stat().st_mode)), (self.ORDERS, 0o700))

    def test_orders_beside_a_dataset_that_is_not_restored_say_so(self):
        self.make_dataset("extra")
        self.write_config("main", "extra")
        orders = self.work / "orders.json"
        orders.write_text(self.ORDERS)
        backup = self.create("--orders", orders)
        for args, warned in ((("--dataset", "main"), True), ((), False)):
            orders.unlink()
            shutil.rmtree(self.work / "restored", ignore_errors=True)
            result = self.restore(backup, "--orders", orders, *args, names=("main", "extra"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(orders.read_text(), self.ORDERS)
            said = result.stdout + result.stderr
            self.assertEqual("it can name spaces in extra" in said, warned, said)

    def test_a_bad_record_of_orders_costs_no_dataset(self):
        """The program that writes it is not trusted: its file goes into a backup, and one day back to it."""
        secret = self.work / "secret"
        secret.write_text(self.ORDERS)
        orders = self.work / "orders.json"
        cases = {
            "Too many levels": lambda: orders.symlink_to(secret),
            "not a plain file": lambda: os.link(secret, orders),
            "is damaged": lambda: orders.write_text("{"),
            "no record of orders": lambda: orders.write_text('{"orders": [], "spaces": {}}'),
            "too large": lambda: orders.write_text(" " * (17 << 20)),
        }
        for reason, make in cases.items():
            with self.subTest(reason):
                make()
                result = self.tool("create", "--to", self.work / "backups", "--config", self.config, "--orders", orders)
                self.refused(result, reason)
                backup = next((self.work / "backups").glob("*nerofs-2*"))
                self.assertFalse((backup / "neronet-orders.json").exists())
                result = self.restore(backup, "--orders", self.work / "none" / "orders.json")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse((self.work / "none").exists())
                orders.unlink()
                shutil.rmtree(backup)
                shutil.rmtree(self.work / "restored")
                self.write_config("main")

        def pipe():
            os.mkfifo(orders)
        pipe()
        self.refused(
            self.tool("create", "--to", self.work / "backups", "--config", self.config, "--orders", orders),
            "not a plain file",
        )

    def test_a_changed_record_of_orders_in_a_backup_is_refused(self):
        orders = self.work / "orders.json"
        orders.write_text(self.ORDERS)
        backup = self.create("--orders", orders)
        copy = backup / "neronet-orders.json"
        orders.unlink()
        copy.write_text(self.ORDERS.replace("anna", "otto"))
        self.refused(self.restore(backup, "--orders", orders), "does not match its checksum")
        self.nothing_restored()
        copy.unlink()
        self.refused(self.restore(backup, "--orders", orders), "neronet-orders.json")
        for entry in ([], {"file": "../x", "sha256": "0" * 64, "bytes": 1}, {"file": copy.name, "sha256": "0" * 64}):
            self.change_manifest(backup, lambda m, e=entry: m.update(orders=e))
            self.refused(self.restore(backup, "--orders", orders), "no valid entry for the orders")
        self.assertFalse(orders.exists())

    def test_create_leaves_out_a_dataset_that_could_not_be_restored(self):
        (self.directory("main", "data") / "stray").symlink_to("/etc/passwd")
        result = self.tool("create", "--to", self.work / "backups", "--config", self.config)
        self.refused(result, "stray")
        self.assertEqual(list((self.work / "backups").glob("*nerofs-2*")), [])


# ---- the live backup -----------------------------------------------------------------------------

DATASET = "0a" * 16
# What an interrupted run left yesterday.
RECENT = time.strftime(".nerofs-%Y%m%dT%H%M%SZ.partial", time.gmtime(time.time() - 86400))

# The command `nerofs` of a server, as far as the live backup knows it. It reads what to do wrong from a file.
FAKE_NEROFS = """
import json, os, shutil, sys, time, tomllib
from pathlib import Path
work = Path(sys.argv[0]).parent
behave = json.loads((work / "behave.json").read_text())
_, group, verb, name, *rest = sys.argv
with open(work / "calls", "a") as f:
    f.write(json.dumps([verb, name, *rest]) + "\\n")
dataset = [d for d in tomllib.loads((work / "nerofs.toml").read_text())["dataset"] if d["name"] == name][0]
metadata, data = Path(dataset["metadata_dir"]), Path(dataset["data_dir"])
def fail(message, code="x", status=1):
    print(json.dumps({"error": {"code": code, "message": message, "next_step": ""}}))
    sys.exit(status)
if behave.get("away"):
    behave["away"] -= 1
    (work / "behave.json").write_text(json.dumps(behave))
    if behave["away"] % 2:
        fail("another change or check of this dataset is running", "busy")
    fail("no NeroFS server answers", "unreachable", 3)
def remove():
    for place in (metadata / "backup-image", data / ".backup-image"):
        shutil.rmtree(place, ignore_errors=True)
if verb == "release":
    if behave.get("keep"):
        fail("the server is away")
    remove()
    sys.exit(0)
if behave.get("fail") == name:
    fail(behave.get("why", "there is no room for the image"))
remove()
identity = os.urandom(16).hex()
image = metadata / "backup-image" / identity
(image / "metadata").mkdir(parents=True)
(image / "journal").mkdir()
for file in ("metadata.redb", "dataset-id", "data-dir-marked"):
    shutil.copy(metadata / file, image / "metadata" / file)
(image / "journal" / "00000000000000000002.nerojrnl").write_bytes(b"empty segment")
links = data / ".backup-image" / identity
links.mkdir(parents=True)
packs = sorted(data.glob("*.nfpk"))
for file in [*packs, data / ".nerofs-dataset"]:
    os.link(file, links / file.name)
if os.geteuid() == 0:
    owner = data.stat().st_uid
    for place in (metadata / "backup-image", data / ".backup-image"):
        for path in (place, *place.rglob("*")):
            if path.is_dir() or path.parent.name in ("metadata", "journal"):
                os.chown(path, owner, owner)
if behave.get("slow"):
    (work / "making").touch()
    time.sleep(1)
if odd := behave.get("odd"):
    pack = links / packs[0].name
    if odd == "stray":
        (links / "stray").write_text("x")
    else:
        pack.unlink()
        if odd == "symlink":
            pack.symlink_to("/etc/passwd")
        elif odd == "pipe":
            os.mkfifo(pack)
        elif odd == "large":
            pack.touch()
            os.truncate(pack, (256 << 20) + 1)
        elif odd == "directory":
            os.link(data / pack.name, pack)
            links.rename(work / "live" / "elsewhere")
            links.symlink_to(work / "live" / "elsewhere")
answer = {
    "id": identity, "lsn": 7, "taken": 1700000000, "metadata_dir": str(image / "metadata"),
    "journal_dir": str(image / "journal"), "data_dir": str(links), "packs": len(packs),
    "pack_bytes": sum(p.stat().st_size for p in packs), "metadata_bytes": 100,
}
answer.update(behave.get("image", {}))
print(json.dumps({"id": "1", "action": "backup_image", "state": "done", "result": {"changed": True, "image": answer}}))
"""


# The program `nerofs-server`, as far as the live backup and a drill know it.
FAKE_SERVER = """
import hashlib, json, os, sys
from pathlib import Path
work = Path(sys.argv[0]).parent
behave = json.loads((work / "behave.json").read_text())
if sys.argv[1] != "verify-packs":
    sys.exit(1 if behave.get("drill fails") else 0)
if behave.get("no check"):
    sys.exit("nerofs-server: the check does not work")
names = sys.stdin.read().splitlines()
with open(work / "checked", "a") as f:
    f.write(json.dumps([os.geteuid(), names]) + "\\n")
damaged = []
for name in names:
    content = Path(sys.argv[3], name).read_bytes()
    if content[:4] != b"NFPK" or content[-64:-60] != b"NKPF":
        damaged.append({"name": name, "reason": "pack magic is not NFPK"})
    elif hashlib.sha256(content[86:-64]).digest() != content[-32:]:
        damaged.append({"name": name, "reason": "chunk envelope BLAKE3 digest does not match"})
print(json.dumps({"checked": len(names), "damaged": damaged}))
"""


def pack_bytes(number, content):
    name = number.to_bytes(8, "big")
    header = b"NFPK" + bytes(26) + bytes.fromhex(DATASET) + name + bytes(32)
    footer = b"NKPF" + bytes(4) + name + bytes(16) + hashlib.sha256(content).digest()
    return header + content + footer


class LiveBackupTest(unittest.TestCase):
    for _name in ("directory", "write_config", "tool", "refused", "nothing_restored", "drill", "restore", "change_manifest"):
        locals()[_name] = getattr(BackupTest, _name)
    OBJECT = BackupTest.OBJECT

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="nerofs-backup-test-", dir="/var/tmp")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.work.chmod(0o711)
        self.config = self.work / "nerofs.toml"
        self.backups = self.work / "backups"
        self.backups.mkdir(mode=0o700)
        self.server = self.work / "server"
        self.server.write_text(f"#!{sys.executable}\n{FAKE_SERVER}")
        self.server.chmod(0o755)
        self.cli = self.work / "nerofs"
        self.cli.write_text(f"#!{sys.executable}\n{FAKE_NEROFS}")
        self.cli.chmod(0o755)
        self.behave()
        (self.work / "checked").touch()
        (self.work / "checked").chmod(0o666)
        self.make_dataset("main")
        self.write_config("main", extra=self.OBJECT)

    def behave(self, **what):
        (self.work / "behave.json").write_text(json.dumps(what))
        (self.work / "behave.json").chmod(0o644)

    def checked(self):
        """The packs that the server's program was asked about, since the last question."""
        path = self.work / "checked"
        lines = path.read_text().splitlines()
        path.write_text("")
        return sorted(int(name[:16], 16) for line in lines for name in json.loads(line)[1])

    def make_dataset(self, name):
        for part in PARTS:
            self.directory(name, part).mkdir(parents=True, mode=0o700)
        (self.directory(name, "journal") / "00000000000000000001.nerojrnl").write_bytes(b"journal")
        for file in ("metadata.redb", "dataset-id", "data-dir-marked", KEYS):
            (self.directory(name, "metadata") / file).write_text(file)
        (self.directory(name, "data") / ".nerofs-dataset").write_text(
            f"{DATASET if name == 'main' else '0b' * 16}\nobject\n"
        )
        for number in (1, 2, 3):
            self.pack(number, f"content {number} ".encode() * 1000, name)

    def pack(self, number, content, name="main"):
        path = self.directory(name, "data") / f"{number:016x}.nfpk"
        path.unlink(missing_ok=True)
        path.write_bytes(pack_bytes(number, content))
        path.chmod(0o600)
        return path

    def args(self, *more):
        return ["create", "--live", "--to", str(self.backups), "--config", str(self.config), "--cli", str(self.cli),
                "--server", str(self.server), "--orders", str(self.work / "orders.json"), *map(str, more)]

    def live(self, *more, code=0):
        """A live backup, named so that the order of the names is that of the backups."""
        before = set(self.backups.glob("nerofs-*"))
        result = self.tool(*self.args(*more))
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.said = result.stdout + result.stderr
        new = set(self.backups.glob("nerofs-*")) - before
        if not new:
            return None
        return self.rename(new.pop(), f"nerofs-20200101T{len(before):06}Z")

    def rename(self, path, name):
        return path.rename(path.with_name(name))

    def patched(self, patch, *more):
        """The tool in a process of its own, with functions that the test has changed."""
        log = self.work / "child.log"
        child = os.fork()
        if child == 0:
            code = 3
            try:
                with open(log, "w") as f:
                    os.dup2(f.fileno(), 1)
                    os.dup2(f.fileno(), 2)
                sys.stdout = sys.stderr = open(1, "w", buffering=1, closefd=False)
                tool = load_tool()
                patch(tool)
                sys.argv = ["nerofs-backup", *self.args(*more)]
                code = tool.main()
            except SystemExit as e:
                code = e.code
            except BaseException:
                traceback.print_exc()
            finally:
                os._exit(code)
        code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
        self.said = log.read_text()
        return code

    def calls(self):
        path = self.work / "calls"
        lines = path.read_text().splitlines() if path.exists() else []
        path.unlink(missing_ok=True)
        return [json.loads(line)[:2] for line in lines]

    def no_image(self):
        for part, name in (("metadata", "backup-image"), ("data", ".backup-image")):
            self.assertFalse((self.directory("main", part) / name).exists(), part)

    def stored(self, backup, number):
        return backup / "main.data" / f"{number:016x}.nfpk"

    def listed(self, backup):
        return {p["name"]: p for p in json.loads((backup / "main.packs.json").read_text())}

    def set_read_times(self, backup, *times):
        packs = json.loads((backup / "main.packs.json").read_text())
        for pack, moment in zip([p for p in packs if p["name"].endswith(".nfpk")], times):
            pack["read"] = moment
        content = json.dumps(packs).encode()
        (backup / "main.packs.json").write_bytes(content)
        entry = {"file": "main.packs.json", "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
        self.change_manifest(backup, lambda m: m["datasets"]["main"].update(data=entry))

    def flip(self, path, at=200):
        with open(path, "r+b") as f:
            f.seek(at)
            byte = f.read(1)
            f.seek(at)
            f.write(bytes([byte[0] ^ 1]))

    def assert_restores(self, backup):
        shutil.rmtree(self.work / "restored", ignore_errors=True)
        result = self.restore(backup)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.write_config("main", extra=self.OBJECT)
        live, new = self.directory("main", "data"), self.directory("main", "data", "restored")
        names = sorted(p.name for p in live.iterdir())
        self.assertEqual(names, sorted(p.name for p in new.iterdir()))
        for name in names:
            self.assertEqual((live / name).read_bytes(), (new / name).read_bytes(), name)
            # Copies, never links to the backup or to the live dataset.
            self.assertEqual((new / name).stat().st_nlink, 1, name)
        return new

    def to_nobody(self):
        """As on a real machine: the dataset belongs to the user of the server, and the tool is root."""
        if os.geteuid() == 0:
            nobody = pwd.getpwnam("nobody").pw_uid
            for path in (self.work / "live", *(self.work / "live").rglob("*")):
                os.chown(path, nobody, 0, follow_symlinks=False)

    def copied_by(self, *more, patch=lambda tool: None):
        """A run that must succeed; returns the numbers of the packs that it copied from the image."""
        record = self.work / "copied"
        record.write_text("")

        def watch(tool):
            patch(tool)
            real = tool.copy_pack

            def copy(source, size, directory, name):
                with open(record, "a") as f:
                    f.write(name + "\n")
                return real(source, size, directory, name)

            tool.copy_pack = copy

        self.assertEqual(self.patched(watch, *more), 0, self.said)
        return sorted(int(name[:16], 16) for name in record.read_text().split() if name.endswith(".nfpk"))

    def cut(self, after, how=signal.SIGTERM):
        """A run that a signal ends before it copies its next pack. Returns what it left."""
        before = set(self.backups.glob("*nerofs-2*"))

        def patch(tool):
            real, count = tool.copy_pack, [0]

            def copy(source, size, directory, name):
                if name.endswith(".nfpk"):
                    count[0] += 1
                    if count[0] > after:
                        os.kill(os.getpid(), how)
                        time.sleep(5)
                return real(source, size, directory, name)

            tool.copy_pack = copy

        self.assertEqual(self.patched(patch), 1 if how == signal.SIGTERM else -9, self.said)
        return sorted(set(self.backups.glob("*nerofs-2*")) - before)

    def test_a_live_backup_needs_no_stop_and_restores(self):
        # A server holds the dataset.
        holder = os.open(self.directory("main", "metadata") / "metadata.redb", os.O_RDWR)
        self.addCleanup(os.close, holder)
        fcntl.lockf(holder, fcntl.LOCK_EX)
        backup = self.live("--drill", "--owner", "nobody", "--workdir", self.work)
        self.assertEqual(self.calls(), [["make", "main"], ["release", "main"]])
        self.no_image()
        manifest = json.loads((backup / "manifest.json").read_text())
        entry = manifest["datasets"]["main"]
        self.assertEqual((manifest["format"], entry["id"], entry["lsn"]), (2, DATASET, 7))
        self.assertEqual(sorted(p.name for p in backup.iterdir()), [
            "drill-passed.json", "main.data", "main.journal.tar", "main.metadata.tar", "main.packs.json",
            "manifest.json", "nerofs.toml",
        ])
        for path in (backup, *backup.rglob("*")):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600, path)
            self.assertEqual(path.stat().st_uid, os.geteuid())
        listed = self.listed(backup)
        self.assertEqual(list(listed), sorted(p.name for p in (backup / "main.data").iterdir()))
        self.assertEqual(listed["0000000000000001.nfpk"]["sha256"],
                         hashlib.sha256(self.stored(backup, 1).read_bytes()).hexdigest())
        self.assertEqual(self.stored(backup, 1).stat().st_nlink, 1, "linked to the live dataset")
        self.assert_restores(backup)
        self.assertEqual(self.tool("status", "--in", self.backups).returncode, 0)

    def test_only_what_is_new_is_copied_and_each_backup_is_complete(self):
        first = self.live()
        self.pack(4, b"new " * 100)
        (self.directory("main", "data") / f"{2:016x}.nfpk").unlink()
        second = self.live()
        self.assertEqual(self.stored(first, 1).stat().st_ino, self.stored(second, 1).stat().st_ino)
        self.assertEqual(self.stored(second, 4).stat().st_nlink, 1)
        self.assertFalse(self.stored(second, 2).exists())
        shutil.rmtree(first)
        self.assert_restores(second)
        self.assertEqual(self.drill(second).returncode, 0)

    def test_a_pack_number_used_again_is_copied_and_not_linked(self):
        first = self.live()
        # Same size, other content: only the footer tells.
        self.pack(3, b"CONTENT 3 " * 1000)
        second = self.live()
        self.assertNotEqual(self.stored(first, 3).stat().st_ino, self.stored(second, 3).stat().st_ino)
        self.assertEqual(self.stored(second, 3).read_bytes(), pack_bytes(3, b"CONTENT 3 " * 1000))
        self.assertNotIn("DAMAGED", self.said)
        self.assert_restores(second)

    def test_rot_in_a_shared_file_is_found_replaced_and_named(self):
        for place in (200, 10):
            with self.subTest(place=place):
                shutil.rmtree(self.backups)
                self.backups.mkdir(mode=0o700)
                first = self.live()
                second = self.live("--drill", "--owner", "nobody", "--workdir", self.work)
                # A byte in the middle is seen by reading; one in the header already by the comparison.
                self.flip(self.stored(second, 1), place)
                self.set_read_times(second, 1, 2, 3)
                third = self.live()
                self.assertIn("DAMAGED BACKUP FILE: 0000000000000001.nfpk", self.said)
                for name in (first.name, second.name):
                    self.assertIn(name, self.said)
                self.assertEqual(self.stored(third, 1).read_bytes(), pack_bytes(1, b"content 1 " * 1000))
                self.assertFalse((second / "drill-passed.json").exists())
                self.refused(self.tool("verify", "--from", second), "does not match its checksum")
                self.assertEqual(self.tool("verify", "--from", third).returncode, 0)

    def test_a_note_of_damage_never_goes_to_a_file_that_was_exchanged(self):
        module = load_tool()
        backup = self.backups / "nerofs-20260101T000000Z"
        (backup / "main.data").mkdir(parents=True)
        path = backup / "main.data" / f"{1:016x}.nfpk"
        path.write_bytes(b"damaged")
        path.chmod(0o666)
        other = self.backups / "other"
        other.write_bytes(b"of somebody else")
        other.chmod(0o600)
        opened = os.open

        def exchange(file, *how, **more):
            if Path(file) == path and other.exists():
                os.replace(other, path)
            return opened(file, *how, **more)

        with unittest.mock.patch.object(module.os, "open", exchange):
            _, problem = module.mark_damaged(backup, path.relative_to(backup))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(problem, "another file is in its place now")

    def test_a_part_is_read_again_the_longest_unread_first(self):
        first = self.live()
        future = int(time.time()) + 10 ** 8
        for times, due in (((50, 10, 60), 2), ((50, future, 60), 2), ((10, 50, 60), 1)):
            self.set_read_times(first, *times)
            second = self.live()
            read = {n: self.listed(second)[f"{n:016x}.nfpk"]["read"] for n in (1, 2, 3)}
            self.assertEqual([n for n in read if read[n] != times[n - 1]], [due], times)
            shutil.rmtree(second)

    def test_where_no_link_works_the_file_is_copied(self):
        first = self.live()
        for error in (errno.EMLINK, errno.EPERM, errno.EXDEV, errno.EOPNOTSUPP):
            def patch(tool, error=error):
                def link(*a, **k):
                    raise OSError(error, "no")
                tool.os.link = link

            self.assertEqual(self.patched(patch), 0, self.said)
            new = max(self.backups.glob("nerofs-*"))
            self.assertEqual(self.stored(new, 1).stat().st_nlink, 1)
            self.assertEqual(self.tool("verify", "--from", new).returncode, 0)
            shutil.rmtree(new)
        self.assertEqual(self.stored(first, 1).stat().st_nlink, 1)

    def test_killed_at_every_step_no_backup_is_harmed_and_nothing_is_copied_twice(self):
        steps = 0
        for step in range(1, 200):
            shutil.rmtree(self.backups)
            self.backups.mkdir(mode=0o700)
            (self.directory("main", "data") / f"{4:016x}.nfpk").unlink(missing_ok=True)
            (self.directory("main", "data") / f"{5:016x}.nfpk").unlink(missing_ok=True)
            first = self.live()
            self.pack(4, b"four " * 100)
            self.pack(5, b"five " * 100)

            def patch(tool, step=step):
                count = [0]

                def killing(real):
                    def call(*a, **k):
                        count[0] += 1
                        if count[0] == step:
                            os._exit(9)
                        return real(*a, **k)
                    return call

                for name in ("fsync", "rename", "link"):
                    setattr(tool.os, name, killing(getattr(os, name)))

            code = self.patched(patch)
            if code == 0:
                break
            self.assertEqual(code, 9, self.said)
            steps += 1
            self.assertEqual(self.tool("verify", "--from", first).returncode, 0, step)
            logged = set()
            for partial in self.backups.glob(".nerofs-*.partial"):
                if (partial / "packs.log").exists():
                    with open(partial / "packs.log", "a") as f:
                        f.write('{"dataset": "main", "na')
                    logged = {name for _, name in load_tool().read_log(partial)}
                partial = self.rename(partial, RECENT)
                os.utime(partial, (1_500_000_000, 1_500_000_000))
            # A run that was killed after its rename has its backup.
            for done in self.backups.glob("nerofs-*"):
                if done != first:
                    self.rename(done, "nerofs-20200101T000001Z")
            copied = {f"{n:016x}.nfpk" for n in self.copied_by()}
            self.assertEqual(logged & copied, set(), step)
            self.assertEqual(list(self.backups.glob(".nerofs-2*")), [], step)
            for backup in self.backups.glob("nerofs-*"):
                self.assertEqual(self.tool("verify", "--from", backup).returncode, 0, (step, backup))
                for pack in self.listed(backup).values():
                    self.assertEqual(set(pack), {"name", "bytes", "sha256", "read"}, (step, backup))
            self.no_image()
        self.assertGreater(steps, 12)

    def test_from_an_unfinished_backup_only_what_agrees_is_taken(self):
        def patch(tool):
            real, count = tool.copy_pack, [0]

            def copy(*a):
                count[0] += 1
                if count[0] == 4:
                    os._exit(9)
                return real(*a)

            tool.copy_pack = copy

        self.assertEqual(self.patched(patch), 9, self.said)
        [partial] = self.backups.glob(".nerofs-2*")
        self.flip(partial / "main.data" / f"{1:016x}.nfpk")
        kept = (partial / "main.data" / f"{2:016x}.nfpk").stat().st_ino
        partial = self.rename(partial, RECENT)
        os.utime(partial, (1_500_000_000, 1_500_000_000))
        # A run that fails leaves it for the next one.
        self.behave(fail="main")
        self.live(code=1)
        self.assertTrue(partial.exists())
        self.behave()
        backup = self.live()
        self.assertEqual(self.stored(backup, 2).stat().st_ino, kept)
        self.assertEqual(self.stored(backup, 1).read_bytes(), pack_bytes(1, b"content 1 " * 1000))
        self.assertFalse(partial.exists())

    def test_places_outside_the_dataset_are_refused_and_the_image_released(self):
        data = self.directory("main", "data")
        for image in (
            {"metadata_dir": "/etc"}, {"journal_dir": str(self.directory("main", "journal"))},
            {"data_dir": str(data)}, {"data_dir": f"{data}/.backup-image/../.."}, {"packs": 1},
        ):
            with self.subTest(image):
                self.behave(image=image)
                self.assertIsNone(self.live(code=1))
                self.assertIn("image", self.said)
                self.assertEqual(self.calls(), [["make", "main"], ["release", "main"]])
                self.assertEqual(list(self.backups.glob("*nerofs-2*")), [])
                self.no_image()

    def test_a_pack_replaced_by_a_link_or_a_pipe_is_refused(self):
        owners = [None] + ([pwd.getpwnam("nobody").pw_uid] if os.geteuid() == 0 else [])
        for owner in owners:
            if owner is not None:
                for path in (self.work / "live", *(self.work / "live").rglob("*")):
                    os.chown(path, owner, owner)
            for odd in ("symlink", "pipe", "stray"):
                with self.subTest(odd, owner=owner):
                    self.behave(odd=odd)
                    self.assertIsNone(self.live("--owner", "nobody", code=1))
                    self.assertIn("which is no pack", self.said)
                    self.no_image()
            # Replaced after the list was made: the open refuses it.
            for make in (lambda p: p.symlink_to("/etc/passwd"), os.mkfifo):
                self.behave()

                def patch(tool, make=make):
                    real = tool.list_image

                    def listing(place, reader):
                        files = real(place, reader)
                        pack = Path(os.readlink(place)) / f"{1:016x}.nfpk"
                        pack.unlink()
                        make(pack)
                        return files

                    tool.list_image = listing

                self.assertEqual(self.patched(patch, "--owner", "nobody"), 1, self.said)
                self.assertIn("of the image cannot be opened", self.said)
                self.assertEqual(list(self.backups.glob("*nerofs-2*")), [])
                self.no_image()
            self.assertIsNotNone(self.live("--owner", "nobody"))
            shutil.rmtree(self.backups)
            self.backups.mkdir(mode=0o700)

    def test_a_signal_releases_the_image(self):
        def patch(tool):
            def copy(*a):
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(5)

            tool.copy_pack = copy

        self.assertEqual(self.patched(patch), 1, self.said)
        self.assertEqual(self.calls(), [["make", "main"], ["release", "main"]])
        self.assertEqual(list(self.backups.glob("*nerofs-2*")), [])
        self.no_image()
        # While the server is making it, the answer is waited for: only that names the image.
        self.behave(slow=True)
        child = subprocess.Popen([sys.executable, str(TOOL), *self.args()], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        while not (self.work / "making").exists():
            self.assertIsNone(child.poll())
            time.sleep(0.05)
        child.send_signal(signal.SIGTERM)
        child.communicate(timeout=60)
        self.assertEqual(child.returncode, 1)
        self.assertEqual(self.calls(), [["make", "main"], ["release", "main"]])
        self.assertEqual(list(self.backups.glob("*nerofs-2*")), [])
        self.no_image()

    def test_what_is_left_out_and_an_image_that_stays_are_said(self):
        self.make_dataset("plain")
        self.make_dataset("full")
        text = self.OBJECT
        self.write_config("main", "full", "plain")
        self.config.write_text(
            self.config.read_text().replace('name = "main"', f'name = "main"\n{text}')
            .replace('name = "full"', f'name = "full"\n{text}')
        )
        self.behave(fail="full", keep=True)
        backup = self.live(code=1)
        manifest = json.loads((backup / "manifest.json").read_text())
        self.assertEqual((list(manifest["datasets"]), manifest["left_out"]), (["main"], ["full", "plain"]))
        for said in ("native mode", "there is no room for the image", "was not released"):
            self.assertIn(said, self.said)
        self.assertEqual(sorted(p.name for p in backup.glob("full.*")), [])

    def test_a_live_backup_stops_no_service_and_takes_the_orders_first(self):
        runtime = self.work / "runtime"
        runtime.mkdir()
        orders = self.work / "orders.json"
        orders.write_text('{"orders": {}, "spaces": {}}')

        def patch(tool):
            def never(*a, **k):
                raise AssertionError("systemctl")

            tool.unit_state = never
            os.environ["RUNTIME_DIRECTORY"] = str(runtime)
            real = tool.copy_image

            def image(*a):
                orders.write_text('{"orders": {}, "spaces": {"5": "anna"}}')
                return real(*a)

            tool.copy_image = image

        self.assertEqual(self.patched(patch, "--service", "nerofs.service"), 0, self.said)
        backup = next(self.backups.glob("*nerofs-2*"))
        self.assertEqual(json.loads((backup / "neronet-orders.json").read_text())["spaces"], {})
        self.assertIn("NeroNet made a space during this backup", self.said)
        self.assertEqual(list(runtime.iterdir()), [])

    def test_an_encrypted_dataset_says_which_keys_it_needs(self):
        place = tempfile.TemporaryDirectory(prefix="nerofs-backup-test-", dir="/dev/shm")
        self.addCleanup(place.cleanup)
        self.write_config("main")
        text = self.config.read_text().replace(
            "[[dataset]]", '[[dataset]]\nmode = "object"\nlocal_capacity_gib = 5\nkey_holder = "disk"'
        )
        self.config.write_text(f'{text}[[key_holder]]\nname = "disk"\n{BackupTest.LOCAL}copy_dir = "{place.name}"\n')
        self.assertIsNone(self.live("--owner", "nobody", code=1))
        self.assertIn("which keys the image needs", self.said)
        self.behave(image={"keys": BackupTest.NEEDED, "root_key_checked": 1})
        backup = self.live("--owner", "nobody")
        manifest = json.loads((backup / "manifest.json").read_text())
        self.assertEqual(manifest["datasets"]["main"]["keys"], BackupTest.NEEDED)

    def test_a_changed_backup_is_refused(self):
        backup = self.live()
        data = backup / "main.data"
        pack = self.stored(backup, 1)
        saved = pack.read_bytes()

        def put_back():
            for path in data.iterdir():
                if path.name not in self.listed(backup):
                    path.unlink()
            pack.unlink(missing_ok=True)
            pack.write_bytes(saved)

        cases = [
            ("does not match its checksum", lambda: self.flip(pack)),
            ("is missing", pack.unlink),
            ("does not belong there", lambda: (data / "more").write_text("x")),
            ("is not the file that was saved", lambda: (pack.unlink(), pack.symlink_to(self.stored(backup, 2)))),
            ("is not the file that was saved", lambda: (pack.unlink(), os.mkfifo(pack))),
        ]
        for why, change in cases:
            with self.subTest(why):
                change()
                for command in (lambda b: self.tool("verify", "--from", b), self.restore, self.drill):
                    self.refused(command(backup), why)
                    self.nothing_restored()
                # status reads no contents.
                code = self.tool("status", "--in", self.backups, "--max-age", 100000).returncode
                self.assertEqual(code, 1)
                put_back()
                self.write_config("main", extra=self.OBJECT)
        # A list that names a file elsewhere, and a format of a newer tool.
        for name in ("../main.journal.tar", "x", None):
            content = json.dumps([{"name": name, "bytes": 1, "sha256": "0" * 64, "read": 0}]).encode()
            (backup / "main.packs.json").write_bytes(content)
            entry = {"file": "main.packs.json", "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
            self.change_manifest(backup, lambda m, e=entry: m["datasets"]["main"].update(data=e))
            self.refused(self.tool("verify", "--from", backup), "is not a list of packs")
        self.change_manifest(backup, lambda m: m.update(format=3))
        self.refused(self.tool("verify", "--from", backup), "backup format 3 is not supported by this tool")

    def test_a_backup_with_a_stop_leaves_the_images_out(self):
        for part, name in (("metadata", "backup-image"), ("data", ".backup-image")):
            left = self.directory("main", part) / name / ("0" * 32)
            left.mkdir(parents=True)
            (left / "left").write_text("x")
        result = self.tool("create", "--to", self.backups, "--config", self.config)
        self.assertEqual(result.returncode, 0, result.stderr)
        backup = next(self.backups.glob("*nerofs-2*"))
        self.assertEqual(json.loads((backup / "manifest.json").read_text())["format"], 1)
        for part in ("metadata", "data"):
            with tarfile.open(backup / f"main.{part}.tar") as archive:
                self.assertEqual([n for n in archive.getnames() if "backup-image" in n], [])

    # ---- what a server that was taken over could do ----------------------------------------------

    @unittest.skipUnless(os.geteuid() == 0, "only root has rights to drop")
    def test_root_opens_nothing_of_an_image(self):
        self.to_nobody()
        seen = self.work / "seen"
        seen.touch()
        seen.chmod(0o666)

        def patch(tool):
            real = os.open

            def watched(path, flags, *a, **k):
                if "backup-image" in os.fsdecode(path):
                    with open(seen, "a") as f:
                        f.write(json.dumps([os.getresuid(), os.getresgid(), os.getgroups()]) + "\n")
                return real(path, flags, *a, **k)

            tool.os.open = watched

        self.assertEqual(self.patched(patch, "--owner", "nobody"), 0, self.said)
        nobody = pwd.getpwnam("nobody")
        rights = [[nobody.pw_uid] * 3, [nobody.pw_gid] * 3, []]
        lines = [json.loads(line) for line in seen.read_text().splitlines()]
        self.assertEqual(lines, [rights] * 3)
        users = {json.loads(line)[0] for line in (self.work / "checked").read_text().splitlines()}
        self.assertEqual(users, {nobody.pw_uid})

    def test_an_image_that_is_not_as_the_server_makes_it_is_refused(self):
        self.to_nobody()
        for odd, why in (("directory", "cannot be opened"), ("large", "more than the server writes")):
            with self.subTest(odd):
                self.behave(odd=odd)
                self.assertIsNone(self.live("--owner", "nobody", code=1))
                self.assertIn(why, self.said)
                self.assertEqual(list(self.backups.glob("*nerofs-2*")), [])
                shutil.rmtree(self.work / "live" / "elsewhere", ignore_errors=True)
        (self.directory("main", "data") / ".nerofs-dataset").write_text(DATASET + "\n" * 5000)
        self.behave()
        self.assertIsNone(self.live("--owner", "nobody", code=1))
        self.assertIn("more than the server writes", self.said)

    def test_what_the_server_says_reaches_neither_the_terminal_nor_the_manifest_unchecked(self):
        self.behave(fail="main", why="\x1b[2J\udcff" + "x" * 5000)
        self.assertIsNone(self.live(code=1))
        self.assertNotIn("\x1b", self.said)
        self.assertNotIn("x" * 1000, self.said)
        self.behave(image={"lsn": "\x1b[2J", "taken": 1 << 80})
        manifest = json.loads((self.live() / "manifest.json").read_text())
        self.assertEqual(manifest["datasets"]["main"].keys(), {"id", "journal", "metadata", "data"})

    def test_nothing_is_linked_that_others_can_change(self):
        first = self.live()
        for path in (first, first / "main.data", self.stored(first, 1)):
            mode = stat.S_IMODE(path.stat().st_mode)
            path.chmod(mode | 0o020)
            second = self.live()
            self.assertNotEqual(self.stored(first, 1).stat().st_ino, self.stored(second, 1).stat().st_ino, path)
            self.assertNotIn("DAMAGED", self.said)
            shutil.rmtree(second)
            path.chmod(mode)
        if os.geteuid() == 0:
            # As on a network disk that takes root's files for those of nobody.
            os.chown(self.stored(first, 1), 65534, 65534)
            second = self.live()
            self.assertNotEqual(self.stored(first, 1).stat().st_ino, self.stored(second, 1).stat().st_ino)
            self.assertNotIn("DAMAGED", self.said)

    # ---- packs that are damaged on the server ----------------------------------------------------

    def test_a_pack_that_is_damaged_on_the_server_is_saved_and_named_and_never_taken_over(self):
        self.live()
        self.assertEqual(self.checked(), [1, 2, 3])
        self.flip(self.pack(4, b"four " * 100))
        name = f"{4:016x}.nfpk"
        for _ in range(2):
            self.behave(**{"drill fails": True})
            backup = self.live("--drill", "--owner", "nobody", "--workdir", self.work, code=1)
            # Again and again, but only that one.
            self.assertEqual(self.checked(), [4])
            self.assertEqual(self.listed(backup)[name]["damaged"], "chunk envelope BLAKE3 digest does not match")
            self.assertEqual(json.loads((backup / "manifest.json").read_text())["datasets"]["main"]["damaged"], [name])
            for said in (f"DAMAGED ON THE SERVER: {name}", "Next: keep your older backups", "nerofs scrub start main"):
                self.assertIn(said, self.said)
            self.assertFalse((backup / "drill-passed.json").exists())
            self.assertEqual(self.stored(backup, 4).stat().st_nlink, 1)
            result = self.tool("verify", "--from", backup)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("were damaged on the server", result.stdout)
            self.assertIn("holds 1 pack(s) that were damaged", self.tool("status", "--in", self.backups).stdout)
        # All else restores.
        self.behave()
        self.assert_restores(backup)
        # Repaired: a good one again, with nothing left of the note.
        self.pack(4, b"four " * 100)
        backup = self.live()
        self.assertEqual(self.checked(), [4])
        self.assertNotIn("damaged", self.listed(backup)[name])
        self.live()
        self.assertEqual(self.checked(), [])

    def test_a_damaged_pack_comes_from_an_older_backup_that_has_it_whole(self):
        def damaged_again():
            """The server loses pack 1, a backup is made without it, and it comes back with a changed byte."""
            path = self.directory("main", "data") / f"{1:016x}.nfpk"
            path.unlink()
            self.live()
            self.flip(self.pack(1, b"content 1 " * 1000))

        first = self.live()
        damaged_again()
        self.checked()
        third = self.live("--workdir", self.work)
        self.assertIn(f"{first.name} has it whole", self.said)
        self.assertEqual(self.stored(third, 1).stat().st_ino, self.stored(first, 1).stat().st_ino)
        self.assertEqual(self.checked(), [1, 1])
        self.assertNotIn("damaged", self.listed(third)[f"{1:016x}.nfpk"])
        self.assertEqual(self.tool("verify", "--from", third).returncode, 0)
        self.assertEqual(list(self.work.glob("nerofs-drill-*")), [])
        # The older one does not agree with its list any more.
        shutil.rmtree(third)
        self.flip(self.stored(first, 1), 300)
        fourth = self.live("--workdir", self.work, code=1)
        self.assertIn("damaged", self.listed(fourth)[f"{1:016x}.nfpk"])
        # It agrees, but was damaged already when it was saved.
        shutil.rmtree(fourth)
        content = self.stored(first, 1).read_bytes()
        packs = json.loads((first / "main.packs.json").read_text())
        for pack in packs:
            if pack["name"] == f"{1:016x}.nfpk":
                pack["sha256"] = hashlib.sha256(content).hexdigest()
        text = json.dumps(packs).encode()
        (first / "main.packs.json").write_bytes(text)
        entry = {"file": "main.packs.json", "sha256": hashlib.sha256(text).hexdigest(), "bytes": len(text)}
        self.change_manifest(first, lambda m: m["datasets"]["main"].update(data=entry))
        fifth = self.live("--workdir", self.work, code=1)
        self.assertIn("damaged", self.listed(fifth)[f"{1:016x}.nfpk"])

    def test_packs_that_could_not_be_checked_are_checked_by_the_next_run(self):
        self.behave(**{"no check": True})
        first = self.live(code=1)
        self.assertIn("were not checked: the check does not work", self.said)
        self.assertTrue(self.listed(first)[f"{1:016x}.nfpk"]["unchecked"])
        self.behave()
        second = self.live()
        self.assertEqual(self.checked(), [1, 2, 3])
        self.assertEqual(self.stored(second, 1).stat().st_ino, self.stored(first, 1).stat().st_ino)
        self.assertNotIn("unchecked", self.listed(second)[f"{1:016x}.nfpk"])

    # ---- interruptions ---------------------------------------------------------------------------

    def test_a_signal_leaves_the_work_for_the_next_run(self):
        [partial] = self.cut(1)
        self.assertEqual(self.calls(), [["make", "main"], ["release", "main"]])
        self.no_image()
        self.assertEqual(sorted(p.name for p in partial.iterdir()), ["main.data", "packs.log"])
        self.assertIn("goes on from there", self.said)
        # The second night gets one further, and there is still one place with the work.
        [partial] = self.cut(1)
        self.assertEqual([p.name for p in self.backups.glob("*nerofs-2*")], [partial.name])
        self.assertEqual(len(load_tool().read_log(partial)), 2)
        self.assertEqual(self.checked(), [1])
        read = self.work / "read"
        read.write_text("")

        def patch(tool):
            real = tool.disk_checksum

            def checksum(fd):
                with open(read, "a") as f:
                    f.write(os.path.basename(os.readlink(f"/proc/self/fd/{fd}")) + "\n")
                return real(fd)

            tool.disk_checksum = checksum

        self.assertEqual(self.copied_by(patch=patch), [3])
        # The first was read back in the second night, the second is read now. No pack is read every night.
        self.assertEqual(read.read_text().split(), [f"{2:016x}.nfpk"])
        self.assertEqual(self.checked(), [2, 3])
        [backup] = self.backups.glob("*nerofs-2*")
        self.assert_restores(backup)

    def test_where_no_link_works_the_work_goes_on_too(self):
        self.cut(2)

        def patch(tool):
            def link(*a, **k):
                raise OSError(errno.EPERM, "no")
            tool.os.link = link

        self.assertEqual(self.copied_by(patch=patch), [3])

    def test_a_dataset_that_fails_keeps_its_work_and_the_others_get_their_backup(self):
        self.make_dataset("other")
        self.write_config("main", "other")
        self.config.write_text(self.config.read_text().replace("[[dataset]]", f"[[dataset]]\n{self.OBJECT}"))

        def patch(tool):
            real = tool.copy_pack

            def copy(source, size, directory, name):
                if name.startswith(f"{3:016x}") and "main" in os.readlink(f"/proc/self/fd/{directory}"):
                    # The server was killed and started again: the image is gone.
                    raise OSError(errno.ENOENT, "gone")
                return real(source, size, directory, name)

            tool.copy_pack = copy

        self.assertEqual(self.patched(patch), 1, self.said)
        [backup] = self.backups.glob("nerofs-*")
        self.assertEqual(json.loads((backup / "manifest.json").read_text())["left_out"], ["main"])
        self.assertEqual(self.tool("verify", "--from", backup).returncode, 0)
        [rest] = self.backups.glob(".nerofs-2*")
        self.assertEqual({p.name for p in rest.iterdir()}, {"main.data", "packs.log"})
        self.assertEqual(self.copied_by(), [3])
        self.assertEqual(list(self.backups.glob(".nerofs-2*")), [])

    def test_what_is_left_goes_in_the_end(self):
        old = time.strftime(".nerofs-%Y%m%dT%H%M%SZ.partial", time.gmtime(time.time() - 31 * 86400))
        [partial] = self.cut(2)
        self.rename(partial, old)
        self.assertEqual(self.copied_by(), [1, 2, 3])
        self.assertEqual(list(self.backups.glob(".nerofs-2*")), [])
        # Of a dataset that is not configured any more: with the next backup that ends well.
        shutil.rmtree(self.backups)
        self.backups.mkdir(mode=0o700)
        [partial] = self.cut(2)
        self.make_dataset("other")
        self.write_config("other", extra=self.OBJECT)
        self.live()
        self.assertFalse(partial.exists())
        # And at once when a backup with a stop needs the room.
        self.write_config("main", extra=self.OBJECT)
        [partial] = self.cut(2)
        self.tool("create", "--to", self.backups, "--config", self.config)
        self.assertFalse(partial.exists())

    def test_what_is_left_goes_when_the_disk_is_short_of_room(self):
        [partial] = self.cut(2)
        # The dataset has other packs now, and the backup disk has room for them only without the old ones.
        for number in (1, 2, 3):
            (self.directory("main", "data") / f"{number:016x}.nfpk").unlink()
        self.pack(7, b"7" * 150_000)

        def patch(tool):
            def usage(path):
                mine = sum(p.stat().st_blocks * 512 for p in partial.rglob("*.nfpk")) if partial.exists() else 0
                return shutil._ntuple_diskusage(1 << 40, 0, tool.RESERVE + 160_000 - mine)

            tool.shutil = unittest.mock.Mock(wraps=shutil, disk_usage=usage)

        self.assertEqual(self.copied_by(patch=patch), [7])
        self.assertIn("short of room", self.said)
        self.assertFalse(partial.exists())

    # ---- the rest --------------------------------------------------------------------------------

    def test_what_proves_a_backup_is_read_from_the_disk(self):
        self.live()
        self.tool("create", "--to", self.backups, "--config", self.config)
        for backup in sorted(self.backups.glob("*nerofs-2*")):
            tool, dropped = load_tool(), set()

            def advise(fd, start, size, what, dropped=dropped):
                self.assertEqual((start, size, what), (0, 0, os.POSIX_FADV_DONTNEED))
                self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
                dropped.add(os.readlink(f"/proc/self/fd/{fd}"))

            with unittest.mock.patch.object(tool.os, "posix_fadvise", advise), unittest.mock.patch.object(tool, "say"):
                tool.verify(backup)
            self.assertEqual(dropped, {str(p) for p in backup.rglob("*") if p.is_file()})

    def test_a_run_right_after_the_boot_waits_for_the_server(self):
        self.behave(away=2)
        self.assertIsNotNone(self.live())
        self.assertIn("waiting for it", self.said)
        self.assertEqual(self.calls(), [["make", "main"]] * 3 + [["release", "main"]])
        # Not for ever, and not once more for each dataset.
        self.make_dataset("other")
        self.write_config("main", "other")
        self.config.write_text(self.config.read_text().replace("[[dataset]]", f"[[dataset]]\n{self.OBJECT}"))
        self.behave(away=1000)
        slept = self.work / "slept"

        def patch(tool):
            def sleep(seconds):
                with open(slept, "a") as f:
                    f.write(f"{seconds}\n")

            tool.time = unittest.mock.Mock(wraps=time, sleep=sleep)

        self.assertEqual(self.patched(patch), 1)
        self.assertEqual(sum(map(int, slept.read_text().split())), 120)
        self.assertIn("no NeroFS server answers", self.said)


    # ---- damage on the backup disk ---------------------------------------------------------------

    def proofs(self, *backups):
        return [(b / "drill-passed.json").exists() for b in backups]

    def test_damage_that_a_check_found_is_in_no_later_backup(self):
        for number in range(4, 40):
            self.pack(number, f"content {number} ".encode() * 1000)
        proved = ("--drill", "--owner", "nobody", "--workdir", self.work)
        for command in ("verify", "drill"):
            with self.subTest(command):
                shutil.rmtree(self.backups)
                self.backups.mkdir(mode=0o700)
                first, second = self.live(*proved), self.live(*proved)
                other = self.live(*proved)
                shutil.copytree(other, self.work / "other")
                shutil.rmtree(other)
                # Nothing is shared with this one.
                (self.work / "other").rename(other)
                # Two of them, which are not due to be read again, and one with a changed length.
                self.flip(self.stored(second, 38))
                self.flip(self.stored(second, 39))
                with open(self.stored(second, 37), "ab") as f:
                    f.write(b"x")
                self.assertEqual(self.proofs(first, second, other), [True] * 3)
                more = ("--owner", "nobody", "--server", self.server, "--workdir", self.work) if command == "drill" else ()
                result = self.tool(command, "--from", second, *more)
                self.refused(result, "is not the file that was saved")
                self.stored(second, 37).unlink()
                shutil.copyfile(self.directory("main", "data") / f"{37:016x}.nfpk", self.stored(second, 37))
                result = self.tool(command, "--from", second, *more)
                self.refused(result, f"{39:016x}.nfpk does not match its checksum")
                self.assertIn(f"{38:016x}.nfpk", result.stderr)
                self.assertIn(first.name, result.stdout)
                self.assertNotIn(other.name, result.stdout)
                self.assertEqual(self.proofs(first, second, other), [False, False, True])
                shutil.rmtree(other)
                result = self.tool("status", "--in", self.backups, "--max-age", 10 ** 5)
                self.refused(result, "has damaged files: make a new backup now")
                # The very next one is whole and passes, and takes over all the rest.
                third = self.live(*proved)
                self.assertEqual(self.proofs(third), [True])
                self.assertNotEqual(self.stored(third, 38).stat().st_ino, self.stored(second, 38).stat().st_ino)
                self.assertEqual(self.stored(third, 5).stat().st_ino, self.stored(second, 5).stat().st_ino)
                # It has the file with the other length, which stays an error for as long as it is there.
                shutil.rmtree(first)
                result = self.tool("status", "--in", self.backups, "--max-age", 10 ** 5)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_damage_that_cannot_be_noted_beside_the_backup_waits(self):
        self.live("--drill", "--owner", "nobody", "--workdir", self.work)
        first = next(self.backups.glob("*nerofs-2*"))
        self.flip(self.stored(first, 3))
        state = self.work / "state"

        def child(action, read_only):
            """Calls something of the tool, on a backup disk that is read-only or not."""
            def patch(tool):
                tool.STATE = state
                if read_only:
                    def no(*a, **k):
                        raise OSError(errno.EROFS, os.strerror(errno.EROFS))
                    real = os.fchmod

                    def fchmod(fd, mode):
                        return (no if os.readlink(f"/proc/self/fd/{fd}").startswith(str(self.backups)) else real)(fd, mode)

                    tool.os.fchmod = fchmod
                    tool.lose_proof = no
                if action is not None:
                    tool.create = lambda args: action(tool)
            code = self.patched(patch)
            return code

        self.assertEqual(child(lambda tool: tool.verify(first), True), 1)
        self.assertIn("could not be noted on the backup disk (Read-only file system)", self.said)
        self.assertEqual(len(json.loads((state / "damage-not-noted.json").read_text())), 1)

        def status(tool):
            tool.status(unittest.mock.Mock(directory=self.backups, max_age=10 ** 5, metrics=None, note=None))

        self.assertEqual(child(status, True), 1)
        self.assertIn("cannot be noted on the backup disk: is that read-only?", self.said)
        # The disk is not there at all: that settles nothing.
        self.backups.rename(self.work / "away")
        self.backups.mkdir(mode=0o700)
        self.assertEqual(child(status, False), 1)
        self.assertTrue((state / "damage-not-noted.json").exists())
        self.backups.rmdir()
        (self.work / "away").rename(self.backups)
        # The next backup notes it first, and takes over only the rest.
        self.set_read_times(first, 1, 2, 3)
        self.assertEqual(child(None, False), 0, self.said)
        [second] = set(self.backups.glob("*nerofs-2*")) - {first}
        self.assertFalse((state / "damage-not-noted.json").exists())
        self.assertEqual(self.proofs(first), [False])
        self.assertEqual(self.tool("verify", "--from", second).returncode, 0)

    # ---- a disk of the server that does not give something back ----------------------------------

    def unreadable(self, number, *places, opening=False):
        """A patch: these ranges of a pack of the image cannot be read, or it cannot be opened."""
        name = f"{number:016x}.nfpk"

        def patch(tool):
            error = OSError(errno.EIO, os.strerror(errno.EIO))
            pread, read, real_open = os.pread, os.read, os.open

            def bad(fd, at, size):
                path = os.readlink(f"/proc/self/fd/{fd}")
                if not (path.endswith(name) and "backup-image" in path):
                    return False
                at = os.lseek(fd, 0, os.SEEK_CUR) if at is None else at
                return any(at < b and a < at + size for a, b in places)

            def pread_(fd, size, at):
                if bad(fd, at, size):
                    raise error
                return pread(fd, size, at)

            def read_(fd, size):
                if bad(fd, None, size):
                    raise error
                return read(fd, size)

            def open_(path, *a, **k):
                if opening and os.fsdecode(path) == name and os.path.realpath(f"/proc/self/fd/{k['dir_fd']}").count("backup-image"):
                    raise error
                return real_open(path, *a, **k)

            tool.os.pread, tool.os.read, tool.os.open = pread_, read_, open_

        return patch

    def test_an_unreadable_sector_costs_one_pack_and_not_the_backup(self):
        more = ("--workdir", self.work, "--owner", "nobody")
        first = self.live(*more)
        pack = self.pack(4, bytes(range(256)) * 200)
        content = pack.read_bytes()
        name = pack.name
        # In the middle: the rest of it is kept, and a dataset opens with it.
        self.assertEqual(self.patched(self.unreadable(4, (9000, 9001)), *more), 1, self.said)
        [second] = set(self.backups.glob("nerofs-*")) - {first}
        self.assertEqual(self.stored(second, 4).read_bytes(), content[:8192] + bytes(4096) + content[12288:])
        self.assertIn("damaged", self.listed(second)[name])
        self.assertEqual(json.loads((second / "manifest.json").read_text())["datasets"]["main"]["damaged"], [name])
        self.assertIn(f"DAMAGED ON THE SERVER: {name}", self.said)
        self.assertEqual(self.tool("verify", "--from", second).returncode, 0)
        shutil.rmtree(second)
        # At an end, or not to be opened at all: no dataset opens with it, so it is left out.
        for patch in (self.unreadable(4, (0, 10)), self.unreadable(4, (len(content) - 1, len(content))),
                      self.unreadable(4, opening=True)):
            self.assertEqual(self.patched(patch, *more), 1, self.said)
            [second] = set(self.backups.glob("nerofs-*")) - {first}
            self.assertFalse(self.stored(second, 4).exists())
            self.assertNotIn(name, self.listed(second))
            self.assertEqual(json.loads((second / "manifest.json").read_text())["datasets"]["main"]["damaged"], [name])
            self.assertEqual(self.tool("verify", "--from", second).returncode, 0)
            result = self.restore(second)
            self.assertEqual(result.returncode, 0, result.stderr)
            shutil.rmtree(self.work / "restored")
            self.write_config("main", extra=self.OBJECT)
            shutil.rmtree(second)
        # An older backup has it whole: also when an end of it is gone on the server.
        whole = self.live(*more)
        pack.unlink()
        between = self.live(*more)
        self.pack(4, bytes(range(256)) * 200)
        for place in ((9000, 9001), (0, 10), (len(content) - 1, len(content))):
            self.assertEqual(self.patched(self.unreadable(4, place), *more), 0, self.said)
            [new] = set(self.backups.glob("nerofs-*")) - {first, whole, between}
            self.assertEqual(self.stored(new, 4).read_bytes(), content)
            self.assertIn(f"{whole.name} has it whole", self.said)
            shutil.rmtree(new)
        # Another pack that once had the number is no help.
        self.pack(4, os.urandom(256 * 200))
        self.assertEqual(self.patched(self.unreadable(4, (0, 10)), *more), 1, self.said)

    def test_half_a_copy_of_an_older_pack_does_not_stay(self):
        more = ("--workdir", self.work, "--owner", "nobody")
        first = self.live(*more)
        pack = self.directory("main", "data") / f"{1:016x}.nfpk"
        pack.unlink()
        second = self.live(*more)
        self.flip(self.pack(1, b"content 1 " * 1000))

        def patch(tool):
            real = tool.copy_pack

            def copy(source, size, directory, name):
                if ".partial" in os.readlink(f"/proc/self/fd/{directory}") and (
                    str(first) in os.readlink(f"/proc/self/fd/{source}")
                ):
                    with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=directory), "wb") as f:
                        f.write(b"half")
                    raise OSError(errno.EIO, "no")
                return real(source, size, directory, name)

            tool.copy_pack = copy
            tool.try_link = lambda *a: False

        self.assertEqual(self.patched(patch, *more), 1)
        [new] = set(self.backups.glob("nerofs-*")) - {first, second}
        self.assertEqual(self.stored(new, 1).read_bytes(), pack.read_bytes())
        self.assertIn("damaged", self.listed(new)[pack.name])
        self.assertEqual(self.tool("verify", "--from", new).returncode, 0)

    def test_a_disk_that_gives_nothing_back_is_no_backup(self):
        def patch(tool):
            tool.MOST_BAD_PACKS = 2

            def copy(source, size, directory, name):
                if name.endswith(".nfpk"):
                    with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=directory)):
                        raise tool.SourceError(errno.EIO, "no")
                return real(source, size, directory, name)

            real, tool.copy_pack = tool.copy_pack, copy

        self.assertEqual(self.patched(patch, "--workdir", self.work), 1)
        self.assertIn("does not give back 3 packs", self.said)
        self.assertEqual(list(self.backups.glob("nerofs-*")), [])

    def test_a_full_backup_disk_is_not_a_damaged_pack(self):
        def patch(tool):
            real = os.fsync

            def fsync(fd):
                if os.readlink(f"/proc/self/fd/{fd}").endswith(f"{2:016x}.nfpk"):
                    raise OSError(errno.EIO, "the backup disk")
                return real(fd)

            tool.os.fsync = fsync

        self.assertEqual(self.patched(patch), 1)
        self.assertNotIn("DAMAGED", self.said)
        self.assertEqual(list(self.backups.glob("nerofs-*")), [])

    def test_a_copy_that_was_not_checked_is_not_believed(self):
        pack = self.directory("main", "data") / f"{1:016x}.nfpk"
        good = pack.read_bytes()
        # The disk of the server gave a wrong byte once, and the check did not run, or not yet.
        self.flip(pack)
        self.behave(**{"no check": True})
        self.live(code=1)
        self.behave()
        pack.write_bytes(good)
        self.assertEqual(self.stored(self.live(), 1).read_bytes(), good)
        shutil.rmtree(self.backups)
        self.backups.mkdir(mode=0o700)
        self.flip(pack)
        self.cut(1)
        pack.write_bytes(good)
        self.assertEqual(self.stored(self.live(), 1).read_bytes(), good)

    @unittest.skipUnless(os.geteuid() == 0, "only root could be led elsewhere")
    def test_a_workdir_that_the_server_can_change_is_not_used_for_a_check(self):
        nobody = pwd.getpwnam("nobody")
        workdir = self.work / "theirs"
        workdir.mkdir()
        os.chown(workdir, nobody.pw_uid, nobody.pw_gid)
        self.to_nobody()
        self.live("--owner", "nobody")
        pack = self.directory("main", "data") / f"{1:016x}.nfpk"
        pack.unlink()
        self.live("--owner", "nobody")
        self.flip(self.pack(1, b"content 1 " * 1000))
        self.to_nobody()
        used = self.work / "used"

        def patch(tool):
            real = tool.in_use

            def in_use(directory):
                if "nerofs-drill-" in str(directory):
                    used.touch()
                return real(directory)

            tool.in_use = in_use

        self.assertEqual(self.patched(patch, "--owner", "nobody", "--workdir", workdir), 1, self.said)
        self.assertFalse(used.exists())
        self.assertIn("name a --workdir that only root can change", self.said)

    def test_a_pack_that_was_copied_is_not_logged_as_read_back(self):
        self.live()
        pack = self.directory("main", "data") / f"{1:016x}.nfpk"
        pack.unlink()
        self.live()
        self.flip(self.pack(1, b"content 1 " * 1000))

        def patch(tool):
            def link(*a, **k):
                raise OSError(errno.EMLINK, "no")

            def stopped(copy):
                raise SystemExit(1)

            tool.os.link = link
            tool.DataCopy.write_list = stopped

        self.assertEqual(self.patched(patch, "--workdir", self.work), 1, self.said)
        [partial] = self.backups.glob(".nerofs-2*")
        self.assertIn("has it whole", self.said)
        lines = [json.loads(line) for line in (partial / "packs.log").read_text().splitlines()]
        self.assertNotIn("read", [line for line in lines if line["name"] == pack.name][-1])

    def test_too_many_packs_are_refused_before_the_first_is_copied(self):
        def patch(tool):
            tool.MOST_PACKS = 2
            tool.copy_pack = lambda *a: os._exit(9)

        self.assertEqual(self.patched(patch), 1, self.said)
        self.assertIn("more than 2 files", self.said)

        def large(tool):
            # The records of very many packs, beside which their list must still be read back.
            tool.MEMORY = 256 << 20
            tool.records = bytearray(tool.MEMORY)

        self.assertEqual(self.patched(large), 0, self.said)

    def test_a_signal_beside_the_commands_leaves_no_image(self):
        for verb in ("make", "release"):
            def patch(tool, verb=verb):
                real, sent = tool.unbroken, []

                def unbroken(command, *a):
                    if command[2] == "release" == verb and not sent:
                        sent.append(True)
                        os.kill(os.getpid(), signal.SIGTERM)
                    out = real(command, *a)
                    if command[2] == "make" == verb:
                        os.kill(os.getpid(), signal.SIGTERM)
                    return out

                tool.unbroken = unbroken

            with self.subTest(verb):
                self.assertEqual(self.patched(patch), 1, self.said)
                self.assertEqual(self.calls(), [["make", "main"], ["release", "main"]])
                self.no_image()

    def test_a_native_dataset_beside_others_needs_a_backup_with_a_stop_now_and_then(self):
        self.make_dataset("plain")
        self.write_config("main", "plain")
        self.config.write_text(self.config.read_text().replace('name = "main"', f'name = "main"\n{self.OBJECT}'))
        proved = ("--drill", "--owner", "nobody", "--workdir", self.work)
        nightly = self.live(*proved, code=1)
        self.assertIn("Make one with a stop for all datasets, every week: nerofs-backup create --to", self.said)
        shutil.rmtree(nightly)
        result = self.tool("create", "--to", self.backups, "--config", self.config, "--server", self.server,
                           "--orders", self.work / "orders.json", *proved)
        self.assertEqual(result.returncode, 0, result.stderr)
        full = next(self.backups.glob("nerofs-*"))

        def aged(hours):
            created = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - hours * 3600))
            self.change_manifest(full, lambda m: m.update(created=created))
            content = (full / "manifest.json").read_bytes()
            (full / "drill-passed.json").write_text(json.dumps(
                {"passed": created, "manifest_sha256": hashlib.sha256(content).hexdigest()}
            ))

        aged(6 * 24)
        # The nightly one is quiet now, and so is the check with an age that suits the weekly one.
        nightly = self.live(*proved)
        self.assertEqual(json.loads((nightly / "manifest.json").read_text())["left_out"], ["plain"])
        note = self.work / "note.json"

        def status(hours):
            return self.tool("status", "--in", self.backups, "--max-age", hours, "--note", note, "--owner", "nobody")

        result = status(194)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(note.read_text())["left_out"], [])
        self.refused(status(26), "does not hold plain")
        self.assertEqual(json.loads(note.read_text())["left_out"], ["plain"])
        aged(9 * 24)
        self.live(*proved, code=1)
        self.refused(status(194), "does not hold plain")
        aged(1)
        (full / "drill-passed.json").unlink()
        self.refused(status(194), "does not hold plain")


def main():
    """Without arguments: the classes side by side, each in a process of its own."""
    if len(sys.argv) > 1:
        unittest.main()
    runs = [
        subprocess.Popen(
            [sys.executable, __file__, name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
        )
        for name in ("BackupTest", "LiveBackupTest")
    ]
    for run in runs:
        print(run.communicate()[0], flush=True)
    sys.exit(max(abs(run.returncode) for run in runs))


if __name__ == "__main__":
    main()
