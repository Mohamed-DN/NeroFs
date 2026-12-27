#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Tests of nerofs-backup with backups that somebody changed. Needs no server and no root.

Run: python3 packaging/test/backup_test.py
As root the restore runs as user nobody, as it runs as user nerofs on a real machine.
"""

import fcntl
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pwd
import resource
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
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
            [sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True, check=False, timeout=120
        )

    def create(self, *args):
        result = self.tool("create", "--to", self.work / "backups", "--config", self.config, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return next((self.work / "backups").iterdir())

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
        tool.disk_size = lambda member: len(bytearray(tool.MEMORY))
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
        backup = next((self.work / "backups").iterdir())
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
            put("config_sha256", 7), put("config_sha256", "zz"), put("left_out", "main"), put("left_out", [1]),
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

    def test_a_dataset_name_cannot_leave_the_backup(self):
        for name in ("../../escaped", "a/b", "..", "", "Main", "a b", 7, ["main"]):
            with self.subTest(name):
                shutil.rmtree(self.work / "backups")
                (self.work / "backups").mkdir()
                self.write_config("main")
                self.config.write_text(self.config.read_text().replace('"main"', json.dumps(name)))
                result = self.tool("create", "--to", self.work / "backups", "--config", self.config)
                self.refused(result, "dataset name")
                self.assertEqual(list((self.work / "backups").iterdir()), [])
                self.assertEqual([p for p in self.work.iterdir() if "escaped" in p.name], [])
        self.write_config("main", "main")
        self.refused(self.tool("create", "--to", self.work / "backups", "--config", self.config), "twice")

    # ---- S2: a drill that saw only a part --------------------------------------------------------

    def test_a_dataset_with_other_settings_does_not_cost_the_others_their_backup(self):
        self.write_config("main", "extra", extra='mode = "object"\nkeys = "disk"\nencryption = true\n')
        result = self.tool("create", "--to", self.work / "backups", "--config", self.config)
        self.refused(result, 'dataset "extra" uses keys, which')
        backup = next((self.work / "backups").iterdir())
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
            'monthly = 0\n[dataset.scrub]\nenabled = false\n[dataset.many_changes]\nfiles = 200\n'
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
        backup = next((self.work / "backups").iterdir())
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
                    self.assertEqual(list((self.work / "backups").iterdir()), [])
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
                backup = next((self.work / "backups").iterdir())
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
        self.assertEqual(list((self.work / "backups").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
