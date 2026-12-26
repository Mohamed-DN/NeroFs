#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Tests of nerofs-disks with made-up answers of smartctl and a made-up /sys. Needs no disk and no root.

Run: python3 packaging/test/disks_test.py
"""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "nerofs-disks.py"
NOW = 1_800_000_000


def load_tool():
    loader = importlib.machinery.SourceFileLoader("nerofs_disks", str(TOOL))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("nerofs_disks", loader))
    loader.exec_module(module)
    return module


def ata(passed=True, model="Good Disk 4000", serial="S1", **counters):
    rows = [{"id": int(k[1:]), "raw": {"value": v}} for k, v in counters.items()]
    return {
        "model_name": model,
        "serial_number": serial,
        "smart_status": {"passed": passed},
        "ata_smart_attributes": {"table": rows},
    }


def nvme(passed=True, **log):
    log = {"critical_warning": 0, "percentage_used": 3, "media_errors": 0, **log}
    return {
        "model_name": "Fast 1000",
        "serial_number": "N1",
        "smart_status": {"passed": passed},
        "nvme_smart_health_information_log": log,
    }


class DisksTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="nerofs-disks-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.tool = load_tool()

    def judge(self, answer, before=None, now=NOW):
        return self.tool.judge(answer, before or {}, now)

    def state(self, answer, before=None, now=NOW):
        return self.judge(answer, before, now)["state"]

    # --- What a disk says ---

    def test_a_disk_without_errors_is_quiet_and_never_called_good(self):
        self.assertEqual(self.state(ata(a5=0, a187=0, a197=0, a198=0)), "quiet")
        self.assertEqual(self.state(nvme()), "quiet")
        self.assertNotIn("good", {self.tool.WARNS, self.tool.QUIET, self.tool.UNKNOWN})

    def test_what_is_bad_now_warns(self):
        for answer in (
            ata(passed=False),
            ata(a197=8),
            nvme(critical_warning=1),
            nvme(critical_warning=4),
            nvme(critical_warning=8),
            nvme(percentage_used=100),
            {"smart_status": {"passed": False}},
        ):
            with self.subTest(answer=answer):
                entry = self.judge(answer)
                self.assertEqual(entry["state"], "warns")
                self.assertTrue(entry["reasons"])

    def test_a_hot_nvme_disk_is_not_dying(self):
        self.assertEqual(self.state(nvme(passed=False, critical_warning=2)), "quiet")

    def test_counters_warn_for_a_month_after_they_rose(self):
        day = 86_400
        for make, name in ((lambda n: ata(a5=n), "a5"), (lambda n: nvme(media_errors=n), "nvme")):
            with self.subTest(name=name):
                entry = self.judge(make(3))
                self.assertEqual(entry["state"], "warns")
                entry = self.judge(make(3), entry, NOW + 29 * day)
                self.assertEqual(entry["state"], "warns")
                entry = self.judge(make(3), entry, NOW + 31 * day)
                self.assertEqual(entry["state"], "quiet")
                entry = self.judge(make(4), entry, NOW + 32 * day)
                self.assertEqual(entry["state"], "warns")

    def test_other_numbers_in_the_upper_bytes_do_not_count(self):
        self.assertEqual(self.state(ata(a187=7 << 32, a197=9 << 32)), "quiet")

    def test_odd_answers_are_unknown(self):
        for answer in (
            {},
            {"smart_status": {}},
            {"smart_status": {"passed": "yes"}},
            {"smart_status": {"passed": 1}},
            {"smart_status": [True]},
            nvme(critical_warning=None),
            nvme(critical_warning="0"),
        ):
            with self.subTest(answer=answer):
                self.assertEqual(self.state(answer), "unknown")
        odd = ata()
        odd["ata_smart_attributes"]["table"] = [None, 5, {"id": 5}, {"id": 5, "raw": {"value": -1}}, {"id": [5]}]
        self.assertEqual(self.state(odd), "quiet")
        self.assertEqual(self.state({"smart_status": {"passed": True}, "ata_smart_attributes": {"table": 5}}), "quiet")

    # --- Asking ---

    def fake(self, answer, code=0, asleep=False):
        """A smartctl that writes down how it was called."""
        script = self.work / "smartctl"
        (self.work / "answer").write_text(answer if isinstance(answer, str) else json.dumps(answer))
        sleeping = f'case "$*" in *standby*) echo "{{}}"; exit {self.tool.ASLEEP} ;; esac\n' if asleep else ""
        script.write_text(f'#!/bin/sh\necho "$*" >> {self.work}/calls\n{sleeping}cat {self.work}/answer\nexit {code}\n')
        script.chmod(0o755)
        return str(script)

    def calls(self):
        return (self.work / "calls").read_text().splitlines()

    def test_a_virtual_disk_is_unknown_whatever_it_says(self):
        for model in ("QEMU HARDDISK", "VBOX HARDDISK", "VMware Virtual S", "Msft Virtual Disk"):
            state, reasons, _ = self.tool.look(self.fake(ata(model=model)), "sda", {}, NOW)
            self.assertEqual(state, "unknown", model)
            self.assertIn("virtual", reasons[0])

    def test_no_answer_is_unknown(self):
        for answer in ("", "not json", "[1]", "[" * 100_000):
            state, _, _ = self.tool.look(self.fake(answer, code=2), "sda", {}, NOW)
            self.assertEqual(state, "unknown")
        self.assertEqual(self.tool.look("/nonexistent", "sda", {}, NOW)[0], "unknown")

    def test_a_disk_that_warned_and_says_nothing_any_more_still_warns(self):
        history = {}
        with unittest.mock.patch.object(self.tool.time, "clock_gettime", return_value=1e9):
            self.tool.look(self.fake(ata(passed=False)), "sda", history, NOW)
            for answer in ("", {}):
                state, reasons, _ = self.tool.look(self.fake(answer), "sda", history, NOW + 60)
                self.assertEqual((state, len(reasons)), ("warns", 2))
            self.assertEqual(self.tool.look(self.fake(""), "sdb", history, NOW + 60)[0], "unknown")
            # Nothing was forgotten meanwhile.
            self.assertEqual(self.tool.look(self.fake(ata()), "sda", history, NOW + 90)[0], "quiet")

    def test_a_warning_counts_whatever_the_exit_status(self):
        for code in (8, 24, self.tool.ASLEEP):
            state, _, _ = self.tool.look(self.fake(ata(passed=False), code=code), "sda", {}, NOW)
            self.assertEqual(state, "warns")

    def test_a_sleeping_disk_is_left_alone_for_a_week(self):
        history = {}
        self.tool.look(self.fake(ata(a197=1)), "sda", history, NOW)
        tool = self.fake(ata(), asleep=True)
        with unittest.mock.patch.object(self.tool.time, "clock_gettime", return_value=1e9):
            state, _, model = self.tool.look(tool, "sda", history, NOW + 86_400)
            self.assertEqual((state, model), ("warns", "Good Disk 4000, asleep"))
            self.assertEqual(len(self.calls()), 2)
            state, _, _ = self.tool.look(tool, "sda", history, NOW + 8 * 86_400)
            self.assertEqual(state, "quiet")
        # After a start of the machine another disk can have the name.
        with unittest.mock.patch.object(self.tool.time, "clock_gettime", return_value=60.0):
            before = len(self.calls())
            self.tool.look(tool, "sda", history, NOW + 9 * 86_400)
            self.assertEqual(len(self.calls()), before + 2)

    def test_a_disk_is_known_by_its_number_and_not_by_its_place(self):
        history = {}
        for days in (60, 40, 20):
            self.tool.look(self.fake(ata(a5=3, serial="old")), "sda", history, NOW - days * 86_400)
        state, _, _ = self.tool.look(self.fake(ata(a5=3, serial="old")), "sdb", history, NOW)
        self.assertEqual(state, "quiet")
        state, _, _ = self.tool.look(self.fake(ata(a5=3, serial="new")), "sda", history, NOW)
        self.assertEqual(state, "warns")

    def test_names_from_a_disk_do_nothing_to_a_terminal(self):
        _, _, model = self.tool.look(self.fake(ata(model="\x1b[2Jevil\n\u202e")), "sda", {}, NOW)
        self.assertEqual(model, "?[2Jevil??")

    # --- Which disks ---

    def device(self, path, *below, is_disk=False, is_partition=False):
        path = self.work / "sys/devices" / path
        (path / "slaves").mkdir(parents=True)
        for other in below:
            (path / "slaves" / other.name).symlink_to(other)
        if is_disk:
            (path / "device").mkdir()
        if is_partition:
            (path / "partition").write_text("1\n")
        return path

    def test_the_way_down_to_the_disks(self):
        below = self.tool.disks_below
        sda, sdb = (self.device(n, is_disk=True) for n in ("sda", "sdb"))
        sda1 = self.device("sda/sda1", is_partition=True)
        sdb1 = self.device("sdb/sdb1", is_partition=True)
        self.assertEqual(below(sda), {"sda"})
        self.assertEqual(below(sda1), {"sda"})
        md0 = self.device("virtual/md0", sda1, sdb1)
        crypt = self.device("virtual/dm-0", md0)
        self.assertEqual(below(self.device("virtual/dm-1", crypt)), {"sda", "sdb"})
        # A memory disk, and one that cannot be found.
        self.assertEqual(below(self.device("virtual/zram0")), {None})
        self.assertEqual(below(None), {None})
        ring = self.device("virtual/dm-8")
        (ring / "slaves/dm-8").symlink_to(ring)
        self.assertEqual(below(ring), {None})

    def test_file_systems_without_a_device(self):
        self.tool.SYS, self.tool.MOUNTS = self.work / "sys", self.work / "mountinfo"
        self.tool.MOUNTS.write_text(
            "30 1 0:40 / / rw shared:1 - overlay overlay rw\n31 1 0:41 / /z rw - zfs tank/x rw\n"
            "32 1 0:42 / /b rw - btrfs /dev/sda rw\n"
        )
        for number in (40, 41, 99):
            self.assertEqual(self.tool.unnamed(0, number, 0), {None})
        disks = [self.device(n, is_disk=True) for n in ("sda", "sdb")]
        members = self.work / "sys/fs/btrfs/uuid/devices"
        members.mkdir(parents=True)
        (self.work / "sys/dev/block").mkdir(parents=True)
        (self.work / "sys/dev/block/8:0").symlink_to(disks[0])
        for disk in disks:
            (members / disk.name).symlink_to(disk)
        real = os.stat

        def stat(path, **more):
            return unittest.mock.Mock(st_rdev=os.makedev(8, 0)) if path == "/dev/sda" else real(path, **more)

        with unittest.mock.patch.object(self.tool.os, "stat", side_effect=stat):
            self.assertEqual(self.tool.unnamed(0, 42, 0), {"sda", "sdb"})

    # --- The whole ---

    def run_tool(self, *extra, disks, tool):
        config = self.work / "nerofs.toml"
        config.write_text(
            'config_version = 2\n[[dataset]]\nname = "family"\n'
            'journal_dir = "/j"\nmetadata_dir = "/m"\ndata_dir = "/d"\n'
        )
        out = io.StringIO()
        arguments = ["nerofs-disks", "--config", str(config), "--state", str(self.work), *extra]
        with (
            unittest.mock.patch.object(self.tool, "disks_of", side_effect=lambda place: disks[place]),
            unittest.mock.patch.object(self.tool.shutil, "which", return_value=tool),
            unittest.mock.patch.object(self.tool.sys, "argv", arguments),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(out),
        ):
            return self.tool.main(), out.getvalue()

    def note(self):
        return json.loads((self.work / "status.json").read_text())

    def test_the_note_has_numbers_only(self):
        disks = {"/j": {"sda"}, "/m": {"sda"}, "/d": {"sdb", None}}
        code, text = self.run_tool("--save", disks=disks, tool=self.fake(ata(passed=False)))
        self.assertEqual(code, 3)
        self.assertIn("/dev/sda (Good Disk 4000), under family: WARNS", text)
        note = self.note()
        self.assertEqual(note["datasets"], {"family": {"warns": 2, "quiet": 0, "unknown": 1}})
        self.assertEqual(set(note), {"version", "checked", "datasets"})
        self.assertEqual((self.work / "status.json").stat().st_mode & 0o777, 0o640)
        self.assertEqual((self.work / "history.json").stat().st_mode & 0o777, 0o600)

    def test_without_smartctl_everything_is_unknown(self):
        code, text = self.run_tool("--save", disks=dict.fromkeys(("/j", "/m", "/d"), {"sda"}), tool=None)
        self.assertEqual(code, 0)
        self.assertIn("smartmontools", text)
        self.assertEqual(self.note()["datasets"], {"family": {"warns": 0, "quiet": 0, "unknown": 1}})

    def test_without_save_nothing_is_written(self):
        self.run_tool(disks=dict.fromkeys(("/j", "/m", "/d"), {"sda"}), tool=self.fake(ata()))
        self.assertFalse((self.work / "status.json").exists() or (self.work / "history.json").exists())

    def test_a_first_look_with_an_old_date_counts_anew(self):
        entry = self.judge(ata(a5=3), now=NOW - 40 * 86_400)
        entry = self.judge(ata(a5=3), entry)
        self.assertEqual(entry["state"], "warns")
        for days in (20, 31):
            entry = self.judge(ata(a5=3), entry, NOW + days * 86_400)
        self.assertEqual(entry["state"], "quiet")
        # What was told for a month is not told again after a long pause.
        self.assertEqual(self.state(ata(a5=3), entry, NOW + 90 * 86_400), "quiet")

    def test_a_clock_that_is_behind_dates_nothing(self):
        with unittest.mock.patch.object(self.tool.time, "time", return_value=1_700_000_000.0):
            code, text = self.run_tool("--save", disks=dict.fromkeys(("/j", "/m", "/d"), {"sda"}), tool=None)
        self.assertEqual(code, 2)
        self.assertIn("clock", text)
        self.assertFalse((self.work / "history.json").exists())

    def test_a_damaged_history_starts_anew(self):
        disks = dict.fromkeys(("/j", "/m", "/d"), {"sda"})
        for text in ("", "[]", '{"disks": 5}', '{"disks": {"x": {"state": "warns"}}}', "[" * 100_000):
            (self.work / "history.json").write_text(text)
            code, _ = self.run_tool("--save", disks=disks, tool=self.fake(ata()))
            self.assertEqual(code, 0)
            self.assertEqual(list(json.loads((self.work / "history.json").read_text())["disks"]), ["Good Disk 4000/S1"])

    def test_a_bad_configuration_is_told(self):
        for text in ("", "x", "[[dataset]]\nname = 5\n", '[[dataset]]\nname = "a"\njournal_dir = "j"\n', "dataset = 5"):
            path = self.work / "bad.toml"
            path.write_text(text)
            with self.assertRaises(self.tool.Failure):
                self.tool.read_datasets(path)


if __name__ == "__main__":
    unittest.main()
