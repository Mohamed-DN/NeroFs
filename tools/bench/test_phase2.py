# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Tests of the Phase 2 benchmark scheduler and report, with made-up rows and a fake driver.

Usage: python3 -m unittest discover -s tools/bench -p 'test_*.py'
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import phase2
import phase2_report

HEADER = ("store,phase,threads,run,pool,seconds,tail_s,ops,bytes,ops_per_s,mib_per_s,p50_us,"
          "p99_us,p999_us,max_us,cpu_s,applier_cpu_s,disk_read_bytes,disk_write_bytes")

FAKE_DRIVER = """#!{python}
import os, signal, sys
if sys.argv[1] == "header":
    print("{header}")
elif os.path.exists("{fail}"):
    sys.exit(1)
elif sys.argv[1] == "crash":
    print("aborting on purpose", file=sys.stderr, flush=True)
    os.kill(os.getpid(), signal.SIGABRT)
"""


def quiet(fn, *args):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return fn(*args)


def row(store, phase, threads, run, ops_per_s, seconds=10.0, pool=4):
    return (f"{store},{phase},{threads},{run},{pool},{seconds},0,100,0,{ops_per_s},0,1,2,3,4,"
            "1,0.5,0,0")


class Plan(unittest.TestCase):
    def test_ids_are_unique_and_every_dataset_is_created_before_use(self):
        for profile in phase2.PROFILES:
            jobs = phase2.build_jobs(profile)
            self.assertEqual(len(jobs), len({j.id for j in jobs}), profile)
            live = set()
            for j in jobs:
                if j.wipe_before:
                    live.add(j.dataset)
                self.assertIn(j.dataset, live, f"{profile}: {j.id}")
                if j.wipe_after:
                    live.discard(j.dataset)
            self.assertEqual(live, set(), f"{profile}: data sets left on the disks")

    def test_data_disk_is_never_planned_beyond_its_size(self):
        for profile in phase2.PROFILES:
            live = {}
            for j in phase2.build_jobs(profile):
                if j.wipe_before:
                    live[j.dataset] = j.need_gib
                self.assertLess(sum(live.values()), 58, f"{profile}: {j.id}")
                if j.wipe_after:
                    live.pop(j.dataset)

    def test_every_crash_is_followed_by_its_reopen(self):
        jobs = phase2.build_jobs("timed")
        for a, b in zip(jobs, jobs[1:]):
            if a.crash:
                self.assertEqual((b.dataset, b.args[0]), (a.dataset, "reopen"))

    def test_run_order_rotates(self):
        self.assertEqual([phase2.rotate([1, 8, 32], r)[0] for r in range(1, 7)],
                         [1, 8, 32, 1, 8, 32])

    def test_a_long_job_starts_only_at_the_beginning_of_a_window(self):
        job = phase2.Job("g", "n", [], 100)
        self.assertTrue(phase2.fits(job, {}, 120, True))
        self.assertFalse(phase2.fits(job, {}, 120, False))
        self.assertTrue(phase2.fits(job, {"g.n": 90}, 120, False))
        self.assertFalse(phase2.fits(job, {"g.n": 100}, 120, True))


class Run(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.fail = os.path.join(self.dir, "fail")
        for d in ("journal", "metadata", "data", "bin"):
            os.mkdir(os.path.join(self.dir, d))
        for tool in ("vfs_bench", "key_roll_bench"):
            path = os.path.join(self.dir, "bin", tool)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(FAKE_DRIVER.format(python=sys.executable, header=HEADER, fail=self.fail))
            os.chmod(path, 0o755)
        self.out = os.path.join(self.dir, "out")
        real = phase2.output_of
        for target, value in {
            "commit_under_test": lambda: ("c" * 40, "false", "env"),
            # The test never needs root: the fake driver drops no cache.
            "output_of": lambda cmd: "" if cmd[0] == "sudo" else real(cmd),
            "wait_until_idle": lambda *_: None,
        }.items():
            p = mock.patch.object(phase2, target, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(phase2.Stores, "free_gib", lambda _: 1000.0)
        p.start()
        self.addCleanup(p.stop)

    def run_groups(self, *groups, window="130", profile="smoke"):
        args = ["run", "--out", self.out, "--profile", profile, "--window-min", window,
                "--allow-shared-disk", "--bin-dir", os.path.join(self.dir, "bin")]
        for d in ("journal", "metadata", "data"):
            args += [f"--{d}", os.path.join(self.dir, d)]
        for g in groups:
            args += ["--group", g]
        return quiet(phase2.main, args)

    def state(self):
        return phase2.read_json(os.path.join(self.out, "state.json"))

    def test_finishes_and_does_not_repeat_done_jobs(self):
        self.assertEqual(self.run_groups("small-native", "recovery-native"), 0)
        attempts = len(self.state()["attempts"])
        self.assertEqual(attempts, 7)
        self.assertEqual(self.run_groups("small-native", "recovery-native"), 0)
        self.assertEqual(len(self.state()["attempts"]), attempts)

    def test_stops_when_the_window_is_too_short_and_resumes(self):
        self.assertEqual(self.run_groups("small-native", window="0"), phase2.EXIT_WINDOW)
        self.assertEqual(self.state()["done"], {})
        self.assertEqual(self.run_groups("small-native"), 0)

    def test_a_failed_job_stops_the_run_and_is_kept(self):
        with open(self.fail, "w", encoding="utf-8"):
            pass
        self.assertEqual(self.run_groups("small-native"), phase2.EXIT_FAILED)
        os.remove(self.fail)
        self.assertEqual(self.run_groups("small-native"), 0)
        self.assertEqual([t["result"] for t in self.state()["attempts"]], ["failed", "ok", "ok"])
        self.assertTrue(self.state()["done"]["small-native.populate.native"].endswith(".a2.csv"))

    def test_refuses_another_profile_in_the_same_directory(self):
        self.assertEqual(self.run_groups("small-native"), 0)
        with self.assertRaises(SystemExit) as e:
            self.run_groups("small-native", profile="timed")
        self.assertEqual(e.exception.code, 2)

    def test_store_directories_are_private_whatever_the_umask(self):
        root = os.path.join(self.dir, "data", "nerofs-bench")
        before = os.umask(0)
        try:
            self.assertEqual(self.run_groups("small-native"), 0)
            self.assertEqual(os.stat(root).st_mode & 0o777, 0o700)
            os.chmod(root, 0o775)
            self.assertEqual(self.run_groups("small-native"), 0)
        finally:
            os.umask(before)
        self.assertEqual(os.stat(root).st_mode & 0o777, 0o700)

    def test_never_wipes_a_directory_it_did_not_make(self):
        theirs = os.path.join(self.dir, "data", "nerofs-bench")
        os.mkdir(theirs)
        with self.assertRaises(SystemExit):
            self.run_groups("small-native")
        self.assertEqual(os.listdir(theirs), [])

    def test_busy_cores_sees_only_what_runs_now(self):
        with subprocess.Popen([sys.executable, "-c", "while True: pass"]) as other:
            try:
                self.assertGreater(phase2.busy_cores(0.5), 0.5)
            finally:
                other.kill()

    def test_a_hanging_job_is_stopped(self):
        out, err = os.path.join(self.dir, "o"), os.path.join(self.dir, "e")
        self.assertIsNone(phase2.run_process(["sleep", "60"], out, err, 0.2))


class Report(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def result(self, name, jobs, publishable=True):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.join(path, "jobs"))
        done = {}
        for job, rows in jobs.items():
            done[job] = job + ".a1.csv"
            with open(os.path.join(path, "jobs", done[job]), "w", encoding="utf-8") as fh:
                fh.write("\n".join(rows) + "\n")
        with open(os.path.join(path, "header.csv"), "w", encoding="utf-8") as fh:
            fh.write(HEADER + "\n")
        meta = {"profile": "timed", "publishable": publishable, "time_limited": True,
                "settings": phase2.PROFILES["timed"], "platform": "vm",
                "nerofs_commit": "c" * 40, "nerofs_tree_dirty": "false"}
        for file, obj in (("meta.json", meta), ("state.json", {"done": done, "attempts": []})):
            with open(os.path.join(path, file), "w", encoding="utf-8") as fh:
                json.dump(obj, fh)
        return path

    def good(self, enc=90.0, engine=1.0, replay=5.0, roll=2.0, runs=6):
        jobs = {}
        for r in range(1, runs + 1):
            for store, ops in (("object-plain", 100.0), ("object-enc", enc)):
                jobs[f"small-object.run{r}.{store}"] = [
                    row(store, ph, t, r, ops) for ph in ("create", "stat") for t in (1, 8, 32)]
            for store in phase2.STORES:
                for kind in ("data", "meta"):
                    jobs[f"recovery.reopen{r}.{kind}.{store}"] = [
                        row(store, f"open-metadata-{kind}", 1, r, 1, engine),
                        row(store, f"open-data-{kind}", 1, r, 1, 1.0),
                        row(store, f"open-vfs-{kind}", 1, r, 1, replay)]
        for holder in ("local", "openbao"):
            group = "key-roll" if holder == "local" else "key-roll-openbao"
            jobs[f"{group}.{holder}"] = [
                "holder,domains,run,seconds,rewrapped_keys,destroy_confirmed"] + [
                f"{holder},4096,{r},{roll},4096,true" for r in range(1, runs + 1)]
        return jobs

    def verdicts(self, path, baseline=None):
        text, ok = phase2_report.report(path, baseline)
        table = text.split("## Thresholds")[1].split("##")[0]
        return ok, [ln.rsplit("|", 2)[1].strip() for ln in table.splitlines()
                    if ln.startswith("| T-")], text

    def test_all_thresholds_pass(self):
        ok, verdicts, text = self.verdicts(self.result("a", self.good()))
        self.assertTrue(ok, text)
        self.assertEqual(verdicts, ["pass"] * 20)
        self.assertIn("Time-limited run", text)

    def test_each_threshold_can_fail(self):
        for i, (bad, count) in enumerate((({"enc": 84.0}, 6), ({"engine": 10.5}, 6),
                                          ({"replay": 29.0}, 6), ({"roll": 5.1}, 2))):
            ok, verdicts, text = self.verdicts(self.result(f"b{i}", self.good(**bad)))
            self.assertFalse(ok)
            self.assertEqual(verdicts.count("FAIL"), count, text)

    def test_no_verdict_without_enough_runs_or_from_a_smoke_run(self):
        few = self.result("few", self.good(runs=4))
        smoke = self.result("smoke", self.good(), publishable=False)
        for path in (few, smoke):
            ok, verdicts, _ = self.verdicts(path)
            self.assertFalse(ok)
            self.assertEqual(set(verdicts), {"no verdict"})

    def test_missing_measurements_are_not_a_pass(self):
        jobs = {k: v for k, v in self.good().items() if not k.startswith("key-roll")}
        ok, _, text = self.verdicts(self.result("m", jobs))
        self.assertFalse(ok)
        self.assertIn("not measured", text)

    def test_regression_against_a_baseline(self):
        old = self.result("old", self.good())
        slower = {k: [ln.replace(",100.0,0,1,2", ",89.0,0,1,2") for ln in v]
                  for k, v in self.good().items()}
        ok, _, text = self.verdicts(self.result("new", slower), old)
        self.assertFalse(ok)
        self.assertIn("| T-B6 | small-object object-plain create 1 4 | -11.0% | 6 | FAIL |", text)

    def test_paced_writes_show_the_longest_pause_and_are_no_regression(self):
        def paced(name, max_us):
            line = row("object-enc", "paced-write-during-gc", 1, 1, 50.0 / max_us)
            jobs = self.good() | {"gc.run1.object-enc": [line.replace(",1,2,3,4,",
                                                                     f",1,2,3,{max_us},")]}
            return self.result(name, jobs)
        old, new = paced("p1", 10), paced("p2", 2_500_000)
        ok, _, text = self.verdicts(new, old)
        self.assertTrue(ok, text)
        self.assertIn("| 2,500,000 |", text)

    def test_a_malformed_row_is_an_error(self):
        path = self.result("x", {"small-object.run1.object-plain": ["object-plain,stat,1"]})
        with self.assertRaises(ValueError):
            phase2_report.report(path, None)


if __name__ == "__main__":
    unittest.main()
