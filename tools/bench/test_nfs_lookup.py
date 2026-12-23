# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Tests of the rule and the report of nfs_lookup.py, with made-up rows.

Usage: python3 -m unittest discover -s tools/bench -p 'test_*.py'
"""
import math
import os
import tempfile
import unittest

import nfs_lookup


def rows(ratios, plain=1000.0):
    out = []
    for n, ratio in enumerate(ratios, 1):
        for t, s in nfs_lookup.round_order(n):
            ops = plain * n * (ratio if s == "object-enc" else 1)
            out.append({"round": n, "store": s, "threads": t, "ops": int(ops), "seconds": 1.0,
                        "ops_per_s": ops, "p50_us": 1.0, "p99_us": 2.0, "max_us": 3.0,
                        "server_cpu_us_per_op": 4.0, "steal_s": 0.0,
                        "context_switches": 5})
    return out


def meta(publishable=True):
    return {"nerofs_commit": "abc", "network": "loopback", "publishable": publishable,
            "server_commit": "abc", "server_sha256": "00", "server_cpus": [0], "client_cpus": [1],
            "settings": nfs_lookup.SETTINGS}


class Rule(unittest.TestCase):
    def test_the_interval_keeps_its_confidence(self):
        for n in nfs_lookup.LOOKS:
            k = nfs_lookup.rank(n)
            outside = 2 * sum(math.comb(n, i) for i in range(k)) / 2**n
            self.assertGreater(k, 0)
            self.assertLessEqual(outside, 1 - nfs_lookup.CONFIDENCE)
            # One rank further in would promise too much.
            self.assertGreater(outside + 2 * math.comb(n, k) / 2**n, 1 - nfs_lookup.CONFIDENCE)
        self.assertEqual(nfs_lookup.rank(2), 0)

    def test_clear_results_end_at_the_first_look(self):
        self.assertEqual(nfs_lookup.judge([0.9] * 12)[:2], ("pass", 12))
        self.assertEqual(nfs_lookup.judge([0.8] * 12)[:2], ("FAIL", 12))
        self.assertEqual(nfs_lookup.judge([0.9] * 11)[0], None)

    def test_the_first_look_that_decides_is_final(self):
        self.assertEqual(nfs_lookup.judge([0.9] * 12 + [0.1] * 28)[:2], ("pass", 12))

    def test_a_result_around_the_target_is_never_a_pass(self):
        mixed = [0.80, 0.90] * 20
        self.assertEqual(nfs_lookup.judge(mixed[:12])[0], None)
        self.assertEqual(nfs_lookup.judge(mixed)[:2], ("undecided", 40))

    def test_one_outlier_does_not_decide(self):
        self.assertEqual(nfs_lookup.judge([0.9] * 11 + [0.1])[0], "pass")


class Files(unittest.TestCase):
    def test_rows_survive_saving(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "rounds.csv")
            nfs_lookup.save_rows(path, rows([0.9, 0.8]))
            self.assertEqual(nfs_lookup.load_rows(path), rows([0.9, 0.8]))


class Order(unittest.TestCase):
    def test_every_round_measures_everything_and_the_order_is_balanced(self):
        first = {t: 0 for t in nfs_lookup.THREADS}
        for n in range(1, 13):
            steps = nfs_lookup.round_order(n)
            self.assertEqual(len(set(steps)), 6)
            for t in first:
                first[t] += next(s for u, s in steps if u == t) == "object-plain"
        self.assertEqual(set(first.values()), {6})


class Report(unittest.TestCase):
    def test_ratios_are_taken_inside_a_round(self):
        # Every round is faster than the one before; the ratio does not move.
        for ratios in nfs_lookup.ratios_of(rows([0.9] * 12)).values():
            self.assertEqual([round(r, 6) for r in ratios], [0.9] * 12)

    def test_verdicts(self):
        text, passed = nfs_lookup.report(meta(), rows([0.9] * 12))
        self.assertTrue(passed)
        self.assertIn("| 32 | 0.900 | 0.900 to 0.900 | 1.000 | 12 | pass |", text)
        self.assertFalse(nfs_lookup.report(meta(), rows([0.8] * 12))[1])

    def test_a_run_that_is_not_publishable_has_no_verdict(self):
        text, passed = nfs_lookup.report(meta(publishable=False), rows([0.9] * 12))
        self.assertFalse(passed)
        self.assertNotIn("| pass |", "\n".join(text))

    def test_an_unfinished_run_has_no_verdict(self):
        self.assertFalse(nfs_lookup.report(meta(), rows([0.9] * 3))[1])


if __name__ == "__main__":
    unittest.main()
