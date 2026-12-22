# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Turns the raw rows of `phase2.py` into Markdown tables and threshold verdicts (WP-2.6).

Usage: python3 -I tools/bench/phase2_report.py RESULT_DIR [--baseline RESULT_DIR]

Every number comes from the raw files of finished jobs; nothing is estimated and a missing value is
printed as n/a. Thresholds: PHASE-2-PLAN.md section 3 (T-B4, T-B5, T-B7; T-B6 with --baseline).
A verdict needs at least 5 runs of a run that may be published; otherwise it reads "no verdict".
Exit code: 0 if every threshold passes, 1 otherwise.
"""
import argparse
import csv
import json
import os
import statistics
import sys

MIN_RUNS = 5
T_B4_RATIO = 0.85
T_B5_ENGINE_S = 10.0
T_B5_TOTAL_S = 30.0
T_B6_LOSS = 0.10
T_B7_S = 5.0
T_B7_DOMAINS = 4096
MIB = 1024 * 1024
OPEN_LAYERS = ("open-metadata", "open-data", "open-vfs")
# Values that name a configuration, not a measurement.
TEXT = ("store", "phase", "holder", "destroy_confirmed")


def load(path):
    with open(os.path.join(path, "meta.json"), encoding="utf-8") as fh:
        meta = json.load(fh)
    with open(os.path.join(path, "state.json"), encoding="utf-8") as fh:
        state = json.load(fh)
    with open(os.path.join(path, "header.csv"), encoding="utf-8") as fh:
        header = fh.readline().strip().split(",")
    rows, rolls = [], []
    for job, name in sorted(state["done"].items()):
        with open(os.path.join(path, "jobs", name), encoding="utf-8", newline="") as fh:
            if job.split(".")[0].startswith("key-roll"):
                raw = list(csv.DictReader(fh))
                target = rolls
            else:
                raw = []
                for values in csv.reader(fh):
                    if len(values) != len(header):
                        raise ValueError(f"{name}: {len(values)} columns, expected {len(header)}")
                    raw.append(dict(zip(header, values)))
                target = rows
        for r in raw:
            r = {k: v if k in TEXT else float(v) for k, v in r.items()}
            r["job"] = job
            r["group"] = job.split(".")[0]
            target.append(r)
    failed = [t for t in state["attempts"] if t["result"] != "ok"]
    return meta, rows, rolls, failed


def grouped(rows):
    """(group, store, phase, threads, pool) -> rows. Crash jobs open an unmeasured clean store."""
    out = {}
    for r in rows:
        key = (r["group"], r["store"], r["phase"], int(r["threads"]), int(r["pool"]))
        out.setdefault(key, []).append(r)
    return out


def median(rows, value):
    vals = [value(r) for r in rows]
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def fmt(v, digits=1):
    return "n/a" if v is None else f"{v:,.{digits}f}"


def sustained(r):
    total = r["seconds"] + r["tail_s"]
    return r["ops"] / total if total > 0 else None


def per(r, num, den, scale=1.0):
    return r[num] * scale / r[den] if r[den] > 0 else None


def result_tables(rows, out):
    out.append("## Phases (median over runs)\n")
    out.append("`sustained` counts the time until everything is applied and checkpointed. "
               "`disk w/B` is bytes the process wrote to disk per byte of file data written "
               "(journal, metadata and data together). `max us` is the slowest of all runs.\n")
    out.append("| group | store | phase | threads | pool | runs | ops/s | min | max | sustained "
               "ops/s | MiB/s | p50 us | p99 us | p99.9 us | max us | CPU us/op | applier CPU us/op "
               "| disk w/B |")
    out.append("|---|---|---|" + "---:|" * 15)
    for key, g in sorted(grouped(rows).items()):
        if key[2].startswith("open-"):
            continue
        ops = [r["ops_per_s"] for r in g]
        # Only phases that write file data have a meaningful ratio.
        writes = not key[2].startswith("paced-") and any(w in key[2] for w in ("create", "write", "prepare"))
        amp = median(g, lambda r: per(r, "disk_write_bytes", "bytes")) if writes else None
        cells = [str(k) for k in key] + [
            str(len(g)), fmt(statistics.median(ops)), fmt(min(ops)), fmt(max(ops)),
            fmt(median(g, sustained)),
            fmt(median(g, lambda r: r["mib_per_s"] if r["bytes"] > 0 else None)),
            fmt(median(g, lambda r: r["p50_us"]), 0), fmt(median(g, lambda r: r["p99_us"]), 0),
            fmt(median(g, lambda r: r["p999_us"]), 0), fmt(max(r["max_us"] for r in g), 0),
            fmt(median(g, lambda r: per(r, "cpu_s", "ops", 1e6))),
            fmt(median(g, lambda r: per(r, "applier_cpu_s", "ops", 1e6))), fmt(amp, 2)]
        out.append("| " + " | ".join(cells) + " |")
    out.append("")


def recoveries(rows):
    """(store, crash kind) -> list of (engine seconds, total seconds), one per reopen job."""
    jobs = {}
    for r in rows:
        name = r["job"].split(".")[1]
        if name.startswith("reopen") and r["phase"].startswith("open-"):
            layer, kind = r["phase"].rsplit("-", 1)
            jobs.setdefault((r["store"], kind, r["job"]), {})[layer] = r["seconds"]
    out = {}
    for (store, kind, job), layers in sorted(jobs.items()):
        if set(layers) != set(OPEN_LAYERS):
            raise ValueError(f"{job}: incomplete open rows")
        out.setdefault((store, kind), []).append((layers["open-metadata"], sum(layers.values())))
    return out


class Verdicts:
    def __init__(self, publishable):
        self.publishable = publishable
        self.rows = []

    def add(self, threshold, what, measured, runs, ok):
        if runs < MIN_RUNS or not self.publishable:
            verdict = "no verdict"
        else:
            verdict = "pass" if ok else "FAIL"
        self.rows.append((threshold, what, measured, runs, verdict))

    def missing(self, threshold, what):
        self.rows.append((threshold, what, "not measured", 0, "no verdict"))

    def passed(self):
        return all(r[4] == "pass" for r in self.rows)


def check_thresholds(meta, rows, rolls, v):
    by = grouped(rows)

    def pick(store, phases, threads):
        for (group, s, phase, t, _), g in by.items():
            if group == "small-object" and s == store and phase in phases and t == threads:
                return g
        return None

    for what, phases in (("create", ("create", "create-all")), ("lookup", ("stat",))):
        for t in (1, 8, 32):
            # The timed profile also has one create-all row at 32 threads, from the populate job;
            # the repeated `create` phase is the measurement there.
            wanted = phases[:1] if meta["profile"] != "full" else phases[-1:]
            plain, enc = pick("object-plain", wanted, t), pick("object-enc", wanted, t)
            name = f"encrypted / plain {what}, {t} threads, >= {T_B4_RATIO}"
            if not plain or not enc:
                v.missing("T-B4", name)
                continue
            base = median(plain, lambda r: r["ops_per_s"])
            ratio = median(enc, lambda r: r["ops_per_s"]) / base if base else 0.0
            v.add("T-B4", name, f"{ratio:.3f}", min(len(plain), len(enc)), ratio >= T_B4_RATIO)

    rec = recoveries(rows)
    for store in ("native", "object-plain", "object-enc"):
        for kind in ("data", "meta"):
            times = rec.get((store, kind))
            label = f"{store}, {kind} interval"
            if not times:
                v.missing("T-B5", label)
                continue
            # The slowest run decides: a restart that is sometimes too slow is too slow.
            engine, total = max(t[0] for t in times), max(t[1] for t in times)
            v.add("T-B5", f"{label}: engine open <= {T_B5_ENGINE_S:.0f} s (slowest)",
                  f"{engine:.2f} s", len(times), engine <= T_B5_ENGINE_S)
            v.add("T-B5", f"{label}: open and replay <= {T_B5_TOTAL_S:.0f} s (slowest)",
                  f"{total:.2f} s", len(times), total <= T_B5_TOTAL_S)

    for holder in ("local", "openbao"):
        mine = [r["seconds"] for r in rolls
                if r["holder"] == holder and r["domains"] == T_B7_DOMAINS]
        name = f"roll with {T_B7_DOMAINS} domains, {holder} holder <= {T_B7_S:.0f} s (slowest)"
        if mine:
            v.add("T-B7", name, f"{max(mine):.2f} s", len(mine), max(mine) <= T_B7_S)
        else:
            v.missing("T-B7", name)


def check_regressions(meta, rows, baseline, v):
    old_meta, old_rows, _, _ = load(baseline)
    if old_meta["settings"] != meta["settings"] or old_meta["profile"] != meta["profile"]:
        raise ValueError("--baseline was measured with another profile or other settings")
    old = grouped(old_rows)
    for key, g in sorted(grouped(rows).items()):
        # Paced writes have a fixed rate, their latency is the result; a crash fill is only set-up.
        if key[2].startswith(("open-", "paced-", "crash-fill-")) or key not in old:
            continue
        before = median(old[key], lambda r: r["ops_per_s"])
        now = median(g, lambda r: r["ops_per_s"])
        if not before:
            continue
        change = now / before - 1
        v.add("T-B6", " ".join(str(k) for k in key), f"{change:+.1%}",
              min(len(g), len(old[key])), change >= -T_B6_LOSS)


def report(path, baseline):
    meta, rows, rolls, failed = load(path)
    out = ["# Phase 2 baseline (raw-data summary)\n"]
    out.append(f"Commit `{meta['nerofs_commit']}` (dirty: {meta['nerofs_tree_dirty']}), profile "
               f"`{meta['profile']}`, {meta['platform']}.\n")
    if meta["time_limited"]:
        out.append(f"**Time-limited run:** the small-file phases run for "
                   f"{meta['settings']['secs']} s each on a data set of "
                   f"{meta['settings']['files']:,} files; they do not visit every file, as T-B1 "
                   "in the accepted plan does. `create`, `rename` and `delete` work on extra "
                   "files made for the phase.\n")
    if not meta["publishable"]:
        out.append("**Not publishable:** smoke profile, unclean tree or shared disk. These "
                   "numbers only show that the harness works.\n")
    v = Verdicts(meta["publishable"])
    check_thresholds(meta, rows, rolls, v)
    if baseline:
        check_regressions(meta, rows, baseline, v)
    out.append("## Thresholds\n")
    out.append("| threshold | what | measured | runs | verdict |")
    out.append("|---|---|---:|---:|---|")
    out.extend("| " + " | ".join(str(c) for c in r) + " |" for r in v.rows)
    out.append("")
    result_tables(rows, out)
    if failed:
        out.append("## Attempts that did not count\n")
        out.extend(f"- {t['id']}: {t['result']} (exit code {t['exit_code']}, `{t['file']}`)"
                   for t in failed)
        out.append("")
    return "\n".join(out), v.passed()


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("result")
    ap.add_argument("--baseline")
    a = ap.parse_args(argv)
    text, ok = report(a.result, a.baseline)
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
