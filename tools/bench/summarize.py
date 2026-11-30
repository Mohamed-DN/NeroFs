# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Turn benchmark result directories into Markdown tables.

Usage: python3 -I tools/bench/summarize.py RESULT_DIR_OR_PARENT...

Every number is read from meta.json and fio.json inside a result directory; nothing is estimated.
A value the raw file does not contain is printed as n/a. A directory whose tool exit code is not 0
or whose raw file is missing is listed as FAILED and never contributes numbers.
"""
import json
import os
import statistics
import sys


def find_results(paths):
    found = []
    for p in paths:
        if os.path.isfile(os.path.join(p, "meta.json")):
            found.append(p)
            continue
        if os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                sub = os.path.join(p, name)
                if os.path.isfile(os.path.join(sub, "meta.json")):
                    found.append(sub)
    return found


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def dig(obj, *keys):
    for k in keys:
        if not isinstance(obj, dict) or k not in obj:
            return None
        obj = obj[k]
    return obj


def pct_us(block, key):
    """Latency percentile in microseconds from a fio lat block (values are ns)."""
    v = dig(block, "clat_ns", "percentile", key)
    return None if v is None else v / 1000.0


def sync_pct_us(job, key):
    """fsync/fdatasync latency percentile in microseconds (a job-level block in fio output)."""
    v = dig(job, "sync", "lat_ns", "percentile", key)
    return None if v is None else v / 1000.0


def fio_row(result_dir, meta):
    fio_path = os.path.join(result_dir, "fio.json")
    if meta.get("tool_exit_code") != 0 or not os.path.isfile(fio_path):
        return None
    data = load(fio_path)
    jobs = data.get("jobs") or []
    if not jobs:
        return None
    job = jobs[0]
    side = None
    for name in ("write", "read"):
        blk = job.get(name) or {}
        if blk.get("io_bytes", 0) > 0:
            side = (name, blk)
            break
    if side is None:
        return None
    name, blk = side
    bw = blk.get("bw_bytes")
    return {
        "dir": os.path.basename(result_dir.rstrip("/\\")),
        "scenario": meta.get("scenario"),
        "dir_kind": name,
        "iops": blk.get("iops"),
        "mib_s": None if bw is None else bw / 1048576.0,
        "p50": pct_us(blk, "50.000000"),
        "p99": pct_us(blk, "99.000000"),
        "p999": pct_us(blk, "99.900000"),
        "sync_p99": sync_pct_us(job, "99.000000"),
        "fstype": meta.get("target_fstype") or "n/a",
        "runtime": None if job.get("job_runtime") is None else job["job_runtime"] / 1000.0,
        "runtime_req": meta.get("runtime_requested_s"),
        "kernel_rel": (meta.get("kernel") or "n/a").split()[1:2] or ["n/a"],
        "commit": (meta.get("nerofs_commit") or "")[:12] or "n/a",
        "dirty": meta.get("nerofs_tree_dirty") or "n/a",
        "kernel": meta.get("kernel") or "n/a",
    }


def fmt(v, digits=1):
    if v is None:
        return "n/a"
    return f"{v:.{digits}f}"


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    dirs = find_results(argv[1:])
    if not dirs:
        print("summarize: no result directories found", file=sys.stderr)
        return 1
    rows, failed = [], []
    for d in dirs:
        try:
            meta = load(os.path.join(d, "meta.json"))
            if meta.get("tool") != "fio":
                failed.append((d, "tool " + str(meta.get("tool")) + " not summarised"))
                continue
            row = fio_row(d, meta)
        except (ValueError, OSError, KeyError, TypeError, AttributeError, IndexError) as exc:
            failed.append((d, "unreadable result: " + type(exc).__name__))
            continue
        if row is None:
            failed.append((d, "FAILED or no raw fio output"))
        else:
            rows.append(row)
    print("## Runs\n")
    print("| result | scenario | op | IOPS | MiB/s | clat p50 (us) | clat p99 (us) | clat p99.9 (us) | fsync p99 (us) | fs | measured runtime (s) | commit |")
    print("|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---|")
    for r in rows:
        print(
            f"| {r['dir']} | {r['scenario']} | {r['dir_kind']} | {fmt(r['iops'], 0)} | {fmt(r['mib_s'])} "
            f"| {fmt(r['p50'])} | {fmt(r['p99'])} | {fmt(r['p999'])} | {fmt(r['sync_p99'])} "
            f"| {r['fstype']} | {fmt(r['runtime'])} | {r['commit']} |"
        )

    groups = {}
    for r in rows:
        key = (r["scenario"], r["fstype"], r["kernel_rel"][0], r["runtime_req"], r["commit"])
        groups.setdefault(key, []).append(r)
    print("\n## Per configuration (median and spread over runs)\n")
    print("Runs are grouped by scenario, filesystem, kernel, requested runtime and commit.\n")
    print("| scenario | fs | kernel | runtime (s) | commit | runs | IOPS median | IOPS min | IOPS max | MiB/s median | clat p99 median (us) |")
    print("|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|")
    for key in sorted(groups, key=lambda k: tuple(str(x) for x in k)):
        g = groups[key]
        iops = [r["iops"] for r in g if r["iops"] is not None]
        mibs = [r["mib_s"] for r in g if r["mib_s"] is not None]
        p99 = [r["p99"] for r in g if r["p99"] is not None]
        med = lambda xs, dg=1: fmt(statistics.median(xs), dg) if xs else "n/a"  # noqa: E731
        print(
            f"| {key[0]} | {key[1]} | {key[2]} | {key[3]} | {key[4]} | {len(g)} | {med(iops, 0)} "
            f"| {fmt(min(iops), 0) if iops else 'n/a'} | {fmt(max(iops), 0) if iops else 'n/a'} "
            f"| {med(mibs)} | {med(p99)} |"
            )
    if any(len(g) < 5 for g in groups.values()):
        print("\nNote: fewer than 5 runs for some scenarios; BENCHMARK_STRATEGY.md section 1 requires at least 5 before publishing.")

    if failed:
        print("\n## Not summarised\n")
        for d, why in failed:
            print("- " + os.path.basename(d.rstrip("/\\")) + ": " + why)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
