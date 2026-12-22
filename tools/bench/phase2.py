# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Runs the Phase 2 baseline benchmark (WP-2.6) in resumable pieces that fit a lab window.

Usage:
  python3 -I tools/bench/phase2.py plan [--profile P] [--group G]... [--window-min M]
  python3 -I tools/bench/phase2.py run --out DIR [--profile P] [--group G]... [--window-min M]
      [--journal DIR] [--metadata DIR] [--data DIR] [--bin-dir DIR]

Profiles: `timed` (each phase is time-boxed; the provisional choice of WP-2.6), `full` (T-B1 as
written in PHASE-2-PLAN.md section 3) and `smoke` (tiny, checks the harness, never publishable).

`run` starts the next job only if it is expected to end inside the window, and stops with exit
code 10 when it is not; the same command with the same --out continues in the next window. Every
finished job keeps its raw rows; failed and interrupted attempts are kept too and never count.
Exit codes: 0 all jobs done, 2 usage or refused start, 4 a job failed, 10 window over.

The three store directories get a sub-directory `nerofs-bench`, the only place that is written to
and wiped. Dropping the page cache needs passwordless sudo.
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time

OBJECT_STORES = ["object-plain", "object-enc"]
STORES = ["native"] + OBJECT_STORES
THREADS = [1, 8, 32]
MARKER = ".nerofs-bench"
CRASH_NOTE = "aborting on purpose"
EXIT_FAILED, EXIT_WINDOW = 4, 10

# Only for estimates: journal syncs per second of the lab's journal disk, one writer, measured on
# 2026-12-20 (plan/phase-2/reports/mini-beta-evidence.md section 6.2).
SYNCS_PER_S = 579.0

PROFILES = {
    "timed": {"files": 1_000_000, "dirs": 10_000, "size_mib": 16384, "secs": 30, "runs": 6,
              "drain_mib": 4096, "gc_mib": 2048, "domains": 4096},
    "full": {"files": 1_000_000, "dirs": 10_000, "size_mib": 16384, "secs": 30, "runs": 6,
             "drain_mib": 4096, "gc_mib": 2048, "domains": 4096},
    "smoke": {"files": 20_000, "dirs": 200, "size_mib": 1024, "secs": 3, "runs": 1,
              "drain_mib": 128, "gc_mib": 256, "domains": 64},
}
# A 4 KiB write into the object plane rewrites the whole chunk it lands in when the data is carved
# (by code reading), so the count is bounded to keep the 64 GiB data disk from filling up.
OBJECT_RAND_WRITE_OPS = 1024

# Lab servers of two groups (values are secrets: never recorded).
LAB_ENV = {
    "drain": ["NEROFS_LAB_S3_ENDPOINT", "NEROFS_LAB_S3_BUCKET", "NEROFS_LAB_S3_ACCESS_KEY",
              "NEROFS_LAB_S3_SECRET_KEY"],
    "key-roll-openbao": ["NEROFS_LAB_BAO_ADDR", "NEROFS_LAB_BAO_TOKEN"],
}


def rotate(items, run):
    """Another starting point per run, so no variant always follows the same one."""
    k = (run - 1) % len(items)
    return items[k:] + items[:k]


class Job:
    """One driver process. `est_s` is a planning guess, not a measurement."""

    def __init__(self, group, name, args, est_s, dataset=None, wipe_before=False,
                 wipe_after=False, crash=False, tool="vfs_bench", need_gib=0, kind=None):
        self.id = f"{group}.{name}"
        self.group = group
        self.kind = f"{group}.{kind or name}"
        self.args = args
        self.est_s = est_s
        self.dataset = dataset
        self.wipe_before = wipe_before
        self.wipe_after = wipe_after
        self.crash = crash
        self.tool = tool
        self.need_gib = need_gib


def build_jobs(profile):
    """All jobs of a profile, in the order they run."""
    p = PROFILES[profile]
    runs = range(1, p["runs"] + 1)
    secs = p["secs"]
    small = ["--files", p["files"], "--dirs", p["dirs"]]
    small_gib = p["files"] * 19.6 / 1024 / 1024
    large_gib = p["size_mib"] / 1024
    # Object plane: every open reads all packs.
    open_s = {s: 5 + (small_gib * 3 if s != "native" else 0) for s in STORES}
    # Files per second until all is applied, rounded down from the lab trial of d08bbda.
    populate_s = {s: 60 + p["files"] / (900 if s == "native" else 2000) for s in STORES}
    jobs = []

    def add(*a, **k):
        jobs.append(Job(*a, **k))

    def small_dataset(group, stores, tier):
        for s in stores:
            add(group, f"populate.{s}", ["small-populate", "--store", s, "--threads", 32,
                "--tier-gib", tier] + small, populate_s[s], dataset=f"small-{s}", wipe_before=True,
                need_gib=small_gib * 1.15, kind="populate")
        for r in runs:
            threads = ",".join(str(t) for t in rotate(THREADS, r))
            for s in rotate(stores, r):
                add(group, f"run{r}.{s}", ["small-run", "--store", s, "--run", r, "--threads",
                    threads, "--secs", secs, "--tier-gib", tier] + small,
                    3 * 6 * (secs + 5) + open_s[s], dataset=f"small-{s}", kind=f"run.{s}")

    def small_full(group, stores):
        for r in runs:
            for t in rotate(THREADS, r):
                for s in rotate(stores, r):
                    syncs = p["dirs"] + 3.1 * p["files"]
                    add(group, f"run{r}.t{t}.{s}", ["small-full", "--store", s, "--run", r,
                        "--threads", t] + small, syncs / (SYNCS_PER_S * t) + 600,
                        dataset=f"small-{s}", wipe_before=True, wipe_after=True,
                        need_gib=small_gib * 1.15, kind=f"run.t{t}.{s}")

    def recovery(group, stores, tier, populate):
        if populate:
            for s in stores:
                add(group, f"populate.{s}", ["small-populate", "--store", s, "--threads", 32,
                    "--tier-gib", tier] + small, populate_s[s], dataset=f"small-{s}",
                    wipe_before=True, need_gib=small_gib * 1.15, kind="populate")
        for r in runs:
            for s in rotate(stores, r):
                for kind in ("data", "meta"):
                    base = ["--store", s, "--run", r, "--kind", kind, "--tier-gib", tier] + small
                    add(group, f"crash{r}.{kind}.{s}", ["crash", "--secs", secs] + base,
                        open_s[s] + secs + 20, dataset=f"small-{s}", crash=True,
                        kind=f"crash.{s}")
                    add(group, f"reopen{r}.{kind}.{s}", ["reopen"] + base,
                        open_s[s] + 45, dataset=f"small-{s}", kind=f"reopen.{s}")
        for s in stores:
            add(group, f"delete.{s}", ["small-delete", "--store", s, "--threads", 32,
                "--tier-gib", tier] + small, populate_s[s] / 2 + open_s[s], dataset=f"small-{s}",
                wipe_after=True, kind="delete")

    # Both object stores live side by side, so T-B4 compares runs that follow each other.
    if profile == "full":
        small_full("small-object", OBJECT_STORES)
        recovery("recovery-object", OBJECT_STORES, 27, populate=True)
        small_full("small-native", ["native"])
        recovery("recovery-native", ["native"], 27, populate=True)
    else:
        small_dataset("small-object", OBJECT_STORES, 27)
        recovery("recovery-object", OBJECT_STORES, 27, populate=False)
        small_dataset("small-native", ["native"], 27)
        recovery("recovery-native", ["native"], 27, populate=False)

    for s in STORES:
        group = f"large-{s}"
        size = ["--store", s, "--size-mib", p["size_mib"], "--tier-gib", 52]
        cap = [] if s == "native" else ["--max-ops", OBJECT_RAND_WRITE_OPS]
        add(group, "prepare", ["large-prepare"] + size, 30 + p["size_mib"] / 60,
            dataset=group, wipe_before=True,
            need_gib=large_gib * (1.1 if s == "native" else 3))
        for r in runs:
            threads = ",".join(str(t) for t in rotate(THREADS, r))
            add(group, f"run{r}", ["large-run", "--run", r, "--threads", threads, "--secs", secs]
                + size + cap, 9 * (secs + 12) + (5 if s == "native" else 5 + large_gib * 3),
                dataset=group, kind="run", wipe_after=s != "native" and r == p["runs"])
        # B-P2-14: size of the blocking pool. Pool 4 (the default) is measured again here, next to
        # the others, so the comparison does not span two windows. Half the time per phase: it
        # picks a tuning value and is not part of the baseline.
        pools = [4, 8, 16] if s == "native" else []
        for r in runs if pools else ():
            for n in rotate(pools, r):
                add("pool", f"run{r}.pool{n}", ["large-run", "--store", "native", "--size-mib",
                    p["size_mib"], "--run", r, "--threads", "8,32", "--secs", (secs + 1) // 2,
                    "--pool", n], 7 * (secs / 2 + 12) + 5, dataset="large-native", kind="run",
                    wipe_after=r == p["runs"] and n == rotate(pools, r)[-1])

    # Writers wait while a garbage-collection pass runs: how long.
    for r in runs:
        for s in rotate(OBJECT_STORES, r):
            add("gc", f"run{r}.{s}", ["gc", "--store", s, "--run", r, "--size-mib", p["gc_mib"],
                "--tier-gib", 52], 30 + p["gc_mib"] / 30, dataset=f"gc-{s}", wipe_before=True,
                wipe_after=True, need_gib=p["gc_mib"] / 1024 * 3, kind="run")
    for r in runs:
        for s in rotate(OBJECT_STORES, r):
            add("drain", f"run{r}.{s}", ["drain", "--store", s, "--run", r, "--size-mib",
                p["drain_mib"], "--tier-gib", 52], 30 + p["drain_mib"] / 30, dataset=f"drain-{s}",
                wipe_before=True, wipe_after=True, need_gib=p["drain_mib"] / 1024 * 1.5,
                kind="run")
    # Two groups: the sealed file needs no server.
    for group, holder in (("key-roll", "local"), ("key-roll-openbao", "openbao")):
        add(group, holder, [holder, p["domains"], p["runs"]], 30 + p["domains"] * 0.1,
            dataset=f"keys-{holder}", tool="key_roll_bench", wipe_before=True, wipe_after=True)
    return jobs


def groups_of(jobs):
    out = []
    for j in jobs:
        if j.group not in out:
            out.append(j.group)
    return out


def select(jobs, groups):
    known = groups_of(jobs)
    for g in groups or []:
        if g not in known:
            raise SystemExit(f"phase2: unknown group {g}; known: {' '.join(known)}")
    chosen = [j for j in jobs if not groups or j.group in groups]
    if groups:
        # The pool group measures the file large-native prepared; recovery likewise.
        have = {j.dataset for j in chosen if j.wipe_before}
        missing = {j.dataset for j in chosen} - have
        if missing:
            print(f"phase2: note: {', '.join(sorted(missing))} must exist from an earlier group",
                  file=sys.stderr)
    return chosen


# --- plan ------------------------------------------------------------------------------------


def pack(jobs, window_s):
    """Windows needed when each job runs for its estimate; a job longer than a window gets one."""
    windows, used = 0, window_s
    for j in jobs:
        if used + j.est_s > window_s:
            windows, used = windows + 1, 0
        used += j.est_s
    return windows


def cmd_plan(a):
    jobs = select(build_jobs(a.profile), a.group)
    print(f"profile {a.profile}: planning guesses, not measurements\n")
    print("| group | jobs | estimated minutes |")
    print("|---|---:|---:|")
    for g in groups_of(jobs):
        mine = [j for j in jobs if j.group == g]
        print(f"| {g} | {len(mine)} | {sum(j.est_s for j in mine) / 60:.0f} |")
    total = sum(j.est_s for j in jobs)
    print(f"| total | {len(jobs)} | {total / 60:.0f} |")
    print(f"\n{total / 3600:.1f} h of measuring, {pack(jobs, a.window_min * 60)} windows of "
          f"{a.window_min} min")
    longest = max(jobs, key=lambda j: j.est_s)
    if longest.est_s > a.window_min * 60:
        print(f"WARNING: {longest.id} alone needs {longest.est_s / 60:.0f} min: more than a window")
    return 0


# --- run -------------------------------------------------------------------------------------


def refuse(why):
    print(f"phase2: {why}", file=sys.stderr)
    raise SystemExit(2)


def utc(fmt="%Y-%m-%dT%H:%M:%SZ"):
    return datetime.datetime.now(datetime.timezone.utc).strftime(fmt)


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def output_of(cmd):
    """Output of an environment command, or None: a failed capture is recorded as missing."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError:
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def commit_under_test():
    env = os.environ.get("NEROFS_COMMIT")
    if env:
        return env, os.environ.get("NEROFS_TREE_DIRTY", "unknown"), "env"
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
    head = output_of(["git", "-C", root, "rev-parse", "HEAD"])
    if head is None:
        return None, "unknown", None
    status = output_of(["git", "-C", root, "status", "--porcelain", "--untracked-files=no"])
    return head, "unknown" if status is None else str(bool(status)).lower(), "git"


class Stores:
    """The three `nerofs-bench` directories; nothing outside them is created or removed."""

    def __init__(self, a):
        self.roots = {}
        for key in ("journal", "metadata", "data"):
            parent = getattr(a, key)
            if not os.path.isdir(parent):
                refuse(f"--{key}: {parent} is not a directory")
            root = os.path.join(os.path.abspath(parent), "nerofs-bench")
            marker = os.path.join(root, MARKER)
            if not os.path.lexists(root):
                os.mkdir(root, 0o700)
                with open(marker, "w", encoding="utf-8"):
                    pass
            elif os.path.islink(root) or not os.path.isfile(marker):
                refuse(f"{root} exists and was not made by this script; move it away")
            os.chmod(root, 0o700)  # also one that an earlier version left group-writable
            self.roots[key] = root
        devices = {os.stat(r).st_dev for r in self.roots.values()}
        if len(devices) != 3 and not a.allow_shared_disk:
            refuse("journal, metadata and data must be three file systems (--allow-shared-disk "
                   "overrides it for a harness check)")

    def paths(self, dataset):
        return {k: os.path.join(r, dataset) for k, r in self.roots.items()}

    def wipe(self, dataset):
        for path in self.paths(dataset).values():
            if os.path.lexists(path):
                shutil.rmtree(path)

    def free_gib(self):
        s = os.statvfs(self.roots["data"])
        return s.f_bavail * s.f_frsize / 2**30


def capture_session(out, stores, jobs_left):
    """Environment of one window. No device names, host names or paths (scrub.sh checks)."""
    first = os.path.join(out, "sessions", utc("%Y%m%dT%H%M%SZ"))
    d, n = first, 1
    while os.path.exists(d):  # two windows may start within one second
        n += 1
        d = f"{first}-{n}"
    os.makedirs(d)
    for name, cmd in {
        "uname.txt": ["uname", "-srvm"],
        "lscpu.txt": ["lscpu"],
        "meminfo.txt": ["cat", "/proc/meminfo"],
        "rustc.txt": ["rustc", "--version"],
    }.items():
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            fh.write((output_of(cmd) or "unknown") + "\n")
    disks = {}
    for key, root in stores.roots.items():
        s = os.statvfs(root)
        disks[key] = {
            "mount": output_of(["findmnt", "-T", root, "-n", "-o", "FSTYPE,OPTIONS"]),
            "total_bytes": s.f_blocks * s.f_frsize,
            "available_bytes": s.f_bavail * s.f_frsize,
        }
    write_json(os.path.join(d, "session.json"),
               {"started_utc": utc(), "disks": disks, "jobs_left": jobs_left,
                "loadavg": list(os.getloadavg())})


def busy_cores(sample_s=2.0):
    """CPU cores in use right now, over all processes. Not the load average: that still counts the
    job that just ended for a minute or more, and in the lab trial of d08bbda waiting for it took
    longer than all the jobs."""
    def ticks():
        with open("/proc/stat", encoding="ascii") as fh:
            # user nice system idle iowait irq softirq steal (guest time is part of user)
            v = [int(x) for x in fh.readline().split()[1:9]]
        return sum(v) - v[3] - v[4]
    before, t0 = ticks(), time.monotonic()
    time.sleep(sample_s)
    return (ticks() - before) / os.sysconf("SC_CLK_TCK") / (time.monotonic() - t0)


def wait_until_idle(limit, patience_s):
    """A build or another job would be measured too: wait for it to end, then refuse."""
    end = time.monotonic() + patience_s
    while (busy := busy_cores()) > limit:
        if time.monotonic() > end:
            refuse(f"the machine is busy ({busy:.1f} cores in use, limit {limit}); "
                   "nothing else may run during a measurement")
        time.sleep(5)


def fits(job, slowest, remaining_s, first):
    """Whether to start `job`: by the slowest run of its kind so far, else by a padded guess. The
    first job of a window only has to fit by the plain guess, or a long job would never start."""
    if job.kind in slowest:
        need = slowest[job.kind] * 1.25
    else:
        need = job.est_s * (1.0 if first else 1.5)
    return need <= remaining_s


def run_process(cmd, stdout_path, stderr_path, timeout_s):
    """Runs one job; returns its exit code, or None if it had to be stopped."""
    with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
        proc = subprocess.Popen(cmd, stdout=out, stderr=err, start_new_session=True)
        try:
            return proc.wait(timeout=timeout_s)
        except BaseException as exc:
            # Its own process group, so a `sudo` child goes too.
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            if isinstance(exc, subprocess.TimeoutExpired):
                return None
            raise


def job_ok(job, code, stderr_path):
    if not job.crash:
        return code == 0
    # The crash job must die by its own abort, not by an error or another signal.
    with open(stderr_path, encoding="utf-8", errors="replace") as fh:
        return code == -signal.SIGABRT and CRASH_NOTE in fh.read()


def command(job, bin_dir, stores):
    args = [str(x) for x in job.args]
    path = os.path.join(bin_dir, job.tool)
    paths = stores.paths(job.dataset)
    if job.tool == "key_roll_bench":
        return [path] + args + [paths["metadata"]]
    return [path] + args + ["--journal", paths["journal"], "--meta", paths["metadata"],
                            "--data", paths["data"]]


def open_results(a):
    """Loads or creates the result directory; refuses to mix configurations in one."""
    commit, dirty, source = commit_under_test()
    if commit is None:
        refuse("no commit: run from a git checkout or set NEROFS_COMMIT")
    binaries = {}
    for tool in ("key_roll_bench", "vfs_bench"):
        path = os.path.join(a.bin_dir, tool)
        if not os.path.isfile(path):
            refuse(f"{tool} is not in --bin-dir; build it first (tools/bench/README.md)")
        with open(path, "rb") as fh:
            binaries[tool] = hashlib.file_digest(fh, "sha256").hexdigest()
    meta = {
        "schema": 1,
        "benchmark": "phase2-baseline",
        "profile": a.profile,
        "time_limited": a.profile == "timed",
        "publishable": a.profile != "smoke" and dirty == "false" and not a.allow_shared_disk,
        "settings": PROFILES[a.profile],
        "platform": "virtual machine; hypervisor cache mode not verified",
        "nerofs_commit": commit,
        "nerofs_commit_source": source,
        "nerofs_tree_dirty": dirty,
    }
    meta_path = os.path.join(a.out, "meta.json")
    state_path = os.path.join(a.out, "state.json")
    if not os.path.exists(meta_path):
        header = output_of([os.path.join(a.bin_dir, "vfs_bench"), "header"])
        if header is None:
            refuse("vfs_bench does not run on this machine")
        os.makedirs(os.path.join(a.out, "jobs"), exist_ok=True)
        with open(os.path.join(a.out, "header.csv"), "w", encoding="utf-8") as fh:
            fh.write(header + "\n")
        write_json(state_path, {"done": {}, "attempts": [], "binaries": {}})
        write_json(meta_path, meta)
    elif read_json(meta_path) != meta:
        refuse("--out holds a run with another profile, setting or commit; use a new directory")
    state = read_json(state_path)
    for tool, digest in binaries.items():
        if state["binaries"].setdefault(tool, digest) != digest:
            refuse(f"{tool} was rebuilt since this run started; results would not be comparable")
    return state, state_path


def cmd_run(a):
    end = time.monotonic() + a.window_min * 60
    jobs = select(build_jobs(a.profile), a.group)
    if output_of(["sudo", "-n", "true"]) is None:
        refuse("dropping the page cache needs passwordless sudo")
    for prefix, needed in LAB_ENV.items():
        missing = [v for v in needed if not os.environ.get(v)]
        if missing and any(j.group == prefix for j in jobs):
            refuse(f"group {prefix} needs {', '.join(missing)}; or choose other groups")
    stores = Stores(a)
    state, state_path = open_results(a)
    todo = [j for j in jobs if j.id not in state["done"]]
    capture_session(a.out, stores, len(todo))
    slowest = {}
    for t in state["attempts"]:
        if t["result"] == "ok":
            slowest[t["kind"]] = max(slowest.get(t["kind"], 0), t["wall_s"])
    for n, job in enumerate(todo):
        if not fits(job, slowest, end - time.monotonic(), n == 0):
            print(f"phase2: {job.id} does not fit in this window; {len(todo) - n} jobs left. "
                  "Run the same command in the next window.")
            return EXIT_WINDOW
        if job.wipe_before:
            stores.wipe(job.dataset)
            free = stores.free_gib()
            if free < job.need_gib:
                refuse(f"{job.id} needs {job.need_gib:.0f} GiB on the data disk, {free:.0f} free")
        wait_until_idle(a.max_busy_cores, 180)
        attempt = 1
        while os.path.exists(os.path.join(a.out, "jobs", f"{job.id}.a{attempt}.stderr")):
            attempt += 1  # raw files are never overwritten
        name = f"{job.id}.a{attempt}"
        out_path = os.path.join(a.out, "jobs", name + ".csv")
        err_path = os.path.join(a.out, "jobs", name + ".stderr")
        remaining = end - time.monotonic()
        limit = min(remaining, max(4 * job.est_s, 2 * slowest.get(job.kind, 0)) + 300)
        print(f"phase2: {utc()} {job.id} ({n + 1}/{len(todo)})", flush=True)
        started, t0 = utc(), time.monotonic()
        code = run_process(command(job, a.bin_dir, stores), out_path, err_path, limit)
        wall = time.monotonic() - t0
        ok = code is not None and job_ok(job, code, err_path)
        window_over = code is None and limit == remaining
        result = "ok" if ok else "window-over" if window_over else "failed"
        state["attempts"].append({"id": job.id, "kind": job.kind, "file": name + ".csv",
                                  "started_utc": started, "wall_s": round(wall, 3),
                                  "exit_code": code, "result": result})
        if ok:
            state["done"][job.id] = name + ".csv"
            slowest[job.kind] = max(slowest.get(job.kind, 0), wall)
        write_json(state_path, state)
        if window_over:
            print(f"phase2: window over during {job.id}; it starts again in the next window")
            return EXIT_WINDOW
        if not ok:
            print(f"phase2: {job.id} failed (exit code {code}); see jobs/{name}.stderr",
                  file=sys.stderr)
            return EXIT_FAILED
        if job.wipe_after:
            stores.wipe(job.dataset)
    print("phase2: all selected jobs are done")
    return 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "run"):
        s = sub.add_parser(name)
        s.add_argument("--profile", choices=sorted(PROFILES), default="timed")
        s.add_argument("--group", action="append", help="only this group (repeatable)")
        s.add_argument("--window-min", type=int, default=130)
        if name == "run":
            s.add_argument("--out", required=True)
            s.add_argument("--journal", default="/srv/nerofs/journal")
            s.add_argument("--metadata", default="/srv/nerofs/metadata")
            s.add_argument("--data", default="/srv/nerofs/data")
            s.add_argument("--bin-dir", default="target/release/examples")
            s.add_argument("--max-busy-cores", type=float, default=0.5)
            s.add_argument("--allow-shared-disk", action="store_true")
    a = ap.parse_args(argv)
    return cmd_plan(a) if a.cmd == "plan" else cmd_run(a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
