# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Compares lookups of an encrypted and a plain object dataset over NFS (WP-2.6, T-B4).

Usage:
  python3 -I tools/bench/nfs_lookup.py run --out DIR --server-commit SHA [--smoke]
      [--window-min M] [--journal DIR] [--metadata DIR] [--data DIR] [--server-bin FILE]
      [--client-bin FILE] [--port N] [--keep] [--discard]
  python3 -I tools/bench/nfs_lookup.py report DIR

One `nerofs-server` serves both datasets on 127.0.0.1; `nfs_lookup_bench` is the client. A round
starts the server, looks up every file of both datasets once (not measured), then measures each
dataset once per thread count. The order turns from round to round. The two values of a round are
divided by each other, and only these ratios are judged.

The server runs on one half of the CPUs and the client on the other. On shared CPUs the client's work
would count for both datasets and hide part of the cost of encryption.

Rule, fixed before the first lab run: after 12, 20, 30 and 40 rounds, take the interval that holds
the median ratio, without assuming a distribution. Each of the four looks uses 98.75 %, so that all
of them together keep 95 %. Whole interval at or above 0.85: pass. Whole interval below: fail.
Neither after 40 rounds: undecided, which is not a pass. Every thread count is judged by itself, by
the first look that decides.

The same command with the same --out continues after an interruption. One measured run per commit;
every run that was started is reported. Exit codes of `run`: 0 measured, 2 usage or refused start,
4 a step failed, 10 window over. `report` exits 0 only if everything passes.
"""
import argparse
import csv
import fcntl
import hashlib
import io
import math
import os
import shutil
import signal
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # `-I` leaves it out
import phase2  # noqa: E402

TARGET = 0.85
LOOKS = (12, 20, 30, 40)
CONFIDENCE = 1 - 0.05 / len(LOOKS)
STORES = ["object-plain", "object-enc"]
THREADS = [1, 8, 32]
SETTINGS = {"files": 1_000_000, "dirs": 10_000, "secs": 3, "looks": list(LOOKS)}
SMOKE = {"files": 20_000, "dirs": 200, "secs": 1, "looks": [2]}
CLIENT = ["ops", "seconds", "ops_per_s", "p50_us", "p99_us", "max_us", "server_cpu_us_per_op"]
# Of the whole machine during one measurement: time stolen by the hypervisor, context switches.
MACHINE = ["steal_s", "context_switches"]
HEADER = ["round", "store", "threads"] + CLIENT + MACHINE


def rank(n, confidence=CONFIDENCE):
    """Largest k for which [k-th smallest, k-th largest] of n values holds the median with this
    confidence (binomial, any distribution); 0 if n is too small."""
    k, tail = 0, 0.0
    while k < n // 2:
        tail += math.comb(n, k) / 2**n
        if 1 - 2 * tail < confidence:
            break
        k += 1
    return k


def interval(ratios):
    k = rank(len(ratios))
    ordered = sorted(ratios)
    return (ordered[k - 1], ordered[-k]) if k else None


def judge(ratios, looks=LOOKS):
    """(verdict, rounds used, interval) by the rule above; the verdict is None while more rounds
    are needed."""
    last = None
    for n in looks:
        if len(ratios) < n:
            return None, len(ratios), last
        last = interval(ratios[:n])
        if last and last[0] >= TARGET:
            return "pass", n, last
        if last and last[1] < TARGET:
            return "FAIL", n, last
    return "undecided", looks[-1], last


def ratios_of(rows, value="ops_per_s"):
    """threads -> encrypted / plain of every round, in order."""
    by = {(r["round"], r["store"], r["threads"]): r[value] for r in rows}
    out = {t: [] for t in THREADS}
    for n in sorted({r["round"] for r in rows}):
        for t in THREADS:
            out[t].append(by[n, "object-enc", t] / by[n, "object-plain", t])
    return out


def round_order(n):
    """(threads, store) steps of round n: the thread counts rotate, and the store that goes first
    changes every three rounds (exactly balanced after every six)."""
    first = STORES if (n - 1) // len(THREADS) % 2 == 0 else STORES[::-1]
    return [(t, s) for t in phase2.rotate(THREADS, n) for s in first]


def load_rows(path):
    with open(path, encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    for r in rows:
        for k in r:
            if k != "store":
                r[k] = int(r[k]) if k in ("round", "threads", "ops") else float(r[k])
    return rows


def save_rows(path, rows):
    """All rows at once and atomically, so that no round is ever half there."""
    text = io.StringIO()
    w = csv.DictWriter(text, HEADER, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        fh.write(text.getvalue())
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(path + ".tmp", path)


# --- server ----------------------------------------------------------------------------------


def split_cpus():
    """(server, client): two halves of the CPUs this process may use."""
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 2:
        phase2.refuse("client and server need separate CPUs")
    half = len(cpus) // 2
    return cpus[:half], cpus[half:]


def pinned(cpus, cmd):
    return ["taskset", "-c", ",".join(map(str, cpus))] + [str(c) for c in cmd]


class Data:
    """Where this kind of run keeps its data set. A smoke run has names of its own, so it never
    touches the data set of a measured run."""

    def __init__(self, stores, smoke):
        self.stores = stores
        self.prefix = "nfs-smoke" if smoke else "nfs"
        base = os.path.join(stores.roots["metadata"], self.prefix)
        self.keys, self.config = base + "-keys", base + "-lookup.toml"
        # Holds the hash of the settings and programs its data set was made for.
        self.ready = base + "-lookup.ready"
        self.lock = base + "-lookup.lock"

    def paths(self, store):
        return self.stores.paths(f"{self.prefix}-{store}")

    def marker(self):
        if not os.path.exists(self.ready):
            return None
        with open(self.ready, encoding="utf-8") as fh:
            return fh.read()

    def wipe(self):
        for path in (self.ready, self.config):
            if os.path.exists(path):
                os.remove(path)
        for s in STORES:
            self.stores.wipe(f"{self.prefix}-{s}")
        if os.path.isdir(self.keys):
            shutil.rmtree(self.keys)


def config_text(data, port):
    keys = data.keys
    text = ["config_version = 2",
            '[[zone]]\nname = "bench"\ntrusted = true\ncidrs = ["127.0.0.1/32"]',
            f'[[listener]]\nname = "nfs"\nprotocol = "nfs"\naddress = "127.0.0.1"\nport = {port}\n'
            'zones = ["bench"]\nmax_connections = 64\nmax_connections_per_peer = 64',
            f'[[key_holder]]\nname = "disk"\nkind = "local-file"\ndir = "{keys}/holder"\n'
            f'kek_file = "{keys}/kek"']
    for s in STORES:
        p = data.paths(s)
        crypto = ('encryption = true\nkey_holder = "disk"' if s == "object-enc"
                  else "encryption = false")
        text.append(f'[[dataset]]\nname = "{s}"\njournal_dir = "{p["journal"]}"\n'
                    f'metadata_dir = "{p["metadata"]}"\ndata_dir = "{p["data"]}"\n'
                    f'mode = "object"\nlocal_capacity_gib = 8\nroot_uid = 1000\n{crypto}')
        text.append(f'[[export]]\nname = "{s}"\ndataset = "{s}"\npath = "/"\nzones = ["bench"]\n'
                    "require_reserved_port = false")
    return "\n\n".join(text) + "\n"


class Server:
    """The server under test; stopped with SIGTERM, so every dataset is closed cleanly."""

    def __init__(self, binary, config, log, cpus):
        self.log = open(log, "ab")
        start = self.log.tell()
        self.proc = subprocess.Popen(pinned(cpus, [binary, "serve", "--config", config]),
                                     stdout=self.log, stderr=self.log)
        try:
            self.wait_ready(log, start)
        except BaseException:
            self.stop()
            raise

    def wait_ready(self, log, start):
        end = time.monotonic() + 600
        while True:
            with open(log, "rb") as fh:
                fh.seek(start)
                text = fh.read()
            if b"nerofs-server ready" in text:
                if text.count(b"encrypted=true") != 1 or text.count(b"encrypted=false") != 1:
                    raise RuntimeError("the server did not open one plain and one encrypted dataset")
                return
            if self.proc.poll() is not None or time.monotonic() > end:
                raise RuntimeError(f"the server did not start; see {log}")
            time.sleep(0.1)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=600)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.log.close()
        return self.proc.returncode


# --- run -------------------------------------------------------------------------------------


def client(a, settings, job, store, threads, *more):
    cmd = [str(a.client_bin), job, "--server", f"127.0.0.1:{a.port}", "--export", store,
           "--files", settings["files"], "--dirs", settings["dirs"], "--threads", threads, *more]
    r = subprocess.run(pinned(split_cpus()[1], cmd), capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"{job} on {store} failed: {r.stderr.strip()}")
    return r.stdout.strip().split(",")


def machine():
    """(seconds stolen by the hypervisor, context switches) of the whole machine so far."""
    with open("/proc/stat", encoding="ascii") as fh:
        lines = fh.read().splitlines()
    steal = int(lines[0].split()[8]) / os.sysconf("SC_CLK_TCK")
    return steal, next(int(x.split()[1]) for x in lines if x.startswith("ctxt "))


def one_round(a, settings, server, n):
    for s in STORES if n % 2 else STORES[::-1]:
        client(a, settings, "warm", s, 32)
    rows = []
    for t, s in round_order(n):
        phase2.wait_until_idle(a.max_busy_cores, 180)
        # The same files in the same order for both stores of a round.
        before = machine()
        row = client(a, settings, "lookup", s, t, "--secs", settings["secs"],
                     "--seed", n * 100 + t, "--server-pid", server.proc.pid)
        after = machine()
        row += [f"{after[0] - before[0]:.2f}", after[1] - before[1]]
        rows.append(dict(zip(HEADER, [n, s, t] + row)))
    return rows


def digest(path):
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def make_data(a, settings, data, log):
    data.wipe()
    os.mkdir(data.keys, 0o700)
    for s in STORES:
        for path in data.paths(s).values():
            os.mkdir(path, 0o700)
    with open(data.config, "w", encoding="utf-8") as fh:
        fh.write(config_text(data, a.port))
    os.chmod(data.config, 0o600)
    subprocess.run([a.server_bin, "keygen", "--out", os.path.join(data.keys, "kek")], check=True)
    server = Server(a.server_bin, data.config, log, split_cpus()[0])
    try:
        for s in STORES:
            print(f"nfs_lookup: {phase2.utc()} creating the files of {s}", flush=True)
            client(a, settings, "populate", s, 32)
    finally:
        code = server.stop()
    if code != 0:
        raise RuntimeError(f"the server ended with exit code {code}")
    phase2.write_json(os.path.join(a.out, "data.json"), {
        f"metadata_bytes_{s}": os.path.getsize(os.path.join(data.paths(s)["metadata"],
                                                            "metadata.redb")) for s in STORES})


def cmd_run(a):
    started = time.monotonic()
    settings = SMOKE if a.smoke else SETTINGS
    for path in (a.server_bin, a.client_bin):
        if not os.path.isfile(path):
            phase2.refuse(f"{path} is missing; build it first (tools/bench/README.md)")
    commit, dirty, source = phase2.commit_under_test()
    if commit is None:
        phase2.refuse("no commit: run from a git checkout or set NEROFS_COMMIT")
    # Said now, not after an hour of measuring: a commit has only one measured run.
    unfit = [why for why, bad in {
        f"--server-commit is not {commit} (the full commit of this script)": a.server_commit != commit,
        "the tree is not clean": dirty != "false",
        "--allow-shared-disk": a.allow_shared_disk,
        "--max-busy-cores is above 0.5": a.max_busy_cores > 0.5}.items() if bad]
    if unfit and not a.smoke:
        phase2.refuse("a measured run could give no verdict: " + "; ".join(unfit))
    server_cpus, client_cpus = split_cpus()
    stores = phase2.Stores(a)
    meta = {"schema": 1, "benchmark": "phase2-nfs-lookup", "settings": settings,
            "target": TARGET, "nerofs_commit": commit, "nerofs_commit_source": source,
            "nerofs_tree_dirty": dirty, "network": "loopback",
            "server_commit": a.server_commit, "server_sha256": digest(a.server_bin),
            "client_sha256": digest(a.client_bin), "server_cpus": server_cpus,
            "client_cpus": client_cpus, "port": a.port, "max_busy_cores": a.max_busy_cores,
            "publishable": not a.smoke and not unfit}
    meta_path, csv_path = os.path.join(a.out, "meta.json"), os.path.join(a.out, "rounds.csv")
    if os.path.exists(meta_path):
        if phase2.read_json(meta_path) != meta:
            phase2.refuse("--out holds a run with other settings or programs; use a new directory")
    elif os.path.isdir(a.out) and os.listdir(a.out):
        phase2.refuse("--out is not empty and holds no run of this script; use a new directory")
    else:
        os.makedirs(a.out, exist_ok=True)
        phase2.write_json(meta_path, meta)
    rows = load_rows(csv_path) if os.path.exists(csv_path) else []

    def finished():
        return all(judge(r, settings["looks"])[0] for r in ratios_of(rows).values())

    data = Data(stores, a.smoke)
    lock = open(data.lock, "w", encoding="utf-8")  # held until the program ends
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        phase2.refuse("another run uses these directories")
    log = os.path.join(a.out, "server.log")
    # One data set belongs to one --out, also when two have equal settings.
    own = hashlib.sha256(repr((os.path.realpath(a.out), sorted(meta.items()))).encode()).hexdigest()
    if finished():
        if data.marker() == own and not a.keep:
            data.wipe()
        print("nfs_lookup: this run is complete; run the report")
        return 0
    phase2.capture_session(a.out, stores, 0)
    if data.marker() != own:
        if rows:
            phase2.refuse("the data set of this run is gone; use a new --out and report both runs")
        if data.marker() is not None and not a.discard:
            phase2.refuse("the data set of another run is on the disks; finish that run, or pass "
                          "--discard to delete it")
        make_data(a, settings, data, log)
        with open(data.ready, "w", encoding="utf-8") as fh:
            fh.write(own)

    slowest = 180.0  # a guess until the first round of this window is over
    while not finished():
        t0 = time.monotonic()
        if t0 - started + slowest * 1.25 > a.window_min * 60:
            print("nfs_lookup: window over; run the same command in the next one")
            return phase2.EXIT_WINDOW
        n = max((r["round"] for r in rows), default=0) + 1
        print(f"nfs_lookup: {phase2.utc()} round {n}", flush=True)
        server = Server(a.server_bin, data.config, log, server_cpus)
        try:
            done = one_round(a, settings, server, n)
        finally:
            code = server.stop()
        if code != 0:
            raise RuntimeError(f"the server ended with exit code {code}")
        # A round is written only when it is complete.
        save_rows(csv_path, rows + done)
        rows = load_rows(csv_path)
        slowest = max(slowest, time.monotonic() - t0)
    if not a.keep:
        data.wipe()
    print("nfs_lookup: done; run the report")
    return 0


def stop_on_signal(number, _frame):
    # As an exception, so that the server is stopped too.
    raise SystemExit(128 + number)


# --- report ----------------------------------------------------------------------------------


def report(meta, rows, sizes=None):
    """Markdown lines, and whether every thread count passes."""
    out = ["# Lookups over NFS: encrypted against plain object dataset", "",
           "Provisional measure of the lookup half of T-B4, chosen after the ratio inside the "
           "process had missed the target, and to be confirmed by the owner (WP-2.6 section 3.1). "
           "Always report that ratio too.", "",
           f"Server built from `{meta['server_commit']}` (SHA-256 `{meta['server_sha256']}`), "
           f"script at `{meta['nerofs_commit']}`, {meta['settings']['files']:,} files, "
           f"{meta['network']}, {len(meta['server_cpus'])} CPUs for the server and "
           f"{len(meta['client_cpus'])} others for the client.", ""]
    if sizes:
        out += ["Metadata file: " + ", ".join(
            f"{s} {sizes[f'metadata_bytes_{s}'] / 2**20:,.0f} MiB" for s in STORES) + ".", ""]
    if not meta["publishable"]:
        out += ["**Not publishable** (smoke run, unclean tree, shared disks, a busy machine allowed, "
                "or a server from another commit): no verdict.", ""]
    out += ["All rounds:", "", "| threads | store | rounds | ops/s (median) | min | max | p50 us "
            "| p99 us | server CPU us/op | stolen s (max) |", "|---:|---|" + "---:|" * 8]
    for t in THREADS:
        for s in STORES:
            g = [r for r in rows if r["threads"] == t and r["store"] == s]
            ops = [r["ops_per_s"] for r in g]
            mid = [statistics.median(r[k] for r in g)
                   for k in ("p50_us", "p99_us", "server_cpu_us_per_op")]
            out.append(f"| {t} | {s} | {len(g)} | {statistics.median(ops):,.0f} | {min(ops):,.0f} "
                       f"| {max(ops):,.0f} | " + " | ".join(f"{v:,.1f}" for v in mid)
                       + f" | {max(r['steal_s'] for r in g):.2f} |")
    out += ["", "Rounds up to the look that decided:", "",
            f"| threads | encrypted / plain (median) | {CONFIDENCE:.2%} interval | plain / encrypted "
            f"server CPU | rounds | >= {TARGET} |", "|---:|---:|---:|---:|---:|---|"]
    passed = meta["publishable"]
    cpu = ratios_of(rows, "server_cpu_us_per_op")
    for t, ratios in ratios_of(rows).items():
        verdict, used, ci = judge(ratios, meta["settings"]["looks"])
        if not meta["publishable"] or verdict is None:
            verdict = "no verdict"
        passed = passed and verdict == "pass"
        shown = f"{ci[0]:.3f} to {ci[1]:.3f}" if ci else "n/a"
        out.append(f"| {t} | {statistics.median(ratios[:used]):.3f} | {shown} "
                   f"| {1 / statistics.median(cpu[t][:used]):.3f} | {used} | {verdict} |")
    out += ["", "The intervals of up to four looks together keep 95 %. They cover the variation between "
            "rounds, not between data sets: a run has one."]
    return out, passed


def cmd_report(a):
    path = os.path.join(a.dir, "rounds.csv")
    if not os.path.exists(path):
        phase2.refuse("no complete round")
    out, passed = report(phase2.read_json(os.path.join(a.dir, "meta.json")), load_rows(path),
                         phase2.read_json(os.path.join(a.dir, "data.json")))
    print("\n".join(out))
    return 0 if passed else 1


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--server-commit", required=True, help="the commit --server-bin was built from")
    r.add_argument("--smoke", action="store_true")
    r.add_argument("--window-min", type=float, default=130)
    r.add_argument("--journal", default="/srv/nerofs/journal")
    r.add_argument("--metadata", default="/srv/nerofs/metadata")
    r.add_argument("--data", default="/srv/nerofs/data")
    r.add_argument("--server-bin", default="target/release/nerofs-server")
    r.add_argument("--client-bin", default="target/release/examples/nfs_lookup_bench")
    r.add_argument("--port", type=int, default=20490)
    r.add_argument("--max-busy-cores", type=float, default=0.5)
    r.add_argument("--allow-shared-disk", action="store_true")
    r.add_argument("--keep", action="store_true", help="leave the data set on the disks")
    r.add_argument("--discard", action="store_true",
                   help="delete the data set of another, unfinished run")
    sub.add_parser("report").add_argument("dir")
    a = ap.parse_args(argv)
    if a.cmd == "report":
        return cmd_report(a)
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, stop_on_signal)
    try:
        return cmd_run(a)
    except RuntimeError as e:
        print(f"nfs_lookup: {e}", file=sys.stderr)
        return phase2.EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
