# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Compares lookups of an encrypted and a plain object dataset over NFS (WP-2.6, T-B4).

Usage:
  python3 -I tools/bench/nfs_lookup.py run --out DIR [--smoke] [--journal DIR] [--metadata DIR]
      [--data DIR] [--server-bin FILE] [--client-bin FILE] [--port N] [--keep]
  python3 -I tools/bench/nfs_lookup.py report DIR

One `nerofs-server` serves both datasets on 127.0.0.1; `nfs_lookup_bench` is the client. A round
starts the server, looks up every file of both datasets once (not measured), then measures each
dataset once per thread count. The order turns from round to round. The two values of a round are
divided by each other, and only these ratios are judged.

Rule, fixed before the first lab run: after 12, 20, 30 and 40 rounds, take the interval that holds
the median ratio, without assuming a distribution. Each of the four looks uses 98.75 %, so that all
of them together keep 95 %. Whole interval at or above 0.85: pass. Whole interval below: fail.
Neither after 40 rounds: undecided, which is not a pass. Every thread count is judged by itself, by
the first look that decides.

The same command with the same --out continues after an interruption. Exit codes of `run`: 0
measured, 2 usage or refused start, 4 a step failed. `report` exits 0 only if everything passes.
"""
import argparse
import csv
import hashlib
import math
import os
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
HEADER = ["round", "store", "threads"] + CLIENT
KEYS = "nfs-keys"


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


def ratios_of(rows):
    """threads -> encrypted / plain throughput of every complete round, in order."""
    by = {(r["round"], r["store"], r["threads"]): r["ops_per_s"] for r in rows}
    out = {t: [] for t in THREADS}
    for n in sorted({r["round"] for r in rows}):
        for t in THREADS:
            out[t].append(by[n, "object-enc", t] / by[n, "object-plain", t])
    return out


def round_order(n):
    """(threads, store) steps of round n: the thread counts rotate, and each store goes first in
    half of the rounds for every thread count."""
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


# --- server ----------------------------------------------------------------------------------


def config_text(stores, port):
    keys = os.path.join(stores.roots["metadata"], KEYS)
    text = ["config_version = 2",
            '[[zone]]\nname = "bench"\ntrusted = true\ncidrs = ["127.0.0.1/32"]',
            f'[[listener]]\nname = "nfs"\nprotocol = "nfs"\naddress = "127.0.0.1"\nport = {port}\n'
            'zones = ["bench"]\nmax_connections = 64\nmax_connections_per_peer = 64',
            f'[[key_holder]]\nname = "disk"\nkind = "local-file"\ndir = "{keys}/holder"\n'
            f'kek_file = "{keys}/kek"']
    for s in STORES:
        p = stores.paths(f"nfs-{s}")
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

    def __init__(self, binary, config, log):
        self.log = open(log, "ab")
        start = self.log.tell()
        self.proc = subprocess.Popen([binary, "serve", "--config", config], stdout=self.log,
                                     stderr=self.log)
        end = time.monotonic() + 600
        while True:
            with open(log, "rb") as fh:
                fh.seek(start)
                if b"nerofs-server ready" in fh.read():
                    return
            if self.proc.poll() is not None or time.monotonic() > end:
                self.stop()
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
    cmd = [a.client_bin, job, "--server", f"127.0.0.1:{a.port}", "--export", store,
           "--files", settings["files"], "--dirs", settings["dirs"], "--threads", threads, *more]
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"{job} on {store} failed: {r.stderr.strip()}")
    return r.stdout.strip().split(",")


def one_round(a, settings, server, n):
    for s in STORES:
        client(a, settings, "warm", s, 32)
    rows = []
    for t, s in round_order(n):
        phase2.wait_until_idle(a.max_busy_cores, 180)
        # The same files in the same order for both stores of a round.
        rows.append([n, s, t] + client(a, settings, "lookup", s, t, "--secs", settings["secs"],
                                       "--seed", n * 100 + t, "--server-pid", server.proc.pid))
    return rows


def digest(path):
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def cmd_run(a):
    settings = SMOKE if a.smoke else SETTINGS
    for path in (a.server_bin, a.client_bin):
        if not os.path.isfile(path):
            phase2.refuse(f"{path} is missing; build it first (tools/bench/README.md)")
    commit, dirty, source = phase2.commit_under_test()
    if commit is None:
        phase2.refuse("no commit: run from a git checkout or set NEROFS_COMMIT")
    stores = phase2.Stores(a)
    meta = {"schema": 1, "benchmark": "phase2-nfs-lookup", "settings": settings,
            "target": TARGET, "nerofs_commit": commit, "nerofs_commit_source": source,
            "nerofs_tree_dirty": dirty, "network": "loopback on the machine of the server",
            "server_sha256": digest(a.server_bin), "client_sha256": digest(a.client_bin),
            "publishable": not a.smoke and dirty == "false" and not a.allow_shared_disk}
    os.makedirs(a.out, exist_ok=True)
    meta_path, csv_path = os.path.join(a.out, "meta.json"), os.path.join(a.out, "rounds.csv")
    if not os.path.exists(meta_path):
        with open(csv_path, "w", encoding="utf-8", newline="") as fh:
            csv.writer(fh, lineterminator="\n").writerow(HEADER)
        phase2.write_json(meta_path, meta)
    elif phase2.read_json(meta_path) != meta:
        phase2.refuse("--out holds a run with other settings or programs; use a new directory")
    phase2.capture_session(a.out, stores, 0)

    config = os.path.join(stores.roots["metadata"], "nfs-lookup.toml")
    # Names the result directory whose data set is complete.
    ready = os.path.join(stores.roots["metadata"], "nfs-lookup.ready")
    log = os.path.join(a.out, "server.log")
    marker = hashlib.sha256(repr(sorted(meta.items())).encode()).hexdigest()
    populated = os.path.exists(ready) and open(ready, encoding="utf-8").read() == marker
    if not populated:
        if load_rows(csv_path):
            phase2.refuse("the data set of this run is gone; use a new --out")
        wipe(stores, config, ready)
        keys = os.path.join(stores.roots["metadata"], KEYS)
        os.mkdir(keys, 0o700)
        for s in STORES:
            for path in stores.paths(f"nfs-{s}").values():
                os.mkdir(path, 0o700)
        with open(config, "w", encoding="utf-8") as fh:
            fh.write(config_text(stores, a.port))
        os.chmod(config, 0o600)
        subprocess.run([a.server_bin, "keygen", "--out", os.path.join(keys, "kek")], check=True)
        server = Server(a.server_bin, config, log)
        try:
            for s in STORES:
                print(f"nfs_lookup: {phase2.utc()} creating the files of {s}", flush=True)
                client(a, settings, "populate", s, 32)
        finally:
            code = server.stop()
        if code != 0:
            raise RuntimeError(f"the server ended with exit code {code}")
        with open(ready, "w", encoding="utf-8") as fh:
            fh.write(marker)

    while True:
        rows = load_rows(csv_path)
        verdicts = {t: judge(r, settings["looks"])[0] for t, r in ratios_of(rows).items()}
        if all(verdicts.values()):
            break
        n = max((r["round"] for r in rows), default=0) + 1
        print(f"nfs_lookup: {phase2.utc()} round {n}", flush=True)
        server = Server(a.server_bin, config, log)
        try:
            done = one_round(a, settings, server, n)
        finally:
            code = server.stop()
        if code != 0:
            raise RuntimeError(f"the server ended with exit code {code}")
        # A round is written only when it is complete.
        with open(csv_path, "a", encoding="utf-8", newline="") as fh:
            csv.writer(fh, lineterminator="\n").writerows(done)
    if not a.keep:
        wipe(stores, config, ready)
    print("nfs_lookup: done; run the report")
    return 0


def wipe(stores, config, ready):
    for path in (ready, config):
        if os.path.exists(path):
            os.remove(path)
    for s in STORES:
        stores.wipe(f"nfs-{s}")
    keys = os.path.join(stores.roots["metadata"], KEYS)
    if os.path.isdir(keys):
        phase2.shutil.rmtree(keys)


# --- report ----------------------------------------------------------------------------------


def report(meta, rows):
    """Markdown lines, and whether every thread count passes."""
    out = ["# Lookups over NFS: encrypted against plain object dataset", "",
           f"Commit `{meta['nerofs_commit']}`, {meta['settings']['files']:,} files, "
           f"{meta['network']}. No wire delay is included, so the share of encryption is larger "
           "than for a client across a network.", ""]
    if not meta["publishable"]:
        out += ["**Not publishable** (smoke run, unclean tree or shared disks): no verdict.", ""]
    out += ["| threads | store | rounds | ops/s (median) | min | max | p50 us | p99 us "
            "| server CPU us/op |", "|---:|---|" + "---:|" * 7]
    for t in THREADS:
        for s in STORES:
            g = [r for r in rows if r["threads"] == t and r["store"] == s]
            ops = [r["ops_per_s"] for r in g]
            mid = [statistics.median(r[k] for r in g)
                   for k in ("p50_us", "p99_us", "server_cpu_us_per_op")]
            out.append(f"| {t} | {s} | {len(g)} | {statistics.median(ops):,.0f} | {min(ops):,.0f} "
                       f"| {max(ops):,.0f} | " + " | ".join(f"{v:,.1f}" for v in mid) + " |")
    out += ["", f"| threads | encrypted / plain (median) | interval | rounds | >= {TARGET} |",
            "|---:|---:|---:|---:|---|"]
    passed = meta["publishable"]
    for t, ratios in ratios_of(rows).items():
        verdict, used, ci = judge(ratios, meta["settings"]["looks"])
        if not meta["publishable"] or verdict is None:
            verdict = "no verdict"
        passed = passed and verdict == "pass"
        shown = f"{ci[0]:.3f} to {ci[1]:.3f}" if ci else "n/a"
        out.append(f"| {t} | {statistics.median(ratios[:used]):.3f} | {shown} | {used} "
                   f"| {verdict} |")
    return out, passed


def cmd_report(a):
    rows = load_rows(os.path.join(a.dir, "rounds.csv"))
    if not rows:
        phase2.refuse("no complete round")
    out, passed = report(phase2.read_json(os.path.join(a.dir, "meta.json")), rows)
    print("\n".join(out))
    return 0 if passed else 1


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--smoke", action="store_true")
    r.add_argument("--journal", default="/srv/nerofs/journal")
    r.add_argument("--metadata", default="/srv/nerofs/metadata")
    r.add_argument("--data", default="/srv/nerofs/data")
    r.add_argument("--server-bin", default="target/release/nerofs-server")
    r.add_argument("--client-bin", default="target/release/examples/nfs_lookup_bench")
    r.add_argument("--port", type=int, default=20490)
    r.add_argument("--max-busy-cores", type=float, default=0.5)
    r.add_argument("--allow-shared-disk", action="store_true")
    r.add_argument("--keep", action="store_true", help="leave the data set on the disks")
    sub.add_parser("report").add_argument("dir")
    a = ap.parse_args(argv)
    if a.cmd == "report":
        return cmd_report(a)
    try:
        return cmd_run(a)
    except RuntimeError as e:
        print(f"nfs_lookup: {e}", file=sys.stderr)
        return phase2.EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
