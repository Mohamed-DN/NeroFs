#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Saves files the way an iPhone does, and says how long the phone waits for the server.

An iPhone sends 1 MiB at a time and waits for the answer before it sends the next. Meanwhile it opens the same file
again and again under another handle. --network is how long each MiB takes on the way: 0.025 is a good Wi-Fi, 0.2 is 5G.

  save-speed.py --user NAME:PASSWORD --kind video|photos|small [--network SECONDS] [--look] [--rounds N]

Needs the Python package smbprotocol.
"""
import argparse
import os
import statistics
import threading
import time

import smbclient

MIB = 1024 * 1024
KINDS = {"video": (1, 67 * MIB, MIB), "photos": (20, 3 * MIB, MIB), "small": (1, 4 * MIB, 4096)}


def save(args, folder):
    """One save. Returns the seconds it took, and the longest and the total wait for the server."""
    files, size, piece = KINDS[args.kind]
    data = os.urandom(piece)
    waits = []
    names = [rf"{folder}\{time.time_ns()}-{n}.mov" for n in range(files)]
    now = names[:1]
    done = threading.Event()

    def look():
        own = {"connection_cache": {}, **args.login}
        while not done.wait(0.1):
            try:
                smbclient.stat(now[0], **own)
            except OSError:
                pass    # not there yet

    def timed(call, *values, **options):
        began = time.perf_counter()
        result = call(*values, **options)
        waits.append(time.perf_counter() - began)
        return result

    looker = threading.Thread(target=look)
    if args.look:
        looker.start()
    began = time.perf_counter()
    for name in names:
        now[0] = name
        handle = timed(smbclient.open_file, name, mode="wb", buffering=0, share_access="rwd", **args.login)
        for _ in range(size // piece):
            time.sleep(args.network * piece / MIB)
            timed(handle.write, data)
        timed(handle.close)
    took = time.perf_counter() - began
    done.set()
    if args.look:
        looker.join()
    for name in names:
        smbclient.remove(name, **args.login)
    return took, max(waits), sum(waits)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=445)
    parser.add_argument("--share", default="NeroFS")
    parser.add_argument("--user", required=True)
    parser.add_argument("--kind", choices=KINDS, default="video")
    parser.add_argument("--network", type=float, default=0.025)
    parser.add_argument("--look", action="store_true")
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    name, password = args.user.split(":", 1)
    args.login = {"username": name, "password": password, "port": args.port}
    smbclient.register_session(args.server, **args.login)
    folder = rf"\\{args.server}\{args.share}\save-speed-{os.getpid()}"
    smbclient.mkdir(folder, **args.login)
    results = [save(args, folder) for _ in range(args.rounds)]
    smbclient.rmdir(folder, **args.login)
    files, size, _ = KINDS[args.kind]
    took, longest, total = (statistics.median(column) for column in zip(*results))
    print(f"{args.kind:6} network {args.network:5.3f} s/MiB {'look' if args.look else '    '}"
          f"  save {took:6.2f} s ({files * size / MIB / took:5.1f} MiB/s)"
          f"  waited for the server {total:6.2f} s, longest {longest * 1000:5.0f} ms"
          f"  (worst of {args.rounds}: {max(r[0] for r in results):.2f} s, {max(r[1] for r in results) * 1000:.0f} ms)")


main()
