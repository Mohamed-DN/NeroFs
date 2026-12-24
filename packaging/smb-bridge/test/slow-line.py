#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
"""A slow line between an SMB client and the bridge, and a count of what the client asks.

  slow-line.py LISTEN_PORT SERVER_PORT LOG [--address IP] [--rtt MS] [--mbit N]

Both ports are on this machine. The content is encrypted, but the length of each SMB message is not: LOG gets one
line for each, "SECONDS c|s BYTES" (c from the client, s from the server).
"""
import argparse
import asyncio
import time


async def one_way(reader, writer, who, args):
    line = asyncio.Queue(maxsize=512)    # like the buffers on the way: a sender does not run ahead for ever

    async def deliver():
        while item := await line.get():
            due, data = item
            await asyncio.sleep(max(0, due - time.monotonic()))
            writer.write(data)
            await writer.drain()

    task = asyncio.create_task(deliver())
    free = left = 0
    head = b""
    try:
        while data := await reader.read(16384):
            now = time.monotonic()
            free = max(free, now) + len(data) * 8 / (args.mbit * 1e6)
            await line.put((free + args.rtt / 2000, data))
            # Each message begins with a zero and three bytes for its length.
            while data:
                if left:
                    left, data = max(0, left - len(data)), data[left:]
                    continue
                head, data = head + data[:4 - len(head)], data[4 - len(head):]
                if len(head) == 4:
                    left, head = int.from_bytes(head[1:], "big"), b""
                    args.log.write(f"{time.time():.4f} {who} {left}\n")
    except ConnectionError:
        pass
    await line.put(None)
    try:
        await task
    except ConnectionError:
        pass
    writer.close()


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("listen", type=int)
    parser.add_argument("server", type=int)
    parser.add_argument("log", type=lambda name: open(name, "a", buffering=1, encoding="ascii"))
    parser.add_argument("--address", default="127.0.0.1", help="where to listen")
    parser.add_argument("--rtt", type=float, default=60, help="milliseconds there and back")
    parser.add_argument("--mbit", type=float, default=100)
    args = parser.parse_args()

    async def connect(reader, writer):
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", args.server)
        await asyncio.gather(one_way(reader, up_writer, "c", args), one_way(up_reader, writer, "s", args))

    async with await asyncio.start_server(connect, args.address, args.listen) as server:
        await server.serve_forever()


asyncio.run(main())
