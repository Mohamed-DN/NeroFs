#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Toy server of spike S-10: files in memory, versions, a change list. Loopback only, no security."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import parse_qs, urlparse

lock = Lock()
clock = 1
items = {"root": dict(id="root", parent="root", name="Spike", dir=True, size=0, version=1)}
data, deleted = {}, {}


def save(item, body=None):
    global clock
    clock += 1
    item["version"] = clock
    if body is not None:
        data[item["id"]] = body
        item["size"] = len(body)
    items[item["id"]] = item
    return item


def create(parent, name, is_dir, body):
    return save(dict(id=f"i{clock + 1}", parent=parent, name=name, dir=is_dir, size=0, version=0),
                None if is_dir else body)


create("root", "hello.txt", False, b"from the server")


def answer(path, q, body):
    """Returns a status and an object or bytes."""
    global clock
    if path == "/anchor":
        return 200, str(clock).encode()
    if path == "/list":
        return 200, [i for i in items.values() if i["id"] != "root" and ("all" in q or i["parent"] == q["parent"])]
    if path == "/changes":
        since = int(q["since"])
        return 200, dict(anchor=clock, updated=[i for i in items.values() if i["version"] > since and i["id"] != "root"],
                         deleted=[i for i, at in deleted.items() if at > since])
    if path == "/tree":
        return 200, "\n".join(f"{i['name']}={data.get(i['id'], b'').decode()}" for i in items.values()).encode()
    if path == "/put":
        old = [i for i in items.values() if i["name"] == q["name"]]
        return 200, save(old[0], body) if old else create("root", q["name"], False, body)
    if path == "/create":
        return 200, create(q["parent"], q["name"], q["dir"] == "1", body)
    item = items.get(q.get("id", ""))
    if item is None:
        return 404, b""
    if path == "/item":
        return 200, item
    if path == "/content":
        return 200, data[item["id"]]
    if path == "/modify":
        if "contents" in q and int(q["base"]) != item["version"]:
            return 409, b""
        item.update({k: q[k] for k in ("name", "parent") if k in q})
        return 200, save(item, body if "contents" in q else None)
    if path == "/delete":
        clock += 1
        deleted[item["id"]] = clock
        del items[item["id"]]
        return 200, b""
    return 404, b""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with lock:
            status, out = answer(url.path, {k: v[0] for k, v in parse_qs(url.query).items()}, body)
            if not isinstance(out, bytes):
                out = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_POST = do_GET


ThreadingHTTPServer(("127.0.0.1", 8099), Handler).serve_forever()
