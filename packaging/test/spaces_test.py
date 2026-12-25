#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Tests of nerofs-spaces against stand-ins for NeroNet, NeroFS and the SMB bridge. Needs no rights."""
import http.server
import importlib.machinery
import importlib.util
import json
import os
import socketserver
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
loader = importlib.machinery.SourceFileLoader("nerofs_spaces", HERE + "/../spaces/nerofs-spaces")
program = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(program)
GIB = 1024 ** 3
TOKEN = "nfs_" + "a" * 43
PASSWORD = "abcd-efgh-jkmn-pqrs-tuvw"


class Handler(http.server.BaseHTTPRequestHandler):
    def address_string(self):
        return "test"

    def log_message(self, *args):
        pass

    def reply(self, status, body=None, headers=()):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        for header in headers:
            self.send_header(*header)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"null")

    def handle_all(self):
        self.reply(*self.server.answer(self.command, self.path, self.body(), self.headers))

    do_GET = do_POST = do_PUT = do_PATCH = handle_all


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class World:
    """All three sides, as simple as they can be."""

    def __init__(self, folder):
        self.waiting, self.answers, self.reports = [], [], []
        self.spaces, self.words, self.taken, self.down = [], [], set(), False
        self.lose_answers = 0
        self.closings_left, self.known = 5, True
        self.neronet = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.neronet.answer = self.on_neronet
        program.SERVER_SOCKET, program.BRIDGE_SOCKET = folder + "/fs", folder + "/smb"
        self.nerofs = UnixServer(program.SERVER_SOCKET, Handler)
        self.nerofs.answer = self.on_nerofs
        world = self

        class Bridge(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(json.dumps(world.on_bridge(json.loads(self.rfile.readline()))).encode())

        self.bridge = UnixServer(program.BRIDGE_SOCKET, Bridge)
        self.servers = (self.neronet, self.nerofs, self.bridge)
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        self.client = program.NeroNet(f"http://127.0.0.1:{self.neronet.server_port}", TOKEN)
        self.path = folder + "/orders.json"
        self.record = program.Record(self.path)

    def stop(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()

    def on_neronet(self, method, path, body, headers):
        if headers["Authorization"] != f"Bearer {TOKEN}":
            return 401, {}
        if (method, path) == ("GET", "/api/spaces/provider/orders"):
            return 200, {"orders": self.waiting}
        if method == "PUT":
            self.reports.append(body["spaces"])
            return 204,
        if self.lose_answers:
            self.lose_answers -= 1
            return 502, {}
        if not self.known:
            return 404, {}
        order = path.rpartition("/")[2]
        self.answers.append((order, body))
        self.waiting = [o for o in self.waiting if o["id"] != order]
        return 204,

    def on_nerofs(self, method, path, body, headers):
        if self.down:
            return 503, {"error": {"code": "stopping", "message": "it stops"}}
        # As the server: a number of bytes is text (crates/nerofs-api).
        if body and not isinstance(body.get("space_limit", ""), str):
            return 400, {"error": {"code": "bad_request", "message": "bytes must be a string of decimal digits"}}
        name = path.removeprefix("/v1/spaces").strip("/").split("/")[0]
        if method == "GET":
            return 200, {"spaces": self.spaces}
        if method == "POST" and not name:
            for space in self.spaces:
                if space["name"] == body["name"]:
                    return (200, {"space": space, "changed": False}) if space["open"] else \
                        (409, {"error": {"code": "name_closed", "message": "a closed space has it"}})
            space = {"name": body["name"], "id": 1900000000 + len(self.spaces), "open": True, "space_used": "0",
                     "space_limit": body["space_limit"]}
            self.spaces.append(space)
            return 201, {"space": space, "changed": True}
        space = next(s for s in self.spaces if (s["name"], s["id"]) == (name, body["id"]))
        if method == "PATCH":
            space["space_limit"] = body["space_limit"]
        elif not self.closings_left:
            return 409, {"error": {"code": "too_many_closings", "message": "five in an hour"}}
        else:
            self.closings_left -= 1
            space["open"] = False
        return 200, {"space": space, "changed": True}

    def on_bridge(self, request):
        self.words.append(request)
        if request["word"] == "sync":
            return {"ok": True, "spaces": [
                {"name": s["name"], "id": s["id"], "reason": "name_taken" if s["name"] in self.taken else None}
                for s in self.spaces if s["open"]]}
        return {"ok": True, "password": PASSWORD}

    def turn(self, *orders):
        self.waiting += orders
        program.turn(self.record, self.client, {})
        return self.answers[-1][1] if self.answers else None


def order(kind, name, number=None, size=None, key=None):
    made = {"id": key or f"spo-{kind}-{name}", "kind": kind.replace("-", "_"), "name": name}
    return made | ({"number": number} if number else {}) | ({"size_gib": size} if size else {})


class Orders(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.world = World(folder.name)
        self.addCleanup(self.world.stop)
        log = program.log
        self.said = []
        program.log = self.said.append
        self.addCleanup(setattr, program, "log", log)

    def test_the_life_of_a_space(self):
        w = self.world
        self.assertEqual(w.turn(order("make", "anna", size=5)), {"done": True, "number": 1900000000})
        self.assertEqual(w.spaces[0]["space_limit"], str(5 * GIB))
        self.assertEqual(w.turn(order("limit", "anna", 1900000000, 7)), {"done": True})
        self.assertEqual(w.reports[-1], [
            {"number": 1900000000, "name": "anna", "open": True, "used_bytes": 0, "size_gib": 7}])
        self.assertEqual(w.turn(order("first-password", "anna", 1900000000)), {"done": True, "password": PASSWORD})
        self.assertEqual(w.words[-1], {"word": "first-password", "name": "anna", "id": 1900000000,
                                       "order": "spo-first-password-anna"})
        self.assertEqual(w.turn(order("close", "anna", 1900000000)), {"done": True})
        self.assertFalse(w.reports[-1][0]["open"])

    def test_the_password_is_written_nowhere(self):
        w = self.world
        w.turn(order("make", "anna", size=5))
        w.lose_answers = 1
        w.turn(order("first-password", "anna", 1900000000))
        self.assertEqual(w.answers[-1][1]["password"], PASSWORD)
        with open(w.path) as f:
            self.assertNotIn(PASSWORD, f.read())
        self.assertNotIn(PASSWORD, " ".join(self.said))
        # The same order again, as from a restored NeroNet.
        self.assertEqual(w.turn(order("first-password", "anna", 1900000000)), {"done": False, "refusal": "used"})

    def test_the_bridge_is_down(self):
        w = self.world
        w.turn(order("make", "anna", size=5))
        os.rename(program.BRIDGE_SOCKET, program.BRIDGE_SOCKET + ".away")
        self.assertEqual(w.turn(order("first-password", "anna", 1900000000)), {"done": False, "refusal": "failed"})
        os.rename(program.BRIDGE_SOCKET + ".away", program.BRIDGE_SOCKET)
        self.assertEqual(w.turn(order("first-password", "anna", 1900000000, key="again")),
                         {"done": True, "password": PASSWORD})

    def test_an_order_is_done_once(self):
        w = self.world
        w.turn(order("make", "anna", size=5))
        w.turn(order("close", "anna", 1900000000))
        w.spaces[0]["open"] = True    # by the owner of the file server
        w.record = program.Record(w.path)
        self.assertEqual(w.turn(order("close", "anna", 1900000000)), {"done": True})
        self.assertTrue(w.spaces[0]["open"])

    def test_a_cut_short_order_goes_on(self):
        w = self.world
        w.lose_answers = 1
        w.turn(order("make", "anna", size=5))
        self.assertEqual(w.answers, [])
        self.assertEqual(w.turn(), {"done": True, "number": 1900000000})
        # Cut short after the space was made, before that was written down.
        w.record.begin("spo-make-ben")
        w.spaces.append({"name": "ben", "id": 1900000007, "open": True, "space_used": "0", "space_limit": str(5 * GIB)})
        self.assertEqual(w.turn(order("make", "ben", size=5)), {"done": True, "number": 1900000007})

    def test_what_root_made_is_not_neronets(self):
        w = self.world
        w.spaces.append({"name": "root-made", "id": 1900000005, "open": True, "space_used": "9", "space_limit": str(5 * GIB)})
        self.assertEqual(w.turn(order("make", "root-made", size=5)), {"done": False, "refusal": "name_taken"})
        for n, kind in enumerate(("close", "limit", "first-password")):
            self.assertEqual(w.turn(order(kind, "root-made", 1900000005, 5 if kind == "limit" else None)),
                             {"done": False, "refusal": "not_ours"})
        self.assertTrue(w.spaces[0]["open"])
        self.assertEqual(w.reports[-1], [])

    def test_a_name_that_the_machine_uses(self):
        w = self.world
        w.taken.add("family")
        self.assertEqual(w.turn(order("make", "family", size=5)), {"done": False, "refusal": "name_taken"})
        self.assertFalse(w.spaces[0]["open"])

    def test_no_open_space_is_left_behind_when_closing_has_to_wait(self):
        w = self.world
        w.taken.add("family")
        w.closings_left = 0
        w.turn(order("make", "family", size=5))
        self.assertEqual((w.answers, w.spaces[0]["open"]), ([], True))
        w.closings_left = 1
        self.assertEqual(w.turn(), {"done": False, "refusal": "name_taken"})
        self.assertFalse(w.spaces[0]["open"])

    def test_a_space_is_told_also_when_its_order_is_over(self):
        w = self.world
        w.lose_answers = 9
        w.turn(order("make", "anna", size=5))
        w.waiting.clear()
        w.turn()
        w.lose_answers = 0
        w.record = program.Record(w.path)
        self.assertEqual(w.turn(), {"done": True, "number": 1900000000})
        w.turn()
        self.assertEqual(len(w.answers), 1)
        # A NeroNet that does not know the order is not told for ever.
        w.lose_answers = 2
        w.turn(order("make", "ben", size=5))
        w.waiting.clear()
        w.lose_answers, w.known = 0, False
        w.turn()
        w.known = True
        w.turn()
        self.assertEqual(len(w.answers), 1)

    def test_nerofs_is_down(self):
        w = self.world
        w.down = True
        with self.assertRaises(OSError):
            w.turn(order("make", "anna", size=5))
        self.assertEqual(w.answers, [])
        w.down = False
        self.assertEqual(w.turn(), {"done": True, "number": 1900000000})

    def test_strange_orders_are_left_alone(self):
        w = self.world
        for strange in (7, {}, order("make", "../x", size=5), order("make", "anna"), order("make", "anna", size=True),
                        order("wipe", "anna", 1), order("close", "anna"), order("make", "anna", size=5, key="a/b")):
            w.turn(strange)
            w.waiting.clear()
        self.assertEqual((w.answers, w.spaces), ([], []))

    def test_only_the_right_address(self):
        for bad in ("http://neronet.example.org", "ftp://x", "https://", "https://a/b", "https://u:p@a", "neronet",
                    "http://localhost.example.org", "http://192.168.1.2"):
            with self.assertRaises(ValueError, msg=bad):
                program.parse_address(bad)
        self.assertEqual(program.parse_address("https://neronet.example.org"), ("neronet.example.org", 443, True))
        # A redirect is not followed, with or without the token.
        self.world.neronet.answer = lambda *_: (302, None, [("Location", "http://127.0.0.1:1/")])
        with self.assertRaisesRegex(OSError, "302"):
            self.world.client.request("GET", "/orders")

    def test_another_neronet_gets_no_spaces(self):
        w, here, there = self.world, "https://one.example.org", "https://two.example.org"
        program.check_owner(w.path, there, None)
        w.record = program.Record(w.path, here)
        number = w.turn(order("make", "anna", size=1))["number"]
        program.check_owner(w.path, here + "/", None)
        with self.assertRaisesRegex(ValueError, "--moved.*--another"):
            program.check_owner(w.path, there, None)
        program.check_owner(w.path, there, "--moved")
        self.assertTrue(program.Record(w.path, there).owns("anna", number))
        program.forget_owner(w.path)
        w.record = program.Record(w.path, there)
        self.assertEqual(w.turn(order("close", "anna", number)), {"done": False, "refusal": "not_ours"})
        self.assertTrue(w.spaces[0]["open"])

    def test_a_wrong_token_is_said(self):
        self.world.client.token = "nfs_" + "b" * 43
        with self.assertRaisesRegex(PermissionError, "token"):
            self.world.turn()


if __name__ == "__main__":
    unittest.main()
