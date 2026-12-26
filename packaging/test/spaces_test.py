#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Tests of nerofs-spaces against stand-ins for NeroNet, NeroFS and the SMB bridge. Needs no rights."""
import contextlib
import http.server
import importlib.machinery
import importlib.util
import json
import os
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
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
        self.waiting, self.answers, self.reports, self.alerts = [], [], [], []
        self.takes_alerts = 204
        self.spaces, self.words, self.taken, self.down = [], [], set(), False
        self.lose_answers = 0
        self.closings_left, self.known = 5, True
        self.numbers_taken, self.busy = set(), False
        self.neronet = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.neronet.answer = self.on_neronet
        program.SERVER_SOCKET, program.BRIDGE_SOCKET = folder + "/fs", folder + "/smb"
        self.nerofs = UnixServer(program.SERVER_SOCKET, Handler)
        self.nerofs.answer = self.on_nerofs
        world = self

        class Bridge(socketserver.StreamRequestHandler):
            def handle(self):
                answer = json.dumps(world.on_bridge(json.loads(self.rfile.readline()))).encode()
                with contextlib.suppress(BrokenPipeError):
                    self.wfile.write(answer)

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
        if (method, path) == ("PUT", "/api/spaces/provider/storage"):
            if self.takes_alerts == 204:
                self.alerts.append(body)
            return self.takes_alerts,
        if method == "PUT":
            self.reports.append(body["spaces"])
            return 204,
        if self.lose_answers:
            self.lose_answers -= 1
            return 502, {}
        if not self.known:
            return 404, {}
        if body.get("number") in self.numbers_taken:
            return 409, {"error": "another space has this name or number", "code": "number_taken"}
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
        if self.busy:
            return 409, {"error": {"code": "busy", "message": "another change is running"}}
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

    def test_a_password_goes_before_a_slow_order(self):
        w = self.world
        w.turn(order("make", "anna", size=5))
        w.answers.clear()
        w.waiting += [order("limit", "anna", 1900000000, 6), order("first-password", "anna", 1900000000)]
        # One that is asked for while another order is under way does not wait for the ones behind it.
        usual = w.on_nerofs

        def busy(method, path, body, headers):
            if method == "PATCH" and body["space_limit"] == str(6 * GIB):
                w.waiting += [order("limit", "anna", 1900000000, 7, "last"), order("first-password", "anna", 1900000000, key="second")]
            return usual(method, path, body, headers)

        w.nerofs.answer = busy
        w.turn()
        self.assertEqual([o for o, _ in w.answers], ["spo-first-password-anna", "spo-limit-anna", "second", "last"])

    def test_no_password_is_made_for_somebody_who_left(self):
        w = self.world
        w.turn(order("make", "anna", size=5))
        usual = w.on_bridge

        def slow(request):
            # 45 seconds pass while the bridge makes accounts.
            w.waiting.clear()
            return usual(request)

        w.on_bridge = slow
        w.turn(order("first-password", "anna", 1900000000))
        self.assertNotIn("first-password", [request["word"] for request in w.words])
        w.on_bridge = usual
        self.assertEqual(w.turn(order("first-password", "anna", 1900000000, key="again")), {"done": True, "password": PASSWORD})

    def test_a_password_is_told_as_long_as_somebody_waits(self):
        w = self.world
        for name in ("WAIT", "PASSWORD_WITHIN"):
            self.addCleanup(setattr, program, name, getattr(program, name))
        program.WAIT = 0.01
        w.turn(order("make", "anna", size=5))
        w.lose_answers = 9
        self.assertEqual(w.turn(order("first-password", "anna", 1900000000)), {"done": True, "password": PASSWORD})
        for lost, known in ((1000000, True), (0, False)):
            w.answers.clear()
            w.lose_answers, w.known, program.PASSWORD_WITHIN = lost, known, 0.1
            w.waiting.append(order("first-password", "anna", 1900000000, key=f"over{lost}"))
            program.turn(w.record, w.client, {})
            self.assertEqual(w.answers, [])
            w.waiting.clear()

    def test_a_limit_between_two_gib_is_told(self):
        w = self.world
        w.turn(order("make", "anna", size=5))
        for limit, told in ((200 * 10 ** 9, 186), (5 * GIB, 5), (GIB - 1, None)):
            w.spaces[0]["space_limit"] = str(limit)
            program.report(w.record, w.client)
            self.assertEqual(w.reports[-1][0].get("size_gib"), told)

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
        w.record.remember_highest("spo-make-ben", 1900000000)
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

    def test_a_second_try_takes_nothing_that_was_there_before(self):
        w = self.world
        w.spaces.append({"name": "ben", "id": 1900000005, "open": True, "space_used": "9", "space_limit": str(5 * GIB)})
        # The first try finds no server, as after a start of the machine.
        w.down = True
        with self.assertRaises(OSError):
            w.turn(order("make", "ben", size=5))
        self.assertEqual(w.answers, [])
        w.down = False
        w.record = program.Record(w.path)
        self.assertEqual(w.turn(), {"done": False, "refusal": "name_taken"})
        self.assertTrue(w.spaces[0]["open"])
        self.assertEqual(w.reports[-1], [])
        # Nor when only the request itself was cut short.
        w.record.begin("spo-second")
        w.record.remember_highest("spo-second", 1900000005)
        self.assertEqual(w.turn(order("make", "ben", size=5, key="spo-second")), {"done": False, "refusal": "name_taken"})

    def test_a_busy_server_does_not_end_an_order(self):
        w = self.world
        w.turn(order("make", "anna", size=5))
        for n, kind in enumerate(("limit", "close"), start=1):
            w.busy = True
            w.turn(order(kind, "anna", 1900000000, 9 if kind == "limit" else None))
            self.assertEqual(len(w.answers), n)
            w.busy = False
            self.assertEqual(w.turn(), {"done": True})
        self.assertFalse(w.spaces[0]["open"])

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

    def test_a_number_that_neronet_gave_somebody_else_leaves_no_open_space(self):
        w = self.world
        # After an older copy of this server came back.
        w.numbers_taken, w.closings_left = {1900000000}, 0
        w.turn(order("make", "anna", size=5))
        self.assertEqual((w.answers, w.spaces[0]["open"]), ([], True))
        w.closings_left = 1
        self.assertEqual(w.turn(), {"done": False, "refusal": "number_taken"})
        self.assertFalse(w.spaces[0]["open"])
        self.assertTrue(any("first_id" in line for line in self.said))
        w.turn()
        self.assertEqual(len(w.answers), 1)
        # The next one has another number, and is as any other.
        self.assertEqual(w.turn(order("make", "ben", size=5)), {"done": True, "number": 1900000001})

    def test_the_same_when_the_order_is_over(self):
        w = self.world
        w.lose_answers = 1
        w.turn(order("make", "anna", size=5))
        self.assertTrue(w.spaces[0]["open"])
        w.waiting.clear()
        w.lose_answers, w.numbers_taken = 0, {1900000000}
        self.assertEqual(w.turn(), {"done": False, "refusal": "number_taken"})
        self.assertFalse(w.spaces[0]["open"])

    def test_any_other_refusal_closes_nothing(self):
        w = self.world
        w.known = False
        w.turn(order("make", "anna", size=5))
        self.assertTrue(w.spaces[0]["open"])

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

    def test_a_neronet_that_is_being_updated_refuses_nothing(self):
        w = self.world
        w.turn(order("make", "anna", size=5))
        usual, before = w.neronet.answer, json.dumps(w.record.spaces)
        lists = program.Lists(w.client, True)
        for updating in ((503, {"code": "updating"}), (502, None)):
            w.waiting.append(order("make", f"ben{updating[0]}", size=5))
            # While it is asked, and between the order and its answer.
            w.neronet.answer = lambda *_: updating
            with self.assertRaisesRegex(OSError, str(updating[0])) as refused:
                w.turn()
            self.assertNotIsInstance(refused.exception, (PermissionError, program.Unwanted))
            self.assertEqual(lists.send()[1], program.SEND_AGAIN)
            self.assertIsNone(lists.refused)
            w.neronet.answer = lambda method, *more: usual(method, *more) if method == "GET" else updating
            with self.assertRaises(OSError):
                w.turn()
            w.neronet.answer = usual
            self.assertTrue(w.turn()["done"])
        self.assertTrue(all(space["open"] for space in w.spaces))
        self.assertEqual([order for order, _ in w.answers], ["spo-make-anna", "spo-make-ben503", "spo-make-ben502"])
        self.assertEqual(w.record.spaces | json.loads(before), w.record.spaces)

    def test_a_wrong_token_is_said(self):
        self.world.client.token = "nfs_" + "b" * 43
        with self.assertRaisesRegex(PermissionError, "token"):
            self.world.turn()


def problem(code="disk-low", severity="warning", **more):
    return {"code": code, "severity": severity, "since": 1797990000, "subject": "00ff00ff00ff00ff"} | more


def said(*found, server="a1", at=100, **more):
    return json.dumps({"version": 1, "server": server, "at": at, "open": found} | more).encode() + b"\n"


def until(true, seconds=10):
    end = time.monotonic() + seconds
    while not true():
        if time.monotonic() > end:
            raise AssertionError("it did not happen in time")
        time.sleep(0.01)


class Alerts(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.world = World(folder.name)
        self.addCleanup(self.world.stop)
        for name, value in (("log", lambda text: None), ("ANSWER_WITHIN", 0.3), ("EXCHANGE", 0.5), ("PAUSE", 0.05)):
            self.addCleanup(setattr, program, name, getattr(program, name))
            setattr(program, name, value)
        self.clock = 0
        self.addCleanup(setattr, program, "now", program.now)
        program.now = lambda: self.clock
        self.lists = program.Lists(self.world.client, True)

    def ask(self, line, close=True):
        here, there = socket.socketpair()
        with here, there:
            here.sendall(line)
            if close:
                here.shutdown(socket.SHUT_WR)
            self.lists.answer(there)
            return json.loads(here.recv(4096))

    def test_a_list_goes_on_as_neronet_wants_it(self):
        self.assertEqual(self.ask(said(problem(name="secret"), path="/x")), {"taken": True})
        self.clock = 7
        self.assertEqual(self.lists.send(), (None, program.SEND_EVERY))
        self.assertEqual(self.world.alerts, [{"spaces": True, "storage": [
            {"server": "a1", "age_seconds": 7, "open": [problem()]}]}])
        # An empty list says that all is well, and is told too.
        self.ask(said(at=101))
        self.lists.send()
        self.assertEqual(self.world.alerts[-1]["storage"], [{"server": "a1", "age_seconds": 0, "open": []}])

    def test_what_is_not_a_list(self):
        good = json.loads(said(problem()))
        for change in ({"version": 2}, {"version": True}, {"server": "a b"}, {"server": 1}, {"at": "1"}, {"at": None}, {"open": None},
                       {"open": [problem()] * 257}, {"open": [7]}, {"open": [problem(code="Disk")]},
                       {"open": [problem(severity="x" * 17)]}, {"open": [problem(since=-1)]}, {"open": [problem(since=True)]},
                       {"open": [problem(subject="a/b")]}, {"open": [problem(code="disk-low\n")]}):
            answer = self.ask(json.dumps(good | change).encode() + b"\n")
            self.assertFalse(answer["taken"], change)
        for line in (b"[]\n", b"{\n", b"\xff\n", b"", said()[:-1], said() + said(), b" " * 70000 + b"\n", b"[" * 60000 + b"\n"):
            self.assertFalse(self.ask(line)["taken"], line[:20])
        # Somebody who says nothing does not hold it up.
        self.assertFalse(self.ask(b"{", close=False)["taken"])
        self.assertEqual(self.lists.held, {})
        # As long as it may be.
        self.assertTrue(self.ask(said(*[problem()] * 256))["taken"])

    def test_an_older_list_is_refused_until_the_clock_was_set_back(self):
        self.ask(said(problem(), at=100))
        self.assertIn("older", self.ask(said(at=99))["reason"])
        self.assertTrue(self.ask(said(problem(), at=100))["taken"])
        self.clock = 121
        self.assertTrue(self.ask(said(at=50))["taken"])

    def test_silence_and_last_words(self):
        self.ask(said(problem()))
        self.ask(said(server="b2", ends="stopped"))
        self.ask(said(server="c3", ends="off"))
        self.ask(said(server="d4", ends="gone"))
        self.lists.send()
        self.assertEqual({s["server"]: s.get("ends") for s in self.world.alerts[-1]["storage"]},
                         {"a1": None, "b2": "stopped", "c3": "off", "d4": None})
        # NeroNet has to notice that the others are silent, and that these said so.
        self.clock = 301
        self.lists.send()
        self.assertEqual([s["server"] for s in self.world.alerts[-1]["storage"]], ["b2", "c3"])
        self.clock = 7201
        self.lists.send()
        self.assertEqual(self.world.alerts[-1], {"spaces": True, "storage": []})

    def test_four_servers(self):
        for n in range(4):
            self.clock = n
            self.ask(said(server=f"s{n}", **({"ends": "off"} if n in (1, 2) else {})))
        self.ask(said(server="s4"))
        self.assertEqual(sorted(self.lists.held), ["s0", "s2", "s3", "s4"])
        self.ask(said(server="s5"))
        self.assertIn("more than 4", self.ask(said(server="s6"))["reason"])

    def test_taken_is_true_only_if_neronet_gets_it(self):
        w = self.world
        threading.Thread(target=self.lists.carry, daemon=True).start()
        until(lambda: w.alerts)
        self.assertEqual(self.ask(said(problem())), {"taken": True})
        self.assertEqual(w.alerts[-1]["storage"][0]["open"], [problem()])
        w.takes_alerts = 404
        self.assertIn("update it", self.ask(said(at=101))["reason"])
        self.assertIn("update it", self.ask(said(at=102))["reason"])
        w.takes_alerts = 401
        self.assertIn("does not know this token", self.ask(said(at=103))["reason"])
        # It works again without a restart.
        w.takes_alerts = 204
        self.assertEqual(self.ask(said(at=104)), {"taken": True})
        # Only away: it is held, and comes later.
        self.addCleanup(setattr, program, "SEND_AGAIN", program.SEND_AGAIN)
        program.SEND_AGAIN = 0.1
        w.takes_alerts = 502
        self.assertEqual(self.ask(said(problem("disk-full"), at=105)), {"taken": True})
        w.takes_alerts = 204
        until(lambda: w.alerts[-1]["storage"][0]["open"] == [problem("disk-full")])

    def test_the_whole_program(self):
        """As systemd starts it: the socket is there, a slow order holds no list up, and the last word gets out."""
        w = self.world
        path = self.folder + "/neronet.sock"
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(path)
        listener.listen()
        going = threading.Event()
        slow, w.on_bridge = w.on_bridge, lambda request: going.wait(20) and slow(request)
        self.addCleanup(going.set)
        w.waiting.append(order("make", "anna", size=1))

        def start(address):
            for name, text in (("address", address), ("token", TOKEN)):
                with open(f"{self.folder}/{name}", "w") as f:
                    f.write(text + "\n")
            run = subprocess.Popen(
                ["sh", "-c", 'exec 3<&0 0</dev/null; LISTEN_FDS=1 LISTEN_PID=$$ exec "$0" "$1" run', sys.executable,
                 HERE + "/../spaces/nerofs-spaces"], stdin=listener, stderr=subprocess.DEVNULL,
                env=os.environ | {"CREDENTIALS_DIRECTORY": self.folder, "STATE_DIRECTORY": self.folder,
                                  "NEROFS_SPACES_SOCKET": program.SERVER_SOCKET, "NEROFS_BRIDGE_SOCKET": program.BRIDGE_SOCKET})
            self.addCleanup(run.wait)
            self.addCleanup(run.kill)
            return run

        def tell(line):
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(10)
                connection.connect(path)
                connection.sendall(line)
                return json.loads(connection.recv(4096))

        address = f"http://127.0.0.1:{w.neronet.server_port}"
        run = start(address)
        until(lambda: w.spaces)
        self.assertEqual(tell(said(problem())), {"taken": True})
        until(lambda: any(a["storage"] for a in w.alerts))
        # The machine goes down: NeroFS says so, and at once this program ends too.
        self.assertEqual(tell(said(problem(), at=101, ends="stopped")), {"taken": True})
        run.send_signal(signal.SIGTERM)
        self.assertEqual(run.wait(10), 0)
        self.assertEqual(w.alerts[-1]["storage"][0]["ends"], "stopped")
        self.assertTrue(w.alerts[-1]["spaces"])
        # Without orders.
        w.alerts.clear()
        w.reports.clear()
        run = start(address + "\n" + program.ALERTS_ONLY)
        until(lambda: w.alerts)
        self.assertEqual(tell(said(at=102)), {"taken": True})
        self.assertFalse(w.alerts[-1]["spaces"])
        self.assertEqual((w.reports, w.answers), ([], []))


if __name__ == "__main__":
    unittest.main()
