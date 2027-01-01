#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""A trial of the live backup with the real programs: a server that serves files over NFSv3 while nerofs-backup
saves it, is killed, goes on and restores.

Run: NEROFS_SERVER=/path/nerofs-server NEROFS_CLI=/path/nerofs python3 packaging/test/live_backup_test.py
Without these two every test is skipped. As root the server runs as user nobody and the tool as root, as on a real
machine; the space for the tests is below /var/tmp (LIVE_BACKUP_TMP names another place).
"""

import contextlib
import hashlib
import json
import os
import pwd
import random
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "nerofs-backup.py"
SERVER, CLI = os.environ.get("NEROFS_SERVER"), os.environ.get("NEROFS_CLI")
ROOT = os.geteuid() == 0
OWNER = pwd.getpwnam("nobody") if ROOT else pwd.getpwuid(os.geteuid())
SEED = int(os.environ.get("LIVE_BACKUP_SEED", "0")) or random.SystemRandom().randrange(1, 1 << 32)
MIB = 1 << 20
NFS, MOUNT = 100003, 100005


# ---- the few calls of NFSv3 (RFC 1813) that a trial needs ------------------------------------------


def opaque(data):
    return struct.pack(">I", len(data)) + data + bytes(-len(data) % 4)


class Reply:
    def __init__(self, data):
        self.data, self.at = data, 0

    def fixed(self, size):
        out = self.data[self.at:self.at + size]
        if len(out) != size:
            raise EOFError("short reply")
        self.at += size + -size % 4
        return out

    def u32(self):
        return struct.unpack(">I", self.fixed(4))[0]

    def u64(self):
        return struct.unpack(">Q", self.fixed(8))[0]

    def opaque(self):
        return self.fixed(self.u32())

    def attributes(self):
        """post_op_attr: (type, size), or None."""
        if not self.u32():
            return None
        data = self.fixed(84)
        return struct.unpack(">I", data[:4])[0], struct.unpack(">Q", data[20:28])[0]


class Client:
    """Talks to the export "/main" as user 1000."""

    def __init__(self, address):
        self.socket = socket.create_connection(address, timeout=60)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.xid = 0
        credential = struct.pack(">I", 1) + opaque(b"trial") + struct.pack(">III", 1000, 1000, 0)
        self.credential = struct.pack(">I", 1) + opaque(credential) + struct.pack(">II", 0, 0)
        self.root = self.call(MOUNT, 1, opaque(b"/main")).opaque()

    def close(self):
        self.socket.close()

    def receive(self, size):
        out = bytearray()
        while len(out) < size:
            chunk = self.socket.recv(size - len(out))
            if not chunk:
                raise ConnectionError("the server went away")
            out += chunk
        return bytes(out)

    def call(self, program, procedure, arguments):
        self.xid += 1
        body = struct.pack(">IIIIII", self.xid, 0, 2, program, 3, procedure) + self.credential + arguments
        self.socket.sendall(struct.pack(">I", 1 << 31 | len(body)) + body)
        data, last = b"", False
        while not last:
            mark = struct.unpack(">I", self.receive(4))[0]
            last = bool(mark >> 31)
            data += self.receive(mark & 0x7FFFFFFF)
        reply = Reply(data)
        head = [reply.u32() for _ in range(6)]
        if head != [self.xid, 1, 0, 0, 0, 0]:
            raise OSError(f"RPC {procedure}: {head}")
        if (status := reply.u32()) != 0:
            raise OSError(f"NFS procedure {procedure}: status {status}")
        return reply

    def find(self, path):
        handle = self.root
        for step in filter(None, path.split("/")):
            handle = self.call(NFS, 3, opaque(handle) + opaque(step.encode())).opaque()
        return handle

    def place(self, path):
        directory, _, name = path.rpartition("/")
        return opaque(self.find(directory)) + opaque(name.encode())

    def make(self, path, directory):
        attributes = struct.pack(">IIIIIII", 1, 0o755 if directory else 0o644, 0, 0, 0, 0, 0)
        kind = b"" if directory else struct.pack(">I", 1)
        reply = self.call(NFS, 9 if directory else 8, self.place(path) + kind + attributes[:28])
        reply.u32()
        return reply.opaque()

    def put(self, path, content):
        """A new file, on the disk of the server when this returns."""
        handle = self.make(path, False)
        self.write(handle, 0, content)

    def write(self, handle, offset, content):
        for start in range(0, len(content), MIB):
            part = content[start:start + MIB]
            self.call(NFS, 7, opaque(handle) + struct.pack(">QII", offset + start, len(part), 0) + opaque(part))
        self.call(NFS, 21, opaque(handle) + struct.pack(">QI", 0, 0))

    def remove(self, path):
        self.call(NFS, 12, self.place(path))

    def read(self, handle):
        out = bytearray()
        while True:
            reply = self.call(NFS, 6, opaque(handle) + struct.pack(">QI", len(out), MIB))
            reply.attributes()
            reply.u32()
            end = reply.u32()
            out += reply.opaque()
            if end:
                return bytes(out)

    def tree(self, handle=None, above="", lost=None):
        """Every path with the SHA-256 of its content, or None for a directory. A file that cannot be read is an
        error, or goes into `lost`."""
        handle, out = handle or self.root, {}
        cookie, verifier, end = 0, bytes(8), False
        found = []
        while not end:
            reply = self.call(NFS, 17, opaque(handle) + struct.pack(">Q", cookie) + verifier + struct.pack(">II", 4096, 65536))
            reply.attributes()
            verifier = reply.fixed(8)
            while reply.u32():
                reply.u64()
                name = reply.opaque().decode()
                cookie = reply.u64()
                kind, _ = reply.attributes()
                reply.u32()
                if name not in (".", ".."):
                    found.append((above + name, kind, reply.opaque()))
                else:
                    reply.opaque()
            end = bool(reply.u32())
        for path, kind, child in found:
            if kind == 2:
                out[path] = None
                out |= self.tree(child, path + "/", lost)
            else:
                try:
                    out[path] = digest(self.read(child))
                except OSError:
                    if lost is None:
                        raise
                    lost.append(path)
        return out


def digest(content):
    return hashlib.sha256(content).hexdigest()


# ---- the server and the tool -----------------------------------------------------------------------


@unittest.skipUnless(SERVER and CLI, "NEROFS_SERVER and NEROFS_CLI do not name the programs to try")
class LiveBackupTrial(unittest.TestCase):
    def setUp(self):
        place = tempfile.TemporaryDirectory(prefix="nerofs-live-", dir=os.environ.get("LIVE_BACKUP_TMP", "/var/tmp"))
        self.addCleanup(place.cleanup)
        self.work = Path(place.name)
        self.work.chmod(0o711)
        self.random = random.Random(SEED)
        self.backups = self.work / "backups"
        self.backups.mkdir(mode=0o700)
        # The server makes the directories of a dataset, its socket and its keys below this one.
        self.own = self.work / "own"
        self.own_directory(self.own)
        self.cli = self.work / "nerofs"
        self.cli.write_text(f'#!/bin/sh\nexec {CLI} "$@" --socket {self.own}/admin.sock\n')
        self.cli.chmod(0o755)
        self.keys = None
        self.server = None
        self.addCleanup(self.kill_server)
        self.files = {}

    def own_directory(self, path):
        path.mkdir(mode=0o700)
        os.chown(path, OWNER.pw_uid, OWNER.pw_gid)

    def as_server(self):
        return {"user": OWNER.pw_uid, "group": OWNER.pw_gid, "extra_groups": []} if ROOT else {}

    def configure(self, encrypted=False, at="live"):
        base = self.own / at
        lines = [
            "config_version = 2", "[admin]", f'socket = "{self.own}/admin.sock"',
            "[[zone]]", 'name = "lan"', "trusted = true", 'cidrs = ["127.0.0.0/8"]',
            "[[dataset]]", 'name = "main"', 'root_mode = "0777"', 'mode = "object"', "local_capacity_gib = 2",
            *(f'{part}_dir = "{base}/{part}"' for part in ("journal", "metadata", "data")),
            'key_holder = "disk"' if encrypted else "encryption = false",
            "[[export]]", 'name = "main"', 'dataset = "main"', 'zones = ["lan"]', "require_reserved_port = false",
            "[[listener]]", 'name = "nfs"', 'protocol = "nfs"', 'address = "127.0.0.1"', "port = 0", 'zones = ["lan"]',
        ]
        if encrypted:
            if self.keys is None:
                # Another disk than that of the backup and the dataset, as the server asks for.
                place = tempfile.TemporaryDirectory(prefix="nerofs-live-", dir="/dev/shm")
                self.addCleanup(place.cleanup)
                self.keys = Path(place.name)
                os.chown(self.keys, OWNER.pw_uid, OWNER.pw_gid)
                self.run_server("keygen", "--out", self.own / "kek")
            lines += [
                "[[key_holder]]", 'name = "disk"', 'kind = "local-file"', f'dir = "{self.own}/holder-{at}"',
                f'kek_file = "{self.own}/kek"', f'copy_dir = "{self.keys}"',
            ]
        config = self.work / f"{at}.toml"
        config.write_text("\n".join(lines) + "\n")
        config.chmod(0o644)
        return config

    def run_server(self, *arguments):
        done = subprocess.run(
            [SERVER, *map(str, arguments)], capture_output=True, text=True, check=False, timeout=60, cwd="/",
            **self.as_server(),
        )
        self.assertEqual(done.returncode, 0, done.stderr)

    def start_server(self, config):
        self.log = open(self.work / "server.log", "ab")
        self.addCleanup(self.log.close)
        start = self.log.tell()
        self.server = subprocess.Popen(
            [SERVER, "serve", "--config", str(config)], stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log,
            cwd="/", **self.as_server(),
        )
        end = time.monotonic() + 60
        while True:
            with open(self.work / "server.log", "rb") as f:
                f.seek(start)
                text = f.read().decode("utf-8", "replace")
            if "nerofs-server ready" in text:
                break
            self.assertIsNone(self.server.poll(), text)
            self.assertLess(time.monotonic(), end, text)
            time.sleep(0.05)
        [line] = [line for line in text.splitlines() if "listening" in line and "127.0.0.1:" in line]
        self.address = ("127.0.0.1", int(line.split("127.0.0.1:")[1].split()[0]))
        client = Client(self.address)
        self.addCleanup(client.close)
        return client

    def kill_server(self):
        if self.server is not None:
            self.server.kill()
            self.server.wait()
            self.server = None

    def stop_server(self):
        self.server.terminate()
        self.assertEqual(self.server.wait(timeout=60), 0)
        self.server = None

    def put(self, client, path, size):
        content = self.random.randbytes(size)
        client.put(path, content)
        self.files[path] = digest(content)

    def remove(self, client, path):
        client.remove(path)
        del self.files[path]

    def command(self, *arguments):
        return [sys.executable, str(TOOL), *map(str, arguments)]

    def create(self, config, *more):
        return self.command(
            "create", "--live", "--to", self.backups, "--config", config, "--cli", self.cli, "--server", SERVER,
            "--owner", OWNER.pw_name, "--workdir", self.work, "--orders", self.work / "no-orders", *more,
        )

    def tool(self, command, code=0):
        done = subprocess.run(command, capture_output=True, text=True, check=False, timeout=300)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        return done.stdout + done.stderr

    def finished(self):
        return sorted(p for p in self.backups.iterdir() if p.name.startswith("nerofs-"))

    def packs(self, backup):
        """The inode of each pack."""
        return {p.name: p.stat().st_ino for p in (backup / "main.data").glob("*.nfpk")}

    def no_image(self):
        for path in ("live/metadata/backup-image", "live/data/.backup-image"):
            self.assertFalse((self.own / path).exists(), path)

    def restore(self, backup, encrypted, lost=None):
        """Restores into new directories, serves them and returns every file. The live server is gone by then."""
        config = self.configure(encrypted, "restored")
        more = ["--original-is-gone"] if encrypted else []
        self.tool(self.command(
            "restore", "--from", backup, "--config", config, "--owner", OWNER.pw_name, "--server", SERVER,
            "--orders", self.work / "no-orders", *more,
        ))
        if encrypted:
            self.run_server("key-copy", "prepare", "--config", config, "--take-over")
        found = self.start_server(config).tree(lost=lost)
        self.stop_server()
        return {path: content for path, content in found.items() if content is not None}

    # ---- the trials ------------------------------------------------------------------------------

    def story(self, encrypted):
        config = self.configure(encrypted)
        if encrypted:
            self.run_server("key-copy", "prepare", "--config", config)
        client = self.start_server(config)
        if encrypted:
            # The root key from its other place, without which no drill counts.
            shutil.copy(self.own / "kek", self.own / "kek-kept")
            os.chown(self.own / "kek-kept", OWNER.pw_uid, OWNER.pw_gid)
            self.run_server("key-copy", "check", "--config", config, "--kek", self.own / "kek-kept")
        client.make("dir", True)
        client.make("dir/sub", True)
        for n in range(20):
            self.put(client, f"dir/file{n}", self.random.randrange(1, 300_000))
        self.put(client, "dir/sub/big", 20 * MIB + 77)
        self.tool(self.create(config))
        [first] = self.finished()
        self.no_image()

        for n in range(5):
            self.remove(client, f"dir/file{n}")
        self.put(client, "dir/sub/new", 5 * MIB)
        handle = client.find("dir/sub/big")
        client.write(handle, 7 * MIB + 5, b"changed" * 1000)
        self.files["dir/sub/big"] = digest(client.read(handle))
        # Somebody goes on writing during the second one.
        stop, written = threading.Event(), []

        def writer():
            other = Client(self.address)
            while not stop.is_set():
                name, content = f"during{len(written)}", os.urandom(50_000)
                other.put(name, content)
                written.append((name, digest(content)))
            other.close()

        thread = threading.Thread(target=writer)
        thread.start()
        try:
            time.sleep(1.1)
            before = len(written)
            said = self.tool(self.create(config, "--drill"))
        finally:
            stop.set()
            thread.join()
        second = self.finished()[-1]
        old, new = self.packs(first), self.packs(second)
        shared = {name for name in new if old.get(name) == new[name]}
        self.assertEqual(shared, set(old) & set(new), "a pack that the first backup has was copied again")
        self.assertTrue(shared)
        self.assertIn("drill passed", said)
        self.assertGreater(len(written), before)
        print(f"{'encrypted' if encrypted else 'plain'}: {len(old)} packs, then {len(new)}, of which {len(shared)} were "
              f"taken over; {len(written) - before} files written meanwhile", flush=True)
        shutil.rmtree(first)
        self.stop_server()

        # The backup is the dataset at one moment: what was written until then and nothing after it.
        found = self.restore(second, encrypted)
        # The last one can have its name but not its content yet.
        names = [name for name, _ in written if name in found]
        self.assertEqual(names, [name for name, _ in written[:len(names)]])
        self.assertGreaterEqual(len(names), before)
        whole = dict(written[:max(len(names) - 1, before)])
        last = set(names) - set(whole)
        self.assertEqual({p: d for p, d in found.items() if p not in last}, self.files | whole)

    def test_plain(self):
        self.story(False)

    def test_encrypted(self):
        self.story(True)

    def many_packs(self, client, name, count, size):
        """Each snapshot has the server put what was written until then into a pack."""
        for n in range(count):
            self.put(client, f"{name}{n}", size)
            subprocess.run(
                [self.cli, "snapshot", "create", "main", f"{name}{n}"], check=True, stdout=subprocess.DEVNULL, timeout=60
            )

    def logged(self):
        """The inode of each pack that an unfinished backup has finished."""
        out = {}
        for log in self.backups.glob(".nerofs-*/packs.log"):
            for line in log.read_text().splitlines():
                entry = json.loads(line) if line.endswith("}") else {}
                path = log.parent / "main.data" / entry.get("name", "torn")
                if path.exists():
                    out[entry["name"]] = path.stat().st_ino
        return out

    def test_the_tool_and_the_server_are_killed_again_and_again(self):
        config = self.configure()
        client = self.start_server(config)
        self.many_packs(client, "a", 25, 3 * MIB)
        self.tool(self.create(config))
        self.many_packs(client, "b", 40, 3 * MIB)
        start = time.monotonic()
        self.tool(self.create(config))
        length = time.monotonic() - start
        shutil.rmtree(self.finished()[-1])
        cut = kept = 0
        for n in range(12):
            how = (signal.SIGKILL, signal.SIGTERM)[n % 2]
            # What a killed run left.
            for image in self.own.glob("live/metadata/backup-image/*"):
                subprocess.run([self.cli, "backup-image", "release", "main", image.name], check=True, stdout=subprocess.DEVNULL)
            done, left = self.finished(), self.logged()
            child = subprocess.Popen(
                self.create(config), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True
            )
            time.sleep(self.random.uniform(0.1, length))
            # As systemd does it: every process of the run.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, how)
            said = child.communicate(timeout=60)[0]
            self.assertNotIn("Traceback", said)
            if child.returncode != 0:
                cut += 1
                if how == signal.SIGTERM:
                    self.no_image()
            else:
                self.assertEqual(self.logged(), {})
                self.assertEqual(len(self.finished()), len(done) + 1, said)
            now = self.logged()
            for backup in self.finished()[len(done):]:
                now |= self.packs(backup)
                self.tool(self.command("verify", "--from", backup))
                # So that there is something to copy again.
                shutil.rmtree(backup)
            self.assertEqual(left, {name: now.get(name) for name in left}, f"round {n}: finished work was lost; {said}")
            kept = max(kept, len(left))
        # The server is killed while a pack is copied. The backup fails and says so, and the next one goes on.
        slow = self.work / "slow.py"
        slow.write_text(
            "import runpy, os, sys, time\n"
            "real = os.fsync\n"
            "os.fsync = lambda fd: (time.sleep(0.05), real(fd))[1]\n"
            "sys.argv = sys.argv[1:]\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')\n"
        )
        shutil.rmtree(self.finished()[0])
        for path in self.backups.glob(".nerofs-2*"):
            shutil.rmtree(path)
        command = self.create(config)
        child = subprocess.Popen(
            [command[0], str(slow), *command[1:]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        while len(self.logged()) < 5:
            self.assertIsNone(child.poll())
            time.sleep(0.02)
        self.kill_server()
        client = self.start_server(config)
        said = child.communicate(timeout=200)[0]
        self.assertNotIn("Traceback", said)
        self.assertEqual(child.returncode, 1, said)
        self.assertEqual(self.finished(), [])
        self.no_image()
        left = self.logged()
        self.assertGreaterEqual(len(left), 5)
        self.tool(self.create(config, "--drill"))
        [backup] = self.finished()
        packs = self.packs(backup)
        self.assertEqual(left, {name: packs[name] for name in left})
        self.assertEqual([p.name for p in self.backups.glob("*nerofs-2*")], [backup.name])
        self.no_image()
        self.stop_server()
        self.assertEqual(self.restore(backup, False), self.files)
        print(f"{cut} of 12 runs were cut off ({length:.1f} s each); up to {kept} packs went from one to the next; "
              f"{len(left)} of {len(packs)} were there when the server was killed", flush=True)

    def test_a_pack_that_rotted_on_the_server(self):
        config = self.configure()
        client = self.start_server(config)
        self.many_packs(client, "a", 3, MIB)
        self.tool(self.create(config))
        self.many_packs(client, "b", 2, MIB)
        old = set(self.packs(self.finished()[0]))
        rotten = max((self.own / "live/data").glob("*.nfpk"), key=lambda p: p.stat().st_size * (p.name not in old))
        with open(rotten, "r+b") as f:
            f.seek(5000)
            byte = f.read(1)
            f.seek(5000)
            f.write(bytes([byte[0] ^ 1]))
        said = self.tool(self.create(config, "--drill"), code=1)
        self.assertIn(f"DAMAGED ON THE SERVER: {rotten.name}", said)
        backup = self.finished()[-1]
        self.assertFalse((backup / "drill-passed.json").exists())
        self.stop_server()
        print(f"a changed byte in {rotten.name} was found", flush=True)

    def test_a_pack_that_cannot_be_opened_costs_only_its_files(self):
        config = self.configure()
        client = self.start_server(config)
        self.many_packs(client, "a", 6, MIB)
        packs = sorted((self.own / "live/data").glob("*.nfpk"), key=lambda p: -p.stat().st_size)
        # The end of one, with which no dataset opens, and a block in the middle of another.
        self.zero(packs[0], packs[0].stat().st_size - 4096)
        self.zero(packs[1], packs[1].stat().st_size // 2)
        said = self.tool(self.create(config), code=1)
        self.assertIn("leaves it out: no dataset opens with it", said)
        self.assertIn("holds what is left of it", said)
        [backup] = self.finished()
        self.assertEqual({packs[0].name, packs[1].name} & set(self.packs(backup)), {packs[1].name})
        self.stop_server()
        lost = []
        found = self.restore(backup, False, lost)
        self.assertEqual(len(lost), 2)
        self.assertEqual(found, {path: content for path, content in self.files.items() if path not in lost})
        print(f"without {packs[0].name}: {len(found)} files are back, {len(lost)} are lost", flush=True)

    def test_a_damaged_pack_comes_from_an_older_backup(self):
        config = self.configure()
        client = self.start_server(config)
        self.many_packs(client, "a", 3, MIB)
        self.tool(self.create(config))
        [older] = self.finished()
        # Another one that shares nothing with it, in which the disk damaged a pack.
        newer = self.backups / "nerofs-20200101T000000Z"
        older.rename(newer)
        older = self.backups / "nerofs-20190101T000000Z"
        shutil.copytree(newer, older)
        pack = max((self.own / "live/data").glob("*.nfpk"), key=lambda p: p.stat().st_size)
        self.zero(newer / "main.data" / pack.name, 8192)
        self.assertIn(newer.name, self.tool(self.command("verify", "--from", newer), code=1))
        # The server's own lost its end since then.
        self.zero(pack, pack.stat().st_size - 4096)
        said = self.tool(self.create(config, "--drill"))
        self.assertIn(f"{older.name} has it whole", said)
        self.stop_server()
        self.assertEqual(self.restore(self.finished()[-1], False), self.files)
        print(f"{pack.name} came from the older backup", flush=True)

    def zero(self, path, offset):
        with open(path, "r+b") as f:
            f.seek(offset)
            f.write(bytes(4096))


if __name__ == "__main__":
    print(f"LIVE_BACKUP_SEED={SEED}", flush=True)
    unittest.main()
