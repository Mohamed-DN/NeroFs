#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Behaviour tests of the SMB bridge, run against a live bridge as two separate SMB clients.

Needs the Python package smbprotocol. Each test works in its own new directory and removes it.

  bridge_test.py --server HOST --port 445 --share NeroFS --user A:PASSWORD --user B:PASSWORD suite
  bridge_test.py ... load DIR LEDGER      write files until the server dies; the ledger gets one
                                          line for each file whose close was acknowledged
  bridge_test.py ... verify DIR LEDGER    every file of the ledger must be there, byte for byte

What suite deletes stays in the bins of the two users: "nerofs-smb-bridge empty-deleted NAME" removes it.
"""
import argparse
import contextlib
import hashlib
import ipaddress
import os
import random
import sys
import threading
import time
import traceback
import unicodedata
import uuid

import smbclient
from smbclient import shutil as smbshutil
from smbprotocol.connection import Connection, Dialects
from smbprotocol.exceptions import SMBException, SMBOSError, SMBResponseException
from smbprotocol.file_info import FileLinkInformation, InfoType
from smbprotocol.ioctl import CtlCode, IOCTLFlags, SMB2IOCTLRequest, SMB2IOCTLResponse
from smbprotocol.open import (
    CreateDisposition,
    FilePipePrinterAccessMask,
    ImpersonationLevel,
    LockFlags,
    Open,
    SMB2LockElement,
    SMB2SetInfoRequest,
)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

MIB = 1024 * 1024
SHARING_VIOLATION = 0xC0000043
LOCK_NOT_GRANTED = 0xC0000055
ACCESS_DENIED = 0xC0000022
WRITE_PROTECTED = 0xC00000A2
NOT_FOUND = (0xC0000034, 0xC000003A)


class Client:
    """One device: its own TCP connection, session and credentials."""

    def __init__(self, args, user):
        self.args = args
        self.name, self.password = user.split(":", 1)
        self.cache = {}
        self.kw = dict(username=self.name, password=self.password, port=args.port,
                       connection_cache=self.cache)
        smbclient.register_session(args.server, encrypt=True, **self.kw)
        self.root = rf"\\{args.server}\{args.share}"

    def path(self, *parts):
        return "\\".join([self.root, *parts])

    def open(self, path, mode="rb", share="rwd", **kw):
        kw.setdefault("buffering", 0)
        return smbclient.open_file(path, mode=mode, share_access=share, **kw, **self.kw)

    def write(self, path, data):
        with self.open(path, "wb") as f:
            for at in range(0, len(data), MIB):
                chunk = memoryview(data)[at:at + MIB]
                while len(chunk):
                    chunk = chunk[f.write(chunk):]

    def read(self, path):
        with self.open(path) as f:
            out = bytearray()
            while piece := f.read(MIB):
                out += piece
            return bytes(out)

    def __getattr__(self, name):
        def call(*a, **kw):
            return getattr(smbclient, name)(*a, **kw, **self.kw)
        return call

    def rmtree(self, path):
        smbshutil.rmtree(path, **self.kw)

    def close(self):
        with contextlib.suppress(Exception):
            smbclient.reset_connection_cache(connection_cache=self.cache)


def payload(seed, size):
    return random.Random(seed).randbytes(size)


def expect_error(statuses, call, *a, **kw):
    try:
        call(*a, **kw)
    except SMBOSError as e:
        code = e.ntstatus
    except SMBResponseException as e:
        code = e.status
    else:
        raise AssertionError(f"the call succeeded, expected one of {[hex(s) for s in statuses]}")
    assert code in statuses, f"status {code:#x}, expected {[hex(s) for s in statuses]}"


# --- access -----------------------------------------------------------------------------------

def raw_connect(args, dialect=None):
    c = Connection(uuid.uuid4(), args.server, args.port)
    c.connect(dialect, timeout=20)
    return c


def test_only_smb_311(args, a, b, d):
    for dialect in (Dialects.SMB_2_0_2, Dialects.SMB_2_1_0, Dialects.SMB_3_0_0, Dialects.SMB_3_0_2):
        try:
            c = raw_connect(args, dialect)
        except (SMBException, ValueError, OSError):
            continue
        c.disconnect(close=False)
        raise AssertionError(f"dialect {dialect:#x} was accepted")
    c = raw_connect(args)
    assert c.dialect == Dialects.SMB_3_1_1
    c.disconnect(close=False)


def test_plaintext_client_refused(args, a, b, d):
    c = raw_connect(args)
    try:
        s = Session(c, a.name, a.password, require_encryption=False)
        s.connect()
        assert s.encrypt_data, "the server did not demand encryption for the session"
        s.encrypt_data = False
        t = TreeConnect(s, a.root)
        try:
            t.connect()
        except SMBException:
            return
        raise AssertionError("an unencrypted tree connect was accepted")
    finally:
        with contextlib.suppress(Exception):
            c.disconnect(close=False)


def test_no_guest_no_wrong_password(args, a, b, d):
    for user, password in ((a.name, "wrong-password"), ("nobody", "x"), ("guest", "x"),
                           ("root", "x"), (a.name, b.password)):
        c = raw_connect(args)
        try:
            Session(c, user, password).connect()
        except SMBException:
            continue
        finally:
            with contextlib.suppress(Exception):
                c.disconnect(close=False)
        raise AssertionError(f"login as {user} succeeded")


def told_addresses(a):
    """The addresses of itself that the server tells its clients, for more connections (SMB multichannel)."""
    s = smbclient.register_session(a.args.server, **a.kw)
    t = TreeConnect(s, a.root)
    t.connect()
    ask = SMB2IOCTLRequest()
    ask["ctl_code"] = CtlCode.FSCTL_QUERY_NETWORK_INTERFACE_INFO
    ask["file_id"] = b"\xff" * 16
    ask["max_output_response"] = 65536
    ask["flags"] = IOCTLFlags.SMB2_0_IOCTL_IS_FSCTL
    answer = SMB2IOCTLResponse()
    answer.unpack(s.connection.receive(s.connection.send(ask, sid=s.session_id, tid=t.tree_connect_id))["data"].get_value())
    t.disconnect()
    entries, told = answer["buffer"].get_value(), set()
    # MS-SMB2 2.2.32.5: offset of the next entry; at 24 a socket address, IPv4 (2) or IPv6 (0x17).
    while entries:
        family = int.from_bytes(entries[24:26], "little")
        told.add(str(ipaddress.ip_address(entries[28:32] if family == 2 else entries[32:48])))
        following = int.from_bytes(entries[:4], "little")
        entries = entries[following:] if following else b""
    return told


def test_only_the_chosen_address_is_told(args, a, b, d):
    told = told_addresses(a)
    print(f"    the server tells: {', '.join(sorted(told)) or 'nothing'}", end="", flush=True)
    assert not args.address or told == {args.address}, f"expected only {args.address}"


def test_no_remote_administration(args, a, b, d):
    """Samba would take every session for its administrator, see smb.conf."""
    c = raw_connect(args)
    try:
        s = Session(c, a.name, a.password, require_encryption=True)
        s.connect()
        t = TreeConnect(s, rf"\\{args.server}\IPC$")
        t.connect()
        for pipe in ("samr", "lsarpc", "winreg", "svcctl", "srvsvc", "netlogon", "wkssvc", "eventlog"):
            try:
                Open(t, pipe).create(
                    ImpersonationLevel.Impersonation,
                    FilePipePrinterAccessMask.FILE_READ_DATA | FilePipePrinterAccessMask.FILE_WRITE_DATA,
                    0, 3, CreateDisposition.FILE_OPEN, 0)
            except SMBException:
                continue
            raise AssertionError(f"the service {pipe} answers")
    finally:
        with contextlib.suppress(Exception):
            c.disconnect(close=False)


# --- names, metadata --------------------------------------------------------------------------

NAMES = [
    "è già perché.txt",
    unicodedata.normalize("NFD", "è decomposto é.txt"),
    "famiglia 👨‍👩‍👧‍👦 🇮🇹.jpg",
    "日本語のファイル.pdf",
    "a b  c [x] {y} #1 %20 & 'q' ~.txt",
    ".hidden",
    "._appledouble-like",
    "x" * 251 + ".txt",
]


def test_names(args, a, b, d):
    for i, n in enumerate(NAMES):
        a.write(d + "\\" + n, payload(i, 100 + i))
    seen = set(b.listdir(d))
    assert seen == set(NAMES), f"lost {set(NAMES) - seen}, extra {seen - set(NAMES)}"
    for i, n in enumerate(NAMES):
        assert b.read(d + "\\" + n) == payload(i, 100 + i), n
        b.rename(d + "\\" + n, d + "\\r" + str(i))
    assert sorted(a.listdir(d)) == sorted(f"r{i}" for i in range(len(NAMES)))


def test_case_insensitive_lookup(args, a, b, d):
    a.write(d + "\\Photo.JPG", b"one")
    assert b.read(d + "\\photo.jpg") == b"one"
    b.write(d + "\\PHOTO.jpg", b"two")
    assert a.listdir(d) == ["Photo.JPG"], a.listdir(d)


def test_file_ids_and_times(args, a, b, d):
    a.write(d + "\\t", b"x")
    stamp = 1_600_000_000
    a.utime(d + "\\t", times=(stamp, stamp))
    st = b.stat(d + "\\t")
    assert int(st.st_mtime) == stamp, st.st_mtime
    ids = [e.inode() for e in b.scandir(d)]
    assert ids and all(ids), "a directory listing has a zero file id"


def test_free_space(args, a, b, d):
    v = a.stat_volume(a.root + "\\")
    assert 0 < v.caller_available_size <= v.total_size, v
    print(f"    total {v.total_size // MIB} MiB, free {v.caller_available_size // MIB} MiB", end="")


def test_many_files(args, a, b, d):
    for i in range(300):
        a.write(f"{d}\\n{i:04}", b"%d" % i)
    assert len(b.listdir(d)) == 300


# --- streams (Apple metadata) -----------------------------------------------------------------

def test_streams(args, a, b, d):
    f = d + "\\doc.txt"
    a.write(f, b"body")
    tags = payload(5, 5000)
    a.write(f + ":com.apple.metadata_kMDItemUserTags:$DATA", tags)
    info = b"AFP\0" + (0x00000100).to_bytes(4, "big") + bytes(8) + b"TEXTttxt" + bytes(36)
    a.write(f + ":AFP_AfpInfo:$DATA", info)
    assert b.read(f + ":com.apple.metadata_kMDItemUserTags:$DATA") == tags
    a.rename(f, d + "\\renamed.txt")
    f = d + "\\renamed.txt"
    assert b.read(f + ":com.apple.metadata_kMDItemUserTags:$DATA") == tags, "lost by the rename"
    assert b.read(f + ":AFP_AfpInfo:$DATA")[16:24] == b"TEXTttxt"
    assert b.read(f) == b"body"
    names = {s.name for s in b.liststreams(f)}
    assert any("UserTags" in n for n in names), names
    assert b.listdir(d) == ["renamed.txt"], "streams are visible as files"
    assert not [n for n in b.listdir(b.root + "\\") if "stream" in n.lower()]
    # Where Samba keeps them no client can go, neither by name nor with "..".
    for path in ("\\.nerosmb-streams", "\\..\\.nerosmb-streams", "\\x\\..\\..\\.nerosmb-streams"):
        try:
            b.listdir(b.root + path)
        except (OSError, SMBException):
            continue
        raise AssertionError(f"{path} can be opened")
    b.remove(f)
    a.write(f, b"new")
    assert not [s.name for s in a.liststreams(f) if "UserTags" in s.name], "stale stream"


# --- two clients on one file ------------------------------------------------------------------

def test_share_modes(args, a, b, d):
    f = d + "\\doc"
    a.write(f, b"1")
    with a.open(f, "r+b", share="r"):
        expect_error([SHARING_VIOLATION], lambda: b.open(f, "r+b", share="rwd").close())
        assert b.read(f) == b"1"
    b.write(f, b"2")
    assert a.read(f) == b"2"


def lock(handle, offset, length, flags):
    e = SMB2LockElement()
    e["offset"], e["length"], e["flags"] = offset, length, flags
    handle.fd.lock([e])


def test_byte_range_locks(args, a, b, d):
    f = d + "\\db"
    a.write(f, bytes(100))
    now = LockFlags.SMB2_LOCKFLAG_FAIL_IMMEDIATELY
    excl = LockFlags.SMB2_LOCKFLAG_EXCLUSIVE_LOCK | now
    with a.open(f, "r+b") as fa, b.open(f, "r+b") as fb:
        lock(fa, 0, 10, excl)
        expect_error([LOCK_NOT_GRANTED], lock, fb, 5, 10, excl)
        lock(fb, 50, 10, excl)
        lock(fa, 0, 10, LockFlags.SMB2_LOCKFLAG_UNLOCK)
        lock(fb, 5, 10, excl)


def test_locked_counter(args, a, b, d):
    """Two clients raise one number under a lock: any lost update shows in the total."""
    f = d + "\\counter"
    a.write(f, b"%08d" % 0)
    errors = []

    def work(c):
        try:
            for _ in range(40):
                while True:
                    try:
                        with c.open(f, "r+b", share="r") as h:
                            n = int(h.read(8))
                            h.seek(0)
                            h.write(b"%08d" % (n + 1))
                        break
                    except SMBOSError as e:
                        if e.ntstatus != SHARING_VIOLATION:
                            raise
                        time.sleep(random.random() / 100)
        except Exception as e:  # noqa: BLE001  reported by the main thread
            errors.append(e)

    ts = [threading.Thread(target=work, args=(c,)) for c in (a, b)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errors, errors
    assert int(a.read(f)) == 80, a.read(f)


def test_reader_sees_new_data(args, a, b, d):
    f = d + "\\live"
    a.write(f, b"old")
    with b.open(f) as r:
        assert r.read(10) == b"old"
        with a.open(f, "r+b") as w:
            w.write(b"newer")
        r.seek(0)
        assert r.read(10) == b"newer"


# --- rename, delete ---------------------------------------------------------------------------

def test_replace(args, a, b, d):
    a.write(d + "\\old", b"old")
    a.write(d + "\\tmp", b"new")
    a.replace(d + "\\tmp", d + "\\old")
    assert b.listdir(d) == ["old"] and b.read(d + "\\old") == b"new"


def test_move_directory(args, a, b, d):
    a.makedirs(d + "\\x\\y")
    a.write(d + "\\x\\y\\f", b"f")
    a.mkdir(d + "\\z")
    a.rename(d + "\\x", d + "\\z\\x")
    assert b.read(d + "\\z\\x\\y\\f") == b"f"
    b.rmtree(d + "\\z")
    assert a.listdir(d) == []


def test_rename_while_open(args, a, b, d):
    a.write(d + "\\f", b"one")
    with b.open(d + "\\f") as r:
        a.rename(d + "\\f", d + "\\g")
        assert r.read(10) == b"one"
    assert b.listdir(d) == ["g"]


def test_delete_while_open(args, a, b, d):
    f = d + "\\f"
    a.write(f, b"still here")
    with b.open(f) as r:
        a.remove(f)
        assert r.read(100) == b"still here"
    assert a.listdir(d) == [], a.listdir(d)
    a.write(f, b"again")
    assert b.read(f) == b"again"


# --- deleted files ----------------------------------------------------------------------------

def deleted(client, d, *parts):
    """Where the client finds what it deleted in the test directory d."""
    return "\\".join([rf"\\{client.args.server}\{client.name}-deleted", d.rsplit("\\", 1)[1], *parts])


def test_deleted_file_comes_back(args, a, b, d):
    f, content = d + "\\Città 🏖.jpg", payload(3, 300_000)
    for i in range(2):
        a.write(f, content + bytes([i]))
        a.write(f + ":tag", b"red")
        a.remove(f)
    a.write(d + "\\kept", b"kept")
    assert a.listdir(d) == ["kept"]
    names = sorted(a.listdir(deleted(a, d)))
    assert names == ["Città 🏖.jpg", "Copy #1 of Città 🏖.jpg"], names
    found = {a.read(deleted(a, d, n)) for n in names}
    assert found == {content + b"\0", content + b"\1"}, "other content"
    # A file that was taken back is an ordinary file, and can be deleted again.
    a.write(f, a.read(deleted(a, d, names[0])))
    a.write(f + ":tag", b"blue")
    assert b.read(f + ":tag") == b"blue"
    a.remove(f)
    assert len(a.listdir(deleted(a, d))) == 3


def test_deleted_files_are_read_only(args, a, b, d):
    """Somebody who takes that share for the ordinary folder loses nothing there."""
    a.write(d + "\\f", b"kept")
    a.remove(d + "\\f")
    a.write(d + "\\g", b"other")
    top = rf"\\{args.server}\{a.name}-deleted"
    for call, *rest in ((a.remove, deleted(a, d, "f")), (a.write, deleted(a, d, "f"), b"x"),
                        (a.write, deleted(a, d, "f:tag"), b"x"), (a.write, deleted(a, d, "new"), b"x"),
                        (a.write, top + "\\new", b"x"), (a.mkdir, top + "\\new"), (a.rmdir, deleted(a, d)),
                        (a.rename, deleted(a, d, "f"), deleted(a, d, "h"))):
        expect_error((ACCESS_DENIED, WRITE_PROTECTED), call, *rest)
    # Samba does not look at "read only" for a second name.
    link = FileLinkInformation()
    link["file_name"] = d.rsplit("\\", 1)[1] + "\\second"
    request = SMB2SetInfoRequest()
    request["info_type"] = InfoType.SMB2_0_INFO_FILE
    request["file_info_class"] = link.INFO_CLASS
    request["buffer"] = link
    with a.open(deleted(a, d, "f"), desired_access=FilePipePrinterAccessMask.FILE_READ_ATTRIBUTES) as f:
        handle = f.fd
        request["file_id"] = handle.file_id
        tree = handle.tree_connect
        sent = handle.connection.send(request, tree.session.session_id, tree.tree_connect_id)
        expect_error((ACCESS_DENIED, WRITE_PROTECTED), handle.connection.receive, sent)
    assert a.listdir(deleted(a, d)) == ["f"] and a.read(deleted(a, d, "f")) == b"kept"


def test_deleted_while_open_on_an_apple_device(args, a, b, d):
    """It renames the file first, to a name that it shows to nobody."""
    for i, content in enumerate((b"\xff\xd8\xff\xe0photo", b"\xff\xd8\xff\xe0photo", b"text")):
        a.write(d + "\\f", content)
        with a.open(d + "\\f"):
            a.rename(d + "\\f", d + f"\\.smbdeleteAAA{i}")
            a.remove(d + f"\\.smbdeleteAAA{i}")
    # The names change when the share is opened, so open it in a session of its own.
    later = Client(args, f"{a.name}:{a.password}")
    names = later.listdir(deleted(later, d))
    assert len(names) == 3 and all(n.startswith("Deleted 2") for n in names), names
    assert len([n for n in names if n.endswith(".jpg")]) == 2, names
    assert {later.read(deleted(later, d, n)) for n in names} == {b"\xff\xd8\xff\xe0photo", b"text"}
    later.close()


def test_deleted_folder_comes_back(args, a, b, d):
    a.makedirs(d + "\\x\\y")
    a.write(d + "\\x\\y\\f", b"f")
    a.rmtree(d + "\\x")
    assert a.listdir(d) == []
    assert a.read(deleted(a, d, "x", "y", "f")) == b"f"


def test_deleted_while_open_comes_back(args, a, b, d):
    a.write(d + "\\f", b"still here")
    with b.open(d + "\\f") as r:
        a.remove(d + "\\f")
        assert r.read(100) == b"still here"
    # Samba moves it when the last one closes it, and counts it as deleted by that one (docs, section 5).
    assert b.read(deleted(b, d, "f")) == b"still here"


def test_empty_files_are_not_kept(args, a, b, d):
    for name in ("empty", ".DS_Store", "._x"):
        a.write(d + "\\" + name, b"" if name == "empty" else b"x")
        a.remove(d + "\\" + name)
    expect_error(NOT_FOUND, a.listdir, deleted(a, d))


def test_deleted_files_are_private(args, a, b, d):
    for c in (a, b):
        c.write(d + "\\" + c.name, b"secret")
        c.remove(d + "\\" + c.name)
    for own, other in ((a, b), (b, a)):
        assert own.listdir(deleted(own, d)) == [own.name]
        expect_error((ACCESS_DENIED,), own.listdir, deleted(other, d))
    top = a.path()
    assert not [n for n in a.listdir(top) if n.startswith(".nero")]
    for name in (".nerosmb-deleted", ".NEROSMB-Deleted", ".nerosmb-deleted\\" + b.name):
        expect_error(NOT_FOUND, a.listdir, a.path(name))
        expect_error(NOT_FOUND, a.mkdir, a.path(name, "x"))
        expect_error(NOT_FOUND, a.rename, d, a.path(name, "x"))
    # A phone may write the name with a capital letter.
    capital = Client(args, f"{a.name.capitalize()}:{a.password}")
    capital.write(d + "\\capital", b"x")
    capital.remove(d + "\\capital")
    capital.close()
    assert sorted(a.listdir(deleted(a, d))) == sorted([a.name, "capital"])


# --- sizes ------------------------------------------------------------------------------------

def test_large_file(args, a, b, d):
    f = d + "\\big"
    block = payload(1, 4 * MIB)
    want = hashlib.sha256()
    start = time.monotonic()
    with a.open(f, "wb") as h:
        for i in range(args.large_mib // 4):
            piece = i.to_bytes(8, "big") + block[8:]
            want.update(piece)
            view = memoryview(piece)
            while len(view):
                view = view[h.write(view[:MIB]):]
    wrote = time.monotonic() - start
    got = hashlib.sha256()
    start = time.monotonic()
    with b.open(f) as h:
        while piece := h.read(MIB):
            got.update(piece)
    assert got.digest() == want.digest(), "content differs"
    size = args.large_mib // 4 * 4
    print(f"    {size} MiB, write {size / wrote:.0f} MiB/s, read "
          f"{size / (time.monotonic() - start):.0f} MiB/s", end="")


def test_beyond_4_gib(args, a, b, d):
    f = d + "\\sparse"
    at = 5 * 1024 * MIB + 123
    with a.open(f, "w+b") as h:
        h.seek(at)
        h.write(b"end")
    assert b.stat(f).st_size == at + 3
    with b.open(f) as h:
        h.seek(at - 2)
        assert h.read(10) == b"\0\0end"
    a.truncate(f, 10)
    assert b.stat(f).st_size == 10


# --- crash tools ------------------------------------------------------------------------------

def load(args, client, directory, ledger):
    d = client.path(directory)
    client.makedirs(d, exist_ok=True)
    with open(ledger, "w", encoding="utf-8") as out:
        for i in range(1_000_000):
            size = random.choice([10, 5000, 300_000, 3 * MIB])
            data = payload(i, size)
            client.write(f"{d}\\f{i:06}", data)   # returns after the server acknowledged CLOSE
            out.write(f"f{i:06} {size} {hashlib.sha256(data).hexdigest()}\n")
            out.flush()


def verify(args, client, directory, ledger):
    d = client.path(directory)
    with open(ledger, encoding="utf-8") as f:
        want = [line.split() for line in f]
    bad = []
    for name, size, digest in want:
        try:
            data = client.read(f"{d}\\{name}")
        except (SMBException, OSError) as e:
            bad.append(f"{name}: {e}")
            continue
        if len(data) != int(size) or hashlib.sha256(data).hexdigest() != digest:
            bad.append(f"{name}: {len(data)} bytes of {size}, or other content")
    extra = sorted(set(client.listdir(d)) - {w[0] for w in want})
    print(f"{len(want)} acknowledged files, {len(bad)} damaged or missing; "
          f"unfinished files left behind: {extra}")
    for line in bad[:20]:
        print("  " + line)
    return not bad and bool(want)


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--server", required=True)
    p.add_argument("--port", type=int, default=445)
    p.add_argument("--share", default="NeroFS")
    p.add_argument("--user", action="append", required=True, metavar="NAME:PASSWORD")
    p.add_argument("--large-mib", type=int, default=256)
    p.add_argument("--address", help="the one that was given to install, if any")
    p.add_argument("--only", default="", help="run the tests whose name contains this")
    p.add_argument("--skip", action="append", default=[], help="leave out the test with this name")
    p.add_argument("command", choices=["suite", "load", "verify"])
    p.add_argument("rest", nargs="*")
    args = p.parse_args()

    a = Client(args, args.user[0])
    if args.command != "suite":
        return 0 if {"load": load, "verify": verify}[args.command](args, a, *args.rest) else 1

    b = Client(args, args.user[1])
    failed = []
    tests = [(n[5:], f) for n, f in globals().items()
             if n.startswith("test_") and args.only in n and n[5:] not in args.skip]
    for name, test in tests:
        d = a.path(f"bridge-test-{uuid.uuid4().hex[:8]}")
        a.mkdir(d)
        start = time.monotonic()
        try:
            test(args, a, b, d)
            print(f"  ok    {name} ({time.monotonic() - start:.1f} s)", flush=True)
        except Exception:  # noqa: BLE001  one failing test must not stop the others
            failed.append(name)
            print(f"  FAIL  {name}\n{traceback.format_exc()}", flush=True)
        try:
            a.rmtree(d)
        except Exception as e:  # noqa: BLE001
            failed.append(name + " (cleanup)")
            print(f"  FAIL  {name}: cannot remove its directory: {e}", flush=True)
    print(f"{len(tests)} tests, {len(failed)} failed: {', '.join(failed) or 'none'}")
    a.close()
    b.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
