// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! MB-2b end to end: the NFSv3 procedures over real sockets and a real dataset (WP-MB2: R-MB2-11,
//! R-MB2-12, R-MB2-17, R-MB2-27, R-MB2-30 to R-MB2-33).
//!
//! Each test builds its requests from the RFC 1813 layout by hand and parses the replies field by
//! field, so a wrong order or width fails here and not only against a Linux client (that is MB-4).
//!
//! Zones are told apart by source address: `127.0.0.2` is zone `lan`, `127.0.0.3` is zone `lab`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use nerofs_core::audit::{AuditEvent, EventKind};
use nerofs_core::config::Config;
use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_nfs::record::frame;
use nerofs_nfs::rpc::{encode_auth_sys, encode_call};
use nerofs_nfs::xdr::{XdrReader, XdrWriter};
use nerofs_server::{
    AuditQuery, HandlerRegistry, NfsStack, Record, Server, ServerOptions, ShownName,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

const NFS: u32 = 100_003;
const MOUNT: u32 = 100_005;

// nfsstat3
const OK: u32 = 0;
const PERM: u32 = 1;
const NOENT: u32 = 2;
const ACCES: u32 = 13;
const EXIST: u32 = 17;
const XDEV: u32 = 18;
const NOTDIR: u32 = 20;
const ISDIR: u32 = 21;
const INVAL: u32 = 22;
const FBIG: u32 = 27;
const NAMETOOLONG: u32 = 63;
const NOTEMPTY: u32 = 66;
const DQUOT: u32 = 69;
const STALE: u32 = 70;
const BADHANDLE: u32 = 10001;
const NOT_SYNC: u32 = 10002;
const BAD_COOKIE: u32 = 10003;
const NOTSUPP: u32 = 10004;
const TOOSMALL: u32 = 10005;
const SERVERFAULT: u32 = 10006;
const JUKEBOX: u32 = 10008;

// procedures
const GETATTR: u32 = 1;
const SETATTR: u32 = 2;
const LOOKUP: u32 = 3;
const ACCESS: u32 = 4;
const READLINK: u32 = 5;
const READ: u32 = 6;
const WRITE: u32 = 7;
const CREATE: u32 = 8;
const MKDIR: u32 = 9;
const SYMLINK: u32 = 10;
const MKNOD: u32 = 11;
const REMOVE: u32 = 12;
const RMDIR: u32 = 13;
const RENAME: u32 = 14;
const LINK: u32 = 15;
const READDIR: u32 = 16;
const READDIRPLUS: u32 = 17;
const FSSTAT: u32 = 18;
const FSINFO: u32 = 19;
const PATHCONF: u32 = 20;
const COMMIT: u32 = 21;

const UNSTABLE: u32 = 0;
const FILE_SYNC: u32 = 2;

fn config_text(root: &Path) -> String {
    let r = root.display();
    format!(
        "config_version = 2\n\
         [[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"127.0.0.2/32\"]\n\
         [[zone]]\nname = \"lab\"\ntrusted = true\ncidrs = [\"127.0.0.3/32\"]\n\
         [[dataset]]\nname = \"tank\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n\
         [[dataset]]\nname = \"scratch\"\njournal_dir = \"{r}/j2\"\nmetadata_dir = \"{r}/m2\"\ndata_dir = \"{r}/d2\"\n\
         [[export]]\nrequire_reserved_port = false\nname = \"proj\"\ndataset = \"tank\"\npath = \"/proj\"\nzones = [\"lan\"]\n\
         [[export]]\nrequire_reserved_port = false\nname = \"other\"\ndataset = \"tank\"\npath = \"/other\"\nzones = [\"lan\"]\n\
         [[export]]\nrequire_reserved_port = false\nname = \"two\"\ndataset = \"scratch\"\npath = \"/\"\nzones = [\"lan\"]\n\
         [[export]]\nrequire_reserved_port = false\nname = \"labonly\"\ndataset = \"tank\"\npath = \"/proj\"\nzones = [\"lab\"]\n\
         [[listener]]\nname = \"nfs-lan\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n\
         [[listener]]\nname = \"nfs-lab\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lab\"]\n"
    )
}

fn load(root: &Path) -> Config {
    Config::from_toml_bytes(config_text(root).as_bytes()).expect("config")
}

struct Running {
    stack: NfsStack,
    registry: HandlerRegistry,
    shutdown: nerofs_server::ShutdownHandle,
    run: tokio::task::JoinHandle<nerofs_server::DrainReport>,
    nfs_lan: SocketAddr,
    nfs_lab: SocketAddr,
}

/// Opens the stack and serves it. The directories the exports point at are made first, open to
/// everyone (the tests act as ordinary users).
async fn start(config: &Config) -> Running {
    serve(config, NfsStack::open(config).expect("open datasets")).await
}

async fn serve(config: &Config, stack: NfsStack) -> Running {
    {
        let tank = stack
            .dataset("tank")
            .expect("tank")
            .vfs()
            .expect("native")
            .clone();
        let root = Principal::root();
        for name in [&b"proj"[..], b"other"] {
            if tank.lookup(&root, InodeId::ROOT, name).is_err() {
                tank.mkdir(&root, InodeId::ROOT, name, 0o777)
                    .expect("mkdir");
            }
        }
        // The root of the second dataset is open too.
        if let Some(two) = stack.dataset("scratch") {
            let open = nerofs_vfs::SetAttr {
                mode: Some(0o777),
                ..nerofs_vfs::SetAttr::default()
            };
            two.vfs()
                .expect("native")
                .setattr(&root, InodeId::ROOT, open)
                .expect("chmod");
        }
    }
    let mut registry = HandlerRegistry::new();
    stack.register(&mut registry);
    let server = Server::start(config, &registry, ServerOptions::default())
        .await
        .expect("start");
    let addrs = server.local_addrs();
    stack.publish_ports(&addrs);
    let addr = |name: &str| {
        addrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, a)| *a)
            .expect("listener")
    };
    let (nfs_lan, nfs_lab) = (addr("nfs-lan"), addr("nfs-lab"));
    let shutdown = server.shutdown_handle();
    let run = tokio::spawn(server.run());
    Running {
        stack,
        registry,
        shutdown,
        run,
        nfs_lan,
        nfs_lab,
    }
}

impl Running {
    async fn stop(self) {
        self.shutdown.shutdown();
        let report = self.run.await.expect("run");
        assert_eq!(report.aborted, 0);
        drop(self.registry);
        self.stack.close().expect("clean close");
    }
}

/// A client connection with an AUTH_SYS identity.
struct Client {
    stream: TcpStream,
    xid: u32,
    cred: Vec<u8>,
}

async fn connect(from: &str, to: SocketAddr, uid: u32, gid: u32) -> Client {
    let socket = TcpSocket::new_v4().expect("socket");
    socket
        .bind(format!("{from}:0").parse().expect("addr"))
        .expect("bind");
    Client {
        stream: socket.connect(to).await.expect("connect"),
        xid: 100,
        cred: encode_auth_sys(1, b"client", uid, gid, &[]),
    }
}

impl Client {
    /// Sends a call with a given xid and returns the whole reply body (after the record mark).
    async fn raw(&mut self, xid: u32, program: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
        let record = encode_call(xid, program, 3, procedure, (1, &self.cred), args);
        self.stream
            .write_all(&frame(&record).expect("frame"))
            .await
            .expect("write");
        let mut mark = [0u8; 4];
        self.stream.read_exact(&mut mark).await.expect("mark");
        let len = usize::try_from(u32::from_be_bytes(mark) & 0x7fff_ffff).expect("len");
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body).await.expect("body");
        body
    }

    /// Results of a `SUCCESS` reply with the status word split off.
    async fn call(&mut self, program: u32, procedure: u32, args: &[u8]) -> (u32, Vec<u8>) {
        self.xid += 1;
        let xid = self.xid;
        let body = self.raw(xid, program, procedure, args).await;
        success(&body, xid)
    }

    async fn nfs(&mut self, procedure: u32, args: &[u8]) -> (u32, Vec<u8>) {
        self.call(NFS, procedure, args).await
    }

    /// MNT; the file handle of the export root.
    async fn mount(&mut self, export: &str) -> Vec<u8> {
        let mut w = XdrWriter::new();
        w.string(format!("/{export}").as_bytes());
        let (status, rest) = self.call(MOUNT, 1, &w.finish().unwrap()).await;
        assert_eq!(status, OK, "MNT /{export}");
        XdrReader::new(&rest).opaque(64).unwrap().to_vec()
    }
}

/// Checks the header of an accepted `SUCCESS` reply; returns the first result word and the rest.
fn success(body: &[u8], xid: u32) -> (u32, Vec<u8>) {
    let mut head = Vec::new();
    head.extend(xid.to_be_bytes());
    head.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(body[..24], head[..], "reply header {body:02x?}");
    let results = &body[24..];
    let status = u32::from_be_bytes(results[..4].try_into().unwrap());
    (status, results[4..].to_vec())
}

// ---- argument builders ----------------------------------------------------------------------

fn dirop(dir: &[u8], name: &str) -> XdrWriter {
    let mut w = XdrWriter::new();
    w.opaque(dir).string(name.as_bytes());
    w
}

/// `sattr3` with the given mode only.
fn sattr_mode(w: &mut XdrWriter, mode: Option<u32>) {
    match mode {
        Some(m) => {
            w.bool(true).u32(m);
        }
        None => {
            w.bool(false);
        }
    }
    w.bool(false).bool(false).bool(false).u32(0).u32(0);
}

fn finish(w: XdrWriter) -> Vec<u8> {
    w.finish().unwrap()
}

// ---- reply parsers --------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FAttr {
    ftype: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: u64,
    fsid: u64,
    fileid: u64,
    mtime: (u32, u32),
    ctime: (u32, u32),
}

fn fattr(r: &mut XdrReader<'_>) -> FAttr {
    let ftype = r.u32().unwrap();
    let mode = r.u32().unwrap();
    let nlink = r.u32().unwrap();
    let (uid, gid) = (r.u32().unwrap(), r.u32().unwrap());
    let size = r.u64().unwrap();
    let _used = r.u64().unwrap();
    let _rdev = (r.u32().unwrap(), r.u32().unwrap());
    let fsid = r.u64().unwrap();
    let fileid = r.u64().unwrap();
    let _atime = (r.u32().unwrap(), r.u32().unwrap());
    let mtime = (r.u32().unwrap(), r.u32().unwrap());
    let ctime = (r.u32().unwrap(), r.u32().unwrap());
    FAttr {
        ftype,
        mode,
        nlink,
        uid,
        gid,
        size,
        fsid,
        fileid,
        mtime,
        ctime,
    }
}

fn post_op(r: &mut XdrReader<'_>) -> Option<FAttr> {
    r.bool().unwrap().then(|| fattr(r))
}

/// `wcc_data`: the size before, and the attributes after.
fn wcc(r: &mut XdrReader<'_>) -> (Option<u64>, Option<FAttr>) {
    let pre = r.bool().unwrap().then(|| {
        let size = r.u64().unwrap();
        for _ in 0..4 {
            r.u32().unwrap();
        }
        size
    });
    (pre, post_op(r))
}

fn post_op_fh(r: &mut XdrReader<'_>) -> Option<Vec<u8>> {
    r.bool().unwrap().then(|| r.opaque(64).unwrap().to_vec())
}

// ---- procedure helpers ----------------------------------------------------------------------

impl Client {
    async fn getattr(&mut self, fh: &[u8]) -> (u32, Option<FAttr>) {
        let mut w = XdrWriter::new();
        w.opaque(fh);
        let (st, rest) = self.nfs(GETATTR, &finish(w)).await;
        let attr = (st == OK).then(|| fattr(&mut XdrReader::new(&rest)));
        (st, attr)
    }

    /// LOOKUP: status, handle, attributes of the object.
    async fn lookup(&mut self, dir: &[u8], name: &str) -> (u32, Option<Vec<u8>>, Option<FAttr>) {
        let (st, rest) = self.nfs(LOOKUP, &finish(dirop(dir, name))).await;
        if st != OK {
            return (st, None, None);
        }
        let mut r = XdrReader::new(&rest);
        let fh = r.opaque(64).unwrap().to_vec();
        let obj = post_op(&mut r);
        let _dir = post_op(&mut r);
        r.finish().unwrap();
        (st, Some(fh), obj)
    }

    /// The reply shape of CREATE, MKDIR and SYMLINK.
    fn created(st: u32, rest: &[u8]) -> (u32, Option<Vec<u8>>, Option<FAttr>) {
        let mut r = XdrReader::new(rest);
        if st != OK {
            wcc(&mut r);
            r.finish().unwrap();
            return (st, None, None);
        }
        let fh = post_op_fh(&mut r);
        let attr = post_op(&mut r);
        wcc(&mut r);
        r.finish().unwrap();
        (st, fh, attr)
    }

    async fn create(&mut self, dir: &[u8], name: &str, mode: u32) -> (u32, Option<Vec<u8>>) {
        let mut w = dirop(dir, name);
        w.u32(1); // GUARDED
        sattr_mode(&mut w, Some(mode));
        let (st, rest) = self.nfs(CREATE, &finish(w)).await;
        let (st, fh, _) = Self::created(st, &rest);
        (st, fh)
    }

    async fn mkdir(&mut self, dir: &[u8], name: &str, mode: u32) -> (u32, Option<Vec<u8>>) {
        let mut w = dirop(dir, name);
        sattr_mode(&mut w, Some(mode));
        let (st, rest) = self.nfs(MKDIR, &finish(w)).await;
        let (st, fh, _) = Self::created(st, &rest);
        (st, fh)
    }

    /// WRITE: status, count, committed, verifier.
    async fn write(
        &mut self,
        fh: &[u8],
        offset: u64,
        stable: u32,
        data: &[u8],
    ) -> (u32, u32, u32, [u8; 8]) {
        let mut w = XdrWriter::new();
        w.opaque(fh)
            .u64(offset)
            .u32(u32::try_from(data.len()).unwrap())
            .u32(stable)
            .opaque(data);
        let (st, rest) = self.nfs(WRITE, &finish(w)).await;
        let mut r = XdrReader::new(&rest);
        wcc(&mut r);
        if st != OK {
            r.finish().unwrap();
            return (st, 0, 0, [0; 8]);
        }
        let count = r.u32().unwrap();
        let committed = r.u32().unwrap();
        let mut verf = [0u8; 8];
        verf.copy_from_slice(r.fixed_opaque(8).unwrap());
        r.finish().unwrap();
        (st, count, committed, verf)
    }

    /// READ: status, data, eof.
    async fn read(&mut self, fh: &[u8], offset: u64, count: u32) -> (u32, Vec<u8>, bool) {
        let mut w = XdrWriter::new();
        w.opaque(fh).u64(offset).u32(count);
        let (st, rest) = self.nfs(READ, &finish(w)).await;
        let mut r = XdrReader::new(&rest);
        post_op(&mut r);
        if st != OK {
            r.finish().unwrap();
            return (st, Vec::new(), false);
        }
        let n = r.u32().unwrap();
        let eof = r.bool().unwrap();
        let data = r.opaque(2 << 20).unwrap().to_vec();
        r.finish().unwrap();
        assert_eq!(usize::try_from(n).unwrap(), data.len());
        (st, data, eof)
    }

    /// A procedure whose results are only `status wcc_data`.
    async fn wcc_only(&mut self, procedure: u32, args: &[u8]) -> (u32, Option<FAttr>) {
        let (st, rest) = self.nfs(procedure, args).await;
        let mut r = XdrReader::new(&rest);
        let (_, post) = wcc(&mut r);
        r.finish().unwrap();
        (st, post)
    }

    async fn remove(&mut self, dir: &[u8], name: &str) -> u32 {
        self.wcc_only(REMOVE, &finish(dirop(dir, name))).await.0
    }

    async fn rmdir(&mut self, dir: &[u8], name: &str) -> u32 {
        self.wcc_only(RMDIR, &finish(dirop(dir, name))).await.0
    }

    async fn rename(&mut self, from: (&[u8], &str), to: (&[u8], &str)) -> u32 {
        let (st, rest) = self.nfs(RENAME, &rename_args(from, to)).await;
        let mut r = XdrReader::new(&rest);
        wcc(&mut r);
        wcc(&mut r);
        r.finish().unwrap();
        st
    }

    async fn link(&mut self, file: &[u8], dir: &[u8], name: &str) -> u32 {
        let mut w = XdrWriter::new();
        w.opaque(file).opaque(dir).string(name.as_bytes());
        let (st, rest) = self.nfs(LINK, &finish(w)).await;
        let mut r = XdrReader::new(&rest);
        post_op(&mut r);
        wcc(&mut r);
        r.finish().unwrap();
        st
    }

    /// ACCESS: status and the granted bits.
    async fn access(&mut self, fh: &[u8], wanted: u32) -> (u32, u32) {
        let mut w = XdrWriter::new();
        w.opaque(fh).u32(wanted);
        let (st, rest) = self.nfs(ACCESS, &finish(w)).await;
        let mut r = XdrReader::new(&rest);
        post_op(&mut r);
        if st != OK {
            r.finish().unwrap();
            return (st, 0);
        }
        let granted = r.u32().unwrap();
        r.finish().unwrap();
        (st, granted)
    }

    /// SETATTR with a mode, a size, and an optional ctime guard.
    async fn setattr(
        &mut self,
        fh: &[u8],
        mode: Option<u32>,
        size: Option<u64>,
        guard: Option<(u32, u32)>,
    ) -> (u32, Option<FAttr>) {
        let mut w = XdrWriter::new();
        w.opaque(fh);
        match mode {
            Some(m) => {
                w.bool(true).u32(m);
            }
            None => {
                w.bool(false);
            }
        }
        w.bool(false).bool(false);
        match size {
            Some(s) => {
                w.bool(true).u64(s);
            }
            None => {
                w.bool(false);
            }
        }
        w.u32(0).u32(0);
        match guard {
            Some((s, n)) => {
                w.bool(true).u32(s).u32(n);
            }
            None => {
                w.bool(false);
            }
        }
        self.wcc_only(SETATTR, &finish(w)).await
    }
}

fn rename_args(from: (&[u8], &str), to: (&[u8], &str)) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.opaque(from.0)
        .string(from.1.as_bytes())
        .opaque(to.0)
        .string(to.1.as_bytes());
    finish(w)
}

async fn lan(running: &Running, uid: u32) -> Client {
    connect("127.0.0.2", running.nfs_lan, uid, 1000).await
}

fn tempconfig() -> (tempfile::TempDir, Config) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    (dir, config)
}

// ---------------------------------------------------------------------------------------------
// The record of who did what
// ---------------------------------------------------------------------------------------------

/// The events of files of "tank", oldest first: kind, first and second name.
fn recorded(stack: &NfsStack, record: Record) -> Vec<(AuditEvent, ShownName, ShownName)> {
    let recorder = stack.dataset("tank").unwrap().recorder().unwrap();
    let query = AuditQuery {
        limit: 1000,
        ..AuditQuery::default()
    };
    let page = recorder.list(record, &query).unwrap();
    let lines = page.lines.into_iter().rev();
    lines
        .map(|l| (l.event.unwrap(), l.name, l.to_name))
        .filter(|(e, ..)| e.uid.is_some())
        .collect()
}

/// Asks the record of the running server until `n` events are there.
async fn recorded_soon(stack: &NfsStack, record: Record, n: usize) -> Vec<String> {
    for _ in 0..200 {
        let got = recorded(stack, record);
        if got.len() >= n {
            let shown = |n: &ShownName| match n {
                ShownName::Known(n) => String::from_utf8(n.clone()).unwrap(),
                other => format!("{other:?}"),
            };
            let line = |(e, a, b): &(AuditEvent, ShownName, ShownName)| {
                let what = e.what.map_or(String::new(), |w| format!("({w:?})"));
                format!(
                    "{}: {:?}{what} {} {}",
                    e.uid.unwrap(),
                    e.kind,
                    shown(a),
                    shown(b)
                )
            };
            return got.iter().map(line).collect();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    unreachable!("{n} events: {:?}", recorded(stack, record));
}

/// With `strict` a call has its record on disk when it is answered.
async fn every_call_is_recorded(strict: bool) {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let text = config_text(dir.path())
        + &format!("[audit]\ndatasets = [\"tank\"]\nopened = true\nstrict = {strict}\n");
    let config = Config::from_toml_bytes(text.as_bytes()).unwrap();
    let e = NfsStack::open(&config).unwrap_err();
    assert!(e.message().contains("STATE_DIRECTORY"), "{e}");
    let open = || NfsStack::open_with_state(&config, Some(dir.path())).unwrap();
    let running = serve(&config, open()).await;
    assert!(
        running
            .stack
            .dataset("scratch")
            .unwrap()
            .recorder()
            .is_none()
    );

    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let (_, sub) = c.mkdir(&root, "sub", 0o700).await;
    let sub = sub.unwrap();
    let (_, file) = c.create(&sub, "a", 0o600).await;
    let file = file.unwrap();
    for i in 0..5 {
        assert_eq!(c.write(&file, i * 3, UNSTABLE, b"abc").await.0, OK);
    }
    for i in 0..5 {
        assert_eq!(c.read(&file, i * 3, 3).await.1, b"abc");
    }
    assert_eq!(c.setattr(&file, Some(0o644), None, None).await.0, OK);
    // Times alone are nothing to tell.
    assert_eq!(c.setattr(&file, None, None, None).await.0, OK);
    assert_eq!(c.link(&file, &root, "b").await, OK);
    assert_eq!(c.rename((&root, "b"), (&sub, "c")).await, OK);
    // Two names of one file: nothing happens, and nothing is told.
    assert_eq!(c.rename((&sub, "c"), (&sub, "a")).await, OK);
    assert_eq!(c.remove(&sub, "c").await, OK);
    assert_eq!(c.remove(&sub, "c").await, NOENT);
    // A file with several names has the one that was seen last.
    assert_eq!(c.lookup(&sub, "a").await.0, OK);
    let mut other = lan(&running, 2000).await;
    assert_eq!(other.lookup(&sub, "a").await.0, ACCES);
    for _ in 0..10 {
        assert_eq!(other.write(&file, 0, UNSTABLE, b"x").await.0, ACCES);
    }
    assert_eq!(c.remove(&sub, "a").await, OK);
    if strict {
        let now = recorded(&running.stack, Record::Changes);
        assert_eq!(now.last().unwrap().0.kind, EventKind::Deleted);
    }
    assert_eq!(c.rmdir(&root, "sub").await, OK);

    let changes = [
        "1000: FolderCreated /proj/sub None",
        "1000: Created /proj/sub/a None",
        "1000: Written /proj/sub/a None",
        "1000: Changed /proj/sub/a None",
        "1000: Linked /proj/b None",
        "1000: Renamed /proj/b /proj/sub/c",
        "1000: Deleted /proj/sub/c None",
        "1000: Deleted /proj/sub/a None",
        "1000: FolderDeleted /proj/sub None",
    ];
    assert_eq!(
        recorded_soon(&running.stack, Record::Changes, changes.len()).await,
        changes
    );
    let rest = [
        "1000: Read /proj/sub/a None",
        "2000: Refused(Read) /proj/sub/a None",
        "2000: Refused(Written) /proj/sub/a None",
    ];
    assert_eq!(
        recorded_soon(&running.stack, Record::Rest, rest.len()).await,
        rest
    );
    let all = recorded(&running.stack, Record::Changes);
    let e = &all[0].0;
    assert_eq!(
        (e.export.as_deref(), e.gid, e.mode),
        (Some("proj"), Some(1000), None)
    );
    assert_eq!(e.address, Some("127.0.0.2".parse().unwrap()));
    assert_eq!(all[3].0.mode, Some(0o644));

    // The other calls are in summaries, which an orderly end writes.
    drop((c, other));
    running.stop().await;
    let stack = open();
    let sum = |record, kind, what| -> u64 {
        let all = recorded(&stack, record);
        let of_it = all
            .iter()
            .filter(|(e, ..)| e.kind == kind && e.what == what);
        of_it.map(|(e, ..)| e.count.unwrap_or(1)).sum()
    };
    assert_eq!(sum(Record::Changes, EventKind::Written, None), 5);
    assert_eq!(sum(Record::Rest, EventKind::Read, None), 5);
    assert_eq!(
        sum(Record::Rest, EventKind::Refused, Some(EventKind::Written)),
        10
    );
    for record in [Record::Changes, Record::Rest] {
        let recorder = stack.dataset("tank").unwrap().recorder().unwrap();
        assert_eq!(
            recorder.verify(record, None, &|| false).unwrap().0.faults,
            vec![]
        );
    }
    stack.close().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn every_call_is_recorded_once() {
    every_call_is_recorded(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_strict_call_is_recorded_when_it_is_answered() {
    every_call_is_recorded(true).await;
}

// ---------------------------------------------------------------------------------------------
// The procedures, one reply layout at a time
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn null_and_the_status_procedures_have_the_rfc_layout() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;

    // NULL has no results at all: a SUCCESS header and nothing after it.
    let body = c.raw(700, NFS, 0, &[]).await;
    assert_eq!(body.len(), 24);

    let (st, attr) = c.getattr(&root).await;
    let attr = attr.unwrap();
    assert_eq!(st, OK);
    assert_eq!((attr.ftype, attr.mode & 0o7777), (2, 0o777));
    assert!(attr.nlink >= 2);

    // FSINFO: maxima of 1 MiB, below the VFS limit (T-L6).
    let mut w = XdrWriter::new();
    w.opaque(&root);
    let (st, rest) = c.nfs(FSINFO, &finish(w)).await;
    assert_eq!(st, OK);
    let mut r = XdrReader::new(&rest);
    assert!(post_op(&mut r).is_some());
    let words: Vec<u32> = (0..7).map(|_| r.u32().unwrap()).collect();
    let (rtmax, rtpref, rtmult, wtmax, wtpref, wtmult, dtpref) = (
        words[0], words[1], words[2], words[3], words[4], words[5], words[6],
    );
    assert_eq!((rtmax, wtmax), (1 << 20, 1 << 20));
    assert!(rtpref <= rtmax && wtpref <= wtmax && rtmult > 0 && wtmult > 0 && dtpref > 0);
    let maxfile = r.u64().unwrap();
    assert!(maxfile > 1 << 30);
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (0, 1), "time_delta");
    assert_eq!(r.u32().unwrap(), 0x1b, "properties");
    r.finish().unwrap();

    // FSSTAT: seven words after the attributes, the byte and file counts of the data store.
    let (st, rest) = c.nfs(FSSTAT, &finish(w_fh(&root))).await;
    assert_eq!(st, OK);
    let mut r = XdrReader::new(&rest);
    assert!(post_op(&mut r).is_some());
    let (tbytes, fbytes, abytes) = (r.u64().unwrap(), r.u64().unwrap(), r.u64().unwrap());
    let (_tfiles, _ffiles, _afiles) = (r.u64().unwrap(), r.u64().unwrap(), r.u64().unwrap());
    assert_eq!(r.u32().unwrap(), 0, "invarsec");
    r.finish().unwrap();
    assert!(tbytes > 0 && fbytes <= tbytes && abytes <= fbytes);

    // PATHCONF.
    let (st, rest) = c.nfs(PATHCONF, &finish(w_fh(&root))).await;
    assert_eq!(st, OK);
    let mut r = XdrReader::new(&rest);
    assert!(post_op(&mut r).is_some());
    let (linkmax, namemax) = (r.u32().unwrap(), r.u32().unwrap());
    assert!(linkmax > 1);
    assert_eq!(namemax, 255);
    let flags: Vec<bool> = (0..4).map(|_| r.bool().unwrap()).collect();
    assert_eq!(flags, [true, true, false, true]);
    r.finish().unwrap();

    drop(c);
    running.stop().await;
}

fn w_fh(fh: &[u8]) -> XdrWriter {
    let mut w = XdrWriter::new();
    w.opaque(fh);
    w
}

#[tokio::test(flavor = "multi_thread")]
async fn files_directories_links_and_symlinks_round_trip() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;

    // MKDIR, CREATE, WRITE, READ, COMMIT.
    let (st, d1) = c.mkdir(&root, "d1", 0o755).await;
    assert_eq!(st, OK);
    let d1 = d1.unwrap();
    let (st, f1) = c.create(&root, "f1", 0o644).await;
    assert_eq!(st, OK);
    let f1 = f1.unwrap();
    let (st, count, committed, verf) = c.write(&f1, 0, FILE_SYNC, b"hello world").await;
    assert_eq!((st, count, committed), (OK, 11, FILE_SYNC));
    let (st, data, eof) = c.read(&f1, 0, 4096).await;
    assert_eq!((st, &data[..], eof), (OK, &b"hello world"[..], true));
    let (st, data, eof) = c.read(&f1, 6, 3).await;
    assert_eq!((st, &data[..], eof), (OK, &b"wor"[..], false));
    let mut w = XdrWriter::new();
    w.opaque(&f1).u64(0).u32(0);
    let (st, rest) = c.nfs(COMMIT, &finish(w)).await;
    assert_eq!(st, OK);
    let mut r = XdrReader::new(&rest);
    wcc(&mut r);
    assert_eq!(
        r.fixed_opaque(8).unwrap(),
        verf,
        "COMMIT repeats the write verifier"
    );
    r.finish().unwrap();

    // GETATTR agrees with what was written; LOOKUP returns the same handle as CREATE.
    let (_, attr) = c.getattr(&f1).await;
    let attr = attr.unwrap();
    assert_eq!((attr.ftype, attr.size, attr.mode & 0o7777), (1, 11, 0o644));
    assert_eq!((attr.uid, attr.gid), (1000, 1000));
    let (st, fh, obj) = c.lookup(&root, "f1").await;
    assert_eq!((st, fh.as_deref()), (OK, Some(&f1[..])));
    assert_eq!(obj.unwrap().fileid, attr.fileid);

    // SETATTR: mode, then truncate.
    let (st, post) = c.setattr(&f1, Some(0o600), None, None).await;
    assert_eq!((st, post.unwrap().mode & 0o7777), (OK, 0o600));
    let (st, post) = c.setattr(&f1, None, Some(5), None).await;
    assert_eq!((st, post.unwrap().size), (OK, 5));
    let (_, data, eof) = c.read(&f1, 0, 100).await;
    assert_eq!((&data[..], eof), (&b"hello"[..], true));

    // SYMLINK and READLINK.
    let mut w = dirop(&root, "ln");
    sattr_mode(&mut w, None);
    w.string(b"f1");
    let (st, rest) = c.nfs(SYMLINK, &finish(w)).await;
    let (st, ln, lattr) = Client::created(st, &rest);
    assert_eq!(st, OK);
    assert_eq!(lattr.unwrap().ftype, 5);
    let (st, rest) = c.nfs(READLINK, &finish(w_fh(&ln.unwrap()))).await;
    assert_eq!(st, OK);
    let mut r = XdrReader::new(&rest);
    assert!(post_op(&mut r).is_some());
    assert_eq!(r.string(4096).unwrap(), b"f1");
    r.finish().unwrap();

    // LINK, RENAME across directories, link counts.
    assert_eq!(c.link(&f1, &root, "f1b").await, OK);
    assert_eq!(c.getattr(&f1).await.1.unwrap().nlink, 2);
    assert_eq!(c.rename((&root, "f1b"), (&d1, "f2")).await, OK);
    assert_eq!(c.lookup(&root, "f1b").await.0, NOENT);
    assert_eq!(c.lookup(&d1, "f2").await.0, OK);

    // READDIR and READDIRPLUS list the same names, with `.` and `..`.
    let names = list(&mut c, &root, false, 4096, 4096).await;
    assert_eq!(names, [".", "..", "d1", "f1", "ln"]);
    let plus = list(&mut c, &root, true, 4096, 32 * 1024).await;
    assert_eq!(plus, names);

    // REMOVE and RMDIR.
    assert_eq!(c.rmdir(&root, "d1").await, NOTEMPTY);
    assert_eq!(c.remove(&d1, "f2").await, OK);
    assert_eq!(c.rmdir(&root, "d1").await, OK);
    assert_eq!(c.remove(&root, "f1").await, OK);
    assert_eq!(c.remove(&root, "ln").await, OK);
    assert_eq!(c.remove(&root, "ln").await, NOENT);
    // A handle of a removed file is stale, not a crash and not another file's data.
    assert_eq!(c.getattr(&f1).await.0, STALE);

    drop(c);
    running.stop().await;
}

/// Lists a directory through READDIR or READDIRPLUS, following cookies and the verifier.
async fn list(c: &mut Client, dir: &[u8], plus: bool, count: u32, maxcount: u32) -> Vec<String> {
    let mut names = Vec::new();
    let (mut cookie, mut verf) = (0u64, [0u8; 8]);
    for _ in 0..1000 {
        let mut w = XdrWriter::new();
        w.opaque(dir).u64(cookie).fixed_opaque(&verf);
        if plus {
            w.u32(count).u32(maxcount);
        } else {
            w.u32(count);
        }
        let (st, rest) = c
            .nfs(if plus { READDIRPLUS } else { READDIR }, &finish(w))
            .await;
        assert_eq!(st, OK);
        let mut r = XdrReader::new(&rest);
        assert!(post_op(&mut r).is_some());
        verf.copy_from_slice(r.fixed_opaque(8).unwrap());
        while r.bool().unwrap() {
            let _fileid = r.u64().unwrap();
            names.push(String::from_utf8(r.string(255).unwrap().to_vec()).unwrap());
            cookie = r.u64().unwrap();
            if plus {
                let attr = post_op(&mut r);
                let fh = post_op_fh(&mut r);
                assert_eq!(attr.is_some(), fh.is_some());
                assert!(attr.is_some(), "READDIRPLUS carries attributes");
            }
        }
        let eof = r.bool().unwrap();
        r.finish().unwrap();
        if eof {
            return names;
        }
    }
    unreachable!("a directory of this size is listed in a few pages");
}

#[tokio::test(flavor = "multi_thread")]
async fn readdir_pages_by_cookie_and_checks_the_verifier() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let mut want = vec![".".to_owned(), "..".to_owned()];
    for i in 0..60 {
        let name = format!("file-{i:03}");
        assert_eq!(c.create(&root, &name, 0o644).await.0, OK);
        want.push(name);
    }
    // Small replies: many pages, every name once, in cookie order.
    for plus in [false, true] {
        let got = list(&mut c, &root, plus, 512, 1024).await;
        assert_eq!(got, want, "plus = {plus}");
    }
    // The shortest names, so that a page ends where the server stops to ask its file system for more:
    // before, at and after the last entry (a reply has 108 fixed bytes; 28 or 176 for such an entry).
    let (st, short) = c.mkdir(&root, "short", 0o755).await;
    assert_eq!(st, OK);
    let short = short.unwrap();
    let mut want = vec![".".to_owned(), "..".to_owned()];
    for name in ["a", "b", "c", "d", "e", "f"] {
        assert_eq!(c.create(&short, name, 0o644).await.0, OK);
        want.push(name.to_owned());
    }
    for entries in 1..=9 {
        let got = list(&mut c, &short, false, 108 + 28 * entries, 0).await;
        assert_eq!(got, want, "{entries} entries a page");
        let got = list(&mut c, &short, true, 4096, 108 + 176 * entries).await;
        assert_eq!(got, want, "{entries} entries a page, with attributes");
    }
    // A cookie with a verifier of another directory or time is refused.
    let mut w = XdrWriter::new();
    w.opaque(&root).u64(5).fixed_opaque(&[0xde; 8]).u32(4096);
    let (st, _) = c.nfs(READDIR, &finish(w)).await;
    assert_eq!(st, BAD_COOKIE);
    // A reply that cannot hold even one entry.
    let mut w = XdrWriter::new();
    w.opaque(&root).u64(0).fixed_opaque(&[0; 8]).u32(100);
    let (st, _) = c.nfs(READDIR, &finish(w)).await;
    assert_eq!(st, TOOSMALL);
    // A directory that was changed between two pages still lists every name that stayed.
    let mut w = XdrWriter::new();
    w.opaque(&root).u64(0).fixed_opaque(&[0; 8]).u32(512);
    let (_, rest) = c.nfs(READDIR, &finish(w)).await;
    let mut r = XdrReader::new(&rest);
    post_op(&mut r);
    let mut verf = [0u8; 8];
    verf.copy_from_slice(r.fixed_opaque(8).unwrap());
    let mut last = 0;
    while r.bool().unwrap() {
        r.u64().unwrap();
        r.string(255).unwrap();
        last = r.u64().unwrap();
    }
    assert_eq!(c.remove(&root, "file-059").await, OK);
    let mut w = XdrWriter::new();
    w.opaque(&root).u64(last).fixed_opaque(&verf).u32(512);
    let (st, _) = c.nfs(READDIR, &finish(w)).await;
    assert_eq!(st, OK);
    drop(c);
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lookup_dotdot_stops_at_the_export_root() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    // `..` of the export root is the export root, not the dataset root above it (R-MB2-33).
    let (st, fh, attr) = c.lookup(&root, "..").await;
    assert_eq!(st, OK);
    assert_eq!(fh.as_deref(), Some(&root[..]));
    let root_attr = c.getattr(&root).await.1.unwrap();
    assert_eq!(attr.unwrap().fileid, root_attr.fileid);
    // `..` of a subdirectory is its parent; `.` is itself.
    let sub = c.mkdir(&root, "sub", 0o755).await.1.unwrap();
    assert_eq!(c.lookup(&sub, "..").await.1.as_deref(), Some(&root[..]));
    assert_eq!(c.lookup(&sub, ".").await.1.as_deref(), Some(&sub[..]));
    // Errors: a missing name, a name over 255 bytes, a file used as a directory.
    assert_eq!(c.lookup(&root, "missing").await.0, NOENT);
    assert_eq!(c.lookup(&root, &"n".repeat(300)).await.0, NAMETOOLONG);
    let f = c.create(&root, "file", 0o644).await.1.unwrap();
    assert_eq!(c.lookup(&f, "x").await.0, NOTDIR);
    drop(c);
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dotdot_from_a_directory_that_left_the_export_is_stale() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let sub = c.mkdir(&root, "sub", 0o755).await.1.unwrap();
    let deep = c.mkdir(&sub, "deep", 0o755).await.1.unwrap();
    // Moved out of /proj on the server, as another export of the dataset could do.
    let tank = running
        .stack
        .dataset("tank")
        .unwrap()
        .vfs()
        .expect("native")
        .clone();
    let admin = Principal::root();
    let ino = |name: &[u8]| tank.lookup(&admin, InodeId::ROOT, name).unwrap().ino;
    let (proj, other) = (ino(b"proj"), ino(b"other"));
    tank.rename(&admin, proj, b"sub", other, b"sub").unwrap();
    drop(tank);
    for dir in [&sub, &deep] {
        assert_eq!(c.lookup(dir, "..").await.0, STALE);
        let mut w = XdrWriter::new();
        w.opaque(dir).u64(0).fixed_opaque(&[0; 8]).u32(4096);
        assert_eq!(c.nfs(READDIR, &finish(w)).await.0, STALE);
    }
    // The handle of a file is not stale: it is just no directory.
    let file = c.create(&root, "file", 0o644).await.1.unwrap();
    const NOTDIR: u32 = 20;
    assert_eq!(c.lookup(&file, "..").await.0, NOTDIR);
    drop(c);
    running.stop().await;
}

/// The entries of one READDIRPLUS page: name, whether it has attributes, whether it has a handle.
async fn plus_entries(c: &mut Client, dir: &[u8]) -> Vec<(String, bool, bool)> {
    let mut w = XdrWriter::new();
    w.opaque(dir)
        .u64(0)
        .fixed_opaque(&[0; 8])
        .u32(4096)
        .u32(8192);
    let (st, rest) = c.nfs(READDIRPLUS, &finish(w)).await;
    assert_eq!(st, OK);
    let mut r = XdrReader::new(&rest);
    post_op(&mut r);
    r.fixed_opaque(8).unwrap();
    let mut out = Vec::new();
    while r.bool().unwrap() {
        r.u64().unwrap();
        let name = String::from_utf8(r.string(255).unwrap().to_vec()).unwrap();
        r.u64().unwrap();
        out.push((
            name,
            post_op(&mut r).is_some(),
            post_op_fh(&mut r).is_some(),
        ));
    }
    assert!(r.bool().unwrap(), "one page is enough");
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn readdirplus_gives_no_more_than_lookup_would() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut owner = lan(&running, 1000).await;
    let root = owner.mount("proj").await;
    // Others may list the directory (r) but not enter it (no x).
    let dir = owner.mkdir(&root, "d", 0o704).await.1.unwrap();
    assert_eq!(owner.create(&dir, "f", 0o666).await.0, OK);
    let mut other = connect("127.0.0.2", running.nfs_lan, 2000, 2000).await;
    assert_ne!(other.lookup(&dir, "f").await.0, OK);
    let entry = |name: &str, full| (name.to_owned(), full, full);
    assert_eq!(
        plus_entries(&mut other, &dir).await,
        [entry(".", true), entry("..", false), entry("f", false)]
    );
    assert_eq!(
        plus_entries(&mut owner, &dir).await,
        [entry(".", true), entry("..", true), entry("f", true)]
    );
    drop((owner, other));
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_can_require_reserved_ports_and_squash_everyone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = config_text(dir.path());
    // The default is to require one: the key is left out.
    let strict = base.replace("require_reserved_port = false\n", "");
    assert_ne!(strict, base);
    let running = start(&Config::from_toml_bytes(strict.as_bytes()).unwrap()).await;
    let mut c = lan(&running, 1000).await;
    let mut w = XdrWriter::new();
    w.string(b"/proj");
    const MNT_ACCES: u32 = 13;
    assert_eq!(c.call(MOUNT, 1, &finish(w)).await.0, MNT_ACCES);
    drop(c);
    running.stop().await;

    // A handle from a mount does not help either once the export asks for reserved ports.
    let running = start(&Config::from_toml_bytes(base.as_bytes()).unwrap()).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    drop(c);
    running.stop().await;
    let running = start(&Config::from_toml_bytes(strict.as_bytes()).unwrap()).await;
    let mut c = lan(&running, 1000).await;
    const PERM: u32 = 1;
    assert_eq!(c.getattr(&root).await.0, PERM);
    drop(c);
    running.stop().await;

    let squash = base.replace("name = \"proj\"\n", "name = \"proj\"\nall_squash = true\n");
    let running = start(&Config::from_toml_bytes(squash.as_bytes()).unwrap()).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let f = c.create(&root, "f", 0o600).await.1.unwrap();
    let attr = c.getattr(&f).await.1.unwrap();
    assert_eq!((attr.uid, attr.gid), (65534, 65534));
    drop(c);
    running.stop().await;
}

#[test]
fn a_data_directory_serves_one_dataset_and_one_server() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    let stack = NfsStack::open(&config).expect("open");
    // Another configuration with a new dataset that points at the data of the first.
    let text = config_text(dir.path());
    let shared = |t: &str| {
        t.replace("/d2\"", "/d\"")
            .replace("/j2\"", "/j9\"")
            .replace("/m2\"", "/m9\"")
    };
    let only_scratch = shared(&text);
    let start = only_scratch.find("[[dataset]]\nname = \"tank\"").unwrap();
    let end = only_scratch
        .find("[[dataset]]\nname = \"scratch\"")
        .unwrap();
    let mut one = only_scratch.clone();
    one.replace_range(start..end, "");
    let one_text = one.replace("dataset = \"tank\"", "dataset = \"scratch\"");
    let one = Config::from_toml_bytes(one_text.as_bytes()).expect("config");
    // While the first server runs, the lock refuses it whatever the files say.
    let e = NfsStack::open(&one).unwrap_err().to_string();
    assert!(e.contains("in use by another server process"), "{e}");
    // The same for a journal directory, with data and metadata of its own.
    let journal = one_text.replace("/d\"", "/d8\"").replace("/j9\"", "/j\"");
    let journal = Config::from_toml_bytes(journal.as_bytes()).expect("config");
    std::fs::rename(dir.path().join("m/dataset-id"), dir.path().join("id")).unwrap();
    std::fs::create_dir(dir.path().join("m9")).unwrap();
    std::fs::set_permissions(dir.path().join("m9"), PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::copy(dir.path().join("id"), dir.path().join("m9/dataset-id")).unwrap();
    std::fs::rename(dir.path().join("id"), dir.path().join("m/dataset-id")).unwrap();
    let e = NfsStack::open(&journal).unwrap_err().to_string();
    assert!(e.contains("j is in use by another server process"), "{e}");
    std::fs::remove_dir_all(dir.path().join("m9")).unwrap();
    std::fs::remove_dir_all(dir.path().join("d8")).unwrap();
    stack.close().expect("close");
    let e = NfsStack::open(&one).unwrap_err().to_string();
    assert!(e.contains("belongs to another dataset"), "{e}");
    let reopen = || {
        let stack = NfsStack::open(&config).expect("reopen");
        stack.close().expect("close");
    };
    // The directory still opens for its own dataset.
    reopen();
    // A data directory from before the owner file: a new dataset does not take it, its own
    // dataset does. The refused starts above left no metadata behind.
    let owner = dir.path().join("d/.nerofs-dataset");
    std::fs::remove_file(&owner).unwrap();
    std::fs::remove_file(dir.path().join("m/data-dir-marked")).unwrap();
    std::fs::create_dir_all(dir.path().join("d/ef")).unwrap();
    let e = NfsStack::open(&one).unwrap_err().to_string();
    assert!(e.contains("already holds data"), "{e}");
    assert!(!owner.exists());
    reopen();
    assert!(owner.exists());
}

fn write_private(path: &Path, content: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Opens the stack, where only `scratch` may open, and returns why `tank` did not.
fn refused_tank(config: &Config) -> String {
    let stack = NfsStack::open(config).expect("the other dataset opens");
    assert!(stack.dataset("scratch").is_some() && stack.dataset("tank").is_none());
    let [failed] = stack.failed() else {
        unreachable!("one dataset fails: {:?}", stack.failed());
    };
    assert_eq!(failed.name, "tank");
    let e = failed.error.to_string();
    stack.close().expect("close");
    e
}

/// The clients of a dataset that does not open keep their handles and wait; everyone else works.
#[tokio::test(flavor = "multi_thread")]
async fn a_dataset_that_does_not_open_does_not_stop_the_others() {
    let (dir, config) = tempconfig();
    let at = |p: &str| dir.path().join(p);
    let running = start(&config).await;
    let id = running.stack.dataset("scratch").unwrap().id();
    let mut c = lan(&running, 1000).await;
    let (proj, two) = (c.mount("proj").await, c.mount("two").await);
    let file = c.create(&two, "f", 0o600).await.1.unwrap();
    drop(c);
    running.stop().await;

    // The disk of one directory is not mounted, or something else is in its place.
    for (name, lost, put_a_file) in [
        ("a", "d2", false),
        ("b", "m2", false),
        ("c", "d2", true),
        ("e", "j2", false),
    ] {
        std::fs::rename(at(lost), at("away")).unwrap();
        if put_a_file {
            std::fs::write(at(lost), b"").unwrap();
        }
        let running = start(&config).await;
        let failed: Vec<_> = running.stack.failed().iter().map(|f| &f.name).collect();
        assert_eq!(failed, ["scratch"], "{lost}");
        assert_eq!(running.stack.failed()[0].id, Some(id), "{lost}");
        assert_eq!(at(lost).exists(), put_a_file, "nothing was created");

        let mut c = lan(&running, 1000).await;
        assert_eq!(c.getattr(&proj).await.0, OK, "a mount from before");
        let root = c.mount("proj").await;
        assert_eq!(c.create(&root, name, 0o600).await.0, OK);
        let mut w = XdrWriter::new();
        w.string(b"/two");
        assert_eq!(c.call(MOUNT, 1, &finish(w)).await.0, SERVERFAULT);
        assert_eq!(c.getattr(&two).await.0, JUKEBOX);
        // A made-up handle is told apart as long as the keys can be read.
        let mut made_up = two.clone();
        made_up[20] ^= 1;
        let answer = if lost == "m2" { JUKEBOX } else { BADHANDLE };
        assert_eq!(c.getattr(&made_up).await.0, answer, "{name}");
        assert_eq!(c.getattr(&file).await.0, JUKEBOX);
        assert_eq!(c.read(&file, 0, 16).await.0, JUKEBOX);
        let mut w = dirop(&root, name);
        w.opaque(&two).string(b"g");
        assert_eq!(c.call(NFS, RENAME, &finish(w)).await.0, JUKEBOX);
        // What is wrong with a handle of an open dataset is still said.
        let mut forged = root.clone();
        forged[20] ^= 1;
        assert_eq!(c.getattr(&forged).await.0, BADHANDLE);
        // The export stays listed, in its zone only.
        let listed = |body: Vec<u8>| body.windows(4).any(|w| w == b"/two");
        assert!(listed(c.raw(600, MOUNT, 5, &[]).await));
        let mut lab = connect("127.0.0.3", running.nfs_lab, 1000, 1000).await;
        assert!(!listed(lab.raw(601, MOUNT, 5, &[]).await));
        let mut w = XdrWriter::new();
        w.string(b"/two");
        assert_eq!(lab.call(MOUNT, 1, &finish(w)).await.0, NOENT);
        drop((c, lab));
        running.stop().await;

        if put_a_file {
            std::fs::remove_file(at(lost)).unwrap();
        }
        std::fs::rename(at("away"), at(lost)).unwrap();
        let running = start(&config).await;
        assert!(running.stack.failed().is_empty());
        let mut c = lan(&running, 1000).await;
        assert_eq!(
            c.getattr(&file).await.0,
            OK,
            "the same handle after the repair"
        );
        drop(c);
        running.stop().await;
    }
}

/// A copy of a dataset has its id and its keys. The handles of the original still say "wait".
#[tokio::test(flavor = "multi_thread")]
async fn an_open_copy_does_not_make_the_handles_of_a_closed_dataset_stale() {
    let (dir, config) = tempconfig();
    let at = |p: &str| dir.path().join(p);
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let two = c.mount("two").await;
    drop(c);
    running.stop().await;
    for part in ["j", "m", "d"] {
        std::fs::remove_dir_all(at(part)).unwrap();
        copy_tree(&at(&format!("{part}2")), &at(part));
    }
    std::fs::remove_dir_all(at("d2")).unwrap();
    let running = start(&config).await;
    assert_eq!(running.stack.failed().len(), 1);
    let mut c = lan(&running, 1000).await;
    assert_eq!(c.getattr(&two).await.0, JUKEBOX);
    let mut lab = connect("127.0.0.3", running.nfs_lab, 1000, 1000).await;
    assert_eq!(lab.getattr(&two).await.0, STALE, "not visible there");
    drop((c, lab));
    running.stop().await;
}

#[test]
fn nothing_is_served_when_no_dataset_opens() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    std::fs::write(dir.path().join("d"), b"").unwrap();
    std::fs::write(dir.path().join("m2"), b"").unwrap();
    let e = NfsStack::open(&config).unwrap_err().to_string();
    assert!(e.contains("dataset \"tank\""), "{e}");
}

#[test]
fn a_lost_dataset_id_does_not_change_the_owner_of_the_data() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    let open = || {
        let stack = NfsStack::open(&config).expect("open");
        stack.close().expect("close");
    };
    open();
    let owner = dir.path().join("d/.nerofs-dataset");
    let id = dir.path().join("m/dataset-id");
    std::fs::remove_file(&owner).unwrap();
    std::fs::remove_file(dir.path().join("m/data-dir-marked")).unwrap();
    let saved = std::fs::read(&id).unwrap();
    std::fs::remove_file(&id).unwrap();
    refused_tank(&config);
    assert!(!owner.exists(), "a refused start must not claim the data");
    // With the right identity back, the dataset opens again.
    write_private(&id, &saved);
    open();
    assert!(owner.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn data_without_its_metadata_and_metadata_without_its_data_are_refused() {
    let (dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    assert_eq!(c.create(&root, "f", 0o644).await.0, OK);
    drop(c);
    running.stop().await;
    let at = |p: &str| dir.path().join(p);

    // A dataset older than the owner file starts while its data disk is not mounted.
    std::fs::remove_file(at("d/.nerofs-dataset")).unwrap();
    std::fs::remove_file(at("m/data-dir-marked")).unwrap();
    std::fs::rename(at("d"), at("away")).unwrap();
    let e = refused_tank(&config);
    assert!(e.contains("is empty, but the dataset has files"), "{e}");
    assert!(!at("d/.nerofs-dataset").exists() && !at("m/data-dir-marked").exists());
    assert!(!at("d").exists());
    std::fs::rename(at("away"), at("d")).unwrap();
    let stack = NfsStack::open(&config).expect("reopen");
    stack.close().expect("close");

    // The metadata is lost, but the identity of the dataset is not.
    std::fs::remove_file(at("m/metadata.redb")).unwrap();
    std::fs::remove_dir_all(at("j")).unwrap();
    let e = refused_tank(&config);
    assert!(e.contains("already holds data"), "{e}");
}

/// The alerts know the dataset that is closed, survive a restart, and let go of the open one in time.
#[test]
fn a_closed_dataset_is_an_alert_until_it_opens() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    let at = |p: &str| dir.path().join(p);
    let files = nerofs_server::AlertFiles {
        state_dir: Some(dir.path().to_owned()),
        backup_note: None,
        disk_note: None,
    };
    let look = |begun: Option<i64>| {
        let stack = NfsStack::open(&config).expect("open");
        let id = stack.failed().first().and_then(|f| f.id);
        let alerts = nerofs_server::Alerts::start(&config, &stack, files.clone()).unwrap();
        let open = alerts.open();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        // The first look and its save are done when the file is there.
        while !at("state/alerts.json").exists() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(alerts);
        stack.close().expect("nothing holds a dataset any more");
        let open = open.get();
        let closed: Vec<_> = open
            .iter()
            .filter(|a| a.code == nerofs_server::AlertCode::DatasetClosed)
            .collect();
        if let [alert] = closed[..] {
            assert_eq!(&*alert.dataset, "tank");
            assert_eq!(alert.dataset_id, id);
            assert!(begun.is_none_or(|b| b == alert.since));
        }
        closed.first().map(|a| a.since)
    };
    NfsStack::open(&config).unwrap().close().unwrap();
    std::fs::rename(at("m"), at("away")).unwrap();
    let begun = look(None);
    assert!(begun.is_some());
    assert_eq!(look(begun), begun);
    std::fs::rename(at("away"), at("m")).unwrap();
    assert_eq!(look(begun), None);
}

/// The mount point of a metadata disk that is missing stays as it is, whatever else is still there.
#[test]
fn a_missing_metadata_disk_is_refused_and_nothing_is_written() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    let at = |p: &str| dir.path().join(p);
    let open = || {
        let stack = NfsStack::open(&config).expect("open");
        assert!(stack.failed().is_empty(), "{:?}", stack.failed());
        stack.close().expect("close");
    };
    open();
    std::fs::rename(at("m"), at("away")).unwrap();
    std::fs::create_dir(at("m")).unwrap();
    std::fs::set_permissions(
        at("m"),
        std::fs::metadata(at("away")).unwrap().permissions(),
    )
    .unwrap();
    let refused = |why: &str| {
        for _ in 0..2 {
            let e = refused_tank(&config);
            assert!(e.contains(why), "{e}");
            assert_eq!(std::fs::read_dir(at("m")).unwrap().count(), 0);
        }
        let e = nerofs_server::check_datasets(&config).unwrap_err();
        assert!(e.to_string().contains(why), "{e}");
    };
    refused("has no dataset-id, but");
    // The data directory does not say whose it is; the journal still tells that this is no new one.
    let owner = at("d/.nerofs-dataset");
    let saved = std::fs::read(&owner).unwrap();
    std::fs::remove_file(&owner).unwrap();
    refused("the dataset is not new");
    // Only the data is left.
    std::fs::rename(at("j"), at("away-j")).unwrap();
    std::fs::create_dir_all(at("d/ef")).unwrap();
    refused("already holds data");
    assert!(!at("j").exists());

    std::fs::rename(at("away-j"), at("j")).unwrap();
    write_private(&owner, &saved);
    std::fs::remove_dir(at("m")).unwrap();
    std::fs::rename(at("away"), at("m")).unwrap();
    open();
}

#[test]
fn an_empty_mount_point_is_refused_before_the_journal_is_replayed_into_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    let open = || NfsStack::open(&config);
    open().expect("open").close().expect("close");
    let (data, away) = (dir.path().join("d"), dir.path().join("away"));
    std::fs::rename(&data, &away).unwrap();
    let e = refused_tank(&config);
    assert!(e.contains("is its disk mounted?"), "{e}");
    let e = nerofs_server::check_datasets(&config).unwrap_err();
    assert!(e.to_string().contains("is its disk mounted?"), "{e}");
    assert!(!data.exists(), "nothing was created");
    std::fs::create_dir(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::metadata(&away).unwrap().permissions()).unwrap();
    let e = refused_tank(&config);
    assert!(e.contains("is its disk mounted?"), "{e}");
    let left: Vec<_> = std::fs::read_dir(&data).unwrap().collect();
    assert!(left.is_empty(), "nothing was written: {left:?}");
    std::fs::remove_dir(&data).unwrap();
    std::fs::rename(&away, &data).unwrap();
    open().expect("reopen").close().expect("close");
}

/// The data directory of a closed dataset may belong to another one. The keys of the first must not
/// answer for the handles of the second.
#[test]
fn the_id_of_a_foreign_data_directory_comes_without_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    let at = |p: &str| dir.path().join(p);
    let stack = NfsStack::open(&config).expect("open");
    let scratch = stack.dataset("scratch").unwrap().id();
    stack.close().expect("close");
    std::fs::remove_dir_all(at("d")).unwrap();
    copy_tree(&at("d2"), &at("d"));
    std::fs::remove_file(at("m/dataset-id")).unwrap();
    let stack = NfsStack::open(&config).expect("the other dataset opens");
    let failed = &stack.failed()[0];
    assert_eq!((failed.name.as_str(), failed.id), ("tank", Some(scratch)));
    assert!(at("m/nfs-handle-keys").exists() && failed.keys.is_none());
    stack.close().expect("close");
}

#[test]
fn two_names_for_one_directory_are_refused_by_serve() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("real")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("alias")).unwrap();
    let text = config_text(dir.path())
        .replace("/d\"", "/real/x\"")
        .replace("/d2\"", "/alias/x\"");
    let config = Config::from_toml_bytes(text.as_bytes()).expect("config");
    let e = NfsStack::open(&config).unwrap_err().to_string();
    assert!(e.contains("resolves to the same path"), "{e}");
    let e = nerofs_server::check_datasets(&config).unwrap_err();
    assert!(e.to_string().contains("resolves to the same path"), "{e}");
    // Also while one of the two cannot be opened, here for want of its root key.
    let sealed = "[[dataset]]\nmode = \"object\"\nlocal_capacity_gib = 1\nkey_holder = \"h\"\n";
    let text = format!(
        "{}\n[[key_holder]]\nname = \"h\"\nkind = \"local-file\"\ndir = {:?}\nkek_file = {:?}\n",
        text.replacen("[[dataset]]\n", sealed, 1),
        dir.path().join("holder"),
        dir.path().join("none"),
    );
    let config = Config::from_toml_bytes(text.as_bytes()).expect("config");
    let e = NfsStack::open(&config).unwrap_err().to_string();
    assert!(e.contains("resolves to the same path"), "{e}");
    assert!(!dir.path().join("real/x").exists(), "nothing was created");
}

// ---------------------------------------------------------------------------------------------
// Handles: forged, garbled and foreign ones are refused (R-MB2-11, R-MB2-20, R-MB2-33)
// ---------------------------------------------------------------------------------------------

/// Copies the directory tree `from` to the new directory `to` (without a child process, which would
/// hold the locks of other tests for a moment).
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A restore gives inode ids out again, so `nerofs-backup restore` leaves out the handle keys.
#[tokio::test(flavor = "multi_thread")]
async fn handles_from_before_a_restore_do_not_reach_other_files() {
    let (dir, config) = tempconfig();
    let at = |p: &str| dir.path().join(p);
    start(&config).await.stop().await;
    for part in ["j", "m", "d"] {
        copy_tree(&at(part), &at(&format!("{part}-backup")));
    }
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let old = c.create(&root, "after-the-backup", 0o600).await.1.unwrap();
    let before = c.getattr(&old).await.1.unwrap();
    drop(c);
    running.stop().await;

    for part in ["j", "m", "d"] {
        std::fs::rename(at(part), at(&format!("{part}-lost"))).unwrap();
        std::fs::rename(at(&format!("{part}-backup")), at(part)).unwrap();
    }
    std::fs::remove_file(at("m/nfs-handle-keys")).unwrap();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    assert_eq!(c.getattr(&root).await.0, BADHANDLE);
    let root = c.mount("proj").await;
    let new = c.create(&root, "other", 0o600).await.1.unwrap();
    let other = c.getattr(&new).await.1.unwrap();
    assert_eq!(before.fileid, other.fileid, "the case this test is about");
    assert_eq!(c.getattr(&old).await.0, BADHANDLE);
    assert_eq!(c.read(&old, 0, 16).await.0, BADHANDLE);
    drop(c);
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_garbled_and_foreign_handles_are_refused() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    assert_eq!(c.getattr(&root).await.0, OK);

    // A flipped bit anywhere, a short handle, a long one, zeros: BADHANDLE.
    for i in 0..root.len() {
        let mut bad = root.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            c.getattr(&bad).await.0,
            BADHANDLE,
            "bit flipped in byte {i}"
        );
    }
    assert_eq!(c.getattr(&root[..49]).await.0, BADHANDLE);
    let mut long = root.clone();
    long.push(0);
    assert_eq!(c.getattr(&long).await.0, BADHANDLE);
    assert_eq!(c.getattr(&[0u8; 50]).await.0, BADHANDLE);
    assert_eq!(c.getattr(&[]).await.0, BADHANDLE);
    // A handle over the 64-byte limit of the protocol is not even a handle: GARBAGE_ARGS.
    let mut w = XdrWriter::new();
    w.opaque(&[0u8; 65]);
    let body = c.raw(500, NFS, GETATTR, &finish(w)).await;
    assert_eq!(u32::from_be_bytes(body[20..24].try_into().unwrap()), 4);

    // The same bytes from the other zone: the export is not visible there, so STALE (the MAC is
    // genuine).
    let mut lab = connect("127.0.0.3", running.nfs_lab, 1000, 1000).await;
    assert_eq!(lab.getattr(&root).await.0, STALE);
    let own = lab.mount("labonly").await;
    assert_eq!(lab.getattr(&own).await.0, OK);
    // A handle of the lab export is stale in the lan zone, whatever it names.
    assert_eq!(c.getattr(&own).await.0, STALE);

    // A forged handle does not authenticate: the connection is closed after the idle timeout of
    // an unauthenticated peer, not kept as a client. (The timeout itself is tested in wire.rs.)
    drop((c, lab));
    running.stop().await;
}

// ---------------------------------------------------------------------------------------------
// R-MB2-30 to R-MB2-31: owner override, XDEV
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_override_applies_to_write_and_truncate_but_not_to_access() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut owner = lan(&running, 1000).await;
    let mut other = lan(&running, 2000).await;
    let root = owner.mount("proj").await;
    let ro = owner.create(&root, "ro", 0o444).await.1.unwrap();
    // The owner of a 0444 file: ACCESS grants READ but not MODIFY or EXTEND (R1-M1) ...
    assert_eq!(owner.access(&ro, 0x01 | 0x04 | 0x08).await, (OK, 0x01));
    // ... yet a WRITE through the handle succeeds, as it does in knfsd for an open descriptor.
    let (st, count, ..) = owner.write(&ro, 0, FILE_SYNC, b"abc").await;
    assert_eq!((st, count), (OK, 3));
    // A truncate by the owner passes too.
    assert_eq!(owner.setattr(&ro, None, Some(1), None).await.0, OK);
    // Another user gets neither.
    assert_eq!(other.write(&ro, 0, FILE_SYNC, b"x").await.0, ACCES);
    assert_eq!(other.setattr(&ro, None, Some(0), None).await.0, ACCES);
    // Changing the mode of someone else's file is PERM, not ACCES.
    assert_eq!(other.setattr(&ro, Some(0o666), None, None).await.0, PERM);
    // READ grants owner override (like WRITE and SETATTR with size) and execute-only binary
    // read fallback (mode 0111), matching Linux knfsd (R-MB2-49); ACCESS keeps no override.
    let wo = owner.create(&root, "wo", 0o200).await.1.unwrap();
    assert_eq!(owner.write(&wo, 0, FILE_SYNC, b"hi").await.0, OK);
    assert_eq!(owner.access(&wo, 0x01).await, (OK, 0));
    assert_eq!(owner.read(&wo, 0, 10).await, (OK, b"hi".to_vec(), true));
    assert_eq!(other.read(&wo, 0, 10).await.0, ACCES);
    assert_eq!(owner.setattr(&wo, Some(0o000), None, None).await.0, OK);
    assert_eq!(owner.read(&wo, 0, 10).await, (OK, b"hi".to_vec(), true));
    assert_eq!(other.read(&wo, 0, 10).await.0, ACCES);

    // Execute-only binary (0o111): another user can execute and therefore READ it, while ACCESS
    // for READ still says 0.
    let bin = owner.create(&root, "bin", 0o755).await.1.unwrap();
    assert_eq!(owner.write(&bin, 0, FILE_SYNC, b"elf").await.0, OK);
    assert_eq!(owner.setattr(&bin, Some(0o111), None, None).await.0, OK);
    assert_eq!(other.access(&bin, 0x01).await, (OK, 0));
    assert_eq!(other.read(&bin, 0, 10).await, (OK, b"elf".to_vec(), true));
    drop((owner, other));
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn link_and_rename_across_exports_or_datasets_answer_xdev() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let proj = c.mount("proj").await;
    let other = c.mount("other").await;
    let two = c.mount("two").await;
    let f = c.create(&proj, "f", 0o644).await.1.unwrap();
    // Another export of the same dataset, and an export of another dataset.
    for dir in [&other, &two] {
        assert_eq!(c.link(&f, dir, "f2").await, XDEV);
        assert_eq!(c.rename((&proj, "f"), (dir, "f2")).await, XDEV);
        assert_eq!(c.lookup(dir, "f2").await.0, NOENT, "nothing was created");
    }
    assert_eq!(c.lookup(&proj, "f").await.0, OK, "nothing was removed");
    // Inside one export both work.
    assert_eq!(c.link(&f, &proj, "f3").await, OK);
    assert_eq!(c.rename((&proj, "f3"), (&proj, "f4")).await, OK);
    // A forged second handle is refused like a first one.
    assert_eq!(c.link(&f, &[0u8; 50], "f5").await, BADHANDLE);
    drop(c);
    running.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Error table, MKNOD, SETATTR guard
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn vfs_errors_map_to_the_documented_statuses() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let f = c.create(&root, "f", 0o644).await.1.unwrap();
    let d = c.mkdir(&root, "d", 0o755).await.1.unwrap();

    assert_eq!(c.create(&root, "f", 0o644).await.0, EXIST); // GUARDED on an existing name
    assert_eq!(c.mkdir(&root, "d", 0o755).await.0, EXIST);
    assert_eq!(c.remove(&root, "d").await, ISDIR);
    assert_eq!(c.rmdir(&root, "f").await, NOTDIR);
    assert_eq!(c.create(&f, "x", 0o644).await.0, NOTDIR);
    assert_eq!(
        c.create(&root, &"n".repeat(256), 0o644).await.0,
        NAMETOOLONG
    );
    assert_eq!(c.create(&root, "a/b", 0o644).await.0, INVAL);
    // FBIG: a write beyond the largest file; the file is unchanged.
    assert_eq!(c.write(&f, u64::MAX - 10, FILE_SYNC, b"x").await.0, FBIG);
    assert_eq!(c.getattr(&f).await.1.unwrap().size, 0);
    // READ and WRITE of a directory.
    assert_eq!(c.read(&d, 0, 10).await.0, ISDIR);
    assert_eq!(c.write(&d, 0, FILE_SYNC, b"x").await.0, ISDIR);
    // READLINK of a file.
    let (st, _) = c.nfs(READLINK, &finish(w_fh(&f))).await;
    assert_eq!(st, INVAL);
    // SETATTR guard: a ctime that is not the current one is NOT_SYNC and changes nothing.
    let ctime = c.getattr(&f).await.1.unwrap().ctime;
    let (st, _) = c
        .setattr(
            &f,
            Some(0o600),
            None,
            Some((ctime.0.wrapping_add(7), ctime.1)),
        )
        .await;
    assert_eq!(st, NOT_SYNC);
    assert_eq!(c.getattr(&f).await.1.unwrap().mode & 0o7777, 0o644);
    let (st, _) = c.setattr(&f, Some(0o600), None, Some(ctime)).await;
    assert_eq!(st, OK);

    // MKNOD: refused, with the directory's wcc_data (NFS3ERR_NOTSUPP); the decode is complete.
    for kind in [3u32, 4, 6, 7] {
        let mut w = dirop(&root, "dev");
        w.u32(kind);
        sattr_mode(&mut w, Some(0o644));
        if kind == 3 || kind == 4 {
            w.u32(1).u32(2);
        }
        let (st, rest) = c.nfs(MKNOD, &finish(w)).await;
        assert_eq!(st, NOTSUPP, "MKNOD type {kind}");
        let mut r = XdrReader::new(&rest);
        wcc(&mut r);
        r.finish().unwrap();
    }
    assert_eq!(c.lookup(&root, "dev").await.0, NOENT);
    drop(c);
    running.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Durability, the write verifier, exclusive CREATE
// ---------------------------------------------------------------------------------------------

/// TM-DS-01, PC-66: a client over its quota gets `NFS3ERR_DQUOT` at once, also for UNSTABLE writes.
#[tokio::test(flavor = "multi_thread")]
async fn a_quota_answers_dquot() {
    use nerofs_metadata::schema::{QuotaLimits, QuotaSubject};
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let vfs = std::sync::Arc::clone(running.stack.dataset("tank").unwrap().vfs().unwrap());
    vfs.set_quota_accounting(true).unwrap();
    let limits = QuotaLimits {
        bytes: Some(1000),
        inodes: Some(1),
    };
    vfs.set_quota(QuotaSubject::User(1000), limits).unwrap();

    let mut c = lan(&running, 1000).await;
    let dir = c.mount("proj").await;
    let (st, f) = c.create(&dir, "f", 0o666).await;
    let f = f.unwrap();
    assert_eq!(st, OK);
    assert_eq!(c.write(&f, 0, UNSTABLE, &[1; 1000]).await.0, OK);
    for stable in [UNSTABLE, FILE_SYNC] {
        assert_eq!(c.write(&f, 1000, stable, b"x").await.0, DQUOT);
    }
    assert_eq!(c.setattr(&f, None, Some(1001), None).await.0, DQUOT);
    assert_eq!(c.create(&dir, "g", 0o666).await.0, DQUOT);
    assert_eq!(c.mkdir(&dir, "d", 0o777).await.0, DQUOT);
    // Another user is refused too when the file is not theirs, and free with files of their own.
    let mut other = lan(&running, 1001).await;
    assert_eq!(other.write(&f, 1000, UNSTABLE, b"x").await.0, DQUOT);
    assert_eq!(other.create(&dir, "g", 0o666).await.0, OK);
    // Room comes back with a truncate.
    assert_eq!(c.setattr(&f, None, Some(10), None).await.0, OK);
    assert_eq!(c.write(&f, 10, FILE_SYNC, &[2; 990]).await.0, OK);
    drop((c, other, vfs));
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_write_verifier_changes_across_a_restart_and_unstable_writes_say_so() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let f = c.create(&root, "f", 0o644).await.1.unwrap();
    let (st, count, committed, v1) = c.write(&f, 0, UNSTABLE, b"volatile").await;
    // UNSTABLE is acknowledged as UNSTABLE; DATA_SYNC and FILE_SYNC as FILE_SYNC.
    assert_eq!((st, count, committed), (OK, 8, UNSTABLE));
    let (_, _, committed, v1b) = c.write(&f, 0, 1, b"data").await;
    assert_eq!((committed, v1b), (FILE_SYNC, v1));
    let (_, _, committed, _) = c.write(&f, 0, FILE_SYNC, b"file").await;
    assert_eq!(committed, FILE_SYNC);
    drop(c);
    running.stop().await;

    // After a restart the handle still works (the keys are on disk), the data written FILE_SYNC
    // is there, and the verifier is another one: a client that held unstable data resends it.
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let (_, data, _) = c.read(&f, 0, 100).await;
    assert_eq!(&data[..4], b"file");
    let (_, _, _, v2) = c.write(&f, 0, UNSTABLE, b"x").await;
    assert_ne!(v1, v2);
    drop(c);
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn exclusive_create_keeps_its_verifier_across_a_restart() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let exclusive = |verf: [u8; 8]| {
        let mut w = dirop(&root, "lock");
        w.u32(2).fixed_opaque(&verf);
        finish(w)
    };
    let (st, rest) = c.nfs(CREATE, &exclusive([1; 8])).await;
    let (st, fh, _) = Client::created(st, &rest);
    assert_eq!(st, OK);
    let fh = fh.unwrap();
    drop(c);
    running.stop().await;

    // The reply was lost and the server restarted: the retransmission (a new xid, so not the
    // reply cache) finds the same file with the same verifier, durably.
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let (st, rest) = c.nfs(CREATE, &exclusive([1; 8])).await;
    let (st2, fh2, _) = Client::created(st, &rest);
    assert_eq!(st2, OK);
    assert_eq!(fh2.unwrap(), fh);
    // Another verifier is another client: EXIST.
    let (st, rest) = c.nfs(CREATE, &exclusive([2; 8])).await;
    assert_eq!(Client::created(st, &rest).0, EXIST);
    drop(c);
    running.stop().await;
}

// ---------------------------------------------------------------------------------------------
// The duplicate request cache (R-MB2-12)
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_retransmitted_create_remove_or_rename_returns_the_first_reply() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;

    // CREATE (guarded): the second execution would be EXIST.
    let mut w = dirop(&root, "f");
    w.u32(1);
    sattr_mode(&mut w, Some(0o644));
    let args = finish(w);
    let first = c.raw(900, NFS, CREATE, &args).await;
    assert_eq!(success(&first, 900).0, OK);
    assert_eq!(c.raw(900, NFS, CREATE, &args).await, first);
    // The same bytes with another xid are a new request: EXIST.
    let again = c.raw(901, NFS, CREATE, &args).await;
    assert_eq!(success(&again, 901).0, EXIST);

    // RENAME: the second execution would be NOENT.
    let args = rename_args((&root, "f"), (&root, "g"));
    let first = c.raw(910, NFS, RENAME, &args).await;
    assert_eq!(success(&first, 910).0, OK);
    assert_eq!(c.raw(910, NFS, RENAME, &args).await, first);

    // REMOVE: the second execution would be NOENT; a reconnecting client (a new connection, a
    // new port) still gets the cached reply.
    let args = finish(dirop(&root, "g"));
    let first = c.raw(920, NFS, REMOVE, &args).await;
    assert_eq!(success(&first, 920).0, OK);
    drop(c);
    let mut c2 = lan(&running, 1000).await;
    assert_eq!(c2.raw(920, NFS, REMOVE, &args).await, first);
    assert_eq!(c2.lookup(&root, "g").await.0, NOENT);

    // The identity is part of the key: another user with the same xid and bytes is not served
    // someone else's reply.
    let mut other = lan(&running, 2000).await;
    let reply = other.raw(920, NFS, REMOVE, &args).await;
    assert_eq!(success(&reply, 920).0, NOENT);
    drop((c2, other));
    running.stop().await;
}

// ---------------------------------------------------------------------------------------------
// R-MB2-27: a Linux client reconnects and sends a 1 MiB WRITE without MOUNT
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_reconnecting_client_can_write_a_mebibyte_without_a_mount() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let f = c.create(&root, "big", 0o644).await.1.unwrap();
    drop(c);

    // A new connection: no MNT, the first record is the WRITE (more than the old 8 KiB cap).
    let mut c = lan(&running, 1000).await;
    let payload = vec![0xa5u8; 1 << 20];
    let (st, count, committed, _) = c.write(&f, 0, FILE_SYNC, &payload).await;
    assert_eq!((st, count, committed), (OK, 1 << 20, FILE_SYNC));
    let (st, data, eof) = c.read(&f, 0, 1 << 20).await;
    assert_eq!((st, eof), (OK, true));
    assert_eq!(data, payload);
    drop(c);
    running.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Weak cache consistency
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn wcc_data_omits_non_atomic_pre_and_returns_post() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let f = c.create(&root, "f", 0o644).await.1.unwrap();

    // WRITE: pre_op_attr is omitted (FALSE, R-MB2-50) and post_op_attr shows size 10.
    let mut w = XdrWriter::new();
    w.opaque(&f)
        .u64(0)
        .u32(10)
        .u32(FILE_SYNC)
        .opaque(&[7u8; 10]);
    let (st, rest) = c.nfs(WRITE, &finish(w)).await;
    assert_eq!(st, OK);
    let (pre, post) = wcc(&mut XdrReader::new(&rest));
    assert_eq!((pre, post.unwrap().size), (None, 10));

    // MKDIR: pre_op_attr is omitted and post_op_attr is the parent's updated attributes.
    let before = c.getattr(&root).await.1.unwrap();
    let mut w = dirop(&root, "sub");
    sattr_mode(&mut w, Some(0o755));
    let (st, rest) = c.nfs(MKDIR, &finish(w)).await;
    assert_eq!(st, OK);
    let mut r = XdrReader::new(&rest);
    post_op_fh(&mut r).unwrap();
    post_op(&mut r).unwrap();
    let (pre, post) = wcc(&mut r);
    let post = post.unwrap();
    assert_eq!(pre, None);
    assert_eq!(post.fileid, before.fileid);
    assert_eq!(post.nlink, before.nlink + 1);

    // A failed operation still returns the directory's post-attributes (REMOVE of a missing name).
    let (st, post) = c.wcc_only(REMOVE, &finish(dirop(&root, "missing"))).await;
    assert_eq!(st, NOENT);
    assert_eq!(post.unwrap().fileid, before.fileid);
    drop(c);
    running.stop().await;
}

// ---------------------------------------------------------------------------------------------
// M-5: real journal sync failure turns the dataset sticky read-only and answers NFS3ERR_ROFS
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn journal_sync_failure_returns_rofs_and_keeps_reads_serving() {
    use std::sync::Arc;
    use std::time::Duration;

    use nerofs_core::durability::Durability;
    use nerofs_core::id::DatasetId;
    use nerofs_core::principal::{AccessFlags, AccessMask};
    use nerofs_core::time::SystemClock;
    use nerofs_journal::sim::SimDir;
    use nerofs_metadata::mem::MemEngine;
    use nerofs_nfs::export::{
        BlockingGate, CREATE_VERIFIER_LEN, ConnContext, Dataset, Export, ExportTable, NodeRef,
        Resolved, SharedExports,
    };
    use nerofs_nfs::handle::{FileHandle, HandleKeys, HandleRegistry, export_id};
    use nerofs_nfs::rpc::SquashPolicy;
    use nerofs_nfs::{ConnOptions, NfsProgram, PreAuthBudget, RpcService, serve_connection};
    use nerofs_vfs::data::SimData;
    use nerofs_vfs::{
        Attr, DirPage, FileType, Gone, Limits, Moved, PathConf, SetAttr, StatFs, Vfs, VfsOptions,
        WriteReply,
    };

    const ROFS: u32 = 30;
    const BOOT: u64 = 0x1234_5678_9abc_def0;

    type SimVfs = Vfs<MemEngine, SimDir, SimData>;
    struct SimDataset {
        id: DatasetId,
        vfs: Arc<SimVfs>,
    }
    impl Dataset for SimDataset {
        fn id(&self) -> DatasetId {
            self.id
        }
        fn resolve(&self, components: &[String]) -> nerofs_core::Result<Resolved> {
            let mut cur = self.vfs.getattr(InodeId::ROOT)?;
            for comp in components {
                cur = self
                    .vfs
                    .lookup(&Principal::root(), cur.ino, comp.as_bytes())?;
            }
            Ok(Resolved {
                node: NodeRef {
                    ino: cur.ino,
                    generation: cur.generation,
                },
                is_dir: cur.file_type == FileType::Directory,
            })
        }
        fn epoch(&self) -> u64 {
            self.vfs.epoch()
        }
        fn getattr(&self, ino: InodeId) -> nerofs_core::Result<Attr> {
            self.vfs.getattr(ino)
        }
        fn lookup(&self, p: &Principal, dir: InodeId, name: &[u8]) -> nerofs_core::Result<Attr> {
            self.vfs.lookup(p, dir, name)
        }
        fn access(
            &self,
            p: &Principal,
            ino: InodeId,
            requested: AccessMask,
        ) -> nerofs_core::Result<AccessMask> {
            self.vfs.access(p, ino, requested)
        }
        fn create(
            &self,
            p: &Principal,
            dir: InodeId,
            name: &[u8],
            mode: u32,
        ) -> nerofs_core::Result<Attr> {
            self.vfs.create(p, dir, name, mode)
        }
        fn create_exclusive(
            &self,
            p: &Principal,
            dir: InodeId,
            name: &[u8],
            mode: u32,
            verf: [u8; CREATE_VERIFIER_LEN],
        ) -> nerofs_core::Result<(Attr, bool)> {
            self.vfs.create_exclusive(p, dir, name, mode, verf)
        }
        fn mkdir(
            &self,
            p: &Principal,
            dir: InodeId,
            name: &[u8],
            mode: u32,
        ) -> nerofs_core::Result<Attr> {
            self.vfs.mkdir(p, dir, name, mode)
        }
        fn symlink(
            &self,
            p: &Principal,
            dir: InodeId,
            name: &[u8],
            target: &[u8],
        ) -> nerofs_core::Result<Attr> {
            self.vfs.symlink(p, dir, name, target)
        }
        fn readlink(&self, ino: InodeId) -> nerofs_core::Result<Vec<u8>> {
            self.vfs.readlink(ino)
        }
        fn link(
            &self,
            p: &Principal,
            ino: InodeId,
            dir: InodeId,
            name: &[u8],
        ) -> nerofs_core::Result<Attr> {
            self.vfs.link(p, ino, dir, name)
        }
        fn read(
            &self,
            p: &Principal,
            ino: InodeId,
            offset: u64,
            len: u32,
            flags: AccessFlags,
        ) -> nerofs_core::Result<Vec<u8>> {
            self.vfs.read_with(p, ino, offset, len, flags)
        }
        fn write(
            &self,
            p: &Principal,
            ino: InodeId,
            offset: u64,
            data: &[u8],
            class: Durability,
            flags: AccessFlags,
        ) -> nerofs_core::Result<WriteReply> {
            self.vfs.write_with(p, ino, offset, data, class, flags)
        }
        fn setattr(
            &self,
            p: &Principal,
            ino: InodeId,
            set: SetAttr,
            flags: AccessFlags,
        ) -> nerofs_core::Result<Attr> {
            self.vfs.setattr_with(p, ino, set, flags)
        }
        fn unlink(&self, p: &Principal, dir: InodeId, name: &[u8]) -> nerofs_core::Result<Gone> {
            self.vfs.unlink(p, dir, name)
        }
        fn rmdir(&self, p: &Principal, dir: InodeId, name: &[u8]) -> nerofs_core::Result<Gone> {
            self.vfs.rmdir(p, dir, name)
        }
        fn rename(
            &self,
            p: &Principal,
            sdir: InodeId,
            sname: &[u8],
            ddir: InodeId,
            dname: &[u8],
        ) -> nerofs_core::Result<Option<Moved>> {
            self.vfs.rename(p, sdir, sname, ddir, dname)
        }
        fn readdir(
            &self,
            p: &Principal,
            dir: InodeId,
            cookie: u64,
            verifier: u64,
            limit: u32,
        ) -> nerofs_core::Result<DirPage> {
            self.vfs.readdir(p, dir, cookie, verifier, limit)
        }
        fn statfs(&self) -> nerofs_core::Result<StatFs> {
            self.vfs.statfs()
        }
        fn pathconf(&self) -> PathConf {
            self.vfs.pathconf()
        }
        fn limits(&self) -> Limits {
            self.vfs.limits()
        }
        fn sync(&self) -> nerofs_core::Result<()> {
            self.vfs.sync().map(|_| ())
        }
    }

    let id = DatasetId::from_bytes([0x42; 16]);
    let sim_dir = SimDir::new();
    let vfs = Arc::new(
        Vfs::open(
            Arc::new(MemEngine::new()),
            sim_dir.clone(),
            Arc::new(SimData::new()),
            id,
            Arc::new(SystemClock::new()),
            VfsOptions {
                root_uid: 1000,
                root_gid: 1000,
                root_mode: 0o755,
                ..VfsOptions::default()
            },
        )
        .unwrap(),
    );
    let ds: Arc<dyn Dataset> = Arc::new(SimDataset {
        id,
        vfs: Arc::clone(&vfs),
    });
    let keys = Arc::new(HandleKeys::from_single(1, &[0x11; 32]));
    let mut handles = HandleRegistry::new();
    handles.insert(id, Arc::clone(&keys));
    let eid = export_id("sim");
    let export = Export::new(
        "sim".to_owned(),
        ds,
        Vec::new(),
        vec!["lan".to_owned()],
        SquashPolicy {
            root_squash: true,
            all_squash: false,
            anon_uid: 65534,
            anon_gid: 65534,
        },
    );
    let exports = Arc::new(SharedExports::new(
        ExportTable::new(vec![export], Arc::new(handles)).unwrap(),
    ));
    let root_attr = vfs.getattr(InodeId::ROOT).unwrap();
    let root_fh = keys
        .encode(&FileHandle {
            dataset: id,
            export: eid,
            ino: root_attr.ino,
            generation: root_attr.generation,
        })
        .to_vec();

    let nfs = Arc::new(NfsProgram::new(exports, BlockingGate::new(8), BOOT));
    let svc = Arc::new(RpcService::new(vec![nfs]));
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let conn = Arc::new(ConnContext::new(
        "127.0.0.2:12345".parse().unwrap(),
        "127.0.0.1:2049".parse().unwrap(),
        "lan".into(),
        "nfs-sim".into(),
        || {},
    ));
    let opts = ConnOptions {
        post_auth_idle: Duration::from_secs(5),
        record_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(5),
        pre_auth_budget: Arc::new(PreAuthBudget::new(1 << 20)),
        ..ConnOptions::default()
    };
    let task = tokio::spawn(async move {
        let _ = serve_connection(server_io, conn, svc, opts, std::future::pending::<()>()).await;
    });

    async fn call(
        stream: &mut tokio::io::DuplexStream,
        xid: u32,
        proc_num: u32,
        args: Vec<u8>,
    ) -> (u32, Vec<u8>) {
        let cred = encode_auth_sys(1, b"cli", 1000, 1000, &[]);
        let framed = frame(&encode_call(xid, NFS, 3, proc_num, (1, &cred), &args)).unwrap();
        stream.write_all(&framed).await.unwrap();
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await.unwrap();
        let len = (u32::from_be_bytes(hdr) & 0x7fff_ffff) as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.unwrap();
        let mut r = XdrReader::new(&buf);
        assert_eq!(r.u32().unwrap(), xid);
        assert_eq!(r.u32().unwrap(), 1); // REPLY
        assert_eq!(r.u32().unwrap(), 0); // MSG_ACCEPTED
        assert_eq!(r.u32().unwrap(), 0); // AUTH_NULL
        assert_eq!(r.opaque(400).unwrap().len(), 0);
        assert_eq!(r.u32().unwrap(), 0); // SUCCESS
        let st = r.u32().unwrap();
        let rest = r.rest().to_vec();
        (st, rest)
    }
    let mut stream = client_io;

    // 1. CREATE + durable WRITE succeed and establish the baseline write verifier.
    let mut w = dirop(&root_fh, "durable.txt");
    w.u32(0); // UNCHECKED
    sattr_mode(&mut w, Some(0o644));
    let (st, rest) = call(&mut stream, 1, CREATE, finish(w)).await;
    assert_eq!(st, OK);
    let f = post_op_fh(&mut XdrReader::new(&rest)).unwrap();

    let mut w = XdrWriter::new();
    w.opaque(&f).u64(0).u32(5).u32(FILE_SYNC).opaque(b"hello");
    let (st, rest) = call(&mut stream, 2, WRITE, finish(w)).await;
    assert_eq!(st, OK);
    let mut r = XdrReader::new(&rest);
    let _ = wcc(&mut r);
    assert_eq!(r.u32().unwrap(), 5);
    assert_eq!(r.u32().unwrap(), FILE_SYNC);
    let verf_before = r.fixed_opaque(8).unwrap().to_vec();
    let epoch_before = vfs.epoch();

    // 2. Inject a real journal fsync failure: the next FILE_SYNC WRITE fails with ROFS
    //    and advances the dataset write epoch.
    sim_dir.fail_sync_in(0).unwrap();
    let mut w = XdrWriter::new();
    w.opaque(&f).u64(5).u32(5).u32(FILE_SYNC).opaque(b"world");
    let (st, _) = call(&mut stream, 3, WRITE, finish(w)).await;
    assert_eq!(st, ROFS);
    assert_ne!(
        vfs.epoch(),
        epoch_before,
        "epoch must advance after journal sync failure"
    );
    assert_ne!(
        nerofs_nfs::nfs3::write_verifier(BOOT, vfs.epoch())
            .to_be_bytes()
            .to_vec(),
        verf_before
    );

    // 3. Failure is sticky: subsequent WRITE and COMMIT return ROFS, while READ still returns
    //    the previously durable bytes.
    let mut w = XdrWriter::new();
    w.opaque(&f).u64(0).u32(1).u32(UNSTABLE).opaque(b"x");
    assert_eq!(call(&mut stream, 4, WRITE, finish(w)).await.0, ROFS);
    let mut w = XdrWriter::new();
    w.opaque(&f).u64(0).u32(0);
    assert_eq!(call(&mut stream, 5, COMMIT, finish(w)).await.0, ROFS);

    let mut w = XdrWriter::new();
    w.opaque(&f).u64(0).u32(16);
    let (st, rest) = call(&mut stream, 6, READ, finish(w)).await;
    assert_eq!(st, OK);
    let mut r = XdrReader::new(&rest);
    let _ = post_op(&mut r);
    let _count = r.u32().unwrap();
    let eof = r.bool().unwrap();
    let data = r.opaque(64).unwrap();
    // Metadata and data reads stay served after a journal-only failure (from the overlay until
    // reopen; `b"world"` is not durable because the sync failed).
    assert!(eof);
    assert_eq!(data, b"helloworld");

    drop(stream);
    let _ = task.await;
    drop(vfs);
}

/// COMMIT after the file was taken away from its writer: refusing it would make the client throw away
/// data that it wrote legally.
#[tokio::test(flavor = "multi_thread")]
async fn a_writer_can_commit_after_the_file_changed_owner_and_mode() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let file = c.create(&root, "file", 0o644).await.1.unwrap();
    assert_eq!(c.write(&file, 0, UNSTABLE, b"x").await.0, OK);
    let vfs = running
        .stack
        .dataset("tank")
        .unwrap()
        .vfs()
        .unwrap()
        .clone();
    let admin = Principal::root();
    let proj = vfs.lookup(&admin, InodeId::ROOT, b"proj").unwrap().ino;
    let ino = vfs.lookup(&admin, proj, b"file").unwrap().ino;
    let taken = nerofs_vfs::SetAttr {
        uid: Some(0),
        gid: Some(0),
        mode: Some(0o600),
        ..nerofs_vfs::SetAttr::default()
    };
    vfs.setattr(&admin, ino, taken).unwrap();
    // The change was synced, and with it the write; this one is not.
    vfs.write(&admin, ino, 1, b"y", Durability::Volatile)
        .unwrap();
    let written = vfs.last_lsn();
    assert!(vfs.durable_lsn() < written);

    assert_eq!(c.write(&file, 2, UNSTABLE, b"z").await.0, ACCES);
    let mut w = XdrWriter::new();
    w.opaque(&file).u64(0).u32(0);
    assert_eq!(c.nfs(COMMIT, &finish(w)).await.0, OK);
    assert!(vfs.durable_lsn() >= written);
    drop((vfs, c));
    running.stop().await;
}

/// What `docs/CONFIGURATION.md` tells administrators, until there is a subtree check (B-P3-03).
#[tokio::test(flavor = "multi_thread")]
async fn handles_keep_working_after_a_move_out_of_the_export() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let sub = c.mkdir(&root, "sub", 0o755).await.1.unwrap();
    let file = c.create(&sub, "file", 0o644).await.1.unwrap();
    let vfs = running
        .stack
        .dataset("tank")
        .unwrap()
        .vfs()
        .unwrap()
        .clone();
    let admin = Principal::root();
    let ino = |name: &[u8]| vfs.lookup(&admin, InodeId::ROOT, name).unwrap().ino;
    let (proj, other) = (ino(b"proj"), ino(b"other"));
    // Nobody but root may enter the new place.
    let closed = vfs.mkdir(&admin, other, b"closed", 0o700).unwrap().ino;
    let moved = vfs.lookup(&admin, proj, b"sub").unwrap().ino;
    vfs.rename(&admin, proj, b"sub", closed, b"sub").unwrap();
    // Added after the move: the client never had a handle for it.
    vfs.create(&admin, moved, b"later", 0o644).unwrap();

    assert_eq!(c.write(&file, 0, FILE_SYNC, b"still").await.0, OK);
    assert_eq!(c.read(&file, 0, 10).await.1, b"still");
    assert_eq!(c.lookup(&sub, "later").await.0, OK);
    assert_eq!(c.create(&sub, "new", 0o644).await.0, OK);
    // A client that comes by name is kept out.
    let other_root = c.mount("other").await;
    let closed_fh = c.lookup(&other_root, "closed").await.1.unwrap();
    assert_eq!(c.lookup(&closed_fh, "sub").await.0, ACCES);
    drop((vfs, c));
    running.stop().await;
}

/// The same as `a_hung_dataset_does_not_stop_the_same_client_on_a_healthy_one` in
/// `nerofs-nfs/tests/wire.rs`, on a real file system that stops answering. Needs root:
/// `NEROFS_FREEZE_DISK` is the mount point of a file system of its own that may be frozen (fsfreeze).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and a file system to freeze"]
async fn a_frozen_disk_of_one_dataset_does_not_stop_the_other_dataset() {
    let disk = std::path::PathBuf::from(std::env::var("NEROFS_FREEZE_DISK").unwrap());
    let freeze = |flag: &str| {
        let s = std::process::Command::new("fsfreeze")
            .arg(flag)
            .arg(&disk)
            .status();
        assert!(s.unwrap().success());
    };
    let dir = tempfile::tempdir().unwrap();
    let on_disk = tempfile::tempdir_in(&disk).unwrap();
    let mut text = config_text(dir.path());
    for d in ["j", "m", "d"] {
        text = text.replace(
            &format!("\"{}/{d}\"", dir.path().display()),
            &format!("\"{}/{d}\"", on_disk.path().display()),
        );
    }
    let config = Config::from_toml_bytes(text.as_bytes()).unwrap();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let tank = c.mount("proj").await;
    let two = c.mount("two").await;
    let file = c.create(&tank, "f", 0o644).await.1.unwrap();
    assert_eq!(c.getattr(&two).await.0, OK);

    freeze("-f");
    let mut results = Vec::new();
    for calls in [8u32, 16] {
        let mut busy = lan(&running, 1000).await;
        for xid in 0..calls {
            let mut w = XdrWriter::new();
            w.opaque(&file).u64(0).u32(1).u32(UNSTABLE).opaque(b"x");
            let r = encode_call(5000 + xid, NFS, 3, WRITE, (1, &busy.cred), &finish(w));
            busy.stream.write_all(&frame(&r).unwrap()).await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        // Sixteen take every slot of the connection until half of them are refused, after 5 s.
        let wait = std::time::Duration::from_secs(9);
        let mut w = XdrWriter::new();
        w.opaque(&two);
        let ask = encode_call(9999, NFS, 3, GETATTR, (1, &busy.cred), &finish(w));
        busy.stream.write_all(&frame(&ask).unwrap()).await.unwrap();
        // The refused writes are answered before it.
        let mut refused = 0;
        let answer = async {
            loop {
                let mut mark = [0u8; 4];
                busy.stream.read_exact(&mut mark).await?;
                let mut body = vec![0u8; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
                busy.stream.read_exact(&mut body).await?;
                if body[..4] == 9999u32.to_be_bytes() {
                    break std::io::Result::Ok(());
                }
                refused += u32::from(body[24..28] == 10008u32.to_be_bytes());
            }
        };
        let answered = matches!(tokio::time::timeout(wait, answer).await, Ok(Ok(())));
        results.push((calls, answered, refused));
    }
    freeze("-u");
    // Writes sent to the frozen dataset, whether the other one answered, writes refused by then.
    eprintln!("{results:?}");
    assert!(matches!(results[..], [(8, true, 0), (16, true, 1..=8)]));
    drop(c);
    running.stop().await;
}

/// The alert is about the dataset whose disk hangs and no other, also while clients keep both busy.
/// Needs what `a_frozen_disk_of_one_dataset_does_not_stop_the_other_dataset` needs, and three minutes.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and a file system to freeze"]
async fn a_frozen_disk_is_an_alert_for_its_own_dataset() {
    use std::time::{Duration, Instant};
    let disk = std::path::PathBuf::from(std::env::var("NEROFS_FREEZE_DISK").unwrap());
    let freeze = |flag: &str| {
        let s = std::process::Command::new("fsfreeze")
            .arg(flag)
            .arg(&disk)
            .status();
        assert!(s.unwrap().success());
    };
    let dir = tempfile::tempdir().unwrap();
    let on_disk = tempfile::tempdir_in(&disk).unwrap();
    let mut text = config_text(dir.path());
    for d in ["j", "m", "d"] {
        text = text.replace(
            &format!("\"{}/{d}\"", dir.path().display()),
            &format!("\"{}/{d}\"", on_disk.path().display()),
        );
    }
    let config = Config::from_toml_bytes(text.as_bytes()).unwrap();
    let running = start(&config).await;
    let alerts = nerofs_server::Alerts::start(
        &config,
        &running.stack,
        nerofs_server::AlertFiles::default(),
    )
    .unwrap();
    let open = alerts.open();
    let hangs = || -> Vec<String> {
        let all = open.get();
        let hangs = all
            .iter()
            .filter(|a| a.code == nerofs_server::AlertCode::DiskHangs);
        hangs.map(|a| a.dataset.to_string()).collect()
    };
    let mut c = lan(&running, 1000).await;
    let tank = c.mount("proj").await;
    let two = c.mount("two").await;
    let stuck = c.create(&tank, "f", 0o644).await.1.unwrap();
    let healthy = c.create(&two, "f", 0o644).await.1.unwrap();

    freeze("-f");
    // More than the threads and queue places that the dataset has for its disk.
    let mut busy = lan(&running, 1000).await;
    for xid in 0..16u32 {
        let mut w = XdrWriter::new();
        w.opaque(&stuck).u64(0).u32(1).u32(UNSTABLE).opaque(b"x");
        let call = encode_call(5000 + xid, NFS, 3, WRITE, (1, &busy.cred), &finish(w));
        busy.stream.write_all(&frame(&call).unwrap()).await.unwrap();
    }
    let begun = Instant::now();
    let mut served = true;
    while served && hangs().is_empty() && begun.elapsed() < Duration::from_secs(170) {
        let write = c.write(&healthy, 0, FILE_SYNC, b"works");
        served = matches!(
            tokio::time::timeout(Duration::from_secs(9), write).await,
            Ok((OK, ..))
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (found, after) = (hangs(), begun.elapsed());
    freeze("-u");
    eprintln!("{found:?} after {after:?}");
    assert!(served, "the healthy dataset stopped");
    assert_eq!(found, ["tank"]);
    drop((c, busy, alerts));
    running.stop().await;
}

/// R-MB3-31 and R-MB2-53 over the wire: a set-group-ID directory gives its group to what is created in
/// it. A client other than root that names an owner or a group in CREATE is ignored in that, and the
/// rest of its attributes still apply.
#[tokio::test]
async fn a_setgid_directory_gives_its_group_over_nfs() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let vfs = running
        .stack
        .dataset("tank")
        .unwrap()
        .vfs()
        .unwrap()
        .clone();
    let su = Principal::root();
    let proj = vfs.lookup(&su, InodeId::ROOT, b"proj").unwrap().ino;
    let team = vfs.mkdir(&su, proj, b"team", 0o777).unwrap().ino;
    let set = nerofs_vfs::SetAttr {
        mode: Some(0o2775),
        gid: Some(3000),
        ..nerofs_vfs::SetAttr::default()
    };
    vfs.setattr(&su, team, set).unwrap();
    drop(vfs);
    let mut c = lan(&running, 1001).await;
    c.cred = encode_auth_sys(1, b"client", 1001, 100, &[3000]);
    let root = c.mount("proj").await;
    let team = c.lookup(&root, "team").await.1.unwrap();
    let (st, fh) = c.create(&team, "f", 0o660).await;
    assert_eq!(st, OK);
    let file = c.getattr(&fh.unwrap()).await.1.unwrap();
    assert_eq!((file.uid, file.gid), (1001, 3000));
    let (st, fh) = c.mkdir(&team, "sub", 0o775).await;
    assert_eq!(st, OK);
    let sub = c.getattr(&fh.unwrap()).await.1.unwrap();
    assert_eq!((sub.gid, sub.mode & 0o7777), (3000, 0o2775));

    // GUARDED, mode 0660, uid 1002, gid 100, size 7.
    let mut w = dirop(&team, "named");
    w.u32(1).bool(true).u32(0o660);
    w.bool(true).u32(1002).bool(true).u32(100);
    w.bool(true).u64(7).u32(0).u32(0);
    assert_eq!(c.nfs(CREATE, &finish(w)).await.0, OK);
    let named = c.lookup(&team, "named").await.1.unwrap();
    let named = c.getattr(&named).await.1.unwrap();
    assert_eq!((named.uid, named.gid, named.size), (1001, 3000, 7));
    drop(c);
    running.stop().await;
}

/// Over the wire: a hard link by a stranger pins the file but does not open it, and a repeated
/// exclusive create without write permission returns only the file with the same verifier.
#[tokio::test]
async fn a_stranger_gains_nothing_by_link_or_exclusive_create() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut owner = lan(&running, 1001).await;
    let root = owner.mount("proj").await;
    let private = owner.mkdir(&root, "private", 0o755).await.1.unwrap();
    let secret = owner.create(&private, "secret", 0o600).await.1.unwrap();
    assert_eq!(owner.write(&secret, 0, FILE_SYNC, b"secret").await.0, OK);
    let excl = |dir: &[u8], verf: [u8; 8]| {
        let mut w = dirop(dir, "excl");
        w.u32(2).fixed_opaque(&verf);
        finish(w)
    };
    assert_eq!(owner.nfs(CREATE, &excl(&private, [7; 8])).await.0, OK);

    let mut other = lan(&running, 2002).await;
    other.cred = encode_auth_sys(1, b"client", 2002, 2002, &[]);
    let mine = other.mkdir(&root, "mine", 0o700).await.1.unwrap();
    // LINK: allowed, although 2002 neither owns the file nor may read or write it.
    let (_, fh, _) = other.lookup(&private, "secret").await;
    let fh = fh.unwrap();
    assert_eq!(other.link(&fh, &mine, "pin").await, OK);
    assert_eq!(owner.remove(&private, "secret").await, OK);
    let left = other.getattr(&fh).await.1.unwrap();
    assert_eq!(
        (left.nlink, left.uid),
        (1, 1001),
        "the owner's file lives on"
    );
    assert_eq!(other.read(&fh, 0, 6).await.0, ACCES, "but stays unreadable");
    // Exclusive create: the right verifier returns the file, any other verifier does not, and a new
    // name needs the right to write.
    assert_eq!(other.nfs(CREATE, &excl(&private, [7; 8])).await.0, OK);
    assert_eq!(other.nfs(CREATE, &excl(&private, [8; 8])).await.0, EXIST);
    assert_eq!(other.create(&private, "new", 0o600).await.0, ACCES);
    drop((owner, other));
    running.stop().await;
}

/// One space each for two people, as the SMB bridge would mount them: whoever asks is the person of that space,
/// sees its limit as the size of the disk, and never gets out of it (`plan/phase-3/WP-3-SPACES.md`).
#[tokio::test(flavor = "multi_thread")]
async fn a_space_is_a_disk_of_its_own() {
    use std::sync::Arc;

    use nerofs_core::config::SpacesConfig;
    use nerofs_nfs::conn::{ConnOptions, serve_connection};
    use nerofs_nfs::export::{BlockingGate, ConnContext, ExportTable, MountTable, SharedExports};
    use nerofs_nfs::handle::HandleRegistry;
    use nerofs_nfs::{MountProgram, NfsProgram, RpcService};
    use nerofs_server::Spaces;

    const MIB: u128 = 1 << 20;

    /// A caller at `peer`, without having to be root for a port below 1024.
    async fn client(service: &Arc<RpcService>, zone: &str, peer: &str) -> Client {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (theirs, _) = listener.accept().await.unwrap();
        let ctx = ConnContext::new(
            peer.parse().unwrap(),
            "127.0.0.1:2049".parse().unwrap(),
            zone.into(),
            "nfs".into(),
            || {},
        );
        let service = Arc::clone(service);
        tokio::spawn(async move {
            let end = std::future::pending::<()>();
            serve_connection(theirs, Arc::new(ctx), service, ConnOptions::default(), end).await
        });
        Client {
            stream,
            xid: 1,
            cred: encode_auth_sys(1, b"client", 0, 0, &[]),
        }
    }
    async fn refused_mount(c: &mut Client, export: &str) -> u32 {
        let mut w = XdrWriter::new();
        w.string(format!("/{export}").as_bytes());
        c.call(MOUNT, 1, &finish(w)).await.0
    }

    let dir = tempfile::tempdir().unwrap();
    let r = dir.path().display();
    let config = Config::from_toml_str(&format!(
        "config_version = 2\n\
         [[zone]]\nname = \"bridge\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n\
         [[dataset]]\nname = \"people\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n\
         [spaces]\ndataset = \"people\"\nzones = [\"bridge\"]\nmax_spaces = 3\nmax_space_gib = 1\nmax_total_gib = 2\n\
         shown_uid = 991\nshown_gid = 992\n"
    ))
    .unwrap();
    let mut without = config.clone();
    let settings: SpacesConfig = without.spaces.take().unwrap();
    let stack = NfsStack::open(&without).unwrap();
    let people = stack.dataset("people").unwrap();
    let mut keys = HandleRegistry::new();
    keys.insert(people.id(), people.keys());
    let table = ExportTable::new(Vec::new(), Arc::new(keys)).unwrap();
    let exports = Arc::new(SharedExports::new(table));
    let dataset = people.dataset();
    let spaces = Spaces::new(&settings, &dataset, people.admin(), &exports);
    let gate = BlockingGate::for_datasets(1);
    let mounts = Arc::new(MountTable::new());
    let mount = MountProgram::new(Arc::clone(&exports), mounts, gate.clone());
    let nfs = NfsProgram::new(Arc::clone(&exports), gate, 1);
    let service = Arc::new(RpcService::new(vec![Arc::new(mount), Arc::new(nfs)]));

    let anna = spaces.create("anna", 2 * MIB, false).unwrap().space;
    let bruno = spaces.create("bruno", MIB, false).unwrap().space;
    let (at_anna, at_bruno) = (anna.export.unwrap(), bruno.export.unwrap());
    assert_ne!(at_anna, at_bruno);

    let mut c = client(&service, "bridge", "127.0.0.1:700").await;
    let root = c.mount(&at_anna).await;
    // The caller says root and is the person all the same.
    let files = c.lookup(&root, "files").await.1.unwrap();
    let (st, f) = c.create(&files, "letter", 0o600).await;
    let f = f.unwrap();
    assert_eq!(st, OK);
    assert_eq!(c.write(&f, 0, FILE_SYNC, b"for anna").await.0, OK);
    let attr = c.getattr(&f).await.1.unwrap();
    // The owner is shown as the configuration says; what root owns stays root's.
    assert_eq!((attr.uid, attr.gid), (991, 992));
    let attr = c.getattr(&root).await.1.unwrap();
    assert_eq!((attr.uid, attr.gid), (0, 992));

    // The limit is the size of the disk, and it holds.
    let (st, rest) = c.nfs(FSSTAT, &finish(w_fh(&root))).await;
    let mut reader = XdrReader::new(&rest);
    assert!(post_op(&mut reader).is_some());
    let words: Vec<u64> = (0..6).map(|_| reader.u64().unwrap()).collect();
    assert_eq!((st, words[0]), (OK, 2 << 20));
    assert_eq!((words[1], words[2]), ((2 << 20) - 8, (2 << 20) - 8));
    assert_eq!((words[3], words[4]), (100_000, 100_000 - 3));
    assert_eq!(c.write(&f, 2 << 20, UNSTABLE, b"x").await.0, DQUOT);

    // What root made stays as it is, and there is no way up.
    assert_eq!(c.create(&root, "beside", 0o600).await.0, ACCES);
    assert_eq!(c.rename((&root, "files"), (&root, "mine")).await, ACCES);
    assert_eq!(c.rmdir(&root, "streams").await, ACCES);
    assert_ne!(c.setattr(&root, Some(0o777), None, None).await.0, OK);
    assert_eq!(c.getattr(&root).await.1.unwrap().fileid, {
        let up = c.lookup(&root, "..").await.1.unwrap();
        c.getattr(&up).await.1.unwrap().fileid
    });

    // Another space: neither its name nor files, nor by a handle of the first.
    let mut b = client(&service, "bridge", "127.0.0.1:701").await;
    let other = b.mount(&at_bruno).await;
    let theirs = b.lookup(&other, "files").await.1.unwrap();
    assert_eq!(list(&mut b, &theirs, false, 4096, 4096).await.len(), 2);
    assert_eq!(
        b.rename((&files, "letter"), (&theirs, "letter")).await,
        XDEV
    );
    assert_eq!(b.link(&f, &theirs, "letter").await, XDEV);

    // Only the system of a machine in the zone: not an ordinary program, and not another zone.
    let mut user = client(&service, "bridge", "127.0.0.1:5000").await;
    assert_eq!(refused_mount(&mut user, &at_anna).await, ACCES);
    assert_eq!(user.getattr(&root).await.0, PERM);
    let mut lan = client(&service, "lan", "192.0.2.7:700").await;
    assert_ne!(refused_mount(&mut lan, &at_anna).await, OK);
    assert_eq!(lan.getattr(&f).await.0, STALE);

    // Closed: what was open ends at once. The name in new hands leads to other files.
    spaces.close("anna", Some(anna.id), true).unwrap();
    assert_eq!(c.getattr(&f).await.0, STALE);
    assert_eq!(c.write(&f, 0, FILE_SYNC, b"late").await.0, STALE);
    assert_ne!(refused_mount(&mut c, &at_anna).await, OK);
    let second = spaces.create("anna", MIB, true).unwrap().space;
    assert_ne!(second.id, anna.id);
    assert_eq!(c.getattr(&f).await.0, STALE);
    let new = c.mount(&second.export.unwrap()).await;
    assert_eq!(c.lookup(&new, "files").await.0, OK);
    let empty = c.lookup(&new, "files").await.1.unwrap();
    assert_eq!(c.lookup(&empty, "letter").await.0, NOENT);

    // Opened again under its old handles.
    spaces.close("anna", Some(second.id), true).unwrap();
    spaces.open("anna", Some(anna.id)).unwrap();
    assert_eq!(c.read(&f, 0, 100).await.1, b"for anna");

    // A list that cannot be read now is no reason to tell clients that the files are gone.
    exports.remove(&at_anna);
    exports.set_unlisted(people.id(), true);
    assert_eq!(c.getattr(&f).await.0, JUKEBOX);

    drop((c, b, user, lan, service, exports, spaces, dataset));
    // The connections end when their clients are gone.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    stack.close().unwrap();
}
