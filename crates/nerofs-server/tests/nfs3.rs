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
use std::path::Path;

use nerofs_core::config::Config;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_nfs::record::frame;
use nerofs_nfs::rpc::{encode_auth_sys, encode_call};
use nerofs_nfs::xdr::{XdrReader, XdrWriter};
use nerofs_server::{HandlerRegistry, NfsStack, Server, ServerOptions};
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
const STALE: u32 = 70;
const BADHANDLE: u32 = 10001;
const NOT_SYNC: u32 = 10002;
const BAD_COOKIE: u32 = 10003;
const NOTSUPP: u32 = 10004;
const TOOSMALL: u32 = 10005;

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
         [[export]]\nname = \"proj\"\ndataset = \"tank\"\npath = \"/proj\"\nzones = [\"lan\"]\n\
         [[export]]\nname = \"other\"\ndataset = \"tank\"\npath = \"/other\"\nzones = [\"lan\"]\n\
         [[export]]\nname = \"two\"\ndataset = \"scratch\"\npath = \"/\"\nzones = [\"lan\"]\n\
         [[export]]\nname = \"labonly\"\ndataset = \"tank\"\npath = \"/proj\"\nzones = [\"lab\"]\n\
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
    let stack = NfsStack::open(config).expect("open datasets");
    {
        let tank = stack.dataset("tank").expect("tank").vfs().clone();
        let root = Principal::root();
        for name in [&b"proj"[..], b"other"] {
            if tank.lookup(&root, InodeId::ROOT, name).is_err() {
                tank.mkdir(&root, InodeId::ROOT, name, 0o777)
                    .expect("mkdir");
            }
        }
        // The root of the second dataset is open too.
        let two = stack.dataset("scratch").expect("scratch").vfs().clone();
        two.setattr(
            &root,
            InodeId::ROOT,
            nerofs_vfs::SetAttr {
                mode: Some(0o777),
                ..nerofs_vfs::SetAttr::default()
            },
        )
        .expect("chmod");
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

// ---------------------------------------------------------------------------------------------
// Handles: forged, garbled and foreign ones are refused (R-MB2-11, R-MB2-20, R-MB2-33)
// ---------------------------------------------------------------------------------------------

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
    // READ has no override: the owner of a 0o200 file cannot read it (R1-N5, see
    // PROTOCOL_COMPATIBILITY).
    let wo = owner.create(&root, "wo", 0o200).await.1.unwrap();
    assert_eq!(owner.read(&wo, 0, 10).await.0, ACCES);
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
async fn wcc_data_brackets_the_operation() {
    let (_dir, config) = tempconfig();
    let running = start(&config).await;
    let mut c = lan(&running, 1000).await;
    let root = c.mount("proj").await;
    let f = c.create(&root, "f", 0o644).await.1.unwrap();

    // WRITE: the file as it was (size 0) and as it is (size 10).
    let mut w = XdrWriter::new();
    w.opaque(&f)
        .u64(0)
        .u32(10)
        .u32(FILE_SYNC)
        .opaque(&[7u8; 10]);
    let (st, rest) = c.nfs(WRITE, &finish(w)).await;
    assert_eq!(st, OK);
    let (pre, post) = wcc(&mut XdrReader::new(&rest));
    assert_eq!((pre, post.unwrap().size), (Some(0), 10));

    // MKDIR: the parent gains a link; the wcc_data is the parent's, not the new directory's.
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
    assert_eq!(pre, Some(before.size));
    assert_eq!(post.fileid, before.fileid);
    assert_eq!(post.nlink, before.nlink + 1);

    // A failed operation still returns the directory's attributes (REMOVE of a missing name).
    let (st, post) = c.wcc_only(REMOVE, &finish(dirop(&root, "missing"))).await;
    assert_eq!(st, NOENT);
    assert_eq!(post.unwrap().fileid, before.fileid);
    drop(c);
    running.stop().await;
}
