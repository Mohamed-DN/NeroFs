// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The RPC stack end to end over in-memory streams (WP-MB2a): golden replies of every message
//! type, zone filtering, authentication, limits and deadlines. The dataset is a fixed tree; the
//! real VFS is exercised by `nerofs-server/tests/nfs.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Generation, InodeId};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_nfs::conn::{CloseReason, ConnOptions, PreAuthBudget, serve_connection};
use nerofs_nfs::export::{
    BlockingGate, ConnContext, Dataset, Export, ExportTable, MountTable, NfsEndpoint, NodeRef,
    PortTable, Resolved, SharedExports,
};
use nerofs_nfs::handle::{FileHandle, HandleKeys, HandleRegistry, export_id};
use nerofs_nfs::program::{CallCtx, ProcOutcome, Program, ProgramFuture, RpcService};
use nerofs_nfs::record::{MAX_RECORD_BYTES, RecordError, frame};
use nerofs_nfs::rpc::{SquashPolicy, encode_auth_sys, encode_call};
use nerofs_nfs::waiting::Waiting;
use nerofs_nfs::xdr::XdrWriter;
use nerofs_nfs::{MountProgram, NfsProgram, RpcbindProgram};
use nerofs_vfs::{
    Attr, DirPage, FileType, Gone, Limits, Moved, PathConf, SetAttr, StatFs, WriteReply,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Semaphore, oneshot};

const MOUNT: u32 = 100_005;
const NFS: u32 = 100_003;
const RPCBIND: u32 = 100_000;
const KEY: [u8; 32] = [0x42; 32];

fn dataset_id() -> DatasetId {
    DatasetId::from_bytes([0xd5; 16])
}

/// A fixed tree: `/` (1), `/sub` (7, generation 3), `/file` (9, a regular file).
struct FakeDataset {
    nodes: HashMap<Vec<String>, (u64, u32, bool)>,
    /// What `epoch()` answers; tests change it to model a restart or a new failure.
    epoch: AtomicU64,
    /// Makes `sync()` fail like a dataset that went read-only.
    sync_fails: AtomicBool,
}

impl FakeDataset {
    fn new(nodes: HashMap<Vec<String>, (u64, u32, bool)>) -> Self {
        Self {
            nodes,
            epoch: AtomicU64::new(0x0100),
            sync_fails: AtomicBool::new(false),
        }
    }
}

impl Dataset for FakeDataset {
    fn id(&self) -> DatasetId {
        dataset_id()
    }

    fn resolve(&self, components: &[String]) -> Result<Resolved> {
        let (ino, generation, is_dir) = self
            .nodes
            .get(components)
            .copied()
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such entry"))?;
        Ok(Resolved {
            node: NodeRef {
                ino: InodeId::new(ino).unwrap(),
                generation: Generation::new(generation),
            },
            is_dir,
        })
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    fn getattr(&self, ino: InodeId) -> Result<Attr> {
        let (_, (_, generation, is_dir)) = self
            .nodes
            .iter()
            .map(|(k, v)| (k, *v))
            .find(|(_, v)| v.0 == ino.get())
            .ok_or_else(|| Error::new(ErrorKind::Stale, "no such inode"))?;
        let t = Timestamp::new(1_000, 0).unwrap();
        Ok(Attr {
            ino,
            file_type: if is_dir {
                FileType::Directory
            } else {
                FileType::Regular
            },
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            size: 3,
            nlink: 1,
            generation: Generation::new(generation),
            change: 1,
            parent: None,
            atime: t,
            mtime: t,
            ctime: t,
            btime: t,
            rdev: None,
        })
    }

    fn lookup(&self, _: &Principal, _: InodeId, _: &[u8]) -> Result<Attr> {
        no()
    }

    fn access(&self, _: &Principal, _: InodeId, _: AccessMask) -> Result<AccessMask> {
        no()
    }

    fn create(&self, _: &Principal, _: InodeId, _: &[u8], _: u32) -> Result<Attr> {
        no()
    }

    fn create_exclusive(
        &self,
        _: &Principal,
        _: InodeId,
        _: &[u8],
        _: u32,
        _: [u8; 8],
    ) -> Result<(Attr, bool)> {
        no()
    }

    fn mkdir(&self, _: &Principal, _: InodeId, _: &[u8], _: u32) -> Result<Attr> {
        no()
    }

    fn symlink(&self, _: &Principal, _: InodeId, _: &[u8], _: &[u8]) -> Result<Attr> {
        no()
    }

    fn readlink(&self, _: InodeId) -> Result<Vec<u8>> {
        no()
    }

    fn link(&self, _: &Principal, _: InodeId, _: InodeId, _: &[u8]) -> Result<Attr> {
        no()
    }

    fn read(&self, _: &Principal, _: InodeId, _: u64, n: u32, _: AccessFlags) -> Result<Vec<u8>> {
        Ok(vec![7; n as usize])
    }

    fn write(
        &self,
        _: &Principal,
        _: InodeId,
        _: u64,
        _: &[u8],
        _: Durability,
        _: AccessFlags,
    ) -> Result<WriteReply> {
        no()
    }

    fn setattr(&self, _: &Principal, _: InodeId, _: SetAttr, _: AccessFlags) -> Result<Attr> {
        no()
    }

    fn unlink(&self, _: &Principal, _: InodeId, _: &[u8]) -> Result<Gone> {
        no()
    }

    fn rmdir(&self, _: &Principal, _: InodeId, _: &[u8]) -> Result<Gone> {
        no()
    }

    fn rename(
        &self,
        _: &Principal,
        _: InodeId,
        _: &[u8],
        _: InodeId,
        _: &[u8],
    ) -> Result<Option<Moved>> {
        no()
    }

    fn readdir(&self, _: &Principal, _: InodeId, _: u64, _: u64, _: u32) -> Result<DirPage> {
        no()
    }

    fn statfs(&self) -> Result<StatFs> {
        no()
    }

    fn pathconf(&self) -> PathConf {
        PathConf {
            link_max: 1,
            name_max: 255,
            no_trunc: true,
            chown_restricted: true,
            case_insensitive: false,
            case_preserving: true,
            symlink_max: 4096,
        }
    }

    fn limits(&self) -> Limits {
        Limits {
            max_io: 8 * 1024 * 1024,
            max_readdir: 1024,
            max_file_size: 1 << 40,
        }
    }

    fn sync(&self) -> Result<()> {
        if self.sync_fails.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorKind::ReadOnly, "the dataset failed"));
        }
        Ok(())
    }
}

/// The fake dataset serves only the export root walk; the procedures are tested against the real
/// VFS in `nerofs-server/tests/nfs3.rs`.
fn no<T>() -> Result<T> {
    Err(Error::new(
        ErrorKind::Unsupported,
        "not in the fake dataset",
    ))
}

struct Fixture {
    handles: Arc<HandleRegistry>,
    exports: Arc<SharedExports>,
    mounts: Arc<MountTable>,
    nfs: Arc<RpcService>,
    rpcbind: Arc<RpcService>,
    dataset: Arc<FakeDataset>,
}

fn export(dataset: &Arc<FakeDataset>, name: &str, path: &str, zones: &[&str]) -> Export {
    Export::new(
        name.to_owned(),
        Arc::clone(dataset) as Arc<dyn Dataset>,
        path.split('/')
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .collect(),
        zones.iter().map(|z| (*z).to_owned()).collect(),
        SquashPolicy {
            root_squash: true,
            all_squash: false,
            anon_uid: 65534,
            anon_gid: 65534,
        },
    )
}

fn fixture() -> Fixture {
    let mut nodes = HashMap::new();
    nodes.insert(vec![], (1, 0, true));
    nodes.insert(vec!["sub".to_owned()], (7, 3, true));
    nodes.insert(vec!["file".to_owned()], (9, 0, false));
    let dataset = Arc::new(FakeDataset::new(nodes));
    let mut handles = HandleRegistry::new();
    handles.insert(dataset_id(), Arc::new(HandleKeys::from_single(1, &KEY)));
    let handles = Arc::new(handles);
    let exports = Arc::new(SharedExports::new(
        ExportTable::new(
            vec![
                export(&dataset, "proj", "/sub", &["lan"]),
                export(&dataset, "pub", "/", &["lan", "lab"]),
                export(&dataset, "secret", "/", &["lab"]),
                export(&dataset, "afile", "/file", &["lan"]),
                export(&dataset, "gone", "/missing", &["lan"]),
            ],
            Arc::clone(&handles),
        )
        .unwrap(),
    ));
    let mounts = Arc::new(MountTable::new());
    let ports = Arc::new(PortTable::new());
    ports.set(vec![
        NfsEndpoint {
            ip: std::net::IpAddr::from([127, 0, 0, 1]),
            port: 2049,
            zones: vec!["lan".to_owned()],
        },
        NfsEndpoint {
            ip: std::net::IpAddr::from([127, 0, 0, 1]),
            port: 2050,
            zones: vec!["lab".to_owned()],
        },
    ]);
    let mount = MountProgram::new(
        Arc::clone(&exports),
        Arc::clone(&mounts),
        BlockingGate::default(),
    );
    let nfs = NfsProgram::new(
        Arc::clone(&exports),
        BlockingGate::default(),
        0x0123_4567_89ab_cdef,
    );
    Fixture {
        handles,
        exports,
        mounts,
        nfs: Arc::new(RpcService::new(vec![Arc::new(mount), Arc::new(nfs)])),
        rpcbind: Arc::new(RpcService::new(vec![Arc::new(RpcbindProgram::new(ports))])),
        dataset,
    }
}

fn context(zone: &str, last_octet: u8, hook: Arc<AtomicUsize>) -> Arc<ConnContext> {
    let peer = SocketAddr::from(([192, 0, 2, last_octet], 40_000));
    let local = SocketAddr::from(([127, 0, 0, 1], 2049));
    Arc::new(ConnContext::new(
        peer,
        local,
        zone.into(),
        "nfs-lan".into(),
        move || {
            hook.fetch_add(1, Ordering::SeqCst);
        },
    ))
}

struct Conn {
    client: DuplexStream,
    done: tokio::task::JoinHandle<CloseReason>,
    shutdown: Option<oneshot::Sender<()>>,
    auth_calls: Arc<AtomicUsize>,
}

fn connect(service: &Arc<RpcService>, zone: &str, opts: ConnOptions, pipe: usize) -> Conn {
    connect_from(5, service, zone, opts, pipe)
}

fn connect_from(
    last_octet: u8,
    service: &Arc<RpcService>,
    zone: &str,
    opts: ConnOptions,
    pipe: usize,
) -> Conn {
    let (client, server) = tokio::io::duplex(pipe);
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let ctx = context(zone, last_octet, Arc::clone(&auth_calls));
    let (tx, rx) = oneshot::channel::<()>();
    let service = Arc::clone(service);
    let done = tokio::spawn(async move {
        serve_connection(server, ctx, service, opts, async move {
            let _ = rx.await;
        })
        .await
    });
    Conn {
        client,
        done,
        shutdown: Some(tx),
        auth_calls,
    }
}

fn opts() -> ConnOptions {
    ConnOptions {
        max_inflight: 16,
        record_timeout: Duration::from_millis(300),
        write_timeout: Duration::from_millis(300),
        post_auth_idle: Duration::from_millis(300),
        pre_auth_budget: Arc::new(PreAuthBudget::default()),
        ..ConnOptions::default()
    }
}

fn call(xid: u32, program: u32, version: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
    frame(&encode_call(
        xid,
        program,
        version,
        procedure,
        (0, &[]),
        args,
    ))
    .unwrap()
}

fn call_with(xid: u32, program: u32, procedure: u32, cred: (u32, &[u8]), args: &[u8]) -> Vec<u8> {
    frame(&encode_call(xid, program, 3, procedure, cred, args)).unwrap()
}

fn string_arg(s: &[u8]) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.string(s);
    w.finish().unwrap()
}

/// One whole record from the server, record mark included.
async fn read_record<R: tokio::io::AsyncRead + Unpin>(c: &mut R) -> Vec<u8> {
    let mut mark = [0u8; 4];
    c.read_exact(&mut mark).await.unwrap();
    let len = usize::try_from(u32::from_be_bytes(mark) & 0x7fff_ffff).unwrap();
    let mut body = vec![0u8; len];
    c.read_exact(&mut body).await.unwrap();
    let mut out = mark.to_vec();
    out.extend(body);
    out
}

async fn ask(conn: &mut Conn, request: &[u8]) -> Vec<u8> {
    conn.client.write_all(request).await.unwrap();
    read_record(&mut conn.client).await
}

/// Checks the header of an accepted `SUCCESS` reply and returns the results.
fn success_results(reply: &[u8], xid: u32) -> Vec<u8> {
    let mut expect = Vec::new();
    expect.extend(xid.to_be_bytes());
    expect.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(reply[4..28], expect[..], "reply header {reply:02x?}");
    let mark = (u32::try_from(reply.len() - 4).unwrap() | 0x8000_0000).to_be_bytes();
    assert_eq!(reply[..4], mark, "record mark");
    reply[28..].to_vec()
}

/// An accepted reply that is not `SUCCESS`, as a full record.
fn accepted_error(xid: u32, stat: u32, tail: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    for w in [xid, 1, 0, 0, 0, stat] {
        body.extend(w.to_be_bytes());
    }
    for w in tail {
        body.extend(w.to_be_bytes());
    }
    frame(&body).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Golden replies
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn null_procedures_answer_success_with_no_results() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    for (xid, prog) in [(1u8, MOUNT), (2, NFS)] {
        let reply = ask(&mut c, &call(u32::from(xid), prog, 3, 0, &[])).await;
        assert_eq!(
            reply,
            [
                0x80, 0, 0, 24, 0, 0, 0, xid, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0
            ]
        );
    }
    // NULL takes no arguments: trailing bytes are GARBAGE_ARGS.
    let reply = ask(&mut c, &call(3, MOUNT, 3, 0, &[0, 0, 0, 1])).await;
    assert_eq!(reply, accepted_error(3, 4, &[]));
    let mut r = connect(&f.rpcbind, "lan", opts(), 4096);
    for vers in 2..=4 {
        let reply = ask(&mut r, &call(10 + vers, RPCBIND, vers, 0, &[])).await;
        assert_eq!(success_results(&reply, 10 + vers), Vec::<u8>::new());
    }
    assert_eq!(
        c.auth_calls.load(Ordering::SeqCst),
        0,
        "NULL authenticates nothing"
    );
    assert_eq!(r.auth_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn error_replies_are_exact() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    // PROG_UNAVAIL: rpcbind is not served on the NFS listener; neither is an unknown number.
    assert_eq!(
        ask(&mut c, &call(1, RPCBIND, 2, 0, &[])).await,
        accepted_error(1, 1, &[])
    );
    assert_eq!(
        ask(&mut c, &call(2, 300_000, 1, 0, &[])).await,
        accepted_error(2, 1, &[])
    );
    // PROG_MISMATCH(3, 3) for MOUNT v1 and v2 and for NFS v2 and v4.
    for (xid, prog, vers) in [(3, MOUNT, 1), (4, MOUNT, 2), (5, NFS, 2), (6, NFS, 4)] {
        assert_eq!(
            ask(&mut c, &call(xid, prog, vers, 0, &[])).await,
            accepted_error(xid, 2, &[3, 3])
        );
    }
    // PROC_UNAVAIL: MOUNT 6 and NFS 22 and up; NFS 1..=21 exist and need a handle (GARBAGE_ARGS
    // without one).
    assert_eq!(
        ask(&mut c, &call(7, MOUNT, 3, 6, &[])).await,
        accepted_error(7, 3, &[])
    );
    for procedure in [22, 23, 100] {
        assert_eq!(
            ask(&mut c, &call(8, NFS, 3, procedure, &[])).await,
            accepted_error(8, 3, &[])
        );
    }
    for procedure in [1, 3, 21] {
        assert_eq!(
            ask(&mut c, &call(9, NFS, 3, procedure, &[])).await,
            accepted_error(9, 4, &[])
        );
    }
    // GARBAGE_ARGS: MNT with no argument, with a truncated string, with trailing bytes, with a
    // path over 1024 bytes.
    let mut trailing = string_arg(b"/proj");
    trailing.extend([0; 4]);
    for (i, args) in [
        vec![],
        vec![0, 0, 0, 9, b'a'],
        trailing,
        string_arg(&[b'a'; 1025]),
    ]
    .into_iter()
    .enumerate()
    {
        let xid = 20 + u32::try_from(i).unwrap();
        assert_eq!(
            ask(&mut c, &call(xid, MOUNT, 3, 1, &args)).await,
            accepted_error(xid, 4, &[])
        );
    }
    // RPC version 3: MSG_DENIED / RPC_MISMATCH(2, 2).
    let mut v3 = encode_call(30, MOUNT, 3, 0, (0, &[]), &[]);
    v3[11] = 3;
    assert_eq!(
        ask(&mut c, &frame(&v3).unwrap()).await,
        [
            0x80, 0, 0, 24, 0, 0, 0, 30, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 2
        ]
    );
    // AUTH_BADCRED: RPCSEC_GSS and a broken AUTH_SYS body; no fallback to anonymous.
    for (xid, flavor, body) in [(31u8, 6u32, vec![0u8; 8]), (32, 1, vec![1, 2, 3, 4])] {
        assert_eq!(
            ask(
                &mut c,
                &call_with(u32::from(xid), MOUNT, 0, (flavor, &body), &[])
            )
            .await,
            [
                0x80, 0, 0, 20, 0, 0, 0, xid, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1
            ]
        );
    }
    assert!(
        !c.done.is_finished(),
        "errors that can be answered keep the connection"
    );
    assert_eq!(c.auth_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn auth_sys_and_auth_null_are_both_accepted() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    let sys = encode_auth_sys(5, b"client", 1000, 1000, &[4, 24]);
    let reply = ask(&mut c, &call_with(1, MOUNT, 5, (1, &sys), &[])).await;
    assert!(!success_results(&reply, 1).is_empty());
    // Root asks too: squashing happens on the NFS procedures; MOUNT answers the same.
    let root = encode_auth_sys(5, b"client", 0, 0, &[0]);
    let reply = ask(&mut c, &call_with(2, MOUNT, 5, (1, &root), &[])).await;
    assert!(!success_results(&reply, 2).is_empty());
    let reply = ask(&mut c, &call(3, MOUNT, 3, 5, &[])).await;
    assert!(!success_results(&reply, 3).is_empty());
}

#[tokio::test]
async fn export_lists_only_what_the_zone_may_see() {
    let f = fixture();
    let mut lan = connect(&f.nfs, "lan", opts(), 4096);
    let mut lab = connect(&f.nfs, "lab", opts(), 4096);
    let mut guest = connect(&f.nfs, "guest", opts(), 4096);
    let lab_list = success_results(&ask(&mut lab, &call(1, MOUNT, 3, 5, &[])).await, 1);
    assert_eq!(
        lab_list,
        [
            0, 0, 0, 1, 0, 0, 0, 4, b'/', b'p', b'u', b'b', 0, 0, 0, 0, // "/pub", no groups
            0, 0, 0, 1, 0, 0, 0, 7, b'/', b's', b'e', b'c', b'r', b'e', b't', 0, 0, 0, 0,
            0, // "/secret"
            0, 0, 0, 0, // end
        ]
    );
    let lan_list = success_results(&ask(&mut lan, &call(2, MOUNT, 3, 5, &[])).await, 2);
    let text = String::from_utf8_lossy(&lan_list);
    for name in ["/afile", "/gone", "/proj", "/pub"] {
        assert!(text.contains(name), "{name} in {text}");
    }
    assert!(!text.contains("secret"));
    // A zone with no export sees an empty list.
    let none = success_results(&ask(&mut guest, &call(3, MOUNT, 3, 5, &[])).await, 3);
    assert_eq!(none, [0, 0, 0, 0]);
    // EXPORT takes no arguments.
    assert_eq!(
        ask(&mut lan, &call(4, MOUNT, 3, 5, &[0, 0, 0, 0])).await,
        accepted_error(4, 4, &[])
    );
}

#[tokio::test]
async fn mnt_returns_the_verified_root_handle_and_authenticates() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    let reply = ask(&mut c, &call(1, MOUNT, 3, 1, &string_arg(b"/proj"))).await;
    let results = success_results(&reply, 1);
    // MNT3_OK, fhandle3 (50 bytes, no padding needed... 2 added), one flavour: AUTH_SYS.
    assert_eq!(results.len(), 4 + 4 + 52 + 8);
    assert_eq!(results[..8], [0, 0, 0, 0, 0, 0, 0, 50]);
    assert_eq!(results[58..60], [0, 0]);
    assert_eq!(results[60..], [0, 0, 0, 1, 0, 0, 0, 1]);
    let fh = f.handles.decode(&results[8..58]).unwrap();
    assert_eq!(
        fh,
        FileHandle {
            dataset: dataset_id(),
            export: export_id("proj"),
            ino: InodeId::new(7).unwrap(),
            generation: Generation::new(3),
        }
    );
    assert_eq!(c.auth_calls.load(Ordering::SeqCst), 1);
    // Mounting the whole-dataset export gives the root inode; a trailing slash is tolerated.
    let reply = ask(&mut c, &call(2, MOUNT, 3, 1, &string_arg(b"/pub/"))).await;
    let results = success_results(&reply, 2);
    assert_eq!(
        f.handles.decode(&results[8..58]).unwrap().ino,
        InodeId::ROOT
    );
    assert_eq!(c.auth_calls.load(Ordering::SeqCst), 1, "the hook runs once");
}

#[tokio::test]
async fn mnt_refuses_with_the_same_answer_for_missing_and_hidden_exports() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    let noent = [0, 0, 0, 2];
    let paths: [&[u8]; 7] = [
        b"/secret",   // exists, hidden from this zone
        b"/nosuch",   // does not exist
        b"/proj/sub", // a sub-directory is not an export
        b"/",         // no name
        b"proj",      // not absolute
        b"/../proj",  // traversal
        b"/pro\xffj", // not UTF-8
    ];
    for (i, path) in paths.into_iter().enumerate() {
        let xid = 1 + u32::try_from(i).unwrap();
        let reply = ask(&mut c, &call(xid, MOUNT, 3, 1, &string_arg(path))).await;
        assert_eq!(success_results(&reply, xid), noent, "{path:?}");
    }
    // An export whose directory is gone: NOENT; a regular file: NOTDIR (20).
    let reply = ask(&mut c, &call(20, MOUNT, 3, 1, &string_arg(b"/gone"))).await;
    assert_eq!(success_results(&reply, 20), [0, 0, 0, 2]);
    let reply = ask(&mut c, &call(21, MOUNT, 3, 1, &string_arg(b"/afile"))).await;
    assert_eq!(success_results(&reply, 21), [0, 0, 0, 20]);
    assert_eq!(
        c.auth_calls.load(Ordering::SeqCst),
        0,
        "a refused mount authenticates nothing"
    );
    assert!(f.mounts.is_empty());
}

#[tokio::test]
async fn dump_umnt_and_umntall_work_on_the_callers_own_mounts() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    for (xid, p) in [(1, &b"/proj"[..]), (2, b"/pub")] {
        ask(&mut c, &call(xid, MOUNT, 3, 1, &string_arg(p))).await;
    }
    // Another client (192.0.2.9) has a mount of its own.
    f.mounts.add("192.0.2.9".parse().unwrap(), "pub");
    let dump = success_results(&ask(&mut c, &call(3, MOUNT, 3, 2, &[])).await, 3);
    let mut want = Vec::new();
    for path in ["/proj", "/pub"] {
        want.extend([0u8, 0, 0, 1, 0, 0, 0, 9]);
        // Nine characters and three bytes of padding.
        want.extend(b"192.0.2.5\0\0\0");
        want.extend(u32::try_from(path.len()).unwrap().to_be_bytes());
        want.extend(path.as_bytes());
        want.extend(vec![0u8; (4 - path.len() % 4) % 4]);
    }
    want.extend([0, 0, 0, 0]);
    assert_eq!(dump, want, "only the caller's own entries, never 192.0.2.9");
    // UMNT answers void whether or not the mount existed.
    let r = ask(&mut c, &call(4, MOUNT, 3, 3, &string_arg(b"/proj"))).await;
    assert_eq!(success_results(&r, 4), Vec::<u8>::new());
    let r = ask(&mut c, &call(5, MOUNT, 3, 3, &string_arg(b"/nosuch"))).await;
    assert_eq!(success_results(&r, 5), Vec::<u8>::new());
    assert_eq!(f.mounts.list_for("192.0.2.5".parse().unwrap()), ["pub"]);
    let r = ask(&mut c, &call(6, MOUNT, 3, 4, &[])).await;
    assert_eq!(success_results(&r, 6), Vec::<u8>::new());
    assert!(f.mounts.list_for("192.0.2.5".parse().unwrap()).is_empty());
    assert_eq!(f.mounts.list_for("192.0.2.9".parse().unwrap()), ["pub"]);
    let dump = success_results(&ask(&mut c, &call(7, MOUNT, 3, 2, &[])).await, 7);
    assert_eq!(dump, [0, 0, 0, 0]);
}

#[tokio::test]
async fn rpcbind_answers_only_for_a_bound_zone() {
    let f = fixture();
    let getport = |prog: u32, vers: u32, prot: u32| {
        let mut w = XdrWriter::new();
        w.u32(prog).u32(vers).u32(prot).u32(0);
        w.finish().unwrap()
    };
    let mut lan = connect(&f.rpcbind, "lan", opts(), 4096);
    let mut lab = connect(&f.rpcbind, "lab", opts(), 4096);
    let mut guest = connect(&f.rpcbind, "guest", opts(), 4096);
    // GETPORT (v2): NFS v3 and MOUNT v3 over TCP.
    for (prog, port) in [(NFS, 2049u32), (MOUNT, 2049)] {
        let r = ask(&mut lan, &call(1, RPCBIND, 2, 3, &getport(prog, 3, 6))).await;
        assert_eq!(success_results(&r, 1), port.to_be_bytes());
    }
    let r = ask(&mut lab, &call(2, RPCBIND, 2, 3, &getport(NFS, 3, 6))).await;
    assert_eq!(success_results(&r, 2), 2050u32.to_be_bytes());
    // Not registered: a zone with no listener, UDP, other versions and programs.
    let guest_query = (NFS, 3, 6);
    let r = ask(
        &mut guest,
        &call(
            3,
            RPCBIND,
            2,
            3,
            &getport(guest_query.0, guest_query.1, guest_query.2),
        ),
    )
    .await;
    assert_eq!(
        success_results(&r, 3),
        [0, 0, 0, 0],
        "zone without a listener"
    );
    for (prog, vers, prot) in [
        (NFS, 3, 17),
        (NFS, 2, 6),
        (NFS, 4, 6),
        (MOUNT, 1, 6),
        (100_021, 4, 6),
    ] {
        let r = ask(
            &mut lan,
            &call(3, RPCBIND, 2, 3, &getport(prog, vers, prot)),
        )
        .await;
        assert_eq!(
            success_results(&r, 3),
            [0, 0, 0, 0],
            "{prog} v{vers} prot {prot}"
        );
    }
    // GETADDR (v3 and v4): the universal address of the local address the client reached.
    let getaddr = |prog: u32, vers: u32, netid: &[u8]| {
        let mut w = XdrWriter::new();
        w.u32(prog).u32(vers).string(netid).string(b"").string(b"");
        w.finish().unwrap()
    };
    for vers in [3, 4] {
        let r = ask(
            &mut lan,
            &call(4, RPCBIND, vers, 3, &getaddr(NFS, 3, b"tcp")),
        )
        .await;
        let mut want = vec![0u8, 0, 0, 13];
        want.extend(b"127.0.0.1.8.1");
        want.extend([0, 0, 0]);
        assert_eq!(success_results(&r, 4), want);
    }
    // Empty string when unregistered, in the wrong family or for UDP.
    let r = ask(
        &mut guest,
        &call(5, RPCBIND, 3, 3, &getaddr(NFS, 3, b"tcp")),
    )
    .await;
    assert_eq!(success_results(&r, 5), [0, 0, 0, 0]);
    for netid in [&b"udp"[..], b"tcp6"] {
        let r = ask(&mut lan, &call(5, RPCBIND, 3, 3, &getaddr(NFS, 3, netid))).await;
        assert_eq!(success_results(&r, 5), [0, 0, 0, 0], "{netid:?}");
    }
    // Procedures that are not implemented.
    for (vers, procedure) in [
        (2, 1),
        (2, 2),
        (2, 4),
        (2, 5),
        (3, 1),
        (3, 4),
        (4, 9),
        (4, 12),
    ] {
        let r = ask(&mut lan, &call(6, RPCBIND, vers, procedure, &[])).await;
        assert_eq!(r, accepted_error(6, 3, &[]), "v{vers} proc {procedure}");
    }
    // A v2 argument in a v3 GETADDR does not decode.
    let r = ask(&mut lan, &call(7, RPCBIND, 3, 3, &getport(NFS, 3, 6))).await;
    assert_eq!(r, accepted_error(7, 4, &[]));
    // rpcbind v1 and v5 do not exist.
    for vers in [1, 5] {
        let r = ask(&mut lan, &call(8, RPCBIND, vers, 0, &[])).await;
        assert_eq!(r, accepted_error(8, 2, &[2, 4]));
    }
    // MOUNT is not served by the rpcbind listener.
    let r = ask(&mut lan, &call(9, MOUNT, 3, 0, &[])).await;
    assert_eq!(r, accepted_error(9, 1, &[]));
    assert_eq!(
        lan.auth_calls.load(Ordering::SeqCst),
        0,
        "rpcbind never authenticates"
    );
}

// ---------------------------------------------------------------------------------------------
// Connection behaviour
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_reply_that_is_not_read_closes_the_connection_at_the_write_deadline() {
    let f = fixture();
    // A 64-byte pipe: the client never reads, so a later reply cannot be written.
    // The idle limit is long here, so it cannot win the race against the 300 ms write deadline.
    let slow_idle = ConnOptions {
        post_auth_idle: Duration::from_secs(5),
        ..opts()
    };
    let mut c = connect(&f.nfs, "lan", slow_idle, 64);
    // Authenticate first, so the test shows the deadline holds after authentication (R-MB1-22).
    let mut request = call(1, MOUNT, 3, 1, &string_arg(b"/pub"));
    for xid in 2..12 {
        request.extend(call(xid, MOUNT, 3, 0, &[]));
    }
    c.client.write_all(&request).await.unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(5), &mut c.done)
        .await
        .expect("the connection must end by itself")
        .unwrap();
    assert_eq!(reason, CloseReason::WriteTimeout);
    assert_eq!(
        c.auth_calls.load(Ordering::SeqCst),
        1,
        "it was authenticated"
    );
}

#[tokio::test]
async fn a_record_that_stalls_after_its_first_byte_is_closed() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    // A header claiming 100 bytes, then 10 of them, then silence.
    let mut partial = 0x8000_0064u32.to_be_bytes().to_vec();
    partial.extend([0u8; 10]);
    c.client.write_all(&partial).await.unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(5), &mut c.done)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reason, CloseReason::RecordTimeout);
}

#[tokio::test]
async fn a_slow_drip_does_not_extend_the_record_deadline() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    c.client
        .write_all(&0x8000_0064u32.to_be_bytes())
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let drip = async {
        // One byte every 50 ms keeps the socket busy but must not keep the record alive.
        for _ in 0..40 {
            if c.client.write_all(&[0]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let reason = tokio::select! {
        r = &mut c.done => r.unwrap(),
        () = drip => panic!("the connection must have been closed"),
    };
    assert_eq!(reason, CloseReason::RecordTimeout);
    assert!(started.elapsed() < Duration::from_millis(1500));
}

#[tokio::test]
async fn an_authenticated_connection_that_goes_silent_is_closed_and_others_are_not() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    ask(&mut c, &call(1, MOUNT, 3, 1, &string_arg(b"/pub"))).await;
    let reason = tokio::time::timeout(Duration::from_secs(5), &mut c.done)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reason, CloseReason::IdleTimeout);
    // An unauthenticated connection is bounded by the stream (the server's pre-auth timeout),
    // not by this driver: here it stays open.
    let mut r = connect(&f.rpcbind, "lan", opts(), 4096);
    ask(&mut r, &call(1, RPCBIND, 2, 0, &[])).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(700), &mut r.done)
            .await
            .is_err()
    );
    drop(r.client);
    assert_eq!(r.done.await.unwrap(), CloseReason::PeerClosed);
}

#[tokio::test]
async fn invalid_record_marking_closes_the_connection() {
    let f = fixture();
    let too_big = u32::try_from(MAX_RECORD_BYTES).unwrap() + 1;
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    c.client
        .write_all(&(too_big | 0x8000_0000).to_be_bytes())
        .await
        .unwrap();
    assert_eq!(
        c.done.await.unwrap(),
        CloseReason::Record(RecordError::RecordTooLarge)
    );
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    let mut many = Vec::new();
    for _ in 0..257 {
        many.extend([0u8, 0, 0, 0]);
    }
    c.client.write_all(&many).await.unwrap();
    assert_eq!(
        c.done.await.unwrap(),
        CloseReason::Record(RecordError::TooManyFragments)
    );
}

#[tokio::test]
async fn a_record_too_short_to_be_a_call_closes_and_a_reply_message_is_ignored() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    c.client.write_all(&frame(b"abc").unwrap()).await.unwrap();
    assert_eq!(c.done.await.unwrap(), CloseReason::Protocol);
    // A message that is a REPLY: dropped, the connection stays and the next call is answered.
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    let mut not_a_call = encode_call(1, MOUNT, 3, 0, (0, &[]), &[]);
    not_a_call[7] = 1;
    let mut stream = frame(&not_a_call).unwrap();
    stream.extend(call(2, MOUNT, 3, 0, &[]));
    let reply = ask(&mut c, &stream).await;
    assert_eq!(success_results(&reply, 2), Vec::<u8>::new());
}

#[tokio::test]
async fn many_records_in_one_write_and_fragmented_records_are_all_answered() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 1 << 16);
    let mut stream = Vec::new();
    for xid in 1..=40 {
        stream.extend(call(xid, MOUNT, 3, 0, &[]));
    }
    // And one call split into three fragments (the middle one empty).
    let body = encode_call(100, MOUNT, 3, 0, (0, &[]), &[]);
    let (a, b) = body.split_at(10);
    stream.extend(10u32.to_be_bytes());
    stream.extend(a);
    stream.extend(0u32.to_be_bytes());
    stream.extend((0x8000_0000u32 | u32::try_from(b.len()).unwrap()).to_be_bytes());
    stream.extend(b);
    c.client.write_all(&stream).await.unwrap();
    let mut xids = Vec::new();
    for _ in 0..41 {
        let r = read_record(&mut c.client).await;
        xids.push(u32::from_be_bytes(r[4..8].try_into().unwrap()));
    }
    xids.sort_unstable();
    let mut want: Vec<u32> = (1..=40).collect();
    want.push(100);
    assert_eq!(xids, want);
}

/// A program that blocks until released, to observe the in-flight bound.
struct Gated {
    started: Arc<AtomicUsize>,
    release: Arc<Semaphore>,
}

impl Program for Gated {
    fn number(&self) -> u32 {
        400_000
    }

    fn versions(&self) -> (u32, u32) {
        (1, 1)
    }

    fn call<'a>(&'a self, _ctx: &'a CallCtx, _proc: u32, _args: &'a [u8]) -> ProgramFuture<'a> {
        Box::pin(async move {
            self.started.fetch_add(1, Ordering::SeqCst);
            if let Ok(p) = self.release.acquire().await {
                p.forget();
            }
            ProcOutcome::Results(Vec::new())
        })
    }
}

fn gated() -> (Arc<RpcService>, Arc<AtomicUsize>, Arc<Semaphore>) {
    let started = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Semaphore::new(0));
    let service = Arc::new(RpcService::new(vec![Arc::new(Gated {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    })]));
    (service, started, release)
}

/// Waits up to a second for `started` to reach `want`, then lets any extra request start too.
async fn settled(started: &AtomicUsize, want: usize) -> usize {
    for _ in 0..100 {
        if started.load(Ordering::SeqCst) >= want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    started.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_peer_that_does_not_read_holds_at_most_max_inflight_replies() {
    let (service, started, release) = gated();
    // Every request finishes at once; the 16-byte pipe cannot take even one reply.
    release.add_permits(100);
    let slow = ConnOptions {
        max_inflight: 4,
        ..ConnOptions::default()
    };
    let c = connect(&service, "lan", slow, 16);
    let mut stream = Vec::new();
    for xid in 1..=12 {
        stream.extend(call(xid, 400_000, 1, 0, &[]));
    }
    let (mut from_server, mut to_server) = tokio::io::split(c.client);
    let sender = tokio::spawn(async move {
        to_server.write_all(&stream).await.unwrap();
        to_server
    });
    assert_eq!(
        settled(&started, 4).await,
        4,
        "a waiting reply keeps its slot"
    );
    for _ in 0..12 {
        read_record(&mut from_server).await;
    }
    assert_eq!(started.load(Ordering::SeqCst), 12);
    drop((sender.await.unwrap(), from_server));
    c.done.await.unwrap();
}

/// A program that records that its call ran to the end.
struct Finishes {
    gate: Gated,
    finished: Arc<AtomicUsize>,
}

impl Program for Finishes {
    fn number(&self) -> u32 {
        self.gate.number()
    }

    fn versions(&self) -> (u32, u32) {
        self.gate.versions()
    }

    fn call<'a>(&'a self, ctx: &'a CallCtx, procedure: u32, args: &'a [u8]) -> ProgramFuture<'a> {
        Box::pin(async move {
            let outcome = self.gate.call(ctx, procedure, args).await;
            self.finished.fetch_add(1, Ordering::SeqCst);
            outcome
        })
    }
}

#[tokio::test]
async fn a_request_that_runs_when_the_connection_breaks_still_finishes() {
    let started = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Semaphore::new(0));
    let finished = Arc::new(AtomicUsize::new(0));
    let service = Arc::new(RpcService::new(vec![Arc::new(Finishes {
        gate: Gated {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        },
        finished: Arc::clone(&finished),
    })]));
    let mut c = connect(&service, "lan", ConnOptions::default(), 4096);
    c.client
        .write_all(&call(1, 400_000, 1, 0, &[]))
        .await
        .unwrap();
    assert_eq!(settled(&started, 1).await, 1);
    // A record that is no RPC call ends the connection at once.
    c.client.write_all(&frame(b"abc").unwrap()).await.unwrap();
    // The peer sees the end at once, while the request still runs.
    let mut byte = [0u8; 1];
    let end = tokio::time::timeout(Duration::from_secs(5), c.client.read(&mut byte)).await;
    assert_eq!(end.expect("closed at once").unwrap(), 0);
    assert_eq!(finished.load(Ordering::SeqCst), 0);
    release.add_permits(1);
    let reason = tokio::time::timeout(Duration::from_secs(5), c.done)
        .await
        .expect("the connection must end")
        .unwrap();
    assert_eq!(reason, CloseReason::Protocol);
    assert_eq!(finished.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn at_most_sixteen_requests_run_at_once_and_the_rest_wait_unread() {
    let (service, started, release) = gated();
    let mut c = connect(&service, "lan", ConnOptions::default(), 1 << 16);
    let mut stream = Vec::new();
    for xid in 1..=20 {
        stream.extend(call(xid, 400_000, 1, 0, &[]));
    }
    c.client.write_all(&stream).await.unwrap();
    for _ in 0..100 {
        if started.load(Ordering::SeqCst) >= 16 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        started.load(Ordering::SeqCst),
        16,
        "the 17th request must wait"
    );
    release.add_permits(20);
    for _ in 0..20 {
        read_record(&mut c.client).await;
    }
    assert_eq!(started.load(Ordering::SeqCst), 20);
}

#[tokio::test]
async fn shutdown_answers_what_is_in_flight_then_closes() {
    let (service, started, release) = gated();
    let mut c = connect(&service, "lan", ConnOptions::default(), 4096);
    c.client
        .write_all(&call(1, 400_000, 1, 0, &[]))
        .await
        .unwrap();
    for _ in 0..100 {
        if started.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if let Some(tx) = c.shutdown.take() {
        let _ = tx.send(());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !c.done.is_finished(),
        "the request in flight is still being served"
    );
    release.add_permits(1);
    let reply = read_record(&mut c.client).await;
    assert_eq!(success_results(&reply, 1), Vec::<u8>::new());
    assert_eq!(c.done.await.unwrap(), CloseReason::Shutdown);
    let mut rest = Vec::new();
    c.client.read_to_end(&mut rest).await.unwrap();
    assert!(
        rest.is_empty(),
        "the server closes its side after the last reply"
    );
}

#[tokio::test]
async fn the_peer_closing_after_its_requests_still_gets_the_replies() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 4096);
    let mut stream = call(1, MOUNT, 3, 0, &[]);
    stream.extend(call(2, MOUNT, 3, 0, &[]));
    c.client.write_all(&stream).await.unwrap();
    c.client.shutdown().await.unwrap();
    let mut got = Vec::new();
    c.client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), 2 * 28);
    assert_eq!(c.done.await.unwrap(), CloseReason::PeerClosed);
}

// ---------------------------------------------------------------------------------------------
// MB-2a fix round 1: M-1 (per-record deadline) and M-2 (pre-authentication record size)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn pipelined_records_cut_mid_record_never_trip_the_record_deadline() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 64 * 1024);
    // 50 NULL calls in one stream, written in chunks whose size is not a multiple of the record
    // size, so every write ends inside a record. The stream lasts about 1 s, more than three
    // times the 300 ms record deadline: each record completes quickly, so nothing may close.
    let one = call(1, MOUNT, 3, 0, &[]);
    let stream: Vec<u8> = (0..50).flat_map(|_| one.clone()).collect();
    assert_ne!(one.len() % 7, 0);
    let started = std::time::Instant::now();
    for piece in stream.chunks(one.len() * 2 / 3 + 1) {
        c.client.write_all(piece).await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        started.elapsed() > Duration::from_millis(900),
        "the stream must outlast the deadline"
    );
    assert!(!c.done.is_finished(), "the connection was closed");
    for _ in 0..50 {
        let reply = read_record(&mut c.client).await;
        assert_eq!(reply.len(), 28);
    }
    drop(c.client);
    assert_eq!(c.done.await.unwrap(), CloseReason::PeerClosed);
}

// ---------------------------------------------------------------------------------------------
// R-MB2-27: the pre-authentication byte budget replaces the 8 KiB record cap
// ---------------------------------------------------------------------------------------------

/// A WRITE of 1 MiB to a handle this server did not issue (50 zero bytes).
fn big_write(xid: u32) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.opaque(&[0u8; 50])
        .u64(0)
        .u32(1 << 20)
        .u32(2)
        .opaque(&vec![0u8; 1 << 20]);
    call(xid, NFS, 3, 7, &w.finish().unwrap())
}

fn budget_opts(budget: &Arc<PreAuthBudget>) -> ConnOptions {
    ConnOptions {
        pre_auth_budget: Arc::clone(budget),
        ..opts()
    }
}

#[tokio::test]
async fn a_one_mebibyte_write_is_read_before_any_mount() {
    let f = fixture();
    // A Linux client that reconnects sends its first record without a MNT (R-MB2-27).
    let mut c = connect(&f.nfs, "lan", opts(), 64 * 1024);
    let reply = ask(&mut c, &big_write(1)).await;
    // BADHANDLE (10001) and an empty wcc_data: the whole record was read and parsed. A forged
    // handle does not authenticate the connection.
    assert_eq!(
        success_results(&reply, 1),
        [0, 0, 0x27, 0x11, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(c.auth_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn idle_peers_cannot_hold_more_than_the_budget() {
    let f = fixture();
    let budget = Arc::new(PreAuthBudget::new(256 * 1024));
    let sent = Arc::new(AtomicUsize::new(0));
    let mut conns = Vec::new();
    for _ in 0..10 {
        let c = connect(&f.nfs, "lan", budget_opts(&budget), 16 * 1024);
        let Conn {
            mut client,
            done,
            shutdown,
            ..
        } = c;
        let sent = Arc::clone(&sent);
        // Each peer starts a 1 MiB record and sends 100 KiB of it. The pipe is small, so the
        // write completes only as far as the server reads.
        let writer = tokio::spawn(async move {
            let mut bytes = (0x8000_0000u32 | (1 << 20)).to_be_bytes().to_vec();
            bytes.extend(vec![0u8; 100 * 1024]);
            if client.write_all(&bytes).await.is_ok() {
                sent.fetch_add(1, Ordering::SeqCst);
            }
            client
        });
        conns.push((writer, done, shutdown));
    }
    // Poll until the budget stops dropping (and at least 192 KiB is held), instead of a fixed
    // sleep that can flake on a loaded CI runner (M-4).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut last = budget.available();
    let mut stable = 0u8;
    loop {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let avail = budget.available();
        let held = budget.total() - avail;
        if avail == last && held >= 192 * 1024 {
            stable += 1;
            if stable >= 4 {
                break;
            }
        } else {
            stable = 0;
        }
        last = avail;
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for pre-auth budget to fill; held={held}"
        );
    }
    // Ten peers want 1000 KiB; the budget is 256 KiB. The server read about the budget and no
    // more: at most two peers got all of their 100 KiB through, and the budget is nearly full.
    let done_sending = sent.load(Ordering::SeqCst);
    assert!(
        done_sending <= 2,
        "{done_sending} peers got their bytes through"
    );
    let held = budget.total() - budget.available();
    assert!(held <= budget.total() && held >= 192 * 1024, "held {held}");
    // A peer whose bytes do not fit, or whose record does not complete, is closed at the record
    // deadline, and everything it held goes back.
    for (writer, done, _shutdown) in conns {
        let reason = tokio::time::timeout(Duration::from_secs(5), done)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reason, CloseReason::RecordTimeout);
        writer.abort();
    }
    assert_eq!(budget.available(), budget.total());
}

#[tokio::test]
async fn an_authenticated_connection_is_not_counted_and_small_calls_give_their_bytes_back() {
    let f = fixture();
    let budget = Arc::new(PreAuthBudget::new(64 * 1024));
    let mut c = connect(&f.nfs, "lan", budget_opts(&budget), 64 * 1024);
    // Unauthenticated small calls: counted while they run, back when they are done.
    ask(&mut c, &call(1, NFS, 3, 0, &[])).await;
    ask(&mut c, &call(2, NFS, 3, 0, &[])).await;
    assert_eq!(budget.available(), budget.total());
    // After a MNT a record far over the whole budget is read.
    ask(&mut c, &call(3, MOUNT, 3, 1, &string_arg(b"/pub"))).await;
    let big = call(4, MOUNT, 3, 0, &vec![0u8; 512 * 1024]);
    assert_eq!(ask(&mut c, &big).await, accepted_error(4, 4, &[]));
    assert_eq!(budget.available(), budget.total());
}

#[tokio::test]
async fn multi_fragment_records_return_all_fragment_headers_while_pipelining() {
    let f = fixture();
    let budget = Arc::new(PreAuthBudget::new(64 * 1024));
    let mut c = connect(&f.nfs, "lan", budget_opts(&budget), 64 * 1024);
    // Send a 40-fragment NFS NULL call plus 1 byte of a partial next record in one write so the
    // connection keeps a partial record buffered (M-1: `give_all` does not run).
    let call_bytes = encode_call(7, NFS, 3, 0, (0, &[]), &[]);
    let mut framed = Vec::new();
    for (i, chunk) in call_bytes.chunks(1).enumerate() {
        let last = i + 1 == call_bytes.len();
        let mark = 1u32 | if last { 0x8000_0000 } else { 0 };
        framed.extend_from_slice(&mark.to_be_bytes());
        framed.extend_from_slice(chunk);
    }
    framed.push(0x80);
    c.client.write_all(&framed).await.unwrap();
    let reply = read_record(&mut c.client).await;
    assert_eq!(success_results(&reply, 7), Vec::<u8>::new());
    // Wait briefly until the handler task releases its hold, then only the 1 buffered byte stays.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while budget.total() - budget.available() > 1 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(budget.total() - budget.available(), 1);
}
// ---------------------------------------------------------------------------------------------
// R-MB2-20: handles are bound to their export; L-6: GETADDR names the listener's own address
// ---------------------------------------------------------------------------------------------

fn conn_ctx(zone: &str) -> ConnContext {
    ConnContext::new(
        SocketAddr::from(([192, 0, 2, 5], 40_000)),
        SocketAddr::from(([127, 0, 0, 1], 2049)),
        zone.into(),
        "nfs-lan".into(),
        || {},
    )
}

#[test]
fn a_handle_is_only_good_for_its_export_in_a_zone_that_sees_it() {
    use nerofs_nfs::export::HandleRejection;
    use nerofs_nfs::handle::HandleError;

    let f = fixture();
    let root = NodeRef {
        ino: InodeId::new(7).unwrap(),
        generation: Generation::new(3),
    };
    let table = f.exports.load();
    let proj = table.find_visible("lan", "proj").unwrap();
    let bytes = table.encode_handle(proj, root).unwrap();
    // The caller's zone sees the export: accepted, with the export's own policy.
    let (fh, found) = table.decode_handle(&conn_ctx("lan"), &bytes).unwrap();
    assert_eq!(found.name, "proj");
    assert_eq!(fh.export, export_id("proj"));
    assert!(found.policy.root_squash);
    // The same bytes from a zone that does not see `proj` are stale, not "bad": the MAC is fine.
    assert_eq!(
        table.decode_handle(&conn_ctx("lab"), &bytes).unwrap_err(),
        HandleRejection::Stale("export_not_visible_to_zone")
    );
    assert_eq!(
        table
            .decode_handle(&conn_ctx("nowhere"), &bytes)
            .unwrap_err(),
        HandleRejection::Stale("export_not_visible_to_zone")
    );
    // A genuine, correctly signed handle for an export id that does not exist (an export that
    // was removed from the configuration) is stale.
    let keys = HandleKeys::from_single(1, &KEY);
    let gone = keys.encode(&FileHandle {
        dataset: dataset_id(),
        export: export_id("removed"),
        ino: root.ino,
        generation: root.generation,
    });
    assert_eq!(
        table.decode_handle(&conn_ctx("lan"), &gone).unwrap_err(),
        HandleRejection::Stale("export_unknown")
    );
    // Forged or foreign bytes are BADHANDLE.
    let mut forged = bytes;
    forged[20] ^= 1;
    assert_eq!(
        table.decode_handle(&conn_ctx("lan"), &forged).unwrap_err(),
        HandleRejection::Bad(HandleError::BadMac)
    );
    // A handle of one export is not accepted as another's: only the id inside decides, and it is
    // covered by the MAC, so editing it fails.
    let mut edited = bytes;
    edited[18..22].copy_from_slice(&export_id("pub").to_be_bytes());
    assert_eq!(
        table.decode_handle(&conn_ctx("lan"), &edited).unwrap_err(),
        HandleRejection::Bad(HandleError::BadMac)
    );
}

#[test]
fn two_exports_with_the_same_id_are_refused_and_an_export_of_another_dataset_is_stale() {
    use nerofs_nfs::export::HandleRejection;

    let f = fixture();
    // The id depends on the name only: the same name twice collides.
    let dataset = Arc::new(FakeDataset::new(HashMap::new()));
    let e = ExportTable::new(
        vec![
            export(&dataset, "same", "/", &["lan"]),
            export(&dataset, "same", "/", &["lan"]),
        ],
        Arc::clone(&f.handles),
    )
    .unwrap_err();
    assert!(e.message().contains("same handle id"), "{}", e.message());
    // A handle that names a dataset the export does not live in is stale.
    let other = DatasetId::from_bytes([0x77; 16]);
    let mut reg = HandleRegistry::new();
    reg.insert(dataset_id(), Arc::new(HandleKeys::from_single(1, &KEY)));
    reg.insert(other, Arc::new(HandleKeys::from_single(1, &[5u8; 32])));
    let table =
        ExportTable::new(vec![export(&dataset, "x", "/", &["lan"])], Arc::new(reg)).unwrap();
    let keys = HandleKeys::from_single(1, &[5u8; 32]);
    let bytes = keys.encode(&FileHandle {
        dataset: other,
        export: export_id("x"),
        ino: InodeId::ROOT,
        generation: Generation::new(0),
    });
    assert_eq!(
        table.decode_handle(&conn_ctx("lan"), &bytes).unwrap_err(),
        HandleRejection::Stale("export_dataset_mismatch")
    );
}

#[tokio::test]
async fn getaddr_names_the_listeners_bound_address_unless_it_is_a_wildcard() {
    let call_getaddr = |xid| {
        let mut w = XdrWriter::new();
        w.u32(NFS).u32(3).string(b"tcp").string(b"").string(b"");
        call(xid, RPCBIND, 3, 3, &w.finish().unwrap())
    };
    for (bound, want) in [
        ([192, 0, 2, 7], "192.0.2.7.8.1"),
        // A wildcard: the address the connection arrived on (the context says 127.0.0.1).
        ([0, 0, 0, 0], "127.0.0.1.8.1"),
    ] {
        let ports = Arc::new(PortTable::new());
        ports.set(vec![NfsEndpoint {
            ip: std::net::IpAddr::from(bound),
            port: 2049,
            zones: vec!["lan".to_owned()],
        }]);
        let svc = Arc::new(RpcService::new(vec![Arc::new(RpcbindProgram::new(ports))]));
        let mut c = connect(&svc, "lan", opts(), 4096);
        let r = success_results(&ask(&mut c, &call_getaddr(9)).await, 9);
        assert_eq!(&r[4..4 + want.len()], want.as_bytes(), "{bound:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Audit events (acceptance criterion 5, L-3): captured through a tracing layer
// ---------------------------------------------------------------------------------------------

mod capture {
    use std::collections::BTreeMap;
    use std::fmt::Debug;
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::{Event, Subscriber};
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use tracing_subscriber::{Layer, Registry};

    /// One captured event: its target, level and fields as text.
    #[derive(Debug, Clone)]
    pub(crate) struct Captured {
        pub(crate) target: String,
        pub(crate) fields: BTreeMap<String, String>,
    }

    #[derive(Default)]
    struct Fields(BTreeMap<String, String>);

    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }
    }

    struct Sink(Arc<Mutex<Vec<Captured>>>);

    impl<S: Subscriber> Layer<S> for Sink {
        fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push(Captured {
                target: event.metadata().target().to_owned(),
                fields: fields.0,
            });
        }
    }

    /// Captures every event on this thread until the guard is dropped.
    ///
    /// A callsite that another test thread hits first, before this thread has a subscriber,
    /// would cache "nobody is interested" for the whole process and this thread would miss its
    /// events. A process-wide default subscriber that accepts everything (and records nothing)
    /// makes every callsite "always", so the scoped subscriber of each test decides.
    pub(crate) fn start() -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<Captured>>>) {
        static GLOBAL: std::sync::Once = std::sync::Once::new();
        GLOBAL.call_once(|| {
            let _ = tracing::subscriber::set_global_default(Registry::default());
        });
        let events = Arc::new(Mutex::new(Vec::new()));
        let subscriber = Registry::default().with(Sink(Arc::clone(&events)));
        (tracing::subscriber::set_default(subscriber), events)
    }
}

#[tokio::test]
async fn mnt_decisions_are_audited_with_the_reason_and_the_squashed_identity() {
    let (_guard, events) = capture::start();
    let f = fixture();
    let mut lab = connect(&f.nfs, "lab", opts(), 4096);
    let mut lan = connect(&f.nfs, "lan", opts(), 4096);
    // Hidden from `lab`: the reply is NOENT, the audit line says why.
    ask(&mut lab, &call(1, MOUNT, 3, 1, &string_arg(b"/proj"))).await;
    // Missing for everybody.
    ask(&mut lan, &call(2, MOUNT, 3, 1, &string_arg(b"/nope"))).await;
    // Allowed, with a root AUTH_SYS credential: the audit line shows the squashed ids.
    let root = encode_auth_sys(5, b"client", 0, 0, &[0]);
    ask(
        &mut lan,
        &call_with(3, MOUNT, 1, (1, &root), &string_arg(b"/pub")),
    )
    .await;
    let mounts: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.target == "audit" && e.fields.get("event").is_some_and(|v| v == "mount"))
        .cloned()
        .collect();
    assert_eq!(mounts.len(), 3, "{mounts:?}");
    let by = |export: &str| {
        mounts
            .iter()
            .find(|e| e.fields.get("export").is_some_and(|v| v == export))
            .expect("an audit event for the export")
    };
    let hidden = by("/proj");
    assert_eq!(hidden.fields["decision"], "deny");
    assert_eq!(hidden.fields["reason"], "zone_not_allowed");
    assert_eq!(hidden.fields["zone"], "lab");
    let missing = by("/nope");
    assert_eq!(missing.fields["decision"], "deny");
    assert_eq!(missing.fields["reason"], "no_such_export");
    let allowed = by("/pub");
    assert_eq!(allowed.fields["decision"], "allow");
    assert_eq!(allowed.fields["uid"], "65534");
    assert_eq!(allowed.fields["gid"], "65534");
}

// ---------------------------------------------------------------------------------------------
// The write verifier (PC-72, B-P3-02) and the sticky failure of a dataset
// ---------------------------------------------------------------------------------------------

/// COMMIT of the fixed file; the reply's results after the header.
async fn commit(f: &Fixture, c: &mut Conn, xid: u32) -> Vec<u8> {
    let file = NodeRef {
        ino: InodeId::new(9).unwrap(),
        generation: Generation::new(0),
    };
    let table = f.exports.load();
    let export = table.find_visible("lan", "pub").unwrap();
    let fh = table.encode_handle(export, file).unwrap();
    let mut w = XdrWriter::new();
    w.opaque(&fh).u64(0).u32(0);
    let reply = ask(c, &call(xid, NFS, 3, 21, &w.finish().unwrap())).await;
    success_results(&reply, xid)
}

/// The status of a COMMIT reply and its verifier (the last 8 bytes) when it succeeded.
fn commit_verifier(results: &[u8]) -> (u32, Option<[u8; 8]>) {
    let status = u32::from_be_bytes(results[..4].try_into().unwrap());
    if status != 0 {
        return (status, None);
    }
    let mut v = [0u8; 8];
    v.copy_from_slice(&results[results.len() - 8..]);
    (status, Some(v))
}

#[tokio::test]
async fn the_commit_verifier_follows_the_boot_nonce_the_epoch_and_a_failed_sync() {
    let f = fixture();
    let mut c = connect(&f.nfs, "lan", opts(), 64 * 1024);
    let (st, v1) = commit_verifier(&commit(&f, &mut c, 1).await);
    assert_eq!(st, 0);
    // Repeated calls agree: the verifier is stable while nothing is lost.
    assert_eq!(commit_verifier(&commit(&f, &mut c, 2).await).1, v1);

    // A new failure cause in the dataset (B-P3-02) changes the epoch and so the verifier.
    f.dataset.epoch.store(0x0101, Ordering::SeqCst);
    let (_, v2) = commit_verifier(&commit(&f, &mut c, 3).await);
    assert_ne!(v2, v1);
    // A restart changes the boot nonce (and the VFS boot counter): another program over the same
    // exports has another verifier for the same epoch.
    let restarted = RpcService::new(vec![Arc::new(NfsProgram::new(
        Arc::clone(&f.exports),
        BlockingGate::default(),
        0xfeed_face_0bad_cafe,
    ))]);
    let mut c2 = connect(&Arc::new(restarted), "lan", opts(), 64 * 1024);
    let (_, v3) = commit_verifier(&commit(&f, &mut c2, 4).await);
    assert_ne!(v3, v2);

    // After a sync failure the dataset is read-only: COMMIT answers ROFS (30) with no verifier
    // and the wcc_data of the file (pre_op_attr FALSE + post_op_attr).
    f.dataset.sync_fails.store(true, Ordering::SeqCst);
    let reply = commit(&f, &mut c, 5).await;
    assert_eq!(commit_verifier(&reply), (30, None));
    // 4 (status) + wcc_data (pre FALSE = 4 + post_op_attr = 4 + 84).
    assert_eq!(reply.len(), 4 + 4 + 4 + 84);
}

// ---------------------------------------------------------------------------------------------
// A dataset whose disk hangs does not stop the others.
// ---------------------------------------------------------------------------------------------

/// A dataset on a disk that does not answer until `release` is set.
struct Hung {
    inner: FakeDataset,
    entered: AtomicUsize,
    release: Arc<AtomicBool>,
}

macro_rules! forward {
    ($($name:ident($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $(fn $name(&self, $($a: $t),*) -> $r { self.inner.$name($($a),*) })*
    };
}

impl Dataset for Hung {
    fn id(&self) -> DatasetId {
        DatasetId::from_bytes([0xaa; 16])
    }
    fn getattr(&self, ino: InodeId) -> Result<Attr> {
        self.entered.fetch_add(1, Ordering::SeqCst);
        while !self.release.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.inner.getattr(ino)
    }
    forward! {
        resolve(c: &[String]) -> Result<Resolved>;
        epoch() -> u64;
        lookup(p: &Principal, d: InodeId, n: &[u8]) -> Result<Attr>;
        access(p: &Principal, i: InodeId, m: AccessMask) -> Result<AccessMask>;
        create(p: &Principal, d: InodeId, n: &[u8], m: u32) -> Result<Attr>;
        create_exclusive(p: &Principal, d: InodeId, n: &[u8], m: u32, v: [u8; 8]) -> Result<(Attr, bool)>;
        mkdir(p: &Principal, d: InodeId, n: &[u8], m: u32) -> Result<Attr>;
        symlink(p: &Principal, d: InodeId, n: &[u8], t: &[u8]) -> Result<Attr>;
        readlink(i: InodeId) -> Result<Vec<u8>>;
        link(p: &Principal, i: InodeId, d: InodeId, n: &[u8]) -> Result<Attr>;
        read(p: &Principal, i: InodeId, o: u64, l: u32, f: AccessFlags) -> Result<Vec<u8>>;
        write(p: &Principal, i: InodeId, o: u64, b: &[u8], c: Durability, f: AccessFlags) -> Result<WriteReply>;
        setattr(p: &Principal, i: InodeId, s: SetAttr, f: AccessFlags) -> Result<Attr>;
        unlink(p: &Principal, d: InodeId, n: &[u8]) -> Result<Gone>;
        rmdir(p: &Principal, d: InodeId, n: &[u8]) -> Result<Gone>;
        rename(p: &Principal, a: InodeId, b: &[u8], c: InodeId, d: &[u8]) -> Result<Option<Moved>>;
        readdir(p: &Principal, d: InodeId, c: u64, v: u64, l: u32) -> Result<DirPage>;
        statfs() -> Result<StatFs>;
        pathconf() -> PathConf;
        limits() -> Limits;
        sync() -> Result<()>;
    }
}

/// Three exports, `healthy`, `hung0` and `hung1`, each of its own dataset, behind one program and one
/// gate as in the server, with short waiting times.
struct Disks {
    exports: Arc<SharedExports>,
    service: Arc<RpcService>,
    hung: Vec<Arc<Hung>>,
    release: Arc<AtomicBool>,
}

/// A failed test must end too: the runtime waits for the calls that hang.
impl Drop for Disks {
    fn drop(&mut self) {
        self.release.store(true, Ordering::SeqCst);
    }
}

/// Longer than every waiting time of [`Disks`], far shorter than a hang.
const SOON: Duration = Duration::from_secs(3);

impl Disks {
    fn new() -> Self {
        let release = Arc::new(AtomicBool::new(false));
        let file = || HashMap::from([(vec!["file".to_owned()], (9, 0, false))]);
        let hung: Vec<_> = (0..2)
            .map(|_| {
                Arc::new(Hung {
                    inner: FakeDataset::new(file()),
                    entered: AtomicUsize::new(0),
                    release: Arc::clone(&release),
                })
            })
            .collect();
        let healthy = Arc::new(FakeDataset::new(file()));
        let mut handles = HandleRegistry::new();
        handles.insert(dataset_id(), Arc::new(HandleKeys::from_single(1, &KEY)));
        handles.insert(hung[0].id(), Arc::new(HandleKeys::from_single(1, &KEY)));
        let mut exports = vec![export(&healthy, "healthy", "/", &["lan"])];
        for (i, h) in hung.iter().enumerate() {
            exports.push(Export::new(
                format!("hung{i}"),
                Arc::clone(h) as Arc<dyn Dataset>,
                vec![],
                vec!["lan".to_owned()],
                SquashPolicy {
                    root_squash: true,
                    all_squash: false,
                    anon_uid: 65534,
                    anon_gid: 65534,
                },
            ));
        }
        let exports = ExportTable::new(exports, Arc::new(handles)).unwrap();
        let exports = Arc::new(SharedExports::new(exports));
        let gate = BlockingGate::for_datasets(3).with_wait(Duration::from_millis(500));
        let service = Arc::new(RpcService::new(vec![Arc::new(NfsProgram::new(
            Arc::clone(&exports),
            gate,
            1,
        ))]));
        Self {
            exports,
            service,
            hung,
            release,
        }
    }

    fn connect(&self) -> Conn {
        let opts = ConnOptions {
            slot_timeout: Duration::from_millis(800),
            ..ConnOptions::default()
        };
        connect(&self.service, "lan", opts, 64 * 1024)
    }

    /// GETATTR (1), READ of 1 MiB (6), WRITE of 100 kB (7), REMOVE of `x` (12) or READDIR (16) on inode 9 through export `name`.
    fn request(&self, name: &str, procedure: u32, xid: u32) -> Vec<u8> {
        let table = self.exports.load();
        let export = table.find_visible("lan", name).unwrap();
        let node = NodeRef {
            ino: InodeId::new(9).unwrap(),
            generation: Generation::new(0),
        };
        let mut w = XdrWriter::new();
        w.opaque(&table.encode_handle(export, node).unwrap());
        match procedure {
            6 => drop(w.u64(0).u32(1 << 20)),
            7 => drop(w.u64(0).u32(100_000).u32(2).opaque(&[1; 100_000])),
            12 => drop(w.opaque(b"x")),
            16 => drop(w.u64(0).fixed_opaque(&[0; 8]).u32(4096)),
            _ => {}
        }
        call(xid, NFS, 3, procedure, &w.finish().unwrap())
    }

    async fn send(&self, c: &mut Conn, name: &str, procedure: u32, xids: std::ops::Range<u32>) {
        for xid in xids {
            let request = self.request(name, procedure, xid);
            c.client.write_all(&request).await.unwrap();
        }
    }

    /// Asks for the healthy dataset and reads replies until its answer comes.
    async fn assert_healthy(&self, c: &mut Conn) {
        self.assert_answers(c, 1).await;
    }

    async fn assert_answers(&self, c: &mut Conn, procedure: u32) {
        let request = self.request("healthy", procedure, 9_999);
        let answer = async {
            c.client.write_all(&request).await.unwrap();
            loop {
                let reply = read_record(&mut c.client).await;
                if xid_of(&reply) == 9_999 {
                    break status_in(&reply);
                }
            }
        };
        let status = tokio::time::timeout(SOON, answer).await;
        assert_eq!(status.expect("the healthy dataset must answer"), 0);
    }
}

/// The xid after the record mark.
fn xid_of(reply: &[u8]) -> u32 {
    u32::from_be_bytes(reply[4..8].try_into().unwrap())
}

fn status_in(reply: &[u8]) -> u32 {
    let results = success_results(reply, xid_of(reply));
    u32::from_be_bytes(results[..4].try_into().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hung_dataset_does_not_stop_the_same_client_on_a_healthy_one() {
    let d = Disks::new();
    let mut c = d.connect();
    // Eight run and eight wait: every slot of the connection is taken.
    d.send(&mut c, "hung0", 1, 0..16).await;
    assert_eq!(settled(&d.hung[0].entered, 8).await, 8);
    d.assert_healthy(&mut c).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_hung_datasets_do_not_keep_every_slot_of_a_connection() {
    let d = Disks::new();
    let mut c = d.connect();
    // Sixteen calls that all run: none of them can be refused, their slots must come free.
    d.send(&mut c, "hung0", 1, 0..8).await;
    d.send(&mut c, "hung1", 1, 8..16).await;
    assert_eq!(settled(&d.hung[1].entered, 8).await, 8);
    d.assert_healthy(&mut c).await;

    // The connection goes on, and the calls that hung are answered in the end.
    d.release.store(true, Ordering::SeqCst);
    let mut answered: Vec<u32> = Vec::new();
    while answered.len() < 16 {
        let reply = tokio::time::timeout(SOON, read_record(&mut c.client)).await;
        let reply = reply.expect("a call that hung is answered");
        assert_eq!(status_in(&reply), 0);
        answered.push(xid_of(&reply));
    }
    answered.sort_unstable();
    assert_eq!(answered, (0..16).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hung_dataset_does_not_stop_other_clients_on_a_healthy_one() {
    let d = Disks::new();
    let mut busy = Vec::new();
    for peer in 0..9 {
        let mut c = d.connect();
        d.send(&mut c, "hung0", 1, peer * 8..peer * 8 + 8).await;
        busy.push(c);
    }
    assert_eq!(settled(&d.hung[0].entered, 64).await, 64, "all its permits");
    d.assert_healthy(&mut d.connect()).await;
}

/// NFS3ERR_JUKEBOX for a mutation that did not start is no result to repeat: the duplicate request
/// cache keeps only what was done.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_refused_for_a_hung_dataset_is_run_when_the_client_tries_again() {
    let d = Disks::new();
    let mut c = d.connect();
    d.send(&mut c, "hung0", 12, 0..8).await;
    assert_eq!(settled(&d.hung[0].entered, 8).await, 8);
    // Refused after the wait, and again, at once, under the same transaction id.
    for _ in 0..2 {
        let again = d.request("hung0", 12, 100);
        let reply = tokio::time::timeout(SOON, ask(&mut c, &again)).await;
        let reply = reply.expect("answered while the dataset hangs");
        assert_eq!((xid_of(&reply), status_in(&reply)), (100, 10008));
    }
    // A repeat of a call that runs is dropped, not started a second time.
    d.send(&mut c, "hung0", 12, 0..1).await;
    assert_eq!(settled(&d.hung[0].entered, 9).await, 8);

    d.release.store(true, Ordering::SeqCst);
    for _ in 0..8 {
        let reply = read_record(&mut c.client).await;
        assert!(xid_of(&reply) < 8);
        assert_eq!(status_in(&reply), 10004, "the fake dataset removes nothing");
    }
    let reply = ask(&mut c, &d.request("hung0", 12, 100)).await;
    assert_eq!(
        (xid_of(&reply), status_in(&reply)),
        (100, 10004),
        "now it ran"
    );
}

/// A client with 16 connections (`nconnect`), all full of large reads from a disk that hangs. They have
/// no reply yet, so they do not count for the others.
#[tokio::test(flavor = "multi_thread")]
async fn large_reads_of_a_hung_dataset_do_not_stop_a_healthy_one() {
    let d = Disks::new();
    let replies = Arc::new(Waiting::new(4 << 20, 1 << 20));
    let from = |octet| {
        let opts = ConnOptions {
            replies: Arc::clone(&replies),
            ..ConnOptions::default()
        };
        connect_from(octet, &d.service, "lan", opts, 64 * 1024)
    };
    let mut same: Vec<Conn> = (0..16).map(|_| from(5)).collect();
    for c in &mut same {
        d.send(c, "hung0", 6, 0..8).await;
    }
    assert_eq!(settled(&d.hung[0].entered, 64).await, 64);
    for c in [&mut same[0], &mut from(6)] {
        d.assert_answers(c, 6).await;
        d.assert_answers(c, 1).await;
    }
}

/// Peers that ask for a lot and do not read fill the memory of one address up to its limit, also when
/// their calls had to wait for the dataset, and somebody else reads on.
#[tokio::test(flavor = "multi_thread")]
async fn replies_that_nobody_reads_have_one_limit_for_all_connections() {
    const SIZE: usize = 100_000;
    const PERMITS: usize = 2;
    let f = fixture();
    let service = Arc::new(RpcService::new(vec![Arc::new(NfsProgram::new(
        Arc::clone(&f.exports),
        BlockingGate::new(PERMITS),
        1,
    ))]));
    let read = |xid: u32| {
        let table = f.exports.load();
        let export = table.find_visible("lan", "proj").unwrap();
        let node = NodeRef {
            ino: InodeId::new(9).unwrap(),
            generation: Generation::new(0),
        };
        let mut w = XdrWriter::new();
        w.opaque(&table.encode_handle(export, node).unwrap());
        w.u64(0).u32(u32::try_from(SIZE).unwrap());
        call(xid, NFS, 3, 6, &w.finish().unwrap())
    };
    let replies = Arc::new(Waiting::new(4 * SIZE, 4 * SIZE));
    let from = |octet| {
        let opts = ConnOptions {
            replies: Arc::clone(&replies),
            write_timeout: Duration::from_secs(2),
            ..ConnOptions::default()
        };
        connect_from(octet, &service, "lan", opts, 4096)
    };
    let mut greedy: Vec<Conn> = (0..8).map(|_| from(5)).collect();
    for c in &mut greedy {
        for xid in 0..10 {
            c.client.write_all(&read(xid)).await.unwrap();
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    // What was running when the limit was reached comes on top, and one for each connection.
    let most = (4 + PERMITS + greedy.len()) * (SIZE + 200);
    let waiting = replies.bytes();
    assert!((4 * SIZE..=most).contains(&waiting), "{waiting} bytes wait");

    let mut others = [from(6), from(5)];
    let request = read(1);
    for other in &mut others {
        for _ in 0..5 {
            let reply = tokio::time::timeout(Duration::from_millis(300), ask(other, &request));
            assert!(reply.await.expect("whoever reads goes on").len() > SIZE);
        }
    }
    for c in greedy {
        assert_eq!(c.done.await.unwrap(), CloseReason::WriteTimeout);
    }
    for other in others {
        drop(other.client);
        other.done.await.unwrap();
    }
    assert_eq!(replies.bytes(), 0);
}

/// Over the limit a connection has one reply with data at a time, of READ (6) and of READDIR (16).
#[tokio::test(flavor = "multi_thread")]
async fn reads_and_lists_wait_and_small_calls_do_not() {
    let d = Disks::new();
    for (procedure, wait) in [(6, true), (16, true), (1, false)] {
        let replies = Arc::new(Waiting::new(1, 1));
        let opts = ConnOptions {
            replies: Arc::clone(&replies),
            ..ConnOptions::default()
        };
        // Not one reply fits into the stream.
        let mut c = connect(&d.service, "lan", opts, 16);
        let send = d.send(&mut c, "healthy", procedure, 0..1);
        tokio::time::timeout(SOON, send).await.unwrap();
        let one = settled_bytes(&replies).await;
        assert!(one > 0);
        d.send(&mut c, "healthy", procedure, 1..5).await;
        let all = settled_bytes(&replies).await;
        assert_eq!(all, if wait { one } else { 5 * one }, "{procedure}");
    }
}

/// A call that gave its slot back has its reply while every slot is taken by calls that wait for just that.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_reply_does_not_wait_for_a_slot() {
    let d = Disks::new();
    let opts = ConnOptions {
        replies: Arc::new(Waiting::new(1, 1)),
        slot_timeout: Duration::from_millis(100),
        max_inflight: 2,
        ..ConnOptions::default()
    };
    let mut c = connect(&d.service, "lan", opts.clone(), 64 * 1024);
    d.send(&mut c, "hung0", 6, 0..1).await;
    // Somebody who does not read uses up the limit.
    let mut full = connect_from(9, &d.service, "lan", opts, 16);
    d.send(&mut full, "healthy", 6, 0..1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    d.send(&mut c, "healthy", 6, 1..4).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    d.release.store(true, Ordering::SeqCst);
    for _ in 0..4 {
        let reply = tokio::time::timeout(SOON, read_record(&mut c.client)).await;
        assert_eq!(status_in(&reply.expect("every read is answered")), 0);
    }
}

/// The limit is used up by somebody who does not read, and this connection has a read on a disk that hangs.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_that_hangs_does_not_stop_healthy_ones_over_the_limit() {
    let d = Disks::new();
    let opts = ConnOptions {
        replies: Arc::new(Waiting::new(1, 1)),
        slot_timeout: Duration::from_millis(100),
        ..ConnOptions::default()
    };
    let mut full = connect_from(9, &d.service, "lan", opts.clone(), 16);
    d.send(&mut full, "healthy", 6, 0..1).await;
    let mut c = connect(&d.service, "lan", opts, 64 * 1024);
    d.send(&mut c, "hung0", 6, 0..2).await;
    for procedure in [6, 1, 6] {
        d.assert_answers(&mut c, procedure).await;
    }
}

/// What waits once nothing changes any more.
async fn settled_bytes(replies: &Waiting) -> usize {
    tokio::time::sleep(Duration::from_millis(300)).await;
    replies.bytes()
}

/// Whoever reads slowly gets everything: what has to wait is not refused.
#[tokio::test(flavor = "multi_thread")]
async fn reads_that_wait_for_room_are_answered_in_the_end() {
    let d = Disks::new();
    let opts = ConnOptions {
        replies: Arc::new(Waiting::new(1000, 1000)),
        slot_timeout: Duration::from_millis(50),
        ..ConnOptions::default()
    };
    let mut c = connect(&d.service, "lan", opts, 4096);
    d.send(&mut c, "healthy", 6, 0..12).await;
    let mut answered = Vec::new();
    while answered.len() < 12 {
        // Longer in all than any waiting time of the gate and of the slot.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let reply = tokio::time::timeout(SOON, read_record(&mut c.client)).await;
        let reply = reply.expect("every read is answered");
        assert_eq!(status_in(&reply), 0);
        answered.push(xid_of(&reply));
    }
    answered.sort_unstable();
    assert_eq!(answered, (0..12).collect::<Vec<_>>());
}

/// A call of [`Gated`] with `bytes` of arguments.
fn gated_call(xid: u32, bytes: usize) -> Vec<u8> {
    call(xid, 400_000, 1, 0, &vec![0; bytes])
}

/// Many connections of one address send large requests to a program that does not end them. They hold
/// memory up to one limit and one request for each connection, and nobody loses a request.
#[tokio::test(flavor = "multi_thread")]
async fn large_requests_have_one_limit_for_all_connections() {
    const SIZE: usize = 100_000;
    let (service, started, release) = gated();
    // A request counts twice: a WRITE copies its data.
    let requests = Arc::new(Waiting::new(8 * SIZE, 8 * SIZE));
    let from = |octet| {
        let opts = ConnOptions {
            requests: Arc::clone(&requests),
            ..ConnOptions::default()
        };
        connect_from(octet, &service, "lan", opts, 4096)
    };
    let mut readers = Vec::new();
    for _ in 0..6 {
        let c = from(5);
        readers.push(tokio::spawn(async move {
            // The whole of it moves in here: without its other fields the connection shuts down.
            let mut c = c;
            let (mut from_server, mut to_server) = tokio::io::split(&mut c.client);
            let send = async {
                for xid in 0..10 {
                    to_server.write_all(&gated_call(xid, SIZE)).await.unwrap();
                }
            };
            let read = async {
                let mut xids = Vec::new();
                while xids.len() < 10 {
                    xids.push(xid_of(&read_record(&mut from_server).await));
                }
                xids
            };
            let ((), mut xids) = tokio::join!(send, read);
            xids.sort_unstable();
            xids
        }));
    }
    let running = settled(&started, 6).await;
    assert!((6..=4 + 6).contains(&running), "{running} run");
    let held = requests.bytes();
    assert!((8 * SIZE..=11 * 2 * SIZE).contains(&held), "{held} bytes");

    // Somebody else has theirs read, at another address and at the same one.
    let mut others = [from(6), from(5)];
    for (n, other) in (1..).zip(&mut others) {
        let send = other.client.write_all(&gated_call(1, SIZE)).await;
        send.unwrap();
        assert_eq!(settled(&started, running + n).await, running + n);
    }
    release.add_permits(62);
    for reader in readers {
        let xids = tokio::time::timeout(SOON, reader).await;
        assert_eq!(
            xids.expect("all are answered").unwrap(),
            (0..10).collect::<Vec<_>>()
        );
    }
    for other in &mut others {
        read_record(&mut other.client).await;
    }
    assert_eq!(settled_bytes(&requests).await, 0);
}

/// Over the limit a connection has one large request at a time, small ones as before, and one that runs
/// for long, because its disk hangs, does not stop the next.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_request_that_hangs_does_not_stop_the_next_one() {
    for (size, slot_timeout, want) in [
        (100_000, Duration::from_secs(60), 1),
        (1_000, Duration::from_secs(60), 6),
        (100_000, Duration::from_millis(100), 6),
    ] {
        let (service, started, release) = gated();
        let opts = ConnOptions {
            requests: Arc::new(Waiting::new(1, 1)),
            slot_timeout,
            ..ConnOptions::default()
        };
        let mut c = connect(&service, "lan", opts, 1 << 20);
        for xid in 0..6 {
            c.client.write_all(&gated_call(xid, size)).await.unwrap();
        }
        assert_eq!(
            settled(&started, want).await,
            want,
            "{size} {slot_timeout:?}"
        );
        release.add_permits(6);
        for _ in 0..6 {
            let reply = tokio::time::timeout(SOON, read_record(&mut c.client)).await;
            reply.expect("every request is answered");
        }
    }
}

/// Over the limit, twelve large writes to a disk that hangs, of which eight run and the others wait for
/// it, hold up a write to a healthy one behind them on the same connection only briefly.
#[tokio::test(flavor = "multi_thread")]
async fn writes_to_a_hung_dataset_do_not_add_up_for_a_healthy_one() {
    let d = Disks::new();
    let requests = Arc::new(Waiting::new(1, 1));
    let opts = ConnOptions {
        requests: Arc::clone(&requests),
        ..ConnOptions::default()
    };
    let mut c = connect(&d.service, "lan", opts, 4 << 20);
    d.send(&mut c, "hung0", 7, 0..12).await;
    c.client
        .write_all(&d.request("healthy", 7, 9_999))
        .await
        .unwrap();
    let answer = async { while xid_of(&read_record(&mut c.client).await) != 9_999 {} };
    let answered = tokio::time::timeout(Duration::from_secs(5), answer).await;
    answered.expect("the healthy dataset must answer");
    // Those that run still count, until they run for long.
    assert!(requests.bytes() >= 8 * 2 * 100_000);
    d.release.store(true, Ordering::SeqCst);
}
