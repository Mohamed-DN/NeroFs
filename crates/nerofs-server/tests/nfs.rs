// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! MB-2a end to end over real sockets and a real dataset (WP-MB2 acceptance criteria 4 to 7):
//! rpcbind and MOUNT answers per zone, the handle MNT returns, and a clean close/reopen.
//!
//! Zones are told apart by source address: `127.0.0.2` is zone `lan`, `127.0.0.3` is zone `lab`,
//! both reach the listeners on `127.0.0.1`.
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
use nerofs_nfs::rpc::encode_call;
use nerofs_nfs::xdr::{XdrReader, XdrWriter};
use nerofs_server::{HandlerRegistry, NfsStack, Server, ServerOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

const RPCBIND: u32 = 100_000;
const NFS: u32 = 100_003;
const MOUNT: u32 = 100_005;

fn config_text(root: &Path) -> String {
    let r = root.display();
    format!(
        "config_version = 2\n\
         [[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"127.0.0.2/32\"]\n\
         [[zone]]\nname = \"lab\"\ntrusted = true\ncidrs = [\"127.0.0.3/32\"]\n\
         [[dataset]]\nname = \"tank\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n\
         [[export]]\nrequire_reserved_port = false\nname = \"proj\"\ndataset = \"tank\"\npath = \"/proj\"\nzones = [\"lan\"]\n\
         [[listener]]\nname = \"nfs-lan\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n\
         [[listener]]\nname = \"nfs-lab\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lab\"]\n\
         [[listener]]\nname = \"portmap\"\nprotocol = \"rpcbind\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\", \"lab\"]\n"
    )
}

fn load(root: &Path) -> Config {
    Config::from_toml_bytes(config_text(root).as_bytes()).expect("config")
}

async fn connect(from: &str, to: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("socket");
    socket
        .bind(format!("{from}:0").parse().expect("addr"))
        .expect("bind");
    socket.connect(to).await.expect("connect")
}

/// Sends one call and returns the results of a `SUCCESS` reply.
async fn rpc(
    stream: &mut TcpStream,
    program: u32,
    version: u32,
    procedure: u32,
    args: &[u8],
) -> Vec<u8> {
    let record = encode_call(7, program, version, procedure, (0, &[]), args);
    stream
        .write_all(&frame(&record).expect("frame"))
        .await
        .expect("write");
    let mut mark = [0u8; 4];
    stream.read_exact(&mut mark).await.expect("mark");
    let len = usize::try_from(u32::from_be_bytes(mark) & 0x7fff_ffff).expect("len");
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.expect("body");
    // xid, REPLY, MSG_ACCEPTED, verifier (flavour 0, length 0), SUCCESS.
    let mut head = Vec::new();
    head.extend(7u32.to_be_bytes());
    head.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(body[..24], head[..], "reply header {body:02x?}");
    body[24..].to_vec()
}

fn getport(program: u32) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.u32(program).u32(3).u32(6).u32(0);
    w.finish().expect("args")
}

fn dirpath(path: &str) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.string(path.as_bytes());
    w.finish().expect("args")
}

fn port_of(results: &[u8]) -> u16 {
    let mut r = XdrReader::new(results);
    let port = r.u32().expect("port");
    r.finish().expect("no trailing bytes");
    u16::try_from(port).expect("port range")
}

struct Running {
    stack: NfsStack,
    registry: HandlerRegistry,
    shutdown: nerofs_server::ShutdownHandle,
    run: tokio::task::JoinHandle<nerofs_server::DrainReport>,
    nfs_lan: SocketAddr,
    nfs_lab: SocketAddr,
    portmap: SocketAddr,
}

async fn start(config: &Config) -> Running {
    let stack = NfsStack::open(config).expect("open datasets");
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
    let (nfs_lan, nfs_lab, portmap) = (addr("nfs-lan"), addr("nfs-lab"), addr("portmap"));
    let shutdown = server.shutdown_handle();
    let run = tokio::spawn(server.run());
    Running {
        stack,
        registry,
        shutdown,
        run,
        nfs_lan,
        nfs_lab,
        portmap,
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

#[tokio::test(flavor = "multi_thread")]
async fn zones_see_their_own_ports_exports_and_handles() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    // The directory the export points at exists before serving; a restart must find it again.
    let stack = NfsStack::open(&config).expect("first open");
    let attr = {
        let tank = stack.dataset("tank").expect("tank");
        tank.vfs()
            .expect("native")
            .mkdir(&Principal::root(), InodeId::ROOT, b"proj", 0o755)
            .expect("mkdir")
    };
    stack.close().expect("close");

    let running = start(&config).await;

    // rpcbind answers per zone: each client gets the NFS listener its zone is bound to.
    let mut lan = connect("127.0.0.2", running.portmap).await;
    assert_eq!(
        port_of(&rpc(&mut lan, RPCBIND, 2, 3, &getport(NFS)).await),
        running.nfs_lan.port()
    );
    assert_eq!(
        port_of(&rpc(&mut lan, RPCBIND, 2, 3, &getport(MOUNT)).await),
        running.nfs_lan.port()
    );
    // Unknown programs and a non-TCP protocol get port 0.
    assert_eq!(
        port_of(&rpc(&mut lan, RPCBIND, 2, 3, &getport(100_021)).await),
        0
    );
    let mut lab = connect("127.0.0.3", running.portmap).await;
    assert_eq!(
        port_of(&rpc(&mut lab, RPCBIND, 2, 3, &getport(NFS)).await),
        running.nfs_lab.port()
    );
    drop((lan, lab));

    // MOUNT from the trusted zone: the export is listed and mountable.
    let mut lan = connect("127.0.0.2", running.nfs_lan).await;
    let exports = rpc(&mut lan, MOUNT, 3, 5, &[]).await;
    assert!(
        exports.windows(4).any(|w| w == b"proj"),
        "EXPORT must list proj: {exports:02x?}"
    );
    let mnt = rpc(&mut lan, MOUNT, 3, 1, &dirpath("/proj")).await;
    let mut r = XdrReader::new(&mnt);
    assert_eq!(r.u32().expect("status"), 0, "MNT3_OK");
    let handle = r.opaque(64).expect("handle").to_vec();
    assert!(handle.len() <= 64);
    let keys = running.stack.dataset("tank").expect("tank").keys();
    let decoded = keys.decode(&handle).expect("the handle verifies");
    assert_eq!(decoded.ino, attr.ino);
    assert_eq!(decoded.export, nerofs_nfs::handle::export_id("proj"));
    assert_eq!(
        decoded.dataset,
        running.stack.dataset("tank").expect("tank").id()
    );
    // A handle with one flipped bit is refused.
    let mut forged = handle.clone();
    forged[10] ^= 1;
    assert!(keys.decode(&forged).is_err());
    // Other paths and names are NOENT (2).
    for path in ["/nope", "/proj/sub", "/"] {
        let mnt = rpc(&mut lan, MOUNT, 3, 1, &dirpath(path)).await;
        assert_eq!(XdrReader::new(&mnt).u32().expect("status"), 2, "{path}");
    }
    drop(lan);

    // MOUNT from the other zone (on its own listener): nothing is listed, the same name is
    // NOENT, indistinguishable from an export that does not exist.
    let mut lab = connect("127.0.0.3", running.nfs_lab).await;
    let exports = rpc(&mut lab, MOUNT, 3, 5, &[]).await;
    assert_eq!(exports, [0, 0, 0, 0], "an empty EXPORT list");
    let mnt = rpc(&mut lab, MOUNT, 3, 1, &dirpath("/proj")).await;
    assert_eq!(XdrReader::new(&mnt).u32().expect("status"), 2);
    drop(lab);

    // A peer outside every zone never reaches a handler.
    let outsider = connect("127.0.0.1", running.nfs_lan).await;
    let mut outsider = outsider;
    let mut buf = [0u8; 1];
    assert_eq!(outsider.read(&mut buf).await.unwrap_or(0), 0);
    drop(outsider);

    running.stop().await;

    // The server closed the dataset cleanly: it reopens and still has the directory.
    let stack = NfsStack::open(&config).expect("reopen");
    let resolved = stack
        .dataset("tank")
        .expect("tank")
        .dataset()
        .resolve(&["proj".to_owned()])
        .expect("resolve");
    assert!(resolved.is_dir);
    assert_eq!(resolved.node.ino, attr.ino);
    stack.close().expect("close again");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_naming_a_missing_directory_is_noent_not_an_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    // `/proj` was never created.
    let running = start(&config).await;
    let mut lan = connect("127.0.0.2", running.nfs_lan).await;
    let mnt = rpc(&mut lan, MOUNT, 3, 1, &dirpath("/proj")).await;
    assert_eq!(XdrReader::new(&mnt).u32().expect("status"), 2);
    drop(lan);
    running.stop().await;
}

/// Concern 8: a shutdown while the dataset has fresh writes (journalled, not yet checkpointed)
/// ends with everything applied and checkpointed, so the next start has nothing to replay. This
/// drives the same path as SIGTERM (`ShutdownHandle`, drain, handlers dropped, `NfsStack::close`).
#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_after_fresh_writes_leaves_nothing_to_replay() {
    use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
    use nerofs_metadata::redb_engine;

    let dir = tempfile::tempdir().expect("tempdir");
    let config = load(dir.path());
    let running = start(&config).await;
    let last = {
        let vfs = running
            .stack
            .dataset("tank")
            .expect("tank")
            .vfs()
            .expect("native")
            .clone();
        for i in 0..20 {
            vfs.mkdir(
                &Principal::root(),
                InodeId::ROOT,
                format!("d{i}").as_bytes(),
                0o755,
            )
            .expect("mkdir");
        }
        vfs.last_lsn()
    };
    running.stop().await;
    // The engine alone (no journal): its applied LSN is already the journal's last LSN.
    let engine = redb_engine::open(&dir.path().join("m")).expect("open the engine");
    let applied = engine
        .read()
        .expect("snapshot")
        .applied_lsn()
        .expect("applied lsn");
    assert_eq!(applied, last, "records were left for replay");
    drop(engine);
    // And the data is there.
    let stack = NfsStack::open(&config).expect("reopen");
    let resolved = stack
        .dataset("tank")
        .expect("tank")
        .dataset()
        .resolve(&["d19".to_owned()])
        .expect("resolve");
    assert!(resolved.is_dir);
    stack.close().expect("close");
}
