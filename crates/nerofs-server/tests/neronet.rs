// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NFS for people identified by NeroNet, over real sockets: the ids a client claims do not count,
//! and a connection ends with the device. The node is a stand-in that speaks its whois protocol;
//! NeroNet's own repository runs both programs together.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use nerofs_core::config::Config;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_nfs::record::frame;
use nerofs_nfs::rpc::{encode_auth_sys, encode_call};
use nerofs_nfs::xdr::{XdrReader, XdrWriter};
use nerofs_server::{HandlerRegistry, NfsStack, Server, ServerOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UnixListener, UnixStream};

const NFS: u32 = 100_003;
const MOUNT: u32 = 100_005;
const ACCES: u32 = 13;

fn device(ip: &str, key: &str, person: &str) -> String {
    format!(
        "{{\"addresses\":[\"{ip}\"],\"node_id\":\"dev-{key}\",\"public_key\":\"{key}\",\"kind\":\"person\",\"person_id\":\"{person}\"}}"
    )
}

async fn send_table(node: &mut UnixStream, seq: u64, devices: &[String]) {
    let line = format!(
        "{{\"v\":1,\"type\":\"table\",\"boot\":\"b\",\"seq\":{seq},\"stale\":false,\"devices\":[{}]}}\n",
        devices.join(",")
    );
    node.write_all(line.as_bytes()).await.unwrap();
}

struct Client {
    stream: TcpStream,
    xid: u32,
}

impl Client {
    async fn connect(from: &str, to: SocketAddr) -> Self {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        Self {
            stream: socket.connect(to).await.unwrap(),
            xid: 1,
        }
    }

    /// Status and results of a call made with AUTH_SYS ids `claim` (AUTH_NONE for `None`), or `None`
    /// when the server closed the connection.
    async fn call(
        &mut self,
        program: u32,
        procedure: u32,
        claim: Option<u32>,
        args: XdrWriter,
    ) -> Option<(u32, Vec<u8>)> {
        self.xid += 1;
        let body = claim.map(|id| encode_auth_sys(1, b"c", id, id, &[0, id]));
        let cred = body.as_deref().map_or((0, &[][..]), |b| (1, b));
        let args = args.finish().unwrap();
        let record = encode_call(self.xid, program, 3, procedure, cred, &args);
        self.stream.write_all(&frame(&record).unwrap()).await.ok()?;
        let mut mark = [0u8; 4];
        self.stream.read_exact(&mut mark).await.ok()?;
        let len = usize::try_from(u32::from_be_bytes(mark) & 0x7fff_ffff).unwrap();
        let mut reply = vec![0u8; len];
        self.stream.read_exact(&mut reply).await.ok()?;
        let status = u32::from_be_bytes(reply[24..28].try_into().unwrap());
        Some((status, reply[28..].to_vec()))
    }

    async fn mount(&mut self, claim: Option<u32>) -> Option<Vec<u8>> {
        let mut w = XdrWriter::new();
        w.string(b"/share");
        let (status, rest) = self.call(MOUNT, 1, claim, w).await?;
        assert_eq!(status, 0);
        Some(XdrReader::new(&rest).opaque(64).unwrap().to_vec())
    }

    /// CREATE with mode 0600; the handle and the owner the server gave the file.
    async fn create(&mut self, dir: &[u8], name: &str, claim: Option<u32>) -> (Vec<u8>, u32, u32) {
        let mut w = XdrWriter::new();
        w.opaque(dir).string(name.as_bytes()).u32(0);
        w.bool(true).u32(0o600);
        w.bool(false).bool(false).bool(false).u32(0).u32(0);
        let (status, rest) = self.call(NFS, 8, claim, w).await.expect("open");
        assert_eq!(status, 0, "CREATE {name}");
        let mut r = XdrReader::new(&rest);
        assert!(r.bool().unwrap());
        let fh = r.opaque(64).unwrap().to_vec();
        assert!(r.bool().unwrap());
        let (_type, _mode, _nlink) = (r.u32().unwrap(), r.u32().unwrap(), r.u32().unwrap());
        (fh, r.u32().unwrap(), r.u32().unwrap())
    }

    async fn write(&mut self, fh: &[u8], offset: u64, data: &[u8], claim: u32) -> Option<u32> {
        let mut w = XdrWriter::new();
        w.opaque(fh).u64(offset);
        w.u32(u32::try_from(data.len()).unwrap())
            .u32(0)
            .opaque(data);
        self.call(NFS, 7, Some(claim), w).await.map(|(s, _)| s)
    }

    async fn read(&mut self, fh: &[u8], claim: u32) -> u32 {
        let mut w = XdrWriter::new();
        w.opaque(fh).u64(0).u32(16);
        self.call(NFS, 6, Some(claim), w).await.expect("open").0
    }
}

struct Rig {
    at: SocketAddr,
    stop: nerofs_server::ShutdownHandle,
    stats: std::sync::Arc<nerofs_server::GateStats>,
    run: tokio::task::JoinHandle<nerofs_server::DrainReport>,
    whois: UnixListener,
    registry: HandlerRegistry,
    stack: NfsStack,
    _dir: tempfile::TempDir,
}

/// A server whose NeroNet zone is the loopback network, with Alice and Bob in its configuration.
async fn rig() -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path().display();
    let config = Config::from_toml_str(&format!(
        "config_version = 2\n\
         [[zone]]\nname = \"mesh\"\ntrusted = true\ncidrs = [\"127.0.0.0/24\"]\n\
         [[dataset]]\nname = \"tank\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n\
         [[export]]\nrequire_reserved_port = false\nroot_squash = false\nname = \"share\"\ndataset = \"tank\"\nzones = [\"mesh\"]\n\
         [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"mesh\"]\n\
         [neronet]\nzone = \"mesh\"\nsocket = \"{r}/whois.sock\"\ninterface = \"lo\"\n\
         [[neronet.person]]\nid = \"alice\"\nuid = 1001\ngid = 2001\n\
         [[neronet.person]]\nid = \"bob\"\nuid = 1002\ngid = 2002\n"
    ))
    .unwrap();
    let whois = UnixListener::bind(dir.path().join("whois.sock")).unwrap();
    let stack = NfsStack::open(&config).unwrap();
    let vfs = stack.dataset("tank").unwrap().vfs().unwrap().clone();
    let open = nerofs_vfs::SetAttr {
        mode: Some(0o777),
        ..nerofs_vfs::SetAttr::default()
    };
    vfs.setattr(&Principal::root(), InodeId::ROOT, open)
        .unwrap();
    drop(vfs);
    let mut registry = HandlerRegistry::new();
    stack.register(&mut registry);
    let server = Server::start(&config, &registry, ServerOptions::default())
        .await
        .unwrap();
    Rig {
        at: server.local_addrs()[0].1,
        stop: server.shutdown_handle(),
        stats: server.stats(),
        run: tokio::spawn(server.run()),
        whois,
        registry,
        stack,
        _dir: dir,
    }
}

impl Rig {
    async fn finish(self) {
        self.stop.shutdown();
        assert_eq!(self.run.await.unwrap().aborted, 0);
        drop(self.registry);
        self.stack.close().unwrap();
    }

    /// A mounted connection, once the server has read the table that allows it.
    async fn mounted(&self, from: &str) -> (Client, Vec<u8>) {
        loop {
            let mut c = Client::connect(from, self.at).await;
            if let Some(root) = c.mount(Some(0)).await {
                return (c, root);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_device_decides_who_calls_and_its_removal_ends_the_connection() {
    let r = rig().await;
    let at = r.at;
    // Before the node answers nobody gets in.
    assert!(
        Client::connect("127.0.0.2", at)
            .await
            .mount(Some(1001))
            .await
            .is_none()
    );
    assert_eq!(r.stats.snapshot().denied_not_vouched, 1);

    let (mut node, _) = r.whois.accept().await.unwrap();
    let (alice, bob) = (
        device("127.0.0.2", "KA", "alice"),
        device("127.0.0.3", "KB", "bob"),
    );
    send_table(&mut node, 1, &[alice.clone(), bob.clone()]).await;
    let (mut a, _) = r.mounted("127.0.0.2").await;
    let mut b = Client::connect("127.0.0.3", at).await;
    let root = b.mount(Some(1001)).await.unwrap();

    // Whatever a device claims, its files are its person's: root, somebody else, nobody, nothing.
    for (i, claim) in [Some(0), Some(1002), Some(1000), Some(65534), None]
        .into_iter()
        .enumerate()
    {
        let (_, uid, gid) = a.create(&root, &format!("a{i}"), claim).await;
        assert_eq!((uid, gid), (1001, 2001), "claimed {claim:?}");
    }
    let (secret, ..) = a.create(&root, "secret", Some(1001)).await;
    assert_eq!(a.write(&secret, 0, b"mine", 1001).await, Some(0));
    for claim in [1001, 0, 1002] {
        assert_eq!(b.read(&secret, claim).await, ACCES, "bob claimed {claim}");
    }
    assert_eq!(a.read(&secret, 1002).await, 0);
    // A device nobody assigned is refused although its address is in the zone.
    assert!(
        Client::connect("127.0.0.4", at)
            .await
            .mount(Some(1001))
            .await
            .is_none()
    );

    // Alice's device is removed while it writes without a pause; Bob goes on.
    let writing = tokio::spawn(async move {
        let block = vec![7u8; 256 * 1024];
        for n in 0u64.. {
            if a.write(&secret, (n % 64) * 256 * 1024, &block, 1001)
                .await
                .is_none()
            {
                return (n, Instant::now());
            }
        }
        unreachable!()
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!writing.is_finished());
    let removed = Instant::now();
    send_table(&mut node, 2, &[bob]).await;
    let (writes, ended) = tokio::time::timeout(Duration::from_secs(5), writing)
        .await
        .expect("cut off within 5 s")
        .unwrap();
    assert!(writes > 0);
    println!(
        "cut {:?} after the removal, {writes} writes",
        ended - removed
    );
    assert!(
        Client::connect("127.0.0.2", at)
            .await
            .mount(Some(1001))
            .await
            .is_none()
    );
    b.create(&root, "b", Some(1002)).await;

    drop(b);
    r.finish().await;
}

/// A peer that asks for a lot and does not read the answers: they are not its any more once its
/// device is removed, whether or not it has closed its own side.
#[tokio::test(flavor = "multi_thread")]
async fn answers_not_yet_delivered_are_lost_with_the_device() {
    const MIB: u32 = 1024 * 1024;
    for half_close in [false, true] {
        let r = rig().await;
        let (mut node, _) = r.whois.accept().await.unwrap();
        send_table(&mut node, 1, &[device("127.0.0.2", "KA", "alice")]).await;
        let (mut a, root) = r.mounted("127.0.0.2").await;
        let (file, ..) = a.create(&root, "big", None).await;
        let status = a.write(&file, 0, &vec![7; MIB as usize], 0).await;
        assert_eq!(status, Some(0));
        let mut asked = Vec::new();
        for xid in 1000..1016 {
            let mut w = XdrWriter::new();
            w.opaque(&file).u64(0).u32(MIB);
            let call = encode_call(xid, NFS, 3, 6, (0, &[]), &w.finish().unwrap());
            asked.extend(frame(&call).unwrap());
        }
        a.stream.write_all(&asked).await.unwrap();
        if half_close {
            a.stream.shutdown().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        send_table(&mut node, 2, &[]).await;
        tokio::time::sleep(Duration::from_millis(500)).await;

        // What reached this side's own buffer is here; the rest never comes.
        let mut got = Vec::new();
        let end = tokio::time::timeout(Duration::from_secs(2), a.stream.read_to_end(&mut got));
        let end = end.await.expect("the connection is over");
        assert!(
            end.is_err(),
            "half_close {half_close}: {} bytes and an orderly end",
            got.len()
        );
        r.finish().await;
    }
}
