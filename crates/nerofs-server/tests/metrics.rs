// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The health and metrics endpoint over real sockets: a running server whose journal fails, the
//! network gate, hostile requests and shutdown (step 3.0, TM-XT-04, TM-MP-05).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nerofs_core::config::{Config, Protocol};
use nerofs_nfs::record::frame;
use nerofs_nfs::rpc::encode_call;
use nerofs_nfs::xdr::{XdrReader, XdrWriter};
use nerofs_server::{HandlerRegistry, MetricsHandler, Server, ServerOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;

const NAMES: [&str; 4] = ["secretset", "secretshare", "secretfile", "secretzone"];

fn config_text(root: &Path) -> String {
    let r = root.display();
    let [dataset, export, _, zone] = NAMES;
    format!(
        "config_version = 2\n\
         [[zone]]\nname = \"{zone}\"\ntrusted = true\ncidrs = [\"127.0.0.0/8\"]\n\
         [[dataset]]\nname = \"{dataset}\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\nroot_mode = \"0777\"\n\
         [[export]]\nname = \"{export}\"\ndataset = \"{dataset}\"\nzones = [\"{zone}\"]\nrequire_reserved_port = false\n\
         [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"{zone}\"]\n\
         [[listener]]\nname = \"health\"\nprotocol = \"metrics\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"{zone}\"]\n"
    )
}

/// A `nerofs-server` process that cannot grow any file beyond `max_file_kib`.
struct Process {
    child: Child,
    nfs: SocketAddr,
    health: SocketAddr,
    /// The log up to the first listener.
    log: String,
}

impl Process {
    fn start(root: &Path, max_file_kib: u32) -> Self {
        Self::start_with(root, max_file_kib, &config_text(root))
    }

    fn start_with(root: &Path, max_file_kib: u32, text: &str) -> Self {
        let config = root.join("nerofs.toml");
        std::fs::write(&config, text).unwrap();
        // SIGXFSZ is ignored (inherited across exec), so a write beyond the limit fails with EFBIG.
        let mut child = Command::new("bash")
            .arg("-c")
            .arg(format!(
                "trap '' XFSZ; ulimit -f {max_file_kib}; exec \"$0\" serve --config \"$1\""
            ))
            .arg(env!("CARGO_BIN_EXE_nerofs-server"))
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let mut log = String::new();
        let mut address = |listener: &str| {
            let want = format!("listener={listener} ");
            let line = lines
                .by_ref()
                .map_while(Result::ok)
                .inspect(|l| log.extend([l, "\n"]))
                .find(|l| l.contains("listening") && l.contains(&want))
                .expect("the listener line");
            let at = line.split("address=").nth(1).expect("address");
            at.split(' ').next().unwrap().parse().unwrap()
        };
        let (nfs, health) = (address("nfs"), address("health"));
        // Keep draining the log so the server never blocks on a full pipe.
        std::thread::spawn(move || lines.map_while(Result::ok).for_each(drop));
        Self {
            child,
            nfs,
            health,
            log,
        }
    }

    fn get(&self, path: &str) -> (u16, String) {
        let mut s = TcpStream::connect(self.health).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", self.health).unwrap();
        parse(&read_all(&mut s))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_all(s: &mut TcpStream) -> String {
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn parse(response: &str) -> (u16, String) {
    let (head, body) = response.split_once("\r\n\r\n").expect("a response head");
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, body.to_owned())
}

/// One RPC over a blocking socket; returns the results after a `SUCCESS` header.
fn rpc(s: &mut TcpStream, program: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
    let call = encode_call(7, program, 3, procedure, (0, &[]), args);
    s.write_all(&frame(&call).unwrap()).unwrap();
    let mut mark = [0u8; 4];
    s.read_exact(&mut mark).unwrap();
    let mut body = vec![0u8; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
    s.read_exact(&mut body).unwrap();
    assert_eq!(body[20..24], [0; 4], "accept status");
    body.split_off(24)
}

/// MNT, then CREATE of the test file: the file handle.
fn create_file(s: &mut TcpStream) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.string(format!("/{}", NAMES[1]).as_bytes());
    let mounted = rpc(s, 100_005, 1, &w.finish().unwrap());
    let mut r = XdrReader::new(&mounted);
    assert_eq!(r.u32().unwrap(), 0, "MNT");
    let root = r.opaque(64).unwrap().to_vec();

    let mut w = XdrWriter::new();
    w.opaque(&root).string(NAMES[2].as_bytes()).u32(0);
    // sattr3: a mode, nothing else.
    w.u32(1).u32(0o644).u32(0).u32(0).u32(0).u32(0).u32(0);
    let created = rpc(s, 100_003, 8, &w.finish().unwrap());
    let mut r = XdrReader::new(&created);
    assert_eq!(r.u32().unwrap(), 0, "CREATE");
    assert_eq!(r.u32().unwrap(), 1, "a handle follows");
    r.opaque(64).unwrap().to_vec()
}

fn write_half_mebibyte(s: &mut TcpStream, file: &[u8]) -> u32 {
    const COUNT: u32 = 512 * 1024;
    let mut w = XdrWriter::new();
    // FILE_SYNC: the reply waits for the journal.
    w.opaque(file).u64(0).u32(COUNT).u32(2);
    w.opaque(&vec![7u8; COUNT as usize]);
    let reply = rpc(s, 100_003, 7, &w.finish().unwrap());
    XdrReader::new(&reply).u32().unwrap()
}

/// The acceptance criterion of plan step 3A.3: a journal failure is visible without the log.
#[test]
fn a_failed_journal_turns_readiness_and_the_metric_and_leaks_no_name() {
    let dir = tempfile::tempdir().unwrap();
    let server = Process::start(dir.path(), 8 * 1024);
    let id = std::fs::read_to_string(dir.path().join("m/dataset-id")).unwrap();
    let id = id.trim();
    let writable = |v: u8| format!("nerofs_dataset_writable{{dataset=\"{id}\"}} {v}");
    let journal =
        |v: u8| format!("nerofs_dataset_failure{{dataset=\"{id}\",cause=\"journal\"}} {v}");
    let has = |text: &str, line: &str| text.lines().any(|l| l == line);

    assert_eq!(server.get("/healthz"), (200, "ok\n".to_owned()));
    assert_eq!(server.get("/readyz"), (200, "ready\n".to_owned()));
    let (status, before) = server.get("/metrics");
    assert_eq!(status, 200);
    assert!(
        has(&before, &writable(1)) && has(&before, &journal(0)),
        "{before}"
    );

    // Fill the journal segment up to the process's file size limit.
    let mut nfs = TcpStream::connect(server.nfs).unwrap();
    nfs.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let file = create_file(&mut nfs);
    let accepted = (0..64)
        .take_while(|_| write_half_mebibyte(&mut nfs, &file) == 0)
        .count();
    assert!(
        (1..64).contains(&accepted),
        "writes succeed until the limit, then fail: {accepted}"
    );

    let (status, ready) = server.get("/readyz");
    assert_eq!(status, 503);
    assert!(
        ready.starts_with(&format!("dataset {id}: read-only (journal")),
        "{ready}"
    );
    let (status, after) = server.get("/metrics");
    assert_eq!(status, 200);
    assert!(
        has(&after, &writable(0)) && has(&after, &journal(1)),
        "{after}"
    );
    assert_eq!(
        server.get("/healthz").0,
        200,
        "the process itself still answers"
    );

    let root = dir.path().display().to_string();
    for secret in NAMES.into_iter().chain([root.as_str(), "127.0.0.1"]) {
        for text in [&before, &after, &ready] {
            assert!(!text.contains(secret), "{secret} leaked:\n{text}");
        }
    }
}

/// A dataset that did not open is an error in the log, a reason not to be ready and a metric. Only
/// the log names it.
#[test]
fn a_dataset_that_did_not_open_is_loud() {
    // Whatever the umask: a key in a directory that the group can write to is refused.
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let r = dir.path().display().to_string();
    let extra = |name: &str| {
        format!(
            "[[dataset]]\nname = \"{name}\"\njournal_dir = \"{r}/{name}/j\"\n\
             metadata_dir = \"{r}/{name}/m\"\ndata_dir = \"{r}/{name}/d\"\n"
        )
    };
    // The third one is encrypted, and its key holder is refused at the second start.
    let sealed = format!(
        "mode = \"object\"\nencryption = true\nkey_holder = \"disk\"\nlocal_capacity_gib = 1\n\
         [[key_holder]]\nname = \"disk\"\nkind = \"local-file\"\ndir = \"{r}/holder\"\nkek_file = \"{r}/kek\"\n"
    );
    let text = config_text(dir.path())
        + &extra("secretbad")
        + &extra("secretlost")
        + &extra("secretsealed")
        + &sealed;
    nerofs_server::generate_kek_file(&dir.path().join("kek")).unwrap();
    let server = Process::start_with(dir.path(), 64 * 1024, &text);
    assert_eq!(server.get("/readyz"), (200, "ready\n".to_owned()));
    let count = |text: &str, n: u8| {
        let line = format!("nerofs_datasets_not_open {n}");
        assert!(text.lines().any(|l| l == line), "{line}\n{text}");
    };
    count(&server.get("/metrics").1, 0);
    drop(server);

    // One loses its data, the other everything, the identity too.
    let id = std::fs::read_to_string(dir.path().join("secretbad/m/dataset-id")).unwrap();
    let id = id.trim();
    let sealed = std::fs::read_to_string(dir.path().join("secretsealed/m/dataset-id")).unwrap();
    let sealed = sealed.trim();
    std::fs::remove_file(dir.path().join("kek")).unwrap();
    std::fs::remove_dir_all(dir.path().join("secretbad/d")).unwrap();
    std::fs::remove_dir_all(dir.path().join("secretlost")).unwrap();
    std::fs::write(dir.path().join("secretlost"), b"").unwrap();
    let mut server = Process::start_with(dir.path(), 64 * 1024, &text);
    for name in ["secretbad", "secretlost", "secretsealed"] {
        let logged = |l: &str| l.contains("ERROR") && l.contains(name);
        assert!(server.log.lines().any(logged), "{name}: {}", server.log);
    }
    let (status, ready) = server.get("/readyz");
    assert_eq!(status, 503);
    let mut reasons: Vec<_> = ready.lines().map(str::to_owned).collect();
    reasons.sort();
    let mut expected = [
        format!("dataset {id}: not open"),
        format!("dataset {sealed}: not open"),
        "dataset with an unreadable id: not open".to_owned(),
    ];
    expected.sort();
    assert_eq!(reasons, expected);
    let (_, metrics) = server.get("/metrics");
    count(&metrics, 3);
    let line = format!("nerofs_dataset_writable{{dataset=\"{id}\"}} 0");
    assert!(metrics.lines().any(|l| l == line), "{line}\n{metrics}");
    for text in [&ready, &metrics] {
        assert!(!text.contains("secret") && !text.contains(&r), "{text}");
    }
    // The dataset that did open is served.
    create_file(&mut TcpStream::connect(server.nfs).unwrap());

    // With no dataset left the server does not start.
    server.child.kill().unwrap();
    server.child.wait().unwrap();
    drop(server);
    std::fs::remove_dir_all(dir.path().join("d")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_nerofs-server"))
        .args(["serve", "--config"])
        .arg(dir.path().join("nerofs.toml"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
}

/// The endpoint watches the datasets without holding them: after a scrape, and with connections
/// that never finish a request, SIGTERM still closes them cleanly and soon.
#[test]
fn sigterm_closes_the_datasets_despite_scrapes_and_stuck_connections() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Process::start(dir.path(), 64 * 1024);
    assert_eq!(server.get("/metrics").0, 200);
    let _silent = TcpStream::connect(server.health).unwrap();
    let mut partial = TcpStream::connect(server.health).unwrap();
    partial.write_all(b"GET ").unwrap();
    // Connections are accepted in order: once this one is answered, the two above are open.
    assert_eq!(server.get("/readyz").0, 200);
    let begun = Instant::now();
    let kill = Command::new("kill")
        .arg(server.child.id().to_string())
        .status()
        .unwrap();
    assert!(kill.success());
    let status = server.child.wait().unwrap();
    assert_eq!(status.code(), Some(0), "every dataset closed cleanly");
    assert!(
        begun.elapsed() < Duration::from_secs(6),
        "stuck clients delay the close"
    );
}

/// A server with only a metrics listener open to 127.0.0.1 and 127.0.0.2.
struct InProcess {
    address: SocketAddr,
    shutdown: nerofs_server::ShutdownHandle,
    run: tokio::task::JoinHandle<nerofs_server::DrainReport>,
}

async fn start(timeout: Duration) -> InProcess {
    let config = Config::from_toml_str(
        "config_version = 2\n\
         [[zone]]\nname = \"admin\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\", \"127.0.0.2/32\"]\n\
         [[zone]]\nname = \"other\"\ntrusted = true\ncidrs = [\"127.0.0.3/32\"]\n\
         [[listener]]\nname = \"health\"\nprotocol = \"metrics\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"admin\"]\n",
    )
    .unwrap();
    let handler = MetricsHandler::new(Vec::new(), Vec::new()).with_timeout(timeout);
    let mut registry = HandlerRegistry::new();
    registry.register(Protocol::Metrics, Arc::new(handler.clone()));
    let server = Server::start(&config, &registry, ServerOptions::default())
        .await
        .unwrap();
    handler.publish_gate_stats(server.stats());
    InProcess {
        address: server.local_addrs()[0].1,
        shutdown: server.shutdown_handle(),
        run: tokio::spawn(server.run()),
    }
}

impl InProcess {
    /// Sends `request` from `from` and returns everything received until the server closes.
    async fn raw(&self, from: &str, request: &[u8]) -> String {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        let mut s = socket.connect(self.address).await.unwrap();
        // A refused peer may already be reset while it writes or reads.
        let _ = s.write_all(request).await;
        let mut out = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
        let _ = read.expect("the server closes the connection");
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn stop(self) {
        self.shutdown.shutdown();
        assert_eq!(self.run.await.unwrap().aborted, 0);
    }
}

#[tokio::test]
async fn only_bound_zones_reach_the_endpoint_and_refusals_are_counted() {
    let server = start(Duration::from_secs(10)).await;
    let get = b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n";
    assert_eq!(server.raw("127.0.0.3", get).await, "", "zone not bound");
    assert_eq!(server.raw("127.0.0.4", get).await, "", "no zone");
    let (status, text) = parse(&server.raw("127.0.0.2", get).await);
    assert_eq!(status, 200);
    for line in [
        "nerofs_connections_accepted_total 3",
        "nerofs_connections_served_total 1",
        "nerofs_connections_refused_total{reason=\"unknown_zone\"} 1",
        "nerofs_connections_refused_total{reason=\"zone_not_allowed\"} 1",
        "nerofs_connections_refused_total{reason=\"connection_limit\"} 0",
    ] {
        assert!(text.lines().any(|l| l == line), "{line}\n{text}");
    }
    assert!(text.ends_with("# EOF\n"));
    server.stop().await;
}

#[tokio::test]
async fn hostile_requests_get_one_bounded_answer() {
    let server = start(Duration::from_secs(10)).await;
    let huge = format!(
        "GET /metrics HTTP/1.1\r\nX: {}\r\n\r\n",
        "a".repeat(100_000)
    );
    for bad in [
        &b"\x16\x03\x01\x00\xff\x00\x00\r\n\r\n"[..],
        huge.as_bytes(),
    ] {
        let answer = server.raw("127.0.0.1", bad).await;
        assert!(!answer.contains("nerofs_"), "{answer}");
    }
    // Pipelined: only the first request is answered, then the connection closes.
    let pipelined = b"GET /healthz HTTP/1.1\r\n\r\nGET /metrics HTTP/1.1\r\n\r\n";
    let answer = server.raw("127.0.0.1", pipelined).await;
    assert_eq!(parse(&answer), (200, "ok\n".to_owned()));
    // Smuggled in an ambiguous body: never answered as a request of its own.
    let smuggled = b"GET /healthz HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /metrics HTTP/1.1\r\n\r\n";
    let answer = server.raw("127.0.0.1", smuggled).await;
    assert!(answer.matches("HTTP/1.1 ").count() <= 1, "{answer}");
    assert!(!answer.contains("nerofs_"), "{answer}");
    let rebinding = b"GET /metrics HTTP/1.1\r\nHost: attacker.example\r\n\r\n";
    assert_eq!(parse(&server.raw("127.0.0.1", rebinding).await).0, 421);
    let head = server
        .raw("127.0.0.1", b"HEAD /metrics HTTP/1.1\r\n\r\n")
        .await;
    assert!(
        head.starts_with("HTTP/1.1 200") && head.ends_with("\r\n\r\n"),
        "{head}"
    );
    server.stop().await;
}

/// The idle timeout of the listener restarts with every byte; the exchange deadline does not.
#[tokio::test]
async fn a_slow_request_is_cut_at_the_deadline() {
    let server = start(Duration::from_millis(400)).await;
    let mut s = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    let begun = Instant::now();
    loop {
        if s.write_all(b"G").await.is_err() {
            break;
        }
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_millis(50), s.read(&mut byte)).await;
        if matches!(read, Ok(Ok(0) | Err(_))) {
            break;
        }
        assert!(begun.elapsed() < Duration::from_secs(8), "never cut");
    }
    assert!(begun.elapsed() >= Duration::from_millis(350));
    server.stop().await;
}
