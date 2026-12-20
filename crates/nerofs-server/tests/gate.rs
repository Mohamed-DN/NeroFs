// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Network gate and lifecycle tests with a counting test handler (WP-MB1, ADR-0008 tests 1-3,
//! TM-NW-01..03, TM-MP-02). The handler exists only here: the production binary registers none.
//!
//! Peers "come from" zones through the Linux loopback range: the client socket binds
//! `127.0.0.2`, `127.0.0.3`, ... and connects to a listener on `127.0.0.1` (R-MB1-19).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::future::pending;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nerofs_core::ErrorKind;
use nerofs_core::config::{Config, Protocol};
use nerofs_server::{
    AcceptedConnection, GateStats, HandlerFuture, HandlerRegistry, ProtocolHandler, Server,
    ServerOptions, ShutdownHandle,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinHandle;

#[derive(Clone, Copy)]
enum Mode {
    /// Read until the peer closes or an error occurs.
    ReadAll,
    /// Like `ReadAll`, but mark the connection authenticated after the first byte.
    AuthAfterFirstByte,
    /// Wait for shutdown, say goodbye, return.
    WaitForShutdown,
    /// Never return and never look at shutdown.
    IgnoreShutdown,
    /// Write until the write fails (the peer never reads).
    WriteForever,
    /// Read, and read again after the first error (is the timeout sticky?).
    ReadTwice,
}

/// What the test handler observed: parser entries and bytes read (R-MB1-8).
struct State {
    mode: Mode,
    entries: AtomicUsize,
    bytes: AtomicUsize,
    active: AtomicUsize,
    errors: Mutex<Vec<io::ErrorKind>>,
    zones: Mutex<Vec<String>>,
}

/// The test handler; the production binary registers none.
struct Counting(Arc<State>);

impl Counting {
    fn new(mode: Mode) -> (Self, Arc<State>) {
        let state = Arc::new(State {
            mode,
            entries: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            errors: Mutex::new(Vec::new()),
            zones: Mutex::new(Vec::new()),
        });
        (Self(Arc::clone(&state)), state)
    }
}

impl State {
    fn entries(&self) -> usize {
        self.entries.load(Ordering::SeqCst)
    }

    fn bytes(&self) -> usize {
        self.bytes.load(Ordering::SeqCst)
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    fn errors(&self) -> Vec<io::ErrorKind> {
        self.errors.lock().unwrap().clone()
    }
}

impl ProtocolHandler for Counting {
    fn serve(&self, mut conn: AcceptedConnection) -> HandlerFuture {
        let st = Arc::clone(&self.0);
        Box::pin(async move {
            st.entries.fetch_add(1, Ordering::SeqCst);
            st.active.fetch_add(1, Ordering::SeqCst);
            st.zones.lock().unwrap().push(conn.zone.name.to_string());
            match st.mode {
                Mode::ReadAll | Mode::AuthAfterFirstByte => {
                    let mut buf = [0u8; 1024];
                    loop {
                        match conn.stream.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                st.bytes.fetch_add(n, Ordering::SeqCst);
                                if matches!(st.mode, Mode::AuthAfterFirstByte) {
                                    conn.stream.mark_authenticated();
                                }
                            }
                            Err(e) => {
                                st.errors.lock().unwrap().push(e.kind());
                                break;
                            }
                        }
                    }
                }
                Mode::WaitForShutdown => {
                    conn.shutdown_requested().await;
                    let _ = conn.stream.write_all(b"bye").await;
                    let _ = conn.stream.shutdown().await;
                }
                Mode::IgnoreShutdown => pending::<()>().await,
                Mode::WriteForever => {
                    let chunk = [0u8; 65536];
                    loop {
                        match conn.stream.write_all(&chunk).await {
                            Ok(()) => {
                                st.bytes.fetch_add(chunk.len(), Ordering::SeqCst);
                            }
                            Err(e) => {
                                st.errors.lock().unwrap().push(e.kind());
                                break;
                            }
                        }
                    }
                }
                Mode::ReadTwice => {
                    let mut buf = [0u8; 16];
                    for _ in 0..2 {
                        match conn.stream.read(&mut buf).await {
                            Err(e) => st.errors.lock().unwrap().push(e.kind()),
                            Ok(n) => {
                                st.bytes.fetch_add(n, Ordering::SeqCst);
                            }
                        }
                    }
                }
            }
            st.active.fetch_sub(1, Ordering::SeqCst);
        })
    }
}

/// A running server on one listener (`127.0.0.1`, ephemeral port).
struct Running {
    addr: SocketAddr,
    stats: Arc<GateStats>,
    handle: ShutdownHandle,
    task: JoinHandle<nerofs_server::DrainReport>,
}

const ZONES: &str = "\
config_version = 2

[[zone]]
name = \"lan\"
trusted = true
cidrs = [\"127.0.0.2/32\", \"127.0.0.6/32\", \"127.0.0.7/32\"]

[[zone]]
name = \"guest\"
cidrs = [\"127.0.0.3/32\"]

[[zone]]
name = \"other\"
trusted = true
cidrs = [\"127.0.0.5/32\"]
";

fn config_with(listener_extra: &str) -> Config {
    let text = format!(
        "{ZONES}\n[[listener]]\nname = \"nfs-lan\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n{listener_extra}"
    );
    Config::from_toml_str(&text).unwrap()
}

async fn prepare(config: &Config, mode: Mode, options: ServerOptions) -> (Server, Arc<State>) {
    let (handler, state) = Counting::new(mode);
    let mut registry = HandlerRegistry::new();
    registry.register(Protocol::Nfs, Arc::new(handler));
    let server = Server::start(config, &registry, options).await.unwrap();
    (server, state)
}

async fn start(config: &Config, mode: Mode, options: ServerOptions) -> (Running, Arc<State>) {
    let (server, state) = prepare(config, mode, options).await;
    let addr = server.local_addrs()[0].1;
    let running = Running {
        addr,
        stats: server.stats(),
        handle: server.shutdown_handle(),
        task: tokio::spawn(server.run()),
    };
    (running, state)
}

async fn connect_from(src: &str, to: SocketAddr) -> io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(src.parse().unwrap(), 0))?;
    socket.connect(to).await
}

/// Polls `cond` for up to 5 seconds.
async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "timed out: {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The server closed the connection: EOF or a reset, never data.
async fn assert_closed(client: &mut TcpStream) {
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .expect("the server did not close the connection");
    match read {
        Ok(0) => {}
        Ok(n) => assert_eq!(n, 0, "the server wrote data to a denied peer"),
        Err(e) => assert!(
            matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ),
            "{e}"
        ),
    }
}

#[tokio::test]
async fn unbound_and_unknown_zones_are_closed_with_zero_protocol_bytes_parsed() {
    let (srv, state) = start(&config_with(""), Mode::ReadAll, ServerOptions::default()).await;
    let payload = [0xABu8; 64];

    // guest: untrusted and not bound; other: trusted but not bound; .4: no rule matches.
    for src in ["127.0.0.3", "127.0.0.5", "127.0.0.4"] {
        let mut client = connect_from(src, srv.addr).await.unwrap();
        // The client sends before the server could have said anything.
        let _ = client.write_all(&payload).await;
        assert_closed(&mut client).await;
    }
    eventually("three denials counted", || {
        srv.stats.snapshot().accepted == 3
    })
    .await;
    // Give a hypothetical late handler call time to show up.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let s = srv.stats.snapshot();
    assert_eq!((s.denied_unknown, s.denied_unbound), (1, 2), "{s:?}");
    assert_eq!((s.handled, s.limited), (0, 0), "{s:?}");
    assert_eq!(state.entries(), 0, "a parser was entered for a denied peer");
    assert_eq!(state.bytes(), 0, "bytes were read from a denied peer");

    // Positive control: the same bytes from the bound zone do reach the handler, so the
    // counters above are known to work.
    let mut ok = connect_from("127.0.0.2", srv.addr).await.unwrap();
    ok.write_all(&payload).await.unwrap();
    eventually("bound peer reaches the parser", || state.bytes() == 64).await;
    assert_eq!(state.entries(), 1);
    assert_eq!(state.zones.lock().unwrap().as_slice(), ["lan"]);
    assert_eq!(srv.stats.snapshot().handled, 1);
    drop(ok);
    srv.handle.shutdown();
    assert_eq!(srv.task.await.unwrap().aborted, 0);
}

#[tokio::test]
async fn an_ipv4_peer_on_a_dual_stack_listener_is_classified_as_ipv4() {
    // A listener on :: sees 127.0.0.2 as ::ffff:127.0.0.2 when v6only is off; the gate must
    // still put it in `lan`. Skipped where the host has no IPv6 loopback.
    let mut text = ZONES.to_owned();
    text.push_str("\n[[listener]]\nname = \"nfs-dual\"\nprotocol = \"nfs\"\naddress = \"::\"\nport = 0\nzones = [\"lan\"]\n");
    let config = Config::from_toml_str(&text).unwrap();
    let (handler, state) = Counting::new(Mode::ReadAll);
    let mut registry = HandlerRegistry::new();
    registry.register(Protocol::Nfs, Arc::new(handler));
    let Ok(server) = Server::start(&config, &registry, ServerOptions::default()).await else {
        assert!(
            std::env::var_os("NEROFS_REQUIRE_IPV6").is_none(),
            "NEROFS_REQUIRE_IPV6 is set but a listener on :: cannot start"
        );
        eprintln!(
            "SKIPPED dual-stack test: no listener on :: (set NEROFS_REQUIRE_IPV6 to fail instead)"
        );
        return;
    };
    let port = server.local_addrs()[0].1.port();
    let handle = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    let target = SocketAddr::from(([127, 0, 0, 1], port));
    match connect_from("127.0.0.2", target).await {
        Ok(mut c) => {
            c.write_all(b"x").await.unwrap();
            eventually("dual-stack peer served", || state.entries() == 1).await;
            assert_eq!(state.zones.lock().unwrap().as_slice(), ["lan"]);
        }
        Err(e) => {
            assert!(
                std::env::var_os("NEROFS_REQUIRE_IPV6").is_none(),
                "NEROFS_REQUIRE_IPV6 is set but the connect failed: {e}"
            );
            eprintln!("SKIPPED dual-stack test: connect failed ({e})");
        }
    }
    handle.shutdown();
    task.await.unwrap();
}

#[tokio::test]
async fn the_default_configuration_opens_no_listener() {
    let registry = HandlerRegistry::new();
    let server = Server::start(&Config::default(), &registry, ServerOptions::default())
        .await
        .unwrap();
    assert!(server.local_addrs().is_empty());
    let handle = server.shutdown_handle();
    handle.shutdown();
    assert_eq!(server.run().await.aborted, 0);
}

#[tokio::test]
async fn a_listener_without_a_bound_zone_does_not_start() {
    let registry = {
        let (handler, _) = Counting::new(Mode::ReadAll);
        let mut r = HandlerRegistry::new();
        r.register(Protocol::Nfs, Arc::new(handler));
        r
    };
    // The decoder refuses it already (config check) ...
    let text = format!(
        "{ZONES}\n[[listener]]\nname = \"a\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = []\n"
    );
    assert!(Config::from_toml_str(&text).is_err());
    // ... and so does the server when the config was edited after decoding.
    let mut config = config_with("");
    config.listeners[0].zones.clear();
    let err = Server::start(&config, &registry, ServerOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    assert!(err.to_string().contains("no zones"), "{err}");
    // An NFS listener bound to an untrusted zone, likewise.
    let mut config = config_with("");
    config.listeners[0].zones = vec!["guest".to_owned()];
    let err = Server::start(&config, &registry, ServerOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    assert!(err.to_string().contains("not marked trusted"), "{err}");
}

#[tokio::test]
async fn a_listener_without_a_handler_does_not_start() {
    let err = Server::start(
        &config_with(""),
        &HandlerRegistry::new(),
        ServerOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert!(
        err.to_string().contains("no handler for protocol nfs"),
        "{err}"
    );
}

#[tokio::test]
async fn a_failed_bind_leaves_no_listener_open() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    // A free port for `first`, found by binding and releasing one.
    let first_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let text = format!(
        "{ZONES}\n[[listener]]\nname = \"first\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = {first_port}\nzones = [\"lan\"]\n\n[[listener]]\nname = \"second\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = {port}\nzones = [\"lan\"]\n"
    );
    let config = Config::from_toml_str(&text).unwrap();
    let (handler, _) = Counting::new(Mode::ReadAll);
    let mut registry = HandlerRegistry::new();
    registry.register(Protocol::Nfs, Arc::new(handler));
    let err = Server::start(&config, &registry, ServerOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Io);
    assert!(err.to_string().contains("\"second\""), "{err}");
    // `first` was bound before `second` failed, and is closed again.
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", first_port)).is_err(),
        "the first listener stayed open after the failed start"
    );
}

#[tokio::test]
async fn connection_limits_close_the_excess_connection() {
    let config = config_with("max_connections = 3\nmax_connections_per_peer = 2\n");
    let (srv, state) = start(&config, Mode::ReadAll, ServerOptions::default()).await;

    let a1 = connect_from("127.0.0.2", srv.addr).await.unwrap();
    let a2 = connect_from("127.0.0.2", srv.addr).await.unwrap();
    eventually("two served", || state.active() == 2).await;
    // Third from the same peer: over the per-peer limit.
    let mut a3 = connect_from("127.0.0.2", srv.addr).await.unwrap();
    assert_closed(&mut a3).await;
    assert_eq!(srv.stats.snapshot().limited, 1);

    // Another peer fits (total 3) ...
    let b1 = connect_from("127.0.0.6", srv.addr).await.unwrap();
    eventually("third served", || state.active() == 3).await;
    // ... the next one hits the listener limit.
    let mut c1 = connect_from("127.0.0.7", srv.addr).await.unwrap();
    assert_closed(&mut c1).await;
    assert_eq!(srv.stats.snapshot().limited, 2);
    assert_eq!(
        state.entries(),
        3,
        "a limited connection reached the handler"
    );

    // A slot is freed when a connection ends.
    drop(a1);
    eventually("slot released", || state.active() == 2).await;
    let mut c2 = connect_from("127.0.0.7", srv.addr).await.unwrap();
    c2.write_all(b"hi").await.unwrap();
    eventually("served again", || state.entries() == 4).await;
    drop((a2, b1, c2));
    srv.handle.shutdown();
    srv.task.await.unwrap();
}

#[tokio::test]
async fn a_silent_connection_is_closed_after_the_pre_auth_idle_timeout() {
    let config = config_with("pre_auth_idle_timeout_secs = 1\n");
    let (srv, state) = start(&config, Mode::ReadAll, ServerOptions::default()).await;
    let t0 = Instant::now();
    let mut client = connect_from("127.0.0.2", srv.addr).await.unwrap();
    eventually("idle timeout", || !state.errors().is_empty()).await;
    assert!(
        t0.elapsed() >= Duration::from_millis(900),
        "{:?}",
        t0.elapsed()
    );
    assert_eq!(state.errors(), [io::ErrorKind::TimedOut]);
    // The handler returned, so the stream was dropped and the client sees the close.
    assert_closed(&mut client).await;
    srv.handle.shutdown();
    srv.task.await.unwrap();
}

#[tokio::test]
async fn authentication_ends_the_idle_timeout() {
    let config = config_with("pre_auth_idle_timeout_secs = 1\n");
    let (srv, state) = start(&config, Mode::AuthAfterFirstByte, ServerOptions::default()).await;
    let mut client = connect_from("127.0.0.2", srv.addr).await.unwrap();
    client.write_all(b"a").await.unwrap();
    eventually("first byte", || state.bytes() == 1).await;
    // Silent for twice the timeout: no timeout once authenticated.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert!(state.errors().is_empty(), "{:?}", state.errors());
    assert_eq!(state.active(), 1);
    client.write_all(b"b").await.unwrap();
    eventually("second byte", || state.bytes() == 2).await;
    drop(client);
    eventually("closed by the peer", || state.active() == 0).await;
    assert!(state.errors().is_empty());
    srv.handle.shutdown();
    srv.task.await.unwrap();
}

#[tokio::test]
async fn shutdown_stops_accepting_and_drains_in_flight_connections() {
    let (srv, state) = start(
        &config_with(""),
        Mode::WaitForShutdown,
        ServerOptions::default(),
    )
    .await;
    let mut client = connect_from("127.0.0.2", srv.addr).await.unwrap();
    eventually("served", || state.active() == 1).await;

    srv.handle.shutdown();
    // The in-flight connection is told, finishes and gets its answer ...
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"bye");
    // ... and run() returns without aborting anything.
    let report = tokio::time::timeout(Duration::from_secs(5), srv.task)
        .await
        .expect("run() did not return")
        .unwrap();
    assert_eq!(report.aborted, 0);
    // Nothing is accepted any more: the listening socket is closed.
    let refused = connect_from("127.0.0.2", srv.addr).await;
    assert!(
        refused.is_err(),
        "the listener still accepts after shutdown"
    );
}

#[tokio::test]
async fn a_handler_that_ignores_shutdown_is_aborted_after_the_drain_timeout() {
    let options = ServerOptions::default().with_drain_timeout(Duration::from_millis(200));
    let (srv, state) = start(&config_with(""), Mode::IgnoreShutdown, options).await;
    let mut client = connect_from("127.0.0.2", srv.addr).await.unwrap();
    eventually("served", || state.active() == 1).await;
    let t0 = Instant::now();
    srv.handle.shutdown();
    let report = tokio::time::timeout(Duration::from_secs(5), srv.task)
        .await
        .expect("run() did not return")
        .unwrap();
    assert_eq!(report.aborted, 1);
    assert!(
        t0.elapsed() >= Duration::from_millis(190),
        "{:?}",
        t0.elapsed()
    );
    assert_closed(&mut client).await;
}

#[tokio::test]
async fn data_resets_the_timer_while_unauthenticated() {
    let config = config_with("pre_auth_idle_timeout_secs = 1\n");
    let (srv, state) = start(&config, Mode::ReadAll, ServerOptions::default()).await;
    let mut client = connect_from("127.0.0.2", srv.addr).await.unwrap();
    // One byte every 600 ms for 3 s: never silent for the full second.
    for _ in 0..5 {
        client.write_all(b"x").await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    assert!(state.errors().is_empty(), "{:?}", state.errors());
    assert_eq!(state.bytes(), 5);
    assert_eq!(state.active(), 1);
    // ... and then silence does time out.
    eventually("idle after the last byte", || !state.errors().is_empty()).await;
    assert_eq!(state.errors(), [io::ErrorKind::TimedOut]);
    srv.handle.shutdown();
    srv.task.await.unwrap();
}

#[tokio::test]
async fn the_idle_timeout_is_sticky() {
    let config = config_with("pre_auth_idle_timeout_secs = 1\n");
    let (srv, state) = start(&config, Mode::ReadTwice, ServerOptions::default()).await;
    let t0 = Instant::now();
    let _client = connect_from("127.0.0.2", srv.addr).await.unwrap();
    eventually("both reads failed", || state.errors().len() == 2).await;
    assert_eq!(
        state.errors(),
        [io::ErrorKind::TimedOut, io::ErrorKind::TimedOut]
    );
    // The second read failed at once; a fresh window would have taken another second.
    assert!(
        t0.elapsed() < Duration::from_millis(1700),
        "{:?}",
        t0.elapsed()
    );
    srv.handle.shutdown();
    srv.task.await.unwrap();
}

#[tokio::test]
async fn a_peer_that_never_reads_is_closed_by_the_pre_auth_timeout() {
    let config = config_with("pre_auth_idle_timeout_secs = 1\n");
    let (srv, state) = start(&config, Mode::WriteForever, ServerOptions::default()).await;
    // The client connects and never reads: its receive window fills up.
    let _client = connect_from("127.0.0.2", srv.addr).await.unwrap();
    eventually("write timeout", || !state.errors().is_empty()).await;
    assert_eq!(state.errors(), [io::ErrorKind::TimedOut]);
    assert!(state.bytes() > 0, "the handler never managed a write");
    eventually("slot released", || state.active() == 0).await;
    srv.handle.shutdown();
    srv.task.await.unwrap();
}

#[tokio::test]
async fn denied_peers_are_reset_without_being_read() {
    // The data is in the kernel's receive buffer before the server accepts anything. Closing a
    // socket with unread data sends a reset; had anything read it (a header sniff, a peek), the
    // close would be a clean FIN. So a reset proves the server read nothing (M-7).
    let (server, state) = prepare(&config_with(""), Mode::ReadAll, ServerOptions::default()).await;
    let addr = server.local_addrs()[0].1;
    let stats = server.stats();
    let handle = server.shutdown_handle();
    let mut clients = Vec::new();
    for src in ["127.0.0.3", "127.0.0.5", "127.0.0.4"] {
        let mut c = connect_from(src, addr).await.unwrap();
        c.write_all(&[0xCD; 64]).await.unwrap();
        clients.push(c);
    }
    let task = tokio::spawn(server.run());
    for c in &mut clients {
        let mut buf = [0u8; 8];
        let r = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf))
            .await
            .expect("not closed");
        assert_eq!(
            r.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset,
            "a denied peer's data was consumed (clean close instead of reset)"
        );
    }
    assert_eq!(state.entries(), 0);
    assert_eq!(
        stats.snapshot().denied_unknown + stats.snapshot().denied_unbound,
        3
    );
    handle.shutdown();
    task.await.unwrap();
}

#[tokio::test]
async fn start_refuses_an_edited_config_with_an_unknown_or_ambiguous_zone() {
    let (handler, _) = Counting::new(Mode::ReadAll);
    let mut registry = HandlerRegistry::new();
    registry.register(Protocol::Nfs, Arc::new(handler));
    let mut config = config_with("");
    config.listeners[0].zones.push("lna".to_owned());
    let err = Server::start(&config, &registry, ServerOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    assert!(err.to_string().contains("unknown zone \"lna\""), "{err}");

    let mut config = config_with("");
    let lan = config.zones[0].cidrs.clone();
    config.zones[1].cidrs = lan;
    let err = Server::start(&config, &registry, ServerOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    assert!(err.to_string().contains("ambiguous"), "{err}");
}
