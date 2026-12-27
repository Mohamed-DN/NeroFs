// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NFS over TLS (RFC 9289) end to end: real sockets, a real dataset and a client written here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::config::Config;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_nfs::record::frame;
use nerofs_nfs::rpc::{encode_auth_sys, encode_call};
use nerofs_nfs::xdr::{XdrReader, XdrWriter};
use nerofs_server::{
    HandlerRegistry, NfsStack, Server, ServerOptions, ShutdownHandle, check_datasets,
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const NFS: u32 = 100_003;
const MOUNT: u32 = 100_005;
const AUTH_TLS: u32 = 7;
/// `MSG_DENIED`, `AUTH_ERROR` and the reason.
const BADCRED: [u32; 3] = [1, 1, 1];
const TOOWEAK: [u32; 3] = [1, 1, 5];

type Ca = CertifiedIssuer<'static, KeyPair>;

fn ca() -> Ca {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// A certificate for `name` and its key, both as PEM.
fn issue(ca: &Ca, name: &str) -> (String, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec![name.to_owned()]).unwrap();
    (params.signed_by(&key, ca).unwrap().pem(), key)
}

fn write_private(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn write_server(dir: &Path, ca: &Ca) {
    let (cert, key) = issue(ca, "nas.test");
    write_private(&dir.join("cert.pem"), &cert);
    write_private(&dir.join("key.pem"), &key.serialize_pem());
}

fn config(dir: &Path, more: &str) -> Config {
    let r = dir.display();
    Config::from_toml_str(&format!(
        "config_version = 2\n\
         [[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n\
         [[dataset]]\nname = \"tank\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n\
         [[export]]\nrequire_reserved_port = false\nname = \"proj\"\ndataset = \"tank\"\npath = \"/proj\"\nzones = [\"lan\"]\n\
         [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\nzones = [\"lan\"]\n\
         [listener.tls]\ncert_file = \"{r}/cert.pem\"\nkey_file = \"{r}/key.pem\"\n{more}"
    ))
    .unwrap()
}

struct Running {
    stack: NfsStack,
    registry: HandlerRegistry,
    shutdown: ShutdownHandle,
    run: tokio::task::JoinHandle<nerofs_server::DrainReport>,
    addr: SocketAddr,
    _dir: tempfile::TempDir,
}

async fn start(ca: &Ca, more: &str) -> Running {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    write_server(dir.path(), ca);
    write_private(&dir.path().join("ca.pem"), &ca.pem());
    let more = more.replace("DIR", dir.path().to_str().unwrap());
    let config = config(dir.path(), &more);
    check_datasets(&config).unwrap();
    let stack = NfsStack::open(&config).unwrap();
    let vfs = stack.dataset("tank").unwrap().vfs().unwrap();
    vfs.mkdir(&Principal::root(), InodeId::ROOT, b"proj", 0o777)
        .unwrap();
    let mut registry = HandlerRegistry::new();
    stack.register(&mut registry);
    let server = Server::start(&config, &registry, ServerOptions::default())
        .await
        .unwrap();
    let addr = server.local_addrs()[0].1;
    let shutdown = server.shutdown_handle();
    let run = tokio::spawn(server.run());
    Running {
        stack,
        registry,
        shutdown,
        run,
        addr,
        _dir: dir,
    }
}

impl Running {
    async fn stop(self) {
        self.shutdown.shutdown();
        assert_eq!(self.run.await.unwrap().aborted, 0);
        drop(self.registry);
        self.stack.close().unwrap();
    }

    async fn plain(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }

    /// What a client does: the probe, the answer `STARTTLS`, the handshake, a first call.
    async fn tls(&self, client: ClientConfig) -> std::io::Result<TlsStream<TcpStream>> {
        let mut stream = self.plain().await;
        let reply = call(&mut stream, NFS, 0, (AUTH_TLS, &[]), &[]).await?;
        let mut want = Vec::new();
        // Accepted, verifier AUTH_NONE with the 8 bytes, SUCCESS.
        want.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8]);
        want.extend(b"STARTTLS\0\0\0\0");
        assert_eq!(reply, want);
        let name = ServerName::try_from("nas.test").unwrap();
        let mut stream = TlsConnector::from(Arc::new(client))
            .connect(name, stream)
            .await?;
        // With TLS 1.3 the server's "no" to a client certificate comes after the client's handshake.
        call(&mut stream, NFS, 0, (0, &[]), &[]).await?;
        Ok(stream)
    }
}

fn client(ca: &Ca, own: Option<(String, KeyPair)>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match own {
        None => builder.with_no_client_auth(),
        Some((cert, key)) => {
            use rustls::pki_types::pem::PemObject;
            let cert = rustls::pki_types::CertificateDer::from_pem_slice(cert.as_bytes()).unwrap();
            let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
            builder.with_client_auth_cert(vec![cert], key).unwrap()
        }
    };
    config.alpn_protocols = vec![b"sunrpc".to_vec()];
    config
}

/// Sends one call; returns the reply behind transaction id and message type.
async fn call<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    program: u32,
    procedure: u32,
    cred: (u32, &[u8]),
    args: &[u8],
) -> std::io::Result<Vec<u8>> {
    let record = encode_call(7, program, 3, procedure, cred, args);
    stream.write_all(&frame(&record).unwrap()).await?;
    stream.flush().await?;
    let mut mark = [0u8; 4];
    stream.read_exact(&mut mark).await?;
    let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(mark) & 0x7fff_ffff).unwrap()];
    stream.read_exact(&mut body).await?;
    assert_eq!(body[..8], [0, 0, 0, 7, 0, 0, 0, 1]);
    Ok(body.split_off(8))
}

fn words(reply: &[u8]) -> Vec<u32> {
    reply
        .chunks(4)
        .map(|w| u32::from_be_bytes(w.try_into().unwrap()))
        .collect()
}

/// A call as an ordinary user; the results of an accepted one.
async fn user<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    program: u32,
    procedure: u32,
    args: XdrWriter,
) -> Vec<u8> {
    let sys = encode_auth_sys(1, b"client", 1000, 1000, &[]);
    let args = args.finish().unwrap();
    let reply = call(stream, program, procedure, (1, &sys), &args)
        .await
        .unwrap();
    assert_eq!(reply[..16], [0; 16], "accepted with SUCCESS");
    reply[16..].to_vec()
}

async fn mount<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut args = XdrWriter::new();
    args.string(b"/proj");
    let reply = user(stream, MOUNT, 1, args).await;
    let mut r = XdrReader::new(&reply);
    assert_eq!(r.u32().unwrap(), 0, "MNT3_OK");
    r.opaque(64).unwrap().to_vec()
}

/// GETATTR of `handle`, as arguments.
fn of(handle: &[u8]) -> XdrWriter {
    let mut args = XdrWriter::new();
    args.opaque(handle);
    args
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_goes_through_tls_and_clear_text_gets_no_further_than_mount() {
    let ca = ca();
    let running = start(&ca, "").await;

    // In clear text: NULL and MOUNT, as clients of NFSv3 do them, and no file operation.
    let mut plain = running.plain().await;
    call(&mut plain, NFS, 0, (0, &[]), &[]).await.unwrap();
    let handle = mount(&mut plain).await;
    let sys = encode_auth_sys(1, b"client", 1000, 1000, &[]);
    let args = of(&handle).finish().unwrap();
    for procedure in 1..=22 {
        let reply = call(&mut plain, NFS, procedure, (1, &sys), &args).await;
        assert_eq!(words(&reply.unwrap()), TOOWEAK, "procedure {procedure}");
    }
    // Too late for the probe: the connection stays what it is.
    let reply = call(&mut plain, NFS, 0, (AUTH_TLS, &[]), &[]).await;
    assert_eq!(words(&reply.unwrap()), BADCRED);

    let mut tls = running.tls(client(&ca, None)).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"sunrpc"[..]));
    let reply = call(&mut tls, NFS, 0, (AUTH_TLS, &[]), &[]).await;
    assert_eq!(words(&reply.unwrap()), BADCRED, "no TLS inside TLS");
    assert_eq!(mount(&mut tls).await, handle);

    // CREATE (unchecked, no attributes), 1 MiB there and back.
    let mut args = of(&handle);
    args.string(b"f").u32(0);
    args.bool(false)
        .bool(false)
        .bool(false)
        .bool(false)
        .u32(0)
        .u32(0);
    let reply = user(&mut tls, NFS, 8, args).await;
    let mut r = XdrReader::new(&reply);
    assert_eq!((r.u32().unwrap(), r.bool().unwrap()), (0, true));
    let file = r.opaque(64).unwrap().to_vec();
    let data: Vec<u8> = (0..1u32 << 18)
        .flat_map(|n| (n * 7).to_be_bytes())
        .collect();
    let mut args = of(&file);
    args.u64(0).u32(1 << 20).u32(2).opaque(&data);
    assert_eq!(user(&mut tls, NFS, 7, args).await[..4], [0; 4]);
    let mut args = of(&file);
    args.u64(0).u32(1 << 20);
    let reply = user(&mut tls, NFS, 6, args).await;
    assert_eq!(reply[..4], [0; 4]);
    assert!(reply.ends_with(&data));

    // The server ends open sessions of both kinds when it stops.
    running.stop().await;
    assert_eq!(tls.read(&mut [0; 1]).await.unwrap_or(0), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn both_kinds_are_served_if_tls_is_not_required() {
    let ca = ca();
    let running = start(&ca, "required = false\n").await;
    let mut plain = running.plain().await;
    let handle = mount(&mut plain).await;
    assert_eq!(user(&mut plain, NFS, 1, of(&handle)).await[..4], [0; 4]);
    let mut tls = running.tls(client(&ca, None)).await.unwrap();
    assert_eq!(user(&mut tls, NFS, 1, of(&handle)).await[..4], [0; 4]);
    drop((plain, tls));
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_clients_with_a_certificate_of_the_ca_come_in_if_it_is_set() {
    let (ca, other) = (ca(), ca());
    let running = start(&ca, "client_ca_file = \"DIR/ca.pem\"\n").await;
    let own = issue(&ca, "laptop.test");
    let mut tls = running.tls(client(&ca, Some(own))).await.unwrap();
    let handle = mount(&mut tls).await;
    assert_eq!(user(&mut tls, NFS, 1, of(&handle)).await[..4], [0; 4]);
    drop(tls);
    for own in [None, Some(issue(&other, "laptop.test"))] {
        let shown = own.is_some();
        let refused = running.tls(client(&ca, own)).await;
        assert!(refused.is_err(), "a certificate of another CA: {shown}");
    }
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handshake_for_another_protocol_is_not_served() {
    let ca = ca();
    let running = start(&ca, "").await;
    let mut config = client(&ca, None);
    config.alpn_protocols = vec![b"h2".to_vec()];
    assert!(running.tls(config).await.is_err());
    // The client of Linux names none.
    let mut config = client(&ca, None);
    config.alpn_protocols.clear();
    let mut tls = running.tls(config).await.unwrap();
    let handle = mount(&mut tls).await;
    assert_eq!(user(&mut tls, NFS, 1, of(&handle)).await[..4], [0; 4]);
    drop(tls);
    // Clear text where the handshake should be.
    let mut stream = running.plain().await;
    call(&mut stream, NFS, 0, (AUTH_TLS, &[]), &[])
        .await
        .unwrap();
    let null = frame(&encode_call(8, NFS, 3, 0, (0, &[]), &[])).unwrap();
    stream.write_all(&null).await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut rest));
    let _ = read.await.expect("the server closes the connection");
    assert!(
        rest.len() < 28,
        "at most an alert of TLS, no reply: {rest:02x?}"
    );
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn files_that_do_not_fit_stop_the_start_and_the_check() {
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = config(dir.path(), "");
    let fails = |why: &str| {
        for e in [
            check_datasets(&config).unwrap_err().to_string(),
            NfsStack::open(&config).unwrap_err().to_string(),
        ] {
            assert!(e.contains("listener \"nfs\"") && e.contains(why), "{e}");
        }
    };
    fails("cert.pem");
    write_server(dir.path(), &ca);
    let is_clear = |c: &Config| {
        let notes = check_datasets(c).unwrap();
        notes.iter().any(|n| n.contains("in clear text too"))
    };
    assert!(!is_clear(&config));
    // The same zone at another door without TLS.
    let mut two = config.clone();
    two.listeners.push(two.listeners[0].clone());
    two.listeners[1].name = "old".to_owned();
    assert!(!is_clear(&two));
    two.listeners[1].tls = None;
    assert!(is_clear(&two));
    let key = dir.path().join("key.pem");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    fails("must not be open to others");
    write_private(&key, &issue(&ca, "nas.test").1.serialize_pem());
    fails("cannot be used with");
    write_private(&key, "");
    fails("no private key");
}
