// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! OpenBao Transit API v1 [`KeyHolder`] (ADR-0014 D7, Q2-06, TM-CX-02).
//!
//! The Transit protocol logic talks to an [`OpenBaoTransport`]. [`TlsHttpTransport`] is the
//! production transport: HTTP/1.1 over TLS with the server certificate always verified; there is
//! no switch to skip that check (TM-CR-08). [`LabHttpTransport`] speaks plain HTTP/1.1 and is
//! refused unless [`OpenBaoConfig::allow_insecure_http_lab`] is `true`.
//!
//! Both transports are synchronous and use `std` sockets only, because key holder calls also run
//! on threads that are already inside an async runtime.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nerofs_core::id::{DatasetId, WekEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{DestroyReceipt, KeyHolder, KeyHolderCaps};

/// Maximum HTTP response size accepted from OpenBao (1 MiB defensive cap).
const MAX_RESP_BYTES: usize = 1024 * 1024;

/// Longest chunk-size or trailer line accepted in a chunked response.
const MAX_CHUNK_LINE: usize = 1024;

/// Port of an `https://` URL that names none.
const HTTPS_PORT: u16 = 443;

/// Limit for connecting to one address, and for one read or write that makes no progress.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Limit for one whole TLS exchange after the connect, so that a peer sending one byte at a time
/// cannot hold a caller for longer.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);

fn reject_ctl_or_ws(s: &str, what: &str) -> Result<()> {
    if s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!("{what} must not contain control characters or whitespace"),
        ));
    }
    Ok(())
}

fn validate_mount(mount: &str) -> Result<()> {
    let trimmed = mount.trim_matches('/');
    if trimmed.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "OpenBao mount must not be empty",
        ));
    }
    reject_ctl_or_ws(trimmed, "OpenBao mount")?;
    if trimmed.contains(['?', '#', '\\'])
        || trimmed.split('/').any(|seg| seg.is_empty() || seg == "..")
    {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "OpenBao mount contains invalid path characters",
        ));
    }
    Ok(())
}

/// Redacted wrapper for an OpenBao authentication token.
pub struct OpenBaoToken(String);

impl OpenBaoToken {
    /// Wraps a token string; zeroized on drop and redacted in `Debug`.
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for OpenBaoToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for OpenBaoToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenBaoToken([REDACTED])")
    }
}

/// Configuration for [`OpenBaoTransitKeyHolder`].
#[derive(Debug)]
pub struct OpenBaoConfig {
    /// Base URL, e.g. `https://openbao.internal:8200` (no trailing slash needed).
    pub base_url: String,
    /// Transit mount path (default `"transit"`).
    pub mount: String,
    /// Authentication token (redacted on `Debug`, zeroized on drop).
    pub token: OpenBaoToken,
    /// Explicit lab-only opt-in to permit plain `http://` endpoints (`TM-CX-02`).
    pub allow_insecure_http_lab: bool,
}

impl OpenBaoConfig {
    /// Validates URL scheme against TLS policy (`TM-CX-02`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] for plain `http://` without
    /// `allow_insecure_http_lab`, unsupported URL schemes, or user information in the URL.
    pub fn validate(&self) -> Result<()> {
        validate_mount(&self.mount)?;
        reject_ctl_or_ws(self.token.expose(), "OpenBao token")?;
        let url = self.base_url.trim_end_matches('/');
        let rest = if let Some(r) = url.strip_prefix("https://") {
            r
        } else if let Some(r) = url.strip_prefix("http://") {
            if !self.allow_insecure_http_lab {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "OpenBao plain http:// endpoint refused without allow_insecure_http_lab=true (TM-CX-02)",
                ));
            }
            r
        } else {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "OpenBao base_url must start with https:// (or http:// with lab opt-in)",
            ));
        };
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "OpenBao base_url missing host",
            ));
        }
        reject_ctl_or_ws(authority, "OpenBao host")?;
        if authority.contains('@') {
            // The message does not repeat the URL: the part before `@` can be a password.
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "OpenBao base_url must not contain user information (`@`)",
            ));
        }
        Ok(())
    }
}

/// Raw HTTP response returned by an [`OpenBaoTransport`]. `Debug` leaves the body out: it can hold a
/// key.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (e.g. `200`, `204`, `404`).
    pub status: u16,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Transport seam for OpenBao HTTP requests.
pub trait OpenBaoTransport: Send + Sync {
    /// Sends an HTTP request to `path` (starting with `/v1/...`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] on network/timeout failure.
    fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        json_body: Option<&str>,
    ) -> Result<HttpResponse>;
}

/// Connects to the first address of `host` that answers. `timeout` is for each address, and then for each
/// read and write. The name lookup has the limits of the system's resolver.
fn connect_any(host: impl ToSocketAddrs, timeout: Duration) -> Result<TcpStream> {
    let addrs = host
        .to_socket_addrs()
        .map_err(|e| Error::new(ErrorKind::Io, format!("OpenBao host lookup failed: {e}")))?;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(match last_err {
        Some(e) => Error::new(ErrorKind::Io, format!("OpenBao connect failed: {e}")),
        None => Error::new(ErrorKind::Io, "OpenBao host has no address"),
    })
}

/// Minimal HTTP/1.1 transport for lab `http://` OpenBao servers only (`TM-CX-02`).
#[derive(Debug, Clone)]
pub struct LabHttpTransport {
    host_port: String,
    host_header: String,
    timeout: Duration,
}

impl LabHttpTransport {
    /// Builds a lab transport from an `http://host:port` URL.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `allow_insecure_http_lab` is `false` or URL is invalid.
    pub fn new(base_url: &str, allow_insecure_http_lab: bool) -> Result<Self> {
        if !allow_insecure_http_lab {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "LabHttpTransport requires allow_insecure_http_lab=true (TM-CX-02)",
            ));
        }
        let rest = base_url
            .trim_end_matches('/')
            .strip_prefix("http://")
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidConfig,
                    "LabHttpTransport only supports http:// URLs",
                )
            })?;
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "OpenBao URL missing host",
            ));
        }
        reject_ctl_or_ws(authority, "OpenBao host")?;
        let has_port = if let Some(after_bracket) = authority.strip_prefix('[') {
            after_bracket
                .split_once(']')
                .is_some_and(|(_, tail)| tail.starts_with(':'))
        } else {
            authority.contains(':')
        };
        let host_port = if has_port {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        Ok(Self {
            host_port,
            host_header: authority.to_owned(),
            timeout: Duration::from_secs(10),
        })
    }
}

impl LabHttpTransport {
    fn lost(&self, err: &io::Error) -> Error {
        let message = match err.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                format!("OpenBao gave no answer within {} s", self.timeout.as_secs())
            }
            _ => format!("OpenBao connection failed: {err}"),
        };
        Error::new(ErrorKind::Io, message)
    }
}

impl OpenBaoTransport for LabHttpTransport {
    fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        json_body: Option<&str>,
    ) -> Result<HttpResponse> {
        reject_ctl_or_ws(method, "HTTP method")?;
        reject_ctl_or_ws(path, "HTTP path")?;
        reject_ctl_or_ws(token, "OpenBao token")?;
        let mut stream = connect_any(self.host_port.as_str(), self.timeout)?;
        let req = build_request(method, path, &self.host_header, token, json_body);
        let raw = exchange(&mut stream, &req).map_err(|e| self.lost(&e))?;
        parse_response(&raw.bytes, Link::LabPlain)
    }
}

/// An `https://` endpoint, split into what the connect, the certificate check and HTTP need.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpsEndpoint {
    /// Host to resolve: a DNS name or an IP literal without brackets.
    host: String,
    port: u16,
    /// `Host` header value: the authority as written in the URL.
    host_header: String,
    /// Name that the server certificate must cover.
    server_name: ServerName<'static>,
}

impl HttpsEndpoint {
    fn parse(base_url: &str) -> Result<Self> {
        // No message here repeats the URL: a malformed one can hold credentials.
        let invalid = |msg: &'static str| Error::new(ErrorKind::InvalidConfig, msg);
        let authority = base_url
            .trim_end_matches('/')
            .strip_prefix("https://")
            .ok_or_else(|| invalid("TlsHttpTransport only supports https:// URLs"))?;
        if authority.is_empty() {
            return Err(invalid("OpenBao URL missing host"));
        }
        reject_ctl_or_ws(authority, "OpenBao host")?;
        if authority.contains('@') {
            return Err(invalid(
                "OpenBao URL must not contain user information (`@`)",
            ));
        }
        if authority.contains(['/', '\\', '?', '#']) {
            return Err(invalid(
                "OpenBao URL must be https://host[:port] without a path, query or fragment",
            ));
        }

        let (host, port, server_name) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (literal, tail) = bracketed
                .split_once(']')
                .ok_or_else(|| invalid("OpenBao URL has an unclosed IPv6 bracket"))?;
            let ip: Ipv6Addr = literal
                .parse()
                .map_err(|_| invalid("OpenBao URL has an invalid IPv6 literal"))?;
            let port = if tail.is_empty() {
                HTTPS_PORT
            } else {
                tail.strip_prefix(':')
                    .and_then(parse_port)
                    .ok_or_else(|| invalid("OpenBao URL has an invalid port"))?
            };
            (literal, port, ServerName::from(IpAddr::V6(ip)))
        } else {
            let (host, port) = match authority.split_once(':') {
                None => (authority, HTTPS_PORT),
                Some((_, tail)) if tail.contains(':') => {
                    return Err(invalid(
                        "OpenBao URL must put an IPv6 literal in brackets ([::1]:8200)",
                    ));
                }
                Some((host, port)) => (
                    host,
                    parse_port(port).ok_or_else(|| invalid("OpenBao URL has an invalid port"))?,
                ),
            };
            let name = if let Ok(ip) = host.parse::<Ipv4Addr>() {
                ServerName::from(IpAddr::V4(ip))
            } else {
                ServerName::try_from(host.to_owned()).map_err(|_| {
                    invalid("OpenBao URL host is not a valid DNS name or IP address")
                })?
            };
            (host, port, name)
        };
        Ok(Self {
            host: host.to_owned(),
            port,
            host_header: authority.to_owned(),
            server_name,
        })
    }
}

/// Parses a decimal port from 1 to 65535 (no sign, unlike `u16::from_str`).
fn parse_port(s: &str) -> Option<u16> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|port| *port != 0)
}

/// Builds the trust anchors: exactly `ca_pem` when given, otherwise the OS trust store.
fn load_roots(ca_pem: Option<&[u8]>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_pem {
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|_| {
                Error::new(
                    ErrorKind::InvalidConfig,
                    "OpenBao CA bundle is not valid PEM",
                )
            })?;
            roots.add(cert).map_err(|e| {
                Error::new(
                    ErrorKind::InvalidConfig,
                    format!("OpenBao CA bundle holds an unusable certificate: {e}"),
                )
            })?;
        }
        if roots.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "OpenBao CA bundle holds no certificate",
            ));
        }
        return Ok(roots);
    }

    let native = rustls_native_certs::load_native_certs();
    let (usable, unusable) = roots.add_parsable_certificates(native.certs);
    if usable == 0 {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!(
                "the OS trust store has no usable root certificate for OpenBao ({unusable} \
                 unusable, {} load errors); configure a CA bundle",
                native.errors.len()
            ),
        ));
    }
    if unusable > 0 || !native.errors.is_empty() {
        tracing::warn!(
            usable,
            unusable,
            load_errors = native.errors.len(),
            "part of the OS trust store could not be used for OpenBao"
        );
    }
    Ok(roots)
}

/// Production HTTP/1.1 transport over TLS 1.2 or 1.3 (`TM-CX-02`).
///
/// The server certificate is always verified against the trust anchors and the host of the URL.
/// There is no option to skip or weaken this check (`TM-CR-08`).
#[derive(Clone)]
pub struct TlsHttpTransport {
    endpoint: HttpsEndpoint,
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl fmt::Debug for TlsHttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsHttpTransport")
            .field("host", &self.endpoint.host)
            .field("port", &self.endpoint.port)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl TlsHttpTransport {
    /// Builds a transport for `https://host[:port]` (default port 443; an IPv6 literal goes in
    /// brackets).
    ///
    /// With `ca_pem`, only the CA certificates in that PEM bundle are trusted. Without it, the OS
    /// trust store is used. No connection is made here.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if the URL is not a plain `https://` origin, the CA
    /// bundle is malformed or empty, or the OS trust store has no usable certificate.
    pub fn new(base_url: &str, ca_pem: Option<&[u8]>) -> Result<Self> {
        let endpoint = HttpsEndpoint::parse(base_url)?;
        let roots = load_roots(ca_pem)?;
        // The provider is named here, so the result does not depend on a process-wide default.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                Error::new(
                    ErrorKind::InvalidConfig,
                    format!("TLS client setup failed: {e}"),
                )
            })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            endpoint,
            tls: Arc::new(tls),
            timeout: IO_TIMEOUT,
        })
    }

    /// Connects to the first resolved address that answers.
    fn connect(&self) -> Result<TimedStream> {
        let host = (self.endpoint.host.as_str(), self.endpoint.port);
        Ok(TimedStream {
            stream: connect_any(host, self.timeout)?,
            deadline: Instant::now() + EXCHANGE_TIMEOUT,
        })
    }
}

impl OpenBaoTransport for TlsHttpTransport {
    fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        json_body: Option<&str>,
    ) -> Result<HttpResponse> {
        reject_ctl_or_ws(method, "HTTP method")?;
        reject_ctl_or_ws(path, "HTTP path")?;
        reject_ctl_or_ws(token, "OpenBao token")?;
        let mut sock = self.connect()?;
        let mut conn =
            ClientConnection::new(Arc::clone(&self.tls), self.endpoint.server_name.clone())
                .map_err(|e| Error::new(ErrorKind::Io, format!("OpenBao TLS setup failed: {e}")))?;
        // Finish the handshake first: the token is not even formatted for an unverified server.
        conn.complete_io(&mut sock)
            .map_err(|e| tls_error("handshake", &e))?;
        if conn.is_handshaking() {
            return Err(protocol_error("OpenBao TLS handshake did not complete"));
        }
        // Anything but `X25519MLKEM768` can be read later from a recording, given a quantum computer.
        tracing::debug!(
            key_exchange = ?conn.negotiated_key_exchange_group().map(|g| g.name()),
            version = ?conn.protocol_version(),
            "connected to OpenBao over TLS"
        );
        let req = build_request(method, path, &self.endpoint.host_header, token, json_body);
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        let raw = exchange(&mut stream, &req).map_err(|e| tls_error("exchange", &e))?;
        parse_response(
            &raw.bytes,
            Link::Tls {
                clean_close: raw.clean_close,
            },
        )
    }
}

/// Maps an I/O error of a TLS connection, naming a refused certificate as such.
fn tls_error(stage: &str, err: &io::Error) -> Error {
    let cause = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    let message = match cause {
        Some(
            cause @ (rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented),
        ) => format!("OpenBao TLS certificate was not accepted: {cause}"),
        _ => format!("OpenBao TLS {stage} failed: {err}"),
    };
    Error::new(ErrorKind::Io, message)
}

/// Socket whose timeouts surface as [`io::ErrorKind::TimedOut`].
///
/// A socket timeout is `WouldBlock` on Unix. rustls takes that as "try again" and repeats the
/// handshake read, so a silent peer would block the caller forever.
struct TimedStream {
    stream: TcpStream,
    /// The socket timeouts bound one call; this bounds all calls together.
    deadline: Instant,
}

impl TimedStream {
    fn timed<T>(&mut self, op: impl FnOnce(&mut TcpStream) -> io::Result<T>) -> io::Result<T> {
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the exchange took too long",
            ));
        }
        op(&mut self.stream).map_err(|e| {
            if e.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for the peer")
            } else {
                e
            }
        })
    }
}

impl Read for TimedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.timed(|s| s.read(buf))
    }
}

impl Write for TimedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.timed(|s| s.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.timed(Write::flush)
    }
}

fn protocol_error(message: &'static str) -> Error {
    Error::new(ErrorKind::Io, message)
}

/// Formats an HTTP/1.1 request. It holds the token, and the body can hold a key.
fn build_request(
    method: &str,
    path: &str,
    host_header: &str,
    token: &str,
    json_body: Option<&str>,
) -> Zeroizing<String> {
    let body = json_body.unwrap_or("");
    // Reserve everything up front: a string that grows leaves an unwiped copy behind. The fixed
    // header text is below 256 bytes.
    let mut req = Zeroizing::new(String::with_capacity(
        method.len() + path.len() + host_header.len() + token.len() + body.len() + 256,
    ));
    for part in [
        method,
        " ",
        path,
        " HTTP/1.1\r\nHost: ",
        host_header,
        "\r\nX-Vault-Token: ",
        token,
        "\r\nConnection: close\r\n",
    ] {
        req.push_str(part);
    }
    if json_body.is_some() {
        req.push_str("Content-Type: application/json\r\nContent-Length: ");
        req.push_str(&body.len().to_string());
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req.push_str(body);
    req
}

/// Bytes of a response up to the end of the connection.
struct RawResponse {
    /// At most [`MAX_RESP_BYTES`] + 1 bytes; the extra byte marks an oversized response.
    bytes: Zeroizing<Vec<u8>>,
    /// False when a TLS peer closed without `close_notify`, so the end is not authenticated.
    clean_close: bool,
}

/// Sends `request` and reads until the peer closes the connection or the size cap is passed.
fn exchange(stream: &mut (impl Read + Write), request: &str) -> io::Result<RawResponse> {
    stream.write_all(request.as_bytes())?;
    stream.flush()?;

    let mut bytes = Zeroizing::new(Vec::<u8>::with_capacity(8 * 1024));
    let mut chunk = Zeroizing::new([0u8; 8 * 1024]);
    let mut clean_close = true;
    while bytes.len() <= MAX_RESP_BYTES {
        let want = chunk.len().min(MAX_RESP_BYTES + 1 - bytes.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => append_wiping(&mut bytes, &chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                clean_close = false;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(RawResponse { bytes, clean_close })
}

/// Appends to `buf`; when it must grow, the old allocation is wiped before it is freed.
fn append_wiping(buf: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    let needed = buf.len() + data.len();
    if needed > buf.capacity() {
        let mut grown = Zeroizing::new(Vec::<u8>::with_capacity(needed.max(buf.capacity() * 2)));
        grown.extend_from_slice(buf.as_slice());
        std::mem::swap(buf, &mut grown);
    }
    buf.extend_from_slice(data);
}

/// How a response arrived; decides how strictly its framing is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    /// Plain HTTP lab connection: no chunked encoding, lenient `Content-Length`.
    LabPlain,
    /// TLS connection: strict framing, and a cut connection is told apart from a finished one.
    Tls { clean_close: bool },
}

/// Parses a complete HTTP/1.x response.
fn parse_response(raw: &[u8], link: Link) -> Result<HttpResponse> {
    if raw.len() > MAX_RESP_BYTES {
        return Err(protocol_error("OpenBao HTTP response exceeded 1 MiB limit"));
    }
    let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(protocol_error(
            "malformed HTTP response from OpenBao (missing header separator)",
        ));
    };
    let header_str = std::str::from_utf8(&raw[..sep])
        .map_err(|_| protocol_error("non-UTF8 HTTP header from OpenBao"))?;
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| protocol_error("empty HTTP response from OpenBao"))?;
    if !status_line.starts_with("HTTP/1.") {
        return Err(protocol_error("OpenBao response is not HTTP/1.x"));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| protocol_error("invalid HTTP status code from OpenBao"))?;
    let body = &raw[sep + 4..];

    let strict = matches!(link, Link::Tls { .. });
    let mut chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let (name, val) = (name.trim(), val.trim());
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if strict && (chunked || !val.eq_ignore_ascii_case("chunked")) {
                return Err(protocol_error(
                    "unsupported transfer encoding in OpenBao response",
                ));
            }
            chunked = chunked || val.to_ascii_lowercase().contains("chunked");
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = val.parse::<usize>().ok();
            if strict
                && (parsed.is_none()
                    || !val.bytes().all(|b| b.is_ascii_digit())
                    || (content_len.is_some() && content_len != parsed))
            {
                return Err(protocol_error("invalid Content-Length in OpenBao response"));
            }
            content_len = parsed;
        }
    }

    let cut = link == Link::Tls { clean_close: false };
    let body = if chunked {
        if !strict {
            return Err(protocol_error(
                "LabHttpTransport does not accept chunked transfer encoding",
            ));
        }
        if content_len.is_some() {
            return Err(protocol_error(
                "OpenBao response has both Content-Length and chunked encoding",
            ));
        }
        if cut {
            return Err(protocol_error(
                "OpenBao closed the TLS connection without close_notify (response may be truncated)",
            ));
        }
        decode_chunked(body)?
    } else if let Some(len) = content_len {
        body.get(..len)
            .ok_or_else(|| protocol_error("truncated HTTP response body from OpenBao"))?
            .to_vec()
    } else if cut {
        return Err(protocol_error(
            "OpenBao closed the TLS connection without close_notify (response may be truncated)",
        ));
    } else {
        body.to_vec()
    };
    Ok(HttpResponse { status, body })
}

/// Decodes a complete chunked body. The last chunk, the trailer section and the end of the input
/// must match exactly; trailer fields are skipped.
fn decode_chunked(mut rest: &[u8]) -> Result<Vec<u8>> {
    // The decoded body is shorter than the input, so this never grows.
    let mut out = Zeroizing::new(Vec::<u8>::with_capacity(rest.len()));
    loop {
        let (line, tail) = split_line(rest)?;
        rest = tail;
        // A chunk extension after `;` carries no meaning here and is ignored (RFC 9112 §7.1.1).
        let digits = line.split(|b| *b == b';').next().unwrap_or(line);
        let size = std::str::from_utf8(digits)
            .ok()
            .filter(|s| (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|s| usize::from_str_radix(s, 16).ok())
            .ok_or_else(|| protocol_error("invalid chunk size in OpenBao response"))?;
        if size == 0 {
            break;
        }
        let Some((data, tail)) = rest.split_at_checked(size) else {
            return Err(protocol_error("truncated chunk in OpenBao response"));
        };
        rest = tail
            .strip_prefix(b"\r\n")
            .ok_or_else(|| protocol_error("chunk without terminator in OpenBao response"))?;
        out.extend_from_slice(data);
    }
    loop {
        let (line, tail) = split_line(rest)?;
        rest = tail;
        if line.is_empty() {
            break;
        }
    }
    if !rest.is_empty() {
        return Err(protocol_error(
            "data after the last chunk of an OpenBao response",
        ));
    }
    Ok(std::mem::take(&mut *out))
}

/// Splits off one CRLF-terminated line of at most [`MAX_CHUNK_LINE`] bytes.
fn split_line(input: &[u8]) -> Result<(&[u8], &[u8])> {
    let window = &input[..input.len().min(MAX_CHUNK_LINE + 2)];
    let end = window
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| protocol_error("truncated or malformed chunk line in OpenBao response"))?;
    Ok((&input[..end], &input[end + 2..]))
}

/// Destroy-capable [`KeyHolder`] backed by OpenBao's Transit secrets engine (API v1).
pub struct OpenBaoTransitKeyHolder {
    config: OpenBaoConfig,
    transport: Arc<dyn OpenBaoTransport>,
}

impl fmt::Debug for OpenBaoTransitKeyHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoTransitKeyHolder")
            .field("base_url", &self.config.base_url)
            .field("mount", &self.config.mount)
            .field("token", &self.config.token)
            .finish()
    }
}

impl OpenBaoTransitKeyHolder {
    /// Creates a new OpenBao Transit key holder using a supplied [`OpenBaoTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `config` violates TLS policy.
    pub fn with_transport(
        config: OpenBaoConfig,
        transport: Arc<dyn OpenBaoTransport>,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self { config, transport })
    }

    fn key_name(dataset_id: DatasetId, epoch: WekEpoch) -> String {
        format!("nerofs-wek-{dataset_id}-{}", epoch.get())
    }

    fn mount(&self) -> &str {
        self.config.mount.trim_matches('/')
    }

    fn call(&self, method: &str, path: &str, json_body: Option<&str>) -> Result<HttpResponse> {
        self.transport
            .request(method, path, self.config.token.expose(), json_body)
    }

    /// Asks OpenBao whether key `name` exists. Only 200 and 404 are answers; everything else
    /// (sealed server, missing policy, proxy error) is an error.
    fn key_exists(&self, name: &str) -> Result<bool> {
        let mount = self.mount();
        let resp = self.call("GET", &format!("/v1/{mount}/keys/{name}"), None)?;
        match resp.status {
            200 => Ok(true),
            404 => Ok(false),
            other => Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao probe key {name} returned HTTP {other}"),
            )),
        }
    }

    /// Creates key `name` with the parameters of a wrapping key.
    fn create_key(&self, name: &str) -> Result<()> {
        let mount = self.mount();
        let body = serde_json::to_string(&CreateKeyReq {
            key_type: "aes256-gcm96",
            derived: true,
            exportable: false,
            allow_plaintext_backup: false,
        })
        .map_err(|e| Error::new(ErrorKind::Io, format!("serialize create req: {e}")))?;
        let resp = self.call("POST", &format!("/v1/{mount}/keys/{name}"), Some(&body))?;
        if resp.status != 200 && resp.status != 204 {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao create key {name} failed with HTTP {}", resp.status),
            ));
        }
        Ok(())
    }

    /// The error for a refused encrypt or decrypt request. The server answers 400 both for an absent
    /// key and for a ciphertext or context that does not fit, so the key is looked up.
    fn refused(&self, name: &str, operation: &str) -> Error {
        match self.key_exists(name) {
            Ok(false) => Error::new(ErrorKind::NotFound, format!("OpenBao WEK {name} not found")),
            Ok(true) => Error::new(
                ErrorKind::Corrupt,
                format!("OpenBao {operation} {name} rejected ciphertext or context"),
            ),
            Err(e) => e,
        }
    }

    /// Sets `deletion_allowed` on key `name`; the server refuses to delete a key without it.
    fn allow_deletion(&self, name: &str) -> Result<()> {
        let mount = self.mount();
        let cfg = serde_json::to_string(&KeyConfigReq {
            deletion_allowed: true,
        })
        .map_err(|e| Error::new(ErrorKind::Io, format!("serialize config req: {e}")))?;
        let resp = self.call(
            "POST",
            &format!("/v1/{mount}/keys/{name}/config"),
            Some(&cfg),
        )?;
        if resp.status != 200 && resp.status != 204 {
            return Err(Error::new(
                ErrorKind::Io,
                format!(
                    "OpenBao enable deletion on {name} failed with HTTP {}",
                    resp.status
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct CreateKeyReq {
    #[serde(rename = "type")]
    key_type: &'static str,
    derived: bool,
    exportable: bool,
    allow_plaintext_backup: bool,
}

#[derive(Serialize)]
struct KeyConfigReq {
    deletion_allowed: bool,
}

#[derive(Serialize)]
struct EncryptReq {
    plaintext: String,
    context: String,
}

#[derive(Serialize)]
struct DecryptReq {
    ciphertext: String,
    context: String,
}

#[derive(Deserialize)]
struct VaultEnvelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct EncryptData {
    ciphertext: String,
}

#[derive(Deserialize)]
struct DecryptData {
    plaintext: String,
}

/// Describes a JSON error by position only: the text of a `serde_json` error can quote a value
/// from the body.
fn bad_json(err: &serde_json::Error) -> Error {
    Error::new(
        ErrorKind::Corrupt,
        format!(
            "bad OpenBao JSON at line {} column {}",
            err.line(),
            err.column()
        ),
    )
}

impl KeyHolder for OpenBaoTransitKeyHolder {
    fn capabilities(&self) -> KeyHolderCaps {
        KeyHolderCaps {
            kind: "openbao-transit",
            can_confirm_destroy: true,
        }
    }

    fn create_wek(&self, dataset_id: DatasetId, epoch: WekEpoch, _rng: &mut dyn Rng) -> Result<()> {
        let name = Self::key_name(dataset_id, epoch);

        // Only a 404 counts as absent; any other status surfaces as an error.
        if self.key_exists(&name)? {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("OpenBao WEK {name} already exists"),
            ));
        }

        // OpenBao goes on refusing to delete it until `destroy_wek` asks for that.
        self.create_key(&name)
    }

    fn wek_exists(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<bool> {
        self.key_exists(&Self::key_name(dataset_id, epoch))
    }

    fn wrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        plaintext: &[u8],
        _rng: &mut dyn Rng,
    ) -> Result<Vec<u8>> {
        let name = Self::key_name(dataset_id, epoch);
        let mount = self.mount();
        let body = Zeroizing::new(
            serde_json::to_string(&EncryptReq {
                plaintext: base64_encode(plaintext),
                context: base64_encode(aad),
            })
            .map_err(|e| Error::new(ErrorKind::Io, format!("serialize encrypt req: {e}")))?,
        );
        // OpenBao creates a missing key when the token may, and what a lost key had wrapped would be lost
        // without a word.
        if !self.key_exists(&name)? {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("OpenBao WEK {name} not found"),
            ));
        }
        let resp = self.call("POST", &format!("/v1/{mount}/encrypt/{name}"), Some(&body))?;
        if resp.status == 404 {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("OpenBao WEK {name} not found"),
            ));
        }
        if resp.status == 400 {
            return Err(self.refused(&name, "encrypt"));
        }
        if resp.status != 200 {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao encrypt {name} failed with HTTP {}", resp.status),
            ));
        }
        let env: VaultEnvelope<EncryptData> =
            serde_json::from_slice(&resp.body).map_err(|e| bad_json(&e))?;
        Ok(env.data.ciphertext.into_bytes())
    }

    fn unwrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<Vec<u8>> {
        let name = Self::key_name(dataset_id, epoch);
        let mount = self.mount();
        let ct = std::str::from_utf8(wrapped)
            .map_err(|_| Error::new(ErrorKind::Corrupt, "OpenBao ciphertext is not UTF-8"))?;
        let body = serde_json::to_string(&DecryptReq {
            ciphertext: ct.to_owned(),
            context: base64_encode(aad),
        })
        .map_err(|e| Error::new(ErrorKind::Io, format!("serialize decrypt req: {e}")))?;
        let resp = self.call("POST", &format!("/v1/{mount}/decrypt/{name}"), Some(&body))?;
        if resp.status == 404 {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("OpenBao WEK {name} not found"),
            ));
        }
        if resp.status == 400 {
            return Err(self.refused(&name, "decrypt"));
        }
        if resp.status != 200 {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao decrypt {name} failed with HTTP {}", resp.status),
            ));
        }
        let resp_body = Zeroizing::new(resp.body);
        let env: VaultEnvelope<DecryptData> =
            serde_json::from_slice(&resp_body).map_err(|e| bad_json(&e))?;
        let plain_b64 = Zeroizing::new(env.data.plaintext);
        base64_decode(&plain_b64)
    }

    fn destroy_wek(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<DestroyReceipt> {
        let name = Self::key_name(dataset_id, epoch);
        let mount = self.mount();
        // The server removes a key in two writes: first its policy, then the archive that holds the key
        // bytes. If the second one failed, the key already looks absent although the bytes are there.
        // Creating the key again replaces the archive, and deleting it then removes both. So a
        // confirmation always rests on a deletion that succeeded in this call (WP-2.5d).
        if !self.key_exists(&name)? {
            self.create_key(&name)?;
        }
        // No key has `deletion_allowed` before it is to be destroyed.
        self.allow_deletion(&name)?;
        let del = self.call("DELETE", &format!("/v1/{mount}/keys/{name}"), None)?;
        if del.status != 200 && del.status != 204 {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao delete {name} failed with HTTP {}", del.status),
            ));
        }
        if self.key_exists(&name)? {
            return Err(Error::new(
                ErrorKind::Io,
                format!("OpenBao still reports key {name} after its deletion"),
            ));
        }
        Ok(DestroyReceipt {
            confirmed: true,
            holder_kind: "openbao-transit".to_owned(),
            detail: format!("OpenBao confirmed key {name} deleted (GET returned 404)"),
        })
    }
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard RFC 4648 base64 encoder (no line wraps).
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard RFC 4648 base64 decoder.
///
/// # Errors
///
/// Returns [`ErrorKind::Corrupt`] on invalid length, characters, or padding.
pub fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(Error::new(ErrorKind::Corrupt, "invalid base64 length"));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        let v0 = b64_val(chunk[0]).ok_or_else(|| Error::new(ErrorKind::Corrupt, "bad base64"))?;
        let v1 = b64_val(chunk[1]).ok_or_else(|| Error::new(ErrorKind::Corrupt, "bad base64"))?;
        let p2 = chunk[2] == b'=';
        let p3 = chunk[3] == b'=';
        if (p2 || p3) && !is_last {
            return Err(Error::new(ErrorKind::Corrupt, "misplaced base64 padding"));
        }
        if p2 && !p3 {
            return Err(Error::new(ErrorKind::Corrupt, "invalid base64 padding"));
        }
        let v2 = if p2 {
            0
        } else {
            b64_val(chunk[2]).ok_or_else(|| Error::new(ErrorKind::Corrupt, "bad base64"))?
        };
        let v3 = if p3 {
            0
        } else {
            b64_val(chunk[3]).ok_or_else(|| Error::new(ErrorKind::Corrupt, "bad base64"))?
        };
        // Reject non-zero unused padding bits (RFC 4648 §3.5).
        if (p2 && (v1 & 0x0F) != 0) || (!p2 && p3 && (v2 & 0x03) != 0) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "non-zero base64 padding bits",
            ));
        }
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xFF) as u8);
        if !p2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !p3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::TcpListener;
    use std::sync::Mutex;

    use super::*;
    use nerofs_core::rand::SeededRng;

    #[test]
    fn base64_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        for sample in [b"".as_slice(), b"f", b"fo", b"foo", b"foob", b"foobar"] {
            assert_eq!(base64_decode(&base64_encode(sample)).unwrap(), sample);
        }
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("ab=d").is_err());
    }

    /// The body of an answer may hold an unwrapped key.
    #[test]
    fn debug_does_not_show_the_body() {
        let answer = HttpResponse {
            status: 200,
            body: vec![0xAB; 7],
        };
        let shown = format!("{answer:?}");
        assert_eq!(shown, "HttpResponse { status: 200, body_len: 7 }");
    }

    #[test]
    fn refuses_plain_http_without_lab_flag_and_redacts_token() {
        let cfg = OpenBaoConfig {
            base_url: "http://127.0.0.1:8200".to_owned(),
            mount: "transit".to_owned(),
            token: OpenBaoToken::new("super-secret-token"),
            allow_insecure_http_lab: false,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-token"));
        assert_eq!(cfg.validate().unwrap_err().kind(), ErrorKind::InvalidConfig);
        assert!(LabHttpTransport::new("http://127.0.0.1:8200", false).is_err());
        // Reject CRLF injection in token and mount, and empty authority.
        let crlf_tok = OpenBaoConfig {
            base_url: "https://bao.example:8200".to_owned(),
            mount: "transit".to_owned(),
            token: OpenBaoToken::new("bad\r\nX-Injected: 1"),
            allow_insecure_http_lab: false,
        };
        assert_eq!(
            crlf_tok.validate().unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );
        let bad_mount = OpenBaoConfig {
            base_url: "https://bao.example:8200".to_owned(),
            mount: "transit/../sys".to_owned(),
            token: OpenBaoToken::new("ok"),
            allow_insecure_http_lab: false,
        };
        assert_eq!(
            bad_mount.validate().unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );
        let empty_host = OpenBaoConfig {
            base_url: "https://".to_owned(),
            mount: "transit".to_owned(),
            token: OpenBaoToken::new("ok"),
            allow_insecure_http_lab: false,
        };
        assert_eq!(
            empty_host.validate().unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );
        // Non-zero base64 padding bits rejected.
        assert!(base64_decode("AB==").is_err());
        assert!(base64_decode("AAB=").is_err());
    }

    const CLEAN: Link = Link::Tls { clean_close: true };
    const CUT: Link = Link::Tls { clean_close: false };

    #[test]
    fn refuses_user_information_in_url() {
        for url in [
            "https://root:hunter2@bao.example:8200",
            "https://bao.example@evil.example",
        ] {
            let cfg = OpenBaoConfig {
                base_url: url.to_owned(),
                mount: "transit".to_owned(),
                token: OpenBaoToken::new("ok"),
                allow_insecure_http_lab: false,
            };
            for err in [
                cfg.validate().unwrap_err(),
                HttpsEndpoint::parse(url).unwrap_err(),
            ] {
                assert_eq!(err.kind(), ErrorKind::InvalidConfig);
                assert!(!err.to_string().contains("hunter2"));
            }
        }
    }

    #[test]
    fn https_url_parsing() {
        let parse = |url: &str| HttpsEndpoint::parse(url).unwrap();

        let ep = parse("https://bao.example/");
        assert_eq!((ep.host.as_str(), ep.port), ("bao.example", 443));
        assert_eq!(ep.host_header, "bao.example");
        assert_eq!(ep.server_name, ServerName::try_from("bao.example").unwrap());

        let ep = parse("https://bao.example:8200");
        assert_eq!((ep.host.as_str(), ep.port), ("bao.example", 8200));
        assert_eq!(ep.host_header, "bao.example:8200");

        let ep = parse("https://192.0.2.7:8200");
        assert_eq!(
            ep.server_name,
            ServerName::from(Ipv4Addr::new(192, 0, 2, 7))
        );

        let ep = parse("https://[::1]:8200");
        assert_eq!((ep.host.as_str(), ep.port), ("::1", 8200));
        assert_eq!(ep.host_header, "[::1]:8200");
        assert_eq!(ep.server_name, ServerName::from(Ipv6Addr::LOCALHOST));
        assert_eq!(parse("https://[2001:db8::1]").port, 443);

        for url in [
            "http://bao.example",
            "bao.example",
            "https://",
            "https://:8200",
            "https://bao.example:",
            "https://bao.example:0",
            "https://bao.example:+443",
            "https://bao.example:65536",
            "https://bao.example:80:90",
            "https://::1",
            "https://[::1",
            "https://[::1]8200",
            "https://[::1]:",
            "https://[bao.example]",
            "https://bao.example/prefix",
            "https://bao.example?x=1",
            "https://bao.example#x",
            "https://bao example",
            "https://bao_\u{e9}.example",
        ] {
            let err = HttpsEndpoint::parse(url).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidConfig, "{url}");
        }
    }

    #[test]
    fn refuses_garbage_or_empty_ca_bundle() {
        let bundles: [&[u8]; 5] = [
            b"",
            b"not a pem file",
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
            // Valid base64, but not a certificate.
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n",
        ];
        for bundle in bundles {
            let err = TlsHttpTransport::new("https://bao.example", Some(bundle)).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        }
    }

    #[test]
    fn parser_content_length_and_close() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
        for link in [Link::LabPlain, CLEAN, CUT] {
            let resp = parse_response(ok, link).unwrap();
            assert_eq!((resp.status, resp.body.as_slice()), (200, &b"body"[..]));
        }
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nbody";
        for link in [Link::LabPlain, CLEAN, CUT] {
            assert_eq!(
                parse_response(short, link).unwrap_err().kind(),
                ErrorKind::Io
            );
        }
        // Without a length only an authenticated end of the stream proves that the body is whole.
        let unframed = b"HTTP/1.1 200 OK\r\n\r\nbody";
        assert_eq!(parse_response(unframed, CLEAN).unwrap().body, b"body");
        assert!(parse_response(unframed, CUT).is_err());

        for bad in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nbody"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\nbody",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 3\r\n\r\nbody",
            b"HTTP/1.1 200 OK\r\nContent-Le",
            b"HTTP/2 200\r\n\r\n",
            b"HTTP/1.1 abc\r\n\r\n",
            b"",
        ] {
            assert!(parse_response(bad, CLEAN).is_err());
        }
    }

    #[test]
    fn parser_chunked() {
        let resp = |body: &str| {
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}").into_bytes()
        };
        for (body, want) in [
            ("0\r\n\r\n", ""),
            ("4\r\nbody\r\n0\r\n\r\n", "body"),
            (
                "2\r\nbo\r\n002;ext=1\r\ndy\r\n0\r\nTrailer: x\r\n\r\n",
                "body",
            ),
            ("A\r\n0123456789\r\n0\r\n\r\n", "0123456789"),
        ] {
            let got = parse_response(&resp(body), CLEAN).unwrap();
            assert_eq!(got.body, want.as_bytes());
            assert!(parse_response(&resp(body), CUT).is_err());
            assert!(parse_response(&resp(body), Link::LabPlain).is_err());
        }
        let long_line = format!("1;{}\r\nx\r\n0\r\n\r\n", "e".repeat(MAX_CHUNK_LINE));
        for body in [
            "",
            "4\r\nbo",
            "4\r\nbody",
            "4\r\nbody\r\n",
            "4\r\nbody\r\n0\r\n",
            "3\r\nbody\r\n0\r\n\r\n",
            "4\r\nbody\r\n0\r\n\r\nextra",
            "\r\n\r\n",
            "-1\r\n\r\n",
            "+4\r\nbody\r\n0\r\n\r\n",
            "0x4\r\nbody\r\n0\r\n\r\n",
            "fffffffff\r\nbody\r\n0\r\n\r\n",
            "ffffffff\r\nbody\r\n0\r\n\r\n",
            "4\nbody\n0\n\n",
            long_line.as_str(),
        ] {
            assert!(parse_response(&resp(body), CLEAN).is_err(), "{body:?}");
        }
        for head in [
            "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: chunked\r\nContent-Length: 4",
        ] {
            let raw = format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n4\r\nbody\r\n0\r\n\r\n");
            assert!(parse_response(raw.as_bytes(), CLEAN).is_err(), "{head}");
        }
    }

    /// In-memory peer: swallows the request, serves `input`, then ends with `cut` or cleanly.
    struct FakePeer<'a> {
        input: &'a [u8],
        cut: bool,
        sent: Vec<u8>,
    }

    impl Read for FakePeer<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.input.is_empty() && self.cut {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.input.read(buf)
        }
    }

    impl Write for FakePeer<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.sent.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn exchange_caps_size_and_reports_cut() {
        let head = b"HTTP/1.1 200 OK\r\n\r\n";
        for (extra, fits) in [(0, true), (1, false), (100_000, false)] {
            let mut input = head.to_vec();
            input.resize(MAX_RESP_BYTES + extra, b'x');
            let mut peer = FakePeer {
                input: &input,
                cut: false,
                sent: Vec::new(),
            };
            let raw = exchange(&mut peer, "request").unwrap();
            assert!(raw.clean_close);
            assert_eq!(raw.bytes.len(), MAX_RESP_BYTES + extra.min(1));
            assert_eq!(peer.sent, b"request");
            assert_eq!(parse_response(&raw.bytes, CLEAN).is_ok(), fits);
        }
        let mut peer = FakePeer {
            input: head,
            cut: true,
            sent: Vec::new(),
        };
        let raw = exchange(&mut peer, "request").unwrap();
        assert!(!raw.clean_close);
        assert_eq!(raw.bytes.as_slice(), head);
    }

    #[test]
    fn request_layout() {
        let get = build_request("GET", "/v1/x", "bao:1", "tok", None);
        assert_eq!(
            get.as_str(),
            "GET /v1/x HTTP/1.1\r\nHost: bao:1\r\nX-Vault-Token: tok\r\nConnection: close\r\n\r\n"
        );
        let post = build_request("POST", "/v1/x", "bao:1", "tok", Some("{}"));
        assert_eq!(
            post.as_str(),
            "POST /v1/x HTTP/1.1\r\nHost: bao:1\r\nX-Vault-Token: tok\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        );
    }

    /// Test CA and a server certificate signed by it, made by the `openssl` CLI at run time so
    /// that no key material is in the repository.
    struct TestPki {
        ca_pem: Vec<u8>,
        server: Arc<rustls::ServerConfig>,
    }

    impl TestPki {
        /// Returns `None`, after a note on stderr, when there is no `openssl` command.
        fn generate(subject_alt_name: &str) -> Option<Self> {
            let dir = tempfile::tempdir().unwrap();
            let config = format!(
                "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = NeroFS test\n\
                 [ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\n\
                 [leaf]\nbasicConstraints = critical,CA:FALSE\nextendedKeyUsage = serverAuth\n\
                 subjectAltName = {subject_alt_name}\n"
            );
            std::fs::write(dir.path().join("test.cnf"), config).unwrap();
            for args in [
                "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -sha256 \
                 -config test.cnf -extensions ca -days 36500 -keyout ca.key -out ca.pem",
                "req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -sha256 \
                 -config test.cnf -subj /CN=nerofs-leaf -keyout leaf.key -out leaf.csr",
                "x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 2 -sha256 \
                 -extfile test.cnf -extensions leaf -days 36500 -out leaf.pem",
            ] {
                let output = std::process::Command::new("openssl")
                    .args(args.split_whitespace())
                    .current_dir(dir.path())
                    .output();
                if matches!(&output, Err(e) if e.kind() == io::ErrorKind::NotFound) {
                    assert!(std::env::var_os("CI").is_none(), "CI needs openssl");
                    eprintln!("SKIPPED: this test needs the openssl command");
                    return None;
                }
                let output = output.unwrap();
                assert!(
                    output.status.success(),
                    "openssl failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            let read = |name: &str| std::fs::read(dir.path().join(name)).unwrap();
            let chain = vec![CertificateDer::from_pem_slice(&read("leaf.pem")).unwrap()];
            let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(&read("leaf.key")).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let server = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap();
            Some(Self {
                ca_pem: read("ca.pem"),
                server: Arc::new(server),
            })
        }
    }

    /// Serves one TLS connection on 127.0.0.1 and returns the request head it could read, or
    /// `None` if the client gave up before sending one.
    fn serve_once(
        config: Arc<rustls::ServerConfig>,
        response: &'static [u8],
        close_notify: bool,
    ) -> (u16, std::thread::JoinHandle<Option<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                match tls.read(&mut buf) {
                    Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                    _ => return None,
                }
            }
            tls.write_all(response).unwrap();
            if close_notify {
                tls.conn.send_close_notify();
            }
            tls.flush().unwrap();
            Some(String::from_utf8(request).unwrap())
        });
        (port, handle)
    }

    #[test]
    fn tls_round_trip_with_custom_ca() {
        let Some(pki) = TestPki::generate("DNS:localhost,IP:127.0.0.1") else {
            return;
        };
        let framed = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        let cases: [(&str, &'static [u8], bool, bool); 5] = [
            ("127.0.0.1", framed, true, true),
            ("localhost", framed, true, true),
            // Cut without close_notify: only a satisfied Content-Length proves a whole body.
            ("127.0.0.1", framed, false, true),
            ("127.0.0.1", chunked, true, true),
            ("127.0.0.1", chunked, false, false),
        ];
        for (host, response, close_notify, accepted) in cases {
            let (port, server) = serve_once(Arc::clone(&pki.server), response, close_notify);
            let url = format!("https://{host}:{port}");
            let transport = TlsHttpTransport::new(&url, Some(&pki.ca_pem)).unwrap();
            let result = transport.request("GET", "/v1/transit/keys/k", "tls-tok", None);
            if accepted {
                let resp = result.unwrap();
                assert_eq!((resp.status, resp.body.as_slice()), (200, &b"{}"[..]));
            } else {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::Io);
            }
            let request = server.join().unwrap().unwrap();
            assert!(request.starts_with("GET /v1/transit/keys/k HTTP/1.1\r\n"));
            assert!(request.contains(&format!("\r\nHost: {host}:{port}\r\n")));
            assert!(request.contains("\r\nX-Vault-Token: tls-tok\r\n"));
        }
    }

    /// Data keys pass through this connection, so a recording of it must stay unreadable: the client
    /// offers the hybrid post-quantum exchange first, and a server that knows it uses it.
    #[test]
    fn tls_uses_the_post_quantum_key_exchange() {
        let Some(pki) = TestPki::generate("IP:127.0.0.1") else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let config = Arc::clone(&pki.server);
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            conn.complete_io(&mut sock).unwrap();
            conn.negotiated_key_exchange_group().unwrap().name()
        });
        let transport = TlsHttpTransport::new(&url, Some(&pki.ca_pem)).unwrap();
        // The server ends after the handshake.
        let _ = transport.request("GET", "/v1/transit/keys/k", "tls-tok", None);
        assert_eq!(server.join().unwrap(), rustls::NamedGroup::X25519MLKEM768);
    }

    /// Asserts that the certificate is refused and that the server never saw the request.
    fn assert_certificate_refused(server: &TestPki, trusted_ca_pem: &[u8]) {
        let (port, handle) = serve_once(
            Arc::clone(&server.server),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            true,
        );
        let url = format!("https://127.0.0.1:{port}");
        let transport = TlsHttpTransport::new(&url, Some(trusted_ca_pem)).unwrap();
        let err = transport
            .request("GET", "/v1/transit/keys/k", "tls-tok", None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert!(
            err.message().contains("certificate was not accepted"),
            "{err}"
        );
        assert!(!err.to_string().contains("tls-tok"));
        assert_eq!(handle.join().unwrap(), None);
    }

    #[test]
    fn tls_refuses_unknown_ca() {
        let (Some(server), Some(other)) = (
            TestPki::generate("IP:127.0.0.1"),
            TestPki::generate("IP:127.0.0.1"),
        ) else {
            return;
        };
        assert_certificate_refused(&server, &other.ca_pem);
    }

    #[test]
    fn tls_refuses_wrong_host_name() {
        let Some(pki) = TestPki::generate("DNS:other.example") else {
            return;
        };
        assert_certificate_refused(&pki, &pki.ca_pem);
    }

    #[test]
    fn tls_silent_peer_times_out() {
        let Some(pki) = TestPki::generate("IP:127.0.0.1") else {
            return;
        };
        // The kernel completes the connect; nothing ever answers the handshake.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let mut transport = TlsHttpTransport::new(&url, Some(&pki.ca_pem)).unwrap();
        transport.timeout = Duration::from_millis(200);
        let err = transport
            .request("GET", "/v1/transit/keys/k", "tls-tok", None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert!(err.message().contains("timed out"), "{err}");
    }

    /// Keys of the mock server. As upstream, the key bytes live in an archive apart from the policy.
    #[derive(Default)]
    struct MockKeys {
        /// Whether deletion is allowed, by key name.
        policy: BTreeMap<String, bool>,
        archive: std::collections::BTreeSet<String>,
        /// The next DELETE removes the policy and then fails.
        fail_archive_delete: bool,
    }

    #[test]
    fn end_to_end_against_local_mock_openbao_http_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let keys: Arc<Mutex<MockKeys>> = Arc::new(Mutex::new(MockKeys::default()));
        let server_keys = Arc::clone(&keys);

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut parts = req.split("\r\n\r\n");
                let head = parts.next().unwrap_or("");
                let body = parts.next().unwrap_or("");
                assert!(head.contains("X-Vault-Token: lab-tok"));
                let mut first = head.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("");
                let path = first.next().unwrap_or("");

                let (status, resp_body) = handle_mock(&server_keys, method, path, body);
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let url = format!("http://{addr}");
        let transport = Arc::new(LabHttpTransport::new(&url, true).unwrap());
        let holder = OpenBaoTransitKeyHolder::with_transport(
            OpenBaoConfig {
                base_url: url,
                mount: "transit".to_owned(),
                token: OpenBaoToken::new("lab-tok"),
                allow_insecure_http_lab: true,
            },
            transport,
        )
        .unwrap();
        let ds = DatasetId::from_bytes([0x55; 16]);
        let ep = WekEpoch::INITIAL;
        let mut rng = SeededRng::new(1);

        assert!(holder.capabilities().can_confirm_destroy);
        holder.create_wek(ds, ep, &mut rng).unwrap();
        assert_eq!(
            holder.create_wek(ds, ep, &mut rng).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );

        assert!(holder.wek_exists(ds, ep).unwrap());
        assert!(!holder.wek_exists(ds, WekEpoch::new(2)).unwrap());

        let wrapped = holder
            .wrap(ds, ep, b"aad-x", b"secret-kd-32", &mut rng)
            .unwrap();
        assert_eq!(
            holder.unwrap(ds, ep, b"aad-x", &wrapped).unwrap(),
            b"secret-kd-32"
        );
        assert_eq!(
            holder
                .unwrap(ds, ep, b"aad-y", &wrapped)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        // Until the key is to be destroyed, OpenBao itself refuses to delete it.
        assert!(keys.lock().unwrap().policy.values().all(|allowed| !allowed));
        // The server fails half way: the key looks absent, but its bytes are still stored.
        keys.lock().unwrap().fail_archive_delete = true;
        assert!(holder.destroy_wek(ds, ep).is_err());
        assert!(!holder.wek_exists(ds, ep).unwrap());
        assert_eq!(keys.lock().unwrap().archive.len(), 1);
        // The confirmation comes only once they are gone.
        assert!(holder.destroy_wek(ds, ep).unwrap().confirmed);
        assert!(keys.lock().unwrap().archive.is_empty());
        // Repeating the request is harmless and gives the same answer.
        assert!(holder.destroy_wek(ds, ep).unwrap().confirmed);
        assert_eq!(
            holder
                .unwrap(ds, ep, b"aad-x", &wrapped)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        let wrap = holder.wrap(ds, ep, b"aad-x", b"secret-kd-32", &mut rng);
        assert_eq!(wrap.unwrap_err().kind(), ErrorKind::NotFound);
        assert!(keys.lock().unwrap().archive.is_empty());
        drop(holder);
        drop(handle);
    }

    fn handle_mock(keys: &Mutex<MockKeys>, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut map = keys.lock().unwrap();
        if let Some(rest) = path.strip_prefix("/v1/transit/keys/") {
            if let Some(name) = rest.strip_suffix("/config") {
                if method == "POST"
                    && let Some(allowed) = map.policy.get_mut(name)
                {
                    *allowed = body.contains("true");
                    return (204, String::new());
                }
                return (404, String::new());
            }
            return match method {
                "GET" if map.policy.contains_key(rest) => (200, "{}".to_owned()),
                "GET" => (404, String::new()),
                "POST" => {
                    map.policy.insert(rest.to_owned(), false);
                    map.archive.insert(rest.to_owned());
                    (204, String::new())
                }
                "DELETE" if map.policy.get(rest) == Some(&true) => {
                    map.policy.remove(rest);
                    if std::mem::take(&mut map.fail_archive_delete) {
                        return (500, String::new());
                    }
                    map.archive.remove(rest);
                    (204, String::new())
                }
                "DELETE" => (400, String::new()),
                _ => (405, String::new()),
            };
        }
        if let Some(name) = path.strip_prefix("/v1/transit/encrypt/") {
            // Like OpenBao for a token that may create keys.
            if !map.policy.contains_key(name) {
                map.policy.insert(name.to_owned(), false);
                map.archive.insert(name.to_owned());
            }
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            let pt = v["plaintext"].as_str().unwrap();
            let ctx = v["context"].as_str().unwrap();
            let ct = format!("vault:v1:{ctx}:{pt}");
            return (
                200,
                serde_json::json!({ "data": { "ciphertext": ct } }).to_string(),
            );
        }
        if let Some(name) = path.strip_prefix("/v1/transit/decrypt/") {
            if !map.policy.contains_key(name) {
                return (400, String::new());
            }
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            let ct = v["ciphertext"].as_str().unwrap();
            let ctx = v["context"].as_str().unwrap();
            let Some(rest) = ct.strip_prefix("vault:v1:") else {
                return (400, String::new());
            };
            let Some((got_ctx, pt)) = rest.split_once(':') else {
                return (400, String::new());
            };
            if got_ctx != ctx {
                return (400, String::new());
            }
            return (
                200,
                serde_json::json!({ "data": { "plaintext": pt } }).to_string(),
            );
        }
        (404, String::new())
    }
}
