// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! RPC over TLS (RFC 9289): the step before [`crate::conn::serve_connection`].
//!
//! A client that wants TLS opens the connection with a NULL call of flavour `AUTH_TLS`. The server
//! answers `STARTTLS`, both sides do a TLS 1.3 handshake on the same connection, and all calls follow
//! inside it. A connection that starts with anything else goes on in clear text. The probe counts only as
//! the first message; later, and inside TLS, `AUTH_TLS` is refused like any unknown flavour.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::program::RpcService;
use crate::rpc::{AUTH_TLS, parse_call, reply_starttls};

/// The protocol name both sides must agree on in the handshake (RFC 9289 section 8.2).
pub const ALPN: &[u8] = b"sunrpc";
/// Time for the rest of the probe, the answer and the handshake together.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Length of the probe with its record mark. It has no variable part.
const PROBE_LEN: usize = 44;
/// The probe; `None` where the client chooses (transaction id, program, version).
const PROBE: [Option<u8>; PROBE_LEN] = {
    let mut p = [Some(0u8); PROBE_LEN];
    p[0] = Some(0x80); // last fragment,
    p[3] = Some(40); // 40 bytes
    p[15] = Some(2); // RPC version
    p[31] = Some(AUTH_TLS as u8);
    let mut i = 0;
    while i < 4 {
        p[4 + i] = None;
        p[16 + i] = None;
        p[20 + i] = None;
        i += 1;
    }
    p
};

/// A stream that first gives back what was read from it to look at the first message.
#[derive(Debug)]
pub struct Replay<S> {
    head: [u8; PROBE_LEN],
    from: usize,
    to: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let left = this.head.get(this.from..this.to).unwrap_or_default();
        if left.is_empty() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let n = left.len().min(buf.remaining());
        buf.put_slice(left.get(..n).unwrap_or_default());
        this.from += n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// How a connection goes on after its first message.
#[derive(Debug)]
pub enum Opened<S> {
    /// In clear text; nothing that was read is lost.
    Clear(Replay<S>),
    /// Inside TLS. If the configuration asks for client certificates, the client has shown a valid one.
    Tls(Box<TlsStream<S>>),
}

/// Why [`open`] gave up; the connection is closed.
#[derive(Debug)]
#[non_exhaustive]
pub enum OpenError {
    /// The peer closed it before it said anything.
    Closed,
    /// Reading or writing failed before the handshake.
    Io(io::ErrorKind),
    /// The rest of the first message or the handshake took too long.
    Timeout,
    /// The handshake failed, for example because of a missing or unknown client certificate.
    Handshake(io::Error),
    /// The client did not name the protocol `sunrpc` in the handshake.
    Alpn,
}

/// Whether `head` can still become the probe.
fn may_be_probe(head: &[u8]) -> bool {
    head.iter()
        .zip(PROBE)
        .all(|(have, want)| want.is_none_or(|want| *have == want))
}

/// Reads the first message of `stream` and, if it asks for TLS, does the handshake with what `config`
/// returns. The wait for the first byte is bounded by the stream itself, everything after it by `limit`.
///
/// Nothing behind the probe is read before the handshake, so clear text that somebody put there never
/// counts as part of the protected session.
///
/// # Errors
///
/// An [`OpenError`]; the stream is closed then.
pub async fn open<S, F>(
    mut stream: S,
    service: &RpcService,
    config: F,
    limit: Duration,
) -> Result<Opened<S>, OpenError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = Arc<ServerConfig>>,
{
    let mut head = [0u8; PROBE_LEN];
    let mut to = stream
        .read(&mut head)
        .await
        .map_err(|e| OpenError::Io(e.kind()))?;
    if to == 0 {
        return Err(OpenError::Closed);
    }
    let rest = async {
        while to < PROBE_LEN && may_be_probe(head.get(..to).unwrap_or_default()) {
            let free = head.get_mut(to..).unwrap_or_default();
            match stream.read(free).await {
                // The driver sees the end too.
                Ok(0) => break,
                Ok(n) => to += n,
                Err(e) => return Err(OpenError::Io(e.kind())),
            }
        }
        let xid = (to == PROBE_LEN && may_be_probe(&head))
            .then(|| parse_call(head.get(4..).unwrap_or_default()).ok())
            .flatten()
            .filter(|call| service.serves(call.program, call.version))
            .map(|call| call.xid);
        let Some(xid) = xid else {
            return Ok(Opened::Clear(Replay {
                head,
                from: 0,
                to,
                inner: stream,
            }));
        };
        let config = config.await;
        let answered = async {
            stream.write_all(&reply_starttls(xid)).await?;
            stream.flush().await
        };
        answered.await.map_err(|e| OpenError::Io(e.kind()))?;
        let tls = TlsAcceptor::from(config)
            .accept(stream)
            .await
            .map_err(OpenError::Handshake)?;
        // Without this a client of another protocol could be led here with a certificate that fits both.
        if tls.get_ref().1.alpn_protocol() != Some(ALPN) {
            return Err(OpenError::Alpn);
        }
        Ok(Opened::Tls(Box::new(tls)))
    };
    tokio::time::timeout(limit, rest)
        .await
        .unwrap_or(Err(OpenError::Timeout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::frame;
    use crate::rpc::encode_call;

    fn service() -> RpcService {
        RpcService::new(vec![Arc::new(crate::rpcbind::RpcbindProgram::new(
            Arc::default(),
        ))])
    }

    async fn no_config() -> Arc<ServerConfig> {
        // A handshake that starts anyway ends in the time limit, which no test here accepts.
        std::future::pending().await
    }

    /// Whatever is not exactly the probe goes on in clear text, byte for byte, however it was cut.
    #[tokio::test]
    async fn everything_else_is_given_back_unchanged() {
        let call = |program, version, procedure, flavor, body: &[u8], args: &[u8]| {
            frame(&encode_call(
                9,
                program,
                version,
                procedure,
                (flavor, body),
                args,
            ))
            .unwrap()
        };
        let mut two = call(100_000, 2, 0, 0, &[], &[]);
        two.extend(call(100_000, 2, 0, AUTH_TLS, &[], &[]));
        for (what, bytes) in [
            ("a NULL call", call(100_000, 2, 0, 0, &[], &[])),
            (
                "not the NULL procedure",
                call(100_000, 2, 3, AUTH_TLS, &[], &[]),
            ),
            ("a body", call(100_000, 2, 0, AUTH_TLS, &[0; 4], &[])),
            ("arguments", call(100_000, 2, 0, AUTH_TLS, &[], &[0; 4])),
            ("an unknown program", call(77, 2, 0, AUTH_TLS, &[], &[])),
            (
                "an unknown version",
                call(100_000, 9, 0, AUTH_TLS, &[], &[]),
            ),
            (
                "cut off",
                call(100_000, 2, 0, AUTH_TLS, &[], &[])[..43].to_vec(),
            ),
            ("one byte", vec![0x80]),
            ("the probe as second message", two),
        ] {
            for step in [1, 7, 4096] {
                let (mut client, server) = tokio::io::duplex(4096);
                let sent = bytes.clone();
                let sending = tokio::spawn(async move {
                    for part in sent.chunks(step) {
                        client.write_all(part).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                });
                let opened = open(server, &service(), no_config(), HANDSHAKE_TIMEOUT).await;
                let mut stream = match opened {
                    Ok(Opened::Clear(stream)) => Some(stream),
                    _ => None,
                }
                .expect(what);
                let mut got = Vec::new();
                stream.read_to_end(&mut got).await.unwrap();
                sending.await.unwrap();
                assert_eq!(got, bytes, "{what}, {step} bytes at a time");
            }
        }
    }

    #[tokio::test]
    async fn half_a_probe_does_not_hold_the_connection() {
        let (mut client, server) = tokio::io::duplex(4096);
        let probe = frame(&encode_call(9, 100_000, 2, 0, (AUTH_TLS, &[]), &[])).unwrap();
        client.write_all(&probe[..20]).await.unwrap();
        let opened = open(server, &service(), no_config(), Duration::from_millis(50)).await;
        assert!(matches!(opened, Err(OpenError::Timeout)), "{opened:?}");
        let (client, server) = tokio::io::duplex(4096);
        drop(client);
        let opened = open(server, &service(), no_config(), HANDSHAKE_TIMEOUT).await;
        assert!(matches!(opened, Err(OpenError::Closed)), "{opened:?}");
    }
}
