// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The protocol handler seam and the connection handed to it.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use nerofs_core::config::Protocol;
use nerofs_security::ZoneInfo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Sleep;

/// What a handler returns: the future that serves one connection until it ends.
pub type HandlerFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// A protocol adapter (NFS in MB-2). The server calls [`ProtocolHandler::serve`] once per
/// connection that passed the network gate and the connection limits, on its own task. The
/// handler owns the connection until it returns; when the server shuts down it learns of it
/// through [`AcceptedConnection::shutdown_requested`] and should finish in-flight work.
pub trait ProtocolHandler: Send + Sync + 'static {
    /// Serves one connection.
    fn serve(&self, conn: AcceptedConnection) -> HandlerFuture;
}

/// The handlers the server can start listeners for, by protocol.
#[derive(Default)]
pub struct HandlerRegistry {
    handlers: HashMap<Protocol, Arc<dyn ProtocolHandler>>,
}

impl std::fmt::Debug for HandlerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandlerRegistry")
            .field("protocols", &self.handlers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl HandlerRegistry {
    /// An empty registry: no listener can start.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the handler of `protocol`, replacing an earlier one.
    pub fn register(&mut self, protocol: Protocol, handler: Arc<dyn ProtocolHandler>) {
        self.handlers.insert(protocol, handler);
    }

    pub(crate) fn get(&self, protocol: Protocol) -> Option<Arc<dyn ProtocolHandler>> {
        self.handlers.get(&protocol).map(Arc::clone)
    }
}

/// A connection that passed the gate: the stream plus what the gate learned about the peer.
#[derive(Debug)]
pub struct AcceptedConnection {
    /// The stream. Reads time out while the connection is unauthenticated.
    pub stream: ConnStream,
    /// The peer's socket address (the TCP peer, never a claimed one).
    pub peer: SocketAddr,
    /// The zone the peer was classified into (bound to this listener).
    pub zone: ZoneInfo,
    /// Name of the listener that accepted the connection.
    pub listener: Arc<str>,
    pub(crate) shutdown: watch::Receiver<bool>,
}

impl AcceptedConnection {
    /// Whether the server has started to shut down.
    #[must_use]
    pub fn is_shutdown_requested(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Completes when the server starts to shut down (immediately if it already has). A handler
    /// then finishes the requests in flight and returns; the server aborts what remains after
    /// the drain timeout.
    pub async fn shutdown_requested(&mut self) {
        // An error means the server is gone, which is also a shutdown.
        let _ = self.shutdown.wait_for(|stopping| *stopping).await;
    }
}

/// A clonable switch that ends the pre-authentication idle timeout of a [`ConnStream`] (the
/// stream itself may be split or moved into a codec).
#[derive(Debug, Clone)]
pub struct AuthHandle(Arc<AtomicBool>);

impl AuthHandle {
    /// The peer has proved enough (the protocol decides what): stop timing out idle reads.
    pub fn mark_authenticated(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether [`AuthHandle::mark_authenticated`] was called.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// The accepted TCP stream with a pre-authentication idle timeout (TM-MP-02, R-MB1-11).
///
/// Until the owner marks the connection authenticated, a read that stays pending for longer than
/// the listener's `pre_auth_idle_timeout_secs` fails with [`io::ErrorKind::TimedOut`]; the timer
/// restarts after every read that returns. Writes are not timed here.
#[derive(Debug)]
pub struct ConnStream {
    inner: TcpStream,
    idle: Duration,
    authenticated: Arc<AtomicBool>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl ConnStream {
    pub(crate) fn new(inner: TcpStream, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            authenticated: Arc::new(AtomicBool::new(false)),
            timer: None,
        }
    }

    /// Ends the idle timeout (see [`AuthHandle`]).
    pub fn mark_authenticated(&self) {
        self.auth_handle().mark_authenticated();
    }

    /// A handle that can mark the connection authenticated from elsewhere.
    #[must_use]
    pub fn auth_handle(&self) -> AuthHandle {
        AuthHandle(Arc::clone(&self.authenticated))
    }

    /// Whether the connection has been marked authenticated.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire)
    }

    /// Sets `TCP_NODELAY` on the socket.
    ///
    /// # Errors
    ///
    /// The socket error.
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.inner.set_nodelay(nodelay)
    }
}

impl AsyncRead for ConnStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(result) => {
                this.timer = None;
                Poll::Ready(result)
            }
            Poll::Pending => {
                if this.authenticated.load(Ordering::Acquire) {
                    this.timer = None;
                    return Poll::Pending;
                }
                let idle = this.idle;
                let timer = this
                    .timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
                if timer.as_mut().poll(cx).is_ready() {
                    this.timer = None;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "pre-authentication idle timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl AsyncWrite for ConnStream {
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

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
