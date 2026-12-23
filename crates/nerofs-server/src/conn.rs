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
    /// The local address the peer connected to (the interface the connection arrived on).
    pub local: SocketAddr,
    /// The zone the peer was classified into (bound to this listener).
    pub zone: ZoneInfo,
    /// Name of the listener that accepted the connection.
    pub listener: Arc<str>,
    pub(crate) shutdown: watch::Receiver<bool>,
    pub(crate) withdrawn: watch::Receiver<bool>,
}

impl AcceptedConnection {
    /// The peer's IP address in canonical form (an IPv4-mapped IPv6 address reduced to IPv4), the
    /// form zones and export host rules are matched on.
    #[must_use]
    pub fn peer_ip(&self) -> std::net::IpAddr {
        nerofs_core::net::canonical(self.peer.ip())
    }

    /// Whether the server has started to shut down.
    #[must_use]
    pub fn is_shutdown_requested(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// A future that completes when the server starts to shut down, independent of this value
    /// (so the stream can be moved out while a driver waits for the signal).
    pub fn shutdown_signal(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.shutdown.clone();
        async move {
            let _ = rx.wait_for(|stopping| *stopping).await;
        }
    }

    /// A future that completes when the network stops vouching for the peer (its device was removed,
    /// or now stands for somebody else): the handler then closes the connection at once. It never
    /// completes in a zone that goes by address only.
    pub fn withdrawn_signal(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.withdrawn.clone();
        async move {
            if rx.wait_for(|gone| *gone).await.is_err() {
                // The connection's own task is gone; there is nothing left to close.
                std::future::pending::<()>().await;
            }
        }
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

/// The accepted TCP stream with a pre-authentication idle timeout (TM-MP-02, R-MB1-11, R-MB1-22).
///
/// Until the owner marks the connection authenticated, a read, write or flush that stays pending
/// for longer than the listener's `pre_auth_idle_timeout_secs` fails with
/// [`io::ErrorKind::TimedOut`]; each timer restarts after an operation that makes progress. A
/// stalled peer that stops reading is therefore closed like a silent one. The timeout is sticky:
/// once it has fired, every later read and write fails with `TimedOut` too, so a handler that
/// ignores the first error cannot get a fresh window. After authentication the protocol must bound
/// its own writes (a deadline per reply); this type does not.
#[derive(Debug)]
pub struct ConnStream {
    inner: TcpStream,
    idle: Duration,
    authenticated: Arc<AtomicBool>,
    read_timer: Option<Pin<Box<Sleep>>>,
    write_timer: Option<Pin<Box<Sleep>>>,
    timed_out: bool,
    withdrawn: watch::Receiver<bool>,
}

impl Drop for ConnStream {
    /// What the kernel still holds for a peer that is no longer vouched for is thrown away: a reset
    /// instead of an ordinary close, which would go on delivering it.
    fn drop(&mut self) {
        if *self.withdrawn.borrow() {
            let _ = self.inner.set_zero_linger();
        }
    }
}

fn timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "pre-authentication idle timeout")
}

impl ConnStream {
    pub(crate) fn new(inner: TcpStream, idle: Duration, withdrawn: watch::Receiver<bool>) -> Self {
        Self {
            inner,
            idle,
            authenticated: Arc::new(AtomicBool::new(false)),
            read_timer: None,
            write_timer: None,
            timed_out: false,
            withdrawn,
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

    /// The operation returned `Pending`: keep waiting, or fail with `TimedOut` once the
    /// unauthenticated connection has been stuck for the idle time.
    fn stalled<T>(
        authenticated: &AtomicBool,
        timed_out: &mut bool,
        timer: &mut Option<Pin<Box<Sleep>>>,
        idle: Duration,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<T>> {
        if authenticated.load(Ordering::Acquire) {
            *timer = None;
            return Poll::Pending;
        }
        let sleep = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
        if sleep.as_mut().poll(cx).is_ready() {
            *timer = None;
            *timed_out = true;
            Poll::Ready(Err(timeout_error()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncRead for ConnStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.timed_out {
            return Poll::Ready(Err(timeout_error()));
        }
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(result) => {
                this.read_timer = None;
                Poll::Ready(result)
            }
            Poll::Pending => Self::stalled(
                &this.authenticated,
                &mut this.timed_out,
                &mut this.read_timer,
                this.idle,
                cx,
            ),
        }
    }
}

impl AsyncWrite for ConnStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.timed_out {
            return Poll::Ready(Err(timeout_error()));
        }
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(result) => {
                this.write_timer = None;
                Poll::Ready(result)
            }
            Poll::Pending => Self::stalled(
                &this.authenticated,
                &mut this.timed_out,
                &mut this.write_timer,
                this.idle,
                cx,
            ),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.timed_out {
            return Poll::Ready(Err(timeout_error()));
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(result) => {
                this.write_timer = None;
                Poll::Ready(result)
            }
            Poll::Pending => Self::stalled(
                &this.authenticated,
                &mut this.timed_out,
                &mut this.write_timer,
                this.idle,
                cx,
            ),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.timed_out {
            return Poll::Ready(Err(timeout_error()));
        }
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(result) => {
                this.write_timer = None;
                Poll::Ready(result)
            }
            Poll::Pending => Self::stalled(
                &this.authenticated,
                &mut this.timed_out,
                &mut this.write_timer,
                this.idle,
                cx,
            ),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
