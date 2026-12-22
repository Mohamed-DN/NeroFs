// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The server: bind every listener, accept behind the network gate, enforce limits, drain.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nerofs_core::config::{Config, ListenerConfig};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_nfs::audit::LogLimiter;
use nerofs_security::{
    Admission, DenyReason, Fabric, Identity, ListenerBinding, NetworkGate, PeerInfo, StaticFabric,
};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::conn::{AcceptedConnection, ConnStream, HandlerRegistry, ProtocolHandler};
use crate::listen::ListenSocket;
use crate::neronet::NeroNetFabric;

/// How long [`Server::run`] waits for handlers after shutdown is requested before it aborts them
/// (R-MB1-12).
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Pause after a failed `accept()` (for example out of file descriptors) so the loop cannot spin.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(50);

/// Tuning of [`Server::start`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerOptions {
    /// Time handlers get to finish after shutdown is requested.
    pub drain_timeout: Duration,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            drain_timeout: DRAIN_TIMEOUT,
        }
    }
}

impl ServerOptions {
    /// Options with a different drain timeout.
    #[must_use]
    pub const fn with_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.drain_timeout = drain_timeout;
        self
    }
}

/// Counters of what the gate did, shared by all listeners.
#[derive(Debug, Default)]
pub struct GateStats {
    accepted: AtomicU64,
    denied_unknown: AtomicU64,
    denied_unbound: AtomicU64,
    denied_not_vouched: AtomicU64,
    limited: AtomicU64,
    handled: AtomicU64,
}

/// A copy of the [`GateStats`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct StatsSnapshot {
    /// TCP connections accepted from the OS.
    pub accepted: u64,
    /// Closed because no zone rule matched the peer.
    pub denied_unknown: u64,
    /// Closed because the peer's zone is not bound to the listener (or not trusted for NFS).
    pub denied_unbound: u64,
    /// Closed because the zone's network does not say who the peer is.
    pub denied_not_vouched: u64,
    /// Closed at a connection limit.
    pub limited: u64,
    /// Handed to a protocol handler.
    pub handled: u64,
}

impl GateStats {
    /// The counters now.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            accepted: self.accepted.load(Ordering::Relaxed),
            denied_unknown: self.denied_unknown.load(Ordering::Relaxed),
            denied_unbound: self.denied_unbound.load(Ordering::Relaxed),
            denied_not_vouched: self.denied_not_vouched.load(Ordering::Relaxed),
            limited: self.limited.load(Ordering::Relaxed),
            handled: self.handled.load(Ordering::Relaxed),
        }
    }
}

/// Asks a running [`Server`] to stop: accept nothing more, drain, return.
#[derive(Debug, Clone)]
pub struct ShutdownHandle(Arc<watch::Sender<bool>>);

impl ShutdownHandle {
    /// Requests shutdown (idempotent).
    pub fn shutdown(&self) {
        self.0.send_replace(true);
    }
}

/// What [`Server::run`] reports when it returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DrainReport {
    /// Connections still running when the drain timeout ended; they were aborted.
    pub aborted: usize,
}

struct ReadyListener {
    socket: ListenSocket,
    name: Arc<str>,
    local: SocketAddr,
    binding: ListenerBinding,
    handler: Arc<dyn ProtocolHandler>,
    limits: Arc<Limits>,
    max_connections: usize,
    max_per_peer: usize,
    idle: Duration,
}

/// A started server: every listener is bound, nothing is accepted until [`Server::run`].
pub struct Server {
    listeners: Vec<ReadyListener>,
    gate: NetworkGate,
    fabric: Arc<dyn Fabric>,
    stats: Arc<GateStats>,
    shutdown: Arc<watch::Sender<bool>>,
    options: ServerOptions,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("listeners", &self.local_addrs())
            .finish_non_exhaustive()
    }
}

impl Server {
    /// Validates the config again, builds the gate and binds every listener. All or nothing: if
    /// anything fails no socket stays open. A config without listeners starts a server that
    /// opens nothing (the default).
    ///
    /// # Errors
    ///
    /// `InvalidConfig` when the config breaks a rule of `Config::validate` (for example a
    /// listener without zones) or the zones are ambiguous; `Unsupported` when a listener's
    /// protocol has no handler in `handlers`; `Io` when a bind fails.
    pub async fn start(
        config: &Config,
        handlers: &HandlerRegistry,
        options: ServerOptions,
    ) -> Result<Self> {
        config.validate()?;
        let zones = StaticFabric::new(&config.zones)
            .map_err(|e| Error::new(ErrorKind::InvalidConfig, e.to_string()))?;
        let fabric: Arc<dyn Fabric> = match &config.neronet {
            Some(neronet) => Arc::new(NeroNetFabric::start(zones, neronet)?),
            None => Arc::new(zones),
        };
        let gate = NetworkGate::new(Arc::clone(&fabric));

        // Everything that can be refused is refused before the first socket opens.
        let mut planned = Vec::new();
        for l in &config.listeners {
            let Some(handler) = handlers.get(l.protocol) else {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!(
                        "listener \"{}\": no handler for protocol {} in this build",
                        l.name, l.protocol
                    ),
                ));
            };
            let binding =
                ListenerBinding::new(&l.name, &l.zones, l.protocol.requires_trusted_zone())
                    .map_err(|e| Error::new(ErrorKind::InvalidConfig, e.to_string()))?;
            planned.push((l, handler, binding));
        }

        let mut listeners = Vec::new();
        for (l, handler, binding) in planned {
            let interface = config
                .neronet
                .as_ref()
                .filter(|n| l.zones.contains(&n.zone))
                .map(|n| Arc::from(n.interface.as_str()));
            listeners.push(bind(l, handler, binding, interface)?);
        }
        let (shutdown, _) = watch::channel(false);
        Ok(Self {
            listeners,
            gate,
            fabric,
            stats: Arc::new(GateStats::default()),
            shutdown: Arc::new(shutdown),
            options,
        })
    }

    /// Listener names with the address each one is bound to (resolves port 0).
    #[must_use]
    pub fn local_addrs(&self) -> Vec<(String, SocketAddr)> {
        self.listeners
            .iter()
            .map(|l| (l.name.to_string(), l.local))
            .collect()
    }

    /// A handle that makes [`Server::run`] return.
    #[must_use]
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle(Arc::clone(&self.shutdown))
    }

    /// The gate counters.
    #[must_use]
    pub fn stats(&self) -> Arc<GateStats> {
        Arc::clone(&self.stats)
    }

    /// Accepts until shutdown is requested, then stops accepting (the listening sockets close),
    /// tells every handler, waits up to the drain timeout for them and aborts the rest.
    pub async fn run(self) -> DrainReport {
        let mut stop = self.shutdown.subscribe();
        let mut tasks = JoinSet::new();
        for listener in self.listeners {
            tasks.spawn(accept_loop(
                listener,
                self.gate.clone(),
                Arc::clone(&self.fabric),
                Arc::clone(&self.stats),
                self.shutdown.subscribe(),
                self.options.drain_timeout,
            ));
        }
        let mut aborted = 0usize;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(n) => aborted = aborted.saturating_add(n),
                Err(e) => tracing::error!(error = %e, "listener task failed"),
            }
        }
        // With no listener there is nothing to join: still run until asked to stop.
        wait_for_shutdown(&mut stop).await;
        if aborted > 0 {
            tracing::warn!(aborted, "connections aborted after the drain timeout");
        }
        DrainReport { aborted }
    }
}

fn bind(
    l: &ListenerConfig,
    handler: Arc<dyn ProtocolHandler>,
    binding: ListenerBinding,
    interface: Option<Arc<str>>,
) -> Result<ReadyListener> {
    let on = interface
        .as_ref()
        .map(|i| format!(" on interface {i}"))
        .unwrap_or_default();
    let socket =
        ListenSocket::bind(SocketAddr::new(l.address, l.port), interface).map_err(|e| {
            Error::new(
                ErrorKind::Io,
                format!(
                    "listener \"{}\": cannot bind {}:{}{on}: {e}",
                    l.name, l.address, l.port
                ),
            )
            .with_source(e)
        })?;
    let local = socket.local_addr().map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("listener \"{}\": no local address: {e}", l.name),
        )
        .with_source(e)
    })?;
    tracing::info!(
        listener = %l.name,
        protocol = %l.protocol,
        address = %local,
        zones = ?l.zones,
        max_connections = l.max_connections,
        max_connections_per_peer = l.max_connections_per_peer,
        pre_auth_idle_timeout_secs = l.pre_auth_idle_timeout_secs,
        "listening"
    );
    if l.allow_remote && !nerofs_core::net::canonical(l.address).is_loopback() {
        tracing::warn!(
            listener = %l.name,
            address = %local,
            "this metrics listener accepts other hosts: it is unencrypted and has no login"
        );
    }
    Ok(ReadyListener {
        socket,
        name: Arc::from(l.name.as_str()),
        local,
        binding,
        handler,
        limits: Arc::new(Limits::default()),
        max_connections: usize::try_from(l.max_connections).unwrap_or(usize::MAX),
        max_per_peer: usize::try_from(l.max_connections_per_peer).unwrap_or(usize::MAX),
        idle: Duration::from_secs(u64::from(l.pre_auth_idle_timeout_secs)),
    })
}

/// Which limit closed a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LimitKind {
    PerPeer,
    Listener,
}

/// Connection counts of one listener (only connections that passed the gate are counted).
#[derive(Debug, Default)]
struct Limits {
    total: AtomicUsize,
    per_peer: Mutex<HashMap<IpAddr, usize>>,
    /// Bounds the log lines about refused connections, which a peer can cause at line rate.
    log: LogLimiter,
}

/// A slot in the limits; released on drop.
struct Slot {
    limits: Arc<Limits>,
    peer: IpAddr,
}

impl Limits {
    fn try_acquire(
        self: &Arc<Self>,
        peer: IpAddr,
        max_total: usize,
        max_per_peer: usize,
    ) -> Result<Slot, LimitKind> {
        let mut per_peer = self.per_peer.lock().unwrap_or_else(PoisonError::into_inner);
        let used = per_peer.get(&peer).copied().unwrap_or(0);
        if used >= max_per_peer {
            return Err(LimitKind::PerPeer);
        }
        if self.total.load(Ordering::Acquire) >= max_total {
            return Err(LimitKind::Listener);
        }
        per_peer.insert(peer, used.saturating_add(1));
        self.total.fetch_add(1, Ordering::AcqRel);
        Ok(Slot {
            limits: Arc::clone(self),
            peer,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut per_peer = self
            .limits
            .per_peer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = per_peer.get_mut(&self.peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                per_peer.remove(&self.peer);
            }
        }
        self.limits.total.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    // A closed channel (the server is gone) also means stop.
    let _ = rx.wait_for(|stopping| *stopping).await;
}

/// Errors of `accept` that belong to one dead connection, not to the listener.
fn is_per_connection_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted, TimedOut};
    matches!(
        e.kind(),
        ConnectionAborted | ConnectionReset | Interrupted | TimedOut
    )
}

/// Runs one listener until shutdown, then drains; returns how many connections were aborted.
async fn accept_loop(
    mut listener: ReadyListener,
    gate: NetworkGate,
    fabric: Arc<dyn Fabric>,
    stats: Arc<GateStats>,
    mut shutdown: watch::Receiver<bool>,
    drain_timeout: Duration,
) -> usize {
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => break,
            Some(finished) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(e) = finished
                    && e.is_panic()
                {
                    tracing::error!(listener = %listener.name, "a connection handler panicked");
                }
            }
            accepted = listener.socket.accept(&listener.name) => match accepted {
                Ok((stream, peer)) => {
                    stats.accepted.fetch_add(1, Ordering::Relaxed);
                    admit(
                        &listener, &gate, &*fabric, &stats, &shutdown, &mut tasks, stream, peer,
                    );
                }
                Err(e) => {
                    if is_per_connection_error(&e) {
                        // One dead connection says nothing about the listener: debug, no pause.
                        tracing::debug!(listener = %listener.name, error = %e, "accept failed for one connection");
                    } else {
                        // Out of descriptors or memory and the like: loud, and back off.
                        tracing::warn!(listener = %listener.name, error = %e, "accept failed");
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                    }
                }
            },
        }
    }
    // Stop accepting: the listening socket closes before anything else happens.
    let name = Arc::clone(&listener.name);
    drop(listener);
    tracing::info!(listener = %name, in_flight = tasks.len(), "listener stopped, draining");
    let drained = tokio::time::timeout(drain_timeout, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_ok() {
        return 0;
    }
    let left = tasks.len();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    left
}

/// The gate decision and the hand-over for one accepted connection. Synchronous on purpose: it
/// never reads from the stream.
#[allow(
    clippy::too_many_arguments,
    reason = "the state of the accept loop, used once"
)]
fn admit(
    listener: &ReadyListener,
    gate: &NetworkGate,
    fabric: &dyn Fabric,
    stats: &GateStats,
    shutdown: &watch::Receiver<bool>,
    tasks: &mut JoinSet<()>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
) {
    // Both addresses come from the accepted socket; nothing is read.
    let local = stream.local_addr().unwrap_or(listener.local);
    let info = PeerInfo::new(local, peer);
    let ip = info.peer_ip();
    let zone = match gate.admit(&listener.binding, &info) {
        Admission::Allow(zone) => zone,
        Admission::Deny { reason, .. } => {
            let counter = match reason {
                DenyReason::UnknownZone => &stats.denied_unknown,
                DenyReason::NotVouched(_) => &stats.denied_not_vouched,
                DenyReason::ZoneNotBound | DenyReason::ZoneNotTrusted => &stats.denied_unbound,
            };
            counter.fetch_add(1, Ordering::Relaxed);
            // Dropping the stream closes it; it was never read.
            drop(stream);
            return;
        }
    };
    let slot =
        match listener
            .limits
            .try_acquire(ip, listener.max_connections, listener.max_per_peer)
        {
            Ok(slot) => slot,
            Err(kind) => {
                stats.limited.fetch_add(1, Ordering::Relaxed);
                // The gate already logged this peer as allowed; the closure is its own audit event.
                if let Some(suppressed_before) = listener.limits.log.allow() {
                    tracing::warn!(
                    target: "audit",
                    event = "connection_limited",
                    listener = %listener.name,
                    peer = %ip,
                    zone = %zone.name,
                    decision = "deny",
                    reason = match kind {
                        LimitKind::PerPeer => "per_peer_limit",
                        LimitKind::Listener => "listener_limit",
                    },
                    suppressed_before,
                    "connection limit reached"
                    );
                }
                drop(stream);
                return;
            }
        };
    stats.handled.fetch_add(1, Ordering::Relaxed);
    let gone = fabric.withdrawn(&info, &zone);
    let caller = match &zone.identity {
        Identity::Vouched(caller) => Some(Arc::clone(caller)),
        _ => None,
    };
    let (withdraw, withdrawn) = watch::channel(false);
    let conn = AcceptedConnection {
        stream: ConnStream::new(stream, listener.idle),
        peer,
        local,
        zone,
        listener: Arc::clone(&listener.name),
        shutdown: shutdown.clone(),
        withdrawn,
    };
    let handler = Arc::clone(&listener.handler);
    let name = Arc::clone(&listener.name);
    tasks.spawn(async move {
        let _slot = slot;
        let mut serving = handler.serve(conn);
        tokio::select! {
            () = &mut serving => return,
            () = gone => {}
        }
        tracing::warn!(
            target: "audit",
            event = "caller_withdrawn",
            listener = %name,
            peer = %ip,
            person = caller.as_ref().map(|c| &*c.person),
            device = caller.as_ref().map(|c| &*c.device),
            "the network no longer vouches for this peer; its connection is closed"
        );
        withdraw.send_replace(true);
        serving.await;
    });
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{LimitKind, Limits, is_per_connection_error};
    use std::sync::Arc;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_per_peer_limit_counts_each_peer_address_separately() {
        let limits = Arc::new(Limits::default());
        let a = limits.try_acquire(ip("2001:db8::1"), 100, 2).unwrap();
        let _b = limits.try_acquire(ip("2001:db8::1"), 100, 2).unwrap();
        assert_eq!(
            limits.try_acquire(ip("2001:db8::1"), 100, 2).err(),
            Some(LimitKind::PerPeer)
        );
        // Other hosts of the same /64 have their own budget (an IPv6 LAN is one /64).
        let _c = limits.try_acquire(ip("2001:db8::2"), 3, 2).unwrap();
        assert_eq!(
            limits.try_acquire(ip("2001:db8::3"), 3, 2).err(),
            Some(LimitKind::Listener)
        );
        drop(a);
        limits.try_acquire(ip("2001:db8::1"), 100, 2).unwrap();
    }

    #[test]
    fn only_per_connection_accept_errors_skip_the_pause() {
        use std::io::{Error, ErrorKind};
        assert!(is_per_connection_error(&Error::from(
            ErrorKind::ConnectionAborted
        )));
        assert!(is_per_connection_error(&Error::from(
            ErrorKind::ConnectionReset
        )));
        assert!(!is_per_connection_error(&Error::from(
            ErrorKind::OutOfMemory
        )));
        assert!(!is_per_connection_error(&Error::from_raw_os_error(24))); // EMFILE
    }
}
