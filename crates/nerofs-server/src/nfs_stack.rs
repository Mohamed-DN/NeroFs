// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The NFS composition (WP-MB2, R-MB2-1, R-MB2-18): open the datasets, build the export table and
//! the RPC services, adapt them to the handler seam, publish the listener ports to rpcbind and
//! close everything on shutdown.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Weak};

use nerofs_core::config::{Config, ListenerConfig, Protocol, SpacesConfig};
use nerofs_core::rand::{OsRng, Rng};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_nfs::audit::LogLimiter;
use nerofs_nfs::conn::{CloseReason, ConnOptions, serve_connection};
use nerofs_nfs::handle::HandleRegistry;
use nerofs_nfs::starttls::{self, HANDSHAKE_TIMEOUT, OpenError, Opened};
use nerofs_nfs::waiting::Waiting;
use nerofs_nfs::{
    BlockingGate, ConnContext, Dataset, ExportTable, MountProgram, MountTable, NfsEndpoint,
    NfsProgram, PortTable, RpcService, RpcbindProgram, SharedExports,
};
use nerofs_security::Identity;
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::audit::AuditSettings;
use crate::conn::{AcceptedConnection, HandlerFuture, HandlerRegistry, ProtocolHandler};
use crate::datasets::{AdminDataset, FailedDataset, OpenDataset, open_each};
use crate::hardening::dirty_files_per_dataset;
use crate::limits::Rules;
use crate::metrics::HealthSource;
use crate::spaces::Spaces;
use crate::storage::StorageServices;
use crate::tls::Certificates;

/// Serves RPC on accepted connections (the adapter between the handler seam and the driver).
pub struct NfsHandler {
    service: Arc<RpcService>,
    options: ConnOptions,
    /// By listener name; the others speak clear text only.
    tls: HashMap<String, Arc<Certificates>>,
}

impl std::fmt::Debug for NfsHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NfsHandler")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

impl NfsHandler {
    /// A handler for `service` with the default connection limits.
    #[must_use]
    pub fn new(service: Arc<RpcService>) -> Self {
        Self {
            service,
            options: ConnOptions::default(),
            tls: HashMap::new(),
        }
    }

    fn with_tls(mut self, tls: HashMap<String, Arc<Certificates>>) -> Self {
        self.tls = tls;
        self
    }

    /// The same handler with other limits (tests use short ones).
    #[must_use]
    pub fn with_options(mut self, options: ConnOptions) -> Self {
        self.options = options;
        self
    }
}

impl ProtocolHandler for NfsHandler {
    fn serve(&self, conn: AcceptedConnection) -> HandlerFuture {
        let service = Arc::clone(&self.service);
        let options = self.options.clone();
        let tls = self.tls.get(&*conn.listener).cloned();
        Box::pin(async move {
            let auth = conn.stream.auth_handle();
            let mut ctx = ConnContext::new(
                conn.peer,
                conn.local,
                Arc::clone(&conn.zone.name),
                Arc::clone(&conn.listener),
                move || auth.mark_authenticated(),
            );
            if let Identity::Vouched(caller) = &conn.zone.identity {
                ctx = ctx
                    .with_identity(caller.uid, caller.gid, &caller.groups)
                    .with_caller(&caller.person, &caller.device);
            }
            // Small replies should not wait for a full segment.
            let _ = conn.stream.set_nodelay(true);
            let ends = Ends {
                shutdown: Box::pin(conn.shutdown_signal()),
                withdrawn: Box::pin(conn.withdrawn_signal()),
            };
            let Some(tls) = tls else {
                return drive(conn.stream, ctx, service, options, ends).await;
            };
            let (stopping, gone) = (conn.shutdown_signal(), conn.withdrawn_signal());
            let opened = tokio::select! {
                opened = starttls::open(
                    conn.stream,
                    &service,
                    Arc::clone(&tls).current(),
                    HANDSHAKE_TIMEOUT,
                ) => opened,
                () = stopping => return,
                () = gone => return,
            };
            match opened {
                Ok(Opened::Clear(stream)) => {
                    if tls.required() {
                        ctx = ctx.with_tls_missing();
                    }
                    drive(stream, ctx, service, options, ends).await;
                }
                Ok(Opened::Tls(stream)) => {
                    tracing::debug!(peer = %ctx.peer_ip(), listener = %ctx.listener, "NFS over TLS");
                    let shown = stream.get_ref().1.peer_certificates();
                    if let Some(certificate) = shown.and_then(<[_]>::first) {
                        accepted(&ctx, certificate);
                    }
                    drive(*stream, ctx, service, options, ends).await;
                }
                Err(OpenError::Closed) => {}
                Err(reason) => refused(&ctx, &reason),
            }
        })
    }
}

/// The most bytes of a reason in the log.
const REASON: usize = 200;

/// The start of what `reason` says. A TLS error repeats fields of the peer's certificate, and those are as long as
/// the peer likes.
fn short(reason: &OpenError) -> String {
    use std::fmt::Write;

    struct Cut(String);
    impl Write for Cut {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            let left = REASON - self.0.len();
            if s.len() <= left {
                self.0.push_str(s);
                return Ok(());
            }
            self.0.push_str(&s[..s.floor_char_boundary(left)]);
            Err(std::fmt::Error)
        }
    }
    let mut cut = Cut(String::new());
    if write!(cut, "{reason:?}").is_err() {
        cut.0.push_str("...");
    }
    cut.0
}

/// Records a connection that never came to its first call. Peers of a trusted zone only get here, but
/// one that tries again and again must not fill the log.
fn refused(ctx: &ConnContext, reason: &OpenError) {
    static LOG: LazyLock<LogLimiter> = LazyLock::new(LogLimiter::new);
    if let Some(suppressed_before) = LOG.allow() {
        tracing::warn!(
            target: "audit",
            event = "tls_refused",
            listener = %ctx.listener,
            peer = %ctx.peer_ip(),
            zone = %ctx.zone,
            reason = short(reason),
            suppressed_before,
            "no TLS session"
        );
    }
}

/// Records which computer came in, by the SHA-256 of its certificate as `openssl x509 -fingerprint -sha256`
/// shows it.
fn accepted(ctx: &ConnContext, certificate: &[u8]) {
    static LOG: LazyLock<LogLimiter> = LazyLock::new(LogLimiter::new);
    if let Some(suppressed_before) = LOG.allow() {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, certificate);
        let hex: Vec<String> = digest.as_ref().iter().map(|b| format!("{b:02X}")).collect();
        tracing::info!(
            target: "audit",
            event = "tls_client",
            listener = %ctx.listener,
            peer = %ctx.peer_ip(),
            zone = %ctx.zone,
            certificate = hex.join(":"),
            suppressed_before,
            "a computer showed its certificate"
        );
    }
}

/// What ends a connection from outside.
struct Ends {
    shutdown: Pin<Box<dyn Future<Output = ()> + Send>>,
    withdrawn: Pin<Box<dyn Future<Output = ()> + Send>>,
}

async fn drive<S>(
    stream: S,
    ctx: ConnContext,
    service: Arc<RpcService>,
    options: ConnOptions,
    mut ends: Ends,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ctx = Arc::new(ctx);
    let serving = serve_connection(stream, Arc::clone(&ctx), service, options, ends.shutdown);
    tokio::pin!(serving);
    let reason = tokio::select! {
        reason = &mut serving => reason,
        () = &mut ends.withdrawn => {
            ctx.withdraw();
            serving.await
        }
    };
    let peer = ctx.peer.ip();
    match reason {
        CloseReason::PeerClosed | CloseReason::Shutdown => {
            tracing::debug!(%peer, ?reason, "RPC connection closed");
        }
        _ => tracing::info!(%peer, ?reason, "RPC connection closed"),
    }
}

/// Everything MB-2 puts behind the `nfs` and `rpcbind` protocols.
pub struct NfsStack {
    datasets: Vec<OpenDataset>,
    /// Held while the datasets are open: it owns the locks on key holder directories.
    _services: StorageServices,
    failed: Vec<FailedDataset>,
    spaces: Option<OpenSpaces>,
    exports: Weak<SharedExports>,
    nfs: Arc<NfsHandler>,
    rpcbind: Arc<NfsHandler>,
    ports: Arc<PortTable>,
    /// `nfs` listeners in configuration order: name and bound zones.
    listeners: Vec<(String, Vec<String>)>,
}

/// The spaces, and what keeps their dataset open: [`Spaces`] itself does not.
struct OpenSpaces {
    spaces: Arc<Spaces>,
    _dataset: Arc<dyn Dataset>,
}

impl std::fmt::Debug for NfsStack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NfsStack")
            .field("datasets", &self.datasets)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl NfsStack {
    /// Opens every `[[dataset]]` (journal recovery runs here) and builds the services.
    ///
    /// A dataset that does not open does not stop the others: it is logged as an error and listed
    /// by [`NfsStack::failed`], its exports refuse a mount, and clients that still have one mounted
    /// are told to try again later. It stays closed until the next start.
    ///
    /// # Errors
    ///
    /// No dataset opens, two datasets share a directory, or an export names a dataset that is not
    /// configured. The datasets already opened are closed again.
    pub fn open(config: &Config) -> Result<Self> {
        Self::open_with_state(config, None)
    }

    /// As [`NfsStack::open`]. `state_dir` is the server's own directory, which `[audit]` needs, and in which
    /// the note about many changed files outlives a restart.
    ///
    /// # Errors
    ///
    /// As [`NfsStack::open`], or `[audit]` without a directory.
    pub fn open_with_state(config: &Config, state_dir: Option<&Path>) -> Result<Self> {
        if config.audit.is_some() && state_dir.is_none() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "[audit] needs the server's own directory: start it with systemd, as the package does, or set STATE_DIRECTORY \
                 to a directory of the server's account",
            ));
        }
        // Before anything is opened: with files that are missing or wrong the server does not start.
        let tls = certificates(config)?;
        for note in beside_tls(config) {
            tracing::warn!("{note}");
        }
        let services = StorageServices::open(config)?;
        let max_dirty_files = dirty_files_per_dataset(config);
        let (datasets, mut failed) = open_each(
            config,
            |cfg| services.check(cfg),
            |cfg| {
                // A pool of its own (4 threads): on a shared one, four calls stuck on a disk that hangs
                // would stop every dataset. 64 datasets have 256 such threads.
                let backend: Arc<dyn IoBackend> =
                    Arc::new(BlockingPool::new(BlockingPoolConfig::default())?);
                let mut open = OpenDataset::open(cfg, &backend, &services, max_dirty_files)?;
                if let (Some(audit), Some(dir)) = (&config.audit, state_dir)
                    && audit.datasets.contains(&cfg.name)
                {
                    open.record(AuditSettings {
                        dir: dir.join("state").join("audit").join(open.id().to_string()),
                        opened: audit.opened,
                        strict: audit.strict,
                        keep_days: audit.keep_days,
                        max_bytes: audit.max_size_mib << 20,
                    })?;
                }
                if let Some(changes) = &cfg.many_changes {
                    open.watch_changes(changes, state_dir)?;
                } else if let Some(dir) = state_dir {
                    crate::many_changes::not_watched(&cfg.name, open.id(), dir);
                }
                open.limit_users(Rules::new(config, cfg));
                Ok(open)
            },
        )?;
        for f in &failed {
            tracing::error!(dataset = %f.name, error = %f.error, "dataset not opened; it is not served");
        }
        if datasets.is_empty() && !failed.is_empty() {
            return Err(failed.remove(0).error);
        }
        match Self::build(config, datasets, failed, services, tls) {
            Ok(stack) => Ok(stack),
            Err((e, datasets)) => {
                close_all(datasets);
                Err(e)
            }
        }
    }

    fn build(
        config: &Config,
        datasets: Vec<OpenDataset>,
        failed: Vec<FailedDataset>,
        services: StorageServices,
        tls: HashMap<String, Arc<Certificates>>,
    ) -> std::result::Result<Self, (Error, Vec<OpenDataset>)> {
        let mut by_name: HashMap<String, Arc<dyn Dataset>> = HashMap::new();
        let mut handles = HandleRegistry::new();
        for d in &datasets {
            by_name.insert(d.name().to_owned(), d.dataset());
            handles.insert(d.id(), d.keys());
        }
        for f in &failed {
            // A copy that is open under the same id keeps its keys.
            if let (Some(id), Some(keys)) = (f.id, &f.keys)
                && !handles.contains(id)
            {
                handles.insert(id, Arc::clone(keys));
            }
        }
        let not_open: HashSet<String> = failed.iter().map(|f| f.name.clone()).collect();
        let exports =
            match ExportTable::from_config(&config.exports, &by_name, &not_open, Arc::new(handles))
            {
                Ok(t) => Arc::new(SharedExports::new(t)),
                Err(e) => return Err((e, datasets)),
            };
        let spaces = config
            .spaces
            .as_ref()
            .and_then(|s| open_spaces(s, &datasets, &failed, &exports));
        let ports = Arc::new(PortTable::new());
        // MOUNT and NFS share the permits of each dataset (R-MB2-10), and each connection takes its
        // share of them (R-MB2-26 L-5).
        let gate = BlockingGate::for_datasets(datasets.len());
        // The write verifier changes on every start (PC-72): a random nonce per process.
        let boot_nonce = match OsRng.next_u64() {
            Ok(n) => n,
            Err(e) => return Err((e, datasets)),
        };
        let mount = MountProgram::new(
            Arc::clone(&exports),
            Arc::new(MountTable::new()),
            gate.clone(),
        );
        let offered = Arc::downgrade(&exports);
        let nfs = NfsProgram::new(exports, gate, boot_nonce);
        let nfs_service = Arc::new(RpcService::new(vec![Arc::new(mount), Arc::new(nfs)]));
        let rpcbind_service = Arc::new(RpcService::new(vec![Arc::new(RpcbindProgram::new(
            Arc::clone(&ports),
        ))]));
        // One pre-authentication budget for every connection of the process (R-MB2-27).
        let mut options = ConnOptions::default();
        if let Some(memory) = crate::memory::usable() {
            options.replies = Arc::new(Waiting::for_memory(memory));
            options.requests = Arc::new(Waiting::for_memory(memory));
        }
        let listeners = config
            .listeners
            .iter()
            .filter(|l| l.protocol == Protocol::Nfs)
            .map(|l| (l.name.clone(), l.zones.clone()))
            .collect();
        Ok(Self {
            datasets,
            _services: services,
            failed,
            spaces,
            exports: offered,
            nfs: Arc::new(
                NfsHandler::new(nfs_service)
                    .with_options(options.clone())
                    .with_tls(tls),
            ),
            rpcbind: Arc::new(NfsHandler::new(rpcbind_service).with_options(options)),
            ports,
            listeners,
        })
    }

    /// Registers the `nfs` and `rpcbind` handlers.
    pub fn register(&self, registry: &mut HandlerRegistry) {
        registry.register(
            Protocol::Nfs,
            Arc::clone(&self.nfs) as Arc<dyn ProtocolHandler>,
        );
        registry.register(
            Protocol::Rpcbind,
            Arc::clone(&self.rpcbind) as Arc<dyn ProtocolHandler>,
        );
    }

    /// Tells rpcbind where the `nfs` listeners are (call after the server started, so listeners
    /// on port 0 report the port they got).
    pub fn publish_ports(&self, local_addrs: &[(String, SocketAddr)]) {
        let endpoints = self
            .listeners
            .iter()
            .filter_map(|(name, zones)| {
                local_addrs
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, addr)| NfsEndpoint {
                        ip: addr.ip(),
                        port: addr.port(),
                        zones: zones.clone(),
                    })
            })
            .collect();
        self.ports.set(endpoints);
    }

    /// The health view of every dataset, for the metrics endpoint. It does not keep a dataset open.
    #[must_use]
    pub fn health_sources(&self) -> Vec<Arc<dyn HealthSource>> {
        self.datasets.iter().map(OpenDataset::health).collect()
    }

    /// The view of every dataset for the admin channel. It does not keep a dataset open.
    #[must_use]
    pub fn admin_datasets(&self) -> Vec<Arc<dyn AdminDataset>> {
        self.datasets.iter().map(OpenDataset::admin).collect()
    }

    /// The spaces of `[spaces]`, if their dataset is open.
    #[must_use]
    pub fn spaces(&self) -> Option<Arc<Spaces>> {
        self.spaces.as_ref().map(|s| Arc::clone(&s.spaces))
    }

    /// What is offered on the network now. It does not keep a dataset open.
    #[must_use]
    pub fn exports(&self) -> Weak<SharedExports> {
        Weak::clone(&self.exports)
    }

    /// The configured datasets that did not open.
    #[must_use]
    pub fn failed(&self) -> &[FailedDataset] {
        &self.failed
    }

    /// An opened dataset by name.
    #[must_use]
    pub fn dataset(&self, name: &str) -> Option<&OpenDataset> {
        self.datasets.iter().find(|d| d.name() == name)
    }

    /// Closes every dataset (journal sync, apply, checkpoint). Drop the `HandlerRegistry` and the
    /// `Server` first: they hold the handlers that hold the datasets.
    ///
    /// # Errors
    ///
    /// The first close error (every dataset is still attempted).
    pub fn close(self) -> Result<()> {
        let Self {
            datasets,
            nfs,
            rpcbind,
            spaces,
            ..
        } = self;
        drop(spaces);
        drop(nfs);
        drop(rpcbind);
        // All at once, so that several slow uploads end together and not one after the other.
        datasets.iter().for_each(OpenDataset::request_stop);
        let mut first: Option<Error> = None;
        for d in datasets {
            if let Err(e) = d.close() {
                tracing::error!(error = %e, "dataset not closed cleanly");
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }
}

/// The certificates of every listener that has a `tls` table, by its name.
pub(crate) fn certificates(config: &Config) -> Result<HashMap<String, Arc<Certificates>>> {
    config
        .listeners
        .iter()
        .filter_map(|l| l.tls.as_ref().map(|tls| (l, tls)))
        .map(|(l, tls)| {
            let open = Certificates::open(tls)
                .map_err(|e| Error::new(e.kind(), format!("listener \"{}\": {e}", l.name)))?;
            Ok((l.name.clone(), Arc::new(open)))
        })
        .collect()
}

/// Listeners that give in clear text what another one gives through TLS only, for the owner: which files somebody
/// gets at depends on the zone, not on the listener.
pub(crate) fn beside_tls(config: &Config) -> Vec<String> {
    let nfs = || {
        let all = config.listeners.iter();
        all.filter(|l| l.protocol == Protocol::Nfs)
    };
    let is_strict = |l: &ListenerConfig| l.tls.as_ref().is_some_and(|t| t.required);
    let mut notes = Vec::new();
    for clear in nfs().filter(|l| !is_strict(l)) {
        for strict in nfs().filter(|l| is_strict(l)) {
            if let Some(zone) = clear.zones.iter().find(|z| strict.zones.contains(z)) {
                notes.push(format!(
                    "listener \"{}\" serves zone \"{zone}\" in clear text too, with the same files that listener \"{}\" gives \
                     through TLS only",
                    clear.name, strict.name
                ));
            }
        }
    }
    notes
}

fn open_spaces(
    config: &SpacesConfig,
    datasets: &[OpenDataset],
    failed: &[FailedDataset],
    exports: &Arc<SharedExports>,
) -> Option<OpenSpaces> {
    let Some(open) = datasets.iter().find(|d| d.name() == config.dataset) else {
        // The reason is in the log already. Nobody is told that the files are gone.
        for id in failed.iter().filter(|f| f.name == config.dataset) {
            if let Some(id) = id.id {
                exports.set_unlisted(id, true);
            }
        }
        return None;
    };
    let dataset = open.dataset();
    let spaces = Arc::new(Spaces::new(config, &dataset, open.admin(), exports));
    match spaces.list() {
        Ok(list) => {
            tracing::info!(dataset = %config.dataset, spaces = list.spaces.len(), "spaces ready")
        }
        Err(e) => tracing::error!(
            dataset = %config.dataset, error = %e,
            "the spaces are not served; the reason is asked again with each `nerofs space` command"
        ),
    }
    Some(OpenSpaces {
        spaces,
        _dataset: dataset,
    })
}

fn close_all(datasets: Vec<OpenDataset>) {
    datasets.iter().for_each(OpenDataset::request_stop);
    for d in datasets {
        if let Err(e) = d.close() {
            tracing::error!(error = %e, "dataset not closed cleanly");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_in_the_log_is_short() {
        assert_eq!(short(&OpenError::Timeout), "Timeout");
        for sign in ["x", "\u{e9}", "\u{1f600}"] {
            let long = OpenError::Handshake(std::io::Error::other(sign.repeat(300_000)));
            let said = short(&long);
            assert!(said.starts_with("Handshake(") && said.ends_with("..."));
            assert!(said.len() <= REASON + 3, "{} bytes", said.len());
        }
    }
}
