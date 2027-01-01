// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The health and metrics endpoint (step 3.0, `DEPLOYMENT_ARCHITECTURE.md` §10): a read-only HTTP
//! handler for listeners with `protocol = "metrics"`.
//!
//! | Path | Answer |
//! |---|---|
//! | `/healthz` | 200 while the process answers (liveness) |
//! | `/readyz` | 200 when every dataset accepts writes and the server is not stopping, else 503 with one line per reason |
//! | `/metrics` | The registry in OpenMetrics text format |
//!
//! Exposure rules:
//! - No listener exists unless the configuration names one, and it passes the network gate like
//!   every other (ADR-0008). `Config::validate` keeps it on a loopback address unless the listener
//!   says `allow_remote`.
//! - The endpoint has no login, so it says only what an anonymous local user may know: dataset ids,
//!   failure causes from a fixed list and counters. No dataset, export or file name, no path, no
//!   peer address and no error text (THREAT_MODEL TM-XT-04); those are in the log.
//! - A `Host` that is a DNS name is refused, so a web page cannot reach the endpoint through an
//!   administrator's browser by rebinding its own name to 127.0.0.1.
//! - One request per connection, a bounded header buffer and one deadline for the whole exchange.
//! - A scrape takes no lock of the data path and does no disk I/O: it reads atomics, and copies that the
//!   threads which look at something leave behind.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::http::uri::Authority;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use nerofs_core::id::DatasetId;
use nerofs_core::metrics::Metrics;
use nerofs_vfs::FailureCause;
use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeLabelSet, EncodeMetric, MetricEncoder};
use prometheus_client::metrics::MetricType;
use prometheus_client::metrics::counter::ConstCounter;
use prometheus_client::metrics::gauge::ConstGauge;

use crate::alerts::{AlertCode, OpenAlerts};
use crate::conn::{AcceptedConnection, HandlerFuture, ProtocolHandler};
use crate::scrub::{ScrubSample, check_name};
use crate::server::GateStats;
use crate::snapshots::{ORIGINS, SnapshotSample};

/// Time one connection gets from accept to the end of the reply.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time a connection still open at shutdown gets to finish: the datasets close only after it.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
/// Largest request head (hyper's minimum buffer size).
const MAX_HEAD_BYTES: usize = 8192;

const TEXT: &str = "text/plain; charset=utf-8";
const OPENMETRICS: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// What a dataset reports about itself at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DatasetSample {
    /// Why the dataset is read-only; empty while it is healthy.
    pub failures: Vec<FailureCause>,
    /// Nothing new can be created, although existing files can be changed.
    pub refuses_new_files: bool,
    /// Work on the disks that runs now, see `Vfs::disk_work`.
    pub disk_work: [Option<u64>; 3],
    /// Reads of file data that ended with an I/O error, and whether none has succeeded since.
    pub read_errors: (u64, bool),
    /// LSN of the last record appended to the journal.
    pub last_lsn: u64,
    /// Highest LSN known to be durable.
    pub durable_lsn: u64,
    /// Checkpoints completed since the dataset was opened.
    pub checkpoints: u64,
    /// Journal segments retired since the dataset was opened.
    pub retired_segments: u64,
    /// Bytes recovery cut from the end of the journal when the dataset was opened.
    pub recovery_truncated_bytes: u64,
    /// Usable snapshots, whoever took them.
    pub live_snapshots: usize,
    /// Whether unused file data is collected; `None` for plain files, which need no collection.
    pub collects: Option<bool>,
    /// The check of the stored data; `None` if nothing checks it.
    pub scrub: Option<ScrubSample>,
    /// The snapshot schedule; `None` without one.
    pub snapshots: Option<SnapshotSample>,
    /// The copy of its keys; `None` if it has none that could be copied.
    pub key_copy: Option<crate::KeyCopySample>,
    /// Whether its S3 store does what it is asked for; `None` without one.
    pub store: Option<crate::StoreSample>,
    /// The record of who changed what; `None` if none is kept.
    pub audit: Option<crate::AuditSample>,
    /// Whether many old files were changed at once; `None` if nobody watches for that.
    pub many_changes: Option<crate::ManyChangesSample>,
}

/// Something with a dataset's health. `sample` runs on the network runtime: it must not block.
pub trait HealthSource: Send + Sync + 'static {
    /// The dataset identity (the only label that names a dataset).
    fn id(&self) -> DatasetId;
    /// The state now, or `None` once the dataset is closed.
    fn sample(&self) -> Option<DatasetSample>;
    /// Who is near a limit; `None` once the dataset is closed. Unlike the others it can wait for a lock or the
    /// disk, so it is asked on a thread of its own, and seldom.
    ///
    /// # Errors
    ///
    /// Reading the limits failed.
    fn limits(&self) -> nerofs_core::Result<Option<crate::LimitsSample>> {
        Ok(None)
    }
}

const ALL_CAUSES: [FailureCause; 5] = [
    FailureCause::Journal,
    FailureCause::DataPlane,
    FailureCause::Engine,
    FailureCause::Precondition,
    FailureCause::ReadOnlyFormat,
];

/// The label of a cause. A new cause also goes into [`ALL_CAUSES`].
pub(crate) const fn cause_label(cause: FailureCause) -> &'static str {
    match cause {
        FailureCause::Journal => "journal",
        FailureCause::DataPlane => "data_plane",
        FailureCause::Engine => "engine",
        FailureCause::Precondition => "precondition",
        FailureCause::ReadOnlyFormat => "read_only_format",
    }
}

struct State {
    sources: Vec<Arc<dyn HealthSource>>,
    /// The datasets that did not open at the start, with their id where it is known.
    not_open: Vec<Option<DatasetId>>,
    gate: OnceLock<Arc<GateStats>>,
    alerts: OnceLock<OpenAlerts>,
}

/// Serves `/healthz`, `/readyz` and `/metrics` (clones share their state).
#[derive(Clone)]
pub struct MetricsHandler {
    state: Arc<State>,
    metrics: Arc<Metrics>,
    timeout: Duration,
}

impl fmt::Debug for MetricsHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetricsHandler")
            .field("datasets", &self.state.sources.len())
            .finish_non_exhaustive()
    }
}

impl MetricsHandler {
    /// A handler reporting on `sources` and on the datasets that did not open (`None` for one whose
    /// id cannot be read).
    #[must_use]
    pub fn new(sources: Vec<Arc<dyn HealthSource>>, not_open: Vec<Option<DatasetId>>) -> Self {
        let state = Arc::new(State {
            sources,
            not_open,
            gate: OnceLock::new(),
            alerts: OnceLock::new(),
        });
        let mut metrics = Metrics::new();
        metrics
            .registry_mut()
            .register_collector(Box::new(ServerCollector(Arc::clone(&state))));
        Self {
            state,
            metrics: Arc::new(metrics),
            timeout: EXCHANGE_TIMEOUT,
        }
    }

    /// The same handler with another deadline per connection (tests use a short one).
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Gives the handler the gate counters, which exist only once the server has started. The first
    /// call wins; until then the connection metrics are absent.
    pub fn publish_gate_stats(&self, stats: Arc<GateStats>) {
        let _ = self.state.gate.set(stats);
    }

    /// Gives the handler the open alerts. The first call wins; until then their metric is absent.
    pub fn publish_alerts(&self, alerts: OpenAlerts) {
        let _ = self.state.alerts.set(alerts);
    }

    fn respond<B>(&self, request: &Request<B>, stopping: bool) -> Response<Full<Bytes>> {
        if !host_is_literal(request) {
            return reply(
                StatusCode::MISDIRECTED_REQUEST,
                TEXT,
                "use the IP address or localhost\n".to_owned(),
            );
        }
        if request.method() != Method::GET && request.method() != Method::HEAD {
            let mut response = reply(
                StatusCode::METHOD_NOT_ALLOWED,
                TEXT,
                "read-only endpoint\n".to_owned(),
            );
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return response;
        }
        match request.uri().path() {
            "/healthz" => reply(StatusCode::OK, TEXT, "ok\n".to_owned()),
            "/readyz" => self.ready(stopping),
            "/metrics" => match self.metrics.encode() {
                Ok(text) => reply(StatusCode::OK, OPENMETRICS, text),
                Err(e) => {
                    tracing::error!(error = %e, "metrics encoding failed");
                    reply(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        TEXT,
                        "metrics encoding failed\n".to_owned(),
                    )
                }
            },
            _ => reply(StatusCode::NOT_FOUND, TEXT, "not found\n".to_owned()),
        }
    }

    fn ready(&self, stopping: bool) -> Response<Full<Bytes>> {
        let mut problems = String::new();
        if stopping {
            problems.push_str("stopping\n");
        }
        for id in &self.state.not_open {
            match id {
                Some(id) => problems.push_str(&format!("dataset {id}: not open\n")),
                None => problems.push_str("dataset with an unreadable id: not open\n"),
            }
        }
        for source in &self.state.sources {
            let id = source.id();
            match source.sample() {
                None => problems.push_str(&format!("dataset {id}: closed\n")),
                Some(s) if !s.failures.is_empty() => {
                    let causes: Vec<_> = s.failures.into_iter().map(cause_label).collect();
                    problems.push_str(&format!(
                        "dataset {id}: read-only ({})\n",
                        causes.join(", ")
                    ));
                }
                Some(s) if s.refuses_new_files => {
                    problems.push_str(&format!("dataset {id}: cannot create new files\n"));
                }
                Some(_) => {}
            }
        }
        // The other alerts either have a line above or do not keep the clients from working.
        let alerts = self.state.alerts.get().map(OpenAlerts::get);
        for alert in alerts.iter().flat_map(|a| a.iter()) {
            if let (AlertCode::DiskErrors, Some(id)) = (alert.code, alert.dataset_id) {
                problems.push_str(&format!("dataset {id}: a disk gives errors\n"));
            }
        }
        if problems.is_empty() {
            reply(StatusCode::OK, TEXT, "ready\n".to_owned())
        } else {
            reply(StatusCode::SERVICE_UNAVAILABLE, TEXT, problems)
        }
    }
}

impl ProtocolHandler for MetricsHandler {
    fn serve(&self, conn: AcceptedConnection) -> HandlerFuture {
        let handler = self.clone();
        Box::pin(async move {
            let peer = conn.peer_ip();
            let stopping = conn.shutdown_signal();
            let shutdown = conn.shutdown.clone();
            let timeout = handler.timeout;
            let service = service_fn(move |request: Request<Incoming>| {
                let response = handler.respond(&request, *shutdown.borrow());
                async move { Ok::<_, Infallible>(response) }
            });
            let exchange = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .max_buf_size(MAX_HEAD_BYTES)
                .serve_connection(TokioIo::new(conn.stream), service);
            let mut exchange = pin!(exchange);
            let bounded = async {
                tokio::select! {
                    done = tokio::time::timeout(timeout, exchange.as_mut()) => return done,
                    () = stopping => {}
                }
                exchange.as_mut().graceful_shutdown();
                tokio::time::timeout(SHUTDOWN_GRACE, exchange).await
            };
            match bounded.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::debug!(%peer, error = %e, "metrics connection failed"),
                Err(_) => tracing::debug!(%peer, "metrics connection timed out"),
            }
        })
    }
}

fn reply(status: StatusCode, content_type: &'static str, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Whether every host the request names is an IP address or `localhost`. A request that names none
/// is accepted: browsers always send `Host`, plain probes may not.
fn host_is_literal<B>(request: &Request<B>) -> bool {
    request.headers().get_all(header::HOST).iter().all(|value| {
        value
            .to_str()
            .ok()
            .and_then(|v| v.parse::<Authority>().ok())
            .is_some_and(|a| authority_is_literal(&a))
    }) && request.uri().authority().is_none_or(authority_is_literal)
}

fn authority_is_literal(authority: &Authority) -> bool {
    let host = authority.host();
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost") || bare.parse::<IpAddr>().is_ok()
}

/// Reads the sources and the gate counters at each scrape.
struct ServerCollector(Arc<State>);

impl fmt::Debug for ServerCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerCollector")
    }
}

/// Writes one sample of a family.
fn sample(
    family: &mut MetricEncoder<'_>,
    labels: &impl EncodeLabelSet,
    value: &impl EncodeMetric,
) -> fmt::Result {
    value.encode(family.encode_family(labels)?)
}

type Field = fn(&DatasetSample) -> u64;

/// A number about the check of the stored data; 0 if nothing checks it.
fn of_scrub(sample: &DatasetSample, field: fn(&ScrubSample) -> u64) -> u64 {
    sample.scrub.as_ref().map_or(0, field)
}

const DATASET_GAUGES: [(&str, &str, Field); 9] = [
    (
        "dataset_refuses_new_files",
        "1 while nothing new can be created, because a new file would replace unknown data",
        |s| u64::from(s.refuses_new_files),
    ),
    (
        "dataset_journal_last_lsn",
        "Sequence number of the last journal record",
        |s| s.last_lsn,
    ),
    (
        "dataset_journal_durable_lsn",
        "Highest journal sequence number known to be on stable storage",
        |s| s.durable_lsn,
    ),
    (
        "dataset_journal_recovery_truncated_bytes",
        "Bytes cut from the end of the journal when the dataset was opened",
        |s| s.recovery_truncated_bytes,
    ),
    (
        "dataset_scrub_enabled",
        "1 while the stored data is checked by itself",
        |s| of_scrub(s, |c| u64::from(c.health.enabled_since.is_some())),
    ),
    (
        "dataset_scrub_open_damage",
        "Confirmed damage in the stored data that is not repaired",
        |s| of_scrub(s, |c| c.health.open_damage),
    ),
    (
        "dataset_scrub_unclear",
        "Parts of the stored data that could not be judged, because reads failed or differed",
        |s| of_scrub(s, |c| c.health.unclear),
    ),
    (
        "dataset_scrub_findings_lost",
        "1 while there is more damage than the list of findings can hold",
        |s| of_scrub(s, |c| u64::from(c.health.findings_lost)),
    ),
    (
        "dataset_scrub_disk_silent",
        "1 while the disk of the data directory answers no read of the check",
        |s| of_scrub(s, |c| u64::from(c.health.disk_silent)),
    ),
];

const DATASET_COUNTERS: [(&str, &str, Field); 5] = [
    (
        "dataset_read_errors",
        "Reads of file data that the disk answered with an error since the dataset was opened",
        |s| s.read_errors.0,
    ),
    (
        "dataset_checkpoints",
        "Checkpoints completed since the dataset was opened",
        |s| s.checkpoints,
    ),
    (
        "dataset_journal_segments_retired",
        "Journal segments retired since the dataset was opened",
        |s| s.retired_segments,
    ),
    (
        "dataset_scrub_read_bytes",
        "Bytes read to check the stored data since the dataset was opened",
        |s| of_scrub(s, |c| c.metrics.bytes_scanned),
    ),
    (
        "dataset_scrub_repaired",
        "Damage repaired since the dataset was opened",
        |s| of_scrub(s, |c| c.metrics.repaired),
    ),
];

impl Collector for ServerCollector {
    fn encode(&self, mut encoder: DescriptorEncoder<'_>) -> fmt::Result {
        // A set: a copied dataset has the id of its original, and a label may appear once.
        let mut samples: BTreeMap<String, Option<DatasetSample>> = self
            .0
            .not_open
            .iter()
            .flatten()
            .map(|id| (id.to_string(), None))
            .collect();
        for source in &self.0.sources {
            let new = source.sample();
            samples
                .entry(source.id().to_string())
                .and_modify(|known| {
                    // Of two with one id, the one with a problem shows.
                    if known.as_ref().is_some_and(|k| k.failures.is_empty()) {
                        known.clone_from(&new);
                    }
                })
                .or_insert(new);
        }
        encode_datasets(&mut encoder, &samples)?;
        let family = encoder.encode_descriptor(
            "datasets_not_open",
            "Configured datasets that did not open at the start and are not served",
            None,
            MetricType::Gauge,
        )?;
        ConstGauge::new(self.0.not_open.len() as u64).encode(family)?;
        if let Some(alerts) = self.0.alerts.get() {
            encode_alerts(&mut encoder, alerts)?;
        }
        match self.0.gate.get() {
            Some(gate) => encode_gate(&mut encoder, gate),
            None => Ok(()),
        }
    }
}

fn encode_changed_files(
    encoder: &mut DescriptorEncoder<'_>,
    samples: &BTreeMap<String, Option<DatasetSample>>,
) -> fmt::Result {
    let watched = || {
        let open = samples.iter().filter_map(|(id, s)| Some((id, s.as_ref()?)));
        open.filter_map(|(id, s)| Some((id, s.many_changes.as_ref()?)))
    };
    if watched().next().is_none() {
        return Ok(());
    }
    let mut family = encoder.encode_descriptor(
        "dataset_old_files_changed",
        "Files older than an hour that were deleted, rewritten or replaced since the start, once for each user and day",
        None,
        MetricType::Counter,
    )?;
    for (id, s) in watched() {
        for (change, n) in ["deleted", "rewritten", "replaced"].iter().zip(s.totals) {
            let labels = [("dataset", id.as_str()), ("change", change)];
            sample(&mut family, &labels, &ConstCounter::new(n))?;
        }
    }
    Ok(())
}

fn encode_datasets(
    encoder: &mut DescriptorEncoder<'_>,
    samples: &BTreeMap<String, Option<DatasetSample>>,
) -> fmt::Result {
    let mut family = encoder.encode_descriptor(
        "dataset_writable",
        "1 while the dataset accepts writes, 0 if it is read-only, closed or did not open",
        None,
        MetricType::Gauge,
    )?;
    for (id, s) in samples {
        let writable = s.as_ref().is_some_and(|s| s.failures.is_empty());
        let value = ConstGauge::new(i64::from(writable));
        sample(&mut family, &[("dataset", id.as_str())], &value)?;
    }
    let mut family = encoder.encode_descriptor(
        "dataset_failure",
        "1 for each cause that made the dataset read-only; stays set until a restart",
        None,
        MetricType::Gauge,
    )?;
    let open = || samples.iter().filter_map(|(id, s)| Some((id, s.as_ref()?)));
    for (id, s) in open() {
        for cause in ALL_CAUSES {
            let labels = [("dataset", id.as_str()), ("cause", cause_label(cause))];
            let value = ConstGauge::new(i64::from(s.failures.contains(&cause)));
            sample(&mut family, &labels, &value)?;
        }
    }
    for (name, help, field) in DATASET_GAUGES {
        let mut family = encoder.encode_descriptor(name, help, None, MetricType::Gauge)?;
        for (id, s) in open() {
            let value = ConstGauge::new(field(s));
            sample(&mut family, &[("dataset", id.as_str())], &value)?;
        }
    }
    let mut family = encoder.encode_descriptor(
        "dataset_scrub_last_complete_timestamp_seconds",
        "When the last complete check of a part of the dataset ended, by the clock of the server",
        None,
        MetricType::Gauge,
    )?;
    for (id, s) in open() {
        let passes = s.scrub.iter().flat_map(|c| &c.metrics.last_complete);
        for (target, at) in passes {
            let labels = [("dataset", id.as_str()), ("check", check_name(*target))];
            sample(&mut family, &labels, &ConstGauge::new(at.secs()))?;
        }
    }
    for (name, help, field) in DATASET_COUNTERS {
        let mut family = encoder.encode_descriptor(name, help, None, MetricType::Counter)?;
        for (id, s) in open() {
            let value = ConstCounter::new(field(s));
            sample(&mut family, &[("dataset", id.as_str())], &value)?;
        }
    }
    encode_changed_files(encoder, samples)?;
    let scheduled = || open().filter_map(|(id, s)| Some((id, s.snapshots.as_ref()?)));
    // Without a schedule nobody counts them.
    if scheduled().next().is_none() {
        return Ok(());
    }
    let mut family = encoder.encode_descriptor(
        "dataset_snapshots",
        "Snapshots of a dataset with a schedule, by who took them",
        None,
        MetricType::Gauge,
    )?;
    for (id, s) in scheduled() {
        for ((_, origin), n) in ORIGINS.iter().zip(s.counts) {
            let labels = [("dataset", id.as_str()), ("origin", origin)];
            sample(&mut family, &labels, &ConstGauge::new(n))?;
        }
    }
    let mut family = encoder.encode_descriptor(
        "dataset_snapshot_schedule_last_success_timestamp_seconds",
        "When the snapshot schedule last did all it had to, 0 if never",
        None,
        MetricType::Gauge,
    )?;
    for (id, s) in scheduled() {
        let value = ConstGauge::new(s.last_success.unwrap_or(0));
        sample(&mut family, &[("dataset", id.as_str())], &value)?;
    }
    Ok(())
}

/// One sample for each open alert, and none when all is well. By id like every other metric.
fn encode_alerts(encoder: &mut DescriptorEncoder<'_>, alerts: &OpenAlerts) -> fmt::Result {
    let mut family = encoder.encode_descriptor(
        "alert_open",
        "1 for each thing that needs the owner now; absent when it is over",
        None,
        MetricType::Gauge,
    )?;
    // Two datasets can have the same id (a copy) or none that can be read: one sample for both.
    let open: BTreeSet<_> = alerts
        .get()
        .iter()
        .map(|a| {
            let id = a
                .dataset_id
                .map_or_else(|| "unknown".to_owned(), |id| id.to_string());
            (a.code, id)
        })
        .collect();
    for (code, id) in &open {
        let labels = [
            ("dataset", id.as_str()),
            ("code", code.as_str()),
            ("severity", code.severity().as_str()),
        ];
        sample(&mut family, &labels, &ConstGauge::new(1_i64))?;
    }
    let family = encoder.encode_descriptor(
        "alert_last_look_timestamp_seconds",
        "When the server last looked for alerts; 0 if never. An old time means that nobody looks",
        None,
        MetricType::Gauge,
    )?;
    ConstGauge::new(alerts.last_look()).encode(family)
}

fn encode_gate(encoder: &mut DescriptorEncoder<'_>, gate: &GateStats) -> fmt::Result {
    let stats = gate.snapshot();
    for (name, help, value) in [
        (
            "connections_accepted",
            "TCP connections accepted, before the network gate",
            stats.accepted,
        ),
        (
            "connections_served",
            "Connections handed to a protocol",
            stats.handled,
        ),
    ] {
        let family = encoder.encode_descriptor(name, help, None, MetricType::Counter)?;
        ConstCounter::new(value).encode(family)?;
    }
    let mut family = encoder.encode_descriptor(
        "connections_refused",
        "Connections closed unread by the network gate or a connection limit",
        None,
        MetricType::Counter,
    )?;
    for (reason, value) in [
        ("unknown_zone", stats.denied_unknown),
        ("zone_not_allowed", stats.denied_unbound),
        ("not_vouched", stats.denied_not_vouched),
        ("connection_limit", stats.limited),
    ] {
        sample(
            &mut family,
            &[("reason", reason)],
            &ConstCounter::new(value),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hyper::{Method, Request, StatusCode};

    use crate::alerts::{Alert, AlertCode, OpenAlerts};

    use super::{
        ALL_CAUSES, Arc, DatasetId, DatasetSample, FailureCause, HealthSource, MetricsHandler,
        cause_label,
    };
    use crate::snapshots::SnapshotSample;

    struct Fixed(u8, Option<DatasetSample>);

    impl HealthSource for Fixed {
        fn id(&self) -> DatasetId {
            DatasetId::from_bytes([self.0; 16])
        }

        fn sample(&self) -> Option<DatasetSample> {
            self.1.clone()
        }
    }

    fn handler(samples: Vec<Option<DatasetSample>>) -> MetricsHandler {
        let sources = (1u8..)
            .zip(samples)
            .map(|(n, s)| Arc::new(Fixed(n, s)) as Arc<dyn HealthSource>)
            .collect();
        MetricsHandler::new(sources, Vec::new())
    }

    fn failed(causes: &[FailureCause]) -> Option<DatasetSample> {
        Some(DatasetSample {
            failures: causes.to_vec(),
            ..DatasetSample::default()
        })
    }

    fn status(h: &MetricsHandler, method: Method, path: &str, hosts: &[&str]) -> StatusCode {
        let mut r = Request::builder().method(method).uri(path);
        for host in hosts {
            r = r.header("host", *host);
        }
        h.respond(&r.body(()).unwrap(), false).status()
    }

    #[test]
    fn the_metrics_say_whether_anybody_looks_for_alerts() {
        let h = handler(vec![Some(DatasetSample::default())]);
        let text = || h.metrics.encode().unwrap();
        assert!(!text().contains("alert"));
        let open = OpenAlerts::default();
        h.publish_alerts(open.clone());
        assert!(text().contains("nerofs_alert_last_look_timestamp_seconds 0"));
        assert!(!text().contains("nerofs_alert_open{"));
        // A dataset is shown by its id, and one without an id has none to show; never by its name.
        let alert = |code, dataset_id| Alert {
            code,
            dataset: "secret".into(),
            dataset_id,
            since: 5,
        };
        let id = DatasetId::from_bytes([7; 16]);
        let alerts = vec![
            alert(AlertCode::DiskLow, Some(id)),
            alert(AlertCode::DatasetClosed, None),
        ];
        open.set(alerts, 1234);
        let text = text();
        let low = format!(
            "nerofs_alert_open{{dataset=\"{id}\",code=\"disk-low\",severity=\"warning\"}} 1"
        );
        assert!(text.contains(&low), "{text}");
        assert!(text.contains("code=\"dataset-closed\",severity=\"urgent\"} 1"));
        assert!(text.contains("nerofs_alert_last_look_timestamp_seconds 1234"));
        assert!(!text.contains("secret"));
    }

    #[test]
    fn a_disk_that_gives_errors_makes_the_server_not_ready() {
        let h = handler(vec![Some(DatasetSample::default())]);
        let open = OpenAlerts::default();
        h.publish_alerts(open.clone());
        let mut alert = Alert {
            code: AlertCode::DiskLow,
            dataset: "secret".into(),
            dataset_id: Some(DatasetId::from_bytes([7; 16])),
            since: 5,
        };
        open.set(vec![alert.clone()], 1);
        assert_eq!(h.ready(false).status(), StatusCode::OK);
        alert.code = AlertCode::DiskErrors;
        open.set(vec![alert], 1);
        assert_eq!(h.ready(false).status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn readiness_says_that_nothing_new_can_be_created() {
        let h = handler(vec![Some(DatasetSample {
            refuses_new_files: true,
            ..DatasetSample::default()
        })]);
        assert_eq!(h.ready(false).status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn readiness_follows_every_cause_and_the_shutdown() {
        let ready = |h: &MetricsHandler, stopping| h.ready(stopping).status();
        let healthy = handler(vec![Some(DatasetSample::default())]);
        assert_eq!(ready(&healthy, false), StatusCode::OK);
        assert_eq!(ready(&healthy, true), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(ready(&handler(vec![]), false), StatusCode::OK);
        assert_eq!(
            ready(&handler(vec![None]), false),
            StatusCode::SERVICE_UNAVAILABLE
        );
        for cause in ALL_CAUSES {
            let one_of_two = handler(vec![Some(DatasetSample::default()), failed(&[cause])]);
            assert_eq!(
                ready(&one_of_two, false),
                StatusCode::SERVICE_UNAVAILABLE,
                "{cause:?}"
            );
        }
    }

    #[test]
    fn metrics_mark_exactly_the_failed_dataset_and_cause() {
        for cause in ALL_CAUSES {
            let h = handler(vec![Some(DatasetSample::default()), failed(&[cause]), None]);
            let text = h.metrics.encode().unwrap();
            let ids: Vec<_> = h.state.sources.iter().map(|s| s.id()).collect();
            for (id, writable) in ids.iter().zip([1, 0, 0]) {
                let line = format!("nerofs_dataset_writable{{dataset=\"{id}\"}} {writable}");
                assert!(text.lines().any(|l| l == line), "{line}\n{text}");
            }
            let raised: Vec<_> = text
                .lines()
                .filter(|l| l.starts_with("nerofs_dataset_failure{") && l.ends_with(" 1"))
                .collect();
            let expected = format!(
                "nerofs_dataset_failure{{dataset=\"{}\",cause=\"{}\"}} 1",
                ids[1],
                cause_label(cause)
            );
            assert_eq!(raised, [expected.as_str()]);
        }
    }

    #[test]
    fn snapshots_are_counted_only_with_a_schedule() {
        let with = |snapshots| {
            let sample = DatasetSample {
                snapshots,
                ..DatasetSample::default()
            };
            let h = handler(vec![Some(sample)]);
            (h.metrics.encode().unwrap(), h.state.sources[0].id())
        };
        assert!(!with(None).0.contains("snapshot"));
        let (text, id) = with(Some(SnapshotSample {
            last_success: Some(1234),
            counts: [1, 54, 0, 0, 2],
            ..SnapshotSample::default()
        }));
        for line in [
            format!("nerofs_dataset_snapshots{{dataset=\"{id}\",origin=\"schedule\"}} 54"),
            format!("nerofs_dataset_snapshots{{dataset=\"{id}\",origin=\"before_restore\"}} 2"),
            format!(
                "nerofs_dataset_snapshot_schedule_last_success_timestamp_seconds{{dataset=\"{id}\"}} 1234"
            ),
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
    }

    #[test]
    fn changed_files_are_counted_only_where_somebody_watches() {
        let with = |many_changes| {
            let sample = DatasetSample {
                many_changes,
                ..DatasetSample::default()
            };
            let h = handler(vec![Some(sample)]);
            (h.metrics.encode().unwrap(), h.state.sources[0].id())
        };
        assert!(!with(None).0.contains("old_files_changed"));
        let (text, id) = with(Some(crate::ManyChangesSample {
            totals: [7, 8, 9],
            ..crate::ManyChangesSample::default()
        }));
        for (change, n) in [("deleted", 7), ("rewritten", 8), ("replaced", 9)] {
            let line = format!(
                "nerofs_dataset_old_files_changed_total{{dataset=\"{id}\",change=\"{change}\"}} {n}"
            );
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
    }

    #[test]
    fn only_reads_of_known_paths_are_served() {
        let h = handler(vec![]);
        for path in ["/healthz", "/readyz", "/metrics", "/metrics?x=1"] {
            assert_eq!(status(&h, Method::GET, path, &[]), StatusCode::OK);
            assert_eq!(status(&h, Method::HEAD, path, &[]), StatusCode::OK);
        }
        for path in ["/", "/metrics/", "/../metrics", "/debug"] {
            assert_eq!(status(&h, Method::GET, path, &[]), StatusCode::NOT_FOUND);
        }
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
            assert_eq!(
                status(&h, method, "/metrics", &[]),
                StatusCode::METHOD_NOT_ALLOWED
            );
        }
    }

    #[test]
    fn a_dns_name_in_the_host_is_refused() {
        let h = handler(vec![]);
        for host in [
            "127.0.0.1",
            "127.0.0.1:9464",
            "[::1]:9464",
            "localhost",
            "LocalHost:1",
        ] {
            assert_eq!(
                status(&h, Method::GET, "/metrics", &[host]),
                StatusCode::OK,
                "{host}"
            );
        }
        for hosts in [
            &["attacker.example"][..],
            &["attacker.example:9464"],
            &["localhost.attacker.example"],
            &["127.0.0.1.attacker.example"],
            &["127.0.0.1", "attacker.example"],
            &[""],
        ] {
            assert_eq!(
                status(&h, Method::GET, "/metrics", hosts),
                StatusCode::MISDIRECTED_REQUEST,
                "{hosts:?}"
            );
        }
        assert_eq!(
            status(
                &h,
                Method::GET,
                "http://attacker.example/metrics",
                &["127.0.0.1"]
            ),
            StatusCode::MISDIRECTED_REQUEST
        );
    }
}
