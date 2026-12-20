// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `log.level` never switches off the audit record (WP-MB1 ruling R-MB1-21): the filter the server
//! installs passes target `audit` at `info` and above whatever the level, and still filters
//! everything else by the level.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use nerofs_core::config::{LogLevel, ZoneConfig};
use nerofs_core::net::Cidr;
use nerofs_security::{ListenerBinding, NetworkGate, PeerInfo, StaticFabric};
use nerofs_server::log_filter;
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::{Layer, Registry};

struct Capture(Arc<Mutex<Vec<(String, tracing::Level)>>>);

impl<S: Subscriber> Layer<S> for Capture {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if let Ok(mut v) = self.0.lock() {
            v.push((
                event.metadata().target().to_owned(),
                *event.metadata().level(),
            ));
        }
    }
}

/// Serializes tests that install a thread-default `tracing` subscriber so parallel threads
/// cannot race on `tracing-core`'s callsite interest cache.
static LOGGING_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Runs a classification (one allow, one deny) and two ordinary events under the server's filter
/// for `level`; returns what got through as (target, level).
fn run(level: LogLevel) -> Vec<(String, tracing::Level)> {
    let _guard = LOGGING_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let subscriber =
        Registry::default().with(Capture(Arc::clone(&seen)).with_filter(log_filter(level)));
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let zone = ZoneConfig::new("lan", true, vec![Cidr::parse("192.0.2.0/24").unwrap()]);
        let gate = NetworkGate::new(Arc::new(StaticFabric::new(&[zone]).unwrap()));
        let binding = ListenerBinding::new("l", &["lan".to_owned()], true).unwrap();
        let local = SocketAddr::from(([192, 0, 2, 10], 2049));
        for peer in [[192, 0, 2, 20], [203, 0, 113, 9]] {
            let info = PeerInfo::new(local, SocketAddr::from((peer, 40000)));
            let _ = gate.admit(&binding, &info);
        }
        tracing::info!("ordinary info");
        tracing::warn!("ordinary warn");
    });
    seen.lock().unwrap().clone()
}

fn count(v: &[(String, tracing::Level)], target: &str) -> usize {
    v.iter().filter(|(t, _)| t == target).count()
}

#[test]
fn level_error_still_writes_the_audit_record_and_nothing_else() {
    let v = run(LogLevel::Error);
    assert_eq!(count(&v, "audit"), 2, "{v:?}");
    assert_eq!(
        v.len(),
        2,
        "ordinary events leaked through level error: {v:?}"
    );
}

#[test]
fn level_warn_keeps_allow_events_too() {
    let v = run(LogLevel::Warn);
    assert_eq!(count(&v, "audit"), 2, "{v:?}");
    // Only the ordinary warn passes besides the audit events.
    assert_eq!(v.len(), 3, "{v:?}");
}

#[test]
fn a_target_that_only_starts_with_audit_gets_no_privilege() {
    let _guard = LOGGING_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let subscriber = Registry::default()
        .with(Capture(Arc::clone(&seen)).with_filter(log_filter(LogLevel::Error)));
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(target: "audit_other", "not audit");
        tracing::info!(target: "audit::nested", "not audit either");
        tracing::info!(target: "audit", "audit");
    });
    let v = seen.lock().unwrap().clone();
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(count(&v, "audit"), 1);
}

#[test]
fn verbose_levels_keep_everything() {
    for level in [LogLevel::Info, LogLevel::Debug, LogLevel::Trace] {
        let v = run(level);
        assert_eq!(count(&v, "audit"), 2, "{level:?}: {v:?}");
        assert_eq!(v.len(), 4, "{level:?}: {v:?}");
    }
}
