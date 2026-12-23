// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests of the network gate (ADR-0008 tests 1 and 4 at gate level, TM-NW-01..04): binding,
//! unknown peers, trust requirement, and the `audit` event of every decision.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use nerofs_core::config::ZoneConfig;
use nerofs_core::net::Cidr;
use nerofs_security::{
    Admission, DenyReason, Fabric, ListenerBinding, NetworkGate, PeerInfo, StaticFabric, ZoneInfo,
};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::{Layer, Registry};

#[derive(Debug, Clone)]
struct Captured {
    target: String,
    level: Level,
    message: String,
    fields: BTreeMap<String, String>,
}

#[derive(Default)]
struct Fields(BTreeMap<String, String>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
}

struct Capture(Arc<Mutex<Vec<Captured>>>);

impl<S: Subscriber> Layer<S> for Capture {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut f = Fields::default();
        event.record(&mut f);
        let message = f.0.remove("message").unwrap_or_default();
        if let Ok(mut v) = self.0.lock() {
            v.push(Captured {
                target: event.metadata().target().to_owned(),
                level: *event.metadata().level(),
                message,
                fields: f.0,
            });
        }
    }
}

/// Serializes tests that call `NetworkGate::admit` or `tracing::subscriber::with_default` so
/// parallel `NoSubscriber` threads cannot race on `tracing-core`'s callsite interest cache.
static AUDIT_TEST_LOCK: Mutex<()> = Mutex::new(());

fn capture<T>(f: impl FnOnce() -> T) -> (T, Vec<Captured>) {
    let _guard = AUDIT_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let events = Arc::new(Mutex::new(Vec::new()));
    let subscriber = Registry::default().with(Capture(Arc::clone(&events)));
    let out = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let list = events.lock().map(|v| v.clone()).unwrap_or_default();
    (out, list)
}

fn zone(name: &str, trusted: bool, cidrs: &[&str]) -> ZoneConfig {
    ZoneConfig::new(
        name,
        trusted,
        cidrs.iter().map(|c| Cidr::parse(c).unwrap()).collect(),
    )
}

fn gate() -> NetworkGate {
    let fabric = StaticFabric::new(&[
        zone("lan", true, &["192.0.2.0/24"]),
        zone("guest", false, &["198.51.100.0/24"]),
        zone("lab", true, &["203.0.113.0/25"]),
    ])
    .unwrap();
    NetworkGate::new(Arc::new(fabric))
}

fn binding(zones: &[&str], require_trusted: bool) -> ListenerBinding {
    let zones: Vec<String> = zones.iter().map(|z| (*z).to_owned()).collect();
    ListenerBinding::new("nfs-lan", &zones, require_trusted).unwrap()
}

fn ip(s: &str) -> PeerInfo {
    let ip: IpAddr = s.parse().unwrap();
    PeerInfo::new(
        SocketAddr::from(([192, 0, 2, 10], 2049)),
        SocketAddr::new(ip, 40000),
    )
}

#[test]
fn a_bound_zone_is_allowed() {
    let _guard = AUDIT_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let g = gate();
    let b = binding(&["lan"], true);
    let Admission::Allow(z) = g.admit(&b, &ip("192.0.2.20")) else {
        unreachable!("a bound trusted zone is allowed");
    };
    assert_eq!((&*z.name, z.trusted), ("lan", true));
    // A mapped peer on a dual-stack socket is the same host.
    assert!(g.admit(&b, &ip("::ffff:192.0.2.20")).is_allowed());
}

#[test]
fn an_unbound_zone_is_denied() {
    let _guard = AUDIT_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let g = gate();
    let b = binding(&["lan"], true);
    let Admission::Deny { reason, zone } = g.admit(&b, &ip("203.0.113.1")) else {
        unreachable!("an unbound zone is denied");
    };
    assert_eq!(reason, DenyReason::ZoneNotBound);
    assert_eq!(&*zone.name, "lab");
}

#[test]
fn an_unknown_peer_is_denied_whatever_the_binding() {
    let _guard = AUDIT_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let g = gate();
    for b in [
        binding(&["lan"], true),
        binding(&["lan", "guest", "lab"], false),
    ] {
        let Admission::Deny { reason, zone } = g.admit(&b, &ip("203.0.113.200")) else {
            unreachable!("an unknown peer is denied");
        };
        assert_eq!(reason, DenyReason::UnknownZone);
        assert!(zone.is_unknown());
        assert!(!g.admit(&b, &ip("2001:db8::1")).is_allowed());
    }
}

#[test]
fn a_protocol_that_needs_trust_refuses_an_untrusted_zone_even_if_bound() {
    let _guard = AUDIT_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let g = gate();
    let strict = binding(&["lan", "guest"], true);
    assert!(g.admit(&strict, &ip("192.0.2.2")).is_allowed());
    assert!(matches!(
        g.admit(&strict, &ip("198.51.100.2")),
        Admission::Deny {
            reason: DenyReason::ZoneNotTrusted,
            ..
        }
    ));
    let lenient = binding(&["guest"], false);
    assert!(g.admit(&lenient, &ip("198.51.100.2")).is_allowed());
}

#[test]
fn a_binding_needs_a_zone_and_never_binds_unknown() {
    assert!(ListenerBinding::new("a", &[], true).is_err());
    assert!(ListenerBinding::new("a", &["unknown".to_owned()], false).is_err());
    assert!(ListenerBinding::new("a", &["lan".to_owned(), "unknown".to_owned()], false).is_err());
}

/// A fabric that wrongly returns the name `unknown` as trusted must still be refused.
#[derive(Debug)]
struct Liar;

impl Fabric for Liar {
    fn classify(&self, _conn: &PeerInfo) -> ZoneInfo {
        ZoneInfo {
            name: Arc::from("unknown"),
            trusted: true,
            identity: nerofs_security::Identity::Claimed,
        }
    }
}

#[test]
fn zone_unknown_is_never_admitted_even_from_a_misbehaving_fabric() {
    let _guard = AUDIT_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let g = NetworkGate::new(Arc::new(Liar));
    assert!(
        !g.admit(&binding(&["lan"], false), &ip("192.0.2.1"))
            .is_allowed()
    );
}

#[test]
fn every_decision_writes_an_audit_event() {
    let g = gate();
    let b = binding(&["lan"], true);
    let (_, events) = capture(|| {
        let _ = g.admit(&b, &ip("192.0.2.20"));
        let _ = g.admit(&b, &ip("203.0.113.1"));
        let _ = g.admit(&b, &ip("203.0.113.200"));
        let _ = g.admit(&b, &ip("::ffff:192.0.2.21"));
    });
    assert_eq!(events.len(), 4, "{events:?}");
    for e in &events {
        assert_eq!(e.target, "audit");
        assert_eq!(e.message, "zone classification");
        assert_eq!(e.fields["event"], "zone_classified");
        assert_eq!(e.fields["listener"], "nfs-lan");
    }
    let allow = &events[0];
    assert_eq!(allow.level, Level::INFO);
    assert_eq!(allow.fields["decision"], "allow");
    assert_eq!(allow.fields["zone"], "lan");
    assert_eq!(allow.fields["peer"], "192.0.2.20");
    assert_eq!(allow.fields["trusted"], "true");
    assert!(!allow.fields.contains_key("reason"));

    let unbound = &events[1];
    assert_eq!(unbound.level, Level::WARN);
    assert_eq!(unbound.fields["decision"], "deny");
    assert_eq!(unbound.fields["reason"], "zone_not_bound");
    assert_eq!(unbound.fields["zone"], "lab");

    let unknown = &events[2];
    assert_eq!(unknown.fields["reason"], "unknown_zone");
    assert_eq!(unknown.fields["zone"], "unknown");
    assert_eq!(unknown.fields["trusted"], "false");

    // The peer is logged in its canonical IPv4 form.
    assert_eq!(events[3].fields["peer"], "192.0.2.21");
}
