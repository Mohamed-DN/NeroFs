// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The network gate: may this listener serve this peer? (ADR-0008)

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use nerofs_core::config::UNKNOWN_ZONE;

use crate::fabric::{CallerRefusal, Fabric, FabricError, Identity, PeerInfo, ZoneInfo};

/// The zones one listener serves.
#[derive(Debug, Clone)]
pub struct ListenerBinding {
    name: Arc<str>,
    zones: BTreeSet<String>,
    require_trusted: bool,
}

impl ListenerBinding {
    /// A listener called `name` that serves peers of `zones`. With `require_trusted` (NFS) the
    /// gate also refuses a peer whose zone is not marked trusted, whatever the binding says, so a
    /// fabric that changes a zone's trust later cannot widen the exposure.
    ///
    /// # Errors
    ///
    /// [`FabricError::BadBinding`] when `zones` is empty or names `unknown`: a listener with no
    /// bound zone does not start (ADR-0008) and nothing can bind the unknown zone.
    pub fn new(name: &str, zones: &[String], require_trusted: bool) -> Result<Self, FabricError> {
        if zones.is_empty() {
            return Err(FabricError::BadBinding(format!(
                "listener \"{name}\" has no bound zone"
            )));
        }
        if zones.iter().any(|z| z == UNKNOWN_ZONE) {
            return Err(FabricError::BadBinding(format!(
                "listener \"{name}\" binds the reserved zone \"{UNKNOWN_ZONE}\""
            )));
        }
        Ok(Self {
            name: Arc::from(name),
            zones: zones.iter().cloned().collect(),
            require_trusted,
        })
    }

    /// The listener's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Why a peer was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// No zone rule matched the peer.
    UnknownZone,
    /// The peer's zone is not bound to this listener.
    ZoneNotBound,
    /// The listener's protocol needs a trusted zone and the peer's is not.
    ZoneNotTrusted,
    /// The zone's network does not say who the peer is.
    NotVouched(CallerRefusal),
}

impl DenyReason {
    /// The value written in the audit event.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownZone => "unknown_zone",
            Self::ZoneNotBound => "zone_not_bound",
            Self::ZoneNotTrusted => "zone_not_trusted",
            Self::NotVouched(why) => why.as_str(),
        }
    }
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The gate's answer for one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// The peer's zone is bound to the listener; serve it.
    Allow(ZoneInfo),
    /// Close the connection without reading anything.
    Deny {
        /// Why.
        reason: DenyReason,
        /// The zone the peer was classified into.
        zone: ZoneInfo,
    },
}

impl Admission {
    /// Whether the peer may be served.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow(_))
    }
}

/// Classifies peers and checks the listener's zone binding.
///
/// [`NetworkGate::admit`] is the only decision point before a protocol parser: it takes the peer
/// address, never a stream, and logs every decision as an `audit` event (ADR-0008, `MINI-BETA.md`
/// MB-Q2).
#[derive(Debug, Clone)]
pub struct NetworkGate {
    fabric: Arc<dyn Fabric>,
    deny_log: Arc<DenyLogLimiter>,
}

/// Most deny events logged in a burst (R-MB1-24).
pub const DENY_LOG_BURST: u32 = 20;
/// Deny events logged per second once the burst is used up.
pub const DENY_LOG_PER_SECOND: u32 = 10;

/// Token bucket for the deny events: a peer that connects and closes at line rate must not flood
/// the log (and make a log pipeline drop the allow events with it). Suppressed denials are
/// counted and the count is written with the next event that gets through.
#[derive(Debug)]
struct DenyLogLimiter {
    burst: f64,
    per_second: f64,
    state: Mutex<Bucket>,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
    suppressed: u64,
}

impl DenyLogLimiter {
    fn new(burst: u32, per_second: u32, now: Instant) -> Self {
        Self {
            burst: f64::from(burst),
            per_second: f64::from(per_second),
            state: Mutex::new(Bucket {
                tokens: f64::from(burst),
                last: now,
                suppressed: 0,
            }),
        }
    }

    /// `Some(n)`: log this denial (n denials were suppressed since the last logged one);
    /// `None`: suppress it.
    fn check(&self, now: Instant) -> Option<u64> {
        let mut b = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.last = now;
        b.tokens = (b.tokens + elapsed * self.per_second).min(self.burst);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Some(std::mem::take(&mut b.suppressed))
        } else {
            b.suppressed = b.suppressed.saturating_add(1);
            None
        }
    }
}

impl NetworkGate {
    /// A gate over `fabric`.
    #[must_use]
    pub fn new(fabric: Arc<dyn Fabric>) -> Self {
        Self::with_deny_log_rate(fabric, DENY_LOG_BURST, DENY_LOG_PER_SECOND)
    }

    /// A gate whose deny events are limited to `burst` at once and `per_second` afterwards.
    #[must_use]
    pub(crate) fn with_deny_log_rate(fabric: Arc<dyn Fabric>, burst: u32, per_second: u32) -> Self {
        Self {
            fabric,
            deny_log: Arc::new(DenyLogLimiter::new(
                burst.max(1),
                per_second,
                Instant::now(),
            )),
        }
    }

    /// Decides whether `listener` may serve `peer`, and logs the decision: target `audit`, message
    /// `zone classification`, fields `event`, `listener`, `peer`, `zone`, `trusted`, `decision`
    /// (`allow` or `deny`) and, on a deny, `reason` and `suppressed_before` (denials not logged
    /// because of the rate limit since the previous deny event; the first events of a burst are
    /// always logged).
    #[must_use]
    pub fn admit(&self, listener: &ListenerBinding, conn: &PeerInfo) -> Admission {
        let peer = conn.peer_ip();
        let zone = self.fabric.classify(conn);
        let reason = if zone.is_unknown() {
            Some(DenyReason::UnknownZone)
        } else if !listener.zones.contains(&*zone.name) {
            Some(DenyReason::ZoneNotBound)
        } else if listener.require_trusted && !zone.trusted {
            Some(DenyReason::ZoneNotTrusted)
        } else if let Identity::Refused(why) = zone.identity {
            Some(DenyReason::NotVouched(why))
        } else {
            None
        };
        if let Some(reason) = reason {
            let Some(suppressed) = self.deny_log.check(Instant::now()) else {
                return Admission::Deny { reason, zone };
            };
            tracing::warn!(
                target: "audit",
                event = "zone_classified",
                listener = %listener.name,
                peer = %peer,
                zone = %zone.name,
                trusted = zone.trusted,
                decision = "deny",
                reason = reason.as_str(),
                suppressed_before = suppressed,
                "zone classification"
            );
            Admission::Deny { reason, zone }
        } else {
            let caller = match &zone.identity {
                Identity::Vouched(caller) => Some(caller),
                _ => None,
            };
            tracing::info!(
                target: "audit",
                event = "zone_classified",
                listener = %listener.name,
                peer = %peer,
                zone = %zone.name,
                trusted = zone.trusted,
                person = caller.map(|c| &*c.person),
                device = caller.map(|c| &*c.device),
                decision = "allow",
                "zone classification"
            );
            Admission::Allow(zone)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex, PoisonError};

    use nerofs_core::config::ZoneConfig;
    use nerofs_core::net::Cidr;
    use tracing::{Event, Subscriber};
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use tracing_subscriber::{Layer, Registry};

    use super::{DenyLogLimiter, ListenerBinding, NetworkGate};
    use crate::{PeerInfo, StaticFabric};

    /// Counts the `audit` events by their `decision` field.
    struct Count(Arc<Mutex<(usize, usize)>>);

    struct Decision(Option<String>);

    impl tracing::field::Visit for Decision {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "decision" {
                self.0 = Some(value.to_owned());
            }
        }

        fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
    }

    impl<S: Subscriber> Layer<S> for Count {
        fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
            let mut d = Decision(None);
            event.record(&mut d);
            if let Ok(mut c) = self.0.lock() {
                match d.0.as_deref() {
                    Some("allow") => c.0 += 1,
                    Some("deny") => c.1 += 1,
                    _ => {}
                }
            }
        }
    }

    fn peer(ip: [u8; 4]) -> PeerInfo {
        PeerInfo::new(
            SocketAddr::from(([192, 0, 2, 10], 2049)),
            SocketAddr::from((ip, 40000)),
        )
    }

    /// Serializes tests that install a thread-default `tracing` subscriber so parallel threads
    /// cannot race on `tracing-core`'s callsite interest cache.
    static AUDIT_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn denials_are_rate_limited_and_allows_are_not() {
        let _guard = AUDIT_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let zone = ZoneConfig::new("lan", true, vec![Cidr::parse("192.0.2.0/24").unwrap()]);
        let fabric = StaticFabric::new(&[zone]).unwrap();
        let gate = NetworkGate::with_deny_log_rate(Arc::new(fabric), 3, 0);
        let binding = ListenerBinding::new("l", &["lan".to_owned()], true).unwrap();
        let counts = Arc::new(Mutex::new((0, 0)));
        let subscriber = Registry::default().with(Count(Arc::clone(&counts)));
        let allowed = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let denied = (0..10)
                .filter(|_| gate.admit(&binding, &peer([203, 0, 113, 9])).is_allowed())
                .count();
            let ok = (0..30)
                .filter(|_| gate.admit(&binding, &peer([192, 0, 2, 20])).is_allowed())
                .count();
            (denied, ok)
        });
        // The decision never depends on the log limit.
        assert_eq!(allowed, (0, 30));
        let (allow_events, deny_events) = *counts.lock().unwrap();
        assert_eq!((allow_events, deny_events), (30, 3));
    }

    #[test]
    fn a_burst_of_zero_is_clamped_so_denials_are_still_logged() {
        let _guard = AUDIT_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let zone = ZoneConfig::new("lan", true, vec![Cidr::parse("192.0.2.0/24").unwrap()]);
        let gate =
            NetworkGate::with_deny_log_rate(Arc::new(StaticFabric::new(&[zone]).unwrap()), 0, 0);
        let binding = ListenerBinding::new("l", &["lan".to_owned()], true).unwrap();
        let counts = Arc::new(Mutex::new((0, 0)));
        let subscriber = Registry::default().with(Count(Arc::clone(&counts)));
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let _ = gate.admit(&binding, &peer([203, 0, 113, 9]));
        });
        assert_eq!(counts.lock().unwrap().1, 1);
    }

    #[test]
    fn deny_log_limiter_allows_a_burst_then_counts_what_it_suppresses() {
        let t0 = Instant::now();
        let l = DenyLogLimiter::new(3, 1, t0);
        assert_eq!(l.check(t0), Some(0));
        assert_eq!(l.check(t0), Some(0));
        assert_eq!(l.check(t0), Some(0));
        for _ in 0..7 {
            assert_eq!(l.check(t0), None);
        }
        // One second later one token is back: the event carries the suppressed count.
        assert_eq!(l.check(t0 + Duration::from_secs(1)), Some(7));
        assert_eq!(l.check(t0 + Duration::from_secs(1)), None);
        // The bucket never holds more than the burst, however long it idles.
        let later = t0 + Duration::from_secs(3600);
        assert_eq!(l.check(later), Some(1));
        assert_eq!(l.check(later), Some(0));
        assert_eq!(l.check(later), Some(0));
        assert_eq!(l.check(later), None);
    }
}
