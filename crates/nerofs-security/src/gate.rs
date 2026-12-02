// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The network gate: may this listener serve this peer? (ADR-0008)

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use nerofs_core::config::UNKNOWN_ZONE;
use nerofs_core::net::canonical;

use crate::fabric::{Fabric, FabricError, ZoneInfo};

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
}

impl DenyReason {
    /// The value written in the audit event.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownZone => "unknown_zone",
            Self::ZoneNotBound => "zone_not_bound",
            Self::ZoneNotTrusted => "zone_not_trusted",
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
}

impl NetworkGate {
    /// A gate over `fabric`.
    #[must_use]
    pub fn new(fabric: Arc<dyn Fabric>) -> Self {
        Self { fabric }
    }

    /// Decides whether `listener` may serve `peer`, and logs the decision: target `audit`, message
    /// `zone classification`, fields `event`, `listener`, `peer`, `zone`, `trusted`, `decision`
    /// (`allow` or `deny`) and, on a deny, `reason`.
    #[must_use]
    pub fn admit(&self, listener: &ListenerBinding, peer: IpAddr) -> Admission {
        let peer = canonical(peer);
        let zone = self.fabric.classify(peer);
        let reason = if zone.is_unknown() {
            Some(DenyReason::UnknownZone)
        } else if !listener.zones.contains(&*zone.name) {
            Some(DenyReason::ZoneNotBound)
        } else if listener.require_trusted && !zone.trusted {
            Some(DenyReason::ZoneNotTrusted)
        } else {
            None
        };
        if let Some(reason) = reason {
            tracing::warn!(
                target: "audit",
                event = "zone_classified",
                listener = %listener.name,
                peer = %peer,
                zone = %zone.name,
                trusted = zone.trusted,
                decision = "deny",
                reason = reason.as_str(),
                "zone classification"
            );
            Admission::Deny { reason, zone }
        } else {
            tracing::info!(
                target: "audit",
                event = "zone_classified",
                listener = %listener.name,
                peer = %peer,
                zone = %zone.name,
                trusted = zone.trusted,
                decision = "allow",
                "zone classification"
            );
            Admission::Allow(zone)
        }
    }
}
