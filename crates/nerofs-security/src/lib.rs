// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Network gate of NeroFS (ADR-0008): zone classification and listener binding.
//!
//! Status: the **network gate** is **Implemented** (WP-MB1): [`Fabric`] and [`StaticFabric`]
//! classify a peer address, [`NetworkGate`] decides whether a listener may serve that peer and
//! writes the `audit` event. Authentication providers, the policy engine and the hash-chained
//! audit log are **Planned** (Phase 3-4, `docs/EXECUTION_PLAN.md`); this crate contains no
//! placeholder logic for them.
//!
//! The gate takes an [`std::net::IpAddr`] and nothing else, so it cannot read a connection: a
//! caller classifies the peer address of an accepted socket before it reads any byte (TM-NW-01,
//! TM-MP-02). Zone membership is an input to the later policy engine, never a permit by itself
//! (TM-NW-04).

mod fabric;
mod gate;

pub use fabric::{Fabric, FabricError, PeerInfo, StaticFabric, ZoneInfo};
pub use gate::{
    Admission, DENY_LOG_BURST, DENY_LOG_PER_SECOND, DenyReason, ListenerBinding, NetworkGate,
};
