// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NeroFS server library: listeners behind the network gate, the protocol handler seam and the
//! server lifecycle (WP-MB1). The binary (`main.rs`) is the composition root that registers
//! handlers and installs signals.
//!
//! Status: **Implemented** (listeners, gate, limits, idle timeout, drain). No protocol handler
//! exists yet: the NFS adapter (MB-2) registers itself through [`HandlerRegistry`]; a listener
//! whose protocol has no handler refuses to start.
//!
//! Order of events for every connection (ADR-0008, TM-NW-01, TM-MP-02):
//! 1. `accept()` returns the stream and the peer address.
//! 2. The peer address (never the stream) goes to the [`nerofs_security::NetworkGate`]. A peer in
//!    the `unknown` zone or in a zone the listener does not serve is closed here: the stream is
//!    dropped, nothing was read, nothing is written, no handler is called.
//! 3. The per-listener and per-peer connection limits are checked; over a limit the stream is
//!    dropped.
//! 4. Only now is the stream wrapped in a [`ConnStream`] (pre-authentication idle timeout) and
//!    given to the protocol handler.

mod conn;
mod logging;
mod server;

pub use conn::{
    AcceptedConnection, AuthHandle, ConnStream, HandlerFuture, HandlerRegistry, ProtocolHandler,
};
pub use logging::{AUDIT_TARGET, level_filter, log_targets};
pub use server::{
    DRAIN_TIMEOUT, DrainReport, GateStats, Server, ServerOptions, ShutdownHandle, StatsSnapshot,
};
