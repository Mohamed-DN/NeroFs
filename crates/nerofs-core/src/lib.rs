// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Core types shared by every NeroFS crate: identifiers, error model, determinism seams,
//! configuration, durability classes, format stamps and the metrics registry.
//!
//! Status: **Implemented** in WP-1.1 (1.1a ids, errors, format stamps; 1.1b `Clock`/`Rng` seams;
//! 1.1c config decoder; 1.1d durability classes; 1.1e metrics registry).
//!
//! Rules for this crate (I-34 embeddable, I-35 deterministic): no global state, no direct clock,
//! random-source, filesystem or environment access outside the [`time`] and [`rand`] seams
//! (enforced by `crates/nerofs-core/clippy.toml`).

pub mod audit;
pub mod config;
pub mod crypto;
pub mod durability;
pub mod error;
pub mod format;
pub mod id;
pub mod metrics;
pub mod net;
pub mod principal;
pub mod rand;
pub mod space;
pub mod time;

pub use error::{Error, ErrorKind, Result};
