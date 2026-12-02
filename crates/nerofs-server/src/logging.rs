// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Log filtering: `log.level` never switches off the audit record (R-MB1-21).

use nerofs_core::config::LogLevel;
use tracing::Metadata;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::filter::{FilterFn, filter_fn};

/// The `tracing` target of audit events (zone classification, connection limits).
pub const AUDIT_TARGET: &str = "audit";

/// The level filter for a configured verbosity.
#[must_use]
pub fn level_filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

/// The filter the server installs: everything at `level`, except that events whose target is exactly
/// `audit` are always written at `info` and above. Until the hash-chained audit stream exists
/// (MB-Q2) these events are the audit record, and an operator quieting the log must not lose it.
/// The match is exact: a target such as `audit_other` or `audit::x` gets no such privilege.
#[must_use]
pub fn log_filter(level: LogLevel) -> FilterFn<impl Fn(&Metadata<'_>) -> bool + Clone> {
    let configured = level_filter(level);
    let audit = configured.max(LevelFilter::INFO);
    filter_fn(move |meta| {
        let limit = if meta.target() == AUDIT_TARGET {
            audit
        } else {
            configured
        };
        *meta.level() <= limit
    })
}
