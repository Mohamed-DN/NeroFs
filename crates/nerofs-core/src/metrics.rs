// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Metrics registry (OpenMetrics / Prometheus text format).
//!
//! The registry is a value the application creates and hands to each subsystem, never a global
//! (WP-1.1 ruling 2, BACKLOG I-34). Subsystems register their metrics through
//! [`Metrics::registry_mut`]. Labels carry ids, never user, share or tenant names (THREAT_MODEL
//! TM-XT-04).
//!
//! The HTTP endpoint is not here: `nerofs-server` serves it behind the network gate, on a listener
//! with `protocol = "metrics"` (WP-1.1 ruling 1, ADR-0008).

use std::fmt;

use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::info::Info;
use prometheus_client::registry::Registry;

use crate::error::{Error, ErrorKind, Result};

/// The process's metric registry; every name is prefixed with `nerofs_`.
pub struct Metrics {
    registry: Registry,
}

impl fmt::Debug for Metrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Metrics").finish_non_exhaustive()
    }
}

impl Metrics {
    /// A registry holding `nerofs_build_info{version="…"} 1`.
    #[must_use]
    pub fn new() -> Self {
        let mut registry = Registry::with_prefix("nerofs");
        registry.register(
            "build",
            "NeroFS build information",
            Info::new(vec![(
                "version".to_owned(),
                env!("CARGO_PKG_VERSION").to_owned(),
            )]),
        );
        Self { registry }
    }

    /// Where subsystems register their metrics.
    pub fn registry_mut(&mut self) -> &mut Registry {
        &mut self.registry
    }

    /// The registry in OpenMetrics text format, ending with `# EOF`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] if a metric fails to encode.
    pub fn encode(&self) -> Result<String> {
        let mut out = String::new();
        encode(&mut out, &self.registry)
            .map_err(|e| Error::new(ErrorKind::Io, "metrics encoding failed").with_source(e))?;
        Ok(out)
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use prometheus_client::metrics::counter::Counter;

    use super::Metrics;

    #[test]
    fn build_info_is_exported() {
        let text = Metrics::new().encode().unwrap();
        let expected = format!(
            "nerofs_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        );
        assert!(text.lines().any(|l| l == expected), "{text}");
        assert!(text.ends_with("# EOF\n"), "{text}");
    }

    #[test]
    fn subsystems_can_register_metrics() {
        let mut m = Metrics::new();
        let c = Counter::<u64>::default();
        m.registry_mut()
            .register("journal_fsyncs", "Journal fsync calls", c.clone());
        c.inc_by(3);
        let text = m.encode().unwrap();
        assert!(
            text.lines().any(|l| l == "nerofs_journal_fsyncs_total 3"),
            "{text}"
        );
    }
}
