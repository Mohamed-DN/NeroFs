// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Virtual file system: operations, semantic profiles, ACL evaluation and the unified state manager.
//!
//! Status: **Experimental**. So far: the data seam (`data`: `DataStore`, plus `SimData` with
//! feature `test-util`), its production adapter over the native storage plane (`data_native`,
//! Linux), the journal record codec (`record`) and the independent reference model (`model`,
//! feature `test-util`) that the property tests of WP-1.5 compare the production implementation
//! against. The rest lands with WP-1.5 (`docs/EXECUTION_PLAN.md`).

pub mod data;
#[cfg(target_os = "linux")]
pub mod data_native;

#[cfg(any(test, feature = "test-util"))]
pub mod model;

pub mod record;
