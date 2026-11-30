// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Virtual file system: operations, semantic profiles, ACL evaluation and the unified state manager.
//!
//! Status: **Planned**. This crate holds documentation only until its work packages land
//! (WP-1.5a to WP-1.5d, see `docs/EXECUTION_PLAN.md`). It contains no placeholder logic.
//!
//! The only module today is `model` (feature `test-util`): the independent reference model of
//! the VFS that the property tests of WP-1.5 compare the production implementation against.

#[cfg(any(test, feature = "test-util"))]
pub mod model;

// The dependency is used by `model` only; keep production builds free of an unused-dependency
// warning until the first production module uses the core types.
#[cfg(not(any(test, feature = "test-util")))]
use nerofs_core as _;
