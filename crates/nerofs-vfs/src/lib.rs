// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Virtual file system: operations, semantic profiles, ACL evaluation and the unified state manager.
//!
//! Status: **Experimental**. Only the data seam (`data`: `DataStore`, `SimData`) exists so far; the
//! rest lands with WP-1.5a to WP-1.5d (`docs/EXECUTION_PLAN.md`).

pub mod data;
