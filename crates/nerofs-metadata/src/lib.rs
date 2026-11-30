// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Metadata engine abstraction ([`engine::MetadataEngine`]), its conformance suite and engines.
//!
//! Status: **Implemented** in WP-1.3: the engine contract, `BatchEngine`, the in-memory reference
//! engine and the conformance suite (1.3a), and the production engine on redb 5 chosen by the
//! spike (1.3b, 1.3c). The schema v1 codecs ([`schema`], WP-1.5 batch A) define the key layout.

pub mod batch;
pub mod engine;
pub mod redb_engine;
pub mod schema;

#[cfg(any(test, feature = "test-util"))]
pub mod conformance;
#[cfg(any(test, feature = "test-util"))]
pub mod mem;
