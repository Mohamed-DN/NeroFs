// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Metadata engine abstraction ([`engine::MetadataEngine`]), its conformance suite and engines.
//!
//! Status: **Implemented** in WP-1.3 / WP-2.1b: the engine contract, `BatchEngine`, the
//! in-memory reference engine and the conformance suite (1.3a), the production engine on redb 5
//! (1.3b, 1.3c), and the schema v2 key/value and AEAD codecs ([`schema`], WP-2.1b).

pub mod acl;
pub mod batch;
mod checked_backend;
pub mod cow;
pub mod engine;
pub mod erase;
pub mod manifest;
pub mod profile;
pub mod purge;
pub mod quota;
pub mod redb_engine;
pub mod schema;
mod schema_crypto;
pub mod scrub_rows;
pub mod snapshot;
pub mod snapshot_root;

#[cfg(any(test, feature = "test-util"))]
pub mod conformance;
#[cfg(any(test, feature = "test-util"))]
pub mod mem;
