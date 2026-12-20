// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Virtual Object Mode data plane primitives (`WP-2.1c`, `ADR-0014` D2–D5):
//!
//! - [`cdc`]: deterministic seeded FastCDC content-defined chunking (`K_d.cdc`).
//! - [`pack`]: versioned local pack files (`NFPK`) with BLAKE3-verified header, index, and footer.
//! - [`manifest`]: chunk manifests (`NFMF`) with explicit holes (`INV-3`) and keyless Merkle roots
//!   (`I-01`).
//! - [`tier`]: size-bounded local tier (`LocalTier`), `PackBackend`, `FsPackBackend`, and the
//!   `SimObject` simulator (`B-P2-10` kill writeback fidelity, `T-K1` corruption hooks).

pub mod cdc;
pub mod manifest;
pub mod pack;
pub mod tier;

pub use cdc::{ChunkPolicy, FastCdc};
pub use manifest::{
    Extent, ExtentKind, HASH_ALG_BLAKE3, MANIFEST_HEADER_LEN, MANIFEST_MAGIC, MANIFEST_VERSION,
    Manifest, ReadSpan, TAG_ALG_BLAKE3_KEYED,
};
pub use pack::{
    PACK_ENTRY_LEN, PACK_FOOTER_LEN, PACK_FOOTER_MAGIC, PACK_FORMAT, PACK_HEADER_LEN, PACK_MAGIC,
    PackBuilder, PackFooter, PackHeader, PackIndex, PackSpan, parse_pack_footer, parse_pack_header,
    parse_pack_index, read_verified_chunk, verify_pack_bytes,
};
pub use tier::{FsPackBackend, LocalTier, PackBackend};
#[cfg(any(test, feature = "test-util"))]
pub use tier::{SimObject, SimObjectCrashMode};
