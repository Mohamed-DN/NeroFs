// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Cryptographic primitives, key hierarchy, chunk envelope codec (`NFCE`), and flat key-store
//! record codec (`NFKS`) for Phase 2 encrypted datasets (ADR-0014, WP-2.1a).
//!
//! Pure and deterministic: no I/O, no `unsafe`, no global state, and all randomness flows through
//! [`crate::rand::Rng`]. Uses `aws-lc-rs` for HKDF-SHA256, AES-256-GCM, and constant-time
//! comparison, `blake3` for content addresses and keyed plaintext tags, and `zeroize` on drop.

pub mod envelope;
pub mod keys;
pub mod keystore;
pub mod store_api;

pub use envelope::{
    AEAD_TAG_LEN, AeadAlg, CompressionAlg, ENVELOPE_MAGIC, ENVELOPE_VERSION, EnvelopeHeader,
    HEADER_LEN, INCOMPAT_MASK, INNER_HEADER_LEN, MAX_ENVELOPE_PAYLOAD, OpenedChunk,
    SealChunkParams, UnkeyedHasher, chunk_address, derive_gear_table, keyed_tag, open_chunk,
    parse_header, seal_chunk, unkeyed_tag,
};
pub use keys::{
    DatasetKey, DatasetSubkeys, DomainKey, DomainSubkeys, NONCE_LEN, ROW_NONCE_LEN, RowKey,
    SecretKey, Wek, aead_open, aead_seal, derive_chunk_aead, derive_dataset_subkeys,
    derive_domain_subkeys, derive_labeled_aead,
};
pub use keystore::{
    KEY_RECORD_AAD_LEN, KEY_RECORD_MAGIC, KEY_RECORD_VERSION, KeyRecordHeader, KeyRecordKind,
    KeyStoreRecord, decode_key_record, encode_key_record,
};
pub use store_api::{DomainKeyStatus, DomainKeyStore, DomainTombstone, HolderAnswer, KeyRoll};

/// Constant-time equality check over byte slices.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}
