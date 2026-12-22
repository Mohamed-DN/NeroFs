// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the journal record and segment-header decoders (WP-1.2f, gate G5).
//!
//! Any input must decode or be rejected without a panic; a decoded record re-encodes to exactly
//! the bytes it was decoded from.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_journal::format::{Decoded, SegmentHeader, SegmentTag, decode_record, encode_record};

const TAG: SegmentTag = SegmentTag::from_bytes([1, 2, 3, 4, 5, 6, 7, 8]);

fuzz_target!(|data: &[u8]| {
    let _ = SegmentHeader::decode(data);
    if let Decoded::Record(r) = decode_record(TAG, data) {
        let mut again = Vec::new();
        assert!(encode_record(TAG, r.lsn, r.known_durable, r.kind, r.payload, &mut again).is_ok());
        assert_eq!(Some(&again[..]), data.get(..r.encoded_len()));
    }
});
