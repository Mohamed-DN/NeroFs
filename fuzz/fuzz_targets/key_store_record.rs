// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::crypto::{decode_key_record, encode_key_record};

fuzz_target!(|data: &[u8]| {
    if let Ok(rec) = decode_key_record(data) {
        let reencoded = encode_key_record(&rec).expect("decoded record must re-encode");
        let round_trip = decode_key_record(&reencoded).expect("re-encoded record must decode");
        assert_eq!(rec, round_trip);
    }
});
