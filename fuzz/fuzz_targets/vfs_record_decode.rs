// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the VFS journal record decoder (WP-1.5 batch B1, gate G5).
//!
//! Any (kind, payload) must decode or be rejected without a panic; a decoded record re-encodes to
//! exactly the bytes it was decoded from, and its effects can be computed.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_vfs::record::{decode, effects, encode};

fuzz_target!(|data: &[u8]| {
    // The first two bytes pick the kind; the rest is the payload.
    let Some((head, payload)) = data.split_at_checked(2) else {
        return;
    };
    let kind = u16::from_be_bytes([head[0], head[1]]);
    if let Ok(record) = decode(kind, payload) {
        let _ = effects(&record);
        let encoded = encode(&record);
        assert!(encoded.is_ok());
        if let Ok((k, again)) = encoded {
            assert_eq!(k, kind);
            assert_eq!(again, payload);
        }
    }
});
