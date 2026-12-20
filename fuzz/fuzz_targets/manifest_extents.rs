// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for `NFMF` chunk manifest decoding, canonical re-encoding, and `plan_read`
//! (`WP-2.1c` gate G5).

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_storage::object::manifest::Manifest;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Manifest::decode(data) {
        assert_eq!(m.encode().as_slice(), data);
        if data.len() >= 12 {
            let off = u64::from_be_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            let len = usize::from(u16::from_be_bytes([data[8], data[9]]));
            assert!(m.plan_read(off, len).is_ok());
        }
        assert!(m.plan_read(0, 4096).is_ok());
    }
});
