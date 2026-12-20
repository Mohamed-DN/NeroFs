// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::crypto::{
    DomainKey, derive_domain_subkeys, open_chunk, parse_header,
};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch};

fuzz_target!(|data: &[u8]| {
    let _ = parse_header(data);
    let ds = DatasetId::from_bytes([0x11; 16]);
    let dom = DomainId::from_bytes([0x22; 16]);
    let key = DomainKey::from_secret(nerofs_core::crypto::SecretKey::from_bytes([0x33; 32]));
    if let Ok(subkeys) = derive_domain_subkeys(&key, dom, KeyEpoch::INITIAL) {
        let _ = open_chunk(data, ds, dom, None, None, Some(&subkeys));
        let _ = open_chunk(data, ds, dom, None, None, None);
    }
});
