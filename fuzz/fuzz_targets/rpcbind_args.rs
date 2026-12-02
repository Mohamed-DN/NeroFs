// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the rpcbind argument decoders (WP-MB2, TM-MP-01).
//!
//! Both decoders must return `Ok` or `Err` for any bytes, and an accepted universal-address
//! request carries strings within the documented bound.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_nfs::rpcbind::{MAX_RPCB_STRING, decode_getaddr, decode_getport};

fuzz_target!(|data: &[u8]| {
    let _ = decode_getport(data);
    if let Ok(request) = decode_getaddr(data) {
        assert!(request.netid.len() <= MAX_RPCB_STRING);
        assert!(request.addr_len <= MAX_RPCB_STRING);
        assert!(request.owner_len <= MAX_RPCB_STRING);
    }
});
