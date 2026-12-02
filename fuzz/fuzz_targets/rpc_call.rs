// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the RPC front door (WP-MB2, TM-MP-01): record marking, the call header and the
//! AUTH_SYS body.
//!
//! The stream is fed to the record decoder in chunks cut at arbitrary places; whatever comes out
//! goes through `parse_call`, and a credential that parses goes through `parse_auth_sys`. No input
//! may panic, hang or make the decoder buffer more than its documented cap; every accepted
//! AUTH_SYS body obeys its limits.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_nfs::record::{MAX_RECORD_BYTES, RecordDecoder};
use nerofs_nfs::rpc::{AUTH_SYS, parse_auth_sys, parse_call};

fuzz_target!(|data: &[u8]| {
    // The first byte picks the chunk size so one input covers many cut points.
    let (chunk, stream) = match data.split_first() {
        Some((c, rest)) => (usize::from(*c).max(1), rest),
        None => return,
    };
    let mut decoder = RecordDecoder::new();
    for piece in stream.chunks(chunk) {
        if decoder.push(piece).is_err() {
            return;
        }
        while let Some(record) = decoder.next_record() {
            assert!(record.len() <= MAX_RECORD_BYTES);
            if let Ok(call) = parse_call(&record) {
                if call.cred.flavor == AUTH_SYS {
                    if let Ok(auth) = parse_auth_sys(call.cred.body) {
                        assert!(auth.machine_name_len <= 255);
                        assert!(auth.gids.len() <= 16);
                    }
                }
            }
        }
    }
});
