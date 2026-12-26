// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for one event of the record of a dataset (`plan/phase-3/WP-3-AUDIT.md`).
//!
//! Any input must yield `Ok` or `Err`, never a panic, abort or hang. What was read is written the same way again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::audit::AuditEvent;

fuzz_target!(|data: &[u8]| {
    if let Ok(event) = AuditEvent::decode(data) {
        let again = event.encode();
        assert!(again.len() <= data.len());
        assert_eq!(AuditEvent::decode(&again).ok(), Some(event));
    }
});
