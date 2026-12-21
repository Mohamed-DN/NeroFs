// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for `NFRO` self-describing remote object footer & full object verification
//! (`WP-2.2a`, gate G5, `T-F1`, `I-04`, `TM-RP-02`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_storage::object::remote_object::{parse_remote_footer, verify_remote_object_bytes};

fuzz_target!(|data: &[u8]| {
    let _ = parse_remote_footer(data);
    let _ = verify_remote_object_bytes(data, None, None, None);
});
