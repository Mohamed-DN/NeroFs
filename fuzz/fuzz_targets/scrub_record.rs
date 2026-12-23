// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Keys and rows of prefix `B` (WP-2.5b §6.5): no panic, and whatever decodes encodes back to the
//! same bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_metadata::scrub_rows::{FindingRow, RepairStateRow, ScrubKey, ScrubStateRow};

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = ScrubKey::decode(data) {
        assert_eq!(key.encode(), data);
    }
    if let Ok(row) = ScrubStateRow::decode(data) {
        assert_eq!(row.encode(), data);
    }
    if let Ok(row) = FindingRow::decode(data) {
        assert_eq!(row.encode(), data);
    }
    if let Ok(row) = RepairStateRow::decode(data) {
        assert_eq!(row.encode(), data);
    }
});
