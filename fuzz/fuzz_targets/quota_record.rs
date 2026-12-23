// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the WP-2.5a quota codecs: `Q` keys, `QuotaUsage`, `QuotaLimits`, and the usage
//! rows of a journal record.
//!
//! Any input must decode or be rejected without panicking, and whatever decodes must re-encode to
//! the exact input bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_metadata::schema::{
    QuotaLimits, QuotaRow, QuotaUsage, decode_usage_rows, encode_usage_rows, xattr_row_charge,
};

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    match sel % 5 {
        0 => {
            if let Ok(row) = QuotaRow::parse(rest) {
                assert_eq!(row.key(), rest);
            }
        }
        1 => {
            if let Ok(usage) = QuotaUsage::decode(rest) {
                assert_eq!(usage.encode().as_slice(), rest);
            }
        }
        2 => {
            if let Ok(limits) = QuotaLimits::decode(rest) {
                assert_eq!(
                    limits.encode().ok().as_ref().map(<[u8; 32]>::as_slice),
                    Some(rest)
                );
            }
        }
        3 => {
            if let Ok(rows) = decode_usage_rows(rest) {
                assert_eq!(encode_usage_rows(&rows).ok().as_deref(), Some(rest));
            }
        }
        _ => {
            let _ = xattr_row_charge(rest.len(), sel & 0x80 != 0);
        }
    }
});
