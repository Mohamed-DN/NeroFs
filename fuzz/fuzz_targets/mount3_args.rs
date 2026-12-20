// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the MOUNT v3 argument decoder (WP-MB2, TM-MP-01, TM-AC-02).
//!
//! `decode_dirpath` must return `Ok` or `Err` for any bytes; an accepted path is at most 1024
//! bytes, and the export name derived from it never contains a slash or a NUL.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_nfs::mount::{decode_dirpath, export_name_of};

fuzz_target!(|data: &[u8]| {
    if let Ok(path) = decode_dirpath(data) {
        assert!(path.len() <= 1024);
        if let Some(name) = export_name_of(path) {
            assert!(!name.is_empty());
            assert!(!name.contains('/'));
            assert!(!name.contains('\0'));
        }
    }
});
