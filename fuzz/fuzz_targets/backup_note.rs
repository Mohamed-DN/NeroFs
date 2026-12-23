// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the note that the backup tool leaves for the server (`plan/phase-3/ALERTS.md`).
//!
//! Any input must yield `Ok` or `Err`, never a panic, abort or hang.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_api::backup::{BackupNote, MAX_NOTE_BYTES};

fuzz_target!(|data: &[u8]| {
    if let Ok(note) = BackupNote::parse(data) {
        assert!(data.len() <= MAX_NOTE_BYTES);
        assert!(note.max_age <= 10 * 366 * 86_400);
    }
});
