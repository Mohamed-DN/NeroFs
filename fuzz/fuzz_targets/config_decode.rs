// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the config decoder (WP-1.1c, ROADMAP A6, gate G5).
//!
//! Any input must yield `Ok` or `Err`, never a panic, abort or hang; an accepted config always has
//! the supported schema version.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::config::{CONFIG_VERSION, Config};

fuzz_target!(|data: &[u8]| {
    if let Ok(config) = Config::from_toml_bytes(data) {
        assert_eq!(config.config_version, CONFIG_VERSION);
    }
});
