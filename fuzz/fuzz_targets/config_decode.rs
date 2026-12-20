// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the config decoder (WP-1.1c, WP-MB1, ROADMAP A6, gate G5).
//!
//! Any input must yield `Ok` or `Err`, never a panic, abort or hang. An accepted config has a
//! supported schema version, passes `validate` again, and obeys the network-gate rules whatever
//! the file said: every listener has at least one zone, names only zones that exist, binds no
//! untrusted zone when its protocol needs a trusted one, and no zone is called `unknown`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::config::{CONFIG_VERSION, Config, MIN_CONFIG_VERSION, UNKNOWN_ZONE};

fuzz_target!(|data: &[u8]| {
    if let Ok(config) = Config::from_toml_bytes(data) {
        assert!((MIN_CONFIG_VERSION..=CONFIG_VERSION).contains(&config.config_version));
        assert!(config.validate().is_ok());
        for zone in &config.zones {
            assert_ne!(zone.name, UNKNOWN_ZONE);
            assert!(!zone.cidrs.is_empty());
        }
        for listener in &config.listeners {
            assert!(!listener.zones.is_empty());
            for name in &listener.zones {
                let zone = config.zones.iter().find(|z| &z.name == name);
                assert!(zone.is_some());
                if listener.protocol.requires_trusted_zone() {
                    assert!(zone.is_some_and(|z| z.trusted));
                }
            }
        }
    }
});
