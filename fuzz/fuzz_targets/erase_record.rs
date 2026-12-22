// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the erase ledger decoders (`L`, WP-2.5d gate G5).
//!
//! Any input must decode or be rejected without panicking. A decoded value must re-encode to the
//! exact input bytes, and no transition of a decoded job may panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::id::WekEpoch;
use nerofs_metadata::erase::{DomainRoot, EraseJob, parse_domain_root_key, parse_erase_job_key};

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    match sel % 4 {
        0 => {
            if let Ok(job) = EraseJob::decode(rest) {
                assert_eq!(job.encode().expect("decoded job must re-encode"), rest);
                let now = job.not_before_ns;
                let _ = job.next_action(now, now, sel >= 128);
                let _ = job.cancel(now);
                let _ = job.seal(job.id, now, vec![job.root]);
                let _ = job.keys_deleted(now);
                let _ = job.rolled(now, WekEpoch::new(1), WekEpoch::new(2), true, "k", "d");
                let _ = job.confirm_destroyed(now, "d");
                let _ = job.purged(now);
            }
        }
        1 => {
            if let Ok(root) = DomainRoot::decode(rest) {
                assert_eq!(root.encode(), rest);
            }
        }
        2 => {
            let _ = parse_erase_job_key(rest);
        }
        _ => {
            let _ = parse_domain_root_key(rest);
        }
    }
});
