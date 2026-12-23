// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the salvage of damaged `NFPK` packs (WP-2.5b §10.4, `T-F1`): hostile bytes and
//! hostile catalog spans never panic, and only bytes that match a live address are returned.

#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use nerofs_core::crypto::chunk_address;
use nerofs_core::id::ChunkAddress;
use nerofs_storage::object::salvage::salvage_scan;

fuzz_target!(|data: &[u8]| {
    let Some((ctl, pack)) = data.split_at_checked(6) else {
        return;
    };
    let word = |at: usize| usize::from(u16::from_be_bytes([ctl[at], ctl[at + 1]]));
    let start = word(0) % (pack.len() + 1);
    let end = (start + word(2)).min(pack.len());
    let address = chunk_address(&pack[start..end]);
    let absent = ChunkAddress::from_bytes([0xEE; 32]);
    let live = BTreeSet::from([address, absent]);
    let spans = [
        (absent, u64::MAX - word(4) as u64, u32::MAX),
        (address, word(4) as u64, word(2) as u32),
        (address, start as u64, (end - start) as u32),
    ];

    assert!(salvage_scan(pack, None, &BTreeSet::new()).chunks.is_empty());
    for known in [None, Some(&spans[..]), Some(&spans[1..])] {
        let scan = salvage_scan(pack, known, &live);
        for (addr, env) in &scan.chunks {
            assert!(live.contains(addr));
            assert_eq!(chunk_address(env), *addr);
        }
        if known.is_some() && scan.complete {
            assert!(scan.chunks.contains_key(&address));
        }
    }
});
