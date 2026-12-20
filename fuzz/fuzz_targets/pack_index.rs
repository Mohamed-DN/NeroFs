// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for `NFPK` pack headers, footers, sorted indexes, and verified chunk reads
//! (`WP-2.1c` gate G5).

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::id::DatasetId;
use nerofs_storage::object::pack::{
    parse_pack_footer, parse_pack_header, read_verified_chunk, verify_pack_bytes,
};

const DATASET: DatasetId = DatasetId::from_bytes([0xC1; 16]);

fuzz_target!(|data: &[u8]| {
    let _ = parse_pack_header(data);
    let _ = parse_pack_footer(data);
    if let Ok((hdr, ftr, idx)) = verify_pack_bytes(data, Some(DATASET)) {
        assert_eq!(hdr.pack_id, ftr.pack_id);
        assert_eq!(idx.len(), ftr.entry_count as usize);
        for (&addr, _) in &idx {
            let chunk = read_verified_chunk(data, &idx, addr);
            assert!(chunk.is_ok());
        }
    }
    let _ = verify_pack_bytes(data, None);
});
