// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the WP-2.5c snapshot rows (§5.1): every value decoder and key parser of
//! `nerofs_metadata::snapshot`. An accepted input must re-encode to the same bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_metadata::schema::snapshot_key;
use nerofs_metadata::snapshot::{
    SnapshotDomainRoot, SnapshotGlobal, SnapshotKey, SnapshotRecord, decode_preserved,
    encode_preserved, parse_any_snapshot_key, parse_preserved_key, preserved_key, protected_inode,
    snapshot_domain_key, snapshot_global_key, validate_snapshot_name,
};

fuzz_target!(|data: &[u8]| {
    // 1. Values.
    if let Ok(rec) = SnapshotRecord::decode(data) {
        assert!(validate_snapshot_name(&rec.name).is_ok());
        let re = rec.encode();
        assert!(re.is_ok());
        if let Ok(re) = re {
            assert_eq!(re, data);
        }
    }
    if let Ok(state) = SnapshotGlobal::decode(data) {
        assert_eq!(state.encode().as_slice(), data);
    }
    if let Ok(root) = SnapshotDomainRoot::decode(data) {
        assert_eq!(root.encode().as_slice(), data);
    }
    if let Ok(value) = decode_preserved(data) {
        assert_eq!(encode_preserved(value), data);
    }

    // 2. Keys.
    if let Ok(key) = parse_any_snapshot_key(data) {
        let re = match key {
            SnapshotKey::Global => snapshot_global_key(),
            SnapshotKey::Record(id) => snapshot_key(id),
            SnapshotKey::Domain(id, domain) => snapshot_domain_key(id, domain),
        };
        assert_eq!(re, data);
    }
    if let Ok((id, original)) = parse_preserved_key(data) {
        assert!(protected_inode(original).is_some_and(|ino| ino != 0));
        assert_eq!(preserved_key(id, original), data);
    }
});
