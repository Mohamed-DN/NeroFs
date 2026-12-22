// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for journal recovery on arbitrary segment contents (WP-1.2f, gate G5).
//!
//! The first byte chooses whether a valid segment header is prepended (to reach the record
//! scanner); the rest is the segment body. Recovery must succeed or fail with an error, never
//! panic, and a successful recovery must replay cleanly and accept a new durable record.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Lsn};
use nerofs_journal::format::{SegmentHeader, SegmentTag};
use nerofs_journal::journal::segment_name;
use nerofs_journal::sim::SimDir;
use nerofs_journal::{Journal, JournalOptions};

const DATASET: DatasetId = DatasetId::from_bytes([3; 16]);

const TAG: SegmentTag = SegmentTag::from_bytes([1, 2, 3, 4, 5, 6, 7, 8]);

/// A segment header of version 3, or of version 2, which has no tag.
fn header(first: Lsn, v2: bool) -> (Vec<u8>, SegmentTag) {
    let tag = if v2 { SegmentTag::NONE } else { TAG };
    let mut h = SegmentHeader::new(DATASET, first, tag);
    if v2 {
        h.stamp.version = 2;
    }
    (h.encode(), tag)
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    let mut bytes = Vec::new();
    if mode & 1 == 1 {
        bytes.extend_from_slice(&header(Lsn::new(1), mode & 0x80 != 0).0);
    }
    bytes.extend_from_slice(body);
    let dir = SimDir::new();
    if dir.put_durable(&segment_name(Lsn::new(1)), bytes).is_err() {
        return;
    }
    let options = JournalOptions { segment_bytes: 4096 };
    if let Ok((mut j, _)) = Journal::open(dir, DATASET, options, Lsn::ZERO) {
        let records = j.replay_all(Lsn::ZERO).expect("recovered log replays");
        assert_eq!(records.len() as u64, j.last_lsn().get());
        let lsn = j
            .append(1, b"after", Durability::LocalDurable)
            .expect("recovered journal accepts writes");
        assert_eq!(lsn.get(), records.len() as u64 + 1);
    }
});
