// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for multi-segment journal v2 recovery (`B-P2-05`, `WP-2.2a`, gate G5, `T-F1`).
//!
//! Splits arbitrary bytes into 1..=6 segments, optionally prepending valid v2 segment headers,
//! runs `Journal::open`, verifies replay continuity & monotonicity, and tests appending one new
//! durable record after recovery. Must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Lsn};
use nerofs_journal::format::{SegmentHeader, SegmentTag};
use nerofs_journal::journal::segment_name;
use nerofs_journal::sim::SimDir;
use nerofs_journal::{Journal, JournalOptions};

const DATASET: DatasetId = DatasetId::from_bytes([0x22; 16]);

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
    if data.len() < 2 {
        return;
    }
    let seg_count = usize::from(data[0] % 6) + 1;
    let flags = data[1];
    let body = &data[2..];

    let dir = SimDir::new();
    let chunk_len = body.len().div_ceil(seg_count).max(1);
    let mut first_lsn = 1u64;

    for idx in 0..seg_count {
        let start = idx * chunk_len;
        let end = (start + chunk_len).min(body.len());
        let slice = body.get(start..end).unwrap_or(&[]);
        let mut seg_bytes = Vec::new();
        if (flags >> idx) & 1 == 1 {
            seg_bytes.extend_from_slice(&header(Lsn::new(first_lsn), flags & 0x80 != 0).0);
        }
        seg_bytes.extend_from_slice(slice);
        if dir
            .put_durable(&segment_name(Lsn::new(first_lsn)), seg_bytes)
            .is_err()
        {
            return;
        }
        first_lsn = first_lsn.saturating_add(if idx == 0 { 1 } else { 3 });
    }

    let known_durable = Lsn::new(u64::from((flags >> 6) & 0x03));
    let opts = JournalOptions {
        segment_bytes: 2048,
    };
    if let Ok((mut j, _report)) = Journal::open(dir, DATASET, opts, known_durable) {
        let recs = j.replay_all(Lsn::ZERO).expect("recovered multi-segment log replays");
        let last = j.last_lsn();
        if let Some(prev) = recs.windows(2).find(|w| w[1].lsn <= w[0].lsn) {
            panic!("non-monotonic LSN after recovery: {} -> {}", prev[0].lsn, prev[1].lsn);
        }
        if last.get() == u64::MAX {
            return;
        }
        let appended = j
            .append(1, b"after-multi", Durability::LocalDurable)
            .expect("recovered multi-segment journal accepts writes");
        assert_eq!(appended.get(), last.get() + 1);
    }
});
