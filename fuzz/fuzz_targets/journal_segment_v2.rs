// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for journal segment v2 framing and `B-P2-01` forward witness recovery scan
//! (WP-2.1b gate G5).
//!
//! Feeds both raw fuzzed segments and structured multi-record segments with a single bit flip and
//! varying `known_durable` / `applied_lsn` arguments into [`Journal::open`]. Recovery must never
//! panic, and any journal that opens cleanly must replay consistently.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::id::{DatasetId, Lsn};
use nerofs_journal::format::{SegmentHeader, SegmentTag, decode_record, encode_record};
use nerofs_journal::journal::segment_name;
use nerofs_journal::sim::SimDir;
use nerofs_journal::{Journal, JournalOptions};

const DATASET: DatasetId = DatasetId::from_bytes([0x95; 16]);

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
    let _ = SegmentHeader::decode(data);
    let _ = decode_record(TAG, data);

    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    let applied = Lsn::new(u64::from(mode & 0x07));

    let bytes = if mode & 0x80 != 0 {
        // Structured multi-record segment with an optional bit flip to hit B-P2-01 witness scan.
        let (mut seg, tag) = header(Lsn::new(1), mode & 0x40 != 0);
        let header_len = seg.len();
        let count = 1 + usize::from((mode >> 3) & 0x07);
        let mut durable = Lsn::ZERO;
        for i in 1..=count {
            let lsn = Lsn::new(i as u64);
            let kd = if i > 1 && ((mode >> 2) & 1 == 1) {
                durable
            } else {
                Lsn::ZERO
            };
            let slice_len = body.len().min(32);
            let payload = &body[..slice_len];
            if encode_record(tag, lsn, kd, 1, payload, &mut seg).is_err() {
                return;
            }
            if i % 2 == 0 {
                durable = lsn;
            }
        }
        if seg.len() > header_len && !body.is_empty() {
            let flip_at = header_len + (usize::from(body[0]) % (seg.len() - header_len));
            seg[flip_at] ^= 0x01;
        }
        seg
    } else {
        let (mut seg, _) = header(Lsn::new(1), mode & 0x40 != 0);
        seg.extend_from_slice(body);
        seg
    };

    let dir = SimDir::new();
    if dir.put_durable(&segment_name(Lsn::new(1)), bytes).is_err() {
        return;
    }
    let options = JournalOptions {
        segment_bytes: 4096,
    };
    if let Ok((j, _)) = Journal::open(dir, DATASET, options, applied) {
        let last = j.last_lsn();
        if applied <= last {
            let replayed = j.replay_all(applied);
            assert!(replayed.is_ok());
        }
    }
});
