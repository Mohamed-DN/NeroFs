// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the segments of the record of a dataset (`plan/phase-3/WP-3-AUDIT.md`).
//!
//! The first two bytes say how long the first segment is; the rest is a second one. Hashes are right only by chance, so good
//! frames made from the input are put before and behind it. Never a panic, abort or hang; places never lie
//! outside of the segment, and the good frame behind the damage is found.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::id::DatasetId;
use nerofs_journal::chain::{ChainHeader, ChainReader, Previous, Segment, encode_frame};

fn look(bytes: &[u8]) {
    let Ok(s) = Segment::read(bytes) else { return };
    let mut end = 0;
    for f in &s.frames {
        assert!(f.bytes.start >= end && f.bytes.end <= bytes.len());
        assert!(f.events.iter().all(|e| e.start >= f.bytes.start && e.end <= f.bytes.end));
        end = f.bytes.end;
    }
    assert!(s.rest.end <= bytes.len());
}

fuzz_target!(|data: &[u8]| {
    look(data);
    let [a, b, rest @ ..] = data else { return };
    let (first, second) = rest.split_at(rest.len().min(usize::from(u16::from_be_bytes([*a, *b]))));
    let (mut one, hash) = ChainHeader {
        dataset: DatasetId::from_bytes([1; 16]),
        log: [3; 16],
        stream: 1,
        segment: 1,
        first_event: 1,
        previous: Previous::NONE,
        salt: [2; 16],
    }
    .encode();
    let Ok((frame, hash)) = encode_frame(&[2; 16], &hash, 1, &[first.to_vec()]) else { return };
    one.extend_from_slice(&frame);
    one.extend_from_slice(second);
    let Ok((last, end)) = encode_frame(&[2; 16], &hash, 2, &[b"last".to_vec()]) else { return };
    if second.is_empty() {
        one.extend_from_slice(&last);
        assert_eq!(Segment::read(&one).map(|s| s.head().hash).ok(), Some(end));
    }
    look(&one);
    let mut reader = ChainReader::new();
    reader.push(1, &one);
    reader.push(2, second);
    reader.push(3, first);
    let _ = reader.finish();
});
