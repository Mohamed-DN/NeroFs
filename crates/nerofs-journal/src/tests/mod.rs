// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Journal tests (WP-1.2 acceptance criteria). They live inside the crate so they can use the
//! `sim` module without a self dev-dependency.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests drive real OS files, env knobs, and wall-clock timeouts"
)]

mod basic;
mod chain;
mod crash;
#[cfg(target_os = "linux")]
mod error_writes;
mod failure;
#[cfg(unix)]
mod kill;
mod recovery;
mod rotate;
mod scrub;
mod tk1;
mod watermark;

use nerofs_core::id::{DatasetId, Lsn};

use crate::dir::JournalDir;
use crate::format::{Decoded, SegmentHeader, SegmentTag, decode_record, encode_record};
use crate::journal::{Journal, JournalOptions, SEGMENT_SUFFIX};
use crate::sim::SimDir;

pub(crate) const DATASET: DatasetId = DatasetId::from_bytes([0x42; 16]);

/// Deterministic payload of a record: a function of its LSN only, so any copy can be checked.
pub(crate) fn payload(lsn: Lsn) -> Vec<u8> {
    let n = usize::try_from(lsn.get() % 300).unwrap_or(0);
    let seed = lsn.get().to_be_bytes();
    (0..n).map(|i| seed[i % 8] ^ (i as u8)).collect()
}

pub(crate) fn kind(lsn: Lsn) -> u16 {
    u16::try_from(lsn.get() % 7).unwrap_or(0) + 1
}

pub(crate) fn small() -> JournalOptions {
    JournalOptions {
        segment_bytes: 1024,
    }
}

pub(crate) fn open_sim(dir: &SimDir, known: Lsn) -> Journal<SimDir> {
    Journal::open(dir.clone(), DATASET, small(), known)
        .unwrap()
        .0
}

/// The segment files of `dir` in LSN order.
pub(crate) fn segment_names(dir: &SimDir) -> Vec<String> {
    let mut names = dir.list().unwrap();
    names.retain(|n| n.ends_with(SEGMENT_SUFFIX));
    names.sort();
    names
}

/// Makes the durable mark durable, as the owner of the journal does once it is quiet.
pub(crate) fn settle_mark(j: &mut Journal<SimDir>) {
    if let Some((lsn, handle)) = j.begin_mark_sync().unwrap() {
        j.finish_mark_sync(lsn, handle.sync_data()).unwrap();
    }
}

/// The header of a format-2 segment, as an older binary wrote it.
pub(crate) fn v2_header(dataset: DatasetId, first: Lsn) -> SegmentHeader {
    let mut h = SegmentHeader::new(dataset, first, SegmentTag::NONE);
    h.stamp.version = 2;
    h
}

/// The same segment in format 2: no tag, same records.
pub(crate) fn to_v2(segment: &[u8]) -> Vec<u8> {
    let h = SegmentHeader::decode(segment).unwrap();
    let mut out = v2_header(h.dataset, h.first_lsn).encode();
    let mut rest = &segment[h.encoded_len()..];
    while let Decoded::Record(r) = decode_record(h.tag, rest) {
        encode_record(
            SegmentTag::NONE,
            r.lsn,
            r.known_durable,
            r.kind,
            r.payload,
            &mut out,
        )
        .unwrap();
        rest = &rest[r.encoded_len()..];
    }
    assert!(rest.is_empty(), "the segment is undamaged");
    out
}

/// The media of `dir` as an older binary would have left them.
pub(crate) fn downgraded(dir: &SimDir) -> SimDir {
    let old = SimDir::new();
    for name in segment_names(dir) {
        let bytes = dir.durable_bytes(&name).unwrap().unwrap();
        old.put_durable(&name, to_v2(&bytes)).unwrap();
    }
    old
}
