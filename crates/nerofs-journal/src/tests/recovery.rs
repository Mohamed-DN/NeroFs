// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Recovery (criterion 5): what is repaired and what is refused.

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Lsn};
use nerofs_core::rand::SeededRng;

use super::{DATASET, kind, open_sim, payload, small};
use crate::dir::JournalDir;
use crate::format::{SegmentHeader, SegmentTag, encode_record};
use crate::journal::{Journal, segment_name};
use crate::sim::{CrashMode, SimDir};
use crate::watermark::{MARK_NAME, MarkState};

/// A synced journal with `n` records and its segment names (oldest first).
fn filled(n: u64) -> (SimDir, Vec<String>) {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    for i in 1..=n {
        let lsn = Lsn::new(i);
        j.append(kind(lsn), &payload(lsn), Durability::Volatile)
            .unwrap();
    }
    j.sync().unwrap();
    let names = super::segment_names(&dir);
    (dir, names)
}

/// Tag of the segment that starts with these bytes.
pub(super) fn tag_of(segment: &[u8]) -> SegmentTag {
    SegmentHeader::decode(segment).unwrap().tag
}

fn last(names: &[String]) -> &str {
    names.last().map(String::as_str).unwrap()
}

#[test]
fn torn_tail_is_truncated_and_made_durable() {
    let (dir, names) = filled(5);
    let name = last(&names);
    let good = dir.durable_bytes(name).unwrap().unwrap();
    let mut rec = Vec::new();
    encode_record(
        tag_of(&good),
        Lsn::new(6),
        Lsn::new(5),
        1,
        &[7u8; 100],
        &mut rec,
    )
    .unwrap();
    let mut torn = good.clone();
    torn.extend_from_slice(&rec[..60]);
    dir.put_durable(name, torn).unwrap();
    let (j, report) = Journal::open(dir.clone(), DATASET, small(), Lsn::new(5)).unwrap();
    assert_eq!(j.last_lsn(), Lsn::new(5));
    assert_eq!(report.truncated_bytes, 60);
    assert_eq!(report.truncation_reason, Some("incomplete record"));
    assert_eq!(
        dir.durable_bytes(name).unwrap().unwrap(),
        good,
        "truncation was synced"
    );
}

/// Journal with 3 synced records, then records 4 and 5 on disk with record 4 damaged.
fn damaged_middle() -> (SimDir, String) {
    let (dir, names) = filled(3);
    let name = last(&names).to_owned();
    let mut bytes = dir.durable_bytes(&name).unwrap().unwrap();
    let good_len = bytes.len();
    let tag = tag_of(&bytes);
    for lsn in [4u64, 5] {
        encode_record(tag, Lsn::new(lsn), Lsn::new(3), 1, b"later", &mut bytes).unwrap();
    }
    bytes[good_len + 34] ^= 0xff;
    dir.put_durable(&name, bytes).unwrap();
    (dir, name)
}

#[test]
fn first_invalid_record_ends_the_last_segment() {
    // record 5 stays valid but is not trusted after the damaged record 4 (ruling 4)
    let (dir, _) = damaged_middle();
    let (j, report) = Journal::open(dir, DATASET, small(), Lsn::new(3)).unwrap();
    assert_eq!(j.last_lsn(), Lsn::new(3));
    assert_eq!(report.truncation_reason, Some("record checksum mismatch"));
    // if the caller knows 5 was durable, the same damage is an error, not silent loss
    let (dir, _) = damaged_middle();
    let e = Journal::open(dir, DATASET, small(), Lsn::new(5)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
}

#[test]
fn half_created_last_segment_is_removed() {
    let (dir, names) = filled(4);
    let next = segment_name(Lsn::new(5));
    assert!(!names.contains(&next));
    let header = SegmentHeader::new(DATASET, Lsn::new(5), SegmentTag::from_bytes([7; 8])).encode();
    // Any part of the header, or its full length with a part that never reached the disk.
    let mut no_tag = header.clone();
    no_tag[64..].fill(0);
    let mut torn = vec![vec![b'N'; 30], no_tag];
    torn.extend([0, 1, 63, 64, 65, 79].map(|n| header[..n].to_vec()));
    for bytes in torn {
        dir.put_durable(&next, bytes).unwrap();
        let (j, report) = Journal::open(dir.clone(), DATASET, small(), Lsn::new(4)).unwrap();
        assert_eq!(report.removed_segment.as_deref(), Some(next.as_str()));
        assert_eq!(j.last_lsn(), Lsn::new(4));
        assert!(!dir.list().unwrap().contains(&next));
    }
}

#[test]
fn damage_in_a_sealed_segment_is_refused() {
    let (dir, names) = filled(60);
    assert!(names.len() >= 3);
    let first = &names[0];
    let mut bytes = dir.durable_bytes(first).unwrap().unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    dir.put_durable(first, bytes).unwrap();
    let e = Journal::open(dir, DATASET, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert!(e.message().contains("sealed"), "{e}");
}

#[test]
fn missing_middle_segment_is_an_lsn_gap() {
    let (dir, names) = filled(60);
    dir.remove(&names[1]).unwrap();
    dir.sync_dir().unwrap();
    let e = Journal::open(dir, DATASET, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert!(e.message().contains("gap"), "{e}");
}

#[test]
fn foreign_dataset_is_refused() {
    let (dir, _) = filled(2);
    let other = DatasetId::from_bytes([1; 16]);
    let e = Journal::open(dir, other, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
}

#[test]
fn newer_segment_format_is_refused() {
    let (dir, names) = filled(2);
    let name = &names[0];
    let mut bytes = dir.durable_bytes(name).unwrap().unwrap();
    bytes[9] = 4;
    let crc = crc32c::crc32c(&bytes[..60]);
    bytes[60..64].copy_from_slice(&crc.to_be_bytes());
    dir.put_durable(name, bytes).unwrap();
    let e = Journal::open(dir, DATASET, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
}

#[test]
fn v1_segment_format_is_refused() {
    let (dir, names) = filled(2);
    let name = &names[0];
    let mut bytes = dir.durable_bytes(name).unwrap().unwrap();
    bytes[9] = 1;
    let crc = crc32c::crc32c(&bytes[..60]);
    bytes[60..64].copy_from_slice(&crc.to_be_bytes());
    dir.put_durable(name, bytes).unwrap();
    let e = Journal::open(dir, DATASET, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
    assert!(e.to_string().contains("copy data out and recreate"), "{e}");
}

#[test]
fn empty_segment_of_a_newer_format_is_refused_not_removed() {
    // G2 finding F5: only a damaged header may be treated as a half-created segment.
    let (dir, _) = filled(2);
    let next = segment_name(Lsn::new(3));
    let mut header = SegmentHeader::new(DATASET, Lsn::new(3), SegmentTag::NONE).encode();
    header[9] = 4;
    let crc = crc32c::crc32c(&header[..60]);
    header[60..64].copy_from_slice(&crc.to_be_bytes());
    dir.put_durable(&next, header).unwrap();
    let e = Journal::open(dir.clone(), DATASET, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
    assert!(
        dir.list().unwrap().contains(&next),
        "kept for the newer binary"
    );
}

#[test]
fn valid_record_with_wrong_lsn_is_corruption() {
    let (dir, names) = filled(3);
    let name = last(&names);
    let mut bytes = dir.durable_bytes(name).unwrap().unwrap();
    encode_record(
        tag_of(&bytes.clone()),
        Lsn::new(9),
        Lsn::new(3),
        1,
        b"stray",
        &mut bytes,
    )
    .unwrap();
    dir.put_durable(name, bytes).unwrap();
    let e = Journal::open(dir, DATASET, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
}

#[test]
fn log_ending_before_known_durable_is_refused() {
    let (dir, _) = filled(3);
    let e = Journal::open(dir.clone(), DATASET, small(), Lsn::new(4)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    let e = Journal::open(SimDir::new(), DATASET, small(), Lsn::new(1)).unwrap_err();
    assert_eq!(
        e.kind(),
        ErrorKind::Corrupt,
        "empty journal but durable records: {e}"
    );
}

#[test]
fn foreign_entries_are_ignored_and_reported() {
    let (dir, _) = filled(1);
    dir.put_durable("lost+found", Vec::new()).unwrap();
    dir.put_durable("1.nerojrnl", Vec::new()).unwrap();
    let (_, report) = Journal::open(dir, DATASET, small(), Lsn::new(1)).unwrap();
    let mut ignored = report.ignored_entries;
    ignored.sort();
    assert_eq!(
        ignored,
        vec!["1.nerojrnl".to_owned(), "lost+found".to_owned()]
    );
}

/// Replaces the header of `name` (keeping its records) between `open` and replay.
fn swap_header(dir: &SimDir, name: &str, dataset: DatasetId, first: Lsn) {
    let mut bytes = dir.durable_bytes(name).unwrap().unwrap();
    let header = SegmentHeader::new(dataset, first, SegmentTag::NONE).encode();
    bytes[..header.len()].copy_from_slice(&header);
    dir.put_durable(name, bytes).unwrap();
}

#[test]
fn replay_refuses_a_segment_replaced_with_another_dataset_after_open() {
    // CJ-7: `open` validated the header; replay must not trust the file a second time.
    let (dir, names) = filled(60);
    let j = open_sim(&dir, Lsn::ZERO);
    assert_eq!(
        j.replay_all(Lsn::ZERO).unwrap().len(),
        60,
        "intact before the swap"
    );
    swap_header(
        &dir,
        &names[1],
        DatasetId::from_bytes([9; 16]),
        segment_first(&names[1]),
    );
    let e = j.replay_all(Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert!(e.message().contains("header changed"), "{e}");
}

#[test]
fn replay_refuses_a_segment_whose_first_lsn_changed_after_open() {
    let (dir, names) = filled(60);
    let j = open_sim(&dir, Lsn::ZERO);
    let first = segment_first(&names[1]);
    swap_header(&dir, &names[1], DATASET, Lsn::new(first.get() + 1));
    let e = j.replay_all(Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert!(e.message().contains("header changed"), "{e}");
}

fn segment_first(name: &str) -> Lsn {
    Lsn::new(name[..20].parse().unwrap())
}

#[test]
fn bp201_bit_flip_in_acknowledged_record_past_applied_lsn_is_corrupt_not_truncated() {
    // Append 1..=4, sync (durable_lsn = 4), then append 5 (carries known_durable = 4).
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    let mut rec4_offset = 0usize;
    for i in 1..=4u64 {
        let lsn = Lsn::new(i);
        if i == 4 {
            // Sync 1..=3 first so durable_bytes reflects the exact start offset of record 4.
            j.sync().unwrap();
            let names = super::segment_names(&dir);
            rec4_offset = dir.durable_bytes(last(&names)).unwrap().unwrap().len();
            assert!(
                rec4_offset > crate::format::SEGMENT_HEADER_LEN,
                "record 4 must follow records 1..=3"
            );
        }
        j.append(kind(lsn), &payload(lsn), Durability::Volatile)
            .unwrap();
    }
    j.sync().unwrap();
    let rec5_lsn = Lsn::new(5);
    j.append(kind(rec5_lsn), &payload(rec5_lsn), Durability::Volatile)
        .unwrap();
    // Ensure record 5 is persisted in durable_bytes as the witness carrying known_durable = 4.
    j.sync().unwrap();
    drop(j);

    let names = super::segment_names(&dir);
    let name = last(&names);
    let orig = dir.durable_bytes(name).unwrap().unwrap();
    // Case A: flip a bit inside record 4's payload (fast-path boundary intact).
    // Without the durable mark, which would refuse first.
    dir.remove(MARK_NAME).unwrap();
    let mut flipped_payload = orig.clone();
    flipped_payload[rec4_offset + crate::format::RECORD_HEADER_LEN] ^= 0x01;
    dir.put_durable(name, flipped_payload.clone()).unwrap();
    let e = Journal::open(dir.clone(), DATASET, small(), Lsn::new(1)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert!(e.message().contains("B-P2-01"), "{e}");
    assert_eq!(
        dir.durable_bytes(name).unwrap().unwrap(),
        flipped_payload,
        "segment must NOT be truncated"
    );

    // Case B: flip a bit inside record 4's length field (fallback scan finds record 5).
    let mut flipped_len = orig;
    flipped_len[rec4_offset + 5] ^= 0x04;
    dir.put_durable(name, flipped_len.clone()).unwrap();
    let e = Journal::open(dir.clone(), DATASET, small(), Lsn::new(1)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert!(e.message().contains("B-P2-01"), "{e}");
    assert_eq!(
        dir.durable_bytes(name).unwrap().unwrap(),
        flipped_len,
        "segment must NOT be truncated"
    );
}

#[test]
fn bp201_unsynced_torn_tail_without_witness_still_truncates() {
    let (dir, names) = filled(3);
    let name = last(&names).to_owned();
    let good = dir.durable_bytes(&name).unwrap().unwrap();
    let mut bad = good.clone();
    // Append unsynced records 4 and 5 (known_durable = 3 < 4), corrupt record 4.
    encode_record(
        tag_of(&good),
        Lsn::new(4),
        Lsn::new(3),
        1,
        b"unsynced4",
        &mut bad,
    )
    .unwrap();
    encode_record(
        tag_of(&good),
        Lsn::new(5),
        Lsn::new(3),
        1,
        b"unsynced5",
        &mut bad,
    )
    .unwrap();
    bad[good.len() + crate::format::RECORD_HEADER_LEN] ^= 0x40;
    dir.put_durable(&name, bad).unwrap();

    let (j, report) = Journal::open(dir.clone(), DATASET, small(), Lsn::new(3)).unwrap();
    assert_eq!(j.last_lsn(), Lsn::new(3));
    assert!(report.truncated_bytes > 0);
    assert_eq!(dir.durable_bytes(&name).unwrap().unwrap(), good);
}

#[test]
fn bp201_corrupt_lsn_and_known_durable_regression_are_refused() {
    let dir = SimDir::new();
    let mut j = open_sim(&dir, Lsn::ZERO);
    for i in 1..=3u64 {
        let lsn = Lsn::new(i);
        j.append(kind(lsn), &payload(lsn), Durability::Volatile)
            .unwrap();
    }
    j.sync().unwrap();
    let rec4 = Lsn::new(4);
    j.append(kind(rec4), &payload(rec4), Durability::Volatile)
        .unwrap();
    j.sync().unwrap();
    drop(j);

    let names = super::segment_names(&dir);
    let name = last(&names);
    let orig = dir.durable_bytes(name).unwrap().unwrap();
    // Flip a bit in record 1's `lsn` field (header + 12..20); record 4 is the witness (kd=3).
    let mut bad_lsn = orig.clone();
    bad_lsn[crate::format::SEGMENT_HEADER_LEN + 19] ^= 0x01;
    dir.put_durable(name, bad_lsn.clone()).unwrap();
    let e = Journal::open(dir.clone(), DATASET, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert_eq!(dir.durable_bytes(name).unwrap().unwrap(), bad_lsn);

    // Non-monotonic known_durable regression across segments must be refused as Corrupt.
    let dir2 = SimDir::new();
    let seg1 = segment_name(Lsn::new(1));
    let mut b1 = SegmentHeader::new(DATASET, Lsn::new(1), SegmentTag::NONE)
        .encode()
        .to_vec();
    encode_record(SegmentTag::NONE, Lsn::new(1), Lsn::ZERO, 1, b"a", &mut b1).unwrap();
    encode_record(SegmentTag::NONE, Lsn::new(2), Lsn::new(1), 1, b"b", &mut b1).unwrap();
    dir2.put_durable(&seg1, b1).unwrap();
    let seg2 = segment_name(Lsn::new(3));
    let mut b2 = SegmentHeader::new(DATASET, Lsn::new(3), SegmentTag::NONE)
        .encode()
        .to_vec();
    // Regresses known_durable from 1 back to 0.
    encode_record(SegmentTag::NONE, Lsn::new(3), Lsn::ZERO, 1, b"c", &mut b2).unwrap();
    dir2.put_durable(&seg2, b2).unwrap();
    let e = Journal::open(dir2, DATASET, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert!(e.message().contains("known_durable"), "{e}");
}

/// Payload bytes that look like records: complete, checksummed frames without this segment's tag.
fn record_like_payload(tag: SegmentTag) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..8 {
        encode_record(tag, Lsn::new(1 << 40), Lsn::new(1 << 39), 1, b"", &mut out).unwrap();
    }
    out
}

/// Synced record 1, then a record 2 with `body` whose last byte never reached the disk.
fn torn_after(tag: SegmentTag, header: &SegmentHeader, body: &[u8]) -> SimDir {
    let mut seg = header.encode();
    encode_record(tag, Lsn::new(1), Lsn::ZERO, 1, b"synced", &mut seg).unwrap();
    encode_record(tag, Lsn::new(2), Lsn::new(1), 1, body, &mut seg).unwrap();
    seg.pop();
    let dir = SimDir::new();
    dir.put_durable(&segment_name(Lsn::new(1)), seg).unwrap();
    dir
}

#[test]
fn a_torn_record_is_cut_whatever_its_payload_holds() {
    let tag = SegmentTag::from_bytes([9, 8, 7, 6, 5, 4, 3, 2]);
    let header = SegmentHeader::new(DATASET, Lsn::new(1), tag);
    for foreign in [
        SegmentTag::NONE,
        SegmentTag::from_bytes([9, 8, 7, 6, 0, 0, 0, 0]),
        SegmentTag::from_bytes([0, 0, 0, 0, 5, 4, 3, 2]),
    ] {
        let dir = torn_after(tag, &header, &record_like_payload(foreign));
        let (mut j, report) = Journal::open(dir, DATASET, small(), Lsn::new(1)).unwrap();
        assert_eq!(j.last_lsn(), Lsn::new(1));
        assert_eq!(report.truncation_reason, Some("incomplete record"));
        j.append(1, b"works again", Durability::LocalDurable)
            .unwrap();
    }
}

#[test]
fn every_new_segment_gets_its_own_random_tag() {
    let (dir, names) = filled(60);
    let tags: Vec<_> = names
        .iter()
        .map(|n| tag_of(&dir.durable_bytes(n).unwrap().unwrap()))
        .collect();
    assert!(tags.len() >= 3);
    for (i, t) in tags.iter().enumerate() {
        assert_ne!(*t, SegmentTag::NONE);
        assert!(!tags[..i].contains(t), "tag {i} repeats");
    }
}

#[test]
fn a_version_2_journal_opens_and_moves_to_a_tagged_segment_at_the_next_append() {
    let mut header = SegmentHeader::new(DATASET, Lsn::new(1), SegmentTag::NONE);
    header.stamp.version = 2;
    let mut seg = header.encode();
    for i in 1..=3u64 {
        encode_record(
            SegmentTag::NONE,
            Lsn::new(i),
            Lsn::new(i - 1),
            kind(Lsn::new(i)),
            &payload(Lsn::new(i)),
            &mut seg,
        )
        .unwrap();
    }
    let dir = SimDir::new();
    dir.put_durable(&segment_name(Lsn::new(1)), seg.clone())
        .unwrap();
    let mut j = open_sim(&dir, Lsn::new(3));
    let four = Lsn::new(4);
    j.append(kind(four), &payload(four), Durability::LocalDurable)
        .unwrap();
    assert_eq!(j.segment_count(), 2);
    drop(j);
    assert_eq!(
        dir.durable_bytes(&segment_name(Lsn::new(1)))
            .unwrap()
            .unwrap(),
        seg
    );
    let new = dir.durable_bytes(&segment_name(four)).unwrap().unwrap();
    assert!(!SegmentHeader::decode(&new).unwrap().is_untagged());
    let j = open_sim(&dir, four);
    let records = j.replay_all(Lsn::ZERO).unwrap();
    assert_eq!(records.len(), 4);
    for r in records {
        assert_eq!((r.kind, r.payload), (kind(r.lsn), payload(r.lsn)));
    }
}

#[test]
fn an_empty_version_2_segment_is_replaced_before_it_takes_a_record() {
    let v2_header = |first: u64| {
        let mut h = SegmentHeader::new(DATASET, Lsn::new(first), SegmentTag::NONE);
        h.stamp.version = 2;
        h.encode()
    };
    // The only segment of a new journal, and one that follows a segment with records.
    let mut one = v2_header(1);
    let first = Lsn::new(1);
    encode_record(
        SegmentTag::NONE,
        first,
        Lsn::ZERO,
        kind(first),
        &payload(first),
        &mut one,
    )
    .unwrap();
    for (before, empty) in [(None, 1u64), (Some(one), 2)] {
        let dir = SimDir::new();
        if let Some(bytes) = before {
            dir.put_durable(&segment_name(first), bytes).unwrap();
        }
        let name = segment_name(Lsn::new(empty));
        dir.put_durable(&name, v2_header(empty)).unwrap();
        let mut j = open_sim(&dir, Lsn::ZERO);
        let lsn = Lsn::new(empty);
        assert_eq!(
            j.append(kind(lsn), &payload(lsn), Durability::LocalDurable)
                .unwrap(),
            lsn
        );
        drop(j);
        let bytes = dir.durable_bytes(&name).unwrap().unwrap();
        assert!(!SegmentHeader::decode(&bytes).unwrap().is_untagged());
        assert_eq!(open_sim(&dir, lsn).last_lsn(), lsn);
    }
}

/// First LSN of a segment, from its name.
fn first_of(name: &str) -> u64 {
    name.trim_start_matches(|c: char| !c.is_ascii_digit())
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}

/// Every way a sealed segment can be bad: a record, the header, a cut at any place, a lost file.
fn ruin(dir: &SimDir, name: &str, how: usize) {
    let bytes = dir.durable_bytes(name).unwrap().unwrap();
    match how {
        0 => {
            let mut b = bytes;
            let at = b.len() - 3;
            b[at] ^= 1;
            dir.put_durable(name, b).unwrap();
        }
        1 => {
            let mut b = bytes;
            b[1] ^= 1;
            dir.put_durable(name, b).unwrap();
        }
        2 => dir
            .put_durable(name, bytes[..bytes.len() / 2].to_vec())
            .unwrap(),
        3 => dir.put_durable(name, Vec::new()).unwrap(),
        _ => {
            dir.remove(name).unwrap();
            dir.sync_dir().unwrap();
        }
    }
}

#[test]
fn damage_in_covered_segments_is_retired_and_reported() {
    for how in 0..5 {
        let (dir, names) = filled(90);
        assert!(names.len() >= 4, "{names:?}");
        ruin(&dir, &names[1], how);
        let end = first_of(&names[2]) - 1;

        // One record short of the damaged segment's end is not enough.
        let err =
            Journal::open_covered(dir.clone(), DATASET, small(), Lsn::ZERO, Lsn::new(end - 1))
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Corrupt, "how={how}");
        assert_eq!(
            super::segment_names(&dir).len(),
            names.len() - usize::from(how == 4),
            "how={how}: a refusal removes nothing"
        );

        let (j, report) =
            Journal::open_covered(dir.clone(), DATASET, small(), Lsn::ZERO, Lsn::new(end)).unwrap();
        let gone = if how == 4 { &names[..1] } else { &names[..2] };
        assert_eq!(report.retired_damaged, gone, "how={how}");
        assert_eq!(j.first_lsn(), Lsn::new(end + 1), "how={how}");
        assert_eq!(
            j.replay_all(Lsn::new(end + 1)).unwrap().len() as u64,
            90 - end,
            "how={how}"
        );
        drop(j);
        // An ordinary open accepts what is left.
        let (_, report) = Journal::open(dir, DATASET, small(), Lsn::ZERO).unwrap();
        assert!(report.retired_damaged.is_empty());
    }
}

#[test]
fn covered_damage_is_kept_if_a_later_segment_is_damaged_too() {
    let (dir, names) = filled(90);
    ruin(&dir, &names[0], 0);
    ruin(&dir, &names[2], 0);
    let covered = Lsn::new(first_of(&names[1]) - 1);
    let err = Journal::open_covered(dir.clone(), DATASET, small(), Lsn::ZERO, covered).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);
    assert_eq!(super::segment_names(&dir).len(), names.len());
}

#[test]
fn a_newer_format_is_never_retired_as_damage() {
    let (dir, names) = filled(90);
    let mut bytes = dir.durable_bytes(&names[0]).unwrap().unwrap();
    bytes[9] = 4;
    let crc = crc32c::crc32c(&bytes[..60]);
    bytes[60..64].copy_from_slice(&crc.to_be_bytes());
    dir.put_durable(&names[0], bytes).unwrap();
    let covered = Lsn::new(first_of(&names[1]) - 1);
    let err = Journal::open_covered(dir, DATASET, small(), Lsn::ZERO, covered).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
}

/// What a copy of a dataset gets: a journal that goes on after the last change of the copy.
#[test]
fn a_journal_made_at_an_lsn_goes_on_from_there() {
    for before in [0, 1, 41, 1_000_000] {
        let (dir, before) = (SimDir::new(), Lsn::new(before));
        let first = before.checked_next().unwrap();
        Journal::create_at(&dir, DATASET, first).unwrap();
        assert_eq!(dir.list().unwrap(), [segment_name(first)], "no mark yet");
        dir.crash(CrashMode::PowerLoss, &mut SeededRng::new(before.get()))
            .unwrap();
        assert_eq!(dir.list().unwrap(), [segment_name(first)], "durable");

        // One that ends before what the caller knows is refused as ever.
        let known = Lsn::new(first.get());
        let refused = Journal::open(dir.clone(), DATASET, small(), known).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Corrupt);

        let (mut j, report) = Journal::open(dir.clone(), DATASET, small(), before).unwrap();
        assert!(!report.initialized);
        assert_eq!((report.records, report.truncated_bytes), (0, 0));
        assert_eq!((report.mark, report.mark_error), (MarkState::Missing, None));
        assert!(j.has_mark());
        assert_eq!((j.last_lsn(), j.durable_lsn()), (before, before));
        assert_eq!(j.first_lsn(), first);
        assert_eq!(j.replay(first).unwrap().count(), 0);
        for _ in 0..50 {
            let lsn = j.next_lsn().unwrap();
            j.append_at(lsn, kind(lsn), &payload(lsn), Durability::LocalDurable)
                .unwrap();
        }
        let last = j.last_lsn();
        drop(j);
        let j = open_sim(&dir, last);
        let lsns: Vec<_> = j.replay(first).unwrap().map(|r| r.unwrap().lsn).collect();
        assert_eq!(lsns.len(), 50);
        assert_eq!((lsns[0], lsns[49]), (first, last));
    }
}

#[test]
fn a_journal_is_made_only_in_an_empty_directory() {
    let kind = |r: nerofs_core::Result<()>| r.unwrap_err().kind();
    let new = |dir: &SimDir, lsn| Journal::create_at(dir, DATASET, Lsn::new(lsn));
    assert_eq!(kind(new(&SimDir::new(), 0)), ErrorKind::InvalidArgument);
    for name in [segment_name(Lsn::new(5)), MARK_NAME.to_owned()] {
        let dir = SimDir::new();
        dir.create_new(&name).unwrap();
        assert_eq!(kind(new(&dir, 9)), ErrorKind::AlreadyExists);
        assert_eq!(dir.list().unwrap(), [name]);
    }
}
