// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Recovery (criterion 5): what is repaired and what is refused.

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Lsn};

use super::{DATASET, kind, open_sim, payload, small};
use crate::dir::JournalDir;
use crate::format::encode_record;
use crate::journal::{Journal, segment_name};
use crate::sim::SimDir;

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
    let mut names: Vec<String> = dir.list().unwrap();
    names.sort();
    (dir, names)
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
    encode_record(Lsn::new(6), 1, &[7u8; 100], &mut rec).unwrap();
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
    for lsn in [4u64, 5] {
        encode_record(Lsn::new(lsn), 1, b"later", &mut bytes).unwrap();
    }
    bytes[good_len + 26] ^= 0xff;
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
    dir.put_durable(&next, vec![b'N'; 30]).unwrap();
    let (j, report) = Journal::open(dir.clone(), DATASET, small(), Lsn::new(4)).unwrap();
    assert_eq!(report.removed_segment.as_deref(), Some(next.as_str()));
    assert_eq!(j.last_lsn(), Lsn::new(4));
    assert!(!dir.list().unwrap().contains(&next));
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
    bytes[9] = 2;
    let crc = crc32c::crc32c(&bytes[..60]);
    bytes[60..64].copy_from_slice(&crc.to_be_bytes());
    dir.put_durable(name, bytes).unwrap();
    let e = Journal::open(dir, DATASET, small(), Lsn::ZERO).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
}

#[test]
fn empty_segment_of_a_newer_format_is_refused_not_removed() {
    // G2 finding F5: only a damaged header may be treated as a half-created segment.
    let (dir, _) = filled(2);
    let next = segment_name(Lsn::new(3));
    let mut header = crate::format::SegmentHeader::new(DATASET, Lsn::new(3)).encode();
    header[9] = 2;
    let crc = crc32c::crc32c(&header[..60]);
    header[60..64].copy_from_slice(&crc.to_be_bytes());
    dir.put_durable(&next, header.to_vec()).unwrap();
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
    encode_record(Lsn::new(9), 1, b"stray", &mut bytes).unwrap();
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
    let header = crate::format::SegmentHeader::new(dataset, first).encode();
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
