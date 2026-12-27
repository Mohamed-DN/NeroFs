// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The log with a chain of hashes (WP-3-AUDIT section 9).

use nerofs_core::ErrorKind;
use nerofs_core::id::DatasetId;
use nerofs_core::rand::{Rng, SeededRng};

use super::DATASET;
use crate::chain::*;
use crate::dir::{JournalDir, JournalFile};
use crate::sim::{CrashMode, Damage, SimDir};

fn open(dir: &SimDir) -> (ChainLog<SimDir>, Found) {
    ChainLog::open(dir.clone(), DATASET, 1, Box::new(SeededRng::new(7))).unwrap()
}

fn salt(dir: &SimDir, segment: u64) -> Salt {
    let bytes = dir.open(&chain_name(segment)).unwrap().read_all().unwrap();
    ChainHeader::decode(&bytes).unwrap().0.salt
}

/// Bytes that somebody without the random bytes of the segment can prepare, with a whole frame in them.
fn forged(first: u64) -> Vec<u8> {
    let before = [0x41; 32];
    let (frame, _) = encode_frame(&[0; 16], &before, first, &[b"invented".to_vec()]).unwrap();
    [before.to_vec(), frame].concat()
}

/// The event with this number: its bytes follow from it, so any copy can be checked.
fn event(n: u64) -> Vec<u8> {
    let len = usize::try_from(n % 97).unwrap();
    let mut e = n.to_be_bytes().to_vec();
    e.resize(8 + len, u8::try_from(n % 251).unwrap());
    e
}

fn events(log: &ChainLog<SimDir>, count: u64) -> Vec<Vec<u8>> {
    let from = log.head().next_event;
    (from..from + count).map(event).collect()
}

/// Everything in the log with its numbers, and the report.
fn read(dir: &SimDir) -> (Vec<(u64, Vec<u8>)>, ChainReport) {
    let mut reader = ChainReader::new();
    let mut out = Vec::new();
    let mut before = Vec::new();
    let mut take = |s: &Segment, bytes: &[u8]| {
        for f in &s.frames {
            for (n, e) in (f.first_event..).zip(&f.events) {
                out.push((n, bytes[e.clone()].to_vec()));
            }
        }
    };
    for n in chain_segments(dir).unwrap() {
        let bytes = dir.open(&chain_name(n)).unwrap().read_all().unwrap();
        if let Some(done) = reader.push(n, &bytes) {
            take(&done, &before);
        }
        if Segment::read(&bytes).is_ok() {
            before = bytes;
        }
    }
    let report = reader.finish();
    if let Some(last) = &report.last {
        take(last, &before);
    }
    (out, report)
}

fn is_all_until(got: &[(u64, Vec<u8>)], next: u64) -> bool {
    got.len() == usize::try_from(next - 1).unwrap()
        && got
            .iter()
            .zip(1..)
            .all(|((n, e), want)| *n == want && *e == event(want))
}

#[test]
fn a_log_goes_on_after_a_start_and_everything_is_there() {
    let dir = SimDir::new();
    let (mut log, found) = open(&dir);
    assert_eq!(found, Found::default());
    assert!(
        chain_segments(&dir).unwrap().is_empty(),
        "opening writes nothing"
    );
    for count in [1, 5, 300] {
        let e = events(&log, count);
        log.append(&e).unwrap();
    }
    log.end_segment();
    log.append(&events(&log, 2)).unwrap();
    drop(log);

    let (mut log, found) = open(&dir);
    assert_eq!(found.last_events, vec![event(307), event(308)]);
    assert_eq!((found.unread, found.damaged), (0, false));
    log.append(&events(&log, 3)).unwrap();
    assert_eq!(chain_segments(&dir).unwrap(), vec![1, 2, 3]);
    let (got, report) = read(&dir);
    assert!(is_all_until(&got, 312));
    assert_eq!(report.faults, vec![]);
    assert_eq!(report.head, Some(log.head()));
}

#[test]
fn what_does_not_fit_is_refused_and_changes_nothing() {
    let dir = SimDir::new();
    let (mut log, _) = open(&dir);
    for bad in [
        vec![],
        vec![vec![0; MAX_EVENT + 1]],
        vec![vec![0; MAX_EVENT]; MAX_FRAME / MAX_EVENT + 1],
    ] {
        let e = log.append(&bad).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    }
    assert!(chain_segments(&dir).unwrap().is_empty());
    log.append(&[vec![0; MAX_EVENT]]).unwrap();
}

#[test]
fn a_power_cut_loses_nothing_that_was_reported_and_invents_nothing() {
    for seed in 0..400 {
        let mut rng = SeededRng::new(seed);
        let mut below = |n: u64| rng.next_u64().unwrap() % n;
        let (dir, mut reported) = (SimDir::new(), 1);
        for _ in 0..6 {
            let (mut log, found) = open(&dir);
            assert!(!found.damaged, "seed {seed}");
            assert!(log.head().next_event >= reported, "seed {seed}");
            // One of the next calls fails, and then the power goes.
            match below(4) {
                0 => dir.fail_sync_in(below(6)).unwrap(),
                1 => dir.fail_write_in(below(6)).unwrap(),
                2 => dir.fail_dir_op_in(below(4)).unwrap(),
                _ => {}
            }
            reported = log.head().next_event;
            for _ in 0..below(8) {
                if below(5) == 0 {
                    log.end_segment();
                }
                match log.append(&events(&log, 1 + below(40))) {
                    Ok(head) => reported = head.next_event,
                    // Sometimes the program tries again before the cut.
                    Err(_) if below(2) == 0 => break,
                    Err(_) => {}
                }
            }
            // Unsynced bytes of a frame that was under way.
            if below(2) == 0
                && let Some((n, len)) = log.current()
            {
                let e = events(&log, 1 + below(200));
                let (bytes, _) =
                    encode_frame(&salt(&dir, n), &log.head().hash, log.head().next_event, &e)
                        .unwrap();
                let mut f = dir.open(&chain_name(n)).unwrap();
                // The failure that was asked for may hit this write.
                let _ = f.write_at(len, &bytes);
            }
            drop(log);
            let mode = if below(4) == 0 {
                CrashMode::ProcessKill
            } else {
                CrashMode::PowerLoss
            };
            dir.crash(mode, &mut SeededRng::new(seed ^ 0x5555)).unwrap();
            let (got, report) = read(&dir);
            let next = report.head.map_or(1, |h| h.next_event);
            assert!(
                next >= reported,
                "seed {seed}: {next} instead of {reported}"
            );
            assert!(is_all_until(&got, next), "seed {seed}");
            let real = |f: &Fault| !matches!(f, Fault::Unread { .. });
            assert!(
                !report.faults.iter().any(real),
                "seed {seed}: {:?}",
                report.faults
            );
        }
    }
}

/// Three segments, the middle one with 4 frames, and the bytes of the middle one.
fn three() -> (SimDir, Vec<u8>, Vec<Frame>) {
    let dir = SimDir::new();
    let (mut log, _) = open(&dir);
    for frames in [2, 4, 2] {
        for _ in 0..frames {
            log.append(&events(&log, 3)).unwrap();
        }
        log.end_segment();
    }
    let bytes = dir.durable_bytes(&chain_name(2)).unwrap().unwrap();
    let frames = Segment::read(&bytes).unwrap().frames;
    assert_eq!(frames.len(), 4);
    (dir, bytes, frames)
}

fn with_middle(bytes: &[u8]) -> (Vec<(u64, Vec<u8>)>, ChainReport) {
    let (dir, _, _) = three();
    dir.put_durable(&chain_name(2), bytes.to_vec()).unwrap();
    read(&dir)
}

#[test]
fn every_changed_byte_is_found_and_the_rest_is_still_read() {
    let (_, good, frames) = three();
    for at in 0..good.len() {
        let bad = Damage::BitFlip {
            offset: at,
            bit: u8::try_from(at % 8).unwrap(),
        }
        .apply(&good);
        let (got, report) = with_middle(&bad);
        assert!(!report.faults.is_empty(), "byte {at}");
        assert!(
            got.iter().all(|(n, e)| *e == event(*n)),
            "byte {at}: an event was invented"
        );
        // A frame of 3 events is lost, or two if it was the hash between them, or the segment with its header.
        let lost = 24 - got.len();
        assert!(
            lost <= if at < HEADER_LEN { 12 } else { 6 },
            "byte {at}: {lost} lost"
        );
        if at >= frames[3].bytes.start {
            assert!(
                report.faults.contains(&Fault::Broken { segment: 3 }),
                "byte {at}"
            );
        }
    }
}

#[test]
fn every_shorter_file_is_found() {
    let (_, good, _) = three();
    for len in 0..good.len() {
        let (got, report) = with_middle(&good[..len]);
        assert!(!report.faults.is_empty(), "length {len}");
        assert!(got.iter().all(|(n, e)| *e == event(*n)));
    }
}

#[test]
fn a_removed_or_exchanged_part_is_found() {
    let (dir, _, frames) = three();
    let middle = dir.durable_bytes(&chain_name(2)).unwrap().unwrap();
    // A frame cut out, its neighbours are whole.
    let mut cut = middle.clone();
    cut.drain(frames[1].bytes.clone());
    let (_, report) = with_middle(&cut);
    assert!(
        report
            .faults
            .iter()
            .any(|f| matches!(f, Fault::Missing { .. } | Fault::Damaged { .. }))
    );

    dir.remove(&chain_name(2)).unwrap();
    let (got, report) = read(&dir);
    assert_eq!(got.len(), 12);
    assert_eq!(
        report.faults,
        vec![
            Fault::Missing { events: 7..19 },
            Fault::Broken { segment: 3 }
        ]
    );
    // Only the oldest may go without a word: that is what `retire` does.
    dir.remove(&chain_name(1)).unwrap();
    let (_, report) = read(&dir);
    assert_eq!((report.first_event, report.faults), (Some(19), vec![]));
}

#[test]
fn what_was_begun_behind_the_last_frame_is_noticed() {
    let whole = |dir: &SimDir| {
        let (mut log, _) = open(dir);
        log.append(&events(&log, 3)).unwrap();
        log.end_segment();
        log.append(&events(&log, 2)).unwrap();
    };
    let dir = SimDir::new();
    whole(&dir);
    assert!(!open(&dir).1.cut);
    let second = usize::try_from(dir.open(&chain_name(2)).unwrap().len().unwrap()).unwrap();
    // A power cut in the second segment: nothing, a part of its header, the header, and a part of the frame.
    for keep in [0, HEADER_LEN - 1, HEADER_LEN, HEADER_LEN + 1, second - 1] {
        let dir = SimDir::new();
        whole(&dir);
        let mut f = dir.open(&chain_name(2)).unwrap();
        f.truncate(u64::try_from(keep).unwrap()).unwrap();
        f.sync_data().unwrap();
        let (mut log, found) = open(&dir);
        assert!(found.cut, "{keep}");
        assert!(!found.damaged, "{keep}");
        assert_eq!(found.last_events, [event(1), event(2), event(3)], "{keep}");
        log.append(&events(&log, 1)).unwrap();
        assert!(!open(&dir).1.cut, "{keep}: said once");
    }
}

#[test]
fn an_older_segment_that_cannot_be_read_does_not_keep_the_log_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let open = || {
        let dir = crate::dir::FsDir::new(tmp.path()).unwrap();
        ChainLog::open(dir, DATASET, 1, Box::new(SeededRng::new(7))).unwrap()
    };
    let (mut log, _) = open();
    for n in 1..=3 {
        log.append(&[event(n)]).unwrap();
        log.end_segment();
    }
    drop(log);
    // A power cut left the newest one without a frame, and reading the one before it gives an error, as a directory does.
    let path = |n| tmp.path().join(chain_name(n));
    let newest = std::fs::File::options().write(true).open(path(3)).unwrap();
    newest.set_len(u64::try_from(HEADER_LEN).unwrap()).unwrap();
    std::fs::remove_file(path(2)).unwrap();
    std::fs::create_dir(path(2)).unwrap();
    let (mut log, found) = open();
    assert!(found.cut);
    assert_eq!(found.last_events, [event(1)]);
    log.append(&[event(4)]).unwrap();
}

#[test]
fn a_damaged_last_frame_is_kept_and_named() {
    let dir = SimDir::new();
    let (mut log, _) = open(&dir);
    log.append(&events(&log, 3)).unwrap();
    let (_, before) = log.current().unwrap();
    log.append(&events(&log, 3)).unwrap();
    let (_, after) = log.current().unwrap();
    drop(log);
    let at = usize::try_from(before).unwrap() + 30;
    assert!(
        dir.damage_media(&chain_name(1), &Damage::BitFlip { offset: at, bit: 1 })
            .unwrap()
    );
    dir.drop_caches().unwrap();
    let damaged = dir.durable_bytes(&chain_name(1)).unwrap();

    let (mut log, found) = open(&dir);
    assert_eq!(found.unread, after - before);
    assert_eq!(found.last_events.len(), 3);
    log.append(&events(&log, 1)).unwrap();
    assert_eq!(
        dir.durable_bytes(&chain_name(1)).unwrap(),
        damaged,
        "the evidence is untouched"
    );
    let (_, report) = read(&dir);
    assert_eq!(
        report.faults,
        vec![Fault::Unread {
            segment: 1,
            bytes: after - before
        }]
    );
}

#[test]
fn a_full_disk_leaves_no_files_and_the_same_events_can_be_given_again() {
    let dir = SimDir::new();
    let (mut log, _) = open(&dir);
    log.append(&events(&log, 3)).unwrap();
    let again = events(&log, 4);
    dir.fail_write_in(0).unwrap();
    log.append(&again).unwrap_err();
    assert_eq!(log.current(), None);
    for _ in 0..5 {
        dir.fail_write_in(0).unwrap();
        log.append(&again).unwrap_err();
    }
    assert_eq!(chain_segments(&dir).unwrap(), vec![1]);
    log.append(&again).unwrap();
    let (got, _) = read(&dir);
    assert!(is_all_until(&got, 8));
}

#[test]
fn old_segments_go_and_the_newest_stays() {
    let (dir, _, _) = three();
    let (mut log, _) = open(&dir);
    assert_eq!(log.retire(2).unwrap(), 1);
    assert_eq!(log.retire(u64::MAX).unwrap(), 1);
    assert_eq!(chain_segments(&dir).unwrap(), vec![3]);
    log.append(&events(&log, 1)).unwrap();
    let (_, report) = read(&dir);
    assert_eq!((report.first_event, report.faults), (Some(19), vec![]));
}

#[test]
fn a_segment_of_another_log_is_refused() {
    let (dir, _, _) = three();
    for (dataset, stream) in [(DATASET, 2), (DatasetId::from_bytes([9; 16]), 1)] {
        let rng = Box::new(SeededRng::new(7));
        let e = ChainLog::open(dir.clone(), dataset, stream, rng).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt);
    }
}

#[test]
fn a_log_that_was_begun_anew_has_another_name() {
    let begin = |seed| {
        let dir = SimDir::new();
        let (mut log, _) =
            ChainLog::open(dir.clone(), DATASET, 1, Box::new(SeededRng::new(seed))).unwrap();
        for _ in 0..3 {
            let two = events(&log, 2);
            log.append(&two).unwrap();
            log.end_segment();
        }
        (dir, log.head())
    };
    let ((one, first), (two, second)) = (begin(1), begin(2));
    assert_ne!(first.log, second.log);
    // Every start goes on with the name, also when the newest header is damaged.
    let mut newest = one.open(&chain_name(3)).unwrap().read_all().unwrap();
    for damaged in [false, true] {
        if damaged {
            newest[20] ^= 1;
            one.put_durable(&chain_name(3), newest.clone()).unwrap();
        }
        let (log, _) =
            ChainLog::open(one.clone(), DATASET, 1, Box::new(SeededRng::new(9))).unwrap();
        assert_eq!(log.head().log, first.log);
    }
    let part = |dir: &SimDir, n| dir.open(&chain_name(n)).unwrap().read_all().unwrap();
    let last = Segment::read(&part(&two, 3)).unwrap();
    assert!(last.was_head(&second));
    assert!(!last.was_head(&Head {
        log: first.log,
        ..second
    }));
    // A part of another log is a break, however well it follows, and also behind a part without a header.
    let before = Segment::read(&part(&one, 1)).unwrap();
    for (log, breaks) in [(first.log, false), (second.log, true)] {
        for between in [None, Some(vec![0; 9])] {
            let next = ChainHeader {
                log,
                segment: 3,
                first_event: before.head().next_event,
                previous: before.end(),
                ..before.header
            };
            let mut reader = ChainReader::new();
            reader.push(1, &part(&one, 1));
            if let Some(bytes) = between {
                reader.push(2, &bytes);
            }
            reader.push(3, &next.encode().0);
            let expected = if breaks {
                vec![Fault::Broken { segment: 3 }]
            } else {
                vec![]
            };
            assert_eq!(reader.finish().faults, expected);
        }
    }
}

#[test]
fn a_made_up_file_does_not_cost_much() {
    // Every place looks like the start of a frame.
    let (_, good, _) = three();
    let mut bytes = good[..HEADER_LEN].to_vec();
    let next = ChainHeader::decode(&bytes).unwrap().0.first_event;
    while bytes.len() < 8 << 20 {
        bytes.extend_from_slice(&u32::try_from(MAX_FRAME).unwrap().to_be_bytes());
        bytes.extend_from_slice(&next.to_be_bytes());
    }
    let start = std::time::Instant::now();
    assert!(Segment::read(&bytes).unwrap().frames.is_empty());
    assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
}

#[test]
fn text_that_looks_like_a_frame_is_none() {
    // In a frame that a power cut stopped.
    let dir = SimDir::new();
    let (mut log, _) = open(&dir);
    log.append(&events(&log, 3)).unwrap();
    let (n, len) = log.current().unwrap();
    let under_way = [forged(1_000_000), vec![7; 9000]];
    let (bytes, _) = encode_frame(&salt(&dir, n), &log.head().hash, 4, &under_way).unwrap();
    let mut f = dir.open(&chain_name(n)).unwrap();
    f.write_at(len, &bytes[..5000]).unwrap();
    f.sync_data().unwrap();
    drop(log);
    let (mut log, found) = open(&dir);
    assert_eq!((log.head().next_event, found.damaged), (4, false));
    assert_eq!(found.last_events, vec![event(1), event(2), event(3)]);
    log.append(&events(&log, 1)).unwrap();
    assert!(is_all_until(&read(&dir).0, 5));

    // In a frame that was damaged later: what is behind it is still read.
    let dir = SimDir::new();
    let (mut log, _) = open(&dir);
    log.append(&[event(1), forged(1_000_000)]).unwrap();
    for _ in 0..5 {
        log.append(&events(&log, 3)).unwrap();
    }
    drop(log);
    let hit = Damage::BitFlip {
        offset: HEADER_LEN + 22,
        bit: 1,
    };
    dir.damage_media(&chain_name(1), &hit).unwrap();
    dir.drop_caches().unwrap();
    let (got, report) = read(&dir);
    // The frame behind it stands on the hash that the damaged one still carries.
    assert_eq!(
        got.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        (3..18).collect::<Vec<_>>()
    );
    assert!(matches!(
        report.faults[..],
        [Fault::Damaged { .. }, Fault::Missing { .. }]
    ));
}

#[test]
fn after_damage_in_the_newest_header_the_log_goes_on_and_no_number_comes_twice() {
    for segments in [1, 2] {
        for offset in 0..HEADER_LEN {
            let dir = SimDir::new();
            let (mut log, _) = open(&dir);
            for _ in 0..segments {
                log.append(&events(&log, 3)).unwrap();
                log.end_segment();
            }
            drop(log);
            let hit = Damage::BitFlip { offset, bit: 1 };
            dir.damage_media(&chain_name(segments), &hit).unwrap();
            dir.drop_caches().unwrap();
            let (mut log, found) = open(&dir);
            assert!(found.damaged, "byte {offset}");
            let first = log.head().next_event;
            assert!(first > 3 * segments, "byte {offset}");
            log.append(&events(&log, 1)).unwrap();
            let (got, report) = read(&dir);
            assert_eq!(got.last(), Some(&(first, event(first))));
            assert_eq!(
                report.faults,
                vec![
                    Fault::NoHeader { segment: segments },
                    Fault::Missing {
                        events: 3 * segments - 2..first
                    },
                ]
            );
        }
    }
}

#[test]
fn power_cuts_in_two_headers_in_a_row_are_no_damage() {
    let dir = SimDir::new();
    let (mut log, _) = open(&dir);
    log.append(&events(&log, 3)).unwrap();
    drop(log);
    dir.put_durable(&chain_name(2), vec![]).unwrap();
    dir.put_durable(&chain_name(3), vec![0; HEADER_LEN])
        .unwrap();
    let (mut log, found) = open(&dir);
    assert_eq!((found.damaged, log.head().next_event), (false, 4));
    log.append(&events(&log, 1)).unwrap();
    let (got, report) = read(&dir);
    assert!(is_all_until(&got, 5));
    assert_eq!(report.faults, vec![]);
}

#[test]
fn a_file_that_is_too_large_is_damage_and_not_read_whole() {
    let dir = SimDir::new();
    let (mut log, _) = open(&dir);
    log.append(&events(&log, 3)).unwrap();
    let (n, _) = log.current().unwrap();
    drop(log);
    let mut bytes = dir.durable_bytes(&chain_name(n)).unwrap().unwrap();
    bytes.resize(MAX_SEGMENT + 1, 0);
    dir.put_durable(&chain_name(n), bytes).unwrap();
    let (log, found) = open(&dir);
    assert_eq!((found.damaged, log.head().next_event), (true, 4));
}
