// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `T-K1`, journal column (WP-2.5b §10.1): seeded corruptions of segment files on the media.
//!
//! - **Running process:** a scrub must report every corruption, in exactly the damaged segment.
//! - **At rest, after a stop:** `Journal::open` must refuse. Each case is judged by an independent
//!   model of the undamaged file ([`expect_at_rest`]). It ends as *detected*, as *no live data
//!   affected* (checked, then drawn again), or as one of the two cases that the format cannot tell
//!   from normal events ([`Blind`]). By the provisional decision D1 those are counted apart and
//!   listed by seed; they are never part of the detected count.
//!
//! One journal in four is as after an upgrade: every segment that holds records is of format 2,
//! which has no segment tag. A record of another dataset can pass for a genuine one only there.
//!
//! `NEROFS_TK1_JOURNAL_CASES` sets the number of detected cases that each of the two tests must
//! reach (default 300; 5000 each for the 10 000 of the threshold). `NEROFS_TK1_JOURNAL_SEED` sets
//! the first seed (default 1); every case has its own seed, printed when it fails.

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Lsn};
use nerofs_core::rand::{Rng, SeededRng};

use super::{
    DATASET, downgraded, kind, open_sim, payload, segment_names, settle_mark, small, to_v2,
};
use crate::dir::JournalDir;
use crate::format::{
    Decoded, RECORD_HEADER_LEN, SEGMENT_HEADER_LEN, SegmentHeader, SegmentTag, decode_record,
    encode_record,
};
use crate::journal::{Journal, Record};
use crate::scrub::{DamageClass, ScrubOutcome, ScrubProgress};
use crate::sim::{CrashMode, Damage, SimDir};
use crate::watermark::{self, MARK_NAME, MarkState};

const OTHER_DATASET: DatasetId = DatasetId::from_bytes([0x99; 16]);
const KINDS: [&str; 6] = [
    "bit flip",
    "byte run",
    "zeroed 4 KiB",
    "truncation",
    "swapped item",
    "older version",
];

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Prints the seed of a case that panics, wherever it does.
struct SeedOnPanic(u64);

impl Drop for SeedOnPanic {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "T-K1 journal: failing seed {0}; repeat with NEROFS_TK1_JOURNAL_SEED={0} \
                 NEROFS_TK1_JOURNAL_CASES=1",
                self.0
            );
        }
    }
}

struct Draw(SeededRng);

impl Draw {
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.0.next_u64().unwrap() % (n.max(1) as u64)).unwrap()
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

/// One record as it lies in an undamaged segment.
#[derive(Debug, Clone)]
struct Item {
    start: usize,
    end: usize,
    lsn: Lsn,
    known_durable: Lsn,
}

#[derive(Debug, Clone)]
struct Seg {
    name: String,
    first_lsn: Lsn,
    tag: SegmentTag,
    header_len: usize,
    bytes: Vec<u8>,
    items: Vec<Item>,
}

fn items(bytes: &[u8]) -> Vec<Item> {
    let mut out = Vec::new();
    let header = SegmentHeader::decode(bytes).unwrap();
    let mut pos = header.encoded_len();
    while pos < bytes.len() {
        let Decoded::Record(r) = decode_record(header.tag, &bytes[pos..]) else {
            unreachable!("the undamaged segment decodes");
        };
        let end = pos + r.encoded_len();
        out.push(Item {
            start: pos,
            end,
            lsn: r.lsn,
            known_durable: r.known_durable,
        });
        pos = end;
    }
    out
}

/// A journal, its live segments as the media holds them, and earlier versions of their files.
struct Case {
    dir: SimDir,
    journal: Journal<SimDir>,
    segs: Vec<Seg>,
    /// `(segment index, bytes)`.
    older: Vec<(usize, Vec<u8>)>,
    upgraded: bool,
}

/// Several segments, records synced in batches of random size, sometimes a retired prefix,
/// sometimes a fresh, empty active segment, and sometimes left by an older binary.
fn build(d: &mut Draw) -> Case {
    let mut dir = SimDir::new();
    let (mut j, _) = Journal::open(dir.clone(), DATASET, small(), Lsn::ZERO).unwrap();
    let mut versions: Vec<(String, Vec<u8>)> = Vec::new();
    for _ in 0..20 + d.below(60) {
        let lsn = Lsn::new(j.last_lsn().get() + 1);
        j.append(kind(lsn), &payload(lsn), Durability::Volatile)
            .unwrap();
        if d.one_in(4) {
            j.sync().unwrap();
            // The last one is the active segment.
            let name = segment_names(&dir).pop().unwrap();
            let bytes = dir.durable_bytes(&name).unwrap().unwrap();
            versions.push((name, bytes));
        }
    }
    j.sync().unwrap();
    if d.one_in(8) {
        j.rotate().unwrap();
    }
    if d.one_in(3) {
        let last = usize::try_from(j.last_lsn().get()).unwrap();
        let before = Lsn::new(1 + d.below(last) as u64);
        j.retire_before(before).unwrap();
    }
    let upgraded = d.one_in(4);
    if upgraded {
        dir = downgraded(&dir);
        for (_, bytes) in &mut versions {
            *bytes = to_v2(bytes);
        }
        let last = j.last_lsn();
        j = open_sim(&dir, last);
    }
    let segs: Vec<Seg> = segment_names(&dir)
        .into_iter()
        .map(|name| {
            let bytes = dir.durable_bytes(&name).unwrap().unwrap();
            let header = SegmentHeader::decode(&bytes).unwrap();
            Seg {
                first_lsn: header.first_lsn,
                tag: header.tag,
                header_len: header.encoded_len(),
                items: items(&bytes),
                name,
                bytes,
            }
        })
        .collect();
    let older = versions
        .into_iter()
        .filter_map(|(name, bytes)| {
            let i = segs.iter().position(|s| s.name == name)?;
            (segs[i].bytes != bytes).then_some((i, bytes))
        })
        .collect();
    Case {
        dir,
        journal: j,
        segs,
        older,
        upgraded,
    }
}

/// The damage of one case and the segment it hits.
struct Hit {
    seg: usize,
    damage: Damage,
    /// Set when one record took the place of another.
    record: Option<SwappedRecord>,
}

/// A valid record in the place of the one with LSN `replaced`.
#[derive(Debug, Clone, Copy)]
struct SwappedRecord {
    replaced: Lsn,
    lsn: Lsn,
    /// It was written with the tag of the segment it is in now (or neither has one), so its
    /// checksum holds there.
    same_tag: bool,
}

impl Hit {
    /// The LSN whose place a record of the same LSN took without breaking its checksum.
    fn twin(&self) -> Option<Lsn> {
        self.record
            .filter(|r| r.same_tag && r.lsn == r.replaced)
            .map(|r| r.replaced)
    }
}

/// Draws a damage of kind `k`, or `None` when this journal has no target for it.
///
/// `forge` allows a record that carries the tag of the segment without having been written to it.
/// Misplaced data cannot do that in format 3; it keeps the digest under test.
fn draw_damage(d: &mut Draw, case: &Case, k: usize, forge: bool) -> Option<Hit> {
    // Half of the hits go to the active segment, where recovery has the most cases to tell apart.
    let seg = if d.one_in(2) {
        case.segs.len() - 1
    } else {
        d.below(case.segs.len())
    };
    let s = &case.segs[seg];
    let len = s.bytes.len();
    // Regions: header, tail, anywhere.
    let offset = match d.below(4) {
        0 => d.below(SEGMENT_HEADER_LEN),
        1 => len - 1 - d.below(200.min(len)),
        _ => d.below(len),
    };
    let hit = |damage| {
        Some(Hit {
            seg,
            damage,
            record: None,
        })
    };
    match k {
        0 => hit(Damage::BitFlip {
            offset,
            bit: u8::try_from(d.below(8)).unwrap(),
        }),
        1 => {
            let mut bytes = vec![0; 1 + d.below(300)];
            d.0.fill_bytes(&mut bytes).unwrap();
            hit(Damage::ByteRun { offset, bytes })
        }
        2 => {
            // A 4 KiB block of the medium need not line up with a small segment, so it may start
            // anywhere in it.
            hit(Damage::Zero { offset, len: 4096 })
        }
        3 => {
            let at_boundary = d.one_in(2) && !s.items.is_empty();
            hit(Damage::Truncate {
                len: if at_boundary {
                    s.items[d.below(s.items.len())].start
                } else {
                    d.below(len)
                },
            })
        }
        4 => draw_swap(d, case, seg, forge),
        _ => {
            if case.older.is_empty() {
                return None;
            }
            let (seg, bytes) = case.older[d.below(case.older.len())].clone();
            Some(Hit {
                seg,
                damage: Damage::OldVersion { bytes },
                record: None,
            })
        }
    }
}

fn draw_swap(d: &mut Draw, case: &Case, seg: usize, forge: bool) -> Option<Hit> {
    let s = &case.segs[seg];
    let whole = |with| Damage::Swap {
        offset: 0,
        len: s.bytes.len(),
        with,
    };
    let mut record = None;
    let damage = match d.below(4) {
        // The segment of another LSN.
        0 => whole(case.segs[d.below(case.segs.len())].bytes.clone()),
        // The segment of another dataset with the same LSNs.
        1 => {
            let mut header = SegmentHeader::decode(&s.bytes).unwrap();
            header.dataset = OTHER_DATASET;
            let mut b = header.encode();
            b.extend_from_slice(&s.bytes[s.header_len..]);
            whole(b)
        }
        // The record of another LSN.
        2 => {
            let from = &case.segs[d.below(case.segs.len())];
            if s.items.is_empty() || from.items.is_empty() {
                return None;
            }
            let (to, item) = (
                &s.items[d.below(s.items.len())],
                &from.items[d.below(from.items.len())],
            );
            record = Some(SwappedRecord {
                replaced: to.lsn,
                lsn: item.lsn,
                same_tag: from.tag == s.tag,
            });
            Damage::Swap {
                offset: to.start,
                len: to.end - to.start,
                with: from.bytes[item.start..item.end].to_vec(),
            }
        }
        // The record of another dataset with the same LSN, from a segment of the same format.
        _ => {
            if s.items.is_empty() {
                return None;
            }
            let to = &s.items[d.below(s.items.len())];
            let own_tag = s.tag == SegmentTag::NONE || (forge && d.one_in(2));
            // With the tag and the size of the original only the digest can tell.
            let size = if (forge && own_tag) || d.one_in(2) {
                to.end - to.start - RECORD_HEADER_LEN
            } else {
                1 + d.below(200)
            };
            let mut body = vec![0; size];
            d.0.fill_bytes(&mut body).unwrap();
            let mut with = Vec::new();
            let tag = if own_tag {
                s.tag
            } else {
                let mut b = [0; 8];
                d.0.fill_bytes(&mut b).unwrap();
                SegmentTag::from_bytes(b)
            };
            encode_record(tag, to.lsn, to.known_durable, 3, &body, &mut with).unwrap();
            record = Some(SwappedRecord {
                replaced: to.lsn,
                lsn: to.lsn,
                same_tag: tag == s.tag,
            });
            Damage::Swap {
                offset: to.start,
                len: to.end - to.start,
                with,
            }
        }
    };
    Some(Hit {
        seg,
        damage,
        record,
    })
}

fn assert_every_kind(per_kind: &[u64; 6], what: &str) {
    for (name, n) in KINDS.iter().zip(per_kind) {
        assert!(*n > 0, "{what}: no detected case of kind {name}");
    }
}

#[test]
fn tk1_running_journal_detects_every_corruption() {
    let goal = env("NEROFS_TK1_JOURNAL_CASES", 300);
    let first_seed = env("NEROFS_TK1_JOURNAL_SEED", 1);
    let mut per_kind = [0u64; 6];
    let (mut redrawn, mut by_digest) = (0u64, 0u64);
    for seed in first_seed..first_seed + goal {
        let _seed = SeedOnPanic(seed);
        let mut d = Draw(SeededRng::new(seed));
        let k = usize::try_from(seed % 6).unwrap();
        let (mut case, hit) = loop {
            let case = build(&mut d);
            let changed = draw_damage(&mut d, &case, k, true).filter(|h| {
                case.dir
                    .damage_media(&case.segs[h.seg].name, &h.damage)
                    .unwrap()
            });
            match changed {
                Some(hit) => break (case, hit),
                // The new bytes equal the old ones, or there was nothing to hit.
                None => redrawn += 1,
            }
        };
        let s = &case.segs[hit.seg];
        let ctx = format!("seed {seed}, {}: {:?}", KINDS[k], hit.damage);
        let max_bytes = 1 + d.below(3000);
        let mut scrub = case.journal.begin_scrub().unwrap();
        while case.journal.scrub_step(&mut scrub, max_bytes).unwrap() == ScrubProgress::More {}
        let r = scrub.into_report();
        assert_eq!(r.outcome(), ScrubOutcome::Damaged, "{ctx}: {r:?}");
        assert_eq!(r.damaged.len(), 1, "{ctx}: {r:?}");
        assert_eq!(r.damaged[0].name, s.name, "{ctx}");
        assert_eq!(r.verified, r.segments - 1, "{ctx}: {r:?}");
        by_digest += u64::from(r.damaged[0].class == DamageClass::Digest);
        // The claimed good records really are the original ones.
        let media = case.dir.durable_bytes(&s.name).unwrap().unwrap();
        for item in &s.items {
            if item.lsn <= r.damaged[0].known_good && hit.twin() != Some(item.lsn) {
                assert!(
                    media.get(item.start..item.end) == Some(&s.bytes[item.start..item.end])
                        || hit.twin().is_some_and(|l| l < item.lsn),
                    "{ctx}: {} called good",
                    item.lsn
                );
            }
        }
        // The way out of §6.3, once a checkpoint covers the log.
        case.journal.rotate().unwrap();
        let end = Lsn::new(case.journal.last_lsn().get() + 1);
        case.journal.retire_before(end).unwrap();
        // An empty active segment cannot be rotated away; the next records allow it.
        if case.journal.scrub().unwrap().outcome() != ScrubOutcome::Clean {
            assert!(s.items.is_empty(), "{ctx}");
            case.journal
                .append(1, b"filler", Durability::LocalDurable)
                .unwrap();
            assert!(case.journal.rotate().unwrap());
            case.journal.retire_before(Lsn::new(end.get() + 1)).unwrap();
            assert_eq!(
                case.journal.scrub().unwrap().outcome(),
                ScrubOutcome::Clean,
                "{ctx}"
            );
        }
        per_kind[k] += 1;
    }
    println!(
        "T-K1 journal, running: {goal} of {goal} detected from seed {first_seed}, {redrawn} \
         redrawn, {by_digest} found by the digest alone; per kind {KINDS:?}: {per_kind:?}"
    );
    if goal >= 6 {
        assert_every_kind(&per_kind, "running");
    }
    if goal >= 300 {
        assert!(by_digest > 0, "no case needed the digest");
    }
}

/// Cases at rest that look exactly like a normal event (§10.1, provisional decision D1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Blind {
    /// Records at the end of the log are gone or damaged, no intact later record proves that they
    /// were durable, and neither the caller nor the durable mark says so: a torn tail looks the same.
    UnwitnessedTail { lost_from: Lsn },
    /// A record of another dataset with the same LSN and a valid checksum, in a segment of
    /// format 2. Encrypted datasets find it one layer up, where the payload is authenticated. In
    /// format 3 its checksum fails, so it is a damaged record like any other.
    ForeignTwin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Detected,
    NoLiveData,
    Blind(Blind),
}

/// What `Journal::open` can know about `hit`, from the undamaged segments, the damaged bytes `new`
/// and `known_durable`, from the caller or the durable mark. Written from the format and the recovery rules, not from the
/// outcome.
fn expect_at_rest(segs: &[Seg], hit: &Hit, new: &[u8], known_durable: Lsn) -> Expect {
    let s = &segs[hit.seg];
    if hit.twin().is_some() {
        return Expect::Blind(Blind::ForeignTwin);
    }
    // A sealed segment is checked to its last byte, and its length by the LSN that follows.
    if hit.seg + 1 != segs.len() {
        return Expect::Detected;
    }
    let old = &s.bytes;
    // First record that cannot be read any more, and by how much what follows has moved.
    let (lost, moved) = match (&hit.damage, hit.record) {
        // A valid record of this segment, or of no tag at all, with the wrong LSN.
        (_, Some(r)) if r.same_tag => return Expect::Detected,
        (Damage::Swap { len, with, .. }, Some(r)) => {
            let lost = s.items.iter().find(|i| i.lsn == r.replaced);
            (lost, (*len, with.len()))
        }
        // A whole segment with the header of another dataset or LSN.
        (Damage::Swap { .. }, None) => return Expect::Detected,
        _ => {
            let from = old
                .iter()
                .zip(new)
                .position(|(a, b)| a != b)
                .unwrap_or(old.len().min(new.len()));
            if from < s.header_len {
                // A last segment cut inside its header, or of the header alone, is taken for one
                // that was being created. That is impossible for a lone segment above LSN 1.
                let lone =
                    segs.len() == 1 && (s.first_lsn > Lsn::new(1) || known_durable > Lsn::ZERO);
                if new.len() > SEGMENT_HEADER_LEN || lone {
                    return Expect::Detected;
                }
            }
            (s.items.iter().find(|i| i.end > from), (0, 0))
        }
    };
    let Some(lost) = lost else {
        return Expect::NoLiveData;
    };
    let witnessed = s.items.iter().any(|i| {
        let at = |pos: usize| pos - moved.0 + moved.1;
        i.lsn > lost.lsn
            && i.known_durable >= lost.lsn
            && new.get(at(i.start)..at(i.end)) == Some(&old[i.start..i.end])
    });
    if witnessed || lost.lsn <= known_durable {
        return Expect::Detected;
    }
    Expect::Blind(Blind::UnwitnessedTail {
        lost_from: lost.lsn,
    })
}

#[test]
fn tk1_journal_at_rest_detects_or_lists_every_corruption() {
    let goal = env("NEROFS_TK1_JOURNAL_CASES", 300);
    let first_seed = env("NEROFS_TK1_JOURNAL_SEED", 1);
    let mut per_kind = [0u64; 6];
    let (mut detected, mut redrawn, mut unaffected) = (0u64, 0u64, 0u64);
    let mut tails: Vec<u64> = Vec::new();
    // The part of `tails` in which the damage was a record from another segment or dataset.
    let mut swapped_tails: Vec<u64> = Vec::new();
    let mut twins: Vec<u64> = Vec::new();
    let mut upgraded = 0u64;
    let mut with_mark = 0u64;
    let mut seed = first_seed;
    while detected < goal {
        assert!(
            seed - first_seed < 1000 + goal * 20,
            "only {detected} detected cases in {} seeds",
            seed - first_seed
        );
        let this = seed;
        seed += 1;
        let _seed = SeedOnPanic(this);
        let mut d = Draw(SeededRng::new(this));
        let k = usize::try_from(this % 6).unwrap();
        let case = build(&mut d);
        let last = case.journal.last_lsn();
        let first = case.journal.first_lsn();
        let records: Vec<Record> = case.journal.replay_all(first).unwrap();
        // The caller knows the applied LSN: all of the log after a clean stop, some prefix after an
        // unclean one, and never less than what was retired.
        let retired = first.get() - 1;
        let applied = if d.one_in(3) {
            last
        } else {
            Lsn::new(retired + d.below(usize::try_from(last.get() - retired).unwrap()) as u64)
        };
        // The durable mark: synced because the journal was quiet, or lost, or whatever a power cut
        // left of the unsynced writes.
        let mark = d.below(3);
        let Some(hit) = draw_damage(&mut d, &case, k, false) else {
            redrawn += 1;
            continue;
        };
        let Case {
            dir,
            mut journal,
            segs,
            upgraded: case_upgraded,
            ..
        } = case;
        if mark == 0 {
            settle_mark(&mut journal);
        }
        drop(journal);
        dir.crash(CrashMode::PowerLoss, &mut SeededRng::new(this))
            .unwrap();
        let name = &segs[hit.seg].name;
        if !dir.damage_media(name, &hit.damage).unwrap() {
            redrawn += 1;
            continue;
        }
        dir.drop_caches().unwrap();
        let new = dir.durable_bytes(name).unwrap().unwrap();
        let marked = match (mark, watermark::read(&dir, DATASET)) {
            (0, found) => {
                assert_eq!(found, MarkState::Read(last), "seed {this}");
                last
            }
            (1, _) => {
                dir.remove(MARK_NAME).unwrap();
                Lsn::ZERO
            }
            (_, MarkState::Read(lsn)) => {
                assert!(lsn <= last, "seed {this}: the mark never runs ahead");
                lsn
            }
            _ => Lsn::ZERO,
        };
        with_mark += u64::from(mark == 0);
        let known = applied.max(marked);
        let want = expect_at_rest(&segs, &hit, &new, known);
        let ctx = format!(
            "seed {this}, {} in {name}, applied {applied}, mark {marked}: {:?}, expected {want:?}",
            KINDS[k], hit.damage
        );
        match (Journal::open(dir, DATASET, small(), applied), want) {
            (Err(e), Expect::Detected) => {
                assert_eq!(e.kind(), ErrorKind::Corrupt, "{ctx}: {e}");
                detected += 1;
                upgraded += u64::from(case_upgraded);
                per_kind[k] += 1;
            }
            (Ok((j, _)), Expect::NoLiveData) => {
                assert_eq!(j.last_lsn(), last, "{ctx}");
                assert_eq!(j.replay_all(first).unwrap(), records, "{ctx}");
                unaffected += 1;
            }
            (Ok((j, _)), Expect::Blind(Blind::UnwitnessedTail { lost_from })) => {
                assert_ne!(mark, 0, "{ctx}: the mark proves the tail");
                // Nothing worse than a shorter log: what is left is exact.
                assert_eq!(j.last_lsn().get() + 1, lost_from.get(), "{ctx}");
                let kept = usize::try_from(lost_from.get() - first.get()).unwrap();
                assert_eq!(j.replay_all(first).unwrap(), records[..kept], "{ctx}");
                if hit.record.is_some() {
                    swapped_tails.push(this);
                } else {
                    tails.push(this);
                }
            }
            (Ok((j, _)), Expect::Blind(Blind::ForeignTwin)) => {
                assert_eq!(j.last_lsn(), last, "{ctx}");
                assert!(case_upgraded, "{ctx}: format 3 tells them apart");
                twins.push(this);
            }
            (opened, _) => {
                let got = opened.map(|(j, _)| j.last_lsn());
                unreachable!("{ctx}, got {got:?}");
            }
        }
    }
    println!(
        "T-K1 journal, at rest: {detected} detected, {unaffected} without live data affected and \
         {redrawn} without effect (both redrawn); per kind {KINDS:?}: {per_kind:?}"
    );
    println!("T-K1 journal, at rest: {upgraded} of the detected cases had format 2 segments");
    println!(
        "T-K1 journal, at rest: {with_mark} damaged journals had a synced durable mark; none of them \
         is an unwitnessed tail"
    );
    println!(
        "T-K1 journal, at rest, not distinguishable and NOT counted as detected (D1): {} unwitnessed \
         tails by damage or a cut, seeds {tails:?}; {} unwitnessed tails by a record from another \
         segment or dataset, seeds {swapped_tails:?}; {} same-LSN records of another dataset in \
         format 2 segments, seeds {twins:?}",
        tails.len(),
        swapped_tails.len(),
        twins.len()
    );
    if goal >= 100 {
        assert_every_kind(&per_kind, "at rest");
        assert!(!tails.is_empty(), "no unwitnessed tail drawn");
    }
    if goal >= 1000 {
        assert!(
            !swapped_tails.is_empty() && !twins.is_empty(),
            "D1 cases not drawn"
        );
    }
}
