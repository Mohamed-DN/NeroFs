// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Scrub of live segments in a running process (`plan/phase-2/WP-2.5b.md` §6.3).
//!
//! The journal keeps the exact length and a BLAKE3 digest of the durable part of every live
//! segment. A scrub captures them once, under the journal lock, then reads each segment in bounded
//! steps outside it, past the page cache where the [`JournalDir`] can, and compares length, header,
//! record chain and digest. The bytes it checks never change afterwards: a segment is append-only
//! up to the captured length. Records appended or segments created later wait for the next scrub.
//!
//! A mismatch is read a second time. Only a mismatch that reads the same twice is damage; a second
//! read that differs points at memory, cable or controller and is inconclusive. A segment retired
//! meanwhile is not damage: nobody needs it any more.
//!
//! What to do about damage is the caller's decision (checkpoint, [`Journal::rotate`], retire,
//! scrub again). Nothing here writes.
//!
//! [`Journal::rotate`]: crate::Journal::rotate

use std::sync::Arc;

use nerofs_core::id::{DatasetId, Lsn};
use nerofs_core::{ErrorKind, Result};

use crate::dir::{JournalDir, MediumRead, ReadSource};
use crate::format::{Decoded, SEGMENT_HEADER_LEN, SegmentHeader, SegmentTag, decode_record};

/// Most bytes one scrub step reads.
pub const MAX_STEP_BYTES: usize = 4 * 1024 * 1024;

/// Length and digest of a segment's bytes from offset 0, and the last LSN in them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mark {
    /// The LSN before the segment's first one when it holds no record.
    pub(crate) last_lsn: Lsn,
    pub(crate) len: u64,
    pub(crate) digest: [u8; 32],
}

/// One segment to check, as captured at the start.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub(crate) name: String,
    pub(crate) first_lsn: Lsn,
    /// Not the active segment at capture time, so its file has exactly the recorded length.
    pub(crate) sealed: bool,
    pub(crate) mark: Mark,
}

/// What is wrong with a damaged segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DamageClass {
    /// The file is gone although the journal still needs it.
    Missing,
    /// The medium returned a read error, twice.
    Unreadable,
    /// The file has another length than the journal gave it.
    Length {
        /// Length recorded by the journal.
        expected: u64,
        /// Length found.
        found: u64,
    },
    /// The segment header does not decode, or names another dataset or LSN.
    Header,
    /// A record does not decode, or breaks the LSN or `known_durable_lsn` sequence.
    Record,
    /// Every check above passed, but these are not the bytes the journal wrote.
    Digest,
}

/// A segment whose damage was confirmed by a second read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamagedSegment {
    /// Segment file name.
    pub name: String,
    /// First LSN of the segment.
    pub first_lsn: Lsn,
    /// Last durable LSN of the segment at the start of the scrub. Once a checkpoint covers it and
    /// the segment is not active, the segment can be retired.
    pub last_lsn: Lsn,
    /// Whether the segment was sealed at the start of the scrub.
    pub sealed: bool,
    /// Every record of this segment up to and including this LSN still passes its own checksum and
    /// the sequence checks. `first_lsn - 1` when none is known good, which is always the case for
    /// [`DamageClass::Digest`].
    pub known_good: Lsn,
    /// What is wrong.
    pub class: DamageClass,
}

/// Why a segment could be called neither clean nor damaged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InconclusiveReason {
    /// Two reads of the same range differed.
    UnstableRead,
    /// The segment could not be read, for a reason that says nothing about the medium.
    ReadFailed(String),
}

/// A segment that was not decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InconclusiveSegment {
    /// Segment file name.
    pub name: String,
    /// First LSN of the segment.
    pub first_lsn: Lsn,
    /// Why.
    pub reason: InconclusiveReason,
}

/// Overall result of a scrub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubOutcome {
    /// Every segment still live was verified, and there was at least one.
    Clean,
    /// At least one segment is damaged.
    Damaged,
    /// No damage was confirmed, but not everything was verified.
    Inconclusive,
}

/// What a scrub found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// Durable LSN at the start; nothing after it was checked.
    pub durable_lsn: Lsn,
    /// Segments captured at the start.
    pub segments: usize,
    /// Segments verified.
    pub verified: usize,
    /// Segments retired before they could be verified.
    pub retired: usize,
    /// Records in the verified segments.
    pub records: u64,
    /// Bytes read, second reads included.
    pub bytes_read: u64,
    /// The weakest way any read was served; `None` before the first one.
    pub source: Option<ReadSource>,
    /// Damaged segments, oldest first.
    pub damaged: Vec<DamagedSegment>,
    /// Undecided segments, oldest first.
    pub inconclusive: Vec<InconclusiveSegment>,
}

impl ScrubReport {
    /// The overall result; meaningful once the scrub is done.
    #[must_use]
    pub fn outcome(&self) -> ScrubOutcome {
        if !self.damaged.is_empty() {
            ScrubOutcome::Damaged
        } else if self.inconclusive.is_empty()
            && self.verified > 0
            && self.verified + self.retired == self.segments
        {
            ScrubOutcome::Clean
        } else {
            ScrubOutcome::Inconclusive
        }
    }
}

/// Whether a scrub has more to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubProgress {
    /// Call the step again.
    More,
    /// Every captured segment has a result.
    Done,
}

/// What one full read of a segment saw. Two reads that saw the same compare equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Missing,
    Unreadable,
    Read { len: u64, digest: [u8; 32] },
}

/// State of one read of one segment.
#[derive(Debug)]
struct Pass {
    pos: u64,
    hasher: blake3::Hasher,
    /// Bytes read but not decoded yet: at most one record.
    carry: Vec<u8>,
    header_done: bool,
    /// Tag of the segment, once its header is decoded.
    tag: SegmentTag,
    expected: Lsn,
    known_durable: Lsn,
    records: u64,
    fault: Option<DamageClass>,
}

impl Pass {
    fn new(first_lsn: Lsn) -> Self {
        Self {
            pos: 0,
            hasher: blake3::Hasher::new(),
            carry: Vec::new(),
            header_done: false,
            tag: SegmentTag::NONE,
            expected: first_lsn,
            known_durable: Lsn::ZERO,
            records: 0,
            fault: None,
        }
    }

    /// Last record that passed the chain checks, or the LSN before the segment.
    fn last_good(&self) -> Lsn {
        Lsn::new(self.expected.get().saturating_sub(1))
    }

    fn fail(&mut self, class: DamageClass) {
        self.fault = Some(class);
        self.carry = Vec::new();
    }

    /// Hashes `bytes` and decodes every record they complete. After a fault it only hashes, so two
    /// reads of a damaged segment can still be compared.
    fn feed(&mut self, target: &Target, dataset: DatasetId, bytes: &[u8]) {
        self.hasher.update(bytes);
        self.pos = self
            .pos
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if self.fault.is_some() {
            return;
        }
        self.carry.extend_from_slice(bytes);
        let mut used = 0;
        if !self.header_done {
            if self.carry.len() < SEGMENT_HEADER_LEN && self.pos < target.mark.len {
                return;
            }
            let header = SegmentHeader::decode(&self.carry)
                .ok()
                .filter(|h| h.dataset == dataset && h.first_lsn == target.first_lsn);
            let Some(header) = header else {
                self.fail(DamageClass::Header);
                return;
            };
            self.header_done = true;
            // The first record follows the header as this segment has it, whatever the version.
            used = header.encoded_len();
            self.tag = header.tag;
        }
        loop {
            match decode_record(self.tag, self.carry.get(used..).unwrap_or_default()) {
                Decoded::Record(r)
                    if r.lsn == self.expected && r.known_durable >= self.known_durable =>
                {
                    used += r.encoded_len();
                    self.known_durable = r.known_durable;
                    self.expected = Lsn::new(self.expected.get().saturating_add(1));
                    self.records += 1;
                }
                // Nothing left, or the rest of the record comes with the next step.
                Decoded::Incomplete => break,
                Decoded::Record(_) | Decoded::Invalid(_) => {
                    self.fail(DamageClass::Record);
                    return;
                }
            }
        }
        self.carry.drain(..used);
    }

    /// Damage class of a complete read of `len` bytes, or `None` when the segment is as recorded.
    fn verdict(&self, target: &Target, len: u64, digest: &[u8; 32]) -> Option<DamageClass> {
        if len != target.mark.len {
            return Some(DamageClass::Length {
                expected: target.mark.len,
                found: len,
            });
        }
        if self.fault.is_some() {
            return self.fault;
        }
        if !self.carry.is_empty() || self.last_good() != target.mark.last_lsn {
            return Some(DamageClass::Record);
        }
        (*digest != target.mark.digest).then_some(DamageClass::Digest)
    }
}

/// A scrub in progress: start it with [`Journal::begin_scrub`] or [`GroupCommit::begin_scrub`] and
/// advance it with `scrub_step` of the same journal, at any pace. It can be dropped at any time.
///
/// [`Journal::begin_scrub`]: crate::Journal::begin_scrub
/// [`GroupCommit::begin_scrub`]: crate::GroupCommit::begin_scrub
pub struct JournalScrub<D: JournalDir> {
    dir: Arc<D>,
    dataset: DatasetId,
    targets: Vec<Target>,
    index: usize,
    pass: Pass,
    /// What the first read saw, during the confirming read.
    first: Option<Seen>,
    report: ScrubReport,
}

impl<D: JournalDir> std::fmt::Debug for JournalScrub<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalScrub")
            .field("dataset", &self.dataset)
            .field("index", &self.index)
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

impl<D: JournalDir> JournalScrub<D> {
    pub(crate) fn new(
        dir: Arc<D>,
        dataset: DatasetId,
        durable_lsn: Lsn,
        targets: Vec<Target>,
    ) -> Self {
        let report = ScrubReport {
            durable_lsn,
            segments: targets.len(),
            ..ScrubReport::default()
        };
        let first_lsn = targets.first().map_or(Lsn::ZERO, |t| t.first_lsn);
        Self {
            dir,
            dataset,
            targets,
            index: 0,
            pass: Pass::new(first_lsn),
            first: None,
            report,
        }
    }

    /// The report so far.
    #[must_use]
    pub const fn report(&self) -> &ScrubReport {
        &self.report
    }

    /// The report so far, by value.
    #[must_use]
    pub fn into_report(self) -> ScrubReport {
        self.report
    }

    /// Reads at most `max_bytes` (kept within 1 and [`MAX_STEP_BYTES`]) and checks them. Must not
    /// run under the journal lock; `live` takes it briefly to ask whether a segment, named by its
    /// first LSN, is still part of the journal.
    pub(crate) fn step(
        &mut self,
        max_bytes: usize,
        live: impl Fn(Lsn) -> Result<bool>,
    ) -> Result<ScrubProgress> {
        let Some(target) = self.targets.get(self.index) else {
            return Ok(ScrubProgress::Done);
        };
        let left = target.mark.len.saturating_sub(self.pass.pos);
        let want = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(max_bytes.clamp(1, MAX_STEP_BYTES));
        let (seen, class) = match self.dir.read_medium(&target.name, self.pass.pos, want) {
            Ok(MediumRead {
                bytes,
                file_len,
                source,
            }) => {
                self.report.bytes_read = self
                    .report
                    .bytes_read
                    .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                self.report.source = Some(self.report.source.map_or(source, |s| s.min(source)));
                self.pass.feed(target, self.dataset, &bytes);
                if bytes.len() == want && self.pass.pos < target.mark.len {
                    return Ok(ScrubProgress::More);
                }
                // The active segment may have grown past the captured length; a sealed one may not.
                let len = if target.sealed {
                    file_len
                } else {
                    file_len.min(target.mark.len)
                };
                let digest = *self.pass.hasher.finalize().as_bytes();
                (
                    Seen::Read { len, digest },
                    self.pass.verdict(target, len, &digest),
                )
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                (Seen::Missing, Some(DamageClass::Missing))
            }
            Err(e) if e.kind() == ErrorKind::Io => {
                (Seen::Unreadable, Some(DamageClass::Unreadable))
            }
            Err(e) => {
                if live(target.first_lsn)? {
                    self.report.inconclusive.push(InconclusiveSegment {
                        name: target.name.clone(),
                        first_lsn: target.first_lsn,
                        reason: InconclusiveReason::ReadFailed(e.to_string()),
                    });
                } else {
                    self.report.retired += 1;
                }
                return Ok(self.next_segment());
            }
        };
        match (class, self.first) {
            (None, None) => {
                self.report.verified += 1;
                self.report.records += self.pass.records;
            }
            _ if !live(target.first_lsn)? => self.report.retired += 1,
            (Some(_), None) => {
                self.first = Some(seen);
                self.pass = Pass::new(target.first_lsn);
                return Ok(ScrubProgress::More);
            }
            (Some(class), Some(first)) if first == seen => {
                let known_good = match class {
                    DamageClass::Digest => Lsn::new(target.first_lsn.get().saturating_sub(1)),
                    _ => self.pass.last_good(),
                };
                self.report.damaged.push(DamagedSegment {
                    name: target.name.clone(),
                    first_lsn: target.first_lsn,
                    last_lsn: target.mark.last_lsn,
                    sealed: target.sealed,
                    known_good,
                    class,
                });
            }
            (_, Some(_)) => self.report.inconclusive.push(InconclusiveSegment {
                name: target.name.clone(),
                first_lsn: target.first_lsn,
                reason: InconclusiveReason::UnstableRead,
            }),
        }
        Ok(self.next_segment())
    }

    fn next_segment(&mut self) -> ScrubProgress {
        self.index += 1;
        self.first = None;
        match self.targets.get(self.index) {
            Some(t) => {
                self.pass = Pass::new(t.first_lsn);
                ScrubProgress::More
            }
            None => ScrubProgress::Done,
        }
    }
}
