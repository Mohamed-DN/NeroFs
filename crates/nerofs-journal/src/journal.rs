// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The per-dataset journal: append, sync, segment roll, sticky failure, recovery, replay and
//! retirement (`plan/phase-1/WP-1.2.md`).
//!
//! Invariants kept here:
//! - **INV-1:** `append(.., LocalDurable)` and `sync()` return only after the covering fsync
//!   succeeded.
//! - **INV-2:** after any failed write, fsync or segment creation the journal is failed for good;
//!   every later call returns [`ErrorKind::ReadOnly`] until the process reopens it (recovery).
//! - **Ruling 3:** before the first byte goes into a new segment, the previous segment is fsynced,
//!   and the new file's header and directory entry are fsynced. So only the last segment can have a
//!   torn tail.

use std::sync::Arc;

use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Lsn};
use nerofs_core::rand::OsRng;
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};

use crate::dir::{JournalDir, JournalFile, SyncHandle};
use crate::format::{
    Decoded, MAX_PAYLOAD, RECORD_HEADER_LEN, SEGMENT_HEADER_LEN, SegmentHeader, SegmentTag,
    decode_record, encode_record, witness_candidate,
};
use crate::scrub::{JournalScrub, Mark, ScrubProgress, ScrubReport, Target};
use crate::watermark::{self, MARK_NAME, MarkState, Watermark};

/// File-name suffix of journal segments.
pub const SEGMENT_SUFFIX: &str = ".nerojrnl";

/// Journal tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalOptions {
    /// A segment is rolled when the next record would make it larger than this (a single record
    /// larger than a segment still gets a segment of its own).
    pub segment_bytes: u64,
}

impl Default for JournalOptions {
    fn default() -> Self {
        Self {
            segment_bytes: 64 * 1024 * 1024,
        }
    }
}

/// One owned record, as returned by replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Position in the log.
    pub lsn: Lsn,
    /// Highest LSN known durable when this record was written (`B-P2-01`).
    pub known_durable: Lsn,
    /// Record type (never 0).
    pub kind: u16,
    /// Opaque payload.
    pub payload: Vec<u8>,
}

/// What [`Journal::open`] found and repaired.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// The directory had no segment, so a new journal was started.
    pub initialized: bool,
    /// Segments kept.
    pub segments: usize,
    /// Records found in kept segments.
    pub records: u64,
    /// Bytes cut from the end of the last segment (torn tail).
    pub truncated_bytes: u64,
    /// Why the tail was cut, if it was.
    pub truncation_reason: Option<&'static str>,
    /// A last segment that was being created during the crash and was removed.
    pub removed_segment: Option<String>,
    /// Directory entries that are not segments (left untouched).
    pub ignored_entries: Vec<String>,
    /// Damaged segments, and those before them, that were retired because the caller had every
    /// record in them ([`Journal::open_covered`]).
    pub retired_damaged: Vec<String>,
    /// The durable mark as it was found.
    pub mark: MarkState,
    /// Why this journal runs without a durable mark, if it does.
    pub mark_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Segment {
    first_lsn: Lsn,
    name: String,
    /// The durable part of the file: all of it once sealed, up to the durable LSN while active.
    durable: Mark,
}

/// A segment that was just created: its open file, its tag, its entry, and the running digest to
/// continue.
struct Created<F> {
    file: F,
    tag: SegmentTag,
    segment: Segment,
    running: blake3::Hasher,
}

/// A segment read back by recovery.
struct CheckedSegment<F> {
    file: F,
    bytes: Vec<u8>,
    scan: Scan,
    header: SegmentHeader,
}

/// Whether every record before `next_first` is at or below `covered`.
fn covers(covered: Lsn, next_first: Lsn) -> bool {
    next_first.get() <= covered.get().saturating_add(1)
}

/// Segment file name for a first LSN: 20 digits, so names sort in LSN order.
#[must_use]
pub fn segment_name(first_lsn: Lsn) -> String {
    format!("{:020}{SEGMENT_SUFFIX}", first_lsn.get())
}

fn parse_segment_name(name: &str) -> Option<Lsn> {
    let digits = name.strip_suffix(SEGMENT_SUFFIX)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&v| v > 0).map(Lsn::new)
}

fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Corrupt, msg.into())
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Largest accepted `segment_bytes` option.
pub const MAX_SEGMENT_BYTES: u64 = 1024 * 1024 * 1024;

/// Upper bound of a legitimate segment file: a full segment of the largest allowed size plus one
/// maximal record. Independent of the current option, so lowering `segment_bytes` never makes
/// older, larger segments unreadable.
const MAX_SEGMENT_FILE: u64 =
    MAX_SEGMENT_BYTES + (SEGMENT_HEADER_LEN + RECORD_HEADER_LEN + MAX_PAYLOAD) as u64;

/// Reads a whole segment, refusing (before allocating) a file larger than any legitimate one.
fn read_segment<F: JournalFile>(file: &F, name: &str) -> Result<Vec<u8>> {
    let len = file.len()?;
    if len > MAX_SEGMENT_FILE {
        return Err(corrupt(format!(
            "{name} is {len} bytes; a segment is at most {MAX_SEGMENT_FILE}"
        )));
    }
    file.read_all()
}

/// A dataset's journal over a [`JournalDir`].
pub struct Journal<D: JournalDir> {
    dir: Arc<D>,
    dataset: DatasetId,
    options: JournalOptions,
    segments: Vec<Segment>,
    active: D::File,
    /// Tag of the active segment; `None` when that segment is of a version without one.
    active_tag: Option<SegmentTag>,
    active_len: u64,
    active_records: u64,
    /// Digest of the first `active_len` bytes of the active segment, as written.
    running: blake3::Hasher,
    /// What the sync in flight will make durable.
    syncing: Option<Mark>,
    last_lsn: Lsn,
    durable_lsn: Lsn,
    failed: Option<String>,
    buf: Vec<u8>,
    /// `None` when it could not be written: the journal then works as without one.
    watermark: Option<Watermark<D::File>>,
    /// A failed write of the mark that no caller has been told of yet.
    mark_failure: Option<Error>,
}

impl<D: JournalDir> std::fmt::Debug for Journal<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Journal")
            .field("dataset", &self.dataset)
            .field("segments", &self.segments.len())
            .field("last_lsn", &self.last_lsn)
            .field("durable_lsn", &self.durable_lsn)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

/// Streaming replay returned by [`Journal::replay`].
pub struct Replay<'a, D: JournalDir> {
    journal: &'a Journal<D>,
    from: Lsn,
    segment: usize,
    tag: SegmentTag,
    bytes: Vec<u8>,
    pos: usize,
    expected: Lsn,
    /// Last LSN this segment holds (inclusive).
    end: Lsn,
    /// Highest `known_durable_lsn` observed during replay (monotonicity check, WP-2.1b M-1).
    prev_known_durable: Lsn,
    loaded: bool,
    done: bool,
}

impl<D: JournalDir> std::fmt::Debug for Replay<'_, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replay")
            .field("from", &self.from)
            .field("segment", &self.segment)
            .field("expected", &self.expected)
            .finish_non_exhaustive()
    }
}

impl<D: JournalDir> Replay<'_, D> {
    fn load(&mut self) -> Result<bool> {
        let segments = &self.journal.segments;
        let Some(seg) = segments.get(self.segment) else {
            return Ok(false);
        };
        let bytes = read_segment(&self.journal.dir.open(&seg.name)?, &seg.name)?;
        let header = SegmentHeader::decode(&bytes)?;
        // CJ-7 / R-1.8-7: `open` validated this list; the file is read again later, so a replaced
        // or swapped segment must not be trusted a second time.
        if header.first_lsn != seg.first_lsn || header.dataset != self.journal.dataset {
            return Err(corrupt(format!(
                "{}: header changed since open (first LSN {} dataset {} where {} dataset {} was validated)",
                seg.name, header.first_lsn, header.dataset, seg.first_lsn, self.journal.dataset
            )));
        }
        self.end = match segments.get(self.segment + 1) {
            Some(next) => Lsn::new(next.first_lsn.get().saturating_sub(1)),
            None => self.journal.last_lsn,
        };
        self.bytes = bytes;
        self.pos = header.encoded_len();
        self.tag = header.tag;
        self.expected = header.first_lsn;
        self.loaded = true;
        Ok(true)
    }

    fn step(&mut self) -> Result<Option<Record>> {
        loop {
            if !self.loaded && !self.load()? {
                return Ok(None);
            }
            if self.expected > self.end {
                self.segment += 1;
                self.loaded = false;
                self.bytes = Vec::new();
                continue;
            }
            let name = self
                .journal
                .segments
                .get(self.segment)
                .map_or("segment", |s| s.name.as_str());
            let rest = self.bytes.get(self.pos..).unwrap_or_default();
            let Decoded::Record(r) = decode_record(self.tag, rest) else {
                return Err(corrupt(format!(
                    "{name}: record {} no longer decodes",
                    self.expected
                )));
            };
            if r.lsn != self.expected {
                return Err(corrupt(format!(
                    "{name}: LSN {} where {} was expected",
                    r.lsn, self.expected
                )));
            }
            if r.known_durable < self.prev_known_durable {
                return Err(corrupt(format!(
                    "{name}: record {} regresses known_durable_lsn from {} to {}",
                    r.lsn, self.prev_known_durable, r.known_durable
                )));
            }
            self.prev_known_durable = r.known_durable;
            let record = (r.lsn >= self.from).then(|| Record {
                lsn: r.lsn,
                known_durable: r.known_durable,
                kind: r.kind,
                payload: r.payload.to_vec(),
            });
            self.pos += r.encoded_len();
            self.expected = Lsn::new(self.expected.get().saturating_add(1));
            if record.is_some() {
                return Ok(record);
            }
        }
    }
}

impl<D: JournalDir> Iterator for Replay<'_, D> {
    type Item = Result<Record>;

    fn next(&mut self) -> Option<Result<Record>> {
        if self.done {
            return None;
        }
        match self.step() {
            Ok(Some(r)) => Some(Ok(r)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// Result of scanning one segment's records.
struct Scan {
    records: u64,
    last_lsn: Lsn,
    last_known_durable: Lsn,
    valid_len: usize,
    stop: Option<&'static str>,
}

fn scan(
    bytes: &[u8],
    header: &SegmentHeader,
    name: &str,
    mut prev_known_durable: Lsn,
) -> Result<Scan> {
    let mut pos = header.encoded_len();
    let mut expected = header.first_lsn;
    let mut records = 0u64;
    let mut stop = None;
    while pos < bytes.len() {
        let rest = bytes.get(pos..).unwrap_or_default();
        match decode_record(header.tag, rest) {
            Decoded::Record(r) => {
                if r.lsn != expected {
                    return Err(corrupt(format!(
                        "{name}: record at offset {pos} has LSN {} but {expected} was expected",
                        r.lsn
                    )));
                }
                if r.known_durable < prev_known_durable {
                    return Err(corrupt(format!(
                        "{name}: record {} has known_durable {} below previous {}",
                        r.lsn, r.known_durable, prev_known_durable
                    )));
                }
                prev_known_durable = r.known_durable;
                pos += r.encoded_len();
                records += 1;
                expected = expected
                    .checked_next()
                    .ok_or_else(|| corrupt(format!("{name}: LSN overflow")))?;
            }
            Decoded::Incomplete => {
                stop = Some("incomplete record");
                break;
            }
            Decoded::Invalid(why) => {
                stop = Some(why);
                break;
            }
        }
    }
    Ok(Scan {
        records,
        last_lsn: Lsn::new(expected.get() - 1),
        last_known_durable: prev_known_durable,
        valid_len: pos,
        stop,
    })
}

/// `B-P2-01`: scans past a damaged position in the last segment for any CRC-verified record whose
/// `known_durable_lsn >= corrupt_lsn`. Finding one proves `corrupt_lsn` was already acknowledged
/// durable when a later record was written, so the damage MUST be reported as `Corrupt` rather
/// than silently truncated as a torn unsynced tail.
///
/// Payloads hold bytes that clients chose, so this scan must not take payload bytes for a record:
/// only a record carrying this segment's `tag` counts. Version-2 segments have no tag; the
/// journal leaves such a segment at the first append it can. CRC work is bounded to
/// `2 * segment_len` bytes to avoid quadratic CPU amplification during recovery.
fn has_proven_durable_witness(
    tag: SegmentTag,
    bytes: &[u8],
    corrupt_pos: usize,
    corrupt_lsn: Lsn,
) -> Option<Lsn> {
    let crc_budget = bytes.len().saturating_mul(2);
    let mut crc_spent = 0usize;
    let mut check_at = |at: usize| -> Option<Option<Lsn>> {
        let rest = bytes.get(at..)?;
        let (len, _lsn, _kd) = match witness_candidate(tag, rest, corrupt_lsn) {
            Some(c) => c,
            None => return Some(None),
        };
        let frame_len = RECORD_HEADER_LEN.checked_add(len)?;
        let next_spent = crc_spent.checked_add(frame_len)?;
        if next_spent > crc_budget {
            return None;
        }
        crc_spent = next_spent;
        if let Decoded::Record(r) = decode_record(tag, rest)
            && r.lsn > corrupt_lsn
            && r.known_durable >= corrupt_lsn
        {
            return Some(Some(r.lsn));
        }
        Some(None)
    };

    // Fast path: the damaged record's own payload length may still be intact (e.g., payload bit
    // flip or CRC mismatch), jumping straight to the next record boundary.
    if let Some(len_bytes) = bytes.get(corrupt_pos + 4..corrupt_pos + 8)
        && let Ok(arr) = <[u8; 4]>::try_from(len_bytes)
        && let Ok(len) = usize::try_from(u32::from_be_bytes(arr))
        && len <= MAX_PAYLOAD
        && let Some(next_off) = corrupt_pos
            .checked_add(RECORD_HEADER_LEN)
            .and_then(|o| o.checked_add(len))
        && let Some(Some(witness)) = check_at(next_off)
    {
        return Some(witness);
    }

    // Fallback scan across the remainder of the segment (covers corrupted length fields).
    let limit = bytes.len().checked_sub(RECORD_HEADER_LEN)?;
    for off in (corrupt_pos + 1)..=limit {
        match check_at(off) {
            Some(Some(witness)) => return Some(witness),
            Some(None) => {}
            None => break,
        }
    }
    None
}

impl<D: JournalDir> Journal<D> {
    /// Makes, in the empty directory `dir`, a durable journal without records whose first one will be
    /// `first_lsn`: for a copy of a dataset that has everything before it. [`Self::open`] takes it like
    /// one whose older segments were retired.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for LSN 0; [`ErrorKind::AlreadyExists`] if anything is in the
    /// directory; I/O errors.
    pub fn create_at(dir: &D, dataset: DatasetId, first_lsn: Lsn) -> Result<()> {
        if first_lsn == Lsn::ZERO {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "the first LSN of a journal is at least 1",
            ));
        }
        if let Some(name) = dir.list()?.first() {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("a new journal needs an empty directory, but it has {name}"),
            ));
        }
        Self::create_segment(dir, dataset, first_lsn).map(drop)
    }

    /// Opens (or, in an empty directory, starts) the journal of `dataset`, repairing what a crash
    /// may have left (WP-1.2d).
    ///
    /// `known_durable` is the highest LSN the caller knows was durable (at least the checkpoint
    /// LSN); a log that ends before it is refused instead of silently losing records.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for damage outside a torn tail, LSN gaps, a segment of another
    /// dataset or a log ending before `known_durable`; [`ErrorKind::UnsupportedFormat`] for a
    /// newer format; I/O errors.
    pub fn open(
        dir: D,
        dataset: DatasetId,
        options: JournalOptions,
        known_durable: Lsn,
    ) -> Result<(Self, RecoveryReport)> {
        Self::open_covered(dir, dataset, options, known_durable, Lsn::ZERO)
    }

    /// As [`Self::open`], but damage in segments that hold only records up to `covered` does not
    /// stop it: the caller already has their effects in durable state (WP-2.5b §4.1). Those
    /// segments are retired and reported in [`RecoveryReport::retired_damaged`], but only once
    /// every later segment has verified. The last segment is never skipped, because damage in it
    /// also hides whether newer records follow.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn open_covered(
        dir: D,
        dataset: DatasetId,
        options: JournalOptions,
        known_durable: Lsn,
        covered: Lsn,
    ) -> Result<(Self, RecoveryReport)> {
        let min_segment = to_u64(SEGMENT_HEADER_LEN + RECORD_HEADER_LEN);
        if !(min_segment..=MAX_SEGMENT_BYTES).contains(&options.segment_bytes) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!("segment_bytes must be between {min_segment} and {MAX_SEGMENT_BYTES}"),
            ));
        }
        let mut report = RecoveryReport::default();
        let mut segments = Vec::new();
        for name in dir.list()? {
            match parse_segment_name(&name) {
                // The mark is filled in below, from the bytes that recovery verified.
                Some(first_lsn) => segments.push(Segment {
                    first_lsn,
                    name,
                    durable: Mark {
                        last_lsn: Lsn::ZERO,
                        len: 0,
                        digest: [0; 32],
                    },
                }),
                None if name == MARK_NAME => report.mark = watermark::read(&dir, dataset),
                None => report.ignored_entries.push(name),
            }
        }
        segments.sort_by_key(|s| s.first_lsn);
        // Only a refusal because of the mark has a way out for the owner.
        let mut way_out = "";
        let known_durable = match report.mark {
            MarkState::Read(mark) if mark > known_durable => {
                way_out = "; the disk lost or damaged changes that were confirmed: restore a \
                           backup, or see \"The journal ends too early\" in docs/OPERATIONS.md";
                mark
            }
            _ => known_durable,
        };

        // A last segment whose header never became durable was being created: remove it. Only a
        // damaged header counts; a valid header of a newer format is refused below (INV-9). The file
        // itself goes only once nothing below can refuse, so that a refusal changes nothing.
        if let Some(last) = segments.last() {
            let file = dir.open(&last.name)?;
            if file.len()? <= to_u64(SEGMENT_HEADER_LEN)
                && SegmentHeader::decode(&file.read_all()?)
                    .is_err_and(|e| e.kind() == ErrorKind::Corrupt)
            {
                // A new segment is durable before older ones are retired, so a lone segment that
                // starts above LSN 1 (left by a rotation and retirement) was complete once.
                if segments.len() == 1
                    && (last.first_lsn > Lsn::new(1) || known_durable > Lsn::ZERO)
                {
                    return Err(corrupt(format!(
                        "{}: the header of the only segment is damaged{way_out}",
                        last.name
                    )));
                }
                report.removed_segment = Some(last.name.clone());
                segments.pop();
            }
        }

        if segments.is_empty() {
            if known_durable > Lsn::ZERO {
                return Err(corrupt(format!(
                    "journal is empty but LSN {known_durable} was durable{way_out}"
                )));
            }
            if let Some(name) = &report.removed_segment {
                dir.remove(name)?;
                dir.sync_dir()?;
            }
            let first = Lsn::new(1);
            let created = Self::create_segment(&dir, dataset, first)?;
            report.initialized = true;
            report.segments = 1;
            let watermark = Self::start_mark(&dir, dataset, Lsn::ZERO, &mut report);
            let journal = Self {
                dir: Arc::new(dir),
                dataset,
                options,
                active_len: created.segment.durable.len,
                segments: vec![created.segment],
                active: created.file,
                active_tag: Some(created.tag),
                active_records: 0,
                running: created.running,
                syncing: None,
                last_lsn: Lsn::ZERO,
                durable_lsn: Lsn::ZERO,
                failed: None,
                buf: Vec::new(),
                watermark,
                mark_failure: None,
            };
            return Ok((journal, report));
        }

        let count = segments.len();
        let mut prev_last: Option<Lsn> = None;
        let mut prev_known_durable = Lsn::ZERO;
        let mut tail = None;
        let mut running = blake3::Hasher::new();
        // Segments before this index are damaged, or older than a damaged one, and not needed.
        let mut skip = 0;
        let starts: Vec<Lsn> = segments.iter().map(|s| s.first_lsn).collect();
        for (i, seg) in segments.iter_mut().enumerate() {
            let is_last = i + 1 == count;
            let checked = Self::check_segment(&dir, dataset, seg, prev_known_durable);
            // A gap is a missing segment, so only what comes before this one can be skipped.
            if let Ok(c) = &checked
                && let Some(p) = prev_last
                && p.checked_next() != Some(c.header.first_lsn)
            {
                if starts.get(i).is_none_or(|&first| !covers(covered, first)) {
                    return Err(corrupt(format!(
                        "LSN gap: previous segment ends at {p}, {} starts at {}",
                        seg.name, c.header.first_lsn
                    )));
                }
                skip = i;
            }
            let CheckedSegment {
                file,
                bytes,
                scan: s,
                header,
            } = match checked {
                Ok(c) => c,
                // Damage only: a newer format, for example, is none.
                Err(e)
                    if matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::Io)
                        && starts.get(i + 1).is_some_and(|&next| covers(covered, next)) =>
                {
                    skip = i + 1;
                    prev_last = None;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if !is_last && let Some(why) = s.stop {
                if starts.get(i + 1).is_some_and(|&next| covers(covered, next)) {
                    skip = i + 1;
                    prev_last = None;
                    continue;
                }
                return Err(corrupt(format!(
                    "{}: {why} at offset {} in a sealed segment",
                    seg.name, s.valid_len
                )));
            }
            report.records += s.records;
            prev_last = Some(s.last_lsn);
            prev_known_durable = s.last_known_durable;
            running.reset();
            running.update(bytes.get(..s.valid_len).unwrap_or_default());
            seg.durable = Mark {
                last_lsn: s.last_lsn,
                len: to_u64(s.valid_len),
                digest: *running.finalize().as_bytes(),
            };
            if is_last {
                tail = Some((file, bytes, s, header));
            }
        }
        let Some((mut active, bytes, s, header)) = tail else {
            return Err(corrupt("journal has no active segment"));
        };
        // Refuse before repairing anything: the bytes past the cut stay for investigation.
        if s.last_lsn < known_durable {
            return Err(corrupt(format!(
                "journal ends at LSN {} but LSN {known_durable} was durable{}{way_out}",
                s.last_lsn,
                s.stop
                    .map(|why| format!(" ({why} at offset {})", s.valid_len))
                    .unwrap_or_default()
            )));
        }
        // B-P2-01: if a later CRC-verified record proves the damaged LSN was already durable,
        // refuse without truncating the segment.
        if let Some(why) = s.stop
            && let Some(corrupt_lsn) = s.last_lsn.checked_next()
            && let Some(witness) =
                has_proven_durable_witness(header.tag, &bytes, s.valid_len, corrupt_lsn)
        {
            return Err(corrupt(format!(
                "acknowledged record {corrupt_lsn} is damaged ({why} at offset {}); \
                 later record {witness} proves it was durable (B-P2-01); refusing to truncate",
                s.valid_len
            )));
        }
        if let Some(name) = &report.removed_segment {
            dir.remove(name)?;
            dir.sync_dir()?;
        }
        // Oldest first, so that a crash in between leaves no gap (see `retire_before`).
        for seg in segments.drain(..skip) {
            dir.remove(&seg.name)?;
            dir.sync_dir()?;
            report.retired_damaged.push(seg.name);
        }
        let count = segments.len();
        let len = bytes.len();
        if s.valid_len < len {
            active.truncate(to_u64(s.valid_len))?;
            report.truncated_bytes = to_u64(len - s.valid_len);
            report.truncation_reason = s.stop;
        }
        // What we read may exist only in the page cache: unsynced pages after a process kill, or
        // pages whose writeback failed before the restart (Linux keeps them cached but clean, so a
        // plain fsync would not write them; G2 finding F1). Rewriting the kept bytes marks every
        // page dirty again, then one fsync makes exactly what recovery saw durable.
        let kept = bytes.get(..s.valid_len).unwrap_or_default();
        active.write_at(0, kept)?;
        active.sync_data()?;
        // The segment names may not be durable either (a kill during a roll, F3).
        dir.sync_dir()?;
        report.segments = segments.len();
        let mut active_tag = (!header.is_untagged()).then_some(header.tag);
        let mut active_len = to_u64(s.valid_len);
        // An empty segment without a tag is created again with one. It holds no record, so a crash
        // in between loses nothing: the journal then ends with the previous segment, or is new.
        // Without a previous segment its first LSN would be lost; such a segment takes one record
        // and is then left.
        if active_tag.is_none() && s.records == 0 && (count > 1 || header.first_lsn == Lsn::new(1))
        {
            dir.remove(&segment_name(header.first_lsn))?;
            dir.sync_dir()?;
            let created = Self::create_segment(&dir, dataset, header.first_lsn)?;
            active = created.file;
            active_tag = Some(created.tag);
            active_len = created.segment.durable.len;
            // The digest too: the header has other bytes now.
            running = created.running;
            if let Some(last) = segments.last_mut() {
                *last = created.segment;
            }
        }
        // Only now is everything up to the last LSN durable again.
        let watermark = Self::start_mark(&dir, dataset, s.last_lsn, &mut report);
        let journal = Self {
            dir: Arc::new(dir),
            dataset,
            options,
            segments,
            active,
            active_tag,
            active_len,
            active_records: s.records,
            running,
            syncing: None,
            last_lsn: s.last_lsn,
            durable_lsn: s.last_lsn,
            failed: None,
            buf: Vec::new(),
            watermark,
            mark_failure: None,
        };
        Ok((journal, report))
    }

    /// Starts the durable mark at `lsn`. The journal is as safe as before without one, so a failure
    /// is only reported.
    fn start_mark(
        dir: &D,
        dataset: DatasetId,
        lsn: Lsn,
        report: &mut RecoveryReport,
    ) -> Option<Watermark<D::File>> {
        Watermark::start(dir, dataset, lsn)
            .map_err(|e| report.mark_error = Some(e.to_string()))
            .ok()
    }

    /// Writes the durable LSN to the mark. After a failure the mark keeps an older LSN, which is
    /// still true, and is not written any more.
    fn raise_mark(&mut self) {
        let lsn = self.durable_lsn;
        if let Some(w) = &mut self.watermark
            && let Err(e) = w.raise(lsn)
        {
            self.watermark = None;
            self.mark_failure = Some(e);
        }
    }

    /// Whether the journal keeps a durable mark.
    #[must_use]
    pub const fn has_mark(&self) -> bool {
        self.watermark.is_some()
    }

    /// The mark's LSN and what to sync, outside the caller's lock, to make it durable; `None` when
    /// it is durable already or there is no mark.
    pub(crate) fn begin_mark_sync(&mut self) -> Result<Option<(Lsn, Box<dyn SyncHandle>)>> {
        self.check_failed()?;
        if let Some(e) = self.mark_failure.take() {
            return Err(e);
        }
        let Some(w) = &self.watermark else {
            return Ok(None);
        };
        w.begin_sync().inspect_err(|_| self.watermark = None)
    }

    /// Completes a sync started with [`Journal::begin_mark_sync`]. A failed one ends the mark: the
    /// kernel may have dropped the write, and a later sync would not say so.
    pub(crate) fn finish_mark_sync(&mut self, lsn: Lsn, result: Result<()>) -> Result<()> {
        match result {
            Ok(()) => {
                if let Some(w) = &mut self.watermark {
                    w.finish_sync(lsn);
                }
                Ok(())
            }
            Err(e) => {
                self.watermark = None;
                Err(e)
            }
        }
    }

    /// Reads a segment and checks its header and records on their own.
    fn check_segment(
        dir: &D,
        dataset: DatasetId,
        seg: &Segment,
        prev_known_durable: Lsn,
    ) -> Result<CheckedSegment<D::File>> {
        let file = dir.open(&seg.name)?;
        let bytes = read_segment(&file, &seg.name)?;
        let header = SegmentHeader::decode(&bytes)
            .map_err(|e| Error::new(e.kind(), format!("{}: {}", seg.name, e.message())))?;
        if header.dataset != dataset {
            return Err(corrupt(format!(
                "{} belongs to dataset {}, not {dataset}",
                seg.name, header.dataset
            )));
        }
        if header.first_lsn != seg.first_lsn {
            return Err(corrupt(format!(
                "{} header says first LSN {}",
                seg.name, header.first_lsn
            )));
        }
        let scan = scan(&bytes, &header, &seg.name, prev_known_durable)?;
        Ok(CheckedSegment {
            file,
            bytes,
            scan,
            header,
        })
    }

    fn create_segment(dir: &D, dataset: DatasetId, first_lsn: Lsn) -> Result<Created<D::File>> {
        let name = segment_name(first_lsn);
        let tag = SegmentTag::random(&mut OsRng)?;
        let header = SegmentHeader::new(dataset, first_lsn, tag).encode();
        let mut file = dir.create_new(&name)?;
        file.write_at(0, &header)?;
        file.sync_data()?;
        dir.sync_dir()?;
        // The digest covers the very bytes that were written.
        let mut running = blake3::Hasher::new();
        running.update(&header);
        let segment = Segment {
            first_lsn,
            name,
            durable: Mark {
                last_lsn: Lsn::new(first_lsn.get().saturating_sub(1)),
                len: to_u64(header.len()),
                digest: *running.finalize().as_bytes(),
            },
        };
        Ok(Created {
            file,
            tag,
            segment,
            running,
        })
    }

    /// The dataset this journal belongs to.
    #[must_use]
    pub const fn dataset(&self) -> DatasetId {
        self.dataset
    }

    /// LSN of the last appended record (`Lsn::ZERO` when empty).
    #[must_use]
    pub const fn last_lsn(&self) -> Lsn {
        self.last_lsn
    }

    /// Highest LSN known to be durable.
    #[must_use]
    pub const fn durable_lsn(&self) -> Lsn {
        self.durable_lsn
    }

    /// LSN of the oldest record still kept (after retirement).
    #[must_use]
    pub fn first_lsn(&self) -> Lsn {
        self.segments.first().map_or(Lsn::new(1), |s| s.first_lsn)
    }

    /// Number of segment files.
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// The error every call returns after a failure (INV-2).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] once the journal has failed.
    pub fn check_failed(&self) -> Result<()> {
        match &self.failed {
            None => Ok(()),
            Some(why) => Err(Error::new(
                ErrorKind::ReadOnly,
                format!("journal is read-only after an earlier failure ({why}); reopen to recover"),
            )),
        }
    }

    /// Marks the journal failed after a panic unwound through code that held or was about to
    /// publish its state (R-1.8-7): nothing can be assumed about what was written.
    pub(crate) fn fail_after_panic(&mut self, what: &str) {
        let _ = self.fail(Error::new(ErrorKind::Io, format!("panic in {what}")));
    }

    fn fail(&mut self, e: Error) -> Error {
        let why = e.to_string();
        self.failed = Some(why.clone());
        Error::new(
            ErrorKind::ReadOnly,
            format!("journal failed and is now read-only: {why}"),
        )
        .with_source(e)
    }

    /// Writes one record. With [`Durability::LocalDurable`] it returns only after an fsync covered
    /// it; with [`Durability::Volatile`] it returns at once.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unsupported`] for replicated or remote durability (WP-1.2 ruling 7);
    /// [`ErrorKind::InvalidArgument`] for kind 0 or an oversized payload; [`ErrorKind::ReadOnly`]
    /// after any failure.
    pub fn append(&mut self, kind: u16, payload: &[u8], durability: Durability) -> Result<Lsn> {
        let lsn = self.append_unsynced(kind, payload, durability)?;
        if durability == Durability::LocalDurable {
            self.sync()?;
        }
        Ok(lsn)
    }

    /// As [`Journal::append`], for a payload that was built for one position in the log: writes
    /// nothing unless `lsn` is the LSN the record will get.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `lsn` is not the next LSN; otherwise as
    /// [`Journal::append`].
    pub fn append_at(
        &mut self,
        lsn: Lsn,
        kind: u16,
        payload: &[u8],
        durability: Durability,
    ) -> Result<Lsn> {
        self.check_next_lsn(lsn)?;
        self.append(kind, payload, durability)
    }

    /// The LSN the next appended record gets.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NoSpace`] when the LSN space is exhausted.
    pub fn next_lsn(&self) -> Result<Lsn> {
        self.last_lsn
            .checked_next()
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "LSN space exhausted"))
    }

    pub(crate) fn check_next_lsn(&self, expected: Lsn) -> Result<()> {
        self.check_failed()?;
        let next = self.next_lsn()?;
        if next != expected {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!("record was built for LSN {expected} but the next LSN is {next}"),
            ));
        }
        Ok(())
    }

    /// Writes a record without syncing; the caller syncs (group commit).
    pub(crate) fn append_unsynced(
        &mut self,
        kind: u16,
        payload: &[u8],
        durability: Durability,
    ) -> Result<Lsn> {
        self.check_failed()?;
        match durability {
            Durability::Volatile | Durability::LocalDurable => {}
            Durability::ReplicatedDurable | Durability::RemoteDurable => {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!("durability class {durability} is not available yet"),
                ));
            }
        }
        if kind == 0 || payload.len() > MAX_PAYLOAD {
            let mut scratch = Vec::new();
            encode_record(
                SegmentTag::NONE,
                Lsn::new(1),
                Lsn::ZERO,
                kind,
                payload,
                &mut scratch,
            )?;
        }
        let lsn = self.next_lsn()?;
        let len = to_u64(RECORD_HEADER_LEN + payload.len());
        if self.would_roll(payload.len()) {
            self.roll(lsn)?;
        }
        let mut buf = std::mem::take(&mut self.buf);
        buf.clear();
        let tag = self.active_tag.unwrap_or(SegmentTag::NONE);
        encode_record(tag, lsn, self.durable_lsn, kind, payload, &mut buf)?;
        let written = self.active.write_at(self.active_len, &buf);
        self.buf = buf;
        if let Err(e) = written {
            return Err(self.fail(e));
        }
        self.running.update(&self.buf);
        self.active_len += len;
        self.active_records += 1;
        self.last_lsn = lsn;
        Ok(lsn)
    }

    /// Whether appending a payload of `payload_len` bytes would roll to a new segment. A segment
    /// of a version without a tag is left as soon as it holds a record.
    pub(crate) fn would_roll(&self, payload_len: usize) -> bool {
        let len = to_u64(RECORD_HEADER_LEN + payload_len);
        self.active_records > 0
            && (self.active_tag.is_none()
                || self.active_len.saturating_add(len) > self.options.segment_bytes)
    }

    /// Length and digest of everything written to the active segment.
    fn written_mark(&self) -> Mark {
        Mark {
            last_lsn: self.last_lsn,
            len: self.active_len,
            digest: *self.running.finalize().as_bytes(),
        }
    }

    /// Seals the active segment and starts a new one, without records, so that
    /// [`Journal::retire_before`] can remove the old one once a checkpoint covers it. Returns
    /// `false`, doing nothing, when the active segment holds no record.
    ///
    /// Crash safe at every point by the rules of a roll: the old segment is synced before the new
    /// name exists, and recovery either removes a new segment whose header is not complete or
    /// continues in it. A segment without records is a valid journal that ends at the LSN before
    /// the segment's first one. Every record is durable when this returns `Ok(true)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] after this or an earlier failure (INV-2); [`ErrorKind::NoSpace`]
    /// when the LSN space is exhausted.
    pub fn rotate(&mut self) -> Result<bool> {
        self.check_failed()?;
        if self.active_records == 0 {
            return Ok(false);
        }
        let first = self
            .last_lsn
            .checked_next()
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "LSN space exhausted"))?;
        self.roll(first)?;
        Ok(true)
    }

    /// Seals the active segment and starts a new one whose first record is `first`.
    fn roll(&mut self, first: Lsn) -> Result<()> {
        if let Err(e) = self.active.sync_data() {
            return Err(self.fail(e));
        }
        self.durable_lsn = self.last_lsn;
        self.syncing = None;
        let sealed = self.written_mark();
        if let Some(active) = self.segments.last_mut() {
            active.durable = sealed;
        }
        match Self::create_segment(&self.dir, self.dataset, first) {
            Ok(created) => {
                self.active = created.file;
                self.active_len = created.segment.durable.len;
                self.active_tag = Some(created.tag);
                self.active_records = 0;
                self.running = created.running;
                self.segments.push(created.segment);
                self.raise_mark();
                Ok(())
            }
            Err(e) => Err(self.fail(e)),
        }
    }

    /// Starts a new segment if the active one holds records, so that [`Journal::retire_before`]
    /// can free all of them: on a small file system one segment may be most of the space.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] if this or an earlier operation failed; [`ErrorKind::NoSpace`] if
    /// the LSN space is exhausted.
    pub fn start_segment(&mut self) -> Result<()> {
        self.check_failed()?;
        if self.active_records == 0 {
            return Ok(());
        }
        let next = self
            .last_lsn
            .checked_next()
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "LSN space exhausted"))?;
        self.roll(next)
    }

    /// Bytes in the active segment.
    #[must_use]
    pub const fn active_bytes(&self) -> u64 {
        self.active_len
    }

    /// Room on the host file system of the journal; see [`JournalDir::host_room`].
    ///
    /// # Errors
    ///
    /// I/O errors.
    pub fn host_room(&self) -> Result<Option<HostRoom>> {
        self.dir.host_room()
    }

    /// Makes every appended record durable and returns the durable LSN.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] if this or an earlier fsync failed.
    pub fn sync(&mut self) -> Result<Lsn> {
        if let Some((target, handle)) = self.begin_sync()? {
            let result = handle.sync_data();
            self.finish_sync(target, result)?;
        }
        Ok(self.durable_lsn)
    }

    /// Starts a sync outside the caller's lock: returns the LSN it will cover and the handle, or
    /// `None` when everything is already durable.
    pub(crate) fn begin_sync(&mut self) -> Result<Option<(Lsn, Box<dyn SyncHandle>)>> {
        self.check_failed()?;
        if self.durable_lsn >= self.last_lsn {
            return Ok(None);
        }
        match self.active.sync_handle() {
            Ok(h) => {
                self.syncing = Some(self.written_mark());
                Ok(Some((self.last_lsn, h)))
            }
            Err(e) => Err(self.fail(e)),
        }
    }

    /// Completes a sync started with [`Journal::begin_sync`].
    pub(crate) fn finish_sync(&mut self, target: Lsn, result: Result<()>) -> Result<()> {
        let mark = self.syncing.take();
        match result {
            Ok(()) => {
                self.check_failed()?;
                if target > self.durable_lsn {
                    self.durable_lsn = target;
                    if let (Some(mark), Some(active)) = (mark, self.segments.last_mut()) {
                        active.durable = mark;
                    }
                    self.raise_mark();
                }
                Ok(())
            }
            Err(e) => Err(self.fail(e)),
        }
    }

    /// Starts a scrub of every live segment up to the durable LSN. It captures names, lengths and
    /// digests and does no I/O; [`Journal::scrub_step`] does the reading. It also works on a
    /// failed journal, whose recorded state still ends at the last successful sync.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] after a purge: there is nothing to scrub.
    pub fn begin_scrub(&self) -> Result<JournalScrub<D>> {
        if self.segments.is_empty() {
            self.check_failed()?;
        }
        let active = self.segments.len().saturating_sub(1);
        let targets = self
            .segments
            .iter()
            .enumerate()
            .map(|(i, s)| Target {
                name: s.name.clone(),
                first_lsn: s.first_lsn,
                sealed: i < active,
                mark: s.durable.clone(),
            })
            .collect();
        Ok(JournalScrub::new(
            Arc::clone(&self.dir),
            self.dataset,
            self.durable_lsn,
            targets,
        ))
    }

    /// Whether the segment that starts at `first_lsn` is still part of the journal.
    pub(crate) fn is_live(&self, first_lsn: Lsn) -> bool {
        self.segments.iter().any(|s| s.first_lsn == first_lsn)
    }

    /// Reads and checks at most `max_bytes` more of a scrub of this journal (at most
    /// [`crate::scrub::MAX_STEP_BYTES`]).
    ///
    /// # Errors
    ///
    /// None today; what is found, unreadable segments included, goes into the report.
    pub fn scrub_step(
        &self,
        scrub: &mut JournalScrub<D>,
        max_bytes: usize,
    ) -> Result<ScrubProgress> {
        scrub.step(max_bytes, |first_lsn| Ok(self.is_live(first_lsn)))
    }

    /// A whole scrub in one call.
    ///
    /// # Errors
    ///
    /// As [`Journal::begin_scrub`].
    pub fn scrub(&self) -> Result<ScrubReport> {
        let mut scrub = self.begin_scrub()?;
        while self.scrub_step(&mut scrub, usize::MAX)? == ScrubProgress::More {}
        Ok(scrub.into_report())
    }

    /// Streams the records from `from` (inclusive) to the last appended record, in LSN order,
    /// holding at most one segment in memory (WP-1.2e). `Lsn::ZERO` means "from the start".
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `from` is before the oldest kept record (it was retired).
    /// The iterator yields [`ErrorKind::Corrupt`] if a segment no longer decodes, or I/O errors,
    /// and then ends.
    pub fn replay(&self, from: Lsn) -> Result<Replay<'_, D>> {
        let from = if from == Lsn::ZERO { Lsn::new(1) } else { from };
        if from < self.first_lsn() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!(
                    "records before LSN {} were retired; cannot replay from {from}",
                    self.first_lsn()
                ),
            ));
        }
        // First segment that can hold `from`: the last one whose first LSN is <= from.
        let start = self
            .segments
            .iter()
            .rposition(|s| s.first_lsn <= from)
            .unwrap_or(0);
        Ok(Replay {
            journal: self,
            from,
            segment: start,
            tag: SegmentTag::NONE,
            bytes: Vec::new(),
            pos: 0,
            expected: Lsn::ZERO,
            end: Lsn::ZERO,
            prev_known_durable: Lsn::ZERO,
            loaded: false,
            done: false,
        })
    }

    /// [`Journal::replay`] collected into a vector (for small logs and tests).
    ///
    /// # Errors
    ///
    /// As [`Journal::replay`] and its iterator.
    pub fn replay_all(&self, from: Lsn) -> Result<Vec<Record>> {
        self.replay(from)?.collect()
    }

    /// Deletes whole segments whose records are all below `lsn` (exclusive bound). The active
    /// segment is never deleted ([`Journal::rotate`] makes it non-active). Returns how many
    /// segments were removed (WP-1.2e).
    ///
    /// Checkpoint convention: a checkpoint `C` means every record up to and including `C` is
    /// applied to the metadata engine. After persisting `C`, call `retire_before(C + 1)`; on the
    /// next start call [`Journal::open`] with `known_durable >= C` and replay from `C + 1`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `lsn` is beyond the durable log;
    /// [`ErrorKind::ReadOnly`] after a failure; I/O errors.
    pub fn retire_before(&mut self, lsn: Lsn) -> Result<usize> {
        self.check_failed()?;
        if lsn.get() > self.durable_lsn.get().saturating_add(1) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!(
                    "cannot retire up to {lsn}: only {} is durable",
                    self.durable_lsn
                ),
            ));
        }
        // Oldest first, one durable removal at a time: a crash can then only bring back the oldest
        // removed segments, which are still contiguous with the rest (never a gap). A segment
        // leaves the in-memory list only after its file is gone; if removing it fails, nothing
        // newer is removed (that would open an LSN gap behind it).
        let mut removed = 0;
        while self.segments.len() > 1
            && self
                .segments
                .get(1)
                .is_some_and(|next| next.first_lsn <= lsn)
        {
            let Some(oldest) = self.segments.first() else {
                break;
            };
            self.dir.remove(&oldest.name)?;
            self.segments.remove(0);
            // If this directory fsync fails, whether the removal is durable is unknown; another
            // removal could then persist without it and open an LSN gap at the front. So a failed
            // directory fsync is sticky like any other (G2 finding F4).
            if let Err(e) = self.dir.sync_dir() {
                return Err(self.fail(e));
            }
            removed += 1;
        }
        Ok(removed)
    }

    /// Removes the durable mark, then every segment, and fsyncs the directory (`WP-2.2b` dataset
    /// purge). Other files stay. Fails the journal handle so no further appends can happen
    /// afterwards. Returns how many segments were removed.
    ///
    /// # Errors
    ///
    /// I/O errors removing entries or syncing the directory.
    pub fn purge_all_segments(&mut self) -> Result<usize> {
        let names = self.dir.list()?;
        // The mark first and durably: left alone it would claim records that are gone.
        self.watermark = None;
        if names.iter().any(|n| n == MARK_NAME)
            && let Err(e) = self
                .dir
                .remove(MARK_NAME)
                .and_then(|()| self.dir.sync_dir())
        {
            return Err(self.fail(e));
        }
        let mut removed = 0usize;
        for name in names.iter().filter(|n| parse_segment_name(n).is_some()) {
            if let Err(e) = self.dir.remove(name) {
                return Err(self.fail(e));
            }
            removed += 1;
        }
        if let Err(e) = self.dir.sync_dir() {
            return Err(self.fail(e));
        }
        self.segments.clear();
        self.failed = Some("dataset purged".into());
        Ok(removed)
    }
}

#[cfg(all(test, feature = "test-util"))]
mod purge_tests {
    use super::*;
    use crate::sim::SimDir;
    use nerofs_core::durability::Durability;
    use nerofs_core::id::DatasetId;

    #[test]
    fn purge_all_segments_clears_dir_and_prevents_further_appends() {
        let dir = SimDir::new();
        let ds = DatasetId::from_bytes([0x33; 16]);
        let mut j = Journal::open(dir.clone(), ds, JournalOptions::default(), Lsn::ZERO)
            .unwrap()
            .0;
        j.append(1, b"hello", Durability::LocalDurable).unwrap();
        dir.put_durable("notes.txt", b"not ours".to_vec()).unwrap();
        assert_eq!(j.purge_all_segments().unwrap(), 1);
        assert_eq!(dir.list().unwrap(), ["notes.txt"]);
        assert_eq!(
            j.append(1, b"after", Durability::Volatile)
                .unwrap_err()
                .kind(),
            ErrorKind::ReadOnly
        );
    }
}
