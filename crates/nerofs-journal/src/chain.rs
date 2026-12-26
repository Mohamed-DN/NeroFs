// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! An append-only log whose parts carry the hash of what was before: the file format under the
//! record of who changed what (`plan/phase-3/WP-3-AUDIT.md`). What an event holds is not known here.
//!
//! - A segment is a header and frames. A frame is what one sync made durable: some events, and the
//!   hash of the frame before it with its own bytes. A header takes the place of a frame in the
//!   chain, and says where in the segment before it the chain goes on.
//! - Nothing that was written is ever changed or cut off, except by [`ChainLog::retire`], which removes whole
//!   segments. Every start and every failed write begin a new segment. Its header names the last good hash and how
//!   many bytes behind it could not be read: a frame that was being written, or a damaged one. The two look the
//!   same, so those bytes stay.
//! - The hash finds damage, and edits by somebody who cannot write everything anew. It has no key.
//! - Each segment has random bytes that go into the hash of its frames. So nobody can have text recorded that a reader
//!   behind damage takes for a frame.
//! - A log has random bytes as its name, in every header. A dataset that begins a log anew, after a restore or on another
//!   machine, begins at the same numbers; the name tells the two apart.
//! - A number never stands for two events that were both reported as written: behind a segment without a readable header
//!   the numbers go on with a gap.

use std::ops::Range;

use nerofs_core::crypto::envelope::UnkeyedHasher;
use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::DatasetId;
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};

use crate::dir::{JournalDir, JournalFile};

/// The first bytes of a segment.
pub const CHAIN_MAGIC: [u8; 8] = *b"NFAUDIT1";
/// End of a segment's file name.
pub const CHAIN_SUFFIX: &str = ".nfal";
/// Bytes of a segment header.
pub const HEADER_LEN: usize = HEADER_WITH_PREVIOUS + HASH;
/// Most bytes of a frame.
pub const MAX_FRAME: usize = 1 << 20;
/// Most bytes of one event.
pub const MAX_EVENT: usize = 64 * 1024;
/// Most bytes of a segment. A reader looks at no more.
pub const MAX_SEGMENT: usize = 64 << 20;

const HASH: usize = 32;
const SALT: usize = 16;
const LOG: usize = 16;
const HEADER_BODY: usize = 8 + FormatStamp::ENCODED_LEN + 16 + LOG + 8 * 6 + SALT;
const HEADER_WITH_PREVIOUS: usize = HEADER_BODY + HASH;
/// Length, number of the first event, number of events.
const FRAME_HEAD: usize = 4 + 8 + 4;
/// The smallest frame: one event without a byte.
const MIN_FRAME: usize = FRAME_HEAD + 4 + HASH;
/// So many places are tried for a good frame behind damage. More would let a made-up file cost hours.
const MOST_TRIES: usize = 4096;
/// A frame behind damage is believed if its number is at most so much higher.
const FURTHEST: u64 = 1 << 32;

/// Versions of the format that this program reads. The magic, the size of the header and the place of its hash stay the
/// same in all of them: the hash is looked at first.
pub const CHAIN_SUPPORT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// A place in the chain: the hash of everything up to it.
pub type ChainHash = [u8; HASH];

/// The random bytes of a segment.
pub type Salt = [u8; SALT];

/// The name of a log: random bytes, drawn when it begins.
pub type LogId = [u8; LOG];

/// Where a chain has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// The log.
    pub log: LogId,
    /// The number of the next event. The first event is 1.
    pub next_event: u64,
    /// The hash up to there.
    pub hash: ChainHash,
}

/// The end of the segment before, as a header names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Previous {
    /// Its number, 0 if there was none.
    pub segment: u64,
    /// So many of its bytes belong to the chain.
    pub len: u64,
    /// So many bytes lie behind them that were not taken for written.
    pub unread: u64,
    /// The hash there.
    pub hash: ChainHash,
}

impl Previous {
    /// The start of a chain.
    pub const NONE: Self = Self {
        segment: 0,
        len: 0,
        unread: 0,
        hash: [0; HASH],
    };
}

/// The start of a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainHeader {
    /// The dataset whose record this is.
    pub dataset: DatasetId,
    /// The log. The first segment draws it, the others have the same.
    pub log: LogId,
    /// Which of the records of the dataset. The user of the log gives the numbers a meaning.
    pub stream: u64,
    /// The number of this segment.
    pub segment: u64,
    /// The number of its first event.
    pub first_event: u64,
    /// Where the chain comes from.
    pub previous: Previous,
    /// Goes into the hash of every frame.
    pub salt: Salt,
}

fn corrupt(what: &'static str) -> Error {
    Error::new(ErrorKind::Corrupt, what)
}

fn header_hash(bytes: &[u8], previous: &ChainHash) -> ChainHash {
    let mut h = UnkeyedHasher::new();
    h.update(b"nerofs-audit-segment-v1");
    h.update(previous);
    h.update(bytes);
    h.finalize()
}

fn frame_hash(salt: &Salt, before: &ChainHash, bytes: &[u8]) -> ChainHash {
    let mut h = UnkeyedHasher::new();
    h.update(b"nerofs-audit-frame-v1");
    h.update(salt);
    h.update(before);
    h.update(bytes);
    h.finalize()
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    array(bytes, at).map(u32::from_be_bytes)
}

fn be_u64(bytes: &[u8], at: usize) -> Option<u64> {
    array(bytes, at).map(u64::from_be_bytes)
}

fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl ChainHeader {
    /// The bytes of the header, and the hash at its end.
    #[must_use]
    pub fn encode(&self) -> (Vec<u8>, ChainHash) {
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend_from_slice(&CHAIN_MAGIC);
        out.extend_from_slice(&FormatStamp::current(CHAIN_SUPPORT).encode());
        out.extend_from_slice(&self.dataset.to_bytes());
        out.extend_from_slice(&self.log);
        for n in [
            self.stream,
            self.segment,
            self.first_event,
            self.previous.segment,
            self.previous.len,
            self.previous.unread,
        ] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&self.salt);
        let hash = header_hash(&out, &self.previous.hash);
        out.extend_from_slice(&self.previous.hash);
        out.extend_from_slice(&hash);
        (out, hash)
    }

    /// Reads a header.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`], or [`ErrorKind::UnsupportedFormat`] for a segment of a newer program.
    pub fn decode(bytes: &[u8]) -> Result<(Self, ChainHash)> {
        let short = || corrupt("the header of a segment is not whole");
        if array(bytes, 0) != Some(CHAIN_MAGIC) {
            return Err(corrupt("this is no segment of a record"));
        }
        let body = bytes.get(..HEADER_BODY).ok_or_else(short)?;
        let previous = array(bytes, HEADER_BODY).ok_or_else(short)?;
        let stored: ChainHash = array(bytes, HEADER_WITH_PREVIOUS).ok_or_else(short)?;
        if header_hash(body, &previous) != stored {
            return Err(corrupt("the header of a segment is damaged"));
        }
        // Only now: a flipped bit in the stamp is damage, and no newer program.
        let stamp = body
            .get(8..8 + FormatStamp::ENCODED_LEN)
            .ok_or_else(short)?;
        FormatStamp::decode(stamp)?.check(CHAIN_SUPPORT)?;
        let at = 8 + FormatStamp::ENCODED_LEN;
        let number = |i: usize| be_u64(body, at + 16 + LOG + 8 * i).ok_or_else(short);
        let header = Self {
            dataset: DatasetId::from_bytes(array(body, at).ok_or_else(short)?),
            log: array(body, at + 16).ok_or_else(short)?,
            stream: number(0)?,
            segment: number(1)?,
            first_event: number(2)?,
            previous: Previous {
                segment: number(3)?,
                len: number(4)?,
                unread: number(5)?,
                hash: previous,
            },
            salt: array(body, HEADER_BODY - SALT).ok_or_else(short)?,
        };
        if header.segment == 0 || header.first_event == 0 {
            return Err(corrupt("the header of a segment has a number 0"));
        }
        Ok((header, stored))
    }
}

/// A frame with `events`, the first of which has the number `first`, and the hash at its end. `salt` is that of its
/// segment.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] without events, or if they are too large.
pub fn encode_frame(
    salt: &Salt,
    before: &ChainHash,
    first: u64,
    events: &[Vec<u8>],
) -> Result<(Vec<u8>, ChainHash)> {
    let too_large = || {
        Error::new(
            ErrorKind::InvalidArgument,
            "a frame does not hold these events",
        )
    };
    let len = frame_len(events.iter().map(Vec::len));
    if events.is_empty() || len > MAX_FRAME || events.iter().any(|e| e.len() > MAX_EVENT) {
        return Err(too_large());
    }
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&u32::try_from(len).map_err(|_| too_large())?.to_be_bytes());
    out.extend_from_slice(&first.to_be_bytes());
    let count = u32::try_from(events.len()).map_err(|_| too_large())?;
    out.extend_from_slice(&count.to_be_bytes());
    for e in events {
        let n = u32::try_from(e.len()).map_err(|_| too_large())?;
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(e);
    }
    let hash = frame_hash(salt, before, &out);
    out.extend_from_slice(&hash);
    Ok((out, hash))
}

/// The size of a frame with events of these sizes.
#[must_use]
pub fn frame_len(events: impl IntoIterator<Item = usize>) -> usize {
    events.into_iter().fold(FRAME_HEAD + HASH, |sum, n| {
        sum.saturating_add(4).saturating_add(n)
    })
}

/// A good frame of a segment that was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The number of its first event.
    pub first_event: u64,
    /// Its events, as places in the segment.
    pub events: Vec<Range<usize>>,
    /// Where it lies in the segment.
    pub bytes: Range<usize>,
    /// The hash at its end.
    pub hash: ChainHash,
}

impl Frame {
    /// The number of the event after its last one.
    #[must_use]
    pub fn next_event(&self) -> u64 {
        self.first_event.saturating_add(wide(self.events.len()))
    }

    /// Reads the frame at `at` if it is whole and follows `before`.
    fn read(bytes: &[u8], at: usize, salt: &Salt, before: &ChainHash) -> Option<Self> {
        let len = usize::try_from(be_u32(bytes, at)?).ok()?;
        if !(MIN_FRAME..=MAX_FRAME).contains(&len) {
            return None;
        }
        let end = at.checked_add(len)?;
        let body = bytes.get(at..end - HASH)?;
        let hash = array(bytes, end - HASH)?;
        if frame_hash(salt, before, body) != hash {
            return None;
        }
        let first_event = be_u64(bytes, at + 4)?;
        let count = usize::try_from(be_u32(bytes, at + 12)?).ok()?;
        // Each has a length of its own, so a frame cannot ask for more room than it has bytes.
        let mut events = Vec::with_capacity(count.min(len / 4));
        let mut next = at + FRAME_HEAD;
        for _ in 0..count {
            let n = usize::try_from(be_u32(bytes, next)?).ok()?;
            let start = next + 4;
            next = start.checked_add(n)?;
            if n > MAX_EVENT || next > end - HASH {
                return None;
            }
            events.push(start..next);
        }
        (next == end - HASH && !events.is_empty()).then_some(Self {
            first_event,
            events,
            bytes: at..end,
            hash,
        })
    }
}

/// What a segment holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// Its header.
    pub header: ChainHeader,
    /// The hash at the end of the header.
    pub header_hash: ChainHash,
    /// Its good frames.
    pub frames: Vec<Frame>,
    /// Damaged places with good frames behind them. No power cut leaves that.
    pub damaged: Vec<Range<usize>>,
    /// What is behind the last good frame: a frame that was being written, or damage at the end.
    pub rest: Range<usize>,
}

impl Segment {
    /// Reads a segment. Damage behind the header is no error.
    ///
    /// # Errors
    ///
    /// As [`ChainHeader::decode`].
    pub fn read(bytes: &[u8]) -> Result<Self> {
        let (header, header_hash) = ChainHeader::decode(bytes)?;
        let mut out = Self {
            header,
            header_hash,
            frames: Vec::new(),
            damaged: Vec::new(),
            rest: bytes.len()..bytes.len(),
        };
        let mut head = Head {
            log: header.log,
            next_event: header.first_event,
            hash: header_hash,
        };
        let mut at = HEADER_LEN;
        while at < bytes.len() {
            let good = Frame::read(bytes, at, &header.salt, &head.hash)
                .filter(|f| f.first_event == head.next_event)
                .or_else(|| {
                    let next = Self::after_damage(bytes, at, &header.salt, head.next_event)?;
                    out.damaged.push(at..next.bytes.start);
                    Some(next)
                });
            let Some(frame) = good else {
                out.rest = at..bytes.len();
                break;
            };
            at = frame.bytes.end;
            head = Head {
                log: header.log,
                next_event: frame.next_event(),
                hash: frame.hash,
            };
            out.frames.push(frame);
        }
        Ok(out)
    }

    /// The bytes of the events in the last good frame; `bytes` are those of the segment.
    fn last_events(&self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let events = self.frames.last().into_iter().flat_map(|f| &f.events);
        events
            .filter_map(|e| bytes.get(e.clone()))
            .map(<[u8]>::to_vec)
            .collect()
    }

    /// The first good frame behind `from`. The hash that it follows lies just before it.
    fn after_damage(bytes: &[u8], from: usize, salt: &Salt, expected: u64) -> Option<Frame> {
        let last = bytes.len().checked_sub(MIN_FRAME)?;
        (from + HASH..=last)
            .filter(|&at| {
                be_u64(bytes, at + 4).is_some_and(|n| n >= expected && n - expected < FURTHEST)
                    && be_u32(bytes, at).is_some_and(|n| {
                        usize::try_from(n).is_ok_and(|n| (MIN_FRAME..=MAX_FRAME).contains(&n))
                    })
            })
            .take(MOST_TRIES)
            .find_map(|at| Frame::read(bytes, at, salt, &array(bytes, at - HASH)?))
    }

    /// Where its last good frame ends, or its header.
    #[must_use]
    pub fn head(&self) -> Head {
        self.frames.last().map_or(
            Head {
                log: self.header.log,
                next_event: self.header.first_event,
                hash: self.header_hash,
            },
            |f| Head {
                log: self.header.log,
                next_event: f.next_event(),
                hash: f.hash,
            },
        )
    }

    fn len(&self) -> usize {
        self.frames.last().map_or(HEADER_LEN, |f| f.bytes.end)
    }

    /// The end of this segment, as the header of the next one names it.
    #[must_use]
    pub fn end(&self) -> Previous {
        Previous {
            segment: self.header.segment,
            len: wide(self.len()),
            unread: wide(self.rest.len()),
            hash: self.head().hash,
        }
    }

    /// Whether the chain once ended here with `head`.
    #[must_use]
    pub fn was_head(&self, head: &Head) -> bool {
        let ends = |next, hash| head.next_event == next && head.hash == hash;
        head.log == self.header.log
            && (ends(self.header.first_event, self.header_hash)
                || self.frames.iter().any(|f| ends(f.next_event(), f.hash)))
    }

    /// The head at `end`, or `None` if no frame ends there with that hash.
    #[must_use]
    pub fn head_at(&self, end: &Previous) -> Option<Head> {
        if end.len == wide(HEADER_LEN) && end.hash == self.header_hash {
            return Some(Head {
                log: self.header.log,
                next_event: self.header.first_event,
                hash: self.header_hash,
            });
        }
        self.frames
            .iter()
            .find(|f| wide(f.bytes.end) == end.len && f.hash == end.hash)
            .map(|f| Head {
                log: self.header.log,
                next_event: f.next_event(),
                hash: f.hash,
            })
    }
}

/// The file name of a segment.
#[must_use]
pub fn chain_name(segment: u64) -> String {
    format!("{segment:016x}{CHAIN_SUFFIX}")
}

/// The numbers of the segments in `dir`, in order. Other files are not looked at.
///
/// # Errors
///
/// The directory cannot be read.
pub fn chain_segments(dir: &impl JournalDir) -> Result<Vec<u64>> {
    let mut found: Vec<u64> = dir
        .list()?
        .iter()
        .filter_map(|name| {
            let n = u64::from_str_radix(name.strip_suffix(CHAIN_SUFFIX)?, 16).ok()?;
            (n > 0 && chain_name(n) == *name).then_some(n)
        })
        .collect();
    found.sort_unstable();
    Ok(found)
}

/// What the log was like when it was opened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// The events of the newest frame, with the bytes they lie in. Empty if there was no log.
    pub last_events: Vec<Vec<u8>>,
    /// Behind that frame something was begun, a frame or a segment, and it is not there.
    pub cut: bool,
    /// So many bytes at the end of the newest segment could not be read.
    pub unread: u64,
    /// The newest segment is damaged in a way that no power cut explains.
    pub damaged: bool,
}

/// The end of a chain, which one writer owns.
#[derive(Debug)]
pub struct ChainLog<D: JournalDir> {
    dir: D,
    dataset: DatasetId,
    stream: u64,
    log: LogId,
    /// `None`: the next frame begins a new segment.
    file: Option<D::File>,
    end: Previous,
    next_event: u64,
    /// The highest number that a file has or may have.
    highest: u64,
    rng: Box<dyn Rng>,
    /// That of the segment being written.
    salt: Salt,
}

impl<D: JournalDir> ChainLog<D> {
    /// Opens the log in `dir` and writes nothing. The caller makes sure that it is the only one.
    ///
    /// # Errors
    ///
    /// The directory or the newest segment cannot be read, or belongs to another log or a newer program.
    pub fn open(
        dir: D,
        dataset: DatasetId,
        stream: u64,
        mut rng: Box<dyn Rng>,
    ) -> Result<(Self, Found)> {
        // For a log that begins now, or of which no header can be read any more.
        let mut new = [0; LOG];
        rng.fill_bytes(&mut new)?;
        let numbers = chain_segments(&dir)?;
        let mut found = Found::default();
        let mut log = Self {
            dir,
            dataset,
            stream,
            log: new,
            file: None,
            end: Previous::NONE,
            next_event: 1,
            highest: numbers.last().copied().unwrap_or(0),
            rng,
            salt: [0; SALT],
        };
        // More than the events that segments without a header can have had.
        let mut gap = 0u64;
        for &n in numbers.iter().rev() {
            let name = chain_name(n);
            // A program that was killed may have written the last frame and not synced it. And if that sync had failed,
            // the page cache still shows the frame and the disk does not have it: so ask the disk.
            let mut file = log.dir.open(&name)?;
            file.sync_data()?;
            let size = file.len()?;
            found.damaged |= size > wide(MAX_SEGMENT);
            let len = usize::try_from(size).map_or(MAX_SEGMENT, |n| n.min(MAX_SEGMENT));
            let bytes = log.dir.read_medium(&name, 0, len)?.bytes;
            let segment = match Segment::read(&bytes) {
                Ok(s) => s,
                Err(e) if e.kind() == ErrorKind::Corrupt => {
                    // A power cut leaves a new one without its header, and not longer than that.
                    found.damaged |= bytes.len() > HEADER_LEN;
                    found.cut = true;
                    // Each event has a length of 4 bytes.
                    gap = gap.saturating_add(size.saturating_sub(wide(HEADER_LEN)).div_ceil(4));
                    continue;
                }
                Err(e) => return Err(e),
            };
            let h = &segment.header;
            if (h.dataset, h.stream, h.segment) != (dataset, stream, n) {
                return Err(corrupt("a segment belongs to another record"));
            }
            found.damaged |= !segment.damaged.is_empty() || segment.rest.len() > MAX_FRAME;
            found.unread = wide(segment.rest.len());
            found.cut |= !segment.rest.is_empty() || segment.frames.is_empty();
            found.last_events = segment.last_events(&bytes);
            if found.last_events.is_empty() {
                found.last_events = log.last_events_before(&numbers, n);
            }
            log.log = h.log;
            log.end = segment.end();
            log.next_event = segment.head().next_event;
            break;
        }
        log.next_event = log.next_event.saturating_add(gap);
        Ok((log, found))
    }

    /// The events of the newest frame in the segments before `segment`, for a power cut can leave that one without any.
    ///
    /// One that is damaged or cannot be read has none here: whoever checks the record finds it, and it must not keep the
    /// record closed.
    fn last_events_before(&self, numbers: &[u64], segment: u64) -> Vec<Vec<u8>> {
        let events = |n: u64| {
            let bytes = self
                .dir
                .read_medium(&chain_name(n), 0, MAX_SEGMENT)
                .ok()?
                .bytes;
            let events = Segment::read(&bytes).ok()?.last_events(&bytes);
            (!events.is_empty()).then_some(events)
        };
        let mut before = numbers.iter().rev().copied().filter(|n| *n < segment);
        before.find_map(events).unwrap_or_default()
    }

    /// Where the chain has got to.
    #[must_use]
    pub const fn head(&self) -> Head {
        Head {
            log: self.log,
            next_event: self.next_event,
            hash: self.end.hash,
        }
    }

    /// The directory.
    pub const fn dir(&self) -> &D {
        &self.dir
    }

    /// The segment that is being written and its size; `None` if the next frame begins a new one.
    #[must_use]
    pub fn current(&self) -> Option<(u64, u64)> {
        self.file.as_ref().map(|_| (self.end.segment, self.end.len))
    }

    /// The next frame begins a new segment.
    pub fn end_segment(&mut self) {
        self.file = None;
    }

    fn begin_segment(&mut self) -> Result<D::File> {
        let segment = self
            .highest
            .checked_add(1)
            .ok_or_else(|| corrupt("there is no number left for a segment"))?;
        let mut salt = [0; SALT];
        self.rng.fill_bytes(&mut salt)?;
        // Also when it fails: a file with this number may be there.
        self.highest = segment;
        let (bytes, hash) = ChainHeader {
            dataset: self.dataset,
            log: self.log,
            stream: self.stream,
            segment,
            first_event: self.next_event,
            previous: self.end,
            salt,
        }
        .encode();
        let name = chain_name(segment);
        let mut file = self.dir.create_new(&name)?;
        let written = file
            .write_at(0, &bytes)
            .and_then(|()| file.sync_data())
            .and_then(|()| self.dir.sync_dir());
        if let Err(e) = written {
            // So that a full disk does not collect them. If it stays, a reader passes over it.
            let _ = self.dir.remove(&name);
            return Err(e);
        }
        self.end = Previous {
            segment,
            len: wide(bytes.len()),
            unread: 0,
            hash,
        };
        self.salt = salt;
        Ok(file)
    }

    /// Writes `events` as one frame and makes it durable. After an error none of them counts as written, and the
    /// same ones may be given again.
    ///
    /// # Errors
    ///
    /// As [`encode_frame`], or the disk's.
    pub fn append(&mut self, events: &[Vec<u8>]) -> Result<Head> {
        // Before anything is created.
        let len = encode_frame(&self.salt, &self.end.hash, self.next_event, events)?
            .0
            .len();
        if self.end.len.saturating_add(wide(len)) > wide(MAX_SEGMENT) {
            self.end_segment();
        }
        let mut file = match self.file.take() {
            Some(f) => f,
            None => self.begin_segment()?,
        };
        let (bytes, hash) = encode_frame(&self.salt, &self.end.hash, self.next_event, events)?;
        // On an error the file is not taken up again: nobody knows what is in it now.
        self.end.unread = wide(bytes.len());
        file.write_at(self.end.len, &bytes)?;
        file.sync_data()?;
        self.file = Some(file);
        self.end.unread = 0;
        self.end.len += wide(bytes.len());
        self.end.hash = hash;
        self.next_event = self.next_event.saturating_add(wide(events.len()));
        Ok(self.head())
    }

    /// Removes the segments before `keep`, never the newest.
    ///
    /// # Errors
    ///
    /// The disk's. Some may be gone then.
    pub fn retire(&mut self, keep: u64) -> Result<usize> {
        let old: Vec<u64> = chain_segments(&self.dir)?
            .into_iter()
            .filter(|&n| n < keep.min(self.end.segment))
            .collect();
        for &n in &old {
            self.dir.remove(&chain_name(n))?;
        }
        if !old.is_empty() {
            self.dir.sync_dir()?;
        }
        Ok(old.len())
    }
}

/// Something wrong in a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// Bytes of a segment that cannot be read as a frame.
    Damaged {
        /// The segment.
        segment: u64,
        /// The place.
        bytes: Range<usize>,
    },
    /// A segment without a usable header.
    NoHeader {
        /// The segment.
        segment: u64,
    },
    /// The segment does not follow the one before: something was removed, changed or put in, or it is of another log.
    Broken {
        /// The segment.
        segment: u64,
    },
    /// Behind the end that the next segment names there was more: a frame that a power cut or a full disk stopped, or
    /// one that was damaged later. The file cannot tell.
    Unread {
        /// The segment.
        segment: u64,
        /// The number of bytes, as the next segment names it.
        bytes: u64,
    },
    /// Events that are not there.
    Missing {
        /// Their numbers.
        events: Range<u64>,
    },
}

/// Reads a chain from its oldest segment on and looks whether everything follows.
#[derive(Debug, Default)]
pub struct ChainReader {
    before: Option<Segment>,
    /// The log of the newest header, also when a segment without one came later.
    log: Option<LogId>,
    faults: Vec<Fault>,
    first_event: Option<u64>,
}

impl ChainReader {
    /// A reader that has seen nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the bytes of the next segment. Returns the one before it, now that its end is known, without frames that were
    /// never reported as written.
    pub fn push(&mut self, number: u64, bytes: &[u8]) -> Option<Segment> {
        let Ok(segment) = Segment::read(bytes) else {
            // What a power cut leaves of a new segment is no fault.
            if bytes.len() > HEADER_LEN {
                self.faults.push(Fault::NoHeader { segment: number });
            }
            return None;
        };
        let from = segment.header.previous;
        let log = self.log.replace(segment.header.log);
        let mut linked =
            segment.header.segment == number && log.is_none_or(|l| l == segment.header.log);
        let done = self.before.take().map(|mut b| {
            match b
                .head_at(&from)
                .filter(|_| from.segment == b.header.segment)
            {
                Some(head) => {
                    let end = usize::try_from(from.len).unwrap_or(usize::MAX);
                    b.frames.retain(|f| f.bytes.end <= end);
                    // The rest was given up when the next segment began.
                    b.damaged.retain(|d| d.start < end);
                    b.rest = end..end;
                    linked &= segment.header.first_event >= head.next_event;
                    if from.unread > 0 {
                        self.faults.push(Fault::Unread {
                            segment: from.segment,
                            bytes: from.unread,
                        });
                    }
                }
                None => linked = false,
            }
            self.look_at(&b);
            let next = b.head().next_event;
            if next < segment.header.first_event {
                self.faults.push(Fault::Missing {
                    events: next..segment.header.first_event,
                });
            }
            b
        });
        if done.is_none() && self.first_event.is_none() {
            if from == Previous::NONE && segment.header.first_event > 1 {
                self.faults.push(Fault::Missing {
                    events: 1..segment.header.first_event,
                });
            }
            self.first_event = Some(segment.header.first_event);
        }
        if !linked {
            self.faults.push(Fault::Broken { segment: number });
        }
        self.before = Some(segment);
        done
    }

    fn look_at(&mut self, segment: &Segment) {
        let number = segment.header.segment;
        for d in &segment.damaged {
            self.faults.push(Fault::Damaged {
                segment: number,
                bytes: d.clone(),
            });
        }
        let mut next = segment.header.first_event;
        for f in &segment.frames {
            if f.first_event > next {
                self.faults.push(Fault::Missing {
                    events: next..f.first_event,
                });
            }
            next = f.next_event();
        }
        if !segment.rest.is_empty() {
            self.faults.push(Fault::Damaged {
                segment: number,
                bytes: segment.rest.clone(),
            });
        }
    }

    /// The newest segment, and everything that was found. What is behind its last good frame is `rest`: it may be a frame
    /// that is being written now.
    #[must_use]
    pub fn finish(mut self) -> ChainReport {
        let last = self.before.take();
        if let Some(l) = &last {
            let mut seen = l.clone();
            if seen.rest.len() <= MAX_FRAME {
                seen.rest = seen.rest.end..seen.rest.end;
            }
            self.look_at(&seen);
        }
        ChainReport {
            first_event: self.first_event,
            head: last.as_ref().map(Segment::head),
            last,
            faults: self.faults,
        }
    }
}

/// The result of a [`ChainReader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// The number of the oldest event that is still there.
    pub first_event: Option<u64>,
    /// Where the chain ends.
    pub head: Option<Head>,
    /// The newest segment.
    pub last: Option<Segment>,
    /// What is wrong.
    pub faults: Vec<Fault>,
}
