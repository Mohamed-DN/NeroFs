// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! ONC RPC record marking over TCP (RFC 5531 section 11), as a sans-io decoder (R-MB2-6).
//!
//! A record is one or more fragments; each fragment is a 4-byte header (bit 31 = last fragment,
//! bits 0..30 = length) and that many bytes. The decoder takes whatever bytes arrive and hands
//! out complete records. Limits: [`MAX_RECORD_BYTES`] in total and [`MAX_FRAGMENTS`] fragments
//! per record. A fragment that would exceed the cap is refused when its header is read, before
//! any of its bytes are accepted, and the buffer grows only with bytes that really arrived, so a
//! claimed length costs nothing. Any violation is fatal for the connection: the stream cannot be
//! resynchronised.

use std::collections::VecDeque;
use std::fmt;

/// Largest record: 1 MiB of data (rtmax and wtmax, T-L6) plus room for the call header (an
/// AUTH_SYS call header is at most about 850 bytes) and the procedure arguments.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024 + 64 * 1024;
/// Most fragments one record may consist of.
pub const MAX_FRAGMENTS: usize = 256;

/// Why a byte stream is not valid record marking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordError {
    /// The record would exceed [`MAX_RECORD_BYTES`].
    RecordTooLarge,
    /// The record has more than [`MAX_FRAGMENTS`] fragments.
    TooManyFragments,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecordTooLarge => write!(f, "RPC record exceeds {MAX_RECORD_BYTES} bytes"),
            Self::TooManyFragments => {
                write!(f, "RPC record has more than {MAX_FRAGMENTS} fragments")
            }
        }
    }
}

impl std::error::Error for RecordError {}

#[derive(Debug, Clone, Copy)]
enum State {
    /// Collecting the 4 header bytes: `have` of them so far.
    Header { have: usize },
    /// Inside a fragment: `remaining` bytes to go.
    Body { remaining: usize, last: bool },
}

/// Reassembles records from a TCP byte stream.
#[derive(Debug)]
pub struct RecordDecoder {
    header: [u8; 4],
    state: State,
    record: Vec<u8>,
    fragments: usize,
    ready: VecDeque<(Vec<u8>, usize)>,
    completed: u64,
    max_record: usize,
    failed: Option<RecordError>,
}

impl Default for RecordDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RecordDecoder {
    /// A decoder at a record boundary.
    #[must_use]
    pub fn new() -> Self {
        Self {
            header: [0; 4],
            state: State::Header { have: 0 },
            record: Vec::new(),
            fragments: 0,
            ready: VecDeque::new(),
            completed: 0,
            max_record: MAX_RECORD_BYTES,
            failed: None,
        }
    }

    /// Feeds bytes. Complete records become available through [`RecordDecoder::next_record`].
    ///
    /// # Errors
    ///
    /// A [`RecordError`]; it is sticky: every later call returns it again.
    pub fn push(&mut self, mut data: &[u8]) -> Result<(), RecordError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        while !data.is_empty() {
            match self.state {
                State::Header { have } => {
                    let want = 4usize.saturating_sub(have);
                    let n = want.min(data.len());
                    let (head, rest) = data.split_at(n);
                    if let Some(dst) = self.header.get_mut(have..have.saturating_add(n)) {
                        dst.copy_from_slice(head);
                    }
                    data = rest;
                    let have = have.saturating_add(n);
                    if have < 4 {
                        self.state = State::Header { have };
                        continue;
                    }
                    if let Err(e) = self.start_fragment() {
                        self.failed = Some(e);
                        return Err(e);
                    }
                }
                State::Body { remaining, last } => {
                    let n = remaining.min(data.len());
                    let (body, rest) = data.split_at(n);
                    self.record.extend_from_slice(body);
                    data = rest;
                    let remaining = remaining.saturating_sub(n);
                    if remaining == 0 {
                        self.end_fragment(last);
                    } else {
                        self.state = State::Body { remaining, last };
                    }
                }
            }
        }
        Ok(())
    }

    /// The header is complete: validate it and move into the body (or finish an empty fragment).
    fn start_fragment(&mut self) -> Result<(), RecordError> {
        let word = u32::from_be_bytes(self.header);
        let last = word & 0x8000_0000 != 0;
        let len = usize::try_from(word & 0x7fff_ffff).map_err(|_| RecordError::RecordTooLarge)?;
        self.fragments = self.fragments.saturating_add(1);
        if self.fragments > MAX_FRAGMENTS {
            return Err(RecordError::TooManyFragments);
        }
        if self.record.len().saturating_add(len) > self.max_record {
            return Err(RecordError::RecordTooLarge);
        }
        if len == 0 {
            self.end_fragment(last);
        } else {
            self.state = State::Body {
                remaining: len,
                last,
            };
        }
        Ok(())
    }

    fn end_fragment(&mut self, last: bool) {
        self.state = State::Header { have: 0 };
        if last {
            let payload = std::mem::take(&mut self.record);
            let wire_len = payload
                .len()
                .saturating_add(self.fragments.saturating_mul(4));
            self.ready.push_back((payload, wire_len));
            self.fragments = 0;
            self.completed = self.completed.saturating_add(1);
        }
    }

    /// Lowers (or restores) the largest record accepted, never above [`MAX_RECORD_BYTES`]. It
    /// applies to fragment headers read from now on.
    pub fn set_max_record(&mut self, max: usize) {
        self.max_record = max.min(MAX_RECORD_BYTES);
    }

    /// How many records have been completed so far. The connection driver restarts the record
    /// deadline whenever this grows: the deadline is per record, not per connection (R-MB2-6).
    #[must_use]
    pub fn completed_records(&self) -> u64 {
        self.completed
    }

    /// The next complete record, if any.
    pub fn next_record(&mut self) -> Option<Vec<u8>> {
        self.next_record_with_wire_len().map(|(bytes, _)| bytes)
    }

    /// The next complete record together with the exact wire bytes it consumed (payload plus 4
    /// bytes per fragment header, M-1).
    pub fn next_record_with_wire_len(&mut self) -> Option<(Vec<u8>, usize)> {
        self.ready.pop_front()
    }

    /// Whether part of a record has arrived (a header byte or fragment data) but the record is
    /// not complete: the connection driver times such a record out (R-MB2-6).
    #[must_use]
    pub fn has_partial_record(&self) -> bool {
        match self.state {
            State::Header { have } => have > 0 || self.fragments > 0,
            State::Body { .. } => true,
        }
    }
}

/// `payload` as one record of one last fragment (the encoder side; replies are built with
/// `XdrWriter::with_record_mark` instead, without this copy).
///
/// # Errors
///
/// [`RecordError::RecordTooLarge`] when `payload` is 2 GiB or more (the length field is 31 bits).
pub fn frame(payload: &[u8]) -> Result<Vec<u8>, RecordError> {
    let len = u32::try_from(payload.len()).map_err(|_| RecordError::RecordTooLarge)?;
    if len > 0x7fff_ffff {
        return Err(RecordError::RecordTooLarge);
    }
    let mut out = Vec::with_capacity(payload.len().saturating_add(4));
    out.extend_from_slice(&(len | 0x8000_0000).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use nerofs_core::rand::{Rng, SeededRng};

    use super::{MAX_FRAGMENTS, MAX_RECORD_BYTES, RecordDecoder, RecordError, frame};

    fn fragment(last: bool, data: &[u8]) -> Vec<u8> {
        let mark = u32::try_from(data.len()).unwrap() | if last { 0x8000_0000 } else { 0 };
        let mut v = mark.to_be_bytes().to_vec();
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn golden_single_fragment() {
        assert_eq!(
            frame(b"abcd").unwrap(),
            [0x80, 0, 0, 4, b'a', b'b', b'c', b'd']
        );
        let mut d = RecordDecoder::new();
        d.push(&frame(b"abcd").unwrap()).unwrap();
        assert_eq!(d.next_record().unwrap(), b"abcd");
        assert_eq!(d.next_record(), None);
        assert!(!d.has_partial_record());
    }

    #[test]
    fn two_records_in_one_push() {
        let mut bytes = frame(b"one!").unwrap();
        bytes.extend(frame(b"two!").unwrap());
        let mut d = RecordDecoder::new();
        d.push(&bytes).unwrap();
        assert_eq!(d.next_record().unwrap(), b"one!");
        assert_eq!(d.next_record().unwrap(), b"two!");
    }

    #[test]
    fn fragments_are_joined_and_empty_ones_are_legal() {
        let mut bytes = fragment(false, b"ab");
        bytes.extend(fragment(false, b""));
        bytes.extend(fragment(false, b"cd"));
        bytes.extend(fragment(true, b""));
        let mut d = RecordDecoder::new();
        d.push(&bytes).unwrap();
        assert_eq!(
            d.next_record_with_wire_len().unwrap(),
            (b"abcd".to_vec(), bytes.len())
        );
        assert!(!d.has_partial_record());
    }

    #[test]
    fn a_lone_empty_last_fragment_is_an_empty_record() {
        let mut d = RecordDecoder::new();
        d.push(&fragment(true, b"")).unwrap();
        assert_eq!(d.next_record().unwrap(), b"");
    }

    #[test]
    fn a_record_of_the_maximum_size_is_accepted() {
        let data = vec![7u8; MAX_RECORD_BYTES];
        let mut d = RecordDecoder::new();
        d.push(&fragment(true, &data)).unwrap();
        assert_eq!(d.next_record().unwrap().len(), MAX_RECORD_BYTES);
    }

    #[test]
    fn one_byte_over_the_maximum_is_refused_at_the_header() {
        // Only the header is pushed: the decoder refuses before any fragment byte arrives.
        let mark = (u32::try_from(MAX_RECORD_BYTES).unwrap() + 1) | 0x8000_0000;
        let mut d = RecordDecoder::new();
        assert_eq!(
            d.push(&mark.to_be_bytes()),
            Err(RecordError::RecordTooLarge)
        );
        // Sticky.
        assert_eq!(d.push(b"x"), Err(RecordError::RecordTooLarge));
        // A 2 GiB - 1 claim is refused the same way.
        let mut d = RecordDecoder::new();
        assert_eq!(
            d.push(&[0xff, 0xff, 0xff, 0xff]),
            Err(RecordError::RecordTooLarge)
        );
    }

    #[test]
    fn the_cap_counts_all_fragments_of_a_record() {
        let half = vec![1u8; MAX_RECORD_BYTES / 2];
        let mut d = RecordDecoder::new();
        d.push(&fragment(false, &half)).unwrap();
        d.push(&fragment(false, &half)).unwrap();
        // The remainder is 0 or 1 byte (odd cap); 2 more bytes is over.
        let over = fragment(true, &[0u8; 2]);
        assert_eq!(d.push(&over), Err(RecordError::RecordTooLarge));
    }

    #[test]
    fn many_fragments_up_to_the_limit() {
        let mut bytes = Vec::new();
        for _ in 0..MAX_FRAGMENTS - 1 {
            bytes.extend(fragment(false, b"a"));
        }
        bytes.extend(fragment(true, b"b"));
        let mut d = RecordDecoder::new();
        d.push(&bytes).unwrap();
        assert_eq!(d.next_record().unwrap().len(), MAX_FRAGMENTS);
        // The next record starts counting again.
        d.push(&frame(b"okok").unwrap()).unwrap();
        assert_eq!(d.next_record().unwrap(), b"okok");
    }

    #[test]
    fn one_fragment_too_many_is_refused() {
        let mut bytes = Vec::new();
        for _ in 0..MAX_FRAGMENTS {
            bytes.extend(fragment(false, b""));
        }
        bytes.extend(fragment(true, b""));
        let mut d = RecordDecoder::new();
        assert_eq!(d.push(&bytes), Err(RecordError::TooManyFragments));
    }

    #[test]
    fn a_truncated_record_yields_nothing_and_is_reported_partial() {
        let full = frame(b"abcdefgh").unwrap();
        for cut in 1..full.len() {
            let mut d = RecordDecoder::new();
            d.push(&full[..cut]).unwrap();
            assert_eq!(d.next_record(), None, "cut {cut}");
            assert!(d.has_partial_record(), "cut {cut}");
        }
        let mut d = RecordDecoder::new();
        d.push(&[]).unwrap();
        assert!(!d.has_partial_record());
    }

    #[test]
    fn a_claimed_fragment_allocates_only_what_arrived() {
        let mut d = RecordDecoder::new();
        d.push(&(0x8000_0000u32 | 1_000_000).to_be_bytes()).unwrap();
        d.push(&[1, 2, 3]).unwrap();
        assert!(
            d.record.capacity() < 1024,
            "capacity {}",
            d.record.capacity()
        );
    }

    #[test]
    fn arbitrary_chunking_gives_the_same_records() {
        let mut rng = SeededRng::new(0x0ddc_0ffe);
        for _ in 0..500 {
            // A random stream of records, each split into random fragments.
            let mut expected = Vec::new();
            let mut stream = Vec::new();
            for _ in 0..(rng.next_u64().unwrap() % 6) {
                let len = usize::try_from(rng.next_u64().unwrap() % 300).unwrap();
                let mut data = vec![0u8; len];
                rng.fill_bytes(&mut data).unwrap();
                let mut left = &data[..];
                loop {
                    let take = usize::try_from(rng.next_u64().unwrap() % 100)
                        .unwrap()
                        .min(left.len());
                    let last = take == left.len();
                    stream.extend(fragment(last, &left[..take]));
                    left = &left[take..];
                    if last {
                        break;
                    }
                }
                expected.push(data);
            }
            let mut d = RecordDecoder::new();
            let mut got = Vec::new();
            let mut rest = &stream[..];
            while !rest.is_empty() {
                let n = usize::try_from(rng.next_u64().unwrap() % 17 + 1)
                    .unwrap()
                    .min(rest.len());
                d.push(&rest[..n]).unwrap();
                rest = &rest[n..];
                while let Some(r) = d.next_record() {
                    got.push(r);
                }
            }
            assert_eq!(got, expected);
            assert!(!d.has_partial_record());
        }
    }
}
