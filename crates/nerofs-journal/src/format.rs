// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! On-disk format of journal segments, version 3 (version 2: `plan/phase-2/WP-2.1b.md`,
//! `B-P2-01`).
//!
//! Segment header (80 bytes, big-endian): magic `NEROJRNL`, [`FormatStamp`], dataset id, first
//! LSN, checksum algorithm (1 = CRC32C), one reserved byte, CRC32C of the preceding 60 bytes;
//! then, new in version 3, the 8-byte [`SegmentTag`], four reserved bytes and the CRC32C of those
//! 12 bytes. Version 2 segments (64-byte header, no tag) are still read; new ones are version 3.
//!
//! Fixed for every future format version: the magic at offset 0, the stamp at offset 8 and the
//! CRC32C of bytes 0..60 at offset 60. Recovery relies on this to tell a damaged header (removed
//! if it is a half-created last segment) from a valid header of a newer or older version (refused).
//!
//! Record (32-byte header): CRC32C (of everything after the CRC field), payload length, kind,
//! flags, LSN, `known_durable_lsn` (`B-P2-01`), segment mark, payload. Kind 0 is invalid, so
//! zero-filled space never decodes as a record. Lengths are checked against [`MAX_PAYLOAD`]
//! before any allocation.
//!
//! The segment mark and the starting value of the record CRC come from the segment's random tag,
//! so a record is valid only in the segment it was written to. Payload bytes, which clients
//! choose, are therefore never mistaken for a record of the segment that holds them. The tag is
//! an integrity aid, not a cryptographic MAC: whoever can read the segment file knows it.

use nerofs_core::format::{Access, FormatStamp, FormatSupport};
use nerofs_core::id::{DatasetId, Lsn};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};

/// Magic bytes at the start of every segment.
pub const MAGIC: [u8; 8] = *b"NEROJRNL";
/// Size of the header of a version-3 segment, and the largest header of any version read here.
pub const SEGMENT_HEADER_LEN: usize = 80;
/// Size of the header part every version has (and all of a version-2 header).
pub const SEGMENT_HEADER_LEN_V2: usize = 64;
/// First format version whose segments carry a [`SegmentTag`].
const FIRST_TAGGED_VERSION: u16 = 3;
/// Size of a record header (before the payload): 32 bytes in format version 2 (`B-P2-01`).
pub const RECORD_HEADER_LEN: usize = 32;
/// Largest payload a record may carry.
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
/// Checksum algorithm id for CRC32C (ROADMAP A11).
pub const CHECKSUM_CRC32C: u8 = 1;
/// Segment format versions this binary reads and writes (INV-9, Q2-15).
pub const FORMAT_SUPPORT: FormatSupport = FormatSupport {
    min_version: 2,
    max_version: 3,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// Random value of one segment, mixed into every record of it (see the module docs).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SegmentTag {
    crc_start: u32,
    mark: u32,
}

impl std::fmt::Debug for SegmentTag {
    // The value stays out of logs: a client that learned it could craft matching payloads.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SegmentTag(..)")
    }
}

impl SegmentTag {
    /// The tag of version-2 segments, which have none.
    pub const NONE: Self = Self {
        crc_start: 0,
        mark: 0,
    };

    /// A tag from its 8 stored bytes.
    #[must_use]
    pub const fn from_bytes(b: [u8; 8]) -> Self {
        let [a0, a1, a2, a3, b0, b1, b2, b3] = b;
        Self {
            crc_start: u32::from_be_bytes([a0, a1, a2, a3]),
            mark: u32::from_be_bytes([b0, b1, b2, b3]),
        }
    }

    /// A fresh tag.
    ///
    /// # Errors
    ///
    /// As [`Rng::fill_bytes`].
    pub fn random(rng: &mut dyn Rng) -> Result<Self> {
        let mut b = [0u8; 8];
        rng.fill_bytes(&mut b)?;
        Ok(Self::from_bytes(b))
    }

    const fn to_bytes(self) -> [u8; 8] {
        let [a0, a1, a2, a3] = self.crc_start.to_be_bytes();
        let [b0, b1, b2, b3] = self.mark.to_be_bytes();
        [a0, a1, a2, a3, b0, b1, b2, b3]
    }

    fn crc(self, body: &[u8]) -> u32 {
        crc32c::crc32c_append(self.crc_start, body)
    }
}

/// The fixed header at the start of a segment file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentHeader {
    /// Format version and feature sets.
    pub stamp: FormatStamp,
    /// Dataset that owns this journal.
    pub dataset: DatasetId,
    /// LSN of the first record in this segment.
    pub first_lsn: Lsn,
    /// Tag of this segment's records ([`SegmentTag::NONE`] in version 2).
    pub tag: SegmentTag,
}

fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Corrupt, msg.into())
}

fn be_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)?
        .try_into()
        .ok()
        .map(u32::from_be_bytes)
}

fn be_u16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)?
        .try_into()
        .ok()
        .map(u16::from_be_bytes)
}

fn be_u64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)?
        .try_into()
        .ok()
        .map(u64::from_be_bytes)
}

impl SegmentHeader {
    /// A version-3 header for a new segment.
    #[must_use]
    pub const fn new(dataset: DatasetId, first_lsn: Lsn, tag: SegmentTag) -> Self {
        Self {
            stamp: FormatStamp::current(FORMAT_SUPPORT),
            dataset,
            first_lsn,
            tag,
        }
    }

    /// Whether the segment is of a version without a tag; the journal moves on from such a
    /// segment as soon as it can.
    #[must_use]
    pub const fn is_untagged(&self) -> bool {
        self.stamp.version < FIRST_TAGGED_VERSION
    }

    /// Size of this header on disk, where the first record starts.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        if self.is_untagged() {
            SEGMENT_HEADER_LEN_V2
        } else {
            SEGMENT_HEADER_LEN
        }
    }

    /// The header bytes ([`Self::encoded_len`] of them).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(SEGMENT_HEADER_LEN);
        body.extend_from_slice(&MAGIC);
        body.extend_from_slice(&self.stamp.encode());
        body.extend_from_slice(&self.dataset.to_bytes());
        body.extend_from_slice(&self.first_lsn.get().to_be_bytes());
        body.push(CHECKSUM_CRC32C);
        body.push(0);
        let crc = crc32c::crc32c(&body);
        body.extend_from_slice(&crc.to_be_bytes());
        if !self.is_untagged() {
            let mut ext = [0u8; 12];
            for (o, b) in ext.iter_mut().zip(self.tag.to_bytes()) {
                *o = b;
            }
            body.extend_from_slice(&ext);
            body.extend_from_slice(&crc32c::crc32c(&ext).to_be_bytes());
        }
        body
    }

    /// Decodes and checks a header; `bytes` may be longer than the header.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for a short buffer, wrong magic, bad checksum, non-zero reserved byte
    /// or LSN 0; [`ErrorKind::UnsupportedFormat`] for an unknown format version, feature bit or
    /// checksum algorithm.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let h = bytes.get(..SEGMENT_HEADER_LEN_V2).ok_or_else(|| {
            corrupt(format!(
                "segment header is {} bytes, expected at least {SEGMENT_HEADER_LEN_V2}",
                bytes.len()
            ))
        })?;
        if h.get(..8) != Some(&MAGIC[..]) {
            return Err(corrupt("segment magic is not NEROJRNL"));
        }
        let stored = be_u32(h, 60).ok_or_else(|| corrupt("segment header truncated"))?;
        let body = h
            .get(..60)
            .ok_or_else(|| corrupt("segment header truncated"))?;
        if crc32c::crc32c(body) != stored {
            return Err(corrupt("segment header checksum mismatch"));
        }
        let stamp = FormatStamp::decode(
            h.get(8..34)
                .ok_or_else(|| corrupt("segment header truncated"))?,
        )?;
        if stamp.version < FORMAT_SUPPORT.min_version {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!(
                    "journal format version {} is no longer supported (expected {}); copy data out and recreate the dataset",
                    stamp.version, FORMAT_SUPPORT.min_version
                ),
            ));
        }
        if stamp.check(FORMAT_SUPPORT)? == Access::ReadOnly {
            // Unknown ro_compat bits: the journal is written to, so it must not be opened.
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                "segment uses read-only-compatible features this binary cannot write; upgrade NeroFS",
            ));
        }
        let dataset_bytes: [u8; 16] = h
            .get(34..50)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| corrupt("segment header truncated"))?;
        let first = be_u64(h, 50).ok_or_else(|| corrupt("segment header truncated"))?;
        let algorithm = h.get(58).copied().unwrap_or(0);
        let reserved = h.get(59).copied().unwrap_or(1);
        if algorithm != CHECKSUM_CRC32C {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unknown checksum algorithm {algorithm}; upgrade NeroFS"),
            ));
        }
        if reserved != 0 {
            return Err(corrupt("segment header reserved byte is not 0"));
        }
        if first == 0 {
            return Err(corrupt("segment first LSN is 0"));
        }
        let tag = if stamp.version < FIRST_TAGGED_VERSION {
            SegmentTag::NONE
        } else {
            Self::decode_tag(bytes)?
        };
        Ok(Self {
            stamp,
            dataset: DatasetId::from_bytes(dataset_bytes),
            first_lsn: Lsn::new(first),
            tag,
        })
    }

    fn decode_tag(bytes: &[u8]) -> Result<SegmentTag> {
        let ext = bytes
            .get(SEGMENT_HEADER_LEN_V2..SEGMENT_HEADER_LEN_V2 + 12)
            .ok_or_else(|| corrupt("segment header extension truncated"))?;
        let stored = be_u32(bytes, SEGMENT_HEADER_LEN_V2 + 12)
            .ok_or_else(|| corrupt("segment header extension truncated"))?;
        if crc32c::crc32c(ext) != stored {
            return Err(corrupt("segment header extension checksum mismatch"));
        }
        if be_u32(ext, 8) != Some(0) {
            return Err(corrupt("segment header extension reserved bytes are not 0"));
        }
        ext.get(..8)
            .and_then(|t| t.try_into().ok())
            .map(SegmentTag::from_bytes)
            .ok_or_else(|| corrupt("segment header extension truncated"))
    }
}

/// Appends one encoded record (with `known_durable_lsn` for `B-P2-01`) of the segment with `tag`
/// to `out`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for kind 0, `known_durable >= lsn`, or a payload above
/// [`MAX_PAYLOAD`].
pub fn encode_record(
    tag: SegmentTag,
    lsn: Lsn,
    known_durable: Lsn,
    kind: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if kind == 0 {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "record kind 0 is reserved",
        ));
    }
    if known_durable >= lsn {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "known_durable_lsn must be strictly less than lsn",
        ));
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            format!(
                "record payload is {} bytes; the limit is {MAX_PAYLOAD}",
                payload.len()
            ),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, "record payload too large"))?;
    let start = out.len();
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&lsn.get().to_be_bytes());
    out.extend_from_slice(&known_durable.get().to_be_bytes());
    out.extend_from_slice(&tag.mark.to_be_bytes());
    out.extend_from_slice(payload);
    let body = out.get(start + 4..).unwrap_or_default();
    let crc = tag.crc(body);
    if let Some(slot) = out.get_mut(start..start + 4) {
        slot.copy_from_slice(&crc.to_be_bytes());
    }
    Ok(())
}

/// Encoded size of a record with `payload_len` bytes of payload.
#[must_use]
pub const fn record_len(payload_len: usize) -> usize {
    RECORD_HEADER_LEN + payload_len
}

/// A record decoded from a buffer; borrows the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordRef<'a> {
    /// Position in the log.
    pub lsn: Lsn,
    /// Highest LSN known durable when this record was written (`B-P2-01`).
    pub known_durable: Lsn,
    /// Record type, assigned by the layer above the journal (never 0).
    pub kind: u16,
    /// Opaque payload.
    pub payload: &'a [u8],
}

impl RecordRef<'_> {
    /// Encoded size of this record.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        record_len(self.payload.len())
    }
}

/// Outcome of decoding at one position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded<'a> {
    /// A complete record whose checksum verified.
    Record(RecordRef<'a>),
    /// The buffer ends inside the record header or payload.
    Incomplete,
    /// The bytes are not a valid record (checksum, kind, flags, reserved, LSN order or length).
    Invalid(&'static str),
}

/// Cheap header pre-filter for the `B-P2-01` witness scan: returns `(payload_len, lsn,
/// known_durable)` when bytes look like a record header of this segment above `after_lsn`
/// witnessing durability at or above `after_lsn`, before computing CRC32C.
#[must_use]
pub(crate) fn witness_candidate(
    tag: SegmentTag,
    buf: &[u8],
    after_lsn: Lsn,
) -> Option<(usize, Lsn, Lsn)> {
    let (_stored, len, kind, flags, lsn, known_durable, mark) = (
        be_u32(buf, 0)?,
        be_u32(buf, 4)?,
        be_u16(buf, 8)?,
        be_u16(buf, 10)?,
        be_u64(buf, 12)?,
        be_u64(buf, 20)?,
        be_u32(buf, 28)?,
    );
    if kind == 0 || flags != 0 || mark != tag.mark {
        return None;
    }
    let len = usize::try_from(len).ok()?;
    if len > MAX_PAYLOAD {
        return None;
    }
    let total = RECORD_HEADER_LEN.checked_add(len)?;
    if total > buf.len() {
        return None;
    }
    if lsn <= after_lsn.get() || known_durable < after_lsn.get() || known_durable >= lsn {
        return None;
    }
    Some((len, Lsn::new(lsn), Lsn::new(known_durable)))
}

/// Decodes the record of the segment with `tag` at the start of `buf`. Never panics and never allocates.
#[must_use]
pub fn decode_record(tag: SegmentTag, buf: &[u8]) -> Decoded<'_> {
    let (
        Some(stored),
        Some(len),
        Some(kind),
        Some(flags),
        Some(lsn),
        Some(known_durable),
        Some(mark),
    ) = (
        be_u32(buf, 0),
        be_u32(buf, 4),
        be_u16(buf, 8),
        be_u16(buf, 10),
        be_u64(buf, 12),
        be_u64(buf, 20),
        be_u32(buf, 28),
    )
    else {
        return Decoded::Incomplete;
    };
    let Ok(len) = usize::try_from(len) else {
        return Decoded::Invalid("payload length does not fit in memory");
    };
    if len > MAX_PAYLOAD {
        return Decoded::Invalid("payload length above the limit");
    }
    let Some(body) = buf.get(4..RECORD_HEADER_LEN + len) else {
        return Decoded::Incomplete;
    };
    if tag.crc(body) != stored {
        return Decoded::Invalid("record checksum mismatch");
    }
    if kind == 0 {
        return Decoded::Invalid("record kind 0");
    }
    if flags != 0 {
        return Decoded::Invalid("record flags are not 0");
    }
    if mark != tag.mark {
        return Decoded::Invalid("record belongs to another segment");
    }
    if known_durable >= lsn {
        return Decoded::Invalid("known_durable_lsn >= lsn");
    }
    let Some(payload) = buf.get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + len) else {
        return Decoded::Incomplete;
    };
    Decoded::Record(RecordRef {
        lsn: Lsn::new(lsn),
        known_durable: Lsn::new(known_durable),
        kind,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: SegmentTag =
        SegmentTag::from_bytes([0xa1, 0xa2, 0xa3, 0xa4, 0xb1, 0xb2, 0xb3, 0xb4]);

    fn dataset() -> DatasetId {
        DatasetId::from_bytes([7; 16])
    }

    fn v2_header(first_lsn: Lsn) -> SegmentHeader {
        let mut h = SegmentHeader::new(dataset(), first_lsn, SegmentTag::NONE);
        h.stamp.version = 2;
        h
    }

    #[test]
    fn header_golden_bytes_and_round_trip() {
        let h = SegmentHeader::new(dataset(), Lsn::new(0x0102), TAG);
        let b = h.encode();
        assert_eq!((b.len(), h.encoded_len()), (80, 80));
        assert_eq!(&b[..8], b"NEROJRNL");
        assert_eq!(&b[8..10], &[0, 3], "format version 3");
        assert_eq!(&b[10..34], &[0u8; 24], "no feature bits");
        assert_eq!(&b[34..50], &[7u8; 16]);
        assert_eq!(&b[50..58], &[0, 0, 0, 0, 0, 0, 1, 2]);
        assert_eq!((b[58], b[59]), (1, 0));
        assert_eq!(&b[60..64], &crc32c::crc32c(&b[..60]).to_be_bytes());
        assert_eq!(
            &b[64..72],
            &[0xa1, 0xa2, 0xa3, 0xa4, 0xb1, 0xb2, 0xb3, 0xb4]
        );
        assert_eq!(&b[72..76], &[0; 4]);
        assert_eq!(&b[76..], &crc32c::crc32c(&b[64..76]).to_be_bytes());
        assert_eq!(SegmentHeader::decode(&b).unwrap(), h);
    }

    #[test]
    fn a_version_2_header_is_still_read_and_has_no_tag() {
        let h = v2_header(Lsn::new(9));
        let b = h.encode();
        assert_eq!((b.len(), &b[8..10]), (64, &[0u8, 2][..]));
        let d = SegmentHeader::decode(&b).unwrap();
        assert_eq!(d, h);
        assert!(d.is_untagged() && d.tag == SegmentTag::NONE && d.encoded_len() == 64);
    }

    #[test]
    fn a_record_is_valid_only_under_the_tag_of_its_segment() {
        let mut out = Vec::new();
        encode_record(TAG, Lsn::new(9), Lsn::new(7), 3, b"abc", &mut out).unwrap();
        let other = |b| SegmentTag::from_bytes(b);
        for tag in [
            SegmentTag::NONE,
            other([0, 0, 0, 0, 0xb1, 0xb2, 0xb3, 0xb4]), // same mark, other checksum start
            other([0xa1, 0xa2, 0xa3, 0xa4, 0, 0, 0, 0]), // same checksum start, other mark
        ] {
            assert!(matches!(decode_record(tag, &out), Decoded::Invalid(_)));
        }
        assert!(!format!("{TAG:?}").contains("a1"));
    }

    #[test]
    fn every_header_byte_is_protected() {
        let b = SegmentHeader::new(dataset(), Lsn::new(5), TAG).encode();
        for i in 0..SEGMENT_HEADER_LEN {
            let mut c = b.clone();
            c[i] ^= 0x01;
            assert!(SegmentHeader::decode(&c).is_err(), "byte {i}");
        }
        assert!(SegmentHeader::decode(&b[..63]).is_err());
        assert!(SegmentHeader::decode(&b[..79]).is_err());
    }

    fn reseal(mut b: Vec<u8>) -> Vec<u8> {
        let crc = crc32c::crc32c(&b[..60]);
        b[60..64].copy_from_slice(&crc.to_be_bytes());
        b
    }

    #[test]
    fn unknown_formats_are_refused() {
        let base = SegmentHeader::new(dataset(), Lsn::new(1), TAG).encode();
        let mut older = base.clone();
        older[9] = 1; // version 1 (Q2-15)
        let e = SegmentHeader::decode(&reseal(older)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
        assert!(e.to_string().contains("copy data out and recreate"), "{e}");

        let mut newer = base.clone();
        newer[9] = 4; // version 4
        let e = SegmentHeader::decode(&reseal(newer)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");

        let mut incompat = base.clone();
        incompat[33] = 1; // lowest incompat bit
        let e = SegmentHeader::decode(&reseal(incompat)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");

        let mut ro = base.clone();
        ro[25] = 1; // lowest ro_compat bit
        let e = SegmentHeader::decode(&reseal(ro)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");

        let mut alg = base.clone();
        alg[58] = 2;
        let e = SegmentHeader::decode(&reseal(alg)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");

        let mut compat = base.clone();
        compat[17] = 1; // lowest compat bit: ignored
        assert!(SegmentHeader::decode(&reseal(compat)).is_ok());

        let mut zero_lsn = base.clone();
        zero_lsn[50..58].copy_from_slice(&[0; 8]);
        assert_eq!(
            SegmentHeader::decode(&reseal(zero_lsn)).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn record_golden_bytes_and_round_trip() {
        let mut out = Vec::new();
        encode_record(TAG, Lsn::new(9), Lsn::new(7), 3, b"abc", &mut out).unwrap();
        assert_eq!(out.len(), 35);
        assert_eq!(&out[4..8], &[0, 0, 0, 3]);
        assert_eq!(&out[8..10], &[0, 3]);
        assert_eq!(&out[10..12], &[0, 0]);
        assert_eq!(&out[12..20], &[0, 0, 0, 0, 0, 0, 0, 9]);
        assert_eq!(&out[20..28], &[0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(&out[28..32], &[0xb1, 0xb2, 0xb3, 0xb4]);
        assert_eq!(&out[32..], b"abc");
        assert_eq!(
            &out[..4],
            &crc32c::crc32c_append(0xa1a2_a3a4, &out[4..]).to_be_bytes()
        );
        let Decoded::Record(r) = decode_record(TAG, &out) else {
            unreachable!("not a record")
        };
        assert_eq!(
            (r.lsn, r.known_durable, r.kind, r.payload),
            (Lsn::new(9), Lsn::new(7), 3, &b"abc"[..])
        );
        assert_eq!(r.encoded_len(), 35);
    }

    #[test]
    fn every_record_byte_is_protected() {
        let mut out = Vec::new();
        encode_record(TAG, Lsn::new(1), Lsn::ZERO, 1, b"payload", &mut out).unwrap();
        for i in 0..out.len() {
            let mut c = out.clone();
            c[i] ^= 0x80;
            assert!(
                !matches!(decode_record(TAG, &c), Decoded::Record(_)),
                "byte {i}"
            );
        }
    }

    #[test]
    fn truncated_and_zeroed_input() {
        let mut out = Vec::new();
        encode_record(TAG, Lsn::new(1), Lsn::ZERO, 1, b"payload", &mut out).unwrap();
        for cut in 0..out.len() {
            assert_eq!(
                decode_record(TAG, &out[..cut]),
                Decoded::Incomplete,
                "cut {cut}"
            );
        }
        assert!(matches!(
            decode_record(TAG, &[0u8; 64]),
            Decoded::Invalid(_)
        ));
    }

    #[test]
    fn oversized_length_is_rejected_without_reading_it() {
        let mut b = [0u8; RECORD_HEADER_LEN];
        b[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            decode_record(TAG, &b),
            Decoded::Invalid("payload length above the limit")
        );
    }

    #[test]
    fn encode_rejects_kind_zero_bad_known_durable_and_huge_payloads() {
        let mut out = Vec::new();
        assert!(encode_record(TAG, Lsn::new(1), Lsn::ZERO, 0, b"", &mut out).is_err());
        assert!(encode_record(TAG, Lsn::new(1), Lsn::new(1), 1, b"", &mut out).is_err());
        assert!(encode_record(TAG, Lsn::new(1), Lsn::new(2), 1, b"", &mut out).is_err());
        let big = vec![0u8; MAX_PAYLOAD + 1];
        assert!(encode_record(TAG, Lsn::new(1), Lsn::ZERO, 1, &big, &mut out).is_err());
        assert!(out.is_empty());
    }
}
