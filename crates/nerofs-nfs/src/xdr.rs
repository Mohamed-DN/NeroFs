// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! XDR (RFC 4506): a bounded reader and a writer (WP-MB2, R-MB2-5).
//!
//! The reader never allocates: variable items come back as slices of the input. Every length is
//! compared with its bound and with the bytes that remain before it is used, so a hostile length
//! costs nothing. Padding must be zero and [`XdrReader::finish`] fails on trailing bytes, so a
//! decoder consumes exactly what it was given.

use std::fmt;

/// Why a decode or an encode failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum XdrError {
    /// The input ended before the item did.
    Truncated,
    /// A declared length or count exceeds its bound.
    TooLong {
        /// The declared length.
        len: u32,
        /// The bound that applies.
        max: usize,
    },
    /// A boolean that is neither 0 nor 1.
    BadBool(u32),
    /// An enumeration or discriminant value the decoder does not know.
    BadEnum(u32),
    /// A padding byte that is not zero.
    NonZeroPadding,
    /// Bytes remain after the last item (`finish`).
    Trailing(usize),
    /// A variable item is longer than an XDR length can say (encoder).
    Oversize,
}

impl fmt::Display for XdrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("XDR input ends early"),
            Self::TooLong { len, max } => write!(f, "XDR length {len} exceeds the bound {max}"),
            Self::BadBool(v) => write!(f, "XDR boolean {v} is not 0 or 1"),
            Self::BadEnum(v) => write!(f, "XDR enumeration value {v} is not known"),
            Self::NonZeroPadding => f.write_str("XDR padding byte is not zero"),
            Self::Trailing(n) => write!(f, "{n} bytes remain after the last XDR item"),
            Self::Oversize => f.write_str("XDR item is longer than 4 GiB"),
        }
    }
}

impl std::error::Error for XdrError {}

/// Bytes of zero padding after `len` bytes of opaque data.
#[must_use]
pub const fn pad_len(len: usize) -> usize {
    (4 - (len & 3)) & 3
}

/// A cursor over an XDR-encoded buffer.
#[derive(Debug, Clone)]
pub struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    /// A reader at the start of `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not yet read.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], XdrError> {
        let end = self.pos.checked_add(n).ok_or(XdrError::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(XdrError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn word(&mut self) -> Result<[u8; 4], XdrError> {
        let b = self.take(4)?;
        let mut w = [0u8; 4];
        w.copy_from_slice(b);
        Ok(w)
    }

    /// An unsigned 32-bit integer.
    ///
    /// # Errors
    ///
    /// [`XdrError::Truncated`].
    pub fn u32(&mut self) -> Result<u32, XdrError> {
        self.word().map(u32::from_be_bytes)
    }

    /// A signed 32-bit integer.
    ///
    /// # Errors
    ///
    /// [`XdrError::Truncated`].
    pub fn i32(&mut self) -> Result<i32, XdrError> {
        self.word().map(i32::from_be_bytes)
    }

    /// An unsigned 64-bit integer (hyper).
    ///
    /// # Errors
    ///
    /// [`XdrError::Truncated`].
    pub fn u64(&mut self) -> Result<u64, XdrError> {
        let hi = u64::from(self.u32()?);
        let lo = u64::from(self.u32()?);
        Ok((hi << 32) | lo)
    }

    /// A signed 64-bit integer.
    ///
    /// # Errors
    ///
    /// [`XdrError::Truncated`].
    pub fn i64(&mut self) -> Result<i64, XdrError> {
        self.u64().map(|v| i64::from_be_bytes(v.to_be_bytes()))
    }

    /// A boolean: exactly 0 or 1.
    ///
    /// # Errors
    ///
    /// [`XdrError::Truncated`], [`XdrError::BadBool`].
    pub fn bool(&mut self) -> Result<bool, XdrError> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(XdrError::BadBool(v)),
        }
    }

    fn padding(&mut self, len: usize) -> Result<(), XdrError> {
        let pad = self.take(pad_len(len))?;
        if pad.iter().any(|b| *b != 0) {
            return Err(XdrError::NonZeroPadding);
        }
        Ok(())
    }

    /// Fixed-length opaque data of `n` bytes plus its padding.
    ///
    /// # Errors
    ///
    /// [`XdrError::Truncated`], [`XdrError::NonZeroPadding`].
    pub fn fixed_opaque(&mut self, n: usize) -> Result<&'a [u8], XdrError> {
        let data = self.take(n)?;
        self.padding(n)?;
        Ok(data)
    }

    /// Variable-length opaque data of at most `max` bytes (length word, data, padding). The
    /// length is checked against `max` and against the bytes that remain before the data is
    /// touched.
    ///
    /// # Errors
    ///
    /// [`XdrError::TooLong`], [`XdrError::Truncated`], [`XdrError::NonZeroPadding`].
    pub fn opaque(&mut self, max: usize) -> Result<&'a [u8], XdrError> {
        let declared = self.u32()?;
        let len =
            usize::try_from(declared).map_err(|_| XdrError::TooLong { len: declared, max })?;
        if len > max {
            return Err(XdrError::TooLong { len: declared, max });
        }
        self.fixed_opaque(len)
    }

    /// A string: the same encoding as [`XdrReader::opaque`]. The bytes are not required to be
    /// UTF-8 (NFS names are byte strings).
    ///
    /// # Errors
    ///
    /// As [`XdrReader::opaque`].
    pub fn string(&mut self, max: usize) -> Result<&'a [u8], XdrError> {
        self.opaque(max)
    }

    /// The element count of a variable-length array of at most `max` items, each at least
    /// `min_item_bytes` long: the count times the smallest item must fit in the bytes that
    /// remain, so a hostile count cannot make a decoder loop or allocate beyond the input.
    ///
    /// # Errors
    ///
    /// [`XdrError::TooLong`], [`XdrError::Truncated`].
    pub fn array_len(&mut self, max: usize, min_item_bytes: usize) -> Result<usize, XdrError> {
        let declared = self.u32()?;
        let n = usize::try_from(declared).map_err(|_| XdrError::TooLong { len: declared, max })?;
        if n > max {
            return Err(XdrError::TooLong { len: declared, max });
        }
        let need = n.checked_mul(min_item_bytes).ok_or(XdrError::Truncated)?;
        if need > self.remaining() {
            return Err(XdrError::Truncated);
        }
        Ok(n)
    }

    /// Everything not yet read, consuming it.
    pub fn rest(&mut self) -> &'a [u8] {
        let slice = self.buf.get(self.pos..).unwrap_or_default();
        self.pos = self.buf.len();
        slice
    }

    /// Ends the decode: an error unless every byte was consumed.
    ///
    /// # Errors
    ///
    /// [`XdrError::Trailing`].
    pub fn finish(self) -> Result<(), XdrError> {
        match self.remaining() {
            0 => Ok(()),
            n => Err(XdrError::Trailing(n)),
        }
    }
}

/// Builds an XDR-encoded buffer. Writes cannot fail; an item too long for an XDR length makes
/// [`XdrWriter::finish`] fail instead.
#[derive(Debug, Default, Clone)]
pub struct XdrWriter {
    buf: Vec<u8>,
    oversize: bool,
    record_mark: bool,
}

impl XdrWriter {
    /// An empty writer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A writer whose first four bytes are reserved for an RPC record mark; use
    /// [`XdrWriter::finish_record`].
    #[must_use]
    pub fn with_record_mark() -> Self {
        Self {
            buf: vec![0; 4],
            oversize: false,
            record_mark: true,
        }
    }

    /// Bytes written so far (including a reserved record mark).
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether nothing was written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Appends an unsigned 32-bit integer.
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends a signed 32-bit integer.
    pub fn i32(&mut self, v: i32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends an unsigned 64-bit integer.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends a signed 64-bit integer.
    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends a boolean.
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u32(u32::from(v))
    }

    /// Appends fixed-length opaque data and its padding.
    pub fn fixed_opaque(&mut self, data: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(data);
        let pad = pad_len(data.len());
        self.buf.extend_from_slice(&[0u8; 3][..pad]);
        self
    }

    /// Appends variable-length opaque data (length, data, padding).
    pub fn opaque(&mut self, data: &[u8]) -> &mut Self {
        match u32::try_from(data.len()) {
            Ok(len) => {
                self.u32(len);
            }
            Err(_) => {
                self.oversize = true;
                self.u32(u32::MAX);
            }
        }
        self.fixed_opaque(data)
    }

    /// Appends a string (the same encoding as [`XdrWriter::opaque`]).
    pub fn string(&mut self, data: &[u8]) -> &mut Self {
        self.opaque(data)
    }

    /// The encoded bytes.
    ///
    /// # Errors
    ///
    /// [`XdrError::Oversize`] if an item was too long to encode.
    pub fn finish(self) -> Result<Vec<u8>, XdrError> {
        if self.oversize {
            return Err(XdrError::Oversize);
        }
        Ok(self.buf)
    }

    /// The encoded bytes with the record mark filled in as one last fragment (RFC 5531 §11).
    ///
    /// # Errors
    ///
    /// [`XdrError::Oversize`] if an item was too long or the record exceeds 2^31 - 1 bytes, or the
    /// writer was not made with [`XdrWriter::with_record_mark`].
    pub fn finish_record(self) -> Result<Vec<u8>, XdrError> {
        if self.oversize || !self.record_mark {
            return Err(XdrError::Oversize);
        }
        let mut buf = self.buf;
        let body = buf.len().saturating_sub(4);
        let body = u32::try_from(body).map_err(|_| XdrError::Oversize)?;
        if body > 0x7fff_ffff {
            return Err(XdrError::Oversize);
        }
        let mark = (body | 0x8000_0000).to_be_bytes();
        buf.get_mut(..4)
            .ok_or(XdrError::Oversize)?
            .copy_from_slice(&mark);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use nerofs_core::rand::{Rng, SeededRng};

    use super::{XdrError, XdrReader, XdrWriter, pad_len};

    #[test]
    fn integers_are_big_endian() {
        let mut w = XdrWriter::new();
        w.u32(1)
            .i32(-2)
            .u64(0x0102_0304_0506_0708)
            .i64(-1)
            .bool(true);
        let bytes = w.finish().unwrap();
        assert_eq!(
            bytes,
            [
                0, 0, 0, 1, // u32
                0xff, 0xff, 0xff, 0xfe, // i32
                1, 2, 3, 4, 5, 6, 7, 8, // u64
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // i64
                0, 0, 0, 1, // bool
            ]
        );
        let mut r = XdrReader::new(&bytes);
        assert_eq!(r.u32().unwrap(), 1);
        assert_eq!(r.i32().unwrap(), -2);
        assert_eq!(r.u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.i64().unwrap(), -1);
        assert!(r.bool().unwrap());
        r.finish().unwrap();
    }

    #[test]
    fn opaque_is_padded_to_four_bytes() {
        for (len, wire) in [(0usize, 4usize), (1, 8), (2, 8), (3, 8), (4, 8), (5, 12)] {
            let data = vec![0xab; len];
            let mut w = XdrWriter::new();
            w.opaque(&data);
            let bytes = w.finish().unwrap();
            assert_eq!(bytes.len(), wire, "len {len}");
            assert_eq!(pad_len(len), wire - 4 - len);
            let mut r = XdrReader::new(&bytes);
            assert_eq!(r.opaque(16).unwrap(), &data[..]);
            r.finish().unwrap();
        }
    }

    #[test]
    fn golden_string() {
        let mut w = XdrWriter::new();
        w.string(b"abc");
        assert_eq!(w.finish().unwrap(), [0, 0, 0, 3, b'a', b'b', b'c', 0]);
    }

    #[test]
    fn booleans_other_than_zero_and_one_are_refused() {
        let bytes = [0, 0, 0, 2];
        assert_eq!(XdrReader::new(&bytes).bool(), Err(XdrError::BadBool(2)));
    }

    #[test]
    fn non_zero_padding_is_refused() {
        let bytes = [0, 0, 0, 1, b'a', 0, 1, 0];
        assert_eq!(
            XdrReader::new(&bytes).opaque(8),
            Err(XdrError::NonZeroPadding)
        );
    }

    #[test]
    fn lengths_are_checked_before_use() {
        // 4 GiB - 1 declared, nothing behind it.
        let bytes = [0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            XdrReader::new(&bytes).opaque(1024),
            Err(XdrError::TooLong {
                len: u32::MAX,
                max: 1024
            })
        );
        // Within the bound but longer than the input.
        let bytes = [0, 0, 0, 100, 1, 2, 3, 4];
        assert_eq!(
            XdrReader::new(&bytes).opaque(1024),
            Err(XdrError::Truncated)
        );
        // One over the bound.
        let mut w = XdrWriter::new();
        w.opaque(&[0u8; 9]);
        let bytes = w.finish().unwrap();
        assert!(matches!(
            XdrReader::new(&bytes).opaque(8),
            Err(XdrError::TooLong { len: 9, max: 8 })
        ));
    }

    #[test]
    fn array_counts_must_fit_in_the_input() {
        let bytes = [0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 2];
        assert_eq!(
            XdrReader::new(&bytes).array_len(10, 4),
            Err(XdrError::Truncated)
        );
        let bytes = [0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2];
        assert_eq!(XdrReader::new(&bytes).array_len(10, 4), Ok(2));
        assert!(matches!(
            XdrReader::new(&bytes).array_len(1, 4),
            Err(XdrError::TooLong { .. })
        ));
        // A count whose product overflows `usize` is a truncation, not an overflow.
        let huge = [0xff, 0xff, 0xff, 0xff];
        assert!(
            XdrReader::new(&huge)
                .array_len(usize::MAX, usize::MAX)
                .is_err()
        );
    }

    #[test]
    fn trailing_bytes_fail_finish() {
        let bytes = [0, 0, 0, 1, 9];
        let mut r = XdrReader::new(&bytes);
        r.u32().unwrap();
        assert_eq!(r.finish(), Err(XdrError::Trailing(1)));
    }

    #[test]
    fn record_mark_is_filled_in() {
        let mut w = XdrWriter::with_record_mark();
        w.u32(7);
        assert_eq!(w.finish_record().unwrap(), [0x80, 0, 0, 4, 0, 0, 0, 7]);
        assert_eq!(XdrWriter::new().finish_record(), Err(XdrError::Oversize));
    }

    /// The kinds the first property test leaves out: i32, fixed-length opaque and arrays (L-9).
    #[test]
    fn signed_fixed_and_array_values_round_trip_and_every_truncation_fails() {
        let mut rng = SeededRng::new(0x5eed_0002);
        for _ in 0..5_000 {
            let a = rng.next_u64().unwrap();
            let fixed_len = usize::try_from(rng.next_u64().unwrap() % 20).unwrap();
            let fixed: Vec<u8> = (0..fixed_len).map(|i| (a >> (i % 8)) as u8).collect();
            let count = usize::try_from(rng.next_u64().unwrap() % 9).unwrap();
            let items: Vec<u32> = (0..count).map(|i| (a >> i) as u32).collect();
            let mut w = XdrWriter::new();
            w.i32(a as i32).fixed_opaque(&fixed);
            w.u32(u32::try_from(count).unwrap());
            for it in &items {
                w.u32(*it);
            }
            let bytes = w.finish().unwrap();
            let read = |data: &[u8]| -> Result<(), super::XdrError> {
                let mut r = XdrReader::new(data);
                assert_eq!(r.i32()?, a as i32);
                assert_eq!(r.fixed_opaque(fixed_len)?, &fixed[..]);
                let n = r.array_len(8, 4)?;
                assert_eq!(n, count);
                for it in &items {
                    assert_eq!(r.u32()?, *it);
                }
                r.finish()
            };
            read(&bytes).unwrap();
            for cut in 0..bytes.len() {
                assert!(
                    read(&bytes[..cut]).is_err(),
                    "prefix {cut} of {}",
                    bytes.len()
                );
            }
        }
    }

    /// A random value of every XDR kind, written and read back.
    #[test]
    fn random_values_round_trip_and_every_truncation_fails() {
        let mut rng = SeededRng::new(0x5eed_0001);
        for _ in 0..20_000 {
            let a = rng.next_u64().unwrap();
            let b = rng.next_u64().unwrap();
            let len = usize::try_from(rng.next_u64().unwrap() % 40).unwrap();
            let mut data = vec![0u8; len];
            rng.fill_bytes(&mut data).unwrap();
            let flag = b & 1 == 1;
            let mut w = XdrWriter::new();
            // Lossless narrowing: the high word of a random u64 is a random u32.
            w.u64(a)
                .u32(u32::try_from(b >> 32).unwrap())
                .bool(flag)
                .opaque(&data)
                .i64(i64::from_be_bytes(b.to_be_bytes()));
            let bytes = w.finish().unwrap();
            let mut r = XdrReader::new(&bytes);
            assert_eq!(r.u64().unwrap(), a);
            assert_eq!(r.u32().unwrap(), u32::try_from(b >> 32).unwrap());
            assert_eq!(r.bool().unwrap(), flag);
            assert_eq!(r.opaque(64).unwrap(), &data[..]);
            assert_eq!(r.i64().unwrap(), i64::from_be_bytes(b.to_be_bytes()));
            r.finish().unwrap();
            // Every proper prefix fails somewhere before `finish` succeeds.
            for cut in 0..bytes.len() {
                let prefix = &bytes[..cut];
                let mut r = XdrReader::new(prefix);
                let outcome = (|| {
                    r.u64()?;
                    r.u32()?;
                    r.bool()?;
                    r.opaque(64)?;
                    r.i64()?;
                    r.finish()
                })();
                assert!(outcome.is_err(), "prefix of {cut} bytes decoded");
            }
        }
    }
}
