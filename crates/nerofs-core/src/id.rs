// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Identifiers (`ARCHITECTURE.md` §4.3, `GLOSSARY.md`).
//!
//! - [`InodeId`]: 64-bit, allocated, never reused within a dataset, never 0. Root is 1.
//! - [`Generation`]: 32-bit counter stored with an inode; a file handle names (inode, generation).
//! - [`DatasetId`]: 128-bit random, so datasets moved between servers do not collide.
//! - [`Lsn`]: position in a dataset's journal (one ordered log, `STORAGE_ENGINE_DESIGN.md`).

use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use crate::error::{Error, ErrorKind, Result};
use crate::rand::Rng;

/// Identity of an inode inside a dataset. Never 0; never reused within a dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InodeId(NonZeroU64);

impl InodeId {
    /// The root directory of every dataset.
    pub const ROOT: Self = Self(NonZeroU64::MIN);

    /// Returns `None` for 0, which is reserved as "no inode" in persisted structures.
    #[must_use]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// The raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Big-endian bytes, so key order equals numeric order (`METADATA_ENGINE_DESIGN.md` §3).
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 8] {
        self.0.get().to_be_bytes()
    }

    /// Decodes big-endian key bytes; `None` for 0.
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; 8]) -> Option<Self> {
        Self::new(u64::from_be_bytes(bytes))
    }

    /// The next id in allocation order, or `None` when the 64-bit space is exhausted.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl fmt::Display for InodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Generation number of an inode, part of every file handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(u32);

impl Generation {
    /// The generation of a newly created inode.
    pub const INITIAL: Self = Self(0);

    /// Wraps a raw value.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// The raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The next generation, or `None` on overflow (never wraps: a wrapped generation would make
    /// stale handles valid again).
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Log sequence number: the position of a record in a dataset's journal. The default is
/// [`Lsn::ZERO`] (an empty journal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Lsn(u64);

impl Lsn {
    /// The position before the first record (an empty journal).
    pub const ZERO: Self = Self(0);

    /// Wraps a raw value.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next position, or `None` on overflow.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl fmt::Display for Lsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Identity of a dataset: 128 random bits, shown as 32 lowercase hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DatasetId(u128);

impl DatasetId {
    /// Draws a new id from `rng` (production code passes `OsRng`).
    ///
    /// # Errors
    ///
    /// Returns the random source's error.
    pub fn random(rng: &mut dyn Rng) -> Result<Self> {
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes)?;
        Ok(Self::from_bytes(bytes))
    }

    /// Builds an id from its 16 big-endian bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(u128::from_be_bytes(bytes))
    }

    /// The 16 big-endian bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
}

impl fmt::Display for DatasetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl FromStr for DatasetId {
    type Err = Error;

    /// Parses exactly 32 hex digits (either case).
    fn from_str(s: &str) -> Result<Self> {
        if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "dataset id must be 32 hex digits",
            ));
        }
        u128::from_str_radix(s, 16).map(Self).map_err(|e| {
            Error::new(ErrorKind::InvalidArgument, "invalid dataset id").with_source(e)
        })
    }
}

/// Identity of an erase domain inside an encrypted dataset (ADR-0014 D1).
///
/// Random 128-bit value so ids never count domains or encode names. [`DomainId::ZERO`] is a
/// sentinel used only for dataset-level key-store records (never assigned to an erase domain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainId(u128);

impl DomainId {
    /// Sentinel value meaning "no erase domain" (dataset-level records).
    pub const ZERO: Self = Self(0);

    /// Draws a random non-zero domain id from `rng`.
    ///
    /// # Errors
    ///
    /// Returns the random source's error.
    pub fn random(rng: &mut dyn Rng) -> Result<Self> {
        loop {
            let mut bytes = [0u8; 16];
            rng.fill_bytes(&mut bytes)?;
            let id = Self::from_bytes(bytes);
            if id != Self::ZERO {
                return Ok(id);
            }
        }
    }

    /// Builds a domain id from its 16 big-endian bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(u128::from_be_bytes(bytes))
    }

    /// The 16 big-endian bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
}

impl fmt::Display for DomainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl FromStr for DomainId {
    type Err = Error;

    /// Parses exactly 32 hex digits (either case).
    fn from_str(s: &str) -> Result<Self> {
        if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "domain id must be 32 hex digits",
            ));
        }
        u128::from_str_radix(s, 16)
            .map(Self)
            .map_err(|e| Error::new(ErrorKind::InvalidArgument, "invalid domain id").with_source(e))
    }
}

/// Key rotation epoch of a domain key `K_d` (ADR-0014 D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct KeyEpoch(u32);

impl KeyEpoch {
    /// Initial epoch when a domain is created.
    pub const INITIAL: Self = Self(0);

    /// Wraps a raw epoch number.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// The raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Next epoch, or `None` on overflow.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Big-endian bytes.
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    /// Decodes big-endian bytes.
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; 4]) -> Self {
        Self(u32::from_be_bytes(bytes))
    }
}

impl fmt::Display for KeyEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Wrapping-epoch key (`WEK_n`) epoch number for a dataset (ADR-0014 D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WekEpoch(u64);

impl WekEpoch {
    /// First wrapping epoch at dataset creation.
    pub const INITIAL: Self = Self(1);

    /// Wraps a raw epoch number.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Next epoch, or `None` on overflow.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Big-endian bytes.
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }

    /// Decodes big-endian bytes.
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; 8]) -> Self {
        Self(u64::from_be_bytes(bytes))
    }
}

impl fmt::Display for WekEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn parse_hex_32(s: &str, what: &str) -> Result<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            format!("{what} must be 64 hex digits"),
        ));
    }
    let mut out = [0u8; 32];
    for (slot, chunk) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, format!("invalid {what}")))?;
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, format!("invalid {what}")))?;
    }
    Ok(out)
}

fn fmt_hex_32(bytes: &[u8; 32], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

/// Content address of a stored chunk envelope: `BLAKE3-256(envelope)` (ADR-0014 D3).
///
/// Distinct type from [`KeyedTag`] so ciphertext addresses and plaintext MACs can never be mixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChunkAddress([u8; 32]);

impl ChunkAddress {
    /// Wraps raw 32-byte digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copies out raw 32-byte digest.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Display for ChunkAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_32(&self.0, f)
    }
}

impl FromStr for ChunkAddress {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        parse_hex_32(s, "chunk address").map(Self)
    }
}

/// Keyed plaintext integrity/dedup tag: `BLAKE3-keyed(K_d.tag, plaintext)` (ADR-0014 D3).
///
/// Stored only *inside* the encrypted envelope and manifest; never in headers or remote names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyedTag([u8; 32]);

impl KeyedTag {
    /// Wraps raw 32-byte tag.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw 32-byte tag.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copies out raw 32-byte tag.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Display for KeyedTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_32(&self.0, f)
    }
}

impl FromStr for KeyedTag {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        parse_hex_32(s, "keyed tag").map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::{DatasetId, Generation, InodeId, Lsn};
    use crate::error::ErrorKind;

    #[test]
    fn inode_zero_is_rejected_and_root_is_one() {
        assert_eq!(InodeId::new(0), None);
        assert_eq!(InodeId::ROOT.get(), 1);
        assert_eq!(InodeId::new(1), Some(InodeId::ROOT));
    }

    #[test]
    fn inode_key_bytes_are_big_endian_and_round_trip() {
        let id = InodeId::new(0x0102_0304_0506_0708).unwrap();
        assert_eq!(id.to_be_bytes(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(InodeId::from_be_bytes(id.to_be_bytes()), Some(id));
        assert_eq!(InodeId::from_be_bytes([0; 8]), None);
        // key order equals numeric order
        let a = InodeId::new(255).unwrap().to_be_bytes();
        let b = InodeId::new(256).unwrap().to_be_bytes();
        assert!(a < b);
    }

    #[test]
    fn increments_stop_at_overflow() {
        assert_eq!(InodeId::new(u64::MAX).unwrap().checked_next(), None);
        assert_eq!(InodeId::ROOT.checked_next().map(InodeId::get), Some(2));
        assert_eq!(Generation::new(u32::MAX).checked_next(), None);
        assert_eq!(Generation::INITIAL.checked_next(), Some(Generation::new(1)));
        assert_eq!(Lsn::new(u64::MAX).checked_next(), None);
        assert_eq!(Lsn::ZERO.checked_next(), Some(Lsn::new(1)));
    }

    #[test]
    fn dataset_id_text_round_trip() {
        let id = DatasetId::from_bytes([0xab; 16]);
        let text = id.to_string();
        assert_eq!(text, "abababababababababababababababab");
        assert_eq!(text.parse::<DatasetId>().unwrap(), id);
        assert_eq!(
            "ABABABABABABABABABABABABABABABAB"
                .parse::<DatasetId>()
                .unwrap(),
            id
        );
        assert_eq!(DatasetId::from_bytes([0; 16]).to_string(), "0".repeat(32));
    }

    #[test]
    fn dataset_id_rejects_bad_text() {
        for bad in [
            "",
            "abc",
            &"g".repeat(32),
            &"a".repeat(33),
            "+bababababababababababababababab",
        ] {
            let err = bad.parse::<DatasetId>().unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{bad:?}");
        }
    }

    #[test]
    fn dataset_id_random_uses_the_rng() {
        use crate::rand::SeededRng;
        let a = DatasetId::random(&mut SeededRng::new(7)).unwrap();
        let b = DatasetId::random(&mut SeededRng::new(7)).unwrap();
        let c = DatasetId::random(&mut SeededRng::new(8)).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn phase2_ids_round_trip_and_check_overflow() {
        use std::str::FromStr;

        use super::{ChunkAddress, DomainId, KeyEpoch, KeyedTag, WekEpoch};
        use crate::rand::SeededRng;

        let d = DomainId::random(&mut SeededRng::new(9)).unwrap();
        assert_ne!(d, DomainId::ZERO);
        assert_eq!(d.to_string().parse::<DomainId>().unwrap(), d);
        assert_eq!(DomainId::from_bytes(d.to_bytes()), d);
        assert!(DomainId::from_str("bad").is_err());

        assert_eq!(KeyEpoch::INITIAL.get(), 0);
        assert_eq!(KeyEpoch::new(u32::MAX).checked_next(), None);
        assert_eq!(
            KeyEpoch::from_be_bytes(KeyEpoch::new(42).to_be_bytes()),
            KeyEpoch::new(42)
        );

        assert_eq!(WekEpoch::INITIAL.get(), 1);
        assert_eq!(WekEpoch::new(u64::MAX).checked_next(), None);
        assert_eq!(
            WekEpoch::from_be_bytes(WekEpoch::new(9).to_be_bytes()),
            WekEpoch::new(9)
        );

        let addr = ChunkAddress::from_bytes([0x12; 32]);
        assert_eq!(addr.to_string().parse::<ChunkAddress>().unwrap(), addr);
        assert_eq!(addr.as_bytes(), &[0x12; 32]);
        assert!(ChunkAddress::from_str("12").is_err());

        let tag = KeyedTag::from_bytes([0xab; 32]);
        assert_eq!(tag.to_string().parse::<KeyedTag>().unwrap(), tag);
        assert_eq!(tag.as_bytes(), &[0xab; 32]);
        assert!(KeyedTag::from_str("zz").is_err());
    }
}
