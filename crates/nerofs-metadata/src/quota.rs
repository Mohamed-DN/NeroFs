// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Quota rows (`Q`), the charge of an inode, and the arithmetic on counters and limits
//! (`plan/phase-2/WP-2.5a.md`).
//!
//! Quotas are administrative limits on space and inodes per dataset, uid and gid. Usage and limits
//! live in separate rows, because a snapshot restore recounts usage but never touches limits:
//!
//! | Key | Value |
//! |---|---|
//! | `Q ‖ 0x00..=0x02 ‖ subject_id[8]` | [`QuotaUsage`] of the dataset, a uid or a gid |
//! | `Q ‖ 0x80..=0x82 ‖ subject_id[8]` | [`QuotaLimits`] of the dataset, a uid or a gid |
//!
//! Everything here is a pure function of its arguments. Sealing the values on encrypted datasets
//! is the caller's job ([`crate::schema::seal_meta_value`]).

use std::collections::BTreeMap;
use std::ops::Bound;

use nerofs_core::error::{Error, ErrorKind, Result};

use crate::schema::{
    FileType, InodeRecord, PREFIX_QUOTA, Reader, corrupt, parse_quota_key, quota_key,
};

/// Encoded length of a [`QuotaUsage`] v1.
pub const QUOTA_USAGE_LEN: usize = 32;
/// Encoded length of a [`QuotaLimits`] v1.
pub const QUOTA_LIMITS_LEN: usize = 32;
/// Most usage rows one journal record may carry.
pub const MAX_QUOTA_USAGE_ROWS: usize = 8;

const QUOTA_USAGE_VERSION: u8 = 1;
const QUOTA_LIMITS_VERSION: u8 = 1;
const ROW_DATASET: u8 = 0x00;
const ROW_USER: u8 = 0x01;
const ROW_GROUP: u8 = 0x02;
/// Set in the row kind of a limits row.
const ROW_LIMITS_BIT: u8 = 0x80;
const FLAG_BYTES: u8 = 1 << 0;
const FLAG_INODES: u8 = 1 << 1;

/// Whom usage is counted for and limits apply to.
///
/// The derived order is the order of the stored keys: the dataset, then uids, then gids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuotaSubject {
    /// The whole dataset.
    Dataset,
    /// Everything owned by one uid.
    User(u32),
    /// Everything owned by one gid.
    Group(u32),
}

impl QuotaSubject {
    /// The row kind of the usage row and the subject id.
    fn parts(self) -> (u8, u64) {
        match self {
            Self::Dataset => (ROW_DATASET, 0),
            Self::User(uid) => (ROW_USER, u64::from(uid)),
            Self::Group(gid) => (ROW_GROUP, u64::from(gid)),
        }
    }

    fn from_parts(kind: u8, id: u64) -> Result<Self> {
        let narrow = || u32::try_from(id).map_err(|_| corrupt("quota subject id exceeds 32 bits"));
        match kind {
            ROW_DATASET if id == 0 => Ok(Self::Dataset),
            ROW_DATASET => Err(corrupt("quota dataset row must have subject id 0")),
            ROW_USER => Ok(Self::User(narrow()?)),
            ROW_GROUP => Ok(Self::Group(narrow()?)),
            _ => Err(corrupt("unknown quota row kind")),
        }
    }

    /// The key of this subject's [`QuotaUsage`] row.
    #[must_use]
    pub fn usage_key(self) -> Vec<u8> {
        let (kind, id) = self.parts();
        quota_key(kind, id)
    }

    /// The key of this subject's [`QuotaLimits`] row.
    #[must_use]
    pub fn limits_key(self) -> Vec<u8> {
        let (kind, id) = self.parts();
        quota_key(kind | ROW_LIMITS_BIT, id)
    }

    /// `row_kind(1) ‖ subject_id(8)` of the limits row, as journal records store it.
    #[must_use]
    pub fn encode_limits_row_id(self) -> [u8; 9] {
        let (kind, id) = self.parts();
        row_id(kind | ROW_LIMITS_BIT, id)
    }

    /// Decodes [`Self::encode_limits_row_id`] output.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for a usage row kind, an unknown kind or an id out of range.
    pub fn decode_limits_row_id(bytes: [u8; 9]) -> Result<Self> {
        let mut r = Reader::new(&bytes, "quota row id must be 9 bytes");
        match QuotaRow::from_parts(r.u8()?, r.u64()?)? {
            QuotaRow::Limits(subject) => Ok(subject),
            QuotaRow::Usage(_) => Err(corrupt("expected a quota limits row kind")),
        }
    }
}

fn row_id(kind: u8, id: u64) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = kind;
    out[1..9].copy_from_slice(&id.to_be_bytes());
    out
}

/// What a `Q` key addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaRow {
    /// The usage counters of a subject.
    Usage(QuotaSubject),
    /// The limits of a subject.
    Limits(QuotaSubject),
}

impl QuotaRow {
    fn from_parts(kind: u8, id: u64) -> Result<Self> {
        let subject = QuotaSubject::from_parts(kind & !ROW_LIMITS_BIT, id)?;
        Ok(if kind & ROW_LIMITS_BIT == 0 {
            Self::Usage(subject)
        } else {
            Self::Limits(subject)
        })
    }

    /// Parses a complete `Q` key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for a wrong prefix or length, an unknown row kind or an id out of
    /// range.
    pub fn parse(key: &[u8]) -> Result<Self> {
        let (kind, id) = parse_quota_key(key)?;
        Self::from_parts(kind, id)
    }

    /// The stored key of this row.
    #[must_use]
    pub fn key(self) -> Vec<u8> {
        match self {
            Self::Usage(subject) => subject.usage_key(),
            Self::Limits(subject) => subject.limits_key(),
        }
    }
}

/// The key range of every usage row.
#[must_use]
pub fn quota_usage_range() -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    (
        Bound::Included(vec![PREFIX_QUOTA]),
        Bound::Excluded(vec![PREFIX_QUOTA, ROW_LIMITS_BIT]),
    )
}

/// The key range of every limits row.
#[must_use]
pub fn quota_limits_range() -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    (
        Bound::Included(vec![PREFIX_QUOTA, ROW_LIMITS_BIT]),
        Bound::Excluded(vec![PREFIX_QUOTA + 1]),
    )
}

/// Space and inodes counted for one subject.
///
/// `bytes` is 128 bits wide because three sparse files of the largest size overflow a `u64`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct QuotaUsage {
    /// Logical file bytes plus extended attribute names and values.
    pub bytes: u128,
    /// Inodes of every type.
    pub inodes: u64,
}

impl QuotaUsage {
    /// Whether both counters are zero.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.bytes == 0 && self.inodes == 0
    }

    /// The usage after `delta`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] if a counter would leave its range: the stored counter does not
    /// match the inodes it is supposed to count.
    pub fn after(&self, delta: QuotaDelta) -> Result<Self> {
        let drift = || corrupt("quota counter out of range: usage does not match the inodes");
        Ok(Self {
            bytes: self
                .bytes
                .checked_add_signed(delta.bytes)
                .ok_or_else(drift)?,
            inodes: self
                .inodes
                .checked_add_signed(delta.inodes)
                .ok_or_else(drift)?,
        })
    }

    /// Encodes as `version(1) | reserved(7) | bytes(16) | inodes(8)`.
    #[must_use]
    pub fn encode(&self) -> [u8; QUOTA_USAGE_LEN] {
        let mut out = [0u8; QUOTA_USAGE_LEN];
        out[0] = QUOTA_USAGE_VERSION;
        out[8..24].copy_from_slice(&self.bytes.to_be_bytes());
        out[24..32].copy_from_slice(&self.inodes.to_be_bytes());
        out
    }

    /// Strictly decodes [`Self::encode`] output.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for an unknown version; [`ErrorKind::Corrupt`] for a wrong
    /// length or non-zero reserved bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "quota usage must be 32 bytes");
        check_version(r.u8()?, QUOTA_USAGE_VERSION, "quota usage")?;
        if r.take::<7>()? != [0; 7] {
            return Err(corrupt("quota usage reserved bytes are not 0"));
        }
        let usage = Self {
            bytes: u128::from_be_bytes(r.take::<16>()?),
            inodes: r.u64()?,
        };
        r.finish()?;
        Ok(usage)
    }
}

/// Hard limits of one subject. `None` means unlimited; `Some(0)` allows nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct QuotaLimits {
    /// Most bytes the subject may use.
    pub bytes: Option<u128>,
    /// Most inodes the subject may own.
    pub inodes: Option<u64>,
}

impl QuotaLimits {
    /// Whether no limit is set. Such a value is never stored: the row is deleted instead.
    #[must_use]
    pub const fn is_unlimited(&self) -> bool {
        self.bytes.is_none() && self.inodes.is_none()
    }

    /// Checks a change of `delta` that ends at `after`.
    ///
    /// Only growth is refused, so a subject that is over a limit (the limit was lowered, or a
    /// snapshot was restored) can still delete, truncate and overwrite. Bytes and inodes are
    /// judged independently.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::QuotaExceeded`] if a counter grows and ends above its limit.
    pub fn check(&self, after: &QuotaUsage, delta: QuotaDelta) -> Result<()> {
        if delta.bytes > 0 && self.bytes.is_some_and(|limit| after.bytes > limit) {
            return Err(Error::new(
                ErrorKind::QuotaExceeded,
                "byte limit of the dataset, owner or group reached",
            ));
        }
        if delta.inodes > 0 && self.inodes.is_some_and(|limit| after.inodes > limit) {
            return Err(Error::new(
                ErrorKind::QuotaExceeded,
                "inode limit of the dataset, owner or group reached",
            ));
        }
        Ok(())
    }

    /// Encodes as `version(1) | flags(1) | reserved(6) | bytes(16) | inodes(8)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if no limit is set.
    pub fn encode(&self) -> Result<[u8; QUOTA_LIMITS_LEN]> {
        if self.is_unlimited() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a quota limits row needs at least one limit",
            ));
        }
        let mut out = [0u8; QUOTA_LIMITS_LEN];
        out[0] = QUOTA_LIMITS_VERSION;
        if let Some(bytes) = self.bytes {
            out[1] |= FLAG_BYTES;
            out[8..24].copy_from_slice(&bytes.to_be_bytes());
        }
        if let Some(inodes) = self.inodes {
            out[1] |= FLAG_INODES;
            out[24..32].copy_from_slice(&inodes.to_be_bytes());
        }
        Ok(out)
    }

    /// Strictly decodes [`Self::encode`] output.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for an unknown version; [`ErrorKind::Corrupt`] for a wrong
    /// length, unknown or empty flags, non-zero reserved bytes, or a value without its flag.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "quota limits must be 32 bytes");
        check_version(r.u8()?, QUOTA_LIMITS_VERSION, "quota limits")?;
        let flags = r.u8()?;
        if flags == 0 || flags & !(FLAG_BYTES | FLAG_INODES) != 0 {
            return Err(corrupt("quota limits flags are empty or unknown"));
        }
        if r.take::<6>()? != [0; 6] {
            return Err(corrupt("quota limits reserved bytes are not 0"));
        }
        let byte_limit = u128::from_be_bytes(r.take::<16>()?);
        let inode_limit = r.u64()?;
        r.finish()?;
        let has_bytes = flags & FLAG_BYTES != 0;
        let has_inodes = flags & FLAG_INODES != 0;
        if (!has_bytes && byte_limit != 0) || (!has_inodes && inode_limit != 0) {
            return Err(corrupt("quota limits carry a value without its flag"));
        }
        Ok(Self {
            bytes: has_bytes.then_some(byte_limit),
            inodes: has_inodes.then_some(inode_limit),
        })
    }
}

fn check_version(found: u8, expected: u8, what: &str) -> Result<()> {
    if found == expected {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("{what} version {found} is not supported (expected {expected})"),
        ))
    }
}

/// A usage row as a journal record carries it: `None` deletes the row (usage zero).
pub type QuotaUsageRow = (QuotaSubject, Option<QuotaUsage>);

/// Checks the invariants of the usage rows of one record: 1 to [`MAX_QUOTA_USAGE_ROWS`] rows,
/// strictly ascending, the dataset row first and present, and a zero uid or gid usage only as
/// `None`.
fn check_usage_rows(rows: &[QuotaUsageRow]) -> std::result::Result<(), &'static str> {
    if rows.len() > MAX_QUOTA_USAGE_ROWS {
        return Err("too many quota usage rows");
    }
    if !matches!(rows.first(), Some((QuotaSubject::Dataset, Some(_)))) {
        return Err("quota usage rows must start with the dataset row");
    }
    if !rows.is_sorted_by(|a, b| a.0 < b.0) {
        return Err("quota usage rows are not strictly ascending");
    }
    let zero_owner = |(subject, usage): &QuotaUsageRow| {
        *subject != QuotaSubject::Dataset && usage.is_some_and(|u| u.is_zero())
    };
    if rows.iter().any(zero_owner) {
        return Err("a zero uid or gid quota usage must be a deleted row");
    }
    Ok(())
}

/// Encodes the usage rows of one record:
/// `count(1) | count × (row_kind(1) | subject_id(8) | present(1) | QuotaUsage(32) if present)`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if the rows are not in canonical form: 1 to
/// [`MAX_QUOTA_USAGE_ROWS`] rows, strictly ascending, the dataset row present, and a uid or gid
/// at zero usage given as `None`.
pub fn encode_usage_rows(rows: &[QuotaUsageRow]) -> Result<Vec<u8>> {
    check_usage_rows(rows).map_err(|msg| Error::new(ErrorKind::InvalidArgument, msg))?;
    let count = u8::try_from(rows.len())
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, "too many quota usage rows"))?;
    let mut out = Vec::with_capacity(1 + rows.len() * (10 + QUOTA_USAGE_LEN));
    out.push(count);
    for (subject, usage) in rows {
        let (kind, id) = subject.parts();
        out.extend_from_slice(&row_id(kind, id));
        out.push(u8::from(usage.is_some()));
        if let Some(usage) = usage {
            out.extend_from_slice(&usage.encode());
        }
    }
    Ok(out)
}

/// Strictly decodes [`encode_usage_rows`] output.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for short or trailing input or rows that are not in canonical form;
/// [`ErrorKind::UnsupportedFormat`] for an unknown usage version.
pub fn decode_usage_rows(bytes: &[u8]) -> Result<Vec<QuotaUsageRow>> {
    let mut r = Reader::new(bytes, "quota usage rows have the wrong length");
    let count = usize::from(r.u8()?);
    if count > MAX_QUOTA_USAGE_ROWS {
        return Err(corrupt("too many quota usage rows"));
    }
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        let QuotaRow::Usage(subject) = QuotaRow::from_parts(r.u8()?, r.u64()?)? else {
            return Err(corrupt("expected a quota usage row kind"));
        };
        let usage = match r.u8()? {
            0 => None,
            1 => Some(QuotaUsage::decode(r.take_slice(QUOTA_USAGE_LEN)?)?),
            _ => return Err(corrupt("quota usage row presence must be 0 or 1")),
        };
        rows.push((subject, usage));
    }
    r.finish()?;
    check_usage_rows(&rows).map_err(corrupt)?;
    Ok(rows)
}

/// What one inode counts for, and whom it counts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuotaCharge {
    /// Current owner.
    pub uid: u32,
    /// Current group.
    pub gid: u32,
    /// Logical file size plus extended attribute bytes.
    pub bytes: u64,
}

impl QuotaCharge {
    /// The charge of `inode`, whose extended attributes count for `xattr_bytes`.
    ///
    /// Only a regular file's `size` is bytes: for a directory it is the number of entries, and a
    /// symlink target is covered by the inode count.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] if the sum does not fit 64 bits; file sizes stop at `2^63 - 1`.
    pub fn of(inode: &InodeRecord, xattr_bytes: u64) -> Result<Self> {
        let data = match inode.file_type {
            FileType::Regular => inode.size,
            _ => 0,
        };
        Ok(Self {
            uid: inode.uid,
            gid: inode.gid,
            bytes: data
                .checked_add(xattr_bytes)
                .ok_or_else(|| corrupt("inode quota charge overflows"))?,
        })
    }

    const fn subjects(&self) -> [QuotaSubject; 3] {
        [
            QuotaSubject::Dataset,
            QuotaSubject::User(self.uid),
            QuotaSubject::Group(self.gid),
        ]
    }
}

/// Net change of one subject's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct QuotaDelta {
    /// Change in bytes.
    pub bytes: i128,
    /// Change in inodes.
    pub inodes: i64,
}

impl QuotaDelta {
    /// Whether nothing changes.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.bytes == 0 && self.inodes == 0
    }
}

/// Net change per subject: of one journal record, or of a whole dataset for a recount.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuotaDeltas {
    by_subject: BTreeMap<QuotaSubject, QuotaDelta>,
}

impl QuotaDeltas {
    /// Counts an inode that now exists with `charge`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] if a sum overflows, which no real dataset can reach.
    pub fn add(&mut self, charge: &QuotaCharge) -> Result<()> {
        self.accumulate(charge, i128::from(charge.bytes), 1)
    }

    /// Takes back the `charge` of an inode as it was before.
    ///
    /// # Errors
    ///
    /// As [`Self::add`].
    pub fn remove(&mut self, charge: &QuotaCharge) -> Result<()> {
        self.accumulate(charge, -i128::from(charge.bytes), -1)
    }

    /// Replaces the charge of one inode: `None` before means created, `None` after means removed.
    ///
    /// # Errors
    ///
    /// As [`Self::add`].
    pub fn replace(
        &mut self,
        before: Option<&QuotaCharge>,
        after: Option<&QuotaCharge>,
    ) -> Result<()> {
        if let Some(charge) = before {
            self.remove(charge)?;
        }
        if let Some(charge) = after {
            self.add(charge)?;
        }
        Ok(())
    }

    fn accumulate(&mut self, charge: &QuotaCharge, bytes: i128, inodes: i64) -> Result<()> {
        let overflow = || corrupt("quota delta overflows");
        for subject in charge.subjects() {
            let delta = self.by_subject.entry(subject).or_default();
            delta.bytes = delta.bytes.checked_add(bytes).ok_or_else(overflow)?;
            delta.inodes = delta.inodes.checked_add(inodes).ok_or_else(overflow)?;
        }
        Ok(())
    }

    /// Whether no counter of any subject changes, so that a record needs no usage rows.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.by_subject.values().all(QuotaDelta::is_zero)
    }

    /// The change of `subject`; zero if it is not involved.
    #[must_use]
    pub fn get(&self, subject: QuotaSubject) -> QuotaDelta {
        self.by_subject.get(&subject).copied().unwrap_or_default()
    }

    /// The canonical usage rows after this change, for [`encode_usage_rows`]: the dataset, which
    /// is always listed (a chown leaves it unchanged), and each uid and gid whose counters change.
    ///
    /// `usage` returns the counters before the change (zero for a row that does not exist). It is
    /// called once per listed subject, in key order. `check` sees each subject with its delta and
    /// new usage and may refuse; pass [`accept_usage`] to enforce nothing.
    ///
    /// # Errors
    ///
    /// Errors of `usage` and `check`; [`ErrorKind::Corrupt`] if a counter would leave its range.
    pub fn rows(
        &self,
        mut usage: impl FnMut(QuotaSubject) -> Result<QuotaUsage>,
        mut check: impl FnMut(QuotaSubject, QuotaDelta, &QuotaUsage) -> Result<()>,
    ) -> Result<Vec<QuotaUsageRow>> {
        let dataset = (QuotaSubject::Dataset, self.get(QuotaSubject::Dataset));
        let owners = self
            .by_subject
            .iter()
            .map(|(subject, delta)| (*subject, *delta))
            .filter(|(subject, delta)| *subject != QuotaSubject::Dataset && !delta.is_zero());
        let mut rows = Vec::new();
        for (subject, delta) in std::iter::once(dataset).chain(owners) {
            let after = usage(subject)?.after(delta)?;
            check(subject, delta, &after)?;
            let keep = subject == QuotaSubject::Dataset || !after.is_zero();
            rows.push((subject, keep.then_some(after)));
        }
        Ok(rows)
    }
}

/// A `check` for [`QuotaDeltas::rows`] that enforces nothing: replay and recounts accept what is
/// already logged.
///
/// # Errors
///
/// None.
pub fn accept_usage(_: QuotaSubject, _: QuotaDelta, _: &QuotaUsage) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{XattrValue, xattr_row_charge};
    use QuotaSubject::{Dataset, Group, User};

    fn kind<T: std::fmt::Debug>(r: Result<T>) -> ErrorKind {
        r.unwrap_err().kind()
    }

    fn charge(uid: u32, gid: u32, bytes: u64) -> QuotaCharge {
        QuotaCharge { uid, gid, bytes }
    }

    fn used(bytes: u128, inodes: u64) -> QuotaUsage {
        QuotaUsage { bytes, inodes }
    }

    fn delta(bytes: i128, inodes: i64) -> QuotaDelta {
        QuotaDelta { bytes, inodes }
    }

    #[test]
    fn golden_keys() {
        assert_eq!(Dataset.usage_key(), [b'Q', 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(User(1000).usage_key(), [b'Q', 1, 0, 0, 0, 0, 0, 0, 3, 0xE8]);
        assert_eq!(
            Group(u32::MAX).limits_key(),
            [b'Q', 0x82, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]
        );
        assert_eq!(Dataset.limits_key(), [b'Q', 0x80, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn keys_round_trip_and_keep_the_subject_order() {
        let subjects = [
            Dataset,
            User(0),
            User(1),
            User(u32::MAX),
            Group(0),
            Group(u32::MAX),
        ];
        assert!(subjects.is_sorted());
        assert!(subjects.iter().map(|s| s.usage_key()).is_sorted());
        assert!(subjects.iter().map(|s| s.limits_key()).is_sorted());
        for s in subjects {
            assert_eq!(QuotaRow::parse(&s.usage_key()).unwrap(), QuotaRow::Usage(s));
            assert_eq!(
                QuotaRow::parse(&s.limits_key()).unwrap(),
                QuotaRow::Limits(s)
            );
            assert_eq!(QuotaRow::Usage(s).key(), s.usage_key());
            assert_eq!(QuotaRow::Limits(s).key(), s.limits_key());
            assert_eq!(
                QuotaSubject::decode_limits_row_id(s.encode_limits_row_id()).unwrap(),
                s
            );
        }
    }

    #[test]
    fn bad_keys_are_corrupt() {
        for (row_kind, id) in [
            (0x00, 1),
            (0x80, 1),
            (0x01, u64::from(u32::MAX) + 1),
            (0x82, u64::MAX),
            (0x03, 0),
            (0x7F, 0),
            (0x83, 0),
            (0xFF, 0),
        ] {
            assert_eq!(
                kind(QuotaRow::parse(&quota_key(row_kind, id))),
                ErrorKind::Corrupt,
                "{row_kind:#x} {id}"
            );
        }
        assert_eq!(kind(QuotaRow::parse(b"Q")), ErrorKind::Corrupt);
        assert_eq!(
            kind(QuotaSubject::decode_limits_row_id(row_id(ROW_USER, 7))),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn ranges_split_usage_from_limits() {
        use std::ops::RangeBounds;
        for s in [Dataset, User(0), User(u32::MAX), Group(0), Group(u32::MAX)] {
            assert!(quota_usage_range().contains(&s.usage_key()));
            assert!(!quota_usage_range().contains(&s.limits_key()));
            assert!(quota_limits_range().contains(&s.limits_key()));
            assert!(!quota_limits_range().contains(&s.usage_key()));
        }
    }

    #[test]
    fn usage_golden_and_rejections() {
        let u = used(0x0102, 3);
        let mut golden = [0u8; 32];
        golden[0] = 1;
        golden[22] = 1;
        golden[23] = 2;
        golden[31] = 3;
        assert_eq!(u.encode(), golden);
        assert_eq!(QuotaUsage::decode(&golden).unwrap(), u);
        let max = used(u128::MAX, u64::MAX);
        assert_eq!(QuotaUsage::decode(&max.encode()).unwrap(), max);

        assert_eq!(kind(QuotaUsage::decode(&golden[..31])), ErrorKind::Corrupt);
        let mut long = golden.to_vec();
        long.push(0);
        assert_eq!(kind(QuotaUsage::decode(&long)), ErrorKind::Corrupt);
        for reserved in 1..8 {
            let mut bad = golden;
            bad[reserved] = 1;
            assert_eq!(kind(QuotaUsage::decode(&bad)), ErrorKind::Corrupt);
        }
        let mut newer = golden;
        newer[0] = 2;
        assert_eq!(
            kind(QuotaUsage::decode(&newer)),
            ErrorKind::UnsupportedFormat
        );
    }

    #[test]
    fn limits_golden_and_rejections() {
        let both = QuotaLimits {
            bytes: Some(0x0A),
            inodes: Some(0),
        };
        let mut golden = [0u8; 32];
        golden[0] = 1;
        golden[1] = 3;
        golden[23] = 0x0A;
        assert_eq!(both.encode().unwrap(), golden);
        for limits in [
            both,
            QuotaLimits {
                bytes: Some(0),
                inodes: None,
            },
            QuotaLimits {
                bytes: None,
                inodes: Some(u64::MAX),
            },
        ] {
            let bytes = limits.encode().unwrap();
            assert_eq!(QuotaLimits::decode(&bytes).unwrap(), limits);
        }
        assert_eq!(
            kind(QuotaLimits::default().encode()),
            ErrorKind::InvalidArgument
        );
        // No flag, an unknown flag, and a byte limit whose flag is missing.
        for flags in [0, 4, 7, 0x80, FLAG_INODES] {
            let mut bad = golden;
            bad[1] = flags;
            assert_eq!(kind(QuotaLimits::decode(&bad)), ErrorKind::Corrupt);
        }
        let mut orphan_inode_limit = golden;
        orphan_inode_limit[1] = FLAG_BYTES;
        orphan_inode_limit[31] = 1;
        assert_eq!(
            kind(QuotaLimits::decode(&orphan_inode_limit)),
            ErrorKind::Corrupt
        );
        for reserved in 2..8 {
            let mut bad = golden;
            bad[reserved] = 1;
            assert_eq!(kind(QuotaLimits::decode(&bad)), ErrorKind::Corrupt);
        }
        assert_eq!(kind(QuotaLimits::decode(&golden[..31])), ErrorKind::Corrupt);
        let mut newer = golden;
        newer[0] = 0;
        assert_eq!(
            kind(QuotaLimits::decode(&newer)),
            ErrorKind::UnsupportedFormat
        );
    }

    #[test]
    fn usage_rows_golden_and_round_trip() {
        let rows = vec![(Dataset, Some(used(5, 1))), (User(7), None)];
        let bytes = encode_usage_rows(&rows).unwrap();
        let mut golden = vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        golden.extend_from_slice(&used(5, 1).encode());
        golden.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 7, 0]);
        assert_eq!(bytes, golden);
        assert_eq!(decode_usage_rows(&bytes).unwrap(), rows);
        for cut in 0..bytes.len() {
            assert_eq!(kind(decode_usage_rows(&bytes[..cut])), ErrorKind::Corrupt);
        }
        golden.push(0);
        assert_eq!(kind(decode_usage_rows(&golden)), ErrorKind::Corrupt);
    }

    #[test]
    fn usage_rows_must_be_canonical() {
        let ds = (Dataset, Some(used(5, 1)));
        let u = used(1, 1);
        let mut too_many = vec![ds];
        too_many.extend((0..8).map(|uid| (User(uid), Some(u))));
        let cases = [
            vec![],
            vec![(User(1), Some(u))],
            vec![(Dataset, None)],
            vec![ds, ds],
            vec![ds, (User(2), Some(u)), (User(1), Some(u))],
            vec![ds, (Group(1), Some(u)), (User(1), Some(u))],
            vec![ds, (User(1), Some(u)), (User(1), None)],
            vec![ds, (User(1), Some(used(0, 0)))],
            too_many,
        ];
        for rows in cases {
            assert_eq!(
                kind(encode_usage_rows(&rows)),
                ErrorKind::InvalidArgument,
                "{rows:?}"
            );
            // The same rows, written without the checks, must not decode either.
            let mut raw = vec![u8::try_from(rows.len()).unwrap()];
            for (subject, usage) in &rows {
                let (k, id) = subject.parts();
                raw.extend_from_slice(&row_id(k, id));
                raw.push(u8::from(usage.is_some()));
                if let Some(usage) = usage {
                    raw.extend_from_slice(&usage.encode());
                }
            }
            assert_eq!(
                kind(decode_usage_rows(&raw)),
                ErrorKind::Corrupt,
                "{rows:?}"
            );
        }
        // An empty dataset is a present row at zero.
        let empty = [(Dataset, Some(used(0, 0)))];
        assert_eq!(
            decode_usage_rows(&encode_usage_rows(&empty).unwrap()).unwrap(),
            empty
        );
    }

    #[test]
    fn usage_rows_reject_limits_kinds_and_bad_presence() {
        let good = encode_usage_rows(&[(Dataset, Some(used(5, 1))), (User(7), None)]).unwrap();
        let user_row = 1 + 10 + QUOTA_USAGE_LEN;
        let mut limits_kind = good.clone();
        limits_kind[user_row] = 0x81;
        assert_eq!(kind(decode_usage_rows(&limits_kind)), ErrorKind::Corrupt);
        let mut presence = good;
        presence[user_row + 9] = 2;
        assert_eq!(kind(decode_usage_rows(&presence)), ErrorKind::Corrupt);
    }

    #[test]
    fn xattr_rows_charge_name_and_value() {
        for (name, value) in [
            (&b"a"[..], &b""[..]),
            (b"user.k", b"value"),
            (&[b'n'; 255], &[7; 65536]),
        ] {
            let plain = XattrValue {
                name: name.to_vec(),
                value: value.to_vec(),
            }
            .encode()
            .unwrap();
            let expected = u64::try_from(name.len() + value.len()).unwrap();
            assert_eq!(xattr_row_charge(plain.len(), false).unwrap(), expected);
            // NFDV header (44) and AEAD tag (16).
            assert_eq!(xattr_row_charge(plain.len() + 60, true).unwrap(), expected);
        }
        for (len, encrypted) in [(0, false), (7, false), (7 + 255 + 65537, false)] {
            assert_eq!(kind(xattr_row_charge(len, encrypted)), ErrorKind::Corrupt);
        }
        for len in [0, 59, 67, 60 + 7 + 255 + 65537] {
            assert_eq!(kind(xattr_row_charge(len, true)), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn create_charges_dataset_owner_and_group() {
        let mut d = QuotaDeltas::default();
        d.add(&charge(10, 20, 100)).unwrap();
        let rows = d.rows(|_| Ok(used(1, 1)), accept_usage).unwrap();
        assert_eq!(
            rows,
            [
                (Dataset, Some(used(101, 2))),
                (User(10), Some(used(101, 2))),
                (Group(20), Some(used(101, 2))),
            ]
        );
    }

    #[test]
    fn unchanged_charge_is_a_zero_delta() {
        let mut d = QuotaDeltas::default();
        assert!(d.is_zero());
        let c = charge(1, 1, 4096);
        d.replace(Some(&c), Some(&c)).unwrap();
        assert!(d.is_zero());
    }

    #[test]
    fn chown_moves_the_charge_and_lists_the_unchanged_dataset() {
        let mut d = QuotaDeltas::default();
        d.replace(Some(&charge(1, 9, 50)), Some(&charge(2, 9, 50)))
            .unwrap();
        assert!(!d.is_zero());
        assert_eq!(d.get(Dataset), delta(0, 0));
        assert_eq!(d.get(User(1)), delta(-50, -1));
        assert_eq!(d.get(User(2)), delta(50, 1));
        assert_eq!(d.get(Group(9)), delta(0, 0));
        let before = |s| {
            Ok(match s {
                User(2) => QuotaUsage::default(),
                _ => used(50, 1),
            })
        };
        let rows = d.rows(before, accept_usage).unwrap();
        assert_eq!(
            rows,
            [
                (Dataset, Some(used(50, 1))),
                (User(1), None),
                (User(2), Some(used(50, 1))),
            ]
        );
        encode_usage_rows(&rows).unwrap();
    }

    #[test]
    fn chown_of_owner_and_group_fits_the_row_limit() {
        let mut d = QuotaDeltas::default();
        d.replace(Some(&charge(1, 3, 5)), Some(&charge(2, 4, 5)))
            .unwrap();
        let rows = d.rows(|_| Ok(used(5, 1)), accept_usage).unwrap();
        assert_eq!(rows.len(), 5);
        assert!(rows.len() <= MAX_QUOTA_USAGE_ROWS);
    }

    #[test]
    fn a_counter_never_goes_below_zero_silently() {
        let mut d = QuotaDeltas::default();
        d.remove(&charge(1, 1, 10)).unwrap();
        assert_eq!(
            kind(d.rows(|_| Ok(used(9, 1)), accept_usage)),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(d.rows(|_| Ok(used(10, 0)), accept_usage)),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(used(u128::MAX, 0).after(delta(1, 0))),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn limits_refuse_only_growth_above_the_limit() {
        let limits = QuotaLimits {
            bytes: Some(100),
            inodes: Some(2),
        };
        // Exactly at the limit is allowed, one above is not.
        limits.check(&used(100, 2), delta(100, 1)).unwrap();
        for (after, change) in [
            (used(101, 2), delta(1, 0)),
            (used(100, 3), delta(0, 1)),
            // Freeing inodes does not pay for bytes.
            (used(101, 1), delta(1, -1)),
        ] {
            assert_eq!(
                kind(limits.check(&after, change)),
                ErrorKind::QuotaExceeded,
                "{after:?} {change:?}"
            );
        }
        // Already over: shrinking and unchanged counters pass.
        limits.check(&used(500, 9), delta(-1, 0)).unwrap();
        limits.check(&used(500, 9), delta(0, 0)).unwrap();
        limits.check(&used(500, 1), delta(-5, 1)).unwrap();
        // Unlimited, and a limit of zero.
        QuotaLimits::default()
            .check(&used(u128::MAX, u64::MAX), delta(1, 1))
            .unwrap();
        let none_allowed = QuotaLimits {
            bytes: None,
            inodes: Some(0),
        };
        assert_eq!(
            kind(none_allowed.check(&used(0, 1), delta(0, 1))),
            ErrorKind::QuotaExceeded
        );
    }

    #[test]
    fn a_refusing_check_stops_the_rows() {
        let mut d = QuotaDeltas::default();
        d.add(&charge(10, 20, 100)).unwrap();
        let limits = QuotaLimits {
            bytes: Some(99),
            inodes: None,
        };
        let refused = d.rows(
            |_| Ok(QuotaUsage::default()),
            |subject, change, after| match subject {
                Group(20) => limits.check(after, change),
                _ => Ok(()),
            },
        );
        assert_eq!(kind(refused), ErrorKind::QuotaExceeded);
    }

    /// Applying a history record by record gives the counters a recount of the survivors gives.
    #[test]
    fn incremental_counters_equal_a_recount() {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = |n: u64| {
            // splitmix64: deterministic, no dependency.
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) % n
        };
        let mut stored: BTreeMap<QuotaSubject, QuotaUsage> = BTreeMap::new();
        stored.insert(Dataset, QuotaUsage::default());
        let mut inodes: BTreeMap<u64, QuotaCharge> = BTreeMap::new();
        for step in 0..5_000 {
            // One record changes one or two inodes, as a replacing rename does.
            let mut d = QuotaDeltas::default();
            for _ in 0..=next(2) {
                let ino = next(40);
                let before = inodes.get(&ino).copied();
                let after = (next(4) != 0).then(|| {
                    let uid = u32::try_from(next(4)).unwrap();
                    let gid = u32::try_from(next(3)).unwrap();
                    charge(uid, gid, next(3) * (i64::MAX as u64))
                });
                d.replace(before.as_ref(), after.as_ref()).unwrap();
                match after {
                    Some(c) => inodes.insert(ino, c),
                    None => inodes.remove(&ino),
                };
            }
            if !d.is_zero() {
                let rows = d
                    .rows(
                        |s| Ok(stored.get(&s).copied().unwrap_or_default()),
                        accept_usage,
                    )
                    .unwrap();
                let rows = decode_usage_rows(&encode_usage_rows(&rows).unwrap()).unwrap();
                for (subject, usage) in rows {
                    match usage {
                        Some(u) => stored.insert(subject, u),
                        None => stored.remove(&subject),
                    };
                }
            }
            let mut recount = QuotaDeltas::default();
            for c in inodes.values() {
                recount.add(c).unwrap();
            }
            let recounted: BTreeMap<_, _> = recount
                .rows(|_| Ok(QuotaUsage::default()), accept_usage)
                .unwrap()
                .into_iter()
                .filter_map(|(s, u)| Some((s, u?)))
                .collect();
            assert_eq!(stored, recounted, "step {step}");
        }
    }
}
