// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Snapshot rows (`plan/phase-2/WP-2.5c.md` §2.2, §5.1): key layout and value codecs.
//!
//! All integers are big-endian. Every accepted value re-encodes to the same bytes.
//!
//! | Key | Value |
//! |---|---|
//! | `S` | [`SnapshotGlobal`] (16 bytes) |
//! | `S` ‖ snapshot id | [`SnapshotRecord`] (120 bytes + name) |
//! | `S` ‖ snapshot id ‖ domain id | [`SnapshotDomainRoot`] (44 bytes) |
//! | `H` ‖ snapshot id ‖ original key | before-image, see [`encode_preserved`] |

use std::ops::Bound;

use nerofs_core::error::{Error, ErrorKind, Result};
use nerofs_core::id::DomainId;
use nerofs_core::time::Timestamp;

use crate::schema::{
    PREFIX_ACL, PREFIX_CASEFOLD, PREFIX_COOKIE, PREFIX_DIRENT, PREFIX_INODE, PREFIX_MANIFEST,
    PREFIX_ORPHAN, PREFIX_SNAPSHOT, PREFIX_XATTR, Reader, SemanticProfile, corrupt,
    encode_timestamp, snapshot_key,
};

/// Key prefix of before-image rows (`H ‖ snapshot_id[8] ‖ original_key`).
pub const PREFIX_PRESERVED: u8 = b'H';

/// Prefixes whose rows are copied to `H` before their first change after a snapshot. Every such
/// key starts with `prefix ‖ inode_id[8]`, the inode itself or its parent directory.
pub const PROTECTED_PREFIXES: [u8; 8] = [
    PREFIX_INODE,
    PREFIX_DIRENT,
    PREFIX_COOKIE,
    PREFIX_CASEFOLD,
    PREFIX_XATTR,
    PREFIX_ACL,
    PREFIX_MANIFEST,
    PREFIX_ORPHAN,
];

/// `ro_compat` bit 0: the dataset has, or once had, snapshots. A writer that does not keep
/// before-images must not write to it.
///
/// This bit must NOT be added to [`crate::schema::SCHEMA_FORMAT`]`.known_ro_compat` until every
/// writer of a protected prefix goes through [`crate::cow::CowTxn`]: a binary that claims
/// the bit but skips the copies silently corrupts snapshots.
pub const RO_COMPAT_SNAPSHOTS: u64 = 1 << 0;

/// Encoded length of a [`SnapshotRecord`] without its name.
pub const SNAPSHOT_RECORD_LEN: usize = 120;
/// Encoded length of a [`SnapshotGlobal`].
pub const SNAPSHOT_STATE_LEN: usize = 16;
/// Encoded length of a [`SnapshotDomainRoot`].
pub const SNAPSHOT_DOMAIN_LEN: usize = 44;
/// Longest snapshot name in bytes.
pub const MAX_SNAPSHOT_NAME: usize = 255;

const SNAPSHOT_RECORD_VERSION: u8 = 1;
const SNAPSHOT_STATE_VERSION: u8 = 1;
const SNAPSHOT_DOMAIN_VERSION: u8 = 1;

/// `flags` bit 0: the root fields are valid.
const FLAG_SEALED: u16 = 1 << 0;
const KNOWN_SNAPSHOT_FLAGS: u16 = FLAG_SEALED;

const ROOT_ALG_NONE: u8 = 0;
/// The BLAKE3 tree of WP-2.5c §5.4.
const ROOT_ALG_BLAKE3_TREE: u8 = 1;

const PRESERVED_ABSENT: u8 = 0;
const PRESERVED_PRESENT: u8 = 1;

const RECORD_KEY_LEN: usize = 9;
const DOMAIN_ROOT_KEY_LEN: usize = 25;
/// `prefix(1) + inode_id(8)`: the shortest protected key.
const PROTECTED_KEY_MIN_LEN: usize = 9;

fn invalid(msg: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, msg)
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

// ---------------------------------------------------------------------------------------------
// Snapshot record (`S ‖ id`)
// ---------------------------------------------------------------------------------------------

/// Lifecycle state of a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SnapshotState {
    /// Usable: listed, viewable, restorable.
    Live = 1,
    /// Deleted; its before-image rows are being moved or dropped.
    Deleting = 2,
}

impl SnapshotState {
    /// Decodes a stored snapshot state byte.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for unknown values.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Live),
            2 => Ok(Self::Deleting),
            _ => Err(corrupt("unknown snapshot state")),
        }
    }
}

/// Who or what took a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SnapshotOrigin {
    /// A person.
    Manual = 1,
    /// A schedule.
    Schedule = 2,
    /// An alarm, such as one for many files changed at once.
    Alarm = 3,
    /// A backup that reads from it.
    Backup = 4,
    /// A restore, as a copy of the state it replaces.
    BeforeRestore = 5,
}

impl SnapshotOrigin {
    /// Decodes a stored origin byte.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for unknown values.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Manual),
            2 => Ok(Self::Schedule),
            3 => Ok(Self::Alarm),
            4 => Ok(Self::Backup),
            5 => Ok(Self::BeforeRestore),
            _ => Err(corrupt("unknown snapshot origin")),
        }
    }
}

/// Retention hold on a snapshot (`I-14`). Phase 6 adds the setter; readers honour every value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HoldMode {
    /// No hold.
    None = 0,
    /// Hold that a separate role can lift.
    Governance = 1,
    /// Hold that nobody can lift before it expires.
    Compliance = 2,
}

impl HoldMode {
    /// Decodes a stored hold mode byte.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for unknown values, so an unknown hold fails closed.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::Governance),
            2 => Ok(Self::Compliance),
            _ => Err(corrupt("unknown snapshot hold mode")),
        }
    }
}

/// Merkle root of a sealed snapshot and the totals it covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SnapshotRoot {
    /// Root of the BLAKE3 tree (WP-2.5c §5.4).
    pub root: [u8; 32],
    /// Inodes in the snapshot.
    pub inode_count: u64,
    /// Rows in the snapshot.
    pub row_count: u64,
    /// Erase domains in the snapshot.
    pub domain_count: u32,
}

/// Value of `S ‖ snapshot_id`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotRecord {
    /// Lifecycle state.
    pub state: SnapshotState,
    /// Who or what took the snapshot.
    pub origin: SnapshotOrigin,
    /// Snapshot id, equal to the id in the key; never 0.
    pub snapshot_id: u64,
    /// First inode id not yet allocated at creation; never 0.
    pub alloc_next: u64,
    /// Wall-clock creation time, informational only.
    pub created: Timestamp,
    /// Retention hold.
    pub hold_mode: HoldMode,
    /// End of the hold: `Some` and not the Unix epoch exactly when `hold_mode` is not
    /// [`HoldMode::None`].
    pub hold_until: Option<Timestamp>,
    /// When whoever took the snapshot no longer needs it, never the Unix epoch; `None` for no such
    /// time. It protects nothing, unlike a hold, and nothing is deleted because of it alone.
    pub keep_until: Option<Timestamp>,
    /// Semantic profile of the dataset at creation.
    pub profile: SemanticProfile,
    /// Root of the snapshot, `None` until sealed.
    pub sealed: Option<SnapshotRoot>,
    /// Snapshot name, see [`validate_snapshot_name`].
    pub name: String,
}

/// The [`SnapshotRecord::keep_until`] of a snapshot that a person wants to keep: the end of the year 9999.
pub const KEPT_FOR_GOOD: Timestamp = match Timestamp::new(253_402_300_799, 0) {
    Some(t) => t,
    None => Timestamp::UNIX_EPOCH,
};

impl SnapshotRecord {
    /// Whether a person wants to keep it although a schedule took it.
    #[must_use]
    pub fn is_kept(&self) -> bool {
        self.origin == SnapshotOrigin::Schedule && self.keep_until == Some(KEPT_FOR_GOOD)
    }

    /// Encodes the record into `120 + name.len()` big-endian bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for a value [`SnapshotRecord::decode`] would refuse: id or
    /// `alloc_next` 0, a hold without an end (or the reverse), or a bad name.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.snapshot_id == 0 {
            return Err(invalid("snapshot id must not be 0"));
        }
        if self.alloc_next == 0 {
            return Err(invalid("snapshot alloc_next must not be 0"));
        }
        let hold_until = match (self.hold_mode, self.hold_until) {
            (HoldMode::None, None) => Timestamp::UNIX_EPOCH,
            (HoldMode::None, Some(_)) => {
                return Err(invalid("snapshot hold_until is set without a hold"));
            }
            (_, Some(until)) if until != Timestamp::UNIX_EPOCH => until,
            _ => return Err(invalid("snapshot hold has no end time")),
        };
        if self.keep_until == Some(Timestamp::UNIX_EPOCH) {
            return Err(invalid("snapshot keep_until must not be the Unix epoch"));
        }
        let keep_until = self.keep_until.unwrap_or(Timestamp::UNIX_EPOCH);
        validate_snapshot_name(&self.name)?;
        let name_len = u16::try_from(self.name.len())
            .map_err(|_| invalid("snapshot name length must be 1..=255"))?;

        let mut flags = 0u16;
        if self.sealed.is_some() {
            flags |= FLAG_SEALED;
        }
        let (root_alg, root) = match self.sealed {
            Some(root) => (ROOT_ALG_BLAKE3_TREE, root),
            None => (
                ROOT_ALG_NONE,
                SnapshotRoot {
                    root: [0u8; 32],
                    inode_count: 0,
                    row_count: 0,
                    domain_count: 0,
                },
            ),
        };

        let mut out = Vec::with_capacity(SNAPSHOT_RECORD_LEN + self.name.len());
        out.push(SNAPSHOT_RECORD_VERSION);
        out.push(self.state as u8);
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&self.snapshot_id.to_be_bytes());
        out.extend_from_slice(&self.alloc_next.to_be_bytes());
        out.extend_from_slice(&encode_timestamp(self.created));
        out.push(self.hold_mode as u8);
        out.push(root_alg);
        out.push(self.origin as u8);
        out.push(0);
        out.extend_from_slice(&encode_timestamp(hold_until));
        out.push(self.profile.as_u8());
        out.extend_from_slice(&[0u8; 5]);
        out.extend_from_slice(&root.root);
        out.extend_from_slice(&root.inode_count.to_be_bytes());
        out.extend_from_slice(&root.row_count.to_be_bytes());
        out.extend_from_slice(&root.domain_count.to_be_bytes());
        out.extend_from_slice(&encode_timestamp(keep_until));
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(self.name.as_bytes());
        Ok(out)
    }

    /// Strictly decodes a snapshot record. The caller checks `snapshot_id` against the key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for an unknown version; [`ErrorKind::Corrupt`] for every
    /// other input that [`SnapshotRecord::encode`] cannot produce.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "snapshot record has the wrong length");
        check_version(r.u8()?, SNAPSHOT_RECORD_VERSION, "snapshot record")?;
        let state = SnapshotState::from_u8(r.u8()?)?;
        let flags = r.u16()?;
        if flags & !KNOWN_SNAPSHOT_FLAGS != 0 {
            return Err(corrupt("snapshot record has unknown flags"));
        }
        let snapshot_id = r.u64()?;
        if snapshot_id == 0 {
            return Err(corrupt("snapshot record holds snapshot id 0"));
        }
        let alloc_next = r.u64()?;
        if alloc_next == 0 {
            return Err(corrupt("snapshot record holds alloc_next 0"));
        }
        let created = r.timestamp()?;
        let hold_mode = HoldMode::from_u8(r.u8()?)?;
        let root_alg = r.u8()?;
        let origin = SnapshotOrigin::from_u8(r.u8()?)?;
        if r.u8()? != 0 {
            return Err(corrupt("snapshot record reserved bytes are not 0"));
        }
        let hold_raw = r.timestamp()?;
        let hold_until = match (hold_mode, hold_raw == Timestamp::UNIX_EPOCH) {
            (HoldMode::None, true) => None,
            (HoldMode::None, false) => {
                return Err(corrupt("snapshot record has hold_until without a hold"));
            }
            (_, true) => return Err(corrupt("snapshot record hold has no end time")),
            (_, false) => Some(hold_raw),
        };
        let profile = SemanticProfile::from_u8(r.u8()?)?;
        if r.take::<5>()? != [0u8; 5] {
            return Err(corrupt("snapshot record reserved bytes are not 0"));
        }
        let root = SnapshotRoot {
            root: r.take::<32>()?,
            inode_count: r.u64()?,
            row_count: r.u64()?,
            domain_count: r.u32()?,
        };
        let sealed = if flags & FLAG_SEALED != 0 {
            if root_alg != ROOT_ALG_BLAKE3_TREE {
                return Err(corrupt("sealed snapshot has an unknown root algorithm"));
            }
            Some(root)
        } else {
            if root_alg != ROOT_ALG_NONE
                || root.root != [0u8; 32]
                || root.inode_count != 0
                || root.row_count != 0
                || root.domain_count != 0
            {
                return Err(corrupt("unsealed snapshot has root fields"));
            }
            None
        };
        let keep_until = Some(r.timestamp()?).filter(|t| *t != Timestamp::UNIX_EPOCH);
        let name_len = usize::from(r.u16()?);
        let name = std::str::from_utf8(r.take_slice(name_len)?)
            .map_err(|_| corrupt("snapshot name is not valid UTF-8"))?;
        r.finish()?;
        validate_snapshot_name(name).map_err(|_| corrupt("snapshot record has an invalid name"))?;
        Ok(Self {
            state,
            origin,
            keep_until,
            snapshot_id,
            alloc_next,
            created,
            hold_mode,
            hold_until,
            profile,
            sealed,
            name: name.to_owned(),
        })
    }
}

/// Checks a snapshot name: 1 to 255 bytes, no control character (Unicode category `Cc`).
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if a rule is broken.
pub fn validate_snapshot_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_SNAPSHOT_NAME {
        return Err(invalid("snapshot name length must be 1..=255"));
    }
    if name.chars().any(char::is_control) {
        return Err(invalid("snapshot name contains a control character"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Dataset-wide state (`S`) and domain roots (`S ‖ id ‖ domain`)
// ---------------------------------------------------------------------------------------------

/// Value of the bare key `S`. An absent row equals the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SnapshotGlobal {
    /// Number of restores started on this dataset.
    pub restore_epoch: u32,
    /// Snapshot being restored. `Some(0)` is not a valid value; it encodes like `None`.
    pub restoring_id: Option<u64>,
}

impl SnapshotGlobal {
    /// Encodes the state into exactly 16 big-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; SNAPSHOT_STATE_LEN] {
        let mut out = [0u8; SNAPSHOT_STATE_LEN];
        out[0] = SNAPSHOT_STATE_VERSION;
        out[4..8].copy_from_slice(&self.restore_epoch.to_be_bytes());
        out[8..16].copy_from_slice(&self.restoring_id.unwrap_or(0).to_be_bytes());
        out
    }

    /// Strictly decodes the 16-byte state.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for an unknown version; [`ErrorKind::Corrupt`] for a
    /// wrong length or non-zero reserved bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "snapshot state must be 16 bytes");
        check_version(r.u8()?, SNAPSHOT_STATE_VERSION, "snapshot state")?;
        if r.take::<3>()? != [0u8; 3] {
            return Err(corrupt("snapshot state reserved bytes are not 0"));
        }
        let restore_epoch = r.u32()?;
        let restoring = r.u64()?;
        r.finish()?;
        Ok(Self {
            restore_epoch,
            restoring_id: (restoring != 0).then_some(restoring),
        })
    }
}

/// Value of `S ‖ snapshot_id ‖ domain_id`: the subtree root of one erase domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SnapshotDomainRoot {
    /// Inodes of the domain in the snapshot.
    pub inode_count: u64,
    /// Root of the domain's subtree (WP-2.5c §5.4).
    pub subroot: [u8; 32],
}

impl SnapshotDomainRoot {
    /// Encodes the root into exactly 44 big-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; SNAPSHOT_DOMAIN_LEN] {
        let mut out = [0u8; SNAPSHOT_DOMAIN_LEN];
        out[0] = SNAPSHOT_DOMAIN_VERSION;
        out[4..12].copy_from_slice(&self.inode_count.to_be_bytes());
        out[12..44].copy_from_slice(&self.subroot);
        out
    }

    /// Strictly decodes a 44-byte domain root.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for an unknown version; [`ErrorKind::Corrupt`] for a
    /// wrong length or non-zero reserved bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "snapshot domain root must be 44 bytes");
        check_version(r.u8()?, SNAPSHOT_DOMAIN_VERSION, "snapshot domain root")?;
        if r.take::<3>()? != [0u8; 3] {
            return Err(corrupt("snapshot domain root reserved bytes are not 0"));
        }
        let inode_count = r.u64()?;
        let subroot = r.take::<32>()?;
        r.finish()?;
        Ok(Self {
            inode_count,
            subroot,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// `S` keys
// ---------------------------------------------------------------------------------------------

/// A parsed key of prefix `S`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SnapshotKey {
    /// `S`: [`SnapshotGlobal`].
    Global,
    /// `S ‖ snapshot_id`: [`SnapshotRecord`].
    Record(u64),
    /// `S ‖ snapshot_id ‖ domain_id`: [`SnapshotDomainRoot`].
    Domain(u64, DomainId),
}

/// The key of the dataset-wide snapshot state: `S` alone.
#[must_use]
pub fn snapshot_global_key() -> Vec<u8> {
    vec![PREFIX_SNAPSHOT]
}

/// The key of one domain root: `S ‖ snapshot_id ‖ domain_id`.
#[must_use]
pub fn snapshot_domain_key(id: u64, domain: DomainId) -> Vec<u8> {
    let mut key = Vec::with_capacity(DOMAIN_ROOT_KEY_LEN);
    key.push(PREFIX_SNAPSHOT);
    key.extend_from_slice(&id.to_be_bytes());
    key.extend_from_slice(&domain.to_bytes());
    key
}

/// Key range of all domain roots of snapshot `id`, without its record row `S ‖ id`.
#[must_use]
pub fn snapshot_domain_range(id: u64) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    let end = match id.checked_add(1) {
        Some(next) => snapshot_key(next),
        None => vec![PREFIX_SNAPSHOT + 1],
    };
    (Bound::Excluded(snapshot_key(id)), Bound::Excluded(end))
}

/// Parses any key of prefix `S`; its length tells the three kinds apart.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for a wrong prefix or length, or snapshot id 0.
pub fn parse_any_snapshot_key(key: &[u8]) -> Result<SnapshotKey> {
    let mut r = Reader::new(key, "snapshot key must be 1, 9 or 25 bytes");
    if r.u8()? != PREFIX_SNAPSHOT {
        return Err(corrupt("snapshot key has wrong prefix"));
    }
    if r.rest.is_empty() {
        return Ok(SnapshotKey::Global);
    }
    let id = r.u64()?;
    if id == 0 {
        return Err(corrupt("snapshot key holds snapshot id 0"));
    }
    if r.rest.is_empty() {
        return Ok(SnapshotKey::Record(id));
    }
    let domain = DomainId::from_bytes(r.take::<16>()?);
    r.finish()?;
    Ok(SnapshotKey::Domain(id, domain))
}

// ---------------------------------------------------------------------------------------------
// Before-image rows (`H`)
// ---------------------------------------------------------------------------------------------

/// Whether rows with this key prefix are preserved by snapshots.
#[must_use]
pub fn is_protected_prefix(prefix: u8) -> bool {
    PROTECTED_PREFIXES.contains(&prefix)
}

/// The raw inode id (possibly 0) after the prefix of a protected key; `None` if the prefix is
/// not protected or the key is shorter than 9 bytes.
#[must_use]
pub fn protected_inode(key: &[u8]) -> Option<u64> {
    let (prefix, rest) = key.split_first()?;
    if !is_protected_prefix(*prefix) {
        return None;
    }
    rest.first_chunk::<8>().map(|raw| u64::from_be_bytes(*raw))
}

/// The key of the before-image of `original` in snapshot `snapshot_id`. `original` must be a
/// protected key, otherwise [`parse_preserved_key`] refuses the result.
#[must_use]
pub fn preserved_key(snapshot_id: u64, original: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(RECORD_KEY_LEN + original.len());
    key.push(PREFIX_PRESERVED);
    key.extend_from_slice(&snapshot_id.to_be_bytes());
    key.extend_from_slice(original);
    key
}

/// Parses a before-image key into the snapshot id and the original key.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for a wrong prefix, snapshot id 0, or an original key that is not a
/// protected key of at least 9 bytes with a non-zero inode id.
pub fn parse_preserved_key(key: &[u8]) -> Result<(u64, &[u8])> {
    let mut r = Reader::new(key, "preserved key is too short");
    if r.u8()? != PREFIX_PRESERVED {
        return Err(corrupt("preserved key has wrong prefix"));
    }
    let id = r.u64()?;
    if id == 0 {
        return Err(corrupt("preserved key holds snapshot id 0"));
    }
    let original = r.rest;
    if original.len() < PROTECTED_KEY_MIN_LEN {
        return Err(corrupt("preserved key holds a too short original key"));
    }
    match protected_inode(original) {
        None => Err(corrupt("preserved key holds an unprotected original key")),
        Some(0) => Err(corrupt("preserved key holds inode id 0")),
        Some(_) => Ok((id, original)),
    }
}

/// Encodes a before-image: `0` if the row did not exist, else `1 ‖ stored bytes` verbatim.
#[must_use]
pub fn encode_preserved(value: Option<&[u8]>) -> Vec<u8> {
    match value {
        None => vec![PRESERVED_ABSENT],
        Some(bytes) => {
            let mut out = Vec::with_capacity(1 + bytes.len());
            out.push(PRESERVED_PRESENT);
            out.extend_from_slice(bytes);
            out
        }
    }
}

/// Decodes a before-image; `None` means that the row did not exist.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for an empty input, an unknown tag, or bytes after the absent tag.
pub fn decode_preserved(raw: &[u8]) -> Result<Option<&[u8]>> {
    match raw.split_first() {
        Some((&PRESERVED_ABSENT, [])) => Ok(None),
        Some((&PRESERVED_ABSENT, _)) => Err(corrupt("absent before-image has trailing bytes")),
        Some((&PRESERVED_PRESENT, bytes)) => Ok(Some(bytes)),
        Some(_) => Err(corrupt("unknown before-image tag")),
        None => Err(corrupt("before-image is empty")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{bounds_valid, in_bounds};
    use crate::schema::{
        PREFIX_ALLOC, PREFIX_CARVED, PREFIX_CHECKPOINT, PREFIX_DEDUP, PREFIX_DOMAIN,
        PREFIX_DRAINED, PREFIX_EPOCH, PREFIX_FORMAT, PREFIX_INDEX, PREFIX_PROFILE, PREFIX_PROTOCOL,
        PREFIX_QUOTA, PREFIX_REMOTE_PACK, PREFIX_STATE,
    };

    fn kind<T: std::fmt::Debug>(r: Result<T>) -> ErrorKind {
        r.unwrap_err().kind()
    }

    fn ts(s: i64, n: u32) -> Timestamp {
        Timestamp::new(s, n).unwrap()
    }

    fn plain() -> SnapshotRecord {
        SnapshotRecord {
            state: SnapshotState::Live,
            origin: SnapshotOrigin::Manual,
            keep_until: None,
            snapshot_id: 0x0102_0304_0506_0708,
            alloc_next: 0x1112_1314_1516_1718,
            created: ts(0x2122_2324_2526_2728, 0x0A0B_0C0D),
            hold_mode: HoldMode::None,
            hold_until: None,
            profile: SemanticProfile::Posix,
            sealed: None,
            name: "a".to_owned(),
        }
    }

    fn full() -> SnapshotRecord {
        SnapshotRecord {
            state: SnapshotState::Deleting,
            origin: SnapshotOrigin::Schedule,
            keep_until: Some(ts(-3, 9)),
            hold_mode: HoldMode::Compliance,
            hold_until: Some(ts(-2, 7)),
            profile: SemanticProfile::Mixed,
            sealed: Some(SnapshotRoot {
                root: [0xAB; 32],
                inode_count: 0x3132_3334_3536_3738,
                row_count: 0x4142_4344_4546_4748,
                domain_count: 0x5152_5354,
            }),
            name: "nightly è".to_owned(),
            ..plain()
        }
    }

    /// The error kind after overwriting `bytes` at `offset`.
    fn patched(bytes: &[u8], offset: usize, patch: &[u8]) -> ErrorKind {
        let mut b = bytes.to_vec();
        b[offset..offset + patch.len()].copy_from_slice(patch);
        kind(SnapshotRecord::decode(&b))
    }

    #[test]
    fn record_golden_unsealed() {
        let b = plain().encode().unwrap();
        let mut want = vec![1, 1, 0, 0];
        want.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        want.extend_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
        want.extend_from_slice(&[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]);
        want.extend_from_slice(&[0x0A, 0x0B, 0x0C, 0x0D]);
        want.extend_from_slice(&[0, 0, 1, 0]); // hold mode, root alg, origin, reserved
        want.extend_from_slice(&[0; 12]); // hold_until
        want.push(1);
        want.extend_from_slice(&[0; 69]); // reserved, root, three counts, keep_until
        want.extend_from_slice(&[0, 1, b'a']);
        assert_eq!(b, want);
        assert_eq!(b.len(), SNAPSHOT_RECORD_LEN + 1);
    }

    #[test]
    fn record_golden_offsets_full() {
        let b = full().encode().unwrap();
        assert_eq!(b[0], 1);
        assert_eq!(b[1], 2);
        assert_eq!(b[2..4], [0, 1]);
        assert_eq!(b[4..12], 0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(b[12..20], 0x1112_1314_1516_1718u64.to_be_bytes());
        assert_eq!(b[20..28], 0x2122_2324_2526_2728i64.to_be_bytes());
        assert_eq!(b[28..32], 0x0A0B_0C0Du32.to_be_bytes());
        assert_eq!(b[32], 2);
        assert_eq!(b[33], 1);
        assert_eq!(b[34..36], [2, 0]);
        assert_eq!(b[36..44], (-2i64).to_be_bytes());
        assert_eq!(b[44..48], 7u32.to_be_bytes());
        assert_eq!(b[48], 3);
        assert_eq!(b[49..54], [0; 5]);
        assert_eq!(b[54..86], [0xAB; 32]);
        assert_eq!(b[86..94], 0x3132_3334_3536_3738u64.to_be_bytes());
        assert_eq!(b[94..102], 0x4142_4344_4546_4748u64.to_be_bytes());
        assert_eq!(b[102..106], 0x5152_5354u32.to_be_bytes());
        assert_eq!(b[106..114], (-3i64).to_be_bytes());
        assert_eq!(b[114..118], 9u32.to_be_bytes());
        assert_eq!(b[118..120], 10u16.to_be_bytes());
        assert_eq!(&b[120..], "nightly è".as_bytes());
    }

    #[test]
    fn record_round_trips() {
        let mut long = plain();
        long.name = "x".repeat(MAX_SNAPSHOT_NAME);
        let mut governance = plain();
        governance.hold_mode = HoldMode::Governance;
        governance.hold_until = Some(ts(0, 1));
        let origins = (1..=5).map(|raw| {
            let origin = SnapshotOrigin::from_u8(raw).unwrap();
            assert_eq!(origin as u8, raw);
            SnapshotRecord { origin, ..plain() }
        });
        for rec in [plain(), full(), long, governance]
            .into_iter()
            .chain(origins)
        {
            let b = rec.encode().unwrap();
            let back = SnapshotRecord::decode(&b).unwrap();
            assert_eq!(back, rec);
            assert_eq!(back.encode().unwrap(), b);
        }
    }

    #[test]
    fn record_rejects_bad_header_fields() {
        let b = plain().encode().unwrap();
        for version in [0, 2] {
            assert_eq!(patched(&b, 0, &[version]), ErrorKind::UnsupportedFormat);
        }
        for state in [0, 3] {
            assert_eq!(patched(&b, 1, &[state]), ErrorKind::Corrupt);
        }
        for flags in [0x0002u16, 0x8000] {
            assert_eq!(patched(&b, 2, &flags.to_be_bytes()), ErrorKind::Corrupt);
        }
        assert_eq!(patched(&b, 4, &[0; 8]), ErrorKind::Corrupt); // snapshot_id 0
        assert_eq!(patched(&b, 12, &[0; 8]), ErrorKind::Corrupt); // alloc_next 0
        assert_eq!(
            patched(&b, 28, &1_000_000_000u32.to_be_bytes()),
            ErrorKind::Corrupt
        );
        for profile in [0, 4] {
            assert_eq!(patched(&b, 48, &[profile]), ErrorKind::Corrupt);
        }
        for origin in [0, 6] {
            assert_eq!(patched(&b, 34, &[origin]), ErrorKind::Corrupt);
        }
        // Nanoseconds out of range in keep_until.
        assert_eq!(patched(&b, 114, &[0xFF; 4]), ErrorKind::Corrupt);
        for reserved in [35, 49, 50, 51, 52, 53] {
            assert_eq!(patched(&b, reserved, &[1]), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn record_rejects_inconsistent_hold() {
        let b = plain().encode().unwrap();
        assert_eq!(patched(&b, 32, &[3]), ErrorKind::Corrupt); // unknown mode
        assert_eq!(patched(&b, 32, &[1]), ErrorKind::Corrupt); // hold without an end
        assert_eq!(patched(&b, 43, &[1]), ErrorKind::Corrupt); // seconds without a hold
        assert_eq!(patched(&b, 47, &[1]), ErrorKind::Corrupt); // nanoseconds without a hold
        let held = full().encode().unwrap();
        assert_eq!(patched(&held, 36, &[0; 12]), ErrorKind::Corrupt);
        assert_eq!(
            patched(&held, 44, &1_000_000_000u32.to_be_bytes()),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn record_rejects_inconsistent_seal() {
        let b = plain().encode().unwrap();
        // Unsealed: root_alg, root, inode_count, row_count and domain_count must all be 0.
        for offset in [33, 54, 85, 93, 101, 105] {
            assert_eq!(patched(&b, offset, &[1]), ErrorKind::Corrupt);
        }
        let sealed = full().encode().unwrap();
        for alg in [0, 2] {
            assert_eq!(patched(&sealed, 33, &[alg]), ErrorKind::Corrupt);
        }
        assert_eq!(patched(&sealed, 2, &[0, 0]), ErrorKind::Corrupt); // flag cleared
    }

    #[test]
    fn record_rejects_bad_name_and_length() {
        let b = plain().encode().unwrap();
        assert_eq!(patched(&b, 120, b"\n"), ErrorKind::Corrupt);
        assert_eq!(patched(&b, 120, &[0xFF]), ErrorKind::Corrupt);
        assert_eq!(patched(&b, 118, &[0, 2]), ErrorKind::Corrupt);
        // Empty name with a consistent length.
        let mut empty = b[..SNAPSHOT_RECORD_LEN].to_vec();
        empty[119] = 0;
        assert_eq!(kind(SnapshotRecord::decode(&empty)), ErrorKind::Corrupt);
        // 256-byte name with a consistent length.
        let mut long = b[..SNAPSHOT_RECORD_LEN].to_vec();
        long[118..120].copy_from_slice(&256u16.to_be_bytes());
        long.extend_from_slice(&[b'x'; 256]);
        assert_eq!(kind(SnapshotRecord::decode(&long)), ErrorKind::Corrupt);

        for n in 0..b.len() {
            assert_eq!(kind(SnapshotRecord::decode(&b[..n])), ErrorKind::Corrupt);
        }
        let mut trailing = b;
        trailing.push(0);
        assert_eq!(kind(SnapshotRecord::decode(&trailing)), ErrorKind::Corrupt);
    }

    #[test]
    fn record_encode_refuses_what_decode_refuses() {
        let edits: [fn(&mut SnapshotRecord); 8] = [
            |r| r.snapshot_id = 0,
            |r| r.alloc_next = 0,
            |r| r.hold_until = Some(Timestamp::UNIX_EPOCH),
            |r| r.hold_mode = HoldMode::Governance,
            |r| {
                r.hold_mode = HoldMode::Compliance;
                r.hold_until = Some(Timestamp::UNIX_EPOCH);
            },
            |r| r.keep_until = Some(Timestamp::UNIX_EPOCH),
            |r| r.name.clear(),
            |r| r.name = "x".repeat(256),
        ];
        for edit in edits {
            let mut rec = plain();
            edit(&mut rec);
            assert_eq!(kind(rec.encode()), ErrorKind::InvalidArgument);
        }
    }

    #[test]
    fn name_rules() {
        for ok in ["a", "a/b", ".", "with space", "è"] {
            validate_snapshot_name(ok).unwrap();
        }
        validate_snapshot_name(&"x".repeat(255)).unwrap();
        for bad in ["", "a\0", "\t", "a\u{7f}", "\u{85}"] {
            assert_eq!(
                kind(validate_snapshot_name(bad)),
                ErrorKind::InvalidArgument
            );
        }
        // The limit counts bytes, not characters.
        assert_eq!(
            kind(validate_snapshot_name(&"è".repeat(128))),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn global_state_codec() {
        let idle = SnapshotGlobal::default();
        assert_eq!(idle.restore_epoch, 0);
        assert_eq!(idle.restoring_id, None);
        let busy = SnapshotGlobal {
            restore_epoch: 0x0102_0304,
            restoring_id: Some(0x1112_1314_1516_1718),
        };
        let golden = [
            1, 0, 0, 0, 1, 2, 3, 4, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        ];
        assert_eq!(busy.encode(), golden);
        for g in [idle, busy] {
            assert_eq!(SnapshotGlobal::decode(&g.encode()).unwrap(), g);
        }

        let mut b = golden;
        b[0] = 2;
        assert_eq!(
            kind(SnapshotGlobal::decode(&b)),
            ErrorKind::UnsupportedFormat
        );
        for reserved in 1..4 {
            let mut b = golden;
            b[reserved] = 1;
            assert_eq!(kind(SnapshotGlobal::decode(&b)), ErrorKind::Corrupt);
        }
        assert_eq!(
            kind(SnapshotGlobal::decode(&golden[..15])),
            ErrorKind::Corrupt
        );
        assert_eq!(kind(SnapshotGlobal::decode(&[1; 17])), ErrorKind::Corrupt);
        let mut long = golden.to_vec();
        long.push(0);
        assert_eq!(kind(SnapshotGlobal::decode(&long)), ErrorKind::Corrupt);
    }

    #[test]
    fn domain_root_codec() {
        let root = SnapshotDomainRoot {
            inode_count: 0x0102_0304_0506_0708,
            subroot: [0xCD; 32],
        };
        let b = root.encode();
        assert_eq!(b[..4], [1, 0, 0, 0]);
        assert_eq!(b[4..12], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(b[12..], [0xCD; 32]);
        assert_eq!(SnapshotDomainRoot::decode(&b).unwrap(), root);

        let mut version = b;
        version[0] = 0;
        assert_eq!(
            kind(SnapshotDomainRoot::decode(&version)),
            ErrorKind::UnsupportedFormat
        );
        for reserved in 1..4 {
            let mut bad = b;
            bad[reserved] = 1;
            assert_eq!(kind(SnapshotDomainRoot::decode(&bad)), ErrorKind::Corrupt);
        }
        assert_eq!(
            kind(SnapshotDomainRoot::decode(&b[..43])),
            ErrorKind::Corrupt
        );
        let mut long = b.to_vec();
        long.push(0);
        assert_eq!(kind(SnapshotDomainRoot::decode(&long)), ErrorKind::Corrupt);
    }

    #[test]
    fn snapshot_keys_golden_and_parse() {
        let dom = DomainId::from_bytes([0x22; 16]);
        assert_eq!(snapshot_global_key(), b"S");
        let key = snapshot_domain_key(9, dom);
        assert_eq!(key.len(), 25);
        assert_eq!(key[..9], [b'S', 0, 0, 0, 0, 0, 0, 0, 9]);
        assert_eq!(key[9..], [0x22; 16]);

        assert_eq!(parse_any_snapshot_key(b"S").unwrap(), SnapshotKey::Global);
        assert_eq!(
            parse_any_snapshot_key(&snapshot_key(9)).unwrap(),
            SnapshotKey::Record(9)
        );
        assert_eq!(
            parse_any_snapshot_key(&key).unwrap(),
            SnapshotKey::Domain(9, dom)
        );

        let mut long = key.clone();
        long.push(0);
        for bad in [
            Vec::new(),
            b"T".to_vec(),
            key[..8].to_vec(),
            key[..10].to_vec(),
            key[..24].to_vec(),
            long,
            snapshot_key(0),
            snapshot_domain_key(0, dom),
        ] {
            assert_eq!(kind(parse_any_snapshot_key(&bad)), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn domain_range_holds_only_the_domain_rows() {
        let low = DomainId::from_bytes([0; 16]);
        let high = DomainId::from_bytes([0xFF; 16]);
        for id in [1, 9, 0xFF, u64::MAX - 1, u64::MAX] {
            let (start, end) = snapshot_domain_range(id);
            let start = start.as_ref().map(Vec::as_slice);
            let end = end.as_ref().map(Vec::as_slice);
            assert!(bounds_valid(start, end));
            for dom in [low, high] {
                assert!(in_bounds(&snapshot_domain_key(id, dom), start, end));
                assert!(!in_bounds(&snapshot_domain_key(id - 1, dom), start, end));
                if let Some(next) = id.checked_add(1) {
                    assert!(!in_bounds(&snapshot_domain_key(next, dom), start, end));
                }
            }
            assert!(!in_bounds(&snapshot_key(id), start, end));
            if let Some(next) = id.checked_add(1) {
                assert!(!in_bounds(&snapshot_key(next), start, end));
            }
            assert!(!in_bounds(&snapshot_global_key(), start, end));
            assert!(!in_bounds(b"T", start, end));
        }
    }

    #[test]
    fn preserved_keys_sort_by_snapshot_then_original() {
        let a = [b"D".as_slice(), &2u64.to_be_bytes(), b"zz"].concat();
        let b = [b"I".as_slice(), &1u64.to_be_bytes()].concat();
        let sorted = [
            preserved_key(1, &a),
            preserved_key(1, &b),
            preserved_key(2, &a),
            preserved_key(256, &a),
        ];
        assert!(sorted.is_sorted());
    }

    #[test]
    fn preserved_key_codec() {
        let original = [b"D".as_slice(), &0x0102u64.to_be_bytes(), b"name"].concat();
        let key = preserved_key(7, &original);
        assert_eq!(key[..9], [b'H', 0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(key[9..], original);
        assert_eq!(parse_preserved_key(&key).unwrap(), (7, original.as_slice()));
        for prefix in PROTECTED_PREFIXES {
            let original = [[prefix].as_slice(), &1u64.to_be_bytes()].concat();
            let key = preserved_key(1, &original);
            assert_eq!(parse_preserved_key(&key).unwrap(), (1, original.as_slice()));
        }

        let mut wrong_prefix = key.clone();
        wrong_prefix[0] = b'S';
        let unprotected = [b"T".as_slice(), &1u64.to_be_bytes()].concat();
        let inode_zero = [b"I".as_slice(), &0u64.to_be_bytes()].concat();
        for bad in [
            Vec::new(),
            wrong_prefix,
            key[..5].to_vec(),
            key[..9].to_vec(),
            key[..17].to_vec(),
            preserved_key(0, &original),
            preserved_key(7, &unprotected),
            preserved_key(7, &inode_zero),
        ] {
            assert_eq!(kind(parse_preserved_key(&bad)), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn preserved_value_codec() {
        assert_eq!(encode_preserved(None), [0]);
        assert_eq!(encode_preserved(Some(b"")), [1]);
        assert_eq!(encode_preserved(Some(b"ab")), [1, b'a', b'b']);
        for value in [None, Some(b"".as_slice()), Some(b"ab".as_slice())] {
            assert_eq!(decode_preserved(&encode_preserved(value)).unwrap(), value);
        }
        for bad in [b"".as_slice(), &[0, 0], &[2], &[2, 1]] {
            assert_eq!(kind(decode_preserved(bad)), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn protected_inode_needs_prefix_and_id() {
        let key = [b"X".as_slice(), &5u64.to_be_bytes(), b"tail"].concat();
        assert_eq!(protected_inode(&key), Some(5));
        assert_eq!(protected_inode(&key[..9]), Some(5));
        assert_eq!(protected_inode(&key[..8]), None);
        assert_eq!(protected_inode(b""), None);
        assert_eq!(protected_inode(&snapshot_key(5)), None);
        assert_eq!(protected_inode(&[b'I', 0, 0, 0, 0, 0, 0, 0, 0]), Some(0));
    }

    /// Every key prefix is classified here on purpose. A new `PREFIX_*` constant fails this test
    /// until someone decides whether snapshots must preserve its rows (WP-2.5c §2.2).
    #[test]
    fn every_prefix_is_classified() {
        const CLASSES: [(u8, bool); 24] = [
            (PREFIX_INODE, true),
            (PREFIX_DIRENT, true),
            (PREFIX_COOKIE, true),
            (PREFIX_CASEFOLD, true),
            (PREFIX_XATTR, true),
            (PREFIX_ACL, true),
            (PREFIX_MANIFEST, true),
            (PREFIX_ORPHAN, true),
            (PREFIX_FORMAT, false),
            (PREFIX_PROFILE, false),
            (PREFIX_ALLOC, false),
            (PREFIX_CHECKPOINT, false),
            (PREFIX_CARVED, false),
            (PREFIX_DRAINED, false),
            (PREFIX_EPOCH, false),
            (PREFIX_REMOTE_PACK, false),
            (PREFIX_DOMAIN, false),
            (PREFIX_DEDUP, false),
            (PREFIX_PROTOCOL, false),
            (PREFIX_QUOTA, false),
            (PREFIX_SNAPSHOT, false),
            (PREFIX_PRESERVED, false),
            (PREFIX_STATE, false),
            (PREFIX_INDEX, false),
        ];
        /// Scrub state (WP-2.5b); its constant may not exist yet.
        const SCRUB: u8 = b'B';

        for (prefix, protected) in CLASSES {
            assert_eq!(is_protected_prefix(prefix), protected, "{prefix:#04x}");
        }
        assert!(!is_protected_prefix(SCRUB));
        assert_eq!(&PROTECTED_PREFIXES, b"IDRCXAMZ");

        let mut declared = Vec::new();
        for source in [
            include_str!("schema.rs"),
            include_str!("schema_crypto.rs"),
            include_str!("profile.rs"),
            include_str!("snapshot.rs"),
        ] {
            for line in source.lines() {
                if let Some(rest) = line.strip_prefix("pub const PREFIX_") {
                    let (_, value) = rest.split_once("= b'").unwrap();
                    declared.push(value.as_bytes()[0]);
                }
            }
        }
        for prefix in &declared {
            assert!(
                *prefix == SCRUB || CLASSES.iter().any(|(p, _)| p == prefix),
                "prefix {prefix:#04x} is not classified"
            );
        }
        for (prefix, _) in CLASSES {
            let count = declared.iter().filter(|p| **p == prefix).count();
            assert_eq!(count, 1, "{prefix:#04x} must be declared exactly once");
        }
    }
}
