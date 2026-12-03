// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Schema version 1 of the metadata engine: key layout and value codecs (WP-1.5 §2, §3.2, §7.1),
//! with the mini-beta extension MB-3 behind incompat bit [`INCOMPAT_MB3`]
//! (`plan/mini-beta/WP-MB3.md` §3).
//!
//! All integers are big-endian. Every decoder consumes its input exactly: short or trailing input
//! is [`ErrorKind::Corrupt`]. v1 writes only the prefixes `F`, `N`, `K`, `I`, `D`, `R` and `E`.
//!
//! | Key | Value |
//! |---|---|
//! | `F` | [`FormatRecord`] (42 bytes) |
//! | `N` | `u64` inode-id reservation limit |
//! | `K` | `u64` data-synced LSN |
//! | `E` | `u64` boot epoch (R-MB3-14) |
//! | `I` ‖ inode id | [`InodeRecord`] (99 bytes + symlink target + verifier tail) |
//! | `D` ‖ parent id ‖ name | [`Dirent`] (17 bytes: child, type, cookie) |
//! | `R` ‖ parent id ‖ cookie | [`CookieEntry`] (child, type, name): the readdir cookie index |

use std::ops::Bound;

use nerofs_core::error::{Error, ErrorKind, Result};
use nerofs_core::format::{Access, FormatStamp, FormatSupport};
use nerofs_core::id::{DatasetId, Generation, InodeId, Lsn};
use nerofs_core::time::Timestamp;

/// Key prefix of the schema stamp.
pub const PREFIX_FORMAT: u8 = b'F';
/// Key prefix of the inode-id reservation limit.
pub const PREFIX_ALLOC: u8 = b'N';
/// Key prefix of the data-synced LSN.
pub const PREFIX_CHECKPOINT: u8 = b'K';
/// Key prefix of inode records.
pub const PREFIX_INODE: u8 = b'I';
/// Key prefix of directory entries.
pub const PREFIX_DIRENT: u8 = b'D';
/// Key prefix of the readdir cookie index (MB-3, R-MB3-3).
pub const PREFIX_COOKIE: u8 = b'R';
/// Key prefix of the boot epoch (MB-3, R-MB3-14).
pub const PREFIX_EPOCH: u8 = b'E';

/// The `incompat` feature bit of MB-3 datasets: symlinks, link counts, cookies and payload
/// version 2 (R-MB3-1). The binary requires it: a stamp without it is a Phase 1 dataset.
pub const INCOMPAT_MB3: u64 = 1;

/// What this binary understands of the schema stamp (`F`).
pub const SCHEMA_FORMAT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: INCOMPAT_MB3,
};

/// Longest entry name in bytes (PC-3).
pub const MAX_NAME: usize = 255;
/// Longest symlink target in bytes (R-MB3-7).
pub const MAX_SYMLINK_TARGET: usize = 4096;

/// Encoded size of a [`FormatRecord`].
pub const FORMAT_RECORD_LEN: usize = FormatStamp::ENCODED_LEN + 16;
/// Encoded size of the fixed header of an [`InodeRecord`] (a directory or a regular file without
/// verifier is exactly this long).
pub const INODE_RECORD_LEN: usize = 99;
/// Length of the exclusive-create verifier tail.
pub const CREATE_VERIFIER_LEN: usize = 8;
/// Longest encoded [`InodeRecord`]: header, longest symlink target, no verifier (symlinks carry
/// none) or header plus verifier, whichever is larger.
pub const INODE_RECORD_MAX_LEN: usize = INODE_RECORD_LEN + MAX_SYMLINK_TARGET;
/// Encoded size of a [`Dirent`].
pub const DIRENT_VALUE_LEN: usize = 17;
/// Encoded size of a [`Timestamp`].
pub const TIMESTAMP_LEN: usize = 12;

const INODE_RECORD_VERSION: u8 = 1;
const INODE_KEY_LEN: usize = 9;
const DIRENT_KEY_PREFIX_LEN: usize = 9;
const COOKIE_KEY_LEN: usize = 17;
/// `flags` bit 0: the exclusive-create verifier tail is present.
const FLAG_VERIFIER: u16 = 1;

fn corrupt(msg: &'static str) -> Error {
    Error::new(ErrorKind::Corrupt, msg)
}

/// Cursor over an input that must be consumed exactly.
struct Reader<'a> {
    rest: &'a [u8],
    what: &'static str,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8], what: &'static str) -> Self {
        Self { rest: bytes, what }
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or_else(|| corrupt(self.what))?;
        self.rest = rest;
        Ok(*head)
    }

    fn take_slice(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self
            .rest
            .split_at_checked(n)
            .ok_or_else(|| corrupt(self.what))?;
        self.rest = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_be_bytes(self.take::<1>()?))
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take::<2>()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take::<4>()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take::<8>()?))
    }

    fn timestamp(&mut self) -> Result<Timestamp> {
        let secs = i64::from_be_bytes(self.take::<8>()?);
        let nanos = self.u32()?;
        Timestamp::new(secs, nanos).ok_or_else(|| corrupt("timestamp nanoseconds out of range"))
    }

    fn finish(self) -> Result<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(corrupt(self.what))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

/// The key of the schema stamp.
#[must_use]
pub fn format_key() -> Vec<u8> {
    vec![PREFIX_FORMAT]
}

/// The key of the inode-id reservation limit.
#[must_use]
pub fn alloc_key() -> Vec<u8> {
    vec![PREFIX_ALLOC]
}

/// The key of the data-synced LSN.
#[must_use]
pub fn checkpoint_key() -> Vec<u8> {
    vec![PREFIX_CHECKPOINT]
}

/// The key of the boot epoch.
#[must_use]
pub fn epoch_key() -> Vec<u8> {
    vec![PREFIX_EPOCH]
}

/// The key of one inode record.
#[must_use]
pub fn inode_key(id: InodeId) -> Vec<u8> {
    let mut key = Vec::with_capacity(INODE_KEY_LEN);
    key.push(PREFIX_INODE);
    key.extend_from_slice(&id.to_be_bytes());
    key
}

/// Parses an inode key.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for a wrong prefix or length, or inode id 0.
pub fn parse_inode_key(key: &[u8]) -> Result<InodeId> {
    let mut r = Reader::new(key, "inode key has the wrong length");
    if r.u8()? != PREFIX_INODE {
        return Err(corrupt("inode key has the wrong prefix"));
    }
    let raw = r.u64()?;
    r.finish()?;
    InodeId::new(raw).ok_or_else(|| corrupt("inode key holds inode id 0"))
}

/// The key of one directory entry.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for an empty name, [`ErrorKind::NameTooLong`] above
/// [`MAX_NAME`]. Other name rules are [`validate_name`]'s business.
pub fn dirent_key(parent: InodeId, name: &[u8]) -> Result<Vec<u8>> {
    if name.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "entry name is empty",
        ));
    }
    if name.len() > MAX_NAME {
        return Err(Error::new(
            ErrorKind::NameTooLong,
            "entry name is longer than 255 bytes",
        ));
    }
    let mut key = Vec::with_capacity(DIRENT_KEY_PREFIX_LEN + name.len());
    key.push(PREFIX_DIRENT);
    key.extend_from_slice(&parent.to_be_bytes());
    key.extend_from_slice(name);
    Ok(key)
}

/// Parses a directory-entry key into the parent id and the name.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for a wrong prefix, parent id 0, or a name that is empty or longer
/// than [`MAX_NAME`].
pub fn parse_dirent_key(key: &[u8]) -> Result<(InodeId, &[u8])> {
    let mut r = Reader::new(key, "directory entry key is too short");
    if r.u8()? != PREFIX_DIRENT {
        return Err(corrupt("directory entry key has the wrong prefix"));
    }
    let parent =
        InodeId::new(r.u64()?).ok_or_else(|| corrupt("directory entry key holds parent id 0"))?;
    let name = r.rest;
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(corrupt(
            "directory entry key holds a name of invalid length",
        ));
    }
    if name.iter().any(|&b| b == 0 || b == b'/') || name == b"." || name == b".." {
        return Err(corrupt("directory entry key holds an illegal name"));
    }
    Ok((parent, name))
}

fn dir_range_raw(parent: u64) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    let mut start = Vec::with_capacity(DIRENT_KEY_PREFIX_LEN);
    start.push(PREFIX_DIRENT);
    start.extend_from_slice(&parent.to_be_bytes());
    let end = match parent.checked_add(1) {
        Some(next) => {
            let mut end = Vec::with_capacity(DIRENT_KEY_PREFIX_LEN);
            end.push(PREFIX_DIRENT);
            end.extend_from_slice(&next.to_be_bytes());
            end
        }
        // No `D` key sorts above `D‖0xFF..`; the next prefix byte (`E`) ends the range.
        None => vec![PREFIX_DIRENT + 1],
    };
    (Bound::Included(start), Bound::Excluded(end))
}

/// The key range holding exactly the entries of directory `parent`: `[D‖p, D‖(p+1))`, and for
/// `p = u64::MAX` the end is `Excluded([0x45])`.
#[must_use]
pub fn dir_range(parent: InodeId) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    dir_range_raw(parent.get())
}

/// The start bound of a readdir page (WP-1.5 §2.2): `Excluded(D‖p)` for the first page (no key
/// equals it, names are non-empty) and `Excluded(D‖p‖cursor)` after `cursor`.
///
/// # Errors
///
/// A cursor that is not a valid name shape fails as [`validate_name`] with
/// [`NameUse::Other`] does (`.` and `..` included).
pub fn readdir_start(parent: InodeId, cursor: Option<&[u8]>) -> Result<Bound<Vec<u8>>> {
    match cursor {
        None => {
            let mut key = Vec::with_capacity(DIRENT_KEY_PREFIX_LEN);
            key.push(PREFIX_DIRENT);
            key.extend_from_slice(&parent.to_be_bytes());
            Ok(Bound::Excluded(key))
        }
        Some(name) => {
            validate_name(name, NameUse::Other)?;
            Ok(Bound::Excluded(dirent_key(parent, name)?))
        }
    }
}

/// The key of one entry of the readdir cookie index: `R` ‖ parent ‖ cookie (R-MB3-3).
#[must_use]
pub fn cookie_key(parent: InodeId, cookie: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(COOKIE_KEY_LEN);
    key.push(PREFIX_COOKIE);
    key.extend_from_slice(&parent.to_be_bytes());
    key.extend_from_slice(&cookie.to_be_bytes());
    key
}

/// Parses a cookie-index key into the parent id and the cookie.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for a wrong prefix or length, parent id 0 or cookie 0.
pub fn parse_cookie_key(key: &[u8]) -> Result<(InodeId, u64)> {
    let mut r = Reader::new(key, "cookie key has the wrong length");
    if r.u8()? != PREFIX_COOKIE {
        return Err(corrupt("cookie key has the wrong prefix"));
    }
    let parent = InodeId::new(r.u64()?).ok_or_else(|| corrupt("cookie key holds parent id 0"))?;
    let cookie = r.u64()?;
    r.finish()?;
    if cookie == 0 {
        return Err(corrupt("cookie key holds cookie 0"));
    }
    Ok((parent, cookie))
}

/// The key range of the cookies of directory `parent` strictly above `after`: start
/// `Excluded(R‖p‖after)`, end `Excluded(R‖(p+1))` and, for `p = u64::MAX`, `Excluded([0x53])`.
/// `after = 0` lists the whole directory (no key holds cookie 0).
#[must_use]
pub fn cookie_range(parent: InodeId, after: u64) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    let start = Bound::Excluded(cookie_key(parent, after));
    let end = match parent.get().checked_add(1) {
        Some(next) => {
            let mut end = Vec::with_capacity(DIRENT_KEY_PREFIX_LEN);
            end.push(PREFIX_COOKIE);
            end.extend_from_slice(&next.to_be_bytes());
            end
        }
        None => vec![PREFIX_COOKIE + 1],
    };
    (start, Bound::Excluded(end))
}

// ---------------------------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------------------------

/// What a name is used for; only affects `.`, `..` and the UTF-8 rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameUse {
    /// `lookup`: `.` and `..` are legal (the caller resolves them); no UTF-8 check.
    Lookup,
    /// A name that will be created (create, mkdir, rename destination): must be UTF-8.
    NewName,
    /// Every other operation and a readdir cursor: `.` and `..` are refused; no UTF-8 check.
    Other,
}

/// Validates a name in the order of WP-1.5 §7.1.
///
/// # Errors
///
/// 1. empty: [`ErrorKind::InvalidArgument`]; 2. over 255 bytes: [`ErrorKind::NameTooLong`];
/// 3. NUL or `/`: [`ErrorKind::InvalidArgument`]; 4. `.` or `..` unless `usage` is
///    [`NameUse::Lookup`]: [`ErrorKind::InvalidArgument`]; 5. not UTF-8 when `usage` is
///    [`NameUse::NewName`]: [`ErrorKind::InvalidArgument`].
pub fn validate_name(name: &[u8], usage: NameUse) -> Result<()> {
    if name.is_empty() {
        return Err(Error::new(ErrorKind::InvalidArgument, "name is empty"));
    }
    if name.len() > MAX_NAME {
        return Err(Error::new(
            ErrorKind::NameTooLong,
            "name is longer than 255 bytes",
        ));
    }
    if name.iter().any(|&b| b == 0 || b == b'/') {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "name contains NUL or '/'",
        ));
    }
    if usage != NameUse::Lookup && (name == b"." || name == b"..") {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "'.' and '..' are not valid here",
        ));
    }
    if usage == NameUse::NewName && std::str::from_utf8(name).is_err() {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "new names must be valid UTF-8",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------------------------

/// Encodes a timestamp: `i64` seconds then `u32` nanoseconds.
#[must_use]
pub fn encode_timestamp(t: Timestamp) -> [u8; TIMESTAMP_LEN] {
    let mut out = [0u8; TIMESTAMP_LEN];
    let (s, n) = out.split_at_mut(8);
    s.copy_from_slice(&t.secs().to_be_bytes());
    n.copy_from_slice(&t.subsec_nanos().to_be_bytes());
    out
}

/// Decodes [`encode_timestamp`] output.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for a wrong length or nanoseconds of 10^9 or more.
pub fn decode_timestamp(bytes: &[u8]) -> Result<Timestamp> {
    let mut r = Reader::new(bytes, "timestamp must be 12 bytes");
    let t = r.timestamp()?;
    r.finish()?;
    Ok(t)
}

/// Encodes a `u64` value (the `N` limit).
#[must_use]
pub fn encode_limit(limit: u64) -> [u8; 8] {
    limit.to_be_bytes()
}

/// Decodes the value of `N`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] unless `bytes` is exactly 8 bytes.
pub fn decode_limit(bytes: &[u8]) -> Result<u64> {
    let mut r = Reader::new(bytes, "u64 value must be 8 bytes");
    let v = r.u64()?;
    r.finish()?;
    Ok(v)
}

/// Encodes the value of `K`.
#[must_use]
pub fn encode_data_lsn(lsn: Lsn) -> [u8; 8] {
    lsn.get().to_be_bytes()
}

/// Decodes the value of `K`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] unless `bytes` is exactly 8 bytes.
pub fn decode_data_lsn(bytes: &[u8]) -> Result<Lsn> {
    decode_limit(bytes).map(Lsn::new)
}

/// The value of `F`: schema stamp and dataset id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FormatRecord {
    /// Schema stamp.
    pub stamp: FormatStamp,
    /// The dataset this metadata belongs to.
    pub dataset: DatasetId,
}

/// Refuses a stamp without the MB-3 incompat bit: a Phase 1 dataset has no cookies, no symlinks and
/// journal payload version 1, and is not upgraded (R-MB3-1).
fn require_mb3(stamp: &FormatStamp) -> Result<()> {
    if stamp.incompat & INCOMPAT_MB3 == 0 {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "dataset predates the MB-3 metadata format and is not upgraded",
        ));
    }
    Ok(())
}

impl FormatRecord {
    /// The record a new dataset starts with: current schema version and the MB-3 incompat bit.
    #[must_use]
    pub const fn current(dataset: DatasetId) -> Self {
        let mut stamp = FormatStamp::current(SCHEMA_FORMAT);
        stamp.incompat = INCOMPAT_MB3;
        Self { stamp, dataset }
    }

    /// Encodes as stamp (26 bytes) then dataset id (16 bytes).
    #[must_use]
    pub fn encode(&self) -> [u8; FORMAT_RECORD_LEN] {
        let mut out = [0u8; FORMAT_RECORD_LEN];
        let (s, d) = out.split_at_mut(FormatStamp::ENCODED_LEN);
        s.copy_from_slice(&self.stamp.encode());
        d.copy_from_slice(&self.dataset.to_bytes());
        out
    }

    /// Decodes [`Self::encode`] output. The 26-byte stamp is decoded and checked against
    /// [`SCHEMA_FORMAT`] first (INV-9), so a newer writer's record is refused whatever its length.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for a newer or older version or an unknown `incompat`
    /// bit, and for an unknown `ro_compat` bit when the length is not the v1 length (the layout
    /// cannot be trusted). [`ErrorKind::Corrupt`] when fewer than 26 bytes are present or a v1
    /// record is not exactly 42 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "format record must be 42 bytes");
        let stamp_bytes = r.take::<{ FormatStamp::ENCODED_LEN }>()?;
        let stamp = FormatStamp::decode(&stamp_bytes)?;
        let access = stamp.check(SCHEMA_FORMAT)?;
        require_mb3(&stamp)?;
        if access == Access::ReadOnly && bytes.len() != FORMAT_RECORD_LEN {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                "format record has unknown ro_compat features and an unknown layout",
            ));
        }
        let dataset = r.take::<16>()?;
        r.finish()?;
        Ok(Self {
            stamp,
            dataset: DatasetId::from_bytes(dataset),
        })
    }

    /// Open-time sequence of WP-1.5 §2: decode, stamp check, dataset check, in that order.
    ///
    /// # Errors
    ///
    /// As [`Self::decode`]; [`ErrorKind::Corrupt`] for a different dataset id. An unknown
    /// `ro_compat` bit yields [`Access::ReadOnly`].
    pub fn open(bytes: &[u8], configured: DatasetId) -> Result<(Self, Access)> {
        let rec = Self::decode(bytes)?;
        let access = rec.check(configured)?;
        Ok((rec, access))
    }

    /// The open-time check of WP-1.5 §2 against [`SCHEMA_FORMAT`] and the configured dataset.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for a newer version or an unknown `incompat` bit (the
    /// stamp is checked first); [`ErrorKind::Corrupt`] for a different dataset id. An unknown
    /// `ro_compat` bit yields [`Access::ReadOnly`].
    pub fn check(&self, configured: DatasetId) -> Result<Access> {
        let access = self.stamp.check(SCHEMA_FORMAT)?;
        require_mb3(&self.stamp)?;
        if self.dataset != configured {
            return Err(corrupt("schema stamp belongs to a different dataset"));
        }
        Ok(access)
    }
}

/// The type of an inode, as stored in inode records and directory entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileType {
    /// Regular file.
    Regular = 1,
    /// Directory.
    Directory = 2,
    /// Symbolic link: the target is stored in the inode (MB-3, R-MB3-2).
    Symlink = 3,
}

impl FileType {
    /// The locator this type stores: native by id for files, none for directories, inline for
    /// symbolic links.
    #[must_use]
    pub const fn locator(self) -> Locator {
        match self {
            Self::Regular => Locator::NativeById,
            Self::Directory => Locator::None,
            Self::Symlink => Locator::Inline,
        }
    }

    /// The stored byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes the stored byte; 4 and 5 are reserved (fifo, socket) and unknown.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for every value except 1, 2 and 3.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Regular),
            2 => Ok(Self::Directory),
            3 => Ok(Self::Symlink),
            4 | 5 => Err(corrupt("inode type is reserved and unsupported")),
            _ => Err(corrupt("unknown inode type")),
        }
    }
}

/// Where the bytes of a file live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Locator {
    /// No locator (directories).
    None = 0,
    /// Native data plane, file named by inode id (regular files).
    NativeById = 1,
    /// The body follows the header in the inode value (symbolic links: the target).
    Inline = 2,
}

impl Locator {
    /// The stored tag.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes the stored tag.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for an unknown tag.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::NativeById),
            2 => Ok(Self::Inline),
            _ => Err(corrupt("unknown locator tag")),
        }
    }
}

/// Permission bits of an inode: at most `0o7777`, so an inode record can never hold an
/// invalid mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mode(u32);

impl Mode {
    /// Largest legal mode.
    pub const MAX: u32 = 0o7777;

    /// Validates `raw`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] above `0o7777`.
    pub fn new(raw: u32) -> Result<Self> {
        if raw > Self::MAX {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "mode exceeds 0o7777",
            ));
        }
        Ok(Self(raw))
    }

    /// The raw permission bits.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Copies `src` into `out` at `off`; the layout is fixed, so a mismatch cannot happen (it would
/// leave bytes zero and fail the golden tests).
fn put(out: &mut [u8; INODE_RECORD_LEN], off: usize, src: &[u8]) {
    if let Some(dst) = out.get_mut(off..off + src.len()) {
        dst.copy_from_slice(src);
    }
}

// The last field (locator length, 2 bytes at 97) ends at the header length.
const _: () = assert!(97 + 2 == INODE_RECORD_LEN);

/// The value of `I`: one inode (WP-1.5 §2.1 and WP-MB3 §3.1), 99 bytes plus the symlink target
/// plus the create-verifier tail.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InodeRecord {
    /// Inode type.
    pub file_type: FileType,
    /// Permission bits only.
    pub mode: Mode,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// File: bytes; directory: number of entries; symlink: target length.
    pub size: u64,
    /// File and symlink: number of names; directory: 2 + subdirectories.
    pub nlink: u32,
    /// Generation.
    pub generation: Generation,
    /// Per-inode change counter.
    pub change: u64,
    /// Directory: parent id (root: 1); file and symlink: `None` (stored as 0).
    pub parent: Option<InodeId>,
    /// Access time.
    pub atime: Timestamp,
    /// Modification time.
    pub mtime: Timestamp,
    /// Change time.
    pub ctime: Timestamp,
    /// Birth time.
    pub btime: Timestamp,
    /// Symlink target (1..=[`MAX_SYMLINK_TARGET`] bytes, no NUL): `Some` exactly for a symlink.
    pub target: Option<Vec<u8>>,
    /// Exclusive-create verifier (regular files only), kept for retransmissions (R-MB3-13).
    pub create_verifier: Option<[u8; CREATE_VERIFIER_LEN]>,
}

impl InodeRecord {
    /// Encodes the record: the 99-byte header at fixed offsets (WP-1.5 §2.1), the locator body
    /// (the symlink target) and the verifier tail. Infallible: constructors of valid records keep
    /// every field in range, and [`Self::decode`] refuses what is not (a target longer than
    /// [`MAX_SYMLINK_TARGET`] encodes with a saturated length that fails the decode).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let body = self.target.as_deref().unwrap_or_default();
        let mut head = [0u8; INODE_RECORD_LEN];
        put(
            &mut head,
            0,
            &[INODE_RECORD_VERSION, self.file_type.as_u8()],
        );
        let flags = if self.create_verifier.is_some() {
            FLAG_VERIFIER
        } else {
            0
        };
        put(&mut head, 2, &flags.to_be_bytes());
        put(&mut head, 4, &self.mode.get().to_be_bytes());
        put(&mut head, 8, &self.uid.to_be_bytes());
        put(&mut head, 12, &self.gid.to_be_bytes());
        put(&mut head, 16, &self.size.to_be_bytes());
        put(&mut head, 24, &self.nlink.to_be_bytes());
        put(&mut head, 28, &self.generation.get().to_be_bytes());
        put(&mut head, 32, &self.change.to_be_bytes());
        put(
            &mut head,
            40,
            &self.parent.map_or(0, InodeId::get).to_be_bytes(),
        );
        put(&mut head, 48, &encode_timestamp(self.atime));
        put(&mut head, 60, &encode_timestamp(self.mtime));
        put(&mut head, 72, &encode_timestamp(self.ctime));
        put(&mut head, 84, &encode_timestamp(self.btime));
        put(&mut head, 96, &[self.file_type.locator().as_u8()]);
        let body_len = u16::try_from(body.len()).unwrap_or(u16::MAX);
        put(&mut head, 97, &body_len.to_be_bytes());
        let mut out = head.to_vec();
        out.extend_from_slice(body);
        if let Some(v) = &self.create_verifier {
            out.extend_from_slice(v);
        }
        out
    }

    /// Decodes [`Self::encode`] output.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for a record version other than 1.
    /// [`ErrorKind::Corrupt`] for short or trailing input, an unknown type or locator tag, a type
    /// and locator that do not pair (regular+native, directory+none, symlink+inline), flags other
    /// than the verifier bit, a verifier on a non-regular inode, mode above `0o7777`,
    /// nanoseconds of 10^9 or more, a locator length that is not 0 (regular, directory) or
    /// 1..=[`MAX_SYMLINK_TARGET`] (symlink), a target with NUL, a symlink whose `size` differs
    /// from its target length or that has a parent link.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "inode record has the wrong length");
        let version = r.u8()?;
        if version != INODE_RECORD_VERSION {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("inode record version {version} is not supported (expected 1)"),
            ));
        }
        let file_type = FileType::from_u8(r.u8()?)?;
        let flags = r.u16()?;
        if flags & !FLAG_VERIFIER != 0 {
            return Err(corrupt("inode record has an unknown flag"));
        }
        let mode = Mode::new(r.u32()?).map_err(|_| corrupt("inode record mode exceeds 0o7777"))?;
        let uid = r.u32()?;
        let gid = r.u32()?;
        let size = r.u64()?;
        let nlink = r.u32()?;
        let generation = Generation::new(r.u32()?);
        let change = r.u64()?;
        let parent = InodeId::new(r.u64()?);
        let atime = r.timestamp()?;
        let mtime = r.timestamp()?;
        let ctime = r.timestamp()?;
        let btime = r.timestamp()?;
        let locator = Locator::from_u8(r.u8()?)?;
        let body_len = usize::from(r.u16()?);
        // Type and locator must pair as WP-1.5 §2.1 and WP-MB3 §3.1 say. Parent links of
        // directories are NOT checked here: decode does not know the inode's own id (the root is
        // its own special case), so the applier checks them (R-1.5-12).
        if file_type.locator() != locator {
            return Err(corrupt("inode record type and locator do not pair"));
        }
        let target = if locator == Locator::Inline {
            if body_len == 0 || body_len > MAX_SYMLINK_TARGET {
                return Err(corrupt("symlink target length is not 1..=4096"));
            }
            let body = r.take_slice(body_len)?;
            if body.contains(&0) {
                return Err(corrupt("symlink target contains NUL"));
            }
            if u64::try_from(body_len).ok() != Some(size) || parent.is_some() {
                return Err(corrupt("symlink size or parent link is inconsistent"));
            }
            Some(body.to_vec())
        } else {
            if body_len != 0 {
                return Err(corrupt("inode record has a locator body it cannot have"));
            }
            None
        };
        let create_verifier = if flags & FLAG_VERIFIER != 0 {
            if file_type != FileType::Regular {
                return Err(corrupt("create verifier on an inode that is not a file"));
            }
            Some(r.take::<CREATE_VERIFIER_LEN>()?)
        } else {
            None
        };
        r.finish()?;
        Ok(Self {
            file_type,
            mode,
            uid,
            gid,
            size,
            nlink,
            generation,
            change,
            parent,
            atime,
            mtime,
            ctime,
            btime,
            target,
            create_verifier,
        })
    }
}

/// The value of `D`: child id, its type byte and the entry's readdir cookie (17 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Dirent {
    /// The child inode.
    pub child: InodeId,
    /// Equals the child's inode type.
    pub file_type: FileType,
    /// The cookie of this entry in its directory (at least 3, R-MB3-4); also the key suffix of
    /// its `R` entry.
    pub cookie: u64,
}

impl Dirent {
    /// Encodes as child id (8 bytes), type (1 byte) then cookie (8 bytes).
    #[must_use]
    pub fn encode(&self) -> [u8; DIRENT_VALUE_LEN] {
        let mut out = [0u8; DIRENT_VALUE_LEN];
        if let Some(c) = out.get_mut(..8) {
            c.copy_from_slice(&self.child.to_be_bytes());
        }
        if let Some(t) = out.get_mut(8) {
            *t = self.file_type.as_u8();
        }
        if let Some(k) = out.get_mut(9..) {
            k.copy_from_slice(&self.cookie.to_be_bytes());
        }
        out
    }

    /// Decodes [`Self::encode`] output.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for a wrong length, child id 0, cookie 0 or an unknown type.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "directory entry value must be 17 bytes");
        let child = InodeId::new(r.u64()?).ok_or_else(|| corrupt("directory entry child is 0"))?;
        let file_type = FileType::from_u8(r.u8()?)?;
        let cookie = r.u64()?;
        r.finish()?;
        if cookie == 0 {
            return Err(corrupt("directory entry cookie is 0"));
        }
        Ok(Self {
            child,
            file_type,
            cookie,
        })
    }
}

/// The value of `R`: what readdir returns for one cookie, so a listing needs no `D` lookup.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CookieEntry {
    /// The child inode.
    pub child: InodeId,
    /// Equals the child's inode type.
    pub file_type: FileType,
    /// The entry name (valid as a directory-entry name).
    pub name: Vec<u8>,
}

impl CookieEntry {
    /// Encodes as child id (8 bytes), type (1 byte) then the name (the rest of the value).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.name.len());
        out.extend_from_slice(&self.child.to_be_bytes());
        out.push(self.file_type.as_u8());
        out.extend_from_slice(&self.name);
        out
    }

    /// Decodes [`Self::encode`] output.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for a short value, child id 0, an unknown type, or a name that is
    /// empty, longer than [`MAX_NAME`], holds NUL or `/`, or is `.` or `..`.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "cookie entry value is too short");
        let child = InodeId::new(r.u64()?).ok_or_else(|| corrupt("cookie entry child is 0"))?;
        let file_type = FileType::from_u8(r.u8()?)?;
        let name = r.rest;
        if name.is_empty() || name.len() > MAX_NAME {
            return Err(corrupt("cookie entry name has an invalid length"));
        }
        if name.iter().any(|&b| b == 0 || b == b'/') || name == b"." || name == b".." {
            return Err(corrupt("cookie entry holds an illegal name"));
        }
        Ok(Self {
            child,
            file_type,
            name: name.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{bounds_valid, in_bounds};

    fn id(n: u64) -> InodeId {
        InodeId::new(n).unwrap()
    }

    fn kind<T: std::fmt::Debug>(r: Result<T>) -> ErrorKind {
        r.unwrap_err().kind()
    }

    fn ts(s: i64, n: u32) -> Timestamp {
        Timestamp::new(s, n).unwrap()
    }

    fn as_ref_bound(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
        match b {
            Bound::Included(v) => Bound::Included(v.as_slice()),
            Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        }
    }

    fn sample_inode() -> InodeRecord {
        InodeRecord {
            file_type: FileType::Regular,
            mode: Mode::new(0o644).unwrap(),
            uid: 1000,
            gid: 100,
            size: 0x0102_0304_0506_0708,
            nlink: 1,
            generation: Generation::INITIAL,
            change: 7,
            parent: None,
            atime: ts(1, 2),
            mtime: ts(3, 4),
            ctime: ts(5, 6),
            btime: ts(-7, 8),
            target: None,
            create_verifier: None,
        }
    }

    fn sample_inode_bytes() -> Vec<u8> {
        let mut v = vec![1, 1, 0, 0];
        v.extend_from_slice(&[0, 0, 0x01, 0xA4]); // mode 0o644
        v.extend_from_slice(&1000u32.to_be_bytes());
        v.extend_from_slice(&100u32.to_be_bytes());
        v.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        v.extend_from_slice(&1u32.to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&7u64.to_be_bytes());
        v.extend_from_slice(&0u64.to_be_bytes());
        for (s, n) in [(1i64, 2u32), (3, 4), (5, 6), (-7, 8)] {
            v.extend_from_slice(&s.to_be_bytes());
            v.extend_from_slice(&n.to_be_bytes());
        }
        v.push(1);
        v.extend_from_slice(&[0, 0]);
        v
    }

    fn mutate(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut v = sample_inode_bytes();
        f(&mut v);
        v
    }

    #[test]
    fn constants() {
        assert_eq!(PREFIX_FORMAT, 0x46);
        assert_eq!(PREFIX_ALLOC, 0x4E);
        assert_eq!(PREFIX_CHECKPOINT, 0x4B);
        assert_eq!(PREFIX_INODE, 0x49);
        assert_eq!(PREFIX_DIRENT, 0x44);
        assert_eq!(MAX_NAME, 255);
        assert_eq!(sample_inode_bytes().len(), INODE_RECORD_LEN);
        assert_eq!(SCHEMA_FORMAT.min_version, 1);
        assert_eq!(SCHEMA_FORMAT.max_version, 1);
        assert_eq!(SCHEMA_FORMAT.known_ro_compat, 0);
        assert_eq!(SCHEMA_FORMAT.known_incompat, INCOMPAT_MB3);
        assert_eq!(INCOMPAT_MB3, 1);
    }

    #[test]
    fn golden_keys() {
        assert_eq!(format_key(), [0x46]);
        assert_eq!(alloc_key(), [0x4E]);
        assert_eq!(checkpoint_key(), [0x4B]);
        assert_eq!(inode_key(id(1)), [0x49, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            inode_key(id(0x0102_0304_0506_0708)),
            [0x49, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(
            dirent_key(id(2), b"ab").unwrap(),
            [0x44, 0, 0, 0, 0, 0, 0, 0, 2, b'a', b'b']
        );
        assert_eq!(dirent_key(id(1), &[b'x'; 255]).unwrap().len(), 264);
        assert_eq!(dirent_key(id(1), b"x").unwrap().len(), 10);
    }

    #[test]
    fn key_round_trips_and_rejections() {
        for n in [1, 2, 255, 256, u64::MAX] {
            assert_eq!(parse_inode_key(&inode_key(id(n))).unwrap(), id(n));
            let k = dirent_key(id(n), b"name").unwrap();
            assert_eq!(parse_dirent_key(&k).unwrap(), (id(n), &b"name"[..]));
        }
        assert_eq!(kind(parse_inode_key(&[])), ErrorKind::Corrupt);
        assert_eq!(kind(parse_inode_key(&[0x49; 8])), ErrorKind::Corrupt);
        assert_eq!(kind(parse_inode_key(&[0x49; 10])), ErrorKind::Corrupt);
        assert_eq!(
            kind(parse_inode_key(&[0x4A, 0, 0, 0, 0, 0, 0, 0, 1])),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(parse_inode_key(&[0x49, 0, 0, 0, 0, 0, 0, 0, 0])),
            ErrorKind::Corrupt
        );
        assert_eq!(kind(parse_dirent_key(&[])), ErrorKind::Corrupt);
        assert_eq!(kind(parse_dirent_key(&[0x44; 9])), ErrorKind::Corrupt);
        assert_eq!(
            kind(parse_dirent_key(&[0x44, 0, 0, 0, 0, 0, 0, 0, 0, b'a'])),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(parse_dirent_key(&[0x43, 0, 0, 0, 0, 0, 0, 0, 1, b'a'])),
            ErrorKind::Corrupt
        );
        let mut long = vec![0x44, 0, 0, 0, 0, 0, 0, 0, 1];
        long.extend_from_slice(&[b'a'; 256]);
        assert_eq!(kind(parse_dirent_key(&long)), ErrorKind::Corrupt);
        assert_eq!(kind(dirent_key(id(1), b"")), ErrorKind::InvalidArgument);
        assert_eq!(
            kind(dirent_key(id(1), &[b'a'; 256])),
            ErrorKind::NameTooLong
        );
    }

    #[test]
    fn key_order_equals_parent_then_name_order() {
        let parents = [1u64, 2, 255, 256, 257, 1 << 32, u64::MAX - 1, u64::MAX];
        let names: [&[u8]; 8] = [b"a", b"b", b"ab", b"abc", b"B", b"\xff", b"\x01", b"a\x01"];
        let mut tuples = Vec::new();
        for &p in &parents {
            for n in names {
                tuples.push((p, n.to_vec()));
            }
        }
        let mut by_key: Vec<_> = tuples
            .iter()
            .map(|(p, n)| (dirent_key(id(*p), n).unwrap(), (*p, n.clone())))
            .collect();
        by_key.sort();
        tuples.sort();
        let from_keys: Vec<_> = by_key.into_iter().map(|(_, t)| t).collect();
        assert_eq!(from_keys, tuples);
    }

    #[test]
    fn dir_range_bounds_checked_against_real_keys() {
        // Parent 0 is not an InodeId; the raw helper still has to be right for it.
        let (s0, e0) = dir_range_raw(0);
        assert_eq!(s0, Bound::Included(vec![0x44, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(e0, Bound::Excluded(vec![0x44, 0, 0, 0, 0, 0, 0, 0, 1]));
        let mut raw0_key = vec![0x44, 0, 0, 0, 0, 0, 0, 0, 0, b'a'];
        assert!(in_bounds(&raw0_key, as_ref_bound(&s0), as_ref_bound(&e0)));
        raw0_key[8] = 1;
        assert!(!in_bounds(&raw0_key, as_ref_bound(&s0), as_ref_bound(&e0)));

        let (s1, e1) = dir_range(id(1));
        assert_eq!(s1, Bound::Included(vec![0x44, 0, 0, 0, 0, 0, 0, 0, 1]));
        assert_eq!(e1, Bound::Excluded(vec![0x44, 0, 0, 0, 0, 0, 0, 0, 2]));

        let (sm, em) = dir_range(id(u64::MAX));
        assert_eq!(
            sm,
            Bound::Included(vec![0x44, 255, 255, 255, 255, 255, 255, 255, 255])
        );
        assert_eq!(em, Bound::Excluded(vec![0x45]));

        let all_parents = [1u64, 2, 3, u64::MAX - 1, u64::MAX];
        let names: [&[u8]; 4] = [b"a", b"zzz", b"\xff\xff", &[0xff; 255]];
        let mut keys = Vec::new();
        for &p in &all_parents {
            for n in names {
                keys.push((p, dirent_key(id(p), n).unwrap()));
            }
        }
        let foreign = [
            format_key(),
            alloc_key(),
            checkpoint_key(),
            inode_key(id(1)),
            inode_key(id(u64::MAX)),
            vec![0x43],
            vec![0x44],
            vec![0x45],
            vec![0x45, 0],
            vec![0xff],
        ];
        for &p in &all_parents {
            let (s, e) = dir_range(id(p));
            let (s, e) = (as_ref_bound(&s), as_ref_bound(&e));
            assert!(bounds_valid(s, e));
            for (kp, k) in &keys {
                assert_eq!(in_bounds(k, s, e), *kp == p, "parent {p} key {k:?}");
            }
            for k in &foreign {
                assert!(!in_bounds(k, s, e), "parent {p} foreign {k:?}");
            }
        }
    }

    #[test]
    fn readdir_start_bounds() {
        let first = readdir_start(id(5), None).unwrap();
        assert_eq!(first, Bound::Excluded(vec![0x44, 0, 0, 0, 0, 0, 0, 0, 5]));
        let (_, end) = dir_range(id(5));
        let end = as_ref_bound(&end);
        let k_low = dirent_key(id(5), b"\x01").unwrap();
        assert!(in_bounds(&k_low, as_ref_bound(&first), end));

        let after = readdir_start(id(5), Some(b"m")).unwrap();
        assert_eq!(
            after,
            Bound::Excluded(vec![0x44, 0, 0, 0, 0, 0, 0, 0, 5, b'm'])
        );
        let a = as_ref_bound(&after);
        assert!(!in_bounds(&dirent_key(id(5), b"m").unwrap(), a, end));
        assert!(in_bounds(&dirent_key(id(5), b"ma").unwrap(), a, end));
        assert!(in_bounds(&dirent_key(id(5), b"n").unwrap(), a, end));
        assert!(!in_bounds(&dirent_key(id(5), b"l").unwrap(), a, end));
        assert!(!in_bounds(&dirent_key(id(6), b"a").unwrap(), a, end));

        assert_eq!(
            kind(readdir_start(id(5), Some(b""))),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(readdir_start(id(5), Some(b"."))),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(readdir_start(id(5), Some(b".."))),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(readdir_start(id(5), Some(b"a/b"))),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(readdir_start(id(5), Some(&[b'a'; 256]))),
            ErrorKind::NameTooLong
        );
        // Non-UTF-8 cursors are accepted (existing names may be arbitrary bytes).
        assert!(readdir_start(id(5), Some(b"\xff")).is_ok());
    }

    #[test]
    fn name_rules_in_precedence_order() {
        use NameUse::{Lookup, NewName, Other};
        for u in [Lookup, NewName, Other] {
            assert_eq!(kind(validate_name(b"", u)), ErrorKind::InvalidArgument);
            assert!(validate_name(&[b'a'; 255], u).is_ok());
            assert_eq!(kind(validate_name(&[b'a'; 256], u)), ErrorKind::NameTooLong);
            assert_eq!(kind(validate_name(b"a\0b", u)), ErrorKind::InvalidArgument);
            assert_eq!(kind(validate_name(b"a/b", u)), ErrorKind::InvalidArgument);
            assert_eq!(kind(validate_name(b"/", u)), ErrorKind::InvalidArgument);
            assert!(validate_name(b"plain", u).is_ok());
            assert!(validate_name(b"...", u).is_ok());
            // Rule 2 beats rule 3.
            let mut long_nul = vec![0u8; 256];
            long_nul.push(b'/');
            assert_eq!(kind(validate_name(&long_nul, u)), ErrorKind::NameTooLong);
        }
        // Rule 4.
        assert!(validate_name(b".", Lookup).is_ok());
        assert!(validate_name(b"..", Lookup).is_ok());
        for u in [NewName, Other] {
            assert_eq!(kind(validate_name(b".", u)), ErrorKind::InvalidArgument);
            assert_eq!(kind(validate_name(b"..", u)), ErrorKind::InvalidArgument);
        }
        // Rule 5.
        assert_eq!(
            kind(validate_name(b"\xff", NewName)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(validate_name(b"\xc3\x28", NewName)),
            ErrorKind::InvalidArgument
        );
        assert!(validate_name(b"\xff", Lookup).is_ok());
        assert!(validate_name(b"\xff", Other).is_ok());
        assert!(validate_name("caf\u{e9}".as_bytes(), NewName).is_ok());
        // Rule 3 beats rule 5.
        assert_eq!(
            kind(validate_name(b"\xff/", NewName)),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn timestamp_codec() {
        let t = ts(-1, 999_999_999);
        let enc = encode_timestamp(t);
        assert_eq!(
            enc,
            [
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3B, 0x9A, 0xC9, 0xFF
            ]
        );
        assert_eq!(decode_timestamp(&enc).unwrap(), t);
        assert_eq!(
            encode_timestamp(ts(0x0102_0304_0506_0708, 0x0A0B_0C0D)),
            [1, 2, 3, 4, 5, 6, 7, 8, 0x0A, 0x0B, 0x0C, 0x0D]
        );
        for secs in [i64::MIN, -1, 0, 1, i64::MAX] {
            let t = ts(secs, 5);
            assert_eq!(decode_timestamp(&encode_timestamp(t)).unwrap(), t);
        }
        let mut bad = [0u8; 12];
        bad[8..].copy_from_slice(&1_000_000_000u32.to_be_bytes());
        assert_eq!(kind(decode_timestamp(&bad)), ErrorKind::Corrupt);
        bad[8..].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(kind(decode_timestamp(&bad)), ErrorKind::Corrupt);
        assert_eq!(kind(decode_timestamp(&[0; 11])), ErrorKind::Corrupt);
        assert_eq!(kind(decode_timestamp(&[0; 13])), ErrorKind::Corrupt);
    }

    #[test]
    fn u64_values() {
        assert_eq!(
            encode_limit(0x0102_0304_0506_0708),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(
            decode_limit(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap(),
            0x0102_0304_0506_0708
        );
        assert_eq!(encode_data_lsn(Lsn::new(9)), [0, 0, 0, 0, 0, 0, 0, 9]);
        assert_eq!(
            decode_data_lsn(&[0, 0, 0, 0, 0, 0, 0, 9]).unwrap(),
            Lsn::new(9)
        );
        for n in [0usize, 7, 9] {
            assert_eq!(kind(decode_limit(&vec![0; n])), ErrorKind::Corrupt);
            assert_eq!(kind(decode_data_lsn(&vec![0; n])), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn format_record_golden_and_corrupt() {
        let ds = DatasetId::from_bytes([0xAB; 16]);
        let rec = FormatRecord::current(ds);
        let enc = rec.encode();
        assert_eq!(enc.len(), 42);
        let mut expected = vec![0, 1];
        expected.extend_from_slice(&[0; 23]);
        expected.push(1); // incompat = INCOMPAT_MB3
        expected.extend_from_slice(&[0xAB; 16]);
        assert_eq!(enc.as_slice(), expected.as_slice());
        assert_eq!(FormatRecord::decode(&enc).unwrap(), rec);
        assert_eq!(kind(FormatRecord::decode(&enc[..41])), ErrorKind::Corrupt);
        let mut long = enc.to_vec();
        long.push(0);
        assert_eq!(kind(FormatRecord::decode(&long)), ErrorKind::Corrupt);
        assert_eq!(kind(FormatRecord::decode(&[])), ErrorKind::Corrupt);
    }

    #[test]
    fn format_check_outcomes() {
        let ds = DatasetId::from_bytes([1; 16]);
        let other = DatasetId::from_bytes([2; 16]);
        let base = FormatRecord::current(ds);
        assert_eq!(base.check(ds).unwrap(), Access::ReadWrite);

        let with = |stamp: FormatStamp| FormatRecord { stamp, ..base };
        let newer = with(FormatStamp {
            version: 2,
            ..base.stamp
        });
        assert_eq!(kind(newer.check(ds)), ErrorKind::UnsupportedFormat);
        let older = with(FormatStamp {
            version: 0,
            ..base.stamp
        });
        assert_eq!(kind(older.check(ds)), ErrorKind::UnsupportedFormat);
        let incompat = with(FormatStamp {
            incompat: 1 << 40,
            ..base.stamp
        });
        assert_eq!(kind(incompat.check(ds)), ErrorKind::UnsupportedFormat);
        let ro = with(FormatStamp {
            ro_compat: 1,
            ..base.stamp
        });
        assert_eq!(ro.check(ds).unwrap(), Access::ReadOnly);
        let compat = with(FormatStamp {
            compat: u64::MAX,
            ..base.stamp
        });
        assert_eq!(compat.check(ds).unwrap(), Access::ReadWrite);

        assert_eq!(kind(base.check(other)), ErrorKind::Corrupt);
        assert_eq!(kind(ro.check(other)), ErrorKind::Corrupt);
        // Version refusal wins over a dataset mismatch.
        assert_eq!(kind(newer.check(other)), ErrorKind::UnsupportedFormat);
    }

    #[test]
    fn inode_golden_and_round_trip() {
        let rec = sample_inode();
        let enc = rec.encode();
        assert_eq!(enc.len(), 99);
        assert_eq!(enc.as_slice(), sample_inode_bytes().as_slice());
        assert_eq!(InodeRecord::decode(&enc).unwrap(), rec);

        let dir = InodeRecord {
            file_type: FileType::Directory,
            mode: Mode::new(0o7777).unwrap(),
            parent: Some(InodeId::ROOT),
            nlink: 2,
            generation: Generation::new(3),
            ..rec.clone()
        };
        let enc = dir.encode();
        assert_eq!(enc.get(1), Some(&2));
        assert_eq!(enc.get(28..32), Some(&[0, 0, 0, 3][..]));
        assert_eq!(enc.get(40..48), Some(&[0, 0, 0, 0, 0, 0, 0, 1][..]));
        assert_eq!(enc.get(96), Some(&0));
        assert_eq!(InodeRecord::decode(&enc).unwrap(), dir);
    }

    #[test]
    fn inode_corrupt_cases() {
        let good = sample_inode_bytes();
        assert_eq!(kind(InodeRecord::decode(&[])), ErrorKind::Corrupt);
        for n in 1..good.len() {
            assert_eq!(
                kind(InodeRecord::decode(&good[..n])),
                ErrorKind::Corrupt,
                "len {n}"
            );
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(kind(InodeRecord::decode(&long)), ErrorKind::Corrupt);
        for t in [0u8, 4, 5, 6, 255] {
            assert_eq!(
                kind(InodeRecord::decode(&mutate(|v| v[1] = t))),
                ErrorKind::Corrupt
            );
        }
        assert_eq!(
            kind(InodeRecord::decode(&mutate(|v| v[2] = 1))),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(InodeRecord::decode(&mutate(|v| v[3] = 1))),
            ErrorKind::Corrupt
        );
        let set_mode = |m: u32| mutate(|v| v[4..8].copy_from_slice(&m.to_be_bytes()));
        assert!(InodeRecord::decode(&set_mode(0o7777)).is_ok());
        assert_eq!(
            kind(InodeRecord::decode(&set_mode(0o10000))),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(InodeRecord::decode(&set_mode(u32::MAX))),
            ErrorKind::Corrupt
        );
        for off in [48usize, 60, 72, 84] {
            let bad = mutate(|v| {
                v[off + 8..off + 12].copy_from_slice(&1_000_000_000u32.to_be_bytes());
            });
            assert_eq!(kind(InodeRecord::decode(&bad)), ErrorKind::Corrupt);
        }
        assert_eq!(
            kind(InodeRecord::decode(&mutate(|v| v[96] = 2))),
            ErrorKind::Corrupt
        );
        let bad_len = mutate(|v| v[97..99].copy_from_slice(&1u16.to_be_bytes()));
        assert_eq!(kind(InodeRecord::decode(&bad_len)), ErrorKind::Corrupt);
        let with_body = mutate(|v| {
            v[97..99].copy_from_slice(&2u16.to_be_bytes());
            v.extend_from_slice(&[9, 9]);
        });
        assert_eq!(kind(InodeRecord::decode(&with_body)), ErrorKind::Corrupt);
    }

    #[test]
    fn inode_unknown_version_is_unsupported_format() {
        for ver in [0u8, 2, 255] {
            assert_eq!(
                kind(InodeRecord::decode(&mutate(|v| v[0] = ver))),
                ErrorKind::UnsupportedFormat
            );
        }
        assert_eq!(
            kind(InodeRecord::decode(&[2])),
            ErrorKind::UnsupportedFormat
        );
        assert_eq!(
            kind(InodeRecord::decode(&[2; 200])),
            ErrorKind::UnsupportedFormat
        );
    }

    #[test]
    fn format_open_refuses_newer_stamp_whatever_the_length() {
        let ds = DatasetId::from_bytes([1; 16]);
        let v1 = FormatRecord::current(ds).encode();
        let stamp_of = |version: u16, ro: u64, inc: u64| {
            FormatStamp {
                version,
                compat: 0,
                ro_compat: ro,
                incompat: inc,
            }
            .encode()
        };
        // v2 stamp followed by 20 extra bytes: UnsupportedFormat, not Corrupt.
        let mut v2 = stamp_of(2, 0, 0).to_vec();
        v2.extend_from_slice(&[7; 20]);
        assert_eq!(
            kind(FormatRecord::open(&v2, ds)),
            ErrorKind::UnsupportedFormat
        );
        // Stamp only, and stamp plus 16: still the version refusal.
        assert_eq!(
            kind(FormatRecord::decode(&stamp_of(2, 0, 0))),
            ErrorKind::UnsupportedFormat
        );
        let mut v2_42 = stamp_of(2, 0, 0).to_vec();
        v2_42.extend_from_slice(&[0; 16]);
        assert_eq!(
            kind(FormatRecord::decode(&v2_42)),
            ErrorKind::UnsupportedFormat
        );
        // A stamp without the MB-3 bit is a Phase 1 dataset: refused, never upgraded.
        assert_eq!(
            kind(FormatRecord::decode(
                &stamp_of(1, 0, 0)
                    .iter()
                    .chain(&[0u8; 16])
                    .copied()
                    .collect::<Vec<u8>>()
            )),
            ErrorKind::UnsupportedFormat
        );
        // Unknown incompat bit with extra bytes.
        let mut inc = stamp_of(1, 0, 3).to_vec();
        inc.extend_from_slice(&[0; 30]);
        assert_eq!(
            kind(FormatRecord::decode(&inc)),
            ErrorKind::UnsupportedFormat
        );
        // Unknown ro_compat: read-only at the v1 length, refused when the layout differs.
        let mut ro = stamp_of(1, 2, 1).to_vec();
        ro.extend_from_slice(&[1; 16]);
        assert_eq!(FormatRecord::open(&ro, ds).unwrap().1, Access::ReadOnly);
        ro.push(0);
        assert_eq!(
            kind(FormatRecord::decode(&ro)),
            ErrorKind::UnsupportedFormat
        );
        // Fewer than 26 bytes, and v1 with a wrong length: Corrupt.
        assert_eq!(kind(FormatRecord::decode(&v1[..25])), ErrorKind::Corrupt);
        assert_eq!(kind(FormatRecord::decode(&v1[..30])), ErrorKind::Corrupt);
        // Happy path and dataset mismatch through open.
        let (rec, access) = FormatRecord::open(&v1, ds).unwrap();
        assert_eq!(
            (rec, access),
            (FormatRecord::current(ds), Access::ReadWrite)
        );
        assert_eq!(
            kind(FormatRecord::open(&v1, DatasetId::from_bytes([2; 16]))),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn mode_newtype() {
        assert_eq!(Mode::new(0).unwrap().get(), 0);
        assert_eq!(Mode::new(0o7777).unwrap().get(), 0o7777);
        assert_eq!(kind(Mode::new(0o10000)), ErrorKind::InvalidArgument);
        assert_eq!(kind(Mode::new(u32::MAX)), ErrorKind::InvalidArgument);
    }

    #[test]
    fn inode_locator_follows_type() {
        // Every constructible record round-trips: the locator is derived from the type.
        for ft in [FileType::Regular, FileType::Directory] {
            let rec = InodeRecord {
                file_type: ft,
                ..sample_inode()
            };
            let enc = rec.encode();
            assert_eq!(enc.get(96), Some(&ft.locator().as_u8()));
            assert_eq!(InodeRecord::decode(&enc).unwrap(), rec);
        }
        assert_eq!(FileType::Regular.locator(), Locator::NativeById);
        assert_eq!(FileType::Directory.locator(), Locator::None);
        // A mismatched tag on decode is Corrupt.
        let dir_native = mutate(|v| v[1] = 2);
        assert_eq!(kind(InodeRecord::decode(&dir_native)), ErrorKind::Corrupt);
        let reg_none = mutate(|v| v[96] = 0);
        assert_eq!(kind(InodeRecord::decode(&reg_none)), ErrorKind::Corrupt);
    }

    #[test]
    fn dirent_key_rejects_illegal_names_on_parse() {
        let prefix = [0x44, 0, 0, 0, 0, 0, 0, 0, 1];
        for name in [&b"a\0b"[..], b"a/b", b"/", b"\0", b".", b".."] {
            let mut k = prefix.to_vec();
            k.extend_from_slice(name);
            assert_eq!(kind(parse_dirent_key(&k)), ErrorKind::Corrupt, "{name:?}");
        }
        let mut ok = prefix.to_vec();
        ok.extend_from_slice(b"...");
        assert!(parse_dirent_key(&ok).is_ok());
    }

    #[test]
    fn dirent_golden_and_corrupt() {
        let d = Dirent {
            child: id(0x0102),
            file_type: FileType::Directory,
            cookie: 0x0A0B,
        };
        let enc = d.encode();
        assert_eq!(
            enc,
            [0, 0, 0, 0, 0, 0, 1, 2, 2, 0, 0, 0, 0, 0, 0, 0x0A, 0x0B]
        );
        assert_eq!(enc.len(), DIRENT_VALUE_LEN);
        assert_eq!(Dirent::decode(&enc).unwrap(), d);
        let f = Dirent {
            child: id(9),
            file_type: FileType::Symlink,
            cookie: 3,
        };
        assert_eq!(
            f.encode(),
            [0, 0, 0, 0, 0, 0, 0, 9, 3, 0, 0, 0, 0, 0, 0, 0, 3]
        );
        assert_eq!(Dirent::decode(&f.encode()).unwrap(), f);
        assert_eq!(kind(Dirent::decode(&enc[..16])), ErrorKind::Corrupt);
        assert_eq!(kind(Dirent::decode(&enc[..9])), ErrorKind::Corrupt);
        assert_eq!(kind(Dirent::decode(&[])), ErrorKind::Corrupt);
        let mut long = enc.to_vec();
        long.push(0);
        assert_eq!(kind(Dirent::decode(&long)), ErrorKind::Corrupt);
        for t in [0u8, 4, 5, 9] {
            let mut bad = enc;
            bad[8] = t;
            assert_eq!(kind(Dirent::decode(&bad)), ErrorKind::Corrupt);
        }
        let mut zero_child = enc;
        zero_child[..8].fill(0);
        assert_eq!(kind(Dirent::decode(&zero_child)), ErrorKind::Corrupt);
        let mut zero_cookie = enc;
        zero_cookie[9..].fill(0);
        assert_eq!(kind(Dirent::decode(&zero_cookie)), ErrorKind::Corrupt);
    }

    #[test]
    fn file_type_and_locator_codes() {
        assert_eq!(FileType::Regular.as_u8(), 1);
        assert_eq!(FileType::Directory.as_u8(), 2);
        assert_eq!(FileType::Symlink.as_u8(), 3);
        assert_eq!(FileType::Symlink.locator(), Locator::Inline);
        assert_eq!(Locator::None.as_u8(), 0);
        assert_eq!(Locator::NativeById.as_u8(), 1);
        assert_eq!(Locator::Inline.as_u8(), 2);
        assert_eq!(FileType::from_u8(3).unwrap(), FileType::Symlink);
        assert_eq!(kind(FileType::from_u8(4)), ErrorKind::Corrupt);
        assert_eq!(kind(FileType::from_u8(5)), ErrorKind::Corrupt);
        assert_eq!(kind(Locator::from_u8(7)), ErrorKind::Corrupt);
    }

    #[test]
    fn mb3_golden_keys() {
        assert_eq!(PREFIX_COOKIE, 0x52);
        assert_eq!(PREFIX_EPOCH, 0x45);
        assert_eq!(epoch_key(), [0x45]);
        assert_eq!(
            cookie_key(id(0x0102), 0x0A0B),
            [0x52, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0x0A, 0x0B]
        );
        assert_eq!(COOKIE_KEY_LEN, 17);
        assert_eq!(parse_cookie_key(&cookie_key(id(7), 9)).unwrap(), (id(7), 9));
        assert_eq!(kind(parse_cookie_key(&[0x52, 0, 0])), ErrorKind::Corrupt);
        assert_eq!(kind(parse_cookie_key(&[0x44; 17])), ErrorKind::Corrupt);
        // Cookie order is key order within a directory.
        assert!(cookie_key(id(7), 9) < cookie_key(id(7), 10));
        assert!(cookie_key(id(7), u64::MAX) < cookie_key(id(8), 0));
    }

    #[test]
    fn symlink_inode_golden_and_corrupt() {
        let target = b"../x/y".to_vec();
        let rec = InodeRecord {
            file_type: FileType::Symlink,
            mode: Mode::new(0o777).unwrap(),
            size: 6,
            nlink: 1,
            target: Some(target.clone()),
            ..sample_inode()
        };
        let enc = rec.encode();
        assert_eq!(enc.len(), 99 + 6);
        assert_eq!(enc.get(1), Some(&3));
        assert_eq!(enc.get(96), Some(&2));
        assert_eq!(enc.get(97..99), Some(&[0, 6][..]));
        assert_eq!(enc.get(99..), Some(&target[..]));
        assert_eq!(InodeRecord::decode(&enc).unwrap(), rec);
        // Truncated and trailing bytes.
        for n in 1..enc.len() {
            assert_eq!(kind(InodeRecord::decode(&enc[..n])), ErrorKind::Corrupt);
        }
        let mut long = enc.clone();
        long.push(0);
        assert_eq!(kind(InodeRecord::decode(&long)), ErrorKind::Corrupt);
        // NUL in the target, size mismatch, parent link, empty target, too long target.
        let mut nul = enc.clone();
        nul[100] = 0;
        assert_eq!(kind(InodeRecord::decode(&nul)), ErrorKind::Corrupt);
        let wrong_size = InodeRecord {
            size: 5,
            ..rec.clone()
        };
        assert_eq!(
            kind(InodeRecord::decode(&wrong_size.encode())),
            ErrorKind::Corrupt
        );
        let with_parent = InodeRecord {
            parent: Some(InodeId::ROOT),
            ..rec.clone()
        };
        assert_eq!(
            kind(InodeRecord::decode(&with_parent.encode())),
            ErrorKind::Corrupt
        );
        let empty = InodeRecord {
            size: 0,
            target: Some(Vec::new()),
            ..rec.clone()
        };
        assert_eq!(
            kind(InodeRecord::decode(&empty.encode())),
            ErrorKind::Corrupt
        );
        let max = InodeRecord {
            size: MAX_SYMLINK_TARGET as u64,
            target: Some(vec![b'a'; MAX_SYMLINK_TARGET]),
            ..rec.clone()
        };
        assert_eq!(InodeRecord::decode(&max.encode()).unwrap(), max);
        let over = InodeRecord {
            size: MAX_SYMLINK_TARGET as u64 + 1,
            target: Some(vec![b'a'; MAX_SYMLINK_TARGET + 1]),
            ..rec
        };
        assert_eq!(
            kind(InodeRecord::decode(&over.encode())),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn create_verifier_tail_golden_and_corrupt() {
        let rec = InodeRecord {
            create_verifier: Some([1, 2, 3, 4, 5, 6, 7, 8]),
            ..sample_inode()
        };
        let enc = rec.encode();
        assert_eq!(enc.len(), 99 + 8);
        assert_eq!(enc.get(2..4), Some(&[0, 1][..]));
        assert_eq!(enc.get(99..), Some(&[1, 2, 3, 4, 5, 6, 7, 8][..]));
        assert_eq!(InodeRecord::decode(&enc).unwrap(), rec);
        for n in 99..enc.len() {
            assert_eq!(kind(InodeRecord::decode(&enc[..n])), ErrorKind::Corrupt);
        }
        // The flag set but no tail, and a tail without the flag.
        let mut no_tail = sample_inode_bytes();
        no_tail[3] = 1;
        assert_eq!(kind(InodeRecord::decode(&no_tail)), ErrorKind::Corrupt);
        let mut extra = sample_inode_bytes();
        extra.extend_from_slice(&[0; 8]);
        assert_eq!(kind(InodeRecord::decode(&extra)), ErrorKind::Corrupt);
        // A verifier on a directory is refused.
        let dir = InodeRecord {
            file_type: FileType::Directory,
            parent: Some(InodeId::ROOT),
            create_verifier: Some([0; 8]),
            ..sample_inode()
        };
        assert_eq!(kind(InodeRecord::decode(&dir.encode())), ErrorKind::Corrupt);
    }

    #[test]
    fn cookie_entry_golden_and_corrupt() {
        let e = CookieEntry {
            child: id(0x0102),
            file_type: FileType::Regular,
            name: b"abc".to_vec(),
        };
        let enc = e.encode();
        assert_eq!(enc, [0, 0, 0, 0, 0, 0, 1, 2, 1, b'a', b'b', b'c']);
        assert_eq!(CookieEntry::decode(&enc).unwrap(), e);
        assert_eq!(kind(CookieEntry::decode(&enc[..9])), ErrorKind::Corrupt);
        assert_eq!(kind(CookieEntry::decode(&enc[..5])), ErrorKind::Corrupt);
        assert_eq!(kind(CookieEntry::decode(&[])), ErrorKind::Corrupt);
        for name in [&b"a\0b"[..], b"a/b", b".", b".."] {
            let mut bad = enc[..9].to_vec();
            bad.extend_from_slice(name);
            assert_eq!(kind(CookieEntry::decode(&bad)), ErrorKind::Corrupt);
        }
        let mut long = enc[..9].to_vec();
        long.extend_from_slice(&[b'x'; MAX_NAME + 1]);
        assert_eq!(kind(CookieEntry::decode(&long)), ErrorKind::Corrupt);
        let mut max = enc[..9].to_vec();
        max.extend_from_slice(&[b'x'; MAX_NAME]);
        assert!(CookieEntry::decode(&max).is_ok());
        let mut zero = enc.clone();
        zero[..8].fill(0);
        assert_eq!(kind(CookieEntry::decode(&zero)), ErrorKind::Corrupt);
        let mut bad_type = enc.clone();
        bad_type[8] = 9;
        assert_eq!(kind(CookieEntry::decode(&bad_type)), ErrorKind::Corrupt);
    }

    struct Xorshift(u64);

    impl Xorshift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn decoders_never_panic_on_arbitrary_bytes() {
        let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
        let seeds: [Vec<u8>; 5] = [
            sample_inode_bytes(),
            FormatRecord::current(DatasetId::from_bytes([3; 16]))
                .encode()
                .to_vec(),
            vec![0x44, 0, 0, 0, 0, 0, 0, 0, 1, b'a'],
            [sample_inode_bytes().as_slice(), &[1; 8]].concat(),
            vec![0, 0, 0, 0, 0, 0, 0, 1, 1, b'a'],
        ];
        for round in 0..30_000u32 {
            let len = (rng.next() % 130) as usize;
            let mut buf: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[0]).collect();
            // Every third round mutates a valid encoding, to get past the first checks.
            if round % 3 == 0 {
                let mut m = seeds[(round / 3) as usize % seeds.len()].clone();
                for _ in 0..=(rng.next() % 3) {
                    let i = (rng.next() as usize) % m.len();
                    m[i] = rng.next().to_le_bytes()[0];
                }
                if rng.next().is_multiple_of(4) {
                    m.truncate((rng.next() as usize) % (m.len() + 1));
                }
                buf = m;
            }
            let _ = decode_timestamp(&buf);
            let _ = decode_limit(&buf);
            let _ = decode_data_lsn(&buf);
            let _ = parse_inode_key(&buf);
            let _ = parse_dirent_key(&buf);
            let _ = parse_cookie_key(&buf);
            for u in [NameUse::Lookup, NameUse::NewName, NameUse::Other] {
                let _ = validate_name(&buf, u);
            }
            // Anything that decodes must re-encode to the same bytes.
            if let Ok(r) = InodeRecord::decode(&buf) {
                assert_eq!(r.encode().as_slice(), buf.as_slice());
            }
            if let Ok(r) = Dirent::decode(&buf) {
                assert_eq!(r.encode().as_slice(), buf.as_slice());
            }
            if let Ok(r) = CookieEntry::decode(&buf) {
                assert_eq!(r.encode().as_slice(), buf.as_slice());
            }
            if let Ok(r) = FormatRecord::decode(&buf) {
                assert_eq!(r.encode().as_slice(), buf.as_slice());
            }
        }
    }
}
