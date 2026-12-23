// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Schema version 2 of the metadata engine: key layout, value codecs, and cryptographic
//! value/name envelopes (`plan/phase-2/WP-2.1b.md`, `ADR-0014` D5/D6/D10).
//!
//! All integers are big-endian. Every decoder consumes its input exactly: short or trailing input
//! is [`ErrorKind::Corrupt`].
//!
//! | Key | Value |
//! |---|---|
//! | `F` | [`FormatRecord`] (58 bytes: stamp, dataset id, default domain id) |
//! | `N` | `u64` inode-id reservation limit |
//! | `K` | `u64` data-synced LSN |
//! | `E` | `u64` boot epoch (R-MB3-14) |
//! | `T` ‖ domain id | [`DomainRecord`] (40 bytes) |
//! | `I` ‖ inode id | [`InodeRecord`] v2 (121-byte header + target + label + verifier) |
//! | `D` ‖ parent id ‖ name/hash | [`Dirent`] (17 bytes) or [`EncryptedDirent`] |
//! | `R` ‖ parent id ‖ cookie | [`CookieEntry`] or [`EncryptedCookieEntry`] |
//! | `Q` ‖ row kind ‖ subject id | [`QuotaUsage`] or [`QuotaLimits`] (32 bytes each, `WP-2.5a`) |
//! | `C`, `X`, `A`, `M`, `S`, `P`, `U` | reserved v2 key prefixes (see [`crate::schema_crypto`]) |
//! | `J`, `Y` | reserved for later features (`docs/METADATA_ENGINE_DESIGN.md` §3.7) |

use std::ops::Bound;

use nerofs_core::crypto::AEAD_TAG_LEN;
use nerofs_core::error::{Error, ErrorKind, Result};
use nerofs_core::format::{Access, FormatStamp, FormatSupport};
use nerofs_core::id::{ChunkAddress, DatasetId, DomainId, Generation, InodeId, KeyEpoch, Lsn};
use nerofs_core::time::Timestamp;

pub use crate::acl::{
    Ace, AceFlags, AceMask, AceType, AceWho, Acl, AclDecision, AclFidelity, AclFlags,
    AclRefusalReason, MAX_ACL_ACES, MAX_ACL_BYTES, WindowsAce,
};
pub use crate::profile::{
    PREFIX_PROFILE, PROFILE_RECORD_LEN, ProfileRecord, SemanticProfile, SmbNameCheck,
    SmbNameReason, UNICODE_CASEFOLD_VERSION, fold_name_bytes, fold_name_key, is_smb_representable,
    profile_key, smb_map_private_use, smb_unmap_private_use, validate_utf16_name,
};
pub use crate::quota::{
    MAX_QUOTA_USAGE_ROWS, QUOTA_LIMITS_LEN, QUOTA_USAGE_LEN, QuotaCharge, QuotaDelta, QuotaDeltas,
    QuotaLimits, QuotaRow, QuotaSubject, QuotaUsage, QuotaUsageRow, accept_usage,
    decode_usage_rows, encode_usage_rows, quota_limits_range, quota_usage_range,
};
pub use crate::schema_crypto::{
    DEDUP_KEY_LEN, DOMAIN_KEY_LEN, DOMAIN_RECORD_LEN, DomainKind, DomainRecord, DomainState,
    ENCRYPTED_DIRENT_KEY_LEN, EncryptedCookieEntry, EncryptedDirent, KeyRange, MAX_XATTR_NAME_LEN,
    MAX_XATTR_TOTAL_PER_INODE, MAX_XATTR_VALUE_LEN, META_AEAD_AES256_GCM, META_AEAD_XAES256_GCM,
    NAME_PAD_BUCKET, NFDV_HEADER_LEN, NFDV_MAGIC, NFDV_VERSION, NFMV_HEADER_LEN, NFMV_MAGIC,
    NFMV_VERSION, NameBinding, PREFIX_ACL, PREFIX_CASEFOLD, PREFIX_DEDUP, PREFIX_DOMAIN,
    PREFIX_MANIFEST, PREFIX_PROTOCOL, PREFIX_QUOTA, PREFIX_SNAPSHOT, PREFIX_XATTR, XattrNamespace,
    XattrValue, acl_key, all_casefold_range, canonical_xattr_name, casefold_key, casefold_range,
    dedup_domain_range, dedup_key, directory_ranges, domain_key, domain_range,
    encrypted_casefold_key, encrypted_dirent_key, encrypted_xattr_key, manifest_key,
    manifest_range, open_domain_name, open_domain_symlink, open_domain_xattr, open_meta_value,
    parse_acl_key, parse_casefold_key, parse_dedup_key, parse_domain_key,
    parse_encrypted_dirent_key, parse_manifest_key, parse_protocol_key, parse_quota_key,
    parse_snapshot_key, parse_xattr_key, protocol_key, quota_key, seal_domain_name,
    seal_domain_symlink, seal_domain_xattr, seal_meta_value, snapshot_key, validate_nfdv_header,
    xattr_key, xattr_range, xattr_row_charge,
};
use crate::snapshot::RO_COMPAT_SNAPSHOTS;

/// Key prefix of the schema stamp.
pub const PREFIX_FORMAT: u8 = b'F';
/// Key prefix of the inode-id reservation limit.
pub const PREFIX_ALLOC: u8 = b'N';
/// Key prefix of the data-synced LSN.
pub const PREFIX_CHECKPOINT: u8 = b'K';
/// Key prefix of the object-plane carved LSN (`WP-2.1c`, third recovery cursor `V`).
pub const PREFIX_CARVED: u8 = b'V';
/// Key prefix of the object-plane drained LSN (`WP-2.2a`, remote-durable cursor `W`).
pub const PREFIX_DRAINED: u8 = b'W';
/// Key prefix of verified remote pack catalog entries (`WP-2.2a`, `O ‖ pack_id[8]`).
pub const PREFIX_REMOTE_PACK: u8 = b'O';
/// Key prefix of unlinked-but-open orphan inodes awaiting reclaim (`WP-2.4a`, `Z ‖ ino[8]`).
pub const PREFIX_ORPHAN: u8 = b'Z';
/// Key prefix of inode records.
pub const PREFIX_INODE: u8 = b'I';
/// Key prefix of directory entries.
pub const PREFIX_DIRENT: u8 = b'D';
/// Key prefix of the readdir cookie index (MB-3, R-MB3-3).
pub const PREFIX_COOKIE: u8 = b'R';
/// Key prefix of the boot epoch (MB-3, R-MB3-14).
pub const PREFIX_EPOCH: u8 = b'E';
/// Reserved prefix (`J ‖ kind[1] ‖ key`) of later state that nothing else can rebuild, such as where
/// a trashed file came from (plan 3A.4). Nothing writes it yet.
pub const PREFIX_STATE: u8 = b'J';
/// Reserved prefix (`Y ‖ kind[1] ‖ key`) of later indexes that a scan can rebuild, such as a list of
/// changes (plan 3A.4). Nothing writes it yet.
pub const PREFIX_INDEX: u8 = b'Y';

/// `incompat` bit 0: metadata values are AEAD-sealed under `K_ds` (`NFMV`, `Q2-14`).
pub const INCOMPAT_ENCRYPTED_META: u64 = 1 << 0;
/// `incompat` bit 1: directory entry names and symlink targets are encrypted under `K_d` (`Q2-02`).
pub const INCOMPAT_NAMES_ENCRYPTED: u64 = 1 << 1;
/// `incompat` bit 2: dataset maintains the Unicode 18.0 casefold/NFD index `C` (`WP-2.4b`, `ADR-0015`).
pub const INCOMPAT_CASEFOLD_INDEX: u64 = 1 << 2;
/// `incompat` bit 3: the dataset has or had ACL rows `A` (`WP-2.4c`, `TM-PE-07`). It is set in the
/// transaction that stores the first one, so a binary that would ignore ACLs refuses the dataset.
pub const INCOMPAT_ACL: u64 = 1 << 3;
/// `incompat` bit 4: every inode change also updates the usage rows under `Q` (`WP-2.5a`). An
/// older binary would change inodes without counting them.
pub const INCOMPAT_QUOTA: u64 = 1 << 4;
/// `incompat` bit 5: the dataset has or had erase ledger rows `L` (`WP-2.5d`, ADR-0014 D7). It is set
/// in the transaction that stores the first one: a binary that does not know erase domains would
/// show erased data as damage. Bit 4 is taken by the quotas of `WP-2.5a`.
pub const INCOMPAT_ERASE_DOMAINS: u64 = 1 << 5;

/// What this binary understands of the schema stamp (`F`).
pub const SCHEMA_FORMAT: FormatSupport = FormatSupport {
    min_version: 2,
    max_version: 2,
    known_ro_compat: RO_COMPAT_SNAPSHOTS,
    known_incompat: INCOMPAT_ENCRYPTED_META
        | INCOMPAT_NAMES_ENCRYPTED
        | INCOMPAT_CASEFOLD_INDEX
        | INCOMPAT_ACL
        | INCOMPAT_QUOTA
        | INCOMPAT_ERASE_DOMAINS,
};

/// Longest entry name in bytes (PC-3).
pub const MAX_NAME: usize = 255;
/// Longest symlink target in bytes (R-MB3-7).
pub const MAX_SYMLINK_TARGET: usize = 4096;
/// Longest reserved I-29 label in bytes.
pub const MAX_LABEL_LEN: usize = 256;

/// Encoded size of a [`FormatRecord`] v2 (`stamp[26] + dataset[16] + default_domain[16]`).
pub const FORMAT_RECORD_LEN: usize = FormatStamp::ENCODED_LEN + 32;
/// Encoded size of the fixed header of an [`InodeRecord`] v2.
pub const INODE_RECORD_LEN: usize = 121;
/// Length of the exclusive-create verifier tail.
pub const CREATE_VERIFIER_LEN: usize = 8;
/// Length of the device number (`rdev`) tail for character/block devices (`WP-2.4a`).
pub const RDEV_LEN: usize = 8;
/// Longest encoded [`InodeRecord`] v2.
pub const INODE_RECORD_MAX_LEN: usize = INODE_RECORD_LEN
    + NFDV_HEADER_LEN
    + MAX_SYMLINK_TARGET
    + 16
    + MAX_LABEL_LEN
    + CREATE_VERIFIER_LEN
    + RDEV_LEN;
/// Encoded size of a [`Dirent`].
pub const DIRENT_VALUE_LEN: usize = 17;
/// Encoded size of a [`Timestamp`].
pub const TIMESTAMP_LEN: usize = 12;

const INODE_RECORD_VERSION: u8 = 2;
/// Maximum allowed ETag length in a [`RemotePackMeta`] record.
pub const MAX_ETAG_LEN: usize = 256;
/// Maximum allowed chunk index entries inside a single [`RemotePackMeta`] record.
pub const MAX_REMOTE_PACK_CHUNKS: usize = 1 << 20;
const REMOTE_PACK_META_VERSION: u8 = 1;
const REMOTE_CHUNK_SPAN_LEN: usize = 44;
const INODE_KEY_LEN: usize = 9;
const DIRENT_KEY_PREFIX_LEN: usize = 9;
const COOKIE_KEY_LEN: usize = 17;
/// `flags` bit 0: the exclusive-create verifier tail is present.
const FLAG_VERIFIER: u16 = 1 << 0;
/// `flags` bit 1: the reserved I-29 label tail is present.
const FLAG_LABEL: u16 = 1 << 1;
/// `flags` bit 2: regular file uses `Locator::ObjectManifest` instead of `Locator::NativeById`.
const FLAG_OBJECT_LOCATOR: u16 = 1 << 2;
/// `flags` bit 3: symlink target is an `NFDV`-encrypted envelope.
const FLAG_ENCRYPTED_TARGET: u16 = 1 << 3;
/// `flags` bit 4: character/block device number (`rdev`, 8-byte BE tail) is present (`WP-2.4a`).
const FLAG_RDEV: u16 = 1 << 4;
const KNOWN_INODE_FLAGS: u16 =
    FLAG_VERIFIER | FLAG_LABEL | FLAG_OBJECT_LOCATOR | FLAG_ENCRYPTED_TARGET | FLAG_RDEV;

pub(crate) fn corrupt(msg: &'static str) -> Error {
    Error::new(ErrorKind::Corrupt, msg)
}

/// Cursor over an input that must be consumed exactly.
pub(crate) struct Reader<'a> {
    pub(crate) rest: &'a [u8],
    what: &'static str,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8], what: &'static str) -> Self {
        Self { rest: bytes, what }
    }

    pub(crate) fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or_else(|| corrupt(self.what))?;
        self.rest = rest;
        Ok(*head)
    }

    pub(crate) fn take_slice(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self
            .rest
            .split_at_checked(n)
            .ok_or_else(|| corrupt(self.what))?;
        self.rest = rest;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_be_bytes(self.take::<1>()?))
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take::<2>()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take::<4>()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take::<8>()?))
    }

    pub(crate) fn timestamp(&mut self) -> Result<Timestamp> {
        let secs = i64::from_be_bytes(self.take::<8>()?);
        let nanos = self.u32()?;
        Timestamp::new(secs, nanos).ok_or_else(|| corrupt("timestamp nanoseconds out of range"))
    }

    pub(crate) fn finish(self) -> Result<()> {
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

/// The key of the object-plane carved LSN (`V`, third recovery cursor, `WP-2.1c`).
#[must_use]
pub fn carved_key() -> Vec<u8> {
    vec![PREFIX_CARVED]
}

/// The key of the object-plane drained LSN (`W`, remote-durable cursor, `WP-2.2a`).
#[must_use]
pub fn drained_key() -> Vec<u8> {
    vec![PREFIX_DRAINED]
}

/// Orphan inode marker key: `Z ‖ ino[8]` (`WP-2.4a`, open-unlinked files awaiting reclaim).
#[must_use]
pub fn orphan_key(ino: InodeId) -> Vec<u8> {
    let mut key = Vec::with_capacity(INODE_KEY_LEN);
    key.push(PREFIX_ORPHAN);
    key.extend_from_slice(&ino.to_be_bytes());
    key
}

/// Parses an orphan inode marker key (`Z ‖ ino[8]`).
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix, length, or inode id 0.
pub fn parse_orphan_key(key: &[u8]) -> Result<InodeId> {
    let mut r = Reader::new(key, "orphan key must be 9 bytes");
    if r.u8()? != PREFIX_ORPHAN {
        return Err(corrupt("orphan key has wrong prefix"));
    }
    let ino = InodeId::new(r.u64()?).ok_or_else(|| corrupt("orphan key holds inode id 0"))?;
    r.finish()?;
    Ok(ino)
}

/// Key range covering all orphan inode marker keys (`[Z, [)`).
#[must_use]
pub fn orphan_range() -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    (
        Bound::Included(vec![PREFIX_ORPHAN]),
        Bound::Excluded(vec![PREFIX_ORPHAN + 1]),
    )
}

/// The key of one verified remote pack catalog record (`O ‖ pack_id[8]`, `WP-2.2a`).
#[must_use]
pub fn remote_pack_key(pack_id: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(9);
    key.push(PREFIX_REMOTE_PACK);
    key.extend_from_slice(&pack_id.to_be_bytes());
    key
}

/// Parses a remote pack catalog key (`O ‖ pack_id[8]`).
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] unless `key` is exactly 9 bytes starting with [`PREFIX_REMOTE_PACK`].
pub fn parse_remote_pack_key(key: &[u8]) -> Result<u64> {
    if key.len() != 9 || key.first() != Some(&PREFIX_REMOTE_PACK) {
        return Err(corrupt("invalid remote pack catalog key"));
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&key[1..9]);
    Ok(u64::from_be_bytes(buf))
}

/// Inclusive-exclusive key range covering all [`PREFIX_REMOTE_PACK`] records.
#[must_use]
pub fn remote_pack_range() -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    (
        Bound::Included(vec![PREFIX_REMOTE_PACK]),
        Bound::Excluded(vec![PREFIX_REMOTE_PACK + 1]),
    )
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

/// Encodes the value of `V` (object-plane carved LSN, `WP-2.1c`).
#[must_use]
pub fn encode_carved_lsn(lsn: Lsn) -> [u8; 8] {
    lsn.get().to_be_bytes()
}

/// Decodes the value of `V` (object-plane carved LSN, `WP-2.1c`).
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] unless `bytes` is exactly 8 bytes.
pub fn decode_carved_lsn(bytes: &[u8]) -> Result<Lsn> {
    decode_limit(bytes).map(Lsn::new)
}

/// Encodes the value of `W` (object-plane drained LSN, `WP-2.2a`).
#[must_use]
pub fn encode_drained_lsn(lsn: Lsn) -> [u8; 8] {
    lsn.get().to_be_bytes()
}

/// Decodes the value of `W` (object-plane drained LSN, `WP-2.2a`).
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] unless `bytes` is exactly 8 bytes.
pub fn decode_drained_lsn(bytes: &[u8]) -> Result<Lsn> {
    decode_limit(bytes).map(Lsn::new)
}

/// Location of one chunk envelope inside a verified remote `NFRO` pack object (`WP-2.2a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RemoteChunkSpan {
    /// Keyless ciphertext content address (`BLAKE3-256(NFCE)`).
    pub address: ChunkAddress,
    /// Byte offset inside the remote `NFRO` object (matches inner `NFPK` offset).
    pub offset: u64,
    /// Exact byte length of the `NFCE` envelope (`> 0`).
    pub length: u32,
}

/// Verified remote pack catalog metadata stored under `O ‖ pack_id` and `Record::RemoteCommit`
/// (`WP-2.2a`, `INV-5`, `TM-RP-02`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RemotePackMeta {
    /// Monotonic pack identifier.
    pub pack_id: u64,
    /// Byte length of the inner `NFPK` pack bytes (excluding the 104-byte `NFRO` footer).
    pub pack_len: u64,
    /// `BLAKE3-256(pack_bytes)` committed for rollback detection (`TM-RP-02`).
    pub pack_hash: [u8; 32],
    /// Remote store ETag / version marker returned by the backend.
    pub etag: String,
    /// Chunk spans indexed in this pack.
    pub chunks: Vec<RemoteChunkSpan>,
}

impl RemotePackMeta {
    /// Encodes the catalog record using version 1 big-endian framing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `etag` exceeds [`MAX_ETAG_LEN`] or `chunks` exceeds
    /// [`MAX_REMOTE_PACK_CHUNKS`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        let etag_bytes = self.etag.as_bytes();
        let etag_len = u16::try_from(etag_bytes.len())
            .ok()
            .filter(|&n| usize::from(n) <= MAX_ETAG_LEN)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "remote pack etag exceeds maximum length",
                )
            })?;
        let chunk_count = u32::try_from(self.chunks.len())
            .ok()
            .filter(|&n| n as usize <= MAX_REMOTE_PACK_CHUNKS)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "remote pack chunk count exceeds maximum",
                )
            })?;
        let mut out = Vec::with_capacity(
            1 + 8 + 8 + 32 + 2 + etag_bytes.len() + 4 + self.chunks.len() * REMOTE_CHUNK_SPAN_LEN,
        );
        out.push(REMOTE_PACK_META_VERSION);
        out.extend_from_slice(&self.pack_id.to_be_bytes());
        out.extend_from_slice(&self.pack_len.to_be_bytes());
        out.extend_from_slice(&self.pack_hash);
        out.extend_from_slice(&etag_len.to_be_bytes());
        out.extend_from_slice(etag_bytes);
        out.extend_from_slice(&chunk_count.to_be_bytes());
        for c in &self.chunks {
            out.extend_from_slice(c.address.as_bytes());
            out.extend_from_slice(&c.offset.to_be_bytes());
            out.extend_from_slice(&c.length.to_be_bytes());
        }
        Ok(out)
    }

    /// Decodes and validates a [`RemotePackMeta`] record strictly.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for unknown version; [`ErrorKind::Corrupt`] for truncated
    /// input, trailing bytes, invalid UTF-8 ETag, oversized bounds, or out-of-bounds chunk spans.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "remote pack metadata truncated");
        let version = r.u8()?;
        if version != REMOTE_PACK_META_VERSION {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unsupported remote pack metadata version {version}"),
            ));
        }
        let pack_id = r.u64()?;
        let pack_len = r.u64()?;
        let pack_hash = r.take::<32>()?;
        let etag_len = usize::from(r.u16()?);
        if etag_len > MAX_ETAG_LEN {
            return Err(corrupt("remote pack etag exceeds maximum length"));
        }
        let etag_raw = r.take_slice(etag_len)?;
        let etag = std::str::from_utf8(etag_raw)
            .map_err(|_| corrupt("remote pack etag is not valid UTF-8"))?
            .to_owned();
        let chunk_count = usize::try_from(r.u32()?)
            .map_err(|_| corrupt("remote pack chunk_count overflows usize"))?;
        if chunk_count > MAX_REMOTE_PACK_CHUNKS {
            return Err(corrupt("remote pack chunk_count exceeds maximum"));
        }
        let expected_bytes = chunk_count
            .checked_mul(REMOTE_CHUNK_SPAN_LEN)
            .ok_or_else(|| corrupt("remote pack chunk table overflows usize"))?;
        if r.rest.len() != expected_bytes {
            return Err(corrupt("remote pack metadata length mismatch"));
        }
        let mut chunks = Vec::with_capacity(chunk_count);
        for _ in 0..chunk_count {
            let address = ChunkAddress::from_bytes(r.take::<32>()?);
            let offset = r.u64()?;
            let length = r.u32()?;
            if length == 0 {
                return Err(corrupt("remote pack chunk span length cannot be 0"));
            }
            let end = offset
                .checked_add(u64::from(length))
                .ok_or_else(|| corrupt("remote pack chunk span overflows u64"))?;
            if end > pack_len {
                return Err(corrupt("remote pack chunk span exceeds pack_len"));
            }
            chunks.push(RemoteChunkSpan {
                address,
                offset,
                length,
            });
        }
        r.finish()?;
        Ok(Self {
            pack_id,
            pack_len,
            pack_hash,
            etag,
            chunks,
        })
    }
}

/// The value of `F`: schema stamp (26), dataset id (16), and root default domain id (16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FormatRecord {
    /// Schema stamp.
    pub stamp: FormatStamp,
    /// The dataset this metadata belongs to.
    pub dataset: DatasetId,
    /// The root erase domain id of this dataset (ADR-0014 D1).
    pub default_domain: DomainId,
}

fn check_schema_stamp(stamp: &FormatStamp) -> Result<Access> {
    if stamp.version < SCHEMA_FORMAT.min_version {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!(
                "metadata schema version {} is no longer supported (expected {}); copy data out and recreate the dataset",
                stamp.version, SCHEMA_FORMAT.min_version
            ),
        ));
    }
    let access = stamp.check(SCHEMA_FORMAT)?;
    let meta_enc = stamp.incompat & INCOMPAT_ENCRYPTED_META != 0;
    let names_enc = stamp.incompat & INCOMPAT_NAMES_ENCRYPTED != 0;
    if meta_enc != names_enc {
        return Err(corrupt(
            "INCOMPAT_ENCRYPTED_META and INCOMPAT_NAMES_ENCRYPTED must both be set in schema v2",
        ));
    }
    Ok(access)
}

impl FormatRecord {
    /// Creates an unencrypted schema v2 format record.
    #[must_use]
    pub const fn current_unencrypted(dataset: DatasetId, default_domain: DomainId) -> Self {
        Self {
            stamp: FormatStamp::current(SCHEMA_FORMAT),
            dataset,
            default_domain,
        }
    }

    /// Creates an encrypted schema v2 format record (metadata + names encrypted).
    #[must_use]
    pub const fn current_encrypted(dataset: DatasetId, default_domain: DomainId) -> Self {
        let mut stamp = FormatStamp::current(SCHEMA_FORMAT);
        stamp.incompat = INCOMPAT_ENCRYPTED_META | INCOMPAT_NAMES_ENCRYPTED;
        Self {
            stamp,
            dataset,
            default_domain,
        }
    }

    /// Returns whether this dataset uses schema v2 metadata/name encryption.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.stamp.incompat & INCOMPAT_ENCRYPTED_META != 0
    }

    /// Sets or clears [`INCOMPAT_CASEFOLD_INDEX`] (`WP-2.4b`, `ADR-0015`).
    #[must_use]
    pub const fn with_casefold(mut self, enabled: bool) -> Self {
        if enabled {
            self.stamp.incompat |= INCOMPAT_CASEFOLD_INDEX;
        } else {
            self.stamp.incompat &= !INCOMPAT_CASEFOLD_INDEX;
        }
        self
    }

    /// Returns whether [`INCOMPAT_CASEFOLD_INDEX`] is set on this format record.
    #[must_use]
    pub const fn has_casefold(&self) -> bool {
        self.stamp.incompat & INCOMPAT_CASEFOLD_INDEX != 0
    }

    /// Sets or clears [`INCOMPAT_QUOTA`] (`WP-2.5a`).
    #[must_use]
    pub const fn with_quota(mut self, enabled: bool) -> Self {
        if enabled {
            self.stamp.incompat |= INCOMPAT_QUOTA;
        } else {
            self.stamp.incompat &= !INCOMPAT_QUOTA;
        }
        self
    }

    /// Returns whether [`INCOMPAT_QUOTA`] is set on this format record.
    #[must_use]
    pub const fn has_quota(&self) -> bool {
        self.stamp.incompat & INCOMPAT_QUOTA != 0
    }

    /// Encodes as stamp (26 bytes), dataset id (16 bytes), then default domain id (16 bytes).
    #[must_use]
    pub fn encode(&self) -> [u8; FORMAT_RECORD_LEN] {
        let mut out = [0u8; FORMAT_RECORD_LEN];
        let (s, rest) = out.split_at_mut(FormatStamp::ENCODED_LEN);
        let (d, dom) = rest.split_at_mut(16);
        s.copy_from_slice(&self.stamp.encode());
        d.copy_from_slice(&self.dataset.to_bytes());
        dom.copy_from_slice(&self.default_domain.to_bytes());
        out
    }

    /// Decodes [`Self::encode`] output. The 26-byte stamp is decoded and checked against
    /// [`SCHEMA_FORMAT`] first (INV-9, Q2-15).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for a newer or older version or an unknown `incompat`
    /// bit, and for an unknown `ro_compat` bit when the length is not the v2 length.
    /// [`ErrorKind::Corrupt`] for short input, invalid incompat combination, or wrong v2 length.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "format record must be 58 bytes");
        let stamp_bytes = r.take::<{ FormatStamp::ENCODED_LEN }>()?;
        let stamp = FormatStamp::decode(&stamp_bytes)?;
        let access = check_schema_stamp(&stamp)?;
        if access == Access::ReadOnly && bytes.len() != FORMAT_RECORD_LEN {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                "format record has unknown ro_compat features and an unknown layout",
            ));
        }
        let dataset = r.take::<16>()?;
        let default_domain = r.take::<16>()?;
        r.finish()?;
        Ok(Self {
            stamp,
            dataset: DatasetId::from_bytes(dataset),
            default_domain: DomainId::from_bytes(default_domain),
        })
    }

    /// Open-time sequence: decode, stamp check, dataset check, in that order.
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

    /// Checks this record against [`SCHEMA_FORMAT`] and the configured dataset id.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for version or incompat errors; [`ErrorKind::Corrupt`]
    /// for invalid flag combination or dataset mismatch.
    pub fn check(&self, configured: DatasetId) -> Result<Access> {
        let access = check_schema_stamp(&self.stamp)?;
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
    /// Symbolic link: the target is stored inline (or `NFDV`-encrypted when encrypted).
    Symlink = 3,
    /// Named pipe (FIFO, WP-2.4a).
    Fifo = 4,
    /// Unix domain socket (WP-2.4a).
    Socket = 5,
    /// Character device node (WP-2.4a, gated by `allow_device_nodes`).
    CharDevice = 6,
    /// Block device node (WP-2.4a, gated by `allow_device_nodes`).
    BlockDevice = 7,
}

impl FileType {
    /// The default locator this type stores (regular files may use `ObjectManifest` when
    /// `object_locator` is set on the inode).
    #[must_use]
    pub const fn locator(self) -> Locator {
        match self {
            Self::Regular => Locator::NativeById,
            Self::Directory | Self::Fifo | Self::Socket | Self::CharDevice | Self::BlockDevice => {
                Locator::None
            }
            Self::Symlink => Locator::Inline,
        }
    }

    /// The stored byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes the stored byte (1..=7).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for every value except 1..=7.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Regular),
            2 => Ok(Self::Directory),
            3 => Ok(Self::Symlink),
            4 => Ok(Self::Fifo),
            5 => Ok(Self::Socket),
            6 => Ok(Self::CharDevice),
            7 => Ok(Self::BlockDevice),
            _ => Err(corrupt("unknown inode type")),
        }
    }
}

/// Where the bytes of a file live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Locator {
    /// No locator (directories, FIFOs, sockets).
    None = 0,
    /// Native data plane, file named by inode id (regular files).
    NativeById = 1,
    /// The body follows the header in the inode value (symbolic links: the target).
    Inline = 2,
    /// Virtual Object Mode manifest in prefix `M` (regular files, WP-2.1c).
    ObjectManifest = 3,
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
            3 => Ok(Self::ObjectManifest),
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

// The last field (label length, 2 bytes at 119) ends at the v2 header length.
const _: () = assert!(119 + 2 == INODE_RECORD_LEN);

/// The value of `I`: one inode (schema v2, 121-byte header + optional target + optional I-29
/// label + optional create-verifier tail).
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
    /// File: bytes; directory: number of entries; symlink: plaintext target length.
    pub size: u64,
    /// File and symlink: number of names; directory: 2 + subdirectories.
    pub nlink: u32,
    /// Generation.
    pub generation: Generation,
    /// Per-inode change counter.
    pub change: u64,
    /// Directory: parent id (root: 1); non-directory: `None` (stored as 0).
    pub parent: Option<InodeId>,
    /// Access time.
    pub atime: Timestamp,
    /// Modification time.
    pub mtime: Timestamp,
    /// Change time.
    pub ctime: Timestamp,
    /// Birth time.
    pub btime: Timestamp,
    /// Owning erase domain (ADR-0014 D1).
    pub domain_id: DomainId,
    /// Domain key epoch at which domain-encrypted inline payloads were sealed.
    pub key_epoch: KeyEpoch,
    /// Symlink target (`Some` exactly for a symlink; plaintext or `NFDV` blob per `target_encrypted`).
    pub target: Option<Vec<u8>>,
    /// Whether `target` is an `NFDV`-encrypted symlink envelope (`FLAG_ENCRYPTED_TARGET`).
    pub target_encrypted: bool,
    /// Reserved I-29 label (1..=[`MAX_LABEL_LEN`] bytes when present).
    pub label: Option<Vec<u8>>,
    /// Regular files only: `true` selects `Locator::ObjectManifest` (`FLAG_OBJECT_LOCATOR`).
    pub object_locator: bool,
    /// Exclusive-create verifier (regular files only), kept for retransmissions (R-MB3-13).
    pub create_verifier: Option<[u8; CREATE_VERIFIER_LEN]>,
    /// Encoded device number for character/block device nodes (`WP-2.4a`, `FLAG_RDEV`).
    pub rdev: Option<u64>,
}

impl InodeRecord {
    /// Encodes the record: 121-byte header, then optional `target`, `label`, `create_verifier`,
    /// and `rdev`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let body = self.target.as_deref().unwrap_or_default();
        let label = self.label.as_deref().unwrap_or_default();
        let mut head = [0u8; INODE_RECORD_LEN];
        put(
            &mut head,
            0,
            &[INODE_RECORD_VERSION, self.file_type.as_u8()],
        );
        let mut flags = 0u16;
        if self.create_verifier.is_some() {
            flags |= FLAG_VERIFIER;
        }
        if self.label.is_some() {
            flags |= FLAG_LABEL;
        }
        if self.object_locator {
            flags |= FLAG_OBJECT_LOCATOR;
        }
        if self.target_encrypted {
            flags |= FLAG_ENCRYPTED_TARGET;
        }
        if self.rdev.is_some() {
            flags |= FLAG_RDEV;
        }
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
        put(&mut head, 96, &self.domain_id.to_bytes());
        put(&mut head, 112, &self.key_epoch.to_be_bytes());
        let locator = if self.file_type == FileType::Regular && self.object_locator {
            Locator::ObjectManifest
        } else {
            self.file_type.locator()
        };
        put(&mut head, 116, &[locator.as_u8()]);
        let body_len = u16::try_from(body.len()).unwrap_or(u16::MAX);
        put(&mut head, 117, &body_len.to_be_bytes());
        let label_len = u16::try_from(label.len()).unwrap_or(u16::MAX);
        put(&mut head, 119, &label_len.to_be_bytes());
        let mut out = head.to_vec();
        out.extend_from_slice(body);
        out.extend_from_slice(label);
        if let Some(v) = &self.create_verifier {
            out.extend_from_slice(v);
        }
        if let Some(rdev) = self.rdev {
            out.extend_from_slice(&rdev.to_be_bytes());
        }
        out
    }

    /// Decodes [`Self::encode`] output.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for a record version other than 2.
    /// [`ErrorKind::Corrupt`] for structural violations, trailing bytes, invalid flags, invalid
    /// locator pairing, invalid label/target/verifier tails, mode above `0o7777`, or bad timestamps.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "inode record has the wrong length");
        let version = r.u8()?;
        if version != INODE_RECORD_VERSION {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("inode record version {version} is not supported (expected 2)"),
            ));
        }
        let file_type = FileType::from_u8(r.u8()?)?;
        let flags = r.u16()?;
        if flags & !KNOWN_INODE_FLAGS != 0 {
            return Err(corrupt("inode record has an unknown flag"));
        }
        let object_locator = flags & FLAG_OBJECT_LOCATOR != 0;
        let target_encrypted = flags & FLAG_ENCRYPTED_TARGET != 0;
        let has_label = flags & FLAG_LABEL != 0;
        let has_verifier = flags & FLAG_VERIFIER != 0;
        let has_rdev = flags & FLAG_RDEV != 0;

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
        let domain_id = DomainId::from_bytes(r.take::<16>()?);
        let key_epoch = KeyEpoch::from_be_bytes(r.take::<4>()?);
        let locator = Locator::from_u8(r.u8()?)?;
        let body_len = usize::from(r.u16()?);
        let label_len = usize::from(r.u16()?);

        if object_locator && file_type != FileType::Regular {
            return Err(corrupt("object_locator flag on a non-regular inode"));
        }
        let expected_locator = if file_type == FileType::Regular && object_locator {
            Locator::ObjectManifest
        } else {
            file_type.locator()
        };
        if expected_locator != locator {
            return Err(corrupt("inode record type and locator do not pair"));
        }
        if target_encrypted && file_type != FileType::Symlink {
            return Err(corrupt("target_encrypted flag on a non-symlink inode"));
        }
        let target = if locator == Locator::Inline {
            let body = r.take_slice(body_len)?;
            if parent.is_some() {
                return Err(corrupt("symlink parent link is inconsistent"));
            }
            if target_encrypted {
                if size == 0 || size > MAX_SYMLINK_TARGET as u64 {
                    return Err(corrupt("encrypted symlink plaintext size out of range"));
                }
                let expected_body = usize::try_from(size)
                    .ok()
                    .and_then(|s| s.checked_add(NFDV_HEADER_LEN))
                    .and_then(|s| s.checked_add(AEAD_TAG_LEN));
                if expected_body != Some(body_len) {
                    return Err(corrupt(
                        "encrypted symlink envelope length does not match size",
                    ));
                }
                let _ = validate_nfdv_header(body, 0)?;
            } else {
                if body_len == 0 || body_len > MAX_SYMLINK_TARGET {
                    return Err(corrupt("symlink target length is not 1..=4096"));
                }
                if body.contains(&0) {
                    return Err(corrupt("symlink target contains NUL"));
                }
                if u64::try_from(body_len).ok() != Some(size) {
                    return Err(corrupt("symlink size is inconsistent"));
                }
            }
            Some(body.to_vec())
        } else {
            if body_len != 0 {
                return Err(corrupt("inode record has a locator body it cannot have"));
            }
            None
        };
        let label = if has_label {
            if label_len == 0 || label_len > MAX_LABEL_LEN {
                return Err(corrupt("inode label length is not 1..=256"));
            }
            Some(r.take_slice(label_len)?.to_vec())
        } else {
            if label_len != 0 {
                return Err(corrupt("inode label bytes present without FLAG_LABEL"));
            }
            None
        };
        let create_verifier = if has_verifier {
            if file_type != FileType::Regular {
                return Err(corrupt("create verifier on an inode that is not a file"));
            }
            Some(r.take::<CREATE_VERIFIER_LEN>()?)
        } else {
            None
        };
        let rdev = if has_rdev {
            if !matches!(file_type, FileType::CharDevice | FileType::BlockDevice) {
                return Err(corrupt("rdev on an inode that is not a device node"));
            }
            Some(r.u64()?)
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
            domain_id,
            key_epoch,
            target,
            target_encrypted,
            label,
            object_locator,
            create_verifier,
            rdev,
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
    use nerofs_core::crypto::SecretKey;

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

    const SAMPLE_DOMAIN: DomainId = DomainId::from_bytes([0x11; 16]);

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
            domain_id: SAMPLE_DOMAIN,
            key_epoch: KeyEpoch::INITIAL,
            target: None,
            target_encrypted: false,
            label: None,
            object_locator: false,
            create_verifier: None,
            rdev: None,
        }
    }

    fn sample_inode_bytes() -> Vec<u8> {
        let mut v = vec![2, 1, 0, 0];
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
        v.extend_from_slice(&[0x11; 16]); // domain_id
        v.extend_from_slice(&0u32.to_be_bytes()); // key_epoch
        v.push(1); // Locator::NativeById
        v.extend_from_slice(&[0, 0]); // target_len
        v.extend_from_slice(&[0, 0]); // label_len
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
        assert_eq!(SCHEMA_FORMAT.min_version, 2);
        assert_eq!(SCHEMA_FORMAT.max_version, 2);
        assert_eq!(SCHEMA_FORMAT.known_ro_compat, RO_COMPAT_SNAPSHOTS);
        assert_eq!(
            SCHEMA_FORMAT.known_incompat,
            INCOMPAT_ENCRYPTED_META
                | INCOMPAT_NAMES_ENCRYPTED
                | INCOMPAT_CASEFOLD_INDEX
                | INCOMPAT_ACL
                | INCOMPAT_QUOTA
                | INCOMPAT_ERASE_DOMAINS
        );
        assert_eq!(INCOMPAT_ENCRYPTED_META, 1);
        assert_eq!(INCOMPAT_NAMES_ENCRYPTED, 2);
        assert_eq!(INCOMPAT_CASEFOLD_INDEX, 4);
        assert_eq!(INCOMPAT_ACL, 8);
        assert_eq!(INCOMPAT_QUOTA, 16);
        assert_eq!(INCOMPAT_ERASE_DOMAINS, 32);
    }

    #[test]
    fn quota_flag_is_independent_of_the_others() {
        let dataset = DatasetId::from_bytes([1; 16]);
        let domain = DomainId::from_bytes([2; 16]);
        for base in [
            FormatRecord::current_unencrypted(dataset, domain),
            FormatRecord::current_encrypted(dataset, domain).with_casefold(true),
        ] {
            assert!(!base.has_quota());
            let on = base.with_quota(true);
            assert!(on.has_quota());
            assert_eq!(on.has_casefold(), base.has_casefold());
            assert_eq!(on.is_encrypted(), base.is_encrypted());
            assert_eq!(FormatRecord::decode(&on.encode()).unwrap(), on);
            assert_eq!(on.with_quota(false), base);
        }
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

    /// A copy of the metadata does not show where the same name is used again.
    #[test]
    fn equal_names_in_two_places_have_different_hashes() {
        let key = SecretKey::from_bytes([3; 32]);
        let (a, b) = (InodeId::new(5).unwrap(), InodeId::new(6).unwrap());
        let mut hashes = std::collections::BTreeSet::new();
        for row in [
            encrypted_dirent_key(a, &key, b"name"),
            encrypted_dirent_key(b, &key, b"name"),
            encrypted_dirent_key(a, &key, b"other"),
            encrypted_casefold_key(a, &key, b"name"),
            encrypted_casefold_key(b, &key, b"name"),
            encrypted_xattr_key(a, 1, &key, b"name"),
            encrypted_xattr_key(a, 2, &key, b"name"),
            encrypted_xattr_key(b, 1, &key, b"name"),
        ] {
            assert!(hashes.insert(row[row.len() - 32..].to_vec()));
        }
        assert_eq!(
            encrypted_dirent_key(a, &key, b"name"),
            encrypted_dirent_key(a, &key, b"name")
        );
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
        let dom = DomainId::from_bytes([0xCD; 16]);
        let rec = FormatRecord::current_encrypted(ds, dom);
        let enc = rec.encode();
        assert_eq!(enc.len(), 58);
        let mut expected = vec![0, 2];
        expected.extend_from_slice(&[0; 23]);
        expected.push(3); // INCOMPAT_ENCRYPTED_META | INCOMPAT_NAMES_ENCRYPTED
        expected.extend_from_slice(&[0xAB; 16]);
        expected.extend_from_slice(&[0xCD; 16]);
        assert_eq!(enc.as_slice(), expected.as_slice());
        assert_eq!(FormatRecord::decode(&enc).unwrap(), rec);
        assert!(rec.is_encrypted());
        assert!(!FormatRecord::current_unencrypted(ds, dom).is_encrypted());
        assert_eq!(kind(FormatRecord::decode(&enc[..57])), ErrorKind::Corrupt);
        let mut long = enc.to_vec();
        long.push(0);
        assert_eq!(kind(FormatRecord::decode(&long)), ErrorKind::Corrupt);
        assert_eq!(kind(FormatRecord::decode(&[])), ErrorKind::Corrupt);
    }

    #[test]
    fn format_check_outcomes() {
        let ds = DatasetId::from_bytes([1; 16]);
        let other = DatasetId::from_bytes([2; 16]);
        let dom = DomainId::from_bytes([3; 16]);
        let base = FormatRecord::current_encrypted(ds, dom);
        assert_eq!(base.check(ds).unwrap(), Access::ReadWrite);

        let with = |stamp: FormatStamp| FormatRecord { stamp, ..base };
        let newer = with(FormatStamp {
            version: 3,
            ..base.stamp
        });
        assert_eq!(kind(newer.check(ds)), ErrorKind::UnsupportedFormat);
        let older = with(FormatStamp {
            version: 1,
            ..base.stamp
        });
        let err = older.check(ds).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
        assert!(err.to_string().contains("copy data out and recreate"));
        let bad_combo = with(FormatStamp {
            incompat: INCOMPAT_NAMES_ENCRYPTED,
            ..base.stamp
        });
        assert_eq!(kind(bad_combo.check(ds)), ErrorKind::Corrupt);
        let incompat = with(FormatStamp {
            incompat: 1 << 40,
            ..base.stamp
        });
        assert_eq!(kind(incompat.check(ds)), ErrorKind::UnsupportedFormat);
        let ro = with(FormatStamp {
            ro_compat: 1 << 40,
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
        assert_eq!(enc.len(), 121);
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
        assert_eq!(enc.get(116), Some(&0));
        assert_eq!(InodeRecord::decode(&enc).unwrap(), dir);

        let obj = InodeRecord {
            object_locator: true,
            label: Some(b"tenant-a".to_vec()),
            ..rec
        };
        let enc = obj.encode();
        assert_eq!(enc.get(116), Some(&(Locator::ObjectManifest as u8)));
        assert_eq!(InodeRecord::decode(&enc).unwrap(), obj);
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
        for t in [0u8, 6, 255] {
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
            kind(InodeRecord::decode(&mutate(|v| v[116] = 2))),
            ErrorKind::Corrupt
        );
        let bad_len = mutate(|v| v[117..119].copy_from_slice(&1u16.to_be_bytes()));
        assert_eq!(kind(InodeRecord::decode(&bad_len)), ErrorKind::Corrupt);
        let with_body = mutate(|v| {
            v[117..119].copy_from_slice(&2u16.to_be_bytes());
            v.extend_from_slice(&[9, 9]);
        });
        assert_eq!(kind(InodeRecord::decode(&with_body)), ErrorKind::Corrupt);
    }

    #[test]
    fn inode_unknown_version_is_unsupported_format() {
        for ver in [0u8, 1, 3, 255] {
            assert_eq!(
                kind(InodeRecord::decode(&mutate(|v| v[0] = ver))),
                ErrorKind::UnsupportedFormat
            );
        }
        assert_eq!(
            kind(InodeRecord::decode(&[3])),
            ErrorKind::UnsupportedFormat
        );
        assert_eq!(
            kind(InodeRecord::decode(&[3; 200])),
            ErrorKind::UnsupportedFormat
        );
    }

    #[test]
    fn format_open_refuses_newer_stamp_whatever_the_length() {
        let ds = DatasetId::from_bytes([1; 16]);
        let dom = DomainId::from_bytes([2; 16]);
        let v2 = FormatRecord::current_unencrypted(ds, dom).encode();
        let stamp_of = |version: u16, ro: u64, inc: u64| {
            FormatStamp {
                version,
                compat: 0,
                ro_compat: ro,
                incompat: inc,
            }
            .encode()
        };
        // v3 stamp followed by extra bytes: UnsupportedFormat, not Corrupt.
        let mut v3 = stamp_of(3, 0, 0).to_vec();
        v3.extend_from_slice(&[7; 40]);
        assert_eq!(
            kind(FormatRecord::open(&v3, ds)),
            ErrorKind::UnsupportedFormat
        );
        assert_eq!(
            kind(FormatRecord::decode(&stamp_of(3, 0, 0))),
            ErrorKind::UnsupportedFormat
        );
        // v1 stamp refused with copy-out message (Q2-15).
        let mut v1 = stamp_of(1, 0, 1).to_vec();
        v1.extend_from_slice(&[0; 16]);
        let err = FormatRecord::decode(&v1).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
        assert!(err.to_string().contains("copy data out and recreate"));
        // Unknown incompat bit with extra bytes.
        let mut inc = stamp_of(2, 0, 1 << 40).to_vec();
        inc.extend_from_slice(&[0; 40]);
        assert_eq!(
            kind(FormatRecord::decode(&inc)),
            ErrorKind::UnsupportedFormat
        );
        // Unknown ro_compat: read-only at v2 length, refused when layout differs.
        let mut ro = stamp_of(2, 2, 0).to_vec();
        ro.extend_from_slice(&[1; 32]);
        assert_eq!(FormatRecord::open(&ro, ds).unwrap().1, Access::ReadOnly);
        ro.push(0);
        assert_eq!(
            kind(FormatRecord::decode(&ro)),
            ErrorKind::UnsupportedFormat
        );
        assert_eq!(kind(FormatRecord::decode(&v2[..25])), ErrorKind::Corrupt);
        assert_eq!(kind(FormatRecord::decode(&v2[..40])), ErrorKind::Corrupt);
        let (rec, access) = FormatRecord::open(&v2, ds).unwrap();
        assert_eq!(
            (rec, access),
            (
                FormatRecord::current_unencrypted(ds, dom),
                Access::ReadWrite
            )
        );
        assert_eq!(
            kind(FormatRecord::open(&v2, DatasetId::from_bytes([9; 16]))),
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
        for ft in [
            FileType::Regular,
            FileType::Directory,
            FileType::Fifo,
            FileType::Socket,
        ] {
            let rec = InodeRecord {
                file_type: ft,
                ..sample_inode()
            };
            let enc = rec.encode();
            assert_eq!(enc.get(116), Some(&ft.locator().as_u8()));
            assert_eq!(InodeRecord::decode(&enc).unwrap(), rec);
        }
        assert_eq!(FileType::Regular.locator(), Locator::NativeById);
        assert_eq!(FileType::Directory.locator(), Locator::None);
        assert_eq!(FileType::Fifo.locator(), Locator::None);
        assert_eq!(FileType::Socket.locator(), Locator::None);
        // A mismatched tag on decode is Corrupt.
        let dir_native = mutate(|v| v[1] = 2);
        assert_eq!(kind(InodeRecord::decode(&dir_native)), ErrorKind::Corrupt);
        let reg_none = mutate(|v| v[116] = 0);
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
        for t in [0u8, 8, 9] {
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
        assert_eq!(FileType::Fifo.as_u8(), 4);
        assert_eq!(FileType::Socket.as_u8(), 5);
        assert_eq!(FileType::Symlink.locator(), Locator::Inline);
        assert_eq!(Locator::None.as_u8(), 0);
        assert_eq!(Locator::NativeById.as_u8(), 1);
        assert_eq!(Locator::Inline.as_u8(), 2);
        assert_eq!(Locator::ObjectManifest.as_u8(), 3);
        assert_eq!(FileType::from_u8(3).unwrap(), FileType::Symlink);
        assert_eq!(FileType::from_u8(4).unwrap(), FileType::Fifo);
        assert_eq!(FileType::from_u8(5).unwrap(), FileType::Socket);
        assert_eq!(kind(FileType::from_u8(8)), ErrorKind::Corrupt);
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
        assert_eq!(enc.len(), 121 + 6);
        assert_eq!(enc.get(1), Some(&3));
        assert_eq!(enc.get(116), Some(&2));
        assert_eq!(enc.get(117..119), Some(&[0, 6][..]));
        assert_eq!(enc.get(119..121), Some(&[0, 0][..]));
        assert_eq!(enc.get(121..), Some(&target[..]));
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
        nul[122] = 0;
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
        assert_eq!(enc.len(), 121 + 8);
        assert_eq!(enc.get(2..4), Some(&[0, 1][..]));
        assert_eq!(enc.get(121..), Some(&[1, 2, 3, 4, 5, 6, 7, 8][..]));
        assert_eq!(InodeRecord::decode(&enc).unwrap(), rec);
        for n in 121..enc.len() {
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
            FormatRecord::current_encrypted(DatasetId::from_bytes([3; 16]), SAMPLE_DOMAIN)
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

    #[test]
    fn v2_reserved_prefixes_and_domain_record_golden() {
        let dom = DomainId::from_bytes([0x22; 16]);
        let dk = domain_key(dom);
        assert_eq!(dk.len(), DOMAIN_KEY_LEN);
        assert_eq!(dk[0], PREFIX_DOMAIN);
        assert_eq!(parse_domain_key(&dk).unwrap(), dom);
        assert_eq!(
            domain_range(),
            (Bound::Included(vec![b'T']), Bound::Excluded(vec![b'U']))
        );

        let rec = DomainRecord::new_dataset_root(Lsn::new(42));
        let enc = rec.encode();
        assert_eq!(enc.len(), DOMAIN_RECORD_LEN);
        assert_eq!(DomainRecord::decode(&enc).unwrap(), rec);
        let mut bad_ver = enc;
        bad_ver[0] = 2;
        assert_eq!(
            kind(DomainRecord::decode(&bad_ver)),
            ErrorKind::UnsupportedFormat
        );

        let tag = nerofs_core::id::KeyedTag::from_bytes([0x33; 32]);
        let uk = dedup_key(dom, tag);
        assert_eq!(uk.len(), DEDUP_KEY_LEN);
        assert_eq!(parse_dedup_key(&uk).unwrap(), (dom, tag));
        let (start, end) = dedup_domain_range(dom);
        assert!(in_bounds(&uk, as_ref_bound(&start), as_ref_bound(&end)));

        let ck = casefold_key(id(5), b"abc").unwrap();
        assert_eq!(parse_casefold_key(&ck).unwrap(), (id(5), &b"abc"[..]));
        let xk = xattr_key(id(5), 1, b"user.a").unwrap();
        assert_eq!(parse_xattr_key(&xk).unwrap(), (id(5), 1, &b"user.a"[..]));
        let ak = acl_key(id(5));
        assert_eq!(parse_acl_key(&ak).unwrap(), id(5));
        let mk = manifest_key(id(5), 4096);
        assert_eq!(parse_manifest_key(&mk).unwrap(), (id(5), 4096));
        let sk = snapshot_key(9);
        assert_eq!(parse_snapshot_key(&sk).unwrap(), 9);
        let qk = quota_key(1, 1000);
        assert_eq!(parse_quota_key(&qk).unwrap(), (1, 1000));
        let pk = protocol_key(2, b"client").unwrap();
        assert_eq!(parse_protocol_key(&pk).unwrap(), (2, &b"client"[..]));
    }

    #[test]
    fn v2_nfmv_and_nfdv_round_trip_padding_and_aad_tamper() {
        use nerofs_core::crypto::{
            DatasetKey, DomainKey, aead_open, aead_seal, derive_dataset_subkeys,
            derive_domain_subkeys, derive_labeled_aead,
        };
        use nerofs_core::rand::SeededRng;

        let mut rng = SeededRng::new(0x21B);
        let ds = DatasetId::from_bytes([0x01; 16]);
        let other_ds = DatasetId::from_bytes([0x02; 16]);
        let dom = DomainId::from_bytes([0x10; 16]);
        let other_dom = DomainId::from_bytes([0x20; 16]);
        let ds_key = DatasetKey::random(&mut rng).unwrap();
        let d_key = DomainKey::random(&mut rng).unwrap();
        let ds_sub = derive_dataset_subkeys(&ds_key, ds).unwrap();
        let d_sub = derive_domain_subkeys(&d_key, dom, KeyEpoch::INITIAL).unwrap();

        // NFMV round-trip and row/dataset swap detection.
        let key_a = inode_key(id(1));
        let key_b = inode_key(id(2));
        let sealed = seal_meta_value(&ds_sub, ds, &key_a, b"secret-inode", &mut rng).unwrap();
        assert_eq!(
            open_meta_value(&ds_sub, ds, &key_a, &sealed).unwrap(),
            b"secret-inode"
        );
        assert_eq!(
            kind(open_meta_value(&ds_sub, ds, &key_b, &sealed)),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(open_meta_value(&ds_sub, other_ds, &key_a, &sealed)),
            ErrorKind::Corrupt
        );
        let mut flipped = sealed.clone();
        let last_idx = flipped.len() - 1;
        flipped[last_idx] ^= 1;
        assert_eq!(
            kind(open_meta_value(&ds_sub, ds, &key_a, &flipped)),
            ErrorKind::Corrupt
        );

        // NFDV name sealing: 32-byte bucket padding + parent/domain/dataset binding.
        let entry = |parent, child, file_type, cookie| NameBinding::Entry {
            parent,
            child,
            file_type,
            cookie,
        };
        let row = entry(id(1), id(9), FileType::Regular, 3);
        let short_name =
            seal_domain_name(&d_sub, ds, dom, KeyEpoch::INITIAL, row, b"hi", &mut rng).unwrap();
        let name_30 = seal_domain_name(
            &d_sub,
            ds,
            dom,
            KeyEpoch::INITIAL,
            row,
            &[b'a'; 30],
            &mut rng,
        )
        .unwrap();
        let name_31 = seal_domain_name(
            &d_sub,
            ds,
            dom,
            KeyEpoch::INITIAL,
            row,
            &[b'a'; 31],
            &mut rng,
        )
        .unwrap();
        assert_eq!(
            short_name.len(),
            name_30.len(),
            "2..30 bytes share 32B bucket"
        );
        assert_eq!(
            name_31.len(),
            name_30.len() + 32,
            "31 bytes spills to 64B bucket"
        );
        assert_eq!(
            open_domain_name(&d_sub, ds, dom, row, &short_name).unwrap(),
            (KeyEpoch::INITIAL, b"hi".to_vec())
        );
        for moved in [
            entry(id(2), id(9), FileType::Regular, 3),
            entry(id(1), id(8), FileType::Regular, 3),
            entry(id(1), id(9), FileType::Directory, 3),
            entry(id(1), id(9), FileType::Regular, 4),
            NameBinding::Record { parent: id(1) },
            NameBinding::Casefold { row_key: b"C" },
        ] {
            assert_eq!(
                kind(open_domain_name(&d_sub, ds, dom, moved, &short_name)),
                ErrorKind::Corrupt,
                "{moved:?}"
            );
        }
        // A name inside a journal record opens under its own parent only.
        let record = |parent| NameBinding::Record { parent };
        let logged = seal_domain_name(
            &d_sub,
            ds,
            dom,
            KeyEpoch::INITIAL,
            record(id(1)),
            b"hi",
            &mut rng,
        )
        .unwrap();
        assert_eq!(
            open_domain_name(&d_sub, ds, dom, record(id(1)), &logged).unwrap(),
            (KeyEpoch::INITIAL, b"hi".to_vec())
        );
        for moved in [record(id(2)), row] {
            assert_eq!(
                kind(open_domain_name(&d_sub, ds, dom, moved, &logged)),
                ErrorKind::Corrupt,
                "{moved:?}"
            );
        }
        // The documented layout: a 44-byte header, then AES-256-GCM over the padded name with
        // `header | dataset | domain | 'D' | parent | child | type | cookie` as associated data.
        let (header, ct) = short_name.split_at(NFDV_HEADER_LEN);
        assert_eq!(header[..8], *b"NFDV\x02\x02\x20\x00");
        assert_eq!(header[36..], [0; 8]);
        let nonce = header[12..36].try_into().unwrap();
        let (key, nonce) = d_sub.name_rows.derive(&nonce).unwrap();
        let mut aad = header.to_vec();
        aad.extend_from_slice(&ds.to_bytes());
        aad.extend_from_slice(&dom.to_bytes());
        aad.push(b'D');
        aad.extend_from_slice(&1u64.to_be_bytes());
        aad.extend_from_slice(&9u64.to_be_bytes());
        aad.push(FileType::Regular.as_u8());
        aad.extend_from_slice(&3u64.to_be_bytes());
        let padded = aead_open(&key, &nonce, &aad, ct).unwrap();
        assert_eq!(padded[..4], [0, 2, b'h', b'i']);
        assert_eq!(padded.len(), 32);
        // Names and values sealed with the first algorithm still open.
        let mut old_header = header.to_vec();
        old_header[5] = META_AEAD_AES256_GCM;
        old_header[12..].fill(7);
        let label = b"nerofs-domain-name-env-v2";
        let (key, nonce) = derive_labeled_aead(&d_sub.name, &[7; 32], label).unwrap();
        aad[..NFDV_HEADER_LEN].copy_from_slice(&old_header);
        let old = [
            &old_header[..],
            &aead_seal(&key, &nonce, &aad, &padded).unwrap(),
        ]
        .concat();
        assert_eq!(
            open_domain_name(&d_sub, ds, dom, row, &old).unwrap(),
            (KeyEpoch::INITIAL, b"hi".to_vec())
        );
        let mut old = b"NFMV\x01\x01\x00\x00".to_vec();
        old.extend([7; 32]);
        let (key, nonce) =
            derive_labeled_aead(&ds_sub.metadata, &[7; 32], b"nerofs-meta-val-v2").unwrap();
        let aad = [&old[..], &ds.to_bytes(), &key_a].concat();
        old.extend(aead_seal(&key, &nonce, &aad, b"value").unwrap());
        assert_eq!(
            open_meta_value(&ds_sub, ds, &key_a, &old).unwrap(),
            b"value"
        );
        // The algorithm cannot be swapped, and there is one spelling of a nonce.
        for (at, to, want) in [
            (5, 1, ErrorKind::Corrupt),
            (5, 3, ErrorKind::UnsupportedFormat),
            (32, 1, ErrorKind::Corrupt),
        ] {
            let mut changed = sealed.clone();
            changed[at] = to;
            assert_eq!(kind(open_meta_value(&ds_sub, ds, &key_a, &changed)), want);
            let mut changed = short_name.clone();
            changed[if at == 5 { 5 } else { 36 }] = to;
            assert_eq!(kind(open_domain_name(&d_sub, ds, dom, row, &changed)), want);
        }
        // The layout that bound a name to its parent only is refused, not misread.
        let mut v1 = short_name.clone();
        v1[4] = 1;
        assert_eq!(
            kind(open_domain_name(&d_sub, ds, dom, row, &v1)),
            ErrorKind::UnsupportedFormat
        );
        assert_eq!(
            kind(open_domain_name(&d_sub, ds, other_dom, row, &short_name)),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(open_domain_name(&d_sub, other_ds, dom, row, &short_name)),
            ErrorKind::Corrupt
        );

        // Encrypted dirent & cookie entry framing.
        let ed = EncryptedDirent {
            child: id(9),
            file_type: FileType::Regular,
            cookie: 3,
            enc_name: short_name.clone(),
        };
        assert_eq!(EncryptedDirent::decode(&ed.encode()).unwrap(), ed);
        let ec = EncryptedCookieEntry {
            child: id(9),
            file_type: FileType::Regular,
            enc_name: short_name,
        };
        assert_eq!(EncryptedCookieEntry::decode(&ec.encode()).unwrap(), ec);

        // NFDV symlink target sealing + inode round-trip.
        let sym_blob = seal_domain_symlink(
            &d_sub.data,
            ds,
            dom,
            KeyEpoch::INITIAL,
            id(7),
            b"../target",
            &mut rng,
        )
        .unwrap();
        assert_eq!(
            open_domain_symlink(&d_sub.data, ds, dom, id(7), &sym_blob).unwrap(),
            (KeyEpoch::INITIAL, b"../target".to_vec())
        );
        assert_eq!(
            kind(open_domain_symlink(&d_sub.data, ds, dom, id(8), &sym_blob)),
            ErrorKind::Corrupt
        );
        let sym_ino = InodeRecord {
            file_type: FileType::Symlink,
            size: 9,
            target: Some(sym_blob),
            target_encrypted: true,
            domain_id: dom,
            ..sample_inode()
        };
        assert_eq!(InodeRecord::decode(&sym_ino.encode()).unwrap(), sym_ino);
    }

    #[test]
    fn remote_pack_meta_and_drained_cursor_round_trip() {
        assert_eq!(
            decode_drained_lsn(&encode_drained_lsn(Lsn::new(77))).unwrap(),
            Lsn::new(77)
        );
        let k = remote_pack_key(0x0102_0304_0506_0708);
        assert_eq!(parse_remote_pack_key(&k).unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(
            kind(parse_remote_pack_key(&[PREFIX_CARVED; 9])),
            ErrorKind::Corrupt
        );

        let meta = RemotePackMeta {
            pack_id: 42,
            pack_len: 1024,
            pack_hash: [0xAB; 32],
            etag: "\"abc123\"".to_owned(),
            chunks: vec![RemoteChunkSpan {
                address: ChunkAddress::from_bytes([0xCD; 32]),
                offset: 86,
                length: 200,
            }],
        };
        let encoded = meta.encode().unwrap();
        assert_eq!(RemotePackMeta::decode(&encoded).unwrap(), meta);

        // Unknown version refused with UnsupportedFormat.
        let mut bad_ver = encoded.clone();
        bad_ver[0] = 9;
        assert_eq!(
            kind(RemotePackMeta::decode(&bad_ver)),
            ErrorKind::UnsupportedFormat
        );

        // Trailing byte refused.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(kind(RemotePackMeta::decode(&trailing)), ErrorKind::Corrupt);

        // Span past pack_len refused.
        let bad_span = RemotePackMeta {
            pack_len: 100,
            ..meta
        };
        assert_eq!(
            kind(RemotePackMeta::decode(&bad_span.encode().unwrap())),
            ErrorKind::Corrupt
        );
    }
}
