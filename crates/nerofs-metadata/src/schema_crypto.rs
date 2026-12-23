// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Schema v2 cryptographic value envelopes (`NFMV`, `NFDV`), encrypted directory entries, domain
//! table records (`T`), and reserved v2 key prefixes (`C`, `X`, `A`, `M`, `S`, `Q`, `P`, `U`)
//! (`plan/phase-2/WP-2.1b.md`, `ADR-0014` D5/D6/D10).

use std::ops::Bound;

use nerofs_core::crypto::{
    AEAD_TAG_LEN, DatasetSubkeys, DomainSubkeys, NONCE_LEN, ROW_NONCE_LEN, RowKey, SecretKey,
    aead_open, aead_seal, derive_labeled_aead, keyed_tag,
};
use nerofs_core::error::{Error, ErrorKind, Result};
use nerofs_core::id::{DatasetId, DomainId, InodeId, KeyEpoch, KeyedTag, Lsn};
use nerofs_core::rand::Rng;

use super::schema::{
    FileType, MAX_NAME, MAX_SYMLINK_TARGET, PREFIX_COOKIE, PREFIX_DIRENT, Reader, corrupt,
};

/// Key prefix of the domain table (`T ‖ domain_id[16]`).
pub const PREFIX_DOMAIN: u8 = b'T';
/// Key prefix of the casefold index (`C`, reserved for WP-2.4b).
pub const PREFIX_CASEFOLD: u8 = b'C';
/// Key prefix of extended attributes (`X`, reserved for WP-2.4a).
pub const PREFIX_XATTR: u8 = b'X';
/// Key prefix of ACLs (`A`, reserved for WP-2.4c).
pub const PREFIX_ACL: u8 = b'A';
/// Key prefix of chunk manifests (`M`, reserved for WP-2.1c).
pub const PREFIX_MANIFEST: u8 = b'M';
/// Key prefix of snapshot metadata (`S`, reserved for WP-2.5c).
pub const PREFIX_SNAPSHOT: u8 = b'S';
/// Key prefix of quota records (`Q`, reserved for WP-2.5a).
pub const PREFIX_QUOTA: u8 = b'Q';
/// Key prefix of persisted protocol state (`P`, reserved for Phase 3/5).
pub const PREFIX_PROTOCOL: u8 = b'P';
/// Key prefix of the domain-scoped dedup index (`U`, reserved per Q2-07).
pub const PREFIX_DEDUP: u8 = b'U';

/// Length of an encrypted directory entry key: `D(1) + parent(8) + keyed_hash(32)`.
pub const ENCRYPTED_DIRENT_KEY_LEN: usize = 41;
/// Length of a domain table key: `T(1) + domain_id(16)`.
pub const DOMAIN_KEY_LEN: usize = 17;
/// Encoded length of a [`DomainRecord`].
pub const DOMAIN_RECORD_LEN: usize = 40;
/// Length of a dedup index key: `U(1) + domain_id(16) + tag(32)`.
pub const DEDUP_KEY_LEN: usize = 49;

/// Magic bytes for dataset-keyed metadata value envelopes (`NFMV`).
pub const NFMV_MAGIC: [u8; 4] = *b"NFMV";
/// Current `NFMV` format version.
pub const NFMV_VERSION: u8 = 1;
/// Header length of `NFMV`: `magic(4) + ver(1) + alg(1) + reserved(2) + salt(32)`.
pub const NFMV_HEADER_LEN: usize = 40;

/// Magic bytes for domain-keyed encrypted name/symlink envelopes (`NFDV`).
pub const NFDV_MAGIC: [u8; 4] = *b"NFDV";
/// Current `NFDV` format version. Version 1 bound a name to its parent only and is refused.
pub const NFDV_VERSION: u8 = 2;
/// Header length of `NFDV`: `magic(4) + ver(1) + alg(1) + pad_bucket(1) + reserved(1) + epoch(4) + salt(32)`.
pub const NFDV_HEADER_LEN: usize = 44;

/// Algorithm byte of `NFDV` symlink targets and xattrs, and of `NFMV` values and names written before
/// [`META_AEAD_XAES256_GCM`] (AES-256-GCM / HKDF-SHA256).
pub const META_AEAD_AES256_GCM: u8 = 1;
/// AEAD algorithm byte of XAES-256-GCM ([`RowKey`]), which `NFMV` values and names are sealed with.
/// Its nonce is in the first 24 bytes of the salt field, the others are 0.
pub const META_AEAD_XAES256_GCM: u8 = 2;

/// Padding bucket size for encrypted directory entry names (ADR-0014 D6).
pub const NAME_PAD_BUCKET: u8 = 32;

const DOMAIN_RECORD_VERSION: u8 = 1;
const KEY_LEN: usize = 32;
const KEYED_HASH_LEN: usize = 32;

// ---------------------------------------------------------------------------------------------
// Domain table records (`T`)
// ---------------------------------------------------------------------------------------------

/// Kind of an erase domain (ADR-0014 D1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DomainKind {
    /// Root dataset domain (one per dataset).
    Dataset = 1,
    /// Directory subtree domain (WP-2.5d).
    Directory = 2,
    /// Per-file domain (Phase 6).
    File = 3,
}

impl DomainKind {
    /// Decodes a stored domain kind byte.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for unknown values.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Dataset),
            2 => Ok(Self::Directory),
            3 => Ok(Self::File),
            _ => Err(corrupt("unknown domain kind")),
        }
    }
}

/// Lifecycle state of an erase domain (ADR-0014 D7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DomainState {
    /// Live, readable and writable.
    Active = 1,
    /// Erase requested (cancellable delay window).
    Requested = 2,
    /// Sealed by durable `ERASE` journal record.
    Sealed = 3,
    /// Domain key removed from live key store and evicted from caches.
    KeysDeleted = 4,
    /// Wrapping epoch rolled and previous WEK destroyed by key holder.
    Destroyed = 5,
    /// Residual ciphertext/index entries purged by GC.
    Purged = 6,
}

impl DomainState {
    /// Decodes a stored domain state byte.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for unknown values.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Active),
            2 => Ok(Self::Requested),
            3 => Ok(Self::Sealed),
            4 => Ok(Self::KeysDeleted),
            5 => Ok(Self::Destroyed),
            6 => Ok(Self::Purged),
            _ => Err(corrupt("unknown domain state")),
        }
    }

    /// Whether the domain left the namespace for good.
    #[must_use]
    pub const fn is_sealed(self) -> bool {
        match self {
            Self::Active | Self::Requested => false,
            Self::Sealed | Self::KeysDeleted | Self::Destroyed | Self::Purged => true,
        }
    }
}

/// Value of prefix `T`: one erase domain table entry (40 bytes big-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DomainRecord {
    /// Domain kind.
    pub kind: DomainKind,
    /// Erase lifecycle state.
    pub state: DomainState,
    /// Current key rotation epoch of this domain.
    pub key_epoch: KeyEpoch,
    /// Parent domain (`None` for the root dataset domain).
    pub parent_domain: Option<DomainId>,
    /// Journal LSN at which the domain was created (`0` for initial dataset root domain if pre-init).
    pub create_lsn: Lsn,
    /// Journal LSN at which the domain was sealed for erase (`Lsn::ZERO` while active).
    pub erase_lsn: Lsn,
}

impl DomainRecord {
    /// Creates an active root dataset domain record.
    #[must_use]
    pub const fn new_dataset_root(create_lsn: Lsn) -> Self {
        Self {
            kind: DomainKind::Dataset,
            state: DomainState::Active,
            key_epoch: KeyEpoch::INITIAL,
            parent_domain: None,
            create_lsn,
            erase_lsn: Lsn::ZERO,
        }
    }

    /// Encodes the record into exactly 40 big-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; DOMAIN_RECORD_LEN] {
        let mut out = [0u8; DOMAIN_RECORD_LEN];
        out[0] = DOMAIN_RECORD_VERSION;
        out[1] = self.kind as u8;
        out[2] = self.state as u8;
        out[3] = 0;
        out[4..8].copy_from_slice(&self.key_epoch.to_be_bytes());
        let parent_bytes = self.parent_domain.map_or([0u8; 16], DomainId::to_bytes);
        out[8..24].copy_from_slice(&parent_bytes);
        out[24..32].copy_from_slice(&self.create_lsn.get().to_be_bytes());
        out[32..40].copy_from_slice(&self.erase_lsn.get().to_be_bytes());
        out
    }

    /// Decodes a 40-byte domain record.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for unknown version; [`ErrorKind::Corrupt`] for wrong
    /// length, non-zero reserved byte, or invalid kind/state.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "domain record must be 40 bytes");
        let version = r.u8()?;
        if version != DOMAIN_RECORD_VERSION {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("domain record version {version} is not supported (expected 1)"),
            ));
        }
        let kind = DomainKind::from_u8(r.u8()?)?;
        let state = DomainState::from_u8(r.u8()?)?;
        let reserved = r.u8()?;
        if reserved != 0 {
            return Err(corrupt("domain record reserved byte is not 0"));
        }
        let key_epoch = KeyEpoch::from_be_bytes(r.take::<4>()?);
        let parent_raw = r.take::<16>()?;
        let parent_domain = if parent_raw == [0u8; 16] {
            None
        } else {
            Some(DomainId::from_bytes(parent_raw))
        };
        let create_lsn = Lsn::new(r.u64()?);
        let erase_lsn = Lsn::new(r.u64()?);
        r.finish()?;
        Ok(Self {
            kind,
            state,
            key_epoch,
            parent_domain,
            create_lsn,
            erase_lsn,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Keys for v2 encrypted dirents and reserved prefixes
// ---------------------------------------------------------------------------------------------

/// Appends the keyed hash of what is in `key` and `name`. As the hash covers the kind of the row and
/// the directory or file it belongs to, equal names in two places do not look equal in a copy of the
/// metadata.
fn push_name_hash(key: &mut Vec<u8>, name_key: &SecretKey, name: &[u8]) {
    let bound = [key.as_slice(), name].concat();
    key.extend_from_slice(&keyed_tag(name_key, &bound).to_bytes());
}

/// Computes the keyed directory entry key `D ‖ parent ‖ BLAKE3-keyed(name_key, D ‖ parent ‖ name)`
/// (41 bytes).
#[must_use]
pub fn encrypted_dirent_key(parent: InodeId, name_key: &SecretKey, name: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(ENCRYPTED_DIRENT_KEY_LEN);
    key.push(b'D');
    key.extend_from_slice(&parent.to_be_bytes());
    push_name_hash(&mut key, name_key, name);
    key
}

/// Parses an encrypted directory entry key into `(parent, name_hash[32])`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix, length, or parent id 0.
pub fn parse_encrypted_dirent_key(key: &[u8]) -> Result<(InodeId, [u8; KEYED_HASH_LEN])> {
    let mut r = Reader::new(key, "encrypted dirent key must be 41 bytes");
    if r.u8()? != b'D' {
        return Err(corrupt("encrypted dirent key has wrong prefix"));
    }
    let parent =
        InodeId::new(r.u64()?).ok_or_else(|| corrupt("encrypted dirent key holds parent id 0"))?;
    let hash = r.take::<KEYED_HASH_LEN>()?;
    r.finish()?;
    Ok((parent, hash))
}

/// Key for a domain table entry: `T ‖ domain_id[16]`.
#[must_use]
pub fn domain_key(domain: DomainId) -> Vec<u8> {
    let mut key = Vec::with_capacity(DOMAIN_KEY_LEN);
    key.push(PREFIX_DOMAIN);
    key.extend_from_slice(&domain.to_bytes());
    key
}

/// Parses a domain table key.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix or length.
pub fn parse_domain_key(key: &[u8]) -> Result<DomainId> {
    let mut r = Reader::new(key, "domain key must be 17 bytes");
    if r.u8()? != PREFIX_DOMAIN {
        return Err(corrupt("domain key has wrong prefix"));
    }
    let id = DomainId::from_bytes(r.take::<16>()?);
    r.finish()?;
    Ok(id)
}

/// Key range covering all domain table rows (`[T, U)`).
#[must_use]
pub fn domain_range() -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    (
        Bound::Included(vec![PREFIX_DOMAIN]),
        Bound::Excluded(vec![PREFIX_DOMAIN + 1]),
    )
}

/// Casefold index key (plain): `C ‖ parent ‖ folded`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for empty `folded` or length above `MAX_NAME * 3`.
pub fn casefold_key(parent: InodeId, folded: &[u8]) -> Result<Vec<u8>> {
    if folded.is_empty() || folded.len() > MAX_NAME * 3 {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "casefold key has invalid length",
        ));
    }
    let mut key = Vec::with_capacity(9 + folded.len());
    key.push(PREFIX_CASEFOLD);
    key.extend_from_slice(&parent.to_be_bytes());
    key.extend_from_slice(folded);
    Ok(key)
}

/// Casefold index key (encrypted): `C ‖ parent ‖ BLAKE3-keyed(name_key, C ‖ parent ‖ folded)`.
#[must_use]
pub fn encrypted_casefold_key(parent: InodeId, name_key: &SecretKey, folded: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(9 + KEYED_HASH_LEN);
    key.push(PREFIX_CASEFOLD);
    key.extend_from_slice(&parent.to_be_bytes());
    push_name_hash(&mut key, name_key, folded);
    key
}

/// Parses a casefold index key into `(parent, tail_bytes)`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix, short key, or parent id 0.
pub fn parse_casefold_key(key: &[u8]) -> Result<(InodeId, &[u8])> {
    let mut r = Reader::new(key, "casefold key is too short");
    if r.u8()? != PREFIX_CASEFOLD {
        return Err(corrupt("casefold key has wrong prefix"));
    }
    let parent = InodeId::new(r.u64()?).ok_or_else(|| corrupt("casefold key holds parent id 0"))?;
    if r.rest.is_empty() {
        return Err(corrupt("casefold key tail is empty"));
    }
    Ok((parent, r.rest))
}

/// Key range covering all casefold index entries of directory `parent` (`WP-2.4b`).
#[must_use]
pub fn casefold_range(parent: InodeId) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    prefix_u64_range(PREFIX_CASEFOLD, parent.get())
}

/// Key range covering every casefold index entry (`[C, D)`) across the dataset (`WP-2.4b`).
#[must_use]
pub fn all_casefold_range() -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    (
        Bound::Included(vec![PREFIX_CASEFOLD]),
        Bound::Excluded(vec![PREFIX_CASEFOLD + 1]),
    )
}

/// Extended attribute key (plain): `X ‖ ino ‖ ns ‖ name`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for empty name or name longer than [`MAX_NAME`].
pub fn xattr_key(ino: InodeId, ns: u8, name: &[u8]) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "xattr name length must be 1..=255",
        ));
    }
    let mut key = Vec::with_capacity(10 + name.len());
    key.push(PREFIX_XATTR);
    key.extend_from_slice(&ino.to_be_bytes());
    key.push(ns);
    key.extend_from_slice(name);
    Ok(key)
}

/// Extended attribute key (encrypted): `X ‖ ino ‖ ns ‖ BLAKE3-keyed(name_key, X ‖ ino ‖ ns ‖ name)`.
#[must_use]
pub fn encrypted_xattr_key(ino: InodeId, ns: u8, name_key: &SecretKey, name: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(10 + KEYED_HASH_LEN);
    key.push(PREFIX_XATTR);
    key.extend_from_slice(&ino.to_be_bytes());
    key.push(ns);
    push_name_hash(&mut key, name_key, name);
    key
}

/// Parses an extended attribute key into `(ino, ns, name_or_hash)`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix, short key, or inode id 0.
pub fn parse_xattr_key(key: &[u8]) -> Result<(InodeId, u8, &[u8])> {
    let mut r = Reader::new(key, "xattr key is too short");
    if r.u8()? != PREFIX_XATTR {
        return Err(corrupt("xattr key has wrong prefix"));
    }
    let ino = InodeId::new(r.u64()?).ok_or_else(|| corrupt("xattr key holds inode id 0"))?;
    let ns = r.u8()?;
    if r.rest.is_empty() {
        return Err(corrupt("xattr key name is empty"));
    }
    Ok((ino, ns, r.rest))
}

/// Key range covering all xattrs of `ino`.
#[must_use]
pub fn xattr_range(ino: InodeId) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    prefix_u64_range(PREFIX_XATTR, ino.get())
}

/// A range of engine keys.
pub type KeyRange = (Bound<Vec<u8>>, Bound<Vec<u8>>);

/// Key ranges of everything that is stored of the names in directory `dir`: its entries `D`, their
/// cookie index `R` and their casefold index `C`.
#[must_use]
pub fn directory_ranges(dir: InodeId) -> [KeyRange; 3] {
    [PREFIX_DIRENT, PREFIX_COOKIE, PREFIX_CASEFOLD]
        .map(|prefix| prefix_u64_range(prefix, dir.get()))
}

/// ACL key: `A ‖ ino`.
#[must_use]
pub fn acl_key(ino: InodeId) -> Vec<u8> {
    let mut key = Vec::with_capacity(9);
    key.push(PREFIX_ACL);
    key.extend_from_slice(&ino.to_be_bytes());
    key
}

/// Parses an ACL key.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix, length, or inode id 0.
pub fn parse_acl_key(key: &[u8]) -> Result<InodeId> {
    let mut r = Reader::new(key, "acl key must be 9 bytes");
    if r.u8()? != PREFIX_ACL {
        return Err(corrupt("acl key has wrong prefix"));
    }
    let ino = InodeId::new(r.u64()?).ok_or_else(|| corrupt("acl key holds inode id 0"))?;
    r.finish()?;
    Ok(ino)
}

/// Chunk manifest segment key: `M ‖ ino ‖ segment_offset`.
#[must_use]
pub fn manifest_key(ino: InodeId, segment_offset: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(17);
    key.push(PREFIX_MANIFEST);
    key.extend_from_slice(&ino.to_be_bytes());
    key.extend_from_slice(&segment_offset.to_be_bytes());
    key
}

/// Parses a chunk manifest segment key into `(ino, segment_offset)`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix, length, or inode id 0.
pub fn parse_manifest_key(key: &[u8]) -> Result<(InodeId, u64)> {
    let mut r = Reader::new(key, "manifest key must be 17 bytes");
    if r.u8()? != PREFIX_MANIFEST {
        return Err(corrupt("manifest key has wrong prefix"));
    }
    let ino = InodeId::new(r.u64()?).ok_or_else(|| corrupt("manifest key holds inode id 0"))?;
    let off = r.u64()?;
    r.finish()?;
    Ok((ino, off))
}

/// Key range covering all manifest segments of `ino`.
#[must_use]
pub fn manifest_range(ino: InodeId) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    prefix_u64_range(PREFIX_MANIFEST, ino.get())
}

/// Snapshot metadata key: `S ‖ snapshot_id`.
#[must_use]
pub fn snapshot_key(snapshot_id: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(9);
    key.push(PREFIX_SNAPSHOT);
    key.extend_from_slice(&snapshot_id.to_be_bytes());
    key
}

/// Parses a snapshot metadata key.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix or length.
pub fn parse_snapshot_key(key: &[u8]) -> Result<u64> {
    let mut r = Reader::new(key, "snapshot key must be 9 bytes");
    if r.u8()? != PREFIX_SNAPSHOT {
        return Err(corrupt("snapshot key has wrong prefix"));
    }
    let id = r.u64()?;
    r.finish()?;
    Ok(id)
}

/// Quota record key: `Q ‖ subject_kind ‖ subject_id`.
#[must_use]
pub fn quota_key(subject_kind: u8, subject_id: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.push(PREFIX_QUOTA);
    key.push(subject_kind);
    key.extend_from_slice(&subject_id.to_be_bytes());
    key
}

/// Parses a quota record key into `(subject_kind, subject_id)`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix or length.
pub fn parse_quota_key(key: &[u8]) -> Result<(u8, u64)> {
    let mut r = Reader::new(key, "quota key must be 10 bytes");
    if r.u8()? != PREFIX_QUOTA {
        return Err(corrupt("quota key has wrong prefix"));
    }
    let kind = r.u8()?;
    let id = r.u64()?;
    r.finish()?;
    Ok((kind, id))
}

/// Persisted protocol state key: `P ‖ protocol_kind ‖ key_bytes`.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for empty `key_bytes`.
pub fn protocol_key(protocol_kind: u8, key_bytes: &[u8]) -> Result<Vec<u8>> {
    if key_bytes.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "protocol state key must not be empty",
        ));
    }
    let mut key = Vec::with_capacity(2 + key_bytes.len());
    key.push(PREFIX_PROTOCOL);
    key.push(protocol_kind);
    key.extend_from_slice(key_bytes);
    Ok(key)
}

/// Parses a persisted protocol state key into `(protocol_kind, key_bytes)`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix or empty tail.
pub fn parse_protocol_key(key: &[u8]) -> Result<(u8, &[u8])> {
    let mut r = Reader::new(key, "protocol key is too short");
    if r.u8()? != PREFIX_PROTOCOL {
        return Err(corrupt("protocol key has wrong prefix"));
    }
    let proto = r.u8()?;
    if r.rest.is_empty() {
        return Err(corrupt("protocol key tail is empty"));
    }
    Ok((proto, r.rest))
}

/// Domain-scoped dedup index key (`Q2-07`, reserved): `U ‖ domain_id[16] ‖ tag[32]`.
#[must_use]
pub fn dedup_key(domain: DomainId, tag: KeyedTag) -> Vec<u8> {
    let mut key = Vec::with_capacity(DEDUP_KEY_LEN);
    key.push(PREFIX_DEDUP);
    key.extend_from_slice(&domain.to_bytes());
    key.extend_from_slice(tag.as_bytes());
    key
}

/// Parses a dedup index key into `(domain_id, tag)`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for wrong prefix or length.
pub fn parse_dedup_key(key: &[u8]) -> Result<(DomainId, KeyedTag)> {
    let mut r = Reader::new(key, "dedup key must be 49 bytes");
    if r.u8()? != PREFIX_DEDUP {
        return Err(corrupt("dedup key has wrong prefix"));
    }
    let domain = DomainId::from_bytes(r.take::<16>()?);
    let tag = KeyedTag::from_bytes(r.take::<32>()?);
    r.finish()?;
    Ok((domain, tag))
}

/// Key range covering all dedup entries in `domain`.
#[must_use]
pub fn dedup_domain_range(domain: DomainId) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    let mut start = Vec::with_capacity(17);
    start.push(PREFIX_DEDUP);
    start.extend_from_slice(&domain.to_bytes());
    let mut end_bytes = domain.to_bytes();
    let mut carry = true;
    for b in end_bytes.iter_mut().rev() {
        if carry {
            let (next, c) = b.overflowing_add(1);
            *b = next;
            carry = c;
        }
    }
    let end = if carry {
        vec![PREFIX_DEDUP + 1]
    } else {
        let mut e = Vec::with_capacity(17);
        e.push(PREFIX_DEDUP);
        e.extend_from_slice(&end_bytes);
        e
    };
    (Bound::Included(start), Bound::Excluded(end))
}

fn prefix_u64_range(prefix: u8, id: u64) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    let mut start = Vec::with_capacity(9);
    start.push(prefix);
    start.extend_from_slice(&id.to_be_bytes());
    let end = match id.checked_add(1) {
        Some(next) => {
            let mut e = Vec::with_capacity(9);
            e.push(prefix);
            e.extend_from_slice(&next.to_be_bytes());
            e
        }
        None => vec![prefix + 1],
    };
    (Bound::Included(start), Bound::Excluded(end))
}

// ---------------------------------------------------------------------------------------------
// Value-level AEAD (`NFMV`) and Domain-encrypted name/symlink envelopes (`NFDV`)
// ---------------------------------------------------------------------------------------------

/// The keys that open one kind of envelope.
#[derive(Clone, Copy)]
struct EnvelopeKeys<'a> {
    /// For [`META_AEAD_AES256_GCM`], with the HKDF label.
    hkdf: (&'a SecretKey, &'a [u8]),
    /// For [`META_AEAD_XAES256_GCM`]. If there is one, new values are sealed with it.
    rows: Option<&'a RowKey>,
}

impl EnvelopeKeys<'_> {
    /// The algorithm byte and the salt field of a new envelope.
    fn fresh(&self, rng: &mut dyn Rng) -> Result<(u8, [u8; KEY_LEN])> {
        let mut salt = [0u8; KEY_LEN];
        if self.rows.is_none() {
            rng.fill_bytes(&mut salt)?;
            return Ok((META_AEAD_AES256_GCM, salt));
        }
        let mut nonce = [0u8; ROW_NONCE_LEN];
        rng.fill_bytes(&mut nonce)?;
        if let Some(start) = salt.first_chunk_mut() {
            *start = nonce;
        }
        Ok((META_AEAD_XAES256_GCM, salt))
    }

    fn derive(&self, alg: u8, salt: &[u8; KEY_LEN]) -> Result<(SecretKey, [u8; NONCE_LEN])> {
        match (alg, self.rows, salt.split_first_chunk()) {
            (META_AEAD_AES256_GCM, ..) => derive_labeled_aead(self.hkdf.0, salt, self.hkdf.1),
            (META_AEAD_XAES256_GCM, Some(rows), Some((nonce, rest))) => {
                if rest.iter().any(|b| *b != 0) {
                    return Err(corrupt("envelope nonce is not padded with 0"));
                }
                rows.derive(nonce)
            }
            _ => Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unsupported metadata envelope algorithm {alg}"),
            )),
        }
    }
}

const fn meta_keys(dataset_subkeys: &DatasetSubkeys) -> EnvelopeKeys<'_> {
    EnvelopeKeys {
        hkdf: (&dataset_subkeys.metadata, b"nerofs-meta-val-v2"),
        rows: Some(&dataset_subkeys.rows),
    }
}

const fn name_keys(domain_subkeys: &DomainSubkeys) -> EnvelopeKeys<'_> {
    EnvelopeKeys {
        hkdf: (&domain_subkeys.name, b"nerofs-domain-name-env-v2"),
        rows: Some(&domain_subkeys.name_rows),
    }
}

/// Seals a dataset-level metadata value under `dataset_subkeys.rows` (`NFMV`).
///
/// AAD = `header[40] || dataset_id[16] || kv_key`.
///
/// # Errors
///
/// Returns RNG or AEAD errors.
pub fn seal_meta_value(
    dataset_subkeys: &DatasetSubkeys,
    dataset_id: DatasetId,
    kv_key: &[u8],
    plaintext: &[u8],
    rng: &mut dyn Rng,
) -> Result<Vec<u8>> {
    let keys = meta_keys(dataset_subkeys);
    let (alg, salt) = keys.fresh(rng)?;
    let (key, nonce) = keys.derive(alg, &salt)?;
    let mut header = [0u8; NFMV_HEADER_LEN];
    header[0..4].copy_from_slice(&NFMV_MAGIC);
    header[4] = NFMV_VERSION;
    header[5] = alg;
    header[6..8].copy_from_slice(&[0, 0]);
    header[8..40].copy_from_slice(&salt);

    let mut aad = Vec::with_capacity(NFMV_HEADER_LEN + 16 + kv_key.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(&dataset_id.to_bytes());
    aad.extend_from_slice(kv_key);
    let ct = aead_seal(&key, &nonce, &aad, plaintext)?;

    let mut out = Vec::with_capacity(NFMV_HEADER_LEN + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a dataset-level `NFMV` metadata value, verifying AAD binding to `(dataset_id, kv_key)`.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for unknown version/alg; [`ErrorKind::Corrupt`] for bad
/// magic, truncation, reserved bytes, or authentication failure.
pub fn open_meta_value(
    dataset_subkeys: &DatasetSubkeys,
    dataset_id: DatasetId,
    kv_key: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>> {
    let (header, ct) = sealed
        .split_at_checked(NFMV_HEADER_LEN)
        .ok_or_else(|| corrupt("NFMV envelope shorter than header"))?;
    if header.get(0..4) != Some(&NFMV_MAGIC[..]) {
        return Err(corrupt("NFMV magic mismatch"));
    }
    let ver = header.get(4).copied().unwrap_or(0);
    if ver != NFMV_VERSION {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("unsupported NFMV version {ver}"),
        ));
    }
    let alg = header.get(5).copied().unwrap_or(0);
    if header.get(6..8) != Some(&[0, 0][..]) {
        return Err(corrupt("NFMV reserved bytes are not 0"));
    }
    if ct.len() < AEAD_TAG_LEN {
        return Err(corrupt("NFMV ciphertext shorter than AEAD tag"));
    }
    let mut salt = [0u8; KEY_LEN];
    salt.copy_from_slice(
        header
            .get(8..40)
            .ok_or_else(|| corrupt("NFMV salt missing"))?,
    );
    let (key, nonce) = meta_keys(dataset_subkeys).derive(alg, &salt)?;
    let mut aad = Vec::with_capacity(NFMV_HEADER_LEN + 16 + kv_key.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(&dataset_id.to_bytes());
    aad.extend_from_slice(kv_key);
    aead_open(&key, &nonce, &aad, ct)
}

struct DomainSealCtx<'a> {
    dataset_id: DatasetId,
    domain_id: DomainId,
    key_epoch: KeyEpoch,
    pad_bucket: u8,
    context: &'a [u8],
}

fn seal_domain_value(
    keys: EnvelopeKeys<'_>,
    ctx: &DomainSealCtx<'_>,
    plaintext: &[u8],
    rng: &mut dyn Rng,
) -> Result<Vec<u8>> {
    let (alg, salt) = keys.fresh(rng)?;
    let (key, nonce) = keys.derive(alg, &salt)?;
    let mut header = [0u8; NFDV_HEADER_LEN];
    header[0..4].copy_from_slice(&NFDV_MAGIC);
    header[4] = NFDV_VERSION;
    header[5] = alg;
    header[6] = ctx.pad_bucket;
    header[7] = 0;
    header[8..12].copy_from_slice(&ctx.key_epoch.to_be_bytes());
    header[12..44].copy_from_slice(&salt);

    let mut aad = Vec::with_capacity(NFDV_HEADER_LEN + 32 + ctx.context.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(&ctx.dataset_id.to_bytes());
    aad.extend_from_slice(&ctx.domain_id.to_bytes());
    aad.extend_from_slice(ctx.context);
    let ct = aead_seal(&key, &nonce, &aad, plaintext)?;

    let mut out = Vec::with_capacity(NFDV_HEADER_LEN + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_domain_value(
    keys: EnvelopeKeys<'_>,
    dataset_id: DatasetId,
    domain_id: DomainId,
    expected_pad_bucket: u8,
    context: &[u8],
    sealed: &[u8],
) -> Result<(KeyEpoch, Vec<u8>)> {
    let (header, ct) = sealed
        .split_at_checked(NFDV_HEADER_LEN)
        .ok_or_else(|| corrupt("NFDV envelope shorter than header"))?;
    if header.get(0..4) != Some(&NFDV_MAGIC[..]) {
        return Err(corrupt("NFDV magic mismatch"));
    }
    let ver = header.get(4).copied().unwrap_or(0);
    if ver != NFDV_VERSION {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("unsupported NFDV version {ver}"),
        ));
    }
    let alg = header.get(5).copied().unwrap_or(0);
    let pad_bucket = header.get(6).copied().unwrap_or(0);
    if pad_bucket != expected_pad_bucket {
        return Err(corrupt("NFDV pad_bucket mismatch"));
    }
    if header.get(7).copied().unwrap_or(1) != 0 {
        return Err(corrupt("NFDV reserved byte is not 0"));
    }
    if ct.len() < AEAD_TAG_LEN {
        return Err(corrupt("NFDV ciphertext shorter than AEAD tag"));
    }
    let ep_bytes: [u8; 4] = header
        .get(8..12)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("NFDV key_epoch missing"))?;
    let key_epoch = KeyEpoch::from_be_bytes(ep_bytes);
    let mut salt = [0u8; KEY_LEN];
    salt.copy_from_slice(
        header
            .get(12..44)
            .ok_or_else(|| corrupt("NFDV salt missing"))?,
    );
    let (key, nonce) = keys.derive(alg, &salt)?;
    let mut aad = Vec::with_capacity(NFDV_HEADER_LEN + 32 + context.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(&dataset_id.to_bytes());
    aad.extend_from_slice(&domain_id.to_bytes());
    aad.extend_from_slice(context);
    let pt = aead_open(&key, &nonce, &aad, ct)?;
    Ok((key_epoch, pt))
}

/// Checks only the framing of an `NFDV` blob without decrypting (for decoder structural checks).
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for unknown version/alg; [`ErrorKind::Corrupt`] for bad
/// magic, truncation, or non-zero reserved byte.
pub fn validate_nfdv_header(sealed: &[u8], expected_pad_bucket: u8) -> Result<KeyEpoch> {
    let (header, ct) = sealed
        .split_at_checked(NFDV_HEADER_LEN)
        .ok_or_else(|| corrupt("NFDV envelope shorter than header"))?;
    if header.get(0..4) != Some(&NFDV_MAGIC[..]) {
        return Err(corrupt("NFDV magic mismatch"));
    }
    let ver = header.get(4).copied().unwrap_or(0);
    if ver != NFDV_VERSION {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("unsupported NFDV version {ver}"),
        ));
    }
    let alg = header.get(5).copied().unwrap_or(0);
    if !matches!(alg, META_AEAD_AES256_GCM | META_AEAD_XAES256_GCM) {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("unsupported NFDV algorithm {alg}"),
        ));
    }
    if header.get(6).copied().unwrap_or(0) != expected_pad_bucket {
        return Err(corrupt("NFDV pad_bucket mismatch"));
    }
    if header.get(7).copied().unwrap_or(1) != 0 {
        return Err(corrupt("NFDV reserved byte is not 0"));
    }
    if ct.len() < AEAD_TAG_LEN {
        return Err(corrupt("NFDV ciphertext shorter than AEAD tag"));
    }
    let ep_bytes: [u8; 4] = header
        .get(8..12)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("NFDV key_epoch missing"))?;
    Ok(KeyEpoch::from_be_bytes(ep_bytes))
}

/// Where a sealed entry name lives. Every field is part of the envelope's associated data, so the
/// name opens only in the row (or record) it was sealed for (ADR-0014 addendum A1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameBinding<'a> {
    /// A `D` row and its `R` row, which share one envelope:
    /// `'D' | parent(8) | child(8) | file_type(1) | cookie(8)`.
    Entry {
        /// Directory that holds the entry.
        parent: InodeId,
        /// Child inode of the entry.
        child: InodeId,
        /// Type of the child.
        file_type: FileType,
        /// Cookie of the entry.
        cookie: u64,
    },
    /// A casefold index row: the whole `C` key (it starts with `'C'`).
    Casefold {
        /// The row's key, from [`encrypted_casefold_key`].
        row_key: &'a [u8],
    },
    /// A name inside a sealed journal record: `'J' | parent(8)`. The record's own envelope binds
    /// everything else.
    Record {
        /// Directory the name belongs to.
        parent: InodeId,
    },
}

impl NameBinding<'_> {
    fn context(&self) -> Vec<u8> {
        match self {
            Self::Entry {
                parent,
                child,
                file_type,
                cookie,
            } => {
                let mut ctx = Vec::with_capacity(26);
                ctx.push(b'D');
                ctx.extend_from_slice(&parent.to_be_bytes());
                ctx.extend_from_slice(&child.to_be_bytes());
                ctx.push(file_type.as_u8());
                ctx.extend_from_slice(&cookie.to_be_bytes());
                ctx
            }
            Self::Casefold { row_key } => row_key.to_vec(),
            Self::Record { parent } => {
                let mut ctx = Vec::with_capacity(9);
                ctx.push(b'J');
                ctx.extend_from_slice(&parent.to_be_bytes());
                ctx
            }
        }
    }
}

/// Seals a directory entry name under `domain_subkeys.name_rows` (`NFDV`, padded to 32-byte buckets per ADR-0014 D6).
///
/// Inner plaintext = `len(u16 BE) || name || zeros` rounded up to a multiple of 32 bytes.
///
/// # Errors
///
/// [`ErrorKind::NameTooLong`] if `name` is empty or exceeds [`MAX_NAME`]; RNG/AEAD errors.
pub fn seal_domain_name(
    domain_subkeys: &DomainSubkeys,
    dataset_id: DatasetId,
    domain_id: DomainId,
    key_epoch: KeyEpoch,
    binding: NameBinding<'_>,
    name: &[u8],
    rng: &mut dyn Rng,
) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(Error::new(
            ErrorKind::NameTooLong,
            "entry name length must be 1..=255",
        ));
    }
    let raw_len = 2 + name.len();
    let bucket = usize::from(NAME_PAD_BUCKET);
    let padded_len = raw_len.div_ceil(bucket) * bucket;
    let mut inner = vec![0u8; padded_len];
    let len_u16 = u16::try_from(name.len())
        .map_err(|_| Error::new(ErrorKind::NameTooLong, "entry name too long"))?;
    if let Some(slot) = inner.get_mut(0..2) {
        slot.copy_from_slice(&len_u16.to_be_bytes());
    }
    if let Some(slot) = inner.get_mut(2..2 + name.len()) {
        slot.copy_from_slice(name);
    }
    seal_domain_value(
        name_keys(domain_subkeys),
        &DomainSealCtx {
            dataset_id,
            domain_id,
            key_epoch,
            pad_bucket: NAME_PAD_BUCKET,
            context: &binding.context(),
        },
        &inner,
        rng,
    )
}

/// Opens a 32-byte-padded encrypted directory entry name (`NFDV`).
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for bad envelope, invalid length, non-zero padding bytes, or illegal name.
pub fn open_domain_name(
    domain_subkeys: &DomainSubkeys,
    dataset_id: DatasetId,
    domain_id: DomainId,
    binding: NameBinding<'_>,
    sealed: &[u8],
) -> Result<(KeyEpoch, Vec<u8>)> {
    let (epoch, inner) = open_domain_value(
        name_keys(domain_subkeys),
        dataset_id,
        domain_id,
        NAME_PAD_BUCKET,
        &binding.context(),
        sealed,
    )?;
    let bucket = usize::from(NAME_PAD_BUCKET);
    if inner.len() < bucket || !inner.len().is_multiple_of(bucket) {
        return Err(corrupt("encrypted name padding length is invalid"));
    }
    let len_arr: [u8; 2] = inner
        .get(0..2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("encrypted name missing length prefix"))?;
    let name_len = usize::from(u16::from_be_bytes(len_arr));
    if name_len == 0 || name_len > MAX_NAME || 2 + name_len > inner.len() {
        return Err(corrupt("encrypted name length out of range"));
    }
    let expected_padded = (2 + name_len).div_ceil(bucket) * bucket;
    if inner.len() != expected_padded {
        return Err(corrupt("encrypted name is not minimally padded"));
    }
    if inner
        .get(2 + name_len..)
        .is_some_and(|pad| pad.iter().any(|&b| b != 0))
    {
        return Err(corrupt("encrypted name has non-zero padding bytes"));
    }
    let name = inner
        .get(2..2 + name_len)
        .ok_or_else(|| corrupt("encrypted name truncated"))?;
    if name.iter().any(|&b| b == 0 || b == b'/') || name == b"." || name == b".." {
        return Err(corrupt("decrypted name is illegal"));
    }
    Ok((epoch, name.to_vec()))
}

/// Seals a symlink target under `data_key` (`NFDV`, `pad_bucket = 0`).
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if target is empty, > [`MAX_SYMLINK_TARGET`], or contains NUL.
pub fn seal_domain_symlink(
    data_key: &SecretKey,
    dataset_id: DatasetId,
    domain_id: DomainId,
    key_epoch: KeyEpoch,
    ino: InodeId,
    target: &[u8],
    rng: &mut dyn Rng,
) -> Result<Vec<u8>> {
    if target.is_empty() || target.len() > MAX_SYMLINK_TARGET || target.contains(&0) {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "symlink target must be 1..=4096 bytes without NUL",
        ));
    }
    seal_domain_value(
        EnvelopeKeys {
            hkdf: (data_key, b"nerofs-domain-symlink-v2"),
            rows: None,
        },
        &DomainSealCtx {
            dataset_id,
            domain_id,
            key_epoch,
            pad_bucket: 0,
            context: &ino.to_be_bytes(),
        },
        target,
        rng,
    )
}

/// Opens an encrypted symlink target (`NFDV`, `pad_bucket = 0`).
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for bad envelope or invalid target bytes.
pub fn open_domain_symlink(
    data_key: &SecretKey,
    dataset_id: DatasetId,
    domain_id: DomainId,
    ino: InodeId,
    sealed: &[u8],
) -> Result<(KeyEpoch, Vec<u8>)> {
    let (epoch, target) = open_domain_value(
        EnvelopeKeys {
            hkdf: (data_key, b"nerofs-domain-symlink-v2"),
            rows: None,
        },
        dataset_id,
        domain_id,
        0,
        &ino.to_be_bytes(),
        sealed,
    )?;
    if target.is_empty() || target.len() > MAX_SYMLINK_TARGET || target.contains(&0) {
        return Err(corrupt("decrypted symlink target is invalid"));
    }
    Ok((epoch, target))
}

/// Extended attribute namespace (`PC-50`, `WP-2.4a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum XattrNamespace {
    /// POSIX/NFSv4.2 `user.*` extended attributes.
    User = 1,
    /// SMB extended attributes (ASCII case-insensitive, stored upper-cased).
    Ea = 2,
    /// S3 user metadata (`x-amz-meta-*`).
    S3Meta = 3,
    /// S3 object tags (`s3.tag.*`).
    S3Tag = 4,
    /// WebDAV dead properties (`dav.*`).
    Dav = 5,
}

impl XattrNamespace {
    /// Stored namespace byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a namespace byte (`1..=5`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for unknown namespace tags.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::User),
            2 => Ok(Self::Ea),
            3 => Ok(Self::S3Meta),
            4 => Ok(Self::S3Tag),
            5 => Ok(Self::Dav),
            _ => Err(corrupt("unknown xattr namespace")),
        }
    }
}

/// Maximum extended attribute name length (`PC-50`, `T-O4`).
pub const MAX_XATTR_NAME_LEN: usize = MAX_NAME;
/// Maximum single extended attribute value length: 64 KiB (`T-O4`).
pub const MAX_XATTR_VALUE_LEN: usize = 64 * 1024;
/// Maximum total extended attribute bytes (names + values) per inode: 256 KiB (`T-O4`).
pub const MAX_XATTR_TOTAL_PER_INODE: usize = 256 * 1024;
const XATTR_VALUE_VERSION: u8 = 1;
/// Bytes of an encoded [`XattrValue`] besides name and value: version, name and value lengths.
const XATTR_VALUE_FRAMING_LEN: usize = 7;

/// Validates and canonicalizes an xattr name (`PC-50`): rejects empty, > 255 bytes, or NUL;
/// upper-cases ASCII letters for [`XattrNamespace::Ea`].
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if invalid.
pub fn canonical_xattr_name(ns: XattrNamespace, name: &[u8]) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > MAX_XATTR_NAME_LEN {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "xattr name length must be 1..=255",
        ));
    }
    if name.contains(&0) {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "xattr name must not contain NUL",
        ));
    }
    let mut out = name.to_vec();
    if ns == XattrNamespace::Ea {
        out.make_ascii_uppercase();
    }
    Ok(out)
}

/// Stored extended attribute value (`X` row payload, wrapped in `NFDV` on encrypted datasets).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct XattrValue {
    /// Canonical attribute name (`1..=255` bytes, no NUL).
    pub name: Vec<u8>,
    /// Raw attribute value bytes (`0..=64 KiB`).
    pub value: Vec<u8>,
}

impl XattrValue {
    /// Encodes `version(1)=1 | name_len(u16) | name | val_len(u32) | val` (big-endian).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for invalid name length or value > 64 KiB.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.name.is_empty() || self.name.len() > MAX_XATTR_NAME_LEN || self.name.contains(&0) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "xattr name length must be 1..=255 without NUL",
            ));
        }
        if self.value.len() > MAX_XATTR_VALUE_LEN {
            return Err(Error::new(
                ErrorKind::FileTooLarge,
                "xattr value exceeds 64 KiB (T-O4)",
            ));
        }
        let nlen = u16::try_from(self.name.len())
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "xattr name overflows u16"))?;
        let vlen = u32::try_from(self.value.len())
            .map_err(|_| Error::new(ErrorKind::FileTooLarge, "xattr value overflows u32"))?;
        let mut out =
            Vec::with_capacity(XATTR_VALUE_FRAMING_LEN + self.name.len() + self.value.len());
        out.push(XATTR_VALUE_VERSION);
        out.extend_from_slice(&nlen.to_be_bytes());
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&vlen.to_be_bytes());
        out.extend_from_slice(&self.value);
        Ok(out)
    }

    /// Strictly decodes an [`XattrValue`] with zero trailing bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for unknown version; [`ErrorKind::Corrupt`] for bounds,
    /// NUL in name, truncation, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "xattr value is truncated");
        let version = r.u8()?;
        if version != XATTR_VALUE_VERSION {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unsupported xattr value version {version}"),
            ));
        }
        let nlen = usize::from(r.u16()?);
        if nlen == 0 || nlen > MAX_XATTR_NAME_LEN {
            return Err(corrupt("xattr value name length out of range"));
        }
        let name = r.take_slice(nlen)?;
        if name.contains(&0) {
            return Err(corrupt("xattr value name contains NUL"));
        }
        let vlen = usize::try_from(r.u32()?).map_err(|_| corrupt("xattr value len overflow"))?;
        if vlen > MAX_XATTR_VALUE_LEN {
            return Err(corrupt("xattr value exceeds 64 KiB"));
        }
        let value = r.take_slice(vlen)?;
        r.finish()?;
        Ok(Self {
            name: name.to_vec(),
            value: value.to_vec(),
        })
    }
}

/// Name plus value bytes of a stored `X` row, from the length of the row alone (`WP-2.5a`).
///
/// Needs no domain key: `NFDV` sealing of attributes adds no padding, so the plaintext length
/// follows from the sealed length. `encrypted` says whether the row is an `NFDV` envelope.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for a length that no valid row has.
pub fn xattr_row_charge(stored_len: usize, encrypted: bool) -> Result<u64> {
    let overhead = if encrypted {
        NFDV_HEADER_LEN + AEAD_TAG_LEN + XATTR_VALUE_FRAMING_LEN
    } else {
        XATTR_VALUE_FRAMING_LEN
    };
    stored_len
        .checked_sub(overhead)
        .filter(|charge| (1..=MAX_XATTR_NAME_LEN + MAX_XATTR_VALUE_LEN).contains(charge))
        .and_then(|charge| u64::try_from(charge).ok())
        .ok_or_else(|| corrupt("stored xattr row has an impossible length"))
}

fn xattr_aad_context(ino: InodeId, ns: u8) -> [u8; 14] {
    let mut ctx = [0u8; 14];
    ctx[0..5].copy_from_slice(b"xattr");
    ctx[5..13].copy_from_slice(&ino.to_be_bytes());
    ctx[13] = ns;
    ctx
}

/// Seals an encoded [`XattrValue`] under the owning erase domain's `data` subkey (`NFDV`).
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] or AEAD sealing errors.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors seal_domain_name/seal_domain_symlink with explicit namespace binding"
)]
pub fn seal_domain_xattr(
    data_key: &SecretKey,
    dataset_id: DatasetId,
    domain_id: DomainId,
    key_epoch: KeyEpoch,
    ino: InodeId,
    ns: u8,
    plain: &[u8],
    rng: &mut dyn Rng,
) -> Result<Vec<u8>> {
    let ctx = xattr_aad_context(ino, ns);
    seal_domain_value(
        EnvelopeKeys {
            hkdf: (data_key, b"nerofs-domain-xattr-v2"),
            rows: None,
        },
        &DomainSealCtx {
            dataset_id,
            domain_id,
            key_epoch,
            pad_bucket: 0,
            context: &ctx,
        },
        plain,
        rng,
    )
}

/// Opens a domain-encrypted [`XattrValue`] envelope (`NFDV`).
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for bad envelope or wrong AAD/epoch/domain.
pub fn open_domain_xattr(
    data_key: &SecretKey,
    dataset_id: DatasetId,
    domain_id: DomainId,
    ino: InodeId,
    ns: u8,
    sealed: &[u8],
) -> Result<(KeyEpoch, Vec<u8>)> {
    let ctx = xattr_aad_context(ino, ns);
    open_domain_value(
        EnvelopeKeys {
            hkdf: (data_key, b"nerofs-domain-xattr-v2"),
            rows: None,
        },
        dataset_id,
        domain_id,
        0,
        &ctx,
        sealed,
    )
}

// ---------------------------------------------------------------------------------------------
// Encrypted directory entries (`D` and `R` values for encrypted datasets)
// ---------------------------------------------------------------------------------------------

/// Value of an encrypted `D` key: `child(8) | file_type(1) | cookie(8) | enc_name_len(2) | enc_name`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EncryptedDirent {
    /// Child inode id.
    pub child: InodeId,
    /// Child file type.
    pub file_type: FileType,
    /// Directory entry cookie.
    pub cookie: u64,
    /// `NFDV`-encrypted, 32-byte-padded entry name, sealed with [`NameBinding::Entry`] over the
    /// other fields. They are trusted only after it was opened.
    pub enc_name: Vec<u8>,
}

impl EncryptedDirent {
    /// Encodes the entry.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let len_u16 = u16::try_from(self.enc_name.len()).unwrap_or(u16::MAX);
        let mut out = Vec::with_capacity(19 + self.enc_name.len());
        out.extend_from_slice(&self.child.to_be_bytes());
        out.push(self.file_type.as_u8());
        out.extend_from_slice(&self.cookie.to_be_bytes());
        out.extend_from_slice(&len_u16.to_be_bytes());
        out.extend_from_slice(&self.enc_name);
        out
    }

    /// Decodes an encrypted directory entry.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for short/trailing input, zero child/cookie, or bad `NFDV` header.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "encrypted dirent value is too short");
        let child = InodeId::new(r.u64()?).ok_or_else(|| corrupt("encrypted dirent child is 0"))?;
        let file_type = FileType::from_u8(r.u8()?)?;
        let cookie = r.u64()?;
        if cookie == 0 {
            return Err(corrupt("encrypted dirent cookie is 0"));
        }
        let enc_len = usize::from(r.u16()?);
        let enc_name = r.take_slice(enc_len)?;
        r.finish()?;
        let _ = validate_nfdv_header(enc_name, NAME_PAD_BUCKET)?;
        Ok(Self {
            child,
            file_type,
            cookie,
            enc_name: enc_name.to_vec(),
        })
    }
}

/// Value of an encrypted `R` key: `child(8) | file_type(1) | enc_name`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EncryptedCookieEntry {
    /// Child inode id.
    pub child: InodeId,
    /// Child file type.
    pub file_type: FileType,
    /// `NFDV`-encrypted, 32-byte-padded entry name, sealed with [`NameBinding::Entry`] over the
    /// other fields. They are trusted only after it was opened.
    pub enc_name: Vec<u8>,
}

impl EncryptedCookieEntry {
    /// Encodes the cookie entry.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.enc_name.len());
        out.extend_from_slice(&self.child.to_be_bytes());
        out.push(self.file_type.as_u8());
        out.extend_from_slice(&self.enc_name);
        out
    }

    /// Decodes an encrypted cookie entry.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for short input, zero child, unknown type, or bad `NFDV` header.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "encrypted cookie entry is too short");
        let child =
            InodeId::new(r.u64()?).ok_or_else(|| corrupt("encrypted cookie entry child is 0"))?;
        let file_type = FileType::from_u8(r.u8()?)?;
        let enc_name = r.rest;
        let _ = validate_nfdv_header(enc_name, NAME_PAD_BUCKET)?;
        Ok(Self {
            child,
            file_type,
            enc_name: enc_name.to_vec(),
        })
    }
}
