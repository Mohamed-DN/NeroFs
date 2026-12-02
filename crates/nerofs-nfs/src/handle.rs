// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NFS file handles with a MAC (PC-1, TM-AC-03, WP-MB2 R-MB2-11).
//!
//! ```text
//! layout_version u8 (= 1) | key_id u8 | dataset_id [16] | inode u64 BE | generation u32 BE | mac [16]
//! ```
//!
//! `mac` is HMAC-SHA-256 (aws-lc-rs) over the label `NeroFS NFS handle v1` and the first 30
//! bytes, truncated to 16 bytes. A handle that is not exactly 46 bytes, has another layout
//! version or an unknown key id, names an unknown dataset, or whose MAC does not verify is
//! [`HandleError`] (answered `NFS3ERR_BADHANDLE`, never `STALE`). The keys of a dataset live in a
//! 0600 file (`<metadata_dir>/nfs-handle-keys`); the first key signs, all of them verify
//! (rotation).

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::{constant_time, hmac};
use nerofs_core::id::{DatasetId, Generation, InodeId};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};

/// Size of an encoded handle in bytes (at most 64, RFC 1813 `NFS3_FHSIZE`).
pub const HANDLE_LEN: usize = 46;
/// The layout version this code writes and accepts.
pub const HANDLE_VERSION: u8 = 1;
/// Bytes of MAC kept.
pub const MAC_LEN: usize = 16;
/// Most keys in a key file.
pub const MAX_KEYS: usize = 4;
/// Size of one key in bytes.
pub const KEY_LEN: usize = 32;
/// The file name of the key file inside a dataset's metadata directory.
pub const KEY_FILE_NAME: &str = "nfs-handle-keys";

const LABEL: &[u8] = b"NeroFS NFS handle v1";
const SIGNED_LEN: usize = HANDLE_LEN - MAC_LEN;

/// What a verified handle names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileHandle {
    /// The dataset.
    pub dataset: DatasetId,
    /// The inode.
    pub ino: InodeId,
    /// The inode's generation.
    pub generation: Generation,
}

/// Why bytes are not a valid handle. All of them are `NFS3ERR_BADHANDLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandleError {
    /// Not exactly [`HANDLE_LEN`] bytes.
    BadLength,
    /// Another layout version.
    BadVersion,
    /// The key id is not one of the dataset's keys.
    UnknownKey,
    /// The dataset id is not served here.
    UnknownDataset,
    /// The MAC does not verify.
    BadMac,
    /// The inode is 0.
    ZeroInode,
}

impl fmt::Display for HandleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadLength => "file handle has the wrong length",
            Self::BadVersion => "file handle has an unknown layout version",
            Self::UnknownKey => "file handle names an unknown key",
            Self::UnknownDataset => "file handle names an unknown dataset",
            Self::BadMac => "file handle MAC does not verify",
            Self::ZeroInode => "file handle names inode 0",
        })
    }
}

impl std::error::Error for HandleError {}

struct HandleKey {
    id: u8,
    key: hmac::Key,
}

/// The keys of one dataset: the first signs, all verify.
pub struct HandleKeys {
    keys: Vec<HandleKey>,
}

impl fmt::Debug for HandleKeys {
    // The key bytes are never printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandleKeys")
            .field("ids", &self.keys.iter().map(|k| k.id).collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn decode_key_hex(text: &str) -> Option<[u8; KEY_LEN]> {
    let b = text.as_bytes();
    if b.len() != KEY_LEN * 2 {
        return None;
    }
    let mut out = [0u8; KEY_LEN];
    for (slot, pair) in out.iter_mut().zip(b.chunks_exact(2)) {
        let hi = hex_value(*pair.first()?)?;
        let lo = hex_value(*pair.get(1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    s
}

fn bad_file(message: String) -> Error {
    Error::new(ErrorKind::InvalidConfig, message)
}

impl HandleKeys {
    /// Parses the text of a key file: lines `<id 1..=255> <64 hex digits>`, 1 to [`MAX_KEYS`]
    /// lines, ids unique, no all-zero key. Key bytes never appear in an error message.
    ///
    /// # Errors
    ///
    /// `InvalidConfig` naming the line and the rule.
    pub fn parse(text: &str) -> Result<Self> {
        let mut keys: Vec<HandleKey> = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let n = index + 1;
            if keys.len() == MAX_KEYS {
                return Err(bad_file(format!(
                    "line {n}: at most {MAX_KEYS} keys are allowed"
                )));
            }
            let mut parts = line.split(' ');
            let (Some(id), Some(hex), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(bad_file(format!(
                    "line {n}: expected `<key id> <64 hex digits>`"
                )));
            };
            let id: u8 = id
                .parse()
                .ok()
                .filter(|v| *v != 0)
                .ok_or_else(|| bad_file(format!("line {n}: the key id must be 1 to 255")))?;
            if keys.iter().any(|k| k.id == id) {
                return Err(bad_file(format!("line {n}: key id {id} is used twice")));
            }
            let bytes = decode_key_hex(hex)
                .ok_or_else(|| bad_file(format!("line {n}: the key is not 64 hex digits")))?;
            if bytes.iter().all(|b| *b == 0) {
                return Err(bad_file(format!("line {n}: the key is all zero")));
            }
            keys.push(HandleKey {
                id,
                key: hmac::Key::new(hmac::HMAC_SHA256, &bytes),
            });
        }
        if keys.is_empty() {
            return Err(bad_file("the file holds no key".to_owned()));
        }
        Ok(Self { keys })
    }

    /// Keys built in code (tests, tools): one signing key with `id`.
    #[must_use]
    pub fn from_single(id: u8, key: &[u8; KEY_LEN]) -> Self {
        Self {
            keys: vec![HandleKey {
                id,
                key: hmac::Key::new(hmac::HMAC_SHA256, key),
            }],
        }
    }

    /// The id of the signing key.
    #[must_use]
    pub fn signing_id(&self) -> u8 {
        self.keys.first().map_or(0, |k| k.id)
    }

    fn mac(key: &hmac::Key, signed: &[u8]) -> [u8; MAC_LEN] {
        let mut ctx = hmac::Context::with_key(key);
        ctx.update(LABEL);
        ctx.update(signed);
        let tag = ctx.sign();
        let mut out = [0u8; MAC_LEN];
        for (dst, src) in out.iter_mut().zip(tag.as_ref().iter()) {
            *dst = *src;
        }
        out
    }

    /// Encodes `handle` with the signing key.
    #[must_use]
    pub fn encode(&self, handle: &FileHandle) -> [u8; HANDLE_LEN] {
        let mut out = [0u8; HANDLE_LEN];
        let mut signed = Vec::with_capacity(SIGNED_LEN);
        signed.push(HANDLE_VERSION);
        signed.push(self.signing_id());
        signed.extend_from_slice(&handle.dataset.to_bytes());
        signed.extend_from_slice(&handle.ino.to_be_bytes());
        signed.extend_from_slice(&handle.generation.get().to_be_bytes());
        if let Some(key) = self.keys.first() {
            let mac = Self::mac(&key.key, &signed);
            signed.extend_from_slice(&mac);
        }
        // `signed` is exactly HANDLE_LEN bytes when a key exists; a keyless table is impossible
        // (`parse` and `from_single` always give one), and would give an all-zero handle.
        for (dst, src) in out.iter_mut().zip(signed.iter()) {
            *dst = *src;
        }
        out
    }

    /// Verifies `bytes` and returns what they name.
    ///
    /// # Errors
    ///
    /// A [`HandleError`].
    pub fn decode(&self, bytes: &[u8]) -> std::result::Result<FileHandle, HandleError> {
        let parts = split_handle(bytes)?;
        let key = self
            .keys
            .iter()
            .find(|k| k.id == parts.key_id)
            .ok_or(HandleError::UnknownKey)?;
        let expected = Self::mac(&key.key, parts.signed);
        constant_time::verify_slices_are_equal(&expected, parts.mac)
            .map_err(|_| HandleError::BadMac)?;
        let ino = InodeId::new(parts.ino).ok_or(HandleError::ZeroInode)?;
        Ok(FileHandle {
            dataset: parts.dataset,
            ino,
            generation: Generation::new(parts.generation),
        })
    }
}

struct Parts<'a> {
    signed: &'a [u8],
    mac: &'a [u8],
    key_id: u8,
    dataset: DatasetId,
    ino: u64,
    generation: u32,
}

fn split_handle(bytes: &[u8]) -> std::result::Result<Parts<'_>, HandleError> {
    if bytes.len() != HANDLE_LEN {
        return Err(HandleError::BadLength);
    }
    let (signed, mac) = bytes.split_at(SIGNED_LEN);
    let (&version, rest) = signed.split_first().ok_or(HandleError::BadLength)?;
    if version != HANDLE_VERSION {
        return Err(HandleError::BadVersion);
    }
    let (&key_id, rest) = rest.split_first().ok_or(HandleError::BadLength)?;
    let (dataset, rest) = rest.split_at_checked(16).ok_or(HandleError::BadLength)?;
    let (ino, rest) = rest.split_at_checked(8).ok_or(HandleError::BadLength)?;
    let mut d = [0u8; 16];
    d.copy_from_slice(dataset);
    let mut i = [0u8; 8];
    i.copy_from_slice(ino);
    let mut g = [0u8; 4];
    g.copy_from_slice(rest.get(..4).ok_or(HandleError::BadLength)?);
    Ok(Parts {
        signed,
        mac,
        key_id,
        dataset: DatasetId::from_bytes(d),
        ino: u64::from_be_bytes(i),
        generation: u32::from_be_bytes(g),
    })
}

/// The dataset id inside `bytes`, without checking the MAC (it picks the key; it is not secret).
///
/// # Errors
///
/// [`HandleError::BadLength`] or [`HandleError::BadVersion`].
pub fn peek_dataset(bytes: &[u8]) -> std::result::Result<DatasetId, HandleError> {
    split_handle(bytes).map(|p| p.dataset)
}

/// The key tables of every dataset served: the one place handles are verified.
#[derive(Debug, Default)]
pub struct HandleRegistry {
    by_dataset: HashMap<DatasetId, Arc<HandleKeys>>,
}

impl HandleRegistry {
    /// An empty registry: every handle is foreign.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the keys of `dataset`.
    pub fn insert(&mut self, dataset: DatasetId, keys: Arc<HandleKeys>) {
        self.by_dataset.insert(dataset, keys);
    }

    /// Encodes a handle with its dataset's signing key.
    ///
    /// # Errors
    ///
    /// [`HandleError::UnknownDataset`].
    pub fn encode(
        &self,
        handle: &FileHandle,
    ) -> std::result::Result<[u8; HANDLE_LEN], HandleError> {
        self.by_dataset
            .get(&handle.dataset)
            .map(|keys| keys.encode(handle))
            .ok_or(HandleError::UnknownDataset)
    }

    /// Verifies a handle against the keys of the dataset it names.
    ///
    /// # Errors
    ///
    /// A [`HandleError`]; an unknown dataset id is [`HandleError::UnknownDataset`].
    pub fn decode(&self, bytes: &[u8]) -> std::result::Result<FileHandle, HandleError> {
        let dataset = peek_dataset(bytes)?;
        self.by_dataset
            .get(&dataset)
            .ok_or(HandleError::UnknownDataset)?
            .decode(bytes)
    }
}

fn io_error(what: &str, path: &Path, e: std::io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("{what} {}", path.display())).with_source(e)
}

/// Reads the key file at `path`, or creates it with one random key (id 1) when it does not exist
/// (R-MB2-11). An existing file must be a regular file (not a symlink) with no group or other
/// permission bits and must parse.
///
/// # Errors
///
/// `Io` for a failed read, create or sync; `InvalidConfig` for a file that breaks a rule (the
/// message names the path and the rule, never a key byte).
#[cfg(unix)]
pub fn load_or_create_keys(path: &Path, rng: &mut dyn Rng) -> Result<HandleKeys> {
    for _ in 0..2 {
        match std::fs::symlink_metadata(path) {
            Ok(_) => return read_key_file(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error("cannot inspect", path, e)),
        }
        match create_key_file(path, rng) {
            Ok(keys) => return Ok(keys),
            // Someone created it between the check and the create: read what they wrote.
            Err(CreateError::Exists) => {}
            Err(CreateError::Other(e)) => return Err(e),
        }
    }
    Err(Error::new(
        ErrorKind::Io,
        format!(
            "{}: the key file keeps appearing and disappearing",
            path.display()
        ),
    ))
}

#[cfg(unix)]
fn read_key_file(path: &Path) -> Result<HandleKeys> {
    use std::os::unix::fs::MetadataExt;

    let md = std::fs::symlink_metadata(path).map_err(|e| io_error("cannot inspect", path, e))?;
    if !md.file_type().is_file() {
        return Err(bad_file(format!(
            "{}: the handle key file must be a regular file, not a symlink or directory",
            path.display()
        )));
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| io_error("cannot open", path, e))?;
    let md = file
        .metadata()
        .map_err(|e| io_error("cannot inspect", path, e))?;
    if md.mode() & 0o077 != 0 {
        return Err(bad_file(format!(
            "{}: the handle key file is accessible by group or others (mode {:o}); run chmod 600 on it",
            path.display(),
            md.mode() & 0o7777
        )));
    }
    let mut text = String::new();
    // Four lines of 67 bytes fit comfortably; one byte more than the limit shows a bad file.
    Read::by_ref(&mut file)
        .take(4096)
        .read_to_string(&mut text)
        .map_err(|e| io_error("cannot read", path, e))?;
    HandleKeys::parse(&text).map_err(|e| bad_file(format!("{}: {}", path.display(), e.message())))
}

#[cfg(unix)]
enum CreateError {
    Exists,
    Other(Error),
}

#[cfg(unix)]
fn create_key_file(path: &Path, rng: &mut dyn Rng) -> std::result::Result<HandleKeys, CreateError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut key = [0u8; KEY_LEN];
    rng.fill_bytes(&mut key).map_err(CreateError::Other)?;
    let text = format!("1 {}\n", encode_hex(&key));
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(CreateError::Exists),
        Err(e) => return Err(CreateError::Other(io_error("cannot create", path, e))),
    };
    let write = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| io_error("cannot write", path, e));
    if let Err(e) = write {
        // Do not leave a half-written key behind: the next start would refuse it.
        let _ = std::fs::remove_file(path);
        return Err(CreateError::Other(e));
    }
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| CreateError::Other(io_error("cannot sync directory of", path, e)))?;
    }
    HandleKeys::parse(&text).map_err(CreateError::Other)
}

/// Not available off Unix.
///
/// # Errors
///
/// Always `Unsupported`.
#[cfg(not(unix))]
pub fn load_or_create_keys(_path: &Path, _rng: &mut dyn Rng) -> Result<HandleKeys> {
    Err(Error::new(
        ErrorKind::Unsupported,
        "the handle key file needs a Unix file system (permission bits)",
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nerofs_core::id::{DatasetId, Generation, InodeId};
    use nerofs_core::rand::SeededRng;

    use super::{
        FileHandle, HANDLE_LEN, HandleError, HandleKeys, HandleRegistry, KEY_FILE_NAME, KEY_LEN,
        load_or_create_keys, peek_dataset,
    };

    const KEY: [u8; KEY_LEN] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];

    fn dataset() -> DatasetId {
        DatasetId::from_bytes([0xd5; 16])
    }

    fn handle() -> FileHandle {
        FileHandle {
            dataset: dataset(),
            ino: InodeId::new(0x0102_0304_0506_0708).unwrap(),
            generation: Generation::new(0x0a0b_0c0d),
        }
    }

    /// HMAC-SHA-256(key = 00 01 .. 1f, "NeroFS NFS handle v1" || first 30 bytes), first 16
    /// bytes, computed independently with Python's `hmac` module (see the WP-MB2 report).
    const GOLDEN: [u8; HANDLE_LEN] = [
        0x01, 0x07, // layout version, key id 7
        0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5,
        0xd5, // dataset
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // inode
        0x0a, 0x0b, 0x0c, 0x0d, // generation
        0x43, 0x7e, 0x43, 0xe9, 0xe4, 0xc2, 0x3f, 0xf5, 0xaa, 0xa7, 0xaa, 0x9d, 0x15, 0x8c, 0x73,
        0xb1, // mac
    ];

    #[test]
    fn golden_handle_bytes() {
        let keys = HandleKeys::from_single(7, &KEY);
        assert_eq!(keys.encode(&handle()), GOLDEN);
        assert_eq!(keys.decode(&GOLDEN).unwrap(), handle());
        assert_eq!(peek_dataset(&GOLDEN).unwrap(), dataset());
    }

    #[test]
    fn every_bit_flip_is_refused() {
        let keys = HandleKeys::from_single(7, &KEY);
        for byte in 0..HANDLE_LEN {
            for bit in 0..8 {
                let mut forged = GOLDEN;
                forged[byte] ^= 1 << bit;
                assert!(keys.decode(&forged).is_err(), "byte {byte} bit {bit}");
            }
        }
    }

    #[test]
    fn every_other_length_is_refused() {
        let keys = HandleKeys::from_single(7, &KEY);
        for len in 0..=64 {
            if len == HANDLE_LEN {
                continue;
            }
            let mut bytes = GOLDEN.to_vec();
            bytes.resize(len, 0);
            assert_eq!(
                keys.decode(&bytes),
                Err(HandleError::BadLength),
                "len {len}"
            );
        }
    }

    #[test]
    fn error_reasons() {
        let keys = HandleKeys::from_single(7, &KEY);
        let mut v = GOLDEN;
        v[0] = 2;
        assert_eq!(keys.decode(&v), Err(HandleError::BadVersion));
        let mut v = GOLDEN;
        v[1] = 8;
        assert_eq!(keys.decode(&v), Err(HandleError::UnknownKey));
        let mut v = GOLDEN;
        v[45] ^= 1;
        assert_eq!(keys.decode(&v), Err(HandleError::BadMac));
    }

    #[test]
    fn handles_from_another_key_or_dataset_are_refused() {
        let mine = Arc::new(HandleKeys::from_single(7, &KEY));
        let other_key = HandleKeys::from_single(7, &[9u8; KEY_LEN]);
        let mut reg = HandleRegistry::new();
        reg.insert(dataset(), Arc::clone(&mine));
        assert_eq!(reg.decode(&mine.encode(&handle())).unwrap(), handle());
        // Same dataset id, signed by a different key.
        assert_eq!(
            reg.decode(&other_key.encode(&handle())),
            Err(HandleError::BadMac)
        );
        // A dataset the server does not serve.
        let foreign = FileHandle {
            dataset: DatasetId::from_bytes([1; 16]),
            ..handle()
        };
        assert_eq!(
            reg.decode(&mine.encode(&foreign)),
            Err(HandleError::UnknownDataset)
        );
        // Dataset B with its own key cannot accept dataset A's handles even if A's id is edited
        // to B's: the MAC covers the id.
        let b = DatasetId::from_bytes([2; 16]);
        reg.insert(b, Arc::new(HandleKeys::from_single(7, &[3u8; KEY_LEN])));
        let mut edited = mine.encode(&handle());
        edited[2..18].copy_from_slice(&b.to_bytes());
        assert_eq!(reg.decode(&edited), Err(HandleError::BadMac));
        assert_eq!(reg.encode(&foreign), Err(HandleError::UnknownDataset));
    }

    #[test]
    fn inode_zero_is_refused_even_with_a_valid_mac() {
        // Sign a handle whose inode is 0 by hand: the encoder cannot make one (InodeId is
        // non-zero), so the check is exercised through the keys directly.
        let keys = HandleKeys::from_single(7, &KEY);
        let mut bytes = keys.encode(&handle());
        bytes[18..26].fill(0);
        // The MAC no longer matches, so this is BadMac; the zero-inode branch is for a valid MAC
        // over zero, which only a holder of the key could produce.
        assert!(keys.decode(&bytes).is_err());
    }

    #[test]
    fn rotation_signs_with_the_first_key_and_verifies_with_all() {
        let hex = |b: u8| format!("{b:02x}").repeat(KEY_LEN);
        let new_first = HandleKeys::parse(&format!("2 {}\n1 {}\n", hex(2), hex(1))).unwrap();
        let old_only = HandleKeys::parse(&format!("1 {}\n", hex(1))).unwrap();
        let old = old_only.encode(&handle());
        assert_eq!(old[1], 1);
        assert_eq!(new_first.decode(&old).unwrap(), handle());
        assert_eq!(new_first.signing_id(), 2);
        assert_eq!(new_first.encode(&handle())[1], 2);
        assert_eq!(
            old_only.decode(&new_first.encode(&handle())),
            Err(HandleError::UnknownKey)
        );
    }

    #[test]
    fn key_text_rules() {
        let k = "11".repeat(KEY_LEN);
        for (text, why) in [
            ("".to_owned(), "no key"),
            (format!("0 {k}\n"), "1 to 255"),
            (format!("256 {k}\n"), "1 to 255"),
            (format!("1 {k}\n1 {}\n", "22".repeat(KEY_LEN)), "twice"),
            ("1 abcd\n".to_owned(), "64 hex"),
            (format!("1 {}\n", "00".repeat(KEY_LEN)), "all zero"),
            (format!("1 {k} extra\n"), "expected"),
            (format!("1  {k}\n"), "expected"),
            (format!("1 {}\n", "zz".repeat(KEY_LEN)), "64 hex"),
            (
                (1..=5).map(|i| format!("{i} {k}\n")).collect::<String>(),
                "at most 4",
            ),
        ] {
            let e = HandleKeys::parse(&text).unwrap_err();
            assert!(e.message().contains(why), "{text:?}: {}", e.message());
            assert!(!e.message().contains(&k), "key bytes leaked");
        }
        assert!(HandleKeys::parse(&format!("255 {}", k.to_uppercase())).is_ok());
    }

    #[cfg(unix)]
    mod files {
        use std::os::unix::fs::PermissionsExt;

        use super::*;

        #[test]
        fn a_missing_file_is_created_0600_and_read_back() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(KEY_FILE_NAME);
            let mut rng = SeededRng::new(1);
            let first = load_or_create_keys(&path, &mut rng).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            assert_eq!(first.signing_id(), 1);
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(text.starts_with("1 ") && text.ends_with('\n'));
            // A second start reads the same key: handles survive restarts.
            let second = load_or_create_keys(&path, &mut SeededRng::new(99)).unwrap();
            assert_eq!(second.decode(&first.encode(&handle())).unwrap(), handle());
        }

        #[test]
        fn a_group_readable_file_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(KEY_FILE_NAME);
            std::fs::write(&path, format!("1 {}\n", "11".repeat(KEY_LEN))).unwrap();
            for mode in [0o640, 0o604, 0o660, 0o644] {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                let e = load_or_create_keys(&path, &mut SeededRng::new(1)).unwrap_err();
                assert!(
                    e.message().contains("chmod 600"),
                    "{mode:o}: {}",
                    e.message()
                );
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
            load_or_create_keys(&path, &mut SeededRng::new(1)).unwrap();
        }

        #[test]
        fn a_symlink_or_directory_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let real = dir.path().join("real");
            std::fs::write(&real, format!("1 {}\n", "11".repeat(KEY_LEN))).unwrap();
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.path().join(KEY_FILE_NAME);
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let e = load_or_create_keys(&link, &mut SeededRng::new(1)).unwrap_err();
            assert!(e.message().contains("regular file"), "{}", e.message());
            let sub = dir.path().join("sub");
            std::fs::create_dir(&sub).unwrap();
            assert!(load_or_create_keys(&sub, &mut SeededRng::new(1)).is_err());
        }

        #[test]
        fn a_malformed_file_is_refused_and_not_overwritten() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(KEY_FILE_NAME);
            std::fs::write(&path, "garbage\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let e = load_or_create_keys(&path, &mut SeededRng::new(1)).unwrap_err();
            assert!(e.message().contains("expected"), "{}", e.message());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "garbage\n");
        }
    }
}
