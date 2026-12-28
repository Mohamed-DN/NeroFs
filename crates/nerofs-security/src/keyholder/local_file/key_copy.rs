// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Copies of what opens one dataset, kept in another place than its backups (ADR-0014 D7).
//!
//! A key copy is one file: the key store, the id of the root domain and the wrapping key now in use,
//! sealed as a whole under the root key of a [`LocalSealedKeyHolder`]. It holds no root key, no
//! older wrapping key and nothing of another dataset. An older copy still opens what was erased since,
//! so a new one replaces it: it is written, read back from the disk and proven, and only then the
//! older ones go. Whatever interrupts this leaves the old copy, both, or the new one.
//!
//! The directory carries a marker with a random id, which the holder has noted. Without it the disk is
//! not mounted, or it is another one; then nothing is written.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use nerofs_core::crypto::{
    SecretKey, Wek, aead_open, aead_seal, ct_eq, derive_labeled_aead, unkeyed_tag,
};
use nerofs_core::format::{Access, FormatStamp, FormatSupport};
use nerofs_core::id::{DatasetId, DomainId, WekEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};
use zeroize::Zeroizing;

use super::{
    LocalSealedKeyHolder, MAX_KEY_FILE_BYTES, atomic_write_private, check_private_dir,
    create_private, lock_private_dir, read_private_up_to, sync_dir,
};
use crate::keyholder::{DestroyReceipt, KeyHolder, KeyHolderCaps, WRAP_SALT_LEN, unwrap_with_wek};
use crate::keystore::FlatKeyStore;

const KEY_COPY_MAGIC: [u8; 4] = *b"NFKC";
const KEY_COPY_LABEL: &[u8] = b"nerofs key copy v1";
const CHECKED_LABEL: &[u8] = b"nerofs root key checked v1";
const KEY_COPY_STAMP: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};
const HEADER_LEN: usize = 4 + FormatStamp::ENCODED_LEN + 16 + 8 + WRAP_SALT_LEN;
/// A key store of the largest size with everything around it.
const MAX_COPY_BYTES: u64 = MAX_KEY_FILE_BYTES + 4096;

const MARKER_FILE: &str = "nerofs-key-copies";
const MARKER_TMP: &str = "nerofs-key-copies.tmp";
const MARKER_START: &str = "NeroFS key copies, place ";
const PLACE_LOCK: &str = "nerofs-key-copies.lock";
const CHECKED_FILE: &str = "root-key-checked";
const CHECKED_TMP: &str = "root-key-checked.tmp";
const COPY_SUFFIX: &str = ".nfkc";

const NOTE_FILE: &str = "key-copies";
const NOTE_TMP: &str = "key-copies.tmp";

fn corrupt(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::Corrupt, message.into())
}

/// The epoch in the name of a key copy ([`KeyCopyPlace::write_new`]).
fn epoch_in_name(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    name.split('-').nth(1)?.parse().ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        // Writing to a String cannot fail.
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Which keys a key store has and which it has deleted. It holds no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStoreFingerprint {
    /// The dataset.
    pub dataset: DatasetId,
    /// The wrapping epoch in use.
    pub epoch: WekEpoch,
    /// BLAKE3 of the contents, in hexadecimal digits.
    pub hash: String,
    /// The domains that have a key.
    pub live: BTreeSet<DomainId>,
    /// The domains whose key was deleted.
    pub erased: BTreeSet<DomainId>,
}

impl KeyStoreFingerprint {
    /// Of the contents of a key store file, whose MAC is not checked.
    ///
    /// # Errors
    ///
    /// As [`FlatKeyStore::decode_snapshot`].
    pub fn of(contents: &[u8]) -> Result<Self> {
        Ok(Self::of_store(
            &FlatKeyStore::decode_snapshot(contents)?,
            contents,
        ))
    }

    fn of_store(store: &FlatKeyStore, contents: &[u8]) -> Self {
        Self {
            dataset: store.dataset_id(),
            epoch: store.current_epoch(),
            hash: hex(unkeyed_tag(contents).as_bytes()),
            live: store.live_domains().into_iter().map(|(d, _)| d).collect(),
            erased: store.tombstones().iter().map(|t| t.domain).collect(),
        }
    }

    /// Whether this store is not from before `older`: it knows every domain of it, and that it was erased.
    ///
    /// The epoch alone does not tell. A key can be deleted within an epoch, and the store from before
    /// would bring it back.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` with the reason.
    pub fn covers(&self, older: &Self) -> Result<()> {
        let no = |why: String| Err(Error::new(ErrorKind::InvalidArgument, why));
        if self.dataset != older.dataset {
            return no(format!(
                "the keys are those of dataset {}, not of {}",
                self.dataset, older.dataset
            ));
        }
        if self.epoch < older.epoch {
            return no(format!(
                "the keys are older: epoch {} instead of {} or later",
                self.epoch, older.epoch
            ));
        }
        if let Some(domain) = older
            .live
            .iter()
            .find(|d| !self.live.contains(d) && !self.erased.contains(d))
        {
            return no(format!(
                "the keys are older: domain {domain} was made after them"
            ));
        }
        if let Some(domain) = older.erased.difference(&self.erased).next() {
            return no(format!(
                "the keys are older: domain {domain} was erased after them"
            ));
        }
        Ok(())
    }
}

/// An opened and proven key copy.
pub struct KeyCopy {
    root_domain: DomainId,
    wek: Wek,
    contents: Vec<u8>,
    fingerprint: KeyStoreFingerprint,
    passed_over: Vec<PassedOver>,
}

/// A file beside a key copy that was made for the same dataset, and later or at the same time, and does not open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassedOver {
    /// The file.
    pub path: PathBuf,
    /// Why it does not open.
    pub why: String,
}

impl fmt::Debug for KeyCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyCopy")
            .field("dataset", &self.fingerprint.dataset)
            .field("epoch", &self.fingerprint.epoch)
            .finish_non_exhaustive()
    }
}

impl KeyCopy {
    /// What it opens.
    #[must_use]
    pub const fn fingerprint(&self) -> &KeyStoreFingerprint {
        &self.fingerprint
    }

    /// The files that may hold newer keys than this copy, and do not open.
    #[must_use]
    pub fn passed_over(&self) -> &[PassedOver] {
        &self.passed_over
    }

    /// The domain of everything that is in no other one.
    #[must_use]
    pub const fn root_domain(&self) -> DomainId {
        self.root_domain
    }

    /// Writes the key store into `dir`, a private directory without one.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` if there is one; `PermissionDenied` if `dir` is not private; I/O errors.
    pub fn write_key_store(&self, dir: &Path) -> Result<()> {
        FlatKeyStore::write_snapshot(dir, &self.contents)
    }

    fn seal(&self, kek: &SecretKey, rng: &mut dyn Rng) -> Result<Vec<u8>> {
        let mut plain = Zeroizing::new(Vec::with_capacity(16 + 32 + self.contents.len()));
        plain.extend_from_slice(&self.root_domain.to_bytes());
        plain.extend_from_slice(self.wek.secret().as_bytes());
        plain.extend_from_slice(&self.contents);
        let mut salt = [0u8; WRAP_SALT_LEN];
        rng.fill_bytes(&mut salt)?;
        let mut out = Vec::with_capacity(HEADER_LEN + plain.len() + 16);
        out.extend_from_slice(&KEY_COPY_MAGIC);
        out.extend_from_slice(&FormatStamp::current(KEY_COPY_STAMP).encode());
        out.extend_from_slice(&self.fingerprint.dataset.to_bytes());
        out.extend_from_slice(&self.fingerprint.epoch.to_be_bytes());
        out.extend_from_slice(&salt);
        let (key, nonce) = derive_labeled_aead(kek, &salt, KEY_COPY_LABEL)?;
        let sealed = aead_seal(&key, &nonce, &out, &plain)?;
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Opens a key copy with the root key, checks the MAC of the key store in it and unwraps the key of
    /// every live domain.
    fn open(bytes: &[u8], kek: &SecretKey) -> Result<Self> {
        const STAMP: std::ops::Range<usize> = 4..4 + FormatStamp::ENCODED_LEN;
        const DATASET: std::ops::Range<usize> = STAMP.end..STAMP.end + 16;
        const EPOCH: std::ops::Range<usize> = DATASET.end..DATASET.end + 8;
        if bytes.len() < HEADER_LEN + 16 + 32 + 16 {
            return Err(corrupt("the key copy is cut off"));
        }
        if bytes[..4] != KEY_COPY_MAGIC {
            return Err(corrupt("the file is not a key copy"));
        }
        // Nothing in it is ever changed, only the whole file replaced, so a feature that only matters to
        // writers does not matter here.
        if FormatStamp::decode(&bytes[STAMP])?.check(KEY_COPY_STAMP)? == Access::ReadOnly {
            tracing::debug!("a key copy of a newer version");
        }
        let (header, sealed) = bytes.split_at(HEADER_LEN);
        let mut salt = [0u8; WRAP_SALT_LEN];
        salt.copy_from_slice(&header[EPOCH.end..]);
        let (key, nonce) = derive_labeled_aead(kek, &salt, KEY_COPY_LABEL)?;
        let plain = Zeroizing::new(aead_open(&key, &nonce, header, sealed).map_err(|e| {
            Error::new(
                e.kind(),
                "the root key does not open the key copy, or the copy is damaged",
            )
        })?);
        let mut id = [0u8; 16];
        id.copy_from_slice(&header[DATASET]);
        let dataset = DatasetId::from_bytes(id);
        let mut epoch = [0u8; 8];
        epoch.copy_from_slice(&header[EPOCH]);
        let epoch = WekEpoch::from_be_bytes(epoch);
        id.copy_from_slice(&plain[..16]);
        let root_domain = DomainId::from_bytes(id);
        let mut wek = Zeroizing::new([0u8; 32]);
        wek.copy_from_slice(&plain[16..48]);
        let wek = Wek::from_secret(SecretKey::from_bytes(*wek));
        Self::prove(dataset, epoch, root_domain, wek, plain[48..].to_vec())
    }

    fn prove(
        dataset: DatasetId,
        epoch: WekEpoch,
        root_domain: DomainId,
        wek: Wek,
        contents: Vec<u8>,
    ) -> Result<Self> {
        let holder = OneKey {
            dataset,
            epoch,
            wek,
        };
        let store = FlatKeyStore::prove_snapshot(dataset, &contents, &holder)?;
        if store.current_epoch() != epoch {
            return Err(corrupt("the key copy names another epoch than its keys"));
        }
        if !store.has_live_domain(root_domain) {
            return Err(corrupt("the key copy has no key of the root domain"));
        }
        let fingerprint = KeyStoreFingerprint::of_store(&store, &contents);
        Ok(Self {
            root_domain,
            wek: holder.wek,
            contents,
            fingerprint,
            passed_over: Vec::new(),
        })
    }

    fn same_as(&self, other: &Self) -> bool {
        self.root_domain == other.root_domain
            && self.contents == other.contents
            && ct_eq(self.wek.secret().as_bytes(), other.wek.secret().as_bytes())
    }
}

/// The holder of the one wrapping key in a copy. It only unwraps.
struct OneKey {
    dataset: DatasetId,
    epoch: WekEpoch,
    wek: Wek,
}

fn only_unwraps<T>() -> Result<T> {
    Err(Error::new(
        ErrorKind::Unsupported,
        "a key copy is only read",
    ))
}

impl KeyHolder for OneKey {
    fn capabilities(&self) -> KeyHolderCaps {
        KeyHolderCaps {
            kind: "key-copy",
            can_confirm_destroy: false,
        }
    }

    fn create_wek(&self, _: DatasetId, _: WekEpoch, _: &mut dyn Rng) -> Result<()> {
        only_unwraps()
    }

    fn wek_exists(&self, dataset: DatasetId, epoch: WekEpoch) -> Result<bool> {
        Ok((dataset, epoch) == (self.dataset, self.epoch))
    }

    fn wrap(
        &self,
        _: DatasetId,
        _: WekEpoch,
        _: &[u8],
        _: &[u8],
        _: &mut dyn Rng,
    ) -> Result<Vec<u8>> {
        only_unwraps()
    }

    fn unwrap(
        &self,
        dataset: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<Vec<u8>> {
        if !self.wek_exists(dataset, epoch)? {
            return Err(corrupt("the key copy lacks the wrapping key of its keys"));
        }
        unwrap_with_wek(&self.wek, aad, wrapped)
    }

    fn destroy_wek(&self, _: DatasetId, _: WekEpoch) -> Result<DestroyReceipt> {
        only_unwraps()
    }
}

/// Why the holder makes no key copy of a dataset although it may have a place for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoCopies {
    /// An administrator said so. Old wrapping keys are destroyed without a copy.
    GivenUp,
    /// The dataset came from a backup. Its original may still own the copy in the place. No wrapping key
    /// is destroyed until a place is prepared again.
    Restored,
}

impl NoCopies {
    const fn as_str(self) -> &'static str {
        match self {
            Self::GivenUp => "given-up",
            Self::Restored => "restored",
        }
    }
}

/// What a [`LocalSealedKeyHolder`] has noted about its key copies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyCopyNote {
    /// The id in the marker of the prepared place.
    pub place: Option<String>,
    /// Datasets without copies.
    pub without: BTreeMap<DatasetId, NoCopies>,
}

impl KeyCopyNote {
    fn parse(text: &str) -> Option<Self> {
        let mut note = Self::default();
        for line in text.lines() {
            let words: Vec<&str> = line.split(' ').collect();
            match words[..] {
                ["place", id] if note.place.is_none() && is_marker_id(id) => {
                    note.place = Some(id.to_owned());
                }
                ["without", id, why] => {
                    let why = [NoCopies::GivenUp, NoCopies::Restored]
                        .into_iter()
                        .find(|w| w.as_str() == why)?;
                    note.without.insert(DatasetId::from_str(id).ok()?, why);
                }
                _ => return None,
            }
        }
        Some(note)
    }

    fn encode(&self) -> String {
        let mut out = String::new();
        // Writing to a String cannot fail.
        if let Some(place) = &self.place {
            let _ = writeln!(out, "place {place}");
        }
        for (dataset, why) in &self.without {
            let _ = writeln!(out, "without {dataset} {}", why.as_str());
        }
        out
    }
}

fn is_marker_id(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

impl LocalSealedKeyHolder {
    /// What it has noted about key copies.
    ///
    /// # Errors
    ///
    /// `Corrupt` if the note cannot be understood; I/O errors.
    pub fn key_copy_note(&self) -> Result<KeyCopyNote> {
        let path = self.dir.join(NOTE_FILE);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(KeyCopyNote::default());
            }
            Err(e) => return Err(Error::from(e)),
            Ok(_) => {}
        }
        let bytes = read_private_up_to(&path, MAX_KEY_FILE_BYTES)?;
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(KeyCopyNote::parse)
            .ok_or_else(|| corrupt(format!("{} is damaged", path.display())))
    }

    fn change_note(&self, change: impl FnOnce(&mut KeyCopyNote)) -> Result<()> {
        let _one_at_a_time = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "local key holder lock poisoned"))?;
        let mut note = self.key_copy_note()?;
        change(&mut note);
        atomic_write_private(&self.dir, NOTE_FILE, NOTE_TMP, note.encode().as_bytes())
    }

    /// Notes that `dataset` has no copies, until a place is prepared again. The others keep theirs.
    ///
    /// # Errors
    ///
    /// As [`Self::key_copy_note`].
    pub fn note_no_key_copies(&self, dataset: DatasetId, why: NoCopies) -> Result<()> {
        self.change_note(|note| {
            note.without.insert(dataset, why);
        })
    }

    /// Adds the wrapping key of a copy. The keys of other datasets are not touched.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` if it has another key for the same dataset and epoch; I/O errors.
    pub fn add_from_copy(&self, copy: &KeyCopy, rng: &mut dyn Rng) -> Result<()> {
        let mut map = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "local key holder lock poisoned"))?;
        let key = (copy.fingerprint.dataset, copy.fingerprint.epoch);
        if let Some(there) = map.get(&key) {
            if ct_eq(there.secret().as_bytes(), copy.wek.secret().as_bytes()) {
                return Ok(());
            }
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "the key holder has another key for dataset {} and epoch {}; it was not touched",
                    key.0, key.1
                ),
            ));
        }
        map.insert(key, Wek::from_secret(copy.wek.secret().clone_secret()));
        if let Err(e) = self.persist(&map, rng) {
            map.remove(&key);
            self.reload(&mut map);
            return Err(e);
        }
        Ok(())
    }

    /// When its root key, brought from elsewhere, last opened the copies in `place`.
    #[must_use]
    pub fn root_key_checked(&self, place: &KeyCopyPlace) -> Option<i64> {
        place.root_key_checked(&self.kek)
    }

    /// The wrapping epochs of the dataset of `copy` that came after it. If there are any, its keys were changed
    /// since, usually to erase something, and the key store in the copy could not roll again.
    ///
    /// # Errors
    ///
    /// `Io` after a panic in another call.
    pub fn epochs_after(&self, copy: &KeyCopy) -> Result<Vec<WekEpoch>> {
        let store = FlatKeyStore::decode_snapshot(&copy.contents)?;
        let map = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "local key holder lock poisoned"))?;
        Ok(map
            .keys()
            .filter(|(dataset, epoch)| {
                *dataset == copy.fingerprint.dataset
                    && *epoch > copy.fingerprint.epoch
                    && !store.interrupted_epochs().contains(epoch)
            })
            .map(|(_, epoch)| *epoch)
            .collect())
    }

    /// The newest copy for `dataset` in `place`.
    ///
    /// # Errors
    ///
    /// As [`KeyCopyPlace::newest`].
    pub fn newest_copy(&self, place: &KeyCopyPlace, dataset: DatasetId) -> Result<KeyCopy> {
        place.newest(dataset, &self.kek)
    }

    /// Prepares `place` ([`KeyCopyPlace::prepare`]) and notes its marker: from now on every dataset has a copy there.
    ///
    /// # Errors
    ///
    /// As [`KeyCopyPlace::prepare`] and [`Self::key_copy_note`].
    pub fn prepare_place(
        &self,
        place: &KeyCopyPlace,
        take_over: bool,
        rng: &mut dyn Rng,
    ) -> Result<()> {
        let marker = place.prepare(take_over.then_some(&self.kek), rng)?;
        self.change_note(|note| {
            *note = KeyCopyNote {
                place: Some(marker),
                without: BTreeMap::new(),
            };
        })
    }

    /// What a copy of the key store `contents` holds.
    fn key_copy_of(&self, root_domain: DomainId, contents: &[u8]) -> Result<KeyCopy> {
        let store = FlatKeyStore::decode_snapshot(contents)?;
        let key = (store.dataset_id(), store.current_epoch());
        let map = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "local key holder lock poisoned"))?;
        let wek = map.get(&key).ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("WEK {}:{} not found", key.0, key.1),
            )
        })?;
        let wek = Wek::from_secret(wek.secret().clone_secret());
        drop(map);
        KeyCopy::prove(key.0, key.1, root_domain, wek, contents.to_vec())
    }
}

/// A directory with key copies.
#[derive(Debug, Clone)]
pub struct KeyCopyPlace {
    dir: PathBuf,
}

/// Where an interrupted replacement can stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Written,
    Synced,
    Proven,
    Removed,
}

impl KeyCopyPlace {
    /// Names the directory. Nothing is read.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn marker(&self) -> Result<Option<String>> {
        let path = self.dir.join(MARKER_FILE);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::from(e)),
            Ok(_) => {}
        }
        let bytes = read_private_up_to(&path, 256)?;
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.trim_end().strip_prefix(MARKER_START))
            .filter(|id| is_marker_id(id))
            .map(|id| Some(id.to_owned()))
            .ok_or_else(|| corrupt(format!("{} is damaged", path.display())))
    }

    /// Refuses a directory that is not the prepared place, before anything is made in it.
    fn require(&self, noted: &str) -> Result<()> {
        let shown = self.dir.display();
        let not_there = |why: String| Err(Error::new(ErrorKind::Unavailable, why));
        if !self.dir.is_dir() {
            return not_there(format!("{shown} is not there; is its disk mounted?"));
        }
        check_private_dir(&self.dir)?;
        match self.marker()? {
            Some(id) if id == noted => Ok(()),
            Some(_) => not_there(format!(
                "{shown} was prepared for another key holder, or again since; is it the right disk?"
            )),
            None => not_there(format!(
                "{shown} is not the prepared place for key copies; is its disk mounted?"
            )),
        }
    }

    fn lock(&self) -> Result<File> {
        lock_private_dir(&self.dir, PLACE_LOCK).map_err(|e| match e.kind() {
            ErrorKind::Unavailable => Error::new(
                e.kind(),
                format!(
                    "another process uses {}, perhaps an earlier one that still waits for its disk; if it stays so, \
                     disconnect the disk and connect it again",
                    self.dir.display()
                ),
            ),
            _ => e,
        })
    }

    /// The files that are named as copies, with their dataset.
    fn files(&self) -> Result<Vec<(DatasetId, PathBuf)>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let dataset = name
                .to_str()
                .and_then(|n| n.strip_suffix(COPY_SUFFIX))
                .and_then(|n| n.split_once('-'))
                .and_then(|(id, _)| DatasetId::from_str(id).ok());
            if let Some(dataset) = dataset {
                out.push((dataset, entry.path()));
            }
        }
        out.sort();
        Ok(out)
    }

    fn files_of(&self, dataset: DatasetId) -> Result<Vec<PathBuf>> {
        let mut files = self.files()?;
        files.retain(|(d, _)| *d == dataset);
        Ok(files.into_iter().map(|(_, path)| path).collect())
    }

    /// The datasets that have a file here.
    ///
    /// # Errors
    ///
    /// I/O errors.
    pub fn datasets(&self) -> Result<BTreeSet<DatasetId>> {
        Ok(self.files()?.into_iter().map(|(d, _)| d).collect())
    }

    /// Opens a copy, from the disk and not from memory, so that what the disk has lost is noticed.
    fn open_file(path: &Path, dataset: DatasetId, kek: &SecretKey) -> Result<KeyCopy> {
        drop_from_memory(path);
        let copy = KeyCopy::open(&read_private_up_to(path, MAX_COPY_BYTES)?, kek)?;
        if copy.fingerprint.dataset != dataset {
            return Err(corrupt("the key copy is that of another dataset"));
        }
        Ok(copy)
    }

    /// The newest copy for `dataset` that the root key opens. It names the files that do not open and may be newer
    /// ([`KeyCopy::passed_over`]).
    ///
    /// # Errors
    ///
    /// `NotFound` without any; the error of the last one if none opens; `Corrupt` if two were made from
    /// key stores of which neither is the later one.
    pub fn newest(&self, dataset: DatasetId, kek: &SecretKey) -> Result<KeyCopy> {
        let (mut copies, mut failed) = (Vec::new(), Vec::new());
        // A server may replace the copy at this moment. Each new look finds what it left.
        for _ in 0..3 {
            (copies, failed) = (Vec::new(), Vec::new());
            for path in self.files_of(dataset)? {
                match Self::open_file(&path, dataset, kek) {
                    Ok(copy) => copies.push(copy),
                    Err(e) => failed.push((path, e)),
                }
            }
            if !copies.is_empty() {
                break;
            }
        }
        if copies.is_empty() {
            return Err(failed.pop().map_or_else(
                || {
                    Error::new(
                        ErrorKind::NotFound,
                        format!(
                            "{} has no key copy of dataset {dataset}",
                            self.dir.display()
                        ),
                    )
                },
                |(_, e)| e,
            ));
        }
        let newest = (0..copies.len()).find(|&i| {
            let of = |i: usize| copies[i].fingerprint();
            (0..copies.len()).all(|other| of(i).covers(of(other)).is_ok())
        });
        let mut newest = newest
            .map(|i| copies.swap_remove(i))
            .ok_or_else(|| corrupt("two key copies contradict each other; neither was used"))?;
        let epoch = u64::from_be_bytes(newest.fingerprint.epoch.to_be_bytes());
        newest.passed_over = failed
            .into_iter()
            // One that the server has removed meanwhile is none.
            .filter(|(path, e)| {
                e.kind() != ErrorKind::NotFound && epoch_in_name(path).is_none_or(|n| n >= epoch)
            })
            .map(|(path, e)| PassedOver {
                path,
                why: e.message().to_owned(),
            })
            .collect();
        Ok(newest)
    }

    /// Makes `dir`, an existing private directory, the place for the copies of a holder, and returns the
    /// id in its marker.
    ///
    /// One that was prepared before is refused, unless `take_over` is the root key and opens a
    /// copy of every dataset that has one there.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` as above; `PermissionDenied` if it is not private; I/O errors.
    fn prepare(&self, take_over: Option<&SecretKey>, rng: &mut dyn Rng) -> Result<String> {
        check_private_dir(&self.dir)?;
        let used = || -> Result<bool> { Ok(self.marker()?.is_some() || !self.files()?.is_empty()) };
        let refused = Err(Error::new(
            ErrorKind::AlreadyExists,
            format!(
                "{} already holds key copies or was prepared before",
                self.dir.display()
            ),
        ));
        if take_over.is_none() && used()? {
            return refused;
        }
        let _lock = self.lock()?;
        match take_over {
            None if used()? => return refused,
            None => {}
            Some(kek) => {
                for dataset in self.datasets()? {
                    self.newest(dataset, kek).map_err(|e| {
                        Error::new(
                            e.kind(),
                            format!(
                                "{}: no copy {dataset}-*{COPY_SUFFIX} opens: {}. If that dataset is gone for good, or its keys \
                                 are safe on this server, delete these files and try again",
                                self.dir.display(),
                                e.message()
                            ),
                        )
                    })?;
                }
            }
        }
        let mut id = [0u8; 16];
        rng.fill_bytes(&mut id)?;
        let id = hex(&id);
        let text = format!("{MARKER_START}{id}\n");
        atomic_write_private(&self.dir, MARKER_FILE, MARKER_TMP, text.as_bytes())?;
        Ok(id)
    }

    /// Whether it is a prepared place.
    ///
    /// # Errors
    ///
    /// `Corrupt` if its marker is damaged; I/O errors.
    pub fn is_prepared(&self) -> Result<bool> {
        Ok(self.marker()?.is_some())
    }

    /// Notes that `kek`, a root key from elsewhere, opened the copies here at `at`, in seconds since 1970.
    ///
    /// The note is sealed under that key, so it says nothing about another one.
    ///
    /// # Errors
    ///
    /// I/O errors.
    pub fn note_root_key_checked(&self, at: i64, kek: &SecretKey, rng: &mut dyn Rng) -> Result<()> {
        let _lock = self.lock()?;
        let mut salt = [0u8; WRAP_SALT_LEN];
        rng.fill_bytes(&mut salt)?;
        let (key, nonce) = derive_labeled_aead(kek, &salt, CHECKED_LABEL)?;
        let mut out = salt.to_vec();
        out.extend(aead_seal(&key, &nonce, &salt, &at.to_be_bytes())?);
        atomic_write_private(&self.dir, CHECKED_FILE, CHECKED_TMP, &out)
    }

    /// When `kek`, brought from elsewhere, last opened the copies here.
    fn root_key_checked(&self, kek: &SecretKey) -> Option<i64> {
        let bytes = read_private_up_to(&self.dir.join(CHECKED_FILE), 256).ok()?;
        let (salt, sealed) = bytes.split_first_chunk::<WRAP_SALT_LEN>()?;
        let (key, nonce) = derive_labeled_aead(kek, salt, CHECKED_LABEL).ok()?;
        let at = aead_open(&key, &nonce, salt, sealed).ok()?;
        Some(i64::from_be_bytes(at.try_into().ok()?))
    }

    /// Makes `wanted` the only copy of its dataset here. Returns what its file holds, read back from the disk.
    fn replace(
        &self,
        noted: &str,
        wanted: &KeyCopy,
        kek: &SecretKey,
        rng: &mut dyn Rng,
    ) -> Result<KeyStoreFingerprint> {
        self.require(noted)?;
        let _lock = self.lock()?;
        self.require(noted)?;
        let dataset = wanted.fingerprint.dataset;
        let mut others = Vec::new();
        let mut good = None;
        for path in self.files_of(dataset)? {
            match Self::open_file(&path, dataset, kek) {
                Ok(copy) if good.is_none() && copy.same_as(wanted) => {
                    good = Some(copy.fingerprint);
                }
                Ok(copy) => {
                    wanted.fingerprint.covers(&copy.fingerprint).map_err(|e| {
                        Error::new(
                            ErrorKind::InvalidArgument,
                            format!(
                                "the key copy in {} is newer than the keys in use, so it was not replaced: {}",
                                self.dir.display(),
                                e.message()
                            ),
                        )
                    })?;
                    others.push(path);
                }
                // A newer version made it.
                Err(e) if e.kind() == ErrorKind::UnsupportedFormat => return Err(e),
                Err(e) => {
                    tracing::warn!(file = %path.display(), error = %e, "a key copy cannot be read; it is replaced");
                    others.push(path);
                }
            }
        }
        let good = match good {
            Some(good) => good,
            None => self.write_new(wanted, kek, rng)?,
        };
        for path in &others {
            fs::remove_file(path)?;
            reach(Step::Removed)?;
        }
        // Also without any: an earlier attempt may have removed them and then failed here.
        sync_dir(&self.dir)?;
        Ok(good)
    }

    fn write_new(
        &self,
        wanted: &KeyCopy,
        kek: &SecretKey,
        rng: &mut dyn Rng,
    ) -> Result<KeyStoreFingerprint> {
        let mut tail = [0u8; 8];
        rng.fill_bytes(&mut tail)?;
        let KeyStoreFingerprint { dataset, epoch, .. } = &wanted.fingerprint;
        let name = format!(
            "{dataset}-{:020}-{}{COPY_SUFFIX}",
            u64::from_be_bytes(epoch.to_be_bytes()),
            hex(&tail)
        );
        let path = self.dir.join(name);
        let mut file = create_private(&path)?;
        let sealed = wanted.seal(kek, rng)?;
        let written = write_and_prove(&mut file, &sealed, &self.dir, || {
            let read = Self::open_file(&path, *dataset, kek)?;
            if read.same_as(wanted) {
                Ok(read.fingerprint)
            } else {
                Err(corrupt("the disk gave back another key copy than it got"))
            }
        });
        match written {
            Ok(read) => Ok(read),
            #[cfg(test)]
            Err(e) if fault::is_crash(&e) => Err(e),
            Err(e) => {
                // The older copy stays the only one.
                let removed = fs::remove_file(&path).map_err(Error::from);
                if let Err(why) = removed.and_then(|()| sync_dir(&self.dir)) {
                    tracing::warn!(error = %why, "the unfinished key copy could not be removed");
                }
                Err(e)
            }
        }
    }
}

fn write_and_prove<T>(
    file: &mut File,
    sealed: &[u8],
    dir: &Path,
    prove: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let half = sealed.len() / 2;
    file.write_all(&sealed[..half])?;
    reach(Step::Written)?;
    file.write_all(&sealed[half..])?;
    file.sync_all()?;
    sync_dir(dir)?;
    reach(Step::Synced)?;
    let proven = prove()?;
    reach(Step::Proven)?;
    Ok(proven)
}

/// Has the next read of a file come from its disk. Where this is not possible, that read is still one of
/// what was written.
fn drop_from_memory(path: &Path) {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Advice, Mode, OFlags, fadvise, open};
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let dropped = open(path, flags, Mode::empty())
            .and_then(|file| fadvise(&file, 0, None, Advice::DontNeed));
        if let Err(e) = dropped {
            tracing::debug!(file = %path.display(), error = %e, "cannot drop the key copy from memory");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
}

/// The key copies of one dataset, as the server makes them.
#[derive(Debug, Clone)]
pub struct KeyCopies {
    holder: Arc<LocalSealedKeyHolder>,
    root_domain: DomainId,
    plan: Plan,
}

#[derive(Clone)]
enum Plan {
    /// Into the place with this marker, if the directory is fit for it then.
    Into(KeyCopyPlace, String, Fit),
    /// Each attempt fails for this reason.
    Refused(String),
}

/// Whether a directory may hold key copies. It is asked before each one, because a disk can be mounted or
/// unmounted meanwhile.
pub type Fit = Arc<dyn Fn(&Path) -> Result<()> + Send + Sync>;

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Into(place, ..) => f.debug_tuple("Into").field(place).finish(),
            Self::Refused(why) => f.debug_tuple("Refused").field(why).finish(),
        }
    }
}

/// What is to be done for a dataset.
#[derive(Debug, Clone)]
pub enum KeyCopyPlan {
    /// No place was ever named: there are no copies.
    NoPlace,
    /// An administrator gave up the copies of this dataset.
    GivenUp,
    /// Copies are wanted. They may still fail.
    Copies(KeyCopies),
}

impl KeyCopies {
    /// What `holder` does for `dataset`, with the `place` that the configuration names, if `fit` allows it.
    ///
    /// Only an administrator ends the copies ([`LocalSealedKeyHolder::note_no_key_copies`]). A place
    /// that is no longer named is an error: otherwise a changed line in the configuration would destroy
    /// keys that no copy has.
    ///
    /// # Errors
    ///
    /// Those of reading the note of the holder.
    pub fn plan(
        holder: &Arc<LocalSealedKeyHolder>,
        dataset: DatasetId,
        root_domain: DomainId,
        place: Option<&Path>,
        fit: &Fit,
    ) -> Result<KeyCopyPlan> {
        let note = holder.key_copy_note()?;
        let plan = match (place, note.place, note.without.get(&dataset)) {
            (_, _, Some(NoCopies::GivenUp)) => return Ok(KeyCopyPlan::GivenUp),
            (None, None, _) => return Ok(KeyCopyPlan::NoPlace),
            (None, Some(_), _) => Plan::Refused(
                "the key holder has key copies, but copy_dir is missing in the configuration; put it back, or give the \
                 copies up with `nerofs-server key-copy give-up`"
                    .to_owned(),
            ),
            (Some(dir), None, _) => Plan::Refused(format!(
                "{} is not prepared yet: run `nerofs-server key-copy prepare` once, with the server stopped \
                 (docs/OPERATIONS.md, section 6.2)",
                dir.display()
            )),
            (Some(dir), Some(_), Some(NoCopies::Restored)) => Plan::Refused(format!(
                "the dataset was restored, so the copy in {} may belong to its original: if that is gone, run \
                 `nerofs-server key-copy prepare --take-over` once, with the server stopped \
                 (docs/OPERATIONS.md, section 6.2)",
                dir.display()
            )),
            (Some(dir), Some(marker), None) => {
                Plan::Into(KeyCopyPlace::new(dir), marker, Arc::clone(fit))
            }
        };
        Ok(KeyCopyPlan::Copies(Self {
            holder: Arc::clone(holder),
            root_domain,
            plan,
        }))
    }

    /// Makes sure that the place holds a copy of exactly the key store `contents`, and no other of its
    /// dataset. The copy is always opened from the disk.
    ///
    /// # Errors
    ///
    /// `Unavailable` if the place is not there; `InvalidConfig` if it is not usable at all;
    /// `InvalidArgument` if the copy there is newer; I/O errors. What was there is left then, unless only the
    /// removal of older copies failed.
    pub fn save(&self, contents: &[u8], rng: &mut dyn Rng) -> Result<()> {
        self.prepare(contents)?.write(rng).map(drop)
    }

    /// The first half of [`Self::save`], which does not touch the place.
    ///
    /// # Errors
    ///
    /// `InvalidConfig` if there is no usable place; `Corrupt` if `contents` do not open.
    pub fn prepare(&self, contents: &[u8]) -> Result<PendingKeyCopy> {
        match &self.plan {
            Plan::Refused(why) => Err(Error::new(ErrorKind::InvalidConfig, why.clone())),
            Plan::Into(place, marker, fit) => Ok(PendingKeyCopy {
                place: place.clone(),
                marker: marker.clone(),
                fit: Arc::clone(fit),
                wanted: self.holder.key_copy_of(self.root_domain, contents)?,
                kek: self.holder.kek.clone_secret(),
            }),
        }
    }
}

/// The second half of [`KeyCopies::save`]. It waits for the disk of the place, which may hang for ever, and
/// holds no lock of the key holder or the key store meanwhile.
pub struct PendingKeyCopy {
    place: KeyCopyPlace,
    marker: String,
    fit: Fit,
    wanted: KeyCopy,
    kek: SecretKey,
}

impl fmt::Debug for PendingKeyCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingKeyCopy")
            .field("place", &self.place)
            .field("wanted", &self.wanted)
            .finish_non_exhaustive()
    }
}

impl PendingKeyCopy {
    /// The directory it goes to.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.place.dir
    }

    /// The marker that the place must have.
    #[must_use]
    pub fn marker(&self) -> &str {
        &self.marker
    }

    /// The root key and the sealed copy, for [`Self::from_secret`] in another process. **Whoever has this has
    /// the keys**: it is for a pipe to a process of ours, never for a file.
    ///
    /// # Errors
    ///
    /// Those of sealing.
    pub fn to_secret(&self, rng: &mut dyn Rng) -> Result<Zeroizing<Vec<u8>>> {
        let sealed = self.wanted.seal(&self.kek, rng)?;
        let mut out = Zeroizing::new(Vec::with_capacity(32 + sealed.len()));
        out.extend_from_slice(self.kek.as_bytes());
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// What [`Self::to_secret`] gave, for the place in `dir` with this marker.
    ///
    /// # Errors
    ///
    /// `Corrupt` if it is anything else.
    pub fn from_secret(dir: &Path, marker: String, secret: &[u8], fit: Fit) -> Result<Self> {
        let (kek, sealed) = secret
            .split_first_chunk::<32>()
            .ok_or_else(|| corrupt("the keys to copy are cut off"))?;
        let kek = SecretKey::from_bytes(*kek);
        Ok(Self {
            place: KeyCopyPlace::new(dir),
            marker,
            fit,
            wanted: KeyCopy::open(sealed, &kek)?,
            kek,
        })
    }

    /// Writes the copy. Returns what its file holds, read back from the disk, and when the root key, brought from
    /// elsewhere, last opened the copies there.
    ///
    /// # Errors
    ///
    /// As [`KeyCopies::save`].
    pub fn write(&self, rng: &mut dyn Rng) -> Result<(KeyStoreFingerprint, Option<i64>)> {
        (self.fit)(&self.place.dir)?;
        let saved = self
            .place
            .replace(&self.marker, &self.wanted, &self.kek, rng)?;
        Ok((saved, self.place.root_key_checked(&self.kek)))
    }
}

#[cfg(not(test))]
#[expect(clippy::unnecessary_wraps, reason = "tests stop here")]
const fn reach(_: Step) -> Result<()> {
    Ok(())
}

#[cfg(test)]
use fault::reach;

/// Ends a replacement at a step, as if the machine had stopped there.
#[cfg(test)]
mod fault {
    use std::cell::Cell;

    use nerofs_core::{Error, ErrorKind, Result};

    use super::Step;

    const CRASH: &str = "injected crash";

    thread_local! {
        static STOP_AT: Cell<Option<Step>> = const { Cell::new(None) };
    }

    pub(super) fn crash_at(step: Step) {
        STOP_AT.set(Some(step));
    }

    pub(super) fn is_crash(e: &Error) -> bool {
        e.message() == CRASH
    }

    pub(super) fn reach(step: Step) -> Result<()> {
        if STOP_AT.get() == Some(step) {
            STOP_AT.set(None);
            return Err(Error::new(ErrorKind::Io, CRASH));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
