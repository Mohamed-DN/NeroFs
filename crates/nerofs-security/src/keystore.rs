// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Flat wrapped key store for encrypted datasets (ADR-0014 D2/D7, WP-2.1a).
//!
//! Stores:
//! - one wrapped dataset key `K_ds` under the current `WEK_n`,
//! - zero or more flat wrapped domain keys `K_d` (each wrapped directly under `WEK_n`, never
//!   under a parent domain key),
//! - permanent erase tombstones `(domain_id, erase_lsn, erased_at_ns)` (R2-01),
//! - every other wrapping epoch whose destruction the holder has not confirmed (WP-2.5d).
//!
//! The file ends with a BLAKE3 MAC over everything before it, under a subkey of `K_ds`. Tombstones and
//! retired epochs are the proof of an erase, so damage or an edit must not turn into a false one.
//!
//! # Erase in two steps (ADR-0014 D7)
//!
//! [`FlatKeyStore::delete_domain_keys`] removes the wrapped `K_d` records and writes tombstones
//! (`KeysDeleted`). [`FlatKeyStore::roll_wek`] then moves every surviving key to a new epoch and has
//! the old epochs destroyed (`Destroyed`). One roll serves every deletion since the previous one.
//!
//! # Crash safety of a roll
//!
//! A wrapping key must never outlive its use unnoticed: whatever it wrapped can still sit in a
//! backup, on flash, or in the leftover temporary file of an interrupted commit. A roll therefore
//!
//! 1. commits the epoch it is about to create as *interrupted*, then creates it;
//! 2. commits the rewrapped store, in which the new epoch is current and the old one is *retired*;
//! 3. asks the holder to destroy every retired epoch, and forgets an epoch only on confirmation.
//!
//! After a crash or an error at any point, [`FlatKeyStore::destroy_retired_weks`] or the next roll
//! finishes the job. No step destroys an epoch that a committed store may still need.
//!
//! The epoch of a roll cut short by a crash is a special case. This store does not use it, but the same
//! file can be a *copy* taken during a roll that then succeeded, and there it is the epoch in use. The
//! two look alike, so such an epoch is destroyed only by [`FlatKeyStore::destroy_interrupted_weks`].
//! Until then no erase it could affect is reported as destroyed.
//!
//! "Committed" means durable. A rename that is visible can still be undone by a power loss when its
//! directory sync failed or was never reached, and an opened store cannot tell. Epochs are therefore
//! destroyed only after this instance has written the store again, in full, without an error.
//! [`FlatKeyStore::open`] does the same before it returns, so that nothing an opened store says, a
//! tombstone for example, can be undone later.
//!
//! # Failed commits
//!
//! When a commit reports an error, the file may already have been replaced. The in-memory store
//! then refuses every change and never destroys a key; drop it and open the store again.
//!
//! # One owner
//!
//! An open store holds an exclusive lock on its directory. A second writer with older contents would
//! bring back a wrapping epoch that is already destroyed, and lose every key.
//!
//! # Limits
//!
//! - A roll makes every earlier copy of the store useless. Until the new file is backed up, it is the
//!   only way to the dataset.
//! - An old copy is recognised only while the holder still has the epoch after its current one. Two
//!   equal copies used side by side with one key holder are not recognised at all: the first roll of
//!   one takes the key of the other. Give a cloned dataset its own key holder.
//! - An old copy of the file carries a valid MAC. The MAC detects changes, not replacement.
//! - With a holder that cannot confirm destruction, one retired epoch stays recorded per roll.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};

use nerofs_core::crypto::{
    DatasetKey, DomainKey, DomainTombstone, KeyRecordHeader, KeyRecordKind, KeyStoreRecord,
    SecretKey, ct_eq, decode_key_record, derive_dataset_subkeys, encode_key_record, keyed_tag,
};
use nerofs_core::format::{Access, FormatStamp, FormatSupport};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch, Lsn, WekEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};
use zeroize::Zeroize;

pub use nerofs_core::crypto::DomainKeyStatus;

use crate::keyholder::local_file::{
    MAX_KEY_FILE_BYTES, atomic_write_private, check_private_dir, lock_private_dir,
    read_regular_private, sync_dir,
};
use crate::keyholder::{DestroyReceipt, KeyHolder};

const STORE_FILE: &str = "keystore.nfks";
const STORE_TMP: &str = "keystore.nfks.tmp";
const LOCK_FILE: &str = "keystore.lock";
const SNAPSHOT_MAGIC: [u8; 4] = *b"NFKB";
/// Version 2 added the MAC and the retired and interrupted epochs (WP-2.5d). Version 1 was never used
/// outside tests and is refused.
const SNAPSHOT_VERSION: u16 = 2;
const MAC_LEN: usize = 32;

const SNAPSHOT_STAMP_SUPPORT: FormatSupport = FormatSupport {
    min_version: SNAPSHOT_VERSION,
    max_version: SNAPSHOT_VERSION,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// Maximum number of live erase domains per dataset (`T-O1`, `Q2-08`).
pub const MAX_LIVE_DOMAINS: usize = 4096;

/// Most interrupted rolls a store records before it refuses another one, if its key holder can confirm
/// destruction (with another holder the number could never go down). Every failed roll records one
/// epoch, and only [`FlatKeyStore::destroy_interrupted_weks`] or a later roll forgets it.
pub const MAX_INTERRUPTED_ROLLS: usize = 64;
/// Largest store file, equal to what [`FlatKeyStore::open`] is able to read.
const MAX_STORE_BYTES: usize = MAX_KEY_FILE_BYTES as usize;
/// Part of [`MAX_STORE_BYTES`] that new domains leave free, so that a store full of tombstones can
/// still delete keys and roll.
const RESERVED_STORE_BYTES: usize = 1024 * 1024;

/// What the holder answered for one retired wrapping epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredWekOutcome {
    /// The epoch the holder was asked to destroy.
    pub epoch: WekEpoch,
    /// Its answer.
    pub receipt: DestroyReceipt,
}

/// Result of a [`FlatKeyStore::roll_wek`] operation.
///
/// The roll itself is committed. Whether anything is *destroyed* is a separate answer.
#[derive(Debug)]
pub struct RollOutcome {
    /// Wrapping epoch that was current before the roll (`WEK_n`).
    pub old_epoch: WekEpoch,
    /// Newly active wrapping epoch (`WEK_{n+1}`).
    pub new_epoch: WekEpoch,
    /// Number of surviving keys rewrapped (`1` for `K_ds` + surviving domains).
    pub rewrapped_keys: usize,
    /// Domains tombstoned by [`FlatKeyStore::roll_wek_and_erase_domains`]; empty for a plain roll.
    pub erased_domains: Vec<DomainId>,
    /// The holder's answer for every retired epoch, or the first error while destroying them. After
    /// an error, continue with [`FlatKeyStore::destroy_retired_weks`]; do not roll again.
    pub destruction: Result<Vec<RetiredWekOutcome>>,
    /// Whether no epoch before [`Self::new_epoch`] is outstanding any more. Only this, and not a
    /// single receipt, supports the claim [`DomainKeyStatus::Destroyed`].
    pub all_destroyed: bool,
}

/// Flat key store holding wrapped keys and tombstones for one dataset.
///
/// Not `Clone`: two instances over one file could overwrite each other.
#[derive(Debug)]
pub struct FlatKeyStore {
    state: StoreState,
    /// `None` for a decoded copy, which can only be read.
    access: Option<StoreAccess>,
    /// What a failed commit tried to write. The file may hold it or [`Self::state`]; no change is
    /// allowed until [`Self::reopen`].
    unknown_commit: Option<StoreState>,
}

/// The contents of the store file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoreState {
    dataset_id: DatasetId,
    current_epoch: WekEpoch,
    dataset_key: KeyStoreRecord,
    domains: BTreeMap<DomainId, KeyStoreRecord>,
    tombstones: BTreeMap<DomainId, KeyStoreRecord>,
    /// Epochs before `current_epoch` whose destruction is not confirmed.
    retired: BTreeSet<WekEpoch>,
    /// Epochs of rolls whose outcome is not known (see the module documentation).
    interrupted: BTreeSet<WekEpoch>,
}

/// What it takes to change a store: its locked directory and the key of its MAC.
#[derive(Debug)]
struct StoreAccess {
    dir: LockedDir,
    mac_key: SecretKey,
}

fn store_mac(mac_key: &SecretKey, contents: &[u8]) -> [u8; MAC_LEN] {
    *keyed_tag(mac_key, contents).as_bytes()
}

impl StoreState {
    fn encode(&self, mac_key: &SecretKey) -> Result<Vec<u8>> {
        let total_records = 1
            + self.domains.len()
            + self.tombstones.len()
            + self.retired.len()
            + self.interrupted.len();
        let count = u32::try_from(total_records)
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "too many key-store records"))?;
        let mut out =
            Vec::with_capacity(4 + FormatStamp::ENCODED_LEN + 16 + 8 + 4 + total_records * 128);
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.extend_from_slice(&FormatStamp::current(SNAPSHOT_STAMP_SUPPORT).encode());
        out.extend_from_slice(&self.dataset_id.to_bytes());
        out.extend_from_slice(&self.current_epoch.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        let ds = self.dataset_id;
        let retired = self.retired.iter();
        let interrupted = self.interrupted.iter();
        let epochs: Vec<KeyStoreRecord> = retired
            .map(|&epoch| KeyStoreRecord::retired_wek(ds, epoch))
            .chain(interrupted.map(|&epoch| KeyStoreRecord::interrupted_wek(ds, epoch)))
            .collect();
        for rec in std::iter::once(&self.dataset_key)
            .chain(self.domains.values())
            .chain(self.tombstones.values())
            .chain(&epochs)
        {
            let enc = encode_key_record(rec)?;
            let len = u32::try_from(enc.len())
                .map_err(|_| Error::new(ErrorKind::InvalidArgument, "record length overflow"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&enc);
        }
        let mac = store_mac(mac_key, &out);
        out.extend_from_slice(&mac);
        Ok(out)
    }
}

/// The directory of an open store, locked until this value is dropped.
#[derive(Debug)]
struct LockedDir {
    path: PathBuf,
    lock: File,
}

impl LockedDir {
    fn acquire(path: PathBuf) -> Result<Self> {
        check_private_dir(&path)?;
        let lock = lock_private_dir(&path, LOCK_FILE)?;
        Ok(Self { path, lock })
    }

    /// Checks that the path still leads to the directory that this value has locked.
    fn check_same(&self) -> Result<()> {
        check_private_dir(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let id = |m: std::fs::Metadata| (m.dev(), m.ino());
            let there = std::fs::symlink_metadata(self.path.join(LOCK_FILE))?;
            if id(there) != id(self.lock.metadata()?) {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "the key store directory was replaced while it was open",
                ));
            }
        }
        Ok(())
    }
}

impl FlatKeyStore {
    /// Initializes a brand-new encrypted dataset key store with `WEK_1` and wrapped `K_ds`.
    ///
    /// A crash or an unclear holder error inside this call can leave `WEK_1` in the holder without a
    /// store. Later calls for the same dataset id then fail with [`ErrorKind::AlreadyExists`]; use a new dataset id.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::PermissionDenied`] if `dir` is not private,
    /// [`ErrorKind::AlreadyExists`] if it already holds a key store, [`ErrorKind::Unavailable`] if
    /// another instance has it open, or key-holder/I/O errors.
    pub fn init(
        dataset_id: DatasetId,
        holder: &dyn KeyHolder,
        dir: impl Into<PathBuf>,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        let dir = LockedDir::acquire(dir.into())?;
        // Replacing an existing store would lose every key of its dataset.
        match std::fs::symlink_metadata(dir.path.join(STORE_FILE)) {
            Ok(_) => {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "the directory already holds a key store",
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::from(e)),
        }
        let epoch = WekEpoch::INITIAL;
        holder.create_wek(dataset_id, epoch, rng)?;
        let header = KeyRecordHeader {
            kind: KeyRecordKind::DatasetKey,
            dataset_id,
            domain_id: DomainId::ZERO,
            wek_epoch: epoch,
            key_epoch: KeyEpoch::INITIAL,
        };
        let (wrapped, mac_key) = DatasetKey::random(rng)
            .and_then(|k_ds| {
                let wrapped = wrap_verified(holder, rng, &header, k_ds.secret())?;
                Ok((wrapped, derive_dataset_subkeys(&k_ds, dataset_id)?.keystore))
            })
            .inspect_err(|_| {
                let _ = holder.destroy_wek(dataset_id, epoch);
            })?;
        let state = StoreState {
            dataset_id,
            current_epoch: epoch,
            dataset_key: KeyStoreRecord::dataset_key(dataset_id, epoch, wrapped),
            domains: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            retired: BTreeSet::new(),
            interrupted: BTreeSet::new(),
        };
        let mut store = Self {
            state,
            access: Some(StoreAccess { dir, mac_key }),
            unknown_commit: None,
        };
        if let Err(e) = store.commit(store.state.clone()) {
            // No data exists yet. Take the file away before its key, so that no unusable store stays.
            if store
                .access
                .as_ref()
                .is_some_and(|a| remove_store(&a.dir.path))
            {
                let _ = holder.destroy_wek(dataset_id, epoch);
            }
            return Err(e);
        }
        Ok(store)
    }

    /// Loads an existing key store from a private directory, checks its MAC with the dataset key that
    /// `holder` unwraps, and makes what it read durable.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Corrupt`] on bad framing, a wrong MAC or mismatched dataset ids, the
    /// holder's error if it cannot unwrap the dataset key, and
    /// [`ErrorKind::Unavailable`] if another instance has the store open. Also fails when the store
    /// cannot be written: its contents might then still be undone by a power loss.
    pub fn open(
        dataset_id: DatasetId,
        dir: impl Into<PathBuf>,
        holder: &dyn KeyHolder,
    ) -> Result<Self> {
        let dir = LockedDir::acquire(dir.into())?;
        let (state, mac_key) = Self::read(dataset_id, &dir, holder)?;
        let mut store = Self {
            state: state.clone(),
            access: Some(StoreAccess { dir, mac_key }),
            unknown_commit: None,
        };
        store.commit(state)?;
        Ok(store)
    }

    /// Reads the file again after a failed commit, without giving up the lock. Afterwards the store
    /// accepts changes again.
    ///
    /// The file must hold what this instance last wrote or tried to write. An older copy that somebody
    /// put back would bring erased keys to life.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Corrupt`] if the directory or the contents were replaced; otherwise as
    /// [`Self::open`]. The store then stays as it was; try again.
    pub fn reopen(&mut self, holder: &dyn KeyHolder) -> Result<()> {
        let dir = &self.access()?.dir;
        dir.check_same()?;
        let (found, _) = Self::read(self.state.dataset_id, dir, holder)?;
        if found != self.state && self.unknown_commit.as_ref() != Some(&found) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "the key store file was replaced while it was open",
            ));
        }
        self.commit(found)
    }

    /// Whether a failed commit makes this store refuse changes until [`Self::reopen`].
    #[must_use]
    pub const fn needs_reopen(&self) -> bool {
        self.unknown_commit.is_some()
    }

    /// Reads and authenticates the store in `dir`; returns it with the key of its MAC.
    fn read(
        dataset_id: DatasetId,
        dir: &LockedDir,
        holder: &dyn KeyHolder,
    ) -> Result<(StoreState, SecretKey)> {
        let bytes = read_regular_private(&dir.path.join(STORE_FILE))?;
        Self::authenticate(dataset_id, &bytes, holder)
    }

    /// Decodes the contents of a store file and checks its MAC; returns it with the key of the MAC.
    fn authenticate(
        dataset_id: DatasetId,
        bytes: &[u8],
        holder: &dyn KeyHolder,
    ) -> Result<(StoreState, SecretKey)> {
        let store = Self::decode_snapshot(bytes)?;
        if store.state.dataset_id != dataset_id {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "key store dataset_id mismatch",
            ));
        }
        let k_ds = store.unwrap_dataset_key(holder)?;
        let mac_key = derive_dataset_subkeys(&k_ds, dataset_id)?.keystore;
        let (contents, mac) = bytes.split_at(bytes.len() - MAC_LEN);
        if !ct_eq(&store_mac(&mac_key, contents), mac) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "key store failed authentication",
            ));
        }
        Ok((store.state, mac_key))
    }

    /// As [`Self::decode_snapshot`], with the MAC, and with the key of every live domain unwrapped.
    pub(crate) fn prove_snapshot(
        dataset_id: DatasetId,
        bytes: &[u8],
        holder: &dyn KeyHolder,
    ) -> Result<Self> {
        let (state, _) = Self::authenticate(dataset_id, bytes, holder)?;
        let store = Self {
            state,
            access: None,
            unknown_commit: None,
        };
        for domain in store.state.domains.keys() {
            drop(store.unwrap_domain_key(*domain, holder)?);
        }
        Ok(store)
    }

    /// Writes the contents of a store file into `dir`, which must be private and hold none.
    pub(crate) fn write_snapshot(dir: &Path, bytes: &[u8]) -> Result<()> {
        let dir = LockedDir::acquire(dir.to_owned())?;
        match std::fs::symlink_metadata(dir.path.join(STORE_FILE)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::from(e)),
            Ok(_) => {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "the directory already holds a key store",
                ));
            }
        }
        atomic_write_private(&dir.path, STORE_FILE, STORE_TMP, bytes)
    }

    /// Dataset id owning this store.
    #[must_use]
    pub const fn dataset_id(&self) -> DatasetId {
        self.state.dataset_id
    }

    /// Active wrapping epoch `WEK_n`.
    #[must_use]
    pub const fn current_epoch(&self) -> WekEpoch {
        self.state.current_epoch
    }

    /// Returns whether `domain_id` has a live wrapped key.
    #[must_use]
    pub fn has_live_domain(&self, domain_id: DomainId) -> bool {
        self.state.domains.contains_key(&domain_id)
    }

    /// Returns whether `domain_id` has been permanently tombstoned.
    #[must_use]
    pub fn is_tombstoned(&self, domain_id: DomainId) -> bool {
        self.state.tombstones.contains_key(&domain_id)
    }

    /// Epochs of rolls whose outcome this store does not know; see
    /// [`Self::destroy_interrupted_weks`].
    #[must_use]
    pub const fn interrupted_epochs(&self) -> &BTreeSet<WekEpoch> {
        &self.state.interrupted
    }

    /// Wrapping epochs before the current one whose destruction is not confirmed.
    #[must_use]
    pub const fn retired_epochs(&self) -> &BTreeSet<WekEpoch> {
        &self.state.retired
    }

    /// How far the erase of `domain_id` has provably come, from what this store records.
    ///
    /// Never optimistic: any outstanding epoch before the current one keeps the answer at
    /// [`DomainKeyStatus::KeysDeleted`]. A holder that cannot confirm destruction therefore never
    /// leads to [`DomainKeyStatus::Destroyed`]. An outstanding epoch after the current one belongs to
    /// an interrupted roll that began after the deletion, so it never wrapped the erased key.
    #[must_use]
    pub fn domain_key_status(&self, domain_id: DomainId) -> DomainKeyStatus {
        if self.state.domains.contains_key(&domain_id) {
            return DomainKeyStatus::Live;
        }
        match self.state.tombstones.get(&domain_id) {
            None => DomainKeyStatus::Unknown,
            Some(t)
                if t.header.wek_epoch < self.state.current_epoch
                    && !self.has_outstanding_epoch() =>
            {
                DomainKeyStatus::Destroyed
            }
            Some(_) => DomainKeyStatus::KeysDeleted,
        }
    }

    /// The wrapping epoch that was current when the key of `domain_id` was deleted.
    ///
    /// If it is lower than [`Self::current_epoch`], a roll has already served that deletion.
    #[must_use]
    pub fn deletion_epoch(&self, domain_id: DomainId) -> Option<WekEpoch> {
        self.state
            .tombstones
            .get(&domain_id)
            .map(|t| t.header.wek_epoch)
    }

    /// Every live domain with its key epoch, in ascending order.
    #[must_use]
    pub fn live_domains(&self) -> Vec<(DomainId, KeyEpoch)> {
        let live = self.state.domains.iter();
        live.map(|(&id, rec)| (id, rec.header.key_epoch)).collect()
    }

    /// Every erased domain, in ascending order.
    #[must_use]
    pub fn tombstones(&self) -> Vec<DomainTombstone> {
        let erased = self.state.tombstones.iter();
        erased
            .map(|(&domain, rec)| DomainTombstone {
                domain,
                erase_lsn: rec.erase_lsn,
                erased_at_ns: rec.erased_at_ns,
                wek_epoch: rec.header.wek_epoch,
            })
            .collect()
    }

    /// Whether an epoch before the current one is not confirmed destroyed.
    pub(crate) fn has_outstanding_epoch(&self) -> bool {
        !self.state.retired.is_empty() || self.passed_interrupted().next().is_some()
    }

    /// Interrupted epochs that a later roll has passed.
    fn passed_interrupted(&self) -> impl Iterator<Item = WekEpoch> + '_ {
        let current = self.state.current_epoch;
        self.state.interrupted.range(..current).copied()
    }

    /// Creates a new flat erase domain wrapped under the current `WEK_n`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyExists`] if `domain_id` already exists or is tombstoned, and
    /// [`ErrorKind::InvalidArgument`] for the zero id or above [`MAX_LIVE_DOMAINS`].
    pub fn create_domain(
        &mut self,
        domain_id: DomainId,
        holder: &dyn KeyHolder,
        rng: &mut dyn Rng,
    ) -> Result<KeyEpoch> {
        self.check_usable()?;
        if domain_id == DomainId::ZERO {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "DomainId::ZERO is reserved for dataset-level records",
            ));
        }
        if self.state.domains.contains_key(&domain_id)
            || self.state.tombstones.contains_key(&domain_id)
        {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("domain {domain_id} already exists or is tombstoned"),
            ));
        }
        if self.state.domains.len() >= MAX_LIVE_DOMAINS {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!("a dataset holds at most {MAX_LIVE_DOMAINS} erase domains (T-O1)"),
            ));
        }
        // A wrong server or mount could create the missing key on first use and accept the new domain
        // key; the domain would then be lost with it.
        let _proof = self.unwrap_dataset_key(holder)?;
        let k_d = DomainKey::random(rng)?;
        let key_epoch = KeyEpoch::INITIAL;
        let header = KeyRecordHeader {
            kind: KeyRecordKind::DomainKey,
            dataset_id: self.state.dataset_id,
            domain_id,
            wek_epoch: self.state.current_epoch,
            key_epoch,
        };
        let wrapped = wrap_verified(holder, rng, &header, k_d.secret())?;
        let rec = KeyStoreRecord::domain_key(
            self.state.dataset_id,
            domain_id,
            self.state.current_epoch,
            key_epoch,
            wrapped,
        );
        let mut next = self.state.clone();
        next.domains.insert(domain_id, rec);
        self.commit_within(next, MAX_STORE_BYTES - RESERVED_STORE_BYTES)?;
        Ok(key_epoch)
    }

    /// Unwraps the dataset key `K_ds` using `holder`.
    ///
    /// # Errors
    ///
    /// Returns key-holder errors or [`ErrorKind::Corrupt`] if unwrapped length is not 32 bytes.
    pub fn unwrap_dataset_key(&self, holder: &dyn KeyHolder) -> Result<DatasetKey> {
        let mut raw = holder.unwrap(
            self.state.dataset_id,
            self.state.dataset_key.header.wek_epoch,
            &self.state.dataset_key.header.aad_bytes(),
            &self.state.dataset_key.wrapped_key,
        )?;
        let key = secret_from_vec(&mut raw)?;
        Ok(DatasetKey::from_secret(key))
    }

    /// Unwraps a live erase-domain key `K_d` using `holder`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the domain is absent or erased.
    pub fn unwrap_domain_key(
        &self,
        domain_id: DomainId,
        holder: &dyn KeyHolder,
    ) -> Result<DomainKey> {
        if self.state.tombstones.contains_key(&domain_id) {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("domain {domain_id} was erased"),
            ));
        }
        let rec = self.state.domains.get(&domain_id).ok_or_else(|| {
            Error::new(ErrorKind::NotFound, format!("domain {domain_id} not found"))
        })?;
        let mut raw = holder.unwrap(
            self.state.dataset_id,
            rec.header.wek_epoch,
            &rec.header.aad_bytes(),
            &rec.wrapped_key,
        )?;
        let key = secret_from_vec(&mut raw)?;
        Ok(DomainKey::from_secret(key))
    }

    /// Removes the wrapped keys of `erased` and records their tombstones, durably (`KeysDeleted`).
    ///
    /// Returns the domains this call tombstoned. Already tombstoned domains are skipped, so a
    /// repeated call after a crash is harmless and keeps the original erase LSN and time.
    ///
    /// The caller must hold no journal record of these domains that recovery would still decode.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotFound`] if a domain has neither a key nor a tombstone here: this store then
    /// does not belong to the metadata that names the domain, and nothing is changed.
    pub fn delete_domain_keys(
        &mut self,
        erased: &[DomainId],
        erase_lsn: Lsn,
        erased_at_ns: u64,
    ) -> Result<Vec<DomainId>> {
        self.check_usable()?;
        let mut next = self.state.clone();
        let mut deleted = Vec::new();
        for &domain_id in erased {
            if next.tombstones.contains_key(&domain_id) {
                continue;
            }
            if next.domains.remove(&domain_id).is_none() {
                return Err(Error::new(
                    ErrorKind::NotFound,
                    format!("key store has never held domain {domain_id}"),
                ));
            }
            next.tombstones.insert(
                domain_id,
                KeyStoreRecord::tombstone(
                    self.state.dataset_id,
                    domain_id,
                    self.state.current_epoch,
                    erase_lsn,
                    erased_at_ns,
                ),
            );
            deleted.push(domain_id);
        }
        if !deleted.is_empty() {
            self.commit(next)?;
        }
        Ok(deleted)
    }

    /// Rolls `WEK_n` to a new epoch: rewraps `K_ds` and every live `K_d`, commits the new store
    /// durably, and only then has every retired epoch destroyed (ADR-0014 D7).
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::Corrupt`] if the holder has a newer epoch that this store does not know: the
    ///   store is then probably an old copy, and rolling it could bring erased domains back.
    /// - [`ErrorKind::NotPermitted`] after [`MAX_INTERRUPTED_ROLLS`]: trying again is useless until
    ///   [`Self::destroy_interrupted_weks`] was called.
    /// - Any other error means that the roll did not take effect, or that its commit is in doubt and
    ///   the store must be reopened. A failure to destroy old epochs is not an error here; see
    ///   [`RollOutcome::destruction`].
    pub fn roll_wek(&mut self, holder: &dyn KeyHolder, rng: &mut dyn Rng) -> Result<RollOutcome> {
        let (old_epoch, new_epoch) = self.replace_wek(holder, rng)?;
        // The roll stands whatever happens here, so a failure is part of the outcome.
        let destruction = self.destroy_retired_weks(holder);
        Ok(RollOutcome {
            old_epoch,
            new_epoch,
            rewrapped_keys: 1 + self.state.domains.len(),
            erased_domains: Vec::new(),
            all_destroyed: !self.has_outstanding_epoch(),
            destruction,
        })
    }

    /// Whether [`MAX_INTERRUPTED_ROLLS`] is reached, so that a roll is refused until
    /// [`Self::destroy_interrupted_weks`] was called.
    #[must_use]
    pub fn refuses_rolls(&self, holder: &dyn KeyHolder) -> bool {
        // Without a holder that confirms, no call could ever bring the number down again.
        holder.capabilities().can_confirm_destroy
            && self.state.interrupted.len() >= MAX_INTERRUPTED_ROLLS
    }

    /// The first half of [`Self::roll_wek`]: every key moves to a new epoch, and the old one is retired
    /// but not destroyed. Returns the old and the new epoch.
    ///
    /// Until [`Self::destroy_retired_weks`], older copies of this store still work, so this is the time
    /// to save a new one ([`Self::encode_snapshot`]).
    ///
    /// # Errors
    ///
    /// As [`Self::roll_wek`].
    pub fn replace_wek(
        &mut self,
        holder: &dyn KeyHolder,
        rng: &mut dyn Rng,
    ) -> Result<(WekEpoch, WekEpoch)> {
        self.check_usable()?;
        if self.refuses_rolls(holder) {
            return Err(Error::new(
                ErrorKind::NotPermitted,
                format!(
                    "{MAX_INTERRUPTED_ROLLS} key rolls were interrupted; confirm that this key store \
                     is the one in use before rolling again"
                ),
            ));
        }
        let old_epoch = self.state.current_epoch;

        // 1. Unwrap everything that survives, before creating or changing anything.
        let k_ds = self.unwrap_dataset_key(holder)?;
        let mut survivors = Vec::with_capacity(self.state.domains.len());
        for (dom_id, rec) in &self.state.domains {
            let k_d = self.unwrap_domain_key(*dom_id, holder)?;
            survivors.push((*dom_id, rec.header.key_epoch, k_d));
        }

        // 2. Record the new epoch before it exists, then create it.
        let newest = self
            .state
            .interrupted
            .last()
            .map_or(old_epoch, |&last| last.max(old_epoch));
        let new_epoch = newest
            .checked_next()
            .ok_or_else(|| Error::new(ErrorKind::InvalidArgument, "WEK epoch space exhausted"))?;
        if holder.wek_exists(self.state.dataset_id, new_epoch)? {
            return Err(Error::new(
                ErrorKind::Corrupt,
                format!(
                    "the key holder has WEK epoch {new_epoch}, which this key store does not know; \
                     the key store is probably an old copy: open the newest one"
                ),
            ));
        }
        let mut intent = self.state.clone();
        intent.interrupted.insert(new_epoch);
        self.commit(intent)?;
        holder
            .create_wek(self.state.dataset_id, new_epoch, rng)
            .inspect_err(|e| {
                // The key may exist although the request failed. `AlreadyExists` is the exception:
                // somebody else created it.
                if e.kind() != ErrorKind::AlreadyExists {
                    let _ = holder.destroy_wek(self.state.dataset_id, new_epoch);
                }
            })?;

        // 3. Rewrap under the new epoch. Until the next commit nothing can depend on it, so a failure
        // here may destroy it at once. A failed commit may not.
        let mut next = self
            .rewrap(holder, rng, new_epoch, &k_ds, survivors)
            .inspect_err(|_| {
                let _ = holder.destroy_wek(self.state.dataset_id, new_epoch);
            })?;

        // 4. Commit: the new epoch becomes current and the old one retired, in one step.
        next.current_epoch = new_epoch;
        next.interrupted.remove(&new_epoch);
        next.retired.insert(old_epoch);
        // Only after this may the old epoch go, with any left over from earlier interrupted rolls.
        self.commit(next)?;
        Ok((old_epoch, new_epoch))
    }

    /// The state with every key wrapped under `new_epoch`.
    fn rewrap(
        &self,
        holder: &dyn KeyHolder,
        rng: &mut dyn Rng,
        new_epoch: WekEpoch,
        k_ds: &DatasetKey,
        survivors: Vec<(DomainId, KeyEpoch, DomainKey)>,
    ) -> Result<StoreState> {
        let mut next = self.state.clone();
        let ds_header = KeyRecordHeader {
            kind: KeyRecordKind::DatasetKey,
            dataset_id: self.state.dataset_id,
            domain_id: DomainId::ZERO,
            wek_epoch: new_epoch,
            key_epoch: KeyEpoch::INITIAL,
        };
        let ds_wrapped = wrap_verified(holder, rng, &ds_header, k_ds.secret())?;
        next.dataset_key =
            KeyStoreRecord::dataset_key(self.state.dataset_id, new_epoch, ds_wrapped);
        for (dom_id, key_epoch, k_d) in survivors {
            let header = KeyRecordHeader {
                kind: KeyRecordKind::DomainKey,
                dataset_id: self.state.dataset_id,
                domain_id: dom_id,
                wek_epoch: new_epoch,
                key_epoch,
            };
            let wrapped = wrap_verified(holder, rng, &header, k_d.secret())?;
            next.domains.insert(
                dom_id,
                KeyStoreRecord::domain_key(
                    self.state.dataset_id,
                    dom_id,
                    new_epoch,
                    key_epoch,
                    wrapped,
                ),
            );
        }
        Ok(next)
    }

    /// Asks the holder to destroy every epoch before the current one and forgets those it confirms.
    ///
    /// Repeatable. Epochs that the holder cannot confirm stay in [`Self::retired_epochs`].
    ///
    /// The epoch of an interrupted roll is left alone while the holder has it. Its number is never used
    /// again, because a delayed request to create it could still arrive. Once a later roll has passed
    /// it, it counts as outstanding; see [`Self::destroy_interrupted_weks`].
    ///
    /// The holder must first unwrap the current `K_ds`. Without that proof, a holder pointed at the
    /// wrong server or mount would answer "absent" for every epoch, and "absent" reads as destroyed.
    ///
    /// # Errors
    ///
    /// The first holder error, after trying every epoch and recording the confirmed ones; or the
    /// commit error.
    pub fn destroy_retired_weks(
        &mut self,
        holder: &dyn KeyHolder,
    ) -> Result<Vec<RetiredWekOutcome>> {
        self.check_usable()?;
        if !self.has_outstanding_epoch() {
            return Ok(Vec::new());
        }
        let _proof = self.unwrap_dataset_key(holder)?;
        // Second guard: never destroy on the strength of a file this call has not made durable.
        self.commit(self.state.clone())?;
        let can_confirm = holder.capabilities().can_confirm_destroy;
        let mut next = self.state.clone();
        let mut outcomes = Vec::with_capacity(self.state.retired.len());
        let mut first_error = None;
        for &epoch in &self.state.retired {
            match holder.destroy_wek(self.state.dataset_id, epoch) {
                Ok(receipt) => {
                    if receipt.confirmed && can_confirm {
                        next.retired.remove(&epoch);
                    }
                    outcomes.push(RetiredWekOutcome { epoch, receipt });
                }
                Err(e) if first_error.is_none() => first_error = Some(e),
                Err(_) => {}
            }
        }
        for epoch in self.passed_interrupted() {
            // Absent means that nobody uses it. Asking for its destruction removes what an attempt that
            // failed half way may have left.
            let exists = holder.wek_exists(self.state.dataset_id, epoch);
            // A holder that cannot confirm says no more than that. The epoch of the store before the
            // last roll stays retired, so nothing is reported as destroyed because of this.
            let absent = matches!(exists, Ok(false)) && !can_confirm;
            let answer = match exists {
                Ok(true) => Ok(DestroyReceipt {
                    confirmed: false,
                    holder_kind: holder.capabilities().kind.to_owned(),
                    detail: "epoch of an interrupted roll; its destruction needs a decision"
                        .to_owned(),
                }),
                Ok(false) => holder.destroy_wek(self.state.dataset_id, epoch),
                Err(e) => Err(e),
            };
            match answer {
                Ok(receipt) => {
                    if absent || (receipt.confirmed && can_confirm) {
                        next.interrupted.remove(&epoch);
                    }
                    outcomes.push(RetiredWekOutcome { epoch, receipt });
                }
                Err(e) if first_error.is_none() => first_error = Some(e),
                Err(_) => {}
            }
        }
        if next.retired != self.state.retired || next.interrupted != self.state.interrupted {
            self.commit(next)?;
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(outcomes),
        }
    }

    /// Destroys the epochs of all interrupted rolls and every retired one.
    ///
    /// The caller thereby states that this store is the one in use and not a copy that was taken during
    /// a roll. With such a copy, this call destroys the wrapping key of the real store.
    ///
    /// The number of the last interrupted roll stays recorded until a later roll has passed it, even
    /// when its key is destroyed: a number is never used twice.
    ///
    /// # Errors
    ///
    /// As [`Self::destroy_retired_weks`].
    pub fn destroy_interrupted_weks(
        &mut self,
        holder: &dyn KeyHolder,
    ) -> Result<Vec<RetiredWekOutcome>> {
        self.check_usable()?;
        let mut next = self.state.clone();
        next.interrupted = self
            .state
            .interrupted
            .range(self.state.current_epoch..)
            .copied()
            .collect();
        next.retired.extend(self.passed_interrupted());
        self.commit(next)?;
        let unpassed = self.destroy_unpassed(holder);
        let retired = self.destroy_retired_weks(holder);
        let mut outcomes = unpassed?;
        outcomes.extend(retired?);
        Ok(outcomes)
    }

    /// Destroys the epochs of interrupted rolls after the current epoch and forgets the confirmed
    /// ones, except the highest number.
    fn destroy_unpassed(&mut self, holder: &dyn KeyHolder) -> Result<Vec<RetiredWekOutcome>> {
        let Some(&newest) = self.state.interrupted.last() else {
            return Ok(Vec::new());
        };
        let _proof = self.unwrap_dataset_key(holder)?;
        let can_confirm = holder.capabilities().can_confirm_destroy;
        let mut next = self.state.clone();
        let mut outcomes = Vec::with_capacity(self.state.interrupted.len());
        let mut first_error = None;
        for &epoch in &self.state.interrupted {
            match holder.destroy_wek(self.state.dataset_id, epoch) {
                Ok(receipt) => {
                    if receipt.confirmed && can_confirm && epoch != newest {
                        next.interrupted.remove(&epoch);
                    }
                    outcomes.push(RetiredWekOutcome { epoch, receipt });
                }
                Err(e) if first_error.is_none() => first_error = Some(e),
                Err(_) => {}
            }
        }
        if next.interrupted != self.state.interrupted {
            self.commit(next)?;
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(outcomes),
        }
    }

    /// Deletes the keys of `erased` and rolls the wrapping epoch at once, for a caller without a
    /// batching window. Equal to [`Self::delete_domain_keys`] followed by [`Self::roll_wek`].
    ///
    /// # Errors
    ///
    /// As the two steps. The deletion stays in force when the roll fails.
    pub fn roll_wek_and_erase_domains(
        &mut self,
        erased: &[DomainId],
        erase_lsn: Lsn,
        erased_at_ns: u64,
        holder: &dyn KeyHolder,
        rng: &mut dyn Rng,
    ) -> Result<RollOutcome> {
        let erased_domains = self.delete_domain_keys(erased, erase_lsn, erased_at_ns)?;
        let mut outcome = self.roll_wek(holder, rng)?;
        outcome.erased_domains = erased_domains;
        Ok(outcome)
    }

    /// Serialises the complete key store, as in its file.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidArgument`] if record encoding fails, and
    /// [`ErrorKind::Unsupported`] for a decoded copy, which has no key for the MAC.
    pub fn encode_snapshot(&self) -> Result<Vec<u8>> {
        self.state.encode(&self.access()?.mac_key)
    }

    /// Decodes the contents of a key store file for inspection.
    ///
    /// The MAC is **not** checked, since that needs the key holder; use [`Self::open`] for a store that
    /// is to be trusted. The result refuses every change and every request to destroy a key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Corrupt`] or [`ErrorKind::UnsupportedFormat`] on invalid input.
    pub fn decode_snapshot(bytes: &[u8]) -> Result<Self> {
        const STAMP_END: usize = 4 + FormatStamp::ENCODED_LEN;
        const HDR: usize = STAMP_END + 16 + 8 + 4;
        if bytes.len() < HDR + MAC_LEN {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "key store snapshot truncated",
            ));
        }
        if bytes[0..4] != SNAPSHOT_MAGIC {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "key store snapshot magic mismatch",
            ));
        }
        let bytes = &bytes[..bytes.len() - MAC_LEN];
        let stamp = FormatStamp::decode(&bytes[4..STAMP_END])?;
        // Opening a store writes it again, so a file that this version may only read is refused too.
        if stamp.check(SNAPSHOT_STAMP_SUPPORT)? != Access::ReadWrite {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                "the key store has a feature that this version cannot write",
            ));
        }
        let mut ds = [0u8; 16];
        ds.copy_from_slice(&bytes[STAMP_END..STAMP_END + 16]);
        let dataset_id = DatasetId::from_bytes(ds);
        let ep_off = STAMP_END + 16;
        let current_epoch = WekEpoch::from_be_bytes([
            bytes[ep_off],
            bytes[ep_off + 1],
            bytes[ep_off + 2],
            bytes[ep_off + 3],
            bytes[ep_off + 4],
            bytes[ep_off + 5],
            bytes[ep_off + 6],
            bytes[ep_off + 7],
        ]);
        let cnt_off = ep_off + 8;
        let count = u32::from_be_bytes([
            bytes[cnt_off],
            bytes[cnt_off + 1],
            bytes[cnt_off + 2],
            bytes[cnt_off + 3],
        ]) as usize;
        let mut pos = HDR;
        let mut dataset_key = None;
        let mut domains = BTreeMap::new();
        let mut tombstones = BTreeMap::new();
        let mut retired = BTreeSet::new();
        let mut interrupted = BTreeSet::new();
        for _ in 0..count {
            if bytes.len().saturating_sub(pos) < 4 {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "key store record length truncated",
                ));
            }
            let len =
                u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                    as usize;
            pos += 4;
            if bytes.len().saturating_sub(pos) < len {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "key store record body truncated",
                ));
            }
            let rec = decode_key_record(&bytes[pos..pos + len])?;
            pos += len;
            if rec.header.dataset_id != dataset_id {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "key store record belongs to another dataset",
                ));
            }
            match rec.header.kind {
                KeyRecordKind::DatasetKey => {
                    if rec.header.wek_epoch != current_epoch {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "DatasetKey wek_epoch does not match snapshot current_epoch",
                        ));
                    }
                    if dataset_key.is_some() {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "duplicate DatasetKey record",
                        ));
                    }
                    dataset_key = Some(rec);
                }
                KeyRecordKind::DomainKey => {
                    if rec.header.wek_epoch != current_epoch {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "DomainKey wek_epoch does not match snapshot current_epoch",
                        ));
                    }
                    let id = rec.header.domain_id;
                    if domains.contains_key(&id) || tombstones.contains_key(&id) {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "duplicate or tombstoned DomainKey record",
                        ));
                    }
                    domains.insert(id, rec);
                }
                KeyRecordKind::Tombstone => {
                    let id = rec.header.domain_id;
                    if tombstones.contains_key(&id) || domains.contains_key(&id) {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "duplicate or live-overlapping Tombstone record",
                        ));
                    }
                    tombstones.insert(id, rec);
                }
                KeyRecordKind::RetiredWek => {
                    let epoch = rec.header.wek_epoch;
                    if epoch >= current_epoch || !retired.insert(epoch) {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "duplicate RetiredWek record or one not before the current epoch",
                        ));
                    }
                }
                KeyRecordKind::InterruptedWek => {
                    let epoch = rec.header.wek_epoch;
                    if epoch == current_epoch || !interrupted.insert(epoch) {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "duplicate InterruptedWek record or one naming the current epoch",
                        ));
                    }
                }
            }
        }
        if pos != bytes.len() {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "trailing bytes in key store snapshot",
            ));
        }
        if !retired.is_disjoint(&interrupted) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "a wrapping epoch is both retired and interrupted",
            ));
        }
        let dataset_key = dataset_key
            .ok_or_else(|| Error::new(ErrorKind::Corrupt, "missing DatasetKey record"))?;
        Ok(Self {
            state: StoreState {
                dataset_id,
                current_epoch,
                dataset_key,
                domains,
                tombstones,
                retired,
                interrupted,
            },
            access: None,
            unknown_commit: None,
        })
    }

    fn access(&self) -> Result<&StoreAccess> {
        self.access.as_ref().ok_or_else(|| {
            Error::new(
                ErrorKind::Unsupported,
                "a decoded copy of a key store can only be read",
            )
        })
    }

    fn check_usable(&self) -> Result<()> {
        self.access()?;
        if self.unknown_commit.is_some() {
            return Err(Error::new(
                ErrorKind::Io,
                "an earlier key store commit failed; reopen the key store",
            ));
        }
        Ok(())
    }

    /// Persists `next` and makes it the in-memory state. On failure the file may hold either
    /// version, so this instance keeps the old state for reading and refuses further changes.
    fn commit(&mut self, next: StoreState) -> Result<()> {
        self.commit_within(next, MAX_STORE_BYTES)
    }

    /// [`Self::commit`], but refuses a store larger than `limit` bytes before anything is written. A
    /// larger file could not be opened again.
    fn commit_within(&mut self, next: StoreState, limit: usize) -> Result<()> {
        let access = self.access()?;
        let bytes = next.encode(&access.mac_key)?;
        if bytes.len() > limit {
            return Err(Error::new(
                ErrorKind::NoSpace,
                format!(
                    "the key store would grow to {} bytes, over {limit}",
                    bytes.len()
                ),
            ));
        }
        match atomic_write_private(&access.dir.path, STORE_FILE, STORE_TMP, &bytes) {
            Ok(()) => {
                self.state = next;
                self.unknown_commit = None;
                Ok(())
            }
            Err(e) => {
                self.unknown_commit = Some(next);
                Err(e)
            }
        }
    }
}

/// Removes the store file of a failed `init`; returns whether it is gone for good.
fn remove_store(dir: &Path) -> bool {
    match std::fs::remove_file(dir.join(STORE_FILE)) {
        Ok(()) => sync_dir(dir).is_ok(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Wraps `key` for `header` and checks that the holder gives it back, before anything depends on the
/// wrapped copy.
fn wrap_verified(
    holder: &dyn KeyHolder,
    rng: &mut dyn Rng,
    header: &KeyRecordHeader,
    key: &SecretKey,
) -> Result<Vec<u8>> {
    let (ds, epoch, aad) = (header.dataset_id, header.wek_epoch, header.aad_bytes());
    let wrapped = holder.wrap(ds, epoch, &aad, key.as_bytes(), rng)?;
    let mut raw = holder.unwrap(ds, epoch, &aad, &wrapped)?;
    if !ct_eq(secret_from_vec(&mut raw)?.as_bytes(), key.as_bytes()) {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "the key holder returned another key than it wrapped",
        ));
    }
    Ok(wrapped)
}

fn secret_from_vec(raw: &mut Vec<u8>) -> Result<SecretKey> {
    if raw.len() != 32 {
        raw.zeroize();
        return Err(Error::new(
            ErrorKind::Corrupt,
            "unwrapped key is not 32 bytes",
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw[..32]);
    raw.zeroize();
    let key = SecretKey::from_bytes(arr);
    arr.zeroize();
    Ok(key)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use super::*;
    use crate::keyholder::local_file::fault;
    use crate::keyholder::{KeyHolderCaps, LocalSealedKeyHolder, MemoryKeyHolder};
    use nerofs_core::rand::SeededRng;

    const DS: DatasetId = DatasetId::from_bytes([0x07; 16]);
    const DOM_A: DomainId = DomainId::from_bytes([0xa1; 16]);
    const DOM_B: DomainId = DomainId::from_bytes([0xb2; 16]);

    /// [`MemoryKeyHolder`] with switchable failures.
    #[derive(Default)]
    struct FaultyHolder {
        inner: MemoryKeyHolder,
        fail_wrap: AtomicBool,
        /// Reports an error of this kind although the epoch was created.
        fail_create: Option<ErrorKind>,
        /// Returns a wrapped key that does not open to the original.
        wrong_wrap: AtomicBool,
        fail_destroy: AtomicBool,
        /// Epoch whose destruction fails.
        fail_destroy_epoch: AtomicU64,
        cannot_confirm: bool,
        /// Epoch whose destruction is answered as "not confirmed" and not carried out.
        unconfirmed_epoch: AtomicU64,
        /// Removed after `create_wek`, so that the next key store commit fails.
        remove_dir: Option<PathBuf>,
    }

    impl KeyHolder for FaultyHolder {
        fn capabilities(&self) -> KeyHolderCaps {
            let mut caps = self.inner.capabilities();
            caps.can_confirm_destroy &= !self.cannot_confirm;
            caps
        }

        fn create_wek(&self, ds: DatasetId, epoch: WekEpoch, rng: &mut dyn Rng) -> Result<()> {
            self.inner.create_wek(ds, epoch, rng)?;
            if epoch > WekEpoch::INITIAL
                && let Some(dir) = &self.remove_dir
            {
                std::fs::remove_dir_all(dir)?;
            }
            if epoch > WekEpoch::INITIAL
                && let Some(kind) = self.fail_create
            {
                return Err(Error::new(kind, "injected create failure"));
            }
            Ok(())
        }

        fn wek_exists(&self, ds: DatasetId, epoch: WekEpoch) -> Result<bool> {
            self.inner.wek_exists(ds, epoch)
        }

        fn wrap(
            &self,
            ds: DatasetId,
            epoch: WekEpoch,
            aad: &[u8],
            plaintext: &[u8],
            rng: &mut dyn Rng,
        ) -> Result<Vec<u8>> {
            if self.fail_wrap.load(Ordering::SeqCst) {
                return Err(Error::new(ErrorKind::Io, "injected wrap failure"));
            }
            if self.wrong_wrap.load(Ordering::SeqCst) {
                return self.inner.wrap(ds, epoch, aad, &[0x5a; 32], rng);
            }
            self.inner.wrap(ds, epoch, aad, plaintext, rng)
        }

        fn unwrap(
            &self,
            ds: DatasetId,
            epoch: WekEpoch,
            aad: &[u8],
            wrapped: &[u8],
        ) -> Result<Vec<u8>> {
            self.inner.unwrap(ds, epoch, aad, wrapped)
        }

        fn destroy_wek(&self, ds: DatasetId, epoch: WekEpoch) -> Result<DestroyReceipt> {
            if self.fail_destroy.load(Ordering::SeqCst)
                || self.fail_destroy_epoch.load(Ordering::SeqCst) == epoch.get()
            {
                return Err(Error::new(ErrorKind::Io, "injected destroy failure"));
            }
            if self.unconfirmed_epoch.load(Ordering::SeqCst) == epoch.get() {
                let mut receipt = self.inner.destroy_wek(ds, WekEpoch::new(u64::MAX))?;
                receipt.confirmed = false;
                return Ok(receipt);
            }
            self.inner.destroy_wek(ds, epoch)
        }
    }

    fn private_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    /// Opens `bytes` as the key store of another directory.
    fn open_copy(bytes: &[u8], holder: &dyn KeyHolder) -> (tempfile::TempDir, FlatKeyStore) {
        let dir = private_tempdir();
        atomic_write_private(dir.path(), STORE_FILE, STORE_TMP, bytes).unwrap();
        let store = FlatKeyStore::open(DS, dir.path(), holder).unwrap();
        (dir, store)
    }

    /// A store in `dir` with live domains A and B.
    fn store_with_two_domains(
        dir: &Path,
        holder: &dyn KeyHolder,
        rng: &mut SeededRng,
    ) -> FlatKeyStore {
        let mut store = FlatKeyStore::init(DS, holder, dir, rng).unwrap();
        store.create_domain(DOM_A, holder, rng).unwrap();
        store.create_domain(DOM_B, holder, rng).unwrap();
        store
    }

    #[test]
    fn roll_wek_destroys_old_backup_reachability_and_preserves_survivors() {
        let mut rng = SeededRng::new(100);
        let holder = MemoryKeyHolder::new();
        let ds = DatasetId::from_bytes([0x01; 16]);
        let dom_a = DomainId::from_bytes([0xaa; 16]);
        let dom_b = DomainId::from_bytes([0xbb; 16]);

        let dir = private_tempdir();
        let mut store = FlatKeyStore::init(ds, &holder, dir.path(), &mut rng).unwrap();
        store.create_domain(dom_a, &holder, &mut rng).unwrap();
        store.create_domain(dom_b, &holder, &mut rng).unwrap();

        let ds_key_before = store.unwrap_dataset_key(&holder).unwrap();
        let dom_b_before = store.unwrap_domain_key(dom_b, &holder).unwrap();

        // Take a backup snapshot BEFORE erasing dom_a.
        let old_backup = store.encode_snapshot().unwrap();

        let outcome = store
            .roll_wek_and_erase_domains(&[dom_a], Lsn::new(77), 123_456, &holder, &mut rng)
            .unwrap();
        assert_eq!(outcome.old_epoch, WekEpoch::new(1));
        assert_eq!(outcome.new_epoch, WekEpoch::new(2));
        assert_eq!(outcome.rewrapped_keys, 2); // K_ds + dom_b
        assert_eq!(outcome.erased_domains, vec![dom_a]);
        assert!(outcome.all_destroyed);
        assert!(outcome.destruction.unwrap()[0].receipt.confirmed);

        // Surviving keys keep the exact same key material across WEK roll.
        assert_eq!(
            store
                .unwrap_dataset_key(&holder)
                .unwrap()
                .secret()
                .as_bytes(),
            ds_key_before.secret().as_bytes()
        );
        assert_eq!(
            store
                .unwrap_domain_key(dom_b, &holder)
                .unwrap()
                .secret()
                .as_bytes(),
            dom_b_before.secret().as_bytes()
        );
        // Erased domain is gone and tombstoned.
        assert!(!store.has_live_domain(dom_a));
        assert!(store.is_tombstoned(dom_a));
        assert_eq!(
            store.unwrap_domain_key(dom_a, &holder).unwrap_err().kind(),
            ErrorKind::NotFound
        );

        // Old backup snapshot cannot unwrap ANYTHING once WEK_1 is destroyed.
        let restored_old = FlatKeyStore::decode_snapshot(&old_backup).unwrap();
        assert_eq!(
            restored_old.unwrap_dataset_key(&holder).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            restored_old
                .unwrap_domain_key(dom_a, &holder)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            restored_old
                .unwrap_domain_key(dom_b, &holder)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
    }

    #[test]
    fn on_disk_persistence_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut rng = SeededRng::new(202);
        let holder = MemoryKeyHolder::new();
        let ds = DatasetId::from_bytes([0x02; 16]);
        let dom = DomainId::from_bytes([0xcc; 16]);

        let mut store = FlatKeyStore::init(ds, &holder, dir.path(), &mut rng).unwrap();
        store.create_domain(dom, &holder, &mut rng).unwrap();
        let k_before = store.unwrap_domain_key(dom, &holder).unwrap();
        drop(store);

        let reopened = FlatKeyStore::open(ds, dir.path(), &holder).unwrap();
        assert_eq!(
            reopened
                .unwrap_domain_key(dom, &holder)
                .unwrap()
                .secret()
                .as_bytes(),
            k_before.secret().as_bytes()
        );
    }

    #[test]
    fn two_step_erase_reaches_destroyed_only_after_the_roll() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(400);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        let backup = store.encode_snapshot().unwrap();
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Live);

        assert_eq!(
            store.delete_domain_keys(&[DOM_A], Lsn::new(9), 77).unwrap(),
            vec![DOM_A]
        );
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::KeysDeleted);
        // Why `KeysDeleted` is not `Destroyed`: a backup still opens the key.
        let old = FlatKeyStore::decode_snapshot(&backup).unwrap();
        assert!(old.unwrap_domain_key(DOM_A, &holder).is_ok());

        // Repeating the step changes nothing, not even the recorded LSN and time.
        assert!(
            store
                .delete_domain_keys(&[DOM_A], Lsn::new(10), 88)
                .unwrap()
                .is_empty()
        );
        drop(store);
        let mut store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        let tombstone = store.state.tombstones.get(&DOM_A).unwrap();
        assert_eq!(tombstone.erase_lsn, Lsn::new(9));
        assert_eq!(tombstone.erased_at_ns, 77);

        let outcome = store.roll_wek(&holder, &mut rng).unwrap();
        assert_eq!(outcome.rewrapped_keys, 2);
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Destroyed);
        assert_eq!(store.domain_key_status(DOM_B), DomainKeyStatus::Live);
        assert_eq!(
            old.unwrap_domain_key(DOM_A, &holder).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        drop(store);
        let reopened = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert_eq!(
            reopened.domain_key_status(DOM_A),
            DomainKeyStatus::Destroyed
        );
    }

    #[test]
    fn deleting_an_unknown_domain_changes_nothing() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(401);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        let unknown = DomainId::from_bytes([0xee; 16]);
        assert_eq!(store.domain_key_status(unknown), DomainKeyStatus::Unknown);
        assert_eq!(
            store
                .delete_domain_keys(&[DOM_A, unknown], Lsn::new(9), 1)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Live);
        assert!(store.unwrap_domain_key(DOM_A, &holder).is_ok());
    }

    /// Leaves the store as a crash between the two commits of a roll would: epoch 2 is created and
    /// recorded, and epoch 1 is current.
    fn crash_in_roll(store: &mut FlatKeyStore, holder: &FaultyHolder, rng: &mut SeededRng) {
        holder.fail_wrap.store(true, Ordering::SeqCst);
        holder.fail_destroy.store(true, Ordering::SeqCst);
        assert!(store.roll_wek(holder, rng).is_err());
        holder.fail_wrap.store(false, Ordering::SeqCst);
        holder.fail_destroy.store(false, Ordering::SeqCst);
    }

    #[test]
    fn crash_during_a_roll_leaves_no_forgotten_epoch() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(402);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        crash_in_roll(&mut store, &holder, &mut rng);
        drop(store);

        // Epoch 2 exists in the holder, and the reopened store knows about it.
        let two = BTreeSet::from([WekEpoch::new(2)]);
        let mut store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert!(holder.inner.has_wek(DS, WekEpoch::new(2)));
        assert_eq!(store.current_epoch(), WekEpoch::new(1));
        assert_eq!(store.interrupted_epochs(), &two);
        assert!(store.unwrap_domain_key(DOM_A, &holder).is_ok());

        // The next roll takes a fresh epoch and leaves epoch 2 alone, so it cannot claim `Destroyed`.
        let outcome = store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(5), 1, &holder, &mut rng)
            .unwrap();
        assert_eq!(outcome.new_epoch, WekEpoch::new(3));
        assert_eq!(outcome.erased_domains, vec![DOM_A]);
        assert!(!outcome.all_destroyed);
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(1)));
        assert!(holder.inner.has_wek(DS, WekEpoch::new(2)));
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::KeysDeleted);
        assert_eq!(store.interrupted_epochs(), &two);

        // The explicit decision ends it.
        store.destroy_interrupted_weks(&holder).unwrap();
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(2)));
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Destroyed);
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
    }

    #[test]
    fn roll_that_fails_without_a_crash_cleans_up_by_itself() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(417);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        holder.fail_wrap.store(true, Ordering::SeqCst);
        assert!(store.roll_wek(&holder, &mut rng).is_err());
        holder.fail_wrap.store(false, Ordering::SeqCst);
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(2)));

        // Its number is still not used again.
        let outcome = store.roll_wek(&holder, &mut rng).unwrap();
        assert_eq!(outcome.new_epoch, WekEpoch::new(3));
        assert!(outcome.all_destroyed);
        assert!(store.interrupted_epochs().is_empty());
    }

    #[test]
    fn failed_rolls_are_limited_and_the_explicit_call_ends_them() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(425);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        for _ in 0..MAX_INTERRUPTED_ROLLS {
            crash_in_roll(&mut store, &holder, &mut rng);
        }
        let last = WekEpoch::new(1 + MAX_INTERRUPTED_ROLLS as u64);
        assert_eq!(store.interrupted_epochs().last(), Some(&last));
        assert_eq!(
            store.roll_wek(&holder, &mut rng).unwrap_err().kind(),
            ErrorKind::NotPermitted
        );
        assert!(!holder.inner.has_wek(DS, last.checked_next().unwrap()));

        // The call needs no later roll. It keeps the highest number, so that it is not used again.
        store.destroy_interrupted_weks(&holder).unwrap();
        assert_eq!(store.interrupted_epochs(), &BTreeSet::from([last]));
        for epoch in 2..=last.get() {
            assert!(!holder.inner.has_wek(DS, WekEpoch::new(epoch)), "{epoch}");
        }
        let outcome = store.roll_wek(&holder, &mut rng).unwrap();
        assert_eq!(outcome.new_epoch, last.checked_next().unwrap());
        assert!(outcome.all_destroyed);
        assert!(store.interrupted_epochs().is_empty());
        assert!(store.unwrap_domain_key(DOM_A, &holder).is_ok());
    }

    /// A store at epoch 3 with epoch 2 interrupted and passed, and epoch 4 interrupted and not passed.
    /// Domain A is erased; both interrupted epochs still exist in the holder.
    fn store_with_both_kinds_of_interrupted_epochs(
        dir: &Path,
        holder: &FaultyHolder,
        rng: &mut SeededRng,
    ) -> FlatKeyStore {
        let mut store = store_with_two_domains(dir, holder, rng);
        crash_in_roll(&mut store, holder, rng);
        store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(5), 1, holder, rng)
            .unwrap();
        crash_in_roll(&mut store, holder, rng);
        assert_eq!(
            store.interrupted_epochs(),
            &BTreeSet::from([WekEpoch::new(2), WekEpoch::new(4)])
        );
        store
    }

    #[test]
    fn one_epoch_that_fails_does_not_hold_up_the_others() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(427);
        let mut store = store_with_both_kinds_of_interrupted_epochs(dir.path(), &holder, &mut rng);
        holder.fail_destroy_epoch.store(4, Ordering::SeqCst);
        assert!(store.destroy_interrupted_weks(&holder).is_err());
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(2)));
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Destroyed);
        // The one that failed is not forgotten.
        assert!(store.interrupted_epochs().contains(&WekEpoch::new(4)));
        holder.fail_destroy_epoch.store(0, Ordering::SeqCst);
        store.destroy_interrupted_weks(&holder).unwrap();
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(4)));
    }

    #[test]
    fn an_interrupted_epoch_is_forgotten_only_on_a_confirmation_of_the_right_holder() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(428);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        crash_in_roll(&mut store, &holder, &mut rng);
        crash_in_roll(&mut store, &holder, &mut rng);
        let both = BTreeSet::from([WekEpoch::new(2), WekEpoch::new(3)]);
        assert_eq!(store.interrupted_epochs(), &both);

        // An empty holder says "absent" for every epoch.
        assert!(
            store
                .destroy_interrupted_weks(&MemoryKeyHolder::new())
                .is_err()
        );
        assert_eq!(store.interrupted_epochs(), &both);
        holder.unconfirmed_epoch.store(2, Ordering::SeqCst);
        store.destroy_interrupted_weks(&holder).unwrap();
        assert_eq!(store.interrupted_epochs(), &both);
        holder.unconfirmed_epoch.store(0, Ordering::SeqCst);
        store.destroy_interrupted_weks(&holder).unwrap();
        assert_eq!(
            store.interrupted_epochs(),
            &BTreeSet::from([WekEpoch::new(3)])
        );
    }

    /// One confirmation is enough: the number that it keeps ends with the next roll.
    #[test]
    fn a_holder_that_cannot_confirm_forgets_an_absent_epoch() {
        let dir = private_tempdir();
        let holder = FaultyHolder {
            cannot_confirm: true,
            ..FaultyHolder::default()
        };
        let mut rng = SeededRng::new(427);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        store.delete_domain_keys(&[DOM_A], Lsn::new(9), 77).unwrap();
        crash_in_roll(&mut store, &holder, &mut rng);
        store.roll_wek(&holder, &mut rng).unwrap();
        // Its key is still there, so it needs a decision.
        assert_eq!(store.interrupted_epochs().len(), 1);
        store.destroy_interrupted_weks(&holder).unwrap();
        assert!(store.interrupted_epochs().is_empty());
        crash_in_roll(&mut store, &holder, &mut rng);
        store.destroy_interrupted_weks(&holder).unwrap();
        assert_eq!(store.interrupted_epochs().len(), 1);
        store.roll_wek(&holder, &mut rng).unwrap();
        assert!(store.interrupted_epochs().is_empty());
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::KeysDeleted);
    }

    #[test]
    fn a_holder_that_cannot_confirm_has_no_limit_of_rolls() {
        let dir = private_tempdir();
        let holder = FaultyHolder {
            cannot_confirm: true,
            ..FaultyHolder::default()
        };
        let mut rng = SeededRng::new(429);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        for _ in 0..=MAX_INTERRUPTED_ROLLS {
            crash_in_roll(&mut store, &holder, &mut rng);
        }
        assert!(store.interrupted_epochs().len() > MAX_INTERRUPTED_ROLLS);
        store.roll_wek(&holder, &mut rng).unwrap();
    }

    #[test]
    fn reopen_ends_a_failed_commit_without_giving_up_the_lock() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(430);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        // Its temporary file cannot be created over a directory.
        let blocker = dir.path().join(STORE_TMP);
        std::fs::create_dir(&blocker).unwrap();
        std::fs::write(blocker.join("x"), b"x").unwrap();
        assert!(store.delete_domain_keys(&[DOM_A], Lsn::new(5), 1).is_err());
        assert!(store.reopen(&holder).is_err());
        std::fs::remove_dir_all(&blocker).unwrap();
        // The cause is gone, but only reopening allows changes again.
        assert!(store.delete_domain_keys(&[DOM_A], Lsn::new(5), 1).is_err());
        store.reopen(&holder).unwrap();
        assert_eq!(
            FlatKeyStore::open(DS, dir.path(), &holder)
                .unwrap_err()
                .kind(),
            ErrorKind::Unavailable
        );
        store.delete_domain_keys(&[DOM_A], Lsn::new(5), 1).unwrap();
        drop(store);
        let store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert!(store.is_tombstoned(DOM_A));
    }

    #[test]
    fn reopen_takes_over_what_a_failed_commit_had_written() {
        // The directory syncs of a roll: the intent, the new epoch, the second look before the old
        // epoch is destroyed, and the confirmation. Each failure comes after the rename.
        for (ok_syncs, current) in [(0, 1), (1, 2), (2, 2), (3, 2)] {
            let dir = private_tempdir();
            let holder = FaultyHolder::default();
            let mut rng = SeededRng::new(431);
            let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
            store.delete_domain_keys(&[DOM_A], Lsn::new(5), 1).unwrap();
            fault::fail_dir_sync_after(ok_syncs);
            // With the last two, the roll itself stands.
            assert_eq!(store.roll_wek(&holder, &mut rng).is_ok(), ok_syncs >= 2);
            assert!(store.destroy_retired_weks(&holder).is_err());
            store.reopen(&holder).unwrap();
            assert_eq!(store.current_epoch(), WekEpoch::new(current), "{ok_syncs}");
            assert!(store.is_tombstoned(DOM_A));
            assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
            store.destroy_interrupted_weks(&holder).unwrap();
            store.roll_wek(&holder, &mut rng).unwrap();
            assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Destroyed);
        }
    }

    #[test]
    fn reopen_refuses_contents_it_did_not_write() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(432);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        let file = dir.path().join(STORE_FILE);
        let old = std::fs::read(&file).unwrap();
        store.delete_domain_keys(&[DOM_A], Lsn::new(5), 1).unwrap();
        let new = std::fs::read(&file).unwrap();
        // With and without a failed commit in between.
        for fail in [false, true] {
            if fail {
                fault::fail_dir_sync_after(0);
                assert!(store.delete_domain_keys(&[DOM_B], Lsn::new(6), 1).is_err());
            }
            atomic_write_private(dir.path(), STORE_FILE, STORE_TMP, &old).unwrap();
            assert_eq!(
                store.reopen(&holder).unwrap_err().kind(),
                ErrorKind::Corrupt
            );
            assert!(store.is_tombstoned(DOM_A));
        }
        assert!(store.roll_wek(&holder, &mut rng).is_err());
        atomic_write_private(dir.path(), STORE_FILE, STORE_TMP, &new).unwrap();
        store.reopen(&holder).unwrap();

        // Another directory at the same path is not the locked one.
        let moved = dir.path().with_extension("moved");
        std::fs::rename(dir.path(), &moved).unwrap();
        std::fs::create_dir(dir.path()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        for name in [STORE_FILE, LOCK_FILE] {
            std::fs::copy(moved.join(name), dir.path().join(name)).unwrap();
        }
        assert_eq!(
            store.reopen(&holder).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        std::fs::remove_dir_all(&moved).unwrap();
    }

    #[test]
    fn a_full_store_still_deletes_keys_and_rolls() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(426);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        let size = |store: &FlatKeyStore| store.encode_snapshot().unwrap().len();
        let mut n = 0u128;
        let mut fill = |store: &mut FlatKeyStore, until: usize| {
            let before = size(store);
            let mut add = |store: &mut FlatKeyStore| {
                n += 1;
                let id = DomainId::from_bytes(n.to_be_bytes());
                let rec = KeyStoreRecord::tombstone(DS, id, WekEpoch::new(1), Lsn::new(1), 1);
                store.state.tombstones.insert(id, rec);
            };
            add(store);
            let each = size(store) - before;
            for _ in 0..(until - size(store)) / each {
                add(store);
            }
        };

        fill(&mut store, MAX_STORE_BYTES - RESERVED_STORE_BYTES);
        let third = DomainId::from_bytes([0xc3; 16]);
        let refused = store.create_domain(third, &holder, &mut rng).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NoSpace);
        // A refusal is not a failed commit: the store stays usable and opens again.
        store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(9), 1, &holder, &mut rng)
            .unwrap();
        drop(store);
        let mut store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());

        // Nothing is ever written that could not be read again.
        fill(&mut store, MAX_STORE_BYTES);
        let refused = store.roll_wek(&holder, &mut rng).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NoSpace);
        assert!(!holder.has_wek(DS, WekEpoch::new(3)));
        drop(store);
        assert!(FlatKeyStore::open(DS, dir.path(), &holder).is_ok());
    }

    #[test]
    fn unclear_create_error_leaves_no_epoch_behind() {
        for (kind, epoch_stays) in [(ErrorKind::Io, false), (ErrorKind::AlreadyExists, true)] {
            let dir = private_tempdir();
            let holder = FaultyHolder {
                fail_create: Some(kind),
                ..FaultyHolder::default()
            };
            let mut rng = SeededRng::new(422);
            let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
            assert_eq!(store.roll_wek(&holder, &mut rng).unwrap_err().kind(), kind);
            // An epoch that somebody else created is not ours to destroy.
            assert_eq!(holder.inner.has_wek(DS, WekEpoch::new(2)), epoch_stays);
            assert!(store.unwrap_domain_key(DOM_A, &holder).is_ok());
        }
    }

    #[test]
    fn a_key_that_does_not_come_back_is_never_committed() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(423);
        holder.wrong_wrap.store(true, Ordering::SeqCst);
        assert!(FlatKeyStore::init(DS, &holder, dir.path(), &mut rng).is_err());
        assert!(!dir.path().join(STORE_FILE).exists());
        holder.wrong_wrap.store(false, Ordering::SeqCst);

        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        holder.wrong_wrap.store(true, Ordering::SeqCst);
        let third = DomainId::from_bytes([0xc3; 16]);
        assert!(store.create_domain(third, &holder, &mut rng).is_err());
        assert!(!store.has_live_domain(third));
        assert!(store.roll_wek(&holder, &mut rng).is_err());
        assert_eq!(store.current_epoch(), WekEpoch::new(1));
        assert!(store.unwrap_domain_key(DOM_A, &holder).is_ok());
    }

    #[test]
    fn directory_sync_that_fails_after_the_rename_loses_no_key() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(418);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        // The commit of the intent succeeds; the one that makes epoch 2 current is renamed into place
        // and then reported as failed.
        fault::fail_dir_sync_after(1);
        assert!(store.roll_wek(&holder, &mut rng).is_err());
        assert!(holder.inner.has_wek(DS, WekEpoch::new(1)));
        assert!(store.destroy_retired_weks(&holder).is_err());
        drop(store);

        let mut store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert_eq!(store.current_epoch(), WekEpoch::new(2));
        assert!(store.unwrap_domain_key(DOM_A, &holder).is_ok());
        store.destroy_retired_weks(&holder).unwrap();
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(1)));
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
    }

    #[test]
    fn every_changed_byte_of_the_file_is_refused() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(419);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        // Tombstone for A, epoch 1 retired: the records that keep the answer at `KeysDeleted`.
        holder.fail_destroy.store(true, Ordering::SeqCst);
        store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(5), 1, &holder, &mut rng)
            .unwrap();
        drop(store);
        let path = dir.path().join(STORE_FILE);
        let good = std::fs::read(&path).unwrap();
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 1;
            std::fs::write(&path, &bad).unwrap();
            assert!(
                FlatKeyStore::open(DS, dir.path(), &holder).is_err(),
                "byte {at}"
            );
        }
        std::fs::write(&path, &good).unwrap();
        assert!(FlatKeyStore::open(DS, dir.path(), &holder).is_ok());
    }

    #[test]
    fn decoded_copy_can_only_be_read() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(420);
        let store = store_with_two_domains(dir.path(), &holder, &mut rng);
        let mut copy = FlatKeyStore::decode_snapshot(&store.encode_snapshot().unwrap()).unwrap();
        assert!(copy.unwrap_domain_key(DOM_A, &holder).is_ok());
        let third = DomainId::from_bytes([0xc3; 16]);
        for refused in [
            copy.roll_wek(&holder, &mut rng).map(drop),
            copy.destroy_retired_weks(&holder).map(drop),
            copy.destroy_interrupted_weks(&holder).map(drop),
            copy.delete_domain_keys(&[DOM_A], Lsn::new(1), 1).map(drop),
            copy.create_domain(third, &holder, &mut rng).map(drop),
            copy.encode_snapshot().map(drop),
        ] {
            assert_eq!(refused.unwrap_err().kind(), ErrorKind::Unsupported);
        }
        assert!(holder.has_wek(DS, WekEpoch::new(1)));
        assert!(!holder.has_wek(DS, WekEpoch::new(2)));
    }

    #[test]
    fn domain_is_not_created_with_the_wrong_holder() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(421);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        // It has an epoch of the same name with another key, as after a request that created it.
        let elsewhere = MemoryKeyHolder::new();
        elsewhere
            .create_wek(DS, WekEpoch::new(1), &mut rng)
            .unwrap();
        let third = DomainId::from_bytes([0xc3; 16]);
        assert!(store.create_domain(third, &elsewhere, &mut rng).is_err());
        assert!(!store.has_live_domain(third));
        assert!(store.create_domain(third, &holder, &mut rng).is_ok());
    }

    #[test]
    fn failed_destroy_is_remembered_and_retried_after_reopen() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(403);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);

        holder.fail_destroy.store(true, Ordering::SeqCst);
        let outcome = store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(5), 1, &holder, &mut rng)
            .unwrap();
        assert!(outcome.destruction.is_err() && !outcome.all_destroyed);
        drop(store);

        let mut store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert_eq!(store.current_epoch(), WekEpoch::new(2));
        assert_eq!(store.retired_epochs(), &BTreeSet::from([WekEpoch::new(1)]));
        // The old epoch still opens old copies of A, so the store must not claim more.
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::KeysDeleted);
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());

        holder.fail_destroy.store(false, Ordering::SeqCst);
        let outcomes = store.destroy_retired_weks(&holder).unwrap();
        assert_eq!(outcomes.len(), 1);
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(1)));
        drop(store);
        let store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Destroyed);
    }

    #[test]
    fn failed_commit_never_destroys_a_key_and_blocks_further_changes() {
        let dir = private_tempdir();
        let holder = FaultyHolder {
            remove_dir: Some(dir.path().to_path_buf()),
            ..FaultyHolder::default()
        };
        let mut rng = SeededRng::new(404);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);

        // The directory disappears after epoch 2 is created, so committing the new store fails.
        assert!(store.roll_wek(&holder, &mut rng).is_err());
        // Either epoch may be the one the file needs: both must survive.
        assert!(holder.inner.has_wek(DS, WekEpoch::new(1)));
        assert!(holder.inner.has_wek(DS, WekEpoch::new(2)));
        assert!(store.unwrap_domain_key(DOM_A, &holder).is_ok());

        let third = DomainId::from_bytes([0xc3; 16]);
        assert_eq!(
            store
                .create_domain(third, &holder, &mut rng)
                .unwrap_err()
                .kind(),
            ErrorKind::Io
        );
        assert!(store.delete_domain_keys(&[DOM_A], Lsn::new(1), 1).is_err());
        assert!(store.roll_wek(&holder, &mut rng).is_err());
        assert!(store.destroy_retired_weks(&holder).is_err());
        assert!(holder.inner.has_wek(DS, WekEpoch::new(1)));
        assert!(holder.inner.has_wek(DS, WekEpoch::new(2)));
    }

    #[test]
    fn nothing_is_destroyed_before_the_opened_store_is_written_again() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(410);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        holder.fail_destroy.store(true, Ordering::SeqCst);
        store.roll_wek(&holder, &mut rng).unwrap();
        holder.fail_destroy.store(false, Ordering::SeqCst);
        drop(store);

        // The rename that this instance reads may never have reached the disk: a power loss could
        // still bring back the file that needs epoch 1. If it cannot be rewritten, epoch 1 stays.
        let mut store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        std::fs::remove_dir_all(dir.path()).unwrap();
        assert!(store.destroy_retired_weks(&holder).is_err());
        assert!(holder.inner.has_wek(DS, WekEpoch::new(1)));
        assert!(holder.inner.has_wek(DS, WekEpoch::new(2)));
    }

    #[test]
    fn open_refuses_a_store_that_it_cannot_make_durable() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(414);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        store.delete_domain_keys(&[DOM_A], Lsn::new(5), 1).unwrap();
        drop(store);

        // Otherwise the tombstone could be reported as `KeysDeleted` and vanish in a power loss.
        let blocker = dir.path().join(STORE_TMP);
        std::fs::create_dir(&blocker).unwrap();
        assert!(FlatKeyStore::open(DS, dir.path(), &holder).is_err());
        std::fs::remove_dir(&blocker).unwrap();
        let store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::KeysDeleted);
    }

    #[test]
    fn copy_taken_during_a_roll_cannot_destroy_the_key_in_use() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(415);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        holder.fail_destroy.store(true, Ordering::SeqCst);
        store.roll_wek(&holder, &mut rng).unwrap();
        // What the file holds between the two commits of the next roll: 2 is current, 1 is not
        // destroyed yet, and 3 is recorded.
        let mut state = store.state.clone();
        state.interrupted.insert(WekEpoch::new(3));
        let copy = state.encode(&store.access().unwrap().mac_key).unwrap();
        store.roll_wek(&holder, &mut rng).unwrap();
        assert_eq!(store.current_epoch(), WekEpoch::new(3));
        holder.fail_destroy.store(false, Ordering::SeqCst);

        let (_copy_dir, mut copy) = open_copy(&copy, &holder);
        assert_eq!(copy.destroy_retired_weks(&holder).unwrap().len(), 1);
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(1)));
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());

        // Not even a roll of the copy, which passes epoch 3, destroys it.
        let outcome = copy.roll_wek(&holder, &mut rng).unwrap();
        assert_eq!(outcome.new_epoch, WekEpoch::new(4));
        assert!(!outcome.all_destroyed);
        assert!(holder.inner.has_wek(DS, WekEpoch::new(3)));
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
    }

    #[test]
    fn failed_init_leaves_nothing_behind() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(416);
        holder.fail_wrap.store(true, Ordering::SeqCst);
        assert!(FlatKeyStore::init(DS, &holder, dir.path(), &mut rng).is_err());
        assert!(!holder.inner.has_wek(DS, WekEpoch::INITIAL));
        holder.fail_wrap.store(false, Ordering::SeqCst);
        assert!(FlatKeyStore::init(DS, &holder, dir.path(), &mut rng).is_ok());
    }

    #[test]
    fn a_store_has_one_owner_at_a_time() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(411);
        let store = store_with_two_domains(dir.path(), &holder, &mut rng);
        assert_eq!(
            FlatKeyStore::open(DS, dir.path(), &holder)
                .unwrap_err()
                .kind(),
            ErrorKind::Unavailable
        );
        assert_eq!(
            FlatKeyStore::init(DS, &holder, dir.path(), &mut rng)
                .unwrap_err()
                .kind(),
            ErrorKind::Unavailable
        );
        drop(store);
        assert!(FlatKeyStore::open(DS, dir.path(), &holder).is_ok());
    }

    #[test]
    fn one_confirmed_receipt_is_not_enough_for_destroyed() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(412);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        holder.unconfirmed_epoch.store(1, Ordering::SeqCst);
        store.delete_domain_keys(&[DOM_A], Lsn::new(5), 1).unwrap();
        assert_eq!(store.deletion_epoch(DOM_A), Some(WekEpoch::new(1)));
        assert_eq!(store.deletion_epoch(DOM_B), None);
        assert!(!store.roll_wek(&holder, &mut rng).unwrap().all_destroyed);

        // The second roll destroys epoch 2, but epoch 1 is the one that opens old copies of A.
        let outcome = store.roll_wek(&holder, &mut rng).unwrap();
        let answers: Vec<(u64, bool)> = outcome
            .destruction
            .unwrap()
            .iter()
            .map(|o| (o.epoch.get(), o.receipt.confirmed))
            .collect();
        assert_eq!(answers, [(1, false), (2, true)]);
        assert!(!outcome.all_destroyed);
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::KeysDeleted);

        holder.unconfirmed_epoch.store(0, Ordering::SeqCst);
        store.destroy_retired_weks(&holder).unwrap();
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Destroyed);
    }

    #[test]
    fn old_key_store_copy_cannot_roll_over_a_newer_epoch() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(405);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        let old_copy = store.encode_snapshot().unwrap();

        // The roll commits but cannot destroy epoch 1, so the old copy still opens.
        holder.fail_destroy.store(true, Ordering::SeqCst);
        let outcome = store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(5), 1, &holder, &mut rng)
            .unwrap();
        assert!(outcome.destruction.is_err() && !outcome.all_destroyed);
        holder.fail_destroy.store(false, Ordering::SeqCst);

        let (_old_dir, mut old) = open_copy(&old_copy, &holder);
        assert_eq!(old.domain_key_status(DOM_A), DomainKeyStatus::Live);
        assert_eq!(
            old.roll_wek(&holder, &mut rng).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        // The keys of the real store are untouched.
        assert!(holder.inner.has_wek(DS, WekEpoch::new(2)));
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
    }

    #[test]
    fn wrong_holder_cannot_confirm_a_destruction() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(406);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        holder.fail_destroy.store(true, Ordering::SeqCst);
        let outcome = store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(5), 1, &holder, &mut rng)
            .unwrap();
        assert!(outcome.destruction.is_err() && !outcome.all_destroyed);

        // An empty holder says "absent" for every epoch; that must not count.
        let elsewhere = MemoryKeyHolder::new();
        assert!(
            elsewhere
                .destroy_wek(DS, WekEpoch::new(1))
                .unwrap()
                .confirmed
        );
        assert!(store.destroy_retired_weks(&elsewhere).is_err());
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::KeysDeleted);
        assert!(!store.retired_epochs().is_empty());
    }

    #[test]
    fn local_sealed_holder_never_reaches_destroyed() {
        let holder_dir = private_tempdir();
        let dir = private_tempdir();
        let holder =
            LocalSealedKeyHolder::open(holder_dir.path(), SecretKey::from_bytes([0x5a; 32]))
                .unwrap();
        let mut rng = SeededRng::new(407);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        let outcome = store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(5), 1, &holder, &mut rng)
            .unwrap();
        assert!(!outcome.all_destroyed);
        assert!(!outcome.destruction.unwrap()[0].receipt.confirmed);
        store.roll_wek(&holder, &mut rng).unwrap();
        drop(store);
        let store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::KeysDeleted);
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
    }

    #[test]
    fn init_refuses_to_replace_an_existing_store() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(408);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        // After a roll the holder no longer has epoch 1, so only the file check protects the store.
        store.roll_wek(&holder, &mut rng).unwrap();
        drop(store);
        assert_eq!(
            FlatKeyStore::init(DS, &holder, dir.path(), &mut rng)
                .unwrap_err()
                .kind(),
            ErrorKind::AlreadyExists
        );
        let store = FlatKeyStore::open(DS, dir.path(), &holder).unwrap();
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
    }

    #[test]
    fn snapshot_rejects_impossible_epoch_records() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(409);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        store.roll_wek(&holder, &mut rng).unwrap();
        let key = SecretKey::from_bytes([1; 32]);
        let decode = |retired: &[u64], interrupted: &[u64]| {
            let mut state = store.state.clone();
            state.retired = retired.iter().map(|&e| WekEpoch::new(e)).collect();
            state.interrupted = interrupted.iter().map(|&e| WekEpoch::new(e)).collect();
            FlatKeyStore::decode_snapshot(&state.encode(&key)?)
        };
        let good = decode(&[1], &[3]).unwrap();
        assert_eq!(good.retired_epochs(), &BTreeSet::from([WekEpoch::new(1)]));
        assert_eq!(
            good.interrupted_epochs(),
            &BTreeSet::from([WekEpoch::new(3)])
        );
        // Epoch 2 is current.
        for (retired, interrupted) in [(&[2][..], &[][..]), (&[3], &[]), (&[], &[2]), (&[1], &[1])]
        {
            assert_eq!(
                decode(retired, interrupted).unwrap_err().kind(),
                ErrorKind::Corrupt
            );
        }
        // Epoch 0 cannot even be written.
        assert_eq!(
            decode(&[0], &[]).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }
}
