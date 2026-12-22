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
//! 1. commits the epoch it is about to create as *retired*, then creates it;
//! 2. commits the rewrapped store, in which the new epoch is current and the old one is retired;
//! 3. asks the holder to destroy every retired epoch, and forgets an epoch only on confirmation.
//!
//! After a crash or an error at any point, [`FlatKeyStore::destroy_retired_weks`] or the next roll
//! finishes the job. No step destroys an epoch that a committed store may still need.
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
//! - An old copy is recognised only while the holder still has the epoch after its current one.
//! - With a holder that cannot confirm destruction, one retired epoch stays recorded per roll.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};

use nerofs_core::crypto::{
    DatasetKey, DomainKey, KeyRecordHeader, KeyRecordKind, KeyStoreRecord, SecretKey,
    decode_key_record, encode_key_record,
};
use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch, Lsn, WekEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};
use zeroize::Zeroize;

use crate::keyholder::local_file::{
    atomic_write_private, check_private_dir, lock_private_dir, read_regular_private,
};
use crate::keyholder::{DestroyReceipt, KeyHolder};

const STORE_FILE: &str = "keystore.nfks";
const STORE_TMP: &str = "keystore.nfks.tmp";
const LOCK_FILE: &str = "keystore.lock";
const SNAPSHOT_MAGIC: [u8; 4] = *b"NFKB";
const SNAPSHOT_VERSION: u16 = 1;

const SNAPSHOT_STAMP_SUPPORT: FormatSupport = FormatSupport {
    min_version: SNAPSHOT_VERSION,
    max_version: SNAPSHOT_VERSION,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// Maximum number of live erase domains per dataset (`T-O1`, `Q2-08`).
pub const MAX_LIVE_DOMAINS: usize = 4096;

/// How far the erase of a domain key has provably come (ADR-0014 D7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainKeyStatus {
    /// The wrapped key is in the store.
    Live,
    /// The key was removed from the live store, but a wrapping epoch that may open an old copy of
    /// it is not confirmed destroyed.
    KeysDeleted,
    /// The key was removed, a later epoch is current, and no earlier epoch is outstanding.
    Destroyed,
    /// The store has never held this domain.
    Unknown,
}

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
    dir: Option<LockedDir>,
    /// A commit failed, so the file may hold either version; no change is allowed until reopen.
    commit_unknown: bool,
}

/// The contents of the store file.
#[derive(Debug, Clone)]
struct StoreState {
    dataset_id: DatasetId,
    current_epoch: WekEpoch,
    dataset_key: KeyStoreRecord,
    domains: BTreeMap<DomainId, KeyStoreRecord>,
    tombstones: BTreeMap<DomainId, KeyStoreRecord>,
    /// Epochs other than `current_epoch` whose destruction is not confirmed.
    retired: BTreeSet<WekEpoch>,
}

impl StoreState {
    fn encode(&self) -> Result<Vec<u8>> {
        let total_records = 1 + self.domains.len() + self.tombstones.len() + self.retired.len();
        let count = u32::try_from(total_records)
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "too many key-store records"))?;
        let mut out =
            Vec::with_capacity(4 + FormatStamp::ENCODED_LEN + 16 + 8 + 4 + total_records * 128);
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.extend_from_slice(&FormatStamp::current(SNAPSHOT_STAMP_SUPPORT).encode());
        out.extend_from_slice(&self.dataset_id.to_bytes());
        out.extend_from_slice(&self.current_epoch.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        let retired: Vec<KeyStoreRecord> = self
            .retired
            .iter()
            .map(|&epoch| KeyStoreRecord::retired_wek(self.dataset_id, epoch))
            .collect();
        for rec in std::iter::once(&self.dataset_key)
            .chain(self.domains.values())
            .chain(self.tombstones.values())
            .chain(&retired)
        {
            let enc = encode_key_record(rec)?;
            let len = u32::try_from(enc.len())
                .map_err(|_| Error::new(ErrorKind::InvalidArgument, "record length overflow"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&enc);
        }
        Ok(out)
    }
}

/// The directory of an open store, locked until this value is dropped.
#[derive(Debug)]
struct LockedDir {
    path: PathBuf,
    _lock: File,
}

impl LockedDir {
    fn acquire(path: PathBuf) -> Result<Self> {
        check_private_dir(&path)?;
        let lock = lock_private_dir(&path, LOCK_FILE)?;
        Ok(Self { path, _lock: lock })
    }
}

impl FlatKeyStore {
    /// Initializes a brand-new encrypted dataset key store with `WEK_1` and wrapped `K_ds`.
    ///
    /// A crash or an unclear holder error inside this call can leave `WEK_1` in the holder without a store. Later calls for the
    /// same dataset id then fail with [`ErrorKind::AlreadyExists`]; use a new dataset id.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::PermissionDenied`] if `dir` is not private,
    /// [`ErrorKind::AlreadyExists`] if it already holds a key store, [`ErrorKind::Unavailable`] if
    /// another instance has it open, or key-holder/I/O errors.
    pub fn init(
        dataset_id: DatasetId,
        holder: &dyn KeyHolder,
        dir: Option<PathBuf>,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        let dir = dir.map(LockedDir::acquire).transpose()?;
        if let Some(ref d) = dir {
            // Replacing an existing store would lose every key of its dataset.
            match std::fs::symlink_metadata(d.path.join(STORE_FILE)) {
                Ok(_) => {
                    return Err(Error::new(
                        ErrorKind::AlreadyExists,
                        "the directory already holds a key store",
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error::from(e)),
            }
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
        let wrapped = DatasetKey::random(rng)
            .and_then(|k_ds| {
                holder.wrap(
                    dataset_id,
                    epoch,
                    &header.aad_bytes(),
                    k_ds.secret().as_bytes(),
                    rng,
                )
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
        };
        let store = Self {
            state,
            dir,
            commit_unknown: false,
        };
        if let Err(e) = store.persist(&store.state) {
            // No data exists yet. Take the file away before its key, so that no unusable store stays.
            if store.dir.as_ref().is_none_or(|d| remove_store(&d.path)) {
                let _ = holder.destroy_wek(dataset_id, epoch);
            }
            return Err(e);
        }
        Ok(store)
    }

    /// Loads an existing key store from a private directory and makes what it read durable.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Corrupt`] on bad framing or mismatched dataset ids, and
    /// [`ErrorKind::Unavailable`] if another instance has the store open. Also fails when the store
    /// cannot be written: its contents might then still be undone by a power loss.
    pub fn open(dataset_id: DatasetId, dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = LockedDir::acquire(dir.into())?;
        let bytes = read_regular_private(&dir.path.join(STORE_FILE))?;
        let mut store = Self::decode_snapshot(&bytes)?;
        if store.state.dataset_id != dataset_id {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "key store dataset_id mismatch",
            ));
        }
        store.dir = Some(dir);
        store.commit(store.state.clone())?;
        Ok(store)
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

    /// Wrapping epochs other than the current one whose destruction is not confirmed.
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

    /// Whether an epoch before the current one is not confirmed destroyed.
    fn has_outstanding_epoch(&self) -> bool {
        self.state
            .retired
            .first()
            .is_some_and(|&epoch| epoch < self.state.current_epoch)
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
        let k_d = DomainKey::random(rng)?;
        let key_epoch = KeyEpoch::INITIAL;
        let header = KeyRecordHeader {
            kind: KeyRecordKind::DomainKey,
            dataset_id: self.state.dataset_id,
            domain_id,
            wek_epoch: self.state.current_epoch,
            key_epoch,
        };
        let wrapped = holder.wrap(
            self.state.dataset_id,
            self.state.current_epoch,
            &header.aad_bytes(),
            k_d.secret().as_bytes(),
            rng,
        )?;
        let rec = KeyStoreRecord::domain_key(
            self.state.dataset_id,
            domain_id,
            self.state.current_epoch,
            key_epoch,
            wrapped,
        );
        let mut next = self.state.clone();
        next.domains.insert(domain_id, rec);
        self.commit(next)?;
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
    /// - Any other error means that the roll did not take effect, or that its commit is in doubt and
    ///   the store must be reopened. A failure to destroy old epochs is not an error here; see
    ///   [`RollOutcome::destruction`].
    pub fn roll_wek(&mut self, holder: &dyn KeyHolder, rng: &mut dyn Rng) -> Result<RollOutcome> {
        self.check_usable()?;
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
            .retired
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
                     the key store may be an old copy"
                ),
            ));
        }
        let mut intent = self.state.clone();
        intent.retired.insert(new_epoch);
        self.commit(intent)?;
        holder.create_wek(self.state.dataset_id, new_epoch, rng)?;

        // 3. Rewrap under the new epoch.
        let mut next = self.state.clone();
        let ds_header = KeyRecordHeader {
            kind: KeyRecordKind::DatasetKey,
            dataset_id: self.state.dataset_id,
            domain_id: DomainId::ZERO,
            wek_epoch: new_epoch,
            key_epoch: KeyEpoch::INITIAL,
        };
        let ds_wrapped = holder.wrap(
            self.state.dataset_id,
            new_epoch,
            &ds_header.aad_bytes(),
            k_ds.secret().as_bytes(),
            rng,
        )?;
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
            let wrapped = holder.wrap(
                self.state.dataset_id,
                new_epoch,
                &header.aad_bytes(),
                k_d.secret().as_bytes(),
                rng,
            )?;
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

        // 4. Commit: the new epoch becomes current and the old one retired, in one step.
        next.current_epoch = new_epoch;
        next.retired.remove(&new_epoch);
        next.retired.insert(old_epoch);
        let rewrapped_keys = 1 + next.domains.len();
        self.commit(next)?;

        // 5. Only now may the old epoch go, with any left over from earlier interrupted rolls. The
        // roll stands whatever happens here, so a failure is part of the outcome.
        let destruction = self.destroy_retired_weks(holder);
        Ok(RollOutcome {
            old_epoch,
            new_epoch,
            rewrapped_keys,
            erased_domains: Vec::new(),
            all_destroyed: !self.has_outstanding_epoch(),
            destruction,
        })
    }

    /// Asks the holder to destroy every epoch before the current one and forgets those it confirms.
    ///
    /// Repeatable. Epochs that the holder cannot confirm stay in [`Self::retired_epochs`].
    ///
    /// The epoch of an interrupted roll is *after* the current one. It is left alone until a later roll
    /// passes it: its number must not be used again, because a delayed request to create it could still
    /// arrive, and in a copy of the store taken during a roll it is the epoch that the real store uses.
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
        for &epoch in self.state.retired.range(..self.state.current_epoch) {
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
        if next.retired != self.state.retired {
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

    /// Serialises the complete key store (for atomic disk commit or backup/restore testing).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidArgument`] if record encoding fails.
    pub fn encode_snapshot(&self) -> Result<Vec<u8>> {
        self.state.encode()
    }

    /// Decodes a snapshot produced by [`Self::encode_snapshot`] (in-memory, no `dir` bound).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Corrupt`] or [`ErrorKind::UnsupportedFormat`] on invalid input.
    pub fn decode_snapshot(bytes: &[u8]) -> Result<Self> {
        const STAMP_END: usize = 4 + FormatStamp::ENCODED_LEN;
        const HDR: usize = STAMP_END + 16 + 8 + 4;
        if bytes.len() < HDR {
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
        let stamp = FormatStamp::decode(&bytes[4..STAMP_END])?;
        let _ = stamp.check(SNAPSHOT_STAMP_SUPPORT)?;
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
                    if epoch == current_epoch || !retired.insert(epoch) {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "duplicate RetiredWek record or one naming the current epoch",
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
            },
            dir: None,
            commit_unknown: false,
        })
    }

    fn check_usable(&self) -> Result<()> {
        if self.commit_unknown {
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
        match self.persist(&next) {
            Ok(()) => {
                self.state = next;
                Ok(())
            }
            Err(e) => {
                self.commit_unknown = true;
                Err(e)
            }
        }
    }

    fn persist(&self, state: &StoreState) -> Result<()> {
        let Some(ref dir) = self.dir else {
            return Ok(());
        };
        let bytes = state.encode()?;
        atomic_write_private(&dir.path, STORE_FILE, STORE_TMP, &bytes)
    }
}

/// Removes the store file of a failed `init`; returns whether it is gone.
fn remove_store(dir: &Path) -> bool {
    match std::fs::remove_file(dir.join(STORE_FILE)) {
        Ok(()) => true,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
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
        fail_destroy: AtomicBool,
        /// Epoch whose destruction is answered as "not confirmed" and not carried out.
        unconfirmed_epoch: AtomicU64,
        /// Removed after `create_wek`, so that the next key store commit fails.
        remove_dir: Option<PathBuf>,
    }

    impl KeyHolder for FaultyHolder {
        fn capabilities(&self) -> KeyHolderCaps {
            self.inner.capabilities()
        }

        fn create_wek(&self, ds: DatasetId, epoch: WekEpoch, rng: &mut dyn Rng) -> Result<()> {
            self.inner.create_wek(ds, epoch, rng)?;
            if epoch > WekEpoch::INITIAL
                && let Some(dir) = &self.remove_dir
            {
                std::fs::remove_dir_all(dir)?;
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
            if self.fail_destroy.load(Ordering::SeqCst) {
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

    /// A store in `dir` with live domains A and B.
    fn store_with_two_domains(
        dir: &Path,
        holder: &dyn KeyHolder,
        rng: &mut SeededRng,
    ) -> FlatKeyStore {
        let mut store = FlatKeyStore::init(DS, holder, Some(dir.to_path_buf()), rng).unwrap();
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

        let mut store = FlatKeyStore::init(ds, &holder, None, &mut rng).unwrap();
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

        let mut store =
            FlatKeyStore::init(ds, &holder, Some(dir.path().to_path_buf()), &mut rng).unwrap();
        store.create_domain(dom, &holder, &mut rng).unwrap();
        let k_before = store.unwrap_domain_key(dom, &holder).unwrap();
        drop(store);

        let reopened = FlatKeyStore::open(ds, dir.path()).unwrap();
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
        let mut store = FlatKeyStore::open(DS, dir.path()).unwrap();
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
        let reopened = FlatKeyStore::open(DS, dir.path()).unwrap();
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

    #[test]
    fn roll_interrupted_before_commit_leaves_no_forgotten_epoch() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(402);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);

        holder.fail_wrap.store(true, Ordering::SeqCst);
        assert!(store.roll_wek(&holder, &mut rng).is_err());
        holder.fail_wrap.store(false, Ordering::SeqCst);
        drop(store);

        // Epoch 2 exists in the holder, and the reopened store knows about it.
        assert!(holder.inner.has_wek(DS, WekEpoch::new(2)));
        let mut store = FlatKeyStore::open(DS, dir.path()).unwrap();
        assert_eq!(store.current_epoch(), WekEpoch::new(1));
        assert_eq!(store.retired_epochs(), &BTreeSet::from([WekEpoch::new(2)]));
        assert!(store.unwrap_domain_key(DOM_A, &holder).is_ok());

        // The next roll uses a fresh epoch and removes both older ones.
        let outcome = store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(5), 1, &holder, &mut rng)
            .unwrap();
        assert_eq!(outcome.new_epoch, WekEpoch::new(3));
        assert_eq!(outcome.erased_domains, vec![DOM_A]);
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(1)));
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(2)));
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Destroyed);
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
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

        let mut store = FlatKeyStore::open(DS, dir.path()).unwrap();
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
        let store = FlatKeyStore::open(DS, dir.path()).unwrap();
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
        let mut store = FlatKeyStore::open(DS, dir.path()).unwrap();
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
        assert!(FlatKeyStore::open(DS, dir.path()).is_err());
        std::fs::remove_dir(&blocker).unwrap();
        let store = FlatKeyStore::open(DS, dir.path()).unwrap();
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
        state.retired.insert(WekEpoch::new(3));
        let copy = state.encode().unwrap();
        store.roll_wek(&holder, &mut rng).unwrap();
        assert_eq!(store.current_epoch(), WekEpoch::new(3));
        holder.fail_destroy.store(false, Ordering::SeqCst);

        let mut copy = FlatKeyStore::decode_snapshot(&copy).unwrap();
        assert_eq!(copy.destroy_retired_weks(&holder).unwrap().len(), 1);
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(1)));
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
    }

    #[test]
    fn failed_init_leaves_nothing_behind() {
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(416);
        holder.fail_wrap.store(true, Ordering::SeqCst);
        assert!(FlatKeyStore::init(DS, &holder, None, &mut rng).is_err());
        assert!(!holder.inner.has_wek(DS, WekEpoch::INITIAL));
        holder.fail_wrap.store(false, Ordering::SeqCst);
        assert!(FlatKeyStore::init(DS, &holder, None, &mut rng).is_ok());
    }

    #[test]
    fn a_store_has_one_owner_at_a_time() {
        let dir = private_tempdir();
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(411);
        let store = store_with_two_domains(dir.path(), &holder, &mut rng);
        assert_eq!(
            FlatKeyStore::open(DS, dir.path()).unwrap_err().kind(),
            ErrorKind::Unavailable
        );
        assert_eq!(
            FlatKeyStore::init(DS, &holder, Some(dir.path().to_path_buf()), &mut rng)
                .unwrap_err()
                .kind(),
            ErrorKind::Unavailable
        );
        drop(store);
        assert!(FlatKeyStore::open(DS, dir.path()).is_ok());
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
    fn epoch_of_an_interrupted_roll_is_never_used_again() {
        let dir = private_tempdir();
        let holder = FaultyHolder::default();
        let mut rng = SeededRng::new(413);
        let mut store = store_with_two_domains(dir.path(), &holder, &mut rng);
        store
            .roll_wek_and_erase_domains(&[DOM_A], Lsn::new(5), 1, &holder, &mut rng)
            .unwrap();
        holder.fail_wrap.store(true, Ordering::SeqCst);
        assert!(store.roll_wek(&holder, &mut rng).is_err());
        holder.fail_wrap.store(false, Ordering::SeqCst);

        // Epoch 3 stays alone and recorded. It never wrapped the key of A.
        assert!(store.destroy_retired_weks(&holder).unwrap().is_empty());
        assert!(holder.inner.has_wek(DS, WekEpoch::new(3)));
        assert_eq!(store.retired_epochs(), &BTreeSet::from([WekEpoch::new(3)]));
        assert_eq!(store.domain_key_status(DOM_A), DomainKeyStatus::Destroyed);

        let outcome = store.roll_wek(&holder, &mut rng).unwrap();
        assert_eq!(outcome.new_epoch, WekEpoch::new(4));
        assert!(outcome.all_destroyed);
        assert!(!holder.inner.has_wek(DS, WekEpoch::new(3)));
        assert!(store.retired_epochs().is_empty());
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

        let mut old = FlatKeyStore::decode_snapshot(&old_copy).unwrap();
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
        let store = FlatKeyStore::open(DS, dir.path()).unwrap();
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
            FlatKeyStore::init(DS, &holder, Some(dir.path().to_path_buf()), &mut rng)
                .unwrap_err()
                .kind(),
            ErrorKind::AlreadyExists
        );
        let store = FlatKeyStore::open(DS, dir.path()).unwrap();
        assert!(store.unwrap_domain_key(DOM_B, &holder).is_ok());
    }

    #[test]
    fn snapshot_rejects_a_retired_record_for_the_current_epoch() {
        let holder = MemoryKeyHolder::new();
        let mut rng = SeededRng::new(409);
        let mut store = FlatKeyStore::init(DS, &holder, None, &mut rng).unwrap();
        store.state.retired.insert(WekEpoch::new(2));
        let decoded = FlatKeyStore::decode_snapshot(&store.encode_snapshot().unwrap()).unwrap();
        assert_eq!(decoded.state.retired, store.state.retired);

        store.state.retired.insert(store.state.current_epoch);
        assert_eq!(
            FlatKeyStore::decode_snapshot(&store.encode_snapshot().unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }
}
