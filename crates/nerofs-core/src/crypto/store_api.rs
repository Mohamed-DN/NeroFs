// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What the file system needs from the key store of a dataset (ADR-0014 D7, WP-2.5d).
//!
//! `nerofs-vfs` may not depend on `nerofs-security`, which owns the key store file and the key
//! holders, so the interface lives here.

use crate::crypto::{DatasetKey, DomainKey};
use crate::error::Result;
use crate::id::{DatasetId, DomainId, KeyEpoch, Lsn, WekEpoch};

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

/// The permanent record of a deleted domain key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainTombstone {
    /// The erased domain.
    pub domain: DomainId,
    /// LSN of the `ERASE` record. A restored backup uses LSNs again, so it is unique only together
    /// with [`Self::erased_at_ns`].
    pub erase_lsn: Lsn,
    /// Wall-clock time of the erase, in nanoseconds since the Unix epoch.
    pub erased_at_ns: u64,
    /// Wrapping epoch that was current when the key was deleted. If it is lower than the current
    /// one, a roll has already served this deletion.
    pub wek_epoch: WekEpoch,
}

/// What the key holder said about the wrapping epochs that had to go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderAnswer {
    /// Kind of the holder, for receipts.
    pub holder_kind: String,
    /// The holder's own words, or the reason why it could not answer. Never holds key material.
    pub detail: String,
}

/// A roll that took effect.
#[derive(Debug)]
pub struct KeyRoll {
    /// Wrapping epoch that was current before.
    pub old_epoch: WekEpoch,
    /// Wrapping epoch that is current now.
    pub new_epoch: WekEpoch,
    /// What the holder said about the old ones. It proves nothing by itself: only
    /// [`DomainKeyStore::status`] tells whether a key is destroyed.
    ///
    /// An error as of [`DomainKeyStore::retry_destroy`], which has to be called again then. The roll
    /// itself stands.
    pub answer: Result<HolderAnswer>,
}

/// The keys of one encrypted dataset, with the holder of its wrapping keys.
///
/// Changes are durable when a method returns `Ok`. After an error from a change, the store may
/// refuse every further change until [`Self::reopen`] succeeds. Whatever fails, no wrapping key is
/// destroyed that the stored keys may still need.
pub trait DomainKeyStore: Send {
    /// The dataset these keys belong to.
    fn dataset_id(&self) -> DatasetId;

    /// The dataset key.
    ///
    /// # Errors
    ///
    /// Key holder errors.
    fn dataset_key(&self) -> Result<DatasetKey>;

    /// Every live domain with its key epoch, in ascending order.
    fn live_domains(&self) -> Vec<(DomainId, KeyEpoch)>;

    /// Every erased domain, in ascending order.
    fn tombstones(&self) -> Vec<DomainTombstone>;

    /// The key of a live domain.
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::NotFound`] if the domain is unknown or erased; key holder errors.
    fn domain_key(&self, domain: DomainId) -> Result<DomainKey>;

    /// Creates the key of a new domain.
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::AlreadyExists`] if the store has or had this domain,
    /// [`crate::ErrorKind::InvalidArgument`] at the limit of domains, [`crate::ErrorKind::NoSpace`]
    /// if the store file is full, or holder and I/O errors.
    fn create_domain(&mut self, domain: DomainId) -> Result<KeyEpoch>;

    /// Deletes the keys of `domains` and writes their tombstones. Returns the domains this call
    /// deleted; those that already have a tombstone keep it, so a repeated call is harmless.
    ///
    /// The caller must hold no journal record of these domains that recovery would still decode.
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::NotFound`] if the store has never held one of them; nothing changes then.
    fn delete_domain_keys(
        &mut self,
        domains: &[DomainId],
        erase_lsn: Lsn,
        erased_at_ns: u64,
    ) -> Result<Vec<DomainId>>;

    /// How far the erase of `domain` has provably come, from what the store records.
    fn status(&self, domain: DomainId) -> DomainKeyStatus;

    /// The current wrapping epoch.
    fn current_epoch(&self) -> WekEpoch;

    /// Whether the holder can ever confirm that a wrapping key is destroyed.
    fn can_confirm_destroy(&self) -> bool;

    /// Moves every live key to a new wrapping epoch, then has the old epochs destroyed.
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::NotPermitted`] if too many rolls were interrupted: only
    /// [`Self::confirm_live`] helps. Otherwise the roll did not take effect, or its commit is in
    /// doubt. A failure to destroy the old epochs
    /// is not an error; it is in [`KeyRoll::answer`], and [`Self::needs_reopen`] may be true then.
    fn roll(&mut self) -> Result<KeyRoll>;

    /// Wrapping epochs of interrupted rolls.
    ///
    /// While one of them is before the current epoch, [`Self::status`] reports no deleted key as
    /// destroyed, not even one that it reported before. If the holder no longer has that epoch,
    /// [`Self::retry_destroy`] ends this; otherwise it takes an administrator and
    /// [`Self::confirm_live`]. An epoch after the current one only keeps its number from being used
    /// again.
    fn interrupted_epochs(&self) -> Vec<WekEpoch>;

    /// Whether so many rolls were interrupted that another one is refused until [`Self::confirm_live`].
    fn refuses_rolls(&self) -> bool;

    /// Whether older wrapping epochs are left and the holder has not answered for them: it was not
    /// asked since this value exists, or its last answer was an error.
    fn destruction_pending(&self) -> bool;

    /// Whether an earlier failure makes the store refuse changes until [`Self::reopen`].
    fn needs_reopen(&self) -> bool;

    /// Reads the store again after a change failed, and accepts changes again.
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::Corrupt`] if the store was replaced meanwhile. Holder and I/O errors; the store then still refuses changes.
    fn reopen(&mut self) -> Result<()>;

    /// Saves a copy of the store elsewhere, unless [`Self::copy_saved`], or no place for copies is known.
    ///
    /// [`Self::roll`], [`Self::retry_destroy`] and [`Self::confirm_live`] do this by themselves before
    /// they make older copies useless.
    ///
    /// # Errors
    ///
    /// Errors while saving.
    fn save_copy(&mut self) -> Result<()>;

    /// As [`Self::save_copy`], also if there is one: what was saved is looked at again.
    ///
    /// # Errors
    ///
    /// Errors while saving. Then [`Self::copy_saved`] is false.
    fn renew_copy(&mut self) -> Result<()>;

    /// Whether this value has saved a copy with the current wrapping epoch and every domain.
    fn copy_saved(&self) -> bool;

    /// Asks the holder again for the confirmations that are missing.
    ///
    /// # Errors
    ///
    /// Errors while saving a copy (see [`Self::save_copy`]), before anything is destroyed. Holder
    /// errors, after the confirmations that did arrive were recorded.
    fn retry_destroy(&mut self) -> Result<HolderAnswer>;

    /// Destroys the wrapping epochs of interrupted rolls. The caller states that this store is the
    /// one in use, not a copy: with a copy taken during a roll, this destroys the key of the
    /// original.
    ///
    /// # Errors
    ///
    /// As [`Self::retry_destroy`].
    fn confirm_live(&mut self) -> Result<HolderAnswer>;
}
