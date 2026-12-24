// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The key store file together with its key holder, as the file system uses them (WP-2.5d).

use std::fmt;
use std::sync::Arc;

use nerofs_core::crypto::{
    DatasetKey, DomainKey, DomainKeyStatus, DomainKeyStore, DomainTombstone, HolderAnswer, KeyRoll,
};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch, Lsn, WekEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};

use crate::keyholder::KeyHolder;
use crate::keystore::{FlatKeyStore, RetiredWekOutcome};

/// Makes sure that a copy of the key store file is somewhere else, durably. It is called again with the
/// same contents before older wrapping keys go, and should then look at what it stored.
///
/// See [`crate::KeyCopies`].
pub type SaveCopy = Box<dyn FnMut(&[u8]) -> Result<()> + Send>;

/// A [`FlatKeyStore`] with the [`KeyHolder`] of its wrapping keys.
pub struct HeldKeyStore {
    store: FlatKeyStore,
    holder: Arc<dyn KeyHolder>,
    rng: Box<dyn Rng + Send>,
    save_copy: Option<SaveCopy>,
    /// The wrapping epoch of the last copy that this value saved.
    saved: Option<WekEpoch>,
    /// The holder has not answered since it was last asked, or never was.
    unanswered: bool,
}

impl fmt::Debug for HeldKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldKeyStore")
            .field("dataset_id", &self.store.dataset_id())
            .field("holder", &self.holder.capabilities().kind)
            .finish_non_exhaustive()
    }
}

impl HeldKeyStore {
    /// Joins an open `store` with the `holder` it was opened with.
    #[must_use]
    pub fn new(store: FlatKeyStore, holder: Arc<dyn KeyHolder>, rng: Box<dyn Rng + Send>) -> Self {
        Self {
            store,
            holder,
            rng,
            save_copy: None,
            saved: None,
            unanswered: true,
        }
    }

    /// Has `save` store a copy whenever older wrapping epochs are about to be destroyed.
    ///
    /// Their destruction makes every older copy useless. Without this, the file of the store is the only
    /// way to the dataset until somebody copies it. While `save` fails, no epoch is destroyed. A domain
    /// that is created later is not in the copy, which then does not open the dataset: until the next
    /// one, [`DomainKeyStore::copy_saved`] is false.
    ///
    /// `save` runs while the file system holds its locks for erases: it must not call back into it, or
    /// it waits for itself, and it must not panic. Its errors are shown to whoever advances the erases.
    #[must_use]
    pub fn with_copies(mut self, save: SaveCopy) -> Self {
        self.save_copy = Some(save);
        self
    }

    /// The key store itself.
    #[must_use]
    pub const fn store(&self) -> &FlatKeyStore {
        &self.store
    }

    fn answer(&self, outcomes: &[RetiredWekOutcome]) -> HolderAnswer {
        let detail = outcomes
            .iter()
            .map(|o| {
                let word = if o.receipt.confirmed {
                    "destroyed"
                } else {
                    "not confirmed"
                };
                format!("epoch {}: {word}: {}", o.epoch, o.receipt.detail)
            })
            .collect::<Vec<_>>()
            .join("; ");
        HolderAnswer {
            holder_kind: self.holder.capabilities().kind.to_owned(),
            detail,
        }
    }
}

impl DomainKeyStore for HeldKeyStore {
    fn dataset_id(&self) -> DatasetId {
        self.store.dataset_id()
    }

    fn dataset_key(&self) -> Result<DatasetKey> {
        self.store.unwrap_dataset_key(&*self.holder)
    }

    fn live_domains(&self) -> Vec<(DomainId, KeyEpoch)> {
        self.store.live_domains()
    }

    fn tombstones(&self) -> Vec<DomainTombstone> {
        self.store.tombstones()
    }

    fn domain_key(&self, domain: DomainId) -> Result<DomainKey> {
        self.store.unwrap_domain_key(domain, &*self.holder)
    }

    fn create_domain(&mut self, domain: DomainId) -> Result<KeyEpoch> {
        // Also if it fails, because the outcome may be in doubt. The dataset does not open with a copy that lacks one of its domains.
        self.saved = None;
        self.store
            .create_domain(domain, &*self.holder, &mut *self.rng)
    }

    fn delete_domain_keys(
        &mut self,
        domains: &[DomainId],
        erase_lsn: Lsn,
        erased_at_ns: u64,
    ) -> Result<Vec<DomainId>> {
        // A dataset that is opened with the copy would have the keys again.
        self.saved = None;
        self.store
            .delete_domain_keys(domains, erase_lsn, erased_at_ns)
    }

    fn status(&self, domain: DomainId) -> DomainKeyStatus {
        self.store.domain_key_status(domain)
    }

    fn current_epoch(&self) -> WekEpoch {
        self.store.current_epoch()
    }

    fn can_confirm_destroy(&self) -> bool {
        self.holder.capabilities().can_confirm_destroy
    }

    fn roll(&mut self) -> Result<KeyRoll> {
        self.unanswered = true;
        let (old_epoch, new_epoch) = self.store.replace_wek(&*self.holder, &mut *self.rng)?;
        let answer = self.retry_destroy();
        Ok(KeyRoll {
            old_epoch,
            new_epoch,
            answer,
        })
    }

    fn interrupted_epochs(&self) -> Vec<WekEpoch> {
        self.store.interrupted_epochs().iter().copied().collect()
    }

    fn refuses_rolls(&self) -> bool {
        self.store.refuses_rolls(&*self.holder)
    }

    fn destruction_pending(&self) -> bool {
        self.unanswered && self.store.has_outstanding_epoch()
    }

    fn needs_reopen(&self) -> bool {
        self.store.needs_reopen()
    }

    fn reopen(&mut self) -> Result<()> {
        self.saved = None;
        self.store.reopen(&*self.holder)
    }

    fn save_copy(&mut self) -> Result<()> {
        if self.copy_saved() {
            return Ok(());
        }
        self.renew_copy()
    }

    fn renew_copy(&mut self) -> Result<()> {
        if let Some(save) = &mut self.save_copy {
            self.saved = None;
            if self.store.needs_reopen() {
                return Err(Error::new(
                    ErrorKind::Io,
                    "an earlier key store commit failed, so there is nothing sure to copy",
                ));
            }
            save(&self.store.encode_snapshot()?)?;
            self.saved = Some(self.store.current_epoch());
        }
        Ok(())
    }

    fn copy_saved(&self) -> bool {
        self.saved == Some(self.store.current_epoch())
    }

    fn retry_destroy(&mut self) -> Result<HolderAnswer> {
        self.unanswered = true;
        if self.store.has_outstanding_epoch() {
            // Not `save_copy`: an earlier one may be gone or damaged by now.
            self.renew_copy()?;
        }
        let outcomes = self.store.destroy_retired_weks(&*self.holder)?;
        self.unanswered = false;
        Ok(self.answer(&outcomes))
    }

    fn confirm_live(&mut self) -> Result<HolderAnswer> {
        self.unanswered = true;
        self.renew_copy()?;
        let outcomes = self.store.destroy_interrupted_weks(&*self.holder)?;
        self.unanswered = false;
        Ok(self.answer(&outcomes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyholder::{LocalSealedKeyHolder, MemoryKeyHolder};
    use nerofs_core::ErrorKind;
    use nerofs_core::crypto::SecretKey;
    use nerofs_core::rand::SeededRng;

    const DS: DatasetId = DatasetId::from_bytes([0x07; 16]);
    const DOM_A: DomainId = DomainId::from_bytes([0xa1; 16]);
    const DOM_B: DomainId = DomainId::from_bytes([0xb2; 16]);

    fn private_dir(parent: &std::path::Path, name: &str) -> std::path::PathBuf {
        let dir = parent.join(name);
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn held(dir: std::path::PathBuf, holder: Arc<dyn KeyHolder>) -> Box<dyn DomainKeyStore> {
        let mut rng = SeededRng::new(1);
        let store = FlatKeyStore::init(DS, &*holder, dir, &mut rng).unwrap();
        Box::new(HeldKeyStore::new(store, holder, Box::new(rng)))
    }

    #[test]
    fn an_erase_runs_through_the_interface() {
        let tmp = tempfile::tempdir().unwrap();
        let holder: Arc<dyn KeyHolder> = Arc::new(MemoryKeyHolder::new());
        let mut keys = held(private_dir(tmp.path(), "keys"), holder);
        assert_eq!(keys.dataset_id(), DS);
        assert!(keys.can_confirm_destroy());
        keys.create_domain(DOM_B).unwrap();
        let epoch = keys.create_domain(DOM_A).unwrap();
        assert_eq!(keys.live_domains(), vec![(DOM_A, epoch), (DOM_B, epoch)]);
        let survivor = keys.domain_key(DOM_B).unwrap();
        let dataset = keys.dataset_key().unwrap();

        let first = keys.current_epoch();
        let deleted = keys.delete_domain_keys(&[DOM_A], Lsn::new(9), 77).unwrap();
        assert_eq!(deleted, vec![DOM_A]);
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::KeysDeleted);
        let tombstone = DomainTombstone {
            domain: DOM_A,
            erase_lsn: Lsn::new(9),
            erased_at_ns: 77,
            wek_epoch: first,
        };
        assert_eq!(keys.tombstones(), vec![tombstone]);

        let roll = keys.roll().unwrap();
        assert_eq!(
            (roll.old_epoch, roll.new_epoch),
            (first, keys.current_epoch())
        );
        let answer = roll.answer.unwrap();
        assert!(!answer.holder_kind.is_empty());
        assert!(answer.detail.contains(": destroyed: "));
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::Destroyed);
        assert_eq!(
            keys.domain_key(DOM_A).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        let same = |a: &SecretKey, b: &SecretKey| a.as_bytes() == b.as_bytes();
        assert!(same(
            keys.domain_key(DOM_B).unwrap().secret(),
            survivor.secret()
        ));
        assert!(same(keys.dataset_key().unwrap().secret(), dataset.secret()));
        keys.reopen().unwrap();
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::Destroyed);
    }

    /// A holder that dies in the middle of the first roll: it creates the epoch, then fails once.
    struct DiesOnce(MemoryKeyHolder, std::sync::atomic::AtomicU32);

    impl DiesOnce {
        fn dying(&self) -> Result<()> {
            let left = &self.1;
            if left.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                return Ok(());
            }
            left.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Err(nerofs_core::Error::new(ErrorKind::Io, "injected failure"))
        }
    }

    impl KeyHolder for DiesOnce {
        fn capabilities(&self) -> crate::KeyHolderCaps {
            self.0.capabilities()
        }
        fn create_wek(&self, ds: DatasetId, epoch: WekEpoch, rng: &mut dyn Rng) -> Result<()> {
            self.0.create_wek(ds, epoch, rng)
        }
        fn wek_exists(&self, ds: DatasetId, epoch: WekEpoch) -> Result<bool> {
            self.0.wek_exists(ds, epoch)
        }
        fn wrap(
            &self,
            ds: DatasetId,
            epoch: WekEpoch,
            aad: &[u8],
            plaintext: &[u8],
            rng: &mut dyn Rng,
        ) -> Result<Vec<u8>> {
            self.dying()?;
            self.0.wrap(ds, epoch, aad, plaintext, rng)
        }
        fn unwrap(&self, ds: DatasetId, e: WekEpoch, aad: &[u8], w: &[u8]) -> Result<Vec<u8>> {
            self.0.unwrap(ds, e, aad, w)
        }
        fn destroy_wek(&self, ds: DatasetId, e: WekEpoch) -> Result<crate::DestroyReceipt> {
            self.dying()?;
            self.0.destroy_wek(ds, e)
        }
    }

    #[test]
    fn an_interrupted_roll_is_visible_and_ends_with_confirm_live() {
        let tmp = tempfile::tempdir().unwrap();
        let holder = Arc::new(DiesOnce(MemoryKeyHolder::new(), 0.into()));
        let mut keys = held(private_dir(tmp.path(), "keys"), Arc::clone(&holder) as _);
        keys.create_domain(DOM_A).unwrap();
        // One failure for the wrap, one for the cleanup.
        holder.1.store(2, std::sync::atomic::Ordering::SeqCst);
        assert!(keys.roll().is_err());
        let interrupted = keys.interrupted_epochs();
        assert_eq!(interrupted, vec![WekEpoch::new(2)]);
        keys.delete_domain_keys(&[DOM_A], Lsn::new(9), 77).unwrap();
        keys.roll().unwrap();
        keys.retry_destroy().unwrap();
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::KeysDeleted);
        assert_eq!(keys.interrupted_epochs(), interrupted);
        keys.confirm_live().unwrap();
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::Destroyed);
        assert!(keys.interrupted_epochs().is_empty());
    }

    /// A failed destruction stays pending until the holder has answered, whoever asked.
    #[test]
    fn a_failed_destruction_is_pending() {
        let tmp = tempfile::tempdir().unwrap();
        let holder = Arc::new(DiesOnce(MemoryKeyHolder::new(), 0.into()));
        let mut keys = held(private_dir(tmp.path(), "keys"), Arc::clone(&holder) as _);
        let die = |times| holder.1.store(times, std::sync::atomic::Ordering::SeqCst);
        keys.create_domain(DOM_A).unwrap();
        keys.roll().unwrap();
        assert!(!keys.destruction_pending());
        // One failure for the wrap, one for the cleanup: the epoch stays and needs a decision.
        die(2);
        assert!(keys.roll().is_err());
        keys.roll().unwrap();
        for ask in [
            |keys: &mut dyn DomainKeyStore| keys.confirm_live(),
            |keys: &mut dyn DomainKeyStore| keys.retry_destroy(),
        ] {
            die(1);
            assert!(ask(&mut *keys).is_err());
            assert!(keys.destruction_pending());
        }
        keys.retry_destroy().unwrap();
        assert!(!keys.destruction_pending());
    }

    /// Between the new epoch and the end of the old one, a copy goes out. As long as that fails, the
    /// older copies stay usable.
    #[test]
    fn no_epoch_is_destroyed_before_a_copy_is_saved() {
        let tmp = tempfile::tempdir().unwrap();
        let holder = Arc::new(MemoryKeyHolder::new());
        let mut rng = SeededRng::new(1);
        let dir = private_dir(tmp.path(), "keys");
        let store = FlatKeyStore::init(DS, &*holder, &dir, &mut rng).unwrap();
        let first = store.current_epoch();
        let copies = Arc::new(std::sync::Mutex::new((true, Vec::new())));
        let (out, there) = (Arc::clone(&copies), Arc::clone(&holder));
        let save = move |copy: &[u8]| {
            let (broken, saved) = &mut *out.lock().unwrap();
            if *broken {
                return Err(nerofs_core::Error::new(
                    ErrorKind::NoSpace,
                    "backup is full",
                ));
            }
            let in_time = !saved.is_empty() || there.wek_exists(DS, first).unwrap();
            assert!(in_time, "too late for a copy");
            saved.push(copy.to_vec());
            Ok(())
        };
        let keys = HeldKeyStore::new(store, Arc::clone(&holder) as _, Box::new(rng));
        let mut keys = keys.with_copies(Box::new(save));
        assert!(!keys.copy_saved());
        keys.create_domain(DOM_A).unwrap();
        keys.create_domain(DOM_B).unwrap();
        keys.delete_domain_keys(&[DOM_A], Lsn::new(9), 77).unwrap();
        // Nothing to destroy, nothing to save.
        keys.retry_destroy().unwrap();

        let roll = keys.roll().unwrap();
        assert_eq!(roll.answer.unwrap_err().kind(), ErrorKind::NoSpace);
        assert!(holder.wek_exists(DS, first).unwrap());
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::KeysDeleted);
        assert!(keys.retry_destroy().is_err());
        assert!(keys.confirm_live().is_err());
        assert!(holder.wek_exists(DS, first).unwrap());

        copies.lock().unwrap().0 = false;
        keys.retry_destroy().unwrap();
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::Destroyed);
        assert!(!holder.wek_exists(DS, first).unwrap());
        keys.confirm_live().unwrap();
        keys.save_copy().unwrap();
        assert!(keys.copy_saved());
        let saved = copies.lock().unwrap().1.clone();
        assert_eq!(saved.len(), 2, "looked at before each destruction");
        // Nor does one that lacks a domain.
        assert!(keys.copy_saved());
        keys.create_domain(DomainId::from_bytes([0x77; 16]))
            .unwrap();
        assert!(!keys.copy_saved());
        keys.save_copy().unwrap();
        assert!(keys.copy_saved());
        // A copy from before the next roll does not count after it.
        copies.lock().unwrap().0 = true;
        assert!(!keys.destruction_pending());
        assert!(keys.roll().unwrap().answer.is_err());
        assert!(keys.destruction_pending());
        assert!(!keys.copy_saved());

        // The copy is a complete store.
        let survivor = keys.domain_key(DOM_B).unwrap();
        drop(keys);
        let restored = private_dir(tmp.path(), "restored");
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            if entry.metadata().unwrap().len() > 0 {
                let to = restored.join(entry.file_name());
                std::fs::copy(entry.path(), &to).unwrap();
                std::fs::write(&to, &saved[0]).unwrap();
            }
        }
        let copy = FlatKeyStore::open(DS, restored, &*holder).unwrap();
        let key = copy.unwrap_domain_key(DOM_B, &*holder).unwrap();
        assert_eq!(key.secret().as_bytes(), survivor.secret().as_bytes());
        assert_eq!(copy.domain_key_status(DOM_A), DomainKeyStatus::KeysDeleted);
    }

    #[test]
    fn a_holder_that_cannot_confirm_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let holder = LocalSealedKeyHolder::open(
            private_dir(tmp.path(), "holder"),
            SecretKey::from_bytes([0x3c; 32]),
        )
        .unwrap();
        let mut keys = held(private_dir(tmp.path(), "keys"), Arc::new(holder));
        assert!(!keys.can_confirm_destroy());
        keys.create_domain(DOM_A).unwrap();
        keys.delete_domain_keys(&[DOM_A], Lsn::new(9), 77).unwrap();
        let roll = keys.roll().unwrap();
        assert!(roll.answer.unwrap().detail.contains("not confirmed"));
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::KeysDeleted);
        // It answered, although the epoch counts as outstanding for ever.
        assert!(!keys.destruction_pending());
        keys.retry_destroy().unwrap();
        keys.confirm_live().unwrap();
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::KeysDeleted);
    }
}
