// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The key store file together with its key holder, as the file system uses them (WP-2.5d).

use std::fmt;
use std::sync::Arc;

use nerofs_core::Result;
use nerofs_core::crypto::{
    DatasetKey, DomainKey, DomainKeyStatus, DomainKeyStore, DomainTombstone, HolderAnswer, KeyRoll,
};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch, Lsn, WekEpoch};
use nerofs_core::rand::Rng;

use crate::keyholder::KeyHolder;
use crate::keystore::{FlatKeyStore, RetiredWekOutcome};

/// A [`FlatKeyStore`] with the [`KeyHolder`] of its wrapping keys.
pub struct HeldKeyStore {
    store: FlatKeyStore,
    holder: Arc<dyn KeyHolder>,
    rng: Box<dyn Rng + Send>,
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
        Self { store, holder, rng }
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
        self.answer_text(detail)
    }

    fn answer_text(&self, detail: String) -> HolderAnswer {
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
        self.store
            .create_domain(domain, &*self.holder, &mut *self.rng)
    }

    fn delete_domain_keys(
        &mut self,
        domains: &[DomainId],
        erase_lsn: Lsn,
        erased_at_ns: u64,
    ) -> Result<Vec<DomainId>> {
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
        let done = self.store.roll_wek(&*self.holder, &mut *self.rng)?;
        let answer = match &done.destruction {
            Ok(outcomes) => self.answer(outcomes),
            Err(e) => self.answer_text(format!("the old epochs are not all destroyed yet: {e}")),
        };
        Ok(KeyRoll {
            old_epoch: done.old_epoch,
            new_epoch: done.new_epoch,
            answer,
        })
    }

    fn interrupted_epochs(&self) -> Vec<WekEpoch> {
        self.store.interrupted_epochs().iter().copied().collect()
    }

    fn needs_reopen(&self) -> bool {
        self.store.needs_reopen()
    }

    fn reopen(&mut self) -> Result<()> {
        self.store.reopen(&*self.holder)
    }

    fn retry_destroy(&mut self) -> Result<HolderAnswer> {
        let outcomes = self.store.destroy_retired_weks(&*self.holder)?;
        Ok(self.answer(&outcomes))
    }

    fn confirm_live(&mut self) -> Result<HolderAnswer> {
        let outcomes = self.store.destroy_interrupted_weks(&*self.holder)?;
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
        assert!(!roll.answer.holder_kind.is_empty());
        assert!(roll.answer.detail.contains(": destroyed: "));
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
        assert!(roll.answer.detail.contains("not confirmed"));
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::KeysDeleted);
        keys.retry_destroy().unwrap();
        keys.confirm_live().unwrap();
        assert_eq!(keys.status(DOM_A), DomainKeyStatus::KeysDeleted);
    }
}
