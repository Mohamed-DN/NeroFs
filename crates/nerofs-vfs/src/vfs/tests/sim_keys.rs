// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! A key store in memory that survives a simulated crash. The real one lives in `nerofs-security`,
//! which this crate may not depend on, not even for tests (`scripts/check-crate-graph.sh`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use nerofs_core::crypto::{
    DatasetKey, DomainKey, DomainKeyStatus, DomainKeyStore, DomainTombstone, HolderAnswer, KeyRoll,
};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch, Lsn, WekEpoch};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::{Error, ErrorKind, Result};

use super::DATASET;
use crate::crypto::DatasetCrypto;
use crate::vfs::KeyStoreHandle;

/// The domain of the dataset.
pub(super) const DEFAULT: DomainId = DomainId::from_bytes([0x21; 16]);

struct State {
    dataset_key: DatasetKey,
    live: BTreeMap<DomainId, (KeyEpoch, DomainKey)>,
    tombstones: BTreeMap<DomainId, DomainTombstone>,
    current: WekEpoch,
    /// Earlier wrapping epochs that the holder has not confirmed as destroyed.
    outstanding: BTreeSet<WekEpoch>,
    rng: SeededRng,
    fault: Option<Fault>,
    needs_reopen: bool,
    on_delete: Option<Box<dyn Fn() + Send>>,
    on_create: Option<Box<dyn FnOnce() + Send>>,
}

/// How the next deletion of keys fails.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    /// Nothing was written.
    Refused,
    /// The keys are gone, but the caller cannot know. The store refuses changes until it is reopened.
    InDoubt,
}

/// Handle to the simulated store; clones share it.
#[derive(Clone)]
pub(super) struct SimKeys(Arc<Mutex<State>>);

impl SimKeys {
    pub(super) fn new(seed: u64) -> Self {
        let mut rng = SeededRng::new(seed);
        let dataset_key = DatasetKey::random(&mut rng).unwrap();
        let domain_key = DomainKey::random(&mut rng).unwrap();
        Self(Arc::new(Mutex::new(State {
            dataset_key,
            live: BTreeMap::from([(DEFAULT, (KeyEpoch::INITIAL, domain_key))]),
            tombstones: BTreeMap::new(),
            current: WekEpoch::new(1),
            outstanding: BTreeSet::new(),
            rng,
            fault: None,
            needs_reopen: false,
            on_delete: None,
            on_create: None,
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    pub(super) fn fail_next_delete(&self, fault: Fault) {
        self.state().fault = Some(fault);
    }

    /// Runs `check` whenever keys are about to be deleted.
    pub(super) fn on_delete(&self, check: impl Fn() + Send + 'static) {
        self.state().on_delete = Some(Box::new(check));
    }

    /// Runs `change` when the next key is created.
    pub(super) fn on_create(&self, change: impl FnOnce() + Send + 'static) {
        self.state().on_create = Some(Box::new(change));
    }

    /// Loses the key of `domain`, as a copy of the store from before that domain does.
    pub(super) fn forget(&self, domain: DomainId) {
        self.state().live.remove(&domain).unwrap();
    }

    /// Forgets that `domain` was erased, as an older copy of the store does.
    pub(super) fn undo_delete(&self, domain: DomainId) {
        let mut s = self.state();
        s.tombstones.remove(&domain);
        let key = DomainKey::random(&mut s.rng).unwrap();
        s.live.insert(domain, (KeyEpoch::INITIAL, key));
    }

    pub(super) fn handle(&self) -> KeyStoreHandle {
        KeyStoreHandle::new(self.clone())
    }

    /// A key context with everything the store holds, as after a restart.
    pub(super) fn crypto(&self) -> Arc<DatasetCrypto> {
        let rng = SeededRng::new(self.state().rng.next_u64().unwrap());
        let crypto = DatasetCrypto::from_key_store(self, DEFAULT, Box::new(rng)).unwrap();
        Arc::new(crypto)
    }
}

impl DomainKeyStore for SimKeys {
    fn dataset_id(&self) -> DatasetId {
        DATASET
    }

    fn dataset_key(&self) -> Result<DatasetKey> {
        Ok(self.state().dataset_key.clone_secret())
    }

    fn live_domains(&self) -> Vec<(DomainId, KeyEpoch)> {
        self.state()
            .live
            .iter()
            .map(|(d, (e, _))| (*d, *e))
            .collect()
    }

    fn tombstones(&self) -> Vec<DomainTombstone> {
        self.state().tombstones.values().copied().collect()
    }

    fn domain_key(&self, domain: DomainId) -> Result<DomainKey> {
        self.state()
            .live
            .get(&domain)
            .map(|(_, key)| key.clone_secret())
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such domain key"))
    }

    fn create_domain(&mut self, domain: DomainId) -> Result<KeyEpoch> {
        let change = self.state().on_create.take();
        if let Some(change) = change {
            change();
        }
        let mut s = self.state();
        if s.needs_reopen {
            return Err(Error::new(ErrorKind::Io, "key store refuses changes"));
        }
        if s.live.contains_key(&domain) || s.tombstones.contains_key(&domain) {
            return Err(Error::new(ErrorKind::AlreadyExists, "domain exists"));
        }
        let key = DomainKey::random(&mut s.rng)?;
        s.live.insert(domain, (KeyEpoch::INITIAL, key));
        Ok(KeyEpoch::INITIAL)
    }

    fn delete_domain_keys(
        &mut self,
        domains: &[DomainId],
        erase_lsn: Lsn,
        erased_at_ns: u64,
    ) -> Result<Vec<DomainId>> {
        let mut s = self.state();
        if let Some(check) = &s.on_delete {
            check();
        }
        if s.needs_reopen || s.fault == Some(Fault::Refused) {
            s.fault = None;
            return Err(Error::new(ErrorKind::Io, "key store refuses changes"));
        }
        let known = |d| s.live.contains_key(d) || s.tombstones.contains_key(d);
        if !domains.iter().all(known) {
            return Err(Error::new(ErrorKind::NotFound, "no such domain key"));
        }
        let wek_epoch = s.current;
        let mut deleted = Vec::new();
        for &domain in domains {
            if s.live.remove(&domain).is_some() {
                let tombstone = DomainTombstone {
                    domain,
                    erase_lsn,
                    erased_at_ns,
                    wek_epoch,
                };
                s.tombstones.insert(domain, tombstone);
                deleted.push(domain);
            }
        }
        if s.fault.take().is_some() {
            s.needs_reopen = true;
            return Err(Error::new(ErrorKind::Io, "commit in doubt"));
        }
        Ok(deleted)
    }

    fn status(&self, domain: DomainId) -> DomainKeyStatus {
        let s = self.state();
        match s.tombstones.get(&domain) {
            _ if s.live.contains_key(&domain) => DomainKeyStatus::Live,
            None => DomainKeyStatus::Unknown,
            Some(t) if t.wek_epoch < s.current && s.outstanding.is_empty() => {
                DomainKeyStatus::Destroyed
            }
            Some(_) => DomainKeyStatus::KeysDeleted,
        }
    }

    fn current_epoch(&self) -> WekEpoch {
        self.state().current
    }

    fn can_confirm_destroy(&self) -> bool {
        true
    }

    fn roll(&mut self) -> Result<KeyRoll> {
        let old_epoch = self.state().current;
        let new_epoch = WekEpoch::new(old_epoch.get() + 1);
        {
            let mut s = self.state();
            s.outstanding.insert(old_epoch);
            s.current = new_epoch;
        }
        let answer = self.retry_destroy()?;
        Ok(KeyRoll {
            old_epoch,
            new_epoch,
            answer,
        })
    }

    fn interrupted_epochs(&self) -> Vec<WekEpoch> {
        Vec::new()
    }

    fn needs_reopen(&self) -> bool {
        self.state().needs_reopen
    }

    fn reopen(&mut self) -> Result<()> {
        self.state().needs_reopen = false;
        Ok(())
    }

    fn retry_destroy(&mut self) -> Result<HolderAnswer> {
        self.state().outstanding.clear();
        Ok(HolderAnswer {
            holder_kind: "sim".to_owned(),
            detail: "destroyed".to_owned(),
        })
    }

    fn confirm_live(&mut self) -> Result<HolderAnswer> {
        self.retry_destroy()
    }
}
