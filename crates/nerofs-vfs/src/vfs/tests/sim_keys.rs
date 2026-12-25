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
use super::crash::{Countdown, Io};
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
    /// Epochs of rolls that ended before the store had them as its current one.
    interrupted: BTreeSet<WekEpoch>,
    /// The highest epoch that was ever used.
    last: WekEpoch,
    rolls: u32,
    asked: u32,
    holder: Holder,
    saves_copies: bool,
    /// The wrapping epoch of the last copy.
    saved: Option<WekEpoch>,
    copy_fails: bool,
    unanswered: bool,
    copies_tried: u32,
    power: Option<Arc<Countdown>>,
    hidden_epoch: Option<WekEpoch>,
    rng: SeededRng,
    fault: Option<Fault>,
    needs_reopen: bool,
    reopen_fails: bool,
    on_delete: Option<Box<dyn Fn() + Send>>,
    on_ask: Option<Box<dyn Fn() + Send>>,
    on_create: Option<Box<dyn FnOnce() + Send>>,
}

/// How many rolls can be interrupted before the store refuses another.
pub(super) const MAX_INTERRUPTED: usize = 5;

/// How the next deletion of keys fails.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    /// Nothing was written.
    Refused,
    /// The keys are gone, but the caller cannot know. The store refuses changes until it is reopened.
    InDoubt,
}

/// What the key holder can do.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Holder {
    /// Destroys and confirms.
    Confirms,
    /// Destroys, but can never confirm it.
    CannotConfirm,
    /// The same, and it fails at the moment.
    CannotConfirmNorAnswer,
    /// Creates keys, but does not destroy any at the moment.
    KeepsOldKeys,
    /// Fails before a roll takes effect.
    Down,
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
            interrupted: BTreeSet::new(),
            last: WekEpoch::new(1),
            rolls: 0,
            asked: 0,
            holder: Holder::Confirms,
            saves_copies: true,
            saved: None,
            copy_fails: false,
            unanswered: false,
            copies_tried: 0,
            power: None,
            hidden_epoch: None,
            rng,
            fault: None,
            needs_reopen: false,
            reopen_fails: false,
            on_delete: None,
            on_ask: None,
            on_create: None,
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    pub(super) fn fail_next_delete(&self, fault: Fault) {
        self.state().fault = Some(fault);
    }

    pub(super) fn set_holder(&self, holder: Holder) {
        self.state().holder = holder;
    }

    pub(super) fn save_no_copies(&self) {
        self.state().saves_copies = false;
    }

    /// Knows of no copy, as after a restart. A new one succeeds or not.
    pub(super) fn forget_copy(&self, fails: bool) {
        let mut s = self.state();
        (s.saved, s.copy_fails) = (None, fails);
    }

    /// Refuses changes until it is reopened. The last roll shows only then, as if its commit had
    /// reached the disk with an error.
    pub(super) fn hide_last_roll(&self) {
        let mut s = self.state();
        s.hidden_epoch = Some(s.current);
        s.current = WekEpoch::new(s.current.get() - 1);
        s.needs_reopen = true;
    }

    pub(super) fn copies_tried(&self) -> u32 {
        self.state().copies_tried
    }

    /// Goes back to the first wrapping epoch, before any key was deleted, together with its holder.
    pub(super) fn restore_first_epoch(&self) {
        let mut s = self.state();
        (s.current, s.last) = (WekEpoch::new(1), WekEpoch::new(1));
        s.outstanding.clear();
    }

    /// Becomes the copy that the last roll saved: the epoch before is still to be destroyed, and nobody
    /// knows whether there is another copy.
    pub(super) fn restore_saved_copy(&self) {
        let mut s = self.state();
        let before = WekEpoch::new(s.current.get() - 1);
        s.outstanding.insert(before);
        (s.unanswered, s.saved) = (true, None);
    }

    /// How many rolls were tried.
    pub(super) fn rolls(&self) -> u32 {
        self.state().rolls
    }

    /// How often the holder was asked to destroy old keys.
    pub(super) fn asked(&self) -> u32 {
        self.state().asked
    }

    /// Refuses changes until the store is reopened, as after a write in doubt.
    pub(super) fn doubt(&self) {
        self.state().needs_reopen = true;
    }

    /// Whether a reopen fails from now on.
    pub(super) fn fail_reopen(&self, fails: bool) {
        self.state().reopen_fails = fails;
    }

    /// Runs `check` whenever keys are about to be deleted.
    pub(super) fn on_delete(&self, check: impl Fn() + Send + 'static) {
        self.state().on_delete = Some(Box::new(check));
    }

    /// Runs `wait` whenever the holder is asked to destroy old keys.
    pub(super) fn on_ask(&self, wait: impl Fn() + Send + 'static) {
        self.state().on_ask = Some(Box::new(wait));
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

    /// How many earlier epochs may still exist.
    pub(super) fn outstanding(&self) -> usize {
        self.state().left()
    }

    /// Counts every access to the store and its holder on `power`.
    pub(super) fn set_power(&self, power: Arc<Countdown>) {
        self.state().power = Some(power);
    }

    /// What a new process knows after the old one died.
    pub(super) fn restart(&self) {
        let mut s = self.state();
        (s.needs_reopen, s.unanswered, s.saved) = (false, true, None);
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

impl State {
    /// How many earlier epochs may still exist.
    fn left(&self) -> usize {
        self.outstanding.len() + self.interrupted.range(..self.current).count()
    }

    /// The next access to the disk or to the key holder, which the process may not live to see.
    fn tick(&self) -> Result<()> {
        self.power.as_ref().map_or(Ok(()), |cd| cd.tick(Io::Keys))
    }

    /// The end of a commit that is durable already.
    fn committed(&mut self) -> Result<()> {
        let end = self.tick();
        self.needs_reopen |= end.is_err();
        end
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
        s.tick()?;
        let key = DomainKey::random(&mut s.rng)?;
        s.live.insert(domain, (KeyEpoch::INITIAL, key));
        s.saved = None;
        s.committed()?;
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
        s.tick()?;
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
        s.committed()?;
        Ok(deleted)
    }

    fn status(&self, domain: DomainId) -> DomainKeyStatus {
        let s = self.state();
        match s.tombstones.get(&domain) {
            _ if s.live.contains_key(&domain) => DomainKeyStatus::Live,
            None => DomainKeyStatus::Unknown,
            Some(t) if t.wek_epoch < s.current && s.left() == 0 => DomainKeyStatus::Destroyed,
            Some(_) => DomainKeyStatus::KeysDeleted,
        }
    }

    fn current_epoch(&self) -> WekEpoch {
        self.state().current
    }

    fn can_confirm_destroy(&self) -> bool {
        !matches!(
            self.state().holder,
            Holder::CannotConfirm | Holder::CannotConfirmNorAnswer
        )
    }

    fn save_copy(&mut self) -> Result<()> {
        let mut s = self.state();
        if !s.saves_copies || s.saved == Some(s.current) {
            return Ok(());
        }
        s.copies_tried += 1;
        s.tick()?;
        if s.copy_fails {
            return Err(Error::new(ErrorKind::NoSpace, "no space for a copy"));
        }
        s.saved = Some(s.current);
        Ok(())
    }

    fn renew_copy(&mut self) -> Result<()> {
        self.state().saved = None;
        self.save_copy()
    }

    fn copy_saved(&self) -> bool {
        let s = self.state();
        s.saved == Some(s.current)
    }

    fn roll(&mut self) -> Result<KeyRoll> {
        let (old_epoch, new_epoch) = {
            let mut s = self.state();
            s.unanswered = true;
            if s.needs_reopen {
                return Err(Error::new(ErrorKind::Io, "key store refuses changes"));
            }
            if s.interrupted.len() >= MAX_INTERRUPTED {
                return Err(Error::new(ErrorKind::NotPermitted, "too many rolls"));
            }
            s.rolls += 1;
            let (old_epoch, new_epoch) = (s.current, WekEpoch::new(s.last.get() + 1));
            s.tick()?;
            // The intent is recorded, then the holder creates the epoch.
            s.last = new_epoch;
            s.interrupted.insert(new_epoch);
            s.committed()?;
            s.tick()?;
            if s.holder == Holder::Down {
                return Err(Error::new(ErrorKind::Unavailable, "holder is down"));
            }
            s.outstanding.insert(old_epoch);
            s.current = new_epoch;
            s.interrupted.remove(&new_epoch);
            s.committed()?;
            (old_epoch, new_epoch)
        };
        let answer = self.retry_destroy();
        Ok(KeyRoll {
            old_epoch,
            new_epoch,
            answer,
        })
    }

    fn interrupted_epochs(&self) -> Vec<WekEpoch> {
        self.state().interrupted.iter().copied().collect()
    }

    fn refuses_rolls(&self) -> bool {
        self.state().interrupted.len() >= MAX_INTERRUPTED
    }

    fn destruction_pending(&self) -> bool {
        let s = self.state();
        s.unanswered && s.left() > 0
    }

    fn needs_reopen(&self) -> bool {
        self.state().needs_reopen
    }

    fn reopen(&mut self) -> Result<()> {
        let mut s = self.state();
        if s.reopen_fails {
            return Err(Error::new(ErrorKind::Io, "key store cannot be read"));
        }
        s.needs_reopen = false;
        if let Some(epoch) = s.hidden_epoch.take() {
            s.current = epoch;
        }
        Ok(())
    }

    fn retry_destroy(&mut self) -> Result<HolderAnswer> {
        self.state().unanswered = true;
        if !self.state().outstanding.is_empty() {
            self.save_copy()?;
        }
        let mut s = self.state();
        s.asked += 1;
        s.tick()?;
        if let Some(wait) = &s.on_ask {
            wait();
        }
        let detail = match s.holder {
            Holder::Confirms => {
                // Destroyed, but not recorded yet.
                s.tick()?;
                s.outstanding.clear();
                s.committed()?;
                "destroyed"
            }
            Holder::CannotConfirm => "deleted, unconfirmed",
            Holder::KeepsOldKeys | Holder::Down | Holder::CannotConfirmNorAnswer => {
                return Err(Error::new(ErrorKind::Unavailable, "holder keeps old keys"));
            }
        };
        s.unanswered = false;
        Ok(HolderAnswer {
            holder_kind: "sim".to_owned(),
            detail: detail.to_owned(),
        })
    }

    fn confirm_live(&mut self) -> Result<HolderAnswer> {
        if self.state().needs_reopen {
            return Err(Error::new(ErrorKind::Io, "key store refuses changes"));
        }
        let answer = self.retry_destroy()?;
        let mut s = self.state();
        s.interrupted.clear();
        s.committed()?;
        Ok(answer)
    }
}
