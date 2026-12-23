// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Per-dataset cryptographic context for schema v2 encrypted datasets (`WP-2.1b`, `ADR-0014`).
//!
//! Pure and deterministic: zero I/O, zero `unsafe`, all randomness flows through the injected
//! [`Rng`]. Unwrapped keys live only in memory inside `zeroize`-on-drop wrappers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use nerofs_core::crypto::{
    DatasetKey, DatasetSubkeys, DomainKey, DomainKeyStore, DomainSubkeys, derive_dataset_subkeys,
    derive_domain_subkeys,
};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};

#[cfg(test)]
thread_local! {
    /// The next [`DatasetCrypto::seal_domains`] of this thread fails and leaves the keys usable.
    pub(crate) static FAIL_SEAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Live domain subkeys, and the domains that left the namespace.
struct DomainKeys {
    live: BTreeMap<(DomainId, KeyEpoch), Arc<DomainSubkeys>>,
    /// Domains that no client operation may use any more. Their keys still serve the records logged
    /// before the seal.
    sealed: BTreeSet<DomainId>,
    /// Domains whose keys are gone.
    erased: BTreeSet<DomainId>,
}

/// In-memory key context shared by a dataset's VFS, overlay, applier, and journal record codec.
pub struct DatasetCrypto {
    dataset_id: DatasetId,
    default_domain: DomainId,
    default_epoch: KeyEpoch,
    dataset_subkeys: DatasetSubkeys,
    domains: RwLock<DomainKeys>,
    /// Set by [`Self::bar_all`].
    all_barred: AtomicBool,
    rng: Mutex<Box<dyn Rng>>,
}

impl fmt::Debug for DatasetCrypto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatasetCrypto")
            .field("dataset_id", &self.dataset_id)
            .field("default_domain", &self.default_domain)
            .field("default_epoch", &self.default_epoch)
            .finish_non_exhaustive()
    }
}

impl DatasetCrypto {
    /// Creates a crypto context for an encrypted dataset with its initial root domain key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if HKDF subkey derivation fails.
    pub fn new_single_domain(
        dataset_id: DatasetId,
        default_domain: DomainId,
        dataset_key: &DatasetKey,
        domain_key: &DomainKey,
        rng: Box<dyn Rng>,
    ) -> Result<Self> {
        let dataset_subkeys = derive_dataset_subkeys(dataset_key, dataset_id)?;
        let root_subkeys = Arc::new(derive_domain_subkeys(
            domain_key,
            default_domain,
            KeyEpoch::INITIAL,
        )?);
        let mut map = BTreeMap::new();
        map.insert((default_domain, KeyEpoch::INITIAL), root_subkeys);
        Ok(Self {
            dataset_id,
            default_domain,
            default_epoch: KeyEpoch::INITIAL,
            dataset_subkeys,
            domains: RwLock::new(DomainKeys {
                live: map,
                sealed: BTreeSet::new(),
                erased: BTreeSet::new(),
            }),
            all_barred: AtomicBool::new(false),
            rng: Mutex::new(rng),
        })
    }

    /// The context for everything `store` holds: a key for each live domain, and every domain with a
    /// tombstone marked as erased. The domain of the dataset may be erased too, so that such an erase
    /// can be finished after a restart.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if the store does not know `default_domain`; key holder
    /// and derivation errors.
    pub fn from_key_store(
        store: &dyn DomainKeyStore,
        default_domain: DomainId,
        rng: Box<dyn Rng>,
    ) -> Result<Self> {
        let dataset_id = store.dataset_id();
        let mut live = BTreeMap::new();
        for (domain, epoch) in store.live_domains() {
            let subkeys = derive_domain_subkeys(&store.domain_key(domain)?, domain, epoch)?;
            live.insert((domain, epoch), Arc::new(subkeys));
        }
        let erased: BTreeSet<DomainId> = store.tombstones().iter().map(|t| t.domain).collect();
        if !erased.contains(&default_domain) && !live.keys().any(|(d, _)| *d == default_domain) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "the key store does not know the domain of the dataset",
            ));
        }
        Ok(Self {
            dataset_id,
            default_domain,
            default_epoch: KeyEpoch::INITIAL,
            dataset_subkeys: derive_dataset_subkeys(&store.dataset_key()?, dataset_id)?,
            domains: RwLock::new(DomainKeys {
                live,
                sealed: BTreeSet::new(),
                erased,
            }),
            all_barred: AtomicBool::new(false),
            rng: Mutex::new(rng),
        })
    }

    /// Dataset id this context is bound to.
    #[must_use]
    pub const fn dataset_id(&self) -> DatasetId {
        self.dataset_id
    }

    /// Root dataset domain id.
    #[must_use]
    pub const fn default_domain(&self) -> DomainId {
        self.default_domain
    }

    /// Default key epoch for newly created records.
    #[must_use]
    pub const fn default_epoch(&self) -> KeyEpoch {
        self.default_epoch
    }

    /// Dataset-level subkeys (`metadata` and `pack`).
    #[must_use]
    pub const fn dataset_subkeys(&self) -> &DatasetSubkeys {
        &self.dataset_subkeys
    }

    /// Registers derived subkeys for an additional `(domain_id, key_epoch)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::PermissionDenied`] if the domain was erased (see
    /// [`Self::erase_domain_keys`]), or [`ErrorKind::Io`] on derivation failure or poisoned lock.
    pub fn register_domain(
        &self,
        domain_id: DomainId,
        key_epoch: KeyEpoch,
        domain_key: &DomainKey,
    ) -> Result<()> {
        let subkeys = Arc::new(derive_domain_subkeys(domain_key, domain_id, key_epoch)?);
        let mut map = self
            .domains
            .write()
            .map_err(|_| Error::new(ErrorKind::Io, "domain key map lock poisoned"))?;
        if map.erased.contains(&domain_id) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "domain was erased; its key cannot be registered again",
            ));
        }
        map.live.insert((domain_id, key_epoch), subkeys);
        Ok(())
    }

    /// Bars `domains` from every client operation, for the lifetime of this context (ADR-0014 D7
    /// `Sealed`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if the lock is poisoned.
    pub fn seal_domains(&self, domains: &[DomainId]) -> Result<()> {
        #[cfg(test)]
        if FAIL_SEAL.take() {
            return Err(Error::new(ErrorKind::Io, "injected seal failure"));
        }
        self.domains
            .write()
            .map_err(|_| Error::new(ErrorKind::Io, "domain key map lock poisoned"))?
            .sealed
            .extend(domains.iter().copied());
        Ok(())
    }

    /// Bars every domain from every client operation, for the lifetime of this context: for a seal
    /// that is in the journal but failed here. It cannot fail itself.
    pub fn bar_all(&self) {
        self.all_barred.store(true, Ordering::SeqCst);
    }

    fn check_not_all_barred(&self, kind: ErrorKind) -> Result<()> {
        if self.all_barred.load(Ordering::SeqCst) {
            return Err(Error::new(
                kind,
                "an erase could not be sealed; restart the server",
            ));
        }
        Ok(())
    }

    /// Every domain that was sealed for an erase or whose key was erased.
    ///
    /// # Errors
    ///
    /// Lock poison errors, or [`ErrorKind::Unavailable`] after [`Self::bar_all`]: nothing is known
    /// about the data then, so a scrub must not count it as damage.
    pub fn barred_domains(&self) -> Result<BTreeSet<DomainId>> {
        self.check_not_all_barred(ErrorKind::Unavailable)?;
        let map = self
            .domains
            .read()
            .map_err(|_| Error::new(ErrorKind::Io, "domain key map lock poisoned"))?;
        Ok(map.sealed.iter().chain(&map.erased).copied().collect())
    }

    /// Whether `domain_id` was sealed for an erase or its key was erased.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if the lock is poisoned, or after [`Self::bar_all`].
    pub fn is_domain_sealed(&self, domain_id: DomainId) -> Result<bool> {
        self.check_not_all_barred(ErrorKind::Io)?;
        let map = self
            .domains
            .read()
            .map_err(|_| Error::new(ErrorKind::Io, "domain key map lock poisoned"))?;
        Ok(map.sealed.contains(&domain_id) || map.erased.contains(&domain_id))
    }

    /// Drops every subkey of `domains` and marks them erased, for the lifetime of this context
    /// (ADR-0014 D7 `KeysDeleted`).
    ///
    /// Also used at open for every domain the key store has tombstoned. The key bytes are zeroized
    /// when the last [`Arc`] goes: an operation already holding subkeys can still finish, so the
    /// caller must stop new operations on these domains first.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if the lock is poisoned.
    pub fn erase_domain_keys(&self, domains: &[DomainId]) -> Result<()> {
        let mut map = self
            .domains
            .write()
            .map_err(|_| Error::new(ErrorKind::Io, "domain key map lock poisoned"))?;
        map.erased.extend(domains.iter().copied());
        let DomainKeys { live, erased, .. } = &mut *map;
        live.retain(|(domain, _), _| !erased.contains(domain));
        Ok(())
    }

    /// Whether the key of `domain_id` was erased, as opposed to merely not registered.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if the lock is poisoned.
    pub fn is_domain_erased(&self, domain_id: DomainId) -> Result<bool> {
        let map = self
            .domains
            .read()
            .map_err(|_| Error::new(ErrorKind::Io, "domain key map lock poisoned"))?;
        Ok(map.erased.contains(&domain_id))
    }

    /// Looks up derived subkeys for `(domain_id, key_epoch)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::PermissionDenied`] if the domain key is absent (e.g. erased or
    /// missing), or [`ErrorKind::Io`] if the lock is poisoned.
    pub fn domain_subkeys(
        &self,
        domain_id: DomainId,
        key_epoch: KeyEpoch,
    ) -> Result<Arc<DomainSubkeys>> {
        let map = self
            .domains
            .read()
            .map_err(|_| Error::new(ErrorKind::Io, "domain key map lock poisoned"))?;
        map.live
            .get(&(domain_id, key_epoch))
            .cloned()
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::PermissionDenied,
                    "domain key not available (missing or erased)",
                )
            })
    }

    /// The key epoch under which new data of `domain_id` is sealed: the highest registered one.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::PermissionDenied`] if the domain has no key here, or [`ErrorKind::Io`]
    /// if the lock is poisoned.
    pub fn write_epoch(&self, domain_id: DomainId) -> Result<KeyEpoch> {
        let map = self
            .domains
            .read()
            .map_err(|_| Error::new(ErrorKind::Io, "domain key map lock poisoned"))?;
        map.live
            .range((domain_id, KeyEpoch::new(0))..=(domain_id, KeyEpoch::new(u32::MAX)))
            .next_back()
            .map(|(&(_, epoch), _)| epoch)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::PermissionDenied,
                    "domain key not available (missing or erased)",
                )
            })
    }

    /// Keeps the key map as it is while the guard lives.
    #[cfg(test)]
    pub(crate) fn hold_keys(&self) -> impl Drop + '_ {
        self.domains.read().unwrap()
    }

    /// Runs `f` with exclusive access to the injected RNG.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if the RNG mutex is poisoned, or whatever error `f` returns.
    pub fn with_rng<T>(&self, f: impl FnOnce(&mut dyn Rng) -> Result<T>) -> Result<T> {
        let mut guard = self
            .rng
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "dataset crypto RNG lock poisoned"))?;
        f(&mut **guard)
    }
}

#[cfg(test)]
mod tests {
    use nerofs_core::rand::SeededRng;

    use super::*;

    const ROOT: DomainId = DomainId::from_bytes([1; 16]);
    const DIR: DomainId = DomainId::from_bytes([2; 16]);

    #[test]
    fn erased_domain_keys_are_dropped_and_stay_out() {
        let mut rng = SeededRng::new(1);
        let k_ds = DatasetKey::random(&mut rng).unwrap();
        let k_root = DomainKey::random(&mut rng).unwrap();
        let k_dir = DomainKey::random(&mut rng).unwrap();
        let c = DatasetCrypto::new_single_domain(
            DatasetId::from_bytes([9; 16]),
            ROOT,
            &k_ds,
            &k_root,
            Box::new(SeededRng::new(2)),
        )
        .unwrap();
        let next = KeyEpoch::new(1);
        c.register_domain(DIR, KeyEpoch::INITIAL, &k_dir).unwrap();
        c.register_domain(DIR, next, &k_dir).unwrap();
        assert_eq!(c.write_epoch(DIR).unwrap(), next);
        assert_eq!(c.write_epoch(ROOT).unwrap(), KeyEpoch::INITIAL);
        let held = Arc::downgrade(&c.domain_subkeys(DIR, next).unwrap());
        assert!(held.upgrade().is_some());
        assert!(!c.is_domain_erased(DIR).unwrap());

        // A sealed domain keeps its key for the records logged before.
        c.seal_domains(&[DIR]).unwrap();
        assert!(c.is_domain_sealed(DIR).unwrap());
        assert!(!c.is_domain_sealed(ROOT).unwrap());
        assert!(!c.is_domain_erased(DIR).unwrap());
        assert!(c.domain_subkeys(DIR, next).is_ok());

        c.erase_domain_keys(&[DIR]).unwrap();
        assert!(held.upgrade().is_none(), "the subkeys must be dropped");
        for epoch in [KeyEpoch::INITIAL, next] {
            assert_eq!(
                c.domain_subkeys(DIR, epoch).unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
        }
        assert!(c.is_domain_erased(DIR).unwrap());
        assert_eq!(
            c.register_domain(DIR, next, &k_dir).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert!(!c.is_domain_erased(ROOT).unwrap());
        assert!(c.domain_subkeys(ROOT, KeyEpoch::INITIAL).is_ok());
        c.erase_domain_keys(&[ROOT]).unwrap();
        assert!(c.is_domain_sealed(ROOT).unwrap(), "erased without a seal");
    }
}
