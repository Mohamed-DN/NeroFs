// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Per-dataset cryptographic context for schema v2 encrypted datasets (`WP-2.1b`, `ADR-0014`).
//!
//! Pure and deterministic: zero I/O, zero `unsafe`, all randomness flows through the injected
//! [`Rng`]. Unwrapped keys live only in memory inside `zeroize`-on-drop wrappers.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

use nerofs_core::crypto::{
    DatasetKey, DatasetSubkeys, DomainKey, DomainSubkeys, derive_dataset_subkeys,
    derive_domain_subkeys,
};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};

/// In-memory key context shared by a dataset's VFS, overlay, applier, and journal record codec.
pub struct DatasetCrypto {
    dataset_id: DatasetId,
    default_domain: DomainId,
    default_epoch: KeyEpoch,
    dataset_subkeys: DatasetSubkeys,
    domains: RwLock<BTreeMap<(DomainId, KeyEpoch), Arc<DomainSubkeys>>>,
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
            domains: RwLock::new(map),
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
    /// Returns [`ErrorKind::Io`] on derivation failure or poisoned lock.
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
        map.insert((domain_id, key_epoch), subkeys);
        Ok(())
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
        map.get(&(domain_id, key_epoch)).cloned().ok_or_else(|| {
            Error::new(
                ErrorKind::PermissionDenied,
                "domain key not available (missing or erased)",
            )
        })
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
