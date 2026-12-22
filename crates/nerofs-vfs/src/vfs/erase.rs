// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Erase domains (ADR-0014, `plan/phase-2/WP-2.5d.md` §5): directories with a key of their own.
//!
//! A domain is created in two steps, the key first and then the journal record. A crash between
//! them leaves a key that nothing uses, never a directory without its key.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use nerofs_core::crypto::DomainKeyStore;
use nerofs_core::id::{DomainId, InodeId, Lsn};
use nerofs_core::principal::Principal;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::erase::MAX_ERASE_DOMAINS;
use nerofs_metadata::schema::{DomainKind, DomainRecord, DomainState, FileType, InodeRecord};

use super::ops::{bump, corrupt, dir_inode};
use super::overlay::{get_domain, get_domain_root, get_domains, has_entries, has_xattrs};
use super::{Vfs, poisoned};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::record::{Record, SetDomain};

/// The key store of a dataset, shared between the [`Vfs`] and its owner.
#[derive(Clone)]
pub struct KeyStoreHandle(Arc<Mutex<dyn DomainKeyStore>>);

impl KeyStoreHandle {
    /// Wraps `store`.
    #[must_use]
    pub fn new(store: impl DomainKeyStore + 'static) -> Self {
        Self(Arc::new(Mutex::new(store)))
    }

    /// Exclusive access to the store.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] if a panic poisoned the lock.
    pub fn lock(&self) -> Result<MutexGuard<'_, dyn DomainKeyStore + 'static>> {
        self.0.lock().map_err(|_| poisoned("key store"))
    }
}

impl fmt::Debug for KeyStoreHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyStoreHandle")
    }
}

/// Permission to create and erase domains. Every call that needs it takes it explicitly, so that no
/// protocol request can reach one by accident. A separate role comes with Phase 4.
#[derive(Debug)]
pub struct EraseCapability(());

impl EraseCapability {
    /// The capability of the administrator `p`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotPermitted`] for anyone but uid 0.
    pub fn for_administrator(p: &Principal) -> Result<Self> {
        if p.is_root() {
            Ok(Self(()))
        } else {
            Err(Error::new(
                ErrorKind::NotPermitted,
                "only the administrator may manage erase domains",
            ))
        }
    }
}

/// One erase domain of a dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainInfo {
    /// The domain.
    pub id: DomainId,
    /// Whole dataset or directory.
    pub kind: DomainKind,
    /// How far an erase of it has come.
    pub state: DomainState,
    /// The domain that contains it (`None` for the domain of the dataset).
    pub parent: Option<DomainId>,
    /// The directory it was set on. That directory may be gone, or belong to another domain after
    /// the restore of a snapshot.
    pub root: Option<InodeId>,
}

/// Whether directory `dir` with the row `inode` is where its domain begins.
pub(super) fn is_domain_root<R: ReadTxn>(
    r: &R,
    dir: InodeId,
    inode: &InodeRecord,
    crypto: Option<&DatasetCrypto>,
) -> Result<bool> {
    Ok(inode.file_type == FileType::Directory
        && get_domain_root(r, inode.domain_id, crypto)? == Some(dir))
}

fn refused(message: &'static str) -> Error {
    Error::new(ErrorKind::NotPermitted, message)
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// The keys, for a dataset that can have erase domains.
    fn domain_keys(&self) -> Result<(&DatasetCrypto, &KeyStoreHandle)> {
        match (&self.inner.crypto, &self.inner.options.key_store) {
            (Some(crypto), Some(store)) if self.inner.data.uses_carve_cursor() => {
                Ok((crypto, store))
            }
            _ => Err(Error::new(
                ErrorKind::Unsupported,
                "erase domains need an encrypted dataset in object mode with its key store",
            )),
        }
    }

    /// Checks that `dir` can become the root of a new domain; returns its row.
    fn check_new_domain(&self, dir: InodeId) -> Result<InodeRecord> {
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| {
            let inode = dir_inode(v, dir, crypto)?;
            if dir == InodeId::ROOT {
                return Err(refused("the root directory has the domain of the dataset"));
            }
            if is_domain_root(v, dir, &inode, crypto)? {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "the directory already has a domain of its own",
                ));
            }
            if has_entries(v, dir)? {
                return Err(Error::new(
                    ErrorKind::DirectoryNotEmpty,
                    "only an empty directory can get a domain of its own",
                ));
            }
            // Their names and values are sealed under the key of the outer domain.
            if has_xattrs(v, dir)? {
                return Err(refused(
                    "a directory with extended attributes cannot get a domain of its own",
                ));
            }
            if self.inner.state.open_count(dir) > 0 {
                return Err(refused("the directory is open"));
            }
            let outer = get_domain(v, inode.domain_id, crypto)?
                .ok_or_else(|| corrupt("directory belongs to an unknown domain"))?;
            if outer.state != DomainState::Active {
                return Err(refused("the surrounding domain is being erased"));
            }
            let live = get_domains(v, crypto)?
                .iter()
                .filter(|(_, row)| {
                    matches!(row.state, DomainState::Active | DomainState::Requested)
                })
                .count();
            if live >= MAX_ERASE_DOMAINS {
                return Err(Error::new(
                    ErrorKind::NoSpace,
                    "the dataset has the largest number of domains",
                ));
            }
            Ok(inode)
        })
    }

    /// Gives the empty directory `dir` an erase domain, and so a key, of its own. Everything created
    /// below it from now on can be made unreadable for good, everywhere, by erasing that domain.
    /// Acknowledged `local-durable`.
    ///
    /// # Errors
    ///
    /// `Unsupported` without encryption, object mode or a key store; `ReadOnly`; `Stale`,
    /// `NotADirectory`, `DirectoryNotEmpty`; `AlreadyExists` for a domain root; `NotPermitted` for
    /// the root directory, a directory with extended attributes, or inside a domain that is being
    /// erased; `NoSpace` at the limit of domains; key store errors.
    pub fn set_directory_domain(&self, _cap: &EraseCapability, dir: InodeId) -> Result<DomainId> {
        let (crypto, store) = self.domain_keys()?;
        self.inner.failures.check_mutable()?;
        self.check_new_domain(dir)?;
        // The key holder may be a server elsewhere, so it is asked before the mutation lock is
        // taken. If the directory changes meanwhile, a key stays behind that nothing uses.
        let domain = crypto.with_rng(|rng| DomainId::random(rng))?;
        let epoch = {
            let mut store = store.lock()?;
            let epoch = store.create_domain(domain)?;
            crypto.register_domain(domain, epoch, &store.domain_key(domain)?)?;
            epoch
        };
        {
            let lock = self.begin()?;
            let mut inode = self.check_new_domain(dir)?;
            let row = DomainRecord {
                kind: DomainKind::Directory,
                state: DomainState::Active,
                key_epoch: epoch,
                parent_domain: Some(inode.domain_id),
                create_lsn: self.next_lsn(&lock),
                erase_lsn: Lsn::ZERO,
            };
            inode.domain_id = domain;
            inode.key_epoch = epoch;
            inode.ctime = self.inner.clock.now();
            bump(&mut inode)?;
            self.log(&lock, Record::SetDomain(SetDomain { dir, inode, row }))?;
        }
        self.make_durable()?;
        Ok(domain)
    }

    /// Every erase domain of the dataset, erased ones included.
    ///
    /// # Errors
    ///
    /// Engine or decryption errors.
    pub fn list_domains(&self) -> Result<Vec<DomainInfo>> {
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| {
            get_domains(v, crypto)?
                .into_iter()
                .map(|(id, row)| {
                    Ok(DomainInfo {
                        id,
                        kind: row.kind,
                        state: row.state,
                        parent: row.parent_domain,
                        root: get_domain_root(v, id, crypto)?,
                    })
                })
                .collect()
        })
    }
}
