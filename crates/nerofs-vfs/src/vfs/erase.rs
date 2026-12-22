// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Erase domains (ADR-0014, `plan/phase-2/WP-2.5d.md` §5): directories with a key of their own.
//!
//! An erase is a job in the erase ledger. [`Vfs::request_erase`] writes it, [`Vfs::advance_erases`]
//! moves it, one journal record for each step (ADR-0014 D7). From the seal on, every operation that
//! reaches an inode of the domain answers `Stale`: see [`super::overlay::live_inode`].
//!
//! A domain is created in two steps, the key first and then the journal record. A crash between
//! them leaves a key that nothing uses, never a directory without its key.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nerofs_core::crypto::DomainKeyStore;
use nerofs_core::id::{DomainId, InodeId, Lsn};
use nerofs_core::principal::Principal;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::erase::{
    DEFAULT_ERASE_DELAY_NS, EraseAction, EraseJob, EraseState, MAX_ERASE_DOMAINS,
};
use nerofs_metadata::schema::{DomainKind, DomainRecord, DomainState, FileType, InodeRecord};

use super::ops::{bump, corrupt, dir_inode, named_inode, touch_dir};
use super::overlay::{
    find_entry_of, get_domain, get_domain_root, get_domains, get_erase_job, get_erase_jobs,
    has_entries, has_xattrs, live_inode,
};
use super::{Vfs, poisoned};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::record::{EraseSeal, EraseStep, Record, Removal, SetDomain};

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

/// How to erase a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EraseOptions {
    /// Time in which the request can be cancelled, by the wall clock of the server. Zero is allowed.
    pub delay: Duration,
}

impl Default for EraseOptions {
    /// The delay of ADR-0014 D7: 24 hours.
    fn default() -> Self {
        Self {
            delay: Duration::from_nanos(DEFAULT_ERASE_DELAY_NS),
        }
    }
}

/// What one call of [`Vfs::advance_erases`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EraseProgress {
    /// The jobs that moved, in their new state.
    pub moved: Vec<EraseJob>,
    /// When the next step is due, in nanoseconds since the Unix epoch, if one is planned.
    pub next_at_ns: Option<u64>,
}

/// `root` and every domain nested in it that is not sealed yet, by the domain table.
fn nested_domains(table: &[(DomainId, DomainRecord)], root: DomainId) -> Vec<DomainId> {
    let mut children: BTreeMap<DomainId, Vec<DomainId>> = BTreeMap::new();
    for (id, row) in table {
        if let Some(parent) = row.parent_domain
            && !row.state.is_sealed()
        {
            children.entry(parent).or_default().push(*id);
        }
    }
    let mut found = vec![root];
    let mut at = 0;
    while let Some(domain) = found.get(at) {
        // Taking the list out also ends a loop in a damaged table.
        let nested = children.remove(domain).unwrap_or_default();
        found.extend(nested);
        at += 1;
    }
    found
}

/// The domains around `domain`, from the inside out.
fn outer_domains(table: &[(DomainId, DomainRecord)], domain: DomainId) -> Vec<DomainId> {
    let parent_of = |id| {
        let at = table.binary_search_by_key(&id, |(id, _)| *id).ok()?;
        table.get(at)?.1.parent_domain
    };
    std::iter::successors(parent_of(domain), |&id| parent_of(id))
        .take(MAX_ERASE_DOMAINS)
        .collect()
}

/// The rows of the domain table after `job` took its step.
fn rows_after<R: ReadTxn>(
    r: &R,
    job: &EraseJob,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<DomainRecord>> {
    job.covered_domains()
        .iter()
        .map(|domain| {
            let row = get_domain(r, *domain, crypto)?
                .ok_or_else(|| corrupt("erase job names an unknown domain"))?;
            Ok(DomainRecord {
                state: job.domain_state(),
                erase_lsn: job.seal_lsn,
                ..row
            })
        })
        .collect()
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
                .filter(|(_, row)| !row.state.is_sealed())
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

    /// The wall clock in nanoseconds since the Unix epoch.
    fn now_ns(&self) -> u64 {
        u64::try_from(self.inner.clock.now().as_unix_nanos()).unwrap_or(0)
    }

    /// Requests the erase of `domain` with everything nested in it. Nothing changes for clients until
    /// the delay has passed and [`Self::advance_erases`] seals the job. Acknowledged `local-durable`.
    ///
    /// # Errors
    ///
    /// `Unsupported` as for [`Self::set_directory_domain`]; `ReadOnly`; `NotFound` for an unknown
    /// domain; `NotPermitted` if it is being erased already, or a domain around it or inside it is;
    /// `InvalidArgument` for a delay that overflows the clock.
    pub fn request_erase(
        &self,
        _cap: &EraseCapability,
        domain: DomainId,
        options: EraseOptions,
    ) -> Result<EraseJob> {
        self.domain_keys()?;
        let delay = u64::try_from(options.delay.as_nanos())
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "erase delay is too long"))?;
        let job = {
            let lock = self.begin()?;
            let id = self.next_lsn(&lock);
            let crypto = self.inner.crypto.as_deref();
            let step = self.with_view(|v| {
                let table = get_domains(v, crypto)?;
                let state_of = |id: &DomainId| {
                    let at = table.binary_search_by_key(id, |(id, _)| *id).ok()?;
                    table.get(at).map(|(_, row)| row.state)
                };
                match state_of(&domain) {
                    None => return Err(Error::new(ErrorKind::NotFound, "no such erase domain")),
                    Some(DomainState::Active) => {}
                    Some(_) => return Err(refused("the domain is already being erased")),
                }
                let mut related = nested_domains(&table, domain);
                related.extend(outer_domains(&table, domain));
                if related
                    .iter()
                    .any(|d| state_of(d) == Some(DomainState::Requested))
                {
                    return Err(refused(
                        "the erase of a domain around or inside this one is already requested",
                    ));
                }
                let job = EraseJob::request(id, domain, self.now_ns(), delay)?;
                let rows = rows_after(v, &job, crypto)?;
                Ok(EraseStep { job, rows })
            })?;
            let job = step.job.clone();
            self.log(&lock, Record::EraseRequest(step))?;
            job
        };
        self.make_durable()?;
        Ok(job)
    }

    /// Cancels the erase `id`, which is possible until it is sealed. Acknowledged `local-durable`.
    ///
    /// # Errors
    ///
    /// `ReadOnly`; `NotFound` for an unknown job; `InvalidArgument` once it is sealed or cancelled.
    pub fn cancel_erase(&self, _cap: &EraseCapability, id: Lsn) -> Result<EraseJob> {
        let job = {
            let lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let step = self.with_view(|v| {
                let job = get_erase_job(v, id, crypto)?
                    .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such erase"))?
                    .cancel(self.now_ns())?;
                let rows = rows_after(v, &job, crypto)?;
                Ok(EraseStep { job, rows })
            })?;
            let job = step.job.clone();
            self.log(&lock, Record::EraseCancel(step))?;
            job
        };
        self.make_durable()?;
        Ok(job)
    }

    /// Every erase of the dataset, finished and cancelled ones included, oldest first.
    ///
    /// # Errors
    ///
    /// Engine or decryption errors.
    pub fn list_erases(&self) -> Result<Vec<EraseJob>> {
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| get_erase_jobs(v, crypto))
    }

    /// Takes every step that is due. The caller repeats this at [`EraseProgress::next_at_ns`]. A crash
    /// at any point is harmless: the next call continues.
    ///
    /// # Errors
    ///
    /// `Unsupported` as for [`Self::set_directory_domain`]; `ReadOnly`; engine errors.
    pub fn advance_erases(&self) -> Result<EraseProgress> {
        self.domain_keys()?;
        let _one_at_a_time = self
            .inner
            .erase_lock
            .lock()
            .map_err(|_| poisoned("erase"))?;
        self.inner.failures.check_mutable()?;
        let mut progress = EraseProgress::default();
        for job in self.list_erases()? {
            // Only the first step is wired so far: a sealed job stays where it is.
            if job.state != EraseState::Requested {
                continue;
            }
            match job.next_action(self.now_ns(), 0, false) {
                EraseAction::Seal => progress.moved.extend(self.seal_erase(job.id)?),
                EraseAction::WaitUntil(at) => {
                    let next = progress.next_at_ns.map_or(at, |next| next.min(at));
                    progress.next_at_ns = Some(next);
                }
                _ => {}
            }
        }
        Ok(progress)
    }

    /// Seals the requested erase `id`: its domains leave the namespace, durably and for good. `None`
    /// if the request was cancelled meanwhile.
    fn seal_erase(&self, id: Lsn) -> Result<Option<EraseJob>> {
        let (crypto, _) = self.domain_keys()?;
        let job = {
            let lock = self.begin()?;
            let seal_lsn = self.next_lsn(&lock);
            let seal = self.with_view(|v| {
                let requested = get_erase_job(v, id, Some(crypto))?
                    .filter(|job| job.state == EraseState::Requested);
                let Some(requested) = requested else {
                    return Ok(None);
                };
                let domains = nested_domains(&get_domains(v, Some(crypto))?, requested.root);
                let job = requested.seal(seal_lsn, self.now_ns(), domains)?;
                let rows = rows_after(v, &job, Some(crypto))?;
                let entry = self.root_entry(v, job.root)?;
                let step = EraseStep { job, rows };
                Ok(Some(EraseSeal { step, entry }))
            })?;
            let Some(seal) = seal else {
                return Ok(None);
            };
            let job = seal.step.job.clone();
            self.log(&lock, Record::Erase(seal))?;
            // Before the lock goes, so that no later record can reach these domains.
            crypto.seal_domains(&job.domains)?;
            job
        };
        self.make_durable()?;
        Ok(Some(job))
    }

    /// The removal of the directory entry of the root of `domain`. `None` if there is nothing to
    /// remove: the domain of the dataset, or a directory that is gone or, after the restore of a
    /// snapshot, belongs to the domain around it.
    fn root_entry<R: ReadTxn>(&self, r: &R, domain: DomainId) -> Result<Option<Removal>> {
        let crypto = self.inner.crypto.as_deref();
        let Some(dir) = get_domain_root(r, domain, crypto)? else {
            return Ok(None);
        };
        let Some(inode) = live_inode(r, dir, crypto)?.filter(|i| i.domain_id == domain) else {
            return Ok(None);
        };
        let parent = inode
            .parent
            .ok_or_else(|| corrupt("directory without a parent"))?;
        let mut parent_inode = named_inode(r, parent, crypto)?;
        let (name, cookie) = find_entry_of(r, parent, parent_inode.domain_id, dir, crypto)?
            .ok_or_else(|| corrupt("domain root has no entry in its parent directory"))?;
        touch_dir(&mut parent_inode, self.inner.clock.now(), -1, -1)?;
        Ok(Some(Removal {
            parent,
            name,
            victim: dir,
            cookie,
            parent_inode,
        }))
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
