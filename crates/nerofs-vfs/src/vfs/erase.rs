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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nerofs_core::crypto::{DomainKeyStore, DomainTombstone};
use nerofs_core::id::{DomainId, InodeId, KeyEpoch, Lsn};
use nerofs_core::principal::Principal;
use nerofs_core::time::{Clock, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_journal::{Journal, Record as JournalRecord};
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::erase::{DEFAULT_ERASE_DELAY_NS, EraseJob, EraseState, MAX_ERASE_DOMAINS};
use nerofs_metadata::schema::{
    DomainKind, DomainRecord, DomainState, FileType, FormatRecord, INCOMPAT_ERASE_DOMAINS,
    InodeRecord, carved_key, checkpoint_key, decode_carved_lsn, decode_data_lsn,
};

use super::erase_keys::{HolderRetry, retry_at};
use super::ops::{bump, corrupt, dir_inode, touch_dir};
use super::overlay::{
    Kv, effect_kvs, find_entry_of, get_domain, get_domain_root, get_domains, get_erase_job,
    get_erase_jobs, get_inode, has_entries, has_xattrs,
};
use super::recovery::log_at_open;
use super::snapshot::require_no_hold;
use super::{FailureCause, Vfs, poisoned};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::record::{self, EraseSeal, EraseStep, Record, Removal, SetDomain, domain_entry_effects};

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

    /// [`Self::lock`] for a change of the store, which it refuses after a write in doubt until it was
    /// opened again.
    pub(super) fn lock_for_change(&self) -> Result<MutexGuard<'_, dyn DomainKeyStore + 'static>> {
        let mut store = self.lock()?;
        if store.needs_reopen() {
            store.reopen()?;
        }
        Ok(store)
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

/// A step that failed, in most cases because the key store or its key holder refused it. The job stays
/// where it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraseFailure {
    /// The job.
    pub id: Lsn,
    /// Kind of the error.
    pub kind: ErrorKind,
    /// Its message. Never holds key material.
    pub message: String,
}

/// What one call of [`Vfs::advance_erases`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EraseProgress {
    /// The jobs that took a step, as they are now.
    pub moved: Vec<EraseJob>,
    /// The jobs that could not take a step that is due. If the key store could not be copied after a roll,
    /// or keeps an old epoch that no job waits for, the last rolled job stands for it.
    pub failed: Vec<EraseFailure>,
    /// When the next step is due, in nanoseconds since the Unix epoch, if one is planned.
    pub next_at_ns: Option<u64>,
}

impl EraseProgress {
    pub(super) fn wake_at(&mut self, at_ns: u64) {
        self.next_at_ns = self.next_at_ns.into_iter().chain([at_ns]).min();
    }

    pub(super) fn fail(&mut self, id: Lsn, error: &Error) {
        self.failed.push(EraseFailure {
            id,
            kind: error.kind(),
            message: error.message().to_owned(),
        });
    }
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

/// The removal of the directory entry of the root of `domain`. `None` if there is nothing to remove:
/// the domain of the dataset, a directory that is gone or, after the restore of a snapshot, belongs
/// to the domain around it, or an entry in a directory that is erased itself.
fn root_entry<R: ReadTxn>(
    r: &R,
    domain: DomainId,
    now: Timestamp,
    crypto: &DatasetCrypto,
) -> Result<Option<Removal>> {
    let Some(dir) = get_domain_root(r, domain, Some(crypto))? else {
        return Ok(None);
    };
    let Some(inode) = get_inode(r, dir, Some(crypto))?.filter(|i| i.domain_id == domain) else {
        return Ok(None);
    };
    let parent = inode
        .parent
        .ok_or_else(|| corrupt("directory without a parent"))?;
    let mut parent_inode = get_inode(r, parent, Some(crypto))?
        .ok_or_else(|| corrupt("domain root without its parent directory"))?;
    if crypto.is_domain_sealed(parent_inode.domain_id)? {
        return Ok(None);
    }
    let (name, cookie) = find_entry_of(r, parent, parent_inode.domain_id, dir, Some(crypto))?
        .ok_or_else(|| corrupt("domain root has no entry in its parent directory"))?;
    touch_dir(&mut parent_inode, now, -1, -1)?;
    Ok(Some(Removal {
        parent,
        name,
        victim: dir,
        cookie,
        parent_inode,
    }))
}

/// Hides the domains that only the key store shows as erased, for a read-only open, which cannot seal
/// them again: bars them and everything nested in them, and returns what takes their roots out of
/// their parent directories.
pub(super) fn hide_erased<R: ReadTxn>(
    r: &R,
    now: Timestamp,
    casefold: bool,
    crypto: &DatasetCrypto,
) -> Result<Vec<Kv>> {
    let mut parents: BTreeMap<InodeId, InodeRecord> = BTreeMap::new();
    let mut kvs = Vec::new();
    let table = get_domains(r, Some(crypto))?;
    for (domain, row) in &table {
        if row.state.is_sealed() || !crypto.is_domain_erased(*domain)? {
            continue;
        }
        crypto.seal_domains(&nested_domains(&table, *domain))?;
        let Some(mut entry) = root_entry(r, *domain, now, crypto)? else {
            continue;
        };
        // Several of them may share a parent, which counts them all.
        if let Some(parent) = parents.get(&entry.parent) {
            entry.parent_inode = parent.clone();
            touch_dir(&mut entry.parent_inode, now, -1, -1)?;
        }
        parents.insert(entry.parent, entry.parent_inode.clone());
        for effect in domain_entry_effects(&entry) {
            kvs.extend(effect_kvs(&effect, Some(crypto), casefold)?);
        }
    }
    Ok(kvs)
}

/// Brings metadata and key store of different age to the state of the newer one (brief §5.5): the
/// keys of `undead` are deleted again, and every domain that the key store has erased and the
/// metadata shows as live is sealed again, in one job for each erase. [`Vfs::advance_erases`]
/// continues these jobs like any other.
///
/// An erase takes everything nested in its domain (ADR-0014 D1), also a domain that the metadata of
/// that time did not have, because it came from another backup. Such a domain still has its key,
/// which goes with this job.
pub(super) fn erase_again<E: MetadataEngine, D: JournalDir, S: DataStore + ?Sized>(
    engine: &E,
    journal: &mut Journal<D>,
    data: &S,
    crypto: &DatasetCrypto,
    store: &KeyStoreHandle,
    undead: Vec<(DomainId, Lsn)>,
    clock: &dyn Clock,
) -> Result<()> {
    let now = clock.now();
    let now_ns = u64::try_from(now.as_unix_nanos()).unwrap_or(0);
    let mut store = store.lock_for_change()?;
    for (domain, erase_lsn) in undead {
        tracing::warn!(%domain, "deleting the key of an erased domain from an older key store again");
        store.delete_domain_keys(&[domain], erase_lsn, now_ns)?;
    }
    let mut dead = store.tombstones();
    drop(store);
    // A restored backup uses LSNs again, so only the time tells two erases apart for sure. A domain
    // that was erased before the one around it is sealed first and then left out.
    dead.sort_by_key(|t| (t.erased_at_ns, t.erase_lsn, t.domain));
    let same_erase = |a: &DomainTombstone, b: &DomainTombstone| {
        (a.erased_at_ns, a.erase_lsn) == (b.erased_at_ns, b.erase_lsn)
    };
    for group in dead.chunk_by(same_erase) {
        for tombstone in group {
            let root = tombstone.domain;
            let snap = engine.read()?;
            let table = get_domains(&snap, Some(crypto))?;
            let unsealed = |id: DomainId| {
                let at = table.binary_search_by_key(&id, |(id, _)| *id).ok()?;
                table.get(at).filter(|(_, row)| !row.state.is_sealed())
            };
            let Some((_, row)) = unsealed(root) else {
                continue;
            };
            let in_group = |id: DomainId| group.iter().any(|t| t.domain == id);
            if row
                .parent_domain
                .is_some_and(|p| in_group(p) && unsealed(p).is_some())
            {
                // Goes with the domain around it.
                continue;
            }
            let domains = nested_domains(&table, root);
            for job in get_erase_jobs(&snap, Some(crypto))? {
                if job.state == EraseState::Requested && domains.contains(&job.root) {
                    let job = job.cancel(now_ns)?;
                    let rows = rows_after(&snap, &job, Some(crypto))?;
                    let cancel = Record::EraseCancel(EraseStep { job, rows });
                    log_at_open(engine, journal, data, &cancel, Some(crypto))?;
                }
            }
            let snap = engine.read()?;
            let lsn = journal.next_lsn()?;
            let job = EraseJob::recovered(lsn, root, tombstone.erased_at_ns, now_ns, domains)?;
            tracing::warn!(domain = %root, erase = %lsn, "erasing a domain again that the key store shows as erased");
            let rows = rows_after(&snap, &job, Some(crypto))?;
            let entry = root_entry(&snap, root, now, crypto)?;
            let seal = Record::Erase(EraseSeal {
                step: EraseStep { job, rows },
                entry,
            });
            log_at_open(engine, journal, data, &seal, Some(crypto))?;
        }
    }
    Ok(())
}

/// Compares the key store with the domain table as recovery will leave it (brief §5.5): the rows of
/// the engine and those that `records`, the journal after them, still bring. Reads only, and runs
/// before the open writes anything. With `restored`, one of the two may be older than the other:
/// returns the erased domains whose keys the store still has, with the LSN of their erase.
///
/// # Errors
///
/// `InvalidConfig` if the two do not belong together; `Corrupt` if the store has a key that was
/// reported as destroyed.
pub(super) fn check_key_store(
    store: &dyn DomainKeyStore,
    crypto: &DatasetCrypto,
    table: Vec<(DomainId, DomainRecord)>,
    records: impl Iterator<Item = Result<JournalRecord>>,
    restored: bool,
) -> Result<Vec<(DomainId, Lsn)>> {
    let mut states: BTreeMap<DomainId, (DomainState, Lsn)> = table
        .into_iter()
        .map(|(domain, row)| (domain, (row.state, row.erase_lsn)))
        .collect();
    let mut undead = Vec::new();
    for record in records {
        let record = record?;
        if !record::changes_domains(record.kind) {
            continue;
        }
        match record::decode(record.kind, &record.payload, record.lsn, Some(crypto))? {
            Record::Init { format, .. } => {
                states.insert(format.default_domain, (DomainState::Active, Lsn::ZERO));
            }
            Record::SetDomain(set) => {
                states.insert(set.inode.domain_id, (set.row.state, Lsn::ZERO));
            }
            Record::EraseRequest(step)
            | Record::EraseCancel(step)
            | Record::EraseProgress(step)
            | Record::Erase(EraseSeal { step, .. }) => {
                let domains = step.job.covered_domains().iter().copied();
                states.extend(domains.zip(step.rows.iter().map(|row| (row.state, row.erase_lsn))));
            }
            _ => {}
        }
    }
    let live: BTreeMap<DomainId, KeyEpoch> = store.live_domains().into_iter().collect();
    let dead: BTreeSet<DomainId> = store.tombstones().iter().map(|t| t.domain).collect();
    if states.is_empty() {
        // A new dataset. It starts with the domain of the dataset.
        states.insert(crypto.default_domain(), (DomainState::Active, Lsn::ZERO));
    }
    for (domain, (state, erase_lsn)) in &states {
        let problem = if let Some(epoch) = live.get(domain) {
            // A seal comes before the deletion, so a sealed domain may have its key.
            if matches!(
                state,
                DomainState::Active | DomainState::Requested | DomainState::Sealed
            ) {
                if crypto.domain_subkeys(*domain, *epoch).is_ok() {
                    continue;
                }
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    format!(
                        "the key context was not built from this key store: no key of domain {domain}"
                    ),
                ));
            }
            if matches!(state, DomainState::Destroyed | DomainState::Purged) {
                return Err(corrupt(format!(
                    "the key store has the key of domain {domain}, which was reported as destroyed"
                )));
            }
            if restored {
                undead.push((*domain, *erase_lsn));
                continue;
            }
            "the key store still has the key of an erased domain: it is older than the metadata"
        } else if !dead.contains(domain) {
            "the key store has never had the key of a domain: it is not the one of this dataset"
        } else if state.is_sealed() || restored {
            continue;
        } else {
            "the key store has erased a domain that the metadata shows as live: the metadata is \
             older, or the key store is not the one of this dataset"
        };
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!("{problem} (domain {domain})"),
        ));
    }
    // A crash between the two steps of a new domain leaves such a key. It opens nothing.
    for domain in live.keys().filter(|d| !states.contains_key(d)) {
        tracing::warn!(%domain, "the key store has a key that no directory uses");
    }
    // The key store decides: nothing uses a key that it has deleted.
    let gone = dead
        .into_iter()
        .chain(undead.iter().map(|(domain, _)| *domain));
    crypto.erase_domain_keys(&gone.collect::<Vec<_>>())?;
    Ok(undead)
}

/// Whether the dataset has erase domains, which only its key store can vouch for: by its `format`, or
/// by `records`, the journal that is not applied yet.
pub(super) fn needs_key_store(
    format: Option<&FormatRecord>,
    records: impl Iterator<Item = Result<JournalRecord>>,
) -> Result<bool> {
    if format.is_some_and(|f| f.stamp.incompat & INCOMPAT_ERASE_DOMAINS != 0) {
        return Ok(true);
    }
    for record in records {
        if record::uses_erase_domains(record?.kind) {
            return Ok(true);
        }
    }
    Ok(false)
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

/// Recovery from the state in `r` starts after this LSN.
pub(super) fn stored_replay_floor(r: &impl ReadTxn) -> Result<Lsn> {
    let synced = r.get(&checkpoint_key())?;
    let synced = synced.map_or(Ok(Lsn::ZERO), |raw| decode_data_lsn(&raw))?;
    let carved = r.get(&carved_key())?;
    let carved = carved.map_or(Ok(synced), |raw| decode_carved_lsn(&raw))?;
    Ok(synced.min(carved))
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// The keys, for a dataset that can have erase domains.
    pub(super) fn domain_keys(&self) -> Result<(&DatasetCrypto, &KeyStoreHandle)> {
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
        // Until its record is logged, the new key looks like one that nothing uses.
        let _one_at_a_time = self.lock_erases()?;
        self.inner.failures.check_mutable()?;
        self.check_new_domain(dir)?;
        // The key holder may be a server elsewhere, so it is asked before the mutation lock is
        // taken. If the directory changes meanwhile, a key stays behind that nothing uses.
        let domain = crypto.with_rng(|rng| DomainId::random(rng))?;
        let epoch = {
            let mut store = store.lock_for_change()?;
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
    pub(super) fn now_ns(&self) -> u64 {
        u64::try_from(self.inner.clock.now().as_unix_nanos()).unwrap_or(0)
    }

    /// Requests the erase of `domain` with everything nested in it. Nothing changes for clients until
    /// the delay has passed and [`Self::advance_erases`] seals the job. Acknowledged `local-durable`.
    ///
    /// # Errors
    ///
    /// `Unsupported` as for [`Self::set_directory_domain`]; `ReadOnly`; `NotFound` for an unknown
    /// domain; `NotPermitted` if it is being erased already, or a domain around it or inside it is, or
    /// while a snapshot has a hold;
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
                require_no_hold(v, crypto)?;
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

    /// Serializes everything that changes the key store.
    pub(super) fn lock_erases(&self) -> Result<MutexGuard<'_, HolderRetry>> {
        self.inner.erase_lock.lock().map_err(|_| poisoned("erase"))
    }

    /// The domains whose key the key store has and no directory uses. A crash while a domain was
    /// created leaves such a key, and so does the restore of a backup from before that. They count
    /// against the limit of the key store.
    ///
    /// # Errors
    ///
    /// `Unsupported` as for [`Self::set_directory_domain`]; engine errors; errors of the key store and its
    /// key holder, because a store in doubt after a failed write is opened again first.
    pub fn unused_keys(&self) -> Result<Vec<DomainId>> {
        let (_, store) = self.domain_keys()?;
        let _one_at_a_time = self.lock_erases()?;
        self.find_unused_keys(store)
    }

    fn find_unused_keys(&self, store: &KeyStoreHandle) -> Result<Vec<DomainId>> {
        // A key whose creation is in doubt shows only after that.
        let live = store.lock_for_change()?.live_domains();
        let table = self.with_view(|v| get_domains(v, self.inner.crypto.as_deref()))?;
        let unused = |d: &DomainId| table.binary_search_by_key(d, |(id, _)| *id).is_err();
        Ok(live.into_iter().map(|(d, _)| d).filter(unused).collect())
    }

    /// Deletes the key of `domain`, one of [`Self::unused_keys`], at once and for good. If a newer
    /// backup has a directory with this domain, its content can never be read again.
    ///
    /// # Errors
    ///
    /// `Unsupported` as for [`Self::set_directory_domain`]; `ReadOnly`; `NotPermitted` for a domain in
    /// use or without a key; key store errors.
    pub fn delete_unused_key(&self, _cap: &EraseCapability, domain: DomainId) -> Result<()> {
        let (crypto, store) = self.domain_keys()?;
        let _one_at_a_time = self.lock_erases()?;
        self.inner.failures.check_mutable()?;
        if !self.find_unused_keys(store)?.contains(&domain) {
            return Err(refused("the key store has no unused key of this domain"));
        }
        let at = Lsn::new(self.inner.last_lsn.load(Ordering::SeqCst));
        store
            .lock_for_change()?
            .delete_domain_keys(&[domain], at, self.now_ns())?;
        crypto.erase_domain_keys(&[domain])
    }

    /// Takes every step that is due. The caller repeats this at [`EraseProgress::next_at_ns`]. A crash
    /// at any point is harmless: the next call continues. A job that cannot take its step does not stop
    /// the others.
    ///
    /// # Errors
    ///
    /// `Unsupported` as for [`Self::set_directory_domain`]; `ReadOnly`; whatever made the dataset fail.
    pub fn advance_erases(&self) -> Result<EraseProgress> {
        self.domain_keys()?;
        let mut retry = self.lock_erases()?;
        self.inner.failures.check_mutable()?;
        self.take_due_steps(&mut retry)
    }

    pub(super) fn take_due_steps(&self, retry: &mut HolderRetry) -> Result<EraseProgress> {
        let mut progress = EraseProgress::default();
        let before = self.list_erases()?;
        let mut jobs = before.clone();
        for job in &mut jobs {
            loop {
                let step = match job.state {
                    EraseState::Requested if self.now_ns() < job.not_before_ns => {
                        progress.wake_at(job.not_before_ns);
                        break;
                    }
                    EraseState::Requested => self.seal_erase(job.id),
                    EraseState::Sealed => self.delete_keys(job).map(Some),
                    _ => break,
                };
                match step {
                    Ok(Some(next)) => *job = next,
                    Ok(None) => break,
                    Err(e) => {
                        self.inner.failures.check_mutable()?;
                        progress.fail(job.id, &e);
                        progress.wake_at(retry_at(self.now_ns()));
                        break;
                    }
                }
            }
        }
        // Last, so that one roll serves all of them.
        self.destroy_old_keys(&mut jobs, retry, &mut progress)?;
        self.purge_erased(&mut jobs, &mut progress)?;
        let moved = jobs.into_iter().zip(&before);
        progress.moved = moved.filter(|(a, b)| a != *b).map(|(a, _)| a).collect();
        for job in &progress.moved {
            tracing::info!(erase = %job.id, domain = %job.root, state = ?job.state, "erase advanced");
        }
        Ok(progress)
    }

    /// Deletes the keys of the sealed `job` from the key store and from memory.
    pub(super) fn delete_keys(&self, job: &EraseJob) -> Result<EraseJob> {
        let (crypto, store) = self.domain_keys()?;
        // Recovery decodes every record after the last checkpoint. None of these may need the keys.
        if self.replay_floor()? < job.seal_lsn {
            self.run_checkpoint(true)?;
            if self.replay_floor()? < job.seal_lsn {
                return Err(corrupt("a checkpoint does not cover the seal of an erase"));
            }
        }
        // Another thread may have committed that checkpoint and not protected it yet. Without that, a
        // metadata engine that loses its newest commit would replay from before the seal.
        self.inner
            .engine
            .protect_checkpoint()
            .inspect_err(|e| self.inner.fail(FailureCause::Engine, e))?;
        store
            .lock_for_change()?
            .delete_domain_keys(&job.domains, job.seal_lsn, self.now_ns())?;
        crypto.erase_domain_keys(&job.domains)?;
        self.log_erase_step(job.keys_deleted(self.now_ns())?)
    }

    /// Logs `job`, a step after the seal, and makes it durable.
    pub(super) fn log_erase_step(&self, job: EraseJob) -> Result<EraseJob> {
        {
            let lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let rows = self.with_view(|v| rows_after(v, &job, crypto))?;
            let step = EraseStep {
                job: job.clone(),
                rows,
            };
            self.log(&lock, Record::EraseProgress(step))?;
        }
        self.make_durable()?;
        Ok(job)
    }

    /// Recovery starts after this LSN, by the last durable checkpoint.
    fn replay_floor(&self) -> Result<Lsn> {
        stored_replay_floor(&self.inner.engine.read()?)
    }

    /// Seals the requested erase `id`: its domains leave the namespace, durably and for good. `None`
    /// if the request was cancelled meanwhile.
    pub(super) fn seal_erase(&self, id: Lsn) -> Result<Option<EraseJob>> {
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
                // One may have been set since the request.
                require_no_hold(v, Some(crypto))?;
                let domains = nested_domains(&get_domains(v, Some(crypto))?, requested.root);
                let job = requested.seal(seal_lsn, self.now_ns(), domains)?;
                let rows = rows_after(v, &job, Some(crypto))?;
                let entry = root_entry(v, job.root, self.inner.clock.now(), crypto)?;
                let step = EraseStep { job, rows };
                Ok(Some(EraseSeal { step, entry }))
            })?;
            let Some(seal) = seal else {
                return Ok(None);
            };
            let job = seal.step.job.clone();
            self.log(&lock, Record::Erase(seal))?;
            // Before the lock goes, so that no later record can reach these domains.
            // The seal is in the journal by now, so a failure must close the dataset: a client could
            // still read what the job list shows as sealed. The next start seals from the journal.
            crypto.seal_domains(&job.domains).inspect_err(|e| {
                crypto.bar_all();
                self.inner.fail(FailureCause::Precondition, e);
            })?;
            self.inner.stories.clear();
            job
        };
        // Every operation holds the overlay while it uses a key. One that found a domain still open
        // is over once this lock was free. Only a read of file bytes asks the data store without it, and
        // takes it again to look for the seal before it gives anything out.
        drop(
            self.inner
                .overlay
                .write()
                .map_err(|_| poisoned("overlay"))?,
        );
        self.make_durable()?;
        Ok(Some(job))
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
