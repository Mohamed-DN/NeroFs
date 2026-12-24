// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The purge of erased domains (`plan/phase-2/WP-2.5d.md` §5.4): once the keys are gone, the rows that
//! nobody can read any more go too, live and in every snapshot, and garbage collection frees their
//! chunks. Which rows, and in which order, is in [`nerofs_metadata::purge`].
//!
//! Nothing of this is journaled, because no record can touch a sealed domain any more. Only the end
//! is, with [`EraseJob::purged`]. Until then a crash or an error costs nothing: the next call looks for
//! what is left.
//!
//! An erase of the whole dataset is not purged here. [`Vfs::purge`] removes such a dataset.

use std::collections::BTreeSet;
use std::time::Duration;

use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::{Commit, MetadataEngine, WriteTxn};
use nerofs_metadata::erase::{EraseJob, EraseOrigin, EraseState};
use nerofs_metadata::purge::Purge;
use nerofs_metadata::schema::{DomainRecord, DomainState, InodeRecord, inode_key};
use nerofs_metadata::snapshot::SnapshotState;

use super::erase::EraseProgress;
use super::erase_keys::retry_at;
use super::ops::corrupt;
use super::overlay::{get_domain_root, get_domains, get_erase_jobs, open_value};
use super::snapshot::{load_snapshot_set, step_limit_beside_readers};
use super::{FailureCause, Inner, Vfs, poisoned};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;

/// Scans of one purge. The second one finds nothing unless something is wrong.
const MAX_ROUNDS: usize = 4;
/// How long a step waits for the reads that keep its room, how often, and how often all steps of one
/// call do together: the call holds up other work on erase domains.
const WAIT: Duration = Duration::from_millis(10);
const MAX_WAITS: u32 = 100;
const MAX_WAITS_OF_CALL: u32 = 1000;

/// Keeps the cleanup of deleted snapshots away, which would move rows between epochs.
pub(super) struct NoCleanup<'a, E: MetadataEngine, D: JournalDir, S: DataStore>(&'a Inner<E, D, S>);

impl<'a, E: MetadataEngine, D: JournalDir, S: DataStore> NoCleanup<'a, E, D, S> {
    pub(super) fn new(inner: &'a Inner<E, D, S>) -> Result<Self> {
        inner.lock_applier()?.purging = true;
        Ok(Self(inner))
    }
}

impl<E: MetadataEngine, D: JournalDir, S: DataStore> Drop for NoCleanup<'_, E, D, S> {
    fn drop(&mut self) {
        // A poisoned lock has stopped the applier, and the cleanup with it.
        if let Ok(mut st) = self.0.lock_applier() {
            st.purging = false;
        }
    }
}

/// Whether the stored inode row `raw` of `ino` names one of `domains`.
fn is_in(
    domains: &BTreeSet<DomainId>,
    crypto: &DatasetCrypto,
    ino: u64,
    raw: &[u8],
) -> Result<bool> {
    let ino = InodeId::new(ino).ok_or_else(|| corrupt("inode row with id 0"))?;
    let plain = open_value(Some(crypto), &inode_key(ino), raw.to_vec())?;
    Ok(domains.contains(&InodeRecord::decode(&plain)?.domain_id))
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Purges the domains of every job in `jobs` whose keys are deleted, and records it. One pass serves
    /// all of them. It needs no key holder.
    pub(super) fn purge_erased(
        &self,
        jobs: &mut [EraseJob],
        progress: &mut EraseProgress,
    ) -> Result<()> {
        let (crypto, _) = self.domain_keys()?;
        let default = crypto.default_domain();
        let purgeable = |job: &EraseJob| {
            job.state >= EraseState::KeysDeleted && !job.domains.contains(&default)
        };
        let waits = |job: &EraseJob| purgeable(job) && job.purged_at_ns == 0;
        if !jobs.iter().any(waits) {
            return Ok(());
        }
        // Those purged before too: the root of a domain may show as part of an outer one in a snapshot.
        let domains = jobs.iter().filter(|job| purgeable(job));
        let domains = domains
            .flat_map(|job| job.domains.iter().copied())
            .collect();
        // Metadata from before the erase brought rows back whose inode row is gone.
        let replayed = |job: &EraseJob| waits(job) && job.origin == EraseOrigin::KeyStore;
        let purged = self
            .remove_rows(&domains, jobs.iter().any(replayed), crypto)
            .and_then(|()| {
                // The rows went without a record, so their owners are still charged for them.
                if self.quota_accounting() {
                    self.set_quota_accounting(true)?;
                }
                Ok(())
            });
        for job in jobs.iter_mut().filter(|job| waits(job)) {
            let step = match &purged {
                Ok(()) => job
                    .purged(self.now_ns())
                    .and_then(|after| self.log_erase_step(after)),
                Err(e) => Err(Error::new(e.kind(), e.message().to_owned())),
            };
            match step {
                Ok(after) => *job = after,
                Err(e) => {
                    self.inner.failures.check_mutable()?;
                    progress.fail(job.id, &e);
                    progress.wake_at(retry_at(self.now_ns()));
                }
            }
        }
        Ok(())
    }

    /// Removes every row of `domains`, durably, and lets the data store forget their files.
    fn remove_rows(
        &self,
        domains: &BTreeSet<DomainId>,
        with_strays: bool,
        crypto: &DatasetCrypto,
    ) -> Result<()> {
        self.finish_snapshot_cleanup()?;
        let unreadable;
        {
            let _no_cleanup = NoCleanup::new(&self.inner)?;
            let mut rounds = 0;
            loop {
                let purge = self.find_rows(domains, with_strays, crypto)?;
                if purge.is_empty() {
                    unreadable = purge.unreadable().clone();
                    break;
                }
                if rounds == MAX_ROUNDS {
                    return Err(corrupt(
                        "rows of an erased domain come back after their purge",
                    ));
                }
                rounds += 1;
                self.remove_found(purge, domains, crypto)?;
            }
            // What an earlier call has removed before it failed counts too.
            let _lock = self.begin_long()?;
            let files = std::mem::take(&mut self.inner.lock_applier()?.purged_files);
            self.inner.data.forget(&files)?;
            if let Some(holds) = self.inner.data.gc_holds() {
                files
                    .iter()
                    .for_each(|ino| holds.remove_open_unlinked(*ino));
            }
        }
        // The record of the purge must not outlive its rows: an engine that falls back to its older
        // commit would bring them back, and nothing would look for them again. It also cleans up
        // snapshots deleted meanwhile.
        self.finish_snapshot_cleanup()?;
        if let Some(first) = unreadable.first() {
            return Err(corrupt(format!(
                "everything readable of the erased data was removed, but {} damaged inode row(s) may \
                 belong to it, the first of inode {first}; repair them, or restore a snapshot without them",
                unreadable.len()
            )));
        }
        Ok(())
    }

    /// Refuses a restore while rows of a sealed domain are left: it would put them back. A damaged row
    /// that keeps the purge from its end is no reason, or an erase would block the repair.
    pub(super) fn require_purged_domains(&self) -> Result<()> {
        let crypto = self.inner.crypto.as_deref();
        let r = self.inner.engine.read()?;
        let jobs = get_erase_jobs(&r, crypto)?;
        let purged = |domain: &DomainId| {
            let mut jobs = jobs.iter().filter(|job| job.purged_at_ns != 0);
            jobs.any(|job| job.domains.contains(domain))
        };
        let table = get_domains(&r, crypto)?;
        let sealed = table.iter().filter(|(_, row)| row.state.is_sealed());
        let left: Vec<_> = sealed.filter(|(d, _)| !purged(d)).collect();
        if left.is_empty() {
            return Ok(());
        }
        let keys_gone = |row: &DomainRecord| row.state != DomainState::Sealed;
        if let Some(crypto) = crypto
            && left.iter().all(|(_, row)| keys_gone(row))
        {
            let domains: BTreeSet<_> = left.iter().map(|(d, _)| *d).collect();
            if !domains.contains(&crypto.default_domain())
                && self.find_rows(&domains, false, crypto)?.is_empty()
            {
                return Ok(());
            }
        }
        Err(Error::new(
            ErrorKind::Unsupported,
            "no snapshot can be restored until the running erase has removed its data",
        ))
    }

    fn find_rows(
        &self,
        domains: &BTreeSet<DomainId>,
        with_strays: bool,
        crypto: &DatasetCrypto,
    ) -> Result<Purge> {
        let find = |with_strays: bool| -> Result<Option<Purge>> {
            let r = self.inner.engine.read()?;
            let set = load_snapshot_set(&r, Some(crypto))?;
            let deleting =
                |e: &nerofs_metadata::cow::SnapshotEpoch| e.state == SnapshotState::Deleting;
            if !with_strays && set.epochs().iter().any(deleting) {
                return Ok(None);
            }
            let mut roots = BTreeSet::new();
            for (domain, _) in get_domains(&r, Some(crypto))? {
                roots.extend(get_domain_root(&r, domain, Some(crypto))?.map(InodeId::get));
            }
            let erased = |ino, raw: &[u8]| is_in(domains, crypto, ino, raw);
            Purge::find(&r, &set, &roots, with_strays, erased).map(Some)
        };
        // The rows of a sealed domain do not change, so writers go on meanwhile.
        if !with_strays && let Some(purge) = find(false)? {
            return Ok(purge);
        }
        // Rows without an inode row: only in this state are they sure to be left over.
        let _lock = self.begin_long()?;
        self.make_durable()?;
        self.run_checkpoint(true)?;
        find(true)?.ok_or_else(|| corrupt("the purge did not look for stray rows"))
    }

    fn remove_found(
        &self,
        mut purge: Purge,
        domains: &BTreeSet<DomainId>,
        crypto: &DatasetCrypto,
    ) -> Result<()> {
        self.inner
            .lock_applier()?
            .purged_files
            .extend(purge.files());
        let (mut waited, mut waited_in_all) = (0, 0);
        loop {
            // With the mutation lock, garbage collection never sees rows that a crash brings back as
            // gone. It is free again after each step.
            let lock = self.begin_long()?;
            let mut st = self.inner.lock_applier()?;
            debug_assert!(
                st.purging,
                "the cleanup of snapshots may run between two steps"
            );
            let Some((mut limit, mode)) = step_limit_beside_readers(&*self.inner.engine)? else {
                drop((st, lock));
                // Most reads are short, and the next call may come a minute later.
                if waited == MAX_WAITS || waited_in_all == MAX_WAITS_OF_CALL {
                    // The rows that are left are found again by then.
                    return Err(Error::new(
                        ErrorKind::NoSpace,
                        "the metadata has too little room to remove erased rows now, or while it is being read",
                    ));
                }
                waited += 1;
                waited_in_all += 1;
                let control = self.inner.lock_control()?;
                let woken = self.inner.served.wait_timeout(control, WAIT);
                drop(woken.map_err(|_| poisoned("applier control"))?);
                continue;
            };
            if cfg!(test) {
                // The few rows of a test take several steps, so that a crash can fall between two.
                limit.rows = limit.rows.min(5);
            }
            let mut w = self.inner.engine.write()?;
            let erased = |ino, raw: &[u8]| is_in(domains, crypto, ino, raw);
            let done = purge.step(&mut w, &st.snapshots, limit, erased)?;
            w.set_applied_lsn(st.applied)?;
            let mode = if done { Commit::Checkpoint } else { mode };
            w.commit(mode)
                .inspect_err(|e| self.inner.fail(FailureCause::Engine, e))?;
            // `finish_snapshot_cleanup` has to protect it before anything relies on it.
            st.cleanup_unprotected = true;
            waited = 0;
            if done {
                return Ok(());
            }
        }
    }
}
