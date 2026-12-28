// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The end of an erase (ADR-0014 D7, `plan/phase-2/WP-2.5d.md` §5.2): after the domain keys are
//! deleted, the wrapping key that can still open them in older copies of the key store has to go. One
//! roll serves every erase that waits for it. Then the receipt says what is proven and what is not.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use nerofs_core::crypto::{DomainKeyStatus, DomainKeyStore, HolderAnswer};
use nerofs_core::id::{DomainId, Lsn, WekEpoch};
use nerofs_core::time::MonoInstant;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::erase::{
    EraseJob, EraseOrigin, EraseState, MAX_ROLL_WINDOW_NS, residual_table,
};

use super::Vfs;
use super::erase::{EraseCapability, EraseProgress};
use super::ops::corrupt;
use super::overlay::get_erase_job;
use crate::data::DataStore;

/// First pause after the key holder failed. It doubles up to [`LONGEST_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_secs(60);
/// Every failed roll uses up a number, of which the key store records a limited amount.
const LONGEST_PAUSE: Duration = Duration::from_secs(24 * 60 * 60);

/// A growing pause after each failure in a row. A restart forgets it.
#[derive(Debug, Default)]
struct Backoff {
    failures: u32,
    not_before: Option<MonoInstant>,
}

impl Backoff {
    /// How long to wait at `now`, if at all.
    fn pause(&self, now: MonoInstant) -> Option<Duration> {
        let left = self.not_before?.saturating_duration_since(now);
        (!left.is_zero()).then_some(left)
    }

    fn failed(&mut self, now: MonoInstant) {
        let pause = 2_u32
            .checked_pow(self.failures)
            .and_then(|n| FIRST_PAUSE.checked_mul(n))
            .map_or(LONGEST_PAUSE, |pause| pause.min(LONGEST_PAUSE));
        self.failures = self.failures.saturating_add(1);
        self.not_before = now.checked_add(pause);
    }
}

/// When the key store may try again what failed. The three are apart so that an erase that waits for a
/// confirmation, perhaps for the administrator, does not hold up the roll that a new erase needs.
#[derive(Debug, Default)]
pub(super) struct HolderRetry {
    roll: Backoff,
    confirm: Backoff,
    copy: Backoff,
}

fn after_pause(now_ns: u64, pause: Duration) -> u64 {
    now_ns.saturating_add(u64::try_from(pause.as_nanos()).unwrap_or(u64::MAX))
}

/// When an erase is tried again whose seal or key deletion failed.
pub(super) fn retry_at(now_ns: u64) -> u64 {
    after_pause(now_ns, FIRST_PAUSE)
}

/// Something that an erase has not achieved or not proven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EraseGap {
    /// The request was cancelled. Nothing was erased.
    Cancelled,
    /// Nothing is erased yet; the request can still be cancelled.
    NotSealed,
    /// The data left the namespace, but its keys are still in the key store.
    KeysNotDeleted,
    /// The wrapping key that opens the erased keys in older copies of the key store is still in use.
    WrappingKeyInUse,
    /// Earlier key rolls were interrupted. Their wrapping keys go only when an administrator confirms
    /// that the key store is not a copy ([`Vfs::confirm_live_key_store`]).
    InterruptedRolls(Vec<WekEpoch>),
    /// The old wrapping key may still exist: the key holder was not asked to destroy it since the server
    /// started, or it failed.
    WrappingKeyNotDestroyed,
    /// The key holder has not confirmed yet that the old wrapping key is destroyed.
    NotConfirmed,
    /// This kind of key holder can never confirm it. The erase ends here.
    HolderCannotConfirm,
    /// The unreadable remains are still in the metadata, so their chunks take up space. Once they are gone,
    /// the next garbage collections delete the chunks; no receipt waits for that.
    NotPurged,
    /// The older copies of the key store are useless now, and the server has not saved a new one since
    /// it started or since a domain was created. Without a copy by other means, the file of the key store is the only way to the data
    /// that was *not* erased.
    KeyStoreNotCopied,
}

impl fmt::Display for EraseGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cancelled => "the request was cancelled; nothing was erased",
            Self::NotSealed => "nothing is erased yet; the request can still be cancelled",
            Self::KeysNotDeleted => "the keys of the erased data are still in the key store",
            Self::WrappingKeyInUse => {
                "older copies of the key store can still open the erased keys: the wrapping key has \
                 not been replaced since"
            }
            Self::InterruptedRolls(epochs) => {
                f.write_str("an administrator must confirm the key store after interrupted rolls:")?;
                return epochs.iter().try_for_each(|epoch| write!(f, " {epoch}"));
            }
            Self::WrappingKeyNotDestroyed => {
                "the old wrapping key may still exist: the key holder has not answered since the \
                 server started, or it failed"
            }
            Self::NotConfirmed => {
                "the key holder has not confirmed yet that the old wrapping key is destroyed"
            }
            Self::HolderCannotConfirm => {
                "this key holder can never confirm that the old wrapping key is destroyed"
            }
            Self::NotPurged => "the unreadable remains have not been removed from the metadata yet",
            Self::KeyStoreNotCopied => {
                "older copies of the key store are useless now, and the server has not saved a new one \
                 since it started or since a domain was created"
            }
        })
    }
}

/// What is proven about one erase, and what is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraseReceipt {
    /// The erase, with the time of each step. Its state is the strongest claim that is proven.
    pub job: EraseJob,
    /// What is missing, the most serious first. Empty only when nothing is.
    pub gaps: Vec<EraseGap>,
    /// What an erase never removes: the table of ADR-0014 D9 in the version that the job names.
    pub residuals: &'static str,
}

impl fmt::Display for EraseReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let job = &self.job;
        writeln!(
            f,
            "Erase {} of domain {}: {:?}",
            job.id, job.root, job.state
        )?;
        let asked = match job.origin {
            EraseOrigin::Request => "requested",
            EraseOrigin::KeyStore => {
                writeln!(
                    f,
                    "Rebuilt from the key store after a restore; the original request is unknown"
                )?;
                "keys first deleted"
            }
        };
        for gap in &self.gaps {
            writeln!(f, "Open: {gap}")?;
        }
        for (step, at) in [
            (asked, job.requested_at_ns),
            ("cancelled", job.cancelled_at_ns),
            ("sealed", job.sealed_at_ns),
            ("keys deleted", job.keys_deleted_at_ns),
            ("destroyed", job.destroyed_at_ns),
            ("purged", job.purged_at_ns),
        ] {
            if at != 0 {
                writeln!(f, "Time {step}: {at} ns since 1970")?;
            }
        }
        for domain in &job.domains {
            writeln!(f, "Domain: {domain}")?;
        }
        if !job.holder_kind.is_empty() {
            writeln!(f, "Wrapping key: epoch {} to {}", job.old_wek, job.new_wek)?;
            writeln!(f, "Key holder: {}: {}", job.holder_kind, job.holder_detail)?;
        }
        writeln!(f, "Never removed (table {}):", job.residual_table)?;
        f.write_str(self.residuals)
    }
}

/// The wrapping epochs that were current when the keys of `job` were deleted: the lowest and the
/// highest one.
fn deletion_epochs(
    job: &EraseJob,
    tombstones: &BTreeMap<DomainId, WekEpoch>,
) -> Result<(WekEpoch, WekEpoch)> {
    let epochs = job.domains.iter().map(|d| tombstones.get(d).copied());
    let epochs: Vec<WekEpoch> = epochs
        .collect::<Option<_>>()
        .ok_or_else(|| corrupt("the key store has no record of an erased domain"))?;
    let lowest = epochs.iter().min().copied();
    lowest
        .zip(epochs.iter().max().copied())
        .ok_or_else(|| corrupt("erase job without domains"))
}

fn tombstone_epochs(store: &dyn DomainKeyStore) -> BTreeMap<DomainId, WekEpoch> {
    let tombstones = store.tombstones();
    tombstones.iter().map(|t| (t.domain, t.wek_epoch)).collect()
}

fn rolled(job: &&EraseJob) -> bool {
    job.new_wek != WekEpoch::new(0)
}

/// Whether the roll that `job` records came after `last`, the epoch of its last key deletion. Then the
/// key holder was asked to destroy every epoch that matters, and answered.
fn answered(job: &EraseJob, last: WekEpoch) -> bool {
    job.new_wek > last
}

/// `job` after the wrapping key was replaced and the holder gave `answer`, by what `store` can prove
/// now. `None` if that is no more than the job says already.
fn after_roll(
    job: &EraseJob,
    store: &dyn DomainKeyStore,
    answer: &HolderAnswer,
    now_ns: u64,
) -> Result<Option<EraseJob>> {
    let destroyed = |d: &DomainId| store.status(*d) == DomainKeyStatus::Destroyed;
    let confirmed = job.domains.iter().all(destroyed);
    let detail = match answer.detail.as_str() {
        "" => "no older wrapping key is left",
        said => said,
    };
    let (oldest, last) = deletion_epochs(job, &tombstone_epochs(store))?;
    if !answered(job, last) {
        let (new, kind) = (store.current_epoch(), &answer.holder_kind);
        return job
            .rolled(now_ns, oldest, new, confirmed, kind, detail)
            .map(Some);
    }
    confirmed
        .then(|| job.confirm_destroyed(now_ns, detail))
        .transpose()
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Has the wrapping keys destroyed that can still open the erased keys of `jobs` in older copies of
    /// the key store, and records what the key holder said.
    ///
    /// Everything is read from the key store, so a crash between the roll and its record costs nothing:
    /// the next call finds the roll done.
    pub(super) fn destroy_old_keys(
        &self,
        jobs: &mut [EraseJob],
        retry: &mut HolderRetry,
        progress: &mut EraseProgress,
    ) -> Result<()> {
        for (id, step) in self.ask_key_holder(jobs, retry, progress)? {
            match step.and_then(|after| self.log_erase_step(after)) {
                Ok(after) => {
                    if let Some(job) = jobs.iter_mut().find(|job| job.id == id) {
                        *job = after;
                    }
                }
                // The next call finds a roll that was not recorded.
                Err(e) => {
                    self.inner.failures.check_mutable()?;
                    progress.fail(id, &e);
                }
            }
        }
        // After a roll, a restart or a new domain leaves the dataset without a copy of the key store.
        // A destruction that is still to come saves one itself.
        let pending = self.domain_keys()?.1.lock()?.destruction_pending();
        if let Some(job) = jobs.iter().rev().find(rolled)
            && !pending
        {
            let (now_ns, mono) = (self.now_ns(), self.inner.clock.monotonic());
            if let Some(pause) = retry.copy.pause(mono) {
                progress.wake_at(after_pause(now_ns, pause));
                return Ok(());
            }
            let saved = self.domain_keys()?.1.lock()?.save_copy();
            match saved {
                Ok(()) => retry.copy = Backoff::default(),
                Err(e) => {
                    progress.fail(job.id, &e);
                    self.back_off(&mut retry.copy, progress);
                }
            }
        }
        Ok(())
    }

    /// The steps of `jobs` that the key store can prove after it was rolled or its holder was asked
    /// again. One roll serves every job whose keys are deleted.
    fn ask_key_holder(
        &self,
        jobs: &[EraseJob],
        retry: &mut HolderRetry,
        progress: &mut EraseProgress,
    ) -> Result<Vec<(Lsn, Result<EraseJob>)>> {
        let mut steps = Vec::new();
        let waits = |job: &&EraseJob| job.state == EraseState::KeysDeleted;
        let clock = &self.inner.clock;
        let (now_ns, mono) = (self.now_ns(), clock.monotonic());
        let mut store = self.domain_keys()?.1.lock()?;
        // Without a job that waits, old epochs are left if the store is the copy that a roll saved.
        let last_rolled = jobs.iter().rev().find(rolled);
        if !jobs.iter().any(|job| waits(&job))
            && (last_rolled.is_none() || !store.destruction_pending())
        {
            return Ok(steps);
        }
        if store.needs_reopen() {
            // Before anything is read from it: a roll may be in doubt.
            if let Some(pause) = retry.roll.pause(mono) {
                progress.wake_at(after_pause(now_ns, pause));
                return Ok(steps);
            }
            if let Err(e) = store.reopen() {
                let waiting: Vec<_> = jobs.iter().filter(waits).collect();
                let alone = last_rolled.filter(|_| waiting.is_empty());
                waiting
                    .into_iter()
                    .chain(alone)
                    .for_each(|job| progress.fail(job.id, &e));
                self.back_off(&mut retry.roll, progress);
                return Ok(steps);
            }
        }

        let tombstones = tombstone_epochs(&*store);
        let (current, can_confirm) = (store.current_epoch(), store.can_confirm_destroy());
        // What a job has on record may be an answer from before a restore.
        let pending = store.destruction_pending();
        let window = u64::try_from(self.inner.options.key_roll_window.as_nanos())
            .map_or(MAX_ROLL_WINDOW_NS, |w| w.min(MAX_ROLL_WINDOW_NS));
        // Jobs that need a roll, jobs that wait for the holder after one, and the end of the window.
        let (mut unserved, mut asking) = (Vec::new(), Vec::new());
        let (mut roll_due, mut window_end) = (false, None);
        for job in jobs.iter().filter(waits) {
            match deletion_epochs(job, &tombstones) {
                Err(e) => progress.fail(job.id, &e),
                Ok((_, last)) if last < current => {
                    if can_confirm || pending || !answered(job, last) {
                        asking.push(job);
                    }
                }
                Ok(_) => {
                    // A deletion in the future means that the clock was corrected since.
                    let roll_at = job.keys_deleted_at_ns.saturating_add(window);
                    if (job.keys_deleted_at_ns..roll_at).contains(&now_ns) {
                        window_end = window_end.into_iter().chain([roll_at]).min();
                    } else {
                        roll_due = true;
                    }
                    unserved.push(job);
                }
            }
        }

        let mut answer = None;
        if !roll_due {
            window_end.into_iter().for_each(|at| progress.wake_at(at));
        } else if let Some(pause) = retry.roll.pause(mono) {
            progress.wake_at(after_pause(now_ns, pause));
        } else {
            match store.roll() {
                Ok(done) => {
                    retry.roll = Backoff::default();
                    asking.append(&mut unserved);
                    answer = Some(done.answer);
                }
                Err(e) => {
                    unserved.iter().for_each(|job| progress.fail(job.id, &e));
                    self.back_off(&mut retry.roll, progress);
                }
            }
        }
        if asking.is_empty() && (last_rolled.is_none() || !store.destruction_pending()) {
            return Ok(steps);
        }
        let answer = match (answer, retry.confirm.pause(mono)) {
            (Some(answer), _) => answer,
            (None, Some(pause)) => {
                progress.wake_at(after_pause(now_ns, pause));
                return Ok(steps);
            }
            (None, None) => store.retry_destroy(),
        };

        if let (true, Err(e), Some(job)) = (asking.is_empty(), &answer, last_rolled) {
            progress.fail(job.id, e);
        }

        // The holder can take its time, and this is when it was done.
        let now_ns = self.now_ns();
        let mut complete = answer.is_ok();
        for job in asking {
            let step = match &answer {
                Ok(answer) => after_roll(job, &*store, answer, now_ns),
                Err(e) => Err(Error::new(e.kind(), e.message().to_owned())),
            };
            let destroyed =
                matches!(&step, Ok(Some(after)) if after.state == EraseState::Destroyed);
            if let (Ok(_), Ok(answer)) = (&step, &answer)
                && !destroyed
                && can_confirm
            {
                let missing = Error::new(ErrorKind::Unavailable, answer.detail.clone());
                progress.fail(job.id, &missing);
            }
            complete &= destroyed || (step.is_ok() && !can_confirm);
            if let Some(step) = step.transpose() {
                steps.push((job.id, step));
            }
        }
        if complete {
            retry.confirm = Backoff::default();
        } else {
            self.back_off(&mut retry.confirm, progress);
        }
        Ok(steps)
    }

    /// Makes sure that a copy of the key store is where the server keeps one: looks at what is there, and
    /// saves a new one if it is not exactly the store in use. Without a place for copies this does nothing.
    ///
    /// It waits for that place, and an erase waits meanwhile.
    ///
    /// # Errors
    ///
    /// `Unsupported` as for [`Self::advance_erases`]; errors while saving.
    pub fn renew_key_copy(&self) -> Result<()> {
        self.renew_key_copy_and(|| ())
    }

    /// As [`Self::renew_key_copy`], and then what `look` finds before anybody else can save one.
    ///
    /// # Errors
    ///
    /// As [`Self::renew_key_copy`].
    pub fn renew_key_copy_and<T>(&self, look: impl FnOnce() -> T) -> Result<T> {
        let mut store = self.domain_keys()?.1.lock_for_change()?;
        store.renew_copy()?;
        Ok(look())
    }

    /// Whether a copy of the key store was saved since the server started and since it last changed.
    ///
    /// # Errors
    ///
    /// `Unsupported` as for [`Self::advance_erases`].
    pub fn key_copy_saved(&self) -> Result<bool> {
        Ok(self.domain_keys()?.1.lock()?.copy_saved())
    }

    /// Counts a failure that ended just now, and plans the next try.
    fn back_off(&self, backoff: &mut Backoff, progress: &mut EraseProgress) {
        let mono = self.inner.clock.monotonic();
        backoff.failed(mono);
        let pause = backoff.pause(mono).unwrap_or_default();
        progress.wake_at(after_pause(self.now_ns(), pause));
    }

    /// States that the key store in use is not a copy, which allows it to destroy the wrapping keys of
    /// interrupted rolls ([`EraseGap::InterruptedRolls`]). Then takes every step that is due, as
    /// [`Self::advance_erases`].
    ///
    /// With a copy that was taken during a roll, this destroys the wrapping key of the original store,
    /// and with it the original dataset. The administrator has to know which of the two this is.
    ///
    /// # Errors
    ///
    /// As [`Self::advance_erases`]; errors of the key store and its key holder.
    pub fn confirm_live_key_store(&self, _cap: &EraseCapability) -> Result<EraseProgress> {
        let (_, store) = self.domain_keys()?;
        let mut retry = self.lock_erases()?;
        self.inner.failures.check_mutable()?;
        store.lock_for_change()?.confirm_live()?;
        *retry = HolderRetry::default();
        self.take_due_steps(&mut retry)
    }

    /// Refuses as long as an erase can still get further. With the dataset would go the record of what is
    /// left to do for it, and the wrapping key of the erased data would stay alive somewhere.
    pub(super) fn require_final_receipts(&self) -> Result<()> {
        for job in self.list_erases()? {
            let receipt = self.erase_receipt(job.id)?;
            let open = |gap: &&EraseGap| {
                !matches!(
                    gap,
                    EraseGap::Cancelled
                        | EraseGap::HolderCannotConfirm
                        | EraseGap::NotPurged
                        | EraseGap::KeyStoreNotCopied
                )
            };
            if let Some(gap) = receipt.gaps.iter().find(open) {
                return Err(Error::new(
                    ErrorKind::NotPermitted,
                    format!("the erase {} has not ended: {gap}", job.id),
                ));
            }
        }
        Ok(())
    }

    /// What is proven about the erase `id` now.
    ///
    /// # Errors
    ///
    /// `Unsupported` as for [`Self::set_directory_domain`]; `NotFound` for an unknown erase;
    /// `UnsupportedFormat` if it refers to a residual table that this version does not know; engine
    /// errors.
    pub fn erase_receipt(&self, id: Lsn) -> Result<EraseReceipt> {
        let (crypto, store) = self.domain_keys()?;
        let job = self
            .with_view(|v| get_erase_job(v, id, Some(crypto)))?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such erase"))?;
        let residuals = residual_table(job.residual_table)?;
        let mut gaps = Vec::new();
        match job.state {
            EraseState::Requested => gaps.push(EraseGap::NotSealed),
            EraseState::Sealed => gaps.push(EraseGap::KeysNotDeleted),
            EraseState::Cancelled => gaps.push(EraseGap::Cancelled),
            EraseState::KeysDeleted | EraseState::Destroyed => {
                let store = store.lock()?;
                if job.state == EraseState::KeysDeleted {
                    let current = store.current_epoch();
                    let (_, last) = deletion_epochs(&job, &tombstone_epochs(&*store))?;
                    let served = last < current;
                    if !served {
                        gaps.push(EraseGap::WrappingKeyInUse);
                    }
                    // Later ones need nobody unless they stop a roll that is due.
                    let mut interrupted = store.interrupted_epochs();
                    let refused = !served && store.refuses_rolls();
                    interrupted.retain(|epoch| refused || *epoch < current);
                    if !interrupted.is_empty() {
                        gaps.push(EraseGap::InterruptedRolls(interrupted));
                    }
                    if store.can_confirm_destroy() {
                        gaps.push(EraseGap::NotConfirmed);
                    } else {
                        if served && (store.destruction_pending() || !answered(&job, last)) {
                            gaps.push(EraseGap::WrappingKeyNotDestroyed);
                        }
                        gaps.push(EraseGap::HolderCannotConfirm);
                    }
                }
                if job.purged_at_ns == 0 {
                    gaps.push(EraseGap::NotPurged);
                }
                if job.new_wek != WekEpoch::new(0) && !store.copy_saved() {
                    gaps.push(EraseGap::KeyStoreNotCopied);
                }
            }
        }
        Ok(EraseReceipt {
            job,
            gaps,
            residuals,
        })
    }
}
