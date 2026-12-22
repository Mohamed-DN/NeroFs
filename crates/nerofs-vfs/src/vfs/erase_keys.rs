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
use nerofs_metadata::erase::{EraseJob, EraseState, MAX_ROLL_WINDOW_NS, residual_table};

use super::Vfs;
use super::erase::{EraseCapability, EraseFailure, EraseProgress};
use super::ops::corrupt;
use super::overlay::get_erase_job;
use crate::data::DataStore;

/// First pause after the key holder failed. It doubles up to [`LONGEST_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_secs(60);
/// Every failed roll uses up a number, of which the key store records a limited amount.
const LONGEST_PAUSE: Duration = Duration::from_secs(24 * 60 * 60);

/// When the key holder may be asked again. A restart forgets it.
#[derive(Debug, Default)]
pub(super) struct HolderRetry {
    failures: u32,
    not_before: Option<MonoInstant>,
}

impl HolderRetry {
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

fn after_pause(now_ns: u64, pause: Duration) -> u64 {
    now_ns.saturating_add(u64::try_from(pause.as_nanos()).unwrap_or(u64::MAX))
}

/// Something that an erase has not achieved or not proven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EraseGap {
    /// Nothing is erased yet; the request can still be cancelled.
    NotSealed,
    /// The data left the namespace, but its keys are still in the key store.
    KeysNotDeleted,
    /// The wrapping key that opens the erased keys in older copies of the key store is still in use.
    WrappingKeyInUse,
    /// Earlier key rolls were interrupted. Their wrapping keys go only when an administrator confirms
    /// that the key store is not a copy ([`Vfs::confirm_live_key_store`]).
    InterruptedRolls(Vec<WekEpoch>),
    /// The key holder has not confirmed yet that the old wrapping key is destroyed.
    NotConfirmed,
    /// This kind of key holder can never confirm it. The erase ends here.
    HolderCannotConfirm,
    /// The unreadable remains still take up space.
    NotPurged,
    /// Nothing saves a copy of the key store when a roll makes the older ones useless. Until it is
    /// copied by other means, its file is the only way to the data that was *not* erased.
    KeyStoreNotCopied,
}

impl fmt::Display for EraseGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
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
            Self::NotConfirmed => {
                "the key holder has not confirmed yet that the old wrapping key is destroyed"
            }
            Self::HolderCannotConfirm => {
                "this key holder can never confirm that the old wrapping key is destroyed"
            }
            Self::NotPurged => "the unreadable remains have not been removed yet",
            Self::KeyStoreNotCopied => {
                "no copy of the key store is saved automatically; older copies are useless now"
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
        writeln!(f, "Origin: {:?}", job.origin)?;
        for gap in &self.gaps {
            writeln!(f, "Open: {gap}")?;
        }
        for (step, at) in [
            ("requested", job.requested_at_ns),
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

/// `job` after the wrapping key was replaced, by what `store` can prove now. `None` if that is no
/// more than the job says already.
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
    if job.new_wek == WekEpoch::new(0) {
        let (oldest, _) = deletion_epochs(job, &tombstone_epochs(store))?;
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
    /// the key store. Jobs that this does not concern stay as they are.
    ///
    /// Everything is read from the key store, so a crash between the roll and its record costs nothing:
    /// the next call finds the roll done.
    pub(super) fn destroy_old_keys(
        &self,
        jobs: &mut [EraseJob],
        retry: &mut HolderRetry,
        progress: &mut EraseProgress,
    ) -> Result<()> {
        let now_ns = self.now_ns();
        let mut due: Vec<&mut EraseJob> = Vec::new();
        let mut fail = |id: Lsn, kind, message: &str| {
            progress.failed.push(EraseFailure {
                id,
                kind,
                message: message.to_owned(),
            });
        };
        let mut wake_at = Vec::new();
        let mut waiting = Vec::new();
        let mut roll = false;
        let (_, store) = self.domain_keys()?;
        let (tombstones, current, can_confirm) = {
            let store = store.lock()?;
            let can_confirm = store.can_confirm_destroy();
            (
                tombstone_epochs(&*store),
                store.current_epoch(),
                can_confirm,
            )
        };
        let window = u64::try_from(self.inner.options.key_roll_window.as_nanos())
            .map_or(MAX_ROLL_WINDOW_NS, |w| w.min(MAX_ROLL_WINDOW_NS));
        for job in jobs {
            if job.state != EraseState::KeysDeleted {
                continue;
            }
            let served = match deletion_epochs(job, &tombstones) {
                Ok((_, last)) => last < current,
                Err(e) => {
                    fail(job.id, e.kind(), e.message());
                    continue;
                }
            };
            let recorded = job.new_wek != WekEpoch::new(0);
            let roll_at = job.keys_deleted_at_ns.saturating_add(window);
            // If it is recorded but not served, a key came back from an old copy of the store and was
            // deleted again.
            if served && recorded && !can_confirm {
                continue;
            }
            if !served && now_ns < roll_at {
                waiting.push((job, roll_at));
                continue;
            }
            roll |= !served;
            due.push(job);
        }
        // A roll serves those that could still wait as well.
        for (job, roll_at) in waiting {
            if roll {
                due.push(job);
            } else {
                wake_at.push(roll_at);
            }
        }
        let mono = self.inner.clock.monotonic();
        if !due.is_empty() {
            if let Some(pause) = retry.pause(mono) {
                wake_at.push(after_pause(now_ns, pause));
            } else {
                let mut store = store.lock()?;
                let answer = if store.needs_reopen() {
                    store.reopen()
                } else {
                    Ok(())
                }
                .and_then(|()| {
                    if roll {
                        store.roll().map(|r| r.answer)
                    } else {
                        store.retry_destroy()
                    }
                });
                let mut steps = Vec::new();
                let mut complete = true;
                for job in due {
                    let step = match &answer {
                        Ok(answer) => after_roll(job, &*store, answer, now_ns),
                        Err(e) => Err(Error::new(e.kind(), e.message().to_owned())),
                    };
                    let after = step.as_ref().ok().and_then(Option::as_ref);
                    let destroyed = after.is_some_and(|j| j.state == EraseState::Destroyed);
                    complete &= destroyed || (step.is_ok() && !can_confirm);
                    match (&step, &answer) {
                        (Err(e), _) => fail(job.id, e.kind(), e.message()),
                        (Ok(_), Ok(answer)) if !destroyed && can_confirm => {
                            fail(job.id, ErrorKind::Unavailable, &answer.detail);
                        }
                        _ => {}
                    }
                    if let Ok(Some(after)) = step {
                        steps.push((job, after));
                    }
                }
                drop(store);
                if complete {
                    *retry = HolderRetry::default();
                } else {
                    retry.failed(mono);
                    let pause = retry.pause(mono).unwrap_or_default();
                    wake_at.push(after_pause(now_ns, pause));
                }
                for (job, after) in steps {
                    match self.log_erase_step(after) {
                        Ok(after) => *job = after,
                        // The next call finds the roll done and records it then.
                        Err(e) => {
                            self.inner.failures.check_mutable()?;
                            fail(job.id, e.kind(), e.message());
                        }
                    }
                }
            }
        }
        progress.next_at_ns = progress.next_at_ns.into_iter().chain(wake_at).min();
        Ok(())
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
            EraseState::Cancelled => {}
            EraseState::KeysDeleted | EraseState::Destroyed => {
                let store = store.lock()?;
                if job.state == EraseState::KeysDeleted {
                    let current = store.current_epoch();
                    let (_, last) = deletion_epochs(&job, &tombstone_epochs(&*store))?;
                    if last >= current {
                        gaps.push(EraseGap::WrappingKeyInUse);
                    }
                    let mut interrupted = store.interrupted_epochs();
                    interrupted.retain(|epoch| *epoch < current);
                    if !interrupted.is_empty() {
                        gaps.push(EraseGap::InterruptedRolls(interrupted));
                    }
                    gaps.push(if store.can_confirm_destroy() {
                        EraseGap::NotConfirmed
                    } else {
                        EraseGap::HolderCannotConfirm
                    });
                }
                if job.purged_at_ns == 0 {
                    gaps.push(EraseGap::NotPurged);
                }
                if job.new_wek != WekEpoch::new(0) && !store.saves_copies() {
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
