// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Repair of what scrub found (WP-2.5b §3, §4.1, §8).
//!
//! The order is always the same: pin, copy every live chunk from a verified source, read the copy
//! back, commit, and only then retire the damaged copy. A crash in between leaves an extra copy,
//! and the next run of the repair finds it.

use std::collections::{BTreeMap, BTreeSet};

use nerofs_core::id::{ChunkAddress, Lsn};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::schema::remote_pack_key;
use nerofs_metadata::scrub_rows::{
    FindingClass, FindingId, FindingItem, FindingState, RepairAction, ScrubKey, ScrubTarget,
};
use nerofs_storage::object::gc::RepairHoldGuard;

use super::super::apply::stored_manifest;
use super::super::recovery::decode_remote_pack_row;
use super::super::{Vfs, poisoned};
use crate::data::DataStore;
use crate::data_scrub::ScrubData;
use crate::record::RemoteGc;

/// Repairs before automatic repair stops and asks for an operator (rule 7).
pub const DEFAULT_MAX_REPAIRS: u32 = 5;
/// Times a repair starts again because a write referred to the damaged pack meanwhile.
const MAX_ATTEMPTS: usize = 3;

/// How [`Vfs::repair_findings`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairPolicy {
    /// Repairs in the current scrub passes after which the next damage stops repair until
    /// [`Vfs::resume_auto_repair`]. Many at once mean a failing disk or controller, which repair
    /// makes worse. All that is damaged in one pack is one repair.
    pub max_repairs: u32,
    /// Try again what earlier runs gave up on. Without this, it is tried again once a later pass
    /// has seen it.
    pub retry_unrepairable: bool,
}

impl Default for RepairPolicy {
    fn default() -> Self {
        Self {
            max_repairs: DEFAULT_MAX_REPAIRS,
            retry_unrepairable: false,
        }
    }
}

/// Result of [`Vfs::repair_findings`], in findings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepairReport {
    /// Findings looked at.
    pub attempted: usize,
    /// Repaired.
    pub repaired: usize,
    /// No verified copy is left, or the item is one that is only reported.
    pub unrepairable: usize,
    /// Left for a later run, because a source or the space for the copy was not available.
    pub deferred: usize,
    /// No longer damaged or no longer there.
    pub gone: usize,
    /// Repair stopped, or had stopped before, until [`Vfs::resume_auto_repair`].
    pub paused: bool,
    /// Why the first of the deferred findings had to wait.
    pub deferred_because: Option<ErrorKind>,
}

/// What is repaired as a whole. The order is the order of repair: a catalog row tells what a local
/// pack holds, and manifests come last because a repaired pack can bring their chunks back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Unit {
    Segment(Lsn),
    CatalogRow(u64),
    Local(u64),
    Remote(u64),
    NameIndex,
    /// Only reported (§4.2), unless it is intact by now.
    ReportOnly(FindingItem),
}

enum Verdict {
    /// Repaired, with the chunks that came from the remote tier or its cache.
    Repaired(RepairAction, BTreeSet<ChunkAddress>),
    Unrepairable,
    Deferred(ErrorKind),
    Gone,
}

impl Verdict {
    const fn repaired(action: RepairAction) -> Self {
        Self::Repaired(action, BTreeSet::new())
    }
}

const fn unit_of(id: FindingId) -> Unit {
    let remote = matches!(
        id.target,
        ScrubTarget::RemoteShallow | ScrubTarget::RemoteDeep
    );
    match id.item {
        FindingItem::Pack(p) | FindingItem::Chunk(p, _) if remote => Unit::Remote(p),
        FindingItem::Pack(p) | FindingItem::Chunk(p, _) => Unit::Local(p),
        FindingItem::CatalogRow(p) => Unit::CatalogRow(p),
        FindingItem::Segment(lsn) => Unit::Segment(lsn),
        FindingItem::NameIndex => Unit::NameIndex,
        FindingItem::Manifest(_)
        | FindingItem::SnapshotManifest(..)
        | FindingItem::Block(_)
        | FindingItem::MetadataFile => Unit::ReportOnly(id.item),
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Repairs the confirmed findings (§4.1). Unstable and inconclusive ones are left alone: only
    /// damage that two reads agree on is evidence (rule 3).
    ///
    /// Safe to repeat and to interrupt. What cannot be done now, for lack of space or of the remote
    /// tier, stays open for the next call.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the dataset has failed; engine, journal and lock errors.
    pub fn repair_findings(&self, policy: &RepairPolicy) -> Result<RepairReport> {
        self.inner.failures.check_mutable()?;
        let mut report = RepairReport::default();
        let mut units: BTreeMap<Unit, Vec<FindingId>> = BTreeMap::new();
        self.inner.scrub.with(|st| {
            report.paused = st.repair.paused;
            for (&id, row) in &st.findings {
                let confirmed = match row.class {
                    FindingClass::Damaged | FindingClass::MissingChunk => true,
                    // The next checkpoint settles a lost commit.
                    FindingClass::RolledBack
                    | FindingClass::Unstable
                    | FindingClass::Inconclusive => false,
                };
                let wanted = match row.state {
                    FindingState::Open => true,
                    FindingState::Unrepairable => {
                        policy.retry_unrepairable || st.retry.contains(&id)
                    }
                    FindingState::Repaired => false,
                };
                if confirmed && wanted {
                    units.entry(unit_of(id)).or_default().push(id);
                }
            }
        })?;
        if report.paused || units.is_empty() {
            return Ok(report);
        }

        let mut again = Vec::new();
        let mut progress = false;
        for (unit, ids) in units {
            if self.stop_repairs(policy)? {
                report.paused = true;
                break;
            }
            report.attempted += ids.len();
            let verdict = self.repair_unit(unit)?;
            progress |= matches!(verdict, Verdict::Repaired(..));
            if matches!(verdict, Verdict::Unrepairable) {
                again.push((unit, ids));
            } else {
                self.settle_unit(unit, &ids, &verdict, &mut report)?;
            }
        }
        // What one unit lacks, another may have brought back.
        for (unit, ids) in again {
            if progress && !report.paused {
                report.paused = self.stop_repairs(policy)?;
            }
            let verdict = if progress && !report.paused {
                self.repair_unit(unit)?
            } else {
                Verdict::Unrepairable
            };
            self.settle_unit(unit, &ids, &verdict, &mut report)?;
        }
        self.store_scrub_state()?;
        Ok(report)
    }

    /// Lets repair go on after it stopped (rule 7). Find out first why so much was damaged.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the dataset has failed; errors of the checkpoint that stores it.
    pub fn resume_auto_repair(&self) -> Result<()> {
        self.inner.failures.check_mutable()?;
        self.inner.scrub.with(|st| {
            st.repair.paused = false;
            st.touch(ScrubKey::Repair);
            let targets: Vec<ScrubTarget> = st.targets.keys().copied().collect();
            for t in targets {
                st.target(t).repairs = 0;
            }
        })?;
        self.store_scrub_state()
    }

    fn store_scrub_state(&self) -> Result<()> {
        if self.inner.scrub.is_dirty() {
            self.run_checkpoint(false)?;
        }
        Ok(())
    }

    /// Whether the limit of rule 7 is reached. Asked only when there is more to repair.
    fn stop_repairs(&self, policy: &RepairPolicy) -> Result<bool> {
        self.inner.scrub.with(|st| {
            if st.repairs() < policy.max_repairs {
                return false;
            }
            st.repair.paused = true;
            st.touch(ScrubKey::Repair);
            tracing::error!(
                repairs = st.repairs(),
                "too much is damaged; repair stops until an operator resumes it"
            );
            true
        })
    }

    fn settle_unit(
        &self,
        unit: Unit,
        ids: &[FindingId],
        verdict: &Verdict,
        report: &mut RepairReport,
    ) -> Result<()> {
        let now = self.inner.clock.now();
        self.inner.scrub.with(|st| match verdict {
            Verdict::Repaired(action, from_remote) => {
                for &id in ids {
                    let action = match id.item {
                        FindingItem::Chunk(_, a) if from_remote.contains(&a) => {
                            RepairAction::RemoteCopy
                        }
                        _ => *action,
                    };
                    st.settle(id, FindingState::Repaired, action, now);
                    report.repaired += 1;
                }
                if let Some(id) = ids.first() {
                    let row = st.target(id.target);
                    row.repairs = row.repairs.saturating_add(1);
                }
            }
            Verdict::Unrepairable => {
                for &id in ids {
                    st.settle(id, FindingState::Unrepairable, RepairAction::None, now);
                    report.unrepairable += 1;
                }
            }
            Verdict::Deferred(kind) => {
                report.deferred += ids.len();
                report.deferred_because.get_or_insert(*kind);
            }
            Verdict::Gone => {
                for &id in ids {
                    st.forget(id);
                }
                report.gone += ids.len();
            }
        })?;
        match verdict {
            Verdict::Repaired(action, _) => tracing::info!(?unit, ?action, "repaired"),
            Verdict::Unrepairable => tracing::error!(?unit, "damage that cannot be repaired"),
            Verdict::Deferred(kind) => tracing::warn!(?unit, ?kind, "repair deferred"),
            Verdict::Gone => tracing::info!(?unit, "the damage is gone"),
        }
        Ok(())
    }

    fn repair_unit(&self, unit: Unit) -> Result<Verdict> {
        let _drain = self
            .inner
            .drain_lock
            .lock()
            .map_err(|_| poisoned("drain"))?;
        let remote = self.inner.data.remote_bridge();
        let _remote_ops = remote.as_ref().map(|r| r.lock_remote_ops());
        self.inner.failures.check_mutable()?;
        let data = self.inner.data.scrub_data();
        let done = match (unit, data) {
            (Unit::Segment(lsn), _) => self.repair_segment(lsn),
            (Unit::NameIndex, _) => self.repair_name_index(),
            (Unit::CatalogRow(id), Some(data)) => self.repair_catalog_row(data, id),
            (Unit::Local(id), Some(data)) => self.repair_local(data, id),
            (Unit::Remote(id), Some(data)) => self.repair_remote(data, id),
            (Unit::ReportOnly(item), Some(data)) => self.recheck(data, item),
            (Unit::ReportOnly(_), None) => Ok(Verdict::Unrepairable),
            (Unit::CatalogRow(_) | Unit::Local(_) | Unit::Remote(_), None) => Ok(Verdict::Gone),
        };
        done.or_else(|e| match e.kind() {
            // Nothing was retired, and a failed dataset is not something to wait for.
            kind if self.inner.failures.any() => Err(Error::new(kind, e.to_string())),
            kind @ (ErrorKind::NoSpace
            | ErrorKind::Unavailable
            | ErrorKind::Io
            | ErrorKind::Corrupt
            | ErrorKind::AlreadyExists) => {
                tracing::warn!(?unit, error = %e, "repair did not complete");
                Ok(Verdict::Deferred(kind))
            }
            _ => Err(e),
        })
    }

    /// Bytes promised to acknowledged writes that are not in packs yet (§5.3). A repair may only
    /// use what is left after them. Quotas belong here once they exist: add what a dataset has
    /// reserved but not used.
    fn reserved_bytes(&self, data: &dyn ScrubData) -> Result<u64> {
        let pending = self
            .inner
            .pending_bytes
            .load(std::sync::atomic::Ordering::SeqCst);
        Ok(data.staged_bytes()?.saturating_add(pending))
    }

    fn pin(&self, chunks: &BTreeSet<ChunkAddress>, pack_id: u64) -> Option<RepairHoldGuard> {
        self.inner
            .data
            .gc_holds()
            .map(|h| h.pin_repair(chunks.clone(), BTreeSet::from([pack_id])))
    }

    /// With writers held off by `lock`: applies and carves everything logged, and returns whether
    /// `members` has a live chunk that `copied`, the live set of the repair, did not have.
    fn revived(
        &self,
        data: &dyn ScrubData,
        members: &BTreeSet<ChunkAddress>,
        copied: &BTreeSet<ChunkAddress>,
    ) -> Result<bool> {
        self.sync()?;
        self.run_checkpoint(true)?;
        // A row that a power cut could bring back names chunks that must exist.
        self.finish_snapshot_cleanup()?;
        let (live, unknown) = self.references(data, None)?;
        // A manifest that became unreadable meanwhile: start again, and then keep the source.
        Ok(unknown.is_some()
            || members
                .iter()
                .any(|a| live.contains(a) && !copied.contains(a)))
    }

    fn repair_local(&self, data: &dyn ScrubData, pack_id: u64) -> Result<Verdict> {
        for _ in 0..MAX_ATTEMPTS {
            let packs = self.inner.data.local_pack_summaries()?;
            let indexed = packs.iter().find(|s| s.pack_id == pack_id);
            let quarantined = data.quarantined()?.into_iter();
            let Some(byte_len) = indexed.map(|s| s.byte_len).or_else(|| {
                quarantined
                    .filter(|q| q.pack_id == pack_id)
                    .map(|q| q.byte_len)
                    .next()
            }) else {
                return Ok(Verdict::Gone);
            };
            let members = data.pack_addresses(pack_id, false)?;
            let _pin = self.pin(&members, pack_id);
            let (live, unknown) = self.references(data, None)?;
            // The copy exists beside its source for a while, and accepted writes keep their room.
            let room = self.hold_space(byte_len)?;
            let moved = data.repair_local(
                pack_id,
                &live,
                &|asked| self.live_among(data, asked),
                &|| self.reserved_bytes(data),
            )?;
            drop(room);
            if !moved.unstable.is_empty() {
                return Ok(Verdict::Deferred(ErrorKind::Io));
            }
            if !moved.source_removable() {
                // The good chunks have been copied; the pack stays for the others.
                return Ok(if moved.unrecoverable.is_empty() && !moved.incomplete {
                    Verdict::Deferred(ErrorKind::Unavailable)
                } else {
                    Verdict::Unrepairable
                });
            }
            if unknown.is_some() {
                // It may hold chunks of a file whose manifest is lost (rule 8).
                return Ok(Verdict::Unrepairable);
            }
            let lock = self.begin_long()?;
            if self.revived(data, &members, &live)? {
                drop(lock);
                continue;
            }
            self.inner.data.remove_local_packs(&[pack_id])?;
            let copied = moved.repaired.map(|p| p.chunks).unwrap_or_default();
            return Ok(Verdict::Repaired(
                RepairAction::LocalCopy,
                copied.into_iter().collect(),
            ));
        }
        Ok(Verdict::Deferred(ErrorKind::Unavailable))
    }

    fn repair_remote(&self, data: &dyn ScrubData, pack_id: u64) -> Result<Verdict> {
        let Some(bridge) = self.inner.data.remote_bridge() else {
            return Ok(Verdict::Gone);
        };
        for _ in 0..MAX_ATTEMPTS {
            if bridge.catalog().get_pack(pack_id)?.is_none() {
                return Ok(Verdict::Gone);
            }
            let members = data.pack_addresses(pack_id, true)?;
            let _pin = self.pin(&members, pack_id);
            let (live, unknown) = self.references(data, None)?;
            let mut new =
                data.repair_remote(pack_id, &live, &|asked| self.live_among(data, asked))?;
            if new.unstable {
                return Ok(Verdict::Deferred(ErrorKind::Io));
            }
            let lost = !new.unrecoverable.is_empty();
            if new.added.is_none() && new.removed.is_empty() {
                return Ok(if lost {
                    Verdict::Unrepairable
                } else {
                    // Intact after all, or nothing in it is live: that is left to the GC.
                    Verdict::Gone
                });
            }
            let known = unknown.is_none();
            let lock = self.begin_long()?;
            let mut again = false;
            if !known {
                new.removed.clear();
            } else if !new.removed.is_empty() && self.revived(data, &members, &live)? {
                new.removed.clear();
                again = true;
            }
            if new.added.is_some() || !new.removed.is_empty() {
                self.commit_remote_gc(
                    &lock,
                    RemoteGc {
                        added_packs: new.added.into_iter().collect(),
                        removed_pack_ids: new.removed.clone(),
                    },
                )?;
            }
            drop(lock);
            if again {
                continue;
            }
            if new.removed.is_empty() {
                return Ok(Verdict::Unrepairable);
            }
            self.delete_replaced(&new.removed);
            return Ok(Verdict::repaired(RepairAction::LocalCopy));
        }
        Ok(Verdict::Deferred(ErrorKind::Unavailable))
    }

    /// Deletes objects that no committed catalog row names any more. If that fails they are orphans
    /// for the next garbage collection.
    fn delete_replaced(&self, pack_ids: &[u64]) {
        if let (Some(bridge), Some(ds)) = (
            self.inner.data.remote_bridge(),
            self.inner.data.dataset_id(),
        ) && let Err(e) = bridge.delete_packs(ds, pack_ids)
        {
            tracing::warn!(error = %e, "a replaced remote object is left to the garbage collection");
        }
    }

    fn repair_catalog_row(&self, data: &dyn ScrubData, pack_id: u64) -> Result<Verdict> {
        let key = remote_pack_key(pack_id);
        let crypto = self.inner.crypto.as_deref();
        let intact = match self.row_now(&key)? {
            None => true,
            Some(raw) => decode_remote_pack_row(&key, &raw, crypto).is_ok(),
        };
        if intact {
            self.forget_catalog_row(data, pack_id)?;
            return Ok(Verdict::Gone);
        }
        let removed = match data.rebuild_catalog_row(pack_id) {
            Ok(meta) => {
                let lock = self.begin_long()?;
                self.commit_remote_gc(
                    &lock,
                    RemoteGc {
                        added_packs: vec![meta],
                        removed_pack_ids: Vec::new(),
                    },
                )?;
                Vec::new()
            }
            Err(e) if e.kind() != ErrorKind::Corrupt => return Err(e),
            Err(_) => {
                // Row and object are both damaged.
                let bridge = self.inner.data.remote_bridge();
                let listed = match bridge {
                    Some(b) => b.catalog().get_pack(pack_id)?.is_some(),
                    None => false,
                };
                let mut intact = BTreeSet::new();
                if !listed {
                    let (live, unknown) = self.references(data, None)?;
                    if unknown.is_some() {
                        return Ok(Verdict::Unrepairable);
                    }
                    // The good chunks of the object may be the only ones. They go into a new pack: a
                    // row for this one would have to name the chunks that could not be read too.
                    let (saved, complete) = data.save_unlisted_chunks(pack_id, &live)?;
                    if let Some(meta) = saved {
                        let lock = self.begin_long()?;
                        self.commit_remote_gc(
                            &lock,
                            RemoteGc {
                                added_packs: vec![meta],
                                removed_pack_ids: Vec::new(),
                            },
                        )?;
                    }
                    // Before the lock: this reads what is not in the remote catalog yet.
                    if !complete || !self.all_intact(data, &mut intact)? {
                        return Ok(Verdict::Unrepairable);
                    }
                }
                let mut members = None;
                if listed {
                    members = Some(data.pack_addresses(pack_id, true)?);
                    match self.repair_remote(data, pack_id)? {
                        // Intact after all, or nothing in it is live: told apart below.
                        Verdict::Gone => {}
                        done => {
                            if matches!(done, Verdict::Repaired(..)) {
                                self.forget_catalog_row(data, pack_id)?;
                            }
                            return Ok(done);
                        }
                    }
                }
                let lock = self.begin_long()?;
                self.sync()?;
                self.run_checkpoint(true)?;
                self.finish_snapshot_cleanup()?;
                if let Some(members) = members {
                    // The catalog in memory still lists this pack, so it must not vouch for itself.
                    let (live, unknown) = self.references(data, None)?;
                    if unknown.is_some() {
                        return Ok(Verdict::Unrepairable);
                    }
                    if !members.is_disjoint(&live) {
                        // The object is good now and was not when its row was rebuilt: try that again.
                        return Ok(Verdict::Deferred(ErrorKind::Io));
                    }
                } else if !self.all_intact(data, &mut intact)? {
                    return Ok(Verdict::Unrepairable);
                }
                // Nothing needs the pack, so its row and object can go.
                self.commit_remote_gc(
                    &lock,
                    RemoteGc {
                        added_packs: Vec::new(),
                        removed_pack_ids: vec![pack_id],
                    },
                )?;
                vec![pack_id]
            }
        };
        self.forget_catalog_row(data, pack_id)?;
        if !removed.is_empty() {
            self.delete_replaced(&removed);
        }
        Ok(Verdict::repaired(RepairAction::CatalogRow))
    }

    /// Whether every live chunk is known, and is in the remote catalog or in a local pack that still
    /// verifies. `intact` holds the local ones that were checked already.
    fn all_intact(
        &self,
        data: &dyn ScrubData,
        intact: &mut BTreeSet<ChunkAddress>,
    ) -> Result<bool> {
        let (live, unknown) = self.references(data, None)?;
        if unknown.is_some() {
            return Ok(false);
        }
        for address in live {
            if intact.contains(&address) || data.is_remote(address)? {
                continue;
            }
            if !data.is_intact_locally(address) {
                return Ok(false);
            }
            intact.insert(address);
        }
        Ok(true)
    }

    fn forget_catalog_row(&self, data: &dyn ScrubData, pack_id: u64) -> Result<()> {
        let mut rows = data.unreadable()?.catalog_rows;
        if rows.remove(&pack_id) {
            data.set_damaged_catalog_rows(rows)?;
        }
        Ok(())
    }

    fn repair_segment(&self, first: Lsn) -> Result<Verdict> {
        let gone = || {
            self.inner
                .journal
                .with_journal(|j| Ok(first < j.first_lsn()))
        };
        if !gone()? {
            self.retire_segments(first)?;
        }
        Ok(if gone()? {
            Verdict::repaired(RepairAction::SegmentRetired)
        } else {
            // Kept until its records are drained to the remote tier.
            Verdict::Deferred(ErrorKind::Unavailable)
        })
    }

    fn repair_name_index(&self) -> Result<Verdict> {
        match self.rebuild_casefold_index() {
            Ok(()) => Ok(Verdict::repaired(RepairAction::IndexRebuild)),
            // The entries themselves do not allow an index.
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Corrupt | ErrorKind::AlreadyExists | ErrorKind::InvalidArgument
                ) =>
            {
                tracing::error!(error = %e, "the casefold index cannot be rebuilt");
                Ok(Verdict::Unrepairable)
            }
            Err(e) => Err(e),
        }
    }

    /// A manifest may have been replaced or deleted, or its chunks found again. The metadata file
    /// is never repaired in place (rule 9), and neither is what a snapshot preserved.
    fn recheck(&self, data: &dyn ScrubData, item: FindingItem) -> Result<Verdict> {
        let intact = match item {
            FindingItem::Manifest(ino) => match stored_manifest(&self.inner.engine.read()?, ino)? {
                None => !data.unreadable()?.manifests.contains(&ino),
                Some(raw) => {
                    matches!(data.check_manifest(ino, &raw), Ok(missing) if missing.is_empty())
                }
            },
            FindingItem::SnapshotManifest(..) => {
                let found = self.check_preserved(data)?.0;
                !found.iter().any(|(damaged, _)| *damaged == item)
            }
            _ => false,
        };
        Ok(if intact {
            Verdict::Gone
        } else {
            Verdict::Unrepairable
        })
    }
}
