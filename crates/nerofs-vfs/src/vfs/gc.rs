// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Garbage collection, reconciliation, orphan reclamation, copy-before-delete compaction, and
//! full dataset purge (`WP-2.2b`, `T-O6`, `INV-5`, `INV-6`, `INV-7`, `TM-MC-04`, `TM-XT-02`).
//!
//! Strict lock ordering: `drain_lock` → `remote_op_lock` → VFS `mutation`/applier →
//! `ObjectData::state` → `LocalTier::state`.

use std::collections::BTreeSet;
use std::ops::Bound;
use std::sync::Arc;

use nerofs_core::id::ChunkAddress;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::manifest::for_each_preserved_manifest;
use nerofs_metadata::snapshot::HoldMode;
use nerofs_storage::object::gc::{GcCandidate, GcHolds, GcPolicy, GcReport, PurgeReport};
use nerofs_storage::object::remote_tier::{MAX_PACK_CHUNKS, RemoteBridge};

use super::{Vfs, poisoned};
use crate::data::DataStore;
use crate::record::{MAX_REMOTE_GC_REMOVED, Record, RemoteGc};

/// Compactions tried in one pass while the id of the new pack turns out to be taken.
const MAX_COMPACTION_ATTEMPTS: usize = 4;

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Returns the dataset's shared [`GcHolds`] registry for open-unlinked files
    /// (`WP-2.4a`) and in-flight carves and drains, or `None` on non-object data planes.
    #[must_use]
    pub fn gc_holds(&self) -> Option<Arc<GcHolds>> {
        self.inner.data.gc_holds()
    }

    /// Runs one mark-and-sweep GC, compaction, reconciliation, and orphan reclamation pass
    /// (`WP-2.2b`).
    ///
    /// Transient remote errors return [`ErrorKind::Unavailable`] without tripping the dataset's
    /// sticky read-only latch so local operations continue while offline (`TM-PA-03`).
    ///
    /// # Errors
    ///
    /// `ReadOnly` if failed; `Unavailable` if the remote tier is offline; `Corrupt` on integrity
    /// mismatch during compaction or verification.
    pub fn run_gc(&self, policy: &GcPolicy) -> Result<GcReport> {
        let _drain_guard = self
            .inner
            .drain_lock
            .lock()
            .map_err(|_| poisoned("drain"))?;
        let remote = self.inner.data.remote_bridge();
        let _remote_guard = remote.as_ref().map(|r| r.lock_remote_ops()).transpose()?;
        // Hold `mutation` across flush/checkpoint/mark/compact/sweep/log so concurrent writers
        // cannot allocate, re-reference, or seal chunks against a stale `mark_set` (G2 Critical #1).
        // Lock order: drain_lock -> remote_op_lock -> mutation -> overlay -> applier -> ObjectData -> LocalTier.
        self.finish_snapshot_cleanup()?;
        let mut_guard = self.begin()?;

        self.inner.failures.check_mutable()?;
        if !self.inner.data.uses_carve_cursor() {
            return Ok(GcReport::default());
        }

        // Flush and carve all durable writes into committed manifests before computing mark set.
        self.sync()?;
        self.run_checkpoint(true)?;
        // Again, for snapshots deleted since; none can be deleted while the lock is held.
        self.finish_snapshot_cleanup()?;

        let mut report = GcReport::default();
        let now = self.inner.clock.monotonic();

        let mut mark_set = self.inner.data.live_chunk_addresses()?;
        let (held_chunks, pinned_packs) = match self.inner.data.gc_holds() {
            Some(holds) => (holds.snapshot_held_chunks(), holds.snapshot_pinned_packs()),
            None => (BTreeSet::new(), BTreeSet::new()),
        };
        mark_set.extend(held_chunks);
        if let Some(e) = self.add_preserved_chunks(&self.inner.engine.read()?, &mut mark_set)? {
            return Err(e);
        }

        // Phase 1: Copy-before-delete compaction of fragmented non-pinned local packs. If it fails,
        // the other phases still reclaim what they can and the error is returned at the end.
        let mut compacted = Err(Error::new(
            ErrorKind::Unavailable,
            "no free pack id found for compaction",
        ));
        for _ in 0..MAX_COMPACTION_ATTEMPTS {
            compacted = self.compact(
                policy,
                &mut_guard,
                remote.as_deref(),
                (&mark_set, &pinned_packs),
                &mut report,
            );
            // The id of the new pack belongs to an object the catalog does not know; the next is free.
            if !matches!(&compacted, Err(e) if e.kind() == ErrorKind::AlreadyExists) {
                break;
            }
        }
        // A failed dataset must not delete anything more.
        self.inner.failures.check_mutable()?;

        // Phase 2: Local pack mark-and-sweep (grace-gated, pinned packs never swept).
        let current_summaries = self.inner.data.local_pack_summaries()?;
        let mut local_sweep_ids = Vec::new();
        let mut dead_local_addrs = Vec::new();
        {
            let mut tracker = self
                .inner
                .gc_tracker
                .lock()
                .map_err(|_| poisoned("gc_tracker"))?;
            for s in &current_summaries {
                if pinned_packs.contains(&s.pack_id) {
                    tracker.mark_live(&GcCandidate::LocalPack(s.pack_id));
                    continue;
                }
                let has_live = s.chunks.iter().any(|(addr, _)| mark_set.contains(addr));
                let cand = GcCandidate::LocalPack(s.pack_id);
                if has_live {
                    tracker.mark_live(&cand);
                } else if tracker.observe_dead(cand, now, policy.grace_period) {
                    local_sweep_ids.push(s.pack_id);
                    for &(addr, _) in &s.chunks {
                        dead_local_addrs.push(addr);
                    }
                } else {
                    report.retained_in_grace += 1;
                }
            }
        }
        if !local_sweep_ids.is_empty() {
            let reclaimed = self.inner.data.remove_local_packs(&local_sweep_ids)?;
            report.local_packs_swept = local_sweep_ids.len();
            report.local_bytes_reclaimed = report.local_bytes_reclaimed.saturating_add(reclaimed);
            if let Some(ref rb) = remote {
                for addr in dead_local_addrs {
                    if !rb.catalog().contains_chunk(addr)? {
                        rb.cache().evict(addr);
                    }
                }
            }
            let mut tracker = self
                .inner
                .gc_tracker
                .lock()
                .map_err(|_| poisoned("gc_tracker"))?;
            for pid in local_sweep_ids {
                tracker.clear(&GcCandidate::LocalPack(pid));
            }
        }

        // Phase 3: Remote reconcile, orphan reclaim, and committed remote pack sweep.
        if let (Some(rb), Some(ds)) = (remote.as_ref(), self.inner.data.dataset_id()) {
            let rec = rb.reconcile(ds, &pinned_packs)?;
            report.reconcile_missing_remote_packs = rec.missing_committed_packs;
            report.unrecognized_remote_keys = rec.unrecognized_keys;

            let mut orphans_to_delete = Vec::new();
            let mut seen_orphans = BTreeSet::new();
            {
                let mut tracker = self
                    .inner
                    .gc_tracker
                    .lock()
                    .map_err(|_| poisoned("gc_tracker"))?;
                for orphan in &rec.orphans {
                    seen_orphans.insert(orphan.key.clone());
                    let cand = GcCandidate::RemoteOrphan(orphan.key.clone());
                    if tracker.observe_dead(cand, now, policy.grace_period) {
                        if orphans_to_delete.len() < policy.max_orphan_reclaim_per_pass {
                            orphans_to_delete.push(orphan.key.clone());
                        }
                    } else {
                        report.retained_in_grace += 1;
                    }
                }
            }
            if !orphans_to_delete.is_empty() {
                let deleted = rb.delete_orphan_keys(&orphans_to_delete)?;
                report.remote_orphans_reclaimed = deleted;
                let mut tracker = self
                    .inner
                    .gc_tracker
                    .lock()
                    .map_err(|_| poisoned("gc_tracker"))?;
                for key in orphans_to_delete {
                    tracker.clear(&GcCandidate::RemoteOrphan(key));
                }
            }
            {
                let mut tracker = self
                    .inner
                    .gc_tracker
                    .lock()
                    .map_err(|_| poisoned("gc_tracker"))?;
                tracker.retain_orphans(&seen_orphans);
            }

            let all_remote = rb.catalog().all_packs()?;
            let mut remote_sweep_ids = Vec::new();
            let mut remote_dead_addrs = Vec::new();
            {
                let mut tracker = self
                    .inner
                    .gc_tracker
                    .lock()
                    .map_err(|_| poisoned("gc_tracker"))?;
                for p in &all_remote {
                    if pinned_packs.contains(&p.pack_id) {
                        tracker.mark_live(&GcCandidate::RemotePack(p.pack_id));
                        continue;
                    }
                    let has_live = p.chunks.iter().any(|(addr, _, _)| mark_set.contains(addr));
                    let cand = GcCandidate::RemotePack(p.pack_id);
                    if has_live {
                        tracker.mark_live(&cand);
                    } else if tracker.observe_dead(cand, now, policy.grace_period) {
                        remote_sweep_ids.push(p.pack_id);
                        for &(addr, _, _) in &p.chunks {
                            remote_dead_addrs.push(addr);
                        }
                    } else {
                        report.retained_in_grace += 1;
                    }
                }
            }
            remote_sweep_ids.sort_unstable();
            remote_sweep_ids.dedup();
            // The rest stays observed as dead and goes in the next pass.
            remote_sweep_ids.truncate(MAX_REMOTE_GC_REMOVED);
            if !remote_sweep_ids.is_empty() {
                // INV-7: commit Record::RemoteGc + checkpoint BEFORE deleting remote objects.
                self.commit_remote_gc(
                    &mut_guard,
                    RemoteGc {
                        added_packs: Vec::new(),
                        removed_pack_ids: remote_sweep_ids.clone(),
                    },
                )?;
                let deleted = rb.delete_packs(ds, &remote_sweep_ids)?;
                report.remote_packs_swept = deleted;
                for addr in remote_dead_addrs {
                    if !mark_set.contains(&addr) {
                        rb.cache().evict(addr);
                    }
                }
                let mut tracker = self
                    .inner
                    .gc_tracker
                    .lock()
                    .map_err(|_| poisoned("gc_tracker"))?;
                for pid in remote_sweep_ids {
                    tracker.clear(&GcCandidate::RemotePack(pid));
                }
            }
        }

        compacted?;
        Ok(report)
    }

    /// Copies the live chunks of fragmented local packs into one new pack and removes the sources,
    /// here and on the remote. `AlreadyExists` if the new pack's id is taken on the remote: nothing
    /// is changed then, and a repeated call takes another id.
    fn compact(
        &self,
        policy: &GcPolicy,
        lock: &std::sync::MutexGuard<'_, super::Alloc>,
        remote: Option<&RemoteBridge>,
        (mark_set, pinned): (&BTreeSet<ChunkAddress>, &BTreeSet<u64>),
        report: &mut GcReport,
    ) -> Result<()> {
        let summaries = self.inner.data.local_pack_summaries()?;
        let mut compacted_sources = Vec::new();
        let mut compacted_chunks = 0usize;
        for s in &summaries {
            if pinned.contains(&s.pack_id) || s.byte_len == 0 {
                continue;
            }
            let mut live_bytes = 0u64;
            let mut live_count = 0usize;
            for &(addr, len) in &s.chunks {
                if mark_set.contains(&addr) {
                    live_bytes = live_bytes.saturating_add(u64::from(len));
                    live_count += 1;
                }
            }
            if live_count == 0 {
                continue;
            }
            let dead_bytes = s.byte_len.saturating_sub(live_bytes);
            let dead_pct = dead_bytes.saturating_mul(100) / s.byte_len;
            // The rest waits for the next pass, or the new pack's catalog entry could outgrow a record.
            if dead_pct >= u64::from(policy.compaction_dead_ratio_pct)
                && compacted_chunks + live_count <= MAX_PACK_CHUNKS
                && compacted_sources.len() < MAX_REMOTE_GC_REMOVED
            {
                compacted_chunks += live_count;
                compacted_sources.push(s.pack_id);
            }
        }
        if !compacted_sources.is_empty()
            && let Some(compacted) = self
                .inner
                .data
                .stage_compacted_local_pack(&compacted_sources, mark_set)?
        {
            let mut old_remote_ids: Vec<u64> = Vec::new();
            if let Some(rb) = remote {
                // An equal pack id does not prove equal contents: retire a remote pack only if every
                // live chunk it holds was in the compacted sources, and so is in the new pack (INV-7).
                let copied: BTreeSet<_> = summaries
                    .iter()
                    .filter(|s| compacted.source_pack_ids.contains(&s.pack_id))
                    .flat_map(|s| s.chunks.iter().map(|&(addr, _)| addr))
                    .collect();
                for &pid in &compacted.source_pack_ids {
                    if let Some(p) = rb.catalog().get_pack(pid)?
                        && p.chunks
                            .iter()
                            .all(|(addr, _, _)| copied.contains(addr) || !mark_set.contains(addr))
                    {
                        old_remote_ids.push(pid);
                    }
                }
                old_remote_ids.sort_unstable();
                old_remote_ids.dedup();
                if !old_remote_ids.is_empty() {
                    // INV-5 / INV-7: upload + verify replacement pack BEFORE committing RemoteGc,
                    // and commit RemoteGc + checkpoint BEFORE deleting superseded remote packs.
                    let new_meta = match self.inner.data.upload_remote_pack(compacted.new_pack_id) {
                        Ok(meta) => meta,
                        Err(e) => {
                            // The sources stay, so the copy must go: every pass of an outage would
                            // otherwise leave one more behind until the tier is full.
                            self.inner
                                .data
                                .remove_local_packs(&[compacted.new_pack_id])?;
                            return Err(e);
                        }
                    };
                    self.commit_remote_gc(
                        lock,
                        RemoteGc {
                            added_packs: vec![new_meta],
                            removed_pack_ids: old_remote_ids.clone(),
                        },
                    )?;
                    if let Some(ds) = self.inner.data.dataset_id() {
                        rb.delete_packs(ds, &old_remote_ids)?;
                    }
                }
            }
            let reclaimed = self
                .inner
                .data
                .remove_local_packs(&compacted.source_pack_ids)?;
            report.local_bytes_reclaimed = report.local_bytes_reclaimed.saturating_add(reclaimed);
            report.compacted_packs_created = 1;
            report.compacted_source_packs_removed = compacted.source_pack_ids.len();
            let mut tracker = self
                .inner
                .gc_tracker
                .lock()
                .map_err(|_| poisoned("gc_tracker"))?;
            for &pid in &compacted.source_pack_ids {
                tracker.clear(&GcCandidate::LocalPack(pid));
                tracker.clear(&GcCandidate::RemotePack(pid));
            }
        }
        Ok(())
    }

    /// Adds the chunks of every manifest that a snapshot preserved (`WP-2.5c`), read from the engine
    /// each time: an in-memory list would be empty after a restart, and one missed refill would
    /// delete data. A damaged row is left out and the first such error returned as the value; then,
    /// and on an error, `out` is incomplete and nothing may be deleted by it.
    pub(super) fn add_preserved_chunks(
        &self,
        r: &impl ReadTxn,
        out: &mut BTreeSet<ChunkAddress>,
    ) -> Result<Option<Error>> {
        let mut damaged = None;
        for_each_preserved_manifest(r, |_, ino, manifest| {
            let add = || -> Result<()> {
                if let (Some(ino), Some(manifest)) = (ino, manifest?) {
                    out.extend(self.inner.data.manifest_chunk_addresses(ino, manifest)?);
                }
                Ok(())
            };
            match add() {
                Err(e) if e.kind() == ErrorKind::Corrupt => {
                    damaged.get_or_insert(e);
                    Ok(())
                }
                res => res,
            }
        })?;
        Ok(damaged)
    }

    pub(super) fn commit_remote_gc(
        &self,
        lock: &std::sync::MutexGuard<'_, super::Alloc>,
        gc: RemoteGc,
    ) -> Result<()> {
        self.log(lock, Record::RemoteGc(gc))?;
        self.make_durable()?;
        self.run_checkpoint(true)
    }

    /// Removes a dataset across all tiers (`WP-2.2b`, `BACKLOG.md` §3 parity, `TM-XT-02`):
    ///
    /// 1. Stops the applier thread cleanly.
    /// 2. Purges remote objects first (returns [`ErrorKind::Unavailable`] without wiping local
    ///    state if offline).
    /// 3. Purges local packs/files.
    /// 4. Purges all journal segment files.
    /// 5. Deletes every metadata KV row with `Commit::Checkpoint`.
    ///
    /// # Errors
    ///
    /// `NotPermitted` while a snapshot has a hold, or while an erase has not ended: its receipt
    /// ([`Vfs::erase_receipt`]) goes with the dataset, so save it first;
    /// `Unavailable` if the remote tier is offline (local state stays intact); I/O or engine
    /// errors from subsequent purge steps.
    pub fn purge(mut self) -> Result<PurgeReport> {
        if self
            .snapshot_records()?
            .iter()
            .any(|s| s.hold_mode != HoldMode::None)
        {
            return Err(Error::new(
                ErrorKind::NotPermitted,
                "a snapshot of this dataset has a hold; the dataset cannot be purged",
            ));
        }
        self.require_final_receipts()?;
        self.stop_thread();
        let remote_objects_deleted = {
            let remote = self.inner.data.remote_bridge();
            let _remote_guard = remote.as_ref().map(|r| r.lock_remote_ops()).transpose()?;
            self.inner.data.purge_remote()?
        };
        let (local_packs_deleted, local_bytes_reclaimed) = self.inner.data.purge_local()?;
        let journal_segments_deleted = self.inner.journal.purge_all_segments()?;

        let keys: Vec<Vec<u8>> = self
            .inner
            .engine
            .read()?
            .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)?
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let metadata_keys_deleted = keys.len();
        if !keys.is_empty() {
            let mut w = self.inner.engine.write()?;
            for k in &keys {
                w.delete(k)?;
            }
            w.commit(Commit::Checkpoint)?;
        } else {
            let w = self.inner.engine.write()?;
            w.commit(Commit::Checkpoint)?;
        }
        // Mark failed in memory so Drop does nothing further.
        self.inner.failures.set(
            super::FailureCause::Journal,
            &Error::new(ErrorKind::ReadOnly, "dataset purged"),
        );

        Ok(PurgeReport {
            remote_objects_deleted,
            local_packs_deleted,
            local_bytes_reclaimed,
            journal_segments_deleted,
            metadata_keys_deleted,
        })
    }
}
