// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Garbage collection, reconciliation, orphan reclamation, copy-before-delete compaction, and
//! full dataset purge (`WP-2.2b`, `T-O6`, `INV-5`, `INV-6`, `INV-7`, `TM-MC-04`, `TM-XT-02`).
//!
//! Strict lock ordering: `drain_lock` → turn at the store → VFS `mutation`/applier →
//! `ObjectData::state` → `LocalTier::state`.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Bound;
use std::sync::{Arc, MutexGuard, PoisonError};

use nerofs_core::id::{ChunkAddress, DatasetId};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::manifest::for_each_preserved_manifest;
use nerofs_metadata::schema::RemotePackMeta;
use nerofs_metadata::snapshot::HoldMode;
use nerofs_storage::object::gc::{
    GcCandidate, GcHolds, GcPolicy, GcReport, GcTracker, PurgeReport, ReconcileReport,
};
use nerofs_storage::object::pack::{PACK_ENTRY_LEN, PACK_FOOTER_LEN, PACK_HEADER_LEN};
use nerofs_storage::object::remote_object::remote_object_key;
use nerofs_storage::object::remote_tier::RemoteBridge;
use nerofs_storage::object::tier::LocalPackSummary;

use super::{Change, Vfs};
use crate::data::DataStore;
use crate::record::{MAX_REMOTE_GC_REMOVED, Record, RemoteGc};

/// Live bytes that one compacted pack may hold. The pack is built in memory.
const MAX_COMPACTED_BYTES: u64 = 64 << 20;
/// Live chunks that one compacted pack may hold: an uploaded pack is described chunk by chunk in
/// one journal record (44 bytes each, at most 16 MiB).
const MAX_COMPACTED_CHUNKS: usize = 64 * 1024;
/// Packs that are checked and deleted while writers wait.
const SWEEP_BATCH_PACKS: usize = 64;
/// Rounds of [`Vfs::empty_packs`] in one collection.
const MAX_EMPTY_ROUNDS: usize = 16;

/// Packs that are compacted into one.
#[derive(Debug, Default)]
struct Group {
    live_bytes: u64,
    live_chunks: usize,
    /// The packs, each with its live bytes.
    sources: Vec<(LocalPackSummary, u64)>,
}

/// A remote pack that is replaced.
#[derive(Debug)]
struct RemoteSource {
    pack_id: u64,
    /// Its chunks, without those of a missing pack that another one holds.
    chunks: BTreeSet<ChunkAddress>,
    live: BTreeSet<ChunkAddress>,
    /// Its object is not in the store any more. What can be read elsewhere goes up again, also when
    /// that is not all of it.
    missing: bool,
}

/// Remote packs whose live chunks go into one new pack.
#[derive(Debug, Default)]
struct RemoteGroup {
    live_bytes: u64,
    live_chunks: usize,
    sources: Vec<RemoteSource>,
}

/// Size of a pack with these chunks.
fn packed_len(chunks: usize, bytes: u64) -> u64 {
    let framing = PACK_HEADER_LEN + PACK_FOOTER_LEN + 4;
    let index = (chunks as u64).saturating_mul(PACK_ENTRY_LEN as u64);
    bytes.saturating_add(index).saturating_add(framing as u64)
}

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
    /// Writers keep working during the slow parts (listing the store, copying, uploading and
    /// deleting remote objects). They wait only for short steps that decide on a bounded number
    /// of packs: each such step first commits everything written so far and then checks again
    /// that nothing it is about to delete is in use, because a new write can refer to a chunk
    /// that was dead a moment ago.
    ///
    /// The phases do not depend on each other: a damaged chunk or a store that fails keeps only the
    /// packs it concerns, everything else is still reclaimed, and the first error is returned at
    /// the end. None of these errors trips the dataset's sticky read-only latch (`TM-PA-03`).
    ///
    /// # Errors
    ///
    /// `ReadOnly` if failed; `Unavailable` if the remote tier is offline; `Corrupt` on integrity
    /// mismatch during compaction or verification.
    pub fn run_gc(&self, policy: &GcPolicy) -> Result<GcReport> {
        // Lock order: drain_lock -> turn at the store -> mutation -> overlay -> applier -> ObjectData -> LocalTier.
        let _drain_guard = self
            .inner
            .drain_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.inner.failures.check_mutable()?;
        if !self.inner.data.uses_carve_cursor() {
            return Ok(GcReport::default());
        }

        let mut report = GcReport::default();
        let _new_chunks = self.inner.data.gc_holds().map(|h| h.keep_new_chunks());
        let mark_set = self.mark()?;
        // The local tier first, whole dead packs before others: it needs nothing from the store, so
        // a store that is slow, down, full of strange objects or busy with another dataset does not
        // hold it up.
        let swept = self.sweep_local(policy, &mark_set, &mut report);
        self.inner.failures.check_mutable()?;
        let spared = self.remove_spare_packs(&mark_set, &mut report);
        self.inner.failures.check_mutable()?;
        let compacted = self.compact_local(policy, &mark_set, &mut report);
        self.inner.failures.check_mutable()?;
        let emptied = self.empty_packs(&mark_set, &mut report);
        self.inner.failures.check_mutable()?;
        let remote = self.inner.data.remote_bridge();
        let remote_done = match (remote, self.inner.data.dataset_id()) {
            (Some(rb), Some(ds)) => {
                let _turn = rb.lock_remote_ops();
                // The turn may have taken long to come.
                let mark_set = self.mark()?;
                self.collect_remote(policy, &mark_set, &rb, ds, &mut report)
            }
            _ => Ok(()),
        };
        swept
            .and(spared)
            .and(compacted)
            .and(emptied)
            .and(remote_done)?;
        Ok(report)
    }

    /// In a nearly full store, frees packs whose chunks are mostly used in part: has the files write anew
    /// what they use of them, copies the other chunks and removes the packs. Edits alone would do the
    /// first, but a full store takes no more of them. Room is short, so it goes on in rounds as long as
    /// each frees something. As with any copied pack, there is no grace period.
    fn empty_packs(&self, live: &BTreeSet<ChunkAddress>, report: &mut GcReport) -> Result<()> {
        let mut live = Cow::Borrowed(live);
        for _ in 0..MAX_EMPTY_ROUNDS {
            let mut kept = self
                .inner
                .data
                .gc_holds()
                .map(|holds| holds.snapshot_held_chunks())
                .unwrap_or_default();
            if let Some(e) = self.add_preserved_chunks(&self.inner.engine.read()?, &mut kept)? {
                return Err(e);
            }
            let data = &self.inner.data;
            let packs = data.choose_packs_to_empty(&live, &kept, &self.pinned_packs(), &|| {
                Ok(self.inner.promised_bytes())
            })?;
            if packs.is_empty() {
                return Ok(());
            }
            let stored = || -> Result<u64> {
                let packs = data.local_pack_summaries()?;
                Ok(packs.iter().map(|s| s.byte_len).sum())
            };
            let before = stored()?;
            self.run_checkpoint(true)?;
            live = Cow::Owned(self.mark()?);
            let mut dead = data.local_pack_summaries()?;
            dead.retain(|s| {
                packs.contains(&s.pack_id) && !s.chunks.iter().any(|(a, _)| live.contains(a))
            });
            let dead: Vec<(u64, BTreeSet<ChunkAddress>)> = dead
                .into_iter()
                .map(|s| (s.pack_id, s.chunks.into_iter().map(|(a, _)| a).collect()))
                .collect();
            for batch in dead.chunks(SWEEP_BATCH_PACKS) {
                self.remove_dead_packs(batch, report)?;
            }
            match self.compact_packs(|s, _| packs.contains(&s.pack_id), &live, report) {
                Err(e) if e.kind() != ErrorKind::NoSpace => return Err(e),
                _ => {}
            }
            // Less what was written anew and copied for it.
            if stored()? >= before {
                return Ok(());
            }
        }
        Ok(())
    }

    /// The chunks that a manifest, one that a snapshot preserved, or a hold refers to.
    fn mark(&self) -> Result<BTreeSet<ChunkAddress>> {
        self.finish_snapshot_cleanup()?;
        let (mut live, r) = {
            let _mutation = self.quiesce()?;
            // Again, for snapshots deleted since; none can be deleted while the lock is held.
            self.finish_snapshot_cleanup()?;
            let mut live = self.inner.data.live_chunk_addresses()?;
            if let Some(holds) = self.inner.data.gc_holds() {
                live.extend(holds.snapshot_held_chunks());
            }
            (live, self.inner.engine.read()?)
        };
        // Writers go on: what a snapshot preserves from now on was live above, or is new.
        match self.add_preserved_chunks(&r, &mut live)? {
            Some(e) => Err(e),
            None => Ok(live),
        }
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

    /// Commits every write into manifests and returns with `mutation` held, so nothing changes
    /// until the guard is dropped (G2 Critical #1). Most of the work happens before the lock.
    pub(super) fn quiesce(&self) -> Result<Change<'_>> {
        self.sync()?;
        self.run_checkpoint(true)?;
        let guard = self.begin_long()?;
        self.inner.failures.check_mutable()?;
        self.sync()?;
        self.run_checkpoint(true)?;
        Ok(guard)
    }

    fn pinned_packs(&self) -> BTreeSet<u64> {
        self.inner
            .data
            .gc_holds()
            .map(|holds| holds.snapshot_pinned_packs())
            .unwrap_or_default()
    }

    /// Those of `addrs`, dead when [`Vfs::mark`] looked, that a manifest or a hold refers to now.
    /// Meaningful only after [`Vfs::quiesce`], while its guard is held.
    ///
    /// Manifests that snapshots preserved are not read again. All they can have gained since are
    /// chunks that were live then, or that were written since: a hold keeps those (see
    /// [`GcHolds::keep_new_chunks`]).
    fn in_use(&self, addrs: &BTreeSet<ChunkAddress>) -> Result<BTreeSet<ChunkAddress>> {
        let mut live = self.inner.data.live_among(addrs)?;
        if let Some(holds) = self.inner.data.gc_holds() {
            live.extend(holds.snapshot_held_chunks().intersection(addrs));
        }
        Ok(live)
    }

    /// A panic leaves the times in it as they are, so the next collection can go on.
    fn tracker(&self) -> MutexGuard<'_, GcTracker> {
        self.inner
            .gc_tracker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Removes packs whose data is also in other packs: what a crash during
    /// compaction leaves.
    fn remove_spare_packs(
        &self,
        mark_set: &BTreeSet<ChunkAddress>,
        report: &mut GcReport,
    ) -> Result<()> {
        let keep = self.pinned_packs();
        let spare = self.inner.data.spare_local_packs(&keep, mark_set)?;
        for batch in spare.chunks(SWEEP_BATCH_PACKS) {
            // Those of their chunks that have no copy were dead.
            self.remove_dead_packs(batch, report)?;
        }
        Ok(())
    }

    /// Removes those packs of which none of these chunks, dead at the last mark, came back into use.
    fn remove_dead_packs(
        &self,
        packs: &[(u64, BTreeSet<ChunkAddress>)],
        report: &mut GcReport,
    ) -> Result<()> {
        let _mutation = self.quiesce()?;
        let swept = self.still_dead(packs)?;
        let ids: Vec<u64> = swept.iter().map(|(pid, _)| *pid).collect();
        let reclaimed = self.inner.data.remove_local_packs(&ids)?;
        report.local_packs_swept += ids.len();
        report.local_bytes_reclaimed = report.local_bytes_reclaimed.saturating_add(reclaimed);
        Ok(())
    }

    /// Phase 2: copy-before-delete compaction of fragmented non-pinned local packs. A group that
    /// fails is left as it is; the first error is returned after all of them.
    fn compact_local(
        &self,
        policy: &GcPolicy,
        mark_set: &BTreeSet<ChunkAddress>,
        report: &mut GcReport,
    ) -> Result<()> {
        let worth = |s: &LocalPackSummary, live_bytes: u64| {
            let dead_pct = s.byte_len.saturating_sub(live_bytes).saturating_mul(100) / s.byte_len;
            dead_pct >= u64::from(policy.compaction_dead_ratio_pct)
        };
        self.compact_packs(worth, mark_set, report)
    }

    /// Those that are `worth` it, given their live bytes.
    fn compact_packs(
        &self,
        worth: impl Fn(&LocalPackSummary, u64) -> bool,
        mark_set: &BTreeSet<ChunkAddress>,
        report: &mut GcReport,
    ) -> Result<()> {
        let pinned = self.pinned_packs();
        let mut groups: Vec<Group> = Vec::new();
        for s in self.inner.data.local_pack_summaries()? {
            if pinned.contains(&s.pack_id) || s.byte_len == 0 {
                continue;
            }
            let live = || s.chunks.iter().filter(|(addr, _)| mark_set.contains(addr));
            let live_bytes: u64 = live().map(|&(_, len)| u64::from(len)).sum();
            let live_chunks = live().count();
            if live_bytes == 0 {
                continue;
            }
            if !worth(&s, live_bytes) {
                continue;
            }
            // Each group becomes one new pack, built in memory.
            if groups.last().is_none_or(|g| {
                g.sources.len() >= MAX_REMOTE_GC_REMOVED
                    || g.live_bytes + live_bytes > MAX_COMPACTED_BYTES
                    || g.live_chunks + live_chunks > MAX_COMPACTED_CHUNKS
            }) {
                groups.push(Group::default());
            }
            if let Some(group) = groups.last_mut() {
                group.live_bytes += live_bytes;
                group.live_chunks += live_chunks;
                group.sources.push((s, live_bytes));
            }
        }
        let mut first: Result<()> = Ok(());
        while let Some(group) = groups.pop() {
            let Err(e) = self.compact_group(&group, mark_set, report) else {
                continue;
            };
            self.inner.failures.check_mutable()?;
            // One damaged, unreadable or missing pack must not keep the others of its group, and a
            // small copy may fit where a large one does not.
            if e.kind() != ErrorKind::Unavailable && group.sources.len() > 1 {
                groups.extend(group.sources.into_iter().map(|source| Group {
                    live_bytes: source.1,
                    sources: vec![source],
                    ..Group::default()
                }));
            } else {
                first = first.and(Err(e));
            }
        }
        first
    }

    fn compact_group(
        &self,
        group: &Group,
        mark_set: &BTreeSet<ChunkAddress>,
        report: &mut GcReport,
    ) -> Result<()> {
        let data = &self.inner.data;
        // The copy exists beside its sources for a while. It must not take the room that accepted
        // writes need, so it is admitted like one.
        let room = self.hold_space(group.live_bytes)?;
        let sources: Vec<u64> = group.sources.iter().map(|(s, _)| s.pack_id).collect();
        let staged = data.stage_compacted_local_pack(&sources, mark_set)?;
        report
            .unreadable_local_packs
            .extend(staged.skipped.iter().map(|s| s.pack_id));
        let Some(compacted) = staged.compacted else {
            return Ok(());
        };
        drop(room);
        let new_pack = compacted.new_pack_id;
        // Packs with a damaged live chunk were left out.
        let listed: BTreeSet<ChunkAddress> = group
            .sources
            .iter()
            .filter(|(s, _)| compacted.source_pack_ids.contains(&s.pack_id))
            .flat_map(|(s, _)| s.chunks.iter().map(|&(addr, _)| addr))
            .collect();
        // Chunks of the sources that are not in the copy.
        let dead: BTreeSet<ChunkAddress> = listed.difference(mark_set).copied().collect();
        {
            let _mutation = self.quiesce()?;
            let pinned = self.pinned_packs();
            if !self.in_use(&dead)?.is_empty()
                || compacted
                    .source_pack_ids
                    .iter()
                    .any(|pid| pinned.contains(pid))
            {
                // A chunk that was not copied came back into use. The sources stay.
                data.remove_local_packs(&[new_pack])?;
                return Ok(());
            }
            let reclaimed = data.remove_local_packs(&compacted.source_pack_ids)?;
            report.local_bytes_reclaimed = report.local_bytes_reclaimed.saturating_add(reclaimed);
        }
        report.compacted_packs_created += 1;
        report.compacted_source_packs_removed += compacted.source_pack_ids.len();
        let mut tracker = self.tracker();
        for &pid in &compacted.source_pack_ids {
            tracker.clear(&GcCandidate::LocalPack(pid));
        }
        Ok(())
    }

    /// Phase 1: local pack mark-and-sweep (grace-gated, pinned packs never swept).
    fn sweep_local(
        &self,
        policy: &GcPolicy,
        mark_set: &BTreeSet<ChunkAddress>,
        report: &mut GcReport,
    ) -> Result<()> {
        let now = self.inner.clock.monotonic();
        let pinned = self.pinned_packs();
        let mut dead: Vec<(u64, BTreeSet<ChunkAddress>)> = Vec::new();
        {
            let mut tracker = self.tracker();
            for s in &self.inner.data.local_pack_summaries()? {
                let cand = GcCandidate::LocalPack(s.pack_id);
                if pinned.contains(&s.pack_id)
                    || s.chunks.iter().any(|(addr, _)| mark_set.contains(addr))
                {
                    tracker.mark_live(&cand);
                } else if tracker.observe_dead(cand, now, policy.grace_period) {
                    dead.push((s.pack_id, s.chunks.iter().map(|&(addr, _)| addr).collect()));
                } else {
                    report.retained_in_grace += 1;
                }
            }
        }
        let remote = self.inner.data.remote_bridge();
        for batch in dead.chunks(SWEEP_BATCH_PACKS) {
            let swept = {
                let _mutation = self.quiesce()?;
                let swept = self.still_dead(batch)?;
                let ids: Vec<u64> = swept.iter().map(|(pid, _)| *pid).collect();
                let reclaimed = self.inner.data.remove_local_packs(&ids)?;
                report.local_packs_swept += ids.len();
                report.local_bytes_reclaimed =
                    report.local_bytes_reclaimed.saturating_add(reclaimed);
                swept
            };
            if let Some(rb) = &remote {
                for addr in swept.iter().flat_map(|(_, addrs)| addrs) {
                    if !rb.catalog().contains_chunk(*addr)? {
                        rb.cache().evict(*addr);
                    }
                }
            }
            let mut tracker = self.tracker();
            for (pid, _) in batch {
                tracker.clear(&GcCandidate::LocalPack(*pid));
            }
        }
        Ok(())
    }

    /// The packs of `batch` that are neither pinned nor in use now (see [`Vfs::in_use`]).
    fn still_dead<'b>(
        &self,
        batch: &'b [(u64, BTreeSet<ChunkAddress>)],
    ) -> Result<Vec<&'b (u64, BTreeSet<ChunkAddress>)>> {
        let all: BTreeSet<ChunkAddress> = batch.iter().flat_map(|(_, a)| a).copied().collect();
        let used = self.in_use(&all)?;
        let pinned = self.pinned_packs();
        Ok(batch
            .iter()
            .filter(|(pid, addrs)| !pinned.contains(pid) && addrs.is_disjoint(&used))
            .collect())
    }

    /// Phase 3: the store. The caller has its turn at it, so nothing else adds or removes packs
    /// meanwhile.
    fn collect_remote(
        &self,
        policy: &GcPolicy,
        mark_set: &BTreeSet<ChunkAddress>,
        rb: &RemoteBridge,
        ds: DatasetId,
        report: &mut GcReport,
    ) -> Result<()> {
        let listed = rb.reconcile(ds, &self.pinned_packs())?;
        // An abandoned upload must not share its id with a pack made later: the store never
        // replaces an object, so that pack could not be uploaded.
        self.inner.data.skip_pack_ids(&listed.listed_pack_ids)?;
        let missing: BTreeSet<u64> = listed.missing_committed_packs.iter().copied().collect();
        let swept = self.sweep_remote(policy, mark_set, rb, ds, listed, report);
        self.inner.failures.check_mutable()?;
        let compacted = self.compact_remote(policy, mark_set, rb, ds, &missing, report);
        for &pack in &missing {
            if !rb.catalog().contains_pack(pack)? {
                report.missing_remote_packs_replaced += 1;
            }
        }
        swept.and(compacted)
    }

    /// Replaces fragmented remote packs, and those whose objects are `missing`, by new ones with their
    /// live chunks. Local packs do not matter: the two tiers are compacted at different times, and
    /// only the chunks count.
    fn compact_remote(
        &self,
        policy: &GcPolicy,
        mark_set: &BTreeSet<ChunkAddress>,
        rb: &RemoteBridge,
        ds: DatasetId,
        missing: &BTreeSet<u64>,
        report: &mut GcReport,
    ) -> Result<()> {
        let pinned = self.pinned_packs();
        let mut groups: Vec<RemoteGroup> = Vec::new();
        let packs = rb.catalog().all_packs()?;
        let present: BTreeSet<ChunkAddress> = if missing.is_empty() {
            BTreeSet::new()
        } else {
            let there = packs.iter().filter(|p| !missing.contains(&p.pack_id));
            there.flat_map(|p| &p.chunks).map(|c| c.0).collect()
        };
        for p in packs {
            if pinned.contains(&p.pack_id) {
                continue;
            }
            let lost = missing.contains(&p.pack_id);
            let mut chunks = BTreeSet::new();
            let mut live = BTreeSet::new();
            let mut live_bytes = 0u64;
            for &(addr, _, len) in &p.chunks {
                if lost && present.contains(&addr) {
                    continue;
                }
                chunks.insert(addr);
                if mark_set.contains(&addr) && live.insert(addr) {
                    live_bytes = live_bytes.saturating_add(u64::from(len));
                }
            }
            // Against the size of the new pack, or a small one would be replaced again and again.
            let after = packed_len(live.len(), live_bytes);
            let saved_pct =
                p.pack_len.saturating_sub(after).saturating_mul(100) / p.pack_len.max(1);
            let worth = saved_pct >= u64::from(policy.compaction_dead_ratio_pct).max(1);
            if !lost && (live.is_empty() || !worth) {
                continue;
            }
            if groups.last().is_none_or(|g| {
                g.sources.len() >= MAX_REMOTE_GC_REMOVED
                    || g.live_bytes + live_bytes > MAX_COMPACTED_BYTES
                    || g.live_chunks + live.len() > MAX_COMPACTED_CHUNKS
            }) {
                groups.push(RemoteGroup::default());
            }
            if let Some(group) = groups.last_mut() {
                group.live_bytes += live_bytes;
                group.live_chunks += live.len();
                group.sources.push(RemoteSource {
                    pack_id: p.pack_id,
                    chunks,
                    live,
                    missing: lost,
                });
            }
        }
        let mut first = Ok(());
        for group in groups {
            let done = self.compact_remote_group(&group, rb, ds, report);
            self.inner.failures.check_mutable()?;
            let offline = matches!(&done, Err(e) if e.kind() == ErrorKind::Unavailable);
            first = first.and(done);
            if offline {
                break;
            }
        }
        first
    }

    fn compact_remote_group(
        &self,
        group: &RemoteGroup,
        rb: &RemoteBridge,
        ds: DatasetId,
        report: &mut GcReport,
    ) -> Result<()> {
        // INV-5 / INV-7: upload and verify the new pack BEFORE committing RemoteGc, and commit it
        // with a checkpoint BEFORE deleting the old ones.
        let all: BTreeSet<ChunkAddress> = group
            .sources
            .iter()
            .flat_map(|s| &s.live)
            .copied()
            .collect();
        // A pack with a chunk that has no readable copy stays as it is, and nothing of it is copied: a
        // copy would be made again by every collection.
        let mut replaced: Vec<&RemoteSource> = Vec::new();
        let new = self.inner.data.upload_chunks(&all, &mut |unreadable| {
            let whole = |s: &&RemoteSource| s.live.is_disjoint(unreadable);
            replaced = group.sources.iter().filter(whole).collect();
            let copied = group.sources.iter().filter(|s| whole(s) || s.missing);
            let copied = copied.flat_map(|s| s.live.difference(unreadable));
            copied.copied().collect()
        })?;
        let new_id = new.as_ref().map(|p| p.pack_id);
        let copied: BTreeSet<ChunkAddress> = new
            .iter()
            .flat_map(|p| p.chunks.iter().map(|c| c.address))
            .collect();
        let dead: BTreeSet<ChunkAddress> = replaced
            .iter()
            .flat_map(|s| s.chunks.difference(&copied))
            .copied()
            .collect();
        let mut ids: Vec<u64> = replaced.iter().map(|s| s.pack_id).collect();
        ids.sort_unstable();
        let mut logged = false;
        let committed = self.commit_replacement(&dead, &ids, new, &mut logged);
        if !logged {
            // Nothing can refer to the new object. If this fails it is an orphan for a later pass.
            let _ = rb.delete_packs(ds, new_id.as_slice());
            return committed;
        }
        committed?;
        report.remote_packs_compacted += ids.len();
        {
            let mut tracker = self.tracker();
            for &pid in &ids {
                tracker.clear(&GcCandidate::RemotePack(pid));
            }
        }
        // Nothing refers to them any more. If this fails they are orphans for a later pass.
        rb.delete_packs(ds, &ids)?;
        Ok(())
    }

    /// Puts `new` in the place of the packs `ids`, unless one of `dead`, their chunks that `new`
    /// does not hold, came back into use. `logged` tells whether the journal may name `new`, also
    /// after an error.
    fn commit_replacement(
        &self,
        dead: &BTreeSet<ChunkAddress>,
        ids: &[u64],
        new: Option<RemotePackMeta>,
        logged: &mut bool,
    ) -> Result<()> {
        if ids.is_empty() && new.is_none() {
            return Ok(());
        }
        let mutation = self.quiesce()?;
        let pinned = self.pinned_packs();
        if ids.iter().any(|pid| pinned.contains(pid)) || !self.in_use(dead)?.is_empty() {
            return Ok(());
        }
        let gc = Record::RemoteGc(RemoteGc {
            added_packs: new.into_iter().collect(),
            removed_pack_ids: ids.to_vec(),
        });
        let done = self.log(&mutation, gc);
        // A failed append may still be in the journal; the dataset is then read-only.
        *logged = done.is_ok() || self.inner.failures.any();
        done?;
        self.make_durable()?;
        self.run_checkpoint(true)
    }

    /// Remote orphan reclaim and committed remote pack sweep.
    fn sweep_remote(
        &self,
        policy: &GcPolicy,
        mark_set: &BTreeSet<ChunkAddress>,
        rb: &RemoteBridge,
        ds: DatasetId,
        listed: ReconcileReport,
        report: &mut GcReport,
    ) -> Result<()> {
        let now = self.inner.clock.monotonic();
        let pinned = self.pinned_packs();
        report.reconcile_missing_remote_packs = listed.missing_committed_packs;
        report.unrecognized_remote_keys = listed.unrecognized_keys;

        // Packs of the catalog are not orphans, whatever the listing was compared with.
        let committed: BTreeSet<String> = rb
            .catalog()
            .pack_ids()?
            .into_iter()
            .map(|pid| remote_object_key(ds, pid))
            .collect();
        let mut orphans = Vec::new();
        {
            // Pins taken since the listing count too.
            let pinned_keys: BTreeSet<String> = pinned
                .iter()
                .map(|&pid| remote_object_key(ds, pid))
                .collect();
            let mut seen = BTreeSet::new();
            let mut tracker = self.tracker();
            for orphan in listed.orphans {
                if pinned_keys.contains(&orphan.key) || committed.contains(&orphan.key) {
                    continue;
                }
                seen.insert(orphan.key.clone());
                let cand = GcCandidate::RemoteOrphan(orphan.key.clone());
                if !tracker.observe_dead(cand, now, policy.grace_period) {
                    report.retained_in_grace += 1;
                } else if orphans.len() < policy.max_orphan_reclaim_per_pass {
                    orphans.push(orphan.key);
                }
            }
            tracker.retain_orphans(&seen);
        }
        let mut reclaimed = Vec::new();
        let mut first = rb.delete_orphan_keys(&orphans, |key| reclaimed.push(key.to_owned()));
        report.remote_orphans_reclaimed = reclaimed.len();
        {
            let mut tracker = self.tracker();
            for key in reclaimed {
                tracker.clear(&GcCandidate::RemoteOrphan(key));
            }
        }
        if matches!(&first, Err(e) if e.kind() == ErrorKind::Unavailable) {
            return first;
        }

        let mut dead: Vec<(u64, BTreeSet<ChunkAddress>)> = Vec::new();
        {
            let mut tracker = self.tracker();
            for p in &rb.catalog().all_packs()? {
                let cand = GcCandidate::RemotePack(p.pack_id);
                if pinned.contains(&p.pack_id)
                    || p.chunks.iter().any(|(addr, _, _)| mark_set.contains(addr))
                {
                    tracker.mark_live(&cand);
                } else if tracker.observe_dead(cand, now, policy.grace_period) {
                    dead.push((
                        p.pack_id,
                        p.chunks.iter().map(|&(addr, _, _)| addr).collect(),
                    ));
                } else {
                    report.retained_in_grace += 1;
                }
            }
        }
        for batch in dead.chunks(SWEEP_BATCH_PACKS) {
            let (ids, addrs) = {
                let mutation = self.quiesce()?;
                let swept = self.still_dead(batch)?;
                let mut ids: Vec<u64> = swept.iter().map(|(pid, _)| *pid).collect();
                ids.sort_unstable();
                if ids.is_empty() {
                    continue;
                }
                // INV-7: commit Record::RemoteGc + checkpoint BEFORE deleting remote objects.
                self.commit_remote_gc(
                    &mutation,
                    RemoteGc {
                        added_packs: Vec::new(),
                        removed_pack_ids: ids.clone(),
                    },
                )?;
                let addrs: Vec<ChunkAddress> = swept.iter().flat_map(|(_, a)| a).copied().collect();
                (ids, addrs)
            };
            // They are out of the catalog: what is not deleted now is an orphan for a later pass.
            report.remote_packs_swept += ids.len();
            if let Err(e) = rb.delete_packs(ds, &ids) {
                if e.kind() == ErrorKind::Unavailable {
                    return first.and(Err(e));
                }
                first = first.and(Err(e));
            }
            for addr in addrs {
                rb.cache().evict(addr);
            }
            let mut tracker = self.tracker();
            for (pid, _) in batch {
                tracker.clear(&GcCandidate::RemotePack(*pid));
            }
        }
        first
    }

    pub(super) fn commit_remote_gc(&self, lock: &Change<'_>, gc: RemoteGc) -> Result<()> {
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
            let _remote_guard = remote.as_ref().map(|r| r.lock_remote_ops());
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
