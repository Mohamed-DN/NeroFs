// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Garbage collection primitives: policy, grace-period tracker (`T-O6`), hold registry
//! (`open-unlinked` for `WP-2.4a`, `snapshot` for `WP-2.5c`, in-flight carve & drain RAII guards),
//! and reconcile/GC/purge report types (`WP-2.2b`, `INV-7`, `TM-MC-04`).
//!
//! Pure in-memory and deterministic (`BTreeMap`/`BTreeSet`, `Clock::monotonic()` only). Restarting
//! a dataset creates a fresh [`GcTracker`], which conservatively resets every dead candidate's
//! grace timer so a crash can never shorten the grace period.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nerofs_core::id::{ChunkAddress, InodeId};
use nerofs_core::time::MonoInstant;
use nerofs_core::{Error, ErrorKind, Result};

/// Default GC grace period (`T-O6`: 1 hour).
pub const DEFAULT_GC_GRACE: Duration = Duration::from_secs(3600);
/// Default dead-byte ratio threshold (percent) before a local pack is compacted.
pub const DEFAULT_COMPACTION_DEAD_RATIO_PCT: u8 = 50;
/// Default cap on orphan remote objects reclaimed per GC pass.
pub const DEFAULT_MAX_ORPHAN_RECLAIM_PER_PASS: usize = 1024;

/// Policy governing mark-and-sweep GC, compaction, and orphan reclamation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcPolicy {
    /// Minimum time a dead object must stay unreferenced before deletion (`T-O6`).
    pub grace_period: Duration,
    /// Dead-byte ratio threshold (`0..=100`) triggering copy-before-delete compaction.
    pub compaction_dead_ratio_pct: u8,
    /// Maximum orphan remote objects deleted during one GC pass.
    pub max_orphan_reclaim_per_pass: usize,
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            grace_period: DEFAULT_GC_GRACE,
            compaction_dead_ratio_pct: DEFAULT_COMPACTION_DEAD_RATIO_PCT,
            max_orphan_reclaim_per_pass: DEFAULT_MAX_ORPHAN_RECLAIM_PER_PASS,
        }
    }
}

#[derive(Debug, Default)]
struct HoldsState {
    next_token: u64,
    open_unlinked: BTreeMap<InodeId, BTreeSet<ChunkAddress>>,
    snapshots: BTreeMap<u64, BTreeSet<ChunkAddress>>,
    carve_chunks: BTreeMap<u64, BTreeSet<ChunkAddress>>,
    drain_packs: BTreeMap<u64, BTreeSet<u64>>,
    repairs: BTreeMap<u64, (BTreeSet<ChunkAddress>, BTreeSet<u64>)>,
}

impl HoldsState {
    fn alloc_token(&mut self) -> u64 {
        let tok = self.next_token;
        self.next_token = self.next_token.wrapping_add(1);
        tok
    }
}

/// Shared hold registry preventing GC from sweeping chunks/packs referenced outside committed
/// manifests (`open-unlinked` hook for `WP-2.4a`, `snapshot` hook for `WP-2.5c`, and in-flight
/// carve/drain guards).
#[derive(Debug, Default)]
pub struct GcHolds {
    state: Mutex<HoldsState>,
}

impl GcHolds {
    /// Creates an empty hold registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins chunks belonging to an open-unlinked inode (`WP-2.4a` hook).
    pub fn add_open_unlinked(&self, ino: InodeId, chunks: BTreeSet<ChunkAddress>) {
        if let Ok(mut s) = self.state.lock() {
            if chunks.is_empty() {
                s.open_unlinked.remove(&ino);
            } else {
                s.open_unlinked.insert(ino, chunks);
            }
        }
    }

    /// Releases the open-unlinked hold for `ino`.
    pub fn remove_open_unlinked(&self, ino: InodeId) {
        if let Ok(mut s) = self.state.lock() {
            s.open_unlinked.remove(&ino);
        }
    }

    /// Pins chunks belonging to a snapshot (`WP-2.5c` hook).
    pub fn add_snapshot(&self, snapshot_id: u64, chunks: BTreeSet<ChunkAddress>) {
        if let Ok(mut s) = self.state.lock() {
            if chunks.is_empty() {
                s.snapshots.remove(&snapshot_id);
            } else {
                s.snapshots.insert(snapshot_id, chunks);
            }
        }
    }

    /// Releases the snapshot hold for `snapshot_id`.
    pub fn remove_snapshot(&self, snapshot_id: u64) {
        if let Ok(mut s) = self.state.lock() {
            s.snapshots.remove(&snapshot_id);
        }
    }

    /// Pins chunks produced by an in-flight carve until the returned guard is dropped.
    #[must_use]
    pub fn pin_carve_chunks(self: &Arc<Self>, chunks: BTreeSet<ChunkAddress>) -> CarveHoldGuard {
        let token = if chunks.is_empty() {
            None
        } else if let Ok(mut s) = self.state.lock() {
            let tok = s.alloc_token();
            s.carve_chunks.insert(tok, chunks);
            Some(tok)
        } else {
            None
        };
        CarveHoldGuard {
            holds: Arc::clone(self),
            token,
        }
    }

    /// Pins pack ids being uploaded/verified by an in-flight drain until the returned guard drops.
    #[must_use]
    pub fn pin_drain_packs(self: &Arc<Self>, packs: BTreeSet<u64>) -> DrainHoldGuard {
        let token = if packs.is_empty() {
            None
        } else if let Ok(mut s) = self.state.lock() {
            let tok = s.alloc_token();
            s.drain_packs.insert(tok, packs);
            Some(tok)
        } else {
            None
        };
        DrainHoldGuard {
            holds: Arc::clone(self),
            token,
        }
    }

    /// Pins the chunks and packs, source and target, of a repair until the returned guard drops.
    /// Take it before any repair I/O and keep it until the result is committed (WP-2.5b §8).
    ///
    /// # Errors
    ///
    /// `Io` if the registry lock is poisoned: nothing is pinned, so the repair must not start.
    pub fn pin_repair(
        self: &Arc<Self>,
        addresses: BTreeSet<ChunkAddress>,
        packs: BTreeSet<u64>,
    ) -> Result<RepairHoldGuard> {
        let token = {
            let mut s = self
                .state
                .lock()
                .map_err(|_| Error::new(ErrorKind::Io, "GcHolds lock poisoned"))?;
            let tok = s.alloc_token();
            s.repairs.insert(tok, (addresses, packs));
            tok
        };
        Ok(RepairHoldGuard {
            holds: Arc::clone(self),
            token,
        })
    }

    /// Returns the union of all chunks currently pinned by any hold.
    #[must_use]
    pub fn snapshot_held_chunks(&self) -> BTreeSet<ChunkAddress> {
        self.held_chunks(true)
    }

    /// As [`Self::snapshot_held_chunks`] without the holds of repairs. A repair asks this whether a
    /// chunk is still needed: its own hold must not answer yes.
    #[must_use]
    pub fn snapshot_referenced_chunks(&self) -> BTreeSet<ChunkAddress> {
        self.held_chunks(false)
    }

    fn held_chunks(&self, with_repairs: bool) -> BTreeSet<ChunkAddress> {
        let mut out = BTreeSet::new();
        if let Ok(s) = self.state.lock() {
            for set in s.open_unlinked.values() {
                out.extend(set.iter().copied());
            }
            for set in s.snapshots.values() {
                out.extend(set.iter().copied());
            }
            for set in s.carve_chunks.values() {
                out.extend(set.iter().copied());
            }
            for (set, _) in s.repairs.values().filter(|_| with_repairs) {
                out.extend(set.iter().copied());
            }
        }
        out
    }

    /// Returns the union of all pack ids currently pinned by in-flight drains and repairs.
    #[must_use]
    pub fn snapshot_pinned_packs(&self) -> BTreeSet<u64> {
        let mut out = BTreeSet::new();
        if let Ok(s) = self.state.lock() {
            for set in s.drain_packs.values() {
                out.extend(set.iter().copied());
            }
            for (_, set) in s.repairs.values() {
                out.extend(set.iter().copied());
            }
        }
        out
    }
}

/// RAII guard releasing an in-flight carve chunk hold on drop.
#[derive(Debug)]
pub struct CarveHoldGuard {
    holds: Arc<GcHolds>,
    token: Option<u64>,
}

impl Drop for CarveHoldGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take()
            && let Ok(mut s) = self.holds.state.lock()
        {
            s.carve_chunks.remove(&tok);
        }
    }
}

/// RAII guard releasing an in-flight drain pack hold on drop.
#[derive(Debug)]
pub struct DrainHoldGuard {
    holds: Arc<GcHolds>,
    token: Option<u64>,
}

impl Drop for DrainHoldGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take()
            && let Ok(mut s) = self.holds.state.lock()
        {
            s.drain_packs.remove(&tok);
        }
    }
}

/// RAII guard releasing the hold of [`GcHolds::pin_repair`] on drop.
#[derive(Debug)]
#[must_use = "the hold ends when the guard is dropped"]
pub struct RepairHoldGuard {
    holds: Arc<GcHolds>,
    token: u64,
}

impl Drop for RepairHoldGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = self.holds.state.lock() {
            s.repairs.remove(&self.token);
        }
    }
}

/// Object identity tracked by [`GcTracker`] during the grace period (`T-O6`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum GcCandidate {
    /// Unreferenced local `NFPK` pack id.
    LocalPack(u64),
    /// Unreferenced committed remote `NFRO` pack id.
    RemotePack(u64),
    /// Uncatalogued orphan remote `NFRO` object key.
    RemoteOrphan(String),
}

/// Monotonic-clock grace-period tracker (`T-O6`).
#[derive(Debug, Default)]
pub struct GcTracker {
    candidate_since: BTreeMap<GcCandidate, MonoInstant>,
}

impl GcTracker {
    /// Creates an empty tracker (conservative reset after restart).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `candidate` as dead at `now` and returns `true` iff it has stayed continuously dead
    /// for at least `grace`.
    pub fn observe_dead(
        &mut self,
        candidate: GcCandidate,
        now: MonoInstant,
        grace: Duration,
    ) -> bool {
        let since = *self.candidate_since.entry(candidate).or_insert(now);
        now.saturating_duration_since(since) >= grace
    }

    /// Marks `candidate` live again, resetting any accumulated grace duration.
    pub fn mark_live(&mut self, candidate: &GcCandidate) {
        self.candidate_since.remove(candidate);
    }

    /// Clears a candidate after it has been deleted.
    pub fn clear(&mut self, candidate: &GcCandidate) {
        self.candidate_since.remove(candidate);
    }

    /// Removes any tracked [`GcCandidate::RemoteOrphan`] not present in `seen` so disappeared or
    /// temporarily pinned orphans never reuse a stale grace timestamp (`T-O6`).
    pub fn retain_orphans(&mut self, seen: &BTreeSet<String>) {
        self.candidate_since.retain(|cand, _| match cand {
            GcCandidate::RemoteOrphan(key) => seen.contains(key),
            GcCandidate::LocalPack(_) | GcCandidate::RemotePack(_) => true,
        });
    }

    /// Number of candidates currently waiting in grace.
    #[must_use]
    pub fn tracked_count(&self) -> usize {
        self.candidate_since.len()
    }
}

/// Uncatalogued remote `NFRO` object discovered by reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanObject {
    /// Full remote object key.
    pub key: String,
    /// Size in bytes reported by remote listing.
    pub size: u64,
}

/// Result of reconciling a dataset's remote prefix against the committed `O` catalog.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Valid dataset `NFRO` objects present remotely but absent from `O` and not pinned.
    pub orphans: Vec<OrphanObject>,
    /// Pack ids present in `O` but missing from the remote listing (never silently deleted).
    pub missing_committed_packs: Vec<u64>,
    /// Unexpected keys under the dataset prefix (left untouched).
    pub unrecognized_keys: Vec<String>,
}

/// Summary returned by one `Vfs::run_gc` pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Number of local packs removed by mark-and-sweep.
    pub local_packs_swept: usize,
    /// Number of local bytes reclaimed (sweep + compaction).
    pub local_bytes_reclaimed: u64,
    /// Number of compacted replacement packs created.
    pub compacted_packs_created: usize,
    /// Number of fragmented source packs superseded by compaction.
    pub compacted_source_packs_removed: usize,
    /// Number of committed remote packs removed after `Record::RemoteGc` committed.
    pub remote_packs_swept: usize,
    /// Number of orphan remote objects reclaimed after grace.
    pub remote_orphans_reclaimed: usize,
    /// Committed remote packs missing from the remote store (surfaced, never silently deleted).
    pub reconcile_missing_remote_packs: Vec<u64>,
    /// Unexpected keys observed under the dataset's remote prefix (left untouched).
    pub unrecognized_remote_keys: Vec<String>,
    /// Number of dead candidates retained because their grace period has not yet elapsed.
    pub retained_in_grace: usize,
}

/// Summary returned by `Vfs::purge` when removing a dataset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Remote objects deleted under this dataset's prefix.
    pub remote_objects_deleted: usize,
    /// Local pack files (or native files) deleted.
    pub local_packs_deleted: usize,
    /// Local bytes reclaimed.
    pub local_bytes_reclaimed: u64,
    /// Journal segment files deleted.
    pub journal_segments_deleted: usize,
    /// Metadata KV rows deleted.
    pub metadata_keys_deleted: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use nerofs_core::time::{Clock, ManualClock};

    fn addr(b: u8) -> ChunkAddress {
        ChunkAddress::from_bytes([b; 32])
    }

    #[test]
    fn holds_and_raii_guards_track_and_release() {
        let holds = Arc::new(GcHolds::new());
        let ino = InodeId::new(42).unwrap();
        holds.add_open_unlinked(ino, BTreeSet::from([addr(1)]));
        holds.add_snapshot(7, BTreeSet::from([addr(2)]));
        assert_eq!(
            holds.snapshot_held_chunks(),
            BTreeSet::from([addr(1), addr(2)])
        );

        {
            let _cg = holds.pin_carve_chunks(BTreeSet::from([addr(3)]));
            let _dg = holds.pin_drain_packs(BTreeSet::from([9]));
            assert!(holds.snapshot_held_chunks().contains(&addr(3)));
            assert_eq!(holds.snapshot_pinned_packs(), BTreeSet::from([9]));
        }
        assert!(!holds.snapshot_held_chunks().contains(&addr(3)));
        assert!(holds.snapshot_pinned_packs().is_empty());

        holds.remove_open_unlinked(ino);
        holds.remove_snapshot(7);
        assert!(holds.snapshot_held_chunks().is_empty());
    }

    #[test]
    #[allow(clippy::panic, reason = "poisons the lock on purpose")]
    fn repair_hold_pins_chunks_and_packs_and_refuses_a_poisoned_lock() {
        let holds = Arc::new(GcHolds::new());
        let guard = holds
            .pin_repair(BTreeSet::from([addr(1)]), BTreeSet::from([4, 9]))
            .unwrap();
        let second = holds
            .pin_repair(BTreeSet::from([addr(1)]), BTreeSet::new())
            .unwrap();
        assert_eq!(holds.snapshot_pinned_packs(), BTreeSet::from([4, 9]));
        drop(guard);
        assert_eq!(holds.snapshot_held_chunks(), BTreeSet::from([addr(1)]));
        assert!(holds.snapshot_pinned_packs().is_empty());
        drop(second);
        assert!(holds.snapshot_held_chunks().is_empty());

        let poisoner = Arc::clone(&holds);
        let res = std::thread::spawn(move || {
            let _state = poisoner.state.lock().unwrap();
            panic!("poison the registry lock");
        })
        .join();
        assert!(res.is_err());
        let err = holds
            .pin_repair(BTreeSet::from([addr(1)]), BTreeSet::new())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
    }

    #[test]
    fn tracker_enforces_grace_and_resets_when_live() {
        let clock = ManualClock::new(1_700_000_000_000_000_000);
        let mut tracker = GcTracker::new();
        let cand = GcCandidate::LocalPack(5);
        assert!(!tracker.observe_dead(cand.clone(), clock.monotonic(), DEFAULT_GC_GRACE));
        clock.advance(Duration::from_secs(3599));
        assert!(!tracker.observe_dead(cand.clone(), clock.monotonic(), DEFAULT_GC_GRACE));
        tracker.mark_live(&cand);
        clock.advance(Duration::from_secs(10));
        // Re-observed dead after being live: full grace starts over.
        assert!(!tracker.observe_dead(cand.clone(), clock.monotonic(), DEFAULT_GC_GRACE));
        clock.advance(DEFAULT_GC_GRACE);
        assert!(tracker.observe_dead(cand.clone(), clock.monotonic(), DEFAULT_GC_GRACE));
        tracker.clear(&cand);
        assert_eq!(tracker.tracked_count(), 0);
    }
}
