// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Cursors, findings, pacing and counters of scrub and repair (WP-2.5b §6.4, §6.5, §9).
//!
//! The state lives in memory under a leaf lock and is written with the next checkpoint. Losing the
//! last changes in a crash costs a repeated scan, never data.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use nerofs_core::id::Lsn;
use nerofs_core::time::{Clock, MonoInstant, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_journal::{JournalScrub, RecoveryReport};
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::schema::{open_meta_value, seal_meta_value};
use nerofs_metadata::scrub_rows::{
    FindingClass, FindingId, FindingItem, FindingRow, FindingState, MAX_FINDINGS, PREFIX_SCRUB,
    RepairAction, RepairStateRow, ScrubKey, ScrubStateRow, ScrubTarget, StoredCursor, WatchRow,
};

use super::super::admit::METADATA_PAGES;
use super::super::overlay::Kv;
use super::super::poisoned;
use super::{CLOCK_IS_SET, ScrubMetrics, ScrubRates};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;

/// Something in the pass is damaged.
pub(super) const DAMAGED: u8 = 1;
/// Something in the pass could not be judged.
pub(super) const UNDECIDED: u8 = 2;
/// Some reads may have come from the page cache.
pub(super) const CACHED: u8 = 4;
/// The target keeps nothing to compare with.
pub(super) const UNVERIFIABLE: u8 = 8;

/// Findings of the target did not fit into the list, and no later pass has kept all of its own.
const LOST: u8 = 16;
/// The pass that runs is one that lost findings.
const LOSING: u8 = 32;
/// A clock that is behind the stored start for this long is right, and the start is wrong. A clock that is
/// not right yet after a boot is set sooner.
const CLOCK_SETTLES: Duration = Duration::from_secs(3600);

/// Pause of a target after a failed step; it doubles with each one, up to [`LAST_RETRY`].
const FIRST_RETRY: Duration = Duration::from_secs(60);
const LAST_RETRY: Duration = Duration::from_secs(3600);
/// Room to ask for one row, in a page that is filled in part: 44 bytes of key, 32 of value and what
/// sealing and the engine add.
const ROW_ROOM: u64 = 320;

/// What the rows of one checkpoint may take from the file system of the metadata engine.
#[derive(Debug, Clone, Copy)]
pub(in crate::vfs) struct RowRoom {
    /// Bytes for new and changed findings.
    pub(in crate::vfs) findings: u64,
    /// Whether the few rows that are only written over may be stored.
    pub(in crate::vfs) state: bool,
}

/// Token bucket with a burst of one step: a step may start once the previous ones are paid for.
#[derive(Debug, Default)]
struct Pace {
    free_at: Option<MonoInstant>,
}

impl Pace {
    fn wait(&self, now: MonoInstant) -> Option<Duration> {
        let wait = self.free_at?.saturating_duration_since(now);
        (!wait.is_zero()).then_some(wait)
    }

    fn charge(&mut self, now: MonoInstant, bytes: u64, bytes_per_sec: u64) {
        let nanos = u128::from(bytes) * 1_000_000_000 / u128::from(bytes_per_sec.max(1));
        let cost = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        let from = self.free_at.map_or(now, |t| t.max(now));
        self.free_at = Some(
            from.checked_add(cost)
                .unwrap_or(MonoInstant::from_nanos(u64::MAX)),
        );
    }
}

/// Failed steps in a row, and when the next one may be tried.
type Failures = (u32, MonoInstant);

/// Position of a check of the casefold index. Not stored: the keys hold names.
#[derive(Debug, Clone)]
pub(super) enum NamePosition {
    /// Every directory entry has its index row; the last cookie row checked.
    Entries(Option<Vec<u8>>),
    /// Every index row has its directory entry; the last index row checked.
    Index(Option<Vec<u8>>),
}

/// An unfinished scrub of the journal. Not stored: it compares with digests kept in memory.
#[derive(Debug)]
pub(super) struct JournalPass<D: JournalDir> {
    pub(super) scrub: JournalScrub<D>,
    /// The damage of this pass was retired, and the journal is being checked again.
    pub(super) again: bool,
}

#[derive(Debug, Default)]
pub(super) struct ScrubState {
    pub(super) targets: BTreeMap<ScrubTarget, ScrubStateRow>,
    pub(super) findings: BTreeMap<FindingId, FindingRow>,
    pub(super) repair: RepairStateRow,
    pub(super) watch: WatchRow,
    /// Since when the clock is behind the stored start.
    ahead: Option<MonoInstant>,
    /// Repair is not left to the owner: new damage has a while before it counts.
    pub(super) auto_repair: bool,
    /// Asked for by the owner, whatever the schedule says, and not completed yet.
    pub(super) requested: BTreeSet<ScrubTarget>,
    /// Targets whose findings may be among those that did not fit.
    pub(super) lost: BTreeSet<ScrubTarget>,
    /// Targets that lost findings in the pass that runs.
    losing: BTreeSet<ScrubTarget>,
    /// The disk of the local packs answered no read at all.
    pub(super) disk_silent: bool,
    /// Bytes read by the unfinished passes, since the dataset was opened.
    pub(super) pass_bytes: BTreeMap<ScrubTarget, u64>,
    /// Findings given up earlier that a newer pass saw again: worth one more attempt.
    pub(super) retry: BTreeSet<FindingId>,
    pub(super) names: Option<NamePosition>,
    pub(super) metrics: ScrubMetrics,
    pub(super) rates: ScrubRates,
    /// Failed steps in a row, and when the next one may be tried.
    failed: BTreeMap<ScrubTarget, Failures>,
    running: BTreeSet<ScrubTarget>,
    local_pace: Pace,
    remote_pace: Pace,
    /// Rows to write or delete with the next checkpoint.
    changed: BTreeSet<ScrubKey>,
    /// Findings waited for room at the last checkpoint.
    pub(super) short_of_room: bool,
    /// New findings to log once the lock is free; without a class, the first that did not fit.
    news: Vec<(FindingId, Option<FindingClass>)>,
}

/// A finding for the log: ids and addresses only, no name.
struct Part(FindingId);

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let place = match self.0.target {
            ScrubTarget::LocalPacks => "data",
            ScrubTarget::RemoteShallow | ScrubTarget::RemoteDeep => "S3",
            ScrubTarget::Manifests => "file lists",
            ScrubTarget::Journal => "journal",
            ScrubTarget::Metadata => "metadata",
            ScrubTarget::NameIndex => "name index",
        };
        write!(f, "{place}: ")?;
        match self.0.item {
            FindingItem::Pack(pack) => write!(f, "pack {pack}"),
            FindingItem::Chunk(pack, address) => write!(f, "chunk {address} in pack {pack}"),
            FindingItem::Manifest(ino) => write!(f, "file {}", ino.get()),
            FindingItem::SnapshotManifest(snapshot, ino) => {
                write!(f, "file {} in snapshot {snapshot}", ino.get())
            }
            FindingItem::CatalogRow(pack) => write!(f, "S3 record of pack {pack}"),
            FindingItem::Segment(lsn) => write!(f, "segment from LSN {}", lsn.get()),
            FindingItem::Block(offset) => write!(f, "block at byte {offset}"),
            FindingItem::MetadataFile => f.write_str("the file as a whole"),
            FindingItem::NameIndex => f.write_str("a name"),
        }
    }
}

fn log_news(news: Vec<(FindingId, Option<FindingClass>)>) {
    for (id, class) in news {
        let part = Part(id);
        match class {
            Some(class) => tracing::warn!(%part, ?class, "scrub finding"),
            None => tracing::error!(
                %part,
                "scrub finding: more is damaged than the list holds; from here on it is only counted"
            ),
        }
    }
}

const fn is_remote(target: ScrubTarget) -> bool {
    matches!(target, ScrubTarget::RemoteShallow | ScrubTarget::RemoteDeep)
}

impl ScrubState {
    pub(super) fn touch(&mut self, key: ScrubKey) {
        self.changed.insert(key);
    }

    pub(super) fn target(&mut self, target: ScrubTarget) -> &mut ScrubStateRow {
        self.touch(ScrubKey::State(target));
        self.targets.entry(target).or_default()
    }

    pub(super) fn wait(&self, target: ScrubTarget, now: MonoInstant) -> Option<Duration> {
        if is_remote(target) {
            self.remote_pace.wait(now)
        } else {
            self.local_pace.wait(now)
        }
    }

    /// How long a target whose last step failed is left alone, so that the others get their turn.
    pub(super) fn failure_wait(&self, target: ScrubTarget, now: MonoInstant) -> Option<Duration> {
        let (_, until) = self.failed.get(&target)?;
        let wait = until.saturating_duration_since(now);
        (!wait.is_zero()).then_some(wait)
    }

    pub(super) fn note_step(&mut self, target: ScrubTarget, now: MonoInstant, good: bool) {
        if good {
            self.failed.remove(&target);
            return;
        }
        let (times, until) = self.failed.entry(target).or_insert((0, now));
        let wait = FIRST_RETRY
            .saturating_mul(1 << (*times).min(6))
            .min(LAST_RETRY);
        *until = now.checked_add(wait).unwrap_or(now);
        *times = times.saturating_add(1);
    }

    /// Takes a [`Self::note_step`] back: the step did nothing.
    pub(super) fn unnote_step(&mut self, target: ScrubTarget, before: Option<Failures>) {
        match before {
            Some(before) => self.failed.insert(target, before),
            None => self.failed.remove(&target),
        };
    }

    pub(super) fn failures(&self, target: ScrubTarget) -> Option<Failures> {
        self.failed.get(&target).copied()
    }

    /// A start in the future comes from a clock that was ahead: nothing would be late until then.
    pub(super) fn correct_start(&mut self, now: Timestamp, mono: MonoInstant) {
        let ahead = self.watch.enabled_since.is_some_and(|t| t > now);
        if !ahead || now.secs() < CLOCK_IS_SET {
            self.ahead = None;
            return;
        }
        let since = *self.ahead.get_or_insert(mono);
        if mono.saturating_duration_since(since) >= CLOCK_SETTLES {
            self.watch.enabled_since = Some(now);
            self.touch(ScrubKey::Watch);
        }
    }

    /// The owner does not want to wait.
    pub(super) fn retry_now(&mut self) {
        self.failed.clear();
    }

    pub(super) fn charge(&mut self, target: ScrubTarget, now: MonoInstant, bytes: u64) {
        if is_remote(target) {
            let rate = self.rates.remote_bytes_per_sec;
            self.remote_pace.charge(now, bytes, rate);
        } else {
            let rate = self.rates.local_bytes_per_sec;
            self.local_pace.charge(now, bytes, rate);
        }
        self.metrics.bytes_scanned = self.metrics.bytes_scanned.saturating_add(bytes);
        let pass = self.pass_bytes.entry(target).or_default();
        *pass = pass.saturating_add(bytes);
    }

    /// Records that `id` was seen. Returns whether it is new.
    pub(super) fn see(&mut self, id: FindingId, class: FindingClass, now: Timestamp) -> bool {
        let pass_start = self.targets.get(&id.target).and_then(|t| t.started);
        // The wall clock can step back during a pass; `prune` must not take that for a finding that
        // the pass did not see.
        let now = pass_start.map_or(now, |start| now.max(start));
        let new = if let Some(row) = self.findings.get_mut(&id) {
            if row.state == FindingState::Unrepairable
                && pass_start.is_some_and(|start| row.last_seen < start)
            {
                self.retry.insert(id);
            }
            // Repaired and damaged again.
            let new = row.state == FindingState::Repaired;
            if new {
                row.state = FindingState::Open;
                row.action = RepairAction::None;
            }
            row.class = class;
            row.last_seen = now;
            new
        } else if self.findings.len() >= MAX_FINDINGS {
            self.repair.overflow = self.repair.overflow.saturating_add(1);
            self.lost.insert(id.target);
            self.target(id.target).flags |= LOST | LOSING;
            if self.losing.insert(id.target) {
                self.news.push((id, None));
            }
            self.touch(ScrubKey::Repair);
            return true;
        } else {
            self.findings.insert(
                id,
                FindingRow {
                    class,
                    state: FindingState::Open,
                    action: RepairAction::None,
                    attempts: 0,
                    first_seen: now,
                    last_seen: now,
                },
            );
            true
        };
        self.touch(ScrubKey::Finding(id));
        if new {
            self.news.push((id, Some(class)));
            let m = &mut self.metrics;
            match class {
                FindingClass::Unstable => m.unstable = m.unstable.saturating_add(1),
                FindingClass::Inconclusive => m.inconclusive = m.inconclusive.saturating_add(1),
                FindingClass::Damaged | FindingClass::MissingChunk | FindingClass::RolledBack => {
                    m.damaged = m.damaged.saturating_add(1);
                }
            }
        }
        new
    }

    pub(super) fn forget(&mut self, id: FindingId) {
        if self.findings.remove(&id).is_some() {
            self.retry.remove(&id);
            self.touch(ScrubKey::Finding(id));
        }
    }

    /// A new pass of `target` begins.
    pub(super) fn begin(&mut self, target: ScrubTarget, at: StoredCursor, now: Timestamp) {
        self.pass_bytes.remove(&target);
        self.losing.remove(&target);
        // This pass has seen nothing yet. After a clock that was ahead some rows say otherwise, and they
        // would stay for as long as it was ahead.
        let before = now.as_unix_nanos().saturating_sub(1);
        let before = Timestamp::from_unix_nanos(i64::try_from(before).unwrap_or(0));
        for (&id, row) in &mut self.findings {
            if id.target == target && row.last_seen >= now {
                row.last_seen = before;
                self.changed.insert(ScrubKey::Finding(id));
            }
        }
        let row = self.target(target);
        row.cursor = Some(at);
        row.started = Some(now);
        row.flags &= LOST;
        row.repairs = 0;
    }

    /// Drops what the pass that just ended did not see any more. Once every target that lost findings had
    /// a pass that kept all of its own, none is missing.
    pub(super) fn prune(&mut self, target: ScrubTarget, pass_start: Timestamp) {
        if !self.losing.contains(&target) && self.lost.remove(&target) {
            self.target(target).flags &= !(LOST | LOSING);
            if self.lost.is_empty() && self.repair.overflow > 0 {
                self.repair.overflow = 0;
                self.touch(ScrubKey::Repair);
            }
        }
        let gone: Vec<FindingId> = self
            .findings
            .iter()
            .filter(|(id, row)| id.target == target && row.last_seen < pass_start)
            .map(|(&id, _)| id)
            .collect();
        for id in gone {
            self.forget(id);
        }
    }

    /// Records the result of a repair attempt.
    pub(super) fn settle(
        &mut self,
        id: FindingId,
        state: FindingState,
        action: RepairAction,
        now: Timestamp,
    ) {
        self.retry.remove(&id);
        let Some(row) = self.findings.get_mut(&id) else {
            return;
        };
        row.attempts = row.attempts.saturating_add(1);
        row.state = state;
        if state == FindingState::Repaired {
            row.action = action;
            row.last_seen = now;
            self.metrics.repaired = self.metrics.repaired.saturating_add(1);
            self.watch.last_repaired = Some(now);
            self.touch(ScrubKey::Watch);
        }
        self.touch(ScrubKey::Finding(id));
    }

    /// Repairs in the current passes.
    pub(super) fn repairs(&self) -> u32 {
        self.targets
            .values()
            .fold(0, |n, t| n.saturating_add(t.repairs))
    }

    /// The changed rows that fit into `room`, and how many of them are findings.
    fn fitting(&self, room: RowRoom) -> (Vec<ScrubKey>, usize) {
        let mut keys = Vec::new();
        let mut left = room.findings;
        let mut last = None;
        let mut incomplete = BTreeSet::new();
        for &key in &self.changed {
            let ScrubKey::Finding(id) = key else {
                continue;
            };
            // Rows next to each other share their pages; a row alone changes a page for itself.
            let alone = last.is_none_or(|last| {
                let between = (Bound::Excluded(last), Bound::Excluded(id));
                self.findings.range(between).next().is_some()
            });
            let cost = ROW_ROOM + if alone { METADATA_PAGES } else { 0 };
            last = Some(id);
            if let Some(rest) = left.checked_sub(cost) {
                left = rest;
                keys.push(key);
            } else {
                left = 0;
                incomplete.insert(id.target);
            }
        }
        let findings = keys.len();
        if room.state {
            keys.extend(self.changed.iter().filter(|key| match key {
                ScrubKey::State(target) => !incomplete.contains(target),
                ScrubKey::Finding(_) => false,
                ScrubKey::Repair | ScrubKey::Watch => true,
            }));
        }
        (keys, findings)
    }

    fn encode(&self, key: ScrubKey) -> Option<Vec<u8>> {
        match key {
            ScrubKey::State(t) => self.targets.get(&t).map(ScrubStateRow::encode),
            ScrubKey::Finding(id) => self.findings.get(&id).map(FindingRow::encode),
            ScrubKey::Repair => Some(self.repair.encode()),
            ScrubKey::Watch => Some(self.watch.encode()),
        }
    }

    fn load_row(&mut self, key: &[u8], plain: Result<Vec<u8>>) -> Result<()> {
        match ScrubKey::decode(key)? {
            ScrubKey::State(t) => {
                self.targets.insert(t, ScrubStateRow::decode(&plain?)?);
            }
            ScrubKey::Finding(id) => {
                self.findings.insert(id, FindingRow::decode(&plain?)?);
            }
            ScrubKey::Repair => {
                // What the operator has to decide is not forgotten because of damage.
                self.repair.paused = true;
                self.repair = RepairStateRow::decode(&plain?)?;
            }
            ScrubKey::Watch => self.watch = WatchRow::decode(&plain?)?,
        }
        Ok(())
    }
}

/// Scrub and repair of one dataset.
#[derive(Debug)]
pub(in crate::vfs) struct ScrubRuntime<D: JournalDir> {
    state: Mutex<ScrubState>,
    journal: Mutex<Option<JournalPass<D>>>,
    /// Whether the next checkpoint has rows to write.
    dirty: AtomicBool,
    /// The metadata lost its newest commit, and no checkpoint has stored the replay of the journal yet.
    replaying: AtomicBool,
    /// The last record that the journal held at the open.
    replay_end: Lsn,
}

/// Marks a target as being scrubbed until it is dropped.
pub(in crate::vfs) struct Running<'a, D: JournalDir> {
    runtime: &'a ScrubRuntime<D>,
    target: ScrubTarget,
}

impl<D: JournalDir> Drop for Running<'_, D> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.runtime.state.lock() {
            st.running.remove(&self.target);
        }
    }
}

impl<D: JournalDir> ScrubRuntime<D> {
    /// Loads the stored state and adds what this open found. A row that does not decode is dropped:
    /// it costs a repeated scan.
    pub(in crate::vfs) fn load<E: MetadataEngine, S: DataStore>(
        engine: &E,
        data: &S,
        crypto: Option<&DatasetCrypto>,
        recovery: &RecoveryReport,
        journal_end: Lsn,
        clock: &dyn Clock,
    ) -> Result<Self> {
        let mut st = ScrubState::default();
        let mut from = vec![PREFIX_SCRUB];
        loop {
            let rows = engine.read()?.range(
                Bound::Included(&from),
                Bound::Excluded(&[PREFIX_SCRUB + 1]),
                1024,
            )?;
            let Some((last, _)) = rows.last() else {
                break;
            };
            from.clone_from(last);
            from.push(0);
            for (k, v) in rows {
                let plain = match crypto {
                    Some(c) => open_meta_value(c.dataset_subkeys(), c.dataset_id(), &k, &v),
                    None => Ok(v),
                };
                if let Err(e) = st.load_row(&k, plain) {
                    tracing::warn!(error = %e, "a row of scrub state is not readable; ignoring it");
                }
            }
        }
        let marked = |st: &ScrubState, mark: u8| -> BTreeSet<ScrubTarget> {
            let rows = st.targets.iter().filter(|(_, row)| row.flags & mark != 0);
            rows.map(|(&target, _)| target).collect()
        };
        if st.repair.overflow > 0 {
            st.lost = marked(&st, LOST);
            st.losing = marked(&st, LOSING);
            if st.lost.is_empty() {
                // The mark had no room, so nobody knows whose they were.
                let open = st.findings.iter();
                let open = open.filter(|(_, row)| row.state != FindingState::Repaired);
                let mut owners: BTreeSet<_> = open.map(|(id, _)| id.target).collect();
                if owners.is_empty() {
                    // Only what is checked by itself in every dataset, or it would never end.
                    owners.extend([
                        ScrubTarget::LocalPacks,
                        ScrubTarget::Journal,
                        ScrubTarget::Metadata,
                    ]);
                    if data.scrub_data().is_some() {
                        owners.insert(ScrubTarget::Manifests);
                    }
                }
                // Marked now, or each restart would begin again with all of them.
                for &target in &owners {
                    let row = st.target(target);
                    row.flags |= LOST;
                    if row.cursor.is_some() {
                        // The pass that goes on may be the one that lost them.
                        row.flags |= LOSING;
                        st.losing.insert(target);
                    }
                }
                st.lost = owners;
            }
        } else {
            for target in marked(&st, LOST | LOSING) {
                st.target(target).flags &= !(LOST | LOSING);
            }
        }
        let now = clock.now();
        if let Some(chunks) = data.scrub_data() {
            for q in chunks.quarantined()? {
                let id = FindingId {
                    target: ScrubTarget::LocalPacks,
                    item: FindingItem::Pack(q.pack_id),
                };
                st.see(id, FindingClass::Damaged, now);
            }
            let bad = chunks.unreadable()?;
            let manifests = bad.manifests.into_iter().map(FindingItem::Manifest);
            let rows = bad.catalog_rows.into_iter().map(FindingItem::CatalogRow);
            for item in manifests.chain(rows) {
                let target = ScrubTarget::Manifests;
                st.see(FindingId { target, item }, FindingClass::Damaged, now);
            }
        }
        if engine.open_report().rolled_back {
            let id = FindingId {
                target: ScrubTarget::Metadata,
                item: FindingItem::MetadataFile,
            };
            st.see(id, FindingClass::RolledBack, now);
        }
        for name in &recovery.retired_damaged {
            let first = name.split('.').next().and_then(|n| n.parse().ok());
            let id = FindingId {
                target: ScrubTarget::Journal,
                item: FindingItem::Segment(Lsn::new(first.unwrap_or(0))),
            };
            st.see(id, FindingClass::Damaged, now);
            st.settle(
                id,
                FindingState::Repaired,
                RepairAction::SegmentRetired,
                now,
            );
        }
        log_news(std::mem::take(&mut st.news));
        let dirty = AtomicBool::new(!st.changed.is_empty());
        let mut classes = st.findings.values();
        let replaying = classes.any(|row| {
            row.class == FindingClass::RolledBack && row.state != FindingState::Repaired
        });
        Ok(Self {
            state: Mutex::new(st),
            journal: Mutex::new(None),
            dirty,
            replaying: AtomicBool::new(replaying),
            replay_end: journal_end,
        })
    }

    /// A checkpoint has stored everything up to `applied`. If that is all that the journal brought back, a
    /// lost commit is repaired.
    pub(in crate::vfs) fn stored(&self, applied: Lsn, clock: &dyn Clock) {
        if applied < self.replay_end || !self.replaying.swap(false, Ordering::SeqCst) {
            return;
        }
        let now = clock.now();
        let done = self.with(|st| {
            let lost = st.findings.iter().filter(|(_, row)| {
                row.class == FindingClass::RolledBack && row.state != FindingState::Repaired
            });
            let ids: Vec<FindingId> = lost.map(|(&id, _)| id).collect();
            for id in ids {
                st.settle(id, FindingState::Repaired, RepairAction::Replayed, now);
            }
        });
        if let Err(e) = done {
            tracing::warn!(error = %e, "scrub state was not updated");
        }
    }

    /// Runs `f` on the state. Nothing in it may block or do I/O: this is a leaf lock.
    pub(super) fn with<T>(&self, f: impl FnOnce(&mut ScrubState) -> T) -> Result<T> {
        let mut st = self.lock()?;
        let out = f(&mut st);
        if !st.changed.is_empty() {
            self.dirty.store(true, Ordering::SeqCst);
        }
        let news = std::mem::take(&mut st.news);
        drop(st);
        log_news(news);
        Ok(out)
    }

    fn lock(&self) -> Result<MutexGuard<'_, ScrubState>> {
        self.state.lock().map_err(|_| poisoned("scrub state"))
    }

    /// Reserves `target` for one scrub step.
    pub(in crate::vfs) fn run(&self, target: ScrubTarget) -> Result<Running<'_, D>> {
        if !self.lock()?.running.insert(target) {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "this scrub target is being scrubbed already",
            ));
        }
        Ok(Running {
            runtime: self,
            target,
        })
    }

    pub(super) fn journal(&self) -> Result<MutexGuard<'_, Option<JournalPass<D>>>> {
        self.journal.lock().map_err(|_| poisoned("journal scrub"))
    }

    /// Whether a checkpoint has something to store.
    pub(in crate::vfs) fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::SeqCst)
    }

    /// What the rows that wait for a checkpoint may take from the metadata engine.
    pub(in crate::vfs) fn waiting_room(&self) -> Result<u64> {
        let rows = self.lock()?.changed.len() as u64;
        Ok(rows.saturating_mul(ROW_ROOM))
    }

    /// The rows changed since the last call that fit into `room`, for the checkpoint transaction. The
    /// others wait for a later one. The position of a pass is not stored before its findings, so that a
    /// restart cannot pass over them. If a row cannot be sealed, all are kept for later: scrub state is
    /// never a reason to fail a checkpoint.
    pub(in crate::vfs) fn take_rows(
        &self,
        crypto: Option<&DatasetCrypto>,
        room: RowRoom,
    ) -> Vec<Kv> {
        let rows = || -> Result<Vec<Kv>> {
            let mut st = self.lock()?;
            let (keys, findings) = st.fitting(room);
            let mut out = Vec::with_capacity(keys.len());
            for &key in &keys {
                let raw = key.encode();
                let value = match (st.encode(key), crypto) {
                    (Some(plain), Some(c)) => Some(c.with_rng(|rng| {
                        seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &raw, &plain, rng)
                    })?),
                    (plain, _) => plain,
                };
                out.push((raw, value));
            }
            if keys.len() == st.changed.len() {
                st.changed.clear();
            } else {
                for key in &keys {
                    st.changed.remove(key);
                }
            }
            let waiting = !st.changed.is_empty();
            // Without progress another checkpoint is of no use before something changes.
            self.dirty.store(waiting && findings > 0, Ordering::SeqCst);
            let short = waiting && findings == 0;
            if short && !st.short_of_room {
                tracing::warn!(
                    rows = st.changed.len(),
                    "the metadata disk is nearly full: findings of the scrub are kept in memory only"
                );
            }
            st.short_of_room = short;
            Ok(out)
        };
        rows().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "scrub state was not stored with this checkpoint");
            Vec::new()
        })
    }
}
