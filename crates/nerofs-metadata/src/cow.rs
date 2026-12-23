// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Snapshot copy-before-write (`WP-2.5c` §2.2): how old rows are preserved, read back, cleaned up
//! and restored.
//!
//! The first time a protected key changes after a snapshot, [`CowTxn`] copies its old stored
//! bytes to `H ‖ snapshot_id ‖ key`. Rows are moved verbatim, so nothing here needs a domain key.
//!
//! - **Writer rule** ([`CowTxn`]): with `t` the newest live snapshot, preserve the current value
//!   in epoch `t` unless the inode did not exist at `t` or an epoch `>= t` already holds the key.
//! - **View rule** ([`SnapRead`]): the value at snapshot `s` is the row of the smallest epoch
//!   `>= s` that holds the key, else the live value.
//! - **Delete rule** ([`cleanup_step`]): a row of a deleted snapshot moves to the previous snapshot
//!   if that one needs it, else it is dropped.
//!
//! Snapshots in state [`SnapshotState::Deleting`] still take part in all three rules until their
//! last row is gone: older snapshots may read through them.
//!
//! Every write transaction that touches a protected prefix must go through [`CowTxn`]. A direct
//! write silently changes the past.

use std::collections::BTreeMap;
use std::collections::btree_map;
use std::ops::Bound;

use nerofs_core::id::Lsn;
use nerofs_core::{Error, ErrorKind, Result};

use crate::engine::{Commit, Entry, MAX_KEY, MAX_VALUE, ReadTxn, WriteTxn, bounds_valid};
use crate::manifest::is_full_piece;
use crate::schema::{PREFIX_MANIFEST, PREFIX_SNAPSHOT, corrupt, parse_manifest_key, snapshot_key};
use crate::snapshot::{
    PREFIX_PRESERVED, PROTECTED_PREFIXES, SnapshotKey, SnapshotRecord, SnapshotState,
    decode_preserved, encode_preserved, is_protected_prefix, parse_any_snapshot_key,
    parse_preserved_key, preserved_key, protected_inode, snapshot_domain_range,
};

/// Largest value of a protected key: preserving it adds a one-byte tag.
pub const MAX_PROTECTED_VALUE: usize = MAX_VALUE - 1;
/// Longest protected key: preserving it adds the prefix and the snapshot id.
pub const MAX_PROTECTED_KEY: usize = MAX_KEY - PRESERVED_KEY_OVERHEAD;

const PRESERVED_KEY_OVERHEAD: usize = 9;
/// Rows fetched at once where values may be manifests of up to 16 MiB.
const FETCH_ROWS: usize = 4;
/// Bytes one [`cleanup_step`] or [`restore_step`] handles unless the caller sets less.
const STEP_BYTES: usize = 64 * 1024 * 1024;

/// How much one [`cleanup_step`] or [`restore_step`] handles before it returns. The row that crosses
/// the limit is still completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepLimit {
    /// Rows.
    pub rows: usize,
    /// Bytes of values.
    pub bytes: usize,
    /// Largest value a cleanup hands to the previous snapshot. It writes the copy before the space of
    /// the original is free, so without room a larger row stays where it is.
    pub largest_move: usize,
}

impl From<usize> for StepLimit {
    /// `rows` rows of at most 64 MiB together.
    fn from(rows: usize) -> Self {
        Self {
            rows,
            bytes: STEP_BYTES,
            largest_move: usize::MAX,
        }
    }
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, what)
}

/// One snapshot as the preservation rules see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotEpoch {
    /// Snapshot id, the LSN of its create record.
    pub id: u64,
    /// First inode id that was not allocated when the snapshot was taken.
    pub alloc_next: u64,
    /// Live, or deleted with rows left to clean up.
    pub state: SnapshotState,
}

/// Every snapshot that still has an `S` row, in ascending id order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotSet {
    epochs: Vec<SnapshotEpoch>,
}

impl SnapshotSet {
    /// Builds a set from epochs in ascending id order.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] if an id is 0, ids do not increase, or `alloc_next` decreases (the
    /// inode allocator never moves back, not even in a restore).
    pub fn new(epochs: Vec<SnapshotEpoch>) -> Result<Self> {
        if epochs.iter().any(|e| e.id == 0 || e.alloc_next == 0) {
            return Err(corrupt("snapshot id and allocator position must not be 0"));
        }
        for pair in epochs.windows(2) {
            if let [a, b] = pair
                && (a.id >= b.id || a.alloc_next > b.alloc_next)
            {
                return Err(corrupt("snapshots are out of order"));
            }
        }
        Ok(Self { epochs })
    }

    /// Reads all snapshot records. `open` turns the stored bytes of a key into the encoded record;
    /// it opens the dataset-level envelope on encrypted datasets and is the identity otherwise.
    ///
    /// # Errors
    ///
    /// Engine errors, those of `open`, and [`ErrorKind::Corrupt`] for a malformed or misplaced row.
    pub fn load<R, F>(r: &R, mut open: F) -> Result<Self>
    where
        R: ReadTxn,
        F: FnMut(&[u8], Vec<u8>) -> Result<Vec<u8>>,
    {
        let end = [PREFIX_SNAPSHOT + 1];
        let mut start = Bound::Included(vec![PREFIX_SNAPSHOT]);
        let mut epochs = Vec::new();
        while let Some((key, raw)) = r
            .range(as_slice(&start), Bound::Excluded(&end[..]), 1)?
            .into_iter()
            .next()
        {
            start = match parse_any_snapshot_key(&key)? {
                SnapshotKey::Global => Bound::Excluded(key),
                SnapshotKey::Record(id) => {
                    let rec = SnapshotRecord::decode(&open(&key, raw)?)?;
                    if rec.snapshot_id != id {
                        return Err(corrupt("snapshot record does not match its key"));
                    }
                    epochs.push(SnapshotEpoch {
                        id,
                        alloc_next: rec.alloc_next,
                        state: rec.state,
                    });
                    // Skip the per-domain rows of this snapshot.
                    match id.checked_add(1) {
                        Some(next) => Bound::Included(snapshot_key(next)),
                        None => break,
                    }
                }
                SnapshotKey::Domain(..) => {
                    return Err(corrupt("snapshot domain row without its snapshot"));
                }
            };
        }
        Self::new(epochs)
    }

    /// All epochs, oldest first.
    #[must_use]
    pub fn epochs(&self) -> &[SnapshotEpoch] {
        &self.epochs
    }

    /// The epoch with this id.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<&SnapshotEpoch> {
        self.epochs
            .binary_search_by_key(&id, |e| e.id)
            .ok()
            .and_then(|i| self.epochs.get(i))
    }

    /// The newest snapshot in state [`SnapshotState::Live`].
    #[must_use]
    pub fn newest_live(&self) -> Option<&SnapshotEpoch> {
        self.epochs
            .iter()
            .rev()
            .find(|e| e.state == SnapshotState::Live)
    }

    /// Number of snapshots in state [`SnapshotState::Live`]; limits count only these.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.epochs
            .iter()
            .filter(|e| e.state == SnapshotState::Live)
            .count()
    }

    /// Epochs with an id of at least `id`, oldest first, whatever their state.
    fn since(&self, id: u64) -> &[SnapshotEpoch] {
        let at = self.epochs.partition_point(|e| e.id < id);
        self.epochs.get(at..).unwrap_or_default()
    }

    /// The newest epoch older than `id`, whatever its state.
    fn predecessor(&self, id: u64) -> Option<&SnapshotEpoch> {
        self.epochs.iter().rev().find(|e| e.id < id)
    }

    /// The snapshot for which `key` must be copied before it changes, if any (the writer rule).
    fn copy_target<R: ReadTxn>(&self, r: &R, key: &[u8]) -> Result<Option<u64>> {
        let Some(ino) = check_protected_key(key)? else {
            return Ok(None);
        };
        let Some(target) = self.newest_live().filter(|t| ino < t.alloc_next) else {
            return Ok(None);
        };
        for e in self.since(target.id) {
            if r.get(&preserved_key(e.id, key))?.is_some() {
                return Ok(None);
            }
        }
        Ok(Some(target.id))
    }

    /// Bytes of the row that the next change of `key` adds to the preserved rows; 0 if it adds none.
    ///
    /// # Errors
    ///
    /// Engine errors, [`ErrorKind::InvalidArgument`] for a malformed protected key.
    pub fn copy_bytes<R: ReadTxn>(&self, r: &R, key: &[u8]) -> Result<u64> {
        if self.copy_target(r, key)?.is_none() {
            return Ok(0);
        }
        let old = r.get(key)?.map_or(0, |v| v.len());
        Ok(row_bytes(key, old))
    }

    fn live(&self, id: u64) -> Result<SnapshotEpoch> {
        match self.get(id) {
            Some(e) if e.state == SnapshotState::Live => Ok(*e),
            Some(_) => Err(Error::new(ErrorKind::Stale, "snapshot is being deleted")),
            None => Err(Error::new(ErrorKind::NotFound, "no such snapshot")),
        }
    }
}

/// Bytes that rows add to the engine, by how they are stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Growth {
    /// Rows that share a page: free pages anywhere in the engine will do for them.
    pub small: u64,
    /// Rows that need several pages in one piece.
    pub large: u64,
}

impl Growth {
    /// Rows above this need several pages of 4 KiB, with some room for the page itself.
    const LARGE_ROW: u64 = 4096 - 512;

    /// Adds one row.
    pub const fn add(&mut self, row: u64) {
        if row > Self::LARGE_ROW {
            self.large = self.large.saturating_add(row);
        } else {
            self.small = self.small.saturating_add(row);
        }
    }

    /// All bytes.
    #[must_use]
    pub const fn total(self) -> u64 {
        self.small.saturating_add(self.large)
    }
}

/// Size of the preserved row of `key` with an old value of `value` bytes.
fn row_bytes(key: &[u8], value: usize) -> u64 {
    (key.len() + PRESERVED_KEY_OVERHEAD + 1 + value) as u64
}

fn as_slice(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    match b {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    }
}

/// End bound just after every preserved row of epoch `id`.
fn epoch_end(id: u64) -> Bound<Vec<u8>> {
    Bound::Excluded(match id.checked_add(1) {
        Some(next) => preserved_key(next, &[]),
        None => vec![PREFIX_PRESERVED + 1],
    })
}

/// Key range of the rows with prefix `original_prefix` preserved for snapshot `id`. GC walks it
/// with the manifest prefix, for every snapshot whatever its state.
#[must_use]
pub fn preserved_range(id: u64, original_prefix: u8) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    let end = match original_prefix.checked_add(1) {
        Some(next) => Bound::Excluded(preserved_key(id, &[next])),
        None => epoch_end(id),
    };
    (Bound::Included(preserved_key(id, &[original_prefix])), end)
}

/// Calls `f` with the snapshot id, the original key and the preserved value (`None`: the key did
/// not exist) of every preserved row whose original key starts with `original_prefix`.
///
/// It walks the rows themselves, not the `S` records, so it also covers snapshots being deleted.
///
/// # Errors
///
/// Engine errors, [`ErrorKind::Corrupt`] for a malformed row, and the errors of `f`.
pub fn for_each_preserved<R, F>(r: &R, original_prefix: u8, mut f: F) -> Result<()>
where
    R: ReadTxn,
    F: FnMut(u64, &[u8], Option<&[u8]>) -> Result<()>,
{
    for_each_preserved_or_damaged(r, original_prefix, |id, key, value| f(id, key, value?))
}

/// As [`for_each_preserved`], but a value that cannot be decoded is handed to `f` as the error, so
/// that `f` can go on to the rows after it.
///
/// # Errors
///
/// Engine errors, [`ErrorKind::Corrupt`] for a malformed key, and the errors of `f`.
pub fn for_each_preserved_or_damaged<R, F>(r: &R, original_prefix: u8, mut f: F) -> Result<()>
where
    R: ReadTxn,
    F: FnMut(u64, &[u8], Result<Option<&[u8]>>) -> Result<()>,
{
    let all_end = [PREFIX_PRESERVED + 1];
    let mut next_epoch = vec![PREFIX_PRESERVED];
    while let Some((first, _)) = r
        .range(
            Bound::Included(&next_epoch),
            Bound::Excluded(&all_end[..]),
            1,
        )?
        .into_iter()
        .next()
    {
        let (id, _) = parse_preserved_key(&first)?;
        let (mut from, end) = preserved_range(id, original_prefix);
        loop {
            let rows = r.range(as_slice(&from), as_slice(&end), FETCH_ROWS)?;
            for (key, raw) in &rows {
                let (_, original) = parse_preserved_key(key)?;
                f(id, original, decode_preserved(raw))?;
            }
            let Some((last, _)) = rows.into_iter().next_back() else {
                break;
            };
            from = Bound::Excluded(last);
        }
        let Some(next) = id.checked_add(1) else {
            break;
        };
        next_epoch = preserved_key(next, &[]);
    }
    Ok(())
}

/// The value of `key` seen through `epochs` (all epochs from the snapshot on, oldest first).
fn resolve<R: ReadTxn>(r: &R, epochs: &[SnapshotEpoch], key: &[u8]) -> Result<Option<Vec<u8>>> {
    for e in epochs {
        if let Some(raw) = r.get(&preserved_key(e.id, key))? {
            return Ok(decode_preserved(&raw)?.map(<[u8]>::to_vec));
        }
    }
    r.get(key)
}

/// A write transaction that preserves what live snapshots still need before it changes a row.
#[derive(Debug)]
pub struct CowTxn<W> {
    inner: W,
    set: SnapshotSet,
}

impl<W: WriteTxn> CowTxn<W> {
    /// Wraps `inner`. `set` must be the snapshots stored in the same transaction.
    pub const fn new(inner: W, set: SnapshotSet) -> Self {
        Self { inner, set }
    }

    /// The snapshots the rules currently use.
    #[must_use]
    pub const fn snapshots(&self) -> &SnapshotSet {
        &self.set
    }

    /// Replaces the snapshot set. The caller must do this in the same step in which it writes an
    /// `S` record, before any later change of a protected key.
    pub fn set_snapshots(&mut self, set: SnapshotSet) {
        self.set = set;
    }

    /// Runs one [`cleanup_step`] inside this transaction and forgets the snapshot once it is gone.
    ///
    /// # Errors
    ///
    /// As [`cleanup_step`].
    pub fn cleanup(&mut self, id: u64, limit: impl Into<StepLimit>) -> Result<CleanupStep> {
        let step = cleanup_step(&mut self.inner, &self.set, id, limit)?;
        if step.finished {
            self.set.epochs.retain(|e| e.id != id);
        }
        Ok(step)
    }

    /// Applies the writer rule to `key`, which is about to change.
    fn preserve(&mut self, key: &[u8]) -> Result<()> {
        let Some(target) = self.set.copy_target(&self.inner, key)? else {
            return Ok(());
        };
        let old = self.inner.get(key)?;
        self.inner.put(
            &preserved_key(target, key),
            &encode_preserved(old.as_deref()),
        )
    }
}

/// Checks every preserved row a restore to `id` reads, visible in that snapshot or not. A row that
/// [`restore_step`] cannot use must be found before the restore starts.
///
/// # Errors
///
/// Engine errors, [`ErrorKind::Corrupt`] for a malformed row.
pub fn check_preserved_since<R: ReadTxn>(r: &R, id: u64) -> Result<()> {
    let end = [PREFIX_PRESERVED + 1];
    let mut from = Bound::Included(preserved_key(id, &[]));
    loop {
        let rows = r.range(as_slice(&from), Bound::Excluded(&end[..]), FETCH_ROWS)?;
        for (key, raw) in &rows {
            let (_, original) = parse_preserved_key(key)?;
            if !matches!(check_protected_key(original), Ok(Some(_))) {
                return Err(corrupt("preserved row of an unprotected or malformed key"));
            }
            decode_preserved(raw)?;
        }
        let Some((last, _)) = rows.into_iter().next_back() else {
            return Ok(());
        };
        from = Bound::Excluded(last);
    }
}

/// Upper bound of what a restore to `id` adds to the metadata: the rows it writes back, and the copies
/// for the snapshot that is the newest then. `safety`: a snapshot is taken first, so that every row
/// that changes is copied; without one, rows newer than the newest snapshot just go.
///
/// # Errors
///
/// Engine errors; [`ErrorKind::NotFound`] or [`ErrorKind::Stale`] if the snapshot is not live;
/// [`ErrorKind::Corrupt`] for a malformed row.
pub fn restore_growth<R: ReadTxn>(
    r: &R,
    set: &SnapshotSet,
    id: u64,
    safety: bool,
) -> Result<Growth> {
    let snapshot = set.live(id)?;
    let mut then = set.clone();
    if safety {
        then.epochs.push(SnapshotEpoch {
            id: u64::MAX,
            alloc_next: u64::MAX,
            state: SnapshotState::Live,
        });
    }
    let mut total = Growth::default();
    // Rows of inodes that did not exist yet are deleted.
    for prefix in PROTECTED_PREFIXES {
        let mut start = vec![prefix];
        start.extend_from_slice(&snapshot.alloc_next.to_be_bytes());
        let end = [prefix + 1];
        let mut from = Bound::Included(start);
        loop {
            let rows = r.range(as_slice(&from), Bound::Excluded(&end[..]), FETCH_ROWS)?;
            for (key, _) in &rows {
                total.add(then.copy_bytes(r, key)?);
            }
            let Some((last, _)) = rows.into_iter().next_back() else {
                break;
            };
            from = Bound::Excluded(last);
        }
    }
    let end = [PREFIX_PRESERVED + 1];
    let mut from = Bound::Included(preserved_key(id, &[]));
    loop {
        let rows = r.range(as_slice(&from), Bound::Excluded(&end[..]), FETCH_ROWS)?;
        for (key, raw) in &rows {
            let (epoch, original) = parse_preserved_key(key)?;
            // The oldest row of a key is the one that is written back.
            let mut older = set.since(id).iter().take_while(|e| e.id < epoch);
            let seen = older.try_fold(false, |seen, e| {
                Ok::<_, Error>(seen || r.get(&preserved_key(e.id, original))?.is_some())
            })?;
            if !seen {
                if let Some(old) = decode_preserved(raw)? {
                    total.add(row_bytes(original, old.len()));
                }
                total.add(then.copy_bytes(r, original)?);
            }
        }
        let Some((last, _)) = rows.into_iter().next_back() else {
            return Ok(total);
        };
        from = Bound::Excluded(last);
    }
}

/// Whether a row is one of several pieces of a manifest, see [`crate::manifest`].
fn is_manifest_piece(key: &[u8], value: Option<&[u8]>) -> bool {
    key.first() == Some(&PREFIX_MANIFEST)
        && value.is_some_and(|v| {
            is_full_piece(v.len()) || parse_manifest_key(key).is_ok_and(|(_, at)| at > 0)
        })
}

/// The inode id of a protected key, `None` for other keys.
fn check_protected_key(key: &[u8]) -> Result<Option<u64>> {
    if !key.first().is_some_and(|p| is_protected_prefix(*p)) {
        return Ok(None);
    }
    match protected_inode(key) {
        Some(ino) if ino != 0 && key.len() <= MAX_PROTECTED_KEY => Ok(Some(ino)),
        _ => Err(invalid(
            "key of a snapshot-protected prefix is malformed or too long",
        )),
    }
}

impl<W: WriteTxn> ReadTxn for CowTxn<W> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.inner.get(key)
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        self.inner.range(start, end, limit)
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        self.inner.applied_lsn()
    }
}

impl<W: WriteTxn> WriteTxn for CowTxn<W> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        // Checked even without snapshots, so that a later snapshot can always preserve the row.
        if check_protected_key(key)?.is_some() && value.len() > MAX_PROTECTED_VALUE {
            return Err(invalid("value of a snapshot-protected key is too long"));
        }
        self.preserve(key)?;
        self.inner.put(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.preserve(key)?;
        self.inner.delete(key)
    }

    fn set_applied_lsn(&mut self, lsn: Lsn) -> Result<()> {
        self.inner.set_applied_lsn(lsn)
    }

    fn commit(self, mode: Commit) -> Result<()> {
        self.inner.commit(mode)
    }
}

/// The dataset as it was at one snapshot. Protected keys follow the view rule; any other key
/// passes through to the current state.
///
/// `inner` must not include journal records that are not applied yet (no overlay): those are newer
/// than every snapshot.
#[derive(Debug)]
pub struct SnapRead<'a, R> {
    inner: &'a R,
    epochs: Vec<SnapshotEpoch>,
    epoch: SnapshotEpoch,
}

impl<'a, R: ReadTxn> SnapRead<'a, R> {
    /// The view of snapshot `id`. `set` must come from the same transaction as `inner`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotFound`] for an unknown id, [`ErrorKind::Stale`] for a deleted snapshot.
    pub fn new(inner: &'a R, set: &SnapshotSet, id: u64) -> Result<Self> {
        let epoch = set.live(id)?;
        Ok(Self {
            inner,
            epochs: set.since(id).to_vec(),
            epoch,
        })
    }
}

/// `start` or `end` of a range over original keys, moved into the preserved rows of epoch `id`.
fn preserved_bound(id: u64, b: Bound<&[u8]>, unbounded: Bound<Vec<u8>>) -> Bound<Vec<u8>> {
    match b {
        Bound::Included(k) => Bound::Included(preserved_key(id, k)),
        Bound::Excluded(k) => Bound::Excluded(preserved_key(id, k)),
        Bound::Unbounded => unbounded,
    }
}

/// Accounts for a source page that ended at `last`: lowers the frontier to it and drops the merged
/// rows beyond, so that at most about one page of values stays in memory per range call.
fn lower_frontier(
    frontier: &mut Option<Vec<u8>>,
    merged: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    last: Option<&[u8]>,
) {
    if let Some(last) = last
        && frontier.as_deref().is_none_or(|f| last < f)
    {
        *frontier = Some(last.to_vec());
    }
    if let Some(f) = frontier {
        merged.retain(|k, _| k <= f);
    }
}

impl<R: ReadTxn> ReadTxn for SnapRead<'_, R> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match check_protected_key(key)? {
            None => self.inner.get(key),
            Some(ino) if ino >= self.epoch.alloc_next => Ok(None),
            Some(_) => resolve(self.inner, &self.epochs, key),
        }
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        let page = limit.clamp(1, 1024);
        let mut from = match start {
            Bound::Included(k) => Bound::Included(k.to_vec()),
            Bound::Excluded(k) => Bound::Excluded(k.to_vec()),
            Bound::Unbounded => Bound::Unbounded,
        };
        while out.len() < limit && bounds_valid(as_slice(&from), end) {
            // One page from every source. Only keys up to `frontier`, the smallest last key of a
            // page, are known from all of them; the rest is fetched again in the next round.
            let mut frontier: Option<Vec<u8>> = None;
            let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
            for e in &self.epochs {
                let lo = preserved_bound(
                    e.id,
                    as_slice(&from),
                    Bound::Included(preserved_key(e.id, &[])),
                );
                let hi = preserved_bound(e.id, end, epoch_end(e.id));
                let rows = self.inner.range(as_slice(&lo), as_slice(&hi), page)?;
                let mut last = None;
                for (k, raw) in &rows {
                    let (_, original) = parse_preserved_key(k)?;
                    last = Some(original);
                    // The oldest epoch wins, and epochs are visited oldest first.
                    if let btree_map::Entry::Vacant(slot) = merged.entry(original.to_vec()) {
                        slot.insert(decode_preserved(raw)?.map(<[u8]>::to_vec));
                    }
                }
                lower_frontier(&mut frontier, &mut merged, last);
            }
            let live = self.inner.range(as_slice(&from), end, page)?;
            let last = live.last().map(|(k, _)| k.clone());
            for (k, v) in live {
                merged.entry(k).or_insert(Some(v));
            }
            lower_frontier(&mut frontier, &mut merged, last.as_deref());
            let Some(frontier) = frontier else {
                break;
            };
            for (k, v) in merged {
                if out.len() == limit {
                    break;
                }
                let exists = check_protected_key(&k)
                    .map_err(|_| corrupt("malformed key under a snapshot-protected prefix"))?
                    .is_none_or(|ino| ino < self.epoch.alloc_next);
                if let Some(v) = v
                    && exists
                {
                    out.push((k, v));
                }
            }
            from = Bound::Excluded(frontier);
        }
        Ok(out)
    }

    /// The position the snapshot was taken at.
    fn applied_lsn(&self) -> Result<Lsn> {
        Ok(Lsn::new(self.epoch.id))
    }
}

/// What one [`cleanup_step`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupStep {
    /// Rows handed to the previous snapshot.
    pub moved: usize,
    /// Rows no snapshot needs any more.
    pub dropped: usize,
    /// Rows above [`StepLimit::largest_move`], alone or with the others of a manifest, left in place. The
    /// snapshot stays until they can move.
    pub too_large: usize,
    /// The snapshot has no rows left, and its `S` rows are deleted in this transaction.
    pub finished: bool,
}

/// The preserved rows of snapshot `id` from `from` on that a cleanup takes together: all manifest rows
/// of one file, else one row. At least one unit unless there are no rows left.
fn cleanup_units<R: ReadTxn>(r: &R, id: u64, from: &Bound<Vec<u8>>) -> Result<Vec<Vec<Entry>>> {
    let end = epoch_end(id);
    let rows = r.range(as_slice(from), as_slice(&end), FETCH_ROWS)?;
    let file_of = |key: &[u8]| -> Result<Option<u64>> {
        let (_, original) = parse_preserved_key(key)?;
        Ok(protected_inode(original).filter(|_| original.first() == Some(&PREFIX_MANIFEST)))
    };
    let mut units: Vec<Vec<Entry>> = Vec::new();
    let mut last = None;
    for row in rows {
        let file = file_of(&row.0)?;
        match units.last_mut() {
            Some(unit) if file.is_some() && file == last => unit.push(row),
            _ => units.push(vec![row]),
        }
        last = file;
    }
    // More pieces of the last file may follow, so it waits for the next call or is read whole.
    if let Some(ino) = last
        && let Some(cut) = units.pop()
        && units.is_empty()
    {
        let (Some((first, _)), Some(next)) = (cut.first(), ino.checked_add(1)) else {
            return Err(corrupt("preserved manifest row without a file"));
        };
        let mut after = vec![PREFIX_MANIFEST];
        after.extend_from_slice(&next.to_be_bytes());
        let after = preserved_key(id, &after);
        units.push(r.range(Bound::Included(first), Bound::Excluded(&after), usize::MAX)?);
    }
    Ok(units)
}

/// Applies the delete rule to rows of the deleted snapshot `id`, up to `limit`. Not journaled: any
/// prefix of steps leaves a valid state, so a step lost in a crash is simply repeated. The manifest rows
/// of one file go in one step, see [`crate::manifest`].
///
/// `set` must be the snapshots stored in `w`; when the step is `finished`, `id` has left them.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if the snapshot is not in state [`SnapshotState::Deleting`] or
/// `limit` has no rows; [`ErrorKind::Corrupt`] for a malformed row; engine errors.
pub fn cleanup_step<W: WriteTxn>(
    w: &mut W,
    set: &SnapshotSet,
    id: u64,
    limit: impl Into<StepLimit>,
) -> Result<CleanupStep> {
    let limit = limit.into();
    if limit.rows == 0
        || set
            .get(id)
            .is_none_or(|e| e.state != SnapshotState::Deleting)
    {
        return Err(invalid("cleanup needs a deleted snapshot and a row budget"));
    }
    let previous = set.predecessor(id).copied();
    // Rows before `from` are gone already; not reading over them again keeps a step linear.
    let mut from = Bound::Included(preserved_key(id, &[]));
    let mut step = CleanupStep::default();
    let mut bytes = 0usize;
    'step: loop {
        let units = cleanup_units(w, id, &from)?;
        if units.is_empty() {
            if step.too_large > 0 {
                break;
            }
            delete_snapshot_rows(w, id)?;
            step.finished = true;
            break;
        }
        for unit in units {
            if step.moved + step.dropped >= limit.rows || bytes >= limit.bytes {
                break 'step;
            }
            // Where each row goes, `None` for those no snapshot needs.
            let mut targets = Vec::with_capacity(unit.len());
            let mut moving = 0usize;
            for (key, raw) in &unit {
                let (_, original) = parse_preserved_key(key)?;
                let ino = protected_inode(original)
                    .ok_or_else(|| corrupt("preserved row of an unprotected key"))?;
                let mut target = previous
                    .filter(|p| ino < p.alloc_next)
                    .map(|p| preserved_key(p.id, original));
                if let Some(key) = &target {
                    if w.get(key)?.is_some() {
                        target = None;
                    } else {
                        moving = moving.saturating_add(raw.len());
                    }
                }
                targets.push(target);
            }
            if let Some((last, _)) = unit.last() {
                from = Bound::Excluded(last.clone());
            }
            if moving > limit.largest_move {
                step.too_large += unit.len();
                continue;
            }
            for ((key, raw), target) in unit.into_iter().zip(targets) {
                if let Some(target) = target {
                    w.put(&target, &raw)?;
                    step.moved += 1;
                } else {
                    step.dropped += 1;
                }
                w.delete(&key)?;
                bytes = bytes.saturating_add(raw.len());
            }
        }
    }
    Ok(step)
}

/// Deletes the `S` record and the per-domain rows of snapshot `id`.
fn delete_snapshot_rows<W: WriteTxn>(w: &mut W, id: u64) -> Result<()> {
    let (start, end) = snapshot_domain_range(id);
    loop {
        let rows = w.range(as_slice(&start), as_slice(&end), 1024)?;
        if rows.is_empty() {
            break;
        }
        for (key, _) in rows {
            w.delete(&key)?;
        }
    }
    w.delete(&snapshot_key(id))
}

/// How far a restore got. It lives in memory only: after a crash, or whenever the transaction of a
/// step was not committed, the restore starts again from the default cursor. That is safe because
/// every step is idempotent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreCursor {
    /// Deleting live rows of inodes that did not exist yet, one protected prefix at a time.
    Trim(usize),
    /// Putting back preserved rows.
    ///
    /// Epochs are visited from the newest to the oldest. [`cleanup_step`] only moves rows to older
    /// epochs, so a row it moves between two steps is still ahead of the cursor. In the other
    /// direction it could land behind and never be restored.
    Put {
        /// Epochs newer than this are done.
        epoch: u64,
        /// The last `H` key done in `epoch`.
        after: Option<Vec<u8>>,
    },
    /// Every protected row equals the snapshot.
    Done,
}

impl Default for RestoreCursor {
    fn default() -> Self {
        Self::Trim(0)
    }
}

/// Makes live rows, up to `limit`, equal to live snapshot `id`, starting at `cursor`, and
/// returns the next cursor. Use the returned cursor only after `w` is committed. Newer snapshots
/// stay intact, because the changes go through [`CowTxn`].
///
/// Between the first step and the last, only [`cleanup_step`] may change protected or preserved
/// rows.
///
/// # Errors
///
/// [`ErrorKind::NotFound`] or [`ErrorKind::Stale`] if the snapshot is not live;
/// [`ErrorKind::InvalidArgument`] if `limit` has no rows; [`ErrorKind::Corrupt`] for a malformed row;
/// engine errors.
pub fn restore_step<W: WriteTxn>(
    w: &mut CowTxn<W>,
    id: u64,
    cursor: &RestoreCursor,
    limit: impl Into<StepLimit>,
) -> Result<RestoreCursor> {
    let limit = limit.into();
    if limit.rows == 0 {
        return Err(invalid("restore needs a row budget"));
    }
    let snapshot = w.set.live(id)?;
    let chain = w.set.since(id).to_vec();
    let mut cursor = cursor.clone();
    let mut rows_done = 0usize;
    let mut bytes = 0usize;
    loop {
        cursor = match cursor {
            RestoreCursor::Trim(index) => {
                let Some(prefix) = PROTECTED_PREFIXES.get(index).copied() else {
                    cursor = RestoreCursor::Put {
                        epoch: u64::MAX,
                        after: None,
                    };
                    continue;
                };
                let mut start = vec![prefix];
                start.extend_from_slice(&snapshot.alloc_next.to_be_bytes());
                let end = [prefix + 1];
                let rows = w.range(
                    Bound::Included(&start),
                    Bound::Excluded(&end[..]),
                    FETCH_ROWS,
                )?;
                if rows.is_empty() {
                    cursor = RestoreCursor::Trim(index + 1);
                    continue;
                }
                for (key, value) in rows {
                    if rows_done == limit.rows || bytes >= limit.bytes {
                        return Ok(RestoreCursor::Trim(index));
                    }
                    w.delete(&key)?;
                    rows_done += 1;
                    bytes = bytes.saturating_add(value.len());
                }
                RestoreCursor::Trim(index)
            }
            RestoreCursor::Put { epoch, after } => {
                let Some(current) = chain.iter().rev().find(|e| e.id <= epoch) else {
                    return Ok(RestoreCursor::Done);
                };
                // The epoch of the cursor may have been cleaned up since the last step.
                let after = after.filter(|_| current.id == epoch);
                let start = after.map_or_else(
                    || Bound::Included(preserved_key(current.id, &[])),
                    Bound::Excluded,
                );
                let end = epoch_end(current.id);
                let rows = w.range(as_slice(&start), as_slice(&end), FETCH_ROWS)?;
                if rows.is_empty() {
                    cursor = RestoreCursor::Put {
                        epoch: current.id - 1,
                        after: None,
                    };
                    continue;
                }
                let mut last = match start {
                    Bound::Excluded(key) => Some(key),
                    _ => None,
                };
                for (key, raw) in rows {
                    if rows_done == limit.rows || bytes >= limit.bytes {
                        return Ok(RestoreCursor::Put {
                            epoch: current.id,
                            after: last,
                        });
                    }
                    let (_, original) = parse_preserved_key(&key)?;
                    let ino = protected_inode(original)
                        .ok_or_else(|| corrupt("preserved row of an unprotected key"))?;
                    rows_done += 1;
                    bytes = bytes.saturating_add(raw.len());
                    if ino < snapshot.alloc_next {
                        let wanted = resolve(w, &chain, original)?;
                        let present = w.get(original)?;
                        // `present` may be copied to a newer epoch, so it counts as well.
                        for value in [&wanted, &present].into_iter().flatten() {
                            bytes = bytes.saturating_add(value.len());
                        }
                        // A newer snapshot keeps all pieces of a manifest or none.
                        let piece = is_manifest_piece(original, wanted.as_deref())
                            || is_manifest_piece(original, present.as_deref());
                        if present != wanted || piece {
                            match wanted {
                                Some(value) => w.put(original, &value)?,
                                None => w.delete(original)?,
                            }
                        }
                    }
                    last = Some(key);
                }
                RestoreCursor::Put {
                    epoch: current.id,
                    after: last,
                }
            }
            RestoreCursor::Done => return Ok(RestoreCursor::Done),
        };
    }
}

#[cfg(test)]
#[path = "cow_tests.rs"]
mod tests;
