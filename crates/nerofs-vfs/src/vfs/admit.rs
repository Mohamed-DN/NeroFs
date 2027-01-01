// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Space admission (OQ-5, `plan/phase-2/WP-2.5a.md` §3.5): a mutation the stores have no room for
//! is refused with `NoSpace` before it is logged. Acknowledging it would fail the dataset when it
//! is applied.
//!
//! The room of each store is asked for once and then counted down. What was admitted since the
//! stores were last known to hold everything logged is subtracted again at every look, although
//! part of it is in their figures by then. When that estimate falls short, the backlog is applied
//! and checkpointed and the exact figures decide. So the estimate never refuses anything by itself,
//! and only a nearly full store pays for the checkpoint.
//!
//! While a snapshot is live, the first change of a row also copies the old one, for good. A change that
//! copies something can therefore be refused, whatever it is, so that the reserve lasts until snapshots
//! are deleted. Deleting one may use the reserve; what it has to hand to an older one waits for room. Only
//! when others have used up the reserve as well is it refused ([`Vfs::require_checkpoint_room`]).
//!
//! Journal, metadata and data may be on one file system or on several; each has a reserve for the
//! changes that are never refused. Other datasets and programs on the same file systems are seen
//! only through what they have already written: `min_free_bytes` keeps more room for them.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use nerofs_core::id::{InodeId, Lsn};
use nerofs_core::space::HostRoom;
use nerofs_core::time::MonoInstant;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::cow::{Growth, SnapshotSet};
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::schema::{InodeRecord, manifest_range, xattr_range};

use super::overlay::{
    DataOp, Kv, as_ref, data_ops, engine_effects, record_kvs, unreadable_leftovers,
};
use super::scrub::RowRoom;
use super::{Vfs, poisoned, quota};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::record::{EngineEffect, Record};

/// How long an answer of the stores about their free space is used: others may write to the same
/// file systems.
const ROOM_AGE: Duration = Duration::from_secs(1);
/// With less room than this the stores are asked every time.
const NEARLY_FULL: u64 = 1 << 30;
/// What is never refused may take this part of the reserve before the backlog is checkpointed.
const OVERDRAFT_PART: u64 = 4;
/// With less than this part of the reserve left, a checkpoint might itself run out of space.
const FLOOR_PART: u64 = 8;
/// An active journal segment smaller than this (and than a [`FLOOR_PART`] of the reserve) is not
/// worth ending to free its space.
const MIN_ENDED_SEGMENT: u64 = 256 << 10;
/// Pages the metadata engine may write anew for one record, beside its rows: it never changes a
/// page in place, and keeps the old ones until the next checkpoint.
pub(super) const METADATA_PAGES: u64 = 8 * PAGE;
/// Page size of the metadata engine; rows above it need several pages in one piece.
const PAGE: u64 = 4096;
/// Looking for reusable space inside the metadata engine reads all of it, so it takes at most one
/// part in this many of the time, unless half of a large find was used up since, or as much as the reserve was removed.
const LOOK_INSIDE_PART: u32 = 20;

/// What one record takes from the stores.
#[derive(Debug, Clone, Copy, Default)]
struct Need {
    /// From the data plane, by its own figures.
    data: u64,
    /// From the host file system under the data plane, in whole blocks.
    host: u64,
    /// File slots there.
    files: u64,
    /// From the file system of the journal.
    log: u64,
    /// From the metadata engine, in single pages: room inside its file will do.
    meta: u64,
    /// From the file system of the metadata engine, for rows that need several pages in one
    /// piece: free pages inside the file may not have that, so they never count for it.
    rows: u64,
}

impl Need {
    const fn and(self, other: Self) -> Self {
        Self {
            data: self.data.saturating_add(other.data),
            host: self.host.saturating_add(other.host),
            files: self.files.saturating_add(other.files),
            log: self.log.saturating_add(other.log),
            meta: self.meta.saturating_add(other.meta),
            rows: self.rows.saturating_add(other.rows),
        }
    }

    /// The same with nothing from the data plane.
    const fn without_data(self) -> Self {
        Self {
            data: 0,
            host: 0,
            files: 0,
            ..self
        }
    }

    const fn with_copies(self, copies: &Copies) -> Self {
        let (meta, rows) = copies.need();
        Self {
            meta: self.meta.saturating_add(meta),
            rows: self.rows.saturating_add(rows),
            ..self
        }
    }
}

/// Room on the host file system under one store, without the reserve. Stores on one file system
/// each hold the same figures.
#[derive(Debug, Clone, Copy)]
struct Side {
    /// `None` if the store has no host: it never runs out.
    device: Option<u64>,
    bytes: u64,
    files: u64,
    block: u64,
    reserve: u64,
    /// So little is left, reserve included, that a checkpoint might fail.
    exhausted: bool,
}

impl Default for Side {
    fn default() -> Self {
        Self::new(None)
    }
}

impl Side {
    fn new(host: Option<HostRoom>) -> Self {
        let Some(h) = host else {
            return Self {
                device: None,
                bytes: u64::MAX,
                files: u64::MAX,
                block: 0,
                reserve: u64::MAX,
                exhausted: false,
            };
        };
        let reserve = h.reserve_bytes();
        let slots = h.reserve_files();
        Self {
            device: Some(h.device),
            bytes: h.avail_bytes.saturating_sub(reserve),
            files: h.avail_files.saturating_sub(slots),
            block: h.block_bytes,
            reserve,
            exhausted: h.avail_bytes < reserve / FLOOR_PART || h.avail_files < slots / FLOOR_PART,
        }
    }

    /// `n` if `other` is on this file system.
    fn part(&self, other: &Self, n: u64) -> u64 {
        if self.device.is_some() && self.device == other.device {
            n
        } else {
            0
        }
    }
}

/// Whether so little is left that a checkpoint might fail.
pub(super) fn exhausted(room: HostRoom) -> bool {
    Side::new(Some(room)).exhausted
}

/// Room left for admission.
#[derive(Debug, Clone, Copy, Default)]
struct Room {
    /// In the data store, by its own figures.
    data: u64,
    host: Side,
    log: Side,
    meta: Side,
    /// Found free inside the metadata engine, and not counted on since.
    inside: u64,
}

impl Room {
    /// What `need` takes from the file system of `side`, in bytes and file slots.
    fn taken(&self, side: &Side, need: Need) -> (u64, u64) {
        let meta = need.meta.saturating_sub(self.inside);
        let meta = meta.saturating_add(need.rows);
        let bytes = side
            .part(&self.host, need.host)
            .saturating_add(side.part(&self.log, need.log))
            .saturating_add(side.part(&self.meta, meta));
        (bytes, side.part(&self.host, need.files))
    }

    fn minus(&self, need: Need) -> Option<Self> {
        let left = |side: &Side| {
            let (bytes, files) = self.taken(side, need);
            Some(Side {
                bytes: side.bytes.checked_sub(bytes)?,
                files: side.files.checked_sub(files)?,
                ..*side
            })
        };
        Some(Self {
            data: self.data.checked_sub(need.data)?,
            host: left(&self.host)?,
            log: left(&self.log)?,
            meta: left(&self.meta)?,
            inside: self.inside.saturating_sub(need.meta),
        })
    }

    /// Takes `need`, or nothing if it does not fit.
    fn take(&mut self, need: Need) -> bool {
        let after = self.minus(need);
        if let Some(after) = after {
            *self = after;
        }
        after.is_some()
    }

    /// Takes `need` if `spare` would still fit after it, or nothing.
    fn take_leaving(&mut self, need: Need, spare: Need) -> bool {
        self.minus(need.and(spare)).is_some() && self.take(need)
    }

    /// The same without what `need` takes, down to nothing.
    fn without(self, need: Need) -> Self {
        let left = |side: &Side| {
            let (bytes, files) = self.taken(side, need);
            Side {
                bytes: side.bytes.saturating_sub(bytes),
                files: side.files.saturating_sub(files),
                ..*side
            }
        };
        Self {
            data: self.data.saturating_sub(need.data),
            host: left(&self.host),
            log: left(&self.log),
            meta: left(&self.meta),
            inside: self.inside,
        }
    }

    fn sides(&self) -> [&Side; 3] {
        [&self.host, &self.log, &self.meta]
    }

    fn nearly_full(&self) -> bool {
        self.sides().iter().any(|s| s.bytes < NEARLY_FULL)
    }

    /// Whether a checkpoint might run out of space.
    fn exhausted(&self) -> bool {
        self.sides().iter().any(|s| s.exhausted)
    }

    /// The smallest reserve.
    fn reserve(&self) -> u64 {
        self.sides().iter().map(|s| s.reserve).min().unwrap_or(0)
    }

    /// Whether `need` would fit if its rows found room inside the metadata engine.
    fn lacks_metadata(&self, need: Need) -> bool {
        let others = Need { meta: 0, ..need };
        self.meta.device.is_some() && need.meta > self.inside && self.minus(others).is_some()
    }

    /// Whether the metadata engine lives on the room inside its file.
    fn leans_inside(&self) -> bool {
        self.inside > 0 && self.meta.bytes < self.meta.reserve
    }
}

/// The state of space admission (leaf lock, used under the mutation lock).
#[derive(Debug, Default)]
pub(crate) struct SpaceBudget {
    room: Room,
    /// When the stores were asked; `None` before the first time.
    asked: Option<MonoInstant>,
    /// How many checkpoints there had been: each may store more than was admitted, as long as it
    /// fits.
    asked_after: u64,
    /// Admitted, and perhaps not in the figures of the stores yet.
    unsettled: Need,
    /// The older part of it, up to this record. A checkpoint that stored the record takes it away:
    /// otherwise small writes, which count for much more than they take, would seem to fill any disk in
    /// the end, and all writers would wait while everything is stored to count anew.
    older: Option<(Lsn, Need)>,
    /// For copies that are being written ([`Vfs::hold_space`]). Until a copy is complete, what of
    /// it is written already is counted twice.
    held: Need,
    /// Bytes taken from the reserve since then.
    overdraft: u64,
    /// The last search for reusable space in the metadata engine.
    looked_inside: Option<Look>,
    /// An estimate of what was removed from the metadata engine since then.
    removed: u64,
    /// Per file, how often its list of chunks was counted. A checkpoint writes it again as a whole, once
    /// for all changes of the file since the last one. Twice is counted: a change that is logged while a
    /// checkpoint runs is written by the next one.
    listed: HashMap<InodeId, u8>,
    /// Files whose manifest was counted as a copy for a snapshot since then: it can be large, and
    /// every write to the file would count it again.
    copied: HashSet<InodeId>,
    /// The checkpoint count `listed` and `copied` belong to.
    checkpoints: u64,
}

impl SpaceBudget {
    /// Starts to count anew after a checkpoint. `stored` is the last record that one stored, `last` the
    /// last that is logged, and everything admitted so far is.
    fn see_checkpoints(&mut self, checkpoints: u64, stored: Lsn, last: Lsn) {
        if self.checkpoints != checkpoints {
            self.checkpoints = checkpoints;
            if self.older.is_some_and(|(upto, _)| upto <= stored) {
                self.older = None;
            }
            // Only here, where the lists are counted anew as well: a change whose list was not counted,
            // because the changes before it did that, stays together with these.
            if self.older.is_none() {
                self.older = Some((last, std::mem::take(&mut self.unsettled)));
            }
            self.start_counting();
        }
    }

    fn all_unsettled(&self) -> Need {
        let older = self.older.map_or_else(Need::default, |(_, need)| need);
        self.unsettled.and(older)
    }

    /// The stores hold everything that was admitted.
    fn settled(&mut self) {
        self.unsettled = Need::default();
        self.older = None;
        self.overdraft = 0;
        self.start_counting();
    }

    fn start_counting(&mut self) {
        self.listed.clear();
        self.copied.clear();
    }
}

/// A search for reusable space in the metadata engine.
#[derive(Debug, Clone, Copy)]
struct Look {
    at: MonoInstant,
    took: Duration,
    /// What was then counted on.
    found: u64,
}

/// Room set aside by [`Vfs::hold_space`].
pub(super) struct SpaceHold<'a> {
    space: &'a Mutex<SpaceBudget>,
    need: Need,
    _shown: Shown<'a>,
}

/// Shows a hold to the checkpoint, which cannot wait for the lock of the budget.
struct Shown<'a> {
    total: &'a AtomicU64,
    bytes: u64,
}

impl Drop for Shown<'_> {
    fn drop(&mut self) {
        self.total.fetch_sub(self.bytes, Ordering::SeqCst);
    }
}

impl Drop for SpaceHold<'_> {
    fn drop(&mut self) {
        let mut budget = self.space.lock().unwrap_or_else(PoisonError::into_inner);
        budget.held.host = budget.held.host.saturating_sub(self.need.host);
        budget.held.files = budget.held.files.saturating_sub(self.need.files);
        // The stores know now what was written.
        budget.asked = None;
    }
}

/// Rows that a record makes the engine copy for the newest snapshot (`WP-2.5c` §2.2).
#[derive(Debug, Default)]
struct Copies {
    rows: Growth,
    /// Files whose manifest is among them, or was copied before.
    manifests: Vec<InodeId>,
}

impl Copies {
    /// `counted` says for which files the manifest needs no look.
    fn of<R: ReadTxn>(
        r: &R,
        set: &SnapshotSet,
        rec: &Record,
        kvs: &[Kv],
        crypto: Option<&DatasetCrypto>,
        counted: impl Fn(InodeId) -> bool,
    ) -> Result<Self> {
        let mut copies = Self::default();
        let mut add = |key: &[u8]| -> Result<()> {
            copies.rows.add(set.copy_bytes(r, key)?);
            Ok(())
        };
        for (key, _) in kvs {
            add(key)?;
        }
        let xattrs = engine_effects(rec).into_iter().filter_map(|e| match e {
            EngineEffect::DeleteAllXattrs(id) => Some(xattr_range(id)),
            _ => None,
        });
        for (start, end) in xattrs.chain(unreadable_leftovers(rec, crypto)?) {
            for (key, _) in r.range(as_ref(&start), as_ref(&end), usize::MAX)? {
                add(&key)?;
            }
        }
        // The manifest changes with the next checkpoint.
        for op in data_ops(rec) {
            let (DataOp::Write(id, ..)
            | DataOp::Truncate(id, _)
            | DataOp::Remove(id)
            | DataOp::PunchHole(id, ..)) = op
            else {
                continue;
            };
            if !counted(id) {
                // Every piece is written anew.
                let (start, end) = manifest_range(id);
                for (key, _) in r.range(as_ref(&start), as_ref(&end), usize::MAX)? {
                    add(&key)?;
                }
                copies.manifests.push(id);
            }
        }
        Ok(copies)
    }

    const fn is_empty(&self) -> bool {
        self.rows.total() == 0
    }

    /// Room to ask for, as [`Need::meta`] and [`Need::rows`].
    const fn need(&self) -> (u64, u64) {
        if self.is_empty() {
            (0, 0)
        } else {
            room_for(self.rows)
        }
    }
}

/// Room to ask for `rows`, as [`Need::meta`] and [`Need::rows`]: they fill their pages in part.
const fn room_for(rows: Growth) -> (u64, u64) {
    let small = rows.small.saturating_mul(2);
    (
        small.saturating_add(METADATA_PAGES),
        rows.large.saturating_mul(2),
    )
}

/// What removing an open-unlinked file for good needs for the copies a snapshot keeps of it; `None`
/// if it copies nothing. Recovery asks, which has no admission.
pub(super) fn reclaim_need<E: MetadataEngine>(
    engine: &E,
    set: &SnapshotSet,
    rec: &Record,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<u64>> {
    if set.newest_live().is_none() {
        return Ok(None);
    }
    let kvs = record_kvs(rec, crypto, false)?;
    let copies = Copies::of(&engine.read()?, set, rec, &kvs, crypto, |_| false)?;
    let (meta, rows) = copies.need();
    Ok((!copies.is_empty()).then(|| meta.saturating_add(rows)))
}

/// Bytes on the file system of the metadata engine, without the reserve.
pub(super) fn metadata_room<E: MetadataEngine>(engine: &E) -> Result<u64> {
    Ok(Side::new(engine.host_room()?).bytes)
}

/// What a checkpoint may store of scrub. Findings are never refused, and there can be many at once: they
/// leave a second reserve free for what is written to the dataset, and take little at a time.
pub(super) fn scrub_room(host: Option<HostRoom>) -> RowRoom {
    let side = Side::new(host);
    RowRoom {
        findings: if side.device.is_none() {
            u64::MAX
        } else {
            let spare = side.bytes.saturating_sub(side.reserve);
            (spare / OVERDRAFT_PART).min(side.reserve / FLOOR_PART)
        },
        state: !side.exhausted,
    }
}

/// Refuses a restore that adds up to `growth` if it does not fit beside the reserve. Half of what is
/// free inside the engine counts for the small rows, as in [`Vfs::look_inside`]. A restore that adds next
/// to nothing may use the reserve, like removing files: it is a way to get room back.
pub(super) fn check_restore_room<E: MetadataEngine>(engine: &E, growth: Growth) -> Result<()> {
    let (small, large) = room_for(growth);
    let need = small.saturating_add(large);
    let host = engine.host_room()?;
    let side = Side::new(host);
    let left = host.map_or(u64::MAX, |h| h.avail_bytes);
    if need <= side.bytes || need <= (side.reserve / OVERDRAFT_PART).min(left / 2) {
        return Ok(());
    }
    let inside = engine.reusable_bytes()? / 2;
    if side.bytes < large.saturating_add(small.saturating_sub(inside)) {
        let room = side.bytes.saturating_add(inside);
        return Err(Error::new(
            ErrorKind::NoSpace,
            format!(
                "the restore may add {need} bytes to the metadata, {large} of them in large rows, and \
                 {room} are free, {} of them for large rows",
                side.bytes
            ),
        ));
    }
    Ok(())
}

/// How the data store sees a record.
enum Edit<'a> {
    /// Bytes written; the whole record is refused when there is no room.
    Write { payload: u64, end: u64 },
    /// Bytes removed: what that takes of the data store is counted, but no reason to refuse it.
    Shrink,
    /// No data, but the metadata grows.
    Grow,
    /// Never refused.
    Free,
    /// Depends on the size the file has now.
    Resize(InodeId, &'a InodeRecord),
}

fn edit_of(rec: &Record) -> Edit<'_> {
    let resize = |s: &'_ crate::record::Setattr| s.size_changed;
    match rec {
        Record::Write(w) => {
            let payload = w.data.len() as u64;
            Edit::Write {
                payload,
                end: w.offset.saturating_add(payload),
            }
        }
        Record::Setattr(s) if resize(s) => Edit::Resize(s.id, &s.inode),
        Record::SetattrAcl(s) if resize(&s.attrs) => Edit::Resize(s.attrs.id, &s.attrs.inode),
        Record::PunchHole(_) => Edit::Shrink,
        Record::Create(_)
        | Record::Mkdir(_)
        | Record::Symlink(_)
        | Record::Link(_)
        | Record::Mknod(_)
        | Record::CreateWithAcl(_)
        | Record::SetXattr(_)
        | Record::SetAcl(_)
        // Every change after it keeps what it replaces.
        | Record::SnapshotCreate(_)
        | Record::SetDomain(_)
        // The change of the mode may add entries to the list.
        | Record::SetattrAcl(_) => Edit::Grow,
        Record::Rename(r) if r.dst_name.len() > r.src_name.len() => Edit::Grow,
        _ => Edit::Free,
    }
}

const fn edited_inode(rec: &Record) -> Option<InodeId> {
    match rec {
        Record::Write(w) => Some(w.id),
        Record::PunchHole(p) => Some(p.id),
        _ => None,
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Refuses `record` with `NoSpace` if the stores have no room for it. `bytes` is its size with
    /// everything it stores (`overlay::charged`), `kvs` are its rows. The caller holds the mutation lock and has not
    /// logged the record yet.
    ///
    /// The figures can be overtaken by other writers on the same file systems, so the sticky
    /// failure of R-1.5-10 stays the last resort.
    pub(super) fn admit_space(&self, record: &Record, bytes: u64, kvs: &[Kv]) -> Result<()> {
        if !self.inner.options.space_admission {
            return Ok(());
        }
        let mut budget = self
            .inner
            .space
            .lock()
            .map_err(|_| poisoned("space budget"))?;
        let now = self.inner.clock.monotonic();
        // Once for each change: all that it counts belongs to one part. And before the stores are asked:
        // what is taken away here is in the figures they give then.
        self.see_checkpoints(&mut budget);
        let checkpoints = budget.checkpoints;
        let fresh = !budget.room.nearly_full()
            && budget.asked_after == checkpoints
            && budget
                .asked
                .is_some_and(|at| now.saturating_duration_since(at) < ROOM_AGE);
        if !fresh {
            budget.room = self.room(&budget, budget.all_unsettled())?;
            budget.asked = Some(now);
            budget.asked_after = checkpoints;
        }
        // An erase that was asked for must not wait for room. Its copies are few and use the reserve.
        let must_pass = matches!(record.inner(), Record::Erase(_));
        let (plain, plain_refusable) = self.need(record.inner(), bytes, &mut budget)?;
        let mut copies = self.copies(record, kvs, &mut budget)?;
        let mut need = plain.with_copies(&copies);
        // Collections free space by copying what is still used. Writes leave them the room for that.
        let spare = match edit_of(record.inner()) {
            Edit::Write { .. } => {
                let room = self.inner.data.collection_room()?;
                Need {
                    data: room,
                    host: room,
                    ..Need::default()
                }
            }
            _ => Need::default(),
        };
        let mut refusable = plain_refusable || (!copies.is_empty() && !must_pass);
        let mut admitted = budget.room.take_leaving(need, spare);
        if !admitted && fresh {
            budget.room = self.room(&budget, budget.all_unsettled())?;
            budget.asked = Some(now);
            admitted = budget.room.take_leaving(need, spare);
        }
        // What removes bytes is refused for its list of chunks only, not for want of room for data.
        let removes = matches!(edit_of(record.inner()), Edit::Shrink | Edit::Resize(..));
        let must_fit = |need: Need| if removes { need.without_data() } else { need };
        if !admitted && refusable && removes {
            refusable = !budget.room.take(must_fit(need));
        }
        if !refusable {
            budget.removed = budget.removed.saturating_add(PAGE);
        }
        // Before much is logged on the strength of the room inside the metadata engine, see what
        // it really took from the host.
        if admitted
            && refusable
            && budget.room.leans_inside()
            && budget.all_unsettled().meta > budget.room.meta.reserve / OVERDRAFT_PART
        {
            admitted = false;
        }
        if !admitted && !refusable {
            let taken = need.host.saturating_add(need.log);
            let taken = taken.saturating_add(need.meta).saturating_add(need.rows);
            budget.overdraft = budget.overdraft.saturating_add(taken);
        }
        let overdrawn = budget.overdraft > budget.room.reserve() / OVERDRAFT_PART;
        // A checkpoint that fails for lack of space would stop the dataset, so on a file system
        // that others have filled to the last bytes the refusal comes without one.
        if !admitted && (refusable || overdrawn) && !budget.room.exhausted() {
            self.settle_anew(&mut budget)?;
            // A change that waited may have made the copy already.
            copies = self.copies(record, kvs, &mut budget)?;
            need = plain.with_copies(&copies);
            refusable = plain_refusable || (!copies.is_empty() && !must_pass);
            admitted = budget.room.take_leaving(need, spare);
            if !admitted && refusable && removes {
                refusable = !budget.room.take(must_fit(need));
            }
        }
        if !admitted && refusable && budget.room.lacks_metadata(must_fit(need).and(spare)) {
            self.look_inside(&mut budget, now)?;
            admitted = budget.room.take_leaving(need, spare);
            if !admitted && removes {
                refusable = !budget.room.take(must_fit(need));
            }
        }
        if !admitted && refusable && self.relieve(&mut budget, must_fit(need).and(spare))? {
            admitted = budget.room.take_leaving(need, spare);
            if !admitted && removes {
                refusable = !budget.room.take(must_fit(need));
            }
        }
        if !admitted && refusable {
            // Nothing of it is logged, so nothing of it counts for the next one.
            let resized = match edit_of(record.inner()) {
                Edit::Resize(id, _) => Some(id),
                _ => None,
            };
            if let Some(id) = edited_inode(record.inner()).or(resized) {
                budget.listed.remove(&id);
            }
            return Err(Error::new(
                ErrorKind::NoSpace,
                "the stores have no room for this change",
            ));
        }
        budget.unsettled = budget.unsettled.and(need);
        budget.copied.extend(copies.manifests);
        Ok(())
    }

    /// Refuses what needs a checkpoint while one might run out of space, which would stop the dataset. The caller
    /// holds the mutation lock and has logged nothing yet.
    ///
    /// # Errors
    ///
    /// `NoSpace`.
    pub(super) fn require_checkpoint_room(&self) -> Result<()> {
        if !self.inner.options.space_admission
            || !self.is_exhausted()?
            || (self.ask_relief() && !self.is_exhausted()?)
        {
            return Ok(());
        }
        Err(Error::new(
            ErrorKind::NoSpace,
            "a file system of the dataset is full to the last bytes",
        ))
    }

    fn is_exhausted(&self) -> Result<bool> {
        let rooms = [
            self.inner.data.host_room()?,
            self.inner.journal.with_journal(|j| j.host_room())?,
            self.inner.engine.host_room()?,
        ];
        Ok(rooms.into_iter().flatten().any(exhausted))
    }

    /// It removes files, which may take long.
    fn ask_relief(&self) -> bool {
        self.inner.changing.unwatched(|| self.inner.relief.ask())
    }

    /// If `need` lacks room on a disk, frees what the dataset can do without. Whether there was any.
    fn relieve(&self, budget: &mut SpaceBudget, need: Need) -> Result<bool> {
        let disks = Room {
            data: u64::MAX,
            ..budget.room
        };
        if disks.minus(need).is_some() || !self.ask_relief() {
            return Ok(false);
        }
        budget.room = self.room(budget, budget.all_unsettled())?;
        // Without room for a checkpoint there were only estimates before.
        if budget.room.minus(need).is_none() && !budget.room.exhausted() {
            self.settle_anew(budget)?;
        }
        Ok(true)
    }

    /// Settles, and asks the stores for the exact figures.
    fn settle_anew(&self, budget: &mut SpaceBudget) -> Result<()> {
        self.settle(budget.room.reserve())?;
        budget.settled();
        budget.room = self.room(budget, Need::default())?;
        Ok(())
    }

    /// The caller holds the mutation lock.
    fn see_checkpoints(&self, budget: &mut SpaceBudget) {
        // In this order: a checkpoint tells its record before it is counted.
        let checkpoints = self.inner.checkpoints.load(Ordering::SeqCst);
        let stored = Lsn::new(self.inner.stored_lsn.load(Ordering::SeqCst));
        let last = Lsn::new(self.inner.last_lsn.load(Ordering::SeqCst));
        budget.see_checkpoints(checkpoints, stored, last);
    }

    /// What `record` makes the engine copy for the newest snapshot. Rows of changes that are not
    /// applied yet are counted again, so [`Self::admit_space`] asks once more after its checkpoint.
    fn copies(&self, record: &Record, kvs: &[Kv], budget: &mut SpaceBudget) -> Result<Copies> {
        let set = self.inner.snapshots.read();
        let set = set.map_err(|_| poisoned("snapshots"))?;
        if set.newest_live().is_none() {
            return Ok(Copies::default());
        }
        let r = self.inner.engine.read()?;
        let crypto = self.inner.crypto.as_deref();
        Copies::of(&r, &set, record, kvs, crypto, |id| {
            budget.copied.contains(&id)
        })
    }

    /// Sets room for a new pack of about `bytes` aside until the guard is dropped, which has to
    /// happen after the pack is written. Accepted writes keep the room they were promised.
    ///
    /// # Errors
    ///
    /// `NoSpace` if there is not enough; as a mutation otherwise.
    pub(super) fn hold_space(&self, bytes: u64) -> Result<SpaceHold<'_>> {
        let _mutation = self.begin()?;
        let mut budget = self
            .inner
            .space
            .lock()
            .map_err(|_| poisoned("space budget"))?;
        // The index, and whole blocks.
        let need = Need {
            host: bytes.saturating_add(bytes / 16).saturating_add(64 << 10),
            files: 1,
            ..Need::default()
        };
        // Before the stores are asked: then either they show what a checkpoint is about to write, or
        // it sees this.
        self.inner.held_bytes.fetch_add(need.host, Ordering::SeqCst);
        let shown = Shown {
            total: &self.inner.held_bytes,
            bytes: need.host,
        };
        budget.room = self.room(&budget, budget.all_unsettled())?;
        if self.inner.options.space_admission && !budget.room.take(need) {
            if !budget.room.exhausted() {
                self.settle_anew(&mut budget)?;
            }
            let mut fits = budget.room.take(need);
            if !fits && self.relieve(&mut budget, need)? {
                fits = budget.room.take(need);
            }
            if !fits {
                return Err(Error::new(
                    ErrorKind::NoSpace,
                    "the host file system has no room for a copy of a pack",
                ));
            }
        }
        budget.held = budget.held.and(need);
        Ok(SpaceHold {
            space: &self.inner.space,
            need,
            _shown: shown,
        })
    }

    /// What `rec` takes, and whether it may be refused.
    fn need(&self, rec: &Record, bytes: u64, budget: &mut SpaceBudget) -> Result<(Need, bool)> {
        let store = &*self.inner.data;
        let old_size = |id: InodeId| -> Result<u64> {
            if !store.rewrites_chunks() {
                return Ok(0);
            }
            let crypto = self.inner.crypto.as_deref();
            let old = self.with_view(|v| quota::load_inode(v, id, crypto))?;
            Ok(old.map_or(0, |i| i.size))
        };
        let block = budget.room.host.block;
        // Without a host the rows are counted with the journal only.
        let meta = |payload: u64| {
            let rows = bytes.saturating_sub(payload);
            // `bytes` holds every row twice, in the record and as it is stored, and the rest of the
            // record.
            if rows > 2 * PAGE - 1024 {
                (METADATA_PAGES, rows.saturating_mul(2))
            } else {
                (METADATA_PAGES.saturating_add(rows), 0)
            }
        };
        // Both ends of a range may lie inside a block. New chunks count twice until everything is
        // settled: after a checkpoint that was cut short, the next open stores the same edits again beside
        // the packs that are there. It seals them anew, or cuts them otherwise because of later edits.
        let times = if store.rewrites_chunks() { 2 } else { 1 };
        let of = |data: u64, payload: u64| Need {
            data,
            host: if data == 0 {
                0
            } else {
                data.saturating_add(block.saturating_mul(2))
                    .saturating_mul(times)
            },
            files: u64::from(data > 0 && store.rewrites_chunks()),
            log: bytes,
            meta: meta(payload).0,
            rows: meta(payload).1,
        };
        // The list of a file cut to `size` is shorter.
        let mut list = |id: InodeId, size: u64| {
            let room = store.chunk_list_room(id, size)?;
            let times = budget.listed.entry(id).or_default();
            *times = times.saturating_add(u8::from(room > 0));
            Ok::<_, Error>(if *times <= 2 { room } else { 0 })
        };
        let list = match (edit_of(rec), edited_inode(rec)) {
            (Edit::Write { .. } | Edit::Shrink, Some(id)) => list(id, u64::MAX)?,
            (Edit::Resize(id, image), _) => list(id, image.size)?,
            _ => 0,
        };
        // A file that grows gets holes, each an entry of a list that the store does not have yet. The
        // first two checkpoints may write them, as above.
        let (edited, end) = match edit_of(rec) {
            Edit::Write { end, .. } => (edited_inode(rec), end),
            Edit::Resize(id, image) => (Some(id), image.size),
            _ => (edited_inode(rec), 0),
        };
        let old = edited.map(old_size).transpose()?.unwrap_or(0);
        let grown = end.saturating_sub(old);
        let list = list.saturating_add(store.hole_list_room(grown).saturating_mul(2));
        let with_list = |need: Need| Need {
            rows: need.rows.saturating_add(list),
            ..need
        };
        Ok(match edit_of(rec) {
            Edit::Write { payload, .. } => {
                let data = store
                    .edit_cost(payload)
                    .saturating_add(bytes.saturating_sub(payload));
                (with_list(of(data, payload)), true)
            }
            Edit::Shrink => (with_list(of(store.edit_cost(0), 0)), list > 0),
            Edit::Resize(_, image) => {
                let data = if image.size < old {
                    store.edit_cost(0)
                } else {
                    0
                };
                // Also a short list of holes takes a page.
                let grows = grown > 0 && store.rewrites_chunks();
                (with_list(of(data, 0)), list > 0 || grows)
            }
            Edit::Grow => {
                let files = match rec {
                    Record::Create(_) | Record::CreateWithAcl(_) => store.files_per_create(),
                    _ => 0,
                };
                let new = Need {
                    files,
                    host: files.saturating_mul(block),
                    ..of(0, 0)
                };
                (new, true)
            }
            Edit::Free => (of(0, 0), false),
        })
    }

    /// Asks the stores; `unsettled` may or may not be in their figures yet.
    fn room(&self, budget: &SpaceBudget, unsettled: Need) -> Result<Room> {
        let unwritten = Need {
            host: self.inner.data.unwritten_bytes()?,
            ..Need::default()
        };
        let data = self.inner.data.space()?.avail_bytes;
        let meta = self.inner.engine.host_room()?;
        // The file may grow although there is room inside it, so that room counts only while the host
        // has half the reserve left. Without it, replaying the journal could fail.
        let usable = meta.is_some_and(|m| m.avail_bytes >= m.reserve_bytes() / 2);
        let scrub = Need {
            meta: self
                .inner
                .scrub
                .waiting_room()?
                .min(scrub_room(meta).findings),
            ..Need::default()
        };
        let room = Room {
            data: data.saturating_sub(self.inner.options.min_free_bytes),
            host: Side::new(self.inner.data.host_room()?),
            log: Side::new(self.inner.journal.with_journal(|j| j.host_room())?),
            meta: Side::new(meta),
            inside: if usable { budget.room.inside } else { 0 },
        };
        let taken = unsettled.and(budget.held).and(scrub).and(unwritten);
        Ok(room.without(taken))
    }

    /// Counts what the metadata engine can use again without taking more from its file system: its
    /// file does not shrink when rows are removed. Half of it is counted on, because it is in
    /// pieces.
    fn look_inside(&self, budget: &mut SpaceBudget, now: MonoInstant) -> Result<()> {
        if let Some(look) = budget.looked_inside {
            let paused =
                now.saturating_duration_since(look.at) < look.took.saturating_mul(LOOK_INSIDE_PART);
            let used_up =
                look.found >= budget.room.meta.reserve && budget.room.inside < look.found / 2;
            let refilled = budget.removed >= budget.room.meta.reserve;
            if paused && !used_up && !refilled {
                return Ok(());
            }
        }
        // On a large dataset this takes minutes.
        let reusable = self
            .inner
            .changing
            .unwatched(|| self.inner.engine.reusable_bytes());
        budget.room.inside = reusable? / 2;
        let done = self.inner.clock.monotonic();
        budget.removed = 0;
        budget.looked_inside = Some(Look {
            at: done,
            took: done.saturating_duration_since(now),
            found: budget.room.inside,
        });
        budget.room = self.room(budget, budget.all_unsettled())?;
        Ok(())
    }

    /// Applies and checkpoints everything logged, and frees the journal behind it.
    fn settle(&self, reserve: u64) -> Result<()> {
        // The sync and the applier are watched by themselves, and a checkpoint may take long.
        let applier = self.inner.changing.unwatched(|| {
            self.make_durable()?;
            self.run_checkpoint(true)?;
            self.inner.lock_applier()
        });
        let floor = {
            let st = applier?;
            let floor = st.checkpoint.min(st.carved);
            if self.inner.options.retain_journal_until_drained {
                floor.min(st.drained)
            } else {
                floor
            }
        };
        let next = Lsn::new(floor.get().saturating_add(1));
        self.inner.journal.with_journal(|j| {
            let worth = MIN_ENDED_SEGMENT.min(reserve / FLOOR_PART);
            if j.host_room()?.is_some() && j.active_bytes() >= worth {
                j.start_segment()?;
            }
            j.retire_before(next)
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use nerofs_metadata::manifest::{MANIFEST_PIECE, MANIFEST_RUN};

    use super::*;
    use crate::vfs::apply::{SMALL_MANIFEST, manifest_room};

    /// What was counted once per checkpoint counts again after the next one.
    #[test]
    fn a_checkpoint_starts_the_count_anew() {
        let mut budget = SpaceBudget::default();
        let id = InodeId::ROOT;
        let next = |budget: &mut SpaceBudget, n| {
            budget.see_checkpoints(n, Lsn::ZERO, Lsn::ZERO);
        };
        next(&mut budget, 1);
        for _ in 0..2 {
            budget.listed.insert(id, 2);
            budget.copied.insert(id);
            let now = budget.checkpoints;
            next(&mut budget, now);
            assert_eq!(budget.listed.len(), 1);
            next(&mut budget, now + 1);
            assert!(budget.listed.is_empty() && budget.copied.is_empty());
        }
    }

    /// A change counts until a checkpoint stored it, and not longer.
    #[test]
    fn what_a_checkpoint_stored_is_no_longer_unsettled() {
        let log = |log| Need {
            log,
            ..Need::default()
        };
        let mut budget = SpaceBudget::default();
        // The checkpoint, the record it stored, the last one that is logged, what was admitted since the
        // step before, and what still counts.
        for (n, stored, last, more, counts) in [
            (0, 0, 10, 1, 1),
            (1, 5, 20, 10, 11),
            (1, 5, 30, 100, 111),
            // The older part goes up to record 20.
            (2, 19, 40, 1_000, 1_111),
            (3, 20, 50, 10_000, 11_100),
            // Not before the next checkpoint, although this one tells more.
            (3, 50, 60, 100_000, 111_100),
            (4, 50, 70, 1_000_000, 1_100_000),
            (5, 70, 70, 0, 0),
            (6, 70, 70, 0, 0),
        ] {
            budget.unsettled = budget.unsettled.and(log(more));
            budget.see_checkpoints(n, Lsn::new(stored), Lsn::new(last));
            assert_eq!(budget.all_unsettled().log, counts, "checkpoint {n}");
        }
    }

    /// The engine rounds each row up to a power of two of pages, with what else is in the page.
    #[test]
    fn a_list_is_charged_for_whole_runs_of_pages() {
        let run = |bytes: u64| (bytes + PAGE).next_power_of_two();
        let (piece, full) = (MANIFEST_PIECE as u64, MANIFEST_RUN as u64);
        assert_eq!(run(piece), full);
        for len in [
            SMALL_MANIFEST + 1,
            600 << 10,
            piece - 1,
            piece,
            piece + 1,
            5 * piece + (300 << 10),
        ] {
            let rest = len % piece;
            let takes = len / piece * full + if rest > 0 { run(rest) } else { 0 };
            let room = manifest_room(len);
            assert!(
                (takes..=takes + 2 * full).contains(&room),
                "{len}: {room} for {takes}"
            );
        }
        assert_eq!(manifest_room(SMALL_MANIFEST), 0);
    }

    /// A row of several pages needs them in one piece, and free pages inside the file may not be.
    #[test]
    fn long_rows_do_not_count_on_the_room_inside_the_engine() {
        let host = HostRoom {
            total_bytes: 1 << 40,
            avail_bytes: 1 << 30,
            block_bytes: 4096,
            total_files: 1 << 20,
            avail_files: 1 << 20,
            device: 1,
        };
        let mut room = Room {
            data: u64::MAX,
            meta: Side::new(Some(host)),
            inside: 1 << 40,
            ..Room::default()
        };
        let left = room.meta.bytes;
        assert!(room.take(Need {
            meta: left + 1,
            ..Need::default()
        }));
        assert_eq!(room.meta.bytes, left);
        assert!(!room.take(Need {
            rows: left + 1,
            ..Need::default()
        }));
        assert!(room.take(Need {
            rows: left,
            ..Need::default()
        }));
    }
}
