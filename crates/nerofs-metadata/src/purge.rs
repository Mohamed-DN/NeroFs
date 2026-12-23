// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Purge of erased domains (`WP-2.5d` §5.4): removes the rows that nobody can read any more, live and
//! in every snapshot.
//!
//! This is the one writer that goes past [`crate::cow::CowTxn`] on purpose: through it, every deletion
//! would be copied into the newest snapshot. It is not journaled. Any prefix of its steps leaves a
//! valid state, and the inode row of a file goes after all rows that depend on it, so an interrupted
//! purge finds the rest by scanning again.
//!
//! - A file belongs to one domain for ever. All its rows go, in every epoch.
//! - The root directory of a domain was a plain directory before, and is one again after the restore of
//!   an older snapshot. For it each view is looked at by itself: it loses its rows only where the
//!   inode row visible there names an erased domain.
//!
//! The caller keeps [`crate::cow::cleanup_step`] from running between the first step and the last,
//! because that moves rows between epochs. New snapshots may be taken meanwhile.

use std::collections::BTreeSet;
use std::ops::Bound;

use nerofs_core::id::InodeId;
use nerofs_core::{Error, ErrorKind, Result};

use crate::cow::{
    SnapshotEpoch, SnapshotSet, StepLimit, for_each_preserved, for_each_preserved_or_damaged,
    preserved_range,
};
use crate::engine::{ReadTxn, WriteTxn};
use crate::schema::{PREFIX_INODE, PREFIX_MANIFEST, corrupt, inode_key};
use crate::snapshot::{
    PROTECTED_PREFIXES, SnapshotState, decode_preserved, encode_preserved, parse_preserved_key,
    preserved_key, protected_inode,
};

/// Rows fetched at once. Manifests may take 16 MiB each. In tests the pages are small, so that a few
/// rows need several.
const PAGE_ROWS: usize = if cfg!(test) { 3 } else { 256 };
const MANIFEST_PAGE_ROWS: usize = if cfg!(test) { 2 } else { 4 };
/// Keys of a root directory handled together; each is looked up in every snapshot.
const ROOT_KEYS: usize = if cfg!(test) { 1 } else { 16 };
/// Rows and ranges a step may look at for each row that it may delete. Looking is cheaper, but the
/// writers wait for it all the same.
const LOOKS_PER_ROW: usize = 8;

const fn page_rows(prefix: u8) -> usize {
    if prefix == PREFIX_MANIFEST {
        MANIFEST_PAGE_ROWS
    } else {
        PAGE_ROWS
    }
}

/// The protected prefixes with the inode row last.
fn inode_row_last() -> impl DoubleEndedIterator<Item = u8> {
    let others = PROTECTED_PREFIXES
        .into_iter()
        .filter(|p| *p != PREFIX_INODE);
    others.chain([PREFIX_INODE])
}

fn as_slice(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    b.as_ref().map(Vec::as_slice)
}

/// All keys of `ino` under `prefix`.
fn rows_of(prefix: u8, ino: u64) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    let key = |id: u64| {
        let mut key = vec![prefix];
        key.extend_from_slice(&id.to_be_bytes());
        key
    };
    let end = ino.checked_add(1).map_or_else(|| vec![prefix + 1], key);
    (Bound::Included(key(ino)), Bound::Excluded(end))
}

/// The same for the rows preserved in epoch `id`.
fn preserved_rows_of(id: u64, prefix: u8, ino: u64) -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    let (start, end) = rows_of(prefix, ino);
    let inside = |b: Bound<Vec<u8>>| b.map(|key| preserved_key(id, &key));
    (inside(start), inside(end))
}

fn inode_of(key: &[u8]) -> Result<u64> {
    protected_inode(key).ok_or_else(|| corrupt("malformed key under a snapshot-protected prefix"))
}

/// Calls `f` with the inode id and the stored value of every live row under `prefix`.
fn for_each_live<R: ReadTxn>(
    r: &R,
    prefix: u8,
    mut f: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<()> {
    let end = [prefix + 1];
    let mut from = Bound::Included(vec![prefix]);
    loop {
        let rows = r.range(
            as_slice(&from),
            Bound::Excluded(&end[..]),
            page_rows(prefix),
        )?;
        for (key, value) in &rows {
            f(inode_of(key)?, value)?;
        }
        let Some((last, _)) = rows.into_iter().next_back() else {
            return Ok(());
        };
        from = Bound::Excluded(last);
    }
}

/// Calls `f` with every inode row there is: live, and preserved in any epoch. A damaged preserved row
/// comes as its error.
fn for_each_inode_row<R: ReadTxn>(
    r: &R,
    mut f: impl FnMut(u64, Result<&[u8]>) -> Result<()>,
) -> Result<()> {
    for_each_preserved_or_damaged(r, PREFIX_INODE, |_, key, value| match value.transpose() {
        Some(value) => f(inode_of(key)?, value),
        None => Ok(()),
    })?;
    for_each_live(r, PREFIX_INODE, |ino, value| f(ino, Ok(value)))
}

/// `None` for a damaged row, which says nothing about its domain.
fn unless_damaged<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == ErrorKind::Corrupt => Ok(None),
        Err(e) => Err(e),
    }
}

/// Inodes that have rows, live or preserved, but no inode row anywhere. No view shows such rows, so
/// they may always go. There are two sources:
///
/// - The replay of a backup from before an erase leaves rows of files that it can neither open nor
///   delete.
/// - A snapshot that is being deleted keeps rows of files deleted since, and nobody preserved the
///   inode row for it any more. [`Purge::find`] asks for these by itself.
///
/// The caller must have made a checkpoint and must keep writers away: the manifest of a removed file
/// stays until the next one.
///
/// # Errors
///
/// Engine errors, [`ErrorKind::Corrupt`] for a malformed row.
pub fn stray_inodes<R: ReadTxn>(r: &R) -> Result<BTreeSet<u64>> {
    let mut known = BTreeSet::new();
    for_each_inode_row(r, |ino, _| {
        known.insert(ino);
        Ok(())
    })?;
    let mut strays = BTreeSet::new();
    let mut note = |ino| {
        if !known.contains(&ino) {
            strays.insert(ino);
        }
    };
    for prefix in inode_row_last() {
        for_each_preserved(r, prefix, |_, key, _| {
            note(inode_of(key)?);
            Ok(())
        })?;
        for_each_live(r, prefix, |ino, _| {
            note(ino);
            Ok(())
        })?;
    }
    Ok(strays)
}

/// Where a purge is. It lives in memory only; after a failure or a crash a new one starts over.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stage {
    /// Rows of the files, from inode `from` on, under prefix number `prefix`. `at` numbers the epochs,
    /// and the live rows come after them.
    Files {
        at: usize,
        prefix: usize,
        from: u64,
    },
    /// The root directories: `roots[at]`, its keys under prefix number `prefix` after key `after`.
    Root {
        at: usize,
        prefix: usize,
        after: Option<Vec<u8>>,
    },
    Done,
}

/// The purge of a set of erased domains, step by step.
#[derive(Debug, Clone)]
pub struct Purge {
    files: BTreeSet<u64>,
    roots: Vec<u64>,
    unreadable: BTreeSet<u64>,
    /// The epochs at the start. A newer one never gets rows of a file that is purged.
    epochs: Vec<u64>,
    stage: Stage,
}

/// What one step may still do.
struct Budget {
    rows: usize,
    bytes: usize,
    looks: usize,
}

impl Budget {
    const fn spent(&self) -> bool {
        self.rows == 0 || self.bytes == 0 || self.looks == 0
    }

    /// Something was read and stays.
    const fn look(&mut self, bytes: usize) {
        self.looks = self.looks.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(bytes);
    }

    const fn take(&mut self, bytes: usize) {
        self.rows = self.rows.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(bytes);
    }
}

impl Purge {
    /// Finds everything that an inode row assigns to an erased domain. `is_erased` answers for the
    /// stored value of an inode row. `roots` are the root directories of the erased domains.
    /// `with_strays` removes [`stray_inodes`] too, whatever their domain was; their rule for the
    /// caller holds also when a snapshot is being deleted.
    ///
    /// A damaged inode row does not stop the purge of the others: `is_erased` answers
    /// [`ErrorKind::Corrupt`] for it. One readable row of a file tells the domain of all its rows. A file
    /// without one stays, see [`Self::unreadable`].
    ///
    /// # Errors
    ///
    /// Engine errors and other errors of `is_erased`; [`ErrorKind::Corrupt`] for a malformed key
    /// and for a file that is in an erased domain in one place and outside in another. Nothing is
    /// deleted then.
    pub fn find<R: ReadTxn>(
        r: &R,
        set: &SnapshotSet,
        roots: &BTreeSet<u64>,
        with_strays: bool,
        mut is_erased: impl FnMut(u64, &[u8]) -> Result<bool>,
    ) -> Result<Self> {
        let mut erased = BTreeSet::new();
        let mut kept = BTreeSet::new();
        let mut unreadable = BTreeSet::new();
        for_each_inode_row(r, |ino, raw| {
            match unless_damaged(raw.and_then(|raw| is_erased(ino, raw)))? {
                Some(true) => erased.insert(ino),
                Some(false) => kept.insert(ino),
                None => unreadable.insert(ino),
            };
            Ok(())
        })?;
        let (roots_found, mut files): (BTreeSet<u64>, BTreeSet<u64>) =
            erased.into_iter().partition(|ino| roots.contains(ino));
        if !files.is_disjoint(&kept) {
            return Err(corrupt("a file belongs to two erase domains"));
        }
        // Each view of a root directory speaks for itself.
        unreadable
            .retain(|ino| roots.contains(ino) || !(files.contains(ino) || kept.contains(ino)));
        let deleting = |e: &SnapshotEpoch| e.state == SnapshotState::Deleting;
        if with_strays || set.epochs().iter().any(deleting) {
            files.extend(stray_inodes(r)?);
        }
        Ok(Self {
            files,
            roots: roots_found.into_iter().collect(),
            unreadable,
            epochs: set.epochs().iter().map(|e| e.id).collect(),
            stage: Stage::Files {
                at: 0,
                prefix: 0,
                from: 0,
            },
        })
    }

    /// The inodes whose inode rows are all damaged, and root directories with a damaged one. They may
    /// belong to an erased domain, so while there are any the purge is not complete.
    #[must_use]
    pub const fn unreadable(&self) -> &BTreeSet<u64> {
        &self.unreadable
    }

    /// Whether there is nothing to purge.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.roots.is_empty()
    }

    /// The files whose rows go completely, in ascending order.
    pub fn files(&self) -> impl Iterator<Item = InodeId> + '_ {
        self.files.iter().filter_map(|ino| InodeId::new(*ino))
    }

    /// Deletes rows, up to `limit` and without looking at many more, and returns whether everything is gone. All manifest rows of one
    /// file go in one step. `set` must be the snapshots stored in `w`. Call it again only after `w` was
    /// committed; after a failure start over with [`Self::find`].
    ///
    /// # Errors
    ///
    /// Engine errors and those of `is_erased`; [`ErrorKind::Corrupt`] for a malformed row.
    pub fn step<W: WriteTxn>(
        &mut self,
        w: &mut W,
        set: &SnapshotSet,
        limit: StepLimit,
        mut is_erased: impl FnMut(u64, &[u8]) -> Result<bool>,
    ) -> Result<bool> {
        let rows = limit.rows.max(1);
        let mut budget = Budget {
            rows,
            bytes: limit.bytes.max(1),
            looks: rows.saturating_mul(LOOKS_PER_ROW),
        };
        let prefixes: Vec<u8> = inode_row_last().collect();
        while !budget.spent() {
            self.stage = match std::mem::replace(&mut self.stage, Stage::Done) {
                Stage::Files { at, .. } if self.files.is_empty() || at > self.epochs.len() => {
                    Stage::Root {
                        at: 0,
                        prefix: 0,
                        after: None,
                    }
                }
                Stage::Files { at, prefix, from } => match prefixes.get(prefix) {
                    None => Stage::Files {
                        at: at + 1,
                        prefix: 0,
                        from: 0,
                    },
                    Some(p) => {
                        let epoch = self.epochs.get(at).copied();
                        match delete_files(w, &self.files, epoch, *p, from, &mut budget)? {
                            Some(from) => Stage::Files { at, prefix, from },
                            None => Stage::Files {
                                at,
                                prefix: prefix + 1,
                                from: 0,
                            },
                        }
                    }
                },
                Stage::Root { at, prefix, after } => {
                    match (self.roots.get(at), prefixes.get(prefix)) {
                        (None, _) => return Ok(true),
                        (Some(_), None) => Stage::Root {
                            at: at + 1,
                            prefix: 0,
                            after: None,
                        },
                        (Some(ino), Some(p)) => {
                            let views = Views::of(set, *ino);
                            let keys = views.keys(w, *p, after.as_deref(), &mut budget)?;
                            let last = keys.last().cloned();
                            let erased = views.erased(w, &mut is_erased)?;
                            for key in &keys {
                                views.purge_key(w, key, &erased, &mut budget)?;
                            }
                            Stage::Root {
                                at,
                                prefix: prefix + usize::from(last.is_none()),
                                after: last,
                            }
                        }
                    }
                }
                Stage::Done => return Ok(true),
            };
        }
        Ok(false)
    }
}

/// Deletes the rows of `files` under `prefix` in `epoch`, or the live ones without it, from inode
/// `from` on. Returns the inode to go on with, `None` at the end.
///
/// It goes through the files or through the rows, whichever is shorter: after a page of rows it jumps
/// to the next file.
fn delete_files<W: WriteTxn>(
    w: &mut W,
    files: &BTreeSet<u64>,
    epoch: Option<u64>,
    prefix: u8,
    mut from: u64,
    budget: &mut Budget,
) -> Result<Option<u64>> {
    let (_, end) = match epoch {
        Some(id) => preserved_range(id, prefix),
        None => (Bound::Unbounded, Bound::Excluded(vec![prefix + 1])),
    };
    // The pieces of a manifest go together.
    let mut started = None;
    let must_stop = |budget: &Budget, started: Option<u64>, ino: u64| {
        budget.spent() && (prefix != PREFIX_MANIFEST || started != Some(ino))
    };
    while let Some(file) = files.range(from..).next().copied() {
        if must_stop(budget, started, file) {
            return Ok(Some(file));
        }
        let (start, _) = match epoch {
            Some(id) => preserved_rows_of(id, prefix, file),
            None => rows_of(prefix, file),
        };
        let rows = w.range(as_slice(&start), as_slice(&end), page_rows(prefix))?;
        budget.look(0);
        if rows.is_empty() {
            return Ok(None);
        }
        for (at, (key, raw)) in rows.into_iter().enumerate() {
            let ino = inode_of(match epoch {
                Some(_) => parse_preserved_key(&key)?.1,
                None => &key,
            })?;
            // The first row was paid for with the range.
            if at > 0 && must_stop(budget, started, ino) {
                return Ok(Some(ino));
            }
            if files.contains(&ino) {
                w.delete(&key)?;
                budget.take(raw.len());
                started = Some(ino);
                from = ino;
            } else {
                budget.look(raw.len());
                let Some(next) = ino.checked_add(1) else {
                    return Ok(None);
                };
                from = next;
            }
        }
    }
    Ok(None)
}

/// What each snapshot and the live dataset show of one inode.
struct Views {
    ino: u64,
    /// Epochs that may hold rows of the inode, oldest first.
    epochs: Vec<SnapshotEpoch>,
}

impl Views {
    fn of(set: &SnapshotSet, ino: u64) -> Self {
        let epochs = set.epochs().iter().filter(|e| ino < e.alloc_next);
        Self {
            ino,
            epochs: epochs.copied().collect(),
        }
    }

    /// The next keys of the inode under `prefix` after `after`, live or in any epoch, in ascending
    /// order. Empty at the end.
    fn keys<R: ReadTxn>(
        &self,
        r: &R,
        prefix: u8,
        after: Option<&[u8]>,
        budget: &mut Budget,
    ) -> Result<Vec<Vec<u8>>> {
        let mut keys = BTreeSet::new();
        let epochs = self.epochs.iter().map(|e| Some(e.id));
        for epoch in epochs.chain([None]) {
            let (start, end) = match epoch {
                Some(id) => preserved_rows_of(id, prefix, self.ino),
                None => rows_of(prefix, self.ino),
            };
            let mut start = match (after, epoch) {
                (None, _) => start,
                (Some(key), Some(id)) => Bound::Excluded(preserved_key(id, key)),
                (Some(key), None) => Bound::Excluded(key.to_vec()),
            };
            let mut missing = ROOT_KEYS;
            while missing > 0 {
                budget.look(0);
                let rows = r.range(as_slice(&start), as_slice(&end), missing)?;
                let Some((last, _)) = rows.last() else {
                    break;
                };
                start = Bound::Excluded(last.clone());
                missing = missing.saturating_sub(rows.len());
                for (key, value) in rows {
                    budget.look(value.len());
                    keys.insert(match epoch {
                        Some(_) => parse_preserved_key(&key)?.1.to_vec(),
                        None => key,
                    });
                }
            }
        }
        // A key beyond these may have others before it that did not fit in one of the pages.
        Ok(keys.into_iter().take(ROOT_KEYS).collect())
    }

    /// The preserved rows of `key`, one place per epoch, and its live value.
    #[expect(
        clippy::type_complexity,
        reason = "a row that may be missing and may say `absent`"
    )]
    fn rows<R: ReadTxn>(
        &self,
        r: &R,
        key: &[u8],
    ) -> Result<(Vec<Option<Option<Vec<u8>>>>, Option<Vec<u8>>)> {
        let mut rows = Vec::with_capacity(self.epochs.len());
        for e in &self.epochs {
            let raw = r.get(&preserved_key(e.id, key))?;
            rows.push(match raw {
                Some(raw) => Some(decode_preserved(&raw)?.map(<[u8]>::to_vec)),
                None => None,
            });
        }
        Ok((rows, r.get(key)?))
    }

    /// For each epoch, and last for the live dataset: whether the inode is in an erased domain there.
    /// Not where its row is damaged: such a view keeps what it has.
    fn erased<R: ReadTxn>(
        &self,
        r: &R,
        is_erased: &mut impl FnMut(u64, &[u8]) -> Result<bool>,
    ) -> Result<Vec<bool>> {
        let ino = InodeId::new(self.ino).ok_or_else(|| corrupt("inode id 0"))?;
        let key = inode_key(ino);
        let mut check = |value: Result<Option<&[u8]>>| {
            let erased = match value {
                Ok(Some(raw)) => is_erased(self.ino, raw),
                Ok(None) => Ok(false),
                Err(e) => Err(e),
            };
            Ok::<_, Error>(unless_damaged(erased)?.unwrap_or(false))
        };
        let mut seen = check(Ok(r.get(&key)?.as_deref()))?;
        let mut erased = vec![seen];
        for e in self.epochs.iter().rev() {
            if let Some(raw) = r.get(&preserved_key(e.id, &key))? {
                seen = check(decode_preserved(&raw))?;
            }
            erased.push(seen);
        }
        erased.reverse();
        Ok(erased)
    }

    /// Removes `key` from the views in `erased` and leaves the others as they are.
    fn purge_key<W: WriteTxn>(
        &self,
        w: &mut W,
        key: &[u8],
        erased: &[bool],
        budget: &mut Budget,
    ) -> Result<()> {
        for _ in &self.epochs {
            budget.look(0);
        }
        let (rows, live) = self.rows(w, key)?;
        let (Some((live_erased, erased)), true) =
            (erased.split_last(), erased.len() == rows.len() + 1)
        else {
            return Err(corrupt("purge lost track of the snapshots"));
        };
        budget.take(live.as_ref().map_or(0, Vec::len));
        // From the newest to the oldest: what a view shows now, and what the newer one will show.
        let mut now = live.clone();
        let mut newer = if *live_erased { None } else { live.clone() };
        if newer != live {
            w.delete(key)?;
        }
        for ((epoch, row), erased) in self.epochs.iter().zip(rows).zip(erased).rev() {
            let had_row = row.is_some();
            if let Some(value) = &row {
                now.clone_from(value);
            }
            let wanted = if *erased { None } else { now.clone() };
            let needed = (wanted != newer).then(|| wanted.clone());
            if needed != row {
                let place = preserved_key(epoch.id, key);
                match &needed {
                    Some(value) => w.put(&place, &encode_preserved(value.as_deref()))?,
                    None if had_row => w.delete(&place)?,
                    None => {}
                }
                budget.take(0);
            }
            newer = wanted;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "purge_tests.rs"]
mod tests;
