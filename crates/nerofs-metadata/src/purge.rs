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

use nerofs_core::Result;
use nerofs_core::id::InodeId;

use crate::cow::{SnapshotEpoch, SnapshotSet, StepLimit, for_each_preserved, preserved_range};
use crate::engine::{ReadTxn, WriteTxn};
use crate::schema::{PREFIX_INODE, PREFIX_MANIFEST, corrupt, inode_key};
use crate::snapshot::{
    PROTECTED_PREFIXES, SnapshotState, decode_preserved, encode_preserved, parse_preserved_key,
    preserved_key, protected_inode,
};

/// Rows fetched at once. Manifests may take 16 MiB each.
const PAGE_ROWS: usize = 256;
const MANIFEST_PAGE_ROWS: usize = 4;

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

/// Calls `f` with every inode row there is: live, and preserved in any epoch.
fn for_each_inode_row<R: ReadTxn>(
    r: &R,
    mut f: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<()> {
    for_each_preserved(r, PREFIX_INODE, |_, key, value| match value {
        Some(value) => f(inode_of(key)?, value),
        None => Ok(()),
    })?;
    for_each_live(r, PREFIX_INODE, f)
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
/// Engine errors, [`nerofs_core::ErrorKind::Corrupt`] for a malformed row.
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
    /// Rows of the files in epoch `epochs[at]`, under prefix number `prefix`, after this key.
    Preserved {
        at: usize,
        prefix: usize,
        after: Option<Vec<u8>>,
    },
    /// Live rows of the files under prefix number `prefix`, after this inode.
    Live {
        prefix: usize,
        after: Option<u64>,
    },
    /// The root directories: `roots[at]`, prefix number `prefix`, and the keys that are left there.
    Root {
        at: usize,
        prefix: usize,
        keys: Option<Vec<Vec<u8>>>,
    },
    Done,
}

/// The purge of a set of erased domains, step by step.
#[derive(Debug, Clone)]
pub struct Purge {
    files: BTreeSet<u64>,
    roots: Vec<u64>,
    /// The epochs at the start. A newer one never gets rows of a file that is purged.
    epochs: Vec<u64>,
    stage: Stage,
}

/// What one step may still do.
struct Budget {
    rows: usize,
    bytes: usize,
}

impl Budget {
    const fn spent(&self) -> bool {
        self.rows == 0 || self.bytes == 0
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
    /// # Errors
    ///
    /// Engine errors and those of `is_erased`; [`nerofs_core::ErrorKind::Corrupt`] for a malformed row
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
        for_each_inode_row(r, |ino, raw| {
            if is_erased(ino, raw)? {
                erased.insert(ino);
            }
            Ok(())
        })?;
        let (roots, mut files): (BTreeSet<u64>, BTreeSet<u64>) =
            erased.into_iter().partition(|ino| roots.contains(ino));
        if !files.is_empty() {
            for_each_inode_row(r, |ino, raw| {
                if files.contains(&ino) && !is_erased(ino, raw)? {
                    return Err(corrupt("a file belongs to two erase domains"));
                }
                Ok(())
            })?;
        }
        let deleting = |e: &SnapshotEpoch| e.state == SnapshotState::Deleting;
        if with_strays || set.epochs().iter().any(deleting) {
            files.extend(stray_inodes(r)?);
        }
        Ok(Self {
            files,
            roots: roots.into_iter().collect(),
            epochs: set.epochs().iter().map(|e| e.id).collect(),
            stage: Stage::Preserved {
                at: 0,
                prefix: 0,
                after: None,
            },
        })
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

    /// Deletes rows, up to `limit`, and returns whether everything is gone. All manifest rows of one
    /// file go in one step. `set` must be the snapshots stored in `w`. Call it again only after `w` was
    /// committed; after a failure start over with [`Self::find`].
    ///
    /// # Errors
    ///
    /// Engine errors and those of `is_erased`; [`nerofs_core::ErrorKind::Corrupt`] for a malformed row.
    pub fn step<W: WriteTxn>(
        &mut self,
        w: &mut W,
        set: &SnapshotSet,
        limit: StepLimit,
        mut is_erased: impl FnMut(u64, &[u8]) -> Result<bool>,
    ) -> Result<bool> {
        let mut budget = Budget {
            rows: limit.rows.max(1),
            bytes: limit.bytes.max(1),
        };
        let prefixes: Vec<u8> = inode_row_last().collect();
        while !budget.spent() {
            self.stage = match std::mem::replace(&mut self.stage, Stage::Done) {
                Stage::Preserved { at, prefix, after } => match self.epochs.get(at) {
                    Some(_) if self.files.is_empty() => Stage::Root {
                        at: 0,
                        prefix: 0,
                        keys: None,
                    },
                    None => Stage::Live {
                        prefix: 0,
                        after: None,
                    },
                    Some(epoch) => match prefixes.get(prefix) {
                        None => Stage::Preserved {
                            at: at + 1,
                            prefix: 0,
                            after: None,
                        },
                        Some(p) => {
                            match purge_preserved(w, &self.files, *epoch, *p, after, &mut budget)? {
                                Some(last) => Stage::Preserved {
                                    at,
                                    prefix,
                                    after: Some(last),
                                },
                                None => Stage::Preserved {
                                    at,
                                    prefix: prefix + 1,
                                    after: None,
                                },
                            }
                        }
                    },
                },
                Stage::Live { prefix, after } => match prefixes.get(prefix) {
                    None => Stage::Root {
                        at: 0,
                        prefix: 0,
                        keys: None,
                    },
                    Some(p) => {
                        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
                        match self.files.range((from, Bound::Unbounded)).next() {
                            Some(ino) => {
                                let done = delete_rows(w, *p, *ino, &mut budget)?;
                                let after = if done { Some(*ino) } else { after };
                                Stage::Live { prefix, after }
                            }
                            None => Stage::Live {
                                prefix: prefix + 1,
                                after: None,
                            },
                        }
                    }
                },
                Stage::Root { at, prefix, keys } => {
                    match (self.roots.get(at), prefixes.get(prefix)) {
                        (None, _) => return Ok(true),
                        (Some(_), None) => Stage::Root {
                            at: at + 1,
                            prefix: 0,
                            keys: None,
                        },
                        (Some(ino), Some(p)) => {
                            let mut keys = match keys {
                                Some(keys) => keys,
                                None => keys_of(w, set, *p, *ino)?,
                            };
                            let views = Views::of(set, *ino);
                            let erased = views.erased(w, &mut is_erased)?;
                            while let Some(key) = keys.pop() {
                                views.purge_key(w, &key, &erased, &mut budget)?;
                                if budget.spent() {
                                    break;
                                }
                            }
                            if keys.is_empty() {
                                Stage::Root {
                                    at,
                                    prefix: prefix + 1,
                                    keys: None,
                                }
                            } else {
                                Stage::Root {
                                    at,
                                    prefix,
                                    keys: Some(keys),
                                }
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

/// Deletes the rows of `files` under `prefix` in `epoch`, from after key `after` on. Returns where to
/// go on, `None` at the end.
fn purge_preserved<W: WriteTxn>(
    w: &mut W,
    files: &BTreeSet<u64>,
    epoch: u64,
    prefix: u8,
    after: Option<Vec<u8>>,
    budget: &mut Budget,
) -> Result<Option<Vec<u8>>> {
    let (start, end) = preserved_range(epoch, prefix);
    let mut from = after.map_or(start, Bound::Excluded);
    let mut last_file = None;
    let mut last_key = None;
    loop {
        let rows = w.range(as_slice(&from), as_slice(&end), page_rows(prefix))?;
        if rows.is_empty() {
            return Ok(None);
        }
        for (key, raw) in rows {
            let ino = inode_of(parse_preserved_key(&key)?.1)?;
            // Between two files only: the pieces of a manifest go together.
            if budget.spent() && (prefix != PREFIX_MANIFEST || last_file != Some(ino)) {
                return Ok(last_key);
            }
            if files.contains(&ino) {
                w.delete(&key)?;
                budget.take(raw.len());
            }
            last_file = Some(ino);
            last_key = Some(key.clone());
            from = Bound::Excluded(key);
        }
    }
}

/// Deletes the live rows of `ino` under `prefix`. `false` if some are left.
fn delete_rows<W: WriteTxn>(w: &mut W, prefix: u8, ino: u64, budget: &mut Budget) -> Result<bool> {
    let (start, end) = rows_of(prefix, ino);
    loop {
        let rows = w.range(as_slice(&start), as_slice(&end), page_rows(prefix))?;
        if rows.is_empty() {
            return Ok(true);
        }
        for (key, value) in rows {
            if budget.spent() && prefix != PREFIX_MANIFEST {
                return Ok(false);
            }
            w.delete(&key)?;
            budget.take(value.len());
        }
    }
}

/// Every key of `ino` under `prefix`, live or in any epoch.
fn keys_of<R: ReadTxn>(r: &R, set: &SnapshotSet, prefix: u8, ino: u64) -> Result<Vec<Vec<u8>>> {
    let mut keys = BTreeSet::new();
    let ranges = set
        .epochs()
        .iter()
        .map(|e| (true, preserved_rows_of(e.id, prefix, ino)));
    for (preserved, (mut from, end)) in ranges.chain([(false, rows_of(prefix, ino))]) {
        loop {
            let rows = r.range(as_slice(&from), as_slice(&end), page_rows(prefix))?;
            for (key, _) in &rows {
                keys.insert(if preserved {
                    parse_preserved_key(key)?.1.to_vec()
                } else {
                    key.clone()
                });
            }
            let Some((last, _)) = rows.into_iter().next_back() else {
                break;
            };
            from = Bound::Excluded(last);
        }
    }
    Ok(keys.into_iter().collect())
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
    fn erased<R: ReadTxn>(
        &self,
        r: &R,
        is_erased: &mut impl FnMut(u64, &[u8]) -> Result<bool>,
    ) -> Result<Vec<bool>> {
        let ino = InodeId::new(self.ino).ok_or_else(|| corrupt("inode id 0"))?;
        let (rows, live) = self.rows(r, &inode_key(ino))?;
        let mut check = |value: &Option<Vec<u8>>| match value {
            Some(raw) => is_erased(self.ino, raw),
            None => Ok(false),
        };
        let mut seen = check(&live)?;
        let mut erased = vec![seen];
        for row in rows.iter().rev() {
            if let Some(value) = row {
                seen = check(value)?;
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
