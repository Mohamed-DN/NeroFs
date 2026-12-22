// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Encoded file manifests in the rows `M ‖ ino ‖ offset`: one row, or for a very long manifest several
//! pieces of [`MAX_PROTECTED_VALUE`] bytes and a rest, each at its offset in the encoded bytes.
//!
//! A checkpoint writes all pieces of a file, but the rows that a snapshot preserved may be fewer: a
//! restore leaves pieces alone that are already right. So a piece among them stands for the whole
//! manifest only if it is the first one and shorter than a full piece; otherwise the manifest is read
//! as that snapshot shows it.

use std::borrow::Cow;
use std::ops::Bound;

use nerofs_core::id::InodeId;
use nerofs_core::{Error, ErrorKind, Result};

use crate::cow::{MAX_PROTECTED_VALUE, SnapRead, SnapshotSet, for_each_preserved_or_damaged};
use crate::engine::{Entry, ReadTxn};
use crate::schema::{PREFIX_MANIFEST, manifest_range, parse_manifest_key};

/// Rows fetched at once; a piece may have 16 MiB.
const FETCH_ROWS: usize = 4;

/// Puts the pieces of each manifest, in key order, together again. A missing last piece is found
/// when the manifest is opened or decoded.
///
/// # Errors
///
/// `Corrupt` for a bad key or a missing piece before another one.
pub fn join_manifests(rows: Vec<Entry>) -> Result<Vec<(InodeId, Vec<u8>)>> {
    let mut out: Vec<(InodeId, Vec<u8>)> = Vec::with_capacity(rows.len());
    for (key, value) in rows {
        let (ino, at) = parse_manifest_key(&key)?;
        match out.last_mut() {
            _ if at == 0 => out.push((ino, value)),
            Some((last, bytes)) if *last == ino && bytes.len() as u64 == at => bytes.extend(value),
            _ => {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    format!("a piece of the manifest of file {ino} is missing before offset {at}"),
                ));
            }
        }
    }
    Ok(out)
}

/// The encoded manifest of `ino` in `r`, `None` if it has none.
///
/// # Errors
///
/// Engine errors, and those of [`join_manifests`].
pub fn read_manifest<R: ReadTxn>(r: &R, ino: InodeId) -> Result<Option<Vec<u8>>> {
    let (start, end) = manifest_range(ino);
    let rows = r.range(
        start.as_ref().map(Vec::as_slice),
        end.as_ref().map(Vec::as_slice),
        usize::MAX,
    )?;
    Ok(join_manifests(rows)?.pop().map(|(_, bytes)| bytes))
}

/// Calls `f` with every file in `r` that has a manifest, in ascending order, and its encoded manifest.
///
/// # Errors
///
/// Engine errors, those of [`join_manifests`] and of `f`.
pub fn for_each_manifest<R, F>(r: &R, mut f: F) -> Result<()>
where
    R: ReadTxn,
    F: FnMut(InodeId, &[u8]) -> Result<()>,
{
    let end = [PREFIX_MANIFEST + 1];
    let mut from = Bound::Included(vec![PREFIX_MANIFEST]);
    let mut open: Vec<Entry> = Vec::new();
    loop {
        let rows = r.range(
            from.as_ref().map(Vec::as_slice),
            Bound::Excluded(&end[..]),
            FETCH_ROWS,
        )?;
        let last = rows.last().map(|(key, _)| key.clone());
        for (key, value) in rows {
            // A first piece ends the manifest before it.
            if parse_manifest_key(&key)?.1 == 0 {
                for (ino, bytes) in join_manifests(std::mem::take(&mut open))? {
                    f(ino, &bytes)?;
                }
            }
            open.push((key, value));
        }
        let Some(last) = last else {
            for (ino, bytes) in join_manifests(open)? {
                f(ino, &bytes)?;
            }
            return Ok(());
        };
        from = Bound::Excluded(last);
    }
}

/// Calls `f` once for each snapshot and file with preserved manifest rows, with the id of the snapshot
/// and the encoded manifest the file had then (`None`: it had none). It walks the rows themselves, so
/// it also covers snapshots being deleted. `set` must be the snapshots stored in `r`.
///
/// What cannot be read of a manifest is handed to `f` as the error, so that `f` can go on to the rows
/// after it.
///
/// # Errors
///
/// Engine errors, [`ErrorKind::Corrupt`] for a malformed key of a preserved row, and the errors of `f`.
pub fn for_each_preserved_manifest<R, F>(r: &R, set: &SnapshotSet, mut f: F) -> Result<()>
where
    R: ReadTxn,
    F: FnMut(u64, Result<(InodeId, Option<Cow<'_, [u8]>>)>) -> Result<()>,
{
    let mut done = None;
    for_each_preserved_or_damaged(r, PREFIX_MANIFEST, |epoch, key, value| {
        let (ino, offset) = match parse_manifest_key(key) {
            Ok(parsed) => parsed,
            Err(e) => return f(epoch, Err(e)),
        };
        if done.replace((epoch, ino)) == Some((epoch, ino)) {
            return Ok(());
        }
        let whole = |v: &Option<&[u8]>| v.is_none_or(|v| v.len() < MAX_PROTECTED_VALUE);
        match value {
            Ok(value) if offset == 0 && whole(&value) => {
                f(epoch, Ok((ino, value.map(Cow::Borrowed))))
            }
            Ok(_) => {
                let then = SnapRead::at(r, set, epoch).and_then(|view| read_manifest(&view, ino));
                match then {
                    Err(e) if e.kind() != ErrorKind::Corrupt => Err(e),
                    then => f(epoch, then.map(|bytes| (ino, bytes.map(Cow::Owned)))),
                }
            }
            Err(e) => f(epoch, Err(e)),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cow::{CowTxn, SnapshotEpoch, StepLimit};
    use crate::engine::{MetadataEngine, WriteTxn};
    use crate::mem::MemEngine;
    use crate::schema::manifest_key;
    use crate::snapshot::{SnapshotState, preserved_key};

    const FULL: usize = MAX_PROTECTED_VALUE;

    fn ino(n: u64) -> InodeId {
        InodeId::new(n).unwrap()
    }

    fn epoch(id: u64, state: SnapshotState) -> SnapshotEpoch {
        SnapshotEpoch {
            id,
            alloc_next: 100,
            state,
        }
    }

    fn set(epochs: &[(u64, SnapshotState)]) -> SnapshotSet {
        SnapshotSet::new(epochs.iter().map(|&(id, s)| epoch(id, s)).collect()).unwrap()
    }

    fn put<W: WriteTxn>(w: &mut CowTxn<W>, file: u64, at: usize, piece: &[u8]) {
        w.put(&manifest_key(ino(file), at as u64), piece).unwrap();
    }

    /// First byte and length of each piece, by snapshot and file.
    type Seen = Vec<(u64, u64, Option<(u8, u8, usize)>)>;

    fn preserved<R: ReadTxn>(r: &R, set: &SnapshotSet) -> Seen {
        let mut seen = Vec::new();
        for_each_preserved_manifest(r, set, |epoch, manifest| {
            let (ino, bytes) = manifest?;
            let ends = |b: Cow<'_, [u8]>| (b[0], *b.last().unwrap(), b.len());
            seen.push((epoch, ino.get(), bytes.map(ends)));
            Ok(())
        })
        .unwrap();
        seen
    }

    /// Whatever pieces a snapshot preserved, and wherever cleanup put them, each manifest is the whole
    /// one of that time, and it moves to an older snapshot in one step or not at all.
    #[test]
    fn preserved_pieces_give_whole_manifests() {
        use SnapshotState::{Deleting, Live};
        let engine = MemEngine::new();
        let mut w = CowTxn::new(engine.write().unwrap(), SnapshotSet::default());
        let piece = |b: u8| vec![b; FULL];
        put(&mut w, 5, 0, &piece(b'A'));
        put(&mut w, 5, FULL, b"b");
        put(&mut w, 6, 0, b"six");

        // Only the rest changes, as when a restore leaves an equal piece alone.
        w.set_snapshots(set(&[(1, Live)]));
        put(&mut w, 5, FULL, b"cc");
        put(&mut w, 7, 0, b"new");
        let one = set(&[(1, Live)]);
        let first = (1, 5, Some((b'A', b'b', FULL + 1)));
        assert_eq!(preserved(&w, &one), [first, (1, 7, None)]);

        // Then all of it, and the manifest gets shorter.
        let two = set(&[(1, Live), (2, Live)]);
        w.set_snapshots(two.clone());
        put(&mut w, 5, 0, b"short");
        w.delete(&manifest_key(ino(5), FULL as u64)).unwrap();
        let second = (2, 5, Some((b'A', b'c', FULL + 2)));
        assert_eq!(preserved(&w, &two), [first, (1, 7, None), second]);

        // It grows to two pieces, which a third snapshot keeps.
        put(&mut w, 5, 0, &piece(b'D'));
        put(&mut w, 5, FULL, b"e");
        let three = set(&[(1, Live), (2, Live), (3, Live)]);
        w.set_snapshots(three.clone());
        put(&mut w, 5, 0, &piece(b'F'));
        put(&mut w, 5, FULL, b"g");
        put(&mut w, 6, 0, b"6");
        let third = (3, 5, Some((b'D', b'e', FULL + 1)));
        let six = |id| (id, 6, Some((b's', b'x', 3)));
        assert_eq!(
            preserved(&w, &three),
            [first, (1, 7, None), second, third, six(3)]
        );

        // Snapshot 1 lacks the first piece only, so that one moves and the rest is dropped; without room
        // both stay.
        let deleted = set(&[(1, Live), (2, Deleting), (3, Live)]);
        w.set_snapshots(deleted.clone());
        let limit = |largest_move| StepLimit {
            rows: 1,
            bytes: usize::MAX,
            largest_move,
        };
        let step = w.cleanup(2, limit(FULL)).unwrap();
        assert_eq!((step.moved, step.dropped, step.too_large), (0, 0, 2));
        assert_eq!(preserved(&w, &deleted)[2], second);
        let step = w.cleanup(2, limit(FULL + 1)).unwrap();
        assert_eq!((step.moved, step.dropped, step.too_large), (1, 1, 0));
        assert!(step.finished);

        let left = set(&[(1, Live), (3, Live)]);
        assert_eq!(preserved(&w, &left), [first, (1, 7, None), third, six(3)]);
        for (id, want) in [(1, first), (3, third)] {
            let view = SnapRead::new(&w, &left, id).unwrap();
            let bytes = read_manifest(&view, ino(5)).unwrap().unwrap();
            let ends = (bytes[0], *bytes.last().unwrap(), bytes.len());
            assert_eq!(Some(ends), want.2);
            let mut files = Vec::new();
            for_each_manifest(&view, |ino, bytes| {
                files.push((ino.get(), bytes.len()));
                Ok(())
            })
            .unwrap();
            let seven = (id == 3).then_some((7, 3));
            let want = [(5, FULL + 1), (6, 3)].into_iter().chain(seven);
            assert_eq!(files, want.collect::<Vec<_>>());
        }

        // Both pieces move in one step, although it was asked for one row.
        let last = set(&[(1, Live), (3, Deleting)]);
        let mut w = CowTxn::new(w, last);
        w.delete(&preserved_key(1, &manifest_key(ino(5), 0)))
            .unwrap();
        w.delete(&preserved_key(1, &manifest_key(ino(5), FULL as u64)))
            .unwrap();
        let step = w.cleanup(3, limit(FULL + 100)).unwrap();
        assert_eq!((step.moved, step.dropped, step.too_large), (2, 0, 0));
    }

    /// One that cannot be read is reported, and those after it still come.
    #[test]
    fn a_damaged_manifest_does_not_hide_the_others() {
        let engine = MemEngine::new();
        let mut w = CowTxn::new(engine.write().unwrap(), SnapshotSet::default());
        let live = set(&[(1, SnapshotState::Live)]);
        for file in [5, 6] {
            put(&mut w, file, 0, &vec![1; FULL]);
            put(&mut w, file, FULL, b"rest");
        }
        w.set_snapshots(live.clone());
        for file in [5, 6] {
            put(&mut w, file, 0, b"");
            w.delete(&manifest_key(ino(file), FULL as u64)).unwrap();
        }
        w.delete(&preserved_key(1, &manifest_key(ino(5), 0)))
            .unwrap();
        let mut seen = Vec::new();
        for_each_preserved_manifest(&w, &live, |_, manifest| {
            seen.push(manifest.map(|(ino, _)| ino).map_err(|e| e.kind()));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, [Err(ErrorKind::Corrupt), Ok(ino(6))]);
    }
}
