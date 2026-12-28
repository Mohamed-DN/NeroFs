// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Encoded file manifests in the rows `M ‖ ino ‖ offset`: one row, or for a long manifest several
//! pieces of [`MANIFEST_PIECE`] bytes and a rest, each at its offset in the encoded bytes. Pieces used to
//! have [`MAX_PROTECTED_VALUE`] bytes, and those of a file stay so until its manifest changes.
//!
//! A checkpoint and a restore write all pieces of a file, changed or not. So the rows that a snapshot
//! preserved of a manifest are all of it, and can be put together without any other row. The one exception:
//! while a newer snapshot that is being deleted still holds the manifest, an older one may have markers
//! for pieces added since, and nothing else. Cleanup hands it the rest.

use std::ops::Bound;

use nerofs_core::id::InodeId;
use nerofs_core::{Error, ErrorKind, Result};

use crate::cow::{MAX_PROTECTED_VALUE, for_each_preserved_or_damaged};
use crate::engine::{Entry, ReadTxn};
use crate::schema::{PREFIX_MANIFEST, manifest_range, parse_manifest_key};

/// Bytes of a manifest in one row. The metadata engine stores a large row in one run of pages whose
/// length is a power of two: [`MANIFEST_RUN`] for this and what else is in the page.
pub const MANIFEST_PIECE: usize = MANIFEST_RUN - 2 * 4096;
/// See [`MANIFEST_PIECE`].
pub const MANIFEST_RUN: usize = 1 << 20;

/// Whether a first row of `len` bytes may be a piece with others after it.
pub(crate) const fn is_full_piece(len: usize) -> bool {
    len == MANIFEST_PIECE || len == MAX_PROTECTED_VALUE
}

/// Rows fetched at once; a piece may have 16 MiB.
const FETCH_ROWS: usize = 4;

fn missing_piece(ino: InodeId, at: u64) -> Error {
    Error::new(
        ErrorKind::Corrupt,
        format!("a piece of the manifest of file {ino} is missing before offset {at}"),
    )
}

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
                return Err(missing_piece(ino, at));
            }
        }
    }
    Ok(out)
}

/// As [`join_manifests`], but what follows a missing piece is left out: that manifest then fails to
/// decode, and only its own file is affected.
///
/// # Errors
///
/// `Corrupt` for a bad key.
pub fn join_readable_pieces(rows: Vec<Entry>) -> Result<Vec<(InodeId, Vec<u8>)>> {
    let mut out: Vec<(InodeId, Vec<u8>)> = Vec::with_capacity(rows.len());
    for (key, value) in rows {
        let (ino, at) = parse_manifest_key(&key)?;
        if out.last().is_none_or(|(last, _)| *last != ino) {
            out.push((ino, Vec::new()));
        }
        if let Some((_, bytes)) = out.last_mut()
            && bytes.len() as u64 == at
        {
            bytes.extend(value);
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
pub fn for_each_manifest<R, F>(r: &R, f: F) -> Result<()>
where
    R: ReadTxn,
    F: FnMut(InodeId, &[u8]) -> Result<()>,
{
    for_each_joined(r, join_manifests, f)
}

/// As [`for_each_manifest`], but a manifest without one of its pieces is handed over cut off, as by
/// [`join_readable_pieces`], and does not decode.
///
/// # Errors
///
/// Engine errors, those of [`join_readable_pieces`] and of `f`.
pub fn for_each_readable_manifest<R, F>(r: &R, f: F) -> Result<()>
where
    R: ReadTxn,
    F: FnMut(InodeId, &[u8]) -> Result<()>,
{
    for_each_joined(r, join_readable_pieces, f)
}

/// Puts the pieces of manifests together.
type Join = fn(Vec<Entry>) -> Result<Vec<(InodeId, Vec<u8>)>>;

fn for_each_joined<R, F>(r: &R, join: Join, mut f: F) -> Result<()>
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
                for (ino, bytes) in join(std::mem::take(&mut open))? {
                    f(ino, &bytes)?;
                }
            }
            open.push((key, value));
        }
        let Some(last) = last else {
            for (ino, bytes) in join(open)? {
                f(ino, &bytes)?;
            }
            return Ok(());
        };
        from = Bound::Excluded(last);
    }
}

/// What the preserved rows of one manifest gave so far.
enum Pieces {
    /// Full pieces from the start on, so more may follow.
    Open(Vec<u8>),
    /// Handed over, whole.
    Done,
    /// Handed over as an error.
    Damaged,
}

/// Calls `f` once for each snapshot and file with preserved manifest rows, with the id of the snapshot
/// and the encoded manifest the file had then (`None`: it had none). It walks the rows themselves, so
/// it also covers snapshots being deleted.
///
/// What cannot be read of a manifest is handed to `f` as the error, so that `f` can go on to the rows
/// after it. The file is `None` if not even the key of the row can be read.
///
/// # Errors
///
/// Engine errors, [`ErrorKind::Corrupt`] for a malformed key of a preserved row, and the errors of `f`.
pub fn for_each_preserved_manifest<R, F>(r: &R, mut f: F) -> Result<()>
where
    R: ReadTxn,
    F: FnMut(u64, Option<InodeId>, Result<Option<&[u8]>>) -> Result<()>,
{
    let mut current: Option<(u64, InodeId, Pieces)> = None;
    for_each_preserved_or_damaged(r, PREFIX_MANIFEST, |epoch, key, value| {
        let (ino, offset) = match parse_manifest_key(key) {
            Ok(parsed) => parsed,
            Err(e) => return f(epoch, None, Err(e)),
        };
        let pieces = match current.take() {
            Some((e, i, pieces)) if (e, i) == (epoch, ino) => Some(pieces),
            other => {
                if let Some((epoch, ino, Pieces::Open(bytes))) = other {
                    f(epoch, Some(ino), Ok(Some(&bytes)))?;
                }
                None
            }
        };
        let next = match (pieces, value) {
            (Some(Pieces::Damaged), _) => Pieces::Damaged,
            (_, Err(e)) => {
                f(epoch, Some(ino), Err(e))?;
                Pieces::Damaged
            }
            (None, Ok(Some(piece))) if offset == 0 && is_full_piece(piece.len()) => {
                Pieces::Open(piece.to_vec())
            }
            (None, Ok(manifest)) if offset == 0 => {
                f(epoch, Some(ino), Ok(manifest))?;
                Pieces::Done
            }
            (Some(Pieces::Open(mut bytes)), Ok(Some(piece))) if bytes.len() as u64 == offset => {
                bytes.extend_from_slice(piece);
                Pieces::Open(bytes)
            }
            // A piece added since. The manifest itself is still with a newer snapshot.
            (None, Ok(None)) => return Ok(()),
            // The manifest had no such piece then.
            (Some(pieces), Ok(None)) => pieces,
            _ => {
                f(epoch, Some(ino), Err(missing_piece(ino, offset)))?;
                Pieces::Damaged
            }
        };
        current = Some((epoch, ino, next));
        Ok(())
    })?;
    if let Some((epoch, ino, Pieces::Open(bytes))) = current {
        f(epoch, Some(ino), Ok(Some(&bytes)))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cow::{
        CowTxn, RestoreCursor, SnapRead, SnapshotEpoch, SnapshotSet, StepLimit, restore_step,
    };
    use crate::engine::{MetadataEngine, WriteTxn};
    use crate::mem::MemEngine;
    use crate::schema::manifest_key;
    use crate::snapshot::{SnapshotState, preserved_key};

    const FULL: usize = MANIFEST_PIECE;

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

    fn preserved<R: ReadTxn>(r: &R) -> Seen {
        let mut seen = Vec::new();
        for_each_preserved_manifest(r, |epoch, ino, manifest| {
            let (ino, bytes) = (ino.unwrap(), manifest?);
            let ends = |b: &[u8]| (b[0], *b.last().unwrap(), b.len());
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

        // Only the rest changes, but all pieces are written.
        w.set_snapshots(set(&[(1, Live)]));
        put(&mut w, 5, 0, &piece(b'A'));
        put(&mut w, 5, FULL, b"cc");
        put(&mut w, 7, 0, b"new");
        let first = (1, 5, Some((b'A', b'b', FULL + 1)));
        assert_eq!(preserved(&w), [first, (1, 7, None)]);

        // Then all of it, and the manifest gets shorter.
        let two = set(&[(1, Live), (2, Live)]);
        w.set_snapshots(two);
        put(&mut w, 5, 0, b"short");
        w.delete(&manifest_key(ino(5), FULL as u64)).unwrap();
        let second = (2, 5, Some((b'A', b'c', FULL + 2)));
        assert_eq!(preserved(&w), [first, (1, 7, None), second]);

        // It grows to two pieces, which a third snapshot keeps.
        put(&mut w, 5, 0, &piece(b'D'));
        put(&mut w, 5, FULL, b"e");
        let three = set(&[(1, Live), (2, Live), (3, Live)]);
        w.set_snapshots(three);
        put(&mut w, 5, 0, &piece(b'F'));
        put(&mut w, 5, FULL, b"g");
        put(&mut w, 6, 0, b"6");
        let third = (3, 5, Some((b'D', b'e', FULL + 1)));
        let six = |id| (id, 6, Some((b's', b'x', 3)));
        assert_eq!(preserved(&w), [first, (1, 7, None), second, third, six(3)]);

        // Snapshot 1 has its own rows of the file, so those of snapshot 2 go, both in one step.
        w.set_snapshots(set(&[(1, Live), (2, Deleting), (3, Live)]));
        let limit = |largest_move| StepLimit {
            rows: 1,
            bytes: usize::MAX,
            largest_move,
        };
        let step = w.cleanup(2, limit(0)).unwrap();
        assert_eq!((step.moved, step.dropped, step.too_large), (0, 2, 0));

        let left = set(&[(1, Live), (3, Live)]);
        assert_eq!(preserved(&w), [first, (1, 7, None), third, six(3)]);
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

        // Both pieces move in one step, although it was asked for one row, or none does.
        let last = set(&[(1, Live), (3, Deleting)]);
        let mut w = CowTxn::new(w, last);
        w.delete(&preserved_key(1, &manifest_key(ino(5), 0)))
            .unwrap();
        w.delete(&preserved_key(1, &manifest_key(ino(5), FULL as u64)))
            .unwrap();
        let step = w.cleanup(3, limit(FULL)).unwrap();
        // Only the one of file 6 fits.
        assert_eq!((step.moved, step.dropped, step.too_large), (1, 0, 2));
        let step = w.cleanup(3, limit(FULL + 100)).unwrap();
        assert_eq!((step.moved, step.dropped, step.too_large), (2, 0, 0));
    }

    /// A restore writes all pieces, equal ones too, so that a newer snapshot keeps the whole manifest;
    /// stopped anywhere and started again, it ends the same.
    #[test]
    fn a_restore_preserves_whole_manifests() {
        use SnapshotState::Live;
        for stop_after in 0..12 {
            let engine = MemEngine::new();
            let mut w = CowTxn::new(engine.write().unwrap(), SnapshotSet::default());
            put(&mut w, 5, 0, &vec![1; FULL]);
            put(&mut w, 5, FULL, b"b");
            put(&mut w, 6, 0, b"six");
            w.set_snapshots(set(&[(1, Live)]));
            // Longer, so that a piece has to go.
            put(&mut w, 5, 0, &vec![1; FULL]);
            put(&mut w, 5, FULL, &vec![2; FULL]);
            put(&mut w, 5, 2 * FULL, b"c");
            put(&mut w, 6, 0, b"6");
            w.set_snapshots(set(&[(1, Live), (2, Live)]));
            let mut cursor = RestoreCursor::default();
            for step in 0.. {
                if step == stop_after {
                    cursor = RestoreCursor::default();
                }
                if cursor == RestoreCursor::Done {
                    break;
                }
                cursor = restore_step(&mut w, 1, &cursor, 1).unwrap();
            }
            let mut seen = Vec::new();
            for_each_preserved_manifest(&w, |epoch, ino, manifest| {
                let (ino, bytes) = (ino.unwrap(), manifest?);
                seen.push((
                    epoch,
                    ino.get(),
                    bytes.map(|b| (*b.last().unwrap(), b.len())),
                ));
                Ok(())
            })
            .unwrap();
            let want = [
                (1, 5, Some((b'b', FULL + 1))),
                (1, 6, Some((b'x', 3))),
                (2, 5, Some((b'c', 2 * FULL + 1))),
                (2, 6, Some((b'6', 1))),
            ];
            assert_eq!(seen, want, "stopped after {stop_after}");
            let bytes = read_manifest(&w, ino(5)).unwrap().unwrap();
            assert_eq!((bytes[FULL], bytes.len()), (b'b', FULL + 1));
        }
    }

    /// A manifest that grows while a deleted snapshot still holds the old one is no damage: it comes once,
    /// from that snapshot, until cleanup moves it.
    #[test]
    fn a_manifest_that_grows_before_a_cleanup_is_whole() {
        use SnapshotState::{Deleting, Live};
        let engine = MemEngine::new();
        let mut w = CowTxn::new(engine.write().unwrap(), SnapshotSet::default());
        put(&mut w, 5, 0, b"old");
        w.set_snapshots(set(&[(1, Live), (2, Live)]));
        put(&mut w, 5, 0, b"newer");
        w.set_snapshots(set(&[(1, Live), (2, Deleting)]));
        put(&mut w, 5, 0, &vec![1; FULL]);
        put(&mut w, 5, FULL, b"rest");
        let old = |id| [(id, 5, Some((b'o', b'd', 3)))];
        assert!(
            w.get(&preserved_key(1, &manifest_key(ino(5), FULL as u64)))
                .unwrap()
                .is_some()
        );
        assert_eq!(preserved(&w), old(2));
        assert!(w.cleanup(2, 9).unwrap().finished);
        assert_eq!(preserved(&w), old(1));
    }

    /// The snapshot has pieces of the old size, and the manifest is written anew in smaller ones.
    #[test]
    fn a_change_of_the_piece_size_keeps_manifests_whole() {
        use SnapshotState::Live;
        const OLD: usize = MAX_PROTECTED_VALUE;
        let bytes = |b: u8| vec![b; OLD + 3];
        let write = |w: &mut CowTxn<_>, all: &[u8], size: usize| {
            for (n, piece) in all.chunks(size).enumerate() {
                put(w, 5, n * size, piece);
            }
        };
        let engine = MemEngine::new();
        let mut w = CowTxn::new(engine.write().unwrap(), SnapshotSet::default());
        write(&mut w, &bytes(1), OLD);
        w.set_snapshots(set(&[(1, Live)]));
        write(&mut w, &bytes(2), FULL);
        w.delete(&manifest_key(ino(5), OLD as u64)).unwrap();
        let old = (1, 5, Some((1, 1, OLD + 3)));
        assert_eq!(preserved(&w), [old]);
        assert_eq!(read_manifest(&w, ino(5)).unwrap(), Some(bytes(2)));

        // Back, while a newer snapshot keeps the small pieces.
        w.set_snapshots(set(&[(1, Live), (2, Live)]));
        let mut cursor = RestoreCursor::default();
        while cursor != RestoreCursor::Done {
            cursor = restore_step(&mut w, 1, &cursor, 1).unwrap();
        }
        assert_eq!(preserved(&w), [old, (2, 5, Some((2, 2, OLD + 3)))]);
        assert_eq!(read_manifest(&w, ino(5)).unwrap(), Some(bytes(1)));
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
        w.set_snapshots(live);
        for file in [5, 6] {
            put(&mut w, file, 0, b"");
            w.delete(&manifest_key(ino(file), FULL as u64)).unwrap();
        }
        w.delete(&preserved_key(1, &manifest_key(ino(5), 0)))
            .unwrap();
        let mut seen = Vec::new();
        for_each_preserved_manifest(&w, |_, ino, manifest| {
            seen.push(manifest.map(|_| ino.unwrap()).map_err(|e| e.kind()));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, [Err(ErrorKind::Corrupt), Ok(ino(6))]);
    }
}
