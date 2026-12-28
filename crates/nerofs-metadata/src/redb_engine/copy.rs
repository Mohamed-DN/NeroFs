// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! A copy of the metadata file of a running engine, for an image of its dataset
//! (`plan/phase-3/WP-3-LIVE-BACKUP.md` §2).
//!
//! The file itself cannot be copied while it is written, so the rows of one read transaction go into a
//! new one. The applied LSN is stored last: a copy that did not come to its end does not say that it has
//! any change.

use std::io;
use std::ops::Bound;
use std::path::Path;
use std::sync::Arc;

use nerofs_core::{Error, ErrorKind, Result};
use redb::{Durability, ReadableTable};

use super::{
    FILE_NAME, Header, KV, META, ROLLED_BACK_KEY, RedbBackend, RedbOptions, RedbSnap, map,
    open_backend, sync_dir,
};
use crate::engine::Entry;

/// One transaction of the copy takes rows until it has this many bytes. Each is synced, so that the
/// journal beside it never waits for all of the copy at once.
const BATCH_BYTES: usize = 8 << 20;
/// What a row counts beside its bytes.
const ROW_BYTES: usize = 128;
/// The rows come in order, so the new file needs little of its cache.
const CACHE_BYTES: usize = 32 << 20;

/// A row of the table `meta`.
type MetaRow = (String, Vec<u8>);

/// Below this a file system counts as full: redb asks for more than one page at a time.
#[cfg(target_os = "linux")]
const FULL_BELOW: u64 = 64 << 10;

/// An error of the new file in `dir`. A full disk is told apart, because it ends only the copy. redb does
/// not always say so: it goes on with "an earlier error", or panics.
fn of_new_file(dir: &Path, e: Error) -> Error {
    if matches!(e.kind(), ErrorKind::NoSpace | ErrorKind::AlreadyExists)
        || !(e.is_disk_full() || is_full(dir))
    {
        return e;
    }
    let text = format!("no room for the copy of the metadata: {}", e.message());
    Error::new(ErrorKind::NoSpace, text).with_source(e)
}

#[cfg(target_os = "linux")]
fn is_full(dir: &Path) -> bool {
    rustix::fs::statvfs(dir).is_ok_and(|fs| fs.f_bavail.saturating_mul(fs.f_frsize) < FULL_BELOW)
}

#[cfg(not(target_os = "linux"))]
fn is_full(_: &Path) -> bool {
    false
}

impl RedbSnap {
    /// The rows after `after`, about [`BATCH_BYTES`] of them; none at the end.
    fn batch(&self, after: Option<&[u8]>) -> Result<Vec<Entry>> {
        let start = after.map_or(Bound::Unbounded, Bound::Excluded);
        self.with(|t| {
            let (mut rows, mut bytes) = (Vec::new(), 0);
            for item in
                t.kv.range((start, Bound::<&[u8]>::Unbounded))
                    .map_err(map)?
            {
                let (k, v) = item.map_err(map)?;
                let (k, v) = (k.value().to_vec(), v.value().to_vec());
                bytes += k.len() + v.len() + ROW_BYTES;
                rows.push((k, v));
                if bytes >= BATCH_BYTES {
                    break;
                }
            }
            Ok(rows)
        })
    }

    /// The table `meta`, except for a rollback of the file, which the new file never had.
    fn meta_rows(&self) -> Result<Vec<MetaRow>> {
        self.with(|t| {
            let mut rows = Vec::new();
            for item in t.meta.iter().map_err(map)? {
                let (k, v) = item.map_err(map)?;
                if k.value() != ROLLED_BACK_KEY {
                    rows.push((k.value().to_owned(), v.value().to_vec()));
                }
            }
            Ok(rows)
        })
    }
}

/// See [`crate::engine::MetadataEngine::write_copy`].
pub(super) fn write(from: RedbSnap, dir: &Path, go_on: &dyn Fn() -> Result<()>) -> Result<u64> {
    let failed = |e| of_new_file(dir, e);
    let copy = NewFile::create(dir).map_err(failed)?;
    let mut last: Option<Vec<u8>> = None;
    loop {
        go_on()?;
        // Read and written under two guards, so that nothing the new file does stops the running engine.
        let mut rows = from.batch(last.as_deref())?;
        if rows.is_empty() {
            break;
        }
        copy.add(&rows).map_err(failed)?;
        last = rows.pop().map(|(k, _)| k);
    }
    let meta = from.meta_rows()?;
    drop(from);
    go_on()?;
    copy.finish(dir, &meta).map_err(failed)
}

/// As [`write`], for the engine in memory, which has everything at hand.
#[cfg(any(test, feature = "test-util"))]
pub(crate) fn write_rows(
    rows: &[Entry],
    applied: nerofs_core::id::Lsn,
    dir: &Path,
    go_on: &dyn Fn() -> Result<()>,
) -> Result<u64> {
    let failed = |e| of_new_file(dir, e);
    let copy = NewFile::create(dir).map_err(failed)?;
    for rows in rows.chunks(64) {
        go_on()?;
        copy.add(rows).map_err(failed)?;
    }
    go_on()?;
    let applied = applied.get().to_be_bytes().to_vec();
    copy.finish(dir, &[(super::LSN_KEY.to_owned(), applied)])
        .map_err(failed)
}

struct NewFile(RedbBackend);

impl NewFile {
    #[expect(
        clippy::disallowed_methods,
        reason = "the engine owns its file; this is its I/O seam"
    )]
    fn create(dir: &Path) -> Result<Self> {
        let failed = |e| super::io(format!("cannot read {}: {e}", dir.display()));
        if std::fs::read_dir(dir).map_err(failed)?.next().is_some() {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                "a copy of the metadata needs an empty directory",
            ));
        }
        let options = RedbOptions {
            cache_bytes: CACHE_BYTES,
            ..RedbOptions::default()
        };
        open_backend(dir, &options).map(Self)
    }

    fn commit(&self, change: impl FnOnce(&redb::WriteTransaction) -> Result<()>) -> Result<()> {
        self.0.health.guarded(|| {
            let mut tx = self.0.db()?.begin_write().map_err(map)?;
            tx.set_durability(Durability::Immediate).map_err(map)?;
            change(&tx)?;
            tx.commit().map_err(map)
        })
    }

    fn add(&self, rows: &[Entry]) -> Result<()> {
        self.commit(|tx| {
            let mut kv = tx.open_table(KV).map_err(map)?;
            for (k, v) in rows {
                kv.insert(k.as_slice(), v.as_slice()).map_err(map)?;
            }
            Ok(())
        })
    }

    /// Stores `meta`, closes the file and returns its size.
    #[expect(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "the engine owns its file; this is its I/O seam"
    )]
    fn finish(self, dir: &Path, meta: &[MetaRow]) -> Result<u64> {
        self.commit(|tx| {
            let mut table = tx.open_table(META).map_err(map)?;
            for (k, v) in meta {
                table.insert(k.as_str(), v.as_slice()).map_err(map)?;
            }
            Ok(())
        })?;

        let file = Arc::clone(&self.0.file);
        drop(self);
        let read_header = || -> io::Result<(Header, u64)> {
            use std::io::Read as _;

            let mut file = std::fs::File::open(dir.join(FILE_NAME))?;
            let mut header = Header::EMPTY;
            file.read_exact(&mut header.0)?;
            file.sync_all()?;
            Ok((header, file.metadata()?.len()))
        };
        let (header, len) = read_header().map_err(|e| super::io(&e).with_source(e))?;
        if file.has_failed() || header.unclean() {
            return Err(super::io("the copy of the metadata could not be closed"));
        }
        sync_dir(dir)?;
        Ok(len)
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests look at the real files"
)]
mod tests {
    use std::cell::Cell;
    use std::ops::Bound;
    use std::path::Path;

    use nerofs_core::id::Lsn;
    use nerofs_core::{Error, ErrorKind, Result};

    use super::super::{META, ROLLED_BACK_KEY, RedbBackend, check_closed, open, open_backend};
    use super::{BATCH_BYTES, FILE_NAME, RedbOptions};
    use crate::batch::{Backend, BatchEngine};
    use crate::engine::{Commit, Entry, MAX_VALUE, MetadataEngine, OpenReport, ReadTxn, WriteTxn};
    use crate::mem::MemEngine;

    type Engine = BatchEngine<RedbBackend>;

    fn rows(e: &impl MetadataEngine) -> (Vec<Entry>, Lsn) {
        let r = e.read().unwrap();
        let all = r.range(Bound::Unbounded, Bound::Unbounded, usize::MAX);
        (all.unwrap(), r.applied_lsn().unwrap())
    }

    fn put(e: &impl MetadataEngine, lsn: u64, rows: impl Iterator<Item = (Vec<u8>, Vec<u8>)>) {
        let mut w = e.write().unwrap();
        for (k, v) in rows {
            w.put(&k, &v).unwrap();
        }
        w.set_applied_lsn(Lsn::new(lsn)).unwrap();
        // The copy has also what is not durable yet.
        w.commit(Commit::Lazy).unwrap();
    }

    fn small(n: u32) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> {
        (0..n).map(|i| {
            let len = usize::try_from(i % 700).unwrap();
            (i.to_be_bytes().to_vec(), vec![i.to_le_bytes()[0]; len])
        })
    }

    /// Several batches, the last of them with a row of the largest size.
    fn filled(dir: &Path) -> Engine {
        let e = open(dir).unwrap();
        put(&e, 7, small(40_000));
        put(&e, 9, std::iter::once((vec![0xF0], vec![1; MAX_VALUE])));
        e
    }

    fn flags(dir: &Path) -> Vec<String> {
        let e = open_backend(dir, &RedbOptions::default()).unwrap();
        let meta = e.snapshot().unwrap().meta_rows().unwrap();
        meta.into_iter().map(|(k, _)| k).collect()
    }

    fn copy(e: &Engine, dir: &Path, go_on: &dyn Fn() -> Result<()>) -> Result<u64> {
        e.write_copy(e.read()?, dir, go_on)
    }

    #[test]
    fn a_copy_is_the_state_of_its_reader() {
        let (d, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let e = filled(d.path());
        let (want, lsn) = rows(&e);
        let asked = Cell::new(0);
        let go_on = || {
            asked.set(asked.get() + 1);
            // The dataset goes on while it is copied.
            let row = (vec![0xFF, asked.get()], vec![1; 50_000]);
            let gone = u32::from(asked.get()).to_be_bytes();
            put(&e, 9 + u64::from(asked.get()), std::iter::once(row));
            let mut w = e.write()?;
            w.delete(&gone)?;
            w.commit(Commit::Checkpoint)
        };
        let len = copy(&e, to.path(), &go_on).unwrap();
        assert!(asked.get() > 3, "{} batches", asked.get());
        assert!(!e.has_older_readers(), "the reader has ended");
        let names: Vec<_> = std::fs::read_dir(to.path()).unwrap().collect();
        assert_eq!(names.len(), 1);
        let file = std::fs::metadata(to.path().join(FILE_NAME)).unwrap().len();
        assert_eq!(len, file);
        // What the caller keeps room for.
        let source = std::fs::metadata(d.path().join(FILE_NAME)).unwrap().len();
        assert!(len <= source, "{len} for {source}");

        let clean = OpenReport {
            verified: true,
            ..OpenReport::default()
        };
        let checked = check_closed(to.path(), &RedbOptions::default());
        assert_eq!(checked.unwrap(), clean);
        let made = open(to.path()).unwrap();
        assert_eq!(made.open_report(), clean);
        assert_eq!(made.format(), e.format());
        let (got, at) = rows(&made);
        assert_eq!(at, lsn);
        assert!(got == want, "{} rows, not {}", got.len(), want.len());
        // It is an engine like any other.
        put(&made, 100, small(3));
        made.protect_checkpoint().unwrap();
    }

    /// The copy is a new file: that the first one went back to an older commit is over.
    #[test]
    fn a_rollback_is_not_copied() {
        let (d, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let e = open_backend(d.path(), &RedbOptions::default()).unwrap();
        let tx = e.db().unwrap().begin_write().unwrap();
        for key in [ROLLED_BACK_KEY, "later"] {
            let mut meta = tx.open_table(META).unwrap();
            meta.insert(key, [0u8; 0].as_slice()).unwrap();
        }
        tx.commit().unwrap();
        let e = BatchEngine::new(e);
        put(&e, 3, small(10));
        copy(&e, to.path(), &|| Ok(())).unwrap();
        assert!(!open(to.path()).unwrap().open_report().rolled_back);
        assert_eq!(flags(to.path()), ["applied_lsn", "format", "later"]);
    }

    #[test]
    fn a_copy_that_ends_early_has_no_change_and_stops_nothing() {
        let d = tempfile::tempdir().unwrap();
        let e = filled(d.path());
        let before = rows(&e);
        for last in 0.. {
            let to = tempfile::tempdir().unwrap();
            let asked = Cell::new(0);
            let done = copy(&e, to.path(), &|| {
                asked.set(asked.get() + 1);
                if asked.get() > last {
                    return Err(Error::new(ErrorKind::Unavailable, "enough"));
                }
                Ok(())
            });
            assert!(!e.has_older_readers());
            let Err(error) = done else {
                assert!(last > 3, "{last}");
                break;
            };
            assert_eq!(error.kind(), ErrorKind::Unavailable);
            let part = open(to.path()).unwrap();
            assert_eq!(rows(&part).1, Lsn::ZERO, "{last}");
        }
        assert!(rows(&e) == before);

        let taken = tempfile::tempdir().unwrap();
        std::fs::write(taken.path().join("x"), b"").unwrap();
        let refused = copy(&e, taken.path(), &|| Ok(())).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
        put(&e, 10, small(1));
        e.protect_checkpoint().unwrap();
    }

    #[test]
    fn one_batch_does_not_grow_with_the_rows() {
        let d = tempfile::tempdir().unwrap();
        drop(filled(d.path()));
        let e = open_backend(d.path(), &RedbOptions::default()).unwrap();
        let snap = e.snapshot().unwrap();
        let (mut last, mut all) = (None::<Vec<u8>>, 0);
        loop {
            let batch = snap.batch(last.as_deref()).unwrap();
            let bytes: usize = batch.iter().map(|(k, v)| k.len() + v.len()).sum();
            // One row more than fits, at most.
            assert!(bytes < BATCH_BYTES + MAX_VALUE + 8, "{bytes}");
            all += batch.len();
            let Some((k, _)) = batch.last() else { break };
            last = Some(k.clone());
        }
        assert_eq!(all, 40_001);
    }

    #[test]
    fn the_engine_in_memory_is_copied_too() {
        let to = tempfile::tempdir().unwrap();
        let e = MemEngine::new();
        put(&e, 5, small(1_000));
        e.write_copy(e.read().unwrap(), to.path(), &|| Ok(()))
            .unwrap();
        assert_eq!(rows(&open(to.path()).unwrap()), rows(&e));
    }
}
