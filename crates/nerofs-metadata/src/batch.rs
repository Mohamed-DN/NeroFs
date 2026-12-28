// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! [`BatchEngine`]: turns a simple storage backend into a [`MetadataEngine`] (WP-1.3).
//!
//! A backend only has to provide consistent snapshots and an atomic "apply this batch and this
//! applied LSN" operation. [`BatchEngine`] adds the single-writer rule, buffers the writer's
//! changes in an overlay (so the writer reads its own writes and a dropped transaction leaves no
//! trace), and applies the overlay in one atomic backend call at commit. Every engine in the spike
//! and in production shares this code, so the conformance suite tests one implementation of the
//! transaction rules.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use nerofs_core::format::FormatStamp;
use nerofs_core::id::Lsn;
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};

use crate::engine::{
    Commit, Entry, MetaScrubStep, MetadataEngine, OpenReport, ReadTxn, WriteTxn, bounds_valid,
    check_kv, check_lsn, copy_unsupported, range_with_changes, scrub_unsupported,
};

/// Changes of one transaction: `Some(value)` to put, `None` to delete.
pub type Batch = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// A consistent read view of a backend.
pub trait Snapshot {
    /// As [`ReadTxn::get`].
    ///
    /// # Errors
    ///
    /// Backend errors.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;

    /// As [`ReadTxn::range`]; inverted bounds must return no entries (not fail or panic).
    /// Fewer entries than `limit` mean the end of the range.
    ///
    /// # Errors
    ///
    /// Backend errors.
    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>>;

    /// As [`ReadTxn::applied_lsn`].
    ///
    /// # Errors
    ///
    /// Backend errors.
    fn applied_lsn(&self) -> Result<Lsn>;
}

/// What a storage backend must provide.
pub trait Backend: Send + Sync {
    /// Read view type.
    type Snapshot<'a>: Snapshot
    where
        Self: 'a;

    /// A view of the last applied batch.
    ///
    /// # Errors
    ///
    /// Backend errors.
    fn snapshot(&self) -> Result<Self::Snapshot<'_>>;

    /// Applies `batch` and records `lsn` atomically, but only if the stored applied LSN is still
    /// `expected` (compare-and-set: a second writer, for example another process on the same
    /// files, is refused instead of silently interleaving; G2 finding 2). With
    /// [`Commit::Checkpoint`] the result and every earlier batch are durable when this returns.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] if the stored LSN is not `expected` (nothing of the batch is
    /// visible then). A backend error during the commit itself leaves it unknown whether the batch
    /// became durable: the stored applied LSN tells which. A backend that cannot continue after
    /// such an error must refuse every later apply with [`ErrorKind::ReadOnly`] (fail-stop,
    /// R-1.3-8); the caller then reopens the engine and replays the journal.
    fn apply(&self, batch: &Batch, expected: Lsn, lsn: Lsn, mode: Commit) -> Result<()>;

    /// The backend's format stamp.
    fn format(&self) -> FormatStamp;

    /// As [`MetadataEngine::open_report`].
    fn open_report(&self) -> OpenReport {
        OpenReport::default()
    }

    /// As [`MetadataEngine::scrub_step`].
    ///
    /// # Errors
    ///
    /// As [`MetadataEngine::scrub_step`]; [`ErrorKind::Unsupported`] by default.
    fn scrub_step(&self, from: u64, max_bytes: usize) -> Result<MetaScrubStep> {
        let _ = (from, max_bytes);
        Err(scrub_unsupported())
    }

    /// See [`MetadataEngine::protect_checkpoint`].
    ///
    /// # Errors
    ///
    /// As [`Backend::apply`].
    fn protect_checkpoint(&self) -> Result<()> {
        Ok(())
    }

    /// See [`MetadataEngine::stop_writes`].
    fn stop_writes(&self) {}

    /// See [`MetadataEngine::host_room`].
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn host_room(&self) -> Result<Option<HostRoom>> {
        Ok(None)
    }

    /// See [`MetadataEngine::has_older_readers`].
    fn has_older_readers(&self) -> bool {
        false
    }

    /// See [`MetadataEngine::write_copy`].
    ///
    /// # Errors
    ///
    /// As [`MetadataEngine::write_copy`]; [`ErrorKind::Unsupported`] by default.
    fn write_copy(
        &self,
        from: Self::Snapshot<'_>,
        dir: &Path,
        go_on: &dyn Fn() -> Result<()>,
    ) -> Result<u64> {
        let _ = (from, dir, go_on);
        Err(copy_unsupported())
    }

    /// See [`MetadataEngine::reusable_bytes`].
    ///
    /// # Errors
    ///
    /// Backend errors.
    fn reusable_bytes(&self) -> Result<u64> {
        Ok(0)
    }
}

/// A [`MetadataEngine`] over a [`Backend`].
#[derive(Debug)]
pub struct BatchEngine<B> {
    backend: B,
    writer: Mutex<()>,
}

impl<B: Backend> BatchEngine<B> {
    /// Wraps `backend`.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            writer: Mutex::new(()),
        }
    }
}

/// Error for a backend whose stored applied LSN changed underneath the writer.
#[must_use]
pub fn lsn_conflict(expected: Lsn, found: Lsn) -> Error {
    Error::new(
        ErrorKind::Corrupt,
        format!(
            "metadata changed underneath the writer: applied LSN is {found}, expected {expected}; is another process using these files?"
        ),
    )
}

/// A read snapshot of a [`BatchEngine`].
#[derive(Debug)]
pub struct BatchRead<S> {
    snap: S,
}

impl<S: Snapshot> ReadTxn for BatchRead<S> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.snap.get(key)
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        self.snap.range(start, end, limit)
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        self.snap.applied_lsn()
    }
}

/// The write transaction of a [`BatchEngine`].
pub struct BatchWrite<'a, B: Backend + 'a> {
    engine: &'a BatchEngine<B>,
    _guard: MutexGuard<'a, ()>,
    snap: B::Snapshot<'a>,
    overlay: Batch,
    /// Applied LSN of the snapshot underneath (compare-and-set at commit).
    base_lsn: Lsn,
    lsn: Lsn,
}

impl<B: Backend> std::fmt::Debug for BatchWrite<'_, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchWrite")
            .field("changes", &self.overlay.len())
            .field("lsn", &self.lsn)
            .finish_non_exhaustive()
    }
}

impl<B: Backend> ReadTxn for BatchWrite<'_, B> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.overlay.get(key) {
            Some(v) => Ok(v.clone()),
            None => self.snap.get(key),
        }
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) || limit == 0 {
            return Ok(Vec::new());
        }
        let changes = self.overlay.range::<[u8], _>((start, end));
        range_with_changes(
            changes.map(|(k, v)| (k.as_slice(), v.as_deref())),
            start,
            end,
            limit,
            |s, e, n| self.snap.range(s, e, n),
        )
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        Ok(self.lsn)
    }
}

impl<B: Backend> WriteTxn for BatchWrite<'_, B> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        check_kv(key, value)?;
        self.overlay.insert(key.to_vec(), Some(value.to_vec()));
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        check_kv(key, &[])?;
        self.overlay.insert(key.to_vec(), None);
        Ok(())
    }

    fn set_applied_lsn(&mut self, lsn: Lsn) -> Result<()> {
        check_lsn(self.lsn, lsn)?;
        self.lsn = lsn;
        Ok(())
    }

    fn commit(self, mode: Commit) -> Result<()> {
        self.engine
            .backend
            .apply(&self.overlay, self.base_lsn, self.lsn, mode)
    }
}

impl<B: Backend> MetadataEngine for BatchEngine<B> {
    type Read<'a>
        = BatchRead<B::Snapshot<'a>>
    where
        B: 'a;
    type Write<'a>
        = BatchWrite<'a, B>
    where
        B: 'a;

    fn read(&self) -> Result<Self::Read<'_>> {
        Ok(BatchRead {
            snap: self.backend.snapshot()?,
        })
    }

    fn write(&self) -> Result<Self::Write<'_>> {
        let guard = self
            .writer
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "metadata writer lock poisoned"))?;
        // Only this transaction can change the backend until it ends, so a snapshot taken now
        // stays the committed state underneath the overlay.
        let snap = self.backend.snapshot()?;
        let lsn = snap.applied_lsn()?;
        Ok(BatchWrite {
            engine: self,
            _guard: guard,
            snap,
            overlay: Batch::new(),
            base_lsn: lsn,
            lsn,
        })
    }

    fn format(&self) -> FormatStamp {
        self.backend.format()
    }

    fn open_report(&self) -> OpenReport {
        self.backend.open_report()
    }

    fn scrub_step(&self, from: u64, max_bytes: usize) -> Result<MetaScrubStep> {
        self.backend.scrub_step(from, max_bytes)
    }

    fn protect_checkpoint(&self) -> Result<()> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "metadata writer lock poisoned"))?;
        self.backend.protect_checkpoint()
    }

    fn stop_writes(&self) {
        self.backend.stop_writes();
    }

    fn host_room(&self) -> Result<Option<HostRoom>> {
        self.backend.host_room()
    }

    fn has_older_readers(&self) -> bool {
        self.backend.has_older_readers()
    }

    fn write_copy(
        &self,
        from: Self::Read<'_>,
        dir: &Path,
        go_on: &dyn Fn() -> Result<()>,
    ) -> Result<u64> {
        self.backend.write_copy(from.snap, dir, go_on)
    }

    fn reusable_bytes(&self) -> Result<u64> {
        let _writer = self
            .writer
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "metadata writer lock poisoned"))?;
        self.backend.reusable_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ops::Bound;
    use std::sync::{Arc, RwLock};

    use nerofs_core::Result;
    use nerofs_core::format::FormatStamp;
    use nerofs_core::id::Lsn;

    use super::{Backend, Batch, BatchEngine, Snapshot};
    use crate::conformance;
    use crate::engine::{Commit, Entry, in_bounds};
    use crate::mem::MEM_FORMAT;

    type State = (BTreeMap<Vec<u8>, Vec<u8>>, Lsn);

    /// The simplest backend: a copy-on-write map.
    #[derive(Default)]
    struct MapBackend {
        state: RwLock<Arc<State>>,
    }

    struct MapSnap(Arc<State>);

    impl Snapshot for MapSnap {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(self.0.0.get(key).cloned())
        }

        fn range(
            &self,
            start: Bound<&[u8]>,
            end: Bound<&[u8]>,
            limit: usize,
        ) -> Result<Vec<Entry>> {
            Ok(self
                .0
                .0
                .iter()
                .filter(|(k, _)| in_bounds(k, start, end))
                .take(limit)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect())
        }

        fn applied_lsn(&self) -> Result<Lsn> {
            Ok(self.0.1)
        }
    }

    impl Backend for MapBackend {
        type Snapshot<'a> = MapSnap;

        fn snapshot(&self) -> Result<MapSnap> {
            Ok(MapSnap(Arc::clone(&self.state.read().unwrap())))
        }

        fn apply(&self, batch: &Batch, expected: Lsn, lsn: Lsn, _mode: Commit) -> Result<()> {
            let mut guard = self.state.write().unwrap();
            if guard.1 != expected {
                return Err(super::lsn_conflict(expected, guard.1));
            }
            let mut next = (**guard).clone();
            for (k, v) in batch {
                match v {
                    Some(v) => next.0.insert(k.clone(), v.clone()),
                    None => next.0.remove(k),
                };
            }
            next.1 = lsn;
            *guard = Arc::new(next);
            Ok(())
        }

        fn format(&self) -> FormatStamp {
            FormatStamp::current(MEM_FORMAT)
        }
    }

    #[test]
    fn batch_engine_passes_the_conformance_suite() {
        conformance::run(&mut || BatchEngine::new(MapBackend::default())).unwrap();
    }

    #[test]
    fn a_second_writer_is_refused_by_the_lsn_check() {
        use crate::engine::{MetadataEngine, WriteTxn};
        let engine = BatchEngine::new(MapBackend::default());
        let mut w = engine.write().unwrap();
        w.set_applied_lsn(Lsn::new(60)).unwrap();
        // someone else moves the stored LSN underneath the open transaction
        engine
            .backend
            .apply(&Batch::new(), Lsn::ZERO, Lsn::new(100), Commit::Lazy)
            .unwrap();
        let e = w.commit(Commit::Lazy).unwrap_err();
        assert_eq!(e.kind(), nerofs_core::ErrorKind::Corrupt, "{e}");
    }
}
