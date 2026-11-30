// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! RocksDB backend (rust-rocksdb, C++): an atomic `WriteBatch` per commit with the WAL on; `Lazy`
//! writes without sync, `Checkpoint` with `sync=true` (fsyncs the WAL, so every earlier write
//! too). User keys in the default column family, the applied LSN in `meta`.

use std::ops::Bound;
use std::path::Path;

use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::Lsn;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::batch::{Backend, Batch, Snapshot, lsn_conflict};
use nerofs_metadata::engine::{Commit, Entry, bounds_valid, in_bounds};
use rocksdb::{DB, Direction, IteratorMode, Options, WriteBatch, WriteOptions};

use crate::{LSN_KEY, io};

/// Format stamp of this backend's layout.
pub const FORMAT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// A RocksDB database directory.
pub struct RocksBackend {
    db: DB,
}

impl RocksBackend {
    /// Opens or creates `dir/rocksdb`.
    ///
    /// # Errors
    ///
    /// RocksDB errors.
    pub fn open(dir: &Path) -> Result<Self> {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        // Flush both column families together, so an SST of one family never gets ahead of the
        // WAL of the other after a crash (G2 finding 11).
        opts.set_atomic_flush(true);
        let db = DB::open_cf(&opts, dir.join("rocksdb"), ["default", "meta"]).map_err(io)?;
        Ok(Self { db })
    }
}

/// A RocksDB snapshot.
pub struct RocksSnap<'a> {
    db: &'a DB,
    snap: rocksdb::Snapshot<'a>,
}

impl Snapshot for RocksSnap<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.snap.get(key).map_err(io)
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) || limit == 0 {
            return Ok(Vec::new());
        }
        let mode = match start {
            Bound::Included(s) | Bound::Excluded(s) => IteratorMode::From(s, Direction::Forward),
            Bound::Unbounded => IteratorMode::Start,
        };
        let mut out = Vec::new();
        for item in self.snap.iterator(mode) {
            let (k, v) = item.map_err(io)?;
            if !in_bounds(&k, start, Bound::Unbounded) {
                continue; // the excluded start key itself
            }
            if !in_bounds(&k, Bound::Unbounded, end) {
                break;
            }
            out.push((k.to_vec(), v.to_vec()));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        let cf = self
            .db
            .cf_handle("meta")
            .ok_or_else(|| io("column family meta missing"))?;
        decode_lsn(self.snap.get_cf(&cf, LSN_KEY).map_err(io)?)
    }
}

/// Decodes the stored LSN; a malformed value is corruption, not "0" (G2 finding 9).
fn decode_lsn(v: Option<Vec<u8>>) -> Result<Lsn> {
    match v {
        None => Ok(Lsn::ZERO),
        Some(b) => <[u8; 8]>::try_from(b.as_slice())
            .map(|a| Lsn::new(u64::from_be_bytes(a)))
            .map_err(|_| Error::new(ErrorKind::Corrupt, "stored applied LSN is malformed")),
    }
}

impl Backend for RocksBackend {
    type Snapshot<'a> = RocksSnap<'a>;

    fn snapshot(&self) -> Result<RocksSnap<'_>> {
        Ok(RocksSnap {
            db: &self.db,
            snap: self.db.snapshot(),
        })
    }

    fn apply(&self, batch: &Batch, expected: Lsn, lsn: Lsn, mode: Commit) -> Result<()> {
        let cf = self
            .db
            .cf_handle("meta")
            .ok_or_else(|| io("column family meta missing"))?;
        // RocksDB's LOCK file keeps other processes out; this catches a second writer in this
        // process that bypassed the engine (the check and the write are not one transaction).
        let stored = decode_lsn(self.db.get_cf(&cf, LSN_KEY).map_err(io)?)?;
        if stored != expected {
            return Err(lsn_conflict(expected, stored));
        }
        let mut wb = WriteBatch::default();
        for (k, v) in batch {
            match v {
                Some(v) => wb.put(k, v),
                None => wb.delete(k),
            }
        }
        wb.put_cf(&cf, LSN_KEY, lsn.get().to_be_bytes());
        let mut wo = WriteOptions::default();
        wo.set_sync(mode == Commit::Checkpoint);
        self.db.write_opt(wb, &wo).map_err(io)
    }

    fn format(&self) -> FormatStamp {
        FormatStamp::current(FORMAT)
    }
}
