// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The production metadata engine: redb 5 (WP-1.3c; choice in `plan/phase-1/reports/
//! metadata-engine-spike.md` and the ADR-0004 amendment).
//!
//! One file `metadata.redb` with two tables: `kv` (user keys) and `meta` (`applied_lsn` as 8
//! big-endian bytes, `format` as an encoded [`FormatStamp`]). `Commit::Lazy` uses
//! `Durability::None` (a crash returns to the last durable commit, which is at or after the last
//! checkpoint); `Commit::Checkpoint` uses `Durability::Immediate`.
//!
//! Open refuses a newer format or unknown incompatible features (INV-9) and a file whose data has
//! no format stamp. redb holds an exclusive file lock, so a second process cannot open the same
//! file; the compare-and-set on the applied LSN catches a second writer inside the process.

use std::ops::Bound;
use std::path::Path;

use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::Lsn;
use nerofs_core::{Error, ErrorKind, Result};
use redb::{
    Database, Durability, ReadOnlyTable, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition,
};

use crate::batch::{Backend, Batch, BatchEngine, Snapshot, lsn_conflict};
use crate::engine::{Commit, Entry, bounds_valid};

const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const LSN_KEY: &str = "applied_lsn";
const FORMAT_KEY: &str = "format";
const FILE_NAME: &str = "metadata.redb";

/// Format of the redb engine layout (two tables, keys above).
pub const REDB_FORMAT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// Default page cache of the engine (R-1.3-6); bounds the process's memory use.
pub const DEFAULT_CACHE_BYTES: usize = 256 * 1024 * 1024;

fn io(e: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::Io, format!("metadata engine: {e}"))
}

fn decode_lsn(raw: Option<&[u8]>) -> Result<Lsn> {
    match raw {
        None => Ok(Lsn::ZERO),
        Some(b) => <[u8; 8]>::try_from(b)
            .map(|a| Lsn::new(u64::from_be_bytes(a)))
            .map_err(|_| Error::new(ErrorKind::Corrupt, "stored applied LSN is malformed")),
    }
}

/// The redb backend; use [`open`] to get a ready [`BatchEngine`].
pub struct RedbBackend {
    db: Database,
    stamp: FormatStamp,
}

impl std::fmt::Debug for RedbBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbBackend")
            .field("stamp", &self.stamp)
            .finish_non_exhaustive()
    }
}

/// Opens (or creates) the engine in directory `dir` with the default cache.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for a newer format; [`ErrorKind::Corrupt`] for data without a
/// format stamp or malformed metadata; I/O errors (including another process holding the file).
pub fn open(dir: &Path) -> Result<BatchEngine<RedbBackend>> {
    open_with_cache(dir, DEFAULT_CACHE_BYTES)
}

/// As [`open`], with an explicit cache size in bytes.
///
/// # Errors
///
/// As [`open`].
pub fn open_with_cache(dir: &Path, cache_bytes: usize) -> Result<BatchEngine<RedbBackend>> {
    let db = Database::builder()
        .set_cache_size(cache_bytes)
        .create(dir.join(FILE_NAME))
        .map_err(io)?;
    let stamp = check_or_init_format(&db)?;
    Ok(BatchEngine::new(RedbBackend { db, stamp }))
}

fn check_or_init_format(db: &Database) -> Result<FormatStamp> {
    let mut tx = db.begin_write().map_err(io)?;
    tx.set_durability(Durability::Immediate).map_err(io)?;
    let stamp = {
        let kv = tx.open_table(KV).map_err(io)?;
        let mut meta = tx.open_table(META).map_err(io)?;
        let stored = meta
            .get(FORMAT_KEY)
            .map_err(io)?
            .map(|v| v.value().to_vec());
        match stored {
            Some(bytes) => {
                let stamp = FormatStamp::decode(&bytes)?;
                if stamp.check(REDB_FORMAT)? == nerofs_core::format::Access::ReadOnly {
                    return Err(Error::new(
                        ErrorKind::UnsupportedFormat,
                        "metadata uses read-only-compatible features this binary cannot write; upgrade NeroFS",
                    ));
                }
                stamp
            }
            None => {
                let has_data =
                    !kv.is_empty().map_err(io)? || meta.get(LSN_KEY).map_err(io)?.is_some();
                if has_data {
                    return Err(Error::new(
                        ErrorKind::Corrupt,
                        "metadata file has data but no format stamp",
                    ));
                }
                let stamp = FormatStamp::current(REDB_FORMAT);
                meta.insert(FORMAT_KEY, stamp.encode().as_slice())
                    .map_err(io)?;
                stamp
            }
        }
    };
    tx.commit().map_err(io)?;
    Ok(stamp)
}

/// A redb read transaction.
pub struct RedbSnap {
    kv: ReadOnlyTable<&'static [u8], &'static [u8]>,
    meta: ReadOnlyTable<&'static str, &'static [u8]>,
}

impl std::fmt::Debug for RedbSnap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbSnap").finish_non_exhaustive()
    }
}

impl Snapshot for RedbSnap {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.kv.get(key).map_err(io)?.map(|v| v.value().to_vec()))
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) || limit == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for item in self.kv.range((start, end)).map_err(io)? {
            let (k, v) = item.map_err(io)?;
            out.push((k.value().to_vec(), v.value().to_vec()));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        let raw = self.meta.get(LSN_KEY).map_err(io)?;
        decode_lsn(raw.as_ref().map(|v| v.value()))
    }
}

impl Backend for RedbBackend {
    type Snapshot<'a> = RedbSnap;

    fn snapshot(&self) -> Result<RedbSnap> {
        let tx = self.db.begin_read().map_err(io)?;
        Ok(RedbSnap {
            kv: tx.open_table(KV).map_err(io)?,
            meta: tx.open_table(META).map_err(io)?,
        })
    }

    fn apply(&self, batch: &Batch, expected: Lsn, lsn: Lsn, mode: Commit) -> Result<()> {
        let mut tx = self.db.begin_write().map_err(io)?;
        tx.set_durability(match mode {
            Commit::Lazy => Durability::None,
            Commit::Checkpoint => Durability::Immediate,
        })
        .map_err(io)?;
        {
            let mut meta = tx.open_table(META).map_err(io)?;
            let stored = {
                let raw = meta.get(LSN_KEY).map_err(io)?;
                decode_lsn(raw.as_ref().map(|v| v.value()))?
            };
            if stored != expected {
                return Err(lsn_conflict(expected, stored));
            }
            meta.insert(LSN_KEY, lsn.get().to_be_bytes().as_slice())
                .map_err(io)?;
            let mut kv = tx.open_table(KV).map_err(io)?;
            for (k, v) in batch {
                match v {
                    Some(v) => {
                        kv.insert(k.as_slice(), v.as_slice()).map_err(io)?;
                    }
                    None => {
                        kv.remove(k.as_slice()).map_err(io)?;
                    }
                }
            }
        }
        // Dropping an uncommitted transaction aborts it, so an error above leaves nothing.
        tx.commit().map_err(io)
    }

    fn format(&self) -> FormatStamp {
        self.stamp
    }
}

#[cfg(test)]
mod tests {
    use super::{FORMAT_KEY, META, open, open_with_cache};
    use crate::conformance;
    use crate::engine::{Commit, MetadataEngine, WriteTxn};
    use nerofs_core::ErrorKind;
    use nerofs_core::id::Lsn;

    #[test]
    fn redb_engine_passes_the_conformance_suite() {
        let dirs = std::cell::RefCell::new(Vec::new());
        conformance::run(&mut || {
            let d = tempfile::tempdir().unwrap();
            let e = open_with_cache(d.path(), 16 * 1024 * 1024).unwrap();
            dirs.borrow_mut().push(d);
            e
        })
        .unwrap();
        let d = tempfile::tempdir().unwrap();
        conformance::run_reopen(&mut || open(d.path()).unwrap()).unwrap();
    }

    fn set_stamp(dir: &std::path::Path, bytes: &[u8]) {
        let db = redb::Database::create(dir.join(super::FILE_NAME)).unwrap();
        let tx = db.begin_write().unwrap();
        tx.open_table(META)
            .unwrap()
            .insert(FORMAT_KEY, bytes)
            .unwrap();
        tx.commit().unwrap();
    }

    #[test]
    fn newer_format_is_refused_at_open() {
        let d = tempfile::tempdir().unwrap();
        drop(open(d.path()).unwrap());
        let mut stamp = nerofs_core::format::FormatStamp::current(super::REDB_FORMAT);
        stamp.version = 2;
        set_stamp(d.path(), &stamp.encode());
        assert_eq!(
            open(d.path()).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
        stamp.version = 1;
        stamp.incompat = 1;
        set_stamp(d.path(), &stamp.encode());
        assert_eq!(
            open(d.path()).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
        set_stamp(d.path(), b"short");
        assert_eq!(open(d.path()).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    #[test]
    fn data_without_a_stamp_is_refused() {
        let d = tempfile::tempdir().unwrap();
        {
            let db = redb::Database::create(d.path().join(super::FILE_NAME)).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(super::KV)
                .unwrap()
                .insert(&b"k"[..], &b"v"[..])
                .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(open(d.path()).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    #[test]
    fn second_process_style_open_is_refused_while_open() {
        let d = tempfile::tempdir().unwrap();
        let e = open(d.path()).unwrap();
        assert!(
            open(d.path()).is_err(),
            "redb's file lock must refuse a second open"
        );
        let mut w = e.write().unwrap();
        w.set_applied_lsn(Lsn::new(1)).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    }
}
