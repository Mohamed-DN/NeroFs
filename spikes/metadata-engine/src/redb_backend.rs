// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! redb 5 backend: copy-on-write B-tree, one file. `Lazy` = `Durability::None` (kept in memory
//! until a durable commit), `Checkpoint` = `Durability::Immediate`.

use std::ops::Bound;
use std::path::Path;

use nerofs_core::Result;
use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::Lsn;
use nerofs_metadata::batch::{Backend, Batch, Snapshot, lsn_conflict};
use nerofs_metadata::engine::{Commit, Entry, bounds_valid};
use redb::{Database, Durability, ReadOnlyTable, ReadableDatabase, ReadableTable, TableDefinition};

use crate::{LSN_KEY, io};

const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

/// Format stamp of this backend's layout.
pub const FORMAT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// A redb database file.
pub struct RedbBackend {
    db: Database,
}

impl RedbBackend {
    /// Opens or creates `dir/metadata.redb`.
    ///
    /// # Errors
    ///
    /// redb errors.
    pub fn open(dir: &Path) -> Result<Self> {
        let db = Database::create(dir.join("metadata.redb")).map_err(io)?;
        let mut tx = db.begin_write().map_err(io)?;
        tx.set_durability(Durability::Immediate).map_err(io)?;
        {
            tx.open_table(KV).map_err(io)?;
            tx.open_table(META).map_err(io)?;
        }
        tx.commit().map_err(io)?;
        Ok(Self { db })
    }
}

/// A redb read transaction.
pub struct RedbSnap {
    kv: ReadOnlyTable<&'static [u8], &'static [u8]>,
    meta: ReadOnlyTable<&'static str, u64>,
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
        Ok(Lsn::new(
            self.meta.get(LSN_KEY).map_err(io)?.map_or(0, |v| v.value()),
        ))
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
            let stored = Lsn::new(meta.get(LSN_KEY).map_err(io)?.map_or(0, |v| v.value()));
            if stored != expected {
                return Err(lsn_conflict(expected, stored));
            }
            meta.insert(LSN_KEY, lsn.get()).map_err(io)?;
        }
        {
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
        tx.commit().map_err(io)
    }

    fn format(&self) -> FormatStamp {
        FormatStamp::current(FORMAT)
    }
}
