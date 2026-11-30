// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! fjall 3 backend (pure-Rust LSM): an atomic cross-keyspace write batch per commit; `Lazy`
//! batches without a persist mode, `Checkpoint` batches with `PersistMode::SyncAll`.

use std::ops::Bound;
use std::path::Path;

use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode, Readable};
use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::Lsn;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::batch::{Backend, Batch, Snapshot, lsn_conflict};
use nerofs_metadata::engine::{Commit, Entry, bounds_valid};

use crate::{LSN_KEY, io};

/// Format stamp of this backend's layout.
pub const FORMAT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// A fjall database directory.
pub struct FjallBackend {
    db: Database,
    kv: Keyspace,
    meta: Keyspace,
}

impl FjallBackend {
    /// Opens or creates `dir/fjall`.
    ///
    /// # Errors
    ///
    /// fjall errors.
    pub fn open(dir: &Path) -> Result<Self> {
        let db = Database::builder(dir.join("fjall")).open().map_err(io)?;
        let kv = db
            .keyspace("kv", KeyspaceCreateOptions::default)
            .map_err(io)?;
        let meta = db
            .keyspace("meta", KeyspaceCreateOptions::default)
            .map_err(io)?;
        Ok(Self { db, kv, meta })
    }
}

/// A fjall snapshot.
pub struct FjallSnap {
    snap: fjall::Snapshot,
    kv: Keyspace,
    meta: Keyspace,
}

impl Snapshot for FjallSnap {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .snap
            .get(&self.kv, key)
            .map_err(io)?
            .map(|v| v.to_vec()))
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) || limit == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for guard in self.snap.range::<&[u8], _>(&self.kv, (start, end)) {
            let (k, v) = guard.into_inner().map_err(io)?;
            out.push((k.to_vec(), v.to_vec()));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        decode_lsn(
            self.snap
                .get(&self.meta, LSN_KEY)
                .map_err(io)?
                .map(|b| b.to_vec()),
        )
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

impl Backend for FjallBackend {
    type Snapshot<'a> = FjallSnap;

    fn snapshot(&self) -> Result<FjallSnap> {
        Ok(FjallSnap {
            snap: self.db.snapshot(),
            kv: self.kv.clone(),
            meta: self.meta.clone(),
        })
    }

    fn apply(&self, batch: &Batch, expected: Lsn, lsn: Lsn, mode: Commit) -> Result<()> {
        let stored = decode_lsn(
            self.db
                .snapshot()
                .get(&self.meta, LSN_KEY)
                .map_err(io)?
                .map(|b| b.to_vec()),
        )?;
        if stored != expected {
            return Err(lsn_conflict(expected, stored));
        }
        let persist = match mode {
            Commit::Lazy => None,
            Commit::Checkpoint => Some(PersistMode::SyncAll),
        };
        let mut b = self.db.batch().durability(persist);
        for (k, v) in batch {
            match v {
                Some(v) => b.insert(&self.kv, k.as_slice(), v.as_slice()),
                None => b.remove(&self.kv, k.as_slice()),
            }
        }
        b.insert(&self.meta, LSN_KEY, lsn.get().to_be_bytes());
        b.commit().map_err(io)
    }

    fn format(&self) -> FormatStamp {
        FormatStamp::current(FORMAT)
    }
}
