// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Metadata engine spike (WP-1.3b): one [`nerofs_metadata::batch::Backend`] per candidate engine.
//! Every backend stores user keys in one ordered table and the applied LSN in a second one, and
//! commits a batch atomically; `Checkpoint` commits are made durable with the engine's own fsync.

use std::fmt::Display;
use std::path::Path;

use nerofs_core::{Error, ErrorKind};
use nerofs_metadata::batch::BatchEngine;

#[cfg(feature = "fjall")]
pub mod fjall_backend;
#[cfg(feature = "redb")]
pub mod redb_backend;
#[cfg(feature = "rocksdb")]
pub mod rocks_backend;
#[cfg(feature = "sqlite")]
pub mod sqlite_backend;

/// Maps any engine error to a NeroFS I/O error.
pub fn io(e: impl Display) -> Error {
    Error::new(ErrorKind::Io, e.to_string())
}

/// Key under which backends store the applied LSN.
pub const LSN_KEY: &str = "applied_lsn";

/// Engine names compiled into this binary.
#[must_use]
pub fn engines() -> Vec<&'static str> {
    let mut v = Vec::new();
    if cfg!(feature = "redb") {
        v.push("redb");
    }
    if cfg!(feature = "sqlite") {
        v.push("sqlite");
    }
    if cfg!(feature = "rocksdb") {
        v.push("rocksdb");
    }
    if cfg!(feature = "fjall") {
        v.push("fjall");
    }
    v
}

/// Runs `f` with the named engine opened at `path`.
///
/// # Errors
///
/// Unknown engine or open errors.
pub fn with_engine<T>(
    name: &str,
    path: &Path,
    f: &mut dyn FnMut(&dyn Bench) -> nerofs_core::Result<T>,
) -> nerofs_core::Result<T> {
    match name {
        #[cfg(feature = "redb")]
        "redb" => f(&BatchEngine::new(redb_backend::RedbBackend::open(path)?)),
        #[cfg(feature = "sqlite")]
        "sqlite" => f(&BatchEngine::new(sqlite_backend::SqliteBackend::open(
            path,
        )?)),
        #[cfg(feature = "rocksdb")]
        "rocksdb" => f(&BatchEngine::new(rocks_backend::RocksBackend::open(path)?)),
        #[cfg(feature = "fjall")]
        "fjall" => f(&BatchEngine::new(fjall_backend::FjallBackend::open(path)?)),
        _ => Err(Error::new(
            ErrorKind::InvalidArgument,
            format!("unknown engine {name}"),
        )),
    }
}

/// Object-safe view of an engine for the benchmark (the engine trait has generic associated types).
pub trait Bench: Sync {
    /// Gets a key from a fresh snapshot.
    fn get(&self, key: &[u8]) -> nerofs_core::Result<Option<Vec<u8>>>;
    /// Lists up to `limit` entries with keys starting with `prefix` and greater than `after`.
    fn list(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> nerofs_core::Result<Vec<(Vec<u8>, Vec<u8>)>>;
    /// Applies puts (`Some`) and deletes (`None`) and the LSN in one transaction.
    fn apply(
        &self,
        ops: &[(Vec<u8>, Option<Vec<u8>>)],
        lsn: nerofs_core::id::Lsn,
        checkpoint: bool,
    ) -> nerofs_core::Result<()>;
    /// The applied LSN.
    fn applied(&self) -> nerofs_core::Result<nerofs_core::id::Lsn>;
}

impl<E: nerofs_metadata::engine::MetadataEngine> Bench for E {
    fn get(&self, key: &[u8]) -> nerofs_core::Result<Option<Vec<u8>>> {
        use nerofs_metadata::engine::ReadTxn;
        self.read()?.get(key)
    }

    fn list(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> nerofs_core::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        use nerofs_metadata::engine::ReadTxn;
        use std::ops::Bound;
        let start = after.map_or(Bound::Included(prefix), Bound::Excluded);
        let mut end = prefix.to_vec();
        // smallest key greater than every key with this prefix (prefixes here never end in 0xff)
        if let Some(last) = end.last_mut() {
            *last = last.saturating_add(1);
        }
        self.read()?.range(start, Bound::Excluded(&end), limit)
    }

    fn apply(
        &self,
        ops: &[(Vec<u8>, Option<Vec<u8>>)],
        lsn: nerofs_core::id::Lsn,
        checkpoint: bool,
    ) -> nerofs_core::Result<()> {
        use nerofs_metadata::engine::{Commit, WriteTxn};
        let mut w = self.write()?;
        for (k, v) in ops {
            match v {
                Some(v) => w.put(k, v)?,
                None => w.delete(k)?,
            }
        }
        w.set_applied_lsn(lsn)?;
        w.commit(if checkpoint {
            Commit::Checkpoint
        } else {
            Commit::Lazy
        })
    }

    fn applied(&self) -> nerofs_core::Result<nerofs_core::id::Lsn> {
        use nerofs_metadata::engine::ReadTxn;
        self.read()?.applied_lsn()
    }
}
