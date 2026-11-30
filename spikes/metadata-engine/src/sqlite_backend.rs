// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! SQLite backend (rusqlite, bundled): WAL mode, `synchronous=NORMAL` for `Lazy` commits, and a
//! `synchronous=FULL` commit (which fsyncs the WAL, so every earlier commit too) for `Checkpoint`.
//! Snapshots are read transactions on pooled reader connections.

use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::Lsn;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::batch::{Backend, Batch, Snapshot, lsn_conflict};
use nerofs_metadata::engine::{Commit, Entry, bounds_valid};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{LSN_KEY, io};

/// Format stamp of this backend's layout.
pub const FORMAT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// A SQLite database file with one writer and pooled readers.
pub struct SqliteBackend {
    path: PathBuf,
    writer: Mutex<Connection>,
    readers: Mutex<Vec<Connection>>,
}

fn connect(path: &Path) -> Result<Connection> {
    let c = Connection::open(path).map_err(io)?;
    c.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=10000;",
    )
    .map_err(io)?;
    Ok(c)
}

fn poisoned() -> Error {
    Error::new(ErrorKind::Io, "sqlite lock poisoned")
}

impl SqliteBackend {
    /// Opens or creates `dir/metadata.sqlite`.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("metadata.sqlite");
        let writer = connect(&path)?;
        writer
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS kv (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
                 CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);",
            )
            .map_err(io)?;
        Ok(Self {
            path,
            writer: Mutex::new(writer),
            readers: Mutex::new(Vec::new()),
        })
    }
}

/// A read transaction on a pooled connection; returned to the pool on drop.
pub struct SqliteSnap<'a> {
    conn: Option<Connection>,
    pool: &'a Mutex<Vec<Connection>>,
}

impl SqliteSnap<'_> {
    fn conn(&self) -> Result<&Connection> {
        self.conn
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::Io, "snapshot already closed"))
    }
}

impl Drop for SqliteSnap<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take()
            && c.execute_batch("ROLLBACK").is_ok()
            && let Ok(mut pool) = self.pool.lock()
        {
            pool.push(c);
        }
    }
}

fn bound_sql(b: Bound<&[u8]>, lower: bool) -> Option<(&'static str, Vec<u8>)> {
    match (b, lower) {
        (Bound::Included(k), true) => Some(("k >= ?", k.to_vec())),
        (Bound::Excluded(k), true) => Some(("k > ?", k.to_vec())),
        (Bound::Included(k), false) => Some(("k <= ?", k.to_vec())),
        (Bound::Excluded(k), false) => Some(("k < ?", k.to_vec())),
        (Bound::Unbounded, _) => None,
    }
}

impl Snapshot for SqliteSnap<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.conn()?
            .prepare_cached("SELECT v FROM kv WHERE k = ?1")
            .map_err(io)?
            .query_row(params![key], |r| r.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(io)
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) || limit == 0 {
            return Ok(Vec::new());
        }
        let mut clauses = Vec::new();
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        for (clause, arg) in [bound_sql(start, true), bound_sql(end, false)]
            .into_iter()
            .flatten()
        {
            clauses.push(clause);
            args.push(rusqlite::types::Value::Blob(arg));
        }
        let filter = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        // The limit is a bound parameter (clamped to SQLite's integer range), so statements are
        // cached per bound shape, not per limit (G2 finding 6).
        args.push(rusqlite::types::Value::Integer(
            i64::try_from(limit).unwrap_or(i64::MAX),
        ));
        let sql = format!("SELECT k, v FROM kv {filter} ORDER BY k LIMIT ?");
        let conn = self.conn()?;
        let mut stmt = conn.prepare_cached(&sql).map_err(io)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(args.iter()), |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(io)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(io)
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        stored_lsn(self.conn()?)
    }
}

/// The stored applied LSN; a negative value is corruption, not "0" (G2 finding 9).
fn stored_lsn(conn: &Connection) -> Result<Lsn> {
    let v: Option<i64> = conn
        .prepare_cached("SELECT v FROM meta WHERE k = ?1")
        .map_err(io)?
        .query_row(params![LSN_KEY], |r| r.get(0))
        .optional()
        .map_err(io)?;
    match v {
        None => Ok(Lsn::ZERO),
        Some(v) => u64::try_from(v).map(Lsn::new).map_err(|_| {
            Error::new(
                ErrorKind::Corrupt,
                format!("stored applied LSN {v} is negative"),
            )
        }),
    }
}

impl Backend for SqliteBackend {
    type Snapshot<'a> = SqliteSnap<'a>;

    fn snapshot(&self) -> Result<SqliteSnap<'_>> {
        let pooled = self.readers.lock().map_err(|_| poisoned())?.pop();
        let conn = match pooled {
            Some(c) => c,
            None => connect(&self.path)?,
        };
        // A read transaction pins its snapshot at the first read; read one row explicitly.
        conn.execute_batch("BEGIN DEFERRED").map_err(io)?;
        conn.query_row("SELECT count(*) FROM meta", [], |r| r.get::<_, i64>(0))
            .map_err(io)?;
        Ok(SqliteSnap {
            conn: Some(conn),
            pool: &self.readers,
        })
    }

    fn apply(&self, batch: &Batch, expected: Lsn, lsn: Lsn, mode: Commit) -> Result<()> {
        let conn = self.writer.lock().map_err(|_| poisoned())?;
        let full = mode == Commit::Checkpoint;
        if full {
            conn.execute_batch("PRAGMA synchronous=FULL").map_err(io)?;
        }
        let result = (|| -> Result<()> {
            conn.execute_batch("BEGIN IMMEDIATE").map_err(io)?;
            let stored = stored_lsn(&conn)?;
            if stored != expected {
                return Err(lsn_conflict(expected, stored));
            }
            {
                let mut put = conn
                    .prepare_cached(
                        "INSERT INTO kv (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    )
                    .map_err(io)?;
                let mut del = conn
                    .prepare_cached("DELETE FROM kv WHERE k = ?1")
                    .map_err(io)?;
                for (k, v) in batch {
                    match v {
                        Some(v) => put.execute(params![k, v]).map_err(io)?,
                        None => del.execute(params![k]).map_err(io)?,
                    };
                }
                let lsn = i64::try_from(lsn.get()).map_err(io)?;
                conn.prepare_cached(
                    "INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                )
                .map_err(io)?
                .execute(params![LSN_KEY, lsn])
                .map_err(io)?;
            }
            conn.execute_batch("COMMIT").map_err(io)
        })();
        if result.is_err() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        if full {
            // The commit's outcome is already decided; failing to switch back only costs speed,
            // so it must not turn a committed checkpoint into an error (G2 finding 7).
            let _ = conn.execute_batch("PRAGMA synchronous=NORMAL");
        }
        result
    }

    fn format(&self) -> FormatStamp {
        FormatStamp::current(FORMAT)
    }
}
