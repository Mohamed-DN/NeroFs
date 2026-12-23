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
//! A failed commit makes the engine fail-stop (R-1.3-8): redb may have made the batch durable
//! anyway and refuses further writes until reopened, so the backend latches a flag, the failing
//! call returns an I/O error and every later `apply` returns [`ErrorKind::ReadOnly`]. Reads keep
//! working. The caller reopens the engine and replays the journal from the stored applied LSN.
//!
//! Open refuses a newer format or unknown incompatible features (INV-9) and a file whose data has
//! no format stamp. redb holds an exclusive file lock, so a second process cannot open the same
//! file; the compare-and-set on the applied LSN catches a second writer inside the process.
//!
//! redb writes the mark of a valid file last, and refuses a file without it. A new file is therefore
//! made under another name and gets its own name only when it is complete, so a process killed at any
//! moment of the first open leaves either no `metadata.redb` or a good one. This does not hold where the
//! file has to be made in place: in an existing empty file, behind a symbolic link without a target,
//! and on a file system without hard links.

use std::io;
use std::ops::Bound;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::Lsn;
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};
use redb::{
    CompactionMode, Database, Durability, ReadOnlyTable, ReadableDatabase, ReadableTable,
    ReadableTableMetadata, TableDefinition,
};

use crate::batch::{Backend, Batch, BatchEngine, Snapshot, lsn_conflict};
use crate::engine::{Commit, Entry, bounds_valid};

const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const LSN_KEY: &str = "applied_lsn";
const FORMAT_KEY: &str = "format";
/// File name of the database inside the metadata directory.
pub const FILE_NAME: &str = "metadata.redb";
/// The database while it is being created.
const NEW_FILE_NAME: &str = "metadata.redb.new";

/// What a file that is still being made is called: this and a number.
const NEW_FILE_PREFIX: &str = "metadata.redb.new-";

/// Format of the redb engine layout (two tables, keys above).
pub const REDB_FORMAT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// Default page cache of the engine (R-1.3-6).
///
/// This bounds redb's page cache only. The [`BatchEngine`] overlay of an open write transaction
/// and the dirty pages of a committing transaction are not bounded by it; callers bound the size
/// of a batch.
pub const DEFAULT_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// Options of [`open_with_options`].
#[derive(Debug, Clone, Copy)]
pub struct RedbOptions {
    /// Size of redb's page cache in bytes (see [`DEFAULT_CACHE_BYTES`] for what it bounds).
    pub cache_bytes: usize,
    /// Verify every page checksum and rebuild the allocator state at open. Reads the whole file,
    /// so it is off by default; without it a file altered outside redb is trusted at open.
    pub check_integrity_on_open: bool,
}

impl Default for RedbOptions {
    fn default() -> Self {
        Self {
            cache_bytes: DEFAULT_CACHE_BYTES,
            check_integrity_on_open: false,
        }
    }
}

fn io(e: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::Io, format!("metadata engine: {e}"))
}

/// Maps a redb error by meaning (the enums are `#[non_exhaustive]`: the catch-all is I/O).
fn map(e: impl Into<redb::Error>) -> Error {
    match e.into() {
        redb::Error::Corrupted(m) => Error::new(
            ErrorKind::Corrupt,
            format!("metadata file damaged ({m}); run integrity check"),
        ),
        redb::Error::TableTypeMismatch(_)
        | redb::Error::TableIsMultimap(_)
        | redb::Error::TableIsNotMultimap(_)
        | redb::Error::TypeDefinitionChanged(_) => Error::new(
            ErrorKind::Corrupt,
            "metadata file has tables of an unexpected type; run integrity check",
        ),
        redb::Error::UpgradeRequired(_) => Error::new(
            ErrorKind::UnsupportedFormat,
            "metadata file is in an old redb file format and must be upgraded",
        ),
        redb::Error::PreviousIo => Error::new(
            ErrorKind::ReadOnly,
            "metadata engine failed earlier; reopen it and replay the journal",
        ),
        redb::Error::DatabaseAlreadyOpen => io("the metadata file is already open (locked)"),
        other => io(other),
    }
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
    /// The file `db` is in.
    path: PathBuf,
    stamp: FormatStamp,
    /// Latched by a failed commit: later applies are refused (R-1.3-8).
    failed: AtomicBool,
    /// Test seam: the next commit is replaced by a failure.
    #[cfg(test)]
    fail_next_commit: AtomicBool,
}

impl std::fmt::Debug for RedbBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbBackend")
            .field("stamp", &self.stamp)
            .finish_non_exhaustive()
    }
}

/// Opens (or creates) the engine in directory `dir` with the default options.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for a newer format; [`ErrorKind::Corrupt`] for data without a
/// format stamp, malformed metadata or a damaged file; I/O errors (including another process
/// holding the file).
///
/// `catch_unwind` guards only the redb open call; see [`open_with_options`] for what covers later
/// panics on a corrupted file.
pub fn open(dir: &Path) -> Result<BatchEngine<RedbBackend>> {
    open_with_options(dir, &RedbOptions::default())
}

/// As [`open`], with an explicit cache size in bytes.
///
/// # Errors
///
/// As [`open`].
pub fn open_with_cache(dir: &Path, cache_bytes: usize) -> Result<BatchEngine<RedbBackend>> {
    open_with_options(
        dir,
        &RedbOptions {
            cache_bytes,
            ..RedbOptions::default()
        },
    )
}

/// As [`open`], with explicit [`RedbOptions`].
///
/// `catch_unwind` guards only the redb open call. A file altered after a successful open can still
/// make later reads or writes panic. That is covered by `check_integrity_on_open`, which is off by
/// default; the periodic scrub of the metadata file is deferred to Phase 2 step 2.5 (R-1.8-8, B-P2-02),
/// so until then such a panic is not turned into `Corrupt` by this function.
///
/// # Errors
///
/// As [`open`].
pub fn open_with_options(dir: &Path, options: &RedbOptions) -> Result<BatchEngine<RedbBackend>> {
    open_backend(dir, options).map(BatchEngine::new)
}

/// Makes `metadata.redb` in `dir` if nothing has that name. See the module documentation.
#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "the engine owns its file; this is its I/O seam"
)]
fn create_file(dir: &Path) -> Result<()> {
    let failed = |what: &str, e: io::Error| io(format!("{what} in {}: {e}", dir.display()));

    let path = dir.join(FILE_NAME);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        // An error here is an error of the open that follows.
        _ => return Ok(()),
    }
    // A name that no other process uses, whatever its process id.
    let mut number = 0u32;
    let new = loop {
        let new = dir.join(format!("{NEW_FILE_PREFIX}{number}"));
        match std::fs::File::create_new(&new) {
            Ok(_) => break new,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && number < 10_000 => number += 1,
            Err(e) => return Err(failed("cannot create the metadata file", e)),
        }
    };
    let made = Database::create(&new)
        .map_err(map)
        .and_then(|db| check_or_init_format(&db).map(drop))
        // A link never replaces a file, unlike a rename.
        .and_then(|()| match std::fs::hard_link(&new, &path) {
            Ok(()) => Ok(()),
            // Another process was faster, and may have removed this file. The open that follows deals
            // with what is there.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::NotFound
                ) =>
            {
                Ok(())
            }
            // The open that follows makes the file in place.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
                ) =>
            {
                tracing::warn!(
                    error = %e,
                    "no hard links here: a kill during this first start can leave a metadata file \
                     that does not open"
                );
                Ok(())
            }
            Err(e) => Err(failed("cannot name the new metadata file", e)),
        });
    // If this fails, the open that follows removes it, or the next one.
    let _ = std::fs::remove_file(&new);
    made
}

/// Removes what killed processes left while they made the file. Only for a process that has
/// `metadata.redb` open: nobody else can need these files then.
#[expect(
    clippy::disallowed_methods,
    reason = "the engine owns its file; this is its I/O seam"
)]
fn remove_unfinished_files(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        // Only what `create_file` makes: a person may have put a copy beside it.
        let ours = name
            .to_str()
            .and_then(|n| n.strip_prefix(NEW_FILE_PREFIX))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if !ours {
            continue;
        }
        match std::fs::remove_file(entry.path()) {
            Ok(()) => tracing::info!(file = ?name, "removed an unfinished metadata file"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(file = ?name, error = %e, "cannot remove an unfinished metadata file");
            }
        }
    }
}

/// Makes the name of the file durable: without it, a power cut could take away the whole file.
#[cfg_attr(
    unix,
    expect(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "the engine owns its file; this is its I/O seam"
    )
)]
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io(format!("cannot sync {}: {e}", dir.display())))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn open_backend(dir: &Path, options: &RedbOptions) -> Result<RedbBackend> {
    create_file(dir)?;
    let path = dir.join(FILE_NAME);
    create_whole(dir, &path)?;
    // A plain redb open trusts a cleanly closed file and may panic on one altered outside redb;
    // the workspace profiles unwind (no panic=abort), so a panic becomes a Corrupt error.
    let opened = catch_unwind(AssertUnwindSafe(|| {
        Database::builder()
            .set_cache_size(options.cache_bytes)
            .set_check_integrity_on_open(options.check_integrity_on_open)
            .create(&path)
    }));
    let db = match opened {
        Ok(result) => result.map_err(map)?,
        Err(payload) => {
            let detail = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned());
            return Err(Error::new(
                ErrorKind::Corrupt,
                match detail {
                    Some(d) => format!("metadata file damaged ({d}); run integrity check"),
                    None => "metadata file damaged; run integrity check".to_owned(),
                },
            ));
        }
    };
    let stamp = check_or_init_format(&db)?;
    remove_unfinished_files(dir);
    sync_dir(dir)?;
    let mut backend = RedbBackend {
        db,
        path,
        stamp,
        failed: AtomicBool::new(false),
        #[cfg(test)]
        fail_next_commit: AtomicBool::new(false),
    };
    if !backend.give_back_unused_space()? {
        // The compaction stopped half way. Each of its steps is a commit of its own, so the file
        // is intact, but redb refuses to go on with it until it is opened again.
        let path = backend.path.clone();
        drop(backend.db);
        backend.db = Database::builder()
            .set_cache_size(options.cache_bytes)
            .create(&path)
            .map_err(map)?;
    }
    Ok(backend)
}

/// Creates the database at `path` if there is none, under another name first: a crash in the middle
/// must not leave a file that cannot be opened.
#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "this module is the I/O seam of the engine (B-P2-04)"
)]
fn create_whole(dir: &Path, path: &Path) -> Result<()> {
    let io = |e: std::io::Error| {
        Error::new(ErrorKind::Io, "cannot create the metadata file").with_source(e)
    };
    let new = dir.join(NEW_FILE_NAME);
    // Of an attempt that was interrupted: a half-made file, or a second name of the database.
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
        _ => {}
    }
    if std::fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    check_or_init_format(&Database::create(&new).map_err(map)?)?;
    std::fs::File::open(&new)
        .and_then(|f| f.sync_all())
        .map_err(io)?;
    // Not `rename`: that would replace a database that another process created meanwhile.
    std::fs::hard_link(&new, path).map_err(io)?;
    std::fs::remove_file(&new).map_err(io)?;
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io)
}

fn check_or_init_format(db: &Database) -> Result<FormatStamp> {
    let mut tx = db.begin_write().map_err(map)?;
    tx.set_durability(Durability::Immediate).map_err(map)?;
    let (stamp, init) = {
        let kv = tx.open_table(KV).map_err(map)?;
        let mut meta = tx.open_table(META).map_err(map)?;
        let stored = meta
            .get(FORMAT_KEY)
            .map_err(map)?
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
                (stamp, false)
            }
            None => {
                let has_data =
                    !kv.is_empty().map_err(map)? || meta.get(LSN_KEY).map_err(map)?.is_some();
                if has_data {
                    return Err(Error::new(
                        ErrorKind::Corrupt,
                        "metadata file has data but no format stamp",
                    ));
                }
                let stamp = FormatStamp::current(REDB_FORMAT);
                meta.insert(FORMAT_KEY, stamp.encode().as_slice())
                    .map_err(map)?;
                (stamp, true)
            }
        }
    };
    // Only the first open of a new file writes (the stamp); otherwise dropping aborts.
    if init {
        tx.commit().map_err(map)?;
    }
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
        Ok(self.kv.get(key).map_err(map)?.map(|v| v.value().to_vec()))
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) || limit == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for item in self.kv.range((start, end)).map_err(map)? {
            let (k, v) = item.map_err(map)?;
            out.push((k.value().to_vec(), v.value().to_vec()));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        let raw = self.meta.get(LSN_KEY).map_err(map)?;
        decode_lsn(raw.as_ref().map(|v| v.value()))
    }
}

impl RedbBackend {
    /// Latches the fail-stop flag and returns the error the failing call reports, with the kind
    /// of `cause` (an error classified as Corrupt stays Corrupt; unclassified ones are Io).
    fn latch(&self, cause: Error) -> Error {
        self.failed.store(true, Ordering::Release);
        Error::new(
            cause.kind(),
            format!(
                "metadata write failed ({cause}); the batch may or may not be durable; reopen the engine and replay the journal"
            ),
        )
    }

    /// Compacts the file if its file system is nearly full and much of the file is unused: removed
    /// rows leave room inside the file that large rows cannot always use, and the file shrinks by
    /// itself only when its end is free. Returns `false` if the compaction failed.
    ///
    /// It rewrites the used part of the file, however long that takes, so it runs only if it can
    /// give back a reserve and the free room is either below two reserves or less than that.
    fn give_back_unused_space(&mut self) -> Result<bool> {
        let Some(room) = self.host_room()? else {
            return Ok(true);
        };
        let reserve = room.reserve_bytes();
        let enough = |reusable: u64| room.avail_bytes >= reserve.saturating_mul(2).max(reusable);
        // At most the whole file is unused. Finding out how much reads all of it, so not on a file
        // system with room.
        #[expect(
            clippy::disallowed_methods,
            reason = "this file is the I/O seam (B-P2-04)"
        )]
        let file_bytes = std::fs::metadata(&self.path).map_or(u64::MAX, |m| m.len());
        if enough(file_bytes) {
            return Ok(true);
        }
        let reusable = self.reusable_bytes()?;
        if reusable < reserve || enough(reusable) {
            return Ok(true);
        }
        let file = self.path.display();
        tracing::info!(
            %file,
            available_bytes = room.avail_bytes,
            reusable_bytes = reusable,
            "compacting the metadata file, its file system is nearly full; this may take minutes"
        );
        let result = self.db.compact(CompactionMode::Balanced);
        let available_bytes = self.host_room()?.map_or(0, |r| r.avail_bytes);
        match &result {
            Ok(_) => tracing::info!(%file, available_bytes, "metadata file compacted"),
            Err(error) => tracing::warn!(
                %file, available_bytes, %error,
                "metadata file not compacted; it is intact, the dataset opens with less room"
            ),
        }
        Ok(result.is_ok())
    }

    /// Fail-stop on a redb error inside `apply` (commit or any mid-batch operation).
    fn stop(&self, e: impl Into<redb::Error>) -> Error {
        self.latch(map(e))
    }
}

impl Backend for RedbBackend {
    type Snapshot<'a> = RedbSnap;

    fn snapshot(&self) -> Result<RedbSnap> {
        let tx = self.db.begin_read().map_err(map)?;
        Ok(RedbSnap {
            kv: tx.open_table(KV).map_err(map)?,
            meta: tx.open_table(META).map_err(map)?,
        })
    }

    fn apply(&self, batch: &Batch, expected: Lsn, lsn: Lsn, mode: Commit) -> Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "metadata engine stopped after a failed commit; reopen it and replay the journal",
            ));
        }
        let mut tx = self.db.begin_write().map_err(|e| self.stop(e))?;
        tx.set_durability(match mode {
            Commit::Lazy => Durability::None,
            Commit::Checkpoint => Durability::Immediate,
        })
        .map_err(|e| self.stop(e))?;
        {
            let mut meta = tx.open_table(META).map_err(|e| self.stop(e))?;
            let stored = {
                let raw = meta.get(LSN_KEY).map_err(|e| self.stop(e))?;
                decode_lsn(raw.as_ref().map(|v| v.value()))?
            };
            if stored != expected {
                return Err(lsn_conflict(expected, stored));
            }
            meta.insert(LSN_KEY, lsn.get().to_be_bytes().as_slice())
                .map_err(|e| self.stop(e))?;
            let mut kv = tx.open_table(KV).map_err(|e| self.stop(e))?;
            for (k, v) in batch {
                match v {
                    Some(v) => {
                        kv.insert(k.as_slice(), v.as_slice())
                            .map_err(|e| self.stop(e))?;
                    }
                    None => {
                        kv.remove(k.as_slice()).map_err(|e| self.stop(e))?;
                    }
                }
            }
        }
        // Dropping an uncommitted transaction aborts it, so an error above leaves nothing. A
        // failed commit may still have made the batch durable, so it stops the engine (R-1.3-8).
        #[cfg(test)]
        if self.fail_next_commit.swap(false, Ordering::AcqRel) {
            drop(tx);
            return Err(self.latch(io("injected commit failure")));
        }
        tx.commit().map_err(|e| self.stop(e))
    }

    fn format(&self) -> FormatStamp {
        self.stamp
    }

    #[cfg(target_os = "linux")]
    fn host_room(&self) -> Result<Option<HostRoom>> {
        let fs = rustix::fs::statvfs(&self.path).map_err(io)?;
        let file = rustix::fs::stat(&self.path).map_err(io)?;
        let unlimited = fs.f_files == 0;
        Ok(Some(HostRoom {
            total_bytes: fs.f_blocks.saturating_mul(fs.f_frsize),
            avail_bytes: fs.f_bavail.saturating_mul(fs.f_frsize),
            block_bytes: fs.f_frsize,
            total_files: if unlimited { u64::MAX } else { fs.f_files },
            avail_files: if unlimited { u64::MAX } else { fs.f_favail },
            device: file.st_dev,
        }))
    }

    /// The host blocks of the file that no page in use needs. Parts of the file that were never
    /// written have no blocks and are not counted. Walks every page.
    #[cfg(target_os = "linux")]
    fn reusable_bytes(&self) -> Result<u64> {
        /// `st_blocks` counts these whatever the block size is.
        const STAT_BLOCK: u64 = 512;
        let tx = self.db.begin_write().map_err(map)?;
        let stats = tx.stats().map_err(map)?;
        tx.abort().map_err(map)?;
        let file = rustix::fs::stat(&self.path).map_err(io)?;
        let held = u64::try_from(file.st_blocks)
            .unwrap_or(0)
            .saturating_mul(STAT_BLOCK);
        let used = stats
            .allocated_pages()
            .saturating_mul(stats.page_size() as u64);
        Ok(held.saturating_sub(used))
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "redb engine unit tests inspect the real metadata.redb file"
)]
mod tests {
    use super::{
        FORMAT_KEY, META, RedbOptions, open, open_backend, open_with_cache, open_with_options,
    };
    use crate::conformance;
    use crate::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
    use nerofs_core::ErrorKind;
    use nerofs_core::id::Lsn;

    /// What removed rows leave in the file is reported as reusable.
    #[cfg(target_os = "linux")]
    #[test]
    fn removed_rows_leave_reusable_bytes() {
        let d = tempfile::tempdir().unwrap();
        let e = open(d.path()).unwrap();
        let room = e.host_room().unwrap().unwrap();
        assert!(room.total_bytes >= room.avail_bytes && room.block_bytes > 0);
        let rows = 2_000u32;
        let mut w = e.write().unwrap();
        for n in 0..rows {
            w.put(&n.to_be_bytes(), &[7; 1_000]).unwrap();
        }
        w.commit(Commit::Checkpoint).unwrap();
        let full = e.reusable_bytes().unwrap();
        let mut w = e.write().unwrap();
        for n in 0..rows {
            w.delete(&n.to_be_bytes()).unwrap();
        }
        w.commit(Commit::Checkpoint).unwrap();
        // The pages of a commit are free once the next one is durable.
        for _ in 0..2 {
            let mut w = e.write().unwrap();
            w.put(b"x", b"y").unwrap();
            w.commit(Commit::Checkpoint).unwrap();
        }
        let empty = e.reusable_bytes().unwrap();
        println!("reusable: {full} full, {empty} empty");
        assert!(empty > full && empty > 500_000, "{full} {empty}");
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[test]
    fn an_unfinished_new_file_is_made_again() {
        let d = tempfile::tempdir().unwrap();
        // As redb leaves it when it is killed before the mark of a valid file.
        let left = d.path().join(format!("{}0", super::NEW_FILE_PREFIX));
        std::fs::write(&left, vec![0; 1 << 20]).unwrap();
        let e = open(d.path()).unwrap();
        assert_eq!(names(d.path()), [super::FILE_NAME]);
        let mut w = e.write().unwrap();
        w.put(b"a", b"b").unwrap();
        w.commit(Commit::Checkpoint).unwrap();
        drop(e);
        let e = open(d.path()).unwrap();
        assert_eq!(e.read().unwrap().get(b"a").unwrap().unwrap(), b"b");
        assert_eq!(names(d.path()), [super::FILE_NAME]);
    }

    /// A process killed between the link and the removal of the first name leaves two names.
    #[test]
    fn a_second_name_of_the_file_goes_at_the_next_open() {
        let d = tempfile::tempdir().unwrap();
        let e = open(d.path()).unwrap();
        let mut w = e.write().unwrap();
        w.put(b"a", b"b").unwrap();
        w.commit(Commit::Checkpoint).unwrap();
        drop(e);
        let second = d.path().join(format!("{}0", super::NEW_FILE_PREFIX));
        std::fs::hard_link(d.path().join(super::FILE_NAME), &second).unwrap();
        let e = open(d.path()).unwrap();
        assert_eq!(names(d.path()), [super::FILE_NAME]);
        assert_eq!(e.read().unwrap().get(b"a").unwrap().unwrap(), b"b");
        drop(e);
        // A copy that a person named alike stays.
        let copy = format!("{}from-backup", super::NEW_FILE_PREFIX);
        std::fs::write(d.path().join(&copy), b"copy").unwrap();
        drop(open(d.path()).unwrap());
        assert!(names(d.path()).contains(&copy));
    }

    /// One of the openers wins, and the others say that the file is in use.
    #[test]
    fn openers_of_a_new_engine_do_not_disturb_each_other() {
        for _ in 0..50 {
            let d = tempfile::tempdir().unwrap();
            let start = std::sync::Barrier::new(4);
            let opened: Vec<_> = std::thread::scope(|t| {
                let threads: Vec<_> = (0..4)
                    .map(|_| {
                        t.spawn(|| {
                            start.wait();
                            let e = open(d.path());
                            // Keeps a winner open until everyone has tried.
                            start.wait();
                            e.map(drop).map_err(|e| e.to_string())
                        })
                    })
                    .collect();
                threads.into_iter().map(|t| t.join().unwrap()).collect()
            });
            let won = opened.iter().filter(|r| r.is_ok()).count();
            assert_eq!(won, 1, "{opened:?}");
            for e in opened.into_iter().filter_map(Result::err) {
                assert!(e.contains("already open"), "{e}");
            }
            open(d.path()).unwrap();
            assert_eq!(names(d.path()), [super::FILE_NAME]);
        }
    }

    /// A file under the real name is never taken for an unfinished one: it may be all that is left
    /// of a dataset.
    #[test]
    fn a_file_without_the_mark_is_refused_and_kept() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(super::FILE_NAME);
        std::fs::write(&path, vec![0; 1 << 20]).unwrap();
        assert!(open(d.path()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), vec![0; 1 << 20]);
    }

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

    #[test]
    fn failed_commit_stops_the_engine_but_reads_continue() {
        use crate::batch::{Backend, Batch, Snapshot};
        use std::sync::atomic::Ordering;
        let d = tempfile::tempdir().unwrap();
        let backend = open_backend(d.path(), &RedbOptions::default()).unwrap();
        let mut batch = Batch::new();
        batch.insert(b"a".to_vec(), Some(b"1".to_vec()));
        backend
            .apply(&batch, Lsn::ZERO, Lsn::new(1), Commit::Lazy)
            .unwrap();

        backend.fail_next_commit.store(true, Ordering::Release);
        batch.insert(b"b".to_vec(), Some(b"2".to_vec()));
        let e = backend
            .apply(&batch, Lsn::new(1), Lsn::new(2), Commit::Checkpoint)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io, "{e}");
        // every later apply is refused, even a valid one
        let e = backend
            .apply(&Batch::new(), Lsn::new(1), Lsn::new(2), Commit::Lazy)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::ReadOnly, "{e}");
        // reads still work and show the last good state
        let snap = backend.snapshot().unwrap();
        assert_eq!(snap.get(b"a").unwrap(), Some(b"1".to_vec()));
        assert_eq!(snap.get(b"b").unwrap(), None);
        assert_eq!(snap.applied_lsn().unwrap(), Lsn::new(1));
        drop(snap);
        drop(backend);
        // reopening clears the stop
        let e = open(d.path()).unwrap();
        let mut w = e.write().unwrap();
        w.set_applied_lsn(Lsn::new(2)).unwrap();
        w.commit(Commit::Lazy).unwrap();
    }

    #[test]
    fn reopening_an_initialized_file_does_not_commit() {
        use crate::engine::ReadTxn;
        let d = tempfile::tempdir().unwrap();
        drop(open(d.path()).unwrap());
        let path = d.path().join(super::FILE_NAME);
        let len = std::fs::metadata(&path).unwrap().len();
        for _ in 0..3 {
            let e = open(d.path()).unwrap();
            assert_eq!(e.read().unwrap().applied_lsn().unwrap(), Lsn::ZERO);
        }
        // redb may touch its header on open; a commit per open would grow the file over time
        assert_eq!(len, std::fs::metadata(&path).unwrap().len());
    }

    #[test]
    fn damaged_file_is_reported_not_trusted() {
        let d = tempfile::tempdir().unwrap();
        {
            let e = open(d.path()).unwrap();
            let mut w = e.write().unwrap();
            for i in 0..200u32 {
                w.put(&i.to_be_bytes(), &[7u8; 512]).unwrap();
            }
            w.set_applied_lsn(Lsn::new(1)).unwrap();
            w.commit(Commit::Checkpoint).unwrap();
        }
        let path = d.path().join(super::FILE_NAME);
        let mut bytes = std::fs::read(&path).unwrap();
        // damage the data pages (leave the first pages with the super-header)
        for b in bytes.iter_mut().skip(4096 * 4) {
            *b ^= 0xA5;
        }
        std::fs::write(&path, &bytes).unwrap();
        let strict = RedbOptions {
            check_integrity_on_open: true,
            ..RedbOptions::default()
        };
        // never a panic; with the check it is a Corrupt error, without it either outcome is a
        // clean Result
        let e = open_with_options(d.path(), &strict).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        let _ = open(d.path());
    }

    #[test]
    fn a_creation_that_a_crash_interrupted_is_repeated() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(super::NEW_FILE_NAME), b"half a file").unwrap();
        drop(open(dir.path()).unwrap());
        assert!(!dir.path().join(super::NEW_FILE_NAME).exists());
        drop(open(dir.path()).unwrap());
        // Interrupted later: the finished database has both names.
        let new = dir.path().join(super::NEW_FILE_NAME);
        std::fs::hard_link(dir.path().join(super::FILE_NAME), &new).unwrap();
        drop(open(dir.path()).unwrap());
        assert!(!new.exists());
        // A database that is there is never replaced.
        super::create_whole(dir.path(), &dir.path().join(super::FILE_NAME)).unwrap();
        drop(open(dir.path()).unwrap());
    }
}
