// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The production metadata engine: redb 5 (WP-1.3c; choice in `plan/phase-1/reports/
//! metadata-engine-spike.md` and the ADR-0004 amendment).
//!
//! One file `metadata.redb` with two tables: `kv` (user keys) and `meta` (`applied_lsn` as 8
//! big-endian bytes, `format` as an encoded [`FormatStamp`], and an empty `rolled_back` while a
//! rollback is not dealt with). While an open goes back to an older commit, a small note about it lies
//! beside the file (`metadata.redb.rolled-back`). `Commit::Lazy` uses
//! `Durability::None` (a crash returns to the last durable commit, which is at or after the last
//! checkpoint); `Commit::Checkpoint` uses `Durability::Immediate`.
//!
//! A failed commit makes the engine fail-stop (R-1.3-8): redb may have made the batch durable
//! anyway and refuses further writes until reopened, so the backend latches a flag, the failing
//! call returns an I/O error and every later `apply` returns [`ErrorKind::ReadOnly`]. Reads that
//! redb can answer from memory still work after a real write or sync failure; one that needs the
//! file returns `ReadOnly`. The caller reopens the engine and replays the journal from the stored
//! applied LSN.
//!
//! Damage (WP-2.5b §7): redb works on a file that checks every block it reads
//! (`checked_backend.rs`), and the file is checked completely on an in-memory view before it is
//! opened for writing. Damage and redb panics latch the engine: every later call returns
//! [`ErrorKind::Corrupt`] and nothing more is written, not even at close.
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

mod copy;

use std::io;
use std::ops::Bound;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};

use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::Lsn;
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};
use redb::{
    CompactionMode, Database, DatabaseError, Durability, ReadOnlyTable, ReadableDatabase,
    ReadableTable, ReadableTableMetadata, RepairSession, TableDefinition, TableError,
};

use crate::batch::{Backend, Batch, BatchEngine, Snapshot, lsn_conflict};
use crate::checked_backend::{
    CheckedBackend, CheckedFile, CowView, Health, Medium, RawFile, Upkeep, ViewBackend,
};
#[cfg(any(test, feature = "test-util"))]
pub(crate) use copy::write_rows;

use crate::engine::{Commit, Entry, MetaScrubStep, OpenReport, bounds_valid};

const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const LSN_KEY: &str = "applied_lsn";
const FORMAT_KEY: &str = "format";
/// Present from the open that found a rollback until the next protected checkpoint. redb itself
/// forgets the lost commit as soon as it has repaired the file.
const ROLLED_BACK_KEY: &str = "rolled_back";
/// File name of the database inside the metadata directory.
pub const FILE_NAME: &str = "metadata.redb";

/// What a file that is still being made is called: this and a number.
const NEW_FILE_PREFIX: &str = "metadata.redb.new-";

/// Beside the database while an open goes back to an older commit: the applied LSN of that commit,
/// in the form of [`RollbackNote::text`]. redb writes over the only trace of the lost commit before
/// [`ROLLED_BACK_KEY`] can be stored.
const ROLLBACK_NOTE: &str = "metadata.redb.rolled-back";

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

/// Largest redb cache of a check view.
const VIEW_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Default memory for the pages that recovery changes while a file is checked (*tune*).
pub const DEFAULT_CHECK_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Options of [`open_with_options`].
#[derive(Debug, Clone, Copy)]
pub struct RedbOptions {
    /// Size of redb's page cache in bytes (see [`DEFAULT_CACHE_BYTES`] for what it bounds).
    pub cache_bytes: usize,
    /// Check every page checksum on an in-memory view before the file is opened for writing; a
    /// file that fails is refused with its bytes unchanged. Reads the whole file. On by default
    /// (WP-2.5b D2); without it a file altered outside redb is trusted at open.
    pub check_integrity_on_open: bool,
    /// Compare every block read from the file with a hash kept in memory (4 MiB per GiB of
    /// metadata). On by default. Off is meant only for control runs of the corruption tests:
    /// redb alone does not notice a page damaged while it runs.
    pub check_blocks: bool,
    /// Memory for the pages that recovery changes on the view. A file that needs more is
    /// inconclusive. The list of the changes may take as much again; without room for it the open
    /// reads the file once more.
    pub check_memory_bytes: usize,
    /// Open the file although the check was inconclusive. The operator's explicit decision; it
    /// never overrides a check that failed.
    pub open_if_inconclusive: bool,
}

impl Default for RedbOptions {
    fn default() -> Self {
        Self {
            cache_bytes: DEFAULT_CACHE_BYTES,
            check_integrity_on_open: true,
            check_blocks: true,
            check_memory_bytes: DEFAULT_CHECK_MEMORY_BYTES,
            open_if_inconclusive: false,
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
        // A file that is not a redb database, a block that failed its check, or a page number
        // that points beyond the end of the file.
        redb::Error::Io(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof
            ) =>
        {
            Error::new(
                ErrorKind::Corrupt,
                format!("metadata file damaged ({e}); run integrity check"),
            )
        }
        redb::Error::Io(e) => {
            // The text of the other I/O errors, and the cause for whoever asks for a full disk.
            let text = redb::Error::Io(std::io::Error::new(e.kind(), e.to_string())).to_string();
            io(text).with_source(e)
        }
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
    /// `None` only while the backend is being dropped.
    db: Option<Database>,
    /// The file `db` is in; `None` over another medium (tests).
    path: Option<PathBuf>,
    stamp: FormatStamp,
    report: OpenReport,
    health: Arc<Health>,
    file: Arc<dyn Upkeep>,
    readers: Mutex<Generations>,
    /// Latched by a failed commit: later applies are refused (R-1.3-8).
    failed: AtomicBool,
    /// [`ROLLED_BACK_KEY`] is stored.
    rollback_open: AtomicBool,
    shared: RwLock<Shared>,
}

/// The read transaction that the snapshots of one committed state share. Opening one takes a lock
/// of redb that all readers have in common and looks both tables up, which costs a reader more than
/// the rows it wants.
#[derive(Default)]
struct Shared {
    /// Changes when a commit ends.
    epoch: u64,
    /// Kept while the next commit runs: the lock of redb is the one under which a commit allocates and
    /// frees each of its pages, so readers that needed it then would wait for most of the commit. The
    /// pages that only the state before needs are freed by the commit after it.
    tables: Option<Arc<Tables>>,
}

impl Shared {
    /// Shares `tables`, taken since `epoch` began, or gives back those that another thread shared
    /// meanwhile: of two taken while a commit runs only one may hold that commit, and nobody may see it
    /// come and go. `None` if a commit ended since then. `tables` may then be older than that commit, or
    /// newer than what is shared now, so they are of no use to anybody.
    fn offer(shared: &RwLock<Self>, epoch: u64, tables: Arc<Tables>) -> Option<Arc<Tables>> {
        let mut shared = shared.write().unwrap_or_else(PoisonError::into_inner);
        (shared.epoch == epoch).then(|| Arc::clone(shared.tables.get_or_insert(tables)))
    }

    /// Ends the sharing: the next snapshot opens a transaction of its own.
    fn end(shared: &RwLock<Self>) {
        let mut shared = shared.write().unwrap_or_else(PoisonError::into_inner);
        shared.epoch = shared.epoch.wrapping_add(1);
        let tables = shared.tables.take();
        drop(shared);
        drop(tables);
    }
}

/// Ends the sharing when dropped, so that whoever asks after the commit gets its state.
struct Committing<'a>(&'a RwLock<Shared>);

impl Drop for Committing<'_> {
    fn drop(&mut self) {
        Shared::end(self.0);
    }
}

impl std::fmt::Debug for RedbBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbBackend")
            .field("stamp", &self.stamp)
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

impl Drop for RedbBackend {
    /// Closing commits and reads pages, so it can panic too. After damage it writes nothing.
    fn drop(&mut self) {
        let db = self.db.take();
        let shared = std::mem::take(&mut self.shared);
        // One at a time: a second panic while the first unwinds would end the process.
        let ended = catch_unwind(AssertUnwindSafe(|| drop(shared)));
        let closed = catch_unwind(AssertUnwindSafe(|| drop(db)));
        if ended.is_err() || closed.is_err() {
            self.file.release();
        }
    }
}

/// Opens (or creates) the engine in directory `dir` with the default options: the file is checked
/// first, and every block is checked when it is read.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for a newer format; [`ErrorKind::Corrupt`] for data without a
/// format stamp, malformed metadata or a damaged file (its bytes are then unchanged);
/// [`ErrorKind::InvalidConfig`] if the check needs more than
/// [`RedbOptions::check_memory_bytes`]; I/O errors (including another process holding the file).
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
/// # Errors
///
/// As [`open`].
pub fn open_with_options(dir: &Path, options: &RedbOptions) -> Result<BatchEngine<RedbBackend>> {
    open_backend(dir, options).map(BatchEngine::new)
}

/// Checks the metadata file of a closed dataset without changing it. The file stays locked while
/// this runs.
///
/// # Errors
///
/// As [`open`]; [`ErrorKind::Io`] if there is no metadata file.
pub fn check_closed(dir: &Path, options: &RedbOptions) -> Result<OpenReport> {
    let raw = RawFile::open(&dir.join(FILE_NAME), false).map_err(io)?;
    let health = Arc::new(Health::default());
    let file = CheckedFile::open(raw, Arc::clone(&health), true)?;
    let checked = check_on_view(&file, &health, options, false);
    file.release();
    let (mut report, state, _) = checked?;
    report.rolled_back |= state.is_some() && RollbackNote::new(dir).read() == state;
    Ok(report)
}

/// Makes `metadata.redb` in `dir` if nothing has that name. See the module documentation.
#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "the engine owns its file; this is its I/O seam"
)]
fn create_file(dir: &Path) -> Result<()> {
    let failed =
        |what: &str, e: io::Error| io(format!("{what} in {}: {e}", dir.display())).with_source(e);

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
        .map_err(|e| io(format!("cannot sync {}: {e}", dir.display())).with_source(e))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// The file [`ROLLBACK_NOTE`]. Only for a process that has the database locked.
///
/// Nothing that goes wrong here stops an open: a dataset that does not start would be worse than a
/// rollback that only this open reports.
struct RollbackNote {
    dir: PathBuf,
}

#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "the engine owns its file; this is its I/O seam"
)]
impl RollbackNote {
    fn new(dir: &Path) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(ROLLBACK_NOTE)
    }

    fn text(applied: Lsn) -> String {
        format!("applied_lsn {}\n", applied.get())
    }

    /// The state that the database went back to. A note that is not whole was never synced, so redb
    /// has not changed the database since: the open finds the rollback again by itself.
    fn read(&self) -> Option<Lsn> {
        let bytes = match std::fs::read(self.path()) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => {
                tracing::warn!(file = %self.path().display(), error = %e, "cannot read a note about a lost commit");
                return None;
            }
        };
        let applied = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|t| t.strip_prefix("applied_lsn "))
            .and_then(|t| t.trim_end().parse().ok())
            .map(Lsn::new)
            .filter(|applied| Self::text(*applied).as_bytes() == bytes);
        if applied.is_none() {
            tracing::warn!(file = %self.path().display(), "ignoring an unfinished note");
        }
        applied
    }

    /// Makes a note of `applied` durable. `noted` is what [`Self::read`] found.
    fn keep(&self, noted: Option<Lsn>, applied: Lsn) {
        let kept = if noted == Some(applied) {
            // Whole, but maybe not synced: its process can have ended in between. It is not written
            // again, because a full disk would then take it away.
            std::fs::File::open(self.path()).and_then(|f| f.sync_all())
        } else {
            self.write(applied)
        };
        if let Err(e) = kept.map_err(io).and_then(|()| sync_dir(&self.dir)) {
            tracing::warn!(
                error = %e,
                "cannot note that the newest commit is lost: if this process ends before the file is \
                 repaired, the next start does not tell of it"
            );
        }
    }

    fn write(&self, applied: Lsn) -> io::Result<()> {
        use std::io::Write as _;

        self.remove();
        let mut file = std::fs::File::create_new(self.path())?;
        file.write_all(Self::text(applied).as_bytes())?;
        file.sync_all()
    }

    /// Durable when this returns: a note that came back would tell of an old rollback again.
    fn remove(&self) {
        let removed = match std::fs::remove_file(self.path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            removed => removed.map_err(io),
        };
        if let Err(e) = removed.and_then(|()| sync_dir(&self.dir)) {
            tracing::warn!(file = %self.path().display(), error = %e, "cannot remove a note about a lost commit");
        }
    }
}

/// About where a file with `used` bytes ends after a compaction, rather too far: pages that find no
/// gap of their size stay where they are. Never behind its end now: a compaction makes no file longer.
fn compacted_end(used: u64, reserve: u64, file_bytes: u64) -> u64 {
    let end = used.saturating_add(used / 8).saturating_add(reserve / 2);
    end.min(file_bytes)
}

/// Whether a compaction can end. It moves pages to the lowest free places, and the file may have
/// `unbacked` bytes there that were never written: they take room before the end of the file gives any
/// back. A compaction that fails keeps that room, so the dataset would be left with none at all. Without
/// such gaps it works on a full disk too, and is then the only way to get the room back.
const fn compaction_fits(avail: u64, reserve: u64, unbacked: u64) -> bool {
    unbacked == 0 || avail >= unbacked.saturating_add(reserve / 8)
}

fn open_backend(dir: &Path, options: &RedbOptions) -> Result<RedbBackend> {
    create_file(dir)?;
    let path = dir.join(FILE_NAME);
    let note = RollbackNote::new(dir);
    let open_file = |compacted| -> Result<RedbBackend> {
        let file = || RawFile::open(&path, true).map_err(io);
        let mut backend = open_with_or_without_room(file, options, compacted, Some(&note))?;
        backend.path = Some(path.clone());
        Ok(backend)
    };
    let mut backend = open_file(None)?;
    remove_unfinished_files(dir);
    sync_dir(dir)?;
    // A malformed one is for the caller to find; it only turns the comparison below off.
    let applied = backend.snapshot()?.applied_lsn().ok();
    if !backend.give_back_unused_space()? {
        // The compaction stopped half way. Each of its steps is a commit of its own, so the file is
        // intact, but neither redb nor the checks go on with it until it is opened again.
        drop(backend);
        backend = open_file(applied)?;
    }
    Ok(backend)
}

/// As [`open_on`]. If the repair that was made in memory finds no room on the file, redb makes its own
/// there, which takes less: a limit that the file system does not tell must not keep the dataset closed.
fn open_with_or_without_room<M: Medium>(
    medium: impl Fn() -> Result<M>,
    options: &RedbOptions,
    compacted: Option<Lsn>,
    note: Option<&RollbackNote>,
) -> Result<RedbBackend> {
    let opened = open_on(medium()?, options, compacted, note, true);
    match opened {
        Err(e) if lacks_room(&e) => open_on(medium()?, options, compacted, note, false),
        opened => opened,
    }
}

fn lacks_room(e: &Error) -> bool {
    let mut cause = std::error::Error::source(e);
    while let Some(e) = cause {
        if let Some(e) = e.downcast_ref::<std::io::Error>() {
            return matches!(
                e.kind(),
                std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
            );
        }
        cause = e.source();
    }
    false
}

/// `compacted` is the applied LSN of a file whose compaction just failed in this process. The commit
/// it was writing is then no loss: every commit of a compaction holds the same state.
///
/// Without a `note` a rollback stays unknown if the process ends during the repair. For `redo` see
/// [`check_on_view`].
fn open_on<M: Medium>(
    medium: M,
    options: &RedbOptions,
    compacted: Option<Lsn>,
    note: Option<&RollbackNote>,
    redo: bool,
) -> Result<RedbBackend> {
    let health = Arc::new(Health::default());
    // Locks the file; the lock is kept from here until the engine closes.
    let file = CheckedFile::open(medium, Arc::clone(&health), options.check_blocks)?;
    let opened = open_locked(&file, &health, options, compacted, note, redo);
    match opened {
        Ok((db, stamp, report)) => Ok(RedbBackend {
            db: Some(db),
            path: None,
            stamp,
            report,
            health,
            file,
            readers: Mutex::default(),
            failed: AtomicBool::new(false),
            rollback_open: AtomicBool::new(report.rolled_back),
            shared: RwLock::default(),
        }),
        Err(e) => {
            file.release();
            Err(e)
        }
    }
}

fn open_locked<M: Medium>(
    file: &Arc<CheckedFile<M>>,
    health: &Health,
    options: &RedbOptions,
    compacted: Option<Lsn>,
    note: Option<&RollbackNote>,
    redo: bool,
) -> Result<(Database, FormatStamp, OpenReport)> {
    let (mut report, state, recovered) = if options.check_integrity_on_open {
        check_on_view(file, health, options, redo)?
    } else {
        (OpenReport::default(), None, None)
    };
    // The stamp is the first commit of a file and every later one comes after it. If it was the
    // commit that got lost, there was no state yet: the process stopped while creating the file.
    report.rolled_back &= state.is_some() && (compacted.is_none() || compacted != state);
    let mut noted = None;
    if let Some(note) = note {
        noted = note.read();
        if report.rolled_back {
            // Before redb changes the file: its repair takes several writes, and after some of them
            // the file no longer names the commit that was lost.
            note.keep(noted, state.unwrap_or(Lsn::ZERO));
        }
    }
    // redb has recovered and closed the view. The same changes do that for the file, without reading all
    // of it again. Without them redb recovers the file as it did the view: every block it reads is the
    // one it read there, or the engine stops.
    if let Some(view) = recovered {
        health.guarded(|| view.redo_on_file().map_err(map))?;
    }
    let (db, stamp) = health.guarded(|| {
        let db = Database::builder()
            .set_cache_size(options.cache_bytes)
            .create_with_backend(CheckedBackend(Arc::clone(file)))
            .map_err(map)?;
        let (stamp, new) = check_or_init_format(&db)?;
        // An earlier open wrote the note and did not come to its end. A file with another state is
        // not the one it is about: the newest commit was readable after all, or the file was replaced.
        report.rolled_back |= !new && noted.is_some() && noted == Some(applied_lsn(&db)?);
        report.rolled_back = remember_rollback(&db, report.rolled_back)?;
        Ok((db, stamp))
    })?;
    if let Some(note) = note {
        note.remove();
    }
    Ok((db, stamp, report))
}

/// Lets redb recover and check the file on an in-memory view (WP-2.5b §7.2). The file itself is
/// only read, and every block read here is checked against the hashes taken when it was opened.
///
/// The first view verifies every page before redb trusts any of them. If redb would load the
/// recorded allocator state at the real open, a second view loads it the same way and compares it
/// with a rebuilt one; that order matters, because redb may abort the process on a damaged
/// allocator state. With `redo` the second view is not needed: what comes back as the third value is
/// the first view, closed with an allocator state made from the verified pages, for
/// [`CowView::redo_on_file`]. It is `None` if the view did not close well, remembers only a part, or the disk may lack room for it.
///
/// Also returns the applied LSN of the state that redb recovered: `None` if there is no format stamp
/// yet, or if the check did not come to its end.
#[expect(clippy::type_complexity, reason = "one caller takes it apart at once")]
fn check_on_view<M: Medium>(
    file: &Arc<CheckedFile<M>>,
    health: &Health,
    options: &RedbOptions,
    redo: bool,
) -> Result<(OpenReport, Option<Lsn>, Option<Arc<CowView<M>>>)> {
    if file.known_len() == 0 {
        // A new file: there is nothing to check.
        let new = OpenReport {
            verified: true,
            ..OpenReport::default()
        };
        return Ok((new, None, None));
    }
    let mut stored = Header::EMPTY;
    if file.known_len() >= stored.0.len() as u64 {
        health.guarded(|| file.read(0, &mut stored.0).map_err(map))?;
    }
    let inconclusive = |view: &CowView<M>| -> Result<bool> {
        if !view.over_limit() || health.check().is_err() {
            return Ok(false);
        }
        inconclusive_open(options).map(|()| true)
    };
    let unverified = OpenReport {
        unclean: stored.unclean(),
        ..OpenReport::default()
    };

    let view = if redo {
        CowView::with_log(Arc::clone(file), options.check_memory_bytes)
    } else {
        CowView::new(Arc::clone(file), options.check_memory_bytes)
    };
    let recovered = run_on_view(&view, health, options, true);
    if inconclusive(view.as_ref())? {
        return Ok((unverified, None, None));
    }
    let (recovered, state) = recovered?;
    let rolled_back = stored.rolled_back(&recovered);
    // Two commits with the same user data: whichever redb takes, nothing is lost.
    let same = stored.slot(true).1 == stored.slot(false).1;
    if !stored.unclean() && !stored.in_order() && !same {
        match closed_at_other_slot(file, health, options)? {
            None => {
                return inconclusive_open(options).map(|()| (unverified, None, None));
            }
            Some(true) => {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "metadata file header names an older commit as the newest; the file was not changed",
                ));
            }
            Some(false) => {}
        }
    }
    let closed = (redo && view.can_redo() && closed_well(&view)?).then_some(view);
    if closed.is_none() && stored.two_phase() {
        let view = CowView::new(Arc::clone(file), options.check_memory_bytes);
        let checked = run_on_view(&view, health, options, false);
        if inconclusive(view.as_ref())? {
            return Ok((unverified, None, None));
        }
        checked?;
    }
    let report = OpenReport {
        verified: true,
        rolled_back,
        ..unverified
    };
    Ok((report, state, closed))
}

/// Whether redb closed the view in good order, so that the next open takes its allocator state.
fn closed_well<M: Medium>(view: &CowView<M>) -> Result<bool> {
    let mut header = Header::EMPTY;
    view.read(0, &mut header.0).map_err(map)?;
    Ok(!header.unclean() && header.two_phase() && header.in_order())
}

/// Whether a file may be opened although its check needs more memory than it may use.
fn inconclusive_open(options: &RedbOptions) -> Result<()> {
    if options.open_if_inconclusive {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::InvalidConfig,
        format!(
            "the check of the metadata file is inconclusive: it needs more than {} bytes of memory; raise the limit",
            options.check_memory_bytes
        ),
    ))
}

/// Whether a file that is marked as closed was closed at the commit that its header does not name as
/// the newest; `None` if the check ran out of memory.
///
/// The flag byte of the header has no checksum: one flipped bit in a cleanly closed file selects the
/// older commit. But redb also leaves a file marked as closed whose newest commit is not named yet:
/// while it repairs a file after a crash it clears the mark first and then commits, so a process
/// killed in between leaves such a file without any damage. Only a commit written by a close has the
/// allocator state that redb opens a file with, without a repair.
fn closed_at_other_slot<M: Medium>(
    file: &Arc<CheckedFile<M>>,
    health: &Health,
    options: &RedbOptions,
) -> Result<Option<bool>> {
    let other = || -> Result<_> {
        let view = CowView::new(Arc::clone(file), options.check_memory_bytes);
        let mut flags = [0u8];
        view.read(Header::FLAGS as u64, &mut flags).map_err(map)?;
        flags[0] ^= Header::PRIMARY;
        view.write(Header::FLAGS as u64, &flags).map_err(map)?;
        Ok(view)
    };
    // All pages first: redb may abort the process on a damaged allocator state.
    let view = other()?;
    let intact = run_on_view(&view, health, options, true);
    health.check()?;
    if view.over_limit() {
        return Ok(None);
    }
    if intact.is_err() {
        return Ok(Some(false));
    }
    let view = other()?;
    let opened = Health::default().guarded(|| {
        let opened = Database::builder()
            .set_cache_size(options.cache_bytes.min(VIEW_CACHE_BYTES))
            .set_repair_callback(RepairSession::abort)
            .create_with_backend(ViewBackend(Arc::clone(&view)));
        match opened {
            Ok(_) => Ok(true),
            Err(DatabaseError::RepairAborted) => Ok(false),
            Err(e) => Err(map(e)),
        }
    });
    health.check()?;
    if view.over_limit() {
        return Ok(None);
    }
    opened.map(Some)
}

/// Opens the view with redb, checks it and returns the recovered file header. With `verify_first`
/// the open itself verifies all pages and ignores the recorded allocator state; otherwise it is a
/// normal open followed by `check_integrity`, which must find nothing to repair. Also returns the
/// applied LSN, `None` in a file without a format stamp.
fn run_on_view<M: Medium>(
    view: &Arc<CowView<M>>,
    health: &Health,
    options: &RedbOptions,
    verify_first: bool,
) -> Result<(Header, Option<Lsn>)> {
    // Damage in the file latches the health of the file. A panic here latches only this one, so
    // that a check which ran out of memory stays inconclusive.
    let trial = Health::default();
    let checked = trial.guarded(|| {
        let mut db = Database::builder()
            .set_cache_size(options.cache_bytes.min(VIEW_CACHE_BYTES))
            .set_check_integrity_on_open(verify_first)
            .create_with_backend(ViewBackend(Arc::clone(view)))
            .map_err(map)?;
        if !verify_first && !db.check_integrity().map_err(map)? {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "metadata file failed its integrity check; it was not changed",
            ));
        }
        let mut header = Header::EMPTY;
        view.read(0, &mut header.0).map_err(map)?;
        Ok((header, stamped_lsn(&db)?))
    });
    health.check()?;
    checked
}

/// The first bytes of a redb file (format 3): magic number, flags and two commit slots. redb has
/// no API for which slot it recovered from, so the fields are read here.
struct Header([u8; 320]);

impl Header {
    const EMPTY: Self = Self([0; 320]);
    const FLAGS: usize = 9;
    const PRIMARY: u8 = 1;
    const UNCLEAN: u8 = 2;
    const TWO_PHASE: u8 = 4;
    const SLOTS: usize = 64;
    const SLOT_LEN: usize = 128;
    /// Within a slot: whether there is a user root, its page and checksum, the transaction id.
    const HAS_ROOT: usize = 1;
    const ROOT: std::ops::Range<usize> = 8..32;
    const TRANSACTION: std::ops::Range<usize> = 104..112;

    /// The process that wrote the file did not close it.
    const fn unclean(&self) -> bool {
        self.0[Self::FLAGS] & Self::UNCLEAN != 0
    }

    /// redb trusts the primary slot and the recorded allocator state without a repair.
    const fn two_phase(&self) -> bool {
        self.0[Self::FLAGS] & Self::TWO_PHASE != 0
    }

    /// Transaction id and user root of the primary (`true`) or the other slot.
    fn slot(&self, primary: bool) -> (u64, Option<&[u8]>) {
        let second = (self.0[Self::FLAGS] & Self::PRIMARY != 0) == primary;
        let at = Self::SLOTS + if second { Self::SLOT_LEN } else { 0 };
        let slot = &self.0[at..at + Self::SLOT_LEN];
        let mut id = [0u8; 8];
        id.copy_from_slice(&slot[Self::TRANSACTION]);
        let root = (slot[Self::HAS_ROOT] != 0).then_some(&slot[Self::ROOT]);
        (u64::from_le_bytes(id), root)
    }

    /// Whether the primary slot holds the newest commit. Every commit has a higher id than the one it
    /// replaces; both ids are 0 in a file that never had one.
    fn in_order(&self) -> bool {
        let ((id, _), (other, _)) = (self.slot(true), self.slot(false));
        id > other || (id == 0 && other == 0)
    }

    /// Whether `recovered` holds other user data than the newest commit named in this header: redb
    /// falls back to the older slot without telling the caller.
    fn rolled_back(&self, recovered: &Self) -> bool {
        let ((_, root), (_, other)) = (self.slot(true), self.slot(false));
        let (_, now) = recovered.slot(true);
        let newest = self.in_order() && root == now;
        !newest && !(root == now && other == now)
    }
}

/// Returns the format stamp and whether it was written just now.
fn check_or_init_format(db: &Database) -> Result<(FormatStamp, bool)> {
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
    Ok((stamp, init))
}

fn applied_lsn(db: &Database) -> Result<Lsn> {
    let tx = db.begin_read().map_err(map)?;
    let meta = tx.open_table(META).map_err(map)?;
    let raw = meta.get(LSN_KEY).map_err(map)?;
    decode_lsn(raw.as_ref().map(|v| v.value()))
}

/// The applied LSN of a file that has a format stamp. Whether the stamp is good is not looked at.
fn stamped_lsn(db: &Database) -> Result<Option<Lsn>> {
    let tx = db.begin_read().map_err(map)?;
    let meta = match tx.open_table(META) {
        Ok(meta) => meta,
        Err(TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(map(e)),
    };
    if meta.get(FORMAT_KEY).map_err(map)?.is_none() {
        return Ok(None);
    }
    let raw = meta.get(LSN_KEY).map_err(map)?;
    // A malformed one is for the caller to find.
    Ok(Some(
        decode_lsn(raw.as_ref().map(|v| v.value())).unwrap_or(Lsn::ZERO),
    ))
}

/// Stores that the file was rolled back; returns whether that is so, now or since an earlier open.
fn remember_rollback(db: &Database, found: bool) -> Result<bool> {
    let mut tx = db.begin_write().map_err(map)?;
    tx.set_durability(Durability::Immediate).map_err(map)?;
    let known = {
        let mut meta = tx.open_table(META).map_err(map)?;
        let known = meta.get(ROLLED_BACK_KEY).map_err(map)?.is_some();
        if found && !known {
            meta.insert(ROLLED_BACK_KEY, [0u8; 0].as_slice())
                .map_err(map)?;
        }
        known
    };
    // Dropping the transaction aborts it: an ordinary open writes nothing.
    if found && !known {
        tx.commit().map_err(map)?;
    }
    Ok(found || known)
}

/// A redb read transaction.
pub struct RedbSnap {
    /// `None` only while the snapshot is being dropped.
    tables: Option<Arc<Tables>>,
    health: Arc<Health>,
}

struct Tables {
    kv: ReadOnlyTable<&'static [u8], &'static [u8]>,
    meta: ReadOnlyTable<&'static str, &'static [u8]>,
    /// The last field, so that the transaction has ended when it goes.
    _generation: Arc<()>,
}

/// Which read transactions are from before the last commit.
#[derive(Default)]
struct Generations {
    /// Held by every transaction that began since the last commit.
    current: Arc<()>,
    /// Those of earlier commits that were still held.
    older: Vec<Weak<()>>,
}

impl Generations {
    /// After a commit.
    fn turn(&mut self) {
        let last = std::mem::take(&mut self.current);
        self.older.push(Arc::downgrade(&last));
        drop(last);
        self.has_older();
    }

    fn has_older(&mut self) -> bool {
        self.older.retain(|g| g.strong_count() > 0);
        !self.older.is_empty()
    }
}

impl std::fmt::Debug for RedbSnap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbSnap").finish_non_exhaustive()
    }
}

impl Drop for RedbSnap {
    /// Ending the transaction takes redb locks, which panic if an earlier panic poisoned them.
    fn drop(&mut self) {
        let tables = self.tables.take();
        if catch_unwind(AssertUnwindSafe(|| drop(tables))).is_err() {
            self.health
                .latch("redb panicked while a snapshot ended".to_owned());
        }
    }
}

impl RedbSnap {
    /// Runs one read, including every step of an iterator, under the panic guard.
    fn with<T>(&self, f: impl FnOnce(&Tables) -> Result<T>) -> Result<T> {
        self.health.guarded(|| match &self.tables {
            Some(tables) => f(tables),
            None => Err(io("the snapshot has ended")),
        })
    }
}

impl Snapshot for RedbSnap {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.with(|t| Ok(t.kv.get(key).map_err(map)?.map(|v| v.value().to_vec())))
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) || limit == 0 {
            return Ok(Vec::new());
        }
        self.with(|t| {
            let mut out = Vec::new();
            for item in t.kv.range((start, end)).map_err(map)? {
                let (k, v) = item.map_err(map)?;
                out.push((k.value().to_vec(), v.value().to_vec()));
                if out.len() >= limit {
                    break;
                }
            }
            Ok(out)
        })
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        self.with(|t| {
            let raw = t.meta.get(LSN_KEY).map_err(map)?;
            decode_lsn(raw.as_ref().map(|v| v.value()))
        })
    }
}

impl RedbBackend {
    fn generations(&self) -> MutexGuard<'_, Generations> {
        self.readers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn db(&self) -> Result<&Database> {
        self.db
            .as_ref()
            .ok_or_else(|| io("the engine is being closed"))
    }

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

    fn check_running(&self) -> Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                "metadata engine stopped after a failed commit or damage; reopen it and replay the journal",
            ));
        }
        Ok(())
    }

    /// Compacts the file if its file system is nearly full and much of the file is unused: removed
    /// rows leave room inside the file that large rows cannot always use, and the file shrinks by
    /// itself only when its end is free. Returns `false` if the compaction failed.
    ///
    /// It rewrites the used part of the file, however long that takes, so it runs only if it can
    /// give back a reserve and the free room is either below two reserves or less than that.
    fn give_back_unused_space(&mut self) -> Result<bool> {
        let (Some(path), Some(room)) = (self.path.clone(), self.host_room()?) else {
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
        let file_bytes = std::fs::metadata(&path).map_or(u64::MAX, |m| m.len());
        if enough(file_bytes) {
            return Ok(true);
        }
        let (used, reusable) = self.used_and_reusable_bytes()?;
        if reusable < reserve || enough(reusable) {
            return Ok(true);
        }
        let file = path.display();
        let end = compacted_end(used, reserve, file_bytes);
        let unbacked = self.file.unbacked_bytes(end);
        if !compaction_fits(room.avail_bytes, reserve, unbacked) {
            tracing::warn!(
                %file,
                available_bytes = room.avail_bytes,
                reusable_bytes = reusable,
                "the metadata file is not compacted: there is too little room even for that"
            );
            return Ok(true);
        }
        tracing::info!(
            %file,
            available_bytes = room.avail_bytes,
            reusable_bytes = reusable,
            "compacting the metadata file, its file system is nearly full; this may take minutes"
        );
        let result = self.compact();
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

    /// redb compacts only while no read transaction is open, so the sharing ends first.
    fn compact(&mut self) -> Result<bool> {
        let health = Arc::clone(&self.health);
        health.guarded(|| {
            Shared::end(&self.shared);
            let _committing = Committing(&self.shared);
            let db = self.db.as_mut();
            let db = db.ok_or_else(|| io("the engine is being closed"))?;
            db.compact(CompactionMode::Balanced).map_err(map)
        })
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps, reason = "as on Linux")]
    fn used_and_reusable_bytes(&self) -> Result<(u64, u64)> {
        Ok((0, 0))
    }

    /// Bytes of the pages in use, and of the host blocks of the file that none of them needs. Parts of
    /// the file that were never written have no blocks and are not counted. Walks every page.
    #[cfg(target_os = "linux")]
    fn used_and_reusable_bytes(&self) -> Result<(u64, u64)> {
        /// `st_blocks` counts these whatever the block size is.
        const STAT_BLOCK: u64 = 512;
        let Some(path) = &self.path else {
            return Ok((0, 0));
        };
        let stats = self.health.guarded(|| {
            self.check_running()?;
            let tx = self.db()?.begin_write().map_err(map)?;
            let stats = tx.stats().map_err(map)?;
            tx.abort().map_err(map)?;
            Ok(stats)
        })?;
        let file = rustix::fs::stat(path).map_err(io)?;
        let held = u64::try_from(file.st_blocks)
            .unwrap_or(0)
            .saturating_mul(STAT_BLOCK);
        let used = stats
            .allocated_pages()
            .saturating_mul(stats.page_size() as u64);
        Ok((used, held.saturating_sub(used)))
    }

    /// Fail-stop on a redb error inside `apply` (commit or any mid-batch operation).
    fn stop(&self, e: impl Into<redb::Error>) -> Error {
        self.latch(map(e))
    }
}

impl Backend for RedbBackend {
    type Snapshot<'a> = RedbSnap;

    fn snapshot(&self) -> Result<RedbSnap> {
        self.health.check()?;
        let tables = loop {
            let read = self.shared.read().unwrap_or_else(PoisonError::into_inner);
            let (epoch, kept) = (read.epoch, read.tables.clone());
            drop(read);
            if let Some(tables) = kept {
                break tables;
            }
            let tables = self.health.guarded(|| {
                // Before the transaction begins: a commit between the two makes it look older, no newer.
                let generation = Arc::clone(&self.generations().current);
                let tx = self.db()?.begin_read().map_err(map)?;
                Ok(Arc::new(Tables {
                    kv: tx.open_table(KV).map_err(map)?,
                    meta: tx.open_table(META).map_err(map)?,
                    _generation: generation,
                }))
            })?;
            if let Some(tables) = Shared::offer(&self.shared, epoch, tables) {
                break tables;
            }
        };
        Ok(RedbSnap {
            tables: Some(tables),
            health: Arc::clone(&self.health),
        })
    }

    fn apply(&self, batch: &Batch, expected: Lsn, lsn: Lsn, mode: Commit) -> Result<()> {
        self.health.guarded(|| {
            self.check_running()?;
            let _committing = Committing(&self.shared);
            let mut tx = self.db()?.begin_write().map_err(|e| self.stop(e))?;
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
            // failed commit may still have made the batch durable, so it stops the engine
            // (R-1.3-8).
            tx.commit().map_err(|e| self.stop(e))?;
            self.generations().turn();
            Ok(())
        })
    }

    fn format(&self) -> FormatStamp {
        self.stamp
    }

    fn open_report(&self) -> OpenReport {
        self.report
    }

    fn scrub_step(&self, from: u64, max_bytes: usize) -> Result<MetaScrubStep> {
        self.file.scrub_step(from, max_bytes)
    }

    /// redb keeps two commit slots and writes them in turn. An empty commit puts the roots of the
    /// last one into the other slot too.
    fn protect_checkpoint(&self) -> Result<()> {
        self.health.guarded(|| {
            self.check_running()?;
            let _committing = Committing(&self.shared);
            let begin = || -> Result<redb::WriteTransaction> {
                let mut tx = self.db()?.begin_write().map_err(|e| self.stop(e))?;
                tx.set_durability(Durability::Immediate)
                    .map_err(|e| self.stop(e))?;
                Ok(tx)
            };
            if self.rollback_open.load(Ordering::Acquire) {
                let tx = begin()?;
                tx.open_table(META)
                    .map_err(|e| self.stop(e))?
                    .remove(ROLLED_BACK_KEY)
                    .map_err(|e| self.stop(e))?;
                tx.commit().map_err(|e| self.stop(e))?;
                self.rollback_open.store(false, Ordering::Release);
            }
            begin()?.commit().map_err(|e| self.stop(e))?;
            self.generations().turn();
            Ok(())
        })
    }

    fn stop_writes(&self) {
        self.failed.store(true, Ordering::Release);
        self.file.stop_writes();
    }

    #[cfg(target_os = "linux")]
    fn host_room(&self) -> Result<Option<HostRoom>> {
        let Some(path) = &self.path else {
            return Ok(None);
        };
        let fs = rustix::fs::statvfs(path).map_err(io)?;
        let file = rustix::fs::stat(path).map_err(io)?;
        Ok(Some(crate::checked_backend::host_room(&fs, file.st_dev)))
    }

    fn has_older_readers(&self) -> bool {
        self.generations().has_older()
    }

    fn write_copy(
        &self,
        from: RedbSnap,
        dir: &Path,
        go_on: &dyn Fn() -> Result<()>,
    ) -> Result<u64> {
        copy::write(from, dir, go_on)
    }

    fn reusable_bytes(&self) -> Result<u64> {
        self.used_and_reusable_bytes().map(|(_, reusable)| reusable)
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
        FORMAT_KEY, Header, META, RedbOptions, check_closed, open, open_backend, open_with_cache,
        open_with_options,
    };
    use crate::batch::{Backend, Batch, Snapshot};
    use crate::checked_backend::Step;
    use crate::checked_backend::testing::{Faults, FaultyFile};
    use crate::conformance;
    use crate::engine::{
        Commit, MetaScrubFault, MetaScrubOutcome, MetadataEngine, OpenReport, ReadTxn, WriteTxn,
    };
    use nerofs_core::ErrorKind;
    use nerofs_core::id::Lsn;
    use nerofs_core::rand::{Rng, SeededRng};
    use std::ops::Bound;
    use std::sync::atomic::{AtomicBool, Ordering};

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
    fn snapshots_share_a_transaction_until_the_next_commit() {
        let dir = tempfile::tempdir().unwrap();
        let engine = open_backend(dir.path(), &RedbOptions::default()).unwrap();
        let shared = || engine.shared.read().unwrap().tables.clone();
        let same = |a: &super::RedbSnap, b: &super::RedbSnap| {
            std::sync::Arc::ptr_eq(a.tables.as_ref().unwrap(), b.tables.as_ref().unwrap())
        };
        let put = |v: &[u8], from: u64, mode| {
            let batch = Batch::from([(b"k".to_vec(), Some(v.to_vec()))]);
            engine.apply(&batch, Lsn::new(from), Lsn::new(from + 1), mode)
        };
        put(b"1", 0, Commit::Lazy).unwrap();
        assert!(shared().is_none(), "a commit leaves no transaction open");
        let (a, b) = (engine.snapshot().unwrap(), engine.snapshot().unwrap());
        assert!(same(&a, &b));

        // Each kind of commit ends the sharing; the snapshots taken before keep their state.
        put(b"2", 1, Commit::Checkpoint).unwrap();
        assert!(shared().is_none());
        let c = engine.snapshot().unwrap();
        assert!(!same(&a, &c));
        assert_eq!(a.get(b"k").unwrap().unwrap(), b"1");
        assert_eq!(a.applied_lsn().unwrap(), Lsn::new(1));
        assert_eq!(c.get(b"k").unwrap().unwrap(), b"2");
        engine.protect_checkpoint().unwrap();
        assert!(shared().is_none());

        // A refused batch too, and the next snapshot is shared again.
        let d = engine.snapshot().unwrap();
        assert!(put(b"3", 9, Commit::Lazy).is_err());
        assert!(shared().is_none());
        let e = engine.snapshot().unwrap();
        assert!(!same(&d, &e));
        assert_eq!(e.get(b"k").unwrap().unwrap(), b"2");

        // While a commit runs the snapshots go on sharing, one from before it or a new one, but not
        // after it: that may be the state before.
        for taken in [true, false] {
            let committing = super::Committing(&engine.shared);
            if !taken {
                super::Shared::end(&engine.shared);
            }
            let before = shared();
            let (f, g) = (engine.snapshot().unwrap(), engine.snapshot().unwrap());
            assert!(same(&f, &g));
            assert_eq!(before.is_some(), taken);
            drop(committing);
            assert!(shared().is_none());
            assert!(!same(&f, &engine.snapshot().unwrap()));
        }
    }

    /// Of the transactions begun while a commit runs, one may hold it and one not. The one that was begun
    /// before the last commit ended is refused: it may be the newer one.
    #[test]
    fn a_transaction_from_before_the_last_commit_ended_is_not_handed_out() {
        let dir = tempfile::tempdir().unwrap();
        let engine = open_backend(dir.path(), &RedbOptions::default()).unwrap();
        let take = || engine.snapshot().unwrap().tables.take().unwrap();
        let epoch = || engine.shared.read().unwrap().epoch;
        let (begun, tables) = (epoch(), take());
        super::Shared::end(&engine.shared);
        assert!(super::Shared::offer(&engine.shared, begun, tables).is_none());
        assert!(engine.shared.read().unwrap().tables.is_none());

        // The first one of an epoch stays.
        let (now, first) = (epoch(), take());
        super::Shared::end(&engine.shared);
        let second = take();
        assert!(super::Shared::offer(&engine.shared, now, std::sync::Arc::clone(&first)).is_none());
        let got = super::Shared::offer(&engine.shared, epoch(), first).unwrap();
        assert!(std::sync::Arc::ptr_eq(&got, &second));
    }

    #[test]
    fn a_reader_sees_every_commit_that_ended_before_it_began() {
        let dir = tempfile::tempdir().unwrap();
        let engine = open_backend(dir.path(), &RedbOptions::default()).unwrap();
        let done = std::sync::atomic::AtomicU64::new(0);
        let commits = 400;
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    let mut last = 0;
                    while last < commits {
                        let before = done.load(std::sync::atomic::Ordering::SeqCst);
                        let snap = engine.snapshot().unwrap();
                        let lsn = snap.applied_lsn().unwrap().get();
                        assert!(lsn >= before && lsn >= last, "{lsn} after {before}, {last}");
                        if lsn > 0 {
                            let got = snap.get(b"k").unwrap().unwrap();
                            assert_eq!(got, lsn.to_be_bytes(), "one state in one snapshot");
                        }
                        last = lsn;
                    }
                });
            }
            for n in 1..=commits {
                let batch = Batch::from([(b"k".to_vec(), Some(n.to_be_bytes().to_vec()))]);
                let mode = if n % 50 == 0 {
                    Commit::Checkpoint
                } else {
                    Commit::Lazy
                };
                engine
                    .apply(&batch, Lsn::new(n - 1), Lsn::new(n), mode)
                    .unwrap();
                done.store(n, std::sync::atomic::Ordering::SeqCst);
            }
        });
    }

    #[test]
    fn a_shared_transaction_does_not_stop_the_compaction() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = open_backend(dir.path(), &RedbOptions::default()).unwrap();
        drop(engine.snapshot().unwrap());
        assert!(engine.shared.read().unwrap().tables.is_some());
        engine.compact().unwrap();
    }

    /// Pages of old states are used again although every state had a reader.
    #[test]
    fn the_shared_transaction_does_not_make_the_file_grow() {
        let dir = tempfile::tempdir().unwrap();
        let engine = open_backend(dir.path(), &RedbOptions::default()).unwrap();
        let size = || {
            std::fs::metadata(dir.path().join("metadata.redb"))
                .unwrap()
                .len()
        };
        let mut early = 0;
        for n in 1..=600u64 {
            let value = vec![u8::try_from(n % 251).unwrap(); 64 << 10];
            let batch = Batch::from([(b"k".to_vec(), Some(value))]);
            engine
                .apply(&batch, Lsn::new(n - 1), Lsn::new(n), Commit::Checkpoint)
                .unwrap();
            assert!(engine.snapshot().unwrap().get(b"k").unwrap().is_some());
            if n == 100 {
                early = size();
            }
        }
        assert_eq!(size(), early);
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

    /// An engine on a file whose next writes, syncs or length changes can be made to fail.
    fn faulty(
        dir: &std::path::Path,
        options: &RedbOptions,
    ) -> (super::RedbBackend, std::sync::Arc<Faults>) {
        faulty_at(&dir.join(super::FILE_NAME), options, None)
    }

    fn faulty_at(
        path: &std::path::Path,
        options: &RedbOptions,
        compacted: Option<Lsn>,
    ) -> (super::RedbBackend, std::sync::Arc<Faults>) {
        let (file, faults) = FaultyFile::open(path);
        (
            super::open_on(file, options, compacted, None, true).unwrap(),
            faults,
        )
    }

    fn put(key: &[u8], value: &[u8]) -> Batch {
        Batch::from([(key.to_vec(), Some(value.to_vec()))])
    }

    /// B-P2-11 / R-1.3-8 / R-1.8-5: a real failure under redb stops the engine for good, also when
    /// the device works again, and the batch is afterwards there completely or not at all.
    #[test]
    fn a_real_storage_failure_stops_the_engine() {
        type Pick = fn(&Faults) -> &AtomicBool;
        let cases: [(&str, Pick); 3] = [
            ("write", |f| &f.write),
            ("sync", |f| &f.sync),
            ("set_len", |f| &f.set_len),
        ];
        for (name, pick) in cases {
            let d = tempfile::tempdir().unwrap();
            let (backend, faults) = faulty(d.path(), &RedbOptions::default());
            backend
                .apply(&put(b"a", b"1"), Lsn::ZERO, Lsn::new(1), Commit::Checkpoint)
                .unwrap();

            pick(&faults).store(true, Ordering::SeqCst);
            let syncs = faults.syncs.load(Ordering::SeqCst);
            // The length only changes for a batch that does not fit into the file.
            let size = if name == "set_len" {
                8 * 1024 * 1024
            } else {
                100
            };
            let batch = put(b"b", &vec![2u8; size]);
            let e = backend
                .apply(&batch, Lsn::new(1), Lsn::new(2), Commit::Checkpoint)
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Io, "{name}: {e}");
            if name == "sync" {
                // The injected error is EINTR: it is not retried.
                assert_eq!(faults.syncs.load(Ordering::SeqCst), syncs + 1, "{name}");
            }

            pick(&faults).store(false, Ordering::SeqCst);
            let changes = faults.changes();
            for mode in [Commit::Lazy, Commit::Checkpoint] {
                let e = backend
                    .apply(&Batch::new(), Lsn::new(1), Lsn::new(2), mode)
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::ReadOnly, "{name}: {e}");
            }
            // A read gives the last good state or an error, never something else.
            match backend.snapshot().and_then(|s| s.get(b"a")) {
                Ok(v) => assert_eq!(v, Some(b"1".to_vec()), "{name}"),
                Err(e) => assert_eq!(e.kind(), ErrorKind::ReadOnly, "{name}: {e}"),
            }
            drop(backend);
            assert_eq!(faults.changes(), changes, "{name}: written after a failure");

            // Reopening clears the stop.
            let e = open(d.path()).unwrap();
            let r = e.read().unwrap();
            assert_eq!(r.get(b"a").unwrap(), Some(b"1".to_vec()), "{name}");
            let b = r.get(b"b").unwrap().map(|v| v.len());
            let lsn = r.applied_lsn().unwrap().get();
            let whole = (lsn == 1 && b.is_none()) || (lsn == 2 && b == Some(size));
            assert!(whole, "{name}: applied LSN {lsn} with b = {b:?}");
            drop(r);
            let mut w = e.write().unwrap();
            w.set_applied_lsn(Lsn::new(3)).unwrap();
            w.commit(Commit::Checkpoint).unwrap();
        }
    }

    #[test]
    fn a_panic_below_redb_becomes_corrupt_and_stops_the_engine() {
        let d = tempfile::tempdir().unwrap();
        fill(d.path(), 400);
        let small = RedbOptions {
            cache_bytes: 64 * 1024,
            ..RedbOptions::default()
        };
        let (backend, faults) = faulty(d.path(), &small);
        faults.panic_on_read.store(true, Ordering::SeqCst);
        let e = backend
            .snapshot()
            .and_then(|s| s.range(Bound::Unbounded, Bound::Unbounded, usize::MAX))
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        faults.panic_on_read.store(false, Ordering::SeqCst);
        let e = backend.snapshot().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        let e = backend
            .apply(&Batch::new(), Lsn::new(1), Lsn::new(2), Commit::Lazy)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        let changes = faults.changes();
        drop(backend);
        assert_eq!(faults.changes(), changes, "written after damage");
        // The file itself is fine.
        let e = open(d.path()).unwrap();
        assert_eq!(e.read().unwrap().applied_lsn().unwrap(), Lsn::new(1));
    }

    /// F10: a page damaged under a running engine.
    #[test]
    fn damage_under_a_running_engine_is_found_by_reads_and_by_scrub() {
        let d = tempfile::tempdir().unwrap();
        fill(d.path(), 400);
        let e = open_with_cache(d.path(), 64 * 1024).unwrap();
        let path = d.path().join(super::FILE_NAME);
        let mut bytes = std::fs::read(&path).unwrap();
        for b in bytes.iter_mut().skip(4096) {
            *b ^= 0xA5;
        }
        std::fs::write(&path, &bytes).unwrap();

        // The scrub reports it and leaves the decision to the caller.
        let step = e.scrub_step(0, usize::MAX).unwrap();
        assert_eq!(step.outcome(), MetaScrubOutcome::Damaged);
        assert_eq!(step.findings[0].offset, 4096);
        assert_eq!(step.findings[0].fault, MetaScrubFault::Damaged);

        let err = e
            .read()
            .and_then(|r| r.range(Bound::Unbounded, Bound::Unbounded, usize::MAX))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Corrupt, "{err}");
        assert_eq!(e.read().unwrap_err().kind(), ErrorKind::Corrupt);
        assert_eq!(e.write().unwrap_err().kind(), ErrorKind::Corrupt);
        drop(e);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "damage was written over"
        );
    }

    /// One engine with `keys` keys at LSN 1, closed cleanly.
    fn fill(dir: &std::path::Path, keys: u32) {
        let e = open(dir).unwrap();
        let mut w = e.write().unwrap();
        for i in 0..keys {
            w.put(&i.to_be_bytes(), &[7u8; 512]).unwrap();
        }
        w.set_applied_lsn(Lsn::new(1)).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    }

    #[test]
    fn open_reports_a_verified_file_and_can_check_a_closed_one() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            check_closed(d.path(), &RedbOptions::default())
                .unwrap_err()
                .kind(),
            ErrorKind::Io
        );
        fill(d.path(), 10);
        let clean = OpenReport {
            verified: true,
            unclean: false,
            rolled_back: false,
        };
        let path = d.path().join(super::FILE_NAME);
        let before = std::fs::read(&path).unwrap();
        assert_eq!(
            check_closed(d.path(), &RedbOptions::default()).unwrap(),
            clean
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(open(d.path()).unwrap().open_report(), clean);
    }

    /// The flag byte of the file header has no checksum: one flipped bit selects the older commit.
    /// Its pages may have been written over since, or it may be whole. It may also hold the same.
    #[test]
    fn a_flipped_primary_bit_in_a_clean_file_loses_nothing() {
        for (rows, last, refused) in [
            (0u32, Commit::Lazy, Some("damaged")),
            (400, Commit::Lazy, Some("names an older commit")),
            (0, Commit::Checkpoint, None),
        ] {
            let d = tempfile::tempdir().unwrap();
            {
                let e = open(d.path()).unwrap();
                for (lsn, mode) in [(1, Commit::Checkpoint), (2, last)] {
                    let mut w = e.write().unwrap();
                    for row in (0..rows).filter(|_| lsn == 1) {
                        w.put(&row.to_be_bytes(), &[7; 512]).unwrap();
                    }
                    w.put(b"k", &[lsn]).unwrap();
                    w.set_applied_lsn(Lsn::new(lsn.into())).unwrap();
                    w.commit(mode).unwrap();
                }
            }
            let path = d.path().join(super::FILE_NAME);
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[Header::FLAGS] ^= Header::PRIMARY;
            std::fs::write(&path, &bytes).unwrap();
            let opened = open(d.path());
            let Some(refused) = refused else {
                let e = opened.unwrap();
                assert!(!e.open_report().rolled_back);
                assert_eq!(e.read().unwrap().applied_lsn().unwrap(), Lsn::new(2));
                assert_eq!(e.read().unwrap().get(b"k").unwrap(), Some(vec![2]));
                continue;
            };
            let e = opened.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
            assert!(e.to_string().contains(refused), "{refused}: {e}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    /// After a crash a process opens the file, changes nothing and is killed while it closes it, and
    /// the next one is killed too: every moment of both.
    #[test]
    fn a_killed_close_and_a_killed_repair_are_no_damage() {
        let d = tempfile::tempdir().unwrap();
        let (start, path) = (d.path().join("start"), d.path().join("file"));
        {
            let e = open(d.path()).unwrap();
            for lsn in 1..=2u8 {
                let mut w = e.write().unwrap();
                w.put(b"k", &[lsn]).unwrap();
                w.set_applied_lsn(Lsn::new(lsn.into())).unwrap();
                w.commit(Commit::Checkpoint).unwrap();
            }
            std::fs::copy(d.path().join(super::FILE_NAME), &start).unwrap();
        }
        // Whether the process came to its end; it is killed at the given change of the file.
        let killed_at = |change: usize| {
            let (file, faults) = FaultyFile::open(&path);
            faults.lose_write.store(true, Ordering::SeqCst);
            faults.fail_at.store(change, Ordering::SeqCst);
            match super::open_on(file, &RedbOptions::default(), None, None, true) {
                Ok(b) => drop(b),
                Err(e) => assert_eq!(e.kind(), ErrorKind::Io, "change {change}: {e}"),
            }
            faults.changes() < change
        };
        let mut looked_flipped = 0;
        for first in 1.. {
            std::fs::copy(&start, &path).unwrap();
            let ended = killed_at(first);
            let between = std::fs::read(&path).unwrap();
            for second in 1.. {
                std::fs::write(&path, &between).unwrap();
                let ended = killed_at(second);
                let mut header = Header::EMPTY;
                header
                    .0
                    .copy_from_slice(&std::fs::read(&path).unwrap()[..320]);
                looked_flipped += u32::from(!header.unclean() && !header.in_order());
                let (b, _) = faulty_at(&path, &RedbOptions::default(), None);
                let applied = b.snapshot().unwrap().applied_lsn().unwrap();
                assert_eq!(applied, Lsn::new(2), "changes {first} and {second}");
                if ended {
                    break;
                }
            }
            if ended {
                break;
            }
        }
        println!("{looked_flipped} files named an older commit");
        assert!(looked_flipped > 0);
    }

    /// A process may be killed again and again, also while it repairs what the last one left. redb
    /// then leaves a file that says it was closed cleanly and names the older of two commits as the
    /// newest, which is no damage: the file opens, with everything that was acknowledged.
    #[test]
    fn a_file_opens_after_any_series_of_kills() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(super::FILE_NAME);
        drop(open(d.path()).unwrap());
        let mut rng = SeededRng::new(0x6b69_6c6c);
        let (mut acknowledged, mut tried, mut looked_flipped) = (0u64, 0u64, 0);
        for round in 0..1_500 {
            let mut header = Header::EMPTY;
            header
                .0
                .copy_from_slice(&std::fs::read(&path).unwrap()[..320]);
            looked_flipped += u32::from(!header.unclean() && !header.in_order());
            let (file, faults) = FaultyFile::open(&path);
            faults.lose_write.store(true, Ordering::SeqCst);
            // Every fourth process ends in good order.
            if round % 4 != 3 {
                let change = usize::try_from(1 + rng.next_u64().unwrap() % 30).unwrap();
                faults.fail_at.store(change, Ordering::SeqCst);
            }
            let b = match super::open_on(file, &RedbOptions::default(), None, None, true) {
                Ok(b) => b,
                Err(e) => {
                    assert_eq!(e.kind(), ErrorKind::Io, "round {round}: {e}");
                    continue;
                }
            };
            let snapshot = b.snapshot().unwrap();
            let found = snapshot.applied_lsn().unwrap().get();
            assert!(
                (acknowledged..=tried).contains(&found),
                "round {round}: {found}, not {acknowledged} to {tried}"
            );
            if found > 0 {
                let value = snapshot.get(b"k").unwrap();
                assert_eq!(value, Some(found.to_be_bytes().to_vec()), "round {round}");
            }
            drop(snapshot);
            acknowledged = found;
            for _ in 0..rng.next_u64().unwrap() % 3 {
                tried = acknowledged + 1;
                let batch = put(b"k", &tried.to_be_bytes());
                let (from, to) = (Lsn::new(acknowledged), Lsn::new(tried));
                if b.apply(&batch, from, to, Commit::Checkpoint).is_err() {
                    break;
                }
                acknowledged = tried;
            }
        }
        println!("{looked_flipped} files named an older commit, {acknowledged} commits");
        assert!(looked_flipped > 0);
    }

    /// After a crash redb falls back to the older commit when the newest one is damaged. The state
    /// is consistent, but the caller must hear about it.
    #[test]
    fn a_fallback_to_the_older_commit_is_reported() {
        let d = tempfile::tempdir().unwrap();
        let crashed = tempfile::tempdir().unwrap();
        let mut bytes = {
            let e = open(d.path()).unwrap();
            for lsn in 1..=2u8 {
                let mut w = e.write().unwrap();
                w.put(b"k", &[lsn]).unwrap();
                w.set_applied_lsn(Lsn::new(lsn.into())).unwrap();
                w.commit(Commit::Checkpoint).unwrap();
            }
            // The file as a killed process leaves it.
            std::fs::read(d.path().join(super::FILE_NAME)).unwrap()
        };
        let path = crashed.path().join(super::FILE_NAME);
        std::fs::write(&path, &bytes).unwrap();
        {
            let e = open(crashed.path()).unwrap();
            assert!(e.open_report().unclean);
            assert!(!e.open_report().rolled_back);
            assert_eq!(e.read().unwrap().applied_lsn().unwrap(), Lsn::new(2));
        }
        let slot = usize::from(bytes[Header::FLAGS] & Header::PRIMARY);
        // In the checksum of the newest slot.
        bytes[Header::SLOTS + slot * Header::SLOT_LEN + 120] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        let e = open(crashed.path()).unwrap();
        assert!(e.open_report().rolled_back);
        let r = e.read().unwrap();
        assert_eq!(r.applied_lsn().unwrap(), Lsn::new(1));
        assert_eq!(r.get(b"k").unwrap(), Some(vec![1]));
    }

    /// The newest finished commit is damaged and the process that goes back to the older one is killed,
    /// at every moment, twice. The next open says that a commit was lost, whatever is left of the file.
    #[test]
    fn a_rollback_is_reported_after_a_killed_repair() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(super::FILE_NAME);
        let note = d.path().join(super::ROLLBACK_NOTE);
        let mut start = {
            let e = open(d.path()).unwrap();
            for lsn in 1..=2u8 {
                let mut w = e.write().unwrap();
                w.put(b"k", &[lsn]).unwrap();
                w.set_applied_lsn(Lsn::new(lsn.into())).unwrap();
                w.commit(Commit::Checkpoint).unwrap();
            }
            std::fs::read(&path).unwrap()
        };
        let slot = usize::from(start[Header::FLAGS] & Header::PRIMARY);
        start[Header::SLOTS + slot * Header::SLOT_LEN + 120] ^= 1;
        // Whether the process came to its end; it is killed at the given change of the file.
        let killed_at = |change: usize| {
            let (file, faults) = FaultyFile::open(&path);
            faults.lose_write.store(true, Ordering::SeqCst);
            faults.fail_at.store(change, Ordering::SeqCst);
            let note = super::RollbackNote::new(d.path());
            match super::open_on(file, &RedbOptions::default(), None, Some(&note), true) {
                Ok(b) => drop(b),
                Err(e) => assert_eq!(e.kind(), ErrorKind::Io, "change {change}: {e}"),
            }
            faults.changes() < change
        };
        let mut only_noted = 0;
        for first in 1.. {
            std::fs::write(&path, &start).unwrap();
            let _ = std::fs::remove_file(&note);
            let ended = killed_at(first);
            let between = (std::fs::read(&path).unwrap(), std::fs::read(&note).ok());
            for second in 1.. {
                std::fs::write(&path, &between.0).unwrap();
                match &between.1 {
                    Some(text) => std::fs::write(&note, text).unwrap(),
                    None => drop(std::fs::remove_file(&note)),
                }
                let ended = killed_at(second);
                if note.exists() {
                    let copy = tempfile::tempdir().unwrap();
                    std::fs::copy(&path, copy.path().join(super::FILE_NAME)).unwrap();
                    only_noted += u32::from(!open(copy.path()).unwrap().open_report().rolled_back);
                    let checked = check_closed(d.path(), &RedbOptions::default()).unwrap();
                    assert!(checked.rolled_back, "changes {first} and {second}");
                }
                let e = open(d.path()).unwrap();
                assert!(e.open_report().rolled_back, "changes {first} and {second}");
                assert_eq!(e.read().unwrap().applied_lsn().unwrap(), Lsn::new(1));
                assert!(!note.exists());
                drop(e);
                if ended {
                    break;
                }
            }
            if ended {
                break;
            }
        }
        println!("{only_noted} files said nothing about the lost commit themselves");
        assert!(only_noted > 0);
        open(d.path()).unwrap().protect_checkpoint().unwrap();
        assert!(!open(d.path()).unwrap().open_report().rolled_back);
    }

    /// Without the note, an open that finds the rollback still goes on and reports it.
    #[test]
    fn a_note_that_cannot_be_kept_stops_no_open() {
        let d = tempfile::tempdir().unwrap();
        fill(d.path(), 10);
        // Neither readable as a file, nor to be removed as one.
        std::fs::create_dir(d.path().join(super::ROLLBACK_NOTE)).unwrap();
        assert!(!open(d.path()).unwrap().open_report().rolled_back);
        let path = d.path().join(super::FILE_NAME);
        let mut bytes = {
            let e = open(d.path()).unwrap();
            let mut w = e.write().unwrap();
            w.set_applied_lsn(Lsn::new(2)).unwrap();
            w.commit(Commit::Checkpoint).unwrap();
            std::fs::read(&path).unwrap()
        };
        let slot = usize::from(bytes[Header::FLAGS] & Header::PRIMARY);
        bytes[Header::SLOTS + slot * Header::SLOT_LEN + 120] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        for _ in 0..2 {
            assert!(open(d.path()).unwrap().open_report().rolled_back);
        }
    }

    /// A note counts only for the state it names, and an unfinished one not at all.
    #[test]
    fn a_note_about_another_state_is_no_rollback() {
        let d = tempfile::tempdir().unwrap();
        fill(d.path(), 10);
        let note = d.path().join(super::ROLLBACK_NOTE);
        for (text, counts) in [
            ("applied_lsn 0\n", false),
            ("applied_lsn 2\n", false),
            ("applied_lsn 1", false),
            ("applied_lsn +1\n", false),
            ("", false),
            ("applied_lsn 1\n", true),
        ] {
            std::fs::write(&note, text).unwrap();
            assert_eq!(
                open(d.path()).unwrap().open_report().rolled_back,
                counts,
                "{text:?}"
            );
            assert!(!note.exists());
        }
        // A new file has no state that could have been lost.
        let new = tempfile::tempdir().unwrap();
        std::fs::write(new.path().join(super::ROLLBACK_NOTE), "applied_lsn 0\n").unwrap();
        std::fs::write(new.path().join(super::FILE_NAME), []).unwrap();
        assert!(!open(new.path()).unwrap().open_report().rolled_back);
    }

    /// The first commit of a new file is damaged and the repair is killed: at no moment a rollback,
    /// because a server with an empty journal would refuse to start.
    #[test]
    fn a_killed_repair_of_a_new_file_is_no_rollback() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(super::FILE_NAME);
        std::fs::write(&path, []).unwrap();
        let mut start = {
            let _e = open(d.path()).unwrap();
            std::fs::read(&path).unwrap()
        };
        let slot = usize::from(start[Header::FLAGS] & Header::PRIMARY);
        start[Header::SLOTS + slot * Header::SLOT_LEN + 120] ^= 1;
        for change in 1.. {
            std::fs::write(&path, &start).unwrap();
            let (file, faults) = FaultyFile::open(&path);
            faults.lose_write.store(true, Ordering::SeqCst);
            faults.fail_at.store(change, Ordering::SeqCst);
            let note = super::RollbackNote::new(d.path());
            drop(super::open_on(
                file,
                &RedbOptions::default(),
                None,
                Some(&note),
                true,
            ));
            let e = open(d.path()).unwrap();
            assert!(!e.open_report().rolled_back, "change {change}");
            if faults.changes() < change {
                break;
            }
        }
    }

    /// The commit that a failed compaction was writing is no lost commit, but one from before the
    /// compaction is, and an earlier rollback stays known.
    #[test]
    fn a_failed_compaction_is_not_a_rollback() {
        let options = RedbOptions::default();
        let d = tempfile::tempdir().unwrap();
        let start = d.path().join("start");
        {
            let (b, _) = faulty_at(&start, &options, None);
            // Large rows between small ones, then most are removed: the compaction has to move pages.
            for lsn in 0..24u64 {
                let (add, round) = (lsn < 12, lsn % 12 * 1_000);
                let rows = (0..150u64).filter(|n| add || n % 9 != 0).map(|n| {
                    let len = if n % 50 == 0 { 20_000 } else { 900 };
                    let value = add.then(|| vec![7; len]);
                    ((round + n).to_be_bytes().to_vec(), value)
                });
                b.apply(
                    &rows.collect(),
                    Lsn::new(lsn),
                    Lsn::new(lsn + 1),
                    Commit::Checkpoint,
                )
                .unwrap();
            }
            b.protect_checkpoint().unwrap();
        }
        let applied = Lsn::new(24);
        let (path, copy) = (d.path().join("file"), d.path().join("copy"));
        let (mut failed, mut looked_lost) = (0, 0);
        for change in 1.. {
            std::fs::copy(&start, &path).unwrap();
            let (mut b, faults) = faulty_at(&path, &options, None);
            assert!(!b.open_report().rolled_back);
            faults
                .fail_at
                .store(faults.changes() + change, Ordering::SeqCst);
            let result =
                b.db.as_mut()
                    .unwrap()
                    .compact(super::CompactionMode::Balanced);
            drop(b);
            if result.is_ok() {
                break;
            }
            failed += 1;
            std::fs::copy(&path, &copy).unwrap();
            let (b, _) = faulty_at(&copy, &options, None);
            looked_lost += u32::from(b.open_report().rolled_back);
            drop(b);
            std::fs::copy(&path, &copy).unwrap();
            let other = Some(Lsn::new(25));
            let (b, _) = faulty_at(&copy, &options, other);
            let lost = b.open_report().rolled_back;
            drop(b);
            // Known from an earlier open, whatever the compaction did.
            let (b, _) = faulty_at(&copy, &options, Some(applied));
            assert_eq!(b.open_report().rolled_back, lost, "change {change}");
            drop(b);

            let (b, _) = faulty_at(&path, &options, Some(applied));
            assert!(!b.open_report().rolled_back, "change {change}");
            assert_eq!(b.snapshot().unwrap().applied_lsn().unwrap(), applied);
        }
        println!("{failed} failed compactions, {looked_lost} looked like a lost commit");
        assert!(looked_lost > 0);
    }

    /// A crash while the file is created in place loses no state, so it is not a rollback.
    #[test]
    fn losing_the_first_commit_of_a_new_file_is_not_a_rollback() {
        let d = tempfile::tempdir().unwrap();
        let crashed = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(super::FILE_NAME), []).unwrap();
        let mut bytes = {
            let _e = open(d.path()).unwrap();
            std::fs::read(d.path().join(super::FILE_NAME)).unwrap()
        };
        let slot = usize::from(bytes[Header::FLAGS] & Header::PRIMARY);
        bytes[Header::SLOTS + slot * Header::SLOT_LEN + 120] ^= 1;
        std::fs::write(crashed.path().join(super::FILE_NAME), &bytes).unwrap();
        let e = open(crashed.path()).unwrap();
        assert_eq!(
            e.open_report(),
            OpenReport {
                verified: true,
                unclean: true,
                rolled_back: false,
            }
        );
        assert_eq!(e.read().unwrap().applied_lsn().unwrap(), Lsn::ZERO);
    }

    /// redb forgets the lost commit when it repairs the file, so the engine must remember it until
    /// the caller has rebuilt the state.
    #[test]
    fn a_rollback_is_reported_until_a_checkpoint_is_protected() {
        let d = tempfile::tempdir().unwrap();
        fill(d.path(), 10);
        let path = d.path().join(super::FILE_NAME);
        let mut bytes = {
            let e = open(d.path()).unwrap();
            let mut w = e.write().unwrap();
            w.set_applied_lsn(Lsn::new(2)).unwrap();
            w.commit(Commit::Checkpoint).unwrap();
            std::fs::read(&path).unwrap()
        };
        let slot = usize::from(bytes[Header::FLAGS] & Header::PRIMARY);
        bytes[Header::SLOTS + slot * Header::SLOT_LEN + 120] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        for _ in 0..3 {
            let e = open(d.path()).unwrap();
            assert!(e.open_report().rolled_back);
            assert_eq!(e.read().unwrap().applied_lsn().unwrap(), Lsn::new(1));
        }
        open(d.path()).unwrap().protect_checkpoint().unwrap();
        assert!(!open(d.path()).unwrap().open_report().rolled_back);
    }

    /// Figures of a file system of 16 MiB: both compactions were measured, the first ended without a
    /// byte left and the second gave room back.
    #[test]
    fn a_compaction_needs_room_for_the_gaps_it_fills() {
        const KIB: u64 = 1024;
        let reserve = 1024 * KIB;
        assert!(!super::compaction_fits(476 * KIB, reserve, 1372 * KIB));
        assert!(super::compaction_fits(428 * KIB, reserve, 0));
        assert!(super::compaction_fits(0, reserve, 0));
        assert!(!super::compaction_fits(100 * KIB, reserve, 4 * KIB));
        assert!(!super::compaction_fits(u64::MAX - 1, reserve, u64::MAX));
        assert_eq!(super::compacted_end(8000, 0, u64::MAX), 9000);
        // A large file without gaps: nothing behind its end counts as one.
        let (used, file) = (2048 * 1024 * KIB, 2176 * 1024 * KIB);
        assert_eq!(super::compacted_end(used, 64 * 1024 * KIB, file), file);
    }

    /// Only a snapshot from before the last commit keeps pages from being used again.
    #[test]
    fn snapshots_from_before_a_commit_are_seen() {
        let d = tempfile::tempdir().unwrap();
        let e = open(d.path()).unwrap();
        let commit = |n| {
            let mut w = e.write().unwrap();
            w.set_applied_lsn(Lsn::new(n)).unwrap();
            w.commit(Commit::Lazy).unwrap();
        };
        // The transaction that the snapshots share is not held over a commit.
        drop(e.read().unwrap());
        commit(1);
        assert!(!e.has_older_readers());
        let (a, b) = (e.read().unwrap(), e.read().unwrap());
        assert!(!e.has_older_readers());
        commit(2);
        let c = e.read().unwrap();
        drop(a);
        assert!(e.has_older_readers());
        drop(b);
        assert!(!e.has_older_readers(), "only the new one is open");
        e.protect_checkpoint().unwrap();
        assert!(e.has_older_readers());
        commit(3);
        assert!(e.has_older_readers(), "two commits ago");
        drop(c);
        assert!(!e.has_older_readers());
    }

    /// A protected checkpoint is in both commit slots: losing either one loses nothing.
    #[test]
    fn a_protected_checkpoint_survives_the_loss_of_either_slot() {
        let d = tempfile::tempdir().unwrap();
        fill(d.path(), 100);
        let bytes = {
            let e = open(d.path()).unwrap();
            let mut w = e.write().unwrap();
            w.put(b"k", b"v").unwrap();
            w.set_applied_lsn(Lsn::new(2)).unwrap();
            w.commit(Commit::Checkpoint).unwrap();
            e.protect_checkpoint().unwrap();
            std::fs::read(d.path().join(super::FILE_NAME)).unwrap()
        };
        for slot in 0..2 {
            let crashed = tempfile::tempdir().unwrap();
            let mut bytes = bytes.clone();
            bytes[Header::SLOTS + slot * Header::SLOT_LEN + 120] ^= 1;
            std::fs::write(crashed.path().join(super::FILE_NAME), &bytes).unwrap();
            let e = open(crashed.path()).unwrap();
            assert!(!e.open_report().rolled_back, "slot {slot}");
            let r = e.read().unwrap();
            assert_eq!(r.applied_lsn().unwrap(), Lsn::new(2), "slot {slot}");
            assert_eq!(r.get(b"k").unwrap(), Some(b"v".to_vec()), "slot {slot}");
        }
    }

    /// After `stop_writes` the engine still reads, and not even closing it changes the file.
    #[test]
    fn stopped_writes_keep_the_file_and_the_reads() {
        let d = tempfile::tempdir().unwrap();
        fill(d.path(), 400);
        let path = d.path().join(super::FILE_NAME);
        let e = open_with_cache(d.path(), 64 * 1024).unwrap();
        let commit = |lsn, mode| {
            let mut w = e.write().unwrap();
            w.put(b"k", b"v").unwrap();
            w.set_applied_lsn(Lsn::new(lsn)).unwrap();
            w.commit(mode)
        };
        commit(2, Commit::Checkpoint).unwrap();
        commit(3, Commit::Lazy).unwrap();
        let before = std::fs::read(&path).unwrap();
        e.stop_writes();
        for mode in [Commit::Lazy, Commit::Checkpoint] {
            assert_eq!(commit(4, mode).unwrap_err().kind(), ErrorKind::ReadOnly);
        }
        let all = e
            .read()
            .unwrap()
            .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
            .unwrap();
        assert_eq!(all.len(), 401);
        drop(e);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let e = open(d.path()).unwrap();
        assert_eq!(e.read().unwrap().applied_lsn().unwrap(), Lsn::new(2));
    }

    #[test]
    fn a_check_without_enough_memory_is_inconclusive() {
        let d = tempfile::tempdir().unwrap();
        fill(d.path(), 10);
        let mut options = RedbOptions {
            check_memory_bytes: 0,
            ..RedbOptions::default()
        };
        let e = open_with_options(d.path(), &options).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{e}");
        options.open_if_inconclusive = true;
        let e = open_with_options(d.path(), &options).unwrap();
        assert!(!e.open_report().verified);
        assert_eq!(e.read().unwrap().applied_lsn().unwrap(), Lsn::new(1));
    }

    /// The disk refuses a write in the middle of that repair although it told of room. redb then makes its
    /// own, and nothing is lost.
    #[test]
    fn a_repair_without_room_is_made_by_redb() {
        let d = tempfile::tempdir().unwrap();
        fill(d.path(), 400);
        let (start, path) = (d.path().join(super::FILE_NAME), d.path().join("file"));
        let mut refused = 0;
        for change in 1.. {
            std::fs::copy(&start, &path).unwrap();
            let opens = std::cell::Cell::new(0);
            let medium = || {
                let (file, faults) = FaultyFile::open(&path);
                if opens.replace(opens.get() + 1) == 0 {
                    faults.full.store(true, Ordering::SeqCst);
                    faults.fail_at.store(change, Ordering::SeqCst);
                }
                Ok(file)
            };
            let options = RedbOptions::default();
            let b = match super::open_with_or_without_room(medium, &options, None, None) {
                Ok(b) => b,
                // A sync or the change of the length failed, not for want of room.
                Err(e) => {
                    assert_eq!(e.kind(), ErrorKind::Io, "change {change}: {e}");
                    continue;
                }
            };
            assert_eq!(b.snapshot().unwrap().applied_lsn().unwrap(), Lsn::new(1));
            if opens.get() == 1 {
                break;
            }
            refused += 1;
        }
        println!("{refused} opened at the second try");
        assert!(refused > 5);
    }

    /// The machine stops in the middle of that repair: after each of its steps, with all, none or some of
    /// the pages written since the last sync. The next open finds the newest commit.
    #[test]
    fn a_repair_cut_short_by_a_power_cut_loses_nothing() {
        let mut rng = SeededRng::new(0x6375_7421);
        for closed in [false, true] {
            let d = tempfile::tempdir().unwrap();
            let path = d.path().join("file");
            let (engine, _) = faulty_at(&path, &RedbOptions::default(), None);
            for lsn in 1..=3u8 {
                let row = |i: u32| (i.to_be_bytes().to_vec(), Some(vec![lsn; 1500]));
                let batch: Batch = (0..400).map(row).collect();
                let (from, to) = (Lsn::new(u64::from(lsn) - 1), Lsn::new(lsn.into()));
                engine.apply(&batch, from, to, Commit::Checkpoint).unwrap();
            }
            let mut start = std::fs::read(&path).unwrap();
            drop(engine);
            if closed {
                start = std::fs::read(&path).unwrap();
            }
            std::fs::write(&path, &start).unwrap();
            let steps = {
                let (medium, _) = FaultyFile::open(&path);
                let health = std::sync::Arc::new(super::Health::default());
                let file = super::CheckedFile::open(medium, std::sync::Arc::clone(&health), true);
                let file = file.unwrap();
                let options = RedbOptions::default();
                let (.., view) = super::check_on_view(&file, &health, &options, true).unwrap();
                file.release();
                view.expect("a repair to make again").steps()
            };
            assert!(steps.len() > 10, "{}", steps.len());
            for cut in 0..=steps.len() {
                let synced = steps[..cut].iter().rposition(|s| matches!(s, Step::Sync));
                for round in 0..4 {
                    let mut bytes = start.clone();
                    for (i, step) in steps[..cut].iter().enumerate() {
                        match step {
                            Step::Sync => {}
                            Step::SetLen(len) => bytes.resize(usize::try_from(*len).unwrap(), 0),
                            Step::Write(at, data) => {
                                let at = usize::try_from(*at).unwrap();
                                bytes.resize(bytes.len().max(at + data.len()), 0);
                                for (n, page) in data.chunks(4096).enumerate() {
                                    let kept = match round {
                                        0 => true,
                                        1 => false,
                                        _ => rng.next_u64().unwrap().is_multiple_of(2),
                                    };
                                    if kept || synced.is_some_and(|s| i < s) {
                                        let at = at + n * 4096;
                                        bytes[at..at + page.len()].copy_from_slice(page);
                                    }
                                }
                            }
                        }
                    }
                    std::fs::write(&path, &bytes).unwrap();
                    let (b, _) = faulty_at(&path, &RedbOptions::default(), None);
                    let case = format!("closed {closed}, step {cut}, round {round}");
                    let snapshot = b.snapshot().unwrap();
                    assert_eq!(snapshot.applied_lsn().unwrap(), Lsn::new(3), "{case}");
                    for i in 0..400u32 {
                        let row = snapshot.get(&i.to_be_bytes()).unwrap();
                        assert!(row == Some(vec![3; 1500]), "{case}: row {i}");
                    }
                }
            }
        }
    }

    /// A killed process leaves a file that redb must repair. The repair is made once, on the view: the
    /// file is read whole only for the hashes and for the check.
    #[test]
    fn the_open_after_a_crash_reads_the_file_twice() {
        let d = tempfile::tempdir().unwrap();
        let killed = d.path().join("killed");
        {
            let e = open(d.path()).unwrap();
            for lsn in 1..=2u8 {
                let mut w = e.write().unwrap();
                for i in 0..20_000u32 {
                    w.put(&i.to_be_bytes(), &[lsn; 512]).unwrap();
                }
                w.set_applied_lsn(Lsn::new(lsn.into())).unwrap();
                w.commit(Commit::Checkpoint).unwrap();
            }
            std::fs::copy(d.path().join(super::FILE_NAME), &killed).unwrap();
        }
        let len = std::fs::metadata(&killed).unwrap().len();
        let path = d.path().join("file");
        let rows = |b: &super::RedbBackend| {
            let all = (Bound::Unbounded, Bound::Unbounded);
            b.snapshot()
                .unwrap()
                .range(all.0, all.1, usize::MAX)
                .unwrap()
        };
        let open_killed = |options: &RedbOptions| {
            std::fs::copy(&killed, &path).unwrap();
            let (b, faults) = faulty_at(&path, options, None);
            assert!(b.open_report().verified && b.open_report().unclean);
            (b, faults.bytes_read.load(Ordering::SeqCst))
        };
        let (b, read) = open_killed(&RedbOptions::default());
        println!("{read} bytes read of a file of {len}");
        assert!(read < len * 9 / 4, "{read} bytes of {len}");
        let all = rows(&b);
        assert_eq!(all.len(), 20_000);
        assert!(all.iter().all(|(_, v)| v == &[2; 512]));
        drop(b);
        // And the file that this leaves opens like any other.
        let (b, _) = faulty_at(&path, &RedbOptions::default(), None);
        assert!(!b.open_report().unclean);
        assert!(rows(&b) == all);
    }

    #[test]
    fn a_malformed_applied_lsn_is_corrupt() {
        let d = tempfile::tempdir().unwrap();
        drop(open(d.path()).unwrap());
        {
            let db = redb::Database::create(d.path().join(super::FILE_NAME)).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(META)
                .unwrap()
                .insert(super::LSN_KEY, &b"short"[..])
                .unwrap();
            tx.commit().unwrap();
        }
        let e = open(d.path()).unwrap();
        let err = e.read().unwrap().applied_lsn().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Corrupt, "{err}");
        assert_eq!(e.write().unwrap_err().kind(), ErrorKind::Corrupt);
    }

    #[test]
    fn a_table_of_another_type_is_corrupt() {
        const OTHER: redb::TableDefinition<u64, u64> = redb::TableDefinition::new("kv");
        let d = tempfile::tempdir().unwrap();
        {
            let db = redb::Database::create(d.path().join(super::FILE_NAME)).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(OTHER).unwrap().insert(1u64, 1u64).unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(open(d.path()).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    /// A conflict changes nothing and does not stop the engine; a batch without keys still moves
    /// the applied LSN; deleting an absent key is not an error.
    #[test]
    fn conflicts_and_empty_batches() {
        let d = tempfile::tempdir().unwrap();
        let backend = open_backend(d.path(), &RedbOptions::default()).unwrap();
        let e = backend
            .apply(
                &put(b"x", b"1"),
                Lsn::new(7),
                Lsn::new(8),
                Commit::Checkpoint,
            )
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        assert_eq!(backend.snapshot().unwrap().get(b"x").unwrap(), None);
        backend
            .apply(&Batch::new(), Lsn::ZERO, Lsn::new(8), Commit::Lazy)
            .unwrap();
        backend
            .apply(
                &Batch::from([(b"x".to_vec(), None)]),
                Lsn::new(8),
                Lsn::new(9),
                Commit::Checkpoint,
            )
            .unwrap();
        assert_eq!(
            backend.snapshot().unwrap().applied_lsn().unwrap(),
            Lsn::new(9)
        );
    }

    #[test]
    fn reopening_an_initialized_file_does_not_commit() {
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
        fill(d.path(), 200);
        let path = d.path().join(super::FILE_NAME);
        let mut bytes = std::fs::read(&path).unwrap();
        // damage the data pages (leave the first pages with the super-header)
        for b in bytes.iter_mut().skip(4096 * 4) {
            *b ^= 0xA5;
        }
        std::fs::write(&path, &bytes).unwrap();
        // Never a panic: refused by default, with the file unchanged. Without the checks either
        // outcome is a clean Result.
        let e = open(d.path()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let trusting = RedbOptions {
            check_integrity_on_open: false,
            check_blocks: false,
            ..RedbOptions::default()
        };
        let _ = open_with_options(d.path(), &trusting);
    }
}
