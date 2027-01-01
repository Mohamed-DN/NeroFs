// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Opening and closing the configured datasets on the real stack (WP-MB2, R-MB2-18): the redb
//! metadata engine, the file journal and the native data plane under one `Vfs`.
//!
//! Next to the metadata file two small files live in `metadata_dir`: `dataset-id` (the dataset's
//! random identity, which `Vfs::open` takes as input and the metadata stamp then enforces) and
//! `nfs-handle-keys` (the file-handle MAC keys, R-MB2-11). Both are created on first start with
//! mode 0600 and read on every later start.
//!
//! `mode = "object"` swaps the native data plane for verified chunks in pack files, optionally
//! encrypted and copied to an S3 store ([`crate::storage`]); [`crate::maintenance`] does its
//! background work. **Experimental** until the lab evidence of these modes is recorded.

use std::fs::File;
use std::ops::Bound;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use nerofs_api::BackupImage;
use nerofs_core::config::{
    ChunkingConfig, Config, DataMode, DatasetConfig, ManyChangesConfig, ProfileConfig,
};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::rand::OsRng;
use nerofs_core::time::{Clock, SystemClock, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::FsDir;
use nerofs_journal::journal::SEGMENT_SUFFIX;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_metadata::schema::{
    InodeRecord, PREFIX_INODE, PREFIX_MANIFEST, QuotaLimits, QuotaSubject, SemanticProfile,
    format_key,
};
use nerofs_nfs::export::CREATE_VERIFIER_LEN;
use nerofs_nfs::handle::{HandleKeys, KEY_FILE_NAME, load_keys, load_or_create_keys};
use nerofs_nfs::recorded::FileAudit;
use nerofs_nfs::secure_file::{
    Created, check_private_dir, create_private_file, read_private_file, remove_stale_temp_files,
};
use nerofs_nfs::{Dataset, NodeRef, Resolved};
use nerofs_storage::IoBackend;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::remote_tier::{RemoteBridge, RemoteTierConfig};
use nerofs_storage::object::tier::{
    DEFAULT_TARGET_PACK_BYTES, FsPackBackend, LocalTier, PACK_SUFFIX,
};
use nerofs_vfs::data::DataStore;
use nerofs_vfs::data_native::NativeData;
use nerofs_vfs::data_object::{DEFAULT_OBJECT_MAX_FILE_SIZE, ObjectData};
use nerofs_vfs::vfs::{
    FolderCompared, FolderStory, FoundList, ImageDirs, InBin, MAX_READDIR, PathVersion, Person,
    QuotaMismatch, QuotaStatus, RecoverRequest, Recovered, SnapshotOrigin, SnapshotRecord,
    SnapshotSchedule, SnapshotState,
};
use nerofs_vfs::{
    Attr, DirPage, FailureCause, FileType, Gone, Limits, Moved, PathConf, SetAttr, StatFs, Vfs,
    VfsOptions, WriteReply,
};

use crate::audit::{AuditSettings, Names, Recorder};
use crate::backup_image::{Images, Released};
use crate::key_copies::{self, KeyCopyShown};
use crate::limits::{LimitsSample, Rules};
use crate::maintenance::{Maintenance, Schedule};
use crate::many_changes::{Change, Ended, Folders, Keeper, ManyChanges, Watching};
use crate::metrics::{DatasetSample, HealthSource};
use crate::scrub::{self, Scrub, ScrubThread, ScrubView};
use crate::snapshots::{Shown, SnapshotSample, Snapshots};
use crate::storage::{self, StoppableRemote, StorageServices, check_services};
use crate::store_answers::StoreAnswers;

/// The metadata engine of the real stack.
pub type RealEngine = BatchEngine<RedbBackend>;
/// The VFS of the real stack.
pub type RealVfs = Vfs<RealEngine, FsDir, NativeData>;

/// The VFS of an object-mode dataset.
pub type ObjectVfs = Vfs<RealEngine, FsDir, ObjectData<FsPackBackend>>;

/// The two data planes a dataset can have.
enum Plane {
    Native(Arc<RealVfs>),
    Object(Arc<ObjectVfs>),
}

/// File name of the dataset identity inside `metadata_dir`.
pub const DATASET_ID_FILE: &str = "dataset-id";

/// File in `data_dir` naming the dataset its files belong to.
pub(crate) const DATA_OWNER_FILE: &str = ".nerofs-dataset";

/// Second line of [`DATA_OWNER_FILE`] in the data directory of an object-mode dataset.
const OBJECT_OWNER_LINE: &str = "object";

/// File in `metadata_dir` that says [`DATA_OWNER_FILE`] was written: from then on a data directory
/// without it is the wrong one, for example the empty mount point of a disk that is not mounted.
pub(crate) const DATA_MARKED_FILE: &str = "data-dir-marked";

/// A dataset opened on the real stack.
pub struct OpenDataset {
    name: String,
    id: DatasetId,
    keys: Arc<HandleKeys>,
    plane: Plane,
    maintenance: Option<Maintenance>,
    /// `None` if it has no keys that could be copied.
    key_copy: Option<KeyCopyShown>,
    /// `None` without an S3 store.
    store: Option<Arc<StoreAnswers>>,
    /// `None` for offline commands.
    scrub: Option<ScrubThread>,
    /// The record of who changed what, if one is kept.
    audit: Option<Arc<Recorder>>,
    /// Whether many old files are changed at once, if somebody wants to know.
    changes: Option<Watching>,
    /// What holds for its users; `None` for offline commands.
    limits: Option<Arc<Rules>>,
    encrypted: bool,
    /// Keeps other processes out of the directories while anything uses the dataset.
    locks: Arc<DirLocks>,
    images: Arc<Images>,
}

/// What `open_object` opens.
struct OpenedObject {
    vfs: Arc<ObjectVfs>,
    /// See [`StoppableRemote`].
    stopping: Arc<AtomicBool>,
    key_copy: Option<KeyCopyShown>,
    store: Option<Arc<StoreAnswers>>,
}

/// What a dataset is opened for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// To serve it, with its background work.
    Serve,
    /// For a command.
    Offline,
    /// Once, right after it came back from a backup.
    Restore,
}

impl std::fmt::Debug for OpenDataset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenDataset")
            .field("name", &self.name)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn with_dataset(name: &str, e: Error) -> Error {
    Error::new(e.kind(), format!("dataset \"{name}\": {}", e.message())).with_source(e)
}

fn io_error(what: &str, path: &Path, e: std::io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("{what} {}", path.display())).with_source(e)
}

/// Creates `dir` (and its parents) with mode 0700 when it does not exist.
pub(crate) fn private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| io_error("cannot create directory", dir, e))
}

/// The locks on the data and journal directories. The metadata file has its own.
struct DirLocks {
    _data: File,
    _journal: File,
}

/// Locks directory `dir` for this process until the returned file is dropped. The lock is on
/// the directory itself, so it needs no write and no file that could be removed.
fn lock_dir(dir: &Path) -> Result<File> {
    let file = File::open(dir).map_err(|e| io_error("cannot open", dir, e))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::new(
            ErrorKind::InvalidConfig,
            format!("{} is in use by another server process", dir.display()),
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(io_error("cannot lock", dir, e)),
    }
}

/// Whether `path` exists (a symlink counts, wherever it points).
fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_error("cannot inspect", path, e)),
    }
}

/// Whether `name` is a pack file of the object data plane or a first-level directory of the native
/// one.
fn is_data(name: &str) -> bool {
    is_shard(name) || name.ends_with(PACK_SUFFIX)
}

/// Whether `name` is a first-level directory of the native data plane.
fn is_shard(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether an entry of `dir` satisfies `wanted`; a directory that does not exist has none.
fn has_entry(dir: &Path, wanted: impl Fn(&str) -> bool) -> Result<bool> {
    if !exists(dir)? {
        return Ok(false);
    }
    for entry in std::fs::read_dir(dir).map_err(|e| io_error("cannot list", dir, e))? {
        let entry = entry.map_err(|e| io_error("cannot list", dir, e))?;
        if entry.file_name().to_str().is_some_and(&wanted) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Checks that the files in the data directory can belong to dataset `id`: file names there are
/// inode numbers, so two datasets sharing a directory would overwrite each other's files. This runs
/// before the journal is replayed, because a replay into the wrong directory counts as done and its
/// records are then gone.
///
/// A directory that holds data is refused while the dataset has neither metadata nor journal: a new
/// dataset would write over that data.
///
/// Without an `id` only a new dataset may start: anything that is there belongs to a dataset whose
/// `metadata_dir` is lost or not mounted. This writes nothing and creates no directory.
fn check_data_owner(cfg: &DatasetConfig, id: Option<DatasetId>) -> Result<()> {
    let dir = &cfg.data_dir;
    let metadata = cfg.metadata_dir.join(redb_engine::FILE_NAME);
    let has_journal = has_entry(&cfg.journal_dir, |n| n.ends_with(SEGMENT_SUFFIX))?;
    // An object-mode dataset gets its id after its metadata file, and a start that ended in between
    // is repeated: `check_metadata` tells whether the file is empty.
    let may_be_new = cfg.mode == DataMode::Object && id.is_none();
    let has_state = has_journal || (exists(&metadata)? && !may_be_new);
    let path = dir.join(DATA_OWNER_FILE);
    let has_owner = exists(&path)?;
    if id.is_none() && (has_state || has_owner) {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!(
                "{} has no {DATASET_ID_FILE}, but {}: is its disk mounted? If not, bring the \
                 directory back or restore a backup. A new dataset needs directories of its own",
                cfg.metadata_dir.display(),
                if has_owner {
                    format!(
                        "{} belongs to another dataset or to this one",
                        dir.display()
                    )
                } else {
                    "the dataset is not new".to_owned()
                }
            ),
        ));
    }
    if !has_state && has_entry(dir, is_data)? {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!(
                "{} already holds data, but the dataset has no metadata: check data_dir and \
                 metadata_dir, or restore a backup (docs/OPERATIONS.md, section 7)",
                dir.display()
            ),
        ));
    }
    let marked = exists(&cfg.metadata_dir.join(DATA_MARKED_FILE))?;
    if !has_owner {
        if marked {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                format!(
                    "{} is not the data directory of this dataset ({DATA_OWNER_FILE} is missing): is \
                     its disk mounted?",
                    dir.display()
                ),
            ));
        }
        return Ok(());
    }
    let owner = read_private_file(&path, 128)?;
    let mut lines = owner.lines();
    let named = lines
        .next()
        .and_then(|l| DatasetId::from_str(l.trim()).ok());
    if cfg.mode != DataMode::Object && lines.next() == Some(OBJECT_OWNER_LINE) {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!(
                "{} holds the data of a dataset created with mode = \"object\"; the mode cannot be changed",
                dir.display()
            ),
        ));
    }
    if named.is_none() || named != id {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!(
                "{} belongs to another dataset (see {DATA_OWNER_FILE} in it): use its own data_dir, \
                 or, if metadata_dir was lost or is not mounted, bring it back or restore a backup",
                dir.display()
            ),
        ));
    }
    // A dataset that opened once always has a journal. With an empty metadata file as well, the
    // recovery refuses it and says more.
    if marked && !has_journal && std::fs::metadata(&metadata).is_ok_and(|m| m.len() > 0) {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!(
                "{} holds no journal, but the dataset is not new: is its disk mounted? If the journal \
                 is lost, restore a backup (docs/OPERATIONS.md, section 7)",
                cfg.journal_dir.display()
            ),
        ));
    }
    Ok(())
}

/// Whether a dataset has used this data directory: it names an owner or holds data.
fn data_dir_in_use(cfg: &DatasetConfig) -> Result<bool> {
    Ok(exists(&cfg.data_dir.join(DATA_OWNER_FILE))? || has_entry(&cfg.data_dir, is_shard)?)
}

/// Refuses a data directory without any data when the metadata knows files. A dataset older than
/// [`DATA_OWNER_FILE`] has nothing else that tells an empty mount point from its data directory.
fn check_data_present(cfg: &DatasetConfig, engine: &RealEngine) -> Result<()> {
    if data_dir_in_use(cfg)? {
        return Ok(());
    }
    let view = engine.read()?;
    let end = [PREFIX_INODE + 1];
    let mut from = vec![PREFIX_INODE];
    loop {
        let rows = view.range(Bound::Excluded(&from), Bound::Excluded(&end), 1024)?;
        let Some((last, _)) = rows.last() else {
            return Ok(());
        };
        from.clone_from(last);
        // The checkpoint syncs the data of a file before its metadata row, and shard directories are
        // never removed, so one such row proves that the data directory had one.
        if rows.iter().any(|(_, row)| {
            InodeRecord::decode(row).is_ok_and(|inode| inode.file_type == FileType::Regular)
        }) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                format!(
                    "{} is empty, but the dataset has files: is its disk mounted?",
                    cfg.data_dir.display()
                ),
            ));
        }
    }
}

/// As [`check_data_present`] for an object-mode dataset: its manifests name chunks, so there was a
/// pack. After a loss of all local packs the administrator puts [`DATA_OWNER_FILE`] there.
fn check_packs_present(cfg: &DatasetConfig, engine: &RealEngine) -> Result<()> {
    if exists(&cfg.data_dir.join(DATA_OWNER_FILE))?
        || has_entry(&cfg.data_dir, |n| n.ends_with(PACK_SUFFIX))?
        || !has_manifest(engine)?
    {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::InvalidConfig,
        format!(
            "{} is empty, but the dataset has files: is its disk mounted?",
            cfg.data_dir.display()
        ),
    ))
}

/// Looks into the metadata file, if there is one, before anything is created: it must not know files
/// while `data_dir` has none, and without an `id` it must be empty.
fn check_metadata(cfg: &DatasetConfig, id: Option<DatasetId>) -> Result<()> {
    if !exists(&cfg.metadata_dir.join(redb_engine::FILE_NAME))? {
        return Ok(());
    }
    let engine = redb_engine::open(&cfg.metadata_dir)?;
    if id.is_none() && !is_fresh(&engine, &cfg.journal_dir)? {
        return Err(missing_id(cfg));
    }
    if cfg.mode == DataMode::Object {
        check_packs_present(cfg, &engine)
    } else {
        check_data_present(cfg, &engine)
    }
}

fn missing_id(cfg: &DatasetConfig) -> Error {
    Error::new(
        ErrorKind::InvalidConfig,
        format!(
            "{} is missing: restore metadata_dir",
            cfg.metadata_dir.join(DATASET_ID_FILE).display()
        ),
    )
}

/// Names dataset `id` as the owner of its data directory, then notes in the metadata directory that
/// this was done. A full or read-only disk is only logged, so that a damaged dataset can still be
/// inspected; the next start tries again.
fn record_data_owner(cfg: &DatasetConfig, id: DatasetId) {
    let text = if cfg.mode == DataMode::Object {
        format!("{id}\n{OBJECT_OWNER_LINE}\n")
    } else {
        format!("{id}\n")
    };
    for path in [
        cfg.data_dir.join(DATA_OWNER_FILE),
        cfg.metadata_dir.join(DATA_MARKED_FILE),
    ] {
        let done = exists(&path).and_then(|there| {
            if !there {
                remove_stale_temp_files(&path);
                create_private_file(&path, text.as_bytes())?;
            }
            Ok(())
        });
        if let Err(e) = done {
            tracing::warn!(
                dataset = %cfg.name, error = %e, "cannot record the owner of the data directory"
            );
            return;
        }
    }
}

/// Reads the dataset id at `path`, if there is one. The same checks as for the handle key file apply
/// (owner, mode, not a symlink, directory not writable by others).
pub(crate) fn read_dataset_id(path: &Path) -> Result<Option<DatasetId>> {
    if !exists(path)? {
        return Ok(None);
    }
    let text = read_private_file(path, 128)?;
    DatasetId::from_str(text.trim()).map(Some).map_err(|e| {
        Error::new(
            ErrorKind::InvalidConfig,
            format!("{}: not a dataset id (32 hex digits)", path.display()),
        )
        .with_source(e)
    })
}

/// Reads the dataset id at `path`, or creates it (random, 0600, atomically) when the file is absent.
fn load_or_create_dataset_id(path: &Path) -> Result<DatasetId> {
    remove_stale_temp_files(path);
    for _ in 0..2 {
        if let Some(id) = read_dataset_id(path)? {
            return Ok(id);
        }
        let id = DatasetId::random(&mut OsRng)?;
        if create_private_file(path, format!("{id}\n").as_bytes())? == Created::Yes {
            return Ok(id);
        }
        // Created by someone else in between: read theirs.
    }
    Err(Error::new(
        ErrorKind::Io,
        format!(
            "{}: the file keeps appearing and disappearing",
            path.display()
        ),
    ))
}

/// Adds the resolved path `real` of a directory to `known`, or refuses it if it is the same as, or
/// inside, one that is there.
fn refuse_shared(
    known: &mut Vec<(String, PathBuf)>,
    d: &DatasetConfig,
    key: &str,
    dir: &Path,
    real: PathBuf,
) -> Result<()> {
    let label = format!("dataset \"{}\" {key}", d.name);
    if let Some((other, _)) = known
        .iter()
        .find(|(_, p)| p.starts_with(&real) || real.starts_with(p))
    {
        return Err(with_dataset(
            &d.name,
            Error::new(
                ErrorKind::InvalidConfig,
                format!(
                    "{label} ({}) resolves to the same path as or inside {other}",
                    dir.display()
                ),
            ),
        ));
    }
    known.push((label, real));
    Ok(())
}

/// A configured dataset that did not open.
#[derive(Debug)]
pub struct FailedDataset {
    /// The configured name.
    pub name: String,
    /// The identity in its metadata directory or, if that is missing, in its data directory. The
    /// second may be that of another dataset, so there are no `keys` with it.
    pub id: Option<DatasetId>,
    /// Its file-handle keys, if they can be read: they tell its clients from strangers.
    pub keys: Option<Arc<HandleKeys>>,
    /// Why it did not open.
    pub error: Error,
}

impl FailedDataset {
    fn new(cfg: &DatasetConfig, error: Error) -> Self {
        let read = |path: PathBuf| read_dataset_id(&path).ok().flatten();
        let own = read(cfg.metadata_dir.join(DATASET_ID_FILE));
        Self {
            name: cfg.name.clone(),
            id: own.or_else(|| read(cfg.data_dir.join(DATA_OWNER_FILE))),
            keys: own
                .and_then(|_| load_keys(&cfg.metadata_dir.join(KEY_FILE_NAME)).ok())
                .map(Arc::new),
            error,
        }
    }
}

/// Opens every dataset of `config` with `open`. One that does not open is in the second list and
/// does not keep the others from opening. One that `ready` refuses is not touched at all.
///
/// # Errors
///
/// `InvalidConfig` when two datasets share a directory, under whatever names: nothing is opened.
pub(crate) fn open_each(
    config: &Config,
    ready: impl Fn(&DatasetConfig) -> Result<()>,
    open: impl Fn(&DatasetConfig) -> Result<OpenDataset>,
) -> Result<(Vec<OpenDataset>, Vec<FailedDataset>)> {
    let mut known = Vec::new();
    let mut usable = Vec::new();
    let mut failed = Vec::new();
    // Two names for one directory are seen before either dataset is opened, also if one of them cannot
    // be opened for another reason.
    for d in &config.datasets {
        match resolved_dirs(d) {
            Ok(dirs) => {
                for (key, dir, real) in dirs {
                    refuse_shared(&mut known, d, key, dir, real)?;
                }
                match ready(d) {
                    Ok(()) => usable.push(d),
                    Err(e) => failed.push(FailedDataset::new(d, with_dataset(&d.name, e))),
                }
            }
            Err(e) => failed.push(FailedDataset::new(d, e)),
        }
    }
    let mut datasets = Vec::new();
    for d in usable {
        // Damage that a check misses may end in a panic: that too concerns this dataset only.
        let result = catch_unwind(AssertUnwindSafe(|| open(d))).unwrap_or_else(|_| {
            Err(with_dataset(
                &d.name,
                Error::new(ErrorKind::Corrupt, "opening the dataset panicked"),
            ))
        });
        match result {
            Ok(dataset) => datasets.push(dataset),
            Err(e) => failed.push(FailedDataset::new(d, e)),
        }
    }
    Ok((datasets, failed))
}

/// Resolves the paths of the directories of a dataset, also of those that do not exist yet.
fn resolved_dirs(d: &DatasetConfig) -> Result<Vec<(&'static str, &Path, PathBuf)>> {
    [
        ("journal_dir", d.journal_dir.as_path()),
        ("metadata_dir", d.metadata_dir.as_path()),
        ("data_dir", d.data_dir.as_path()),
    ]
    .into_iter()
    .map(|(key, dir)| {
        let real = resolve(dir).map_err(|e| with_dataset(&d.name, e))?;
        Ok((key, dir, real))
    })
    .collect()
}

/// The path that `dir` has once it and its missing parents are created.
fn resolve(dir: &Path) -> Result<PathBuf> {
    let missing = |e| io_error("cannot resolve", dir, e);
    // Without a slash at the end, which would hide a link to nowhere.
    let dir = &dir.components().collect::<PathBuf>();
    let mut there = dir.as_path();
    while !exists(there)? {
        there = there
            .parent()
            .ok_or_else(|| missing(std::io::ErrorKind::NotFound.into()))?;
    }
    let rest = dir
        .strip_prefix(there)
        .map_err(|e| missing(std::io::Error::other(e)))?;
    let real = std::fs::canonicalize(there).map_err(missing)?;
    Ok(if rest.as_os_str().is_empty() {
        real
    } else {
        real.join(rest)
    })
}

/// Checks every dataset's directories and (when present) its `dataset-id` and `nfs-handle-keys`
/// files with the same rules `serve` enforces, without creating or modifying anything (R-MB2-47).
/// The missing directories of a new dataset are reported as `"will be created"` notes, not errors, and
/// so are its exports below `/`. Whether an existing dataset has the directory of an export is not
/// checked: that needs the dataset open.
///
/// # Errors
///
/// `InvalidConfig` or `Io` if an existing directory or file breaks a rule or cannot be read.
pub fn check_datasets(config: &Config) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    check_services(config)?;
    crate::nfs_stack::certificates(config)?;
    notes.extend(crate::nfs_stack::beside_tls(config));
    for d in config
        .datasets
        .iter()
        .filter(|d| d.mode == DataMode::Object)
    {
        notes.push(format!(
            "dataset \"{}\": object mode is experimental; keep another copy of the data",
            d.name
        ));
        if let Some(s) = &d.snapshots
            && (!s.expire || d.gc_interval() == 0)
        {
            notes.push(format!(
                "dataset \"{}\": snapshots are taken but none is removed (expire = false or gc_interval_secs = 0); at {} no \
                 more can be taken",
                d.name,
                nerofs_vfs::vfs::MAX_LIVE_SNAPSHOTS
            ));
        }
        notes.extend(key_copies::note(config, d));
        notes.extend(Images::new(d).note());
        if !d.encrypted() && d.s3.is_some() {
            notes.push(format!(
                "dataset \"{}\": not encrypted; the S3 store will hold readable data",
                d.name
            ));
        }
    }
    let mut canonical: Vec<(String, PathBuf)> = Vec::new();
    for d in &config.datasets {
        if d.many_changes.is_some() && d.mode == DataMode::Native {
            notes.push(format!(
                "dataset \"{}\": [dataset.many_changes] tells you and keeps no snapshot, because plain files have none",
                d.name
            ));
        }
        for (key, dir) in [
            ("journal_dir", &d.journal_dir),
            ("metadata_dir", &d.metadata_dir),
            ("data_dir", &d.data_dir),
        ] {
            match std::fs::symlink_metadata(dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    notes.push(format!(
                        "dataset \"{}\": {}: will be created",
                        d.name,
                        dir.display()
                    ));
                }
                Err(e) => return Err(with_dataset(&d.name, io_error("cannot inspect", dir, e))),
                Ok(_) => {
                    check_private_dir(dir).map_err(|e| with_dataset(&d.name, e))?;
                }
            }
            let real = resolve(dir).map_err(|e| with_dataset(&d.name, e))?;
            refuse_shared(&mut canonical, d, key, dir, real)?;
        }
        let id = read_dataset_id(&d.metadata_dir.join(DATASET_ID_FILE))
            .map_err(|e| with_dataset(&d.name, e))?;
        check_data_owner(d, id).map_err(|e| with_dataset(&d.name, e))?;
        if id.is_none() {
            // A new dataset (`check_data_owner` refused the other cases) starts empty.
            for e in &config.exports {
                if e.dataset == d.name && e.path.split('/').any(|part| !part.is_empty()) {
                    notes.push(format!(
                        "export \"{}\": {} does not exist in the new dataset \"{}\": mounts are refused until it is made, through an export of \"/\"",
                        e.name, e.path, d.name
                    ));
                }
            }
        }
        if matches!(
            std::fs::symlink_metadata(&d.metadata_dir),
            Ok(md) if md.file_type().is_dir()
        ) {
            let key_path = d.metadata_dir.join(KEY_FILE_NAME);
            match std::fs::symlink_metadata(&key_path) {
                Ok(_) => {
                    load_keys(&key_path).map_err(|e| with_dataset(&d.name, e))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(with_dataset(
                        &d.name,
                        io_error("cannot inspect", &key_path, e),
                    ));
                }
            }
        }
    }
    Ok(notes)
}

/// The configured limit of the local packs, in bytes.
fn capacity(cfg: &DatasetConfig) -> u64 {
    cfg.local_capacity_gib.unwrap_or(1).saturating_mul(1 << 30)
}

/// Less available space than this starts a garbage collection early.
fn low_space(capacity: u64) -> u64 {
    (capacity / 4).clamp(256 << 20, 8 << 30)
}

/// The VFS name of a configured profile.
#[must_use]
pub fn semantic_profile(p: ProfileConfig) -> SemanticProfile {
    match p {
        ProfileConfig::Windows => SemanticProfile::Windows,
        ProfileConfig::Mixed => SemanticProfile::Mixed,
        _ => SemanticProfile::Posix,
    }
}

/// Whether the dataset has never held anything: no metadata and no journal. Only then may keys
/// and markers be created.
fn is_fresh(engine: &RealEngine, journal_dir: &Path) -> Result<bool> {
    if engine.read()?.get(&format_key())?.is_some() {
        return Ok(false);
    }
    Ok(!has_entry(journal_dir, |n| n.ends_with(SEGMENT_SUFFIX))?)
}

/// Refuses a dataset that looks new although it was open before: its metadata and journal are
/// lost, or not restored yet. Going on would start an empty dataset in its place.
fn check_not_partial(cfg: &DatasetConfig) -> Result<()> {
    for path in [
        cfg.metadata_dir.join(DATA_MARKED_FILE),
        cfg.data_dir.join(DATA_OWNER_FILE),
    ] {
        if exists(&path)? {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                format!(
                    "the dataset has neither metadata nor a journal, but {} says that it was in use, \
                     so no new dataset was created: restore a backup of metadata_dir and journal_dir, or \
                     use new directories for a new dataset",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Whether the metadata describes files of the object data plane.
fn has_manifest(engine: &RealEngine) -> Result<bool> {
    let first = engine.read()?.range(
        Bound::Included(&[PREFIX_MANIFEST]),
        Bound::Excluded(&[PREFIX_MANIFEST + 1]),
        1,
    )?;
    Ok(!first.is_empty())
}

/// Refuses to open the data of an object-mode dataset as a native one when the file that names the
/// data plane is lost.
fn check_not_object(cfg: &DatasetConfig, engine: &RealEngine) -> Result<()> {
    if !has_manifest(engine)? && !has_entry(&cfg.data_dir, |n| n.ends_with(PACK_SUFFIX))? {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::InvalidConfig,
        format!(
            "the dataset was created with mode = \"object\" (its file {} in metadata_dir is \
             lost); set that mode and restore the file, which holds the one word object",
            storage::DATA_PLANE_FILE
        ),
    ))
}

impl Plane {
    fn profile(&self) -> SemanticProfile {
        match self {
            Self::Native(vfs) => vfs.profile(),
            Self::Object(vfs) => vfs.profile(),
        }
    }
}

impl OpenDataset {
    /// Opens (creating the directories, the identity and the handle keys on first use) and
    /// recovers the dataset. The journal is replayed here when the last run did not close. An
    /// object-mode dataset also starts its background work.
    ///
    /// # Errors
    ///
    /// Any error of the stack, prefixed with the dataset name.
    pub fn open(
        cfg: &DatasetConfig,
        backend: &Arc<dyn IoBackend>,
        services: &StorageServices,
        max_dirty_files: usize,
    ) -> Result<Self> {
        Self::open_inner(cfg, backend, services, max_dirty_files, Purpose::Serve)
            .map_err(|e| with_dataset(&cfg.name, e))
    }

    /// As [`OpenDataset::open`], without background work (offline commands). It never creates a
    /// dataset, nor a key.
    ///
    /// # Errors
    ///
    /// `NotFound` if there is no dataset yet; otherwise as [`OpenDataset::open`].
    pub fn open_offline(
        cfg: &DatasetConfig,
        backend: &Arc<dyn IoBackend>,
        services: &StorageServices,
        max_dirty_files: usize,
    ) -> Result<Self> {
        crate::verify_copy::require_existing(cfg)?;
        Self::open_inner(cfg, backend, services, max_dirty_files, Purpose::Offline)
            .map_err(|e| with_dataset(&cfg.name, e))
    }

    /// As [`OpenDataset::open_offline`] for a dataset from a backup, whose keys may be newer: what they show as
    /// erased is erased again.
    pub(crate) fn open_restored(
        cfg: &DatasetConfig,
        backend: &Arc<dyn IoBackend>,
        services: &StorageServices,
        max_dirty_files: usize,
    ) -> Result<Self> {
        crate::verify_copy::require_existing(cfg)?;
        Self::open_inner(cfg, backend, services, max_dirty_files, Purpose::Restore)
            .map_err(|e| with_dataset(&cfg.name, e))
    }

    fn open_inner(
        cfg: &DatasetConfig,
        backend: &Arc<dyn IoBackend>,
        services: &StorageServices,
        max_dirty_files: usize,
        purpose: Purpose,
    ) -> Result<Self> {
        let background = purpose == Purpose::Serve;
        if purpose != Purpose::Restore {
            key_copies::refuse_unfinished_restore(cfg)?;
        }
        let dirs = [&cfg.journal_dir, &cfg.metadata_dir, &cfg.data_dir];
        for dir in dirs {
            if exists(dir)? {
                check_private_dir(dir)?;
            }
        }
        let locked = exists(&cfg.data_dir)?
            .then(|| lock_dir(&cfg.data_dir))
            .transpose()?;
        // Before anything is created: a refused start leaves the mount point of a missing disk as it was.
        let id_path = cfg.metadata_dir.join(DATASET_ID_FILE);
        let object = cfg.mode == DataMode::Object;
        let mut found = read_dataset_id(&id_path)?;
        check_data_owner(cfg, found)?;
        if locked.is_none() || (object && found.is_none()) {
            check_metadata(cfg, found)?;
        }
        for dir in dirs {
            private_dir(dir)?;
            check_private_dir(dir)?;
        }
        let data_lock = match locked {
            Some(lock) => lock,
            None => {
                let lock = lock_dir(&cfg.data_dir)?;
                // Something may have been mounted there, or another server begun, in between.
                found = read_dataset_id(&id_path)?;
                check_data_owner(cfg, found)?;
                lock
            }
        };
        // Two configurations may name the same journal with different data directories.
        let journal_lock = lock_dir(&cfg.journal_dir)?;
        // Nobody reads the images of an earlier run: they go before the dataset is served.
        let images = Arc::new(Images::new(cfg));
        if background && let Err(e) = images.clear() {
            tracing::warn!(dataset = %cfg.name, error = %e, "cannot remove old backup images");
        }
        if !object {
            found = Some(load_or_create_dataset_id(&id_path)?);
        }

        let keys = Arc::new(load_or_create_keys(
            &cfg.metadata_dir.join(KEY_FILE_NAME),
            &mut OsRng,
        )?);
        let engine = Arc::new(redb_engine::open(&cfg.metadata_dir)?);
        let fresh = is_fresh(&engine, &cfg.journal_dir)?;
        if fresh {
            check_not_partial(cfg)?;
            if !background {
                return Err(Error::new(
                    ErrorKind::NotFound,
                    "the dataset has never been started: there is nothing in it yet",
                ));
            }
        }
        if !object {
            storage::refuse_object_files(&cfg.metadata_dir)?;
        }
        let id = match found {
            Some(id) if !(object && fresh) => id,
            _ if object && fresh => storage::begin_first_start(&cfg.metadata_dir, &id_path, found)?,
            _ => return Err(missing_id(cfg)),
        };
        storage::pin_data_plane(&cfg.metadata_dir, object, fresh)?;
        if !object {
            check_not_object(cfg, &engine)?;
            check_data_present(cfg, &engine)?;
        } else if !fresh {
            check_packs_present(cfg, &engine)?;
        }
        let options = VfsOptions {
            root_uid: cfg.root_uid,
            root_gid: cfg.root_gid,
            root_mode: cfg.root_mode_bits(),
            profile: semantic_profile(cfg.profile),
            // A refused start leaves an empty metadata file behind, so the files that exist do not
            // tell whether this dataset is new. Only the recovery knows.
            allow_create: !data_dir_in_use(cfg)?,
            accept_restored_backup: purpose == Purpose::Restore,
            ..VfsOptions::default()
        };
        let mut maintenance = None;
        let mut key_copy = None;
        let mut store = None;
        // What the open finds is logged with the name.
        let opening = tracing::error_span!("open", dataset = %cfg.name).entered();
        let plane = if object {
            let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
            let opened = Self::open_object(
                cfg,
                id,
                engine,
                services,
                Arc::clone(&clock),
                options,
                fresh,
            )?;
            (key_copy, store) = (opened.key_copy, opened.store);
            let vfs = opened.vfs;
            let theirs = Arc::clone(&images);
            vfs.set_relief(Box::new(move || theirs.make_room()));
            if background {
                let secs = |n: u32| Duration::from_secs(u64::from(n));
                maintenance = Some(Maintenance::start(
                    &cfg.name,
                    Arc::clone(&vfs),
                    Schedule {
                        drain: cfg.s3.as_ref().map(|_| secs(cfg.drain_interval())),
                        gc: (cfg.gc_interval() > 0).then(|| secs(cfg.gc_interval())),
                        gc_grace: secs(cfg.gc_grace()),
                        low_space: low_space(capacity(cfg)),
                        key_copy: key_copy.as_ref().is_some_and(KeyCopyShown::wanted),
                        images: Arc::clone(&images),
                        snapshots: cfg
                            .snapshots
                            .as_ref()
                            .map(|s| Snapshots::new(s, cfg.gc_interval() > 0, clock)),
                    },
                    opened.stopping,
                )?);
            }
            Plane::Object(vfs)
        } else {
            Plane::Native(Arc::new(RealVfs::open(
                engine,
                FsDir::create(cfg.journal_dir.clone())?,
                Arc::new(
                    NativeData::open(&cfg.data_dir, id, Arc::clone(backend))?
                        .with_max_dirty_files(max_dirty_files),
                ),
                id,
                Arc::new(SystemClock::new()),
                options,
            )?))
        };
        // Only now: the metadata and the journal have confirmed the id.
        record_data_owner(cfg, id);
        if object {
            storage::end_first_start(&cfg.metadata_dir)?;
        }
        drop(opening);
        tracing::info!(
            dataset = %cfg.name,
            id = %id,
            mode = cfg.mode.as_str(),
            encrypted = cfg.encrypted(),
            s3 = cfg.s3.as_deref().unwrap_or("none"),
            profile = ?plane.profile(),
            "dataset opened"
        );
        if object {
            tracing::warn!(
                dataset = %cfg.name,
                "object mode is experimental; keep another copy of the data"
            );
        }
        let copies = key_copy.as_ref().map(|k| k.get().state);
        if background && copies == Some(key_copies::KeyCopyState::NoPlace) {
            tracing::warn!(
                dataset = %cfg.name,
                "no copy_dir for a copy of its keys: nerofs-backup cannot save it (docs/OPERATIONS.md, section 6.2)"
            );
        }
        if let Some(s3) = cfg.s3.as_deref().filter(|_| !cfg.encrypted()) {
            tracing::warn!(
                dataset = %cfg.name,
                s3,
                "the dataset is not encrypted: whoever can read the bucket can read its files"
            );
        }
        let locks = Arc::new(DirLocks {
            _data: data_lock,
            _journal: journal_lock,
        });
        let scrub = background
            .then(|| match &plane {
                Plane::Native(vfs) => scrub::start(&cfg.name, vfs, &locks, &cfg.scrub, &mut OsRng),
                Plane::Object(vfs) => scrub::start(&cfg.name, vfs, &locks, &cfg.scrub, &mut OsRng),
            })
            .transpose()?;
        Ok(Self {
            name: cfg.name.clone(),
            id,
            keys,
            plane,
            maintenance,
            key_copy,
            store,
            scrub,
            audit: None,
            changes: None,
            limits: None,
            encrypted: cfg.encrypted(),
            locks,
            images,
        })
    }

    /// Records from now on who changes what, also through views that are asked for later.
    ///
    /// # Errors
    ///
    /// The thread that writes does not start. A record that cannot be written is no error: its state says so.
    pub fn record(&mut self, settings: AuditSettings) -> Result<()> {
        let names: Weak<dyn Names> = match &self.plane {
            Plane::Native(vfs) => Arc::downgrade(&(Arc::clone(vfs) as Arc<dyn Names>)),
            Plane::Object(vfs) => Arc::downgrade(&(Arc::clone(vfs) as Arc<dyn Names>)),
        };
        let clock = Arc::new(SystemClock::new());
        let recorder = Recorder::start(&self.name, self.id, settings, names, clock)
            .map_err(|e| with_dataset(&self.name, e))?;
        self.audit = Some(recorder);
        Ok(())
    }

    /// Notices from now on when one user deletes or rewrites many old files at once, also through views that are asked for
    /// later. `state_dir` is the server's own directory.
    ///
    /// # Errors
    ///
    /// The thread does not start.
    pub fn watch_changes(
        &mut self,
        config: &ManyChangesConfig,
        state_dir: Option<&Path>,
    ) -> Result<()> {
        let clock = Arc::new(SystemClock::new());
        let changes = ManyChanges::new(&self.name, self.id, config, state_dir, clock);
        let watching = match &self.plane {
            Plane::Native(vfs) => Watching::start(changes, Arc::clone(vfs)),
            Plane::Object(vfs) => Watching::start(changes, Arc::clone(vfs)),
        };
        self.changes = Some(watching.map_err(|e| with_dataset(&self.name, e))?);
        Ok(())
    }

    /// Gives the users the limits of `rules`, and turns the counting on for that. If that fails the dataset is
    /// served all the same: somebody must be able to delete files. An alert tells, and the next look tries again.
    pub(crate) fn limit_users(&mut self, rules: Rules) {
        if let Some(defaults) = &rules.defaults {
            let counts = match &self.plane {
                Plane::Native(vfs) => {
                    vfs.set_user_defaults(defaults.clone());
                    count_for_default(vfs)
                }
                Plane::Object(vfs) => {
                    vfs.set_user_defaults(defaults.clone());
                    count_for_default(vfs)
                }
            };
            if let Err(e) = counts {
                tracing::error!(
                    dataset = %self.name,
                    error = %e,
                    "what people use cannot be counted, so the default limits do not hold"
                );
            }
        }
        self.limits = Some(Arc::new(rules));
    }

    fn changes(&self) -> Option<Arc<ManyChanges>> {
        self.changes.as_ref().map(|w| Arc::clone(&w.changes))
    }

    /// The record of who changed what, if one is kept.
    #[must_use]
    pub fn recorder(&self) -> Option<&Arc<Recorder>> {
        self.audit.as_ref()
    }

    fn open_object(
        cfg: &DatasetConfig,
        id: DatasetId,
        engine: Arc<RealEngine>,
        services: &StorageServices,
        clock: Arc<dyn Clock>,
        options: VfsOptions,
        fresh: bool,
    ) -> Result<OpenedObject> {
        let (crypto, key_store, shown) = if cfg.encrypted() {
            let holder = services.holder(cfg)?;
            let (crypto, store, shown) =
                storage::open_crypto(&cfg.metadata_dir, id, &holder, fresh)?;
            (Some(crypto), Some(store), shown)
        } else {
            storage::refuse_lost_encryption(&cfg.metadata_dir)?;
            (None, None, None)
        };
        let tier = LocalTier::open(
            FsPackBackend::open(cfg.data_dir.clone())?,
            id,
            capacity(cfg),
            DEFAULT_TARGET_PACK_BYTES,
        )?;
        let policy = match cfg.chunking {
            Some(ChunkingConfig::Large) => ChunkPolicy::DefaultFastCdc,
            _ => ChunkPolicy::SmallFileFastCdc,
        };
        let mut data = ObjectData::new(
            tier,
            id,
            crypto.clone(),
            policy,
            DEFAULT_OBJECT_MAX_FILE_SIZE,
        );
        let stopping = Arc::new(AtomicBool::new(false));
        let mut answers = None;
        let remote = services.remote(cfg)?;
        storage::pin_remote_target(
            &cfg.metadata_dir,
            remote.as_ref().map(|r| r.target.as_str()),
        )?;
        if let Some(remote) = remote {
            let shared = answers.insert(Arc::new(StoreAnswers::new(Instant::now())));
            let store = Arc::new(StoppableRemote {
                inner: remote.store,
                stopping: Arc::clone(&stopping),
                answers: Arc::clone(shared),
            });
            data = data.with_remote(Arc::new(
                RemoteBridge::new(
                    store,
                    clock.clone(),
                    RemoteTierConfig {
                        // Configuration validation asked for the opt-in already.
                        allow_plaintext: cfg.allow_unencrypted_s3,
                        ..RemoteTierConfig::default()
                    },
                )
                .with_turns(remote.turns),
            ));
        }
        let options = VfsOptions {
            crypto,
            key_store,
            ..options
        };
        let vfs = ObjectVfs::open(
            engine,
            FsDir::create(cfg.journal_dir.clone())?,
            Arc::new(data),
            id,
            clock,
            options,
        )?;
        Ok(OpenedObject {
            vfs: Arc::new(vfs),
            stopping,
            key_copy: shown,
            store: answers,
        })
    }

    /// The configured name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The dataset identity.
    #[must_use]
    pub fn id(&self) -> DatasetId {
        self.id
    }

    /// The file-handle keys.
    #[must_use]
    pub fn keys(&self) -> Arc<HandleKeys> {
        Arc::clone(&self.keys)
    }

    /// The VFS of a native dataset (shared with the protocol code).
    #[must_use]
    pub fn vfs(&self) -> Option<&Arc<RealVfs>> {
        match &self.plane {
            Plane::Native(vfs) => Some(vfs),
            Plane::Object(_) => None,
        }
    }

    /// The VFS of an object-mode dataset.
    #[must_use]
    pub fn object_vfs(&self) -> Option<&Arc<ObjectVfs>> {
        match &self.plane {
            Plane::Native(_) => None,
            Plane::Object(vfs) => Some(vfs),
        }
    }

    /// The protocol-facing view of the dataset.
    #[must_use]
    pub fn dataset(&self) -> Arc<dyn Dataset> {
        match &self.plane {
            Plane::Native(vfs) => Arc::new(RealDataset {
                id: self.id,
                vfs: Arc::clone(vfs),
                audit: self.audit.clone(),
                changes: self.changes(),
                _locks: Arc::clone(&self.locks),
            }),
            Plane::Object(vfs) => Arc::new(RealDataset {
                id: self.id,
                vfs: Arc::clone(vfs),
                audit: self.audit.clone(),
                changes: self.changes(),
                _locks: Arc::clone(&self.locks),
            }),
        }
    }

    /// Moves the dataset to other file name rules (`PC-14`, `PC-88`). The configuration has to
    /// name the new profile from then on.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` or `InvalidArgument` when existing names do not fit the new rules, with
    /// the first of them; nothing is changed then.
    pub fn switch_profile(&self, target: SemanticProfile) -> Result<()> {
        match &self.plane {
            Plane::Native(vfs) => switch(vfs, target),
            Plane::Object(vfs) => switch(vfs, target),
        }
        .map_err(|e| with_dataset(&self.name, e))
    }

    /// Asks the background work to end, without waiting ([`OpenDataset::close`] waits).
    pub fn request_stop(&self) {
        if let Some(m) = &self.maintenance {
            m.request_stop();
        }
        if let Some(s) = &self.scrub {
            s.0.request_stop();
        }
        if let Some(c) = &self.changes {
            c.request_stop();
        }
        if let Some(a) = &self.audit {
            a.request_stop();
        }
    }

    /// The health view of the dataset (the metrics endpoint).
    #[must_use]
    pub fn health(&self) -> Arc<dyn HealthSource> {
        let scrub = self.scrub.as_ref().map(|s| Arc::clone(&s.0));
        match &self.plane {
            Plane::Native(vfs) => Arc::new(RealHealth {
                id: self.id,
                vfs: Arc::downgrade(vfs),
                scrub,
                snapshots: None,
                key_copy: None,
                store: None,
                audit: self.audit.clone(),
                changes: self.changes(),
                limits: self.limits.clone(),
                collects: None,
            }),
            Plane::Object(vfs) => Arc::new(RealHealth {
                id: self.id,
                vfs: Arc::downgrade(vfs),
                scrub,
                snapshots: self.maintenance.as_ref().and_then(Maintenance::snapshots),
                collects: self.maintenance.as_ref().map(Maintenance::collects),
                key_copy: self.key_copy.clone(),
                store: self.store.clone(),
                audit: self.audit.clone(),
                changes: self.changes(),
                limits: self.limits.clone(),
            }),
        }
    }

    /// The view of the dataset for the admin channel. It does not keep the dataset open.
    #[must_use]
    pub fn admin(&self) -> Arc<dyn AdminDataset> {
        match &self.plane {
            Plane::Native(vfs) => self.admin_of(vfs, None),
            Plane::Object(vfs) => {
                let shown = self.maintenance.as_ref().and_then(Maintenance::snapshots);
                self.admin_of(vfs, shown)
            }
        }
    }

    fn admin_of<S: DataStore + 'static>(
        &self,
        vfs: &Arc<AnyVfs<S>>,
        shown: Option<Shown>,
    ) -> Arc<dyn AdminDataset> {
        Arc::new(VfsAdmin {
            name: self.name.clone(),
            id: self.id,
            vfs: Arc::downgrade(vfs),
            locks: Arc::downgrade(&self.locks),
            shown,
            collects: self.maintenance.as_ref().is_some_and(Maintenance::collects),
            scrub: self.scrub.as_ref().map(|s| Arc::clone(&s.0)),
            contents: matches!(self.plane, Plane::Object(_)),
            audit: self.audit.clone(),
            changes: self.changes(),
            encrypted: self.encrypted,
            images: Arc::clone(&self.images),
            key_copy: self.key_copy.clone(),
        })
    }

    /// Clean shutdown: journal sync, apply, checkpoint (`Vfs::close`). Every other holder of
    /// the VFS (handlers, connection tasks) must be gone.
    ///
    /// # Errors
    ///
    /// The close error, or an error naming the dataset when something still holds the VFS (the
    /// journal replays at the next start: nothing is lost).
    pub fn close(mut self) -> Result<()> {
        if let Some(m) = self.maintenance.take() {
            m.stop();
        }
        if let Some(s) = self.scrub.take() {
            s.0.stop();
        }
        // Waits for its thread.
        drop(self.changes.take());
        if let Some(l) = self.limits.take() {
            l.stop();
        }
        // After them: what they still do belongs into it. Before the dataset: it asks for names.
        if let Some(a) = self.audit.take() {
            a.stop();
        }
        match self.plane {
            Plane::Native(vfs) => close(&self.name, vfs),
            Plane::Object(vfs) => close(&self.name, vfs),
        }
    }
}

type AnyVfs<S> = Vfs<RealEngine, FsDir, S>;

fn close<S: DataStore + 'static>(name: &str, vfs: Arc<AnyVfs<S>>) -> Result<()> {
    match Arc::try_unwrap(vfs) {
        Ok(vfs) => vfs.close().map_err(|e| with_dataset(name, e)),
        Err(_) => Err(Error::new(
            ErrorKind::Io,
            format!(
                "dataset \"{name}\" is still in use and was not closed (the journal replays at the next start)"
            ),
        )),
    }
}

/// Limits hold only while what people use is counted. The first time everything is counted, and changes wait.
fn count_for_default<S: DataStore + 'static>(vfs: &AnyVfs<S>) -> Result<()> {
    if vfs.quota_accounting() {
        return Ok(());
    }
    vfs.set_quota_accounting(true)
}

/// Names shown when a profile switch is refused.
const SHOWN_NAMES: usize = 10;

fn switch<S: DataStore + 'static>(vfs: &AnyVfs<S>, target: SemanticProfile) -> Result<()> {
    vfs.switch_profile(target).map_err(|e| {
        let Ok(report) = vfs.preflight_profile_switch(target) else {
            return e;
        };
        let names: Vec<String> = report
            .collisions
            .iter()
            .flat_map(|c| &c.names)
            .chain(report.non_utf8.iter().map(|(_, n)| n))
            .chain(report.windows_illegal.iter().map(|(_, n, _)| n))
            .take(SHOWN_NAMES)
            .map(|n| format!("{:?}", String::from_utf8_lossy(n)))
            .collect();
        if names.is_empty() {
            return e;
        }
        Error::new(
            e.kind(),
            format!("{}; rename first: {}", e.message(), names.join(", ")),
        )
    })
}

/// Reads the health of a dataset without keeping it open: `OpenDataset::close` needs to be the last
/// holder of the VFS.
struct RealHealth<S: DataStore + 'static> {
    id: DatasetId,
    vfs: Weak<AnyVfs<S>>,
    scrub: Option<Arc<Scrub>>,
    snapshots: Option<Shown>,
    collects: Option<bool>,
    key_copy: Option<KeyCopyShown>,
    store: Option<Arc<StoreAnswers>>,
    audit: Option<Arc<Recorder>>,
    changes: Option<Arc<ManyChanges>>,
    limits: Option<Arc<Rules>>,
}

impl<S: DataStore + 'static> HealthSource for RealHealth<S> {
    fn id(&self) -> DatasetId {
        self.id
    }

    fn sample(&self) -> Option<DatasetSample> {
        // Atomics only: a scrape never waits for a lock the data path holds, nor for the disk.
        let vfs = self.vfs.upgrade()?;
        let stats = vfs.stats();
        Some(DatasetSample {
            failures: vfs.failures(),
            refuses_new_files: vfs.refuses_new_files(),
            disk_work: vfs.disk_work(),
            read_errors: vfs.read_errors(),
            last_lsn: vfs.last_lsn().get(),
            durable_lsn: vfs.durable_lsn().get(),
            checkpoints: stats.checkpoints,
            retired_segments: stats.retired_segments,
            recovery_truncated_bytes: vfs.recovery_report().truncated_bytes,
            live_snapshots: vfs.live_snapshot_count(),
            collects: self.collects,
            scrub: self.scrub.as_ref().and_then(|s| s.sample()),
            snapshots: self.snapshots.as_ref().map(Shown::get),
            key_copy: self.key_copy.as_ref().map(KeyCopyShown::get),
            store: self.store.as_ref().map(|s| s.sample()),
            audit: self.audit.as_ref().map(|a| a.sample()),
            many_changes: self.changes.as_ref().map(|c| c.sample()),
        })
    }

    fn limits(&self) -> Result<Option<LimitsSample>> {
        let Some(rules) = &self.limits else {
            return Ok(None);
        };
        rules.look(
            || {
                let vfs = self.vfs.upgrade()?;
                // It failed at the start, perhaps because a disk was full.
                if rules.defaults.is_some()
                    && let Err(e) = count_for_default(&vfs)
                {
                    tracing::debug!(error = %e, "what people use still cannot be counted");
                }
                Some(Ok(vfs.quota_accounting()))
            },
            |after, most| Some(self.vfs.upgrade()?.list_quotas(after, most)),
        )
    }
}

/// What the admin channel may do with a dataset. Every call except `failures`, `refuses_new_files` and
/// `quota_accounting` may wait for a disk or a lock, so it belongs on the blocking pool. After the
/// dataset was closed the calls fail with `Unavailable`.
pub trait AdminDataset: Send + Sync + 'static {
    /// The configured name.
    fn name(&self) -> &str;
    /// The dataset identity.
    fn id(&self) -> DatasetId;
    /// Why it is read-only; empty while it is healthy, `None` once it is closed.
    fn failures(&self) -> Option<Vec<FailureCause>>;
    /// See [`Vfs::refuses_new_files`]; `false` once it is closed.
    fn refuses_new_files(&self) -> bool;
    /// Room on the file system of the data.
    ///
    /// # Errors
    ///
    /// `Io`.
    fn space(&self) -> Result<StatFs>;
    /// See [`Vfs::quota_accounting`].
    ///
    /// # Errors
    ///
    /// Only `Unavailable`.
    fn quota_accounting(&self) -> Result<bool>;
    /// See [`Vfs::set_quota_accounting`].
    ///
    /// # Errors
    ///
    /// As there.
    fn set_quota_accounting(&self, on: bool) -> Result<()>;
    /// See [`Vfs::quota`].
    ///
    /// # Errors
    ///
    /// As there.
    fn quota(&self, subject: QuotaSubject) -> Result<QuotaStatus>;
    /// See [`Vfs::list_quotas`].
    ///
    /// # Errors
    ///
    /// As there.
    fn list_quotas(&self, after: Option<QuotaSubject>, limit: usize) -> Result<Vec<QuotaStatus>>;
    /// See [`Vfs::set_quota`].
    ///
    /// # Errors
    ///
    /// As there.
    fn set_quota(&self, subject: QuotaSubject, limits: QuotaLimits) -> Result<()>;
    /// Whether users without a limit have a default, for which the counting must stay on.
    fn has_default_limits(&self) -> bool {
        false
    }
    /// See [`Vfs::verify_quotas`].
    ///
    /// # Errors
    ///
    /// As there.
    fn verify_quotas(&self) -> Result<Vec<QuotaMismatch>>;
    /// The check of the stored data.
    ///
    /// # Errors
    ///
    /// `Unavailable`.
    fn scrub(&self) -> Result<ScrubView>;
    /// Begins a check of everything now, of the objects in the S3 store in full if `remote_full`, or goes on
    /// with the one that was stopped. It does not wait for its end.
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the dataset has failed; `Unsupported` for `remote_full` without an S3 store.
    fn start_scrub(&self, remote_full: bool) -> Result<()>;
    /// Stops the check for a day, or until it is started.
    ///
    /// # Errors
    ///
    /// `Unavailable`.
    fn pause_scrub(&self) -> Result<()>;
    /// The record of who changed what, if one is kept.
    fn recorder(&self) -> Option<&Recorder> {
        None
    }
    /// Whether names of files are encrypted on the disk, so that they belong in no log.
    fn encrypted(&self) -> bool {
        false
    }
    /// The usable snapshots, and what the schedule makes of them.
    ///
    /// # Errors
    ///
    /// As [`Vfs::list_snapshots`].
    fn snapshots(&self) -> Result<SnapshotsNow>;
    /// Removes the image of the dataset and makes a new one. It ends early once `stop` says so.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` if the keys cannot be copied; `NoSpace`; as [`Vfs::make_image`].
    fn make_backup_image(&self, stop: &dyn Fn() -> bool) -> Result<BackupImage>;
    /// Removes image `id`; `false` if there is none.
    ///
    /// # Errors
    ///
    /// `NotFound` if there is another one; `InvalidArgument` if `id` is no id; `Io`.
    fn release_backup_image(&self, id: &str) -> Result<bool>;
    /// See [`Vfs::create_snapshot`].
    ///
    /// # Errors
    ///
    /// As there.
    fn create_snapshot(&self, name: &str) -> Result<SnapshotRecord>;
    /// See [`Vfs::delete_snapshot`].
    ///
    /// # Errors
    ///
    /// As there.
    fn delete_snapshot(&self, id: u64) -> Result<()>;
    /// See [`Vfs::keep_snapshot`].
    ///
    /// # Errors
    ///
    /// As there.
    fn keep_snapshot(&self, id: u64, keep: bool) -> Result<(SnapshotRecord, bool)>;
    /// The owner says that the many changes were meant: their alert ends, and their snapshot goes back to the schedule unless
    /// `keep`. `None` if nobody watches for them.
    ///
    /// # Errors
    ///
    /// `Io` if the note about them cannot be removed; then nothing was changed.
    fn changes_ok(&self, keep: bool) -> Result<Option<Ended>> {
        let _ = keep;
        Ok(None)
    }
    /// Whether it is watched for many files changed at once.
    fn watches_changes(&self) -> bool {
        false
    }
    /// Up to `limit` entries of the folder at `path` in snapshot `id`, after the one that `after` came with,
    /// and what to give as `after` for more.
    ///
    /// # Errors
    ///
    /// `NotFound` or `NotADirectory` if there is no such folder; as [`Vfs::snapshot_view`].
    fn snapshot_folder(
        &self,
        id: u64,
        path: &[Vec<u8>],
        after: u64,
        limit: u32,
    ) -> Result<FolderNow>;
    /// The top of the dataset and everything on the way to `path`, which must be there. Links are not followed.
    ///
    /// # Errors
    ///
    /// `NotFound` or `NotADirectory` if there is no such path; engine errors.
    fn way(&self, path: &[Vec<u8>]) -> Result<Vec<Attr>>;
    /// The folders in `folder` among its first `limit` names, and whether it has more names.
    ///
    /// # Errors
    ///
    /// As [`Vfs::readdir`].
    fn folders(&self, folder: InodeId, limit: u32) -> Result<(Vec<Vec<u8>>, bool)>;
    /// See [`Vfs::access_with`].
    ///
    /// # Errors
    ///
    /// As there.
    fn access_with(
        &self,
        p: &Principal,
        ino: InodeId,
        requested: AccessMask,
        flags: AccessFlags,
    ) -> Result<AccessMask>;
    /// See [`Vfs::path_versions`].
    ///
    /// # Errors
    ///
    /// As there.
    fn path_versions(&self, path: &[Vec<u8>]) -> Result<Vec<PathVersion>>;
    /// See [`Vfs::recover_path`].
    ///
    /// # Errors
    ///
    /// As there.
    fn recover(&self, request: RecoverRequest<'_>, stop: &dyn Fn() -> bool) -> Result<Recovered>;
    /// Whether it can have snapshots at all.
    ///
    /// # Errors
    ///
    /// `Unavailable`; engine errors.
    fn keeps_snapshots(&self) -> Result<bool>;
    /// See [`Vfs::days_for`].
    ///
    /// # Errors
    ///
    /// As there.
    fn days_for(&self, person: &Person) -> Result<Vec<SnapshotRecord>>;
    /// As [`Self::snapshot_folder`], for a person: see [`SnapshotView::folder_for`].
    ///
    /// # Errors
    ///
    /// As there and as [`Vfs::snapshot_view`].
    fn folder_for(
        &self,
        person: &Person,
        id: u64,
        path: &[Vec<u8>],
        after: u64,
        limit: u32,
    ) -> Result<FolderNow>;
    /// See [`Vfs::versions_for`].
    ///
    /// # Errors
    ///
    /// As there.
    fn versions_for(&self, person: &Person, path: &[Vec<u8>]) -> Result<Vec<PathVersion>>;
    /// See [`Vfs::recover_for`].
    ///
    /// # Errors
    ///
    /// As there.
    fn recover_for(
        &self,
        person: &Person,
        request: RecoverRequest<'_>,
        stop: &dyn Fn() -> bool,
    ) -> Result<Recovered>;
    /// See [`Vfs::find_for`].
    ///
    /// # Errors
    ///
    /// As there.
    fn find_for(
        &self,
        person: &Person,
        bin: Option<&[u8]>,
        name: &str,
        stop: &dyn Fn() -> bool,
    ) -> Result<FoundList>;
    /// See [`Vfs::folder_story`].
    ///
    /// # Errors
    ///
    /// As there.
    fn folder_story(
        &self,
        person: Option<&Person>,
        path: &[Vec<u8>],
        stop: &dyn Fn() -> bool,
    ) -> Result<FolderStory>;
    /// See [`Vfs::folder_changes`].
    ///
    /// # Errors
    ///
    /// As there.
    fn folder_changes(
        &self,
        person: Option<&Person>,
        path: &[Vec<u8>],
        id: u64,
        stop: &dyn Fn() -> bool,
    ) -> Result<FolderCompared>;
    /// See [`Vfs::take_from_bin`].
    ///
    /// # Errors
    ///
    /// As there.
    fn take_from_bin(
        &self,
        person: &Person,
        bin: &[u8],
        what: &InBin,
        label: &str,
    ) -> Result<Vec<Vec<u8>>>;
}

/// The answer of [`AdminDataset::snapshot_folder`]: names with what they name, and where the next page begins.
pub type FolderNow = (Vec<(Vec<u8>, Attr)>, Option<u64>);

/// The answer of [`AdminDataset::snapshots`].
#[derive(Debug, Clone, Default)]
pub struct SnapshotsNow {
    /// The usable ones, the oldest first.
    pub records: Vec<SnapshotRecord>,
    /// `None` if none is taken by schedule.
    pub schedule: Option<ScheduleNow>,
    /// Whether unused file data is collected; if not, deleting one frees no room for files.
    pub collects: bool,
}

/// The schedule in [`SnapshotsNow`].
#[derive(Debug, Clone)]
pub struct ScheduleNow {
    /// The numbers.
    pub keeps: SnapshotSchedule,
    /// See [`Vfs::next_scheduled_snapshot`].
    pub next: Option<Timestamp>,
    /// See [`Vfs::expired_snapshots`].
    pub not_needed: Vec<u64>,
    /// What the last run left behind.
    pub sample: SnapshotSample,
}

struct VfsAdmin<S: DataStore + 'static> {
    name: String,
    id: DatasetId,
    vfs: Weak<AnyVfs<S>>,
    locks: Weak<DirLocks>,
    /// The snapshot schedule, if it has one.
    shown: Option<Shown>,
    collects: bool,
    scrub: Option<Arc<Scrub>>,
    /// Whether file data has checksums.
    contents: bool,
    audit: Option<Arc<Recorder>>,
    changes: Option<Arc<ManyChanges>>,
    encrypted: bool,
    images: Arc<Images>,
    key_copy: Option<KeyCopyShown>,
}

impl<S: DataStore + 'static> VfsAdmin<S> {
    /// Runs `f` on the open dataset. While it runs, the directories stay locked for other
    /// processes, also when the rest of the server has given the dataset up.
    fn with<T>(&self, f: impl FnOnce(&AnyVfs<S>) -> Result<T>) -> Result<T> {
        let (Some(_lock), Some(vfs)) = (self.locks.upgrade(), self.vfs.upgrade()) else {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "the dataset is closed because the server stops",
            ));
        };
        f(&vfs)
    }

    /// The keys of an encrypted dataset can only be saved with a `local-file` holder that has a place.
    fn key_copies(&self) -> Result<Option<&KeyCopyShown>> {
        if !self.encrypted {
            return Ok(None);
        }
        let Some(shown) = &self.key_copy else {
            return Err(key_copies::other_key_service(&self.name));
        };
        if !shown.wanted() {
            let told = shown.get().told(0);
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!(
                    "dataset \"{}\": {}. {}",
                    self.name, told.message, told.next_step
                ),
            ));
        }
        Ok(Some(shown))
    }

    fn backup_image(&self, vfs: &AnyVfs<S>, stop: &dyn Fn() -> bool) -> Result<BackupImage> {
        // Before the old image goes.
        let shown = self.key_copies()?;
        let making = self.images.begin()?;
        self.images.room_to_begin(vfs.room_beside_image()?)?;
        let go_on = || {
            if stop() {
                return Err(Error::new(ErrorKind::Unavailable, "the server is stopping"));
            }
            self.images.room_left(vfs.room_beside_image()?)
        };
        let taken = SystemClock::new().now().secs();
        let dirs = ImageDirs {
            metadata: &making.dirs.metadata,
            journal: &making.dirs.journal,
            packs: &making.dirs.data,
        };
        let made = vfs.make_image(&dirs, &go_on)?;
        making.add_small_files()?;
        // After the metadata was read, so that the store knows every domain that it names. Waits for the disk
        // of the copies only so long as the start and an erase do.
        let (keys, root_key_checked) = match shown {
            None => (None, None),
            Some(shown) => {
                // As `key-copy save` says it, and not as a fault of the dataset.
                let found =
                    vfs.renew_key_copy_and(|| (shown.saved(), shown.get().root_key_checked));
                let (keys, checked) = found
                    .map_err(|e| Error::new(ErrorKind::InvalidArgument, e.message().to_owned()))?;
                let keys = keys.ok_or_else(|| {
                    Error::new(ErrorKind::Io, "the copy of the keys has no print")
                })?;
                (Some(keys.into_api()), Some(checked))
            }
        };
        go_on()?;
        let text = |path: &Path| path.display().to_string();
        let image = BackupImage {
            id: making.id.clone(),
            lsn: made.lsn,
            taken,
            metadata_dir: text(&making.dirs.metadata),
            journal_dir: text(&making.dirs.journal),
            data_dir: text(&making.dirs.data),
            packs: made.packs,
            pack_bytes: made.pack_bytes,
            metadata_bytes: made.metadata_bytes,
            damaged_chunks: made.damaged_chunks,
            damaged_files: made.damaged_files,
            keys,
            root_key_checked,
        };
        making.finish()?;
        Ok(image)
    }

    fn with_scrub<T>(&self, f: impl FnOnce(&AnyVfs<S>, &Scrub) -> Result<T>) -> Result<T> {
        self.with(|vfs| match &self.scrub {
            Some(scrub) => f(vfs, scrub),
            None => Err(Error::new(
                ErrorKind::Unavailable,
                "nothing checks this dataset",
            )),
        })
    }
}

impl<S: DataStore + 'static> AdminDataset for VfsAdmin<S> {
    fn name(&self) -> &str {
        &self.name
    }

    fn id(&self) -> DatasetId {
        self.id
    }

    fn failures(&self) -> Option<Vec<FailureCause>> {
        self.vfs.upgrade().map(|vfs| vfs.failures())
    }

    fn refuses_new_files(&self) -> bool {
        self.vfs
            .upgrade()
            .is_some_and(|vfs| vfs.refuses_new_files())
    }

    fn space(&self) -> Result<StatFs> {
        self.with(|vfs| vfs.statfs())
    }

    fn quota_accounting(&self) -> Result<bool> {
        self.with(|vfs| Ok(vfs.quota_accounting()))
    }

    fn set_quota_accounting(&self, on: bool) -> Result<()> {
        self.with(|vfs| vfs.set_quota_accounting(on))
    }

    fn quota(&self, subject: QuotaSubject) -> Result<QuotaStatus> {
        self.with(|vfs| vfs.quota(subject))
    }

    fn list_quotas(&self, after: Option<QuotaSubject>, limit: usize) -> Result<Vec<QuotaStatus>> {
        self.with(|vfs| vfs.list_quotas(after, limit))
    }

    fn set_quota(&self, subject: QuotaSubject, limits: QuotaLimits) -> Result<()> {
        self.with(|vfs| vfs.set_quota(subject, limits))
    }

    fn has_default_limits(&self) -> bool {
        self.vfs
            .upgrade()
            .is_some_and(|vfs| vfs.user_defaults().is_some())
    }

    fn verify_quotas(&self) -> Result<Vec<QuotaMismatch>> {
        self.with(|vfs| vfs.verify_quotas())
    }

    fn make_backup_image(&self, stop: &dyn Fn() -> bool) -> Result<BackupImage> {
        // A full disk ends only the image.
        self.with(|vfs| self.backup_image(vfs, stop))
            .map_err(Error::telling_full_disk)
    }

    fn release_backup_image(&self, id: &str) -> Result<bool> {
        self.with(|_| match self.images.release(id)? {
            Released::Removed => Ok(true),
            Released::Gone => Ok(false),
            Released::Other => Err(Error::new(
                ErrorKind::NotFound,
                "the dataset has another backup image than the one with this id",
            )),
        })
    }

    fn snapshots(&self) -> Result<SnapshotsNow> {
        self.with(|vfs| {
            let mut records = vfs.list_snapshots()?;
            records.retain(|s| s.state == SnapshotState::Live);
            let schedule = self.shown.as_ref().map(|shown| {
                Ok::<_, Error>(ScheduleNow {
                    keeps: shown.schedule,
                    next: vfs.next_scheduled_snapshot(&shown.schedule)?,
                    not_needed: vfs.expired_snapshots(&shown.schedule)?,
                    sample: shown.beside(&records),
                })
            });
            Ok(SnapshotsNow {
                schedule: schedule.transpose()?,
                collects: self.collects,
                records,
            })
        })
    }

    fn create_snapshot(&self, name: &str) -> Result<SnapshotRecord> {
        self.with(|vfs| vfs.create_snapshot(name))
    }

    fn delete_snapshot(&self, id: u64) -> Result<()> {
        self.with(|vfs| {
            let done = vfs.delete_snapshot(id);
            if let Some(changes) = &self.changes {
                changes.by_hand(id, false, vfs);
            }
            done
        })
    }

    fn keep_snapshot(&self, id: u64, keep: bool) -> Result<(SnapshotRecord, bool)> {
        self.with(|vfs| {
            let done = vfs.keep_snapshot(id, keep);
            if let Some(changes) = &self.changes {
                changes.by_hand(id, keep && done.is_ok(), vfs);
            }
            done
        })
    }

    fn watches_changes(&self) -> bool {
        self.changes.is_some()
    }

    fn changes_ok(&self, keep: bool) -> Result<Option<Ended>> {
        self.with(|vfs| {
            let ended = self.changes.as_ref().map(|c| c.end(keep, vfs));
            ended.transpose()
        })
    }

    fn snapshot_folder(
        &self,
        id: u64,
        path: &[Vec<u8>],
        after: u64,
        limit: u32,
    ) -> Result<FolderNow> {
        self.with(|vfs| {
            let root = Principal::root();
            let view = vfs.snapshot_view(id)?;
            let folder = view.resolve(&root, path)?;
            let page = view.readdir(&root, folder.ino, after, 0, limit)?;
            let last = page.entries.last().map(|e| e.cookie);
            let entries = page.entries.into_iter();
            let entries = entries.map(|e| Ok((e.name, view.getattr(e.ino)?)));
            Ok((entries.collect::<Result<_>>()?, last.filter(|_| !page.eof)))
        })
    }

    fn way(&self, path: &[Vec<u8>]) -> Result<Vec<Attr>> {
        self.with(|vfs| {
            let mut way = vec![vfs.getattr(InodeId::ROOT)?];
            for name in path {
                let folder = way.last().map_or(InodeId::ROOT, |a| a.ino);
                way.push(vfs.lookup(&Principal::root(), folder, name)?);
            }
            Ok(way)
        })
    }

    fn folders(&self, folder: InodeId, limit: u32) -> Result<(Vec<Vec<u8>>, bool)> {
        self.with(|vfs| {
            let (mut found, mut left) = (Vec::new(), limit);
            let (mut after, mut verifier) = (0, 0);
            while left > 0 {
                let some = left.min(MAX_READDIR);
                let page = vfs.readdir(&Principal::root(), folder, after, verifier, some)?;
                (after, verifier) = (
                    page.entries.last().map_or(after, |e| e.cookie),
                    page.verifier,
                );
                found.extend(page.entries.into_iter().filter_map(|e| {
                    let itself = e.name == b"." || e.name == b"..";
                    (e.file_type == FileType::Directory && !itself).then_some(e.name)
                }));
                if page.eof {
                    return Ok((found, false));
                }
                left -= some;
            }
            Ok((found, true))
        })
    }

    fn access_with(
        &self,
        p: &Principal,
        ino: InodeId,
        requested: AccessMask,
        flags: AccessFlags,
    ) -> Result<AccessMask> {
        self.with(|vfs| vfs.access_with(p, ino, requested, flags))
    }

    fn path_versions(&self, path: &[Vec<u8>]) -> Result<Vec<PathVersion>> {
        self.with(|vfs| vfs.path_versions(path))
    }

    fn recover(&self, request: RecoverRequest<'_>, stop: &dyn Fn() -> bool) -> Result<Recovered> {
        self.with(|vfs| vfs.recover_path(request, stop))
    }

    fn keeps_snapshots(&self) -> Result<bool> {
        self.with(|vfs| match vfs.list_snapshots() {
            Err(e) if e.kind() == ErrorKind::Unsupported => Ok(false),
            found => found.map(|_| true),
        })
    }

    fn days_for(&self, person: &Person) -> Result<Vec<SnapshotRecord>> {
        self.with(|vfs| vfs.days_for(person))
    }

    fn folder_for(
        &self,
        person: &Person,
        id: u64,
        path: &[Vec<u8>],
        after: u64,
        limit: u32,
    ) -> Result<FolderNow> {
        self.with(|vfs| {
            vfs.snapshot_view(id)?
                .folder_for(person, path, after, limit)
        })
    }

    fn versions_for(&self, person: &Person, path: &[Vec<u8>]) -> Result<Vec<PathVersion>> {
        self.with(|vfs| vfs.versions_for(person, path))
    }

    fn recover_for(
        &self,
        person: &Person,
        request: RecoverRequest<'_>,
        stop: &dyn Fn() -> bool,
    ) -> Result<Recovered> {
        self.with(|vfs| vfs.recover_for(person, request, stop))
    }

    fn find_for(
        &self,
        person: &Person,
        bin: Option<&[u8]>,
        name: &str,
        stop: &dyn Fn() -> bool,
    ) -> Result<FoundList> {
        self.with(|vfs| vfs.find_for(person, bin, name, stop))
    }

    fn folder_story(
        &self,
        person: Option<&Person>,
        path: &[Vec<u8>],
        stop: &dyn Fn() -> bool,
    ) -> Result<FolderStory> {
        self.with(|vfs| vfs.folder_story(person, path, stop))
    }

    fn folder_changes(
        &self,
        person: Option<&Person>,
        path: &[Vec<u8>],
        id: u64,
        stop: &dyn Fn() -> bool,
    ) -> Result<FolderCompared> {
        self.with(|vfs| vfs.folder_changes(person, path, id, stop))
    }

    fn take_from_bin(
        &self,
        person: &Person,
        bin: &[u8],
        what: &InBin,
        label: &str,
    ) -> Result<Vec<Vec<u8>>> {
        self.with(|vfs| vfs.take_from_bin(person, bin, what, label))
    }

    fn scrub(&self) -> Result<ScrubView> {
        self.with_scrub(|vfs, scrub| scrub.view(vfs, self.contents))
    }

    fn start_scrub(&self, remote_full: bool) -> Result<()> {
        self.with_scrub(|vfs, scrub| scrub.begin(vfs, remote_full))
    }

    fn pause_scrub(&self) -> Result<()> {
        self.with_scrub(|vfs, scrub| scrub.pause(vfs))
    }

    fn recorder(&self) -> Option<&Recorder> {
        self.audit.as_deref()
    }

    fn encrypted(&self) -> bool {
        self.encrypted
    }
}

/// `Dataset` over a VFS with either data plane.
struct RealDataset<S: DataStore + 'static> {
    id: DatasetId,
    vfs: Arc<AnyVfs<S>>,
    audit: Option<Arc<Recorder>>,
    changes: Option<Arc<ManyChanges>>,
    _locks: Arc<DirLocks>,
}

impl<S: DataStore + 'static> Keeper for AnyVfs<S> {
    fn list(&self) -> Result<Vec<SnapshotRecord>> {
        self.list_snapshots()
    }

    fn keep(&self, id: u64, keep: bool) -> Result<(SnapshotRecord, bool)> {
        settle(self);
        self.keep_snapshot(id, keep)
    }

    fn journal_end(&self) -> u64 {
        self.last_lsn().get()
    }

    fn take(&self, name: &str) -> Result<SnapshotRecord> {
        settle(self);
        self.create_snapshot_for(name, SnapshotOrigin::Alarm, None)
    }
}

/// Stores what waits in the journal, while others go on. A change of a snapshot does it too, but everybody who writes
/// waits for that, so little should be left by then. If it fails, that change says so.
fn settle<S: DataStore + 'static>(vfs: &AnyVfs<S>) {
    let _ = vfs.sync().and_then(|_| vfs.checkpoint());
}

impl<S: DataStore + 'static> Folders for AnyVfs<S> {
    fn above(&self, folder: InodeId) -> Option<InodeId> {
        self.getattr(folder).ok()?.parent
    }

    fn child(&self, folder: InodeId, name: &[u8]) -> Option<InodeId> {
        let found = self.lookup(&Principal::root(), folder, name);
        found.ok().map(|a| a.ino)
    }
}

impl<S: DataStore + 'static> RealDataset<S> {
    /// For [`ManyChanges`]: where the journal is before a call.
    fn journal_end(&self) -> u64 {
        self.vfs.last_lsn().get()
    }

    /// Counts `change` if the call that made it succeeded.
    fn counted<T>(&self, change: Option<Change>, done: Result<T>) -> Result<T> {
        if let (Some(changes), Some(change), Ok(_)) = (&self.changes, change, &done) {
            changes.note(change);
        }
        done
    }

    /// Notes that a file was made.
    fn made(&self, attr: &Attr) {
        if let Some(changes) = &self.changes {
            changes.made(attr.ino);
        }
    }
}

impl<S: DataStore + 'static> Dataset for RealDataset<S> {
    fn id(&self) -> DatasetId {
        self.id
    }

    fn resolve(&self, components: &[String]) -> Result<Resolved> {
        let mut current = self.vfs.getattr(InodeId::ROOT)?;
        for component in components {
            // The export path is walked as root: it is the administrator's configuration, not a
            // client request (the client's own lookups carry its identity).
            current = self
                .vfs
                .lookup(&Principal::root(), current.ino, component.as_bytes())?;
        }
        Ok(Resolved {
            node: NodeRef {
                ino: current.ino,
                generation: current.generation,
            },
            is_dir: current.file_type == FileType::Directory,
        })
    }

    fn epoch(&self) -> u64 {
        self.vfs.epoch()
    }

    fn getattr(&self, ino: InodeId) -> Result<Attr> {
        self.vfs.getattr(ino)
    }

    fn lookup(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Attr> {
        self.vfs.lookup(p, dir, name)
    }

    fn access(&self, p: &Principal, ino: InodeId, requested: AccessMask) -> Result<AccessMask> {
        self.vfs.access(p, ino, requested)
    }

    fn create(&self, p: &Principal, dir: InodeId, name: &[u8], mode: u32) -> Result<Attr> {
        let made = self.vfs.create(p, dir, name, mode)?;
        self.made(&made);
        Ok(made)
    }

    fn create_exclusive(
        &self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        verifier: [u8; CREATE_VERIFIER_LEN],
    ) -> Result<(Attr, bool)> {
        let made = self.vfs.create_exclusive(p, dir, name, mode, verifier)?;
        if made.1 {
            self.made(&made.0);
        }
        Ok(made)
    }

    fn mkdir(&self, p: &Principal, dir: InodeId, name: &[u8], mode: u32) -> Result<Attr> {
        self.vfs.mkdir(p, dir, name, mode)
    }

    fn symlink(&self, p: &Principal, dir: InodeId, name: &[u8], target: &[u8]) -> Result<Attr> {
        self.vfs.symlink(p, dir, name, target)
    }

    fn readlink(&self, ino: InodeId) -> Result<Vec<u8>> {
        self.vfs.readlink(ino)
    }

    fn link(&self, p: &Principal, ino: InodeId, dir: InodeId, name: &[u8]) -> Result<Attr> {
        self.vfs.link(p, ino, dir, name)
    }

    fn read(
        &self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        len: u32,
        flags: AccessFlags,
    ) -> Result<Vec<u8>> {
        self.vfs.read_with(p, ino, offset, len, flags)
    }

    fn write(
        &self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        data: &[u8],
        class: Durability,
        flags: AccessFlags,
    ) -> Result<WriteReply> {
        let change = self.changes.as_ref().and_then(|c| {
            c.writes(p.uid(), ino, offset, data.len(), self.journal_end(), || {
                self.vfs.getattr(ino).ok()
            })
        });
        let done = self.vfs.write_with(p, ino, offset, data, class, flags);
        self.counted(change, done)
    }

    fn setattr(
        &self,
        p: &Principal,
        ino: InodeId,
        set: SetAttr,
        flags: AccessFlags,
    ) -> Result<Attr> {
        let change = self.changes.as_ref().zip(set.size).and_then(|(c, size)| {
            c.resizes(p.uid(), ino, size, self.journal_end(), || {
                self.vfs.getattr(ino).ok()
            })
        });
        let done = self.vfs.setattr_with(p, ino, set, flags);
        self.counted(change, done)
    }

    fn unlink(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Gone> {
        let before = self.journal_end();
        let gone = self.vfs.unlink(p, dir, name)?;
        if let Some(c) = &self.changes {
            c.unlinked(p.uid(), (dir, name), &gone, before, &*self.vfs);
        }
        Ok(gone)
    }

    fn rmdir(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Gone> {
        self.vfs.rmdir(p, dir, name)
    }

    fn rename(
        &self,
        p: &Principal,
        sdir: InodeId,
        sname: &[u8],
        ddir: InodeId,
        dname: &[u8],
    ) -> Result<Option<Moved>> {
        let before = self.journal_end();
        let moved = self.vfs.rename(p, sdir, sname, ddir, dname)?;
        if let (Some(c), Some(moved)) = (&self.changes, &moved) {
            c.renamed(p.uid(), sdir, (ddir, dname), moved, before, &*self.vfs);
        }
        Ok(moved)
    }

    fn readdir(
        &self,
        p: &Principal,
        dir: InodeId,
        cookie: u64,
        verifier: u64,
        limit: u32,
    ) -> Result<DirPage> {
        self.vfs.readdir(p, dir, cookie, verifier, limit)
    }

    fn statfs(&self) -> Result<StatFs> {
        self.vfs.statfs()
    }

    fn statfs_of(&self, uid: u32) -> Result<StatFs> {
        let mut room = self.vfs.statfs()?;
        // uid 0 has no limits, and without accounting nobody has.
        if uid == 0 || !self.vfs.quota_accounting() {
            return Ok(room);
        }
        let found = self.vfs.quota(QuotaSubject::User(uid))?;
        let (usage, limits) = (found.usage, found.in_force());
        if let Some(limit) = limits.bytes {
            let limit = u64::try_from(limit).unwrap_or(u64::MAX);
            let left = limit.saturating_sub(u64::try_from(usage.bytes).unwrap_or(u64::MAX));
            room.total_bytes = room.total_bytes.min(limit);
            room.free_bytes = room.free_bytes.min(left);
            room.avail_bytes = room.avail_bytes.min(left);
        }
        if let Some(limit) = limits.inodes {
            let left = limit.saturating_sub(usage.inodes);
            room.total_files = room.total_files.min(limit);
            room.free_files = room.free_files.min(left);
            room.avail_files = room.avail_files.min(left);
        }
        Ok(room)
    }

    fn pathconf(&self) -> PathConf {
        self.vfs.pathconf()
    }

    fn limits(&self) -> Limits {
        self.vfs.limits()
    }

    fn sync(&self) -> Result<()> {
        self.vfs.sync().map(|_| ())
    }

    fn audit(&self) -> Option<Arc<dyn FileAudit>> {
        self.audit
            .as_ref()
            .map(|a| Arc::clone(a) as Arc<dyn FileAudit>)
    }
}
