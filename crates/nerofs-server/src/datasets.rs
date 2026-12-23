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

use std::fs::File;
use std::ops::Bound;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Weak};

use nerofs_core::config::{Config, DatasetConfig};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::rand::OsRng;
use nerofs_core::time::SystemClock;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::FsDir;
use nerofs_journal::journal::SEGMENT_SUFFIX;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_metadata::schema::{InodeRecord, PREFIX_INODE, QuotaLimits, QuotaSubject};
use nerofs_nfs::export::CREATE_VERIFIER_LEN;
use nerofs_nfs::handle::{HandleKeys, KEY_FILE_NAME, load_keys, load_or_create_keys};
use nerofs_nfs::secure_file::{
    Created, check_private_dir, create_private_file, read_private_file, remove_stale_temp_files,
};
use nerofs_nfs::{Dataset, NodeRef, Resolved};
use nerofs_storage::IoBackend;
use nerofs_vfs::data::DataStore;
use nerofs_vfs::data_native::NativeData;
use nerofs_vfs::vfs::{QuotaMismatch, QuotaStatus};
use nerofs_vfs::{
    Attr, DirPage, FailureCause, FileType, Limits, PathConf, SetAttr, StatFs, Vfs, VfsOptions,
    WriteReply,
};

use crate::metrics::{DatasetSample, HealthSource};

/// The metadata engine of the real stack.
pub type RealEngine = BatchEngine<RedbBackend>;
/// The VFS of the real stack.
pub type RealVfs = Vfs<RealEngine, FsDir, NativeData>;

/// File name of the dataset identity inside `metadata_dir`.
pub const DATASET_ID_FILE: &str = "dataset-id";

/// File in `data_dir` naming the dataset its files belong to.
pub(crate) const DATA_OWNER_FILE: &str = ".nerofs-dataset";

/// File in `metadata_dir` that says [`DATA_OWNER_FILE`] was written: from then on a data directory
/// without it is the wrong one, for example the empty mount point of a disk that is not mounted.
pub(crate) const DATA_MARKED_FILE: &str = "data-dir-marked";

/// A dataset opened on the real stack.
pub struct OpenDataset {
    name: String,
    id: DatasetId,
    keys: Arc<HandleKeys>,
    vfs: Arc<RealVfs>,
    /// Keeps other processes out of the directories while anything uses the dataset.
    locks: Arc<DirLocks>,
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
fn private_dir(dir: &Path) -> Result<()> {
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
    let has_state = has_journal || exists(&metadata)?;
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
    if !has_state && has_entry(dir, is_shard)? {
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
    if DatasetId::from_str(owner.trim()).ok() != id {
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

/// Names dataset `id` as the owner of its data directory, then notes in the metadata directory that
/// this was done. A full or read-only disk is only logged, so that a damaged dataset can still be
/// inspected; the next start tries again.
fn record_data_owner(cfg: &DatasetConfig, id: DatasetId) {
    for path in [
        cfg.data_dir.join(DATA_OWNER_FILE),
        cfg.metadata_dir.join(DATA_MARKED_FILE),
    ] {
        let done = exists(&path).and_then(|there| {
            if !there {
                remove_stale_temp_files(&path);
                create_private_file(&path, format!("{id}\n").as_bytes())?;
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
fn read_dataset_id(path: &Path) -> Result<Option<DatasetId>> {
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
/// does not keep the others from opening.
///
/// # Errors
///
/// `InvalidConfig` when two datasets share a directory, under whatever names: nothing is opened.
pub(crate) fn open_each(
    config: &Config,
    open: impl Fn(&DatasetConfig) -> Result<OpenDataset>,
) -> Result<(Vec<OpenDataset>, Vec<FailedDataset>)> {
    let mut known = Vec::new();
    let mut usable = Vec::new();
    let mut failed = Vec::new();
    // Two names for one directory are seen before either dataset is opened.
    for d in &config.datasets {
        match resolved_dirs(d) {
            Ok(dirs) => {
                for (key, dir, real) in dirs {
                    refuse_shared(&mut known, d, key, dir, real)?;
                }
                usable.push(d);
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
    let mut canonical: Vec<(String, PathBuf)> = Vec::new();
    for d in &config.datasets {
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

impl OpenDataset {
    /// Opens (creating the directories, the identity and the handle keys on first use) and
    /// recovers the dataset. The journal is replayed here when the last run did not close.
    ///
    /// # Errors
    ///
    /// Any error of the stack, prefixed with the dataset name.
    pub fn open(
        cfg: &DatasetConfig,
        backend: &Arc<dyn IoBackend>,
        max_dirty_files: usize,
    ) -> Result<Self> {
        Self::open_inner(cfg, backend, max_dirty_files).map_err(|e| with_dataset(&cfg.name, e))
    }

    fn open_inner(
        cfg: &DatasetConfig,
        backend: &Arc<dyn IoBackend>,
        max_dirty_files: usize,
    ) -> Result<Self> {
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
        check_data_owner(cfg, read_dataset_id(&id_path)?)?;
        if locked.is_none() && exists(&cfg.metadata_dir.join(redb_engine::FILE_NAME))? {
            check_data_present(cfg, &redb_engine::open(&cfg.metadata_dir)?)?;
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
                check_data_owner(cfg, read_dataset_id(&id_path)?)?;
                lock
            }
        };
        // Two configurations may name the same journal with different data directories.
        let journal_lock = lock_dir(&cfg.journal_dir)?;
        let id = load_or_create_dataset_id(&id_path)?;
        let keys = Arc::new(load_or_create_keys(
            &cfg.metadata_dir.join(KEY_FILE_NAME),
            &mut OsRng,
        )?);
        let engine = Arc::new(redb_engine::open(&cfg.metadata_dir)?);
        check_data_present(cfg, &engine)?;
        let journal = FsDir::create(cfg.journal_dir.clone())?;
        let data = Arc::new(
            NativeData::open(&cfg.data_dir, id, Arc::clone(backend))?
                .with_max_dirty_files(max_dirty_files),
        );
        let options = VfsOptions {
            root_uid: cfg.root_uid,
            root_gid: cfg.root_gid,
            root_mode: cfg.root_mode_bits(),
            // A refused start leaves an empty metadata file behind, so the files that exist do not
            // tell whether this dataset is new. Only the recovery knows.
            allow_create: !data_dir_in_use(cfg)?,
            ..VfsOptions::default()
        };
        let vfs = RealVfs::open(
            engine,
            journal,
            data,
            id,
            Arc::new(SystemClock::new()),
            options,
        )?;
        // Only now: the metadata and the journal have confirmed the id.
        record_data_owner(cfg, id);
        tracing::info!(dataset = %cfg.name, id = %id, "dataset opened");
        Ok(Self {
            name: cfg.name.clone(),
            id,
            keys,
            vfs: Arc::new(vfs),
            locks: Arc::new(DirLocks {
                _data: data_lock,
                _journal: journal_lock,
            }),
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

    /// The VFS (shared with the protocol code).
    #[must_use]
    pub fn vfs(&self) -> &Arc<RealVfs> {
        &self.vfs
    }

    /// The protocol-facing view of the dataset.
    #[must_use]
    pub fn dataset(&self) -> Arc<dyn Dataset> {
        Arc::new(RealDataset {
            id: self.id,
            vfs: Arc::clone(&self.vfs),
            _locks: Arc::clone(&self.locks),
        })
    }

    /// The health view of the dataset (the metrics endpoint).
    #[must_use]
    pub fn health(&self) -> Arc<dyn HealthSource> {
        Arc::new(RealHealth {
            id: self.id,
            vfs: Arc::downgrade(&self.vfs),
        })
    }

    /// The view of the dataset for the admin channel. It does not keep the dataset open.
    #[must_use]
    pub fn admin(&self) -> Arc<dyn AdminDataset> {
        Arc::new(VfsAdmin {
            name: self.name.clone(),
            id: self.id,
            vfs: Arc::downgrade(&self.vfs),
            locks: Arc::downgrade(&self.locks),
        })
    }

    /// Clean shutdown: journal sync, apply, checkpoint (`Vfs::close`). Every other holder of
    /// the VFS (handlers, connection tasks) must be gone.
    ///
    /// # Errors
    ///
    /// The close error, or an error naming the dataset when something still holds the VFS (the
    /// journal replays at the next start: nothing is lost).
    pub fn close(self) -> Result<()> {
        let name = self.name;
        match Arc::try_unwrap(self.vfs) {
            Ok(vfs) => vfs.close().map_err(|e| with_dataset(&name, e)),
            Err(_) => Err(Error::new(
                ErrorKind::Io,
                format!(
                    "dataset \"{name}\" is still in use and was not closed (the journal replays at the next start)"
                ),
            )),
        }
    }
}

/// Reads the health of a dataset without keeping it open: `OpenDataset::close` needs to be the last
/// holder of the VFS.
struct RealHealth {
    id: DatasetId,
    vfs: Weak<RealVfs>,
}

impl HealthSource for RealHealth {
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
        })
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
    /// See [`Vfs::verify_quotas`].
    ///
    /// # Errors
    ///
    /// As there.
    fn verify_quotas(&self) -> Result<Vec<QuotaMismatch>>;
}

struct VfsAdmin<S: DataStore + 'static> {
    name: String,
    id: DatasetId,
    vfs: Weak<Vfs<RealEngine, FsDir, S>>,
    locks: Weak<DirLocks>,
}

impl<S: DataStore + 'static> VfsAdmin<S> {
    /// Runs `f` on the open dataset. While it runs, the directories stay locked for other
    /// processes, also when the rest of the server has given the dataset up.
    fn with<T>(&self, f: impl FnOnce(&Vfs<RealEngine, FsDir, S>) -> Result<T>) -> Result<T> {
        let (Some(_lock), Some(vfs)) = (self.locks.upgrade(), self.vfs.upgrade()) else {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "the dataset is closed because the server stops",
            ));
        };
        f(&vfs)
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

    fn verify_quotas(&self) -> Result<Vec<QuotaMismatch>> {
        self.with(|vfs| vfs.verify_quotas())
    }
}

/// `Dataset` over the real VFS.
struct RealDataset {
    id: DatasetId,
    vfs: Arc<RealVfs>,
    _locks: Arc<DirLocks>,
}

impl Dataset for RealDataset {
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
        self.vfs.create(p, dir, name, mode)
    }

    fn create_exclusive(
        &self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        verifier: [u8; CREATE_VERIFIER_LEN],
    ) -> Result<(Attr, bool)> {
        self.vfs.create_exclusive(p, dir, name, mode, verifier)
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
        self.vfs.write_with(p, ino, offset, data, class, flags)
    }

    fn setattr(
        &self,
        p: &Principal,
        ino: InodeId,
        set: SetAttr,
        flags: AccessFlags,
    ) -> Result<Attr> {
        self.vfs.setattr_with(p, ino, set, flags)
    }

    fn unlink(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<()> {
        self.vfs.unlink(p, dir, name)
    }

    fn rmdir(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<()> {
        self.vfs.rmdir(p, dir, name)
    }

    fn rename(
        &self,
        p: &Principal,
        sdir: InodeId,
        sname: &[u8],
        ddir: InodeId,
        dname: &[u8],
    ) -> Result<()> {
        self.vfs.rename(p, sdir, sname, ddir, dname)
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

    fn pathconf(&self) -> PathConf {
        self.vfs.pathconf()
    }

    fn limits(&self) -> Limits {
        self.vfs.limits()
    }

    fn sync(&self) -> Result<()> {
        self.vfs.sync().map(|_| ())
    }
}
