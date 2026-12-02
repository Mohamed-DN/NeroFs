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

use std::io::Write;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use nerofs_core::config::DatasetConfig;
use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::rand::OsRng;
use nerofs_core::time::SystemClock;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::FsDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_nfs::handle::{HandleKeys, KEY_FILE_NAME, load_or_create_keys};
use nerofs_nfs::{Dataset, NodeRef, Resolved};
use nerofs_storage::IoBackend;
use nerofs_vfs::data_native::NativeData;
use nerofs_vfs::{FileType, Vfs, VfsOptions};

/// The metadata engine of the real stack.
pub type RealEngine = BatchEngine<RedbBackend>;
/// The VFS of the real stack.
pub type RealVfs = Vfs<RealEngine, FsDir, NativeData>;

/// File name of the dataset identity inside `metadata_dir`.
pub const DATASET_ID_FILE: &str = "dataset-id";

/// A dataset opened on the real stack.
pub struct OpenDataset {
    name: String,
    id: DatasetId,
    keys: Arc<HandleKeys>,
    vfs: Arc<RealVfs>,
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

/// Reads the dataset id at `path`, or creates it (random, 0600, synced) when the file is absent.
fn load_or_create_dataset_id(path: &Path) -> Result<DatasetId> {
    use std::os::unix::fs::OpenOptionsExt;
    for _ in 0..2 {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                return DatasetId::from_str(text.trim()).map_err(|e| {
                    Error::new(
                        ErrorKind::InvalidConfig,
                        format!("{}: not a dataset id (32 hex digits)", path.display()),
                    )
                    .with_source(e)
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error("cannot read", path, e)),
        }
        let id = DatasetId::random(&mut OsRng)?;
        let created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
        let mut file = match created {
            Ok(f) => f,
            // Created by someone else in between: read theirs.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_error("cannot create", path, e)),
        };
        file.write_all(format!("{id}\n").as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| io_error("cannot write", path, e))?;
        if let Some(dir) = path.parent() {
            std::fs::File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(|e| io_error("cannot sync directory of", path, e))?;
        }
        return Ok(id);
    }
    Err(Error::new(
        ErrorKind::Io,
        format!(
            "{}: the file keeps appearing and disappearing",
            path.display()
        ),
    ))
}

impl OpenDataset {
    /// Opens (creating the directories, the identity and the handle keys on first use) and
    /// recovers the dataset. The journal is replayed here when the last run did not close.
    ///
    /// # Errors
    ///
    /// Any error of the stack, prefixed with the dataset name.
    pub fn open(cfg: &DatasetConfig, backend: &Arc<dyn IoBackend>) -> Result<Self> {
        Self::open_inner(cfg, backend).map_err(|e| with_dataset(&cfg.name, e))
    }

    fn open_inner(cfg: &DatasetConfig, backend: &Arc<dyn IoBackend>) -> Result<Self> {
        for dir in [&cfg.journal_dir, &cfg.metadata_dir, &cfg.data_dir] {
            private_dir(dir)?;
        }
        let id = load_or_create_dataset_id(&cfg.metadata_dir.join(DATASET_ID_FILE))?;
        let keys = Arc::new(load_or_create_keys(
            &cfg.metadata_dir.join(KEY_FILE_NAME),
            &mut OsRng,
        )?);
        let engine = Arc::new(redb_engine::open(&cfg.metadata_dir)?);
        let journal = FsDir::create(cfg.journal_dir.clone())?;
        let data = Arc::new(NativeData::open(&cfg.data_dir, id, Arc::clone(backend))?);
        let vfs = RealVfs::open(
            engine,
            journal,
            data,
            id,
            Arc::new(SystemClock::new()),
            VfsOptions::default(),
        )?;
        tracing::info!(dataset = %cfg.name, id = %id, "dataset opened");
        Ok(Self {
            name: cfg.name.clone(),
            id,
            keys,
            vfs: Arc::new(vfs),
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

/// `Dataset` over the real VFS.
struct RealDataset {
    id: DatasetId,
    vfs: Arc<RealVfs>,
}

impl Dataset for RealDataset {
    fn id(&self) -> DatasetId {
        self.id
    }

    fn resolve(&self, components: &[String]) -> Result<Resolved> {
        let mut current = self.vfs.getattr(InodeId::ROOT)?;
        for component in components {
            current = self.vfs.lookup(current.ino, component.as_bytes())?;
        }
        Ok(Resolved {
            node: NodeRef {
                ino: current.ino,
                generation: current.generation,
            },
            is_dir: current.file_type == FileType::Directory,
        })
    }
}
