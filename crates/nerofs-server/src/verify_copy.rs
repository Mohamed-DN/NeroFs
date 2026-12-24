// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `nerofs-server verify-copy`: does every file in a restored copy of a dataset have its data?
//!
//! `Vfs::open` recovers the journal and the metadata but does not look at the data plane, so a
//! dataset whose data directory is empty (a disk that was not mounted, an incomplete copy) opens
//! without an error and fails only when a client reads. This walk finds that: it visits every
//! directory entry and reads the last byte of every regular file, which fails when the data is
//! missing or shorter than the metadata says. In object mode the pieces of one file can be in many
//! packs, so every file is read whole; that also checks every byte, and the old versions that the
//! snapshots keep are read too. A directory with two entries, or
//! inside itself, is damage too.
//!
//! The S3 store of a dataset is not used, not even its credentials: a copy must not reach the bucket of
//! the original, and `data_dir` alone has to hold everything. Data that only the store has is
//! reported.
//!
//! In native mode it is not a scrub: it does not detect changed bytes. An empty file has nothing to
//! read.
//!
//! **For copies only.** Opening a dataset replays its journal into whatever is at `data_dir` and then
//! records the replayed writes as done. On a live dataset whose data disk is not mounted, that would
//! lose the last acknowledged writes. A configuration that serves something is therefore refused.

use std::collections::HashSet;
use std::sync::Arc;

use nerofs_core::config::{Config, DatasetConfig};
use nerofs_core::id::InodeId;
use nerofs_core::principal::{AccessFlags, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::FsDir;
use nerofs_metadata::redb_engine;
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};
use nerofs_vfs::data::DataStore;
use nerofs_vfs::{FileType, Vfs};

use crate::datasets::{DATASET_ID_FILE, OpenDataset, RealEngine};
use crate::hardening::dirty_files_per_dataset;
use crate::storage::StorageServices;

/// Most damaged paths listed per dataset; the rest are only counted.
const MAX_LISTED: usize = 20;
/// Directory entries read per page.
const PAGE: u32 = 512;
/// Bytes read at a time.
const READ: u32 = 1 << 20;

type RealStack<S> = Vfs<RealEngine, FsDir, S>;

/// What [`verify_copies`] found in one dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// The configured dataset name.
    pub dataset: String,
    /// Names of regular files visited (a hard-linked file counts once per name).
    pub files: u64,
    /// Snapshots whose files were checked too.
    pub snapshots: u64,
    /// Entries that could not be read, also those of snapshots.
    pub damaged: u64,
    /// The first damaged paths, each with its error.
    pub listed: Vec<String>,
}

/// Opens every configured dataset (which replays its journal), checks it and closes it. Nothing is
/// served, and a dataset that does not exist yet is an error, not created.
///
/// # Errors
///
/// `InvalidConfig` for a configuration with listeners (see the module docs), `NotFound` for a
/// dataset whose directories, identity or metadata file are missing, and any error of opening or
/// closing one. Damaged files are not an error of this call: they are in the reports.
pub fn verify_copies(config: &Config) -> Result<Vec<VerifyReport>> {
    if !config.listeners.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "this configuration has a [[listener]], so its datasets are live; verify-copy changes what it opens and is only for restored copies (use `nerofs-backup drill`)",
        ));
    }
    let backend: Arc<dyn IoBackend> = Arc::new(BlockingPool::new(BlockingPoolConfig::default())?);
    let services = StorageServices::open_without_stores(config)?;
    let mut reports = Vec::new();
    for cfg in &config.datasets {
        let dataset =
            OpenDataset::open_offline(cfg, &backend, &services, dirty_files_per_dataset(config))?;
        let mut report = VerifyReport {
            dataset: cfg.name.clone(),
            files: 0,
            snapshots: 0,
            damaged: 0,
            listed: Vec::new(),
        };
        if let Some(vfs) = dataset.vfs() {
            walk(vfs, read_last_byte, &mut report);
        }
        if let Some(vfs) = dataset.object_vfs() {
            walk(vfs, read_all, &mut report);
            old_versions(vfs, &mut report)?;
        }
        dataset.close()?;
        reports.push(report);
    }
    Ok(reports)
}

/// Checks what only snapshots have.
fn old_versions<S: DataStore + 'static>(
    vfs: &RealStack<S>,
    report: &mut VerifyReport,
) -> Result<()> {
    for (snapshot, found) in vfs.verify_snapshots()? {
        report.snapshots += 1;
        let place = format!("snapshot {}", snapshot.name);
        if found.root_matches == Some(false) {
            let e = Error::new(
                ErrorKind::Corrupt,
                "its names or attributes are not those it was taken with",
            );
            damaged(report, &place, &e);
        }
        for ino in found.damaged_files {
            let e = Error::new(ErrorKind::Corrupt, "a file cannot be read");
            damaged(report, &format!("{place}, file number {ino}"), &e);
        }
    }
    Ok(())
}

/// Refuses to open what an offline command would have to create first.
pub(crate) fn require_existing(cfg: &DatasetConfig) -> Result<()> {
    let id = cfg.metadata_dir.join(DATASET_ID_FILE);
    let engine = cfg.metadata_dir.join(redb_engine::FILE_NAME);
    for path in [&cfg.journal_dir, &cfg.data_dir, &id, &engine] {
        if let Err(e) = std::fs::symlink_metadata(path) {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!(
                    "dataset \"{}\": cannot inspect {}",
                    cfg.name,
                    path.display()
                ),
            )
            .with_source(e));
        }
    }
    Ok(())
}

/// A directory on the way down from the root.
struct Level {
    dir: InodeId,
    /// Length of its path in the walk's path buffer.
    path_len: usize,
    cookie: u64,
    verifier: u64,
    /// Whether the last page has been read.
    end: bool,
    /// Subdirectories of the current page that are still to visit.
    subdirs: Vec<(InodeId, Vec<u8>)>,
}

impl Level {
    fn new(dir: InodeId, path_len: usize) -> Self {
        Self {
            dir,
            path_len,
            cookie: 0,
            verifier: 0,
            end: false,
            subdirs: Vec::new(),
        }
    }
}

/// Visits every directory once, depth first. A damaged dataset may name a directory twice or inside
/// itself: that is damage, and the walk still ends. It holds the id of every directory, and of names
/// only one page for each directory on the way down.
fn walk<S: DataStore + 'static>(
    vfs: &RealStack<S>,
    check: fn(&RealStack<S>, &Principal, InodeId) -> Result<()>,
    report: &mut VerifyReport,
) {
    let root = Principal::root();
    let mut seen = HashSet::from([InodeId::ROOT]);
    let mut path = String::new();
    let mut levels = vec![Level::new(InodeId::ROOT, 0)];
    while let Some(level) = levels.last_mut() {
        path.truncate(level.path_len);
        if let Some((dir, name)) = level.subdirs.pop() {
            push_name(&mut path, &name);
            levels.push(Level::new(dir, path.len()));
            continue;
        }
        if level.end {
            levels.pop();
            continue;
        }
        let page = match vfs.readdir(&root, level.dir, level.cookie, level.verifier, PAGE) {
            Ok(page) => page,
            Err(e) => {
                damaged(report, &format!("{path}/"), &e);
                levels.pop();
                continue;
            }
        };
        level.verifier = page.verifier;
        match page.entries.last() {
            Some(last) if !page.eof => level.cookie = last.cookie,
            _ => level.end = true,
        }
        for entry in page.entries {
            let result = match entry.file_type {
                FileType::Directory if seen.insert(entry.ino) => {
                    level.subdirs.push((entry.ino, entry.name));
                    continue;
                }
                FileType::Directory => Err(Error::new(
                    ErrorKind::Corrupt,
                    "the directory has more than one entry, or is inside itself",
                )),
                FileType::Regular => {
                    report.files += 1;
                    check(vfs, &root, entry.ino)
                }
                _ => Ok(()),
            };
            if let Err(e) = result {
                path.truncate(level.path_len);
                push_name(&mut path, &entry.name);
                damaged(report, &path, &e);
            }
        }
    }
}

fn push_name(path: &mut String, name: &[u8]) {
    path.push('/');
    path.push_str(&String::from_utf8_lossy(name));
}

fn read_last_byte<S: DataStore + 'static>(
    vfs: &RealStack<S>,
    root: &Principal,
    ino: InodeId,
) -> Result<()> {
    let Some(last) = vfs.getattr(ino)?.size.checked_sub(1) else {
        return Ok(());
    };
    match vfs.read_with(root, ino, last, 1, AccessFlags::NONE)?.len() {
        1 => Ok(()),
        _ => Err(too_short()),
    }
}

fn read_all<S: DataStore + 'static>(
    vfs: &RealStack<S>,
    root: &Principal,
    ino: InodeId,
) -> Result<()> {
    let size = vfs.getattr(ino)?.size;
    let mut offset = 0u64;
    while offset < size {
        let got = vfs.read_with(root, ino, offset, READ, AccessFlags::NONE)?;
        if got.is_empty() {
            return Err(too_short());
        }
        offset = offset.saturating_add(got.len() as u64);
    }
    Ok(())
}

fn too_short() -> Error {
    Error::new(ErrorKind::Corrupt, "the data is shorter than the file")
}

fn damaged(report: &mut VerifyReport, path: &str, e: &Error) {
    report.damaged += 1;
    if report.listed.len() < MAX_LISTED {
        report.listed.push(format!("{path:?}: {e}"));
    }
}
