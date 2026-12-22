// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `nerofs-server verify-copy`: does every file in a restored copy of a dataset have its data?
//!
//! `Vfs::open` recovers the journal and the metadata but does not look at the data plane, so a
//! dataset whose data directory is empty (a disk that was not mounted, an incomplete copy) opens
//! without an error and fails only when a client reads. This walk finds that: it visits every
//! directory entry and reads the last byte of every regular file, which fails when the data is
//! missing or shorter than the metadata says.
//!
//! It is not a scrub: it does not detect changed bytes, and an empty file has nothing to read.
//!
//! **For copies only.** Opening a dataset replays its journal into whatever is at `data_dir` and then
//! records the replayed writes as done. On a live dataset whose data disk is not mounted, that would
//! lose the last acknowledged writes. A configuration that serves something is therefore refused.

use std::sync::Arc;

use nerofs_core::config::{Config, DatasetConfig};
use nerofs_core::id::InodeId;
use nerofs_core::principal::{AccessFlags, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::redb_engine;
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};
use nerofs_vfs::FileType;

use crate::datasets::{DATASET_ID_FILE, OpenDataset, RealVfs};
use crate::hardening::dirty_files_per_dataset;

/// Most damaged paths listed per dataset; the rest are only counted.
const MAX_LISTED: usize = 20;
/// Directory entries read per page.
const PAGE: u32 = 512;

/// What [`verify_copies`] found in one dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// The configured dataset name.
    pub dataset: String,
    /// Names of regular files visited (a hard-linked file counts once per name).
    pub files: u64,
    /// Entries that could not be read.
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
    let mut reports = Vec::new();
    for cfg in &config.datasets {
        require_existing(cfg)?;
        let dataset = OpenDataset::open(cfg, &backend, dirty_files_per_dataset(config))?;
        let mut report = VerifyReport {
            dataset: cfg.name.clone(),
            files: 0,
            damaged: 0,
            listed: Vec::new(),
        };
        walk(dataset.vfs(), &mut report);
        dataset.close()?;
        reports.push(report);
    }
    Ok(reports)
}

fn require_existing(cfg: &DatasetConfig) -> Result<()> {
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

fn walk(vfs: &RealVfs, report: &mut VerifyReport) {
    let root = Principal::root();
    let mut todo = vec![(InodeId::ROOT, String::new())];
    while let Some((dir, path)) = todo.pop() {
        let (mut cookie, mut verifier) = (0, 0);
        loop {
            let page = match vfs.readdir(&root, dir, cookie, verifier, PAGE) {
                Ok(page) => page,
                Err(e) => {
                    damaged(report, &format!("{path}/"), &e);
                    break;
                }
            };
            for entry in &page.entries {
                let child = format!("{path}/{}", String::from_utf8_lossy(&entry.name));
                match entry.file_type {
                    FileType::Directory => todo.push((entry.ino, child)),
                    FileType::Regular => {
                        report.files += 1;
                        if let Err(e) = read_last_byte(vfs, &root, entry.ino) {
                            damaged(report, &child, &e);
                        }
                    }
                    _ => {}
                }
            }
            verifier = page.verifier;
            match page.entries.last() {
                Some(last) if !page.eof => cookie = last.cookie,
                _ => break,
            }
        }
    }
}

fn read_last_byte(vfs: &RealVfs, root: &Principal, ino: InodeId) -> Result<()> {
    let Some(last) = vfs.getattr(ino)?.size.checked_sub(1) else {
        return Ok(());
    };
    match vfs.read_with(root, ino, last, 1, AccessFlags::NONE)?.len() {
        1 => Ok(()),
        _ => Err(Error::new(
            ErrorKind::Corrupt,
            "the data is shorter than the file",
        )),
    }
}

fn damaged(report: &mut VerifyReport, path: &str, e: &Error) {
    report.damaged += 1;
    if report.listed.len() < MAX_LISTED {
        report.listed.push(format!("{path:?}: {e}"));
    }
}
