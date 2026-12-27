// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Images of a running dataset for a backup (`plan/phase-3/WP-3-LIVE-BACKUP.md`).

use std::path::Path;

use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;

use super::Vfs;
use crate::data::DataStore;

/// Where an image goes. The three directories exist and are empty; `packs` is on the file system of the
/// dataset's packs.
#[derive(Debug, Clone, Copy)]
pub struct ImageDirs<'a> {
    /// For the metadata file.
    pub metadata: &'a Path,
    /// For the journal.
    pub journal: &'a Path,
    /// For the links to the packs.
    pub packs: &'a Path,
}

/// What [`Vfs::make_image`] made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageMade {
    /// The last change that the image has. Its journal starts right after it.
    pub lsn: u64,
    /// Pack files in it.
    pub packs: u64,
    /// Their size.
    pub pack_bytes: u64,
    /// Size of its metadata file.
    pub metadata_bytes: u64,
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Makes an image of the dataset as it is at one moment during the call, durable when this returns.
    /// Between its steps it asks `go_on`, and ends with the error that this gives: the server is
    /// stopping, or room got short. After an error the caller removes the directories.
    ///
    /// # Errors
    ///
    /// `Unsupported` in native mode; `NoSpace`; what `go_on` returns; errors of the dataset and the disks.
    pub fn make_image(
        &self,
        to: &ImageDirs<'_>,
        go_on: &dyn Fn() -> Result<()>,
    ) -> Result<ImageMade> {
        let _ = to;
        go_on()?;
        Err(Error::new(ErrorKind::Unsupported, "not written yet"))
    }
}
