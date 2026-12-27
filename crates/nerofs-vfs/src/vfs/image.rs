// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Images of a running dataset for a backup (`plan/phase-3/WP-3-LIVE-BACKUP.md`).

use std::path::Path;
use std::sync::PoisonError;

use nerofs_core::id::Lsn;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::Journal;
use nerofs_journal::dir::{FsDir, JournalDir};
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};

use super::Vfs;
use super::erase::stored_replay_floor;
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
        if !self.inner.data.uses_carve_cursor() {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "an image needs the object data plane; this dataset stores plain host files",
            ));
        }
        let dataset = self.inner.journal.with_journal(|j| Ok(j.dataset()))?;
        go_on()?;
        let (rows, lsn, (packs, pack_bytes)) = {
            // Whatever removes a pack holds this lock, so none that `rows` names goes before it has its
            // link. A purge of the dataset does not, but owns the dataset.
            let _drain = self
                .inner
                .drain_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            go_on()?;
            let (rows, lsn) = self.read_quiesced()?;
            // Writers go on. The packs that they add do no harm: garbage collection finds them.
            let linked = self.inner.data.link_local_packs(to.packs, go_on)?;
            (rows, lsn, linked)
        };
        let first = lsn
            .checked_next()
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "LSN space exhausted"))?;
        let copied = self.inner.engine.write_copy(rows, to.metadata, go_on);
        let metadata_bytes = self.inner.checked(copied)?;
        go_on()?;
        Journal::create_at(&FsDir::new(to.journal)?, dataset, first)?;
        Ok(ImageMade {
            lsn: lsn.get(),
            packs,
            pack_bytes,
            metadata_bytes,
        })
    }

    /// A read of the metadata in which nothing waits for the journal, and its last change.
    ///
    /// Deleted snapshots and erased domains may still have rows in it, as after a crash: the start of the
    /// image goes on with them, and removes files that were open without a name.
    fn read_quiesced(&self) -> Result<(E::Read<'_>, Lsn)> {
        let _writers_wait = self.quiesce()?;
        let rows = self.inner.snapshot()?;
        let lsn = self.last_lsn();
        let (applied, floor) = (rows.applied_lsn()?, stored_replay_floor(&rows)?);
        if applied != lsn || floor != lsn {
            return Err(Error::new(
                ErrorKind::Io,
                format!(
                    "no image: the last change is {lsn}, but {applied} is applied and {floor} stored"
                ),
            ));
        }
        Ok((rows, lsn))
    }
}
