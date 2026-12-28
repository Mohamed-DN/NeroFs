// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Images of a running dataset for a backup (`plan/phase-3/WP-3-LIVE-BACKUP.md`).

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

use nerofs_core::id::{ChunkAddress, InodeId, Lsn};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::Journal;
use nerofs_journal::dir::{FsDir, JournalDir};
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::manifest::{for_each_preserved_manifest, for_each_readable_manifest};

use super::Vfs;
use super::erase::stored_replay_floor;
use crate::data::{ChunkNotAtHand, ChunkPlace, DataStore};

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
    /// Pieces of file data that are damaged in the dataset, as far as that is known, and so in the image.
    pub damaged_chunks: u64,
    /// Files, today's and those of snapshots, whose list of pieces is damaged.
    pub damaged_files: u64,
}

/// See [`Vfs::set_relief`].
pub type Relief = Box<dyn Fn() -> bool + Send + Sync>;

/// The one that was set, if any.
#[derive(Default)]
pub(super) struct ReliefSlot(OnceLock<Relief>);

impl fmt::Debug for ReliefSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReliefSlot")
    }
}

impl ReliefSlot {
    pub(super) fn ask(&self) -> bool {
        self.0.get().is_some_and(|relief| relief())
    }
}

/// Manifests between two questions whether to go on.
const MANIFESTS_AT_ONCE: usize = 512;

/// What nobody can read in an image, because it is damaged in the dataset too.
#[derive(Debug, Default)]
pub(super) struct Damage {
    chunks: BTreeSet<ChunkAddress>,
    /// Bytes of files in chunks that no pack is known to have.
    lost_bytes: u64,
    files: u64,
}

fn not_at_hand(ino: InodeId, chunk: &ChunkNotAtHand) -> Error {
    let place = match chunk.place {
        ChunkPlace::Remote => "is only in the S3 store and not on the disks of this server",
        ChunkPlace::Damaged | ChunkPlace::Nowhere => "is missing",
    };
    Error::new(
        ErrorKind::NotFound,
        format!("no image, because it would not be complete: a part of file number {ino} {place}"),
    )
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
    /// `Unsupported` in native mode; `NoSpace`; `NotFound` if file data is not on this server; what `go_on` returns; errors of the dataset and the disks.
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
        let (rows, lsn, damage, (packs, pack_bytes)) = {
            // Whatever removes a pack holds this lock, so none that `rows` names goes before it has its
            // link. A purge of the dataset does not, but owns the dataset.
            let _drain = self.inner.drain_lock.lock_while(go_on)?;
            go_on()?;
            let (rows, lsn) = self.read_quiesced()?;
            // Writers go on. The packs that they add do no harm: garbage collection finds them.
            let checked = self.check_chunks(&rows, go_on);
            let damage = self.inner.checked(checked)?;
            let linked = self.inner.data.link_local_packs(to.packs, go_on)?;
            (rows, lsn, damage, linked)
        };
        let first = lsn
            .checked_next()
            .ok_or_else(|| Error::new(ErrorKind::NoSpace, "LSN space exhausted"))?;
        let copied = self.inner.engine.write_copy(rows, to.metadata, go_on);
        let metadata_bytes = self.inner.checked(copied)?;
        go_on()?;
        FsDir::new(to.journal)
            .and_then(|dir| Journal::create_at(&dir, dataset, first))
            .map_err(Error::telling_full_disk)?;
        Ok(ImageMade {
            lsn: lsn.get(),
            packs,
            pack_bytes,
            metadata_bytes,
            damaged_chunks: damage.chunks.len() as u64,
            damaged_files: damage.files,
        })
    }

    /// Makes sure that the packs of this server have every chunk that `rows` name, today's and those of
    /// snapshots. The caller keeps packs from being removed.
    ///
    /// A chunk that is in no pack may be in one that is damaged so that nobody knows what it has. Then there
    /// is an image all the same, because a backup with a damaged file is better than none: up to as much as
    /// such packs can have had.
    pub(super) fn check_chunks(
        &self,
        rows: &E::Read<'_>,
        go_on: &dyn Fn() -> Result<()>,
    ) -> Result<Damage> {
        let data = &self.inner.data;
        let (room, mut damage, mut seen) = (data.room_of_damaged_packs()?, Damage::default(), 0);
        let mut look = |ino: InodeId, manifest: Result<&[u8]>| -> Result<()> {
            seen += 1;
            if seen % MANIFESTS_AT_ONCE == 0 {
                go_on()?;
            }
            let chunks = match manifest.and_then(|m| data.chunks_not_at_hand(ino, m)) {
                Err(e) if e.kind() == ErrorKind::Corrupt => {
                    damage.files += 1;
                    return Ok(());
                }
                chunks => chunks?,
            };
            for chunk in chunks {
                // People still read it, so no damage excuses an image without it.
                if chunk.place == ChunkPlace::Remote {
                    return Err(not_at_hand(ino, &chunk));
                }
                if !damage.chunks.insert(chunk.address) || chunk.place == ChunkPlace::Damaged {
                    continue;
                }
                damage.lost_bytes += u64::from(chunk.bytes);
                if damage.lost_bytes > room {
                    return Err(not_at_hand(ino, &chunk));
                }
            }
            Ok(())
        };
        for_each_readable_manifest(rows, |ino, manifest| look(ino, Ok(manifest)))?;
        for_each_preserved_manifest(rows, |_, ino, manifest| match (ino, manifest) {
            (Some(ino), Ok(Some(manifest))) => look(ino, Ok(manifest)),
            // Without a readable key it is some file.
            (ino, Err(e)) => look(ino.unwrap_or(InodeId::ROOT), Err(e)),
            _ => Ok(()),
        })?;
        // What the check of the stored data has found in packs.
        damage.chunks.extend(self.damaged_local_chunks()?);
        Ok(damage)
    }

    /// What must stay free on every disk of the dataset beside the reserve, so that an image neither takes the room
    /// of what was acknowledged already nor has a write refused.
    ///
    /// # Errors
    ///
    /// Those of asking the disks.
    pub fn room_beside_image(&self) -> Result<u64> {
        let kept = self.inner.options.min_free_bytes;
        let promised = self.inner.promised_bytes().saturating_sub(kept);
        // As admission counts it: a checkpoint that is cut short is written once more.
        Ok(promised
            .saturating_mul(2)
            .saturating_add(kept)
            .saturating_add(self.inner.data.unwritten_bytes()?)
            .saturating_add(self.inner.data.collection_room()?))
    }

    /// Before a change is refused because a disk is full, `relief` is asked to free what the dataset can do without.
    /// It answers whether it did. It must not use the dataset. Only the first call counts.
    pub fn set_relief(&self, relief: Relief) {
        let _ = self.inner.relief.0.set(relief);
    }

    /// A read of the metadata in which nothing waits for the journal, and its last change.
    ///
    /// Deleted snapshots and erased domains may still have rows in it, as after a crash: the start of the
    /// image goes on with them, and removes files that were open without a name.
    pub(super) fn read_quiesced(&self) -> Result<(E::Read<'_>, Lsn)> {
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
