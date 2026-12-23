// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The durable mark: a small file beside the segments that says up to which LSN the journal was
//! durable (ADR-0005, amendment of 2026-12-23).
//!
//! Damage to the last synced batch looks like the torn tail of a crash, because no later record
//! proves that the batch was complete. The mark is that proof. It is written after every sync of
//! the journal and synced only once the journal is quiet, so an append never waits for it.
//!
//! The mark is a lower bound: it is written only after the sync it reports, so a lost, torn or old
//! mark claims less, never more. For the same reason a mark that is missing, damaged, of another
//! dataset or of a newer format counts as no mark, and no failure to write it stops the journal.
//!
//! The file holds two slots in separate 4 KiB blocks, written in turn, so a torn write or a bad
//! block leaves the other one. A slot is, big-endian: magic, version (u32), dataset id, LSN (u64),
//! CRC32C of all that (u32).

use nerofs_core::id::{DatasetId, Lsn};
use nerofs_core::{Error, ErrorKind, Result};

use crate::dir::{JournalDir, JournalFile, SyncHandle};

/// Name of the file in the journal directory.
pub const MARK_NAME: &str = "durable-mark";

const MARK_MAGIC: [u8; 8] = *b"NEROMARK";
const VERSION: u32 = 1;
const SLOT_LEN: usize = 40;
const SLOT_STRIDE: usize = 4096;
const FILE_LEN: u64 = (2 * SLOT_STRIDE) as u64;

/// What recovery found of the durable mark.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MarkState {
    /// There is no such file: a new journal, or one last used by an older version.
    #[default]
    Missing,
    /// The journal was durable up to this LSN.
    Read(Lsn),
    /// The file is there but says nothing that can be used.
    Unusable(String),
}

fn encode(dataset: DatasetId, lsn: Lsn) -> Vec<u8> {
    let mut slot = Vec::with_capacity(SLOT_LEN);
    slot.extend_from_slice(&MARK_MAGIC);
    slot.extend_from_slice(&VERSION.to_be_bytes());
    slot.extend_from_slice(&dataset.to_bytes());
    slot.extend_from_slice(&lsn.get().to_be_bytes());
    let crc = crc32c::crc32c(&slot);
    slot.extend_from_slice(&crc.to_be_bytes());
    slot
}

fn decode(slot: &[u8], dataset: DatasetId) -> Option<Lsn> {
    let lsn = u64::from_be_bytes(slot.get(28..36)?.try_into().ok()?);
    let lsn = Lsn::new(lsn);
    // The encoding is canonical, so comparing it checks every field at once.
    (slot.get(..SLOT_LEN)? == encode(dataset, lsn)).then_some(lsn)
}

/// Reads the mark of `dataset` in `dir`, which holds a file of that name.
pub(crate) fn read<D: JournalDir>(dir: &D, dataset: DatasetId) -> MarkState {
    let bytes = dir.open(MARK_NAME).and_then(|file| {
        let len = file.len()?;
        if len != FILE_LEN {
            return Err(Error::new(
                ErrorKind::Corrupt,
                format!("{MARK_NAME} is {len} bytes, not {FILE_LEN}"),
            ));
        }
        file.read_all()
    });
    match bytes {
        Ok(bytes) => bytes
            .chunks(SLOT_STRIDE)
            .filter_map(|slot| decode(slot, dataset))
            .max()
            .map_or_else(
                || {
                    MarkState::Unusable(format!(
                        "{MARK_NAME} is damaged, or of another dataset or version"
                    ))
                },
                MarkState::Read,
            ),
        Err(e) => MarkState::Unusable(e.to_string()),
    }
}

/// The open mark of a running journal.
pub(crate) struct Watermark<F> {
    file: F,
    dataset: DatasetId,
    written: Lsn,
    synced: Lsn,
    second: bool,
}

impl<F: JournalFile> Watermark<F> {
    /// Makes a durable mark at `lsn`, which the caller has just made durable in the segments.
    pub(crate) fn start<D: JournalDir<File = F>>(
        dir: &D,
        dataset: DatasetId,
        lsn: Lsn,
    ) -> Result<Self> {
        let old = dir.open(MARK_NAME).ok();
        let reuse = old.filter(|f| f.len().is_ok_and(|len| len == FILE_LEN));
        let created = reuse.is_none();
        let mut file = match reuse {
            Some(file) => file,
            None => {
                if dir.list()?.iter().any(|n| n == MARK_NAME) {
                    dir.remove(MARK_NAME)?;
                }
                dir.create_new(MARK_NAME)?
            }
        };
        // Both slots in full, so that later writes need no new space on a full disk.
        let mut bytes = encode(dataset, lsn);
        bytes.resize(SLOT_STRIDE, 0);
        bytes.extend_from_within(..);
        file.write_at(0, &bytes)?;
        file.sync_data()?;
        if created {
            dir.sync_dir()?;
        }
        Ok(Self {
            file,
            dataset,
            written: lsn,
            synced: lsn,
            second: false,
        })
    }

    /// Writes, without syncing, that the segments are durable up to `lsn`.
    pub(crate) fn raise(&mut self, lsn: Lsn) -> Result<()> {
        if lsn <= self.written {
            return Ok(());
        }
        let offset = if self.second { SLOT_STRIDE } else { 0 };
        self.second = !self.second;
        let offset = u64::try_from(offset).unwrap_or(0);
        self.file.write_at(offset, &encode(self.dataset, lsn))?;
        self.written = lsn;
        Ok(())
    }

    /// What to sync, outside the journal lock, to make the mark durable; `None` when it is.
    pub(crate) fn begin_sync(&self) -> Result<Option<(Lsn, Box<dyn SyncHandle>)>> {
        if self.synced >= self.written {
            return Ok(None);
        }
        Ok(Some((self.written, self.file.sync_handle()?)))
    }

    pub(crate) fn finish_sync(&mut self, lsn: Lsn) {
        self.synced = self.synced.max(lsn);
    }
}
