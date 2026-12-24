// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Scrub and repair of [`ObjectData`] (WP-2.5b).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use nerofs_core::id::{ChunkAddress, DomainId, InodeId};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::RemotePackMeta;
use nerofs_storage::object::manifest::Manifest;
use nerofs_storage::object::remote_tier::RemoteBridge;
use nerofs_storage::object::repair::{LiveNow, NoRepairSource, PackEvacuation, ReservedBytes};
use nerofs_storage::object::scrub::{ScrubBudget, ScrubCursor, ScrubFinding, ScrubStep};
use nerofs_storage::object::tier::{PackBackend, QuarantinedPack};

use super::{ObjectData, State, drained_to_meta};
use crate::data_scrub::{ChunkUse, RemoteReplacement, ScrubData, Unreadable};

fn uses_in<'a>((&ino, m): (&'a InodeId, &'a Manifest)) -> impl Iterator<Item = ChunkUse> + 'a {
    m.extents.iter().filter_map(move |ext| {
        ext.chunk_ref().map(|c| ChunkUse {
            address: c.address,
            ino,
            offset: ext.file_offset,
            len: u64::from(ext.plain_len),
        })
    })
}

impl State {
    /// Every reference of the current manifests to a chunk, without the files of the domains in
    /// `barred`. What snapshots preserved is in the engine: `Vfs::references` adds it.
    pub(super) fn uses_outside<'a>(
        &'a self,
        barred: &'a BTreeSet<DomainId>,
    ) -> impl Iterator<Item = ChunkUse> + 'a {
        self.committed
            .iter()
            .filter(|(_, m)| !barred.contains(&m.domain_id))
            .flat_map(|(ino, m)| uses_in((ino, m)))
    }

    /// Refuses while anything is unreadable: what it refers to would look dead (rule 8).
    pub(super) fn check_references_known(&self) -> Result<()> {
        let bad = &self.unreadable;
        if bad.is_empty() {
            return Ok(());
        }
        Err(Error::new(
            ErrorKind::Corrupt,
            format!(
                "{} chunk manifests and {} remote catalog rows are damaged; nothing is collected or \
                 compacted until they are repaired or their files deleted",
                bad.manifests.len() + bad.stored_manifests.len(),
                bad.catalog_rows.len()
            ),
        ))
    }
}

impl<B: PackBackend> ObjectData<B> {
    pub(super) fn unknown_manifest() -> Error {
        Error::new(
            ErrorKind::Corrupt,
            "the chunk manifest of this file is damaged; its data cannot be located",
        )
    }

    /// Updates the flag that lets [`ScrubData::check_edit`] skip the lock.
    pub(super) fn publish_unreadable(&self, st: &State) {
        self.any_unreadable
            .store(!st.unreadable.manifests.is_empty(), Ordering::SeqCst);
    }

    /// The domains whose data nobody may read any more.
    pub(super) fn barred_domains(&self) -> Result<BTreeSet<DomainId>> {
        self.crypto
            .as_ref()
            .map_or_else(|| Ok(BTreeSet::new()), |c| c.barred_domains())
    }

    fn need_remote(&self) -> Result<&Arc<RemoteBridge>> {
        self.remote.as_ref().ok_or_else(|| {
            Error::new(
                ErrorKind::Unsupported,
                "remote tier is not configured for this dataset",
            )
        })
    }
}

impl<B: PackBackend> ScrubData for ObjectData<B> {
    fn is_degraded_open(&self) -> bool {
        self.tier.is_degraded()
    }

    fn begin_local_scrub(&self) -> Result<ScrubCursor> {
        self.tier.begin_scrub()
    }

    fn scrub_local(&self, cursor: ScrubCursor, budget: ScrubBudget) -> Result<ScrubStep> {
        self.tier.scrub_step(cursor, budget)
    }

    fn compare_with_catalog(&self) -> Result<Vec<ScrubFinding>> {
        self.remote
            .as_ref()
            .map_or_else(|| Ok(Vec::new()), |r| r.check_local_catalog(&self.tier))
    }

    fn begin_remote_scrub(&self) -> Result<Option<ScrubCursor>> {
        self.remote
            .as_ref()
            .map(|r| r.begin_remote_scrub())
            .transpose()
    }

    fn scrub_remote(
        &self,
        cursor: ScrubCursor,
        budget: ScrubBudget,
        deep: bool,
    ) -> Result<ScrubStep> {
        let remote = self.need_remote()?;
        if deep {
            remote.scrub_deep_step(self.dataset_id, cursor, budget)
        } else {
            remote.scrub_shallow_step(self.dataset_id, cursor, budget)
        }
    }

    fn check_manifest(&self, ino: InodeId, raw: &[u8]) -> Result<Vec<ChunkAddress>> {
        let m = self.open_manifest(ino, raw)?;
        let mut missing = Vec::new();
        if self.barred_domains()?.contains(&m.domain_id) {
            return Ok(missing);
        }
        for ext in &m.extents {
            if let Some(c) = ext.chunk_ref()
                && !self.tier.has_chunk(c.address)
                && !self.is_remote(c.address)?
            {
                missing.push(c.address);
            }
        }
        Ok(missing)
    }

    fn manifest_uses(&self, ino: InodeId, raw: &[u8]) -> Result<Vec<ChunkUse>> {
        let m = self.open_manifest(ino, raw)?;
        if self.barred_domains()?.contains(&m.domain_id) {
            return Ok(Vec::new());
        }
        Ok(uses_in((&ino, &m)).collect())
    }

    fn check_references_known(&self) -> Result<()> {
        self.lock()?.check_references_known()
    }

    fn unreadable(&self) -> Result<Unreadable> {
        Ok(self.lock()?.unreadable.clone())
    }

    fn note_damaged_manifest(&self, ino: InodeId) -> Result<()> {
        let mut st = self.lock()?;
        if st.committed.contains_key(&ino) {
            st.unreadable.stored_manifests.insert(ino);
        }
        Ok(())
    }

    fn set_damaged_catalog_rows(&self, rows: BTreeSet<u64>) -> Result<()> {
        // Their objects still exist, so their ids stay taken.
        if let Some(&max) = rows.last() {
            self.tier.reserve_pack_ids_through(max)?;
        }
        self.lock()?.unreadable.catalog_rows = rows;
        Ok(())
    }

    fn has_file(&self, ino: InodeId) -> Result<bool> {
        let st = self.lock()?;
        Ok(Self::is_live(&st, ino) || Self::is_unknown(&st, ino))
    }

    fn drop_unknown_manifest(&self, ino: InodeId) -> Result<()> {
        let mut st = self.lock()?;
        if Self::is_unknown(&st, ino) {
            st.manifest_updates.insert(ino, None);
        }
        Ok(())
    }

    fn note_missing_manifest(&self, ino: InodeId) -> Result<()> {
        let mut st = self.lock()?;
        if !Self::is_live(&st, ino) && !Self::is_unknown(&st, ino) {
            tracing::error!(inode = ino.get(), "the chunk manifest of a file is missing");
            st.unreadable.manifests.insert(ino);
            self.publish_unreadable(&st);
        }
        Ok(())
    }

    fn check_edit(&self, ino: InodeId) -> Result<()> {
        if self.any_unreadable.load(Ordering::SeqCst)
            && self.lock()?.unreadable.manifests.contains(&ino)
        {
            return Err(Self::unknown_manifest());
        }
        Ok(())
    }

    fn uses_of(&self, addresses: &BTreeSet<ChunkAddress>) -> Result<Vec<ChunkUse>> {
        let barred = self.barred_domains()?;
        Ok(self
            .lock()?
            .uses_outside(&barred)
            .filter(|u| addresses.contains(&u.address))
            .collect())
    }

    fn known_live(&self) -> Result<BTreeSet<ChunkAddress>> {
        let barred = self.barred_domains()?;
        Ok(self
            .lock()?
            .uses_outside(&barred)
            .map(|u| u.address)
            .collect())
    }

    fn pack_addresses(&self, pack_id: u64, remote: bool) -> Result<BTreeSet<ChunkAddress>> {
        if !remote {
            let summaries = self.tier.pack_summaries()?;
            if let Some(s) = summaries.into_iter().find(|s| s.pack_id == pack_id) {
                return Ok(s.chunks.into_iter().map(|(a, _)| a).collect());
            }
        }
        // A quarantined pack is not indexed, but the remote pack of the same id usually is its copy.
        let meta = match &self.remote {
            Some(r) => r.catalog().get_pack(pack_id)?,
            None => None,
        };
        Ok(meta
            .map(|m| m.chunks.into_iter().map(|(a, _, _)| a).collect())
            .unwrap_or_default())
    }

    fn is_remote(&self, address: ChunkAddress) -> Result<bool> {
        self.remote
            .as_ref()
            .map_or(Ok(false), |r| r.catalog().contains_chunk(address))
    }

    fn is_intact_locally(&self, address: ChunkAddress) -> bool {
        self.tier.holds_intact(address)
    }

    fn quarantined(&self) -> Result<Vec<QuarantinedPack>> {
        self.tier.quarantined_packs()
    }

    fn staged_bytes(&self) -> Result<u64> {
        Ok(self.lock()?.staged_bytes)
    }

    fn repair_local(
        &self,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
        live_now: &LiveNow<'_>,
        reserved: &ReservedBytes<'_>,
    ) -> Result<PackEvacuation> {
        let done = if let Some(remote) = &self.remote {
            remote.repair_local_pack(
                &self.tier,
                self.dataset_id,
                pack_id,
                live,
                live_now,
                reserved,
            )
        } else if self.quarantined()?.iter().any(|q| q.pack_id == pack_id) {
            self.tier
                .salvage_pack(pack_id, None, live, &NoRepairSource, live_now, reserved)
        } else {
            self.tier
                .evacuate_pack(pack_id, live, &NoRepairSource, live_now, reserved)
        };
        // The carve pass may try the chunks again that it found damaged.
        if let Ok(mut damaged) = self.damaged.lock() {
            damaged.clear();
        }
        done
    }

    fn repair_remote(
        &self,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
        live_now: &LiveNow<'_>,
    ) -> Result<RemoteReplacement> {
        let done = self.need_remote()?.repair_remote_pack(
            &self.tier,
            self.dataset_id,
            pack_id,
            live,
            live_now,
        )?;
        Ok(RemoteReplacement {
            added: done.added.map(drained_to_meta),
            removed: done.removed,
            unrecoverable: done.unrecoverable,
            unstable: done.unstable,
        })
    }

    fn rebuild_catalog_row(&self, pack_id: u64) -> Result<RemotePackMeta> {
        self.need_remote()?
            .rebuild_catalog_record(self.dataset_id, pack_id)
            .map(drained_to_meta)
    }

    fn save_unlisted_chunks(
        &self,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
    ) -> Result<(Option<RemotePackMeta>, bool)> {
        let saved =
            self.need_remote()?
                .save_unlisted_chunks(&self.tier, self.dataset_id, pack_id, live)?;
        Ok((saved.added.map(drained_to_meta), saved.complete))
    }
}
