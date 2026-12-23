// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Repair across tiers (WP-2.5b §3, §4.1).
//!
//! The caller holds the `drain_lock`, [`RemoteBridge::lock_remote_ops`] and a
//! [`GcHolds::pin_repair`](super::gc::GcHolds::pin_repair) guard. A remote repair returns what must
//! be committed as one `RemoteGc` record. Only after that commit may the catalog be updated with
//! [`RemoteCatalog::apply_gc`](super::remote_tier::RemoteCatalog::apply_gc) and the old object be
//! deleted. A crash before the commit leaves an orphan object for reconciliation.

use std::collections::{BTreeMap, BTreeSet};

use nerofs_core::id::{ChunkAddress, DatasetId};
use nerofs_core::{Error, ErrorKind, Result};

use super::remote_object::{remote_object_key, verify_remote_object_bytes};
use super::remote_tier::{DrainedPack, RemoteBridge};
use super::repair::{
    LiveNow, PackEvacuation, RepairSource, ReservedBytes, retain_live, same_reading,
};
use super::salvage::{salvage_scan, verified_span};
use super::tier::{LocalTier, PackBackend};

/// [`RepairSource`] over the read cache and the committed remote packs.
#[derive(Debug, Clone, Copy)]
pub struct RemoteRepairSource<'a> {
    bridge: &'a RemoteBridge,
    dataset_id: DatasetId,
}

impl RepairSource for RemoteRepairSource<'_> {
    fn lists(&self, address: ChunkAddress) -> Result<bool> {
        self.bridge.catalog.contains_chunk(address)
    }

    fn fetch(&self, address: ChunkAddress) -> Result<Option<Vec<u8>>> {
        if let Some(env) = self.bridge.cached_verified(address) {
            return Ok(Some(env));
        }
        if !self.lists(address)? {
            return Ok(None);
        }
        self.bridge
            .fetch_remote_verified(self.dataset_id, address)
            .map(Some)
    }
}

/// Result of [`RemoteBridge::repair_remote_pack`]. Commit `added` and `removed` as one `RemoteGc`
/// record unless both are empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRepair {
    /// The pack that was examined.
    pub pack_id: u64,
    /// The replacement, uploaded under a new id and compared by a full GET.
    pub added: Option<DrainedPack>,
    /// `pack_id` if each of its live chunks verified in another remote pack, otherwise empty.
    pub removed: Vec<u64>,
    /// Live chunks without any verified copy. The damaged object is kept for them.
    pub unrecoverable: Vec<ChunkAddress>,
    /// Two reads of the object differed. Nothing was written.
    pub unstable: bool,
}

/// Result of [`RemoteBridge::save_unlisted_chunks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedChunks {
    /// The new pack, uploaded and compared by a full GET.
    pub added: Option<DrainedPack>,
    /// `false` if the object may hold more good chunks than were found.
    pub complete: bool,
}

/// Whether a remote error is evidence against the object. Outages, denied access and other backend
/// failures are not.
pub(super) const fn is_remote_damage(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Corrupt | ErrorKind::NotFound | ErrorKind::UnsupportedFormat
    )
}

/// Checks a whole remote object against its catalog record: framing, `pack_hash`, spans, and every
/// envelope. `pack_hash` alone proves nothing about the envelopes if damage was once uploaded.
pub(super) fn check_object(dataset_id: DatasetId, meta: &DrainedPack, bytes: &[u8]) -> Result<()> {
    let (_rf, _hdr, _ftr, idx) = verify_remote_object_bytes(
        bytes,
        Some(dataset_id),
        Some(meta.pack_id),
        Some(&meta.pack_hash),
    )?;
    if idx.len() != meta.chunks.len() {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "remote pack index disagrees with the catalog",
        ));
    }
    for &(address, offset, length) in &meta.chunks {
        let listed = idx
            .get(&address)
            .is_some_and(|s| s.offset == offset && s.length == length);
        if !listed || verified_span(bytes, address, offset, length).is_none() {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "remote pack chunk does not match its address (INV-6)",
            ));
        }
    }
    Ok(())
}

/// The catalog record that a remote object describes, without its ETag.
fn record_of(dataset_id: DatasetId, pack_id: u64, bytes: &[u8]) -> Result<DrainedPack> {
    let (footer, _hdr, _ftr, idx) =
        verify_remote_object_bytes(bytes, Some(dataset_id), Some(pack_id), None)?;
    let meta = DrainedPack {
        pack_id,
        pack_len: footer.pack_len,
        pack_hash: footer.pack_hash,
        etag: String::new(),
        chunks: idx
            .into_iter()
            .map(|(address, span)| (address, span.offset, span.length))
            .collect(),
    };
    check_object(dataset_id, &meta, bytes)?;
    Ok(meta)
}

impl RemoteBridge {
    /// The remote tier as a source for [`LocalTier::evacuate_pack`] and
    /// [`LocalTier::salvage_pack`].
    #[must_use]
    pub const fn repair_source(&self, dataset_id: DatasetId) -> RemoteRepairSource<'_> {
        RemoteRepairSource {
            bridge: self,
            dataset_id,
        }
    }

    /// Repairs a damaged local pack, indexed or quarantined, from its own good chunks, other local
    /// packs, the read cache and the remote tier.
    ///
    /// # Errors
    ///
    /// As [`LocalTier::evacuate_pack`] and [`LocalTier::salvage_pack`].
    pub fn repair_local_pack<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
        live_now: &LiveNow<'_>,
        reserved: &ReservedBytes<'_>,
    ) -> Result<PackEvacuation> {
        let source = self.repair_source(dataset_id);
        if local
            .quarantined_packs()?
            .iter()
            .any(|q| q.pack_id == pack_id)
        {
            let meta = self.catalog.get_pack(pack_id)?;
            let spans = meta.as_ref().map(|m| m.chunks.as_slice());
            return local.salvage_pack(pack_id, spans, live, &source, live_now, reserved);
        }
        local.evacuate_pack(pack_id, live, &source, live_now, reserved)
    }

    /// Replaces a damaged, missing or rolled back remote object. Each live chunk is taken from
    /// wherever it verifies: the object itself, a local pack, the read cache or another remote
    /// pack. So a pack damaged in different chunks on both tiers is merged chunk by chunk.
    ///
    /// If some live chunk has no verified copy, the good chunks that are damaged in this object are
    /// still uploaded, but the object is kept. If nothing in it is live, it is left to GC.
    ///
    /// # Errors
    ///
    /// `NotFound` if the pack is not in the catalog; `Unavailable` if the remote tier is offline;
    /// `Corrupt` if the new object does not read back as uploaded; errors of `live_now`, of the
    /// store, and of a failed local tier (which provides the new pack id).
    pub fn repair_remote_pack<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
        live_now: &LiveNow<'_>,
    ) -> Result<RemoteRepair> {
        let meta = self
            .catalog
            .get_pack(pack_id)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "pack not present in remote catalog"))?;
        let mut out = RemoteRepair {
            pack_id,
            added: None,
            removed: Vec::new(),
            unrecoverable: Vec::new(),
            unstable: false,
        };
        let first = self.read_object(dataset_id, pack_id)?;
        let intact = matches!(&first, Ok(b) if check_object(dataset_id, &meta, b).is_ok());
        if intact {
            match self.verify_remote_pack(dataset_id, pack_id) {
                Ok(()) => return Ok(out),
                // The content is right but its metadata is not: replace the object all the same.
                Err(e) if is_remote_damage(e.kind()) => {}
                Err(e) => return Err(e),
            }
        } else {
            let second = self.read_object(dataset_id, pack_id)?;
            if !same_reading(&first, &second) {
                out.unstable = true;
                return Ok(out);
            }
        }
        let object = first.unwrap_or_default();

        let mut envelopes = BTreeMap::new();
        let mut damaged = BTreeSet::new();
        let mut any_live = false;
        for &(address, offset, length) in &meta.chunks {
            if !live.contains(&address) {
                continue;
            }
            any_live = true;
            if self.has_other_remote_copy(dataset_id, address, pack_id)? {
                continue;
            }
            if let Some(env) = verified_span(&object, address, offset, length) {
                envelopes.insert(address, env.to_vec());
                continue;
            }
            damaged.insert(address);
            // An error means that no local copy verifies, which is the same as none here.
            let copy = local.read_sealed(address, None, true).ok().flatten();
            match copy.or_else(|| self.cached_verified(address)) {
                Some(env) => {
                    envelopes.insert(address, env);
                }
                None => out.unrecoverable.push(address),
            }
        }
        if !any_live {
            return Ok(out);
        }
        if out.unrecoverable.is_empty() {
            if envelopes.is_empty() {
                out.removed.push(pack_id);
                return Ok(out);
            }
        } else {
            envelopes.retain(|address, _| damaged.contains(address));
        }
        out.added = self.upload_replacement(local, dataset_id, envelopes, live_now)?;
        if out.added.is_some() && out.unrecoverable.is_empty() {
            out.removed.push(pack_id);
        }
        Ok(out)
    }

    /// Rebuilds the catalog record of a committed pack from its remote object, which is read in full
    /// and verified down to every envelope.
    ///
    /// # Errors
    ///
    /// `Corrupt` if the object is damaged or missing, confirmed by a second read, and `Io` if the two
    /// reads differed, or if the object reads well but the store says that it is damaged or missing; `Unavailable` if the remote tier is offline; other store errors.
    pub fn rebuild_catalog_record(
        &self,
        dataset_id: DatasetId,
        pack_id: u64,
    ) -> Result<DrainedPack> {
        let first = self.read_object(dataset_id, pack_id)?;
        let head = self.observe(
            self.store
                .head_object(&remote_object_key(dataset_id, pack_id)),
        );
        let parsed = first
            .as_ref()
            .map_err(|e| Error::new(e.kind(), "remote object of the catalog record is missing"))
            .and_then(|bytes| record_of(dataset_id, pack_id, bytes));
        let readable = parsed.is_ok();
        match (parsed, head) {
            (_, Err(e)) if !is_remote_damage(e.kind()) => Err(e),
            (Ok(mut meta), Ok(head)) => {
                meta.etag = head.etag;
                self.health.record_success();
                Ok(meta)
            }
            _ => {
                let second = self.read_object(dataset_id, pack_id)?;
                Err(if readable {
                    Error::new(
                        ErrorKind::Io,
                        "a remote object that reads well has no metadata",
                    )
                } else if same_reading(&first, &second) {
                    Error::new(
                        ErrorKind::Corrupt,
                        "remote object cannot provide its catalog record",
                    )
                } else {
                    Error::new(ErrorKind::Io, "two reads of the remote object differ")
                })
            }
        }
    }

    /// Uploads the chunks of `live` that still verify in the damaged object of a pack that the catalog
    /// does not list, and that no other remote pack holds, as a new pack for the caller to commit. The
    /// object stays as it is: what it lacks may have been misread, or may exist only there.
    ///
    /// # Errors
    ///
    /// `Unavailable` if the remote tier is offline; `Corrupt` if the new object does not read back as
    /// uploaded; other store errors, and those of a failed local tier (which provides the pack id).
    pub fn save_unlisted_chunks<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
    ) -> Result<SavedChunks> {
        let first = self.read_object(dataset_id, pack_id)?;
        // One wrong read could hide a chunk.
        let second = self.read_object(dataset_id, pack_id)?;
        let mut out = SavedChunks {
            added: None,
            complete: same_reading(&first, &second),
        };
        let Ok(bytes) = first.or(second) else {
            return Ok(out);
        };
        let scan = salvage_scan(&bytes, None, live);
        out.complete &= scan.complete;
        let mut envelopes = BTreeMap::new();
        for (address, env) in scan.chunks {
            if !self.has_other_remote_copy(dataset_id, address, pack_id)? {
                envelopes.insert(address, env.to_vec());
            }
        }
        if !envelopes.is_empty() {
            out.added = Some(self.upload_copies(local, dataset_id, &envelopes, true)?);
        }
        Ok(out)
    }

    /// Full GET. The outer error is a failure that says nothing about the object.
    fn read_object(&self, dataset_id: DatasetId, pack_id: u64) -> Result<Result<Vec<u8>>> {
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; repair deferred",
            ));
        }
        let key = remote_object_key(dataset_id, pack_id);
        match self.observe(self.store.get_object(&key)) {
            Err(e) if !is_remote_damage(e.kind()) => Err(e),
            res => Ok(res),
        }
    }

    fn has_other_remote_copy(
        &self,
        dataset_id: DatasetId,
        address: ChunkAddress,
        pack_id: u64,
    ) -> Result<bool> {
        for loc in self.catalog.locate_all(address)? {
            if loc.pack_id == pack_id {
                continue;
            }
            match self.fetch_remote_at(dataset_id, address, loc) {
                Ok(_) => return Ok(true),
                Err(e) if is_remote_damage(e.kind()) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// Uploads verified envelopes as one new pack. `None` if no chunk is live any more.
    fn upload_replacement<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        mut envelopes: BTreeMap<ChunkAddress, Vec<u8>>,
        live_now: &LiveNow<'_>,
    ) -> Result<Option<DrainedPack>> {
        retain_live(&mut envelopes, live_now)?;
        while !envelopes.is_empty() {
            let pack = self.upload_copies(local, dataset_id, &envelopes, true)?;
            if !retain_live(&mut envelopes, live_now)? {
                return Ok(Some(pack));
            }
            // Uploaded with a chunk that died meanwhile. Nothing refers to this object yet.
            self.delete_packs(dataset_id, &[pack.pack_id])?;
        }
        Ok(None)
    }
}
