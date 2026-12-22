// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Repair across tiers and draining around damage (WP-2.5b §3, §4.1, §5.5).
//!
//! The caller holds the `drain_lock`, [`RemoteBridge::lock_remote_ops`] and a
//! [`GcHolds::pin_repair`](super::gc::GcHolds::pin_repair) guard. A remote repair returns what must
//! be committed as one `RemoteGc` record. Only after that commit may the catalog be updated with
//! [`RemoteCatalog::apply_gc`](super::remote_tier::RemoteCatalog::apply_gc) and the old object be
//! deleted. A crash before the commit leaves an orphan object for reconciliation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use nerofs_core::id::{ChunkAddress, DatasetId};
use nerofs_core::{Error, ErrorKind, Result};

use super::pack::{read_verified_chunk, verify_pack_bytes};
use super::remote_object::{
    parse_remote_object_key, remote_dataset_prefix, remote_object_key, verify_remote_object_bytes,
};
use super::remote_tier::{DrainedPack, RemoteBridge};
use super::repair::{
    LiveNow, PackEvacuation, RepairSource, RepairedPack, retain_live, same_reading,
};
use super::salvage::verified_span;
use super::tier::{LocalTier, PackBackend};

/// How many fresh pack ids an upload tries when objects with those ids exist already.
const MAX_ID_ATTEMPTS: usize = 16;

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

/// Result of [`RemoteBridge::drain_live_packs`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrainOutcome {
    /// Verified remote packs to commit as `RemoteCommit`.
    pub drained: Vec<DrainedPack>,
    /// New local packs written because their source was damaged or its id was taken.
    pub restaged: Vec<RepairedPack>,
    /// Local packs whose live chunks were all verified in another local pack, so that they may be
    /// removed, under the same rule as [`PackEvacuation::source_removable`].
    pub retirable: Vec<u64>,
    /// Live chunks that are neither remote nor verified locally. Data that refers to them must
    /// never be acknowledged as remote-durable.
    pub blocked: Vec<ChunkAddress>,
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
    ) -> Result<PackEvacuation> {
        let source = self.repair_source(dataset_id);
        if local
            .quarantined_packs()?
            .iter()
            .any(|q| q.pack_id == pack_id)
        {
            let meta = self.catalog.get_pack(pack_id)?;
            let spans = meta.as_ref().map(|m| m.chunks.as_slice());
            return local.salvage_pack(pack_id, spans, live, &source, live_now);
        }
        local.evacuate_pack(pack_id, live, &source, live_now)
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
        let mut taken = 0usize;
        while !envelopes.is_empty() {
            let new_id = local.reserve_pack_id()?;
            let (bytes, _idx) = local.build_pack(new_id, &envelopes)?;
            let Some(pack) = self.upload_pack(dataset_id, new_id, &bytes, true)? else {
                taken += 1;
                if taken >= MAX_ID_ATTEMPTS {
                    return Err(ids_taken());
                }
                continue;
            };
            if !retain_live(&mut envelopes, live_now)? {
                return Ok(Some(pack));
            }
            // Uploaded with a chunk that died meanwhile. Nothing refers to this object yet.
            self.delete_packs(dataset_id, &[new_id])?;
        }
        Ok(None)
    }

    /// Drains the local packs that hold live chunks the remote does not have, and gets past damage
    /// where [`Self::drain_sealed_packs`] must stop: if each damaged chunk of a pack is dead or has
    /// another verified copy, the live chunks move to a new pack and that one is uploaded.
    ///
    /// `live` are the chunks of everything the drain will acknowledge: committed manifests,
    /// snapshots and open-unlinked files, taken after the checkpoint and before this call. Do not
    /// include chunks of carves still in flight.
    ///
    /// # Errors
    ///
    /// `Corrupt` if a live chunk has no verified copy at all, so nothing may be acknowledged; the
    /// packs already uploaded are found again by the next drain. Otherwise as
    /// [`Self::drain_live_packs_partial`].
    pub fn drain_live_packs<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        live: &BTreeSet<ChunkAddress>,
        live_now: &LiveNow<'_>,
    ) -> Result<DrainOutcome> {
        let out = self.drain_live_packs_partial(local, dataset_id, live, live_now)?;
        if out.blocked.is_empty() {
            return Ok(out);
        }
        Err(Error::new(
            ErrorKind::Corrupt,
            format!(
                "{} live chunks have no verified copy; the drain cannot be acknowledged (INV-5)",
                out.blocked.len()
            ),
        ))
    }

    /// Like [`Self::drain_live_packs`], but returns what could be drained together with the chunks
    /// that block the rest. The cursor `W` must not advance while `blocked` is not empty.
    ///
    /// # Errors
    ///
    /// `Unavailable` if the remote tier is offline, or if a live chunk is still waiting to be
    /// sealed; `AlreadyExists` if too many fresh pack ids are taken by foreign objects; errors of
    /// `live_now`, the local tier and the store.
    pub fn drain_live_packs_partial<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
        dataset_id: DatasetId,
        live: &BTreeSet<ChunkAddress>,
        live_now: &LiveNow<'_>,
    ) -> Result<DrainOutcome> {
        let mut out = DrainOutcome::default();
        let mut uploaded: BTreeSet<ChunkAddress> = BTreeSet::new();
        let mut blocked: BTreeSet<ChunkAddress> = BTreeSet::new();
        let mut taken = 0usize;
        let mut queue: VecDeque<u64> = local.pack_ids()?.into();
        while let Some(pack_id) = queue.pop_front() {
            let Some(pack) = local.sealed_pack(pack_id)? else {
                continue;
            };
            let mut needed = false;
            for &(address, _, _) in &pack.spans {
                if live.contains(&address)
                    && !uploaded.contains(&address)
                    && !self.catalog.contains_chunk(address)?
                {
                    needed = true;
                    break;
                }
            }
            if !needed {
                continue;
            }

            let restaged = match read_intact(local, dataset_id, pack_id) {
                Some((bytes, mut envelopes)) => {
                    if !self.catalog.contains_pack(pack_id)?
                        && let Some(rec) = self.upload_pack(dataset_id, pack_id, &bytes, false)?
                    {
                        uploaded.extend(rec.chunks.iter().map(|c| c.0));
                        out.drained.push(rec);
                        continue;
                    }
                    // The pack is good, but its id belongs to another remote object.
                    taken += 1;
                    if taken >= MAX_ID_ATTEMPTS {
                        return Err(ids_taken());
                    }
                    envelopes.retain(|address, _| live.contains(address));
                    out.retirable.push(pack_id);
                    local.stage_repair(envelopes, live_now)?
                }
                None => {
                    let source = self.repair_source(dataset_id);
                    let evac = local.evacuate_pack(pack_id, live, &source, live_now)?;
                    if !evac.unavailable.is_empty() {
                        return Err(Error::new(
                            ErrorKind::Unavailable,
                            "a damaged local chunk may have a remote copy that is out of reach",
                        ));
                    }
                    if evac.source_removable() {
                        out.retirable.push(pack_id);
                    }
                    blocked.extend(evac.unrecoverable);
                    blocked.extend(evac.unstable);
                    evac.repaired
                }
            };
            if let Some(repaired) = restaged {
                queue.push_back(repaired.pack_id);
                out.restaged.push(repaired);
            }
        }

        // INV-5: this also catches chunks lost with a quarantined or missing pack.
        for &address in live {
            if uploaded.contains(&address) || self.catalog.contains_chunk(address)? {
                continue;
            }
            if local.is_pending(address)? {
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    "a live chunk is not sealed yet; sync and drain again",
                ));
            }
            blocked.insert(address);
        }
        out.blocked = blocked.into_iter().collect();
        Ok(out)
    }

    /// Highest pack id among the objects stored for `dataset_id`, committed or not. Pass it to
    /// [`LocalTier::reserve_pack_ids_through`] at open, so that an id used by an orphan, or by an
    /// object whose deletion was deferred, is not taken again.
    ///
    /// # Errors
    ///
    /// `Unavailable` if offline; `Io` on backend failure.
    pub fn max_listed_pack_id(&self, dataset_id: DatasetId) -> Result<Option<u64>> {
        const PAGE: usize = 1024;
        if !self.health.allow_request() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "remote tier offline; cannot list pack ids",
            ));
        }
        let prefix = remote_dataset_prefix(dataset_id);
        let mut max: Option<u64> = None;
        let mut after: Option<String> = None;
        loop {
            let page = self.observe(self.store.list_objects(&prefix, after.as_deref(), PAGE))?;
            for meta in &page {
                max = max.max(parse_remote_object_key(dataset_id, &meta.key));
            }
            let last = page.last().map(|m| m.key.clone());
            if last.is_none() || last == after {
                break;
            }
            after = last;
        }
        self.health.record_success();
        Ok(max)
    }
}

fn ids_taken() -> Error {
    Error::new(
        ErrorKind::AlreadyExists,
        "too many fresh pack ids are taken by other remote objects; reconcile first",
    )
}

/// The bytes and envelopes of a local pack, or `None` unless its framing, id and every chunk
/// verify.
fn read_intact<B: PackBackend>(
    local: &LocalTier<B>,
    dataset_id: DatasetId,
    pack_id: u64,
) -> Option<(Vec<u8>, BTreeMap<ChunkAddress, Vec<u8>>)> {
    let bytes = local.read_raw_pack(pack_id).ok()?;
    let (hdr, _ftr, idx) = verify_pack_bytes(&bytes, Some(dataset_id)).ok()?;
    if hdr.pack_id != pack_id {
        return None;
    }
    let mut envelopes = BTreeMap::new();
    for &address in idx.keys() {
        envelopes.insert(address, read_verified_chunk(&bytes, &idx, address).ok()?);
    }
    Some((bytes, envelopes))
}
