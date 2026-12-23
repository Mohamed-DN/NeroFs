// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Repair of local packs (WP-2.5b §3, §4.1, §8).
//!
//! Repaired bytes always go to a new pack, which is synced, read back from the medium and compared
//! before the index refers to it. The old pack is never touched here: the caller removes it, and
//! only if [`PackEvacuation::source_removable`] says that each of its live chunks verified
//! elsewhere.
//!
//! The caller holds a [`GcHolds::pin_repair`](super::gc::GcHolds::pin_repair) guard from before the
//! first call until the result is committed. That covers the moment between the last liveness check
//! and the publication, which cannot share a lock with it (lock order, §8).

use std::collections::{BTreeMap, BTreeSet};

use nerofs_core::id::ChunkAddress;
use nerofs_core::{Error, ErrorKind, Result};

use super::pack::PackIndex;
use super::salvage::matches_address;
use super::tier::{ChunkSpan, LocalTier, PackBackend, ReadPath};

/// Returns those of the given addresses that are live right now. Called without any tier lock held,
/// last of all just before a repair is published, so a repair cannot bring back a chunk that was
/// collected or erased meanwhile.
pub type LiveNow<'a> = dyn Fn(&BTreeSet<ChunkAddress>) -> Result<BTreeSet<ChunkAddress>> + 'a;

/// Returns the local bytes that acknowledged writes still need: everything a write was acknowledged
/// for, or admitted for, that is not in the tier yet, such as staged edits and journal records not
/// applied yet, sized as the chunks and packs they will become.
///
/// Called without any tier lock held, after the repair pack is counted in [`LocalTier::used_bytes`].
/// So every admission is seen by one side: an earlier one is in this number, and a later one finds
/// the space taken, provided that admission checks `used_bytes` before it adds to the number.
pub type ReservedBytes<'a> = dyn Fn() -> Result<u64> + 'a;

/// Where a repair may get chunks that the local packs cannot provide.
pub trait RepairSource {
    /// Whether this source claims to have `address`, without checking the copy.
    ///
    /// # Errors
    ///
    /// Source errors.
    fn lists(&self, address: ChunkAddress) -> Result<bool>;

    /// Returns the envelope, or `None` if there is no copy that verifies.
    ///
    /// # Errors
    ///
    /// `Corrupt` and `NotFound` mean the same as `None`. Any other error means that the copy could
    /// not be judged, for example because the remote is offline.
    fn fetch(&self, address: ChunkAddress) -> Result<Option<Vec<u8>>>;
}

/// [`RepairSource`] of a dataset that has only its local packs.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRepairSource;

impl RepairSource for NoRepairSource {
    fn lists(&self, _address: ChunkAddress) -> Result<bool> {
        Ok(false)
    }

    fn fetch(&self, _address: ChunkAddress) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

/// New local pack written by a repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairedPack {
    /// Pack id.
    pub pack_id: u64,
    /// File length in bytes.
    pub byte_len: u64,
    /// The chunks it holds.
    pub chunks: Vec<ChunkAddress>,
    /// How the readback was done.
    pub readback: ReadPath,
}

/// Result of moving the live chunks out of a damaged pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackEvacuation {
    /// The damaged pack.
    pub source_pack_id: u64,
    /// The new pack, or `None` if every live chunk already had another verified local copy, or
    /// nothing could be written.
    pub repaired: Option<RepairedPack>,
    /// Live chunks without any verified copy.
    pub unrecoverable: Vec<ChunkAddress>,
    /// Live chunks that could not be judged because their other copy was out of reach.
    pub unavailable: Vec<ChunkAddress>,
    /// Live chunks for which two reads of the pack differed. Nothing was written then: suspect the
    /// memory, cable or controller rather than the stored bytes.
    pub unstable: Vec<ChunkAddress>,
    /// The search of the pack was cut short, so it may hold more live chunks.
    pub incomplete: bool,
}

impl PackEvacuation {
    pub(super) const fn new(source_pack_id: u64) -> Self {
        Self {
            source_pack_id,
            repaired: None,
            unrecoverable: Vec::new(),
            unavailable: Vec::new(),
            unstable: Vec::new(),
            incomplete: false,
        }
    }

    /// Whether each live chunk of the damaged pack was verified in another local pack. The answer
    /// is as old as the live set of the call: remove the pack while writers that could refer to it
    /// again are held off, as GC does. Remove it before evacuating the next pack, too: two damaged
    /// packs may each rely on the other's good copy.
    #[must_use]
    pub fn source_removable(&self) -> bool {
        self.unrecoverable.is_empty()
            && self.unavailable.is_empty()
            && self.unstable.is_empty()
            && !self.incomplete
    }
}

/// What a damaged pack itself still offers for one chunk.
pub(super) enum OwnCopy {
    Good(Vec<u8>),
    Bad,
    Unstable,
}

/// Drops the envelopes that are no longer live. Returns whether any was dropped.
pub(super) fn retain_live(
    envelopes: &mut BTreeMap<ChunkAddress, Vec<u8>>,
    live_now: &LiveNow<'_>,
) -> Result<bool> {
    let asked: BTreeSet<ChunkAddress> = envelopes.keys().copied().collect();
    let live = live_now(&asked)?;
    envelopes.retain(|address, _| live.contains(address));
    Ok(envelopes.len() != asked.len())
}

/// Whether two failed reads failed in the same way, so that the damage is in the stored bytes.
pub(super) fn same_reading(a: &Result<Vec<u8>>, b: &Result<Vec<u8>>) -> bool {
    match (a, b) {
        (Ok(a), Ok(b)) => a == b,
        (Err(a), Err(b)) => a.kind() == b.kind(),
        _ => false,
    }
}

impl<B: PackBackend> LocalTier<B> {
    /// Writes verified envelopes into a new pack and makes it the preferred copy of their chunks.
    ///
    /// Unlike [`Self::stage_chunk`] this never treats a chunk as already stored. The new pack must
    /// fit beside everything stored, the damaged pack included, and what `reserved` returns: a
    /// repair can wait, but an acknowledged write that finds no room fails the dataset. Returns
    /// `None` if no chunk is live any more; nothing is left behind then.
    ///
    /// # Errors
    ///
    /// `Corrupt` if an envelope does not match its address, or the new pack does not read back as
    /// written (it is removed again); `ReadOnly` if the tier failed; `NoSpace` if the pack does not
    /// fit in the tier or on the disk; errors of `live_now` and `reserved`; other backend errors (which trip the sticky latch).
    pub fn stage_repair(
        &self,
        mut envelopes: BTreeMap<ChunkAddress, Vec<u8>>,
        live_now: &LiveNow<'_>,
        reserved: &ReservedBytes<'_>,
    ) -> Result<Option<RepairedPack>> {
        if envelopes.iter().any(|(&a, env)| !matches_address(env, a)) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "repair candidate does not match its address (INV-6)",
            ));
        }
        retain_live(&mut envelopes, live_now)?;
        // Each further round has fewer chunks, so this ends.
        while !envelopes.is_empty() {
            let pack_id = self.reserve_pack_id()?;
            let (bytes, idx) = self.build_pack(pack_id, &envelopes)?;
            let byte_len = bytes.len() as u64;
            self.hold_space(byte_len)?;
            let res =
                self.publish_repair((pack_id, &bytes, idx), &mut envelopes, live_now, reserved);
            self.release_space(byte_len)?;
            if let Some(readback) = res? {
                return Ok(Some(RepairedPack {
                    pack_id,
                    byte_len,
                    chunks: envelopes.into_keys().collect(),
                    readback,
                }));
            }
        }
        Ok(None)
    }

    /// Writes, checks and indexes one repair pack whose space is already held. `None` if a chunk
    /// died meanwhile: the pack is gone again, and `envelopes` holds the rest.
    fn publish_repair(
        &self,
        (pack_id, bytes, idx): (u64, &[u8], PackIndex),
        envelopes: &mut BTreeMap<ChunkAddress, Vec<u8>>,
        live_now: &LiveNow<'_>,
        reserved: &ReservedBytes<'_>,
    ) -> Result<Option<ReadPath>> {
        // `reserved` before `used_bytes`: a write that is applied in between counts twice, not never.
        let wanted = reserved()?.saturating_add(self.used_bytes()?);
        if wanted > self.capacity_bytes() {
            return Err(Error::new(
                ErrorKind::NoSpace,
                "no room in the local tier for a repaired pack",
            ));
        }
        self.write_sealed(pack_id, bytes)?;
        let checked = self
            .read_back(pack_id, bytes)
            .and_then(|path| Ok((path, retain_live(envelopes, live_now)?)));
        match checked {
            Ok((path, false)) => {
                self.index_sealed(pack_id, bytes.len() as u64, idx)?;
                Ok(Some(path))
            }
            // Written for a chunk that died meanwhile: do not keep it on the medium.
            Ok((_, true)) => self.discard_unindexed(pack_id).map(|()| None),
            Err(e) => {
                self.discard_unindexed(pack_id)?;
                Err(e)
            }
        }
    }

    fn read_back(&self, pack_id: u64, written: &[u8]) -> Result<ReadPath> {
        let (got, path) = self
            .backend()
            .read_pack_range_uncached(pack_id, 0, written.len())?;
        if got != written || self.backend().pack_len(pack_id)? != written.len() as u64 {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "repaired pack does not read back as written",
            ));
        }
        Ok(path)
    }

    /// Copies the live chunks of an indexed pack that have no verified copy in another local pack
    /// into a new pack, taking from `source` those that are damaged in the pack itself.
    ///
    /// Safe to repeat: a second call finds the copies made by the first and writes nothing.
    ///
    /// # Errors
    ///
    /// `NotFound` if the pack is not indexed; otherwise as [`Self::stage_repair`].
    pub fn evacuate_pack(
        &self,
        pack_id: u64,
        live: &BTreeSet<ChunkAddress>,
        source: &dyn RepairSource,
        live_now: &LiveNow<'_>,
        reserved: &ReservedBytes<'_>,
    ) -> Result<PackEvacuation> {
        let pack = self.sealed_pack(pack_id)?.ok_or_else(|| {
            Error::new(ErrorKind::NotFound, "pack is not indexed in the local tier")
        })?;
        let spans: BTreeMap<ChunkAddress, ChunkSpan> = pack
            .spans
            .iter()
            .filter(|s| live.contains(&s.0))
            .map(|&s| (s.0, s))
            .collect();
        let members: BTreeSet<ChunkAddress> = spans.keys().copied().collect();
        let mut own = |address: ChunkAddress| match spans.get(&address) {
            Some(&span) => self.own_copy(pack_id, span),
            None => OwnCopy::Bad,
        };
        self.restage(
            PackEvacuation::new(pack_id),
            &members,
            &mut own,
            source,
            live_now,
            reserved,
        )
    }

    /// Reads one envelope from the medium; a failure is confirmed by a second read.
    fn own_copy(&self, pack_id: u64, (address, offset, length): ChunkSpan) -> OwnCopy {
        let read = || {
            let len = usize::try_from(length)
                .map_err(|_| Error::new(ErrorKind::Corrupt, "chunk length overflows usize"))?;
            self.backend()
                .read_pack_range_uncached(pack_id, offset, len)
                .map(|(env, _path)| env)
        };
        let first = read();
        let second = match first {
            Ok(env) if matches_address(&env, address) => return OwnCopy::Good(env),
            _ => read(),
        };
        if same_reading(&first, &second) {
            OwnCopy::Bad
        } else {
            OwnCopy::Unstable
        }
    }

    pub(super) fn restage(
        &self,
        mut out: PackEvacuation,
        members: &BTreeSet<ChunkAddress>,
        own: &mut dyn FnMut(ChunkAddress) -> OwnCopy,
        source: &dyn RepairSource,
        live_now: &LiveNow<'_>,
        reserved: &ReservedBytes<'_>,
    ) -> Result<PackEvacuation> {
        let mut envelopes = BTreeMap::new();
        for &address in members {
            if matches!(
                self.read_sealed(address, Some(out.source_pack_id), true),
                Ok(Some(_))
            ) {
                continue;
            }
            match own(address) {
                OwnCopy::Good(env) => {
                    envelopes.insert(address, env);
                    continue;
                }
                OwnCopy::Unstable => {
                    out.unstable.push(address);
                    continue;
                }
                OwnCopy::Bad => {}
            }
            match source.fetch(address) {
                Ok(Some(env)) if matches_address(&env, address) => {
                    envelopes.insert(address, env);
                }
                Ok(_) => out.unrecoverable.push(address),
                Err(e) if matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::NotFound) => {
                    out.unrecoverable.push(address);
                }
                Err(_) => out.unavailable.push(address),
            }
        }
        if out.unstable.is_empty() {
            out.repaired = self.stage_repair(envelopes, live_now, reserved)?;
        }
        Ok(out)
    }
}
