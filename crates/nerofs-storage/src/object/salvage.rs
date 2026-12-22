// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Salvage of a pack whose header, index or footer is unusable (WP-2.5b §4.1).
//!
//! Nothing the damaged pack says is believed. Offsets come from the remote catalog, or from walking
//! `NFCE` envelopes, and a chunk counts only if its BLAKE3 is in the caller's live set. An address
//! covers the whole envelope, header included, so this also proves its dataset and domain.

use std::collections::{BTreeMap, BTreeSet};

use nerofs_core::crypto::{ENVELOPE_MAGIC, HEADER_LEN, chunk_address, ct_eq, parse_header};
use nerofs_core::id::ChunkAddress;
use nerofs_core::{Error, ErrorKind, Result};

use super::repair::{LiveNow, OwnCopy, PackEvacuation, RepairSource, ReservedBytes};
use super::tier::{LocalTier, PackBackend};

/// Block size for reading around unreadable sectors.
const LOSSY_BLOCK: usize = 4096;
/// The walk hashes at most this many times the length of the pack.
const HASH_BUDGET_FACTOR: u64 = 4;

/// Whether `BLAKE3(envelope) == address`.
pub(super) fn matches_address(envelope: &[u8], address: ChunkAddress) -> bool {
    ct_eq(chunk_address(envelope).as_bytes(), address.as_bytes())
}

/// The envelope at `offset..offset + length`, if it is in bounds and matches `address`.
pub(super) fn verified_span(
    bytes: &[u8],
    address: ChunkAddress,
    offset: u64,
    length: u32,
) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    let env = bytes.get(start..end)?;
    matches_address(env, address).then_some(env)
}

/// Live chunks found by [`salvage_scan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalvageScan<'a> {
    /// Verified envelopes by address.
    pub chunks: BTreeMap<ChunkAddress, &'a [u8]>,
    /// `false` if the scan stopped at its hashing budget and may have missed a chunk.
    pub complete: bool,
}

/// Finds the live chunks in the bytes of a damaged pack.
///
/// `spans` are `(address, offset, length)` entries of the remote catalog, if it knows the pack.
/// They are tried first; the bytes are walked only if there are none, or if one of their live
/// chunks was not found. Never panics, and the work is bounded by the length of `bytes`, whatever
/// they contain.
#[must_use]
pub fn salvage_scan<'a>(
    bytes: &'a [u8],
    spans: Option<&[(ChunkAddress, u64, u32)]>,
    live: &BTreeSet<ChunkAddress>,
) -> SalvageScan<'a> {
    let mut out = SalvageScan {
        chunks: BTreeMap::new(),
        complete: true,
    };
    let mut budget = (bytes.len() as u64).saturating_mul(HASH_BUDGET_FACTOR);
    let mut need_walk = spans.is_none();
    for &(address, offset, length) in spans.unwrap_or_default() {
        if !live.contains(&address) || out.chunks.contains_key(&address) {
            continue;
        }
        // Past the end of a truncated pack there is nothing to hash, so it costs nothing.
        if offset.saturating_add(u64::from(length)) > bytes.len() as u64 {
            need_walk = true;
            continue;
        }
        let Some(left) = budget.checked_sub(u64::from(length)) else {
            out.complete = false;
            return out;
        };
        budget = left;
        match verified_span(bytes, address, offset, length) {
            Some(env) => {
                out.chunks.insert(address, env);
            }
            None => need_walk = true,
        }
    }
    if need_walk {
        walk_envelopes(bytes, live, budget, &mut out);
    }
    out
}

fn walk_envelopes<'a>(
    bytes: &'a [u8],
    live: &BTreeSet<ChunkAddress>,
    mut budget: u64,
    out: &mut SalvageScan<'a>,
) {
    let mut from = 0usize;
    while let Some(pos) = find_magic(bytes, from) {
        // Resume inside this envelope unless its length is proven or plausible.
        from = pos.saturating_add(ENVELOPE_MAGIC.len());
        let Some((env, end)) = framed_envelope(bytes, pos) else {
            continue;
        };
        let Some(left) = budget.checked_sub(env.len() as u64) else {
            out.complete = false;
            return;
        };
        budget = left;
        let address = chunk_address(env);
        if live.contains(&address) {
            out.chunks.insert(address, env);
            from = end;
        } else if end == bytes.len()
            || bytes
                .get(end..)
                .is_some_and(|rest| rest.starts_with(&ENVELOPE_MAGIC))
        {
            // A dead chunk or a damaged body. Its length leads to the next envelope, so what looks
            // like an envelope inside it is only its content.
            from = end;
        }
    }
}

fn find_magic(bytes: &[u8], from: usize) -> Option<usize> {
    let at = bytes
        .get(from..)?
        .windows(ENVELOPE_MAGIC.len())
        .position(|w| w == ENVELOPE_MAGIC)?;
    from.checked_add(at)
}

/// The envelope whose header starts at `pos`, sized by `stored_len`, and where it ends. `None` if
/// the header is not one a live chunk can have.
fn framed_envelope(bytes: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let len_end = pos.checked_add(HEADER_LEN)?;
    let raw = bytes.get(len_end.checked_sub(4)?..len_end)?;
    let stored = u32::from_be_bytes(raw.try_into().ok()?);
    let end = len_end.checked_add(usize::try_from(stored).ok()?)?;
    let env = bytes.get(pos..end)?;
    parse_header(env).ok()?;
    Some((env, end))
}

impl<B: PackBackend> LocalTier<B> {
    /// Copies the live chunks of a quarantined pack that have no verified copy in another local pack
    /// into a new pack, taking from `source` those the pack cannot provide.
    ///
    /// `spans` are the pack's chunks according to the remote catalog. Without them the contents of
    /// the pack are not known in full: a live chunk found in no local pack and not listed by
    /// `source` is then reported as unrecoverable, although it may sit in another quarantined pack.
    /// Salvage every quarantined pack first, then run this again before giving anything up.
    ///
    /// The quarantined pack is left as it is. It may be removed only if
    /// [`PackEvacuation::source_removable`] holds.
    ///
    /// # Errors
    ///
    /// `NotFound` if the pack is not quarantined; otherwise as [`Self::stage_repair`].
    pub fn salvage_pack(
        &self,
        pack_id: u64,
        spans: Option<&[(ChunkAddress, u64, u32)]>,
        live: &BTreeSet<ChunkAddress>,
        source: &dyn RepairSource,
        live_now: &LiveNow<'_>,
        reserved: &ReservedBytes<'_>,
    ) -> Result<PackEvacuation> {
        if !self
            .quarantined_packs()?
            .iter()
            .any(|q| q.pack_id == pack_id)
        {
            return Err(Error::new(
                ErrorKind::NotFound,
                "pack is not in local quarantine",
            ));
        }
        let bytes = self.read_damaged_pack(pack_id)?;
        let scan = salvage_scan(&bytes, spans, live);
        let mut members: BTreeSet<ChunkAddress> = scan.chunks.keys().copied().collect();
        if let Some(spans) = spans {
            members.extend(spans.iter().map(|s| s.0).filter(|a| live.contains(a)));
        } else {
            for &address in live {
                if !self.has_chunk(address) && !source.lists(address)? {
                    members.insert(address);
                }
            }
        }
        let mut out = PackEvacuation::new(pack_id);
        out.incomplete = !scan.complete;
        let mut own = |address: ChunkAddress| match scan.chunks.get(&address) {
            Some(env) => OwnCopy::Good(env.to_vec()),
            None => OwnCopy::Bad,
        };
        self.restage(out, &members, &mut own, source, live_now, reserved)
    }

    /// Reads a pack for salvage, with zeros in place of what the medium cannot return.
    fn read_damaged_pack(&self, pack_id: u64) -> Result<Vec<u8>> {
        let backend = self.backend();
        let len = match backend.pack_len(pack_id) {
            Ok(len) => usize::try_from(len)
                .map_err(|_| Error::new(ErrorKind::Corrupt, "pack length overflows usize"))?,
            // The file is gone, so there is nothing to find in it.
            Err(e) if e.kind() == ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        if let Ok((bytes, _path)) = backend.read_pack_range_uncached(pack_id, 0, len) {
            return Ok(bytes);
        }
        let mut out = vec![0u8; len];
        for (i, block) in out.chunks_mut(LOSSY_BLOCK).enumerate() {
            let offset = (i as u64).saturating_mul(LOSSY_BLOCK as u64);
            if let Ok((got, _path)) = backend.read_pack_range_uncached(pack_id, offset, block.len())
                && got.len() == block.len()
            {
                block.copy_from_slice(&got);
            }
        }
        Ok(out)
    }
}
