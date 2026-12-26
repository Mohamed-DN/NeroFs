// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Versioned local pack file format (`NFPK`, `WP-2.1c`, `ADR-0014` D3/D4).
//!
//! Layout (all integers big-endian):
//! - **Header (86 bytes):**
//!   `magic "NFPK"(4) | stamp(26) | dataset_id(16) | pack_id(8) | header_hash(32)`
//!   where `header_hash = BLAKE3(header[0..54])`.
//! - **Body:** concatenated raw `NFCE` chunk envelopes.
//! - **Index:** `entry_count(4)` followed by `entry_count` sorted 48-byte entries:
//!   `address(32) | offset(8) | length(4) | flags(4 = 0)`.
//!   Entries are strictly sorted by `address` (no duplicates), non-overlapping, `length > 0`, and
//!   contained inside `[PACK_HEADER_LEN, index_offset)`.
//! - **Footer (64 bytes at EOF):**
//!   `magic "NKPF"(4) | version(2 = 1) | flags(2 = 0) | pack_id(8) | index_offset(8) | index_len(4) | entry_count(4) | index_hash(32)`
//!   where `index_hash = BLAKE3(index_bytes || footer[0..32])`.

use std::collections::BTreeMap;

use nerofs_core::crypto::{chunk_address, ct_eq, unkeyed_tag};
use nerofs_core::format::{Access, FormatStamp, FormatSupport};
use nerofs_core::id::{ChunkAddress, DatasetId};
use nerofs_core::{Error, ErrorKind, Result};

/// Magic bytes at the start of every `NFPK` pack file.
pub const PACK_MAGIC: [u8; 4] = *b"NFPK";
/// Magic bytes at the start of the 64-byte `NFPK` pack footer.
pub const PACK_FOOTER_MAGIC: [u8; 4] = *b"NKPF";
/// Encoded pack header length in bytes.
pub const PACK_HEADER_LEN: usize = 86;
/// Encoded pack footer length in bytes.
pub const PACK_FOOTER_LEN: usize = 64;
/// Encoded length of one index entry (`address(32) + offset(8) + length(4) + flags(4)`).
pub const PACK_ENTRY_LEN: usize = 48;
/// Current footer version.
pub const PACK_FOOTER_VERSION: u16 = 1;
/// Hard ceiling on entries in a single pack index (bounds decode allocations).
pub const MAX_PACK_ENTRIES: usize = 1 << 20;

/// Format support advertised for `NFPK` pack headers (`INV-9`).
pub const PACK_FORMAT: FormatSupport = FormatSupport {
    min_version: 1,
    max_version: 1,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// Decoded `NFPK` pack header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackHeader {
    /// Format stamp (version + feature bits).
    pub stamp: FormatStamp,
    /// Dataset id this pack belongs to.
    pub dataset_id: DatasetId,
    /// Monotonic pack id within the local tier.
    pub pack_id: u64,
}

/// Decoded `NFPK` pack footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackFooter {
    /// Footer version (must equal [`PACK_FOOTER_VERSION`]).
    pub version: u16,
    /// Reserved flags (must be 0).
    pub flags: u16,
    /// Pack id (must match header).
    pub pack_id: u64,
    /// Byte offset where the index begins inside the pack file.
    pub index_offset: u64,
    /// Exact byte length of the encoded index section.
    pub index_len: u32,
    /// Number of entries in the index.
    pub entry_count: u32,
    /// `BLAKE3(index_bytes || footer[0..32])`.
    pub index_hash: [u8; 32],
}

/// Location of a single chunk envelope within a pack file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackSpan {
    /// Byte offset from start of the pack file.
    pub offset: u64,
    /// Length of the `NFCE` envelope in bytes.
    pub length: u32,
}

/// In-memory pack index mapping chunk addresses to byte spans inside one pack.
pub type PackIndex = BTreeMap<ChunkAddress, PackSpan>;

fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Corrupt, msg.into())
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, msg.into())
}

fn read_u16(b: &[u8], at: usize) -> Result<u16> {
    let arr: [u8; 2] = b
        .get(
            at..at
                .checked_add(2)
                .ok_or_else(|| corrupt("offset overflow"))?,
        )
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("pack field truncated"))?;
    Ok(u16::from_be_bytes(arr))
}

fn read_u32(b: &[u8], at: usize) -> Result<u32> {
    let arr: [u8; 4] = b
        .get(
            at..at
                .checked_add(4)
                .ok_or_else(|| corrupt("offset overflow"))?,
        )
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("pack field truncated"))?;
    Ok(u32::from_be_bytes(arr))
}

fn read_u64(b: &[u8], at: usize) -> Result<u64> {
    let arr: [u8; 8] = b
        .get(
            at..at
                .checked_add(8)
                .ok_or_else(|| corrupt("offset overflow"))?,
        )
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("pack field truncated"))?;
    Ok(u64::from_be_bytes(arr))
}

fn read_32(b: &[u8], at: usize) -> Result<[u8; 32]> {
    b.get(
        at..at
            .checked_add(32)
            .ok_or_else(|| corrupt("offset overflow"))?,
    )
    .and_then(|s| s.try_into().ok())
    .ok_or_else(|| corrupt("pack 32-byte field truncated"))
}

fn compute_index_hash(index_bytes: &[u8], footer_prefix: &[u8]) -> [u8; 32] {
    let mut combined = Vec::with_capacity(index_bytes.len() + footer_prefix.len());
    combined.extend_from_slice(index_bytes);
    combined.extend_from_slice(footer_prefix);
    unkeyed_tag(&combined).to_bytes()
}

/// Encodes an 86-byte `NFPK` header.
#[must_use]
pub fn encode_pack_header(dataset_id: DatasetId, pack_id: u64) -> [u8; PACK_HEADER_LEN] {
    let mut out = [0u8; PACK_HEADER_LEN];
    let stamp = FormatStamp::current(PACK_FORMAT).encode();
    out[0..4].copy_from_slice(&PACK_MAGIC);
    out[4..30].copy_from_slice(&stamp);
    out[30..46].copy_from_slice(&dataset_id.to_bytes());
    out[46..54].copy_from_slice(&pack_id.to_be_bytes());
    let digest = unkeyed_tag(&out[0..54]).to_bytes();
    out[54..86].copy_from_slice(&digest);
    out
}

/// Decodes and verifies an 86-byte `NFPK` header from the beginning of `bytes`.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for unknown version or `incompat`/`ro_compat` bits;
/// [`ErrorKind::Corrupt`] for short input, bad magic, or header hash mismatch.
pub fn parse_pack_header(bytes: &[u8]) -> Result<PackHeader> {
    let h = bytes
        .get(..PACK_HEADER_LEN)
        .ok_or_else(|| corrupt("pack shorter than NFPK header"))?;
    if h.get(0..4) != Some(&PACK_MAGIC[..]) {
        return Err(corrupt("pack magic is not NFPK"));
    }
    let body = h
        .get(0..54)
        .ok_or_else(|| corrupt("pack header body truncated"))?;
    let stored_hash = read_32(h, 54)?;
    let actual_hash = unkeyed_tag(body).to_bytes();
    if !ct_eq(&stored_hash, &actual_hash) {
        return Err(corrupt("pack header hash mismatch"));
    }
    let stamp = FormatStamp::decode(h.get(4..30).ok_or_else(|| corrupt("pack stamp missing"))?)?;
    if stamp.check(PACK_FORMAT)? == Access::ReadOnly {
        return Err(unsupported(
            "pack uses read-only-compatible features this binary does not understand",
        ));
    }
    let ds_bytes: [u8; 16] = h
        .get(30..46)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("pack dataset_id missing"))?;
    let pack_id = read_u64(h, 46)?;
    Ok(PackHeader {
        stamp,
        dataset_id: DatasetId::from_bytes(ds_bytes),
        pack_id,
    })
}

/// Decodes the 64-byte `NKPF` footer from the end of `bytes`.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for unknown footer version or flags; [`ErrorKind::Corrupt`]
/// for short input or bad magic.
pub fn parse_pack_footer(bytes: &[u8]) -> Result<PackFooter> {
    let start = bytes
        .len()
        .checked_sub(PACK_FOOTER_LEN)
        .ok_or_else(|| corrupt("pack shorter than NKPF footer"))?;
    let f = bytes
        .get(start..)
        .ok_or_else(|| corrupt("pack footer missing"))?;
    if f.get(0..4) != Some(&PACK_FOOTER_MAGIC[..]) {
        return Err(corrupt("pack footer magic is not NKPF"));
    }
    let version = read_u16(f, 4)?;
    if version != PACK_FOOTER_VERSION {
        return Err(unsupported(format!(
            "unsupported pack footer version {version}"
        )));
    }
    let flags = read_u16(f, 6)?;
    if flags != 0 {
        return Err(unsupported(format!(
            "unsupported pack footer flags {flags:#x}"
        )));
    }
    let pack_id = read_u64(f, 8)?;
    let index_offset = read_u64(f, 16)?;
    let index_len = read_u32(f, 24)?;
    let entry_count = read_u32(f, 28)?;
    let index_hash = read_32(f, 32)?;
    Ok(PackFooter {
        version,
        flags,
        pack_id,
        index_offset,
        index_len,
        entry_count,
        index_hash,
    })
}

/// Parses and validates a pack index section against `footer` and `file_len`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for hash mismatch, bad entry count, unsorted/duplicate addresses,
/// zero-length spans, out-of-bounds spans, or overlapping spans.
pub fn parse_pack_index(
    index_bytes: &[u8],
    footer_prefix: &[u8],
    footer: &PackFooter,
    file_len: u64,
) -> Result<PackIndex> {
    if footer_prefix.len() != 32 {
        return Err(corrupt("pack footer prefix must be 32 bytes"));
    }
    if footer.index_offset < PACK_HEADER_LEN as u64 {
        return Err(corrupt("pack index_offset overlaps NFPK header"));
    }
    let footer_start = file_len
        .checked_sub(PACK_FOOTER_LEN as u64)
        .ok_or_else(|| corrupt("pack file shorter than footer"))?;
    let expected_end = footer
        .index_offset
        .checked_add(u64::from(footer.index_len))
        .ok_or_else(|| corrupt("pack index end overflows u64"))?;
    if expected_end != footer_start {
        return Err(corrupt("pack index does not end at footer boundary"));
    }
    if usize::try_from(footer.index_len).ok() != Some(index_bytes.len()) {
        return Err(corrupt("pack index byte length mismatch"));
    }
    let actual_hash = compute_index_hash(index_bytes, footer_prefix);
    if !ct_eq(&footer.index_hash, &actual_hash) {
        return Err(corrupt("pack index/footer BLAKE3 hash mismatch"));
    }

    let count = usize::try_from(read_u32(index_bytes, 0)?)
        .map_err(|_| corrupt("pack entry_count overflows usize"))?;
    if count != usize::try_from(footer.entry_count).unwrap_or(usize::MAX) {
        return Err(corrupt("pack index entry_count disagrees with footer"));
    }
    if count > MAX_PACK_ENTRIES {
        return Err(corrupt("pack entry_count exceeds maximum"));
    }
    let expected_len = count
        .checked_mul(PACK_ENTRY_LEN)
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| corrupt("pack index size overflow"))?;
    if expected_len != index_bytes.len() {
        return Err(corrupt("pack index has unexpected length"));
    }

    let mut map = PackIndex::new();
    let mut prev_addr: Option<ChunkAddress> = None;
    let mut spans: Vec<(u64, u64)> = Vec::with_capacity(count);
    for i in 0..count {
        let base = 4 + i * PACK_ENTRY_LEN;
        let addr = ChunkAddress::from_bytes(read_32(index_bytes, base)?);
        let offset = read_u64(index_bytes, base + 32)?;
        let length = read_u32(index_bytes, base + 40)?;
        let flags = read_u32(index_bytes, base + 44)?;
        if flags != 0 {
            return Err(unsupported(format!(
                "unsupported pack index entry flags {flags:#x}"
            )));
        }
        if let Some(prev) = prev_addr
            && addr <= prev
        {
            return Err(corrupt("pack index addresses are not strictly sorted"));
        }
        prev_addr = Some(addr);
        if length == 0 {
            return Err(corrupt("pack index entry has zero length"));
        }
        if offset < PACK_HEADER_LEN as u64 {
            return Err(corrupt("pack index entry overlaps header"));
        }
        let end = offset
            .checked_add(u64::from(length))
            .ok_or_else(|| corrupt("pack index span overflows u64"))?;
        if end > footer.index_offset {
            return Err(corrupt("pack index entry extends past body end"));
        }
        spans.push((offset, end));
        map.insert(addr, PackSpan { offset, length });
    }
    // Check spans for overlaps regardless of address sort order.
    spans.sort_unstable();
    for pair in spans.windows(2) {
        if let [(_, end_a), (start_b, _)] = pair
            && *end_a > *start_b
        {
            return Err(corrupt("pack index entries overlap"));
        }
    }
    Ok(map)
}

/// Bytes read from the end of a pack to get the footer and, for most packs, the whole index with it.
const PACK_TAIL_LEN: u64 = 64 * 1024;

/// Validates the header, footer and index of a sealed `NFPK` pack file of `file_len` bytes, and gives
/// them back. `read(offset, len)` has to return exactly those bytes of the file; it is asked for the two
/// ends only. The envelopes are not looked at: each is verified against its address when it is read, and
/// scrub reads them all.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] or [`ErrorKind::Corrupt`]; those of `read`.
pub fn read_pack_index(
    file_len: u64,
    expected_dataset: Option<DatasetId>,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>>,
) -> Result<(PackHeader, PackFooter, PackIndex)> {
    let to_len = |n: u64| usize::try_from(n).map_err(|_| corrupt("pack range overflows usize"));
    let header = parse_pack_header(&read(0, to_len(file_len.min(PACK_HEADER_LEN as u64))?)?)?;
    if let Some(ds) = expected_dataset
        && header.dataset_id != ds
    {
        return Err(corrupt("pack dataset_id mismatch"));
    }
    let tail_start = file_len.saturating_sub(PACK_TAIL_LEN);
    let tail = read(tail_start, to_len(file_len - tail_start)?)?;
    let footer = parse_pack_footer(&tail)?;
    if footer.pack_id != header.pack_id {
        return Err(corrupt("pack footer pack_id disagrees with header"));
    }
    let footer_start = file_len
        .checked_sub(PACK_FOOTER_LEN as u64)
        .ok_or_else(|| corrupt("pack shorter than footer"))?;
    if footer.index_offset < PACK_HEADER_LEN as u64 || footer.index_offset > footer_start {
        return Err(corrupt("pack index_offset out of bounds"));
    }
    let index_len = footer_start - footer.index_offset;
    if index_len > (4 + MAX_PACK_ENTRIES * PACK_ENTRY_LEN) as u64 {
        return Err(corrupt("pack index is larger than the maximum"));
    }
    let (body, footer_bytes) = tail
        .split_at_checked(tail.len().saturating_sub(PACK_FOOTER_LEN))
        .ok_or_else(|| corrupt("pack footer missing"))?;
    let footer_prefix = footer_bytes
        .get(..32)
        .ok_or_else(|| corrupt("pack footer prefix missing"))?;
    let index = match footer.index_offset.checked_sub(tail_start) {
        Some(at) => {
            let index_bytes = body
                .get(to_len(at)?..)
                .ok_or_else(|| corrupt("pack index slice out of bounds"))?;
            parse_pack_index(index_bytes, footer_prefix, &footer, file_len)?
        }
        None => {
            let index_bytes = read(footer.index_offset, to_len(index_len)?)?;
            parse_pack_index(&index_bytes, footer_prefix, &footer, file_len)?
        }
    };
    Ok((header, footer, index))
}

/// As [`read_pack_index`], for a pack file in memory.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] or [`ErrorKind::Corrupt`].
pub fn verify_pack_bytes(
    bytes: &[u8],
    expected_dataset: Option<DatasetId>,
) -> Result<(PackHeader, PackFooter, PackIndex)> {
    read_pack_index(bytes.len() as u64, expected_dataset, |offset, len| {
        usize::try_from(offset)
            .ok()
            .and_then(|at| bytes.get(at..at.checked_add(len)?))
            .map(<[u8]>::to_vec)
            .ok_or_else(|| corrupt("pack range out of bounds"))
    })
}

/// Extracts a chunk envelope from `pack_bytes` using `index` and verifies `BLAKE3(env) == address`
/// (`INV-6`, fail closed).
///
/// # Errors
///
/// [`ErrorKind::NotFound`] if `address` is absent; [`ErrorKind::Corrupt`] if span is out of
/// bounds or the envelope digest does not match `address`.
pub fn read_verified_chunk(
    pack_bytes: &[u8],
    index: &PackIndex,
    address: ChunkAddress,
) -> Result<Vec<u8>> {
    let span = index
        .get(&address)
        .copied()
        .ok_or_else(|| Error::new(ErrorKind::NotFound, "chunk address not in pack index"))?;
    let start =
        usize::try_from(span.offset).map_err(|_| corrupt("pack span offset overflows usize"))?;
    let len =
        usize::try_from(span.length).map_err(|_| corrupt("pack span length overflows usize"))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| corrupt("pack span end overflows usize"))?;
    let env = pack_bytes
        .get(start..end)
        .ok_or_else(|| corrupt("pack span points past end of pack"))?;
    let got = chunk_address(env);
    if !ct_eq(got.as_bytes(), address.as_bytes()) {
        return Err(corrupt(
            "chunk envelope BLAKE3 digest does not match pack index address (INV-6)",
        ));
    }
    Ok(env.to_vec())
}

/// Builder that seals chunk envelopes into one versioned `NFPK` pack file.
#[derive(Debug)]
pub struct PackBuilder {
    dataset_id: DatasetId,
    pack_id: u64,
    body: Vec<u8>,
    index: PackIndex,
}

impl PackBuilder {
    /// Starts a new empty pack file.
    #[must_use]
    pub fn new(dataset_id: DatasetId, pack_id: u64) -> Self {
        Self {
            dataset_id,
            pack_id,
            body: encode_pack_header(dataset_id, pack_id).to_vec(),
            index: PackIndex::new(),
        }
    }

    /// Appends an `NFCE` envelope, deduplicating identical addresses within this pack.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for empty or > `u32::MAX` envelopes.
    pub fn push(&mut self, envelope: &[u8]) -> Result<ChunkAddress> {
        if envelope.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "cannot pack an empty chunk envelope",
            ));
        }
        let length = u32::try_from(envelope.len())
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "chunk envelope exceeds u32"))?;
        let address = chunk_address(envelope);
        if self.index.contains_key(&address) {
            return Ok(address);
        }
        let offset = self.body.len() as u64;
        self.body.extend_from_slice(envelope);
        self.index.insert(address, PackSpan { offset, length });
        Ok(address)
    }

    /// Number of unique chunks currently in the pack.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether the pack contains no chunks yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Estimated sealed byte size (header + body + index + footer).
    #[must_use]
    pub fn sealed_size(&self) -> usize {
        self.body.len() + 4 + self.index.len() * PACK_ENTRY_LEN + PACK_FOOTER_LEN
    }

    /// Dataset id of the pack being built.
    #[must_use]
    pub const fn dataset_id(&self) -> DatasetId {
        self.dataset_id
    }

    /// Pack id of the pack being built.
    #[must_use]
    pub const fn pack_id(&self) -> u64 {
        self.pack_id
    }

    /// Finalizes the pack into `(pack_bytes, index)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the index exceeds `u32::MAX` bytes or entries.
    pub fn finish(mut self) -> Result<(Vec<u8>, PackIndex)> {
        let count_u32 = u32::try_from(self.index.len())
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "too many pack entries"))?;
        let index_offset = self.body.len() as u64;
        let mut index_bytes = Vec::with_capacity(4 + self.index.len() * PACK_ENTRY_LEN);
        index_bytes.extend_from_slice(&count_u32.to_be_bytes());
        for (&addr, &span) in &self.index {
            index_bytes.extend_from_slice(addr.as_bytes());
            index_bytes.extend_from_slice(&span.offset.to_be_bytes());
            index_bytes.extend_from_slice(&span.length.to_be_bytes());
            index_bytes.extend_from_slice(&0u32.to_be_bytes());
        }
        let index_len = u32::try_from(index_bytes.len())
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "pack index exceeds u32"))?;
        let mut footer_prefix = [0u8; 32];
        footer_prefix[0..4].copy_from_slice(&PACK_FOOTER_MAGIC);
        footer_prefix[4..6].copy_from_slice(&PACK_FOOTER_VERSION.to_be_bytes());
        footer_prefix[6..8].copy_from_slice(&0u16.to_be_bytes());
        footer_prefix[8..16].copy_from_slice(&self.pack_id.to_be_bytes());
        footer_prefix[16..24].copy_from_slice(&index_offset.to_be_bytes());
        footer_prefix[24..28].copy_from_slice(&index_len.to_be_bytes());
        footer_prefix[28..32].copy_from_slice(&count_u32.to_be_bytes());
        let index_hash = compute_index_hash(&index_bytes, &footer_prefix);

        self.body.extend_from_slice(&index_bytes);
        self.body.extend_from_slice(&footer_prefix);
        self.body.extend_from_slice(&index_hash);
        Ok((self.body, self.index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DS: DatasetId = DatasetId::from_bytes([0xAB; 16]);

    #[test]
    fn pack_round_trip_and_tamper_every_byte() {
        let mut b = PackBuilder::new(DS, 7);
        let a1 = b.push(b"fake-envelope-alpha").unwrap();
        let a2 = b.push(b"fake-envelope-beta-longer").unwrap();
        // Duplicate address is ignored inside one pack.
        assert_eq!(b.push(b"fake-envelope-alpha").unwrap(), a1);
        assert_eq!(b.len(), 2);
        let (bytes, idx) = b.finish().unwrap();

        let (hdr, ftr, parsed_idx) = verify_pack_bytes(&bytes, Some(DS)).unwrap();
        assert_eq!(hdr.dataset_id, DS);
        assert_eq!(hdr.pack_id, 7);
        assert_eq!(ftr.entry_count, 2);
        assert_eq!(parsed_idx, idx);
        assert_eq!(
            read_verified_chunk(&bytes, &parsed_idx, a1).unwrap(),
            b"fake-envelope-alpha"
        );
        assert_eq!(
            read_verified_chunk(&bytes, &parsed_idx, a2).unwrap(),
            b"fake-envelope-beta-longer"
        );

        // Wrong dataset rejected.
        assert_eq!(
            verify_pack_bytes(&bytes, Some(DatasetId::from_bytes([0xCD; 16])))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        // Flip every byte: either verify_pack_bytes fails OR read_verified_chunk fails closed.
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 0x01;
            let ok_all = verify_pack_bytes(&bad, Some(DS)).and_then(|(_, _, pi)| {
                read_verified_chunk(&bad, &pi, a1)?;
                read_verified_chunk(&bad, &pi, a2)?;
                Ok(())
            });
            assert!(ok_all.is_err(), "bit flip at byte {i} was accepted");
        }
    }

    #[test]
    fn pack_refuses_unknown_versions() {
        let b = PackBuilder::new(DS, 1);
        let (bytes, _) = b.finish().unwrap();
        let mut bad_footer = bytes.clone();
        let fstart = bad_footer.len() - PACK_FOOTER_LEN;
        bad_footer[fstart + 5] = 9;
        assert_eq!(
            parse_pack_footer(&bad_footer).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
        assert_eq!(
            verify_pack_bytes(&bytes, Some(DS)).unwrap().1.entry_count,
            0
        );
    }

    /// Reads both ends only, also when the index does not fit into the first read of the tail, and says
    /// the same as a look at the whole file.
    #[test]
    fn the_index_is_read_without_the_chunks() {
        for (chunks, size) in [(1u32, 200_000usize), (3, 40), (2000, 100)] {
            let mut b = PackBuilder::new(DS, 7);
            for n in 0..chunks {
                let mut env = vec![0x5a; size];
                env[..4].copy_from_slice(&n.to_be_bytes());
                b.push(&env).unwrap();
            }
            let (bytes, idx) = b.finish().unwrap();
            let body =
                PACK_HEADER_LEN as u64..PACK_HEADER_LEN as u64 + u64::from(chunks) * size as u64;
            let index_len = bytes.len() as u64 - body.end;
            let mut read = 0u64;
            let (hdr, ftr, got) = read_pack_index(bytes.len() as u64, Some(DS), |at, len| {
                read += len as u64;
                let at = usize::try_from(at).unwrap();
                Ok(bytes[at..at + len].to_vec())
            })
            .unwrap();
            assert_eq!((hdr.pack_id, ftr.entry_count, &got), (7, chunks, &idx));
            let most = PACK_HEADER_LEN as u64 + PACK_TAIL_LEN + index_len;
            assert!(read <= most, "{read} bytes read of {}", bytes.len());

            // Damage anywhere behind the chunks is found, and so is a file that lost its end.
            for back in (1..=index_len).step_by(97) {
                let mut bad = bytes.clone();
                let at = bytes.len() - usize::try_from(back).unwrap();
                bad[at] ^= 0x01;
                assert!(
                    verify_pack_bytes(&bad, Some(DS)).is_err(),
                    "{back} from the end"
                );
                assert!(verify_pack_bytes(&bytes[..at], Some(DS)).is_err());
            }
        }
    }

    #[test]
    fn a_footer_that_claims_a_huge_index_is_refused_before_it_is_read() {
        let (bytes, _) = {
            let mut b = PackBuilder::new(DS, 7);
            b.push(b"x").unwrap();
            b.finish().unwrap()
        };
        // A sparse file of 1 TiB whose footer puts the index right behind the header.
        let mut footer = bytes[bytes.len() - PACK_FOOTER_LEN..].to_vec();
        footer[16..24].copy_from_slice(&(PACK_HEADER_LEN as u64).to_be_bytes());
        let err = read_pack_index(1 << 40, Some(DS), |at, len| {
            assert!(len <= PACK_TAIL_LEN as usize, "{len} bytes asked for");
            if at == 0 {
                return Ok(bytes[..len].to_vec());
            }
            let mut tail = vec![0; len - PACK_FOOTER_LEN];
            tail.extend_from_slice(&footer);
            Ok(tail)
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Corrupt);
    }
}
