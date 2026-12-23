// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Chunk manifest format (`NFMF`, `WP-2.1c`, `ADR-0014` D4, `INV-3`, `I-01`).
//!
//! Every byte in `[0..file_size)` MUST be explicitly covered by either a [`ExtentKind::Hole`] or a
//! chunk-backed extent (no gaps, no overlaps, zero-ambiguity `INV-3`). A keyless BLAKE3
//! Merkle commitment binds `(inode, generation, domain_id, file_size)` and every extent's
//! `(file_offset, plain_len, kind, address_or_zeros)` so scrub and snapshots verify structure
//! without any decryption key.
//!
//! An [`ExtentKind::Slice`] refers to part of a chunk. It is written only when an edit touches part
//! of a chunk that cannot be read at carve time: the untouched bytes keep pointing at the chunk
//! instead of failing the dataset or being dropped (`PC-63`). A manifest holding one sets
//! [`FLAG_HAS_SLICES`], so a binary that predates slices refuses it (`UnsupportedFormat`).

use std::ops::Range;

use nerofs_core::crypto::{MAX_ENVELOPE_PAYLOAD, ct_eq, unkeyed_tag};
use nerofs_core::id::{ChunkAddress, DomainId, Generation, InodeId, KeyEpoch, KeyedTag};
use nerofs_core::{Error, ErrorKind, Result};

/// Magic bytes at the start of every encoded manifest.
pub const MANIFEST_MAGIC: [u8; 4] = *b"NFMF";
/// Current manifest wire version.
pub const MANIFEST_VERSION: u16 = 1;
/// Fixed header size in bytes:
/// `magic(4) + ver(2) + flags(2) + hash_alg(1) + tag_alg(1) + policy(2) + inode(8) + gen(4) + domain(16) + file_size(8) + count(4) + merkle_root(32)`.
pub const MANIFEST_HEADER_LEN: usize = 84;
/// Hash algorithm id: BLAKE3-256.
pub const HASH_ALG_BLAKE3: u8 = 1;
/// Most bytes that one extent takes in the encoded form.
pub const MAX_EXTENT_LEN: usize = 85;
/// Bytes of a hole of at most `u32::MAX` bytes in the encoded form.
pub const HOLE_EXTENT_LEN: usize = 13;
/// Tag algorithm id: BLAKE3-keyed-256.
pub const TAG_ALG_BLAKE3_KEYED: u8 = 1;
/// Header flag: at least one extent is an [`ExtentKind::Slice`]. Set if and only if that is true.
pub const FLAG_HAS_SLICES: u16 = 1 << 0;

const KIND_HOLE: u8 = 0;
const KIND_CHUNK: u8 = 1;
const KIND_SLICE: u8 = 2;

fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Corrupt, msg.into())
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, msg.into())
}

/// Discriminant and payload of a manifest extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentKind {
    /// Explicit sparse hole (`INV-3`): reads legitimately return zero bytes.
    Hole,
    /// Verified ciphertext-addressed chunk (`NFCE`).
    Chunk {
        /// `BLAKE3-256(envelope)`.
        address: ChunkAddress,
        /// `BLAKE3-keyed(K_d.tag, plaintext)` (verified end-to-end on read).
        tag: KeyedTag,
        /// Domain key epoch used to seal this chunk.
        key_epoch: KeyEpoch,
    },
    /// Part of a chunk: plaintext bytes `[chunk_offset, chunk_offset + plain_len)` of `address`.
    /// Reads verify the whole chunk first, exactly as for [`ExtentKind::Chunk`] (`INV-6`).
    Slice {
        /// `BLAKE3-256(envelope)` of the whole chunk.
        address: ChunkAddress,
        /// `BLAKE3-keyed(K_d.tag, plaintext)` of the whole chunk.
        tag: KeyedTag,
        /// Domain key epoch used to seal the chunk.
        key_epoch: KeyEpoch,
        /// Offset of this extent's first byte in the chunk's plaintext.
        chunk_offset: u32,
    },
}

/// The chunk behind a [`ExtentKind::Chunk`] or [`ExtentKind::Slice`] extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRef {
    /// Chunk address.
    pub address: ChunkAddress,
    /// Expected keyed tag of the whole chunk's plaintext.
    pub tag: KeyedTag,
    /// Expected key epoch.
    pub key_epoch: KeyEpoch,
    /// Offset of the extent's first byte in the chunk's plaintext (0 for a whole chunk).
    pub chunk_offset: u32,
}

/// One contiguous extent inside a [`Manifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// Byte offset in the logical file.
    pub file_offset: u64,
    /// Plaintext byte length (> 0).
    pub plain_len: u32,
    /// Hole or chunk descriptor.
    pub kind: ExtentKind,
}

impl Extent {
    /// Exclusive end byte offset in the logical file.
    #[must_use]
    pub const fn end(&self) -> Option<u64> {
        self.file_offset.checked_add(self.plain_len as u64)
    }

    /// The chunk this extent reads from, or `None` for a hole. Use this, not a match on
    /// [`ExtentKind::Chunk`], to enumerate live chunk addresses (`INV-7`).
    #[must_use]
    pub const fn chunk_ref(&self) -> Option<ChunkRef> {
        match self.kind {
            ExtentKind::Hole => None,
            ExtentKind::Chunk {
                address,
                tag,
                key_epoch,
            } => Some(ChunkRef {
                address,
                tag,
                key_epoch,
                chunk_offset: 0,
            }),
            ExtentKind::Slice {
                address,
                tag,
                key_epoch,
                chunk_offset,
            } => Some(ChunkRef {
                address,
                tag,
                key_epoch,
                chunk_offset,
            }),
        }
    }

    /// The part `[start, end)` (logical file offsets) of a chunk-backed extent, still referring to
    /// the same chunk.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for a hole or a range that is empty or outside the extent.
    pub fn slice(&self, start: u64, end: u64) -> Result<Self> {
        let invalid = || Error::new(ErrorKind::InvalidArgument, "invalid manifest extent slice");
        let c = self.chunk_ref().ok_or_else(invalid)?;
        if start < self.file_offset || end <= start || self.end().is_none_or(|e| end > e) {
            return Err(invalid());
        }
        let skip = u32::try_from(start - self.file_offset).map_err(|_| invalid())?;
        Ok(Self {
            file_offset: start,
            plain_len: u32::try_from(end - start).map_err(|_| invalid())?,
            kind: ExtentKind::Slice {
                address: c.address,
                tag: c.tag,
                key_epoch: c.key_epoch,
                chunk_offset: c.chunk_offset.checked_add(skip).ok_or_else(invalid)?,
            },
        })
    }
}

/// One step produced by [`Manifest::plan_read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadSpan {
    /// Explicit sparse hole: emit `len` zero bytes.
    Hole {
        /// Number of zero bytes.
        len: usize,
    },
    /// Chunk slice to fetch and verify end-to-end (`INV-6`).
    Chunk {
        /// Chunk address.
        address: ChunkAddress,
        /// Expected keyed plaintext tag.
        tag: KeyedTag,
        /// Expected key epoch.
        key_epoch: KeyEpoch,
        /// Offset within the chunk's plaintext.
        chunk_offset: usize,
        /// Bytes to copy from the verified plaintext.
        slice_len: usize,
    },
}

/// Complete single-segment chunk manifest for one file version (`NFMF`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Owning inode id.
    pub inode: InodeId,
    /// Inode generation number.
    pub generation: Generation,
    /// Erase domain id.
    pub domain_id: DomainId,
    /// `ChunkPolicy` wire id.
    pub chunk_policy_id: u16,
    /// Logical file size in bytes.
    pub file_size: u64,
    /// Strictly contiguous extents covering `[0..file_size)`.
    pub extents: Vec<Extent>,
    /// Keyless BLAKE3 commitment (`I-01`).
    pub merkle_root: [u8; 32],
}

impl Manifest {
    /// Creates an empty manifest (`file_size = 0`).
    #[must_use]
    pub fn empty(
        inode: InodeId,
        generation: Generation,
        domain_id: DomainId,
        chunk_policy_id: u16,
    ) -> Self {
        let mut m = Self {
            inode,
            generation,
            domain_id,
            chunk_policy_id,
            file_size: 0,
            extents: Vec::new(),
            merkle_root: [0u8; 32],
        };
        m.recompute_merkle();
        m
    }

    /// Computes the keyless BLAKE3 commitment over header identity and `(offset, len, kind, address)`
    /// (`ADR-0014` D4, `I-01`). Note: keyed plaintext `tag` is intentionally excluded so scrub and
    /// snapshot checks run without any domain key.
    #[must_use]
    pub fn compute_merkle(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64 + self.extents.len() * 45);
        buf.extend_from_slice(b"nerofs-manifest-merkle-v1");
        buf.extend_from_slice(&self.inode.to_be_bytes());
        buf.extend_from_slice(&self.generation.get().to_be_bytes());
        buf.extend_from_slice(&self.domain_id.to_bytes());
        buf.extend_from_slice(&self.file_size.to_be_bytes());
        for ext in &self.extents {
            buf.extend_from_slice(&ext.file_offset.to_be_bytes());
            buf.extend_from_slice(&ext.plain_len.to_be_bytes());
            match ext.kind {
                ExtentKind::Hole => {
                    buf.push(KIND_HOLE);
                    buf.extend_from_slice(&[0u8; 32]);
                }
                ExtentKind::Chunk { address, .. } => {
                    buf.push(KIND_CHUNK);
                    buf.extend_from_slice(address.as_bytes());
                }
                ExtentKind::Slice {
                    address,
                    chunk_offset,
                    ..
                } => {
                    buf.push(KIND_SLICE);
                    buf.extend_from_slice(address.as_bytes());
                    buf.extend_from_slice(&chunk_offset.to_be_bytes());
                }
            }
        }
        unkeyed_tag(&buf).to_bytes()
    }

    /// Recomputes and stores [`Self::merkle_root`].
    pub fn recompute_merkle(&mut self) {
        self.merkle_root = self.compute_merkle();
    }

    /// Verifies total extent coverage `[0..file_size)` and [`Self::merkle_root`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] on gaps, overlaps, zero-length extents, bad tail, or root mismatch.
    pub fn validate(&self) -> Result<()> {
        let mut cursor = 0u64;
        for ext in &self.extents {
            if ext.plain_len == 0 {
                return Err(corrupt("manifest extent has zero length"));
            }
            if ext.file_offset != cursor {
                return Err(corrupt(format!(
                    "manifest extent gap or overlap at offset {} (expected {cursor})",
                    ext.file_offset
                )));
            }
            if let ExtentKind::Slice { chunk_offset, .. } = ext.kind
                && u64::from(chunk_offset) + u64::from(ext.plain_len) > MAX_ENVELOPE_PAYLOAD as u64
            {
                return Err(corrupt(
                    "manifest slice extent exceeds the maximum chunk size",
                ));
            }
            cursor = ext
                .end()
                .ok_or_else(|| corrupt("manifest extent end overflows u64"))?;
        }
        if cursor != self.file_size {
            return Err(corrupt(format!(
                "manifest extents end at {cursor}, expected file_size {}",
                self.file_size
            )));
        }
        let expected = self.compute_merkle();
        if !ct_eq(&self.merkle_root, &expected) {
            return Err(corrupt("manifest merkle_root mismatch"));
        }
        Ok(())
    }

    /// Splits a contiguous hole into explicit <= `u32::MAX` extents and appends them to `out`.
    fn push_hole_span(out: &mut Vec<Extent>, mut start: u64, end: u64) {
        while start < end {
            let rem = end - start;
            let len = u32::try_from(rem.min(u64::from(u32::MAX))).unwrap_or(u32::MAX);
            out.push(Extent {
                file_offset: start,
                plain_len: len,
                kind: ExtentKind::Hole,
            });
            start = start.saturating_add(u64::from(len));
        }
    }

    /// Coalesces adjacent holes (keeping each <= `u32::MAX`).
    fn coalesce_holes(extents: Vec<Extent>) -> Vec<Extent> {
        let mut out: Vec<Extent> = Vec::with_capacity(extents.len());
        for ext in extents {
            if ext.kind == ExtentKind::Hole
                && let Some(prev) = out.last_mut()
                && prev.kind == ExtentKind::Hole
                && let Some(merged) = prev.plain_len.checked_add(ext.plain_len)
            {
                prev.plain_len = merged;
                continue;
            }
            out.push(ext);
        }
        out
    }

    /// Replaces logical range `[start, end)` with `new_chunks`, inserting explicit holes if
    /// `start > self.file_size`. Any pre-existing extents overlapping `[start, end)` MUST either
    /// be `Hole` extents (auto-split) or lie fully inside `[start, end)`; callers rewrite or
    /// [`Extent::slice`] any partially overlapped chunk before calling this.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `new_chunks` do not exactly cover `[start, end)` or a
    /// non-hole chunk is partially overlapped.
    pub fn replace_range(&mut self, start: u64, end: u64, new_chunks: Vec<Extent>) -> Result<()> {
        self.splice_range(start, end, new_chunks)?;
        self.finish()
    }

    /// Completes a series of [`Self::splice_range`] and [`Self::splice_truncate`]: sets the Merkle
    /// root and checks the extents.
    ///
    /// # Errors
    ///
    /// As [`Self::validate`].
    pub fn finish(&mut self) -> Result<()> {
        self.recompute_merkle();
        self.validate()
    }

    /// [`Self::replace_range`] without [`Self::finish`], which costs more than the edit itself.
    ///
    /// # Errors
    ///
    /// As [`Self::replace_range`].
    pub fn splice_range(&mut self, start: u64, end: u64, new_chunks: Vec<Extent>) -> Result<()> {
        if end < start {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "manifest replace_range end < start",
            ));
        }
        // Validate replacement coverage.
        let mut c = start;
        for e in &new_chunks {
            if e.plain_len == 0 || e.file_offset != c {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    "replacement chunks must contiguously cover [start, end)",
                ));
            }
            c = e.end().ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "replacement chunk overflows u64",
                )
            })?;
        }
        if c != end {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "replacement chunks do not reach end",
            ));
        }

        let old = self.indices(start, end);
        let mut next: Vec<Extent> = Vec::with_capacity(new_chunks.len() + 2);
        if old.start == self.extents.len() && self.file_size < start {
            Self::push_hole_span(&mut next, self.file_size, start);
        }
        let mut rest = None;
        for ext in self.extents.get(old.clone()).unwrap_or(&[]) {
            let ext_end = ext
                .end()
                .ok_or_else(|| corrupt("manifest extent end overflows u64"))?;
            if ext.chunk_ref().is_some() && (ext.file_offset < start || ext_end > end) {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    "replace_range partially overlaps an existing chunk",
                ));
            }
            if ext.file_offset < start {
                Self::push_hole_span(&mut next, ext.file_offset, start);
            }
            if ext_end > end {
                rest = Some(ext_end);
            }
        }
        next.extend(new_chunks);
        if let Some(ext_end) = rest {
            Self::push_hole_span(&mut next, end, ext_end);
        }
        self.put_extents(old, next);
        self.file_size = self.file_size.max(end);
        Ok(())
    }

    /// Where the extents are that share a byte with `[start, end)`, by binary search. Without one it
    /// is the empty range where such an extent would be.
    fn indices(&self, start: u64, end: u64) -> Range<usize> {
        let first = self
            .extents
            .partition_point(|e| e.end().is_some_and(|e| e <= start));
        let after = self.extents.partition_point(|e| e.file_offset < end);
        first..after.max(first)
    }

    /// The extents that share a byte with `[start, end)`. The cost does not depend on the length of
    /// the file.
    #[must_use]
    pub fn overlapping(&self, start: u64, end: u64) -> &[Extent] {
        self.extents.get(self.indices(start, end)).unwrap_or(&[])
    }

    /// Puts `new` in the place of the extents `at` and joins the holes that then touch.
    fn put_extents(&mut self, at: Range<usize>, new: Vec<Extent>) {
        let hole = |e: &&Extent| e.kind == ExtentKind::Hole;
        let before = self.extents.get(..at.start).unwrap_or(&[]);
        let start = at.start - before.iter().rev().take_while(hole).count();
        let after = self.extents.get(at.end..).unwrap_or(&[]);
        let end = at.end + after.iter().take_while(hole).count();
        let mut all = self.extents.get(start..at.start).unwrap_or(&[]).to_vec();
        all.extend(new);
        all.extend_from_slice(self.extents.get(at.end..end).unwrap_or(&[]));
        self.extents.splice(start..end, Self::coalesce_holes(all));
    }

    /// Truncates the manifest to `new_size`, extending with explicit holes when growing.
    /// When shrinking into the middle of a `Chunk`, callers must first rewrite the chunk via
    /// [`Self::replace_range`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if shrinking cuts inside an existing chunk.
    pub fn truncate(&mut self, new_size: u64) -> Result<()> {
        self.splice_truncate(new_size)?;
        self.finish()
    }

    /// [`Self::truncate`] without [`Self::finish`].
    ///
    /// # Errors
    ///
    /// As [`Self::truncate`].
    pub fn splice_truncate(&mut self, new_size: u64) -> Result<()> {
        if new_size == self.file_size {
            return Ok(());
        }
        let len = self.extents.len();
        if new_size > self.file_size {
            let mut next = Vec::new();
            Self::push_hole_span(&mut next, self.file_size, new_size);
            self.put_extents(len..len, next);
            self.file_size = new_size;
            return Ok(());
        }
        let keep = self.extents.partition_point(|e| e.file_offset < new_size);
        if let Some(last) = keep.checked_sub(1).and_then(|i| self.extents.get_mut(i)) {
            let end = last
                .end()
                .ok_or_else(|| corrupt("manifest extent end overflows u64"))?;
            if end > new_size {
                if last.kind != ExtentKind::Hole {
                    return Err(Error::new(
                        ErrorKind::InvalidArgument,
                        "truncate cuts inside a chunk extent; rewrite tail first",
                    ));
                }
                last.plain_len = u32::try_from(new_size - last.file_offset)
                    .map_err(|_| corrupt("manifest hole is too long"))?;
            }
        }
        self.extents.truncate(keep);
        self.file_size = new_size;
        Ok(())
    }

    /// Plans a read over `[off, min(off + len, file_size))`, failing closed on any missing or
    /// unverified coverage (`INV-3`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] if any byte in the range is not covered by an explicit extent.
    pub fn plan_read(&self, off: u64, len: usize) -> Result<Vec<ReadSpan>> {
        if len == 0 || off >= self.file_size {
            return Ok(Vec::new());
        }
        let end = off.saturating_add(len as u64).min(self.file_size);
        let mut cursor = off;
        let mut out = Vec::new();
        let first = self
            .extents
            .partition_point(|e| e.end().is_some_and(|end| end <= off));
        for ext in self.extents.iter().skip(first) {
            let ext_end = ext
                .end()
                .ok_or_else(|| corrupt("manifest extent end overflows u64"))?;
            if ext_end <= cursor {
                continue;
            }
            if ext.file_offset > cursor {
                return Err(corrupt(format!(
                    "manifest missing extent covering offset {cursor} (INV-3)"
                )));
            }
            let take_end = end.min(ext_end);
            let slice_len = usize::try_from(take_end - cursor)
                .map_err(|_| corrupt("read slice overflows usize"))?;
            match ext.chunk_ref() {
                None => out.push(ReadSpan::Hole { len: slice_len }),
                Some(c) => {
                    let chunk_offset = u64::from(c.chunk_offset)
                        .checked_add(cursor - ext.file_offset)
                        .and_then(|o| usize::try_from(o).ok())
                        .ok_or_else(|| corrupt("chunk offset overflows usize"))?;
                    out.push(ReadSpan::Chunk {
                        address: c.address,
                        tag: c.tag,
                        key_epoch: c.key_epoch,
                        chunk_offset,
                        slice_len,
                    });
                }
            }
            cursor = take_end;
            if cursor >= end {
                break;
            }
        }
        if cursor < end {
            return Err(corrupt(format!(
                "manifest ended at {cursor} before requested end {end} (INV-3)"
            )));
        }
        Ok(out)
    }

    fn flags(&self) -> u16 {
        let has_slices = self
            .extents
            .iter()
            .any(|e| matches!(e.kind, ExtentKind::Slice { .. }));
        if has_slices { FLAG_HAS_SLICES } else { 0 }
    }

    /// Encodes this manifest in canonical `NFMF` big-endian format.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let count_u32 = u32::try_from(self.extents.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(MANIFEST_HEADER_LEN + self.extents.len() * 81);
        out.extend_from_slice(&MANIFEST_MAGIC);
        out.extend_from_slice(&MANIFEST_VERSION.to_be_bytes());
        out.extend_from_slice(&self.flags().to_be_bytes());
        out.push(HASH_ALG_BLAKE3);
        out.push(TAG_ALG_BLAKE3_KEYED);
        out.extend_from_slice(&self.chunk_policy_id.to_be_bytes());
        out.extend_from_slice(&self.inode.to_be_bytes());
        out.extend_from_slice(&self.generation.get().to_be_bytes());
        out.extend_from_slice(&self.domain_id.to_bytes());
        out.extend_from_slice(&self.file_size.to_be_bytes());
        out.extend_from_slice(&count_u32.to_be_bytes());
        out.extend_from_slice(&self.merkle_root);
        for ext in &self.extents {
            out.extend_from_slice(&ext.file_offset.to_be_bytes());
            out.extend_from_slice(&ext.plain_len.to_be_bytes());
            match ext.kind {
                ExtentKind::Hole => out.push(KIND_HOLE),
                ExtentKind::Chunk {
                    address,
                    tag,
                    key_epoch,
                } => {
                    out.push(KIND_CHUNK);
                    out.extend_from_slice(address.as_bytes());
                    out.extend_from_slice(tag.as_bytes());
                    out.extend_from_slice(&key_epoch.to_be_bytes());
                }
                ExtentKind::Slice {
                    address,
                    tag,
                    key_epoch,
                    chunk_offset,
                } => {
                    out.push(KIND_SLICE);
                    out.extend_from_slice(address.as_bytes());
                    out.extend_from_slice(tag.as_bytes());
                    out.extend_from_slice(&key_epoch.to_be_bytes());
                    out.extend_from_slice(&chunk_offset.to_be_bytes());
                }
            }
        }
        out
    }

    /// Decodes and validates an `NFMF` manifest, refusing trailing bytes, unknown versions/algs,
    /// invalid coverage, and Merkle root mismatches.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for unknown version, flags, or hash/tag algorithm;
    /// [`ErrorKind::Corrupt`] for truncation, trailing bytes, invalid extents, or Merkle mismatch.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (hdr, mut rest) = bytes
            .split_at_checked(MANIFEST_HEADER_LEN)
            .ok_or_else(|| corrupt("manifest shorter than NFMF header"))?;
        if hdr.get(0..4) != Some(&MANIFEST_MAGIC[..]) {
            return Err(corrupt("manifest magic is not NFMF"));
        }
        let version = u16::from_be_bytes(take_arr(hdr, 4)?);
        if version != MANIFEST_VERSION {
            return Err(unsupported(format!(
                "unsupported manifest version {version}"
            )));
        }
        let flags = u16::from_be_bytes(take_arr(hdr, 6)?);
        if flags & !FLAG_HAS_SLICES != 0 {
            return Err(unsupported(format!(
                "unsupported manifest flags {flags:#x}"
            )));
        }
        let hash_alg = hdr.get(8).copied().unwrap_or(0);
        if hash_alg != HASH_ALG_BLAKE3 {
            return Err(unsupported(format!(
                "unsupported manifest hash_alg {hash_alg}"
            )));
        }
        let tag_alg = hdr.get(9).copied().unwrap_or(0);
        if tag_alg != TAG_ALG_BLAKE3_KEYED {
            return Err(unsupported(format!(
                "unsupported manifest tag_alg {tag_alg}"
            )));
        }
        let chunk_policy_id = u16::from_be_bytes(take_arr(hdr, 10)?);
        if chunk_policy_id > 4 {
            return Err(unsupported(format!(
                "unsupported manifest chunk_policy_id {chunk_policy_id}"
            )));
        }
        let inode_raw = u64::from_be_bytes(take_arr(hdr, 12)?);
        let inode =
            InodeId::new(inode_raw).ok_or_else(|| corrupt("manifest inode id cannot be 0"))?;
        let generation = Generation::new(u32::from_be_bytes(take_arr(hdr, 20)?));
        let domain_id = DomainId::from_bytes(take_arr(hdr, 24)?);
        let file_size = u64::from_be_bytes(take_arr(hdr, 40)?);
        let count = usize::try_from(u32::from_be_bytes(take_arr(hdr, 48)?))
            .map_err(|_| corrupt("manifest extent_count overflows usize"))?;
        let merkle_root = take_arr::<32>(hdr, 52)?;

        // The bytes at hand bound the allocation. There is no other limit: a manifest that was
        // written must open.
        let mut extents = Vec::with_capacity(count.min(rest.len() / 13));
        for _ in 0..count {
            let (base, next) = rest
                .split_at_checked(13)
                .ok_or_else(|| corrupt("manifest extent header truncated"))?;
            let file_offset = u64::from_be_bytes(take_arr(base, 0)?);
            let plain_len = u32::from_be_bytes(take_arr(base, 8)?);
            let kind_byte = base.get(12).copied().unwrap_or(255);
            let (kind, after) = match kind_byte {
                KIND_HOLE => (ExtentKind::Hole, next),
                KIND_CHUNK => {
                    let (extra, tail) = next
                        .split_at_checked(68)
                        .ok_or_else(|| corrupt("manifest chunk extent truncated"))?;
                    let address = ChunkAddress::from_bytes(take_arr(extra, 0)?);
                    let tag = KeyedTag::from_bytes(take_arr(extra, 32)?);
                    let key_epoch = KeyEpoch::from_be_bytes(take_arr(extra, 64)?);
                    (
                        ExtentKind::Chunk {
                            address,
                            tag,
                            key_epoch,
                        },
                        tail,
                    )
                }
                KIND_SLICE => {
                    let (extra, tail) = next
                        .split_at_checked(72)
                        .ok_or_else(|| corrupt("manifest slice extent truncated"))?;
                    (
                        ExtentKind::Slice {
                            address: ChunkAddress::from_bytes(take_arr(extra, 0)?),
                            tag: KeyedTag::from_bytes(take_arr(extra, 32)?),
                            key_epoch: KeyEpoch::from_be_bytes(take_arr(extra, 64)?),
                            chunk_offset: u32::from_be_bytes(take_arr(extra, 68)?),
                        },
                        tail,
                    )
                }
                _ => return Err(corrupt("unknown manifest extent kind")),
            };
            extents.push(Extent {
                file_offset,
                plain_len,
                kind,
            });
            rest = after;
        }
        if !rest.is_empty() {
            return Err(corrupt("manifest has trailing bytes"));
        }
        let m = Self {
            inode,
            generation,
            domain_id,
            chunk_policy_id,
            file_size,
            extents,
            merkle_root,
        };
        if m.flags() != flags {
            return Err(corrupt("manifest slice flag disagrees with its extents"));
        }
        m.validate()?;
        Ok(m)
    }
}

fn take_arr<const N: usize>(buf: &[u8], at: usize) -> Result<[u8; N]> {
    let end = at
        .checked_add(N)
        .ok_or_else(|| corrupt("manifest offset overflow"))?;
    buf.get(at..end)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("manifest field truncated"))
}

#[cfg(test)]
mod tests {
    use nerofs_core::rand::{Rng, SeededRng};

    use super::*;

    fn chunk_ext(off: u64, len: u32, fill: u8) -> Extent {
        Extent {
            file_offset: off,
            plain_len: len,
            kind: ExtentKind::Chunk {
                address: ChunkAddress::from_bytes([fill; 32]),
                tag: KeyedTag::from_bytes([fill ^ 0xFF; 32]),
                key_epoch: KeyEpoch::INITIAL,
            },
        }
    }

    #[test]
    fn manifest_holes_replace_truncate_round_trip_and_tamper() {
        let ino = InodeId::new(42).unwrap();
        let dom = DomainId::from_bytes([0x12; 16]);
        let mut m = Manifest::empty(ino, Generation::INITIAL, dom, 2);
        assert_eq!(m.file_size, 0);
        // Write at offset 100..120 -> explicit hole [0..100) + chunk [100..120).
        m.replace_range(100, 120, vec![chunk_ext(100, 20, 0x11)])
            .unwrap();
        assert_eq!(m.file_size, 120);
        assert_eq!(m.extents.len(), 2);
        assert_eq!(m.extents[0].kind, ExtentKind::Hole);

        // Extend with truncate -> appends hole [120..200).
        m.truncate(200).unwrap();
        assert_eq!(m.extents.len(), 3);
        let enc = m.encode();
        let dec = Manifest::decode(&enc).unwrap();
        assert_eq!(dec, m);

        let plan = dec.plan_read(90, 40).unwrap();
        assert_eq!(plan.len(), 3);
        assert!(matches!(plan[0], ReadSpan::Hole { len: 10 }));
        assert!(matches!(
            plan[1],
            ReadSpan::Chunk {
                chunk_offset: 0,
                slice_len: 20,
                ..
            }
        ));
        assert!(matches!(plan[2], ReadSpan::Hole { len: 10 }));

        // Flip any byte in merkle_root or extents -> Corrupt.
        let mut bad = enc.clone();
        bad[MANIFEST_HEADER_LEN - 1] ^= 0x01;
        assert_eq!(
            Manifest::decode(&bad).unwrap_err().kind(),
            ErrorKind::Corrupt
        );

        // Unknown version -> UnsupportedFormat.
        let mut bad_ver = enc;
        bad_ver[5] = 9;
        assert_eq!(
            Manifest::decode(&bad_ver).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );

        // Removing an extent from in-memory struct fails plan_read (INV-3).
        let mut broken = m;
        broken.extents.remove(0);
        assert_eq!(
            broken.plan_read(0, 50).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn slice_extents_round_trip_read_plan_and_refusals() {
        let ino = InodeId::new(43).unwrap();
        let mut m = Manifest::empty(ino, Generation::INITIAL, DomainId::from_bytes([1; 16]), 2);
        let whole = chunk_ext(0, 100, 0x22);
        m.replace_range(0, 100, vec![whole]).unwrap();
        assert_eq!(m.encode()[6..8], [0, 0]);

        // Overwrite [40, 60) without reading the chunk.
        let left = whole.slice(0, 40).unwrap();
        let right = whole.slice(60, 100).unwrap();
        m.replace_range(0, 100, vec![left, chunk_ext(40, 20, 0x33), right])
            .unwrap();
        let enc = m.encode();
        assert_eq!(enc.len(), MANIFEST_HEADER_LEN + 85 + 81 + 85);
        assert_eq!(enc[6..8], FLAG_HAS_SLICES.to_be_bytes());
        assert_eq!(Manifest::decode(&enc).unwrap(), m);

        // A read inside the right slice maps to the chunk's own offsets; so does a slice of it.
        assert!(matches!(
            m.plan_read(70, 5).unwrap()[..],
            [ReadSpan::Chunk {
                chunk_offset: 70,
                slice_len: 5,
                ..
            }]
        ));
        let again = right.slice(80, 90).unwrap().chunk_ref().unwrap();
        assert_eq!(again.chunk_offset, 80);
        assert_eq!(again.address, whole.chunk_ref().unwrap().address);
        for (start, end) in [(59, 70), (70, 70), (90, 101)] {
            assert_eq!(
                right.slice(start, end).unwrap_err().kind(),
                ErrorKind::InvalidArgument
            );
        }

        // The flag must agree with the extents, and the Merkle root covers `chunk_offset`.
        let mut no_flag = enc.clone();
        no_flag[7] = 0;
        let mut unknown_flag = enc.clone();
        unknown_flag[7] |= 0x02;
        let mut moved = enc;
        *moved.last_mut().unwrap() ^= 0x01;
        for (bytes, want) in [
            (no_flag, ErrorKind::Corrupt),
            (unknown_flag, ErrorKind::UnsupportedFormat),
            (moved, ErrorKind::Corrupt),
        ] {
            assert_eq!(Manifest::decode(&bytes).unwrap_err().kind(), want);
        }

        // Out-of-range slices are refused even with a consistent root.
        let mut far = m;
        if let ExtentKind::Slice { chunk_offset, .. } = &mut far.extents[2].kind {
            *chunk_offset = u32::MAX;
        }
        far.recompute_merkle();
        assert_eq!(
            Manifest::decode(&far.encode()).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
    }

    /// Edits against a list of what each byte of the file is: nothing, or byte `n` of a chunk.
    #[test]
    fn random_edits_agree_with_a_list_of_bytes() {
        let bytes_of = |m: &Manifest| -> Vec<Option<(ChunkAddress, u32)>> {
            let mut out = Vec::new();
            for e in &m.extents {
                assert_eq!(e.file_offset, out.len() as u64);
                let c = e.chunk_ref();
                out.extend((0..e.plain_len).map(|n| c.map(|c| (c.address, c.chunk_offset + n))));
            }
            out
        };
        for seed in 0..300 {
            let mut rng = SeededRng::new(seed);
            let mut next = |n: u64| {
                let mut b = [0; 8];
                rng.fill_bytes(&mut b).unwrap();
                u64::from_le_bytes(b) % n
            };
            let ino = InodeId::new(7).unwrap();
            let mut m = Manifest::empty(ino, Generation::INITIAL, DomainId::from_bytes([1; 16]), 2);
            let mut model = Vec::new();
            for step in 0..60u8 {
                let (start, len) = (next(150), next(40));
                let end = start + len;
                let before = m.clone();
                let cut = |at: u64| {
                    let over = before.overlapping(at, at + 1);
                    over.iter()
                        .any(|e| e.chunk_ref().is_some() && e.file_offset < at)
                };
                if next(4) == 0 {
                    let done = m.splice_truncate(start);
                    assert_eq!(done.is_err(), cut(start), "seed {seed} step {step}");
                    if done.is_ok() {
                        model.resize(start as usize, None);
                    }
                } else {
                    let new = match (len, next(3)) {
                        (0, _) => vec![],
                        (_, 0) => vec![Extent {
                            kind: ExtentKind::Hole,
                            ..chunk_ext(start, len as u32, 0)
                        }],
                        _ => vec![chunk_ext(start, len as u32, step)],
                    };
                    let done = m.splice_range(start, end, new.clone());
                    assert_eq!(
                        done.is_err(),
                        cut(start) || cut(end),
                        "seed {seed} step {step}"
                    );
                    if done.is_ok() {
                        model.resize(model.len().max(end as usize), None);
                        for (n, at) in (start..end).enumerate() {
                            let c = new[0].chunk_ref();
                            model[at as usize] = c.map(|c| (c.address, n as u32));
                        }
                    }
                }
                assert_eq!(bytes_of(&m), model, "seed {seed} step {step}");
                let holes = |w: &[Extent]| w.iter().all(|e| e.kind == ExtentKind::Hole);
                assert!(
                    !m.extents.windows(2).any(holes),
                    "holes stay apart: {seed} {step}"
                );
                m.finish().unwrap();
            }
        }
    }
}
