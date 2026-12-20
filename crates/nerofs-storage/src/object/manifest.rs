// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Chunk manifest format (`NFMF`, `WP-2.1c`, `ADR-0014` D4, `INV-3`, `I-01`).
//!
//! Every byte in `[0..file_size)` MUST be explicitly covered by either a [`ExtentKind::Hole`] or a
//! [`ExtentKind::Chunk`] extent (no gaps, no overlaps, zero-ambiguity `INV-3`). A keyless BLAKE3
//! Merkle commitment binds `(inode, generation, domain_id, file_size)` and every extent's
//! `(file_offset, plain_len, kind, address_or_zeros)` so scrub and snapshots verify structure
//! without any decryption key.

use nerofs_core::crypto::{ct_eq, unkeyed_tag};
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
/// Tag algorithm id: BLAKE3-keyed-256.
pub const TAG_ALG_BLAKE3_KEYED: u8 = 1;
/// Hard ceiling on extents per single-segment manifest (bounds decode allocations).
pub const MAX_MANIFEST_EXTENTS: usize = 1 << 20;

const KIND_HOLE: u8 = 0;
const KIND_CHUNK: u8 = 1;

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
    /// be `Hole` extents (auto-split) or lie fully inside `[start, end)`; callers rewrite any
    /// partially overlapped `Chunk` before calling this.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `new_chunks` do not exactly cover `[start, end)` or a
    /// non-hole chunk is partially overlapped.
    pub fn replace_range(&mut self, start: u64, end: u64, new_chunks: Vec<Extent>) -> Result<()> {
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

        let mut next: Vec<Extent> = Vec::with_capacity(self.extents.len() + new_chunks.len() + 2);
        let mut inserted = false;
        for ext in &self.extents {
            let ext_end = ext
                .end()
                .ok_or_else(|| corrupt("manifest extent end overflows u64"))?;
            if ext_end <= start {
                next.push(*ext);
                continue;
            }
            if ext.file_offset >= end {
                if !inserted {
                    next.extend_from_slice(&new_chunks);
                    inserted = true;
                }
                next.push(*ext);
                continue;
            }
            // Overlaps `[start, end)`.
            if ext.file_offset < start {
                match ext.kind {
                    ExtentKind::Hole => Self::push_hole_span(&mut next, ext.file_offset, start),
                    ExtentKind::Chunk { .. } => {
                        return Err(Error::new(
                            ErrorKind::InvalidArgument,
                            "replace_range partially overlaps an existing chunk (prefix)",
                        ));
                    }
                }
            }
            if !inserted {
                next.extend_from_slice(&new_chunks);
                inserted = true;
            }
            if ext_end > end {
                match ext.kind {
                    ExtentKind::Hole => Self::push_hole_span(&mut next, end, ext_end),
                    ExtentKind::Chunk { .. } => {
                        return Err(Error::new(
                            ErrorKind::InvalidArgument,
                            "replace_range partially overlaps an existing chunk (suffix)",
                        ));
                    }
                }
            }
        }
        if !inserted {
            if self.file_size < start {
                Self::push_hole_span(&mut next, self.file_size, start);
            }
            next.extend_from_slice(&new_chunks);
        }
        self.extents = Self::coalesce_holes(next);
        self.file_size = self.file_size.max(end);
        self.recompute_merkle();
        self.validate()
    }

    /// Truncates the manifest to `new_size`, extending with explicit holes when growing.
    /// When shrinking into the middle of a `Chunk`, callers must first rewrite the chunk via
    /// [`Self::replace_range`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if shrinking cuts inside an existing chunk.
    pub fn truncate(&mut self, new_size: u64) -> Result<()> {
        if new_size == self.file_size {
            return Ok(());
        }
        if new_size > self.file_size {
            let mut next = std::mem::take(&mut self.extents);
            Self::push_hole_span(&mut next, self.file_size, new_size);
            self.extents = Self::coalesce_holes(next);
            self.file_size = new_size;
            self.recompute_merkle();
            return self.validate();
        }
        let mut next = Vec::with_capacity(self.extents.len());
        for ext in &self.extents {
            if ext.file_offset >= new_size {
                break;
            }
            let ext_end = ext
                .end()
                .ok_or_else(|| corrupt("manifest extent end overflows u64"))?;
            if ext_end <= new_size {
                next.push(*ext);
            } else {
                match ext.kind {
                    ExtentKind::Hole => Self::push_hole_span(&mut next, ext.file_offset, new_size),
                    ExtentKind::Chunk { .. } => {
                        return Err(Error::new(
                            ErrorKind::InvalidArgument,
                            "truncate cuts inside a chunk extent; rewrite tail first",
                        ));
                    }
                }
            }
        }
        self.extents = Self::coalesce_holes(next);
        self.file_size = new_size;
        self.recompute_merkle();
        self.validate()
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
        for ext in &self.extents {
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
            match ext.kind {
                ExtentKind::Hole => out.push(ReadSpan::Hole { len: slice_len }),
                ExtentKind::Chunk {
                    address,
                    tag,
                    key_epoch,
                } => {
                    let chunk_offset = usize::try_from(cursor - ext.file_offset)
                        .map_err(|_| corrupt("chunk offset overflows usize"))?;
                    out.push(ReadSpan::Chunk {
                        address,
                        tag,
                        key_epoch,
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

    /// Encodes this manifest in canonical `NFMF` big-endian format.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let count_u32 = u32::try_from(self.extents.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(MANIFEST_HEADER_LEN + self.extents.len() * 81);
        out.extend_from_slice(&MANIFEST_MAGIC);
        out.extend_from_slice(&MANIFEST_VERSION.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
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
        if flags != 0 {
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
        if count > MAX_MANIFEST_EXTENTS {
            return Err(corrupt("manifest extent_count exceeds maximum"));
        }
        let merkle_root = take_arr::<32>(hdr, 52)?;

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
}
