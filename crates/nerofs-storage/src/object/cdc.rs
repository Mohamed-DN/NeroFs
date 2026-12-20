// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Deterministic FastCDC content-defined chunking seeded from `K_d.cdc` (`WP-2.1c`, `ADR-0014`
//! D2/D5).
//!
//! Zero `unsafe`, pure, and independent of OS randomness or clocks. Encrypted domains pass their
//! epoch-invariant `K_d.cdc` subkey so chunk boundaries cannot be predicted without the domain key;
//! unencrypted datasets use a fixed public domain-separated seed.

use std::ops::Range;

use nerofs_core::crypto::{MAX_ENVELOPE_PAYLOAD, derive_gear_table, unkeyed_tag};

/// Public seed used by unencrypted datasets so chunking stays deterministic across restarts.
const UNENCRYPTED_CDC_DOMAIN: &[u8] = b"nerofs-fastcdc-unencrypted-v1";

/// Chunking policy stored in `Manifest::chunk_policy_id` and `NFCE` inner headers (`I-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ChunkPolicy {
    /// Default FastCDC: min 1 MiB, avg 4 MiB, max 16 MiB (`STORAGE_ENGINE_DESIGN.md` §4).
    DefaultFastCdc = 0,
    /// Small-file FastCDC: min 64 KiB, avg 256 KiB, max 1 MiB.
    SmallFileFastCdc = 1,
    /// Compact FastCDC for fast property/crash tests: min 4 KiB, avg 16 KiB, max 64 KiB.
    TestSmallFastCdc = 2,
    /// Fixed 64 KiB blocks.
    FixedBlock64K = 3,
    /// Single chunk covering the whole file (up to `MAX_ENVELOPE_PAYLOAD`).
    WholeFile = 4,
}

impl ChunkPolicy {
    /// Decodes a stored 16-bit chunk policy id.
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::DefaultFastCdc),
            1 => Some(Self::SmallFileFastCdc),
            2 => Some(Self::TestSmallFastCdc),
            3 => Some(Self::FixedBlock64K),
            4 => Some(Self::WholeFile),
            _ => None,
        }
    }

    /// Wire identifier for this policy.
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// `(min_bytes, avg_bytes, max_bytes)` for FastCDC policies; `None` for fixed/whole-file.
    #[must_use]
    pub const fn bounds(self) -> Option<(usize, usize, usize)> {
        match self {
            Self::DefaultFastCdc => Some((1 << 20, 4 << 20, 16 << 20)),
            Self::SmallFileFastCdc => Some((64 << 10, 256 << 10, 1 << 20)),
            Self::TestSmallFastCdc => Some((4 << 10, 16 << 10, 64 << 10)),
            Self::FixedBlock64K | Self::WholeFile => None,
        }
    }

    /// Maximum plaintext chunk size guaranteed by this policy.
    #[must_use]
    pub const fn max_chunk(self) -> usize {
        match self {
            Self::DefaultFastCdc => 16 << 20,
            Self::SmallFileFastCdc => 1 << 20,
            Self::TestSmallFastCdc => 64 << 10,
            Self::FixedBlock64K => 64 << 10,
            Self::WholeFile => MAX_ENVELOPE_PAYLOAD,
        }
    }
}

/// Normalized FastCDC chunker using a keyed BLAKE3-derived 256-entry gear table.
#[derive(Debug, Clone)]
pub struct FastCdc {
    policy: ChunkPolicy,
    gear: [u64; 256],
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    mask_s: u64,
    mask_l: u64,
}

impl FastCdc {
    /// Builds a chunker seeded from a 32-byte secret (`K_d.cdc` for encrypted domains).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32], policy: ChunkPolicy) -> Self {
        let gear = derive_gear_table(seed);
        let (min_size, avg_size, max_size) =
            policy
                .bounds()
                .unwrap_or((policy.max_chunk(), policy.max_chunk(), policy.max_chunk()));
        let bits = avg_size.trailing_zeros().max(1);
        // Normalized FastCDC (level 2): tighter mask before avg, looser mask after avg.
        let mask_s = mask_with_bits(bits.saturating_add(2).min(31));
        let mask_l = mask_with_bits(bits.saturating_sub(2).max(1));
        Self {
            policy,
            gear,
            min_size,
            avg_size,
            max_size,
            mask_s,
            mask_l,
        }
    }

    /// Builds a deterministic chunker for unencrypted datasets.
    #[must_use]
    pub fn unencrypted(policy: ChunkPolicy) -> Self {
        let seed = unkeyed_tag(UNENCRYPTED_CDC_DOMAIN).to_bytes();
        Self::from_seed(&seed, policy)
    }

    /// Policy configured for this chunker.
    #[must_use]
    pub const fn policy(&self) -> ChunkPolicy {
        self.policy
    }

    /// Computes the next chunk boundary in `data` (`0` iff `data` is empty).
    #[must_use]
    pub fn next_cut(&self, data: &[u8]) -> usize {
        if data.is_empty() {
            return 0;
        }
        match self.policy {
            ChunkPolicy::FixedBlock64K => data.len().min(64 << 10),
            ChunkPolicy::WholeFile => data.len().min(MAX_ENVELOPE_PAYLOAD),
            ChunkPolicy::DefaultFastCdc
            | ChunkPolicy::SmallFileFastCdc
            | ChunkPolicy::TestSmallFastCdc => self.fastcdc_cut(data),
        }
    }

    fn fastcdc_cut(&self, data: &[u8]) -> usize {
        let len = data.len();
        if len <= self.min_size {
            return len;
        }
        let max_len = len.min(self.max_size).min(MAX_ENVELOPE_PAYLOAD);
        let mid = self.avg_size.min(max_len);
        let mut fp = 0u64;
        if let Some(first_phase) = data.get(self.min_size..mid) {
            for (rel, &b) in first_phase.iter().enumerate() {
                fp = (fp << 1).wrapping_add(self.gear[usize::from(b)]);
                if fp & self.mask_s == 0 {
                    return self.min_size + rel + 1;
                }
            }
        }
        if let Some(second_phase) = data.get(mid..max_len) {
            for (rel, &b) in second_phase.iter().enumerate() {
                fp = (fp << 1).wrapping_add(self.gear[usize::from(b)]);
                if fp & self.mask_l == 0 {
                    return mid + rel + 1;
                }
            }
        }
        max_len
    }

    /// Splits `data` into contiguous non-overlapping chunk byte ranges.
    #[must_use]
    pub fn chunk_ranges(&self, data: &[u8]) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset < data.len() {
            let Some(rest) = data.get(offset..) else {
                break;
            };
            let cut = self.next_cut(rest);
            if cut == 0 {
                break;
            }
            let end = offset.saturating_add(cut).min(data.len());
            out.push(offset..end);
            offset = end;
        }
        out
    }
}

/// Builds a sparse-bit gear mask with `bits` least-significant bits set (`0x...FF`).
const fn mask_with_bits(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

#[cfg(test)]
mod tests {
    use nerofs_core::rand::{Rng, SeededRng};

    use super::{ChunkPolicy, FastCdc};

    fn random_buf(seed: u64, len: usize) -> Vec<u8> {
        let mut rng = SeededRng::new(seed);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf).unwrap();
        buf
    }

    #[test]
    fn fastcdc_empty_short_and_bounds() {
        let c = FastCdc::from_seed(&[0x42; 32], ChunkPolicy::TestSmallFastCdc);
        assert_eq!(c.next_cut(&[]), 0);
        assert!(c.chunk_ranges(&[]).is_empty());
        assert_eq!(c.next_cut(b"short"), 5);
        assert_eq!(c.chunk_ranges(b"short"), vec![0..5]);

        let data = random_buf(7, 256 * 1024);
        let ranges = c.chunk_ranges(&data);
        let mut cursor = 0usize;
        for (idx, r) in ranges.iter().enumerate() {
            assert_eq!(r.start, cursor);
            let len = r.len();
            assert!(len <= 64 << 10, "chunk too large: {len}");
            if idx + 1 < ranges.len() {
                assert!(len >= 4 << 10, "interior chunk too small: {len}");
            }
            cursor = r.end;
        }
        assert_eq!(cursor, data.len());
    }

    #[test]
    fn fastcdc_is_deterministic_and_seed_sensitive() {
        let data = random_buf(0xCAFE, 512 * 1024);
        let a1 = FastCdc::from_seed(&[0x01; 32], ChunkPolicy::TestSmallFastCdc).chunk_ranges(&data);
        let a2 = FastCdc::from_seed(&[0x01; 32], ChunkPolicy::TestSmallFastCdc).chunk_ranges(&data);
        let b = FastCdc::from_seed(&[0x02; 32], ChunkPolicy::TestSmallFastCdc).chunk_ranges(&data);
        assert_eq!(a1, a2);
        assert_ne!(a1, b, "distinct K_d.cdc seeds must shift chunk cuts");
    }

    #[test]
    fn fixed_and_whole_file_policies() {
        let data = random_buf(3, 150 * 1024);
        let fixed = FastCdc::unencrypted(ChunkPolicy::FixedBlock64K).chunk_ranges(&data);
        assert_eq!(fixed, vec![0..65536, 65536..131072, 131072..153600]);
        let whole = FastCdc::unencrypted(ChunkPolicy::WholeFile).chunk_ranges(&data);
        assert_eq!(whole, vec![0..153600]);
    }
}
