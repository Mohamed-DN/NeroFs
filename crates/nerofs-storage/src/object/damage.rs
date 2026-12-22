// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The six `T-K1` damage kinds, shared by `SimObject` and `SimRemote` (WP-2.5b §10.1). Test only.

/// Block size of [`RawDamage::ZeroBlock`].
pub const DAMAGE_BLOCK: usize = 4096;

/// One silent change to a stored image. Parts that fall past the end of the image are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawDamage {
    /// XORs `mask` into one byte.
    BitFlip {
        /// Byte offset.
        offset: usize,
        /// Bits to flip.
        mask: u8,
    },
    /// Overwrites a run of bytes.
    ByteRun {
        /// Offset of the first byte.
        offset: usize,
        /// New bytes.
        bytes: Vec<u8>,
    },
    /// Zeroes [`DAMAGE_BLOCK`] bytes.
    ZeroBlock {
        /// Offset of the first byte.
        offset: usize,
    },
    /// Cuts the image.
    Truncate {
        /// New length.
        len: usize,
    },
    /// Overwrites the bytes at `offset` with another valid item, such as an envelope with a
    /// different address or from a different domain.
    SwapItem {
        /// Offset of the first byte.
        offset: usize,
        /// The other item.
        item: Vec<u8>,
    },
    /// Replaces the whole image by an earlier valid one (`TM-RP-02`).
    OlderVersion {
        /// The earlier image.
        image: Vec<u8>,
    },
}

impl RawDamage {
    /// Applies the damage and returns whether any byte or the length changed. A draw that changes
    /// nothing is not a corruption.
    pub fn apply(&self, image: &mut Vec<u8>) -> bool {
        let before = image.clone();
        match self {
            Self::BitFlip { offset, mask } => {
                if let Some(b) = image.get_mut(*offset) {
                    *b ^= mask;
                }
            }
            Self::ByteRun { offset, bytes }
            | Self::SwapItem {
                offset,
                item: bytes,
            } => {
                for (dst, src) in image.iter_mut().skip(*offset).zip(bytes) {
                    *dst = *src;
                }
            }
            Self::ZeroBlock { offset } => {
                for b in image.iter_mut().skip(*offset).take(DAMAGE_BLOCK) {
                    *b = 0;
                }
            }
            Self::Truncate { len } => image.truncate(*len),
            Self::OlderVersion { image: older } => image.clone_from(older),
        }
        *image != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_reports_whether_anything_changed() {
        let orig: Vec<u8> = (0..=255u8).collect();
        let changed = |d: RawDamage| {
            let mut img = orig.clone();
            let said = d.apply(&mut img);
            assert_eq!(said, img != orig, "{d:?}");
            said
        };
        assert!(changed(RawDamage::BitFlip { offset: 3, mask: 1 }));
        assert!(!changed(RawDamage::BitFlip { offset: 3, mask: 0 }));
        assert!(!changed(RawDamage::BitFlip {
            offset: 256,
            mask: 1
        }));
        assert!(changed(RawDamage::ByteRun {
            offset: 250,
            bytes: vec![0; 64],
        }));
        assert!(!changed(RawDamage::SwapItem {
            offset: 7,
            item: vec![7, 8, 9],
        }));
        assert!(changed(RawDamage::ZeroBlock { offset: 0 }));
        assert!(changed(RawDamage::Truncate { len: 0 }));
        assert!(!changed(RawDamage::Truncate { len: 256 }));
        assert!(changed(RawDamage::OlderVersion { image: vec![1] }));
    }
}
