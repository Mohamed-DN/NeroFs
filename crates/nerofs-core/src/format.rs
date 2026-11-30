// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Format version stamps for every persisted structure (BACKLOG B-M1-09, ROADMAP A11, G4).
//!
//! A [`FormatStamp`] holds a version and three feature-bit sets, with the same meaning as the
//! ext4 superblock feature sets:
//!
//! | Set | Unknown bit set by a newer writer means |
//! |---|---|
//! | `compat` | safe to ignore; open read-write |
//! | `ro_compat` | readable, but writing could damage it; open read-only |
//! | `incompat` | cannot be read correctly; refuse |
//!
//! A version above the reader's maximum, or below its minimum, is refused. Refusals use
//! [`ErrorKind::UnsupportedFormat`] and name both versions, so an operator knows whether to
//! upgrade the binary or migrate the data.

use std::fmt;

use crate::error::{Error, ErrorKind, Result};

/// Version and feature sets of one persisted structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FormatStamp {
    /// Format version written by the producer.
    pub version: u16,
    /// Features an older reader may ignore.
    pub compat: u64,
    /// Features an older reader may read but must not write.
    pub ro_compat: u64,
    /// Features an older reader must not read.
    pub incompat: u64,
}

/// What a reader understands for one structure type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FormatSupport {
    /// Oldest version this binary still reads.
    pub min_version: u16,
    /// Newest version this binary reads and the version it writes.
    pub max_version: u16,
    /// `ro_compat` bits this binary understands.
    pub known_ro_compat: u64,
    /// `incompat` bits this binary understands.
    pub known_incompat: u64,
}

/// How a structure may be opened after its stamp was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    /// Fully understood.
    ReadWrite,
    /// Contains `ro_compat` features this binary does not know.
    ReadOnly,
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReadWrite => "read-write",
            Self::ReadOnly => "read-only",
        })
    }
}

impl FormatStamp {
    /// Encoded size in bytes.
    pub const ENCODED_LEN: usize = 26;

    /// A stamp for the newest version in `support` with no feature bits.
    #[must_use]
    pub const fn current(support: FormatSupport) -> Self {
        Self {
            version: support.max_version,
            compat: 0,
            ro_compat: 0,
            incompat: 0,
        }
    }

    /// Checks whether this binary may open a structure carrying this stamp.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for a version outside `support` or an unknown
    /// `incompat` bit.
    pub fn check(&self, support: FormatSupport) -> Result<Access> {
        if self.version > support.max_version {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!(
                    "format version {} is newer than this binary supports ({}); upgrade NeroFS",
                    self.version, support.max_version
                ),
            ));
        }
        if self.version < support.min_version {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!(
                    "format version {} is older than this binary supports ({}); migrate with an older release first",
                    self.version, support.min_version
                ),
            ));
        }
        let unknown_incompat = self.incompat & !support.known_incompat;
        if unknown_incompat != 0 {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unknown incompatible features {unknown_incompat:#018x}; upgrade NeroFS"),
            ));
        }
        if self.ro_compat & !support.known_ro_compat != 0 {
            return Ok(Access::ReadOnly);
        }
        Ok(Access::ReadWrite)
    }

    /// Big-endian encoding: version (2 bytes), compat, `ro_compat`, incompat (8 bytes each).
    #[must_use]
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        let (v, rest) = out.split_at_mut(2);
        v.copy_from_slice(&self.version.to_be_bytes());
        let (c, rest) = rest.split_at_mut(8);
        c.copy_from_slice(&self.compat.to_be_bytes());
        let (r, i) = rest.split_at_mut(8);
        r.copy_from_slice(&self.ro_compat.to_be_bytes());
        i.copy_from_slice(&self.incompat.to_be_bytes());
        out
    }

    /// Decodes [`Self::encode`] output. Trailing bytes are not allowed.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] when `bytes` is not exactly [`Self::ENCODED_LEN`] long.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let wrong_len = || {
            Error::new(
                ErrorKind::Corrupt,
                format!(
                    "format stamp is {} bytes, expected {}",
                    bytes.len(),
                    Self::ENCODED_LEN
                ),
            )
        };
        let (v, rest) = bytes.split_first_chunk::<2>().ok_or_else(wrong_len)?;
        let (c, rest) = rest.split_first_chunk::<8>().ok_or_else(wrong_len)?;
        let (r, rest) = rest.split_first_chunk::<8>().ok_or_else(wrong_len)?;
        let (i, rest) = rest.split_first_chunk::<8>().ok_or_else(wrong_len)?;
        if !rest.is_empty() {
            return Err(wrong_len());
        }
        Ok(Self {
            version: u16::from_be_bytes(*v),
            compat: u64::from_be_bytes(*c),
            ro_compat: u64::from_be_bytes(*r),
            incompat: u64::from_be_bytes(*i),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Access, FormatStamp, FormatSupport};
    use crate::error::ErrorKind;

    const SUPPORT: FormatSupport = FormatSupport {
        min_version: 2,
        max_version: 3,
        known_ro_compat: 0b01,
        known_incompat: 0b01,
    };

    fn stamp(version: u16, compat: u64, ro_compat: u64, incompat: u64) -> FormatStamp {
        FormatStamp {
            version,
            compat,
            ro_compat,
            incompat,
        }
    }

    #[test]
    fn known_versions_and_bits_open_read_write() {
        assert_eq!(stamp(2, 0, 0, 0).check(SUPPORT).unwrap(), Access::ReadWrite);
        assert_eq!(stamp(3, 0, 1, 1).check(SUPPORT).unwrap(), Access::ReadWrite);
        assert_eq!(FormatStamp::current(SUPPORT).version, 3);
    }

    #[test]
    fn unknown_compat_bits_are_ignored() {
        assert_eq!(
            stamp(3, u64::MAX, 0, 0).check(SUPPORT).unwrap(),
            Access::ReadWrite
        );
    }

    #[test]
    fn unknown_ro_compat_bits_force_read_only() {
        assert_eq!(
            stamp(3, 0, 0b10, 0).check(SUPPORT).unwrap(),
            Access::ReadOnly
        );
    }

    #[test]
    fn newer_version_is_refused() {
        let err = stamp(4, 0, 0, 0).check(SUPPORT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
        assert!(err.message().contains("newer"), "{err}");
        assert!(err.message().contains('4') && err.message().contains('3'));
    }

    #[test]
    fn older_version_is_refused() {
        let err = stamp(1, 0, 0, 0).check(SUPPORT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
        assert!(err.message().contains("older"), "{err}");
    }

    #[test]
    fn unknown_incompat_bits_are_refused() {
        let err = stamp(3, 0, 0, 0b11).check(SUPPORT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
        assert!(err.message().contains("0x0000000000000002"), "{err}");
    }

    #[test]
    fn encoding_layout_is_fixed() {
        let s = stamp(
            0x0102,
            0x1111_1111_1111_1111,
            0x2222_2222_2222_2222,
            0x3333_3333_3333_3333,
        );
        let mut golden = vec![0x01, 0x02];
        golden.extend([0x11; 8]);
        golden.extend([0x22; 8]);
        golden.extend([0x33; 8]);
        assert_eq!(s.encode().to_vec(), golden);
    }

    #[test]
    fn encoding_round_trips_and_rejects_wrong_lengths() {
        let s = stamp(0x0102, 3, 4, 5);
        let bytes = s.encode();
        assert_eq!(bytes.len(), FormatStamp::ENCODED_LEN);
        assert_eq!(&bytes[..2], &[1, 2]);
        assert_eq!(FormatStamp::decode(&bytes).unwrap(), s);
        for len in [0, 1, 25, 27] {
            let buf = vec![0u8; len];
            assert_eq!(
                FormatStamp::decode(&buf).unwrap_err().kind(),
                ErrorKind::Corrupt
            );
        }
    }
}
