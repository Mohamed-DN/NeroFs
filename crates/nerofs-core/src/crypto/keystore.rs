// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Binary codec for flat key-store records (`NFKS`, ADR-0014 D2/D7/D10, WP-2.1a).
//!
//! Each record encodes one dataset key (`K_ds`), one flat domain key (`K_d`), one permanent
//! erase tombstone `(domain_id, erase_lsn)`, or one retired wrapping epoch whose destruction the
//! key holder has not confirmed yet (WP-2.5d). The 64-byte [`KeyRecordHeader::aad_bytes`] binds
//! magic, version, record kind, dataset, domain, `wek_epoch`, and `key_epoch` as AAD when the
//! key holder wraps or unwraps key material.

use crate::error::{Error, ErrorKind, Result};
use crate::format::{Access, FormatStamp, FormatSupport};
use crate::id::{DatasetId, DomainId, KeyEpoch, Lsn, WekEpoch};

/// Magic bytes for key-store records (`NFKS` = NeroFS Key Store).
pub const KEY_RECORD_MAGIC: [u8; 4] = *b"NFKS";
/// Current key-store record version.
pub const KEY_RECORD_VERSION: u16 = 1;
/// Exact byte length of the AAD header passed to the key holder.
pub const KEY_RECORD_AAD_LEN: usize = 64;
/// Maximum wrapped-key blob length accepted by the decoder (64 KiB).
pub const MAX_WRAPPED_KEY_LEN: usize = 64 * 1024;

const STAMP_SUPPORT: FormatSupport = FormatSupport {
    min_version: KEY_RECORD_VERSION,
    max_version: KEY_RECORD_VERSION,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// Discriminant for [`KeyStoreRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyRecordKind {
    /// Wrapped dataset key `K_ds` (`domain_id` must be [`DomainId::ZERO`]).
    DatasetKey = 1,
    /// Wrapped erase-domain key `K_d` (flat under `WEK_n`).
    DomainKey = 2,
    /// Permanent tombstone recorded once a domain is erased (R2-01).
    Tombstone = 3,
    /// A wrapping epoch other than the current one whose destruction is not confirmed (WP-2.5d).
    ///
    /// `wek_epoch` names the epoch; `domain_id` is [`DomainId::ZERO`] and there is no wrapped key.
    /// A binary that does not know this kind refuses the key store instead of forgetting the epoch.
    RetiredWek = 4,
    /// A wrapping epoch that a roll was about to create, when the outcome of that roll is not known
    /// (WP-2.5d). Same layout as [`Self::RetiredWek`].
    ///
    /// In the real store the epoch is unused. In a copy of the store taken during the roll it is the
    /// epoch in use elsewhere, so it is never destroyed without an explicit decision.
    InterruptedWek = 5,
}

impl KeyRecordKind {
    /// Whether records of this kind name an erase domain (and so need a non-zero domain id).
    const fn names_domain(self) -> bool {
        matches!(self, Self::DomainKey | Self::Tombstone)
    }

    /// Whether records of this kind only name a wrapping epoch.
    const fn names_epoch_only(self) -> bool {
        matches!(self, Self::RetiredWek | Self::InterruptedWek)
    }

    /// Whether records of this kind carry wrapped key bytes.
    const fn carries_key(self) -> bool {
        matches!(self, Self::DatasetKey | Self::DomainKey)
    }
}

impl KeyRecordKind {
    fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::DatasetKey),
            2 => Ok(Self::DomainKey),
            3 => Ok(Self::Tombstone),
            4 => Ok(Self::RetiredWek),
            5 => Ok(Self::InterruptedWek),
            _ => Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unknown key-store record kind {raw}"),
            )),
        }
    }
}

/// Fixed metadata identifying a key-store record and supplying AAD for key wrapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRecordHeader {
    /// Record kind.
    pub kind: KeyRecordKind,
    /// Owning dataset id.
    pub dataset_id: DatasetId,
    /// Erase domain id ([`DomainId::ZERO`] for [`KeyRecordKind::DatasetKey`] and
    /// [`KeyRecordKind::RetiredWek`]).
    pub domain_id: DomainId,
    /// Wrapping-epoch key epoch (`WEK_n`).
    pub wek_epoch: WekEpoch,
    /// Domain key rotation epoch (`K_d` epoch; 0 for dataset keys / tombstones).
    pub key_epoch: KeyEpoch,
}

impl KeyRecordHeader {
    /// Encodes the deterministic 64-byte AAD prefix bound to the wrapped key ciphertext.
    #[must_use]
    pub fn aad_bytes(&self) -> [u8; KEY_RECORD_AAD_LEN] {
        let mut out = [0u8; KEY_RECORD_AAD_LEN];
        out[0..4].copy_from_slice(&KEY_RECORD_MAGIC);
        out[4..6].copy_from_slice(&KEY_RECORD_VERSION.to_be_bytes());
        out[6] = self.kind as u8;
        out[7] = 0; // reserved
        out[8..24].copy_from_slice(&self.dataset_id.to_bytes());
        out[24..40].copy_from_slice(&self.domain_id.to_bytes());
        out[40..48].copy_from_slice(&self.wek_epoch.to_be_bytes());
        out[48..52].copy_from_slice(&self.key_epoch.to_be_bytes());
        // Bytes 52..64 remain zero (reserved for future AAD extensions).
        out
    }
}

/// Decoded flat key-store record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStoreRecord {
    /// Version and feature stamp.
    pub stamp: FormatStamp,
    /// Identity and wrapping epoch header.
    pub header: KeyRecordHeader,
    /// Journal LSN at which the domain was erased (0 for live keys).
    pub erase_lsn: Lsn,
    /// Timestamp (ns since Unix epoch) when the tombstone was recorded (0 for live keys).
    pub erased_at_ns: u64,
    /// Opaque wrapped-key blob returned by the key holder (empty for tombstones).
    pub wrapped_key: Vec<u8>,
}

impl KeyStoreRecord {
    /// Constructs a live `DatasetKey` record at the current format stamp.
    #[must_use]
    pub fn dataset_key(dataset_id: DatasetId, wek_epoch: WekEpoch, wrapped_key: Vec<u8>) -> Self {
        Self {
            stamp: FormatStamp::current(STAMP_SUPPORT),
            header: KeyRecordHeader {
                kind: KeyRecordKind::DatasetKey,
                dataset_id,
                domain_id: DomainId::ZERO,
                wek_epoch,
                key_epoch: KeyEpoch::INITIAL,
            },
            erase_lsn: Lsn::ZERO,
            erased_at_ns: 0,
            wrapped_key,
        }
    }

    /// Constructs a live `DomainKey` record at the current format stamp.
    #[must_use]
    pub fn domain_key(
        dataset_id: DatasetId,
        domain_id: DomainId,
        wek_epoch: WekEpoch,
        key_epoch: KeyEpoch,
        wrapped_key: Vec<u8>,
    ) -> Self {
        Self {
            stamp: FormatStamp::current(STAMP_SUPPORT),
            header: KeyRecordHeader {
                kind: KeyRecordKind::DomainKey,
                dataset_id,
                domain_id,
                wek_epoch,
                key_epoch,
            },
            erase_lsn: Lsn::ZERO,
            erased_at_ns: 0,
            wrapped_key,
        }
    }

    /// Constructs a permanent erase `Tombstone` record at the current format stamp.
    #[must_use]
    pub fn tombstone(
        dataset_id: DatasetId,
        domain_id: DomainId,
        wek_epoch: WekEpoch,
        erase_lsn: Lsn,
        erased_at_ns: u64,
    ) -> Self {
        Self {
            stamp: FormatStamp::current(STAMP_SUPPORT),
            header: KeyRecordHeader {
                kind: KeyRecordKind::Tombstone,
                dataset_id,
                domain_id,
                wek_epoch,
                key_epoch: KeyEpoch::INITIAL,
            },
            erase_lsn,
            erased_at_ns,
            wrapped_key: Vec::new(),
        }
    }

    /// Constructs a `RetiredWek` record for a wrapping epoch that must still be destroyed.
    #[must_use]
    pub fn retired_wek(dataset_id: DatasetId, wek_epoch: WekEpoch) -> Self {
        Self::epoch_only(KeyRecordKind::RetiredWek, dataset_id, wek_epoch)
    }

    /// Constructs an `InterruptedWek` record for the epoch of a roll that is about to begin.
    #[must_use]
    pub fn interrupted_wek(dataset_id: DatasetId, wek_epoch: WekEpoch) -> Self {
        Self::epoch_only(KeyRecordKind::InterruptedWek, dataset_id, wek_epoch)
    }

    fn epoch_only(kind: KeyRecordKind, dataset_id: DatasetId, wek_epoch: WekEpoch) -> Self {
        Self {
            stamp: FormatStamp::current(STAMP_SUPPORT),
            header: KeyRecordHeader {
                kind,
                dataset_id,
                domain_id: DomainId::ZERO,
                wek_epoch,
                key_epoch: KeyEpoch::INITIAL,
            },
            erase_lsn: Lsn::ZERO,
            erased_at_ns: 0,
            wrapped_key: Vec::new(),
        }
    }

    /// The rule a record breaks, if any. Shared by the encoder and the decoder, so the two accept
    /// the same records.
    fn invariant_violation(&self) -> Option<&'static str> {
        let kind = self.header.kind;
        let zero_domain = self.header.domain_id == DomainId::ZERO;
        if self.header.wek_epoch.get() == 0 {
            return Some("key-store record names wrapping epoch 0, which does not exist");
        }
        if kind.names_domain() && zero_domain {
            return Some("DomainKey and Tombstone records must have a non-zero DomainId");
        }
        if !kind.names_domain() && !zero_domain {
            return Some("DatasetKey and epoch records must have DomainId::ZERO");
        }
        if !kind.carries_key() && !self.wrapped_key.is_empty() {
            return Some("Tombstone and epoch records must not carry wrapped key bytes");
        }
        if kind.names_epoch_only()
            && (self.erase_lsn != Lsn::ZERO
                || self.erased_at_ns != 0
                || self.header.key_epoch != KeyEpoch::INITIAL)
        {
            return Some("epoch record must have zero erase fields and key epoch");
        }
        None
    }
}

/// Encodes a [`KeyStoreRecord`] to bytes.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidArgument`] if wrapped key exceeds [`MAX_WRAPPED_KEY_LEN`] or
/// violates kind invariants (for example a non-empty key on a tombstone).
pub fn encode_key_record(rec: &KeyStoreRecord) -> Result<Vec<u8>> {
    if let Some(rule) = rec.invariant_violation() {
        return Err(Error::new(ErrorKind::InvalidArgument, rule));
    }
    if rec.wrapped_key.len() > MAX_WRAPPED_KEY_LEN {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "wrapped key exceeds maximum allowed size",
        ));
    }
    let wrapped_len = u32::try_from(rec.wrapped_key.len())
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, "wrapped key length overflow"))?;

    let total =
        4 + FormatStamp::ENCODED_LEN + 1 + 1 + 16 + 16 + 8 + 4 + 8 + 8 + 4 + rec.wrapped_key.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&KEY_RECORD_MAGIC);
    out.extend_from_slice(&rec.stamp.encode());
    out.push(rec.header.kind as u8);
    out.push(0); // reserved
    out.extend_from_slice(&rec.header.dataset_id.to_bytes());
    out.extend_from_slice(&rec.header.domain_id.to_bytes());
    out.extend_from_slice(&rec.header.wek_epoch.to_be_bytes());
    out.extend_from_slice(&rec.header.key_epoch.to_be_bytes());
    out.extend_from_slice(&rec.erase_lsn.get().to_be_bytes());
    out.extend_from_slice(&rec.erased_at_ns.to_be_bytes());
    out.extend_from_slice(&wrapped_len.to_be_bytes());
    out.extend_from_slice(&rec.wrapped_key);
    Ok(out)
}

/// Decodes and validates a [`KeyStoreRecord`] (refusing trailing bytes and unknown formats).
///
/// # Errors
///
/// Returns [`ErrorKind::Corrupt`] on truncation, bad magic, reserved bytes, or trailing data;
/// [`ErrorKind::UnsupportedFormat`] on unknown format stamp or record kind.
pub fn decode_key_record(bytes: &[u8]) -> Result<KeyStoreRecord> {
    const FIXED: usize = 4 + FormatStamp::ENCODED_LEN + 1 + 1 + 16 + 16 + 8 + 4 + 8 + 8 + 4;
    if bytes.len() < FIXED {
        return Err(Error::new(ErrorKind::Corrupt, "key-store record truncated"));
    }
    if bytes[0..4] != KEY_RECORD_MAGIC {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "key-store record magic mismatch",
        ));
    }
    let stamp = FormatStamp::decode(&bytes[4..4 + FormatStamp::ENCODED_LEN])?;
    // The store writes its records anew, without a feature that this build does not know.
    if stamp.check(STAMP_SUPPORT)? != Access::ReadWrite {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "a newer version of NeroFS has written this key-store record; upgrade NeroFS",
        ));
    }
    let mut pos = 4 + FormatStamp::ENCODED_LEN;
    let kind = KeyRecordKind::from_u8(bytes[pos])?;
    pos += 1;
    if bytes[pos] != 0 {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("non-zero key-store record reserved byte {}", bytes[pos]),
        ));
    }
    pos += 1;
    let mut ds = [0u8; 16];
    ds.copy_from_slice(&bytes[pos..pos + 16]);
    pos += 16;
    let mut dom = [0u8; 16];
    dom.copy_from_slice(&bytes[pos..pos + 16]);
    pos += 16;
    let wek_epoch = WekEpoch::from_be_bytes([
        bytes[pos],
        bytes[pos + 1],
        bytes[pos + 2],
        bytes[pos + 3],
        bytes[pos + 4],
        bytes[pos + 5],
        bytes[pos + 6],
        bytes[pos + 7],
    ]);
    pos += 8;
    let key_epoch =
        KeyEpoch::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
    pos += 4;
    let erase_lsn = Lsn::new(u64::from_be_bytes([
        bytes[pos],
        bytes[pos + 1],
        bytes[pos + 2],
        bytes[pos + 3],
        bytes[pos + 4],
        bytes[pos + 5],
        bytes[pos + 6],
        bytes[pos + 7],
    ]));
    pos += 8;
    let erased_at_ns = u64::from_be_bytes([
        bytes[pos],
        bytes[pos + 1],
        bytes[pos + 2],
        bytes[pos + 3],
        bytes[pos + 4],
        bytes[pos + 5],
        bytes[pos + 6],
        bytes[pos + 7],
    ]);
    pos += 8;
    let wrapped_len =
        u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
    pos += 4;
    let wrapped_usize = usize::try_from(wrapped_len)
        .map_err(|_| Error::new(ErrorKind::Corrupt, "wrapped_len overflow"))?;
    if wrapped_usize > MAX_WRAPPED_KEY_LEN {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "wrapped_len exceeds maximum allowed size",
        ));
    }
    if bytes.len() != pos + wrapped_usize {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "key-store record length mismatch or trailing bytes",
        ));
    }
    let dataset_id = DatasetId::from_bytes(ds);
    let domain_id = DomainId::from_bytes(dom);
    let rec = KeyStoreRecord {
        stamp,
        header: KeyRecordHeader {
            kind,
            dataset_id,
            domain_id,
            wek_epoch,
            key_epoch,
        },
        erase_lsn,
        erased_at_ns,
        wrapped_key: bytes[pos..].to_vec(),
    };
    match rec.invariant_violation() {
        Some(rule) => Err(Error::new(ErrorKind::Corrupt, rule)),
        None => Ok(rec),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_golden_aad() {
        let ds = DatasetId::from_bytes([0xaa; 16]);
        let dom = DomainId::from_bytes([0xbb; 16]);
        let rec = KeyStoreRecord::domain_key(
            ds,
            dom,
            WekEpoch::new(3),
            KeyEpoch::new(2),
            vec![1, 2, 3, 4],
        );
        let enc = encode_key_record(&rec).unwrap();
        assert_eq!(&enc[0..4], b"NFKS");
        assert_eq!(decode_key_record(&enc).unwrap(), rec);

        let aad = rec.header.aad_bytes();
        assert_eq!(aad.len(), 64);
        assert_eq!(&aad[0..4], b"NFKS");
        assert_eq!(&aad[4..6], &[0, 1]);
        assert_eq!(aad[6], 2);
        assert_eq!(&aad[8..24], &[0xaa; 16]);
        assert_eq!(&aad[24..40], &[0xbb; 16]);
        assert_eq!(&aad[40..48], &3u64.to_be_bytes());
        assert_eq!(&aad[48..52], &2u32.to_be_bytes());
    }

    #[test]
    fn rejects_trailing_bytes_bad_stamp_and_invariants() {
        let ds = DatasetId::from_bytes([1; 16]);
        let dom = DomainId::from_bytes([2; 16]);
        let rec = KeyStoreRecord::tombstone(ds, dom, WekEpoch::INITIAL, Lsn::new(42), 999);
        let mut enc = encode_key_record(&rec).unwrap();
        assert_eq!(decode_key_record(&enc).unwrap(), rec);

        enc.push(0);
        assert_eq!(
            decode_key_record(&enc).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        enc.pop();

        // Bump version in FormatStamp.
        enc[5] = 2;
        assert_eq!(
            decode_key_record(&enc).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );

        // DatasetKey with non-zero domain is rejected.
        let bad = KeyStoreRecord {
            header: KeyRecordHeader {
                kind: KeyRecordKind::DatasetKey,
                dataset_id: ds,
                domain_id: dom,
                wek_epoch: WekEpoch::INITIAL,
                key_epoch: KeyEpoch::INITIAL,
            },
            ..rec
        };
        assert_eq!(
            encode_key_record(&bad).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn epoch_records_round_trip_and_invariants() {
        let ds = DatasetId::from_bytes([1; 16]);
        let interrupted = KeyStoreRecord::interrupted_wek(ds, WekEpoch::new(7));
        let enc = encode_key_record(&interrupted).unwrap();
        assert_eq!(enc[4 + FormatStamp::ENCODED_LEN], 5);
        assert_eq!(decode_key_record(&enc).unwrap(), interrupted);
        let rec = KeyStoreRecord::retired_wek(ds, WekEpoch::new(7));
        let enc = encode_key_record(&rec).unwrap();
        // The kind byte follows the magic and the stamp.
        assert_eq!(enc[4 + FormatStamp::ENCODED_LEN], 4);
        assert_eq!(decode_key_record(&enc).unwrap(), rec);

        let mut with_domain = rec.clone();
        with_domain.header.domain_id = DomainId::from_bytes([2; 16]);
        let mut with_key = rec.clone();
        with_key.wrapped_key = vec![1];
        let mut with_lsn = rec.clone();
        with_lsn.erase_lsn = Lsn::new(1);
        let mut epoch_zero = rec.clone();
        epoch_zero.header.wek_epoch = WekEpoch::new(0);
        let mut with_time = rec;
        with_time.erased_at_ns = 1;
        for bad in [with_domain, with_key, with_lsn, epoch_zero, with_time] {
            assert_eq!(
                encode_key_record(&bad).unwrap_err().kind(),
                ErrorKind::InvalidArgument
            );
        }

        // The decoder applies the same rule: set the last byte of `erased_at_ns`, which sits just
        // before the 4-byte wrapped-key length.
        let mut tampered = enc.clone();
        let at = tampered.len() - 5;
        tampered[at] = 1;
        assert_eq!(
            decode_key_record(&tampered).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        let mut unknown = enc;
        unknown[4 + FormatStamp::ENCODED_LEN] = 6;
        assert_eq!(
            decode_key_record(&unknown).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
    }
}
