// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Self-describing remote pack object format (`NFRO`, `WP-2.2a`, `I-04`, `INV-9`, `TM-RP-02`).
//!
//! Wire layout:
//! ```text
//! remote_object = pack_bytes[pack_len] || footer[104]
//! footer (BE)   = magic "NFRO"(4)
//!               | version(u16 = 1)
//!               | flags(u16 = 0)
//!               | dataset_id(16)
//!               | pack_id(u64)
//!               | pack_len(u64)
//!               | pack_hash(32 = BLAKE3(pack_bytes))
//!               | footer_hash(32 = BLAKE3(footer[0..72]))
//! ```
//!
//! Because `pack_bytes` is a full `NFPK` pack file with its own header, sorted index, and `NKPF`
//! footer, any remote object can be discovered, verified, and indexed without local metadata
//! (`I-04`). `pack_hash` is additionally stored inside local metadata (`O ‖ pack_id`) so any
//! backend rollback or substitution is detected immediately (`TM-RP-02`).

use nerofs_core::crypto::{ct_eq, unkeyed_tag};
use nerofs_core::id::DatasetId;
use nerofs_core::{Error, ErrorKind, Result};

use super::pack::{
    PACK_FOOTER_LEN, PACK_HEADER_LEN, PackFooter, PackHeader, PackIndex, verify_pack_bytes,
};

/// Magic bytes at the start of the 104-byte `NFRO` remote object footer.
pub const REMOTE_OBJECT_MAGIC: [u8; 4] = *b"NFRO";
/// Current `NFRO` format version.
pub const REMOTE_OBJECT_VERSION: u16 = 1;
/// Exact encoded length of the `NFRO` footer at EOF.
pub const REMOTE_FOOTER_LEN: usize = 104;
/// Minimum plausible inner `NFPK` length (`header + empty entry_count + footer`).
pub const MIN_INNER_PACK_LEN: u64 = (PACK_HEADER_LEN + 4 + PACK_FOOTER_LEN) as u64;

/// Parsed 104-byte `NFRO` self-describing remote object footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteObjectFooter {
    /// Format version (must equal [`REMOTE_OBJECT_VERSION`]).
    pub version: u16,
    /// Reserved feature flags (must be `0`).
    pub flags: u16,
    /// Owning dataset id (`TM-XT-02`).
    pub dataset_id: DatasetId,
    /// Monotonic pack id within the dataset.
    pub pack_id: u64,
    /// Exact byte length of the inner `NFPK` pack bytes preceding the footer.
    pub pack_len: u64,
    /// `BLAKE3-256(pack_bytes)` (`TM-RP-02`).
    pub pack_hash: [u8; 32],
    /// `BLAKE3-256(footer[0..72])`.
    pub footer_hash: [u8; 32],
}

fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Corrupt, msg.into())
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, msg.into())
}

fn read_u16(slice: &[u8], off: usize) -> Result<u16> {
    let b = slice
        .get(
            off..off
                .checked_add(2)
                .ok_or_else(|| corrupt("offset overflow"))?,
        )
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("remote object footer truncated"))?;
    Ok(u16::from_be_bytes(b))
}

fn read_u64(slice: &[u8], off: usize) -> Result<u64> {
    let b = slice
        .get(
            off..off
                .checked_add(8)
                .ok_or_else(|| corrupt("offset overflow"))?,
        )
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("remote object footer truncated"))?;
    Ok(u64::from_be_bytes(b))
}

fn read_arr<const N: usize>(slice: &[u8], off: usize) -> Result<[u8; N]> {
    slice
        .get(
            off..off
                .checked_add(N)
                .ok_or_else(|| corrupt("offset overflow"))?,
        )
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("remote object footer truncated"))
}

/// Deterministic remote object prefix scoped per dataset (`TM-XT-02`).
#[must_use]
pub fn remote_dataset_prefix(dataset_id: DatasetId) -> String {
    let mut ds_hex = String::with_capacity(32);
    for b in dataset_id.to_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut ds_hex, "{b:02x}");
    }
    format!("packs/{ds_hex}/")
}

/// Deterministic remote object key scoped per dataset (`TM-XT-02`).
#[must_use]
pub fn remote_object_key(dataset_id: DatasetId, pack_id: u64) -> String {
    format!("{}{pack_id:016x}.nfro", remote_dataset_prefix(dataset_id))
}

/// Parses `packs/<dataset_hex_32>/<16 lowercase hex>.nfro`, returning `pack_id` strictly for keys
/// owned by `dataset_id`.
#[must_use]
pub fn parse_remote_object_key(dataset_id: DatasetId, key: &str) -> Option<u64> {
    let prefix = remote_dataset_prefix(dataset_id);
    let rest = key.strip_prefix(&prefix)?;
    let hex = rest.strip_suffix(".nfro")?;
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

/// Wraps a verified `NFPK` pack file in a self-describing `NFRO` remote object.
///
/// Returns `(remote_object_bytes, pack_hash)`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] or [`ErrorKind::UnsupportedFormat`] if `pack_bytes` fails
/// [`verify_pack_bytes`] or disagrees with `dataset_id`/`pack_id`.
pub fn encode_remote_object(
    dataset_id: DatasetId,
    pack_id: u64,
    pack_bytes: &[u8],
) -> Result<(Vec<u8>, [u8; 32])> {
    let (nfro, pack_hash, _idx) = encode_remote_object_with_index(dataset_id, pack_id, pack_bytes)?;
    Ok((nfro, pack_hash))
}

/// Same as [`encode_remote_object`], also returning the verified [`PackIndex`] so callers avoid
/// verifying the inner `NFPK` pack twice.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] or [`ErrorKind::UnsupportedFormat`] if `pack_bytes` fails
/// [`verify_pack_bytes`] or disagrees with `dataset_id`/`pack_id`.
pub fn encode_remote_object_with_index(
    dataset_id: DatasetId,
    pack_id: u64,
    pack_bytes: &[u8],
) -> Result<(Vec<u8>, [u8; 32], PackIndex)> {
    let (hdr, _ftr, idx) = verify_pack_bytes(pack_bytes, Some(dataset_id))?;
    if hdr.pack_id != pack_id {
        return Err(corrupt(
            "inner NFPK pack_id disagrees with requested NFRO pack_id",
        ));
    }
    let pack_len = pack_bytes.len() as u64;
    let pack_hash = unkeyed_tag(pack_bytes).to_bytes();

    let mut footer = [0u8; REMOTE_FOOTER_LEN];
    footer[0..4].copy_from_slice(&REMOTE_OBJECT_MAGIC);
    footer[4..6].copy_from_slice(&REMOTE_OBJECT_VERSION.to_be_bytes());
    footer[6..8].copy_from_slice(&0u16.to_be_bytes());
    footer[8..24].copy_from_slice(&dataset_id.to_bytes());
    footer[24..32].copy_from_slice(&pack_id.to_be_bytes());
    footer[32..40].copy_from_slice(&pack_len.to_be_bytes());
    footer[40..72].copy_from_slice(&pack_hash);
    let footer_hash = unkeyed_tag(&footer[0..72]).to_bytes();
    footer[72..104].copy_from_slice(&footer_hash);

    let mut out = Vec::with_capacity(pack_bytes.len().saturating_add(REMOTE_FOOTER_LEN));
    out.extend_from_slice(pack_bytes);
    out.extend_from_slice(&footer);
    Ok((out, pack_hash, idx))
}

/// Decodes and verifies a 104-byte `NFRO` footer from the end of `bytes`.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for short input, bad magic, `footer_hash` mismatch, or implausible
/// `pack_len`; [`ErrorKind::UnsupportedFormat`] for unknown version or non-zero flags.
pub fn parse_remote_footer(bytes: &[u8]) -> Result<RemoteObjectFooter> {
    let start = bytes
        .len()
        .checked_sub(REMOTE_FOOTER_LEN)
        .ok_or_else(|| corrupt("remote object shorter than NFRO footer"))?;
    let f = bytes
        .get(start..)
        .ok_or_else(|| corrupt("remote object footer slice missing"))?;
    if f.get(0..4) != Some(&REMOTE_OBJECT_MAGIC[..]) {
        return Err(corrupt("remote object footer magic is not NFRO"));
    }
    let body = f
        .get(0..72)
        .ok_or_else(|| corrupt("remote object footer body missing"))?;
    let footer_hash = read_arr::<32>(f, 72)?;
    let actual_hash = unkeyed_tag(body).to_bytes();
    if !ct_eq(&footer_hash, &actual_hash) {
        return Err(corrupt("remote object footer BLAKE3 hash mismatch"));
    }
    let version = read_u16(f, 4)?;
    if version != REMOTE_OBJECT_VERSION {
        return Err(unsupported(format!(
            "unsupported remote object footer version {version}"
        )));
    }
    let flags = read_u16(f, 6)?;
    if flags != 0 {
        return Err(unsupported(format!(
            "unsupported remote object footer flags {flags:#x}"
        )));
    }
    let dataset_id = DatasetId::from_bytes(read_arr::<16>(f, 8)?);
    let pack_id = read_u64(f, 24)?;
    let pack_len = read_u64(f, 32)?;
    if pack_len < MIN_INNER_PACK_LEN {
        return Err(corrupt("remote object pack_len smaller than minimum NFPK"));
    }
    let pack_hash = read_arr::<32>(f, 40)?;
    Ok(RemoteObjectFooter {
        version,
        flags,
        dataset_id,
        pack_id,
        pack_len,
        pack_hash,
        footer_hash,
    })
}

/// Verifies an entire `NFRO` remote object end-to-end, including optional rollback expectations
/// (`expected_dataset`, `expected_pack_id`, `expected_pack_hash` per `TM-RP-02`).
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] or [`ErrorKind::Corrupt`] on any framing, hash, identity, or
/// rollback mismatch.
pub fn verify_remote_object_bytes(
    bytes: &[u8],
    expected_dataset: Option<DatasetId>,
    expected_pack_id: Option<u64>,
    expected_pack_hash: Option<&[u8; 32]>,
) -> Result<(RemoteObjectFooter, PackHeader, PackFooter, PackIndex)> {
    let rf = parse_remote_footer(bytes)?;
    let expected_total = rf
        .pack_len
        .checked_add(REMOTE_FOOTER_LEN as u64)
        .ok_or_else(|| corrupt("remote object total length overflows u64"))?;
    if bytes.len() as u64 != expected_total {
        return Err(corrupt("remote object size disagrees with NFRO pack_len"));
    }
    if let Some(ds) = expected_dataset
        && rf.dataset_id != ds
    {
        return Err(corrupt("remote object belongs to a different dataset"));
    }
    if let Some(pid) = expected_pack_id
        && rf.pack_id != pid
    {
        return Err(corrupt("remote object pack_id mismatch"));
    }
    if let Some(ph) = expected_pack_hash
        && !ct_eq(&rf.pack_hash, ph)
    {
        return Err(corrupt(
            "remote object pack_hash rollback mismatch (TM-RP-02)",
        ));
    }
    let pack_len_usize = usize::try_from(rf.pack_len)
        .map_err(|_| corrupt("remote object pack_len overflows usize"))?;
    let pack_bytes = bytes
        .get(..pack_len_usize)
        .ok_or_else(|| corrupt("remote object inner NFPK slice missing"))?;
    let actual_pack_hash = unkeyed_tag(pack_bytes).to_bytes();
    if !ct_eq(&rf.pack_hash, &actual_pack_hash) {
        return Err(corrupt("remote object inner NFPK BLAKE3 hash mismatch"));
    }
    let (phdr, pftr, idx) = verify_pack_bytes(pack_bytes, Some(rf.dataset_id))?;
    if phdr.pack_id != rf.pack_id {
        return Err(corrupt(
            "remote object footer pack_id disagrees with NFPK header",
        ));
    }
    Ok((rf, phdr, pftr, idx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::pack::PackBuilder;

    const DS: DatasetId = DatasetId::from_bytes([0x44; 16]);

    fn sample_pack(pack_id: u64, payload: &[u8]) -> Vec<u8> {
        let mut b = PackBuilder::new(DS, pack_id);
        b.push(payload).unwrap();
        b.finish().unwrap().0
    }

    #[test]
    fn nfro_round_trip_and_tamper_detection() {
        let pack = sample_pack(7, b"envelope-bytes-for-nfro");
        let (nfro, hash) = encode_remote_object(DS, 7, &pack).unwrap();
        assert_eq!(nfro.len(), pack.len() + REMOTE_FOOTER_LEN);
        assert_eq!(
            remote_object_key(DS, 7),
            format!("packs/{}/0000000000000007.nfro", "44".repeat(16))
        );

        let (rf, phdr, _pftr, idx) =
            verify_remote_object_bytes(&nfro, Some(DS), Some(7), Some(&hash)).unwrap();
        assert_eq!(rf.pack_id, 7);
        assert_eq!(phdr.pack_id, 7);
        assert_eq!(idx.len(), 1);

        // Wrong expected hash -> rollback error (Corrupt).
        let wrong_hash = [0x99; 32];
        assert_eq!(
            verify_remote_object_bytes(&nfro, Some(DS), Some(7), Some(&wrong_hash))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        // Flip a body byte -> Corrupt.
        let mut bad_body = nfro.clone();
        bad_body[0] ^= 0x01;
        assert_eq!(
            verify_remote_object_bytes(&bad_body, Some(DS), Some(7), None)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        // Flip a footer byte -> Corrupt.
        let mut bad_footer = nfro.clone();
        let last = bad_footer.len() - 1;
        bad_footer[last] ^= 0x80;
        assert_eq!(
            parse_remote_footer(&bad_footer).unwrap_err().kind(),
            ErrorKind::Corrupt
        );

        // Bump version and re-hash footer -> UnsupportedFormat.
        let mut bad_ver = nfro;
        let fstart = bad_ver.len() - REMOTE_FOOTER_LEN;
        bad_ver[fstart + 4..fstart + 6].copy_from_slice(&2u16.to_be_bytes());
        let new_h = unkeyed_tag(&bad_ver[fstart..fstart + 72]).to_bytes();
        bad_ver[fstart + 72..fstart + 104].copy_from_slice(&new_h);
        assert_eq!(
            parse_remote_footer(&bad_ver).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
    }

    #[test]
    fn remote_object_key_parsing_enforces_dataset_scope_and_hex() {
        let other = DatasetId::from_bytes([0x55; 16]);
        let key = remote_object_key(DS, 0x0123_4567_89ab_cdef);
        assert_eq!(
            parse_remote_object_key(DS, &key),
            Some(0x0123_4567_89ab_cdef)
        );
        assert_eq!(parse_remote_object_key(other, &key), None);
        let pfx = remote_dataset_prefix(DS);
        assert_eq!(
            parse_remote_object_key(DS, &format!("{pfx}0123456789ABCDEF.nfro")),
            None
        );
        assert_eq!(
            parse_remote_object_key(DS, &format!("{pfx}0000000000000007.tmp")),
            None
        );
        assert_eq!(
            parse_remote_object_key(DS, &format!("{pfx}000000000000007.nfro")),
            None
        );
    }
}
