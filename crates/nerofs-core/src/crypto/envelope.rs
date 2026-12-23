// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Chunk envelope codec (`NFCE`, ADR-0014 D3, WP-2.1a).
//!
//! Layout (all integers big-endian):
//! ```text
//! envelope = header[84] || stored[stored_len]
//! header   = magic "NFCE" (4)
//!          | format_version u16 (2)      (= 1)
//!          | flags u16 (2)               (high byte 0xFF00 = incompat bits)
//!          | aead_alg u8 (1)             (0 = none, 1 = AES-256-GCM / HKDF-SHA256)
//!          | compression u8 (1)          (0 = none)
//!          | reserved u16 (2)            (= 0)
//!          | dataset_id [16] (16)
//!          | domain_id [16] (16)
//!          | key_epoch u32 (4)
//!          | salt [32] (32)
//!          | stored_len u32 (4)          (total = 84 bytes)
//! inner    = tag [32] | plain_len u32 | chunk_policy_id u16 | plaintext[plain_len]
//! ```

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use super::ct_eq;
use super::keys::{DomainSubkeys, SecretKey, aead_open, aead_seal, derive_chunk_aead};
use crate::error::{Error, ErrorKind, Result};
use crate::id::{ChunkAddress, DatasetId, DomainId, KeyEpoch, KeyedTag};
use crate::rand::Rng;

/// Envelope magic bytes (`NFCE` = NeroFS Chunk Envelope).
pub const ENVELOPE_MAGIC: [u8; 4] = *b"NFCE";
/// Current chunk envelope format version.
pub const ENVELOPE_VERSION: u16 = 1;
/// Fixed header size in bytes (ADR-0014 D3).
pub const HEADER_LEN: usize = 84;
/// Fixed inner header size in bytes (`tag[32] + plain_len u32 + chunk_policy_id u16`).
pub const INNER_HEADER_LEN: usize = 38;
/// AES-256-GCM authentication tag size in bytes.
pub const AEAD_TAG_LEN: usize = 16;
/// Incompatible feature bits mask in `flags` (unknown bits must be refused, INV-9).
pub const INCOMPAT_MASK: u16 = 0xFF00;
/// Maximum allowed envelope payload size (64 MiB defensive decode cap).
pub const MAX_ENVELOPE_PAYLOAD: usize = 64 * 1024 * 1024;

/// AEAD algorithm identifier in the envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AeadAlg {
    /// Unencrypted envelope (`inner` stored directly).
    None = 0,
    /// AES-256-GCM with per-chunk HKDF-SHA256 subkey and nonce (44-byte OKM).
    Aes256GcmHkdfSha256 = 1,
}

impl AeadAlg {
    /// Decodes a wire byte; unknown algorithms are refused with [`ErrorKind::UnsupportedFormat`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::UnsupportedFormat`] for unknown values.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::Aes256GcmHkdfSha256),
            _ => Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unknown envelope aead_alg {raw}"),
            )),
        }
    }
}

/// Compression algorithm identifier in the envelope header.
///
/// Per owner decision Q2-12, only `None` (0) is written or accepted in Phase 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CompressionAlg {
    /// No compression.
    None = 0,
}

impl CompressionAlg {
    /// Decodes a wire byte; unknown algorithms are refused with [`ErrorKind::UnsupportedFormat`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::UnsupportedFormat`] for unknown values.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            0 => Ok(Self::None),
            _ => Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unknown envelope compression {raw}"),
            )),
        }
    }
}

/// Parsed 84-byte chunk envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Format version (always [`ENVELOPE_VERSION`]).
    pub version: u16,
    /// Feature flags (`INCOMPAT_MASK` bits refused if unknown).
    pub flags: u16,
    /// Encryption algorithm.
    pub aead_alg: AeadAlg,
    /// Compression algorithm.
    pub compression: CompressionAlg,
    /// Owning dataset id (AAD-bound).
    pub dataset_id: DatasetId,
    /// Owning erase-domain id (AAD-bound).
    pub domain_id: DomainId,
    /// Domain key rotation epoch (AAD-bound).
    pub key_epoch: KeyEpoch,
    /// Per-chunk 32-byte random salt (zeroed for unencrypted envelopes).
    pub salt: [u8; 32],
    /// Byte length of the stored payload following the header.
    pub stored_len: u32,
}

impl EnvelopeHeader {
    /// Serialises the header into exactly 84 big-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(&ENVELOPE_MAGIC);
        h[4..6].copy_from_slice(&self.version.to_be_bytes());
        h[6..8].copy_from_slice(&self.flags.to_be_bytes());
        h[8] = self.aead_alg as u8;
        h[9] = self.compression as u8;
        h[10..12].copy_from_slice(&0u16.to_be_bytes());
        h[12..28].copy_from_slice(&self.dataset_id.to_bytes());
        h[28..44].copy_from_slice(&self.domain_id.to_bytes());
        h[44..48].copy_from_slice(&self.key_epoch.to_be_bytes());
        h[48..80].copy_from_slice(&self.salt);
        h[80..84].copy_from_slice(&self.stored_len.to_be_bytes());
        h
    }
}

/// Parameters for sealing a chunk envelope.
#[derive(Debug, Clone, Copy)]
pub struct SealChunkParams<'a> {
    /// Owning dataset id.
    pub dataset_id: DatasetId,
    /// Owning erase-domain id.
    pub domain_id: DomainId,
    /// Domain key epoch.
    pub key_epoch: KeyEpoch,
    /// FastCDC / chunk policy identifier recorded inside the inner header.
    pub chunk_policy_id: u16,
    /// Encryption algorithm.
    pub aead_alg: AeadAlg,
    /// Domain subkeys (required when `aead_alg == AeadAlg::Aes256GcmHkdfSha256`).
    pub subkeys: Option<&'a DomainSubkeys>,
}

/// Verified contents returned by [`open_chunk`]. `Debug` leaves the plaintext out.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedChunk {
    /// Parsed header.
    pub header: EnvelopeHeader,
    /// Verified chunk policy id from the inner header.
    pub chunk_policy_id: u16,
    /// Verified plaintext tag (`keyed_tag` for encrypted, `unkeyed_tag` for unencrypted).
    pub tag: KeyedTag,
    /// Verified plaintext bytes.
    pub plaintext: Vec<u8>,
}

impl fmt::Debug for OpenedChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedChunk")
            .field("header", &self.header)
            .field("chunk_policy_id", &self.chunk_policy_id)
            .field("plaintext_len", &self.plaintext.len())
            .finish_non_exhaustive()
    }
}

/// Computes the keyless ciphertext content address `BLAKE3-256(envelope)`.
#[must_use]
pub fn chunk_address(envelope: &[u8]) -> ChunkAddress {
    ChunkAddress::from_bytes(*blake3::hash(envelope).as_bytes())
}

/// Computes the keyed plaintext integrity/dedup tag `BLAKE3-keyed(tag_key, plaintext)`.
#[must_use]
pub fn keyed_tag(tag_key: &SecretKey, plaintext: &[u8]) -> KeyedTag {
    KeyedTag::from_bytes(*blake3::keyed_hash(tag_key.as_bytes(), plaintext).as_bytes())
}

/// Computes the unkeyed plaintext tag for unencrypted envelopes (`aead_alg = 0`).
#[must_use]
pub fn unkeyed_tag(plaintext: &[u8]) -> KeyedTag {
    KeyedTag::from_bytes(*blake3::hash(plaintext).as_bytes())
}

/// Streaming form of [`unkeyed_tag`]: plain BLAKE3-256 over input supplied in pieces.
///
/// It detects damage only; without a key it proves nothing about who produced the input.
#[derive(Clone, Default)]
pub struct UnkeyedHasher(blake3::Hasher);

impl UnkeyedHasher {
    /// A hasher over the empty input.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `bytes` to the hashed input.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// The BLAKE3-256 digest of everything supplied so far; more input may follow.
    #[must_use]
    pub fn finalize(&self) -> [u8; 32] {
        *self.0.finalize().as_bytes()
    }
}

impl std::fmt::Debug for UnkeyedHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnkeyedHasher").finish_non_exhaustive()
    }
}

/// Parses and validates an 84-byte envelope header and exact envelope framing.
///
/// # Errors
///
/// Returns [`ErrorKind::Corrupt`] for truncated/mismatched length or bad magic;
/// [`ErrorKind::UnsupportedFormat`] for unknown version, incompat flags, algorithm ids, or
/// non-zero reserved bytes.
pub fn parse_header(envelope: &[u8]) -> Result<EnvelopeHeader> {
    if envelope.len() < HEADER_LEN {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "chunk envelope shorter than 84-byte header",
        ));
    }
    let h = &envelope[..HEADER_LEN];
    if h[0..4] != ENVELOPE_MAGIC {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "chunk envelope magic mismatch",
        ));
    }
    let version = u16::from_be_bytes([h[4], h[5]]);
    if version != ENVELOPE_VERSION {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("unsupported chunk envelope version {version} (expected {ENVELOPE_VERSION})"),
        ));
    }
    let flags = u16::from_be_bytes([h[6], h[7]]);
    if flags & INCOMPAT_MASK != 0 {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("unknown incompatible envelope flags 0x{flags:04x}"),
        ));
    }
    let aead_alg = AeadAlg::from_u8(h[8])?;
    let compression = CompressionAlg::from_u8(h[9])?;
    let reserved = u16::from_be_bytes([h[10], h[11]]);
    if reserved != 0 {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            format!("non-zero envelope reserved field 0x{reserved:04x}"),
        ));
    }
    let mut ds = [0u8; 16];
    ds.copy_from_slice(&h[12..28]);
    let mut dom = [0u8; 16];
    dom.copy_from_slice(&h[28..44]);
    let key_epoch = KeyEpoch::from_be_bytes([h[44], h[45], h[46], h[47]]);
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&h[48..80]);
    let stored_len = u32::from_be_bytes([h[80], h[81], h[82], h[83]]);

    let stored_usize = usize::try_from(stored_len)
        .map_err(|_| Error::new(ErrorKind::Corrupt, "envelope stored_len overflows usize"))?;
    let min_stored = match aead_alg {
        AeadAlg::None => INNER_HEADER_LEN,
        AeadAlg::Aes256GcmHkdfSha256 => INNER_HEADER_LEN + AEAD_TAG_LEN,
    };
    let max_stored = match aead_alg {
        AeadAlg::None => INNER_HEADER_LEN + MAX_ENVELOPE_PAYLOAD,
        AeadAlg::Aes256GcmHkdfSha256 => INNER_HEADER_LEN + MAX_ENVELOPE_PAYLOAD + AEAD_TAG_LEN,
    };
    if stored_usize < min_stored || stored_usize > max_stored {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "chunk envelope stored_len out of bounds",
        ));
    }
    let expected_total = HEADER_LEN
        .checked_add(stored_usize)
        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "chunk envelope length overflow"))?;
    if envelope.len() != expected_total {
        return Err(Error::new(
            ErrorKind::Corrupt,
            format!(
                "chunk envelope length mismatch (got {}, expected {expected_total})",
                envelope.len()
            ),
        ));
    }

    Ok(EnvelopeHeader {
        version,
        flags,
        aead_alg,
        compression,
        dataset_id: DatasetId::from_bytes(ds),
        domain_id: DomainId::from_bytes(dom),
        key_epoch,
        salt,
        stored_len,
    })
}

/// Seals `plaintext` into a versioned `NFCE` chunk envelope.
///
/// Returns `(envelope_bytes, ciphertext_address, plaintext_tag)`.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidArgument`] if `plaintext` exceeds [`MAX_ENVELOPE_PAYLOAD`] or if
/// encryption is requested without `subkeys`; [`ErrorKind::Io`] on RNG/AEAD failure.
pub fn seal_chunk(
    params: SealChunkParams<'_>,
    plaintext: &[u8],
    rng: &mut dyn Rng,
) -> Result<(Vec<u8>, ChunkAddress, KeyedTag)> {
    if plaintext.len() > MAX_ENVELOPE_PAYLOAD {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            format!(
                "chunk payload of {} bytes exceeds {MAX_ENVELOPE_PAYLOAD}",
                plaintext.len()
            ),
        ));
    }
    let plain_len = u32::try_from(plaintext.len())
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, "chunk payload length overflow"))?;

    let (salt, tag, inner) = match params.aead_alg {
        AeadAlg::None => {
            let tag = unkeyed_tag(plaintext);
            let mut inner = Zeroizing::new(Vec::with_capacity(INNER_HEADER_LEN + plaintext.len()));
            inner.extend_from_slice(tag.as_bytes());
            inner.extend_from_slice(&plain_len.to_be_bytes());
            inner.extend_from_slice(&params.chunk_policy_id.to_be_bytes());
            inner.extend_from_slice(plaintext);
            ([0u8; 32], tag, inner)
        }
        AeadAlg::Aes256GcmHkdfSha256 => {
            let subkeys = params.subkeys.ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "encrypted chunk envelope requires domain subkeys",
                )
            })?;
            let mut salt = [0u8; 32];
            rng.fill_bytes(&mut salt)?;
            let tag = keyed_tag(&subkeys.tag, plaintext);
            let mut inner = Zeroizing::new(Vec::with_capacity(INNER_HEADER_LEN + plaintext.len()));
            inner.extend_from_slice(tag.as_bytes());
            inner.extend_from_slice(&plain_len.to_be_bytes());
            inner.extend_from_slice(&params.chunk_policy_id.to_be_bytes());
            inner.extend_from_slice(plaintext);
            (salt, tag, inner)
        }
    };

    let stored_len_usize = match params.aead_alg {
        AeadAlg::None => inner.len(),
        AeadAlg::Aes256GcmHkdfSha256 => inner.len() + AEAD_TAG_LEN,
    };
    let stored_len = u32::try_from(stored_len_usize)
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, "stored_len overflow"))?;
    let header = EnvelopeHeader {
        version: ENVELOPE_VERSION,
        flags: 0,
        aead_alg: params.aead_alg,
        compression: CompressionAlg::None,
        dataset_id: params.dataset_id,
        domain_id: params.domain_id,
        key_epoch: params.key_epoch,
        salt,
        stored_len,
    };
    let header_bytes = header.encode();

    let mut envelope = Vec::with_capacity(HEADER_LEN + stored_len_usize);
    envelope.extend_from_slice(&header_bytes);
    match params.aead_alg {
        AeadAlg::None => {
            envelope.extend_from_slice(&inner);
        }
        AeadAlg::Aes256GcmHkdfSha256 => {
            let subkeys = params.subkeys.ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "encrypted chunk envelope requires domain subkeys",
                )
            })?;
            let (chunk_key, nonce) = derive_chunk_aead(&subkeys.data, &salt)?;
            let ct = aead_seal(&chunk_key, &nonce, &header_bytes, &inner)?;
            envelope.extend_from_slice(&ct);
        }
    }
    let addr = chunk_address(&envelope);
    Ok((envelope, addr, tag))
}

/// Opens and verifies an `NFCE` chunk envelope, failing closed on any mismatch (INV-6).
///
/// # Errors
///
/// Returns [`ErrorKind::Corrupt`] on address, binding, AEAD, length, or tag mismatch;
/// [`ErrorKind::UnsupportedFormat`] for unknown format/algorithm values;
/// [`ErrorKind::InvalidArgument`] if an encrypted envelope is opened without `subkeys`.
pub fn open_chunk(
    envelope: &[u8],
    expected_dataset: DatasetId,
    expected_domain: DomainId,
    expected_address: Option<ChunkAddress>,
    expected_tag: Option<KeyedTag>,
    subkeys: Option<&DomainSubkeys>,
) -> Result<OpenedChunk> {
    if let Some(want_addr) = expected_address {
        let got_addr = chunk_address(envelope);
        if !ct_eq(got_addr.as_bytes(), want_addr.as_bytes()) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "chunk envelope address verification failed",
            ));
        }
    }
    let header = parse_header(envelope)?;
    if header.dataset_id != expected_dataset {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "chunk envelope dataset binding mismatch",
        ));
    }
    if header.domain_id != expected_domain {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "chunk envelope domain binding mismatch",
        ));
    }

    let header_bytes = &envelope[..HEADER_LEN];
    let body = &envelope[HEADER_LEN..];
    let inner = Zeroizing::new(match header.aead_alg {
        AeadAlg::None => {
            if subkeys.is_some() {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "refusing unencrypted chunk envelope for an encrypted domain",
                ));
            }
            body.to_vec()
        }
        AeadAlg::Aes256GcmHkdfSha256 => {
            let sk = subkeys.ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "cannot open encrypted chunk envelope without domain subkeys",
                )
            })?;
            let (chunk_key, nonce) = derive_chunk_aead(&sk.data, &header.salt)?;
            aead_open(&chunk_key, &nonce, header_bytes, body)?
        }
    });

    if inner.len() < INNER_HEADER_LEN {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "chunk envelope inner header truncated",
        ));
    }
    let mut raw_tag = [0u8; 32];
    raw_tag.copy_from_slice(&inner[0..32]);
    let inner_tag = KeyedTag::from_bytes(raw_tag);
    raw_tag.zeroize();
    let plain_len = u32::from_be_bytes([inner[32], inner[33], inner[34], inner[35]]);
    let chunk_policy_id = u16::from_be_bytes([inner[36], inner[37]]);
    let plain_usize = usize::try_from(plain_len)
        .map_err(|_| Error::new(ErrorKind::Corrupt, "inner plain_len overflow"))?;
    let payload_len = inner.len() - INNER_HEADER_LEN;
    if plain_usize != payload_len {
        return Err(Error::new(
            ErrorKind::Corrupt,
            format!("chunk plain_len mismatch (header {plain_usize}, actual {payload_len})"),
        ));
    }
    let payload = &inner[INNER_HEADER_LEN..];
    let computed_tag = match header.aead_alg {
        AeadAlg::None => unkeyed_tag(payload),
        AeadAlg::Aes256GcmHkdfSha256 => {
            let sk = subkeys.ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidArgument,
                    "cannot verify encrypted chunk tag without domain subkeys",
                )
            })?;
            keyed_tag(&sk.tag, payload)
        }
    };
    if !ct_eq(computed_tag.as_bytes(), inner_tag.as_bytes()) {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "chunk inner plaintext tag verification failed",
        ));
    }
    if let Some(want_tag) = expected_tag
        && !ct_eq(computed_tag.as_bytes(), want_tag.as_bytes())
    {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "chunk manifest plaintext tag verification failed",
        ));
    }
    let plaintext = payload.to_vec();
    Ok(OpenedChunk {
        header,
        chunk_policy_id,
        tag: computed_tag,
        plaintext,
    })
}

/// Derives a deterministic 256-entry FastCDC gear table from a 32-byte seed using BLAKE3 keyed
/// XOF (`ADR-0014` D2/D5, `WP-2.1c`).
///
/// Encrypted domains pass `K_d.cdc` (epoch-invariant); unencrypted datasets pass a fixed public
/// domain-separated seed.
#[must_use]
pub fn derive_gear_table(seed: &[u8; 32]) -> [u64; 256] {
    let mut hasher = blake3::Hasher::new_keyed(seed);
    hasher.update(b"nerofs-fastcdc-gear-v1");
    let mut raw = [0u8; 256 * 8];
    hasher.finalize_xof().fill(&mut raw);
    let mut table = [0u64; 256];
    for (slot, chunk) in table.iter_mut().zip(raw.as_chunks::<8>().0) {
        *slot = u64::from_le_bytes(*chunk);
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::{DomainKey, derive_domain_subkeys};
    use crate::rand::SeededRng;

    fn fixture() -> (DatasetId, DomainId, DomainSubkeys) {
        let ds = DatasetId::from_bytes([0x11; 16]);
        let dom = DomainId::from_bytes([0x22; 16]);
        let mut rng = SeededRng::new(42);
        let key = DomainKey::random(&mut rng).unwrap();
        let sk = derive_domain_subkeys(&key, dom, KeyEpoch::INITIAL).unwrap();
        (ds, dom, sk)
    }

    /// Error messages and logs may carry the `Debug` form.
    #[test]
    fn debug_does_not_show_the_plaintext() {
        let (ds, dom, _) = fixture();
        let params = SealChunkParams {
            dataset_id: ds,
            domain_id: dom,
            key_epoch: KeyEpoch::INITIAL,
            chunk_policy_id: 1,
            aead_alg: AeadAlg::None,
            subkeys: None,
        };
        let (envelope, ..) = seal_chunk(params, &[0xAB; 7], &mut SeededRng::new(1)).unwrap();
        let opened = open_chunk(&envelope, ds, dom, None, None, None).unwrap();
        let shown = format!("{opened:?}");
        assert!(shown.contains("plaintext_len: 7"), "{shown}");
        assert!(!shown.contains("171, 171"), "{shown}");
    }

    #[test]
    fn golden_header_layout_is_84_bytes() {
        let hdr = EnvelopeHeader {
            version: ENVELOPE_VERSION,
            flags: 0,
            aead_alg: AeadAlg::Aes256GcmHkdfSha256,
            compression: CompressionAlg::None,
            dataset_id: DatasetId::from_bytes([0x11; 16]),
            domain_id: DomainId::from_bytes([0x22; 16]),
            key_epoch: KeyEpoch::new(3),
            salt: [0x33; 32],
            stored_len: 59,
        };
        let bytes = hdr.encode();
        assert_eq!(bytes.len(), 84);
        assert_eq!(&bytes[0..4], b"NFCE");
        assert_eq!(&bytes[4..6], &[0, 1]);
        assert_eq!(&bytes[6..8], &[0, 0]);
        assert_eq!(bytes[8], 1);
        assert_eq!(bytes[9], 0);
        assert_eq!(&bytes[10..12], &[0, 0]);
        assert_eq!(&bytes[12..28], &[0x11; 16]);
        assert_eq!(&bytes[28..44], &[0x22; 16]);
        assert_eq!(&bytes[44..48], &[0, 0, 0, 3]);
        assert_eq!(&bytes[48..80], &[0x33; 32]);
        assert_eq!(&bytes[80..84], &[0, 0, 0, 59]);
    }

    #[test]
    fn encrypted_and_unencrypted_round_trip() {
        let (ds, dom, sk) = fixture();
        let mut rng = SeededRng::new(99);
        let payload = b"hello encrypted nerofs world!";

        let (env, addr, tag) = seal_chunk(
            SealChunkParams {
                dataset_id: ds,
                domain_id: dom,
                key_epoch: KeyEpoch::INITIAL,
                chunk_policy_id: 7,
                aead_alg: AeadAlg::Aes256GcmHkdfSha256,
                subkeys: Some(&sk),
            },
            payload,
            &mut rng,
        )
        .unwrap();
        assert_eq!(
            env.len(),
            HEADER_LEN + INNER_HEADER_LEN + payload.len() + AEAD_TAG_LEN
        );
        assert!(!env.windows(payload.len()).any(|w| w == payload));
        let opened = open_chunk(&env, ds, dom, Some(addr), Some(tag), Some(&sk)).unwrap();
        assert_eq!(opened.plaintext, payload);
        assert_eq!(opened.chunk_policy_id, 7);
        assert_eq!(opened.tag, tag);

        // Unencrypted variant.
        let (env0, addr0, tag0) = seal_chunk(
            SealChunkParams {
                dataset_id: ds,
                domain_id: dom,
                key_epoch: KeyEpoch::INITIAL,
                chunk_policy_id: 1,
                aead_alg: AeadAlg::None,
                subkeys: None,
            },
            payload,
            &mut rng,
        )
        .unwrap();
        let opened0 = open_chunk(&env0, ds, dom, Some(addr0), Some(tag0), None).unwrap();
        assert_eq!(opened0.plaintext, payload);
        assert_ne!(tag, tag0);
        // Opening an unencrypted envelope with domain subkeys must refuse downgrade.
        assert_eq!(
            open_chunk(&env0, ds, dom, Some(addr0), Some(tag0), Some(&sk))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn every_single_bit_flip_is_rejected() {
        let (ds, dom, sk) = fixture();
        let mut rng = SeededRng::new(7);
        let (env, addr, tag) = seal_chunk(
            SealChunkParams {
                dataset_id: ds,
                domain_id: dom,
                key_epoch: KeyEpoch::INITIAL,
                chunk_policy_id: 2,
                aead_alg: AeadAlg::Aes256GcmHkdfSha256,
                subkeys: Some(&sk),
            },
            b"bit-flip test data",
            &mut rng,
        )
        .unwrap();

        for i in 0..env.len() {
            let mut mutated = env.clone();
            mutated[i] ^= 0x01;
            // With address check.
            assert!(
                open_chunk(&mutated, ds, dom, Some(addr), Some(tag), Some(&sk)).is_err(),
                "byte {i} flip accepted with address"
            );
            // Even without address check, AEAD/header validation rejects every flip.
            assert!(
                open_chunk(&mutated, ds, dom, None, Some(tag), Some(&sk)).is_err(),
                "byte {i} flip accepted without address"
            );
        }
    }

    #[test]
    fn cross_dataset_domain_and_epoch_transplants_fail() {
        let (ds, dom, sk) = fixture();
        let mut rng = SeededRng::new(123);
        let (env, addr, tag) = seal_chunk(
            SealChunkParams {
                dataset_id: ds,
                domain_id: dom,
                key_epoch: KeyEpoch::INITIAL,
                chunk_policy_id: 1,
                aead_alg: AeadAlg::Aes256GcmHkdfSha256,
                subkeys: Some(&sk),
            },
            b"bound",
            &mut rng,
        )
        .unwrap();

        let other_ds = DatasetId::from_bytes([0x99; 16]);
        let other_dom = DomainId::from_bytes([0x88; 16]);
        assert_eq!(
            open_chunk(&env, other_ds, dom, Some(addr), Some(tag), Some(&sk))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        assert_eq!(
            open_chunk(&env, ds, other_dom, Some(addr), Some(tag), Some(&sk))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        // Flipping key_epoch in header breaks AAD verification.
        let mut epoch_flipped = env;
        epoch_flipped[47] ^= 1;
        assert_eq!(
            open_chunk(&epoch_flipped, ds, dom, None, Some(tag), Some(&sk))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }

    #[test]
    fn unknown_format_fields_return_unsupported_format() {
        let (ds, dom, sk) = fixture();
        let mut rng = SeededRng::new(5);
        let (env, _, _) = seal_chunk(
            SealChunkParams {
                dataset_id: ds,
                domain_id: dom,
                key_epoch: KeyEpoch::INITIAL,
                chunk_policy_id: 0,
                aead_alg: AeadAlg::Aes256GcmHkdfSha256,
                subkeys: Some(&sk),
            },
            b"x",
            &mut rng,
        )
        .unwrap();

        // Version 2
        let mut v = env.clone();
        v[5] = 2;
        assert_eq!(
            parse_header(&v).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
        // Incompat flag bit
        let mut fl = env.clone();
        fl[6] = 0x01;
        assert_eq!(
            parse_header(&fl).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
        // Unknown aead_alg
        let mut alg = env.clone();
        alg[8] = 9;
        assert_eq!(
            parse_header(&alg).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
        // Unknown compression
        let mut comp = env.clone();
        comp[9] = 1;
        assert_eq!(
            parse_header(&comp).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
        // Non-zero reserved
        let mut res = env;
        res[11] = 1;
        assert_eq!(
            parse_header(&res).unwrap_err().kind(),
            ErrorKind::UnsupportedFormat
        );
    }

    #[test]
    fn keyed_tags_separate_domains_for_identical_plaintext() {
        let mut rng = SeededRng::new(77);
        let k1 = DomainKey::random(&mut rng).unwrap();
        let k2 = DomainKey::random(&mut rng).unwrap();
        let s1 =
            derive_domain_subkeys(&k1, DomainId::from_bytes([1; 16]), KeyEpoch::INITIAL).unwrap();
        let s2 =
            derive_domain_subkeys(&k2, DomainId::from_bytes([2; 16]), KeyEpoch::INITIAL).unwrap();
        let pt = b"identical file content across two erase domains";
        assert_ne!(keyed_tag(&s1.tag, pt), keyed_tag(&s2.tag, pt));
        assert_ne!(keyed_tag(&s1.tag, pt), unkeyed_tag(pt));
    }

    #[test]
    fn derive_gear_table_is_deterministic_and_seed_sensitive() {
        let a = derive_gear_table(&[0x11; 32]);
        let b = derive_gear_table(&[0x11; 32]);
        let c = derive_gear_table(&[0x22; 32]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.iter().any(|&v| v != 0));
    }

    #[test]
    fn unkeyed_hasher_chunks_equal_one_shot_tag() {
        let data: Vec<u8> = (0..5000u32).map(|i| i.to_le_bytes()[0] ^ 0x5A).collect();
        for chunk in [1, 7, 64, 1024, 1025, 5000] {
            let mut h = UnkeyedHasher::new();
            for part in data.chunks(chunk) {
                h.update(part);
            }
            h.update(&[]);
            assert_eq!(&h.finalize(), unkeyed_tag(&data).as_bytes());
        }
        assert_eq!(
            &UnkeyedHasher::default().finalize(),
            unkeyed_tag(b"").as_bytes()
        );
        assert_eq!(
            format!("{:?}", UnkeyedHasher::new()),
            "UnkeyedHasher { .. }"
        );
    }
}
