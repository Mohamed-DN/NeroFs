// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Key types, HKDF-SHA256 subkey derivation, and AES-256-GCM helpers (ADR-0014 D2–D3).

use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_256, EncryptingKey, UnboundCipherKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use zeroize::Zeroize;

use crate::error::{Error, ErrorKind, Result};
use crate::id::{DatasetId, DomainId, KeyEpoch};
use crate::rand::Rng;

/// Size in bytes of all symmetric keys in NeroFS (256-bit).
pub const KEY_LEN: usize = 32;
/// Size in bytes of AES-256-GCM nonces (96-bit).
pub const NONCE_LEN: usize = 12;

/// A 256-bit secret key that zeroizes its memory on drop and never prints its bytes.
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    /// Generates a fresh 256-bit key from `rng`.
    ///
    /// # Errors
    ///
    /// Returns the random source's error.
    pub fn random(rng: &mut dyn Rng) -> Result<Self> {
        let mut bytes = [0u8; KEY_LEN];
        rng.fill_bytes(&mut bytes)?;
        let key = Self(bytes);
        bytes.zeroize();
        Ok(key)
    }

    /// Wraps raw 32 bytes as a secret key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw key bytes. Handle carefully; never log or persist unwrapped.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Explicitly duplicates the key material (deliberately not `Clone`).
    #[must_use]
    pub const fn clone_secret(&self) -> Self {
        Self(self.0)
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Dataset key `K_ds` (protects inode attributes, manifests, ACLs, pack footers).
#[derive(Debug)]
pub struct DatasetKey(SecretKey);

impl DatasetKey {
    /// Generates a random dataset key.
    ///
    /// # Errors
    ///
    /// Returns the random source's error.
    pub fn random(rng: &mut dyn Rng) -> Result<Self> {
        SecretKey::random(rng).map(Self)
    }

    /// Wraps a [`SecretKey`].
    #[must_use]
    pub const fn from_secret(key: SecretKey) -> Self {
        Self(key)
    }

    /// Borrows the inner [`SecretKey`].
    #[must_use]
    pub const fn secret(&self) -> &SecretKey {
        &self.0
    }

    /// Duplicates the key material explicitly.
    #[must_use]
    pub const fn clone_secret(&self) -> Self {
        Self(self.0.clone_secret())
    }
}

/// Erase-domain key `K_d` (protects all domain-scoped data, tags, names, and chunker seed).
#[derive(Debug)]
pub struct DomainKey(SecretKey);

impl DomainKey {
    /// Generates a random domain key.
    ///
    /// # Errors
    ///
    /// Returns the random source's error.
    pub fn random(rng: &mut dyn Rng) -> Result<Self> {
        SecretKey::random(rng).map(Self)
    }

    /// Wraps a [`SecretKey`].
    #[must_use]
    pub const fn from_secret(key: SecretKey) -> Self {
        Self(key)
    }

    /// Borrows the inner [`SecretKey`].
    #[must_use]
    pub const fn secret(&self) -> &SecretKey {
        &self.0
    }

    /// Duplicates the key material explicitly.
    #[must_use]
    pub const fn clone_secret(&self) -> Self {
        Self(self.0.clone_secret())
    }
}

/// Wrapping-epoch key `WEK_n` (held only by a key holder; never persisted unwrapped).
#[derive(Debug)]
pub struct Wek(SecretKey);

impl Wek {
    /// Generates a random wrapping-epoch key.
    ///
    /// # Errors
    ///
    /// Returns the random source's error.
    pub fn random(rng: &mut dyn Rng) -> Result<Self> {
        SecretKey::random(rng).map(Self)
    }

    /// Wraps a [`SecretKey`].
    #[must_use]
    pub const fn from_secret(key: SecretKey) -> Self {
        Self(key)
    }

    /// Borrows the inner [`SecretKey`].
    #[must_use]
    pub const fn secret(&self) -> &SecretKey {
        &self.0
    }
}

/// Length of the random nonce of a [`RowKey`].
pub const ROW_NONCE_LEN: usize = 24;

/// A key for many small values: gives each its own AES-256-GCM key and nonce from a random 192-bit
/// nonce, by the key derivation of XAES-256-GCM (<https://c2sp.org/XAES-256-GCM>): NIST SP
/// 800-108r1 in counter mode with AES-256-CMAC. This takes two AES blocks instead of an HKDF.
pub struct RowKey {
    /// Raw AES-256; used for the CMAC below only.
    aes: EncryptingKey,
    /// The CMAC subkey for whole blocks.
    k1: [u8; 16],
}

impl RowKey {
    /// Prepares `key`, which must have no other use.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] only if `aws-lc-rs` fails.
    pub fn new(key: &SecretKey) -> Result<Self> {
        let failed = |_| Error::new(ErrorKind::Io, "AES-256 key setup failed");
        let unbound = UnboundCipherKey::new(&AES_256, key.as_bytes()).map_err(failed)?;
        let aes = EncryptingKey::ecb(unbound).map_err(failed)?;
        let mut block = [0u8; 16];
        aes.encrypt(&mut block).map_err(failed)?;
        let mut l = u128::from_be_bytes(block);
        block.zeroize();
        // Doubling in GF(2^128), without a branch on key bits.
        let k1 = ((l << 1) ^ (0x87 * (l >> 127))).to_be_bytes();
        l.zeroize();
        Ok(Self { aes, k1 })
    }

    /// The AES-256-GCM key and nonce for the value with this nonce.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] only if `aws-lc-rs` fails.
    pub fn derive(&self, nonce: &[u8; ROW_NONCE_LEN]) -> Result<(SecretKey, [u8; NONCE_LEN])> {
        let (context, rest) = nonce.split_at(NONCE_LEN);
        let mut key = [0u8; KEY_LEN];
        for (counter, block) in (1u8..).zip(key.as_chunks_mut::<16>().0) {
            let (label, tail) = block.split_at_mut(4);
            label.copy_from_slice(&[0, counter, b'X', 0]);
            tail.copy_from_slice(context);
            for (b, k) in block.iter_mut().zip(&self.k1) {
                *b ^= k;
            }
        }
        let done = self.aes.encrypt(&mut key);
        let secret = SecretKey::from_bytes(key);
        key.zeroize();
        done.map_err(|_| Error::new(ErrorKind::Io, "AES-256 failed"))?;
        let mut iv = [0u8; NONCE_LEN];
        iv.copy_from_slice(rest);
        Ok((secret, iv))
    }
}

impl Drop for RowKey {
    fn drop(&mut self) {
        self.k1.zeroize();
    }
}

impl fmt::Debug for RowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RowKey([REDACTED])")
    }
}

/// HKDF-derived subkeys for one erase domain at one `key_epoch` (ADR-0014 D2).
#[derive(Debug)]
pub struct DomainSubkeys {
    /// Encrypts chunk and journal payloads, inline small-file data, xattr values, symlink targets.
    pub data: SecretKey,
    /// Computes keyed plaintext tags (`BLAKE3-keyed(tag, plaintext)`).
    pub tag: SecretKey,
    /// Hashes directory entry names; encrypts the names sealed before `name_rows`.
    pub name: SecretKey,
    /// Encrypts directory entry names.
    pub name_rows: RowKey,
    /// Encrypts names in the audit record (`WP-3-AUDIT`).
    pub audit: RowKey,
    /// Seeds FastCDC gear tables for content-defined chunking.
    pub cdc: SecretKey,
}

/// HKDF-derived subkeys for dataset-level metadata and pack footers.
#[derive(Debug)]
pub struct DatasetSubkeys {
    /// Opens the metadata values sealed before `rows`.
    pub metadata: SecretKey,
    /// Encrypts metadata values (inode attrs, manifests, ACLs).
    pub rows: RowKey,
    /// Encrypts/authenticates local pack footers.
    pub pack: SecretKey,
    /// Authenticates the key store file (`WP-2.5d`).
    pub keystore: SecretKey,
}

struct LenKeyType(usize);

impl KeyType for LenKeyType {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_into(salt: &[u8], ikm: &SecretKey, info: &[u8], out: &mut [u8]) -> Result<()> {
    let prk = Salt::new(HKDF_SHA256, salt).extract(ikm.as_bytes());
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, LenKeyType(out.len()))
        .map_err(|_| Error::new(ErrorKind::Io, "HKDF-SHA256 expand failed"))?;
    okm.fill(out)
        .map_err(|_| Error::new(ErrorKind::Io, "HKDF-SHA256 fill failed"))?;
    Ok(())
}

fn derive_32(salt: &[u8], ikm: &SecretKey, info: &[u8]) -> Result<SecretKey> {
    let mut bytes = [0u8; KEY_LEN];
    hkdf_expand_into(salt, ikm, info, &mut bytes)?;
    let key = SecretKey::from_bytes(bytes);
    bytes.zeroize();
    Ok(key)
}

/// Derives all subkeys for `(domain_id, key_epoch)` from `domain_key`.
///
/// Per ADR-0014 D2, `data`, `name` and `audit` bind `key_epoch` so key rotation re-keys content and names,
/// whereas `tag` and `cdc` bind `domain_id` only so dedup tags and chunk boundaries remain stable
/// across key epochs.
///
/// # Errors
///
/// Returns [`ErrorKind::Io`] only if `aws-lc-rs` HKDF fails.
pub fn derive_domain_subkeys(
    domain_key: &DomainKey,
    domain_id: DomainId,
    key_epoch: KeyEpoch,
) -> Result<DomainSubkeys> {
    let id_salt = domain_id.to_bytes();
    let mut epoch_salt = [0u8; 20];
    epoch_salt[..16].copy_from_slice(&id_salt);
    epoch_salt[16..20].copy_from_slice(&key_epoch.to_be_bytes());
    let ikm = domain_key.secret();
    Ok(DomainSubkeys {
        data: derive_32(&epoch_salt, ikm, b"nerofs-domain-data-v1")?,
        tag: derive_32(&id_salt, ikm, b"nerofs-domain-tag-v1")?,
        name: derive_32(&epoch_salt, ikm, b"nerofs-domain-name-v1")?,
        name_rows: RowKey::new(&derive_32(&epoch_salt, ikm, b"nerofs-domain-name-xaes-v1")?)?,
        audit: RowKey::new(&derive_32(&epoch_salt, ikm, b"nerofs-domain-audit-v1")?)?,
        cdc: derive_32(&id_salt, ikm, b"nerofs-domain-cdc-v1")?,
    })
}

/// Derives dataset-level subkeys from `dataset_key`.
///
/// # Errors
///
/// Returns [`ErrorKind::Io`] only if `aws-lc-rs` HKDF fails.
pub fn derive_dataset_subkeys(
    dataset_key: &DatasetKey,
    dataset_id: DatasetId,
) -> Result<DatasetSubkeys> {
    let salt = dataset_id.to_bytes();
    let ikm = dataset_key.secret();
    Ok(DatasetSubkeys {
        metadata: derive_32(&salt, ikm, b"nerofs-dataset-meta-v1")?,
        rows: RowKey::new(&derive_32(&salt, ikm, b"nerofs-dataset-meta-xaes-v1")?)?,
        pack: derive_32(&salt, ikm, b"nerofs-dataset-pack-v1")?,
        keystore: derive_32(&salt, ikm, b"nerofs-dataset-keystore-v1")?,
    })
}

/// Derives a unique AES-256-GCM key and 96-bit nonce with an explicit HKDF `info` label for
/// strict cross-context domain separation.
///
/// # Errors
///
/// Returns [`ErrorKind::Io`] only if `aws-lc-rs` HKDF fails.
pub fn derive_labeled_aead(
    master_key: &SecretKey,
    salt: &[u8; KEY_LEN],
    info: &[u8],
) -> Result<(SecretKey, [u8; NONCE_LEN])> {
    let mut okm = [0u8; KEY_LEN + NONCE_LEN];
    hkdf_expand_into(salt, master_key, info, &mut okm)?;
    let mut key_bytes = [0u8; KEY_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    key_bytes.copy_from_slice(&okm[..KEY_LEN]);
    nonce.copy_from_slice(&okm[KEY_LEN..]);
    okm.zeroize();
    let key = SecretKey::from_bytes(key_bytes);
    key_bytes.zeroize();
    Ok((key, nonce))
}

/// Derives a unique AES-256-GCM key and 96-bit nonce for one chunk envelope (ADR-0014 D3).
///
/// # Errors
///
/// Returns [`ErrorKind::Io`] only if `aws-lc-rs` HKDF fails.
pub fn derive_chunk_aead(
    data_key: &SecretKey,
    chunk_salt: &[u8; KEY_LEN],
) -> Result<(SecretKey, [u8; NONCE_LEN])> {
    derive_labeled_aead(data_key, chunk_salt, b"nerofs chunk v1")
}

/// Seals `plaintext` with AES-256-GCM, returning `ciphertext || tag[16]`.
///
/// # Errors
///
/// Returns [`ErrorKind::Io`] if key construction or sealing fails.
pub fn aead_seal(
    key: &SecretKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key.as_bytes())
        .map_err(|_| Error::new(ErrorKind::Io, "invalid AES-256-GCM key"))?;
    let cipher = LessSafeKey::new(unbound);
    let mut buf = Vec::with_capacity(plaintext.len().saturating_add(16));
    buf.extend_from_slice(plaintext);
    cipher
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| Error::new(ErrorKind::Io, "AES-256-GCM seal failed"))?;
    Ok(buf)
}

/// Opens `ciphertext_and_tag` (`ciphertext || tag[16]`) with AES-256-GCM.
///
/// On authentication failure the scratch buffer is zeroized and [`ErrorKind::Corrupt`] is returned.
///
/// # Errors
///
/// Returns [`ErrorKind::Corrupt`] if authentication fails or input is shorter than the tag;
/// [`ErrorKind::Io`] only if key construction fails.
pub fn aead_open(
    key: &SecretKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "AES-256-GCM ciphertext shorter than authentication tag",
        ));
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key.as_bytes())
        .map_err(|_| Error::new(ErrorKind::Io, "invalid AES-256-GCM key"))?;
    let cipher = LessSafeKey::new(unbound);
    let mut buf = ciphertext_and_tag.to_vec();
    match cipher.open_in_place(
        Nonce::assume_unique_for_key(*nonce),
        Aad::from(aad),
        &mut buf,
    ) {
        Ok(plain) => {
            let len = plain.len();
            buf.truncate(len);
            Ok(buf)
        }
        Err(_) => {
            buf.zeroize();
            Err(Error::new(
                ErrorKind::Corrupt,
                "AES-256-GCM authentication failed",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both test vectors of the specification; they differ in the carry of the CMAC subkey.
    #[test]
    fn row_keys_follow_xaes_256_gcm() {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (key, aad, derived, sealed) in [
            (
                1,
                "",
                "c8612c9ed53fe43e8e005b828a1631a0bbcb6ab2f46514ec4f439fcfd0fa969b",
                "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
            ),
            (
                3,
                "c2sp.org/XAES-256-GCM",
                "e9c621d4cdd9b11b00a6427ad7e559aeedd66b3857646677748f8ca796cb3fd8",
                "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
            ),
        ] {
            let row = RowKey::new(&SecretKey::from_bytes([key; 32])).unwrap();
            let (k, n) = row.derive(b"ABCDEFGHIJKLMNOPQRSTUVWX").unwrap();
            assert_eq!(hex(k.as_bytes()), derived);
            assert_eq!(&n, b"MNOPQRSTUVWX");
            let ct = aead_seal(&k, &n, aad.as_bytes(), b"XAES-256-GCM").unwrap();
            assert_eq!(hex(&ct), sealed);
            assert_eq!(format!("{row:?}"), "RowKey([REDACTED])");
        }
    }
    use crate::rand::SeededRng;

    #[test]
    fn secret_key_debug_is_redacted() {
        let key = SecretKey::from_bytes([0x42; 32]);
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("42"));
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn domain_subkeys_are_distinct_and_domain_separated() {
        let mut rng = SeededRng::new(1);
        let k = DomainKey::random(&mut rng).unwrap();
        let d1 = DomainId::from_bytes([1; 16]);
        let d2 = DomainId::from_bytes([2; 16]);
        let s1 = derive_domain_subkeys(&k, d1, KeyEpoch::INITIAL).unwrap();
        let s2 = derive_domain_subkeys(&k, d2, KeyEpoch::INITIAL).unwrap();
        let s1_e1 = derive_domain_subkeys(&k, d1, KeyEpoch::new(1)).unwrap();

        assert_ne!(s1.data.as_bytes(), s1.tag.as_bytes());
        assert_ne!(s1.data.as_bytes(), s1.name.as_bytes());
        assert_ne!(s1.data.as_bytes(), s1.cdc.as_bytes());
        assert_ne!(s1.tag.as_bytes(), s1.name.as_bytes());
        assert_ne!(s1.data.as_bytes(), s2.data.as_bytes());
        assert_ne!(s1.tag.as_bytes(), s2.tag.as_bytes());
        assert_ne!(s1.data.as_bytes(), s1_e1.data.as_bytes());
        assert_ne!(s1.name.as_bytes(), s1_e1.name.as_bytes());
        // Per ADR-0014 D2, `tag` and `cdc` remain stable across `key_epoch` rotation.
        assert_eq!(s1.tag.as_bytes(), s1_e1.tag.as_bytes());
        assert_eq!(s1.cdc.as_bytes(), s1_e1.cdc.as_bytes());
    }

    #[test]
    fn aead_round_trip_and_aad_binding() {
        let mut rng = SeededRng::new(2);
        let master = SecretKey::random(&mut rng).unwrap();
        let salt = [7u8; 32];
        let (key, nonce) = derive_chunk_aead(&master, &salt).unwrap();
        let ct = aead_seal(&key, &nonce, b"header-a", b"secret payload").unwrap();
        assert_ne!(&ct[..14], b"secret payload");
        let pt = aead_open(&key, &nonce, b"header-a", &ct).unwrap();
        assert_eq!(pt, b"secret payload");
        assert_eq!(
            aead_open(&key, &nonce, b"header-b", &ct)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
        assert_eq!(
            aead_open(&key, &nonce, b"header-a", &[0u8; 8])
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );
    }
}
