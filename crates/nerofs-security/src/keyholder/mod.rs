// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Key holder abstraction and implementations (ADR-0014 D2/D7, Q2-06, WP-2.1a).
//!
//! A [`KeyHolder`] holds wrapping-epoch keys (`WEK_n`) outside NeroFS's data/metadata volumes.
//! NeroFS never persists an unwrapped `WEK_n` itself; it asks the holder to wrap/unwrap `K_ds`
//! and flat `K_d` records under `(dataset_id, wek_epoch)` with explicit AAD binding.

pub mod local_file;
pub mod openbao;

use std::collections::BTreeMap;
use std::sync::Mutex;

use nerofs_core::crypto::{SecretKey, Wek, aead_open, aead_seal, derive_labeled_aead};
use nerofs_core::id::{DatasetId, WekEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};

pub use local_file::{
    Fit, KeyCopies, KeyCopy, KeyCopyNote, KeyCopyPlace, KeyCopyPlan, KeyStoreFingerprint,
    LocalSealedKeyHolder, NoCopies, PassedOver, PendingKeyCopy,
};
pub use openbao::{
    LabHttpTransport, OpenBaoConfig, OpenBaoTransitKeyHolder, OpenBaoTransport, TlsHttpTransport,
};

/// Static capability statement of a [`KeyHolder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyHolderCaps {
    /// Short identifier recorded in erase receipts (for example `"local-sealed-file"`).
    pub kind: &'static str,
    /// Whether this holder can confirm permanent destruction of a `WEK_n`.
    ///
    /// When `false`, erase receipts MUST cap at `KeysDeleted` (ADR-0014 D7).
    pub can_confirm_destroy: bool,
}

/// Receipt returned by [`KeyHolder::destroy_wek`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyReceipt {
    /// True only if the holder confirmed the `WEK_n` is permanently destroyed.
    pub confirmed: bool,
    /// Holder kind string.
    pub holder_kind: String,
    /// Human-readable confirmation or limitation detail (never contains secret material).
    pub detail: String,
}

/// External or local wrapping-epoch key holder (ADR-0014 D2).
pub trait KeyHolder: Send + Sync {
    /// Capabilities of this holder.
    fn capabilities(&self) -> KeyHolderCaps;

    /// Creates a new `WEK_n` for `(dataset_id, epoch)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyExists`] if the epoch already exists, or [`ErrorKind::Io`] on
    /// transport/storage failure.
    fn create_wek(&self, dataset_id: DatasetId, epoch: WekEpoch, rng: &mut dyn Rng) -> Result<()>;

    /// Returns whether `(dataset_id, epoch)` currently exists in this holder.
    ///
    /// Changes nothing. `Ok(false)` means the holder answered that the key is absent; a holder that
    /// cannot tell returns an error, never `false`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] on storage/transport failure.
    fn wek_exists(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<bool>;

    /// Wraps `plaintext` (typically a 32-byte `K_ds` or `K_d`) under `(dataset_id, epoch)` bound
    /// to `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the epoch does not exist or was destroyed.
    fn wrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>>;

    /// Unwraps `wrapped` under `(dataset_id, epoch)` bound to `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the epoch does not exist or was destroyed;
    /// [`ErrorKind::Corrupt`] if authentication or AAD binding fails.
    fn unwrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<Vec<u8>>;

    /// Destroys `(dataset_id, epoch)` and returns a receipt describing whether destruction was
    /// confirmed.
    ///
    /// Repeatable. If the epoch is already absent, an earlier attempt may have failed half way: the
    /// holder may confirm only if it can rule out that key bytes were left behind.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] on storage/transport failure.
    fn destroy_wek(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<DestroyReceipt>;
}

/// Salt length prepended to locally wrapped key blobs.
pub(crate) const WRAP_SALT_LEN: usize = 32;

/// Wraps `plaintext` under `wek` with a fresh 32-byte salt (`salt[32] || aead_ct_tag`).
pub(crate) fn wrap_with_wek(
    wek: &Wek,
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut dyn Rng,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; WRAP_SALT_LEN];
    rng.fill_bytes(&mut salt)?;
    let (key, nonce) = derive_labeled_aead(wek.secret(), &salt, b"nerofs wrap v1")?;
    let ct = aead_seal(&key, &nonce, aad, plaintext)?;
    let mut out = Vec::with_capacity(WRAP_SALT_LEN + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Unwraps a blob produced by [`wrap_with_wek`].
pub(crate) fn unwrap_with_wek(wek: &Wek, aad: &[u8], wrapped: &[u8]) -> Result<Vec<u8>> {
    if wrapped.len() < WRAP_SALT_LEN + 16 {
        return Err(Error::new(ErrorKind::Corrupt, "wrapped key blob truncated"));
    }
    let mut salt = [0u8; WRAP_SALT_LEN];
    salt.copy_from_slice(&wrapped[..WRAP_SALT_LEN]);
    let (key, nonce) = derive_labeled_aead(wek.secret(), &salt, b"nerofs wrap v1")?;
    aead_open(&key, &nonce, aad, &wrapped[WRAP_SALT_LEN..])
}

/// In-memory destroy-capable key holder for unit, property, and crash tests.
#[derive(Debug, Default)]
pub struct MemoryKeyHolder {
    weks: Mutex<BTreeMap<(DatasetId, WekEpoch), Wek>>,
}

impl MemoryKeyHolder {
    /// Creates an empty in-memory holder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether `(dataset_id, epoch)` is currently live.
    #[must_use]
    pub fn has_wek(&self, dataset_id: DatasetId, epoch: WekEpoch) -> bool {
        self.weks
            .lock()
            .map(|m| m.contains_key(&(dataset_id, epoch)))
            .unwrap_or(false)
    }
}

impl KeyHolder for MemoryKeyHolder {
    fn capabilities(&self) -> KeyHolderCaps {
        KeyHolderCaps {
            kind: "memory-test",
            can_confirm_destroy: true,
        }
    }

    fn create_wek(&self, dataset_id: DatasetId, epoch: WekEpoch, rng: &mut dyn Rng) -> Result<()> {
        let mut map = self
            .weks
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "memory key holder lock poisoned"))?;
        let key = (dataset_id, epoch);
        if map.contains_key(&key) {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("WEK {dataset_id}:{epoch} already exists"),
            ));
        }
        let wek = Wek::from_secret(SecretKey::random(rng)?);
        map.insert(key, wek);
        Ok(())
    }

    fn wek_exists(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<bool> {
        let map = self
            .weks
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "memory key holder lock poisoned"))?;
        Ok(map.contains_key(&(dataset_id, epoch)))
    }

    fn wrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>> {
        let map = self
            .weks
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "memory key holder lock poisoned"))?;
        let wek = map.get(&(dataset_id, epoch)).ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("WEK {dataset_id}:{epoch} not found"),
            )
        })?;
        wrap_with_wek(wek, aad, plaintext, rng)
    }

    fn unwrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<Vec<u8>> {
        let map = self
            .weks
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "memory key holder lock poisoned"))?;
        let wek = map.get(&(dataset_id, epoch)).ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("WEK {dataset_id}:{epoch} not found"),
            )
        })?;
        unwrap_with_wek(wek, aad, wrapped)
    }

    fn destroy_wek(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<DestroyReceipt> {
        let mut map = self
            .weks
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "memory key holder lock poisoned"))?;
        // Dropping `Wek` zeroizes its key material immediately.
        let removed = map.remove(&(dataset_id, epoch)).is_some();
        Ok(DestroyReceipt {
            confirmed: true,
            holder_kind: "memory-test".to_owned(),
            detail: if removed {
                format!("WEK {dataset_id}:{epoch} evicted and zeroized")
            } else {
                format!("WEK {dataset_id}:{epoch} already absent")
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nerofs_core::rand::SeededRng;

    #[test]
    fn memory_holder_wrap_unwrap_and_destroy() {
        let mut rng = SeededRng::new(11);
        let holder = MemoryKeyHolder::new();
        let ds = DatasetId::from_bytes([1; 16]);
        let ep = WekEpoch::INITIAL;

        assert!(holder.capabilities().can_confirm_destroy);
        assert!(!holder.wek_exists(ds, ep).unwrap());
        holder.create_wek(ds, ep, &mut rng).unwrap();
        assert!(holder.has_wek(ds, ep));
        assert!(holder.wek_exists(ds, ep).unwrap());
        assert_eq!(
            holder.create_wek(ds, ep, &mut rng).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );

        let wrapped = holder
            .wrap(ds, ep, b"aad-1", b"32-byte-secret-key!", &mut rng)
            .unwrap();
        assert_eq!(
            holder.unwrap(ds, ep, b"aad-1", &wrapped).unwrap(),
            b"32-byte-secret-key!"
        );
        assert_eq!(
            holder
                .unwrap(ds, ep, b"aad-2", &wrapped)
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        let receipt = holder.destroy_wek(ds, ep).unwrap();
        assert!(receipt.confirmed);
        assert!(!holder.has_wek(ds, ep));
        assert_eq!(
            holder
                .unwrap(ds, ep, b"aad-1", &wrapped)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
    }
}
