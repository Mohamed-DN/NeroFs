// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Flat wrapped key store for encrypted datasets (ADR-0014 D2/D7, WP-2.1a).
//!
//! Stores:
//! - one wrapped dataset key `K_ds` under the current `WEK_n`,
//! - zero or more flat wrapped domain keys `K_d` (each wrapped directly under `WEK_n`, never
//!   under a parent domain key),
//! - permanent erase tombstones `(domain_id, erase_lsn, erased_at_ns)` (R2-01).
//!
//! During [`FlatKeyStore::roll_wek_and_erase_domains`], the new key store (with erased domain keys
//! dropped, tombstones recorded, and every surviving key rewrapped under `WEK_{n+1}`) is **durably
//! committed before** the holder is asked to destroy `WEK_n`. Thus a crash before commit keeps
//! `WEK_n` live, and a crash after commit leaves `WEK_{n+1}` live with erased domains permanently
//! unreadable.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use nerofs_core::crypto::{
    DatasetKey, DomainKey, KeyRecordHeader, KeyRecordKind, KeyStoreRecord, SecretKey,
    decode_key_record, encode_key_record,
};
use nerofs_core::format::{FormatStamp, FormatSupport};
use nerofs_core::id::{DatasetId, DomainId, KeyEpoch, Lsn, WekEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};
use zeroize::Zeroize;

use crate::keyholder::local_file::{atomic_write_private, check_private_dir, read_regular_private};
use crate::keyholder::{DestroyReceipt, KeyHolder};

const STORE_FILE: &str = "keystore.nfks";
const STORE_TMP: &str = "keystore.nfks.tmp";
const SNAPSHOT_MAGIC: [u8; 4] = *b"NFKB";
const SNAPSHOT_VERSION: u16 = 1;

const SNAPSHOT_STAMP_SUPPORT: FormatSupport = FormatSupport {
    min_version: SNAPSHOT_VERSION,
    max_version: SNAPSHOT_VERSION,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// Result of a [`FlatKeyStore::roll_wek_and_erase_domains`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollOutcome {
    /// Destroyed wrapping epoch (`WEK_n`).
    pub old_epoch: WekEpoch,
    /// Newly active wrapping epoch (`WEK_{n+1}`).
    pub new_epoch: WekEpoch,
    /// Number of surviving keys rewrapped (`1` for `K_ds` + surviving domains).
    pub rewrapped_keys: usize,
    /// Domains removed and tombstoned by this roll.
    pub erased_domains: Vec<DomainId>,
    /// Receipt from the key holder for destroying `WEK_n`.
    pub destroy_receipt: DestroyReceipt,
}

/// Flat key store holding wrapped keys and tombstones for one dataset.
#[derive(Debug, Clone)]
pub struct FlatKeyStore {
    dataset_id: DatasetId,
    current_epoch: WekEpoch,
    dataset_key: KeyStoreRecord,
    domains: BTreeMap<DomainId, KeyStoreRecord>,
    tombstones: BTreeMap<DomainId, KeyStoreRecord>,
    dir: Option<PathBuf>,
}

impl FlatKeyStore {
    /// Initializes a brand-new encrypted dataset key store with `WEK_1` and wrapped `K_ds`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::PermissionDenied`] if `dir` is not private, or key-holder/I/O errors.
    pub fn init(
        dataset_id: DatasetId,
        holder: &dyn KeyHolder,
        dir: Option<PathBuf>,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        if let Some(ref d) = dir {
            check_private_dir(d)?;
        }
        let epoch = WekEpoch::INITIAL;
        holder.create_wek(dataset_id, epoch, rng)?;
        let k_ds = DatasetKey::random(rng)?;
        let header = KeyRecordHeader {
            kind: KeyRecordKind::DatasetKey,
            dataset_id,
            domain_id: DomainId::ZERO,
            wek_epoch: epoch,
            key_epoch: KeyEpoch::INITIAL,
        };
        let wrapped = holder.wrap(
            dataset_id,
            epoch,
            &header.aad_bytes(),
            k_ds.secret().as_bytes(),
            rng,
        )?;
        let store = Self {
            dataset_id,
            current_epoch: epoch,
            dataset_key: KeyStoreRecord::dataset_key(dataset_id, epoch, wrapped),
            domains: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            dir,
        };
        if let Err(e) = store.persist() {
            let _ = holder.destroy_wek(dataset_id, epoch);
            return Err(e);
        }
        Ok(store)
    }

    /// Loads an existing key store from a private directory.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Corrupt`] on bad framing or mismatched dataset ids.
    pub fn open(dataset_id: DatasetId, dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        check_private_dir(&dir)?;
        let bytes = read_regular_private(&dir.join(STORE_FILE))?;
        let mut store = Self::decode_snapshot(&bytes)?;
        if store.dataset_id != dataset_id {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "key store dataset_id mismatch",
            ));
        }
        store.dir = Some(dir);
        Ok(store)
    }

    /// Dataset id owning this store.
    #[must_use]
    pub const fn dataset_id(&self) -> DatasetId {
        self.dataset_id
    }

    /// Active wrapping epoch `WEK_n`.
    #[must_use]
    pub const fn current_epoch(&self) -> WekEpoch {
        self.current_epoch
    }

    /// Returns whether `domain_id` has a live wrapped key.
    #[must_use]
    pub fn has_live_domain(&self, domain_id: DomainId) -> bool {
        self.domains.contains_key(&domain_id)
    }

    /// Returns whether `domain_id` has been permanently tombstoned.
    #[must_use]
    pub fn is_tombstoned(&self, domain_id: DomainId) -> bool {
        self.tombstones.contains_key(&domain_id)
    }

    /// Creates a new flat erase domain wrapped under the current `WEK_n`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyExists`] if `domain_id` already exists or is tombstoned.
    pub fn create_domain(
        &mut self,
        domain_id: DomainId,
        holder: &dyn KeyHolder,
        rng: &mut dyn Rng,
    ) -> Result<KeyEpoch> {
        if domain_id == DomainId::ZERO {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "DomainId::ZERO is reserved for dataset-level records",
            ));
        }
        if self.domains.contains_key(&domain_id) || self.tombstones.contains_key(&domain_id) {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("domain {domain_id} already exists or is tombstoned"),
            ));
        }
        let k_d = DomainKey::random(rng)?;
        let key_epoch = KeyEpoch::INITIAL;
        let header = KeyRecordHeader {
            kind: KeyRecordKind::DomainKey,
            dataset_id: self.dataset_id,
            domain_id,
            wek_epoch: self.current_epoch,
            key_epoch,
        };
        let wrapped = holder.wrap(
            self.dataset_id,
            self.current_epoch,
            &header.aad_bytes(),
            k_d.secret().as_bytes(),
            rng,
        )?;
        let rec = KeyStoreRecord::domain_key(
            self.dataset_id,
            domain_id,
            self.current_epoch,
            key_epoch,
            wrapped,
        );
        self.domains.insert(domain_id, rec);
        if let Err(e) = self.persist() {
            self.domains.remove(&domain_id);
            return Err(e);
        }
        Ok(key_epoch)
    }

    /// Unwraps the dataset key `K_ds` using `holder`.
    ///
    /// # Errors
    ///
    /// Returns key-holder errors or [`ErrorKind::Corrupt`] if unwrapped length is not 32 bytes.
    pub fn unwrap_dataset_key(&self, holder: &dyn KeyHolder) -> Result<DatasetKey> {
        let mut raw = holder.unwrap(
            self.dataset_id,
            self.dataset_key.header.wek_epoch,
            &self.dataset_key.header.aad_bytes(),
            &self.dataset_key.wrapped_key,
        )?;
        let key = secret_from_vec(&mut raw)?;
        Ok(DatasetKey::from_secret(key))
    }

    /// Unwraps a live erase-domain key `K_d` using `holder`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the domain is absent or erased.
    pub fn unwrap_domain_key(
        &self,
        domain_id: DomainId,
        holder: &dyn KeyHolder,
    ) -> Result<DomainKey> {
        if self.tombstones.contains_key(&domain_id) {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("domain {domain_id} was erased"),
            ));
        }
        let rec = self.domains.get(&domain_id).ok_or_else(|| {
            Error::new(ErrorKind::NotFound, format!("domain {domain_id} not found"))
        })?;
        let mut raw = holder.unwrap(
            self.dataset_id,
            rec.header.wek_epoch,
            &rec.header.aad_bytes(),
            &rec.wrapped_key,
        )?;
        let key = secret_from_vec(&mut raw)?;
        Ok(DomainKey::from_secret(key))
    }

    /// Removes `erased` domains, records their tombstones, rolls `WEK_n` -> `WEK_{n+1}`, rewraps
    /// `K_ds` and every surviving `K_d`, commits the new store durably, and ONLY THEN destroys
    /// `WEK_n` (ADR-0014 D7).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidArgument`] on epoch overflow; leaves `self` unchanged if
    /// commit fails before `destroy_wek`.
    pub fn roll_wek_and_erase_domains(
        &mut self,
        erased: &[DomainId],
        erase_lsn: Lsn,
        erased_at_ns: u64,
        holder: &dyn KeyHolder,
        rng: &mut dyn Rng,
    ) -> Result<RollOutcome> {
        let old_epoch = self.current_epoch;
        let new_epoch = old_epoch
            .checked_next()
            .ok_or_else(|| Error::new(ErrorKind::InvalidArgument, "WEK epoch space exhausted"))?;
        let erase_set: BTreeSet<DomainId> = erased.iter().copied().collect();

        // 1. Unwrap K_ds and all surviving K_d under WEK_n (before creating or modifying anything).
        let k_ds = self.unwrap_dataset_key(holder)?;
        let mut survivors = Vec::new();
        for (dom_id, rec) in &self.domains {
            if !erase_set.contains(dom_id) {
                let k_d = self.unwrap_domain_key(*dom_id, holder)?;
                survivors.push((*dom_id, rec.header.key_epoch, k_d));
            }
        }

        // 2. Create a fresh WEK_{new_epoch}, skipping any orphaned epoch left by an earlier crash
        //    before persist (so retries never wedge on AlreadyExists).
        let mut candidate = new_epoch;
        let new_epoch = loop {
            match holder.create_wek(self.dataset_id, candidate, rng) {
                Ok(()) => break candidate,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    candidate = candidate.checked_next().ok_or_else(|| {
                        Error::new(ErrorKind::InvalidArgument, "WEK epoch space exhausted")
                    })?;
                }
                Err(e) => return Err(e),
            }
        };
        let new_ds_header = KeyRecordHeader {
            kind: KeyRecordKind::DatasetKey,
            dataset_id: self.dataset_id,
            domain_id: DomainId::ZERO,
            wek_epoch: new_epoch,
            key_epoch: KeyEpoch::INITIAL,
        };
        let new_ds_wrapped = match holder.wrap(
            self.dataset_id,
            new_epoch,
            &new_ds_header.aad_bytes(),
            k_ds.secret().as_bytes(),
            rng,
        ) {
            Ok(w) => w,
            Err(e) => {
                let _ = holder.destroy_wek(self.dataset_id, new_epoch);
                return Err(e);
            }
        };
        let new_ds_rec = KeyStoreRecord::dataset_key(self.dataset_id, new_epoch, new_ds_wrapped);

        let mut new_domains = BTreeMap::new();
        for (dom_id, key_epoch, k_d) in survivors {
            let hdr = KeyRecordHeader {
                kind: KeyRecordKind::DomainKey,
                dataset_id: self.dataset_id,
                domain_id: dom_id,
                wek_epoch: new_epoch,
                key_epoch,
            };
            let wrapped = match holder.wrap(
                self.dataset_id,
                new_epoch,
                &hdr.aad_bytes(),
                k_d.secret().as_bytes(),
                rng,
            ) {
                Ok(w) => w,
                Err(e) => {
                    let _ = holder.destroy_wek(self.dataset_id, new_epoch);
                    return Err(e);
                }
            };
            new_domains.insert(
                dom_id,
                KeyStoreRecord::domain_key(self.dataset_id, dom_id, new_epoch, key_epoch, wrapped),
            );
        }

        // 3. Record tombstones and atomically commit the new store BEFORE destroying WEK_n.
        let mut new_tombstones = self.tombstones.clone();
        let mut erased_domains = Vec::new();
        for dom_id in erase_set {
            if self.domains.contains_key(&dom_id) || !new_tombstones.contains_key(&dom_id) {
                new_tombstones.insert(
                    dom_id,
                    KeyStoreRecord::tombstone(
                        self.dataset_id,
                        dom_id,
                        new_epoch,
                        erase_lsn,
                        erased_at_ns,
                    ),
                );
                erased_domains.push(dom_id);
            }
        }
        let next_store = Self {
            dataset_id: self.dataset_id,
            current_epoch: new_epoch,
            dataset_key: new_ds_rec,
            domains: new_domains,
            tombstones: new_tombstones,
            dir: self.dir.clone(),
        };
        if let Err(e) = next_store.persist() {
            let _ = holder.destroy_wek(self.dataset_id, new_epoch);
            return Err(e);
        }
        let rewrapped_keys = 1 + next_store.domains.len();
        *self = next_store;

        // 4. Destroy WEK_n only after WEK_{n+1} key store is durable.
        let destroy_receipt = holder.destroy_wek(self.dataset_id, old_epoch)?;
        Ok(RollOutcome {
            old_epoch,
            new_epoch,
            rewrapped_keys,
            erased_domains,
            destroy_receipt,
        })
    }

    /// Serialises the complete key store (for atomic disk commit or backup/restore testing).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidArgument`] if record encoding fails.
    pub fn encode_snapshot(&self) -> Result<Vec<u8>> {
        let total_records = 1 + self.domains.len() + self.tombstones.len();
        let count = u32::try_from(total_records)
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "too many key-store records"))?;
        let mut out =
            Vec::with_capacity(4 + FormatStamp::ENCODED_LEN + 16 + 8 + 4 + total_records * 128);
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.extend_from_slice(&FormatStamp::current(SNAPSHOT_STAMP_SUPPORT).encode());
        out.extend_from_slice(&self.dataset_id.to_bytes());
        out.extend_from_slice(&self.current_epoch.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        for rec in std::iter::once(&self.dataset_key)
            .chain(self.domains.values())
            .chain(self.tombstones.values())
        {
            let enc = encode_key_record(rec)?;
            let len = u32::try_from(enc.len())
                .map_err(|_| Error::new(ErrorKind::InvalidArgument, "record length overflow"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&enc);
        }
        Ok(out)
    }

    /// Decodes a snapshot produced by [`Self::encode_snapshot`] (in-memory, no `dir` bound).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Corrupt`] or [`ErrorKind::UnsupportedFormat`] on invalid input.
    pub fn decode_snapshot(bytes: &[u8]) -> Result<Self> {
        const STAMP_END: usize = 4 + FormatStamp::ENCODED_LEN;
        const HDR: usize = STAMP_END + 16 + 8 + 4;
        if bytes.len() < HDR {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "key store snapshot truncated",
            ));
        }
        if bytes[0..4] != SNAPSHOT_MAGIC {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "key store snapshot magic mismatch",
            ));
        }
        let stamp = FormatStamp::decode(&bytes[4..STAMP_END])?;
        let _ = stamp.check(SNAPSHOT_STAMP_SUPPORT)?;
        let mut ds = [0u8; 16];
        ds.copy_from_slice(&bytes[STAMP_END..STAMP_END + 16]);
        let dataset_id = DatasetId::from_bytes(ds);
        let ep_off = STAMP_END + 16;
        let current_epoch = WekEpoch::from_be_bytes([
            bytes[ep_off],
            bytes[ep_off + 1],
            bytes[ep_off + 2],
            bytes[ep_off + 3],
            bytes[ep_off + 4],
            bytes[ep_off + 5],
            bytes[ep_off + 6],
            bytes[ep_off + 7],
        ]);
        let cnt_off = ep_off + 8;
        let count = u32::from_be_bytes([
            bytes[cnt_off],
            bytes[cnt_off + 1],
            bytes[cnt_off + 2],
            bytes[cnt_off + 3],
        ]) as usize;
        let mut pos = HDR;
        let mut dataset_key = None;
        let mut domains = BTreeMap::new();
        let mut tombstones = BTreeMap::new();
        for _ in 0..count {
            if bytes.len().saturating_sub(pos) < 4 {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "key store record length truncated",
                ));
            }
            let len =
                u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                    as usize;
            pos += 4;
            if bytes.len().saturating_sub(pos) < len {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "key store record body truncated",
                ));
            }
            let rec = decode_key_record(&bytes[pos..pos + len])?;
            pos += len;
            if rec.header.dataset_id != dataset_id {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "key store record belongs to another dataset",
                ));
            }
            match rec.header.kind {
                KeyRecordKind::DatasetKey => {
                    if rec.header.wek_epoch != current_epoch {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "DatasetKey wek_epoch does not match snapshot current_epoch",
                        ));
                    }
                    if dataset_key.is_some() {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "duplicate DatasetKey record",
                        ));
                    }
                    dataset_key = Some(rec);
                }
                KeyRecordKind::DomainKey => {
                    if rec.header.wek_epoch != current_epoch {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "DomainKey wek_epoch does not match snapshot current_epoch",
                        ));
                    }
                    let id = rec.header.domain_id;
                    if domains.contains_key(&id) || tombstones.contains_key(&id) {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "duplicate or tombstoned DomainKey record",
                        ));
                    }
                    domains.insert(id, rec);
                }
                KeyRecordKind::Tombstone => {
                    let id = rec.header.domain_id;
                    if tombstones.contains_key(&id) || domains.contains_key(&id) {
                        return Err(Error::new(
                            ErrorKind::Corrupt,
                            "duplicate or live-overlapping Tombstone record",
                        ));
                    }
                    tombstones.insert(id, rec);
                }
            }
        }
        if pos != bytes.len() {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "trailing bytes in key store snapshot",
            ));
        }
        let dataset_key = dataset_key
            .ok_or_else(|| Error::new(ErrorKind::Corrupt, "missing DatasetKey record"))?;
        Ok(Self {
            dataset_id,
            current_epoch,
            dataset_key,
            domains,
            tombstones,
            dir: None,
        })
    }

    fn persist(&self) -> Result<()> {
        let Some(ref dir) = self.dir else {
            return Ok(());
        };
        let bytes = self.encode_snapshot()?;
        atomic_write_private(dir, STORE_FILE, STORE_TMP, &bytes)
    }
}

fn secret_from_vec(raw: &mut Vec<u8>) -> Result<SecretKey> {
    if raw.len() != 32 {
        raw.zeroize();
        return Err(Error::new(
            ErrorKind::Corrupt,
            "unwrapped key is not 32 bytes",
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw[..32]);
    raw.zeroize();
    let key = SecretKey::from_bytes(arr);
    arr.zeroize();
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyholder::MemoryKeyHolder;
    use nerofs_core::rand::SeededRng;

    #[test]
    fn roll_wek_destroys_old_backup_reachability_and_preserves_survivors() {
        let mut rng = SeededRng::new(100);
        let holder = MemoryKeyHolder::new();
        let ds = DatasetId::from_bytes([0x01; 16]);
        let dom_a = DomainId::from_bytes([0xaa; 16]);
        let dom_b = DomainId::from_bytes([0xbb; 16]);

        let mut store = FlatKeyStore::init(ds, &holder, None, &mut rng).unwrap();
        store.create_domain(dom_a, &holder, &mut rng).unwrap();
        store.create_domain(dom_b, &holder, &mut rng).unwrap();

        let ds_key_before = store.unwrap_dataset_key(&holder).unwrap();
        let dom_b_before = store.unwrap_domain_key(dom_b, &holder).unwrap();

        // Take a backup snapshot BEFORE erasing dom_a.
        let old_backup = store.encode_snapshot().unwrap();

        let outcome = store
            .roll_wek_and_erase_domains(&[dom_a], Lsn::new(77), 123_456, &holder, &mut rng)
            .unwrap();
        assert_eq!(outcome.old_epoch, WekEpoch::new(1));
        assert_eq!(outcome.new_epoch, WekEpoch::new(2));
        assert_eq!(outcome.rewrapped_keys, 2); // K_ds + dom_b
        assert_eq!(outcome.erased_domains, vec![dom_a]);
        assert!(outcome.destroy_receipt.confirmed);

        // Surviving keys keep the exact same key material across WEK roll.
        assert_eq!(
            store
                .unwrap_dataset_key(&holder)
                .unwrap()
                .secret()
                .as_bytes(),
            ds_key_before.secret().as_bytes()
        );
        assert_eq!(
            store
                .unwrap_domain_key(dom_b, &holder)
                .unwrap()
                .secret()
                .as_bytes(),
            dom_b_before.secret().as_bytes()
        );
        // Erased domain is gone and tombstoned.
        assert!(!store.has_live_domain(dom_a));
        assert!(store.is_tombstoned(dom_a));
        assert_eq!(
            store.unwrap_domain_key(dom_a, &holder).unwrap_err().kind(),
            ErrorKind::NotFound
        );

        // Old backup snapshot cannot unwrap ANYTHING once WEK_1 is destroyed.
        let restored_old = FlatKeyStore::decode_snapshot(&old_backup).unwrap();
        assert_eq!(
            restored_old.unwrap_dataset_key(&holder).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            restored_old
                .unwrap_domain_key(dom_a, &holder)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            restored_old
                .unwrap_domain_key(dom_b, &holder)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
    }

    #[test]
    fn on_disk_persistence_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut rng = SeededRng::new(202);
        let holder = MemoryKeyHolder::new();
        let ds = DatasetId::from_bytes([0x02; 16]);
        let dom = DomainId::from_bytes([0xcc; 16]);

        let mut store =
            FlatKeyStore::init(ds, &holder, Some(dir.path().to_path_buf()), &mut rng).unwrap();
        store.create_domain(dom, &holder, &mut rng).unwrap();
        let k_before = store.unwrap_domain_key(dom, &holder).unwrap();
        drop(store);

        let reopened = FlatKeyStore::open(ds, dir.path()).unwrap();
        assert_eq!(
            reopened
                .unwrap_domain_key(dom, &holder)
                .unwrap()
                .secret()
                .as_bytes(),
            k_before.secret().as_bytes()
        );
    }

    #[test]
    fn roll_skips_orphaned_wek_epoch_from_prior_crash() {
        let mut rng = SeededRng::new(303);
        let holder = MemoryKeyHolder::new();
        let ds = DatasetId::from_bytes([0x03; 16]);
        let dom_a = DomainId::from_bytes([0x11; 16]);
        let dom_b = DomainId::from_bytes([0x22; 16]);

        let mut store = FlatKeyStore::init(ds, &holder, None, &mut rng).unwrap();
        store.create_domain(dom_a, &holder, &mut rng).unwrap();
        store.create_domain(dom_b, &holder, &mut rng).unwrap();
        let b_key = store.unwrap_domain_key(dom_b, &holder).unwrap();

        // Simulate a crash that left an orphaned WEK_2 in the holder while keystore stayed at WEK_1.
        holder.create_wek(ds, WekEpoch::new(2), &mut rng).unwrap();

        let outcome = store
            .roll_wek_and_erase_domains(&[dom_a], Lsn::new(9), 1000, &holder, &mut rng)
            .unwrap();
        assert_eq!(outcome.old_epoch, WekEpoch::new(1));
        assert_eq!(outcome.new_epoch, WekEpoch::new(3));
        assert!(!holder.has_wek(ds, WekEpoch::new(1)));
        assert_eq!(
            store
                .unwrap_domain_key(dom_b, &holder)
                .unwrap()
                .secret()
                .as_bytes(),
            b_key.secret().as_bytes()
        );
    }
}
