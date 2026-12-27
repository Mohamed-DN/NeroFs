// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The overlay (`WP-1.5.md` §4.2, R-1.5-7): records that are logged but not yet applied, and the
//! merged view every read uses.
//!
//! The overlay holds each pending record once (`Arc<Record>`) and indexes it three ways: the
//! newest pending value of every engine key it touches, the pending records per inode that has a
//! data effect (for reads of file bytes), and the queue the applier takes batches from. Readers
//! take the overlay read lock, then an engine snapshot, then apply overlay entries on top. The
//! applier commits a batch to the engine first and prunes it here afterwards, so a reader never
//! misses a change; it may see an applied change twice, with equal values.
//!
//! Pruning removes exactly the keys and inode entries of the pruned records whose newest pending
//! LSN is the pruned one, so its cost is proportional to the batch, not to the overlay.

use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;
use std::sync::Arc;

use nerofs_core::id::{DomainId, InodeId, KeyEpoch, Lsn};
use nerofs_core::principal::Principal;
use nerofs_core::time::MonoInstant;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::acl::Acl;
use nerofs_metadata::engine::{Entry, ReadTxn, bounds_valid};
use nerofs_metadata::erase::{
    DomainRoot, EraseJob, domain_root_key, erase_job_key, erase_job_range, parse_erase_job_key,
};
use nerofs_metadata::schema::{
    CookieEntry, Dirent, DomainRecord, EncryptedCookieEntry, EncryptedDirent, FileType,
    InodeRecord, KeyRange, NAME_PAD_BUCKET, NameBinding, QuotaLimits, XattrValue, acl_key,
    alloc_key, casefold_key, checkpoint_key, cookie_key, cookie_range, directory_ranges,
    dirent_key, domain_key, domain_range, drained_key, encode_data_lsn, encode_drained_lsn,
    encode_limit, encrypted_casefold_key, encrypted_dirent_key, encrypted_xattr_key,
    fold_name_bytes, format_key, inode_key, open_domain_name, open_domain_symlink, open_meta_value,
    orphan_key, parse_cookie_key, parse_domain_key, profile_key, remote_pack_key, seal_domain_name,
    seal_domain_symlink, seal_domain_xattr, seal_meta_value, snapshot_key, validate_nfdv_header,
    xattr_key,
};
use nerofs_metadata::snapshot::{snapshot_domain_key, snapshot_global_key};

use super::quota;
use crate::crypto::DatasetCrypto;
use crate::record::{self, CreateAclKind, EngineEffect, Record, record_domain};

/// One data effect of a record, borrowing the record's bytes (mirrors
/// [`record::effects`]`(..).data`, without copying WRITE data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DataOp<'a> {
    /// Create the file in the erase domain of its inode, or truncate it to 0.
    Create(InodeId, DomainId),
    /// Write bytes at an offset.
    Write(InodeId, u64, &'a [u8]),
    /// Set the file size.
    Truncate(InodeId, u64),
    /// Remove the file.
    Remove(InodeId),
    /// Punch a sparse hole `[offset, offset + len)`.
    PunchHole(InodeId, u64, u64),
}

impl DataOp<'_> {
    pub(crate) const fn id(&self) -> InodeId {
        match *self {
            Self::Create(id, _)
            | Self::Write(id, ..)
            | Self::Truncate(id, _)
            | Self::Remove(id)
            | Self::PunchHole(id, ..) => id,
        }
    }
}

/// The data effects of `r` in application order.
pub(crate) fn data_ops(r: &Record) -> Vec<DataOp<'_>> {
    match r.inner() {
        Record::Create(e) => vec![DataOp::Create(e.child, e.child_inode.domain_id)],
        Record::CreateWithAcl(e) if e.kind == CreateAclKind::Create => {
            vec![DataOp::Create(e.entry.child, e.entry.child_inode.domain_id)]
        }
        // A regular file's host file goes with its last name (R-MB3-23); a survivor keeps it.
        Record::Unlink(e) if e.survivor.is_none() && e.victim_type == FileType::Regular => {
            vec![DataOp::Remove(e.victim)]
        }
        Record::ReclaimOrphan { id } => vec![DataOp::Remove(*id)],
        Record::Rename(e) => match &e.replaced {
            Some(rep) if rep.survivor.is_none() && rep.file_type == FileType::Regular => {
                vec![DataOp::Remove(rep.id)]
            }
            _ => Vec::new(),
        },
        Record::CasefoldRename { rename: e, .. } => match &e.replaced {
            Some(rep) if rep.survivor.is_none() && rep.file_type == FileType::Regular => {
                vec![DataOp::Remove(rep.id)]
            }
            _ => Vec::new(),
        },
        Record::Setattr(e) if e.size_changed => vec![DataOp::Truncate(e.id, e.inode.size)],
        Record::SetattrAcl(e) if e.attrs.size_changed => {
            vec![DataOp::Truncate(e.attrs.id, e.attrs.inode.size)]
        }
        Record::Write(e) => vec![DataOp::Write(e.id, e.offset, &e.data)],
        Record::PunchHole(e) => vec![DataOp::PunchHole(e.id, e.offset, e.len)],
        Record::Init { .. }
        | Record::SetProfile { .. }
        | Record::Alloc { .. }
        | Record::Mkdir(_)
        | Record::Symlink(_)
        | Record::Mknod(_)
        | Record::Link(_)
        | Record::Unlink(_)
        | Record::OrphanUnlink(_)
        | Record::Rmdir(_)
        | Record::Setattr(_)
        | Record::SetXattr(_)
        | Record::RemoveXattr(_)
        | Record::SetAcl(_)
        | Record::DeleteAcl(_)
        | Record::SetattrAcl(_)
        | Record::CreateWithAcl(_)
        | Record::SetDomain(_)
        | Record::EraseRequest(_)
        | Record::EraseCancel(_)
        | Record::Erase(_)
        | Record::EraseProgress(_)
        | Record::RemoteCommit(_)
        | Record::RemoteGc(_)
        | Record::SnapshotCreate(_)
        | Record::SnapshotDelete(_)
        | Record::SnapshotRestore { .. }
        | Record::SnapshotSeal(_)
        | Record::SnapshotKeep(_)
        | Record::SetQuotaAccounting { .. }
        | Record::SetQuota { .. }
        // Never the inner record of anything.
        | Record::Charged { .. } => Vec::new(),
    }
}

/// The engine effects of `r` in application order (as [`record::effects`], without copying the
/// data of a WRITE).
pub(crate) fn engine_effects(r: &Record) -> Vec<EngineEffect> {
    match r {
        Record::Write(w) => vec![EngineEffect::PutInode(w.id, w.inode.encode())],
        Record::Charged { rows, inner } => {
            let mut effects = engine_effects(inner);
            effects.extend(record::usage_effects(rows));
            effects
        }
        _ => record::effects(r).engine,
    }
}

/// The stored form of a dataset-level metadata value: sealed for `key` on an encrypted dataset.
pub(crate) fn seal_value(
    crypto: Option<&DatasetCrypto>,
    key: &[u8],
    plain: Vec<u8>,
) -> Result<Vec<u8>> {
    match crypto {
        Some(c) => {
            c.with_rng(|rng| seal_meta_value(c.dataset_subkeys(), c.dataset_id(), key, &plain, rng))
        }
        None => Ok(plain),
    }
}

/// The reverse of [`seal_value`].
pub(crate) fn open_value(
    crypto: Option<&DatasetCrypto>,
    key: &[u8],
    stored: Vec<u8>,
) -> Result<Vec<u8>> {
    match crypto {
        Some(c) => open_meta_value(c.dataset_subkeys(), c.dataset_id(), key, &stored),
        None => Ok(stored),
    }
}

/// One engine key with its new value (`None` = delete).
pub(crate) type Kv = (Vec<u8>, Option<Vec<u8>>);

/// Whether the key of `domain` was erased, so that names and values sealed with it are out of reach.
pub(crate) fn is_erased(crypto: Option<&DatasetCrypto>, domain: DomainId) -> Result<bool> {
    crypto.map_or(Ok(false), |c| c.is_domain_erased(domain))
}

/// The put of a row whose value is sealed under the dataset key, if there is one.
fn sealed_row(key: Vec<u8>, plain: Vec<u8>, crypto: Option<&DatasetCrypto>) -> Result<Kv> {
    let value = match crypto {
        Some(c) => c.with_rng(|rng| {
            seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &plain, rng)
        })?,
        None => plain,
    };
    Ok((key, Some(value)))
}

/// The keys and values (`None` = delete) of one engine effect: one, two for a directory entry
/// (the `D` key and its `R` cookie-index key), or three when `casefold` maintains `C`. None for an
/// entry or attribute of an erased domain, which only the replay of an old backup meets: the purge
/// removes what is stored of it.
pub(crate) fn effect_kvs(
    e: &EngineEffect,
    crypto: Option<&DatasetCrypto>,
    casefold: bool,
) -> Result<Vec<Kv>> {
    if let EngineEffect::PutDirent { parent_domain, .. }
    | EngineEffect::DeleteDirent { parent_domain, .. } = e
        && is_erased(crypto, *parent_domain)?
    {
        return Ok(Vec::new());
    }
    if let EngineEffect::PutXattr { domain_id, .. } | EngineEffect::DeleteXattr { domain_id, .. } =
        e
        && is_erased(crypto, *domain_id)?
    {
        return Ok(Vec::new());
    }
    Ok(match e {
        EngineEffect::PutFormat(v) => vec![(format_key(), Some(v.clone()))],
        EngineEffect::PutProfile(v) => {
            let key = profile_key();
            let val = if let Some(c) = crypto {
                c.with_rng(|rng| {
                    seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, v, rng)
                })?
            } else {
                v.clone()
            };
            vec![(key, Some(val))]
        }
        // Range rebuild/clear handled inside `apply.rs` on the write txn.
        EngineEffect::RebuildCasefoldIndex(_) | EngineEffect::RebuildQuota(_) => Vec::new(),
        EngineEffect::PutQuotaUsage(subject, usage) => {
            vec![quota::usage_kv(*subject, Some(usage), crypto)?]
        }
        EngineEffect::DeleteQuotaUsage(subject) => {
            vec![quota::usage_kv(*subject, None, crypto)?]
        }
        EngineEffect::PutQuotaLimits(subject, limits) => {
            vec![quota::limits_kv(*subject, limits, crypto)?]
        }
        EngineEffect::DeleteQuotaLimits(subject) => {
            vec![quota::limits_kv(*subject, &QuotaLimits::default(), crypto)?]
        }
        EngineEffect::PutDomain(dom, v) => {
            vec![sealed_row(domain_key(*dom), v.clone(), crypto)?]
        }
        EngineEffect::PutDomainRoot(domain, root) => {
            vec![sealed_row(domain_root_key(*domain), root.encode(), crypto)?]
        }
        EngineEffect::PutEraseJob(job) => {
            vec![sealed_row(erase_job_key(job.id), job.encode()?, crypto)?]
        }
        EngineEffect::PutAllocLimit(l) => vec![(alloc_key(), Some(encode_limit(*l).to_vec()))],
        EngineEffect::PutCheckpoint(k) => vec![(
            checkpoint_key(),
            Some(encode_data_lsn(Lsn::new(*k)).to_vec()),
        )],
        EngineEffect::PutDrained(w) => vec![(
            drained_key(),
            Some(encode_drained_lsn(Lsn::new(*w)).to_vec()),
        )],
        EngineEffect::PutRemotePack(meta) => {
            let key = remote_pack_key(meta.pack_id);
            let encoded = meta.encode()?;
            let val = if let Some(c) = crypto {
                c.with_rng(|rng| {
                    seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &encoded, rng)
                })?
            } else {
                encoded
            };
            vec![(key, Some(val))]
        }
        EngineEffect::PutSnapshot(rec) => {
            let key = snapshot_key(rec.snapshot_id);
            let val = seal_value(crypto, &key, rec.encode()?)?;
            vec![(key, Some(val))]
        }
        EngineEffect::PutSnapshotGlobal(state) => {
            let key = snapshot_global_key();
            let val = seal_value(crypto, &key, state.encode().to_vec())?;
            vec![(key, Some(val))]
        }
        EngineEffect::PutSnapshotDomain(id, domain, root) => {
            let key = snapshot_domain_key(*id, *domain);
            let val = seal_value(crypto, &key, root.encode().to_vec())?;
            vec![(key, Some(val))]
        }
        EngineEffect::DeleteRemotePack(pack_id) => vec![(remote_pack_key(*pack_id), None)],
        EngineEffect::PutXattr {
            ino,
            domain_id,
            key_epoch,
            ns,
            name,
            value,
        } => {
            let encoded = XattrValue {
                name: name.clone(),
                value: value.clone(),
            }
            .encode()?;
            if let Some(c) = crypto {
                let sub = c.domain_subkeys(*domain_id, *key_epoch)?;
                let key = encrypted_xattr_key(*ino, ns.as_u8(), &sub.name, name);
                let val = c.with_rng(|rng| {
                    seal_domain_xattr(
                        &sub.data,
                        c.dataset_id(),
                        *domain_id,
                        *key_epoch,
                        *ino,
                        ns.as_u8(),
                        &encoded,
                        rng,
                    )
                })?;
                vec![(key, Some(val))]
            } else {
                vec![(xattr_key(*ino, ns.as_u8(), name)?, Some(encoded))]
            }
        }
        EngineEffect::DeleteXattr {
            ino,
            domain_id,
            key_epoch,
            ns,
            name,
        } => {
            let key = if let Some(c) = crypto {
                let sub = c.domain_subkeys(*domain_id, *key_epoch)?;
                encrypted_xattr_key(*ino, ns.as_u8(), &sub.name, name)
            } else {
                xattr_key(*ino, ns.as_u8(), name)?
            };
            vec![(key, None)]
        }
        // Range delete handled inside `apply::apply_kvs_with_effects` on the write txn.
        EngineEffect::DeleteAllXattrs(_) => Vec::new(),
        EngineEffect::PutAcl(ino, acl) => {
            let key = acl_key(*ino);
            let plain = acl.encode()?;
            let val = if let Some(c) = crypto {
                c.with_rng(|rng| {
                    seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &plain, rng)
                })?
            } else {
                plain
            };
            vec![(key, Some(val))]
        }
        EngineEffect::DeleteAcl(ino) => vec![(acl_key(*ino), None)],
        EngineEffect::PutOrphan(ino) => vec![(orphan_key(*ino), Some(Vec::new()))],
        EngineEffect::DeleteOrphan(ino) => vec![(orphan_key(*ino), None)],
        EngineEffect::PutInode(id, v) => {
            let key = inode_key(*id);
            let val = if let Some(c) = crypto {
                let mut plain = v.clone();
                if plain.get(1).copied() == Some(FileType::Symlink.as_u8()) {
                    let mut ino = InodeRecord::decode(&plain)?;
                    if !ino.target_encrypted
                        && let Some(target) = &ino.target
                    {
                        let sub = c.domain_subkeys(ino.domain_id, ino.key_epoch)?;
                        let sealed_sym = c.with_rng(|rng| {
                            seal_domain_symlink(
                                &sub.data,
                                c.dataset_id(),
                                ino.domain_id,
                                ino.key_epoch,
                                *id,
                                target,
                                rng,
                            )
                        })?;
                        ino.target = Some(sealed_sym);
                        ino.target_encrypted = true;
                        plain = ino.encode();
                    }
                }
                c.with_rng(|rng| {
                    seal_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &plain, rng)
                })?
            } else {
                v.clone()
            };
            vec![(key, Some(val))]
        }
        EngineEffect::DeleteInode(id) => vec![(inode_key(*id), None)],
        EngineEffect::PutDirent {
            parent,
            parent_domain,
            parent_key_epoch,
            name,
            child,
            file_type,
            cookie,
        } => {
            let file_type = FileType::from_u8(*file_type)?;
            if let Some(c) = crypto {
                let sub = c.domain_subkeys(*parent_domain, *parent_key_epoch)?;
                let enc_name = c.with_rng(|rng| {
                    seal_domain_name(
                        &sub,
                        c.dataset_id(),
                        *parent_domain,
                        *parent_key_epoch,
                        NameBinding::Entry {
                            parent: *parent,
                            child: *child,
                            file_type,
                            cookie: *cookie,
                        },
                        name,
                        rng,
                    )
                })?;
                let dkey = encrypted_dirent_key(*parent, &sub.name, name);
                let dirent = EncryptedDirent {
                    child: *child,
                    file_type,
                    cookie: *cookie,
                    enc_name: enc_name.clone(),
                };
                let entry = EncryptedCookieEntry {
                    child: *child,
                    file_type,
                    enc_name,
                };
                let mut out = vec![
                    (dkey, Some(dirent.encode())),
                    (cookie_key(*parent, *cookie), Some(entry.encode())),
                ];
                if casefold {
                    let folded = fold_name_bytes(name)?;
                    let ckey = encrypted_casefold_key(*parent, &sub.name, &folded);
                    let cval =
                        seal_casefold_name(c, *parent_domain, *parent_key_epoch, &ckey, name)?;
                    out.push((ckey, Some(cval)));
                }
                out
            } else {
                let dirent = Dirent {
                    child: *child,
                    file_type,
                    cookie: *cookie,
                };
                let entry = CookieEntry {
                    child: *child,
                    file_type,
                    name: name.clone(),
                };
                let mut out = vec![
                    (dirent_key(*parent, name)?, Some(dirent.encode().to_vec())),
                    (cookie_key(*parent, *cookie), Some(entry.encode())),
                ];
                if casefold {
                    let folded = fold_name_bytes(name)?;
                    out.push((casefold_key(*parent, &folded)?, Some(name.clone())));
                }
                out
            }
        }
        EngineEffect::DeleteDirent {
            parent,
            parent_domain,
            parent_key_epoch,
            name,
            cookie,
        } => {
            if let Some(c) = crypto {
                let sub = c.domain_subkeys(*parent_domain, *parent_key_epoch)?;
                let dkey = encrypted_dirent_key(*parent, &sub.name, name);
                let mut out = vec![(dkey, None), (cookie_key(*parent, *cookie), None)];
                if casefold && let Ok(folded) = fold_name_bytes(name) {
                    out.push((encrypted_casefold_key(*parent, &sub.name, &folded), None));
                }
                out
            } else {
                let mut out = vec![
                    (dirent_key(*parent, name)?, None),
                    (cookie_key(*parent, *cookie), None),
                ];
                if casefold && let Ok(folded) = fold_name_bytes(name) {
                    out.push((casefold_key(*parent, &folded)?, None));
                }
                out
            }
        }
        EngineEffect::DeleteCookie { parent, cookie } => {
            vec![(cookie_key(*parent, *cookie), None)]
        }
    })
}

/// The rows of names that were removed from a directory of an erased domain and stay behind in the
/// engine, because without the key [`effect_kvs`] cannot tell which ones they are. They must go when
/// `record` removes the directory, or makes it, empty as it is, the root of a domain of its own.
pub(crate) fn unreadable_leftovers(
    record: &Record,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<KeyRange>> {
    if let Record::SetDomain(set) = record
        && let Some(outer) = set.row.parent_domain
        && is_erased(crypto, outer)?
    {
        return Ok(directory_ranges(set.dir).into());
    }
    if !is_erased(crypto, record_domain(record))? {
        return Ok(Vec::new());
    }
    let effects = engine_effects(record);
    let removed = effects.iter().filter_map(|e| match e {
        EngineEffect::DeleteInode(id) => Some(*id),
        _ => None,
    });
    Ok(removed.flat_map(directory_ranges).collect())
}

/// Computes all KV mutations for `record` once (avoiding re-encrypting on prune or apply).
pub(crate) fn record_kvs(
    record: &Record,
    crypto: Option<&DatasetCrypto>,
    casefold: bool,
) -> Result<Vec<Kv>> {
    let mut kvs = Vec::new();
    for e in engine_effects(record) {
        kvs.extend(effect_kvs(&e, crypto, casefold)?);
    }
    Ok(kvs)
}

/// Memory charged to the pending bound for every record on top of its payload (R-1.8-6/VF-2).
///
/// The bound has to bound memory, not payload bytes: a 1-byte WRITE has a 123-byte payload but
/// the overlay holds an `Arc<Record>` (the size of the largest variant, a RENAME with several
/// inode images and two names), the `Pending` queue entry, the per-inode data queue entry and one
/// `keys` B-tree entry per engine effect (a key of 9 to 40 bytes and a value of about 100 bytes
/// each, plus node and allocator overhead). Summed for a record with a few effects that is a few
/// hundred bytes to about 1.5 KiB (the inode images now carry symlink targets and the cookie
/// index doubles the keys of a directory entry). The encoded inode images of a record exist twice in memory (inside the `Arc<Record>`, and
/// as the values of the `keys` map), so [`charged`] adds the length of every encoded inode image
/// to the payload (G2 M-2). The constant is an estimate from the sizes of the structures, not a
/// measurement; a test checks it covers them. It makes the bound trigger early rather than let a
/// stream of small records grow past the memory it names.
pub(crate) const PER_RECORD_OVERHEAD: u64 = 2048;

/// Estimated memory of one row of the domain table in the overlay (key, sealed value, B-tree entry).
/// Counted apart because one ERASE record may put 4 096 of them.
const PER_DOMAIN_ROW: u64 = 256;

/// What a record with a payload of `payload_len` bytes counts against the pending bound: the
/// payload, the encoded inode images the overlay copies into its key map, and the overhead.
pub(crate) fn charged(record: &Record, payload_len: usize) -> u64 {
    let images: u64 = engine_effects(record)
        .iter()
        .map(|e| match e {
            EngineEffect::PutInode(_, v) => v.len() as u64,
            EngineEffect::PutXattr { name, value, .. } => {
                (name.len() as u64).saturating_add(value.len() as u64)
            }
            EngineEffect::PutAcl(_, acl) => acl.encode().map_or(0, |v| v.len() as u64),
            EngineEffect::PutEraseJob(job) => job.encode().map_or(0, |v| v.len() as u64),
            EngineEffect::PutDomain(..) => PER_DOMAIN_ROW,
            _ => 0,
        })
        .sum();
    (payload_len as u64)
        .saturating_add(images)
        .saturating_add(PER_RECORD_OVERHEAD)
}

/// A logged record waiting for the applier.
#[derive(Debug, Clone)]
pub(crate) struct Pending {
    pub(crate) lsn: Lsn,
    pub(crate) record: Arc<Record>,
    /// Precomputed engine KV writes (same encrypted bytes seen by overlay readers and applier).
    pub(crate) kvs: Arc<Vec<Kv>>,
    /// What [`charged`] returned for the record (what counts against the pending bound).
    pub(crate) bytes: u64,
    /// When it was logged (monotonic), for the flush interval.
    pub(crate) logged: MonoInstant,
}

/// Logged, not yet applied records (§4.2).
#[derive(Debug, Default)]
pub(crate) struct Overlay {
    /// Newest pending value per engine key: `(lsn, Some(value))` put, `(lsn, None)` delete.
    keys: BTreeMap<Vec<u8>, (Lsn, Option<Vec<u8>>)>,
    /// Pending records with a data effect, per inode, in LSN order.
    data: BTreeMap<InodeId, VecDeque<(Lsn, Arc<Record>)>>,
    /// Every pending record in LSN order.
    queue: VecDeque<Pending>,
    bytes: u64,
}

impl Overlay {
    /// Adds a record logged at `lsn` (LSNs arrive in increasing order).
    pub(crate) fn insert(&mut self, p: Pending) -> Result<()> {
        if self.queue.back().is_some_and(|b| b.lsn >= p.lsn) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "overlay: records must arrive in increasing LSN order",
            ));
        }
        for (k, v) in p.kvs.iter() {
            self.keys.insert(k.clone(), (p.lsn, v.clone()));
        }
        let mut ids: Vec<InodeId> = data_ops(&p.record).iter().map(DataOp::id).collect();
        ids.dedup();
        for id in ids {
            self.data
                .entry(id)
                .or_default()
                .push_back((p.lsn, Arc::clone(&p.record)));
        }
        self.bytes = self.bytes.saturating_add(p.bytes);
        self.queue.push_back(p);
        Ok(())
    }

    /// Lays `kvs` over the state of a read-only open, which ends at `last`.
    pub(crate) fn hide(&mut self, last: Lsn, kvs: Vec<Kv>) {
        self.keys
            .extend(kvs.into_iter().map(|(k, v)| (k, (last, v))));
    }

    /// Removes every record up to and including `applied`; returns the pending bytes left.
    pub(crate) fn prune(&mut self, applied: Lsn) -> u64 {
        while let Some(front) = self.queue.front() {
            if front.lsn > applied {
                break;
            }
            let Some(p) = self.queue.pop_front() else {
                break;
            };
            for (k, _) in p.kvs.iter() {
                if self.keys.get(k).is_some_and(|(lsn, _)| *lsn <= applied) {
                    self.keys.remove(k);
                }
            }
            for op in data_ops(&p.record) {
                let id = op.id();
                if let Some(list) = self.data.get_mut(&id) {
                    while list.front().is_some_and(|(lsn, _)| *lsn <= applied) {
                        list.pop_front();
                    }
                    if list.is_empty() {
                        self.data.remove(&id);
                    }
                }
            }
            self.bytes = self.bytes.saturating_sub(p.bytes);
        }
        self.bytes
    }

    /// Up to `max_records` records (and `max_bytes`, at least one record) in `(after, upto]`.
    pub(crate) fn take(
        &self,
        after: Lsn,
        upto: Lsn,
        max_records: usize,
        max_bytes: u64,
    ) -> Vec<Pending> {
        let mut out = Vec::new();
        let mut bytes = 0u64;
        for p in &self.queue {
            if p.lsn <= after {
                continue;
            }
            if p.lsn > upto || out.len() >= max_records.max(1) {
                break;
            }
            if !out.is_empty() && bytes.saturating_add(p.bytes) > max_bytes {
                break;
            }
            bytes = bytes.saturating_add(p.bytes);
            out.push(p.clone());
        }
        out
    }

    /// The newest pending record.
    pub(crate) fn newest(&self) -> Option<&Pending> {
        self.queue.back()
    }

    /// The oldest pending record above `lsn`.
    pub(crate) fn first_after(&self, lsn: Lsn) -> Option<&Pending> {
        // PERF (1.7): linear in the durable-but-unapplied prefix of the queue; an index by LSN
        // (the queue is sorted) would make it a binary search.
        self.queue.iter().find(|p| p.lsn > lsn)
    }

    /// Pending payload bytes.
    pub(crate) const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Number of pending records.
    pub(crate) fn len(&self) -> usize {
        self.queue.len()
    }

    /// Pending records with a data effect on `id`, in LSN order.
    pub(crate) fn data_of(&self, id: InodeId) -> Option<&VecDeque<(Lsn, Arc<Record>)>> {
        self.data.get(&id)
    }
}

/// Engine snapshot with the overlay on top: what every read and every validation sees.
pub(crate) struct View<'a, R> {
    pub(crate) overlay: &'a Overlay,
    pub(crate) snap: R,
}

impl<R: ReadTxn> ReadTxn for View<'_, R> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.overlay.keys.get(key) {
            Some((_, v)) => Ok(v.clone()),
            None => self.snap.get(key),
        }
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        if !bounds_valid(start, end) || limit == 0 {
            return Ok(Vec::new());
        }
        // Each overlay entry in range hides at most one engine entry, so fetching that many
        // more from the engine is enough to fill `limit` after the merge.
        let changes: Vec<(&Vec<u8>, &Option<Vec<u8>>)> = self
            .overlay
            .keys
            .range::<[u8], _>((start, end))
            .map(|(k, (_, v))| (k, v))
            .collect();
        let base = self
            .snap
            .range(start, end, limit.saturating_add(changes.len()))?;
        // PERF (1.7): every range read builds a merged map, even when no overlay key is in range.
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = base.into_iter().collect();
        for (k, v) in changes {
            match v {
                Some(v) => {
                    merged.insert(k.clone(), v.clone());
                }
                None => {
                    merged.remove(k);
                }
            }
        }
        Ok(merged.into_iter().take(limit).collect())
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        self.snap.applied_lsn()
    }
}

/// The inode record of `id`, if it exists (decrypted when `crypto` is `Some`).
///
/// This also finds inodes of sealed domains: client operations use [`live_inode`].
pub(crate) fn get_inode<R: ReadTxn>(
    r: &R,
    id: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<InodeRecord>> {
    get_inode_row(r, id, crypto)?
        .map(|inode| open_target(id, inode, crypto))
        .transpose()
}

/// The inode record of `id` for a client operation: an inode whose erase domain is sealed does not
/// exist any more (ADR-0014 D7), whatever still points to it (a file handle, an open, a lock).
pub(crate) fn live_inode<R: ReadTxn>(
    r: &R,
    id: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<InodeRecord>> {
    let Some(inode) = get_inode_row(r, id, crypto)? else {
        return Ok(None);
    };
    // Checked before the symlink target is opened: its key may be gone.
    if let Some(c) = crypto
        && c.is_domain_sealed(inode.domain_id)?
    {
        return Ok(None);
    }
    open_target(id, inode, crypto).map(Some)
}

/// The stored inode record of `id`; a symlink target stays sealed under the key of its domain.
pub(crate) fn get_inode_row<R: ReadTxn>(
    r: &R,
    id: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<InodeRecord>> {
    let key = inode_key(id);
    let Some(raw) = r.get(&key)? else {
        return Ok(None);
    };
    let plain = if let Some(c) = crypto {
        open_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &raw)?
    } else {
        raw
    };
    InodeRecord::decode(&plain).map(Some)
}

fn open_target(
    id: InodeId,
    mut inode: InodeRecord,
    crypto: Option<&DatasetCrypto>,
) -> Result<InodeRecord> {
    if inode.target_encrypted {
        let Some(c) = crypto else {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "encrypted symlink target requires dataset keys",
            ));
        };
        let Some(sealed) = &inode.target else {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "encrypted symlink inode missing target",
            ));
        };
        if c.is_domain_erased(inode.domain_id)? {
            return Ok(inode);
        }
        let sub = c.domain_subkeys(inode.domain_id, inode.key_epoch)?;
        let (_ep, pt) =
            open_domain_symlink(&sub.data, c.dataset_id(), inode.domain_id, id, sealed)?;
        if u64::try_from(pt.len()).ok() != Some(inode.size) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "decrypted symlink target length does not match inode size",
            ));
        }
        inode.target = Some(pt);
        inode.target_encrypted = false;
    }
    Ok(inode)
}

/// The stored ACL of `id`, if it has one (decrypted when `crypto` is `Some`). `None` means the
/// mode bits are authoritative (`PC-40`).
pub(crate) fn get_acl<R: ReadTxn>(
    r: &R,
    id: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<Acl>> {
    let key = acl_key(id);
    let Some(raw) = r.get(&key)? else {
        return Ok(None);
    };
    let plain = if let Some(c) = crypto {
        open_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &raw)?
    } else {
        raw
    };
    Acl::decode(&plain).map(Some)
}

/// [`get_acl`] for removing or moving an entry: an ACL that cannot be read does not stop uid 0,
/// whom no ACL stops, so a damaged object can always be cleared away (R-2.4c-17). Everyone else
/// gets the error.
pub(crate) fn get_acl_for_removal<R: ReadTxn>(
    r: &R,
    p: &Principal,
    id: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<Acl>> {
    match get_acl(r, id, crypto) {
        Err(e)
            if p.is_root()
                && matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::UnsupportedFormat) =>
        {
            Ok(None)
        }
        other => other,
    }
}

/// The plain value of a row that is sealed under the dataset key, if the row exists.
fn get_sealed_row<R: ReadTxn>(
    r: &R,
    key: &[u8],
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<Vec<u8>>> {
    match (r.get(key)?, crypto) {
        (Some(raw), Some(c)) => {
            open_meta_value(c.dataset_subkeys(), c.dataset_id(), key, &raw).map(Some)
        }
        (raw, _) => Ok(raw),
    }
}

/// The row of `domain` in the domain table `T`.
pub(crate) fn get_domain<R: ReadTxn>(
    r: &R,
    domain: DomainId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<DomainRecord>> {
    get_sealed_row(r, &domain_key(domain), crypto)?
        .map(|v| DomainRecord::decode(&v))
        .transpose()
}

/// Every row of the domain table, in ascending order of the domain ids. The table is small: a
/// dataset has at most 4 096 domains (`T-O1`).
pub(crate) fn get_domains<R: ReadTxn>(
    r: &R,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<(DomainId, DomainRecord)>> {
    let (start, end) = domain_range();
    r.range(as_ref(&start), as_ref(&end), usize::MAX)?
        .into_iter()
        .map(|(key, raw)| {
            let plain = match crypto {
                Some(c) => open_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &raw)?,
                None => raw,
            };
            Ok((parse_domain_key(&key)?, DomainRecord::decode(&plain)?))
        })
        .collect()
}

/// The domains that a durable or pending `ERASE` record has sealed, and those whose key is gone.
pub(crate) fn sealed_domains<R: ReadTxn>(
    r: &R,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<DomainId>> {
    let mut sealed = Vec::new();
    for (id, row) in get_domains(r, crypto)? {
        if row.state.is_sealed() || is_erased(crypto, id)? {
            sealed.push(id);
        }
    }
    Ok(sealed)
}

/// Every erase job, oldest first.
pub(crate) fn get_erase_jobs<R: ReadTxn>(
    r: &R,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<EraseJob>> {
    let (start, end) = erase_job_range();
    r.range(as_ref(&start), as_ref(&end), usize::MAX)?
        .into_iter()
        .map(|(key, _)| {
            get_erase_job(r, parse_erase_job_key(&key)?, crypto)?
                .ok_or_else(|| Error::new(ErrorKind::Corrupt, "erase job vanished during a scan"))
        })
        .collect()
}

/// The directory that `domain` was set on (`None` for the domain of the dataset).
pub(crate) fn get_domain_root<R: ReadTxn>(
    r: &R,
    domain: DomainId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<InodeId>> {
    get_sealed_row(r, &domain_root_key(domain), crypto)?
        .map(|v| DomainRoot::decode(&v).map(|root| root.inode))
        .transpose()
}

/// The erase job `id`.
pub(crate) fn get_erase_job<R: ReadTxn>(
    r: &R,
    id: Lsn,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<EraseJob>> {
    let job = get_sealed_row(r, &erase_job_key(id), crypto)?
        .map(|v| EraseJob::decode(&v))
        .transpose()?;
    if job.as_ref().is_some_and(|job| job.id != id) {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "erase job holds another id than its key",
        ));
    }
    Ok(job)
}

/// Opens the sealed name of an engine row with the domain key of the epoch it was sealed in.
pub(crate) fn open_row_name(
    c: &DatasetCrypto,
    domain: DomainId,
    binding: NameBinding<'_>,
    sealed: &[u8],
) -> Result<Vec<u8>> {
    let epoch = validate_nfdv_header(sealed, NAME_PAD_BUCKET)?;
    let sub = c.domain_subkeys(domain, epoch)?;
    let (_ep, name) = open_domain_name(&sub, c.dataset_id(), domain, binding, sealed)?;
    Ok(name)
}

/// The value of the casefold index row `row_key`: the entry's stored spelling, sealed for that row.
pub(crate) fn seal_casefold_name(
    c: &DatasetCrypto,
    domain: DomainId,
    epoch: KeyEpoch,
    row_key: &[u8],
    name: &[u8],
) -> Result<Vec<u8>> {
    let sub = c.domain_subkeys(domain, epoch)?;
    let binding = NameBinding::Casefold { row_key };
    c.with_rng(|rng| seal_domain_name(&sub, c.dataset_id(), domain, epoch, binding, name, rng))
}

/// The entry `name` of directory `parent`, if it exists.
pub(crate) fn get_dirent<R: ReadTxn>(
    r: &R,
    parent: InodeId,
    parent_domain: DomainId,
    parent_key_epoch: KeyEpoch,
    name: &[u8],
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<Dirent>> {
    if let Some(c) = crypto {
        let sub = c.domain_subkeys(parent_domain, parent_key_epoch)?;
        let key = encrypted_dirent_key(parent, &sub.name, name);
        let Some(raw) = r.get(&key)? else {
            return Ok(None);
        };
        let ed = EncryptedDirent::decode(&raw)?;
        let binding = NameBinding::Entry {
            parent,
            child: ed.child,
            file_type: ed.file_type,
            cookie: ed.cookie,
        };
        // The key is a hash of the name, so a row that sits under another name's key opens but
        // holds that other name.
        if open_row_name(c, parent_domain, binding, &ed.enc_name)? != name {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "directory entry holds another name than its key",
            ));
        }
        Ok(Some(Dirent {
            child: ed.child,
            file_type: ed.file_type,
            cookie: ed.cookie,
        }))
    } else {
        r.get(&dirent_key(parent, name)?)?
            .map(|v| Dirent::decode(&v))
            .transpose()
    }
}

/// Looks up the exact stored entry name registered in the casefold index `C` for `name`
/// (`WP-2.4b`, `PC-11`, `PC-12`). Returns `Ok(None)` if `name` is not valid UTF-8 or absent.
pub(crate) fn get_casefold_entry<R: ReadTxn>(
    r: &R,
    parent: InodeId,
    parent_domain: DomainId,
    parent_key_epoch: KeyEpoch,
    name: &[u8],
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<Vec<u8>>> {
    let Ok(folded) = fold_name_bytes(name) else {
        return Ok(None);
    };
    if let Some(c) = crypto {
        let sub = c.domain_subkeys(parent_domain, parent_key_epoch)?;
        let key = encrypted_casefold_key(parent, &sub.name, &folded);
        let Some(raw) = r.get(&key)? else {
            return Ok(None);
        };
        open_row_name(
            c,
            parent_domain,
            NameBinding::Casefold { row_key: &key },
            &raw,
        )
        .map(Some)
    } else {
        r.get(&casefold_key(parent, &folded)?)
    }
}

/// Resolves `name` in `parent`, returning `(stored_spelling, dirent)`.
/// When `casefold` is `true`, resolves via index `C` (`PC-11`, `PC-12`); a dangling `C` row
/// whose `D` entry is missing returns `ErrorKind::Corrupt`.
pub(crate) fn resolve_dirent<R: ReadTxn>(
    r: &R,
    parent: InodeId,
    parent_domain: DomainId,
    parent_key_epoch: KeyEpoch,
    name: &[u8],
    crypto: Option<&DatasetCrypto>,
    casefold: bool,
) -> Result<Option<(Vec<u8>, Dirent)>> {
    if !casefold {
        return Ok(
            get_dirent(r, parent, parent_domain, parent_key_epoch, name, crypto)?
                .map(|d| (name.to_vec(), d)),
        );
    }
    let Some(stored_name) =
        get_casefold_entry(r, parent, parent_domain, parent_key_epoch, name, crypto)?
    else {
        return Ok(None);
    };
    let d = get_dirent(
        r,
        parent,
        parent_domain,
        parent_key_epoch,
        &stored_name,
        crypto,
    )?
    .ok_or_else(|| {
        Error::new(
            ErrorKind::Corrupt,
            "casefold index points to a missing directory entry",
        )
    })?;
    Ok(Some((stored_name, d)))
}

/// Decodes the cookie-index value (`R` prefix) stored under `(parent, cookie)`, decrypting the
/// name when `crypto` is `Some`.
pub(crate) fn decode_cookie_entry(
    raw: &[u8],
    parent: InodeId,
    cookie: u64,
    parent_domain: DomainId,
    crypto: Option<&DatasetCrypto>,
) -> Result<CookieEntry> {
    if let Some(c) = crypto {
        let ec = EncryptedCookieEntry::decode(raw)?;
        let binding = NameBinding::Entry {
            parent,
            child: ec.child,
            file_type: ec.file_type,
            cookie,
        };
        let name = open_row_name(c, parent_domain, binding, &ec.enc_name)?;
        Ok(CookieEntry {
            child: ec.child,
            file_type: ec.file_type,
            name,
        })
    } else {
        CookieEntry::decode(raw)
    }
}

/// The name and cookie of the entry of `child` in directory `parent`. There is no index by child, so
/// this reads the entries of `parent` until it finds it.
pub(crate) fn find_entry_of<R: ReadTxn>(
    r: &R,
    parent: InodeId,
    parent_domain: DomainId,
    child: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<(Vec<u8>, u64)>> {
    let (start, end) = cookie_range(parent, 0);
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let from = cursor.as_deref().map_or(as_ref(&start), Bound::Excluded);
        let rows = r.range(from, as_ref(&end), 1024)?;
        if rows.is_empty() {
            return Ok(None);
        }
        for (key, raw) in &rows {
            let is_child = match crypto {
                Some(_) => EncryptedCookieEntry::decode(raw)?.child == child,
                None => CookieEntry::decode(raw)?.child == child,
            };
            if is_child {
                let (_, cookie) = parse_cookie_key(key)?;
                let entry = decode_cookie_entry(raw, parent, cookie, parent_domain, crypto)?;
                return Ok(Some((entry.name, cookie)));
            }
        }
        cursor = rows.last().map(|(key, _)| key.clone());
    }
}

/// Whether directory `dir` has at least one entry.
pub(crate) fn has_entries<R: ReadTxn>(r: &R, dir: InodeId) -> Result<bool> {
    let (start, end) = nerofs_metadata::schema::dir_range(dir);
    Ok(!r.range(as_ref(&start), as_ref(&end), 1)?.is_empty())
}

/// Whether `ino` has at least one extended attribute.
pub(crate) fn has_xattrs<R: ReadTxn>(r: &R, ino: InodeId) -> Result<bool> {
    let (start, end) = nerofs_metadata::schema::xattr_range(ino);
    Ok(!r.range(as_ref(&start), as_ref(&end), 1)?.is_empty())
}

/// `Bound<Vec<u8>>` as `Bound<&[u8]>`.
pub(crate) fn as_ref(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    match b {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    }
}
