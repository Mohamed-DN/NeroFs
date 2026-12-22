// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Applying records: state-dependent preconditions (R-1.5-12), engine effects, data effects, the
//! applier batch (§4.3) and the checkpoint (§4.4).
//!
//! Shared by the steady-state applier and by recovery, so both apply a record the same way.

use std::ops::Bound;
use std::sync::atomic::Ordering;

use nerofs_core::id::{DomainId, InodeId, KeyEpoch, Lsn};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::cow::{CowTxn, SnapshotSet};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::schema::{
    FileType, FormatRecord, INCOMPAT_ACL, INCOMPAT_CASEFOLD_INDEX, InodeRecord, PREFIX_COOKIE,
    ProfileRecord, RemotePackMeta, UNICODE_CASEFOLD_VERSION, acl_key, all_casefold_range,
    alloc_key, carved_key, casefold_key, checkpoint_key, cookie_key, decode_carved_lsn,
    decode_data_lsn, decode_drained_lsn, decode_limit, drained_key, encode_carved_lsn,
    encode_data_lsn, encrypted_casefold_key, fold_name_bytes, format_key, manifest_key,
    open_meta_value, orphan_key, parse_cookie_key, profile_key, remote_pack_key, seal_domain_name,
    xattr_range,
};
use nerofs_metadata::snapshot::{HoldMode, RO_COMPAT_SNAPSHOTS, SnapshotRecord, SnapshotState};

use super::overlay::{
    DataOp, Pending, data_ops, decode_cookie_entry, effect_kvs, engine_effects, get_casefold_entry,
    get_dirent, get_inode,
};
use super::snapshot::{
    MAX_LIVE_SNAPSHOTS, load_snapshot_records, load_snapshot_set, read_snapshot_global,
    read_snapshot_record,
};
use super::{ApplierState, FailureCause, Inner, quota};
use crate::crypto::DatasetCrypto;
use crate::data::{ApplyMode, DataStore};
use crate::record::{EngineEffect, Record, Setattr};

fn violated(what: &str) -> Error {
    Error::new(
        ErrorKind::Corrupt,
        format!("journal record violates a precondition (R-1.5-12): {what}"),
    )
}

fn require(ok: bool, what: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(violated(what)) }
}

/// `id` exists and is a directory; returns its `(domain_id, key_epoch)`.
fn require_dir<R: ReadTxn>(
    r: &R,
    id: InodeId,
    crypto: Option<&DatasetCrypto>,
    what: &str,
) -> Result<(DomainId, KeyEpoch)> {
    let inode = get_inode(r, id, crypto)?;
    match inode {
        Some(i) if i.file_type == FileType::Directory => Ok((i.domain_id, i.key_epoch)),
        _ => Err(violated(what)),
    }
}

/// The entry `name` of `parent` exists with the recorded child, type and cookie, its cookie
/// index entry agrees, and the child inode exists with that type. Returns the child's inode.
#[allow(
    clippy::too_many_arguments,
    reason = "precondition check binds parent/domain/epoch/name/child/type/cookie"
)]
fn require_entry<R: ReadTxn>(
    r: &R,
    parent: InodeId,
    parent_domain: DomainId,
    parent_epoch: KeyEpoch,
    name: &[u8],
    child: InodeId,
    t: FileType,
    cookie: u64,
    crypto: Option<&DatasetCrypto>,
    what: &str,
) -> Result<InodeRecord> {
    let e = get_dirent(r, parent, parent_domain, parent_epoch, name, crypto)?;
    require(
        e.is_some_and(|e| e.child == child && e.file_type == t && e.cookie == cookie),
        what,
    )?;
    let indexed = r
        .get(&cookie_key(parent, cookie))?
        .map(|v| decode_cookie_entry(&v, parent, parent_domain, crypto))
        .transpose()?;
    require(
        indexed.is_some_and(|c| c.child == child && c.file_type == t && c.name == name),
        what,
    )?;
    let inode = get_inode(r, child, crypto)?;
    require(inode.as_ref().is_some_and(|i| i.file_type == t), what)?;
    inode.ok_or_else(|| violated(what))
}

/// The entry `name` of `parent` and the cookie key of `cookie` are both absent.
fn require_free<R: ReadTxn>(
    r: &R,
    parent: InodeId,
    parent_domain: DomainId,
    parent_epoch: KeyEpoch,
    name: &[u8],
    cookie: u64,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    require(
        get_dirent(r, parent, parent_domain, parent_epoch, name, crypto)?.is_none(),
        "new entry already exists",
    )?;
    require(
        r.get(&cookie_key(parent, cookie))?.is_none(),
        "new entry cookie is already used",
    )
}

/// A removal without survivor finds the last name, with survivor the stored count minus one.
fn require_links(stored: &InodeRecord, survivor: Option<&InodeRecord>, what: &str) -> Result<()> {
    match survivor {
        None => require(stored.nlink == 1, what),
        Some(s) => require(stored.nlink.checked_sub(1) == Some(s.nlink), what),
    }
}

/// Every record before `lsn` is in the engine, on the data plane and in the manifests: the cursors
/// `K` and `V` both are `lsn - 1`. A record with this condition is applied against the same state
/// when it is logged and when it is replayed (`WP-2.5c` §3).
fn require_checkpointed<R: ReadTxn>(r: &R, lsn: Lsn, what: &str) -> Result<()> {
    let checkpoint = r
        .get(&checkpoint_key())?
        .map(|v| decode_data_lsn(&v))
        .transpose()?;
    let carved = r
        .get(&carved_key())?
        .map(|v| decode_carved_lsn(&v))
        .transpose()?;
    let before = lsn.get().checked_sub(1).map(Lsn::new);
    require(
        before.is_some() && checkpoint == before && carved == before,
        what,
    )
}

/// The record of a snapshot in state `Live`.
fn require_live_snapshot<R: ReadTxn>(
    r: &R,
    id: u64,
    crypto: Option<&DatasetCrypto>,
) -> Result<SnapshotRecord> {
    read_snapshot_record(r, id, crypto)?
        .filter(|s| s.state == SnapshotState::Live)
        .ok_or_else(|| violated("snapshot is missing or being deleted"))
}

/// Looks at journaled state only. How far the cleanup of deleted snapshots got is not journaled, so
/// a rule that counted those could pass when logged and fail at replay.
fn check_snapshot_create<R: ReadTxn>(
    r: &R,
    s: &SnapshotRecord,
    lsn: Lsn,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    require(
        s.snapshot_id == lsn.get(),
        "SNAPSHOT_CREATE id is not its LSN",
    )?;
    require_checkpointed(r, lsn, "SNAPSHOT_CREATE is not right after a checkpoint")?;
    let limit = r.get(&alloc_key())?.map(|v| decode_limit(&v)).transpose()?;
    require(
        limit.is_some_and(|l| s.alloc_next <= l),
        "SNAPSHOT_CREATE allocator position above the reservation limit",
    )?;
    require(
        read_snapshot_global(r, crypto)?.restoring_id.is_none(),
        "SNAPSHOT_CREATE during a restore",
    )?;
    let mut live = 0usize;
    for other in load_snapshot_records(r, crypto)? {
        require(
            other.snapshot_id < s.snapshot_id && other.alloc_next <= s.alloc_next,
            "SNAPSHOT_CREATE is older than a stored snapshot",
        )?;
        if other.state == SnapshotState::Live {
            live += 1;
            require(
                other.name != s.name && other.created.secs() != s.created.secs(),
                "SNAPSHOT_CREATE name or time is already used",
            )?;
        }
    }
    require(live < MAX_LIVE_SNAPSHOTS, "SNAPSHOT_CREATE above the limit")
}

/// The inode of an ACL record exists with the type, domain and epoch of its post-image.
fn require_same_inode<R: ReadTxn>(
    r: &R,
    id: InodeId,
    image: &InodeRecord,
    crypto: Option<&DatasetCrypto>,
    what: &str,
) -> Result<()> {
    let stored = get_inode(r, id, crypto)?;
    require(
        stored.is_some_and(|i| {
            i.file_type == image.file_type
                && i.domain_id == image.domain_id
                && i.key_epoch == image.key_epoch
        }),
        what,
    )
}

/// A SETATTR that leaves an ACL alone must leave the ACL's mode summary alone too (R-2.4c-9).
fn require_acl_in_step<R: ReadTxn>(r: &R, stored: &InodeRecord, e: &Setattr) -> Result<()> {
    require(
        stored.mode.get() & 0o777 == e.inode.mode.get() & 0o777 || r.get(&acl_key(e.id))?.is_none(),
        "SETATTR changes the mode of an inode with an ACL but not the ACL",
    )
}

fn is_casefold_active<R: ReadTxn>(r: &R, crypto: Option<&DatasetCrypto>) -> Result<bool> {
    let key = profile_key();
    let Some(raw) = r.get(&key)? else {
        return Ok(false);
    };
    let plain = if let Some(c) = crypto {
        open_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &raw)?
    } else {
        raw
    };
    Ok(ProfileRecord::decode(&plain)?.profile.uses_casefold())
}

/// Checks the state-dependent preconditions of `rec` against the state before it (R-1.5-12).
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for a violation; engine read errors.
pub(crate) fn check_preconditions<R: ReadTxn>(
    r: &R,
    rec: &Record,
    lsn: Lsn,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    check_operation(r, rec.inner(), lsn, crypto)?;
    check_usage_rows(r, rec, crypto)
}

/// The usage rows of `rec` are exactly what it changes (`WP-2.5a` §3.3): the stored counters plus
/// its delta when accounting is on, and none when it is off or nothing changes. Limits are not
/// looked at: a logged record must apply.
fn check_usage_rows<R: ReadTxn>(r: &R, rec: &Record, crypto: Option<&DatasetCrypto>) -> Result<()> {
    if matches!(rec, Record::Init { .. } | Record::SetQuotaAccounting { .. }) {
        return Ok(());
    }
    let rows = match rec {
        Record::Charged { rows, .. } => Some(rows),
        _ => None,
    };
    if !quota::is_counting(r)? {
        return require(rows.is_none(), "CHARGED while quota accounting is off");
    }
    let expected = quota::usage_after(r, rec.inner(), crypto)?;
    require(
        rows == expected.as_ref(),
        "quota usage rows do not match what the record changes",
    )
}

/// The preconditions of an operation, quota counters aside.
fn check_operation<R: ReadTxn>(
    r: &R,
    rec: &Record,
    lsn: Lsn,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    match rec {
        Record::Charged { .. } => Err(violated("CHARGED inside CHARGED")),
        Record::SetQuotaAccounting { on, format } => {
            let current = quota::stored_format(r)?;
            require(
                *format == current.with_quota(*on),
                "SET_QUOTA_ACCOUNTING alters other format record fields",
            )?;
            require(
                *on || !quota::has_limits(r)?,
                "SET_QUOTA_ACCOUNTING turns accounting off while limits are set",
            )
        }
        Record::SetQuota { .. } => require(
            quota::is_counting(r)?,
            "SET_QUOTA while quota accounting is off",
        ),
        Record::Init { .. } => {
            require(
                r.get(&format_key())?.is_none(),
                "INIT on an initialised dataset",
            )?;
            require(
                get_inode(r, InodeId::ROOT, crypto)?.is_none(),
                "INIT over an existing root",
            )
        }
        Record::SetProfile {
            profile,
            unicode_version,
            format,
        } => {
            let current_raw = r
                .get(&format_key())?
                .ok_or_else(|| violated("SET_PROFILE on an uninitialised dataset"))?;
            let current = FormatRecord::decode(&current_raw)?;
            require(
                format.dataset == current.dataset
                    && format.default_domain == current.default_domain
                    && format.stamp.version == current.stamp.version
                    && format.stamp.ro_compat == current.stamp.ro_compat
                    && (format.stamp.incompat & !INCOMPAT_CASEFOLD_INDEX)
                        == (current.stamp.incompat & !INCOMPAT_CASEFOLD_INDEX),
                "SET_PROFILE alters immutable format record fields",
            )?;
            require(
                load_snapshot_set(r, crypto)?.live_count() == 0,
                "SET_PROFILE while a snapshot exists",
            )?;
            require(
                format.has_casefold() == profile.uses_casefold()
                    && *unicode_version == UNICODE_CASEFOLD_VERSION,
                "SET_PROFILE format flag or Unicode version mismatch",
            )
        }
        Record::SnapshotCreate(s) => check_snapshot_create(r, s, lsn, crypto),
        Record::SnapshotDelete(s) => {
            let stored = require_live_snapshot(r, s.snapshot_id, crypto)?;
            require(
                stored.hold_mode == HoldMode::None
                    && *s
                        == SnapshotRecord {
                            state: SnapshotState::Deleting,
                            ..stored
                        },
                "SNAPSHOT_DELETE of a held snapshot or with other changes",
            )?;
            require(
                read_snapshot_global(r, crypto)?.restoring_id.is_none(),
                "SNAPSHOT_DELETE during a restore",
            )
        }
        Record::SnapshotSeal(e) => {
            let stored = require_live_snapshot(r, e.record.snapshot_id, crypto)?;
            require(
                stored.sealed.is_none()
                    && e.record
                        == SnapshotRecord {
                            sealed: e.record.sealed,
                            ..stored
                        },
                "SNAPSHOT_SEAL of a sealed snapshot or with other changes",
            )
        }
        Record::SnapshotRestore {
            snapshot_id,
            new_restore_epoch,
        } => {
            require_live_snapshot(r, *snapshot_id, crypto)?;
            let global = read_snapshot_global(r, crypto)?;
            require(
                global.restoring_id.is_none()
                    && global.restore_epoch.checked_add(1) == Some(*new_restore_epoch),
                "SNAPSHOT_RESTORE during a restore or with a wrong epoch",
            )?;
            require_checkpointed(r, lsn, "SNAPSHOT_RESTORE is not right after a checkpoint")
        }
        Record::Alloc { limit } => {
            let current = r
                .get(&alloc_key())?
                .ok_or_else(|| violated("ALLOC on a dataset without a limit"))?;
            require(
                *limit >= decode_limit(&current)?,
                "ALLOC moves the reservation limit backwards",
            )
        }
        Record::RemoteCommit(rc) => {
            require(
                r.get(&format_key())?.is_some(),
                "REMOTE_COMMIT on an uninitialised dataset",
            )?;
            require(
                rc.drained_lsn <= lsn,
                "REMOTE_COMMIT drained_lsn is above its own record LSN",
            )?;
            let current_w = r
                .get(&drained_key())?
                .map(|b| decode_drained_lsn(&b))
                .transpose()?
                .unwrap_or(Lsn::ZERO);
            require(
                rc.drained_lsn >= current_w,
                "REMOTE_COMMIT moves drained cursor W backwards",
            )?;
            for p in &rc.packs {
                let key = remote_pack_key(p.pack_id);
                if let Some(existing_raw) = r.get(&key)? {
                    let plain = if let Some(c) = crypto {
                        open_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &existing_raw)?
                    } else {
                        existing_raw
                    };
                    let existing = RemotePackMeta::decode(&plain)?;
                    require(
                        existing.pack_hash == p.pack_hash
                            && existing.pack_len == p.pack_len
                            && existing.etag == p.etag,
                        "REMOTE_COMMIT conflicts with existing committed pack metadata",
                    )?;
                }
            }
            Ok(())
        }
        Record::RemoteGc(gc) => {
            require(
                r.get(&format_key())?.is_some(),
                "REMOTE_GC on an uninitialised dataset",
            )?;
            for p in &gc.added_packs {
                let key = remote_pack_key(p.pack_id);
                if let Some(existing_raw) = r.get(&key)? {
                    let plain = if let Some(c) = crypto {
                        open_meta_value(c.dataset_subkeys(), c.dataset_id(), &key, &existing_raw)?
                    } else {
                        existing_raw
                    };
                    let existing = RemotePackMeta::decode(&plain)?;
                    require(
                        existing.pack_hash == p.pack_hash
                            && existing.pack_len == p.pack_len
                            && existing.etag == p.etag
                            && existing.chunks == p.chunks,
                        "REMOTE_GC conflicts with existing committed pack metadata",
                    )?;
                }
            }
            for &pid in &gc.removed_pack_ids {
                require(
                    r.get(&remote_pack_key(pid))?.is_some(),
                    "REMOTE_GC removes a pack not present in remote catalog",
                )?;
            }
            Ok(())
        }
        Record::Create(e) | Record::Mkdir(e) | Record::Symlink(e) => {
            let (dom, ep) = require_dir(
                r,
                e.parent,
                crypto,
                "parent of a new entry is not a directory",
            )?;
            require_free(r, e.parent, dom, ep, &e.name, e.cookie, crypto)?;
            if is_casefold_active(r, crypto)? {
                require(
                    get_casefold_entry(r, e.parent, dom, ep, &e.name, crypto)?.is_none(),
                    "new entry collides in casefold index",
                )?;
            }
            require(
                get_inode(r, e.child, crypto)?.is_none(),
                "new inode already exists",
            )
        }
        Record::Link(e) => {
            let (dom, ep) = require_dir(
                r,
                e.parent,
                crypto,
                "parent of a new entry is not a directory",
            )?;
            require_free(r, e.parent, dom, ep, &e.name, e.cookie, crypto)?;
            if is_casefold_active(r, crypto)? {
                require(
                    get_casefold_entry(r, e.parent, dom, ep, &e.name, crypto)?.is_none(),
                    "LINK collides in casefold index",
                )?;
            }
            let stored = get_inode(r, e.target, crypto)?;
            require(
                stored.is_some_and(|s| {
                    s.file_type == e.target_inode.file_type
                        && s.nlink.checked_add(1) == Some(e.target_inode.nlink)
                }),
                "LINK target is missing, of another type, or its link count differs",
            )
        }
        Record::Unlink(e) => {
            let (dom, ep) = require_dir(
                r,
                e.parent,
                crypto,
                "parent of a removed entry is not a directory",
            )?;
            let stored = require_entry(
                r,
                e.parent,
                dom,
                ep,
                &e.name,
                e.victim,
                e.victim_type,
                e.cookie,
                crypto,
                "removed entry",
            )?;
            require_links(
                &stored,
                e.survivor.as_ref(),
                "UNLINK link count differs from the stored one",
            )
        }
        Record::Rmdir(e) => {
            let (dom, ep) = require_dir(
                r,
                e.parent,
                crypto,
                "parent of a removed entry is not a directory",
            )?;
            require_entry(
                r,
                e.parent,
                dom,
                ep,
                &e.name,
                e.victim,
                FileType::Directory,
                e.cookie,
                crypto,
                "removed entry",
            )?;
            require(
                !super::overlay::has_entries(r, e.victim)?,
                "removed directory has entries",
            )
        }
        Record::Rename(e) => {
            let (sdom, sep) = require_dir(r, e.src_dir, crypto, "rename source directory")?;
            let (ddom, dep) = require_dir(r, e.dst_dir, crypto, "rename destination directory")?;
            require_entry(
                r,
                e.src_dir,
                sdom,
                sep,
                &e.src_name,
                e.moved,
                e.entry_type,
                e.src_cookie,
                crypto,
                "rename source entry",
            )?;
            require(
                r.get(&cookie_key(e.dst_dir, e.dst_cookie))?.is_none(),
                "rename destination cookie is already used",
            )?;
            match &e.replaced {
                Some(rep) => {
                    let stored = require_entry(
                        r,
                        e.dst_dir,
                        ddom,
                        dep,
                        &e.dst_name,
                        rep.id,
                        rep.file_type,
                        rep.cookie,
                        crypto,
                        "rename replaced entry",
                    )?;
                    if rep.file_type == FileType::Directory {
                        require(
                            !super::overlay::has_entries(r, rep.id)?,
                            "rename replaces a directory with entries",
                        )
                    } else {
                        require_links(
                            &stored,
                            rep.survivor.as_ref(),
                            "RENAME link count of the replaced inode differs from the stored one",
                        )
                    }
                }
                None => {
                    require(
                        get_dirent(r, e.dst_dir, ddom, dep, &e.dst_name, crypto)?.is_none(),
                        "rename destination exists but the record replaces nothing",
                    )?;
                    if is_casefold_active(r, crypto)?
                        && let Some(existing_spelling) =
                            get_casefold_entry(r, e.dst_dir, ddom, dep, &e.dst_name, crypto)?
                    {
                        let same_case_only =
                            e.src_dir == e.dst_dir && existing_spelling == e.src_name;
                        require(
                            same_case_only,
                            "rename destination collides in casefold index",
                        )?;
                    }
                    Ok(())
                }
            }
        }
        Record::CasefoldRename {
            rename: e,
            replaced_name,
        } => {
            let (sdom, sep) = require_dir(r, e.src_dir, crypto, "rename source directory")?;
            let (ddom, dep) = require_dir(r, e.dst_dir, crypto, "rename destination directory")?;
            require(
                is_casefold_active(r, crypto)?,
                "CASEFOLD_RENAME on a non-casefold dataset",
            )?;
            require_entry(
                r,
                e.src_dir,
                sdom,
                sep,
                &e.src_name,
                e.moved,
                e.entry_type,
                e.src_cookie,
                crypto,
                "casefold rename source entry",
            )?;
            require(
                r.get(&cookie_key(e.dst_dir, e.dst_cookie))?.is_none(),
                "casefold rename destination cookie is already used",
            )?;
            require(
                get_dirent(r, e.dst_dir, ddom, dep, &e.dst_name, crypto)?.is_none(),
                "casefold rename destination spelling already exists",
            )?;
            require(
                get_casefold_entry(r, e.dst_dir, ddom, dep, &e.dst_name, crypto)?.as_deref()
                    == Some(replaced_name.as_slice()),
                "casefold rename index does not point to replaced_name",
            )?;
            let rep = e
                .replaced
                .as_ref()
                .ok_or_else(|| violated("CASEFOLD_RENAME without replaced entry"))?;
            let stored = require_entry(
                r,
                e.dst_dir,
                ddom,
                dep,
                replaced_name,
                rep.id,
                rep.file_type,
                rep.cookie,
                crypto,
                "casefold rename replaced entry",
            )?;
            if rep.file_type == FileType::Directory {
                require(
                    !super::overlay::has_entries(r, rep.id)?,
                    "casefold rename replaces a directory with entries",
                )
            } else {
                require_links(
                    &stored,
                    rep.survivor.as_ref(),
                    "CASEFOLD_RENAME link count differs",
                )
            }
        }
        Record::Setattr(e) => {
            let inode = get_inode(r, e.id, crypto)?
                .filter(|i| i.file_type == e.inode.file_type)
                .ok_or_else(|| violated("SETATTR of a missing inode or with another type"))?;
            require_acl_in_step(r, &inode, e)
        }
        Record::SetAcl(e) => require_same_inode(
            r,
            e.id,
            &e.inode,
            crypto,
            "SET_ACL of a missing inode or mismatched type/domain/epoch",
        ),
        Record::DeleteAcl(e) => {
            require_same_inode(
                r,
                e.id,
                &e.inode,
                crypto,
                "DELETE_ACL of a missing inode or mismatched type/domain/epoch",
            )?;
            require(
                r.get(&acl_key(e.id))?.is_some(),
                "DELETE_ACL of an inode without an ACL",
            )
        }
        Record::SetattrAcl(e) => {
            require_same_inode(
                r,
                e.attrs.id,
                &e.attrs.inode,
                crypto,
                "SETATTR_ACL of a missing inode or mismatched type/domain/epoch",
            )?;
            require(
                r.get(&acl_key(e.attrs.id))?.is_some(),
                "SETATTR_ACL of an inode without an ACL",
            )
        }
        Record::CreateWithAcl(c) => {
            let e = &c.entry;
            let (dom, ep) = require_dir(
                r,
                e.parent,
                crypto,
                "parent of a new entry is not a directory",
            )?;
            require_free(r, e.parent, dom, ep, &e.name, e.cookie, crypto)?;
            require(
                e.child_inode.domain_id == dom && e.child_inode.key_epoch == ep,
                "CREATE_WITH_ACL child domain/epoch does not match parent",
            )?;
            if is_casefold_active(r, crypto)? {
                require(
                    get_casefold_entry(r, e.parent, dom, ep, &e.name, crypto)?.is_none(),
                    "new entry collides in casefold index",
                )?;
            }
            require(
                get_inode(r, e.child, crypto)?.is_none(),
                "new inode already exists",
            )?;
            require(
                r.get(&acl_key(e.child))?.is_none(),
                "new inode already has an ACL",
            )
        }
        Record::Write(e) => {
            let inode = get_inode(r, e.id, crypto)?;
            require(
                inode.is_some_and(|i| i.file_type == FileType::Regular),
                "WRITE to a missing inode or a directory",
            )
        }
        Record::Mknod(e) => {
            let (dom, ep) = require_dir(
                r,
                e.parent,
                crypto,
                "parent of a new special file is not a directory",
            )?;
            require_free(r, e.parent, dom, ep, &e.name, e.cookie, crypto)?;
            require(
                matches!(
                    e.child_inode.file_type,
                    FileType::Fifo
                        | FileType::Socket
                        | FileType::CharDevice
                        | FileType::BlockDevice
                ),
                "MKNOD child is not a special file",
            )?;
            require(
                e.child_inode.domain_id == dom && e.child_inode.key_epoch == ep,
                "MKNOD child domain/epoch does not match parent",
            )?;
            if is_casefold_active(r, crypto)? {
                require(
                    get_casefold_entry(r, e.parent, dom, ep, &e.name, crypto)?.is_none(),
                    "MKNOD collides in casefold index",
                )?;
            }
            require(
                get_inode(r, e.child, crypto)?.is_none(),
                "new special file inode already exists",
            )
        }
        Record::SetXattr(e) => {
            let inode = get_inode(r, e.id, crypto)?;
            require(
                inode.is_some_and(|i| {
                    i.file_type == e.inode.file_type
                        && i.domain_id == e.inode.domain_id
                        && i.key_epoch == e.inode.key_epoch
                }),
                "SETXATTR of a missing inode or mismatched type/domain/epoch",
            )
        }
        Record::RemoveXattr(e) => {
            let inode = get_inode(r, e.id, crypto)?;
            require(
                inode.is_some_and(|i| {
                    i.file_type == e.inode.file_type
                        && i.domain_id == e.inode.domain_id
                        && i.key_epoch == e.inode.key_epoch
                }),
                "REMOVEXATTR of a missing inode or mismatched type/domain/epoch",
            )
        }
        Record::PunchHole(e) => {
            let inode = get_inode(r, e.id, crypto)?;
            require(
                inode.is_some_and(|i| {
                    i.file_type == FileType::Regular
                        && i.domain_id == e.inode.domain_id
                        && i.key_epoch == e.inode.key_epoch
                }),
                "PUNCH_HOLE of a missing inode or mismatched type/domain/epoch",
            )
        }
        Record::OrphanUnlink(e) => {
            let (dom, ep) = require_dir(
                r,
                e.parent,
                crypto,
                "parent of an orphan-unlinked entry is not a directory",
            )?;
            let stored = require_entry(
                r,
                e.parent,
                dom,
                ep,
                &e.name,
                e.victim,
                FileType::Regular,
                e.cookie,
                crypto,
                "orphan-unlinked entry",
            )?;
            require(
                stored.nlink == 1 && e.victim_inode.nlink == 0,
                "ORPHAN_UNLINK requires stored nlink == 1 and post-image nlink == 0",
            )?;
            require(
                stored.domain_id == e.victim_inode.domain_id
                    && stored.key_epoch == e.victim_inode.key_epoch,
                "ORPHAN_UNLINK victim domain/epoch mismatch",
            )?;
            require(
                r.get(&orphan_key(e.victim))?.is_none(),
                "ORPHAN_UNLINK marker already exists",
            )
        }
        Record::ReclaimOrphan { id } => require(
            r.get(&orphan_key(*id))?.is_some(),
            "RECLAIM_ORPHAN without orphan marker",
        ),
    }
}

/// Deletes every extended attribute row (`X ‖ ino ‖ *`) inside the current write transaction.
fn apply_delete_all_xattrs<W: WriteTxn>(w: &mut CowTxn<W>, ino: InodeId) -> Result<()> {
    let (start, end) = xattr_range(ino);
    let s = match &start {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    };
    let e = match &end {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    };
    loop {
        let rows = w.range(s, e, 1024)?;
        if rows.is_empty() {
            break;
        }
        for (k, _) in rows {
            w.delete(&k)?;
        }
    }
    Ok(())
}

/// Clears (and optionally rebuilds) the casefold index `C` inside the current write transaction
/// using bounded 1024-row batches (`WP-2.4b`, `PC-14`).
fn apply_rebuild_casefold_index<W: WriteTxn>(
    w: &mut CowTxn<W>,
    enable: bool,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    let (start, end) = all_casefold_range();
    let s = match &start {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    };
    let e = match &end {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    };
    loop {
        let rows = w.range(s, e, 1024)?;
        if rows.is_empty() {
            break;
        }
        for (k, _) in rows {
            w.delete(&k)?;
        }
    }
    if !enable {
        return Ok(());
    }
    let end_r = [PREFIX_COOKIE + 1];
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let rs = match &cursor {
            None => Bound::Included(&[PREFIX_COOKIE][..]),
            Some(c) => Bound::Excluded(c.as_slice()),
        };
        let rows = w.range(rs, Bound::Excluded(&end_r[..]), 1024)?;
        if rows.is_empty() {
            break;
        }
        cursor = rows.last().map(|(k, _)| k.clone());
        for (k, val) in rows {
            let (parent, _cookie) = parse_cookie_key(&k)?;
            let parent_inode = get_inode(w, parent, crypto)?
                .ok_or_else(|| violated("cookie index references missing parent directory"))?;
            let ce = decode_cookie_entry(&val, parent, parent_inode.domain_id, crypto)?;
            let folded = fold_name_bytes(&ce.name)
                .map_err(|_| violated("non-UTF-8 entry name during casefold rebuild"))?;
            if let Some(c) = crypto {
                let sub = c.domain_subkeys(parent_inode.domain_id, parent_inode.key_epoch)?;
                let ckey = encrypted_casefold_key(parent, &sub.name, &folded);
                if w.get(&ckey)?.is_some() {
                    return Err(violated("duplicate casefold key during index rebuild"));
                }
                let cval = c.with_rng(|rng| {
                    seal_domain_name(
                        &sub.name,
                        c.dataset_id(),
                        parent_inode.domain_id,
                        parent_inode.key_epoch,
                        parent,
                        &ce.name,
                        rng,
                    )
                })?;
                w.put(&ckey, &cval)?;
            } else {
                let ckey = casefold_key(parent, &folded)?;
                if w.get(&ckey)?.is_some() {
                    return Err(violated("duplicate casefold key during index rebuild"));
                }
                w.put(&ckey, &ce.name)?;
            }
        }
    }
    Ok(())
}

/// Deletes every quota usage row and, with `on`, recounts them (`WP-2.5a`).
fn apply_rebuild_quota<W: WriteTxn>(
    w: &mut CowTxn<W>,
    on: bool,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    let kvs = quota::rebuild_kvs(w, on, crypto)?;
    apply_kvs(w, &kvs)
}

/// Applies precomputed KV mutations into `w`.
pub(crate) fn apply_kvs<W: WriteTxn>(w: &mut CowTxn<W>, kvs: &[super::overlay::Kv]) -> Result<()> {
    for (k, v) in kvs {
        match v {
            Some(v) => w.put(k, v)?,
            None => w.delete(k)?,
        }
    }
    Ok(())
}

/// Marks the dataset as one with ACLs, in the transaction that stores one: a binary that does not
/// know [`INCOMPAT_ACL`] would enforce the mode instead (TM-PE-07). The bit is never cleared.
fn mark_acl_feature<W: WriteTxn>(w: &mut CowTxn<W>) -> Result<()> {
    let raw = w
        .get(&format_key())?
        .ok_or_else(|| violated("ACL on an uninitialised dataset"))?;
    let mut format = FormatRecord::decode(&raw)?;
    if format.stamp.incompat & INCOMPAT_ACL == 0 {
        format.stamp.incompat |= INCOMPAT_ACL;
        w.put(&format_key(), &format.encode())?;
    }
    Ok(())
}

/// After the rows of a snapshot record are in `w`: marks the dataset as one with snapshots, so that a
/// binary that would not preserve rows opens it read-only (the bit is never cleared), and gives `w`
/// the new snapshot list before anything else changes.
fn after_snapshot_record<W: WriteTxn>(
    w: &mut CowTxn<W>,
    rec: &Record,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    if matches!(rec, Record::SnapshotCreate(_)) {
        let raw = w
            .get(&format_key())?
            .ok_or_else(|| violated("snapshot of an uninitialised dataset"))?;
        let mut format = FormatRecord::decode(&raw)?;
        if format.stamp.ro_compat & RO_COMPAT_SNAPSHOTS == 0 {
            format.stamp.ro_compat |= RO_COMPAT_SNAPSHOTS;
            w.put(&format_key(), &format.encode())?;
        }
    }
    if matches!(rec, Record::SnapshotCreate(_) | Record::SnapshotDelete(_)) {
        let set = load_snapshot_set(w, crypto)?;
        w.set_snapshots(set);
    }
    Ok(())
}

/// Puts and deletes the engine effects of `rec` in order.
///
/// # Errors
///
/// Engine errors.
pub(crate) fn apply_engine<W: WriteTxn>(
    w: &mut CowTxn<W>,
    rec: &Record,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    let mut casefold = is_casefold_active(w, crypto)?;
    for eff in engine_effects(rec) {
        if matches!(eff, EngineEffect::PutAcl(..)) {
            mark_acl_feature(w)?;
        }
        match eff {
            EngineEffect::DeleteAllXattrs(ino) => apply_delete_all_xattrs(w, ino)?,
            EngineEffect::RebuildCasefoldIndex(enable) => {
                apply_rebuild_casefold_index(w, enable, crypto)?;
                casefold = enable;
            }
            EngineEffect::RebuildQuota(on) => apply_rebuild_quota(w, on, crypto)?,
            _ => {
                let kvs = effect_kvs(&eff, crypto, casefold)?;
                apply_kvs(w, &kvs)?;
            }
        }
    }
    after_snapshot_record(w, rec, crypto)
}

/// Applies the data effects of `rec` in order; `mode` decides `Steady` or `Recovery` per id.
///
/// # Errors
///
/// Data-store errors.
pub(crate) fn apply_data<S: DataStore + ?Sized>(
    data: &S,
    rec: &Record,
    mode: impl Fn(InodeId) -> ApplyMode,
) -> Result<()> {
    for op in data_ops(rec) {
        match op {
            DataOp::Create(id) => data.create_empty(id)?,
            DataOp::Write(id, off, bytes) => data.write_at(id, off, bytes, mode(id))?,
            DataOp::Truncate(id, size) => data.truncate(id, size, mode(id))?,
            DataOp::Remove(id) => data.remove(id, mode(id))?,
            DataOp::PunchHole(id, off, len) => data.punch_hole(id, off, len, mode(id))?,
        }
    }
    Ok(())
}

/// Applies one batch of durable records (§4.3): preconditions and engine effects into one write
/// transaction, then every data effect in LSN order, then `set_applied_lsn(last)` and a lazy
/// commit. Any failure fails the dataset with its cause and is returned.
///
/// # Errors
///
/// The first error; the dataset is failed then.
pub(crate) fn apply_batch<E, D, S>(
    inner: &Inner<E, D, S>,
    st: &mut ApplierState,
    batch: &[Pending],
) -> Result<()>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    let Some(last) = batch.last().map(|p| p.lsn) else {
        return Ok(());
    };
    let fail = |cause: FailureCause, e: Error| {
        inner.fail(cause, &e);
        e
    };
    let mut expected = st.applied;
    for p in batch {
        expected = expected
            .checked_next()
            .ok_or_else(|| fail(FailureCause::Precondition, violated("LSN overflow")))?;
        if p.lsn != expected {
            return Err(fail(
                FailureCause::Precondition,
                violated("applier batch is not contiguous with the applied LSN"),
            ));
        }
    }
    let w = inner
        .engine
        .write()
        .map_err(|e| fail(FailureCause::Engine, e))?;
    let mut w = CowTxn::new(w, st.snapshots.clone());
    for p in batch {
        check_preconditions(&w, &p.record, p.lsn, inner.crypto.as_deref()).map_err(|e| {
            let cause = if e.kind() == ErrorKind::Corrupt {
                FailureCause::Precondition
            } else {
                FailureCause::Engine
            };
            fail(cause, e)
        })?;
        for eff in engine_effects(&p.record) {
            match eff {
                EngineEffect::DeleteAllXattrs(ino) => {
                    apply_delete_all_xattrs(&mut w, ino)
                        .map_err(|e| fail(FailureCause::Engine, e))?;
                }
                EngineEffect::RebuildCasefoldIndex(enable) => {
                    apply_rebuild_casefold_index(&mut w, enable, inner.crypto.as_deref())
                        .map_err(|e| fail(FailureCause::Engine, e))?;
                }
                EngineEffect::RebuildQuota(on) => {
                    apply_rebuild_quota(&mut w, on, inner.crypto.as_deref())
                        .map_err(|e| fail(FailureCause::Engine, e))?;
                }
                EngineEffect::PutAcl(..) => {
                    mark_acl_feature(&mut w).map_err(|e| fail(FailureCause::Engine, e))?;
                }
                _ => {}
            }
        }
        apply_kvs(&mut w, &p.kvs).map_err(|e| fail(FailureCause::Engine, e))?;
        after_snapshot_record(&mut w, &p.record, inner.crypto.as_deref())
            .map_err(|e| fail(FailureCause::Engine, e))?;
    }
    // PERF (1.7): data effects run one call at a time; writes to the same file could be
    // coalesced per batch.
    for p in batch {
        apply_data(&*inner.data, &p.record, |_| ApplyMode::Steady)
            .map_err(|e| fail(FailureCause::DataPlane, e))?;
    }
    w.set_applied_lsn(last)
        .map_err(|e| fail(FailureCause::Engine, e))?;
    let snapshots = w.snapshots().clone();
    w.commit(Commit::Lazy)
        .map_err(|e| fail(FailureCause::Engine, e))?;
    st.snapshots = snapshots;
    st.applied = last;
    let mut committed_packs = Vec::new();
    for p in batch {
        if let Record::RemoteCommit(rc) = p.record.as_ref() {
            st.drained = st.drained.max(rc.drained_lsn);
            committed_packs.extend(rc.packs.iter().cloned());
        }
    }
    if !committed_packs.is_empty() {
        inner
            .data
            .commit_remote_packs(committed_packs)
            .map_err(|e| fail(FailureCause::DataPlane, e))?;
    }
    let mut gc_added = Vec::new();
    let mut gc_removed = Vec::new();
    for p in batch {
        if let Record::RemoteGc(rgc) = p.record.as_ref() {
            gc_added.extend(rgc.added_packs.iter().cloned());
            gc_removed.extend_from_slice(&rgc.removed_pack_ids);
        }
    }
    if !gc_added.is_empty() || !gc_removed.is_empty() {
        inner
            .data
            .apply_remote_gc(gc_added, gc_removed)
            .map_err(|e| fail(FailureCause::DataPlane, e))?;
    }
    let bytes: u64 = batch.iter().map(|p| p.bytes).sum();
    st.bytes_since_checkpoint = st.bytes_since_checkpoint.saturating_add(bytes);
    Ok(())
}

/// Checkpoint at C = the applied LSN (§4.4): (1) `sync_dirty` on the data plane, (2) an engine
/// transaction putting `K = C` committed with [`Commit::Checkpoint`], (3) `retire_before(C + 1)`.
///
/// The order is what makes it safe: `K = C` claims the host holds every data effect up to C
/// durably, so the host sync comes first; the journal records up to C are the only other copy of
/// that state, so they are retired only after both the host data and the engine state are
/// durable. Nothing runs while the dataset is failed (§4.6). Skipped when `K` already is C.
///
/// # Errors
///
/// `ReadOnly` if the dataset has failed; the error of the failing step (which fails the
/// dataset).
pub(crate) fn checkpoint<E, D, S>(inner: &Inner<E, D, S>, st: &mut ApplierState) -> Result<()>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    inner.failures.check_mutable()?;
    let c = st.applied;
    if c == st.checkpoint && c == st.carved {
        return Ok(());
    }
    let fail = |cause: FailureCause, e: Error| {
        inner.fail(cause, &e);
        e
    };
    inner
        .data
        .sync_dirty()
        .map_err(|e| fail(FailureCause::DataPlane, e))?;
    write_checkpoint_with_carve(&*inner.engine, &*inner.data, c, st.snapshots.clone())
        .map_err(|e| fail(FailureCause::Engine, e))?;
    st.checkpoint = c;
    st.carved = c;
    let mut floor = st.checkpoint.min(st.carved);
    if inner.options.retain_journal_until_drained {
        floor = floor.min(st.drained);
    }
    let retired = inner
        .journal
        .with_journal(|j| j.retire_before(Lsn::new(floor.get().saturating_add(1))))
        .map_err(|e| fail(FailureCause::Journal, e))?;
    inner.checkpoints.fetch_add(1, Ordering::SeqCst);
    inner
        .retired_segments
        .fetch_add(retired as u64, Ordering::SeqCst);
    st.bytes_since_checkpoint = 0;
    st.last_checkpoint = inner.clock.monotonic();
    Ok(())
}

/// Step 2 of the checkpoint: atomically commits `K = c`, any object-plane manifest updates (`M`),
/// and (when `data.uses_carve_cursor()`) `V = c` with [`Commit::Checkpoint`] (`INV-5`). `snapshots`
/// are those stored in the engine: they keep the manifests this replaces.
///
/// # Errors
///
/// Engine or data-store manifest update errors.
pub(crate) fn write_checkpoint_with_carve<E: MetadataEngine, S: DataStore + ?Sized>(
    engine: &E,
    data: &S,
    c: Lsn,
    snapshots: SnapshotSet,
) -> Result<()> {
    let manifest_updates = data.take_manifest_updates()?;
    let mut w = CowTxn::new(engine.write()?, snapshots);
    w.put(&checkpoint_key(), &encode_data_lsn(c))?;
    for (ino, val) in manifest_updates {
        let key = manifest_key(ino, 0);
        match val {
            Some(bytes) => w.put(&key, &bytes)?,
            None => w.delete(&key)?,
        }
    }
    if data.uses_carve_cursor() {
        w.put(&carved_key(), &encode_carved_lsn(c))?;
    }
    w.set_applied_lsn(c)?;
    w.commit(Commit::Checkpoint)
}
