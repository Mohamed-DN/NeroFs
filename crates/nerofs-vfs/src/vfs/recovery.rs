// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Startup and recovery (`WP-1.5.md` §5).
//!
//! 1. The caller opened the engine (its own stamp is checked there).
//! 2. One snapshot: `F` absent requires applied LSN 0; `F` present is checked (stamp, dataset id).
//! 3. `L` = applied LSN, `K` = data-synced LSN (absent = 0); `K > L` is `Corrupt`.
//! 4. `Journal::open(.., known_durable = L)`; 5. `K + 1 < first_lsn` is `Corrupt`.
//! 6. Pass 1 over `(K, last]` builds the removal set of R-1.5-19; pass 2 replays: every record's
//!    data effects (`Recovery` only for an id this record or a later one removes, `Steady`
//!    otherwise); records above `L` also get their preconditions and engine effects, committed
//!    lazily every `recovery_commit_records` records. An empty engine whose first record is not
//!    INIT is `Corrupt`.
//! 7. Empty engine and empty journal: INIT is appended (`local-durable`) and applied.
//! 8. Every recovered record is durable after `open` (R-1.2-11), so applied = last LSN; a
//!    checkpoint runs unless `K` already equals it. 9. `next = limit = N`; the applier starts.
//!
//! The replay never reads the clock (A11): times come from the records. With an unknown
//! `ro_compat` feature bit nothing is written: the records from `K + 1` are loaded into the
//! overlay, readers see the whole logged state, and mutations return `ReadOnly`.
//!
//! # What the journal repaired (R-1.8-4)
//!
//! `Journal::open` returns a `RecoveryReport`. The VFS logs a cut tail or a removed half-created
//! segment at `warn` (with the applied LSN and the journal end) and keeps the report, see
//! `Vfs::recovery_report`. With journal v2 (`B-P2-01`, WP-2.1b), when a later CRC-verified record
//! carries `known_durable_lsn >= corrupt_lsn`, recovery refuses with `ErrorKind::Corrupt` without
//! truncating the segment.
//!
//! # A metadata engine that lost its newest commit (WP-2.5b §7.3)
//!
//! redb falls back to its older commit when the newest one is damaged. What each commit holds
//! must then come from somewhere else:
//!
//! - *Applied records* and everything derived from them (rows, format flags such as the ACL bit,
//!   the remote catalog, `W`): from the journal, which is only retired up to `min(K, V)`.
//! - *Checkpoints* (`K`, `V`, manifests) and the *boot counter* `E`: `K` and `E` are not in the
//!   journal, and data may be deleted because of a checkpoint. So both are committed into both
//!   slots (`protect_checkpoint`) before anything relies on them; a fallback finds them again.
//! - *Purge* leaves an empty journal, which step 4 refuses for a non-zero applied LSN.
//!
//! Domain keys, the owner of the data directory and the dataset id are not in the engine.
//!
//! # Replay and the host's file size limit (R-1.8-6)
//!
//! `write` and `setattr` refuse a size above the data store's `max_file_size` before logging, so
//! a record the host refuses for good is not written by this binary. If replay still meets one
//! (a journal from a host with a higher limit, or a limit that changed), the data plane error
//! fails `Vfs::open` and the dataset stays closed with that error: nothing is dropped and no
//! record is skipped. The operator moves the dataset to a file system that takes the size, as
//! for `ENOSPC` (OQ-5, R-1.5-10).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};

use crate::state::{StateConfig, StateManager};

use nerofs_core::durability::Durability;
use nerofs_core::format::Access;
use nerofs_core::id::{DatasetId, DomainId, Generation, InodeId, KeyEpoch, Lsn};
use nerofs_core::time::Clock;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_journal::{GroupCommit, Journal, MarkState, RecoveryReport};
use nerofs_metadata::cow::{CowTxn, SnapshotSet};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::manifest::join_readable_pieces;
use nerofs_metadata::schema::{
    FileType, FormatRecord, InodeRecord, KeyRange, Mode, PREFIX_COOKIE, PREFIX_INODE,
    PREFIX_MANIFEST, PREFIX_REMOTE_PACK, ProfileRecord, RemotePackMeta, SemanticProfile,
    UNICODE_CASEFOLD_VERSION, all_casefold_range, alloc_key, carved_key, casefold_key,
    checkpoint_key, decode_carved_lsn, decode_data_lsn, decode_drained_lsn, decode_limit,
    drained_key, encode_limit, encrypted_casefold_key, epoch_key, fold_name_bytes, format_key,
    inode_key, open_meta_value, orphan_range, parse_cookie_key, parse_inode_key, parse_orphan_key,
    parse_remote_pack_key, profile_key,
};
use nerofs_storage::object::gc::GcTracker;

use super::admit::{metadata_room, reclaim_need};
use super::apply::{
    apply_data, apply_engine, check_preconditions, check_replayed, stored_manifest,
    write_checkpoint_with_carve,
};
use super::overlay::{
    DataOp, Kv, Overlay, Pending, View, charged, data_ops, decode_cookie_entry, get_inode,
    get_inode_row, is_erased, live_inode, record_kvs, seal_casefold_name, sealed_domains,
    unreadable_leftovers,
};
use super::pace::Pace;
use super::restore::finish_restore;
use super::schedule::Paces;
use super::scrub::ScrubRuntime;
use super::snapshot::{load_snapshot_set, read_snapshot_global};
use super::turn::TurnLock;
use super::{
    Alloc, ApplierMode, ApplierState, Control, DiskWork, FailureCause, Failures, ID_BLOCK,
    INIT_LIMIT, Inner, Vfs, VfsOptions, applier, quota,
};
use crate::crypto::DatasetCrypto;
use crate::data::{ApplyMode, DataStore};
use crate::record::{self, Record, record_domain};

/// Reports what `Journal::open` repaired (R-1.8-4, CJ-1). A cut tail may hold records that were
/// acknowledged `local-durable` but are past the engine's applied LSN (a bit flip inside one
/// checkpoint interval looks the same as a torn write), so a cut is never silent.
fn log_recovery(report: &RecoveryReport, applied: Lsn, journal_last: Lsn) {
    if report.truncated_bytes > 0 {
        tracing::warn!(
            truncated_bytes = report.truncated_bytes,
            reason = report.truncation_reason.unwrap_or("unknown"),
            applied_lsn = applied.get(),
            journal_last_lsn = journal_last.get(),
            "journal recovery cut bytes from the end of the last segment; \
             records in the cut part that were acknowledged local-durable are lost"
        );
    }
    for name in &report.retired_damaged {
        tracing::error!(
            segment = name.as_str(),
            "journal recovery removed a segment that is damaged or older than a damaged one; \
             the last checkpoint already holds everything in it"
        );
    }
    if let Some(name) = &report.removed_segment {
        tracing::warn!(
            segment = name.as_str(),
            "journal recovery removed a segment whose creation did not finish"
        );
    }
    if let MarkState::Unusable(why) = &report.mark {
        tracing::warn!(
            reason = why.as_str(),
            "the durable mark of the journal could not be used and was written anew; damage to the \
             last confirmed changes could not be told from a normal crash this time"
        );
    }
    if let Some(why) = &report.mark_error {
        tracing::warn!(
            reason = why.as_str(),
            "the journal runs without its durable mark; until the next start, damage to the last \
             confirmed changes may go unnoticed"
        );
    }
}

fn corrupt(msg: impl Into<std::borrow::Cow<'static, str>>) -> Error {
    Error::new(ErrorKind::Corrupt, msg)
}

/// What the engine says before replay.
struct EngineStart {
    /// `None` for an empty engine (no `F`).
    access: Option<Access>,
    /// The parsed format record when `F` is present.
    format: Option<FormatRecord>,
    /// Raw stored bytes of metadata key `G` (decoded/decrypted after encryption checks in `open`).
    profile_bytes: Option<Vec<u8>>,
    applied: Lsn,
    checkpoint: Lsn,
    carved: Lsn,
    drained: Lsn,
}

fn read_start<E: MetadataEngine>(engine: &E, dataset: DatasetId) -> Result<EngineStart> {
    let snap = engine.read()?;
    let applied = snap.applied_lsn()?;
    let (access, format) = match snap.get(&format_key())? {
        None => {
            if applied != Lsn::ZERO {
                return Err(corrupt(format!(
                    "metadata has no schema stamp but applied LSN {applied}"
                )));
            }
            (None, None)
        }
        Some(bytes) => {
            let (rec, access) = FormatRecord::open(&bytes, dataset)?;
            (Some(access), Some(rec))
        }
    };
    let profile_bytes = snap.get(&profile_key())?;
    let checkpoint = snap
        .get(&checkpoint_key())?
        .map(|b| decode_data_lsn(&b))
        .transpose()?
        .unwrap_or(Lsn::ZERO);
    if checkpoint > applied {
        return Err(corrupt(format!(
            "data-synced LSN {checkpoint} is above the applied LSN {applied}"
        )));
    }
    let carved = snap
        .get(&carved_key())?
        .map(|b| decode_carved_lsn(&b))
        .transpose()?
        .unwrap_or(checkpoint);
    if carved > applied {
        return Err(corrupt(format!(
            "carved LSN {carved} is above the applied LSN {applied}"
        )));
    }
    let drained = snap
        .get(&drained_key())?
        .map(|b| decode_drained_lsn(&b))
        .transpose()?
        .unwrap_or(Lsn::ZERO);
    if drained > applied {
        return Err(corrupt(format!(
            "drained LSN {drained} is above the applied LSN {applied}"
        )));
    }
    Ok(EngineStart {
        access,
        format,
        profile_bytes,
        applied,
        checkpoint,
        carved,
        drained,
    })
}

fn decode_start_profile(
    format: Option<&FormatRecord>,
    profile_bytes: Option<&[u8]>,
    crypto: Option<&DatasetCrypto>,
) -> Result<(SemanticProfile, u16)> {
    match profile_bytes {
        None => {
            if format.is_some_and(FormatRecord::has_casefold) {
                return Err(corrupt(
                    "format record has INCOMPAT_CASEFOLD_INDEX but profile key G is missing",
                ));
            }
            Ok((SemanticProfile::Posix, UNICODE_CASEFOLD_VERSION))
        }
        Some(raw) => {
            let plain = if let Some(c) = crypto {
                open_meta_value(c.dataset_subkeys(), c.dataset_id(), &profile_key(), raw)?
            } else {
                raw.to_vec()
            };
            let prec = ProfileRecord::decode(&plain)?;
            if format.is_some_and(|f| f.has_casefold() != prec.profile.uses_casefold()) {
                return Err(corrupt(
                    "profile key G disagrees with INCOMPAT_CASEFOLD_INDEX",
                ));
            }
            Ok((prec.profile, prec.unicode_version))
        }
    }
}

/// The deletion of every row of `range`, for the overlay of a read-only open.
fn range_deletes<R: ReadTxn>(view: &R, range: &KeyRange, out: &mut Vec<Kv>) -> Result<()> {
    let end = range.1.as_ref().map(Vec::as_slice);
    let mut from = range.0.clone();
    loop {
        let rows = view.range(from.as_ref().map(Vec::as_slice), end, 1024)?;
        let Some((last, _)) = rows.last() else {
            return Ok(());
        };
        from = Bound::Excluded(last.clone());
        out.extend(rows.into_iter().map(|(k, _)| (k, None)));
    }
}

/// Computes overlay KV updates for `RebuildCasefoldIndex(enable)` against a read-only view.
fn rebuild_casefold_kvs<R: ReadTxn>(
    view: &R,
    enable: bool,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<Kv>> {
    let mut out = Vec::new();
    range_deletes(view, &all_casefold_range(), &mut out)?;
    if !enable {
        return Ok(out);
    }
    let sealed = sealed_domains(view, crypto)?;
    let mut seen = BTreeSet::new();
    let end_r = [PREFIX_COOKIE + 1];
    let mut r_cursor: Option<Vec<u8>> = None;
    loop {
        let rs = match &r_cursor {
            None => Bound::Included(&[PREFIX_COOKIE][..]),
            Some(k) => Bound::Excluded(k.as_slice()),
        };
        let rows = view.range(rs, Bound::Excluded(&end_r[..]), 1024)?;
        if rows.is_empty() {
            break;
        }
        r_cursor = rows.last().map(|(k, _)| k.clone());
        for (k, val) in rows {
            let (parent, cookie) = parse_cookie_key(&k)?;
            let parent_inode = get_inode(view, parent, crypto)?
                .ok_or_else(|| corrupt("cookie index references missing parent directory"))?;
            if sealed.binary_search(&parent_inode.domain_id).is_ok() {
                continue;
            }
            let ce = decode_cookie_entry(&val, parent, cookie, parent_inode.domain_id, crypto)?;
            let folded = fold_name_bytes(&ce.name)
                .map_err(|_| corrupt("non-UTF-8 entry name during casefold rebuild"))?;
            let (ckey, cval) = if let Some(c) = crypto {
                let sub = c.domain_subkeys(parent_inode.domain_id, parent_inode.key_epoch)?;
                let ckey = encrypted_casefold_key(parent, &sub.name, &folded);
                let cval = seal_casefold_name(
                    c,
                    parent_inode.domain_id,
                    parent_inode.key_epoch,
                    &ckey,
                    &ce.name,
                )?;
                (ckey, cval)
            } else {
                (casefold_key(parent, &folded)?, ce.name)
            };
            if !seen.insert(ckey.clone()) {
                return Err(corrupt("duplicate casefold key during index rebuild"));
            }
            out.push((ckey, Some(cval)));
        }
    }
    Ok(out)
}

/// Decodes one row of the remote catalog and checks it against its key.
pub(super) fn decode_remote_pack_row(
    key: &[u8],
    value: &[u8],
    crypto: Option<&DatasetCrypto>,
) -> Result<RemotePackMeta> {
    let meta = if let Some(c) = crypto {
        RemotePackMeta::decode(&open_meta_value(
            c.dataset_subkeys(),
            c.dataset_id(),
            key,
            value,
        )?)?
    } else {
        RemotePackMeta::decode(value)?
    };
    if meta.pack_id != parse_remote_pack_key(key)? {
        return Err(corrupt(
            "remote pack metadata pack_id disagrees with catalog key",
        ));
    }
    Ok(meta)
}

fn load_manifests_from_engine<E: MetadataEngine, S: DataStore>(engine: &E, data: &S) -> Result<()> {
    let rows = engine.read()?.range(
        Bound::Included(&[PREFIX_MANIFEST][..]),
        Bound::Excluded(&[PREFIX_MANIFEST + 1][..]),
        usize::MAX,
    )?;
    data.load_manifests(join_readable_pieces(rows)?)
}

fn load_remote_packs_from_engine<E: MetadataEngine, S: DataStore>(
    engine: &E,
    data: &S,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    if !data.uses_carve_cursor() {
        return Ok(());
    }
    let rows = engine.read()?.range(
        Bound::Included(&[PREFIX_REMOTE_PACK][..]),
        Bound::Excluded(&[PREFIX_REMOTE_PACK + 1][..]),
        usize::MAX,
    )?;
    let mut packs = Vec::with_capacity(rows.len());
    let mut damaged = BTreeSet::new();
    let contained = data.scrub_data().is_some_and(|d| d.is_degraded_open());
    for (k, v) in rows {
        match decode_remote_pack_row(&k, &v, crypto) {
            Ok(meta) => packs.push(meta),
            // Only this pack is out of reach (WP-2.5b §5.4). A newer format is no damage.
            Err(e) if e.kind() == ErrorKind::Corrupt && contained => {
                let pack_id = parse_remote_pack_key(&k)?;
                tracing::error!(pack_id, error = %e, "a remote catalog row is damaged");
                damaged.insert(pack_id);
            }
            Err(e) => return Err(e),
        }
    }
    data.load_remote_packs(packs)?;
    data.scrub_data()
        .map_or(Ok(()), |d| d.set_damaged_catalog_rows(damaged))
}

/// What pass 1 learns before anything is written.
struct Scan {
    /// R-1.5-19: for every id removed by a record in `(K, last]`, the highest such LSN. A data
    /// effect of the record at LSN `x` on `id` runs in `Recovery` mode exactly when
    /// `removed[id] >= x`.
    removed: BTreeMap<InodeId, Lsn>,
    /// On an empty engine: how the stamp of the INIT that replay will apply may be opened
    /// (Minor-2). Checked here, so a foreign or read-only INIT stops the open before any write.
    init_access: Option<Access>,
    /// On an empty engine: the `default_domain` recorded in INIT.
    init_domain: Option<DomainId>,
    /// The profile set by the last `SetProfile` that replay will apply.
    profile: Option<SemanticProfile>,
    /// Every file created in the range, with the largest size any record of the range gave it.
    created: BTreeMap<InodeId, u64>,
    /// The inode ids `[from, limit)` that the range reserved, so only it can have created their
    /// files.
    reserved: Option<(u64, u64)>,
}

/// Pass 1 over `(min(K, V), last]`.
fn scan<D: JournalDir>(
    journal: &Journal<D>,
    start: &EngineStart,
    dataset: DatasetId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Scan> {
    let mut removed = BTreeMap::new();
    let mut init_access = None;
    let mut init_domain = None;
    let mut profile = None;
    let mut created = BTreeMap::new();
    let mut reserved = None;
    let replay_floor = start.checkpoint.min(start.carved);
    for rec in journal.replay(next(replay_floor))? {
        let rec = rec?;
        let r = record::decode(rec.kind, &rec.payload, rec.lsn, crypto)?;
        for op in data_ops(&r) {
            let (id, size) = match op {
                DataOp::Create(id, _) => {
                    created.insert(id, 0);
                    continue;
                }
                DataOp::Write(id, off, bytes) => (id, off.saturating_add(bytes.len() as u64)),
                DataOp::Truncate(id, size) => (id, size),
                DataOp::Remove(_) | DataOp::PunchHole(..) => continue,
            };
            if let Some(max) = created.get_mut(&id) {
                *max = size.max(*max);
            }
        }
        if let Record::Alloc { limit } = r.inner() {
            let from = reserved.map_or(limit.saturating_sub(ID_BLOCK), |(from, _)| from);
            reserved = Some((from, *limit));
        }
        match r.inner() {
            // Only a removal of the last name of a regular file removes its host file (R-MB3-23).
            Record::Unlink(e) if e.survivor.is_none() && e.victim_type == FileType::Regular => {
                removed.insert(e.victim, rec.lsn);
            }
            Record::Rename(e) => {
                if let Some(rep) = &e.replaced
                    && rep.survivor.is_none()
                    && rep.file_type == FileType::Regular
                {
                    removed.insert(rep.id, rec.lsn);
                }
            }
            Record::CasefoldRename { rename: e, .. } => {
                if let Some(rep) = &e.replaced
                    && rep.survivor.is_none()
                    && rep.file_type == FileType::Regular
                {
                    removed.insert(rep.id, rec.lsn);
                }
            }
            Record::ReclaimOrphan { id } => {
                removed.insert(*id, rec.lsn);
            }
            Record::Init { format, .. }
                if start.access.is_none() && rec.lsn > start.applied && init_access.is_none() =>
            {
                init_access = Some(format.check(dataset)?);
                init_domain = Some(format.default_domain);
            }
            Record::SetProfile { profile: to, .. } if rec.lsn > start.applied => {
                profile = Some(*to);
            }
            _ => {}
        }
    }
    Ok(Scan {
        removed,
        init_access,
        init_domain,
        profile,
        created,
        reserved,
    })
}

fn next(lsn: Lsn) -> Lsn {
    Lsn::new(lsn.get().saturating_add(1))
}

/// A write transaction that preserves rows for the snapshots stored in it.
fn cow_write<'a, E: MetadataEngine>(
    engine: &'a E,
    crypto: Option<&DatasetCrypto>,
) -> Result<CowTxn<E::Write<'a>>> {
    let w = engine.write()?;
    let snapshots = load_snapshot_set(&w, crypto)?;
    Ok(CowTxn::new(w, snapshots))
}

fn restore_pending() -> Error {
    Error::new(
        ErrorKind::Unavailable,
        "a snapshot restore was interrupted; open the dataset writable to complete it",
    )
}

/// Threads of [`check_sizes`], and how many files are worth one.
const CHECK_THREADS: usize = 8;
const MIN_FILES_PER_THREAD: usize = 1024;

/// What the replay leaves behind.
struct Replayed {
    /// The engine holds a schema stamp.
    initialised: bool,
    /// The usage counters may be wrong, see [`check_replayed`].
    usage_lost: bool,
}

/// Pass 2 (§5 step 6).
fn replay<E: MetadataEngine, D: JournalDir, S: DataStore>(
    engine: &E,
    journal: &Journal<D>,
    data: &S,
    start: &EngineStart,
    removed: &BTreeMap<InodeId, Lsn>,
    commit_every: usize,
    crypto: Option<&DatasetCrypto>,
) -> Result<Replayed> {
    let mut initialised = start.access.is_some();
    let mut txn: Option<CowTxn<E::Write<'_>>> = None;
    let mut in_txn = 0usize;
    let mut usage_lost = false;
    let replay_floor = start.checkpoint.min(start.carved);
    for rec in journal.replay(next(replay_floor))? {
        let rec = rec?;
        let lsn = rec.lsn;
        let r = record::decode(rec.kind, &rec.payload, rec.lsn, crypto)?;
        if lsn > start.applied {
            if !initialised && !matches!(r, Record::Init { .. }) {
                return Err(corrupt(format!(
                    "empty metadata engine but journal record {lsn} is not INIT"
                )));
            }
            initialised = true;
        }
        let mode = |id: InodeId| {
            if removed.get(&id).is_some_and(|&at| at >= lsn) {
                ApplyMode::Recovery
            } else {
                ApplyMode::Steady
            }
        };
        if lsn <= start.applied {
            // Already in the engine: only the data plane is redone (from K + 1, R-1.5-5). An open that
            // failed after this record left no trace that the usage has to be counted again; the
            // journal is replayed from here until a recovery is complete.
            usage_lost = usage_lost || is_erased(crypto, record_domain(&r))?;
            check_replay_limit(data, lsn, &r)?;
            replay_data(engine, data, lsn, &r, mode, crypto)?;
        } else {
            let mut w = match txn.take() {
                Some(w) => w,
                None => cow_write(engine, crypto)?,
            };
            check_snapshot_replay(start, &r, lsn)?;
            // As in the applier: a record that violates a precondition never reaches the host
            // (Minor-5).
            check_replayed(&w, &r, lsn, crypto, &mut usage_lost)?;
            check_replay_limit(data, lsn, &r)?;
            replay_data(engine, data, lsn, &r, mode, crypto)?;
            apply_engine(&mut w, &r, crypto)?;
            w.set_applied_lsn(lsn)?;
            in_txn += 1;
            if in_txn >= commit_every {
                w.commit(Commit::Lazy)?;
                in_txn = 0;
            } else {
                txn = Some(w);
            }
        }
    }
    if let Some(w) = txn {
        w.commit(Commit::Lazy)?;
    }
    Ok(Replayed {
        initialised,
        usage_lost,
    })
}

/// Refuses to rebuild metadata across a snapshot or a restore. Both are logged right after a
/// checkpoint, so metadata from before that checkpoint was lost or replaced by an older copy. The
/// manifests of that moment are then gone, and a snapshot rebuilt from the journal could lack content
/// without anybody noticing.
fn check_snapshot_replay(start: &EngineStart, r: &Record, lsn: Lsn) -> Result<()> {
    if matches!(
        r,
        Record::SnapshotCreate(_) | Record::SnapshotRestore { .. }
    ) && (next(start.checkpoint) != lsn || next(start.carved) != lsn)
    {
        return Err(corrupt(format!(
            "the metadata was lost or is older than a snapshot or restore in the journal (record {lsn}) \
             and cannot be rebuilt from it; put metadata, journal and data back from the same backup \
             (docs/OPERATIONS.md §7)"
        )));
    }
    Ok(())
}

/// [`apply_data`], but of a file in an erased domain only its creation and removal: every other
/// change needs the key, and the content is out of reach anyway.
///
/// The same for a file whose manifest is lost, if the store contains such damage (WP-2.5b §5.4): there is
/// nothing to apply the change to, and one file must not keep the dataset closed. Reading the file
/// fails before and after, scrub reports it, and it can only be removed.
fn replay_data<E: MetadataEngine, S: DataStore + ?Sized>(
    engine: &E,
    data: &S,
    lsn: Lsn,
    r: &Record,
    mode: impl Fn(InodeId) -> ApplyMode,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    let changes_content = data_ops(r)
        .iter()
        .any(|op| !matches!(op, DataOp::Create(..) | DataOp::Remove(_)));
    if changes_content && is_erased(crypto, record_domain(r))? {
        return Ok(());
    }
    if changes_content && let Some(chunks) = data.scrub_data().filter(|d| d.is_degraded_open()) {
        for id in data_ops(r).iter().map(DataOp::id) {
            if chunks.check_edit(id).is_ok() {
                continue;
            }
            // The change is given up for good, so be sure that the manifest is.
            if let Some(raw) = stored_manifest(&engine.read()?, id)?
                && chunks.check_manifest(id, &raw).is_ok()
            {
                return Err(Error::new(
                    ErrorKind::Io,
                    format!("two reads of the chunk manifest of file {id} differ; open again"),
                ));
            }
            tracing::error!(
                inode = id.get(),
                lsn = lsn.get(),
                "a change to a file with a lost chunk manifest cannot be applied and is lost too"
            );
            chunks.drop_unknown_manifest(id)?;
            return Ok(());
        }
    }
    apply_data(data, r, mode)?;
    // The size after the record is known, so whatever the host has behind it is wrong: it comes from
    // a later record, or from a write that failed (see `data_native`). Cutting it is safe because
    // every later record is replayed too. A crash in here only leaves more behind the end, for the
    // next replay.
    if data.exposed_block().is_some() {
        for (id, size) in ends_of(r) {
            data.settle_end(id, size)?;
        }
    }
    Ok(())
}

/// The files that end where `r` changed them, with their size.
fn ends_of(r: &Record) -> Vec<(InodeId, u64)> {
    let written_to_end = |size: u64| {
        move |op: DataOp<'_>| match op {
            DataOp::Write(id, off, bytes) if off.saturating_add(bytes.len() as u64) == size => {
                Some((id, size))
            }
            DataOp::Truncate(id, size) => Some((id, size)),
            _ => None,
        }
    };
    let size = match r.inner() {
        Record::Write(w) => w.inode.size,
        _ => 0,
    };
    data_ops(r)
        .into_iter()
        .filter_map(written_to_end(size))
        .collect()
}

/// Whether the engine has `ino` as a regular file, which needs a manifest in a data store that keeps
/// them. A row that does not decode is the damage of that row, and does not count here. Nor does a
/// file of a sealed domain: nobody can read it, and a purge takes its manifest before its inode row.
pub(super) fn needs_manifest<R: ReadTxn>(
    r: &R,
    ino: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<bool> {
    match get_inode_row(r, ino, crypto) {
        Ok(Some(row)) if row.file_type == FileType::Regular => match crypto {
            Some(c) => Ok(!c.is_domain_sealed(row.domain_id)?),
            None => Ok(true),
        },
        Ok(_) => Ok(false),
        Err(e) if e.kind() == ErrorKind::Corrupt => Ok(false),
        Err(e) => Err(e),
    }
}

/// Finds the files that lost their manifest without a trace, before anything can take their chunks
/// for garbage. A file in `created` has none yet: the replay creates it.
fn note_missing_manifests<E: MetadataEngine, S: DataStore>(
    engine: &E,
    data: &S,
    created: &BTreeMap<InodeId, u64>,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    let Some(chunks) = data.scrub_data() else {
        return Ok(());
    };
    let snap = engine.read()?;
    let mut from = vec![PREFIX_INODE];
    loop {
        let rows = snap.range(
            Bound::Included(&from),
            Bound::Excluded(&[PREFIX_INODE + 1]),
            1024,
        )?;
        let Some((last, _)) = rows.last() else {
            return Ok(());
        };
        from.clone_from(last);
        from.push(0);
        for (key, _) in rows {
            let ino = parse_inode_key(&key)?;
            if !created.contains_key(&ino)
                && !chunks.has_file(ino)?
                && needs_manifest(&snap, ino, crypto)?
            {
                chunks.note_missing_manifest(ino)?;
            }
        }
    }
}

/// Refuses a record whose write end or size is above the data store's maximum file size before
/// the host is touched (R-1.8-6, M-1): the host would answer `EFBIG`, or raise `SIGXFSZ` under a
/// lowered `RLIMIT_FSIZE` and end the process on every start. The dataset stays closed; nothing
/// is dropped.
fn check_replay_limit<S: DataStore + ?Sized>(data: &S, lsn: Lsn, r: &Record) -> Result<()> {
    let limit = data.max_file_size();
    for op in data_ops(r) {
        let needed = match op {
            DataOp::Write(_, off, bytes) => off.saturating_add(bytes.len() as u64),
            DataOp::Truncate(_, size) => size,
            DataOp::Create(..) | DataOp::Remove(_) | DataOp::PunchHole(..) => continue,
        };
        if needed > limit {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!(
                    "journal record {lsn} needs a file of {needed} bytes but the data store takes at \
                     most {limit}; move the dataset to a file system that takes this size"
                ),
            ));
        }
    }
    Ok(())
}

/// Bars every domain that the domain table shows as sealed from client operations.
fn bar_sealed_domains<R: ReadTxn>(r: &R, crypto: Option<&DatasetCrypto>) -> Result<()> {
    match crypto {
        Some(c) => c.seal_domains(&sealed_domains(r, crypto)?),
        None => Ok(()),
    }
}

/// Logs `rec` durably and applies it, while nothing else runs yet.
pub(super) fn log_at_open<E: MetadataEngine, D: JournalDir, S: DataStore + ?Sized>(
    engine: &E,
    journal: &mut Journal<D>,
    data: &S,
    rec: &Record,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    log_checked(engine, journal, rec, crypto, || {
        apply_data(data, rec, |_| ApplyMode::Recovery)
    })
}

/// Appends `rec` durably once the engine has taken it in a transaction that is not committed yet:
/// a record in the journal that cannot be applied would stop this and every later open. `on_data`
/// runs between the append and the commit.
fn log_checked<E: MetadataEngine, D: JournalDir>(
    engine: &E,
    journal: &mut Journal<D>,
    rec: &Record,
    crypto: Option<&DatasetCrypto>,
    on_data: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let lsn = journal.next_lsn()?;
    let (kind, payload) = record::encode(rec, lsn, crypto)?;
    let mut w = cow_write(engine, crypto)?;
    check_preconditions(&w, rec, lsn, crypto)?;
    apply_engine(&mut w, rec, crypto)?;
    w.set_applied_lsn(lsn)?;
    journal.append_at(lsn, kind, &payload, Durability::LocalDurable)?;
    on_data()?;
    w.commit(Commit::Lazy)
}

/// Reclaims all surviving orphan markers (`Z ‖ ino`) on a writable open (`PC-7`, `WP-2.4a`).
fn reclaim_orphans<E: MetadataEngine, D: JournalDir, S: DataStore>(
    engine: &E,
    journal: &mut Journal<D>,
    data: &S,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    let (start, end) = orphan_range();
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
    let snapshots = load_snapshot_set(&engine.read()?, crypto)?;
    // Room for copies at the last checkpoint, less what was taken since.
    let mut room = 0u64;
    let mut settled = false;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let from = cursor.as_deref().map_or(s, Bound::Excluded);
        let rows = engine.read()?.range(from, e, 1024)?;
        if rows.is_empty() {
            break;
        }
        cursor = rows.last().map(|(k, _)| k.clone());
        for (k, _) in rows {
            let id = parse_orphan_key(&k)?;
            match live_inode(&engine.read()?, id, crypto) {
                Ok(Some(_)) => {}
                // An orphan of a sealed domain goes with the purge; no record may touch it any more.
                Ok(None) => continue,
                // It stays, still counted, and the dataset opens.
                Err(e) if e.kind() == ErrorKind::Corrupt => {
                    tracing::error!(inode = id.get(), error = %e, "orphan left in place");
                    continue;
                }
                Err(e) => return Err(e),
            }
            let rec = Record::ReclaimOrphan { id };
            if let Some(need) = reclaim_need(engine, &snapshots, &rec, crypto)? {
                // Manifests are written with a checkpoint only, so the engine does not show yet what
                // the replay and the files before this one take.
                if room < need && !settled {
                    checkpoint(engine, data, &snapshots)?;
                    room = metadata_room(engine)?;
                    settled = true;
                }
                match room.checked_sub(need) {
                    Some(left) => room = left,
                    None => {
                        tracing::warn!(
                            inode = id.get(),
                            "no room to remove an unlinked file; left in place"
                        );
                        continue;
                    }
                }
            }
            let counted = quota::count(&engine.read()?, rec.clone(), crypto, None);
            let rec = match counted {
                // With nothing left to replay, damaged counters do not keep the dataset closed:
                // they are rebuilt from the inodes. (A row version of a newer NeroFS cannot be
                // here: the format flags refuse it.)
                Err(e) if matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::UnsupportedFormat) => {
                    tracing::warn!(error = %e, "quota usage is damaged; recounting it");
                    if !recount_usage(engine, journal, data, crypto)? {
                        continue;
                    }
                    quota::count(&engine.read()?, rec, crypto, None)?
                }
                counted => counted?,
            };
            let before = journal.last_lsn();
            match log_at_open(engine, journal, data, &rec, crypto) {
                // Refused before anything was logged: it stays, still counted, and the dataset opens.
                Err(e) if e.kind() == ErrorKind::Corrupt && journal.last_lsn() == before => {
                    tracing::error!(inode = id.get(), error = %e, "orphan left in place");
                    continue;
                }
                done => done?,
            }
            settled = false;
        }
    }
    Ok(())
}

/// A checkpoint of everything recovery has applied so far. The journal keeps its records until the one
/// at the end.
fn checkpoint<E: MetadataEngine, S: DataStore>(
    engine: &E,
    data: &S,
    snapshots: &SnapshotSet,
) -> Result<()> {
    let applied = engine.read()?.applied_lsn()?;
    // The rest of the journal may need all the room there is.
    data.sync_dirty_beside(&|| Ok(u64::MAX), &|_, _| {})?;
    write_checkpoint_with_carve(engine, data, applied, Vec::new(), snapshots.clone())
}

/// Counts the usage of the dataset anew, at open. `false` if an inode or attribute row is damaged, so
/// that it cannot be counted; the stored counters then stay as they are.
fn recount_usage<E: MetadataEngine, D: JournalDir, S: DataStore>(
    engine: &E,
    journal: &mut Journal<D>,
    data: &S,
    crypto: Option<&DatasetCrypto>,
) -> Result<bool> {
    // Before the record is logged: one that cannot be applied would fail this and every later open.
    if let Err(e) = quota::recount(&engine.read()?, crypto) {
        tracing::error!(error = %e, "quota usage cannot be recounted");
        return Ok(false);
    }
    let format = quota::stored_format(&engine.read()?)?;
    let repair = Record::SetQuotaAccounting { on: true, format };
    log_at_open(engine, journal, data, &repair, crypto)?;
    Ok(true)
}

/// The data directory holds more than the metadata and the journal account for.
fn foreign_data(what: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorKind::Corrupt,
        format!(
            "{what}: restore a backup (docs/OPERATIONS.md, section 7), or, to start empty on purpose, \
             move the journal, metadata and data directories away together"
        ),
    )
}

/// Refuses data files that the metadata and the journal do not account for, before the replay writes
/// anything: replaying a CREATE empties its file, so a journal that lost the records after it would
/// lose the content too. Data effects follow the durable journal, so a crash alone never leads here.
///
/// The size check covers only files created in the replayed range: an older file may still have its
/// size from before the checkpoint. Lost records that changed an older file, or that kept the size of a
/// newer one, go unnoticed.
fn check_data_accounted_for<E: MetadataEngine, S: DataStore>(
    engine: &E,
    data: &S,
    pass1: &Scan,
    metadata_lost: bool,
) -> Result<()> {
    let created: Vec<(InodeId, u64)> = pass1.created.iter().map(|(&id, &max)| (id, max)).collect();
    check_sizes(data, &created)?;
    if metadata_lost {
        data.for_each_file(&mut |id| {
            if pass1.created.contains_key(&id) {
                return Ok(());
            }
            Err(foreign_data(format_args!(
                "the metadata was lost and the journal does not know data file {id}, so it is incomplete"
            )))
        })?;
    }
    let (from, reserved) = pass1.reserved.unwrap_or((INIT_LIMIT, INIT_LIMIT));
    for id in (from..reserved).filter_map(InodeId::new) {
        if !pass1.created.contains_key(&id) && data.size(id)?.is_some() {
            return Err(foreign_data(format_args!(
                "the journal does not know how data file {id} was created, so it is incomplete"
            )));
        }
    }
    let stored = engine.read()?.get(&alloc_key())?;
    let stored = stored.map(|b| decode_limit(&b)).transpose()?.unwrap_or(0);
    // The newest block that the metadata has: a file there without a row was created by a record that is
    // lost, because a removal is durable before the checkpoint that forgets it. Objects have no files
    // apart from the metadata.
    if !metadata_lost && !data.uses_carve_cursor() {
        let r = engine.read()?;
        let first = stored.saturating_sub(ID_BLOCK).max(INIT_LIMIT);
        for id in (first..stored).filter_map(InodeId::new) {
            if !pass1.created.contains_key(&id)
                && !pass1.removed.contains_key(&id)
                && r.get(&inode_key(id))?.is_none()
                && data.size(id)?.is_some()
            {
                return Err(foreign_data(format_args!(
                    "neither the metadata nor the journal knows data file {id}: they are older than it, \
                     incomplete, or from another moment than the data"
                )));
            }
        }
    }
    let limit = stored.max(reserved);
    check_ids_unused(data, limit, limit.saturating_add(ID_BLOCK), || {})
}

/// Refuses files that are larger than given. There can be hundreds of thousands, and each takes a few
/// calls to the host, so many are looked at by several threads. The first bad one in order is reported.
fn check_sizes<S: DataStore>(data: &S, files: &[(InodeId, u64)]) -> Result<()> {
    let check = |part: &[(InodeId, u64)]| -> Result<()> {
        for &(id, max) in part {
            if data.size(id)?.is_some_and(|size| size > max) {
                return Err(foreign_data(format_args!(
                    "data file {id} is longer than the journal ever made it, so the journal is incomplete"
                )));
            }
        }
        Ok(())
    };
    let each = files.len().div_ceil(CHECK_THREADS);
    if each < MIN_FILES_PER_THREAD {
        return check(files);
    }
    std::thread::scope(|scope| {
        let started: Vec<_> = files
            .chunks(each)
            .map(|part| {
                let thread = std::thread::Builder::new().spawn_scoped(scope, move || check(part));
                (part, thread)
            })
            .collect();
        let mut first = Ok(());
        for (part, thread) in started {
            let done = match thread {
                Ok(t) => t.join().unwrap_or_else(|_| {
                    Err(Error::new(
                        ErrorKind::Io,
                        "a check of the data files panicked",
                    ))
                }),
                // The system gives no more threads.
                Err(_) => check(part),
            };
            first = first.and(done);
        }
        first
    })
}

/// Refuses to hand out inode ids whose data files exist already: a new file would replace the old
/// one. An id block is durable before its first use, so such a file means that the metadata and the
/// journal are older than the data.
pub(super) fn check_ids_unused<S: DataStore>(
    data: &S,
    from: u64,
    to: u64,
    looked: impl Fn(),
) -> Result<()> {
    for id in (from..to).filter_map(InodeId::new) {
        looked();
        if data.size(id)?.is_some() {
            return Err(foreign_data(format_args!(
                "data file {id} exists, but the metadata and the journal are older than it"
            )));
        }
    }
    Ok(())
}

/// INIT on a new dataset (§5 step 7): appended `local-durable`, then applied.
#[allow(
    clippy::too_many_arguments,
    reason = "initialise takes dataset bootstrap config (owner/mode/crypto)"
)]
fn initialise<E: MetadataEngine, D: JournalDir>(
    engine: &E,
    journal: &mut Journal<D>,
    dataset: DatasetId,
    default_domain: DomainId,
    profile: SemanticProfile,
    clock: &dyn Clock,
    root_uid: u32,
    root_gid: u32,
    root_mode: u32,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    let now = clock.now();
    let format = if crypto.is_some() {
        FormatRecord::current_encrypted(dataset, default_domain)
    } else {
        FormatRecord::current_unencrypted(dataset, default_domain)
    };
    let root_inode = InodeRecord {
        file_type: FileType::Directory,
        mode: Mode::new(root_mode)?,
        uid: root_uid,
        gid: root_gid,
        size: 0,
        nlink: 2,
        generation: Generation::INITIAL,
        change: 1,
        parent: Some(InodeId::ROOT),
        atime: now,
        mtime: now,
        ctime: now,
        btime: now,
        domain_id: default_domain,
        key_epoch: KeyEpoch::INITIAL,
        target: None,
        target_encrypted: false,
        label: None,
        object_locator: false,
        create_verifier: None,
        rdev: None,
    };
    let init = Record::Init {
        format,
        root_inode,
        limit: INIT_LIMIT,
    };
    log_checked(engine, journal, &init, crypto, || Ok(()))?;

    if profile != SemanticProfile::Posix {
        set_first_profile(engine, journal, profile, crypto)?;
    }
    Ok(())
}

/// The second record of a new dataset that is not `posix`. A crash can separate it from INIT; the
/// next open then appends it (see [`profile_is_missing`]).
fn set_first_profile<E: MetadataEngine, D: JournalDir>(
    engine: &E,
    journal: &mut Journal<D>,
    profile: SemanticProfile,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    let format = engine
        .read()?
        .get(&format_key())?
        .ok_or_else(|| corrupt("format record missing"))?;
    let format = FormatRecord::decode(&format)?.with_casefold(profile.uses_casefold());
    let rec = Record::SetProfile {
        profile,
        unicode_version: UNICODE_CASEFOLD_VERSION,
        format,
    };
    log_checked(engine, journal, &rec, crypto, || Ok(()))
}

/// Whether the first open stopped between INIT and the record of its profile: INIT is the whole
/// history and no open ever finished, so nobody has used the dataset with another profile.
fn profile_is_missing<E: MetadataEngine>(engine: &E, last: Lsn) -> Result<bool> {
    Ok(last == Lsn::new(1) && read_boot(&engine.read()?)? == 0)
}

fn check_profile(stored: SemanticProfile, configured: SemanticProfile) -> Result<()> {
    if stored == configured {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::InvalidConfig,
        format!(
            "dataset semantic profile {stored:?} does not match configured {configured:?}; \
             configure {stored:?}, or use switch-profile to change the dataset"
        ),
    ))
}

/// The boot counter of the engine key `E` (absent = 0).
fn read_boot<R: ReadTxn>(r: &R) -> Result<u64> {
    Ok(r.get(&epoch_key())?
        .map(|b| decode_limit(&b))
        .transpose()?
        .unwrap_or(0))
}

/// Increments the boot counter and commits it durably (`Commit::Checkpoint`, R-MB3-14). The
/// applied LSN stays `applied`; no journal record is written, so the journal's LSN space is not
/// touched. Returns the new value.
///
/// No replay could restore a lost value, and a boot counter must never repeat: the checkpoint is
/// protected before the value is used, and a rolled back engine skips the value that a commit
/// without that protection may have held.
fn bump_boot<E: MetadataEngine>(engine: &E, applied: Lsn) -> Result<u64> {
    let mut w = engine.write()?;
    let step = if engine.open_report().rolled_back {
        2
    } else {
        1
    };
    let next = read_boot(&w)?
        .checked_add(step)
        .ok_or_else(|| corrupt("boot counter overflow"))?;
    w.put(&epoch_key(), &encode_limit(next))?;
    w.set_applied_lsn(applied)?;
    w.commit(Commit::Checkpoint)?;
    engine.protect_checkpoint()?;
    Ok(next)
}

fn check_options(o: &VfsOptions) -> Result<()> {
    if o.batch_records == 0 || o.recovery_commit_records == 0 || o.batch_bytes == 0 {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "applier batch and recovery commit sizes must be at least 1",
        ));
    }
    if o.root_mode > 0o777 {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!("root_mode 0o{:o} may set permission bits only", o.root_mode),
        ));
    }
    Ok(())
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Opens (or, on an empty engine and journal, initialises) the dataset `dataset` and
    /// recovers it from the journal (§5). `engine` must already be open (its own format stamp is
    /// checked there); `data` is the dataset's data plane.
    ///
    /// # Errors
    ///
    /// `Corrupt` for an inconsistent start state (see the module docs), a damaged journal or a
    /// record that violates a precondition; `UnsupportedFormat` for a newer schema or payload
    /// version; `InvalidConfig` for bad options; engine, journal and data-plane errors.
    pub fn open(
        engine: Arc<E>,
        journal_dir: D,
        data: Arc<S>,
        dataset: DatasetId,
        clock: Arc<dyn Clock>,
        options: VfsOptions,
    ) -> Result<Self> {
        check_options(&options)?;
        let start = read_start(&*engine, dataset)?;
        let crypto = options.crypto.clone();
        if let Some(fmt) = &start.format
            && fmt.is_encrypted() != crypto.is_some()
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                if fmt.is_encrypted() {
                    "encrypted dataset requires dataset keys (ADR-0014 D1)"
                } else {
                    "unencrypted dataset cannot be opened with encryption keys (ADR-0014 D1)"
                },
            ));
        }
        if !data.matches_crypto(crypto.as_ref()) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "the data plane does not encrypt as the dataset requires (ADR-0014 D1)",
            ));
        }
        if crypto.is_none()
            && data
                .remote_bridge()
                .is_some_and(|remote| !remote.allows_plaintext())
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "an unencrypted dataset must opt in to a remote store (TM-CX-02)",
            ));
        }
        if let Some(c) = &crypto {
            if c.dataset_id() != dataset {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "dataset crypto context belongs to a different dataset",
                ));
            }
            if let Some(fmt) = &start.format
                && fmt.default_domain != c.default_domain()
            {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "dataset crypto context default domain does not match stored format record",
                ));
            }
        }
        if data.uses_carve_cursor() {
            let same = match (data.key_context(), &crypto) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            };
            if !same {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "the data store and the dataset must share one key context",
                ));
            }
        }
        if let Some(store) = &options.key_store
            && (crypto.is_none() || store.lock()?.dataset_id() != dataset)
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "key store belongs to a different dataset, or the dataset is not encrypted",
            ));
        }
        let (start_profile, unicode_version) = decode_start_profile(
            start.format.as_ref(),
            start.profile_bytes.as_deref(),
            crypto.as_deref(),
        )?;
        if unicode_version != UNICODE_CASEFOLD_VERSION {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!(
                    "dataset uses Unicode casefold version {unicode_version} (binary pins {UNICODE_CASEFOLD_VERSION})"
                ),
            ));
        }
        let default_domain = start
            .format
            .map(|f| f.default_domain)
            .or_else(|| crypto.as_ref().map(|c| c.default_domain()))
            .unwrap_or_else(|| DomainId::from_bytes([0u8; 16]));
        let replay_floor = start.checkpoint.min(start.carved);
        let (mut journal, report) = Journal::open_covered(
            journal_dir,
            dataset,
            options.journal,
            start.applied,
            replay_floor,
        )?;
        log_recovery(&report, start.applied, journal.last_lsn());
        if engine.open_report().rolled_back {
            tracing::error!(
                applied_lsn = start.applied.get(),
                checkpoint_lsn = start.checkpoint.get(),
                journal_last_lsn = journal.last_lsn().get(),
                "the metadata engine lost its newest commit and went back to an older one; \
                 replaying the journal over it"
            );
            // Every commit after the format stamp follows a durable INIT record.
            if journal.last_lsn() == Lsn::ZERO {
                return Err(corrupt(
                    "the metadata lost its newest commit and the journal that would restore it is empty",
                ));
            }
        }
        if next(replay_floor) < journal.first_lsn() {
            if start.access.is_none() && !options.allow_create {
                return Err(foreign_data(format_args!(
                    "the metadata was lost and the journal starts at {}, so the metadata cannot be rebuilt",
                    journal.first_lsn()
                )));
            }
            return Err(corrupt(format!(
                "journal starts at {} but replay must start at {}",
                journal.first_lsn(),
                next(replay_floor)
            )));
        }
        let mut undead = Vec::new();
        match (&options.key_store, &crypto) {
            (Some(store), Some(c)) => {
                let table = super::overlay::get_domains(&engine.read()?, Some(c))?;
                let records = journal.replay(next(start.applied))?;
                let restored = options.accept_restored_backup;
                undead =
                    super::erase::check_key_store(&*store.lock()?, c, table, records, restored)?;
            }
            (None, Some(_))
                if super::erase::needs_key_store(
                    start.format.as_ref(),
                    journal.replay(next(start.applied))?,
                )? =>
            {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "a dataset with erase domains needs its key store",
                ));
            }
            _ => {}
        }
        if data.uses_carve_cursor() {
            // A restore that was interrupted comes first: until it is done, the pieces of a manifest may
            // belong to two states (WP-2.5c §7).
            let pending = read_snapshot_global(&engine.read()?, crypto.as_deref())?.restoring_id;
            if pending.is_some() && start.access == Some(Access::ReadOnly) {
                return Err(restore_pending());
            }
            if finish_restore(&*engine, crypto.as_deref())? {
                tracing::warn!("completed a snapshot restore that was interrupted");
            }
            load_manifests_from_engine(&*engine, &*data)?;
            load_remote_packs_from_engine(&*engine, &*data, crypto.as_deref())?;
        }
        if start.access == Some(Access::ReadOnly) {
            return Self::open_read_only(
                engine,
                journal,
                report,
                data,
                clock,
                options,
                &start,
                start_profile,
            );
        }
        let pass1 = scan(&journal, &start, dataset, crypto.as_deref())?;
        if let (Some(c), Some(init_dom)) = (&crypto, pass1.init_domain)
            && init_dom != c.default_domain()
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "dataset crypto context default domain does not match journal INIT record",
            ));
        }
        let default_domain = pass1.init_domain.unwrap_or(default_domain);
        // The profile after replay, so that an interrupted change counts; checked before any write.
        let stored_profile = pass1.profile.unwrap_or(start_profile);
        let finish_profile = stored_profile == SemanticProfile::Posix
            && options.profile != SemanticProfile::Posix
            && profile_is_missing(&*engine, journal.last_lsn())?;
        if (start.access.is_some() || pass1.init_access.is_some()) && !finish_profile {
            check_profile(stored_profile, options.profile)?;
        }
        if pass1.init_access == Some(Access::ReadOnly) {
            return Self::open_read_only(
                engine,
                journal,
                report,
                data,
                clock,
                options,
                &start,
                start_profile,
            );
        }
        // An empty journal is refused below, where the dataset would be created.
        let metadata_lost = start.access.is_none() && !options.allow_create;
        if !(metadata_lost && journal.last_lsn() == Lsn::ZERO) {
            check_data_accounted_for(&*engine, &*data, &pass1, metadata_lost)?;
        }
        note_missing_manifests(&*engine, &*data, &pass1.created, crypto.as_deref())?;
        let replayed = replay(
            &*engine,
            &journal,
            &*data,
            &start,
            &pass1.removed,
            options.recovery_commit_records,
            crypto.as_deref(),
        )?;
        drop(pass1);
        if !replayed.initialised {
            if !options.allow_create {
                return Err(foreign_data(
                    "the metadata and the journal hold no dataset, but the data directory is already \
                     in use, so no new dataset was created",
                ));
            }
            initialise(
                &*engine,
                &mut journal,
                dataset,
                default_domain,
                options.profile,
                &*clock,
                options.root_uid,
                options.root_gid,
                options.root_mode,
                crypto.as_deref(),
            )?;
        } else if let Some(root) =
            super::overlay::get_inode(&engine.read()?, InodeId::ROOT, crypto.as_deref())?
            && (root.uid != options.root_uid
                || root.gid != options.root_gid
                || root.mode.get() != options.root_mode)
        {
            tracing::warn!(
                configured_uid = options.root_uid,
                configured_gid = options.root_gid,
                configured_mode = format_args!("{:04o}", options.root_mode),
                existing_uid = root.uid,
                existing_gid = root.gid,
                existing_mode = format_args!("{:04o}", root.mode.get()),
                "dataset root owner/mode already initialized; configured values ignored"
            );
        }
        if finish_profile {
            tracing::warn!(
                profile = ?options.profile,
                "the first start was interrupted; setting the dataset profile now"
            );
            set_first_profile(&*engine, &mut journal, options.profile, crypto.as_deref())?;
        }
        // A restore that only the journal had: the manifests loaded above are those from before it.
        if finish_restore(&*engine, crypto.as_deref())? {
            tracing::warn!("completed a snapshot restore that was interrupted");
            load_manifests_from_engine(&*engine, &*data)?;
            note_missing_manifests(&*engine, &*data, &BTreeMap::new(), crypto.as_deref())?;
        }
        if options.accept_restored_backup
            && let (Some(store), Some(c)) = (&options.key_store, &crypto)
        {
            super::erase::erase_again(&*engine, &mut journal, &*data, c, store, undead, &*clock)?;
        }
        if replayed.usage_lost && quota::is_counting(&engine.read()?)? {
            recount_usage(&*engine, &mut journal, &*data, crypto.as_deref())?;
        }
        // Before anything is served or logged: what an `ERASE` record sealed stays out of reach.
        bar_sealed_domains(&engine.read()?, crypto.as_deref())?;
        // Reclaim any surviving open-unlinked orphans (`Z ‖ ino`, `PC-7`, `WP-2.4a`).
        reclaim_orphans(&*engine, &mut journal, &*data, crypto.as_deref())?;
        let last = journal.last_lsn();
        let applied = engine.read()?.applied_lsn()?;
        if applied != last {
            return Err(corrupt(format!(
                "recovery ended at applied LSN {applied}, journal ends at {last}"
            )));
        }
        // Reload remote pack catalog after replay in case RemoteCommit records were applied.
        load_remote_packs_from_engine(&*engine, &*data, crypto.as_deref())?;
        let drained = engine
            .read()?
            .get(&drained_key())?
            .map(|b| decode_drained_lsn(&b))
            .transpose()?
            .unwrap_or(Lsn::ZERO);
        if drained > last {
            return Err(corrupt(format!(
                "drained LSN {drained} is above journal end {last}"
            )));
        }
        let (snapshots, restore_epoch) = {
            let r = engine.read()?;
            (
                load_snapshot_set(&r, crypto.as_deref())?,
                read_snapshot_global(&r, crypto.as_deref())?.restore_epoch,
            )
        };
        if start.checkpoint != last || start.carved != last {
            // Everything is applied. A dataset that never gets to another checkpoint before it is opened
            // again must still give up old chunks.
            data.sync_dirty_beside(&|| Ok(options.min_free_bytes), &|_, _| {})?;
            write_checkpoint_with_carve(&*engine, &*data, last, Vec::new(), snapshots.clone())?;
            let retire_floor = if options.retain_journal_until_drained {
                last.min(drained)
            } else {
                last
            };
            journal.retire_before(next(retire_floor))?;
        }
        let boot = bump_boot(&*engine, last)?;
        let limit = engine
            .read()?
            .get(&alloc_key())?
            .map(|b| decode_limit(&b))
            .transpose()?
            .ok_or_else(|| corrupt("metadata has no inode reservation limit"))?;
        let active_profile = match engine.read()?.get(&profile_key())? {
            None => SemanticProfile::Posix,
            Some(raw) => {
                let plain = if let Some(c) = crypto.as_deref() {
                    open_meta_value(c.dataset_subkeys(), c.dataset_id(), &profile_key(), &raw)?
                } else {
                    raw
                };
                ProfileRecord::decode(&plain)?.profile
            }
        };
        let state = StateManager::new(Arc::clone(&clock), StateConfig::default());
        let scrub = ScrubRuntime::load(
            &*engine,
            &*data,
            crypto.as_deref(),
            &report,
            journal.last_lsn(),
            &*clock,
        )?;
        let quota = quota::is_counting(&engine.read()?)?;
        let inner = Inner {
            engine,
            journal: GroupCommit::new(journal),
            recovery: report,
            data,
            options,
            profile: AtomicU8::new(active_profile.as_u8()),
            quota: AtomicBool::new(quota),
            user_defaults: OnceLock::new(),
            snapshots: RwLock::new(snapshots.clone()),
            space: Mutex::default(),
            crypto,
            mutation: Mutex::new(Alloc { next: limit, limit }),
            boot,
            restore_epoch,
            overlay: RwLock::new(Overlay::default()),
            pending_bytes: AtomicU64::new(0),
            pending_records: AtomicUsize::new(0),
            pace: Pace::new(),
            held_bytes: AtomicU64::new(0),
            last_lsn: AtomicU64::new(last.get()),
            last_change: AtomicU64::new(0),
            ids_refused: AtomicBool::new(false),
            applying: DiskWork::default(),
            changing: DiskWork::default(),
            appending: DiskWork::default(),
            read_errors: AtomicU64::new(0),
            no_good_read: AtomicBool::new(true),
            schedule_lock: Mutex::new(Paces::new(clock.monotonic())),
            stories: super::story::Stories::default(),
            recover_lock: Mutex::new(()),
            recovering_from: AtomicU64::new(0),
            failures: Failures::default(),
            applier: Mutex::new(ApplierState {
                applied: last,
                checkpoint: last,
                carved: last,
                drained,
                bytes_since_checkpoint: 0,
                last_checkpoint: clock.monotonic(),
                checkpoint_waits: false,
                snapshots,
                cleanup_unprotected: false,
                cleanup_waits: None,
                cleanup_waits_for_readers: false,
                purging: false,
                purged_files: BTreeSet::new(),
            }),
            drain_lock: TurnLock::default(),
            relief: super::image::ReliefSlot::default(),
            erase_lock: Mutex::default(),
            gc_tracker: Mutex::new(GcTracker::new()),
            clock,
            control: Mutex::new(Control::default()),
            wake: Condvar::new(),
            drained: Condvar::new(),
            served: Condvar::new(),
            checkpoints: AtomicU64::new(0),
            retired_segments: AtomicU64::new(0),
            scrub,
            state,
        };
        Self::start(inner)
    }

    /// Starts the applier thread (unless manual) and wraps `inner`.
    fn start(inner: Inner<E, D, S>) -> Result<Self> {
        let inner = Arc::new(inner);
        let thread = match inner.options.applier {
            ApplierMode::Thread if !inner.failures.any() => {
                let shared = Arc::clone(&inner);
                let handle = std::thread::Builder::new()
                    .name("nerofs-vfs-applier".into())
                    .spawn(move || applier::run(&shared))
                    .map_err(|e| {
                        Error::new(ErrorKind::Io, "cannot start the applier thread").with_source(e)
                    })?;
                Some(handle)
            }
            _ => None,
        };
        Ok(Self { inner, thread })
    }

    /// Unknown `ro_compat` bit: no replay, no writes; the records from `K + 1` go into the
    /// overlay, so reads show the whole logged state.
    #[allow(
        clippy::too_many_arguments,
        reason = "read-only open forwards recovery state directly"
    )]
    fn open_read_only(
        engine: Arc<E>,
        journal: Journal<D>,
        report: RecoveryReport,
        data: Arc<S>,
        clock: Arc<dyn Clock>,
        options: VfsOptions,
        start: &EngineStart,
        start_profile: SemanticProfile,
    ) -> Result<Self> {
        let crypto = options.crypto.clone();
        let (snapshots, restore_epoch) = {
            let r = engine.read()?;
            let global = read_snapshot_global(&r, crypto.as_deref())?;
            if global.restoring_id.is_some() {
                return Err(restore_pending());
            }
            (
                load_snapshot_set(&r, crypto.as_deref())?,
                global.restore_epoch,
            )
        };
        let mut overlay = Overlay::default();
        let replay_floor = start.checkpoint.min(start.carved);
        let mut active_profile = start_profile;
        let mut casefold = start_profile.uses_casefold();
        let mut quota = start.format.as_ref().is_some_and(FormatRecord::has_quota);
        for rec in journal.replay(next(replay_floor))? {
            let rec = rec?;
            let record = record::decode(rec.kind, &rec.payload, rec.lsn, crypto.as_deref())?;
            if rec.lsn > start.applied && matches!(record, Record::SnapshotRestore { .. }) {
                return Err(restore_pending());
            }
            let bytes = charged(&record, rec.payload.len());
            // Engine already holds all KV state up to `start.applied`; only keep data ops for
            // `(replay_floor, applied]` so earlier records (e.g. an older SetProfile) cannot
            // overwrite newer engine state (I-4).
            let kvs = if rec.lsn <= start.applied {
                Arc::new(Vec::new())
            } else {
                let mut kvs = record_kvs(&record, crypto.as_deref(), casefold)?;
                for range in unreadable_leftovers(&record, crypto.as_deref())? {
                    let view = View {
                        overlay: &overlay,
                        snap: engine.read()?,
                    };
                    range_deletes(&view, &range, &mut kvs)?;
                }
                if let Record::SetProfile { profile, .. } = &record {
                    active_profile = *profile;
                    casefold = active_profile.uses_casefold();
                    let snap = engine.read()?;
                    let view = View {
                        overlay: &overlay,
                        snap,
                    };
                    kvs.extend(rebuild_casefold_kvs(&view, casefold, crypto.as_deref())?);
                }
                if let Record::SetQuotaAccounting { on, .. } = &record {
                    quota = *on;
                    let snap = engine.read()?;
                    let view = View {
                        overlay: &overlay,
                        snap,
                    };
                    kvs.extend(quota::rebuild_kvs(&view, quota, crypto.as_deref())?);
                }
                Arc::new(kvs)
            };
            overlay.insert(Pending {
                lsn: rec.lsn,
                record: Arc::new(record),
                kvs,
                bytes,
                logged: clock.monotonic(),
            })?;
            if overlay.bytes() > options.max_pending_bytes {
                return Err(Error::new(
                    ErrorKind::ReadOnly,
                    "read-only dataset has more unapplied journal than fits in memory; open it with a binary that knows its features",
                ));
            }
        }
        check_profile(active_profile, options.profile)?;
        let last = journal.last_lsn();
        let view = View {
            overlay: &overlay,
            snap: engine.read()?,
        };
        bar_sealed_domains(&view, crypto.as_deref())?;
        let hidden = match crypto.as_deref() {
            Some(c) => super::erase::hide_erased(&view, clock.now(), casefold, c)?,
            None => Vec::new(),
        };
        drop(view);
        overlay.hide(last, hidden);
        let failures = Failures::default();
        failures.set(
            FailureCause::ReadOnlyFormat,
            &Error::new(
                ErrorKind::ReadOnly,
                "the schema stamp has unknown ro_compat features",
            ),
        );
        let pending = overlay.bytes();
        let pending_records = overlay.len();
        // A read-only open does not bump the boot counter (the engine is not written), so it
        // reports the stored value: the same as the previous boot (G2 N-5). No binary of this lane
        // sets an unknown `ro_compat` bit, so the case cannot arise today.
        let boot = read_boot(&engine.read()?)?;
        let state = StateManager::new(Arc::clone(&clock), StateConfig::default());
        let scrub = ScrubRuntime::load(
            &*engine,
            &*data,
            crypto.as_deref(),
            &report,
            journal.last_lsn(),
            &*clock,
        )?;
        let inner = Inner {
            engine,
            journal: GroupCommit::new(journal),
            recovery: report,
            data,
            options,
            profile: AtomicU8::new(active_profile.as_u8()),
            quota: AtomicBool::new(quota),
            user_defaults: OnceLock::new(),
            snapshots: RwLock::new(snapshots.clone()),
            space: Mutex::default(),
            crypto,
            mutation: Mutex::new(Alloc { next: 0, limit: 0 }),
            boot,
            restore_epoch,
            overlay: RwLock::new(overlay),
            pending_bytes: AtomicU64::new(pending),
            pending_records: AtomicUsize::new(pending_records),
            pace: Pace::new(),
            held_bytes: AtomicU64::new(0),
            last_lsn: AtomicU64::new(last.get()),
            last_change: AtomicU64::new(0),
            ids_refused: AtomicBool::new(false),
            applying: DiskWork::default(),
            changing: DiskWork::default(),
            appending: DiskWork::default(),
            read_errors: AtomicU64::new(0),
            no_good_read: AtomicBool::new(true),
            schedule_lock: Mutex::new(Paces::new(clock.monotonic())),
            stories: super::story::Stories::default(),
            recover_lock: Mutex::new(()),
            recovering_from: AtomicU64::new(0),
            failures,
            applier: Mutex::new(ApplierState {
                applied: start.applied,
                checkpoint: start.checkpoint,
                carved: start.carved,
                drained: start.drained,
                bytes_since_checkpoint: 0,
                last_checkpoint: clock.monotonic(),
                checkpoint_waits: false,
                snapshots,
                cleanup_unprotected: false,
                cleanup_waits: None,
                cleanup_waits_for_readers: false,
                purging: false,
                purged_files: BTreeSet::new(),
            }),
            drain_lock: TurnLock::default(),
            relief: super::image::ReliefSlot::default(),
            erase_lock: Mutex::default(),
            gc_tracker: Mutex::new(GcTracker::new()),
            clock,
            control: Mutex::new(Control::default()),
            wake: Condvar::new(),
            drained: Condvar::new(),
            served: Condvar::new(),
            checkpoints: AtomicU64::new(0),
            retired_segments: AtomicU64::new(0),
            scrub,
            state,
        };
        let vfs = Self::start(inner)?;
        vfs.inner.last_lsn.store(last.get(), Ordering::SeqCst);
        Ok(vfs)
    }
}

#[cfg(test)]
mod tests {
    use super::{CHECK_THREADS, MIN_FILES_PER_THREAD, check_sizes};
    use crate::data::{ApplyMode, DataStore, SimData};
    use nerofs_core::ErrorKind;
    use nerofs_core::id::{DomainId, InodeId};

    /// Every file is looked at, whichever thread has it, and the first bad one is named.
    #[test]
    fn a_file_that_is_too_large_is_found_among_many() {
        let data = SimData::new();
        let count = (CHECK_THREADS * MIN_FILES_PER_THREAD + 5) as u64;
        let id = |n: u64| InodeId::new(n).unwrap();
        // Files that are missing are fine.
        let files: Vec<(InodeId, u64)> = (2..count + 2).map(|n| (id(n), 3)).collect();
        for n in [2, 5000, count + 1] {
            data.create_empty(id(n), DomainId::from_bytes([0; 16]))
                .unwrap();
            data.write_at(id(n), 0, b"abc", ApplyMode::Steady).unwrap();
        }
        check_sizes(&data, &files).unwrap();
        for n in [count + 1, 5000, 2] {
            data.write_at(id(n), 3, b"d", ApplyMode::Steady).unwrap();
            for some in [&files[..], &files[..1]] {
                let bad = some.iter().any(|(f, _)| *f == id(n));
                match check_sizes(&data, some) {
                    Ok(()) => assert!(!bad),
                    Err(e) => {
                        assert_eq!(e.kind(), ErrorKind::Corrupt);
                        assert!(e.to_string().contains(&format!("file {} is", id(n))), "{e}");
                    }
                }
            }
        }
    }
}
