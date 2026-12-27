// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Metadata snapshots (`plan/phase-2/WP-2.5c.md`, `ADR-0016`): create, list, delete, seal, verify,
//! the read-only view and the space report. Restore is in `restore.rs`; the rules that keep the
//! old rows are in [`nerofs_metadata::cow`].
//!
//! Every call that changes the snapshot list holds the mutation lock and returns after a
//! checkpoint, so the engine alone (without the overlay) always has the current list.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use nerofs_core::id::{ChunkAddress, DomainId, InodeId};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::acl::{Acl, AclFidelity};
use nerofs_metadata::cow::{CowTxn, SnapRead, SnapshotSet, StepLimit, for_each_preserved};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::manifest::{for_each_manifest, for_each_preserved_manifest, read_manifest};
use nerofs_metadata::schema::{
    DomainState, FileType, InodeRecord, PREFIX_INODE, XattrNamespace, inode_key, manifest_key,
    snapshot_key,
};
use nerofs_metadata::snapshot::{
    HoldMode, KEPT_FOR_GOOD, PROTECTED_PREFIXES, SnapshotDomainRoot, SnapshotGlobal, SnapshotKey,
    SnapshotOrigin, SnapshotRecord, SnapshotRoot, SnapshotState, parse_any_snapshot_key,
    protected_inode, snapshot_domain_range, snapshot_global_key, validate_snapshot_name,
};
use nerofs_metadata::snapshot_root::{
    ComputedRoot, SnapshotRootInput, compute_snapshot_root, root_of_domains,
};

use super::admit::{METADATA_PAGES, exhausted};
use super::ext::resolve_xattr_target;
use super::ops::{check_data_file, corrupt, stale};
use super::overlay::{
    as_ref, get_acl, get_domains, get_inode_row, is_erased, live_inode, open_value,
};
use super::read::Reader;
use super::{ApplierState, Attr, DirPage, FailureCause, Inner, Vfs, perm};
use crate::crypto::DatasetCrypto;
use crate::data::{DataStore, MAX_IO};
use crate::record::{MAX_SNAPSHOT_DOMAINS, Record, SnapshotSeal};

/// Largest number of snapshots a dataset may hold, deleted ones not counted (T-O9). A view reads
/// through every newer snapshot, so the limit bounds the cost of a lookup.
pub const MAX_LIVE_SNAPSHOTS: usize = 256;

/// Rows one cleanup or restore transaction handles at most.
pub(super) const STEP_ROWS: usize = 1024;

/// Every `S` record, whatever its state, in ascending id order.
pub(super) fn load_snapshot_records<R: ReadTxn>(
    r: &R,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<SnapshotRecord>> {
    let mut out = Vec::new();
    SnapshotSet::load(r, |key, raw| {
        let plain = open_value(crypto, key, raw)?;
        out.push(SnapshotRecord::decode(&plain)?);
        Ok(plain)
    })?;
    Ok(out)
}

/// The snapshots stored in `r`, as the copy-before-write rule needs them.
pub(super) fn load_snapshot_set<R: ReadTxn>(
    r: &R,
    crypto: Option<&DatasetCrypto>,
) -> Result<SnapshotSet> {
    SnapshotSet::load(r, |key, raw| open_value(crypto, key, raw))
}

pub(super) fn read_snapshot_record<R: ReadTxn>(
    r: &R,
    id: u64,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<SnapshotRecord>> {
    let key = snapshot_key(id);
    let Some(raw) = r.get(&key)? else {
        return Ok(None);
    };
    let rec = SnapshotRecord::decode(&open_value(crypto, &key, raw)?)?;
    if rec.snapshot_id != id {
        return Err(corrupt("snapshot record does not match its key"));
    }
    Ok(Some(rec))
}

pub(super) fn read_snapshot_global<R: ReadTxn>(
    r: &R,
    crypto: Option<&DatasetCrypto>,
) -> Result<SnapshotGlobal> {
    let key = snapshot_global_key();
    match r.get(&key)? {
        None => Ok(SnapshotGlobal::default()),
        Some(raw) => SnapshotGlobal::decode(&open_value(crypto, &key, raw)?),
    }
}

/// A snapshot in state `Live`: `NotFound` for an unknown id, `Stale` for a deleted snapshot.
pub(super) fn live_snapshot<R: ReadTxn>(
    r: &R,
    id: u64,
    crypto: Option<&DatasetCrypto>,
) -> Result<SnapshotRecord> {
    match read_snapshot_record(r, id, crypto)? {
        Some(rec) if rec.state == SnapshotState::Live => Ok(rec),
        Some(_) => Err(Error::new(ErrorKind::Stale, "snapshot is being deleted")),
        None => Err(Error::new(ErrorKind::NotFound, "no such snapshot")),
    }
}

/// Whether a domain is sealed and its keys are not deleted yet.
pub(super) fn has_sealed_domain<R: ReadTxn>(r: &R, crypto: Option<&DatasetCrypto>) -> Result<bool> {
    let mut table = get_domains(r, crypto)?.into_iter();
    Ok(table.any(|(_, row)| row.state == DomainState::Sealed))
}

/// Refuses a new snapshot between the seal of a domain and the deletion of its keys, when it is neither
/// there nor gone.
fn require_no_sealed_domain<R: ReadTxn>(r: &R, crypto: Option<&DatasetCrypto>) -> Result<()> {
    if has_sealed_domain(r, crypto)? {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "no snapshot can be taken while a domain is being erased",
        ));
    }
    Ok(())
}

/// Refuses while a snapshot has a hold: an erase would take content out of it (`WP-2.5d` §5.3). Lifting
/// one comes with the hold itself, so there is no exception for any role yet.
pub(super) fn require_no_hold<R: ReadTxn>(r: &R, crypto: Option<&DatasetCrypto>) -> Result<()> {
    let held = |s: &SnapshotRecord| s.hold_mode != HoldMode::None;
    if load_snapshot_records(r, crypto)?.iter().any(held) {
        return Err(Error::new(
            ErrorKind::NotPermitted,
            "a snapshot has a hold; nothing can be erased while it lasts",
        ));
    }
    Ok(())
}

/// As [`step_limit`], for work that others may read beside; `None` if it has to wait for them, or for room because
/// others have used up the reserve: a step that fails for lack of it stops the dataset.
///
/// Pages that a step frees are used again only when nobody reads an older state. Until then every
/// step takes room, whatever it removes, so with little of it the steps end at half of the reserve.
pub(super) fn step_limit_beside_readers<E: MetadataEngine>(
    engine: &E,
) -> Result<Option<(StepLimit, Commit)>> {
    if let Some(h) = engine.host_room()?
        && (exhausted(h) || (h.avail_bytes < h.reserve_bytes() / 2 && engine.has_older_readers()))
    {
        return Ok(None);
    }
    step_limit(engine).map(Some)
}

/// How large a step of a cleanup or a restore may be, and how to commit it. A restore owns the dataset, so
/// nobody reads beside it.
///
/// The pages that lazy commits replace are free for reuse only after the next durable one. With
/// little room on the file system the steps are therefore small and each is made durable.
pub(super) fn step_limit<E: MetadataEngine>(engine: &E) -> Result<(StepLimit, Commit)> {
    const PLENTY: u64 = 1 << 30;
    let large = StepLimit::from(STEP_ROWS);
    let size = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    Ok(match engine.host_room()? {
        Some(h) if h.avail_bytes < PLENTY => {
            let limit = StepLimit {
                rows: STEP_ROWS / 8,
                bytes: size(h.avail_bytes / 16).clamp(1, large.bytes),
                // A row may take twice its size, beside the rest of the step and the tree pages.
                largest_move: size((h.avail_bytes / 8 * 3).saturating_sub(METADATA_PAGES)),
            };
            (limit, Commit::Checkpoint)
        }
        _ => (large, Commit::Lazy),
    })
}

/// One step of the cleanup of the deleted snapshots, oldest first (`WP-2.5c` §4). Returns whether
/// another step is needed.
///
/// A row that must move to an older snapshot but finds no room stays, and with it the deleted
/// snapshot. That is a valid state: the older snapshot reads through it, and the row takes no more
/// space than after the move.
pub(super) fn cleanup_once<E, D, S>(inner: &Inner<E, D, S>, st: &mut ApplierState) -> Result<bool>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    if st.purging || st.cleanup_waits.as_ref() == Some(&st.snapshots) {
        return Ok(false);
    }
    let deleted: Vec<u64> = st
        .snapshots
        .epochs()
        .iter()
        .filter(|e| e.state == SnapshotState::Deleting)
        .map(|e| e.id)
        .collect();
    if deleted.is_empty() {
        st.cleanup_waits_for_readers = false;
        return Ok(false);
    }
    let Some((limit, mode)) = step_limit_beside_readers(&*inner.engine)? else {
        // Tried again with the next batch or tick.
        if !std::mem::replace(&mut st.cleanup_waits_for_readers, true) {
            tracing::warn!(
                "little room for metadata: the cleanup of deleted snapshots waits until older reads end or there is more"
            );
        }
        return Ok(false);
    };
    let step = |id| {
        let mut w = CowTxn::new(inner.engine.write()?, st.snapshots.clone());
        let done = w.cleanup(id, limit)?;
        if !done.finished && done.moved + done.dropped == 0 {
            return Ok(None);
        }
        let left = w.snapshots().clone();
        w.set_applied_lsn(st.applied)?;
        w.commit(mode)?;
        Ok(Some(left))
    };
    for id in deleted {
        let done = step(id).inspect_err(|e| inner.fail(FailureCause::Engine, e))?;
        if let Some(left) = done {
            let more = left
                .epochs()
                .iter()
                .any(|e| e.state == SnapshotState::Deleting);
            inner.set_snapshots(st, left)?;
            st.cleanup_unprotected = true;
            return Ok(more);
        }
    }
    tracing::warn!("no room to finish the cleanup of deleted snapshots; it waits");
    st.cleanup_waits = Some(st.snapshots.clone());
    Ok(false)
}

/// Physical size of every stored chunk, local or remote, by address.
fn stored_chunks<S: DataStore + ?Sized>(data: &S) -> Result<BTreeMap<ChunkAddress, u64>> {
    let mut out = BTreeMap::new();
    if let Some(remote) = data.remote_bridge() {
        for pack in remote.catalog().all_packs()? {
            out.extend(pack.chunks.iter().map(|&(a, _, len)| (a, u64::from(len))));
        }
    }
    for pack in data.local_pack_summaries()? {
        out.extend(pack.chunks.iter().map(|&(a, len)| (a, u64::from(len))));
    }
    Ok(out)
}

/// Whether every chunk of a manifest is stored somewhere.
pub(super) struct ChunkIndex(BTreeMap<ChunkAddress, u64>);

impl ChunkIndex {
    pub(super) fn new<S: DataStore + ?Sized>(data: &S) -> Result<Self> {
        stored_chunks(data).map(Self)
    }

    pub(super) fn has_all(&self, chunks: &BTreeSet<ChunkAddress>) -> bool {
        chunks.iter().all(|a| self.0.contains_key(a))
    }
}

/// Calls `f` with every row of `view` under `prefix`, in key order.
pub(super) fn for_each_row<R: ReadTxn>(
    view: &R,
    prefix: u8,
    mut f: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    let end = [prefix + 1];
    let mut from = Bound::Included(vec![prefix]);
    loop {
        // Manifests may be large, so few rows are held at a time.
        let rows = view.range(as_ref(&from), Bound::Excluded(&end[..]), 16)?;
        for (key, value) in &rows {
            f(key, value)?;
        }
        match rows.into_iter().next_back() {
            Some((last, _)) => from = Bound::Excluded(last),
            None => return Ok(()),
        }
    }
}

/// The erase domain of an inode, from its stored row.
fn domain_of(crypto: Option<&DatasetCrypto>, ino: InodeId, raw: &[u8]) -> Result<DomainId> {
    let plain = open_value(crypto, &inode_key(ino), raw.to_vec())?;
    Ok(InodeRecord::decode(&plain)?.domain_id)
}

const fn root_input(rec: &SnapshotRecord) -> SnapshotRootInput {
    SnapshotRootInput {
        snapshot_id: rec.snapshot_id,
        alloc_next: rec.alloc_next,
        profile: rec.profile,
    }
}

fn root_of<R: ReadTxn>(
    view: &R,
    rec: &SnapshotRecord,
    crypto: Option<&DatasetCrypto>,
) -> Result<ComputedRoot> {
    compute_snapshot_root(view, &root_input(rec), |ino, raw| {
        domain_of(crypto, ino, raw)
    })
}

/// Whether the snapshot `rec` is still what `sealed` and the stored roots of its domains say.
///
/// The rows of an erased domain are gone or about to go, so nothing can be said about them: its stored
/// root stands for them. The root over all domains still has to come out right with it.
fn matches_seal<R: ReadTxn>(
    r: &R,
    rec: &SnapshotRecord,
    sealed: SnapshotRoot,
    computed: &ComputedRoot,
    crypto: Option<&DatasetCrypto>,
) -> Result<bool> {
    let (start, end) = snapshot_domain_range(rec.snapshot_id);
    let mut stored = BTreeMap::new();
    for (key, raw) in r.range(as_ref(&start), as_ref(&end), usize::MAX)? {
        let SnapshotKey::Domain(_, domain) = parse_any_snapshot_key(&key)? else {
            return Err(corrupt("snapshot domain row under another key"));
        };
        let root = SnapshotDomainRoot::decode(&open_value(crypto, &key, raw)?)?;
        stored.insert(domain, root);
    }
    let mut domains = computed.domains.clone();
    let mut erased = false;
    for (domain, root) in &stored {
        if is_erased(crypto, *domain)? {
            domains.insert(*domain, *root);
            erased = true;
        }
    }
    let root = if erased {
        root_of_domains(&root_input(rec), sealed.row_count, &domains)?
    } else {
        computed.root
    };
    Ok(root == sealed && domains == stored)
}

/// Result of [`Vfs::verify_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotVerifyReport {
    /// The recomputed root equals the sealed one, subtree roots included; `None` if the snapshot
    /// was never sealed. For an erased domain, whose rows are gone, its stored root is taken.
    pub root_matches: Option<bool>,
    /// The root of the rows as they are now.
    pub computed: nerofs_metadata::snapshot::SnapshotRoot,
    /// Files with a missing chunk, or with `deep` also with a damaged one, ascending. Files of an
    /// erased domain are left out: nobody can read them anyway.
    pub damaged_files: Vec<InodeId>,
}

impl SnapshotVerifyReport {
    /// Nothing wrong was found. An unsealed snapshot counts as clean if its files are.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.root_matches != Some(false) && self.damaged_files.is_empty()
    }
}

/// Space that only snapshots keep in use ([`Vfs::snapshot_space`]). Chunks are counted by address,
/// with their stored size.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotSpaceReport {
    /// Bytes of the chunks that some preserved manifest needs and no live file does.
    pub held_bytes: u64,
    /// Per snapshot id: bytes that deleting only this snapshot would free. The sum is below
    /// `held_bytes` when snapshots share chunks.
    pub unique_bytes: BTreeMap<u64, u64>,
    /// Preserved metadata rows.
    pub metadata_rows: u64,
    /// Bytes of their keys and values.
    pub metadata_bytes: u64,
}

/// Which live snapshots still show a chunk.
#[derive(Clone, Copy)]
enum SeenBy {
    None,
    One(u64),
    Many,
}

impl SeenBy {
    fn add(self, id: u64) -> Self {
        match self {
            Self::None => Self::One(id),
            Self::One(other) if other == id => self,
            Self::One(_) | Self::Many => Self::Many,
        }
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Takes a snapshot of the whole dataset and returns its record; `snapshot_id` names it from
    /// then on. It is durable when the call returns. Writers wait for one flush meanwhile.
    ///
    /// `created` is moved to the next free second if another snapshot has the same one, because
    /// SMB tells snapshots apart by their second only.
    ///
    /// # Errors
    ///
    /// `ReadOnly`; `InvalidArgument` for a bad name or above [`MAX_LIVE_SNAPSHOTS`];
    /// `AlreadyExists` for a name in use; `Unsupported` on a data store without manifests or while
    /// a domain is being erased; journal and engine errors.
    pub fn create_snapshot(&self, name: &str) -> Result<SnapshotRecord> {
        self.create_snapshot_for(name, SnapshotOrigin::Manual, None)
    }

    /// As [`Self::create_snapshot`], for a caller that is not a person. `keep_until` tells whoever
    /// removes old snapshots when this one is no longer needed; nothing here deletes it.
    ///
    /// # Errors
    ///
    /// As [`Self::create_snapshot`]; `InvalidArgument` also for a `keep_until` that has passed and for
    /// [`SnapshotOrigin::BeforeRestore`], which only a restore may use.
    pub fn create_snapshot_for(
        &self,
        name: &str,
        origin: SnapshotOrigin,
        keep_until: Option<Timestamp>,
    ) -> Result<SnapshotRecord> {
        validate_snapshot_name(name)?;
        if origin == SnapshotOrigin::BeforeRestore {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "only a restore takes a snapshot with this origin",
            ));
        }
        if keep_until.is_some_and(|t| t <= self.inner.clock.now()) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "the snapshot would no longer be needed when it is taken",
            ));
        }
        self.create_snapshot_named(|_| name.to_owned(), origin, keep_until)
    }

    /// Refuses a data store that has no manifests to preserve.
    pub(super) fn require_snapshots(&self) -> Result<()> {
        if self.inner.data.uses_carve_cursor() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::Unsupported,
                "snapshots need the object data plane; this dataset stores plain host files",
            ))
        }
    }

    pub(super) fn create_snapshot_named(
        &self,
        name: impl FnOnce(u64) -> String,
        origin: SnapshotOrigin,
        keep_until: Option<Timestamp>,
    ) -> Result<SnapshotRecord> {
        self.require_snapshots()?;
        let lock = self.begin_long()?;
        self.require_checkpoint_room()?;
        // The create record must be the first one after a checkpoint, so that replay applies it to
        // exactly this state (§3).
        self.sync()?;
        self.run_checkpoint(true)?;
        let id = self
            .last_lsn()
            .checked_next()
            .ok_or_else(|| corrupt("LSN overflow"))?
            .get();
        let name = name(id);
        let crypto = self.inner.crypto.as_deref();
        let created = {
            let r = self.inner.engine.read()?;
            require_no_sealed_domain(&r, crypto)?;
            let live: Vec<_> = load_snapshot_records(&r, crypto)?
                .into_iter()
                .filter(|s| s.state == SnapshotState::Live)
                .collect();
            if live.iter().any(|s| s.name == name) {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "a snapshot with this name exists",
                ));
            }
            if live.len() >= MAX_LIVE_SNAPSHOTS {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    format!("a dataset holds at most {MAX_LIVE_SNAPSHOTS} snapshots; delete one"),
                ));
            }
            free_second(self.inner.clock.now(), &live)?
        };
        let record = SnapshotRecord {
            state: SnapshotState::Live,
            origin,
            keep_until,
            snapshot_id: id,
            alloc_next: lock.next,
            created,
            hold_mode: HoldMode::None,
            hold_until: None,
            profile: self.profile(),
            sealed: None,
            name,
        };
        self.log(&lock, Record::SnapshotCreate(record.clone()))?;
        self.settle_logged()?;
        Ok(record)
    }

    /// Every snapshot in ascending id order, which is their order in time. Those in state
    /// `Deleting` only wait for cleanup and cannot be used any more.
    ///
    /// # Errors
    ///
    /// `Unsupported` on a data store without manifests; engine errors; `Corrupt` for a damaged
    /// record.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotRecord>> {
        self.require_snapshots()?;
        self.snapshot_records()
    }

    /// How many usable snapshots there are. Waits for no disk.
    #[must_use]
    pub fn live_snapshot_count(&self) -> usize {
        self.inner
            .snapshots
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .live_count()
    }

    /// As [`Self::list_snapshots`], for any data store.
    pub(super) fn snapshot_records(&self) -> Result<Vec<SnapshotRecord>> {
        load_snapshot_records(&self.inner.engine.read()?, self.inner.crypto.as_deref())
    }

    /// Deletes snapshot `id`. It is gone for users when the call returns; its rows are cleaned up in
    /// the background and GC frees the space later.
    ///
    /// # Errors
    ///
    /// `ReadOnly`; `NotFound`, `Stale` (already deleted); `NotPermitted` while it has a hold; `NoSpace` if a file
    /// system is full to the last bytes, reserve included. After an error of another kind it may be deleted.
    pub fn delete_snapshot(&self, id: u64) -> Result<()> {
        self.delete_snapshot_if(id, |_| Ok(true)).map(|_| ())
    }

    /// As [`Self::delete_snapshot`], if `still` agrees once no other change can come in between. Returns
    /// whether it was deleted.
    pub(super) fn delete_snapshot_if(
        &self,
        id: u64,
        still: impl FnOnce(&SnapshotRecord) -> Result<bool>,
    ) -> Result<bool> {
        self.require_snapshots()?;
        let lock = self.begin_long()?;
        let crypto = self.inner.crypto.as_deref();
        let stored = live_snapshot(&self.inner.engine.read()?, id, crypto)?;
        if stored.hold_mode != HoldMode::None {
            return Err(Error::new(
                ErrorKind::NotPermitted,
                "the snapshot has a hold and cannot be deleted",
            ));
        }
        if !still(&stored)? {
            return Ok(false);
        }
        self.require_checkpoint_room()?;
        self.log(
            &lock,
            Record::SnapshotDelete(SnapshotRecord {
                state: SnapshotState::Deleting,
                ..stored
            }),
        )?;
        self.settle_logged()?;
        self.inner.stories.clear();
        Ok(true)
    }

    /// Keeps snapshot `id` from the schedule that took it, or with `keep` false gives it back: then it goes when
    /// the schedule does not need it. Returns the record and whether it changed. One that no schedule took stays
    /// anyway and is returned as it is.
    ///
    /// This is no hold: it can still be deleted, and it does not stand in the way of an erase.
    ///
    /// # Errors
    ///
    /// `ReadOnly`; `NotFound`, `Stale` (deleted); `NoSpace` if a file system is full to the last bytes, reserve
    /// included. After an error of another kind it may be done.
    pub fn keep_snapshot(&self, id: u64, keep: bool) -> Result<(SnapshotRecord, bool)> {
        self.require_snapshots()?;
        let lock = self.begin_long()?;
        let crypto = self.inner.crypto.as_deref();
        let mut rec = live_snapshot(&self.inner.engine.read()?, id, crypto)?;
        if rec.origin != SnapshotOrigin::Schedule || rec.is_kept() == keep {
            return Ok((rec, false));
        }
        self.require_checkpoint_room()?;
        rec.keep_until = keep.then_some(KEPT_FOR_GOOD);
        self.log(&lock, Record::SnapshotKeep(rec.clone()))?;
        self.settle_logged()?;
        Ok((rec, true))
    }

    /// Computes the Merkle root of snapshot `id` and stores it in the snapshot record (I-01).
    /// Writers are not blocked while it is computed. A sealed snapshot is returned as it is.
    ///
    /// The root finds damage. It is no proof against somebody who can rewrite the metadata.
    ///
    /// # Errors
    ///
    /// `ReadOnly`; `NotFound`, `Stale`; `Corrupt` for damaged rows.
    pub fn seal_snapshot(&self, id: u64) -> Result<SnapshotRecord> {
        self.require_snapshots()?;
        let crypto = self.inner.crypto.as_deref();
        let computed = {
            let r = self.inner.engine.read()?;
            let rec = live_snapshot(&r, id, crypto)?;
            if rec.sealed.is_some() {
                return Ok(rec);
            }
            let set = load_snapshot_set(&r, crypto)?;
            root_of(&SnapRead::new(&r, &set, id)?, &rec, crypto)?
        };
        if computed.domains.len() > MAX_SNAPSHOT_DOMAINS {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "the snapshot has too many erase domains to seal",
            ));
        }
        let lock = self.begin_long()?;
        let mut rec = live_snapshot(&self.inner.engine.read()?, id, crypto)?;
        if rec.sealed.is_some() {
            return Ok(rec);
        }
        rec.sealed = Some(computed.root);
        self.log(
            &lock,
            Record::SnapshotSeal(SnapshotSeal {
                record: rec.clone(),
                domains: computed.domains.into_iter().collect(),
            }),
        )?;
        self.settle_logged()?;
        Ok(rec)
    }

    /// Recomputes the root of snapshot `id`, compares it with the sealed one, and checks that every
    /// chunk of its files is stored. With `deep` it also reads and checks every chunk, except those
    /// of files in an erase domain that was sealed or erased.
    ///
    /// # Errors
    ///
    /// `NotFound`, `Stale` (also when the snapshot is deleted meanwhile); `Corrupt` for rows that
    /// cannot be decoded; engine errors.
    pub fn verify_snapshot(&self, id: u64, deep: bool) -> Result<SnapshotVerifyReport> {
        self.require_snapshots()?;
        let result = self.verify_snapshot_inner(id, deep);
        // Cleanup and GC may have run in between; then the answer means nothing.
        live_snapshot(&self.inner.engine.read()?, id, self.inner.crypto.as_deref())?;
        result
    }

    /// [`Self::verify_snapshot`] for every live snapshot, with the content of each old version of a file read
    /// only once, however many snapshots share it. Versions that are also those of today are not read: a
    /// caller that reads the live files too has then read everything. For a dataset that nothing changes.
    ///
    /// A version that cannot be read is listed with the newest snapshot that has it.
    ///
    /// # Errors
    ///
    /// As [`Self::verify_snapshot`].
    pub fn verify_snapshots(&self) -> Result<Vec<(SnapshotRecord, SnapshotVerifyReport)>> {
        self.require_snapshots()?;
        let mut found = Vec::new();
        for snapshot in self.list_snapshots()? {
            if snapshot.state == SnapshotState::Live {
                let report = self.verify_snapshot(snapshot.snapshot_id, false)?;
                found.push((snapshot, report));
            }
        }
        let crypto = self.inner.crypto.as_deref();
        let r = self.inner.engine.read()?;
        let set = load_snapshot_set(&r, crypto)?;
        for_each_preserved_manifest(&r, |id, ino, manifest| {
            let of_id = found.iter_mut().find(|(s, _)| s.snapshot_id == id);
            // The rest of one that is being deleted.
            let Some((_, report)) = of_id else {
                return Ok(());
            };
            let Some(manifest) = manifest? else {
                return Ok(());
            };
            let ino = ino.ok_or_else(|| corrupt("a preserved manifest without its file"))?;
            let view = SnapRead::new(&r, &set, id)?;
            let domain = get_inode_row(&view, ino, crypto)?.map(|i| i.domain_id);
            if !self.file_reads_back(ino, manifest, domain)? {
                report.damaged_files.push(ino);
            }
            Ok(())
        })?;
        for (_, report) in &mut found {
            report.damaged_files.sort_unstable();
            report.damaged_files.dedup();
        }
        Ok(found)
    }

    fn verify_snapshot_inner(&self, id: u64, deep: bool) -> Result<SnapshotVerifyReport> {
        let crypto = self.inner.crypto.as_deref();
        let data = &*self.inner.data;
        let r = self.inner.engine.read()?;
        let rec = live_snapshot(&r, id, crypto)?;
        let set = load_snapshot_set(&r, crypto)?;
        let view = SnapRead::new(&r, &set, id)?;
        let computed = root_of(&view, &rec, crypto)?;
        let root_matches = rec
            .sealed
            .map(|sealed| matches_seal(&r, &rec, sealed, &computed, crypto))
            .transpose()?;
        let chunks = ChunkIndex::new(data)?;
        let mut damaged_files = Vec::new();
        // Repair, GC and a purge drop chunks that nobody can read any more.
        let is_unreadable = |d: Option<DomainId>| match (crypto, d) {
            (Some(c), Some(d)) => c.is_domain_sealed(d),
            _ => Ok(false),
        };
        for_each_manifest(&view, |ino, manifest| {
            let domain = get_inode_row(&view, ino, crypto)?.map(|i| i.domain_id);
            if is_unreadable(domain)? {
                return Ok(());
            }
            let reads_back = || self.file_reads_back(ino, manifest, domain);
            if !chunks.has_all(&data.manifest_chunk_addresses(ino, manifest)?)
                || (deep && !reads_back()?)
            {
                damaged_files.push(ino);
            }
            Ok(())
        })?;
        // A file whose manifest is gone cannot be read either.
        for_each_row(&view, PREFIX_INODE, |key, raw| {
            let inode = InodeRecord::decode(&open_value(crypto, key, raw.to_vec())?)?;
            if let Some(ino) = protected_inode(key).and_then(InodeId::new)
                && needs_manifest(&inode)
                && !is_unreadable(Some(inode.domain_id))?
                && view.get(&manifest_key(ino, 0))?.is_none()
            {
                damaged_files.push(ino);
            }
            Ok(())
        })?;
        damaged_files.sort_unstable();
        damaged_files.dedup();
        Ok(SnapshotVerifyReport {
            root_matches,
            computed: computed.root,
            damaged_files,
        })
    }

    /// Reads a file version from start to end. `false` if a chunk is missing or damaged. What is in a
    /// sealed or erased domain cannot be read by anybody, which is no damage.
    fn file_reads_back(
        &self,
        ino: InodeId,
        manifest: &[u8],
        domain: Option<DomainId>,
    ) -> Result<bool> {
        let mut off = 0u64;
        loop {
            // An erase waits for this lock to know that nobody uses the key any more.
            let _operation = self.overlay_read()?;
            if let (Some(c), Some(domain)) = (self.inner.crypto.as_deref(), domain)
                && c.is_domain_sealed(domain)?
            {
                return Ok(true);
            }
            match self.inner.data.read_manifest(ino, manifest, off, MAX_IO) {
                Ok(bytes) if bytes.is_empty() => return Ok(true),
                Ok(bytes) => off = off.saturating_add(bytes.len() as u64),
                Err(e) if matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::NotFound) => {
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The dataset as it was when snapshot `id` was taken, read-only.
    ///
    /// Permissions are those stored in the snapshot: what somebody could read then, they can read
    /// through the view now. Hand it only to administrators until users get their own access path.
    ///
    /// # Errors
    ///
    /// `NotFound`, `Stale`; engine errors.
    pub fn snapshot_view(&self, id: u64) -> Result<SnapshotView<'_, E, D, S>> {
        self.require_snapshots()?;
        live_snapshot(&self.inner.engine.read()?, id, self.inner.crypto.as_deref())?;
        Ok(SnapshotView { vfs: self, id })
    }

    /// Space that snapshots keep in use beyond the live files. It reads every preserved manifest, so
    /// ask on demand and not on every request.
    ///
    /// # Errors
    ///
    /// `Unsupported` on a data store without manifests; `Corrupt` for a damaged row; engine errors.
    pub fn snapshot_space(&self) -> Result<SnapshotSpaceReport> {
        self.require_snapshots()?;
        let crypto = self.inner.crypto.as_deref();
        let data = &*self.inner.data;
        let (r, live_chunks, sizes) = {
            // No checkpoint runs while the applier is locked, so the three agree.
            let _applier = self.inner.lock_applier()?;
            (
                self.inner.engine.read()?,
                data.live_chunk_addresses()?,
                stored_chunks(data)?,
            )
        };
        let set = load_snapshot_set(&r, crypto)?;
        let mut report = SnapshotSpaceReport::default();
        for e in set
            .epochs()
            .iter()
            .filter(|e| e.state == SnapshotState::Live)
        {
            report.unique_bytes.insert(e.id, 0);
        }
        for prefix in PROTECTED_PREFIXES {
            for_each_preserved(&r, prefix, |_, key, value| {
                report.metadata_rows += 1;
                // `H`, the snapshot id and the present flag are 10 bytes per row.
                let bytes = key.len() + value.map_or(0, <[u8]>::len) + 10;
                report.metadata_bytes = report.metadata_bytes.saturating_add(bytes as u64);
                Ok(())
            })?;
        }
        // Rows come in ascending snapshot order: a row shows in the live snapshots after the
        // previous row of the same file, up to its own.
        let mut previous: BTreeMap<InodeId, u64> = BTreeMap::new();
        let mut chunks: BTreeMap<ChunkAddress, SeenBy> = BTreeMap::new();
        for_each_preserved_manifest(&r, |epoch, ino, manifest| {
            let (manifest, Some(ino)) = (manifest?, ino) else {
                return Ok(());
            };
            let after = previous.insert(ino, epoch).unwrap_or(0);
            let Some(manifest) = manifest else {
                return Ok(());
            };
            let addresses = data.manifest_chunk_addresses(ino, manifest)?;
            let showing: Vec<u64> = set
                .epochs()
                .iter()
                .filter(|e| {
                    e.state == SnapshotState::Live
                        && e.id > after
                        && e.id <= epoch
                        && ino.get() < e.alloc_next
                })
                .map(|e| e.id)
                .collect();
            for address in addresses.difference(&live_chunks) {
                let seen = chunks.entry(*address).or_insert(SeenBy::None);
                for &id in &showing {
                    *seen = seen.add(id);
                }
            }
            Ok(())
        })?;
        for (address, seen) in chunks {
            let bytes = sizes.get(&address).copied().unwrap_or(0);
            report.held_bytes = report.held_bytes.saturating_add(bytes);
            if let SeenBy::One(id) = seen
                && let Some(unique) = report.unique_bytes.get_mut(&id)
            {
                *unique = unique.saturating_add(bytes);
            }
        }
        Ok(report)
    }

    /// Cleans up every deleted snapshot and makes the result durable. GC needs both: a row that is
    /// still there, or that comes back after a power cut, names chunks that must exist.
    ///
    /// Rows that wait for room may be left; `for_each_preserved` finds them like any other.
    pub(super) fn finish_snapshot_cleanup(&self) -> Result<()> {
        self.inner.lock_applier()?.cleanup_waits = None;
        loop {
            // The lock is released after each step, so the applier is never kept away for long.
            let mut st = self.inner.lock_applier()?;
            self.inner.failures.check_mutable()?;
            if cleanup_once(&self.inner, &mut st)? {
                continue;
            }
            if st.cleanup_unprotected {
                self.require_checkpoint_room()?;
                let commit = || {
                    let mut w = self.inner.engine.write()?;
                    w.set_applied_lsn(st.applied)?;
                    w.commit(Commit::Checkpoint)?;
                    // An engine that falls back to its older commit must not bring the rows back.
                    self.inner.engine.protect_checkpoint()
                };
                commit().inspect_err(|e| self.inner.fail(FailureCause::Engine, e))?;
                st.cleanup_unprotected = false;
            }
            return Ok(());
        }
    }
}

/// `now`, or the start of the first later second that no snapshot in `live` uses.
fn free_second(now: Timestamp, live: &[SnapshotRecord]) -> Result<Timestamp> {
    let used: BTreeSet<i64> = live.iter().map(|s| s.created.secs()).collect();
    if !used.contains(&now.secs()) {
        return Ok(now);
    }
    (now.secs()..=i64::MAX)
        .find(|s| !used.contains(s))
        .and_then(|s| Timestamp::new(s, 0))
        .ok_or_else(|| Error::new(ErrorKind::InvalidArgument, "the clock is out of range"))
}

/// The dataset as it was at one snapshot ([`Vfs::snapshot_view`]). It has no call that changes
/// anything. Every call answers `Stale` once the snapshot is deleted.
#[derive(Debug)]
pub struct SnapshotView<'a, E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    vfs: &'a Vfs<E, D, S>,
    id: u64,
}

impl<E, D, S> SnapshotView<'_, E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// The snapshot shown.
    #[must_use]
    pub const fn snapshot_id(&self) -> u64 {
        self.id
    }

    pub(super) const fn vfs(&self) -> &Vfs<E, D, S> {
        self.vfs
    }

    /// Runs `f` on the rows of the snapshot. The records in the overlay are newer than every snapshot
    /// and play no part, but an erase waits for its lock to know that no operation still uses a key
    /// ([`Vfs::seal_erase`]).
    // PERF: the snapshot list is read again on each call, which is what makes `Stale` immediate.
    fn with<T>(&self, f: impl FnOnce(&SnapRead<'_, E::Read<'_>>) -> Result<T>) -> Result<T> {
        let _operation = self.vfs.overlay_read()?;
        let r = self.vfs.inner.engine.read()?;
        let set = load_snapshot_set(&r, self.vfs.inner.crypto.as_deref())?;
        if set.get(self.id).is_none() {
            return Err(self.deleted());
        }
        f(&SnapRead::new(&r, &set, self.id)?)
    }

    /// As [`Self::with`], for a call that names `ino`: an inode without a name left at the time of
    /// the snapshot is not part of it, and neither is one whose erase domain was sealed since.
    pub(super) fn with_inode<T>(
        &self,
        ino: InodeId,
        f: impl FnOnce(&SnapRead<'_, E::Read<'_>>, InodeRecord) -> Result<T>,
    ) -> Result<T> {
        self.with(|r| {
            let inode = live_inode(r, ino, self.vfs.inner.crypto.as_deref())?
                .filter(|i| i.nlink > 0)
                .ok_or_else(|| stale(ino))?;
            f(r, inode)
        })
    }

    fn deleted(&self) -> Error {
        Error::new(
            ErrorKind::Stale,
            format!("snapshot {} was deleted", self.id),
        )
    }

    fn reader(&self) -> Reader<'_> {
        Reader {
            hides_sealed: true,
            ..self.vfs.reader()
        }
    }

    /// As [`Vfs::lookup`].
    ///
    /// # Errors
    ///
    /// As [`Vfs::lookup`]; `Stale` once the snapshot is deleted.
    pub fn lookup(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Attr> {
        self.with_inode(dir, |r, _| self.reader().lookup(r, p, dir, name))
    }

    /// As [`Vfs::getattr`].
    ///
    /// # Errors
    ///
    /// As [`Vfs::getattr`]; `Stale` once the snapshot is deleted.
    pub fn getattr(&self, ino: InodeId) -> Result<Attr> {
        self.with_inode(ino, |_, inode| Ok(self.vfs.attr(ino, &inode)))
    }

    /// As [`Vfs::access`], without the rights that would change something.
    ///
    /// # Errors
    ///
    /// As [`Vfs::access`]; `Stale` once the snapshot is deleted.
    pub fn access(&self, p: &Principal, ino: InodeId, requested: AccessMask) -> Result<AccessMask> {
        let read_only = AccessMask::READ
            .union(AccessMask::LOOKUP)
            .union(AccessMask::EXECUTE);
        self.with_inode(ino, |r, _| {
            self.reader().access(
                r,
                p,
                ino,
                requested.intersection(read_only),
                AccessFlags::NONE,
            )
        })
    }

    /// As [`Vfs::readlink`].
    ///
    /// # Errors
    ///
    /// As [`Vfs::readlink`]; `Stale` once the snapshot is deleted.
    pub fn readlink(&self, ino: InodeId) -> Result<Vec<u8>> {
        self.with_inode(ino, |r, _| self.reader().readlink(r, ino))
    }

    /// As [`Vfs::readdir`].
    ///
    /// # Errors
    ///
    /// As [`Vfs::readdir`]; `Stale` once the snapshot is deleted.
    pub fn readdir(
        &self,
        p: &Principal,
        dir: InodeId,
        cookie: u64,
        verifier: u64,
        limit: u32,
    ) -> Result<DirPage> {
        self.with_inode(dir, |r, _| {
            self.reader().readdir(r, p, dir, cookie, verifier, limit)
        })
    }

    /// As [`Vfs::getxattr`].
    ///
    /// # Errors
    ///
    /// As [`Vfs::getxattr`]; `Stale` once the snapshot is deleted.
    pub fn getxattr(
        &self,
        p: &Principal,
        ino: InodeId,
        ns: XattrNamespace,
        name: &[u8],
    ) -> Result<Vec<u8>> {
        let (ns, name) = resolve_xattr_target(self.vfs.inner.options.xattr_bridge, ns, name)?;
        self.with_inode(ino, |r, _| self.reader().getxattr(r, p, ino, ns, &name))
    }

    /// As [`Vfs::listxattr`].
    ///
    /// # Errors
    ///
    /// As [`Vfs::listxattr`]; `Stale` once the snapshot is deleted.
    pub fn listxattr(
        &self,
        p: &Principal,
        ino: InodeId,
        ns: XattrNamespace,
    ) -> Result<Vec<Vec<u8>>> {
        self.with_inode(ino, |r, _| self.reader().listxattr(r, p, ino, ns))
    }

    /// As [`Vfs::getacl`].
    ///
    /// # Errors
    ///
    /// As [`Vfs::getacl`]; `Stale` once the snapshot is deleted.
    pub fn getacl(&self, p: &Principal, ino: InodeId) -> Result<(Acl, AclFidelity)> {
        self.with_inode(ino, |r, _| self.reader().getacl(r, p, ino))
    }

    /// As [`Vfs::read`], from the file version of the snapshot.
    ///
    /// # Errors
    ///
    /// As [`Vfs::read`]; `Stale` once the snapshot is deleted; `Corrupt` for a missing or damaged
    /// chunk.
    pub fn read(&self, p: &Principal, ino: InodeId, offset: u64, len: u32) -> Result<Vec<u8>> {
        let inner = &self.vfs.inner;
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        let result = self.with_inode(ino, |r, inode| {
            check_data_file(&inode, "read")?;
            let acl = get_acl(r, ino, inner.crypto.as_deref())?;
            perm::require_read(
                p,
                &inode,
                acl.as_ref(),
                AccessFlags::NONE,
                "read permission denied",
            )?;
            if len > MAX_IO {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    "read length above MAX_IO",
                ));
            }
            inner.failures.check_data()?;
            let left = usize::try_from(inode.size.saturating_sub(offset)).unwrap_or(usize::MAX);
            let n = left.min(len);
            if n == 0 {
                return Ok(Vec::new());
            }
            let manifest = read_manifest(r, ino)?
                .ok_or_else(|| corrupt(format!("inode {ino} has no manifest in the snapshot")))?;
            let bytes = inner.data.read_manifest(ino, &manifest, offset, n)?;
            if bytes.len() == n {
                Ok(bytes)
            } else {
                Err(corrupt(format!(
                    "manifest of inode {ino} is shorter than the file in the snapshot"
                )))
            }
        });
        match result {
            // The snapshot may have been deleted, and its chunks swept, during the read.
            Err(e) if matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::NotFound) => {
                self.with(|_| Ok(()))?;
                Err(corrupt(format!("inode {ino} is damaged in the snapshot")).with_source(e))
            }
            other => other,
        }
    }
}

/// Whether `inode` should have a manifest. An empty file has one too: the checkpoint before every
/// create stores it, and it says which erase domain the file belongs to.
pub(super) fn needs_manifest(inode: &InodeRecord) -> bool {
    inode.file_type == FileType::Regular
}
