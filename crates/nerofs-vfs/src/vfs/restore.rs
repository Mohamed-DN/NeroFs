// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Restore of a metadata snapshot (`plan/phase-2/WP-2.5c.md` §7).
//!
//! A restore closes the dataset, so no handle, lock or cache of this process survives it. One
//! durable journal record starts it. The rows are then put back in small transactions, and one
//! durable commit ends it. If the process dies in between, [`Vfs::open`] sees the mark in the
//! engine and does the work again from the start before it serves anything; every step only sets a
//! row to what the snapshot says, so repeating it is harmless.
//!
//! What was erased since does not come back. The purge has taken it out of the snapshot, except for the
//! entry of the erased directory in the one around it, which the restore leaves out (`WP-2.5d` §5.3).

use std::collections::BTreeSet;
use std::fmt;

use nerofs_core::id::InodeId;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::acl::Acl;
use nerofs_metadata::cow::{
    CowTxn, RestoreCursor, SnapRead, check_preserved_since, restore_growth, restore_step,
};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::manifest::for_each_manifest;
use nerofs_metadata::schema::{
    CookieEntry, Dirent, EncryptedCookieEntry, EncryptedDirent, FileType, InodeRecord, PREFIX_ACL,
    PREFIX_CASEFOLD, PREFIX_COOKIE, PREFIX_DIRENT, PREFIX_INODE, PREFIX_MANIFEST, PREFIX_ORPHAN,
    PREFIX_XATTR, XattrValue, inode_key, manifest_key,
};
use nerofs_metadata::snapshot::{
    PROTECTED_PREFIXES, SnapshotGlobal, SnapshotOrigin, protected_inode, snapshot_global_key,
};

use super::Vfs;
use super::admit::check_restore_room;
use super::apply::{apply_kvs, is_casefold_active};
use super::ops::{corrupt, touch_dir};
use super::overlay::{
    effect_kvs, find_entry_of, get_domain_root, get_inode, get_inode_row, open_value, seal_value,
    sealed_domains,
};
use super::quota;
use super::snapshot::{
    ChunkIndex, for_each_row, live_snapshot, load_snapshot_set, needs_manifest,
    read_snapshot_global, require_purged_domains, step_limit,
};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::record::{MAX_RESTORE_EPOCH, Record, Removal, domain_entry_effects};

/// How [`Vfs::restore_snapshot`] behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreOptions {
    /// Restore although files are open; their handles are lost.
    pub force_open_handles: bool,
    /// Take a snapshot of the present state first, so the restore can be undone.
    pub safety_snapshot: bool,
    /// Read every chunk of the snapshot before anything changes.
    pub deep_verify: bool,
    /// Restore although chunks of some files are missing or damaged. Those ranges fail on read
    /// afterwards; the report names the files.
    pub allow_damaged: bool,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self {
            force_open_handles: false,
            safety_snapshot: true,
            deep_verify: false,
            allow_damaged: false,
        }
    }
}

/// What a restore did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// The snapshot the dataset went back to.
    pub snapshot_id: u64,
    /// The snapshot of the state before; restoring it undoes this restore.
    pub safety_snapshot: Option<u64>,
    /// Number of restores of this dataset so far.
    pub restore_epoch: u32,
    /// Files restored with missing or damaged chunks (`allow_damaged`), ascending.
    pub damaged_files: Vec<InodeId>,
    /// Directories of the snapshot that were erased since, with all their content, ascending. They are
    /// not back, so the dataset differs from the snapshot in them.
    pub erased: Vec<InodeId>,
}

/// A restore that did not happen, or did not end.
pub struct RestoreError<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Why.
    pub error: Error,
    /// The dataset, open and with its handles and locks, if the restore was refused before it
    /// began. `None` if it began or may have: the next [`Vfs::open`] then completes it.
    pub dataset: Option<Box<Vfs<E, D, S>>>,
}

impl<E, D, S> fmt::Debug for RestoreError<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreError")
            .field("error", &self.error)
            .field("refused", &self.dataset.is_some())
            .finish_non_exhaustive()
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Puts the whole dataset back to snapshot `id` and closes it; open it again to use it. Stop
    /// exporting it first. No snapshot is lost, newer ones included, and inode ids are not reused.
    ///
    /// A refusal gives the dataset back as it was ([`RestoreError::dataset`]). If the restore fails
    /// after it began, the next [`Vfs::open`] completes it.
    ///
    /// # Errors
    ///
    /// Before anything changed: `ReadOnly`; `NotFound`, `Stale`; `Unavailable` while files are open;
    /// `Corrupt` if the snapshot is damaged (see [`RestoreOptions::allow_damaged`]); `NoSpace` if
    /// the file system of the metadata has no room for the rows it copies;
    /// `InvalidArgument` if there is no room for the safety snapshot or after 65 535 restores;
    /// `Unsupported` until the purge of every erase that has begun. Later: journal and engine errors.
    pub fn restore_snapshot(
        mut self,
        id: u64,
        options: RestoreOptions,
    ) -> std::result::Result<RestoreReport, RestoreError<E, D, S>> {
        let report = match self.prepare_restore(id, options) {
            Ok(report) => report,
            Err(error) => {
                return Err(RestoreError {
                    error,
                    dataset: Some(Box::new(self)),
                });
            }
        };
        self.run_restore(&report).map_err(|error| RestoreError {
            error,
            dataset: None,
        })?;
        Ok(report)
    }

    /// Every check that can refuse the restore, then the safety snapshot. Nothing can open a file in
    /// between, because the caller owns the dataset.
    fn prepare_restore(&self, id: u64, options: RestoreOptions) -> Result<RestoreReport> {
        self.require_snapshots()?;
        if self.state().snapshot().opens > 0 && !options.force_open_handles {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "files of the dataset are open; close them or force the restore",
            ));
        }
        self.sync()?;
        self.run_checkpoint(true)?;
        let crypto = self.inner.crypto.clone();
        let crypto = crypto.as_deref();
        let new_restore_epoch = {
            let r = self.inner.engine.read()?;
            live_snapshot(&r, id, crypto)?;
            require_purged_domains(&r, crypto)?;
            self.inner.restore_epoch + 1
        };
        if new_restore_epoch > MAX_RESTORE_EPOCH {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!("the dataset was already restored {MAX_RESTORE_EPOCH} times"),
            ));
        }
        let (damaged_files, erased) = self.preflight_restore(id, options)?;
        if let Some(first) = damaged_files.first()
            && !options.allow_damaged
        {
            return Err(corrupt(format!(
                "the snapshot has {} file(s) with missing or damaged data, the first is inode {first}",
                damaged_files.len()
            )));
        }
        let safety_snapshot = if options.safety_snapshot {
            let origin = SnapshotOrigin::BeforeRestore;
            let name = |lsn| format!("pre-restore-{lsn}");
            let rec = self.create_snapshot_named(name, origin, None)?;
            Some(rec.snapshot_id)
        } else {
            None
        };
        Ok(RestoreReport {
            snapshot_id: id,
            safety_snapshot,
            restore_epoch: new_restore_epoch,
            damaged_files,
            erased,
        })
    }

    /// Logs the restore and carries it out.
    fn run_restore(&mut self, report: &RestoreReport) -> Result<()> {
        {
            let lock = self.begin()?;
            self.sync()?;
            self.run_checkpoint(true)?;
            self.log(
                &lock,
                Record::SnapshotRestore {
                    snapshot_id: report.snapshot_id,
                    new_restore_epoch: report.restore_epoch,
                },
            )?;
            self.make_durable()?;
            self.run_checkpoint(true)?;
        }
        self.stop_thread();
        finish_restore(&*self.inner.engine, self.inner.crypto.as_deref())?;
        Ok(())
    }

    /// Everything that could make the restore fail halfway, checked before it changes anything:
    /// every row decodes and the rows fit together. Returns the files with missing chunks, and with
    /// `deep_verify` also those with damaged ones, and the erased directories it names.
    fn preflight_restore(
        &self,
        id: u64,
        options: RestoreOptions,
    ) -> Result<(Vec<InodeId>, Vec<InodeId>)> {
        let crypto = self.inner.crypto.as_deref();
        let erased = {
            let r = self.inner.engine.read()?;
            let set = load_snapshot_set(&r, crypto)?;
            check_preserved_since(&r, id)?;
            let growth = restore_growth(&r, &set, id, options.safety_snapshot)?;
            check_restore_room(&*self.inner.engine, growth)?;
            let view = SnapRead::new(&r, &set, id)?;
            let gone = purged_roots(&view, crypto)?;
            check_rows(&view, crypto, &gone)?;
            if quota::is_counting(&r)? {
                quota::recount(&view, crypto)?;
            }
            let entries = entries_of(&view, &gone)?.into_iter();
            let erased: BTreeSet<InodeId> = entries.map(|(_, child)| child).collect();
            erased.into_iter().collect()
        };
        if options.deep_verify {
            let report = self.verify_snapshot(id, true)?;
            if report.root_matches == Some(false) {
                return Err(corrupt("the snapshot does not match its sealed root"));
            }
            return Ok((report.damaged_files, erased));
        }
        let r = self.inner.engine.read()?;
        let set = load_snapshot_set(&r, crypto)?;
        let view = SnapRead::new(&r, &set, id)?;
        let data = &*self.inner.data;
        let chunks = ChunkIndex::new(data)?;
        let mut damaged = Vec::new();
        for_each_manifest(&view, |ino, manifest| {
            if !chunks.has_all(&data.manifest_chunk_addresses(ino, manifest)?) {
                damaged.push(ino);
            }
            Ok(())
        })?;
        Ok((damaged, erased))
    }
}

/// The roots of erased domains that have no inode in `r`, because a purge has removed it. In a view from
/// before the domain was set it is an ordinary directory and still there.
fn purged_roots<R: ReadTxn>(r: &R, crypto: Option<&DatasetCrypto>) -> Result<BTreeSet<InodeId>> {
    let mut gone = BTreeSet::new();
    for domain in sealed_domains(r, crypto)? {
        if let Some(root) = get_domain_root(r, domain, crypto)?
            && get_inode_row(r, root, crypto)?.is_none()
        {
            gone.insert(root);
        }
    }
    Ok(gone)
}

/// The entries of `r` that name one of `children`, as parent and child. Only an encrypted dataset has
/// erase domains, so nothing else is looked at.
fn entries_of<R: ReadTxn>(r: &R, children: &BTreeSet<InodeId>) -> Result<Vec<(InodeId, InodeId)>> {
    let mut found = Vec::new();
    if children.is_empty() {
        return Ok(found);
    }
    for_each_row(r, PREFIX_DIRENT, |key, raw| {
        let child = EncryptedDirent::decode(raw)?.child;
        if children.contains(&child) {
            let parent = protected_inode(key).and_then(InodeId::new);
            let parent = parent.ok_or_else(|| corrupt("malformed key of a directory entry"))?;
            found.push((parent, child));
        }
        Ok(())
    })?;
    Ok(found)
}

/// Takes the entries of erased directories, which the snapshot still had, out of their parents. The
/// times of the parents stay those of the snapshot: this may run at open, which reads no clock.
fn remove_erased_entries<W: WriteTxn>(
    w: &mut CowTxn<W>,
    crypto: Option<&DatasetCrypto>,
) -> Result<()> {
    let gone = purged_roots(w, crypto)?;
    let casefold = is_casefold_active(w, crypto)?;
    for (parent, victim) in entries_of(w, &gone)? {
        let mut parent_inode = get_inode(w, parent, crypto)?
            .ok_or_else(|| corrupt("directory entry without its directory"))?;
        let (name, cookie) = find_entry_of(w, parent, parent_inode.domain_id, victim, crypto)?
            .ok_or_else(|| corrupt("directory entry without its cookie"))?;
        let (mtime, ctime) = (parent_inode.mtime, parent_inode.ctime);
        touch_dir(&mut parent_inode, mtime, -1, -1)?;
        parent_inode.ctime = ctime;
        let entry = Removal {
            parent,
            name,
            victim,
            cookie,
            parent_inode,
        };
        for effect in domain_entry_effects(&entry) {
            apply_kvs(w, &effect_kvs(&effect, crypto, casefold)?)?;
        }
    }
    Ok(())
}

/// Decodes every protected row of `view` as far as that works without domain keys, and checks the
/// references between them. Entries may name the directories in `gone`, which were erased.
fn check_rows<R: ReadTxn>(
    view: &R,
    crypto: Option<&DatasetCrypto>,
    gone: &BTreeSet<InodeId>,
) -> Result<()> {
    let inode = |ino: InodeId| -> Result<Option<InodeRecord>> {
        let key = inode_key(ino);
        view.get(&key)?
            .map(|raw| InodeRecord::decode(&open_value(crypto, &key, raw)?))
            .transpose()
    };
    let child_exists = |child: InodeId, file_type: FileType| -> Result<()> {
        if gone.contains(&child) || inode(child)?.is_some_and(|i| i.file_type == file_type) {
            Ok(())
        } else {
            Err(corrupt(format!(
                "the snapshot names inode {child}, which it does not have"
            )))
        }
    };
    if inode(InodeId::ROOT)?.is_none_or(|i| i.file_type != FileType::Directory) {
        return Err(corrupt("the snapshot has no root directory"));
    }
    for prefix in PROTECTED_PREFIXES {
        for_each_row(view, prefix, |key, raw| {
            let ino = protected_inode(key)
                .and_then(InodeId::new)
                .ok_or_else(|| corrupt("malformed key in the snapshot"))?;
            match prefix {
                PREFIX_INODE => {
                    let rec = InodeRecord::decode(&open_value(crypto, key, raw.to_vec())?)?;
                    if needs_manifest(&rec) && view.get(&manifest_key(ino, 0))?.is_none() {
                        return Err(corrupt(format!(
                            "inode {ino} has no manifest in the snapshot"
                        )));
                    }
                    return Ok(());
                }
                PREFIX_DIRENT if crypto.is_some() => {
                    let e = EncryptedDirent::decode(raw)?;
                    child_exists(e.child, e.file_type)?;
                }
                PREFIX_DIRENT => {
                    let e = Dirent::decode(raw)?;
                    child_exists(e.child, e.file_type)?;
                }
                PREFIX_COOKIE if crypto.is_some() => {
                    EncryptedCookieEntry::decode(raw)?;
                }
                PREFIX_COOKIE => {
                    CookieEntry::decode(raw)?;
                }
                PREFIX_ACL => {
                    Acl::decode(&open_value(crypto, key, raw.to_vec())?)?;
                }
                PREFIX_XATTR if crypto.is_none() => {
                    XattrValue::decode(raw)?;
                }
                // Sealed with a domain key, a bare name, a marker, or (manifests) decoded by the
                // data store when it lists the chunks.
                PREFIX_XATTR | PREFIX_CASEFOLD | PREFIX_ORPHAN | PREFIX_MANIFEST => {}
                other => {
                    return Err(corrupt(format!(
                        "the restore does not know rows with prefix {other:#04x}"
                    )));
                }
            }
            if inode(ino)?.is_none() {
                return Err(corrupt(format!(
                    "the snapshot has rows of inode {ino}, which it does not have"
                )));
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Completes the restore the engine says is pending, if any; returns whether there was one. Nothing
/// else may use the dataset meanwhile, and the data store must load the manifests again afterwards.
pub(super) fn finish_restore<E: MetadataEngine>(
    engine: &E,
    crypto: Option<&DatasetCrypto>,
) -> Result<bool> {
    let (global, set, applied) = {
        let r = engine.read()?;
        (
            read_snapshot_global(&r, crypto)?,
            load_snapshot_set(&r, crypto)?,
            r.applied_lsn()?,
        )
    };
    let Some(id) = global.restoring_id else {
        return Ok(false);
    };
    let mut cursor = RestoreCursor::default();
    while cursor != RestoreCursor::Done {
        let (limit, mode) = step_limit(engine)?;
        let mut w = CowTxn::new(engine.write()?, set.clone());
        let next = restore_step(&mut w, id, &cursor, limit)?;
        w.set_applied_lsn(applied)?;
        w.commit(mode)?;
        cursor = next;
    }
    let key = snapshot_global_key();
    let done = SnapshotGlobal {
        restoring_id: None,
        ..global
    };
    // In one commit with the end of the restore, so it happens once and for all.
    let mut w = CowTxn::new(engine.write()?, set);
    remove_erased_entries(&mut w, crypto)?;
    w.put(&key, &seal_value(crypto, &key, done.encode().to_vec())?)?;
    // Usage follows the files that are back; whether to count, and the limits, stay as they are now
    // (`WP-2.5a` §9).
    let counting = quota::is_counting(&w)?;
    for (key, value) in quota::rebuild_kvs(&w, counting, crypto)? {
        match value {
            Some(value) => w.put(&key, &value)?,
            None => w.delete(&key)?,
        }
    }
    w.set_applied_lsn(applied)?;
    w.commit(Commit::Checkpoint)?;
    Ok(true)
}
