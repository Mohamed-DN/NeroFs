// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Semantic profile queries, SMB-compatible `posix` lookup (`PC-15`), collision admin reports, and
//! preflighted atomic profile switching (`PC-14`, `PC-88`, `WP-2.4b`).

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::atomic::Ordering;

use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::ReadTxn;
use nerofs_metadata::schema::{
    FormatRecord, NameUse, PREFIX_COOKIE, SemanticProfile, SmbNameCheck, SmbNameReason,
    UNICODE_CASEFOLD_VERSION, fold_name_bytes, format_key, is_smb_representable, parse_cookie_key,
    validate_name,
};

use super::ops::{corrupt, dir_inode, named_inode};
use super::overlay::{decode_cookie_entry, get_acl, get_dirent, get_inode};
use super::{Attr, Change, Vfs, perm};
use crate::data::DataStore;
use crate::record::Record;

/// One group of directory entries that collide under Unicode 18.0 NFD + simple case folding
/// (`PC-14`, `PC-15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasefoldCollision {
    /// Directory containing the colliding names.
    pub dir: InodeId,
    /// Shared canonical fold key (`NFD(simple_fold(NFD(name)))`).
    pub folded_key: Vec<u8>,
    /// All stored spellings in `dir` that map to `folded_key`.
    pub names: Vec<Vec<u8>>,
}

/// Preflight report for switching a dataset to a target [`SemanticProfile`] (`PC-14`, `PC-88`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProfilePreflightReport {
    /// Current profile of the dataset.
    pub from: SemanticProfile,
    /// Requested target profile.
    pub to: SemanticProfile,
    /// Casefold/NFD collisions that block switching to a casefold profile.
    pub collisions: Vec<CasefoldCollision>,
    /// Entries whose names are not valid UTF-8 (`PC-10`).
    pub non_utf8: Vec<(InodeId, Vec<u8>)>,
    /// Entries illegal under the `windows` profile (`PC-16`).
    pub windows_illegal: Vec<(InodeId, Vec<u8>, SmbNameReason)>,
}

impl ProfilePreflightReport {
    /// Whether switching is safe with zero blockers.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.collisions.is_empty()
            && self.non_utf8.is_empty()
            && (!self.to.rejects_windows_illegal() || self.windows_illegal.is_empty())
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: nerofs_metadata::engine::MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// SMB-compatible lookup (`PC-15`):
    /// - On `windows`/`mixed`, delegates directly to [`Vfs::lookup`].
    /// - On `posix`, tries an exact byte match first; if absent, checks for a **unique** Unicode
    ///   casefold match across the directory's entries; returns `NotFound` for 0 or >= 2 matches.
    ///
    /// # Errors
    ///
    /// As [`Vfs::lookup`].
    pub fn lookup_smb_compat(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Attr> {
        if self.profile().uses_casefold() {
            return self.lookup(p, dir, name);
        }
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| {
            let d = dir_inode(v, dir, crypto)?;
            let acl = get_acl(v, dir, crypto)?;
            perm::require(
                p,
                &d,
                acl.as_ref(),
                perm::X,
                "search permission denied on the directory",
            )?;
            validate_name(name, NameUse::Lookup)?;
            if name == b"." {
                return Ok(self.attr(dir, &d));
            }
            if name == b".." {
                let parent = d.parent.unwrap_or(dir);
                return Ok(self.attr(parent, &named_inode(v, parent, crypto)?));
            }
            if let Some(dirent) = get_dirent(v, dir, d.domain_id, d.key_epoch, name, crypto)? {
                return Ok(self.attr(dirent.child, &named_inode(v, dirent.child, crypto)?));
            }
            // Non-UTF-8 cannot match any casefold entry -> NotFound (PC-10, PC-15).
            let Ok(target_fold) = fold_name_bytes(name) else {
                return Err(Error::new(ErrorKind::NotFound, "no such entry"));
            };
            let (start, end) = nerofs_metadata::schema::cookie_range(dir, 0);
            let s = match &start {
                Bound::Included(b) => Bound::Included(b.as_slice()),
                Bound::Excluded(b) => Bound::Excluded(b.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };
            let e = match &end {
                Bound::Included(b) => Bound::Included(b.as_slice()),
                Bound::Excluded(b) => Bound::Excluded(b.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };
            let mut matched: Option<InodeId> = None;
            let mut last_key: Option<Vec<u8>> = None;
            loop {
                let rs = match &last_key {
                    None => s,
                    Some(k) => Bound::Excluded(k.as_slice()),
                };
                let rows = v.range(rs, e, 1024)?;
                if rows.is_empty() {
                    break;
                }
                last_key = rows.last().map(|(k, _)| k.clone());
                for (k, val) in rows {
                    let (_, cookie) = parse_cookie_key(&k)?;
                    let ce = decode_cookie_entry(&val, dir, cookie, d.domain_id, crypto)?;
                    if let Ok(folded) = fold_name_bytes(&ce.name)
                        && folded == target_fold
                    {
                        if matched.is_some() {
                            // Ambiguous in posix exposed to SMB (PC-15) -> NotFound.
                            return Err(Error::new(
                                ErrorKind::NotFound,
                                "ambiguous casefold match in posix profile (PC-15)",
                            ));
                        }
                        matched = Some(ce.child);
                    }
                }
            }
            let child = matched.ok_or_else(|| Error::new(ErrorKind::NotFound, "no such entry"))?;
            Ok(self.attr(child, &named_inode(v, child, crypto)?))
        })
    }

    /// Reports all casefold/NFD collisions inside `dir` (admin report for `PC-14`/`PC-15`).
    ///
    /// # Errors
    ///
    /// `Stale`, `NotADirectory`, or engine/decryption errors.
    pub fn directory_casefold_collisions(&self, dir: InodeId) -> Result<Vec<CasefoldCollision>> {
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| {
            let d = dir_inode(v, dir, crypto)?;
            let mut buckets: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
            let (start, end) = nerofs_metadata::schema::cookie_range(dir, 0);
            let s = match &start {
                Bound::Included(b) => Bound::Included(b.as_slice()),
                Bound::Excluded(b) => Bound::Excluded(b.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };
            let e = match &end {
                Bound::Included(b) => Bound::Included(b.as_slice()),
                Bound::Excluded(b) => Bound::Excluded(b.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let rs = match &cursor {
                    None => s,
                    Some(k) => Bound::Excluded(k.as_slice()),
                };
                let rows = v.range(rs, e, 1024)?;
                if rows.is_empty() {
                    break;
                }
                cursor = rows.last().map(|(k, _)| k.clone());
                for (k, val) in rows {
                    let (_, cookie) = parse_cookie_key(&k)?;
                    let ce = decode_cookie_entry(&val, dir, cookie, d.domain_id, crypto)?;
                    if let Ok(folded) = fold_name_bytes(&ce.name) {
                        buckets.entry(folded).or_default().push(ce.name);
                    }
                }
            }
            Ok(buckets
                .into_iter()
                .filter_map(|(folded_key, mut names)| {
                    if names.len() > 1 {
                        names.sort();
                        Some(CasefoldCollision {
                            dir,
                            folded_key,
                            names,
                        })
                    } else {
                        None
                    }
                })
                .collect())
        })
    }

    /// Scans the dataset and builds a preflight report for switching to `target` (`PC-14`, `PC-88`).
    ///
    /// # Errors
    ///
    /// Engine or decryption errors.
    pub fn preflight_profile_switch(
        &self,
        target: SemanticProfile,
    ) -> Result<ProfilePreflightReport> {
        let from = self.profile();
        self.preflight_inner(from, target)
    }

    fn preflight_inner(
        &self,
        from: SemanticProfile,
        to: SemanticProfile,
    ) -> Result<ProfilePreflightReport> {
        let crypto = self.inner.crypto.as_deref();
        let mut report = ProfilePreflightReport {
            from,
            to,
            ..ProfilePreflightReport::default()
        };
        if !to.uses_casefold() {
            return Ok(report);
        }
        self.with_view(|v| {
            let mut by_dir: BTreeMap<(InodeId, Vec<u8>), Vec<Vec<u8>>> = BTreeMap::new();
            let end_r = [PREFIX_COOKIE + 1];
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let rs = match &cursor {
                    None => Bound::Included(&[PREFIX_COOKIE][..]),
                    Some(k) => Bound::Excluded(k.as_slice()),
                };
                let rows = v.range(rs, Bound::Excluded(&end_r[..]), 1024)?;
                if rows.is_empty() {
                    break;
                }
                cursor = rows.last().map(|(k, _)| k.clone());
                for (k, val) in rows {
                    let (parent, cookie) = parse_cookie_key(&k)?;
                    let p_ino = get_inode(v, parent, crypto)?
                        .ok_or_else(|| corrupt("cookie index references missing directory"))?;
                    // The names of an erased directory cannot be read and collide with nothing.
                    if let Some(c) = crypto
                        && c.is_domain_sealed(p_ino.domain_id)?
                    {
                        continue;
                    }
                    let ce = decode_cookie_entry(&val, parent, cookie, p_ino.domain_id, crypto)?;
                    match fold_name_bytes(&ce.name) {
                        Err(_) => report.non_utf8.push((parent, ce.name)),
                        Ok(folded) => {
                            if to.rejects_windows_illegal()
                                && let SmbNameCheck::Unrepresentable(reason) =
                                    is_smb_representable(&ce.name)
                            {
                                report
                                    .windows_illegal
                                    .push((parent, ce.name.clone(), reason));
                            }
                            by_dir.entry((parent, folded)).or_default().push(ce.name);
                        }
                    }
                }
            }
            for ((dir, folded_key), mut names) in by_dir {
                if names.len() > 1 {
                    names.sort();
                    report.collisions.push(CasefoldCollision {
                        dir,
                        folded_key,
                        names,
                    });
                }
            }
            Ok(report)
        })
    }

    /// Switches the dataset semantic profile atomically after running preflight (`PC-14`, `PC-88`).
    ///
    /// Refuses with [`ErrorKind::AlreadyExists`] on casefold collisions or
    /// [`ErrorKind::InvalidArgument`] on non-UTF-8 / Windows-illegal names.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `AlreadyExists` (collisions), `InvalidArgument` (illegal names, or a snapshot
    /// exists), or I/O errors.
    pub fn switch_profile(&self, target: SemanticProfile) -> Result<()> {
        let lock = self.begin_long()?;
        let from = self.profile();
        if from == target {
            return Ok(());
        }
        // A snapshot needs the casefold index as it was, so it would show wrong names.
        if !self.snapshot_records()?.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "cannot switch profile while the dataset has snapshots, or deleted ones that are still \
                 being cleaned up",
            ));
        }
        // Flush and apply pending overlay records under the mutation lock before rebuilding
        // index C inside the write txn (I-2; lock order is acyclic: applier never locks mutation).
        self.require_checkpoint_room()?;
        self.make_durable()?;
        self.run_checkpoint(true)?;
        self.log_profile(&lock, from, target)?;
        self.inner.profile.store(target.as_u8(), Ordering::SeqCst);
        Ok(())
    }

    /// Builds the casefold index again from the directory entries, if the profile has one
    /// (WP-2.5b §4.1). It is derived data, so replacing it loses nothing.
    ///
    /// # Errors
    ///
    /// As [`Self::switch_profile`].
    pub(super) fn rebuild_casefold_index(&self) -> Result<()> {
        let lock = self.begin_long()?;
        let profile = self.profile();
        self.require_checkpoint_room()?;
        self.make_durable()?;
        self.run_checkpoint(true)?;
        self.log_profile(&lock, profile, profile)
    }

    /// Checks every name against `target`, then logs and applies the profile. The applier builds
    /// the casefold index from the directory entries.
    fn log_profile(
        &self,
        lock: &Change<'_>,
        from: SemanticProfile,
        target: SemanticProfile,
    ) -> Result<()> {
        let report = self.preflight_inner(from, target)?;
        if !report.collisions.is_empty() {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "cannot switch profile to {target:?}: {} casefold collision(s) found (PC-14)",
                    report.collisions.len()
                ),
            ));
        }
        if !report.non_utf8.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!(
                    "cannot switch profile to {target:?}: {} non-UTF-8 name(s) found (PC-10)",
                    report.non_utf8.len()
                ),
            ));
        }
        if target.rejects_windows_illegal() && !report.windows_illegal.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!(
                    "cannot switch profile to {target:?}: {} Windows-illegal name(s) found (PC-16)",
                    report.windows_illegal.len()
                ),
            ));
        }
        let fmt_raw = self
            .with_view(|v| v.get(&format_key()))?
            .ok_or_else(|| corrupt("format record missing"))?;
        let format = FormatRecord::decode(&fmt_raw)?.with_casefold(target.uses_casefold());
        self.log(
            lock,
            Record::SetProfile {
                profile: target,
                unicode_version: UNICODE_CASEFOLD_VERSION,
                format,
            },
        )?;
        self.settle_logged()
    }
}
