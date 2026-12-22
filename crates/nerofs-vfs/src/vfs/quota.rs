// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Quota counting against the metadata engine (`plan/phase-2/WP-2.5a.md` §3): what a journal
//! record changes, a full recount, and the stored `Q` rows.
//!
//! Counting works on engine effects, not on record variants, so every record that touches an
//! inode or an extended attribute is covered. It never needs an erase domain key to read stored
//! rows (`ADR-0014` D9): the length of a sealed attribute row gives its charge, and symlink
//! targets are not charged.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nerofs_core::id::{DomainId, InodeId, KeyEpoch};
use nerofs_core::time::MonoInstant;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::{Entry, MetadataEngine, ReadTxn};
use nerofs_metadata::schema::{
    FormatRecord, InodeRecord, PREFIX_INODE, PREFIX_QUOTA, PREFIX_XATTR, QuotaCharge, QuotaDelta,
    QuotaDeltas, QuotaLimits, QuotaRow, QuotaSubject, QuotaUsage, QuotaUsageRow, XattrNamespace,
    accept_usage, encrypted_xattr_key, format_key, inode_key, open_meta_value, parse_inode_key,
    parse_xattr_key, quota_limits_range, quota_usage_range, seal_meta_value, xattr_key,
    xattr_range, xattr_row_charge,
};

use super::ops::corrupt;
use super::overlay::{Kv, engine_effects};
use super::{Vfs, poisoned};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::record::{EngineEffect, Record};

/// Rows per page of a scan over small values.
const SCAN_PAGE: usize = 1024;
/// Rows per page of a scan over `X`, whose values reach 64 KiB.
const XATTR_SCAN_PAGE: usize = 64;

/// Entries after a key prefix, read in pages.
struct Scan<'a, R> {
    r: &'a R,
    after: Vec<u8>,
    end: Bound<Vec<u8>>,
    page: usize,
    buf: std::vec::IntoIter<Entry>,
}

impl<'a, R: ReadTxn> Scan<'a, R> {
    /// Every key longer than `after` that starts with it or sorts after it, up to `end`.
    fn new(r: &'a R, after: Vec<u8>, end: Bound<Vec<u8>>, page: usize) -> Self {
        Self {
            r,
            after,
            end,
            page,
            buf: Vec::new().into_iter(),
        }
    }

    /// Every row of one key prefix (a bare prefix byte is never a key of these tables).
    fn prefix(r: &'a R, prefix: u8, page: usize) -> Self {
        Self::new(r, vec![prefix], Bound::Excluded(vec![prefix + 1]), page)
    }

    fn next(&mut self) -> Result<Option<Entry>> {
        if self.buf.as_slice().is_empty() {
            let page = self.r.range(
                Bound::Excluded(self.after.as_slice()),
                self.end.as_ref().map(Vec::as_slice),
                self.page,
            )?;
            if let Some((last, _)) = page.last() {
                self.after.clone_from(last);
            }
            self.buf = page.into_iter();
        }
        Ok(self.buf.next())
    }
}

fn open_row(key: &[u8], raw: Vec<u8>, crypto: Option<&DatasetCrypto>) -> Result<Vec<u8>> {
    match crypto {
        Some(c) => open_meta_value(c.dataset_subkeys(), c.dataset_id(), key, &raw),
        None => Ok(raw),
    }
}

/// The inode as stored. Unlike [`super::overlay::get_inode`] it leaves an encrypted symlink
/// target sealed, so it works when the domain key is gone.
fn load_inode<R: ReadTxn>(
    r: &R,
    id: InodeId,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<InodeRecord>> {
    let key = inode_key(id);
    r.get(&key)?
        .map(|raw| InodeRecord::decode(&open_row(&key, raw, crypto)?))
        .transpose()
}

/// Charge of every stored extended attribute of `ino`.
fn stored_xattr_bytes<R: ReadTxn>(r: &R, ino: InodeId, encrypted: bool) -> Result<u64> {
    let mut after = vec![PREFIX_XATTR];
    after.extend_from_slice(&ino.to_be_bytes());
    let mut rows = Scan::new(r, after, xattr_range(ino).1, XATTR_SCAN_PAGE);
    let mut total = 0;
    while let Some((_, value)) = rows.next()? {
        total = plus(total, xattr_row_charge(value.len(), encrypted)?)?;
    }
    Ok(total)
}

fn plus(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or_else(|| {
        Error::new(
            ErrorKind::Corrupt,
            "extended attribute bytes of an inode overflow",
        )
    })
}

fn xattr_row_key(
    ino: InodeId,
    domain_id: DomainId,
    key_epoch: KeyEpoch,
    ns: XattrNamespace,
    name: &[u8],
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<u8>> {
    match crypto {
        Some(c) => {
            let sub = c.domain_subkeys(domain_id, key_epoch)?;
            Ok(encrypted_xattr_key(ino, ns.as_u8(), &sub.name, name))
        }
        None => xattr_key(ino, ns.as_u8(), name),
    }
}

/// What the effects of one record do to one inode.
#[derive(Default)]
struct InodeChange {
    /// `Some(None)`: the inode is deleted; `None`: its record is not touched.
    inode: Option<Option<InodeRecord>>,
    /// Every stored attribute is deleted.
    cleared: bool,
    /// New charge per touched attribute row (`None`: the row is deleted).
    rows: BTreeMap<Vec<u8>, Option<u64>>,
}

impl InodeChange {
    fn new_row_bytes(&self) -> Result<u64> {
        self.rows
            .values()
            .flatten()
            .try_fold(0, |sum, n| plus(sum, *n))
    }

    /// Charge of the rows this change replaces or deletes, as stored now.
    fn old_row_bytes<R: ReadTxn>(&self, r: &R, encrypted: bool) -> Result<u64> {
        let mut total = 0;
        for key in self.rows.keys() {
            if let Some(value) = r.get(key)? {
                total = plus(total, xattr_row_charge(value.len(), encrypted)?)?;
            }
        }
        Ok(total)
    }
}

/// The net change of every counter if `effects` were applied to the state `r`.
///
/// Attribute rows are read only when they matter: the owner changes, the inode goes, or the
/// record touches its attributes.
///
/// # Errors
///
/// Engine errors; [`ErrorKind::Corrupt`] for undecodable rows or an attribute of a missing inode.
pub(crate) fn charge_delta<R: ReadTxn>(
    r: &R,
    effects: &[EngineEffect],
    crypto: Option<&DatasetCrypto>,
) -> Result<QuotaDeltas> {
    let mut changes: BTreeMap<InodeId, InodeChange> = BTreeMap::new();
    for effect in effects {
        // Exhaustive on purpose: a new effect must say whether it changes a charge.
        match effect {
            EngineEffect::PutInode(id, bytes) => {
                changes.entry(*id).or_default().inode = Some(Some(InodeRecord::decode(bytes)?));
            }
            EngineEffect::DeleteInode(id) => changes.entry(*id).or_default().inode = Some(None),
            EngineEffect::DeleteAllXattrs(id) => {
                let change = changes.entry(*id).or_default();
                change.cleared = true;
                change.rows.clear();
            }
            EngineEffect::PutXattr {
                ino,
                domain_id,
                key_epoch,
                ns,
                name,
                value,
            } => {
                let key = xattr_row_key(*ino, *domain_id, *key_epoch, *ns, name, crypto)?;
                let charge = plus(name.len() as u64, value.len() as u64)?;
                let change = changes.entry(*ino).or_default();
                change.rows.insert(key, Some(charge));
            }
            EngineEffect::DeleteXattr {
                ino,
                domain_id,
                key_epoch,
                ns,
                name,
            } => {
                let key = xattr_row_key(*ino, *domain_id, *key_epoch, *ns, name, crypto)?;
                changes.entry(*ino).or_default().rows.insert(key, None);
            }
            EngineEffect::PutFormat(_)
            | EngineEffect::PutProfile(_)
            | EngineEffect::RebuildCasefoldIndex(_)
            | EngineEffect::PutDomain(..)
            | EngineEffect::PutAllocLimit(_)
            | EngineEffect::PutCheckpoint(_)
            | EngineEffect::PutDrained(_)
            | EngineEffect::PutRemotePack(_)
            | EngineEffect::DeleteRemotePack(_)
            | EngineEffect::PutOrphan(_)
            | EngineEffect::DeleteOrphan(_)
            // An ACL is bounded per inode and not counted (rule Q6).
            | EngineEffect::PutAcl(..)
            | EngineEffect::DeleteAcl(_)
            // The counters themselves; a recount defines them anew.
            | EngineEffect::PutQuotaUsage(..)
            | EngineEffect::DeleteQuotaUsage(_)
            | EngineEffect::PutQuotaLimits(..)
            | EngineEffect::DeleteQuotaLimits(_)
            | EngineEffect::RebuildQuota(_)
            | EngineEffect::PutDirent { .. }
            | EngineEffect::DeleteDirent { .. }
            | EngineEffect::DeleteCookie { .. } => {}
        }
    }

    let mut deltas = QuotaDeltas::default();
    for (id, change) in changes {
        let before = load_inode(r, id, crypto)?;
        let (before_xattrs, after_xattrs) =
            xattr_bytes_around(r, id, before.as_ref(), &change, crypto.is_some())?;
        let after = match change.inode {
            Some(after) => after,
            None => before.clone(),
        };
        if after.is_none() && !change.rows.is_empty() {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "record sets an extended attribute of a missing inode",
            ));
        }
        let before = before
            .map(|i| QuotaCharge::of(&i, before_xattrs))
            .transpose()?;
        let after = after
            .map(|i| QuotaCharge::of(&i, after_xattrs))
            .transpose()?;
        deltas.replace(before.as_ref(), after.as_ref())?;
    }
    Ok(deltas)
}

/// Attribute bytes of `id` before and after `change`. When the owner stays the same, only the
/// difference counts, and both figures cover just the touched rows.
fn xattr_bytes_around<R: ReadTxn>(
    r: &R,
    id: InodeId,
    before: Option<&InodeRecord>,
    change: &InodeChange,
    encrypted: bool,
) -> Result<(u64, u64)> {
    let added = change.new_row_bytes()?;
    let Some(before) = before else {
        return Ok((0, added));
    };
    let same_owner = match &change.inode {
        None => true,
        Some(Some(after)) => (after.uid, after.gid) == (before.uid, before.gid),
        Some(None) => return Ok((stored_xattr_bytes(r, id, encrypted)?, 0)),
    };
    if change.cleared {
        return Ok((stored_xattr_bytes(r, id, encrypted)?, added));
    }
    let replaced = change.old_row_bytes(r, encrypted)?;
    if same_owner {
        return Ok((replaced, added));
    }
    let stored = stored_xattr_bytes(r, id, encrypted)?;
    let kept = stored.checked_sub(replaced).ok_or_else(|| {
        Error::new(
            ErrorKind::Corrupt,
            "extended attribute rows changed during a scan",
        )
    })?;
    Ok((stored, plus(kept, added)?))
}

/// Usage of every subject, counted from the inode and attribute rows alone. The dataset is
/// always present.
///
/// Attribute rows without an inode are skipped, not an error: through the overlay the rows of a
/// deleted inode stay visible until the applier removes them (`DeleteAllXattrs` is a range effect).
///
/// # Errors
///
/// Engine errors; [`ErrorKind::Corrupt`] for undecodable rows.
pub(crate) fn recount<R: ReadTxn>(
    r: &R,
    crypto: Option<&DatasetCrypto>,
) -> Result<BTreeMap<QuotaSubject, QuotaUsage>> {
    let mut total = QuotaDeltas::default();
    let mut inodes = Scan::prefix(r, PREFIX_INODE, SCAN_PAGE);
    // Both tables are sorted by inode id, so one pass over each is enough.
    let mut xattrs = Scan::prefix(r, PREFIX_XATTR, XATTR_SCAN_PAGE);
    let mut pending = xattrs.next()?;
    while let Some((key, raw)) = inodes.next()? {
        let id = parse_inode_key(&key)?;
        let inode = InodeRecord::decode(&open_row(&key, raw, crypto)?)?;
        let mut bytes = 0;
        while let Some((xattr, value)) = &pending {
            let owner = parse_xattr_key(xattr)?.0;
            if owner > id {
                break;
            }
            if owner == id {
                bytes = plus(bytes, xattr_row_charge(value.len(), crypto.is_some())?)?;
            }
            pending = xattrs.next()?;
        }
        total.add(&QuotaCharge::of(&inode, bytes)?)?;
    }
    let rows = total.rows(|_| Ok(QuotaUsage::default()), accept_usage)?;
    Ok(rows
        .into_iter()
        .filter_map(|(subject, usage)| Some((subject, usage?)))
        .collect())
}

/// The stored counters of `subject`; zero if it has no row.
///
/// # Errors
///
/// Engine errors; [`ErrorKind::Corrupt`] or [`ErrorKind::UnsupportedFormat`] for a bad row.
pub(crate) fn stored_usage<R: ReadTxn>(
    r: &R,
    subject: QuotaSubject,
    crypto: Option<&DatasetCrypto>,
) -> Result<QuotaUsage> {
    let key = subject.usage_key();
    r.get(&key)?.map_or_else(
        || Ok(QuotaUsage::default()),
        |raw| QuotaUsage::decode(&open_row(&key, raw, crypto)?),
    )
}

/// The stored limits of `subject`; unlimited if it has no row.
///
/// # Errors
///
/// As [`stored_usage`].
pub(crate) fn stored_limits<R: ReadTxn>(
    r: &R,
    subject: QuotaSubject,
    crypto: Option<&DatasetCrypto>,
) -> Result<QuotaLimits> {
    let key = subject.limits_key();
    r.get(&key)?.map_or_else(
        || Ok(QuotaLimits::default()),
        |raw| QuotaLimits::decode(&open_row(&key, raw, crypto)?),
    )
}

/// Every stored usage row.
///
/// # Errors
///
/// As [`stored_usage`]; an unknown row kind under `Q` is [`ErrorKind::Corrupt`].
pub(crate) fn all_stored_usage<R: ReadTxn>(
    r: &R,
    crypto: Option<&DatasetCrypto>,
) -> Result<BTreeMap<QuotaSubject, QuotaUsage>> {
    let mut out = BTreeMap::new();
    let mut rows = Scan::prefix(r, PREFIX_QUOTA, SCAN_PAGE);
    while let Some((key, raw)) = rows.next()? {
        if let QuotaRow::Usage(subject) = QuotaRow::parse(&key)? {
            out.insert(subject, QuotaUsage::decode(&open_row(&key, raw, crypto)?)?);
        }
    }
    Ok(out)
}

/// The engine write that stores (`Some`) or deletes (`None`) a usage row, sealed when the
/// dataset is encrypted.
///
/// # Errors
///
/// RNG or sealing errors.
pub(crate) fn usage_kv(
    subject: QuotaSubject,
    usage: Option<&QuotaUsage>,
    crypto: Option<&DatasetCrypto>,
) -> Result<Kv> {
    let key = subject.usage_key();
    let value = usage
        .map(|u| seal_row(&key, &u.encode(), crypto))
        .transpose()?;
    Ok((key, value))
}

/// As [`usage_kv`] for a limits row; unlimited deletes the row.
///
/// # Errors
///
/// RNG or sealing errors.
pub(crate) fn limits_kv(
    subject: QuotaSubject,
    limits: &QuotaLimits,
    crypto: Option<&DatasetCrypto>,
) -> Result<Kv> {
    let key = subject.limits_key();
    let value = if limits.is_unlimited() {
        None
    } else {
        Some(seal_row(&key, &limits.encode()?, crypto)?)
    };
    Ok((key, value))
}

fn seal_row(key: &[u8], plain: &[u8], crypto: Option<&DatasetCrypto>) -> Result<Vec<u8>> {
    match crypto {
        Some(c) => {
            c.with_rng(|rng| seal_meta_value(c.dataset_subkeys(), c.dataset_id(), key, plain, rng))
        }
        None => Ok(plain.to_vec()),
    }
}

/// A subject whose stored counters differ from a recount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaMismatch {
    /// Whose counters differ.
    pub subject: QuotaSubject,
    /// The stored counters, `None` if there is no row.
    pub stored: Option<QuotaUsage>,
    /// The recounted usage, `None` if the subject owns nothing.
    pub counted: Option<QuotaUsage>,
}

/// Compares every stored usage row with a recount of the same state; changes nothing.
///
/// # Errors
///
/// As [`recount`] and [`all_stored_usage`].
pub(crate) fn mismatches<R: ReadTxn>(
    r: &R,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<QuotaMismatch>> {
    let mut counted = recount(r, crypto)?;
    let mut out = Vec::new();
    for (subject, stored) in all_stored_usage(r, crypto)? {
        let counted = counted.remove(&subject);
        if counted != Some(stored) {
            out.push(QuotaMismatch {
                subject,
                stored: Some(stored),
                counted,
            });
        }
    }
    out.extend(counted.into_iter().map(|(subject, usage)| QuotaMismatch {
        subject,
        stored: None,
        counted: Some(usage),
    }));
    out.sort_by_key(|m| m.subject);
    Ok(out)
}

/// The stored format record.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] on an uninitialised dataset; decoding and engine errors.
pub(crate) fn stored_format<R: ReadTxn>(r: &R) -> Result<FormatRecord> {
    let raw = r
        .get(&format_key())?
        .ok_or_else(|| corrupt("format record missing"))?;
    FormatRecord::decode(&raw)
}

/// Whether quota accounting is on in the state `r`.
///
/// # Errors
///
/// As [`stored_format`].
pub(crate) fn is_counting<R: ReadTxn>(r: &R) -> Result<bool> {
    Ok(stored_format(r)?.has_quota())
}

/// Whether any subject has limits.
///
/// # Errors
///
/// Engine errors.
pub(crate) fn has_limits<R: ReadTxn>(r: &R) -> Result<bool> {
    let (start, end) = quota_limits_range();
    let rows = r.range(
        start.as_ref().map(Vec::as_slice),
        end.as_ref().map(Vec::as_slice),
        1,
    )?;
    Ok(!rows.is_empty())
}

/// The usage rows after `rec`, or `None` if it changes no counter. `check` may refuse.
fn rows_after<R: ReadTxn>(
    r: &R,
    rec: &Record,
    crypto: Option<&DatasetCrypto>,
    check: impl FnMut(QuotaSubject, QuotaDelta, &QuotaUsage) -> Result<()>,
) -> Result<Option<Vec<QuotaUsageRow>>> {
    let deltas = charge_delta(r, &engine_effects(rec), crypto)?;
    if deltas.is_zero() {
        return Ok(None);
    }
    let before = |subject: QuotaSubject| {
        // While accounting is on the dataset row always exists; any other may be missing (zero).
        if subject == QuotaSubject::Dataset && r.get(&subject.usage_key())?.is_none() {
            return Err(corrupt("quota usage row of the dataset is missing"));
        }
        stored_usage(r, subject, crypto)
    };
    deltas.rows(before, check).map(Some)
}

/// What the usage rows of `rec` must be in the state `r`; limits are not enforced.
///
/// # Errors
///
/// As [`charge_delta`] and [`stored_usage`].
pub(crate) fn usage_after<R: ReadTxn>(
    r: &R,
    rec: &Record,
    crypto: Option<&DatasetCrypto>,
) -> Result<Option<Vec<QuotaUsageRow>>> {
    rows_after(r, rec, crypto, accept_usage)
}

/// Puts `rec` into the form it is logged in: wrapped with its usage rows if accounting is on in
/// `r` and it changes a counter.
///
/// # Errors
///
/// [`ErrorKind::QuotaExceeded`] if it would take a subject over a limit; as [`usage_after`].
pub(crate) fn count<R: ReadTxn>(
    r: &R,
    rec: Record,
    crypto: Option<&DatasetCrypto>,
) -> Result<Record> {
    if !is_counting(r)? {
        return Ok(rec);
    }
    let rows = rows_after(r, &rec, crypto, |subject, delta, after| {
        if delta.bytes <= 0 && delta.inodes <= 0 {
            return Ok(());
        }
        stored_limits(r, subject, crypto)?.check(after, delta)
    })?;
    Ok(match rows {
        Some(rows) => Record::Charged {
            rows,
            inner: Box::new(rec),
        },
        None => rec,
    })
}

/// The engine writes that delete every usage row and, with `on`, store a recount.
///
/// # Errors
///
/// As [`recount`].
pub(crate) fn rebuild_kvs<R: ReadTxn>(
    r: &R,
    on: bool,
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<Kv>> {
    let mut out = Vec::new();
    let end = quota_usage_range().1;
    let mut rows = Scan::new(r, vec![PREFIX_QUOTA], end, SCAN_PAGE);
    // Values are not decoded: this is how damaged ones are replaced.
    while let Some((key, _)) = rows.next()? {
        out.push((key, None));
    }
    if on {
        for (subject, usage) in recount(r, crypto)? {
            out.push(usage_kv(subject, Some(&usage), crypto)?);
        }
    }
    Ok(out)
}

/// Counters and limits of one subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaStatus {
    /// Whose they are.
    pub subject: QuotaSubject,
    /// What it uses now.
    pub usage: QuotaUsage,
    /// Its limits; both `None` if it has none.
    pub limits: QuotaLimits,
}

/// How long one answer of the data plane about its free space is used.
const SPACE_CREDIT_AGE: Duration = Duration::from_secs(1);

/// Free space already promised to nobody, from the last look at the data plane.
#[derive(Debug, Default)]
pub(crate) struct SpaceCredit {
    /// Bytes that may still be logged.
    bytes: u64,
    /// When the data plane was asked; `None` before the first time.
    asked: Option<MonoInstant>,
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Whether quota accounting is on.
    #[must_use]
    pub fn quota_accounting(&self) -> bool {
        self.inner.quota.load(Ordering::SeqCst)
    }

    fn require_quota_accounting(&self) -> Result<()> {
        if self.quota_accounting() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::InvalidConfig,
                "quota accounting is off for this dataset",
            ))
        }
    }

    /// Turns quota accounting on or off (`WP-2.5a`). Turning it on counts the whole dataset;
    /// doing so while it is on repairs the counters and keeps the limits. Mutations wait until
    /// the count is done.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] when turning it off while limits are set; `ReadOnly`; I/O
    /// errors.
    pub fn set_quota_accounting(&self, on: bool) -> Result<()> {
        let lock = self.begin()?;
        if !on && !self.quota_accounting() {
            return Ok(());
        }
        // The recount runs inside the applier's write transaction: everything logged before must
        // be applied, and the format record is the applied one (as in `switch_profile`).
        self.make_durable()?;
        self.run_checkpoint(true)?;
        let (format, limited) = self.with_view(|v| Ok((stored_format(v)?, has_limits(v)?)))?;
        if !on && limited {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "remove every quota limit before turning accounting off",
            ));
        }
        let format = format.with_quota(on);
        self.log(&lock, Record::SetQuotaAccounting { on, format })?;
        self.make_durable()?;
        self.run_checkpoint(true)?;
        self.inner.quota.store(on, Ordering::SeqCst);
        Ok(())
    }

    /// Sets the limits of `subject`; limits with both fields `None` remove them. A limit below
    /// the current usage is allowed: the subject can shrink but not grow. Durable on return.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidConfig`] if accounting is off; [`ErrorKind::InvalidArgument`] for uid 0
    /// or gid 0; `ReadOnly`; I/O errors.
    pub fn set_quota(&self, subject: QuotaSubject, limits: QuotaLimits) -> Result<()> {
        if matches!(subject, QuotaSubject::User(0) | QuotaSubject::Group(0)) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "uid 0 and gid 0 cannot have quota limits",
            ));
        }
        {
            let lock = self.begin()?;
            self.require_quota_accounting()?;
            let limits = (!limits.is_unlimited()).then_some(limits);
            self.log(&lock, Record::SetQuota { subject, limits })?;
        }
        self.make_durable()?;
        Ok(())
    }

    /// Usage and limits of `subject` (zero and none for one that owns nothing).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidConfig`] if accounting is off; engine errors.
    pub fn quota(&self, subject: QuotaSubject) -> Result<QuotaStatus> {
        self.require_quota_accounting()?;
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| {
            Ok(QuotaStatus {
                subject,
                usage: stored_usage(v, subject, crypto)?,
                limits: stored_limits(v, subject, crypto)?,
            })
        })
    }

    /// Up to `limit` subjects after `after` that use something or have limits: the dataset, then
    /// uids, then gids, each in ascending order.
    ///
    /// # Errors
    ///
    /// As [`Self::quota`].
    pub fn list_quotas(
        &self,
        after: Option<QuotaSubject>,
        limit: usize,
    ) -> Result<Vec<QuotaStatus>> {
        self.require_quota_accounting()?;
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| {
            // The first `limit` subjects of the union are among the first `limit` of each table.
            let mut found: BTreeMap<QuotaSubject, QuotaStatus> = BTreeMap::new();
            for (range, start) in [
                (quota_usage_range(), after.map(QuotaSubject::usage_key)),
                (quota_limits_range(), after.map(QuotaSubject::limits_key)),
            ] {
                let start = start.map_or(range.0, Bound::Excluded);
                let rows = v.range(
                    start.as_ref().map(Vec::as_slice),
                    range.1.as_ref().map(Vec::as_slice),
                    limit,
                )?;
                for (key, raw) in rows {
                    let row = QuotaRow::parse(&key)?;
                    let (QuotaRow::Usage(subject) | QuotaRow::Limits(subject)) = row;
                    let status = found.entry(subject).or_insert_with(|| QuotaStatus {
                        subject,
                        usage: QuotaUsage::default(),
                        limits: QuotaLimits::default(),
                    });
                    let plain = open_row(&key, raw, crypto)?;
                    match row {
                        QuotaRow::Usage(_) => status.usage = QuotaUsage::decode(&plain)?,
                        QuotaRow::Limits(_) => status.limits = QuotaLimits::decode(&plain)?,
                    }
                }
            }
            Ok(found.into_values().take(limit).collect())
        })
    }

    /// Recounts the dataset and reports every subject whose stored counters differ. Changes
    /// nothing; [`Self::set_quota_accounting`]`(true)` repairs. Mutations wait for the scan.
    ///
    /// # Errors
    ///
    /// As [`Self::quota`].
    pub fn verify_quotas(&self) -> Result<Vec<QuotaMismatch>> {
        self.require_quota_accounting()?;
        self.with_view(|v| mismatches(v, self.inner.crypto.as_deref()))
    }

    /// The form `record` is logged in, or the refusal (`WP-2.5a` §3.1). The caller holds the
    /// mutation lock.
    pub(super) fn count_against_quota(&self, record: Record) -> Result<Record> {
        if !self.quota_accounting() {
            return Ok(record);
        }
        self.with_view(|v| count(v, record, self.inner.crypto.as_deref()))
    }

    /// Refuses a write of `need` bytes that the data plane has no room for, counting what is
    /// logged but not applied yet (OQ-5, `WP-2.5a` §3.5): acknowledging it would fail the dataset
    /// when it is applied. The caller holds the mutation lock.
    ///
    /// Other writers on the same host file system can still take the space afterwards, so the
    /// sticky failure of R-1.5-10 stays the last resort.
    pub(super) fn admit_space(&self, need: u64) -> Result<()> {
        if !self.inner.options.space_admission {
            return Ok(());
        }
        let now = self.inner.clock.monotonic();
        let mut credit = self
            .inner
            .space_credit
            .lock()
            .map_err(|_| poisoned("space credit"))?;
        let fresh = credit
            .asked
            .is_some_and(|at| now.saturating_duration_since(at) < SPACE_CREDIT_AGE);
        if !fresh || credit.bytes < need {
            // Read the backlog first: a record applied in between is then counted twice, which
            // refuses too early rather than too late.
            let pending = self.inner.pending_bytes.load(Ordering::SeqCst);
            let avail = self.inner.data.space()?.avail_bytes;
            credit.bytes = avail
                .saturating_sub(pending)
                .saturating_sub(self.inner.options.min_free_bytes);
            credit.asked = Some(now);
        }
        credit.bytes = credit.bytes.checked_sub(need).ok_or_else(|| {
            Error::new(
                ErrorKind::NoSpace,
                "the data plane has no room for this write",
            )
        })?;
        Ok(())
    }
}
