// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Erase ledger rows (`L`) and the erase state machine (ADR-0014 D7, R2-01, WP-2.5d).
//!
//! | Key | Value |
//! |---|---|
//! | `L` ‖ 1 ‖ erase id (LSN of the request) | [`EraseJob`]: progress of one erase, and its receipt |
//! | `L` ‖ 2 ‖ domain id | [`DomainRoot`]: the directory a directory domain was set on |
//!
//! Pure: no I/O, no clock, no keys. Callers pass the wall-clock time in nanoseconds since the Unix
//! epoch and seal the encoded values like any other metadata value.
//!
//! The *guarantee* (`Requested` to `Destroyed`) and the *hygiene* step (purge) are separate fields.
//! With a key holder that cannot confirm destruction, a job is purged while its state stays
//! [`EraseState::KeysDeleted`], so a receipt never claims more than was proven.

use std::ops::Bound;

use nerofs_core::error::{Error, ErrorKind, Result};
use nerofs_core::id::{DomainId, InodeId, Lsn, WekEpoch};

use crate::schema::{DomainState, Reader, corrupt};

/// Key prefix of the erase ledger.
pub const PREFIX_ERASE_LEDGER: u8 = b'L';
/// Most domains one erase may cover: every domain of a dataset (`T-O1`).
pub const MAX_ERASE_DOMAINS: usize = 4096;
/// Default time in which a request can be cancelled (`T-O7`, `Q2-04`): 24 h.
pub const DEFAULT_ERASE_DELAY_NS: u64 = 24 * 60 * 60 * 1_000_000_000;
/// Longest batching window for the wrapping-key roll (`T-O7`, `Q2-05`): 24 h.
pub const MAX_ROLL_WINDOW_NS: u64 = 24 * 60 * 60 * 1_000_000_000;
/// Version of the residual table (ADR-0014 D9) that receipts written by this binary refer to.
pub const RESIDUAL_TABLE_VERSION: u8 = 1;

/// What an erase never removes, as receipts of the given version state it (ADR-0014 D9).
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for a version that this binary does not know.
pub fn residual_table(version: u8) -> Result<&'static str> {
    match version {
        RESIDUAL_TABLE_VERSION => Ok(RESIDUALS_1),
        _ => Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "the receipt refers to a residual table that this version does not know",
        )),
    }
}

const RESIDUALS_1: &str = "\
1. Metadata remnants and backups: sizes, times, modes, owners, link counts and ACLs.
2. Local and remote tiers: number, length and place of the encrypted chunks, domain id, key epoch, object times.
3. Metadata: the shape of the tree, and name lengths rounded up to 32 bytes.
4. Parent directory: the name of the erased directory itself.
5. Flash, old object versions, locked objects, backups: the encrypted bytes, which no key opens any more.
6. Clients: caches, offline files and copies that users made, in plain.
7. Server: process memory, swap, hibernation images and core dumps may hold plain data and keys.
8. Page cache of the operating system: encrypted data only.
9. Logs, traces and records that were exported before the erase.
10. Key holder: its own backups and its deletion delay. That it destroys what it confirms is assumed.
11. Replicas: none exist in this version.
12. Before the erase, physical space figures could hint at equal content inside the domain.
";

/// Longest key holder kind in a receipt, in bytes.
pub const MAX_HOLDER_KIND_LEN: usize = 64;
/// Longest key holder detail in a receipt, in bytes.
pub const MAX_HOLDER_DETAIL_LEN: usize = 512;

const KIND_JOB: u8 = 1;
const KIND_ROOT: u8 = 2;
const JOB_VERSION: u8 = 1;
const ROOT_VERSION: u8 = 1;

/// Key of the erase job `id`.
#[must_use]
pub fn erase_job_key(id: Lsn) -> Vec<u8> {
    let mut key = vec![PREFIX_ERASE_LEDGER, KIND_JOB];
    key.extend_from_slice(&id.get().to_be_bytes());
    key
}

/// Parses an [`erase_job_key`].
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] if `key` is not an erase job key.
pub fn parse_erase_job_key(key: &[u8]) -> Result<Lsn> {
    let mut r = Reader::new(key, "erase job key must be 10 bytes");
    if r.take::<2>()? != [PREFIX_ERASE_LEDGER, KIND_JOB] {
        return Err(corrupt("not an erase job key"));
    }
    let id = Lsn::new(r.u64()?);
    r.finish()?;
    if id == Lsn::ZERO {
        return Err(corrupt("erase job id is 0"));
    }
    Ok(id)
}

/// The range of all erase jobs, oldest first.
#[must_use]
pub fn erase_job_range() -> (Bound<Vec<u8>>, Bound<Vec<u8>>) {
    (
        Bound::Included(vec![PREFIX_ERASE_LEDGER, KIND_JOB]),
        Bound::Excluded(vec![PREFIX_ERASE_LEDGER, KIND_JOB + 1]),
    )
}

/// Key of the root directory record of `domain`.
#[must_use]
pub fn domain_root_key(domain: DomainId) -> Vec<u8> {
    let mut key = vec![PREFIX_ERASE_LEDGER, KIND_ROOT];
    key.extend_from_slice(&domain.to_bytes());
    key
}

/// Parses a [`domain_root_key`].
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] if `key` is not a domain root key.
pub fn parse_domain_root_key(key: &[u8]) -> Result<DomainId> {
    let mut r = Reader::new(key, "domain root key must be 18 bytes");
    if r.take::<2>()? != [PREFIX_ERASE_LEDGER, KIND_ROOT] {
        return Err(corrupt("not a domain root key"));
    }
    let domain = DomainId::from_bytes(r.take::<16>()?);
    r.finish()?;
    if domain == DomainId::ZERO {
        return Err(corrupt("domain root key names the zero domain"));
    }
    Ok(domain)
}

/// The directory on which a directory domain was set (12 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainRoot {
    /// Inode of that directory. Inode ids are never reused, so this stays unambiguous.
    pub inode: InodeId,
}

impl DomainRoot {
    /// Encodes as `version(1) | reserved(3) = 0 | inode(8)`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![ROOT_VERSION, 0, 0, 0];
        out.extend_from_slice(&self.inode.get().to_be_bytes());
        out
    }

    /// Decodes an encoded root record.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for an unknown version, [`ErrorKind::Corrupt`] otherwise.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "domain root record must be 12 bytes");
        check_version(r.u8()?, ROOT_VERSION)?;
        if r.take::<3>()? != [0; 3] {
            return Err(corrupt("domain root record reserved bytes are not 0"));
        }
        let inode =
            InodeId::new(r.u64()?).ok_or_else(|| corrupt("domain root record holds inode id 0"))?;
        r.finish()?;
        Ok(Self { inode })
    }
}

/// How far the guarantee of an erase has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum EraseState {
    /// Accepted; nothing has changed yet and the request can be cancelled.
    Requested = 1,
    /// Cancelled before it was sealed. Final.
    Cancelled = 2,
    /// The `ERASE` record is durable: the data left the namespace. No way back.
    Sealed = 3,
    /// The domain keys are gone from the live key store.
    KeysDeleted = 4,
    /// The key holder confirmed the destruction of every key that could open an old copy.
    Destroyed = 5,
}

/// How a job came into being.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EraseOrigin {
    /// An administrator requested it.
    Request = 1,
    /// Rebuilt from key store tombstones, because the metadata is older than the erase (a restored
    /// backup). The original request, its times and its receipt are not known here.
    KeyStore = 2,
}

impl EraseOrigin {
    fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Request),
            2 => Ok(Self::KeyStore),
            _ => Err(corrupt("unknown erase origin")),
        }
    }
}

impl EraseState {
    fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::Requested),
            2 => Ok(Self::Cancelled),
            3 => Ok(Self::Sealed),
            4 => Ok(Self::KeysDeleted),
            5 => Ok(Self::Destroyed),
            _ => Err(corrupt("unknown erase state")),
        }
    }
}

/// What the caller has to do next for a job. See [`EraseJob::next_action`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EraseAction {
    /// Nothing before this time (nanoseconds since the Unix epoch).
    WaitUntil(u64),
    /// Check holds again, then log the `ERASE` record.
    Seal,
    /// Checkpoint past the seal, then delete the domain keys.
    DeleteKeys,
    /// Roll the wrapping key.
    RollKeys,
    /// Ask the key holder again for the confirmations that are still missing.
    ConfirmDestroy,
    /// Remove rows and chunks.
    Purge,
    /// Nothing is left to do.
    Finished,
}

/// One erase: its progress and, in the end, its receipt.
///
/// Times are nanoseconds since the Unix epoch from the server's wall clock; 0 means "not yet".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EraseJob {
    /// LSN of the request record, or of the `ERASE` record for [`EraseOrigin::KeyStore`].
    pub id: Lsn,
    /// Where the job comes from.
    pub origin: EraseOrigin,
    /// The domain whose erase was requested. For [`EraseOrigin::KeyStore`], the one that contains the
    /// others according to the domain table.
    pub root: DomainId,
    /// State of the guarantee.
    pub state: EraseState,
    /// When the request was accepted.
    pub requested_at_ns: u64,
    /// Earliest time at which the request may be sealed.
    pub not_before_ns: u64,
    /// When it was cancelled.
    pub cancelled_at_ns: u64,
    /// LSN of the `ERASE` record.
    pub seal_lsn: Lsn,
    /// When it was sealed.
    pub sealed_at_ns: u64,
    /// When the live keys were deleted.
    pub keys_deleted_at_ns: u64,
    /// When destruction was confirmed.
    pub destroyed_at_ns: u64,
    /// When the purge finished. Independent of [`Self::state`].
    pub purged_at_ns: u64,
    /// Wrapping epoch replaced by the roll that served this job (0 before the roll).
    pub old_wek: WekEpoch,
    /// Wrapping epoch that this roll created (0 before the roll).
    pub new_wek: WekEpoch,
    /// Version of the residual table this receipt refers to.
    pub residual_table: u8,
    /// Every erased domain, nested ones included, in ascending order. Empty until sealed.
    pub domains: Vec<DomainId>,
    /// Kind of the key holder (empty before the roll).
    pub holder_kind: String,
    /// The key holder's own words about the destruction (empty before the roll).
    pub holder_detail: String,
}

const NO_WEK: WekEpoch = WekEpoch::new(0);

impl EraseJob {
    /// A new request at `now_ns`, cancellable for `delay_ns`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for the zero domain, id 0, or a delay that overflows.
    pub fn request(id: Lsn, root: DomainId, now_ns: u64, delay_ns: u64) -> Result<Self> {
        let now = now_ns.max(1);
        let not_before_ns = now
            .checked_add(delay_ns)
            .ok_or_else(|| invalid("erase delay is too long"))?;
        let job = Self {
            id,
            origin: EraseOrigin::Request,
            root,
            state: EraseState::Requested,
            requested_at_ns: now,
            not_before_ns,
            cancelled_at_ns: 0,
            seal_lsn: Lsn::ZERO,
            sealed_at_ns: 0,
            keys_deleted_at_ns: 0,
            destroyed_at_ns: 0,
            purged_at_ns: 0,
            old_wek: NO_WEK,
            new_wek: NO_WEK,
            residual_table: RESIDUAL_TABLE_VERSION,
            domains: Vec::new(),
            holder_kind: String::new(),
            holder_detail: String::new(),
        };
        job.checked()
    }

    /// A sealed job for `domains`, which the key store has tombstoned but the metadata still shows as
    /// live. `erased_at_ns` is the time in the tombstones; it stands in for the unknown request time.
    /// `root` is the domain that contains the others; its entry is what the seal removes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for LSN 0 or an invalid domain list (see [`Self::seal`]).
    pub fn recovered(
        seal_lsn: Lsn,
        root: DomainId,
        erased_at_ns: u64,
        now_ns: u64,
        mut domains: Vec<DomainId>,
    ) -> Result<Self> {
        domains.sort_unstable();
        let mut job = Self::request(seal_lsn, root, erased_at_ns, 0)?;
        job.origin = EraseOrigin::KeyStore;
        job.state = EraseState::Sealed;
        job.seal_lsn = seal_lsn;
        job.sealed_at_ns = now_ns.max(job.requested_at_ns);
        job.domains = domains;
        job.checked()
    }

    /// Cancels a request that is not sealed yet.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] in any other state.
    pub fn cancel(&self, now_ns: u64) -> Result<Self> {
        self.require(
            EraseState::Requested,
            "only a requested erase can be cancelled",
        )?;
        let mut next = self.clone();
        next.state = EraseState::Cancelled;
        next.cancelled_at_ns = now_ns.max(self.requested_at_ns);
        next.checked()
    }

    /// Seals the request at `seal_lsn` for `domains` (the root domain and all nested ones).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] in any other state, before the delay has passed, or if
    /// `domains` is too long, has a duplicate or the zero id, or misses the root domain.
    pub fn seal(&self, seal_lsn: Lsn, now_ns: u64, mut domains: Vec<DomainId>) -> Result<Self> {
        self.require(
            EraseState::Requested,
            "only a requested erase can be sealed",
        )?;
        if now_ns < self.not_before_ns {
            return Err(invalid("the cancellation delay has not passed"));
        }
        domains.sort_unstable();
        let mut next = self.clone();
        next.state = EraseState::Sealed;
        next.seal_lsn = seal_lsn;
        next.sealed_at_ns = now_ns;
        next.domains = domains;
        next.checked()
    }

    /// Records that the live key store no longer holds any key of [`Self::domains`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] in any other state than [`EraseState::Sealed`].
    pub fn keys_deleted(&self, now_ns: u64) -> Result<Self> {
        self.require(EraseState::Sealed, "keys are deleted only after the seal")?;
        let mut next = self.clone();
        next.state = EraseState::KeysDeleted;
        next.keys_deleted_at_ns = now_ns.max(self.sealed_at_ns);
        next.checked()
    }

    /// Records the roll from `old_wek` to `new_wek` and the holder's answer.
    ///
    /// `confirmed` must mean that **every** domain of the job is destroyed according to the key store,
    /// not that one destroy receipt was positive.
    ///
    /// The state becomes [`EraseState::Destroyed`] only with `confirmed`. Otherwise it stays, and
    /// [`Self::confirm_destroyed`] follows later. Holder texts are shortened to their limits.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] in any other state than [`EraseState::KeysDeleted`], after an
    /// earlier roll, for epochs that do not increase, or for an empty `holder_kind`.
    pub fn rolled(
        &self,
        now_ns: u64,
        old_wek: WekEpoch,
        new_wek: WekEpoch,
        confirmed: bool,
        holder_kind: &str,
        holder_detail: &str,
    ) -> Result<Self> {
        self.require(
            EraseState::KeysDeleted,
            "the wrapping key is rolled only after the keys are deleted",
        )?;
        if self.new_wek != NO_WEK {
            return Err(invalid("this erase was already served by a roll"));
        }
        if new_wek == NO_WEK {
            return Err(invalid("a roll has a new wrapping epoch"));
        }
        let mut next = self.clone();
        next.old_wek = old_wek;
        next.new_wek = new_wek;
        next.holder_kind = shorten(holder_kind, MAX_HOLDER_KIND_LEN);
        next.holder_detail = shorten(holder_detail, MAX_HOLDER_DETAIL_LEN);
        if confirmed {
            next.state = EraseState::Destroyed;
            next.destroyed_at_ns = now_ns.max(self.keys_deleted_at_ns);
        }
        next.checked()
    }

    /// Records that the key holder now confirms what it could not confirm at the roll.
    ///
    /// Keeps the epochs of that roll: other erases may have rolled further since. The meaning of a
    /// confirmation is the same as in [`Self::rolled`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] before a roll or when already confirmed.
    pub fn confirm_destroyed(&self, now_ns: u64, holder_detail: &str) -> Result<Self> {
        if self.state != EraseState::KeysDeleted || self.new_wek == NO_WEK {
            return Err(invalid("only a rolled, unconfirmed erase can be confirmed"));
        }
        let mut next = self.clone();
        next.state = EraseState::Destroyed;
        next.destroyed_at_ns = now_ns.max(self.keys_deleted_at_ns);
        next.holder_detail = shorten(holder_detail, MAX_HOLDER_DETAIL_LEN);
        next.checked()
    }

    /// Records that the purge has finished. Changes no claim about the keys.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] before the keys are deleted or when already purged.
    pub fn purged(&self, now_ns: u64) -> Result<Self> {
        if self.state < EraseState::KeysDeleted || self.purged_at_ns != 0 {
            return Err(invalid("a purge follows the key deletion, once"));
        }
        let mut next = self.clone();
        next.purged_at_ns = now_ns.max(self.keys_deleted_at_ns);
        next.checked()
    }

    /// The state that this job gives its domains in the domain table. For a cancelled job that is
    /// [`DomainState::Active`] again.
    ///
    /// [`DomainState::Purged`] needs a confirmed destruction: with a key holder that cannot confirm,
    /// the domains stay [`DomainState::KeysDeleted`] after the purge.
    #[must_use]
    pub const fn domain_state(&self) -> DomainState {
        match self.state {
            EraseState::Requested => DomainState::Requested,
            EraseState::Cancelled => DomainState::Active,
            EraseState::Sealed => DomainState::Sealed,
            EraseState::KeysDeleted => DomainState::KeysDeleted,
            EraseState::Destroyed if self.purged_at_ns == 0 => DomainState::Destroyed,
            EraseState::Destroyed => DomainState::Purged,
        }
    }

    /// The domains whose rows in the domain table follow this job: only the root until the seal.
    #[must_use]
    pub fn covered_domains(&self) -> &[DomainId] {
        if self.domains.is_empty() {
            std::slice::from_ref(&self.root)
        } else {
            &self.domains
        }
    }

    /// Whether this job is `prev` after exactly one of the steps above, with nothing else changed.
    #[must_use]
    pub fn is_step_after(&self, prev: &Self) -> bool {
        let destroyed = self.state == EraseState::Destroyed;
        let (kind, detail) = (&self.holder_kind, &self.holder_detail);
        // For an unconfirmed roll the time is not recorded, so any value gives the same job.
        let rolled_at = self.destroyed_at_ns;
        [
            prev.cancel(self.cancelled_at_ns),
            prev.seal(self.seal_lsn, self.sealed_at_ns, self.domains.clone()),
            prev.keys_deleted(self.keys_deleted_at_ns),
            prev.rolled(
                rolled_at,
                self.old_wek,
                self.new_wek,
                destroyed,
                kind,
                detail,
            ),
            prev.confirm_destroyed(self.destroyed_at_ns, detail),
            prev.purged(self.purged_at_ns),
        ]
        .into_iter()
        .any(|next| next.is_ok_and(|next| next == *self))
    }

    /// What to do next at `now_ns`.
    ///
    /// `roll_window_ns` is how long key rolls may be batched; it is capped at
    /// [`MAX_ROLL_WINDOW_NS`]. `holder_can_confirm` is the key holder's capability: without it the
    /// job ends after the roll and the purge, still in [`EraseState::KeysDeleted`].
    ///
    /// A due roll comes before the purge. If the roll fails, the caller may purge first: that needs
    /// no key holder.
    #[must_use]
    pub fn next_action(
        &self,
        now_ns: u64,
        roll_window_ns: u64,
        holder_can_confirm: bool,
    ) -> EraseAction {
        match self.state {
            EraseState::Requested if now_ns < self.not_before_ns => {
                EraseAction::WaitUntil(self.not_before_ns)
            }
            EraseState::Requested => EraseAction::Seal,
            EraseState::Cancelled => EraseAction::Finished,
            EraseState::Sealed => EraseAction::DeleteKeys,
            EraseState::KeysDeleted => {
                let rolled = self.new_wek != NO_WEK;
                let roll_due = self
                    .keys_deleted_at_ns
                    .saturating_add(roll_window_ns.min(MAX_ROLL_WINDOW_NS));
                if !rolled && now_ns >= roll_due {
                    EraseAction::RollKeys
                } else if self.purged_at_ns == 0 {
                    EraseAction::Purge
                } else if !rolled {
                    EraseAction::WaitUntil(roll_due)
                } else if holder_can_confirm {
                    EraseAction::ConfirmDestroy
                } else {
                    EraseAction::Finished
                }
            }
            EraseState::Destroyed if self.purged_at_ns == 0 => EraseAction::Purge,
            EraseState::Destroyed => EraseAction::Finished,
        }
    }

    /// Encodes the job (all integers big-endian).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the job breaks a rule that [`Self::decode`] checks.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if let Some(rule) = self.violation() {
            return Err(invalid(rule));
        }
        let mut out = Vec::with_capacity(128 + self.domains.len() * 16);
        out.extend_from_slice(&[
            JOB_VERSION,
            self.state as u8,
            self.origin as u8,
            self.residual_table,
        ]);
        out.extend_from_slice(&self.id.get().to_be_bytes());
        out.extend_from_slice(&self.root.to_bytes());
        for value in [
            self.requested_at_ns,
            self.not_before_ns,
            self.cancelled_at_ns,
            self.seal_lsn.get(),
            self.sealed_at_ns,
            self.keys_deleted_at_ns,
            self.destroyed_at_ns,
            self.purged_at_ns,
            self.old_wek.get(),
            self.new_wek.get(),
        ] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.extend_from_slice(&len_u16(self.domains.len())?);
        out.extend_from_slice(&len_u16(self.holder_kind.len())?);
        out.extend_from_slice(&len_u16(self.holder_detail.len())?);
        for domain in &self.domains {
            out.extend_from_slice(&domain.to_bytes());
        }
        out.extend_from_slice(self.holder_kind.as_bytes());
        out.extend_from_slice(self.holder_detail.as_bytes());
        Ok(out)
    }

    /// Decodes a job and checks every rule that links its fields.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for an unknown version, [`ErrorKind::Corrupt`] otherwise.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "erase job has a wrong length");
        check_version(r.u8()?, JOB_VERSION)?;
        let state = EraseState::from_u8(r.u8()?)?;
        let origin = EraseOrigin::from_u8(r.u8()?)?;
        let residual_table = r.u8()?;
        let id = Lsn::new(r.u64()?);
        let root = DomainId::from_bytes(r.take::<16>()?);
        let requested_at_ns = r.u64()?;
        let not_before_ns = r.u64()?;
        let cancelled_at_ns = r.u64()?;
        let seal_lsn = Lsn::new(r.u64()?);
        let sealed_at_ns = r.u64()?;
        let keys_deleted_at_ns = r.u64()?;
        let destroyed_at_ns = r.u64()?;
        let purged_at_ns = r.u64()?;
        let old_wek = WekEpoch::new(r.u64()?);
        let new_wek = WekEpoch::new(r.u64()?);
        let domain_count = usize::from(r.u16()?);
        let kind_len = usize::from(r.u16()?);
        let detail_len = usize::from(r.u16()?);
        if domain_count > MAX_ERASE_DOMAINS {
            return Err(corrupt("erase job lists too many domains"));
        }
        let mut domains = Vec::with_capacity(domain_count);
        for _ in 0..domain_count {
            domains.push(DomainId::from_bytes(r.take::<16>()?));
        }
        let holder_kind = text(r.take_slice(kind_len)?)?;
        let holder_detail = text(r.take_slice(detail_len)?)?;
        r.finish()?;
        let job = Self {
            id,
            origin,
            root,
            state,
            requested_at_ns,
            not_before_ns,
            cancelled_at_ns,
            seal_lsn,
            sealed_at_ns,
            keys_deleted_at_ns,
            destroyed_at_ns,
            purged_at_ns,
            old_wek,
            new_wek,
            residual_table,
            domains,
            holder_kind,
            holder_detail,
        };
        match job.violation() {
            Some(rule) => Err(corrupt(rule)),
            None => Ok(job),
        }
    }

    fn require(&self, state: EraseState, message: &'static str) -> Result<()> {
        if self.state == state {
            Ok(())
        } else {
            Err(invalid(message))
        }
    }

    fn checked(self) -> Result<Self> {
        match self.violation() {
            Some(rule) => Err(invalid(rule)),
            None => Ok(self),
        }
    }

    /// The rule this job breaks, if any.
    fn violation(&self) -> Option<&'static str> {
        if self.id == Lsn::ZERO || self.root == DomainId::ZERO || self.residual_table == 0 {
            return Some("erase job lacks its id, root domain or residual table version");
        }
        if self.requested_at_ns == 0 || self.not_before_ns < self.requested_at_ns {
            return Some("erase job has an invalid request time");
        }
        if (self.cancelled_at_ns != 0) != (self.state == EraseState::Cancelled) {
            return Some("erase job cancellation time disagrees with its state");
        }

        let sealed = self.state >= EraseState::Sealed;
        if (self.sealed_at_ns != 0) != sealed || (self.seal_lsn != Lsn::ZERO) != sealed {
            return Some("erase job seal fields disagree with its state");
        }
        let order_ok = match self.origin {
            EraseOrigin::Request => !sealed || self.seal_lsn > self.id,
            EraseOrigin::KeyStore => sealed && self.seal_lsn == self.id,
        };
        if !order_ok || (sealed && self.sealed_at_ns < self.not_before_ns) {
            return Some("erase job seal disagrees with its request");
        }
        if self.domains.len() > MAX_ERASE_DOMAINS
            || self.domains.is_empty() == sealed
            || !self.domains.is_sorted_by(|a, b| a < b)
            || self.domains.first() == Some(&DomainId::ZERO)
            || (sealed && self.domains.binary_search(&self.root).is_err())
        {
            return Some("erase job domain list is invalid for its state");
        }

        let deleted = self.state >= EraseState::KeysDeleted;
        if (self.keys_deleted_at_ns != 0) != deleted
            || (deleted && self.keys_deleted_at_ns < self.sealed_at_ns)
        {
            return Some("erase job key deletion time disagrees with its state");
        }
        if self.purged_at_ns != 0 && (!deleted || self.purged_at_ns < self.keys_deleted_at_ns) {
            return Some("erase job was purged before its keys were deleted");
        }

        let rolled = self.new_wek != NO_WEK;
        if rolled && (!deleted || self.old_wek == NO_WEK || self.new_wek <= self.old_wek) {
            return Some("erase job wrapping epochs are invalid");
        }
        if rolled && self.holder_kind.is_empty() {
            return Some("erase job does not name the key holder of its roll");
        }
        if !rolled
            && (self.old_wek != NO_WEK
                || !self.holder_kind.is_empty()
                || !self.holder_detail.is_empty())
        {
            return Some("erase job has roll results without a roll");
        }
        if self.holder_kind.len() > MAX_HOLDER_KIND_LEN
            || self.holder_detail.len() > MAX_HOLDER_DETAIL_LEN
        {
            return Some("erase job key holder text is too long");
        }

        let destroyed = self.state == EraseState::Destroyed;
        if (self.destroyed_at_ns != 0) != destroyed
            || (destroyed && (!rolled || self.destroyed_at_ns < self.keys_deleted_at_ns))
        {
            return Some("erase job destruction fields disagree with its state");
        }
        None
    }
}

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, message)
}

fn check_version(found: u8, expected: u8) -> Result<()> {
    if found == expected {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::UnsupportedFormat,
        format!("erase ledger record version {found} is not supported (expected {expected})"),
    ))
}

fn len_u16(len: usize) -> Result<[u8; 2]> {
    u16::try_from(len)
        .map(u16::to_be_bytes)
        .map_err(|_| invalid("erase job field is too long"))
}

fn text(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| corrupt("erase job text is not UTF-8"))
}

/// The longest prefix of `s` that has at most `max` bytes and ends on a character boundary.
fn shorten(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: DomainId = DomainId::from_bytes([0x20; 16]);
    const NESTED: DomainId = DomainId::from_bytes([0x10; 16]);
    const W1: WekEpoch = WekEpoch::new(1);
    const W2: WekEpoch = WekEpoch::new(2);

    fn requested() -> EraseJob {
        EraseJob::request(Lsn::new(50), ROOT, 1_000, 100).unwrap()
    }

    fn sealed() -> EraseJob {
        requested()
            .seal(Lsn::new(60), 1_100, vec![ROOT, NESTED])
            .unwrap()
    }

    fn recovered() -> EraseJob {
        EraseJob::recovered(Lsn::new(70), ROOT, 900, 5_000, vec![ROOT, NESTED]).unwrap()
    }

    fn deleted() -> EraseJob {
        sealed().keys_deleted(1_200).unwrap()
    }

    fn kind<T: std::fmt::Debug>(r: Result<T>) -> ErrorKind {
        r.unwrap_err().kind()
    }

    #[test]
    fn keys_round_trip_and_reject_each_other() {
        let job = erase_job_key(Lsn::new(0x0102));
        assert_eq!(job, [b'L', 1, 0, 0, 0, 0, 0, 0, 1, 2]);
        assert_eq!(parse_erase_job_key(&job).unwrap(), Lsn::new(0x0102));
        let root = domain_root_key(ROOT);
        assert_eq!(root.len(), 18);
        assert_eq!(parse_domain_root_key(&root).unwrap(), ROOT);

        assert_eq!(kind(parse_erase_job_key(&root)), ErrorKind::Corrupt);
        assert_eq!(kind(parse_domain_root_key(&job)), ErrorKind::Corrupt);
        assert_eq!(
            kind(parse_erase_job_key(&erase_job_key(Lsn::ZERO))),
            ErrorKind::Corrupt
        );
        assert_eq!(
            kind(parse_domain_root_key(&domain_root_key(DomainId::ZERO))),
            ErrorKind::Corrupt
        );
        let (start, end) = erase_job_range();
        assert!(matches!(start, Bound::Included(s) if s <= job));
        assert!(matches!(end, Bound::Excluded(e) if job < e && e <= root));
    }

    #[test]
    fn domain_root_golden() {
        let rec = DomainRoot {
            inode: InodeId::new(0x0a0b).unwrap(),
        };
        let enc = rec.encode();
        assert_eq!(enc, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0x0b]);
        assert_eq!(DomainRoot::decode(&enc).unwrap(), rec);
        assert_eq!(kind(DomainRoot::decode(&enc[..11])), ErrorKind::Corrupt);
        assert_eq!(
            kind(DomainRoot::decode(&[0; 12])),
            ErrorKind::UnsupportedFormat
        );
        let mut reserved = enc.clone();
        reserved[3] = 1;
        assert_eq!(kind(DomainRoot::decode(&reserved)), ErrorKind::Corrupt);
        let mut zero = enc;
        zero[10..].fill(0);
        assert_eq!(kind(DomainRoot::decode(&zero)), ErrorKind::Corrupt);
    }

    #[test]
    fn job_golden_header() {
        let enc = sealed().encode().unwrap();
        // 28 bytes of identity, ten u64 fields, three u16 lengths, two domains.
        assert_eq!(enc.len(), 28 + 80 + 6 + 32);
        assert_eq!(enc[..4], [1, 3, 1, 1]);
        assert_eq!(enc[4..12], 50u64.to_be_bytes());
        assert_eq!(enc[12..28], [0x20; 16]);
        assert_eq!(enc[28..36], 1_000u64.to_be_bytes());
        assert_eq!(enc[36..44], 1_100u64.to_be_bytes());
        assert_eq!(enc[44..52], [0; 8]);
        assert_eq!(enc[52..60], 60u64.to_be_bytes());
        assert_eq!(enc[60..68], 1_100u64.to_be_bytes());
        assert_eq!(enc[68..108], [0; 40]);
        assert_eq!(enc[108..114], [0, 2, 0, 0, 0, 0]);
        // Nested domains are listed too, in ascending order.
        assert_eq!(enc[114..130], [0x10; 16]);
        assert_eq!(enc[130..146], [0x20; 16]);
    }

    #[test]
    fn every_state_round_trips_and_every_truncation_is_refused() {
        let confirmed = deleted().rolled(1_300, W1, W2, true, "k", "gone").unwrap();
        for job in [
            requested(),
            requested().cancel(1_050).unwrap(),
            recovered(),
            sealed(),
            deleted(),
            deleted().purged(1_250).unwrap(),
            deleted().rolled(1_300, W1, W2, false, "k", "?").unwrap(),
            confirmed.clone(),
            confirmed.purged(1_400).unwrap(),
        ] {
            let enc = job.encode().unwrap();
            assert_eq!(EraseJob::decode(&enc).unwrap(), job);
            for cut in 0..enc.len() {
                assert!(EraseJob::decode(&enc[..cut]).is_err(), "cut at {cut}");
            }
            let mut longer = enc;
            longer.push(0);
            assert_eq!(kind(EraseJob::decode(&longer)), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn a_receipt_cannot_be_edited_into_a_stronger_claim() {
        // Only the state byte is raised; the fields that prove the state are missing.
        for (job, claimed) in [
            (sealed(), 4),
            (sealed(), 5),
            (deleted(), 5),
            (requested(), 3),
        ] {
            let mut enc = job.encode().unwrap();
            enc[1] = claimed;
            assert_eq!(kind(EraseJob::decode(&enc)), ErrorKind::Corrupt);
        }
        let mut unconfirmed = deleted().rolled(1_300, W1, W2, false, "k", "?").unwrap();
        unconfirmed.state = EraseState::Destroyed;
        assert_eq!(kind(unconfirmed.encode()), ErrorKind::InvalidArgument);
    }

    #[test]
    fn a_recovered_job_is_marked_and_continues_from_the_seal() {
        let job = recovered();
        assert_eq!(job.origin, EraseOrigin::KeyStore);
        assert_eq!((job.id, job.seal_lsn), (Lsn::new(70), Lsn::new(70)));
        assert_eq!((job.requested_at_ns, job.sealed_at_ns), (900, 5_000));
        // The containing domain, although the nested one has the lower id.
        assert_eq!((job.root, job.domains[0]), (ROOT, NESTED));
        assert_eq!(job.next_action(0, 0, true), EraseAction::DeleteKeys);
        assert_eq!(kind(job.cancel(5_001)), ErrorKind::InvalidArgument);
        for domains in [vec![], vec![NESTED]] {
            assert_eq!(
                kind(EraseJob::recovered(Lsn::new(70), ROOT, 900, 5_000, domains)),
                ErrorKind::InvalidArgument
            );
        }

        // It cannot pass for a requested erase, nor the other way round.
        let mut enc = job.encode().unwrap();
        enc[2] = 1;
        assert_eq!(kind(EraseJob::decode(&enc)), ErrorKind::Corrupt);
        for origin in [0, 2, 3] {
            let mut enc = sealed().encode().unwrap();
            enc[2] = origin;
            assert_eq!(kind(EraseJob::decode(&enc)), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn a_roll_names_its_key_holder() {
        assert_eq!(
            kind(deleted().rolled(1_300, W1, W2, true, "", "gone")),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn cancel_works_only_before_the_seal() {
        assert_eq!(
            requested().cancel(1_050).unwrap().state,
            EraseState::Cancelled
        );
        assert_eq!(kind(sealed().cancel(1_150)), ErrorKind::InvalidArgument);
        assert_eq!(kind(deleted().cancel(1_250)), ErrorKind::InvalidArgument);
        let cancelled = requested().cancel(1_050).unwrap();
        assert_eq!(
            kind(cancelled.seal(Lsn::new(60), 2_000, vec![ROOT])),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            cancelled.next_action(u64::MAX, 0, true),
            EraseAction::Finished
        );
    }

    #[test]
    fn seal_checks_delay_and_domain_list() {
        let job = requested();
        let at = Lsn::new(60);
        for (now, domains) in [
            (1_099, vec![ROOT]),
            (1_100, vec![]),
            (1_100, vec![NESTED]),
            (1_100, vec![ROOT, ROOT]),
            (1_100, vec![ROOT, DomainId::ZERO]),
        ] {
            assert_eq!(kind(job.seal(at, now, domains)), ErrorKind::InvalidArgument);
        }
        // The seal record comes after the request record.
        assert_eq!(
            kind(job.seal(Lsn::new(50), 1_100, vec![ROOT])),
            ErrorKind::InvalidArgument
        );
        let too_many: Vec<DomainId> = (0..=MAX_ERASE_DOMAINS as u128)
            .map(|i| DomainId::from_bytes((i + 1).to_be_bytes()))
            .collect();
        assert_eq!(
            kind(job.seal(at, 1_100, too_many)),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn steps_cannot_be_skipped() {
        assert_eq!(
            kind(requested().keys_deleted(2_000)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(sealed().rolled(2_000, W1, W2, true, "k", "d")),
            ErrorKind::InvalidArgument
        );
        assert_eq!(kind(sealed().purged(2_000)), ErrorKind::InvalidArgument);
        assert_eq!(
            kind(deleted().keys_deleted(2_000)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(deleted().rolled(2_000, W2, W2, true, "k", "d")),
            ErrorKind::InvalidArgument
        );
        let purged = deleted().purged(1_250).unwrap();
        assert_eq!(kind(purged.purged(1_260)), ErrorKind::InvalidArgument);
    }

    #[test]
    fn a_job_follows_another_by_exactly_one_step() {
        let rolled = |sure| {
            deleted()
                .rolled(1_300, W1, W2, sure, "transit", "ok")
                .unwrap()
        };
        let chains = [
            vec![requested(), requested().cancel(1_050).unwrap()],
            vec![requested(), sealed(), deleted(), rolled(true)],
            vec![rolled(true), rolled(true).purged(1_400).unwrap()],
            vec![
                deleted(),
                rolled(false),
                rolled(false).purged(1_400).unwrap(),
                rolled(false)
                    .purged(1_400)
                    .unwrap()
                    .confirm_destroyed(1_500, "late")
                    .unwrap(),
            ],
            vec![recovered(), recovered().keys_deleted(6_000).unwrap()],
        ];
        for chain in &chains {
            for (i, prev) in chain.iter().enumerate() {
                for (j, next) in chain.iter().enumerate() {
                    assert_eq!(next.is_step_after(prev), j == i + 1, "{prev:?} -> {next:?}");
                }
            }
        }
        // A step may change only its own fields.
        let mut other_request = deleted();
        other_request.requested_at_ns += 1;
        let mut other_list = deleted();
        other_list.domains = vec![ROOT];
        for edited in [other_request, other_list, recovered()] {
            assert!(!edited.is_step_after(&sealed()), "{edited:?}");
        }
    }

    #[test]
    fn the_domain_table_follows_the_job() {
        let rolled = |sure| {
            deleted()
                .rolled(1_300, W1, W2, sure, "transit", "ok")
                .unwrap()
        };
        let both = [NESTED, ROOT];
        let table: [(EraseJob, DomainState, &[DomainId]); 8] = [
            (requested(), DomainState::Requested, &[ROOT]),
            (
                requested().cancel(1_050).unwrap(),
                DomainState::Active,
                &[ROOT],
            ),
            (sealed(), DomainState::Sealed, &both),
            (deleted(), DomainState::KeysDeleted, &both),
            (rolled(false), DomainState::KeysDeleted, &both),
            (
                rolled(false).purged(1_400).unwrap(),
                DomainState::KeysDeleted,
                &both,
            ),
            (rolled(true), DomainState::Destroyed, &both),
            (
                rolled(true).purged(1_400).unwrap(),
                DomainState::Purged,
                &both,
            ),
        ];
        for (job, state, domains) in table {
            assert_eq!(job.domain_state(), state, "{job:?}");
            assert_eq!(job.covered_domains(), domains, "{job:?}");
        }
    }

    #[test]
    fn actions_with_a_confirming_holder() {
        let job = requested();
        assert_eq!(
            job.next_action(1_099, 0, true),
            EraseAction::WaitUntil(1_100)
        );
        assert_eq!(job.next_action(1_100, 0, true), EraseAction::Seal);
        assert_eq!(sealed().next_action(0, 0, true), EraseAction::DeleteKeys);

        let job = deleted();
        assert_eq!(job.next_action(1_200, 0, true), EraseAction::RollKeys);
        // Inside the batching window the purge can already run.
        assert_eq!(job.next_action(1_249, 50, true), EraseAction::Purge);
        assert_eq!(job.next_action(1_250, 50, true), EraseAction::RollKeys);
        let purged = job.purged(1_210).unwrap();
        assert_eq!(
            purged.next_action(1_249, 50, true),
            EraseAction::WaitUntil(1_250)
        );
        // A configured window above the limit is cut to the limit.
        assert_eq!(
            purged.next_action(1_250, u64::MAX, true),
            EraseAction::WaitUntil(1_200 + MAX_ROLL_WINDOW_NS)
        );

        let waiting = purged.rolled(1_300, W1, W2, false, "k", "timeout").unwrap();
        assert_eq!(
            waiting.next_action(1_300, 0, true),
            EraseAction::ConfirmDestroy
        );
        let done = waiting.confirm_destroyed(1_400, "gone").unwrap();
        // Other erases may have rolled further; the receipt keeps its own epochs.
        assert_eq!((done.old_wek, done.new_wek), (W1, W2));
        assert_eq!(done.state, EraseState::Destroyed);
        assert_eq!(done.destroyed_at_ns, 1_400);
        assert_eq!(done.next_action(1_400, 0, true), EraseAction::Finished);
        // One roll per job, and a confirmation only after it and only once.
        for refused in [
            waiting.rolled(1_400, W2, WekEpoch::new(3), true, "k", "gone"),
            deleted().confirm_destroyed(1_400, "gone"),
            done.confirm_destroyed(1_500, "gone"),
        ] {
            assert_eq!(kind(refused), ErrorKind::InvalidArgument);
        }
    }

    #[test]
    fn a_holder_that_cannot_confirm_caps_the_receipt() {
        let rolled = deleted()
            .rolled(1_300, W1, W2, false, "local-sealed-file", "unconfirmed")
            .unwrap();
        assert_eq!(rolled.next_action(1_300, 0, false), EraseAction::Purge);
        let end = rolled.purged(1_400).unwrap();
        assert_eq!(end.next_action(u64::MAX, 0, false), EraseAction::Finished);
        assert_eq!(end.state, EraseState::KeysDeleted);
        assert_eq!(end.destroyed_at_ns, 0);
    }

    #[test]
    fn a_clock_that_jumps_back_keeps_the_times_in_order() {
        let job = sealed()
            .keys_deleted(5)
            .unwrap()
            .rolled(5, W1, W2, true, "k", "gone")
            .unwrap()
            .purged(5)
            .unwrap();
        assert_eq!(job.keys_deleted_at_ns, 1_100);
        assert_eq!(job.destroyed_at_ns, 1_100);
        assert_eq!(job.purged_at_ns, 1_100);
    }

    #[test]
    fn long_holder_texts_are_cut_on_a_character_boundary() {
        let job = deleted()
            .rolled(1_300, W1, W2, true, &"è".repeat(40), &"x".repeat(2_000))
            .unwrap();
        assert_eq!(job.holder_kind.len(), 64);
        assert_eq!(job.holder_detail.len(), MAX_HOLDER_DETAIL_LEN);
        assert_eq!(shorten("aè", 2), "a");
        assert_eq!(EraseJob::decode(&job.encode().unwrap()).unwrap(), job);
    }
}
