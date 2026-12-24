// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Resumable scrub steps for local packs and remote objects (WP-2.5b §6).
//!
//! A step reads up to its budget and returns a [`ScrubCursor`] for the next one. The caller sets the
//! pace, and may store the cursor and go on after a restart. No lock is held during I/O. A step
//! only reports; it never repairs.
//!
//! Every mismatch is read a second time. The same bytes twice mean damage; different bytes mean that
//! something between the medium and here is unreliable, and nothing should be written on that
//! evidence.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use nerofs_core::id::{ChunkAddress, DatasetId};
use nerofs_core::{Error, ErrorKind, Result};

use super::pack::{
    PACK_ENTRY_LEN, PACK_FOOTER_LEN, PACK_HEADER_LEN, parse_pack_footer, parse_pack_header,
    parse_pack_index,
};
use super::remote_object::{
    REMOTE_FOOTER_LEN, parse_remote_object_key, remote_dataset_prefix, remote_object_key,
    verify_remote_object_bytes,
};
use super::remote_repair::{check_object, is_remote_damage};
use super::remote_tier::{DrainedPack, RemoteBridge};
use super::repair::same_reading;
use super::salvage::{matches_address, verified_span};
use super::tier::{ChunkSpan, LocalTier, PackBackend, ReadPath, SealedPack, StoredPack};

/// Default byte budget of one step (4 MiB).
pub const DEFAULT_SCRUB_STEP_BYTES: u64 = 4 << 20;
/// Default number of remote objects checked in one step.
pub const DEFAULT_SCRUB_STEP_OBJECTS: usize = 64;
/// Listing pages read by one shallow step. Beyond that, `HEAD` alone decides.
const MAX_LIST_PAGES: usize = 64;

/// How much one step may read. A single item is never split, so a step can exceed `max_bytes` by
/// one envelope, or by one whole object in a deep remote step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubBudget {
    /// Bytes to read.
    pub max_bytes: u64,
    /// Remote objects to check. Local steps ignore it.
    pub max_objects: usize,
}

impl Default for ScrubBudget {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_SCRUB_STEP_BYTES,
            max_objects: DEFAULT_SCRUB_STEP_OBJECTS,
        }
    }
}

/// Position of a pass. Packs created after the pass started are left to the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubCursor {
    /// Next pack id to check.
    pub next_pack_id: u64,
    /// Next item inside that pack: 0 is the framing, `n` the `n`-th envelope by offset. Always 0 in
    /// remote passes.
    pub next_item: u64,
    /// Last pack id of the pass.
    pub last_pack_id: u64,
}

impl ScrubCursor {
    const fn start(last_pack_id: u64) -> Self {
        Self {
            next_pack_id: 0,
            next_item: 0,
            last_pack_id,
        }
    }

    /// The position after pack `pack_id`, or `None` if that was the last one.
    fn after(self, pack_id: u64) -> Option<Self> {
        let next_pack_id = pack_id.checked_add(1)?;
        (next_pack_id <= self.last_pack_id).then_some(Self {
            next_pack_id,
            next_item: 0,
            ..self
        })
    }
}

/// Where a finding was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScrubTier {
    /// Local `NFPK` packs.
    Local,
    /// Remote `NFRO` objects.
    Remote,
}

/// What a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScrubItem {
    /// The pack or object as a whole: header, index, footer, size, identity, or its absence.
    Pack,
    /// One envelope.
    Chunk(ChunkAddress),
}

/// How sure a finding is. An item without a finding was checked and is clean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubVerdict {
    /// Two reads failed in the same way.
    Damaged,
    /// Two reads differed. Do not repair on this evidence.
    Unstable,
    /// The item could not be judged, for example because access was denied.
    Inconclusive,
}

/// One item that is not known to be clean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubFinding {
    /// Tier.
    pub tier: ScrubTier,
    /// Pack id.
    pub pack_id: u64,
    /// Affected part.
    pub item: ScrubItem,
    /// Verdict.
    pub verdict: ScrubVerdict,
    /// Kind of the first error.
    pub cause: ErrorKind,
}

/// Result of one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubStep {
    /// Where to go on, or `None` if the pass is complete.
    pub cursor: Option<ScrubCursor>,
    /// Findings of this step.
    pub findings: Vec<ScrubFinding>,
    /// Bytes read, second reads included.
    pub bytes_read: u64,
    /// The remote tier is offline. The cursor did not move past the interrupted item, and the
    /// outage itself is not a finding.
    pub paused: bool,
    /// Whether every local read bypassed the page cache as far as the backend can tell. If not, the
    /// medium itself was not checked.
    pub cache_bypassed: bool,
    /// The disk of the local packs answers no read any more, so the errors say nothing about single packs.
    /// The cursor stands at the first item that was not answered, and there is no finding from there on.
    pub disk_silent: bool,
    /// Items that were read and are intact.
    pub intact: u64,
}

impl ScrubStep {
    const fn new(cursor: ScrubCursor) -> Self {
        Self {
            cursor: Some(cursor),
            findings: Vec::new(),
            bytes_read: 0,
            paused: false,
            cache_bypassed: true,
            disk_silent: false,
            intact: 0,
        }
    }
}

/// A failed check after its second read.
struct Failure {
    verdict: ScrubVerdict,
    cause: ErrorKind,
    /// Bytes of the second read, if it returned any.
    image: Option<Vec<u8>>,
    /// One of the reads returned bytes. An error is no sign that the disk works: a wrong length or a
    /// missing file is known without it.
    answered: bool,
}

/// Reads and checks an item, twice if the first time fails. `Ok(None)` means clean.
///
/// # Errors
///
/// `Unavailable`, which is never evidence of damage.
fn confirm(
    read: impl Fn() -> Result<Vec<u8>>,
    check: impl Fn(&[u8]) -> Result<()>,
    is_damage: fn(ErrorKind) -> bool,
) -> Result<Option<Failure>> {
    let judge = |res: &Result<Vec<u8>>| match res {
        Ok(bytes) => check(bytes).err().map(|e| e.kind()),
        Err(e) => Some(e.kind()),
    };
    let offline = || Error::new(ErrorKind::Unavailable, "remote tier offline; scrub paused");
    let first = read();
    let Some(cause) = judge(&first) else {
        return Ok(None);
    };
    if cause == ErrorKind::Unavailable {
        return Err(offline());
    }
    let evidence = first.is_ok() || is_damage(cause);
    let second = read();
    let again = judge(&second);
    if again == Some(ErrorKind::Unavailable) {
        return Err(offline());
    }
    let verdict = match (same_reading(&first, &second), evidence) {
        (true, true) => ScrubVerdict::Damaged,
        (true, false) => ScrubVerdict::Inconclusive,
        // The first attempt was a passing failure that says nothing about the item.
        (false, false) if again.is_none() => return Ok(None),
        (false, false) => ScrubVerdict::Inconclusive,
        (false, true) => ScrubVerdict::Unstable,
    };
    Ok(Some(Failure {
        verdict,
        cause,
        answered: first.is_ok() || second.is_ok(),
        image: second.ok(),
    }))
}

/// Local reads have no network in between: an `Io` error means that this copy is bad (§3 rule 4).
const fn is_local_damage(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Corrupt | ErrorKind::Io | ErrorKind::NotFound | ErrorKind::UnsupportedFormat
    )
}

fn corrupt(msg: &'static str) -> Error {
    Error::new(ErrorKind::Corrupt, msg)
}

/// Length of the index and footer of a pack with `entries` chunks.
fn tail_len(entries: usize) -> Option<usize> {
    entries
        .checked_mul(PACK_ENTRY_LEN)?
        .checked_add(4 + PACK_FOOTER_LEN)
}

/// Checks `header || index || footer` against what the tier has indexed. The index in memory comes
/// from this pack, so any difference means that the file changed.
fn check_framing(dataset_id: DatasetId, pack: &SealedPack, framing: &[u8]) -> Result<()> {
    let (header, tail) = framing
        .split_at_checked(PACK_HEADER_LEN)
        .ok_or_else(|| corrupt("pack framing truncated"))?;
    let hdr = parse_pack_header(header)?;
    if hdr.dataset_id != dataset_id || hdr.pack_id != pack.pack_id {
        return Err(corrupt("pack header belongs to another pack"));
    }
    let footer = parse_pack_footer(tail)?;
    if footer.pack_id != pack.pack_id {
        return Err(corrupt("pack footer belongs to another pack"));
    }
    let (index, footer_bytes) = tail
        .len()
        .checked_sub(PACK_FOOTER_LEN)
        .and_then(|at| tail.split_at_checked(at))
        .ok_or_else(|| corrupt("pack framing truncated"))?;
    let prefix = footer_bytes
        .get(..32)
        .ok_or_else(|| corrupt("pack framing truncated"))?;
    let idx = parse_pack_index(index, prefix, &footer, pack.byte_len)?;
    let same = idx.len() == pack.spans.len()
        && pack.spans.iter().all(|&(address, offset, length)| {
            idx.get(&address)
                .is_some_and(|s| s.offset == offset && s.length == length)
        });
    if !same {
        return Err(corrupt("pack index changed since it was opened"));
    }
    Ok(())
}

/// Uncached reads of one step, with what they cost.
struct LocalReads<'a, B> {
    backend: &'a B,
    bytes: Cell<u64>,
    bypassed: Cell<bool>,
    intact: Cell<u64>,
    /// The first item with an I/O error after the last intact one, and the number of findings before it.
    unanswered: Cell<Option<(u64, u64, usize)>>,
}

impl<B: PackBackend> LocalReads<'_, B> {
    fn range(&self, pack_id: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.bytes.set(self.bytes.get().saturating_add(len as u64));
        let (bytes, path) = self
            .backend
            .read_pack_range_uncached(pack_id, offset, len)?;
        if path != ReadPath::CacheDropped {
            self.bypassed.set(false);
        }
        Ok(bytes)
    }

    fn framing(&self, pack: &SealedPack) -> Result<Vec<u8>> {
        if self.backend.pack_len(pack.pack_id)? != pack.byte_len {
            return Err(corrupt("pack length changed"));
        }
        let tail = tail_len(pack.spans.len()).ok_or_else(|| corrupt("pack index too long"))?;
        let at = pack
            .byte_len
            .checked_sub(tail as u64)
            .ok_or_else(|| corrupt("pack shorter than its index"))?;
        let mut out = self.range(pack.pack_id, 0, PACK_HEADER_LEN)?;
        out.extend(self.range(pack.pack_id, at, tail)?);
        Ok(out)
    }

    fn envelope(&self, pack_id: u64, (_, offset, length): ChunkSpan) -> Result<Vec<u8>> {
        let len = usize::try_from(length).map_err(|_| corrupt("chunk length overflows usize"))?;
        self.range(pack_id, offset, len)
    }
}

impl<B: PackBackend> LocalTier<B> {
    /// Starts a pass over the packs stored now, including those in quarantine.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn begin_scrub(&self) -> Result<ScrubCursor> {
        Ok(ScrubCursor::start(self.last_pack_id()?))
    }

    /// Checks the framing and the BLAKE3 of every envelope of the packs from `cursor` on, until the
    /// budget is used up.
    ///
    /// A pack in quarantine is reported in each pass until it is removed. If a pack is missing,
    /// only the pack is reported, not each of its chunks.
    ///
    /// # Errors
    ///
    /// Lock poison errors. A read that fails is a finding.
    pub fn scrub_step(&self, cursor: ScrubCursor, budget: ScrubBudget) -> Result<ScrubStep> {
        let mut step = ScrubStep::new(cursor);
        let reads = LocalReads {
            backend: self.backend(),
            bytes: Cell::new(0),
            bypassed: Cell::new(true),
            intact: Cell::new(0),
            unanswered: Cell::new(None),
        };
        while let Some(at) = step.cursor {
            let Some(stored) = self.stored_pack(at.next_pack_id, at.last_pack_id)? else {
                step.cursor = None;
                break;
            };
            let pack = match stored {
                StoredPack::Sealed(pack) => pack,
                StoredPack::Quarantined(q) => {
                    step.findings.push(ScrubFinding {
                        tier: ScrubTier::Local,
                        pack_id: q.pack_id,
                        item: ScrubItem::Pack,
                        verdict: ScrubVerdict::Damaged,
                        cause: q.reason,
                    });
                    step.cursor = at.after(q.pack_id);
                    continue;
                }
            };
            let first_item = if pack.pack_id == at.next_pack_id {
                at.next_item
            } else {
                0
            };
            match self.scrub_pack(&pack, first_item, budget, &reads, &mut step.findings)? {
                Some(next_item) => {
                    step.cursor = Some(ScrubCursor {
                        next_pack_id: pack.pack_id,
                        next_item,
                        ..at
                    });
                    break;
                }
                None => step.cursor = at.after(pack.pack_id),
            }
        }
        step.bytes_read = reads.bytes.get();
        step.cache_bypassed = reads.bypassed.get();
        step.intact = reads.intact.get();
        // The disk may also have died after it answered some reads of this step.
        if let Some((next_pack_id, next_item, before)) = reads.unanswered.get()
            && !self.disk_answers(next_pack_id)?
        {
            step.cursor = Some(ScrubCursor {
                next_pack_id,
                next_item,
                ..cursor
            });
            step.findings.truncate(before);
            step.disk_silent = true;
        }
        Ok(step)
    }

    /// Whether the disk returns the beginning, the end or a chunk of any of a few packs, `near` among them.
    fn disk_answers(&self, near: u64) -> Result<bool> {
        let last = self.last_pack_id()?;
        for from in [near, 0, last / 2, last] {
            let Some(StoredPack::Sealed(pack)) = self.stored_pack(from, last)? else {
                continue;
            };
            let end = pack.byte_len.saturating_sub(PACK_FOOTER_LEN as u64);
            let mut places = vec![(0, PACK_HEADER_LEN), (end, PACK_FOOTER_LEN)];
            // More than one, because a chunk may be what is damaged.
            let (first, middle) = (pack.spans.first(), pack.spans.get(pack.spans.len() / 2));
            for (_, offset, length) in first.into_iter().chain(middle).chain(pack.spans.last()) {
                places.push((*offset, (*length as usize).min(PACK_HEADER_LEN)));
            }
            for (offset, len) in places {
                let read = self
                    .backend()
                    .read_pack_range_uncached(pack.pack_id, offset, len);
                if read.is_ok() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Checks the items of one pack from `first_item` on. Returns the next item if the budget ran
    /// out.
    fn scrub_pack(
        &self,
        pack: &SealedPack,
        first_item: u64,
        budget: ScrubBudget,
        reads: &LocalReads<'_, B>,
        findings: &mut Vec<ScrubFinding>,
    ) -> Result<Option<u64>> {
        let dataset_id = self.dataset_id();
        let items = (pack.spans.len() as u64).saturating_add(1);
        for item in first_item..items {
            let span = item
                .checked_sub(1)
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| pack.spans.get(i).copied());
            let cost = match span {
                Some((_, _, length)) => u64::from(length),
                None => tail_len(pack.spans.len()).map_or(0, |n| (n + PACK_HEADER_LEN) as u64),
            };
            let used = reads.bytes.get();
            if used > 0 && used.saturating_add(cost) > budget.max_bytes {
                return Ok(Some(item));
            }
            let failure = match span {
                Some(span) => confirm(
                    || reads.envelope(pack.pack_id, span),
                    |env| {
                        if matches_address(env, span.0) {
                            Ok(())
                        } else {
                            Err(corrupt("envelope does not match its address"))
                        }
                    },
                    is_local_damage,
                )?,
                None => confirm(
                    || reads.framing(pack),
                    |framing| check_framing(dataset_id, pack, framing),
                    is_local_damage,
                )?,
            };
            let Some(failure) = failure else {
                reads.intact.set(reads.intact.get().saturating_add(1));
                // The disk has answered after the failure, which is then about one place.
                reads.unanswered.set(None);
                continue;
            };
            if self.sealed_pack(pack.pack_id)?.is_none() {
                // GC or compaction removed the pack while it was being read.
                return Ok(None);
            }
            if failure.answered {
                // Wrong bytes are an answer too.
                reads.unanswered.set(None);
            } else if failure.cause == ErrorKind::Io && reads.unanswered.get().is_none() {
                let place = (pack.pack_id, item, findings.len());
                reads.unanswered.set(Some(place));
            }
            findings.push(ScrubFinding {
                tier: ScrubTier::Local,
                pack_id: pack.pack_id,
                item: span.map_or(ScrubItem::Pack, |s| ScrubItem::Chunk(s.0)),
                verdict: failure.verdict,
                cause: failure.cause,
            });
            if span.is_none() && failure.cause == ErrorKind::NotFound {
                return Ok(None);
            }
        }
        Ok(None)
    }
}

impl RemoteBridge {
    /// Starts a shallow or deep pass over the packs committed in the catalog now.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn begin_remote_scrub(&self) -> Result<ScrubCursor> {
        let last = self.catalog.pack_ids()?.last().copied().unwrap_or(0);
        Ok(ScrubCursor::start(last))
    }

    /// Checks the listing, `HEAD`, ETag, size and footer of the objects from `cursor` on. The
    /// bodies are not read, so this cannot find every kind of damage.
    ///
    /// # Errors
    ///
    /// Lock poison errors. An outage pauses the step instead.
    pub fn scrub_shallow_step(
        &self,
        dataset_id: DatasetId,
        cursor: ScrubCursor,
        budget: ScrubBudget,
    ) -> Result<ScrubStep> {
        let mut step = ScrubStep::new(cursor);
        let batch = self.scrub_batch(cursor, budget.max_objects)?;
        let Some((&first, &last)) = batch.first().zip(batch.last()) else {
            step.cursor = None;
            return Ok(step);
        };
        if !self.health.allow_request() {
            step.paused = true;
            return Ok(step);
        }
        let listed = match self.list_range(dataset_id, first, last) {
            Ok(listed) => listed,
            Err(e) if e.kind() == ErrorKind::Unavailable => {
                step.paused = true;
                return Ok(step);
            }
            // Listing may be forbidden where reading is not; the objects are still checked.
            Err(_) => None,
        };
        for pack_id in batch {
            let Some(meta) = self.catalog.get_pack(pack_id)? else {
                step.cursor = cursor.after(pack_id);
                continue;
            };
            let res = confirm(
                || {
                    self.verify_remote_pack(dataset_id, pack_id)
                        .map(|()| Vec::new())
                },
                |_| Ok(()),
                is_remote_damage,
            );
            let mut found = match res {
                Ok(failure) => failure.map(|f| (f.verdict, f.cause)),
                Err(_) => {
                    step.paused = true;
                    return Ok(step);
                }
            };
            step.bytes_read = step.bytes_read.saturating_add(REMOTE_FOOTER_LEN as u64);
            if found.is_none()
                && let Some(listed) = &listed
                && listed.get(&pack_id).copied() != object_len(&meta)
            {
                // HEAD says that the object is fine, so the listing alone proves nothing.
                found = Some((ScrubVerdict::Inconclusive, ErrorKind::Corrupt));
            }
            if let Some((verdict, cause)) = found
                && self.catalog.get_pack(pack_id)?.as_ref() == Some(&meta)
            {
                step.findings.push(ScrubFinding {
                    tier: ScrubTier::Remote,
                    pack_id,
                    item: ScrubItem::Pack,
                    verdict,
                    cause,
                });
            }
            step.cursor = cursor.after(pack_id);
        }
        Ok(step)
    }

    /// Reads the objects from `cursor` on in full and checks their framing, `pack_hash`, identity
    /// and the BLAKE3 of every envelope. A step reads at least one whole object.
    ///
    /// # Errors
    ///
    /// Lock poison errors. An outage pauses the step instead.
    pub fn scrub_deep_step(
        &self,
        dataset_id: DatasetId,
        cursor: ScrubCursor,
        budget: ScrubBudget,
    ) -> Result<ScrubStep> {
        let mut step = ScrubStep::new(cursor);
        let batch = self.scrub_batch(cursor, budget.max_objects)?;
        if batch.is_empty() {
            step.cursor = None;
            return Ok(step);
        }
        let read_bytes = Cell::new(0u64);
        for pack_id in batch {
            let Some(meta) = self.catalog.get_pack(pack_id)? else {
                step.cursor = cursor.after(pack_id);
                continue;
            };
            let used = read_bytes.get();
            let len = object_len(&meta).unwrap_or(u64::MAX);
            if used > 0 && used.saturating_add(len) > budget.max_bytes {
                break;
            }
            if !self.health.allow_request() {
                step.paused = true;
                break;
            }
            let key = remote_object_key(dataset_id, pack_id);
            let res = confirm(
                || {
                    let bytes = self.observe(self.store.get_object(&key))?;
                    read_bytes.set(read_bytes.get().saturating_add(bytes.len() as u64));
                    Ok(bytes)
                },
                |bytes| check_object(dataset_id, &meta, bytes),
                is_remote_damage,
            );
            match res {
                Ok(None) => self.health.record_success(),
                Ok(Some(failure)) => {
                    if self.catalog.get_pack(pack_id)?.as_ref() == Some(&meta) {
                        deep_findings(dataset_id, &meta, &failure, &mut step.findings);
                    }
                }
                Err(_) => {
                    step.paused = true;
                    break;
                }
            }
            step.cursor = cursor.after(pack_id);
        }
        step.bytes_read = read_bytes.get();
        Ok(step)
    }

    /// Compares each local pack with the catalog record of the same id. They must list the same
    /// chunks at the same offsets. A difference means that one of them was replaced, for example
    /// by an older version while the dataset was closed, which leaves a pack that is valid in
    /// itself. In memory only; no I/O.
    ///
    /// # Errors
    ///
    /// Lock poison errors.
    pub fn check_local_catalog<B: PackBackend>(
        &self,
        local: &LocalTier<B>,
    ) -> Result<Vec<ScrubFinding>> {
        let mut findings = Vec::new();
        for pack_id in local.pack_ids()? {
            let Some(meta) = self.catalog.get_pack(pack_id)? else {
                continue;
            };
            let Some(pack) = local.sealed_pack(pack_id)? else {
                continue;
            };
            let here: BTreeSet<ChunkSpan> = pack.spans.into_iter().collect();
            let there: BTreeSet<ChunkSpan> = meta.chunks.into_iter().collect();
            if here != there {
                findings.push(ScrubFinding {
                    tier: ScrubTier::Local,
                    pack_id,
                    item: ScrubItem::Pack,
                    verdict: ScrubVerdict::Damaged,
                    cause: ErrorKind::Corrupt,
                });
            }
        }
        Ok(findings)
    }

    fn scrub_batch(&self, cursor: ScrubCursor, max_objects: usize) -> Result<Vec<u64>> {
        Ok(self
            .catalog
            .pack_ids()?
            .into_iter()
            .filter(|&id| id >= cursor.next_pack_id && id <= cursor.last_pack_id)
            .take(max_objects.max(1))
            .collect())
    }

    /// Sizes of the listed objects with ids in `first..=last`; keys sort like ids. `None` if the
    /// listing is too long to read in one step.
    fn list_range(
        &self,
        dataset_id: DatasetId,
        first: u64,
        last: u64,
    ) -> Result<Option<BTreeMap<u64, u64>>> {
        const PAGE: usize = 1024;
        let prefix = remote_dataset_prefix(dataset_id);
        let end = remote_object_key(dataset_id, last);
        let mut after = first
            .checked_sub(1)
            .map(|id| remote_object_key(dataset_id, id));
        let mut out = BTreeMap::new();
        for _ in 0..MAX_LIST_PAGES {
            let page = self.observe(self.store.list_objects(&prefix, after.as_deref(), PAGE))?;
            for meta in &page {
                if let Some(id) = parse_remote_object_key(dataset_id, &meta.key) {
                    out.insert(id, meta.size);
                }
            }
            match page.last() {
                Some(m) if m.key < end && after.as_deref() != Some(m.key.as_str()) => {
                    after = Some(m.key.clone());
                }
                _ => return Ok(Some(out)),
            }
        }
        Ok(None)
    }
}

/// Size of the `NFRO` object of a committed pack.
fn object_len(meta: &DrainedPack) -> Option<u64> {
    meta.pack_len.checked_add(REMOTE_FOOTER_LEN as u64)
}

/// Splits the failure of a whole object into the object itself and its damaged chunks.
fn deep_findings(
    dataset_id: DatasetId,
    meta: &DrainedPack,
    failure: &Failure,
    out: &mut Vec<ScrubFinding>,
) {
    let finding = |item| ScrubFinding {
        tier: ScrubTier::Remote,
        pack_id: meta.pack_id,
        item,
        verdict: failure.verdict,
        cause: failure.cause,
    };
    let before = out.len();
    let image = failure.image.as_deref();
    if let Some(bytes) = image
        && failure.verdict == ScrubVerdict::Damaged
    {
        for &(address, offset, length) in &meta.chunks {
            if verified_span(bytes, address, offset, length).is_none() {
                out.push(finding(ScrubItem::Chunk(address)));
            }
        }
    }
    let whole_ok = image.is_some_and(|bytes| {
        verify_remote_object_bytes(
            bytes,
            Some(dataset_id),
            Some(meta.pack_id),
            Some(&meta.pack_hash),
        )
        .is_ok()
    });
    if !whole_ok || out.len() == before {
        out.push(finding(ScrubItem::Pack));
    }
}
