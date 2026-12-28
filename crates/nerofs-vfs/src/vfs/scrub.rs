// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Scrub and repair of a dataset (`plan/phase-2/WP-2.5b.md` §3 to §9).
//!
//! Nothing here runs by itself: the owner of the dataset calls [`Vfs::scrub_due_step`] from a
//! background task, or [`Vfs::scrub_pass`] and [`Vfs::repair_findings`] on request.
//!
//! - A scrub step reads, compares and records. It writes nothing but its own state, with two
//!   exceptions that lose no data: damage in a live journal segment is retired after a checkpoint
//!   (§6.3), and damage in the metadata file stops writes (§4.1).
//! - A damaged item is one that two reads found damaged in the same way. An outage of the remote
//!   tier pauses the pass and is never a finding.
//! - [`Vfs::repair_findings`] is the only thing that repairs. It stops after
//!   [`RepairPolicy::max_repairs`] repairs until [`Vfs::resume_auto_repair`] (rule 7).
//!
//! Lock order (§8): `drain_lock`, `remote_op_lock`, `mutation` and applier, `ObjectData`,
//! `LocalTier`. The scrub state is a leaf below all of them. A scrub step holds no lock while it
//! reads data; the name index is read under the overlay lock, as in every lookup.

mod repair;
mod state;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::id::{ChunkAddress, InodeId, Lsn};
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::{JournalDir, ReadSource};
use nerofs_journal::scrub::InconclusiveReason;
use nerofs_journal::{ScrubOutcome as JournalOutcome, ScrubProgress as JournalProgress};
use nerofs_metadata::engine::{MetaScrubFault, MetadataEngine, ReadTxn};
use nerofs_metadata::manifest::for_each_preserved_manifest;
use nerofs_metadata::schema::NameBinding;
use nerofs_metadata::schema::{
    PREFIX_CASEFOLD, PREFIX_COOKIE, PREFIX_INODE, PREFIX_MANIFEST, PREFIX_REMOTE_PACK,
    casefold_key, encrypted_casefold_key, fold_name_bytes, inode_key, manifest_key,
    parse_casefold_key, parse_cookie_key, parse_inode_key, parse_manifest_key,
    parse_remote_pack_key, remote_pack_key,
};
use nerofs_metadata::scrub_rows::{FindingRow, ScrubKey, StoredCursor};
use nerofs_storage::object::scrub::{ScrubCursor, ScrubFinding, ScrubItem, ScrubVerdict};

pub use nerofs_metadata::scrub_rows::{
    FindingClass, FindingId, FindingItem, FindingState, RepairAction, ScrubTarget,
};
pub use nerofs_storage::object::scrub::ScrubBudget;
pub use repair::{DEFAULT_MAX_REPAIRS, RepairPolicy, RepairReport};
pub(super) use state::{RowRoom, ScrubRuntime};

use super::apply::stored_manifest;
use super::overlay::{
    decode_cookie_entry, get_casefold_entry, get_dirent, get_inode, open_row_name,
};
use super::recovery::{decode_remote_pack_row, needs_manifest};
use super::{FailureCause, Vfs, poisoned};
use crate::data::DataStore;
use crate::data_scrub::{ChunkUse, ScrubData};
use state::{CACHED, DAMAGED, JournalPass, NamePosition, UNDECIDED, UNVERIFIABLE};

/// Default pace of scrub reads from local media (32 MiB/s).
pub const DEFAULT_LOCAL_RATE: u64 = 32 << 20;
/// Default pace of scrub reads from the remote tier (8 MiB/s).
pub const DEFAULT_REMOTE_RATE: u64 = 8 << 20;
/// Most bytes a step asks for. A single remote object can be larger.
const MAX_STEP_BYTES: u64 = 4 << 20;
/// Names checked in one step. Clients wait while they are looked up, on a hard disk for a seek each.
const NAME_ROWS: usize = 16;
/// What a name costs in the pace: the pages of the rows that belong to it.
const NAME_COST: u64 = 8 << 10;
/// How long the full read of the remote tier waits for room for its findings.
const WAIT_FOR_ROOM: Duration = Duration::from_secs(60);
/// 2020-01-01. An earlier time comes from a clock that was not set yet.
const CLOCK_IS_SET: i64 = 1_577_836_800;
/// Most file ranges resolved for one finding.
pub const MAX_AFFECTED: usize = 1024;

/// Pace of scrub reads, shared by all passes of the same kind of medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubRates {
    /// Bytes per second from local media.
    pub local_bytes_per_sec: u64,
    /// Bytes per second from the remote tier.
    pub remote_bytes_per_sec: u64,
}

impl Default for ScrubRates {
    fn default() -> Self {
        Self {
            local_bytes_per_sec: DEFAULT_LOCAL_RATE,
            remote_bytes_per_sec: DEFAULT_REMOTE_RATE,
        }
    }
}

/// How often each target should be checked completely. `None`: only when it is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubSchedule {
    /// Local packs, manifests, journal, metadata and the name index.
    pub local: Option<Duration>,
    /// Remote objects without their bodies.
    pub remote_shallow: Option<Duration>,
    /// Remote objects in full.
    pub remote_deep: Option<Duration>,
}

impl Default for ScrubSchedule {
    fn default() -> Self {
        const DAY: u64 = 24 * 3600;
        Self {
            local: Some(Duration::from_secs(14 * DAY)),
            remote_shallow: Some(Duration::from_secs(DAY)),
            remote_deep: Some(Duration::from_secs(90 * DAY)),
        }
    }
}

impl ScrubSchedule {
    /// Nothing runs unless it is asked for.
    pub const NEVER: Self = Self {
        local: None,
        remote_shallow: None,
        remote_deep: None,
    };

    const fn every(&self, target: ScrubTarget) -> Option<Duration> {
        match target {
            ScrubTarget::RemoteShallow => self.remote_shallow,
            ScrubTarget::RemoteDeep => self.remote_deep,
            ScrubTarget::LocalPacks
            | ScrubTarget::Manifests
            | ScrubTarget::Journal
            | ScrubTarget::Metadata
            | ScrubTarget::NameIndex => self.local,
        }
    }
}

/// Where a target stands against its schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubStatus {
    /// Target.
    pub target: ScrubTarget,
    /// A pass has begun and not ended.
    pub in_progress: bool,
    /// Start of that pass, or of the last one.
    pub started: Option<Timestamp>,
    /// End of the last complete pass.
    pub completed: Option<Timestamp>,
    /// What the running pass has found so far, or how the last one ended; `None` before the first.
    pub outcome: Option<ScrubOutcome>,
    /// A pass should run now.
    pub due: bool,
    /// The schedule is not being met: the last complete pass is older than two intervals, or the
    /// running one takes longer than one. The pace is not raised to catch up (§6.4).
    pub overdue: bool,
    /// Findings of this target that are not repaired. Those that did not fit into the list count as one.
    pub open_findings: u64,
}

/// What the owner has to know about the checks of a dataset, for alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScrubHealth {
    /// Confirmed damage that repair gave up on, or that nobody repaired within a day (at once if repair
    /// is left to the owner).
    pub open_damage: u64,
    /// There was more damage than fits into the list.
    pub findings_lost: bool,
    /// Automatic repair stopped, because too much was damaged at once.
    pub repair_stopped: bool,
    /// End of the oldest among the last complete passes of the local targets; `None` if one had none.
    pub last_complete: Option<Timestamp>,
    /// From this moment on the schedule is not met: a scheduled target had no complete pass for two
    /// intervals, counted from `enabled_since` if it never had one. `None` if nothing is scheduled.
    pub late_at: Option<Timestamp>,
    /// Since when the dataset is checked by itself.
    pub enabled_since: Option<Timestamp>,
    /// When something was last repaired.
    pub last_repaired: Option<Timestamp>,
    /// The disk of the local packs answered no read of the scrub.
    pub disk_silent: bool,
    /// Items that could not be judged: two reads differed, or none was possible. Not confirmed damage.
    pub unclear: u64,
}

/// How long repair may take before damage counts as open.
const REPAIR_TIME: Duration = Duration::from_secs(24 * 3600);

/// Overall result of a pass (rule 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubOutcome {
    /// Everything was checked on its medium and is intact.
    Clean,
    /// Damage was found.
    Damaged,
    /// No damage was found, but not everything could be judged, or some reads may have come from
    /// the page cache.
    Inconclusive,
    /// There is nothing to compare the data with: Native File Mode keeps no checksums, and some
    /// metadata engines cannot check their storage.
    Unverifiable,
}

const fn outcome(flags: u8) -> ScrubOutcome {
    if flags & DAMAGED != 0 {
        ScrubOutcome::Damaged
    } else if flags & UNVERIFIABLE != 0 {
        ScrubOutcome::Unverifiable
    } else if flags & (UNDECIDED | CACHED) != 0 {
        ScrubOutcome::Inconclusive
    } else {
        ScrubOutcome::Clean
    }
}

/// Result of [`Vfs::scrub_step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubProgress {
    /// Target.
    pub target: ScrubTarget,
    /// The pass, once this step has ended it.
    pub complete: Option<ScrubReport>,
    /// The remote tier is offline. The pass goes on where it stopped.
    pub paused: bool,
    /// Nothing was read, because earlier steps used up the rate: call again after this time.
    pub retry_after: Option<Duration>,
    /// Bytes read by this step.
    pub bytes_read: u64,
    /// Findings of this step that were not known before.
    pub new_findings: usize,
}

impl ScrubProgress {
    const fn new(target: ScrubTarget) -> Self {
        Self {
            target,
            complete: None,
            paused: false,
            retry_after: None,
            bytes_read: 0,
            new_findings: 0,
        }
    }
}

/// Result of a pass, or of the part of it that ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubReport {
    /// Target.
    pub target: ScrubTarget,
    /// Verdict. Never `Clean` for a pass that did not end.
    pub outcome: ScrubOutcome,
    /// When the pass began.
    pub started: Timestamp,
    /// When it ended; `None` if it was stopped, or the remote tier went offline.
    pub completed: Option<Timestamp>,
    /// Bytes read since the dataset was opened.
    pub bytes_read: u64,
    /// Findings of this target that are not repaired. Those that did not fit into the list count as one.
    pub open_findings: usize,
    /// Whether every read went past the page cache as far as the system can tell. The cache of the
    /// drive itself is out of reach.
    pub cache_bypassed: bool,
}

/// Waits before the next step of a pass; `false` stops the pass.
pub type ScrubWait = Arc<dyn Fn(Duration) -> bool + Send + Sync>;

/// How [`Vfs::scrub_pass`] runs.
#[derive(Clone)]
pub struct ScrubPolicy {
    /// Size of one step.
    pub step: ScrubBudget,
    /// Called for every wait that the rate limit asks for: the VFS itself never blocks on time. A
    /// server waits for the time to pass and returns `false` on shutdown; the pass can be continued
    /// later.
    pub wait: ScrubWait,
}

impl ScrubPolicy {
    /// Steps of the default size.
    #[must_use]
    pub fn new(wait: ScrubWait) -> Self {
        Self {
            step: ScrubBudget::default(),
            wait,
        }
    }
}

impl fmt::Debug for ScrubPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubPolicy")
            .field("step", &self.step)
            .finish_non_exhaustive()
    }
}

/// A byte range of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AffectedRange {
    /// The newest snapshot that shows this version of the file; `None` for the current one.
    pub snapshot: Option<u64>,
    /// The file.
    pub ino: InodeId,
    /// First byte.
    pub offset: u64,
    /// Length in bytes; `u64::MAX` for the whole file.
    pub len: u64,
}

/// One finding, as an operator sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Target and item.
    pub id: FindingId,
    /// What is wrong.
    pub class: FindingClass,
    /// What became of it.
    pub state: FindingState,
    /// How it was repaired.
    pub action: RepairAction,
    /// Repair attempts.
    pub attempts: u32,
    /// When it was first seen.
    pub first_seen: Timestamp,
    /// When it was last seen, or repaired.
    pub last_seen: Timestamp,
    /// File ranges that refer to the item now, at most [`MAX_AFFECTED`]. For a whole pack these are
    /// the ranges stored in it, which may still be readable.
    pub affected: Vec<AffectedRange>,
    /// There are more ranges.
    pub affected_truncated: bool,
}

/// Counters since the dataset was opened, except where noted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubMetrics {
    /// Bytes read by scrub.
    pub bytes_scanned: u64,
    /// Findings of confirmed damage.
    pub damaged: u64,
    /// Findings where two reads differed.
    pub unstable: u64,
    /// Findings that could not be judged.
    pub inconclusive: u64,
    /// Damaged chunks that no file refers to. They are left to the garbage collection.
    pub dead_chunks: u64,
    /// Findings repaired.
    pub repaired: u64,
    /// Stored findings that repair gave up on (now).
    pub unrepairable: u64,
    /// Passes that ended as [`ScrubOutcome::Unverifiable`].
    pub unverifiable: u64,
    /// Findings that did not fit (stored).
    pub findings_dropped: u64,
    /// Automatic repair waits for [`Vfs::resume_auto_repair`] (stored).
    pub auto_repair_paused: bool,
    /// Last complete pass of each target that can be checked (stored).
    pub last_complete: Vec<(ScrubTarget, Timestamp)>,
}

/// What one step found out, before it is recorded.
struct StepResult {
    /// Where to go on; `None` ends the pass.
    next: Option<StoredCursor>,
    findings: Vec<(FindingItem, FindingClass)>,
    /// New findings recorded already.
    recorded: usize,
    bytes: u64,
    flags: u8,
    paused: bool,
    /// Whether the disk of the local packs answers, if the step has shown it.
    disk_answers: Option<bool>,
}

impl StepResult {
    const fn new() -> Self {
        Self {
            next: None,
            findings: Vec::new(),
            recorded: 0,
            bytes: 0,
            flags: 0,
            paused: false,
            disk_answers: None,
        }
    }

    fn find(&mut self, item: FindingItem, class: FindingClass) {
        self.flags |= match class {
            FindingClass::Damaged | FindingClass::MissingChunk | FindingClass::RolledBack => {
                DAMAGED
            }
            FindingClass::Unstable | FindingClass::Inconclusive => UNDECIDED,
        };
        self.findings.push((item, class));
    }

    fn find_in_tier(&mut self, found: &[ScrubFinding]) {
        for f in found {
            let item = match f.item {
                ScrubItem::Pack => FindingItem::Pack(f.pack_id),
                ScrubItem::Chunk(address) => FindingItem::Chunk(f.pack_id, address),
            };
            let class = match f.verdict {
                ScrubVerdict::Damaged => FindingClass::Damaged,
                ScrubVerdict::Unstable => FindingClass::Unstable,
                ScrubVerdict::Inconclusive => FindingClass::Inconclusive,
            };
            self.find(item, class);
        }
    }
}

const fn to_stored(c: ScrubCursor) -> StoredCursor {
    StoredCursor::Packs {
        next_pack_id: c.next_pack_id,
        next_item: c.next_item,
        last_pack_id: c.last_pack_id,
    }
}

const fn from_stored(c: StoredCursor) -> Option<ScrubCursor> {
    match c {
        StoredCursor::Packs {
            next_pack_id,
            next_item,
            last_pack_id,
        } => Some(ScrubCursor {
            next_pack_id,
            next_item,
            last_pack_id,
        }),
        StoredCursor::Offset(_) | StoredCursor::CatalogRow(_) | StoredCursor::Inode(_) => None,
    }
}

/// The finding about a manifest, from the answer of [`ScrubData::check_manifest`].
fn judge_manifest(missing: Result<Vec<ChunkAddress>>) -> Result<Option<FindingClass>> {
    match missing {
        Ok(missing) if missing.is_empty() => Ok(None),
        Ok(_) => Ok(Some(FindingClass::MissingChunk)),
        Err(e) if e.kind() == ErrorKind::Corrupt => Ok(Some(FindingClass::Damaged)),
        Err(e) if e.kind() == ErrorKind::UnsupportedFormat => Ok(Some(FindingClass::Inconclusive)),
        Err(e) => Err(e),
    }
}

fn unsupported(what: &'static str) -> Error {
    Error::new(ErrorKind::Unsupported, what)
}

/// Whether a check of the casefold index found it wrong.
type IndexOk = bool;

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Checks the next part of `target`, or begins a new pass. The position and the findings are
    /// stored with the next checkpoint, so the pass goes on after a restart; only the journal and
    /// the name index begin again.
    ///
    /// Steps are paced (§6.4): with [`ScrubProgress::retry_after`] set, nothing was read.
    ///
    /// # Errors
    ///
    /// `Unsupported` if the dataset has no such target (no remote tier, no casefold index);
    /// `Unavailable` if the target is being scrubbed already; engine and lock errors. Damage is not
    /// an error.
    pub fn scrub_step(&self, target: ScrubTarget, budget: ScrubBudget) -> Result<ScrubProgress> {
        self.check_target(target)?;
        let runtime = &self.inner.scrub;
        let _running = runtime.run(target)?;
        let mut progress = ScrubProgress::new(target);
        let clock = &self.inner.clock;
        progress.retry_after = runtime.with(|st| {
            // Its place could not be stored, and a restart would pay for the same objects again.
            let no_room = target == ScrubTarget::RemoteDeep && st.short_of_room;
            let pace = st.wait(target, clock.monotonic());
            if no_room { Some(WAIT_FOR_ROOM) } else { pace }
        })?;
        if progress.retry_after.is_some() {
            return Ok(progress);
        }
        let budget = ScrubBudget {
            max_bytes: budget.max_bytes.min(MAX_STEP_BYTES),
            ..budget
        };
        let stored = runtime.with(|st| st.targets.get(&target).and_then(|t| t.cursor))?;
        let (at, mut result) = match stored {
            Some(at) => (at, StepResult::new()),
            None => self.begin_pass(target)?,
        };
        self.run_step(target, at, budget, &mut result)?;
        let answers = result.disk_answers;
        self.record(&mut progress, at, result)?;
        if let Some(answers) = answers {
            runtime.with(|st| st.disk_silent = !answers)?;
            if !answers {
                return Err(Error::new(
                    ErrorKind::Io,
                    "the disk of the data directory answers no read; the check waits",
                ));
            }
        }
        Ok(progress)
    }

    /// Runs one pass of `target` to its end, continuing an unfinished one. It returns early,
    /// without [`ScrubReport::completed`], if the remote tier goes offline or
    /// [`ScrubPolicy::wait`] says so.
    ///
    /// # Errors
    ///
    /// As [`Self::scrub_step`].
    pub fn scrub_pass(&self, target: ScrubTarget, policy: &ScrubPolicy) -> Result<ScrubReport> {
        loop {
            let step = self.scrub_step(target, policy.step)?;
            if let Some(report) = step.complete {
                return Ok(report);
            }
            let stopped = step.retry_after.is_some_and(|d| !(policy.wait)(d));
            if step.paused || stopped {
                return self.report(target, None);
            }
        }
    }

    /// Runs one step of the target that is most in need of it. `None` if nothing is due. Meant for
    /// a background task, which nothing starts by default. If the result has
    /// [`ScrubProgress::retry_after`] or [`ScrubProgress::paused`], nothing else can be done now:
    /// wait before calling again.
    ///
    /// After an error the target waits, a minute at first and at most an hour, and the next calls go on
    /// with the others: call again after any error.
    ///
    /// # Errors
    ///
    /// As [`Self::scrub_step`].
    pub fn scrub_due_step(
        &self,
        schedule: &ScrubSchedule,
        budget: ScrubBudget,
    ) -> Result<Option<ScrubProgress>> {
        let now = self.inner.clock.now();
        let mut due: Vec<ScrubStatus> = self.scrub_status(schedule)?;
        due.retain(|s| s.due);
        // The least slack first, so a pass of 90 days does not keep a daily one waiting.
        due.sort_by_key(|s| {
            let slack = s
                .started
                .and_then(|t| t.checked_add(schedule.every(s.target)?))
                .map(|end| end.as_unix_nanos().saturating_sub(now.as_unix_nanos()));
            (slack.is_some(), slack, s.target)
        });
        let runtime = &self.inner.scrub;
        let mut waiting: Option<ScrubProgress> = None;
        for s in due {
            let mono = self.inner.clock.monotonic();
            let step = match runtime.with(|st| st.failure_wait(s.target, mono))? {
                Some(wait) => ScrubProgress {
                    retry_after: Some(wait),
                    ..ScrubProgress::new(s.target)
                },
                None => {
                    // Noted first, so that a panic counts too.
                    let before = runtime.with(|st| {
                        let before = st.failures(s.target);
                        st.note_step(s.target, mono, false);
                        before
                    })?;
                    let step = self.scrub_step(s.target, budget)?;
                    runtime.with(|st| match step.retry_after {
                        Some(_) => st.unnote_step(s.target, before),
                        None => st.note_step(s.target, mono, true),
                    })?;
                    step
                }
            };
            if step.retry_after.is_none() && !step.paused {
                return Ok(Some(step));
            }
            let sooner = waiting
                .as_ref()
                .is_none_or(|w| w.paused || step.retry_after < w.retry_after && !step.paused);
            if sooner {
                waiting = Some(step);
            }
        }
        Ok(waiting)
    }

    /// Where every target of this dataset stands against `schedule`.
    ///
    /// # Errors
    ///
    /// Lock errors.
    pub fn scrub_status(&self, schedule: &ScrubSchedule) -> Result<Vec<ScrubStatus>> {
        let now = self.inner.clock.now();
        let older = |t: Option<Timestamp>, n: u32, every: Option<Duration>| {
            t.zip(every)
                .and_then(|(t, every)| t.checked_add(every.saturating_mul(n)))
                .is_some_and(|end| end <= now)
        };
        let (rows, requested, open) = self.inner.scrub.with(|st| {
            let mut open: BTreeMap<ScrubTarget, u64> = BTreeMap::new();
            let rows = st.findings.iter();
            for (id, _) in rows.filter(|(_, row)| row.state != FindingState::Repaired) {
                *open.entry(id.target).or_default() += 1;
            }
            for &target in &st.lost {
                *open.entry(target).or_default() += 1;
            }
            (st.targets.clone(), st.requested.clone(), open)
        })?;
        Ok(ScrubTarget::ALL
            .iter()
            .filter(|&&t| self.check_target(t).is_ok())
            .map(|&target| {
                let row = rows.get(&target).copied().unwrap_or_default();
                let every = schedule.every(target);
                let in_progress = row.cursor.is_some();
                // A clock that was set back must not put a pass off for as long as it was ahead.
                let time_has_come =
                    row.started.is_none_or(|t| t > now) || older(row.started, 1, every);
                ScrubStatus {
                    target,
                    in_progress,
                    started: row.started,
                    completed: row.completed,
                    outcome: row.started.map(|_| outcome(row.flags)),
                    // An unfinished pass that nobody wants any more stays where it is: it may cost money.
                    due: requested.contains(&target)
                        || (every.is_some() && (in_progress || time_has_come)),
                    open_findings: open.get(&target).copied().unwrap_or(0),
                    overdue: (in_progress && older(row.started, 1, every))
                        || older(row.completed, 2, every),
                }
            })
            .collect())
    }

    /// The chunks that the check of the local packs found damaged and that were not repaired.
    pub(super) fn damaged_local_chunks(&self) -> Result<Vec<ChunkAddress>> {
        self.inner.scrub.with(|st| {
            let local = st.findings.iter().filter(|(id, row)| {
                id.target == ScrubTarget::LocalPacks
                    && row.class == FindingClass::Damaged
                    && row.state != FindingState::Repaired
            });
            local
                .filter_map(|(id, _)| match id.item {
                    FindingItem::Chunk(_, address) => Some(address),
                    _ => None,
                })
                .collect()
        })
    }

    /// Up to `limit` findings after `after`, in the order of their ids.
    ///
    /// # Errors
    ///
    /// Lock errors.
    pub fn scrub_findings(&self, after: Option<FindingId>, limit: usize) -> Result<Vec<Finding>> {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let rows: Vec<_> = self.inner.scrub.with(|st| {
            st.findings
                .range((from, Bound::Unbounded))
                .take(limit)
                .map(|(&id, &row)| (id, row))
                .collect()
        })?;
        let affected = self.affected(rows.iter().map(|&(id, _)| id))?;
        Ok(rows
            .into_iter()
            .zip(affected)
            .map(|((id, row), (affected, affected_truncated))| Finding {
                id,
                class: row.class,
                state: row.state,
                action: row.action,
                attempts: row.attempts,
                first_seen: row.first_seen,
                last_seen: row.last_seen,
                affected,
                affected_truncated,
            })
            .collect())
    }

    /// Counters for monitoring. Alert when `unrepairable` is above 0, when repair is paused, or when
    /// [`Self::scrub_status`] reports a target as overdue.
    ///
    /// # Errors
    ///
    /// Lock errors.
    pub fn scrub_metrics(&self) -> Result<ScrubMetrics> {
        self.inner.scrub.with(|st| {
            let given_up = st
                .findings
                .values()
                .filter(|f| f.state == FindingState::Unrepairable)
                .count();
            ScrubMetrics {
                unrepairable: given_up as u64,
                findings_dropped: st.repair.overflow,
                auto_repair_paused: st.repair.paused,
                last_complete: st
                    .targets
                    .iter()
                    .filter(|(_, row)| row.flags & UNVERIFIABLE == 0)
                    .filter_map(|(&t, row)| row.completed.map(|at| (t, at)))
                    .collect(),
                ..st.metrics.clone()
            }
        })
    }

    /// What needs the owner, from memory alone: no lock is held while a disk is read or written.
    ///
    /// # Errors
    ///
    /// Lock errors.
    pub fn scrub_health(&self, schedule: &ScrubSchedule) -> Result<ScrubHealth> {
        let (now, mono) = (self.inner.clock.now(), self.inner.clock.monotonic());
        let targets: Vec<ScrubTarget> = ScrubTarget::ALL
            .iter()
            .copied()
            .filter(|&t| self.check_target(t).is_ok())
            .collect();
        self.inner.scrub.with(|st| {
            st.correct_start(now, mono);
            let counts = |row: &FindingRow| {
                let confirmed = matches!(
                    row.class,
                    FindingClass::Damaged | FindingClass::MissingChunk
                );
                confirmed
                    && match row.state {
                        FindingState::Repaired => false,
                        FindingState::Unrepairable => true,
                        FindingState::Open => {
                            !st.auto_repair
                                || row
                                    .first_seen
                                    .checked_add(REPAIR_TIME)
                                    .is_none_or(|end| end <= now)
                        }
                    }
            };
            let done = |target| st.targets.get(target).and_then(|row| row.completed);
            let local = |target: &&ScrubTarget| {
                !matches!(target, ScrubTarget::RemoteShallow | ScrubTarget::RemoteDeep)
            };
            let passes: Option<Vec<Timestamp>> = targets.iter().filter(local).map(done).collect();
            let late = targets.iter().filter_map(|target| {
                let every = schedule.every(*target)?;
                // A time ahead of the clock says nothing, and neither does one before it was set.
                let known = |t: &Timestamp| *t <= now && t.secs() >= CLOCK_IS_SET;
                let last = done(target).filter(known);
                let on = st.watch.enabled_since?;
                let since = last.max(Some(on).filter(known)).unwrap_or(now);
                since.checked_add(every.saturating_mul(2))
            });
            ScrubHealth {
                open_damage: st.findings.values().filter(|row| counts(row)).count() as u64,
                findings_lost: st.repair.overflow > 0,
                repair_stopped: st.repair.paused,
                last_complete: passes.and_then(|p| p.into_iter().min()),
                late_at: late.min(),
                enabled_since: st.watch.enabled_since,
                last_repaired: st.watch.last_repaired,
                disk_silent: st.disk_silent,
                unclear: st
                    .findings
                    .values()
                    .filter(|row| {
                        row.state != FindingState::Repaired
                            && matches!(
                                row.class,
                                FindingClass::Unstable | FindingClass::Inconclusive
                            )
                    })
                    .count() as u64,
            }
        })
    }

    /// Says whether the dataset is checked by itself from now on, and whether damage is repaired by itself.
    /// The time since when it is checked is stored.
    ///
    /// # Errors
    ///
    /// Lock errors.
    pub fn watch_scrub(&self, enabled: bool, auto_repair: bool) -> Result<()> {
        let now = self.inner.clock.now();
        self.inner.scrub.with(|st| {
            st.auto_repair = auto_repair;
            let known = |t: &Timestamp| t.secs() >= CLOCK_IS_SET;
            let since = enabled.then(|| st.watch.enabled_since.filter(known).unwrap_or(now));
            if since != st.watch.enabled_since {
                st.watch.enabled_since = since;
                st.touch(ScrubKey::Watch);
            }
        })
    }

    /// Bytes that a full read of the remote tier takes; `None` without one.
    ///
    /// # Errors
    ///
    /// Lock errors.
    pub fn remote_stored_bytes(&self) -> Result<Option<u64>> {
        let bridge = self.inner.data.remote_bridge();
        bridge.map(|b| b.catalog().stored_bytes()).transpose()
    }

    /// Lets [`Self::scrub_due_step`] begin a pass of every local target and of the remote objects without
    /// their bodies, whatever the schedule says; with `remote_deep` also in full. A pass that runs
    /// already goes on. Not stored.
    ///
    /// # Errors
    ///
    /// `Unsupported` for `remote_deep` without a remote tier; lock errors.
    pub fn request_scrub(&self, remote_deep: bool) -> Result<()> {
        if remote_deep {
            self.check_target(ScrubTarget::RemoteDeep)?;
        }
        let wanted: Vec<ScrubTarget> = ScrubTarget::ALL
            .iter()
            .copied()
            .filter(|&t| t != ScrubTarget::RemoteDeep || remote_deep)
            .filter(|&t| self.check_target(t).is_ok())
            .collect();
        self.inner.scrub.with(|st| {
            st.retry_now();
            for target in wanted {
                st.requested.insert(target);
            }
        })
    }

    /// Takes back a request for a full read of the remote tier. A pass that the schedule asks for goes on.
    ///
    /// # Errors
    ///
    /// Lock errors.
    pub fn cancel_remote_deep(&self) -> Result<()> {
        self.inner.scrub.with(|st| {
            st.requested.remove(&ScrubTarget::RemoteDeep);
        })
    }

    /// Changes the pace of scrub from now on. Not stored.
    ///
    /// # Errors
    ///
    /// Lock errors.
    pub fn set_scrub_rates(&self, rates: ScrubRates) -> Result<()> {
        self.inner.scrub.with(|st| st.rates = rates)
    }

    /// Records `n` damaged chunks, as a scrub of failing local packs would.
    #[cfg(test)]
    pub(super) fn pretend_damage(&self, n: usize) -> Result<()> {
        self.pretend_damage_of(ScrubTarget::LocalPacks, n)
    }

    #[cfg(test)]
    pub(super) fn pretend_damage_of(&self, target: ScrubTarget, n: usize) -> Result<()> {
        let now = self.inner.clock.now();
        self.inner.scrub.with(|st| {
            for pack in 0..n as u64 {
                let item = FindingItem::Chunk(pack, ChunkAddress::from_bytes([7; 32]));
                st.see(FindingId { target, item }, FindingClass::Damaged, now);
            }
        })
    }

    fn check_target(&self, target: ScrubTarget) -> Result<()> {
        match target {
            ScrubTarget::RemoteShallow | ScrubTarget::RemoteDeep
                if self.inner.data.remote_bridge().is_none() =>
            {
                Err(unsupported("the dataset has no remote tier to scrub"))
            }
            ScrubTarget::Manifests if self.inner.data.scrub_data().is_none() => {
                Err(unsupported("the dataset stores no chunk manifests"))
            }
            ScrubTarget::NameIndex if !self.profile().uses_casefold() => {
                Err(unsupported("the dataset has no casefold index"))
            }
            _ => Ok(()),
        }
    }

    /// The first position of a new pass, and what is known without reading anything.
    fn begin_pass(&self, target: ScrubTarget) -> Result<(StoredCursor, StepResult)> {
        let mut result = StepResult::new();
        let at = match (target, self.inner.data.scrub_data()) {
            (ScrubTarget::LocalPacks, Some(data)) => {
                result.find_in_tier(&data.compare_with_catalog()?);
                to_stored(data.begin_local_scrub()?)
            }
            (ScrubTarget::RemoteShallow | ScrubTarget::RemoteDeep, Some(data)) => to_stored(
                data.begin_remote_scrub()?
                    .ok_or_else(|| unsupported("the dataset has no remote tier to scrub"))?,
            ),
            _ => StoredCursor::Offset(0),
        };
        if target == ScrubTarget::Journal {
            *self.inner.scrub.journal()? = None;
        }
        let now = self.inner.clock.now();
        self.inner.scrub.with(|st| {
            if target == ScrubTarget::NameIndex {
                st.names = None;
            }
            st.begin(target, at, now);
        })?;
        Ok((at, result))
    }

    fn run_step(
        &self,
        target: ScrubTarget,
        at: StoredCursor,
        budget: ScrubBudget,
        out: &mut StepResult,
    ) -> Result<()> {
        match target {
            ScrubTarget::LocalPacks | ScrubTarget::RemoteShallow | ScrubTarget::RemoteDeep => {
                let Some(data) = self.inner.data.scrub_data() else {
                    // Native File Mode keeps no checksums: never clean (rule 10).
                    out.flags |= UNVERIFIABLE;
                    return Ok(());
                };
                let cursor = match from_stored(at) {
                    Some(c) => c,
                    None => data.begin_local_scrub()?,
                };
                let step = if target == ScrubTarget::LocalPacks {
                    let step = data.scrub_local(cursor, budget)?;
                    if step.disk_silent || step.intact > 0 {
                        out.disk_answers = Some(!step.disk_silent);
                    }
                    step
                } else {
                    data.scrub_remote(cursor, budget, target == ScrubTarget::RemoteDeep)?
                };
                out.find_in_tier(&step.findings);
                out.bytes = step.bytes_read;
                out.paused = step.paused;
                out.next = step.cursor.map(to_stored);
                if !step.cache_bypassed {
                    out.flags |= CACHED;
                }
                Ok(())
            }
            ScrubTarget::Manifests => match self.inner.data.scrub_data() {
                Some(data) => self.manifest_step(data, at, budget, out),
                None => Ok(()),
            },
            ScrubTarget::Journal => self.journal_step(budget, out),
            ScrubTarget::Metadata => self.metadata_step(at, budget, out),
            ScrubTarget::NameIndex => self.name_index_step(out),
        }
    }

    /// Charges the rate limit, stores findings and position, and ends the pass if it is done.
    fn record(
        &self,
        progress: &mut ScrubProgress,
        at: StoredCursor,
        mut result: StepResult,
    ) -> Result<()> {
        let target = progress.target;
        let dead = self.drop_dead_chunks(target, &mut result)?;
        let (now, mono) = (self.inner.clock.now(), self.inner.clock.monotonic());
        let ended = result.next.is_none() && !result.paused;
        progress.bytes_read = result.bytes;
        progress.paused = result.paused;
        progress.new_findings = self.inner.scrub.with(|st| {
            st.charge(target, mono, result.bytes);
            st.metrics.dead_chunks = st.metrics.dead_chunks.saturating_add(dead);
            let mut new = result.recorded;
            for &(item, class) in &result.findings {
                if st.see(FindingId { target, item }, class, now) {
                    new += 1;
                }
            }
            let row = st.target(target);
            row.flags |= result.flags;
            row.cursor = if result.paused {
                Some(result.next.unwrap_or(at))
            } else {
                result.next
            };
            let started = row.started.unwrap_or(now);
            if ended {
                st.requested.remove(&target);
                let row = st.target(target);
                row.completed = Some(now);
                if row.flags & UNVERIFIABLE != 0 {
                    st.metrics.unverifiable = st.metrics.unverifiable.saturating_add(1);
                }
                st.prune(target, started);
            }
            new
        })?;
        if ended {
            progress.complete = Some(self.report(target, Some(now))?);
        }
        Ok(())
    }

    fn report(&self, target: ScrubTarget, completed: Option<Timestamp>) -> Result<ScrubReport> {
        self.inner.scrub.with(|st| {
            let row = st.targets.get(&target).copied().unwrap_or_default();
            let undone = if completed.is_none() { UNDECIDED } else { 0 };
            ScrubReport {
                target,
                outcome: outcome(row.flags | undone),
                started: row.started.unwrap_or(Timestamp::UNIX_EPOCH),
                completed,
                bytes_read: st.pass_bytes.get(&target).copied().unwrap_or(0),
                open_findings: st
                    .findings
                    .iter()
                    .filter(|(id, f)| id.target == target && f.state != FindingState::Repaired)
                    .count()
                    + usize::from(st.lost.contains(&target)),
                cache_bypassed: row.flags & CACHED == 0,
            }
        })
    }

    /// Takes damaged chunks that nothing refers to out of the findings, and returns their number:
    /// nobody can read them, and the garbage collection removes them. While a manifest is unknown,
    /// no chunk counts as dead.
    fn drop_dead_chunks(&self, target: ScrubTarget, result: &mut StepResult) -> Result<u64> {
        let asked: BTreeSet<ChunkAddress> = result
            .findings
            .iter()
            .filter_map(|(item, _)| match item {
                FindingItem::Chunk(_, address) => Some(*address),
                _ => None,
            })
            .collect();
        let Some(data) = self.inner.data.scrub_data().filter(|_| !asked.is_empty()) else {
            return Ok(0);
        };
        let (live, unknown) = self.references(data, Some(&asked))?;
        if unknown.is_some() {
            return Ok(0);
        }
        let before = result.findings.len();
        result
            .findings
            .retain(|(item, _)| !matches!(item, FindingItem::Chunk(_, a) if !live.contains(a)));
        if result.findings.is_empty() && target != ScrubTarget::RemoteShallow {
            result.flags &= !(DAMAGED | UNDECIDED);
        }
        Ok((before - result.findings.len()) as u64)
    }

    /// The chunks, among `asked` if given, that a file, a snapshot, or a hold of something else than a
    /// repair refers to now. A manifest that cannot be read leaves the set incomplete and is returned as
    /// the error next to it: then no chunk may count as dead.
    pub(super) fn references(
        &self,
        data: &dyn ScrubData,
        asked: Option<&BTreeSet<ChunkAddress>>,
    ) -> Result<(BTreeSet<ChunkAddress>, Option<Error>)> {
        let (mut live, unknown) = self.named_chunks(data, asked)?;
        if let Some(holds) = self.inner.data.gc_holds() {
            let held = holds.snapshot_referenced_chunks();
            live.extend(
                held.into_iter()
                    .filter(|a| asked.is_none_or(|s| s.contains(a))),
            );
        }
        Ok((live, unknown))
    }

    /// As [`Self::references`], without the holds. Those also name chunks of a checkpoint that is under
    /// way, which are not in a pack yet: a drain has nothing to upload for them.
    pub(super) fn named_chunks(
        &self,
        data: &dyn ScrubData,
        asked: Option<&BTreeSet<ChunkAddress>>,
    ) -> Result<(BTreeSet<ChunkAddress>, Option<Error>)> {
        let (mut live, mut unknown, r) = {
            // A checkpoint takes a chunk out of the current manifests first and adds the row that keeps
            // it for a snapshot later. None runs while the applier is locked, so no chunk is missed.
            let _applier = self.inner.lock_applier()?;
            let live = match asked {
                Some(asked) => data
                    .uses_of(asked)?
                    .into_iter()
                    .map(|u| u.address)
                    .collect(),
                None => data.known_live()?,
            };
            let lost = data.unreadable()?.manifests.len();
            let unknown = (lost > 0).then(|| {
                Error::new(
                    ErrorKind::Corrupt,
                    format!("the chunk manifests of {lost} files are damaged"),
                )
            });
            (live, unknown, self.inner.engine.read()?)
        };
        let damaged = Self::for_preserved_uses(data, &r, |_, u| {
            if asked.is_none_or(|asked| asked.contains(&u.address)) {
                live.insert(u.address);
            }
        })?;
        unknown = unknown.or(damaged);
        Ok((live, unknown))
    }

    fn live_among(
        &self,
        data: &dyn ScrubData,
        asked: &BTreeSet<ChunkAddress>,
    ) -> Result<BTreeSet<ChunkAddress>> {
        Ok(self.references(data, Some(asked))?.0)
    }

    /// Calls `f` for every chunk that a manifest preserved for a snapshot refers to, with the id of the
    /// newest snapshot that shows it. Returns the first damage, which hides some of them.
    fn for_preserved_uses(
        data: &dyn ScrubData,
        r: &impl ReadTxn,
        mut f: impl FnMut(u64, ChunkUse),
    ) -> Result<Option<Error>> {
        let mut damaged = None;
        let done = for_each_preserved_manifest(r, |snapshot, ino, manifest| {
            let uses = manifest.and_then(|m| match (ino, m) {
                (Some(ino), Some(raw)) => data.manifest_uses(ino, raw),
                _ => Ok(Vec::new()),
            });
            match uses {
                Ok(uses) => uses.into_iter().for_each(|u| f(snapshot, u)),
                Err(e) if e.kind() == ErrorKind::Corrupt => {
                    damaged.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
            Ok(())
        });
        match done {
            Err(e) if e.kind() == ErrorKind::Corrupt => Ok(damaged.or(Some(e))),
            done => done.map(|()| damaged),
        }
    }

    /// The file ranges behind each finding, resolved now in one pass over the manifests, and whether
    /// there are more than listed.
    fn affected(
        &self,
        ids: impl Iterator<Item = FindingId>,
    ) -> Result<Vec<(Vec<AffectedRange>, bool)>> {
        let mut out = Vec::new();
        let mut wanted: BTreeMap<ChunkAddress, Vec<usize>> = BTreeMap::new();
        for (at, id) in ids.enumerate() {
            out.push((Vec::new(), false));
            let whole = match id.item {
                FindingItem::Manifest(ino) => Some((None, ino)),
                FindingItem::SnapshotManifest(snapshot, ino) => Some((Some(snapshot), ino)),
                _ => None,
            };
            if let (Some((snapshot, ino)), Some((ranges, _))) = (whole, out.last_mut()) {
                ranges.push(AffectedRange {
                    snapshot,
                    ino,
                    offset: 0,
                    len: u64::MAX,
                });
                continue;
            }
            let Some(data) = self.inner.data.scrub_data() else {
                continue;
            };
            let remote = matches!(
                id.target,
                ScrubTarget::RemoteShallow | ScrubTarget::RemoteDeep | ScrubTarget::Manifests
            );
            let addresses = match id.item {
                FindingItem::Chunk(_, address) => BTreeSet::from([address]),
                FindingItem::Pack(pack_id) | FindingItem::CatalogRow(pack_id) => {
                    data.pack_addresses(pack_id, remote)?
                }
                _ => continue,
            };
            for address in addresses {
                wanted.entry(address).or_default().push(at);
            }
        }
        let Some(data) = self.inner.data.scrub_data().filter(|_| !wanted.is_empty()) else {
            return Ok(out);
        };
        let mut add = |snapshot, u: ChunkUse| {
            for &at in wanted.get(&u.address).into_iter().flatten() {
                if let Some((ranges, _)) = out.get_mut(at) {
                    ranges.push(AffectedRange {
                        snapshot,
                        ino: u.ino,
                        offset: u.offset,
                        len: u.len,
                    });
                }
            }
        };
        for u in data.uses_of(&wanted.keys().copied().collect())? {
            add(None, u);
        }
        let r = self.inner.engine.read()?;
        Self::for_preserved_uses(data, &r, |snapshot, u| add(Some(snapshot), u))?;
        for (ranges, truncated) in &mut out {
            ranges.sort_unstable();
            *truncated = ranges.len() > MAX_AFFECTED;
            ranges.truncate(MAX_AFFECTED);
        }
        Ok(out)
    }

    fn row_now(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.inner.engine.read()?.get(key)
    }

    /// Manifests first, then the rows of the remote catalog.
    fn manifest_step(
        &self,
        data: &dyn ScrubData,
        at: StoredCursor,
        budget: ScrubBudget,
        out: &mut StepResult,
    ) -> Result<()> {
        const ROWS: usize = 8;
        if let StoredCursor::Inode(from) = at {
            return self.missing_manifest_step(data, from, budget, out);
        }
        let (mut from, prefix) = match at {
            StoredCursor::CatalogRow(id) => (remote_pack_key(id), PREFIX_REMOTE_PACK),
            StoredCursor::Offset(ino) => (
                InodeId::new(ino).map_or_else(|| vec![PREFIX_MANIFEST], |i| manifest_key(i, 0)),
                PREFIX_MANIFEST,
            ),
            StoredCursor::Packs { .. } | StoredCursor::Inode(_) => {
                (vec![PREFIX_MANIFEST], PREFIX_MANIFEST)
            }
        };
        while out.bytes < budget.max_bytes.max(1) {
            let rows = self.inner.engine.read()?.range(
                Bound::Included(&from),
                Bound::Excluded(&[prefix + 1]),
                if prefix == PREFIX_MANIFEST { 1 } else { ROWS },
            )?;
            let Some((last, _)) = rows.last() else {
                out.next = Some(if prefix == PREFIX_MANIFEST {
                    StoredCursor::CatalogRow(0)
                } else {
                    StoredCursor::Inode(0)
                });
                return Ok(());
            };
            if prefix == PREFIX_MANIFEST {
                // One file at a time: its manifest can take several rows.
                let (ino, _) = parse_manifest_key(last)?;
                self.check_manifest_of(data, ino, out)?;
                let next = ino.get().checked_add(1).and_then(InodeId::new);
                from = next.map_or_else(|| vec![prefix + 1], |i| manifest_key(i, 0));
                out.next = next.map(|i| StoredCursor::Offset(i.get()));
                continue;
            }
            from.clone_from(last);
            from.push(0);
            for (key, value) in rows {
                out.bytes = out.bytes.saturating_add(value.len() as u64);
                let pack_id = parse_remote_pack_key(&key)?;
                self.check_catalog_row(data, pack_id, &key, &value, out)?;
                out.next = pack_id.checked_add(1).map(StoredCursor::CatalogRow);
            }
        }
        Ok(())
    }

    /// The last part of the pass: files that have no manifest at all.
    fn missing_manifest_step(
        &self,
        data: &dyn ScrubData,
        from: u64,
        budget: ScrubBudget,
        out: &mut StepResult,
    ) -> Result<()> {
        if from == 0 {
            self.preserved_manifest_step(data, out)?;
            // Also those found at the open or by an edit.
            for ino in data.unreadable()?.manifests {
                out.find(FindingItem::Manifest(ino), FindingClass::Damaged);
            }
            // They may have used up the step.
            out.next = Some(StoredCursor::Inode(1));
        }
        let crypto = self.inner.crypto.as_deref();
        let mut from = InodeId::new(from).map_or_else(|| vec![PREFIX_INODE], inode_key);
        while out.bytes < budget.max_bytes.max(1) {
            let rows = self.inner.engine.read()?.range(
                Bound::Included(&from),
                Bound::Excluded(&[PREFIX_INODE + 1]),
                256,
            )?;
            let Some((last, _)) = rows.last() else {
                out.next = None;
                return Ok(());
            };
            let next = parse_inode_key(last)?.get().checked_add(1);
            from.clone_from(last);
            from.push(0);
            for (key, value) in &rows {
                out.bytes = out.bytes.saturating_add(value.len() as u64);
                let ino = parse_inode_key(key)?;
                if data.has_file(ino)? || !needs_manifest(&self.inner.engine.read()?, ino, crypto)?
                {
                    continue;
                }
                if self.inner.failures.any() {
                    // Not everything logged can be applied, so the file may just be new.
                    out.flags |= UNDECIDED;
                    continue;
                }
                // It may have been removed right now: look again with everything applied.
                let lock = self.begin_long()?;
                self.sync()?;
                self.run_checkpoint(true)?;
                let missing = !data.has_file(ino)?
                    && needs_manifest(&self.inner.engine.read()?, ino, crypto)?;
                if missing {
                    data.note_missing_manifest(ino)?;
                    out.find(FindingItem::Manifest(ino), FindingClass::Damaged);
                }
                drop(lock);
            }
            out.next = next.map(StoredCursor::Inode);
            if next.is_none() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// The manifests that snapshots preserved, all in one step.
    fn preserved_manifest_step(&self, data: &dyn ScrubData, out: &mut StepResult) -> Result<()> {
        let (suspects, bytes) = self.check_preserved(data)?;
        out.bytes = out.bytes.saturating_add(bytes);
        if suspects.is_empty() {
            return Ok(());
        }
        // The snapshot may have been deleted meanwhile, and its chunks collected. Nothing is while this
        // lock is held.
        let drain = self.inner.drain_lock.lock();
        if drain.poisoned {
            return Err(poisoned("drain"));
        }
        for (item, class) in self.check_preserved(data)?.0 {
            out.find(item, class);
        }
        Ok(())
    }

    /// The damage in what snapshots preserved now, and the bytes read.
    fn check_preserved(
        &self,
        data: &dyn ScrubData,
    ) -> Result<(Vec<(FindingItem, FindingClass)>, u64)> {
        let (mut found, mut bytes) = (Vec::new(), 0u64);
        for_each_preserved_manifest(&self.inner.engine.read()?, |snapshot, ino, manifest| {
            let missing = manifest.and_then(|m| match (ino, m) {
                (Some(ino), Some(raw)) => {
                    bytes = bytes.saturating_add(raw.len() as u64);
                    data.check_manifest(ino, raw)
                }
                _ => Ok(Vec::new()),
            });
            if let Some(class) = judge_manifest(missing)? {
                let item = ino.map_or(FindingItem::MetadataFile, |ino| {
                    FindingItem::SnapshotManifest(snapshot, ino)
                });
                found.push((item, class));
            }
            Ok(())
        })?;
        Ok((found, bytes))
    }

    fn check_manifest_of(
        &self,
        data: &dyn ScrubData,
        ino: InodeId,
        out: &mut StepResult,
    ) -> Result<()> {
        let judge = |raw: &[u8]| judge_manifest(data.check_manifest(ino, raw));
        let Some(raw) = stored_manifest(&self.inner.engine.read()?, ino)? else {
            return Ok(());
        };
        out.bytes = out.bytes.saturating_add(raw.len() as u64);
        if judge(&raw)?.is_none() {
            return Ok(());
        }
        // It may have been replaced or deleted meanwhile, with the chunks it refers to.
        let Some(again) = stored_manifest(&self.inner.engine.read()?, ino)? else {
            return Ok(());
        };
        if let Some(class) = judge(&again)? {
            if class == FindingClass::Damaged {
                data.note_damaged_manifest(ino)?;
            }
            out.find(FindingItem::Manifest(ino), class);
        }
        Ok(())
    }

    fn check_catalog_row(
        &self,
        data: &dyn ScrubData,
        pack_id: u64,
        key: &[u8],
        value: &[u8],
        out: &mut StepResult,
    ) -> Result<()> {
        let crypto = self.inner.crypto.as_deref();
        if decode_remote_pack_row(key, value, crypto).is_ok() {
            return Ok(());
        }
        let Some(again) = self.row_now(key)? else {
            return Ok(());
        };
        match decode_remote_pack_row(key, &again, crypto) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Corrupt => {
                let mut rows = data.unreadable()?.catalog_rows;
                rows.insert(pack_id);
                data.set_damaged_catalog_rows(rows)?;
                out.find(FindingItem::CatalogRow(pack_id), FindingClass::Damaged);
            }
            Err(_) => out.find(FindingItem::CatalogRow(pack_id), FindingClass::Inconclusive),
        }
        Ok(())
    }

    /// The journal is compared with digests in memory. Damage is retired at once: the state it
    /// describes is applied, or will be by the checkpoint that comes first (§6.3).
    fn journal_step(&self, budget: ScrubBudget, out: &mut StepResult) -> Result<()> {
        let journal = &self.inner.journal;
        let taken = self.inner.scrub.journal()?.take();
        let mut pass = match taken {
            Some(pass) => pass,
            None => JournalPass {
                scrub: journal.begin_scrub()?,
                again: false,
            },
        };
        let before = pass.scrub.report().bytes_read;
        let max = usize::try_from(budget.max_bytes).unwrap_or(usize::MAX);
        let progress = journal.scrub_step(&mut pass.scrub, max.max(1))?;
        out.bytes = pass.scrub.report().bytes_read.saturating_sub(before);
        if progress == JournalProgress::More {
            *self.inner.scrub.journal()? = Some(pass);
            out.next = Some(StoredCursor::Offset(0));
            return Ok(());
        }
        let again = pass.again;
        let report = pass.scrub.into_report();
        if report.source == Some(ReadSource::PageCache) {
            out.flags |= CACHED;
        }
        if report.outcome() == JournalOutcome::Inconclusive {
            out.flags |= UNDECIDED;
        }
        for s in &report.inconclusive {
            let class = match s.reason {
                InconclusiveReason::UnstableRead => FindingClass::Unstable,
                InconclusiveReason::ReadFailed(_) => FindingClass::Inconclusive,
            };
            out.find(FindingItem::Segment(s.first_lsn), class);
        }
        for s in &report.damaged {
            out.find(FindingItem::Segment(s.first_lsn), FindingClass::Damaged);
        }
        let Some(last) = report
            .damaged
            .iter()
            .map(|s| s.last_lsn.max(s.first_lsn))
            .max()
        else {
            return Ok(());
        };
        // Recorded before the repair, which settles them.
        let now = self.inner.clock.now();
        let mut items = Vec::new();
        for (item, class) in std::mem::take(&mut out.findings) {
            let target = ScrubTarget::Journal;
            let id = FindingId { target, item };
            out.recorded += usize::from(self.inner.scrub.with(|st| st.see(id, class, now))?);
            items.push(item);
        }
        if self.inner.failures.any() {
            return Ok(());
        }
        self.retire_segments(last)?;
        self.settle_segments(&items)?;
        if !again {
            *self.inner.scrub.journal()? = Some(JournalPass {
                scrub: journal.begin_scrub()?,
                again: true,
            });
            out.next = Some(StoredCursor::Offset(0));
        }
        Ok(())
    }

    fn metadata_step(
        &self,
        at: StoredCursor,
        budget: ScrubBudget,
        out: &mut StepResult,
    ) -> Result<()> {
        let from = match at {
            StoredCursor::Offset(o) => o,
            StoredCursor::Packs { .. } | StoredCursor::CatalogRow(_) | StoredCursor::Inode(_) => 0,
        };
        let max = usize::try_from(budget.max_bytes).unwrap_or(usize::MAX);
        let step = match self.inner.engine.scrub_step(from, max) {
            Ok(step) => step,
            Err(e) if e.kind() == ErrorKind::Unsupported => {
                out.flags |= UNVERIFIABLE;
                return Ok(());
            }
            Err(e) => {
                // The engine has already stopped because of damage.
                if e.kind() == ErrorKind::Corrupt {
                    self.inner.fail(FailureCause::Engine, &e);
                }
                return Err(e);
            }
        };
        out.bytes = step.matched_bytes.saturating_add(step.unchecked_bytes);
        out.next = step.next.map(StoredCursor::Offset);
        if step.unchecked_bytes > 0 {
            out.flags |= UNDECIDED;
        }
        if !step.uncached {
            out.flags |= CACHED;
        }
        let mut damaged = false;
        for f in &step.findings {
            let class = match f.fault {
                MetaScrubFault::Unstable => FindingClass::Unstable,
                MetaScrubFault::Damaged | MetaScrubFault::Unreadable => {
                    damaged = true;
                    FindingClass::Damaged
                }
            };
            out.find(FindingItem::Block(f.offset), class);
        }
        if damaged {
            // Nothing is repaired in place (rule 9). Without further writes the file stays as it is,
            // and the journal keeps what the next open needs.
            self.inner.fail(
                FailureCause::Engine,
                &Error::new(
                    ErrorKind::Corrupt,
                    "the metadata file is damaged on its medium; writes stopped, reopen the dataset",
                ),
            );
        }
        Ok(())
    }

    /// Every directory entry must have its row in the casefold index, and the other way round.
    fn name_index_step(&self, out: &mut StepResult) -> Result<()> {
        let at = self
            .inner
            .scrub
            .with(|st| st.names.take())?
            .unwrap_or(NamePosition::Entries(None));
        let judge = || match self.check_names(&at) {
            Err(e) if e.kind() == ErrorKind::Corrupt => Ok(None),
            res => res.map(Some),
        };
        let mut checked = judge()?;
        if !matches!(&checked, Some((true, ..))) {
            let first_ok = checked.as_ref().map(|c| c.0);
            checked = judge()?;
            let class = match (&checked, first_ok) {
                (Some((false, ..)), Some(false)) => FindingClass::Damaged,
                // Not the index but the rows it is made from.
                (None, None) => FindingClass::Inconclusive,
                _ => FindingClass::Unstable,
            };
            out.find(FindingItem::NameIndex, class);
        }
        let Some((_, next, bytes)) = checked else {
            return Ok(());
        };
        out.bytes = bytes;
        if next.is_some() {
            out.next = Some(StoredCursor::Offset(0));
        }
        self.inner.scrub.with(|st| st.names = next)
    }

    /// Checks one batch of names in one view of the metadata. Returns whether the index is right,
    /// where to go on, and the bytes read.
    fn check_names(&self, at: &NamePosition) -> Result<(IndexOk, Option<NamePosition>, u64)> {
        let crypto = self.inner.crypto.as_deref();
        let (prefix, after) = match at {
            NamePosition::Entries(k) => (PREFIX_COOKIE, k),
            NamePosition::Index(k) => (PREFIX_CASEFOLD, k),
        };
        self.with_view(|v| {
            let start = [prefix];
            let from = after.as_ref().map_or(Bound::Included(&start[..]), |k| {
                Bound::Excluded(k.as_slice())
            });
            let rows = v.range(from, Bound::Excluded(&[prefix + 1]), NAME_ROWS)?;
            let next = match (rows.last(), at) {
                (Some((k, _)), NamePosition::Entries(_)) => {
                    Some(NamePosition::Entries(Some(k.clone())))
                }
                (Some((k, _)), NamePosition::Index(_)) => {
                    Some(NamePosition::Index(Some(k.clone())))
                }
                (None, NamePosition::Entries(_)) => Some(NamePosition::Index(None)),
                (None, NamePosition::Index(_)) => None,
            };
            let mut ok = true;
            let mut bytes = 0u64;
            for (key, value) in rows {
                bytes = bytes.saturating_add(NAME_COST);
                if prefix == PREFIX_COOKIE {
                    let (dir, cookie) = parse_cookie_key(&key)?;
                    let d = get_inode(v, dir, crypto)?.ok_or_else(|| {
                        Error::new(ErrorKind::Corrupt, "cookie row of a missing directory")
                    })?;
                    let e = decode_cookie_entry(&value, dir, cookie, d.domain_id, crypto)?;
                    let row = get_casefold_entry(v, dir, d.domain_id, d.key_epoch, &e.name, crypto);
                    ok &= matches!(row, Ok(Some(name)) if name == e.name);
                    continue;
                }
                let Ok((dir, _)) = parse_casefold_key(&key) else {
                    ok = false;
                    continue;
                };
                let Some(d) = get_inode(v, dir, crypto)? else {
                    ok = false;
                    continue;
                };
                let Ok(name) = (match crypto {
                    Some(c) => open_row_name(
                        c,
                        d.domain_id,
                        NameBinding::Casefold { row_key: &key },
                        &value,
                    ),
                    None => Ok(value),
                }) else {
                    ok = false;
                    continue;
                };
                let expected = fold_name_bytes(&name).ok().and_then(|folded| match crypto {
                    Some(c) => c
                        .domain_subkeys(d.domain_id, d.key_epoch)
                        .ok()
                        .map(|sub| encrypted_casefold_key(dir, &sub.name, &folded)),
                    None => casefold_key(dir, &folded).ok(),
                });
                ok &= expected.as_deref() == Some(key.as_slice())
                    && get_dirent(v, dir, d.domain_id, d.key_epoch, &name, crypto)?.is_some();
            }
            Ok((ok, next, bytes))
        })
    }

    /// Retires every segment with records up to `last`: checkpoint, rotate, retire. If the
    /// checkpoint fails, the dataset has failed and the segments stay.
    fn retire_segments(&self, last: Lsn) -> Result<()> {
        self.sync()?;
        self.run_checkpoint(true)?;
        if !self.inner.journal.rotate()? && self.last_lsn() < last {
            // The damaged segment is the active one and holds no record yet. A record gives it one, so
            // that it can be sealed.
            let mut lock = self.begin()?;
            let block = lock.limit;
            self.reserve_ids(&mut lock)?;
            // An open looks for files that nothing knows about in the newest block only.
            lock.next = block;
            drop(lock);
            self.sync()?;
            self.run_checkpoint(true)?;
            self.inner.journal.rotate()?;
        }
        let st = self.inner.lock_applier()?;
        super::apply::retire_applied(&self.inner, &st)
    }

    /// Marks the segments that are gone as repaired.
    fn settle_segments(&self, items: &[FindingItem]) -> Result<()> {
        let first = self.inner.journal.with_journal(|j| Ok(j.first_lsn()))?;
        let now = self.inner.clock.now();
        self.inner.scrub.with(|st| {
            for &item in items {
                let id = FindingId {
                    target: ScrubTarget::Journal,
                    item,
                };
                if matches!(item, FindingItem::Segment(lsn) if lsn < first) {
                    let action = RepairAction::SegmentRetired;
                    st.settle(id, FindingState::Repaired, action, now);
                }
            }
        })
    }
}
