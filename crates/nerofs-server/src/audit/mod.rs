// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The record of who opened, changed or deleted what (`plan/phase-3/WP-3-AUDIT.md`).
//!
//! Each recorded dataset has a [`Recorder`]. The NFS calls give it events ([`FileAudit`]), which costs them a lock and a
//! place in a queue. A thread of its own finds the paths, seals the names and writes ([`writer`]). There are two records:
//! *changes*, and *the rest* (reads, refusals), so that what costs nothing never pushes out a deletion.
//!
//! Names of files are in the queue, in what is known about folders and in the counts. When an erase domain is closed, all
//! of them are forgotten.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use nerofs_core::audit::{AuditEvent, EventKind, EventName, NameContext};
use nerofs_core::id::{DatasetId, DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::time::{Clock, MonoInstant, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::chain::Head;
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_nfs::recorded::{Actor, Admission, Durable, FileAudit, FileEvent, Place};
use nerofs_vfs::data::DataStore;
use nerofs_vfs::vfs::NamesOf;
use nerofs_vfs::{DirPage, FileType, Gone, SetAttr, Vfs};
use tokio::sync::{Semaphore, watch};

use self::known::{Known, Name};
use self::tally::{Counted, Pauses, Same, Seen, Tally, Thing};

pub use self::read::{AuditLine, AuditPage, AuditQuery, HeadSeen, ShownName};
pub(crate) use self::writer::head_text;

mod known;
mod limits;
mod read;
mod tally;
#[cfg(test)]
mod tests;
mod writer;

/// One of the two records of a dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Record {
    /// What was made, changed or deleted.
    Changes,
    /// What was read, and what was refused.
    Rest,
}

impl Record {
    const fn index(self) -> usize {
        match self {
            Self::Changes => 0,
            Self::Rest => 1,
        }
    }

    /// The number in the files.
    const fn number(self) -> u64 {
        match self {
            Self::Changes => 1,
            Self::Rest => 2,
        }
    }

    const fn dir_name(self) -> &'static str {
        match self {
            Self::Changes => "changes",
            Self::Rest => "rest",
        }
    }

    const fn of(kind: EventKind) -> Self {
        match kind {
            EventKind::Read | EventKind::Refused => Self::Rest,
            _ => Self::Changes,
        }
    }
}

/// So many events wait for the disk. Then they are only counted.
const QUEUE: usize = 65_536;
/// Room above it for administrative changes, and for changes of files with `strict`, whose number is limited anyway.
const QUEUE_KEPT: usize = 8192;
/// Reads and refusals cost nothing and need no right. They find room only up to here, so that the rest is for changes.
const QUEUE_REST: usize = QUEUE / 2;
/// With `strict`, so many calls wait for their record at the same time.
const WAITING: usize = 1024;
/// With `strict`, nothing new begins when the disk has not answered for so long.
const SLOW: Duration = Duration::from_secs(10);
/// A disk that has not answered for so long is worth an alert.
const HANGS: Duration = Duration::from_secs(60);
/// The number of an event that will never be on disk.
const NEVER: u64 = u64::MAX;
/// So long the end of the server waits for the last events.
const STOP_PATIENCE: Duration = Duration::from_secs(5);
/// Most entries of a folder that are looked at for the name of one of them.
const MOST_ENTRIES: usize = 10_000;

/// How a dataset is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSettings {
    /// The directory of the two records.
    pub dir: PathBuf,
    /// Whether reads are recorded.
    pub opened: bool,
    /// Whether a change waits for its record.
    pub strict: bool,
    /// Events are kept for so many days, if there is room.
    pub keep_days: u32,
    /// The size of both records together.
    pub max_bytes: u64,
}

/// The state of a record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditSample {
    /// Whether files can only be changed while the record can be written.
    pub strict: bool,
    /// Since when nothing can be written, and why.
    pub broken: Option<(Timestamp, String)>,
    /// A part was damaged when the server started.
    pub damaged: bool,
    /// The size does not suffice for the days that were asked for.
    pub short: bool,
    /// So much was deleted or replaced today that a part of it is only counted.
    pub crowded: bool,
    /// Events that are only counted, because they came faster than the disk took them, or it took none.
    pub lost: u64,
}

/// What the recorder asks the dataset.
pub(crate) trait Names: Send + Sync {
    /// Whose key seals the names in a folder.
    fn names_of(&self, folder: InodeId) -> Result<NamesOf>;
    /// The name of a folder, if it can be found with little work.
    fn folder_name(&self, ino: InodeId) -> Result<Option<(InodeId, Vec<u8>)>>;
    /// A name for the record; `None` if its key is gone.
    fn event_name(
        &self,
        name: &[u8],
        of: NamesOf,
        place: &NameContext,
    ) -> Result<Option<EventName>>;
    /// The name back; `None` if its key is gone.
    fn read_event_name(&self, name: &EventName, place: &NameContext) -> Result<Option<Vec<u8>>>;
    /// The erase domains that are closed. Their names must be kept nowhere.
    fn closed_domains(&self) -> Result<Vec<DomainId>>;
}

impl<E: MetadataEngine, D: JournalDir, S: DataStore> Names for Vfs<E, D, S>
where
    Self: Send + Sync,
{
    fn names_of(&self, folder: InodeId) -> Result<NamesOf> {
        Self::names_of(self, folder)
    }

    fn folder_name(&self, ino: InodeId) -> Result<Option<(InodeId, Vec<u8>)>> {
        let Some(parent) = self.getattr(ino)?.parent else {
            return Ok(None);
        };
        let (mut cookie, mut verifier, mut seen) = (0, 0, 0);
        while seen < MOST_ENTRIES {
            let page = self.readdir(&Principal::root(), parent, cookie, verifier, 1024)?;
            seen += page.entries.len();
            verifier = page.verifier;
            cookie = page.entries.last().map_or(cookie, |e| e.cookie);
            if let Some(e) = page.entries.into_iter().find(|e| e.ino == ino) {
                return Ok(Some((parent, e.name)));
            }
            if page.eof {
                break;
            }
        }
        Ok(None)
    }

    fn event_name(
        &self,
        name: &[u8],
        of: NamesOf,
        place: &NameContext,
    ) -> Result<Option<EventName>> {
        Self::event_name(self, name, of, place)
    }

    fn read_event_name(&self, name: &EventName, place: &NameContext) -> Result<Option<Vec<u8>>> {
        Self::read_event_name(self, name, place)
    }

    fn closed_domains(&self) -> Result<Vec<DomainId>> {
        Self::closed_domains(self)
    }
}

/// A name with whose key seals it.
#[derive(Debug, Clone)]
struct FullPlace {
    folder: InodeId,
    /// `None` if nobody could say. The name is not written then.
    of: Option<NamesOf>,
    name: Box<[u8]>,
}

/// An event that waits for the disk.
#[derive(Debug, Clone)]
struct Pending {
    at: Timestamp,
    who: Arc<Actor>,
    kind: EventKind,
    what: Option<EventKind>,
    place: Option<FullPlace>,
    to: Option<FullPlace>,
    inode: Option<InodeId>,
    before: Option<Gone>,
    replaced: Option<Gone>,
    set: SetAttr,
    bytes: u64,
    reason: Option<u32>,
}

#[derive(Debug)]
enum Entry {
    File(Box<Pending>),
    /// Calls that were counted together.
    Summary(Box<Counted>),
    /// One without names.
    Note(Box<AuditEvent>),
}

impl Entry {
    const fn kind(&self) -> EventKind {
        match self {
            Self::File(p) => p.kind,
            Self::Summary(c) => c.same.kind,
            Self::Note(e) => e.kind,
        }
    }

    /// So many calls stand behind it.
    const fn count(&self) -> u64 {
        match self {
            Self::Summary(c) => c.count,
            _ => 1,
        }
    }
}

/// How many events were lost, and when the first.
type Lost = HashMap<EventKind, (u64, Timestamp)>;

#[derive(Debug, Default)]
struct Queue {
    entries: VecDeque<Entry>,
    /// The number that the next one gets, less 1. It has nothing to do with the number in the record.
    last: u64,
    lost: Lost,
    stop: bool,
    /// The thread is gone.
    ended: bool,
}

/// How far the thread is.
#[derive(Debug, Clone, Copy, Default)]
struct Progress {
    /// Everything up to this number is on disk.
    durable: u64,
    ended: bool,
}

/// How long things wait, and how large they get.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// Events are collected for so long before they are written.
    collect: Duration,
    /// Between two looks at what is due.
    tick: Duration,
    /// The counts of what is beyond the limit of a day.
    counts: Duration,
    /// A sign of life after so long without an event.
    quiet: Duration,
    /// After a failure, and at most.
    again: (Duration, Duration),
    pauses: Pauses,
    /// Between two looks for what is too old or too much.
    clean: Duration,
    /// A segment ends at this size, so that old ones can go in small steps.
    segment: u64,
}

const TIMING: Timing = Timing {
    collect: Duration::from_secs(1),
    tick: Duration::from_secs(20),
    counts: Duration::from_secs(60),
    quiet: Duration::from_secs(300),
    again: (Duration::from_secs(1), Duration::from_secs(15)),
    pauses: Pauses {
        quiet: Duration::from_secs(300),
        longest: Duration::from_secs(3600),
    },
    clean: Duration::from_secs(300),
    segment: 8 << 20,
};

/// What the calls and the thread share.
struct Shared {
    dataset: DatasetId,
    /// For the log.
    name: String,
    settings: AuditSettings,
    timing: Timing,
    clock: Arc<dyn Clock>,
    /// Weak: the dataset closes when its last user is gone.
    names: Weak<dyn Names>,
    queue: Mutex<Queue>,
    ready: Condvar,
    /// One for each record, so that reads take no room from writes. Locked before `queue`, never after it.
    tallies: [Mutex<Tally>; 2],
    known: Mutex<Known>,
    hasher: RandomState,
    progress: watch::Sender<Progress>,
    waiting: Arc<Semaphore>,
    status: Mutex<Status>,
}

#[derive(Debug, Default)]
struct Status {
    sample: AuditSample,
    /// Since when the thread waits for the disk.
    busy: Option<MonoInstant>,
    heads: [Option<Head>; 2],
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn is_slow(&self, limit: Duration) -> bool {
        let busy = lock(&self.status).busy;
        busy.is_some_and(|b| self.clock.monotonic().saturating_duration_since(b) >= limit)
    }

    /// Puts an event into the queue. Its number, or 0 if there is no room: then it is counted.
    fn push(&self, entry: Entry, important: bool) -> u64 {
        let most = match Record::of(entry.kind()) {
            _ if important => QUEUE + QUEUE_KEPT,
            Record::Changes => QUEUE,
            Record::Rest => QUEUE_REST,
        };
        let mut q = lock(&self.queue);
        if q.entries.len() >= most || q.ended {
            let now = self.clock.now();
            let count = entry.count();
            q.lost.entry(entry.kind()).or_insert((0, now)).0 += count;
            drop(q);
            lock(&self.status).sample.lost += count;
            return 0;
        }
        q.entries.push_back(entry);
        q.last += 1;
        let (n, len) = (q.last, q.entries.len());
        drop(q);
        // The thread collects for a while by itself after the first one.
        if self.settings.strict || len == 1 || len == QUEUE / 8 {
            self.ready.notify_all();
        }
        n
    }

    /// Takes the names of closed domains out of the queue, or of all domains with `None`.
    fn forget_queued(&self, closed: Option<&[DomainId]>) {
        let forget = |p: &mut Option<FullPlace>| {
            if let Some(p) = p
                && let Some(NamesOf::Domain(d, _)) = p.of
                && closed.is_none_or(|c| c.contains(&d))
            {
                (p.of, p.name) = (None, Box::default());
            }
        };
        for e in &mut lock(&self.queue).entries {
            if let Entry::File(e) = e {
                forget(&mut e.place);
                forget(&mut e.to);
            }
        }
    }

    fn place(&self, p: Option<Place<'_>>) -> Option<FullPlace> {
        let p = p?;
        let of = self.names.upgrade();
        Some(FullPlace {
            folder: p.folder,
            of: of.and_then(|n| n.names_of(p.folder).ok()),
            name: p.name.into(),
        })
    }
}

/// The record of one dataset.
pub struct Recorder {
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder")
            .field("dataset", &self.shared.name)
            .finish_non_exhaustive()
    }
}

impl Recorder {
    /// Begins to record. A record that cannot be read or written is no error: files are served, and
    /// [`AuditSample::broken`] tells. With `strict` nothing changes until it works.
    ///
    /// # Errors
    ///
    /// The thread does not start.
    pub(crate) fn start(
        name: &str,
        dataset: DatasetId,
        settings: AuditSettings,
        names: Weak<dyn Names>,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>> {
        Self::with_timing(name, dataset, settings, names, clock, TIMING)
    }

    fn with_timing(
        name: &str,
        dataset: DatasetId,
        settings: AuditSettings,
        names: Weak<dyn Names>,
        clock: Arc<dyn Clock>,
        timing: Timing,
    ) -> Result<Arc<Self>> {
        let shared = Arc::new(Shared {
            dataset,
            name: name.to_owned(),
            settings,
            timing,
            clock,
            names,
            queue: Mutex::default(),
            ready: Condvar::new(),
            tallies: Default::default(),
            known: Mutex::new(Known::new()),
            hasher: RandomState::new(),
            progress: watch::channel(Progress::default()).0,
            waiting: Arc::new(Semaphore::new(WAITING)),
            status: Mutex::default(),
        });
        let theirs = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("nerofs-audit".to_owned())
            .spawn(move || writer::run(&theirs))
            .map_err(|e| {
                Error::new(ErrorKind::Io, "cannot start the audit thread").with_source(e)
            })?;
        Ok(Arc::new(Self {
            shared,
            thread: Mutex::new(Some(thread)),
        }))
    }

    /// The state now.
    #[must_use]
    pub fn sample(&self) -> AuditSample {
        let s = lock(&self.shared.status);
        let mut out = s.sample.clone();
        out.strict = self.shared.settings.strict;
        let now = self.shared.clock.monotonic();
        let hangs = s.busy.map(|b| now.saturating_duration_since(b));
        if let Some(d) = hangs.filter(|d| *d >= HANGS && out.broken.is_none()) {
            let now = self.shared.clock.now();
            out.broken = Some((
                now.checked_sub(d).unwrap_or(now),
                "the disk of the record does not answer".to_owned(),
            ));
        }
        out
    }

    /// How it records.
    #[must_use]
    pub fn settings(&self) -> &AuditSettings {
        &self.shared.settings
    }

    /// Records an administrative change of the dataset, or that somebody read the record. `text` must not hold the
    /// name of a file.
    pub fn note(&self, kind: EventKind, uid: Option<u32>, caller: Option<String>, text: String) {
        let event = AuditEvent {
            uid,
            caller,
            text: Some(text),
            ..AuditEvent::new(kind, self.shared.clock.now())
        };
        self.shared.push(Entry::Note(Box::new(event)), true);
    }

    /// Whether events reach the disk now.
    pub(crate) fn is_writing(&self) -> bool {
        let s = &self.shared;
        let is_broken = lock(&s.status).sample.broken.is_some();
        !(is_broken || s.progress.borrow().ended || s.is_slow(SLOW))
    }

    /// Asks for the end, without waiting.
    pub(crate) fn request_stop(&self) {
        lock(&self.shared.queue).stop = true;
        self.shared.ready.notify_all();
    }

    /// Writes the last events and ends. A disk that hangs is not waited for: the thread is left behind.
    pub(crate) fn stop(&self) {
        self.request_stop();
        let q = lock(&self.shared.queue);
        let (q, _) = self
            .shared
            .ready
            .wait_timeout_while(q, STOP_PATIENCE, |q| !q.ended)
            .unwrap_or_else(PoisonError::into_inner);
        let ended = q.ended;
        drop(q);
        let thread = lock(&self.thread).take();
        if ended {
            if let Some(t) = thread {
                let _ = t.join();
            }
        } else if thread.is_some() {
            tracing::error!(
                dataset = %self.shared.name,
                "the disk of the record of changes does not answer; the last events are not written"
            );
        }
    }
}

impl FileAudit for Recorder {
    fn reads(&self) -> bool {
        self.shared.settings.opened
    }

    fn strict(&self) -> bool {
        self.shared.settings.strict
    }

    fn admit(&self) -> Option<Admission> {
        let s = &self.shared;
        if !self.is_writing() {
            return None;
        }
        let place = Arc::clone(&s.waiting).try_acquire_owned().ok()?;
        Some(Admission::new(place))
    }

    fn record(&self, who: &Arc<Actor>, e: &FileEvent<'_>) -> u64 {
        let s = &self.shared;
        let now = (s.clock.now(), s.clock.monotonic());
        if let (EventKind::Renamed, Some(to), Some(gone)) = (e.kind, e.to, e.before) {
            self.learn(to.folder, to.name, gone.ino, gone.file_type);
        }
        // Refusals are not waited for: nothing was done.
        let important = s.settings.strict && e.kind != EventKind::Refused;
        // Nobody is told that a change is done whose record is lost.
        let number = |n| if important && n == 0 { NEVER } else { n };
        let pending = || {
            // Its name now: a moment later it may have another one, or none.
            let by_inode = || {
                let Name { folder, name } = lock(&s.known).any(e.inode?)?;
                s.place(Some(Place {
                    folder,
                    name: &name,
                }))
            };
            Entry::File(Box::new(Pending {
                at: now.0,
                who: Arc::clone(who),
                kind: e.kind,
                what: e.what,
                place: s.place(e.place).or_else(by_inode),
                to: s.place(e.to),
                inode: e.inode,
                before: e.before,
                replaced: e.replaced,
                set: e.set,
                bytes: e.bytes,
                reason: e.reason,
            }))
        };
        let thing = match (e.kind, e.inode, e.place) {
            (EventKind::Read | EventKind::Written | EventKind::Refused, Some(ino), _) => {
                Thing::Inode(ino)
            }
            (EventKind::Refused, None, Some(p)) => Thing::Name(p.folder, s.hasher.hash_one(p.name)),
            _ => return number(s.push(pending(), important)),
        };
        let same = Same {
            kind: e.kind,
            what: e.what,
            uid: who.uid,
            address: who.address,
            thing,
        };
        // Asked before the lock, because it may read from a disk.
        let tally = &s.tallies[Record::of(e.kind).index()];
        let ready = (!lock(tally).has(&same)).then(&pending);
        let mut tally = lock(tally);
        match tally.count(who, &same, e.reason, e.bytes, now) {
            Seen::Again(n) => number(n),
            Seen::First(left) => {
                if let Some(c) = left {
                    s.push(Entry::Summary(Box::new(c)), false);
                }
                let n = s.push(ready.unwrap_or_else(&pending), important);
                tally.began(&same, n);
                number(n)
            }
        }
    }

    fn durable(&self, number: u64) -> Durable {
        if number == NEVER {
            return Box::pin(std::future::ready(false));
        }
        let mut progress = self.shared.progress.subscribe();
        Box::pin(async move {
            let done = progress.wait_for(|p| p.durable >= number || p.ended).await;
            done.is_ok_and(|p| p.durable >= number)
        })
    }

    fn learn(&self, folder: InodeId, name: &[u8], ino: InodeId, file_type: FileType) {
        lock(&self.shared.known).learn(folder, name, ino, file_type == FileType::Directory);
    }

    fn learn_page(&self, folder: InodeId, page: &DirPage) {
        let mut known = lock(&self.shared.known);
        for e in &page.entries {
            known.learn(folder, &e.name, e.ino, e.file_type == FileType::Directory);
        }
    }
}
