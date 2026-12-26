// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The thread that writes the record of a dataset. It alone touches the files, so a disk that hangs stops nobody else.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use nerofs_core::audit::{AuditEvent, EventKind, EventName, MAX_NAME, NameContext, NamePlace};
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::rand::OsRng;
use nerofs_core::time::{MonoInstant, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::chain::{ChainLog, Head, MAX_FRAME, chain_name, chain_segments, frame_len};
use nerofs_journal::dir::{FsDir, JournalDir};

use super::limits::{Counts, Day, Together};
use super::tally::Counted;
use super::{Entry, FullPlace, Lost, Name, Names, Pending, Progress, QUEUE, Record, Shared, lock};

const DAY: Duration = Duration::from_secs(86_400);
const HOUR: Duration = Duration::from_secs(3600);
/// Events taken from the queue at a time.
const BATCH: usize = 4096;
/// Longest way from a folder up to the root.
const MOST_FOLDERS: usize = 256;
/// After a time off or a jump of the clock longer than this, nothing is removed for its age before the server has run
/// for a day: the clock may be wrong.
const CLOCK_JUMP: i64 = 7 * 86_400;

/// Tells everybody when the thread ends, also by a panic.
struct Ends<'a>(&'a Shared);

impl Drop for Ends<'_> {
    fn drop(&mut self) {
        let s = self.0;
        lock(&s.queue).ended = true;
        s.progress.send_modify(|p| p.ended = true);
        if std::thread::panicking() {
            let mut status = lock(&s.status);
            status.sample.broken = Some((s.clock.now(), "internal error, see the log".to_owned()));
        }
        s.ready.notify_all();
    }
}

pub(super) fn run(shared: &Arc<Shared>) {
    let _ends = Ends(shared);
    let mut w = Writer::new(shared);
    let mut failures = 0u32;
    loop {
        let stop = w.wait(failures);
        lock(&shared.status).busy = Some(shared.clock.monotonic());
        let names = shared.names.upgrade();
        // Before the disk of the record is asked for anything: it may be broken.
        w.look_at_domains(names.as_deref(), failures > 0);
        let done = w.round(stop, names.as_deref());
        drop(names);
        lock(&shared.status).busy = None;
        match done {
            Ok(()) => {
                if failures > 0 {
                    tracing::info!(dataset = %shared.name, "the record of changes is written again");
                }
                failures = 0;
                lock(&shared.status).sample.broken = None;
            }
            Err(e) => {
                if failures == 0 {
                    tracing::error!(
                        dataset = %shared.name, error = %e,
                        "the record of changes cannot be written; it is tried again"
                    );
                }
                failures = failures.saturating_add(1);
                let now = shared.clock.now();
                let broken = &mut lock(&shared.status).sample.broken;
                let since = broken.as_ref().map_or(now, |b| b.0);
                *broken = Some((since, e.to_string()));
            }
        }
        if stop && (failures > 0 || w.is_done()) {
            return;
        }
    }
}

struct Stream {
    number: u64,
    path: PathBuf,
    /// The size that its files may have.
    budget: u64,
    log: Option<ChainLog<FsDir>>,
    /// Events with their numbers, ready for the disk. They stay here until they are on it.
    out: VecDeque<Vec<u8>>,
    day: Day,
    counts: Counts,
    counted: MonoInstant,
    lost: Lost,
    /// The day of the newest frame in the current segment.
    written_on: Option<i64>,
    written_at: MonoInstant,
    /// The time of the last event before the start.
    last_before: Option<Timestamp>,
}

struct Writer<'a> {
    s: &'a Shared,
    streams: [Stream; 2],
    /// The number of the newest event that was taken from the queue.
    taken: u64,
    closed: Vec<DomainId>,
    started: MonoInstant,
    head_told: Option<MonoInstant>,
    cleaned: Option<MonoInstant>,
    /// There was a long time without an event before the start.
    clock_unsure: bool,
    said_end: bool,
}

const fn stream_of(kind: EventKind) -> usize {
    match Record::of(kind) {
        Record::Changes => 0,
        Record::Rest => 1,
    }
}

impl<'a> Writer<'a> {
    fn new(s: &'a Shared) -> Self {
        let now = s.clock.monotonic();
        let stream = |record: Record, budget: u64| Stream {
            number: record.number(),
            path: s.settings.dir.join(record.dir_name()),
            budget,
            log: None,
            out: VecDeque::new(),
            day: Day::new(record, budget),
            counts: Counts::default(),
            counted: now,
            lost: Lost::new(),
            written_on: None,
            written_at: now,
            last_before: None,
        };
        let quarter = s.settings.max_bytes / 4;
        Self {
            s,
            streams: [
                stream(Record::Changes, quarter * 3),
                stream(Record::Rest, quarter),
            ],
            taken: 0,
            closed: Vec::new(),
            started: now,
            head_told: None,
            cleaned: None,
            clock_unsure: false,
            said_end: false,
        }
    }

    /// Waits for work. Returns whether the server ends.
    fn wait(&self, failures: u32) -> bool {
        let t = self.s.timing;
        let mut q = lock(&self.s.queue);
        let ready = &self.s.ready;
        if failures > 0 {
            let pause = t.again.0 * 2u32.saturating_pow(failures.min(16) - 1);
            q = ready
                .wait_timeout_while(q, pause.min(t.again.1), |q| !q.stop)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            return q.stop;
        }
        if self.streams[0].log.is_none() {
            // The first round opens the files.
            return q.stop;
        }
        q = ready
            .wait_timeout_while(q, t.tick, |q| !q.stop && q.entries.is_empty())
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        if !self.s.settings.strict && !q.entries.is_empty() {
            q = ready
                .wait_timeout_while(q, t.collect, |q| !q.stop && q.entries.len() < QUEUE / 8)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        q.stop
    }

    fn is_done(&self) -> bool {
        self.said_end && lock(&self.s.queue).entries.is_empty()
    }

    fn round(&mut self, stop: bool, names: Option<&dyn Names>) -> Result<()> {
        let now = self.s.clock.now();
        for s in &mut self.streams {
            s.day.begin(now);
        }
        self.open()?;
        // What a failure left behind goes first: its numbers are given.
        self.flush()?;
        loop {
            let batch: Vec<Entry> = {
                let mut q = lock(&self.s.queue);
                for (kind, (n, since)) in std::mem::take(&mut q.lost) {
                    let lost = &mut self.streams[stream_of(kind)].lost;
                    lost.entry(kind).or_insert((0, since)).0 += n;
                }
                let n = q.entries.len().min(BATCH);
                q.entries.drain(..n).collect()
            };
            if batch.is_empty() {
                break;
            }
            self.taken += u64::try_from(batch.len()).unwrap_or(0);
            for e in batch {
                self.take(e, names);
            }
            self.flush()?;
        }
        self.look_at_what_is_due(stop, names);
        if stop && !self.said_end {
            let now = self.s.clock.now();
            for i in 0..2 {
                self.put(i, &AuditEvent::new(EventKind::Ended, now));
            }
            self.said_end = true;
        }
        self.flush()?;
        self.clean()?;
        lock(&self.s.status).sample.crowded = self.streams[0].day.is_crowded();
        self.tell_heads(stop);
        Ok(())
    }

    /// Opens the files, at the start and as long as that fails.
    fn open(&mut self) -> Result<()> {
        if self.streams.iter().all(|s| s.log.is_some()) {
            return Ok(());
        }
        let mut found = Vec::new();
        let mut logs = Vec::new();
        for s in &self.streams {
            crate::datasets::private_dir(&s.path)?;
            nerofs_nfs::secure_file::check_private_dir(&s.path)?;
            let dir = FsDir::create(&s.path)?;
            let (log, f) = ChainLog::open(dir, self.s.dataset, s.number, Box::new(OsRng))?;
            logs.push(log);
            found.push(f);
        }
        let now = self.s.clock.now();
        let last: Vec<Option<AuditEvent>> = found
            .iter()
            .map(|f| AuditEvent::decode(f.last_events.last()?).ok())
            .collect();
        let newest = last.iter().flatten().map(|e| e.at).max();
        self.clock_unsure =
            newest.is_some_and(|t| now.secs().saturating_sub(t.secs()).abs() > CLOCK_JUMP);
        for (i, ((log, f), last)) in logs.into_iter().zip(&found).zip(&last).enumerate() {
            let orderly = f.last_events.is_empty()
                || (!f.cut && last.as_ref().is_some_and(|e| e.kind == EventKind::Ended));
            self.streams[i].log = Some(log);
            self.streams[i].last_before = newest;
            if f.damaged {
                tracing::error!(
                    dataset = %self.s.name, record = self.streams[i].number,
                    "a part of the record of changes is damaged"
                );
                lock(&self.s.status).sample.damaged = true;
            }
            let event = AuditEvent {
                since: newest.filter(|_| !orderly),
                bytes: Some(f.unread).filter(|n| *n > 0),
                text: f.damaged.then(|| "damaged".to_owned()),
                ..AuditEvent::new(EventKind::Started, now)
            };
            self.put(i, &event);
        }
        Ok(())
    }

    /// Names of a domain that is being erased leave the memory. `again`: events have been waiting since the last look, so
    /// there may be some that came while the domain was closed.
    fn look_at_domains(&mut self, names: Option<&dyn Names>, again: bool) {
        let Some(names) = names else { return };
        let closed = names.closed_domains();
        // Not known after an erase that went wrong: then they go too.
        let grown = closed
            .as_ref()
            .map_or(true, |c| c.len() > self.closed.len());
        if grown {
            lock(&self.s.known).clear();
            for s in &mut self.streams {
                s.counts.forget_names();
            }
        }
        match closed {
            Ok(closed) => {
                if grown || (again && !closed.is_empty()) {
                    self.s.forget_queued(Some(&closed));
                }
                self.closed = closed;
            }
            Err(_) => self.s.forget_queued(None),
        }
    }

    /// Gives an event its number and puts it before the disk.
    fn put(&mut self, stream: usize, event: &AuditEvent) {
        let s = &mut self.streams[stream];
        s.out.push_back(event.encode());
    }

    fn next_number(&self, stream: usize) -> u64 {
        let s = &self.streams[stream];
        let next = s.log.as_ref().map_or(0, |l| l.head().next_event);
        next.saturating_add(u64::try_from(s.out.len()).unwrap_or(0))
    }

    fn take(&mut self, e: Entry, names: Option<&dyn Names>) {
        let p = match e {
            Entry::Note(e) => return self.put(stream_of(e.kind), &e),
            Entry::Summary(c) => return self.put_summary(&c, names),
            Entry::File(p) => *p,
        };
        let i = stream_of(p.kind);
        let event = self.event(i, &p, names);
        let event = event.encode();
        if self.streams[i].day.takes(&p, size_in_file(&event)) {
            self.streams[i].out.push_back(event);
        } else {
            self.streams[i].counts.add(&p);
        }
    }

    fn event(&self, stream: usize, p: &Pending, names: Option<&dyn Names>) -> AuditEvent {
        let place = p.place.as_ref();
        let number = self.next_number(stream);
        let (name, part) = self.name(stream, number, NamePlace::First, place, names);
        let (to_name, to_part) = self.name(stream, number, NamePlace::Second, p.to.as_ref(), names);
        AuditEvent {
            export: Some(p.who.export.clone()),
            uid: Some(p.who.uid),
            gid: Some(p.who.gid),
            claimed_uid: p.who.claimed_uid,
            address: Some(p.who.address),
            caller: p.who.caller.as_deref().map(str::to_owned),
            inode: p.inode,
            folder: place.map(|p| p.folder),
            to_folder: p.to.as_ref().map(|p| p.folder),
            replaced: p.replaced.map(|g| g.ino),
            name,
            to_name,
            partial: part || to_part,
            mode: p.set.mode,
            owner: p.set.uid,
            group: p.set.gid,
            size: p.set.size,
            bytes: Some(p.bytes).filter(|n| *n > 0),
            reason: p.reason,
            what: p.what,
            ..AuditEvent::new(p.kind, p.at)
        }
    }

    /// The newest name of something that a call named only by its inode.
    fn place_of(&self, ino: InodeId, names: Option<&dyn Names>) -> Option<FullPlace> {
        let Name { folder, name } = lock(&self.s.known).any(ino)?;
        let of = names.and_then(|n| n.names_of(folder).ok());
        Some(FullPlace { folder, of, name })
    }

    /// The path for the record, and whether folders are missing in it.
    fn name(
        &self,
        stream: usize,
        event: u64,
        which: NamePlace,
        place: Option<&FullPlace>,
        names: Option<&dyn Names>,
    ) -> (Option<EventName>, bool) {
        let (Some(place), Some(names)) = (place, names) else {
            return (None, false);
        };
        let Some(of) = place.of else {
            return (None, false);
        };
        let (path, partial) = self.path(place, names);
        let context = NameContext {
            dataset: self.s.dataset,
            stream: self.streams[stream].number,
            event,
            place: which,
        };
        match names.event_name(&path, of, &context) {
            Ok(n) => (n, partial),
            Err(e) => {
                tracing::warn!(
                    dataset = %self.s.name, error = %e, "a name is missing in the record of changes"
                );
                (None, false)
            }
        }
    }

    fn path(&self, place: &FullPlace, names: &dyn Names) -> (Vec<u8>, bool) {
        let mut parts = vec![place.name.clone()];
        let mut len = place.name.len();
        let mut at = place.folder;
        while at != InodeId::ROOT {
            let known = lock(&self.s.known).folder(at);
            let found = known.unwrap_or_else(|| {
                let found = names.folder_name(at).ok().flatten();
                let mut known = lock(&self.s.known);
                match &found {
                    Some((folder, name)) => known.learn(*folder, name, at, true),
                    None => known.not_found(at),
                }
                let name = |(folder, name): (_, Vec<u8>)| Name {
                    folder,
                    name: name.into(),
                };
                found.map(name)
            });
            let Some(n) = found.filter(|_| parts.len() < MOST_FOLDERS && len <= MAX_NAME) else {
                return (place.name.to_vec(), true);
            };
            len += n.name.len() + 1;
            parts.push(n.name);
            at = n.folder;
        }
        let mut path = Vec::with_capacity(len + 1);
        for part in parts.iter().rev() {
            path.push(b'/');
            path.extend_from_slice(part);
        }
        (path, false)
    }

    /// Summaries, counts, lost events and signs of life whose time has come.
    fn look_at_what_is_due(&mut self, stop: bool, names: Option<&dyn Names>) {
        let (now, mono) = (self.s.clock.now(), self.s.clock.monotonic());
        let t = self.s.timing;
        let due: Vec<_> = self
            .s
            .tallies
            .iter()
            .flat_map(|tally| lock(tally).due((!stop).then_some(mono), t.pauses))
            .collect();
        for c in due {
            self.put_summary(&c, names);
        }
        for i in 0..2 {
            let st = &mut self.streams[i];
            let pause = if st.day.has_many_counts() {
                HOUR
            } else {
                t.counts
            };
            if stop || mono.saturating_duration_since(st.counted) >= pause {
                st.counted = mono;
                for c in st.counts.take() {
                    let e = self.together(i, c, names).encode();
                    self.streams[i].day.counted(size_in_file(&e));
                    self.streams[i].out.push_back(e);
                }
            }
        }
        for i in 0..2 {
            for (kind, (count, since)) in std::mem::take(&mut self.streams[i].lost) {
                let e = AuditEvent {
                    what: Some(kind),
                    count: Some(count),
                    since: Some(since),
                    ..AuditEvent::new(EventKind::Lost, now)
                };
                self.put(i, &e);
            }
        }
        let changes = &self.streams[0];
        if changes.out.is_empty() && mono.saturating_duration_since(changes.written_at) >= t.quiet {
            self.put(0, &AuditEvent::new(EventKind::Quiet, now));
        }
    }

    fn put_summary(&mut self, c: &Counted, names: Option<&dyn Names>) {
        let i = stream_of(c.same.kind);
        let e = self.summary(c, names).encode();
        if self.streams[i].day.takes_summary(c, size_in_file(&e)) {
            self.streams[i].out.push_back(e);
        } else {
            self.streams[i].counts.add_summary(c);
        }
    }

    fn summary(&self, c: &Counted, names: Option<&dyn Names>) -> AuditEvent {
        let (inode, folder) = match c.same.thing {
            super::Thing::Inode(i) => (Some(i), None),
            super::Thing::Name(f, _) => (None, Some(f)),
        };
        let stream = stream_of(c.same.kind);
        let place = inode.and_then(|i| self.place_of(i, names));
        let number = self.next_number(stream);
        let (name, partial) = self.name(stream, number, NamePlace::First, place.as_ref(), names);
        AuditEvent {
            export: Some(c.who.export.clone()),
            uid: Some(c.who.uid),
            gid: Some(c.who.gid),
            claimed_uid: c.who.claimed_uid,
            address: Some(c.who.address),
            caller: c.who.caller.as_deref().map(str::to_owned),
            inode,
            folder: folder.or(place.map(|p| p.folder)),
            name,
            partial,
            count: Some(c.count),
            bytes: Some(c.bytes).filter(|n| *n > 0),
            since: Some(c.since),
            reason: c.reason,
            what: c.same.what,
            ..AuditEvent::new(c.same.kind, c.last)
        }
    }

    fn together(&self, stream: usize, t: Together, names: Option<&dyn Names>) -> AuditEvent {
        let number = self.next_number(stream);
        let [first, last] = &t.names;
        let (name, part) = self.name(stream, number, NamePlace::First, first.as_ref(), names);
        let (to_name, to_part) = self.name(stream, number, NamePlace::Second, last.as_ref(), names);
        AuditEvent {
            uid: t.who.map(|w| w.0),
            address: t.who.map(|w| w.1),
            folder: t.folder,
            name,
            to_name,
            partial: part || to_part,
            count: Some(t.count),
            bytes: Some(t.bytes).filter(|n| *n > 0),
            since: Some(t.since),
            what: t.what.or(Some(t.kind)),
            ..AuditEvent::new(t.kind, t.last)
        }
    }

    /// Writes what has a number, and tells those who wait.
    fn flush(&mut self) -> Result<()> {
        let today = self.s.clock.now().secs().div_euclid(86_400);
        for s in &mut self.streams {
            let Some(log) = &mut s.log else { continue };
            while !s.out.is_empty() {
                if let Some(room) = log.dir().host_room()?
                    && (room.avail_bytes < room.reserve_bytes() + 2 * MAX_FRAME as u64
                        || room.avail_files < room.reserve_files())
                {
                    return Err(Error::new(
                        ErrorKind::NoSpace,
                        "the disk of the record is full",
                    ));
                }
                let full = log
                    .current()
                    .is_some_and(|(_, len)| len >= self.s.timing.segment);
                if full || s.written_on.is_some_and(|d| d != today) {
                    log.end_segment();
                }
                let mut len = frame_len([]);
                let mut n = 0;
                for e in &s.out {
                    len = len.saturating_add(4 + e.len());
                    if len > MAX_FRAME && n > 0 {
                        break;
                    }
                    n += 1;
                }
                let (frame, _) = s.out.make_contiguous().split_at(n);
                log.append(frame)?;
                s.out.drain(..n);
                s.written_on = Some(today);
                s.written_at = self.s.clock.monotonic();
            }
        }
        let taken = self.taken;
        self.s.progress.send_if_modified(|p: &mut Progress| {
            let newer = p.durable < taken;
            p.durable = taken;
            newer
        });
        Ok(())
    }

    /// Removes what is too old or too much, every five minutes.
    fn clean(&mut self) -> Result<()> {
        let mono = self.s.clock.monotonic();
        let runs = mono.saturating_duration_since(self.started);
        let due = |last: Option<MonoInstant>, every| {
            last.is_none_or(|l| mono.saturating_duration_since(l) >= every)
        };
        if !due(self.cleaned, self.s.timing.clean) {
            return Ok(());
        }
        let now = self.s.clock.now();
        let keep = DAY * self.s.settings.keep_days;
        let by_age = !self.clock_unsure || runs >= DAY;
        let mut short = false;
        for i in 0..2 {
            let s = &mut self.streams[i];
            let Some(log) = &mut s.log else { continue };
            let current = log.current().map(|(n, _)| n);
            let mut files = Vec::new();
            for n in chain_segments(log.dir())? {
                let path = s.path.join(chain_name(n));
                let meta = std::fs::metadata(&path).map_err(|e| {
                    Error::new(ErrorKind::Io, "cannot look at a segment").with_source(e)
                })?;
                // The time of its last event.
                let changed = std::os::unix::fs::MetadataExt::mtime(&meta);
                files.push((n, meta.len(), changed));
            }
            let mut size: u64 = files.iter().map(|f| f.1).sum();
            let kept = i64::try_from(keep.as_secs()).unwrap_or(i64::MAX);
            let too_old = |changed: i64| now.secs().saturating_sub(changed) > kept;
            let mut gone = 0u64;
            let mut last_gone = None;
            for &(n, len, changed) in &files {
                if Some(n) == current || !(size > s.budget || (by_age && too_old(changed))) {
                    break;
                }
                size = size.saturating_sub(len);
                gone += 1;
                last_gone = Some((n, changed));
            }
            if let Some((n, changed)) = last_gone {
                log.retire(n.saturating_add(1))?;
                let e = AuditEvent {
                    count: Some(gone),
                    since: Timestamp::new(changed, 0),
                    ..AuditEvent::new(EventKind::Retired, now)
                };
                s.out.push_back(e.encode());
            }
            // Full, something was removed, and what is left does not reach back as far as was asked for.
            let left = files
                .iter()
                .find(|f| last_gone.is_none_or(|(n, _)| f.0 > n));
            short |= size + 2 * self.s.timing.segment > s.budget
                && left.is_some_and(|&(n, _, changed)| {
                    n > 1 && now.secs().saturating_sub(changed) < kept - 86_400
                });
        }
        lock(&self.s.status).sample.short = short;
        self.flush()?;
        self.cleaned = Some(mono);
        Ok(())
    }

    /// The newest number and hash go to the system log: with a copy of it elsewhere, a record that was written anew or
    /// cut can be told.
    fn tell_heads(&mut self, stop: bool) {
        let mono = self.s.clock.monotonic();
        let heads = [0, 1].map(|i| self.streams[i].log.as_ref().map(ChainLog::head));
        lock(&self.s.status).heads = heads;
        let due = |l: MonoInstant| mono.saturating_duration_since(l) >= HOUR;
        if !(stop || self.head_told.is_none_or(due)) {
            return;
        }
        self.head_told = Some(mono);
        for (s, head) in self.streams.iter().zip(heads) {
            let Some(head) = head else { continue };
            tracing::info!(
                target: "audit",
                event = "record_head",
                dataset = %self.s.name,
                record = s.number,
                head = %head_text(&head),
                "head of the record of changes"
            );
        }
    }
}

/// What an event takes in the file.
fn size_in_file(encoded: &[u8]) -> u64 {
    u64::try_from(encoded.len())
        .unwrap_or(u64::MAX)
        .saturating_add(4)
}

/// A head as the system log has it, and as `nerofs audit verify` takes it: `record:number:hash`.
pub(crate) fn head_text(head: &Head) -> String {
    use std::fmt::Write as _;
    let hex = |start: String, bytes: &[u8]| {
        bytes.iter().fold(start, |mut out, b| {
            // Writing to a String cannot fail.
            let _ = write!(out, "{b:02x}");
            out
        })
    };
    let log = hex(String::new(), &head.log);
    hex(format!("{log}:{}:", head.next_event), &head.hash)
}
