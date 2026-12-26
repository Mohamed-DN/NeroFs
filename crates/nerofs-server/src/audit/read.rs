// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Reading the record, newest first, and looking whether it is whole.

use std::fs::File;
use std::io::Read;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nerofs_core::audit::{AuditEvent, EventKind, NameContext, NamePlace};
use nerofs_core::id::InodeId;
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::chain::{
    ChainHeader, ChainReader, ChainReport, HEADER_LEN, Head, MAX_SEGMENT, Segment, chain_name,
    chain_segments,
};
use nerofs_journal::dir::FsDir;

use super::{Names, Record, Recorder};

/// So long one request looks. What it has found by then is the answer, and the next one goes on from there.
const LOOK: Duration = Duration::from_secs(2);
/// A page ends when its names and texts have so many bytes: the longest names would make a very large answer.
const PAGE: usize = 256 * 1024;
/// Where the SMB bridge moves what somebody deletes.
const BIN: &[u8] = b"/.nerosmb-deleted/";

/// What is asked for. Everything that is `None` or empty matches all.
///
/// An answer also has what may hide something that was asked for, or "nothing there" would say too much: events that
/// are missing, a damaged part, a start after a hard stop, a line that cannot be read, and events that were counted together, of which
/// only the first and the last name are known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditQuery {
    /// Only events before this number: where the last page ended.
    pub before: Option<u64>,
    /// Not older. What stands for some time counts with all of it.
    pub since: Option<Timestamp>,
    /// Not newer.
    pub until: Option<Timestamp>,
    /// The user whose rights counted, or that the client named.
    pub uid: Option<u32>,
    /// These kinds. If there are none, all but the signs of life.
    pub kinds: Vec<EventKind>,
    /// Beside `kinds`, renames that made something disappear: into the bin of the SMB bridge, or over another file.
    pub gone: bool,
    /// This file or folder.
    pub inode: Option<InodeId>,
    /// These bytes are in one of its names, in upper or lower case.
    pub name: Option<Vec<u8>>,
    /// At most so many events.
    pub limit: usize,
}

/// A name in the record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ShownName {
    /// None was recorded.
    #[default]
    None,
    /// The name. It comes from a client: it may hold anything.
    Known(Vec<u8>),
    /// Its key was erased.
    Erased,
    /// It is damaged, or was moved here from another event.
    Damaged,
}

/// An event that was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLine {
    /// Its number in the record.
    pub number: u64,
    /// What it says; `None` if a newer NeroFS wrote it or it is damaged.
    pub event: Option<AuditEvent>,
    /// Its first name.
    pub name: ShownName,
    /// The new name of a rename.
    pub to_name: ShownName,
}

/// Some events, newest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditPage {
    /// The events.
    pub lines: Vec<AuditLine>,
    /// Where to go on, as [`AuditQuery::before`]; `None` at the end.
    pub next: Option<u64>,
}

/// Whether a record once ended as somebody says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadSeen {
    /// It did.
    Found,
    /// It is the same record, without that end.
    Missing,
    /// That was another record.
    OtherRecord,
}

/// The bytes of a segment; `None` if it has just been removed for its age.
fn read_segment(dir: &Path, number: u64) -> Result<Option<Vec<u8>>> {
    read_start(dir, number, MAX_SEGMENT)
}

/// The header of a segment; `None` if it is damaged or gone.
fn read_header(dir: &Path, number: u64) -> Result<Option<ChainHeader>> {
    let bytes = read_start(dir, number, HEADER_LEN)?.unwrap_or_default();
    Ok(ChainHeader::decode(&bytes).ok().map(|(h, _)| h))
}

/// So many of `numbers`, from the oldest on, begin before the event `before`. Reads a few headers, however long the
/// record is.
fn begin_before(dir: &Path, numbers: &[u64], before: u64) -> Result<usize> {
    let (mut low, mut high) = (0, numbers.len());
    while low < high {
        let middle = low + (high - low) / 2;
        // A damaged header says nothing: the next one that can be read decides.
        let mut found = None;
        for (i, n) in numbers.iter().enumerate().take(high).skip(middle) {
            if let Some(h) = read_header(dir, *n)? {
                found = Some((i, h.first_event));
                break;
            }
        }
        match found {
            Some((i, first)) if first < before => low = i + 1,
            _ => high = middle,
        }
    }
    Ok(low)
}

fn read_start(dir: &Path, number: u64, most: usize) -> Result<Option<Vec<u8>>> {
    let failed = |e| Error::new(ErrorKind::Io, "cannot read the record").with_source(e);
    let file = match File::open(dir.join(chain_name(number))) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(failed(e)),
    };
    let mut bytes = Vec::new();
    let most = u64::try_from(most).unwrap_or(u64::MAX);
    file.take(most).read_to_end(&mut bytes).map_err(failed)?;
    Ok(Some(bytes))
}

fn holds(name: &ShownName, wanted: &[u8]) -> bool {
    let ShownName::Known(name) = name else {
        return false;
    };
    wanted.is_empty()
        || name
            .windows(wanted.len())
            .any(|w| w.eq_ignore_ascii_case(wanted))
}

fn in_bin(name: &ShownName) -> bool {
    holds(name, BIN)
}

impl AuditLine {
    /// Whether it is a rename by which somebody deleted something at the SMB bridge.
    #[must_use]
    pub fn into_bin(&self) -> bool {
        let renamed = self
            .event
            .as_ref()
            .is_some_and(|e| e.kind == EventKind::Renamed);
        renamed && in_bin(&self.to_name) && !in_bin(&self.name)
    }

    fn size(&self) -> usize {
        let name = |n: &ShownName| match n {
            ShownName::Known(n) => n.len(),
            _ => 0,
        };
        let texts = self.event.as_ref().map_or(0, |e| {
            let all = [&e.text, &e.caller, &e.export];
            all.into_iter().flatten().map(String::len).sum()
        });
        name(&self.name) + name(&self.to_name) + texts
    }
}

/// Whether it stands for some calls of different things: whoever they were, they do not have a line of their own.
fn is_bundle(e: &AuditEvent) -> bool {
    use EventKind as K;
    let of_files = match e.kind {
        K::Created | K::FolderCreated | K::SpecialCreated | K::Linked | K::Deleted => true,
        K::FolderDeleted | K::Renamed | K::Changed | K::Written | K::Read | K::Refused => true,
        K::AdminStarted | K::AdminEnded | K::Started | K::Ended | K::Quiet | K::Lost => false,
        K::Retired | K::RecordRead => false,
    };
    // Calls for one thing have the share.
    of_files && e.count.is_some() && e.export.is_none()
}

impl AuditQuery {
    fn asks_for(&self, kind: EventKind) -> bool {
        if self.kinds.is_empty() && !self.gone {
            return kind != EventKind::Quiet;
        }
        self.kinds.contains(&kind) || (self.gone && kind == EventKind::Renamed)
    }

    /// Whether something that is asked for can be missing here.
    fn is_gap(&self, e: &AuditEvent) -> bool {
        match e.kind {
            EventKind::Lost => e.what.is_none_or(|k| self.asks_for(k)),
            EventKind::Started => e.since.is_some() || e.text.is_some(),
            _ => false,
        }
    }

    /// Whether a line is asked for, now that its names are known.
    fn takes(&self, line: &AuditLine) -> bool {
        let hides = |e: &AuditEvent| self.is_gap(e) || is_bundle(e);
        if line.event.as_ref().is_none_or(hides) {
            return true;
        }
        let named = self
            .name
            .as_ref()
            .is_none_or(|w| holds(&line.name, w) || holds(&line.to_name, w));
        let only_if_gone = self.gone
            && line.event.as_ref().is_some_and(|e| {
                e.kind == EventKind::Renamed
                    && !self.kinds.contains(&e.kind)
                    && e.replaced.is_none()
            });
        named && (!only_if_gone || line.into_bin())
    }

    /// Everything but the names.
    fn matches(&self, e: &AuditEvent) -> bool {
        let from = e.since.map_or(e.at, |t| t.min(e.at));
        if self.since.is_some_and(|t| e.at < t) || self.until.is_some_and(|t| from > t) {
            return false;
        }
        let bundle = is_bundle(e);
        let user = |u| e.uid == Some(u) || e.claimed_uid == Some(u) || (bundle && e.uid.is_none());
        let things = [e.inode, e.replaced, e.folder, e.to_folder];
        self.is_gap(e)
            || (self.asks_for(e.kind)
                && self.uid.is_none_or(user)
                && self
                    .inode
                    .is_none_or(|i| bundle || things.contains(&Some(i))))
    }
}

/// The events of a segment up to `end`, with their numbers.
fn events(segment: &Segment, end: usize) -> Vec<(u64, Range<usize>)> {
    let frames = segment.frames.iter().filter(|f| f.bytes.end <= end);
    frames
        .flat_map(|f| (f.first_event..).zip(f.events.iter().cloned()))
        .collect()
}

/// The oldest event that has the number `from` or a higher one, and its time.
fn event_from(dir: &Path, numbers: &[u64], from: u64) -> Result<Option<Seen>> {
    let begin = begin_before(dir, numbers, from.saturating_add(1))?.saturating_sub(1);
    for n in numbers.iter().skip(begin) {
        let bytes = read_segment(dir, *n)?.unwrap_or_default();
        let Ok(segment) = Segment::read(&bytes) else {
            continue;
        };
        let mut all = events(&segment, usize::MAX).into_iter();
        if let Some((number, place)) = all.find(|(n, _)| *n >= from) {
            let event = AuditEvent::decode(bytes.get(place).unwrap_or_default());
            return Ok(Some((number, event.ok().map(|e| e.at))));
        }
    }
    Ok(None)
}

/// The number of an event, and its time if it can be read.
type Seen = (u64, Option<Timestamp>);

/// A page while it is made.
struct Walk<'a> {
    query: &'a AuditQuery,
    look: Duration,
    began: Instant,
    page: AuditPage,
    /// Of its names and texts.
    size: usize,
    /// The number of the last event that is done with.
    last_seen: Option<u64>,
    /// The event behind the one that is looked at.
    newer: Option<Seen>,
}

impl Walk<'_> {
    /// One event at least is looked at, so that the next look begins further back.
    fn is_full(&self) -> bool {
        self.last_seen.is_some()
            && (self.page.lines.len() >= self.query.limit
                || self.size >= PAGE
                || self.began.elapsed() >= self.look)
    }

    fn end(mut self) -> AuditPage {
        self.page.next = self.last_seen;
        self.page
    }

    fn take(&mut self, line: AuditLine) {
        self.size += line.size();
        self.page.lines.push(line);
    }

    /// A page that begins at a number does not know what is behind it. That costs a look only if `number` does not
    /// come just before.
    fn begin(&mut self, number: u64, dir: &Path, numbers: &[u64]) -> Result<()> {
        let from = self.query.before.filter(|b| *b > number + 1);
        if let (None, Some(from)) = (self.newer, from) {
            self.newer = event_from(dir, numbers, from)?;
        }
        Ok(())
    }

    /// Numbers are missing from `number` on, up to the newer event: a part of the record is damaged or gone. `since` is
    /// the time of the event before. Nobody knows what they were, so they answer every question about that time.
    fn hole(&mut self, number: u64, since: Option<Timestamp>) {
        self.last_seen = Some(number);
        let until = self.newer.and_then(|(_, at)| at).or(since);
        let q = self.query;
        if q.since.is_some_and(|t| until.is_some_and(|u| u < t))
            || q.until.is_some_and(|t| since.is_some_and(|s| s > t))
        {
            return;
        }
        self.take(AuditLine {
            number,
            event: until.map(|at| AuditEvent {
                since,
                ..AuditEvent::new(EventKind::Lost, at)
            }),
            name: ShownName::None,
            to_name: ShownName::None,
        });
    }
}

impl Recorder {
    /// The directory of a record and the numbers of its segments.
    fn segments(&self, record: Record) -> Result<(PathBuf, Vec<u64>)> {
        let path = self.shared.settings.dir.join(record.dir_name());
        let numbers = chain_segments(&FsDir::new(path.clone())?)?;
        Ok((path, numbers))
    }

    fn line(
        &self,
        record: Record,
        number: u64,
        bytes: &[u8],
        names: Option<&dyn Names>,
    ) -> AuditLine {
        let event = AuditEvent::decode(bytes).ok();
        let shown = |place, name: Option<&nerofs_core::audit::EventName>| {
            let Some(name) = name else {
                return ShownName::None;
            };
            let context = NameContext {
                dataset: self.shared.dataset,
                stream: record.number(),
                event: number,
                place,
            };
            match names.map(|n| n.read_event_name(name, &context)) {
                Some(Ok(Some(n))) => ShownName::Known(n),
                Some(Ok(None)) | None => ShownName::Erased,
                Some(Err(_)) => ShownName::Damaged,
            }
        };
        let of = |f: fn(&AuditEvent) -> Option<&nerofs_core::audit::EventName>| {
            event.as_ref().and_then(f)
        };
        AuditLine {
            number,
            name: shown(NamePlace::First, of(|e| e.name.as_ref())),
            to_name: shown(NamePlace::Second, of(|e| e.to_name.as_ref())),
            event,
        }
    }

    /// Events of one record, newest first. Waits for the disk.
    ///
    /// # Errors
    ///
    /// The record cannot be read. Damage in it is no error: see [`Recorder::verify`].
    pub fn list(&self, record: Record, query: &AuditQuery) -> Result<AuditPage> {
        self.list_for(record, query, LOOK)
    }

    /// The same, looking for so long.
    pub(super) fn list_for(
        &self,
        record: Record,
        query: &AuditQuery,
        look: Duration,
    ) -> Result<AuditPage> {
        let names = self.shared.names.upgrade();
        let (dir, all) = self.segments(record)?;
        let mut numbers = all.as_slice();
        let mut after: Option<ChainHeader> = None;
        if let Some(before) = query.before {
            let mut older = begin_before(&dir, numbers, before)?;
            // Parts without a header may be older than the event, so they are looked at.
            while let Some(n) = numbers.get(older) {
                after = read_header(&dir, *n)?;
                if after.is_some() {
                    break;
                }
                older += 1;
            }
            numbers = numbers.get(..older).unwrap_or_default();
        }
        let mut walk = Walk {
            query,
            look,
            began: Instant::now(),
            page: AuditPage::default(),
            size: 0,
            last_seen: None,
            newer: None,
        };
        let mut looked = None;
        // Whether a part that cannot be read lies behind everything that was seen.
        let mut unread = false;
        for &n in numbers.iter().rev() {
            // Also a part without anything to show takes its time. The next look begins before the last one.
            if let Some(first) = looked.filter(|_| walk.began.elapsed() >= look) {
                walk.page.next = Some(first);
                return Ok(walk.page);
            }
            let Some(bytes) = read_segment(&dir, n)? else {
                break;
            };
            let Ok(segment) = Segment::read(&bytes) else {
                // Not what a power cut leaves of a new part.
                unread |= bytes.len() > HEADER_LEN;
                continue;
            };
            // Behind the end that the next segment names, nothing was ever reported as written.
            let end = after
                .filter(|h| h.previous.segment == n)
                .and_then(|h| usize::try_from(h.previous.len).ok())
                .unwrap_or(usize::MAX);
            after = Some(segment.header);
            looked = Some(segment.header.first_event);
            for (number, place) in events(&segment, end).into_iter().rev() {
                unread = false;
                let bytes = bytes.get(place).unwrap_or_default();
                let event = AuditEvent::decode(bytes).ok();
                let at = event.as_ref().map(|e| e.at);
                if query.before.is_some_and(|b| number >= b) {
                    walk.newer = Some((number, at));
                    continue;
                }
                walk.begin(number, &dir, &all)?;
                if walk.is_full() {
                    return Ok(walk.end());
                }
                // The page before may have ended with this hole.
                let not_told = query.before.is_none_or(|b| b > number + 1);
                if not_told && walk.newer.is_some_and(|(n, _)| n > number + 1) {
                    walk.hole(number + 1, at);
                    if walk.is_full() {
                        return Ok(walk.end());
                    }
                }
                walk.newer = Some((number, at));
                walk.last_seen = Some(number);
                // The names of the others need not be opened.
                if event.as_ref().is_some_and(|e| !query.matches(e)) {
                    continue;
                }
                let line = self.line(record, number, bytes, names.as_deref());
                if query.takes(&line) {
                    walk.take(line);
                }
            }
        }
        if unread {
            walk.begin(0, &dir, &all)?;
            if walk.is_full() {
                return Ok(walk.end());
            }
            let newest = walk.newer.map_or(0, |(n, _)| n.saturating_sub(1));
            walk.hole(newest, None);
        }
        Ok(walk.page)
    }

    /// Reads one record from its oldest part on and looks whether everything follows, and whether it once ended at
    /// `head`. `stop` ends it early.
    ///
    /// # Errors
    ///
    /// The record cannot be read, or `stop`.
    pub fn verify(
        &self,
        record: Record,
        head: Option<&Head>,
        stop: &dyn Fn() -> bool,
    ) -> Result<(ChainReport, Option<HeadSeen>)> {
        let (dir, numbers) = self.segments(record)?;
        let mut reader = ChainReader::new();
        let mut seen = head.map(|_| HeadSeen::OtherRecord);
        let mut look = |s: Option<&Segment>| {
            let (Some(h), Some(s)) = (head, s) else {
                return;
            };
            if s.was_head(h) {
                seen = Some(HeadSeen::Found);
            } else if s.header.log == h.log && seen == Some(HeadSeen::OtherRecord) {
                seen = Some(HeadSeen::Missing);
            }
        };
        for n in numbers {
            if stop() {
                return Err(Error::new(ErrorKind::Unavailable, "the server stops"));
            }
            if let Some(bytes) = read_segment(&dir, n)? {
                look(reader.push(n, &bytes).as_ref());
            }
        }
        let report = reader.finish();
        look(report.last.as_ref());
        Ok((report, seen))
    }
}
