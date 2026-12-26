// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Reading the record, newest first, and looking whether it is whole.

use std::fs::File;
use std::io::Read;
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
/// are missing, a start after a hard stop, a line that cannot be read, and events that were counted together, of which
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
        let (dir, mut numbers) = self.segments(record)?;
        let began = Instant::now();
        let mut page = AuditPage::default();
        let mut after: Option<ChainHeader> = None;
        if let Some(before) = query.before {
            let older = begin_before(&dir, &numbers, before)?;
            if let Some(n) = numbers.get(older) {
                after = read_header(&dir, *n)?;
            }
            numbers.truncate(older);
        }
        let mut last_seen = None;
        let mut size = 0;
        let mut looked = None;
        for n in numbers.into_iter().rev() {
            // Also a part without anything to show takes its time. The next look begins before the last one.
            if let Some(first) = looked.filter(|_| began.elapsed() >= look) {
                page.next = Some(first);
                return Ok(page);
            }
            let Some(bytes) = read_segment(&dir, n)? else {
                break;
            };
            let Ok(segment) = Segment::read(&bytes) else {
                continue;
            };
            // Behind the end that the next segment names, nothing was ever reported as written.
            let end = after
                .filter(|h| h.previous.segment == n)
                .and_then(|h| usize::try_from(h.previous.len).ok())
                .unwrap_or(usize::MAX);
            after = Some(segment.header);
            looked = Some(segment.header.first_event);
            for frame in segment.frames.iter().rev() {
                if frame.bytes.end > end {
                    continue;
                }
                let numbered = (frame.first_event..).zip(&frame.events);
                for (number, place) in numbered.collect::<Vec<_>>().into_iter().rev() {
                    if query.before.is_some_and(|b| number >= b) {
                        continue;
                    }
                    // One at least, so that the next look begins further back.
                    if last_seen.is_some()
                        && (page.lines.len() >= query.limit
                            || size >= PAGE
                            || began.elapsed() >= look)
                    {
                        page.next = last_seen;
                        return Ok(page);
                    }
                    last_seen = Some(number);
                    let bytes = bytes.get(place.clone()).unwrap_or_default();
                    // The names of the others need not be opened.
                    let event = AuditEvent::decode(bytes).ok();
                    if event.as_ref().is_some_and(|e| !query.matches(e)) {
                        continue;
                    }
                    let line = self.line(record, number, bytes, names.as_deref());
                    if query.takes(&line) {
                        size += line.size();
                        page.lines.push(line);
                    }
                }
            }
        }
        Ok(page)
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
