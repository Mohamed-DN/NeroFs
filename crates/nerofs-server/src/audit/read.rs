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
    ChainHeader, ChainReader, ChainReport, MAX_SEGMENT, Segment, chain_name, chain_segments,
};
use nerofs_journal::dir::FsDir;

use super::{Names, Record, Recorder};

/// So long one request looks. What it has found by then is the answer, and the next one goes on from there.
const LOOK: Duration = Duration::from_secs(2);

/// What is asked for. Everything that is `None` or empty matches all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditQuery {
    /// Only events before this number: where the last page ended.
    pub before: Option<u64>,
    /// Not older.
    pub since: Option<Timestamp>,
    /// Not newer.
    pub until: Option<Timestamp>,
    /// The user whose rights counted, or that the client named.
    pub uid: Option<u32>,
    /// These kinds.
    pub kinds: Vec<EventKind>,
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

/// The bytes of a segment; `None` if it has just been removed for its age.
fn read_segment(dir: &Path, number: u64) -> Result<Option<Vec<u8>>> {
    let failed = |e| Error::new(ErrorKind::Io, "cannot read the record").with_source(e);
    let file = match File::open(dir.join(chain_name(number))) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(failed(e)),
    };
    let mut bytes = Vec::new();
    let most = u64::try_from(MAX_SEGMENT).unwrap_or(u64::MAX);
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

impl AuditQuery {
    /// Everything but the names.
    fn matches(&self, e: &AuditEvent) -> bool {
        self.since.is_none_or(|t| e.at >= t)
            && self.until.is_none_or(|t| e.at <= t)
            && self
                .uid
                .is_none_or(|u| e.uid == Some(u) || e.claimed_uid == Some(u))
            && (self.kinds.is_empty() || self.kinds.contains(&e.kind))
            && self
                .inode
                .is_none_or(|i| [e.inode, e.replaced, e.folder, e.to_folder].contains(&Some(i)))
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
        let names = self.shared.names.upgrade();
        let (dir, numbers) = self.segments(record)?;
        let began = Instant::now();
        let mut page = AuditPage::default();
        let mut after: Option<ChainHeader> = None;
        let mut last_seen = None;
        for n in numbers.into_iter().rev() {
            let Some(bytes) = read_segment(&dir, n)? else {
                break;
            };
            let Ok((header, _)) = ChainHeader::decode(&bytes) else {
                continue;
            };
            if query.before.is_some_and(|b| header.first_event >= b) {
                after = Some(header);
                continue;
            }
            let Ok(segment) = Segment::read(&bytes) else {
                continue;
            };
            // Behind the end that the next segment names, nothing was ever reported as written.
            let end = after
                .filter(|h| h.previous.segment == n)
                .and_then(|h| usize::try_from(h.previous.len).ok())
                .unwrap_or(usize::MAX);
            after = Some(segment.header);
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
                        && (page.lines.len() >= query.limit || began.elapsed() >= LOOK)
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
                    if query
                        .name
                        .as_ref()
                        .is_none_or(|w| holds(&line.name, w) || holds(&line.to_name, w))
                    {
                        page.lines.push(line);
                    }
                }
            }
        }
        Ok(page)
    }

    /// Reads one record from its oldest part on and looks whether everything follows. `stop` ends it early.
    ///
    /// # Errors
    ///
    /// The record cannot be read, or `stop`.
    pub fn verify(&self, record: Record, stop: &dyn Fn() -> bool) -> Result<ChainReport> {
        let (dir, numbers) = self.segments(record)?;
        let mut reader = ChainReader::new();
        for n in numbers {
            if stop() {
                return Err(Error::new(ErrorKind::Unavailable, "the server stops"));
            }
            if let Some(bytes) = read_segment(&dir, n)? {
                reader.push(n, &bytes);
            }
        }
        Ok(reader.finish())
    }
}
