// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The record of who changed what over the admin channel (`plan/phase-3/WP-3-AUDIT.md`, section 7). Only for the
//! administrator, because it names files; and who reads it is in it. `[audit] socket` opens it to the web console, which
//! says for whom it asks: every page of a question is counted, so that who takes over the console cannot take it all at once.

use std::fmt::Write as _;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use hyper::StatusCode;
use nerofs_api::audit::{
    AuditCheck, AuditEntry, AuditFault, AuditFaultKind, AuditGroup, AuditKind, AuditName,
    AuditPage, AuditVerify, Audited, AuditedList, MAX_BY, MAX_EVENTS, groups,
};
use nerofs_api::{Bytes, Job, JobAction, JobResult, path};
use nerofs_core::audit::EventKind;
use nerofs_core::time::Timestamp;
use nerofs_journal::chain::{ChainReport, Fault, Head};

use super::{Answer, Caller, Change, Door, Slot, State, new_job};
use crate::audit::{AuditLine, AuditQuery, HeadSeen, Record, ShownName};
use crate::datasets::AdminDataset;

/// Whoever goes on with the same question within this time is recorded once.
const SAME_READING: Duration = Duration::from_secs(600);

/// Pages that the socket for the web console gives in [`PAGES_TIME`], for all datasets together, and the longest one.
const PAGES: usize = 240;
const PAGES_TIME: Duration = Duration::from_secs(3600);
const PAGE_OF_CONSOLE: usize = 200;

/// A question, and how the record itself tells it.
pub(super) struct Asked {
    record: Record,
    query: AuditQuery,
    /// Who asks, as the web console says.
    by: Option<String>,
    /// Everything but the place in the pages.
    same: String,
    /// The same without the path: names of files are sealed in an encrypted dataset, texts are not.
    told: String,
}

const fn kinds(group: AuditGroup) -> &'static [EventKind] {
    use EventKind as K;
    match group {
        AuditGroup::Made => &[K::Created, K::FolderCreated, K::SpecialCreated, K::Linked],
        AuditGroup::Deleted => &[K::Deleted, K::FolderDeleted],
        AuditGroup::Renamed => &[K::Renamed],
        AuditGroup::Written => &[K::Written],
        AuditGroup::Changed => &[K::Changed],
        AuditGroup::Admin => &[K::AdminStarted, K::AdminEnded],
        AuditGroup::Record => &[
            K::Started,
            K::Ended,
            K::Quiet,
            K::Lost,
            K::Retired,
            K::RecordRead,
        ],
        AuditGroup::Read => &[K::Read],
        AuditGroup::Refused => &[K::Refused],
    }
}

/// The person for whom the web console asks.
pub(super) fn asker(caller: &Caller, value: &str) -> Answer<String> {
    let by = path::decode_name(value)
        .ok()
        .and_then(|n| String::from_utf8(n).ok());
    let fits =
        |by: &String| !by.trim().is_empty() && by.len() <= MAX_BY && !by.contains(char::is_control);
    by.filter(fits)
        .ok_or_else(|| caller.bad_request("by is the name of a person"))
}

/// The parameters, each at most once.
pub(super) fn question(caller: &Caller, query: Option<&str>) -> Answer<Asked> {
    let bad = |why: &str| caller.bad_request(why);
    let mut asked = Asked {
        record: Record::Changes,
        query: AuditQuery {
            limit: 200,
            ..AuditQuery::default()
        },
        by: None,
        same: String::new(),
        told: String::new(),
    };
    let mut seen: Vec<&str> = Vec::new();
    let pairs = query.unwrap_or_default().split('&');
    for pair in pairs.filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if seen.contains(&name) {
            return Err(bad("each parameter is given once"));
        }
        seen.push(name);
        let time = |nanos| {
            let secs = value.parse().ok();
            secs.and_then(|s| Timestamp::new(s, nanos))
                .ok_or_else(|| bad("since and until are Unix seconds"))
        };
        let q = &mut asked.query;
        match name {
            "what" => {
                let all = groups(value).map_err(|e| bad(&e.to_string()))?;
                if all.iter().any(|g| g.is_rest()) {
                    asked.record = Record::Rest;
                }
                q.gone = all.contains(&AuditGroup::Deleted);
                q.kinds = all.iter().flat_map(|g| kinds(*g)).copied().collect();
                // One every five minutes would use up the pages of the console.
                if caller.door == Door::Audit {
                    q.kinds.retain(|k| *k != EventKind::Quiet);
                }
            }
            "since" => q.since = Some(time(0)?),
            "until" => q.until = Some(time(999_999_999)?),
            "uid" => q.uid = Some(value.parse().map_err(|_| bad("uid is a number"))?),
            "path" => {
                let names = path::decode(value).map_err(|e| bad(&e.to_string()))?;
                q.name = Some(names.join(&b'/'));
            }
            "before" => q.before = Some(value.parse().map_err(|_| bad("before is a number"))?),
            "limit" => {
                let limit = value.parse().ok().filter(|n| (1..=MAX_EVENTS).contains(n));
                q.limit = limit.ok_or_else(|| bad("limit is a number from 1 to 1000"))?;
            }
            "by" if caller.door == Door::Audit => asked.by = Some(asker(caller, value)?),
            _ => {
                return Err(bad(
                    "the parameters are what, since, until, uid, path, before and limit",
                ));
            }
        }
        // Writing to a String cannot fail.
        if !matches!(name, "before" | "limit") {
            let _ = write!(asked.same, " {pair}");
            let shown = if name == "path" { "path=..." } else { pair };
            if name != "by" {
                let _ = write!(asked.told, " {shown}");
            }
        }
    }
    if caller.door == Door::Audit {
        if asked.by.is_none() {
            return Err(bad(
                "the parameter by is missing: who reads the record is in it",
            ));
        }
        asked.query.limit = asked.query.limit.min(PAGE_OF_CONSOLE);
    }
    Ok(asked)
}

const fn kind(k: EventKind) -> AuditKind {
    match k {
        EventKind::Created => AuditKind::Created,
        EventKind::FolderCreated => AuditKind::FolderCreated,
        EventKind::SpecialCreated => AuditKind::SpecialCreated,
        EventKind::Linked => AuditKind::Linked,
        EventKind::Deleted => AuditKind::Deleted,
        EventKind::FolderDeleted => AuditKind::FolderDeleted,
        EventKind::Renamed => AuditKind::Renamed,
        EventKind::Changed => AuditKind::Changed,
        EventKind::Written => AuditKind::Written,
        EventKind::AdminStarted => AuditKind::AdminStarted,
        EventKind::AdminEnded => AuditKind::AdminEnded,
        EventKind::Read => AuditKind::Read,
        EventKind::Refused => AuditKind::Refused,
        EventKind::Started => AuditKind::Started,
        EventKind::Ended => AuditKind::Ended,
        EventKind::Quiet => AuditKind::Quiet,
        EventKind::Lost => AuditKind::Lost,
        EventKind::Retired => AuditKind::Retired,
        EventKind::RecordRead => AuditKind::RecordRead,
    }
}

fn shown(name: ShownName) -> AuditName {
    match name {
        ShownName::None => AuditName::None,
        ShownName::Erased => AuditName::Erased,
        ShownName::Damaged => AuditName::Damaged,
        ShownName::Known(bytes) => {
            let parts: Vec<String> = bytes.split(|b| *b == b'/').map(path::encode_name).collect();
            AuditName::Known(parts.join("/"))
        }
    }
}

fn entry(line: AuditLine) -> AuditEntry {
    let into_bin = line.into_bin();
    let wide = |n: u64| Bytes(u128::from(n));
    let mut out = AuditEntry {
        number: line.number.to_string(),
        kind: AuditKind::Unknown,
        at: None,
        since: None,
        count: None,
        bytes: None,
        uid: None,
        gid: None,
        claimed_uid: None,
        address: None,
        caller: None,
        export: None,
        path: shown(line.name),
        to_path: shown(line.to_name),
        replaced: false,
        into_bin,
        mode: None,
        owner: None,
        group: None,
        size: None,
        what: None,
        text: None,
    };
    if let Some(e) = line.event {
        out = AuditEntry {
            kind: kind(e.kind),
            at: Some(e.at.secs()),
            since: e.since.map(Timestamp::secs),
            count: e.count,
            bytes: e.bytes.map(wide),
            uid: e.uid,
            gid: e.gid,
            claimed_uid: e.claimed_uid,
            address: e.address.map(|a| a.to_canonical().to_string()),
            caller: e.caller,
            export: e.export,
            replaced: e.replaced.is_some(),
            mode: e.mode,
            owner: e.owner,
            group: e.group,
            size: e.size.map(wide),
            what: e.what.map(kind),
            text: e.text,
            ..out
        };
    }
    out
}

/// `record:number:hash`, as the server's log names the end of a record.
fn head(text: &str) -> Option<Head> {
    let (log, rest) = text.split_once(':')?;
    let (number, hash) = rest.split_once(':')?;
    Some(Head {
        log: bytes(log)?,
        next_event: number.parse().ok()?,
        hash: bytes(hash)?,
    })
}

fn bytes<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let digits = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let bytes = hex.as_bytes().chunks(2).map(|pair| match pair {
        [a, b] => Some(digits(*a)? << 4 | digits(*b)?),
        _ => None,
    });
    bytes.collect::<Option<Vec<u8>>>()?.try_into().ok()
}

fn fault(f: &Fault) -> AuditFault {
    let new = |kind, segment: Option<u64>, amount| AuditFault {
        kind,
        segment: segment.map(|s| s.to_string()),
        from: None,
        amount,
    };
    match f {
        Fault::Damaged { segment, bytes } => {
            let n = u64::try_from(bytes.len()).ok();
            new(AuditFaultKind::Damaged, Some(*segment), n)
        }
        Fault::NoHeader { segment } => new(AuditFaultKind::Damaged, Some(*segment), None),
        Fault::Broken { segment } => new(AuditFaultKind::Broken, Some(*segment), None),
        Fault::Unread { segment, bytes } => {
            new(AuditFaultKind::CutShort, Some(*segment), Some(*bytes))
        }
        Fault::Missing { events } => AuditFault {
            from: Some(events.start.to_string()),
            ..new(
                AuditFaultKind::Missing,
                None,
                Some(events.end.saturating_sub(events.start)),
            )
        },
    }
}

fn check(record: Record, report: &ChainReport, head: Option<HeadSeen>) -> AuditCheck {
    AuditCheck {
        rest: record == Record::Rest,
        first: report.first_event.map(|n| n.to_string()),
        head: report.head.map(|h| crate::audit::head_text(&h)),
        faults: report.faults.iter().take(MAX_EVENTS).map(fault).collect(),
        faults_total: u64::try_from(report.faults.len()).unwrap_or(u64::MAX),
        head_found: head.map(|h| h == HeadSeen::Found),
        head_of_this: head.map(|h| h != HeadSeen::OtherRecord),
    }
}

pub(super) fn has_record(caller: &Caller, slot: &Slot) -> Answer<()> {
    if slot.dataset.recorder().is_some() {
        return Ok(());
    }
    let name = slot.dataset.name();
    Err(caller.refuse(
        StatusCode::CONFLICT,
        "not_recorded",
        format!("nobody records who changes what in dataset {name}"),
        format!(
            "To begin, add these two lines to /etc/nerofs/nerofs.toml and restart the server. Tell the people \
             concerned:\n  [audit]\n  datasets = [\"{name}\"]"
        ),
    ))
}

impl State {
    pub(super) async fn audit(
        &self,
        caller: &Caller,
        slot: &Arc<Slot>,
        asked: Asked,
    ) -> Answer<AuditPage> {
        has_record(caller, slot)?;
        if caller.door == Door::Audit {
            self.take_page(caller, Instant::now())?;
        }
        // A person of the console is no user of the file server.
        let uid = asked.by.is_none().then_some(caller.uid);
        let (last, now) = (Arc::clone(&slot.audit_read), Instant::now());
        let page = self
            .read(caller, slot, move |dataset| {
                let Some(record) = dataset.recorder() else {
                    return Ok(crate::audit::AuditPage::default());
                };
                let same = format!("{uid:?}{}", asked.same);
                let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
                let again = last
                    .as_ref()
                    .is_some_and(|(s, at)| *s == same && now.duration_since(*at) < SAME_READING);
                if !again {
                    let what = if asked.record == Record::Rest {
                        "reads"
                    } else {
                        "changes"
                    };
                    let text = format!("{what}{}", asked.told);
                    record.note(EventKind::RecordRead, uid, asked.by, text);
                    *last = Some((same, now));
                }
                drop(last);
                record.list(asked.record, &asked.query)
            })
            .await?;
        Ok(AuditPage {
            events: page.lines.into_iter().map(entry).collect(),
            next: page.next.map(|n| n.to_string()),
        })
    }

    /// One of the pages that the console has in an hour.
    pub(super) fn take_page(&self, caller: &Caller, now: Instant) -> Answer<()> {
        let mut given = self
            .audit_pages
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let left = |at: Instant| PAGES_TIME.saturating_sub(now.saturating_duration_since(at));
        given.retain(|at| !left(*at).is_zero());
        match given.front() {
            Some(first) if given.len() >= PAGES => {
                let minutes = left(*first).as_secs().div_ceil(60).max(1);
                Err(caller.refuse(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many",
                    format!("the web console has read {PAGES} pages of the record in an hour, and gets no more for now"),
                    format!(
                        "Try again in {minutes} minutes, or read it on the file server: sudo nerofs audit list DATASET"
                    ),
                ))
            }
            _ => {
                given.push_back(now);
                Ok(())
            }
        }
    }

    pub(super) fn audited(&self) -> AuditedList {
        let of = |slot: &Arc<Slot>| {
            let record = slot.dataset.recorder()?.settings();
            Some(Audited {
                name: slot.dataset.name().to_owned(),
                opened: record.opened,
                strict: record.strict,
                keep_days: record.keep_days,
            })
        };
        AuditedList {
            datasets: self.slots.iter().filter_map(of).collect(),
        }
    }

    pub(super) fn verify_audit(
        self: &Arc<Self>,
        caller: &Caller,
        slot: &Arc<Slot>,
        wanted: &AuditVerify,
    ) -> Answer<Job> {
        has_record(caller, slot)?;
        let wrong = || caller.bad_request("head is record:number:hash, as the server's log has it");
        let wanted = match &wanted.head {
            Some(text) => Some(head(text).ok_or_else(wrong)?),
            None => None,
        };
        let busy = Self::busy_permit(caller, slot)?;
        let change = Change {
            action: JobAction::AuditVerify.as_str(),
            subject: String::new(),
            values: String::new(),
        };
        let state = Arc::clone(self);
        let run = move |dataset: &dyn AdminDataset| {
            let mut audit = Vec::new();
            if let Some(recorder) = dataset.recorder() {
                for record in [Record::Changes, Record::Rest] {
                    let stop = || state.stopping.load(Ordering::SeqCst);
                    let (report, seen) = recorder.verify(record, wanted.as_ref(), &stop)?;
                    audit.push(check(record, &report, seen));
                }
            }
            Ok(JobResult {
                audit,
                ..JobResult::default()
            })
        };
        let job = new_job(caller, JobAction::AuditVerify);
        self.work(caller, slot, busy, job, change, run, |who, name, e| {
            who.engine_error(name, e).1
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::*;
    use crate::audit::head_text;

    #[test]
    fn a_head_is_read_as_it_is_written() {
        let h = Head {
            log: [0xa7; 16],
            next_event: 71,
            hash: std::array::from_fn(|i| u8::try_from(i * 8).unwrap_or(9)),
        };
        assert_eq!(head(&head_text(&h)), Some(h));
        let text = head_text(&h);
        for bad in [
            "",
            "71",
            "71:",
            ":00",
            "x:00",
            &text[..text.len() - 1],
            &format!("{text}00"),
            &text.replace("08", "+8"),
        ] {
            assert_eq!(head(bad), None, "{bad}");
        }
    }

    #[test]
    fn every_kind_can_be_asked_for() {
        let all: Vec<EventKind> = AuditGroup::ALL
            .iter()
            .flat_map(|g| kinds(*g))
            .copied()
            .collect();
        for k in EventKind::ALL {
            assert_eq!(all.iter().filter(|x| *x == k).count(), 1, "{k:?}");
        }
    }
}
