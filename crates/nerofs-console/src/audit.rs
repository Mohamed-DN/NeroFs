// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The record of who changed what, over the socket that the server has for it (`plan/phase-3/WP-3-AUDIT.md`). It shows the
//! names of everybody's files, so the page asks only for an owner who proved who they are a moment ago.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use hyper::Method;
use hyper::body::Bytes;
use nerofs_api::audit::{AuditEntry, AuditKind, AuditPage, Audited, AuditedList, MAX_BY};
use nerofs_api::path;
use nerofs_api::permissions::{MAX_USERS, Permissions};
use nerofs_api::story::{Moment, Story};

use crate::model::Time;
use crate::story::Pick;
use crate::versions::{self, Compared, Trouble, Way, call};

/// Events on one page. The server gives this console 200 at most.
const EVENTS: usize = 100;
/// Questions for one page. The server looks for two seconds at a time, and may find nothing although more follows.
const PARTS: usize = 4;
/// The same for the record itself: most of its events are signs of life, which are left out here.
const MOST: usize = 200;
/// Longest text to look for.
const LONGEST: usize = 200;

/// What somebody wants to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum What {
    /// What is gone.
    #[default]
    Deleted,
    /// What was made.
    Made,
    /// What was written, and rights, owners and sizes.
    Changed,
    /// New names and places.
    Renamed,
    /// What was not allowed.
    Refused,
    /// What was read, if that is recorded.
    Read,
    /// Every change.
    All,
    /// The record itself.
    Record,
}

impl What {
    /// Every one, in the order of the page.
    pub const ALL: [Self; 8] = [
        Self::Deleted,
        Self::Made,
        Self::Changed,
        Self::Renamed,
        Self::Refused,
        Self::Read,
        Self::All,
        Self::Record,
    ];

    /// Its word in an address of ours.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::Made => "made",
            Self::Changed => "changed",
            Self::Renamed => "renamed",
            Self::Refused => "refused",
            Self::Read => "read",
            Self::All => "all",
            Self::Record => "record",
        }
    }

    /// The groups of the server.
    const fn groups(self) -> &'static str {
        match self {
            Self::Changed => "written,changed",
            Self::All => "made,deleted,renamed,written,changed,admin",
            other => other.word(),
        }
    }
}

/// How far back the page can look, in days; 0 for everything.
pub const DAYS: [u16; 4] = [1, 7, 30, 0];

/// A question to the record, as it stands in the address of the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The dataset; empty for the first one.
    pub dataset: String,
    /// What to show.
    pub what: What,
    /// One of [`DAYS`].
    pub days: u16,
    /// Only this user.
    pub uid: Option<u32>,
    /// Part of a path.
    pub name: String,
    /// Where the page before ended.
    pub before: Option<String>,
}

impl Default for Question {
    fn default() -> Self {
        Self {
            dataset: String::new(),
            what: What::default(),
            days: 7,
            uid: None,
            name: String::new(),
            before: None,
        }
    }
}

impl Question {
    /// Reads the fields of an address or a form. What makes no sense is as if it was not there.
    #[must_use]
    pub fn read(asked: &HashMap<String, String>) -> Self {
        let field = |name: &str| asked.get(name).map_or("", |v| v.trim());
        let first = Self::default();
        let what = What::ALL.into_iter().find(|w| w.word() == field("what"));
        let days = field("days").parse().ok().filter(|d| DAYS.contains(d));
        let name = field("name").chars().filter(|c| !c.is_control());
        let digits =
            |t: &&str| (1..=20).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit());
        Self {
            dataset: field("dataset").to_owned(),
            what: what.unwrap_or(first.what),
            days: days.unwrap_or(first.days),
            uid: field("uid").parse().ok(),
            name: name.take(LONGEST).collect(),
            before: Some(field("before")).filter(digits).map(str::to_owned),
        }
    }

    /// The fields that say it again, without the place in the pages.
    #[must_use]
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let mut all = vec![
            ("what", self.what.word().to_owned()),
            ("days", self.days.to_string()),
        ];
        if !self.dataset.is_empty() {
            all.push(("dataset", self.dataset.clone()));
        }
        if let Some(uid) = self.uid {
            all.push(("uid", uid.to_string()));
        }
        if !self.name.is_empty() {
            all.push(("name", self.name.clone()));
        }
        all
    }

    /// Its address.
    #[must_use]
    pub fn link(&self) -> String {
        let mut link = "/record".to_owned();
        let before = self.before.clone().map(|b| ("before", b));
        for (i, (name, value)) in self.fields().into_iter().chain(before).enumerate() {
            let sign = if i == 0 { '?' } else { '&' };
            // Writing to a String cannot fail.
            let _ = write!(link, "{sign}{name}={}", path::encode_name(value.as_bytes()));
        }
        link
    }
}

/// The name of who asks. The server refuses a longer one.
fn asker(by: &str) -> &str {
    by.get(..by.floor_char_boundary(MAX_BY)).unwrap_or(by)
}

/// The door of the server for the record.
#[derive(Debug)]
pub struct Record {
    socket: PathBuf,
}

impl Record {
    /// The server behind `socket`.
    #[must_use]
    pub const fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// The datasets that are recorded.
    ///
    /// # Errors
    ///
    /// If the server does not answer.
    pub async fn datasets(&self) -> Result<Vec<Audited>, Trouble> {
        let all: AuditedList = call(&self.socket, Method::GET, "/v1/audit", Bytes::new()).await?;
        Ok(all.datasets)
    }

    /// Who of `users` may open what stands at `at` in `dataset`. `by`: who asks; the server writes that down.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn permissions(
        &self,
        dataset: &str,
        at: &Way,
        users: impl Iterator<Item = u32>,
        by: &str,
    ) -> Result<Permissions, Trouble> {
        let users: Vec<String> = users.take(MAX_USERS).map(|u| u.to_string()).collect();
        let ask = format!(
            "/v1/datasets/{}/permissions?path={}&uids={}&by={}",
            path::encode_name(dataset.as_bytes()),
            at.text(),
            users.join(","),
            path::encode_name(asker(by).as_bytes())
        );
        call(&self.socket, Method::GET, &ask, Bytes::new()).await
    }

    /// How much changed in the folder `at` of `dataset` from one moment to the next. `by`: who asks; the server writes
    /// that down.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn story(&self, dataset: &str, at: &Way, by: &str) -> Result<Story, Trouble> {
        let ask = format!(
            "/v1/datasets/{}/story?path={}&by={}",
            path::encode_name(dataset.as_bytes()),
            at.text(),
            path::encode_name(asker(by).as_bytes())
        );
        versions::told(call(&self.socket, Method::GET, &ask, Bytes::new()).await?)
    }

    /// What differs in the folder `at` of `dataset` between `day` and today. `by`: as for [`Self::story`].
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn compared(
        &self,
        dataset: &str,
        day: &Moment,
        at: &Way,
        pick: &Pick,
        by: &str,
    ) -> Result<Compared, Trouble> {
        let ask = format!(
            "/v1/datasets/{}/snapshots/{}/changes?path={}{}&by={}",
            path::encode_name(dataset.as_bytes()),
            // `told` has seen that it is a number.
            day.id,
            at.text(),
            versions::wanted(pick),
            path::encode_name(asker(by).as_bytes())
        );
        versions::compared(call(&self.socket, Method::GET, &ask, Bytes::new()).await?)
    }

    /// The events that answer `q` in `dataset`, the newest first, from the time `since` on. `by`: who asks; the server
    /// writes that into the record too.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn events(
        &self,
        dataset: &Audited,
        q: &Question,
        since: Option<Time>,
        by: &str,
    ) -> Result<AuditPage, Trouble> {
        let name = path::encode_name(dataset.name.as_bytes());
        let limit = if q.what == What::Record { MOST } else { EVENTS };
        let mut ask = format!(
            "/v1/datasets/{name}/audit?limit={limit}&what={}&by={}",
            q.what.groups(),
            path::encode_name(asker(by).as_bytes())
        );
        if let Some(since) = since {
            let _ = write!(ask, "&since={since}");
        }
        if let Some(uid) = q.uid {
            let _ = write!(ask, "&uid={uid}");
        }
        // `.` and `..` lead nowhere in a record.
        let parts = q.name.split('/').filter(|n| !matches!(*n, "" | "." | ".."));
        let parts: Vec<Vec<u8>> = parts.map(|n| n.as_bytes().to_vec()).collect();
        if !parts.is_empty() {
            let _ = write!(ask, "&path={}", path::encode(&parts));
        }
        let mut next = q.before.clone();
        for part in 0..PARTS {
            let from = next
                .as_ref()
                .map_or_else(String::new, |n| format!("&before={n}"));
            let answer: Result<AuditPage, Trouble> = call(
                &self.socket,
                Method::GET,
                &format!("{ask}{from}"),
                Bytes::new(),
            )
            .await;
            let mut page = match answer {
                Ok(page) => page,
                // The way so far is not lost: whoever goes on begins here, and hears then what is wrong.
                Err(t) if part > 0 => {
                    tracing::debug!("a search in the record stopped on its way: {t:?}");
                    break;
                }
                Err(t) => return Err(t),
            };
            let digits = |n: &String| n.bytes().all(|b| b.is_ascii_digit());
            page.next = page.next.filter(digits);
            // A sign of life every five minutes tells nobody anything.
            page.events.retain(|e| e.kind != AuditKind::Quiet);
            if !page.events.is_empty() || page.next.is_none() {
                return Ok(page);
            }
            next = page.next;
        }
        Ok(AuditPage {
            events: Vec::new(),
            next,
        })
    }
}

/// Whether it stands for deeds with different things that the server only counted, on a day with very many.
#[must_use]
pub const fn counted(e: &AuditEntry) -> bool {
    use AuditKind as K;
    let of_files = matches!(
        e.kind,
        K::Created
            | K::FolderCreated
            | K::SpecialCreated
            | K::Linked
            | K::Deleted
            | K::FolderDeleted
            | K::Renamed
            | K::Changed
            | K::Written
            | K::Read
            | K::Refused
    );
    // The calls after the first one for the same thing have the share.
    of_files && e.count.is_some() && e.export.is_none()
}

/// Whether `e` is no answer to `q`, but may hide one: something is missing there, or was only counted.
#[must_use]
pub fn hides(q: &Question, e: &AuditEntry) -> bool {
    match e.kind {
        AuditKind::Lost | AuditKind::Unknown => true,
        AuditKind::Started => e.since.is_some() || e.text.is_some(),
        _ => counted(e) && (!q.name.is_empty() || q.uid.is_some_and(|u| e.uid != Some(u))),
    }
}

/// Whether both are the same deed, for a list in which many of them stand together.
#[must_use]
pub fn alike(a: &AuditEntry, b: &AuditEntry) -> bool {
    if counted(a) || counted(b) {
        return false;
    }
    let who = |e: &AuditEntry| (e.uid, e.claimed_uid, e.address.clone(), e.caller.clone());
    let how = |e: &AuditEntry| (e.kind, e.into_bin, e.replaced, e.what, e.count.is_some());
    how(a) == how(b) && who(a) == who(b)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::*;

    #[test]
    fn an_address_says_the_question_again() {
        let q = Question {
            dataset: "casa & co".into(),
            what: What::Changed,
            days: 30,
            uid: Some(1000),
            name: "Foto/città 1".into(),
            before: Some("77".into()),
        };
        let link = q.link();
        assert!(link.is_ascii() && !link.contains(' '), "{link}");
        let mut asked: HashMap<String, String> = q
            .fields()
            .into_iter()
            .map(|(n, v)| (n.to_owned(), v))
            .collect();
        asked.insert("before".into(), "77".into());
        assert_eq!(Question::read(&asked), q);
        // Nothing that somebody types leads to another question of the server.
        for (name, value) in [
            ("what", "admin"),
            ("days", "9999"),
            ("uid", "-1"),
            ("before", "1&by=x"),
        ] {
            let asked = HashMap::from([(name.to_owned(), value.to_owned())]);
            assert_eq!(Question::read(&asked), Question::default(), "{name}");
        }
    }
}
