// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Old versions of a person's own files, over the socket that the server has for them
//! (`plan/phase-3/WP-3-MY-VERSIONS.md`). The server answers for shares and not for persons, so the rule who may ask
//! about which share stands here: every question begins with [`Versions::share`], also the one after a click on a
//! link of our own.

use std::path::{Path, PathBuf};
use std::time::Duration;

use hyper::Method;
use hyper::body::Bytes;
use nerofs_api::my::{
    FoundFrom, MyDay, MyDays, MyFind, MyFindRecover, MyFinds, MyJob, MyRecover, MyShare, MyShares,
    MyVersion, MyVersions,
};
use nerofs_api::story::{self, Change, Differences, Side, Story};
use nerofs_api::{ApiError, ErrorReply, FileKind, FolderEntry, FolderPage, path};
use serde::de::DeserializeOwned;

use crate::source::ask;
use crate::story::Pick;

/// How long the server may take for one page.
const PATIENCE: Duration = Duration::from_secs(20);
/// How long it may take to count the changes of a folder.
const STORY: Duration = Duration::from_secs(6);
/// Names on one page. The server may send fewer at a time, because it leaves out what is not for the person.
const NAMES: usize = 1000;
/// Questions for one page.
const PARTS: usize = 20;

/// Why there is no answer.
#[derive(Debug)]
pub enum Trouble {
    /// The server is not there or does not make sense; a sentence for the log.
    Silent(String),
    /// It is not there, or not theirs. Nobody is told which.
    NotThere,
    /// What the server said.
    Said(ApiError),
}

impl Trouble {
    /// The words of the server, if it said some.
    #[must_use]
    pub const fn said(&self) -> Option<&ApiError> {
        match self {
            Self::Said(e) => Some(e),
            Self::Silent(_) | Self::NotThere => None,
        }
    }
}

/// A place in a share: the names on the way, from its top.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Way(Vec<Vec<u8>>);

impl Way {
    /// Reads the text of the API. `None` if it is no path.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        path::decode(text).ok().map(Self)
    }

    /// The text of the API, always written in the same way.
    #[must_use]
    pub fn text(&self) -> String {
        path::encode(&self.0)
    }

    /// Whether it is the top of the share.
    #[must_use]
    pub const fn is_top(&self) -> bool {
        self.0.is_empty()
    }

    /// Its last name; `None` for the top.
    #[must_use]
    pub fn name(&self) -> Option<&[u8]> {
        self.0.last().map(Vec::as_slice)
    }

    /// The folder in which it is; the top for the top.
    #[must_use]
    pub fn folder(&self) -> Self {
        let mut names = self.0.clone();
        names.pop();
        Self(names)
    }

    /// Something in this folder.
    #[must_use]
    pub fn with(&self, name: Vec<u8>) -> Self {
        let mut names = self.0.clone();
        names.push(name);
        Self(names)
    }

    /// Every folder on the way below the top, and this itself.
    #[must_use]
    pub fn steps(&self) -> Vec<Self> {
        (1..=self.0.len())
            .map(|n| Self(self.0.iter().take(n).cloned().collect()))
            .collect()
    }
}

/// One name in a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Its name, which need not be text.
    pub name: Vec<u8>,
    /// What it was.
    pub kind: FileKind,
    /// Size of a file.
    pub size: u64,
    /// When its content was changed.
    pub changed_at: i64,
}

/// What a folder held, or a part of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Folder {
    /// Folders first, then by name.
    pub items: Vec<Item>,
    /// Where the next part begins, if there is one.
    pub next: Option<String>,
}

/// Something that a search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// What the server wants to hear for bringing it back.
    pub id: String,
    /// Where it was.
    pub at: Way,
    /// What it is.
    pub kind: FileKind,
    /// Size of a file or of a deleted folder; `None` where the server does not know it.
    pub size: Option<u64>,
    /// How many files a deleted folder holds.
    pub files: Option<u64>,
    /// Whether it lies among the deleted files. Otherwise it is in an earlier version.
    pub deleted: bool,
    /// When it was deleted, or the last moment that shows it; `None` if it is still there.
    pub gone_at: Option<i64>,
}

/// A thing on one side of a comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spot {
    /// Where it is.
    pub at: Way,
    /// Size of a file.
    pub size: u64,
    /// When its content was changed.
    pub changed_at: i64,
}

/// One difference between a moment and today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// What happened.
    pub change: Change,
    /// What it is.
    pub kind: FileKind,
    /// As it was then.
    pub then: Option<Spot>,
    /// As it is today.
    pub now: Option<Spot>,
    /// How many files are in a folder that is gone or new.
    pub files: Option<u64>,
}

/// What differs between a moment and today, or a part of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compared {
    /// How many of each, on all parts together.
    pub total: Differences,
    /// In the order of the server.
    pub lines: Vec<Line>,
    /// Where the next part begins, if there is one.
    pub next: Option<String>,
    /// Whether the server did not look everywhere.
    pub partial: bool,
}

/// What a search found, or a part of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hits {
    /// In the order of the server.
    pub all: Vec<Hit>,
    /// Where the next part begins, if there is one.
    pub next: Option<String>,
    /// Whether not everything was looked at.
    pub partial: bool,
    /// Deleted files that come into the list within the hour.
    pub nameless: u64,
}

/// The number of a day or of a place in a folder, as the server gives it. Anything else would lead to another
/// question than the one asked.
fn number(text: &str) -> Result<&str, Trouble> {
    let good = (1..=20).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    good.then_some(text).ok_or(Trouble::NotThere)
}

/// One question to a socket of the server.
pub(crate) async fn call<T: DeserializeOwned>(
    socket: &Path,
    method: Method,
    path: &str,
    body: Bytes,
) -> Result<T, Trouble> {
    let asked = tokio::time::timeout(PATIENCE, ask(socket, method, path, body)).await;
    let (status, body) = asked
        .unwrap_or_else(|_| Err("no answer in time".to_owned()))
        .map_err(Trouble::Silent)?;
    if status.is_success() {
        // Not the path: it names somebody's files.
        return serde_json::from_slice(&body)
            .map_err(|e| Trouble::Silent(format!("an answer that makes no sense: {e}")));
    }
    match serde_json::from_slice::<ErrorReply>(&body) {
        Ok(e) if e.error.code == nerofs_api::my::NOT_THERE => Err(Trouble::NotThere),
        Ok(e) => Err(Trouble::Said(e.error)),
        Err(_) => Err(Trouble::Silent(format!("the server answered {status}"))),
    }
}

/// The door of the server for old versions.
#[derive(Debug)]
pub struct Versions {
    socket: PathBuf,
}

impl Versions {
    /// The server behind `socket`.
    #[must_use]
    pub const fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
    ) -> Result<T, Trouble> {
        call(&self.socket, method, path, body).await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, Trouble> {
        self.call(Method::GET, path, Bytes::new()).await
    }

    /// The shares that open with the number `uid`.
    ///
    /// # Errors
    ///
    /// If the server does not answer.
    pub async fn shares(&self, uid: u32) -> Result<Vec<MyShare>, Trouble> {
        let mut all: MyShares = self.get("/v1/my").await?;
        all.shares.retain(|s| s.identity == uid);
        Ok(all.shares)
    }

    /// The share `name`, if it is one of `uid`.
    ///
    /// # Errors
    ///
    /// [`Trouble::NotThere`] also for a share of somebody else.
    pub async fn share(&self, uid: u32, name: &str) -> Result<MyShare, Trouble> {
        let all = self.shares(uid).await?;
        all.into_iter()
            .find(|s| s.name == name)
            .ok_or(Trouble::NotThere)
    }

    /// When it was kept, the newest first.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn days(&self, share: &MyShare) -> Result<Vec<MyDay>, Trouble> {
        let name = path::encode_name(share.name.as_bytes());
        let mut all: MyDays = self.get(&format!("/v1/my/{name}/days")).await?;
        all.days.reverse();
        Ok(all.days)
    }

    /// One of its days.
    ///
    /// # Errors
    ///
    /// [`Trouble::NotThere`] if it is not kept, or not any more.
    pub async fn day(&self, share: &MyShare, id: &str) -> Result<MyDay, Trouble> {
        let all = self.days(share).await?;
        all.into_iter()
            .find(|d| d.id == id)
            .ok_or(Trouble::NotThere)
    }

    /// What the folder `at` held on a day, from the place `after`.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn folder(
        &self,
        share: &MyShare,
        day: &str,
        at: &Way,
        after: Option<&str>,
    ) -> Result<Folder, Trouble> {
        let name = path::encode_name(share.name.as_bytes());
        let ask = format!(
            "/v1/my/{name}/days/{}/folder?path={}&limit=",
            number(day)?,
            at.text()
        );
        let mut found = Folder {
            items: Vec::new(),
            next: after.map(number).transpose()?.map(str::to_owned),
        };
        let all = async {
            for _ in 0..PARTS {
                let from = found.next.take();
                let from = from.map_or_else(String::new, |n| format!("&after={n}"));
                let left = NAMES - found.items.len();
                let part: FolderPage = self.get(&format!("{ask}{left}{from}")).await?;
                found
                    .items
                    .extend(part.entries.into_iter().filter_map(item).take(left));
                match part.next {
                    None => return Ok(()),
                    Some(next) => found.next = Some(number(&next)?.to_owned()),
                }
                if found.items.len() >= NAMES {
                    return Ok(());
                }
            }
            Ok(())
        };
        tokio::time::timeout(PATIENCE, all)
            .await
            .unwrap_or_else(|_| Err(Trouble::Silent("no answer in time".to_owned())))?;
        found.items.sort_by_cached_key(|i| {
            let lower = String::from_utf8_lossy(&i.name).to_lowercase();
            (i.kind != FileKind::Folder, lower, i.name.clone())
        });
        Ok(found)
    }

    /// What `at` was, the newest first.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn versions(&self, share: &MyShare, at: &Way) -> Result<Vec<MyVersion>, Trouble> {
        let name = path::encode_name(share.name.as_bytes());
        let path = format!("/v1/my/{name}/versions?path={}", at.text());
        let all: MyVersions = self.get(&path).await?;
        Ok(all.versions)
    }

    /// How much changed in the folder `at` from one moment to the next.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn story(&self, share: &MyShare, at: &Way) -> Result<Story, Trouble> {
        let name = path::encode_name(share.name.as_bytes());
        let ask = format!("/v1/my/{name}/story?path={}", at.text());
        // The pages have something to show without it, so they do not wait long.
        let story = tokio::time::timeout(STORY, self.get(&ask)).await;
        told(story.unwrap_or_else(|_| Err(Trouble::Silent("no story in time".to_owned())))?)
    }

    /// What differs in the folder `at` between the moment `day` and today.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn compared(
        &self,
        share: &MyShare,
        day: &str,
        at: &Way,
        pick: &Pick,
    ) -> Result<Compared, Trouble> {
        let name = path::encode_name(share.name.as_bytes());
        let ask = format!(
            "/v1/my/{name}/days/{}/changes?path={}{}",
            number(day)?,
            at.text(),
            wanted(pick)
        );
        compared(self.get(&ask).await?)
    }

    /// Begins to bring `at` back as it was on a day.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn recover(&self, share: &MyShare, day: &str, at: &Way) -> Result<MyJob, Trouble> {
        if at.is_top() {
            return Err(Trouble::NotThere);
        }
        let name = path::encode_name(share.name.as_bytes());
        let body = serde_json::to_vec(&MyRecover { path: at.text() })
            .map_err(|e| Trouble::Silent(e.to_string()))?;
        let path = format!("/v1/my/{name}/days/{}/recover", number(day)?);
        self.call(Method::POST, &path, body.into()).await
    }

    /// What was deleted, or with `name` what has that in its name, today or then.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn find(
        &self,
        share: &MyShare,
        name: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Hits, Trouble> {
        let share = path::encode_name(share.name.as_bytes());
        let mut ask = format!("/v1/my/{share}/find?limit={limit}");
        if !name.is_empty() {
            ask.push_str("&name=");
            ask.push_str(&path::encode_name(name.as_bytes()));
        }
        if let Some(after) = after {
            ask.push_str("&after=");
            ask.push_str(number(after)?);
        }
        let found: MyFinds = self.get(&ask).await?;
        let many = found.found.len();
        let all: Vec<Hit> = found.found.into_iter().filter_map(hit).collect();
        Ok(Hits {
            // What makes no sense is left out, and said.
            partial: found.partial || all.len() < many,
            all,
            next: match found.next {
                Some(next) => Some(number(&next)?.to_owned()),
                None => None,
            },
            nameless: found.nameless,
        })
    }

    /// Brings back what a search found, by the `id` that came with it.
    ///
    /// # Errors
    ///
    /// What the server says; [`Trouble::NotThere`] also if it came back already.
    pub async fn bring_back(&self, share: &MyShare, id: &str) -> Result<MyJob, Trouble> {
        let name = path::encode_name(share.name.as_bytes());
        let body = serde_json::to_vec(&MyFindRecover { id: id.to_owned() })
            .map_err(|e| Trouble::Silent(e.to_string()))?;
        let path = format!("/v1/my/{name}/find/recover");
        self.call(Method::POST, &path, body.into()).await
    }

    /// How far a recovery is.
    ///
    /// # Errors
    ///
    /// What the server says.
    pub async fn job(&self, share: &MyShare, id: &str) -> Result<MyJob, Trouble> {
        let good = (1..=128).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
        if !good {
            return Err(Trouble::NotThere);
        }
        let name = path::encode_name(share.name.as_bytes());
        self.get(&format!("/v1/my/{name}/jobs/{id}")).await
    }
}

/// Differences on one page.
const LINES: usize = 100;

/// The part of a question about differences that a person picks.
pub(crate) fn wanted(pick: &Pick) -> String {
    let mut ask = format!("&limit={LINES}");
    for (name, value) in pick.fields() {
        if name != "day" {
            ask = format!("{ask}&{name}={value}");
        }
    }
    ask
}

/// A story whose moments have numbers. A server that sends something else is not believed.
pub(crate) fn told(story: Story) -> Result<Story, Trouble> {
    for m in &story.moments {
        number(&m.id)?;
    }
    Ok(story)
}

/// The differences that make sense. What was left out is said.
pub(crate) fn compared(found: story::Compared) -> Result<Compared, Trouble> {
    let spot = |s: Side| {
        let at = Way::read(&s.path).filter(|at| !at.is_top())?;
        Some(Spot {
            at,
            size: u64::try_from(s.size.0).unwrap_or(u64::MAX),
            changed_at: s.changed_at,
        })
    };
    let line = |d: story::Difference| {
        let line = Line {
            change: d.change,
            kind: d.kind,
            then: d.then.and_then(spot),
            now: d.now.and_then(spot),
            files: d.files,
        };
        let whole = match line.change {
            Change::Gone | Change::Changed | Change::Moved => line.then.is_some(),
            Change::New => line.now.is_some(),
            Change::Unknown => false,
        };
        whole.then_some(line)
    };
    let many = found.differences.len();
    let lines: Vec<Line> = found.differences.into_iter().filter_map(line).collect();
    Ok(Compared {
        total: found.total,
        partial: found.partial || lines.len() < many,
        lines,
        next: match found.next {
            Some(next) => Some(number(&next)?.to_owned()),
            None => None,
        },
    })
}

/// A row with a place of its own. The top of the share is none.
fn hit(f: MyFind) -> Option<Hit> {
    let at = Way::read(&f.path).filter(|at| !at.is_top())?;
    let deleted = f.from == FoundFrom::Bin;
    let known = deleted || f.kind == FileKind::File;
    Some(Hit {
        id: f.id,
        at,
        kind: f.kind,
        size: known.then(|| u64::try_from(f.size.0).unwrap_or(u64::MAX)),
        files: f.files,
        deleted,
        gone_at: f.gone_at,
    })
}

/// An entry whose name is one. A server that sends another kind of name is not believed.
fn item(e: FolderEntry) -> Option<Item> {
    let name = path::decode_name(&e.name).ok().filter(|n| !n.is_empty())?;
    Some(Item {
        name,
        kind: e.kind,
        size: u64::try_from(e.size.0).unwrap_or(u64::MAX),
        changed_at: e.changed_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_way_goes_down_and_up() {
        let way = Way::read("foto//2024/citt%C3%A0.jpg").unwrap();
        assert_eq!(way.text(), "/foto/2024/citt%C3%A0.jpg");
        assert_eq!(way.name(), Some("città.jpg".as_bytes()));
        assert_eq!(way.folder().text(), "/foto/2024");
        let steps: Vec<String> = way.steps().iter().map(Way::text).collect();
        assert_eq!(steps, ["/foto", "/foto/2024", "/foto/2024/citt%C3%A0.jpg"]);
        let top = Way::read("/").unwrap();
        assert!(top.is_top() && top.folder().is_top() && top.name().is_none());
        assert_eq!(top.with(b"a b".to_vec()).text(), "/a%20b");
        for bad in ["../x", "a/%2e%2e", "%2f", "%"] {
            assert!(Way::read(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn only_numbers_go_into_an_address() {
        assert!(number("18446744073709551615").is_ok());
        for bad in [
            "",
            "1/../2",
            "1?x",
            "-1",
            "1&path=/",
            "123456789012345678901",
        ] {
            assert!(number(bad).is_err(), "{bad}");
        }
    }
}
