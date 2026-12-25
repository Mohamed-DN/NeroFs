// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Old versions for the people behind the shares, on the socket `[admin] versions_socket`
//! (`plan/phase-3/WP-3-MY-VERSIONS.md`).
//!
//! | Request | Answer |
//! |---|---|
//! | `GET /v1/my` | [`MyShares`] |
//! | `GET /v1/my/SHARE/days` | [`MyDays`] |
//! | `GET /v1/my/SHARE/days/ID/folder?path=P&after=N&limit=N` | [`FolderPage`](crate::FolderPage) |
//! | `GET /v1/my/SHARE/versions?path=P` | [`MyVersions`] |
//! | `POST /v1/my/SHARE/days/ID/recover` with [`MyRecover`] | [`MyJob`] |
//! | `GET /v1/my/SHARE/jobs/ID` | [`MyJob`] |
//! | `GET /v1/my/SHARE/find?name=N&after=N&limit=N` | [`MyFinds`] |
//! | `POST /v1/my/SHARE/find/recover` with [`MyFindRecover`] | [`MyJob`] |
//!
//! `SHARE` is written as one name of a [`path`](crate::path). Paths begin at the top of the share. A page of a
//! folder leaves out what is not for the person, so it can be short, or empty, and still have a `next`.
//! `name` is written as one name too. Without it, `find` lists what was deleted.
//! What does not exist and what is not for the person get the same answer, `404` with the code
//! [`NOT_THERE`].

use serde::{Deserialize, Serialize};

use crate::{ApiError, Bytes, FileKind, JobState, RecoveredPath};

/// The code for what does not exist or is not for the person: a share, a day, a file, a job.
pub const NOT_THERE: &str = "not_there";
/// The code when the share has used up its recoveries for now.
pub const TOO_MANY: &str = "too_many_recoveries";
/// The code when another recovery is running. Trying again later helps.
pub const BUSY: &str = "busy";

/// The code when the share has searched too often in the last minute.
pub const TOO_OFTEN: &str = "too_many_searches";
/// Fewest letters of a name to look for.
pub const FIND_LEAST: usize = 2;
/// Most bytes of it.
pub const FIND_MOST: usize = 255;

/// The code when the dataset stores plain files, which have no old versions.
pub const NO_VERSIONS: &str = "no_old_versions";

/// `GET /v1/my`: the shares that this socket answers for.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MyShares {
    /// In the order of the server.
    pub shares: Vec<MyShare>,
}

/// A share with one person behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyShare {
    /// Its name in the server, for the other requests. For a space this is the name of its export
    /// ([`FileSpace::export`](crate::FileSpace::export)), which never passes to another person. Paths then begin
    /// at the person's files.
    pub name: String,
    /// The number that everybody has who opens it.
    pub identity: u32,
    /// Whether its dataset can keep old versions at all. If not, the other requests get
    /// [`NO_VERSIONS`].
    pub keeps_versions: bool,
}

/// `GET /v1/my/SHARE/days`: the snapshots that show the share.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MyDays {
    /// The oldest first.
    pub days: Vec<MyDay>,
}

/// One of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyDay {
    /// A number, for the other requests.
    pub id: String,
    /// When it was taken, in seconds since 1970.
    pub taken_at: i64,
}

/// `GET /v1/my/SHARE/versions`: what a path was in the snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MyVersions {
    /// The newest first; empty if no snapshot shows it to the person.
    pub versions: Vec<MyVersion>,
}

/// One content that it had.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyVersion {
    /// What it was.
    pub kind: FileKind,
    /// Size of a file.
    pub size: Bytes,
    /// When its content was changed, in seconds since 1970.
    pub changed_at: i64,
    /// The newest snapshot with it. This is the one to bring it back from.
    pub newest: MyDay,
    /// The oldest one with it.
    pub oldest: MyDay,
    /// Whether it is what the path has today.
    pub current: bool,
}

/// The body of `POST /v1/my/SHARE/days/ID/recover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MyRecover {
    /// What to bring back, from the top of the share. The copy goes beside it, and replaces nothing.
    pub path: String,
}

/// A recovery that this socket began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyJob {
    /// Good for this share only, until the server stops or many others came after it.
    pub id: String,
    /// How far it is.
    pub state: JobState,
    /// Only for [`JobState::Done`]. The path begins at the top of the share; what was not the person's counts as
    /// left out. What came out of the bin was moved and not copied: `files`, `folders` and `bytes` are 0 then.
    pub result: Option<RecoveredPath>,
    /// Only for [`JobState::Failed`].
    pub error: Option<ApiError>,
}

/// `GET /v1/my/SHARE/find`: what was deleted, or what has a part of a name, today or then.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MyFinds {
    /// What is there today first, then the newest first. Each path once.
    pub found: Vec<MyFind>,
    /// For `after`, if there is more. Each page is a search of its own, which can find something else by then.
    pub next: Option<String>,
    /// Whether the search ended before it had looked everywhere, because it took too long or found too much.
    pub partial: bool,
    /// Deleted files that are not in the list yet, because their name says nothing: Apple devices change it before
    /// they delete. They get a readable name within the hour.
    pub nameless: u64,
}

/// Where something was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FoundFrom {
    /// Among the deleted files. Bringing it back moves it, and needs no room.
    Bin,
    /// In a snapshot. Bringing it back makes a copy.
    Day,
}

/// Something that was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyFind {
    /// For bringing it back: exactly this, and nothing else that has its name by then. It means nothing to
    /// anybody but the server.
    pub id: String,
    /// Where it was, from the top of the share.
    pub path: String,
    /// What it is.
    pub kind: FileKind,
    /// Size of a file, or of everything in a deleted folder of the bin; 0 for a folder of a day.
    pub size: Bytes,
    /// For a folder of the bin, how many files are in it.
    pub files: Option<u64>,
    /// Where it is.
    pub from: FoundFrom,
    /// In seconds since 1970. From the bin, when it was deleted; from a day, that day, the last one that shows it: it
    /// was deleted or moved after that. `None` for something of a day that is still there.
    pub gone_at: Option<i64>,
    /// Whether something has this path today. What is brought back then gets a name of its own.
    pub there_today: bool,
}

/// The body of `POST /v1/my/SHARE/find/recover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MyFindRecover {
    /// [`MyFind::id`].
    pub id: String,
}
