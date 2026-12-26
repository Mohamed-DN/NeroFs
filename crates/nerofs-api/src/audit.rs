// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The record of who changed what (`plan/phase-3/WP-3-AUDIT.md`), as it is asked for and shown.
//!
//! Names, exports, devices and texts come from other people's programs: whoever shows them must not let them
//! control anything.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Most events in one [`AuditPage`].
pub const MAX_EVENTS: usize = 1000;

/// What can be asked for, as `what=`: some with commas between them. Reads and refusals are in a record of their
/// own, so they cannot be asked for together with the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditGroup {
    /// Files, folders, links and other names that were made.
    Made,
    /// What was deleted, replaced by a rename, or moved into the bin of the SMB bridge.
    Deleted,
    /// Names that were changed or moved.
    Renamed,
    /// Files that were written.
    Written,
    /// Rights, owner or size.
    Changed,
    /// Administrative changes.
    Admin,
    /// The record itself: starts, gaps, who read it.
    Record,
    /// Files that were read.
    Read,
    /// What was refused.
    Refused,
}

impl AuditGroup {
    /// Every group.
    pub const ALL: [Self; 9] = [
        Self::Made,
        Self::Deleted,
        Self::Renamed,
        Self::Written,
        Self::Changed,
        Self::Admin,
        Self::Record,
        Self::Read,
        Self::Refused,
    ];

    /// Its word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Made => "made",
            Self::Deleted => "deleted",
            Self::Renamed => "renamed",
            Self::Written => "written",
            Self::Changed => "changed",
            Self::Admin => "admin",
            Self::Record => "record",
            Self::Read => "read",
            Self::Refused => "refused",
        }
    }

    /// Whether it is in the record of reads and refusals.
    #[must_use]
    pub const fn is_rest(self) -> bool {
        matches!(self, Self::Read | Self::Refused)
    }
}

/// A text that is no list of groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadGroup;

impl fmt::Display for BadGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "the kinds are made, deleted, renamed, written, changed, admin and record, or read and refused, which are \
             not together with the others",
        )
    }
}

impl std::error::Error for BadGroup {}

impl FromStr for AuditGroup {
    type Err = BadGroup;

    fn from_str(s: &str) -> Result<Self, BadGroup> {
        let mut all = Self::ALL.into_iter();
        all.find(|g| g.as_str() == s).ok_or(BadGroup)
    }
}

/// The groups in a text with commas.
///
/// # Errors
///
/// [`BadGroup`] for another word, and for groups of both records.
pub fn groups(text: &str) -> Result<Vec<AuditGroup>, BadGroup> {
    let all: Vec<AuditGroup> = text.split(',').map(str::parse).collect::<Result<_, _>>()?;
    let rest = all.iter().filter(|g| g.is_rest()).count();
    if rest == 0 || rest == all.len() {
        Ok(all)
    } else {
        Err(BadGroup)
    }
}

/// Most bytes of `by`, the name of who asks.
pub const MAX_BY: usize = 100;

/// `GET /v1/audit`, on the socket of `[audit]`: which datasets are recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditedList {
    /// The datasets that are open.
    pub datasets: Vec<Audited>,
}

/// One dataset of an [`AuditedList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Audited {
    /// Its name in the configuration.
    pub name: String,
    /// Whether reads are recorded too.
    pub opened: bool,
    /// Whether nothing changes without its record.
    pub strict: bool,
    /// How many days are kept, if there is room.
    pub keep_days: u32,
}

/// `GET /v1/datasets/{name}/audit`: some events of one record, the newest first.
///
/// The question: `what` ([`groups`]; without it all of the changes), `since` and `until` (Unix seconds, both included),
/// `uid`, `path` (a part of a path, as [`crate::path`] writes it), `limit` (up to [`MAX_EVENTS`]), and `before`, which
/// is [`AuditPage::next`] of the page before. On the socket of `[audit]` also `by`, which that socket needs: the person who asks,
/// as [`crate::path::encode_name`] writes a name of up to [`MAX_BY`] bytes. It goes into the record.
///
/// Whatever is asked, the page also has what may hide something from it: [`AuditKind::Lost`], a start after a hard stop,
/// [`AuditKind::Unknown`], and events that were counted together. [`AuditKind::Lost`] without a count stands for a damaged or
/// missing part of the record, from `since` to `at`; without `since` it is the oldest part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    /// The events. There can be none although more follow: the server looks for a few seconds only.
    pub events: Vec<AuditEntry>,
    /// To be sent as `before` for older ones; `None` at the end.
    pub next: Option<String>,
}

/// What happened, in an [`AuditEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    /// A file was made.
    Created,
    /// A folder was made.
    FolderCreated,
    /// A symbolic link, a pipe, a socket or a device was made.
    SpecialCreated,
    /// An existing file got another name.
    Linked,
    /// A name was deleted.
    Deleted,
    /// A folder was removed.
    FolderDeleted,
    /// A name was changed or moved.
    Renamed,
    /// Rights, owner or size were changed.
    Changed,
    /// A file was written.
    Written,
    /// An administrative change is about to start.
    AdminStarted,
    /// An administrative change has ended.
    AdminEnded,
    /// A file was read.
    Read,
    /// Something was refused.
    Refused,
    /// The record begins to be written.
    Started,
    /// The record ends in order.
    Ended,
    /// Nothing happened, and the record is still written. Not shown on the socket of `[audit]`.
    Quiet,
    /// Events that are not in the record. Without a count: a part of the record is damaged or gone.
    Lost,
    /// Old parts of the record were removed.
    Retired,
    /// Somebody read the record.
    RecordRead,
    /// The event is damaged, or of a kind that this program does not know.
    #[serde(other)]
    Unknown,
}

/// What is known of a name in an [`AuditEntry`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditName {
    /// There is none.
    #[default]
    None,
    /// The name ([`crate::path::encode`]). With a slash at the start it is the path from the top of the dataset;
    /// without one the folders are not known.
    Known(String),
    /// The dataset is encrypted and the key of the name was erased.
    Erased,
    /// It is damaged.
    Damaged,
    /// Something a newer server knows.
    #[serde(other)]
    Unknown,
}

impl AuditName {
    /// Whether there is no name.
    #[must_use]
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// One event. What is not known or does not apply is left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Its number in the record: digits.
    pub number: String,
    /// What happened.
    pub kind: AuditKind,
    /// When, in Unix seconds, by the clock of that moment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<i64>,
    /// When the first was, if `count` stand behind this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    /// So many calls or events are told together, after the first, which has an event of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// So many bytes were read or written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<crate::Bytes>,
    /// The user whose rights counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Their group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// The user that the client named, if it was another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_uid: Option<u32>,
    /// The address of the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The device, or the person at another door.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    /// The share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<String>,
    /// What it happened to; the old name of a rename.
    #[serde(default, skip_serializing_if = "AuditName::is_none")]
    pub path: AuditName,
    /// The new name of a rename.
    #[serde(default, skip_serializing_if = "AuditName::is_none")]
    pub to_path: AuditName,
    /// The rename replaced another file, which is gone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replaced: bool,
    /// The rename put it into the bin of the SMB bridge: somebody deleted it there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub into_bin: bool,
    /// The rights that were set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// The owner that was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<u32>,
    /// The group that was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<u32>,
    /// The size that was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<crate::Bytes>,
    /// The kind of what was refused, lost or counted together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<AuditKind>,
    /// An administrative change in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// The body of `POST /v1/datasets/{name}/audit/verify`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditVerify {
    /// Where a record once ended, as the server's log named it: `record:number:hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
}

/// What [`AuditVerify`] found, one for each record: that of the changes, then that of reads and refusals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheck {
    /// Whether it is the record of reads and refusals.
    pub rest: bool,
    /// The number of the oldest event that is there; `None` in an empty record.
    pub first: Option<String>,
    /// Where it ends now, as `record:number:hash`. The first names the record: one that was begun anew, after a restore or
    /// on another machine, has another name. The number is that of the next event.
    pub head: Option<String>,
    /// The first [`MAX_EVENTS`] things that are wrong.
    pub faults: Vec<AuditFault>,
    /// How many are wrong.
    pub faults_total: u64,
    /// Whether the record once ended as asked. `None` if nothing was asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_found: Option<bool>,
    /// Whether what was asked names this record at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_of_this: Option<bool>,
}

/// One thing that is wrong in a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFault {
    /// What.
    pub kind: AuditFaultKind,
    /// The file of the record, by its number: digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<String>,
    /// The first event that is not there, by its number: digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// So many events, or bytes of the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<u64>,
}

/// The kinds of [`AuditFault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditFaultKind {
    /// Bytes that cannot be read.
    Damaged,
    /// A file that does not follow the one before: something was removed, changed or put in.
    Broken,
    /// Events that are not there.
    Missing,
    /// The end of a file that was given up at a restart. A power cut leaves that; it alone is no damage.
    CutShort,
    /// Something a newer server knows.
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::*;

    #[test]
    fn groups_are_of_one_record() {
        assert_eq!(
            groups("made,deleted").unwrap(),
            [AuditGroup::Made, AuditGroup::Deleted]
        );
        assert!(groups("read,refused").unwrap().iter().all(|g| g.is_rest()));
        for bad in ["", "made,", "read,made", "Made", "all"] {
            assert_eq!(groups(bad), Err(BadGroup), "{bad}");
        }
        for g in AuditGroup::ALL {
            assert_eq!(g.as_str().parse(), Ok(g));
        }
    }

    #[test]
    fn a_newer_server_is_understood() {
        let e: AuditEntry = serde_json::from_str(
            "{\"number\":\"7\",\"kind\":\"painted\",\"path\":{\"known\":\"/a\"},\"to_path\":\"hidden\",\"colour\":3}",
        )
        .unwrap();
        assert_eq!(e.kind, AuditKind::Unknown);
        assert_eq!(e.path, AuditName::Known("/a".to_owned()));
        assert_eq!(e.to_path, AuditName::Unknown);
        let text = serde_json::to_string(&e).unwrap();
        assert!(
            !text.contains("uid") && !text.contains("replaced"),
            "{text}"
        );
    }
}
