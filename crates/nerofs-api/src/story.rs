// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The story of one folder: how much changed in it from one snapshot to the next, and what differs between one of
//! them and today. Everything below the folder counts, and files are told apart by their number and not by their
//! name, so a renamed file is one move and not one that is gone and another that is new. Most programs save by
//! writing another file and giving it the old name: a file that is gone and one that is new in its place are one
//! change.
//!
//! A file with several names in the folder is one thing. What the SMB bridge keeps of deleted files counts as gone.
//! For a person only what they see counts, at each of the two moments: what somebody opened to them since is new.
//!
//! The names come from other people's programs: whoever shows them must not let them control anything.

use serde::{Deserialize, Serialize};

use crate::{Bytes, FileKind};

/// Most differences on one page.
pub const MAX_DIFFERENCES: usize = 500;

/// How many things differ between two moments. A thing counts once: as moved if it has another path and nothing
/// else is different, as changed if its content is different, wherever it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Differences {
    /// Files and folders that were not there before.
    pub new: u64,
    /// Files with another content, also if another file took the place of the old one.
    pub changed: u64,
    /// Files and folders with another name, or in another folder. What is in a moved folder does not count.
    pub moved: u64,
    /// Files and folders that are there no more, everything in them included.
    pub gone: u64,
}

/// One snapshot that shows the folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Moment {
    /// The number of the snapshot, for the other requests.
    pub id: String,
    /// When it was taken, in seconds since 1970.
    pub taken_at: i64,
    /// Against the moment before. `None` for the oldest one, and where the server did not look: that is not the
    /// same as nothing.
    pub since: Option<Differences>,
}

/// The snapshots of a folder.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Story {
    /// The oldest first.
    pub moments: Vec<Moment>,
    /// Today against the newest moment; `None` where the server did not look.
    pub today: Option<Differences>,
    /// Whether the folder has this path today.
    pub there_today: bool,
}

/// What happened to a thing between a moment and today.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// It is there no more. A folder stands for everything in it.
    Gone,
    /// It has another content, and perhaps another path too.
    Changed,
    /// It has another path.
    Moved,
    /// It was not there. A folder stands for everything in it.
    New,
    /// Something a newer server knows. A server never sends it.
    #[serde(other)]
    Unknown,
}

/// A thing on one side of a comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Side {
    /// Where it is, as [`crate::path`] writes it, from where the paths of the request begin.
    pub path: String,
    /// Size of a file.
    pub size: Bytes,
    /// When its content was changed, in seconds since 1970.
    pub changed_at: i64,
}

/// One difference between a moment and today.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Difference {
    /// What happened.
    pub change: Change,
    /// What it is.
    pub kind: FileKind,
    /// The number of the file, with which the record of changes knows it; if another file took its place, that of the
    /// new one. A person does not get it.
    pub inode: Option<String>,
    /// As it was then; `None` for what is new.
    pub then: Option<Side>,
    /// As it is today; `None` for what is gone. For a person, what is now where they may not look is left out
    /// altogether, here and in every number.
    pub now: Option<Side>,
    /// For a folder that is gone or new, how many things are in it that are no folders and are gone or new with it.
    pub files: Option<u64>,
}

/// What differs between a moment and today below a folder.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Compared {
    /// How many of each, on all pages together and whatever `change` was asked for. More than there are lines if a
    /// whole folder is gone or new: everything in it counts and has no line of its own.
    pub total: Differences,
    /// Gone first, then changed, moved and new; by path within each.
    pub differences: Vec<Difference>,
    /// For `after`, if there is more: how many come before, of the kind that was asked for, or of all. Each page is a comparison of its own, which can find something else by then.
    pub next: Option<String>,
    /// Whether the server stopped before it had looked everywhere. Then the totals are too low.
    pub partial: bool,
}
