// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Who may open a file or folder, through which share, and what stops the others.
//!
//! The names come from other people's programs: whoever shows them must not let them control anything.

use serde::{Deserialize, Serialize};

/// Most users in one question.
pub const MAX_USERS: usize = 100;

/// Deepest path that is answered, in names.
pub const MAX_DEPTH: usize = 64;

/// Most names in [`Permissions::folders`].
pub const MAX_FOLDERS: usize = 500;

/// What there is at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Thing {
    /// A folder.
    Folder,
    /// A file.
    File,
    /// A symbolic link. It is not followed.
    Link,
    /// Anything else, for example a socket.
    #[serde(other)]
    Other,
}

/// One answer. What nobody can know from here is not guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum May {
    /// Allowed.
    Yes,
    /// Refused.
    No,
    /// Only for who is in the group of [`UserPermissions::groups`] that decides here. Which groups somebody is in, only the
    /// client knows.
    InGroup,
    /// Only for who is not in that group: the group may less than everybody else.
    OutOfGroup,
    /// Several groups decide together. Only for [`UserPermissions::reach`].
    ByGroups,
    /// Something a newer server knows. A server never sends it.
    #[serde(other)]
    Unknown,
}

/// The permissions of one folder on the way, or of what stands at its end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// Its name, as [`crate::path`] writes one; empty for the top of the dataset.
    pub name: String,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Permission bits.
    pub mode: u32,
}

/// Why somebody has the uid with which they are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Known {
    /// The share turns everybody into this one.
    Everybody,
    /// NeroNet says who it is, and the configuration their groups.
    NeroNet,
    /// The device says it by itself.
    Claimed,
    /// Anybody else: they own nothing on the way. Their uid means nothing.
    Others,
    /// Something a newer server knows. A server never sends it.
    #[serde(other)]
    Unknown,
}

/// What one user may do there, through one share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPermissions {
    /// Who.
    pub uid: u32,
    /// Why they count as this one.
    pub known: Known,
    /// Go through every folder on the way.
    pub reach: May,
    /// Read the file, or see the names in the folder.
    pub read: May,
    /// Write the file, or put something into the folder.
    pub change: May,
    /// Open what is in the folder. `No` for anything else than a folder.
    pub enter: May,
    /// If they never get there: the folder on the way that is shut, as its place in [`Permissions::steps`].
    pub stopped_at: Option<usize>,
    /// Take it out of the folder in which it stands, or put something else in its place. The group is that of this
    /// folder and not among [`Self::groups`]. `No` for the top of a share.
    pub remove: May,
    /// The groups that decide something above: the one of a folder on the way, or of what stands at the end.
    pub groups: Vec<u32>,
}

/// One share that leads there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharePermissions {
    /// Clients mount `/<name>`.
    pub name: String,
    /// Where it begins, as a place in [`Permissions::steps`]. What stands before it is not checked for its clients.
    pub from: usize,
    /// The networks from which it can be reached now. Without one, nobody comes in through it.
    pub zones: Vec<String>,
    /// Whether root of a client may do everything.
    pub root: bool,
    /// The one that everybody is, or: the people of NeroNet, the users that were asked for, and whoever owns something
    /// on the way from where it begins.
    pub users: Vec<UserPermissions>,
    /// How many people of NeroNet are left out because there are too many.
    pub more_users: usize,
}

/// The answer to `GET /v1/datasets/{name}/permissions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    /// What stands at the path.
    pub thing: Thing,
    /// The top of the dataset, every folder on the way, and what stands at the end.
    pub steps: Vec<Step>,
    /// The shares that lead there.
    pub shares: Vec<SharePermissions>,
    /// The folders in this folder, as [`crate::path`] writes a name, in the order in which they were made.
    pub folders: Vec<String>,
    /// Whether there are more of them. The server looks at the first names of a folder only.
    pub more_folders: bool,
}
