// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What the pages show. Whoever fills it leaves out what is not known: a page says "not known" and
//! never guesses.

use nerofs_api::{DatasetState, SpaceName};
use serde::{Deserialize, Serialize};

/// Seconds since 1970.
pub type Time = i64;

/// One look at the server.
#[derive(Debug, Clone)]
pub struct View {
    /// The name of the machine.
    pub server: String,
    /// When the answer came.
    pub now: Time,
    /// When the server last looked for alerts; `None` if it does not look.
    pub alerts_checked_at: Option<Time>,
    /// When it was last ready after a start.
    pub started_at: Option<Time>,
    /// Its datasets, in the order of the configuration.
    pub datasets: Vec<Dataset>,
    /// What it offers on the network.
    pub shares: Vec<Share>,
    /// The backups that were found; `None` if nobody looks for them, and from an older server.
    pub backups: Option<Backups>,
    /// The file spaces, also empty and closed ones. A closed one can have the name of an open one.
    pub spaces: Vec<SpaceName>,
}

/// One dataset.
#[derive(Debug, Clone)]
pub struct Dataset {
    /// Its configured name.
    pub name: String,
    /// Whether it works.
    pub state: DatasetState,
    /// What needs the owner.
    pub alerts: Vec<Alert>,
    /// Room where the journal is.
    pub journal: Option<Room>,
    /// Room where the metadata is.
    pub metadata: Option<Room>,
    /// Room where the files are.
    pub data: Option<Room>,
    /// How many snapshots hold deleted files.
    pub snapshots: u64,
    /// Whether room of deleted files comes back: the server collects unused data.
    pub collects: bool,
    /// The backup.
    pub backup: Backup,
    /// The copy of its keys; `None` if it has none that could be copied.
    pub keys: Option<Keys>,
    /// Why it takes no changes, in the words of the server.
    pub problems: Vec<Problem>,
    /// Whether the server counts who uses how much.
    pub counted: bool,
    /// Who uses how much; `None` if it is not counted or could not be read.
    pub people: Option<Vec<PersonUse>>,
    /// Used bytes of the file disk, oldest first, one for each day.
    pub history: Vec<(Time, u64)>,
    /// Who used how much at the end of each of the last days, oldest first.
    pub days: Vec<Day>,
}

/// The largest users at the end of a day.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day {
    /// The last look at that day.
    pub at: Time,
    /// Their uid and the size of their files.
    pub people: Vec<(u32, u64)>,
}

/// An alert of the server (ADR-0021).
#[derive(Debug, Clone)]
pub struct Alert {
    /// Stable code.
    pub code: String,
    /// How bad.
    pub severity: Severity,
    /// Since when.
    pub since: Time,
    /// The server's own words, for a code that this page does not know.
    pub message: String,
    /// The same, for what to do.
    pub next_step: String,
}

/// Why a dataset takes no changes, in the words of the server.
#[derive(Debug, Clone)]
pub struct Problem {
    /// Stable code.
    pub code: String,
    /// What it is.
    pub message: String,
    /// What to do.
    pub next_step: String,
}

/// How bad an alert is, the worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Files cannot be written or may be lost.
    Urgent,
    /// It becomes urgent if nobody acts.
    Warning,
    /// Good to know.
    Notice,
}

/// Room on a disk.
#[derive(Debug, Clone, Copy)]
pub struct Room {
    /// Its size.
    pub total: u64,
    /// What NeroFS may still use.
    pub free: u64,
}

impl Room {
    /// What is not free.
    #[must_use]
    pub const fn used(self) -> u64 {
        self.total.saturating_sub(self.free)
    }
    /// Free space at which the server warns: 10 % or 20 GiB, whichever is less (`ALERTS.md`).
    #[must_use]
    pub fn low_at(self) -> u64 {
        (self.total / 10).min(20 << 30)
    }
}

/// The copy of the keys of an encrypted dataset. Without it, and without the root key, no backup opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keys {
    /// Whether there is a good one; `None` while nobody knows.
    pub copied: Option<bool>,
    /// Whether a root key that is kept elsewhere ever opened it.
    pub root_shown: bool,
}

/// What is known about the backup of a dataset.
#[derive(Debug, Clone, Default)]
pub struct Backup {
    /// When the newest one was made that was opened again and checked.
    pub proven: Option<Time>,
    /// How old it may be, in seconds.
    pub max_age: Option<i64>,
    /// Those of the last nights of which it is known, the oldest first: when each began, and whether a proven
    /// backup was made.
    pub nights: Vec<(Time, bool)>,
}

/// The backups on the backup disk, as the last check found them.
#[derive(Debug, Clone, Default)]
pub struct Backups {
    /// When that was.
    pub checked: Time,
    /// The backup disk; `None` if it was not there.
    pub disk: Option<Room>,
    /// Whether one is made every night; `None` if nobody knows.
    pub nightly: Option<bool>,
    /// When the next one begins.
    pub next: Option<Time>,
    /// When the one began that was not finished then.
    pub unfinished: Option<Time>,
    /// How many directories are no complete backup.
    pub unreadable: u64,
    /// The newest first.
    pub made: Vec<Made>,
    /// How many older ones there are beside these.
    pub older: u64,
}

/// One backup.
#[derive(Debug, Clone, Default)]
pub struct Made {
    /// When it was made.
    pub at: Time,
    /// Whether it was restored once and found good.
    pub proven: bool,
    /// Whether the server went on working meanwhile.
    pub live: bool,
    /// How large all of it is.
    pub size: u64,
    /// The datasets in it.
    pub datasets: Vec<String>,
    /// Files that were found damaged on the backup disk.
    pub damaged: u64,
    /// Files that were damaged on the server already.
    pub damaged_before: u64,
}

/// One person and their files.
#[derive(Debug, Clone)]
pub struct PersonUse {
    /// The name, or the number of the account if nobody gave it one.
    pub name: String,
    /// The uid.
    pub uid: u32,
    /// Size of their files.
    pub space: u64,
    /// `None` without a limit.
    pub limit: Option<u64>,
    /// Files, folders and links.
    pub files: u64,
}

/// A shared folder.
#[derive(Debug, Clone)]
pub struct Share {
    /// Its name on the network.
    pub name: String,
    /// The dataset behind it.
    pub dataset: String,
    /// The folder in the dataset.
    pub path: String,
    /// From where it can be reached.
    pub from: Vec<Zone>,
    /// Whether root of a client counts as nobody.
    pub root_squash: bool,
    /// Whether everybody counts as one account.
    pub all_squash: bool,
}

/// A network from which a share can be reached.
#[derive(Debug, Clone)]
pub struct Zone {
    /// Its configured name.
    pub name: String,
    /// Its addresses.
    pub addresses: Vec<String>,
    /// The people NeroNet may name there; `None` for a network where the device says who it is.
    pub people: Option<Vec<String>>,
    /// The port where the server listens there. Without one nobody can reach the share from this network.
    pub port: Option<u16>,
}

/// What somebody may do on this page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Everything, and who comes in.
    Owner,
    /// Looks after the storage; not who comes in.
    Operator,
    /// Sees everything, changes nothing.
    Viewer,
    /// Sees their own space only.
    Person,
}

/// Somebody who can sign in.
#[derive(Debug, Clone)]
pub struct Account {
    /// How they are called.
    pub name: String,
    /// What they may do.
    pub role: Role,
    /// Whose space is theirs.
    pub uid: Option<u32>,
    /// How they sign in.
    pub ways: Vec<Way>,
    /// Their last sign-in.
    pub last_seen: Option<Time>,
    /// Browsers that are signed in now.
    pub sessions: usize,
    /// Only a new access lets them in again.
    pub closed: bool,
    /// Whether the shared sign-in alone lets this owner in.
    pub no_code: bool,
}

/// A way to sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Way {
    /// A passkey.
    Passkey,
    /// The person NeroNet names for the device.
    NeroNet,
    /// A password and a code from an app.
    PasswordAndCode,
    /// The shared sign-in of the products of the house.
    Shared,
}

/// An invitation nobody has used yet.
#[derive(Debug, Clone)]
pub struct Invitation {
    /// For whom.
    pub name: String,
    /// The role it gives.
    pub role: Role,
    /// When it stops working.
    pub until: Time,
    /// Whether it is for somebody who is here already.
    pub again: bool,
}

/// Something that happened on this page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    /// When.
    pub at: Time,
    /// Who did it; empty if the page does not know them.
    pub who: String,
    /// What.
    pub what: Event,
    /// From which address.
    pub from: String,
}

/// Why somebody whom the shared sign-in sent did not come in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// It gives them no role here.
    NoRole,
    /// Their name belongs to an account that is not connected.
    NameTaken,
    /// Their account waits for a new access to be used.
    Closed,
    /// It signs with a key that no owner accepted.
    NewKey,
    /// What it signed is damaged, too old or meant for something else.
    BadToken,
}

/// What happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// Somebody signed in.
    SignedIn(Way),
    /// An owner came in through the shared sign-in without the code of the app.
    SignedInNoCode,
    /// An owner allowed that for their own account.
    NoCodeOn,
    /// It was turned off for somebody.
    NoCodeOff(String),
    /// Sign-ins that failed one after the other.
    Failed(u32),
    /// The password was right and the code wrong: a mistyped code, or somebody who knows the password.
    WrongCode(u32),
    /// Too many of those from the internet: the account is closed there until a sign-in at home.
    ClosedOutside,
    /// Password and code were right once more, before something that matters.
    Proved,
    /// Somebody began to bring back an earlier version of a file or folder of theirs.
    BroughtBack,
    /// An owner opened the record of who changed what.
    OpenedRecord,
    /// Somebody chose a new password. Their other sessions ended.
    NewPassword,
    /// The shared sign-in sent somebody for the first time.
    Arrived(Role),
    /// The shared sign-in gave another role.
    RoleGiven(Role),
    /// The shared sign-in sent somebody who did not come in.
    NotWelcome(Reason),
    /// The shared sign-in no longer lets somebody in, so their session ended.
    SharedEnded,
    /// Somebody connected their account with the shared sign-in.
    Connected(String),
    /// Too many wrong codes after the shared sign-in: only their password opens it again.
    ClosedShared,
    /// Somebody took that back.
    Disconnected,
    /// An owner turned the shared sign-in on, or accepted its keys anew.
    SharedOn,
    /// An owner turned it off.
    SharedOff,
    /// Somebody was invited.
    Invited(String, Role),
    /// Somebody who is here already gets a new password and app.
    NewAccess(String),
    /// Somebody used one.
    NewAccessUsed,
    /// A role was changed.
    RoleChanged(String, Role),
    /// All sessions of somebody were ended.
    SessionsEnded(String),
    /// Somebody used an invitation.
    Joined(Role),
    /// An invitation was taken back.
    InvitationCancelled(String),
    /// They put an alert aside: its code, and the dataset.
    AlertAside(String, String),
    /// They took it back: its code, and the dataset.
    AlertBack(String, String),
    /// Somebody can no longer sign in.
    Removed(String),
    /// Somebody signed out.
    SignedOut,
}
