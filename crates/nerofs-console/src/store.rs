// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What the page remembers: who may sign in, who is invited, and what happened. Nothing here opens a
//! file of the storage; whoever steals it gets hashes, and the secrets of the authenticator apps.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::aside::Aside;
use crate::model::{Entry, Event, Role, Time};
use crate::secret::{AppSecret, fingerprint};

/// Most accounts, and most open invitations.
const MOST: usize = 200;
/// Entries of the log that are kept at hand for the page.
const RECENT: usize = 100;
/// The log begins a new file at this size, and keeps one old file.
const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;
/// Largest file that is read.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Somebody who can sign in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    /// Unique, as typed at the sign-in.
    pub name: String,
    /// What they may do.
    pub role: Role,
    /// Whose space is theirs.
    pub uid: Option<u32>,
    /// The stored form of the password. Without one they come in only through the shared sign-in.
    pub password: Option<String>,
    /// The secret of the authenticator app.
    pub app: Option<AppSecret>,
    /// The last code that counted.
    pub app_step: i64,
    /// Their last sign-in.
    pub last_seen: Option<Time>,
    /// Who they are at the shared sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<Link>,
    /// An owner made a new access for them: nothing from before lets them in, until they use one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closed: bool,
    /// They are an owner and come in through the shared sign-in without the code of the app. An older version does
    /// not know this and asks for the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_code: Option<NoCode>,
}

/// An owner who decided that the shared sign-in alone is enough.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoCode {
    /// What was accepted then. It counts only as long as exactly this does.
    pub mark: String,
    /// The last times, the newest last.
    pub came: Vec<Seen>,
}

/// When somebody came in, and from where.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    /// When.
    pub at: Time,
    /// The address of their browser.
    pub from: String,
}

/// So many of them are kept: the newest are often one's own.
const CAME: usize = 5;

/// Somebody at a shared sign-in. Both together, and nothing else, say who it is: names and addresses change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    /// Who signs.
    pub issuer: String,
    /// Their number there.
    pub sub: String,
}

/// An invitation that nobody has used yet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invitation {
    /// For whom. If the name has an account, that one gets a new password and app.
    pub name: String,
    /// The role it gives.
    pub role: Role,
    /// Whose space is theirs.
    pub uid: Option<u32>,
    /// SHA-256 of the code.
    pub code: String,
    /// When it stops working.
    pub until: Time,
    /// An owner made it in the page for an account that exists: a new password and app, while role and space stay.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
    /// The owner who made it in the page. It ends when they are no owner any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Everything {
    version: u32,
    accounts: Vec<Account>,
    invitations: Vec<Invitation>,
}

/// Why a change was not made.
#[derive(Debug)]
pub enum Refusal {
    /// There is nobody with that name, or no such invitation.
    Unknown,
    /// Somebody has the name already.
    Taken,
    /// The page would have no owner.
    LastOwner,
    /// An owner, or somebody who disconnects, needs a password of their own here.
    NoPassword,
    /// This person of the shared sign-in, or this account, is connected already.
    Linked,
    /// Too many.
    Full,
    /// The disk did not take it.
    Disk(io::Error),
}

impl From<io::Error> for Refusal {
    fn from(e: io::Error) -> Self {
        Self::Disk(e)
    }
}

/// The accounts, the invitations and the log.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    all: Everything,
    /// In a file of its own: without it all alerts show, and an older version passes over it.
    aside: Vec<Aside>,
    log: File,
    recent: Vec<Entry>,
    /// Held as long as this is open.
    _lock: File,
}

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn made_by(i: &Invitation, name: &str) -> bool {
    i.by.as_deref().is_some_and(|by| same(by, name))
}

/// Reads a file of ours; `None` if there is none.
pub(crate) fn read<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if file.metadata()?.len() > MAX_BYTES {
        return Err(io::Error::other(format!("{} is too long", path.display())));
    }
    serde_json::from_reader(BufReader::new(file))
        .map(Some)
        .map_err(|e| io::Error::other(format!("{}: {e}", path.display())))
}

/// Replaces a file of ours whole, or not at all.
pub(crate) fn replace<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let new = path.with_extension("new");
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(&serde_json::to_vec(value)?)?;
    file.sync_all()?;
    std::fs::rename(&new, path)?;
    path.parent()
        .map_or(Ok(()), |dir| File::open(dir)?.sync_all())
}

/// Refuses a directory that somebody else could change.
///
/// # Errors
///
/// A sentence for the administrator.
pub fn check_dir(dir: &Path) -> io::Result<()> {
    let md = std::fs::symlink_metadata(dir)?;
    let me = rustix::process::geteuid().as_raw();
    if !md.is_dir() || md.uid() != me || md.mode() & 0o077 != 0 {
        return Err(io::Error::other(format!(
            "{} must be a directory of the user that runs this (uid {me}), closed to everybody else (mode 0700)",
            dir.display()
        )));
    }
    Ok(())
}

/// One page at a time: a second one on the same accounts would write back what it read at its start, also somebody
/// who was removed since.
fn lock(dir: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join("lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(io::Error::other(format!(
            "another nerofs-console uses {} already: stop it first",
            dir.display()
        ))),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

fn open_log(dir: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(dir.join("log.jsonl"))
}

impl Store {
    /// Opens what is in `dir`.
    ///
    /// # Errors
    ///
    /// If the directory is not private, another page uses it, or a file cannot be read: then nobody signs in, rather than
    /// everybody being forgotten.
    pub fn open(dir: &Path) -> io::Result<Self> {
        check_dir(dir)?;
        let lock = lock(dir)?;
        let all: Everything = read(&dir.join("accounts.json"))?.unwrap_or_default();
        if all.version > 3 {
            return Err(io::Error::other(
                "accounts.json was written by a newer version",
            ));
        }
        let aside = read(&dir.join("aside.json")).unwrap_or_else(|e| {
            tracing::warn!("no alert is put aside any more: {e}");
            None
        });
        let mut recent: Vec<Entry> = Vec::new();
        for name in ["log.old.jsonl", "log.jsonl"] {
            let Ok(file) = File::open(dir.join(name)) else {
                continue;
            };
            for line in BufReader::new(file).split(b'\n') {
                // A power cut can leave half a line at the end, also half a letter.
                if let Ok(entry) = serde_json::from_slice(&line?) {
                    recent.push(entry);
                    if recent.len() > 2 * RECENT {
                        recent.drain(..RECENT);
                    }
                }
            }
        }
        // Whatever is written next starts on a line of its own.
        let mut log = open_log(dir)?;
        if log.metadata()?.len() > 0 {
            log.write_all(b"\n")?;
        }
        Ok(Self {
            dir: dir.to_owned(),
            all,
            aside: aside.unwrap_or_default(),
            log,
            recent,
            _lock: lock,
        })
    }

    /// Everybody, in the order in which they came.
    #[must_use]
    pub fn accounts(&self) -> &[Account] {
        &self.all.accounts
    }

    /// The account with that name; capitals do not count.
    #[must_use]
    pub fn account(&self, name: &str) -> Option<&Account> {
        self.all.accounts.iter().find(|a| same(&a.name, name))
    }

    /// The same, if they may come in: the one check for every sign-in and every request, whatever the door.
    #[must_use]
    pub fn open_account(&self, name: &str) -> Option<&Account> {
        self.account(name).filter(|a| !a.closed)
    }

    /// Invitations that still work at `now`.
    pub fn invitations(&self, now: Time) -> impl Iterator<Item = &Invitation> {
        self.all.invitations.iter().filter(move |i| i.until > now)
    }

    /// The same, and those that the command on the server made.
    #[must_use]
    pub fn open_invitations(&self, now: Time) -> Vec<Invitation> {
        let made = self.commanded(now).into_iter().map(|(_, i)| i);
        let ours = self.invitations(now).cloned();
        ours.chain(made).collect()
    }

    /// The invitations of the command on the server that still work, and their files. The others go.
    fn commanded(&self, now: Time) -> Vec<(PathBuf, Invitation)> {
        let files = std::fs::read_dir(&self.dir).into_iter().flatten().flatten();
        files
            .filter(|f| {
                let name = f.file_name();
                let name = name.to_string_lossy();
                name.starts_with("invitation-") && name.ends_with(".json")
            })
            .filter_map(|f| Some((f.path(), read(&f.path()).ok().flatten()?)))
            .filter(|(file, i): &(PathBuf, Invitation)| {
                if i.until <= now
                    && let Err(e) = std::fs::remove_file(file)
                {
                    tracing::warn!("{}: {e}", file.display());
                }
                i.until > now
            })
            .take(MOST)
            .collect()
    }

    /// The alerts that are put aside.
    #[must_use]
    pub fn aside(&self) -> &[Aside] {
        &self.aside
    }

    /// Puts an alert aside, or takes the one with this dataset and code back.
    ///
    /// # Errors
    ///
    /// `Unknown`, `Full`, `Disk`.
    pub fn set_aside(
        &mut self,
        (dataset, code): (&str, &str),
        new: Option<Aside>,
        entry: Entry,
    ) -> Result<(), Refusal> {
        let is_it = |a: &Aside| a.dataset == dataset && a.code == code;
        if new.is_none() && !self.aside.iter().any(is_it) {
            return Err(Refusal::Unknown);
        }
        let others = self
            .aside
            .iter()
            .filter(|a| !is_it(a) && !a.is_over(entry.at));
        let next: Vec<Aside> = others.cloned().chain(new).collect();
        if next.len() > MOST {
            return Err(Refusal::Full);
        }
        self.note(entry)?;
        replace(&self.dir.join("aside.json"), &next)?;
        self.aside = next;
        Ok(())
    }

    /// The newest entries of the log, the newest first.
    pub fn recent(&self) -> impl Iterator<Item = &Entry> {
        self.recent.iter().rev().take(RECENT)
    }

    /// Writes `entry` to the disk. A change comes after its entry, so that none is without one.
    ///
    /// # Errors
    ///
    /// If the disk does not take it.
    pub fn note(&mut self, entry: Entry) -> io::Result<()> {
        if self.log.metadata()?.len() > MAX_LOG_BYTES {
            std::fs::rename(self.dir.join("log.jsonl"), self.dir.join("log.old.jsonl"))?;
            self.log = open_log(&self.dir)?;
        }
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        self.log.write_all(&line)?;
        self.log.sync_data()?;
        self.recent.push(entry);
        if self.recent.len() > 2 * RECENT {
            self.recent.drain(..RECENT);
        }
        Ok(())
    }

    /// Writes `entry`, applies `f` to a copy, and keeps the copy once it is on the disk.
    fn change(
        &mut self,
        entry: Entry,
        f: impl FnOnce(&mut Everything) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let mut next = Everything {
            version: 1,
            accounts: self.all.accounts.clone(),
            invitations: self.all.invitations.clone(),
        };
        f(&mut next)?;
        // Decided by an owner with this password, this app and this connection. Another one decides anew.
        for a in next.accounts.iter_mut().filter(|a| a.no_code.is_some()) {
            let before = self.account(&a.name);
            let same = before
                .is_some_and(|b| b.password == a.password && b.app == a.app && b.link == a.link);
            if !same || a.role != Role::Owner || a.closed || a.link.is_none() {
                a.no_code = None;
            }
        }
        // An older version would drop what it does not know, so it must not read this.
        if next
            .accounts
            .iter()
            .any(|a| a.link.is_some() || a.password.is_none())
        {
            next.version = 2;
        }
        if next.accounts.iter().any(|a| a.closed) {
            next.version = 3;
        }
        if next
            .accounts
            .iter()
            .any(|a| a.role == Role::Owner && a.password.is_none() && !a.closed)
        {
            return Err(Refusal::NoPassword);
        }
        // One who cannot come in is none.
        let open = |a: &Account| a.role == Role::Owner && !a.closed;
        let owned = |e: &Everything| e.accounts.iter().any(open);
        if owned(&self.all) && !owned(&next) {
            return Err(Refusal::LastOwner);
        }
        self.note(entry)?;
        replace(&self.dir.join("accounts.json"), &next)?;
        self.all = next;
        Ok(())
    }

    /// Adds an invitation.
    ///
    /// # Errors
    ///
    /// `Taken` if the name has an account or an invitation, `Full`, `Disk`. One that is for an account takes the
    /// place of an earlier one, and from now on nothing else lets that person in, also when it ends unused:
    /// `Unknown` without the account, `NoPassword` if it has none to replace, `LastOwner`.
    pub fn invite(&mut self, invitation: Invitation, entry: Entry) -> Result<(), Refusal> {
        let account = self.account(&invitation.name);
        if invitation.again {
            let account = account.ok_or(Refusal::Unknown)?;
            if account.password.is_none() && !account.closed {
                return Err(Refusal::NoPassword);
            }
        } else if account.is_some()
            || self
                .invitations(entry.at)
                .any(|i| same(&i.name, &invitation.name))
        {
            return Err(Refusal::Taken);
        }
        let now = entry.at;
        self.change(entry, |all| {
            all.invitations
                .retain(|i| i.until > now && !same(&i.name, &invitation.name));
            if all.invitations.len() >= MOST || (all.accounts.len() >= MOST && !invitation.again) {
                return Err(Refusal::Full);
            }
            if invitation.again {
                let mut accounts = all.accounts.iter_mut();
                let a = accounts.find(|a| same(&a.name, &invitation.name));
                let a = a.ok_or(Refusal::Unknown)?;
                a.closed = true;
                a.password = None;
                a.app = None;
                // The connection stays until the new access is used: without it, the shared sign-in would send them
                // as somebody new.
            }
            all.invitations.push(invitation);
            Ok(())
        })
    }

    /// Takes an invitation back.
    ///
    /// # Errors
    ///
    /// `Unknown`, `Disk`.
    pub fn cancel(&mut self, name: &str, entry: Entry) -> Result<(), Refusal> {
        let made = self.commanded(entry.at);
        let files: Vec<_> = made.iter().filter(|(_, i)| same(&i.name, name)).collect();
        for (file, _) in &files {
            std::fs::remove_file(file)?;
        }
        self.change(entry, |all| {
            let before = all.invitations.len();
            all.invitations.retain(|i| !same(&i.name, name));
            if all.invitations.len() == before && files.is_empty() {
                Err(Refusal::Unknown)
            } else {
                Ok(())
            }
        })
    }

    /// The invitation to which `code` belongs, also one that was made with the command on the server.
    #[must_use]
    pub fn invitation(&self, code: &str, now: Time) -> Option<Invitation> {
        let hash = fingerprint(code.as_bytes());
        let ours = self.invitations(now).find(|i| i.code == hash).cloned();
        ours.or_else(|| {
            // The name of the file is made of the hash, never of what somebody typed.
            let made: Invitation = read(&command_file(&self.dir, &hash)).ok().flatten()?;
            (made.code == hash && made.until > now).then_some(made)
        })
    }

    /// Uses an invitation: `account` gets in, in place of an earlier one with the same name.
    ///
    /// # Errors
    ///
    /// `Unknown` if the invitation or the account that it is for is gone, `Taken` if somebody took the name since,
    /// `Disk`.
    pub fn join(
        &mut self,
        invitation: &Invitation,
        account: Account,
        entry: Entry,
    ) -> Result<(), Refusal> {
        let now = entry.at;
        let listed = self.invitations(now).any(|i| i.code == invitation.code);
        let file = command_file(&self.dir, &invitation.code);
        if !listed && !file.exists() {
            return Err(Refusal::Unknown);
        }
        if invitation.again {
            return self.change(entry, |all| {
                let mut accounts = all.accounts.iter_mut();
                let a = accounts.find(|a| same(&a.name, &account.name));
                let a = a.ok_or(Refusal::Unknown)?;
                a.password = account.password;
                a.app = account.app;
                a.app_step = account.app_step;
                a.last_seen = account.last_seen;
                a.link = None;
                a.closed = false;
                all.invitations.retain(|i| i.code != invitation.code);
                Ok(())
            });
        }
        // Only the command on the server may replace an account.
        if listed && self.account(&account.name).is_some() {
            return Err(Refusal::Taken);
        }
        let others =
            |a: &Account| a.role == Role::Owner && !a.closed && !same(&a.name, &account.name);
        if account.role != Role::Owner
            && self
                .account(&account.name)
                .is_some_and(|a| a.role == Role::Owner)
            && !self.accounts().iter().any(others)
        {
            return Err(Refusal::LastOwner);
        }
        if !listed {
            // First, so that it cannot be used twice.
            std::fs::remove_file(&file)?;
        }
        self.change(entry, |all| {
            all.invitations.retain(|i| i.code != invitation.code);
            all.accounts.retain(|a| !same(&a.name, &account.name));
            // The command may take the role of an owner away too.
            all.invitations
                .retain(|i| account.role == Role::Owner || !made_by(i, &account.name));
            all.accounts.push(account);
            Ok(())
        })
    }

    /// Notes a sign-in, and the code that must not count again.
    ///
    /// # Errors
    ///
    /// `Unknown`, `Disk`.
    pub fn signed_in(&mut self, name: &str, step: i64, entry: Entry) -> Result<(), Refusal> {
        let at = entry.at;
        self.change(entry, |all| {
            let a = all
                .accounts
                .iter_mut()
                .find(|a| same(&a.name, name))
                .ok_or(Refusal::Unknown)?;
            if step <= a.app_step {
                return Err(Refusal::Unknown);
            }
            a.app_step = step;
            a.last_seen = Some(at);
            Ok(())
        })
    }

    /// Replaces the password `old` of somebody by `new`, both in their stored form.
    ///
    /// # Errors
    ///
    /// `Unknown` if the account is gone or has another password by now, `Disk`.
    pub fn set_password(
        &mut self,
        name: &str,
        old: &str,
        new: String,
        entry: Entry,
    ) -> Result<(), Refusal> {
        self.change(entry, |all| {
            let Everything {
                accounts,
                invitations,
                ..
            } = all;
            let mut all = accounts.iter_mut();
            let a = all.find(|a| same(&a.name, name));
            let a = a.filter(|a| a.password.as_deref() == Some(old));
            a.ok_or(Refusal::Unknown)?.password = Some(new);
            // They need no new access any more.
            invitations.retain(|i| !(i.again && same(&i.name, name)));
            Ok(())
        })
    }

    /// The account that is connected with `link`.
    #[must_use]
    pub fn linked(&self, link: &Link) -> Option<&Account> {
        let mut all = self.all.accounts.iter();
        all.find(|a| a.link.as_ref() == Some(link))
    }

    /// Connects the account `name` with somebody at the shared sign-in, or disconnects it.
    ///
    /// # Errors
    ///
    /// `Unknown`, `Linked`, `NoPassword` if nothing would be left to sign in with, `Disk`.
    pub fn link(&mut self, name: &str, link: Option<Link>, entry: Entry) -> Result<(), Refusal> {
        if link.as_ref().is_some_and(|l| self.linked(l).is_some()) {
            return Err(Refusal::Linked);
        }
        self.change(entry, |all| {
            let mut all = all.accounts.iter_mut();
            let a = all.find(|a| same(&a.name, name)).ok_or(Refusal::Unknown)?;
            match (&a.link, &link) {
                (Some(_), Some(_)) => return Err(Refusal::Linked),
                (None, None) => return Err(Refusal::Unknown),
                (Some(_), None) if a.password.is_none() => return Err(Refusal::NoPassword),
                _ => a.link = link,
            }
            Ok(())
        })
    }

    /// Lets in somebody whom the shared sign-in sent for the first time.
    ///
    /// # Errors
    ///
    /// `Taken` if the name has an account or an invitation, `Linked`, `Full`, `Disk`.
    pub fn arrive(
        &mut self,
        name: &str,
        role: Role,
        link: Link,
        entry: Entry,
    ) -> Result<(), Refusal> {
        let invited = self.open_invitations(entry.at);
        if self.account(name).is_some() || invited.iter().any(|i| same(&i.name, name)) {
            return Err(Refusal::Taken);
        }
        if self.linked(&link).is_some() {
            return Err(Refusal::Linked);
        }
        let at = entry.at;
        self.change(entry, |all| {
            if all.accounts.len() >= MOST {
                return Err(Refusal::Full);
            }
            all.accounts.push(Account {
                name: name.to_owned(),
                role,
                uid: None,
                password: None,
                app: None,
                app_step: 0,
                last_seen: Some(at),
                link: Some(link),
                closed: false,
                no_code: None,
            });
            Ok(())
        })
    }

    /// Notes a sign-in through the shared sign-in.
    ///
    /// # Errors
    ///
    /// `Unknown`, `Disk`.
    pub fn seen(&mut self, name: &str, entry: Entry) -> Result<(), Refusal> {
        let at = entry.at;
        self.change(entry, |all| {
            let mut all = all.accounts.iter_mut();
            let a = all.find(|a| same(&a.name, name)).ok_or(Refusal::Unknown)?;
            a.last_seen = Some(at);
            Ok(())
        })
    }

    /// Whether the owner `name` comes in through the shared sign-in without the code of the app: with the `mark` of what is
    /// accepted now, or no longer.
    ///
    /// # Errors
    ///
    /// `Unknown`, `Disk`.
    pub fn set_no_code(
        &mut self,
        name: &str,
        mark: Option<String>,
        entry: Entry,
    ) -> Result<(), Refusal> {
        self.change(entry, |all| {
            let mut all = all.accounts.iter_mut();
            let a = all.find(|a| same(&a.name, name)).ok_or(Refusal::Unknown)?;
            a.no_code = mark.map(|mark| NoCode { mark, came: vec![] });
            Ok(())
        })
    }

    /// The same for everybody: for how many it was on.
    ///
    /// # Errors
    ///
    /// `Disk`.
    pub fn ask_code(&mut self, at: Time) -> Result<usize, Refusal> {
        let on = self.accounts().iter().filter(|a| a.no_code.is_some());
        let names: Vec<_> = on.map(|a| a.name.clone()).collect();
        for name in &names {
            let entry = Entry {
                at,
                who: name.clone(),
                what: Event::NoCodeOff(name.clone()),
                from: String::new(),
            };
            self.set_no_code(name, None, entry)?;
        }
        Ok(names.len())
    }

    /// Notes that an owner came in like that.
    ///
    /// # Errors
    ///
    /// `Unknown`, `Disk`.
    pub fn came_without_code(&mut self, name: &str, entry: Entry) -> Result<Seen, Refusal> {
        let place = Seen {
            at: entry.at,
            from: entry.from.clone(),
        };
        let new = place.clone();
        self.change(entry, |all| {
            let mut all = all.accounts.iter_mut();
            let a = all.find(|a| same(&a.name, name)).ok_or(Refusal::Unknown)?;
            a.last_seen = Some(new.at);
            let n = a.no_code.as_mut().ok_or(Refusal::Unknown)?;
            n.came.push(new);
            n.came.drain(..n.came.len().saturating_sub(CAME));
            Ok(())
        })?;
        Ok(place)
    }

    /// Gives somebody another role.
    ///
    /// # Errors
    ///
    /// `Unknown`, `LastOwner`, `Disk`.
    pub fn set_role(
        &mut self,
        name: &str,
        role: Role,
        uid: Option<u32>,
        entry: Entry,
    ) -> Result<(), Refusal> {
        self.change(entry, |all| {
            let a = all
                .accounts
                .iter_mut()
                .find(|a| same(&a.name, name))
                .ok_or(Refusal::Unknown)?;
            a.role = role;
            a.uid = uid;
            // Whoever made it decided about somebody with the old role.
            all.invitations.retain(|i| {
                !(i.again && same(&i.name, name) || role != Role::Owner && made_by(i, name))
            });
            Ok(())
        })
    }

    /// Removes somebody.
    ///
    /// # Errors
    ///
    /// `Unknown`, `LastOwner`, `Disk`.
    pub fn remove(&mut self, name: &str, entry: Entry) -> Result<(), Refusal> {
        self.change(entry, |all| {
            let before = all.accounts.len();
            all.accounts.retain(|a| !same(&a.name, name));
            all.invitations
                .retain(|i| !(i.again && same(&i.name, name) || made_by(i, name)));
            if all.accounts.len() == before {
                Err(Refusal::Unknown)
            } else {
                Ok(())
            }
        })
    }
}

fn command_file(dir: &Path, hash: &str) -> PathBuf {
    dir.join(format!("invitation-{hash}.json"))
}

/// Leaves an invitation for the running page. For the command on the server.
///
/// # Errors
///
/// If the directory is not ours, or the disk does not take it.
pub fn leave_invitation(dir: &Path, invitation: &Invitation) -> io::Result<()> {
    check_dir(dir)?;
    replace(&command_file(dir, &invitation.code), invitation)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn entry(at: Time) -> Entry {
        Entry {
            at,
            who: "x".into(),
            what: Event::SignedOut,
            from: "::1".into(),
        }
    }

    fn invitation(name: &str, role: Role) -> Invitation {
        Invitation {
            name: name.into(),
            role,
            uid: None,
            code: fingerprint(name.as_bytes()),
            until: 100,
            again: false,
            by: None,
        }
    }

    fn account(name: &str, role: Role) -> Account {
        Account {
            name: name.into(),
            role,
            uid: None,
            password: Some("p".into()),
            app: Some(AppSecret::new().unwrap()),
            app_step: 0,
            last_seen: None,
            link: None,
            closed: false,
            no_code: None,
        }
    }

    fn with_owner(dir: &Path) -> Store {
        leave_invitation(dir, &invitation("Ada", Role::Owner)).unwrap();
        let mut s = Store::open(dir).unwrap();
        let i = s.invitation("Ada", 1).unwrap();
        s.join(&i, account("Ada", Role::Owner), entry(1)).unwrap();
        s
    }

    /// The code of a new access that somebody kept must not open what the account became since.
    #[test]
    fn a_new_access_ends_with_the_role_it_was_made_for() {
        let d = dir();
        let mut s = with_owner(d.path());
        let bob = invitation("Bob", Role::Viewer);
        s.invite(bob.clone(), entry(2)).unwrap();
        s.join(&bob, account("Bob", Role::Viewer), entry(2))
            .unwrap();
        let again = |code: &str| Invitation {
            code: fingerprint(code.as_bytes()),
            again: true,
            ..invitation("bob", Role::Viewer)
        };
        s.invite(again("one"), entry(3)).unwrap();
        s.invite(again("two"), entry(3)).unwrap();
        assert!(s.invitation("one", 4).is_none(), "the newest counts");
        s.set_role("Bob", Role::Owner, None, entry(4)).unwrap();
        assert!(s.invitation("two", 4).is_none());
        assert!(matches!(
            s.join(&again("two"), account("Bob", Role::Viewer), entry(4)),
            Err(Refusal::Unknown)
        ));
        s.invite(again("three"), entry(5)).unwrap();
        s.join(&again("three"), account("Bob", Role::Viewer), entry(5))
            .unwrap();
        assert_eq!(s.account("Bob").unwrap().role, Role::Owner);
        s.invite(again("four"), entry(6)).unwrap();
        s.remove("Bob", entry(6)).unwrap();
        assert!(s.invitation("four", 6).is_none());
        assert!(matches!(
            s.invite(again("five"), entry(7)),
            Err(Refusal::Unknown)
        ));
    }

    /// Whoever is removed must not come back with a code that they made before.
    #[test]
    fn the_codes_of_an_owner_end_with_their_role() {
        let d = dir();
        let mut s = with_owner(d.path());
        let made = |name: &str, by: &str| Invitation {
            by: Some(by.into()),
            ..invitation(name, Role::Viewer)
        };
        for remove in [false, true] {
            let bob = Invitation {
                code: fingerprint(if remove { b"b2" } else { b"b1" }),
                ..invitation("Bob", Role::Owner)
            };
            s.invite(bob.clone(), entry(2)).unwrap();
            s.join(&bob, account("Bob", Role::Owner), entry(2)).unwrap();
            s.invite(made("Eve", "Bob"), entry(3)).unwrap();
            s.invite(made("Carl", "Ada"), entry(3)).unwrap();
            // Another space for an owner changes nothing.
            s.set_role("bob", Role::Owner, Some(7), entry(3)).unwrap();
            assert!(s.invitation("Eve", 4).is_some());
            if remove {
                s.remove("bob", entry(4)).unwrap();
            } else {
                s.set_role("bob", Role::Viewer, None, entry(4)).unwrap();
            }
            assert!(s.invitation("Eve", 4).is_none());
            assert!(s.invitation("Carl", 4).is_some(), "somebody else's");
            s.cancel("Carl", entry(4)).unwrap();
            if !remove {
                s.remove("Bob", entry(5)).unwrap();
            }
        }
    }

    /// Whoever has the lost phone is out from the moment in which the new access is made, whatever becomes of it.
    #[test]
    fn a_new_access_ends_the_old_one_for_good() {
        for role in [Role::Viewer, Role::Owner] {
            let d = dir();
            let mut s = with_owner(d.path());
            let bob = invitation("Bob", role);
            s.invite(bob.clone(), entry(2)).unwrap();
            s.join(&bob, account("Bob", role), entry(2)).unwrap();
            let theirs = Link {
                issuer: "https://id".into(),
                sub: "1".into(),
            };
            s.link("Bob", Some(theirs.clone()), entry(2)).unwrap();
            let again = |code: &str| Invitation {
                code: fingerprint(code.as_bytes()),
                again: true,
                ..invitation("bob", role)
            };
            s.invite(again("one"), entry(3)).unwrap();
            assert!(matches!(
                s.set_password("Bob", "p", "new".into(), entry(3)),
                Err(Refusal::Unknown)
            ));
            // Taken back, or forgotten: nothing opens again, also after a restart.
            s.cancel("Bob", entry(4)).unwrap();
            drop(s);
            let mut s = Store::open(d.path()).unwrap();
            let a = s.account("Bob").unwrap();
            assert!(a.closed && a.password.is_none() && a.app.is_none());
            assert!(
                s.linked(&theirs).is_some(),
                "or they arrive as somebody new"
            );
            let version = || {
                let all: Everything = read(&d.path().join("accounts.json")).unwrap().unwrap();
                all.version
            };
            assert_eq!(version(), 3, "an older version would let them in");
            // An owner who cannot come in does not count as one.
            assert!(matches!(s.remove("Ada", entry(5)), Err(Refusal::LastOwner)));
            assert!(matches!(
                s.set_role("Ada", Role::Viewer, None, entry(5)),
                Err(Refusal::LastOwner)
            ));
            s.invite(again("two"), entry(6)).unwrap();
            s.join(&again("two"), account("Bob", role), entry(6))
                .unwrap();
            let a = s.account("Bob").unwrap();
            assert!(!a.closed && a.password.is_some() && a.link.is_none());
            assert_eq!(version(), 1);
        }
    }

    #[test]
    fn the_last_owner_gets_no_new_access_from_the_page() {
        let d = dir();
        let mut s = with_owner(d.path());
        let again = Invitation {
            again: true,
            ..invitation("Ada", Role::Owner)
        };
        assert!(matches!(s.invite(again, entry(2)), Err(Refusal::LastOwner)));
        assert!(s.account("Ada").unwrap().password.is_some());
    }

    #[test]
    fn an_invitation_works_once_and_until_its_end() {
        let d = dir();
        let mut s = with_owner(d.path());
        assert!(s.invitation("Ada", 1).is_none(), "used");
        s.invite(invitation("Bob", Role::Viewer), entry(2)).unwrap();
        assert!(matches!(
            s.invite(invitation("BOB", Role::Owner), entry(2)),
            Err(Refusal::Taken)
        ));
        assert!(matches!(
            s.invite(invitation("ada", Role::Owner), entry(2)),
            Err(Refusal::Taken)
        ));
        assert!(s.invitation("Bob", 100).is_none(), "too late");
        assert!(s.invitation("bob", 3).is_none() && s.invitation("../accounts", 3).is_none());
        let i = s.invitation("Bob", 3).unwrap();
        s.join(&i, account("Bob", Role::Viewer), entry(3)).unwrap();
        assert!(matches!(
            s.join(&i, account("Bob", Role::Viewer), entry(3)),
            Err(Refusal::Unknown)
        ));
        // All of it is there after a restart.
        drop(s);
        let s = Store::open(d.path()).unwrap();
        assert_eq!(s.accounts().len(), 2);
        assert_eq!(s.recent().count(), 3);
    }

    #[test]
    fn a_connection_belongs_to_one_account_and_an_older_version_does_not_read_it() {
        let d = dir();
        let mut s = with_owner(d.path());
        let written = || std::fs::read_to_string(d.path().join("accounts.json")).unwrap();
        assert!(written().contains("\"version\":1") && !written().contains("link"));
        let link = |sub: &str| Link {
            issuer: "i".into(),
            sub: sub.into(),
        };
        s.link("ada", Some(link("1")), entry(2)).unwrap();
        assert!(written().contains("\"version\":2"));
        let arrive =
            |s: &mut Store, name: &str, role, sub| s.arrive(name, role, link(sub), entry(3));
        assert!(matches!(
            arrive(&mut s, "Bob", Role::Viewer, "1"),
            Err(Refusal::Linked)
        ));
        assert!(matches!(
            arrive(&mut s, "ADA", Role::Viewer, "2"),
            Err(Refusal::Taken)
        ));
        assert!(matches!(
            arrive(&mut s, "Bob", Role::Owner, "2"),
            Err(Refusal::NoPassword)
        ));
        s.invite(invitation("Eva", Role::Viewer), entry(3)).unwrap();
        assert!(matches!(
            arrive(&mut s, "eva", Role::Viewer, "2"),
            Err(Refusal::Taken)
        ));
        arrive(&mut s, "Bob", Role::Viewer, "2").unwrap();
        // Nobody without a password of their own is an owner, and nobody loses the only way in.
        let owner = s.set_role("Bob", Role::Owner, None, entry(4));
        assert!(matches!(owner, Err(Refusal::NoPassword)));
        assert!(matches!(
            s.link("Bob", None, entry(4)),
            Err(Refusal::NoPassword)
        ));
        assert!(matches!(
            s.link("Ada", Some(link("3")), entry(4)),
            Err(Refusal::Linked)
        ));
        assert!(matches!(
            s.link("Ada", Some(link("2")), entry(4)),
            Err(Refusal::Linked)
        ));
        drop(s);
        let mut s = Store::open(d.path()).unwrap();
        assert_eq!(s.linked(&link("2")).unwrap().name, "Bob");
        s.link("Ada", None, entry(5)).unwrap();
        assert!(s.linked(&link("1")).is_none());
        s.remove("Bob", entry(6)).unwrap();
        assert!(written().contains("\"version\":1"));
    }

    #[test]
    fn the_command_asks_every_owner_for_the_code_again() {
        let d = dir();
        let mut s = with_owner(d.path());
        let link = Link {
            issuer: "i".into(),
            sub: "1".into(),
        };
        // Without a connection there is nothing that could let her in.
        s.set_no_code("Ada", Some("m".into()), entry(2)).unwrap();
        assert!(s.account("Ada").unwrap().no_code.is_none());
        s.link("Ada", Some(link), entry(2)).unwrap();
        s.set_no_code("Ada", Some("m".into()), entry(2)).unwrap();
        for at in 3..9 {
            s.came_without_code("Ada", entry(at)).unwrap();
        }
        drop(s);
        let mut s = Store::open(d.path()).unwrap();
        let came = &s.account("Ada").unwrap().no_code.as_ref().unwrap().came;
        assert_eq!(
            came.iter().map(|p| p.at).collect::<Vec<_>>(),
            [4, 5, 6, 7, 8]
        );
        assert_eq!(s.ask_code(9).unwrap(), 1);
        assert_eq!(s.ask_code(9).unwrap(), 0);
        drop(s);
        let s = Store::open(d.path()).unwrap();
        assert!(s.account("Ada").unwrap().no_code.is_none());
        assert!(s.recent().any(|e| e.what == Event::NoCodeOff("Ada".into())));
    }

    #[test]
    fn the_command_on_the_server_lets_a_locked_out_owner_in_again() {
        let d = dir();
        let mut s = with_owner(d.path());
        let again = Invitation {
            code: fingerprint(b"again"),
            ..invitation("Ada", Role::Owner)
        };
        leave_invitation(d.path(), &again).unwrap();
        let i = s.invitation("again", 5).unwrap();
        let new = Account {
            password: Some("new".into()),
            ..account("Ada", Role::Owner)
        };
        s.join(&i, new, entry(5)).unwrap();
        assert_eq!(s.accounts().len(), 1);
        assert_eq!(s.account("ADA").unwrap().password.as_deref(), Some("new"));
    }

    #[test]
    fn two_pages_do_not_write_over_each_other() {
        let d = dir();
        let first = with_owner(d.path());
        let second = Store::open(d.path()).unwrap_err().to_string();
        assert!(second.contains("another nerofs-console"), "{second}");
        // The command that lets somebody in works beside a running page.
        leave_invitation(d.path(), &invitation("Bob", Role::Viewer)).unwrap();
        assert!(first.invitation("Bob", 1).is_some());
        // Whatever ended the first one, nothing has to be removed by hand.
        drop(first);
        assert_eq!(Store::open(d.path()).unwrap().accounts().len(), 1);
    }

    #[test]
    fn there_is_always_an_owner() {
        let d = dir();
        let mut s = with_owner(d.path());
        assert!(matches!(s.remove("Ada", entry(2)), Err(Refusal::LastOwner)));
        assert!(matches!(
            s.set_role("ada", Role::Viewer, None, entry(2)),
            Err(Refusal::LastOwner)
        ));
        assert_eq!(
            s.recent().count(),
            1,
            "a refused change is not in the log as done"
        );
        drop(s);
        assert_eq!(
            Store::open(d.path()).unwrap().account("Ada").unwrap().role,
            Role::Owner
        );
    }

    #[test]
    fn a_code_of_the_app_does_not_count_twice_even_at_the_same_time() {
        let d = dir();
        let mut s = with_owner(d.path());
        s.signed_in("Ada", 7, entry(2)).unwrap();
        assert!(matches!(
            s.signed_in("Ada", 7, entry(2)),
            Err(Refusal::Unknown)
        ));
        assert!(matches!(
            s.signed_in("Eve", 8, entry(2)),
            Err(Refusal::Unknown)
        ));
    }

    #[test]
    fn damaged_or_open_files_stop_the_page_instead_of_forgetting_everybody() {
        let d = dir();
        drop(with_owner(d.path()));
        // Half a line at the end of the log is what a power cut leaves; that is no reason to stop.
        let mut log = OpenOptions::new()
            .append(true)
            .open(d.path().join("log.jsonl"))
            .unwrap();
        log.write_all(
            "{\"at\": 5, \"who\": \"Niccol\u{f2}"
                .as_bytes()
                .split_last()
                .unwrap()
                .1,
        )
        .unwrap();
        let mut s = Store::open(d.path()).unwrap();
        s.note(entry(9)).unwrap();
        drop(s);
        assert_eq!(Store::open(d.path()).unwrap().recent().count(), 2);
        let mode = std::fs::metadata(d.path().join("accounts.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(Store::open(d.path()).is_err());
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(d.path().join("accounts.json"), "{").unwrap();
        assert!(Store::open(d.path()).is_err());
    }
}
