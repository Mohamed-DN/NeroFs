// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! File spaces of single persons, made while the server runs (ADR-0023, `plan/phase-3/WP-3-SPACES.md`).
//!
//! The dataset is the only list. Below its root, all of it owned by root:
//!
//! - `open/NAME`: a space. Its group is the id, and the quota of that user is the limit. The person owns
//!   `files` and `streams` inside and cannot move or replace them.
//! - `closed/NAME-ID`: a closed one, with its files.
//! - `new`: where a space is put together before a rename makes it appear. Its group is the highest id that was
//!   ever given, so that no id comes back, also after somebody deleted a space.
//!
//! Nothing here deletes a file or reads one.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use hyper::StatusCode;
use nerofs_api::{Bytes, FileSpace, SpaceChange, SpaceList, SpaceName};
use nerofs_core::config::{MAX_SPACE_ID, MIN_SPACE_ID, SPACE_EXPORT_PREFIX, SpacesConfig};
use nerofs_core::id::InodeId;
use nerofs_core::principal::{AccessFlags, Principal};
use nerofs_core::{Error, ErrorKind};
use nerofs_metadata::schema::{QuotaLimits, QuotaSubject};
use nerofs_nfs::handle::export_id;
use nerofs_nfs::rpc::SquashPolicy;
use nerofs_nfs::{Dataset, Export, SharedExports};
use nerofs_vfs::vfs::QuotaStatus;
use nerofs_vfs::{Attr, FileType, SetAttr};

use crate::datasets::AdminDataset;
use crate::logging::AUDIT_TARGET;

const OPEN: &str = "open";
const CLOSED: &str = "closed";
const NEW: &str = "new";

/// Whether the folder at `path`, from the top of the dataset, belongs to the server: something else in it
/// would make every later order fail.
pub(crate) fn is_ours(path: &[Vec<u8>]) -> bool {
    match path {
        [] => true,
        [one] => [OPEN, CLOSED, NEW]
            .iter()
            .any(|n| one.eq_ignore_ascii_case(n.as_bytes())),
        _ => false,
    }
}
/// What a space holds: the person's files, and what the SMB bridge keeps beside them.
const INSIDE: [&str; 2] = [FILES, "streams"];
/// The person's files in a space.
pub(crate) const FILES: &str = "files";
const GIB: u128 = 1 << 30;
/// Smallest limit of a space.
const MIN_SIZE: u128 = 1 << 20;
/// A space may hold one file for so many bytes of its limit. Empty files use no space but fill metadata_dir.
const BYTES_PER_FILE: u128 = 64 * 1024;
/// So many files are allowed in the smallest space too.
const MIN_FILES: u64 = 100_000;
/// Closings and lowered limits together, through the socket for spaces, in [`HARM_TIME`]: a fault there must not keep
/// everybody from their files at once.
const MAX_HARMS: usize = 5;
const HARM_TIME: Duration = Duration::from_secs(3600);
/// Entries of a directory that are read at once.
const PAGE: u32 = 512;
/// Names that mean something else on a system, to Samba or to NeroFS.
const RESERVED: &[&str] = &[
    "admin",
    "administrator",
    "adm",
    "apt",
    "avahi",
    "backup",
    "bin",
    "closed",
    "daemon",
    "dbus",
    "everyone",
    "files",
    "games",
    "global",
    "gnats",
    "guest",
    "homes",
    "ipc",
    "irc",
    "kvm",
    "list",
    "lp",
    "mail",
    "man",
    "messagebus",
    "nerofs",
    "nerofs-spaces",
    "neronet",
    "nerosmb",
    "nerosmb-spaces",
    "nerosmb-users",
    "netlogon",
    "news",
    "nobody",
    "nogroup",
    "operator",
    "postgres",
    "print",
    "printers",
    "profiles",
    "proxy",
    "public",
    "root",
    "samba",
    "shadow",
    "shutdown",
    "sshd",
    "staff",
    "streams",
    "sudo",
    "sync",
    "sys",
    "sysvol",
    "tty",
    "users",
    "uucp",
    "video",
    "wheel",
    "www-data",
];

/// Why something about the spaces was not done.
#[derive(Debug)]
pub enum SpaceError {
    /// The request cannot be granted. Nothing was changed.
    Refused {
        /// The kind of refusal.
        status: StatusCode,
        /// Stable, for programs.
        code: &'static str,
        /// One sentence for a person.
        message: String,
        /// What to do about it.
        next_step: String,
    },
    /// The dataset failed.
    Engine(Error),
}

impl std::fmt::Display for SpaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { message, .. } => f.write_str(message),
            Self::Engine(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for SpaceError {}

impl From<Error> for SpaceError {
    fn from(e: Error) -> Self {
        Self::Engine(e)
    }
}

type Result<T> = std::result::Result<T, SpaceError>;

fn refused(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    next_step: impl Into<String>,
) -> SpaceError {
    SpaceError::Refused {
        status,
        code,
        message: message.into(),
        next_step: next_step.into(),
    }
}

fn conflict(
    code: &'static str,
    message: impl Into<String>,
    next_step: impl Into<String>,
) -> SpaceError {
    refused(StatusCode::CONFLICT, code, message, next_step)
}

/// The dataset is not as this module leaves it.
fn unclear(what: impl std::fmt::Display) -> SpaceError {
    conflict(
        "spaces_unclear",
        format!("the dataset for spaces is not as NeroFS leaves it: {what}"),
        "The dataset named in [spaces] must be used for spaces only. If it is, keep it as it is and read \
         docs/OPERATIONS.md, section 5.11.",
    )
}

/// The rules for the name of a new space. It becomes a share, an account and a part of an address, so it has to
/// be the same in all of them and on every keyboard.
pub(crate) fn check_name(name: &str) -> Result<()> {
    let why = if !well_formed(name) {
        "the name of a space has 2 to 20 small letters without accents, digits and -, begins with a letter and does not \
         end with -"
    } else if RESERVED.contains(&name) || name.ends_with("-deleted") {
        "this name has a meaning of its own on a server"
    } else {
        return Ok(());
    };
    Err(refused(
        StatusCode::UNPROCESSABLE_ENTITY,
        "bad_name",
        why,
        "Choose another name, for example anna.",
    ))
}

fn well_formed(name: &str) -> bool {
    (2..=20).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The export of the space `id`. It holds the id and not the name, so a handle from one space never fits another
/// that gets the same name later.
pub(crate) fn export_name(id: u32) -> String {
    format!("{SPACE_EXPORT_PREFIX}{id}")
}

fn limits_for(size: u128) -> QuotaLimits {
    let files = u64::try_from(size / BYTES_PER_FILE).unwrap_or(u64::MAX);
    QuotaLimits {
        bytes: Some(size),
        inodes: Some(files.max(MIN_FILES)),
    }
}

/// The three directories.
struct Places {
    open: InodeId,
    closed: InodeId,
    new: Attr,
}

/// A space as the dataset has it.
struct Found {
    name: String,
    id: u32,
    open: bool,
    quota: QuotaStatus,
}

impl Found {
    fn entry(&self) -> String {
        if self.open {
            self.name.clone()
        } else {
            closed_entry(&self.name, self.id)
        }
    }

    fn size(&self) -> u128 {
        self.quota.limits.bytes.unwrap_or_default()
    }

    fn told(&self) -> FileSpace {
        FileSpace {
            name: self.name.clone(),
            id: self.id,
            open: self.open,
            export: self.open.then(|| export_name(self.id)),
            space_used: Bytes(self.quota.usage.bytes),
            space_limit: Bytes(self.size()),
            files_used: self.quota.usage.inodes,
            files_limit: self.quota.limits.inodes.unwrap_or_default(),
        }
    }
}

fn closed_entry(name: &str, id: u32) -> String {
    format!("{name}-{id}")
}

struct Known {
    places: Places,
    /// By name, open before closed.
    spaces: Vec<Found>,
    /// The highest id that was ever given.
    highest: u32,
}

impl Known {
    fn promised(&self) -> u128 {
        self.spaces.iter().map(Found::size).sum()
    }

    /// The space `name`: that with `id`, else the open one, else the only closed one.
    fn find(&self, name: &str, id: Option<u32>) -> Result<&Found> {
        let mut named = self.spaces.iter().filter(|s| s.name == name);
        let missing = || {
            refused(
                StatusCode::NOT_FOUND,
                "no_such_space",
                "there is no such space",
                "`nerofs space list` shows them.",
            )
        };
        if let Some(id) = id {
            return named.find(|s| s.id == id).ok_or_else(missing);
        }
        let first = named.next().ok_or_else(missing)?;
        if !first.open && named.next().is_some() {
            return Err(conflict(
                "which_space",
                "several closed spaces have this name",
                "Say which with --id: `nerofs space list` shows the numbers.",
            ));
        }
        Ok(first)
    }
}

#[derive(Default)]
struct Turn {
    /// Whether every open space was offered since the start.
    served: bool,
    harms: VecDeque<Instant>,
}

impl Turn {
    /// Counts one closing or lowered limit of the space `name`, or refuses it.
    fn harm(&mut self, name: &str) -> Result<()> {
        let now = Instant::now();
        self.harms.retain(|at| now.duration_since(*at) < HARM_TIME);
        if self.harms.len() >= MAX_HARMS {
            return Err(refused(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_closings",
                format!(
                    "{MAX_HARMS} spaces were closed or made smaller within an hour, and no more are from here"
                ),
                format!(
                    "On the file server: nerofs space close {name}, or nerofs space limit {name}"
                ),
            ));
        }
        self.harms.push_back(now);
        Ok(())
    }
}

/// The spaces of the server. It does not keep the dataset open.
pub struct Spaces {
    config: SpacesConfig,
    dataset: Weak<dyn Dataset>,
    admin: Arc<dyn AdminDataset>,
    exports: Weak<SharedExports>,
    /// One look or change at a time.
    turn: Mutex<Turn>,
    /// As they were at the last look or change, for whoever must not wait for a disk.
    names: Mutex<Vec<SpaceName>>,
}

impl std::fmt::Debug for Spaces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spaces")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Spaces {
    /// The spaces in `dataset`, of which `admin` is the other view. Until [`Self::list`] succeeds once, clients
    /// are told to try again later.
    #[must_use]
    pub fn new(
        config: &SpacesConfig,
        dataset: &Arc<dyn Dataset>,
        admin: Arc<dyn AdminDataset>,
        exports: &Arc<SharedExports>,
    ) -> Self {
        exports.set_unlisted(dataset.id(), true);
        Self {
            config: config.clone(),
            dataset: Arc::downgrade(dataset),
            admin,
            exports: Arc::downgrade(exports),
            turn: Mutex::new(Turn::default()),
            names: Mutex::default(),
        }
    }

    /// What the spaces are called, without asking the disk.
    #[must_use]
    pub fn names(&self) -> Vec<SpaceName> {
        let names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        names.clone()
    }

    /// The answer to a change, and its name for [`Self::names`].
    fn done(&self, space: FileSpace, changed: bool) -> SpaceChange {
        let new = SpaceName {
            name: space.name.clone(),
            id: space.id,
            open: space.open,
        };
        let mut names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        match names.iter_mut().find(|n| n.id == new.id) {
            Some(n) => *n = new,
            None => names.push(new),
        }
        SpaceChange { space, changed }
    }

    /// The name of the dataset that holds them.
    #[must_use]
    pub fn dataset_name(&self) -> &str {
        &self.config.dataset
    }

    /// Every space. The first call after the start also prepares the dataset and offers the open ones.
    ///
    /// # Errors
    ///
    /// [`SpaceError`].
    pub fn list(&self) -> Result<SpaceList> {
        let work = self.begin()?;
        let known = work.known;
        Ok(SpaceList {
            max_spaces: self.config.max_spaces,
            max_space: Bytes(self.max_space()),
            max_total: Bytes(self.max_total()),
            promised: Bytes(known.promised()),
            spaces: known.spaces.iter().map(Found::told).collect(),
        })
    }

    /// Makes the space `name` with room for `size` bytes, or finds it as it was made. With `beside_closed` also
    /// when closed ones have that name.
    ///
    /// # Errors
    ///
    /// [`SpaceError`].
    pub fn create(&self, name: &str, size: u128, beside_closed: bool) -> Result<SpaceChange> {
        check_name(name)?;
        self.check_size(size)?;
        let work = self.begin()?;
        let known = &work.known;
        let mut named = known.spaces.iter().filter(|s| s.name == name).peekable();
        if let Some(there) = named.peek().filter(|s| s.open) {
            if there.size() != size {
                return Err(conflict(
                    "space_exists",
                    "a space with this name exists already, with another limit",
                    format!(
                        "Choose another name, or change its limit: nerofs space limit {name} --size SIZE"
                    ),
                ));
            }
            // An earlier request may have ended between the rename and this.
            work.dataset.sync()?;
            self.offer(&work, there)?;
            return Ok(self.done(there.told(), false));
        }
        if named.peek().is_some() && !beside_closed {
            return Err(conflict(
                "name_closed",
                "a closed space has this name, with the files of whoever had it",
                format!(
                    "On the file server, open that one again with `nerofs space open {name}`, or give the name to another \
                     person with `nerofs space create {name} --size SIZE --beside-closed`."
                ),
            ));
        }
        if known.spaces.len() >= usize::try_from(self.config.max_spaces).unwrap_or(usize::MAX) {
            return Err(conflict(
                "too_many_spaces",
                format!(
                    "there are {} spaces already, closed ones included, and no more are allowed",
                    known.spaces.len()
                ),
                "Raise max_spaces in [spaces] of the server's configuration, or delete a closed one: docs/OPERATIONS.md, \
                 section 5.11.",
            ));
        }
        self.check_total(known.promised().saturating_add(size))?;
        let id = self.next_id(&work)?;
        self.make(&work, name, id, size)?;
        let made = Found {
            name: name.to_owned(),
            id,
            open: true,
            quota: self.admin.quota(QuotaSubject::User(id))?,
        };
        work.dataset.sync()?;
        self.offer(&work, &made)?;
        record("space_made", &made);
        Ok(self.done(made.told(), true))
    }

    /// Changes the limit of a space. One that holds more keeps it all and can only shrink. `slowly`: not below what
    /// is in use, and no more than five closings and lowered limits in an hour.
    ///
    /// # Errors
    ///
    /// [`SpaceError`].
    pub fn limit(
        &self,
        name: &str,
        id: Option<u32>,
        size: u128,
        slowly: bool,
    ) -> Result<SpaceChange> {
        self.check_size(size)?;
        let mut work = self.begin()?;
        let found = work.known.find(name, id)?;
        let subject = QuotaSubject::User(found.id);
        let changed = found.quota.limits != limits_for(size);
        if slowly && size < found.size() {
            let (limits, usage) = (limits_for(size), found.quota.usage);
            if limits.bytes.is_some_and(|l| l < usage.bytes)
                || limits.inodes.is_some_and(|l| l < usage.inodes)
            {
                return Err(conflict(
                    "in_use",
                    "the space holds more than that, and nothing could be written to it any more",
                    format!("On the file server: nerofs space limit {name} --size SIZE"),
                ));
            }
            work.turn.harm(name)?;
        }
        if changed {
            if size > found.size() {
                let others = work.known.promised() - found.size();
                self.check_total(others.saturating_add(size))?;
            }
            self.admin.set_quota(subject, limits_for(size))?;
        }
        let now = Found {
            name: found.name.clone(),
            quota: self.admin.quota(subject)?,
            ..*found
        };
        Ok(self.done(now.told(), changed))
    }

    /// Ends the access to a space and keeps its files. `slowly`: no more than five, with lowered limits, in an hour.
    ///
    /// # Errors
    ///
    /// [`SpaceError`].
    pub fn close(&self, name: &str, id: Option<u32>, slowly: bool) -> Result<SpaceChange> {
        let mut work = self.begin()?;
        let found = work.known.find(name, id)?;
        if !found.open {
            work.dataset.sync()?;
            return Ok(self.done(found.told(), false));
        }
        if slowly {
            work.turn.harm(name)?;
        }
        let places = &work.known.places;
        let entry = closed_entry(&found.name, found.id);
        work.dataset.rename(
            &Principal::root(),
            places.open,
            found.name.as_bytes(),
            places.closed,
            entry.as_bytes(),
        )?;
        work.exports.remove(&export_name(found.id));
        record("space_closed", found);
        work.dataset.sync()?;
        Ok(self.done(
            FileSpace {
                open: false,
                export: None,
                ..found.told()
            },
            true,
        ))
    }

    /// Lets a closed space be used again, with its files, id and limit.
    ///
    /// # Errors
    ///
    /// [`SpaceError`].
    pub fn open(&self, name: &str, id: Option<u32>) -> Result<SpaceChange> {
        let work = self.begin()?;
        let found = work.known.find(name, id)?;
        let changed = !found.open;
        if changed {
            if work.known.spaces.iter().any(|s| s.open && s.name == name) {
                return Err(conflict(
                    "name_in_use",
                    "another open space has this name now",
                    "Close that one first, if this one is to have the name.",
                ));
            }
            let places = &work.known.places;
            work.dataset.rename(
                &Principal::root(),
                places.closed,
                found.entry().as_bytes(),
                places.open,
                name.as_bytes(),
            )?;
        }
        work.dataset.sync()?;
        let now = Found {
            name: found.name.clone(),
            open: true,
            ..*found
        };
        self.offer(&work, &now)?;
        if changed {
            record("space_opened", &now);
        }
        Ok(self.done(now.told(), changed))
    }

    fn max_space(&self) -> u128 {
        u128::from(self.config.max_space_gib) * GIB
    }

    fn max_total(&self) -> u128 {
        u128::from(self.config.max_total_gib) * GIB
    }

    fn check_size(&self, size: u128) -> Result<()> {
        if (MIN_SIZE..=self.max_space()).contains(&size) {
            return Ok(());
        }
        Err(refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "bad_size",
            format!(
                "the limit of a space is 1 MiB to {} GiB on this server",
                self.config.max_space_gib
            ),
            "Ask for less, or raise max_space_gib in [spaces] of the server's configuration.",
        ))
    }

    fn check_total(&self, total: u128) -> Result<()> {
        if total <= self.max_total() {
            return Ok(());
        }
        Err(conflict(
            "total_reached",
            format!(
                "the limits of all spaces, closed ones included, may add up to {} GiB, and this would be more",
                self.config.max_total_gib
            ),
            "Ask for less, lower the limit of another space, or raise max_total_gib in [spaces] of the server's \
             configuration.",
        ))
    }

    /// Takes the turn and reads what there is.
    fn begin(&self) -> Result<Work<'_>> {
        let turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        let (Some(dataset), Some(exports)) = (self.dataset.upgrade(), self.exports.upgrade())
        else {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "the dataset is closed because the server stops",
            )
            .into());
        };
        // Without it no limit holds.
        if !self.admin.quota_accounting()? {
            self.admin.set_quota_accounting(true)?;
        }
        let ds = dataset.as_ref();
        let places = prepare(ds)?;
        let known = self.read(ds, places)?;
        let names = known.spaces.iter().map(|s| SpaceName {
            name: s.name.clone(),
            id: s.id,
            open: s.open,
        });
        *self.names.lock().unwrap_or_else(PoisonError::into_inner) = names.collect();
        let mut work = Work {
            turn,
            dataset,
            exports,
            known,
        };
        if !work.turn.served {
            let open = work.known.spaces.iter().filter(|s| s.open);
            // All are tried: one that fails does not keep the others out.
            let mut failed = None;
            for space in open {
                if let Err(e) = self.offer(&work, space) {
                    tracing::error!(space = %space.name, id = space.id, error = %e, "space not served");
                    failed = Some(e);
                }
            }
            if let Some(e) = failed {
                return Err(e);
            }
            work.exports.set_unlisted(work.dataset.id(), false);
            work.turn.served = true;
        }
        Ok(work)
    }

    fn read(&self, ds: &dyn Dataset, places: Places) -> Result<Known> {
        let mut spaces = Vec::new();
        let mut ids = HashSet::new();
        // Its first value is 0.
        let mut highest = places.new.gid;
        for (dir, open) in [(places.open, true), (places.closed, false)] {
            for (entry, attr) in entries(ds, dir)? {
                let where_ = if open { OPEN } else { CLOSED };
                let id = attr.gid;
                let name = if open {
                    Some(entry.as_str())
                } else {
                    entry.strip_suffix(&format!("-{id}"))
                };
                let name = name.filter(|n| well_formed(n)).ok_or_else(|| {
                    unclear(format_args!("{where_} holds {entry:?}, which is no space"))
                })?;
                let sound = attr.file_type == FileType::Directory
                    && attr.uid == 0
                    && (MIN_SPACE_ID..=MAX_SPACE_ID).contains(&id)
                    && ids.insert(id);
                if !sound {
                    return Err(unclear(format_args!(
                        "the owner, group or type of {where_}/{entry} was changed"
                    )));
                }
                let quota = self.admin.quota(QuotaSubject::User(id))?;
                if quota.limits.bytes.is_none() || quota.limits.inodes.is_none() {
                    return Err(unclear(format_args!("{where_}/{entry} has no limit")));
                }
                highest = highest.max(id);
                spaces.push(Found {
                    name: name.to_owned(),
                    id,
                    open,
                    quota,
                });
            }
        }
        spaces.sort_by(|a, b| (&a.name, !a.open, a.id).cmp(&(&b.name, !b.open, b.id)));
        Ok(Known {
            places,
            spaces,
            highest,
        })
    }

    /// An id that no space ever had, and whose export no handle of another export fits.
    fn next_id(&self, work: &Work<'_>) -> Result<u32> {
        let taken: HashSet<u32> = work.known.spaces.iter().map(|s| handle_id(s.id)).collect();
        let first = self
            .config
            .first_id
            .max(work.known.highest.saturating_add(1));
        (first..=MAX_SPACE_ID)
            .find(|id| {
                let export = handle_id(*id);
                !taken.contains(&export) && !work.exports.uses_id(export)
            })
            .ok_or_else(|| {
                conflict(
                    "no_ids_left",
                    "every number for a space was given once",
                    "Use a new dataset for new spaces.",
                )
            })
    }

    /// Puts the space together out of sight and lets it appear with one rename. A server that dies in between
    /// leaves something in `new`, which the next call removes.
    fn make(&self, work: &Work<'_>, name: &str, id: u32, size: u128) -> Result<()> {
        let ds = work.dataset.as_ref();
        let root = Principal::root();
        let Places { open, new, .. } = &work.known.places;
        clean(ds, new.ino)?;
        // Before anything belongs to the id, so that it is never given again.
        own(ds, new.ino, 0, id, 0o700)?;
        self.admin
            .set_quota(QuotaSubject::User(id), limits_for(size))?;
        let entry = id.to_string();
        let space = ds.mkdir(&root, new.ino, entry.as_bytes(), 0o700)?;
        for inside in INSIDE {
            let dir = ds.mkdir(&root, space.ino, inside.as_bytes(), 0o700)?;
            own(ds, dir.ino, id, id, 0o700)?;
        }
        own(ds, space.ino, 0, id, 0o750)?;
        ds.rename(&root, new.ino, entry.as_bytes(), *open, name.as_bytes())?;
        Ok(())
    }

    /// Lets the zones of the configuration mount an open space, as its user whoever asks.
    fn offer(&self, work: &Work<'_>, space: &Found) -> Result<()> {
        let export = export_name(space.id);
        if work.exports.offers(&export) {
            return Ok(());
        }
        let mut export = Export::new(
            export,
            Arc::clone(&work.dataset),
            vec![OPEN.to_owned(), space.name.clone()],
            self.config.zones.clone(),
            SquashPolicy {
                root_squash: true,
                all_squash: true,
                anon_uid: space.id,
                anon_gid: space.id,
            },
        )
        .with_reserved_port(true);
        if let (Some(uid), Some(gid)) = (self.config.shown_uid, self.config.shown_gid) {
            export = export.shown_as(uid, gid);
        }
        work.exports.add(vec![export])?;
        Ok(())
    }
}

/// The turn, and what there was when it began.
struct Work<'a> {
    turn: MutexGuard<'a, Turn>,
    dataset: Arc<dyn Dataset>,
    exports: Arc<SharedExports>,
    known: Known,
}

fn handle_id(space: u32) -> u32 {
    export_id(&export_name(space))
}

/// For the log: the number is known only now.
fn record(event: &'static str, space: &Found) {
    tracing::info!(
        target: AUDIT_TARGET, event, space = %space.name, id = space.id, space_limit = %space.size(),
        "file space"
    );
}

/// Finds the three directories, or makes them in an empty dataset.
fn prepare(ds: &dyn Dataset) -> Result<Places> {
    let root = ds.getattr(InodeId::ROOT)?;
    let mut there = entries(ds, root.ino)?;
    if let Some((other, _)) = there
        .iter()
        .find(|(name, _)| ![OPEN, CLOSED, NEW].contains(&name.as_str()))
    {
        return Err(unclear(format_args!("it holds {other:?}")));
    }
    // It is made first and knows the highest id.
    if !there.is_empty() && !there.iter().any(|(name, _)| name == NEW) {
        return Err(unclear(format_args!("{NEW} is missing")));
    }
    if (root.uid, root.gid, root.mode) != (0, 0, 0o711) {
        own(ds, root.ino, 0, 0, 0o711)?;
    }
    let mut place = |name: &str, mode: u32| -> Result<Attr> {
        let found = there.iter().position(|(n, _)| n == name);
        let Some(at) = found else {
            // The mode comes with it, and root owns it.
            return Ok(ds.mkdir(&Principal::root(), root.ino, name.as_bytes(), mode)?);
        };
        let (_, attr) = there.swap_remove(at);
        if attr.file_type != FileType::Directory || attr.uid != 0 || attr.mode != mode {
            return Err(unclear(format_args!(
                "the owner, mode or type of {name} was changed"
            )));
        }
        Ok(attr)
    };
    let places = (
        place(NEW, 0o700)?,
        place(OPEN, 0o711)?,
        place(CLOSED, 0o700)?,
    );
    let (new, open, closed) = places;
    if new.gid != 0 && !(MIN_SPACE_ID..=MAX_SPACE_ID).contains(&new.gid) {
        return Err(unclear("the group of new was changed"));
    }
    Ok(Places {
        open: open.ino,
        closed: closed.ino,
        new,
    })
}

/// Removes what a server that died left in `new`. Those directories are empty: nobody could reach them.
fn clean(ds: &dyn Dataset, new: InodeId) -> Result<()> {
    let root = Principal::root();
    for (left, attr) in entries(ds, new)? {
        for (inside, _) in entries(ds, attr.ino)? {
            ds.rmdir(&root, attr.ino, inside.as_bytes())?;
        }
        ds.rmdir(&root, new, left.as_bytes())?;
    }
    Ok(())
}

fn own(ds: &dyn Dataset, ino: InodeId, uid: u32, gid: u32, mode: u32) -> Result<()> {
    let set = SetAttr {
        uid: Some(uid),
        gid: Some(gid),
        mode: Some(mode),
        ..SetAttr::default()
    };
    ds.setattr(&Principal::root(), ino, set, AccessFlags::default())?;
    Ok(())
}

/// Everything in a directory with its attributes.
fn entries(ds: &dyn Dataset, dir: InodeId) -> Result<Vec<(String, Attr)>> {
    let (mut found, mut cookie, mut verifier) = (Vec::new(), 0, 0);
    loop {
        let page = ds.readdir(&Principal::root(), dir, cookie, verifier, PAGE)?;
        verifier = page.verifier;
        let last = page.entries.last().map(|e| e.cookie);
        for entry in page.entries {
            let name = String::from_utf8(entry.name)
                .map_err(|e| unclear(format_args!("a name in it is no text: {e}")))?;
            found.push((name, ds.getattr(entry.ino)?));
        }
        match last {
            Some(last) if !page.eof => cookie = last,
            _ => return Ok(found),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_the_same_everywhere() {
        for good in ["anna", "a1", "anna-2", "abcdefghijklmnopqrst", "x-y-z"] {
            assert!(check_name(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "a",
            "Anna",
            "1anna",
            "-anna",
            "anna-",
            "an na",
            "an_na",
            "a.b",
            "..",
            "a/b",
            "ann\u{e0}",
            "anna$",
            "anna\n",
            "abcdefghijklmnopqrstu",
            "root",
            "nerofs",
            "homes",
            "ipc",
            "anna-deleted",
        ] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_number_of_files_follows_the_size() {
        assert_eq!(limits_for(MIN_SIZE).inodes, Some(MIN_FILES));
        assert_eq!(limits_for(100 * GIB).inodes, Some(1_638_400));
    }
}
