// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Who opened, changed or deleted what: the calls of one client on a dataset that is recorded
//! (`plan/phase-3/WP-3-AUDIT.md`).
//!
//! [`Recorded`] stands before the dataset for the time of one call. It does what the dataset does, and tells the
//! record ([`FileAudit`]) what came of it. The procedures of [`crate::nfs`] know nothing of it, except that with
//! [`FileAudit::strict`] a reply waits for its events.

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nerofs_core::audit::EventKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_vfs::{
    Attr, DirPage, FileType, Gone, Limits, Moved, PathConf, SetAttr, StatFs, WriteReply,
};
use tokio::sync::OwnedSemaphorePermit;

use crate::export::{CREATE_VERIFIER_LEN, Dataset, Resolved};
use crate::nfs3::status_of;

/// Who makes a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    /// The export.
    pub export: String,
    /// The user whose rights count.
    pub uid: u32,
    /// Their group.
    pub gid: u32,
    /// The user that the client named.
    pub claimed_uid: Option<u32>,
    /// Its address.
    pub address: IpAddr,
    /// The person and device, if the network vouches for them.
    pub caller: Option<Arc<str>>,
}

/// A name in a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place<'a> {
    /// The folder.
    pub folder: InodeId,
    /// The name, as the client sent it.
    pub name: &'a [u8],
}

/// What a call did, or would have done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileEvent<'a> {
    /// What happened: [`EventKind::Refused`] for what was refused.
    pub kind: EventKind,
    /// What was refused.
    pub what: Option<EventKind>,
    /// The name. `None` for a call that names only an inode.
    pub place: Option<Place<'a>>,
    /// The new name of a rename.
    pub to: Option<Place<'a>>,
    /// The file or folder.
    pub inode: Option<InodeId>,
    /// What a deleted name led to, or a renamed one.
    pub before: Option<Gone>,
    /// What a rename replaced.
    pub replaced: Option<Gone>,
    /// What was asked to be set.
    pub set: SetAttr,
    /// So many bytes were read or written.
    pub bytes: u64,
    /// The answer to a refused call.
    pub reason: Option<u32>,
}

impl<'a> FileEvent<'a> {
    /// An event about which nothing more is known.
    #[must_use]
    pub fn new(kind: EventKind) -> Self {
        Self {
            kind,
            what: None,
            place: None,
            to: None,
            inode: None,
            before: None,
            replaced: None,
            set: SetAttr::default(),
            bytes: 0,
            reason: None,
        }
    }

    fn at(self, folder: InodeId, name: &'a [u8]) -> Self {
        Self {
            place: Some(Place { folder, name }),
            ..self
        }
    }

    fn of(self, ino: InodeId) -> Self {
        Self {
            inode: Some(ino),
            ..self
        }
    }
}

/// The right to do something that will be recorded. Keeps a place among those who wait until it is dropped.
#[derive(Debug)]
pub struct Admission {
    _place: OwnedSemaphorePermit,
}

impl Admission {
    /// One that holds `place`.
    #[must_use]
    pub const fn new(place: OwnedSemaphorePermit) -> Self {
        Self { _place: place }
    }
}

/// Tells when an event is on disk: `true`, or `false` if it never will be.
pub type Durable = Pin<Box<dyn Future<Output = bool> + Send>>;

/// The record of one dataset. Nothing here may wait for a disk except [`Durable`].
pub trait FileAudit: Send + Sync + 'static {
    /// Whether reads are recorded.
    fn reads(&self) -> bool;

    /// Whether nothing is reported as done before its record is on disk.
    fn strict(&self) -> bool;

    /// Asked before each call that will be recorded, if [`FileAudit::strict`]. `None`: the record cannot be written now, or
    /// too many wait for it.
    fn admit(&self) -> Option<Admission>;

    /// Takes an event. Returns its number for [`FileAudit::durable`].
    fn record(&self, who: &Arc<Actor>, event: &FileEvent<'_>) -> u64;

    /// Waits for the event with the number `number`, without keeping the dataset open.
    fn durable(&self, number: u64) -> Durable;

    /// `name` in `folder` leads to `ino`, as somebody has just seen.
    fn learn(&self, folder: InodeId, name: &[u8], ino: InodeId, file_type: FileType);

    /// The same for a page of a folder.
    fn learn_page(&self, folder: InodeId, page: &DirPage);
}

/// A dataset for the time of one call.
pub(crate) struct Recorded {
    inner: Arc<dyn Dataset>,
    audit: Arc<dyn FileAudit>,
    who: Arc<Actor>,
    /// The number of the newest event of this call, 0 for none.
    newest: Arc<AtomicU64>,
}

impl Recorded {
    pub(crate) fn new(
        inner: Arc<dyn Dataset>,
        audit: Arc<dyn FileAudit>,
        who: Actor,
        newest: Arc<AtomicU64>,
    ) -> Self {
        Self {
            inner,
            audit,
            who: Arc::new(who),
            newest,
        }
    }

    fn record(&self, event: &FileEvent<'_>) {
        let number = self.audit.record(&self.who, event);
        self.newest.fetch_max(number, Ordering::AcqRel);
    }

    /// Records a refusal, and gives `out` back. Other errors change nothing and say nothing about the caller.
    fn tell<T>(&self, out: Result<T>, event: FileEvent<'_>) -> Result<T> {
        if let Err(e) = &out {
            self.refused(e, event);
        }
        out
    }

    fn refused(&self, e: &Error, event: FileEvent<'_>) {
        if matches!(
            e.kind(),
            ErrorKind::PermissionDenied | ErrorKind::NotPermitted
        ) {
            self.record(&FileEvent {
                kind: EventKind::Refused,
                what: Some(event.kind),
                reason: Some(status_of(e.kind())),
                ..event
            });
        }
    }

    /// `name` was made and leads to `attr`.
    fn made(&self, kind: EventKind, dir: InodeId, name: &[u8], attr: &Attr) {
        self.audit.learn(dir, name, attr.ino, attr.file_type);
        self.record(&FileEvent::new(kind).at(dir, name).of(attr.ino));
    }
}

impl Dataset for Recorded {
    fn id(&self) -> DatasetId {
        self.inner.id()
    }

    fn resolve(&self, components: &[String]) -> Result<Resolved> {
        self.inner.resolve(components)
    }

    fn epoch(&self) -> u64 {
        self.inner.epoch()
    }

    fn getattr(&self, ino: InodeId) -> Result<Attr> {
        self.inner.getattr(ino)
    }

    fn lookup(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Attr> {
        let out = self.inner.lookup(p, dir, name);
        if let Ok(a) = &out
            && name != b"."
            && name != b".."
        {
            self.audit.learn(dir, name, a.ino, a.file_type);
        }
        self.tell(out, FileEvent::new(EventKind::Read).at(dir, name))
    }

    fn access(&self, p: &Principal, ino: InodeId, requested: AccessMask) -> Result<AccessMask> {
        self.inner.access(p, ino, requested)
    }

    fn create(&self, p: &Principal, dir: InodeId, name: &[u8], mode: u32) -> Result<Attr> {
        let out = self.inner.create(p, dir, name, mode);
        if let Ok(a) = &out {
            self.made(EventKind::Created, dir, name, a);
        }
        self.tell(out, FileEvent::new(EventKind::Created).at(dir, name))
    }

    fn create_exclusive(
        &self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        verifier: [u8; CREATE_VERIFIER_LEN],
    ) -> Result<(Attr, bool)> {
        let out = self.inner.create_exclusive(p, dir, name, mode, verifier);
        if let Ok((a, true)) = &out {
            self.made(EventKind::Created, dir, name, a);
        }
        self.tell(out, FileEvent::new(EventKind::Created).at(dir, name))
    }

    fn mkdir(&self, p: &Principal, dir: InodeId, name: &[u8], mode: u32) -> Result<Attr> {
        let out = self.inner.mkdir(p, dir, name, mode);
        if let Ok(a) = &out {
            self.made(EventKind::FolderCreated, dir, name, a);
        }
        self.tell(out, FileEvent::new(EventKind::FolderCreated).at(dir, name))
    }

    fn symlink(&self, p: &Principal, dir: InodeId, name: &[u8], target: &[u8]) -> Result<Attr> {
        let out = self.inner.symlink(p, dir, name, target);
        if let Ok(a) = &out {
            self.made(EventKind::SpecialCreated, dir, name, a);
        }
        self.tell(out, FileEvent::new(EventKind::SpecialCreated).at(dir, name))
    }

    fn readlink(&self, ino: InodeId) -> Result<Vec<u8>> {
        self.inner.readlink(ino)
    }

    fn link(&self, p: &Principal, ino: InodeId, dir: InodeId, name: &[u8]) -> Result<Attr> {
        let event = FileEvent::new(EventKind::Linked).at(dir, name).of(ino);
        let out = self.inner.link(p, ino, dir, name);
        if out.is_ok() {
            self.record(&event);
        }
        self.tell(out, event)
    }

    fn read(
        &self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        len: u32,
        flags: AccessFlags,
    ) -> Result<Vec<u8>> {
        let event = FileEvent::new(EventKind::Read).of(ino);
        let out = self.inner.read(p, ino, offset, len, flags);
        if let Ok(data) = &out
            && self.audit.reads()
        {
            self.record(&FileEvent {
                bytes: data.len() as u64,
                ..event
            });
        }
        self.tell(out, event)
    }

    fn write(
        &self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        data: &[u8],
        class: Durability,
        flags: AccessFlags,
    ) -> Result<WriteReply> {
        let event = FileEvent::new(EventKind::Written).of(ino);
        let out = self.inner.write(p, ino, offset, data, class, flags);
        if let Ok(reply) = &out {
            self.record(&FileEvent {
                bytes: u64::from(reply.written),
                ..event
            });
        }
        self.tell(out, event)
    }

    fn setattr(
        &self,
        p: &Principal,
        ino: InodeId,
        set: SetAttr,
        flags: AccessFlags,
    ) -> Result<Attr> {
        let event = FileEvent {
            set,
            ..FileEvent::new(EventKind::Changed).of(ino)
        };
        let out = self.inner.setattr(p, ino, set, flags);
        // Times alone change with every copy and tell nobody anything.
        let told = set.mode.is_some() || set.uid.is_some() || set.gid.is_some();
        if out.is_ok() && (told || set.size.is_some()) {
            self.record(&event);
        }
        self.tell(out, event)
    }

    fn unlink(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Gone> {
        self.removed(
            EventKind::Deleted,
            self.inner.unlink(p, dir, name),
            dir,
            name,
        )
    }

    fn rmdir(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Gone> {
        self.removed(
            EventKind::FolderDeleted,
            self.inner.rmdir(p, dir, name),
            dir,
            name,
        )
    }

    fn rename(
        &self,
        p: &Principal,
        sdir: InodeId,
        sname: &[u8],
        ddir: InodeId,
        dname: &[u8],
    ) -> Result<Option<Moved>> {
        let out = self.inner.rename(p, sdir, sname, ddir, dname);
        let event = FileEvent {
            to: Some(Place {
                folder: ddir,
                name: dname,
            }),
            ..FileEvent::new(EventKind::Renamed).at(sdir, sname)
        };
        if let Ok(Some(m)) = &out {
            self.record(&FileEvent {
                inode: Some(m.moved.ino),
                before: Some(m.moved),
                replaced: m.replaced,
                ..event
            });
        }
        self.tell(out, event)
    }

    fn readdir(
        &self,
        p: &Principal,
        dir: InodeId,
        cookie: u64,
        verifier: u64,
        limit: u32,
    ) -> Result<DirPage> {
        let out = self.inner.readdir(p, dir, cookie, verifier, limit);
        // READDIRPLUS gives handles, so a client may read a file without asking for its name.
        if let Ok(page) = &out {
            self.audit.learn_page(dir, page);
        }
        self.tell(out, FileEvent::new(EventKind::Read).of(dir))
    }

    fn statfs(&self) -> Result<StatFs> {
        self.inner.statfs()
    }

    fn statfs_of(&self, uid: u32) -> Result<StatFs> {
        self.inner.statfs_of(uid)
    }

    fn pathconf(&self) -> PathConf {
        self.inner.pathconf()
    }

    fn limits(&self) -> Limits {
        self.inner.limits()
    }

    fn sync(&self) -> Result<()> {
        self.inner.sync()
    }
}

impl Recorded {
    fn removed(
        &self,
        kind: EventKind,
        out: Result<Gone>,
        dir: InodeId,
        name: &[u8],
    ) -> Result<Gone> {
        let event = FileEvent::new(kind).at(dir, name);
        if let Ok(gone) = &out {
            self.record(&FileEvent {
                inode: Some(gone.ino),
                before: Some(*gone),
                ..event
            });
        }
        self.tell(out, event)
    }
}
