// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Exports, the dataset seam, the zone-aware port table and the mount list (WP-MB2: R-MB2-2,
//! R-MB2-14, R-MB2-15, R-MB2-16).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use nerofs_core::config::ExportConfig;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Generation, InodeId};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_vfs::{Attr, DirPage, Gone, Limits, Moved, PathConf, SetAttr, StatFs, WriteReply};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::audit::LogLimiter;
use crate::handle::{FileHandle, HandleError, HandleRegistry, export_id};
use crate::nfs3::ShownOwner;
use crate::recorded::FileAudit;
use crate::rpc::{AuthSys, Credential, SquashPolicy};
use crate::waiting::{ConnWaiting, Waiting};

/// An inode and its generation: what a handle names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeRef {
    /// Inode id.
    pub ino: InodeId,
    /// Generation of the inode.
    pub generation: Generation,
}

/// What [`Dataset::resolve`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    /// The node.
    pub node: NodeRef,
    /// Whether it is a directory.
    pub is_dir: bool,
}

/// Length of an NFS `createverf3` (RFC 1813), also what the VFS stores durably (R-MB3-13).
pub const CREATE_VERIFIER_LEN: usize = 8;

/// The only part of the VFS `nerofs-nfs` sees (R-MB2-2). Implemented by `nerofs-server` over the
/// real stack. Methods block (the VFS is synchronous): callers go through [`BlockingGate`].
///
/// The operations are those of the VFS (`WP-MB3`), one to one, so the protocol code never needs
/// the metadata engine or the journal. Errors are [`nerofs_core::Error`]; the mapping to
/// `nfsstat3` is the table in `nfs3::status_of`.
pub trait Dataset: Send + Sync + 'static {
    /// The dataset id that goes into every handle.
    fn id(&self) -> DatasetId;

    /// Walks `components` from the dataset root, each by name (no `.` or `..`, no symlink
    /// following).
    ///
    /// # Errors
    ///
    /// `NotFound`, `NotADirectory` (a component that is not a directory), `Stale`, or the
    /// dataset's I/O errors.
    fn resolve(&self, components: &[String]) -> Result<Resolved>;

    /// The write epoch: it differs after every restart and after every new failure cause, so a
    /// write verifier built from it changes whenever volatile data may have been lost (B-P3-02).
    fn epoch(&self) -> u64;

    /// `Vfs::getattr`.
    ///
    /// # Errors
    ///
    /// `Stale` when the inode does not exist; engine errors.
    fn getattr(&self, ino: InodeId) -> Result<Attr>;

    /// `Vfs::lookup`.
    ///
    /// # Errors
    ///
    /// As `Vfs::lookup`.
    fn lookup(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Attr>;

    /// `Vfs::access` (no owner override: R-MB2-30, R1-M1).
    ///
    /// # Errors
    ///
    /// As `Vfs::access`.
    fn access(&self, p: &Principal, ino: InodeId, requested: AccessMask) -> Result<AccessMask>;

    /// `Vfs::create`.
    ///
    /// # Errors
    ///
    /// As `Vfs::create`.
    fn create(&self, p: &Principal, dir: InodeId, name: &[u8], mode: u32) -> Result<Attr>;

    /// `Vfs::create_exclusive`: the attributes and whether the file was created now.
    ///
    /// # Errors
    ///
    /// As `Vfs::create_exclusive`.
    fn create_exclusive(
        &self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        mode: u32,
        verifier: [u8; CREATE_VERIFIER_LEN],
    ) -> Result<(Attr, bool)>;

    /// `Vfs::mkdir`.
    ///
    /// # Errors
    ///
    /// As `Vfs::mkdir`.
    fn mkdir(&self, p: &Principal, dir: InodeId, name: &[u8], mode: u32) -> Result<Attr>;

    /// `Vfs::symlink`.
    ///
    /// # Errors
    ///
    /// As `Vfs::symlink`.
    fn symlink(&self, p: &Principal, dir: InodeId, name: &[u8], target: &[u8]) -> Result<Attr>;

    /// `Vfs::readlink`.
    ///
    /// # Errors
    ///
    /// As `Vfs::readlink`.
    fn readlink(&self, ino: InodeId) -> Result<Vec<u8>>;

    /// `Vfs::link`.
    ///
    /// # Errors
    ///
    /// As `Vfs::link`.
    fn link(&self, p: &Principal, ino: InodeId, dir: InodeId, name: &[u8]) -> Result<Attr>;

    /// `Vfs::read_with`.
    ///
    /// # Errors
    ///
    /// As `Vfs::read_with`.
    fn read(
        &self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        len: u32,
        flags: AccessFlags,
    ) -> Result<Vec<u8>>;

    /// `Vfs::write_with`.
    ///
    /// # Errors
    ///
    /// As `Vfs::write_with`.
    fn write(
        &self,
        p: &Principal,
        ino: InodeId,
        offset: u64,
        data: &[u8],
        class: Durability,
        flags: AccessFlags,
    ) -> Result<WriteReply>;

    /// `Vfs::setattr_with`.
    ///
    /// # Errors
    ///
    /// As `Vfs::setattr_with`.
    fn setattr(
        &self,
        p: &Principal,
        ino: InodeId,
        set: SetAttr,
        flags: AccessFlags,
    ) -> Result<Attr>;

    /// `Vfs::unlink`.
    ///
    /// # Errors
    ///
    /// As `Vfs::unlink`.
    fn unlink(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Gone>;

    /// `Vfs::rmdir`.
    ///
    /// # Errors
    ///
    /// As `Vfs::rmdir`.
    fn rmdir(&self, p: &Principal, dir: InodeId, name: &[u8]) -> Result<Gone>;

    /// `Vfs::rename` inside this dataset.
    ///
    /// # Errors
    ///
    /// As `Vfs::rename`.
    fn rename(
        &self,
        p: &Principal,
        sdir: InodeId,
        sname: &[u8],
        ddir: InodeId,
        dname: &[u8],
    ) -> Result<Option<Moved>>;

    /// `Vfs::readdir`.
    ///
    /// # Errors
    ///
    /// As `Vfs::readdir`.
    fn readdir(
        &self,
        p: &Principal,
        dir: InodeId,
        cookie: u64,
        verifier: u64,
        limit: u32,
    ) -> Result<DirPage>;

    /// `Vfs::statfs`: the space of the data store (R-MB2-32).
    ///
    /// # Errors
    ///
    /// `Io` if the host cannot answer.
    fn statfs(&self) -> Result<StatFs>;

    /// The room of the user `uid`: as [`Dataset::statfs`], but no more than the limits of that user leave.
    ///
    /// # Errors
    ///
    /// As [`Dataset::statfs`], and engine errors.
    fn statfs_of(&self, uid: u32) -> Result<StatFs> {
        let _ = uid;
        self.statfs()
    }

    /// `Vfs::pathconf`.
    fn pathconf(&self) -> PathConf;

    /// `Vfs::limits`.
    fn limits(&self) -> Limits;

    /// `Vfs::sync` (NFS COMMIT): every record appended before the call is durable on return.
    ///
    /// # Errors
    ///
    /// `ReadOnly` after a failure.
    fn sync(&self) -> Result<()>;

    /// The record of who does what in this dataset, if one is kept.
    fn audit(&self) -> Option<Arc<dyn FileAudit>> {
        None
    }
}

/// One export as the protocol code sees it.
pub struct Export {
    /// The name the client mounts as `/<name>`.
    pub name: String,
    /// The id every handle of this export carries (R-MB2-20); derived from the name.
    pub id: u32,
    /// The dataset it lives in.
    pub dataset: Arc<dyn Dataset>,
    /// Path components from the dataset root.
    pub components: Vec<String>,
    /// Zones allowed to see and mount it.
    pub zones: Vec<String>,
    /// Identity mapping.
    pub policy: SquashPolicy,
    /// Serve only callers whose source port is below 1024 ([`Export::with_reserved_port`]).
    pub require_reserved_port: bool,
    /// Whom clients are told as the owner of what belongs to the export's own user ([`Export::shown_as`]).
    pub shown_owner: Option<ShownOwner>,
}

/// First port an unprivileged process may bind on common client systems.
const FIRST_UNPRIVILEGED_PORT: u16 = 1024;

impl Export {
    /// An export; its id is derived from `name` with [`export_id`].
    #[must_use]
    pub fn new(
        name: String,
        dataset: Arc<dyn Dataset>,
        components: Vec<String>,
        zones: Vec<String>,
        policy: SquashPolicy,
    ) -> Self {
        Self {
            id: export_id(&name),
            name,
            dataset,
            components,
            zones,
            policy,
            require_reserved_port: false,
            shown_owner: None,
        }
    }

    /// Sets whether callers must use a source port below 1024. On a multi-user client only the
    /// system (normally the kernel's NFS client) can bind one, so an ordinary user there cannot
    /// talk to the server directly and claim another user's id. It does not protect against
    /// whoever controls the client machine.
    #[must_use]
    pub fn with_reserved_port(mut self, required: bool) -> Self {
        self.require_reserved_port = required;
        self
    }

    /// Tells clients that the files of the anonymous user and group of the export belong to `uid` and `gid`. For a
    /// program on the client that compares the owner with its own user before it asks the server.
    #[must_use]
    pub const fn shown_as(mut self, uid: u32, gid: u32) -> Self {
        self.shown_owner = Some(ShownOwner {
            real: (self.policy.anon_uid, self.policy.anon_gid),
            shown: (uid, gid),
        });
        self
    }

    /// Whether the export serves a caller from this source port.
    #[must_use]
    pub const fn accepts_port(&self, port: u16) -> bool {
        !self.require_reserved_port || port < FIRST_UNPRIVILEGED_PORT
    }
}

impl std::fmt::Debug for Export {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Export")
            .field("name", &self.name)
            .field("id", &self.id)
            .field("components", &self.components)
            .field("zones", &self.zones)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// Why a handle presented by a client is not accepted (R-MB2-20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleRejection {
    /// Not a handle this server issued: `NFS3ERR_BADHANDLE`.
    Bad(HandleError),
    /// A genuine handle whose export is gone, hidden from the caller's zone, or no longer in the
    /// handle's dataset: `NFS3ERR_STALE`. The reason is for the audit log only.
    Stale(&'static str),
    /// A genuine handle of a visible export that does not serve the caller's source port:
    /// `NFS3ERR_PERM`.
    Port,
    /// The handle is for a dataset that is not open, or names an unknown one while a configured
    /// dataset is not open and its identity could not be read: `NFS3ERR_JUKEBOX`. The client keeps
    /// the handle and its unwritten data and tries again, as it does while the server is down.
    NotOpen {
        /// Whether the MAC verified, so that only this server can have issued the handle.
        genuine: bool,
    },
}

/// An export whose dataset did not open.
#[derive(Debug, Clone)]
struct ClosedExport {
    name: String,
    id: u32,
    zones: Vec<String>,
}

/// Every export of the server and the handle keys of their datasets.
#[derive(Debug)]
pub struct ExportTable {
    exports: Vec<Arc<Export>>,
    /// Exports of the datasets that did not open.
    not_open: Vec<ClosedExport>,
    /// Whether a configured dataset did not open (it may have no export).
    dataset_missing: bool,
    /// Datasets whose exports are not known now, because the list of them could not be read.
    unlisted: Vec<DatasetId>,
    handles: Arc<HandleRegistry>,
    stale_log: Arc<LogLimiter>,
}

impl ExportTable {
    /// A table of `exports` sorted by name.
    ///
    /// # Errors
    ///
    /// `InvalidConfig` when two exports have the same id (4 bytes of a hash of the name; rename
    /// one of them).
    pub fn new(mut exports: Vec<Export>, handles: Arc<HandleRegistry>) -> Result<Self> {
        exports.sort_by(|a, b| a.name.cmp(&b.name));
        refuse_equal_ids(exports.iter().map(|e| e.name.as_str()))?;
        Ok(Self {
            exports: exports.into_iter().map(Arc::new).collect(),
            not_open: Vec::new(),
            dataset_missing: false,
            unlisted: Vec::new(),
            handles,
            stale_log: Arc::new(LogLimiter::new()),
        })
    }

    /// All of them.
    #[must_use]
    pub fn exports(&self) -> &[Arc<Export>] {
        &self.exports
    }

    /// The same table with `dataset` among the unlisted or not, for [`SharedExports::set_unlisted`].
    fn with_unlisted(&self, dataset: DatasetId, unlisted: bool) -> Self {
        let mut table = self.copy();
        table.unlisted.retain(|d| *d != dataset);
        if unlisted {
            table.unlisted.push(dataset);
        }
        table
    }

    /// The same table with `more` exports, for [`SharedExports::add`].
    ///
    /// # Errors
    ///
    /// `InvalidConfig` when one has the name or the id of another export; `Unsupported` when the server has
    /// no handle keys for its dataset.
    fn with(&self, more: Vec<Export>) -> Result<Self> {
        let mut exports = self.exports.clone();
        for e in more {
            if !self.handles.contains(e.dataset.id()) {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!("export \"{}\": no handle keys for its dataset", e.name),
                ));
            }
            exports.push(Arc::new(e));
        }
        exports.sort_by(|a, b| a.name.cmp(&b.name));
        let closed = self.not_open.iter().map(|e| e.name.as_str());
        refuse_equal_ids(exports.iter().map(|e| e.name.as_str()).chain(closed))?;
        Ok(Self {
            exports,
            ..self.copy()
        })
    }

    /// The same table without the export `name`.
    fn without(&self, name: &str) -> Self {
        let mut table = self.copy();
        table.exports.retain(|e| e.name != name);
        table
    }

    fn copy(&self) -> Self {
        Self {
            exports: self.exports.clone(),
            not_open: self.not_open.clone(),
            dataset_missing: self.dataset_missing,
            unlisted: self.unlisted.clone(),
            handles: Arc::clone(&self.handles),
            stale_log: Arc::clone(&self.stale_log),
        }
    }

    /// Builds the table from the configuration; `datasets` maps dataset names to their
    /// [`Dataset`], and `not_open` names the configured datasets that did not open. The exports of
    /// those stay listed, but cannot be mounted.
    ///
    /// # Errors
    ///
    /// `InvalidConfig` when an export names a dataset in neither, or two exports have the same id.
    pub fn from_config(
        configs: &[ExportConfig],
        datasets: &HashMap<String, Arc<dyn Dataset>>,
        not_open: &HashSet<String>,
        handles: Arc<HandleRegistry>,
    ) -> Result<Self> {
        refuse_equal_ids(configs.iter().map(|c| c.name.as_str()))?;
        let mut exports = Vec::with_capacity(configs.len());
        let mut closed = Vec::new();
        for c in configs {
            if not_open.contains(&c.dataset) {
                closed.push(ClosedExport {
                    name: c.name.clone(),
                    id: export_id(&c.name),
                    zones: c.zones.clone(),
                });
                continue;
            }
            let dataset = datasets.get(&c.dataset).ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidConfig,
                    format!(
                        "export \"{}\": dataset \"{}\" is not open",
                        c.name, c.dataset
                    ),
                )
            })?;
            let export = Export::new(
                c.name.clone(),
                Arc::clone(dataset),
                c.path
                    .split('/')
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned)
                    .collect(),
                c.zones.clone(),
                SquashPolicy {
                    root_squash: c.root_squash,
                    all_squash: c.all_squash,
                    anon_uid: c.anon_uid,
                    anon_gid: c.anon_gid,
                },
            );
            exports.push(export.with_reserved_port(c.require_reserved_port));
        }
        let mut table = Self::new(exports, handles)?;
        table.not_open = closed;
        table.dataset_missing = !not_open.is_empty();
        Ok(table)
    }

    /// The exports `zone` may see, sorted by name. This is the only way MOUNT lists or resolves
    /// exports (R-MB2-14).
    pub fn visible<'a>(&'a self, zone: &'a str) -> impl Iterator<Item = &'a Export> + 'a {
        self.exports
            .iter()
            .map(Arc::as_ref)
            .filter(move |e| e.zones.iter().any(|z| z == zone))
    }

    /// The export called `name` if `zone` may see it.
    #[must_use]
    pub fn find_visible<'a>(&'a self, zone: &'a str, name: &str) -> Option<&'a Export> {
        self.visible(zone).find(|e| e.name == name)
    }

    /// The names of all exports `zone` may see, sorted, with those whose dataset is not open.
    #[must_use]
    pub fn visible_names<'a>(&'a self, zone: &'a str) -> Vec<&'a str> {
        let mut names: Vec<&str> = self
            .visible(zone)
            .map(|e| e.name.as_str())
            .chain(self.closed(zone).map(|e| e.name.as_str()))
            .collect();
        names.sort_unstable();
        names
    }

    fn closed<'a>(&'a self, zone: &'a str) -> impl Iterator<Item = &'a ClosedExport> + 'a {
        self.not_open
            .iter()
            .filter(move |e| e.zones.iter().any(|z| z == zone))
    }

    /// Whether `zone` may see an export `name` whose dataset is not open.
    #[must_use]
    pub fn is_not_open(&self, zone: &str, name: &str) -> bool {
        self.closed(zone).any(|e| e.name == name)
    }

    /// Whether an export of that name exists at all (for the audit reason only).
    #[must_use]
    pub fn exists(&self, name: &str) -> bool {
        self.exports.iter().any(|e| e.name == name) || self.not_open.iter().any(|e| e.name == name)
    }

    /// The handle keys of every dataset.
    #[must_use]
    pub fn handles(&self) -> &HandleRegistry {
        &self.handles
    }

    /// The handle of `node` as issued under `export`: it carries the export's id (R-MB2-20).
    ///
    /// # Errors
    ///
    /// [`HandleError::UnknownDataset`] when the export's dataset has no keys.
    pub fn encode_handle(
        &self,
        export: &Export,
        node: NodeRef,
    ) -> std::result::Result<[u8; crate::handle::HANDLE_LEN], HandleError> {
        self.handles.encode(&FileHandle {
            dataset: export.dataset.id(),
            export: export.id,
            ino: node.ino,
            generation: node.generation,
        })
    }

    /// Verifies a handle a client presented on `ctx` and finds the export it was issued under
    /// (R-MB2-20). The MAC must verify; then the export must exist, be visible to the
    /// connection's zone and live in the handle's dataset, otherwise the handle is stale and an
    /// audit event says why. The returned export carries the squash and anonymous-id policy that
    /// applies to the call.
    ///
    /// # Errors
    ///
    /// [`HandleRejection::Bad`] (`BADHANDLE`), [`HandleRejection::Stale`] (`STALE`),
    /// [`HandleRejection::Port`] (`PERM`) or
    /// [`HandleRejection::NotOpen`] (`JUKEBOX`).
    pub fn decode_handle(
        &self,
        ctx: &ConnContext,
        bytes: &[u8],
    ) -> std::result::Result<(FileHandle, &Export), HandleRejection> {
        let refuse = |reason: &'static str, answer: HandleRejection| {
            if let Some(suppressed_before) = self.stale_log.allow() {
                tracing::warn!(
                    target: "audit",
                    event = "handle",
                    listener = %ctx.listener,
                    peer = %ctx.peer_ip(),
                    zone = %ctx.zone,
                    decision = "deny",
                    reason,
                    suppressed_before,
                    "file handle refused"
                );
            }
            answer
        };
        let handle = match self.handles.decode(bytes) {
            Ok(handle) => handle,
            // The id and the keys of a dataset that is not open may be unreadable too, so the MAC
            // cannot be checked. The answer says nothing about the handle.
            Err(HandleError::UnknownDataset) if self.dataset_missing => {
                let answer = HandleRejection::NotOpen { genuine: false };
                return Err(refuse("dataset_not_open", answer));
            }
            Err(e) => return Err(HandleRejection::Bad(e)),
        };
        if self.closed(&ctx.zone).any(|e| e.id == handle.export) {
            let answer = HandleRejection::NotOpen { genuine: true };
            return Err(refuse("dataset_not_open", answer));
        }
        let stale = |reason| refuse(reason, HandleRejection::Stale(reason));
        let Some(export) = self.exports.iter().find(|e| e.id == handle.export) else {
            if self.unlisted.contains(&handle.dataset) {
                let answer = HandleRejection::NotOpen { genuine: true };
                return Err(refuse("exports_not_known", answer));
            }
            return Err(stale("export_unknown"));
        };
        if !export.zones.iter().any(|z| **z == *ctx.zone) {
            return Err(stale("export_not_visible_to_zone"));
        }
        if export.dataset.id() != handle.dataset {
            return Err(stale("export_dataset_mismatch"));
        }
        if !export.accepts_port(ctx.peer.port()) {
            return Err(refuse("unprivileged_source_port", HandleRejection::Port));
        }
        Ok((handle, export))
    }
}

/// The [`ExportTable`] in use. Each call takes the table once and keeps it until its reply, so an export that
/// is added or removed meanwhile never changes a call halfway.
#[derive(Debug)]
pub struct SharedExports(RwLock<Arc<ExportTable>>);

impl SharedExports {
    /// Starts with `table`.
    #[must_use]
    pub fn new(table: ExportTable) -> Self {
        Self(RwLock::new(Arc::new(table)))
    }

    /// The table now.
    #[must_use]
    pub fn load(&self) -> Arc<ExportTable> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Offers `more` exports from the next call on: all of them or, with an error, none.
    ///
    /// # Errors
    ///
    /// `InvalidConfig` when one has the name or the id of another export; `Unsupported` when the server has
    /// no handle keys for its dataset.
    pub fn add(&self, more: Vec<Export>) -> Result<()> {
        let mut now = self.0.write().unwrap_or_else(PoisonError::into_inner);
        *now = Arc::new(now.with(more)?);
        Ok(())
    }

    /// Whether an export is called `name`.
    #[must_use]
    pub fn offers(&self, name: &str) -> bool {
        self.load().exports.iter().any(|e| e.name == name)
    }

    /// Whether handles of an export carry the id `id`, also of one whose dataset did not open.
    #[must_use]
    pub fn uses_id(&self, id: u32) -> bool {
        let table = self.load();
        table.exports.iter().any(|e| e.id == id) || table.not_open.iter().any(|e| e.id == id)
    }

    /// With `true`, whoever holds a handle of `dataset` under an export that is not in the table is told to try
    /// again later instead of that the files are gone: the list of its exports is not known now.
    pub fn set_unlisted(&self, dataset: DatasetId, unlisted: bool) {
        let mut now = self.0.write().unwrap_or_else(PoisonError::into_inner);
        *now = Arc::new(now.with_unlisted(dataset, unlisted));
    }

    /// Offers the export `name` no more. From the next call on every handle of it is stale.
    pub fn remove(&self, name: &str) {
        let mut now = self.0.write().unwrap_or_else(PoisonError::into_inner);
        *now = Arc::new(now.without(name));
    }
}

/// Refuses two exports with the same handle id.
fn refuse_equal_ids<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut seen: HashMap<u32, &str> = HashMap::new();
    for name in names {
        let id = export_id(name);
        if let Some(other) = seen.insert(id, name) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                format!(
                    "exports \"{other}\" and \"{name}\" have the same handle id ({id:08x}); rename one of them"
                ),
            ));
        }
    }
    Ok(())
}

/// An NFS listener's port and the zones it serves, as rpcbind reports them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsEndpoint {
    /// The address the listener is bound to (a wildcard address means "any": rpcbind then answers
    /// with the address the caller reached it on).
    pub ip: IpAddr,
    /// The bound TCP port.
    pub port: u16,
    /// Zones bound to the listener.
    pub zones: Vec<String>,
}

/// What rpcbind answers: filled by the server after the listeners are bound (R-MB2-16).
#[derive(Debug, Default)]
pub struct PortTable {
    endpoints: RwLock<Vec<NfsEndpoint>>,
}

impl PortTable {
    /// An empty table: every answer is "not registered".
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the endpoints (in configuration order).
    pub fn set(&self, endpoints: Vec<NfsEndpoint>) {
        *self
            .endpoints
            .write()
            .unwrap_or_else(PoisonError::into_inner) = endpoints;
    }
    /// The first NFS listener whose zones include `zone`.
    #[must_use]
    pub fn endpoint_for_zone(&self, zone: &str) -> Option<NfsEndpoint> {
        self.endpoints
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|e| e.zones.iter().any(|z| z == zone))
            .cloned()
    }

    /// The port of the first NFS listener whose zones include `zone`.
    #[must_use]
    pub fn port_for_zone(&self, zone: &str) -> Option<u16> {
        self.endpoint_for_zone(zone).map(|e| e.port)
    }
}

/// Most entries the mount list holds (R-MB2-15).
pub const MAX_MOUNT_ENTRIES: usize = 4096;

/// The informational mount list of MOUNT: `(client address, export name)`. Nothing is authorised
/// by it.
#[derive(Debug, Default)]
pub struct MountTable {
    entries: Mutex<BTreeSet<(IpAddr, String)>>,
    full: AtomicU64,
}

impl MountTable {
    /// An empty list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeSet<(IpAddr, String)>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a mount; `false` when the list is full (counted, not an error).
    pub fn add(&self, client: IpAddr, export: &str) -> bool {
        let mut entries = self.lock();
        if entries.len() >= MAX_MOUNT_ENTRIES && !entries.contains(&(client, export.to_owned())) {
            self.full.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        entries.insert((client, export.to_owned()));
        true
    }

    /// Forgets one mount.
    pub fn remove(&self, client: IpAddr, export: &str) {
        self.lock().remove(&(client, export.to_owned()));
    }

    /// Forgets every mount of `client`.
    pub fn remove_all(&self, client: IpAddr) {
        self.lock().retain(|(ip, _)| *ip != client);
    }

    /// The export names `client` has mounted, in order.
    #[must_use]
    pub fn list_for(&self, client: IpAddr) -> Vec<String> {
        self.lock()
            .iter()
            .filter(|(ip, _)| *ip == client)
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// Mounts not recorded because the list was full.
    #[must_use]
    pub fn dropped_when_full(&self) -> u64 {
        self.full.load(Ordering::Relaxed)
    }

    /// Entries now.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

/// Most calls to one dataset that run at once (R-MB2-10).
pub const DATASET_PERMITS: usize = 64;
/// Most calls to all datasets together that run at once. Below the 512 threads of the runtime's
/// blocking pool, so that the metrics and admin endpoints still find a thread when every dataset hangs.
pub const TOTAL_PERMITS: usize = 480;
/// Calls to one dataset that one connection may run at once (R-MB2-26 L-5); at most half of the
/// dataset's permits.
pub const CONN_BLOCKING_SHARE: usize = 8;
/// How long a call waits for a permit before the client is told to try again later.
pub const BUSY_WAIT: Duration = Duration::from_secs(5);

/// A number of permits, and when one was last taken or given back.
#[derive(Debug)]
struct Lane {
    permits: Arc<Semaphore>,
    moved: Mutex<Instant>,
}

/// A permit of a [`Lane`].
struct LanePermit {
    lane: Arc<Lane>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for LanePermit {
    fn drop(&mut self) {
        self.lane.touch();
    }
}

impl Lane {
    fn new(permits: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(permits.max(1))),
            moved: Mutex::new(Instant::now()),
        }
    }

    fn touch(&self) {
        *self.moved.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    fn still_for(&self) -> Duration {
        self.moved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .elapsed()
    }

    /// Takes a permit, waiting until `deadline`. When none is free and nothing has moved for `wait`,
    /// the dataset hangs and waiting would only hold the caller's place: refused at once.
    async fn enter(self: &Arc<Self>, wait: Duration, deadline: Instant) -> Result<LanePermit> {
        let busy = || Error::new(ErrorKind::Unavailable, "the dataset does not answer");
        let permit = match Arc::clone(&self.permits).try_acquire_owned() {
            Ok(p) => p,
            Err(_) if self.still_for() >= wait => return Err(busy()),
            Err(_) => {
                match tokio::time::timeout_at(deadline, Arc::clone(&self.permits).acquire_owned())
                    .await
                {
                    Ok(Ok(p)) => p,
                    Ok(Err(_)) => return Err(Error::new(ErrorKind::Io, "blocking gate closed")),
                    Err(_) => return Err(busy()),
                }
            }
        };
        self.touch();
        Ok(LanePermit {
            lane: Arc::clone(self),
            _permit: permit,
        })
    }
}

/// One [`Lane`] per dataset. The key is the address of the dataset object, not its id: two copies of a
/// dataset may be configured under one id and are on different disks.
#[derive(Debug, Default)]
struct Lanes(Mutex<HashMap<usize, Arc<Lane>>>);

impl Lanes {
    fn of(&self, dataset: &Arc<dyn Dataset>, permits: usize) -> Arc<Lane> {
        let key = Arc::as_ptr(dataset).cast::<()>().addr();
        let mut lanes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            lanes
                .entry(key)
                .or_insert_with(|| Arc::new(Lane::new(permits))),
        )
    }
}

/// Bound on the VFS calls that run on the blocking pool (R-MB2-10), separate for each dataset: a
/// disk that hangs keeps the permits of its own dataset and no others.
///
/// A call that finds no permit within [`BUSY_WAIT`] is refused **before it starts**. A call that has
/// started is never given up: it may have changed something.
#[derive(Debug, Clone)]
pub struct BlockingGate {
    lanes: Arc<Lanes>,
    permits: usize,
    wait: Duration,
}

impl Default for BlockingGate {
    fn default() -> Self {
        Self::new(DATASET_PERMITS)
    }
}

impl BlockingGate {
    /// A gate that lets `permits` closures per dataset run at once.
    #[must_use]
    pub fn new(permits: usize) -> Self {
        Self {
            lanes: Arc::new(Lanes::default()),
            permits: permits.max(1),
            wait: BUSY_WAIT,
        }
    }

    /// The gate of a server with `datasets` datasets: [`DATASET_PERMITS`] each, fewer when they would
    /// be more than [`TOTAL_PERMITS`] together.
    #[must_use]
    pub fn for_datasets(datasets: usize) -> Self {
        let each = TOTAL_PERMITS.checked_div(datasets).unwrap_or(TOTAL_PERMITS);
        Self::new(each.min(DATASET_PERMITS))
    }

    /// The same gate with another waiting time than [`BUSY_WAIT`].
    #[must_use]
    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// Calls to one dataset that may run at once.
    #[must_use]
    pub fn permits(&self) -> usize {
        self.permits
    }

    /// Calls to one dataset that one connection may run at once.
    #[must_use]
    pub fn connection_share(&self) -> usize {
        (self.permits / 2).clamp(1, CONN_BLOCKING_SHARE)
    }

    /// Runs `f`, a call to `dataset`, on the blocking pool once the connection has a permit of its own
    /// share and the dataset has one free. Both permits move into the closure, so cancelling the
    /// request future does not release them while `f` still runs (M-2).
    ///
    /// # Errors
    ///
    /// `Unavailable` when no permit came free in time; `f` did not run and will not. `Io` when the
    /// closure panicked or the runtime is shutting down.
    pub async fn run_for<T, F>(
        &self,
        conn: &ConnContext,
        dataset: &Arc<dyn Dataset>,
        f: F,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let deadline = Instant::now() + self.wait;
        let own = conn.lanes.of(dataset, self.connection_share());
        let own = own.enter(self.wait, deadline).await?;
        let all = self.lanes.of(dataset, self.permits);
        let all = all.enter(self.wait, deadline).await?;
        tokio::task::spawn_blocking(move || {
            let out = f();
            drop((own, all));
            out
        })
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "blocking task failed"))
    }
}

type AuthHook = Box<dyn Fn() + Send + Sync>;

/// What a program learns about the connection (R-MB2-14). The zone comes from the network gate,
/// never from the wire.
pub struct ConnContext {
    /// The peer's address.
    pub peer: SocketAddr,
    /// The local address the peer connected to.
    pub local: SocketAddr,
    /// The zone the gate classified the peer into.
    pub zone: Arc<str>,
    /// The listener that accepted the connection.
    pub listener: Arc<str>,
    authenticated: AtomicBool,
    auth_wake: Notify,
    lanes: Lanes,
    replies: OnceLock<Arc<ConnWaiting>>,
    on_authenticated: AuthHook,
    identity: Option<Credential>,
    caller: Option<Arc<str>>,
    withdrawn: Notify,
    must_use_tls: bool,
}

impl std::fmt::Debug for ConnContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnContext")
            .field("peer", &self.peer)
            .field("local", &self.local)
            .field("zone", &self.zone)
            .field("listener", &self.listener)
            .field("authenticated", &self.is_authenticated())
            .finish_non_exhaustive()
    }
}

impl ConnContext {
    /// A context; `on_authenticated` runs once, when a program first calls
    /// [`ConnContext::authenticate`] (the server uses it to end the pre-authentication timeout).
    pub fn new(
        peer: SocketAddr,
        local: SocketAddr,
        zone: Arc<str>,
        listener: Arc<str>,
        on_authenticated: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        Self {
            peer,
            local,
            zone,
            listener,
            authenticated: AtomicBool::new(false),
            auth_wake: Notify::new(),
            lanes: Lanes::default(),
            replies: OnceLock::new(),
            on_authenticated: Box::new(on_authenticated),
            identity: None,
            caller: None,
            withdrawn: Notify::new(),
            must_use_tls: false,
        }
    }

    /// The same connection, which is in clear text although its listener requires TLS: only MOUNT and
    /// the NULL procedures are answered.
    #[must_use]
    pub fn with_tls_missing(mut self) -> Self {
        self.must_use_tls = true;
        self
    }

    pub(crate) fn must_use_tls(&self) -> bool {
        self.must_use_tls
    }

    /// The same connection, of a person the network vouches for: every call on it is theirs,
    /// whatever ids it carries. At most 15 groups, so that the list counts as complete.
    #[must_use]
    pub fn with_identity(mut self, uid: u32, gid: u32, groups: &[u32]) -> Self {
        self.identity = Some(Credential::Sys(AuthSys {
            stamp: 0,
            machine_name_len: 0,
            uid,
            gid,
            gids: groups.to_vec(),
        }));
        self
    }

    /// The same connection, of a person and device that the network names so.
    #[must_use]
    pub fn with_caller(mut self, person: &str, device: &str) -> Self {
        self.caller = Some(format!("{person} / {device}").into());
        self
    }

    /// The person and the device, for the record of who did what.
    #[must_use]
    pub fn caller(&self) -> Option<&Arc<str>> {
        self.caller.as_ref()
    }

    /// The identity that replaces the one in a call, if the network gave one.
    #[must_use]
    pub fn identity(&self) -> Option<&Credential> {
        self.identity.as_ref()
    }

    /// The network no longer vouches for the peer: the connection driver closes the connection.
    pub fn withdraw(&self) {
        self.withdrawn.notify_one();
    }

    /// Completes when [`ConnContext::withdraw`] ran. One waiter (the driver); an earlier call counts.
    pub async fn withdrawn(&self) {
        self.withdrawn.notified().await;
    }

    /// The peer address in canonical form (IPv4-mapped IPv6 reduced to IPv4).
    #[must_use]
    pub fn peer_ip(&self) -> IpAddr {
        nerofs_core::net::canonical(self.peer.ip())
    }

    /// The replies of this connection that wait to be written, among those of `all`. A call
    /// runs for long after `long`. The first call here decides (the driver makes it before any request
    /// runs).
    pub(crate) fn count_replies(&self, all: &Arc<Waiting>, long: Duration) -> &Arc<ConnWaiting> {
        self.replies
            .get_or_init(|| all.of_connection(self.peer_ip(), long))
    }

    /// The same for a program; `None` without a driver.
    pub(crate) fn replies(&self) -> Option<&Arc<ConnWaiting>> {
        self.replies.get()
    }

    /// Marks the connection authenticated (R-MB2-9). Idempotent.
    pub fn authenticate(&self) {
        if !self.authenticated.swap(true, Ordering::AcqRel) {
            (self.on_authenticated)();
            self.auth_wake.notify_one();
        }
    }

    /// Whether a program has authenticated the connection.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire)
    }

    /// Completes when [`ConnContext::authenticate`] ran after this was last awaited. One waiter
    /// (the connection driver) is supported; a wake-up that came first is kept.
    pub async fn authenticated(&self) {
        self.auth_wake.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use nerofs_core::ErrorKind;
    use nerofs_core::config::MAX_DATASETS;
    use nerofs_core::id::DatasetId;

    use super::{
        BlockingGate, CONN_BLOCKING_SHARE, ConnContext, Dataset, MAX_MOUNT_ENTRIES, MountTable,
        NfsEndpoint, PortTable, TOTAL_PERMITS,
    };
    use crate::nfs::tests::StubDs;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    #[test]
    fn mount_table_is_per_client_and_bounded() {
        let t = MountTable::new();
        assert!(t.add(ip(1), "a"));
        assert!(t.add(ip(1), "b"));
        assert!(t.add(ip(2), "a"));
        assert_eq!(t.list_for(ip(1)), ["a", "b"]);
        assert_eq!(t.list_for(ip(2)), ["a"]);
        t.remove(ip(1), "a");
        assert_eq!(t.list_for(ip(1)), ["b"]);
        t.remove_all(ip(1));
        assert!(t.list_for(ip(1)).is_empty());
        assert_eq!(t.len(), 1);
        for i in 0..MAX_MOUNT_ENTRIES {
            t.add(
                IpAddr::V4(Ipv4Addr::from(u32::try_from(i).unwrap() + 1000)),
                "x",
            );
        }
        assert!(t.len() <= MAX_MOUNT_ENTRIES);
        assert!(!t.add(ip(9), "new"));
        assert!(t.dropped_when_full() >= 1);
        // An entry that is already there is not "new".
        assert!(t.add(ip(2), "a"));
    }

    #[test]
    fn port_table_answers_by_zone() {
        let t = PortTable::new();
        assert_eq!(t.port_for_zone("lan"), None);
        t.set(vec![
            NfsEndpoint {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 2049,
                zones: vec!["lan".into()],
            },
            NfsEndpoint {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 2050,
                zones: vec!["lan".into(), "dmz".into()],
            },
        ]);
        assert_eq!(t.port_for_zone("lan"), Some(2049));
        assert_eq!(t.port_for_zone("dmz"), Some(2050));
        assert_eq!(t.port_for_zone("guest"), None);
    }

    fn dataset() -> Arc<dyn Dataset> {
        // The same id each time: the gate tells datasets apart by the object.
        Arc::new(StubDs(DatasetId::from_bytes([7; 16]), None))
    }

    fn conn() -> Arc<ConnContext> {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let (zone, listener) = ("lan".into(), "l".into());
        Arc::new(ConnContext::new(addr, addr, zone, listener, || {}))
    }

    /// Runs `calls` short closures on `ds`, each on the connection `on` gives; the most at once.
    async fn peak(
        gate: &BlockingGate,
        ds: &Arc<dyn Dataset>,
        calls: usize,
        on: impl Fn() -> Arc<ConnContext>,
    ) -> usize {
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..calls {
            let (g, c, ds) = (gate.clone(), on(), Arc::clone(ds));
            let (r, p) = (Arc::clone(&running), Arc::clone(&peak));
            tasks.push(tokio::spawn(async move {
                g.run_for(&c, &ds, move || {
                    let now = r.fetch_add(1, Ordering::SeqCst) + 1;
                    p.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(20));
                    r.fetch_sub(1, Ordering::SeqCst);
                    7
                })
                .await
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap(), 7);
        }
        peak.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn blocking_gate_runs_closures_and_limits_concurrency() {
        assert!(peak(&BlockingGate::new(2), &dataset(), 8, conn).await <= 2);
    }

    #[tokio::test]
    async fn one_connection_holds_at_most_its_share_of_the_gate() {
        let one = conn();
        let peak = peak(&BlockingGate::new(64), &dataset(), 40, || Arc::clone(&one)).await;
        assert!(peak <= CONN_BLOCKING_SHARE);
        assert!(peak >= 2, "the closures did overlap");
    }

    #[test]
    fn the_permits_of_all_datasets_together_stay_below_the_blocking_pool() {
        for n in 0..=MAX_DATASETS {
            let gate = BlockingGate::for_datasets(n);
            assert!(gate.permits() * n <= TOTAL_PERMITS, "{n}");
            assert!((1..=CONN_BLOCKING_SHARE).contains(&gate.connection_share()));
            assert!(gate.connection_share() < gate.permits(), "{n}");
        }
        let few = BlockingGate::for_datasets(7);
        assert_eq!((few.permits(), few.connection_share()), (64, 8));
        let most = BlockingGate::for_datasets(MAX_DATASETS);
        assert_eq!((most.permits(), most.connection_share()), (7, 3));
    }

    #[tokio::test]
    async fn a_dataset_that_hangs_refuses_what_has_not_started_and_only_that() {
        let wait = Duration::from_millis(200);
        let gate = BlockingGate::new(2).with_wait(wait);
        let (hung, other) = (dataset(), dataset());
        let (release, block) = std::sync::mpsc::channel::<()>();
        let block = Arc::new(Mutex::new(block));
        let mut stuck = Vec::new();
        for _ in 0..2 {
            let (g, ds, block) = (gate.clone(), Arc::clone(&hung), Arc::clone(&block));
            stuck.push(tokio::spawn(async move {
                let wait = move || block.lock().unwrap().recv().is_ok();
                g.run_for(&conn(), &ds, wait).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let ran = Arc::new(AtomicUsize::new(0));
        let refused = async || {
            let (start, r, c) = (Instant::now(), Arc::clone(&ran), conn());
            let out = gate.run_for(&c, &hung, move || r.fetch_add(1, Ordering::SeqCst));
            assert_eq!(out.await.unwrap_err().kind(), ErrorKind::Unavailable);
            start.elapsed()
        };
        assert!(refused().await >= wait, "it waits first");
        assert!(refused().await < wait, "the next one is refused at once");
        assert_eq!(gate.run_for(&conn(), &other, || 3).await.unwrap(), 3);

        // The calls that had started were not given up, and the dataset serves again after them.
        release.send(()).unwrap();
        release.send(()).unwrap();
        for s in stuck {
            assert!(s.await.unwrap().unwrap());
        }
        assert_eq!(gate.run_for(&conn(), &hung, || 4).await.unwrap(), 4);
        assert_eq!(ran.load(Ordering::SeqCst), 0, "what was refused never ran");
    }

    #[test]
    fn authenticate_runs_the_hook_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let ctx = ConnContext::new(addr, addr, "lan".into(), "l".into(), move || {
            c.fetch_add(1, Ordering::SeqCst);
        });
        assert!(!ctx.is_authenticated());
        ctx.authenticate();
        ctx.authenticate();
        assert!(ctx.is_authenticated());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
