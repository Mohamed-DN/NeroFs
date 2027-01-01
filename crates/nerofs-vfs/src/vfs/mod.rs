// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The VFS of one dataset (`plan/phase-1/WP-1.5.md` §1, §4, §5, design in "Batch C1 design").
//!
//! Every mutation is one journal record holding post-images (R-1.5-2). The metadata engine and
//! the data plane are views rebuilt from the journal: a single applier applies only records that
//! are already durable (R-1.3-3, R-1.5-4), and records that are logged but not yet applied stay
//! visible to readers through the overlay (R-1.5-7). After a crash, [`Vfs::open`] replays the
//! journal with two cursors, the engine from its applied LSN `L + 1` and the data plane from the
//! last checkpoint `K + 1` (R-1.5-5).
//!
//! # Threads and locks
//!
//! One dedicated applier thread per dataset is the only caller of `MetadataEngine::write()` and
//! of data-plane mutations; it is never a storage-pool worker. Lock order: mutation lock, then
//! overlay; the applier takes its own state, then the engine writer, the data store and the
//! overlay write lock; readers take the overlay read lock, then an engine snapshot. Reads of file bytes
//! give both back before they ask the data store, so that nobody waits for its disk (`read_visible`).
//! No thread waits for another while holding a lock that the other needs.
//!
//! With the applier thread, [`Vfs::checkpoint`] and [`Vfs::close`] hand the work to that thread
//! and wait for it, so data-plane mutations and syncs never run on a caller's thread. No public
//! call of [`Vfs`] may be made from a storage-pool worker: reads and the waits of the mutation
//! path block on the data plane and the journal, and a saturated pool would deadlock.
//!
//! The applier thread runs under `catch_unwind` (R-1.5-23): a panic, a poisoned lock, an
//! unexpected error or an unexpected exit of the thread fails the dataset (cause
//! [`FailureCause::Engine`]), so every waiting mutator returns [`ErrorKind::ReadOnly`] instead
//! of hanging.
//!
//! # Failure (§4.6)
//!
//! A journal, data-plane, engine or precondition failure fails the dataset until it is reopened:
//! mutations return [`ErrorKind::ReadOnly`], metadata reads are served, and data reads return
//! [`ErrorKind::Io`] unless only the journal failed. An unknown `ro_compat` feature bit opens the
//! dataset read-only.
//!
//! Damage in the metadata file (WP-2.5b §4.1) is an engine failure: the engine writes nothing more,
//! so the file keeps its bytes, and the next open checks it, falls back to an older commit if that
//! one is intact, and replays the journal.

mod acl;
mod admit;
mod applier;
mod apply;
mod erase;
mod erase_keys;
mod event_names;
mod ext;
mod file_ops;
mod find;
mod gc;
mod image;
mod my_versions;
mod ops;
mod overlay;
mod pace;
mod perm;
mod profile;
mod purge;
mod quota;
mod read;
mod recover;
mod recovery;
mod restore;
mod schedule;
pub mod scrub;
mod snapshot;
mod story;
#[cfg(test)]
mod tests;
mod turn;

use std::collections::BTreeSet;
use std::error::Error as _;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{Generation, InodeId, Lsn};
use nerofs_core::time::{Clock, MonoInstant, Timestamp};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_journal::{GroupCommit, JournalOptions, RecoveryReport};
use nerofs_metadata::cow::SnapshotSet;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::schema::InodeRecord;
use nerofs_storage::object::gc::GcTracker;

pub(crate) use apply::manifest_room;
pub use erase::{
    DomainInfo, EraseCapability, EraseFailure, EraseOptions, EraseProgress, KeyStoreHandle,
};
pub use erase_keys::{EraseGap, EraseReceipt};
pub use event_names::NamesOf;
pub use ext::{
    MAX_XATTR_COUNT_PER_INODE, PreallocPolicy, SetXattrFlags, SpecialFileKind, XattrBridge,
};
pub use find::{Found, FoundIn, FoundList, InBin};
pub use image::{ImageDirs, ImageMade, Relief};
pub use my_versions::{Person, Shown};
pub use nerofs_metadata::acl::{
    Ace, AceFlags, AceMask, AceType, AceWho, Acl, AclFidelity, AclFlags, AclRefusalReason,
    WindowsAce,
};
pub use nerofs_metadata::schema::{
    FileType, SemanticProfile, SmbNameCheck, SmbNameReason, UNICODE_CASEFOLD_VERSION,
    XattrNamespace, fold_name_key, is_smb_representable, smb_map_private_use,
    smb_unmap_private_use, validate_utf16_name,
};
pub use nerofs_metadata::snapshot::{
    HoldMode, SnapshotOrigin, SnapshotRecord, SnapshotRoot, SnapshotState,
};
pub use profile::{CasefoldCollision, ProfilePreflightReport};
pub use quota::{QuotaMismatch, QuotaStatus};
pub use recover::{PathVersion, RecoverRequest, Recovered};
pub use restore::{RestoreError, RestoreOptions, RestoreReport};
pub use schedule::{
    CLOCK_SLACK, Expired, Expiry, MAX_SCHEDULED_SNAPSHOTS, ScheduleReport, SnapshotSchedule, Taken,
};
pub use snapshot::{MAX_LIVE_SNAPSHOTS, SnapshotSpaceReport, SnapshotVerifyReport, SnapshotView};
pub use story::{
    FolderChange, FolderChanges, FolderCompared, FolderDifference, FolderSide, FolderStory,
};

use crate::crypto::DatasetCrypto;
use crate::data::{DataSpace, DataStore};
use crate::state::StateManager;
use overlay::Overlay;
use pace::Pace;
use turn::TurnLock;

/// Largest number of entries one `readdir` call returns.
pub const MAX_READDIR: u32 = 1024;
/// Parent-link steps the descendant check of `rename` takes before the tree counts as corrupt
/// (a 4 096-byte path bound, §7.2).
pub const MAX_PARENT_STEPS: u32 = 2048;
/// Inode ids reserved by one ALLOC record (R-1.5-8).
pub const ID_BLOCK: u64 = 1024;
/// The reservation limit written by INIT: no id is reserved yet, so the first create appends
/// an ALLOC (ids start at 2, the root is 1).
pub const INIT_LIMIT: u64 = 2;
/// Bits of the stored change counter; the reported value has the restore epoch above them.
pub(crate) const CHANGE_BITS: u32 = 48;

/// How the applier runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplierMode {
    /// A dedicated thread per dataset (production).
    Thread,
    /// No thread: the caller drives it with [`Vfs::apply_pending`] and [`Vfs::checkpoint`]
    /// (feature `test-util`, for deterministic simulation).
    #[cfg(any(test, feature = "test-util"))]
    Manual,
}

/// Tuning of one dataset (`WP-1.5.md` OQ-9: starting values, tuned with step 1.7).
#[derive(Debug, Clone)]
pub struct VfsOptions {
    /// Journal segment size.
    pub journal: JournalOptions,
    /// Logged but unapplied payload bytes above which mutators wait (256 MiB).
    pub max_pending_bytes: u64,
    /// The same bound as a number of records (50 000). What is logged and not applied has to be replayed
    /// after a crash, on top of [`Self::checkpoint_records`].
    pub max_pending_records: usize,
    /// The applier syncs the journal when the oldest unapplied record is older than this (1 s).
    pub flush_interval: Duration,
    /// Records per applier batch (1 000).
    pub batch_records: usize,
    /// Payload bytes per applier batch (8 MiB; a single larger record still forms a batch).
    pub batch_bytes: u64,
    /// Applied payload bytes after which a checkpoint runs (64 MiB).
    pub checkpoint_bytes: u64,
    /// Applied records after which a checkpoint runs (50 000). It bounds the work of the replay after a
    /// crash: small changes, such as file creations, take long to replay and hold few bytes.
    pub checkpoint_records: u64,
    /// Time after which a checkpoint runs if anything was applied (30 s).
    pub checkpoint_interval: Duration,
    /// Records per lazy engine commit during recovery replay (bounds the write transaction).
    pub recovery_commit_records: usize,
    /// Whether `open` may create a dataset when neither the metadata nor the journal holds one
    /// (default `true`). Set it to `false` when the data store already holds files: inode numbers
    /// start again in a new dataset, so its files would replace them.
    pub allow_create: bool,
    /// Owner uid applied once when creating a new dataset root inode (default 0, R-MB2-45).
    pub root_uid: u32,
    /// Owner gid applied once when creating a new dataset root inode (default 0, R-MB2-45).
    pub root_gid: u32,
    /// Permission bits applied once when creating a new dataset root inode (default `0o755`, R-MB2-45).
    pub root_mode: u32,
    /// Dataset encryption context (`Some` for encrypted schema v2 datasets, `None` for unencrypted).
    pub crypto: Option<Arc<DatasetCrypto>>,
    /// The key store that [`Self::crypto`] was built from. Needed for erase domains (`WP-2.5d`).
    pub key_store: Option<KeyStoreHandle>,
    /// How long an erase may wait for others, so that they share one roll of the wrapping key; at most
    /// 24 h (`Q2-05`). Until the roll, older copies of the key store can open the erased keys, so the
    /// default is not to wait.
    pub key_roll_window: Duration,
    /// Retain journal segments until they are drained to the remote tier (`WP-2.2a`).
    pub retain_journal_until_drained: bool,
    /// Allow creating character and block device nodes via `mknod` (root only, `PC-64`).
    pub allow_device_nodes: bool,
    /// Policy for `allocate` / preallocation requests (`PC-65`).
    pub prealloc_policy: PreallocPolicy,
    /// Optional bridge exposing SMB `Ea` xattrs under `user.nerofs.ea.<NAME>` (`PC-50`).
    pub xattr_bridge: XattrBridge,
    /// Opens a dataset whose metadata and key store are of different age, because one of them comes
    /// from a backup. What either of them shows as erased is erased again before anything is served.
    /// Without it such a dataset is refused, since the key store could belong to a copy. Set it for
    /// one open, never permanently.
    pub accept_restored_backup: bool,
    /// Dataset semantic profile (`WP-2.4b`, `ADR-0006`, `Q2-17`).
    pub profile: SemanticProfile,
    /// Refuse a change with `NoSpace` before it is acknowledged when the stores have no room for it
    /// and for what is logged but not applied (OQ-5, `WP-2.5a`; default on). Without it the
    /// configured limit of a local object tier is not enforced at all.
    pub space_admission: bool,
    /// Bytes `space_admission` keeps free on the data plane (default 0).
    pub min_free_bytes: u64,
    /// Applier thread or hand-driven applier.
    pub applier: ApplierMode,
}

impl Default for VfsOptions {
    fn default() -> Self {
        Self {
            journal: JournalOptions::default(),
            max_pending_bytes: 256 * 1024 * 1024,
            max_pending_records: 50_000,
            flush_interval: Duration::from_secs(1),
            batch_records: 1000,
            batch_bytes: 8 * 1024 * 1024,
            checkpoint_bytes: 64 * 1024 * 1024,
            checkpoint_records: 50_000,
            checkpoint_interval: Duration::from_secs(30),
            recovery_commit_records: 4096,
            allow_create: true,
            root_uid: 0,
            root_gid: 0,
            root_mode: 0o755,
            crypto: None,
            key_store: None,
            key_roll_window: Duration::ZERO,
            accept_restored_backup: false,
            retain_journal_until_drained: false,
            allow_device_nodes: false,
            prealloc_policy: PreallocPolicy::BestEffort,
            xattr_bridge: XattrBridge::Off,
            profile: SemanticProfile::Posix,
            space_admission: true,
            min_free_bytes: 0,
            applier: ApplierMode::Thread,
        }
    }
}

/// What one [`Vfs::drain_remote_counted`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrainReport {
    /// Cursor W after the drain.
    pub drained: Lsn,
    /// Records the drain itself logged, so that a caller can tell them from client work.
    pub commits: u64,
    /// Packs uploaded and verified.
    pub packs: usize,
    /// Everything that was stored when the drain began is uploaded.
    pub complete: bool,
}

/// Why a dataset has failed (§4.6). Several causes can hold at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureCause {
    /// A journal append or sync failed (INV-2).
    Journal,
    /// A data-plane write, truncate, create, remove or sync failed.
    DataPlane,
    /// An engine commit failed (including an applied-LSN conflict).
    Engine,
    /// A record violated a state-dependent precondition (R-1.5-12).
    Precondition,
    /// The schema stamp has an unknown `ro_compat` bit: the dataset is read-only.
    ReadOnlyFormat,
}

impl FailureCause {
    const ALL: [Self; 5] = [
        Self::Journal,
        Self::DataPlane,
        Self::Engine,
        Self::Precondition,
        Self::ReadOnlyFormat,
    ];

    const fn bit(self) -> u8 {
        match self {
            Self::Journal => 1,
            Self::DataPlane => 2,
            Self::Engine => 4,
            Self::Precondition => 8,
            Self::ReadOnlyFormat => 16,
        }
    }

    /// Causes after which data reads are no longer trusted (`Io`, R-1.5-10).
    const DATA_UNTRUSTED: u8 = 2 | 4 | 8;
}

/// Sticky failure set of a dataset.
#[derive(Debug, Default)]
struct Failures {
    bits: AtomicU8,
    /// Failure causes newly set since open, read-only format excluded (feeds the epoch).
    events: AtomicU32,
    first: Mutex<Option<String>>,
}

impl Failures {
    fn set(&self, cause: FailureCause, err: &Error) {
        let before = self.bits.fetch_or(cause.bit(), Ordering::SeqCst);
        if before & cause.bit() == 0 && cause != FailureCause::ReadOnlyFormat {
            self.events.fetch_add(1, Ordering::SeqCst);
            // Once per cause: the operator must learn of it from the log, not from the clients.
            tracing::error!(
                ?cause,
                error = %err,
                "the dataset failed and refuses writes until the server restarts"
            );
        }
        if let Ok(mut first) = self.first.lock()
            && first.is_none()
        {
            *first = Some(format!("{cause:?}: {err}"));
        }
    }

    fn events(&self) -> u32 {
        self.events.load(Ordering::SeqCst)
    }

    fn any(&self) -> bool {
        self.bits.load(Ordering::SeqCst) != 0
    }

    fn has(&self, cause: FailureCause) -> bool {
        self.bits.load(Ordering::SeqCst) & cause.bit() != 0
    }

    fn causes(&self) -> Vec<FailureCause> {
        let bits = self.bits.load(Ordering::SeqCst);
        FailureCause::ALL
            .into_iter()
            .filter(|c| bits & c.bit() != 0)
            .collect()
    }

    fn why(&self) -> String {
        self.first
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "unknown cause".into())
    }

    /// `ReadOnly` once anything failed (every mutation checks this first).
    fn check_mutable(&self) -> Result<()> {
        if self.any() {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                format!(
                    "dataset is read-only after a failure ({}); reopen to recover",
                    self.why()
                ),
            ));
        }
        Ok(())
    }

    /// `Io` once the data plane can no longer be trusted (R-1.5-10).
    fn check_data(&self) -> Result<()> {
        if self.bits.load(Ordering::SeqCst) & FailureCause::DATA_UNTRUSTED != 0 {
            return Err(Error::new(
                ErrorKind::Io,
                format!(
                    "data reads are refused after a failure ({}); reopen to recover",
                    self.why()
                ),
            ));
        }
        Ok(())
    }
}

/// Attributes of an inode as the operations return them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attr {
    /// Inode id.
    pub ino: InodeId,
    /// Regular file, directory or symbolic link.
    pub file_type: FileType,
    /// Permission bits (at most `0o7777`).
    pub mode: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// File: bytes; directory: number of entries; symlink: target length.
    pub size: u64,
    /// File and symlink: number of names; directory: 2 + subdirectories.
    pub nlink: u32,
    /// Always the initial generation (ids are never reused).
    pub generation: Generation,
    /// Per-inode change counter (PC-60).
    pub change: u64,
    /// Directory: parent id (the root's parent is the root); file and symlink: `None`.
    pub parent: Option<InodeId>,
    /// Access time.
    pub atime: Timestamp,
    /// Modification time.
    pub mtime: Timestamp,
    /// Change time.
    pub ctime: Timestamp,
    /// Birth time.
    pub btime: Timestamp,
    /// Device number (`rdev`) for character and block device nodes (`PC-64`, `WP-2.4a`).
    pub rdev: Option<u64>,
}

impl Attr {
    /// The reported change value holds the restore epoch above [`CHANGE_BITS`]: a restore rolls the
    /// stored counter back, and a client must not see an old value again with other content.
    fn new(ino: InodeId, r: &InodeRecord, restore_epoch: u32) -> Self {
        Self {
            ino,
            file_type: r.file_type,
            mode: r.mode.get(),
            uid: r.uid,
            gid: r.gid,
            size: r.size,
            nlink: r.nlink,
            generation: r.generation,
            change: (u64::from(restore_epoch) << CHANGE_BITS) | r.change,
            parent: r.parent,
            atime: r.atime,
            mtime: r.mtime,
            ctime: r.ctime,
            btime: r.btime,
            rdev: r.rdev,
        }
    }
}

/// A time `setattr` is asked to set (R-MB3-20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetTime {
    /// The VFS clock, read once for the operation (NFS `SET_TO_SERVER_TIME`).
    Now,
    /// An explicit time.
    At(Timestamp),
}

/// Fields `setattr` may set; `None` leaves a field alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SetAttr {
    /// New size (truncate or extend with zeros); regular files only.
    pub size: Option<u64>,
    /// New permission bits (at most `0o7777`).
    pub mode: Option<u32>,
    /// New owner.
    pub uid: Option<u32>,
    /// New group.
    pub gid: Option<u32>,
    /// New access time.
    pub atime: Option<SetTime>,
    /// New modification time.
    pub mtime: Option<SetTime>,
}

/// What a name led to before it was deleted or changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gone {
    /// Inode id.
    pub ino: InodeId,
    /// Regular file, directory or symbolic link.
    pub file_type: FileType,
    /// Owner.
    pub uid: u32,
    /// Birth time.
    pub btime: Timestamp,
    /// How many names a file had, this one included; as [`Attr::nlink`] for a directory.
    pub names: u32,
}

impl Gone {
    fn new(ino: InodeId, r: &InodeRecord) -> Self {
        Self {
            ino,
            file_type: r.file_type,
            uid: r.uid,
            btime: r.btime,
            names: r.nlink,
        }
    }
}

/// What a rename did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moved {
    /// What has the new name.
    pub moved: Gone,
    /// What had it before.
    pub replaced: Option<Gone>,
}

/// One entry of a directory page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Entry name.
    pub name: Vec<u8>,
    /// Inode the entry names.
    pub ino: InodeId,
    /// Type of that inode.
    pub file_type: FileType,
    /// The cookie of this entry: pass it to continue after it (at least 3, R-MB3-4).
    pub cookie: u64,
}

/// One page of `readdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirPage {
    /// Entries in cookie order (the order they were added to the directory).
    pub entries: Vec<DirEntry>,
    /// Nothing follows the last entry returned.
    pub eof: bool,
    /// The verifier of the directory: pass it with every non-zero cookie.
    pub verifier: u64,
}

/// Space of the file system under the data plane (`statfs`, R-MB3-16).
pub type StatFs = DataSpace;

/// Static limits of the dataset (`pathconf`, R-MB3-16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathConf {
    /// Largest link count of a file.
    pub link_max: u32,
    /// Longest entry name.
    pub name_max: u32,
    /// Names longer than `name_max` are refused, never truncated.
    pub no_trunc: bool,
    /// Only the owner or uid 0 may change the owner.
    pub chown_restricted: bool,
    /// Names are case sensitive.
    pub case_insensitive: bool,
    /// Names keep the case they were created with.
    pub case_preserving: bool,
    /// Longest symlink target.
    pub symlink_max: u32,
}

/// Size limits of the dataset (`limits`, R-MB3-16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest data length of one `read` or `write`.
    pub max_io: u32,
    /// Largest number of entries of one `readdir`.
    pub max_readdir: u32,
    /// Largest file size and write end.
    pub max_file_size: u64,
}

/// Reply of a `write`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteReply {
    /// Bytes written (all of them; a write is one record).
    pub written: u32,
    /// The durability class the reply promises.
    pub durability: Durability,
}

/// Inode-id allocator; guarded by the mutation lock.
#[derive(Debug)]
struct Alloc {
    /// Next id to hand out.
    next: u64,
    /// Ids below this are reserved by a durable ALLOC (or INIT).
    limit: u64,
}

/// State of the applier, behind its own lock (one apply or checkpoint at a time).
#[derive(Debug)]
struct ApplierState {
    /// Every record up to here is in the engine and the data plane.
    applied: Lsn,
    /// Last checkpoint (key `K`).
    checkpoint: Lsn,
    /// Last carved LSN for object-plane stores (key `V`, `WP-2.1c`).
    carved: Lsn,
    /// Last remote-drained LSN for tiered object-plane stores (key `W`, `WP-2.2a`).
    drained: Lsn,
    /// Payload bytes applied since the last checkpoint.
    bytes_since_checkpoint: u64,
    /// Monotonic time of the last checkpoint, or of the last time that one was put off.
    last_checkpoint: MonoInstant,
    /// The log says that checkpoints wait for room; not again until one was made.
    checkpoint_waits: bool,
    /// The snapshots stored in the engine (`WP-2.5c`).
    snapshots: SnapshotSet,
    /// Steps of a cleanup were committed that an engine which falls back to its older commit would lose.
    cleanup_unprotected: bool,
    /// With these snapshots every row that is left to clean up is too large for the room there is.
    cleanup_waits: Option<SnapshotSet>,
    /// The log says that it waits for readers; not again until it has ended.
    cleanup_waits_for_readers: bool,
    /// A purge of erased domains is under way: no row may move between snapshots (`WP-2.5d`).
    purging: bool,
    /// Files whose rows a purge removes; the data store forgets them once that is durable.
    purged_files: BTreeSet<InodeId>,
}

/// Wake-up and stop signals of the applier thread.
#[derive(Debug, Default)]
struct Control {
    stop: bool,
    kick: bool,
    /// A mutator waits for room: sync the journal before applying.
    flush: bool,
    /// Checkpoints requested from the thread (a generation counter).
    checkpoint_requested: u64,
    /// Sync the journal first for the requested checkpoint (clean shutdown).
    checkpoint_force: bool,
    /// The last request generation the thread served.
    checkpoint_served: u64,
    /// Result of the last served checkpoint: `None` for success.
    checkpoint_error: Option<(ErrorKind, String)>,
    /// The applier thread has ended.
    exited: bool,
}

struct Inner<E, D: JournalDir, S> {
    engine: Arc<E>,
    journal: GroupCommit<D>,
    data: Arc<S>,
    /// What the journal repaired when the dataset opened (R-1.8-4).
    recovery: RecoveryReport,
    clock: Arc<dyn Clock>,
    options: VfsOptions,
    /// Active dataset semantic profile (`SemanticProfile::as_u8()`, `WP-2.4b`).
    profile: AtomicU8,
    /// Quota accounting is on (`INCOMPAT_QUOTA`, `WP-2.5a`); changes under the mutation lock.
    quota: AtomicBool,
    /// The applier's [`ApplierState::snapshots`], for admission: it cannot wait for the applier.
    snapshots: RwLock<SnapshotSet>,
    /// Space admission (OQ-5).
    space: Mutex<admit::SpaceBudget>,
    /// Schema v2 cryptographic context (`None` for unencrypted datasets, `WP-2.1b`).
    crypto: Option<Arc<DatasetCrypto>>,
    /// The mutation lock (§4.1); also guards id allocation.
    mutation: Mutex<Alloc>,
    overlay: RwLock<Overlay>,
    /// Mirror of the overlay's pending bytes, read without the overlay lock.
    pending_bytes: AtomicU64,
    /// Mirror of the number of records in the overlay, stored with `pending_bytes`.
    pending_records: AtomicUsize,
    /// How much may be pending beside a checkpoint.
    pace: Pace,
    /// Room set aside for copies of packs ([`Vfs::hold_space`]), read without the lock of the budget.
    held_bytes: AtomicU64,
    /// How often this dataset was restored from a snapshot (`WP-2.5c` §7.1). A restore closes the
    /// dataset, so the value never changes while it is open.
    restore_epoch: u32,
    /// Boot counter of this open: the engine key `E` after the bump of this open (R-MB3-14).
    boot: u64,
    /// LSN of the last appended record.
    last_lsn: AtomicU64,
    /// LSN of the last record since the open that a new snapshot would show; 0 without one.
    last_change: AtomicU64,
    /// The last attempt to reserve inode ids was refused: nothing new can be created.
    ids_refused: AtomicBool,
    /// What the applier does on the disks, a change under the mutation lock, and the append to the journal.
    applying: DiskWork,
    changing: DiskWork,
    appending: DiskWork,
    /// Reads of file data that the host answered with an error, and whether none has
    /// succeeded since the last such one, or since the start.
    read_errors: AtomicU64,
    no_good_read: AtomicBool,
    /// One run of a snapshot schedule at a time. Taken before every other lock.
    schedule_lock: Mutex<schedule::Paces>,
    /// What changed in folders between two snapshots, as told before.
    stories: story::Stories,
    /// Held by the one recovery of a file or folder that may run.
    recover_lock: Mutex<()>,
    /// The snapshot it reads, or 0. The schedule does not remove that one.
    recovering_from: AtomicU64,
    failures: Failures,
    applier: Mutex<ApplierState>,
    /// Serializes concurrent `Vfs::drain_remote` and `Vfs::run_gc` calls so `W` advances
    /// monotonically and GC never races drain. Nor does an image, whose links need every pack to stay.
    drain_lock: TurnLock,
    relief: image::ReliefSlot,
    /// Serializes the steps of erase jobs (`WP-2.5d`); taken before the mutation lock.
    erase_lock: Mutex<erase_keys::HolderRetry>,
    /// In-memory monotonic grace-period tracker (`T-O6`, `WP-2.2b`). Resets conservatively on
    /// dataset reopen.
    gc_tracker: Mutex<GcTracker>,
    control: Mutex<Control>,
    /// Signals the applier thread (work, stop).
    wake: Condvar,
    /// Signals mutators waiting for the overlay to drain.
    drained: Condvar,
    /// Signals callers waiting for a checkpoint served by the thread.
    served: Condvar,
    /// Checkpoints completed since open.
    checkpoints: AtomicU64,
    /// The last record that a checkpoint stored; told before `checkpoints` counts it.
    stored_lsn: AtomicU64,
    /// Journal segments retired since open.
    retired_segments: AtomicU64,
    /// Cursors, findings and pacing of scrub and repair (leaf lock, WP-2.5b).
    scrub: scrub::ScrubRuntime<D>,
    /// Unified per-dataset state manager (leaf lock below every VFS lock, WP-2.3).
    state: StateManager,
}

/// Counters since the dataset was opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VfsStats {
    /// Checkpoints completed (the one at the end of recovery not included).
    pub checkpoints: u64,
    /// Journal segments retired by those checkpoints.
    pub retired_segments: u64,
}

/// Work on a disk that others can look at without waiting for it. One thread at a time does it.
#[derive(Debug, Default)]
struct DiskWork {
    running: AtomicBool,
    done: AtomicU64,
}

impl DiskWork {
    fn begin(&self) -> Working<'_> {
        self.running.store(true, Ordering::Relaxed);
        Working(self)
    }

    /// Part of the work is done.
    fn progress(&self) {
        self.done.fetch_add(1, Ordering::Relaxed);
    }

    /// Runs `f`, which may take long without anything being wrong, or is watched elsewhere.
    fn unwatched<T>(&self, f: impl FnOnce() -> T) -> T {
        let running = self.running.swap(false, Ordering::Relaxed);
        let result = f();
        self.progress();
        self.running.store(running, Ordering::Relaxed);
        result
    }

    /// The number of parts done so far while the work runs, else `None`.
    fn piece(&self) -> Option<u64> {
        let running = self.running.load(Ordering::Relaxed);
        running.then(|| self.done.load(Ordering::Relaxed))
    }
}

#[derive(Debug)]
struct Working<'a>(&'a DiskWork);

impl Drop for Working<'_> {
    fn drop(&mut self) {
        self.0.progress();
        self.0.running.store(false, Ordering::Relaxed);
    }
}

/// The mutation lock, and the sign that a change is under way.
#[derive(Debug)]
struct Change<'a> {
    /// Ends before the lock does, or it would end the sign of the next change.
    _work: Option<Working<'a>>,
    alloc: MutexGuard<'a, Alloc>,
}

impl Deref for Change<'_> {
    type Target = Alloc;
    fn deref(&self) -> &Alloc {
        &self.alloc
    }
}

impl DerefMut for Change<'_> {
    fn deref_mut(&mut self) -> &mut Alloc {
        &mut self.alloc
    }
}

fn poisoned(what: &str) -> Error {
    Error::new(
        ErrorKind::Io,
        format!("{what} lock poisoned by a panic; reopen the dataset"),
    )
}

impl<E, D, S> Inner<E, D, S>
where
    E: MetadataEngine,
    D: JournalDir,
    S: DataStore,
{
    /// Room on the host of the data store that a checkpoint must leave: for changes that are logged and
    /// not applied, for copies of packs, and what the options keep for others.
    fn promised_bytes(&self) -> u64 {
        let pending = self.pending_bytes.load(Ordering::SeqCst);
        let held = self.held_bytes.load(Ordering::SeqCst);
        pending
            .saturating_add(held)
            .saturating_add(self.options.min_free_bytes)
    }

    /// Whether more is logged and not applied than the options, and a checkpoint that runs, allow
    /// (back-pressure).
    fn is_backlog_full(&self) -> bool {
        let records = self.options.max_pending_records as u64;
        self.pending_bytes.load(Ordering::SeqCst) > self.pace.bytes(self.options.max_pending_bytes)
            || self.pending_records.load(Ordering::SeqCst) as u64 > self.pace.records(records)
    }

    fn lock_applier(&self) -> Result<MutexGuard<'_, ApplierState>> {
        self.applier.lock().map_err(|_| poisoned("applier"))
    }

    /// Records the snapshots that a commit left in the engine.
    fn set_snapshots(&self, st: &mut ApplierState, set: SnapshotSet) -> Result<()> {
        if st.snapshots != set {
            *self.snapshots.write().map_err(|_| poisoned("snapshots"))? = set.clone();
            st.snapshots = set;
        }
        Ok(())
    }

    fn lock_control(&self) -> Result<MutexGuard<'_, Control>> {
        self.control.lock().map_err(|_| poisoned("applier control"))
    }

    /// The metadata snapshot of a call. An engine that found damage refuses every snapshot, and
    /// that fails the dataset: health must not report it as writable.
    fn snapshot(&self) -> Result<E::Read<'_>> {
        self.engine.read().inspect_err(|e| {
            if e.kind() == ErrorKind::Corrupt {
                self.fail(FailureCause::Engine, e);
            }
        })
    }

    /// Passes on the result of reads from a snapshot. `Corrupt` may be one bad record, which fails
    /// only this call, or damage that stopped the engine, which fails the dataset.
    fn checked<T>(&self, result: Result<T>) -> Result<T> {
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::Corrupt)
        {
            let _ = self.snapshot();
        }
        result
    }

    /// Wakes the applier thread.
    fn kick(&self) {
        if let Ok(mut c) = self.control.lock() {
            c.kick = true;
        }
        self.wake.notify_all();
    }

    /// Counts a read of file data that ended with `result`. The store goes on after an error, because
    /// other files may be readable.
    fn note_read<T>(&self, result: &Result<T>) {
        match result {
            Err(e) if e.kind() == ErrorKind::Io => {
                let earlier = self.read_errors.fetch_add(1, Ordering::Relaxed);
                if !self.no_good_read.swap(true, Ordering::Relaxed) || earlier == 0 {
                    tracing::error!(error = %e, reason = ?e.source(), "file data cannot be read");
                }
            }
            Err(_) => {}
            // Looked at first, so that reads do not fight for the cache line.
            Ok(_) if self.no_good_read.load(Ordering::Relaxed) => {
                self.no_good_read.store(false, Ordering::Relaxed);
            }
            Ok(_) => {}
        }
    }

    /// A read of the metadata is refused as read-only only after the engine has stopped for good, at an
    /// I/O error of an earlier read or write. Without a new write nobody else would notice.
    fn note_metadata<T>(&self, result: &Result<T>) {
        if let Err(e) = result
            && e.kind() == ErrorKind::ReadOnly
            && !self.failures.any()
        {
            self.fail(FailureCause::Engine, e);
        }
    }

    fn fail(&self, cause: FailureCause, err: &Error) {
        self.failures.set(cause, err);
        // Damaged metadata: the file stays as it is. Closing it cleanly would overwrite the older
        // commit, which may be the intact one.
        if cause == FailureCause::Engine && err.kind() == ErrorKind::Corrupt {
            self.engine.stop_writes();
        }
        // Waiters for the overlay to drain must see the failure instead of waiting forever.
        self.drained.notify_all();
        self.served.notify_all();
        self.wake.notify_all();
    }
}

/// The VFS of one `posix` dataset.
pub struct Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    inner: Arc<Inner<E, D, S>>,
    thread: Option<JoinHandle<()>>,
}

impl<E, D, S> std::fmt::Debug for Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vfs")
            .field("last_lsn", &self.last_lsn())
            .field("failures", &self.failures())
            .finish_non_exhaustive()
    }
}

/// How long [`Vfs::close`] stores findings of the scrub.
const CLOSE_FINDINGS_TIME: Duration = Duration::from_secs(5);

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Returns the active [`SemanticProfile`] of this dataset (`WP-2.4b`).
    #[must_use]
    pub fn profile(&self) -> SemanticProfile {
        match self.inner.profile.load(Ordering::SeqCst) {
            2 => SemanticProfile::Windows,
            3 => SemanticProfile::Mixed,
            _ => SemanticProfile::Posix,
        }
    }

    /// Borrows this dataset's unified [`StateManager`] (locks, share modes, leases, WP-2.3).
    #[must_use]
    pub fn state(&self) -> &StateManager {
        &self.inner.state
    }

    /// The write epoch (B-P3-02, R-MB3-14): `(boot << 8) | min(failure events, 255)`. It differs
    /// after every restart and after every new failure cause, so a client write verifier built
    /// from it changes whenever volatile data may have been lost.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        let events = u64::from(self.inner.failures.events().min(255));
        (self.inner.boot << 8) | events
    }

    /// The causes of the dataset's failure; empty while it is healthy.
    #[must_use]
    pub fn failures(&self) -> Vec<FailureCause> {
        self.inner.failures.causes()
    }

    /// The disk work that runs now: a batch or checkpoint of the applier, a change that holds back all
    /// others, and an append to the journal. Each is a number that moves with every part done, so one
    /// that stays the same for long means a disk that does not answer. Work that takes long by its nature,
    /// such as a recount of the quotas, is left out. Takes no lock and reads no disk.
    #[must_use]
    pub fn disk_work(&self) -> [Option<u64>; 3] {
        let applying = self.inner.applying.piece();
        [
            applying.map(|n| n.wrapping_add(self.inner.data.files_synced())),
            self.inner.changing.piece(),
            self.inner.appending.piece(),
        ]
    }

    /// How many reads of file data the host has answered with an error since the start, and whether no
    /// read has succeeded after the last of them (or at all). Takes no lock and reads no disk.
    #[must_use]
    pub fn read_errors(&self) -> (u64, bool) {
        let errors = self.inner.read_errors.load(Ordering::Relaxed);
        (errors, self.inner.no_good_read.load(Ordering::Relaxed))
    }

    /// Whether nothing new can be created although the dataset accepts writes: data files exist that
    /// the metadata does not know, and a new file would replace one. Reads no disk.
    #[must_use]
    pub fn refuses_new_files(&self) -> bool {
        self.inner.ids_refused.load(Ordering::Relaxed)
    }

    /// What the journal found and repaired when this dataset was opened: bytes cut from the end
    /// of the last segment (with the reason), a half-created segment removed. A non-zero
    /// `truncated_bytes` means records after the journal end were dropped; recovery also logs it
    /// at `warn` (R-1.8-4).
    #[must_use]
    pub fn recovery_report(&self) -> &RecoveryReport {
        &self.inner.recovery
    }

    /// LSN of the last record appended to the journal.
    #[must_use]
    pub fn last_lsn(&self) -> Lsn {
        Lsn::new(self.inner.last_lsn.load(Ordering::SeqCst))
    }

    /// The highest LSN known to be durable.
    #[must_use]
    pub fn durable_lsn(&self) -> Lsn {
        self.inner.journal.durable_lsn()
    }

    /// Every record up to this LSN is applied to the engine and the data plane.
    ///
    /// # Errors
    ///
    /// A poisoned applier lock.
    pub fn applied_lsn(&self) -> Result<Lsn> {
        Ok(self.inner.lock_applier()?.applied)
    }

    /// Last carved LSN (`V`, third recovery cursor for object-plane stores, `WP-2.1c`).
    ///
    /// # Errors
    ///
    /// A poisoned applier lock.
    pub fn carved_lsn(&self) -> Result<Lsn> {
        Ok(self.inner.lock_applier()?.carved)
    }

    /// Last remote-drained LSN (`W`, remote-durable cursor, `WP-2.2a`).
    ///
    /// # Errors
    ///
    /// A poisoned applier lock.
    pub fn drained_lsn(&self) -> Result<Lsn> {
        Ok(self.inner.lock_applier()?.drained)
    }

    /// The id the next `create` or `mkdir` will use if its block is reserved (test hook).
    ///
    /// # Errors
    ///
    /// A poisoned mutation lock.
    #[cfg(any(test, feature = "test-util"))]
    pub fn next_inode_id(&self) -> Result<u64> {
        Ok(self
            .inner
            .mutation
            .lock()
            .map_err(|_| poisoned("mutation"))?
            .next)
    }

    /// Clean shutdown: makes the journal durable, applies everything and checkpoints (§4.4).
    ///
    /// # Errors
    ///
    /// `ReadOnly` if the dataset has failed (nothing is lost: the journal holds every durable
    /// record and the next open replays it); errors of the final sync, apply or checkpoint.
    pub fn close(mut self) -> Result<()> {
        self.inner.failures.check_mutable()?;
        self.sync()?;
        // With the thread, the thread applies and checkpoints (Minor-6); then it stops.
        let mut result = self.run_checkpoint(true);
        // With little room only a part of the scrub's findings is stored at a time. What is still in memory
        // after a while is found again: it must not hold up a shutdown.
        let clock = &self.inner.clock;
        let end = clock.monotonic().checked_add(CLOSE_FINDINGS_TIME);
        let waiting = || self.inner.scrub.waiting_room().unwrap_or(0);
        let mut left = waiting();
        while result.is_ok()
            && self.inner.scrub.is_dirty()
            && end.is_some_and(|end| clock.monotonic() < end)
        {
            result = self.run_checkpoint(true);
            let now = waiting();
            if now >= left {
                break;
            }
            left = now;
        }
        self.stop_thread();
        match result {
            // Nothing can come after it, so it is tried all the same: the next open has less to do.
            Err(e) if e.kind() == ErrorKind::NoSpace && !self.inner.failures.any() => {
                applier::last_checkpoint(&self.inner)
            }
            result => result,
        }
    }

    /// Counters since open (checkpoints and retired journal segments).
    #[must_use]
    pub fn stats(&self) -> VfsStats {
        VfsStats {
            checkpoints: self.inner.checkpoints.load(Ordering::SeqCst),
            retired_segments: self.inner.retired_segments.load(Ordering::SeqCst),
        }
    }

    /// Applies what is durable (everything, with `force_sync`) and checkpoints: on the applier
    /// thread when there is one (the caller waits), else on the caller's thread.
    ///
    /// `NoSpace`, with nothing failed, if the file system of the metadata is full to the last bytes and there
    /// is something to store ([`apply::checkpoint_if_room`]).
    fn run_checkpoint(&self, force_sync: bool) -> Result<()> {
        if self.thread.is_none() {
            return applier::checkpoint_now(&self.inner, force_sync);
        }
        let mut c = self.inner.lock_control()?;
        c.checkpoint_requested += 1;
        c.checkpoint_force |= force_sync;
        let generation = c.checkpoint_requested;
        self.inner.wake.notify_all();
        loop {
            if c.checkpoint_served >= generation {
                return match &c.checkpoint_error {
                    None => Ok(()),
                    Some((kind, msg)) => Err(Error::new(*kind, msg.clone())),
                };
            }
            if c.exited {
                return Err(Error::new(
                    ErrorKind::ReadOnly,
                    "the applier thread has stopped; reopen the dataset",
                ));
            }
            // The timeout covers a notification sent before this wait began.
            c = self
                .inner
                .served
                .wait_timeout(c, Duration::from_millis(10))
                .map_err(|_| poisoned("applier control"))?
                .0;
        }
    }

    /// Makes everything logged durable, applies it and checkpoints. That the checkpoint is put off for lack of
    /// room is no error: what was logged counts, and whoever logged it must go on accordingly.
    fn settle_logged(&self) -> Result<()> {
        // `NoSpace` promises callers that nothing was changed.
        let failed = |e: Error| match e.kind() {
            ErrorKind::NoSpace => Error::new(ErrorKind::Io, e.message().to_owned()),
            _ => e,
        };
        self.make_durable().map_err(failed)?;
        match self.run_checkpoint(true) {
            Err(e) if e.kind() == ErrorKind::NoSpace && !self.inner.failures.any() => Ok(()),
            result => result.map_err(failed),
        }
    }

    fn stop_thread(&mut self) {
        if let Some(handle) = self.thread.take() {
            if let Ok(mut c) = self.inner.control.lock() {
                c.stop = true;
            }
            self.inner.wake.notify_all();
            // A panicking applier thread already left the dataset as the journal describes it.
            let _ = handle.join();
        }
    }
}

impl<E, D, S> Drop for Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    fn drop(&mut self) {
        self.stop_thread();
    }
}
