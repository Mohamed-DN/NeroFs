// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Native File Mode data plane confined to one root directory (WP-1.4b/c,
//! `STORAGE_ENGINE_DESIGN.md` §5, `THREAT_MODEL.md` TM-PT-01..03 and TM-PT-07, ROADMAP A9).
//!
//! # Confinement
//!
//! The plane holds an `O_PATH` descriptor of the root and never opens a host path by name again.
//! A client path is a [`RelPath`] (validated before any syscall: no `..`, no absolute path, no
//! NUL, bounded lengths). Every access resolves it relative to the root descriptor with
//!
//! - `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)` (Linux ≥ 5.6), or
//! - when the kernel has no `openat2` (`ENOSYS`), a *verified walk*: each component is opened with
//!   `openat(O_PATH | O_NOFOLLOW)` relative to the previous descriptor and checked with `fstat`
//!   before it is used; a symlink is refused, a non-directory ends the walk.
//!
//! The plane follows **no** symlink, inside or outside the root (WP-1.4 ruling 6, TM-PT-02):
//! both resolvers refuse a path that crosses one with [`ErrorKind::PermissionDenied`], so they
//! give the same answer for every input. A symlink is still an entry: [`NativePlane::stat`]
//! reports it, [`NativePlane::unlink`] and [`NativePlane::rename`] act on the link itself.
//!
//! The final step of every operation is a single-name `*at` call on the resolved parent
//! descriptor (`openat2`/`openat` with `O_NOFOLLOW`, `mkdirat`, `unlinkat`, `renameat`,
//! `utimensat(AT_SYMLINK_NOFOLLOW)`), so a name swapped for a symlink between two calls is
//! never followed either. Descriptors are not kept between operations.
//!
//! # Data
//!
//! Reads, writes, syncs, truncation and allocation go through the [`IoBackend`]; a failed sync
//! fails the file (INV-2, `backend.rs`).

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use nerofs_core::space::HostRoom;
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, SeekFrom, Timespec, Timestamps,
};
use rustix::io::Errno;

use crate::backend::{FailLatch, IoBackend, IoContext, IoFile, Pending, SyncKind};
use crate::errno::{Stage, errno_error, io_error, sync_errno_error};
use crate::path::RelPath;

/// The `openat2` resolution flags of every access (ruling 6).
pub const RESOLVE_FLAGS: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_SYMLINKS);

/// How many times an `openat2` that reports `EAGAIN` (a concurrent rename or mount seen during
/// resolution) is retried before the error is returned.
const OPENAT2_RETRIES: usize = 8;

/// Which resolver the plane may use (ruling 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvePolicy {
    /// `openat2` when the kernel has it; the verified walk only when it reports `ENOSYS`.
    Auto,
    /// `openat2` only; [`ErrorKind::Unsupported`] on a kernel without it.
    Openat2Only,
    /// The verified `O_NOFOLLOW` walk only.
    WalkOnly,
}

/// The resolver in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolver {
    /// `openat2` with [`RESOLVE_FLAGS`].
    Openat2,
    /// The verified `O_NOFOLLOW` component walk.
    Walk,
}

/// Picks the resolver from the policy and the result of the `openat2` probe.
///
/// # Errors
///
/// [`ErrorKind::Unsupported`] for [`ResolvePolicy::Openat2Only`] on `ENOSYS`; the mapped probe
/// error for any other failure (an unexpected error never selects the fallback silently).
pub fn choose_resolver(
    policy: ResolvePolicy,
    probe: std::result::Result<(), Errno>,
) -> Result<Resolver> {
    match (policy, probe) {
        (ResolvePolicy::WalkOnly, _) => Ok(Resolver::Walk),
        (_, Ok(())) => Ok(Resolver::Openat2),
        (ResolvePolicy::Auto, Err(Errno::NOSYS)) => Ok(Resolver::Walk),
        (ResolvePolicy::Openat2Only, Err(Errno::NOSYS)) => Err(Error::new(
            ErrorKind::Unsupported,
            "openat2 is not available on this kernel (needs Linux 5.6); use the walk resolver",
        )),
        (_, Err(e)) => Err(errno_error("openat2 probe", e, Stage::Other)),
    }
}

/// How [`NativePlane::open_file`] opens a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Read only.
    Read,
    /// Read and write.
    ReadWrite,
}

/// Type of a host object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link (never followed by the plane).
    Symlink,
    /// FIFO, socket or device node.
    Other,
}

impl FileKind {
    fn from_type(t: FileType) -> Self {
        match t {
            FileType::RegularFile => Self::File,
            FileType::Directory => Self::Directory,
            FileType::Symlink => Self::Symlink,
            _ => Self::Other,
        }
    }
}

/// Attributes of a host object (as `lstat`: a symlink describes itself).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attr {
    /// Object type.
    pub kind: FileKind,
    /// Size in bytes.
    pub size: u64,
    /// Permission bits (`mode & 0o7777`).
    pub mode: u32,
    /// Hard-link count.
    pub nlink: u64,
    /// Owner user id.
    pub uid: u32,
    /// Owner group id.
    pub gid: u32,
    /// Host inode number.
    pub ino: u64,
    /// Host device number.
    pub dev: u64,
    /// Last access.
    pub atime: Timestamp,
    /// Last data modification.
    pub mtime: Timestamp,
    /// Last status change.
    pub ctime: Timestamp,
}

/// Room on the file system that holds `file`.
pub(crate) fn host_room(file: impl std::os::fd::AsFd) -> Result<HostRoom> {
    let fd = file.as_fd();
    let vfs = rustix::fs::fstatvfs(fd)
        .map_err(|e| errno_error("fstatvfs of a store", e, Stage::Other))?;
    let stat =
        rustix::fs::fstat(fd).map_err(|e| errno_error("fstat of a store", e, Stage::Other))?;
    Ok(HostRoom {
        total_bytes: vfs.f_blocks.saturating_mul(vfs.f_frsize),
        avail_bytes: vfs.f_bavail.saturating_mul(vfs.f_frsize),
        block_bytes: vfs.f_frsize,
        total_files: if vfs.f_files == 0 {
            u64::MAX
        } else {
            vfs.f_files
        },
        avail_files: if vfs.f_files == 0 {
            u64::MAX
        } else {
            vfs.f_favail
        },
        device: stat.st_dev,
    })
}

/// Space of the host file system under a plane ([`NativePlane::statvfs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSpace {
    /// Total size in bytes.
    pub total_bytes: u64,
    /// Free bytes (including those reserved for the super-user).
    pub free_bytes: u64,
    /// Free bytes available to an unprivileged process.
    pub avail_bytes: u64,
    /// Total file slots.
    pub total_files: u64,
    /// Free file slots.
    pub free_files: u64,
    /// Free file slots available to an unprivileged process.
    pub avail_files: u64,
    /// Block size of the file system in bytes.
    pub block_bytes: u64,
}

/// Attribute changes for [`NativePlane::setattr`]; `None` leaves a field unchanged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SetAttr {
    /// New size (regular files only).
    pub size: Option<u64>,
    /// New permission bits (at most `0o7777`; regular files and directories only).
    pub mode: Option<u32>,
    /// New access time. "Server time" is resolved by the caller through `Clock`.
    pub atime: Option<Timestamp>,
    /// New modification time.
    pub mtime: Option<Timestamp>,
}

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// The name (bytes; never `.` or `..`).
    pub name: Vec<u8>,
    /// Object type.
    pub kind: FileKind,
    /// Host inode number.
    pub ino: u64,
}

/// An open regular file of the plane.
#[derive(Debug, Clone)]
pub struct NativeFile {
    io: IoFile,
    writable: bool,
    /// Size when it was opened.
    opened_len: u64,
}

impl NativeFile {
    /// Wraps a registered file (also used by tests to put a fault-injecting host underneath).
    pub(crate) fn from_io(io: IoFile, writable: bool) -> Self {
        Self {
            io,
            writable,
            opened_len: 0,
        }
    }

    /// The backend registration, for callers that submit requests themselves.
    #[must_use]
    pub fn io(&self) -> &IoFile {
        &self.io
    }

    /// Its size in bytes when it was opened, 0 for a file that was just created.
    #[must_use]
    pub fn opened_len(&self) -> u64 {
        self.opened_len
    }

    /// Whether the file was opened for writing.
    #[must_use]
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    fn check_writable(&self, op: &'static str) -> Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("{op} refused: the file was opened read-only"),
            ))
        }
    }
}

/// Native File Mode plane confined to one root directory.
pub struct NativePlane {
    root: OwnedFd,
    resolver: Resolver,
    backend: Arc<dyn IoBackend>,
    /// Shared by every file this plane opens and by `sync_dir` (R-1.4-16).
    latch: Arc<FailLatch>,
    /// Serialises directory syncs with the latch check before each.
    dir_sync: Mutex<()>,
}

impl fmt::Debug for NativePlane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativePlane")
            .field("resolver", &self.resolver)
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

fn resolve_err(e: Errno) -> Error {
    errno_error("path resolution", e, Stage::Resolve)
}

fn check_mode(mode: u32) -> Result<()> {
    if mode & !0o7777 == 0 {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidArgument,
            format!("mode {mode:#o} has bits outside 0o7777"),
        ))
    }
}

/// `check_mode` plus R-1.4-17, one rule for `create`, `mkdir` and `setattr`: a client may never
/// set the set-user-id bit (`0o4000`) on anything. The set-group-id bit (`0o2000`) is refused on
/// regular files (`is_dir` false) and allowed on directories, where it only makes new entries
/// inherit the group. The sticky bit is always allowed.
fn check_client_mode(mode: u32, is_dir: bool) -> Result<()> {
    check_mode(mode)?;
    let refused = if is_dir { 0o4000 } else { 0o6000 };
    if mode & refused != 0 {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "mode {mode:#o} sets a set-id bit that is refused for {}",
                if is_dir {
                    "a directory"
                } else {
                    "a regular file"
                }
            ),
        ));
    }
    Ok(())
}

fn kind_of_fd(fd: BorrowedFd<'_>) -> Result<FileKind> {
    let st = rustix::fs::fstat(fd).map_err(|e| errno_error("fstat", e, Stage::Other))?;
    Ok(FileKind::from_type(FileType::from_raw_mode(st.st_mode)))
}

fn timestamp(secs: i64, nanos: i64) -> Result<Timestamp> {
    u32::try_from(nanos)
        .ok()
        .and_then(|n| Timestamp::new(secs, n))
        .ok_or_else(|| Error::new(ErrorKind::Io, "the host reported an invalid timestamp"))
}

/// `UTIME_OMIT` for "unchanged". 64-bit Linux only (`tv_nsec` is `i64` there).
fn timespec(t: Option<Timestamp>) -> Timespec {
    match t {
        None => Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_OMIT,
        },
        Some(t) => Timespec {
            tv_sec: t.secs(),
            tv_nsec: i64::from(t.subsec_nanos()),
        },
    }
}

impl NativePlane {
    /// Opens the plane on the operator-configured `root` directory.
    ///
    /// # Errors
    ///
    /// The mapped host error when `root` cannot be opened as a directory;
    /// [`ErrorKind::PermissionDenied`] when the root is a symlink, is not owned by the effective
    /// user, or is writable by group or others (ruling 11, M-1; TM-PT-03); the resolver errors of [`choose_resolver`].
    #[allow(
        clippy::disallowed_methods,
        reason = "the operator-configured root is the only path the plane opens by name"
    )]
    pub fn open(root: &Path, policy: ResolvePolicy, backend: Arc<dyn IoBackend>) -> Result<Self> {
        // O_NOFOLLOW: a symlinked root is refused (M-1), not followed.
        let fd = rustix::fs::open(
            root,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| errno_error("open native root", e, Stage::Other))?;
        let st = rustix::fs::fstat(&fd).map_err(|e| errno_error("fstat", e, Stage::Other))?;
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => {}
            FileType::Symlink => {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "the native root is a symlink; configure the real directory",
                ));
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::NotADirectory,
                    "the native root is not a directory",
                ));
            }
        }
        if st.st_uid != rustix::process::geteuid().as_raw() {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "the native root is not owned by the effective user of the server (THREAT_MODEL TM-PT-03)",
            ));
        }
        if st.st_mode & 0o022 != 0 {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "the native root is writable by group or others; restrict it to the server's \
                 user (THREAT_MODEL TM-PT-03)",
            ));
        }
        let probe = match policy {
            ResolvePolicy::WalkOnly => Ok(()),
            ResolvePolicy::Auto | ResolvePolicy::Openat2Only => rustix::fs::openat2(
                &fd,
                c".",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE_FLAGS,
            )
            .map(drop),
        };
        let resolver = choose_resolver(policy, probe)?;
        Ok(Self {
            root: fd,
            resolver,
            backend,
            latch: FailLatch::new(),
            dir_sync: Mutex::new(()),
        })
    }

    /// Refuses a mutation once any sync of this plane failed (R-1.4-16).
    fn check_mutable(&self, op: &'static str) -> Result<()> {
        if self.latch.is_tripped() {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                format!("{op} refused: an earlier sync failed; restart after recovery"),
            ));
        }
        Ok(())
    }

    /// Registers a host file with the failure latch of this plane (tests put a fault-injecting
    /// host underneath).
    #[cfg(test)]
    pub(crate) fn adopt(
        &self,
        host: impl crate::backend::HostFile + 'static,
        writable: bool,
    ) -> NativeFile {
        NativeFile::from_io(IoFile::with_latch(host, Arc::clone(&self.latch)), writable)
    }

    /// The resolver in use.
    #[must_use]
    pub fn resolver(&self) -> Resolver {
        self.resolver
    }

    fn openat2_retry(
        dir: BorrowedFd<'_>,
        path: &[u8],
        flags: OFlags,
        mode: Mode,
    ) -> std::result::Result<OwnedFd, Errno> {
        let mut last = Errno::AGAIN;
        for _ in 0..OPENAT2_RETRIES {
            match rustix::fs::openat2(dir, path, flags, mode, RESOLVE_FLAGS) {
                Err(Errno::AGAIN) => last = Errno::AGAIN,
                other => return other,
            }
        }
        Err(last)
    }

    /// Resolves `rel` (path bytes of a validated [`RelPath`], empty for the root) to an `O_PATH`
    /// descriptor of a directory.
    fn open_dir(&self, rel: &[u8]) -> Result<OwnedFd> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        if rel.is_empty() {
            return rustix::fs::openat(&self.root, c".", flags, Mode::empty()).map_err(resolve_err);
        }
        match self.resolver {
            Resolver::Openat2 => Self::openat2_retry(self.root.as_fd(), rel, flags, Mode::empty())
                .map_err(resolve_err),
            Resolver::Walk => {
                let mut cur: Option<OwnedFd> = None;
                for name in rel.split(|b| *b == b'/') {
                    let dir = cur.as_ref().map_or(self.root.as_fd(), AsFd::as_fd);
                    let next = rustix::fs::openat(
                        dir,
                        name,
                        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(resolve_err)?;
                    // Verified: the decision is made on the object actually opened.
                    match kind_of_fd(next.as_fd())? {
                        FileKind::Directory => cur = Some(next),
                        FileKind::Symlink => return Err(resolve_err(Errno::LOOP)),
                        FileKind::File | FileKind::Other => {
                            return Err(resolve_err(Errno::NOTDIR));
                        }
                    }
                }
                cur.ok_or_else(|| resolve_err(Errno::INVAL))
            }
        }
    }

    /// Opens one name in a resolved directory, never following a symlink.
    fn open_at(
        &self,
        dir: BorrowedFd<'_>,
        name: &[u8],
        flags: OFlags,
        mode: Mode,
    ) -> Result<OwnedFd> {
        let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match self.resolver {
            Resolver::Openat2 => Self::openat2_retry(dir, name, flags, mode),
            Resolver::Walk => rustix::fs::openat(dir, name, flags, mode),
        }
        .map_err(resolve_err)
    }

    /// The parent directory and last name of a non-root path.
    fn parent<'p>(&self, path: &'p RelPath) -> Result<(OwnedFd, &'p [u8])> {
        let (parent, name) = path.split_last().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidArgument,
                "the operation needs a name, not the root",
            )
        })?;
        Ok((self.open_dir(parent)?, name))
    }

    /// Like [`Self::parent`], but the root is its own directory with the name `.` (internal
    /// only: client paths can never contain `.`).
    fn locate<'p>(&self, path: &'p RelPath) -> Result<(OwnedFd, &'p [u8])> {
        if path.is_root() {
            Ok((self.open_dir(&[])?, b"."))
        } else {
            self.parent(path)
        }
    }

    fn attr_of(fd: OwnedFd) -> Result<Attr> {
        let meta = std::fs::File::from(fd)
            .metadata()
            .map_err(|e| io_error("stat", e, Stage::Other))?;
        let ft = meta.file_type();
        let kind = if ft.is_symlink() {
            FileKind::Symlink
        } else if ft.is_dir() {
            FileKind::Directory
        } else if ft.is_file() {
            FileKind::File
        } else {
            FileKind::Other
        };
        Ok(Attr {
            kind,
            size: meta.size(),
            mode: meta.mode() & 0o7777,
            nlink: meta.nlink(),
            uid: meta.uid(),
            gid: meta.gid(),
            ino: meta.ino(),
            dev: meta.dev(),
            atime: timestamp(meta.atime(), meta.atime_nsec())?,
            mtime: timestamp(meta.mtime(), meta.mtime_nsec())?,
            ctime: timestamp(meta.ctime(), meta.ctime_nsec())?,
        })
    }

    /// Opens a regular file. The type is checked on an `O_PATH` descriptor before the file is
    /// opened for I/O (so a FIFO or device is never opened, M-2), then the I/O descriptor is
    /// compared by (dev, ino) with the checked one; a mismatch is retried once.
    fn open_regular(
        &self,
        dir: BorrowedFd<'_>,
        name: &[u8],
        flags: OFlags,
    ) -> Result<(OwnedFd, u64)> {
        for _ in 0..2 {
            let probe = self.open_at(dir, name, OFlags::PATH, Mode::empty())?;
            let before =
                rustix::fs::fstat(&probe).map_err(|e| errno_error("fstat", e, Stage::Other))?;
            match FileType::from_raw_mode(before.st_mode) {
                FileType::RegularFile => {}
                FileType::Directory => {
                    return Err(Error::new(ErrorKind::IsADirectory, "is a directory"));
                }
                // O_PATH | O_NOFOLLOW opens the link itself: refuse it like a followed one.
                FileType::Symlink => return Err(errno_error("open", Errno::LOOP, Stage::Resolve)),
                _ => return Err(Error::new(ErrorKind::InvalidArgument, "not a regular file")),
            }
            let fd = self.open_at(
                dir,
                name,
                flags | OFlags::NONBLOCK | OFlags::NOCTTY,
                Mode::empty(),
            )?;
            let after =
                rustix::fs::fstat(&fd).map_err(|e| errno_error("fstat", e, Stage::Other))?;
            if FileType::from_raw_mode(after.st_mode) == FileType::RegularFile
                && after.st_dev == before.st_dev
                && after.st_ino == before.st_ino
            {
                // O_NONBLOCK only guarded the open itself (a FIFO swapped in must not block it).
                // Clear it now: positional I/O ignores it, but io_uring answers EAGAIN on a
                // non-blocking descriptor of a file system without `FMODE_NOWAIT` (WP-1.7b I-4).
                let fl = rustix::fs::fcntl_getfl(&fd)
                    .map_err(|e| errno_error("fcntl", e, Stage::Other))?;
                rustix::fs::fcntl_setfl(&fd, fl.difference(OFlags::NONBLOCK))
                    .map_err(|e| errno_error("fcntl", e, Stage::Other))?;
                return Ok((fd, u64::try_from(after.st_size).unwrap_or(0)));
            }
        }
        Err(Error::new(
            ErrorKind::PermissionDenied,
            "the file changed while it was being opened",
        ))
    }

    /// Creates a new regular file (fails if the name exists, even as a dangling symlink) and
    /// opens it for reading and writing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::AlreadyExists`], [`ErrorKind::NotFound`] (missing parent),
    /// [`ErrorKind::PermissionDenied`] (the path crosses a symlink, or `mode` has the set-user-id or
    /// set-group-id bit, R-1.4-17), [`ErrorKind::ReadOnly`] (an earlier sync failed, R-1.4-16),
    /// other mapped host errors.
    pub fn create(&self, path: &RelPath, mode: u32) -> Result<NativeFile> {
        check_client_mode(mode, false)?;
        self.check_mutable("create")?;
        let (dir, name) = self.parent(path)?;
        let fd = self.open_at(
            dir.as_fd(),
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(mode),
        )?;
        Ok(NativeFile::from_io(
            IoFile::with_latch(std::fs::File::from(fd), Arc::clone(&self.latch)),
            true,
        ))
    }

    /// Opens an existing regular file.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotFound`], [`ErrorKind::IsADirectory`], [`ErrorKind::PermissionDenied`] (a
    /// symlink anywhere in the path, including the last name), [`ErrorKind::InvalidArgument`]
    /// (not a regular file), other mapped host errors.
    pub fn open_file(&self, path: &RelPath, access: Access) -> Result<NativeFile> {
        let (dir, name) = self.parent(path)?;
        let flags = match access {
            Access::Read => OFlags::RDONLY,
            Access::ReadWrite => OFlags::RDWR,
        };
        let (fd, opened_len) = self.open_regular(dir.as_fd(), name, flags)?;
        let io = IoFile::with_latch(std::fs::File::from(fd), Arc::clone(&self.latch));
        Ok(NativeFile {
            opened_len,
            ..NativeFile::from_io(io, access == Access::ReadWrite)
        })
    }

    /// Reads up to `len` bytes at `offset` through the backend.
    ///
    /// # Errors
    ///
    /// As [`IoBackend::read_at`].
    pub fn read(
        &self,
        ctx: IoContext,
        file: &NativeFile,
        offset: u64,
        len: usize,
    ) -> Result<Pending<Vec<u8>>> {
        self.backend.read_at(ctx, &file.io, offset, len)
    }

    /// Writes `data` at `offset` through the backend.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PermissionDenied`] for a file opened read-only; as [`IoBackend::write_at`].
    pub fn write(
        &self,
        ctx: IoContext,
        file: &NativeFile,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Pending<()>> {
        file.check_writable("write")?;
        self.backend.write_at(ctx, &file.io, offset, data)
    }

    /// Syncs the file through the backend (sticky failure, INV-2).
    ///
    /// The returned completion must not be waited on from a pool worker job (the sync waits for
    /// earlier requests of the file; see `IoBackend::sync`).
    ///
    /// # Errors
    ///
    /// As [`IoBackend::sync`].
    pub fn sync(&self, ctx: IoContext, file: &NativeFile, kind: SyncKind) -> Result<Pending<()>> {
        self.backend.sync(ctx, &file.io, kind)
    }

    /// Sets the size of an open file through the backend.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PermissionDenied`] for a file opened read-only; as [`IoBackend::truncate`].
    pub fn set_len(&self, ctx: IoContext, file: &NativeFile, len: u64) -> Result<Pending<()>> {
        file.check_writable("truncate")?;
        self.backend.truncate(ctx, &file.io, len)
    }

    /// Space of the host file system that holds the plane (`fstatvfs` on the root): sizes in
    /// bytes (block counts times the fragment size), file counts as the host reports them.
    /// Used for the protocol `FSSTAT` answer of MB-3; reads nothing but the root descriptor.
    ///
    /// # Errors
    ///
    /// The mapped host error.
    pub fn statvfs(&self) -> Result<HostSpace> {
        let st = rustix::fs::fstatvfs(&self.root)
            .map_err(|e| errno_error("fstatvfs of the native root", e, Stage::Other))?;
        let unit = if st.f_frsize == 0 {
            st.f_bsize
        } else {
            st.f_frsize
        };
        let bytes = |blocks: u64| blocks.saturating_mul(unit);
        Ok(HostSpace {
            total_bytes: bytes(st.f_blocks),
            free_bytes: bytes(st.f_bfree),
            avail_bytes: bytes(st.f_bavail),
            total_files: st.f_files,
            free_files: st.f_ffree,
            avail_files: st.f_favail,
            block_bytes: unit,
        })
    }

    /// Whether the host file holds data anywhere in `[offset, offset + len)`: false for a hole and
    /// past the end of the file. Written pages that are not on disk yet count as data. A file system
    /// that cannot tell holes from data answers true for every byte of the file.
    ///
    /// # Errors
    ///
    /// As [`NativePlane::open_file`]; other mapped host errors.
    pub fn has_data(&self, path: &RelPath, offset: u64, len: u64) -> Result<bool> {
        let (dir, name) = self.parent(path)?;
        let (fd, _) = self.open_regular(dir.as_fd(), name, OFlags::RDONLY)?;
        match rustix::fs::seek(&fd, SeekFrom::Data(offset)) {
            Ok(at) => Ok(at < offset.saturating_add(len)),
            Err(Errno::NXIO) => Ok(false),
            Err(e) => Err(errno_error("lseek", e, Stage::Other)),
        }
    }

    /// Room on the host file system that holds the plane, for space admission.
    ///
    /// # Errors
    ///
    /// The mapped host error.
    pub fn host_room(&self) -> Result<HostRoom> {
        host_room(&self.root)
    }

    /// The soft `RLIMIT_FSIZE` limit, or `i64::MAX` (`off_t` is signed) when there is none: the
    /// largest file size a process may create without raising `SIGXFSZ`.
    #[must_use]
    pub fn fsize_limit() -> u64 {
        rustix::process::getrlimit(rustix::process::Resource::Fsize)
            .current
            .map_or(u64::MAX >> 1, |c| c.min(u64::MAX >> 1))
    }

    /// Measures the largest file size the host file system accepts (R-1.8-6): the largest
    /// `len` for which `ftruncate` succeeds on a scratch file created at `scratch` (a name in
    /// the plane's root that nothing else uses; a leftover from an earlier crash is replaced).
    /// The scratch file is sparse and removed again; nothing is synced.
    ///
    /// The probe never goes above the soft `RLIMIT_FSIZE` limit, because a call past it raises
    /// `SIGXFSZ`, whose default action ends the process. With no limit it stops at `i64::MAX`
    /// (`off_t` is signed). A host limit that changes later (a remount) is not seen.
    ///
    /// Must not be called from a pool worker thread (it waits for the backend, as `setattr`).
    ///
    /// # Errors
    ///
    /// Host errors from creating, sizing or removing the scratch file, and
    /// [`ErrorKind::InvalidArgument`] if the host refuses every size above 0.
    pub fn probe_max_file_size(&self, ctx: IoContext, scratch: &RelPath) -> Result<u64> {
        let cap = Self::fsize_limit();
        let file = match self.create(scratch, 0o600) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                self.unlink(scratch)?;
                self.create(scratch, 0o600)?
            }
            other => other?,
        };
        let found = self.search_max_len(ctx, scratch, &file, cap);
        let removed = self.unlink(scratch);
        let max = found?;
        removed?;
        if max == 0 && cap > 0 {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "the host file system refused every file size above 0",
            ));
        }
        Ok(max)
    }

    /// The largest `len <= cap` that `ftruncate` accepts, by bisection (sizes only fail
    /// monotonically: if `len` is refused, so is every larger one).
    ///
    /// `B-P2-13`: checks sparse-file support on a 1 MiB scratch resize first so file systems
    /// without sparse files (`vfat`, `exfat`) never have real multi-TiB space allocated during
    /// startup probing.
    fn search_max_len(
        &self,
        ctx: IoContext,
        scratch: &RelPath,
        file: &NativeFile,
        cap: u64,
    ) -> Result<u64> {
        let sparse_probe = cap.min(1 << 20);
        if sparse_probe > 0 {
            match self.set_len(ctx.clone(), file, sparse_probe)?.wait() {
                Ok(()) => {
                    let (dir, name) = self.locate(scratch)?;
                    let fd = self.open_at(dir.as_fd(), name, OFlags::PATH, Mode::empty())?;
                    let st = rustix::fs::fstat(&fd)
                        .map_err(|e| errno_error("fstat", e, Stage::Other))?;
                    let alloc_bytes = u64::try_from(st.st_blocks)
                        .unwrap_or(u64::MAX)
                        .saturating_mul(512);
                    if !is_sparse_supported(sparse_probe, alloc_bytes) {
                        let _ = self.set_len(ctx, file, 0)?.wait();
                        let avail = self
                            .statvfs()
                            .map(|s| s.avail_bytes)
                            .unwrap_or(sparse_probe);
                        return Ok(avail.min(4 * 1024 * 1024 * 1024 - 1).min(cap));
                    }
                }
                Err(e) if e.kind() == ErrorKind::InvalidArgument => {
                    // Below 1 MiB: fall through to bisection over `[0, sparse_probe]`.
                    return self.bisect_max_len(ctx, file, sparse_probe);
                }
                Err(e) => return Err(e),
            }
        }
        self.bisect_max_len(ctx, file, cap)
    }

    fn bisect_max_len(&self, ctx: IoContext, file: &NativeFile, cap: u64) -> Result<u64> {
        let fits = |len: u64| -> Result<bool> {
            match self.set_len(ctx.clone(), file, len)?.wait() {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == ErrorKind::InvalidArgument => Ok(false),
                Err(e) => Err(e),
            }
        };
        if fits(cap)? {
            return Ok(cap);
        }
        // Invariant: `lo` is accepted (0 always is), `hi` is refused.
        let (mut lo, mut hi) = (0u64, cap);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if fits(mid)? {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    /// Reserves space in an open file without changing its size.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PermissionDenied`] for a file opened read-only; as [`IoBackend::allocate`].
    pub fn allocate(
        &self,
        ctx: IoContext,
        file: &NativeFile,
        offset: u64,
        len: u64,
    ) -> Result<Pending<()>> {
        file.check_writable("allocate")?;
        self.backend.allocate(ctx, &file.io, offset, len)
    }

    /// Attributes of the object at `path` (a symlink describes itself).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotFound`], [`ErrorKind::PermissionDenied`] (a symlink before the last
    /// name), other mapped host errors.
    pub fn stat(&self, path: &RelPath) -> Result<Attr> {
        let (dir, name) = self.locate(path)?;
        let fd = self.open_at(dir.as_fd(), name, OFlags::PATH, Mode::empty())?;
        Self::attr_of(fd)
    }

    /// Changes size, mode and times, in that order (ruling 10), and returns the new attributes.
    /// The fields are not applied atomically. A symlink accepts only times.
    ///
    /// Must not be called from a pool worker thread: a size change waits for the backend to run
    /// the truncate, which would deadlock a saturated pool (review M-6).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] (mode above `0o7777`, size or mode on a symlink or a
    /// special file), [`ErrorKind::PermissionDenied`] (a mode with the set-user-id or set-group-id
    /// bit, or a mode that gives group or others write access on the root; R-1.4-17),
    /// [`ErrorKind::ReadOnly`] (an earlier sync failed, R-1.4-16), [`ErrorKind::IsADirectory`]
    /// (size of a directory), mapped host errors.
    pub fn setattr(&self, ctx: IoContext, path: &RelPath, attrs: &SetAttr) -> Result<Attr> {
        if let Some(mode) = attrs.mode {
            // The type is not known yet: the directory rule now, the file rule after the lookup.
            check_client_mode(mode, true)?;
            if path.is_root() && mode & 0o022 != 0 {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "the native root may not be made writable by group or others",
                ));
            }
        }
        if attrs.size.is_some()
            || attrs.mode.is_some()
            || attrs.atime.is_some()
            || attrs.mtime.is_some()
        {
            self.check_mutable("setattr")?;
        }
        let (dir, name) = self.locate(path)?;
        let kind = {
            let fd = self.open_at(dir.as_fd(), name, OFlags::PATH, Mode::empty())?;
            kind_of_fd(fd.as_fd())?
        };
        if attrs.size.is_some() || attrs.mode.is_some() {
            match kind {
                FileKind::File | FileKind::Directory => {}
                FileKind::Symlink | FileKind::Other => {
                    return Err(Error::new(
                        ErrorKind::InvalidArgument,
                        "size and mode can be set only on regular files and directories",
                    ));
                }
            }
        }
        if let (Some(mode), FileKind::File) = (attrs.mode, kind) {
            check_client_mode(mode, false)?;
        }
        if let Some(size) = attrs.size {
            let (fd, _) = self.open_regular(dir.as_fd(), name, OFlags::WRONLY)?;
            let io = IoFile::with_latch(std::fs::File::from(fd), Arc::clone(&self.latch));
            self.backend.truncate(ctx, &io, size)?.wait()?;
        }
        if let Some(mode) = attrs.mode {
            let fd = self.open_at(
                dir.as_fd(),
                name,
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY,
                Mode::empty(),
            )?;
            // The set-id rule is applied to the type of the descriptor fchmod uses, not to the
            // earlier lookup: a swap between the two cannot put set-group-id on a file.
            let fd_kind = kind_of_fd(fd.as_fd())?;
            match fd_kind {
                FileKind::File | FileKind::Directory => {}
                FileKind::Symlink | FileKind::Other => {
                    return Err(Error::new(
                        ErrorKind::InvalidArgument,
                        "the object changed type during setattr",
                    ));
                }
            }
            check_client_mode(mode, fd_kind == FileKind::Directory)?;
            rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode))
                .map_err(|e| errno_error("chmod", e, Stage::Other))?;
        }
        if attrs.atime.is_some() || attrs.mtime.is_some() {
            let times = Timestamps {
                last_access: timespec(attrs.atime),
                last_modification: timespec(attrs.mtime),
            };
            rustix::fs::utimensat(&dir, name, &times, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| errno_error("utimensat", e, Stage::Other))?;
        }
        let fd = self.open_at(dir.as_fd(), name, OFlags::PATH, Mode::empty())?;
        Self::attr_of(fd)
    }

    /// Renames `from` to `to` (same or different directory; replaces an existing target as
    /// POSIX `rename` does). A symlink is moved as a link.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] (the root, or a directory into itself),
    /// [`ErrorKind::DirectoryNotEmpty`], [`ErrorKind::IsADirectory`],
    /// [`ErrorKind::NotADirectory`], [`ErrorKind::Unsupported`] (across host filesystems),
    /// other mapped host errors.
    pub fn rename(&self, from: &RelPath, to: &RelPath) -> Result<()> {
        self.check_mutable("rename")?;
        let (from_dir, from_name) = self.parent(from)?;
        let (to_dir, to_name) = self.parent(to)?;
        rustix::fs::renameat(&from_dir, from_name, &to_dir, to_name)
            .map_err(|e| errno_error("rename", e, Stage::Rename))
    }

    /// Removes a name that is not a directory (a symlink is removed, not followed).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotFound`], [`ErrorKind::IsADirectory`], other mapped host errors.
    pub fn unlink(&self, path: &RelPath) -> Result<()> {
        self.check_mutable("unlink")?;
        let (dir, name) = self.parent(path)?;
        rustix::fs::unlinkat(&dir, name, AtFlags::empty())
            .map_err(|e| errno_error("unlink", e, Stage::Other))
    }

    /// Creates a directory. The set-user-id bit is refused; the set-group-id bit is allowed on a
    /// directory (see `check_client_mode`, R-1.4-17).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::AlreadyExists`], [`ErrorKind::NotFound`], [`ErrorKind::PermissionDenied`]
    /// (set-user-id bit), [`ErrorKind::ReadOnly`] (an earlier sync failed), other mapped host
    /// errors.
    pub fn mkdir(&self, path: &RelPath, mode: u32) -> Result<()> {
        check_client_mode(mode, true)?;
        self.check_mutable("mkdir")?;
        let (dir, name) = self.parent(path)?;
        rustix::fs::mkdirat(&dir, name, Mode::from_raw_mode(mode))
            .map_err(|e| errno_error("mkdir", e, Stage::Other))
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::DirectoryNotEmpty`], [`ErrorKind::NotADirectory`], [`ErrorKind::NotFound`],
    /// other mapped host errors.
    pub fn rmdir(&self, path: &RelPath) -> Result<()> {
        self.check_mutable("rmdir")?;
        let (dir, name) = self.parent(path)?;
        rustix::fs::unlinkat(&dir, name, AtFlags::REMOVEDIR)
            .map_err(|e| errno_error("rmdir", e, Stage::Other))
    }

    /// Lists a directory, sorted by name, without `.` and `..` (ruling 13: the whole directory;
    /// cursors belong to the VFS).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotFound`], [`ErrorKind::NotADirectory`], [`ErrorKind::PermissionDenied`],
    /// other mapped host errors.
    pub fn readdir(&self, path: &RelPath) -> Result<Vec<DirEntry>> {
        let dir = self.open_dir(path.as_bytes())?;
        let readable = rustix::fs::openat(
            &dir,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| errno_error("opendir", e, Stage::Other))?;
        let entries = Dir::new(readable).map_err(|e| errno_error("opendir", e, Stage::Other))?;
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| errno_error("readdir", e, Stage::Other))?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            let kind = match entry.file_type() {
                FileType::Unknown => {
                    let st = rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(|e| errno_error("stat", e, Stage::Other))?;
                    FileKind::from_type(FileType::from_raw_mode(st.st_mode))
                }
                t => FileKind::from_type(t),
            };
            out.push(DirEntry {
                name: name.to_vec(),
                kind,
                ino: entry.ino(),
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Makes the names in a directory durable (`fsync` of the directory). A failure trips the
    /// failure latch of the plane like a failed file sync (R-1.4-16).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ReadOnly`] after an earlier failed sync; mapped host errors.
    pub fn sync_dir(&self, path: &RelPath) -> Result<()> {
        self.sync_dir_with(path, |fd| rustix::fs::fsync(fd))
    }

    /// [`Self::sync_dir`] with the host call replaced (tests inject failures here).
    pub(crate) fn sync_dir_with(
        &self,
        path: &RelPath,
        fsync: impl FnOnce(&OwnedFd) -> std::result::Result<(), Errno>,
    ) -> Result<()> {
        let _serial = self.dir_sync.lock().unwrap_or_else(PoisonError::into_inner);
        self.check_mutable("sync_dir")?;
        let dir = self.open_dir(path.as_bytes())?;
        let readable = rustix::fs::openat(
            &dir,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| errno_error("opendir", e, Stage::Other))?;
        fsync(&readable).map_err(|e| {
            self.latch.trip();
            sync_errno_error("fsync directory", e)
        })
    }
}

/// `B-P2-13`: reports whether a resized scratch file behaved as sparse (allocated fewer than half
/// of its logical bytes).
pub(crate) const fn is_sparse_supported(probed_len: u64, allocated_bytes: u64) -> bool {
    allocated_bytes < probed_len / 2
}

#[cfg(test)]
mod tests {
    use nerofs_core::ErrorKind;
    use rustix::io::Errno;

    use super::{ResolvePolicy, Resolver, check_client_mode, choose_resolver};

    #[test]
    fn the_set_id_rule_depends_on_the_type() {
        for mode in [0o4000, 0o4755, 0o6000, 0o6755] {
            for is_dir in [false, true] {
                assert_eq!(
                    check_client_mode(mode, is_dir).unwrap_err().kind(),
                    ErrorKind::PermissionDenied,
                    "{mode:o} dir {is_dir}"
                );
            }
        }
        for mode in [0o2000, 0o2755] {
            assert_eq!(
                check_client_mode(mode, false).unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            check_client_mode(mode, true).unwrap();
        }
        for is_dir in [false, true] {
            check_client_mode(0o1755, is_dir).unwrap();
            check_client_mode(0o755, is_dir).unwrap();
            assert_eq!(
                check_client_mode(0o10000, is_dir).unwrap_err().kind(),
                ErrorKind::InvalidArgument
            );
        }
    }

    #[test]
    fn resolver_choice_falls_back_only_on_enosys() {
        use ResolvePolicy::{Auto, Openat2Only, WalkOnly};
        assert_eq!(choose_resolver(Auto, Ok(())).unwrap(), Resolver::Openat2);
        assert_eq!(
            choose_resolver(Auto, Err(Errno::NOSYS)).unwrap(),
            Resolver::Walk
        );
        assert_eq!(
            choose_resolver(Auto, Err(Errno::PERM)).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            choose_resolver(Auto, Err(Errno::INVAL)).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            choose_resolver(Openat2Only, Ok(())).unwrap(),
            Resolver::Openat2
        );
        assert_eq!(
            choose_resolver(Openat2Only, Err(Errno::NOSYS))
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            choose_resolver(WalkOnly, Err(Errno::NOSYS)).unwrap(),
            Resolver::Walk
        );
        assert_eq!(choose_resolver(WalkOnly, Ok(())).unwrap(), Resolver::Walk);
    }
}
