// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The storage I/O seam (WP-1.4a; `ARCHITECTURE.md` §4.6, ADR-0003).
//!
//! An [`IoBackend`] executes positional reads and writes, `fdatasync`/`fsync`, truncation and
//! space allocation on an [`IoFile`] and returns a [`Pending`] completion (WP-1.4 ruling 1: no
//! async runtime in this crate, BACKLOG I-34). The default backend is the blocking pool
//! ([`crate::pool::BlockingPool`]); the opt-in io_uring backend (`uring`, feature `io-uring`,
//! Linux) implements the same trait.
//!
//! **Sticky sync failure (INV-2, ruling 4).** A failed sync is returned exactly once, to the request
//! that issued it. The [`IoFile`] is then *failed*: every later write, truncate, allocate and sync
//! on it returns [`ErrorKind::ReadOnly`], never success, even if the host would now report success
//! (Linux reports a writeback error once and then clears it). Syncs on one file are serialised, so
//! no sync that starts after a failed one can succeed. Reads stay allowed. Only a new open (a new
//! [`IoFile`]) after recovery clears the state.
//!
//! The host reports a writeback error once per open file description, so a per-file state is not
//! enough when a file is reopened (R-1.4-16). Files registered with a shared [`FailLatch`]
//! ([`IoFile::with_latch`]) also fail when *any* sync on the latch failed; the native plane owns
//! one latch for all its files and directory syncs. `ReadOnly` therefore always means "refused
//! because of an earlier failure": a sync that fails with `EROFS` is reported as
//! [`ErrorKind::Io`] (review nit M-8).
//!
//! **Ordering (R-1.4-18).** A sync waits until every write, truncate and allocate submitted on the
//! same [`IoFile`] before it has completed, then syncs. The pool runs requests on several
//! threads; without the barrier a sync could overtake the write it is meant to make durable.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use nerofs_core::id::DatasetId;
use nerofs_core::principal::Principal;
use nerofs_core::{Error, ErrorKind, Result};

use crate::errno::{Stage, io_error, sync_io_error};

/// Largest single read, in bytes (16 MiB, the journal's payload limit). Larger requests are
/// refused before any buffer is allocated.
pub const MAX_READ_BYTES: usize = 16 * 1024 * 1024;

/// Scheduling class of a request (BACKLOG I-22). The blocking pool serves all classes in FIFO
/// order; the QoS scheduler that uses it comes in Phase 4–5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IoClass {
    /// Client-visible work (protocol requests).
    Foreground,
    /// Background work (drain, scrub, garbage collection).
    Background,
}

/// Who a request is for (BACKLOG I-22: every `IoBackend` call carries it). The principal is
/// carried for later scheduling and audit; this crate uses it for no access decision (the VFS has
/// checked access before it calls). The share is added later; the type is `#[non_exhaustive]` so
/// that does not change the trait (WP-1.4 ruling 2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IoContext {
    dataset: DatasetId,
    class: IoClass,
    principal: Option<Principal>,
}

impl IoContext {
    /// A context for `dataset` in `class`, without a principal.
    #[must_use]
    pub const fn new(dataset: DatasetId, class: IoClass) -> Self {
        Self {
            dataset,
            class,
            principal: None,
        }
    }

    /// The same context on behalf of `principal`.
    #[must_use]
    pub fn with_principal(mut self, principal: Principal) -> Self {
        self.principal = Some(principal);
        self
    }

    /// The dataset the request belongs to.
    #[must_use]
    pub const fn dataset(&self) -> DatasetId {
        self.dataset
    }

    /// The scheduling class.
    #[must_use]
    pub const fn class(&self) -> IoClass {
        self.class
    }

    /// The caller the request is for; `None` for work of the system itself or when the caller is
    /// not known here.
    #[must_use]
    pub const fn principal(&self) -> Option<&Principal> {
        self.principal.as_ref()
    }
}

/// Which flush a sync performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncKind {
    /// `fdatasync`: data and the metadata needed to read it back (including the size).
    Data,
    /// `fsync`: data and all metadata.
    All,
}

/// The host operations behind an [`IoFile`]. Implemented for `std::fs::File` on Unix; the
/// fault-injecting test double `FaultyFile` (feature `test-util`) wraps another `HostFile`.
///
/// Errors are the host's `std::io::Error`; the backend maps them with the explicit table of
/// WP-1.4 ruling 9.
pub trait HostFile: Send + Sync + fmt::Debug {
    /// `pread`: reads up to `buf.len()` bytes at `offset`; 0 means end of file.
    ///
    /// # Errors
    ///
    /// Host errors.
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;

    /// `pwrite`: writes up to `buf.len()` bytes at `offset`.
    ///
    /// # Errors
    ///
    /// Host errors.
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize>;

    /// `fdatasync`.
    ///
    /// # Errors
    ///
    /// Host errors; written data may be lost.
    fn sync_data(&self) -> io::Result<()>;

    /// `fsync`.
    ///
    /// # Errors
    ///
    /// Host errors; written data may be lost.
    fn sync_all(&self) -> io::Result<()>;

    /// `ftruncate`.
    ///
    /// # Errors
    ///
    /// Host errors.
    fn set_len(&self, len: u64) -> io::Result<()>;

    /// `fallocate(FALLOC_FL_KEEP_SIZE)`: reserves space without changing the visible size
    /// (INV-4, ruling 5).
    ///
    /// # Errors
    ///
    /// Host errors; `EOPNOTSUPP` where the filesystem cannot do it.
    fn allocate(&self, offset: u64, len: u64) -> io::Result<()>;
}

#[cfg(unix)]
impl HostFile for std::fs::File {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(self, buf, offset)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::write_at(self, buf, offset)
    }

    // R-1.8-5: one syscall, no retry. std's `File::sync_data`/`sync_all` loop on `EINTR`, and a
    // retried fsync can report success for data whose writeback error the first call consumed.
    #[cfg(target_os = "linux")]
    fn sync_data(&self) -> io::Result<()> {
        rustix::fs::fdatasync(self).map_err(io::Error::from)
    }

    #[cfg(not(target_os = "linux"))]
    fn sync_data(&self) -> io::Result<()> {
        Self::sync_data(self)
    }

    #[cfg(target_os = "linux")]
    fn sync_all(&self) -> io::Result<()> {
        rustix::fs::fsync(self).map_err(io::Error::from)
    }

    #[cfg(not(target_os = "linux"))]
    fn sync_all(&self) -> io::Result<()> {
        Self::sync_all(self)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        Self::set_len(self, len)
    }

    #[cfg(target_os = "linux")]
    fn allocate(&self, offset: u64, len: u64) -> io::Result<()> {
        rustix::fs::fallocate(self, rustix::fs::FallocateFlags::KEEP_SIZE, offset, len)
            .map_err(io::Error::from)
    }

    #[cfg(not(target_os = "linux"))]
    fn allocate(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// A failure flag shared by several files (R-1.4-16). Once tripped it stays tripped.
#[derive(Debug, Default)]
pub struct FailLatch {
    tripped: AtomicBool,
}

impl FailLatch {
    /// A new, untripped latch.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Whether a sync on this latch failed.
    #[must_use]
    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    /// Records a failed sync; never cleared.
    pub fn trip(&self) {
        self.tripped.store(true, Ordering::SeqCst);
    }
}

/// A file registered with a backend: a shared handle to the host file plus its sync-failure
/// state. Clones share the state.
#[derive(Clone)]
pub struct IoFile {
    inner: Arc<FileInner>,
}

struct FileInner {
    host: Box<dyn HostFile>,
    /// Set when a sync failed (or its outcome is unknown); never cleared.
    failed: AtomicBool,
    /// Shared with the other files (and directory syncs) of the same owner, if any.
    latch: Option<Arc<FailLatch>>,
    /// Whether a sync of this file is running, on any backend; serialises syncs and the failed
    /// check that precedes each one (a backend that must not block claims it with
    /// [`IoFile::try_claim_sync`], R-1.7b-4).
    sync_busy: Mutex<bool>,
    sync_free: Condvar,
    /// The host descriptor, when the host file is a `std::fs::File` (recognised at registration;
    /// no other `HostFile` can supply one, so the io_uring backend never trusts an arbitrary
    /// implementation's number). Valid while this registration lives: the `File` is owned by
    /// `host` and never replaced.
    #[cfg(unix)]
    fd: Option<std::os::fd::RawFd>,
    /// Mutations in flight, for the sync barrier.
    barrier: Barrier,
}

/// The write, truncate and allocate requests of one file that were submitted and have not
/// finished, so a later sync can wait for exactly those.
#[derive(Default)]
struct Barrier {
    state: Mutex<BarrierState>,
    done: Condvar,
}

#[derive(Default)]
struct BarrierState {
    next: u64,
    in_flight: BTreeSet<u64>,
}

/// Held by a queued mutation until it has run (or was dropped unrun); see
/// [`IoFile::begin_mutation`].
#[must_use = "the guard marks the mutation as in flight until it is dropped"]
pub struct MutationGuard {
    inner: Arc<FileInner>,
    seq: u64,
}

impl fmt::Debug for MutationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MutationGuard")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Drop for MutationGuard {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .barrier
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.in_flight.remove(&self.seq);
        drop(state);
        self.inner.barrier.done.notify_all();
    }
}

/// The claim on a file's sync slot (see [`IoFile::try_claim_sync`]); released on drop.
pub(crate) struct SyncClaim {
    inner: Arc<FileInner>,
}

impl Drop for SyncClaim {
    fn drop(&mut self) {
        let mut busy = self
            .inner
            .sync_busy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *busy = false;
        drop(busy);
        self.inner.sync_free.notify_all();
    }
}

/// The host descriptor type recorded at registration.
#[cfg(unix)]
type HostFd = std::os::fd::RawFd;
#[cfg(not(unix))]
type HostFd = i32;

/// The descriptor of `host` if it is a `std::fs::File`, the only host type trusted to supply one.
fn fd_of<H: HostFile + 'static>(host: &H) -> Option<HostFd> {
    #[cfg(unix)]
    {
        (host as &dyn std::any::Any)
            .downcast_ref::<std::fs::File>()
            .map(std::os::fd::AsRawFd::as_raw_fd)
    }
    #[cfg(not(unix))]
    {
        let _ = host;
        None
    }
}

/// A sync's position in its file's request order (see [`IoFile::sync_ticket`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncTicket(u64);

/// Marks the file failed if a host sync unwinds instead of returning (its outcome is unknown).
struct FailOnUnwind<'a> {
    file: &'a FileInner,
    armed: bool,
}

impl Drop for FailOnUnwind<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.file.fail();
        }
    }
}

impl FileInner {
    fn fail(&self) {
        self.failed.store(true, Ordering::SeqCst);
        if let Some(latch) = &self.latch {
            latch.trip();
        }
    }
}

impl fmt::Debug for IoFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoFile")
            .field("host", &self.inner.host)
            .field("failed", &self.is_failed())
            .finish()
    }
}

impl IoFile {
    /// Registers a host file.
    #[must_use]
    pub fn new(host: impl HostFile + 'static) -> Self {
        let fd = fd_of(&host);
        Self::build(Box::new(host), None, fd)
    }

    /// Registers a host file whose failures are shared through `latch`: a failed sync of this
    /// file trips the latch, and a tripped latch fails this file (R-1.4-16).
    #[must_use]
    pub fn with_latch(host: impl HostFile + 'static, latch: Arc<FailLatch>) -> Self {
        let fd = fd_of(&host);
        Self::build(Box::new(host), Some(latch), fd)
    }

    fn build(host: Box<dyn HostFile>, latch: Option<Arc<FailLatch>>, fd: Option<HostFd>) -> Self {
        #[cfg(not(unix))]
        let _ = fd;
        Self {
            inner: Arc::new(FileInner {
                host,
                failed: AtomicBool::new(false),
                latch,
                sync_busy: Mutex::new(false),
                sync_free: Condvar::new(),
                #[cfg(unix)]
                fd,
                barrier: Barrier::default(),
            }),
        }
    }

    /// Whether a sync on this file (or on its shared latch) failed; if so, only reads still work.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.inner.failed.load(Ordering::SeqCst)
            || self.inner.latch.as_ref().is_some_and(|l| l.is_tripped())
    }

    /// Registers a write, truncate or allocate as in flight. A backend calls this when the
    /// request is submitted (before it is queued) and keeps the guard until the request has run;
    /// a sync submitted later waits for it (R-1.4-18).
    pub fn begin_mutation(&self) -> MutationGuard {
        let mut state = self
            .inner
            .barrier
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let seq = state.next;
        state.next = state.next.saturating_add(1);
        state.in_flight.insert(seq);
        drop(state);
        MutationGuard {
            inner: Arc::clone(&self.inner),
            seq,
        }
    }

    /// The barrier position for a sync submitted now: every mutation registered so far is before
    /// it. A backend takes this at submission and hands it to the sync's execution.
    #[must_use]
    pub fn sync_ticket(&self) -> SyncTicket {
        let state = self
            .inner
            .barrier
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        SyncTicket(state.next)
    }

    /// Blocks until every mutation registered before `ticket` has finished.
    fn wait_for(&self, ticket: SyncTicket) {
        let mut state = self
            .inner
            .barrier
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while state
            .in_flight
            .first()
            .is_some_and(|first| *first < ticket.0)
        {
            state = self
                .inner
                .barrier
                .done
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Whether every mutation registered before `ticket` has finished (the non-blocking form of
    /// the sync barrier, for a backend that must not block its thread).
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) fn barrier_passed(&self, ticket: SyncTicket) -> bool {
        let state = self
            .inner
            .barrier
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state
            .in_flight
            .first()
            .is_none_or(|first| *first >= ticket.0)
    }

    /// The host file descriptor, if the host file has one.
    #[cfg(unix)]
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        self.inner.fd
    }

    /// Claims this file's sync slot without blocking: `None` while a sync of the file runs on
    /// any backend. The claim is released when the returned guard drops; record the sync's
    /// outcome (`mark_failed`) before that (R-1.7b-4).
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) fn try_claim_sync(&self) -> Option<SyncClaim> {
        let mut busy = self
            .inner
            .sync_busy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *busy {
            return None;
        }
        *busy = true;
        Some(SyncClaim {
            inner: Arc::clone(&self.inner),
        })
    }

    /// Claims this file's sync slot, waiting while another sync of it runs.
    fn claim_sync(&self) -> SyncClaim {
        let mut busy = self
            .inner
            .sync_busy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while *busy {
            busy = self
                .inner
                .sync_free
                .wait(busy)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *busy = true;
        SyncClaim {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Marks the file (and its latch) failed: a sync failed or its outcome is unknown.
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) fn mark_failed(&self) {
        self.inner.fail();
    }

    /// Whether both handles share the same registration.
    #[must_use]
    pub fn same_file(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub(crate) fn check_usable(&self, op: &'static str) -> Result<()> {
        if self.is_failed() {
            return Err(Error::new(
                ErrorKind::ReadOnly,
                format!(
                    "{op} refused: an earlier sync of this file failed; reopen it after recovery"
                ),
            ));
        }
        Ok(())
    }

    /// Reads up to `len` bytes at `offset` on the calling thread; shorter only at end of file.
    pub(crate) fn exec_read(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        check_read(offset, len)?;
        let mut buf = vec![0u8; len];
        let mut done = 0usize;
        while done < len {
            let at = u64::try_from(done)
                .ok()
                .and_then(|d| offset.checked_add(d))
                .ok_or_else(|| range_error("read"))?;
            let Some(rest) = buf.get_mut(done..) else {
                break;
            };
            match self.inner.host.read_at(rest, at) {
                Ok(0) => break,
                Ok(n) => done = done.saturating_add(n).min(len),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error("read", e, Stage::Other)),
            }
        }
        buf.truncate(done);
        Ok(buf)
    }

    /// Writes all of `data` at `offset` on the calling thread.
    pub(crate) fn exec_write(&self, offset: u64, data: &[u8]) -> Result<()> {
        check_write(offset, data.len())?;
        self.check_usable("write")?;
        let mut done = 0usize;
        while done < data.len() {
            let at = u64::try_from(done)
                .ok()
                .and_then(|d| offset.checked_add(d))
                .ok_or_else(|| range_error("write"))?;
            let Some(rest) = data.get(done..) else {
                break;
            };
            match self.inner.host.write_at(rest, at) {
                Ok(0) => {
                    return Err(io_error(
                        "write",
                        io::Error::from(io::ErrorKind::WriteZero),
                        Stage::Other,
                    ));
                }
                Ok(n) => done = done.saturating_add(n).min(data.len()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error("write", e, Stage::Other)),
            }
        }
        Ok(())
    }

    /// Syncs on the calling thread once every mutation submitted before `ticket` has finished;
    /// a failure fails the file (ruling 4) and its latch.
    pub(crate) fn exec_sync(&self, kind: SyncKind, ticket: SyncTicket) -> Result<()> {
        self.wait_for(ticket);
        let claim = self.claim_sync();
        self.exec_sync_claimed(kind, claim)
    }

    /// Syncs on the calling thread with the sync slot already claimed and the barrier passed
    /// (the io_uring backend's inline path for host files without a descriptor).
    pub(crate) fn exec_sync_claimed(&self, kind: SyncKind, claim: SyncClaim) -> Result<()> {
        debug_assert!(
            Arc::ptr_eq(&claim.inner, &self.inner),
            "the sync claim belongs to another file"
        );
        // Bound before the unwind guard, so it is released after a failure was recorded.
        let _claim = claim;
        self.check_usable("sync")?;
        let mut guard = FailOnUnwind {
            file: &self.inner,
            armed: true,
        };
        let result = match kind {
            SyncKind::Data => self.inner.host.sync_data(),
            SyncKind::All => self.inner.host.sync_all(),
        };
        match result {
            Ok(()) => {
                guard.armed = false;
                Ok(())
            }
            // The guard stays armed: dropping it marks the file failed before the error leaves.
            Err(e) => Err(sync_io_error(
                match kind {
                    SyncKind::Data => "fdatasync",
                    SyncKind::All => "fsync",
                },
                e,
            )),
        }
    }

    /// Sets the size on the calling thread.
    pub(crate) fn exec_truncate(&self, len: u64) -> Result<()> {
        self.check_usable("truncate")?;
        self.inner
            .host
            .set_len(len)
            .map_err(|e| io_error("truncate", e, Stage::Other))
    }

    /// Reserves space on the calling thread.
    pub(crate) fn exec_allocate(&self, offset: u64, len: u64) -> Result<()> {
        check_allocate(offset, len)?;
        self.check_usable("allocate")?;
        self.inner
            .host
            .allocate(offset, len)
            .map_err(|e| io_error("allocate", e, Stage::Other))
    }
}

fn range_error(op: &'static str) -> Error {
    Error::new(
        ErrorKind::InvalidArgument,
        format!("{op}: offset plus length overflows"),
    )
}

/// Validates a read request before it is queued.
pub(crate) fn check_read(offset: u64, len: usize) -> Result<()> {
    if len > MAX_READ_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            format!("read of {len} bytes exceeds {MAX_READ_BYTES}"),
        ));
    }
    check_range("read", offset, len)
}

/// Validates a write request before it is queued.
pub(crate) fn check_write(offset: u64, len: usize) -> Result<()> {
    check_range("write", offset, len)
}

/// Validates an allocation request before it is queued.
pub(crate) fn check_allocate(offset: u64, len: u64) -> Result<()> {
    if len == 0 {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "allocate: length must not be zero",
        ));
    }
    offset
        .checked_add(len)
        .map(drop)
        .ok_or_else(|| range_error("allocate"))
}

fn check_range(op: &'static str, offset: u64, len: usize) -> Result<()> {
    u64::try_from(len)
        .ok()
        .and_then(|l| offset.checked_add(l))
        .map(drop)
        .ok_or_else(|| range_error(op))
}

/// The completion of one backend request.
///
/// [`Pending::wait`] blocks until the request finished. A `Pending` that is dropped unwaited loses
/// its result; a failed sync still fails its file (ruling 4).
#[must_use = "dropping a Pending loses its result (a failed sync still fails the file)"]
#[derive(Debug)]
pub struct Pending<T> {
    rx: mpsc::Receiver<Result<T>>,
}

/// The worker side of a [`Pending`].
#[derive(Debug)]
pub(crate) struct Completer<T> {
    tx: mpsc::SyncSender<Result<T>>,
}

/// A connected completer and pending pair.
pub(crate) fn pending<T>() -> (Completer<T>, Pending<T>) {
    let (tx, rx) = mpsc::sync_channel(1);
    (Completer { tx }, Pending { rx })
}

impl<T> Completer<T> {
    /// Delivers the result. If the waiter is gone the result is dropped here; the file state
    /// (ruling 4) is already recorded.
    pub(crate) fn complete(self, result: Result<T>) {
        let _ = self.tx.send(result);
    }
}

impl<T> Pending<T> {
    /// A completion that is already finished (for backends that complete inline).
    pub fn ready(result: Result<T>) -> Self {
        let (completer, pending) = pending();
        completer.complete(result);
        pending
    }

    /// Blocks until the request finished and returns its result.
    ///
    /// # Errors
    ///
    /// The request's error, or [`ErrorKind::Io`] when the worker lost the request without a
    /// result (it never reports success for a request it did not finish).
    pub fn wait(self) -> Result<T> {
        self.rx.recv().unwrap_or_else(|_| {
            Err(Error::new(
                ErrorKind::Io,
                "the I/O worker lost the request without a result",
            ))
        })
    }
}

/// A storage I/O backend (WP-1.4a).
///
/// Every call carries an [`IoContext`] (BACKLOG I-22). The outer `Result` reports a request that
/// was refused before it was queued (invalid range, backend shut down); the [`Pending`] carries
/// the outcome of the operation itself. A sync failure obeys ruling 4 (module docs).
pub trait IoBackend: Send + Sync + fmt::Debug {
    /// Reads up to `len` bytes at `offset` (fewer only at end of file).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] above [`MAX_READ_BYTES`] or when `offset + len` overflows;
    /// [`ErrorKind::Io`] when the backend is shut down.
    fn read_at(
        &self,
        ctx: IoContext,
        file: &IoFile,
        offset: u64,
        len: usize,
    ) -> Result<Pending<Vec<u8>>>;

    /// Writes all of `data` at `offset`.
    ///
    /// # Errors
    ///
    /// As [`IoBackend::read_at`] for the range.
    fn write_at(
        &self,
        ctx: IoContext,
        file: &IoFile,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Pending<()>>;

    /// `fdatasync` or `fsync`.
    ///
    /// **Ordering (R-1.4-18):** the sync runs only after every `write_at`, `truncate` and
    /// `allocate` on the same file that was submitted before it has completed, on whichever
    /// worker; the caller need not wait for those requests first. Requests submitted after the
    /// sync are not ordered against it. An implementation takes [`IoFile::sync_ticket`] when the
    /// sync is submitted and holds an [`IoFile::begin_mutation`] guard for every mutation; both
    /// must be taken in the same order as the requests are queued (under the queue lock), or a
    /// sync could wait for a mutation queued behind it.
    ///
    /// A sync may block its worker until earlier requests finish, so it must not be called, and
    /// its [`Pending`] must not be waited on, from a job that itself runs on the same backend
    /// (the same re-entrancy rule as `NativePlane::setattr`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] when the backend is shut down.
    fn sync(&self, ctx: IoContext, file: &IoFile, kind: SyncKind) -> Result<Pending<()>>;

    /// Sets the size.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] when the backend is shut down.
    fn truncate(&self, ctx: IoContext, file: &IoFile, len: u64) -> Result<Pending<()>>;

    /// Reserves `len` bytes at `offset` without changing the visible size.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for a zero length or an overflowing range;
    /// [`ErrorKind::Io`] when the backend is shut down.
    fn allocate(&self, ctx: IoContext, file: &IoFile, offset: u64, len: u64)
    -> Result<Pending<()>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_context_carries_the_principal() {
        let dataset = DatasetId::from_bytes([7; 16]);
        let plain = IoContext::new(dataset, IoClass::Background);
        assert_eq!(plain.principal(), None);
        let who = Principal::new(5, 6, &[7]).unwrap();
        let ctx = plain.clone().with_principal(who.clone());
        assert_eq!(ctx.principal(), Some(&who));
        assert_eq!(ctx.dataset(), dataset);
        assert_eq!(ctx.class(), IoClass::Background);
        assert_ne!(ctx, plain);
    }
}
