// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The io_uring [`IoBackend`] (Linux, feature `io-uring`, opt-in per ADR-0003; WP-1.7b).
//!
//! One ring, driven by one named thread (`nerofs-uring-0`). Submitters push requests to a bounded
//! inbox, registering mutation guards and sync tickets under the inbox lock exactly as the
//! blocking pool does (R-1.4-18); a full inbox blocks the submitter. An `eventfd`, with a read
//! always queued on the ring while it is open, wakes the thread for new requests.
//!
//! Reads, writes, syncs and (when the kernel probes `IORING_OP_FALLOCATE`) allocates of files with
//! a descriptor go through the ring (short transfers are resubmitted for the remainder, `EINTR` is
//! retried; `EOPNOTSUPP` on allocate falls back inline). Small reads and writes (at most 64 KiB)
//! use a pool of registered fixed buffers (`IORING_OP_READ_FIXED` / `IORING_OP_WRITE_FIXED`) when
//! the kernel supports them and a slot is free, falling back seamlessly to regular heap buffers on
//! exhaustion or `RLIMIT_MEMLOCK` refusal. Truncate and every request on a host file without a
//! descriptor run inline on the ring thread with the pool's code (R-1.7b-3).
//! A sync waits, without blocking the thread, until every mutation registered before it has
//! finished and it holds its file's sync slot, which syncs on every backend share (R-1.7b-4). A
//! sync error is final: the file is failed before the error reaches the waiter, and a sync is
//! never retried.
//!
//! Only host files that are a `std::fs::File` have a descriptor here ([`IoFile`] recognises them
//! at registration); no other `HostFile` implementation can hand the ring a descriptor.
//!
//! This is the only module with `unsafe` code (`SECURITY_ARCHITECTURE.md` §9): pushing an entry
//! hands the kernel raw pointers. The invariant that makes it sound (R-1.7b-5): every buffer,
//! descriptor and file handle an entry refers to is owned by the in-flight table from before the
//! push until its completion has been reaped, and is neither freed nor moved in between (the
//! table holds heap buffers whose addresses do not change when the table grows). If the table is
//! dropped while entries are still in flight, it leaks their buffers and file handles rather than
//! free what the kernel may still use, and fails the files of in-flight writes and syncs (their
//! outcome is unknown). On that abnormal path, every sync that never started also fails its file
//! and latch (conservative: its waiter is told it failed).

#![allow(
    unsafe_code,
    reason = "io_uring submission; see the module docs and R-1.7b-5"
)]

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::panic::AssertUnwindSafe;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use io_uring::{IoUring, Probe, opcode, types};
use nerofs_core::{Error, ErrorKind, Result};
use rustix::io::Errno;

use crate::backend::{
    Completer, IoBackend, IoContext, IoFile, MutationGuard, Pending, SyncClaim, SyncKind,
    SyncTicket, check_allocate, check_read, check_write, pending,
};
use crate::errno::{Stage, io_error, sync_io_error};

const fn non_zero_u32(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(v) => v,
        None => NonZeroU32::MIN,
    }
}

const fn non_zero(n: usize) -> NonZeroUsize {
    match NonZeroUsize::new(n) {
        Some(v) => v,
        None => NonZeroUsize::MIN,
    }
}

/// Sizing of a [`UringBackend`]. The defaults are starting points *(tune)* for the step 1.7b
/// benchmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UringConfig {
    /// Submission-queue entries of the ring (at least 2; the kernel rounds up to a power of two);
    /// at most this many requests minus one are in flight at once.
    pub entries: NonZeroU32,
    /// Requests that may wait in the inbox before submitters block.
    pub queue_depth: NonZeroUsize,
}

impl UringConfig {
    /// Default ring size.
    pub const DEFAULT_ENTRIES: NonZeroU32 = non_zero_u32(256);
    /// Default inbox depth.
    pub const DEFAULT_QUEUE_DEPTH: NonZeroUsize = non_zero(256);
}

impl Default for UringConfig {
    fn default() -> Self {
        Self {
            entries: Self::DEFAULT_ENTRIES,
            queue_depth: Self::DEFAULT_QUEUE_DEPTH,
        }
    }
}

/// A request as submitted, before the ring thread starts it.
enum Op {
    Read {
        file: IoFile,
        offset: u64,
        len: usize,
        done: Completer<Vec<u8>>,
    },
    Write {
        file: IoFile,
        offset: u64,
        data: Vec<u8>,
        guard: MutationGuard,
        done: Completer<()>,
    },
    Sync {
        file: IoFile,
        kind: SyncKind,
        ticket: SyncTicket,
        done: Completer<()>,
    },
    Truncate {
        file: IoFile,
        len: u64,
        guard: MutationGuard,
        done: Completer<()>,
    },
    Allocate {
        file: IoFile,
        offset: u64,
        len: u64,
        guard: MutationGuard,
        done: Completer<()>,
    },
}

fn stopped() -> Error {
    Error::new(ErrorKind::Io, "the io_uring backend stopped")
}

/// Fails a request that was never started. A sync also fails its file: its waiter is told it
/// failed, so no later sync may succeed (INV-2).
fn fail_op(op: Op) {
    match op {
        Op::Read { done, .. } => done.complete(Err(stopped())),
        Op::Write { done, .. } | Op::Truncate { done, .. } | Op::Allocate { done, .. } => {
            done.complete(Err(stopped()));
        }
        Op::Sync { file, done, .. } => {
            file.mark_failed();
            done.complete(Err(stopped()));
        }
    }
}

struct InboxState {
    ops: VecDeque<Op>,
    closed: bool,
}

/// The bounded queue between submitters and the ring thread.
struct Inbox {
    state: Mutex<InboxState>,
    not_full: Condvar,
    capacity: usize,
    /// Written after every push and on close; the ring keeps a read of it queued.
    wake: OwnedFd,
}

impl Inbox {
    fn lock(&self) -> MutexGuard<'_, InboxState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// As `pool::Queue::push`: `make` runs under the lock, after the wait for space and only if
    /// the inbox is open, so registrations follow the queue order.
    fn push(&self, make: impl FnOnce() -> Op) -> bool {
        let mut state = self.lock();
        while state.ops.len() >= self.capacity && !state.closed {
            state = self
                .not_full
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if state.closed {
            return false;
        }
        state.ops.push_back(make());
        drop(state);
        self.signal();
        true
    }

    /// Moves up to `room` requests to `into`; returns whether the inbox is closed and how many
    /// requests are still in it.
    fn take(&self, into: &mut VecDeque<Op>, room: usize) -> (bool, usize) {
        let mut state = self.lock();
        let n = room.min(state.ops.len());
        into.extend(state.ops.drain(..n));
        let result = (state.closed, state.ops.len());
        drop(state);
        if n > 0 {
            self.not_full.notify_all();
        }
        result
    }

    fn close(&self) {
        self.lock().closed = true;
        self.not_full.notify_all();
        self.signal();
    }

    fn len(&self) -> usize {
        self.lock().ops.len()
    }

    /// After the ring thread ended: closes the inbox and fails every request still in it (none
    /// after a normal exit, which drains the inbox first).
    fn fail_remaining(&self) {
        let ops: Vec<Op> = {
            let mut state = self.lock();
            state.closed = true;
            state.ops.drain(..).collect()
        };
        self.not_full.notify_all();
        for op in ops {
            fail_op(op);
        }
    }

    /// Adds one to the eventfd counter. It cannot fail short of a counter overflow (2^64 - 2
    /// signals without a read), which would only delay the wake-up, never lose a request: the
    /// ring thread also re-reads the inbox after each completion.
    fn signal(&self) {
        let _ = rustix::io::write(&self.wake, &1u64.to_ne_bytes());
    }
}

/// A request the kernel is working on. Owns everything its entry points to (R-1.7b-5).
enum InFlight {
    Read {
        file: IoFile,
        fd: RawFd,
        offset: u64,
        /// Heap buffer used when `fixed_slot` is `None`.
        buf: Vec<u8>,
        /// Requested total read length (matches `buf.len()` when non-fixed).
        target_len: usize,
        /// Registered fixed-buffer slot index when using `IORING_OP_READ_FIXED`.
        fixed_slot: Option<u16>,
        filled: usize,
        done: Completer<Vec<u8>>,
    },
    Write {
        file: IoFile,
        fd: RawFd,
        offset: u64,
        /// Heap buffer used when `fixed_slot` is `None`.
        data: Vec<u8>,
        /// Total write length (matches `data.len()` when non-fixed).
        len: usize,
        /// Registered fixed-buffer slot index when using `IORING_OP_WRITE_FIXED`.
        fixed_slot: Option<u16>,
        written: usize,
        guard: MutationGuard,
        done: Completer<()>,
    },
    Sync {
        file: IoFile,
        fd: RawFd,
        kind: SyncKind,
        claim: SyncClaim,
        done: Completer<()>,
    },
    Allocate {
        file: IoFile,
        fd: RawFd,
        offset: u64,
        len: u64,
        guard: MutationGuard,
        done: Completer<()>,
    },
}

/// `user_data` of the eventfd read; in-flight requests use their slot index plus one.
const WAKE: u64 = 0;

/// The in-flight requests, by slot. Dropping it with entries left leaks their memory.
#[derive(Default)]
struct Table {
    slots: Vec<Option<InFlight>>,
    free: Vec<usize>,
    live: usize,
}

impl Table {
    fn insert(&mut self, op: InFlight) -> u64 {
        let slot = match self.free.pop() {
            Some(slot) if slot < self.slots.len() => slot,
            _ => {
                self.slots.push(None);
                self.slots.len() - 1
            }
        };
        if let Some(s) = self.slots.get_mut(slot) {
            *s = Some(op);
        }
        self.live += 1;
        slot as u64 + 1
    }

    fn take(&mut self, user_data: u64) -> Option<InFlight> {
        let slot = usize::try_from(user_data.checked_sub(1)?).ok()?;
        let op = self.slots.get_mut(slot)?.take()?;
        self.free.push(slot);
        self.live -= 1;
        Some(op)
    }

    fn get_mut(&mut self, user_data: u64) -> Option<&mut InFlight> {
        let slot = usize::try_from(user_data.checked_sub(1)?).ok()?;
        self.slots.get_mut(slot)?.as_mut()
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        for op in self.slots.drain(..).flatten() {
            // The kernel may still use the memory and file of an entry whose completion was not
            // reaped: leak them. A write, allocate or sync has an unknown outcome, so its file is
            // failed (INV-2) before its waiter, whose completer is dropped, gets an error. Guards
            // and claims are released (the file is failed, so nothing after them can succeed).
            match op {
                InFlight::Read {
                    file, buf, done, ..
                } => {
                    std::mem::forget(file);
                    std::mem::forget(buf);
                    drop(done);
                }
                InFlight::Write {
                    file,
                    data,
                    guard,
                    done,
                    ..
                } => {
                    file.mark_failed();
                    std::mem::forget(file);
                    std::mem::forget(data);
                    drop(guard);
                    drop(done);
                }
                InFlight::Sync {
                    file, claim, done, ..
                } => {
                    file.mark_failed();
                    std::mem::forget(file);
                    drop(claim);
                    drop(done);
                }
                InFlight::Allocate {
                    file, guard, done, ..
                } => {
                    file.mark_failed();
                    std::mem::forget(file);
                    drop(guard);
                    drop(done);
                }
            }
        }
    }
}

/// Test-only counters verifying which io_uring paths were dispatched.
#[cfg(test)]
#[derive(Default)]
struct UringStats {
    has_fixed_buffers: AtomicBool,
    fixed_ops: AtomicU64,
    fallocate_ops: AtomicU64,
}

/// The opt-in io_uring backend (ADR-0003, WP-1.7b).
pub struct UringBackend {
    inbox: Arc<Inbox>,
    thread: Option<JoinHandle<()>>,
    entries: u32,
    #[cfg(test)]
    stats: Arc<UringStats>,
}

impl fmt::Debug for UringBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UringBackend")
            .field("entries", &self.entries)
            .field("capacity", &self.inbox.capacity)
            .field("queued", &self.queued())
            .finish()
    }
}

fn setup_error(e: &io::Error) -> ErrorKind {
    let refused = [
        Errno::NOSYS,
        Errno::PERM,
        Errno::ACCESS,
        Errno::OPNOTSUPP,
        // Kernels before 5.12 charge rings to RLIMIT_MEMLOCK (M-13).
        Errno::NOMEM,
    ];
    match e.raw_os_error() {
        Some(code) if refused.iter().any(|r| r.raw_os_error() == code) => ErrorKind::Unsupported,
        _ => ErrorKind::Io,
    }
}

fn unsupported(what: &str) -> Error {
    Error::new(
        ErrorKind::Unsupported,
        format!("io_uring backend: the kernel lacks {what}; use the blocking pool"),
    )
}

/// Optional kernel features probed at startup (R3-11).
struct KernelCaps {
    fallocate: bool,
    fixed_buffers: bool,
}

/// Checks that the kernel offers what the ring uses (R-1.7b-7): waits with a timeout
/// (`IORING_FEAT_EXT_ARG`, 5.11) and the read, write and fsync operations, plus optional
/// `IORING_OP_FALLOCATE` and fixed-buffer read/write support (R3-11).
fn check_kernel(ring: &IoUring) -> Result<KernelCaps> {
    if !ring.params().is_feature_ext_arg() {
        return Err(unsupported("IORING_FEAT_EXT_ARG (Linux 5.11)"));
    }
    let mut probe = Probe::new();
    ring.submitter()
        .register_probe(&mut probe)
        .map_err(|e| unsupported("the opcode probe").with_source(e))?;
    for (code, name) in [
        (opcode::Read::CODE, "IORING_OP_READ"),
        (opcode::Write::CODE, "IORING_OP_WRITE"),
        (opcode::Fsync::CODE, "IORING_OP_FSYNC"),
    ] {
        if !probe.is_supported(code) {
            return Err(unsupported(name));
        }
    }
    Ok(KernelCaps {
        fallocate: probe.is_supported(opcode::Fallocate::CODE),
        fixed_buffers: probe.is_supported(opcode::ReadFixed::CODE)
            && probe.is_supported(opcode::WriteFixed::CODE),
    })
}

impl UringBackend {
    /// Creates the ring and starts its thread.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unsupported`] when the kernel refuses io_uring or lacks an operation the ring
    /// needs (disabled, too old, or forbidden by a sandbox): the caller chooses the blocking pool
    /// instead (R-1.7b-7); [`ErrorKind::InvalidArgument`] for fewer than 2 ring entries;
    /// [`ErrorKind::Io`] for other setup failures.
    pub fn new(config: UringConfig) -> Result<Self> {
        Self::start(config, None)
    }

    /// As [`UringBackend::new`], with the ring thread panicking after `n` completions, to test the
    /// abnormal-exit path.
    #[cfg(test)]
    pub(crate) fn with_panic_after(config: UringConfig, n: u64) -> Result<Self> {
        Self::start(config, Some(n))
    }

    /// Whether registered fixed buffers succeeded on startup (valid after first completed op).
    #[cfg(test)]
    pub(crate) fn has_fixed_buffers(&self) -> bool {
        self.stats.has_fixed_buffers.load(Ordering::Acquire)
    }

    /// Count of reads/writes dispatched through registered fixed buffers (test inspection).
    #[cfg(test)]
    pub(crate) fn fixed_ops(&self) -> u64 {
        self.stats.fixed_ops.load(Ordering::Relaxed)
    }

    /// Count of allocations dispatched through `IORING_OP_FALLOCATE` (test inspection).
    #[cfg(test)]
    pub(crate) fn fallocate_ops(&self) -> u64 {
        self.stats.fallocate_ops.load(Ordering::Relaxed)
    }

    fn start(config: UringConfig, panic_after: Option<u64>) -> Result<Self> {
        if config.entries.get() < 2 {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "io_uring backend: the ring needs at least 2 entries",
            ));
        }
        let ring = IoUring::new(config.entries.get()).map_err(|e| {
            Error::new(setup_error(&e), "io_uring backend: setup failed").with_source(e)
        })?;
        let caps = check_kernel(&ring)?;
        let entries = ring.params().sq_entries();
        // Blocking on purpose: io_uring answers a read of a non-blocking descriptor with EAGAIN at
        // once instead of waiting for it.
        let wake =
            rustix::event::eventfd(0, rustix::event::EventfdFlags::CLOEXEC).map_err(|e| {
                Error::new(ErrorKind::Io, "io_uring backend: eventfd failed")
                    .with_source(io::Error::from(e))
            })?;
        let inbox = Arc::new(Inbox {
            state: Mutex::new(InboxState {
                ops: VecDeque::with_capacity(config.queue_depth.get()),
                closed: false,
            }),
            not_full: Condvar::new(),
            capacity: config.queue_depth.get(),
            wake,
        });
        #[cfg(test)]
        let stats = Arc::new(UringStats::default());
        #[cfg(test)]
        let thread_stats = Arc::clone(&stats);
        let thread_inbox = Arc::clone(&inbox);
        let thread = std::thread::Builder::new()
            .name("nerofs-uring-0".to_owned())
            .spawn(move || {
                let inbox = Arc::clone(&thread_inbox);
                // The thread never unwinds by design; if it does, the ring state is dropped
                // (leaking what the kernel may still use) and no request is left waiting forever.
                let _ = std::panic::catch_unwind(AssertUnwindSafe(move || {
                    Ring::new(
                        ring,
                        entries,
                        thread_inbox,
                        caps,
                        panic_after,
                        #[cfg(test)]
                        thread_stats,
                    )
                    .run();
                }));
                inbox.fail_remaining();
            })
            .map_err(|e| {
                Error::new(ErrorKind::Io, "cannot start the io_uring thread").with_source(e)
            })?;
        Ok(Self {
            inbox,
            thread: Some(thread),
            entries,
            #[cfg(test)]
            stats,
        })
    }

    /// Requests waiting in the inbox, not yet taken by the ring thread. The ring thread holds a
    /// few more that it has taken but not started; the bound on both together is about twice the
    /// queue depth.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.inbox.len()
    }

    fn submit<T>(&self, pending: Pending<T>, make: impl FnOnce() -> Op) -> Result<Pending<T>> {
        if self.inbox.push(make) {
            Ok(pending)
        } else {
            Err(Error::new(
                ErrorKind::Io,
                "the io_uring backend is shut down",
            ))
        }
    }
}

impl Drop for UringBackend {
    fn drop(&mut self) {
        self.inbox.close();
        if let Some(thread) = self.thread.take()
            && thread.thread().id() != std::thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

impl IoBackend for UringBackend {
    fn read_at(
        &self,
        _ctx: IoContext,
        file: &IoFile,
        offset: u64,
        len: usize,
    ) -> Result<Pending<Vec<u8>>> {
        check_read(offset, len)?;
        if len == 0 {
            // As the pool: no request reaches the host (M-3).
            return Ok(Pending::ready(Ok(Vec::new())));
        }
        let (done, waiter) = pending();
        let file = file.clone();
        self.submit(waiter, move || Op::Read {
            file,
            offset,
            len,
            done,
        })
    }

    fn write_at(
        &self,
        _ctx: IoContext,
        file: &IoFile,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Pending<()>> {
        check_write(offset, data.len())?;
        let (done, waiter) = pending();
        let file = file.clone();
        self.submit(waiter, move || Op::Write {
            guard: file.begin_mutation(),
            file,
            offset,
            data,
            done,
        })
    }

    fn sync(&self, _ctx: IoContext, file: &IoFile, kind: SyncKind) -> Result<Pending<()>> {
        let (done, waiter) = pending();
        let file = file.clone();
        self.submit(waiter, move || Op::Sync {
            ticket: file.sync_ticket(),
            file,
            kind,
            done,
        })
    }

    fn truncate(&self, _ctx: IoContext, file: &IoFile, len: u64) -> Result<Pending<()>> {
        let (done, waiter) = pending();
        let file = file.clone();
        self.submit(waiter, move || Op::Truncate {
            guard: file.begin_mutation(),
            file,
            len,
            done,
        })
    }

    fn allocate(
        &self,
        _ctx: IoContext,
        file: &IoFile,
        offset: u64,
        len: u64,
    ) -> Result<Pending<()>> {
        check_allocate(offset, len)?;
        let (done, waiter) = pending();
        let file = file.clone();
        self.submit(waiter, move || Op::Allocate {
            guard: file.begin_mutation(),
            file,
            offset,
            len,
            done,
        })
    }
}

/// A sync that waits for earlier mutations of its file or for its file's sync slot.
struct WaitingSync {
    file: IoFile,
    kind: SyncKind,
    ticket: SyncTicket,
    done: Completer<()>,
}

/// The eventfd read's 8-byte buffer, as a raw allocation: the kernel writes it while a read is
/// queued, so no Rust reference to it exists in that time (M-6). Freed only after the read's
/// completion was reaped, leaked otherwise.
struct WakeBuf(*mut [u8; 8]);

impl WakeBuf {
    fn new() -> Self {
        Self(Box::into_raw(Box::new([0u8; 8])))
    }

    fn ptr(&self) -> *mut u8 {
        self.0.cast()
    }

    /// Frees the buffer; only with no read of it queued.
    fn free(self) {
        // SAFETY: `self.0` came from `Box::into_raw` in `new` and is freed exactly once, here;
        // the caller guarantees that no queued read refers to it any more.
        drop(unsafe { Box::from_raw(self.0) });
    }
}

/// Number of pre-registered fixed buffers for small transfers (R3-11).
const FIXED_SLOTS: usize = 32;
/// Size of each pre-registered fixed buffer (64 KiB; larger transfers fall back to heap buffers).
const FIXED_SLOT_BYTES: usize = 64 * 1024;

fn free_raw_bufs(bufs: Vec<*mut [u8]>) {
    for raw in bufs {
        // SAFETY: each pointer came from `Box::into_raw` in `FixedPool::try_new` and is freed
        // exactly once, here, when no registered io_uring buffer still refers to it.
        drop(unsafe { Box::from_raw(raw) });
    }
}

/// Pool of heap-allocated, kernel-registered fixed buffers for `IORING_OP_READ_FIXED` and
/// `IORING_OP_WRITE_FIXED` (R3-11). Intentionally has no `Drop` impl (matching `WakeBuf`): on
/// abnormal unwind the ring may still reference the registered memory, so it is leaked rather
/// than freed.
struct FixedPool {
    bufs: Vec<*mut [u8]>,
    free: Vec<u16>,
    in_use: usize,
}

impl FixedPool {
    /// Allocates and registers [`FIXED_SLOTS`] buffers of [`FIXED_SLOT_BYTES`] bytes. Returns
    /// `None` if registration fails (for example `ENOMEM` or `RLIMIT_MEMLOCK`).
    fn try_new(ring: &IoUring) -> Option<Self> {
        let mut bufs = Vec::with_capacity(FIXED_SLOTS);
        let mut iovecs = Vec::with_capacity(FIXED_SLOTS);
        let mut free = Vec::with_capacity(FIXED_SLOTS);
        for i in 0..FIXED_SLOTS {
            let Some(idx) = u16::try_from(i).ok() else {
                free_raw_bufs(bufs);
                return None;
            };
            let raw = Box::into_raw(vec![0u8; FIXED_SLOT_BYTES].into_boxed_slice());
            iovecs.push(libc::iovec {
                iov_base: raw.cast::<u8>().cast::<libc::c_void>(),
                iov_len: FIXED_SLOT_BYTES,
            });
            bufs.push(raw);
            free.push(idx);
        }
        // SAFETY: every iovec points to a live, heap-allocated, unmoved buffer in `bufs` of
        // length `FIXED_SLOT_BYTES`; buffers stay live until `unregister_buffers` succeeds and
        // `free_all` runs (or are leaked if the ring exits abnormally).
        let registered = unsafe { ring.submitter().register_buffers(&iovecs) };
        if registered.is_err() {
            free_raw_bufs(bufs);
            return None;
        }
        Some(Self {
            bufs,
            free,
            in_use: 0,
        })
    }

    fn acquire(&mut self) -> Option<u16> {
        let idx = self.free.pop()?;
        self.in_use += 1;
        Some(idx)
    }

    fn release(&mut self, idx: u16) {
        debug_assert!(self.in_use > 0);
        debug_assert!(usize::from(idx) < self.bufs.len());
        debug_assert!(!self.free.contains(&idx));
        self.in_use = self.in_use.saturating_sub(1);
        self.free.push(idx);
    }

    fn ptr(&self, idx: u16, offset: usize) -> Option<(*mut u8, usize)> {
        let raw = *self.bufs.get(usize::from(idx))?;
        let avail = FIXED_SLOT_BYTES.checked_sub(offset)?;
        // SAFETY: `offset <= FIXED_SLOT_BYTES` is checked above and the slot allocation is
        // `FIXED_SLOT_BYTES` bytes long.
        Some((unsafe { raw.cast::<u8>().add(offset) }, avail))
    }

    fn copy_from_slice(&self, idx: u16, src: &[u8]) -> bool {
        if src.len() > FIXED_SLOT_BYTES {
            return false;
        }
        let Some((dst, _)) = self.ptr(idx, 0) else {
            return false;
        };
        // SAFETY: slot `idx` is exclusively owned by the caller (no kernel op queued on it yet),
        // `src.len() <= FIXED_SLOT_BYTES`, and `src` cannot alias the pool's private heap buffer.
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
        true
    }

    fn copy_to_vec(&self, idx: u16, len: usize) -> Vec<u8> {
        let n = len.min(FIXED_SLOT_BYTES);
        if n == 0 {
            return Vec::new();
        }
        let mut out = vec![0u8; n];
        if let Some((src, _)) = self.ptr(idx, 0) {
            // SAFETY: slot `idx` is exclusively owned by the caller (its completion was reaped),
            // `n <= FIXED_SLOT_BYTES`, and `out` is a fresh non-aliasing heap allocation.
            unsafe { std::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), n) };
        }
        out
    }

    /// Frees every buffer; caller must ensure `in_use == 0` and `unregister_buffers` succeeded.
    fn free_all(self) {
        free_raw_bufs(self.bufs);
    }
}

/// The ring thread's state.
struct Ring {
    ring: IoUring,
    /// Requests in flight at most (one entry stays free for the eventfd read).
    limit: usize,
    inbox: Arc<Inbox>,
    /// Requests taken from the inbox, not yet started (FIFO).
    ready: VecDeque<Op>,
    /// Syncs waiting for their barrier or their file's sync slot.
    waiting: Vec<WaitingSync>,
    /// Whether the kernel supports `IORING_OP_FALLOCATE`.
    has_fallocate: bool,
    /// Registered fixed buffers for transfers `<= FIXED_SLOT_BYTES`; `None` if unsupported or
    /// already unregistered on clean shutdown (leaked if dropped abnormally).
    fixed: Option<FixedPool>,
    /// `None` once freed (normal exit) or leaked (abnormal exit with the read queued).
    wake_buf: Option<WakeBuf>,
    wake_armed: bool,
    closed: bool,
    /// Test hook: panic after this many completions (abnormal-exit tests).
    panic_after: Option<u64>,
    completions: u64,
    #[cfg(test)]
    stats: Arc<UringStats>,
    /// Declared last: dropped after the ring.
    table: Table,
}

fn errno_of(res: i32) -> io::Error {
    io::Error::from_raw_os_error(res.saturating_neg())
}

fn is_eintr(res: i32) -> bool {
    res.saturating_neg() == Errno::INTR.raw_os_error()
}

fn sync_name(kind: SyncKind) -> &'static str {
    match kind {
        SyncKind::Data => "fdatasync",
        SyncKind::All => "fsync",
    }
}

/// Runs an inline request; a panic drops its completer (the waiter gets an error) and, for a
/// sync, fails the file through the pool code's unwind guard.
fn inline(f: impl FnOnce()) {
    let _ = std::panic::catch_unwind(AssertUnwindSafe(f));
}

impl Ring {
    fn new(
        ring: IoUring,
        entries: u32,
        inbox: Arc<Inbox>,
        caps: KernelCaps,
        panic_after: Option<u64>,
        #[cfg(test)] stats: Arc<UringStats>,
    ) -> Self {
        let limit = usize::try_from(entries)
            .unwrap_or(usize::MAX)
            .saturating_sub(1)
            .max(1);
        let fixed = if caps.fixed_buffers {
            FixedPool::try_new(&ring)
        } else {
            None
        };
        #[cfg(test)]
        stats
            .has_fixed_buffers
            .store(fixed.is_some(), Ordering::Release);
        Self {
            ring,
            limit,
            inbox,
            ready: VecDeque::new(),
            waiting: Vec::new(),
            has_fallocate: caps.fallocate,
            fixed,
            wake_buf: Some(WakeBuf::new()),
            wake_armed: false,
            closed: false,
            panic_after,
            completions: 0,
            #[cfg(test)]
            stats,
            table: Table::default(),
        }
    }

    fn run(mut self) {
        loop {
            // Take only what can start soon, so back-pressure stays close to the pool's (M-4).
            let held = self.ready.len() + self.waiting.len();
            let room = self
                .limit
                .saturating_sub(self.table.live)
                .saturating_add(8)
                .saturating_sub(self.ready.len())
                .min(self.inbox.capacity.saturating_sub(held));
            let (closed, left) = self.inbox.take(&mut self.ready, room);
            self.closed = closed;
            self.start_waiting_syncs();
            self.start_ready();
            let idle = self.ready.is_empty() && self.waiting.is_empty() && self.table.live == 0;
            if idle && left == 0 && closed {
                break;
            }
            if idle && left > 0 {
                // More requests and nothing in flight: take them now instead of waiting for a
                // wake-up that may already have been consumed (I-1).
                continue;
            }
            if !self.wake_armed && !self.closed {
                self.arm_wake();
            }
            self.wait();
            self.reap();
        }
        self.disarm_wake();
        if let Some(buf) = self.wake_buf.take() {
            buf.free();
        }
        if let Some(fixed) = self.fixed.take()
            && fixed.in_use == 0
            && self.ring.submitter().unregister_buffers().is_ok()
        {
            fixed.free_all();
        }
    }

    /// Queues the eventfd read that wakes the thread for new requests.
    fn arm_wake(&mut self) {
        let Some(buf) = &self.wake_buf else {
            return;
        };
        let fd = self.inbox.wake.as_raw_fd();
        let entry = opcode::Read::new(types::Fd(fd), buf.ptr(), 8)
            .build()
            .user_data(WAKE);
        // SAFETY: the buffer is a raw heap allocation owned by `self` that is freed only after
        // this read's completion was reaped (or leaked); the eventfd is owned by the inbox.
        if unsafe { self.ring.submission().push(&entry) }.is_ok() {
            self.wake_armed = true;
        }
    }

    /// Completes the queued eventfd read (by signalling it) and reaps it, so the kernel no longer
    /// refers to the buffer when the thread exits.
    fn disarm_wake(&mut self) {
        while self.wake_armed {
            self.inbox.signal();
            if self.ring.submit_and_wait(1).is_err() {
                std::thread::sleep(Duration::from_millis(1));
            }
            self.reap();
        }
    }

    /// Starts every sync whose barrier has passed and whose file's sync slot is free.
    fn start_waiting_syncs(&mut self) {
        let mut i = 0;
        while i < self.waiting.len() {
            if self.table.live >= self.limit {
                return;
            }
            let claim = self
                .waiting
                .get(i)
                .filter(|w| w.file.barrier_passed(w.ticket))
                .and_then(|w| w.file.try_claim_sync());
            match claim {
                Some(claim) => {
                    let w = self.waiting.swap_remove(i);
                    self.start_sync(w, claim);
                }
                None => i += 1,
            }
        }
    }

    fn start_ready(&mut self) {
        while self.table.live < self.limit {
            let Some(op) = self.ready.pop_front() else {
                break;
            };
            self.start(op);
        }
    }

    fn start(&mut self, op: Op) {
        match op {
            Op::Read {
                file,
                offset,
                len,
                done,
            } => match file.raw_fd() {
                Some(fd) => {
                    let fixed_slot = if len <= FIXED_SLOT_BYTES {
                        self.fixed.as_mut().and_then(FixedPool::acquire)
                    } else {
                        None
                    };
                    let buf = if fixed_slot.is_some() {
                        #[cfg(test)]
                        self.stats.fixed_ops.fetch_add(1, Ordering::Relaxed);
                        Vec::new()
                    } else {
                        vec![0; len]
                    };
                    self.push(InFlight::Read {
                        file,
                        fd,
                        offset,
                        buf,
                        target_len: len,
                        fixed_slot,
                        filled: 0,
                        done,
                    });
                }
                None => inline(move || done.complete(file.exec_read(offset, len))),
            },
            Op::Write {
                file,
                offset,
                data,
                guard,
                done,
            } => match file.raw_fd() {
                Some(fd) => {
                    if let Err(e) = file.check_usable("write") {
                        drop(guard);
                        done.complete(Err(e));
                    } else if data.is_empty() {
                        drop(guard);
                        done.complete(Ok(()));
                    } else {
                        let data_len = data.len();
                        let fixed_slot = if data_len <= FIXED_SLOT_BYTES {
                            self.fixed.as_mut().and_then(FixedPool::acquire)
                        } else {
                            None
                        };
                        let (fixed_slot, data) = match (fixed_slot, &self.fixed) {
                            (Some(slot), Some(pool)) if pool.copy_from_slice(slot, &data) => {
                                #[cfg(test)]
                                self.stats.fixed_ops.fetch_add(1, Ordering::Relaxed);
                                (Some(slot), Vec::new())
                            }
                            (Some(slot), _) => {
                                if let Some(pool) = self.fixed.as_mut() {
                                    pool.release(slot);
                                }
                                (None, data)
                            }
                            (None, _) => (None, data),
                        };
                        self.push(InFlight::Write {
                            file,
                            fd,
                            offset,
                            data,
                            len: data_len,
                            fixed_slot,
                            written: 0,
                            guard,
                            done,
                        });
                    }
                }
                None => inline(move || {
                    let _guard = guard;
                    done.complete(file.exec_write(offset, &data));
                }),
            },
            Op::Sync {
                file,
                kind,
                ticket,
                done,
            } => {
                let w = WaitingSync {
                    file,
                    kind,
                    ticket,
                    done,
                };
                let claim = if w.file.barrier_passed(w.ticket) {
                    w.file.try_claim_sync()
                } else {
                    None
                };
                match claim {
                    Some(claim) => self.start_sync(w, claim),
                    None => self.waiting.push(w),
                }
            }
            Op::Truncate {
                file,
                len,
                guard,
                done,
            } => inline(move || {
                let _guard = guard;
                done.complete(file.exec_truncate(len));
            }),
            Op::Allocate {
                file,
                offset,
                len,
                guard,
                done,
            } => match file.raw_fd() {
                Some(fd) if self.has_fallocate => {
                    if let Err(e) = file.check_usable("allocate") {
                        drop(guard);
                        done.complete(Err(e));
                    } else {
                        #[cfg(test)]
                        self.stats.fallocate_ops.fetch_add(1, Ordering::Relaxed);
                        self.push(InFlight::Allocate {
                            file,
                            fd,
                            offset,
                            len,
                            guard,
                            done,
                        });
                    }
                }
                _ => inline(move || {
                    let _guard = guard;
                    done.complete(file.exec_allocate(offset, len));
                }),
            },
        }
    }

    /// Starts a sync whose barrier has passed and whose sync slot it holds: checks the failed
    /// state, then submits it (or runs it inline for a file without a descriptor).
    fn start_sync(&mut self, w: WaitingSync, claim: SyncClaim) {
        let WaitingSync {
            file, kind, done, ..
        } = w;
        match file.raw_fd() {
            Some(fd) => {
                if let Err(e) = file.check_usable("sync") {
                    drop(claim);
                    done.complete(Err(e));
                    return;
                }
                self.push(InFlight::Sync {
                    file,
                    fd,
                    kind,
                    claim,
                    done,
                });
            }
            None => inline(move || done.complete(file.exec_sync_claimed(kind, claim))),
        }
    }

    /// Records `op` in the table and pushes its entry. The submission queue has room: at most
    /// `limit` requests are in flight, and the ring has `limit + 1` entries.
    fn push(&mut self, op: InFlight) {
        let user_data = self.table.insert(op);
        let Some(entry) = self.entry(user_data) else {
            // Cannot happen (the request was just stored); fail it rather than leave it counted
            // in flight forever (M-1).
            if let Some(op) = self.table.take(user_data) {
                self.fail(op, "io_uring backend: could not build the request");
            }
            return;
        };
        // The entry points into the request just stored in `self.table` (its buffer's heap
        // allocation, or a registered slot in `self.fixed` which stays pinned until
        // `table.live == 0` and is leaked on abnormal exit) and its file, whose descriptor stays
        // open while the `IoFile` lives (only a `std::fs::File` owned by the registration supplies
        // one). The table keeps both, unmoved and unfreed, until `reap` takes the request out
        // after its completion; if the thread ends with the request still in flight, `Table::drop`
        // leaks both (R-1.7b-5).
        // SAFETY: as above, everything the entry refers to outlives its completion.
        let pushed = unsafe { self.ring.submission().push(&entry) };
        if pushed.is_err() {
            // Cannot happen (see above); fail the request rather than lose it.
            if let Some(op) = self.table.take(user_data) {
                self.fail(op, "the io_uring submission queue is full");
            }
        }
    }

    /// The entry for the request at `user_data`, built from its current progress.
    fn entry(&mut self, user_data: u64) -> Option<io_uring::squeue::Entry> {
        let entry = match self.table.get_mut(user_data)? {
            InFlight::Read {
                fd,
                offset,
                buf,
                target_len,
                fixed_slot,
                filled,
                ..
            } => {
                let at = offset.checked_add(u64::try_from(*filled).ok()?)?;
                if let Some(slot) = *fixed_slot {
                    let rem = target_len.checked_sub(*filled)?;
                    let (ptr, avail) = self.fixed.as_ref()?.ptr(slot, *filled)?;
                    let len = u32::try_from(rem.min(avail)).unwrap_or(u32::MAX);
                    opcode::ReadFixed::new(types::Fd(*fd), ptr, len, slot)
                        .offset(at)
                        .build()
                } else {
                    let rest = buf.get_mut(*filled..)?;
                    let len = u32::try_from(rest.len()).unwrap_or(u32::MAX);
                    opcode::Read::new(types::Fd(*fd), rest.as_mut_ptr(), len)
                        .offset(at)
                        .build()
                }
            }
            InFlight::Write {
                fd,
                offset,
                data,
                len: total_len,
                fixed_slot,
                written,
                ..
            } => {
                let at = offset.checked_add(u64::try_from(*written).ok()?)?;
                if let Some(slot) = *fixed_slot {
                    let rem = total_len.checked_sub(*written)?;
                    let (ptr, avail) = self.fixed.as_ref()?.ptr(slot, *written)?;
                    let len = u32::try_from(rem.min(avail)).unwrap_or(u32::MAX);
                    opcode::WriteFixed::new(types::Fd(*fd), ptr.cast_const(), len, slot)
                        .offset(at)
                        .build()
                } else {
                    let rest = data.get(*written..)?;
                    let len = u32::try_from(rest.len()).unwrap_or(u32::MAX);
                    opcode::Write::new(types::Fd(*fd), rest.as_ptr(), len)
                        .offset(at)
                        .build()
                }
            }
            InFlight::Sync { fd, kind, .. } => {
                let sync = opcode::Fsync::new(types::Fd(*fd));
                match kind {
                    SyncKind::Data => sync.flags(types::FsyncFlags::DATASYNC).build(),
                    SyncKind::All => sync.build(),
                }
            }
            InFlight::Allocate {
                fd, offset, len, ..
            } => {
                // Match `std::fs::File` HostFile::allocate in backend.rs: KEEP_SIZE preserves size.
                let mode = i32::try_from(rustix::fs::FallocateFlags::KEEP_SIZE.bits()).unwrap_or(1);
                opcode::Fallocate::new(types::Fd(*fd), *len)
                    .offset(*offset)
                    .mode(mode)
                    .build()
            }
        };
        Some(entry.user_data(user_data))
    }

    /// Submits queued entries and waits for at least one completion; with syncs waiting on a
    /// barrier or a slot another thread may free, wakes up after at most a millisecond.
    fn wait(&mut self) {
        let result = if self.waiting.is_empty() {
            self.ring.submit_and_wait(1)
        } else {
            let ts = types::Timespec::new().nsec(1_000_000);
            let args = types::SubmitArgs::new().timespec(&ts);
            self.ring.submitter().submit_with_args(1, &args)
        };
        if let Err(e) = result {
            let code = e.raw_os_error().unwrap_or(0);
            let expected = [Errno::TIME, Errno::INTR, Errno::AGAIN, Errno::BUSY]
                .iter()
                .any(|x| x.raw_os_error() == code);
            if !expected {
                // Nothing better to do than retry; avoid a busy loop.
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// Handles every available completion.
    fn reap(&mut self) {
        let completions: Vec<(u64, i32)> = self
            .ring
            .completion()
            .map(|c| (c.user_data(), c.result()))
            .collect();
        for (user_data, res) in completions {
            if user_data == WAKE {
                self.wake_armed = false;
                if res < 0 && !is_eintr(res) {
                    // The probe checked IORING_OP_READ, so this is unexpected: back off instead
                    // of re-arming in a tight loop (I-5).
                    std::thread::sleep(Duration::from_millis(1));
                }
                continue;
            }
            self.count_completion();
            self.complete(user_data, res);
        }
    }

    #[cfg(test)]
    #[allow(clippy::panic, reason = "test hook: drives the abnormal-exit path")]
    fn count_completion(&mut self) {
        self.completions += 1;
        if self.panic_after.is_some_and(|n| self.completions > n) {
            panic!("io_uring test hook: ring thread panics");
        }
    }

    #[cfg(not(test))]
    fn count_completion(&mut self) {
        let _ = (self.panic_after, &mut self.completions);
    }

    fn complete(&mut self, user_data: u64, res: i32) {
        let Some(op) = self.table.take(user_data) else {
            return;
        };
        match op {
            InFlight::Read {
                file,
                fd,
                offset,
                mut buf,
                target_len,
                fixed_slot,
                filled,
                done,
            } => {
                if res < 0 && !is_eintr(res) {
                    if let (Some(slot), Some(pool)) = (fixed_slot, self.fixed.as_mut()) {
                        pool.release(slot);
                    }
                    // EAGAIN included: descriptors are blocking (I-4), so it is a real error.
                    done.complete(Err(io_error("read", errno_of(res), Stage::Other)));
                    return;
                }
                let filled = filled
                    .saturating_add(usize::try_from(res).unwrap_or(0))
                    .min(target_len);
                if res == 0 || filled >= target_len {
                    let out = if let Some(slot) = fixed_slot {
                        let data = self
                            .fixed
                            .as_ref()
                            .map(|pool| pool.copy_to_vec(slot, filled.min(target_len)))
                            .unwrap_or_default();
                        if let Some(pool) = self.fixed.as_mut() {
                            pool.release(slot);
                        }
                        data
                    } else {
                        buf.truncate(filled);
                        buf
                    };
                    done.complete(Ok(out));
                    return;
                }
                self.push(InFlight::Read {
                    file,
                    fd,
                    offset,
                    buf,
                    target_len,
                    fixed_slot,
                    filled,
                    done,
                });
            }
            InFlight::Write {
                file,
                fd,
                offset,
                data,
                len,
                fixed_slot,
                written,
                guard,
                done,
            } => {
                if res < 0 && !is_eintr(res) {
                    if let (Some(slot), Some(pool)) = (fixed_slot, self.fixed.as_mut()) {
                        pool.release(slot);
                    }
                    drop(guard);
                    done.complete(Err(io_error("write", errno_of(res), Stage::Other)));
                    return;
                }
                if res == 0 {
                    if let (Some(slot), Some(pool)) = (fixed_slot, self.fixed.as_mut()) {
                        pool.release(slot);
                    }
                    drop(guard);
                    done.complete(Err(io_error(
                        "write",
                        io::Error::from(io::ErrorKind::WriteZero),
                        Stage::Other,
                    )));
                    return;
                }
                let written = written.saturating_add(usize::try_from(res).unwrap_or(0));
                if written >= len {
                    if let (Some(slot), Some(pool)) = (fixed_slot, self.fixed.as_mut()) {
                        pool.release(slot);
                    }
                    drop(guard);
                    done.complete(Ok(()));
                    return;
                }
                self.push(InFlight::Write {
                    file,
                    fd,
                    offset,
                    data,
                    len,
                    fixed_slot,
                    written,
                    guard,
                    done,
                });
            }
            InFlight::Sync {
                file,
                kind,
                claim,
                done,
                ..
            } => {
                if res < 0 {
                    // INV-2: every sync error is final (never retried, I-2); the file is failed
                    // before the slot is released and before the error reaches its waiter.
                    file.mark_failed();
                    drop(claim);
                    done.complete(Err(sync_io_error(sync_name(kind), errno_of(res))));
                } else {
                    drop(claim);
                    done.complete(Ok(()));
                }
            }
            InFlight::Allocate {
                file,
                fd,
                offset,
                len,
                guard,
                done,
            } => {
                if is_eintr(res) {
                    self.push(InFlight::Allocate {
                        file,
                        fd,
                        offset,
                        len,
                        guard,
                        done,
                    });
                } else if res < 0 && res.saturating_neg() == Errno::OPNOTSUPP.raw_os_error() {
                    inline(move || {
                        let _guard = guard;
                        done.complete(file.exec_allocate(offset, len));
                    });
                } else if res < 0 {
                    drop(guard);
                    done.complete(Err(io_error("allocate", errno_of(res), Stage::Other)));
                } else {
                    drop(guard);
                    done.complete(Ok(()));
                }
            }
        }
    }

    /// Fails a request that could not be submitted.
    fn fail(&mut self, op: InFlight, why: &'static str) {
        let err = Error::new(ErrorKind::Io, why);
        match op {
            InFlight::Read {
                fixed_slot, done, ..
            } => {
                if let (Some(slot), Some(pool)) = (fixed_slot, self.fixed.as_mut()) {
                    pool.release(slot);
                }
                done.complete(Err(err));
            }
            InFlight::Write {
                fixed_slot,
                guard,
                done,
                ..
            } => {
                if let (Some(slot), Some(pool)) = (fixed_slot, self.fixed.as_mut()) {
                    pool.release(slot);
                }
                drop(guard);
                done.complete(Err(err));
            }
            InFlight::Sync {
                file, claim, done, ..
            } => {
                file.mark_failed();
                drop(claim);
                done.complete(Err(err));
            }
            InFlight::Allocate { guard, done, .. } => {
                drop(guard);
                done.complete(Err(err));
            }
        }
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // Closed first, so no submit is accepted once any waiter below has been answered (G2 N-1).
        self.inbox.close();
        // Only reached with work left when the thread unwinds (`run` returns with everything
        // reaped and the buffer freed). Requests not started are failed (a sync also fails its
        // file); the eventfd buffer is leaked if its read may still be queued; `table` leaks
        // what is in flight.
        if self.wake_armed {
            // `WakeBuf` has no `Drop`: discarding it without `free` leaks the allocation.
            self.wake_buf = None;
        } else if let Some(buf) = self.wake_buf.take() {
            buf.free();
        }
        for op in self.ready.drain(..) {
            fail_op(op);
        }
        for w in self.waiting.drain(..) {
            w.file.mark_failed();
            w.done.complete(Err(stopped()));
        }
    }
}
