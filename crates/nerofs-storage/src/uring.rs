// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The io_uring [`IoBackend`] (Linux, feature `io-uring`, opt-in per ADR-0003; WP-1.7b).
//!
//! One ring, driven by one named thread (`nerofs-uring-0`). Submitters push requests to a bounded
//! inbox, registering mutation guards and sync tickets under the inbox lock exactly as the
//! blocking pool does (R-1.4-18); a full inbox blocks the submitter. An `eventfd`, with a read
//! always queued on the ring, wakes the thread for new requests.
//!
//! Reads, writes and syncs of files with a descriptor go through the ring (short transfers are
//! resubmitted for the remainder); truncate, allocate and every request on a host file without a
//! descriptor run inline on the ring thread with the pool's code (R-1.7b-3). A sync waits, without
//! blocking the thread, until every mutation registered before it has finished and no other sync
//! of its file is in flight (R-1.7b-4).
//!
//! This is the only module with `unsafe` code (`SECURITY_ARCHITECTURE.md` §9): pushing an entry
//! hands the kernel raw pointers. The invariant that makes it sound (R-1.7b-5): every buffer,
//! descriptor and file handle an entry refers to is owned by the in-flight table from before the
//! push until its completion has been reaped, and is neither freed nor moved in between (the
//! table holds heap buffers whose addresses do not change when the table grows). If the table is
//! dropped while entries are still in flight, it leaks their buffers rather than free memory the
//! kernel may still write.

#![allow(
    unsafe_code,
    reason = "io_uring submission; see the module docs and R-1.7b-5"
)]

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::io;
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use io_uring::{IoUring, opcode, types};
use nerofs_core::{Error, ErrorKind, Result};

use crate::backend::{
    Completer, IoBackend, IoContext, IoFile, MutationGuard, Pending, SyncKind, SyncTicket,
    check_allocate, check_read, check_write, pending,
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
    /// Submission-queue entries of the ring (the kernel rounds up to a power of two); at most
    /// this many requests minus one are in flight at once.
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

    /// Moves up to `room` requests to `into`; returns whether the inbox is closed.
    fn take(&self, into: &mut VecDeque<Op>, room: usize) -> bool {
        let mut state = self.lock();
        let n = room.min(state.ops.len());
        into.extend(state.ops.drain(..n));
        let closed = state.closed;
        drop(state);
        if n > 0 {
            self.not_full.notify_all();
        }
        closed
    }

    fn close(&self) {
        self.lock().closed = true;
        self.not_full.notify_all();
        self.signal();
    }

    fn len(&self) -> usize {
        self.lock().ops.len()
    }

    /// After the ring thread ended: closes the inbox and fails every request still in it (a sync
    /// that never ran also fails its file: its waiter is told it failed, INV-2).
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

/// Fails a request that was never started.
fn fail_op(op: Op) {
    let err = || Error::new(ErrorKind::Io, "the io_uring backend stopped");
    match op {
        Op::Read { done, .. } => done.complete(Err(err())),
        Op::Write { done, .. } | Op::Truncate { done, .. } | Op::Allocate { done, .. } => {
            done.complete(Err(err()))
        }
        Op::Sync { file, done, .. } => {
            file.mark_failed();
            done.complete(Err(err()));
        }
    }
}

/// A request the kernel is working on. Owns everything its entry points to (R-1.7b-5).
enum InFlight {
    Read {
        file: IoFile,
        fd: RawFd,
        offset: u64,
        buf: Vec<u8>,
        filled: usize,
        done: Completer<Vec<u8>>,
    },
    Write {
        file: IoFile,
        fd: RawFd,
        offset: u64,
        data: Vec<u8>,
        written: usize,
        guard: MutationGuard,
        done: Completer<()>,
    },
    Sync {
        file: IoFile,
        kind: SyncKind,
        done: Completer<()>,
    },
}

impl InFlight {
    fn file(&self) -> &IoFile {
        match self {
            Self::Read { file, .. } | Self::Write { file, .. } | Self::Sync { file, .. } => file,
        }
    }
}

/// `user_data` of the eventfd read; in-flight requests use their slot index plus one.
const WAKE: u64 = 0;

/// The in-flight requests, by slot. Dropping it with entries left leaks their buffers.
#[derive(Default)]
struct Table {
    slots: Vec<Option<InFlight>>,
    free: Vec<usize>,
    live: usize,
}

impl Table {
    fn insert(&mut self, op: InFlight) -> u64 {
        let slot = if let Some(slot) = self.free.pop() {
            if let Some(s) = self.slots.get_mut(slot) {
                *s = Some(op);
            }
            slot
        } else {
            self.slots.push(Some(op));
            self.slots.len() - 1
        };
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
            // The kernel may still use the memory of an entry whose completion was not reaped:
            // leak it. Its outcome is unknown, so its file is failed (INV-2); the completer is
            // dropped, so the waiter gets an error.
            op.file().mark_failed();
            match op {
                InFlight::Read { buf, .. } => std::mem::forget(buf),
                InFlight::Write { data, .. } => std::mem::forget(data),
                InFlight::Sync { .. } => {}
            }
        }
    }
}

/// The opt-in io_uring backend (ADR-0003, WP-1.7b).
pub struct UringBackend {
    inbox: Arc<Inbox>,
    thread: Option<JoinHandle<()>>,
    entries: u32,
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

fn unsupported(what: &str, e: io::Error) -> Error {
    let kind = match e.raw_os_error() {
        Some(code)
            if code == rustix::io::Errno::NOSYS.raw_os_error()
                || code == rustix::io::Errno::PERM.raw_os_error()
                || code == rustix::io::Errno::ACCESS.raw_os_error()
                || code == rustix::io::Errno::OPNOTSUPP.raw_os_error() =>
        {
            ErrorKind::Unsupported
        }
        _ => ErrorKind::Io,
    };
    Error::new(kind, format!("io_uring backend: {what}")).with_source(e)
}

impl UringBackend {
    /// Creates the ring and starts its thread.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unsupported`] when the kernel refuses io_uring (disabled, not built, or
    /// forbidden by a sandbox): the caller chooses the blocking pool instead (R-1.7b-7);
    /// [`ErrorKind::Io`] for other setup failures.
    pub fn new(config: UringConfig) -> Result<Self> {
        let ring = IoUring::new(config.entries.get()).map_err(|e| unsupported("setup", e))?;
        let entries = ring.params().sq_entries();
        let wake = rustix::event::eventfd(
            0,
            // Blocking on purpose: io_uring answers a read of a non-blocking descriptor with
            // EAGAIN at once instead of waiting for it.
            rustix::event::EventfdFlags::CLOEXEC,
        )
        .map_err(|e| unsupported("eventfd", e.into()))?;
        let inbox = Arc::new(Inbox {
            state: Mutex::new(InboxState {
                ops: VecDeque::with_capacity(config.queue_depth.get()),
                closed: false,
            }),
            not_full: Condvar::new(),
            capacity: config.queue_depth.get(),
            wake,
        });
        let thread_inbox = Arc::clone(&inbox);
        let thread = std::thread::Builder::new()
            .name("nerofs-uring-0".to_owned())
            .spawn(move || {
                let inbox = Arc::clone(&thread_inbox);
                // The thread never unwinds by design; if it does, the ring state is dropped (leaking
                // what the kernel may still use) and no request is left waiting forever.
                let _ = std::panic::catch_unwind(AssertUnwindSafe(move || {
                    Ring::new(ring, entries, thread_inbox).run();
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
        })
    }

    /// Requests waiting in the inbox (not yet taken by the ring thread).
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

/// A sync that waits for earlier mutations of its file or for another sync of it.
struct WaitingSync {
    file: IoFile,
    kind: SyncKind,
    ticket: SyncTicket,
    done: Completer<()>,
}

/// The ring thread's state.
struct Ring {
    ring: IoUring,
    /// Requests in flight at most (one entry stays free for the eventfd read).
    limit: usize,
    inbox: Arc<Inbox>,
    /// Requests taken from the inbox, not yet started (FIFO).
    ready: VecDeque<Op>,
    /// Syncs waiting for their barrier or for another sync of the same file.
    waiting: Vec<WaitingSync>,
    /// Files with a sync in flight.
    syncing: HashSet<usize>,
    /// The eventfd read's buffer; boxed so its address stays put while the read is queued.
    wake_buf: Box<[u8; 8]>,
    wake_armed: bool,
    closed: bool,
    /// Declared last: dropped after the ring, so a leak decision happens with the ring closed.
    table: Table,
}

fn errno_of(res: i32) -> io::Error {
    io::Error::from_raw_os_error(res.saturating_neg())
}

fn is_retry(res: i32) -> bool {
    let e = res.saturating_neg();
    e == rustix::io::Errno::INTR.raw_os_error() || e == rustix::io::Errno::AGAIN.raw_os_error()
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
    fn new(ring: IoUring, entries: u32, inbox: Arc<Inbox>) -> Self {
        let limit = usize::try_from(entries)
            .unwrap_or(usize::MAX)
            .saturating_sub(1)
            .max(1);
        Self {
            ring,
            limit,
            inbox,
            ready: VecDeque::new(),
            waiting: Vec::new(),
            syncing: HashSet::new(),
            wake_buf: Box::new([0; 8]),
            wake_armed: false,
            closed: false,
            table: Table::default(),
        }
    }

    fn run(mut self) {
        loop {
            let room = self.inbox.capacity.saturating_sub(self.ready.len());
            self.closed = self.inbox.take(&mut self.ready, room);
            self.start_waiting_syncs();
            self.start_ready();
            if self.closed
                && self.ready.is_empty()
                && self.waiting.is_empty()
                && self.table.live == 0
            {
                break;
            }
            if !self.wake_armed && !self.closed {
                self.arm_wake();
            }
            self.wait();
            self.reap();
        }
        self.disarm_wake();
    }

    /// Queues the eventfd read that wakes the thread for new requests.
    fn arm_wake(&mut self) {
        let fd = self.inbox.wake.as_raw_fd();
        let entry = opcode::Read::new(types::Fd(fd), self.wake_buf.as_mut_ptr(), 8)
            .build()
            .user_data(WAKE);
        // SAFETY: `wake_buf` is a heap allocation owned by `self` that is neither freed nor moved
        // until the read's completion has been reaped (`disarm_wake` runs before `self` drops);
        // the eventfd is owned by the inbox, which `self` keeps alive.
        if unsafe { self.ring.submission().push(&entry) }.is_ok() {
            self.wake_armed = true;
        }
    }

    /// Completes the queued eventfd read (by signalling it) and reaps it, so the kernel no longer
    /// refers to `wake_buf` when the thread exits.
    fn disarm_wake(&mut self) {
        while self.wake_armed {
            self.inbox.signal();
            if self.ring.submit_and_wait(1).is_err() {
                std::thread::sleep(Duration::from_millis(1));
            }
            self.reap();
        }
    }

    /// Starts every sync whose barrier has passed and whose file has no sync in flight.
    fn start_waiting_syncs(&mut self) {
        let mut i = 0;
        while i < self.waiting.len() {
            let ready = self.waiting.get(i).is_some_and(|w| {
                !self.syncing.contains(&w.file.id()) && w.file.barrier_passed(w.ticket)
            });
            if ready && self.table.live < self.limit {
                let w = self.waiting.swap_remove(i);
                self.start_sync(w);
            } else {
                i += 1;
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
                    let op = InFlight::Read {
                        file,
                        fd,
                        offset,
                        buf: vec![0; len],
                        filled: 0,
                        done,
                    };
                    self.push(op);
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
                        let op = InFlight::Write {
                            file,
                            fd,
                            offset,
                            data,
                            written: 0,
                            guard,
                            done,
                        };
                        self.push(op);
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
                if !self.syncing.contains(&w.file.id()) && w.file.barrier_passed(w.ticket) {
                    self.start_sync(w);
                } else {
                    self.waiting.push(w);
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
            } => inline(move || {
                let _guard = guard;
                done.complete(file.exec_allocate(offset, len));
            }),
        }
    }

    /// Starts a sync whose barrier has passed: checks the failed state, then submits it (or runs
    /// it inline for a file without a descriptor; its barrier has passed, so that never blocks).
    fn start_sync(&mut self, w: WaitingSync) {
        let WaitingSync {
            file,
            kind,
            ticket,
            done,
        } = w;
        match file.raw_fd() {
            Some(_) => {
                if let Err(e) = file.check_usable("sync") {
                    done.complete(Err(e));
                    return;
                }
                self.syncing.insert(file.id());
                self.push(InFlight::Sync { file, kind, done });
            }
            None => inline(move || done.complete(file.exec_sync(kind, ticket))),
        }
    }

    /// Records `op` in the table and pushes its entry. The submission queue has room: at most
    /// `limit` requests are in flight, and the ring has `limit + 1` entries.
    fn push(&mut self, op: InFlight) {
        let user_data = self.table.insert(op);
        let Some(entry) = self.entry(user_data) else {
            return;
        };
        // The entry points into the request just stored in `self.table` (its buffer's heap
        // allocation and its file, whose descriptor stays open while the `IoFile` lives). The
        // table keeps both, unmoved and unfreed, until `reap` takes the request out after its
        // completion; if the thread ends with the request still in flight, `Table::drop` leaks
        // the buffer (R-1.7b-5).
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
                filled,
                ..
            } => {
                let at = offset.checked_add(u64::try_from(*filled).ok()?)?;
                let rest = buf.get_mut(*filled..)?;
                let len = u32::try_from(rest.len()).unwrap_or(u32::MAX);
                opcode::Read::new(types::Fd(*fd), rest.as_mut_ptr(), len)
                    .offset(at)
                    .build()
            }
            InFlight::Write {
                fd,
                offset,
                data,
                written,
                ..
            } => {
                let rest = data.get(*written..)?;
                let len = u32::try_from(rest.len()).unwrap_or(u32::MAX);
                let at = offset.checked_add(u64::try_from(*written).ok()?)?;
                opcode::Write::new(types::Fd(*fd), rest.as_ptr(), len)
                    .offset(at)
                    .build()
            }
            InFlight::Sync { file, kind, .. } => {
                let fd = file.raw_fd()?;
                let sync = opcode::Fsync::new(types::Fd(fd));
                match kind {
                    SyncKind::Data => sync.flags(types::FsyncFlags::DATASYNC).build(),
                    SyncKind::All => sync.build(),
                }
            }
        };
        Some(entry.user_data(user_data))
    }

    /// Submits queued entries and waits for at least one completion; with syncs waiting on a
    /// barrier another thread may move, wakes up after at most a millisecond (R-1.7b-4).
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
            let expected = code == rustix::io::Errno::TIME.raw_os_error()
                || code == rustix::io::Errno::INTR.raw_os_error()
                || code == rustix::io::Errno::AGAIN.raw_os_error()
                || code == rustix::io::Errno::BUSY.raw_os_error();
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
                continue;
            }
            self.complete(user_data, res);
        }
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
                filled,
                done,
            } => {
                if res < 0 && !is_retry(res) {
                    done.complete(Err(io_error("read", errno_of(res), Stage::Other)));
                    return;
                }
                let filled = filled.saturating_add(usize::try_from(res).unwrap_or(0));
                if (res == 0 && !is_retry(res)) || filled >= buf.len() {
                    buf.truncate(filled);
                    done.complete(Ok(buf));
                    return;
                }
                self.push(InFlight::Read {
                    file,
                    fd,
                    offset,
                    buf,
                    filled,
                    done,
                });
            }
            InFlight::Write {
                file,
                fd,
                offset,
                data,
                written,
                guard,
                done,
            } => {
                if res < 0 && !is_retry(res) {
                    drop(guard);
                    done.complete(Err(io_error("write", errno_of(res), Stage::Other)));
                    return;
                }
                if res == 0 {
                    drop(guard);
                    done.complete(Err(io_error(
                        "write",
                        io::Error::from(io::ErrorKind::WriteZero),
                        Stage::Other,
                    )));
                    return;
                }
                let written = written.saturating_add(usize::try_from(res).unwrap_or(0));
                if written >= data.len() {
                    drop(guard);
                    done.complete(Ok(()));
                    return;
                }
                self.push(InFlight::Write {
                    file,
                    fd,
                    offset,
                    data,
                    written,
                    guard,
                    done,
                });
            }
            InFlight::Sync { file, kind, done } => {
                if is_retry(res) {
                    self.push(InFlight::Sync { file, kind, done });
                    return;
                }
                self.syncing.remove(&file.id());
                if res < 0 {
                    // INV-2: the file is failed before the error reaches its waiter.
                    file.mark_failed();
                    done.complete(Err(sync_io_error(sync_name(kind), errno_of(res))));
                } else {
                    done.complete(Ok(()));
                }
            }
        }
    }

    /// Fails a request that could not be submitted.
    fn fail(&mut self, op: InFlight, why: &'static str) {
        let err = Error::new(ErrorKind::Io, why);
        match op {
            InFlight::Read { done, .. } => done.complete(Err(err)),
            InFlight::Write { done, .. } => done.complete(Err(err)),
            InFlight::Sync { file, done, .. } => {
                self.syncing.remove(&file.id());
                file.mark_failed();
                done.complete(Err(err));
            }
        }
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // Only reached with work left when the thread unwinds (`run` returns with everything
        // reaped). Requests not started are failed (a sync also fails its file); the eventfd
        // buffer is leaked if its read may still be queued; `table` leaks what is in flight.
        if self.wake_armed {
            std::mem::forget(std::mem::replace(&mut self.wake_buf, Box::new([0; 8])));
        }
        for op in self.ready.drain(..) {
            fail_op(op);
        }
        for w in self.waiting.drain(..) {
            w.file.mark_failed();
            w.done.complete(Err(Error::new(
                ErrorKind::Io,
                "the io_uring backend stopped",
            )));
        }
    }
}
