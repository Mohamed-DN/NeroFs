// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The blocking-pool [`IoBackend`], the default on every deployment target
//! (`ARCHITECTURE.md` §4.6, `DEPLOYMENT_ARCHITECTURE.md` §15).
//!
//! Requests run on dedicated named threads (`nerofs-io-N`), not on an async runtime (BACKLOG
//! I-34). The queue is bounded: [`IoBackend`] calls block while it is full, so a slow disk slows
//! writers down instead of losing or rejecting requests (WP-1.4 ruling 3). Dropping the pool
//! closes the queue, runs every request already queued, and joins the threads.

use std::collections::VecDeque;
use std::fmt;
use std::num::NonZeroUsize;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use nerofs_core::{Error, ErrorKind, Result};

use crate::backend::{
    IoBackend, IoContext, IoFile, Pending, SyncKind, check_allocate, check_read, check_write,
    pending,
};

const fn non_zero(n: usize) -> NonZeroUsize {
    match NonZeroUsize::new(n) {
        Some(v) => v,
        None => NonZeroUsize::MIN,
    }
}

/// Sizing of a [`BlockingPool`]. The defaults are starting points *(tune)* for the step 1.7
/// benchmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockingPoolConfig {
    /// Worker threads.
    pub threads: NonZeroUsize,
    /// Requests that may wait in the queue before submitters block.
    pub queue_depth: NonZeroUsize,
}

impl BlockingPoolConfig {
    /// Default worker threads.
    pub const DEFAULT_THREADS: NonZeroUsize = non_zero(4);
    /// Default queue depth.
    pub const DEFAULT_QUEUE_DEPTH: NonZeroUsize = non_zero(256);
}

impl Default for BlockingPoolConfig {
    fn default() -> Self {
        Self {
            threads: Self::DEFAULT_THREADS,
            queue_depth: Self::DEFAULT_QUEUE_DEPTH,
        }
    }
}

type Job = Box<dyn FnOnce() + Send + 'static>;

struct QueueState {
    jobs: VecDeque<Job>,
    closed: bool,
}

/// A bounded FIFO of jobs shared by the submitters and the workers.
struct Queue {
    state: Mutex<QueueState>,
    not_empty: Condvar,
    not_full: Condvar,
    capacity: usize,
}

impl Queue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                jobs: VecDeque::with_capacity(capacity),
                closed: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            capacity,
        }
    }

    fn lock(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends the job built by `make`, blocking while the queue is full. `make` runs under the
    /// queue lock, after the wait for space and only if the queue is open, so whatever it
    /// registers (a mutation, a sync ticket) is ordered exactly like the queue: FIFO dequeue then
    /// guarantees that every earlier-registered mutation is already running or done when a later
    /// sync starts (R-1.4-18, no pool deadlock). A submitter blocked on a full queue holds no
    /// registration. `make` must not block. Returns `false` (without calling `make`) when the
    /// queue is closed.
    fn push(&self, make: impl FnOnce() -> Job) -> bool {
        let mut state = self.lock();
        while state.jobs.len() >= self.capacity && !state.closed {
            state = self
                .not_full
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if state.closed {
            return false;
        }
        let job = make();
        state.jobs.push_back(job);
        drop(state);
        self.not_empty.notify_one();
        true
    }

    /// Takes the oldest job, blocking while the queue is empty; `None` once it is closed and
    /// drained.
    fn pop(&self) -> Option<Job> {
        let mut state = self.lock();
        loop {
            if let Some(job) = state.jobs.pop_front() {
                drop(state);
                self.not_full.notify_one();
                return Some(job);
            }
            if state.closed {
                return None;
            }
            state = self
                .not_empty
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn close(&self) {
        self.lock().closed = true;
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }

    fn len(&self) -> usize {
        self.lock().jobs.len()
    }
}

fn worker(queue: &Queue) {
    while let Some(job) = queue.pop() {
        // A job that unwinds drops its completer, so its waiter gets an error instead of a
        // result (and a sync marks its file failed, see `backend.rs`); the worker keeps serving.
        let _ = std::panic::catch_unwind(AssertUnwindSafe(job));
    }
}

/// The portable blocking-pool backend.
pub struct BlockingPool {
    queue: Arc<Queue>,
    workers: Vec<JoinHandle<()>>,
}

impl fmt::Debug for BlockingPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockingPool")
            .field("threads", &self.workers.len())
            .field("capacity", &self.queue.capacity)
            .field("queued", &self.queued())
            .finish()
    }
}

impl BlockingPool {
    /// Starts the worker threads.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] when a thread cannot be started (threads already started are stopped).
    pub fn new(config: BlockingPoolConfig) -> Result<Self> {
        let queue = Arc::new(Queue::new(config.queue_depth.get()));
        let mut workers = Vec::with_capacity(config.threads.get());
        for i in 0..config.threads.get() {
            let q = Arc::clone(&queue);
            let spawned = std::thread::Builder::new()
                .name(format!("nerofs-io-{i}"))
                .spawn(move || worker(&q));
            match spawned {
                Ok(handle) => workers.push(handle),
                Err(e) => {
                    queue.close();
                    for handle in workers {
                        let _ = handle.join();
                    }
                    return Err(
                        Error::new(ErrorKind::Io, "cannot start an I/O worker thread")
                            .with_source(e),
                    );
                }
            }
        }
        Ok(Self { queue, workers })
    }

    /// Number of worker threads.
    #[must_use]
    pub fn threads(&self) -> usize {
        self.workers.len()
    }

    /// Requests waiting in the queue (not yet taken by a worker).
    #[must_use]
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Queues the operation returned by `build`. `build` runs under the queue lock in queue
    /// order (see `Queue::push`); it registers the request with its file and must not block.
    fn submit<T, F, B>(&self, build: B) -> Result<Pending<T>>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
        B: FnOnce() -> F,
    {
        let (completer, pending) = pending();
        let queued = self.queue.push(move || -> Job {
            let op = build();
            Box::new(move || completer.complete(op()))
        });
        if queued {
            Ok(pending)
        } else {
            Err(Error::new(ErrorKind::Io, "the I/O pool is shut down"))
        }
    }
}

impl Drop for BlockingPool {
    fn drop(&mut self) {
        self.queue.close();
        let me = std::thread::current().id();
        for handle in self.workers.drain(..) {
            // A worker never joins itself (the pool dropped from inside a job).
            if handle.thread().id() != me {
                let _ = handle.join();
            }
        }
    }
}

impl IoBackend for BlockingPool {
    fn read_at(
        &self,
        _ctx: IoContext,
        file: &IoFile,
        offset: u64,
        len: usize,
    ) -> Result<Pending<Vec<u8>>> {
        check_read(offset, len)?;
        let file = file.clone();
        self.submit(move || move || file.exec_read(offset, len))
    }

    fn write_at(
        &self,
        _ctx: IoContext,
        file: &IoFile,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Pending<()>> {
        check_write(offset, data.len())?;
        let file = file.clone();
        self.submit(move || {
            let guard = file.begin_mutation();
            move || {
                let _guard = guard;
                file.exec_write(offset, &data)
            }
        })
    }

    fn sync(&self, _ctx: IoContext, file: &IoFile, kind: SyncKind) -> Result<Pending<()>> {
        let file = file.clone();
        self.submit(move || {
            let ticket = file.sync_ticket();
            move || file.exec_sync(kind, ticket)
        })
    }

    fn truncate(&self, _ctx: IoContext, file: &IoFile, len: u64) -> Result<Pending<()>> {
        let file = file.clone();
        self.submit(move || {
            let guard = file.begin_mutation();
            move || {
                let _guard = guard;
                file.exec_truncate(len)
            }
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
        let file = file.clone();
        self.submit(move || {
            let guard = file.begin_mutation();
            move || {
                let _guard = guard;
                file.exec_allocate(offset, len)
            }
        })
    }
}
