// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Test doubles (feature `test-util`; never in a production build, `scripts/check-crate-graph.sh`).
//!
//! [`FaultyFile`] wraps a real [`HostFile`] and lets a test make chosen host sync calls fail with
//! a chosen `errno`, or hold them until released, so fsync-error propagation (INV-2, WP-1.4
//! ruling 4) and queue back-pressure can be tested through the real backend.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};

use crate::backend::HostFile;

/// Controls a [`FaultyFile`] after it was moved into an `IoFile`.
#[derive(Debug, Default)]
pub struct FaultControl {
    /// 1-based host sync call number -> raw OS error to return instead of syncing.
    failures: Mutex<BTreeMap<u64, i32>>,
    sync_calls: AtomicU64,
    data_syncs: AtomicU64,
    full_syncs: AtomicU64,
    write_delay_ms: AtomicU64,
    writes_finished: AtomicU64,
    gate: Mutex<Option<mpsc::Receiver<()>>>,
}

/// Releases held syncs when dropped (see [`FaultControl::hold_syncs`]).
#[derive(Debug)]
pub struct SyncGate {
    _tx: mpsc::Sender<()>,
}

impl FaultControl {
    /// Makes the next host sync call fail with `errno`.
    pub fn fail_next_sync(&self, errno: i32) {
        let next = self.sync_calls().saturating_add(1);
        self.fail_sync_call(next, errno);
    }

    /// Makes host sync call number `call` (1-based, counted over the file's lifetime) fail with
    /// `errno`.
    pub fn fail_sync_call(&self, call: u64, errno: i32) {
        self.failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(call, errno);
    }

    /// Host sync calls that reached this double (failed ones included).
    #[must_use]
    pub fn sync_calls(&self) -> u64 {
        self.sync_calls.load(Ordering::SeqCst)
    }

    /// Calls of [`HostFile::sync_data`] and of [`HostFile::sync_all`].
    #[must_use]
    pub fn sync_kinds(&self) -> (u64, u64) {
        (
            self.data_syncs.load(Ordering::SeqCst),
            self.full_syncs.load(Ordering::SeqCst),
        )
    }

    /// Makes every host write sleep `ms` milliseconds before it writes.
    pub fn delay_writes(&self, ms: u64) {
        self.write_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// Host writes that completed (after any delay).
    #[must_use]
    pub fn writes_finished(&self) -> u64 {
        self.writes_finished.load(Ordering::SeqCst)
    }

    /// Holds every host sync call (after counting it) until the returned gate is dropped.
    #[must_use]
    pub fn hold_syncs(&self) -> SyncGate {
        let (tx, rx) = mpsc::channel();
        *self.gate.lock().unwrap_or_else(PoisonError::into_inner) = Some(rx);
        SyncGate { _tx: tx }
    }

    fn on_sync(&self) -> io::Result<()> {
        let call = self
            .sync_calls
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        {
            let gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(rx) = gate.as_ref() {
                // Returns when a message arrives or the gate (sender) is dropped.
                let _ = rx.recv();
            }
        }
        let injected = self
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&call);
        match injected {
            Some(errno) => Err(io::Error::from_raw_os_error(errno)),
            None => Ok(()),
        }
    }
}

/// A host file that injects sync failures (feature `test-util`).
#[derive(Debug)]
pub struct FaultyFile {
    inner: Box<dyn HostFile>,
    control: Arc<FaultControl>,
}

impl FaultyFile {
    /// Wraps `inner`; returns the double and its control handle.
    pub fn new(inner: impl HostFile + 'static) -> (Self, Arc<FaultControl>) {
        let control = Arc::new(FaultControl::default());
        (
            Self {
                inner: Box::new(inner),
                control: Arc::clone(&control),
            },
            control,
        )
    }
}

impl HostFile for FaultyFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        self.inner.read_at(buf, offset)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        let ms = self.control.write_delay_ms.load(Ordering::SeqCst);
        if ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
        let r = self.inner.write_at(buf, offset);
        self.control.writes_finished.fetch_add(1, Ordering::SeqCst);
        r
    }

    fn sync_data(&self) -> io::Result<()> {
        self.control.data_syncs.fetch_add(1, Ordering::SeqCst);
        self.control.on_sync()?;
        self.inner.sync_data()
    }

    fn sync_all(&self) -> io::Result<()> {
        self.control.full_syncs.fetch_add(1, Ordering::SeqCst);
        self.control.on_sync()?;
        self.inner.sync_all()
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn allocate(&self, offset: u64, len: u64) -> io::Result<()> {
        self.inner.allocate(offset, len)
    }
}
