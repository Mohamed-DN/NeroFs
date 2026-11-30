// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `BlockingPool`: dedicated threads, bounded queue with back-pressure, drain on drop, range
//! checks (WP-1.4a, acceptance criterion 1).

use std::io;
use std::num::NonZeroUsize;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nerofs_core::ErrorKind;

use super::{ctx, kind};
use crate::backend::MAX_READ_BYTES;
use crate::testing::FaultyFile;
use crate::{BlockingPool, BlockingPoolConfig, HostFile, IoBackend, IoFile, SyncKind};

fn small_pool(threads: usize, depth: usize) -> BlockingPool {
    BlockingPool::new(BlockingPoolConfig {
        threads: NonZeroUsize::new(threads).unwrap(),
        queue_depth: NonZeroUsize::new(depth).unwrap(),
    })
    .unwrap()
}

fn wait_until(mut cond: impl FnMut() -> bool) {
    for _ in 0..5000 {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(cond(), "condition not reached within 5 s");
}

/// Records the name of the thread that ran each host call.
#[derive(Debug, Default)]
struct ThreadProbe {
    names: Mutex<Vec<String>>,
}

impl ThreadProbe {
    fn record(&self) {
        let name = std::thread::current().name().unwrap_or("").to_owned();
        self.names.lock().unwrap().push(name);
    }
}

#[derive(Debug)]
struct Probed(Arc<ThreadProbe>);

impl HostFile for Probed {
    fn read_at(&self, _buf: &mut [u8], _offset: u64) -> io::Result<usize> {
        self.0.record();
        Ok(0)
    }
    fn write_at(&self, buf: &[u8], _offset: u64) -> io::Result<usize> {
        self.0.record();
        Ok(buf.len())
    }
    fn sync_data(&self) -> io::Result<()> {
        self.0.record();
        Ok(())
    }
    fn sync_all(&self) -> io::Result<()> {
        self.0.record();
        Ok(())
    }
    fn set_len(&self, _len: u64) -> io::Result<()> {
        self.0.record();
        Ok(())
    }
    fn allocate(&self, _offset: u64, _len: u64) -> io::Result<()> {
        self.0.record();
        Ok(())
    }
}

#[test]
fn every_operation_runs_on_a_pool_thread() {
    let pool = small_pool(2, 4);
    assert_eq!(pool.threads(), 2);
    let probe = Arc::new(ThreadProbe::default());
    let file = IoFile::new(Probed(Arc::clone(&probe)));
    pool.read_at(ctx(), &file, 0, 8).unwrap().wait().unwrap();
    pool.write_at(ctx(), &file, 0, vec![1])
        .unwrap()
        .wait()
        .unwrap();
    pool.sync(ctx(), &file, SyncKind::Data)
        .unwrap()
        .wait()
        .unwrap();
    pool.sync(ctx(), &file, SyncKind::All)
        .unwrap()
        .wait()
        .unwrap();
    pool.truncate(ctx(), &file, 3).unwrap().wait().unwrap();
    pool.allocate(ctx(), &file, 0, 9).unwrap().wait().unwrap();
    let names = probe.names.lock().unwrap().clone();
    assert_eq!(names.len(), 6);
    assert!(
        names.iter().all(|n| n.starts_with("nerofs-io-")),
        "{names:?}"
    );
}

#[test]
fn data_roundtrip_on_a_real_file() {
    let pool = small_pool(2, 8);
    let file = IoFile::new(tempfile::tempfile().unwrap());
    pool.write_at(ctx(), &file, 0, b"hello world".to_vec())
        .unwrap()
        .wait()
        .unwrap();
    pool.sync(ctx(), &file, SyncKind::Data)
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(
        pool.read_at(ctx(), &file, 6, 5).unwrap().wait().unwrap(),
        b"world"
    );
    // Short read at end of file, empty read past it.
    assert_eq!(
        pool.read_at(ctx(), &file, 6, 100).unwrap().wait().unwrap(),
        b"world"
    );
    assert!(
        pool.read_at(ctx(), &file, 50, 4)
            .unwrap()
            .wait()
            .unwrap()
            .is_empty()
    );
    // A write past the end leaves a hole of zeros.
    pool.write_at(ctx(), &file, 13, b"!".to_vec())
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(
        pool.read_at(ctx(), &file, 10, 10).unwrap().wait().unwrap(),
        b"d\0\0!"
    );
    pool.truncate(ctx(), &file, 5).unwrap().wait().unwrap();
    assert_eq!(
        pool.read_at(ctx(), &file, 0, 64).unwrap().wait().unwrap(),
        b"hello"
    );
    // allocate reserves space but keeps the visible size (INV-4, ruling 5).
    pool.allocate(ctx(), &file, 0, 1 << 20)
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(
        pool.read_at(ctx(), &file, 0, 64).unwrap().wait().unwrap(),
        b"hello"
    );
    assert!(!file.is_failed());
}

#[test]
fn invalid_ranges_are_refused_before_queueing() {
    let pool = small_pool(1, 1);
    let file = IoFile::new(tempfile::tempfile().unwrap());
    assert_eq!(
        kind(pool.read_at(ctx(), &file, 0, MAX_READ_BYTES + 1)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(pool.read_at(ctx(), &file, u64::MAX, 2)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(pool.write_at(ctx(), &file, u64::MAX, vec![1, 2])),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(pool.allocate(ctx(), &file, 0, 0)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(pool.allocate(ctx(), &file, u64::MAX, 1)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(pool.queued(), 0);
}

#[test]
fn a_full_queue_blocks_submit_until_a_slot_frees() {
    let pool = Arc::new(small_pool(1, 2));
    let (host, control) = FaultyFile::new(tempfile::tempfile().unwrap());
    let file = IoFile::new(host);
    let gate = control.hold_syncs();
    // The single worker takes sync 1 and blocks inside the host call.
    let first = pool.sync(ctx(), &file, SyncKind::Data).unwrap();
    wait_until(|| control.sync_calls() == 1);
    // Two more fill the queue (depth 2) without blocking.
    let second = pool.sync(ctx(), &file, SyncKind::Data).unwrap();
    let third = pool.sync(ctx(), &file, SyncKind::Data).unwrap();
    assert_eq!(pool.queued(), 2);
    // The fourth submit must block until the worker frees a slot.
    let (tx, rx) = mpsc::channel();
    let submitter = {
        let pool = Arc::clone(&pool);
        let file = file.clone();
        std::thread::spawn(move || {
            let pending = pool.sync(ctx(), &file, SyncKind::Data);
            tx.send(()).unwrap();
            pending.unwrap().wait()
        })
    };
    assert_eq!(
        rx.recv_timeout(Duration::from_millis(300)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "submit returned while the queue was full"
    );
    drop(gate);
    rx.recv_timeout(Duration::from_secs(10)).unwrap();
    first.wait().unwrap();
    second.wait().unwrap();
    third.wait().unwrap();
    submitter.join().unwrap().unwrap();
    assert_eq!(control.sync_calls(), 4);
}

#[test]
fn dropping_the_pool_completes_every_queued_request() {
    let pool = small_pool(1, 64);
    let file = IoFile::new(tempfile::tempfile().unwrap());
    let pendings: Vec<_> = (0..32u8)
        .map(|i| pool.write_at(ctx(), &file, u64::from(i), vec![i]).unwrap())
        .collect();
    drop(pool);
    for p in pendings {
        p.wait().unwrap();
    }
    let check = small_pool(1, 1);
    assert_eq!(
        check.read_at(ctx(), &file, 0, 64).unwrap().wait().unwrap(),
        (0..32u8).collect::<Vec<_>>()
    );
}

/// A host whose sync unwinds: the outcome of that sync is unknown.
#[derive(Debug)]
struct Unwinding;

impl HostFile for Unwinding {
    fn read_at(&self, _buf: &mut [u8], _offset: u64) -> io::Result<usize> {
        Ok(0)
    }
    fn write_at(&self, buf: &[u8], _offset: u64) -> io::Result<usize> {
        Ok(buf.len())
    }
    #[allow(clippy::panic, reason = "simulates a host call that unwinds")]
    fn sync_data(&self) -> io::Result<()> {
        panic!("simulated unwinding host sync");
    }
    fn sync_all(&self) -> io::Result<()> {
        Ok(())
    }
    fn set_len(&self, _len: u64) -> io::Result<()> {
        Ok(())
    }
    fn allocate(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_sync_that_unwinds_is_an_error_and_fails_the_file() {
    let pool = small_pool(1, 4);
    let file = IoFile::new(Unwinding);
    let e = pool
        .sync(ctx(), &file, SyncKind::Data)
        .unwrap()
        .wait()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io);
    assert!(file.is_failed());
    // The host would now succeed (sync_all), but the file stays failed.
    assert_eq!(
        kind(pool.sync(ctx(), &file, SyncKind::All).unwrap().wait()),
        ErrorKind::ReadOnly
    );
    // The worker survived and serves other files.
    let other = IoFile::new(tempfile::tempfile().unwrap());
    pool.sync(ctx(), &other, SyncKind::All)
        .unwrap()
        .wait()
        .unwrap();
}
