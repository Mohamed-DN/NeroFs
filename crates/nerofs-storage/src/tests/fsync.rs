// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! fsync-error propagation (INV-2 at backend level, WP-1.4 ruling 4, acceptance criterion 2;
//! G4 "fsync-failure injection"). Failures are injected below the real backend by `FaultyFile`.

use std::sync::Arc;

use nerofs_core::ErrorKind;
use rustix::io::Errno;

use super::{Sandbox, ctx, kind, p, pool};
use crate::native::NativeFile;
use crate::testing::{FaultControl, FaultyFile};
use crate::{BlockingPool, IoBackend, IoFile, ResolvePolicy, SyncKind};

fn faulty() -> (IoFile, Arc<FaultControl>) {
    let (host, control) = FaultyFile::new(tempfile::tempfile().unwrap());
    (IoFile::new(host), control)
}

fn sync(pool: &Arc<dyn IoBackend>, file: &IoFile, kind: SyncKind) -> nerofs_core::Result<()> {
    pool.sync(ctx(), file, kind).unwrap().wait()
}

#[test]
fn a_sync_error_reaches_its_waiter_once_then_every_mutation_is_refused() {
    let pool = pool();
    let (file, control) = faulty();
    pool.write_at(ctx(), &file, 0, b"acknowledged?".to_vec())
        .unwrap()
        .wait()
        .unwrap();
    control.fail_next_sync(Errno::IO.raw_os_error());
    let first = sync(&pool, &file, SyncKind::Data).unwrap_err();
    assert_eq!(first.kind(), ErrorKind::Io, "{first}");
    assert!(file.is_failed());
    // The host would now report success (Linux clears the error after reporting it once); the
    // file never does: every later sync, write, truncate and allocate is ReadOnly.
    for _ in 0..100 {
        assert_eq!(
            kind(sync(&pool, &file, SyncKind::Data)),
            ErrorKind::ReadOnly
        );
        assert_eq!(kind(sync(&pool, &file, SyncKind::All)), ErrorKind::ReadOnly);
    }
    assert_eq!(
        kind(pool.write_at(ctx(), &file, 0, vec![1]).unwrap().wait()),
        ErrorKind::ReadOnly
    );
    assert_eq!(
        kind(pool.truncate(ctx(), &file, 0).unwrap().wait()),
        ErrorKind::ReadOnly
    );
    assert_eq!(
        kind(pool.allocate(ctx(), &file, 0, 4096).unwrap().wait()),
        ErrorKind::ReadOnly
    );
    // Later syncs never reached the host, so none of them could have "succeeded" there.
    assert_eq!(control.sync_calls(), 1);
    // Reads still work.
    assert_eq!(
        pool.read_at(ctx(), &file, 0, 64).unwrap().wait().unwrap(),
        b"acknowledged?"
    );
}

#[test]
fn the_errno_of_a_failed_sync_is_mapped_explicitly() {
    let pool = pool();
    for (errno, expected) in [
        (Errno::IO, ErrorKind::Io),
        (Errno::NOSPC, ErrorKind::NoSpace),
        (Errno::DQUOT, ErrorKind::NoSpace),
        (Errno::ROFS, ErrorKind::ReadOnly),
    ] {
        for sync_kind in [SyncKind::Data, SyncKind::All] {
            let (file, control) = faulty();
            control.fail_next_sync(errno.raw_os_error());
            assert_eq!(kind(sync(&pool, &file, sync_kind)), expected, "{errno:?}");
            assert!(file.is_failed());
            assert_eq!(kind(sync(&pool, &file, sync_kind)), ErrorKind::ReadOnly);
        }
    }
}

#[test]
fn sync_kinds_reach_the_matching_host_call() {
    let pool = pool();
    let (file, control) = faulty();
    sync(&pool, &file, SyncKind::Data).unwrap();
    sync(&pool, &file, SyncKind::All).unwrap();
    sync(&pool, &file, SyncKind::All).unwrap();
    assert_eq!(control.sync_kinds(), (1, 2));
}

#[test]
fn concurrent_syncs_report_the_error_exactly_once_and_nothing_after_it_succeeds() {
    let pool = pool();
    for fail_at in [1u64, 5, 32, 64] {
        let (file, control) = faulty();
        control.fail_sync_call(fail_at, Errno::IO.raw_os_error());
        let pendings: Vec<_> = (0..64)
            .map(|i| {
                let k = if i % 2 == 0 {
                    SyncKind::Data
                } else {
                    SyncKind::All
                };
                pool.sync(ctx(), &file, k).unwrap()
            })
            .collect();
        let mut ok = 0u64;
        let mut io = 0u64;
        let mut read_only = 0u64;
        for pending in pendings {
            match pending.wait() {
                Ok(()) => ok += 1,
                Err(e) if e.kind() == ErrorKind::Io => io += 1,
                Err(e) => {
                    assert_eq!(e.kind(), ErrorKind::ReadOnly, "{e}");
                    read_only += 1;
                }
            }
        }
        // Syncs are serialised per file: the calls before the failure succeeded, exactly one
        // waiter got the error, and every sync after it was refused without reaching the host.
        assert_eq!(io, 1, "fail_at {fail_at}");
        assert_eq!(ok, fail_at - 1, "fail_at {fail_at}");
        assert_eq!(read_only, 64 - fail_at, "fail_at {fail_at}");
        assert_eq!(control.sync_calls(), fail_at);
    }
}

#[test]
fn a_dropped_waiter_does_not_swallow_the_failure() {
    let pool: Arc<dyn IoBackend> = Arc::new(
        BlockingPool::new(crate::BlockingPoolConfig {
            threads: std::num::NonZeroUsize::MIN,
            queue_depth: crate::BlockingPoolConfig::DEFAULT_QUEUE_DEPTH,
        })
        .unwrap(),
    );
    let (file, control) = faulty();
    control.fail_next_sync(Errno::IO.raw_os_error());
    drop(pool.sync(ctx(), &file, SyncKind::Data).unwrap());
    // One worker, FIFO: the next sync runs after the dropped one and sees the failed file.
    assert_eq!(
        kind(sync(&pool, &file, SyncKind::Data)),
        ErrorKind::ReadOnly
    );
    assert!(file.is_failed());
    assert_eq!(control.sync_calls(), 1);
}

#[test]
fn a_failure_is_per_file_and_a_reopen_starts_clean() {
    let pool = pool();
    let (bad, control) = faulty();
    let (good, _) = faulty();
    control.fail_next_sync(Errno::IO.raw_os_error());
    assert_eq!(kind(sync(&pool, &bad, SyncKind::Data)), ErrorKind::Io);
    sync(&pool, &good, SyncKind::Data).unwrap();
    pool.write_at(ctx(), &good, 0, vec![1])
        .unwrap()
        .wait()
        .unwrap();
    // A clone shares the state; a new registration (a reopen after recovery) does not.
    let clone = bad.clone();
    assert!(clone.same_file(&bad) && clone.is_failed());
    let reopened = IoFile::new(tempfile::tempfile().unwrap());
    assert!(!reopened.same_file(&bad));
    sync(&pool, &reopened, SyncKind::Data).unwrap();
}

#[test]
fn native_plane_sync_propagates_the_error_once() {
    let backend = pool();
    for policy in super::POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        assert_eq!(
            policy == ResolvePolicy::WalkOnly,
            plane.resolver() == crate::native::Resolver::Walk
        );
        drop(plane.create(&p("data"), 0o600).unwrap());
        let host = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(sb.root.join("data"))
            .unwrap();
        let (host, control) = FaultyFile::new(host);
        let file = NativeFile::from_io(IoFile::new(host), true);
        plane
            .write(ctx(), &file, 0, b"payload".to_vec())
            .unwrap()
            .wait()
            .unwrap();
        control.fail_next_sync(Errno::IO.raw_os_error());
        assert_eq!(
            kind(plane.sync(ctx(), &file, SyncKind::Data).unwrap().wait()),
            ErrorKind::Io
        );
        assert_eq!(
            kind(plane.sync(ctx(), &file, SyncKind::All).unwrap().wait()),
            ErrorKind::ReadOnly
        );
        assert_eq!(
            kind(plane.write(ctx(), &file, 0, b"x".to_vec()).unwrap().wait()),
            ErrorKind::ReadOnly
        );
        assert_eq!(
            kind(plane.set_len(ctx(), &file, 0).unwrap().wait()),
            ErrorKind::ReadOnly
        );
        assert_eq!(
            plane.read(ctx(), &file, 0, 7).unwrap().wait().unwrap(),
            b"payload"
        );
        assert_eq!(control.sync_calls(), 1);
        sb.assert_outside_unchanged();
    }
}
