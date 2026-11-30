// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! G2 round 1 fixes: the shared failure latch (R-1.4-16), refused mode bits (R-1.4-17), the sync
//! ordering barrier (R-1.4-18), the root checks (M-1), type-before-open (M-2) and the EROFS
//! mapping of a failing sync (M-8).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use nerofs_core::ErrorKind;
use rustix::fs::{CWD, FileType, Mode};
use rustix::io::Errno;

use super::{POLICIES, Sandbox, ctx, kind, p, pool};
use crate::testing::FaultyFile;
use crate::{Access, IoBackend, NativePlane, RelPath, ResolvePolicy, SetAttr, SyncKind};

fn mode_attr(mode: u32) -> SetAttr {
    SetAttr {
        mode: Some(mode),
        ..SetAttr::default()
    }
}

#[test]
fn a_failed_sync_on_one_file_makes_a_fresh_file_and_the_directory_read_only() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        drop(plane.create(&p("y"), 0o600).unwrap());
        fs::write(sb.root.join("x"), b"data").unwrap();
        let host = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(sb.root.join("x"))
            .unwrap();
        let (host, control) = FaultyFile::new(host);
        let x = plane.adopt(host, true);
        control.fail_next_sync(Errno::IO.raw_os_error());
        assert_eq!(
            kind(plane.sync(ctx(), &x, SyncKind::Data).unwrap().wait()),
            ErrorKind::Io
        );
        // (a) A freshly opened file Y: its own description never saw the error, the plane did.
        let y = plane.open_file(&p("y"), Access::ReadWrite).unwrap();
        assert_eq!(
            kind(plane.sync(ctx(), &y, SyncKind::All).unwrap().wait()),
            ErrorKind::ReadOnly
        );
        assert_eq!(
            kind(plane.write(ctx(), &y, 0, vec![1]).unwrap().wait()),
            ErrorKind::ReadOnly
        );
        // A directory sync cannot acknowledge a name either.
        assert_eq!(kind(plane.sync_dir(&RelPath::root())), ErrorKind::ReadOnly);
        // (c) Reads stay allowed.
        assert_eq!(plane.read(ctx(), &y, 0, 16).unwrap().wait().unwrap(), b"");
        assert_eq!(
            plane.read(ctx(), &x, 0, 16).unwrap().wait().unwrap(),
            b"data"
        );
        plane.stat(&p("y")).unwrap();
        plane.readdir(&RelPath::root()).unwrap();
        sb.assert_outside_unchanged();
    }
}

#[test]
fn a_failed_sync_dir_makes_later_syncs_and_mutations_read_only() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        let reader = plane.open_file(&p("file"), Access::Read).unwrap();
        // (b) The first failing call returns its own kind.
        let first = plane
            .sync_dir_with(&RelPath::root(), |_| Err(Errno::IO))
            .unwrap_err();
        assert_eq!(first.kind(), ErrorKind::Io, "{first}");
        for _ in 0..3 {
            assert_eq!(kind(plane.sync_dir(&RelPath::root())), ErrorKind::ReadOnly);
            assert_eq!(kind(plane.sync_dir(&p("sub"))), ErrorKind::ReadOnly);
        }
        assert_eq!(kind(plane.create(&p("new"), 0o600)), ErrorKind::ReadOnly);
        assert_eq!(kind(plane.mkdir(&p("newdir"), 0o700)), ErrorKind::ReadOnly);
        assert_eq!(kind(plane.unlink(&p("file"))), ErrorKind::ReadOnly);
        assert_eq!(kind(plane.rmdir(&p("sub"))), ErrorKind::ReadOnly);
        assert_eq!(
            kind(plane.rename(&p("file"), &p("renamed"))),
            ErrorKind::ReadOnly
        );
        assert_eq!(
            kind(plane.setattr(ctx(), &p("file"), &mode_attr(0o600))),
            ErrorKind::ReadOnly
        );
        let rw = plane.open_file(&p("file"), Access::ReadWrite).unwrap();
        assert_eq!(
            kind(plane.sync(ctx(), &rw, SyncKind::Data).unwrap().wait()),
            ErrorKind::ReadOnly
        );
        // (c) Reads still work, and nothing was changed on the host.
        assert_eq!(
            plane.read(ctx(), &reader, 0, 64).unwrap().wait().unwrap(),
            b"root file"
        );
        assert_eq!(plane.stat(&p("file")).unwrap().size, 9);
        assert!(plane.readdir(&RelPath::root()).unwrap().len() > 2);
        assert!(!sb.root.join("new").exists() && !sb.root.join("renamed").exists());
        sb.assert_outside_unchanged();
    }
}

#[test]
fn a_directory_sync_failure_is_io_even_on_a_read_only_filesystem() {
    let sb = Sandbox::new();
    let plane = sb.plane(ResolvePolicy::Auto, pool());
    let e = plane
        .sync_dir_with(&RelPath::root(), |_| Err(Errno::ROFS))
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io, "{e}");
    assert!(e.message().contains("read-only"), "{e}");
    // The failure still latches.
    assert_eq!(kind(plane.mkdir(&p("d"), 0o700)), ErrorKind::ReadOnly);
}

#[test]
fn set_user_id_and_set_group_id_bits_are_refused() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        for mode in [0o4755, 0o2755, 0o6755, 0o4000, 0o2000] {
            assert_eq!(
                kind(plane.create(&p("elf"), mode)),
                ErrorKind::PermissionDenied,
                "create {mode:o}"
            );
            assert!(!sb.root.join("elf").exists(), "{mode:o}");
            assert_eq!(
                kind(plane.setattr(ctx(), &p("file"), &mode_attr(mode))),
                ErrorKind::PermissionDenied,
                "setattr {mode:o}"
            );
            // Directories: set-user-id refused, set-group-id allowed.
            let dir_result = plane.setattr(ctx(), &p("sub"), &mode_attr(mode));
            let mkdir_result = plane.mkdir(&p("newdir"), mode);
            if mode & 0o4000 != 0 {
                assert_eq!(
                    kind(dir_result),
                    ErrorKind::PermissionDenied,
                    "setattr dir {mode:o}"
                );
                assert_eq!(
                    kind(mkdir_result),
                    ErrorKind::PermissionDenied,
                    "mkdir {mode:o}"
                );
                assert!(!sb.root.join("newdir").exists());
            } else {
                dir_result.unwrap();
                mkdir_result.unwrap();
                plane.rmdir(&p("newdir")).unwrap();
            }
        }
        // The sticky bit and ordinary modes are fine; bits above 0o7777 stay invalid.
        drop(plane.create(&p("sticky"), 0o1755).unwrap());
        assert_eq!(
            plane
                .setattr(ctx(), &p("file"), &mode_attr(0o1644))
                .unwrap()
                .mode,
            0o1644
        );
        assert_eq!(
            kind(plane.setattr(ctx(), &p("file"), &mode_attr(0o10000))),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            fs::metadata(sb.root.join("file"))
                .unwrap()
                .permissions()
                .mode()
                & 0o6000,
            0
        );
        sb.assert_outside_unchanged();
    }
}

#[test]
fn the_root_cannot_be_made_writable_by_group_or_others() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        for mode in [0o777, 0o770, 0o702, 0o720, 0o722] {
            assert_eq!(
                kind(plane.setattr(ctx(), &RelPath::root(), &mode_attr(mode))),
                ErrorKind::PermissionDenied,
                "{mode:o}"
            );
        }
        let root_mode = fs::metadata(&sb.root).unwrap().permissions().mode() & 0o777;
        assert_eq!(root_mode, 0o700);
        // Tightening or opening for reading is allowed.
        assert_eq!(
            plane
                .setattr(ctx(), &RelPath::root(), &mode_attr(0o750))
                .unwrap()
                .mode,
            0o750
        );
        assert_eq!(
            plane
                .setattr(ctx(), &RelPath::root(), &mode_attr(0o700))
                .unwrap()
                .mode,
            0o700
        );
        // A subdirectory is not the root: group write there is the client's business.
        assert_eq!(
            plane
                .setattr(ctx(), &p("sub"), &mode_attr(0o770))
                .unwrap()
                .mode,
            0o770
        );
        sb.assert_outside_unchanged();
    }
}

#[test]
fn a_symlinked_root_is_refused() {
    let backend = pool();
    let sb = Sandbox::new();
    let link = sb.base.join("root_link");
    symlink(&sb.root, &link).unwrap();
    for policy in POLICIES {
        assert_eq!(
            kind(NativePlane::open(&link, policy, Arc::clone(&backend))),
            ErrorKind::PermissionDenied
        );
        // The real directory is fine.
        NativePlane::open(&sb.root, policy, Arc::clone(&backend)).unwrap();
    }
}

#[test]
fn a_fifo_is_refused_without_being_opened() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        rustix::fs::mknodat(
            CWD,
            sb.root.join("pipe"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let plane = sb.plane(policy, Arc::clone(&backend));
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let outcomes = [
                plane.open_file(&p("pipe"), Access::Read).map(drop),
                plane.open_file(&p("pipe"), Access::ReadWrite).map(drop),
                plane
                    .setattr(
                        ctx(),
                        &p("pipe"),
                        &SetAttr {
                            size: Some(0),
                            ..SetAttr::default()
                        },
                    )
                    .map(drop),
            ];
            let _ = tx.send(outcomes.map(|r| r.map_err(|e| e.kind())));
        });
        // A blocking open of a FIFO would never return.
        let outcomes = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("opening a FIFO must not block");
        worker.join().unwrap();
        for outcome in outcomes {
            assert_eq!(outcome, Err(ErrorKind::InvalidArgument));
        }
    }
}

#[test]
fn a_sync_never_overtakes_a_slow_write_submitted_before_it() {
    // Four workers: without the barrier the sync runs on a free worker while the write sleeps.
    let backend: Arc<dyn IoBackend> = pool();
    for _ in 0..3 {
        let (host, control) = FaultyFile::new(tempfile::tempfile().unwrap());
        let file = crate::IoFile::new(host);
        control.delay_writes(300);
        let write = backend
            .write_at(ctx(), &file, 0, b"must be durable".to_vec())
            .unwrap();
        let truncate_after = backend.allocate(ctx(), &file, 0, 4096).unwrap();
        let sync = backend.sync(ctx(), &file, SyncKind::Data).unwrap();
        sync.wait().unwrap();
        assert_eq!(
            control.writes_finished(),
            1,
            "the sync returned before the write finished"
        );
        write.wait().unwrap();
        truncate_after.wait().unwrap();
        assert_eq!(
            backend
                .read_at(ctx(), &file, 0, 64)
                .unwrap()
                .wait()
                .unwrap(),
            b"must be durable"
        );
    }
}

#[test]
fn a_sync_does_not_wait_for_a_write_submitted_after_it() {
    let backend: Arc<dyn IoBackend> = pool();
    let (host, control) = FaultyFile::new(tempfile::tempfile().unwrap());
    let file = crate::IoFile::new(host);
    let sync = backend.sync(ctx(), &file, SyncKind::Data).unwrap();
    control.delay_writes(200);
    let write = backend.write_at(ctx(), &file, 0, vec![1]).unwrap();
    sync.wait().unwrap();
    write.wait().unwrap();
}

#[test]
fn the_sync_barrier_cannot_deadlock_a_small_saturated_pool() {
    // One worker and a tiny queue: a sync registered ahead of a write it waits for would hang the
    // only worker. Registration happens in queue order, so this must finish.
    let (tx, rx) = mpsc::channel();
    let runner = std::thread::spawn(move || {
        let pool: Arc<dyn IoBackend> = Arc::new(
            crate::BlockingPool::new(crate::BlockingPoolConfig {
                threads: std::num::NonZeroUsize::MIN,
                queue_depth: std::num::NonZeroUsize::new(2).unwrap(),
            })
            .unwrap(),
        );
        let file = crate::IoFile::new(tempfile::tempfile().unwrap());
        std::thread::scope(|scope| {
            for t in 0..8u64 {
                let (pool, file) = (&pool, &file);
                scope.spawn(move || {
                    for i in 0..150u64 {
                        let w = pool
                            .write_at(ctx(), file, t * 1024 + i, vec![1; 8])
                            .unwrap();
                        let s = pool.sync(ctx(), file, SyncKind::Data).unwrap();
                        let a = pool.allocate(ctx(), file, 0, 4096).unwrap();
                        s.wait().unwrap();
                        w.wait().unwrap();
                        a.wait().unwrap();
                    }
                });
            }
        });
        // Dropping the pool joins the worker; a stuck worker would hang here.
        drop(pool);
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the pool deadlocked or did not shut down within 10 s");
    runner.join().unwrap();
}

#[test]
fn a_root_owned_by_another_user_is_refused() {
    if rustix::process::geteuid().is_root() {
        return; // the root directory is owned by the effective user then
    }
    let e = NativePlane::open(std::path::Path::new("/"), ResolvePolicy::Auto, pool()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PermissionDenied);
    assert!(e.message().contains("not owned"), "{e}");
}
