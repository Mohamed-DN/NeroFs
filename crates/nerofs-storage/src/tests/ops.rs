// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Every Native File Mode operation under both resolvers (acceptance criterion 3).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::time::Timestamp;
use rustix::fs::{FileType, Mode};

use super::{POLICIES, Sandbox, ctx, kind, p, pool};
use crate::{Access, FileKind, NativePlane, RelPath, ResolvePolicy, SetAttr, SyncKind};

/// Runs `f` on a fresh sandbox under each resolver, then checks the outside tree.
fn each(f: impl Fn(&Sandbox, &NativePlane)) {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        f(&sb, &plane);
        sb.assert_outside_unchanged();
    }
}

#[test]
fn create_write_read_sync_truncate_allocate() {
    each(|sb, plane| {
        let f = plane.create(&p("new.txt"), 0o640).unwrap();
        assert!(f.is_writable());
        plane
            .write(ctx(), &f, 0, b"hello world".to_vec())
            .unwrap()
            .wait()
            .unwrap();
        plane
            .sync(ctx(), &f, SyncKind::Data)
            .unwrap()
            .wait()
            .unwrap();
        plane
            .sync(ctx(), &f, SyncKind::All)
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(
            plane.read(ctx(), &f, 6, 100).unwrap().wait().unwrap(),
            b"world"
        );
        assert_eq!(fs::read(sb.root.join("new.txt")).unwrap(), b"hello world");
        let a = plane.stat(&p("new.txt")).unwrap();
        assert_eq!(
            (a.kind, a.size, a.mode, a.nlink),
            (FileKind::File, 11, 0o640, 1)
        );

        let g = plane.open_file(&p("new.txt"), Access::Read).unwrap();
        assert!(!g.is_writable());
        assert_eq!(
            plane.read(ctx(), &g, 0, 5).unwrap().wait().unwrap(),
            b"hello"
        );
        assert_eq!(
            kind(plane.write(ctx(), &g, 0, b"x".to_vec())),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            kind(plane.set_len(ctx(), &g, 0)),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            kind(plane.allocate(ctx(), &g, 0, 1)),
            ErrorKind::PermissionDenied
        );

        let h = plane.open_file(&p("new.txt"), Access::ReadWrite).unwrap();
        plane.set_len(ctx(), &h, 5).unwrap().wait().unwrap();
        plane
            .allocate(ctx(), &h, 0, 1 << 20)
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(
            plane.stat(&p("new.txt")).unwrap().size,
            5,
            "allocate keeps the size"
        );
        assert_eq!(
            plane.read(ctx(), &f, 0, 64).unwrap().wait().unwrap(),
            b"hello"
        );

        plane.mkdir(&p("d"), 0o750).unwrap();
        drop(plane.create(&p("d/e"), 0o600).unwrap());
        assert_eq!(plane.stat(&p("d/e")).unwrap().kind, FileKind::File);
        assert_eq!(plane.stat(&p("d")).unwrap().mode, 0o750);
    });
}

#[test]
fn create_and_open_failures_map_to_the_right_kinds() {
    each(|sb, plane| {
        assert_eq!(
            kind(plane.create(&p("file"), 0o600)),
            ErrorKind::AlreadyExists
        );
        assert_eq!(
            kind(plane.create(&p("missing/x"), 0o600)),
            ErrorKind::NotFound
        );
        assert_eq!(
            kind(plane.create(&p("file/x"), 0o600)),
            ErrorKind::NotADirectory
        );
        assert_eq!(
            kind(plane.create(&RelPath::root(), 0o600)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(plane.create(&p("x"), 0o10_000)),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(plane.open_file(&p("missing"), Access::Read)),
            ErrorKind::NotFound
        );
        for access in [Access::Read, Access::ReadWrite] {
            assert_eq!(
                kind(plane.open_file(&p("sub"), access)),
                ErrorKind::IsADirectory
            );
            assert_eq!(
                kind(plane.open_file(&RelPath::root(), access)),
                ErrorKind::InvalidArgument
            );
        }
        // A FIFO is not a regular file; opening it never blocks (O_NONBLOCK) and is refused.
        let root = rustix::fs::openat(
            rustix::fs::CWD,
            &sb.root,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
        rustix::fs::mknodat(&root, "fifo", FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        for access in [Access::Read, Access::ReadWrite] {
            assert_eq!(
                kind(plane.open_file(&p("fifo"), access)),
                ErrorKind::InvalidArgument
            );
        }
        assert_eq!(plane.stat(&p("fifo")).unwrap().kind, FileKind::Other);
        assert_eq!(
            kind(plane.setattr(
                ctx(),
                &p("fifo"),
                &SetAttr {
                    mode: Some(0o644),
                    ..SetAttr::default()
                }
            )),
            ErrorKind::InvalidArgument
        );
    });
}

#[test]
fn mkdir_rmdir_unlink_sync_dir() {
    each(|_, plane| {
        plane.mkdir(&p("d"), 0o700).unwrap();
        assert_eq!(kind(plane.mkdir(&p("d"), 0o700)), ErrorKind::AlreadyExists);
        assert_eq!(kind(plane.mkdir(&p("nope/d"), 0o700)), ErrorKind::NotFound);
        assert_eq!(
            kind(plane.mkdir(&p("d2"), 0o20_000)),
            ErrorKind::InvalidArgument
        );
        drop(plane.create(&p("d/f"), 0o600).unwrap());
        assert_eq!(kind(plane.rmdir(&p("d"))), ErrorKind::DirectoryNotEmpty);
        assert_eq!(kind(plane.unlink(&p("d"))), ErrorKind::IsADirectory);
        plane.unlink(&p("d/f")).unwrap();
        assert_eq!(kind(plane.unlink(&p("d/f"))), ErrorKind::NotFound);
        plane.rmdir(&p("d")).unwrap();
        assert_eq!(kind(plane.stat(&p("d"))), ErrorKind::NotFound);
        assert_eq!(kind(plane.rmdir(&p("file"))), ErrorKind::NotADirectory);
        assert_eq!(
            kind(plane.rmdir(&RelPath::root())),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(plane.unlink(&RelPath::root())),
            ErrorKind::InvalidArgument
        );
        plane.sync_dir(&RelPath::root()).unwrap();
        plane.sync_dir(&p("sub")).unwrap();
        assert_eq!(kind(plane.sync_dir(&p("file"))), ErrorKind::NotADirectory);
    });
}

#[test]
fn rename_within_and_across_directories() {
    each(|sb, plane| {
        let f = plane.create(&p("a"), 0o600).unwrap();
        plane
            .write(ctx(), &f, 0, b"A".to_vec())
            .unwrap()
            .wait()
            .unwrap();
        plane.rename(&p("a"), &p("b")).unwrap();
        assert_eq!(kind(plane.stat(&p("a"))), ErrorKind::NotFound);
        plane.mkdir(&p("d"), 0o700).unwrap();
        plane.rename(&p("b"), &p("d/c")).unwrap();
        // Replaces an existing file, as POSIX rename does.
        plane.rename(&p("d/c"), &p("sub/file")).unwrap();
        assert_eq!(fs::read(sb.root.join("sub/file")).unwrap(), b"A");
        // A directory moves with its contents.
        drop(plane.create(&p("d/inner"), 0o600).unwrap());
        plane.rename(&p("d"), &p("sub/moved")).unwrap();
        assert_eq!(
            plane.stat(&p("sub/moved/inner")).unwrap().kind,
            FileKind::File
        );

        plane.mkdir(&p("e"), 0o700).unwrap();
        drop(plane.create(&p("e/x"), 0o600).unwrap());
        plane.mkdir(&p("empty"), 0o700).unwrap();
        assert_eq!(
            kind(plane.rename(&p("empty"), &p("e"))),
            ErrorKind::DirectoryNotEmpty
        );
        assert_eq!(
            kind(plane.rename(&p("sub/file"), &p("e"))),
            ErrorKind::IsADirectory
        );
        assert_eq!(
            kind(plane.rename(&p("e"), &p("file"))),
            ErrorKind::NotADirectory
        );
        assert_eq!(
            kind(plane.rename(&p("e"), &p("e/self"))),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(plane.rename(&p("missing"), &p("x"))),
            ErrorKind::NotFound
        );
        assert_eq!(
            kind(plane.rename(&RelPath::root(), &p("x"))),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(plane.rename(&p("file"), &RelPath::root())),
            ErrorKind::InvalidArgument
        );
    });
}

#[test]
fn readdir_lists_sorted_entries_with_kinds() {
    each(|_, plane| {
        let root = plane.readdir(&RelPath::root()).unwrap();
        let names: Vec<&[u8]> = root.iter().map(|e| e.name.as_slice()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert!(!names.contains(&&b"."[..]) && !names.contains(&&b".."[..]));
        let kind_of = |n: &[u8]| root.iter().find(|e| e.name == n).map(|e| e.kind);
        assert_eq!(kind_of(b"file"), Some(FileKind::File));
        assert_eq!(kind_of(b"sub"), Some(FileKind::Directory));
        assert_eq!(kind_of(b"up"), Some(FileKind::Symlink));
        assert_eq!(kind_of(b"magic_fd"), Some(FileKind::Symlink));
        let file = root.iter().find(|e| e.name == b"file").unwrap();
        assert_eq!(file.ino, plane.stat(&p("file")).unwrap().ino);

        let sub = plane.readdir(&p("sub")).unwrap();
        let sub: Vec<(&[u8], FileKind)> = sub.iter().map(|e| (e.name.as_slice(), e.kind)).collect();
        assert_eq!(
            sub,
            vec![
                (&b"deep_up"[..], FileKind::Symlink),
                (&b"file"[..], FileKind::File)
            ]
        );
        assert_eq!(kind(plane.readdir(&p("file"))), ErrorKind::NotADirectory);
        assert_eq!(kind(plane.readdir(&p("missing"))), ErrorKind::NotFound);
    });
}

#[test]
fn stat_and_setattr() {
    each(|sb, plane| {
        assert_eq!(
            plane.stat(&RelPath::root()).unwrap().kind,
            FileKind::Directory
        );
        let up = plane.stat(&p("up")).unwrap();
        assert_eq!(
            (up.kind, up.size),
            (FileKind::Symlink, 10),
            "lstat semantics"
        );

        let set = |path: &str, attrs: SetAttr| plane.setattr(ctx(), &p(path), &attrs);
        assert_eq!(
            set(
                "file",
                SetAttr {
                    size: Some(3),
                    ..SetAttr::default()
                }
            )
            .unwrap()
            .size,
            3
        );
        assert_eq!(fs::read(sb.root.join("file")).unwrap(), b"roo");
        assert_eq!(
            set(
                "file",
                SetAttr {
                    size: Some(6),
                    ..SetAttr::default()
                }
            )
            .unwrap()
            .size,
            6
        );
        assert_eq!(fs::read(sb.root.join("file")).unwrap(), b"roo\0\0\0");
        assert_eq!(
            set(
                "file",
                SetAttr {
                    mode: Some(0o604),
                    ..SetAttr::default()
                }
            )
            .unwrap()
            .mode,
            0o604
        );
        assert_eq!(
            set(
                "sub",
                SetAttr {
                    mode: Some(0o711),
                    ..SetAttr::default()
                }
            )
            .unwrap()
            .mode,
            0o711
        );

        let before_1970 = Timestamp::from_unix_nanos(-1_500_000_000);
        let recent = Timestamp::new(1_700_000_000, 123_456_789).unwrap();
        let a = set(
            "file",
            SetAttr {
                atime: Some(before_1970),
                mtime: Some(recent),
                ..SetAttr::default()
            },
        )
        .unwrap();
        assert_eq!((a.atime, a.mtime), (before_1970, recent));
        // Only mtime: atime unchanged (UTIME_OMIT).
        let later = Timestamp::new(1_800_000_000, 1).unwrap();
        let a = set(
            "file",
            SetAttr {
                mtime: Some(later),
                ..SetAttr::default()
            },
        )
        .unwrap();
        assert_eq!((a.atime, a.mtime), (before_1970, later));

        // Size, mode and mtime together: the explicit mtime wins over the truncation's.
        let a = set(
            "file",
            SetAttr {
                size: Some(1),
                mode: Some(0o600),
                mtime: Some(recent),
                atime: None,
            },
        )
        .unwrap();
        assert_eq!((a.size, a.mode, a.mtime), (1, 0o600, recent));

        // Times on a symlink change the link itself.
        let l = set(
            "up",
            SetAttr {
                mtime: Some(recent),
                ..SetAttr::default()
            },
        )
        .unwrap();
        assert_eq!((l.kind, l.mtime), (FileKind::Symlink, recent));
        // The root accepts mode and times.
        let r = plane
            .setattr(
                ctx(),
                &RelPath::root(),
                &SetAttr {
                    mode: Some(0o700),
                    ..SetAttr::default()
                },
            )
            .unwrap();
        assert_eq!(r.mode, 0o700);

        assert_eq!(
            kind(set(
                "sub",
                SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                }
            )),
            ErrorKind::IsADirectory
        );
        assert_eq!(
            kind(set(
                "up",
                SetAttr {
                    mode: Some(0o600),
                    ..SetAttr::default()
                }
            )),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(set(
                "up",
                SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                }
            )),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(set(
                "file",
                SetAttr {
                    mode: Some(0o17_777),
                    ..SetAttr::default()
                }
            )),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            kind(set(
                "missing",
                SetAttr {
                    mode: Some(0o600),
                    ..SetAttr::default()
                }
            )),
            ErrorKind::NotFound
        );
        assert_eq!(
            set("file", SetAttr::default()).unwrap().size,
            1,
            "no-op setattr"
        );
    });
}

#[test]
fn the_root_must_be_a_private_directory() {
    let backend = pool();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("r");
    fs::create_dir(&root).unwrap();
    for (mode, ok) in [
        (0o777, false),
        (0o770, false),
        (0o702, false),
        (0o755, true),
        (0o700, true),
    ] {
        fs::set_permissions(&root, fs::Permissions::from_mode(mode)).unwrap();
        let r = NativePlane::open(&root, ResolvePolicy::Auto, Arc::clone(&backend));
        if ok {
            r.unwrap();
        } else {
            assert_eq!(kind(r), ErrorKind::PermissionDenied, "{mode:o}");
        }
    }
    assert_eq!(
        kind(NativePlane::open(
            &tmp.path().join("missing"),
            ResolvePolicy::Auto,
            Arc::clone(&backend)
        )),
        ErrorKind::NotFound
    );
    fs::write(tmp.path().join("plain"), b"x").unwrap();
    assert_eq!(
        kind(NativePlane::open(
            &tmp.path().join("plain"),
            ResolvePolicy::Auto,
            backend
        )),
        ErrorKind::NotADirectory
    );
}

#[test]
fn auto_policy_uses_openat2_on_this_kernel() {
    let sb = Sandbox::new();
    let plane = sb.plane(ResolvePolicy::Auto, pool());
    assert_eq!(plane.resolver(), crate::native::Resolver::Openat2);
    let walk = sb.plane(ResolvePolicy::WalkOnly, pool());
    assert_eq!(walk.resolver(), crate::native::Resolver::Walk);
    assert!(format!("{plane:?}").contains("Openat2"));
}

#[test]
fn probe_measures_the_host_limit_and_leaves_no_scratch_file() {
    // R-1.8-6: the probe sizes a sparse scratch file and removes it again.
    each(|sb, plane| {
        let scratch = p(".probe");
        let max = plane.probe_max_file_size(ctx(), &scratch).unwrap();
        assert!(
            max >= 1 << 30,
            "every file system the tests run on takes 1 GiB: {max}"
        );
        assert!(!sb.root.join(".probe").exists(), "scratch file removed");
        // A leftover from a crashed earlier probe is replaced, not an error.
        fs::write(sb.root.join(".probe"), b"stale").unwrap();
        assert_eq!(plane.probe_max_file_size(ctx(), &scratch).unwrap(), max);
        assert!(!sb.root.join(".probe").exists());
    });
}

#[test]
fn bp213_is_sparse_supported_distinguishes_sparse_and_dense() {
    use crate::native::is_sparse_supported;
    let one_mib = 1u64 << 20;
    assert!(is_sparse_supported(one_mib, 0));
    assert!(is_sparse_supported(one_mib, 4096));
    assert!(!is_sparse_supported(one_mib, one_mib));
    assert!(!is_sparse_supported(one_mib, one_mib / 2));
}

const RLIMIT_CHILD: &str = "NEROFS_PROBE_RLIMIT_CHILD";

/// The probe stays at or below the soft `RLIMIT_FSIZE`: a call past it would raise `SIGXFSZ` and
/// end the process. The limit is process-wide, so the check runs in a child process that
/// re-executes this test; a signal death of the child fails the parent.
#[test]
fn probe_never_goes_above_rlimit_fsize() {
    const LIMIT: u64 = 3 * 1024 * 1024 + 17;
    if std::env::var_os(RLIMIT_CHILD).is_some() {
        let current = rustix::process::getrlimit(rustix::process::Resource::Fsize);
        rustix::process::setrlimit(
            rustix::process::Resource::Fsize,
            rustix::process::Rlimit {
                current: Some(LIMIT),
                maximum: current.maximum,
            },
        )
        .unwrap();
        each(|_, plane| {
            assert_eq!(
                plane.probe_max_file_size(ctx(), &p(".probe")).unwrap(),
                LIMIT
            );
        });
        return;
    }
    let name = module_path!().split_once("::").map_or("", |(_, rest)| rest);
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("{name}::probe_never_goes_above_rlimit_fsize"),
            "--test-threads=1",
            "--nocapture",
        ])
        .env(RLIMIT_CHILD, "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "child failed ({:?}): {}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "the child must have run the test"
    );
}
