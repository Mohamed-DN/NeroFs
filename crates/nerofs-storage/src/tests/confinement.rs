// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Path confinement with real hostile trees (ROADMAP A9, TM-PT-07, acceptance criterion 4).

use std::fs;
use std::path::Path;
use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::time::Timestamp;

use super::{ESCAPES, POLICIES, Sandbox, ctx, kind, p, pool};
use crate::path::{NAME_MAX, PATH_MAX};
use crate::{Access, FileKind, NativePlane, RelPath, SetAttr};

const DENIED: ErrorKind = ErrorKind::PermissionDenied;

#[test]
fn hostile_names_are_refused_before_any_syscall() {
    // A RelPath cannot be built from these, so no plane call can receive them.
    let long_name = "n".repeat(NAME_MAX + 1);
    let long_path = "abc/".repeat(PATH_MAX / 4 + 1);
    let cases: [(&[u8], ErrorKind); 16] = [
        (b"", ErrorKind::InvalidArgument),
        (b"..", ErrorKind::InvalidArgument),
        (b"../outside/secret", ErrorKind::InvalidArgument),
        (b"sub/../../outside", ErrorKind::InvalidArgument),
        (b"sub/..", ErrorKind::InvalidArgument),
        (b"/etc/passwd", ErrorKind::InvalidArgument),
        (b"/", ErrorKind::InvalidArgument),
        (b"./file", ErrorKind::InvalidArgument),
        (b"sub/./file", ErrorKind::InvalidArgument),
        (b"sub//file", ErrorKind::InvalidArgument),
        (b"sub/", ErrorKind::InvalidArgument),
        (b"file\0../../etc", ErrorKind::InvalidArgument),
        (b"\0", ErrorKind::InvalidArgument),
        (long_name.as_bytes(), ErrorKind::NameTooLong),
        (long_path.as_bytes(), ErrorKind::NameTooLong),
        (b"sub/\0", ErrorKind::InvalidArgument),
    ];
    for (raw, expected) in cases {
        assert_eq!(
            RelPath::new(raw).unwrap_err().kind(),
            expected,
            "{:?}",
            String::from_utf8_lossy(raw)
        );
    }
    let sb = Sandbox::new();
    let abs = sb.outside.join("secret");
    assert_eq!(
        RelPath::new(abs.as_os_str().as_encoded_bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        RelPath::root().join(b"..").unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
}

#[test]
fn every_operation_refuses_a_symlink_before_the_last_name() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        for link in ESCAPES {
            let via = |rest: &str| p(&format!("{link}/{rest}"));
            let at = |r| format!("{policy:?} {link} {r}");
            assert_eq!(
                kind(plane.create(&via("x"), 0o600)),
                DENIED,
                "{}",
                at("create")
            );
            for access in [Access::Read, Access::ReadWrite] {
                assert_eq!(
                    kind(plane.open_file(&via("secret"), access)),
                    DENIED,
                    "{}",
                    at("open")
                );
            }
            assert_eq!(
                kind(plane.mkdir(&via("d"), 0o700)),
                DENIED,
                "{}",
                at("mkdir")
            );
            assert_eq!(kind(plane.rmdir(&via("dir"))), DENIED, "{}", at("rmdir"));
            assert_eq!(
                kind(plane.unlink(&via("secret"))),
                DENIED,
                "{}",
                at("unlink")
            );
            assert_eq!(
                kind(plane.unlink(&via("dir/inner"))),
                DENIED,
                "{}",
                at("unlink2")
            );
            assert_eq!(kind(plane.stat(&via("secret"))), DENIED, "{}", at("stat"));
            assert_eq!(kind(plane.readdir(&p(link))), DENIED, "{}", at("readdir"));
            assert_eq!(
                kind(plane.readdir(&via("dir"))),
                DENIED,
                "{}",
                at("readdir2")
            );
            assert_eq!(kind(plane.sync_dir(&p(link))), DENIED, "{}", at("sync_dir"));
            for attrs in [
                SetAttr {
                    mode: Some(0o777),
                    ..SetAttr::default()
                },
                SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                },
                SetAttr {
                    mtime: Some(Timestamp::UNIX_EPOCH),
                    ..SetAttr::default()
                },
            ] {
                assert_eq!(
                    kind(plane.setattr(ctx(), &via("secret"), &attrs)),
                    DENIED,
                    "{}",
                    at("setattr")
                );
            }
            assert_eq!(
                kind(plane.rename(&p("file"), &via("stolen"))),
                DENIED,
                "{}",
                at("rename to")
            );
            assert_eq!(
                kind(plane.rename(&via("secret"), &p("stolen"))),
                DENIED,
                "{}",
                at("rename from")
            );
        }
        assert_eq!(fs::read(sb.root.join("file")).unwrap(), b"root file");
        sb.assert_outside_unchanged();
    }
}

#[test]
fn a_symlink_as_the_last_name_is_never_followed() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        let mut finals: Vec<&str> = ESCAPES.to_vec();
        finals.push("dangling_out");
        for link in finals {
            let at = |r| format!("{policy:?} {link} {r}");
            for access in [Access::Read, Access::ReadWrite] {
                assert_eq!(
                    kind(plane.open_file(&p(link), access)),
                    DENIED,
                    "{}",
                    at("open")
                );
            }
            // O_EXCL never follows: a dangling link to the outside creates nothing there.
            assert_eq!(
                kind(plane.create(&p(link), 0o600)),
                ErrorKind::AlreadyExists,
                "{}",
                at("create")
            );
            assert_eq!(
                kind(plane.mkdir(&p(link), 0o700)),
                ErrorKind::AlreadyExists,
                "{}",
                at("mkdir")
            );
            assert_eq!(
                plane.stat(&p(link)).unwrap().kind,
                FileKind::Symlink,
                "{}",
                at("stat")
            );
            assert_eq!(
                kind(plane.rmdir(&p(link))),
                ErrorKind::NotADirectory,
                "{}",
                at("rmdir")
            );
            for attrs in [
                SetAttr {
                    mode: Some(0o777),
                    ..SetAttr::default()
                },
                SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                },
            ] {
                assert_eq!(
                    kind(plane.setattr(ctx(), &p(link), &attrs)),
                    ErrorKind::InvalidArgument,
                    "{}",
                    at("setattr")
                );
            }
            // Times apply to the link itself, never to its target.
            let t = Timestamp::new(1_234_567_890, 5).unwrap();
            let a = plane
                .setattr(
                    ctx(),
                    &p(link),
                    &SetAttr {
                        mtime: Some(t),
                        ..SetAttr::default()
                    },
                )
                .unwrap();
            assert_eq!(
                (a.kind, a.mtime),
                (FileKind::Symlink, t),
                "{}",
                at("utimens")
            );
        }
        // unlink and rename act on the link, not on the target.
        plane.unlink(&p("abs_secret")).unwrap();
        plane.rename(&p("up"), &p("sub/up2")).unwrap();
        assert_eq!(
            fs::read_link(sb.root.join("sub/up2")).unwrap(),
            Path::new("../outside")
        );
        plane.rename(&p("abs"), &p("file")).unwrap();
        assert_eq!(plane.stat(&p("file")).unwrap().kind, FileKind::Symlink);
        sb.assert_outside_unchanged();
    }
}

#[test]
fn magic_links_in_procfs_are_never_followed() {
    // A root inside procfs puts real magic links (fd/N, cwd, root, exe) below the root.
    let backend = pool();
    let held = tempfile::tempfile().unwrap();
    // /proc/self is itself a symlink, which a root may not be; use the numeric directory.
    let proc_dir = format!("/proc/{}", std::process::id());
    for policy in POLICIES {
        let plane = NativePlane::open(Path::new(&proc_dir), policy, Arc::clone(&backend)).unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&held);
        let fd_link = format!("fd/{fd}");
        for link in ["cwd", "root", "exe", fd_link.as_str()] {
            assert_eq!(
                plane.stat(&p(link)).unwrap().kind,
                FileKind::Symlink,
                "{policy:?} {link}"
            );
            for access in [Access::Read, Access::ReadWrite] {
                assert_eq!(
                    kind(plane.open_file(&p(link), access)),
                    DENIED,
                    "{policy:?} {link}"
                );
            }
            assert_eq!(kind(plane.readdir(&p(link))), DENIED, "{policy:?} {link}");
        }
        assert_eq!(kind(plane.stat(&p("root/etc"))), DENIED);
        assert_eq!(
            kind(plane.open_file(&p("root/etc/hostname"), Access::Read)),
            DENIED
        );
        assert_eq!(
            kind(plane.create(&p("root/tmp/nerofs-escape"), 0o600)),
            DENIED
        );
        assert_eq!(kind(plane.create(&p("cwd/nerofs-escape"), 0o600)), DENIED);
        assert!(!plane.readdir(&p("fd")).unwrap().is_empty());
    }
}

#[test]
fn hostile_paths_never_reach_outside_with_data_operations() {
    // Write through every handle the plane hands out; the bytes land only inside the root.
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        for (i, path) in ["file", "sub/file", "new", "sub/new"].iter().enumerate() {
            let f = match plane.open_file(&p(path), Access::ReadWrite) {
                Ok(f) => f,
                Err(_) => plane.create(&p(path), 0o600).unwrap(),
            };
            plane
                .write(ctx(), &f, 0, vec![b'X'; 32])
                .unwrap()
                .wait()
                .unwrap();
            plane
                .set_len(ctx(), &f, u64::try_from(i).unwrap())
                .unwrap()
                .wait()
                .unwrap();
        }
        sb.assert_outside_unchanged();
    }
}
