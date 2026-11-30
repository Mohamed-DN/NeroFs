// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Races: a directory swapped for a symlink to the outside, concurrently and between calls
//! (TM-PT-03 `sec_native_toctou`, TM-PT-07, acceptance criterion 4).

use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nerofs_core::ErrorKind;
use rustix::fs::{Mode, OFlags, RenameFlags};

use super::{POLICIES, Sandbox, ctx, kind, p, pool};
use crate::{Access, SetAttr};

const DENIED: ErrorKind = ErrorKind::PermissionDenied;
const ROUNDS: usize = 2_000;

#[test]
fn a_directory_swapped_for_a_symlink_concurrently_never_lets_an_operation_escape() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        fs::create_dir(sb.root.join("victim")).unwrap();
        symlink(&sb.outside, sb.root.join("swap")).unwrap();
        let plane = sb.plane(policy, Arc::clone(&backend));
        let stop = Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = Arc::clone(&stop);
            let root = rustix::fs::openat(
                rustix::fs::CWD,
                &sb.root,
                OFlags::PATH | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .unwrap();
            std::thread::spawn(move || {
                let mut swaps = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    // Atomically exchanges the real directory and the symlink to the outside.
                    rustix::fs::renameat_with(
                        &root,
                        "victim",
                        &root,
                        "swap",
                        RenameFlags::EXCHANGE,
                    )
                    .unwrap();
                    swaps += 1;
                }
                swaps
            })
        };
        let (mut ok, mut denied) = (0u64, 0u64);
        for i in 0..ROUNDS {
            let f = format!("victim/f{i}");
            let g = format!("victim/g{i}");
            let d = format!("victim/d{i}");
            let mode = SetAttr {
                mode: Some(0o644),
                ..SetAttr::default()
            };
            let results = [
                plane.create(&p(&f), 0o600).map(drop),
                plane.mkdir(&p(&d), 0o700),
                plane.stat(&p(&f)).map(drop),
                plane.open_file(&p(&f), Access::ReadWrite).map(drop),
                plane.setattr(ctx(), &p(&f), &mode).map(drop),
                plane.readdir(&p("victim")).map(|entries| {
                    for entry in entries {
                        assert!(
                            ![&b"secret"[..], b"dir", b"inner"].contains(&entry.name.as_slice()),
                            "{policy:?}: listing shows an outside name"
                        );
                    }
                }),
                // A read that escaped would find outside/secret in victim.
                {
                    let r = plane.open_file(&p("victim/secret"), Access::Read);
                    assert!(
                        r.is_err(),
                        "{policy:?}: victim/secret exists inside the root"
                    );
                    r.map(drop)
                },
                plane.rename(&p(&f), &p(&g)),
                plane.unlink(&p(&g)),
                plane.rmdir(&p(&d)),
                plane.sync_dir(&p("victim")),
            ];
            for r in results {
                match r {
                    Ok(()) => ok += 1,
                    Err(e) => {
                        assert!(
                            matches!(
                                e.kind(),
                                ErrorKind::PermissionDenied
                                    | ErrorKind::NotFound
                                    | ErrorKind::AlreadyExists
                            ),
                            "{policy:?}: unexpected {e}"
                        );
                        if e.kind() == DENIED {
                            denied += 1;
                        }
                    }
                }
            }
        }
        stop.store(true, Ordering::SeqCst);
        let swaps = swapper.join().unwrap();
        assert!(swaps > 0);
        assert!(ok > 0, "{policy:?}: no operation ever succeeded");
        assert!(denied > 0, "{policy:?}: the symlink was never seen");
        sb.assert_outside_unchanged();
    }
}

#[test]
fn a_directory_replaced_by_a_symlink_between_calls_is_refused() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        plane.mkdir(&p("d"), 0o700).unwrap();
        drop(plane.create(&p("d/a"), 0o600).unwrap());
        // Another process replaces the directory with a symlink to the outside.
        fs::rename(sb.root.join("d"), sb.root.join("d_old")).unwrap();
        symlink(&sb.outside, sb.root.join("d")).unwrap();
        assert_eq!(kind(plane.create(&p("d/b"), 0o600)), DENIED);
        assert_eq!(kind(plane.open_file(&p("d/secret"), Access::Read)), DENIED);
        assert_eq!(kind(plane.readdir(&p("d"))), DENIED);
        assert_eq!(kind(plane.unlink(&p("d/secret"))), DENIED);
        assert_eq!(kind(plane.mkdir(&p("d/dir/x"), 0o700)), DENIED);
        // And a file replaced by a symlink to an outside file.
        fs::remove_file(sb.root.join("d_old/a")).unwrap();
        symlink(sb.outside.join("secret"), sb.root.join("d_old/a")).unwrap();
        assert_eq!(
            kind(plane.open_file(&p("d_old/a"), Access::ReadWrite)),
            DENIED
        );
        assert_eq!(
            kind(plane.setattr(
                ctx(),
                &p("d_old/a"),
                &SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                }
            )),
            ErrorKind::InvalidArgument
        );
        sb.assert_outside_unchanged();
    }
}

#[test]
fn an_open_file_keeps_writing_inside_the_root_after_its_directory_is_swapped() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        plane.mkdir(&p("d"), 0o700).unwrap();
        let f = plane.create(&p("d/held"), 0o600).unwrap();
        fs::rename(sb.root.join("d"), sb.root.join("d_old")).unwrap();
        symlink(&sb.outside, sb.root.join("d")).unwrap();
        plane
            .write(ctx(), &f, 0, b"stays inside".to_vec())
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(
            fs::read(sb.root.join("d_old/held")).unwrap(),
            b"stays inside"
        );
        sb.assert_outside_unchanged();
    }
}

#[test]
fn moving_the_root_away_keeps_the_plane_on_the_original_tree() {
    let backend = pool();
    for policy in POLICIES {
        let sb = Sandbox::new();
        let plane = sb.plane(policy, Arc::clone(&backend));
        let moved = sb.base.join("root_moved");
        fs::rename(&sb.root, &moved).unwrap();
        symlink(&sb.outside, &sb.root).unwrap();
        drop(plane.create(&p("x"), 0o600).unwrap());
        assert!(fs::symlink_metadata(moved.join("x")).unwrap().is_file());
        let names: Vec<Vec<u8>> = plane
            .readdir(&crate::RelPath::root())
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&b"x".to_vec()) && names.contains(&b"sub".to_vec()));
        sb.assert_outside_tree_unchanged();
    }
}
