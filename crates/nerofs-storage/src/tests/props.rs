// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Property: random hostile operation sequences (acceptance criterion 5, WP-1.4 ruling 14).
//!
//! Two identical sandboxes, one per resolver, run the same seeded sequence. At every step both
//! must return the same outcome (the walk fallback is verified against `openat2`), and after
//! every sequence nothing outside either root may have changed.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::Timestamp;

use super::{Sandbox, ctx, pool};
use crate::path::NAME_MAX;
use crate::{Access, FileKind, NativePlane, RelPath, ResolvePolicy, SetAttr, SyncKind};

const SEQUENCES: u64 = 10_000;
const MAX_OPS: u64 = 8;

const NAMES: &[&[u8]] = &[
    b"sub",
    b"file",
    b"x",
    b"y",
    b"dir",
    b"secret",
    b"inner",
    b"up",
    b"abs",
    b"abs_secret",
    b"root_link",
    b"loop",
    b"loop_a",
    b"magic_fd",
    b"magic_root",
    b"magic_cwd",
    b"inside_link",
    b"dangling_out",
    b"deep_up",
    b"..",
    b".",
    b"",
    b"a\0b",
    b"etc",
];

fn below(rng: &mut SeededRng, n: u64) -> u64 {
    rng.next_u64().unwrap() % n
}

fn gen_path(rng: &mut SeededRng) -> Vec<u8> {
    let mut out = Vec::new();
    if below(rng, 20) == 0 {
        out.push(b'/');
    }
    let depth = 1 + below(rng, 3);
    for i in 0..depth {
        if i > 0 {
            out.push(b'/');
        }
        let pick = usize::try_from(below(rng, NAMES.len() as u64 + 1)).unwrap();
        match NAMES.get(pick) {
            Some(name) => out.extend_from_slice(name),
            None => out.extend(std::iter::repeat_n(b'n', NAME_MAX + 1)),
        }
    }
    if below(rng, 25) == 0 {
        out.push(b'/');
    }
    out
}

/// What an operation returned, without host-specific values (inode numbers, times, link sizes).
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Done,
    Data(Vec<u8>),
    Attr(FileKind, Option<u64>, u32),
    Listing(Vec<(Vec<u8>, FileKind)>),
    Failed(ErrorKind),
}

fn outcome<T>(r: nerofs_core::Result<T>, f: impl FnOnce(T) -> Outcome) -> Outcome {
    match r {
        Ok(v) => f(v),
        Err(e) => Outcome::Failed(e.kind()),
    }
}

fn run(plane: &NativePlane, root: &Path, op: u64, a: &[u8], b: &[u8], byte: u8) -> Outcome {
    let pa = match RelPath::new(a) {
        Ok(p) => p,
        Err(e) => return Outcome::Failed(e.kind()),
    };
    let done = |()| Outcome::Done;
    match op {
        0 => outcome(
            plane.create(&pa, 0o600).and_then(|f| {
                plane.write(ctx(), &f, 0, vec![byte; 3])?.wait()?;
                plane.sync(ctx(), &f, SyncKind::Data)?.wait()
            }),
            done,
        ),
        1 => outcome(
            plane
                .open_file(&pa, Access::Read)
                .and_then(|f| plane.read(ctx(), &f, 0, 64)?.wait()),
            |data| {
                // A read must return what is inside root, never what is outside (M-4).
                let host = std::fs::read(root.join(OsStr::from_bytes(a))).unwrap();
                assert!(
                    host.starts_with(&data),
                    "read returned bytes not in the root"
                );
                assert_eq!(data.len(), host.len().min(64));
                for secret in [&b"top secret"[..], b"inner"] {
                    assert!(
                        !data.windows(secret.len()).any(|w| w == secret),
                        "outside content read"
                    );
                }
                Outcome::Data(data)
            },
        ),
        2 => outcome(
            plane.open_file(&pa, Access::ReadWrite).and_then(|f| {
                plane.write(ctx(), &f, 1, vec![byte])?.wait()?;
                plane.sync(ctx(), &f, SyncKind::All)?.wait()
            }),
            done,
        ),
        3 => outcome(plane.mkdir(&pa, 0o700), done),
        4 => outcome(plane.rmdir(&pa), done),
        5 => outcome(plane.unlink(&pa), done),
        6 => match RelPath::new(b) {
            Ok(pb) => outcome(plane.rename(&pa, &pb), done),
            Err(e) => Outcome::Failed(e.kind()),
        },
        7 => outcome(plane.stat(&pa), |at| {
            let size = (at.kind == FileKind::File).then_some(at.size);
            Outcome::Attr(at.kind, size, at.mode)
        }),
        8 => outcome(plane.readdir(&pa), |entries| {
            // The listing is the host listing of the same directory inside root (M-4).
            let mut host: Vec<Vec<u8>> = std::fs::read_dir(root.join(OsStr::from_bytes(a)))
                .unwrap()
                .map(|e| e.unwrap().file_name().as_bytes().to_vec())
                .collect();
            host.sort();
            let names: Vec<Vec<u8>> = entries.iter().map(|e| e.name.clone()).collect();
            assert_eq!(
                names, host,
                "listing differs from the directory inside the root"
            );
            Outcome::Listing(entries.into_iter().map(|e| (e.name, e.kind)).collect())
        }),
        9 => {
            let attrs = match byte % 3 {
                0 => SetAttr {
                    // The owner keeps rwx, so a reset can always remove the tree.
                    mode: Some(0o700 | u32::from(byte & 0o55)),
                    ..SetAttr::default()
                },
                1 => SetAttr {
                    size: Some(u64::from(byte % 8)),
                    ..SetAttr::default()
                },
                _ => SetAttr {
                    mtime: Some(Timestamp::new(i64::from(byte), 0).unwrap()),
                    ..SetAttr::default()
                },
            };
            outcome(plane.setattr(ctx(), &pa, &attrs), |at| {
                let size = (at.kind == FileKind::File).then_some(at.size);
                Outcome::Attr(at.kind, size, at.mode)
            })
        }
        _ => outcome(plane.sync_dir(&pa), done),
    }
}

#[test]
fn random_hostile_sequences_agree_across_resolvers_and_never_escape() {
    let backend = pool();
    let a = Sandbox::new();
    let b = Sandbox::new();
    let mut rng = SeededRng::new(0x0004_0001_A9A9);
    let (mut ops, mut ok, mut denied) = (0u64, 0u64, 0u64);
    for seq in 0..SEQUENCES {
        a.reset();
        b.reset();
        let pa =
            NativePlane::open(&a.root, ResolvePolicy::Openat2Only, Arc::clone(&backend)).unwrap();
        let pb = NativePlane::open(&b.root, ResolvePolicy::WalkOnly, Arc::clone(&backend)).unwrap();
        let steps = 1 + below(&mut rng, MAX_OPS);
        for step in 0..steps {
            let op = below(&mut rng, 11);
            let x = gen_path(&mut rng);
            let y = gen_path(&mut rng);
            let byte = u8::try_from(below(&mut rng, 256)).unwrap();
            let left = run(&pa, &a.root, op, &x, &y, byte);
            let right = run(&pb, &b.root, op, &x, &y, byte);
            assert_eq!(
                left,
                right,
                "seq {seq} step {step} op {op} {:?} {:?}",
                String::from_utf8_lossy(&x),
                String::from_utf8_lossy(&y)
            );
            ops += 1;
            match left {
                Outcome::Failed(ErrorKind::PermissionDenied) => denied += 1,
                Outcome::Failed(_) => {}
                _ => ok += 1,
            }
        }
        a.assert_outside_unchanged();
        b.assert_outside_unchanged();
    }
    assert!(ops >= SEQUENCES);
    assert!(ok > 0 && denied > 0, "ok {ok} denied {denied} of {ops}");
    eprintln!(
        "property: {SEQUENCES} sequences, {ops} operations, {ok} succeeded, {denied} refused as escapes"
    );
}
