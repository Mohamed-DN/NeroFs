// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for path confinement (WP-1.4c, ROADMAP A9, THREAT_MODEL TM-PT-07, gate G5).
//!
//! 1. Any byte string either becomes a `RelPath` that satisfies every invariant (no NUL, not
//!    absolute, no empty, `.` or `..` component, bounded lengths) or is refused.
//! 2. The input is also read as a list of plane operations (create, open, write, mkdir, rmdir,
//!    unlink, rename, stat, readdir, setattr) on a real `root/` full of hostile symlinks (relative
//!    and absolute escapes, loops, `/proc/self/...` magic links) under the resolver picked by the
//!    first byte. After every input, nothing outside `root/` may have changed.

#![no_main]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nerofs_core::id::DatasetId;
use nerofs_core::time::Timestamp;
use nerofs_storage::path::{NAME_MAX, PATH_MAX};
use nerofs_storage::{
    Access, BlockingPool, BlockingPoolConfig, IoBackend, IoClass, IoContext, NativePlane, RelPath,
    ResolvePolicy, SetAttr, SyncKind,
};

const MAX_OPS: usize = 16;

type Entry = (u32, u64, i64, i64, i64, i64, Vec<u8>);

struct Sandbox {
    base: PathBuf,
    root: PathBuf,
    outside: PathBuf,
    outside_dir: fs::File,
    snapshot: (Vec<OsString>, BTreeMap<PathBuf, Entry>),
    backend: Arc<dyn IoBackend>,
}

fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Entry>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let m = fs::symlink_metadata(&path).unwrap();
        let content = if m.file_type().is_symlink() {
            fs::read_link(&path)
                .unwrap()
                .as_os_str()
                .as_bytes()
                .to_vec()
        } else if m.is_file() {
            fs::read(&path).unwrap()
        } else {
            Vec::new()
        };
        out.insert(
            path.clone(),
            (
                m.mode(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
                content,
            ),
        );
        if m.is_dir() {
            walk(&path, out);
        }
    }
}

impl Sandbox {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!("nerofs-fuzz-storage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let outside = base.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), b"top secret").unwrap();
        fs::create_dir(outside.join("dir")).unwrap();
        fs::write(outside.join("dir/inner"), b"inner").unwrap();
        let outside_dir = fs::File::open(&outside).unwrap();
        let backend: Arc<dyn IoBackend> =
            Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
        let mut sb = Self {
            root: base.join("root"),
            base,
            outside,
            outside_dir,
            snapshot: (Vec::new(), BTreeMap::new()),
            backend,
        };
        sb.make_root();
        sb.snapshot = sb.take_snapshot();
        sb
    }

    fn make_root(&self) {
        let r = &self.root;
        fs::create_dir(r).unwrap();
        fs::set_permissions(r, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(r.join("sub")).unwrap();
        fs::write(r.join("sub/file"), b"inside").unwrap();
        fs::write(r.join("file"), b"root file").unwrap();
        symlink("../outside", r.join("up")).unwrap();
        symlink(&self.outside, r.join("abs")).unwrap();
        symlink(self.outside.join("secret"), r.join("abs_secret")).unwrap();
        symlink("/", r.join("root_link")).unwrap();
        symlink("loop", r.join("loop")).unwrap();
        symlink("loop_b", r.join("loop_a")).unwrap();
        symlink("loop_a", r.join("loop_b")).unwrap();
        let fd = self.outside_dir.as_raw_fd();
        symlink(format!("/proc/self/fd/{fd}"), r.join("magic_fd")).unwrap();
        symlink("/proc/self/root", r.join("magic_root")).unwrap();
        symlink("/proc/self/cwd", r.join("magic_cwd")).unwrap();
        symlink("sub", r.join("inside_link")).unwrap();
        symlink(self.outside.join("new_file"), r.join("dangling_out")).unwrap();
        symlink("../../outside", r.join("sub/deep_up")).unwrap();
    }

    fn reset(&self) {
        // Restore permissions first so the whole tree can be removed.
        fn open_up(dir: &Path) {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(dir) {
                for e in entries.flatten() {
                    if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        open_up(&e.path());
                    }
                }
            }
        }
        open_up(&self.root);
        fs::remove_dir_all(&self.root).unwrap();
        self.make_root();
    }

    fn take_snapshot(&self) -> (Vec<OsString>, BTreeMap<PathBuf, Entry>) {
        let mut names: Vec<OsString> = fs::read_dir(&self.base)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        let mut tree = BTreeMap::new();
        walk(&self.outside, &mut tree);
        (names, tree)
    }
}

fn sandbox() -> &'static Sandbox {
    static SB: OnceLock<Sandbox> = OnceLock::new();
    SB.get_or_init(Sandbox::new)
}

fn check_relpath(raw: &[u8]) {
    if let Ok(p) = RelPath::new(raw) {
        let b = p.as_bytes();
        assert_eq!(b, raw);
        assert!(!b.is_empty() && b.len() <= PATH_MAX);
        assert!(!b.contains(&0));
        assert_ne!(b.first(), Some(&b'/'));
        for c in b.split(|x| *x == b'/') {
            assert!(!c.is_empty() && c.len() <= NAME_MAX);
            assert!(c != b"." && c != b"..");
        }
        let (parent, name) = p.split_last().unwrap();
        assert!(!name.is_empty() && !name.contains(&b'/'));
        assert!(parent.is_empty() || RelPath::new(parent).is_ok());
    }
}

fn run(plane: &NativePlane, op: u8, a: &[u8], b: &[u8]) {
    let ctx = IoContext::new(DatasetId::from_bytes([9; 16]), IoClass::Foreground);
    let Ok(pa) = RelPath::new(a) else { return };
    let mode = 0o700 | (u32::from(op) & 0o55);
    let _ = match op % 12 {
        0 => plane.create(&pa, 0o600).and_then(|f| {
            plane.write(ctx.clone(), &f, 0, b"fuzz".to_vec())?.wait()?;
            plane.sync(ctx, &f, SyncKind::Data)?.wait()
        }),
        1 => plane
            .open_file(&pa, Access::Read)
            .and_then(|f| plane.read(ctx, &f, 0, 64)?.wait().map(drop)),
        2 => plane.open_file(&pa, Access::ReadWrite).and_then(|f| {
            plane.write(ctx.clone(), &f, 0, b"X".to_vec())?.wait()?;
            plane.set_len(ctx, &f, 2)?.wait()
        }),
        3 => plane.mkdir(&pa, mode),
        4 => plane.rmdir(&pa),
        5 => plane.unlink(&pa),
        6 => RelPath::new(b).and_then(|pb| plane.rename(&pa, &pb)),
        7 => plane.stat(&pa).map(drop),
        8 => plane.readdir(&pa).map(drop),
        9 => plane
            .setattr(
                ctx,
                &pa,
                &SetAttr {
                    mode: Some(mode),
                    ..SetAttr::default()
                },
            )
            .map(drop),
        10 => plane
            .setattr(
                ctx,
                &pa,
                &SetAttr {
                    size: Some(1),
                    ..SetAttr::default()
                },
            )
            .map(drop),
        _ => plane
            .setattr(
                ctx,
                &pa,
                &SetAttr {
                    mtime: Some(Timestamp::UNIX_EPOCH),
                    ..SetAttr::default()
                },
            )
            .map(drop),
    };
}

fuzz_target!(|data: &[u8]| {
    check_relpath(data);
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let sb = sandbox();
    sb.reset();
    let policy = if first & 1 == 0 {
        ResolvePolicy::Openat2Only
    } else {
        ResolvePolicy::WalkOnly
    };
    let plane = NativePlane::open(&sb.root, policy, Arc::clone(&sb.backend)).unwrap();
    for chunk in rest.split(|b| *b == 0xFF).take(MAX_OPS) {
        let Some((&op, args)) = chunk.split_first() else {
            continue;
        };
        let mut parts = args.splitn(2, |b| *b == 0xFE);
        let a = parts.next().unwrap_or(&[]);
        let b = parts.next().unwrap_or(&[]);
        check_relpath(a);
        run(&plane, op, a, b);
    }
    assert_eq!(
        sb.take_snapshot(),
        sb.snapshot,
        "an operation changed something outside the root"
    );
});
