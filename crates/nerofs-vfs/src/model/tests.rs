// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests of the reference model: one per row of WP-1.5 §7.2 (with precedence), one per row of
//! §7.3 (with `ManualClock`), the rename cases of §8.4, determinism and self-consistency.

use std::collections::BTreeSet;
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::error::ErrorKind as K;
use nerofs_core::id::InodeId;
use nerofs_core::rand::SeededRng;
use nerofs_core::time::{Clock, ManualClock, Timestamp};

use super::{
    Attr, FileType, MAX_FILE_SIZE, MAX_IO, MAX_READDIR, MResult, Model, Op, Outcome, SetAttr,
    apply, generate_op,
};

const ROOT: InodeId = InodeId::ROOT;
const T0_SECS: i64 = 1_000;

fn id(raw: u64) -> InodeId {
    InodeId::new(raw).unwrap()
}

fn ts(secs: i64) -> Timestamp {
    Timestamp::new(secs, 0).unwrap()
}

/// A model with a manual clock that starts at 1 000 s and ticks one second before each helper
/// operation, so every effect of §7.3 shows as a distinct time.
struct Fx {
    m: Model,
    c: ManualClock,
}

impl Fx {
    fn new() -> Self {
        let c = ManualClock::new(T0_SECS * 1_000_000_000);
        let m = Model::new(&c);
        Self { m, c }
    }

    /// Advances the clock by one second and returns the new time.
    fn tick(&self) -> Timestamp {
        self.c.advance(Duration::from_secs(1));
        self.c.now()
    }

    fn create(&mut self, dir: InodeId, name: &[u8]) -> Attr {
        self.tick();
        self.m.create(dir, name, 0o644, 0, 0, &self.c).unwrap()
    }

    fn mkdir(&mut self, dir: InodeId, name: &[u8]) -> Attr {
        self.tick();
        self.m.mkdir(dir, name, 0o755, 0, 0, &self.c).unwrap()
    }

    fn write(&mut self, ino: InodeId, offset: u64, data: &[u8]) -> u32 {
        self.tick();
        self.m
            .write(ino, offset, data, Durability::LocalDurable, &self.c)
            .unwrap()
    }

    fn attr(&self, ino: InodeId) -> Attr {
        self.m.getattr(ino).unwrap()
    }

    fn ok(&self) {
        self.m.check_invariants().unwrap();
    }
}

fn kind<T: std::fmt::Debug>(r: MResult<T>) -> K {
    r.unwrap_err()
}

// ---------------------------------------------------------------------------------------------
// §7.1 name rules
// ---------------------------------------------------------------------------------------------

#[test]
fn name_rules_apply_in_order() {
    let mut fx = Fx::new();
    let long = vec![b'x'; 256];
    let max = vec![b'x'; 255];
    // 1 empty, 2 too long, 3 NUL or slash.
    assert_eq!(kind(fx.m.lookup(ROOT, b"")), K::InvalidArgument);
    assert_eq!(kind(fx.m.lookup(ROOT, &long)), K::NameTooLong);
    assert_eq!(kind(fx.m.lookup(ROOT, b"a\0b")), K::InvalidArgument);
    assert_eq!(kind(fx.m.lookup(ROOT, b"a/b")), K::InvalidArgument);
    // Rule 2 comes before rule 3.
    let mut long_nul = long.clone();
    long_nul.push(0);
    assert_eq!(kind(fx.m.lookup(ROOT, &long_nul)), K::NameTooLong);
    // 255 bytes is fine.
    assert_eq!(kind(fx.m.lookup(ROOT, &max)), K::NotFound);
    fx.tick();
    assert!(fx.m.create(ROOT, &max, 0o644, 0, 0, &fx.c).is_ok());
    assert_eq!(
        fx.m.lookup(ROOT, &max).unwrap().file_type,
        FileType::Regular
    );
    // Rule 4: only lookup resolves . and ..
    for op_name in [b".".as_slice(), b"..".as_slice()] {
        assert_eq!(
            kind(fx.m.create(ROOT, op_name, 0o644, 0, 0, &fx.c)),
            K::InvalidArgument
        );
        assert_eq!(
            kind(fx.m.mkdir(ROOT, op_name, 0o755, 0, 0, &fx.c)),
            K::InvalidArgument
        );
        assert_eq!(kind(fx.m.unlink(ROOT, op_name, &fx.c)), K::InvalidArgument);
        assert_eq!(kind(fx.m.rmdir(ROOT, op_name, &fx.c)), K::InvalidArgument);
        assert_eq!(
            kind(fx.m.readdir(ROOT, Some(op_name), 10)),
            K::InvalidArgument
        );
        assert_eq!(
            kind(fx.m.rename(ROOT, op_name, ROOT, b"z", &fx.c)),
            K::InvalidArgument
        );
        assert_eq!(
            kind(fx.m.rename(ROOT, &max, ROOT, op_name, &fx.c)),
            K::InvalidArgument
        );
    }
    // Rule 5: non-UTF-8 is refused for new names only.
    let bad = b"\xff\xfe";
    assert_eq!(
        kind(fx.m.create(ROOT, bad, 0o644, 0, 0, &fx.c)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.mkdir(ROOT, bad, 0o755, 0, 0, &fx.c)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.rename(ROOT, &max, ROOT, bad, &fx.c)),
        K::InvalidArgument
    );
    assert_eq!(kind(fx.m.lookup(ROOT, bad)), K::NotFound);
    assert_eq!(kind(fx.m.unlink(ROOT, bad, &fx.c)), K::NotFound);
    assert_eq!(kind(fx.m.rmdir(ROOT, bad, &fx.c)), K::NotFound);
    assert_eq!(kind(fx.m.rename(ROOT, bad, ROOT, b"z", &fx.c)), K::NotFound);
    // A readdir cursor is a name shape: bad shapes are InvalidArgument, even too long ones.
    assert_eq!(kind(fx.m.readdir(ROOT, Some(b""), 10)), K::InvalidArgument);
    assert_eq!(
        kind(fx.m.readdir(ROOT, Some(&long), 10)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.readdir(ROOT, Some(b"a/b"), 10)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.readdir(ROOT, Some(b"a\0"), 10)),
        K::InvalidArgument
    );
    assert!(fx.m.readdir(ROOT, Some(bad), 10).is_ok());
    fx.ok();
}

#[test]
fn lookup_dot_and_dotdot() {
    let mut fx = Fx::new();
    let d = fx.mkdir(ROOT, b"d");
    let e = fx.mkdir(d.ino, b"e");
    assert_eq!(fx.m.lookup(e.ino, b".").unwrap().ino, e.ino);
    assert_eq!(fx.m.lookup(e.ino, b"..").unwrap().ino, d.ino);
    assert_eq!(fx.m.lookup(d.ino, b"..").unwrap().ino, ROOT);
    assert_eq!(fx.m.lookup(ROOT, b".").unwrap().ino, ROOT);
    assert_eq!(
        fx.m.lookup(ROOT, b"..").unwrap().ino,
        ROOT,
        "root's parent is root"
    );
}

// ---------------------------------------------------------------------------------------------
// §7.2 per operation
// ---------------------------------------------------------------------------------------------

#[test]
fn lookup_errors_and_precedence() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    // dir missing -> Stale, before the name is looked at.
    assert_eq!(kind(fx.m.lookup(id(99), b"")), K::Stale);
    // not a directory -> NotADirectory, before the name.
    assert_eq!(kind(fx.m.lookup(f.ino, b"")), K::NotADirectory);
    assert_eq!(kind(fx.m.lookup(f.ino, b"a")), K::NotADirectory);
    // name -> InvalidArgument / NameTooLong, before absence.
    assert_eq!(kind(fx.m.lookup(ROOT, b"")), K::InvalidArgument);
    // absent -> NotFound.
    assert_eq!(kind(fx.m.lookup(ROOT, b"nope")), K::NotFound);
    assert_eq!(fx.m.lookup(ROOT, b"f").unwrap(), f);
}

#[test]
fn getattr_missing_is_stale() {
    let mut fx = Fx::new();
    assert_eq!(kind(fx.m.getattr(id(2))), K::Stale);
    let f = fx.create(ROOT, b"f");
    assert_eq!(fx.m.getattr(f.ino).unwrap(), f);
    fx.tick();
    fx.m.unlink(ROOT, b"f", &fx.c).unwrap();
    assert_eq!(
        kind(fx.m.getattr(f.ino)),
        K::Stale,
        "removed id stays stale"
    );
}

#[test]
fn create_and_mkdir_errors_and_precedence() {
    type Make = fn(&mut Model, InodeId, &[u8], u32, &dyn Clock) -> MResult<Attr>;
    let makers: [Make; 2] = [
        |m, d, n, mode, c| m.create(d, n, mode, 1, 2, c),
        |m, d, n, mode, c| m.mkdir(d, n, mode, 1, 2, c),
    ];
    for make in makers {
        let mut fx = Fx::new();
        let f = fx.create(ROOT, b"f");
        fx.mkdir(ROOT, b"d");
        let long = vec![b'x'; 256];
        let c = &fx.c as &dyn Clock;
        // dir Stale before name and mode.
        assert_eq!(kind(make(&mut fx.m, id(99), b"", 0o10000, c)), K::Stale);
        // NotADirectory before name and mode.
        assert_eq!(
            kind(make(&mut fx.m, f.ino, b"", 0o10000, c)),
            K::NotADirectory
        );
        // name before mode (NameTooLong vs InvalidArgument tells them apart).
        assert_eq!(
            kind(make(&mut fx.m, ROOT, &long, 0o10000, c)),
            K::NameTooLong
        );
        assert_eq!(
            kind(make(&mut fx.m, ROOT, b"", 0o10000, c)),
            K::InvalidArgument
        );
        // mode before AlreadyExists.
        assert_eq!(
            kind(make(&mut fx.m, ROOT, b"f", 0o10000, c)),
            K::InvalidArgument
        );
        assert_eq!(
            kind(make(&mut fx.m, ROOT, b"zz", 0o10000, c)),
            K::InvalidArgument
        );
        // exists, any type.
        assert_eq!(
            kind(make(&mut fx.m, ROOT, b"f", 0o644, c)),
            K::AlreadyExists
        );
        assert_eq!(
            kind(make(&mut fx.m, ROOT, b"d", 0o644, c)),
            K::AlreadyExists
        );
        // The boundary mode is accepted.
        assert!(make(&mut fx.m, ROOT, b"m", 0o7777, c).is_ok());
        fx.ok();
    }
}

#[test]
fn create_ids_exhausted_is_no_space_after_exists() {
    let mut fx = Fx::new();
    fx.create(ROOT, b"f");
    assert!(!fx.m.set_next_inode(id(2)), "ids are never reused");
    assert!(fx.m.set_next_inode(id(u64::MAX)));
    fx.tick();
    // An existing name is reported before the exhaustion.
    assert_eq!(
        kind(fx.m.create(ROOT, b"f", 0o644, 0, 0, &fx.c)),
        K::AlreadyExists
    );
    let last = fx.m.create(ROOT, b"last", 0o644, 0, 0, &fx.c).unwrap();
    assert_eq!(last.ino, id(u64::MAX));
    assert_eq!(fx.m.next_inode(), None);
    assert_eq!(
        kind(fx.m.create(ROOT, b"x", 0o644, 0, 0, &fx.c)),
        K::NoSpace
    );
    assert_eq!(kind(fx.m.mkdir(ROOT, b"x", 0o755, 0, 0, &fx.c)), K::NoSpace);
    assert_eq!(kind(fx.m.lookup(ROOT, b"x")), K::NotFound);
    fx.m.check_invariants().unwrap();
}

#[test]
fn read_errors_and_precedence() {
    let mut fx = Fx::new();
    let d = fx.mkdir(ROOT, b"d");
    let f = fx.create(ROOT, b"f");
    fx.write(f.ino, 0, b"hello");
    assert_eq!(kind(fx.m.read(id(99), 0, 10)), K::Stale);
    assert_eq!(kind(fx.m.read(id(99), 0, MAX_IO + 1)), K::Stale);
    assert_eq!(kind(fx.m.read(d.ino, 0, 10)), K::IsADirectory);
    assert_eq!(kind(fx.m.read(d.ino, 0, MAX_IO + 1)), K::IsADirectory);
    assert_eq!(kind(fx.m.read(f.ino, 0, MAX_IO + 1)), K::InvalidArgument);
    assert_eq!(fx.m.read(f.ino, 0, MAX_IO).unwrap(), b"hello");
    assert_eq!(fx.m.read(f.ino, 1, 3).unwrap(), b"ell");
    assert_eq!(fx.m.read(f.ino, 3, 100).unwrap(), b"lo");
    assert!(
        fx.m.read(f.ino, 5, 10).unwrap().is_empty(),
        "offset == size"
    );
    assert!(fx.m.read(f.ino, 6, 10).unwrap().is_empty(), "offset > size");
    assert!(fx.m.read(f.ino, u64::MAX, 10).unwrap().is_empty());
    assert!(fx.m.read(f.ino, 0, 0).unwrap().is_empty());
}

#[test]
fn write_errors_and_precedence() {
    let mut fx = Fx::new();
    let d = fx.mkdir(ROOT, b"d");
    let f = fx.create(ROOT, b"f");
    fx.tick();
    let c = &fx.c as &dyn Clock;
    // Unsupported class comes before Stale.
    for class in [Durability::ReplicatedDurable, Durability::RemoteDurable] {
        assert_eq!(kind(fx.m.write(id(99), 0, b"x", class, c)), K::Unsupported);
        assert_eq!(kind(fx.m.write(f.ino, 0, b"x", class, c)), K::Unsupported);
    }
    for class in [Durability::Volatile, Durability::LocalDurable] {
        assert_eq!(kind(fx.m.write(id(99), 0, b"x", class, c)), K::Stale);
    }
    // IsADirectory before the length checks.
    let big = vec![0u8; usize::try_from(MAX_IO).unwrap() + 1];
    assert_eq!(
        kind(fx.m.write(d.ino, 0, &big, Durability::Volatile, c)),
        K::IsADirectory
    );
    assert_eq!(
        kind(fx.m.write(d.ino, 0, b"", Durability::Volatile, c)),
        K::IsADirectory
    );
    // len > MAX_IO.
    assert_eq!(
        kind(fx.m.write(f.ino, 0, &big, Durability::Volatile, c)),
        K::InvalidArgument
    );
    // offset + len > MAX_FILE_SIZE, including u64 overflow.
    assert_eq!(
        kind(fx.m.write(f.ino, MAX_FILE_SIZE, b"x", Durability::Volatile, c)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.write(f.ino, MAX_FILE_SIZE - 1, b"xy", Durability::Volatile, c)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.write(f.ino, u64::MAX, b"x", Durability::Volatile, c)),
        K::InvalidArgument
    );
    // Even an empty write past the maximum offset is out of range.
    assert_eq!(
        kind(fx.m.write(f.ino, MAX_FILE_SIZE + 1, b"", Durability::Volatile, c)),
        K::InvalidArgument
    );
    // Failed writes changed nothing.
    assert_eq!(fx.attr(f.ino), f);
    // A write exactly MAX_IO long is accepted.
    let exact = vec![7u8; usize::try_from(MAX_IO).unwrap()];
    assert_eq!(
        fx.m.write(f.ino, 0, &exact, Durability::Volatile, c)
            .unwrap(),
        MAX_IO
    );
    assert_eq!(fx.attr(f.ino).size, u64::from(MAX_IO));
    fx.ok();
}

#[test]
fn write_extends_with_zero_hole_and_overwrites() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    assert_eq!(fx.write(f.ino, 4, b"ab"), 2);
    assert_eq!(fx.m.read(f.ino, 0, 100).unwrap(), b"\0\0\0\0ab");
    fx.write(f.ino, 1, b"XY");
    assert_eq!(fx.m.read(f.ino, 0, 100).unwrap(), b"\0XY\0ab");
    fx.write(f.ino, 5, b"cdef");
    assert_eq!(fx.m.read(f.ino, 0, 100).unwrap(), b"\0XY\0acdef");
    assert_eq!(fx.attr(f.ino).size, 9);
}

#[test]
fn setattr_errors_and_precedence() {
    let mut fx = Fx::new();
    let d = fx.mkdir(ROOT, b"d");
    let f = fx.create(ROOT, b"f");
    fx.tick();
    let c = &fx.c as &dyn Clock;
    let sz = |s: u64| SetAttr {
        size: Some(s),
        ..SetAttr::default()
    };
    let md = |m: u32| SetAttr {
        mode: Some(m),
        ..SetAttr::default()
    };
    // Stale first.
    assert_eq!(kind(fx.m.setattr(id(99), md(0o10000), c)), K::Stale);
    // mode > 0o7777 before size-on-directory.
    let both = SetAttr {
        size: Some(1),
        mode: Some(0o10000),
        ..SetAttr::default()
    };
    assert_eq!(kind(fx.m.setattr(d.ino, both, c)), K::InvalidArgument);
    assert_eq!(
        kind(fx.m.setattr(f.ino, md(0o10000), c)),
        K::InvalidArgument
    );
    // size on a directory -> IsADirectory, before the size limit.
    assert_eq!(kind(fx.m.setattr(d.ino, sz(1), c)), K::IsADirectory);
    assert_eq!(kind(fx.m.setattr(d.ino, sz(0), c)), K::IsADirectory);
    assert_eq!(
        kind(fx.m.setattr(d.ino, sz(MAX_FILE_SIZE + 1), c)),
        K::IsADirectory
    );
    // size > MAX_FILE_SIZE.
    assert_eq!(
        kind(fx.m.setattr(f.ino, sz(MAX_FILE_SIZE + 1), c)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.setattr(f.ino, sz(u64::MAX), c)),
        K::InvalidArgument
    );
    // mode on a directory is fine.
    assert!(fx.m.setattr(d.ino, md(0o700), c).is_ok());
    fx.ok();
}

#[test]
fn unlink_errors_and_precedence() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    fx.mkdir(ROOT, b"d");
    fx.tick();
    let c = &fx.c as &dyn Clock;
    assert_eq!(kind(fx.m.unlink(id(99), b"", c)), K::Stale);
    assert_eq!(kind(fx.m.unlink(f.ino, b"", c)), K::NotADirectory);
    assert_eq!(kind(fx.m.unlink(ROOT, b"", c)), K::InvalidArgument);
    assert_eq!(kind(fx.m.unlink(ROOT, &[b'x'; 256], c)), K::NameTooLong);
    assert_eq!(kind(fx.m.unlink(ROOT, b"nope", c)), K::NotFound);
    assert_eq!(kind(fx.m.unlink(ROOT, b"d", c)), K::IsADirectory);
    assert!(fx.m.unlink(ROOT, b"f", c).is_ok());
    assert_eq!(kind(fx.m.getattr(f.ino)), K::Stale);
    fx.ok();
}

#[test]
fn rmdir_errors_and_precedence() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    let d = fx.mkdir(ROOT, b"d");
    fx.create(d.ino, b"inner");
    fx.mkdir(ROOT, b"e");
    fx.tick();
    let c = &fx.c as &dyn Clock;
    assert_eq!(kind(fx.m.rmdir(id(99), b"", c)), K::Stale);
    assert_eq!(kind(fx.m.rmdir(f.ino, b"", c)), K::NotADirectory);
    assert_eq!(kind(fx.m.rmdir(ROOT, b"..", c)), K::InvalidArgument);
    assert_eq!(kind(fx.m.rmdir(ROOT, b"nope", c)), K::NotFound);
    assert_eq!(kind(fx.m.rmdir(ROOT, b"f", c)), K::NotADirectory);
    assert_eq!(kind(fx.m.rmdir(ROOT, b"d", c)), K::DirectoryNotEmpty);
    assert!(fx.m.rmdir(ROOT, b"e", c).is_ok());
    fx.m.unlink(d.ino, b"inner", c).unwrap();
    assert!(fx.m.rmdir(ROOT, b"d", c).is_ok());
    fx.ok();
}

#[test]
fn rename_errors_and_precedence() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    let d = fx.mkdir(ROOT, b"d");
    fx.tick();
    let c = &fx.c as &dyn Clock;
    // Source dir first, then destination dir; Stale / NotADirectory before any name check.
    assert_eq!(kind(fx.m.rename(id(98), b"", id(99), b"", c)), K::Stale);
    assert_eq!(kind(fx.m.rename(id(98), b"f", ROOT, b"g", c)), K::Stale);
    assert_eq!(kind(fx.m.rename(ROOT, b"f", id(99), b"g", c)), K::Stale);
    assert_eq!(
        kind(fx.m.rename(f.ino, b"", id(99), b"", c)),
        K::NotADirectory
    );
    assert_eq!(
        kind(fx.m.rename(ROOT, b"", f.ino, b"", c)),
        K::NotADirectory
    );
    assert_eq!(
        kind(fx.m.rename(f.ino, b"x", d.ino, b"y", c)),
        K::NotADirectory
    );
    // Source name before destination name (NameTooLong vs InvalidArgument tells them apart).
    let long = vec![b'x'; 256];
    assert_eq!(
        kind(fx.m.rename(ROOT, b"", ROOT, &long, c)),
        K::InvalidArgument
    );
    assert_eq!(kind(fx.m.rename(ROOT, &long, ROOT, b"", c)), K::NameTooLong);
    // Names before source absence; absence before everything else.
    assert_eq!(
        kind(fx.m.rename(ROOT, b"nope", ROOT, b"", c)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.rename(ROOT, b"nope", ROOT, b"nope", c)),
        K::NotFound
    );
    assert_eq!(
        kind(fx.m.rename(ROOT, b"nope", d.ino, b"f", c)),
        K::NotFound
    );
    // Same directory and name is Ok, once the source exists.
    assert!(fx.m.rename(ROOT, b"f", ROOT, b"f", c).is_ok());
    assert!(fx.m.rename(ROOT, b"d", ROOT, b"d", c).is_ok());
    // Descendant check comes before the destination-kind checks.
    assert_eq!(
        kind(fx.m.rename(ROOT, b"d", d.ino, b"f", c)),
        K::InvalidArgument
    );
    fx.ok();
}

#[test]
fn readdir_errors_and_paging() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    assert_eq!(kind(fx.m.readdir(id(99), None, 0)), K::Stale);
    assert_eq!(kind(fx.m.readdir(f.ino, None, 0)), K::NotADirectory);
    assert_eq!(kind(fx.m.readdir(ROOT, None, 0)), K::InvalidArgument);
    assert_eq!(
        kind(fx.m.readdir(ROOT, None, MAX_READDIR + 1)),
        K::InvalidArgument
    );
    assert_eq!(kind(fx.m.readdir(ROOT, Some(b""), 5)), K::InvalidArgument);
    assert!(fx.m.readdir(ROOT, None, MAX_READDIR).is_ok());

    // Order is byte order, regardless of creation order.
    let mut fx = Fx::new();
    for name in [&b"b"[..], b"B", b"a", b"ab", b"\xc3\xa9", b"A", b"aa"] {
        if std::str::from_utf8(name).is_ok() {
            fx.create(ROOT, name);
        }
    }
    let page = fx.m.readdir(ROOT, None, 100).unwrap();
    let names: Vec<&[u8]> = page.entries.iter().map(|e| e.name.as_slice()).collect();
    assert_eq!(
        names,
        [&b"A"[..], b"B", b"a", b"aa", b"ab", b"b", b"\xc3\xa9"]
    );
    assert_eq!(page.next, None, "fewer entries than the limit: no cursor");

    // Paging: next = last name when `limit` entries were returned (also when none follow).
    let p1 = fx.m.readdir(ROOT, None, 3).unwrap();
    assert_eq!(p1.entries.len(), 3);
    assert_eq!(p1.next.as_deref(), Some(&b"a"[..]));
    let p2 = fx.m.readdir(ROOT, p1.next.as_deref(), 3).unwrap();
    assert_eq!(p2.next.as_deref(), Some(&b"b"[..]));
    let p3 = fx.m.readdir(ROOT, p2.next.as_deref(), 3).unwrap();
    assert_eq!(p3.entries.len(), 1);
    assert_eq!(p3.next, None);
    let exact = fx.m.readdir(ROOT, None, 7).unwrap();
    assert_eq!(exact.next.as_deref(), Some(&b"\xc3\xa9"[..]));
    let after_last = fx.m.readdir(ROOT, exact.next.as_deref(), 7).unwrap();
    assert!(after_last.entries.is_empty());
    assert_eq!(after_last.next, None);

    // A cursor whose entry was removed keeps working.
    fx.tick();
    fx.m.unlink(ROOT, b"aa", &fx.c).unwrap();
    let p = fx.m.readdir(ROOT, Some(b"aa"), 10).unwrap();
    assert_eq!(
        p.entries.first().map(|e| e.name.as_slice()),
        Some(&b"ab"[..])
    );

    // Types come with the entries.
    let d = fx.mkdir(ROOT, b"dir");
    let page = fx.m.readdir(ROOT, Some(b"b"), 1).unwrap();
    assert_eq!(page.entries.first().map(|e| e.ino), Some(d.ino));
    assert_eq!(
        page.entries.first().map(|e| e.file_type),
        Some(FileType::Directory)
    );
}

#[test]
fn readdir_max_page_is_1024() {
    let mut fx = Fx::new();
    for i in 0..1030 {
        fx.create(ROOT, format!("f{i:04}").as_bytes());
    }
    let p1 = fx.m.readdir(ROOT, None, MAX_READDIR).unwrap();
    assert_eq!(p1.entries.len(), 1024);
    let p2 = fx.m.readdir(ROOT, p1.next.as_deref(), MAX_READDIR).unwrap();
    assert_eq!(p2.entries.len(), 6);
    assert_eq!(p2.next, None);
    assert_eq!(fx.attr(ROOT).size, 1030);
}

#[test]
fn sync_succeeds() {
    let fx = Fx::new();
    assert!(fx.m.sync().is_ok());
}

// ---------------------------------------------------------------------------------------------
// §7.3 attribute effects
// ---------------------------------------------------------------------------------------------

#[test]
fn attrs_of_the_root() {
    let fx = Fx::new();
    let r = fx.attr(ROOT);
    assert_eq!(r.ino, ROOT);
    assert_eq!(r.file_type, FileType::Directory);
    assert_eq!((r.size, r.nlink, r.change), (0, 2, 1));
    assert_eq!(r.parent, Some(ROOT));
    for t in [r.atime, r.mtime, r.ctime, r.btime] {
        assert_eq!(t, ts(T0_SECS));
    }
}

#[test]
fn attr_effects_create() {
    let mut fx = Fx::new();
    let before = fx.attr(ROOT);
    let a = fx.create(ROOT, b"f");
    let t = fx.c.now();
    assert_eq!(a.file_type, FileType::Regular);
    assert_eq!((a.size, a.nlink, a.change, a.parent), (0, 1, 1, None));
    assert_eq!((a.mode, a.uid, a.gid), (0o644, 0, 0));
    for x in [a.atime, a.mtime, a.ctime, a.btime] {
        assert_eq!(x, t);
    }
    let r = fx.attr(ROOT);
    assert_eq!((r.mtime, r.ctime), (t, t));
    assert_eq!(r.size, before.size + 1);
    assert_eq!(r.change, before.change + 1);
    assert_eq!(r.nlink, before.nlink);
    assert_eq!((r.atime, r.btime), (before.atime, before.btime));
    assert_eq!(fx.m.lookup(ROOT, b"f").unwrap(), a);
}

#[test]
fn attr_effects_mkdir() {
    let mut fx = Fx::new();
    let before = fx.attr(ROOT);
    fx.tick();
    let a = fx.m.mkdir(ROOT, b"d", 0o750, 7, 8, &fx.c).unwrap();
    let t = fx.c.now();
    assert_eq!(a.file_type, FileType::Directory);
    assert_eq!((a.size, a.nlink, a.change, a.parent), (0, 2, 1, Some(ROOT)));
    assert_eq!((a.mode, a.uid, a.gid), (0o750, 7, 8));
    for x in [a.atime, a.mtime, a.ctime, a.btime] {
        assert_eq!(x, t);
    }
    let r = fx.attr(ROOT);
    assert_eq!((r.mtime, r.ctime), (t, t));
    assert_eq!(r.size, before.size + 1);
    assert_eq!(r.change, before.change + 1);
    assert_eq!(r.nlink, before.nlink + 1);
}

#[test]
fn attr_effects_write() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    let root_before = fx.attr(ROOT);
    fx.write(f.ino, 3, b"ab");
    let t1 = fx.c.now();
    let a = fx.attr(f.ino);
    assert_eq!(a.size, 5);
    assert_eq!((a.mtime, a.ctime), (t1, t1));
    assert_eq!(a.change, f.change + 1);
    assert_eq!((a.atime, a.btime), (f.atime, f.btime));
    assert_eq!(
        fx.attr(ROOT),
        root_before,
        "parents are not touched by write"
    );
    // A write inside the file keeps the size.
    fx.write(f.ino, 0, b"z");
    let t2 = fx.c.now();
    let b = fx.attr(f.ino);
    assert_eq!(b.size, 5);
    assert_eq!((b.mtime, b.ctime), (t2, t2));
    assert_eq!(b.change, a.change + 1);
    // An empty write is not a change at all.
    fx.tick();
    assert_eq!(
        fx.m.write(f.ino, 100, b"", Durability::LocalDurable, &fx.c)
            .unwrap(),
        0
    );
    assert_eq!(fx.attr(f.ino), b);
}

#[test]
fn attr_effects_setattr() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    fx.write(f.ino, 0, b"abcdef");
    let w = fx.attr(f.ino);

    // Truncate: size changes, mtime = ctime = now, change + 1.
    let t = fx.tick();
    let a =
        fx.m.setattr(
            f.ino,
            SetAttr {
                size: Some(2),
                ..SetAttr::default()
            },
            &fx.c,
        )
        .unwrap();
    assert_eq!(a.size, 2);
    assert_eq!((a.mtime, a.ctime), (t, t));
    assert_eq!(a.change, w.change + 1);
    assert_eq!(fx.m.read(f.ino, 0, 10).unwrap(), b"ab");

    // Extend with zeros.
    let t = fx.tick();
    let a2 =
        fx.m.setattr(
            f.ino,
            SetAttr {
                size: Some(4),
                ..SetAttr::default()
            },
            &fx.c,
        )
        .unwrap();
    assert_eq!((a2.size, a2.mtime, a2.ctime), (4, t, t));
    assert_eq!(fx.m.read(f.ino, 0, 10).unwrap(), b"ab\0\0");

    // Size and an explicit mtime: the given mtime wins, ctime is still now.
    let t = fx.tick();
    let a3 =
        fx.m.setattr(
            f.ino,
            SetAttr {
                size: Some(1),
                mtime: Some(ts(5)),
                ..SetAttr::default()
            },
            &fx.c,
        )
        .unwrap();
    assert_eq!((a3.size, a3.mtime, a3.ctime), (1, ts(5), t));
    assert_eq!(a3.change, a2.change + 1);

    // Mode only: ctime = now, mtime untouched.
    let t = fx.tick();
    let a4 =
        fx.m.setattr(
            f.ino,
            SetAttr {
                mode: Some(0o600),
                ..SetAttr::default()
            },
            &fx.c,
        )
        .unwrap();
    assert_eq!((a4.mode, a4.mtime, a4.ctime), (0o600, ts(5), t));
    assert_eq!(a4.change, a3.change + 1);
    assert_eq!(a4.size, 1);

    // atime only.
    let t = fx.tick();
    let a5 =
        fx.m.setattr(
            f.ino,
            SetAttr {
                atime: Some(ts(9)),
                ..SetAttr::default()
            },
            &fx.c,
        )
        .unwrap();
    assert_eq!((a5.atime, a5.mtime, a5.ctime), (ts(9), ts(5), t));
    assert_eq!(a5.change, a4.change + 1);

    // A size equal to the current size is not a size change: mtime stays, ctime moves.
    let t = fx.tick();
    let a6 =
        fx.m.setattr(
            f.ino,
            SetAttr {
                size: Some(1),
                ..SetAttr::default()
            },
            &fx.c,
        )
        .unwrap();
    assert_eq!((a6.mtime, a6.ctime), (ts(5), t));
    assert_eq!(a6.change, a5.change + 1);

    // No field at all: no change.
    fx.tick();
    let a7 = fx.m.setattr(f.ino, SetAttr::default(), &fx.c).unwrap();
    assert_eq!(a7, a6);
    assert_eq!(fx.attr(f.ino), a6);

    // The same on a directory (mode and times, no size).
    let d = fx.mkdir(ROOT, b"d");
    let t = fx.tick();
    let da =
        fx.m.setattr(
            d.ino,
            SetAttr {
                mode: Some(0o700),
                mtime: Some(ts(3)),
                ..SetAttr::default()
            },
            &fx.c,
        )
        .unwrap();
    assert_eq!(
        (da.mode, da.mtime, da.ctime, da.change),
        (0o700, ts(3), t, d.change + 1)
    );
    fx.ok();
}

#[test]
fn attr_effects_unlink_and_rmdir() {
    let mut fx = Fx::new();
    fx.create(ROOT, b"f");
    let d = fx.mkdir(ROOT, b"d");
    let e = fx.mkdir(d.ino, b"e");
    let f2 = fx.create(d.ino, b"g");
    let r0 = fx.attr(ROOT);
    let d0 = fx.attr(d.ino);

    let t = fx.tick();
    fx.m.unlink(ROOT, b"f", &fx.c).unwrap();
    let r1 = fx.attr(ROOT);
    assert_eq!((r1.mtime, r1.ctime), (t, t));
    assert_eq!(
        (r1.size, r1.nlink, r1.change),
        (r0.size - 1, r0.nlink, r0.change + 1)
    );
    assert_eq!(kind(fx.m.lookup(ROOT, b"f")), K::NotFound);

    let t = fx.tick();
    fx.m.unlink(d.ino, b"g", &fx.c).unwrap();
    assert_eq!(kind(fx.m.getattr(f2.ino)), K::Stale);
    let d1 = fx.attr(d.ino);
    assert_eq!(
        (d1.mtime, d1.ctime, d1.size, d1.change),
        (t, t, d0.size - 1, d0.change + 1)
    );

    let t = fx.tick();
    fx.m.rmdir(d.ino, b"e", &fx.c).unwrap();
    assert_eq!(kind(fx.m.getattr(e.ino)), K::Stale);
    let d2 = fx.attr(d.ino);
    assert_eq!((d2.mtime, d2.ctime), (t, t));
    assert_eq!((d2.size, d2.nlink, d2.change), (0, 2, d1.change + 1));
    let r2 = fx.attr(ROOT);
    assert_eq!(r2.nlink, r1.nlink, "rmdir below d does not touch the root");

    let t = fx.tick();
    fx.m.rmdir(ROOT, b"d", &fx.c).unwrap();
    let r3 = fx.attr(ROOT);
    assert_eq!((r3.mtime, r3.ctime, r3.size, r3.nlink), (t, t, 0, 2));
    assert_eq!(r3.change, r2.change + 1);
    fx.ok();
}

#[test]
fn attr_effects_rename_same_dir() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    let g = fx.create(ROOT, b"g");
    let r0 = fx.attr(ROOT);

    // Plain rename within a directory: size unchanged, one change of the directory.
    let t = fx.tick();
    fx.m.rename(ROOT, b"f", ROOT, b"h", &fx.c).unwrap();
    let r1 = fx.attr(ROOT);
    assert_eq!(
        (r1.mtime, r1.ctime, r1.size, r1.nlink),
        (t, t, r0.size, r0.nlink)
    );
    assert_eq!(r1.change, r0.change + 1);
    let moved = fx.attr(f.ino);
    assert_eq!(
        (moved.ctime, moved.mtime, moved.change),
        (t, f.mtime, f.change + 1)
    );
    assert_eq!(fx.m.lookup(ROOT, b"h").unwrap().ino, f.ino);
    assert_eq!(kind(fx.m.lookup(ROOT, b"f")), K::NotFound);

    // Replacing a file in the same directory: size - 1, replaced inode gone.
    let t = fx.tick();
    fx.m.rename(ROOT, b"h", ROOT, b"g", &fx.c).unwrap();
    let r2 = fx.attr(ROOT);
    assert_eq!((r2.mtime, r2.ctime, r2.size), (t, t, r1.size - 1));
    assert_eq!(r2.change, r1.change + 1);
    assert_eq!(kind(fx.m.getattr(g.ino)), K::Stale);
    assert_eq!(fx.m.lookup(ROOT, b"g").unwrap().ino, f.ino);
    fx.ok();
}

#[test]
fn attr_effects_rename_across_directories() {
    let mut fx = Fx::new();
    let s = fx.mkdir(ROOT, b"s");
    let t_dir = fx.mkdir(ROOT, b"t");
    let f = fx.create(s.ino, b"f");
    let sub = fx.mkdir(s.ino, b"sub");
    let s0 = fx.attr(s.ino);
    let t0 = fx.attr(t_dir.ino);
    let r0 = fx.attr(ROOT);

    // A file across: src size - 1, dst size + 1, both touched, nlink unchanged.
    let t = fx.tick();
    fx.m.rename(s.ino, b"f", t_dir.ino, b"f2", &fx.c).unwrap();
    let s1 = fx.attr(s.ino);
    let t1 = fx.attr(t_dir.ino);
    assert_eq!(
        (s1.mtime, s1.ctime, s1.size, s1.nlink),
        (t, t, s0.size - 1, s0.nlink)
    );
    assert_eq!(
        (t1.mtime, t1.ctime, t1.size, t1.nlink),
        (t, t, t0.size + 1, t0.nlink)
    );
    assert_eq!((s1.change, t1.change), (s0.change + 1, t0.change + 1));
    let mf = fx.attr(f.ino);
    assert_eq!((mf.ctime, mf.change, mf.parent), (t, f.change + 1, None));
    assert_eq!(fx.attr(ROOT), r0, "the grandparent is not touched");

    // A directory across: parent link, src nlink - 1, dst nlink + 1.
    let t = fx.tick();
    fx.m.rename(s.ino, b"sub", t_dir.ino, b"sub", &fx.c)
        .unwrap();
    let s2 = fx.attr(s.ino);
    let t2 = fx.attr(t_dir.ino);
    assert_eq!(
        (s2.size, s2.nlink, s2.mtime, s2.ctime),
        (s1.size - 1, s1.nlink - 1, t, t)
    );
    assert_eq!(
        (t2.size, t2.nlink, t2.mtime, t2.ctime),
        (t1.size + 1, t1.nlink + 1, t, t)
    );
    let msub = fx.attr(sub.ino);
    assert_eq!(
        (msub.parent, msub.ctime, msub.change),
        (Some(t_dir.ino), t, sub.change + 1)
    );
    assert_eq!(fx.m.lookup(sub.ino, b"..").unwrap().ino, t_dir.ino);
    fx.ok();
}

// ---------------------------------------------------------------------------------------------
// §8.4 rename edge cases
// ---------------------------------------------------------------------------------------------

#[test]
fn rename_into_itself_or_a_descendant() {
    let mut fx = Fx::new();
    let a = fx.mkdir(ROOT, b"a");
    let b = fx.mkdir(a.ino, b"b");
    let c = fx.mkdir(b.ino, b"c");
    fx.tick();
    let snapshot = fx.m.all_attrs();
    let cl = &fx.c as &dyn Clock;
    // Into itself.
    assert_eq!(
        kind(fx.m.rename(ROOT, b"a", a.ino, b"x", cl)),
        K::InvalidArgument
    );
    // Into a child and a grandchild.
    assert_eq!(
        kind(fx.m.rename(ROOT, b"a", b.ino, b"x", cl)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.rename(ROOT, b"a", c.ino, b"x", cl)),
        K::InvalidArgument
    );
    assert_eq!(
        kind(fx.m.rename(a.ino, b"b", c.ino, b"x", cl)),
        K::InvalidArgument
    );
    // Even with an existing target name below.
    assert_eq!(
        kind(fx.m.rename(ROOT, b"a", a.ino, b"b", cl)),
        K::InvalidArgument
    );
    // Nothing changed.
    assert_eq!(fx.m.all_attrs(), snapshot);
    fx.ok();
}

#[test]
fn rename_over_existing_file() {
    let mut fx = Fx::new();
    let d = fx.mkdir(ROOT, b"d");
    let f = fx.create(ROOT, b"f");
    let g = fx.create(d.ino, b"g");
    fx.write(g.ino, 0, b"old");
    let r0 = fx.attr(ROOT);
    let d0 = fx.attr(d.ino);
    fx.tick();
    fx.m.rename(ROOT, b"f", d.ino, b"g", &fx.c).unwrap();
    assert_eq!(
        kind(fx.m.getattr(g.ino)),
        K::Stale,
        "replaced file is removed"
    );
    assert_eq!(fx.m.lookup(d.ino, b"g").unwrap().ino, f.ino);
    assert_eq!(fx.attr(ROOT).size, r0.size - 1);
    assert_eq!(
        fx.attr(d.ino).size,
        d0.size,
        "replacing: destination size unchanged"
    );
    assert_eq!(fx.attr(d.ino).nlink, d0.nlink);
    fx.ok();
}

#[test]
fn rename_directory_over_empty_directory() {
    let mut fx = Fx::new();
    let s = fx.mkdir(ROOT, b"s");
    let x = fx.mkdir(s.ino, b"x");
    let t = fx.mkdir(ROOT, b"t");
    let y = fx.mkdir(t.ino, b"y");
    let s0 = fx.attr(s.ino);
    let t0 = fx.attr(t.ino);
    fx.tick();
    fx.m.rename(s.ino, b"x", t.ino, b"y", &fx.c).unwrap();
    assert_eq!(
        kind(fx.m.getattr(y.ino)),
        K::Stale,
        "replaced directory is removed"
    );
    assert_eq!(fx.m.lookup(t.ino, b"y").unwrap().ino, x.ino);
    assert_eq!(fx.attr(x.ino).parent, Some(t.ino));
    let (s1, t1) = (fx.attr(s.ino), fx.attr(t.ino));
    assert_eq!((s1.size, s1.nlink), (s0.size - 1, s0.nlink - 1));
    // +1 for the moved directory, -1 for the replaced one; the entry count stays.
    assert_eq!((t1.size, t1.nlink), (t0.size, t0.nlink));
    fx.ok();

    // Within one directory: replacing a sibling directory lowers nlink and size by one.
    let a = fx.mkdir(ROOT, b"a");
    let b = fx.mkdir(ROOT, b"b");
    let r0 = fx.attr(ROOT);
    fx.tick();
    fx.m.rename(ROOT, b"a", ROOT, b"b", &fx.c).unwrap();
    assert_eq!(kind(fx.m.getattr(b.ino)), K::Stale);
    assert_eq!(fx.m.lookup(ROOT, b"b").unwrap().ino, a.ino);
    let r1 = fx.attr(ROOT);
    assert_eq!((r1.size, r1.nlink), (r0.size - 1, r0.nlink - 1));
    fx.ok();
}

#[test]
fn rename_directory_over_non_empty_directory() {
    let mut fx = Fx::new();
    let a = fx.mkdir(ROOT, b"a");
    let b = fx.mkdir(ROOT, b"b");
    fx.create(b.ino, b"inner");
    fx.tick();
    assert_eq!(
        kind(fx.m.rename(ROOT, b"a", ROOT, b"b", &fx.c)),
        K::DirectoryNotEmpty
    );
    assert_eq!(fx.m.lookup(ROOT, b"a").unwrap().ino, a.ino);
    fx.ok();
}

#[test]
fn rename_kind_mismatches() {
    let mut fx = Fx::new();
    fx.create(ROOT, b"f");
    fx.mkdir(ROOT, b"d");
    fx.tick();
    let c = &fx.c as &dyn Clock;
    assert_eq!(
        kind(fx.m.rename(ROOT, b"f", ROOT, b"d", c)),
        K::IsADirectory
    );
    assert_eq!(
        kind(fx.m.rename(ROOT, b"d", ROOT, b"f", c)),
        K::NotADirectory
    );
    fx.ok();
}

#[test]
fn rename_same_name_is_ok_without_change() {
    let mut fx = Fx::new();
    fx.create(ROOT, b"f");
    fx.mkdir(ROOT, b"d");
    let before = fx.m.all_attrs();
    fx.tick();
    fx.m.rename(ROOT, b"f", ROOT, b"f", &fx.c).unwrap();
    fx.m.rename(ROOT, b"d", ROOT, b"d", &fx.c).unwrap();
    assert_eq!(
        fx.m.all_attrs(),
        before,
        "no record, no change counter, no time"
    );
}

#[test]
fn rename_destination_is_an_ancestor_of_the_source() {
    let mut fx = Fx::new();
    let a = fx.mkdir(ROOT, b"a");
    let b = fx.mkdir(a.ino, b"b");
    fx.mkdir(b.ino, b"c");
    fx.tick();
    // a/b/c -> a/b: the destination "b" is a non-empty directory (it holds c).
    assert_eq!(
        kind(fx.m.rename(b.ino, b"c", a.ino, b"b", &fx.c)),
        K::DirectoryNotEmpty
    );
    // a/b -> /a: same shape one level up.
    assert_eq!(
        kind(fx.m.rename(a.ino, b"b", ROOT, b"a", &fx.c)),
        K::DirectoryNotEmpty
    );
    fx.ok();
}

#[test]
fn rename_source_absent() {
    let mut fx = Fx::new();
    let d = fx.mkdir(ROOT, b"d");
    fx.tick();
    assert_eq!(
        kind(fx.m.rename(ROOT, b"nope", d.ino, b"x", &fx.c)),
        K::NotFound
    );
    assert_eq!(
        kind(fx.m.rename(d.ino, b"nope", ROOT, b"d", &fx.c)),
        K::NotFound
    );
}

#[test]
fn rename_across_directories_moves_parent_links() {
    let mut fx = Fx::new();
    let p = fx.mkdir(ROOT, b"p");
    let q = fx.mkdir(ROOT, b"q");
    let m = fx.mkdir(p.ino, b"m");
    let leaf = fx.mkdir(m.ino, b"leaf");
    fx.tick();
    fx.m.rename(p.ino, b"m", q.ino, b"m2", &fx.c).unwrap();
    assert_eq!(fx.attr(m.ino).parent, Some(q.ino));
    assert_eq!(
        fx.attr(leaf.ino).parent,
        Some(m.ino),
        "descendants keep their parent"
    );
    assert_eq!(fx.attr(p.ino).nlink, 2);
    assert_eq!(fx.attr(q.ino).nlink, 3);
    // The moved subtree now counts as inside q: moving q into leaf is refused.
    assert_eq!(
        kind(fx.m.rename(ROOT, b"q", leaf.ino, b"q", &fx.c)),
        K::InvalidArgument
    );
    fx.ok();
}

// ---------------------------------------------------------------------------------------------
// Id allocation
// ---------------------------------------------------------------------------------------------

#[test]
fn ids_increase_and_are_never_reused() {
    let mut fx = Fx::new();
    let a = fx.create(ROOT, b"a");
    let b = fx.mkdir(ROOT, b"b");
    assert_eq!((a.ino, b.ino), (id(2), id(3)));
    fx.tick();
    fx.m.unlink(ROOT, b"a", &fx.c).unwrap();
    let c = fx.create(ROOT, b"a");
    assert_eq!(c.ino, id(4), "the freed id 2 is not reissued");
    assert_eq!(kind(fx.m.getattr(a.ino)), K::Stale);
    assert_eq!(fx.m.next_inode(), Some(id(5)));
    // A failed creation does not consume an id.
    fx.tick();
    assert!(fx.m.create(ROOT, b"a", 0o644, 0, 0, &fx.c).is_err());
    assert_eq!(fx.m.next_inode(), Some(id(5)));
}

// ---------------------------------------------------------------------------------------------
// Generator, determinism and self-consistency
// ---------------------------------------------------------------------------------------------

fn run_sequence(seed: u64, steps: usize) -> Vec<(Op, Outcome)> {
    let clock = ManualClock::new(T0_SECS * 1_000_000_000);
    let mut model = Model::new(&clock);
    let mut rng = SeededRng::new(seed);
    let mut out = Vec::new();
    for _ in 0..steps {
        let op = generate_op(&mut rng, &model);
        clock.advance(Duration::from_millis(1));
        let outcome = apply(&mut model, &op, &clock);
        out.push((op, outcome));
    }
    out
}

#[test]
fn same_seed_gives_same_ops_and_outcomes() {
    for seed in [0, 1, 7, 42, 0xDEAD_BEEF] {
        assert_eq!(run_sequence(seed, 300), run_sequence(seed, 300));
    }
    assert_ne!(run_sequence(1, 300), run_sequence(2, 300));
}

/// Failure context, formatted only when an assertion fails (an op may carry megabytes of data).
struct Ctx<'a>(u64, usize, &'a Op, &'a Outcome);

impl std::fmt::Display for Ctx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "seed {} step {}: {:?} -> {:?}",
            self.0, self.1, self.2, self.3
        )
    }
}

#[test]
fn random_sequences_stay_self_consistent() {
    for seed in 0..2_000u64 {
        let clock = ManualClock::new(T0_SECS * 1_000_000_000);
        let mut model = Model::new(&clock);
        let mut rng = SeededRng::new(seed);
        let mut max_created = ROOT;
        for step in 0..50 {
            let op = generate_op(&mut rng, &model);
            clock.advance(Duration::from_millis(1));
            let before = model.all_attrs();
            let next_before = model.next_inode();
            let outcome = apply(&mut model, &op, &clock);
            let ctx = Ctx(seed, step, &op, &outcome);
            let checked = model.check_invariants();
            assert!(checked.is_ok(), "{ctx}: {checked:?}");
            match (&op, &outcome) {
                (Op::Create { .. } | Op::Mkdir { .. }, Outcome::Attr(a)) => {
                    assert!(a.ino > max_created, "{ctx}: ids must strictly increase");
                    assert_eq!(Some(a.ino), next_before, "{ctx}");
                    max_created = a.ino;
                }
                (_, Outcome::Err(k)) => {
                    assert!(
                        !matches!(k, K::Corrupt | K::Io | K::ReadOnly),
                        "{ctx}: impossible kind"
                    );
                    assert_eq!(
                        model.all_attrs(),
                        before,
                        "{ctx}: a failed op changed state"
                    );
                    assert_eq!(model.next_inode(), next_before, "{ctx}");
                }
                _ => {}
            }
        }
    }
}

fn label(op: &Op) -> &'static str {
    match op {
        Op::Lookup { .. } => "lookup",
        Op::Getattr { .. } => "getattr",
        Op::Create { .. } => "create",
        Op::Mkdir { .. } => "mkdir",
        Op::Read { .. } => "read",
        Op::Write { .. } => "write",
        Op::Setattr { .. } => "setattr",
        Op::Unlink { .. } => "unlink",
        Op::Rmdir { .. } => "rmdir",
        Op::Rename { .. } => "rename",
        Op::Readdir { .. } => "readdir",
        Op::Sync => "sync",
    }
}

#[test]
fn generator_reaches_the_interesting_cases() {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for seed in 0..400u64 {
        for (op, outcome) in run_sequence(seed, 50) {
            let o = match &outcome {
                Outcome::Err(k) => format!("{k:?}"),
                Outcome::Data(d) if d.is_empty() => "empty".into(),
                Outcome::Written(0) => "zero".into(),
                Outcome::Page(p) if p.next.is_some() => "page-next".into(),
                _ => "ok".into(),
            };
            seen.insert(format!("{} {o}", label(&op)));
        }
    }
    for want in [
        "rename ok",
        "rename InvalidArgument",
        "rename NotFound",
        "rename Stale",
        "rename DirectoryNotEmpty",
        "rename IsADirectory",
        "rename NotADirectory",
        "create ok",
        "create AlreadyExists",
        "create NameTooLong",
        "create Stale",
        "create NotADirectory",
        "mkdir ok",
        "mkdir InvalidArgument",
        "write ok",
        "write Unsupported",
        "write IsADirectory",
        "write InvalidArgument",
        "read ok",
        "read empty",
        "read IsADirectory",
        "setattr ok",
        "setattr IsADirectory",
        "unlink ok",
        "unlink IsADirectory",
        "unlink NotFound",
        "rmdir ok",
        "rmdir DirectoryNotEmpty",
        "rmdir NotADirectory",
        "lookup ok",
        "lookup NotFound",
        "readdir ok",
        "readdir page-next",
        "readdir InvalidArgument",
        "getattr ok",
        "sync ok",
    ] {
        assert!(seen.contains(want), "generator never produced: {want}");
    }
}

#[test]
fn generator_never_hits_the_model_limit() {
    for seed in 0..2_000u64 {
        let clock = ManualClock::new(T0_SECS * 1_000_000_000);
        let mut model = Model::new(&clock);
        let mut rng = SeededRng::new(seed);
        for _ in 0..50 {
            let op = generate_op(&mut rng, &model);
            clock.advance(Duration::from_millis(1));
            let outcome = apply(&mut model, &op, &clock);
            assert!(outcome != Outcome::ModelLimit, "seed {seed}");
        }
        assert_eq!(model.model_limit_hits(), 0, "seed {seed}");
    }
}

#[test]
fn model_limit_is_reported_distinctly() {
    let mut fx = Fx::new();
    let f = fx.create(ROOT, b"f");
    let far = super::MAX_MATERIALIZED;
    let w = Op::Write {
        ino: f.ino,
        offset: far,
        data: vec![1],
        class: Durability::Volatile,
    };
    assert_eq!(apply(&mut fx.m, &w, &fx.c), Outcome::ModelLimit);
    let s = Op::Setattr {
        ino: f.ino,
        set: SetAttr {
            size: Some(far + 1),
            ..SetAttr::default()
        },
    };
    assert_eq!(apply(&mut fx.m, &s, &fx.c), Outcome::ModelLimit);
    assert_eq!(fx.m.model_limit_hits(), 2);
    assert_eq!(fx.attr(f.ino), f, "a refused op changes nothing");
}
