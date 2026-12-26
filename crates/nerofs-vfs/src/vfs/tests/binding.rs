// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! ADR-0014 addendum A1: in an encrypted dataset a directory row opens only with the parent,
//! child, type and cookie it was sealed for, under its own key, and a journal record only at its
//! LSN with its own data. Unencrypted datasets keep their bytes.

use std::ops::Bound;
use std::sync::Arc;

use nerofs_core::crypto::{DatasetKey, DomainKey, unkeyed_tag};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId, Lsn};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::dir::{JournalDir, JournalFile};
use nerofs_journal::format::{
    Decoded, SEGMENT_HEADER_LEN, SegmentHeader, decode_record, encode_record,
};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::schema::{FormatRecord, SemanticProfile, format_key};

use super::crash::{Stack, TVfs};
use super::{DATASET, manual_options, vfs_state};
use crate::crypto::DatasetCrypto;
use crate::record;
use crate::vfs::VfsOptions;

const ROOT: InodeId = InodeId::ROOT;

type Row = (Vec<u8>, Vec<u8>);

fn root() -> Principal {
    Principal::root()
}

fn options(profile: SemanticProfile) -> VfsOptions {
    let mut rng = SeededRng::new(0xB1D);
    let dataset_key = DatasetKey::random(&mut rng).unwrap();
    let domain_key = DomainKey::random(&mut rng).unwrap();
    let crypto = DatasetCrypto::new_single_domain(
        DATASET,
        DomainId::from_bytes([0xD2; 16]),
        &dataset_key,
        &domain_key,
        Box::new(rng),
    )
    .unwrap();
    VfsOptions {
        crypto: Some(Arc::new(crypto)),
        profile,
        ..manual_options()
    }
}

fn kind<T: std::fmt::Debug>(r: Result<T>) -> ErrorKind {
    r.unwrap_err().kind()
}

fn rows(s: &Stack, prefix: u8) -> Vec<Row> {
    s.engine
        .inner
        .read()
        .unwrap()
        .range(
            Bound::Included(&[prefix][..]),
            Bound::Excluded(&[prefix + 1][..]),
            usize::MAX,
        )
        .unwrap()
}

fn put(s: &Stack, changed: &[Row]) {
    let mut w = s.engine.inner.write().unwrap();
    for (k, v) in changed {
        w.put(k, v).unwrap();
    }
    w.commit(Commit::Checkpoint).unwrap();
}

/// Every change of the fields next to the sealed name, with the rows it changes. `D` values start
/// with `child(8) | type(1) | cookie(8)`, `R` values with `child(8) | type(1)`.
fn row_changes(a: &Row, b: &Row) -> Vec<(&'static str, Vec<Row>)> {
    let is_d = a.0[0] == b'D';
    let edit = |row: &Row, f: &dyn Fn(&mut Vec<u8>)| {
        let mut row = row.clone();
        f(&mut row.1);
        row
    };
    let mut out = vec![
        (
            "children exchanged",
            vec![
                edit(a, &|v| v[..8].copy_from_slice(&b.1[..8])),
                edit(b, &|v| v[..8].copy_from_slice(&a.1[..8])),
            ],
        ),
        (
            "type changed",
            vec![edit(a, &|v| v[8] = 2), edit(b, &|v| v[8] = 2)],
        ),
        (
            "rows exchanged",
            vec![(a.0.clone(), b.1.clone()), (b.0.clone(), a.1.clone())],
        ),
    ];
    if is_d {
        out.push((
            "cookies exchanged",
            vec![
                edit(a, &|v| v[9..17].copy_from_slice(&b.1[9..17])),
                edit(b, &|v| v[9..17].copy_from_slice(&a.1[9..17])),
            ],
        ));
    }
    out
}

/// A dataset with files `a` and `b` in the root, everything applied and the journal retired.
fn two_files(profile: SemanticProfile) -> (Stack, VfsOptions, TVfs) {
    let s = Stack::new();
    let o = options(profile);
    let v = s.open(o.clone()).unwrap();
    v.create(&root(), ROOT, b"a", 0o644).unwrap();
    v.create(&root(), ROOT, b"b", 0o644).unwrap();
    v.checkpoint().unwrap();
    (s, o, v)
}

/// Runs `check` once per change of the two rows of `prefix`, on a fresh dataset each time.
fn for_each_change(
    profile: SemanticProfile,
    prefix: u8,
    check: impl Fn(&str, &Stack, &VfsOptions, TVfs),
) {
    let count = {
        let (s, _, _v) = two_files(profile);
        let r = rows(&s, prefix);
        assert_eq!(r.len(), 2);
        row_changes(&r[0], &r[1]).len()
    };
    for i in 0..count {
        let (s, o, v) = two_files(profile);
        let r = rows(&s, prefix);
        let (what, changed) = row_changes(&r[0], &r[1]).swap_remove(i);
        put(&s, &changed);
        check(what, &s, &o, v);
    }
}

#[test]
fn changed_entry_rows_fail_on_every_name_lookup() {
    type Op = fn(&TVfs) -> Result<()>;
    let ops: [(&str, Op); 8] = [
        ("lookup", |v| v.lookup(&root(), ROOT, b"a").map(drop)),
        ("smb lookup", |v| {
            v.lookup_smb_compat(&root(), ROOT, b"a").map(drop)
        }),
        ("create", |v| v.create(&root(), ROOT, b"a", 0o644).map(drop)),
        ("link", |v| {
            let c = v.create(&root(), ROOT, b"c", 0o644)?;
            v.link(&root(), c.ino, ROOT, b"a").map(drop)
        }),
        ("rename source", |v| {
            v.rename(&root(), ROOT, b"a", ROOT, b"z").map(drop)
        }),
        ("rename target", |v| {
            v.create(&root(), ROOT, b"c", 0o644)?;
            v.rename(&root(), ROOT, b"c", ROOT, b"a").map(drop)
        }),
        ("unlink", |v| v.unlink(&root(), ROOT, b"a").map(drop)),
        ("rmdir", |v| v.rmdir(&root(), ROOT, b"a").map(drop)),
    ];
    for profile in [SemanticProfile::Posix, SemanticProfile::Mixed] {
        for (name, op) in ops {
            for_each_change(profile, b'D', |what, _, _, v| {
                assert_eq!(kind(op(&v)), ErrorKind::Corrupt, "{name}: {what}");
            });
        }
    }
}

#[test]
fn changed_cookie_rows_fail_on_every_directory_scan() {
    for_each_change(SemanticProfile::Posix, b'R', |what, _, _, v| {
        let c = ErrorKind::Corrupt;
        assert_eq!(kind(v.readdir(&root(), ROOT, 0, 0, 10)), c, "{what}");
        assert_eq!(kind(v.lookup_smb_compat(&root(), ROOT, b"A")), c, "{what}");
        assert_eq!(kind(v.directory_casefold_collisions(ROOT)), c, "{what}");
        let mixed = SemanticProfile::Mixed;
        assert_eq!(kind(v.preflight_profile_switch(mixed)), c, "{what}");
        assert_eq!(kind(v.switch_profile(mixed)), c, "{what}");
    });
}

#[test]
fn moved_casefold_rows_fail() {
    let (s, _, v) = two_files(SemanticProfile::Mixed);
    let r = rows(&s, b'C');
    let d = rows(&s, b'D');
    assert_eq!(r.len(), 2);
    let exchanged = vec![
        (r[0].0.clone(), r[1].1.clone()),
        (r[1].0.clone(), r[0].1.clone()),
    ];
    // The envelope of a `D` row starts after its 19 fixed bytes.
    let from_entry = r
        .iter()
        .map(|(k, _)| (k.clone(), d[0].1[19..].to_vec()))
        .collect::<Vec<_>>();
    for changed in [exchanged, from_entry] {
        put(&s, &changed);
        for name in [&b"a"[..], b"A", b"b", b"B"] {
            assert_eq!(kind(v.lookup(&root(), ROOT, name)), ErrorKind::Corrupt);
        }
    }
    put(&s, &r);
    assert!(v.lookup(&root(), ROOT, b"A").is_ok());
}

/// Appends a SET_PROFILE record that was logged but not applied before a crash.
fn log_set_profile(s: &Stack, o: &VfsOptions) {
    let raw = s.engine.inner.read().unwrap().get(&format_key()).unwrap();
    let mut format = FormatRecord::decode(&raw.unwrap()).unwrap();
    format.stamp.ro_compat = 0;
    let rec = record::Record::SetProfile {
        profile: SemanticProfile::Mixed,
        unicode_version: nerofs_metadata::schema::UNICODE_CASEFOLD_VERSION,
        format: format.with_casefold(true),
    };
    let applied = s.engine.inner.read().unwrap().applied_lsn().unwrap();
    let (mut j, _) =
        nerofs_journal::Journal::open(s.dir.clone(), DATASET, o.journal, applied).unwrap();
    let lsn = j.next_lsn().unwrap();
    let (k, payload) = record::encode(&rec, lsn, o.crypto.as_deref()).unwrap();
    j.append_at(lsn, k, &payload, Durability::LocalDurable)
        .unwrap();
}

#[test]
fn changed_cookie_rows_fail_the_index_rebuild_of_recovery() {
    let mixed = |o: &VfsOptions| VfsOptions {
        profile: SemanticProfile::Mixed,
        ..o.clone()
    };
    for read_only in [false, true] {
        let mark = |s: &Stack| {
            if read_only {
                let raw = s.engine.inner.read().unwrap().get(&format_key()).unwrap();
                let mut format = FormatRecord::decode(&raw.unwrap()).unwrap();
                format.stamp.ro_compat = 1 << 9;
                put(s, &[(format_key(), format.encode().to_vec())]);
            }
        };
        for_each_change(SemanticProfile::Posix, b'R', |what, s, o, v| {
            drop(v);
            log_set_profile(s, o);
            mark(s);
            assert_eq!(
                kind(s.open(mixed(o))),
                ErrorKind::Corrupt,
                "{what} read_only={read_only}"
            );
        });
        // Untouched rows: the same recovery works and the rebuilt index resolves names.
        let (s, o, v) = two_files(SemanticProfile::Posix);
        drop(v);
        log_set_profile(&s, &o);
        mark(&s);
        let v = s.open(mixed(&o)).unwrap();
        assert_eq!(
            v.lookup(&root(), ROOT, b"A").unwrap().ino,
            v.lookup(&root(), ROOT, b"a").unwrap().ino
        );
    }
}

/// Rows moved to another directory: everything but the parent stays equal.
#[test]
fn rows_of_another_directory_fail() {
    let s = Stack::new();
    let v = s.open(options(SemanticProfile::Posix)).unwrap();
    let dirs = [b"x", b"y"].map(|n| v.mkdir(&root(), ROOT, n, 0o755).unwrap().ino);
    let f = v.create(&root(), dirs[0], b"a", 0o644).unwrap().ino;
    v.link(&root(), f, dirs[1], b"a").unwrap();
    v.checkpoint().unwrap();
    for prefix in *b"DR" {
        let all = rows(&s, prefix);
        // The rows of `x` and `y` are those whose key does not hold the root as the parent.
        let r: Vec<Row> = all
            .into_iter()
            .filter(|(k, _)| k[1..9] != ROOT.to_be_bytes())
            .collect();
        assert_eq!(r.len(), 2);
        // The same child, type and (in a `D` row) cookie: only the parent tells them apart.
        let fixed = if prefix == b'D' { 17 } else { 9 };
        assert_eq!(r[0].1[..fixed], r[1].1[..fixed]);
        put(
            &s,
            &[
                (r[0].0.clone(), r[1].1.clone()),
                (r[1].0.clone(), r[0].1.clone()),
            ],
        );
        for d in dirs {
            let got = if prefix == b'D' {
                v.lookup(&root(), d, b"a").map(drop)
            } else {
                v.readdir(&root(), d, 0, 0, 10).map(drop)
            };
            assert_eq!(kind(got), ErrorKind::Corrupt);
        }
        put(&s, &r);
        assert_eq!(v.lookup(&root(), dirs[1], b"a").unwrap().ino, f);
    }
}

/// Defence in depth: replay also compares the fields with the record, so this holds even without
/// the binding. The tests above are the ones that depend on it.
#[test]
fn changed_rows_fail_replay_of_a_removal() {
    // Control: the rows of one dataset serve the other, whose keys are the same.
    let (s, o, v) = two_files(SemanticProfile::Posix);
    let (t, _, u) = two_files(SemanticProfile::Posix);
    u.unlink(&root(), ROOT, b"a").unwrap();
    drop((u, v));
    for prefix in *b"DR" {
        put(&t, &rows(&s, prefix));
    }
    let v = t.open(o).unwrap();
    assert_eq!(kind(v.lookup(&root(), ROOT, b"a")), ErrorKind::NotFound);
    drop(v);
    for prefix in *b"DR" {
        for_each_change(SemanticProfile::Posix, prefix, |what, s, o, v| {
            // The removal is logged over the original rows and replayed over the changed ones.
            let changed = rows(s, prefix);
            let (t, _, u) = two_files(SemanticProfile::Posix);
            u.unlink(&root(), ROOT, b"a").unwrap();
            drop((u, v));
            put(&t, &changed);
            assert_eq!(kind(t.open(o.clone())), ErrorKind::Corrupt, "{what}");
        });
    }
}

type Frame = (Lsn, Lsn, u16, Vec<u8>);

/// The records of the only journal segment, and that segment's name and header.
fn segment(s: &Stack) -> (String, Vec<u8>, Vec<Frame>) {
    let names = super::segment_files(&s.dir);
    assert_eq!(names.len(), 1);
    let bytes = s.dir.open(&names[0]).unwrap().read_all().unwrap();
    let tag = SegmentHeader::decode(&bytes).unwrap().tag;
    let mut frames = Vec::new();
    let mut at = SEGMENT_HEADER_LEN;
    while at < bytes.len() {
        let Decoded::Record(r) = decode_record(tag, &bytes[at..]) else {
            panic!("journal does not decode");
        };
        frames.push((r.lsn, r.known_durable, r.kind, r.payload.to_vec()));
        at += r.encoded_len();
    }
    (
        names[0].clone(),
        bytes[..SEGMENT_HEADER_LEN].to_vec(),
        frames,
    )
}

/// Writes the records back with valid checksums.
fn store(s: &Stack, name: &str, header: &[u8], frames: &[Frame]) {
    let tag = SegmentHeader::decode(header).unwrap().tag;
    let mut out = header.to_vec();
    let mut frame = Vec::new();
    for (lsn, durable, k, payload) in frames {
        frame.clear();
        encode_record(tag, *lsn, *durable, *k, payload, &mut frame).unwrap();
        out.extend_from_slice(&frame);
    }
    s.dir.put_durable(name, out).unwrap();
}

/// The offset of the data envelope's length field in an encrypted WRITE payload.
fn envelope_at(payload: &[u8]) -> usize {
    let h = record::OUTER_HEADER_LEN;
    let len = u32::from_be_bytes(payload[h..h + 4].try_into().unwrap());
    h + 4 + usize::try_from(len).unwrap()
}

#[test]
fn exchanged_journal_content_fails_replay() {
    let logged = || {
        let s = Stack::new();
        let o = options(SemanticProfile::Posix);
        let v = s.open(o.clone()).unwrap();
        let a = v.create(&root(), ROOT, b"a", 0o644).unwrap().ino;
        let b = v.create(&root(), ROOT, b"b", 0o644).unwrap().ino;
        for (f, off, data) in [(a, 0, b"AAAA"), (b, 0, b"BBBB"), (a, 4, b"CCCC")] {
            v.write(&root(), f, off, data, Durability::LocalDurable)
                .unwrap();
        }
        drop(v);
        (s, o, a, b)
    };
    // Control: the same journal, taken apart and stored again, replays completely.
    let (s, o, a, b) = logged();
    let (name, header, frames) = segment(&s);
    store(&s, &name, &header, &frames);
    let v = s.open(o).unwrap();
    assert_eq!(v.read(&root(), a, 0, 16).unwrap(), b"AAAACCCC");
    assert_eq!(v.read(&root(), b, 0, 16).unwrap(), b"BBBB");
    drop(v);

    let writes: Vec<usize> = (0..frames.len())
        .filter(|&i| frames[i].2 == record::KIND_WRITE)
        .collect();
    assert_eq!(writes.len(), 3);
    // (first, second): another file at the same offset; the same file at another offset.
    for (x, y) in [(writes[0], writes[1]), (writes[0], writes[2])] {
        for what in ["data", "metadata", "whole payload", "replayed payload"] {
            let (s, o, ..) = logged();
            let (name, header, mut frames) = segment(&s);
            let (px, py) = (frames[x].3.clone(), frames[y].3.clone());
            assert_eq!(px.len(), py.len());
            let (cx, cy) = (envelope_at(&px), envelope_at(&py));
            let join = |a: &[u8], b: &[u8]| [a, b].concat();
            (frames[x].3, frames[y].3) = match what {
                "data" => (join(&px[..cx], &py[cy..]), join(&py[..cy], &px[cx..])),
                "metadata" => (join(&py[..cy], &px[cx..]), join(&px[..cx], &py[cy..])),
                "whole payload" => (py, px),
                _ => (px.clone(), px),
            };
            store(&s, &name, &header, &frames);
            assert_eq!(kind(s.open(o)), ErrorKind::Corrupt, "{what} {x} {y}");
        }
    }
}

/// The same for writes that carry usage rows: the rows, the wrapped write and the whole record are
/// each bound to their place in the journal (WP-2.5a).
#[test]
fn exchanged_charged_content_fails_replay() {
    let logged = || {
        let s = Stack::new();
        let o = options(SemanticProfile::Posix);
        let v = s.open(o.clone()).unwrap();
        let a = v.create(&root(), ROOT, b"a", 0o644).unwrap().ino;
        let b = v.create(&root(), ROOT, b"b", 0o644).unwrap().ino;
        v.set_quota_accounting(true).unwrap();
        for (f, off, data) in [(a, 0, b"AAAA"), (b, 0, b"BBBB"), (a, 4, b"CCCC")] {
            v.write(&root(), f, off, data, Durability::LocalDurable)
                .unwrap();
        }
        drop(v);
        (s, o)
    };
    // Control: the same journal, taken apart and stored again, replays completely.
    let (s, o) = logged();
    let (name, header, frames) = segment(&s);
    store(&s, &name, &header, &frames);
    let v = s.open(o).unwrap();
    assert_eq!(v.verify_quotas().unwrap(), []);
    drop(v);

    let writes: Vec<usize> = (0..frames.len())
        .filter(|&i| frames[i].2 == record::KIND_CHARGED)
        .collect();
    assert_eq!(writes.len(), 3);
    for (x, y) in [(writes[0], writes[1]), (writes[0], writes[2])] {
        for what in ["rows", "wrapped write", "whole payload", "replayed payload"] {
            let (s, o) = logged();
            let (name, header, mut frames) = segment(&s);
            let (px, py) = (frames[x].3.clone(), frames[y].3.clone());
            assert_eq!(px.len(), py.len());
            // Outer header, kind of the wrapped record, length of the rows, rows, wrapped payload.
            let rows_at = record::OUTER_HEADER_LEN + 2;
            let len = u32::from_be_bytes(px[rows_at..rows_at + 4].try_into().unwrap());
            let inner_at = rows_at + 4 + usize::try_from(len).unwrap();
            let join = |a: &[u8], b: &[u8]| [&a[..inner_at], &b[inner_at..]].concat();
            (frames[x].3, frames[y].3) = match what {
                "rows" => (join(&py, &px), join(&px, &py)),
                "wrapped write" => (join(&px, &py), py),
                "whole payload" => (py, px),
                _ => (px.clone(), px),
            };
            store(&s, &name, &header, &frames);
            assert_eq!(kind(s.open(o)), ErrorKind::Corrupt, "{what} {x} {y}");
        }
    }
}

#[test]
fn sealed_rows_and_records_survive_changes_and_crash_replay() {
    for profile in [SemanticProfile::Posix, SemanticProfile::Mixed] {
        let mut s = Stack::new();
        let o = options(profile);
        let v = s.open(o.clone()).unwrap();
        let r = root();
        let d = v.mkdir(&r, ROOT, b"dir", 0o755).unwrap().ino;
        let f = v.create(&r, ROOT, b"one", 0o644).unwrap().ino;
        v.create(&r, ROOT, b"two", 0o644).unwrap();
        v.write(&r, f, 0, b"payload", Durability::LocalDurable)
            .unwrap();
        v.checkpoint().unwrap();
        // Same name under a new cookie, a new spelling, a new parent, a replaced target.
        v.rename(&r, ROOT, b"one", d, b"one").unwrap();
        v.rename(&r, d, b"one", ROOT, b"one").unwrap();
        v.rename(&r, ROOT, b"one", ROOT, b"ONE").unwrap();
        v.link(&r, f, d, b"hard").unwrap();
        v.rename(&r, ROOT, b"ONE", ROOT, b"two").unwrap();
        v.unlink(&r, d, b"hard").unwrap();
        v.sync().unwrap();
        let want = vfs_state(&v).unwrap();
        drop(v);
        s.crash(true, &mut SeededRng::new(5));
        let v = s.open(o).unwrap();
        assert_eq!(vfs_state(&v).unwrap(), want);
        let next = if profile.uses_casefold() {
            SemanticProfile::Posix
        } else {
            SemanticProfile::Mixed
        };
        v.switch_profile(next).unwrap();
        v.rename(&r, ROOT, b"two", d, b"Two").unwrap();
        assert_eq!(v.lookup(&r, d, b"Two").unwrap().ino, f);
        assert_eq!(v.lookup(&r, d, b"tWO").is_ok(), next.uses_casefold());
        assert_eq!(v.read(&r, f, 0, 16).unwrap(), b"payload");
        v.close().unwrap();
        let v = s.open(options(next)).unwrap();
        assert_eq!(v.readdir(&r, d, 0, 0, 10).unwrap().entries.len(), 1);
        v.close().unwrap();
    }
}

/// The bytes an unencrypted dataset writes, pinned before the encrypted formats changed.
#[test]
fn unencrypted_dataset_bytes_are_unchanged() {
    let mut s = Stack::new();
    // The records as they are without a pad.
    s.data = crate::data::SimData::new();
    let r = root();
    let v = s
        .open(VfsOptions {
            profile: SemanticProfile::Mixed,
            ..manual_options()
        })
        .unwrap();
    let d = v.mkdir(&r, ROOT, b"dir", 0o755).unwrap().ino;
    let f = v.create(&r, d, b"File", 0o644).unwrap().ino;
    v.write(&r, f, 3, b"data", Durability::LocalDurable)
        .unwrap();
    v.symlink(&r, ROOT, b"link", b"dir/File").unwrap();
    v.link(&r, f, ROOT, b"hard").unwrap();
    v.rename(&r, d, b"File", ROOT, b"moved").unwrap();
    v.unlink(&r, ROOT, b"hard").unwrap();
    v.apply_pending().unwrap();
    drop(v);
    let mut all = Vec::new();
    // Records without their frames: those carry a random tag of the segment.
    for (lsn, durable, k, payload) in segment(&s).2 {
        all.extend_from_slice(&lsn.get().to_be_bytes());
        all.extend_from_slice(&durable.get().to_be_bytes());
        all.extend_from_slice(&k.to_be_bytes());
        all.extend_from_slice(&payload);
    }
    let snap = s.engine.inner.read().unwrap();
    for (k, val) in snap
        .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
        .unwrap()
    {
        all.extend_from_slice(&k);
        all.extend_from_slice(&val);
    }
    let hex: String = unkeyed_tag(&all)
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        hex,
        "7e8dd35a5c538aab6c5a0f684803e3e06f91c09d93ffc41c233cbbfea8519357"
    );
}
