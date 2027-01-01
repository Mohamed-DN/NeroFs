// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.5a tests: limits, the accounting switch, recovery, crashes and space admission, all through
//! the public API of the VFS. The counting itself is tested in `wp25a`.

use std::sync::Arc;
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{InodeId, Lsn};
use nerofs_core::principal::Principal;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::ManualClock;
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::dir::{JournalDir, JournalFile};
use nerofs_metadata::acl::{AceMask, AceWho, Acl};
use nerofs_metadata::cow::{CowTxn, SnapshotSet};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::{
    FormatRecord, INCOMPAT_ACL, PREFIX_QUOTA, QuotaLimits, QuotaSubject, QuotaUsage,
    XattrNamespace, format_key,
};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;

use super::crash::{
    CrashData, CrashDir, CrashEngine, MIXES, Stack, TVfs, sweep_options, sweep_point_with,
};
use super::object::ObjStack;
use super::object_crash::{self, CrashPacks, Death, ObjVfs, eager_gc};
use super::wp24a::make_crypto;
use super::wp24c::{allow, count_prefix, inheritable};
use super::wp25a::{Usage, naive_count, options, used};
use super::{env_count, kind, manual_options, model_state, root, run_vfs, vfs_state, who};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::data_object::ObjectData;
use crate::model::{self, Model, Op, Outcome};
use crate::record::{self, Record};
use crate::state::{LockOwner, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::apply::{apply_kvs, check_preconditions};
use crate::vfs::overlay::Kv;
use crate::vfs::quota::{all_stored_usage, has_limits, stored_limits, usage_kv};
use crate::vfs::{
    ApplierMode, FailureCause, SemanticProfile, SetAttr, SetXattrFlags, UserDefaults, Vfs,
    VfsOptions,
};
use QuotaSubject::{Dataset, Group, User};

const ROOT: InodeId = InodeId::ROOT;
const VOLATILE: Durability = Durability::Volatile;

fn bytes(n: u128) -> QuotaLimits {
    QuotaLimits {
        bytes: Some(n),
        inodes: None,
    }
}

fn inodes(n: u64) -> QuotaLimits {
    QuotaLimits {
        bytes: None,
        inodes: Some(n),
    }
}

fn size(n: u64) -> SetAttr {
    SetAttr {
        size: Some(n),
        ..SetAttr::default()
    }
}

fn give(uid: u32, gid: u32) -> SetAttr {
    SetAttr {
        uid: Some(uid),
        gid: Some(gid),
        ..SetAttr::default()
    }
}

/// A dataset with accounting on, whose root directory everyone may write.
fn counting(s: &Stack, crypto: Option<Arc<DatasetCrypto>>) -> TVfs {
    let v = s.open(options(crypto)).unwrap();
    let open = SetAttr {
        mode: Some(0o777),
        ..SetAttr::default()
    };
    v.setattr(&root(), ROOT, open).unwrap();
    v.set_quota_accounting(true).unwrap();
    v
}

fn usage(v: &TVfs, subject: QuotaSubject) -> QuotaUsage {
    v.quota(subject).unwrap().usage
}

/// Writes engine rows behind the back of the VFS.
fn poke(engine: &MemEngine, kvs: &[Kv]) {
    let mut w = CowTxn::new(engine.write().unwrap(), SnapshotSet::default());
    apply_kvs(&mut w, kvs).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
}

fn stored_flags(engine: &MemEngine) -> FormatRecord {
    let raw = engine.read().unwrap().get(&format_key()).unwrap().unwrap();
    FormatRecord::decode(&raw).unwrap()
}

/// `f` is refused by a quota and leaves no trace.
fn refused<T: std::fmt::Debug>(v: &TVfs, what: &str, f: impl FnOnce() -> Result<T>) {
    let before = (v.last_lsn(), v.next_inode_id().unwrap());
    let rows = v.list_quotas(None, 100).unwrap();
    let state = vfs_state(v).unwrap();
    assert_eq!(kind(f()), ErrorKind::QuotaExceeded, "{what}");
    assert_eq!((v.last_lsn(), v.next_inode_id().unwrap()), before, "{what}");
    assert_eq!(v.list_quotas(None, 100).unwrap(), rows, "{what}");
    assert_eq!(vfs_state(v).unwrap(), state, "{what}");
    assert!(v.failures().is_empty(), "{what}");
}

/// TM-DS-01, PC-66: a limit of the dataset, the owner or the group each refuses alone, exactly one
/// byte or inode over it, and only what grows.
#[test]
fn sec_quota_enforce() {
    for crypto in [None, Some(make_crypto(31))] {
        for subject in [Dataset, User(10), Group(20)] {
            let s = Stack::new();
            let v = counting(&s, crypto.clone());
            let ann = who(10, 20);
            let f = v.create(&ann, ROOT, b"f", 0o666).unwrap().ino;
            v.write(&ann, f, 0, &[1; 100], VOLATILE).unwrap();
            let theirs = v.create(&who(11, 21), ROOT, b"theirs", 0o666).unwrap().ino;
            v.write(&root(), theirs, 0, &[1; 50], VOLATILE).unwrap();
            let xattr = |name: &[u8], value: &[u8]| {
                let ns = XattrNamespace::User;
                v.setxattr(&ann, f, ns, name, value, SetXattrFlags::Default)
            };
            let base = usage(&v, subject);

            // Bytes: exactly the limit is accepted, one more is not. Whoever writes, the owner
            // counts, so the superuser is refused as well.
            v.set_quota(subject, bytes(base.bytes + 100)).unwrap();
            v.write(&root(), f, 100, &[2; 90], VOLATILE).unwrap();
            xattr(b"name", b"123456").unwrap();
            assert_eq!(usage(&v, subject).bytes, base.bytes + 100);
            refused(&v, "write", || v.write(&ann, f, 190, b"x", VOLATILE));
            refused(&v, "durable write", || {
                v.write(&root(), f, 190, b"x", Durability::LocalDurable)
            });
            refused(&v, "grow", || v.setattr(&ann, f, size(191)));
            refused(&v, "allocate", || v.allocate(&ann, f, 190, 1));
            refused(&v, "new attribute", || xattr(b"n", b""));
            refused(&v, "longer attribute", || xattr(b"name", b"1234567"));

            // What does not grow is never refused.
            v.write(&ann, f, 0, &[3; 190], VOLATILE).unwrap();
            xattr(b"name", b"654321").unwrap();
            v.create(&ann, ROOT, b"empty", 0o600).unwrap();
            v.link(&ann, f, ROOT, b"second").unwrap();
            v.rename(&ann, ROOT, b"second", ROOT, b"third").unwrap();

            // A limit below the usage refuses growth, not shrinking.
            v.set_quota(subject, bytes(10)).unwrap();
            refused(&v, "write", || v.write(&ann, f, 190, b"x", VOLATILE));
            v.setattr(&ann, f, size(150)).unwrap();
            refused(&v, "grow back", || v.setattr(&ann, f, size(151)));

            // Taking over a file counts all of it for its new owner; for the dataset nothing
            // changes.
            let take = || v.setattr(&root(), theirs, give(10, 20));
            if subject == Dataset {
                take().unwrap();
            } else {
                refused(&v, "chown", take);
                v.setattr(&root(), f, give(12, 22)).unwrap();
                assert_eq!(usage(&v, subject).bytes, 0);
            }

            // Inodes.
            let now = usage(&v, subject).inodes;
            v.set_quota(subject, inodes(now + 1)).unwrap();
            v.symlink(&ann, ROOT, b"last", b"t").unwrap();
            refused(&v, "create", || v.create(&ann, ROOT, b"no", 0o600));
            refused(&v, "mkdir", || v.mkdir(&ann, ROOT, b"no", 0o700));
            refused(&v, "symlink", || v.symlink(&ann, ROOT, b"no", b"t"));
            refused(&v, "mknod", || {
                let fifo = crate::vfs::SpecialFileKind::Fifo;
                v.mknod(&ann, ROOT, b"no", fifo, 0o600, None)
            });
            v.write(&ann, f, 0, &[4; 500], VOLATILE).unwrap();
            // Replacing an own file frees its inode in the same step; removing one makes room.
            v.rename(&ann, ROOT, b"last", ROOT, b"empty").unwrap();
            v.create(&ann, ROOT, b"last", 0o600).unwrap();
            v.unlink(&ann, ROOT, b"last").unwrap();
            v.mkdir(&ann, ROOT, b"last", 0o700).unwrap();

            // Removing the limit ends it.
            v.set_quota(subject, QuotaLimits::default()).unwrap();
            v.create(&ann, ROOT, b"no", 0o600).unwrap();
            assert_eq!(v.verify_quotas().unwrap(), []);
            v.close().unwrap();
        }
    }
}

fn defaults(limits: QuotaLimits, shared: &[u32]) -> UserDefaults {
    UserDefaults {
        limits,
        shared: shared.iter().copied().collect(),
    }
}

/// A user without own limits has the default, to the byte; an own limit wins in both directions, each
/// field on its own, and nobody else has the default.
#[test]
fn a_user_without_a_limit_has_the_default() {
    for crypto in [None, Some(make_crypto(33))] {
        let s = Stack::new();
        let v = counting(&s, crypto.clone());
        let both = QuotaLimits {
            bytes: Some(100),
            inodes: Some(3),
        };
        v.set_user_defaults(defaults(both, &[50]));
        // Only the first call counts.
        v.set_user_defaults(defaults(bytes(1), &[]));

        let ann = who(10, 20);
        let f = v.create(&ann, ROOT, b"f", 0o666).unwrap().ino;
        v.write(&ann, f, 0, &[1; 100], VOLATILE).unwrap();
        refused(&v, "a byte more", || v.write(&ann, f, 100, b"x", VOLATILE));
        refused(&v, "by root", || v.write(&root(), f, 100, b"x", VOLATILE));
        let of = |uid| v.quota(User(uid)).unwrap();
        assert_eq!(
            (of(10).limits, of(10).default),
            (QuotaLimits::default(), both)
        );
        assert_eq!(of(10).in_force(), both);

        // More for the space, and the files stay as they are; then less than the default.
        v.set_quota(User(10), bytes(200)).unwrap();
        v.write(&ann, f, 100, &[1; 100], VOLATILE).unwrap();
        refused(&v, "own limit", || v.write(&ann, f, 200, b"x", VOLATILE));
        assert_eq!((of(10).limits, of(10).default), (bytes(200), inodes(3)));
        v.create(&ann, ROOT, b"2", 0o600).unwrap();
        v.create(&ann, ROOT, b"3", 0o600).unwrap();
        refused(&v, "a file more", || v.create(&ann, ROOT, b"4", 0o600));
        v.set_quota(User(10), bytes(20)).unwrap();
        refused(&v, "grow", || v.write(&ann, f, 200, b"x", VOLATILE));
        v.setattr(&ann, f, size(20)).unwrap();
        // Without it the default is back.
        v.set_quota(User(10), QuotaLimits::default()).unwrap();
        v.setattr(&ann, f, size(100)).unwrap();
        refused(&v, "default again", || v.setattr(&ann, f, size(101)));

        // Root and a user that many people share have none; neither has a group or the dataset.
        for uid in [0, 50] {
            let many = who(uid, 20);
            for name in [b"a", b"b", b"c", b"d"] {
                let name = [&name[..], uid.to_string().as_bytes()].concat();
                let big = v.create(&many, ROOT, &name, 0o666).unwrap().ino;
                v.write(&many, big, 0, &[1; 200], VOLATILE).unwrap();
            }
            assert_eq!(of(uid).in_force(), QuotaLimits::default());
        }
        assert!(usage(&v, Group(20)).bytes > 1000);

        // Taking over a file counts for the new owner.
        let theirs = v.create(&who(50, 20), ROOT, b"theirs", 0o666).unwrap().ino;
        v.write(&root(), theirs, 0, &[1; 101], VOLATILE).unwrap();
        refused(&v, "chown", || v.setattr(&root(), theirs, give(11, 20)));
        v.setattr(&root(), theirs, size(100)).unwrap();
        v.setattr(&root(), theirs, give(11, 20)).unwrap();

        let listed = v.list_quotas(None, 100).unwrap();
        for q in listed {
            assert_eq!(q, v.quota(q.subject).unwrap());
        }
        // Nothing of it is stored.
        assert!(!v.with_view(|r| has_limits(r)).unwrap());
        v.close().unwrap();

        // After a restart with less, what is there stays and only shrinks.
        let v = s.open(options(crypto)).unwrap();
        v.write(&ann, f, 100, b"x", VOLATILE).unwrap();
        v.close().unwrap();
    }
}

/// A smaller default after a restart deletes nothing; the changes of before are replayed although they
/// would be refused now.
#[test]
fn another_default_after_a_crash_refuses_no_replay() {
    let mut s = Native::new(0x9a07_d000, false);
    let v = s.open();
    let open = SetAttr {
        mode: Some(0o777),
        ..SetAttr::default()
    };
    v.setattr(&root(), ROOT, open).unwrap();
    v.set_quota_accounting(true).unwrap();
    v.set_user_defaults(defaults(bytes(1000), &[]));
    v.checkpoint().unwrap();
    let ann = who(10, 20);
    let f = v.create(&ann, ROOT, b"f", 0o666).unwrap().ino;
    v.write(&ann, f, 0, &[1; 1000], Durability::LocalDurable)
        .unwrap();
    v.sync().unwrap();
    drop(v);
    s.crash(true, &mut SeededRng::new(1));
    let v = s.open();
    v.set_user_defaults(defaults(bytes(10), &[]));
    assert_eq!(v.quota(User(10)).unwrap().usage.bytes, 1000);
    assert_eq!(v.verify_quotas().unwrap(), []);
    let more = v.write(&ann, f, 1000, b"x", VOLATILE);
    assert_eq!(kind(more), ErrorKind::QuotaExceeded);
    v.write(&ann, f, 0, &[2; 1000], VOLATILE).unwrap();
    v.setattr(&ann, f, size(900)).unwrap();
    v.close().unwrap();
}

/// Records of WP-2.4c are counted and refused like the plain ones.
#[test]
fn records_with_an_acl_are_limited_too() {
    let s = Stack::new();
    let v = counting(&s, None);
    let d = v.mkdir(&root(), ROOT, b"d", 0o777).unwrap().ino;
    let grant = allow(AceWho::Everyone, AceMask::ALL);
    let template = Acl::new(vec![inheritable(grant)]).unwrap();
    v.setacl(&root(), d, &template).unwrap();
    v.set_quota(User(0), QuotaLimits::default()).unwrap_err();
    v.set_quota(Group(5), inodes(1)).unwrap();
    let p = Principal::new(0, 5, &[]).unwrap();
    let f = v.create(&p, d, b"f", 0o640).unwrap().ino;
    assert_eq!(usage(&v, Group(5)), used(0, 1));
    refused(&v, "create with ACL", || v.create(&p, d, b"g", 0o640));
    v.set_quota(Group(5), bytes(10)).unwrap();
    let both = |n| SetAttr {
        mode: Some(0o600),
        ..size(n)
    };
    refused(&v, "setattr with ACL", || v.setattr(&p, f, both(11)));
    v.setattr(&p, f, both(10)).unwrap();
    assert_eq!(usage(&v, Group(5)), used(10, 1));
    v.checkpoint().unwrap();
    assert_eq!(v.verify_quotas().unwrap(), []);
}

#[test]
fn refused_creations_use_no_ids_and_log_nothing() {
    let s = Stack::new();
    let v = counting(&s, None);
    v.set_quota(User(10), inodes(1)).unwrap();
    v.create(&who(10, 20), ROOT, b"f", 0o600).unwrap();
    let before = (v.last_lsn(), v.next_inode_id().unwrap());
    // More than one block of ids.
    for _ in 0..3000 {
        let again = v.create(&who(10, 20), ROOT, b"g", 0o600);
        assert_eq!(kind(again), ErrorKind::QuotaExceeded);
    }
    assert_eq!((v.last_lsn(), v.next_inode_id().unwrap()), before);
}

#[test]
fn the_switch_counts_repairs_and_clears() {
    for crypto in [None, Some(make_crypto(32))] {
        let c = crypto.as_deref();
        let s = Stack::new();
        let v = s.open(options(crypto.clone())).unwrap();
        assert!(!v.quota_accounting());
        for off in [
            kind(v.quota(Dataset)),
            kind(v.list_quotas(None, 1)),
            kind(v.verify_quotas()),
            kind(v.set_quota(User(1), bytes(1))),
        ] {
            assert_eq!(off, ErrorKind::InvalidConfig);
        }
        let lsn = v.last_lsn();
        v.set_quota_accounting(false).unwrap();
        assert_eq!(v.last_lsn(), lsn, "off while off does nothing");

        // An existing tree, partly not applied yet; and an ACL, whose format bit must survive.
        let d = v.mkdir(&root(), ROOT, b"d", 0o777).unwrap().ino;
        let f = v.create(&who(10, 20), d, b"f", 0o644).unwrap().ino;
        v.setacl(&root(), f, &Acl::empty()).unwrap();
        v.checkpoint().unwrap();
        v.write(&root(), f, 0, &[1; 70], VOLATILE).unwrap();
        v.set_quota_accounting(true).unwrap();
        assert!(v.quota_accounting());
        assert_eq!(usage(&v, Dataset), used(70, 3));
        assert_eq!(usage(&v, User(0)), used(0, 2));
        assert_eq!(usage(&v, User(10)), used(70, 1));
        assert_eq!(usage(&v, Group(20)), used(70, 1));
        assert_eq!(usage(&v, User(99)), used(0, 0));
        assert_ne!(
            stored_flags(&s.engine.inner).stamp.incompat & INCOMPAT_ACL,
            0
        );

        for subject in [User(0), Group(0)] {
            assert_eq!(
                kind(v.set_quota(subject, bytes(1))),
                ErrorKind::InvalidArgument
            );
        }
        v.set_quota(User(10), bytes(1000)).unwrap();
        assert_eq!(
            kind(v.set_quota_accounting(false)),
            ErrorKind::InvalidArgument
        );
        v.checkpoint().unwrap();

        // A counter that drifted is reported, still moves by the right amount, and is repaired
        // with the limits kept.
        poke(
            &s.engine.inner,
            &[usage_kv(User(10), Some(&used(1, 1)), c).unwrap()],
        );
        assert_eq!(v.verify_quotas().unwrap().len(), 1);
        v.write(&root(), f, 70, &[1; 5], VOLATILE).unwrap();
        v.checkpoint().unwrap();
        assert_eq!(usage(&v, User(10)), used(6, 1));
        v.set_quota_accounting(true).unwrap();
        assert_eq!(v.verify_quotas().unwrap(), []);
        assert_eq!(usage(&v, User(10)), used(75, 1));
        assert_eq!(v.quota(User(10)).unwrap().limits, bytes(1000));

        // A row that cannot be read stops what would change it before anything is logged.
        poke(
            &s.engine.inner,
            &[(User(10).usage_key(), Some(vec![9; 32]))],
        );
        let lsn = v.last_lsn();
        let write = v.write(&root(), f, 75, &[1; 5], VOLATILE);
        assert!(matches!(
            kind(write),
            ErrorKind::Corrupt | ErrorKind::UnsupportedFormat
        ));
        assert_eq!(v.last_lsn(), lsn);
        assert!(v.failures().is_empty());
        v.set_quota_accounting(true).unwrap();
        assert_eq!(usage(&v, User(10)), used(75, 1));

        // A profile switch keeps the flag and the counters.
        v.switch_profile(SemanticProfile::Mixed).unwrap();
        assert!(stored_flags(&s.engine.inner).has_quota());
        assert_eq!(v.verify_quotas().unwrap(), []);
        v.set_quota_accounting(true).unwrap();
        assert!(stored_flags(&s.engine.inner).stamp.incompat & INCOMPAT_ACL != 0);

        v.set_quota(User(10), QuotaLimits::default()).unwrap();
        v.set_quota_accounting(false).unwrap();
        assert!(!v.quota_accounting());
        assert!(!stored_flags(&s.engine.inner).has_quota());
        let rows = count_prefix(&s.engine.inner, PREFIX_QUOTA);
        assert_eq!(rows, 0, "no row is left");
        v.write(&root(), f, 0, &[1; 500], VOLATILE).unwrap();
        v.close().unwrap();
    }
}

#[test]
fn listing_pages_through_every_subject() {
    let s = Stack::new();
    let v = counting(&s, None);
    for n in [3u32, 1, 2] {
        v.create(&who(n, n + 10), ROOT, &[b'0' + n as u8], 0o600)
            .unwrap();
    }
    // Subjects with a limit and no file.
    v.set_quota(User(2_000), bytes(5)).unwrap();
    v.set_quota(Group(12), inodes(9)).unwrap();
    v.set_quota(Dataset, inodes(100)).unwrap();
    let all = v.list_quotas(None, 100).unwrap();
    let subjects: Vec<_> = all.iter().map(|q| q.subject).collect();
    assert_eq!(
        subjects,
        [
            Dataset,
            User(0),
            User(1),
            User(2),
            User(3),
            User(2_000),
            Group(0),
            Group(11),
            Group(12),
            Group(13)
        ]
    );
    for q in &all {
        assert_eq!(*q, v.quota(q.subject).unwrap());
    }
    // The same rows from the overlay and from the engine.
    v.checkpoint().unwrap();
    for limit in 1..=11 {
        let mut paged = Vec::new();
        loop {
            let page = v
                .list_quotas(
                    paged.last().map(|q: &crate::vfs::QuotaStatus| q.subject),
                    limit,
                )
                .unwrap();
            assert!(page.len() <= limit);
            if page.is_empty() {
                break;
            }
            paged.extend(page);
        }
        assert_eq!(paged, all, "pages of {limit}");
    }
}

/// Recovery replays wrapped records, frees orphans with their charge, and a read-only open shows
/// the counters of records it cannot apply.
#[test]
fn recovery_and_read_only_open_keep_the_counters() {
    for crypto in [None, Some(make_crypto(33))] {
        for power in [false, true] {
            let mut s = Stack::new();
            let v = counting(&s, crypto.clone());
            let ann = who(10, 20);
            let f = v.create(&ann, ROOT, b"f", 0o600).unwrap().ino;
            v.write(&ann, f, 0, &[1; 100], Durability::LocalDurable)
                .unwrap();
            v.set_quota(User(10), bytes(150)).unwrap();
            let gone = v.create(&ann, ROOT, b"gone", 0o600).unwrap().ino;
            v.write(&ann, gone, 0, &[1; 30], Durability::LocalDurable)
                .unwrap();
            let owner = LockOwner::new(ProtocolKind::Internal, *b"t");
            v.open_handle(&ann, gone, owner, ShareAccess::READ, ShareMode::ALL)
                .unwrap();
            v.unlink(&ann, ROOT, b"gone").unwrap();
            assert_eq!(usage(&v, User(10)), used(130, 2), "open, so still counted");
            drop(v);
            s.crash(power, &mut SeededRng::new(5));

            let v = s.open(options(crypto.clone())).unwrap();
            assert!(v.quota_accounting());
            assert_eq!(usage(&v, User(10)), used(100, 1));
            assert_eq!(v.quota(User(10)).unwrap().limits, bytes(150));
            assert_eq!(v.verify_quotas().unwrap(), []);
            refused(&v, "write", || v.write(&ann, f, 150, b"x", VOLATILE));

            // Read-only: the last records stay in the journal and are shown anyway.
            v.write(&ann, f, 0, &[1; 120], Durability::LocalDurable)
                .unwrap();
            v.set_quota(User(10), bytes(151)).unwrap();
            drop(v);
            let mut rec = stored_flags(&s.engine.inner);
            rec.stamp.ro_compat |= 1 << 7;
            poke(
                &s.engine.inner,
                &[(format_key(), Some(rec.encode().to_vec()))],
            );
            let v = s.open(options(crypto.clone())).unwrap();
            assert_eq!(v.failures(), vec![FailureCause::ReadOnlyFormat]);
            assert!(v.quota_accounting());
            assert_eq!(usage(&v, User(10)), used(120, 1));
            assert_eq!(v.quota(User(10)).unwrap().limits, bytes(151));
            assert_eq!(v.verify_quotas().unwrap(), []);
            assert_eq!(kind(v.set_quota_accounting(true)), ErrorKind::ReadOnly);
            assert_eq!(kind(v.set_quota(User(10), bytes(1))), ErrorKind::ReadOnly);
        }
    }
}

/// A read-only open that finds the switch itself in the journal counts the state at that point.
#[test]
fn read_only_open_with_an_unapplied_switch() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
    v.write(&root(), f, 0, &[1; 40], VOLATILE).unwrap();
    v.checkpoint().unwrap();
    // The switch is logged by hand, so nothing applies it.
    let format = stored_flags(&s.engine.inner).with_quota(true);
    let lock = v.begin().unwrap();
    v.log(&lock, Record::SetQuotaAccounting { on: true, format })
        .unwrap();
    drop(lock);
    v.make_durable().unwrap();
    drop(v);
    let mut rec = stored_flags(&s.engine.inner);
    rec.stamp.ro_compat |= 1 << 7;
    poke(
        &s.engine.inner,
        &[(format_key(), Some(rec.encode().to_vec()))],
    );
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.failures(), vec![FailureCause::ReadOnlyFormat]);
    assert!(v.quota_accounting());
    assert_eq!(usage(&v, Dataset), used(40, 2));
    assert_eq!(v.verify_quotas().unwrap(), []);
}

/// Damaged counters do not keep a dataset with orphans closed.
#[test]
fn recovery_repairs_counters_it_needs() {
    for damage in [Some(vec![9; 32]), None] {
        let mut s = Stack::new();
        let v = counting(&s, None);
        let ann = who(10, 20);
        let f = v.create(&ann, ROOT, b"f", 0o600).unwrap().ino;
        let owner = LockOwner::new(ProtocolKind::Internal, *b"t");
        v.open_handle(&ann, f, owner, ShareAccess::READ, ShareMode::ALL)
            .unwrap();
        v.unlink(&ann, ROOT, b"f").unwrap();
        v.set_quota(User(10), inodes(7)).unwrap();
        v.checkpoint().unwrap();
        drop(v);
        s.crash(true, &mut SeededRng::new(6));
        poke(&s.engine.inner, &[(Dataset.usage_key(), damage)]);
        let v = s.open(manual_options()).unwrap();
        assert!(v.failures().is_empty());
        assert_eq!(v.verify_quotas().unwrap(), []);
        assert_eq!(usage(&v, Dataset), used(0, 1));
        assert_eq!(v.quota(User(10)).unwrap().limits, inodes(7));
    }
}

/// Applies everything, then returns the record `f` logs and its LSN.
fn logged<T>(v: &TVfs, f: impl FnOnce() -> Result<T>) -> (Lsn, Record) {
    // Only what is durable is applied.
    v.sync().unwrap();
    v.checkpoint().unwrap();
    let from = v.last_lsn();
    f().map(drop).unwrap();
    let all = Lsn::new(u64::MAX);
    let mut records = v
        .inner
        .overlay
        .read()
        .unwrap()
        .take(from, all, usize::MAX, u64::MAX);
    assert_eq!(records.len(), 1);
    let p = records.remove(0);
    (p.lsn, p.record.as_ref().clone())
}

/// Everything that contradicts the state is refused before it is applied (E5).
#[test]
fn records_that_miscount_are_refused() {
    let s = Stack::new();
    let v = counting(&s, None);
    let f = v.create(&who(10, 20), ROOT, b"f", 0o600).unwrap().ino;
    let (lsn, rec) = logged(&v, || v.write(&root(), f, 0, &[1; 9], VOLATILE));
    let Record::Charged { rows, inner } = rec.clone() else {
        panic!("not wrapped: {rec:?}");
    };
    let r = s.engine.inner.read().unwrap();
    let check = |rec: &Record| check_preconditions(&r, rec, lsn, None);
    check(&rec).unwrap();
    let bad = |rec: &Record| assert_eq!(kind(check(rec)), ErrorKind::Corrupt, "{rec:?}");
    let with = |rows| Record::Charged {
        rows,
        inner: inner.clone(),
    };
    bad(&inner);
    bad(&with(Vec::new()));
    bad(&with(rows[..2].to_vec()));
    for i in 0..rows.len() {
        let mut wrong = rows.clone();
        wrong[i].1 = wrong[i].1.map(|u| used(u.bytes + 1, u.inodes));
        bad(&with(wrong));
        let mut wrong = rows.clone();
        wrong[i].1 = None;
        bad(&with(wrong));
    }
    let mut more = rows.clone();
    more.push((Group(4_000), Some(used(1, 1))));
    bad(&with(more));
    bad(&Record::Charged {
        rows: rows.clone(),
        inner: Box::new(rec.clone()),
    });
    let mut format = stored_flags(&s.engine.inner);
    format.dataset = nerofs_core::id::DatasetId::from_bytes([9; 16]);
    bad(&Record::SetQuotaAccounting { on: true, format });
    drop(r);

    // Unsorted and duplicate rows never get into the journal, nor out of it.
    let mut unsorted = rows.clone();
    unsorted.swap(0, 1);
    let twice = vec![rows[0], rows[0]];
    for rows in [unsorted, twice] {
        assert_eq!(
            kind(record::encode(&with(rows), Lsn::new(1), None)),
            ErrorKind::Corrupt
        );
    }

    // A record that changes no counter must not be wrapped.
    let chmod = SetAttr {
        mode: Some(0o644),
        ..SetAttr::default()
    };
    let (lsn, free) = logged(&v, || v.setattr(&root(), f, chmod));
    assert!(matches!(free, Record::Setattr(_)));
    let r = s.engine.inner.read().unwrap();
    check_preconditions(&r, &free, lsn, None).unwrap();
    let wrapped = Record::Charged {
        rows,
        inner: Box::new(free),
    };
    assert_eq!(
        kind(check_preconditions(&r, &wrapped, lsn, None)),
        ErrorKind::Corrupt
    );
    drop(r);

    // Off while a limit is set, and quota records on a dataset that does not count.
    let (_, limit) = logged(&v, || v.set_quota(User(10), bytes(1000)));
    v.checkpoint().unwrap();
    let r = s.engine.inner.read().unwrap();
    let format = stored_flags(&s.engine.inner).with_quota(false);
    let off = Record::SetQuotaAccounting { on: false, format };
    assert_eq!(
        kind(check_preconditions(&r, &off, lsn, None)),
        ErrorKind::Corrupt
    );
    drop(r);
    v.set_quota(User(10), QuotaLimits::default()).unwrap();
    v.set_quota_accounting(false).unwrap();
    let (lsn, plain) = logged(&v, || v.write(&root(), f, 9, &[1; 9], VOLATILE));
    let r = s.engine.inner.read().unwrap();
    check_preconditions(&r, &plain, lsn, None).unwrap();
    for rec in [
        limit,
        Record::Charged {
            rows: vec![(Dataset, Some(used(18, 2)))],
            inner: Box::new(plain),
        },
    ] {
        assert_eq!(
            kind(check_preconditions(&r, &rec, lsn, None)),
            ErrorKind::Corrupt
        );
    }
}

/// Limits and usage are sealed at rest and in the journal.
#[test]
fn quota_values_are_never_stored_in_the_clear() {
    let secret = 0x5ec2_e7a1_90b3_44d7u64;
    let found = |crypto: Option<Arc<DatasetCrypto>>| {
        let s = Stack::new();
        let v = counting(&s, crypto);
        v.set_quota(User(10), bytes(u128::from(secret))).unwrap();
        let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
        let big = 0x3a_71c4u64;
        v.setattr(&root(), f, size(big)).unwrap();
        v.apply_pending().unwrap();
        v.sync().unwrap();
        let mut raw = Vec::new();
        for seg in s.dir.list().unwrap() {
            raw.push(s.dir.open(&seg).unwrap().read_all().unwrap());
        }
        let r = s.engine.inner.read().unwrap();
        raw.push(r.get(&User(10).limits_key()).unwrap().unwrap());
        raw.push(r.get(&Dataset.usage_key()).unwrap().unwrap());
        [secret, big].map(|n| {
            raw.iter()
                .filter(|b| b.windows(8).any(|w| w == n.to_be_bytes()))
                .count()
        })
    };
    let plain = found(None);
    assert!(plain.iter().all(|n| *n >= 2), "the scan finds clear values");
    assert_eq!(found(Some(make_crypto(34))), [0, 0]);
}

/// Usage of a model state; its operations set no attributes.
fn model_usage(m: &Model) -> Usage {
    let mut out = Usage::new();
    for a in m.all_attrs() {
        let bytes = if a.file_type == model::FileType::Regular {
            u128::from(a.size)
        } else {
            0
        };
        for subject in [Dataset, User(a.uid), Group(a.gid)] {
            let u = out.entry(subject).or_default();
            u.bytes += bytes;
            u.inodes += 1;
        }
    }
    out
}

fn over(before: &Usage, after: &Usage, limits: &[(QuotaSubject, QuotaLimits)]) -> bool {
    limits.iter().any(|(subject, limit)| {
        let of = |u: &Usage| u.get(subject).copied().unwrap_or_default();
        let (b, a) = (of(before), of(after));
        limit
            .bytes
            .is_some_and(|l| a.bytes > b.bytes && a.bytes > l)
            || limit
                .inodes
                .is_some_and(|l| a.inodes > b.inodes && a.inodes > l)
    })
}

/// A simulated dataset on one of the data planes.
trait Plane: Sized {
    type Data: DataStore + 'static;

    fn new(seed: u64, encrypted: bool) -> Self;
    fn open(&self) -> Vfs<CrashEngine, CrashDir, Self::Data>;
    fn crash(&mut self, power: bool, rng: &mut SeededRng);
    fn clock(&self) -> Arc<ManualClock>;
    fn engine(&self) -> Arc<CrashEngine>;
    fn crypto(&self) -> Option<Arc<DatasetCrypto>>;
    /// Work the plane does on its own, chosen by `r`.
    fn maintain(v: &Vfs<CrashEngine, CrashDir, Self::Data>, r: u64);
    /// The durability to ask for when the model's call asks for `class`.
    fn class(class: Durability) -> Durability;
}

struct Native(Stack, Option<Arc<DatasetCrypto>>);

impl Plane for Native {
    type Data = CrashData;

    fn new(seed: u64, encrypted: bool) -> Self {
        Self(Stack::new(), encrypted.then(|| make_crypto(seed)))
    }

    fn open(&self) -> TVfs {
        self.0.open(options(self.crypto())).unwrap()
    }

    fn crash(&mut self, power: bool, rng: &mut SeededRng) {
        self.0.crash(power, rng);
    }

    fn clock(&self) -> Arc<ManualClock> {
        Arc::clone(&self.0.clock)
    }

    fn engine(&self) -> Arc<CrashEngine> {
        Arc::clone(&self.0.engine)
    }

    fn crypto(&self) -> Option<Arc<DatasetCrypto>> {
        self.1.clone()
    }

    fn maintain(_: &TVfs, _: u64) {}

    fn class(class: Durability) -> Durability {
        class
    }
}

impl Plane for object_crash::ObjStack {
    type Data = ObjectData<CrashPacks>;

    fn new(seed: u64, encrypted: bool) -> Self {
        let mut s = Self::new(seed, encrypted);
        s.retain_journal = seed % 4 < 2;
        s
    }

    fn open(&self) -> ObjVfs {
        self.open().unwrap().0
    }

    fn crash(&mut self, power: bool, rng: &mut SeededRng) {
        let death = if power {
            Death::PowerReordered
        } else {
            Death::Kill
        };
        self.crash(death, rng);
    }

    fn clock(&self) -> Arc<ManualClock> {
        Arc::clone(&self.clock)
    }

    fn engine(&self) -> Arc<CrashEngine> {
        Arc::clone(&self.engine)
    }

    fn crypto(&self) -> Option<Arc<DatasetCrypto>> {
        self.crypto.clone()
    }

    fn maintain(v: &ObjVfs, r: u64) {
        if r.is_multiple_of(2) {
            v.run_gc(&eager_gc()).unwrap();
        } else {
            v.drain_remote().unwrap();
        }
    }

    /// This plane has a remote tier, which the model does not know.
    fn class(class: Durability) -> Durability {
        match class {
            Durability::RemoteDurable => Durability::LocalDurable,
            class => class,
        }
    }
}

#[test]
fn random_operations_under_limits_agree_with_the_model() {
    let cases = env_count("NEROFS_VFS_QUOTA_MODEL_CASES", 200);
    let ops = env_count("NEROFS_VFS_QUOTA_MODEL_OPS", 60);
    model_run::<Native>(cases, ops);
}

#[test]
fn random_operations_under_limits_agree_with_the_model_on_objects() {
    let cases = env_count("NEROFS_VFS_QUOTA_OBJ_MODEL_CASES", 100);
    let ops = env_count("NEROFS_VFS_QUOTA_OBJ_MODEL_OPS", 60);
    model_run::<object_crash::ObjStack>(cases, ops);
}

/// T-P1 with counters and limits: the VFS refuses exactly the operations the rules refuse, and
/// after every step each subject's counters are the model's. In half of the cases users without a limit
/// have a default, another one after each crash.
fn model_run<P: Plane>(cases: u64, ops: u64) {
    let (mut refusals, mut by_default, mut done) = (0u64, 0u64, 0u64);
    for case in 0..cases {
        let seed = 0x9a07_b000 + case;
        let mut rng = SeededRng::new(seed);
        let mut s = P::new(seed, case % 2 == 1);
        let (crypto, clock) = (s.crypto(), s.clock());
        let mut v = s.open();
        let mut m = Model::new(&*clock);
        v.set_quota_accounting(true).unwrap();
        let mut limits: Vec<(QuotaSubject, QuotaLimits)> = Vec::new();
        let draw = |rng: &mut SeededRng, m: &Model| {
            let r = rng.next_u64().unwrap();
            let users: Vec<_> = model_usage(m).into_keys().collect();
            let shared = match users[((r >> 32) as usize) % users.len()] {
                User(uid) => vec![uid],
                _ => Vec::new(),
            };
            let limits = QuotaLimits {
                bytes: (r & 3 != 0).then_some(u128::from(r >> 8 & 0x7ff)),
                inodes: (r & 3 != 1).then_some(r >> 24 & 3),
            };
            defaults(limits, &shared)
        };
        let mut given = (case % 4 >= 2).then(|| draw(&mut rng, &m));
        if let Some(d) = &given {
            v.set_user_defaults(d.clone());
        }
        for step in 0..ops {
            let r = rng.next_u64().unwrap();
            let ctx = format!("seed {seed} step {step}");
            if r.is_multiple_of(8) {
                let known: Vec<_> = model_usage(&m).into_iter().collect();
                let (subject, u) = known[((r >> 8) as usize) % known.len()];
                if !matches!(subject, User(0) | Group(0)) {
                    let limit = QuotaLimits {
                        bytes: (r >> 20 & 1 == 0).then_some(u.bytes + u128::from(r >> 24 & 0xfff)),
                        inodes: (r >> 21 & 1 == 0).then_some(u.inodes + (r >> 40 & 3)),
                    };
                    v.set_quota(subject, limit).unwrap();
                    limits.retain(|(s, _)| *s != subject);
                    limits.push((subject, limit));
                }
            }
            let mut call = model::generate_call(&mut rng, &m);
            if let Op::Write { class, .. } = &mut call.op {
                *class = P::class(*class);
            }
            let mut next = m.clone();
            let want = model::apply(&mut next, &call, &*clock);
            let (before, after) = (model_usage(&m), model_usage(&next));
            let got = run_vfs(&v, &call);
            let mut hold = limits.clone();
            if let Some(d) = &given {
                for subject in after.keys() {
                    let User(uid) = *subject else { continue };
                    if uid == 0 || d.shared.contains(&uid) {
                        continue;
                    }
                    let own = limits.iter().find(|(s, _)| s == subject);
                    let own = own.map_or_else(QuotaLimits::default, |(_, l)| *l);
                    let limit = QuotaLimits {
                        bytes: own.bytes.or(d.limits.bytes),
                        inodes: own.inodes.or(d.limits.inodes),
                    };
                    by_default += u64::from(
                        !matches!(want, Outcome::Err(_))
                            && over(&before, &after, &[(*subject, limit)])
                            && !over(&before, &after, &limits),
                    );
                    hold.push((*subject, limit));
                }
            }
            if !matches!(want, Outcome::Err(_)) && over(&before, &after, &hold) {
                refusals += 1;
                assert_eq!(
                    got,
                    Outcome::Err(ErrorKind::QuotaExceeded),
                    "{ctx}: {call:?}"
                );
            } else {
                assert_eq!(got, want, "{ctx}: {call:?}");
                m = next;
            }
            done += 1;
            let counted = v
                .with_view(|view| all_stored_usage(view, crypto.as_deref()))
                .unwrap();
            assert_eq!(counted, model_usage(&m), "{ctx}: {call:?}");
            match r >> 56 {
                0..=40 => {
                    v.apply_pending().unwrap();
                }
                41..=48 => v.checkpoint().unwrap(),
                49..=54 => {
                    // Everything acknowledged must survive, so sync first.
                    let sync = model::Call {
                        who: root(),
                        op: Op::Sync,
                    };
                    let _ = run_vfs(&v, &sync);
                    model::apply(&mut m, &sync, &*clock);
                    drop(v);
                    s.crash(r & 1 == 0, &mut rng);
                    v = s.open();
                    given = given.map(|_| draw(&mut rng, &m));
                    if let Some(d) = &given {
                        v.set_user_defaults(d.clone());
                    }
                    let next = InodeId::new(v.next_inode_id().unwrap()).unwrap();
                    assert!(m.set_next_inode(next));
                }
                55..=70 => P::maintain(&v, r >> 56),
                _ => {}
            }
        }
        assert_eq!(vfs_state(&v).unwrap(), model_state(&m), "seed {seed}");
        assert_eq!(v.verify_quotas().unwrap(), []);
        v.close().unwrap();
        let engine = s.engine();
        let r = engine.inner.read().unwrap();
        assert_eq!(naive_count(&r, crypto.as_deref()), model_usage(&m));
        for (subject, limit) in limits {
            assert_eq!(
                stored_limits(&r, subject, crypto.as_deref()).unwrap(),
                limit
            );
        }
    }
    println!(
        "quota model: {done} operations, {refusals} refused by a limit, {by_default} only by the default"
    );
    assert!(refusals > cases / 10, "too few refusals: {refusals}");
    assert!(
        by_default > cases / 20,
        "too few by the default: {by_default}"
    );
}

/// The mixed crash workload of `crash_random_workload` with accounting on: after every recovery
/// the counters equal a recount (E5).
#[test]
fn quota_recount_after_crash_t_c1() {
    let points = env_count("NEROFS_VFS_QUOTA_CRASH_POINTS", 300);
    let (mut inside, mut charged) = (0, 0);
    // Variants that always change a counter; more points hit a WRITE or SETATTR that did.
    let counts = [
        "create",
        "create_excl",
        "mkdir",
        "symlink",
        "rmdir",
        "rename_over_file",
        "rename_over_dir",
    ];
    for seed in 0..points {
        let crypto = (seed % 4 == 3).then(|| make_crypto(seed));
        let fired = sweep_point_with(
            0x9a07_c000 + seed,
            &MIXES[(seed % MIXES.len() as u64) as usize],
            VfsOptions {
                crypto,
                ..sweep_options()
            },
            |v| v.set_quota_accounting(true).unwrap(),
            |v, ctx| {
                assert!(v.quota_accounting(), "{ctx}");
                assert_eq!(v.verify_quotas().unwrap(), [], "{ctx}");
            },
        );
        inside += u64::from(fired.is_some());
        charged += u64::from(fired.is_some_and(|v| counts.contains(&v)));
    }
    println!(
        "quota crash sweep: {points} crash points, {inside} inside an operation, {charged} of them inside a CHARGED record"
    );
    assert!(charged >= points / 10, "{charged} of {points}");
}

/// Every I/O call of the switch and of a limit change is a crash point: afterwards the dataset is
/// in the old or the new state, and in the new one if the call returned.
#[test]
fn quota_admin_crash_points() {
    type Step = fn(&TVfs) -> Result<()>;
    let steps: [(&str, bool, Step); 5] = [
        ("on", false, |v| v.set_quota_accounting(true)),
        ("off", true, |v| v.set_quota_accounting(false)),
        ("repair", true, |v| v.set_quota_accounting(true)),
        ("limit", true, |v| v.set_quota(User(1000), bytes(77))),
        ("no limit", true, |v| {
            v.set_quota(User(1000), QuotaLimits::default())
        }),
    ];
    let rounds = env_count("NEROFS_VFS_QUOTA_ADMIN_ROUNDS", 4);
    let mut points = std::collections::BTreeMap::<&str, u64>::new();
    for round in 0..rounds {
        for (name, start_on, step) in steps {
            for n in 1u64.. {
                let mut rng = SeededRng::new(round << 20 | n);
                let mut s = Stack::new();
                let v = s.open(manual_options()).unwrap();
                v.set_quota_accounting(start_on).unwrap();
                let mut m = Model::new(&*s.clock);
                let mut work = SeededRng::new(round);
                for i in 0..30 {
                    let call = model::generate_call(&mut work, &m);
                    model::apply(&mut m, &call, &*s.clock);
                    let _ = run_vfs(&v, &call);
                    if i == 15 {
                        v.checkpoint().unwrap();
                    }
                }
                if name == "no limit" {
                    v.set_quota(User(1000), bytes(5)).unwrap();
                }
                v.sync().unwrap();
                let state = vfs_state(&v).unwrap();
                s.cd.arm(n, None);
                let acked = step(&v).is_ok();
                let fired = s.cd.fired();
                drop(v);
                s.crash((round + n) % 2 == 0, &mut rng);

                let at = format!("{name}, round {round}, call {n}");
                let v = s.open(manual_options()).unwrap();
                assert_eq!(vfs_state(&v).unwrap(), state, "{at}");
                let on = v.quota_accounting();
                assert_eq!(on, stored_flags(&s.engine.inner).has_quota(), "{at}");
                match name {
                    "on" => assert!(on || !acked, "{at}"),
                    "off" => assert!(!on || !acked, "{at}"),
                    _ => assert!(on, "{at}"),
                }
                if on {
                    assert_eq!(v.verify_quotas().unwrap(), [], "{at}");
                    let limits = v.quota(User(1000)).unwrap().limits;
                    let none = QuotaLimits::default();
                    match name {
                        "limit" => assert!(limits == bytes(77) || !acked && limits == none, "{at}"),
                        "no limit" => {
                            assert!(limits == none || !acked && limits == bytes(5), "{at}")
                        }
                        _ => assert_eq!(limits, none, "{at}"),
                    }
                } else {
                    assert_eq!(count_prefix(&s.engine.inner, PREFIX_QUOTA), 0, "{at}");
                }
                if !fired {
                    break;
                }
                *points.entry(name).or_default() += 1;
            }
        }
    }
    println!("quota admin crash points: {points:?}");
    assert!(points.values().all(|n| *n >= rounds), "{points:?}");
    assert_eq!(points.len(), steps.len());
}

/// OQ-5 on the object plane: a full tier refuses writes, not the dataset, and removing data brings
/// them back.
#[test]
fn a_full_tier_refuses_writes_and_recovers() {
    let s = ObjStack::new(48 << 10, ChunkPolicy::TestSmallFastCdc);
    let v = s.open_with_options(48 << 10, manual_options()).unwrap();
    let mut rng = SeededRng::new(7);
    let name = |n: u32| format!("f{n}").into_bytes();
    let mut files = 0u32;
    let err = loop {
        assert!(files < 100, "the tier never fills");
        let f = v.create(&root(), ROOT, &name(files), 0o600).unwrap().ino;
        let mut data = vec![0; 4000];
        rng.fill_bytes(&mut data).unwrap();
        match v.write(&root(), f, 0, &data, Durability::LocalDurable) {
            Ok(_) => files += 1,
            Err(e) => break e,
        }
        if files.is_multiple_of(3) {
            v.checkpoint().unwrap();
        }
    };
    assert_eq!(err.kind(), ErrorKind::NoSpace);
    assert!(files >= 4, "refused after {files} files");
    // What was accepted can be applied; the dataset is healthy.
    v.checkpoint().unwrap();
    assert!(v.failures().is_empty());
    for n in 0..files {
        v.unlink(&root(), ROOT, &name(n)).unwrap();
    }
    v.checkpoint().unwrap();
    v.run_gc(&GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    })
    .unwrap();
    let f = v.lookup(&root(), ROOT, &name(files)).unwrap().ino;
    v.write(&root(), f, 0, &[5; 4000], Durability::LocalDurable)
        .unwrap();
    v.checkpoint().unwrap();
    assert_eq!(v.read(&root(), f, 0, 4000).unwrap(), [5; 4000]);
    v.close().unwrap();
}

/// What is logged and not applied counts, `min_free_bytes` stays free, and nothing but a write is
/// refused.
#[test]
fn space_admission_counts_the_backlog() {
    let s = Stack::new();
    let room = 40_000u64;
    let opts = |min_free_bytes| VfsOptions {
        min_free_bytes,
        ..manual_options()
    };
    let v = s.open(opts((1 << 30) - room)).unwrap();
    let f = v.create(&root(), ROOT, b"f", 0o600).unwrap().ino;
    let mut end = 0u64;
    let fill = |end: &mut u64| {
        while v.write(&root(), f, *end, &[1; 4000], VOLATILE).is_ok() {
            *end += 4000;
            assert!(*end <= room, "the backlog is not counted");
        }
    };
    fill(&mut end);
    assert!(end >= 12_000, "only {end} bytes accepted");
    let lsn = v.last_lsn();
    let write = v.write(&root(), f, end, &[1; 4000], VOLATILE);
    assert_eq!(kind(write), ErrorKind::NoSpace);
    assert_eq!(v.last_lsn(), lsn);
    assert!(v.failures().is_empty());
    assert_eq!(v.getattr(f).unwrap().size, end);

    // The refusal came after the backlog was applied, so the disk is really full.
    assert!(room - end < 4000 + 4096, "refused at {end} of {room}");
    v.checkpoint().unwrap();
    assert!(s.data.space().unwrap().avail_bytes >= (1 << 30) - room);

    v.unlink(&root(), ROOT, b"f").unwrap();
    v.checkpoint().unwrap();
    let g = v.create(&root(), ROOT, b"g", 0o600).unwrap().ino;
    v.write(&root(), g, 0, &[1; 4000], VOLATILE).unwrap();
    v.close().unwrap();
}

/// Journal and data on one file system: every write takes its room twice until the journal is
/// retired. The disk of the test panics if it is ever overrun.
#[test]
fn space_admission_with_one_disk_for_everything() {
    for size in [1_000_000u64, 3_000_000] {
        let mut s = Stack::new();
        s.disk = Some(size);
        let opts = || VfsOptions {
            // One segment is more than the disk: only an ended segment gives room back.
            journal: nerofs_journal::JournalOptions {
                segment_bytes: 64 << 20,
            },
            ..manual_options()
        };
        let v = s.open(opts()).unwrap();
        let mut full = 0;
        for round in 0..6u32 {
            let mut files = 0u32;
            let name = |n: u32| format!("f{n}").into_bytes();
            let err = loop {
                let f = match v.create(&root(), ROOT, &name(files), 0o600) {
                    Ok(a) => a.ino,
                    Err(e) => break e,
                };
                files += 1;
                let len = [3_000, 20_000, 700][(files % 3) as usize];
                if let Err(e) = v.write(&root(), f, 0, &vec![1; len], Durability::LocalDurable) {
                    break e;
                }
                assert!(files < 2_000, "the disk never fills");
                s.room();
            };
            assert_eq!(err.kind(), ErrorKind::NoSpace);
            assert!(v.failures().is_empty());
            full += files;
            assert!(files > 10, "round {round}: only {files} files");
            for n in 0..files {
                v.unlink(&root(), ROOT, &name(n)).unwrap();
            }
            s.room();
        }
        drop(v);
        let v = s.open(opts()).unwrap();
        v.create(&root(), ROOT, b"after", 0o600).unwrap();
        v.close().unwrap();
        println!("one disk of {size}: {full} files in 6 rounds");
    }
}

/// A damaged attribute row refuses the switch, before anything is logged, and nothing else; an orphan
/// that cannot be counted stays and does not keep the dataset closed.
#[test]
fn rows_that_cannot_be_counted_refuse_the_switch_only() {
    let mut s = Stack::new();
    let v = counting(&s, None);
    v.set_quota_accounting(false).unwrap();
    let ann = who(10, 20);
    let f = v.create(&ann, ROOT, b"f", 0o600).unwrap().ino;
    v.setxattr(
        &ann,
        f,
        XattrNamespace::User,
        b"n",
        b"v",
        SetXattrFlags::Default,
    )
    .unwrap();
    v.checkpoint().unwrap();
    let row = {
        let r = s.engine.inner.read().unwrap();
        let (start, end) = nerofs_metadata::schema::xattr_range(f);
        let rows = r
            .range(
                start.as_ref().map(Vec::as_slice),
                end.as_ref().map(Vec::as_slice),
                9,
            )
            .unwrap();
        rows[0].clone()
    };
    poke(&s.engine.inner, &[(row.0.clone(), Some(vec![1; 3]))]);
    let lsn = v.last_lsn();
    assert_eq!(kind(v.set_quota_accounting(true)), ErrorKind::Corrupt);
    assert_eq!(v.last_lsn(), lsn);
    assert!(!v.quota_accounting() && v.failures().is_empty());
    v.create(&ann, ROOT, b"g", 0o600).unwrap();
    drop(v);
    s.crash(true, &mut SeededRng::new(8));
    let v = s.open(manual_options()).unwrap();
    assert!(v.lookup(&root(), ROOT, b"g").is_ok());

    // The same with accounting on and the file an orphan.
    poke(&s.engine.inner, &[(row.0.clone(), Some(row.1))]);
    v.set_quota_accounting(true).unwrap();
    let owner = LockOwner::new(ProtocolKind::Internal, *b"t");
    v.open_handle(&ann, f, owner, ShareAccess::READ, ShareMode::ALL)
        .unwrap();
    v.unlink(&ann, ROOT, b"f").unwrap();
    v.checkpoint().unwrap();
    drop(v);
    s.crash(true, &mut SeededRng::new(9));
    poke(&s.engine.inner, &[(row.0, Some(vec![1; 3]))]);
    let v = s.open(manual_options()).unwrap();
    assert!(v.failures().is_empty());
    assert_eq!(usage(&v, User(10)), used(2, 2), "still counted");
    assert_eq!(kind(v.set_quota_accounting(true)), ErrorKind::Corrupt);
    v.create(&ann, ROOT, b"h", 0o600).unwrap();
    v.close().unwrap();
}

/// Every I/O call of an open that repairs the counters and reclaims an orphan is a crash point.
#[test]
fn recovery_repair_crash_points() {
    let mut points = 0;
    for n in 1u64.. {
        let mut s = Stack::new();
        let v = counting(&s, None);
        let ann = who(10, 20);
        let f = v.create(&ann, ROOT, b"f", 0o600).unwrap().ino;
        v.write(&ann, f, 0, &[1; 50], VOLATILE).unwrap();
        v.create(&ann, ROOT, b"g", 0o600).unwrap();
        let owner = LockOwner::new(ProtocolKind::Internal, *b"t");
        v.open_handle(&ann, f, owner, ShareAccess::READ, ShareMode::ALL)
            .unwrap();
        v.unlink(&ann, ROOT, b"f").unwrap();
        v.checkpoint().unwrap();
        drop(v);
        let mut rng = SeededRng::new(n);
        s.crash(true, &mut rng);
        poke(
            &s.engine.inner,
            &[(User(10).usage_key(), Some(vec![9; 32]))],
        );
        s.cd.arm(n, None);
        drop(s.open(manual_options()));
        let fired = s.cd.fired();
        s.crash(n % 2 == 0, &mut rng);
        let v = s.open(manual_options()).unwrap();
        assert_eq!(v.verify_quotas().unwrap(), [], "call {n}");
        assert_eq!(usage(&v, User(10)), used(0, 1), "call {n}");
        if !fired {
            break;
        }
        points += 1;
    }
    println!("recovery repair crash points: {points}");
    assert!(points >= 5);
}

/// Four clients at their limits, the background applier, and recounts and repairs in between.
fn stress<E, D, S>(open: impl Fn() -> Vfs<E, D, S>)
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let v = open();
    let everyone = SetAttr {
        mode: Some(0o777),
        ..SetAttr::default()
    };
    v.setattr(&root(), ROOT, everyone).unwrap();
    v.set_quota_accounting(true).unwrap();
    v.switch_profile(SemanticProfile::Mixed).unwrap();
    let limit = |uid: u32| 20_000 + u128::from(uid) * 1_000;
    for uid in 1..=4 {
        v.set_quota(User(uid), bytes(limit(uid))).unwrap();
    }
    let refusals = std::sync::atomic::AtomicU64::new(0);
    std::thread::scope(|t| {
        for uid in 1..=4u32 {
            let (v, refusals) = (&v, &refusals);
            t.spawn(move || {
                let p = who(uid, 100);
                let mut rng = SeededRng::new(u64::from(uid));
                for _ in 0..400 {
                    let r = rng.next_u64().unwrap();
                    // Names differ in case only, and clients share them.
                    let name = |r: u64| {
                        let c = b"aAbBcC"[(r % 6) as usize];
                        vec![c, b'0' + (r >> 4) as u8 % 4]
                    };
                    let (a, b) = (name(r >> 8), name(r >> 20));
                    let found = v.lookup(&p, ROOT, &a).map(|x| x.ino);
                    let done = match (r % 8, found) {
                        (0, _) => v.create(&p, ROOT, &a, 0o666).map(drop),
                        (1, _) => v.unlink(&p, ROOT, &a).map(drop),
                        (2, _) => v.rename(&p, ROOT, &a, ROOT, &b).map(drop),
                        (3, Ok(f)) => v.setattr(&p, f, size((r >> 32) % 9_000)).map(drop),
                        (4, Ok(f)) => {
                            let set = give(1 + (r >> 32) as u32 % 4, 100);
                            v.setattr(&root(), f, set).map(drop)
                        }
                        (_, Ok(f)) => {
                            let data = vec![7; 1 + (r >> 32) as usize % 4_000];
                            v.write(&p, f, (r >> 48) % 9_000, &data, VOLATILE).map(drop)
                        }
                        _ => Ok(()),
                    };
                    match done.map_err(|e| e.kind()) {
                        Err(ErrorKind::QuotaExceeded) => {
                            refusals.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Ok(())
                        | Err(
                            ErrorKind::NotFound
                            | ErrorKind::AlreadyExists
                            | ErrorKind::Stale
                            | ErrorKind::PermissionDenied,
                        ) => {}
                        Err(e) => panic!("{e:?}"),
                    }
                }
            });
        }
        for round in 0..8 {
            assert_eq!(v.verify_quotas().unwrap(), [], "round {round}");
            v.set_quota_accounting(true).unwrap();
        }
    });
    let check = |v: &Vfs<E, D, S>| {
        assert_eq!(v.verify_quotas().unwrap(), []);
        for uid in 1..=4 {
            let u = v.quota(User(uid)).unwrap().usage;
            assert!(u.bytes <= limit(uid), "uid {uid}: {u:?}");
        }
        v.list_quotas(None, 100).unwrap()
    };
    let before = check(&v);
    assert!(v.failures().is_empty());
    let refusals = refusals.into_inner();
    assert!(refusals > 0);
    v.close().unwrap();
    let v = open();
    assert_eq!(check(&v), before);
    v.close().unwrap();
}

#[test]
fn concurrent_clients_at_their_limits_on_both_data_planes() {
    for crypto in [None, Some(make_crypto(35))] {
        let opts = |profile| VfsOptions {
            applier: ApplierMode::Thread,
            checkpoint_bytes: 100_000,
            profile,
            ..options(crypto.clone())
        };
        // The profile is given at the first open only by the switch itself.
        let profile = |new: &std::cell::Cell<bool>| {
            if new.replace(false) {
                SemanticProfile::Posix
            } else {
                SemanticProfile::Mixed
            }
        };
        let s = Stack::new();
        let new = std::cell::Cell::new(true);
        stress(|| s.open(opts(profile(&new))).unwrap());
        let s = ObjStack::new(256 << 20, ChunkPolicy::TestSmallFastCdc);
        let new = std::cell::Cell::new(true);
        stress(|| s.open_with_options(256 << 20, opts(profile(&new))).unwrap());
    }
}
