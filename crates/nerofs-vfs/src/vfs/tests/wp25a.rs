// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.5a tests: quota counting (`charge_delta`, `recount`) against real journal records.
//!
//! [`Shadow`] replays every record a VFS logs onto its own engine, one record at a time, and keeps
//! counters from `charge_delta` alone. After each record the counters must equal [`naive_count`],
//! which decrypts and decodes every row and shares no code with the counting under test.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::{InodeId, Lsn};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::cow::{CowTxn, SnapshotSet};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::{
    FileType, PREFIX_INODE, PREFIX_XATTR, QuotaDelta, QuotaDeltas, QuotaLimits, QuotaSubject,
    QuotaUsage, XattrNamespace, XattrValue, accept_usage, open_domain_xattr, parse_inode_key,
    parse_xattr_key,
};

use super::crash::Stack;
use super::wp24a::make_crypto;
use super::{env_count, kind, manual_options, root, run_vfs, who};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::model::{self, Model};
use crate::record::EngineEffect;
use crate::state::{LockOwner, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::apply::{apply_engine, apply_kvs};
use crate::vfs::overlay::{engine_effects, get_inode};
use crate::vfs::quota::{
    QuotaMismatch, all_stored_usage, charge_delta, limits_kv, mismatches, recount, stored_limits,
    stored_usage, usage_kv,
};
use crate::vfs::{SetAttr, SetXattrFlags, SpecialFileKind, Vfs, VfsOptions};
use QuotaSubject::{Dataset, Group, User};

const ROOT: InodeId = InodeId::ROOT;
pub(super) type Usage = BTreeMap<QuotaSubject, QuotaUsage>;

pub(super) fn used(bytes: u128, inodes: u64) -> QuotaUsage {
    QuotaUsage { bytes, inodes }
}

fn delta(bytes: i128, inodes: i64) -> QuotaDelta {
    QuotaDelta { bytes, inodes }
}

pub(super) fn options(crypto: Option<Arc<DatasetCrypto>>) -> VfsOptions {
    VfsOptions {
        crypto,
        ..manual_options()
    }
}

/// Usage by decrypting and decoding every inode and attribute.
pub(super) fn naive_count<R: ReadTxn>(r: &R, crypto: Option<&DatasetCrypto>) -> Usage {
    let table = |prefix: u8| {
        r.range(
            Bound::Included(&[prefix][..]),
            Bound::Excluded(&[prefix + 1][..]),
            usize::MAX,
        )
        .unwrap()
    };
    let xattrs = table(PREFIX_XATTR);
    let mut out = Usage::from([(Dataset, QuotaUsage::default())]);
    for (key, _) in table(PREFIX_INODE) {
        let id = parse_inode_key(&key).unwrap();
        let inode = get_inode(r, id, crypto).unwrap().unwrap();
        let mut bytes = 0u128;
        if inode.file_type == FileType::Regular {
            bytes += u128::from(inode.size);
        }
        for (key, value) in &xattrs {
            let (owner, ns, _) = parse_xattr_key(key).unwrap();
            if owner != id {
                continue;
            }
            let plain = match crypto {
                Some(c) => {
                    let sub = c.domain_subkeys(inode.domain_id, inode.key_epoch).unwrap();
                    let (_, plain) = open_domain_xattr(
                        &sub.data,
                        c.dataset_id(),
                        inode.domain_id,
                        id,
                        ns,
                        value,
                    )
                    .unwrap();
                    plain
                }
                None => value.clone(),
            };
            let x = XattrValue::decode(&plain).unwrap();
            bytes += (x.name.len() + x.value.len()) as u128;
        }
        for subject in [Dataset, User(inode.uid), Group(inode.gid)] {
            let u = out.entry(subject).or_default();
            u.bytes += bytes;
            u.inodes += 1;
        }
    }
    out
}

/// A second copy of a dataset's metadata that follows its journal record by record.
struct Shadow {
    engine: MemEngine,
    usage: Usage,
    seen: Lsn,
    crypto: Option<Arc<DatasetCrypto>>,
    records: u64,
    /// Records per variant name that changed a counter.
    charged: BTreeMap<String, u64>,
}

impl Shadow {
    fn new<E, D, S>(v: &Vfs<E, D, S>, crypto: Option<Arc<DatasetCrypto>>) -> Self
    where
        E: MetadataEngine + 'static,
        D: JournalDir + 'static,
        S: DataStore + 'static,
    {
        v.checkpoint().unwrap();
        let engine = MemEngine::new();
        let mut w = engine.write().unwrap();
        v.with_view(|view| {
            for (k, val) in view.range(Bound::Unbounded, Bound::Unbounded, usize::MAX)? {
                w.put(&k, &val)?;
            }
            Ok(())
        })
        .unwrap();
        w.commit(Commit::Lazy).unwrap();
        let usage = naive_count(&engine.read().unwrap(), crypto.as_deref());
        Self {
            engine,
            usage,
            seen: Lsn::ZERO,
            crypto,
            records: 0,
            charged: BTreeMap::new(),
        }
    }

    /// Replays what `v` logged since the last call and returns the summed change. Call it before
    /// the applier runs, or records are missed (the comparison then fails).
    fn follow<E, D, S>(&mut self, v: &Vfs<E, D, S>) -> QuotaDeltas
    where
        E: MetadataEngine + 'static,
        D: JournalDir + 'static,
        S: DataStore + 'static,
    {
        let crypto = self.crypto.as_deref();
        let pending = v.inner.overlay.read().unwrap().take(
            self.seen,
            Lsn::new(u64::MAX),
            usize::MAX,
            u64::MAX,
        );
        let mut last = QuotaDeltas::default();
        for p in pending {
            last = charge_delta(
                &self.engine.read().unwrap(),
                &engine_effects(&p.record),
                crypto,
            )
            .unwrap();
            let rows = last
                .rows(
                    |s| Ok(self.usage.get(&s).copied().unwrap_or_default()),
                    accept_usage,
                )
                .unwrap();
            for (subject, usage) in rows {
                match usage {
                    Some(u) => self.usage.insert(subject, u),
                    None => self.usage.remove(&subject),
                };
            }
            let mut w = CowTxn::new(self.engine.write().unwrap(), SnapshotSet::default());
            apply_engine(&mut w, &p.record, crypto).unwrap();
            w.commit(Commit::Lazy).unwrap();
            self.seen = p.lsn;
            self.records += 1;
            if !last.is_zero() {
                let debug = format!("{:?}", p.record);
                let variant = debug.split([' ', '(']).next().unwrap().to_owned();
                *self.charged.entry(variant).or_default() += 1;
            }
            let r = self.engine.read().unwrap();
            assert_eq!(self.usage, naive_count(&r, crypto), "after {:?}", p.record);
        }
        last
    }
}

/// Random model-driven operations mixed with attributes, special files, holes, preallocation and
/// open handles, on plain and encrypted datasets.
#[test]
fn counters_follow_every_record_and_equal_a_recount() {
    let cases = env_count("NEROFS_VFS_QUOTA_CASES", 400);
    let mut records = 0;
    let mut charged = BTreeMap::<String, u64>::new();
    for case in 0..cases {
        let seed = 0x9a07_a000 + case;
        let crypto = (case % 2 == 1).then(|| make_crypto(seed));
        let s = Stack::new();
        let v = s.open(options(crypto.clone())).unwrap();
        let mut shadow = Shadow::new(&v, crypto.clone());
        let mut m = Model::new(&*s.clock);
        let mut rng = SeededRng::new(seed);
        let mut handles = Vec::new();
        for step in 0..160u64 {
            // The model harness cannot list special files, so those come after its calls.
            let special_files = step >= 145;
            if !special_files {
                let call = model::generate_call(&mut rng, &m);
                model::apply(&mut m, &call, &*s.clock);
                let _ = run_vfs(&v, &call);
            }
            let r = rng.next_u64().unwrap();
            let ino = InodeId::new(1 + (r >> 8) % 24).unwrap();
            let name = [b'a' + ((r >> 16) % 3) as u8];
            // Errors are fine here: a refused operation logs nothing and must count nothing.
            match r % 10 {
                0..=2 => {
                    let value = vec![7; ((r >> 24) % 300) as usize];
                    let _ = v.setxattr(
                        &root(),
                        ino,
                        XattrNamespace::User,
                        &name,
                        &value,
                        SetXattrFlags::Default,
                    );
                }
                3 => {
                    let _ = v.removexattr(&root(), ino, XattrNamespace::User, &name);
                }
                4 => {
                    let _ = v.punch_hole(&root(), ino, 1, 5);
                }
                5 => {
                    let _ = v.allocate(&root(), ino, (r >> 24) % 5000, 100);
                }
                6 => {
                    let owner = LockOwner::new(ProtocolKind::Internal, step.to_be_bytes());
                    if let Ok(h) =
                        v.open_handle(&root(), ino, owner, ShareAccess::READ, ShareMode::ALL)
                    {
                        handles.push(h);
                    }
                }
                7 => {
                    if let Some(h) = handles.pop() {
                        v.close_handle(h).unwrap();
                    }
                }
                8 if special_files => {
                    let special = format!("fifo{step}");
                    let _ = v.mknod(
                        &who(1000 + (step % 3) as u32, 1000),
                        ROOT,
                        special.as_bytes(),
                        SpecialFileKind::Fifo,
                        0o644,
                        None,
                    );
                }
                _ => {
                    let change = SetAttr {
                        uid: Some(((r >> 24) % 4) as u32),
                        gid: Some(((r >> 32) % 4) as u32),
                        ..SetAttr::default()
                    };
                    let _ = v.setattr(&root(), ino, change);
                }
            }
            shadow.follow(&v);
            if step % 7 == 0 {
                v.apply_pending().unwrap();
            }
            // The recount under test, over overlay and engine together.
            let counted = v
                .with_view(|view| recount(view, crypto.as_deref()))
                .unwrap();
            assert_eq!(counted, shadow.usage, "seed {seed} step {step}");
        }
        records += shadow.records;
        for (variant, n) in shadow.charged {
            *charged.entry(variant).or_default() += n;
        }
        v.close().unwrap();
    }
    println!("quota counting: {records} records of {cases} sequences checked: {charged:?}");
    for variant in [
        "Create",
        "Mkdir",
        "Symlink",
        "Mknod",
        "Unlink",
        "Rmdir",
        "Rename",
        "Setattr",
        "Write",
        "SetXattr",
        "RemoveXattr",
        "ReclaimOrphan",
    ] {
        assert!(charged.contains_key(variant), "no charged {variant} record");
    }
}

/// The rules of the brief (§2.2), one operation at a time.
#[test]
fn each_operation_charges_what_the_rules_say() {
    for crypto in [None, Some(make_crypto(5))] {
        let s = Stack::new();
        let v = s.open(options(crypto.clone())).unwrap();
        let mut shadow = Shadow::new(&v, crypto);
        let su = root();
        v.setattr(
            &su,
            ROOT,
            SetAttr {
                mode: Some(0o777),
                ..SetAttr::default()
            },
        )
        .unwrap();
        assert!(shadow.follow(&v).is_zero(), "chmod is free");
        let ann = who(10, 20);

        let f = v.create(&ann, ROOT, b"f", 0o666).unwrap().ino;
        let d = shadow.follow(&v);
        for s in [Dataset, User(10), Group(20)] {
            assert_eq!(d.get(s), delta(0, 1));
        }
        // Q1: whoever writes, the owner is charged. Q4: a sparse write charges the full size.
        v.write(&su, f, 9_999, b"x", Durability::Volatile).unwrap();
        let d = shadow.follow(&v);
        assert_eq!(d.get(User(10)), delta(10_000, 0));
        assert_eq!(d.get(User(0)), delta(0, 0));
        v.write(&ann, f, 0, b"inside", Durability::Volatile)
            .unwrap();
        assert!(shadow.follow(&v).is_zero(), "overwrite is free");
        v.punch_hole(&ann, f, 0, 4096).unwrap();
        assert!(shadow.follow(&v).is_zero(), "a hole gives nothing back");
        v.allocate(&ann, f, 10_000, 500).unwrap();
        assert_eq!(shadow.follow(&v).get(Group(20)), delta(500, 0));

        // Q3: a hard link is free.
        v.link(&ann, f, ROOT, b"g").unwrap();
        assert!(shadow.follow(&v).is_zero());

        // Q5: attributes charge name and value; replacing one charges the difference.
        let set = |value: &[u8]| {
            v.setxattr(
                &ann,
                f,
                XattrNamespace::User,
                b"note",
                value,
                SetXattrFlags::Default,
            )
            .unwrap();
        };
        set(b"123456");
        assert_eq!(shadow.follow(&v).get(User(10)), delta(10, 0));
        set(b"1");
        assert_eq!(shadow.follow(&v).get(User(10)), delta(-5, 0));

        // Q7: a chown moves size, attributes and the inode; the dataset does not change.
        v.setattr(
            &su,
            f,
            SetAttr {
                uid: Some(11),
                gid: Some(21),
                ..SetAttr::default()
            },
        )
        .unwrap();
        let d = shadow.follow(&v);
        assert_eq!(d.get(Dataset), delta(0, 0));
        for (from, to) in [(User(10), User(11)), (Group(20), Group(21))] {
            assert_eq!(d.get(from), delta(-10_505, -1));
            assert_eq!(d.get(to), delta(10_505, 1));
        }

        v.setattr(
            &su,
            f,
            SetAttr {
                size: Some(100),
                ..SetAttr::default()
            },
        )
        .unwrap();
        assert_eq!(shadow.follow(&v).get(User(11)), delta(-10_400, 0));

        // Q6: directories and symlinks count as inodes only.
        v.mkdir(&ann, ROOT, b"dir", 0o755).unwrap();
        assert_eq!(shadow.follow(&v).get(User(10)), delta(0, 1));
        v.symlink(&ann, ROOT, b"sym", b"a/long/target").unwrap();
        assert_eq!(shadow.follow(&v).get(User(10)), delta(0, 1));

        // Q8: an open file is charged until its last close.
        v.unlink(&su, ROOT, b"g").unwrap();
        assert!(shadow.follow(&v).is_zero(), "another name is left");
        let owner = LockOwner::new(ProtocolKind::Internal, *b"t");
        let h = v
            .open_handle(&su, f, owner, ShareAccess::READ, ShareMode::ALL)
            .unwrap();
        v.unlink(&su, ROOT, b"f").unwrap();
        assert!(shadow.follow(&v).is_zero(), "open and unlinked");
        v.close_handle(h).unwrap();
        assert_eq!(shadow.follow(&v).get(User(11)), delta(-105, -1));
        assert!(!shadow.usage.contains_key(&User(11)));
    }
}

#[test]
fn stored_rows_round_trip_and_differences_are_reported() {
    for crypto in [None, Some(make_crypto(9))] {
        let c = crypto.as_deref();
        let s = Stack::new();
        let v = s.open(options(crypto.clone())).unwrap();
        v.create(&root(), ROOT, b"f", 0o644).unwrap();
        let shadow = Shadow::new(&v, crypto.clone());
        let put = |kvs: &[super::super::overlay::Kv]| {
            let mut w = CowTxn::new(shadow.engine.write().unwrap(), SnapshotSet::default());
            apply_kvs(&mut w, kvs).unwrap();
            w.commit(Commit::Lazy).unwrap();
        };
        let counted = shadow.usage.clone();
        let rows: Vec<_> = counted
            .iter()
            .map(|(s, u)| usage_kv(*s, Some(u), c).unwrap())
            .collect();
        put(&rows);
        let r = shadow.engine.read().unwrap();
        assert_eq!(all_stored_usage(&r, c).unwrap(), counted);
        assert_eq!(mismatches(&r, c).unwrap(), []);
        assert_eq!(stored_usage(&r, User(0), c).unwrap(), counted[&User(0)]);
        assert_eq!(stored_usage(&r, User(1), c).unwrap(), used(0, 0));
        assert_eq!(
            stored_limits(&r, User(0), c).unwrap(),
            QuotaLimits::default()
        );
        drop(r);

        // Limits live beside usage and do not disturb it.
        let limits = QuotaLimits {
            bytes: Some(5),
            inodes: None,
        };
        put(&[limits_kv(User(0), &limits, c).unwrap()]);
        let r = shadow.engine.read().unwrap();
        assert_eq!(stored_limits(&r, User(0), c).unwrap(), limits);
        assert_eq!(mismatches(&r, c).unwrap(), []);
        drop(r);
        put(&[limits_kv(User(0), &QuotaLimits::default(), c).unwrap()]);
        let r = shadow.engine.read().unwrap();
        assert!(r.get(&User(0).limits_key()).unwrap().is_none());
        drop(r);

        // A wrong row, a row of a subject that owns nothing, and a missing row.
        put(&[
            usage_kv(Dataset, Some(&used(1, 2)), c).unwrap(),
            usage_kv(User(7), Some(&used(3, 4)), c).unwrap(),
            usage_kv(Group(0), None, c).unwrap(),
        ]);
        let r = shadow.engine.read().unwrap();
        assert_eq!(
            mismatches(&r, c).unwrap(),
            [
                QuotaMismatch {
                    subject: Dataset,
                    stored: Some(used(1, 2)),
                    counted: Some(counted[&Dataset]),
                },
                QuotaMismatch {
                    subject: User(7),
                    stored: Some(used(3, 4)),
                    counted: None,
                },
                QuotaMismatch {
                    subject: Group(0),
                    stored: None,
                    counted: Some(counted[&Group(0)]),
                },
            ]
        );
        drop(r);

        // Sealed values are bound to their key: a row moved to another subject does not open.
        if c.is_some() {
            let (_, value) = usage_kv(User(7), Some(&used(3, 4)), c).unwrap();
            put(&[(User(8).usage_key(), value)]);
            let r = shadow.engine.read().unwrap();
            assert_eq!(kind(stored_usage(&r, User(8), c)), ErrorKind::Corrupt);
        }
    }
}

#[test]
fn an_attribute_of_a_missing_inode_is_refused() {
    let engine = MemEngine::new();
    let effect = EngineEffect::PutXattr {
        ino: InodeId::new(9).unwrap(),
        domain_id: nerofs_core::id::DomainId::from_bytes([1; 16]),
        key_epoch: nerofs_core::id::KeyEpoch::INITIAL,
        ns: XattrNamespace::User,
        name: b"n".to_vec(),
        value: b"v".to_vec(),
    };
    let r = engine.read().unwrap();
    assert_eq!(kind(charge_delta(&r, &[effect], None)), ErrorKind::Corrupt);
}
