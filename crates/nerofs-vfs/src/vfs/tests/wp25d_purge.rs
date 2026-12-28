// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.5d tests: the purge of erased domains, live and in snapshots, and what has to work after it
//! (brief §5.3, §5.4).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::DomainKeyStore;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId, Lsn};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::Timestamp;
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::erase::EraseState;
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::{DomainState, InodeRecord, SemanticProfile, inode_key, snapshot_key};
use nerofs_metadata::snapshot::{
    HoldMode, PREFIX_PRESERVED, SnapshotDomainRoot, SnapshotRecord, decode_preserved,
    parse_preserved_key, protected_inode, snapshot_domain_key,
};
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::remote::{RemoteStore, SimRemote};
use nerofs_storage::object::tier::PackBackend;

use super::object::ObjVfs;
use super::sim_keys::{DEFAULT, Holder, SimKeys};
use super::wp25d::{envelope_keys, pack_keys};
use super::wp25d_domains::{Setup, admin, kind, mkdir, put_file, root};
use super::wp25d_erase::{busy_history, open_handle, seal, state_of};
use crate::vfs::overlay::{open_value, seal_value};
use crate::vfs::purge::NoCleanup;
use crate::vfs::{ApplierMode, EraseGap, EraseOptions, RestoreOptions, SnapshotState, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;

/// Collects at once, and rewrites every pack with something dead in it.
pub(super) fn gc_everything() -> GcPolicy {
    GcPolicy {
        grace_period: Duration::ZERO,
        compaction_dead_ratio_pct: 0,
        ..GcPolicy::default()
    }
}

/// Every stored row that belongs to an inode, live (epoch 0) or preserved in an epoch.
pub(super) fn inode_rows(engine: &MemEngine) -> BTreeMap<(u64, Vec<u8>), Option<Vec<u8>>> {
    let r = engine.read().unwrap();
    let all = r
        .range(
            std::ops::Bound::Unbounded,
            std::ops::Bound::Unbounded,
            usize::MAX,
        )
        .unwrap();
    all.into_iter()
        .filter_map(|(key, raw)| {
            if key.first() == Some(&PREFIX_PRESERVED) {
                let (epoch, original) = parse_preserved_key(&key).unwrap();
                let value = decode_preserved(&raw).unwrap().map(<[u8]>::to_vec);
                Some(((epoch, original.to_vec()), value))
            } else {
                protected_inode(&key).map(|_| ((0, key), Some(raw)))
            }
        })
        .collect()
}

pub(super) fn ino_of(key: &[u8]) -> InodeId {
    protected_inode(key).and_then(InodeId::new).unwrap()
}

/// The domain that each stored inode row names, by epoch and inode.
fn domains_of(engine: &MemEngine, keys: &SimKeys) -> BTreeMap<(u64, InodeId), DomainId> {
    let crypto = keys.crypto();
    let mut out = BTreeMap::new();
    for ((epoch, key), value) in inode_rows(engine) {
        let ino = ino_of(&key);
        if let (true, Some(raw)) = (key == inode_key(ino), value) {
            let plain = open_value(Some(&crypto), &key, raw).unwrap();
            let domain = InodeRecord::decode(&plain).unwrap().domain_id;
            out.insert((epoch, ino), domain);
        }
    }
    out
}

/// What the owner sees of the dataset, live or through a snapshot, from `dir` down.
fn listing<F, G>(dir: InodeId, readdir: &F, content: &G) -> Vec<(Vec<u8>, InodeId, Vec<u8>)>
where
    F: Fn(InodeId) -> Vec<(Vec<u8>, InodeId, bool)>,
    G: Fn(InodeId) -> Vec<u8>,
{
    let mut out = Vec::new();
    for (name, ino, is_dir) in readdir(dir) {
        if is_dir {
            out.push((name, ino, Vec::new()));
            out.extend(listing(ino, readdir, content));
        } else {
            out.push((name, ino, content(ino)));
        }
    }
    out
}

type Listing = Vec<(Vec<u8>, InodeId, Vec<u8>)>;

/// The live dataset and every snapshot, as the owner sees them.
fn everything(v: &ObjVfs) -> Vec<Listing> {
    let r = root();
    let entries = |page: crate::vfs::DirPage| {
        let is_dir = |e: &crate::vfs::DirEntry| e.file_type == crate::vfs::FileType::Directory;
        let page = page.entries.into_iter();
        page.map(|e| (e.name.clone(), e.ino, is_dir(&e))).collect()
    };
    let mut out = vec![listing(
        ROOT,
        &|dir| entries(v.readdir(&r, dir, 0, 0, 1000).unwrap()),
        &|ino| v.read(&r, ino, 0, 100_000).unwrap_or_default(),
    )];
    for snap in v.list_snapshots().unwrap() {
        if snap.state == SnapshotState::Live {
            let view = v.snapshot_view(snap.snapshot_id).unwrap();
            out.push(listing(
                ROOT,
                &|dir| entries(view.readdir(&r, dir, 0, 0, 1000).unwrap()),
                &|ino| view.read(&r, ino, 0, 100_000).unwrap_or_default(),
            ));
        }
    }
    out
}

/// No row of `erased` is stored any more, and none without its inode.
pub(super) fn assert_no_rows(engine: &MemEngine, keys: &SimKeys, erased: &[DomainId]) {
    let domains = domains_of(engine, keys);
    let left: Vec<_> = domains.iter().filter(|(_, d)| erased.contains(d)).collect();
    assert!(left.is_empty(), "{left:?}");
    let known: BTreeSet<InodeId> = domains.keys().map(|(_, ino)| *ino).collect();
    for (epoch, key) in inode_rows(engine).into_keys() {
        let ino = ino_of(&key);
        assert!(known.contains(&ino), "row {key:?} of epoch {epoch} is left");
    }
}

/// Nothing of `erased` is stored any more, in no row and in no chunk.
pub(super) fn assert_nothing_left(s: &Setup, v: &ObjVfs, erased: &[DomainId]) {
    v.checkpoint().unwrap();
    assert_no_rows(&s.s.engine, &s.keys, erased);
    v.run_gc(&gc_everything()).unwrap();
    v.run_gc(&gc_everything()).unwrap();
    let kept: Vec<_> = pack_keys(&s.s)
        .into_iter()
        .filter(|(d, _)| erased.contains(d))
        .collect();
    assert_eq!(kept, []);
}

/// An erased file goes from the store as well, also what only a snapshot has. The store alone still has
/// everything else.
#[test]
fn a_purge_reaches_the_store() {
    let mut s = Setup::new(0x25D_0508);
    let store = SimRemote::new();
    s.s.remote = Some(store.clone());
    s.window = Duration::ZERO;
    let v = s.open();
    let public = mkdir(&v, ROOT, b"public");
    let secret = mkdir(&v, ROOT, b"secret");
    let domain = v.set_directory_domain(&admin(), secret).unwrap();
    let body = |seed: u64| {
        let mut b = vec![0; 40_000];
        SeededRng::new(seed).fill_bytes(&mut b).unwrap();
        b
    };
    // In one object with the files that go.
    put_file(&v, secret, b"in-snapshot", &body(1));
    let before = put_file(&v, public, b"kept-in-snapshot", &body(2));
    let snapshot = v.create_snapshot("s").unwrap().snapshot_id;
    let r = root();
    v.unlink(&r, secret, b"in-snapshot").unwrap();
    v.unlink(&r, public, b"kept-in-snapshot").unwrap();
    put_file(&v, secret, b"live", &body(3));
    let kept = put_file(&v, public, b"kept", &body(4));
    v.checkpoint().unwrap();
    v.drain_remote().unwrap();
    let stored = |erased: &[DomainId]| {
        let objects = store.list_objects("", None, 1000).unwrap();
        let bodies = objects.iter().map(|o| store.get_object(&o.key).unwrap());
        bodies
            .flat_map(|b| envelope_keys(&b))
            .filter(|(d, _)| erased.contains(d))
            .count()
    };
    assert!(stored(&[domain]) > 0);

    let erased = seal(&v, domain).domains;
    v.advance_erases().unwrap();
    assert_eq!(state_of(&v, domain), DomainState::Purged);
    v.drain_remote().unwrap();
    assert_nothing_left(&s, &v, &erased);
    assert_eq!(stored(&erased), 0);

    v.close().unwrap();
    for pack in s.s.pack_backend.list_packs().unwrap() {
        s.s.pack_backend.delete_pack_raw(pack).unwrap();
    }
    let v = s.open();
    assert_eq!(v.read(&r, kept, 0, 1 << 20).unwrap(), body(4));
    let view = v.snapshot_view(snapshot).unwrap();
    assert_eq!(view.read(&r, before, 0, 1 << 20).unwrap(), body(2));
}

/// The purge removes the erased tree from the dataset and from every snapshot, and touches nothing
/// else: all other rows stay the same bytes. The space comes back, the usage is right again, and
/// snapshots can be checked, taken and deleted.
#[test]
fn a_purge_removes_the_erased_tree_everywhere() {
    for (snapshots, quotas, profile) in [
        (0, true, SemanticProfile::Posix),
        (1, false, SemanticProfile::Posix),
        (4, true, SemanticProfile::Posix),
        (4, true, SemanticProfile::Windows),
    ] {
        let mut s = Setup::new(0x25D_0500 + snapshots);
        s.profile = profile;
        s.window = Duration::ZERO;
        let v = s.open();
        if quotas {
            v.set_quota_accounting(true).unwrap();
        }
        let r = root();
        let public = mkdir(&v, ROOT, b"public");
        let secret = mkdir(&v, ROOT, b"secret");
        let shared = put_file(&v, public, b"shared", b"before");
        // In the first of several snapshots the root of the domain is an ordinary directory.
        let mut taken = Vec::new();
        let mut snapshot = |v: &ObjVfs, at: u64| {
            if at < snapshots {
                let id = v.create_snapshot(&format!("s{at}")).unwrap().snapshot_id;
                if at.is_multiple_of(2) {
                    v.seal_snapshot(id).unwrap();
                }
                taken.push(id);
            }
        };
        if snapshots > 1 {
            snapshot(&v, 0);
        }
        let domain = v.set_directory_domain(&admin(), secret).unwrap();
        let held = put_file(&v, secret, b"held", &[3; 40_000]);
        busy_history(&v, secret);
        snapshot(&v, u64::from(snapshots > 1));
        v.unlink(&r, secret, b"held").unwrap();
        busy_history(&v, public);
        let durable = Durability::LocalDurable;
        v.write(&r, shared, 0, b"after!", durable).unwrap();
        snapshot(&v, 2);
        put_file(&v, secret, b"late", b"late secret");
        v.unlink(&r, public, b"shared").unwrap();
        snapshot(&v, 3);
        assert_eq!(taken.len() as u64, snapshots);

        let erased = seal(&v, domain).domains;
        v.checkpoint().unwrap();
        let mut before = inode_rows(&s.s.engine);
        let domains = domains_of(&s.s.engine, &s.keys);
        assert!(
            snapshots == 0
                || domains
                    .keys()
                    .any(|(epoch, ino)| *epoch > 0 && *ino == held)
        );
        let gone: BTreeSet<InodeId> = domains
            .iter()
            .filter(|(_, d)| erased.contains(d))
            .map(|((_, ino), _)| *ino)
            .collect();
        assert!(gone.len() > 10, "{gone:?}");
        let seen = everything(&v);
        assert!(pack_keys(&s.s).iter().any(|(d, _)| erased.contains(d)));

        let progress = v.advance_erases().unwrap();
        assert_eq!((progress.failed.len(), progress.next_at_ns), (0, None));
        let job = &progress.moved[0];
        assert_eq!(job.state, EraseState::Destroyed);
        assert!(job.purged_at_ns >= job.keys_deleted_at_ns && job.keys_deleted_at_ns > 0);
        assert_eq!(state_of(&v, domain), DomainState::Purged);
        v.checkpoint().unwrap();
        let mut after = inode_rows(&s.s.engine);
        before.retain(|(_, key), _| !gone.contains(&ino_of(key)));
        // Its rows in the plain view may have moved to another epoch; the view is compared below.
        after.retain(|(_, key), _| ino_of(key) != secret);
        assert_eq!(after, before);

        let mut v = v;
        for round in 0..2 {
            assert_eq!(everything(&v), seen, "round {round}");
            assert_eq!(v.erase_receipt(job.id).unwrap().gaps, []);
            assert_nothing_left(&s, &v, &erased);
            assert_eq!(everything(&v), seen, "round {round}");
            if quotas {
                assert_eq!(v.verify_quotas().unwrap(), []);
            }
            for id in &taken {
                let report = v.verify_snapshot(*id, true).unwrap();
                assert!(report.is_clean(), "snapshot {id}: {report:?}");
            }
            // Nothing is purged twice.
            assert_eq!(v.advance_erases().unwrap().moved, []);
            put_file(&v, ROOT, format!("n{round}").as_bytes(), b"new");
            v.unlink(&r, ROOT, format!("n{round}").as_bytes()).unwrap();
            v.close().unwrap();
            v = s.open();
        }
        for id in &taken {
            v.seal_snapshot(*id).unwrap();
            assert!(v.verify_snapshot(*id, false).unwrap().is_clean());
        }
        if let Some(first) = taken.first().filter(|_| snapshots > 1) {
            let view = v.snapshot_view(*first).unwrap();
            assert_eq!(view.lookup(&r, ROOT, b"secret").unwrap().ino, secret);
        }
        let new = v.create_snapshot("new").unwrap().snapshot_id;
        for id in taken.iter().chain([&new]) {
            v.delete_snapshot(*id).unwrap();
        }
        v.finish_snapshot_cleanup().unwrap();
        assert!(inode_rows(&s.s.engine).keys().all(|(epoch, _)| *epoch == 0));
        assert_eq!(everything(&v), seen[..1]);
        v.close().unwrap();
        s.open().close().unwrap();
    }
}

/// The check of a snapshot accepts what an erase took, and still finds damage to the rest.
#[test]
fn a_purged_snapshot_is_still_checked() {
    let mut s = Setup::new(0x25D_0510);
    s.window = Duration::ZERO;
    let v = s.open();
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(&v, dir, b"f", b"secret");
    let kept = put_file(&v, ROOT, b"kept", b"kept");
    let snap = v.create_snapshot("s").unwrap().snapshot_id;
    v.seal_snapshot(snap).unwrap();
    seal(&v, domain);
    v.advance_erases().unwrap();
    v.checkpoint().unwrap();
    let report = v.verify_snapshot(snap, true).unwrap();
    assert!(report.is_clean(), "{report:?}");

    let key = inode_key(kept);
    let mut w = s.s.engine.write().unwrap();
    let raw = w.get(&key).unwrap().unwrap();
    let crypto = s.keys.crypto();
    let mut inode = InodeRecord::decode(&open_value(Some(&crypto), &key, raw).unwrap()).unwrap();
    inode.uid += 1;
    let raw = seal_value(Some(&crypto), &key, inode.encode()).unwrap();
    w.put(&key, &raw).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
    let report = v.verify_snapshot(snap, true).unwrap();
    assert_eq!(report.root_matches, Some(false));
}

/// A file that is open or was removed while open does not keep anything of the domain alive.
#[test]
fn a_purge_takes_open_files_too() {
    let mut s = Setup::new(0x25D_0520);
    s.window = Duration::ZERO;
    let v = s.open();
    v.set_quota_accounting(true).unwrap();
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    let named = put_file(&v, dir, b"named", &[1; 9000]);
    let unnamed = put_file(&v, dir, b"unnamed", &[2; 9000]);
    let handles = [named, unnamed].map(|ino| open_handle(&v, ino).unwrap());
    v.checkpoint().unwrap();
    v.unlink(&root(), dir, b"unnamed").unwrap();
    let erased = seal(&v, domain).domains;
    v.advance_erases().unwrap();
    assert_nothing_left(&s, &v, &erased);
    assert_eq!(v.verify_quotas().unwrap(), []);
    for handle in handles {
        v.close_handle(handle).unwrap();
    }
    assert!(v.failures().is_empty());
    v.close().unwrap();
    s.open().close().unwrap();
}

/// A purge that fails is reported and tried again, and until then nothing claims that it was done. The
/// next one also forgets the files whose rows the failed one had removed.
#[test]
fn a_failed_purge_is_not_recorded() {
    let mut s = Setup::new(0x25D_0528);
    s.window = Duration::ZERO;
    let v = s.open();
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    let first = put_file(&v, dir, b"f", &[5; 30_000]);
    put_file(&v, dir, b"g", b"secret");
    let kept = put_file(&v, ROOT, b"kept", b"kept");
    seal(&v, domain);
    v.checkpoint().unwrap();

    // An earlier call removed the rows of one file and failed before the data store could forget it.
    let mut w = s.s.engine.write().unwrap();
    for (_, key) in inode_rows(&s.s.engine).into_keys() {
        if ino_of(&key) == first {
            w.delete(&key).unwrap();
        }
    }
    w.commit(Commit::Checkpoint).unwrap();
    v.inner.lock_applier().unwrap().purged_files.insert(first);

    // The only inode row of this file is damaged, so it may belong to the domain.
    let key = inode_key(kept);
    let good = s.s.engine.read().unwrap().get(&key).unwrap().unwrap();
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    let put = |raw: &[u8]| {
        let mut w = s.s.engine.write().unwrap();
        w.put(&key, raw).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    };
    put(&bad);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed.len(), 1);
    assert_eq!(progress.failed[0].kind, ErrorKind::Corrupt);
    let named = format!("inode {kept}");
    assert!(progress.failed[0].message.contains(&named), "{progress:?}");
    assert!(progress.next_at_ns.is_some());
    let job = v.list_erases().unwrap().remove(0);
    assert_eq!((job.state, job.purged_at_ns), (EraseState::Destroyed, 0));
    assert_eq!(state_of(&v, domain), DomainState::Destroyed);
    let gaps = v.erase_receipt(job.id).unwrap().gaps;
    assert_eq!(gaps, [EraseGap::NotPurged]);

    // Everything else went.
    let left = inode_rows(&s.s.engine).into_keys();
    let left: BTreeSet<InodeId> = left.map(|(_, key)| ino_of(&key)).collect();
    assert_eq!(left, BTreeSet::from([ROOT, kept]));
    put(&good);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed, []);
    assert_eq!(state_of(&v, domain), DomainState::Purged);
    // An engine that falls back to its older commit cannot bring the rows back behind the record.
    assert!(!v.inner.lock_applier().unwrap().cleanup_unprotected);
    assert_nothing_left(&s, &v, &[domain]);
    v.close().unwrap();
    s.open().close().unwrap();
}

/// Going back to a snapshot waits until the rows of an erased domain are gone, or it would put them
/// back.
#[test]
fn a_restore_waits_for_the_purge() {
    let mut s = Setup::new(0x25D_0588);
    s.window = Duration::ZERO;
    let v = s.open();
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(&v, dir, b"f", b"secret");
    let snap = v.create_snapshot("s").unwrap().snapshot_id;
    let job = seal(&v, domain);
    let options = RestoreOptions {
        safety_snapshot: false,
        ..RestoreOptions::default()
    };
    let refused = v.restore_snapshot(snap, options).map(drop).unwrap_err();
    assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
    // The same when an error or a crash comes after the deletion of the keys.
    let v = s.open();
    let job = v.delete_keys(&job).unwrap();
    assert_eq!(job.state, EraseState::KeysDeleted);
    let refused = v.restore_snapshot(snap, options).map(drop).unwrap_err();
    assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
    let v = s.open();
    assert_eq!(v.list_erases().unwrap()[0].state, job.state);
    assert_eq!(v.advance_erases().unwrap().failed, []);
    let report = v.restore_snapshot(snap, options).unwrap();
    assert_eq!(report.erased, [dir]);
    s.open().close().unwrap();
}

/// The purge needs no answer of the key holder.
#[test]
fn a_purge_does_not_wait_for_the_key_holder() {
    let mut s = Setup::new(0x25D_0530);
    s.window = Duration::ZERO;
    let v = s.open();
    s.keys.set_holder(Holder::Down);
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(&v, dir, b"f", b"secret");
    let job = seal(&v, domain);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed.len(), 1);
    assert_eq!(progress.moved[0].state, EraseState::KeysDeleted);
    assert_ne!(progress.moved[0].purged_at_ns, 0);
    // The claim about the keys is not stronger for it.
    assert_eq!(state_of(&v, domain), DomainState::KeysDeleted);
    let gaps = v.erase_receipt(job.id).unwrap().gaps;
    assert!(gaps.contains(&EraseGap::WrappingKeyInUse), "{gaps:?}");
    assert_nothing_left(&s, &v, &job.domains);

    s.keys.set_holder(Holder::Confirms);
    v.close().unwrap();
    let v = s.open();
    v.confirm_live_key_store(&admin()).unwrap();
    let progress = v.confirm_live_key_store(&admin()).unwrap();
    assert_eq!(progress.failed, []);
    assert_eq!(state_of(&v, domain), DomainState::Purged);
    v.close().unwrap();
}

fn put_snapshot(s: &Setup, rec: &SnapshotRecord) {
    let key = snapshot_key(rec.snapshot_id);
    let raw = seal_value(Some(&s.keys.crypto()), &key, rec.encode().unwrap()).unwrap();
    let mut w = s.s.engine.write().unwrap();
    w.put(&key, &raw).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
}

/// A hold refuses the request, and one that is set later also the seal, which is then tried again.
#[test]
fn a_snapshot_with_a_hold_stops_an_erase() {
    let s = Setup::new(0x25D_0540);
    let v = s.open();
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    let f = put_file(&v, dir, b"f", b"secret");
    let free = v.create_snapshot("s").unwrap();
    let now = EraseOptions {
        delay: Duration::ZERO,
    };
    for hold_mode in [HoldMode::Governance, HoldMode::Compliance] {
        let held = SnapshotRecord {
            hold_mode,
            hold_until: Some(Timestamp::from_unix_nanos(1)),
            ..free.clone()
        };
        put_snapshot(&s, &held);
        let refused = v.request_erase(&admin(), domain, now);
        assert_eq!(kind(refused), ErrorKind::NotPermitted);

        put_snapshot(&s, &free);
        let id = v.request_erase(&admin(), domain, now).unwrap().id;
        put_snapshot(&s, &held);
        let progress = v.advance_erases().unwrap();
        assert_eq!(progress.failed[0].kind, ErrorKind::NotPermitted);
        assert!(progress.next_at_ns.is_some());
        assert_eq!(v.read(&root(), f, 0, 9).unwrap(), b"secret");
        v.cancel_erase(&admin(), id).unwrap();
        put_snapshot(&s, &free);
    }
    v.request_erase(&admin(), domain, now).unwrap();
    assert_eq!(v.advance_erases().unwrap().failed, []);
    assert_eq!(kind(v.getattr(f)), ErrorKind::Stale);
}

/// A snapshot can be taken before the seal and once the keys are gone, but not in between.
#[test]
fn a_snapshot_waits_for_a_sealed_domain() {
    let mut s = Setup::new(0x25D_0550);
    s.window = Duration::ZERO;
    let v = s.open();
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(&v, dir, b"f", b"secret");
    v.request_erase(&admin(), domain, EraseOptions::default())
        .unwrap();
    v.create_snapshot("requested").unwrap();
    let id = v.list_erases().unwrap()[0].id;
    v.cancel_erase(&admin(), id).unwrap();
    let job = seal(&v, domain);
    let refused = v.create_snapshot("sealed");
    assert_eq!(kind(refused), ErrorKind::Unsupported);
    v.advance_erases().unwrap();
    v.create_snapshot("purged").unwrap();
    assert_nothing_left(&s, &v, &job.domains);
    v.close().unwrap();
    s.open().close().unwrap();
}

/// The erase of a whole dataset leaves its rows to [`crate::vfs::Vfs::purge`], which waits for the final
/// receipt of every erase.
#[test]
fn a_dataset_goes_only_with_its_final_receipts() {
    for holder in [Holder::Confirms, Holder::CannotConfirm] {
        let mut s = Setup::new(0x25D_0560);
        s.window = Duration::ZERO;
        let v = s.open();
        let dir = mkdir(&v, ROOT, b"d");
        let nested = v.set_directory_domain(&admin(), dir).unwrap();
        put_file(&v, dir, b"f", b"secret");
        let first = seal(&v, nested);
        assert_eq!(kind(v.purge()), ErrorKind::NotPermitted);

        let v = s.open();
        s.keys.set_holder(Holder::Down);
        let job = seal(&v, DEFAULT);
        v.advance_erases().unwrap();
        assert_eq!(kind(v.purge()), ErrorKind::NotPermitted);

        s.keys.set_holder(holder);
        let v = s.open();
        v.confirm_live_key_store(&admin()).unwrap();
        v.confirm_live_key_store(&admin()).unwrap();
        // The nested domain is gone; what belongs to the dataset stays.
        assert_nothing_left(&s, &v, &first.domains);
        let receipt = v.erase_receipt(job.id).unwrap();
        assert!(receipt.gaps.contains(&EraseGap::NotPurged));
        assert!(
            domains_of(&s.s.engine, &s.keys)
                .values()
                .any(|d| *d == DEFAULT)
        );
        v.close().unwrap();
        let v = s.open();
        let report = v.purge();
        if holder == Holder::Confirms {
            assert!(report.unwrap().metadata_keys_deleted > 0);
        } else if let Err(e) = report {
            // After a restart the holder has to be asked once more.
            assert_eq!(e.kind(), ErrorKind::NotPermitted);
            let v = s.open();
            v.advance_erases().unwrap();
            assert!(v.purge().unwrap().metadata_keys_deleted > 0);
        }
        assert_eq!(receipt.job.root, DEFAULT);
    }
}

/// A crash at any time after the purge finds it done, or does it again.
#[test]
fn a_purge_survives_a_power_cut() {
    for seed in 0..20 {
        let mut s = Setup::new(0x25D_0570);
        s.window = Duration::ZERO;
        let v = s.open();
        v.set_quota_accounting(true).unwrap();
        let dir = mkdir(&v, ROOT, b"d");
        let domain = v.set_directory_domain(&admin(), dir).unwrap();
        busy_history(&v, dir);
        v.create_snapshot("s").unwrap();
        let job = seal(&v, domain);
        v.advance_erases().unwrap();
        drop(v);
        s.s.crash(true, &mut SeededRng::new(seed));
        let v = s.open();
        assert_eq!(state_of(&v, domain), DomainState::Purged);
        assert_nothing_left(&s, &v, &job.domains);
        assert_eq!(v.verify_quotas().unwrap(), []);
        v.close().unwrap();
    }
}

/// The entries of `dir`, checked against what the directory says about itself.
fn names(v: &ObjVfs, dir: InodeId) -> Vec<Vec<u8>> {
    let page = v.readdir(&root(), dir, 0, 0, 1000).unwrap();
    let is_dir = |e: &&crate::vfs::DirEntry| e.file_type == crate::vfs::FileType::Directory;
    let dirs = page.entries.iter().filter(is_dir).count();
    let attr = v.getattr(dir).unwrap();
    assert_eq!(attr.size, page.entries.len() as u64);
    assert_eq!(attr.nlink as usize, 2 + dirs);
    for e in &page.entries {
        assert_eq!(v.lookup(&root(), dir, &e.name).unwrap().ino, e.ino);
    }
    page.entries.into_iter().map(|e| e.name).collect()
}

/// A restore brings back what the snapshot has except for what was erased since: the entries of the
/// erased directories are gone, and the directories around them say so. The directory from before the
/// domain was set is an ordinary one and does come back.
#[test]
fn a_restore_leaves_out_what_was_erased() {
    for profile in [SemanticProfile::Posix, SemanticProfile::Windows] {
        for safety_snapshot in [false, true] {
            let options = RestoreOptions {
                safety_snapshot,
                deep_verify: true,
                ..RestoreOptions::default()
            };
            let mut s = Setup::new(0x25D_0580);
            s.profile = profile;
            s.window = Duration::ZERO;
            let v = s.open();
            v.set_quota_accounting(true).unwrap();
            let r = root();
            let shared = mkdir(&v, ROOT, b"shared");
            let [a, b] = [b"A", b"b"].map(|name| mkdir(&v, shared, name));
            let first = v.create_snapshot("first").unwrap().snapshot_id;
            let domains = [a, b].map(|dir| {
                let domain = v.set_directory_domain(&admin(), dir).unwrap();
                put_file(&v, dir, b"f", b"secret");
                domain
            });
            put_file(&v, shared, b"kept", b"old");
            let full = v.create_snapshot("full").unwrap().snapshot_id;
            v.seal_snapshot(full).unwrap();
            v.unlink(&r, shared, b"kept").unwrap();
            put_file(&v, ROOT, b"newer", b"newer");

            for domain in domains {
                seal(&v, domain);
            }
            assert_eq!(v.advance_erases().unwrap().failed, []);
            let times = {
                let view = v.snapshot_view(full).unwrap();
                let attr = view.getattr(shared).unwrap();
                (attr.mtime, attr.ctime)
            };
            let report = v.restore_snapshot(full, options).unwrap();
            assert_eq!(report.erased, [a, b]);
            assert_eq!(report.damaged_files, []);

            let v = s.open();
            assert_eq!(names(&v, shared), [b"kept"]);
            assert_eq!(names(&v, ROOT), [b"shared"]);
            let attr = v.getattr(shared).unwrap();
            assert_eq!((attr.mtime, attr.ctime), times);
            assert_nothing_left(&s, &v, &domains);
            assert_eq!(v.verify_quotas().unwrap(), []);
            assert!(v.verify_snapshot(full, true).unwrap().is_clean());
            // The name is free, in any spelling.
            let again = mkdir(&v, shared, b"a");
            assert_ne!(again, a);
            put_file(&v, again, b"f", b"new");
            assert_eq!(v.advance_erases().unwrap().moved, []);

            let report = v.restore_snapshot(first, options).unwrap();
            assert_eq!(report.erased, []);
            let v = s.open();
            assert_eq!(names(&v, shared), [b"A", b"b"]);
            let f = put_file(&v, a, b"f", b"ordinary");
            assert_eq!(v.read(&r, f, 0, 99).unwrap(), b"ordinary");
            v.unlink(&r, a, b"f").unwrap();
            // It can be protected and erased once more.
            let domain = v.set_directory_domain(&admin(), a).unwrap();
            put_file(&v, a, b"f", b"secret again");
            seal(&v, domain);
            assert_eq!(v.advance_erases().unwrap().failed, []);
            assert_eq!(names(&v, shared), [b"b"]);
            assert_nothing_left(&s, &v, &[domain, domains[0], domains[1]]);

            if let Some(safety) = report.safety_snapshot {
                let report = v.restore_snapshot(safety, options).unwrap();
                assert_eq!(report.erased, []);
                let v = s.open();
                assert_eq!(names(&v, shared), [&b"kept"[..], b"a"]);
                assert_eq!(v.verify_quotas().unwrap(), []);
                v.close().unwrap();
            } else {
                v.close().unwrap();
            }
            s.open().close().unwrap();
        }
    }
}

/// While a purge is under way no row moves from one snapshot to another.
#[test]
fn a_purge_keeps_the_cleanup_of_snapshots_away() {
    let s = Setup::new(0x25D_0590);
    let v = s.open();
    let f = put_file(&v, ROOT, b"f", b"one");
    v.create_snapshot("older").unwrap();
    let snap = v.create_snapshot("s").unwrap().snapshot_id;
    let durable = Durability::LocalDurable;
    v.write(&root(), f, 0, b"two", durable).unwrap();
    v.checkpoint().unwrap();
    let purging = NoCleanup::new(&v.inner).unwrap();
    v.delete_snapshot(snap).unwrap();
    let before = inode_rows(&s.s.engine);
    assert!(before.keys().any(|(epoch, _)| *epoch == snap));
    v.finish_snapshot_cleanup().unwrap();
    crate::vfs::applier::run_steps(&v.inner, true).unwrap();
    assert_eq!(inode_rows(&s.s.engine), before);
    drop(purging);
    v.finish_snapshot_cleanup().unwrap();
    assert!(
        inode_rows(&s.s.engine)
            .keys()
            .all(|(epoch, _)| *epoch != snap)
    );
    v.close().unwrap();
}

/// Metadata from before an erase can bring rows back of a file whose inode row is gone. Nothing names
/// them any more, so the purge looks for them.
#[test]
fn a_purge_finds_rows_without_an_inode() {
    let mut s = Setup::new(0x25D_05A0);
    let v = s.open();
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(&v, dir, b"f", b"secret");
    let gone = put_file(&v, dir, b"gone", b"secret");
    v.unlink(&root(), dir, b"gone").unwrap();
    v.close().unwrap();
    let mut w = s.s.engine.write().unwrap();
    let mut stray = inode_key(gone);
    stray[0] = b'X';
    stray.push(1);
    w.put(&stray, b"left over").unwrap();
    w.commit(Commit::Checkpoint).unwrap();
    s.keys
        .clone()
        .delete_domain_keys(&[domain], Lsn::new(100_000), 77)
        .unwrap();
    s.restored = true;
    let v = s.open();
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed, []);
    assert_ne!(progress.moved[0].purged_at_ns, 0);
    assert_nothing_left(&s, &v, &[domain]);
    v.close().unwrap();
}

/// An erase does not take the way to repair damage. A damaged inode row whose file has a good one in a
/// snapshot stops nothing. One without stops the purge from being recorded, but no restore.
#[test]
fn a_damaged_row_blocks_no_restore() {
    for (in_snapshot, quotas) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut s = Setup::new(0x25D_05B0);
        s.window = Duration::ZERO;
        let v = s.open();
        if quotas {
            v.set_quota_accounting(true).unwrap();
        }
        let dir = mkdir(&v, ROOT, b"d");
        let domain = v.set_directory_domain(&admin(), dir).unwrap();
        put_file(&v, dir, b"f", b"secret");
        let old = put_file(&v, ROOT, b"old", b"good");
        let snap = v.create_snapshot("good").unwrap().snapshot_id;
        let new = put_file(&v, ROOT, b"new", b"new");
        let durable = Durability::LocalDurable;
        v.write(&root(), old, 0, b"late", durable).unwrap();
        v.checkpoint().unwrap();
        let damaged = if in_snapshot { old } else { new };
        let key = inode_key(damaged);
        let mut bad = s.s.engine.read().unwrap().get(&key).unwrap().unwrap();
        *bad.last_mut().unwrap() ^= 1;
        let mut w = s.s.engine.write().unwrap();
        w.put(&key, &bad).unwrap();
        w.commit(Commit::Checkpoint).unwrap();

        seal(&v, domain);
        let progress = v.advance_erases().unwrap();
        // Usage cannot be counted again without that row, so with quotas the end waits either way.
        let done = in_snapshot && !quotas;
        assert_eq!(progress.failed.is_empty(), done, "{progress:?}");
        let named = format!("inode {damaged}");
        assert!(progress.failed.iter().all(|f| f.message.contains(&named)));
        let options = RestoreOptions {
            safety_snapshot: false,
            ..RestoreOptions::default()
        };
        let report = v.restore_snapshot(snap, options).unwrap();
        assert_eq!(report.erased, [dir]);
        let v = s.open();
        assert_eq!(names(&v, ROOT), [b"old"]);
        assert_eq!(v.read(&root(), old, 0, 9).unwrap(), b"good");
        assert_eq!(v.advance_erases().unwrap().failed, []);
        assert_eq!(state_of(&v, domain), DomainState::Purged);
        assert_nothing_left(&s, &v, &[domain]);
        if quotas {
            assert_eq!(v.verify_quotas().unwrap(), []);
        }
        v.close().unwrap();
    }
}

/// The stored root of an erased domain stands for its rows, but not for more: neither it nor the root over
/// all domains can be changed without notice.
#[test]
fn a_changed_root_is_noticed_after_an_erase() {
    let mut s = Setup::new(0x25D_05C0);
    s.window = Duration::ZERO;
    let v = s.open();
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(&v, dir, b"f", b"secret");
    let snap = v.create_snapshot("s").unwrap().snapshot_id;
    v.seal_snapshot(snap).unwrap();
    seal(&v, domain);
    v.advance_erases().unwrap();
    v.checkpoint().unwrap();
    let matches = || v.verify_snapshot(snap, false).unwrap().root_matches;
    assert_eq!(matches(), Some(true));
    let crypto = s.keys.crypto();
    let get = |key: &[u8]| {
        let raw = s.s.engine.read().unwrap().get(key).unwrap().unwrap();
        open_value(Some(&crypto), key, raw).unwrap()
    };
    let put = |key: &[u8], plain: &[u8]| {
        let raw = seal_value(Some(&crypto), key, plain.to_vec()).unwrap();
        let mut w = s.s.engine.write().unwrap();
        w.put(key, &raw).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    };
    // The erased domain, then one that is still there.
    for id in [domain, DEFAULT] {
        let key = snapshot_domain_key(snap, id);
        let good = get(&key);
        let mut changed = SnapshotDomainRoot::decode(&good).unwrap();
        changed.inode_count += 1;
        put(&key, &changed.encode());
        assert_eq!(matches(), Some(false));
        put(&key, &good);
        assert_eq!(matches(), Some(true));
    }
    let key = snapshot_key(snap);
    let good = get(&key);
    let mut changed = SnapshotRecord::decode(&good).unwrap();
    changed.sealed.as_mut().unwrap().root[0] ^= 1;
    put(&key, &changed.encode().unwrap());
    assert_eq!(matches(), Some(false));
    put(&key, &good);
    assert_eq!(matches(), Some(true));
    v.close().unwrap();
}

/// Tells the other threads of a test to end, also when the one that has it fails.
struct StopAtEnd<'a>(&'a AtomicBool);

impl Drop for StopAtEnd<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Everything at once, with the applier thread: a writer, garbage collection, snapshots that come and
/// go, and one erase after the other.
#[test]
fn erases_among_writers_snapshots_and_gc() {
    for seed in 0..6 {
        let mut s = Setup::new(0x25D_0B00 + seed);
        s.window = Duration::ZERO;
        let options = VfsOptions {
            crypto: Some(s.keys.crypto()),
            key_store: Some(s.keys.handle()),
            applier: ApplierMode::Thread,
            key_roll_window: Duration::ZERO,
            checkpoint_bytes: 20_000,
            ..super::manual_options()
        };
        let v = s.s.open_with(options).unwrap().0;
        v.set_quota_accounting(true).unwrap();
        let stop = AtomicBool::new(false);
        let running = || !stop.load(Ordering::SeqCst);
        // On a busy machine the collections fall behind, and a writer without a limit would fill the store.
        let allowed = AtomicU32::new(0);
        let mut erased = Vec::new();
        let kept = std::thread::scope(|t| {
            let stop = StopAtEnd(&stop);
            let writer = t.spawn(|| {
                let dir = mkdir(&v, ROOT, b"writer");
                let mut kept = VecDeque::new();
                for i in 0_u32.. {
                    while running() && i >= allowed.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    if !running() {
                        break;
                    }
                    let body = i.to_le_bytes().repeat(800);
                    let name = format!("w{i}");
                    kept.push_back((put_file(&v, dir, name.as_bytes(), &body), name, body));
                    if kept.len() > 6 && i % 3 == 0 {
                        let (_, name, _) = kept.pop_front().unwrap();
                        v.unlink(&root(), dir, name.as_bytes()).unwrap();
                    }
                }
                kept
            });
            t.spawn(|| {
                let mut taken = VecDeque::new();
                for i in 0.. {
                    if !running() {
                        break;
                    }
                    match v.create_snapshot(&format!("s{i}")) {
                        Ok(snap) => {
                            v.seal_snapshot(snap.snapshot_id).unwrap();
                            taken.push_back(snap.snapshot_id);
                        }
                        Err(e) => assert_eq!(e.kind(), ErrorKind::Unsupported, "{e}"),
                    }
                    if taken.len() > 3 {
                        let id = taken.remove(i % 3).unwrap();
                        let report = v.verify_snapshot(id, true).unwrap();
                        assert!(report.is_clean(), "{report:?}");
                        v.delete_snapshot(id).unwrap();
                    }
                }
            });
            t.spawn(|| {
                while running() {
                    v.run_gc(&gc_everything()).unwrap();
                    std::thread::sleep(Duration::from_millis(3));
                }
            });
            for n in 0..6_u8 {
                allowed.fetch_add(80, Ordering::SeqCst);
                let dir = mkdir(&v, ROOT, &[b'e', b'0' + n]);
                let domain = v.set_directory_domain(&admin(), dir).unwrap();
                for k in 0..12 {
                    put_file(&v, dir, &[b'f', b'a' + k], &[n; 9000]);
                }
                std::thread::sleep(Duration::from_millis(15));
                for k in 0..6 {
                    v.unlink(&root(), dir, &[b'f', b'a' + k]).unwrap();
                }
                erased.extend(seal(&v, domain).domains);
                assert_eq!(v.advance_erases().unwrap().failed, []);
            }
            drop(stop);
            writer.join().unwrap()
        });
        v.checkpoint().unwrap();
        for (ino, _, body) in &kept {
            assert_eq!(v.read(&root(), *ino, 0, 10_000).unwrap(), *body);
        }
        for snap in v.list_snapshots().unwrap() {
            if snap.state == SnapshotState::Live {
                let report = v.verify_snapshot(snap.snapshot_id, true).unwrap();
                assert!(report.is_clean(), "{report:?}");
            }
        }
        assert_eq!(v.verify_quotas().unwrap(), []);
        v.finish_snapshot_cleanup().unwrap();
        assert_nothing_left(&s, &v, &erased);
        v.close().unwrap();
        s.open().close().unwrap();
    }
}

/// The keys of a domain are gone and its files are not purged yet. A collection in a nearly full tier
/// leaves them as they are, and the erase goes on.
#[test]
fn a_collection_in_a_full_tier_leaves_a_domain_without_keys_alone() {
    let mut t = Setup::new(0x25D_0901);
    t.window = Duration::ZERO;
    let gc = GcPolicy {
        grace_period: Duration::ZERO,
        ..GcPolicy::default()
    };
    let mut rng = SeededRng::new(0x25D_0902);
    let v = t.open();
    let dir = mkdir(&v, ROOT, b"secret");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    let mut noise = |len: usize| {
        let mut bytes = vec![0; len];
        rng.fill_bytes(&mut bytes).unwrap();
        bytes
    };
    let other = put_file(&v, ROOT, b"other", &noise(4096));
    let f = put_file(&v, dir, b"f", &[]);
    for mib in 0..11 {
        v.write(
            &root(),
            f,
            mib << 20,
            &noise(1 << 20),
            Durability::LocalDurable,
        )
        .unwrap();
    }
    v.checkpoint().unwrap();
    let mut refused = false;
    for i in 0..4000u64 {
        let off = (i * 7919 % (11 * 256)) * 4096;
        let done = v.write(&root(), f, off, &noise(4096), Durability::LocalDurable);
        refused |= done.is_err();
        if i % 256 == 255 {
            v.checkpoint().unwrap();
        }
    }
    assert!(refused);
    let job = seal(&v, domain);
    v.delete_keys(&job).unwrap();
    v.run_gc(&gc).unwrap();
    assert!(v.failures().is_empty(), "{:?}", v.failures());
    v.advance_erases().unwrap();
    v.run_gc(&gc).unwrap();
    v.write(&root(), other, 0, &noise(4096), Durability::LocalDurable)
        .unwrap();
    assert_eq!(state_of(&v, domain), DomainState::Purged);
}
