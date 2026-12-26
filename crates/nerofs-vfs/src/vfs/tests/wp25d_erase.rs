// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.5d tests: requesting, cancelling and sealing an erase, and what clients see from the seal on
//! (brief §5.2).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nerofs_core::crypto::DomainKeyStore;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId, KeyEpoch, Lsn};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::rand::SeededRng;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::acl::{Ace, AceFlags, AceMask, AceType, AceWho, Acl};
use nerofs_metadata::cow::{CowTxn, SnapshotSet};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::erase::{EraseJob, EraseOrigin, EraseState};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::quota::QuotaSubject;
use nerofs_metadata::schema::{
    DomainState, SemanticProfile, UNICODE_CASEFOLD_VERSION, XattrNamespace, checkpoint_key,
    cookie_key, decode_data_lsn, directory_ranges, format_key, orphan_key,
};

use super::manual_options;
use super::object::ObjVfs;
use super::sim_keys::{DEFAULT, Fault};
use super::wp25d_domains::{Setup, admin, kind, mkdir, put_file, root};
use super::wp25d_purge::assert_nothing_left;
use crate::record::{EngineEffect, Record};
use crate::state::{LockOwner, OpenId, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::apply::apply_kvs;
use crate::vfs::overlay::{effect_kvs, find_entry_of, get_domain};
use crate::vfs::{
    EraseOptions, EraseProgress, FailureCause, RestoreOptions, SetAttr, SetXattrFlags,
    SpecialFileKind, VfsOptions,
};

const ROOT: InodeId = InodeId::ROOT;
const USER: XattrNamespace = XattrNamespace::User;
const HOUR: Duration = Duration::from_secs(3600);

fn now() -> EraseOptions {
    EraseOptions {
        delay: Duration::ZERO,
    }
}

fn sorted<const N: usize>(mut domains: [DomainId; N]) -> [DomainId; N] {
    domains.sort_unstable();
    domains
}

pub(super) fn open_handle(v: &ObjVfs, ino: InodeId) -> Result<OpenId> {
    let owner = LockOwner::new(ProtocolKind::Smb, b"h".to_vec());
    v.open_handle(&root(), ino, owner, ShareAccess::READ, ShareMode::ALL)
}

/// Requests the erase of `domain` without delay and seals it.
pub(super) fn seal(v: &ObjVfs, domain: DomainId) -> EraseJob {
    let job = v.request_erase(&admin(), domain, now()).unwrap();
    let sealed = v.seal_erase(job.id).unwrap().unwrap();
    assert_eq!((sealed.id, sealed.state), (job.id, EraseState::Sealed));
    sealed
}

pub(super) fn state_of(v: &ObjVfs, domain: DomainId) -> DomainState {
    let all = v.list_domains().unwrap();
    all.iter().find(|d| d.id == domain).unwrap().state
}

/// A protected tree with one inode of every kind that holds something.
pub(super) struct Tree {
    pub(super) domain: DomainId,
    nested: DomainId,
    dir: InodeId,
    sub: InodeId,
    inner: InodeId,
    file: InodeId,
    link: InodeId,
}

pub(super) fn tree(v: &ObjVfs) -> Tree {
    let r = root();
    let dir = mkdir(v, ROOT, b"secret");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    let sub = mkdir(v, dir, b"sub");
    let file = put_file(v, sub, b"file", b"the secret");
    let flags = SetXattrFlags::default();
    v.setxattr(&r, file, USER, b"tag", b"value", flags).unwrap();
    let link = v.symlink(&r, sub, b"link", b"file").unwrap().ino;
    let inner = mkdir(v, sub, b"inner");
    let nested = v.set_directory_domain(&admin(), inner).unwrap();
    put_file(v, inner, b"deep", b"deeper secret");
    Tree {
        domain,
        nested,
        dir,
        sub,
        inner,
        file,
        link,
    }
}

/// Turns quota accounting on, if `quotas` says so.
fn count_usage(v: &ObjVfs, quotas: bool) {
    if quotas {
        v.set_quota_accounting(true).unwrap();
    }
}

/// With accounting on, the counters equal a recount: what a sealed domain holds stays counted until
/// the purge removes it.
fn assert_counted(v: &ObjVfs, quotas: bool) {
    assert_eq!(v.quota_accounting(), quotas);
    if quotas {
        assert_eq!(v.verify_quotas().unwrap(), []);
    }
}

/// Every public operation that takes an inode, on the inodes of `t`: nothing may answer.
fn assert_out_of_reach(v: &ObjVfs, t: &Tree) {
    let r = root();
    let stale = |what: &str, result: Result<()>| {
        assert_eq!(
            result.map_err(|e: Error| e.kind()),
            Err(ErrorKind::Stale),
            "{what}"
        );
    };
    let durable = Durability::LocalDurable;
    let flags = SetXattrFlags::default();
    for ino in [t.dir, t.sub, t.inner, t.file, t.link] {
        let set = SetAttr {
            mode: Some(0o600),
            ..SetAttr::default()
        };
        let none = AccessFlags::NONE;
        let acl = Acl::from_mode(0o600, false);
        let list: Vec<(&str, Result<()>)> = vec![
            ("getattr", v.getattr(ino).map(drop)),
            ("access", v.access(&r, ino, AccessMask::READ).map(drop)),
            ("readlink", v.readlink(ino).map(drop)),
            ("read", v.read(&r, ino, 0, 1).map(drop)),
            ("read_with", v.read_with(&r, ino, 0, 1, none).map(drop)),
            ("write", v.write(&r, ino, 0, b"x", durable).map(drop)),
            ("setattr", v.setattr(&r, ino, set).map(drop)),
            ("link", v.link(&r, ino, ROOT, b"new").map(drop)),
            (
                "setxattr",
                v.setxattr(&r, ino, USER, b"tag", b"x", flags).map(drop),
            ),
            ("getxattr", v.getxattr(&r, ino, USER, b"tag").map(drop)),
            ("listxattr", v.listxattr(&r, ino, USER).map(drop)),
            ("removexattr", v.removexattr(&r, ino, USER, b"tag")),
            ("punch_hole", v.punch_hole(&r, ino, 0, 1).map(drop)),
            ("allocate", v.allocate(&r, ino, 0, 100).map(drop)),
            ("allocated_ranges", v.allocated_ranges(&r, ino).map(drop)),
            ("open_handle", open_handle(v, ino).map(drop)),
            ("getacl", v.getacl(&r, ino).map(drop)),
            ("setacl", v.setacl(&r, ino, &acl).map(drop)),
            ("deleteacl", v.deleteacl(&r, ino).map(drop)),
            (
                "check_acl_access",
                v.check_acl_access(&r, ino, AceMask::READ_DATA).map(drop),
            ),
            // As a directory.
            ("lookup", v.lookup(&r, ino, b"sub").map(drop)),
            ("lookup ..", v.lookup(&r, ino, b"..").map(drop)),
            (
                "lookup_smb_compat",
                v.lookup_smb_compat(&r, ino, b"sub").map(drop),
            ),
            (
                "directory_casefold_collisions",
                v.directory_casefold_collisions(ino).map(drop),
            ),
            ("readdir", v.readdir(&r, ino, 0, 0, 10).map(drop)),
            ("create", v.create(&r, ino, b"n", 0o600).map(drop)),
            (
                "create_exclusive",
                v.create_exclusive(&r, ino, b"n", 0o600, [1; 8]).map(drop),
            ),
            ("mkdir", v.mkdir(&r, ino, b"n", 0o700).map(drop)),
            ("symlink", v.symlink(&r, ino, b"n", b"t").map(drop)),
            (
                "mknod",
                v.mknod(&r, ino, b"n", SpecialFileKind::Fifo, 0o600, None)
                    .map(drop),
            ),
            ("unlink", v.unlink(&r, ino, b"file").map(drop)),
            ("rmdir", v.rmdir(&r, ino, b"sub").map(drop)),
            (
                "rename from",
                v.rename(&r, ino, b"sub", ROOT, b"n").map(drop),
            ),
            (
                "rename to",
                v.rename(&r, ROOT, b"open", ino, b"n").map(drop),
            ),
            (
                "set_directory_domain",
                v.set_directory_domain(&admin(), ino).map(drop),
            ),
        ];
        for (what, result) in list {
            stale(what, result);
        }
    }
}

/// Clients notice nothing until the seal. Then the whole tree is gone at once, nested domains
/// included, and everything else is untouched, also after a restart and once the keys are gone.
#[test]
fn a_sealed_domain_is_out_of_reach() {
    for crash in [None, Some(false), Some(true)] {
        for (applied, quotas) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut s = Setup::new(0x25D_0201);
            let v = s.open();
            count_usage(&v, quotas);
            let r = root();
            let open = put_file(&v, ROOT, b"open", b"public");
            let t = tree(&v);
            let before = v.getattr(ROOT).unwrap();

            let job = v.request_erase(&admin(), t.domain, now()).unwrap();
            assert_eq!(state_of(&v, t.domain), DomainState::Requested);
            assert_eq!(state_of(&v, t.nested), DomainState::Active);
            assert_eq!(v.read(&r, t.file, 0, 100).unwrap(), b"the secret");
            put_file(&v, t.sub, b"late", b"still accepted");
            let handle = open_handle(&v, t.file).unwrap();

            let sealed = &v.seal_erase(job.id).unwrap().unwrap();
            let mut both = vec![t.domain, t.nested];
            both.sort_unstable();
            assert_eq!((sealed.id, &sealed.domains), (job.id, &both));
            assert_out_of_reach(&v, &t);
            assert_eq!(kind(v.lookup(&r, ROOT, b"secret")), ErrorKind::NotFound);
            let after = v.getattr(ROOT).unwrap();
            assert_eq!(after.nlink, before.nlink - 1);
            assert_eq!(after.size, before.size - 1);
            assert_eq!(v.read(&r, open, 0, 100).unwrap(), b"public");
            v.close_handle(handle).unwrap();
            // The name is free again.
            let again = mkdir(&v, ROOT, b"secret");
            assert_eq!(v.seal_erase(job.id).unwrap(), None);
            assert_counted(&v, quotas);

            if applied {
                v.checkpoint().unwrap();
            }
            match crash {
                None => v.close().unwrap(),
                Some(power) => {
                    drop(v);
                    s.s.crash(power, &mut SeededRng::new(5));
                }
            }
            let v = s.open();
            assert_eq!(v.list_erases().unwrap(), std::slice::from_ref(sealed));
            for d in both.clone() {
                assert_eq!(state_of(&v, d), DomainState::Sealed);
            }
            assert_out_of_reach(&v, &t);
            assert_eq!(v.lookup(&r, ROOT, b"secret").unwrap().ino, again);
            assert_counted(&v, quotas);
            v.close().unwrap();

            // Nothing in the journal needs the keys any more, so they can go.
            let mut keys = s.keys.clone();
            keys.delete_domain_keys(&both, sealed.seal_lsn, 1).unwrap();
            let v = s.open();
            assert_out_of_reach(&v, &t);
            assert_eq!(v.read(&r, open, 0, 100).unwrap(), b"public");
            put_file(&v, ROOT, b"after", b"counted");
            assert_counted(&v, quotas);
            v.close().unwrap();
        }
    }
}

#[test]
fn a_request_waits_and_can_be_cancelled() {
    let s = Setup::new(0x25D_0210);
    let v = s.open();
    let t = tree(&v);
    assert_eq!(v.advance_erases().unwrap(), Default::default());
    let unknown = DomainId::from_bytes([0x99; 16]);
    let request = |domain, options| v.request_erase(&admin(), domain, options);
    assert_eq!(kind(request(unknown, now())), ErrorKind::NotFound);
    let too_long = EraseOptions {
        delay: Duration::MAX,
    };
    assert_eq!(
        kind(request(t.domain, too_long)),
        ErrorKind::InvalidArgument
    );

    // 24 hours by default.
    let job = request(t.domain, EraseOptions::default()).unwrap();
    assert_eq!(
        job.not_before_ns - job.requested_at_ns,
        24 * 3600 * 1_000_000_000
    );
    s.s.clock.advance(23 * HOUR);
    let waiting = v.advance_erases().unwrap();
    assert_eq!(waiting.moved, []);
    assert_eq!(waiting.next_at_ns, Some(job.not_before_ns));
    // The earliest of several counts.
    let other = mkdir(&v, ROOT, b"other");
    let other = v.set_directory_domain(&admin(), other).unwrap();
    let later = request(other, EraseOptions::default()).unwrap();
    assert!(later.not_before_ns > job.not_before_ns);
    let next = v.advance_erases().unwrap().next_at_ns;
    assert_eq!(next, Some(job.not_before_ns));
    v.cancel_erase(&admin(), later.id).unwrap();
    // No new domain starts inside one that may go any time.
    let late = mkdir(&v, t.sub, b"late");
    let nested = v.set_directory_domain(&admin(), late);
    assert_eq!(kind(nested), ErrorKind::NotPermitted);

    let cancelled = v.cancel_erase(&admin(), job.id).unwrap();
    assert_eq!(cancelled.state, EraseState::Cancelled);
    assert_eq!(state_of(&v, t.domain), DomainState::Active);
    s.s.clock.advance(48 * HOUR);
    assert_eq!(v.advance_erases().unwrap(), Default::default());
    assert_eq!(v.read(&root(), t.file, 0, 100).unwrap(), b"the secret");
    let cancel = |id| v.cancel_erase(&admin(), id);
    assert_eq!(kind(cancel(job.id)), ErrorKind::InvalidArgument);
    assert_eq!(kind(cancel(Lsn::new(1))), ErrorKind::NotFound);

    // A request that waited long enough, across a restart, is sealed and final.
    let job = request(t.domain, EraseOptions::default()).unwrap();
    v.close().unwrap();
    s.s.clock.advance(24 * HOUR);
    let v = s.open();
    let moved = v.advance_erases().unwrap().moved;
    assert_eq!(moved.first().map(|j| j.id), Some(job.id));
    let too_late = v.cancel_erase(&admin(), job.id);
    assert_eq!(kind(too_late), ErrorKind::InvalidArgument);
    v.close().unwrap();
}

/// One erase at a time for every branch of the tree of domains.
#[test]
fn overlapping_requests_are_refused() {
    let s = Setup::new(0x25D_0220);
    let v = s.open();
    let t = tree(&v);
    let other = mkdir(&v, ROOT, b"other");
    let other = v.set_directory_domain(&admin(), other).unwrap();
    let request = |d| v.request_erase(&admin(), d, now());
    let not_permitted = |d| assert_eq!(kind(request(d)), ErrorKind::NotPermitted);

    let job = request(t.nested).unwrap();
    for d in [t.nested, t.domain, DEFAULT] {
        not_permitted(d);
    }
    let beside = request(other).unwrap();
    v.cancel_erase(&admin(), beside.id).unwrap();
    v.cancel_erase(&admin(), job.id).unwrap();
    request(t.domain).unwrap();
    for d in [t.nested, t.domain, DEFAULT] {
        not_permitted(d);
    }
    v.advance_erases().unwrap();
    for d in [t.nested, t.domain] {
        not_permitted(d);
    }
    // A sealed domain does not stand in the way of the rest.
    let all = seal(&v, DEFAULT);
    let mut rest = vec![DEFAULT, other];
    rest.sort_unstable();
    assert_eq!(all.domains, rest, "sealed ones are not taken twice");
    v.close().unwrap();
}

/// A nested domain can go alone: its entry leaves a directory of the domain around it.
#[test]
fn a_nested_domain_is_sealed_alone() {
    let s = Setup::new(0x25D_0230);
    let v = s.open();
    let t = tree(&v);
    // Enough entries that the search for the one to remove needs a second batch.
    for i in 0..1100u32 {
        let name = format!("filler-{i}");
        v.create(&root(), t.sub, name.as_bytes(), 0o600).unwrap();
    }
    v.rename(&root(), t.sub, b"inner", t.sub, b"moved").unwrap();
    let before = v.getattr(t.sub).unwrap();
    assert_eq!(seal(&v, t.nested).domains, [t.nested]);
    assert_eq!(kind(v.getattr(t.inner)), ErrorKind::Stale);
    let gone = v.lookup(&root(), t.sub, b"moved");
    assert_eq!(kind(gone), ErrorKind::NotFound);
    let after = v.getattr(t.sub).unwrap();
    assert_eq!(
        (after.nlink, after.size),
        (before.nlink - 1, before.size - 1)
    );
    assert_eq!(v.read(&root(), t.file, 0, 100).unwrap(), b"the secret");
    v.close().unwrap();
    s.open().close().unwrap();
}

/// The domain of the dataset: nothing is left, not even the root directory, and the dataset can
/// still be opened to go on.
#[test]
fn the_whole_dataset_can_be_sealed() {
    let s = Setup::new(0x25D_0240);
    let v = s.open();
    let t = tree(&v);
    let open = put_file(&v, ROOT, b"open", b"public");
    assert_eq!(seal(&v, DEFAULT).domains.len(), 3);
    let mut v = v;
    for _ in 0..2 {
        assert_out_of_reach(&v, &t);
        assert_eq!(kind(v.getattr(ROOT)), ErrorKind::Stale);
        assert_eq!(kind(v.read(&root(), open, 0, 1)), ErrorKind::Stale);
        let new = v.create(&root(), ROOT, b"n", 0o600);
        assert_eq!(kind(new), ErrorKind::Stale);
        v.close().unwrap();
        v = s.open();
    }
}

/// An open file without a name in a sealed domain: closing it, or opening the dataset, logs nothing
/// for it, because the purge takes it.
#[test]
fn an_orphan_of_a_sealed_domain_is_left_to_the_purge() {
    let s = Setup::new(0x25D_0250);
    let v = s.open();
    count_usage(&v, true);
    let t = tree(&v);
    let handle = open_handle(&v, t.file).unwrap();
    v.unlink(&root(), t.sub, b"file").unwrap();
    // One in the open, which must still be reclaimed.
    let plain = put_file(&v, ROOT, b"plain", b"x");
    open_handle(&v, plain).unwrap();
    v.unlink(&root(), ROOT, b"plain").unwrap();
    let holds = v.gc_holds().unwrap();
    v.checkpoint().unwrap();

    seal(&v, t.domain);
    let last = v.last_lsn();
    v.close_handle(handle).unwrap();
    assert_eq!(v.last_lsn(), last);
    drop(holds);
    v.close().unwrap();
    let marked = |ino| {
        let snap = s.s.engine.read().unwrap();
        snap.get(&orphan_key(ino)).unwrap().is_some()
    };
    assert!(marked(t.file) && marked(plain));
    let v = s.open();
    assert_eq!(v.last_lsn().get(), last.get() + 1, "only the plain one");
    assert!(marked(t.file) && !marked(plain));
    assert_counted(&v, true);
    assert_eq!(v.advance_erases().unwrap().failed, []);
    assert!(!marked(t.file));
    assert_nothing_left(&s, &v, &[t.domain, t.nested]);
    assert_counted(&v, true);
    v.close().unwrap();
}

/// Brief F9: a profile switch does not need the names of a sealed domain, not even at replay.
#[test]
fn a_profile_switch_skips_sealed_domains() {
    let s = Setup::new(0x25D_0260);
    let v = s.open();
    let t = tree(&v);
    // Collides with `file` once names are folded.
    v.create(&root(), t.sub, b"FILE", 0o600).unwrap();
    let refused = v.switch_profile(SemanticProfile::Mixed);
    assert!(refused.is_err());
    let job = seal(&v, t.domain);
    v.close().unwrap();
    let mut keys = s.keys.clone();
    keys.delete_domain_keys(&job.domains, job.seal_lsn, 1)
        .unwrap();

    let v = s.open();
    v.switch_profile(SemanticProfile::Mixed).unwrap();
    let up = mkdir(&v, ROOT, b"Upper");
    assert_eq!(v.lookup(&root(), ROOT, b"UPPER").unwrap().ino, up);
    v.switch_profile(SemanticProfile::Posix).unwrap();
    v.close().unwrap();
}

/// A read-only open shows the state of the journal, the seal included.
#[test]
fn a_read_only_open_honours_an_unapplied_seal() {
    let mut s = Setup::new(0x25D_0270);
    let v = s.open();
    let t = tree(&v);
    put_file(&v, ROOT, b"open", b"public");
    // Collides with `file` in the index that the replayed profile switch builds.
    v.create(&root(), t.sub, b"FILE", 0o600).unwrap();
    v.checkpoint().unwrap();
    seal(&v, t.domain);
    let mut format = s.format();
    log_profile_switch(&mut s, &v);
    drop(v);
    format.stamp.ro_compat |= 1 << 7;
    let mut w = s.s.engine.write().unwrap();
    w.put(&format_key(), &format.encode()).unwrap();
    w.commit(Commit::Checkpoint).unwrap();

    let v = s.open();
    for ino in [t.dir, t.inner, t.file, t.link] {
        assert_eq!(kind(v.getattr(ino)), ErrorKind::Stale);
    }
    assert!(v.lookup(&root(), ROOT, b"open").is_ok());
    let request = v.request_erase(&admin(), DEFAULT, now());
    assert_eq!(kind(request), ErrorKind::ReadOnly);
    assert_eq!(kind(v.advance_erases()), ErrorKind::ReadOnly);
}

/// The keys go only once no replay can need them, and stay gone. The rest of the dataset, and what
/// the erase left of its own, survives every kind of restart.
#[test]
fn keys_are_deleted_after_a_checkpoint_past_the_seal() {
    for crash in [None, Some(false), Some(true)] {
        let mut s = Setup::new(0x25D_0301);
        let v = s.open();
        let t = tree(&v);
        let open = put_file(&v, ROOT, b"open", b"public");
        let crypto = v.inner.crypto.clone().unwrap();
        let held = Arc::downgrade(&crypto.domain_subkeys(t.domain, KeyEpoch::INITIAL).unwrap());
        let floor = Arc::new(Mutex::new(None));
        let (engine, seen) = (Arc::clone(&s.s.engine), Arc::clone(&floor));
        s.keys.on_delete(move || {
            let raw = engine.read().unwrap().get(&checkpoint_key()).unwrap();
            *seen.lock().unwrap() = Some(decode_data_lsn(&raw.unwrap()).unwrap());
        });

        let asked = v.request_erase(&admin(), t.domain, now()).unwrap();
        let progress = v.advance_erases().unwrap();
        assert_eq!((progress.moved.len(), progress.failed.len()), (1, 0));
        let job = &progress.moved[0];
        assert_eq!((job.id, job.state), (asked.id, EraseState::KeysDeleted));
        assert!(floor.lock().unwrap().unwrap() >= job.seal_lsn);
        let mut both = vec![t.domain, t.nested];
        both.sort_unstable();
        let dead = s.keys.tombstones();
        assert_eq!(dead.iter().map(|d| d.domain).collect::<Vec<_>>(), both);
        assert!(dead.iter().all(|d| d.erase_lsn == job.seal_lsn));
        assert!(held.upgrade().is_none(), "the key is still in memory");
        assert_out_of_reach(&v, &t);
        // Only the roll is left, and it may wait for others.
        let rest = EraseProgress {
            next_at_ns: Some(job.keys_deleted_at_ns + 24 * 3_600_000_000_000),
            ..EraseProgress::default()
        };
        assert_eq!(v.advance_erases().unwrap(), rest);

        match crash {
            None => v.close().unwrap(),
            Some(power) => {
                drop(v);
                s.s.crash(power, &mut SeededRng::new(6));
            }
        }
        let v = s.open();
        assert_eq!(v.list_erases().unwrap(), std::slice::from_ref(job));
        for d in both {
            assert_eq!(state_of(&v, d), DomainState::KeysDeleted);
        }
        assert_out_of_reach(&v, &t);
        assert_eq!(v.read(&root(), open, 0, 100).unwrap(), b"public");
        put_file(&v, ROOT, b"after", b"goes on");
        v.checkpoint().unwrap();
        v.close().unwrap();
    }
}

/// A key store that refuses holds up its job and no other, and the job does not claim more than what
/// happened.
#[test]
fn a_failing_key_store_delays_the_job() {
    for fault in [Fault::Refused, Fault::InDoubt] {
        let s = Setup::new(0x25D_0310);
        let v = s.open();
        let t = tree(&v);
        let other = mkdir(&v, ROOT, b"other");
        let other = v.set_directory_domain(&admin(), other).unwrap();
        let job = v.request_erase(&admin(), t.domain, now()).unwrap();
        let second = v.request_erase(&admin(), other, now()).unwrap();
        s.keys.fail_next_delete(fault);

        let progress = v.advance_erases().unwrap();
        let failed: Vec<_> = progress.failed.iter().map(|f| (f.id, f.kind)).collect();
        assert_eq!(failed, [(job.id, ErrorKind::Io)]);
        let moved: Vec<_> = progress.moved.iter().map(|j| (j.id, j.state)).collect();
        assert_eq!(
            moved,
            [
                (job.id, EraseState::Sealed),
                (second.id, EraseState::KeysDeleted)
            ]
        );
        assert_eq!(state_of(&v, t.domain), DomainState::Sealed);
        assert_out_of_reach(&v, &t);

        let progress = v.advance_erases().unwrap();
        assert_eq!(progress.failed, []);
        assert_eq!(progress.moved.len(), 1);
        assert_eq!(state_of(&v, t.domain), DomainState::KeysDeleted);
        v.close().unwrap();
        s.open().close().unwrap();
    }
}

/// A crash after the key store deleted the keys and before the journal says so.
#[test]
fn an_interrupted_deletion_is_finished() {
    for power in [false, true] {
        let mut s = Setup::new(0x25D_0320);
        let v = s.open();
        let t = tree(&v);
        s.keys.fail_next_delete(Fault::InDoubt);
        v.request_erase(&admin(), t.domain, now()).unwrap();
        assert_eq!(v.advance_erases().unwrap().failed.len(), 1);
        drop(v);
        s.s.crash(power, &mut SeededRng::new(7));

        let v = s.open();
        assert_eq!(state_of(&v, t.domain), DomainState::Sealed);
        assert_out_of_reach(&v, &t);
        assert_eq!(v.advance_erases().unwrap().moved.len(), 1);
        assert_eq!(state_of(&v, t.nested), DomainState::KeysDeleted);
        v.close().unwrap();
    }
}

/// The erase of the whole dataset can go on after a restart, without the key of its domain.
#[test]
fn a_dataset_erase_goes_on_after_a_restart() {
    let s = Setup::new(0x25D_0330);
    let v = s.open();
    let t = tree(&v);
    seal(&v, DEFAULT);
    v.close().unwrap();
    let v = s.open();
    assert_eq!(v.advance_erases().unwrap().moved.len(), 1);
    v.close().unwrap();
    assert_eq!(s.keys.live_domains(), []);
    let v = s.open();
    assert_eq!(state_of(&v, DEFAULT), DomainState::KeysDeleted);
    assert_out_of_reach(&v, &t);
    assert_eq!(kind(v.getattr(ROOT)), ErrorKind::Stale);
    v.close().unwrap();
}

/// A key store and metadata that do not belong together: the open refuses before it writes, whether
/// the metadata is in the engine or still in the journal.
#[test]
fn a_foreign_key_store_is_refused() {
    let refused = |s: &Setup, what: &str| {
        let before = s.s.engine.read().unwrap().applied_lsn().unwrap();
        let e = s.try_open().map(drop).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{what}: {e}");
        assert!(e.to_string().contains(what), "{what}: {e}");
        let after = s.s.engine.read().unwrap().applied_lsn().unwrap();
        assert_eq!(before, after);
    };
    for applied in [false, true] {
        let setup = |seed| {
            let s = Setup::new(seed);
            let v = s.open();
            let t = tree(&v);
            (s, v, t)
        };
        let end = |v: ObjVfs| {
            if applied {
                v.close().unwrap();
            } else {
                drop(v);
            }
        };
        // Erased in the key store, live in the metadata: an old backup, or a copy.
        let (s, v, t) = setup(0x25D_0340);
        end(v);
        s.keys
            .clone()
            .delete_domain_keys(&[t.nested], Lsn::new(5), 1)
            .unwrap();
        refused(&s, "the metadata shows as live");
        refused(&s, &t.nested.to_string());

        // The other way round: an old key store, which would bring erased data back.
        let (s, v, t) = setup(0x25D_0341);
        v.request_erase(&admin(), t.domain, now()).unwrap();
        v.advance_erases().unwrap();
        end(v);
        s.keys.undo_delete(t.nested);
        refused(&s, "older than the metadata");

        // A copy of the key store from before the domain was created.
        let (s, v, t) = setup(0x25D_0342);
        end(v);
        s.keys.forget(t.domain);
        refused(&s, "never had the key");
    }
}

#[test]
fn erase_domains_need_the_key_store_at_open() {
    let s = Setup::new(0x25D_0350);
    let v = s.open();
    v.close().unwrap();
    let without = || s.s.open_with_keys(Some(s.keys.crypto()), None, u64::MAX);
    let (v, _) = without().unwrap();
    v.close().unwrap();
    let v = s.open();
    tree(&v);
    v.close().unwrap();
    assert_eq!(
        without().map(drop).unwrap_err().kind(),
        ErrorKind::InvalidConfig
    );
}

/// The first domain is still in the journal only.
#[test]
fn erase_domains_in_the_journal_need_the_key_store_too() {
    let s = Setup::new(0x25D_0351);
    let v = s.open();
    let dir = mkdir(&v, ROOT, b"secret");
    v.checkpoint().unwrap();
    v.set_directory_domain(&admin(), dir).unwrap();
    drop(v);
    let without = s.s.open_with_keys(Some(s.keys.crypto()), None, u64::MAX);
    assert_eq!(kind(without.map(drop)), ErrorKind::InvalidConfig);
    s.open().close().unwrap();
}

/// A key that was reported as destroyed is there again. Whatever happened, the report was wrong.
#[test]
fn a_destroyed_key_that_is_back_is_damage() {
    let mut s = Setup::new(0x25D_0352);
    let v = s.open();
    let t = tree(&v);
    v.request_erase(&admin(), t.domain, now()).unwrap();
    v.advance_erases().unwrap();
    v.close().unwrap();
    let crypto = s.keys.crypto();
    let mut w = CowTxn::new(s.s.engine.write().unwrap(), SnapshotSet::default());
    let mut row = get_domain(&w, t.domain, Some(&crypto)).unwrap().unwrap();
    row.state = DomainState::Destroyed;
    let effect = EngineEffect::PutDomain(t.domain, row.encode().to_vec());
    apply_kvs(&mut w, &effect_kvs(&effect, Some(&crypto), false).unwrap()).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
    s.open().close().unwrap();
    s.keys.undo_delete(t.domain);
    for restored in [false, true] {
        s.restored = restored;
        assert_eq!(kind(s.try_open().map(drop)), ErrorKind::Corrupt);
    }
}

/// A crash between the key and the record of a new domain. The key is useless, not a reason to
/// refuse the dataset.
#[test]
fn an_unused_key_is_accepted() {
    let s = Setup::new(0x25D_0360);
    let v = s.open();
    put_file(&v, ROOT, b"f", b"x");
    v.close().unwrap();
    let unused = DomainId::from_bytes([0x77; 16]);
    s.keys.clone().create_domain(unused).unwrap();
    let v = s.open();
    assert_eq!(v.list_domains().unwrap().len(), 1);
    v.close().unwrap();
}

/// Key material that the caller read before the deletion does not get in through the open.
#[test]
fn an_outdated_key_context_loses_the_deleted_keys() {
    let s = Setup::new(0x25D_0370);
    let v = s.open();
    let t = tree(&v);
    let outdated = s.keys.crypto();
    v.request_erase(&admin(), t.domain, now()).unwrap();
    v.advance_erases().unwrap();
    v.close().unwrap();
    let store = Some(s.keys.handle());
    let opened =
        s.s.open_with_keys(Some(Arc::clone(&outdated)), store, u64::MAX);
    let (v, _) = opened.unwrap();
    for domain in [t.domain, t.nested] {
        let key = outdated.domain_subkeys(domain, KeyEpoch::INITIAL);
        assert_eq!(
            key.map(drop).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }
    v.close().unwrap();
}

/// Every kind of record that touches something inside `dir`, whose directories start with one entry.
pub(super) fn busy_history(v: &ObjVfs, dir: InodeId) {
    let r = root();
    let durable = Durability::LocalDurable;
    let flags = SetXattrFlags::default();
    let a = put_file(v, dir, b"a", &[7; 5000]);
    let b = put_file(v, dir, b"b", b"b");
    v.write(&r, a, 100, b"changed", durable).unwrap();
    v.punch_hole(&r, a, 1000, 1000).unwrap();
    let shorter = SetAttr {
        size: Some(3001),
        ..SetAttr::default()
    };
    v.setattr(&r, a, shorter).unwrap();
    v.setxattr(&r, a, USER, b"one", b"1", flags).unwrap();
    v.setxattr(&r, a, USER, b"two", b"2", flags).unwrap();
    v.removexattr(&r, a, USER, b"one").unwrap();
    v.setacl(&r, a, &Acl::from_mode(0o640, false)).unwrap();
    v.setattr(
        &r,
        a,
        SetAttr {
            mode: Some(0o600),
            ..SetAttr::default()
        },
    )
    .unwrap();
    v.deleteacl(&r, a).unwrap();
    v.link(&r, a, dir, b"a2").unwrap();
    v.unlink(&r, dir, b"a").unwrap();
    v.rename(&r, dir, b"a2", dir, b"a3").unwrap();
    let fifo = SpecialFileKind::Fifo;
    v.mknod(&r, dir, b"fifo", fifo, 0o600, None).unwrap();
    v.symlink(&r, dir, b"sym", b"somewhere").unwrap();
    v.symlink(&r, dir, b"sym2", b"elsewhere").unwrap();
    v.rename(&r, dir, b"sym", dir, b"sym2").unwrap();
    // Replaces a file, and in a folding profile one of another spelling.
    v.create(&r, dir, b"NEW", 0o600).unwrap();
    v.create(&r, dir, b"other", 0o600).unwrap();
    v.rename(&r, dir, b"other", dir, b"new").unwrap();
    // Created with an ACL that their directory passes on.
    let heir = mkdir(v, dir, b"heir");
    let pass_on = Ace {
        ace_type: AceType::Allow,
        flags: AceFlags::FILE_INHERIT.union(AceFlags::DIRECTORY_INHERIT),
        mask: AceMask::READ_DATA,
        who: AceWho::Uid(9),
    };
    v.setacl(&r, heir, &Acl::new(vec![pass_on]).unwrap())
        .unwrap();
    put_file(v, heir, b"f", b"x");
    mkdir(v, heir, b"d");
    // Removed while open.
    open_handle(v, b).unwrap();
    v.unlink(&r, dir, b"b").unwrap();
    // A tree that is built and removed again.
    let gone = mkdir(v, dir, b"gone");
    let deep = mkdir(v, gone, b"deep");
    put_file(v, deep, b"f", b"x");
    v.unlink(&r, deep, b"f").unwrap();
    v.rmdir(&r, gone, b"deep").unwrap();
    v.rmdir(&r, dir, b"gone").unwrap();
    let empty = mkdir(v, dir, b"empty");
    mkdir(v, dir, b"target");
    v.rename(&r, dir, b"empty", dir, b"target").unwrap();
    put_file(v, empty, b"f", b"x");
    v.unlink(&r, empty, b"f").unwrap();
    v.set_directory_domain(&admin(), empty).unwrap();
    put_file(v, empty, b"f", b"x");
}

/// ADR-0014 `erase_restore_old_backup`: the metadata of a backup from before the erase, with the key
/// store of today. The erased tree does not come back, and everything else does, wherever the
/// backup cut the journal.
#[test]
fn an_old_backup_does_not_bring_erased_data_back() {
    for profile in [SemanticProfile::Posix, SemanticProfile::Mixed] {
        let cuts = (0..4).flat_map(|c| [(c, false), (c, true)]);
        for ((cut, apply), quotas) in cuts.flat_map(|c| [(c, false), (c, true)]) {
            let mut s = Setup::new(0x25D_0400 + cut);
            s.profile = profile;
            let v = s.open();
            count_usage(&v, quotas);
            let checkpoint = |at| {
                if cut == at {
                    v.checkpoint().unwrap();
                }
            };
            let t = tree(&v);
            let open = put_file(&v, ROOT, b"open", b"public");
            let old = put_file(&v, t.sub, b"old", &[9; 50_000]);
            let emptied = mkdir(&v, t.sub, b"emptied");
            put_file(&v, emptied, b"f", b"x");
            checkpoint(1);
            // The replay cannot remove the stored entry, but the domain that follows is fine.
            v.unlink(&root(), emptied, b"f").unwrap();
            v.set_directory_domain(&admin(), emptied).unwrap();
            // Changes that cut into chunks which the backup already holds.
            let shorter = SetAttr {
                size: Some(33_333),
                ..SetAttr::default()
            };
            v.setattr(&root(), old, shorter).unwrap();
            v.punch_hole(&root(), old, 11_111, 777).unwrap();
            let durable = Durability::LocalDurable;
            v.write(&root(), old, 5, b"more", durable).unwrap();
            if apply {
                // In the engine, but the files behind it are not.
                crate::vfs::applier::run_steps(&v.inner, true).unwrap();
            }
            busy_history(&v, t.sub);
            busy_history(&v, ROOT);
            checkpoint(2);
            v.unlink(&root(), t.sub, b"file").unwrap();
            put_file(&v, t.sub, b"file", b"again");
            checkpoint(3);
            let erased: Vec<DomainId> = {
                let table = v.list_domains().unwrap();
                let below = |d: DomainId| {
                    let mut at = Some(d);
                    while let Some(id) = at {
                        if id == t.domain {
                            return true;
                        }
                        at = table.iter().find(|i| i.id == id).unwrap().parent;
                    }
                    false
                };
                table.iter().map(|i| i.id).filter(|&d| below(d)).collect()
            };
            assert_eq!(erased.len(), 4);
            let entries = |v: &ObjVfs| {
                let page = v.readdir(&root(), ROOT, 0, 0, 100).unwrap();
                let names = page.entries.into_iter().map(|e| (e.name, e.ino));
                names.filter(|(n, _)| n != b"secret").collect::<Vec<_>>()
            };
            let before = entries(&v);
            drop(v);
            let at = Lsn::new(100_000);
            s.keys.clone().delete_domain_keys(&erased, at, 77).unwrap();

            assert_eq!(kind(s.try_open().map(drop)), ErrorKind::InvalidConfig);
            s.restored = true;
            let v = s.open();
            s.restored = false;
            assert_out_of_reach(&v, &t);
            assert_eq!(
                kind(v.lookup(&root(), ROOT, b"secret")),
                ErrorKind::NotFound
            );
            assert_eq!(entries(&v), before);
            assert_counted(&v, quotas);
            put_file(&v, ROOT, b"after", b"counted");
            assert_eq!(v.read(&root(), open, 0, 100).unwrap(), b"public");
            let jobs = v.list_erases().unwrap();
            assert_eq!(jobs.len(), 1);
            let job = &jobs[0];
            assert_eq!(
                (job.origin, job.state),
                (EraseOrigin::KeyStore, EraseState::Sealed)
            );
            assert_eq!((job.root, job.requested_at_ns), (t.domain, 77));
            assert_eq!(job.domains, erased);
            let moved = v.advance_erases().unwrap().moved;
            assert_eq!(moved.len(), 1);
            assert_eq!(moved[0].state, EraseState::KeysDeleted);
            v.close().unwrap();

            // From now on the two agree.
            let v = s.open();
            assert_eq!(v.list_erases().unwrap(), moved);
            assert_counted(&v, quotas);
            assert_out_of_reach(&v, &t);
            assert_nothing_left(&s, &v, &erased);
            assert_eq!(entries(&v).len(), before.len() + 1);
            v.close().unwrap();
        }
    }
}

/// The metadata is lost, or older than an erase, and the journal still has what happened in the erased
/// domain. The replay cannot store the attributes it had, wherever the journal counts usage anew.
#[test]
fn metadata_older_than_an_erase_is_rebuilt_with_the_usage() {
    for (early, late) in [(true, false), (false, true), (true, true), (false, false)] {
        for older in [false, true] {
            let mut s = Setup::new(0x25D_0480);
            let v = s.open();
            count_usage(&v, early);
            let open = put_file(&v, ROOT, b"open", b"public");
            let t = tree(&v);
            v.checkpoint().unwrap();
            let copy = s.s.engine.crash(&mut SeededRng::new(6)).unwrap();
            count_usage(&v, late);
            let flags = SetXattrFlags::default();
            v.setxattr(&root(), t.file, USER, b"more", b"value", flags)
                .unwrap();
            v.setxattr(&root(), open, USER, b"tag", b"value", flags)
                .unwrap();
            count_usage(&v, late);
            put_file(&v, ROOT, b"next", b"counted");
            seal(&v, t.domain);
            assert_eq!(v.advance_erases().unwrap().moved.len(), 1);
            put_file(&v, ROOT, b"last", b"counted");
            drop(v);

            s.s.engine = Arc::new(if older { copy } else { MemEngine::new() });
            // Opens that fail when they log something, after the replay, must not end the matter.
            let mut failed = 0;
            let v = loop {
                s.s.dir.fail_write_in(failed).unwrap();
                match s.try_open() {
                    Ok(v) => break v,
                    Err(_) => failed += 1,
                }
            };
            s.s.dir.fail_write_in(u64::MAX).unwrap();
            assert!(
                failed > 0 || !(early || late),
                "the recount was never interrupted"
            );
            assert_out_of_reach(&v, &t);
            assert_eq!(v.read(&root(), open, 0, 100).unwrap(), b"public");
            assert_counted(&v, early || late);
            put_file(&v, ROOT, b"after", b"counted");
            assert_counted(&v, early || late);
            v.close().unwrap();
            let v = s.open();
            assert_counted(&v, early || late);
            v.close().unwrap();
        }
    }
}

/// A key store with a write in doubt is opened again for whatever comes next, not only for an erase.
#[test]
fn the_next_call_reopens_a_key_store_in_doubt() {
    let follow_ups: [fn(&ObjVfs); 2] = [
        |v| {
            let dir = mkdir(v, ROOT, b"new");
            v.set_directory_domain(&admin(), dir).unwrap();
        },
        // A key in doubt could be missing from the list.
        |v| assert_eq!(v.unused_keys().unwrap(), []),
    ];
    for follow_up in follow_ups {
        let s = Setup::new(0x25D_0390);
        let v = s.open();
        let t = tree(&v);
        v.request_erase(&admin(), t.domain, now()).unwrap();
        s.keys.fail_next_delete(Fault::InDoubt);
        assert_eq!(v.advance_erases().unwrap().failed.len(), 1);
        assert!(s.keys.needs_reopen());
        follow_up(&v);
        assert!(!s.keys.needs_reopen());
        assert_eq!(v.advance_erases().unwrap().moved.len(), 1);
        v.close().unwrap();
    }
}

/// Damage in one directory holds up the erases there, not the others.
#[test]
fn an_erase_that_cannot_be_sealed_does_not_stop_the_others() {
    let s = Setup::new(0x25D_0391);
    let v = s.open();
    let t = tree(&v);
    let dir = mkdir(&v, ROOT, b"other");
    let other = v.set_directory_domain(&admin(), dir).unwrap();
    v.checkpoint().unwrap();
    let entry = v
        .with_view(|r| find_entry_of(r, ROOT, DEFAULT, t.dir, v.inner.crypto.as_deref()))
        .unwrap();
    let (_, cookie) = entry.unwrap();
    let mut w = s.s.engine.write().unwrap();
    w.delete(&cookie_key(ROOT, cookie)).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
    let stuck = v.request_erase(&admin(), t.domain, now()).unwrap();
    v.request_erase(&admin(), other, now()).unwrap();
    let progress = v.advance_erases().unwrap();
    let failed: Vec<_> = progress.failed.iter().map(|f| (f.id, f.kind)).collect();
    assert_eq!(failed, [(stuck.id, ErrorKind::Corrupt)]);
    assert_eq!(progress.moved.len(), 1);
    assert_eq!(progress.moved[0].root, other);
    assert_eq!(state_of(&v, t.domain), DomainState::Requested);
}

/// An operation that found the domain open just before the seal finishes before the seal is reported.
#[test]
fn a_seal_waits_for_operations_under_way() {
    let s = Setup::new(0x25D_0392);
    let v = Arc::new(s.open());
    let t = tree(&v);
    let job = v.request_erase(&admin(), t.domain, now()).unwrap();
    let crypto = v.inner.crypto.clone().unwrap();
    let (done, sealed) = std::sync::mpsc::channel();
    let sealer = Arc::clone(&v);
    // Stops the seal between its record and the moment from which the domain is barred.
    let keys = crypto.hold_keys();
    let thread = std::thread::spawn(move || {
        sealer.seal_erase(job.id).unwrap();
        done.send(()).unwrap();
    });
    while v.list_erases().unwrap()[0].state != EraseState::Sealed {
        std::thread::yield_now();
    }
    let operation = v.inner.overlay.read().unwrap();
    drop(keys);
    while !crypto.is_domain_sealed(t.domain).unwrap() {
        std::thread::yield_now();
    }
    let early = sealed.recv_timeout(Duration::from_millis(200));
    assert!(early.is_err(), "sealed during an operation");
    drop(operation);
    thread.join().unwrap();
    assert_out_of_reach(&v, &t);
}

/// While a domain is being created its key looks unused. Deleting it then would lose live data.
#[test]
fn the_key_of_a_domain_under_way_is_not_unused() {
    let s = Setup::new(0x25D_0393);
    let v = Arc::new(s.open());
    let dir = mkdir(&v, ROOT, b"new");
    // Stops the creation between the key and its record.
    let changes = v.begin().unwrap();
    let creator = Arc::clone(&v);
    let creator = std::thread::spawn(move || creator.set_directory_domain(&admin(), dir));
    while s.keys.live_domains().len() < 2 {
        std::thread::yield_now();
    }
    let (done, deleted) = std::sync::mpsc::channel();
    let cleaner = Arc::clone(&v);
    let cleaner = std::thread::spawn(move || {
        let unused = cleaner.unused_keys().unwrap();
        for domain in &unused {
            cleaner.delete_unused_key(&admin(), *domain).unwrap();
        }
        done.send(unused).unwrap();
    });
    let early = deleted.recv_timeout(Duration::from_millis(200));
    assert!(early.is_err(), "looked at a half created domain");
    drop(changes);
    let domain = creator.join().unwrap().unwrap();
    cleaner.join().unwrap();
    assert_eq!(deleted.recv().unwrap(), []);
    assert!(s.keys.domain_key(domain).is_ok());
    put_file(&v, dir, b"f", b"x");
}

/// When the whole dataset has failed, that is the answer, not a problem of one job.
#[test]
fn a_failed_dataset_ends_the_call() {
    let s = Setup::new(0x25D_0394);
    let v = s.open();
    let t = tree(&v);
    v.request_erase(&admin(), t.domain, now()).unwrap();
    let inner = Arc::clone(&v.inner);
    s.keys.on_delete(move || {
        inner.fail(
            FailureCause::Engine,
            &Error::new(ErrorKind::Io, "disk is gone"),
        );
    });
    s.keys.fail_next_delete(Fault::Refused);
    assert!(v.advance_erases().is_err());
}

/// The replay turns an emptied directory of an erased domain into a domain that still has its key.
/// Rows of its old names, sealed under the erased key, would break every index over it.
#[test]
fn a_new_domain_in_an_old_backup_starts_without_old_names() {
    for (read_only, switch) in [(false, true), (true, true), (false, false)] {
        let mut s = Setup::new(0x25D_0395);
        let v = s.open();
        let t = tree(&v);
        let dir = mkdir(&v, t.sub, b"emptied");
        put_file(&v, dir, b"f", b"x");
        // So that the format has its flag before the switch is logged.
        v.checkpoint().unwrap();
        v.unlink(&root(), dir, b"f").unwrap();
        let live = v.set_directory_domain(&admin(), dir).unwrap();
        put_file(&v, dir, b"g", b"y");
        if switch {
            log_profile_switch(&mut s, &v);
        }
        drop(v);
        if read_only {
            make_read_only(&s);
        }
        let mut keys = s.keys.clone();
        keys.delete_domain_keys(&[t.domain, t.nested], Lsn::new(5_000), 1)
            .unwrap();
        s.restored = true;
        let v = s.open();
        assert_hidden(&v, &t);
        // The live domain is inside the erased one, so it is out of reach as well.
        assert!(s.keys.domain_key(live).is_ok());
        assert_eq!(kind(v.getattr(dir)), ErrorKind::Stale);
        assert_eq!(kind(v.readdir(&root(), dir, 0, 0, 10)), ErrorKind::Stale);
        if read_only {
            continue;
        }
        if !switch {
            v.switch_profile(SemanticProfile::Mixed).unwrap();
        }
        assert_eq!(v.advance_erases().unwrap().moved.len(), 1);
        assert_eq!(s.keys.live_domains().len(), 1);
        v.close().unwrap();
    }
}

/// Erases of different times stay different jobs, and an open request gives way.
#[test]
fn a_restored_backup_gets_one_job_for_each_erase() {
    let mut s = Setup::new(0x25D_0410);
    let v = s.open();
    let t = tree(&v);
    let [one, two] = [&b"one"[..], b"two"].map(|name| {
        let dir = mkdir(&v, ROOT, name);
        v.set_directory_domain(&admin(), dir).unwrap()
    });
    let request = v.request_erase(&admin(), t.nested, now()).unwrap();
    drop(v);
    let mut keys = s.keys.clone();
    // The nested domain first, although its LSN is higher: the later erase ran after a restore.
    keys.delete_domain_keys(&[t.nested], Lsn::new(900), 10)
        .unwrap();
    keys.delete_domain_keys(&[t.domain], Lsn::new(800), 20)
        .unwrap();
    keys.delete_domain_keys(&[one, two], Lsn::new(950), 30)
        .unwrap();
    s.restored = true;
    let v = s.open();
    let jobs = v.list_erases().unwrap();
    let find = |root| {
        let job = jobs
            .iter()
            .find(|j| j.root == root && j.origin == EraseOrigin::KeyStore);
        let job = job.unwrap();
        (job.domains.clone(), job.requested_at_ns)
    };
    assert_eq!(find(t.nested), (vec![t.nested], 10));
    assert_eq!(find(t.domain), (vec![t.domain], 20));
    assert_eq!(find(one), (vec![one], 30));
    assert_eq!(find(two), (vec![two], 30));
    assert_eq!(jobs.len(), 5);
    let old = jobs.iter().find(|j| j.id == request.id).unwrap();
    assert_eq!(old.state, EraseState::Cancelled);
    assert_out_of_reach(&v, &t);
    assert_eq!(v.advance_erases().unwrap().moved.len(), 4);
    assert_eq!(v.readdir(&root(), ROOT, 0, 0, 10).unwrap().entries.len(), 0);
    v.close().unwrap();

    // Nothing is left to do for a second open of this kind.
    let v = s.open();
    assert_eq!(v.list_erases().unwrap().len(), 5);
    v.close().unwrap();
}

/// A nested domain recorded as erased after the one around it still goes with it.
#[test]
fn a_wrong_order_of_erase_times_does_no_harm() {
    let mut s = Setup::new(0x25D_0420);
    let v = s.open();
    let t = tree(&v);
    drop(v);
    let mut keys = s.keys.clone();
    keys.delete_domain_keys(&[t.nested], Lsn::new(5), 20)
        .unwrap();
    keys.delete_domain_keys(&[t.domain], Lsn::new(6), 10)
        .unwrap();
    s.restored = true;
    let v = s.open();
    let jobs = v.list_erases().unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].domains.len(), 2);
    assert_out_of_reach(&v, &t);
    v.close().unwrap();
}

/// A backup with a domain that the dataset did not have when the one around it was erased: an erase
/// takes everything inside, so this domain goes too, with its key.
#[test]
fn a_domain_inside_an_erased_one_goes_with_it() {
    let mut s = Setup::new(0x25D_0430);
    let v = s.open();
    let t = tree(&v);
    v.close().unwrap();
    let mut keys = s.keys.clone();
    keys.delete_domain_keys(&[t.domain], Lsn::new(5), 1)
        .unwrap();
    assert_eq!(kind(s.try_open().map(drop)), ErrorKind::InvalidConfig);
    s.restored = true;
    let v = s.open();
    assert_out_of_reach(&v, &t);
    let moved = v.advance_erases().unwrap().moved;
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].domains, sorted([t.domain, t.nested]));
    let live: Vec<_> = s.keys.live_domains();
    assert_eq!(live, [(DEFAULT, KeyEpoch::INITIAL)]);
    v.close().unwrap();
    s.restored = false;
    let v = s.open();
    assert_out_of_reach(&v, &t);
    v.close().unwrap();
}

/// The other direction: a key store from before the erase. The keys go again before anyone can use
/// them.
#[test]
fn an_old_key_store_loses_the_erased_keys_again() {
    let mut s = Setup::new(0x25D_0440);
    let v = s.open();
    let t = tree(&v);
    v.request_erase(&admin(), t.domain, now()).unwrap();
    let job = v.advance_erases().unwrap().moved.remove(0);
    drop(v);
    for d in [t.domain, t.nested] {
        s.keys.undo_delete(d);
    }
    s.restored = true;
    // As the caller read them from the old store.
    let old = VfsOptions {
        crypto: Some(s.keys.crypto()),
        key_store: Some(s.keys.handle()),
        accept_restored_backup: true,
        ..manual_options()
    };
    let crypto = old.crypto.clone().unwrap();
    let (v, _) = s.s.open_with(old).unwrap();
    let key = crypto.domain_subkeys(t.domain, KeyEpoch::INITIAL);
    assert_eq!(
        key.map(drop).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(s.keys.live_domains().len(), 1);
    let dead = s.keys.tombstones();
    assert_eq!(dead.len(), 2);
    assert!(dead.iter().all(|t| t.erase_lsn == job.seal_lsn));
    assert_eq!(v.list_erases().unwrap(), [job]);
    assert_out_of_reach(&v, &t);
    v.close().unwrap();
    s.restored = false;
    s.open().close().unwrap();
}

/// A key that is only missing is not an erase, whatever the option says.
#[test]
fn a_missing_key_is_never_taken_for_an_erased_one() {
    let mut s = Setup::new(0x25D_0450);
    let v = s.open();
    let t = tree(&v);
    drop(v);
    s.keys.forget(t.domain);
    s.restored = true;
    let e = s.try_open().map(drop).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidConfig);
    assert!(e.to_string().contains("never had the key"), "{e}");
}

/// An unknown `ro_compat` feature: such a dataset opens for reading only.
fn make_read_only(s: &Setup) {
    let mut format = s.format();
    format.stamp.ro_compat |= 1 << 7;
    let mut w = s.s.engine.write().unwrap();
    w.put(&format_key(), &format.encode()).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
}

/// A read-only open cannot seal again, but it does not show the erased data either.
#[test]
fn a_read_only_open_of_an_old_backup_hides_erased_data() {
    let mut s = Setup::new(0x25D_0460);
    let v = s.open();
    let t = tree(&v);
    v.checkpoint().unwrap();
    busy_history(&v, t.sub);
    let erased = [t.domain, t.nested];
    let all = v.list_domains().unwrap().into_iter().map(|d| d.id);
    let erased: Vec<_> = all.filter(|d| *d != DEFAULT).chain(erased).collect();
    drop(v);
    make_read_only(&s);
    s.keys
        .clone()
        .delete_domain_keys(&erased, Lsn::new(5), 1)
        .unwrap();
    s.restored = true;
    let v = s.open();
    assert_hidden(&v, &t);
}

/// [`assert_out_of_reach`] for a read-only dataset, which refuses changes first.
fn assert_hidden(v: &ObjVfs, t: &Tree) {
    let r = root();
    for ino in [t.dir, t.sub, t.inner, t.file, t.link] {
        for answer in [
            v.getattr(ino).map(drop),
            v.read(&r, ino, 0, 1).map(drop),
            v.readlink(ino).map(drop),
            v.lookup(&r, ino, b"sub").map(drop),
            v.readdir(&r, ino, 0, 0, 10).map(drop),
            v.listxattr(&r, ino, USER).map(drop),
        ] {
            assert_eq!(kind(answer), ErrorKind::Stale);
        }
    }
}

/// The same backup with nothing left in its journal: the directory entry is there and must not show.
#[test]
fn a_read_only_open_of_an_old_backup_has_no_entry_of_erased_data() {
    for profile in [SemanticProfile::Posix, SemanticProfile::Mixed] {
        let mut s = Setup::new(0x25D_0465);
        s.profile = profile;
        let v = s.open();
        let t = tree(&v);
        let two = mkdir(&v, ROOT, b"two");
        let two = v.set_directory_domain(&admin(), two).unwrap();
        let open = put_file(&v, ROOT, b"open", b"public");
        v.checkpoint().unwrap();
        let links = v.getattr(ROOT).unwrap().nlink;
        drop(v);
        make_read_only(&s);
        let mut keys = s.keys.clone();
        keys.delete_domain_keys(&[t.domain, t.nested, two], Lsn::new(5), 1)
            .unwrap();
        s.restored = true;
        let v = s.open();
        let r = root();
        for name in [&b"secret"[..], b"two"] {
            assert_eq!(kind(v.lookup(&r, ROOT, name)), ErrorKind::NotFound);
        }
        if profile.uses_casefold() {
            let folded = v.lookup_smb_compat(&r, ROOT, b"SECRET");
            assert_eq!(kind(folded), ErrorKind::NotFound);
        }
        let names = v.readdir(&r, ROOT, 0, 0, 10).unwrap().entries;
        let names: Vec<_> = names.into_iter().map(|e| (e.name, e.ino)).collect();
        assert_eq!(names, [(b"open".to_vec(), open)]);
        assert_eq!(v.getattr(ROOT).unwrap().nlink, links - 2);
        assert_hidden(&v, &t);
    }
}

/// Unlinks and removals in the journal of a backup name nothing that can be found without the key.
/// None of the rows they leave behind may outlive its directory, or a later index has no parent for it.
#[test]
fn directories_removed_in_an_old_backup_leave_no_names() {
    let r = root();
    for case in 0..24_u64 {
        let (replace, switch, read_only) = (case % 2 == 1, case / 2 % 3, case / 6 % 2 == 1);
        let folding = case >= 12;
        if folding && switch > 0 {
            continue;
        }
        let mut s = Setup::new(0x25D_0480 + case);
        if folding {
            s.profile = SemanticProfile::Mixed;
        }
        let v = s.open();
        let t = tree(&v);
        let gone = mkdir(&v, t.sub, b"gone");
        for n in 0..3 {
            v.create(&r, gone, format!("f{n}").as_bytes(), 0o600)
                .unwrap();
        }
        mkdir(&v, t.sub, b"moved");
        v.checkpoint().unwrap();
        let rows = |v: &ObjVfs| {
            v.with_view(|view| {
                let mut found = 0;
                for (from, to) in directory_ranges(gone) {
                    let (from, to) = (from.as_ref(), to.as_ref());
                    let page = view.range(from.map(Vec::as_slice), to.map(Vec::as_slice), 100)?;
                    found += page.len();
                }
                Ok(found)
            })
            .unwrap()
        };
        assert_eq!(rows(&v), if folding { 9 } else { 6 });
        for n in 0..3 {
            v.unlink(&r, gone, format!("f{n}").as_bytes()).unwrap();
        }
        if replace {
            v.rename(&r, t.sub, b"moved", t.sub, b"gone").unwrap();
        } else {
            v.rmdir(&r, t.sub, b"gone").unwrap();
        }
        if switch == 1 {
            log_profile_switch(&mut s, &v);
        }
        drop(v);
        if read_only {
            make_read_only(&s);
        }
        let mut keys = s.keys.clone();
        keys.delete_domain_keys(&[t.domain, t.nested], Lsn::new(5_000), 1)
            .unwrap();
        s.restored = true;
        let v = s.open();
        assert_eq!(rows(&v), 0, "case {case}");
        assert_hidden(&v, &t);
        if read_only {
            v.preflight_profile_switch(SemanticProfile::Mixed).unwrap();
            continue;
        }
        if switch == 2 {
            v.switch_profile(SemanticProfile::Mixed).unwrap();
        }
        v.advance_erases().unwrap();
        v.close().unwrap();
    }
}

/// A switch that a crash stopped between its record and the rebuild of the index.
/// Logs a switch to `Mixed` that the next open has to replay, and has the setup open with it.
fn log_profile_switch(s: &mut Setup, v: &ObjVfs) {
    s.profile = SemanticProfile::Mixed;
    let switch = Record::SetProfile {
        profile: SemanticProfile::Mixed,
        unicode_version: UNICODE_CASEFOLD_VERSION,
        format: s.format().with_casefold(true),
    };
    let lock = v.begin().unwrap();
    v.log(&lock, switch).unwrap();
    drop(lock);
    v.make_durable().unwrap();
}

/// The journal of the backup ends with an erase inside a tree that was erased later as a whole, and
/// with a profile switch that needs every name.
#[test]
fn an_old_backup_with_an_erase_and_a_profile_switch() {
    let mut s = Setup::new(0x25D_0470);
    let v = s.open();
    let t = tree(&v);
    v.create(&root(), t.sub, b"FILE", 0o600).unwrap();
    v.checkpoint().unwrap();
    let first = seal(&v, t.nested);
    log_profile_switch(&mut s, &v);
    drop(v);
    let mut keys = s.keys.clone();
    keys.delete_domain_keys(&[t.nested], first.seal_lsn, 1)
        .unwrap();
    keys.delete_domain_keys(&[t.domain], Lsn::new(800), 2)
        .unwrap();
    s.restored = true;
    let v = s.open();
    let jobs = v.list_erases().unwrap();
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0], first);
    assert_eq!(jobs[1].domains, [t.domain]);
    assert_out_of_reach(&v, &t);
    assert_eq!(v.advance_erases().unwrap().moved.len(), 2);
    v.close().unwrap();
    s.restored = false;
    s.open().close().unwrap();
}

/// A snapshot does not save what an erase takes: from the seal on its view shows nothing of the domain,
/// not even the name of its root, before and after a restart. The rest of the snapshot, the collection
/// and the deletion of the snapshot keep working.
#[test]
fn a_snapshot_does_not_show_a_sealed_domain() {
    for profile in [SemanticProfile::Posix, SemanticProfile::Windows] {
        let mut s = Setup::new(0x25D_0901);
        s.profile = profile;
        let v = s.open();
        let r = root();
        let public = mkdir(&v, ROOT, b"a public one");
        let t = tree(&v);
        let g = put_file(&v, ROOT, b"g", b"for all");
        let snap = v.create_snapshot("s").unwrap().snapshot_id;
        v.seal_snapshot(snap).unwrap();
        // One file is held by the snapshot only.
        v.unlink(&r, t.sub, b"file").unwrap();
        v.checkpoint().unwrap();
        let view = v.snapshot_view(snap).unwrap();
        assert_eq!(view.lookup(&r, ROOT, b"secret").unwrap().ino, t.dir);
        assert_eq!(view.read(&r, t.file, 0, 99).unwrap(), b"the secret");

        let hidden = |v: &ObjVfs, when: &str| {
            let view = v.snapshot_view(snap).unwrap();
            let named = view.lookup(&r, ROOT, b"secret");
            assert_eq!(kind(named), ErrorKind::NotFound, "{when}");
            for ino in [t.dir, t.sub, t.file, t.link, t.inner] {
                assert_eq!(kind(view.getattr(ino)), ErrorKind::Stale, "{when}");
            }
            assert_eq!(kind(view.read(&r, t.file, 0, 9)), ErrorKind::Stale);
            assert_eq!(kind(view.readlink(t.link)), ErrorKind::Stale, "{when}");
            assert_eq!(kind(view.listxattr(&r, t.file, USER)), ErrorKind::Stale);
            assert_eq!(kind(view.readdir(&r, t.dir, 0, 0, 9)), ErrorKind::Stale);
            // Page by page: one that would hold only the hidden name is not empty.
            let mut names = Vec::new();
            let mut cookie = 0;
            loop {
                let page = view.readdir(&r, ROOT, cookie, 0, 1).unwrap();
                assert!(page.eof || !page.entries.is_empty(), "{when}");
                for e in page.entries {
                    cookie = e.cookie;
                    names.push((e.name, e.ino));
                }
                if page.eof {
                    break;
                }
            }
            let want = [(b"a public one".to_vec(), public), (b"g".to_vec(), g)];
            assert_eq!(names, want, "{when}");
            assert_eq!(view.read(&r, g, 0, 99).unwrap(), b"for all", "{when}");
            let report = v.verify_snapshot(snap, true).unwrap();
            assert!(report.is_clean(), "{when}: {report:?}");
            v.snapshot_space().unwrap();
            v.run_gc(&super::wp25c::gc_now()).unwrap();
            assert!(v.failures().is_empty(), "{when}");
        };
        seal(&v, t.domain);
        hidden(&v, "sealed");
        let refused = v.restore_snapshot(snap, RestoreOptions::default());
        let refused = refused.unwrap_err();
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        let v = refused.dataset.unwrap();
        while !v.advance_erases().unwrap().moved.is_empty() {}
        let gone = [DomainState::KeysDeleted, DomainState::Destroyed];
        assert!(gone.contains(&state_of(&v, t.domain)));
        hidden(&v, "keys deleted");
        v.close().unwrap();

        let v = s.open();
        hidden(&v, "after a restart");
        v.delete_snapshot(snap).unwrap();
        v.finish_snapshot_cleanup().unwrap();
        v.run_gc(&super::wp25c::gc_now()).unwrap();
        assert_eq!(v.read(&r, g, 0, 99).unwrap(), b"for all");
        v.close().unwrap();
        s.open().close().unwrap();
    }
}

/// Views and the deep check of a snapshot use keys too, so a seal waits for them as for any operation.
#[test]
fn a_seal_waits_for_readers_of_a_snapshot() {
    let s = Setup::new(0x25D_0902);
    let v = Arc::new(s.open());
    let t = tree(&v);
    let snap = v.create_snapshot("s").unwrap().snapshot_id;
    let readers: [fn(&ObjVfs, u64, InodeId); 2] = [
        |v, snap, file| {
            let view = v.snapshot_view(snap).unwrap();
            assert_eq!(view.read(&root(), file, 0, 99).unwrap(), b"the secret");
        },
        |v, snap, _| assert!(v.verify_snapshot(snap, true).unwrap().is_clean()),
    ];
    for reader in readers {
        // As a seal takes it.
        let sealing = v.inner.overlay.write().unwrap();
        let (done, ended) = std::sync::mpsc::channel();
        let other = Arc::clone(&v);
        let thread = std::thread::spawn(move || {
            reader(&other, snap, t.file);
            done.send(()).unwrap();
        });
        let early = ended.recv_timeout(Duration::from_millis(200));
        assert!(early.is_err(), "a key was used without the lock");
        drop(sealing);
        thread.join().unwrap();
    }

    // The domain is sealed while the check runs: what it has not read yet is no damage.
    let sealing = v.inner.overlay.write().unwrap();
    let other = Arc::clone(&v);
    let check = std::thread::spawn(move || other.verify_snapshot(snap, true).unwrap());
    std::thread::sleep(Duration::from_millis(100));
    let crypto = v.inner.crypto.as_deref().unwrap();
    crypto.seal_domains(&[t.domain, t.nested]).unwrap();
    crypto.erase_domain_keys(&[t.domain, t.nested]).unwrap();
    drop(sealing);
    assert!(check.join().unwrap().is_clean());
}

/// Metadata that was lost or is older than a snapshot or a restore in the journal is not rebuilt: the
/// snapshot could lack content. The error says what to do.
#[test]
fn metadata_older_than_a_snapshot_is_refused() {
    for restore in [false, true] {
        for older in [false, true] {
            let mut s = Setup::new(0x25D_0903);
            let v = s.open();
            let f = put_file(&v, ROOT, b"f", b"one");
            let snap = restore.then(|| v.create_snapshot("s").unwrap().snapshot_id);
            v.checkpoint().unwrap();
            let copy = s.s.engine.crash(&mut SeededRng::new(6)).unwrap();
            v.write(&root(), f, 0, b"two", Durability::LocalDurable)
                .unwrap();
            if let Some(snap) = snap {
                let options = RestoreOptions {
                    safety_snapshot: false,
                    ..RestoreOptions::default()
                };
                v.restore_snapshot(snap, options).unwrap();
            } else {
                v.create_snapshot("s").unwrap();
                drop(v);
            }
            let kept = std::mem::replace(
                &mut s.s.engine,
                Arc::new(if older { copy } else { MemEngine::new() }),
            );
            let e = s.try_open().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Corrupt);
            assert!(e.to_string().contains("from the same backup"), "{e}");

            // The refusal changed nothing: with its own metadata the dataset opens.
            s.s.engine = kept;
            let v = s.open();
            let want: &[u8] = if restore { b"one" } else { b"two" };
            assert_eq!(v.read(&root(), f, 0, 9).unwrap(), want);
        }
    }
}

/// A seal that fails after its record is in the journal closes the dataset: nothing is readable in
/// this process, and the next start finishes the erase.
#[test]
fn a_seal_that_fails_after_its_record_closes_the_dataset() {
    let s = Setup::new(0x25D_0F03);
    let v = s.open();
    let t = tree(&v);
    let r = root();
    let other = put_file(&v, ROOT, b"other", b"other");
    let job = v.request_erase(&admin(), t.domain, now()).unwrap();
    crate::crypto::FAIL_SEAL.set(true);
    assert_eq!(kind(v.seal_erase(job.id)), ErrorKind::Io);
    assert_eq!(v.list_erases().unwrap()[0].state, EraseState::Sealed);
    assert_eq!(v.failures(), [FailureCause::Precondition]);
    assert_eq!(kind(v.advance_erases()), ErrorKind::ReadOnly);
    assert_eq!(kind(v.create(&r, ROOT, b"new", 0o600)), ErrorKind::ReadOnly);
    assert_eq!(kind(v.read(&r, t.file, 0, 10)), ErrorKind::Io);
    assert_eq!(kind(v.getattr(t.file)), ErrorKind::Io);
    assert_eq!(kind(v.readdir(&r, t.sub, 0, 0, 10)), ErrorKind::Io);
    assert_eq!(kind(v.readlink(t.link)), ErrorKind::Io);
    assert!(v.lookup(&r, ROOT, b"secret").is_err());
    drop(v);
    let v = s.open();
    let moved = v.advance_erases().unwrap().moved;
    assert_eq!(moved.len(), 1);
    assert!(moved[0].purged_at_ns != 0, "{moved:?}");
    for ino in [t.dir, t.sub, t.inner, t.file, t.link] {
        assert_eq!(kind(v.getattr(ino)), ErrorKind::Stale);
    }
    assert_eq!(kind(v.lookup(&r, ROOT, b"secret")), ErrorKind::NotFound);
    assert_eq!(v.read(&r, other, 0, 10).unwrap(), b"other");
}

/// R-MB3-31 with everything that hangs on the group: the entries of a set-group-ID erase domain are
/// charged to the group of the directory, and an inherited `CREATOR GROUP` entry names it.
#[test]
fn a_setgid_domain_charges_its_group_and_inherits_acls_for_it() {
    let s = Setup::new(0x25D_0F05);
    let v = s.open();
    let r = root();
    count_usage(&v, true);
    let dir = mkdir(&v, ROOT, b"team");
    let set = SetAttr {
        gid: Some(3000),
        mode: Some(0o2777),
        ..SetAttr::default()
    };
    v.setattr(&r, dir, set).unwrap();
    v.set_directory_domain(&admin(), dir).unwrap();
    assert_eq!(v.getattr(dir).unwrap().mode, 0o2777);
    let ace = |who, flags| Ace {
        ace_type: AceType::Allow,
        flags,
        mask: AceMask::ALL,
        who,
    };
    let inherit = AceFlags::FILE_INHERIT.union(AceFlags::DIRECTORY_INHERIT);
    let acl = Acl::new(vec![
        ace(AceWho::Everyone, AceFlags::NONE),
        ace(AceWho::CreatorGroup, inherit),
    ]);
    v.setacl(&r, dir, &acl.unwrap()).unwrap();
    let p = Principal::new(1001, 100, &[3000]).unwrap();
    let f = v.create(&p, dir, b"f", 0o660).unwrap().ino;
    let sub = v.mkdir(&p, dir, b"sub", 0o770).unwrap();
    v.write(&p, f, 0, b"12345", Durability::LocalDurable)
        .unwrap();
    assert_eq!(sub.mode & 0o2000, 0o2000);
    for ino in [f, sub.ino] {
        let (acl, _) = v.getacl(&r, ino).unwrap();
        let named = |gid| acl.aces().iter().any(|a| a.who == AceWho::Gid(gid));
        assert!(named(3000) && !named(100), "{acl:?}");
    }
    let team = v.quota(QuotaSubject::Group(3000)).unwrap().usage;
    assert_eq!((team.bytes, team.inodes), (5, 3), "directory, file, sub");
    assert_eq!(v.quota(QuotaSubject::Group(100)).unwrap().usage.inodes, 0);
    assert_counted(&v, true);
}
