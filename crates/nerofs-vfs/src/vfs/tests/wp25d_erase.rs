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
use nerofs_core::principal::{AccessFlags, AccessMask};
use nerofs_core::rand::SeededRng;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::acl::{AceMask, Acl};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::erase::{EraseJob, EraseState};
use nerofs_metadata::schema::{
    DomainState, SemanticProfile, UNICODE_CASEFOLD_VERSION, XattrNamespace, checkpoint_key,
    decode_data_lsn, format_key, orphan_key,
};

use super::object::ObjVfs;
use super::sim_keys::{DEFAULT, Fault};
use super::wp25d_domains::{Setup, admin, kind, mkdir, put_file, root};
use crate::record::Record;
use crate::state::{LockOwner, OpenId, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::{EraseOptions, EraseProgress, SetAttr, SetXattrFlags, SpecialFileKind};

const ROOT: InodeId = InodeId::ROOT;
const USER: XattrNamespace = XattrNamespace::User;
const HOUR: Duration = Duration::from_secs(3600);

fn now() -> EraseOptions {
    EraseOptions {
        delay: Duration::ZERO,
    }
}

fn open_handle(v: &ObjVfs, ino: InodeId) -> Result<OpenId> {
    let owner = LockOwner::new(ProtocolKind::Smb, b"h".to_vec());
    v.open_handle(&root(), ino, owner, ShareAccess::READ, ShareMode::ALL)
}

/// Requests the erase of `domain` without delay and seals it.
fn seal(v: &ObjVfs, domain: DomainId) -> EraseJob {
    let job = v.request_erase(&admin(), domain, now()).unwrap();
    let sealed = v.seal_erase(job.id).unwrap().unwrap();
    assert_eq!((sealed.id, sealed.state), (job.id, EraseState::Sealed));
    sealed
}

fn state_of(v: &ObjVfs, domain: DomainId) -> DomainState {
    let all = v.list_domains().unwrap();
    all.iter().find(|d| d.id == domain).unwrap().state
}

/// A protected tree with one inode of every kind that holds something.
struct Tree {
    domain: DomainId,
    nested: DomainId,
    dir: InodeId,
    sub: InodeId,
    inner: InodeId,
    file: InodeId,
    link: InodeId,
}

fn tree(v: &ObjVfs) -> Tree {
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
            ("unlink", v.unlink(&r, ino, b"file")),
            ("rmdir", v.rmdir(&r, ino, b"sub")),
            ("rename from", v.rename(&r, ino, b"sub", ROOT, b"n")),
            ("rename to", v.rename(&r, ROOT, b"open", ino, b"n")),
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
        for applied in [false, true] {
            let mut s = Setup::new(0x25D_0201);
            let v = s.open();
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
            v.close().unwrap();

            // Nothing in the journal needs the keys any more, so they can go.
            let mut keys = s.keys.clone();
            keys.delete_domain_keys(&both, sealed.seal_lsn, 1).unwrap();
            let v = s.open();
            assert_out_of_reach(&v, &t);
            assert_eq!(v.read(&r, open, 0, 100).unwrap(), b"public");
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
    let s = Setup::new(0x25D_0270);
    let v = s.open();
    let t = tree(&v);
    put_file(&v, ROOT, b"open", b"public");
    // Collides with `file` in the index that the replayed profile switch builds.
    v.create(&root(), t.sub, b"FILE", 0o600).unwrap();
    v.checkpoint().unwrap();
    seal(&v, t.domain);
    let mut format = s.format();
    // A switch that a crash stopped between its record and the rebuild of the index.
    let switch = Record::SetProfile {
        profile: SemanticProfile::Mixed,
        unicode_version: UNICODE_CASEFOLD_VERSION,
        format: format.with_casefold(true),
    };
    let lock = v.begin().unwrap();
    v.log(&lock, switch).unwrap();
    drop(lock);
    v.make_durable().unwrap();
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
        assert_eq!(v.advance_erases().unwrap(), EraseProgress::default());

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
