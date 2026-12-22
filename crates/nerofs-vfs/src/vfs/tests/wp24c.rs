// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.4c tests: ACL evaluation in the VFS (`SEC-acl-matrix`, `SEC-admin-not-root`), `PC-40`,
//! `PC-41`, `PC-43`, `T-O3` bounds and zero plaintext, crash points on `SimData` and replay on
//! `ObjectData`.

use std::ops::Bound;
use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::format::FormatSupport;
use nerofs_core::id::{DomainId, InodeId, Lsn};
use nerofs_core::principal::{AccessFlags, AccessMask, OpaqueSid, Principal};
use nerofs_core::rand::SeededRng;
use nerofs_core::time::ManualClock;
use nerofs_journal::dir::JournalDir;
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::acl::{Ace, AceFlags, AceMask, AceType, AceWho, Acl, AclFidelity, WindowsAce};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::{
    FileType, FormatRecord, INCOMPAT_ACL, Mode, PREFIX_ACL, SCHEMA_FORMAT, SemanticProfile,
    XattrNamespace, acl_key, format_key,
};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::tier::{LocalTier, SimObject, SimObjectCrashMode};

use super::crash::{Stack, TVfs};
use super::{DATASET, START_NANOS, dyn_clock, kind, manual_options, root, who};
use crate::crypto::DatasetCrypto;
use crate::data_object::ObjectData;
use crate::record::{
    CreateAclKind, CreateWithAcl, DeleteAcl, NewEntry, Record, SetAcl, Setattr, SetattrAcl,
};
use crate::state::{LockOwner, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::apply::check_preconditions;
use crate::vfs::overlay::get_inode;
use crate::vfs::{SetAttr, SetTime, SetXattrFlags, SpecialFileKind, Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
const OWNER: u32 = 1000;
const GROUP: u32 = 2000;

fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DATASET,
            DomainId::from_bytes([0x4C; 16]),
            &dk,
            &domk,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

pub(super) fn count_prefix(engine: &MemEngine, prefix: u8) -> usize {
    let r = engine.read().unwrap();
    r.range(
        Bound::Included(&[prefix][..]),
        Bound::Excluded(&[prefix + 1][..]),
        usize::MAX,
    )
    .unwrap()
    .len()
}

fn sid(tag: &[u8]) -> OpaqueSid {
    OpaqueSid::new(tag).unwrap()
}

fn ace(ace_type: AceType, who: AceWho, mask: AceMask) -> Ace {
    Ace {
        ace_type,
        flags: match who {
            AceWho::Gid(_) => AceFlags::IDENTIFIER_GROUP,
            _ => AceFlags::NONE,
        },
        mask,
        who,
    }
}

pub(super) fn allow(who: AceWho, mask: AceMask) -> Ace {
    ace(AceType::Allow, who, mask)
}

fn deny(who: AceWho, mask: AceMask) -> Ace {
    ace(AceType::Deny, who, mask)
}

pub(super) fn inheritable(mut a: Ace) -> Ace {
    a.flags = AceFlags::FILE_INHERIT.union(AceFlags::DIRECTORY_INHERIT);
    a
}

fn acl(aces: Vec<Ace>) -> Acl {
    Acl::new(aces).unwrap()
}

fn mode(m: u32) -> SetAttr {
    SetAttr {
        mode: Some(m),
        ..SetAttr::default()
    }
}

/// Gives `ino` to `OWNER:GROUP`, then sets mode `m` (chown clears set-id bits).
fn give(v: &TVfs, ino: InodeId, m: u32) -> InodeId {
    let r = root();
    let chown = SetAttr {
        uid: Some(OWNER),
        gid: Some(GROUP),
        ..SetAttr::default()
    };
    v.setattr(&r, ino, chown).unwrap();
    v.setattr(&r, ino, mode(m)).unwrap();
    ino
}

fn owned_file(v: &TVfs, name: &[u8], m: u32) -> InodeId {
    give(v, v.create(&root(), ROOT, name, 0o644).unwrap().ino, m)
}

fn owned_dir(v: &TVfs, name: &[u8], m: u32) -> InodeId {
    give(v, v.mkdir(&root(), ROOT, name, 0o755).unwrap().ino, m)
}

/// Whether `p` can read and write `f`, checked against what ACCESS and an open say.
fn can(v: &TVfs, p: &Principal, f: InodeId) -> (bool, bool) {
    let read = v.read(p, f, 0, 4).is_ok();
    let write = v.write(p, f, 0, b"data", Durability::LocalDurable).is_ok();
    let mask = v.access(p, f, AccessMask::ALL).unwrap();
    assert_eq!(mask.contains(AccessMask::READ), read);
    assert_eq!(mask.contains(AccessMask::MODIFY), write);
    for (access, expected) in [(ShareAccess::READ, read), (ShareAccess::WRITE, write)] {
        let owner = LockOwner::new(ProtocolKind::Smb, b"m".to_vec());
        let open = v.open_handle(p, f, owner, access, ShareMode::ALL);
        assert_eq!(open.is_ok(), expected);
        if let Ok(h) = open {
            v.close_handle(h).unwrap();
        }
    }
    (read, write)
}

/// `SEC-acl-matrix`: principal kind × ACE order × operation, through the real operations.
#[test]
fn sec_acl_matrix() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"f", 0o600);

    let by_uid = who(3000, 3000);
    let by_group = Principal::new(3001, 1, &[4000]).unwrap();
    let by_sid = who(3002, 1).with_sids(vec![sid(b"S-alice")]).unwrap();
    // Another SID: a caller without any is denied by every DENY for a SID (R-2.4c-14).
    let nobody = who(3003, 1).with_sids(vec![sid(b"S-bob")]).unwrap();
    let kinds: [(&Principal, AceWho); 3] = [
        (&by_uid, AceWho::Uid(3000)),
        (&by_group, AceWho::Gid(4000)),
        (&by_sid, AceWho::Sid(sid(b"S-alice"))),
    ];
    let rw = AceMask::READ_DATA.union(AceMask::WRITE_DATA);
    let set = |aces| {
        v.setacl(&root(), f, &acl(aces)).unwrap();
    };
    for (p, w) in &kinds {
        set(vec![allow(w.clone(), rw)]);
        assert_eq!(can(&v, p, f), (true, true), "{w:?}");
        assert_eq!(can(&v, &nobody, f), (false, false));
        // First match wins, in stored order.
        set(vec![
            deny(w.clone(), AceMask::WRITE_DATA),
            allow(w.clone(), rw),
        ]);
        assert_eq!(can(&v, p, f), (true, false), "{w:?}");
        set(vec![
            allow(w.clone(), rw),
            deny(w.clone(), AceMask::WRITE_DATA),
        ]);
        assert_eq!(can(&v, p, f), (true, true), "{w:?}");
        set(vec![deny(w.clone(), rw), allow(AceWho::Everyone, rw)]);
        assert_eq!(can(&v, p, f), (false, false), "{w:?}");
        assert_eq!(can(&v, &nobody, f), (true, true));
        let unmapped = !matches!(w, AceWho::Sid(_));
        assert_eq!(can(&v, &who(3003, 1), f), (unmapped, unmapped), "{w:?}");
        // What is not decided is denied; append alone does not write.
        set(vec![allow(w.clone(), AceMask::APPEND_DATA)]);
        assert_eq!(can(&v, p, f), (false, false), "{w:?}");
    }
    // An empty DACL denies everyone but uid 0; a NULL DACL allows everyone.
    let owner = who(OWNER, GROUP);
    v.setacl(&root(), f, &Acl::empty()).unwrap();
    assert_eq!(can(&v, &owner, f), (false, false));
    assert_eq!(can(&v, &root(), f), (true, true));
    v.setacl(&owner, f, &Acl::null_dacl()).unwrap();
    assert_eq!(can(&v, &nobody, f), (true, true));
    v.close().unwrap();
}

/// `SEC-admin-not-root` (`TM-PE-01`): administrative groups and SIDs give no bypass.
#[test]
fn sec_admin_not_root() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"secret", 0o600);
    // BUILTIN\Administrators is S-1-5-32-544.
    let admins = sid(&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0]);
    let p = Principal::new(5000, 0, &[0, 10, 512, 544])
        .unwrap()
        .with_sids(vec![admins.clone(), sid(b"S-domain-admins")])
        .unwrap();
    let refused = || {
        assert_eq!(can(&v, &p, f), (false, false));
        assert_eq!(kind(v.setattr(&p, f, mode(0o777))), ErrorKind::NotPermitted);
        assert_eq!(
            kind(v.setacl(&p, f, &Acl::null_dacl())),
            ErrorKind::NotPermitted
        );
        assert_eq!(kind(v.deleteacl(&p, f)), ErrorKind::NotPermitted);
        assert_eq!(v.access(&p, f, AccessMask::ALL).unwrap(), AccessMask::NONE);
    };
    refused();
    let owner_only = acl(vec![allow(AceWho::Owner, AceMask::ALL)]);
    v.setacl(&root(), f, &owner_only).unwrap();
    refused();
    assert_eq!(kind(v.getacl(&p, f)), ErrorKind::PermissionDenied);
    // Only an ACE that names the SID grants access, and only what it lists.
    let named = acl(vec![allow(AceWho::Sid(admins), AceMask::READ_DATA)]);
    v.setacl(&root(), f, &named).unwrap();
    assert_eq!(can(&v, &p, f), (true, false));
    v.close().unwrap();
}

/// `PC-40`: with an ACL the mode never decides; chmod rewrites the ACL and the summary follows.
#[test]
fn pc40_mode_ignored_when_acl_present_and_chmod_sync() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"f", 0o777);
    let owner = who(OWNER, GROUP);
    let other = who(3000, 3000);
    let named = who(3100, 3100);

    assert_eq!(kind(v.deleteacl(&owner, f)), ErrorKind::NotFound);
    let base = acl(vec![
        deny(AceWho::Uid(3100), AceMask::WRITE_DATA),
        allow(AceWho::Uid(3100), AceMask::READ_DATA),
        allow(AceWho::Owner, AceMask::READ_DATA.union(AceMask::WRITE_DATA)),
    ]);
    let before = v.getattr(f).unwrap();
    let after = v.setacl(&owner, f, &base).unwrap();
    assert!(after.change > before.change);
    assert_eq!(after.mode & 0o777, base.to_mode());
    assert_eq!(can(&v, &other, f), (false, false));
    assert_eq!(can(&v, &named, f), (true, false));
    assert_eq!(v.getacl(&owner, f).unwrap(), (base, AclFidelity::Exact));

    // chmod: the summary equals the requested bits, named ACEs stay in force.
    for m in [0o000, 0o640, 0o604, 0o751, 0o777] {
        let a = v.setattr(&owner, f, mode(m)).unwrap();
        assert_eq!(a.mode & 0o777, m);
        let (now, fidelity) = v.getacl(&owner, f).unwrap();
        assert_eq!((now.to_mode(), fidelity), (m, AclFidelity::Exact));
        assert_eq!(can(&v, &named, f), (true, false), "{m:o}");
        assert_eq!(can(&v, &other, f), (m & 4 != 0, m & 2 != 0), "{m:o}");
    }
    // Size and mode in one call.
    let both = SetAttr {
        size: Some(77),
        ..mode(0o600)
    };
    let a = v.setattr(&owner, f, both).unwrap();
    assert_eq!((a.size, a.mode & 0o777), (77, 0o600));
    // A change without a mode leaves the ACL alone.
    let kept = v.getacl(&owner, f).unwrap();
    let chgrp = SetAttr {
        gid: Some(GROUP + 1),
        ..SetAttr::default()
    };
    v.setattr(&root(), f, chgrp).unwrap();
    assert_eq!(v.getacl(&owner, f).unwrap(), kept);
    v.checkpoint().unwrap();
    assert_eq!(v.read(&owner, f, 0, 100).unwrap().len(), 77);
    assert_eq!(count_prefix(&s.engine.inner, PREFIX_ACL), 1);

    // Without the ACL the mode is authoritative again.
    v.setattr(&owner, f, mode(0o604)).unwrap();
    let a = v.deleteacl(&owner, f).unwrap();
    assert_eq!(a.mode & 0o777, 0o604);
    assert_eq!(can(&v, &named, f), (true, false));
    v.setattr(&owner, f, mode(0o600)).unwrap();
    assert_eq!(can(&v, &named, f), (false, false));
    assert_eq!(v.getacl(&other, f).unwrap().1, AclFidelity::Approximated);
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&s.engine.inner, PREFIX_ACL), 0);
    v.close().unwrap();
}

/// R-2.4c-6: a `WRITE_ACL` delegate may change the ACL, and cannot turn that into set-id rights.
#[test]
fn acl_change_rights_and_set_id_clearing() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"suid", 0o6755);
    let owner = who(OWNER, GROUP);
    let delegate = who(3000, 3000);
    let rights = AceMask::READ_ACL.union(AceMask::WRITE_ACL);
    let grant = acl(vec![allow(AceWho::Uid(3000), rights)]);
    assert_eq!(
        kind(v.setacl(&delegate, f, &grant)),
        ErrorKind::NotPermitted
    );
    // The owner is in the group: both bits stay.
    let a = v.setacl(&owner, f, &grant).unwrap();
    assert_eq!(a.mode & 0o7000, 0o6000);
    // An owner outside the group loses set-group-id.
    let a = v.setacl(&who(OWNER, 1), f, &grant).unwrap();
    assert_eq!(a.mode & 0o7000, 0o4000);
    // WRITE_ACL does not allow chmod.
    assert_eq!(
        kind(v.setattr(&delegate, f, mode(0o4777))),
        ErrorKind::NotPermitted
    );
    assert_eq!(v.check_acl_access(&delegate, f, rights).unwrap(), rights);
    let a = v.setacl(&delegate, f, &Acl::null_dacl()).unwrap();
    assert_eq!(a.mode & 0o7000, 0);
    // Removing an ACL clears them too.
    v.setattr(&root(), f, mode(0o6755)).unwrap();
    v.setacl(&root(), f, &grant).unwrap();
    assert_eq!(v.getattr(f).unwrap().mode & 0o7000, 0o6000);
    assert_eq!(v.deleteacl(&delegate, f).unwrap().mode & 0o7000, 0);
    v.setacl(&root(), f, &Acl::null_dacl()).unwrap();
    // The NULL DACL allows WRITE_ACL to everyone; without an ACL only the owner may set one.
    v.deleteacl(&delegate, f).unwrap();
    assert_eq!(
        kind(v.setacl(&delegate, f, &grant)),
        ErrorKind::NotPermitted
    );
    assert_eq!(v.check_acl_access(&owner, f, rights).unwrap(), rights);
    assert!(
        !v.check_acl_access(&delegate, f, rights)
            .unwrap()
            .contains(AceMask::WRITE_ACL)
    );
    v.close().unwrap();
}

/// R-2.4c-7, R-2.4c-12: who may add, remove, replace and list entries under an ACL.
#[test]
fn acl_directory_rights() {
    const DENIED: ErrorKind = ErrorKind::PermissionDenied;
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let r = root();
    let p = who(3000, 3000);
    let yes = |m| allow(AceWho::Uid(3000), m);
    let no = |m| deny(AceWho::Uid(3000), m);
    let d = owned_dir(&v, b"d", 0o777);
    let pop = |n: &[u8]| v.create(&r, d, n, 0o666).unwrap().ino;
    let set = |ino, aces| {
        v.setacl(&r, ino, &acl(aces)).unwrap();
    };
    let x = AceMask::EXECUTE;
    let x_add = x.union(AceMask::ADD_FILE);

    // The mode 0777 of the directory no longer counts.
    set(d, vec![yes(x)]);
    assert_eq!(kind(v.create(&p, d, b"n", 0o644)), DENIED);
    assert_eq!(kind(v.readdir(&p, d, 0, 0, 10)), DENIED);
    // The case-insensitive scan of the `posix` profile needs search as well.
    pop(b"Name");
    v.lookup_smb_compat(&p, d, b"NAME").unwrap();
    set(d, vec![yes(AceMask::LIST_DIRECTORY)]);
    assert_eq!(kind(v.lookup_smb_compat(&p, d, b"NAME")), DENIED);
    // Adding a file and adding a directory are separate rights.
    set(d, vec![yes(x_add)]);
    v.create(&p, d, b"n", 0o644).unwrap();
    v.symlink(&p, d, b"s", b"t").unwrap();
    v.mknod(&p, d, b"fifo", SpecialFileKind::Fifo, 0o644, None)
        .unwrap();
    assert_eq!(kind(v.mkdir(&p, d, b"sub", 0o755)), DENIED);
    set(d, vec![yes(x.union(AceMask::ADD_SUBDIRECTORY))]);
    v.mkdir(&p, d, b"sub", 0o755).unwrap();
    assert_eq!(kind(v.create(&p, d, b"n2", 0o644)), DENIED);
    let outside = v.create(&r, ROOT, b"outside", 0o666).unwrap().ino;
    assert_eq!(kind(v.link(&p, outside, d, b"l")), DENIED);

    // Removal: ADD_FILE without a DELETE_CHILD decision suffices (RFC 7530 §6.2.1.3.2).
    pop(b"a");
    set(d, vec![yes(x_add)]);
    v.unlink(&p, d, b"a").unwrap();
    // DELETE_CHILD denied, or DELETE denied on the target: refused.
    let b = pop(b"b");
    set(d, vec![no(AceMask::DELETE_CHILD), yes(x_add)]);
    assert_eq!(kind(v.unlink(&p, d, b"b")), DENIED);
    set(d, vec![yes(x_add)]);
    set(b, vec![no(AceMask::DELETE)]);
    assert_eq!(kind(v.unlink(&p, d, b"b")), DENIED);
    assert_eq!(kind(v.rename(&p, d, b"b", d, b"b2")), DENIED);
    // DELETE_CHILD on the directory, or DELETE on the target, is enough alone.
    set(d, vec![yes(x.union(AceMask::DELETE_CHILD))]);
    v.unlink(&p, d, b"b").unwrap();
    let c = pop(b"c");
    set(d, vec![yes(x)]);
    assert_eq!(kind(v.unlink(&p, d, b"c")), DENIED);
    set(c, vec![yes(AceMask::DELETE)]);
    v.unlink(&p, d, b"c").unwrap();
    // Replacing by rename needs the delete right on the replaced entry too.
    let e = pop(b"e");
    pop(b"g");
    set(e, vec![no(AceMask::DELETE)]);
    set(d, vec![yes(x_add)]);
    assert_eq!(kind(v.rename(&p, d, b"g", d, b"e")), DENIED);
    // The sticky bit holds on top of an ACL grant.
    set(d, vec![yes(AceMask::ALL)]);
    v.setattr(&r, d, mode(0o1777)).unwrap();
    assert_eq!(kind(v.unlink(&p, d, b"g")), ErrorKind::NotPermitted);
    v.close().unwrap();
}

/// R-2.4c-8 (NFSv3 owner override) and R-2.4c-11 (named attributes).
#[test]
fn acl_owner_override_and_xattrs() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"f", 0o600);
    let owner = who(OWNER, GROUP);
    v.setacl(&owner, f, &Acl::empty()).unwrap();
    assert_eq!(kind(v.read(&owner, f, 0, 1)), ErrorKind::PermissionDenied);
    v.read_with(&owner, f, 0, 1, AccessFlags::OWNER_OVERRIDE)
        .unwrap();

    let p = who(3000, 3000);
    // R-2.4c-16: execute is enough for an NFSv3 READ, an explicit DENY of READ_DATA included, but
    // `access` does not report the right.
    let run_only = acl(vec![
        deny(AceWho::Uid(3000), AceMask::READ_DATA),
        allow(AceWho::Everyone, AceMask::EXECUTE),
    ]);
    v.setacl(&root(), f, &run_only).unwrap();
    assert_eq!(kind(v.read(&p, f, 0, 1)), ErrorKind::PermissionDenied);
    v.read_with(&p, f, 0, 1, AccessFlags::OWNER_OVERRIDE)
        .unwrap();
    let mask = v.access(&p, f, AccessMask::ALL).unwrap();
    assert_eq!(mask, AccessMask::EXECUTE);

    let yes = |m| allow(AceWho::Uid(3000), m);
    let put = || {
        let ns = XattrNamespace::User;
        v.setxattr(&p, f, ns, b"k", b"v", SetXattrFlags::Default)
    };
    let get = || v.getxattr(&p, f, XattrNamespace::User, b"k");
    let set = |aces| {
        v.setacl(&root(), f, &acl(aces)).unwrap();
    };
    let rw = AceMask::READ_DATA.union(AceMask::WRITE_DATA);
    let named = AceMask::READ_NAMED_ATTRS.union(AceMask::WRITE_NAMED_ATTRS);
    set(vec![yes(AceMask::READ_DATA)]);
    assert_eq!(kind(put()), ErrorKind::PermissionDenied);
    set(vec![yes(AceMask::WRITE_NAMED_ATTRS)]);
    put().unwrap();
    assert_eq!(kind(get()), ErrorKind::PermissionDenied);
    set(vec![yes(rw)]);
    put().unwrap();
    get().unwrap();
    set(vec![deny(AceWho::Uid(3000), named), yes(rw)]);
    assert_eq!(kind(put()), ErrorKind::PermissionDenied);
    assert_eq!(kind(get()), ErrorKind::PermissionDenied);
    v.close().unwrap();
}

/// `PC-41`: what is stored comes back unchanged, what cannot be stored is refused as a whole.
#[test]
fn pc41_fidelity_classes_and_windows_roundtrip() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"f", 0o640);
    let owner = who(OWNER, GROUP);

    let (view, fidelity) = v.getacl(&owner, f).unwrap();
    assert_eq!(
        (view.to_mode(), fidelity),
        (0o640, AclFidelity::Approximated)
    );

    // LOCAL SYSTEM, S-1-5-18.
    let native = allow(
        AceWho::Sid(sid(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])),
        AceMask::READ_DATA.union(AceMask::READ_ACL),
    );
    let win = WindowsAce::from_nfs4(&native).unwrap();
    assert_eq!(win.to_nfs4().unwrap(), native);
    let a = acl(vec![native]);
    v.setacl(&owner, f, &a).unwrap();
    assert_eq!(
        v.getacl(&owner, f).unwrap(),
        (a.clone(), AclFidelity::Exact)
    );

    // Inheritance flags on a file cannot be honoured: refused, nothing changes.
    let bad = acl(vec![inheritable(allow(AceWho::Everyone, AceMask::ALL))]);
    let before = v.getattr(f).unwrap();
    assert!(matches!(
        kind(v.setacl(&owner, f, &bad)),
        ErrorKind::InvalidArgument | ErrorKind::Unsupported
    ));
    assert_eq!(v.getattr(f).unwrap(), before);
    assert_eq!(v.getacl(&owner, f).unwrap().0, a);
    v.close().unwrap();
}

/// `PC-43`: every way of creating an inode inherits, with the mode of the call on top.
#[test]
fn pc43_inheritance_on_create_mkdir_symlink_mknod() {
    for crypto in [None, Some(make_crypto(43))] {
        let s = Stack::new();
        let opts = VfsOptions {
            crypto,
            ..manual_options()
        };
        let v = s.open(opts.clone()).unwrap();
        let r = root();
        let d = owned_dir(&v, b"d", 0o777);
        let rx = AceMask::READ_DATA.union(AceMask::EXECUTE);
        let template = acl(vec![
            inheritable(deny(AceWho::Uid(3100), AceMask::WRITE_DATA)),
            inheritable(allow(AceWho::Uid(3100), rx)),
            allow(AceWho::Everyone, AceMask::ALL),
        ]);
        v.setacl(&r, d, &template).unwrap();
        let p = who(3000, 3000);
        let fifo = SpecialFileKind::Fifo;
        let made = [
            v.create(&p, d, b"file", 0o640).unwrap(),
            v.mkdir(&p, d, b"dir", 0o750).unwrap(),
            v.symlink(&p, d, b"link", b"target").unwrap(),
            v.mknod(&p, d, b"fifo", fifo, 0o600, None).unwrap(),
            v.create_exclusive(&p, d, b"excl", 0o600, [7; 8]).unwrap().0,
        ];
        let check = |v: &TVfs| {
            for a in &made {
                let t = a.file_type;
                let (got, fidelity) = v.getacl(&p, a.ino).unwrap();
                assert_eq!(fidelity, AclFidelity::Exact, "{t:?}");
                assert_eq!(got.to_mode(), a.mode & 0o777, "{t:?}");
                let has = |f: &dyn Fn(&Ace) -> bool| got.aces().iter().any(f);
                assert!(has(
                    &|e| e.who == AceWho::Uid(3100) && e.ace_type == AceType::Deny
                ));
                // Only a directory passes it on.
                assert_eq!(
                    has(&|e| e.flags.contains(AceFlags::FILE_INHERIT)),
                    t == FileType::Directory
                );
            }
        };
        check(&v);
        assert_eq!(made[0].mode & 0o777, 0o640);
        assert_eq!(made[1].mode & 0o777, 0o750);
        // The mode 0640 gives uid 3100 nothing; the inherited ACE lets it read.
        assert_eq!(can(&v, &who(3100, 3100), made[0].ino), (true, false));
        // Second level, and a directory that passes nothing on.
        let deep = v.create(&p, made[1].ino, b"deep", 0o600).unwrap();
        assert_eq!(v.getacl(&p, deep.ino).unwrap().1, AclFidelity::Exact);
        let plain = owned_dir(&v, b"plain", 0o777);
        let open = acl(vec![allow(AceWho::Everyone, AceMask::ALL)]);
        v.setacl(&r, plain, &open).unwrap();
        let q = v.create(&p, plain, b"q", 0o604).unwrap();
        assert_eq!(q.mode & 0o777, 0o604);
        assert_eq!(v.getacl(&p, q.ino).unwrap().1, AclFidelity::Approximated);
        v.close().unwrap();
        let v = s.open(opts).unwrap();
        check(&v);
        v.close().unwrap();
    }
}

/// `T-O3`: bounds of a stored ACL, and nothing of it in clear text on an encrypted dataset.
#[test]
fn t_o3_acl_bounds_and_zero_plaintext() {
    // The plain dataset shows that the scan finds what it looks for.
    assert!(acl_bytes_are_readable(None));
    assert!(!acl_bytes_are_readable(Some(make_crypto(77))));
}

/// Stores ACLs at their bounds and one with a marker SID; whether the marker is in the raw engine or
/// journal bytes.
fn acl_bytes_are_readable(crypto: Option<Arc<DatasetCrypto>>) -> bool {
    const MARK: &[u8] = b"SID-MARKER-0123456789-PLAINTEXT";
    let s = Stack::new();
    let opts = VfsOptions {
        crypto,
        ..manual_options()
    };
    let v = s.open(opts.clone()).unwrap();
    let f = owned_file(&v, b"f", 0o600);
    let d = owned_dir(&v, b"d", 0o700);
    let r = root();
    let many = |n: u32| -> Vec<Ace> {
        (0..n)
            .map(|i| allow(AceWho::Uid(i), AceMask::READ_DATA))
            .collect()
    };
    v.setacl(&r, f, &acl(many(128))).unwrap();
    assert!(Acl::new(many(129)).is_err());
    // An ACL whose child could not be stored is refused at the directory (R-2.4c-2).
    let inherit = |n| acl(many(n).into_iter().map(inheritable).collect());
    v.setacl(&r, d, &inherit(61)).unwrap();
    v.create(&r, d, b"child", 0o777).unwrap();
    v.mkdir(&r, d, b"subdir", 0o777).unwrap();
    assert!(v.setacl(&r, d, &inherit(62)).is_err());

    let marked = acl(vec![inheritable(allow(
        AceWho::Sid(sid(MARK)),
        AceMask::READ_DATA,
    ))]);
    v.setacl(&r, d, &marked).unwrap();
    let c = v.create(&r, d, b"marked", 0o600).unwrap().ino;
    v.setattr(&r, c, mode(0o640)).unwrap();
    v.checkpoint().unwrap();
    v.close().unwrap();
    let mut raw = Vec::new();
    let all = s
        .engine
        .inner
        .read()
        .unwrap()
        .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
        .unwrap();
    for (k, val) in all {
        raw.extend_from_slice(&k);
        raw.extend_from_slice(&val);
    }
    for name in s.dir.list().unwrap() {
        let file = s.dir.open(&name).unwrap();
        raw.extend_from_slice(&nerofs_journal::dir::JournalFile::read_all(&file).unwrap());
    }
    let v = s.open(opts).unwrap();
    assert_eq!(v.getacl(&r, d).unwrap().0, marked);
    v.close().unwrap();
    raw.windows(MARK.len()).any(|w| w == MARK)
}

/// What the crash test observes in directory `d`: the stored ACL and the mode of each entry.
type Seen = Vec<Option<(Option<Acl>, u32)>>;

fn seen(v: &TVfs) -> Seen {
    let r = root();
    let d = v.lookup(&r, ROOT, b"d").unwrap().ino;
    [b"f".as_slice(), b"new", b"g", b"empty"]
        .iter()
        .map(|n| {
            let a = v.lookup(&r, d, n).ok()?;
            let (acl, fidelity) = v.getacl(&r, a.ino).unwrap();
            // The summary never disagrees with the ACL (PC-40).
            assert_eq!(acl.to_mode(), a.mode & 0o777);
            Some(((fidelity == AclFidelity::Exact).then_some(acl), a.mode))
        })
        .collect()
}

/// `d` with an inheritable ACL and in it `f`, `g` and `empty`, which inherited it; all applied.
fn crash_fixture(s: &Stack) -> (TVfs, InodeId, InodeId) {
    let v = s.open(manual_options()).unwrap();
    let r = root();
    let d = v.mkdir(&r, ROOT, b"d", 0o755).unwrap().ino;
    let template = acl(vec![inheritable(allow(
        AceWho::Uid(3100),
        AceMask::READ_DATA,
    ))]);
    v.setacl(&r, d, &template).unwrap();
    let f = v.create(&r, d, b"f", 0o600).unwrap().ino;
    v.create(&r, d, b"g", 0o640).unwrap();
    v.mkdir(&r, d, b"empty", 0o700).unwrap();
    v.checkpoint().unwrap();
    (v, d, f)
}

type Step = fn(&TVfs, InodeId, InodeId) -> nerofs_core::Result<()>;

const STEPS: [(&str, Step); 9] = [
    ("setacl", |v, _, f| {
        let a = Acl::new(vec![allow(AceWho::Everyone, AceMask::READ_DATA)])?;
        v.setacl(&root(), f, &a).map(drop)
    }),
    ("chmod", |v, _, f| {
        v.setattr(&root(), f, mode(0o751)).map(drop)
    }),
    ("truncate and chmod", |v, _, f| {
        let set = SetAttr {
            size: Some(9),
            ..mode(0o711)
        };
        v.setattr(&root(), f, set).map(drop)
    }),
    ("deleteacl", |v, _, f| v.deleteacl(&root(), f).map(drop)),
    ("create", |v, d, _| {
        v.create(&root(), d, b"new", 0o640).map(drop)
    }),
    ("mkdir", |v, d, _| {
        v.mkdir(&root(), d, b"new", 0o750).map(drop)
    }),
    ("unlink", |v, d, _| v.unlink(&root(), d, b"f").map(drop)),
    ("replacing rename", |v, d, _| {
        v.rename(&root(), d, b"g", d, b"f").map(drop)
    }),
    ("rmdir", |v, d, _| v.rmdir(&root(), d, b"empty").map(drop)),
];

/// Every I/O call of every ACL operation and of the checkpoint after it is a crash point: the ACL
/// and the mode are both old or both new, an acknowledged change is there, and no ACL row outlives
/// its inode.
#[test]
fn acl_crash_points_and_delete_cleanup() {
    let mut points = 0u32;
    for (name, step) in STEPS {
        // The same step without a crash gives the two allowed states.
        let whole = Stack::new();
        let (v, d, f) = crash_fixture(&whole);
        let old = seen(&v);
        step(&v, d, f).unwrap();
        let new = seen(&v);
        assert_ne!(old, new, "{name}");
        v.close().unwrap();
        for power in [false, true] {
            for n in 1u64.. {
                let at = format!("{name}, power {power}, call {n}");
                let mut s = Stack::new();
                let mut rng = SeededRng::new(n * 2 + u64::from(power));
                let (v, d, f) = crash_fixture(&s);
                s.cd.arm(n, None);
                let acked = step(&v, d, f).is_ok();
                let _ = v.checkpoint();
                let fired = s.cd.fired();
                drop(v);
                s.crash(power, &mut rng);

                let v = s.open(manual_options()).unwrap();
                let got = seen(&v);
                assert!(got == new || (!acked && got == old), "{at}: {got:?}");
                v.checkpoint().unwrap();
                let rows = 1 + got.iter().flatten().filter(|x| x.0.is_some()).count();
                assert_eq!(count_prefix(&s.engine.inner, PREFIX_ACL), rows, "{at}");
                v.close().unwrap();
                if !fired {
                    break;
                }
                points += 1;
            }
        }
    }
    println!("acl crash points: {points}");
    assert!(points >= 28);
}

struct ObjStack {
    engine: Arc<MemEngine>,
    dir: SimDir,
    packs: SimObject,
    clock: Arc<ManualClock>,
}

impl ObjStack {
    fn open(&self, opts: VfsOptions) -> Vfs<MemEngine, SimDir, ObjectData<SimObject>> {
        let tier = LocalTier::open(self.packs.clone(), DATASET, 64 << 20, 64 << 10).unwrap();
        let data = Arc::new(ObjectData::new(
            tier,
            DATASET,
            opts.crypto.clone(),
            ChunkPolicy::TestSmallFastCdc,
            1 << 30,
        ));
        Vfs::open(
            Arc::clone(&self.engine),
            self.dir.clone(),
            data,
            DATASET,
            dyn_clock(&self.clock),
            opts,
        )
        .unwrap()
    }
}

/// Encrypted `ObjectData`: replay of ACL records after a power loss, and cleanup by a replacing
/// rename, `rmdir` and the reclaim of an open-unlinked file.
#[test]
fn acl_replay_and_cleanup_on_object_data() {
    let s = ObjStack {
        engine: Arc::new(MemEngine::new()),
        dir: SimDir::new(),
        packs: SimObject::new(),
        clock: Arc::new(ManualClock::new(START_NANOS)),
    };
    let r = root();
    let mut rng = SeededRng::new(2024);
    let opts = VfsOptions {
        crypto: Some(make_crypto(99)),
        ..manual_options()
    };
    let v = s.open(opts.clone());
    let a = v.create(&r, ROOT, b"a", 0o600).unwrap().ino;
    let b = v.create(&r, ROOT, b"b", 0o600).unwrap().ino;
    let d = v.mkdir(&r, ROOT, b"d", 0o755).unwrap().ino;
    let grant = acl(vec![allow(AceWho::Uid(7), AceMask::READ_DATA)]);
    for ino in [a, b, d] {
        v.setacl(&r, ino, &grant).unwrap();
    }
    v.write(&r, a, 0, &[5; 9000], Durability::LocalDurable)
        .unwrap();
    let both = SetAttr {
        size: Some(100),
        ..mode(0o640)
    };
    v.setattr(&r, a, both).unwrap();
    let want = v.getacl(&r, a).unwrap();
    drop(v);
    s.dir.crash(DirCrash::PowerLoss, &mut rng).unwrap();
    s.packs.crash(SimObjectCrashMode::PowerLoss).unwrap();

    let v = s.open(opts);
    assert_eq!(v.getacl(&r, a).unwrap(), want);
    assert_eq!(v.read(&who(7, 7), a, 0, 1000).unwrap(), vec![5; 100]);
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&s.engine, PREFIX_ACL), 3);
    v.rename(&r, ROOT, b"a", ROOT, b"b").unwrap();
    v.rmdir(&r, ROOT, b"d").unwrap();
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&s.engine, PREFIX_ACL), 1);

    let owner = LockOwner::new(ProtocolKind::Smb, b"c".to_vec());
    let h = v
        .open_handle(&r, a, owner, ShareAccess::READ, ShareMode::ALL)
        .unwrap();
    v.unlink(&r, ROOT, b"b").unwrap();
    assert_eq!(kind(v.setacl(&r, a, &grant)), ErrorKind::Stale);
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&s.engine, PREFIX_ACL), 1);
    v.close_handle(h).unwrap();
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&s.engine, PREFIX_ACL), 0);
    v.close().unwrap();
}

/// R-2.4c-3, R-2.4c-11, R-2.4c-12: the operations of WP-2.4a and WP-2.4b ask the ACL too. The mode
/// says the opposite of the ACL in every step.
#[test]
fn acl_covers_the_extended_operations() {
    const DENIED: ErrorKind = ErrorKind::PermissionDenied;
    let s = Stack::new();
    let opts = VfsOptions {
        profile: SemanticProfile::Mixed,
        ..manual_options()
    };
    let v = s.open(opts).unwrap();
    let r = root();
    let p = who(3000, 3000);
    let user = XattrNamespace::User;
    let me = |m| acl(vec![allow(AceWho::Uid(3000), m)]);
    let f = owned_file(&v, b"f", 0o777);
    v.write(&r, f, 0, &[1; 8192], Durability::LocalDurable)
        .unwrap();
    v.setxattr(&r, f, user, b"k", b"v", SetXattrFlags::Default)
        .unwrap();
    let truncate = SetAttr {
        size: Some(4096),
        ..SetAttr::default()
    };
    let touch = SetAttr {
        mtime: Some(SetTime::Now),
        ..SetAttr::default()
    };

    v.setacl(&r, f, &me(AceMask::READ_ATTRIBUTES)).unwrap();
    assert_eq!(kind(v.punch_hole(&p, f, 0, 4096)), DENIED);
    assert_eq!(kind(v.allocate(&p, f, 0, 4096)), DENIED);
    assert_eq!(kind(v.allocated_ranges(&p, f)), DENIED);
    assert_eq!(kind(v.listxattr(&p, f, user)), DENIED);
    assert_eq!(kind(v.removexattr(&p, f, user, b"k")), DENIED);
    assert_eq!(kind(v.setattr(&p, f, truncate)), DENIED);
    assert_eq!(kind(v.setattr(&p, f, touch)), DENIED);
    let rw = AceMask::READ_DATA.union(AceMask::WRITE_DATA);
    v.setacl(&r, f, &me(rw)).unwrap();
    assert_eq!(v.getattr(f).unwrap().mode & 0o777, 0);
    v.punch_hole(&p, f, 0, 4096).unwrap();
    v.allocate(&p, f, 0, 4096).unwrap();
    v.allocated_ranges(&p, f).unwrap();
    assert_eq!(v.listxattr(&p, f, user).unwrap().len(), 1);
    v.removexattr(&p, f, user, b"k").unwrap();
    v.setattr(&p, f, truncate).unwrap();
    v.setattr(&p, f, touch).unwrap();

    // The case-insensitive lookup needs search on the directory.
    let d = owned_dir(&v, b"d", 0o777);
    v.create(&r, d, b"Name", 0o666).unwrap();
    v.setacl(&r, d, &me(AceMask::LIST_DIRECTORY)).unwrap();
    assert_eq!(kind(v.lookup_smb_compat(&p, d, b"NAME")), DENIED);
    assert_eq!(kind(v.lookup(&p, d, b"NAME")), DENIED);
    v.setacl(&r, d, &me(AceMask::EXECUTE)).unwrap();
    v.lookup_smb_compat(&p, d, b"NAME").unwrap();
    v.lookup(&p, d, b"NAME").unwrap();

    // Moving a directory to another parent needs write on the moved directory (`..` changes).
    let from = owned_dir(&v, b"from", 0o777);
    let to = owned_dir(&v, b"to", 0o777);
    let sub = v.mkdir(&r, from, b"sub", 0o777).unwrap().ino;
    v.setacl(&r, sub, &me(AceMask::EXECUTE)).unwrap();
    assert_eq!(kind(v.rename(&p, from, b"sub", to, b"sub")), DENIED);
    let both = AceMask::ADD_FILE.union(AceMask::ADD_SUBDIRECTORY);
    v.setacl(&r, sub, &me(both)).unwrap();
    v.rename(&p, from, b"sub", to, b"sub").unwrap();
    v.close().unwrap();
}

fn format_record(engine: &MemEngine) -> FormatRecord {
    let raw = engine.read().unwrap().get(&format_key()).unwrap().unwrap();
    FormatRecord::decode(&raw).unwrap()
}

/// `TM-PE-07`: a dataset with an ACL is refused by a binary that would enforce the mode instead; the
/// mark survives a profile switch and the removal of the ACL.
#[test]
fn first_acl_marks_the_format() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"f", 0o600);
    v.checkpoint().unwrap();
    let without_acls = FormatSupport {
        known_incompat: SCHEMA_FORMAT.known_incompat & !INCOMPAT_ACL,
        ..SCHEMA_FORMAT
    };
    let old_binary = || {
        format_record(&s.engine.inner)
            .stamp
            .check(without_acls)
            .map(drop)
    };
    old_binary().unwrap();
    v.setacl(&root(), f, &Acl::empty()).unwrap();
    v.checkpoint().unwrap();
    assert_eq!(kind(old_binary()), ErrorKind::UnsupportedFormat);
    v.switch_profile(SemanticProfile::Mixed).unwrap();
    v.deleteacl(&root(), f).unwrap();
    v.checkpoint().unwrap();
    assert_eq!(kind(old_binary()), ErrorKind::UnsupportedFormat);
    v.close().unwrap();
    let opts = VfsOptions {
        profile: SemanticProfile::Mixed,
        ..manual_options()
    };
    s.open(opts).unwrap().close().unwrap();

    // The same when the first ACL reaches the engine by replay.
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"f", 0o600);
    v.setacl(&root(), f, &Acl::empty()).unwrap();
    let marked = || format_record(&s.engine.inner).stamp.incompat & INCOMPAT_ACL != 0;
    assert_eq!(count_prefix(&s.engine.inner, PREFIX_ACL), 0);
    assert!(!marked());
    drop(v);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(count_prefix(&s.engine.inner, PREFIX_ACL), 1);
    assert!(marked());
    v.close().unwrap();
}

/// A cross-case replacing rename removes the ACL of the replaced file.
#[test]
fn casefold_rename_removes_the_replaced_acl() {
    let s = Stack::new();
    let opts = VfsOptions {
        profile: SemanticProfile::Mixed,
        ..manual_options()
    };
    let v = s.open(opts).unwrap();
    let r = root();
    let a = v.create(&r, ROOT, b"a", 0o600).unwrap().ino;
    let b = v.create(&r, ROOT, b"Target", 0o600).unwrap().ino;
    let grant = acl(vec![allow(AceWho::Uid(7), AceMask::READ_DATA)]);
    v.setacl(&r, a, &grant).unwrap();
    v.setacl(&r, b, &Acl::empty()).unwrap();
    v.rename(&r, ROOT, b"a", ROOT, b"TARGET").unwrap();
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&s.engine.inner, PREFIX_ACL), 1);
    assert_eq!(v.lookup(&r, ROOT, b"target").unwrap().ino, a);
    assert_eq!(v.getacl(&r, a).unwrap().0, grant);
    v.close().unwrap();
}

/// A read-only open enforces ACLs that are in the journal but not in the engine.
#[test]
fn read_only_open_enforces_unapplied_acls() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"f", 0o666);
    let d = owned_dir(&v, b"d", 0o777);
    v.checkpoint().unwrap();
    v.setacl(&root(), f, &Acl::empty()).unwrap();
    let pass_on = acl(vec![inheritable(allow(AceWho::Uid(9), AceMask::READ_DATA))]);
    v.setacl(&root(), d, &pass_on).unwrap();
    let c = v.create(&root(), d, b"c", 0o604).unwrap().ino;
    drop(v);
    let mut rec = format_record(&s.engine.inner);
    rec.stamp.ro_compat |= 1 << 7;
    let mut w = s.engine.inner.write().unwrap();
    w.put(&format_key(), &rec.encode()).unwrap();
    w.commit(Commit::Checkpoint).unwrap();

    let v = s.open(manual_options()).unwrap();
    assert_eq!(kind(v.setacl(&root(), f, &pass_on)), ErrorKind::ReadOnly);
    let p = who(3000, 3000);
    assert_eq!(kind(v.read(&p, f, 0, 1)), ErrorKind::PermissionDenied);
    assert_eq!(v.getacl(&root(), f).unwrap().0, Acl::empty());
    assert_eq!(v.getacl(&root(), c).unwrap().1, AclFidelity::Exact);
}

/// R-2.4c-15: every access of a handle needs its right, a handle without access blocks nobody, and
/// only a handle with DELETE can mark a file for deletion.
#[test]
fn handles_need_the_rights_they_ask_for() {
    const DENIED: ErrorKind = ErrorKind::PermissionDenied;
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = owned_file(&v, b"f", 0o666);
    let owner = who(OWNER, GROUP);
    let stranger = who(3000, 3000);
    let open = |p: &Principal, access, share| {
        let key = LockOwner::new(ProtocolKind::Smb, b"h".to_vec());
        v.open_handle(p, f, key, access, share)
    };
    let close = |h| {
        v.close_handle(h).unwrap();
    };

    let all = ShareMode::ALL;
    assert_eq!(kind(open(&stranger, ShareAccess::DELETE, all)), DENIED);
    close(open(&owner, ShareAccess::DELETE, all).unwrap());
    let h = open(&stranger, ShareAccess::NONE, ShareMode::NONE).unwrap();
    v.read(&owner, f, 0, 1).unwrap();
    close(open(&owner, ShareAccess::ALL, all).unwrap());
    assert_eq!(kind(v.set_delete_pending(h, true)), DENIED);
    close(h);

    let grant = acl(vec![
        deny(AceWho::Owner, AceMask::DELETE),
        allow(AceWho::Uid(3000), AceMask::DELETE),
    ]);
    v.setacl(&root(), f, &grant).unwrap();
    assert_eq!(kind(open(&owner, ShareAccess::DELETE, all)), DENIED);
    let h = open(&stranger, ShareAccess::DELETE, all).unwrap();
    assert_eq!(v.set_delete_pending(h, true).unwrap(), f);
    close(h);
    v.close().unwrap();
}

/// R-2.4c-17: an ACL row that cannot be read denies everyone who needs it, but the owner can
/// replace it and uid 0 can replace it or clear the object away.
#[test]
fn unreadable_acl_fails_closed_and_can_be_repaired() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let r = root();
    let d = owned_dir(&v, b"d", 0o777);
    let f = give(&v, v.create(&r, d, b"f", 0o644).unwrap().ino, 0o666);
    let g = give(&v, v.create(&r, d, b"g", 0o644).unwrap().ino, 0o666);
    let full = acl(vec![allow(AceWho::Everyone, AceMask::ALL)]);
    for ino in [d, f, g] {
        v.setacl(&r, ino, &full).unwrap();
    }
    v.checkpoint().unwrap();
    // A row cut short on `d` and `f`, a later version on `g`.
    let good = full.encode().unwrap();
    let cut = &good[..good.len() - 1];
    let mut newer = good.clone();
    newer[0] = 0xEE;
    let mut w = s.engine.inner.write().unwrap();
    w.put(&acl_key(d), cut).unwrap();
    w.put(&acl_key(f), cut).unwrap();
    w.put(&acl_key(g), &newer).unwrap();
    w.commit(Commit::Checkpoint).unwrap();

    let p = who(3000, 3000);
    let owner = who(OWNER, GROUP);
    for ino in [f, g] {
        assert!(v.read(&p, ino, 0, 1).is_err());
        assert!(v.read(&r, ino, 0, 1).is_err());
        assert!(v.setacl(&p, ino, &full).is_err());
    }
    assert!(v.unlink(&p, d, b"f").is_err());
    v.setacl(&owner, f, &full).unwrap();
    v.read(&p, f, 0, 1).unwrap();
    v.rename(&r, d, b"g", d, b"h").unwrap();
    v.unlink(&r, d, b"h").unwrap();
    v.deleteacl(&r, d).unwrap();
    v.unlink(&p, d, b"f").unwrap();
    v.rmdir(&r, ROOT, b"d").unwrap();
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&s.engine.inner, PREFIX_ACL), 0);
    v.close().unwrap();
}

/// The applier refuses records that would separate an inode from its ACL.
#[test]
fn acl_record_preconditions() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let with = owned_file(&v, b"with", 0o600);
    let without = owned_file(&v, b"without", 0o600);
    v.setacl(&root(), with, &Acl::from_mode(0o600, false))
        .unwrap();
    v.checkpoint().unwrap();
    let snap = s.engine.inner.read().unwrap();
    let image = |id, m| {
        let mut i = get_inode(&snap, id, None).unwrap().unwrap();
        i.mode = Mode::new(m).unwrap();
        i
    };
    let refused = |rec: &Record| {
        let e = check_preconditions(&snap, rec, Lsn::new(1_000), None);
        assert_eq!(kind(e), ErrorKind::Corrupt, "{rec:?}");
    };
    let setattr = |id, m| Setattr {
        id,
        inode: image(id, m),
        size_changed: false,
    };
    refused(&Record::Setattr(setattr(with, 0o644)));
    for ok in [setattr(with, 0o4600), setattr(without, 0o644)] {
        check_preconditions(&snap, &Record::Setattr(ok), Lsn::new(1_000), None).unwrap();
    }
    refused(&Record::SetattrAcl(SetattrAcl {
        attrs: setattr(without, 0o644),
        acl: Acl::from_mode(0o644, false),
    }));
    refused(&Record::DeleteAcl(DeleteAcl {
        id: without,
        inode: image(without, 0o600),
    }));
    let gone = InodeId::new(9_999).unwrap();
    refused(&Record::SetAcl(SetAcl {
        id: gone,
        inode: image(without, 0o600),
        acl: Acl::from_mode(0o600, false),
    }));
    drop(snap);

    // A create over a leftover ACL row.
    let mut w = s.engine.inner.write().unwrap();
    let row = Acl::from_mode(0o600, false).encode().unwrap();
    w.put(&acl_key(gone), &row).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
    let snap = s.engine.inner.read().unwrap();
    let child_inode = get_inode(&snap, with, None).unwrap().unwrap();
    let rec = Record::CreateWithAcl(CreateWithAcl {
        kind: CreateAclKind::Create,
        entry: NewEntry {
            parent: ROOT,
            name: b"new".to_vec(),
            child: gone,
            child_inode,
            parent_inode: get_inode(&snap, ROOT, None).unwrap().unwrap(),
            cookie: 1_000,
        },
        acl: Acl::from_mode(0o600, false),
    });
    let e = check_preconditions(&snap, &rec, Lsn::new(1_000), None);
    assert_eq!(kind(e), ErrorKind::Corrupt);
    v.close().unwrap();
}
