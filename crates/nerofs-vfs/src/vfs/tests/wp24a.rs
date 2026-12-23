// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.4a tests: special files (`mknod`, `PC-64`), extended attributes (`PC-50`, `T-O4`,
//! domain encryption, `XattrBridge::Ea`, automatic cleanup), sparse files (`punch_hole`,
//! `allocate`, `allocated_ranges`, `PC-63`, `PC-65`), open-unlinked & delete-pending (`PC-7`,
//! `GcHolds`, crash orphan reclaim), `EXDEV` across erase domains (`ADR-0014` D1), and
//! crash/property sweeps across both `SimData` and `ObjectData`.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId, Lsn};
use nerofs_core::rand::SeededRng;
use nerofs_core::time::ManualClock;
use nerofs_journal::dir::JournalDir;
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::{
    DomainRecord, FileType, MAX_XATTR_TOTAL_PER_INODE, MAX_XATTR_VALUE_LEN, Mode, PREFIX_ORPHAN,
    PREFIX_XATTR, XattrNamespace, domain_key, inode_key, orphan_key, parse_orphan_key,
};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::gc::GcPolicy;
use nerofs_storage::object::tier::{LocalTier, SimObject, SimObjectCrashMode};

use super::crash::Stack;
use super::{DATASET, START_NANOS, dyn_clock, kind, manual_options, root, who};
use crate::crypto::DatasetCrypto;
use crate::data_object::ObjectData;
use crate::record::{self, NewEntry, OrphanUnlink, PunchHole, Record, RemoveXattr, SetXattr};
use crate::state::{LockOwner, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::{
    PreallocPolicy, SetAttr, SetXattrFlags, SpecialFileKind, Vfs, VfsOptions, XattrBridge,
};

const ROOT: InodeId = InodeId::ROOT;
type ObjVfs = Vfs<MemEngine, SimDir, ObjectData<SimObject>>;

pub(super) fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DATASET,
            DomainId::from_bytes([0x4A; 16]),
            &dk,
            &domk,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn count_prefix(engine: &MemEngine, prefix: u8) -> usize {
    let r = engine.read().unwrap();
    let rows = r
        .range(
            Bound::Included(&[prefix][..]),
            Bound::Excluded(&[prefix + 1][..]),
            usize::MAX,
        )
        .unwrap();
    rows.len()
}

fn all_raw_engine_and_journal_bytes(engine: &MemEngine, dir: &SimDir) -> Vec<u8> {
    let mut out = Vec::new();
    let r = engine.read().unwrap();
    let rows = r
        .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
        .unwrap();
    for (k, v) in rows {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    for name in dir.list().unwrap() {
        let f = dir.open(&name).unwrap();
        out.extend_from_slice(&nerofs_journal::dir::JournalFile::read_all(&f).unwrap());
    }
    out
}

struct ObjStack {
    engine: Arc<MemEngine>,
    dir: SimDir,
    pack_backend: SimObject,
    clock: Arc<ManualClock>,
    policy: ChunkPolicy,
}

impl ObjStack {
    fn new(policy: ChunkPolicy) -> Self {
        Self {
            engine: Arc::new(MemEngine::new()),
            dir: SimDir::new(),
            pack_backend: SimObject::new(),
            clock: Arc::new(ManualClock::new(START_NANOS)),
            policy,
        }
    }

    fn open(&self, opts: VfsOptions) -> ObjVfs {
        let tier = LocalTier::open(self.pack_backend.clone(), DATASET, 64 << 20, 64 << 10).unwrap();
        let data = Arc::new(ObjectData::new(
            tier,
            DATASET,
            opts.crypto.clone(),
            self.policy,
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

fn sim_opts(crypto: Option<Arc<DatasetCrypto>>) -> VfsOptions {
    VfsOptions {
        crypto,
        ..manual_options()
    }
}

#[test]
fn mknod_special_files_policy_rdev_and_reopen() {
    let user = who(1000, 1000);
    let r = root();

    // Verify on SimData.
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let root_before = v.getattr(ROOT).unwrap();
    let d = v.mkdir(&r, ROOT, b"dev", 0o777).unwrap();
    let d_change_0 = d.change;
    let fifo = v
        .mknod(&user, d.ino, b"pipe", SpecialFileKind::Fifo, 0o644, None)
        .unwrap();
    assert_eq!(fifo.file_type, FileType::Fifo);
    assert_eq!(fifo.rdev, None);
    let sock = v
        .mknod(&user, d.ino, b"sock", SpecialFileKind::Socket, 0o755, None)
        .unwrap();
    assert_eq!(sock.file_type, FileType::Socket);
    assert_eq!(sock.rdev, None);
    assert_eq!(v.getattr(d.ino).unwrap().change, d_change_0 + 2);
    assert!(v.getattr(ROOT).unwrap().change > root_before.change);

    // rdev rejected on Fifo / Socket.
    assert_eq!(
        kind(v.mknod(
            &r,
            d.ino,
            b"bad_fifo",
            SpecialFileKind::Fifo,
            0o644,
            Some(7)
        )),
        ErrorKind::InvalidArgument
    );
    // Device nodes disabled by default.
    assert_eq!(
        kind(v.mknod(
            &r,
            d.ino,
            b"null",
            SpecialFileKind::CharDevice,
            0o666,
            Some(0x0103)
        )),
        ErrorKind::NotPermitted
    );
    assert_eq!(
        kind(v.mknod(
            &r,
            d.ino,
            b"sda",
            SpecialFileKind::BlockDevice,
            0o660,
            Some(0x0800)
        )),
        ErrorKind::NotPermitted
    );
    // Data ops refused on special files.
    assert_eq!(
        kind(v.read(&r, fifo.ino, 0, 16)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(v.write(&r, sock.ino, 0, b"x", Durability::LocalDurable)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(v.setattr(
            &r,
            fifo.ino,
            SetAttr {
                size: Some(4),
                ..SetAttr::default()
            }
        )),
        ErrorKind::InvalidArgument
    );
    v.close().unwrap();

    // Reopen with allow_device_nodes = true.
    let opts = VfsOptions {
        allow_device_nodes: true,
        ..manual_options()
    };
    let v = s.open(opts.clone()).unwrap();
    // Still refused for non-root!
    assert_eq!(
        kind(v.mknod(
            &user,
            d.ino,
            b"null",
            SpecialFileKind::CharDevice,
            0o666,
            Some(0x0103)
        )),
        ErrorKind::NotPermitted
    );
    let chr = v
        .mknod(
            &r,
            d.ino,
            b"null",
            SpecialFileKind::CharDevice,
            0o666,
            Some(0x0103),
        )
        .unwrap();
    let blk = v
        .mknod(
            &r,
            d.ino,
            b"sda",
            SpecialFileKind::BlockDevice,
            0o660,
            Some(0x0800),
        )
        .unwrap();
    assert_eq!(chr.file_type, FileType::CharDevice);
    assert_eq!(chr.rdev, Some(0x0103));
    assert_eq!(blk.file_type, FileType::BlockDevice);
    assert_eq!(blk.rdev, Some(0x0800));
    v.close().unwrap();

    // Verify rdev survives checkpoint + reopen.
    let v = s.open(opts).unwrap();
    assert_eq!(v.getattr(chr.ino).unwrap().rdev, Some(0x0103));
    assert_eq!(v.getattr(blk.ino).unwrap().rdev, Some(0x0800));
    assert_eq!(kind(v.read(&r, chr.ino, 0, 8)), ErrorKind::InvalidArgument);
    assert_eq!(
        kind(v.write(&r, blk.ino, 0, b"z", Durability::LocalDurable)),
        ErrorKind::InvalidArgument
    );
    v.unlink(&r, d.ino, b"null").unwrap();
    v.unlink(&r, d.ino, b"sda").unwrap();
    v.unlink(&r, d.ino, b"pipe").unwrap();
    v.unlink(&r, d.ino, b"sock").unwrap();
    v.rmdir(&r, ROOT, b"dev").unwrap();
    v.close().unwrap();

    // Also verify on ObjectData (encrypted).
    let os = ObjStack::new(ChunkPolicy::TestSmallFastCdc);
    let crypto = make_crypto(24);
    let o_opts = VfsOptions {
        allow_device_nodes: true,
        crypto: Some(crypto),
        ..manual_options()
    };
    let v = os.open(o_opts.clone());
    let chr = v
        .mknod(
            &r,
            ROOT,
            b"tty0",
            SpecialFileKind::CharDevice,
            0o620,
            Some(0x0400),
        )
        .unwrap();
    v.close().unwrap();
    let v = os.open(o_opts);
    let got = v.getattr(chr.ino).unwrap();
    assert_eq!(got.file_type, FileType::CharDevice);
    assert_eq!(got.rdev, Some(0x0400));
    v.close().unwrap();
}

#[test]
fn xattrs_namespaces_casefold_bridge_limits_encryption_and_cleanup() {
    let r = root();
    let crypto = make_crypto(42);
    let s = Stack::new();
    let opts = VfsOptions {
        crypto: Some(Arc::clone(&crypto)),
        xattr_bridge: XattrBridge::Ea,
        ..manual_options()
    };
    let v = s.open(opts.clone()).unwrap();
    let f = v.create(&r, ROOT, b"doc.txt", 0o644).unwrap();
    let change_0 = f.change;

    // All 5 namespaces are isolated.
    let all_ns = [
        XattrNamespace::User,
        XattrNamespace::Ea,
        XattrNamespace::S3Meta,
        XattrNamespace::S3Tag,
        XattrNamespace::Dav,
    ];
    for (i, ns) in all_ns.iter().enumerate() {
        let val = format!("SECRET_XATTR_VAL_{i}").into_bytes();
        v.setxattr(&r, f.ino, *ns, b"shared", &val, SetXattrFlags::Default)
            .unwrap();
    }
    assert_eq!(v.getattr(f.ino).unwrap().change, change_0 + 5);
    for (i, ns) in all_ns.iter().enumerate() {
        let got = v.getxattr(&r, f.ino, *ns, b"shared").unwrap();
        assert_eq!(got, format!("SECRET_XATTR_VAL_{i}").as_bytes());
    }

    // Ea namespace is ASCII case-insensitive (upper-cased).
    assert_eq!(
        v.getxattr(&r, f.ino, XattrNamespace::Ea, b"SHARED")
            .unwrap(),
        b"SECRET_XATTR_VAL_1"
    );
    v.setxattr(
        &r,
        f.ino,
        XattrNamespace::Ea,
        b"MixedCase",
        b"ea_val",
        SetXattrFlags::Create,
    )
    .unwrap();
    assert_eq!(
        v.getxattr(&r, f.ino, XattrNamespace::Ea, b"mixedcase")
            .unwrap(),
        b"ea_val"
    );
    assert_eq!(
        kind(v.setxattr(
            &r,
            f.ino,
            XattrNamespace::Ea,
            b"MIXEDCASE",
            b"dup",
            SetXattrFlags::Create
        )),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        kind(v.setxattr(
            &r,
            f.ino,
            XattrNamespace::User,
            b"nope",
            b"x",
            SetXattrFlags::Replace
        )),
        ErrorKind::NotFound
    );

    // XattrBridge::Ea maps user.nerofs.ea.<NAME> <-> Ea::<NAME>.
    assert_eq!(
        v.getxattr(&r, f.ino, XattrNamespace::User, b"nerofs.ea.mixedcase")
            .unwrap(),
        b"ea_val"
    );
    v.setxattr(
        &r,
        f.ino,
        XattrNamespace::User,
        b"nerofs.ea.bridge_key",
        b"bridge_val",
        SetXattrFlags::Default,
    )
    .unwrap();
    assert_eq!(
        v.getxattr(&r, f.ino, XattrNamespace::Ea, b"BRIDGE_KEY")
            .unwrap(),
        b"bridge_val"
    );
    let user_list = v.listxattr(&r, f.ino, XattrNamespace::User).unwrap();
    assert!(user_list.contains(&b"shared".to_vec()));
    assert!(user_list.contains(&b"nerofs.ea.BRIDGE_KEY".to_vec()));
    assert!(user_list.contains(&b"nerofs.ea.MIXEDCASE".to_vec()));

    // Names containing '/', '.', '..' round-trip cleanly in encrypted mode!
    let weird_names: [&[u8]; 3] = [b"a/b/c", b".", b".."];
    for wn in weird_names {
        v.setxattr(
            &r,
            f.ino,
            XattrNamespace::User,
            wn,
            b"WEIRD_CANARY_883",
            SetXattrFlags::Default,
        )
        .unwrap();
        assert_eq!(
            v.getxattr(&r, f.ino, XattrNamespace::User, wn).unwrap(),
            b"WEIRD_CANARY_883"
        );
        v.removexattr(&r, f.ino, XattrNamespace::User, wn).unwrap();
    }

    // Encrypted symlink xattr must NOT leak symlink target plaintext in engine or journal!
    let sym_canary = b"../TOP_SECRET_SYMLINK_XATTR_TARGET_991";
    let xattr_canary = b"SUPER_SECRET_XATTR_CANARY_447";
    let sym = v.symlink(&r, ROOT, b"lnk", sym_canary).unwrap();
    v.setxattr(
        &r,
        sym.ino,
        XattrNamespace::User,
        b"SECRET_NAME_772",
        xattr_canary,
        SetXattrFlags::Default,
    )
    .unwrap();
    v.checkpoint().unwrap();
    let raw = all_raw_engine_and_journal_bytes(&s.engine.inner, &s.dir);
    assert!(
        !contains_subslice(&raw, sym_canary),
        "symlink target leaked in raw storage"
    );
    assert!(
        !contains_subslice(&raw, xattr_canary),
        "xattr value leaked in raw storage"
    );
    assert!(
        !contains_subslice(&raw, b"SECRET_NAME_772"),
        "xattr name leaked in raw storage"
    );
    assert!(
        !contains_subslice(&raw, b"SECRET_XATTR_VAL_0"),
        "xattr value leaked in raw storage"
    );

    // T-O4 limits: > 64 KiB single value refused.
    assert_eq!(
        kind(v.setxattr(
            &r,
            f.ino,
            XattrNamespace::User,
            b"big",
            &vec![b'x'; MAX_XATTR_VALUE_LEN + 1],
            SetXattrFlags::Default,
        )),
        ErrorKind::FileTooLarge
    );

    // T-O4 per-inode total 256 KiB cap (replacing an existing xattr subtracts its old bytes).
    let cap_file = v.create(&r, ROOT, b"cap.bin", 0o600).unwrap();
    let mut name_overhead = 0usize;
    for i in 0..4u8 {
        let name = format!("k{i}");
        name_overhead += name.len();
        v.setxattr(
            &r,
            cap_file.ino,
            XattrNamespace::User,
            name.as_bytes(),
            &vec![i; MAX_XATTR_VALUE_LEN - 2],
            SetXattrFlags::Default,
        )
        .unwrap();
    }
    assert_eq!(name_overhead, 8);
    // Exact remaining space is 0 bytes (4 * (2 + 65534) = 262144 = 256 KiB).
    assert_eq!(MAX_XATTR_TOTAL_PER_INODE, 4 * (2 + MAX_XATTR_VALUE_LEN - 2));
    assert_eq!(
        kind(v.setxattr(
            &r,
            cap_file.ino,
            XattrNamespace::User,
            b"z",
            b"",
            SetXattrFlags::Default,
        )),
        ErrorKind::FileTooLarge
    );
    // Replacing k0 with the same size succeeds (subtracts old bytes).
    v.setxattr(
        &r,
        cap_file.ino,
        XattrNamespace::User,
        b"k0",
        &vec![9u8; MAX_XATTR_VALUE_LEN - 2],
        SetXattrFlags::Replace,
    )
    .unwrap();

    // Auto-cleanup of X rows on final unlink, rmdir, rename-replace, and orphan reclaim.
    let d_rm = v.mkdir(&r, ROOT, b"rm_dir", 0o755).unwrap();
    v.setxattr(
        &r,
        d_rm.ino,
        XattrNamespace::User,
        b"dir_x",
        b"1",
        SetXattrFlags::Default,
    )
    .unwrap();
    let r_victim = v.create(&r, ROOT, b"victim", 0o600).unwrap();
    let r_mover = v.create(&r, ROOT, b"mover", 0o600).unwrap();
    v.setxattr(
        &r,
        r_victim.ino,
        XattrNamespace::Dav,
        b"prop",
        b"v",
        SetXattrFlags::Default,
    )
    .unwrap();
    v.checkpoint().unwrap();
    assert!(count_prefix(&s.engine.inner, PREFIX_XATTR) > 0);

    v.unlink(&r, ROOT, b"doc.txt").unwrap();
    v.unlink(&r, ROOT, b"lnk").unwrap();
    v.unlink(&r, ROOT, b"cap.bin").unwrap();
    v.rmdir(&r, ROOT, b"rm_dir").unwrap();
    v.rename(&r, ROOT, b"mover", ROOT, b"victim").unwrap();
    v.unlink(&r, ROOT, b"victim").unwrap();
    let _ = r_mover;
    v.checkpoint().unwrap();
    assert_eq!(
        count_prefix(&s.engine.inner, PREFIX_XATTR),
        0,
        "all xattr rows must be deleted when owning inodes are removed"
    );
    v.close().unwrap();
}

#[test]
fn sparse_punch_hole_allocated_ranges_and_allocate_policy() {
    let r = root();

    // ObjectData (both unencrypted and encrypted) supports real holes & allocated_ranges.
    for enc in [false, true] {
        let os = ObjStack::new(ChunkPolicy::TestSmallFastCdc);
        let crypto = enc.then(|| make_crypto(if enc { 99 } else { 1 }));
        let opts = VfsOptions {
            crypto,
            prealloc_policy: PreallocPolicy::BestEffort,
            ..manual_options()
        };
        let v = os.open(opts.clone());
        let f = v.create(&r, ROOT, b"sparse.bin", 0o644).unwrap();
        let data: Vec<u8> = (0u32..32_768).map(|i| (i % 251) as u8).collect();
        v.write(&r, f.ino, 0, &data, Durability::LocalDurable)
            .unwrap();
        let before_change = v.getattr(f.ino).unwrap().change;

        // Punch middle hole, prefix hole, suffix hole, and beyond-EOF (no-op on size).
        let after_mid = v.punch_hole(&r, f.ino, 8_192, 8_192).unwrap();
        assert_eq!(after_mid.size, 32_768);
        assert_eq!(after_mid.change, before_change + 1);
        v.punch_hole(&r, f.ino, 0, 1_024).unwrap();
        v.punch_hole(&r, f.ino, 30_000, 10_000).unwrap();
        assert_eq!(v.getattr(f.ino).unwrap().size, 32_768);

        let mut expected = data.clone();
        expected[0..1_024].fill(0);
        expected[8_192..16_384].fill(0);
        expected[30_000..32_768].fill(0);

        // Verify before checkpoint (overlay Window::apply).
        assert_eq!(v.read(&r, f.ino, 0, 32_768).unwrap(), expected);

        // Verify allocated_ranges after checkpoint.
        let ranges = v.allocated_ranges(&r, f.ino).unwrap();
        assert_eq!(
            ranges,
            vec![(1_024, 7_168), (16_384, 13_616)],
            "unexpected ranges (enc={enc})"
        );
        assert_eq!(v.read(&r, f.ino, 0, 32_768).unwrap(), expected);

        // Extend with allocate (BestEffort).
        let ext = v.allocate(&r, f.ino, 32_768, 4_096).unwrap();
        assert_eq!(ext.size, 36_864);
        assert!(ext.change > after_mid.change);
        let tail = v.read(&r, f.ino, 32_768, 4_096).unwrap();
        assert_eq!(tail, vec![0u8; 4_096]);
        // Allocated ranges stay the same (new tail is sparse).
        assert_eq!(
            v.allocated_ranges(&r, f.ino).unwrap(),
            vec![(1_024, 7_168), (16_384, 13_616)]
        );
        v.close().unwrap();

        // Reopen with Strict prealloc policy: allocate refuses with Unsupported.
        let strict_opts = VfsOptions {
            prealloc_policy: PreallocPolicy::Strict,
            ..opts
        };
        let v = os.open(strict_opts);
        assert_eq!(
            v.allocated_ranges(&r, f.ino).unwrap(),
            vec![(1_024, 7_168), (16_384, 13_616)]
        );
        assert_eq!(v.read(&r, f.ino, 0, 32_768).unwrap(), expected);
        assert_eq!(
            kind(v.allocate(&r, f.ino, 0, 4_096)),
            ErrorKind::Unsupported
        );
        v.close().unwrap();
    }

    // SimData fallback: punch_hole zeros bytes cleanly and preserves logical size.
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = v.create(&r, ROOT, b"sim_sparse.bin", 0o644).unwrap();
    let buf = vec![0xABu8; 4096];
    v.write(&r, f.ino, 0, &buf, Durability::LocalDurable)
        .unwrap();
    v.punch_hole(&r, f.ino, 512, 1024).unwrap();
    let mut exp = buf;
    exp[512..1536].fill(0);
    assert_eq!(v.read(&r, f.ino, 0, 4096).unwrap(), exp);
    v.checkpoint().unwrap();
    assert_eq!(v.read(&r, f.ino, 0, 4096).unwrap(), exp);
    v.close().unwrap();
}

#[test]
fn open_unlinked_gc_hold_close_delete_pending_and_crash_reclaim() {
    let r = root();
    let os = ObjStack::new(ChunkPolicy::TestSmallFastCdc);
    let crypto = make_crypto(123);
    let opts = sim_opts(Some(Arc::clone(&crypto)));
    let v = os.open(opts.clone());

    let f = v.create(&r, ROOT, b"open_me.bin", 0o600).unwrap();
    let payload: Vec<u8> = (0u32..16_384).map(|i| (i % 199) as u8).collect();
    v.write(&r, f.ino, 0, &payload, Durability::LocalDurable)
        .unwrap();
    v.setxattr(
        &r,
        f.ino,
        XattrNamespace::User,
        b"tag",
        b"orphan_xattr",
        SetXattrFlags::Default,
    )
    .unwrap();
    v.checkpoint().unwrap();

    // Open two handles.
    let o1 = LockOwner::new(ProtocolKind::Smb, b"c1".to_vec());
    let o2 = LockOwner::new(ProtocolKind::Smb, b"c2".to_vec());
    let h1 = v
        .open_handle(
            &r,
            f.ino,
            o1,
            ShareAccess::READ.union(ShareAccess::DELETE),
            ShareMode::ALL,
        )
        .unwrap();
    let h2 = v
        .open_handle(
            &r,
            f.ino,
            o2,
            ShareAccess::READ.union(ShareAccess::DELETE),
            ShareMode::ALL,
        )
        .unwrap();

    // SMB delete-pending blocks new opens.
    assert_eq!(v.set_delete_pending(h1, true).unwrap(), f.ino);
    assert_eq!(
        kind(v.open_handle(
            &r,
            f.ino,
            LockOwner::new(ProtocolKind::Smb, b"c3".to_vec()),
            ShareAccess::READ,
            ShareMode::ALL
        )),
        ErrorKind::PermissionDenied
    );
    v.set_delete_pending(h1, false).unwrap();

    // Unlink final link while open -> OrphanUnlink (`Z ‖ ino`).
    v.unlink(&r, ROOT, b"open_me.bin").unwrap();
    assert_eq!(
        kind(v.lookup(&r, ROOT, b"open_me.bin")),
        ErrorKind::NotFound
    );
    assert_eq!(v.getattr(f.ino).unwrap().nlink, 0);
    // In Manual applier mode, flush to engine before inspecting raw `PREFIX_ORPHAN`.
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&os.engine, PREFIX_ORPHAN), 1);
    assert_eq!(v.read(&r, f.ino, 0, 16_384).unwrap(), payload);

    // GcHolds pinned chunks survive run_gc even with zero grace period.
    let holds = v.gc_holds().unwrap();
    assert!(!holds.snapshot_held_chunks().is_empty());
    os.clock.advance(Duration::from_secs(7200));
    let _gc = v
        .run_gc(&GcPolicy {
            grace_period: Duration::ZERO,
            compaction_dead_ratio_pct: 10,
            max_orphan_reclaim_per_pass: 100,
        })
        .unwrap();
    assert_eq!(v.read(&r, f.ino, 0, 16_384).unwrap(), payload);

    // Closing h1 leaves h2 open -> still alive.
    let out1 = v.close_handle(h1).unwrap();
    assert_eq!(out1.remaining_opens, 1);
    assert_eq!(count_prefix(&os.engine, PREFIX_ORPHAN), 1);

    // Mark delete_pending on h2, then close last handle -> ReclaimOrphan + GcHolds released.
    v.set_delete_pending(h2, true).unwrap();
    let out2 = v.close_handle(h2).unwrap();
    assert_eq!(out2.remaining_opens, 0);
    assert!(out2.delete_pending);
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&os.engine, PREFIX_ORPHAN), 0);
    assert_eq!(count_prefix(&os.engine, PREFIX_XATTR), 0);
    assert_eq!(kind(v.getattr(f.ino)), ErrorKind::Stale);
    assert!(holds.snapshot_held_chunks().is_empty());

    // Now test crash while open-unlinked (reclaim_orphans on reopen!).
    let f2 = v.create(&r, ROOT, b"crash_orphan.bin", 0o600).unwrap();
    v.write(&r, f2.ino, 0, &payload, Durability::LocalDurable)
        .unwrap();
    v.setxattr(
        &r,
        f2.ino,
        XattrNamespace::User,
        b"k",
        b"v",
        SetXattrFlags::Default,
    )
    .unwrap();
    let h = v
        .open_handle(
            &r,
            f2.ino,
            LockOwner::new(ProtocolKind::NfsV4, b"nfs".to_vec()),
            ShareAccess::READ,
            ShareMode::ALL,
        )
        .unwrap();
    let _ = h;
    v.unlink(&r, ROOT, b"crash_orphan.bin").unwrap();
    // Simulate hard crash (no close_handle, no checkpoint after unlink).
    drop(v);
    let mut rng = SeededRng::new(777);
    os.dir.crash(DirCrash::ProcessKill, &mut rng).unwrap();
    os.pack_backend
        .crash(SimObjectCrashMode::PowerLoss)
        .unwrap();

    let v = os.open(opts);
    assert_eq!(
        count_prefix(&os.engine, PREFIX_ORPHAN),
        0,
        "recovery must reclaim surviving orphan markers"
    );
    assert_eq!(
        count_prefix(&os.engine, PREFIX_XATTR),
        0,
        "recovery must delete orphan xattrs"
    );
    assert_eq!(kind(v.getattr(f2.ino)), ErrorKind::Stale);
    v.close().unwrap();
}

#[test]
fn xdev_across_domains_link_and_rename() {
    let r = root();
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let d1 = v.mkdir(&r, ROOT, b"d1", 0o755).unwrap();
    let d2 = v.mkdir(&r, ROOT, b"d2", 0o755).unwrap();
    let f = v.create(&r, d1.ino, b"file", 0o644).unwrap();
    v.checkpoint().unwrap();

    // Re-tag d2 into a distinct erase domain directly in engine metadata (ADR-0014 D1).
    let other_domain = DomainId::from_bytes([0x99; 16]);
    {
        let mut w = s.engine.inner.write().unwrap();
        w.put(
            &domain_key(other_domain),
            &DomainRecord::new_dataset_root(Lsn::new(1)).encode(),
        )
        .unwrap();
        let raw = w.get(&inode_key(d2.ino)).unwrap().unwrap();
        let mut ino = nerofs_metadata::schema::InodeRecord::decode(&raw).unwrap();
        ino.domain_id = other_domain;
        w.put(&inode_key(d2.ino), &ino.encode()).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    }

    assert_eq!(
        kind(v.link(&r, f.ino, d2.ino, b"hl")),
        ErrorKind::CrossDevice
    );
    assert_eq!(
        kind(v.rename(&r, d1.ino, b"file", d2.ino, b"moved")),
        ErrorKind::CrossDevice
    );
    // Same-domain rename still succeeds.
    v.rename(&r, d1.ino, b"file", d1.ino, b"file2").unwrap();
    v.close().unwrap();
}

#[test]
fn wp24a_record_round_trip_and_corrupt_xattr_error() {
    let crypto = make_crypto(314);
    let now = nerofs_core::time::Timestamp::from_unix_nanos(START_NANOS);
    let dom = crypto.default_domain();
    let base_dir = nerofs_metadata::schema::InodeRecord {
        file_type: FileType::Directory,
        mode: Mode::new(0o755).unwrap(),
        uid: 0,
        gid: 0,
        size: 1,
        nlink: 2,
        generation: nerofs_core::id::Generation::INITIAL,
        change: 2,
        parent: Some(ROOT),
        atime: now,
        mtime: now,
        ctime: now,
        btime: now,
        domain_id: dom,
        key_epoch: nerofs_core::id::KeyEpoch::INITIAL,
        target: None,
        target_encrypted: false,
        label: None,
        object_locator: false,
        create_verifier: None,
        rdev: None,
    };
    let mut base_file = base_dir.clone();
    base_file.file_type = FileType::Regular;
    base_file.parent = None;
    base_file.nlink = 1;
    base_file.size = 64;

    let mut base_dev = base_file.clone();
    base_dev.file_type = FileType::CharDevice;
    base_dev.size = 0;
    base_dev.rdev = Some(0x0501);

    let mut orphan_file = base_file.clone();
    orphan_file.nlink = 0;

    let id2 = InodeId::new(2).unwrap();
    let records = vec![
        Record::Mknod(NewEntry {
            parent: ROOT,
            name: b"dev0".to_vec(),
            child: id2,
            child_inode: base_dev,
            parent_inode: base_dir.clone(),
            cookie: 3,
        }),
        Record::SetXattr(SetXattr {
            id: id2,
            ns: XattrNamespace::User,
            name: b"a/b".to_vec(),
            value: b"secret".to_vec(),
            inode: base_file.clone(),
        }),
        Record::RemoveXattr(RemoveXattr {
            id: id2,
            ns: XattrNamespace::User,
            name: b"a/b".to_vec(),
            inode: base_file.clone(),
        }),
        Record::PunchHole(PunchHole {
            id: id2,
            offset: 8,
            len: 16,
            inode: base_file,
        }),
        Record::OrphanUnlink(OrphanUnlink {
            parent: ROOT,
            name: b"open.bin".to_vec(),
            victim: id2,
            cookie: 3,
            parent_inode: base_dir,
            victim_inode: orphan_file,
        }),
        Record::ReclaimOrphan { id: id2 },
    ];

    for rec in &records {
        for c in [None, Some(crypto.as_ref())] {
            let (k, bytes) = record::encode(rec, Lsn::new(5), c).unwrap();
            let dec = record::decode(k, &bytes, Lsn::new(5), c).unwrap();
            assert_eq!(&dec, rec);
            let _ = record::effects(&dec);
        }
    }

    // Corrupt orphan key returns Corrupt.
    assert_eq!(kind(parse_orphan_key(b"Z")), ErrorKind::Corrupt);
    assert_eq!(
        kind(parse_orphan_key(&orphan_key(id2)[..8])),
        ErrorKind::Corrupt
    );

    // Non-canonical Ea name rejected on encode with Corrupt.
    let mut bad = records[1].clone();
    if let Record::SetXattr(ref mut s) = bad {
        s.ns = XattrNamespace::Ea;
        s.name = b"lower".to_vec();
    }
    assert_eq!(
        kind(record::encode(&bad, Lsn::new(5), None)),
        ErrorKind::Corrupt
    );
}

#[test]
fn wp24a_crash_and_property_sweep() {
    let r = root();
    let mut rng = SeededRng::new(2_026_024);
    let crypto = make_crypto(555);
    let os = ObjStack::new(ChunkPolicy::TestSmallFastCdc);
    let opts = VfsOptions {
        crypto: Some(Arc::clone(&crypto)),
        allow_device_nodes: true,
        xattr_bridge: XattrBridge::Ea,
        ..manual_options()
    };
    let mut v = os.open(opts.clone());
    let rng_val = |r: &mut SeededRng| -> u64 {
        use nerofs_core::rand::Rng;
        let mut b = [0u8; 8];
        r.fill_bytes(&mut b).unwrap();
        u64::from_le_bytes(b)
    };

    let mut live_files: BTreeMap<Vec<u8>, (InodeId, Vec<u8>)> = BTreeMap::new();
    let mut live_xattrs: BTreeMap<InodeId, BTreeMap<Vec<u8>, Vec<u8>>> = BTreeMap::new();

    for step in 0..80u32 {
        let pick = rng_val(&mut rng) % 6;
        match pick {
            0 => {
                // Create regular file.
                let name = format!("f_{step}").into_bytes();
                let a = v.create(&r, ROOT, &name, 0o644).unwrap();
                live_files.insert(name, (a.ino, Vec::new()));
            }
            1 => {
                // Write or punch_hole on an existing file.
                if let Some((_n, (ino, buf))) = live_files.iter_mut().next() {
                    if rng_val(&mut rng) % 2 == 0 {
                        let off = (rng_val(&mut rng) % 4096) as usize;
                        let len = (1 + rng_val(&mut rng) % 2048) as usize;
                        let data = vec![(step & 0xFF) as u8; len];
                        v.write(&r, *ino, off as u64, &data, Durability::LocalDurable)
                            .unwrap();
                        if off + len > buf.len() {
                            buf.resize(off + len, 0);
                        }
                        buf[off..off + len].copy_from_slice(&data);
                    } else if !buf.is_empty() {
                        let off = (rng_val(&mut rng) % buf.len() as u64) as usize;
                        let len = (1 + rng_val(&mut rng) % 1024) as usize;
                        v.punch_hole(&r, *ino, off as u64, len as u64).unwrap();
                        let end = (off + len).min(buf.len());
                        buf[off..end].fill(0);
                    }
                }
            }
            2 => {
                // Set or remove xattr.
                if let Some((_n, (ino, _))) = live_files.iter().next() {
                    let key = format!("x_{}", step % 5).into_bytes();
                    if rng_val(&mut rng) % 3 == 0 {
                        let _ = v.removexattr(&r, *ino, XattrNamespace::User, &key);
                        if let Some(m) = live_xattrs.get_mut(ino) {
                            m.remove(&key);
                        }
                    } else {
                        let val = format!("v_{step}").into_bytes();
                        v.setxattr(
                            &r,
                            *ino,
                            XattrNamespace::User,
                            &key,
                            &val,
                            SetXattrFlags::Default,
                        )
                        .unwrap();
                        live_xattrs.entry(*ino).or_default().insert(key, val);
                    }
                }
            }
            3 => {
                // Create special file and remove it.
                let name = format!("s_{step}").into_bytes();
                let a = v
                    .mknod(
                        &r,
                        ROOT,
                        &name,
                        SpecialFileKind::CharDevice,
                        0o600,
                        Some(u64::from(step)),
                    )
                    .unwrap();
                assert_eq!(a.rdev, Some(u64::from(step)));
                v.unlink(&r, ROOT, &name).unwrap();
            }
            4 => {
                // Open-unlink-crash or open-unlink-close.
                if live_files.len() > 2
                    && let Some(name) = live_files.keys().last().cloned()
                {
                    let (ino, _) = live_files.remove(&name).unwrap();
                    live_xattrs.remove(&ino);
                    let h = v
                        .open_handle(
                            &r,
                            ino,
                            LockOwner::new(ProtocolKind::Smb, format!("o{step}").into_bytes()),
                            ShareAccess::READ,
                            ShareMode::ALL,
                        )
                        .unwrap();
                    v.unlink(&r, ROOT, &name).unwrap();
                    if step % 2 == 0 {
                        v.close_handle(h).unwrap();
                    }
                    // else: intentionally leave open across simulated crash!
                }
            }
            _ => {
                // Simulated crash & reopen!
                drop(v);
                os.dir.crash(DirCrash::ProcessKill, &mut rng).unwrap();
                os.pack_backend
                    .crash(SimObjectCrashMode::PowerLoss)
                    .unwrap();
                v = os.open(opts.clone());
                assert_eq!(count_prefix(&os.engine, PREFIX_ORPHAN), 0);
                for (ino, expected) in live_files.values() {
                    let got = if expected.is_empty() {
                        Vec::new()
                    } else {
                        v.read(&r, *ino, 0, expected.len() as u32).unwrap()
                    };
                    assert_eq!(
                        &got, expected,
                        "file bytes mismatch after crash at step {step}"
                    );
                }
                for (ino, xmap) in &live_xattrs {
                    for (xk, xv) in xmap {
                        assert_eq!(
                            &v.getxattr(&r, *ino, XattrNamespace::User, xk).unwrap(),
                            xv,
                            "xattr mismatch after crash at step {step}"
                        );
                    }
                }
            }
        }
    }

    // Final crash-reopen & verify zero orphan leaks.
    drop(v);
    os.dir.crash(DirCrash::ProcessKill, &mut rng).unwrap();
    os.pack_backend
        .crash(SimObjectCrashMode::PowerLoss)
        .unwrap();
    let v = os.open(opts);
    assert_eq!(count_prefix(&os.engine, PREFIX_ORPHAN), 0);
    for (ino, expected) in &live_files {
        let got = if expected.1.is_empty() {
            Vec::new()
        } else {
            v.read(&r, expected.0, 0, expected.1.len() as u32).unwrap()
        };
        assert_eq!(&got, &expected.1, "final bytes mismatch for {ino:?}");
    }
    v.close().unwrap();
}

/// `link` to an inode that only an open handle keeps is refused before anything is logged, and the
/// dataset stays writable.
#[test]
fn a_link_to_an_open_unlinked_file_is_refused() {
    let r = root();
    let os = ObjStack::new(ChunkPolicy::TestSmallFastCdc);
    let v = os.open(sim_opts(None));
    let f = v.create(&r, ROOT, b"a", 0o600).unwrap().ino;
    v.write(&r, f, 0, b"kept", Durability::LocalDurable)
        .unwrap();
    let owner = LockOwner::new(ProtocolKind::Smb, b"c1".to_vec());
    let h = v
        .open_handle(&r, f, owner, ShareAccess::READ, ShareMode::ALL)
        .unwrap();
    v.unlink(&r, ROOT, b"a").unwrap();
    assert_eq!(kind(v.link(&r, f, ROOT, b"b")), ErrorKind::Corrupt);
    v.close_handle(h).unwrap();
    assert_eq!(kind(v.lookup(&r, ROOT, b"b")), ErrorKind::NotFound);
    assert_eq!(kind(v.getattr(f)), ErrorKind::Stale);
    v.create(&r, ROOT, b"c", 0o600).unwrap();
}
