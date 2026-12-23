// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Tests for the unified state manager (`WP-2.3`, exit criterion E4):
//! - `T-P4`: exhaustive conflict matrix across lock classes, modes, overlap relations, owners,
//!   and lease-state × I/O-mode break transitions.
//! - `PC-30..PC-33`, `PC-35`, `PC-36`, `T-O2` (35 s deadline), `T-O8` (table bounds).
//! - Concurrent multi-thread stress test (`B-P2-09`).
//! - End-to-end `Vfs` integration proving `PC-32` share-mode enforcement.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "state manager unit tests"
)]

use std::sync::Arc;
use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::time::ManualClock;
use nerofs_journal::JournalOptions;
use nerofs_journal::sim::SimDir;
use nerofs_metadata::mem::MemEngine;

use super::*;
use crate::data::SimData;
use crate::vfs::{ApplierMode, Vfs, VfsOptions};

fn ino(n: u64) -> InodeId {
    InodeId::new(n).unwrap()
}

fn smb(id: &[u8]) -> LockOwner {
    LockOwner::new(ProtocolKind::Smb, id)
}

fn nfs(id: &[u8]) -> LockOwner {
    LockOwner::new(ProtocolKind::NfsV3, id)
}

fn dav(id: &[u8]) -> LockOwner {
    LockOwner::new(ProtocolKind::WebDav, id)
}

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000))
}

fn mgr(clock: &Arc<ManualClock>, enforcement: NfsLockEnforcement) -> StateManager {
    StateManager::new(
        Arc::clone(clock) as Arc<dyn Clock>,
        StateConfig {
            nfs_lock_enforcement: enforcement,
            ..StateConfig::default()
        },
    )
}

#[test]
fn tp4_exhaustive_lock_conflict_matrix() {
    let classes = [
        LockClass::SmbRange,
        LockClass::PosixRange,
        LockClass::WebDavWholeFile,
    ];
    let modes = [LockMode::Shared, LockMode::Exclusive];
    // Base range [10, 20); relations cover disjoint, adjacent, partial left/right, contains,
    // contained, and equal.
    let base = ByteRange::bounded(10, 10);
    let relations = [
        ("disjoint_left", ByteRange::bounded(0, 5), false),
        ("adjacent_left", ByteRange::bounded(0, 10), false),
        ("partial_left", ByteRange::bounded(5, 10), true),
        ("equal", ByteRange::bounded(10, 10), true),
        ("contained", ByteRange::bounded(12, 4), true),
        ("contains", ByteRange::bounded(5, 20), true),
        ("partial_right", ByteRange::bounded(15, 10), true),
        ("adjacent_right", ByteRange::bounded(20, 10), false),
        ("disjoint_right", ByteRange::bounded(25, 5), false),
    ];

    let mut checked = 0usize;
    for &c1 in &classes {
        for &c2 in &classes {
            for &m1 in &modes {
                for &m2 in &modes {
                    for &(rel_name, r2, overlaps) in &relations {
                        for &same_owner in &[false, true] {
                            let clk = clock();
                            let sm = mgr(&clk, NfsLockEnforcement::Advisory);
                            let owner1 = match c1 {
                                LockClass::SmbRange => smb(b"a"),
                                LockClass::PosixRange => nfs(b"a"),
                                LockClass::WebDavWholeFile => dav(b"a"),
                            };
                            let owner2 = if same_owner && c1 == c2 {
                                owner1.clone()
                            } else {
                                match c2 {
                                    LockClass::SmbRange => smb(b"b"),
                                    LockClass::PosixRange => nfs(b"b"),
                                    LockClass::WebDavWholeFile => dav(b"b"),
                                }
                            };
                            let oid1 = (c1 == LockClass::SmbRange).then(|| {
                                sm.open_file(
                                    ino(1),
                                    owner1.clone(),
                                    ShareAccess::ALL,
                                    ShareMode::ALL,
                                )
                                .unwrap()
                            });
                            let oid2 = if c2 == LockClass::SmbRange {
                                if same_owner && c1 == c2 {
                                    oid1
                                } else {
                                    Some(
                                        sm.open_file(
                                            ino(1),
                                            owner2.clone(),
                                            ShareAccess::ALL,
                                            ShareMode::ALL,
                                        )
                                        .unwrap(),
                                    )
                                }
                            } else {
                                None
                            };

                            let r1 = if c1 == LockClass::WebDavWholeFile {
                                ByteRange::WHOLE_FILE
                            } else {
                                base
                            };
                            let eff_r2 = if c2 == LockClass::WebDavWholeFile {
                                ByteRange::WHOLE_FILE
                            } else {
                                r2
                            };
                            sm.lock_range(ino(1), c1, owner1, oid1, r1, m1, None)
                                .unwrap();

                            let eff_overlaps = c1 == LockClass::WebDavWholeFile
                                || c2 == LockClass::WebDavWholeFile
                                || overlaps;
                            let expect_conflict = eff_overlaps
                                && !(m1 == LockMode::Shared && m2 == LockMode::Shared)
                                && !(same_owner && c1 == c2);

                            let got = sm.test_lock(ino(1), c2, &owner2, oid2, eff_r2, m2);
                            assert_eq!(
                                got.is_some(),
                                expect_conflict,
                                "c1={c1:?} c2={c2:?} m1={m1:?} m2={m2:?} rel={rel_name} same={same_owner}: got={got:?}"
                            );
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(checked, 3 * 3 * 2 * 2 * 9 * 2);
}

#[test]
fn tp4_exhaustive_lease_break_transitions() {
    let states = [
        LeaseState::READ,
        LeaseState::WRITE,
        LeaseState::HANDLE,
        LeaseState::RW,
        LeaseState::RH,
        LeaseState::RWH,
    ];
    let ops = [
        IoMode::Read,
        IoMode::Write,
        IoMode::Truncate,
        IoMode::Delete,
        IoMode::Rename,
    ];
    for &st in &states {
        for &op in &ops {
            let clk = clock();
            let sm = mgr(&clk, NfsLockEnforcement::Advisory);
            let id = sm.grant_lease(ino(2), smb(b"holder"), st).unwrap().unwrap();
            let res = sm.check_io(
                ino(2),
                ByteRange::bounded(0, 4),
                op,
                Some(&nfs(b"other")),
                None,
                ProtocolKind::NfsV3,
            );
            let should_break = match op {
                IoMode::Read => st.has_write(),
                IoMode::Write | IoMode::Truncate => st.has_read() || st.has_write(),
                IoMode::Delete | IoMode::Rename => st.has_handle(),
            };
            assert_eq!(
                res.is_err(),
                should_break,
                "state={st:?} op={op:?} res={res:?}"
            );
            if let Err(StateConflict::LeaseBreakPending(breaks)) = res {
                assert_eq!(breaks.len(), 1);
                assert_eq!(breaks[0].lease_id, id);
                let target = breaks[0].break_to;
                sm.ack_lease_break(id, target).unwrap();
                // After ack, the conflicting operation must now proceed.
                assert!(
                    sm.check_io(
                        ino(2),
                        ByteRange::bounded(0, 4),
                        op,
                        Some(&nfs(b"other")),
                        None,
                        ProtocolKind::NfsV3,
                    )
                    .is_ok()
                );
            }
        }
    }
}

#[test]
fn pc30_smb_exact_unlock_and_posix_coalesce_split() {
    let clk = clock();
    let sm = mgr(&clk, NfsLockEnforcement::Advisory);

    // SMB requires exact-range unlock.
    let o = sm
        .open_file(ino(1), smb(b"c1"), ShareAccess::ALL, ShareMode::ALL)
        .unwrap();
    sm.lock_range(
        ino(1),
        LockClass::SmbRange,
        smb(b"c1"),
        Some(o),
        ByteRange::bounded(10, 20),
        LockMode::Exclusive,
        None,
    )
    .unwrap();
    assert_eq!(
        sm.unlock_range(
            ino(1),
            LockClass::SmbRange,
            &smb(b"c1"),
            Some(o),
            ByteRange::bounded(10, 10)
        )
        .unwrap_err()
        .kind(),
        ErrorKind::NotFound
    );
    sm.unlock_range(
        ino(1),
        LockClass::SmbRange,
        &smb(b"c1"),
        Some(o),
        ByteRange::bounded(10, 20),
    )
    .unwrap();
    sm.close_open(o).unwrap();

    // POSIX coalesces adjacent ranges and splits on middle unlock.
    sm.lock_range(
        ino(1),
        LockClass::PosixRange,
        nfs(b"p1"),
        None,
        ByteRange::bounded(0, 10),
        LockMode::Exclusive,
        None,
    )
    .unwrap();
    sm.lock_range(
        ino(1),
        LockClass::PosixRange,
        nfs(b"p1"),
        None,
        ByteRange::bounded(10, 10),
        LockMode::Exclusive,
        None,
    )
    .unwrap();
    assert_eq!(sm.snapshot().locks, 1, "adjacent POSIX locks coalesce");
    sm.unlock_range(
        ino(1),
        LockClass::PosixRange,
        &nfs(b"p1"),
        None,
        ByteRange::bounded(5, 10),
    )
    .unwrap();
    assert_eq!(sm.snapshot().locks, 2, "middle unlock splits into two");
    assert!(
        sm.test_lock(
            ino(1),
            LockClass::SmbRange,
            &smb(b"c2"),
            None,
            ByteRange::bounded(6, 4),
            LockMode::Exclusive
        )
        .is_none()
    );
    assert!(
        sm.test_lock(
            ino(1),
            LockClass::SmbRange,
            &smb(b"c2"),
            None,
            ByteRange::bounded(2, 2),
            LockMode::Exclusive
        )
        .is_some()
    );
}

#[test]
fn pc31_enforcement_modes_across_protocols() {
    let clk = clock();
    // Advisory mode: NFS lock blocks SMB I/O, does not block other NFS I/O.
    let sm_adv = mgr(&clk, NfsLockEnforcement::Advisory);
    sm_adv
        .lock_range(
            ino(3),
            LockClass::PosixRange,
            nfs(b"n1"),
            None,
            ByteRange::bounded(0, 100),
            LockMode::Exclusive,
            None,
        )
        .unwrap();
    assert!(
        sm_adv
            .check_io(
                ino(3),
                ByteRange::bounded(10, 5),
                IoMode::Write,
                Some(&nfs(b"n2")),
                None,
                ProtocolKind::NfsV3
            )
            .is_ok()
    );
    assert!(
        sm_adv
            .check_io(
                ino(3),
                ByteRange::bounded(10, 5),
                IoMode::Write,
                Some(&smb(b"s1")),
                None,
                ProtocolKind::Smb
            )
            .is_err()
    );

    // Mandatory mode: NFS lock blocks other NFS I/O too.
    let sm_mand = mgr(&clk, NfsLockEnforcement::Mandatory);
    sm_mand
        .lock_range(
            ino(3),
            LockClass::PosixRange,
            nfs(b"n1"),
            None,
            ByteRange::bounded(0, 100),
            LockMode::Exclusive,
            None,
        )
        .unwrap();
    assert!(
        sm_mand
            .check_io(
                ino(3),
                ByteRange::bounded(10, 5),
                IoMode::Write,
                Some(&nfs(b"n2")),
                None,
                ProtocolKind::NfsV3
            )
            .is_err()
    );

    // SMB lock ALWAYS blocks NFSv3 I/O even in advisory mode.
    let o = sm_adv
        .open_file(ino(4), smb(b"s1"), ShareAccess::ALL, ShareMode::ALL)
        .unwrap();
    sm_adv
        .lock_range(
            ino(4),
            LockClass::SmbRange,
            smb(b"s1"),
            Some(o),
            ByteRange::bounded(0, 50),
            LockMode::Exclusive,
            None,
        )
        .unwrap();
    assert!(
        sm_adv
            .check_io(
                ino(4),
                ByteRange::bounded(5, 5),
                IoMode::Read,
                None,
                None,
                ProtocolKind::NfsV3
            )
            .is_err()
    );
}

#[test]
fn pc33_lease_break_deadline_and_pc36_webdav_expiry() {
    let clk = clock();
    let sm = mgr(&clk, NfsLockEnforcement::Advisory);

    // PC-33: unresponsive lease holder is revoked after 35 s (T-O2).
    let _lid = sm
        .grant_lease(ino(5), smb(b"slow"), LeaseState::RWH)
        .unwrap()
        .unwrap();
    assert!(matches!(
        sm.check_io(
            ino(5),
            ByteRange::bounded(0, 4),
            IoMode::Write,
            None,
            None,
            ProtocolKind::NfsV3
        ),
        Err(StateConflict::LeaseBreakPending(_))
    ));
    clk.advance(Duration::from_secs(34));
    assert_eq!(sm.expire_deadlines(), 0);
    clk.advance(Duration::from_secs(1));
    assert_eq!(sm.expire_deadlines(), 1);
    assert!(
        sm.check_io(
            ino(5),
            ByteRange::bounded(0, 4),
            IoMode::Write,
            None,
            None,
            ProtocolKind::NfsV3
        )
        .is_ok()
    );

    // PC-36: WebDAV whole-file lock expires automatically.
    sm.lock_range(
        ino(6),
        LockClass::WebDavWholeFile,
        dav(b"tok-1"),
        None,
        ByteRange::WHOLE_FILE,
        LockMode::Exclusive,
        Some(Duration::from_secs(60)),
    )
    .unwrap();
    assert!(
        sm.check_io(
            ino(6),
            ByteRange::bounded(100, 10),
            IoMode::Write,
            None,
            None,
            ProtocolKind::NfsV3
        )
        .is_err()
    );
    clk.advance(Duration::from_secs(60));
    assert!(
        sm.check_io(
            ino(6),
            ByteRange::bounded(100, 10),
            IoMode::Write,
            None,
            None,
            ProtocolKind::NfsV3
        )
        .is_ok()
    );
}

#[test]
fn pc35_posix_lock_breaks_smb_write_lease_first() {
    let clk = clock();
    let sm = mgr(&clk, NfsLockEnforcement::Advisory);
    let lid = sm
        .grant_lease(ino(7), smb(b"writer"), LeaseState::RW)
        .unwrap()
        .unwrap();

    // First attempt breaks the write lease and refuses transiently.
    assert_eq!(
        sm.lock_range(
            ino(7),
            LockClass::PosixRange,
            nfs(b"n1"),
            None,
            ByteRange::bounded(0, 16),
            LockMode::Exclusive,
            None
        )
        .unwrap_err()
        .kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(sm.snapshot().pending_breaks, 1);

    // Once holder flushes and acknowledges downgrade to NONE, the POSIX lock succeeds.
    sm.ack_lease_break(lid, LeaseState::NONE).unwrap();
    sm.lock_range(
        ino(7),
        LockClass::PosixRange,
        nfs(b"n1"),
        None,
        ByteRange::bounded(0, 16),
        LockMode::Exclusive,
        None,
    )
    .unwrap();
}

#[test]
fn to8_table_bounds_return_no_space() {
    let clk = clock();
    let sm = StateManager::new(
        clk,
        StateConfig {
            max_locks: 2,
            max_leases: 1,
            max_opens: 2,
            ..StateConfig::default()
        },
    );
    let o1 = sm
        .open_file(ino(1), smb(b"a"), ShareAccess::READ, ShareMode::ALL)
        .unwrap();
    let _o2 = sm
        .open_file(ino(2), smb(b"b"), ShareAccess::READ, ShareMode::ALL)
        .unwrap();
    assert_eq!(
        sm.open_file(ino(3), smb(b"c"), ShareAccess::READ, ShareMode::ALL)
            .unwrap_err()
            .kind(),
        ErrorKind::NoSpace
    );
    sm.lock_range(
        ino(1),
        LockClass::SmbRange,
        smb(b"a"),
        Some(o1),
        ByteRange::bounded(0, 1),
        LockMode::Exclusive,
        None,
    )
    .unwrap();
    sm.lock_range(
        ino(1),
        LockClass::SmbRange,
        smb(b"a"),
        Some(o1),
        ByteRange::bounded(2, 1),
        LockMode::Exclusive,
        None,
    )
    .unwrap();
    assert_eq!(
        sm.lock_range(
            ino(1),
            LockClass::SmbRange,
            smb(b"a"),
            Some(o1),
            ByteRange::bounded(4, 1),
            LockMode::Exclusive,
            None,
        )
        .unwrap_err()
        .kind(),
        ErrorKind::NoSpace
    );
    sm.grant_lease(ino(1), smb(b"a"), LeaseState::READ)
        .unwrap()
        .unwrap();
    assert_eq!(
        sm.grant_lease(ino(2), smb(b"b"), LeaseState::READ)
            .unwrap_err()
            .kind(),
        ErrorKind::NoSpace
    );
}

#[test]
fn vfs_pc32_share_mode_blocks_conflicting_write_and_allows_read() {
    let clk = clock();
    let ds = DatasetId::from_bytes([0x42; 16]);
    let vfs = Vfs::open(
        Arc::new(MemEngine::new()),
        SimDir::new(),
        Arc::new(SimData::new()),
        ds,
        clk,
        VfsOptions {
            journal: JournalOptions::default(),
            applier: ApplierMode::Manual,
            ..VfsOptions::default()
        },
    )
    .unwrap();
    let root_p = Principal::root();
    let other_p = Principal::new(1000, 1000, &[]).unwrap();
    let created = vfs
        .create(&root_p, InodeId::ROOT, b"shared.txt", 0o644)
        .unwrap();
    let _other = vfs
        .create(&root_p, InodeId::ROOT, b"other.txt", 0o644)
        .unwrap();
    vfs.write(&root_p, created.ino, 0, b"hello", Durability::LocalDurable)
        .unwrap();

    // Open with SMB FILE_SHARE_READ only (denies WRITE and DELETE to NFSv3).
    let oid = vfs
        .state()
        .open_file(
            created.ino,
            smb(b"win-client"),
            ShareAccess::READ,
            ShareMode::READ,
        )
        .unwrap();
    // Read succeeds, including 0-byte read/write which bypass lock/share checks (Important #9).
    assert_eq!(vfs.read(&root_p, created.ino, 0, 16).unwrap(), b"hello");
    assert!(vfs.read(&root_p, created.ino, 0, 0).unwrap().is_empty());
    assert_eq!(
        vfs.write(&root_p, created.ino, 0, b"", Durability::LocalDurable)
            .unwrap()
            .written,
        0
    );
    // Conflicting write, truncate, unlink, rename-source, and rename-target are refused.
    assert_eq!(
        vfs.write(&root_p, created.ino, 0, b"x", Durability::LocalDurable)
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        vfs.setattr(
            &root_p,
            created.ino,
            crate::vfs::SetAttr {
                size: Some(0),
                ..Default::default()
            },
        )
        .unwrap_err()
        .kind(),
        ErrorKind::PermissionDenied
    );
    // Important #5: permission check runs before StateManager check on setattr.
    let err = vfs
        .setattr(
            &other_p,
            created.ino,
            crate::vfs::SetAttr {
                size: Some(0),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(
        err.to_string().contains("write permission denied"),
        "expected permission error before share conflict, got: {err}"
    );
    assert_eq!(
        vfs.unlink(&root_p, InodeId::ROOT, b"shared.txt")
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        vfs.rename(
            &root_p,
            InodeId::ROOT,
            b"shared.txt",
            InodeId::ROOT,
            b"moved.txt",
        )
        .unwrap_err()
        .kind(),
        ErrorKind::PermissionDenied
    );
    // Critical #3: renaming another file over an SMB-protected target is refused.
    assert_eq!(
        vfs.rename(
            &root_p,
            InodeId::ROOT,
            b"other.txt",
            InodeId::ROOT,
            b"shared.txt",
        )
        .unwrap_err()
        .kind(),
        ErrorKind::PermissionDenied
    );

    // Closing the SMB open restores full NFSv3 access.
    vfs.state().close_open(oid).unwrap();
    vfs.write(&root_p, created.ino, 0, b"world", Durability::LocalDurable)
        .unwrap();
    assert_eq!(vfs.read(&root_p, created.ino, 0, 16).unwrap(), b"world");
}

#[test]
fn smb_same_owner_different_open_and_none_open_id_conflict() {
    let clk = clock();
    let sm = mgr(&clk, NfsLockEnforcement::Advisory);
    let owner = smb(b"win-client");
    let o1 = sm
        .open_file(ino(10), owner.clone(), ShareAccess::ALL, ShareMode::ALL)
        .unwrap();
    let o2 = sm
        .open_file(ino(10), owner.clone(), ShareAccess::ALL, ShareMode::ALL)
        .unwrap();
    let range = ByteRange::bounded(0, 16);

    sm.lock_range(
        ino(10),
        LockClass::SmbRange,
        owner.clone(),
        Some(o1),
        range,
        LockMode::Exclusive,
        None,
    )
    .unwrap();

    // Minor #13: same owner, different OpenId must conflict.
    assert!(
        sm.test_lock(
            ino(10),
            LockClass::SmbRange,
            &owner,
            Some(o2),
            range,
            LockMode::Exclusive,
        )
        .is_some()
    );
    // Same owner, same OpenId does not conflict.
    assert!(
        sm.test_lock(
            ino(10),
            LockClass::SmbRange,
            &owner,
            Some(o1),
            range,
            LockMode::Exclusive,
        )
        .is_none()
    );
    // Important #6: open_id = None never falls back to LockOwner.
    assert!(
        sm.test_lock(
            ino(10),
            LockClass::SmbRange,
            &owner,
            None,
            range,
            LockMode::Exclusive,
        )
        .is_some()
    );
}

#[test]
fn posix_middle_unlock_split_respects_max_locks() {
    let clk = clock();
    let sm = StateManager::new(
        clk,
        StateConfig {
            max_locks: 1,
            ..StateConfig::default()
        },
    );
    sm.lock_range(
        ino(11),
        LockClass::PosixRange,
        nfs(b"p1"),
        None,
        ByteRange::bounded(0, 30),
        LockMode::Exclusive,
        None,
    )
    .unwrap();
    // Important #4: splitting [0, 30) by unlocking [10, 20) needs 2 entries > max_locks (1).
    assert_eq!(
        sm.unlock_range(
            ino(11),
            LockClass::PosixRange,
            &nfs(b"p1"),
            None,
            ByteRange::bounded(10, 10),
        )
        .unwrap_err()
        .kind(),
        ErrorKind::NoSpace
    );
    // Original lock must remain intact after failed split.
    assert_eq!(sm.snapshot().locks, 1);
    assert!(
        sm.test_lock(
            ino(11),
            LockClass::PosixRange,
            &nfs(b"p2"),
            None,
            ByteRange::bounded(12, 4),
            LockMode::Exclusive,
        )
        .is_some()
    );
}

#[test]
fn grant_lease_during_pending_break_preserves_break() {
    let clk = clock();
    let sm = mgr(&clk, NfsLockEnforcement::Advisory);
    let lid = sm
        .grant_lease(ino(12), smb(b"holder"), LeaseState::RWH)
        .unwrap()
        .unwrap();

    // Trigger a lease break via conflicting NFS write.
    assert!(matches!(
        sm.check_io(
            ino(12),
            ByteRange::bounded(0, 4),
            IoMode::Write,
            None,
            None,
            ProtocolKind::NfsV3,
        ),
        Err(StateConflict::LeaseBreakPending(_))
    ));
    assert_eq!(sm.snapshot().pending_breaks, 1);

    // Important #7: re-requesting a lease while breaking must not clear the pending break.
    assert!(matches!(
        sm.grant_lease(ino(12), smb(b"holder"), LeaseState::RWH)
            .unwrap(),
        Err(StateConflict::LeaseBreakPending(_))
    ));
    assert_eq!(sm.snapshot().pending_breaks, 1);
    // Acknowledging the preserved break succeeds.
    sm.ack_lease_break(lid, LeaseState::HANDLE).unwrap();
    assert_eq!(sm.snapshot().pending_breaks, 0);
}

#[test]
fn concurrent_lock_unlock_stress_leaves_clean_state() {
    let clk = clock();
    let sm = Arc::new(mgr(&clk, NfsLockEnforcement::Mandatory));
    let mut handles = Vec::new();
    for t in 0..8u64 {
        let sm = Arc::clone(&sm);
        handles.push(std::thread::spawn(move || {
            let owner = smb(format!("t-{t}").as_bytes());
            let oid = sm
                .open_file(ino(1), owner.clone(), ShareAccess::ALL, ShareMode::ALL)
                .unwrap();
            let range = ByteRange::bounded(t * 100, 50);
            for _ in 0..250 {
                sm.lock_range(
                    ino(1),
                    LockClass::SmbRange,
                    owner.clone(),
                    Some(oid),
                    range,
                    LockMode::Exclusive,
                    None,
                )
                .unwrap();
                assert!(
                    sm.check_io(
                        ino(1),
                        range,
                        IoMode::Write,
                        Some(&owner),
                        Some(oid),
                        ProtocolKind::Smb
                    )
                    .is_ok()
                );
                sm.unlock_range(ino(1), LockClass::SmbRange, &owner, Some(oid), range)
                    .unwrap();
            }
            sm.close_open(oid).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sm.snapshot(), StateSnapshot::default());
}

/// MS-FSA 2.1.4.10 and the unlock of a byte range: the locks of one open do not block its own I/O,
/// but an exclusive lock over any of them is refused. Shared locks stack, and each unlock takes one
/// away, the exclusive one first.
#[test]
fn smb_locks_of_one_open_that_overlap() {
    use LockMode::{Exclusive, Shared};
    let clk = clock();
    let sm = mgr(&clk, NfsLockEnforcement::Advisory);
    let open = || {
        sm.open_file(ino(1), smb(b"c"), ShareAccess::ALL, ShareMode::ALL)
            .unwrap()
    };
    let (mine, other) = (open(), open());
    let range = ByteRange::bounded(10, 10);
    let lock = |oid, range, mode| {
        sm.lock_range(
            ino(1),
            LockClass::SmbRange,
            smb(b"c"),
            Some(oid),
            range,
            mode,
            None,
        )
        .map_err(|e| e.kind())
    };
    let unlock = || {
        sm.unlock_range(ino(1), LockClass::SmbRange, &smb(b"c"), Some(mine), range)
            .map_err(|e| e.kind())
    };
    let refused = Err(ErrorKind::PermissionDenied);
    lock(mine, range, Exclusive).unwrap();
    assert_eq!(lock(mine, range, Exclusive), refused);
    assert_eq!(lock(mine, ByteRange::bounded(15, 1), Exclusive), refused);
    lock(mine, ByteRange::bounded(20, 5), Exclusive).unwrap();
    lock(mine, range, Shared).unwrap();
    lock(mine, range, Shared).unwrap();
    assert_eq!(sm.snapshot().locks, 4);
    // The exclusive lock goes first: another open may share the range now.
    assert_eq!(lock(other, range, Shared), refused);
    unlock().unwrap();
    lock(other, range, Shared).unwrap();
    assert_eq!(lock(mine, range, Exclusive), refused);
    unlock().unwrap();
    unlock().unwrap();
    assert_eq!(unlock(), Err(ErrorKind::NotFound));
}

/// The next expiry that the tables keep is right when timed locks and breaks come and go in any order.
#[test]
fn expiry_is_exact_without_a_scan_per_operation() {
    let clk = clock();
    let sm = mgr(&clk, NfsLockEnforcement::Advisory);
    let secs = Duration::from_secs;
    let lock = |i: u64, class, owner, timeout: Option<u64>| {
        let whole = ByteRange::WHOLE_FILE;
        let timeout = timeout.map(secs);
        sm.lock_range(
            ino(i),
            class,
            owner,
            None,
            whole,
            LockMode::Exclusive,
            timeout,
        )
        .unwrap();
    };
    let count = || sm.snapshot().locks;
    let (dav_class, posix) = (LockClass::WebDavWholeFile, LockClass::PosixRange);
    lock(1, dav_class, dav(b"late"), Some(30));
    lock(2, dav_class, dav(b"early"), Some(10));
    lock(3, dav_class, dav(b"never"), None);
    lock(4, posix, nfs(b"p"), Some(20));
    // The earliest one goes before it expires, so the kept instant is too early once.
    sm.unlock_range(
        ino(2),
        dav_class,
        &dav(b"early"),
        None,
        ByteRange::WHOLE_FILE,
    )
    .unwrap();
    for (step, left) in [(10, 3), (9, 3), (1, 2), (9, 2), (1, 1), (1000, 1)] {
        clk.advance(secs(step));
        sm.expire_deadlines();
        assert_eq!(count(), left);
    }
    lock(5, dav_class, dav(b"again"), Some(5));
    clk.advance(secs(5));
    sm.expire_deadlines();
    assert_eq!(count(), 1);
}
