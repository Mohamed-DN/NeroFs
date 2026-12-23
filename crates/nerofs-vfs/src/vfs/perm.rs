// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Permission predicates of the VFS (`plan/mini-beta/WP-MB3.md` R-MB3-8..12, `plan/phase-2/WP-2.4c.md`
//! R-2.4c-3..11).
//!
//! Every predicate takes the inode and its stored ACL, read from the same view. With an ACL the
//! nine permission bits are never consulted (PC-40); they are only a summary for display.
//!
//! Without an ACL the class of the caller is picked once per inode: the owner (uid equal) gets the
//! owner bits only, else a member of the group (primary or supplementary) gets the group bits only,
//! else the other bits. Uid 0 (after the adapter's squash) reads and writes everything and searches
//! every directory; it executes a non-directory only if some execute bit is set.

use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::acl::{AceMask, Acl, AclDecision};
use nerofs_metadata::schema::{FileType, InodeRecord, Mode};

/// Read bit of one class.
pub(super) const R: u32 = 4;
/// Write bit of one class.
pub(super) const W: u32 = 2;
/// Execute (search) bit of one class.
pub(super) const X: u32 = 1;

/// The sticky bit of a directory mode.
const STICKY: u32 = 0o1000;
/// Set-user-id and set-group-id bits.
pub(super) const SETID: u32 = 0o6000;
/// Set-group-id bit.
pub(super) const SETGID: u32 = 0o2000;
/// Set-user-id bit.
pub(super) const SETUID: u32 = 0o4000;
/// Group execute bit.
pub(super) const GROUP_X: u32 = 0o010;

/// The permission bits (`R | W | X`) of the class `p` belongs to for `inode`.
fn class_bits(p: &Principal, inode: &InodeRecord) -> u32 {
    let mode = inode.mode.get();
    if p.uid() == inode.uid {
        (mode >> 6) & 7
    } else if p.in_group(inode.gid) {
        (mode >> 3) & 7
    } else {
        mode & 7
    }
}

/// What `acl` decides for `p` on `inode`.
pub(super) fn decide(p: &Principal, inode: &InodeRecord, acl: &Acl) -> AclDecision {
    acl.decide(
        p,
        inode.uid,
        inode.gid,
        inode.file_type == FileType::Directory,
    )
}

/// The ACE rights that stand for `want` on an inode of type `t`. Writing a file needs
/// `WRITE_DATA` only: it covers every offset, growing the file included (RFC 7530 §6.2.1.3.1).
/// Writing a directory as a whole needs both add rights.
const fn ace_mask(t: FileType, want: u32) -> AceMask {
    let mut m = AceMask::NONE;
    if want & R != 0 {
        m = m.union(AceMask::READ_DATA);
    }
    if want & W != 0 {
        m = m.union(AceMask::WRITE_DATA);
        if matches!(t, FileType::Directory) {
            m = m.union(AceMask::ADD_SUBDIRECTORY);
        }
    }
    if want & X != 0 {
        m = m.union(AceMask::EXECUTE);
    }
    m
}

/// Whether `p` holds every bit of `want` (a combination of [`R`], [`W`], [`X`]) on `inode`.
pub(super) fn may(p: &Principal, inode: &InodeRecord, acl: Option<&Acl>, want: u32) -> bool {
    if let Some(acl) = acl {
        return decide(p, inode, acl)
            .allowed
            .contains(ace_mask(inode.file_type, want));
    }
    if p.is_root() {
        // Executing a non-directory needs some execute bit even for uid 0.
        return want & X == 0
            || inode.file_type == FileType::Directory
            || inode.mode.get() & 0o111 != 0;
    }
    class_bits(p, inode) & want == want
}

/// The group and the mode of a new entry of type `t` that `p` creates in `dir` with `mode`
/// (R-MB3-31). In a set-group-ID directory the entry takes the group of the directory, and a
/// subdirectory the bit as well; elsewhere it takes the primary group of the caller. A file that
/// asks for set-group-ID with group execute loses the bit when the caller is neither uid 0 nor in
/// the group that the directory gave it: it would run with a group its creator is not in.
pub(super) fn group_of_new(
    p: &Principal,
    dir: &InodeRecord,
    t: FileType,
    mode: Mode,
) -> Result<(u32, Mode)> {
    if dir.mode.get() & SETGID == 0 {
        return Ok((p.gid(), mode));
    }
    let bits = mode.get();
    let bits = if t == FileType::Directory {
        bits | SETGID
    } else if bits & (SETGID | GROUP_X) == SETGID | GROUP_X && !p.is_root() && !p.in_group(dir.gid)
    {
        bits & !SETGID
    } else {
        bits
    };
    Ok((dir.gid, Mode::new(bits)?))
}

fn denied_unless(ok: bool, what: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::PermissionDenied, what))
    }
}

/// `PermissionDenied` unless [`may`].
pub(super) fn require(
    p: &Principal,
    inode: &InodeRecord,
    acl: Option<&Acl>,
    want: u32,
    what: &'static str,
) -> Result<()> {
    denied_unless(may(p, inode, acl, want), what)
}

/// Whether `p` may add an entry to directory `dir`: search plus write, or, with an ACL, search
/// plus the add right for the type of the new entry.
pub(super) fn may_add(
    p: &Principal,
    dir: &InodeRecord,
    acl: Option<&Acl>,
    entry_type: FileType,
) -> bool {
    let Some(acl) = acl else {
        return may(p, dir, None, W | X);
    };
    let add = if entry_type == FileType::Directory {
        AceMask::ADD_SUBDIRECTORY
    } else {
        AceMask::ADD_FILE
    };
    decide(p, dir, acl)
        .allowed
        .contains(AceMask::EXECUTE.union(add))
}

/// `PermissionDenied` unless [`may_add`].
pub(super) fn require_add(
    p: &Principal,
    dir: &InodeRecord,
    acl: Option<&Acl>,
    entry_type: FileType,
    what: &'static str,
) -> Result<()> {
    denied_unless(may_add(p, dir, acl, entry_type), what)
}

/// `PermissionDenied` unless `p` may remove the entry of `target` from `dir` (R-2.4c-7). The
/// sticky rule is a separate check ([`require_sticky`]).
pub(super) fn require_delete(
    p: &Principal,
    (dir, dir_acl): (&InodeRecord, Option<&Acl>),
    (target, target_acl): (&InodeRecord, Option<&Acl>),
    what: &'static str,
) -> Result<()> {
    denied_unless(may_delete(p, dir, dir_acl, target, target_acl), what)
}

fn may_delete(
    p: &Principal,
    dir: &InodeRecord,
    dir_acl: Option<&Acl>,
    target: &InodeRecord,
    target_acl: Option<&Acl>,
) -> bool {
    if !may(p, dir, dir_acl, X) {
        return false;
    }
    let on_target = target_acl.map(|a| decide(p, target, a));
    if on_target.is_some_and(|d| d.allowed.contains(AceMask::DELETE)) {
        return true;
    }
    let Some(dir_acl) = dir_acl else {
        // The write bit of a mode-only directory stands for DELETE_CHILD.
        return may(p, dir, None, W);
    };
    let on_dir = decide(p, dir, dir_acl);
    if on_dir.allowed.contains(AceMask::DELETE_CHILD) {
        return true;
    }
    !on_dir.denied.contains(AceMask::DELETE_CHILD)
        && !on_target.is_some_and(|d| d.denied.contains(AceMask::DELETE))
        && on_dir.allowed.contains(AceMask::ADD_FILE)
}

/// `PermissionDenied` unless `p` may delete `inode` whatever the parent directory says: the
/// `DELETE` right of its ACL, or without an ACL ownership or uid 0 (R-2.4c-15).
pub(super) fn require_delete_self(
    p: &Principal,
    inode: &InodeRecord,
    acl: Option<&Acl>,
    what: &'static str,
) -> Result<()> {
    let ok = acl.map_or_else(
        || owner_or_root(p, inode),
        |a| decide(p, inode, a).allowed.contains(AceMask::DELETE),
    );
    denied_unless(ok, what)
}

/// `PermissionDenied` unless `p` may read (`want` = [`R`]) or change (`want` = [`W`]) the extended
/// attributes of `inode`. With an ACL the named-attribute right decides, and where the ACL says
/// nothing about it, the data right does (R-2.4c-11).
pub(super) fn require_xattr(
    p: &Principal,
    inode: &InodeRecord,
    acl: Option<&Acl>,
    want: u32,
    what: &'static str,
) -> Result<()> {
    let ok = match acl {
        None => may(p, inode, None, want),
        Some(a) => {
            let d = decide(p, inode, a);
            let named = if want & W != 0 {
                AceMask::WRITE_NAMED_ATTRS
            } else {
                AceMask::READ_NAMED_ATTRS
            };
            d.allowed.contains(named)
                || (!d.denied.contains(named)
                    && d.allowed.contains(ace_mask(inode.file_type, want)))
        }
    };
    denied_unless(ok, what)
}

/// Whether `p` may write (or truncate) `inode`: the plain check, or, with
/// [`AccessFlags::OWNER_OVERRIDE`], the inode's owner whatever the mode or the ACL says
/// (R-MB3-29, R-2.4c-8).
pub(super) fn may_write(
    p: &Principal,
    inode: &InodeRecord,
    acl: Option<&Acl>,
    flags: AccessFlags,
) -> bool {
    (flags.contains(AccessFlags::OWNER_OVERRIDE) && p.uid() == inode.uid) || may(p, inode, acl, W)
}

/// Whether `p` may read `inode`: the plain check, or, for a regular file with
/// [`AccessFlags::OWNER_OVERRIDE`] (NFSv3 `READ`, R-MB2-49), the inode's owner whatever the mode
/// or the ACL says, or execute permission when read is denied (Linux knfsd mode-0111 binary read).
/// RFC 7530 §6.3.1.1 says the same for ACLs, an explicit DENY of `READ_DATA` included (R-2.4c-16).
pub(super) fn may_read(
    p: &Principal,
    inode: &InodeRecord,
    acl: Option<&Acl>,
    flags: AccessFlags,
) -> bool {
    if may(p, inode, acl, R) {
        return true;
    }
    flags.contains(AccessFlags::OWNER_OVERRIDE)
        && inode.file_type == FileType::Regular
        && (p.uid() == inode.uid || may(p, inode, acl, X))
}

/// `PermissionDenied` unless [`may_read`].
pub(super) fn require_read(
    p: &Principal,
    inode: &InodeRecord,
    acl: Option<&Acl>,
    flags: AccessFlags,
    what: &'static str,
) -> Result<()> {
    denied_unless(may_read(p, inode, acl, flags), what)
}

/// `PermissionDenied` unless [`may_write`].
pub(super) fn require_write(
    p: &Principal,
    inode: &InodeRecord,
    acl: Option<&Acl>,
    flags: AccessFlags,
    what: &'static str,
) -> Result<()> {
    denied_unless(may_write(p, inode, acl, flags), what)
}

/// Whether `p` owns `inode` or is uid 0.
pub(super) fn owner_or_root(p: &Principal, inode: &InodeRecord) -> bool {
    p.is_root() || p.uid() == inode.uid
}

/// The sticky-directory rule (R-MB3-10): in a directory with the sticky bit, an entry may be
/// removed or replaced only by uid 0, the directory's owner or the entry's owner. The sticky bit is
/// not one of the nine permission bits, so it holds with an ACL too (R-2.4c-7).
pub(super) fn require_sticky(p: &Principal, dir: &InodeRecord, entry: &InodeRecord) -> Result<()> {
    if dir.mode.get() & STICKY == 0 || p.is_root() || p.uid() == dir.uid || p.uid() == entry.uid {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::NotPermitted,
            "sticky directory: the entry belongs to someone else",
        ))
    }
}

/// The subset of `requested` that `p` is granted on `inode` (R-MB3-12). It is computed from the
/// same predicates the operations use, so the answer agrees with what they enforce. What a target's
/// own ACL adds to a removal is not visible here: the query names only the directory.
pub(super) fn access_mask(
    p: &Principal,
    inode: &InodeRecord,
    acl: Option<&Acl>,
    requested: AccessMask,
    flags: AccessFlags,
) -> AccessMask {
    let granted = match inode.file_type {
        FileType::Regular => {
            let mut g = AccessMask::NONE;
            if may(p, inode, acl, R) {
                g = g.union(AccessMask::READ);
            }
            if may_write(p, inode, acl, flags) {
                g = g.union(AccessMask::MODIFY).union(AccessMask::EXTEND);
            }
            if may(p, inode, acl, X) {
                g = g.union(AccessMask::EXECUTE);
            }
            g
        }
        FileType::Directory => {
            let mut g = AccessMask::NONE;
            if may(p, inode, acl, R) {
                g = g.union(AccessMask::READ);
            }
            if may(p, inode, acl, X) {
                g = g.union(AccessMask::LOOKUP);
            }
            let add = may_add(p, inode, acl, FileType::Regular)
                || may_add(p, inode, acl, FileType::Directory);
            let delete = may_delete(p, inode, acl, inode, None);
            if add {
                g = g.union(AccessMask::EXTEND);
            }
            if delete {
                g = g.union(AccessMask::DELETE);
            }
            if delete && may(p, inode, acl, W | X) {
                g = g.union(AccessMask::MODIFY);
            }
            g
        }
        FileType::Symlink => {
            if may(p, inode, acl, R) {
                AccessMask::READ
            } else {
                AccessMask::NONE
            }
        }
        FileType::Fifo | FileType::Socket | FileType::CharDevice | FileType::BlockDevice => {
            AccessMask::NONE
        }
    };
    requested.intersection(granted)
}

#[cfg(test)]
mod tests {
    use nerofs_core::id::Generation;
    use nerofs_core::principal::AccessFlags;
    use nerofs_core::time::Timestamp;
    use nerofs_metadata::schema::Mode;

    use super::*;

    fn inode(file_type: FileType, mode: u32, uid: u32, gid: u32) -> InodeRecord {
        let t = Timestamp::new(0, 0).unwrap();
        InodeRecord {
            file_type,
            mode: Mode::new(mode).unwrap(),
            uid,
            gid,
            size: 0,
            nlink: 1,
            generation: Generation::INITIAL,
            change: 1,
            parent: None,
            atime: t,
            mtime: t,
            ctime: t,
            btime: t,
            domain_id: nerofs_core::id::DomainId::from_bytes([0u8; 16]),
            key_epoch: nerofs_core::id::KeyEpoch::INITIAL,
            target: None,
            target_encrypted: false,
            label: None,
            object_locator: false,
            create_verifier: None,
            rdev: None,
        }
    }

    fn who(uid: u32, gid: u32, groups: &[u32]) -> Principal {
        Principal::new(uid, gid, groups).unwrap()
    }

    #[test]
    fn owner_uses_owner_bits_only() {
        // Owner has no write, group and other have: the owner is still refused (POSIX).
        let f = inode(FileType::Regular, 0o466, 10, 20);
        assert!(may(&who(10, 99, &[]), &f, None, R));
        assert!(!may(&who(10, 20, &[]), &f, None, W));
        assert!(may(&who(11, 20, &[]), &f, None, W));
        assert!(may(&who(11, 99, &[]), &f, None, W));
    }

    #[test]
    fn group_uses_group_bits_only_primary_or_supplementary() {
        let f = inode(FileType::Regular, 0o604, 10, 20);
        // Group has nothing, other can read: a group member is refused.
        assert!(!may(&who(11, 20, &[]), &f, None, R));
        assert!(!may(&who(11, 99, &[20]), &f, None, R));
        assert!(may(&who(11, 99, &[]), &f, None, R));
    }

    #[test]
    fn root_reads_writes_and_searches_but_executes_only_with_an_x_bit() {
        let root = Principal::root();
        let f = inode(FileType::Regular, 0o000, 10, 20);
        assert!(may(&root, &f, None, R | W));
        assert!(!may(&root, &f, None, X));
        assert!(may(
            &root,
            &inode(FileType::Regular, 0o010, 10, 20),
            None,
            X
        ));
        assert!(may(
            &root,
            &inode(FileType::Directory, 0o000, 10, 20),
            None,
            X | W
        ));
    }

    #[test]
    fn access_table() {
        let owner = who(10, 20, &[]);
        let f = inode(FileType::Regular, 0o640, 10, 20);
        assert_eq!(
            access_mask(&owner, &f, None, AccessMask::ALL, AccessFlags::NONE),
            AccessMask::READ
                .union(AccessMask::MODIFY)
                .union(AccessMask::EXTEND)
        );
        let d = inode(FileType::Directory, 0o750, 10, 20);
        assert_eq!(
            access_mask(&owner, &d, None, AccessMask::ALL, AccessFlags::NONE),
            AccessMask::READ
                .union(AccessMask::LOOKUP)
                .union(AccessMask::MODIFY)
                .union(AccessMask::EXTEND)
                .union(AccessMask::DELETE)
        );
        // A directory with w but without x grants none of the modifying rights.
        let wd = inode(FileType::Directory, 0o700 & 0o600, 10, 20);
        assert_eq!(
            access_mask(&owner, &wd, None, AccessMask::ALL, AccessFlags::NONE),
            AccessMask::READ
        );
        let link = inode(FileType::Symlink, 0o777, 10, 20);
        assert_eq!(
            access_mask(
                &who(1, 2, &[]),
                &link,
                None,
                AccessMask::ALL,
                AccessFlags::NONE
            ),
            AccessMask::READ
        );
        // The answer is a subset of the request.
        assert_eq!(
            access_mask(&owner, &f, None, AccessMask::EXECUTE, AccessFlags::NONE),
            AccessMask::NONE
        );
    }

    #[test]
    fn sticky_rule() {
        let dir = inode(FileType::Directory, 0o1777, 10, 20);
        let mine = inode(FileType::Regular, 0o644, 30, 20);
        assert!(require_sticky(&who(30, 1, &[]), &dir, &mine).is_ok());
        assert!(require_sticky(&who(10, 1, &[]), &dir, &mine).is_ok());
        assert!(require_sticky(&Principal::root(), &dir, &mine).is_ok());
        assert_eq!(
            require_sticky(&who(31, 1, &[]), &dir, &mine)
                .unwrap_err()
                .kind(),
            ErrorKind::NotPermitted
        );
        let plain = inode(FileType::Directory, 0o777, 10, 20);
        assert!(require_sticky(&who(31, 1, &[]), &plain, &mine).is_ok());
    }

    #[test]
    fn read_override_and_exec_fallback() {
        let owner = who(10, 20, &[]);
        let other = who(99, 99, &[]);
        let zero = inode(FileType::Regular, 0o000, 10, 20);
        assert!(!may_read(&owner, &zero, None, AccessFlags::NONE));
        assert!(may_read(&owner, &zero, None, AccessFlags::OWNER_OVERRIDE));
        assert!(!may_read(&other, &zero, None, AccessFlags::OWNER_OVERRIDE));

        // Execute-only binary (0o111): plain read denies, override allows read-for-exec.
        let exec_only = inode(FileType::Regular, 0o111, 10, 20);
        assert!(!may_read(&other, &exec_only, None, AccessFlags::NONE));
        assert!(may_read(
            &other,
            &exec_only,
            None,
            AccessFlags::OWNER_OVERRIDE
        ));
        assert!(may_read(
            &owner,
            &exec_only,
            None,
            AccessFlags::OWNER_OVERRIDE
        ));
        // Execute fallback never applies to directories.
        let dir_exec = inode(FileType::Directory, 0o111, 10, 20);
        assert!(!may_read(
            &other,
            &dir_exec,
            None,
            AccessFlags::OWNER_OVERRIDE
        ));
    }
}
