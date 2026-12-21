// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Permission predicates of the VFS (`plan/mini-beta/WP-MB3.md` R-MB3-8..12).
//!
//! The class of the caller is picked once per inode: the owner (uid equal) gets the owner bits
//! only, else a member of the group (primary or supplementary) gets the group bits only, else
//! the other bits. Uid 0 (after the adapter's squash) reads and writes everything and searches
//! every directory; it executes a non-directory only if some execute bit is set.

use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::{FileType, InodeRecord};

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

/// Whether `p` holds every bit of `want` (a combination of [`R`], [`W`], [`X`]) on `inode`.
pub(super) fn may(p: &Principal, inode: &InodeRecord, want: u32) -> bool {
    if p.is_root() {
        // Executing a non-directory needs some execute bit even for uid 0.
        return want & X == 0
            || inode.file_type == FileType::Directory
            || inode.mode.get() & 0o111 != 0;
    }
    class_bits(p, inode) & want == want
}

/// `PermissionDenied` unless [`may`].
pub(super) fn require(
    p: &Principal,
    inode: &InodeRecord,
    want: u32,
    what: &'static str,
) -> Result<()> {
    if may(p, inode, want) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::PermissionDenied, what))
    }
}

/// Whether `p` may write (or truncate) `inode`: the plain check, or, with
/// [`AccessFlags::OWNER_OVERRIDE`], the inode's owner whatever the mode says (R-MB3-29).
pub(super) fn may_write(p: &Principal, inode: &InodeRecord, flags: AccessFlags) -> bool {
    (flags.contains(AccessFlags::OWNER_OVERRIDE) && p.uid() == inode.uid) || may(p, inode, W)
}

/// Whether `p` may read `inode`: the plain check, or, for a regular file with
/// [`AccessFlags::OWNER_OVERRIDE`] (NFSv3 `READ`, R-MB2-49), the inode's owner whatever the mode
/// says, or execute permission when read is denied (Linux knfsd mode-0111 binary read).
pub(super) fn may_read(p: &Principal, inode: &InodeRecord, flags: AccessFlags) -> bool {
    if may(p, inode, R) {
        return true;
    }
    flags.contains(AccessFlags::OWNER_OVERRIDE)
        && inode.file_type == FileType::Regular
        && (p.uid() == inode.uid || may(p, inode, X))
}

/// `PermissionDenied` unless [`may_read`].
pub(super) fn require_read(
    p: &Principal,
    inode: &InodeRecord,
    flags: AccessFlags,
    what: &'static str,
) -> Result<()> {
    if may_read(p, inode, flags) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::PermissionDenied, what))
    }
}

/// `PermissionDenied` unless [`may_write`].
pub(super) fn require_write(
    p: &Principal,
    inode: &InodeRecord,
    flags: AccessFlags,
    what: &'static str,
) -> Result<()> {
    if may_write(p, inode, flags) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::PermissionDenied, what))
    }
}

/// Whether `p` owns `inode` or is uid 0.
pub(super) fn owner_or_root(p: &Principal, inode: &InodeRecord) -> bool {
    p.is_root() || p.uid() == inode.uid
}

/// The sticky-directory rule (R-MB3-10): in a directory with the sticky bit, an entry may be
/// removed or replaced only by uid 0, the directory's owner or the entry's owner.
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
/// same predicate the operations use, so the answer agrees with what they enforce.
pub(super) fn access_mask(
    p: &Principal,
    inode: &InodeRecord,
    requested: AccessMask,
    flags: AccessFlags,
) -> AccessMask {
    let granted = match inode.file_type {
        FileType::Regular => {
            let mut g = AccessMask::NONE;
            if may(p, inode, R) {
                g = g.union(AccessMask::READ);
            }
            if may_write(p, inode, flags) {
                g = g.union(AccessMask::MODIFY).union(AccessMask::EXTEND);
            }
            if may(p, inode, X) {
                g = g.union(AccessMask::EXECUTE);
            }
            g
        }
        FileType::Directory => {
            let mut g = AccessMask::NONE;
            if may(p, inode, R) {
                g = g.union(AccessMask::READ);
            }
            if may(p, inode, X) {
                g = g.union(AccessMask::LOOKUP);
            }
            if may(p, inode, W | X) {
                g = g
                    .union(AccessMask::MODIFY)
                    .union(AccessMask::EXTEND)
                    .union(AccessMask::DELETE);
            }
            g
        }
        FileType::Symlink => {
            if may(p, inode, R) {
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
        assert!(may(&who(10, 99, &[]), &f, R));
        assert!(!may(&who(10, 20, &[]), &f, W));
        assert!(may(&who(11, 20, &[]), &f, W));
        assert!(may(&who(11, 99, &[]), &f, W));
    }

    #[test]
    fn group_uses_group_bits_only_primary_or_supplementary() {
        let f = inode(FileType::Regular, 0o604, 10, 20);
        // Group has nothing, other can read: a group member is refused.
        assert!(!may(&who(11, 20, &[]), &f, R));
        assert!(!may(&who(11, 99, &[20]), &f, R));
        assert!(may(&who(11, 99, &[]), &f, R));
    }

    #[test]
    fn root_reads_writes_and_searches_but_executes_only_with_an_x_bit() {
        let root = Principal::root();
        let f = inode(FileType::Regular, 0o000, 10, 20);
        assert!(may(&root, &f, R | W));
        assert!(!may(&root, &f, X));
        assert!(may(&root, &inode(FileType::Regular, 0o010, 10, 20), X));
        assert!(may(
            &root,
            &inode(FileType::Directory, 0o000, 10, 20),
            X | W
        ));
    }

    #[test]
    fn access_table() {
        let owner = who(10, 20, &[]);
        let f = inode(FileType::Regular, 0o640, 10, 20);
        assert_eq!(
            access_mask(&owner, &f, AccessMask::ALL, AccessFlags::NONE),
            AccessMask::READ
                .union(AccessMask::MODIFY)
                .union(AccessMask::EXTEND)
        );
        let d = inode(FileType::Directory, 0o750, 10, 20);
        assert_eq!(
            access_mask(&owner, &d, AccessMask::ALL, AccessFlags::NONE),
            AccessMask::READ
                .union(AccessMask::LOOKUP)
                .union(AccessMask::MODIFY)
                .union(AccessMask::EXTEND)
                .union(AccessMask::DELETE)
        );
        // A directory with w but without x grants none of the modifying rights.
        let wd = inode(FileType::Directory, 0o700 & 0o600, 10, 20);
        assert_eq!(
            access_mask(&owner, &wd, AccessMask::ALL, AccessFlags::NONE),
            AccessMask::READ
        );
        let link = inode(FileType::Symlink, 0o777, 10, 20);
        assert_eq!(
            access_mask(&who(1, 2, &[]), &link, AccessMask::ALL, AccessFlags::NONE),
            AccessMask::READ
        );
        // The answer is a subset of the request.
        assert_eq!(
            access_mask(&owner, &f, AccessMask::EXECUTE, AccessFlags::NONE),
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
        assert!(!may_read(&owner, &zero, AccessFlags::NONE));
        assert!(may_read(&owner, &zero, AccessFlags::OWNER_OVERRIDE));
        assert!(!may_read(&other, &zero, AccessFlags::OWNER_OVERRIDE));

        // Execute-only binary (0o111): plain read denies, override allows read-for-exec.
        let exec_only = inode(FileType::Regular, 0o111, 10, 20);
        assert!(!may_read(&other, &exec_only, AccessFlags::NONE));
        assert!(may_read(&other, &exec_only, AccessFlags::OWNER_OVERRIDE));
        assert!(may_read(&owner, &exec_only, AccessFlags::OWNER_OVERRIDE));
        // Execute fallback never applies to directories.
        let dir_exec = inode(FileType::Directory, 0o111, 10, 20);
        assert!(!may_read(&other, &dir_exec, AccessFlags::OWNER_OVERRIDE));
    }
}
