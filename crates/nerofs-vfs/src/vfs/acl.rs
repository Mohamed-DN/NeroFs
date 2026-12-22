// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! ACL operations of the VFS (`plan/phase-2/WP-2.4c.md`, `PC-40`, `PC-41`): read, set and remove the
//! ACL of an inode, and ask what it grants. Enforcement is in `perm.rs`, inheritance in `ops.rs`.

use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::acl::{AceMask, Acl, AclFidelity};
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::schema::{FileType, InodeRecord, Mode, acl_key, orphan_key};

use super::ops::{bump, stale};
use super::overlay::{get_acl, live_inode};
use super::{Attr, Vfs, perm};
use crate::data::DataStore;
use crate::record::{DeleteAcl, Record, SetAcl};

/// Who may replace or remove an ACL (R-2.4c-6): the owner, uid 0, or a caller the current ACL
/// grants `WRITE_ACL`.
fn require_acl_write(p: &Principal, inode: &InodeRecord, acl: Option<&Acl>) -> Result<()> {
    if acl.is_some_and(|a| {
        perm::decide(p, inode, a)
            .allowed
            .contains(AceMask::WRITE_ACL)
    }) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::NotPermitted,
            "only the owner or a holder of WRITE_ACL may change the ACL",
        ))
    }
}

/// The high mode bits that survive an ACL change by `p` (R-2.4c-6). A delegate with `WRITE_ACL`
/// could otherwise grant itself execute on a set-id file and run it as its owner.
fn kept_high_bits(p: &Principal, inode: &InodeRecord) -> u32 {
    let mut bits = inode.mode.get() & !0o777;
    if !perm::owner_or_root(p, inode) {
        bits &= !perm::SETID;
    } else if !p.is_root() && !p.in_group(inode.gid) {
        bits &= !perm::SETGID;
    }
    bits
}

impl<E, D, S> Vfs<E, D, S>
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// The ACL of `ino`: the stored one ([`AclFidelity::Exact`]), or, for an inode without one, the
    /// ACL its mode stands for ([`AclFidelity::Approximated`], never enforced; R-2.4c-10).
    ///
    /// # Errors
    ///
    /// `Stale`; `PermissionDenied` when a stored ACL does not grant `READ_ACL` to a caller that is
    /// neither the owner nor uid 0; engine errors.
    pub fn getacl(&self, p: &Principal, ino: InodeId) -> Result<(Acl, AclFidelity)> {
        let (inode, acl) = self.inode_and_acl(ino)?;
        let Some(acl) = acl else {
            let is_dir = inode.file_type == FileType::Directory;
            return Ok(Acl::mode_view(inode.mode.get(), is_dir));
        };
        if perm::owner_or_root(p, &inode)
            || perm::decide(p, &inode, &acl)
                .allowed
                .contains(AceMask::READ_ACL)
        {
            Ok((acl, AclFidelity::Exact))
        } else {
            Err(Error::new(
                ErrorKind::PermissionDenied,
                "the ACL does not grant READ_ACL",
            ))
        }
    }

    /// Sets or replaces the ACL of `ino`; the nine permission bits become its summary (RFC 7530
    /// §6.4.1.2). Acknowledged `local-durable`. Nothing of the ACL is dropped or changed: what
    /// cannot be stored or enforced is refused (PC-41).
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Stale`, `NotPermitted`, `InvalidArgument` or `Unsupported` (an ACL that is
    /// refused, see [`Acl::validate_for`]).
    pub fn setacl(&self, p: &Principal, ino: InodeId, acl: &Acl) -> Result<Attr> {
        self.change_acl(p, ino, Some(acl))
    }

    /// Removes the ACL of `ino`; its current permission bits are authoritative from then on.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Stale`, `NotPermitted`, `NotFound` (no ACL).
    pub fn deleteacl(&self, p: &Principal, ino: InodeId) -> Result<Attr> {
        self.change_acl(p, ino, None)
    }

    fn change_acl(&self, p: &Principal, ino: InodeId, new: Option<&Acl>) -> Result<Attr> {
        let attr = {
            let lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let inode = self.with_view(|v| {
                let inode = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
                if inode.nlink == 0 || v.get(&orphan_key(ino))?.is_some() {
                    return Err(stale(ino));
                }
                // The owner and uid 0 need nothing from the current ACL, so they can replace or
                // remove one that cannot be read (R-2.4c-17).
                let has_acl = if perm::owner_or_root(p, &inode) {
                    v.get(&acl_key(ino))?.is_some()
                } else {
                    let current = get_acl(v, ino, crypto)?;
                    require_acl_write(p, &inode, current.as_ref())?;
                    current.is_some()
                };
                match new {
                    Some(acl) => acl.validate_for(inode.file_type == FileType::Directory)?,
                    None if !has_acl => {
                        return Err(Error::new(ErrorKind::NotFound, "the inode has no ACL"));
                    }
                    None => {}
                }
                Ok(inode)
            })?;
            let low = new.map_or(inode.mode.get() & 0o777, Acl::to_mode);
            let mode = Mode::new(kept_high_bits(p, &inode) | low)?;
            let mut image = inode;
            image.mode = mode;
            image.ctime = self.inner.clock.now();
            bump(&mut image)?;
            let attr = Attr::new(ino, &image);
            self.log(
                &lock,
                match new {
                    Some(acl) => Record::SetAcl(SetAcl {
                        id: ino,
                        inode: image,
                        acl: acl.clone(),
                    }),
                    None => Record::DeleteAcl(DeleteAcl {
                        id: ino,
                        inode: image,
                    }),
                },
            )?;
            attr
        };
        self.make_durable()?;
        Ok(attr)
    }

    /// The subset of `want` that the ACL of `ino`, or without one its mode, grants to `p`. The owner
    /// always holds `READ_ACL` and `WRITE_ACL` (R-2.4c-6). The answer is what the ACL says;
    /// `WRITE_OWNER` and `WRITE_ATTRIBUTES` are reported but give no right of their own.
    ///
    /// # Errors
    ///
    /// `Stale`; engine errors.
    pub fn check_acl_access(&self, p: &Principal, ino: InodeId, want: AceMask) -> Result<AceMask> {
        let (inode, acl) = self.inode_and_acl(ino)?;
        let acl = acl.unwrap_or_else(|| {
            Acl::from_mode(inode.mode.get(), inode.file_type == FileType::Directory)
        });
        let mut granted = perm::decide(p, &inode, &acl).allowed;
        if perm::owner_or_root(p, &inode) {
            granted = granted.union(AceMask::READ_ACL.union(AceMask::WRITE_ACL));
        }
        Ok(want.intersection(granted))
    }
}
