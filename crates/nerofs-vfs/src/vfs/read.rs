// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Metadata reads over any [`ReadTxn`]: the live dataset (overlay over an engine snapshot) and a
//! metadata snapshot (`WP-2.5c`) answer through the same code, with the same checks.

use nerofs_core::id::InodeId;
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::acl::{AceMask, Acl, AclFidelity};
use nerofs_metadata::engine::ReadTxn;
use nerofs_metadata::schema::{
    FileType, InodeRecord, NameUse, XattrNamespace, cookie_range, parse_cookie_key,
    parse_xattr_key, validate_name, xattr_range,
};

use super::ext::{
    EA_BRIDGE_PREFIX, MAX_XATTR_COUNT_PER_INODE, decode_xattr_row, range_bounds, xattr_storage_key,
};
use super::ops::{corrupt, dir_inode, dir_verifier, named_inode, stale};
use super::overlay::{as_ref, decode_cookie_entry, get_acl, get_inode, resolve_dirent};
use super::{Attr, DirEntry, DirPage, MAX_READDIR, perm};
use crate::crypto::DatasetCrypto;

/// What a read needs besides the rows.
#[derive(Clone, Copy)]
pub(super) struct Reader<'a> {
    pub(super) crypto: Option<&'a DatasetCrypto>,
    /// The profile keeps a casefold index.
    pub(super) casefold: bool,
    /// `XattrBridge::Ea` is on.
    pub(super) bridge_ea: bool,
    pub(super) restore_epoch: u32,
}

impl Reader<'_> {
    pub(super) fn attr(&self, ino: InodeId, inode: &InodeRecord) -> Attr {
        Attr::new(ino, inode, self.restore_epoch)
    }

    pub(super) fn lookup<R: ReadTxn>(
        &self,
        r: &R,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
    ) -> Result<Attr> {
        let d = dir_inode(r, dir, self.crypto)?;
        let acl = get_acl(r, dir, self.crypto)?;
        perm::require(
            p,
            &d,
            acl.as_ref(),
            perm::X,
            "search permission denied on the directory",
        )?;
        validate_name(name, NameUse::Lookup)?;
        if name == b"." {
            return Ok(self.attr(dir, &d));
        }
        if name == b".." {
            let parent = d
                .parent
                .ok_or_else(|| corrupt("directory without a parent"))?;
            return Ok(self.attr(parent, &named_inode(r, parent, self.crypto)?));
        }
        let (_stored, e) = resolve_dirent(
            r,
            dir,
            d.domain_id,
            d.key_epoch,
            name,
            self.crypto,
            self.casefold,
        )?
        .ok_or_else(|| Error::new(ErrorKind::NotFound, "no such entry"))?;
        Ok(self.attr(e.child, &named_inode(r, e.child, self.crypto)?))
    }

    pub(super) fn getattr<R: ReadTxn>(&self, r: &R, ino: InodeId) -> Result<Attr> {
        Ok(self.attr(
            ino,
            &get_inode(r, ino, self.crypto)?.ok_or_else(|| stale(ino))?,
        ))
    }

    pub(super) fn access<R: ReadTxn>(
        &self,
        r: &R,
        p: &Principal,
        ino: InodeId,
        requested: AccessMask,
        flags: AccessFlags,
    ) -> Result<AccessMask> {
        let inode = get_inode(r, ino, self.crypto)?.ok_or_else(|| stale(ino))?;
        let acl = get_acl(r, ino, self.crypto)?;
        Ok(perm::access_mask(p, &inode, acl.as_ref(), requested, flags))
    }

    pub(super) fn readlink<R: ReadTxn>(&self, r: &R, ino: InodeId) -> Result<Vec<u8>> {
        let inode = get_inode(r, ino, self.crypto)?.ok_or_else(|| stale(ino))?;
        if inode.file_type != FileType::Symlink {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "readlink of something that is not a symlink",
            ));
        }
        inode
            .target
            .ok_or_else(|| corrupt("symlink inode without a target"))
    }

    pub(super) fn readdir<R: ReadTxn>(
        &self,
        r: &R,
        p: &Principal,
        dir: InodeId,
        cookie: u64,
        verifier: u64,
        limit: u32,
    ) -> Result<DirPage> {
        let d = dir_inode(r, dir, self.crypto)?;
        let acl = get_acl(r, dir, self.crypto)?;
        perm::require(
            p,
            &d,
            acl.as_ref(),
            perm::R,
            "read permission denied on the directory",
        )?;
        if limit == 0 || limit > MAX_READDIR {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                format!("readdir limit must be 1..={MAX_READDIR}"),
            ));
        }
        let expect = dir_verifier(dir, d.btime, self.restore_epoch);
        if cookie != 0 && verifier != 0 && verifier != expect {
            return Err(Error::new(
                ErrorKind::BadCookie,
                "cookie verifier does not belong to this directory",
            ));
        }
        let (start, end) = cookie_range(dir, cookie);
        let take = usize::try_from(limit).unwrap_or(usize::MAX);
        let rows = r.range(as_ref(&start), as_ref(&end), take.saturating_add(1))?;
        let eof = rows.len() <= take;
        let mut entries = Vec::new();
        for (k, val) in rows.into_iter().take(take) {
            let (_, cookie) = parse_cookie_key(&k)?;
            let e = decode_cookie_entry(&val, dir, cookie, d.domain_id, self.crypto)?;
            entries.push(DirEntry {
                name: e.name,
                ino: e.child,
                file_type: e.file_type,
                cookie,
            });
        }
        Ok(DirPage {
            entries,
            eof,
            verifier: expect,
        })
    }

    /// `ns` and `canon_name` are already resolved through the xattr bridge.
    pub(super) fn getxattr<R: ReadTxn>(
        &self,
        r: &R,
        p: &Principal,
        ino: InodeId,
        ns: XattrNamespace,
        canon_name: &[u8],
    ) -> Result<Vec<u8>> {
        let inode = get_inode(r, ino, self.crypto)?.ok_or_else(|| stale(ino))?;
        let acl = get_acl(r, ino, self.crypto)?;
        perm::require_xattr(
            p,
            &inode,
            acl.as_ref(),
            perm::R,
            "read permission denied for getxattr",
        )?;
        let key = xattr_storage_key(ino, &inode, ns, canon_name, self.crypto)?;
        let raw = r
            .get(&key)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "xattr not found"))?;
        let xv = decode_xattr_row(ino, &inode, ns.as_u8(), &raw, self.crypto)?;
        if xv.name != canon_name {
            return Err(corrupt("xattr value name does not match requested name"));
        }
        Ok(xv.value)
    }

    pub(super) fn listxattr<R: ReadTxn>(
        &self,
        r: &R,
        p: &Principal,
        ino: InodeId,
        ns: XattrNamespace,
    ) -> Result<Vec<Vec<u8>>> {
        let inode = get_inode(r, ino, self.crypto)?.ok_or_else(|| stale(ino))?;
        let acl = get_acl(r, ino, self.crypto)?;
        perm::require_xattr(
            p,
            &inode,
            acl.as_ref(),
            perm::R,
            "read permission denied for listxattr",
        )?;
        let range = xattr_range(ino);
        let (s, e) = range_bounds(&range);
        let rows = r.range(s, e, MAX_XATTR_COUNT_PER_INODE.saturating_add(1))?;
        let mut names = Vec::new();
        for (k, raw) in rows {
            let (_, row_ns, _) = parse_xattr_key(&k)?;
            if row_ns == ns.as_u8() {
                let xv = decode_xattr_row(ino, &inode, row_ns, &raw, self.crypto)?;
                names.push(xv.name);
            } else if self.bridge_ea
                && ns == XattrNamespace::User
                && row_ns == XattrNamespace::Ea.as_u8()
            {
                let xv = decode_xattr_row(ino, &inode, row_ns, &raw, self.crypto)?;
                let mut bridged = Vec::with_capacity(EA_BRIDGE_PREFIX.len() + xv.name.len());
                bridged.extend_from_slice(EA_BRIDGE_PREFIX);
                bridged.extend_from_slice(&xv.name);
                names.push(bridged);
            }
        }
        names.sort();
        names.dedup();
        Ok(names)
    }

    pub(super) fn getacl<R: ReadTxn>(
        &self,
        r: &R,
        p: &Principal,
        ino: InodeId,
    ) -> Result<(Acl, AclFidelity)> {
        let inode = get_inode(r, ino, self.crypto)?.ok_or_else(|| stale(ino))?;
        let acl = get_acl(r, ino, self.crypto)?;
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
}
