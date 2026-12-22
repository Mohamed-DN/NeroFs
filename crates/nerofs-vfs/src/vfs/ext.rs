// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Extended VFS operations (`WP-2.4a`): special files (`mknod`, `PC-64`), extended attributes
//! (`PC-50`, `T-O4`, domain-encrypted), sparse files (`punch_hole`, `allocate`, `allocated_ranges`,
//! `PC-63`, `PC-65`), and open-unlinked / delete-pending handle lifecycle (`PC-7`).

use std::ops::Bound;

use nerofs_core::id::{Generation, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::acl::Acl;
use nerofs_metadata::engine::ReadTxn;
use nerofs_metadata::schema::{
    FileType, InodeRecord, MAX_XATTR_TOTAL_PER_INODE, MAX_XATTR_VALUE_LEN, Mode, NameUse,
    SmbNameCheck, XattrNamespace, XattrValue, canonical_xattr_name, encrypted_xattr_key,
    is_smb_representable, open_domain_xattr, orphan_key, parse_xattr_key, validate_name, xattr_key,
    xattr_range,
};

use super::ops::{
    bump, check_data_file, corrupt, creation_record, dir_inode, map_state_conflict, next_cookie,
    stale, touch_dir,
};
use super::overlay::{get_acl, live_inode, resolve_dirent};
use super::{Attr, Vfs, perm};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::record::{MAX_FILE_SIZE, NewEntry, PunchHole, Record, RemoveXattr, SetXattr, Setattr};
use crate::state::{
    ByteRange, CloseOutcome, IoMode, LockOwner, OpenId, ProtocolKind, ShareAccess, ShareMode,
};

/// Maximum number of distinct extended attributes allowed on one inode (`T-O4` row/DoS bound).
pub const MAX_XATTR_COUNT_PER_INODE: usize = 256;

/// Special file kind accepted by [`Vfs::mknod`] (`PC-64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialFileKind {
    /// Named pipe (`FIFO`).
    Fifo,
    /// Unix domain socket.
    Socket,
    /// Character device node (gated by `allow_device_nodes` and root caller).
    CharDevice,
    /// Block device node (gated by `allow_device_nodes` and root caller).
    BlockDevice,
}

impl SpecialFileKind {
    const fn to_file_type(self) -> FileType {
        match self {
            Self::Fifo => FileType::Fifo,
            Self::Socket => FileType::Socket,
            Self::CharDevice => FileType::CharDevice,
            Self::BlockDevice => FileType::BlockDevice,
        }
    }

    const fn is_device(self) -> bool {
        matches!(self, Self::CharDevice | Self::BlockDevice)
    }
}

/// Flags controlling [`Vfs::setxattr`] create/replace semantics (`PC-50`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SetXattrFlags {
    /// Create or overwrite the attribute.
    #[default]
    Default,
    /// Fail with [`ErrorKind::AlreadyExists`] if the attribute already exists.
    Create,
    /// Fail with [`ErrorKind::NotFound`] if the attribute does not exist.
    Replace,
}

/// Policy for [`Vfs::allocate`] / preallocation (`PC-65`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PreallocPolicy {
    /// Extend the file with sparse holes without reserving physical blocks.
    #[default]
    BestEffort,
    /// Refuse preallocation with [`ErrorKind::Unsupported`] because physical reservation is absent.
    Strict,
}

/// Controls bridging SMB `Ea` xattrs under `user.nerofs.ea.<NAME>` (`PC-50`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XattrBridge {
    /// Keep namespaces completely isolated.
    #[default]
    Off,
    /// Map `user.nerofs.ea.<NAME>` onto [`XattrNamespace::Ea`] (case-folded ASCII upper-case).
    Ea,
}

const EA_BRIDGE_PREFIX: &[u8] = b"nerofs.ea.";

fn resolve_xattr_target(
    bridge: XattrBridge,
    ns: XattrNamespace,
    raw_name: &[u8],
) -> Result<(XattrNamespace, Vec<u8>)> {
    if bridge == XattrBridge::Ea
        && ns == XattrNamespace::User
        && let Some(tail) = raw_name.strip_prefix(EA_BRIDGE_PREFIX)
    {
        return Ok((
            XattrNamespace::Ea,
            canonical_xattr_name(XattrNamespace::Ea, tail)?,
        ));
    }
    Ok((ns, canonical_xattr_name(ns, raw_name)?))
}

fn xattr_storage_key(
    ino: InodeId,
    inode: &InodeRecord,
    ns: XattrNamespace,
    canon_name: &[u8],
    crypto: Option<&DatasetCrypto>,
) -> Result<Vec<u8>> {
    if let Some(c) = crypto {
        let sub = c.domain_subkeys(inode.domain_id, inode.key_epoch)?;
        Ok(encrypted_xattr_key(ino, ns.as_u8(), &sub.name, canon_name))
    } else {
        xattr_key(ino, ns.as_u8(), canon_name)
    }
}

fn decode_xattr_row(
    ino: InodeId,
    inode: &InodeRecord,
    ns_byte: u8,
    raw: &[u8],
    crypto: Option<&DatasetCrypto>,
) -> Result<XattrValue> {
    let plain = if let Some(c) = crypto {
        let sub = c.domain_subkeys(inode.domain_id, inode.key_epoch)?;
        let (_ep, p) = open_domain_xattr(
            &sub.data,
            c.dataset_id(),
            inode.domain_id,
            ino,
            ns_byte,
            raw,
        )?;
        if _ep != inode.key_epoch {
            return Err(corrupt("xattr envelope key epoch does not match inode"));
        }
        p
    } else {
        raw.to_vec()
    };
    XattrValue::decode(&plain)
}

fn range_bounds(b: &(Bound<Vec<u8>>, Bound<Vec<u8>>)) -> (Bound<&[u8]>, Bound<&[u8]>) {
    let s = match &b.0 {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    };
    let e = match &b.1 {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    };
    (s, e)
}

fn require_xattr_write_rights(p: &Principal, inode: &InodeRecord, acl: Option<&Acl>) -> Result<()> {
    if inode.file_type == FileType::Symlink {
        if !perm::owner_or_root(p, inode) {
            return Err(Error::new(
                ErrorKind::NotPermitted,
                "only owner or root may modify symlink xattrs",
            ));
        }
        Ok(())
    } else {
        perm::require_xattr(
            p,
            inode,
            acl,
            perm::W,
            "write permission denied for xattr mutation",
        )
    }
}

impl<E, D, S> Vfs<E, D, S>
where
    E: nerofs_metadata::engine::MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    /// Creates a special file (`FIFO`, `Socket`, or gated `CharDevice`/`BlockDevice`, `PC-64`).
    ///
    /// Character and block devices require `VfsOptions::allow_device_nodes = true` and a root
    /// caller (`NotPermitted` otherwise).
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Stale`, `NotADirectory`, `PermissionDenied`, `NotPermitted`, name errors,
    /// `InvalidArgument`, `AlreadyExists`, `NoSpace`.
    pub fn mknod(
        &self,
        p: &Principal,
        dir: InodeId,
        name: &[u8],
        kind: SpecialFileKind,
        mode: u32,
        rdev: Option<u64>,
    ) -> Result<Attr> {
        if kind.is_device() && !self.inner.options.allow_device_nodes {
            return Err(Error::new(
                ErrorKind::NotPermitted,
                "device nodes are disabled by policy (PC-64)",
            ));
        }
        if kind.is_device() && !p.is_root() {
            return Err(Error::new(
                ErrorKind::NotPermitted,
                "only root may create device nodes (PC-64)",
            ));
        }
        if !kind.is_device() && rdev.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "rdev is only valid for character and block devices",
            ));
        }
        let attr = {
            let mut lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let (parent, parent_acl) = self.with_view(|v| {
                let parent = dir_inode(v, dir, crypto)?;
                let parent_acl = get_acl(v, dir, crypto)?;
                perm::require(
                    p,
                    &parent,
                    parent_acl.as_ref(),
                    perm::X,
                    "search permission denied on the directory",
                )?;
                validate_name(name, NameUse::NewName)?;
                if self.profile().rejects_windows_illegal()
                    && let SmbNameCheck::Unrepresentable(reason) = is_smb_representable(name)
                {
                    return Err(Error::new(
                        ErrorKind::InvalidArgument,
                        format!("name is not allowed in windows profile (PC-16): {reason:?}"),
                    ));
                }
                Mode::new(mode)?;
                let casefold = self.profile().uses_casefold();
                if resolve_dirent(
                    v,
                    dir,
                    parent.domain_id,
                    parent.key_epoch,
                    name,
                    crypto,
                    casefold,
                )?
                .is_some()
                {
                    return Err(Error::new(ErrorKind::AlreadyExists, "entry exists"));
                }
                perm::require_add(
                    p,
                    &parent,
                    parent_acl.as_ref(),
                    kind.to_file_type(),
                    "write permission denied on the directory",
                )?;
                Ok((parent, parent_acl))
            })?;
            let id = self.alloc_id(&mut lock)?;
            let now = self.inner.clock.now();
            let child = InodeRecord {
                file_type: kind.to_file_type(),
                mode: Mode::new(mode)?,
                uid: p.uid(),
                gid: p.gid(),
                size: 0,
                nlink: 1,
                generation: Generation::INITIAL,
                change: 1,
                parent: None,
                atime: now,
                mtime: now,
                ctime: now,
                btime: now,
                domain_id: parent.domain_id,
                key_epoch: parent.key_epoch,
                target: None,
                target_encrypted: false,
                label: None,
                object_locator: false,
                create_verifier: None,
                rdev: if kind.is_device() {
                    Some(rdev.unwrap_or(0))
                } else {
                    None
                },
            };
            let mut parent_inode = parent;
            touch_dir(&mut parent_inode, now, 1, 0)?;
            let cookie = next_cookie(&parent_inode)?;
            let entry = NewEntry {
                parent: dir,
                name: name.to_vec(),
                child: id,
                child_inode: child.clone(),
                parent_inode,
                cookie,
            };
            self.log(&lock, creation_record(entry, parent_acl.as_ref())?)?;
            Attr::new(id, &child)
        };
        self.make_durable()?;
        Ok(attr)
    }

    /// Sets an extended attribute (`PC-50`, `T-O4`, domain-encrypted on encrypted datasets).
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Stale`, `PermissionDenied`, `InvalidArgument`, `FileTooLarge` (> 64 KiB value
    /// or > 256 KiB total per inode), `AlreadyExists` (`Create`), `NotFound` (`Replace`).
    pub fn setxattr(
        &self,
        p: &Principal,
        ino: InodeId,
        ns: XattrNamespace,
        name: &[u8],
        value: &[u8],
        flags: SetXattrFlags,
    ) -> Result<()> {
        if value.len() > MAX_XATTR_VALUE_LEN {
            return Err(Error::new(
                ErrorKind::FileTooLarge,
                "xattr value exceeds 64 KiB (T-O4)",
            ));
        }
        let (ns, canon_name) = resolve_xattr_target(self.inner.options.xattr_bridge, ns, name)?;
        {
            let lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let inode = self.with_view(|v| {
                let inode = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
                if inode.nlink == 0 || v.get(&orphan_key(ino))?.is_some() {
                    return Err(stale(ino));
                }
                let acl = get_acl(v, ino, crypto)?;
                require_xattr_write_rights(p, &inode, acl.as_ref())?;
                let target_key = xattr_storage_key(ino, &inode, ns, &canon_name, crypto)?;
                let range = xattr_range(ino);
                let (s, e) = range_bounds(&range);
                let rows = v.range(s, e, MAX_XATTR_COUNT_PER_INODE.saturating_add(1))?;
                let row_count = rows.len();
                let mut existed = false;
                let mut other_bytes = 0usize;
                for (k, raw) in rows {
                    let (_, row_ns, _) = parse_xattr_key(&k)?;
                    let xv = decode_xattr_row(ino, &inode, row_ns, &raw, crypto)?;
                    if k == target_key {
                        existed = true;
                    } else {
                        other_bytes = other_bytes
                            .saturating_add(xv.name.len())
                            .saturating_add(xv.value.len());
                    }
                }
                match flags {
                    SetXattrFlags::Create if existed => {
                        return Err(Error::new(ErrorKind::AlreadyExists, "xattr already exists"));
                    }
                    SetXattrFlags::Replace if !existed => {
                        return Err(Error::new(ErrorKind::NotFound, "xattr does not exist"));
                    }
                    _ => {}
                }
                if !existed && row_count >= MAX_XATTR_COUNT_PER_INODE {
                    return Err(Error::new(
                        ErrorKind::FileTooLarge,
                        "inode extended attribute count exceeds limit (T-O4)",
                    ));
                }
                let new_total = other_bytes
                    .saturating_add(canon_name.len())
                    .saturating_add(value.len());
                if new_total > MAX_XATTR_TOTAL_PER_INODE {
                    return Err(Error::new(
                        ErrorKind::FileTooLarge,
                        "total xattr bytes per inode exceed 256 KiB (T-O4)",
                    ));
                }
                Ok(inode)
            })?;
            let now = self.inner.clock.now();
            let mut image = inode;
            image.ctime = now;
            bump(&mut image)?;
            self.log(
                &lock,
                Record::SetXattr(SetXattr {
                    id: ino,
                    ns,
                    name: canon_name,
                    value: value.to_vec(),
                    inode: image,
                }),
            )?;
        }
        self.make_durable()?;
        Ok(())
    }

    /// Reads an extended attribute value (`PC-50`).
    ///
    /// # Errors
    ///
    /// `Stale`, `PermissionDenied`, `InvalidArgument`, `NotFound`.
    pub fn getxattr(
        &self,
        p: &Principal,
        ino: InodeId,
        ns: XattrNamespace,
        name: &[u8],
    ) -> Result<Vec<u8>> {
        let (ns, canon_name) = resolve_xattr_target(self.inner.options.xattr_bridge, ns, name)?;
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| {
            let inode = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
            let acl = get_acl(v, ino, crypto)?;
            perm::require_xattr(
                p,
                &inode,
                acl.as_ref(),
                perm::R,
                "read permission denied for getxattr",
            )?;
            let key = xattr_storage_key(ino, &inode, ns, &canon_name, crypto)?;
            let raw = v
                .get(&key)?
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "xattr not found"))?;
            let xv = decode_xattr_row(ino, &inode, ns.as_u8(), &raw, crypto)?;
            if xv.name != canon_name {
                return Err(corrupt("xattr value name does not match requested name"));
            }
            Ok(xv.value)
        })
    }

    /// Lists canonical extended attribute names belonging to `ns` on `ino` (`PC-50`).
    ///
    /// When [`XattrBridge::Ea`] is enabled and `ns == XattrNamespace::User`, `Ea` attributes are
    /// also included with the `nerofs.ea.` prefix.
    ///
    /// # Errors
    ///
    /// `Stale`, `PermissionDenied`, engine or decryption errors.
    pub fn listxattr(
        &self,
        p: &Principal,
        ino: InodeId,
        ns: XattrNamespace,
    ) -> Result<Vec<Vec<u8>>> {
        let crypto = self.inner.crypto.as_deref();
        let bridge_ea = self.inner.options.xattr_bridge == XattrBridge::Ea;
        self.with_view(|v| {
            let inode = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
            let acl = get_acl(v, ino, crypto)?;
            perm::require_xattr(
                p,
                &inode,
                acl.as_ref(),
                perm::R,
                "read permission denied for listxattr",
            )?;
            let range = xattr_range(ino);
            let (s, e) = range_bounds(&range);
            let rows = v.range(s, e, MAX_XATTR_COUNT_PER_INODE.saturating_add(1))?;
            let mut names = Vec::new();
            for (k, raw) in rows {
                let (_, row_ns, _) = parse_xattr_key(&k)?;
                if row_ns == ns.as_u8() {
                    let xv = decode_xattr_row(ino, &inode, row_ns, &raw, crypto)?;
                    names.push(xv.name);
                } else if bridge_ea
                    && ns == XattrNamespace::User
                    && row_ns == XattrNamespace::Ea.as_u8()
                {
                    let xv = decode_xattr_row(ino, &inode, row_ns, &raw, crypto)?;
                    let mut bridged = Vec::with_capacity(EA_BRIDGE_PREFIX.len() + xv.name.len());
                    bridged.extend_from_slice(EA_BRIDGE_PREFIX);
                    bridged.extend_from_slice(&xv.name);
                    names.push(bridged);
                }
            }
            names.sort();
            names.dedup();
            Ok(names)
        })
    }

    /// Removes an extended attribute (`PC-50`).
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Stale`, `PermissionDenied`, `InvalidArgument`, `NotFound`.
    pub fn removexattr(
        &self,
        p: &Principal,
        ino: InodeId,
        ns: XattrNamespace,
        name: &[u8],
    ) -> Result<()> {
        let (ns, canon_name) = resolve_xattr_target(self.inner.options.xattr_bridge, ns, name)?;
        {
            let lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let inode = self.with_view(|v| {
                let inode = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
                if inode.nlink == 0 || v.get(&orphan_key(ino))?.is_some() {
                    return Err(stale(ino));
                }
                let acl = get_acl(v, ino, crypto)?;
                require_xattr_write_rights(p, &inode, acl.as_ref())?;
                let key = xattr_storage_key(ino, &inode, ns, &canon_name, crypto)?;
                if v.get(&key)?.is_none() {
                    return Err(Error::new(ErrorKind::NotFound, "xattr not found"));
                }
                Ok(inode)
            })?;
            let now = self.inner.clock.now();
            let mut image = inode;
            image.ctime = now;
            bump(&mut image)?;
            self.log(
                &lock,
                Record::RemoveXattr(RemoveXattr {
                    id: ino,
                    ns,
                    name: canon_name,
                    inode: image,
                }),
            )?;
        }
        self.make_durable()?;
        Ok(())
    }

    /// Punches a sparse hole `[offset, offset + len)` without changing logical file size (`PC-63`).
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `Stale`, `IsADirectory`, `InvalidArgument`, `PermissionDenied`, `FileTooLarge`.
    pub fn punch_hole(&self, p: &Principal, ino: InodeId, offset: u64, len: u64) -> Result<Attr> {
        if len == 0 {
            return self.getattr(ino);
        }
        if offset
            .checked_add(len)
            .is_none_or(|end| end > MAX_FILE_SIZE)
        {
            return Err(Error::new(
                ErrorKind::FileTooLarge,
                "punch_hole range exceeds MAX_FILE_SIZE",
            ));
        }
        let attr = {
            let lock = self.begin()?;
            let crypto = self.inner.crypto.as_deref();
            let inode = self.with_view(|v| {
                let inode = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
                check_data_file(&inode, "punch_hole")?;
                let acl = get_acl(v, ino, crypto)?;
                perm::require(p, &inode, acl.as_ref(), perm::W, "write permission denied")?;
                Ok(inode)
            })?;
            self.inner.data.check_edit(ino, inode.size)?;
            self.inner
                .state
                .check_io(
                    ino,
                    ByteRange::bounded(offset, len),
                    IoMode::Write,
                    None,
                    None,
                    ProtocolKind::NfsV3,
                )
                .map_err(|c| map_state_conflict(&c))?;
            let now = self.inner.clock.now();
            let mut image = inode;
            image.mtime = now;
            image.ctime = now;
            if !p.is_root() {
                image.mode = Mode::new(image.mode.get() & !perm::SETID)?;
            }
            bump(&mut image)?;
            self.log(
                &lock,
                Record::PunchHole(PunchHole {
                    id: ino,
                    offset,
                    len,
                    inode: image.clone(),
                }),
            )?;
            Attr::new(ino, &image)
        };
        self.make_durable()?;
        Ok(attr)
    }

    /// Extends/preallocates a regular file per [`VfsOptions::prealloc_policy`] (`PC-65`).
    ///
    /// # Errors
    ///
    /// `Unsupported` when `PreallocPolicy::Strict`; otherwise as [`Vfs::setattr`].
    pub fn allocate(&self, p: &Principal, ino: InodeId, offset: u64, len: u64) -> Result<Attr> {
        if self.inner.options.prealloc_policy == PreallocPolicy::Strict {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "strict preallocation is not supported without physical block reservation (PC-65)",
            ));
        }
        if len == 0 {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "allocate length must be non-zero",
            ));
        }
        let end = offset
            .checked_add(len)
            .filter(|&e| e <= MAX_FILE_SIZE)
            .ok_or_else(|| Error::new(ErrorKind::FileTooLarge, "allocate range too large"))?;
        let (attr, extended) = {
            let lock = self.begin()?;
            let (inode, acl) = self.inode_and_acl(ino)?;
            check_data_file(&inode, "allocate")?;
            perm::require(p, &inode, acl.as_ref(), perm::W, "write permission denied")?;
            if end > self.max_file_size() {
                return Err(Error::new(
                    ErrorKind::FileTooLarge,
                    "allocate range exceeds maximum file size",
                ));
            }
            if end <= inode.size {
                (Attr::new(ino, &inode), false)
            } else {
                self.inner
                    .state
                    .check_io(
                        ino,
                        ByteRange::unbounded(inode.size),
                        IoMode::Truncate,
                        None,
                        None,
                        ProtocolKind::NfsV3,
                    )
                    .map_err(|c| map_state_conflict(&c))?;
                let now = self.inner.clock.now();
                let mut image = inode;
                image.size = end;
                image.mtime = now;
                image.ctime = now;
                if !p.is_root() {
                    image.mode = Mode::new(image.mode.get() & !perm::SETID)?;
                }
                bump(&mut image)?;
                self.log(
                    &lock,
                    Record::Setattr(Setattr {
                        id: ino,
                        inode: image.clone(),
                        size_changed: true,
                    }),
                )?;
                (Attr::new(ino, &image), true)
            }
        };
        if extended {
            self.make_durable()?;
        }
        Ok(attr)
    }

    /// Returns coalesced non-hole allocated byte ranges `(offset, len)` for `ino` (`PC-63`).
    ///
    /// Applies pending overlay edits only when `applied_lsn < last_lsn`, avoiding an unconditional
    /// global checkpoint when the data plane is already caught up.
    ///
    /// # Errors
    ///
    /// `Stale`, `PermissionDenied`, `IsADirectory`, `InvalidArgument`, `Io`.
    pub fn allocated_ranges(&self, p: &Principal, ino: InodeId) -> Result<Vec<(u64, u64)>> {
        let crypto = self.inner.crypto.as_deref();
        let inode = self.with_view(|v| {
            let inode = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
            check_data_file(&inode, "allocated_ranges")?;
            let acl = get_acl(v, ino, crypto)?;
            perm::require(
                p,
                &inode,
                acl.as_ref(),
                perm::R,
                "read permission denied for allocated_ranges",
            )?;
            Ok(inode)
        })?;
        let _ = inode;
        if !self.inner.failures.any() && self.applied_lsn()? < self.last_lsn() {
            self.make_durable()?;
            self.run_checkpoint(false)?;
        }
        self.inner.data.allocated_ranges(ino).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                stale(ino)
            } else {
                e
            }
        })
    }

    /// Registers an open handle on a live regular file (`PC-7`, `PC-32`).
    ///
    /// Serialized under the mutation lock (`mutation -> overlay -> StateManager`) so concurrent
    /// `unlink` cannot delete the inode between liveness validation and open registration.
    ///
    /// Every requested access is checked. `DELETE` needs the `DELETE` right of the ACL, or without an
    /// ACL ownership or uid 0; what the parent directory would allow is not looked at. A handle
    /// without access blocks no read, write or delete of others, whatever `share_mode` says; it still
    /// counts as an open (`PC-7`, R-2.4c-15).
    ///
    /// # Errors
    ///
    /// `Stale`, `IsADirectory`, `InvalidArgument`, `PermissionDenied` (no right, share violation or
    /// delete-pending), `NoSpace`.
    pub fn open_handle(
        &self,
        p: &Principal,
        ino: InodeId,
        owner: LockOwner,
        access: ShareAccess,
        share_mode: ShareMode,
    ) -> Result<OpenId> {
        let _lock = self.lock_mutation()?;
        let crypto = self.inner.crypto.as_deref();
        self.with_view(|v| {
            let inode = live_inode(v, ino, crypto)?.ok_or_else(|| stale(ino))?;
            check_data_file(&inode, "open")?;
            if inode.nlink == 0 || v.get(&orphan_key(ino))?.is_some() {
                return Err(stale(ino));
            }
            let acl = get_acl(v, ino, crypto)?;
            if access.contains(ShareAccess::READ) {
                perm::require(
                    p,
                    &inode,
                    acl.as_ref(),
                    perm::R,
                    "read permission denied on open",
                )?;
            }
            if access.contains(ShareAccess::WRITE) {
                perm::require(
                    p,
                    &inode,
                    acl.as_ref(),
                    perm::W,
                    "write permission denied on open",
                )?;
            }
            if access.contains(ShareAccess::DELETE) {
                perm::require_delete_self(
                    p,
                    &inode,
                    acl.as_ref(),
                    "delete permission denied on open",
                )?;
            }
            let share_mode = if access == ShareAccess::NONE {
                ShareMode::ALL
            } else {
                share_mode
            };
            self.inner.state.open_file(ino, owner, access, share_mode)
        })
    }

    /// Sets or clears SMB delete-pending disposition on an open handle (`PC-7`).
    ///
    /// While delete-pending, new opens of the inode are refused with `PermissionDenied`.
    ///
    /// # Errors
    ///
    /// `NotFound` if the open id does not exist; `PermissionDenied` if it was opened without
    /// [`ShareAccess::DELETE`].
    pub fn set_delete_pending(&self, open_id: OpenId, pending: bool) -> Result<InodeId> {
        self.inner.state.set_delete_pending(open_id, pending)
    }

    /// Closes an open handle (`PC-7`). If this was the last handle on an orphaned inode (`Z ‖ ino`),
    /// logs `Record::ReclaimOrphan` durably and releases the `GcHolds` open-unlinked pin.
    ///
    /// # Errors
    ///
    /// `NotFound`, `ReadOnly`, or journal/engine errors during orphan reclamation.
    pub fn close_handle(&self, open_id: OpenId) -> Result<CloseOutcome> {
        let outcome = self.inner.state.close_open_outcome(open_id)?;
        if outcome.remaining_opens == 0 {
            let mut reclaimed = false;
            {
                let lock = self.begin()?;
                // Re-check under `mutation` (valid lock order: mutation -> state leaf lock).
                if self.inner.state.open_count(outcome.inode) == 0 {
                    let crypto = self.inner.crypto.as_deref();
                    let (is_orphan, live) = self.with_view(|v| {
                        Ok((
                            v.get(&orphan_key(outcome.inode))?.is_some(),
                            live_inode(v, outcome.inode, crypto)?.is_some(),
                        ))
                    })?;
                    // No record may touch a sealed domain: its orphans go with the purge.
                    if is_orphan && live {
                        self.log(&lock, Record::ReclaimOrphan { id: outcome.inode })?;
                    }
                    reclaimed = is_orphan;
                }
            }
            if reclaimed {
                self.make_durable()?;
                if let Some(holds) = self.inner.data.gc_holds() {
                    holds.remove_open_unlinked(outcome.inode);
                }
            }
        }
        Ok(outcome)
    }
}
