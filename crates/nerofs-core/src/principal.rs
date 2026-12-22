// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The caller of a VFS operation (`plan/mini-beta/WP-MB3.md`, R-MB3-8, R-MB3-12).
//!
//! A [`Principal`] is what the VFS sees after the protocol adapter has authenticated and mapped
//! the caller (root squash happens in the adapter, so uid 0 here means a real root). It
//! also carries the caller's Windows SIDs as opaque bytes ([`OpaqueSid`]), which ACL evaluation
//! (WP-2.4c) compares with the SIDs of an ACL. A SID never gives uid 0 rights, whatever its value:
//! only the uid decides [`Principal::is_root`]. An [`AccessMask`] is the vocabulary of the VFS
//! `access` query; its bit values are the ones of RFC 1813 `ACCESS3`, but the type is
//! protocol-neutral.

use crate::error::{Error, ErrorKind, Result};

/// Most supplementary groups a [`Principal`] holds.
pub const MAX_GROUPS: usize = 32;

/// Longest [`OpaqueSid`] in bytes: the largest Windows SID (8 + 15 × 4).
pub const MAX_SID_LEN: usize = 68;

/// Most SIDs a [`Principal`] holds.
pub const MAX_SIDS: usize = 64;

/// A security identifier as bytes. They are only compared for equality, never interpreted here.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OpaqueSid(Vec<u8>);

impl OpaqueSid {
    /// A SID of 1 to [`MAX_SID_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for no bytes or more than [`MAX_SID_LEN`].
    pub fn new(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_SID_LEN {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a SID has 1 to 68 bytes",
            ));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// The bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Who calls: effective uid, primary gid, supplementary gids and opaque SIDs.
///
/// A SID never gives uid 0 rights: [`Principal::is_root`] looks only at the uid.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Principal {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    groups_complete: bool,
    sids: Vec<OpaqueSid>,
}

impl Principal {
    /// A principal with at most [`MAX_GROUPS`] supplementary groups and no SIDs.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for more than [`MAX_GROUPS`] groups.
    pub fn new(uid: u32, gid: u32, groups: &[u32]) -> Result<Self> {
        if groups.len() > MAX_GROUPS {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a principal has at most 32 supplementary groups",
            ));
        }
        Ok(Self {
            uid,
            gid,
            groups: groups.to_vec(),
            groups_complete: true,
            sids: Vec::new(),
        })
    }

    /// Uid 0, gid 0, no supplementary groups, no SIDs.
    #[must_use]
    pub const fn root() -> Self {
        Self {
            uid: 0,
            gid: 0,
            groups: Vec::new(),
            groups_complete: true,
            sids: Vec::new(),
        }
    }

    /// The same principal with `sids` in place of its SIDs.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for more than [`MAX_SIDS`] SIDs.
    pub fn with_sids(mut self, sids: Vec<OpaqueSid>) -> Result<Self> {
        if sids.len() > MAX_SIDS {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a principal has at most 64 SIDs",
            ));
        }
        self.sids = sids;
        Ok(self)
    }

    /// The same principal, marked as possibly a member of groups it does not list: AUTH_SYS cuts the
    /// list at 16. An ACL that denies a group then denies this principal too.
    #[must_use]
    pub const fn with_incomplete_groups(mut self) -> Self {
        self.groups_complete = false;
        self
    }

    /// Whether the listed groups are all the groups of the caller.
    #[must_use]
    pub const fn groups_complete(&self) -> bool {
        self.groups_complete
    }

    /// The effective uid.
    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// The primary gid.
    #[must_use]
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// The supplementary gids.
    #[must_use]
    pub fn groups(&self) -> &[u32] {
        &self.groups
    }

    /// Whether this is uid 0.
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.uid == 0
    }

    /// Whether `gid` is the primary or a supplementary group.
    #[must_use]
    pub fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.contains(&gid)
    }

    /// The SIDs.
    #[must_use]
    pub fn sids(&self) -> &[OpaqueSid] {
        &self.sids
    }

    /// Whether `sid` is one of the SIDs (byte equality).
    #[must_use]
    pub fn has_sid(&self, sid: &OpaqueSid) -> bool {
        self.sids.contains(sid)
    }
}

/// A set of access rights of the `access` query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AccessMask(u32);

impl AccessMask {
    /// Read a file, list a directory.
    pub const READ: Self = Self(0x01);
    /// Look a name up in a directory.
    pub const LOOKUP: Self = Self(0x02);
    /// Modify the data of a file or the entries of a directory.
    pub const MODIFY: Self = Self(0x04);
    /// Extend a file or add entries to a directory.
    pub const EXTEND: Self = Self(0x08);
    /// Delete entries of a directory.
    pub const DELETE: Self = Self(0x10);
    /// Execute a file.
    pub const EXECUTE: Self = Self(0x20);
    /// No right.
    pub const NONE: Self = Self(0);
    /// Every right.
    pub const ALL: Self = Self(0x3f);

    /// The mask with exactly these bits; bits above `0x3f` are dropped.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// The bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether every bit of `other` is in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The bits of `self` that are also in `other`.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether no bit is set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Intent flags of the caller of an access-checked VFS call (R-MB3-29). The VFS still performs
/// every check; a flag only says which weaker rule the caller asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AccessFlags(u8);

impl AccessFlags {
    /// No flag: the plain checks.
    pub const NONE: Self = Self(0);
    /// The write and truncate checks pass for the owner of the inode whatever its mode says
    /// (knfsd `NFSD_MAY_OWNER_OVERRIDE`: a client that created a file with mode 0444 through an
    /// open that succeeded locally still writes it). Read, execute and search checks are not
    /// affected.
    pub const OWNER_OVERRIDE: Self = Self(1);

    /// Whether every flag of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_groups_are_bounded() {
        assert!(Principal::new(1, 2, &[3; MAX_GROUPS]).is_ok());
        assert_eq!(
            Principal::new(1, 2, &[3; MAX_GROUPS + 1])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn principal_membership() {
        let p = Principal::new(5, 6, &[7, 8]).unwrap();
        assert!(p.in_group(6) && p.in_group(7) && p.in_group(8));
        assert!(!p.in_group(9));
        assert!(!p.is_root() && Principal::root().is_root());
        assert_eq!((p.uid(), p.gid(), p.groups()), (5, 6, &[7, 8][..]));
    }

    #[test]
    fn sid_length_is_bounded() {
        for len in [1, MAX_SID_LEN] {
            let bytes = vec![7; len];
            assert_eq!(OpaqueSid::new(&bytes).unwrap().as_bytes(), &bytes[..]);
        }
        for len in [0, MAX_SID_LEN + 1] {
            assert_eq!(
                OpaqueSid::new(&vec![7; len]).unwrap_err().kind(),
                ErrorKind::InvalidArgument
            );
        }
        assert_eq!(MAX_SID_LEN, 68);
    }

    #[test]
    fn principal_sids_are_bounded() {
        let sid = OpaqueSid::new(&[1]).unwrap();
        let p = Principal::new(1, 2, &[]).unwrap();
        let full = p.clone().with_sids(vec![sid.clone(); MAX_SIDS]).unwrap();
        assert_eq!(full.sids().len(), 64);
        assert_eq!(
            p.with_sids(vec![sid; MAX_SIDS + 1]).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn principal_sid_membership() {
        let a = OpaqueSid::new(&[1, 2]).unwrap();
        let b = OpaqueSid::new(&[1, 2, 3]).unwrap();
        let plain = Principal::new(5, 6, &[7]).unwrap();
        assert!(plain.sids().is_empty() && !plain.has_sid(&a));
        let p = plain.clone().with_sids(vec![a.clone()]).unwrap();
        assert!(p.has_sid(&a) && !p.has_sid(&b));
        assert!(!p.is_root());
        // Only the SIDs differ.
        assert_ne!(p, plain);
        assert_ne!(p, plain.with_sids(vec![b]).unwrap());
    }

    #[test]
    fn root_has_no_sids() {
        assert!(Principal::root().sids().is_empty());
    }

    #[test]
    fn access_mask_values_are_the_rfc1813_ones() {
        assert_eq!(AccessMask::READ.bits(), 1);
        assert_eq!(AccessMask::LOOKUP.bits(), 2);
        assert_eq!(AccessMask::MODIFY.bits(), 4);
        assert_eq!(AccessMask::EXTEND.bits(), 8);
        assert_eq!(AccessMask::DELETE.bits(), 0x10);
        assert_eq!(AccessMask::EXECUTE.bits(), 0x20);
        assert_eq!(AccessMask::from_bits(0xff), AccessMask::ALL);
        let m = AccessMask::READ.union(AccessMask::EXECUTE);
        assert!(m.contains(AccessMask::READ) && !m.contains(AccessMask::MODIFY));
        assert_eq!(m.intersection(AccessMask::EXECUTE), AccessMask::EXECUTE);
        assert!(AccessMask::NONE.is_empty());
    }
}
