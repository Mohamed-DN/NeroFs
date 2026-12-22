// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Canonical NFSv4 ACL model (`WP-2.4c`, `PC-40`, `PC-41`, `PC-43`, `T-O3`): strict v1 codec stored
//! under metadata key `A ‖ ino`, first-match evaluation, mode synchronization (RFC 7530 §6.3.2 and
//! §6.4.1), inheritance (§6.4.3.1) and the structural Windows ACE conversion.
//!
//! Wire v1, big-endian: `version(1)=1 | flags(1) | ace_count(2) | reserved(4)=0 | ace*`, each ACE
//! `ace_type(1) | ace_flags(4) | ace_mask(4) | who_kind(1) | who_payload`. The payload is empty for
//! the special identifiers, a `u32` for uid and gid, and `len(1) | bytes` for a SID.

use nerofs_core::error::{Error, ErrorKind, Result};
use nerofs_core::principal::{MAX_SID_LEN, OpaqueSid, Principal};

use crate::schema::{Reader, corrupt};

/// Most ACEs one ACL holds (`T-O3`).
pub const MAX_ACL_ACES: usize = 128;
/// Largest accepted encoded ACL in bytes (`T-O3`).
pub const MAX_ACL_BYTES: usize = 65_536;

const ACL_VERSION: u8 = 1;
const ACL_HEADER_LEN: usize = 8;
const ACE_FIXED_LEN: usize = 10;
/// Most ACEs a chmod adds: deny and allow for `OWNER@` and `GROUP@`, allow for `EVERYONE@`. Over
/// several chmods one older `OWNER@` DENY can stay as well (R-2.4c-4). That still fits: at most 61
/// inheritable ACEs give a child at most 122, and 122 + 5 + 1 is 128.
const MAX_MODE_ACES: usize = 5;

// The count bound implies the byte bound, so `encode` needs no size check.
const _: () =
    assert!(ACL_HEADER_LEN + MAX_ACL_ACES * (ACE_FIXED_LEN + 1 + MAX_SID_LEN) <= MAX_ACL_BYTES);

const WHO_OWNER: u8 = 0;
const WHO_GROUP: u8 = 1;
const WHO_EVERYONE: u8 = 2;
const WHO_UID: u8 = 3;
const WHO_GID: u8 = 4;
const WHO_SID: u8 = 5;
const WHO_CREATOR_OWNER: u8 = 6;
const WHO_CREATOR_GROUP: u8 = 7;

/// Binary form of `S-1-1-0` (Everyone).
const SID_EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
/// Binary form of `S-1-3-0` (Creator Owner).
const SID_CREATOR_OWNER: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
/// Binary form of `S-1-3-1` (Creator Group).
const SID_CREATOR_GROUP: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0];

/// Common start of the binary forms of `S-1-3-2` to `S-1-3-4`.
const SID_CREATOR_PREFIX: [u8; 8] = [1, 1, 0, 0, 0, 0, 0, 3];

/// Whether `sid` is `S-1-3-2`, `S-1-3-3` (Creator Owner/Group Server) or `S-1-3-4` (Owner Rights).
/// Windows gives them a meaning beyond identity that is not enforced here, so an ACE for them is
/// refused instead of stored as a SID nobody holds (PC-41).
fn has_unsupported_meaning(sid: &OpaqueSid) -> bool {
    sid.as_bytes()
        .strip_prefix(SID_CREATOR_PREFIX.as_slice())
        .is_some_and(|rid| matches!(rid, [2..=4, 0, 0, 0]))
}

/// The who of a SID that has its own kind (R-2.4c-1).
fn well_known_who(sid: &OpaqueSid) -> Option<AceWho> {
    let bytes = sid.as_bytes();
    if bytes == SID_EVERYONE.as_slice() {
        Some(AceWho::Everyone)
    } else if bytes == SID_CREATOR_OWNER.as_slice() {
        Some(AceWho::CreatorOwner)
    } else if bytes == SID_CREATOR_GROUP.as_slice() {
        Some(AceWho::CreatorGroup)
    } else {
        None
    }
}

/// The set operations shared by the bit-set types.
macro_rules! bit_set {
    ($name:ident, $repr:ty) => {
        impl $name {
            /// The set with exactly these bits; `None` if an unknown bit is set.
            #[must_use]
            pub const fn from_bits(bits: $repr) -> Option<Self> {
                if bits & !Self::ALL.0 == 0 {
                    Some(Self(bits))
                } else {
                    None
                }
            }

            /// The bits.
            #[must_use]
            pub const fn bits(self) -> $repr {
                self.0
            }

            /// Whether every bit of `other` is in `self`.
            #[must_use]
            pub const fn contains(self, other: Self) -> bool {
                self.0 & other.0 == other.0
            }

            /// Whether `self` and `other` have a common bit.
            #[must_use]
            pub const fn intersects(self, other: Self) -> bool {
                self.0 & other.0 != 0
            }

            /// The bits of `self` or `other`.
            #[must_use]
            pub const fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }

            /// The bits of `self` that are also in `other`.
            #[must_use]
            pub const fn intersection(self, other: Self) -> Self {
                Self(self.0 & other.0)
            }

            /// The bits of `self` that are not in `other`.
            #[must_use]
            pub const fn difference(self, other: Self) -> Self {
                Self(self.0 & !other.0)
            }

            /// Whether no bit is set.
            #[must_use]
            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }
        }
    };
}

/// ACE type (RFC 7530 §6.2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AceType {
    /// Grants the rights of the mask.
    Allow = 0,
    /// Refuses the rights of the mask.
    Deny = 1,
    /// Logs access attempts; never affects access.
    Audit = 2,
    /// Raises an alarm on access attempts; never affects access.
    Alarm = 3,
}

impl AceType {
    /// Stored byte representation (`0..=3`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a stored ACE type byte.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for unknown values.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            0 => Ok(Self::Allow),
            1 => Ok(Self::Deny),
            2 => Ok(Self::Audit),
            3 => Ok(Self::Alarm),
            _ => Err(corrupt("unknown ACE type")),
        }
    }

    const fn decides_access(self) -> bool {
        matches!(self, Self::Allow | Self::Deny)
    }
}

/// ACE flags (RFC 7530 §6.2.1.4, plus `INHERITED` of RFC 5661).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AceFlags(u32);

impl AceFlags {
    /// New non-directories inherit the ACE.
    pub const FILE_INHERIT: Self = Self(0x01);
    /// New directories inherit the ACE.
    pub const DIRECTORY_INHERIT: Self = Self(0x02);
    /// Inheritance stops at the new directory.
    pub const NO_PROPAGATE_INHERIT: Self = Self(0x04);
    /// The ACE does not apply to the directory that holds it.
    pub const INHERIT_ONLY: Self = Self(0x08);
    /// Audit and alarm: report successful accesses.
    pub const SUCCESSFUL_ACCESS: Self = Self(0x10);
    /// Audit and alarm: report failed accesses.
    pub const FAILED_ACCESS: Self = Self(0x20);
    /// The who is a group.
    pub const IDENTIFIER_GROUP: Self = Self(0x40);
    /// The ACE came from the parent directory.
    pub const INHERITED: Self = Self(0x80);
    /// No flag.
    pub const NONE: Self = Self(0);
    /// Every known flag.
    pub const ALL: Self = Self(0xFF);

    const INHERITABLE: Self = Self(0x03);
    const INHERIT_MODIFIERS: Self = Self(0x0C);
    const INHERIT_CONTROL: Self = Self(0x0F);
    const ACCESS_REPORT: Self = Self(0x30);
}

bit_set!(AceFlags, u32);

/// ACE access mask (RFC 7530 §6.2.1.3; the bit positions are the Windows ones).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AceMask(u32);

impl AceMask {
    /// Read the data of a file.
    pub const READ_DATA: Self = Self(0x01);
    /// List a directory (alias of [`AceMask::READ_DATA`]).
    pub const LIST_DIRECTORY: Self = Self::READ_DATA;
    /// Write the data of a file.
    pub const WRITE_DATA: Self = Self(0x02);
    /// Add a file to a directory (alias of [`AceMask::WRITE_DATA`]).
    pub const ADD_FILE: Self = Self::WRITE_DATA;
    /// Append to a file.
    pub const APPEND_DATA: Self = Self(0x04);
    /// Add a subdirectory to a directory (alias of [`AceMask::APPEND_DATA`]).
    pub const ADD_SUBDIRECTORY: Self = Self::APPEND_DATA;
    /// Read named attributes.
    pub const READ_NAMED_ATTRS: Self = Self(0x08);
    /// Write named attributes.
    pub const WRITE_NAMED_ATTRS: Self = Self(0x10);
    /// Execute a file, search a directory.
    pub const EXECUTE: Self = Self(0x20);
    /// Delete an entry of a directory.
    pub const DELETE_CHILD: Self = Self(0x40);
    /// Read basic attributes.
    pub const READ_ATTRIBUTES: Self = Self(0x80);
    /// Write basic attributes.
    pub const WRITE_ATTRIBUTES: Self = Self(0x100);
    /// Delete the object itself.
    pub const DELETE: Self = Self(0x1_0000);
    /// Read the ACL.
    pub const READ_ACL: Self = Self(0x2_0000);
    /// Write the ACL.
    pub const WRITE_ACL: Self = Self(0x4_0000);
    /// Change the owner and the owning group.
    pub const WRITE_OWNER: Self = Self(0x8_0000);
    /// Use the object for synchronization; stored, never interpreted.
    pub const SYNCHRONIZE: Self = Self(0x10_0000);
    /// No right.
    pub const NONE: Self = Self(0);
    /// Every known right.
    pub const ALL: Self = Self(0x001F_01FF);

    /// The rights a mode controls; chmod rewrites exactly these.
    const MODE_RIGHTS: Self = Self(0x67);
    /// Both rights the mode write bit stands for.
    const WRITE_BOTH: Self = Self(0x06);
}

bit_set!(AceMask, u32);

/// Whom an ACE applies to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AceWho {
    /// `OWNER@`: the owner of the object.
    Owner,
    /// `GROUP@`: members of the owning group of the object.
    Group,
    /// `EVERYONE@`: every principal, owner and group included.
    Everyone,
    /// One uid.
    Uid(u32),
    /// Members of one gid.
    Gid(u32),
    /// Holders of one opaque SID.
    Sid(OpaqueSid),
    /// Placeholder replaced by the uid of a new child; matches nobody.
    CreatorOwner,
    /// Placeholder replaced by the gid of a new child; matches nobody.
    CreatorGroup,
}

/// One access control entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ace {
    /// Allow, deny, audit or alarm.
    pub ace_type: AceType,
    /// Inheritance, audit and identifier flags.
    pub flags: AceFlags,
    /// The rights the ACE speaks about.
    pub mask: AceMask,
    /// Whom it applies to.
    pub who: AceWho,
}

impl Ace {
    /// The per-ACE part of R-2.4c-1.
    fn validate(&self) -> Result<(), AclRefusalReason> {
        if self.flags.intersects(AceFlags::ACCESS_REPORT) && self.ace_type.decides_access() {
            return Err(AclRefusalReason::ReportFlagOnAccessAce);
        }
        if self.flags.intersects(AceFlags::INHERIT_MODIFIERS)
            && !self.flags.intersects(AceFlags::INHERITABLE)
        {
            return Err(AclRefusalReason::InheritModifierAlone);
        }
        if self.flags.contains(AceFlags::IDENTIFIER_GROUP) != matches!(self.who, AceWho::Gid(_)) {
            return Err(AclRefusalReason::IdentifierGroupMismatch);
        }
        if let AceWho::Sid(sid) = &self.who {
            if well_known_who(sid).is_some() {
                return Err(AclRefusalReason::WellKnownSid);
            }
            if has_unsupported_meaning(sid) {
                return Err(AclRefusalReason::UnsupportedSid);
            }
        }
        Ok(())
    }

    /// Whether this ACE takes part in access decisions on the object that holds it (R-2.4c-3).
    const fn is_effective(&self) -> bool {
        self.ace_type.decides_access()
            && !self.flags.contains(AceFlags::INHERIT_ONLY)
            && !matches!(self.who, AceWho::CreatorOwner | AceWho::CreatorGroup)
    }

    /// Whether this ACE speaks about `p`. A DENY also matches where the server cannot tell: a group
    /// when the list of groups may be cut, a SID when the caller has none (R-2.4c-14).
    fn matches(&self, p: &Principal, owner: u32, group: u32) -> bool {
        let is_deny = self.ace_type == AceType::Deny;
        let member = |gid| p.in_group(gid) || (is_deny && !p.groups_complete());
        match &self.who {
            AceWho::Owner => p.uid() == owner,
            AceWho::Group => member(group),
            AceWho::Everyone => true,
            AceWho::Uid(uid) => p.uid() == *uid,
            AceWho::Gid(gid) => member(*gid),
            AceWho::Sid(sid) => p.has_sid(sid) || (is_deny && p.sids().is_empty()),
            AceWho::CreatorOwner | AceWho::CreatorGroup => false,
        }
    }

    /// Whether this ACE grants something to a named principal on the object that holds it.
    const fn is_named_grant(&self) -> bool {
        self.is_effective()
            && matches!(self.ace_type, AceType::Allow)
            && matches!(self.who, AceWho::Uid(_) | AceWho::Gid(_) | AceWho::Sid(_))
    }

    /// Appends this ACE with `mask` as what it says about the object itself; what children inherit
    /// stays as it was.
    fn push_with_own_mask(&self, mask: AceMask, out: &mut Vec<Self>) {
        if self.flags.intersects(AceFlags::INHERITABLE) {
            out.push(Self {
                flags: self.flags.union(AceFlags::INHERIT_ONLY),
                ..self.clone()
            });
        }
        if !mask.is_empty() {
            out.push(Self {
                flags: self.flags.difference(AceFlags::INHERIT_CONTROL),
                mask,
                ..self.clone()
            });
        }
    }

    /// Whether chmod has to change this ACE (R-2.4c-4).
    const fn is_changed_by_chmod(&self) -> bool {
        self.is_effective()
            && matches!(self.who, AceWho::Owner | AceWho::Group | AceWho::Everyone)
            && self.mask.intersects(AceMask::MODE_RIGHTS)
    }
}

/// ACL-wide flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AclFlags(u8);

impl AclFlags {
    /// No flag.
    pub const NONE: Self = Self(0);
    /// An explicit Windows null DACL: everything is allowed to everyone (`PC-40`).
    pub const NULL_DACL: Self = Self(1);
    /// Every known flag.
    pub const ALL: Self = Self(1);
}

bit_set!(AclFlags, u8);

/// The result of evaluating an ACL for one principal. Bits in neither set are undecided, which
/// denies them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AclDecision {
    /// Rights an ALLOW ACE decided.
    pub allowed: AceMask,
    /// Rights a DENY ACE decided.
    pub denied: AceMask,
}

/// How faithfully an ACL is represented (`PC-41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AclFidelity {
    /// Round trips unchanged.
    Exact,
    /// A derived view, never used for enforcement.
    Approximated,
    /// Cannot be represented; refused, never silently reduced.
    Refused(AclRefusalReason),
}

/// Why an ACL or ACE is refused (R-2.4c-1, R-2.4c-2, `PC-41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AclRefusalReason {
    /// More than [`MAX_ACL_ACES`] ACEs.
    TooManyAces,
    /// A null DACL that also has ACEs.
    NullDaclWithAces,
    /// A success or failure report flag on an allow or deny ACE.
    ReportFlagOnAccessAce,
    /// Inherit-only or no-propagate without file or directory inheritance.
    InheritModifierAlone,
    /// The identifier-group flag missing on a gid ACE or present on another one.
    IdentifierGroupMismatch,
    /// A SID stored as opaque although it has its own who kind.
    WellKnownSid,
    /// A Windows SID with a special meaning that is not enforced: `S-1-3-2`, `S-1-3-3`, `S-1-3-4`.
    UnsupportedSid,
    /// A SID that is empty or longer than the bound.
    InvalidSid,
    /// An inheritance flag on an object that is not a directory.
    InheritanceOnNonDirectory,
    /// So many inheritable ACEs that the ACL of a new child could outgrow the bound.
    TooManyInheritableAces,
    /// A Windows object, callback, mandatory-label or unknown ACE type.
    UnsupportedAceType,
    /// A Windows ACE flag without an NFSv4 counterpart.
    UnsupportedAceFlags,
    /// Generic rights, `ACCESS_SYSTEM_SECURITY`, `MAXIMUM_ALLOWED` or unknown mask bits.
    UnsupportedMaskBits,
    /// The who has no SID without identity mapping (`PC-42`, Phase 3).
    IdentityMappingRequired,
}

impl AclRefusalReason {
    /// Stable human-readable description.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooManyAces => "ACL has more than 128 ACEs",
            Self::NullDaclWithAces => "null DACL has ACEs",
            Self::ReportFlagOnAccessAce => "audit flag on an allow or deny ACE",
            Self::InheritModifierAlone => "inherit-only or no-propagate flag without inheritance",
            Self::IdentifierGroupMismatch => "identifier-group flag does not match the ACE who",
            Self::WellKnownSid => "well-known SID stored as an opaque SID",
            Self::UnsupportedSid => "SID has a special meaning that is not supported",
            Self::InvalidSid => "SID length is out of range",
            Self::InheritanceOnNonDirectory => "inheritance flag on a non-directory",
            Self::TooManyInheritableAces => "ACL has too many inheritable ACEs",
            Self::UnsupportedAceType => "ACE type is not supported",
            Self::UnsupportedAceFlags => "ACE flags are not supported",
            Self::UnsupportedMaskBits => "ACE mask bits are not supported",
            Self::IdentityMappingRequired => "ACE who needs identity mapping",
        }
    }

    const fn error_kind(self) -> ErrorKind {
        match self {
            Self::TooManyAces
            | Self::NullDaclWithAces
            | Self::ReportFlagOnAccessAce
            | Self::InheritModifierAlone
            | Self::IdentifierGroupMismatch
            | Self::WellKnownSid
            | Self::InvalidSid
            | Self::TooManyInheritableAces => ErrorKind::InvalidArgument,
            // RFC 7530 §6.2.1.4.1 asks for NFS4ERR_ATTRNOTSUPP on a non-directory.
            Self::InheritanceOnNonDirectory
            | Self::UnsupportedSid
            | Self::UnsupportedAceType
            | Self::UnsupportedAceFlags
            | Self::UnsupportedMaskBits
            | Self::IdentityMappingRequired => ErrorKind::Unsupported,
        }
    }
}

impl From<AclRefusalReason> for Error {
    fn from(reason: AclRefusalReason) -> Self {
        Self::new(reason.error_kind(), reason.as_str())
    }
}

/// Appends an ACE without flags, unless its mask is empty.
fn push_ace(out: &mut Vec<Ace>, ace_type: AceType, who: AceWho, mask: AceMask) {
    if !mask.is_empty() {
        out.push(Ace {
            ace_type,
            flags: AceFlags::NONE,
            mask,
            who,
        });
    }
}

/// The rights of one mode class; only the low three bits of `rwx` count.
const fn class_rights(rwx: u32, is_dir: bool) -> AceMask {
    let mut mask = AceMask::NONE;
    if rwx & 4 != 0 {
        mask = mask.union(AceMask::READ_DATA);
    }
    if rwx & 2 != 0 {
        mask = mask.union(AceMask::WRITE_BOTH);
        if is_dir {
            mask = mask.union(AceMask::DELETE_CHILD);
        }
    }
    if rwx & 1 != 0 {
        mask = mask.union(AceMask::EXECUTE);
    }
    mask
}

/// Puts `kept` between the `OWNER@` ACEs and the `GROUP@`/`EVERYONE@` ACEs of `mode`. The DENY ACEs
/// keep a class from picking up the rights of a later one, as POSIX class selection requires.
fn around_mode_aces(mode: u32, is_dir: bool, kept: Vec<Ace>) -> Vec<Ace> {
    let user = class_rights(mode >> 6, is_dir);
    let group = class_rights(mode >> 3, is_dir);
    let other = class_rights(mode, is_dir);
    let user_deny = group.union(other).difference(user);
    let group_deny = other.difference(group);
    let mut out = Vec::with_capacity(kept.len().saturating_add(MAX_MODE_ACES));
    push_ace(&mut out, AceType::Deny, AceWho::Owner, user_deny);
    push_ace(&mut out, AceType::Allow, AceWho::Owner, user);
    out.extend(kept);
    push_ace(&mut out, AceType::Deny, AceWho::Group, group_deny);
    push_ace(&mut out, AceType::Allow, AceWho::Group, group);
    push_ace(&mut out, AceType::Allow, AceWho::Everyone, other);
    out
}

/// An ordered NFSv4 access control list. Every value satisfies [`Acl::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acl {
    flags: AclFlags,
    aces: Vec<Ace>,
}

impl Acl {
    /// An ACL with these ACEs, kept in this order.
    ///
    /// # Errors
    ///
    /// The error of the [`AclRefusalReason`] if [`Acl::validate`] refuses it.
    pub fn new(aces: Vec<Ace>) -> Result<Self> {
        let acl = Self {
            flags: AclFlags::NONE,
            aces,
        };
        acl.validate()?;
        Ok(acl)
    }

    /// The explicit Windows null DACL: everything is allowed to everyone.
    #[must_use]
    pub const fn null_dacl() -> Self {
        Self {
            flags: AclFlags::NULL_DACL,
            aces: Vec::new(),
        }
    }

    /// The ACL without ACEs: nothing is allowed to anyone but uid 0.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            flags: AclFlags::NONE,
            aces: Vec::new(),
        }
    }

    /// The ACL-wide flags.
    #[must_use]
    pub const fn flags(&self) -> AclFlags {
        self.flags
    }

    /// The ACEs in evaluation order.
    #[must_use]
    pub fn aces(&self) -> &[Ace] {
        &self.aces
    }

    /// Whether this is the null DACL.
    #[must_use]
    pub const fn is_null_dacl(&self) -> bool {
        self.flags.contains(AclFlags::NULL_DACL)
    }

    /// Whether this is a storable ACL (R-2.4c-1).
    ///
    /// # Errors
    ///
    /// The first [`AclRefusalReason`] found.
    pub fn validate(&self) -> Result<(), AclRefusalReason> {
        if self.aces.len() > MAX_ACL_ACES {
            return Err(AclRefusalReason::TooManyAces);
        }
        if self.is_null_dacl() && !self.aces.is_empty() {
            return Err(AclRefusalReason::NullDaclWithAces);
        }
        self.aces.iter().try_for_each(Ace::validate)
    }

    /// Whether this ACL may be set on a directory or non-directory (R-2.4c-2); includes
    /// [`Acl::validate`].
    ///
    /// # Errors
    ///
    /// The first [`AclRefusalReason`] found.
    pub fn validate_for(&self, is_dir: bool) -> Result<(), AclRefusalReason> {
        self.validate()?;
        let inheritable = self
            .aces
            .iter()
            .filter(|ace| ace.flags.intersects(AceFlags::INHERITABLE))
            .count();
        if !is_dir && inheritable > 0 {
            return Err(AclRefusalReason::InheritanceOnNonDirectory);
        }
        // A child directory gets at most two ACEs for each, and the chmod of the create adds five.
        if inheritable.saturating_mul(2).saturating_add(MAX_MODE_ACES) > MAX_ACL_ACES {
            return Err(AclRefusalReason::TooManyInheritableAces);
        }
        Ok(())
    }

    /// Encodes the ACL as wire v1.
    ///
    /// # Errors
    ///
    /// The error of the [`AclRefusalReason`] if [`Acl::validate`] refuses the ACL.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let count = u16::try_from(self.aces.len()).map_err(|_| AclRefusalReason::TooManyAces)?;
        let mut out = vec![ACL_VERSION, self.flags.bits()];
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(&[0; 4]);
        for ace in &self.aces {
            out.push(ace.ace_type.as_u8());
            out.extend_from_slice(&ace.flags.bits().to_be_bytes());
            out.extend_from_slice(&ace.mask.bits().to_be_bytes());
            match &ace.who {
                AceWho::Owner => out.push(WHO_OWNER),
                AceWho::Group => out.push(WHO_GROUP),
                AceWho::Everyone => out.push(WHO_EVERYONE),
                AceWho::Uid(uid) => {
                    out.push(WHO_UID);
                    out.extend_from_slice(&uid.to_be_bytes());
                }
                AceWho::Gid(gid) => {
                    out.push(WHO_GID);
                    out.extend_from_slice(&gid.to_be_bytes());
                }
                AceWho::Sid(sid) => {
                    let bytes = sid.as_bytes();
                    let len =
                        u8::try_from(bytes.len()).map_err(|_| AclRefusalReason::InvalidSid)?;
                    out.push(WHO_SID);
                    out.push(len);
                    out.extend_from_slice(bytes);
                }
                AceWho::CreatorOwner => out.push(WHO_CREATOR_OWNER),
                AceWho::CreatorGroup => out.push(WHO_CREATOR_GROUP),
            }
        }
        Ok(out)
    }

    /// Strictly decodes wire v1; every accepted input is the encoding of the result.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for an unknown version; [`ErrorKind::Corrupt`] for wrong
    /// length, unknown values or bits, non-zero reserved bytes, more than [`MAX_ACL_BYTES`] bytes
    /// and everything [`Acl::validate`] refuses.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ACL_BYTES {
            return Err(corrupt("ACL is longer than 65536 bytes"));
        }
        let mut r = Reader::new(bytes, "ACL is truncated or has trailing bytes");
        let ver = r.u8()?;
        if ver != ACL_VERSION {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                format!("unsupported ACL version {ver}"),
            ));
        }
        let flags = AclFlags::from_bits(r.u8()?).ok_or_else(|| corrupt("unknown ACL flags"))?;
        let count = usize::from(r.u16()?);
        if count > MAX_ACL_ACES {
            return Err(corrupt(AclRefusalReason::TooManyAces.as_str()));
        }
        let reserved = r.take::<4>()?;
        if reserved != [0u8; 4] {
            return Err(corrupt("ACL reserved bytes are not zero"));
        }
        let mut aces = Vec::with_capacity(count);
        for _ in 0..count {
            aces.push(decode_ace(&mut r)?);
        }
        r.finish()?;
        let acl = Self { flags, aces };
        acl.validate().map_err(|reason| corrupt(reason.as_str()))?;
        Ok(acl)
    }

    /// Decides every right for `p` on an object of `owner` and `group` (R-2.4c-3): the first
    /// effective ACE that mentions a bit decides it.
    #[must_use]
    pub fn decide(&self, p: &Principal, owner: u32, group: u32, is_dir: bool) -> AclDecision {
        if self.is_null_dacl() {
            return AclDecision {
                allowed: AceMask::ALL,
                denied: AceMask::NONE,
            };
        }
        if p.is_root() {
            let executable = is_dir
                || self.aces.iter().any(|ace| {
                    ace.is_effective()
                        && ace.ace_type == AceType::Allow
                        && ace.mask.contains(AceMask::EXECUTE)
                });
            let denied = if executable {
                AceMask::NONE
            } else {
                AceMask::EXECUTE
            };
            return AclDecision {
                allowed: AceMask::ALL.difference(denied),
                denied,
            };
        }
        self.first_match(|ace| ace.matches(p, owner, group))
    }

    /// First-match evaluation over the effective ACEs that `applies` selects.
    fn first_match(&self, applies: impl Fn(&Ace) -> bool) -> AclDecision {
        let mut decision = AclDecision::default();
        for ace in &self.aces {
            if !ace.is_effective() || !applies(ace) {
                continue;
            }
            let decided = decision.allowed.union(decision.denied);
            let new = ace.mask.difference(decided);
            if ace.ace_type == AceType::Allow {
                decision.allowed = decision.allowed.union(new);
            } else {
                decision.denied = decision.denied.union(new);
            }
        }
        decision
    }

    /// Whether `p` holds every right of `want`; see [`Acl::decide`].
    #[must_use]
    pub fn evaluate(
        &self,
        p: &Principal,
        owner: u32,
        group: u32,
        is_dir: bool,
        want: AceMask,
    ) -> bool {
        self.decide(p, owner, group, is_dir).allowed.contains(want)
    }

    /// The ACL equivalent to the low nine bits of `mode`. Everyone may also read attributes and the
    /// ACL, and the owner may write them.
    #[must_use]
    pub fn from_mode(mode: u32, is_dir: bool) -> Self {
        // Separate ACEs, so that a chmod of the result yields `from_mode` of the new mode.
        let base = vec![
            Ace {
                ace_type: AceType::Allow,
                flags: AceFlags::NONE,
                mask: AceMask::WRITE_ATTRIBUTES.union(AceMask::WRITE_ACL),
                who: AceWho::Owner,
            },
            Ace {
                ace_type: AceType::Allow,
                flags: AceFlags::NONE,
                mask: AceMask::READ_ATTRIBUTES
                    .union(AceMask::READ_ACL)
                    .union(AceMask::SYNCHRONIZE),
                who: AceWho::Everyone,
            },
        ];
        Self {
            flags: AclFlags::NONE,
            aces: around_mode_aces(mode, is_dir, base),
        }
    }

    /// The low nine mode bits this ACL stands for (RFC 7530 §6.3.2). Named principals do not count.
    #[must_use]
    pub fn to_mode(&self) -> u32 {
        if self.is_null_dacl() {
            return 0o777;
        }
        let class = |who: &AceWho| {
            let allowed = self
                .first_match(|ace| ace.who == AceWho::Everyone || ace.who == *who)
                .allowed;
            let mut rwx = 0u32;
            if allowed.contains(AceMask::READ_DATA) {
                rwx |= 4;
            }
            if allowed.contains(AceMask::WRITE_BOTH) {
                rwx |= 2;
            }
            if allowed.contains(AceMask::EXECUTE) {
                rwx |= 1;
            }
            rwx
        };
        (class(&AceWho::Owner) << 6) | (class(&AceWho::Group) << 3) | class(&AceWho::Everyone)
    }

    /// The ACL after a chmod to the low nine bits of `mode` (R-2.4c-4, RFC 7530 §6.4.1.1). Only
    /// effective `OWNER@`, `GROUP@` and `EVERYONE@` ACEs change; what children inherit does not.
    ///
    /// The rights of named principals are not revoked, and one chmod never brings a named ALLOW ACE
    /// to life that an earlier special DENY ACE overrides: rights behind an `EVERYONE@` DENY are
    /// dropped from it (they had no effect for anyone), and an `OWNER@` or `GROUP@` DENY in front of
    /// it stays for the rights the new mode does not give that class. A mode that does give the class
    /// such a right removes the DENY for good, so a later chmod leaves the named grant in force.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the result has more than [`MAX_ACL_ACES`] ACEs.
    pub fn apply_chmod(&self, mode: u32, is_dir: bool) -> Result<Self> {
        if self.is_null_dacl() {
            return Ok(Self::from_mode(mode, is_dir));
        }
        let mut live = Vec::with_capacity(self.aces.len());
        let mut denied_to_all = AceMask::NONE;
        for ace in &self.aces {
            if ace.is_changed_by_chmod()
                && ace.who == AceWho::Everyone
                && ace.ace_type == AceType::Deny
            {
                denied_to_all = denied_to_all.union(ace.mask.intersection(AceMask::MODE_RIGHTS));
            }
            if ace.is_named_grant() && ace.mask.intersects(denied_to_all) {
                ace.push_with_own_mask(ace.mask.difference(denied_to_all), &mut live);
            } else {
                live.push(ace.clone());
            }
        }
        let user = class_rights(mode >> 6, is_dir);
        let group = class_rights(mode >> 3, is_dir);
        // What the new front ACEs decide for the owner needs no older DENY.
        let user_decided = user.union(group).union(class_rights(mode, is_dir));
        let mut kept = Vec::with_capacity(live.len());
        for (at, ace) in live.iter().enumerate() {
            if !ace.is_changed_by_chmod() {
                kept.push(ace.clone());
                continue;
            }
            let settled = match (&ace.who, ace.ace_type) {
                (AceWho::Owner, AceType::Deny) => user_decided,
                (AceWho::Group, AceType::Deny) => group,
                _ => AceMask::ALL,
            };
            let granted_behind = live
                .iter()
                .skip(at)
                .filter(|a| a.is_named_grant())
                .fold(AceMask::NONE, |m, a| m.union(a.mask));
            let still_denied = AceMask::MODE_RIGHTS
                .intersection(granted_behind)
                .difference(settled);
            let mask = ace
                .mask
                .intersection(still_denied)
                .union(ace.mask.difference(AceMask::MODE_RIGHTS));
            ace.push_with_own_mask(mask, &mut kept);
        }
        Self::new(around_mode_aces(mode, is_dir, kept))
    }

    /// The ACL a new child of a directory with this ACL inherits (`PC-43`, RFC 7530 §6.4.3.1), or
    /// `None` when no ACE is inherited.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the result has more than [`MAX_ACL_ACES`] ACEs, which
    /// [`Acl::validate_for`] on the parent rules out.
    pub fn inherit_for_child(
        &self,
        child_is_dir: bool,
        child_uid: u32,
        child_gid: u32,
    ) -> Result<Option<Self>> {
        let applies_to_child = if child_is_dir {
            AceFlags::DIRECTORY_INHERIT
        } else {
            AceFlags::FILE_INHERIT
        };
        let mut out = Vec::new();
        for ace in &self.aces {
            if !ace.flags.intersects(AceFlags::INHERITABLE) {
                continue;
            }
            if ace.flags.contains(applies_to_child) {
                let mut flags = ace
                    .flags
                    .difference(AceFlags::INHERIT_CONTROL)
                    .union(AceFlags::INHERITED);
                let who = match &ace.who {
                    AceWho::CreatorOwner => AceWho::Uid(child_uid),
                    AceWho::CreatorGroup => {
                        flags = flags.union(AceFlags::IDENTIFIER_GROUP);
                        AceWho::Gid(child_gid)
                    }
                    other => other.clone(),
                };
                out.push(Ace {
                    ace_type: ace.ace_type,
                    flags,
                    mask: ace.mask,
                    who,
                });
            }
            if child_is_dir && !ace.flags.contains(AceFlags::NO_PROPAGATE_INHERIT) {
                out.push(Ace {
                    flags: ace
                        .flags
                        .union(AceFlags::INHERIT_ONLY)
                        .union(AceFlags::INHERITED),
                    ..ace.clone()
                });
            }
        }
        if out.is_empty() {
            return Ok(None);
        }
        Self::new(out).map(Some)
    }

    /// The view of an inode without an ACL (R-2.4c-10): derived from the mode, never stored or
    /// enforced.
    #[must_use]
    pub fn mode_view(mode: u32, is_dir: bool) -> (Self, AclFidelity) {
        (Self::from_mode(mode, is_dir), AclFidelity::Approximated)
    }
}

fn decode_ace(r: &mut Reader<'_>) -> Result<Ace> {
    let ace_type = AceType::from_u8(r.u8()?)?;
    let flags = AceFlags::from_bits(r.u32()?).ok_or_else(|| corrupt("unknown ACE flags"))?;
    let mask = AceMask::from_bits(r.u32()?).ok_or_else(|| corrupt("unknown ACE mask bits"))?;
    let who = match r.u8()? {
        WHO_OWNER => AceWho::Owner,
        WHO_GROUP => AceWho::Group,
        WHO_EVERYONE => AceWho::Everyone,
        WHO_UID => AceWho::Uid(r.u32()?),
        WHO_GID => AceWho::Gid(r.u32()?),
        WHO_SID => {
            let len = usize::from(r.u8()?);
            let sid = OpaqueSid::new(r.take_slice(len)?)
                .map_err(|_| corrupt(AclRefusalReason::InvalidSid.as_str()))?;
            AceWho::Sid(sid)
        }
        WHO_CREATOR_OWNER => AceWho::CreatorOwner,
        WHO_CREATOR_GROUP => AceWho::CreatorGroup,
        _ => return Err(corrupt("unknown ACE who kind")),
    };
    Ok(Ace {
        ace_type,
        flags,
        mask,
        who,
    })
}

/// Windows ACE flag bits and their NFSv4 counterparts; `0x20` has none.
const WINDOWS_FLAGS: [(u8, AceFlags); 7] = [
    (0x01, AceFlags::FILE_INHERIT),
    (0x02, AceFlags::DIRECTORY_INHERIT),
    (0x04, AceFlags::NO_PROPAGATE_INHERIT),
    (0x08, AceFlags::INHERIT_ONLY),
    (0x10, AceFlags::INHERITED),
    (0x40, AceFlags::SUCCESSFUL_ACCESS),
    (0x80, AceFlags::FAILED_ACCESS),
];

/// The fields of a Windows ACE (`PC-41`); the security descriptor codec belongs to the adapter.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WindowsAce {
    /// `AceType` of the ACE header.
    pub ace_type: u8,
    /// `AceFlags` of the ACE header.
    pub ace_flags: u8,
    /// Access mask.
    pub mask: u32,
    /// Trustee in binary form.
    pub sid: OpaqueSid,
}

impl WindowsAce {
    /// Converts to the canonical form. An accepted ACE converts back unchanged.
    ///
    /// # Errors
    ///
    /// The [`AclRefusalReason`] when the ACE has no exact canonical form.
    pub fn to_nfs4(&self) -> Result<Ace, AclRefusalReason> {
        let ace_type =
            AceType::from_u8(self.ace_type).map_err(|_| AclRefusalReason::UnsupportedAceType)?;
        let mut flags = AceFlags::NONE;
        let mut unknown = self.ace_flags;
        for (windows, nfs4) in WINDOWS_FLAGS {
            if self.ace_flags & windows != 0 {
                flags = flags.union(nfs4);
                unknown &= !windows;
            }
        }
        if unknown != 0 {
            return Err(AclRefusalReason::UnsupportedAceFlags);
        }
        let mask = AceMask::from_bits(self.mask).ok_or(AclRefusalReason::UnsupportedMaskBits)?;
        let who = well_known_who(&self.sid).unwrap_or_else(|| AceWho::Sid(self.sid.clone()));
        let ace = Ace {
            ace_type,
            flags,
            mask,
            who,
        };
        ace.validate()?;
        Ok(ace)
    }

    /// Converts from the canonical form. An accepted ACE converts back unchanged.
    ///
    /// # Errors
    ///
    /// [`AclRefusalReason::IdentityMappingRequired`] for owner, group, uid and gid ACEs, or the
    /// reason why `ace` is not in canonical form.
    pub fn from_nfs4(ace: &Ace) -> Result<Self, AclRefusalReason> {
        ace.validate()?;
        let sid = match &ace.who {
            AceWho::Owner | AceWho::Group | AceWho::Uid(_) | AceWho::Gid(_) => {
                return Err(AclRefusalReason::IdentityMappingRequired);
            }
            AceWho::Everyone => well_known_sid(&SID_EVERYONE)?,
            AceWho::CreatorOwner => well_known_sid(&SID_CREATOR_OWNER)?,
            AceWho::CreatorGroup => well_known_sid(&SID_CREATOR_GROUP)?,
            AceWho::Sid(sid) => sid.clone(),
        };
        let mut ace_flags = 0u8;
        for (windows, nfs4) in WINDOWS_FLAGS {
            if ace.flags.contains(nfs4) {
                ace_flags |= windows;
            }
        }
        Ok(Self {
            ace_type: ace.ace_type.as_u8(),
            ace_flags,
            mask: ace.mask.bits(),
            sid,
        })
    }
}

fn well_known_sid(bytes: &[u8]) -> Result<OpaqueSid, AclRefusalReason> {
    OpaqueSid::new(bytes).map_err(|_| AclRefusalReason::InvalidSid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: u32 = 10;
    const GROUP: u32 = 20;
    /// `S-1-5-32-544`, `BUILTIN\Administrators`.
    const SID_ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];

    fn ace(ace_type: AceType, flags: u32, mask: AceMask, who: AceWho) -> Ace {
        Ace {
            ace_type,
            flags: AceFlags::from_bits(flags).unwrap(),
            mask,
            who,
        }
    }

    fn allow(who: AceWho, mask: AceMask) -> Ace {
        ace(AceType::Allow, 0, mask, who)
    }

    fn deny(who: AceWho, mask: AceMask) -> Ace {
        ace(AceType::Deny, 0, mask, who)
    }

    fn sid(bytes: &[u8]) -> OpaqueSid {
        OpaqueSid::new(bytes).unwrap()
    }

    fn user(uid: u32, gid: u32, groups: &[u32]) -> Principal {
        Principal::new(uid, gid, groups).unwrap()
    }

    fn golden() -> (Acl, Vec<u8>) {
        let audit_who = AceWho::Sid(sid(&[1, 2, 3]));
        let acl = Acl::new(vec![
            allow(AceWho::Owner, AceMask::READ_DATA),
            ace(AceType::Deny, 0x40, AceMask::WRITE_DATA, AceWho::Gid(7)),
            ace(AceType::Audit, 0x10, AceMask::SYNCHRONIZE, audit_who),
        ])
        .unwrap();
        #[rustfmt::skip]
        let bytes = vec![
            1, 0, 0, 3, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 1, 0,
            1, 0, 0, 0, 0x40, 0, 0, 0, 2, 4, 0, 0, 0, 7,
            2, 0, 0, 0, 0x10, 0, 0x10, 0, 0, 5, 3, 1, 2, 3,
        ];
        (acl, bytes)
    }

    fn decode_kind(bytes: &[u8]) -> ErrorKind {
        Acl::decode(bytes).unwrap_err().kind()
    }

    #[test]
    fn golden_bytes() {
        let (acl, bytes) = golden();
        assert_eq!(acl.encode().unwrap(), bytes);
        assert_eq!(Acl::decode(&bytes).unwrap(), acl);

        let empty: [u8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(Acl::empty().encode().unwrap(), empty);
        assert_eq!(Acl::decode(&empty).unwrap(), Acl::empty());
        let null: [u8; 8] = [1, 1, 0, 0, 0, 0, 0, 0];
        assert_eq!(Acl::null_dacl().encode().unwrap(), null);
        assert!(Acl::decode(&null).unwrap().is_null_dacl());

        let kinds: [(u8, AceWho, &[u8]); 5] = [
            (1, AceWho::Group, &[]),
            (2, AceWho::Everyone, &[]),
            (3, AceWho::Uid(0x0102_0304), &[1, 2, 3, 4]),
            (6, AceWho::CreatorOwner, &[]),
            (7, AceWho::CreatorGroup, &[]),
        ];
        for (kind, who, payload) in kinds {
            let acl = Acl::new(vec![ace(AceType::Alarm, 0, AceMask::ALL, who)]).unwrap();
            let mut want: Vec<u8> = vec![1, 0, 0, 1, 0, 0, 0, 0];
            want.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0x1F, 0x01, 0xFF, kind]);
            want.extend_from_slice(payload);
            assert_eq!(acl.encode().unwrap(), want);
            assert_eq!(Acl::decode(&want).unwrap(), acl);
        }
    }

    #[test]
    fn sids_with_an_unenforced_meaning_are_refused() {
        for rid in 2..=4 {
            let sid = sid(&[1, 1, 0, 0, 0, 0, 0, 3, rid, 0, 0, 0]);
            let refused = Acl::new(vec![allow(AceWho::Sid(sid.clone()), AceMask::ALL)]);
            assert_eq!(refused.unwrap_err().kind(), ErrorKind::Unsupported);
            let win = WindowsAce {
                ace_type: 0,
                ace_flags: 0,
                mask: 1,
                sid,
            };
            assert_eq!(win.to_nfs4(), Err(AclRefusalReason::UnsupportedSid));
        }
    }

    /// R-2.4c-4: chmod never brings an overridden named grant to life, and does not grow the ACL.
    #[test]
    fn chmod_never_revives_a_named_grant() {
        let w = AceMask::WRITE_DATA.union(AceMask::APPEND_DATA);
        let named = allow(AceWho::Uid(5), w.union(AceMask::READ_DATA));
        let member = user(5, GROUP, &[]);
        let stranger = user(5, 99, &[]);
        let owner = user(5, 99, &[]);
        for (who, p, owner_uid, keeps) in [
            (AceWho::Everyone, &stranger, OWNER, 0o002),
            (AceWho::Group, &member, OWNER, 0o020),
            (AceWho::Owner, &owner, 5, 0o200),
        ] {
            let acl = Acl::new(vec![deny(who, w), named.clone()]).unwrap();
            assert!(!acl.evaluate(p, owner_uid, GROUP, false, AceMask::WRITE_DATA));
            for mode in 0..=0o777 {
                let after = acl.apply_chmod(mode, false).unwrap();
                assert_eq!(after.to_mode(), mode);
                assert_eq!(after.apply_chmod(mode, false).unwrap(), after);
                if mode & keeps == 0 {
                    assert!(
                        !after.evaluate(p, owner_uid, GROUP, false, AceMask::WRITE_DATA),
                        "{mode:o}"
                    );
                }
            }
            let mut acl = acl;
            for mode in [0o604, 0o600, 0o044, 0o044, 0o077, 0o000, 0o640, 0o777].repeat(20) {
                acl = acl.apply_chmod(mode, false).unwrap();
                assert!(acl.aces().len() <= 7, "{acl:?}");
            }
        }
    }

    #[test]
    fn decode_refuses_every_corruption() {
        let (_, good) = golden();
        for (at, value) in [
            (1, 2),     // unknown ACL flag
            (1, 1),     // null DACL with ACEs
            (2, 0xFF),  // count above the bound
            (3, 2),     // trailing ACE
            (3, 4),     // missing ACE
            (4, 1),     // reserved
            (7, 1),     // reserved
            (8, 4),     // ACE type
            (9, 1),     // unknown flag bit
            (11, 1),    // unknown flag bit
            (12, 0x04), // no-propagate alone
            (12, 0x08), // inherit-only alone
            (12, 0x10), // report flag on allow
            (12, 0x20), // report flag on allow
            (12, 0x40), // identifier-group on OWNER@
            (13, 1),    // unknown mask bit
            (15, 2),    // unknown mask bit
            (17, 8),    // who kind
            (22, 0),    // gid without identifier-group
            (42, 0),    // empty SID
            (42, 2),    // trailing byte
            (42, 4),    // truncated SID
        ] {
            let mut bad = good.clone();
            bad[at] = value;
            assert_eq!(decode_kind(&bad), ErrorKind::Corrupt, "byte {at} = {value}");
        }
        for len in 0..good.len() {
            assert_eq!(
                decode_kind(&good[..len]),
                ErrorKind::Corrupt,
                "length {len}"
            );
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(decode_kind(&long), ErrorKind::Corrupt);
        for version in [0, 2, 0xFF] {
            let mut bad = good.clone();
            bad[0] = version;
            assert_eq!(decode_kind(&bad), ErrorKind::UnsupportedFormat);
        }

        // One SID ACE with a payload of our choice.
        let with_sid = |payload: &[u8]| -> Vec<u8> {
            let mut out = vec![1, 0, 0, 1, 0, 0, 0, 0];
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 5]);
            out.push(u8::try_from(payload.len()).unwrap());
            out.extend_from_slice(payload);
            out
        };
        assert!(Acl::decode(&with_sid(&[9; MAX_SID_LEN])).is_ok());
        let too_long = with_sid(&[9; MAX_SID_LEN + 1]);
        assert_eq!(decode_kind(&too_long), ErrorKind::Corrupt);
        for bytes in [SID_EVERYONE, SID_CREATOR_OWNER, SID_CREATOR_GROUP] {
            assert_eq!(decode_kind(&with_sid(&bytes)), ErrorKind::Corrupt);
        }

        let mut huge = vec![0u8; MAX_ACL_BYTES + 1];
        huge[0] = 1;
        assert_eq!(decode_kind(&huge), ErrorKind::Corrupt);
    }

    #[test]
    fn bounds_at_128_and_129() {
        let big = allow(AceWho::Sid(sid(&[9; MAX_SID_LEN])), AceMask::ALL);
        let acl = Acl::new(vec![big.clone(); MAX_ACL_ACES]).unwrap();
        let mut bytes = acl.encode().unwrap();
        assert_eq!(bytes.len(), 10_120);
        assert_eq!(Acl::decode(&bytes).unwrap(), acl);

        let err = Acl::new(vec![big; MAX_ACL_ACES + 1]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
        let extra = bytes[8..87].to_vec();
        bytes[3] = 129;
        bytes.extend_from_slice(&extra);
        assert_eq!(decode_kind(&bytes), ErrorKind::Corrupt);
    }

    #[test]
    fn validate_reasons() {
        let reason = |entry: Ace| {
            let acl = Acl {
                flags: AclFlags::NONE,
                aces: vec![entry],
            };
            acl.validate()
        };
        let read = AceMask::READ_DATA;
        for ace_type in [AceType::Allow, AceType::Deny] {
            for flags in [0x10, 0x20] {
                assert_eq!(
                    reason(ace(ace_type, flags, read, AceWho::Owner)),
                    Err(AclRefusalReason::ReportFlagOnAccessAce)
                );
            }
        }
        let alarm = ace(AceType::Alarm, 0x30, read, AceWho::Owner);
        assert_eq!(reason(alarm), Ok(()));
        for flags in [0x04, 0x08, 0x0C] {
            assert_eq!(
                reason(ace(AceType::Allow, flags, read, AceWho::Owner)),
                Err(AclRefusalReason::InheritModifierAlone)
            );
            let inheritable = ace(AceType::Allow, flags | 1, read, AceWho::Owner);
            assert_eq!(reason(inheritable), Ok(()));
        }
        for who in [AceWho::Group, AceWho::Uid(1), AceWho::CreatorGroup] {
            assert_eq!(
                reason(ace(AceType::Allow, 0x40, read, who)),
                Err(AclRefusalReason::IdentifierGroupMismatch)
            );
        }
        assert_eq!(
            reason(allow(AceWho::Gid(1), read)),
            Err(AclRefusalReason::IdentifierGroupMismatch)
        );
        assert_eq!(
            reason(allow(AceWho::Sid(sid(&SID_EVERYONE)), read)),
            Err(AclRefusalReason::WellKnownSid)
        );
        let null = Acl {
            flags: AclFlags::NULL_DACL,
            aces: vec![allow(AceWho::Owner, read)],
        };
        assert_eq!(null.validate(), Err(AclRefusalReason::NullDaclWithAces));
        let err = null.encode().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
        let err = Error::from(AclRefusalReason::UnsupportedAceType);
        assert_eq!(err.kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn validate_for_the_inode_type() {
        let inheritable = ace(AceType::Allow, 0x03, AceMask::ALL, AceWho::CreatorOwner);
        let one = Acl::new(vec![inheritable.clone()]).unwrap();
        assert_eq!(
            one.validate_for(false),
            Err(AclRefusalReason::InheritanceOnNonDirectory)
        );
        assert_eq!(one.validate_for(true), Ok(()));
        let over = Acl::new(vec![inheritable.clone(); 62]).unwrap();
        assert_eq!(
            over.validate_for(true),
            Err(AclRefusalReason::TooManyInheritableAces)
        );

        // The largest accepted directory ACL: a create below it cannot outgrow the bound.
        let parent = Acl::new(vec![inheritable; 61]).unwrap();
        assert_eq!(parent.validate_for(true), Ok(()));
        let child = parent.inherit_for_child(true, 1, 2).unwrap().unwrap();
        assert_eq!(child.aces().len(), 122);
        let child = child.apply_chmod(0o124, true).unwrap();
        assert_eq!(child.aces().len(), 127);
        assert_eq!(child.validate_for(true), Ok(()));

        let named = allow(AceWho::Uid(1), AceMask::READ_DATA);
        let full = Acl::new(vec![named; MAX_ACL_ACES]).unwrap();
        assert_eq!(full.validate_for(false), Ok(()));
        assert_eq!(full.validate_for(true), Ok(()));
        let err = full.apply_chmod(0o644, false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
    }

    /// Principals that no ACE names, with their POSIX class shift.
    fn posix_classes() -> [(Principal, u32); 5] {
        [
            (user(OWNER, 99, &[]), 6),
            (user(OWNER, GROUP, &[]), 6),
            (user(11, GROUP, &[]), 3),
            (user(11, 99, &[GROUP]), 3),
            (user(12, 99, &[98]), 0),
        ]
    }

    fn assert_posix(acl: &Acl, mode: u32, is_dir: bool) {
        let mut write = AceMask::WRITE_DATA.union(AceMask::APPEND_DATA);
        if is_dir {
            write = write.union(AceMask::DELETE_CHILD);
        }
        let rights = [(4, AceMask::READ_DATA), (2, write), (1, AceMask::EXECUTE)];
        for (p, shift) in posix_classes() {
            let rwx = mode >> shift;
            let allowed = acl.decide(&p, OWNER, GROUP, is_dir).allowed;
            for (bit, mask) in rights {
                let got = allowed.intersection(mask);
                let want = if rwx & bit != 0 { mask } else { AceMask::NONE };
                assert_eq!(got, want, "mode {mode:o} dir {is_dir} {p:?} bit {bit}");
            }
            if !is_dir {
                assert!(!allowed.intersects(AceMask::DELETE_CHILD));
            }
        }
    }

    #[test]
    fn from_mode_equals_posix_for_every_mode() {
        let read_meta = AceMask::READ_ATTRIBUTES
            .union(AceMask::READ_ACL)
            .union(AceMask::SYNCHRONIZE);
        let write_meta = AceMask::WRITE_ATTRIBUTES.union(AceMask::WRITE_ACL);
        for is_dir in [false, true] {
            for mode in 0..0o1000 {
                let acl = Acl::from_mode(mode, is_dir);
                assert_eq!(acl.validate_for(is_dir), Ok(()));
                assert_eq!(acl.to_mode(), mode);
                assert_eq!(Acl::from_mode(mode | 0o7000, is_dir), acl);
                assert_posix(&acl, mode, is_dir);
                for (p, shift) in posix_classes() {
                    let allowed = acl.decide(&p, OWNER, GROUP, is_dir).allowed;
                    assert!(allowed.contains(read_meta));
                    let want = if shift == 6 {
                        write_meta
                    } else {
                        AceMask::NONE
                    };
                    assert_eq!(allowed.intersection(write_meta), want);
                }
                let (view, fidelity) = Acl::mode_view(mode, is_dir);
                assert_eq!((view, fidelity), (acl, AclFidelity::Approximated));
            }
        }
    }

    #[test]
    fn chmod_of_a_mode_acl_is_the_new_mode_acl() {
        for is_dir in [false, true] {
            for old in (0..0o1000).step_by(7) {
                let acl = Acl::from_mode(old, is_dir);
                for new in 0..0o1000 {
                    let got = acl.apply_chmod(new, is_dir).unwrap();
                    assert_eq!(got, Acl::from_mode(new, is_dir));
                }
            }
        }
    }

    #[test]
    fn to_mode_follows_rfc7530() {
        let mode = |aces: Vec<Ace>| Acl::new(aces).unwrap().to_mode();
        // Write needs both rights.
        assert_eq!(mode(vec![allow(AceWho::Everyone, AceMask::WRITE_DATA)]), 0);
        assert_eq!(mode(vec![allow(AceWho::Everyone, AceMask::APPEND_DATA)]), 0);
        assert_eq!(
            mode(vec![
                allow(AceWho::Owner, AceMask::WRITE_DATA),
                allow(AceWho::Everyone, AceMask::APPEND_DATA),
            ]),
            0o200
        );
        // Named and inherit-only ACEs do not count, order does.
        assert_eq!(
            mode(vec![
                deny(AceWho::Uid(1), AceMask::ALL),
                ace(AceType::Deny, 0x09, AceMask::ALL, AceWho::Everyone),
                deny(AceWho::Group, AceMask::READ_DATA),
                allow(AceWho::Everyone, AceMask::READ_DATA),
                deny(AceWho::Owner, AceMask::READ_DATA),
            ]),
            0o404
        );
        assert_eq!(Acl::null_dacl().to_mode(), 0o777);
        assert_eq!(Acl::empty().to_mode(), 0);
    }

    #[test]
    fn first_match_decides_each_bit() {
        let p = user(1, 2, &[3]);
        let read = AceMask::READ_DATA;
        let write = AceMask::WRITE_DATA;
        let both = read.union(write);
        let eval = |aces: Vec<Ace>, want: AceMask| {
            let acl = Acl::new(aces).unwrap();
            acl.evaluate(&p, OWNER, GROUP, false, want)
        };
        let deny_first = vec![deny(AceWho::Uid(1), read), allow(AceWho::Everyone, both)];
        assert!(!eval(deny_first.clone(), read));
        assert!(eval(deny_first, write));
        let allow_first = vec![allow(AceWho::Everyone, both), deny(AceWho::Uid(1), read)];
        assert!(eval(allow_first, both));
        // Rights add up over ACEs; one missing bit refuses the whole request.
        let one = allow(AceWho::Uid(1), read);
        let other = ace(AceType::Allow, 0x40, write, AceWho::Gid(3));
        assert!(eval(vec![one.clone(), other], both));
        assert!(!eval(vec![one.clone()], both));

        let acl = Acl::new(vec![one, deny(AceWho::Everyone, both)]).unwrap();
        let decision = acl.decide(&p, OWNER, GROUP, false);
        assert_eq!((decision.allowed, decision.denied), (read, write));
    }

    /// R-2.4c-14: a DENY fails closed for a caller whose identity is only partly known; an ALLOW
    /// never matches on a guess.
    #[test]
    fn deny_matches_an_unknown_identity() {
        let read = AceMask::READ_DATA;
        let alice = sid(&[5; 5]);
        let no_sid = user(1, 2, &[]);
        let other_sid = no_sid.clone().with_sids(vec![sid(&[6; 5])]).unwrap();
        let cut = other_sid.clone().with_incomplete_groups();
        let gid = |t| ace(t, 0x40, read, AceWho::Gid(9));
        let can = |first: Ace, p: &Principal| {
            Acl::new(vec![first, allow(AceWho::Everyone, read)])
                .unwrap()
                .evaluate(p, OWNER, GROUP, false, read)
        };
        assert!(!can(deny(AceWho::Sid(alice.clone()), read), &no_sid));
        assert!(can(deny(AceWho::Sid(alice.clone()), read), &other_sid));
        for first in [gid(AceType::Deny), deny(AceWho::Group, read)] {
            assert!(can(first.clone(), &no_sid) && can(first.clone(), &other_sid));
            assert!(!can(first, &cut));
        }
        let grants = Acl::new(vec![allow(AceWho::Sid(alice), read), gid(AceType::Allow)]).unwrap();
        for p in [&no_sid, &cut] {
            assert!(!grants.evaluate(p, OWNER, GROUP, false, read));
        }
    }

    #[test]
    fn skipped_aces_never_decide() {
        let p = user(OWNER, GROUP, &[]);
        let acl = Acl::new(vec![
            ace(AceType::Audit, 0x30, AceMask::ALL, AceWho::Everyone),
            ace(AceType::Alarm, 0x30, AceMask::ALL, AceWho::Everyone),
            ace(AceType::Deny, 0x0B, AceMask::ALL, AceWho::Everyone),
            ace(AceType::Allow, 0x09, AceMask::ALL, AceWho::Everyone),
            allow(AceWho::CreatorOwner, AceMask::ALL),
            allow(AceWho::CreatorGroup, AceMask::ALL),
            allow(AceWho::Uid(77), AceMask::ALL),
            allow(AceWho::Sid(sid(&SID_ADMINISTRATORS)), AceMask::ALL),
        ])
        .unwrap();
        assert_eq!(acl.decide(&p, OWNER, GROUP, true), AclDecision::default());
    }

    #[test]
    fn null_empty_and_root() {
        let p = user(1, 2, &[]);
        let root = Principal::root();
        let all = AceMask::ALL;
        for is_dir in [false, true] {
            for who in [&p, &root] {
                assert!(Acl::null_dacl().evaluate(who, OWNER, GROUP, is_dir, all));
            }
            assert_eq!(
                Acl::empty().decide(&p, OWNER, GROUP, is_dir),
                AclDecision::default()
            );
        }

        let exec = AceMask::EXECUTE;
        let no_exec = all.difference(exec);
        let inherit_only = ace(AceType::Allow, 0x09, exec, AceWho::Everyone);
        let audit = ace(AceType::Audit, 0, exec, AceWho::Everyone);
        let denied_group = vec![deny(AceWho::Everyone, exec), allow(AceWho::Group, exec)];
        for (aces, executable) in [
            (vec![], false),
            (vec![deny(AceWho::Everyone, all)], false),
            (vec![allow(AceWho::Everyone, no_exec)], false),
            (vec![allow(AceWho::CreatorOwner, exec)], false),
            (vec![inherit_only], false),
            (vec![audit], false),
            (vec![allow(AceWho::Uid(5), exec)], true),
            (denied_group, true),
        ] {
            let acl = Acl::new(aces).unwrap();
            assert!(acl.evaluate(&root, OWNER, GROUP, true, all));
            assert!(acl.evaluate(&root, OWNER, GROUP, false, no_exec));
            assert_eq!(acl.evaluate(&root, OWNER, GROUP, false, exec), executable);
        }
    }

    #[test]
    fn sids_match_exactly_and_grant_no_bypass() {
        let admin = sid(&SID_ADMINISTRATORS);
        let p = user(1, 2, &[]).with_sids(vec![admin.clone()]).unwrap();
        let read = AceMask::READ_DATA;
        // TM-PE-02: holding the Administrators SID is worth nothing without an ACE.
        for acl in [
            Acl::empty(),
            Acl::from_mode(0, false),
            Acl::new(vec![allow(AceWho::Uid(5), AceMask::ALL)]).unwrap(),
        ] {
            assert!(!acl.evaluate(&p, OWNER, GROUP, false, read));
        }
        let acl = Acl::new(vec![allow(AceWho::Sid(admin), read)]).unwrap();
        assert!(acl.evaluate(&p, OWNER, GROUP, false, read));
        assert!(!acl.evaluate(&p, OWNER, GROUP, false, AceMask::WRITE_DATA));
        assert!(!acl.evaluate(&user(1, 2, &[]), OWNER, GROUP, false, read));
    }

    #[test]
    fn chmod_preserves_what_it_must() {
        let extra = AceMask::READ_ATTRIBUTES.union(AceMask::DELETE);
        let extra_read = extra.union(AceMask::READ_DATA);
        let named = ace(AceType::Allow, 0x43, AceMask::ALL, AceWho::Gid(5));
        let named_for_children = ace(AceType::Allow, 0x4B, AceMask::ALL, AceWho::Gid(5));
        let live = AceMask::ALL.difference(AceMask::WRITE_DATA);
        let named_live = ace(AceType::Allow, 0x40, live, AceWho::Gid(5));
        let audit = ace(AceType::Audit, 0x13, AceMask::ALL, AceWho::Everyone);
        let inherit_only = ace(AceType::Deny, 0x0A, AceMask::ALL, AceWho::Owner);
        let creator = ace(AceType::Allow, 0x03, AceMask::ALL, AceWho::CreatorOwner);
        let unrelated = ace(AceType::Allow, 0x03, AceMask::READ_ACL, AceWho::Group);
        let acl = Acl::new(vec![
            deny(AceWho::Everyone, AceMask::WRITE_DATA),
            named,
            ace(AceType::Allow, 0x83, extra_read, AceWho::Owner),
            audit.clone(),
            inherit_only.clone(),
            allow(AceWho::Group, extra.union(AceMask::DELETE_CHILD)),
            creator.clone(),
            unrelated.clone(),
        ])
        .unwrap();
        let kept = [
            named_for_children,
            named_live,
            ace(AceType::Allow, 0x8B, extra_read, AceWho::Owner),
            ace(AceType::Allow, 0x80, extra, AceWho::Owner),
            audit,
            inherit_only,
            allow(AceWho::Group, extra),
            creator,
            unrelated,
        ];
        for is_dir in [false, true] {
            for mode in 0..0o1000 {
                let got = acl.apply_chmod(mode, is_dir).unwrap();
                assert_eq!(got.validate(), Ok(()));
                assert_eq!(got.to_mode(), mode);
                assert_posix(&got, mode, is_dir);
                assert_eq!(got.apply_chmod(mode, is_dir).unwrap(), got);
                assert!(got.aces().len() <= kept.len() + MAX_MODE_ACES);
                let mut runs = got.aces().windows(kept.len());
                assert!(runs.any(|run| run == kept.as_slice()), "mode {mode:o}");
                for child_is_dir in [false, true] {
                    assert_eq!(
                        got.inherit_for_child(child_is_dir, 1, 2).unwrap(),
                        acl.inherit_for_child(child_is_dir, 1, 2).unwrap()
                    );
                }
            }
        }
    }

    #[test]
    fn chmod_of_null_and_empty() {
        for is_dir in [false, true] {
            let null = Acl::null_dacl().apply_chmod(0o640, is_dir).unwrap();
            assert!(!null.is_null_dacl());
            assert_eq!(null, Acl::from_mode(0o640, is_dir));
            let empty = Acl::empty().apply_chmod(0o640, is_dir).unwrap();
            assert_eq!(empty.to_mode(), 0o640);
            assert_posix(&empty, 0o640, is_dir);
            assert_eq!(Acl::empty().apply_chmod(0, is_dir).unwrap(), Acl::empty());
        }
    }

    #[test]
    fn inheritance_table() {
        // Parent flags, then the flags on a file child and on a directory child.
        let table: [(u32, &[u32], &[u32]); 12] = [
            (0x00, &[], &[]),
            (0x80, &[], &[]),
            (0x01, &[0x80], &[0x89]),
            (0x02, &[], &[0x80, 0x8A]),
            (0x03, &[0x80], &[0x80, 0x8B]),
            (0x05, &[0x80], &[]),
            (0x06, &[], &[0x80]),
            (0x07, &[0x80], &[0x80]),
            (0x09, &[0x80], &[0x89]),
            (0x0A, &[], &[0x80, 0x8A]),
            (0x0B, &[0x80], &[0x80, 0x8B]),
            (0x0F, &[0x80], &[0x80]),
        ];
        let entry = |flags: u32| ace(AceType::Deny, flags, AceMask::ALL, AceWho::Uid(5));
        for (flags, file, dir) in table {
            let parent = Acl::new(vec![entry(flags)]).unwrap();
            for (child_is_dir, want) in [(false, file), (true, dir)] {
                let got = parent.inherit_for_child(child_is_dir, 1, 2).unwrap();
                let want: Vec<Ace> = want.iter().map(|flags| entry(*flags)).collect();
                assert_eq!(got.is_none(), want.is_empty(), "flags {flags:#x}");
                assert_eq!(got.map(|acl| acl.aces).unwrap_or_default(), want);
            }
        }
        for child_is_dir in [false, true] {
            let got = Acl::null_dacl().inherit_for_child(child_is_dir, 1, 2);
            assert_eq!(got.unwrap(), None);
        }
    }

    #[test]
    fn creator_substitution() {
        let all = AceMask::ALL;
        let parent = Acl::new(vec![
            ace(AceType::Allow, 0x0B, all, AceWho::CreatorOwner),
            ace(AceType::Audit, 0x33, all, AceWho::CreatorGroup),
        ])
        .unwrap();
        let owner = ace(AceType::Allow, 0x80, all, AceWho::Uid(1));
        let group = ace(AceType::Audit, 0xF0, all, AceWho::Gid(2));
        let file = parent.inherit_for_child(false, 1, 2).unwrap().unwrap();
        assert_eq!(file.aces(), [owner.clone(), group.clone()]);
        assert_eq!(file.validate_for(false), Ok(()));
        let dir = parent.inherit_for_child(true, 1, 2).unwrap().unwrap();
        assert_eq!(
            dir.aces(),
            [
                owner,
                ace(AceType::Allow, 0x8B, all, AceWho::CreatorOwner),
                group,
                ace(AceType::Audit, 0xBB, all, AceWho::CreatorGroup),
            ]
        );
        // The grandchild gets its own creator.
        let grandchild = dir.inherit_for_child(false, 3, 4).unwrap().unwrap();
        assert_eq!(
            grandchild.aces(),
            [
                ace(AceType::Allow, 0x80, all, AceWho::Uid(3)),
                ace(AceType::Audit, 0xF0, all, AceWho::Gid(4)),
            ]
        );
    }

    #[test]
    fn inheritance_overflow_is_an_error() {
        let inheritable = ace(AceType::Allow, 0x03, AceMask::ALL, AceWho::Owner);
        let parent = Acl::new(vec![inheritable; 65]).unwrap();
        let err = parent.inherit_for_child(true, 1, 2).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
        assert!(parent.inherit_for_child(false, 1, 2).is_ok());
    }

    #[test]
    fn windows_round_trip_and_refusals() {
        let trustees = [
            sid(&SID_EVERYONE),
            sid(&SID_CREATOR_OWNER),
            sid(&SID_CREATOR_GROUP),
            sid(&SID_ADMINISTRATORS),
        ];
        let mut accepted = 0;
        for ace_type in 0..=u8::MAX {
            for ace_flags in 0..=u8::MAX {
                for trustee in &trustees {
                    let windows = WindowsAce {
                        ace_type,
                        ace_flags,
                        mask: 0x001F_01FF,
                        sid: trustee.clone(),
                    };
                    match windows.to_nfs4() {
                        Ok(nfs4) => {
                            accepted += 1;
                            assert!(ace_type <= 3 && ace_flags & 0x20 == 0);
                            let inherited = nfs4.flags.contains(AceFlags::INHERITED);
                            assert_eq!(inherited, ace_flags & 0x10 != 0);
                            assert_eq!(WindowsAce::from_nfs4(&nfs4), Ok(windows));
                            assert!(Acl::new(vec![nfs4]).is_ok());
                        }
                        Err(reason) if ace_type > 3 => {
                            assert_eq!(reason, AclRefusalReason::UnsupportedAceType);
                        }
                        Err(reason) if ace_flags & 0x20 != 0 => {
                            assert_eq!(reason, AclRefusalReason::UnsupportedAceFlags);
                        }
                        Err(reason) => assert!(matches!(
                            reason,
                            AclRefusalReason::ReportFlagOnAccessAce
                                | AclRefusalReason::InheritModifierAlone
                        )),
                    }
                }
            }
        }
        // Per SID: 13 inheritance forms, twice for INHERITED; audit and alarm have 4 report forms.
        assert_eq!(accepted, 4 * 13 * 2 * (1 + 1 + 4 + 4));

        let [everyone, _, _, admin] = trustees;
        for shift in 0..32 {
            let mask = 1u32 << shift;
            let windows = WindowsAce {
                ace_type: 0,
                ace_flags: 0,
                mask,
                sid: admin.clone(),
            };
            let known = mask & 0x001F_01FF != 0;
            match windows.to_nfs4() {
                Ok(nfs4) => assert!(known && nfs4.mask.bits() == mask),
                Err(reason) => {
                    assert!(!known);
                    assert_eq!(reason, AclRefusalReason::UnsupportedMaskBits);
                }
            }
        }

        let read = AceMask::READ_DATA;
        for refused in [
            allow(AceWho::Owner, read),
            allow(AceWho::Group, read),
            allow(AceWho::Uid(1), read),
            ace(AceType::Allow, 0x40, read, AceWho::Gid(1)),
        ] {
            assert_eq!(
                WindowsAce::from_nfs4(&refused),
                Err(AclRefusalReason::IdentityMappingRequired)
            );
        }
        assert_eq!(
            WindowsAce::from_nfs4(&allow(AceWho::Sid(everyone), read)),
            Err(AclRefusalReason::WellKnownSid)
        );
    }

    /// splitmix64 with a fixed seed.
    struct Random(u64);

    impl Random {
        fn word(&mut self) -> u32 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            u32::try_from((z ^ (z >> 31)) >> 32).unwrap()
        }

        fn below(&mut self, n: u32) -> u32 {
            self.word() % n
        }

        fn sid(&mut self) -> OpaqueSid {
            sid(&[u8::try_from(self.below(3)).unwrap(); 5])
        }

        fn ace(&mut self) -> Ace {
            let ace_type = AceType::from_u8(u8::try_from(self.below(4)).unwrap()).unwrap();
            let who = match self.below(8) {
                0 => AceWho::Owner,
                1 => AceWho::Group,
                2 => AceWho::Everyone,
                3 => AceWho::Uid(self.below(4)),
                4 => AceWho::Gid(self.below(4)),
                5 => AceWho::Sid(self.sid()),
                6 => AceWho::CreatorOwner,
                _ => AceWho::CreatorGroup,
            };
            let mut flags = self.word() & 0x83;
            if flags & 0x03 != 0 {
                flags |= self.word() & 0x0C;
            }
            if !ace_type.decides_access() {
                flags |= self.word() & 0x30;
            }
            if matches!(who, AceWho::Gid(_)) {
                flags |= 0x40;
            }
            let mask = AceMask::from_bits(self.word() & AceMask::ALL.bits()).unwrap();
            ace(ace_type, flags, mask, who)
        }

        fn acl(&mut self) -> Acl {
            if self.below(50) == 0 {
                return Acl::null_dacl();
            }
            let count = self.below(13);
            Acl::new((0..count).map(|_| self.ace()).collect()).unwrap()
        }

        fn principal(&mut self) -> Principal {
            let groups = [self.below(4)];
            let p = user(self.below(4), self.below(4), &groups);
            p.with_sids(vec![self.sid()]).unwrap()
        }
    }

    /// Evaluates one bit straight from the text of R-2.4c-3; `None` is undecided.
    fn reference(
        acl: &Acl,
        p: &Principal,
        (owner, group): (u32, u32),
        is_dir: bool,
        bit: u32,
    ) -> Option<bool> {
        if acl.flags().bits() == 1 {
            return Some(true);
        }
        let mut execute_somewhere = false;
        let mut first = None;
        for ace in acl.aces() {
            let kind = ace.ace_type.as_u8();
            if kind > 1 || ace.flags.bits() & 0x08 != 0 || ace.mask.bits() & bit == 0 {
                continue;
            }
            let hit = match &ace.who {
                AceWho::CreatorOwner | AceWho::CreatorGroup => continue,
                AceWho::Everyone => true,
                AceWho::Owner => p.uid() == owner,
                AceWho::Uid(uid) => p.uid() == *uid,
                AceWho::Group => p.gid() == group || p.groups().contains(&group),
                AceWho::Gid(gid) => p.gid() == *gid || p.groups().contains(gid),
                AceWho::Sid(sid) => p.sids().contains(sid),
            };
            execute_somewhere |= kind == 0 && bit == 0x20;
            if hit && first.is_none() {
                first = Some(kind == 0);
            }
        }
        if p.uid() == 0 {
            return Some(bit != 0x20 || is_dir || execute_somewhere);
        }
        first
    }

    /// The ACEs chmod must keep byte for byte. Special ACEs change, and named grants may lose rights
    /// that an `EVERYONE@` DENY overrides.
    fn untouched(acl: &Acl) -> Vec<Ace> {
        let special = |a: &Ace| matches!(a.who, AceWho::Owner | AceWho::Group | AceWho::Everyone);
        let named = |a: &Ace| matches!(a.who, AceWho::Uid(_) | AceWho::Gid(_) | AceWho::Sid(_));
        acl.aces()
            .iter()
            .filter(|a| match a.ace_type {
                AceType::Allow => !special(a) && !named(a),
                AceType::Deny => !special(a),
                AceType::Audit | AceType::Alarm => true,
            })
            .cloned()
            .collect()
    }

    #[test]
    fn random_acls_hold_the_properties() {
        let mut random = Random(0x24c);
        for round in 0..5_000 {
            let acl = random.acl();
            assert_eq!(Acl::decode(&acl.encode().unwrap()).unwrap(), acl);

            let is_dir = random.below(2) == 1;
            let (owner, group) = (random.below(4), random.below(4));
            let p = random.principal();
            let decision = acl.decide(&p, owner, group, is_dir);
            for shift in 0..32 {
                let bit = 1u32 << shift;
                let Some(want) = AceMask::from_bits(bit) else {
                    continue;
                };
                let expected = reference(&acl, &p, (owner, group), is_dir, bit);
                let allowed = expected == Some(true);
                assert_eq!(
                    decision.allowed.contains(want),
                    allowed,
                    "round {round} bit {bit:#x} {acl:?} {p:?}"
                );
                assert_eq!(decision.denied.contains(want), expected == Some(false));
                assert_eq!(acl.evaluate(&p, owner, group, is_dir, want), allowed);
            }

            let mode = random.word() & 0o7777;
            let changed = acl.apply_chmod(mode, is_dir).unwrap();
            assert_eq!(changed.validate(), Ok(()));
            assert_eq!(changed.to_mode(), mode & 0o777);
            assert_eq!(changed.apply_chmod(mode, is_dir).unwrap(), changed);
            assert_eq!(untouched(&changed), untouched(&acl));
            // Whatever the caller gains, the new mode gives to its class (R-2.4c-4).
            if !p.is_root() {
                let after = changed.decide(&p, owner, group, is_dir);
                let class = if p.uid() == owner {
                    mode >> 6
                } else if p.in_group(group) {
                    mode >> 3
                } else {
                    mode
                };
                let gained = after.allowed.difference(decision.allowed);
                let given = class_rights(class, is_dir);
                assert!(given.contains(gained), "{mode:o} {acl:?} {p:?}");
            }

            for child_is_dir in [false, true] {
                let child = acl.inherit_for_child(child_is_dir, 5, 6).unwrap();
                let after = changed.inherit_for_child(child_is_dir, 5, 6).unwrap();
                assert_eq!(after, child);
                if let Some(child) = child {
                    assert_eq!(child.validate_for(child_is_dir), Ok(()));
                    let inherited = |a: &Ace| a.flags.contains(AceFlags::INHERITED);
                    assert!(child.aces().iter().all(inherited));
                }
            }
        }
    }
}
