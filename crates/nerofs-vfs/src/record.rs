// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! VFS journal records (`WP-1.5.md` §3 and `plan/mini-beta/WP-MB3.md` §3.2): payload codec and
//! the mapping from a record to its engine and data effects.
//!
//! A payload is a `u8` payload version (2) followed by big-endian fields. Primitives: `id` = `u64`
//! (non-zero); `name` = `u8` length (1..=255) + bytes, without NUL or `/`, and not `.` or `..`;
//! `inode` = `u16` length + an inode record decoded with [`InodeRecord::decode`] (99 bytes plus the
//! symlink target plus the create-verifier tail); `bytes` = `u32` length + bytes; `cookie` = `u64`
//! readdir cookie (at least 3).
//!
//! Every record carries post-images, so applying it is a blind put/delete (R-1.5-2). The decoder
//! accepts exactly what the encoder emits: any accepted payload re-encodes to the same bytes.
//!
//! Kinds `0x0100..=0x01FF` belong to the VFS. An unknown kind in that range (`0x010C` and above)
//! is [`ErrorKind::UnsupportedFormat`] (refuse to open); a kind outside it is
//! [`ErrorKind::Corrupt`]. Every length is checked against the remaining input before anything is
//! allocated.
//!
//! # Who checks what (R-1.5-21)
//!
//! **Decode owns every structural check that needs no current state**: field syntax, inode
//! records, the type of each inode image (CREATE child regular, MKDIR child directory, SYMLINK
//! child symlink, every parent and directory image a directory, the RENAME `entry_type` equal to
//! the moved inode's type, WRITE and size-changing SETATTR on a regular file, a WRITE image large
//! enough for the bytes), the cookie of an added entry (the post-image `change` of the directory
//! that gains it plus 1, so at least 3), the survivor of an UNLINK or a replaced rename target (the
//! victim's type, link count at least 1), the same-directory flag (1 if and only if
//! `src_dir == dst_dir`), id relations (a new or removed inode is never its parent or the root; a
//! renamed or replaced inode is never the root, a directory of the rename, or each other; a rename
//! onto its own name), reservation limits of at least 2, the INIT schema stamp (with the MB-3
//! incompat bit), and the names `.` and `..`.
//!
//! **The applier owns every check that needs current state** (R-1.5-12): that a parent exists,
//! that a dirent is absent or present as the record says (with the recorded child, type and
//! cookie), parent links, link counts against the stored inode, and that an ALLOC limit never
//! moves backwards.

use nerofs_core::id::InodeId;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::schema::{
    FORMAT_RECORD_LEN, FileType, FormatRecord, INCOMPAT_MB3, InodeRecord, MAX_SYMLINK_TARGET,
    SCHEMA_FORMAT,
};

/// Payload version written and accepted by this codec (MB-3, R-MB3-1).
pub const PAYLOAD_VERSION: u8 = 2;
/// First kind owned by the VFS.
pub const KIND_RANGE_START: u16 = 0x0100;
/// Last kind owned by the VFS.
pub const KIND_RANGE_END: u16 = 0x01FF;
/// Dataset initialisation.
pub const KIND_INIT: u16 = 0x0101;
/// Inode-id block reservation.
pub const KIND_ALLOC: u16 = 0x0102;
/// Regular file creation.
pub const KIND_CREATE: u16 = 0x0103;
/// Directory creation.
pub const KIND_MKDIR: u16 = 0x0104;
/// Name removal of a file or symbolic link.
pub const KIND_UNLINK: u16 = 0x0105;
/// Directory removal.
pub const KIND_RMDIR: u16 = 0x0106;
/// Rename, within or across directories.
pub const KIND_RENAME: u16 = 0x0107;
/// Attribute change.
pub const KIND_SETATTR: u16 = 0x0108;
/// Data write.
pub const KIND_WRITE: u16 = 0x0109;
/// Symbolic link creation.
pub const KIND_SYMLINK: u16 = 0x010A;
/// Hard link creation.
pub const KIND_LINK: u16 = 0x010B;

/// Largest data length of one `read` or `write` call (8 MiB).
pub const MAX_IO: usize = 8 * 1024 * 1024;
/// Largest file size and largest `offset + len` of a write: 2^63 - 1.
pub const MAX_FILE_SIZE: u64 = u64::MAX >> 1;
/// Largest link count of a file (R-MB3-6).
pub const LINK_MAX: u32 = 65_000;
/// Smallest cookie of a directory entry: 0, 1 and 2 are the adapter's ("start", ".", "..").
pub const MIN_COOKIE: u64 = 3;

const NAME_MAX: usize = 255;
const SETATTR_SIZE_BIT: u8 = 1;

/// CREATE, MKDIR and SYMLINK payload: a new child entry plus the post-images of the child and the
/// parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEntry {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The new inode (never the parent or the root).
    pub child: InodeId,
    /// Inode record of the child (regular for CREATE, directory for MKDIR, symlink for SYMLINK).
    pub child_inode: InodeRecord,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
    /// The cookie of the new entry: `parent_inode.change + 1`.
    pub cookie: u64,
}

/// LINK payload: a new name for an existing file or symlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Directory that gains the name.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The linked inode (a non-directory).
    pub target: InodeId,
    /// Inode record of the target after the change (`nlink` at least 2).
    pub target_inode: InodeRecord,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
    /// The cookie of the new entry: `parent_inode.change + 1`.
    pub cookie: u64,
}

/// UNLINK payload: a removed name of a file or symlink, the surviving inode image when other
/// names remain, and the post-image of the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlink {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The inode the name referred to (never the parent or the root).
    pub victim: InodeId,
    /// Type of the victim (regular or symlink).
    pub victim_type: FileType,
    /// The cookie of the removed entry.
    pub cookie: u64,
    /// The victim's inode after the change when other names remain (`nlink` at least 1),
    /// `None` when this was the last name and the inode goes.
    pub survivor: Option<InodeRecord>,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
}

/// RMDIR payload: a removed directory entry plus the post-image of the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    /// Parent directory.
    pub parent: InodeId,
    /// Entry name (1..=255 bytes, no NUL or `/`, not `.` or `..`).
    pub name: Vec<u8>,
    /// The removed inode (never the parent or the root).
    pub victim: InodeId,
    /// The cookie of the removed entry.
    pub cookie: u64,
    /// Inode record of the parent after the change (a directory).
    pub parent_inode: InodeRecord,
}

/// The destination entry a RENAME replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaced {
    /// The replaced inode.
    pub id: InodeId,
    /// The cookie of the replaced entry (its `R` key goes).
    pub cookie: u64,
    /// Type of the replaced inode.
    pub file_type: FileType,
    /// The replaced inode's image when other names remain (`nlink` at least 1), `None` when it
    /// goes with this name. Always `None` for a directory.
    pub survivor: Option<InodeRecord>,
}

/// RENAME payload (one record, atomic, PC-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rename {
    /// Source directory.
    pub src_dir: InodeId,
    /// Source name.
    pub src_name: Vec<u8>,
    /// The cookie of the source entry (its `R` key goes).
    pub src_cookie: u64,
    /// Destination directory.
    pub dst_dir: InodeId,
    /// Destination name.
    pub dst_name: Vec<u8>,
    /// The cookie of the destination entry: post-image `change` of the destination directory + 1.
    pub dst_cookie: u64,
    /// The moved inode.
    pub moved: InodeId,
    /// Inode record of the moved inode after the change.
    pub moved_inode: InodeRecord,
    /// Inode record of the source directory after the change.
    pub src_dir_inode: InodeRecord,
    /// Inode record of the destination directory after the change; `None` exactly when the
    /// source and destination directory are the same (wire flag 1), `Some` otherwise (flag 0).
    pub dst_dir_inode: Option<InodeRecord>,
    /// The entry replaced at the destination, if any.
    pub replaced: Option<Replaced>,
    /// Type of the moved entry, equal to the type of `moved_inode`.
    pub entry_type: FileType,
}

/// SETATTR payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setattr {
    /// The inode.
    pub id: InodeId,
    /// Inode record after the change.
    pub inode: InodeRecord,
    /// Wire flag bit 0: the size changed. The data plane then truncates or extends the file to
    /// the size of `inode`; the record carries no separate size (R-1.5-20).
    pub size_changed: bool,
}

/// WRITE payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Write {
    /// The file.
    pub id: InodeId,
    /// Byte offset of the first byte written.
    pub offset: u64,
    /// Inode record after the write (a regular file whose size covers the written range).
    pub inode: InodeRecord,
    /// The bytes (at most [`MAX_IO`]; `offset + len` at most [`MAX_FILE_SIZE`]).
    pub data: Vec<u8>,
}

/// A decoded VFS journal record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// Dataset initialisation.
    Init {
        /// Schema stamp and dataset id (the value of key `F`).
        format: FormatRecord,
        /// Inode record of the root directory.
        root_inode: InodeRecord,
        /// First inode-id reservation limit (at least 2).
        limit: u64,
    },
    /// Inode-id reservation: ids below `limit` may have been handed out.
    Alloc {
        /// The new limit (at least 2; never below the current one, which the applier checks).
        limit: u64,
    },
    /// Create a regular file.
    Create(NewEntry),
    /// Create a directory.
    Mkdir(NewEntry),
    /// Create a symbolic link.
    Symlink(NewEntry),
    /// Add a hard link.
    Link(Link),
    /// Remove a name of a file or symlink.
    Unlink(Unlink),
    /// Remove a directory.
    Rmdir(Removal),
    /// Rename.
    Rename(Rename),
    /// Change attributes.
    Setattr(Setattr),
    /// Write data.
    Write(Write),
}

/// One blind write to the metadata engine (schema keys, `WP-1.5.md` §2 and `WP-MB3.md` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEffect {
    /// Put key `F`: schema stamp (26) followed by the dataset id (16).
    PutFormat(Vec<u8>),
    /// Put key `N`: inode-id reservation limit.
    PutAllocLimit(u64),
    /// Put key `K`: data-synced LSN.
    PutCheckpoint(u64),
    /// Put key `I` + id: an encoded inode record.
    PutInode(InodeId, Vec<u8>),
    /// Delete key `I` + id.
    DeleteInode(InodeId),
    /// Put key `D` + parent + name and key `R` + parent + cookie.
    PutDirent {
        /// Parent directory.
        parent: InodeId,
        /// Entry name.
        name: Vec<u8>,
        /// Child inode.
        child: InodeId,
        /// Dirent type byte (1 regular, 2 directory, 3 symlink).
        file_type: u8,
        /// The entry's cookie.
        cookie: u64,
    },
    /// Delete key `D` + parent + name and key `R` + parent + cookie.
    DeleteDirent {
        /// Parent directory.
        parent: InodeId,
        /// Entry name.
        name: Vec<u8>,
        /// The cookie of the removed entry.
        cookie: u64,
    },
    /// Delete key `R` + parent + cookie only (the `D` key is overwritten by the same record).
    DeleteCookie {
        /// Parent directory.
        parent: InodeId,
        /// The cookie of the replaced entry.
        cookie: u64,
    },
}

/// One idempotent operation on the native data plane (`WP-1.5.md` §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataEffect {
    /// Create the file, or truncate it to 0.
    CreateEmpty(InodeId),
    /// Write bytes at an offset.
    WriteAt(InodeId, u64, Vec<u8>),
    /// Set the file size.
    Truncate(InodeId, u64),
    /// Remove the file; succeeds when it is absent.
    Remove(InodeId),
}

/// The effects of one record, in application order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Effects {
    /// Blind puts and deletes for the metadata engine.
    pub engine: Vec<EngineEffect>,
    /// Operations for the data plane.
    pub data: Vec<DataEffect>,
}

fn corrupt(msg: &'static str) -> Error {
    Error::new(ErrorKind::Corrupt, msg)
}

fn check(ok: bool, msg: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(corrupt(msg)) }
}

fn check_name(name: &[u8]) -> Result<()> {
    check(
        !name.is_empty() && name.len() <= NAME_MAX,
        "VFS record name length is not 1..=255",
    )?;
    check(
        !name.iter().any(|&b| b == 0 || b == b'/'),
        "VFS record name holds NUL or '/'",
    )?;
    check(
        name != b"." && name != b"..",
        "VFS record name is '.' or '..'",
    )
}

/// The end of a write, or `None` when it passes [`MAX_FILE_SIZE`].
fn write_end(offset: u64, len: usize) -> Option<u64> {
    let end = offset.checked_add(u64::try_from(len).ok()?)?;
    (end <= MAX_FILE_SIZE).then_some(end)
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self
            .buf
            .split_at_checked(n)
            .ok_or_else(|| corrupt("VFS record payload is truncated"))?;
        self.buf = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| corrupt("VFS record payload is truncated"))
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn id(&mut self) -> Result<InodeId> {
        InodeId::new(self.u64()?).ok_or_else(|| corrupt("VFS record holds inode id 0"))
    }

    fn name(&mut self) -> Result<Vec<u8>> {
        let len = usize::from(self.u8()?);
        Ok(self.take(len)?.to_vec())
    }

    fn flag(&mut self, what: &'static str) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(corrupt(what)),
        }
    }

    fn inode(&mut self) -> Result<InodeRecord> {
        let len = usize::from(self.u16()?);
        InodeRecord::decode(self.take(len)?).map_err(|e| {
            if e.kind() == ErrorKind::UnsupportedFormat {
                // An unknown inode record version is a format question (INV-9), not damage.
                e
            } else {
                corrupt("VFS record holds an invalid inode image").with_source(e)
            }
        })
    }

    fn finish(self) -> Result<()> {
        check(self.buf.is_empty(), "VFS record payload has trailing bytes")
    }
}

/// Decodes the payload of a VFS record.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for an unknown kind inside `0x0100..=0x01FF`, a payload
/// version other than 2, or an INIT schema stamp this binary does not support (newer version,
/// unknown incompatible bit, or no MB-3 bit). [`ErrorKind::Corrupt`] for everything else that is
/// wrong: a kind outside that range, truncation, trailing bytes, id 0, an invalid name, an
/// invalid or wrongly typed inode image, an oversized write, a size or offset + length above
/// [`MAX_FILE_SIZE`], a bad flag, a same-directory flag that contradicts the ids, an impossible
/// id relation, a wrong cookie, a bad survivor image, a limit below 2, or a non-zero reserved
/// SETATTR flag bit.
pub fn decode(kind: u16, payload: &[u8]) -> Result<Record> {
    if !(KIND_RANGE_START..=KIND_RANGE_END).contains(&kind) {
        return Err(corrupt("record kind is not a VFS kind"));
    }
    if !(KIND_INIT..=KIND_LINK).contains(&kind) {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "unknown VFS record kind",
        ));
    }
    let mut r = Reader { buf: payload };
    if r.u8()? != PAYLOAD_VERSION {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "unsupported VFS record payload version",
        ));
    }
    let record = match kind {
        KIND_INIT => Record::Init {
            format: decode_format(&mut r)?,
            root_inode: r.inode()?,
            limit: r.u64()?,
        },
        KIND_ALLOC => Record::Alloc { limit: r.u64()? },
        KIND_CREATE => Record::Create(decode_new_entry(&mut r)?),
        KIND_MKDIR => Record::Mkdir(decode_new_entry(&mut r)?),
        KIND_SYMLINK => Record::Symlink(decode_new_entry(&mut r)?),
        KIND_LINK => Record::Link(decode_link(&mut r)?),
        KIND_UNLINK => Record::Unlink(decode_unlink(&mut r)?),
        KIND_RMDIR => Record::Rmdir(decode_removal(&mut r)?),
        KIND_RENAME => Record::Rename(decode_rename(&mut r)?),
        KIND_SETATTR => Record::Setattr(decode_setattr(&mut r)?),
        _ => Record::Write(decode_write(&mut r)?),
    };
    r.finish()?;
    validate(&record)?;
    Ok(record)
}

/// INIT carries the dataset id (16 bytes) then the schema stamp (26 bytes); the stamp is checked
/// against [`SCHEMA_FORMAT`] (a newer or unknown incompatible stamp is `UnsupportedFormat`).
fn decode_format(r: &mut Reader<'_>) -> Result<FormatRecord> {
    let dataset = r.array::<16>()?;
    let stamp = r.array::<{ FORMAT_RECORD_LEN - 16 }>()?;
    FormatRecord::decode(&cat_format(&stamp, &dataset))
}

fn cat_format(stamp: &[u8], dataset: &[u8]) -> Vec<u8> {
    [stamp, dataset].concat()
}

fn decode_new_entry(r: &mut Reader<'_>) -> Result<NewEntry> {
    Ok(NewEntry {
        parent: r.id()?,
        name: r.name()?,
        child: r.id()?,
        child_inode: r.inode()?,
        parent_inode: r.inode()?,
        cookie: r.u64()?,
    })
}

fn decode_link(r: &mut Reader<'_>) -> Result<Link> {
    Ok(Link {
        parent: r.id()?,
        name: r.name()?,
        target: r.id()?,
        target_inode: r.inode()?,
        parent_inode: r.inode()?,
        cookie: r.u64()?,
    })
}

fn decode_unlink(r: &mut Reader<'_>) -> Result<Unlink> {
    let parent = r.id()?;
    let name = r.name()?;
    let victim = r.id()?;
    let victim_type = FileType::from_u8(r.u8()?)?;
    let cookie = r.u64()?;
    let survivor = if r.flag("UNLINK survivor flag is not 0 or 1")? {
        Some(r.inode()?)
    } else {
        None
    };
    let parent_inode = r.inode()?;
    Ok(Unlink {
        parent,
        name,
        victim,
        victim_type,
        cookie,
        survivor,
        parent_inode,
    })
}

fn decode_removal(r: &mut Reader<'_>) -> Result<Removal> {
    Ok(Removal {
        parent: r.id()?,
        name: r.name()?,
        victim: r.id()?,
        cookie: r.u64()?,
        parent_inode: r.inode()?,
    })
}

fn decode_rename(r: &mut Reader<'_>) -> Result<Rename> {
    let src_dir = r.id()?;
    let src_name = r.name()?;
    let src_cookie = r.u64()?;
    let dst_dir = r.id()?;
    let dst_name = r.name()?;
    let dst_cookie = r.u64()?;
    let moved = r.id()?;
    let moved_inode = r.inode()?;
    let src_dir_inode = r.inode()?;
    let dst_dir_inode = if r.flag("RENAME same-directory flag is not 0 or 1")? {
        None
    } else {
        Some(r.inode()?)
    };
    let replaced = if r.flag("RENAME replaced flag is not 0 or 1")? {
        let id = r.id()?;
        let cookie = r.u64()?;
        let file_type = FileType::from_u8(r.u8()?)?;
        let survivor = if r.flag("RENAME survivor flag is not 0 or 1")? {
            Some(r.inode()?)
        } else {
            None
        };
        Some(Replaced {
            id,
            cookie,
            file_type,
            survivor,
        })
    } else {
        None
    };
    let entry_type = FileType::from_u8(r.u8()?)?;
    Ok(Rename {
        src_dir,
        src_name,
        src_cookie,
        dst_dir,
        dst_name,
        dst_cookie,
        moved,
        moved_inode,
        src_dir_inode,
        dst_dir_inode,
        replaced,
        entry_type,
    })
}

fn decode_setattr(r: &mut Reader<'_>) -> Result<Setattr> {
    let id = r.id()?;
    let inode = r.inode()?;
    let flags = r.u8()?;
    check(
        flags & !SETATTR_SIZE_BIT == 0,
        "SETATTR reserved flag bit is set",
    )?;
    Ok(Setattr {
        id,
        inode,
        size_changed: flags & SETATTR_SIZE_BIT != 0,
    })
}

fn decode_write(r: &mut Reader<'_>) -> Result<Write> {
    let id = r.id()?;
    let offset = r.u64()?;
    let inode = r.inode()?;
    let len = usize::try_from(r.u32()?).map_err(|_| corrupt("WRITE data is too large"))?;
    check(len <= MAX_IO, "WRITE data exceeds MAX_IO")?;
    let data = r.take(len)?.to_vec();
    Ok(Write {
        id,
        offset,
        inode,
        data,
    })
}

/// Every structural rule that needs no current state (R-1.5-21). Run by [`decode`] and by
/// [`encode`], so the two accept the same records.
fn validate(record: &Record) -> Result<()> {
    match record {
        Record::Init {
            format,
            root_inode,
            limit,
        } => {
            format.stamp.check(SCHEMA_FORMAT)?;
            if format.stamp.incompat & INCOMPAT_MB3 == 0 {
                return Err(Error::new(
                    ErrorKind::UnsupportedFormat,
                    "INIT stamp lacks the MB-3 incompat bit",
                ));
            }
            check(*limit >= 2, "INIT limit is below 2")?;
            check_image(root_inode)?;
            check(
                root_inode.file_type == FileType::Directory,
                "INIT root image is not a directory",
            )
        }
        Record::Alloc { limit } => check(*limit >= 2, "ALLOC limit is below 2"),
        Record::Create(e) => validate_new_entry(e, FileType::Regular),
        Record::Mkdir(e) => validate_new_entry(e, FileType::Directory),
        Record::Symlink(e) => validate_new_entry(e, FileType::Symlink),
        Record::Link(e) => validate_link(e),
        Record::Unlink(e) => validate_unlink(e),
        Record::Rmdir(e) => validate_rmdir(e),
        Record::Rename(e) => validate_rename(e),
        Record::Setattr(e) => {
            check_image(&e.inode)?;
            if e.size_changed {
                check(
                    e.inode.file_type == FileType::Regular,
                    "SETATTR changes the size of something that is not a file",
                )?;
                check(
                    e.inode.size <= MAX_FILE_SIZE,
                    "SETATTR size exceeds the maximum file size",
                )?;
            }
            Ok(())
        }
        Record::Write(e) => {
            check(e.data.len() <= MAX_IO, "WRITE data exceeds MAX_IO")?;
            check_image(&e.inode)?;
            check(
                e.inode.file_type == FileType::Regular,
                "WRITE image is not a regular file",
            )?;
            check(
                e.inode.size <= MAX_FILE_SIZE,
                "WRITE image size exceeds the maximum file size",
            )?;
            let end = write_end(e.offset, e.data.len())
                .ok_or_else(|| corrupt("WRITE end exceeds the maximum file size"))?;
            check(
                e.inode.size >= end,
                "WRITE image size does not cover the written range",
            )
        }
    }
}

/// Rules of one inode image that hold whatever record carries it: the symlink target is present
/// exactly for a symlink and within limits, a verifier sits on a regular file, and only a
/// directory has a parent link. [`InodeRecord::decode`] enforces the same, so an image that
/// passes here encodes to bytes that decode.
fn check_image(inode: &InodeRecord) -> Result<()> {
    match (&inode.target, inode.file_type) {
        (Some(t), FileType::Symlink) => {
            check(
                !t.is_empty() && t.len() <= MAX_SYMLINK_TARGET,
                "symlink image target length is not 1..=4096",
            )?;
            check(!t.contains(&0), "symlink image target holds NUL")?;
            check(
                u64::try_from(t.len()).ok() == Some(inode.size),
                "symlink image size differs from its target length",
            )?;
        }
        (None, FileType::Symlink) | (Some(_), FileType::Regular | FileType::Directory) => {
            return Err(corrupt("inode image target does not match its type"));
        }
        (None, FileType::Regular | FileType::Directory) => {}
    }
    check(
        inode.create_verifier.is_none() || inode.file_type == FileType::Regular,
        "create verifier on an image that is not a file",
    )?;
    check(
        inode.file_type == FileType::Directory || inode.parent.is_none(),
        "image of a non-directory holds a parent link",
    )
}

/// The cookie of an entry added to the directory whose post-image is `dir` (R-MB3-4).
fn check_added_cookie(cookie: u64, dir: &InodeRecord) -> Result<()> {
    check(
        cookie >= MIN_COOKIE && dir.change.checked_add(1) == Some(cookie),
        "entry cookie is not the directory change plus one",
    )
}

fn check_dir_image(inode: &InodeRecord, msg: &'static str) -> Result<()> {
    check_image(inode)?;
    check(inode.file_type == FileType::Directory, msg)
}

fn validate_new_entry(e: &NewEntry, child_type: FileType) -> Result<()> {
    check_name(&e.name)?;
    check_image(&e.child_inode)?;
    check_dir_image(&e.parent_inode, "parent image is not a directory")?;
    check(
        e.child != e.parent && e.child != InodeId::ROOT,
        "new inode is its own parent or the root",
    )?;
    check(
        e.child_inode.file_type == child_type,
        "new inode image has the wrong type",
    )?;
    match child_type {
        FileType::Regular => {
            check(e.child_inode.size == 0, "new file image has a non-zero size")?;
            check(e.child_inode.nlink == 1, "new file image nlink is not 1")?;
        }
        FileType::Directory => {
            check(
                e.child_inode.size == 0,
                "new directory image has a non-zero size",
            )?;
            check(
                e.child_inode.nlink == 2,
                "new directory image nlink is not 2",
            )?;
            check(
                e.child_inode.parent == Some(e.parent),
                "new directory image does not name its parent",
            )?;
        }
        FileType::Symlink => {
            check(e.child_inode.nlink == 1, "new symlink image nlink is not 1")?;
        }
    }
    check_added_cookie(e.cookie, &e.parent_inode)
}

fn validate_link(e: &Link) -> Result<()> {
    check_name(&e.name)?;
    check_image(&e.target_inode)?;
    check_dir_image(&e.parent_inode, "parent image is not a directory")?;
    check(
        e.target_inode.file_type != FileType::Directory,
        "LINK target is a directory",
    )?;
    check(
        e.target != e.parent && e.target != InodeId::ROOT,
        "LINK target is its own parent or the root",
    )?;
    check(
        e.target_inode.nlink >= 2 && e.target_inode.nlink <= LINK_MAX,
        "LINK target image nlink is not 2..=LINK_MAX",
    )?;
    check_added_cookie(e.cookie, &e.parent_inode)
}

fn check_survivor(
    survivor: Option<&InodeRecord>,
    file_type: FileType,
    msg: &'static str,
) -> Result<()> {
    if let Some(s) = survivor {
        check_image(s)?;
        check(
            s.file_type == file_type && s.nlink >= 1 && s.nlink < LINK_MAX,
            msg,
        )?;
    }
    Ok(())
}

fn validate_unlink(e: &Unlink) -> Result<()> {
    check_name(&e.name)?;
    check_dir_image(&e.parent_inode, "parent image is not a directory")?;
    check(
        e.victim != e.parent && e.victim != InodeId::ROOT,
        "removed inode is its own parent or the root",
    )?;
    check(
        e.victim_type != FileType::Directory,
        "UNLINK victim is a directory",
    )?;
    check(e.cookie >= MIN_COOKIE, "UNLINK cookie is below 3")?;
    check_survivor(
        e.survivor.as_ref(),
        e.victim_type,
        "UNLINK survivor image is not the victim with nlink at least 1",
    )
}

fn validate_rmdir(e: &Removal) -> Result<()> {
    check_name(&e.name)?;
    check_dir_image(&e.parent_inode, "parent image is not a directory")?;
    check(
        e.victim != e.parent && e.victim != InodeId::ROOT,
        "removed inode is its own parent or the root",
    )?;
    check(e.cookie >= MIN_COOKIE, "RMDIR cookie is below 3")
}

fn validate_rename(e: &Rename) -> Result<()> {
    check_name(&e.src_name)?;
    check_name(&e.dst_name)?;
    check_image(&e.moved_inode)?;
    check(
        e.moved_inode.file_type == e.entry_type,
        "RENAME entry type differs from the moved inode image",
    )?;
    if e.entry_type == FileType::Directory {
        // For a move within one directory `dst_dir` is also the source directory.
        check(
            e.moved_inode.parent == Some(e.dst_dir),
            "moved directory image does not name its new parent",
        )?;
    }
    check_dir_image(
        &e.src_dir_inode,
        "source directory image is not a directory",
    )?;
    let same_dir = e.src_dir == e.dst_dir;
    check(
        same_dir == e.dst_dir_inode.is_none(),
        "RENAME same-directory flag contradicts the directory ids",
    )?;
    if let Some(dst) = &e.dst_dir_inode {
        check_dir_image(dst, "destination directory image is not a directory")?;
    }
    check(
        !(same_dir && e.src_name == e.dst_name),
        "RENAME onto its own name",
    )?;
    let special = |id: InodeId| id == InodeId::ROOT || id == e.src_dir || id == e.dst_dir;
    check(
        !special(e.moved),
        "RENAME moves the root or one of its directories",
    )?;
    check(e.src_cookie >= MIN_COOKIE, "RENAME source cookie is below 3")?;
    check_added_cookie(
        e.dst_cookie,
        e.dst_dir_inode.as_ref().unwrap_or(&e.src_dir_inode),
    )?;
    if let Some(rep) = &e.replaced {
        check(
            rep.id != e.moved && !special(rep.id),
            "RENAME replaces itself, the root or one of its directories",
        )?;
        check(rep.cookie >= MIN_COOKIE, "RENAME replaced cookie is below 3")?;
        if e.entry_type == FileType::Directory {
            check(
                rep.file_type == FileType::Directory && rep.survivor.is_none(),
                "RENAME of a directory replaces something that is not a directory",
            )?;
        } else {
            check(
                rep.file_type != FileType::Directory,
                "RENAME of a non-directory replaces a directory",
            )?;
            check_survivor(
                rep.survivor.as_ref(),
                rep.file_type,
                "RENAME survivor image is not the replaced inode with nlink at least 1",
            )?;
        }
    }
    Ok(())
}

fn put_id(out: &mut Vec<u8>, id: InodeId) {
    out.extend_from_slice(&id.to_be_bytes());
}

fn put_name(out: &mut Vec<u8>, name: &[u8]) -> Result<()> {
    let len = u8::try_from(name.len()).map_err(|_| corrupt("name is longer than 255 bytes"))?;
    out.push(len);
    out.extend_from_slice(name);
    Ok(())
}

fn put_inode(out: &mut Vec<u8>, inode: &InodeRecord) -> Result<()> {
    let bytes = inode.encode();
    let len = u16::try_from(bytes.len()).map_err(|_| corrupt("inode image is too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&bytes);
    Ok(())
}

fn put_opt_inode(out: &mut Vec<u8>, inode: Option<&InodeRecord>) -> Result<()> {
    match inode {
        None => out.push(0),
        Some(i) => {
            out.push(1);
            put_inode(out, i)?;
        }
    }
    Ok(())
}

/// Encodes a record as `(kind, payload)`; the payload starts with the payload version.
///
/// # Errors
///
/// The records [`decode`] refuses are refused here with the same error kind
/// ([`ErrorKind::Corrupt`], or [`ErrorKind::UnsupportedFormat`] for an INIT stamp), so what
/// `encode` emits always decodes.
pub fn encode(record: &Record) -> Result<(u16, Vec<u8>)> {
    validate(record)?;
    encode_unchecked(record)
}

/// The wire form without the structural checks; fails only for lengths the wire cannot hold.
/// Tests use it to build payloads that [`decode`] must refuse.
fn encode_unchecked(record: &Record) -> Result<(u16, Vec<u8>)> {
    let mut out = vec![PAYLOAD_VERSION];
    let kind = match record {
        Record::Init {
            format,
            root_inode,
            limit,
        } => {
            out.extend_from_slice(&format.dataset.to_bytes());
            out.extend_from_slice(&format.stamp.encode());
            put_inode(&mut out, root_inode)?;
            out.extend_from_slice(&limit.to_be_bytes());
            KIND_INIT
        }
        Record::Alloc { limit } => {
            out.extend_from_slice(&limit.to_be_bytes());
            KIND_ALLOC
        }
        Record::Create(e) => {
            encode_new_entry(&mut out, e)?;
            KIND_CREATE
        }
        Record::Mkdir(e) => {
            encode_new_entry(&mut out, e)?;
            KIND_MKDIR
        }
        Record::Symlink(e) => {
            encode_new_entry(&mut out, e)?;
            KIND_SYMLINK
        }
        Record::Link(e) => {
            put_id(&mut out, e.parent);
            put_name(&mut out, &e.name)?;
            put_id(&mut out, e.target);
            put_inode(&mut out, &e.target_inode)?;
            put_inode(&mut out, &e.parent_inode)?;
            out.extend_from_slice(&e.cookie.to_be_bytes());
            KIND_LINK
        }
        Record::Unlink(e) => {
            put_id(&mut out, e.parent);
            put_name(&mut out, &e.name)?;
            put_id(&mut out, e.victim);
            out.push(e.victim_type.as_u8());
            out.extend_from_slice(&e.cookie.to_be_bytes());
            put_opt_inode(&mut out, e.survivor.as_ref())?;
            put_inode(&mut out, &e.parent_inode)?;
            KIND_UNLINK
        }
        Record::Rmdir(e) => {
            put_id(&mut out, e.parent);
            put_name(&mut out, &e.name)?;
            put_id(&mut out, e.victim);
            out.extend_from_slice(&e.cookie.to_be_bytes());
            put_inode(&mut out, &e.parent_inode)?;
            KIND_RMDIR
        }
        Record::Rename(e) => {
            encode_rename(&mut out, e)?;
            KIND_RENAME
        }
        Record::Setattr(e) => {
            put_id(&mut out, e.id);
            put_inode(&mut out, &e.inode)?;
            out.push(if e.size_changed { SETATTR_SIZE_BIT } else { 0 });
            KIND_SETATTR
        }
        Record::Write(e) => {
            let len =
                u32::try_from(e.data.len()).map_err(|_| corrupt("WRITE data is too large"))?;
            put_id(&mut out, e.id);
            out.extend_from_slice(&e.offset.to_be_bytes());
            put_inode(&mut out, &e.inode)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&e.data);
            KIND_WRITE
        }
    };
    Ok((kind, out))
}

fn encode_new_entry(out: &mut Vec<u8>, e: &NewEntry) -> Result<()> {
    put_id(out, e.parent);
    put_name(out, &e.name)?;
    put_id(out, e.child);
    put_inode(out, &e.child_inode)?;
    put_inode(out, &e.parent_inode)?;
    out.extend_from_slice(&e.cookie.to_be_bytes());
    Ok(())
}

fn encode_rename(out: &mut Vec<u8>, e: &Rename) -> Result<()> {
    put_id(out, e.src_dir);
    put_name(out, &e.src_name)?;
    out.extend_from_slice(&e.src_cookie.to_be_bytes());
    put_id(out, e.dst_dir);
    put_name(out, &e.dst_name)?;
    out.extend_from_slice(&e.dst_cookie.to_be_bytes());
    put_id(out, e.moved);
    put_inode(out, &e.moved_inode)?;
    put_inode(out, &e.src_dir_inode)?;
    match &e.dst_dir_inode {
        None => out.push(1),
        Some(inode) => {
            out.push(0);
            put_inode(out, inode)?;
        }
    }
    match &e.replaced {
        None => out.push(0),
        Some(rep) => {
            out.push(1);
            put_id(out, rep.id);
            out.extend_from_slice(&rep.cookie.to_be_bytes());
            out.push(rep.file_type.as_u8());
            put_opt_inode(out, rep.survivor.as_ref())?;
        }
    }
    out.push(e.entry_type.as_u8());
    Ok(())
}

/// Maps a record to its engine and data effects (`WP-MB3.md` §3.2), in application order.
#[must_use]
pub fn effects(record: &Record) -> Effects {
    let mut fx = Effects::default();
    match record {
        Record::Init {
            format,
            root_inode,
            limit,
        } => {
            fx.engine
                .push(EngineEffect::PutFormat(format.encode().to_vec()));
            put_inode_effect(&mut fx, InodeId::ROOT, root_inode);
            fx.engine.push(EngineEffect::PutAllocLimit(*limit));
            fx.engine.push(EngineEffect::PutCheckpoint(0));
        }
        Record::Alloc { limit } => fx.engine.push(EngineEffect::PutAllocLimit(*limit)),
        Record::Create(e) => {
            new_entry_effects(&mut fx, e);
            fx.data.push(DataEffect::CreateEmpty(e.child));
        }
        Record::Mkdir(e) | Record::Symlink(e) => new_entry_effects(&mut fx, e),
        Record::Link(e) => {
            fx.engine.push(EngineEffect::PutDirent {
                parent: e.parent,
                name: e.name.clone(),
                child: e.target,
                file_type: e.target_inode.file_type.as_u8(),
                cookie: e.cookie,
            });
            put_inode_effect(&mut fx, e.target, &e.target_inode);
            put_inode_effect(&mut fx, e.parent, &e.parent_inode);
        }
        Record::Unlink(e) => {
            fx.engine.push(EngineEffect::DeleteDirent {
                parent: e.parent,
                name: e.name.clone(),
                cookie: e.cookie,
            });
            victim_effects(&mut fx, e.victim, e.victim_type, e.survivor.as_ref());
            put_inode_effect(&mut fx, e.parent, &e.parent_inode);
        }
        Record::Rmdir(e) => {
            fx.engine.push(EngineEffect::DeleteDirent {
                parent: e.parent,
                name: e.name.clone(),
                cookie: e.cookie,
            });
            fx.engine.push(EngineEffect::DeleteInode(e.victim));
            put_inode_effect(&mut fx, e.parent, &e.parent_inode);
        }
        Record::Rename(e) => rename_effects(&mut fx, e),
        Record::Setattr(e) => {
            put_inode_effect(&mut fx, e.id, &e.inode);
            if e.size_changed {
                fx.data.push(DataEffect::Truncate(e.id, e.inode.size));
            }
        }
        Record::Write(e) => {
            put_inode_effect(&mut fx, e.id, &e.inode);
            fx.data
                .push(DataEffect::WriteAt(e.id, e.offset, e.data.clone()));
        }
    }
    fx
}

fn put_inode_effect(fx: &mut Effects, id: InodeId, inode: &InodeRecord) {
    fx.engine.push(EngineEffect::PutInode(id, inode.encode()));
}

/// A name of a file or symlink went: the inode stays as `survivor` or goes (with its host file
/// when it is a regular file, R-MB3-23).
fn victim_effects(
    fx: &mut Effects,
    id: InodeId,
    file_type: FileType,
    survivor: Option<&InodeRecord>,
) {
    if let Some(s) = survivor {
        put_inode_effect(fx, id, s);
    } else {
        fx.engine.push(EngineEffect::DeleteInode(id));
        if file_type == FileType::Regular {
            fx.data.push(DataEffect::Remove(id));
        }
    }
}

fn new_entry_effects(fx: &mut Effects, e: &NewEntry) {
    put_inode_effect(fx, e.child, &e.child_inode);
    fx.engine.push(EngineEffect::PutDirent {
        parent: e.parent,
        name: e.name.clone(),
        child: e.child,
        file_type: e.child_inode.file_type.as_u8(),
        cookie: e.cookie,
    });
    put_inode_effect(fx, e.parent, &e.parent_inode);
}

fn rename_effects(fx: &mut Effects, e: &Rename) {
    fx.engine.push(EngineEffect::DeleteDirent {
        parent: e.src_dir,
        name: e.src_name.clone(),
        cookie: e.src_cookie,
    });
    fx.engine.push(EngineEffect::PutDirent {
        parent: e.dst_dir,
        name: e.dst_name.clone(),
        child: e.moved,
        file_type: e.entry_type.as_u8(),
        cookie: e.dst_cookie,
    });
    put_inode_effect(fx, e.moved, &e.moved_inode);
    put_inode_effect(fx, e.src_dir, &e.src_dir_inode);
    if let Some(inode) = &e.dst_dir_inode {
        put_inode_effect(fx, e.dst_dir, inode);
    }
    if let Some(rep) = &e.replaced {
        fx.engine.push(EngineEffect::DeleteCookie {
            parent: e.dst_dir,
            cookie: rep.cookie,
        });
        victim_effects(fx, rep.id, rep.file_type, rep.survivor.as_ref());
    }
}

