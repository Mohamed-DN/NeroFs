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
#[allow(
    clippy::large_enum_variant,
    reason = "a record is built, encoded and dropped once per operation; boxing the rename variant would only add an allocation"
)]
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
            check(
                e.child_inode.size == 0,
                "new file image has a non-zero size",
            )?;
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
    check(
        e.src_cookie >= MIN_COOKIE,
        "RENAME source cookie is below 3",
    )?;
    check_added_cookie(
        e.dst_cookie,
        e.dst_dir_inode.as_ref().unwrap_or(&e.src_dir_inode),
    )?;
    if let Some(rep) = &e.replaced {
        check(
            rep.id != e.moved && !special(rep.id),
            "RENAME replaces itself, the root or one of its directories",
        )?;
        check(
            rep.cookie >= MIN_COOKIE,
            "RENAME replaced cookie is below 3",
        )?;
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

#[cfg(test)]
mod tests {
    use nerofs_core::format::FormatStamp;
    use nerofs_core::id::{DatasetId, Generation};
    use nerofs_core::rand::{Rng, SeededRng};
    use nerofs_core::time::Timestamp;
    use nerofs_metadata::schema::Mode;

    use super::*;

    fn id(n: u64) -> InodeId {
        InodeId::new(n).unwrap()
    }

    fn ts() -> Timestamp {
        Timestamp::new(0, 0).unwrap()
    }

    fn err_kind(kind: u16, payload: &[u8]) -> ErrorKind {
        decode(kind, payload).unwrap_err().kind()
    }

    fn be(n: u64) -> [u8; 8] {
        n.to_be_bytes()
    }

    // ----- builders of inode images (struct side) -----

    fn base(file_type: FileType, size: u64, nlink: u32, change: u64) -> InodeRecord {
        InodeRecord {
            file_type,
            mode: Mode::new(0o644).unwrap(),
            uid: 1,
            gid: 2,
            size,
            nlink,
            generation: Generation::INITIAL,
            change,
            parent: None,
            atime: ts(),
            mtime: ts(),
            ctime: ts(),
            btime: ts(),
            target: None,
            create_verifier: None,
        }
    }

    fn file(size: u64, nlink: u32, change: u64) -> InodeRecord {
        base(FileType::Regular, size, nlink, change)
    }

    fn dir(size: u64, change: u64, parent: u64) -> InodeRecord {
        InodeRecord {
            parent: Some(id(parent)),
            ..base(FileType::Directory, size, 2, change)
        }
    }

    fn link_inode(target: &[u8]) -> InodeRecord {
        InodeRecord {
            target: Some(target.to_vec()),
            ..base(FileType::Symlink, target.len() as u64, 1, 1)
        }
    }

    // ----- the same images written by hand (wire side, independent of `InodeRecord::encode`) ---

    /// The 99-byte inode wire form plus body and verifier, written by hand.
    fn wire(
        file_type: u8,
        size: u64,
        nlink: u32,
        change: u64,
        parent: u64,
        body: &[u8],
        verifier: Option<[u8; 8]>,
    ) -> Vec<u8> {
        let mut v = vec![1, file_type];
        v.extend_from_slice(&u16::from(verifier.is_some()).to_be_bytes()); // flags
        v.extend_from_slice(&[0, 0, 0x01, 0xA4]); // mode 0o644
        v.extend_from_slice(&[0, 0, 0, 1]); // uid
        v.extend_from_slice(&[0, 0, 0, 2]); // gid
        v.extend_from_slice(&size.to_be_bytes());
        v.extend_from_slice(&nlink.to_be_bytes());
        v.extend_from_slice(&[0; 4]); // generation
        v.extend_from_slice(&change.to_be_bytes());
        v.extend_from_slice(&parent.to_be_bytes());
        v.extend_from_slice(&[0; 48]); // four timestamps
        v.push(match file_type {
            1 => 1, // native-by-id
            2 => 0, // none
            _ => 2, // inline
        });
        v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        v.extend_from_slice(body);
        if let Some(t) = verifier {
            v.extend_from_slice(&t);
        }
        v
    }

    /// An image with its `u16` length prefix, as it appears in a payload.
    fn pimg(image: &[u8]) -> Vec<u8> {
        let mut v = u16::try_from(image.len()).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(image);
        v
    }

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn format() -> FormatRecord {
        FormatRecord::current(DatasetId::from_bytes([0x11; 16]))
    }

    // ----- records -----

    fn new_file() -> NewEntry {
        NewEntry {
            parent: id(1),
            name: b"a".to_vec(),
            child: id(2),
            child_inode: file(0, 1, 1),
            parent_inode: dir(1, 2, 1),
            cookie: 3,
        }
    }

    fn new_dir() -> NewEntry {
        NewEntry {
            parent: id(1),
            name: b"d".to_vec(),
            child: id(3),
            child_inode: dir(0, 1, 1),
            parent_inode: dir(2, 3, 1),
            cookie: 4,
        }
    }

    fn new_symlink() -> NewEntry {
        NewEntry {
            parent: id(1),
            name: b"l".to_vec(),
            child: id(2),
            child_inode: link_inode(b"tgt"),
            parent_inode: dir(1, 2, 1),
            cookie: 3,
        }
    }

    fn new_excl() -> NewEntry {
        let mut e = new_file();
        e.child_inode.create_verifier = Some([1, 2, 3, 4, 5, 6, 7, 8]);
        e
    }

    fn link() -> Link {
        Link {
            parent: id(1),
            name: b"h".to_vec(),
            target: id(2),
            target_inode: file(5, 2, 3),
            parent_inode: dir(2, 3, 1),
            cookie: 4,
        }
    }

    fn unlink_last() -> Unlink {
        Unlink {
            parent: id(1),
            name: b"a".to_vec(),
            victim: id(2),
            victim_type: FileType::Regular,
            cookie: 3,
            survivor: None,
            parent_inode: dir(0, 4, 1),
        }
    }

    fn unlink_survivor() -> Unlink {
        Unlink {
            survivor: Some(file(5, 1, 4)),
            ..unlink_last()
        }
    }

    fn unlink_symlink() -> Unlink {
        Unlink {
            victim_type: FileType::Symlink,
            ..unlink_last()
        }
    }

    fn removal() -> Removal {
        Removal {
            parent: id(1),
            name: b"d".to_vec(),
            victim: id(3),
            cookie: 4,
            parent_inode: dir(0, 5, 1),
        }
    }

    fn rename_same_dir() -> Rename {
        Rename {
            src_dir: id(1),
            src_name: b"a".to_vec(),
            src_cookie: 3,
            dst_dir: id(1),
            dst_name: b"b".to_vec(),
            dst_cookie: 6,
            moved: id(2),
            moved_inode: file(0, 1, 5),
            src_dir_inode: dir(1, 5, 1),
            dst_dir_inode: None,
            replaced: None,
            entry_type: FileType::Regular,
        }
    }

    fn rename_cross_replacing() -> Rename {
        Rename {
            src_dir: id(1),
            src_name: b"a".to_vec(),
            src_cookie: 3,
            dst_dir: id(4),
            dst_name: b"b".to_vec(),
            dst_cookie: 8,
            moved: id(2),
            moved_inode: file(0, 1, 5),
            src_dir_inode: dir(0, 5, 1),
            dst_dir_inode: Some(dir(1, 7, 1)),
            replaced: Some(Replaced {
                id: id(5),
                cookie: 5,
                file_type: FileType::Regular,
                survivor: Some(file(9, 1, 6)),
            }),
            entry_type: FileType::Regular,
        }
    }

    fn rename_dir_over_dir() -> Rename {
        Rename {
            moved: id(3),
            moved_inode: dir(0, 5, 4),
            entry_type: FileType::Directory,
            replaced: Some(Replaced {
                id: id(5),
                cookie: 5,
                file_type: FileType::Directory,
                survivor: None,
            }),
            ..rename_cross_replacing()
        }
    }

    fn setattr(size_changed: bool) -> Setattr {
        Setattr {
            id: id(2),
            inode: file(7, 1, 3),
            size_changed,
        }
    }

    fn write_rec() -> Write {
        Write {
            id: id(2),
            offset: 4,
            inode: file(7, 1, 3),
            data: b"abc".to_vec(),
        }
    }

    fn all_records() -> Vec<Record> {
        vec![
            Record::Init {
                format: format(),
                root_inode: dir(0, 1, 1),
                limit: 1025,
            },
            Record::Alloc { limit: 2049 },
            Record::Create(new_file()),
            Record::Create(new_excl()),
            Record::Mkdir(new_dir()),
            Record::Symlink(new_symlink()),
            Record::Link(link()),
            Record::Unlink(unlink_last()),
            Record::Unlink(unlink_survivor()),
            Record::Unlink(unlink_symlink()),
            Record::Rmdir(removal()),
            Record::Rename(rename_same_dir()),
            Record::Rename(rename_cross_replacing()),
            Record::Rename(rename_dir_over_dir()),
            Record::Setattr(setattr(true)),
            Record::Setattr(setattr(false)),
            Record::Write(write_rec()),
        ]
    }

    fn raw(record: &Record) -> (u16, Vec<u8>) {
        encode_unchecked(record).unwrap()
    }

    /// `encode` refuses the record and so does `decode` of its unchecked wire form.
    fn assert_refused(record: &Record) {
        assert_eq!(encode(record).unwrap_err().kind(), ErrorKind::Corrupt);
        let (kind, payload) = raw(record);
        assert_eq!(err_kind(kind, &payload), ErrorKind::Corrupt);
    }

    // ----- golden bytes (R-MB3 test list: one per record kind) -----

    fn golden() -> Vec<(Record, u16, Vec<u8>)> {
        let c = |parts: &[&[u8]]| cat(parts);
        let v = [2u8];
        let dir_img = |size, change, parent| pimg(&wire(2, size, 2, change, parent, b"", None));
        let file_img = |size, nlink, change| pimg(&wire(1, size, nlink, change, 0, b"", None));
        vec![
            (
                Record::Init {
                    format: format(),
                    root_inode: dir(0, 1, 1),
                    limit: 1025,
                },
                KIND_INIT,
                c(&[
                    &v,
                    &[0x11; 16],
                    &format().stamp.encode(),
                    &dir_img(0, 1, 1),
                    &be(1025),
                ]),
            ),
            (
                Record::Alloc { limit: 2049 },
                KIND_ALLOC,
                c(&[&v, &be(2049)]),
            ),
            (
                Record::Create(new_file()),
                KIND_CREATE,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'a'],
                    &be(2),
                    &file_img(0, 1, 1),
                    &dir_img(1, 2, 1),
                    &be(3),
                ]),
            ),
            (
                // The exclusive-create verifier rides on the child image (flags bit 0, 8-byte
                // tail); the record layout is the CREATE one.
                Record::Create(new_excl()),
                KIND_CREATE,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'a'],
                    &be(2),
                    &pimg(&wire(1, 0, 1, 1, 0, b"", Some([1, 2, 3, 4, 5, 6, 7, 8]))),
                    &dir_img(1, 2, 1),
                    &be(3),
                ]),
            ),
            (
                Record::Mkdir(new_dir()),
                KIND_MKDIR,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'd'],
                    &be(3),
                    &dir_img(0, 1, 1),
                    &dir_img(2, 3, 1),
                    &be(4),
                ]),
            ),
            (
                Record::Symlink(new_symlink()),
                KIND_SYMLINK,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'l'],
                    &be(2),
                    &pimg(&wire(3, 3, 1, 1, 0, b"tgt", None)),
                    &dir_img(1, 2, 1),
                    &be(3),
                ]),
            ),
            (
                Record::Link(link()),
                KIND_LINK,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'h'],
                    &be(2),
                    &file_img(5, 2, 3),
                    &dir_img(2, 3, 1),
                    &be(4),
                ]),
            ),
            (
                Record::Unlink(unlink_last()),
                KIND_UNLINK,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'a'],
                    &be(2),
                    &[1],
                    &be(3),
                    &[0],
                    &dir_img(0, 4, 1),
                ]),
            ),
            (
                Record::Unlink(unlink_survivor()),
                KIND_UNLINK,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'a'],
                    &be(2),
                    &[1],
                    &be(3),
                    &[1],
                    &file_img(5, 1, 4),
                    &dir_img(0, 4, 1),
                ]),
            ),
            (
                Record::Unlink(unlink_symlink()),
                KIND_UNLINK,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'a'],
                    &be(2),
                    &[3],
                    &be(3),
                    &[0],
                    &dir_img(0, 4, 1),
                ]),
            ),
            (
                Record::Rmdir(removal()),
                KIND_RMDIR,
                c(&[&v, &be(1), &[1, b'd'], &be(3), &be(4), &dir_img(0, 5, 1)]),
            ),
            (
                Record::Rename(rename_same_dir()),
                KIND_RENAME,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'a'],
                    &be(3),
                    &be(1),
                    &[1, b'b'],
                    &be(6),
                    &be(2),
                    &file_img(0, 1, 5),
                    &dir_img(1, 5, 1),
                    &[1],
                    &[0],
                    &[1],
                ]),
            ),
            (
                Record::Rename(rename_cross_replacing()),
                KIND_RENAME,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'a'],
                    &be(3),
                    &be(4),
                    &[1, b'b'],
                    &be(8),
                    &be(2),
                    &file_img(0, 1, 5),
                    &dir_img(0, 5, 1),
                    &[0],
                    &dir_img(1, 7, 1),
                    &[1],
                    &be(5),
                    &be(5),
                    &[1],
                    &[1],
                    &file_img(9, 1, 6),
                    &[1],
                ]),
            ),
            (
                Record::Rename(rename_dir_over_dir()),
                KIND_RENAME,
                c(&[
                    &v,
                    &be(1),
                    &[1, b'a'],
                    &be(3),
                    &be(4),
                    &[1, b'b'],
                    &be(8),
                    &be(3),
                    &dir_img(0, 5, 4),
                    &dir_img(0, 5, 1),
                    &[0],
                    &dir_img(1, 7, 1),
                    &[1],
                    &be(5),
                    &be(5),
                    &[2],
                    &[0],
                    &[2],
                ]),
            ),
            (
                Record::Setattr(setattr(true)),
                KIND_SETATTR,
                c(&[&v, &be(2), &file_img(7, 1, 3), &[1]]),
            ),
            (
                Record::Setattr(setattr(false)),
                KIND_SETATTR,
                c(&[&v, &be(2), &file_img(7, 1, 3), &[0]]),
            ),
            (
                Record::Write(write_rec()),
                KIND_WRITE,
                c(&[
                    &v,
                    &be(2),
                    &be(4),
                    &file_img(7, 1, 3),
                    &[0, 0, 0, 3],
                    b"abc",
                ]),
            ),
        ]
    }

    #[test]
    fn golden_bytes_and_round_trip_for_every_kind() {
        let golden = golden();
        assert_eq!(golden.len(), all_records().len());
        for (record, kind, bytes) in &golden {
            let (k, payload) = encode(record).unwrap();
            assert_eq!(k, *kind, "{record:?}");
            assert_eq!(&payload, bytes, "{record:?}");
            assert_eq!(&decode(*kind, bytes).unwrap(), record);
        }
        // Every kind of the range 0x0101..=0x010B is covered.
        let kinds: std::collections::BTreeSet<u16> = golden.iter().map(|g| g.1).collect();
        assert_eq!(kinds, (KIND_INIT..=KIND_LINK).collect());
    }

    #[test]
    fn kind_numbers_are_pinned() {
        assert_eq!(
            [
                KIND_INIT,
                KIND_ALLOC,
                KIND_CREATE,
                KIND_MKDIR,
                KIND_UNLINK,
                KIND_RMDIR,
                KIND_RENAME,
                KIND_SETATTR,
                KIND_WRITE,
                KIND_SYMLINK,
                KIND_LINK
            ],
            [
                0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107, 0x0108, 0x0109, 0x010A,
                0x010B
            ]
        );
        assert_eq!(PAYLOAD_VERSION, 2);
    }

    // ----- kinds and versions -----

    #[test]
    fn unknown_kind_in_vfs_range_is_unsupported_format() {
        for kind in [0x0100, 0x010C, 0x010D, 0x0150, 0x01FF] {
            assert_eq!(
                err_kind(kind, &[2]),
                ErrorKind::UnsupportedFormat,
                "{kind:#x}"
            );
        }
    }

    #[test]
    fn kind_outside_vfs_range_is_corrupt() {
        for kind in [0, 0x00FF, 0x0200, 0xFFFF] {
            assert_eq!(err_kind(kind, &[2]), ErrorKind::Corrupt, "{kind:#x}");
        }
    }

    #[test]
    fn payload_version_other_than_two_is_unsupported_format() {
        for (_, kind, bytes) in golden() {
            for v in [0u8, 1, 3, 255] {
                let mut b = bytes.clone();
                b[0] = v;
                assert_eq!(err_kind(kind, &b), ErrorKind::UnsupportedFormat, "v{v}");
            }
        }
        // No payload at all is truncation, not a version question.
        assert_eq!(err_kind(KIND_ALLOC, &[]), ErrorKind::Corrupt);
    }

    // ----- framing -----

    #[test]
    fn trailing_bytes_are_corrupt() {
        for (_, kind, mut bytes) in golden() {
            bytes.push(0);
            assert_eq!(err_kind(kind, &bytes), ErrorKind::Corrupt);
        }
    }

    #[test]
    fn every_truncation_is_corrupt() {
        for (_, kind, bytes) in golden() {
            for cut in 0..bytes.len() {
                assert_eq!(
                    err_kind(kind, &bytes[..cut]),
                    ErrorKind::Corrupt,
                    "kind {kind:#x} cut at {cut} of {}",
                    bytes.len()
                );
            }
        }
    }

    #[test]
    fn id_zero_is_corrupt() {
        // Every field of 8 bytes that is an id, set to 0, in the first record of each shape.
        let all = golden();
        for (_, kind, bytes) in &all {
            if *kind == KIND_ALLOC || *kind == KIND_INIT {
                continue;
            }
            let mut b = bytes.clone();
            b[1..9].copy_from_slice(&[0; 8]);
            assert_eq!(err_kind(*kind, &b), ErrorKind::Corrupt, "{kind:#x}");
        }
    }

    #[test]
    fn name_rules_on_records() {
        let long = vec![b'x'; 256];
        for bad in [&b""[..], b".", b"..", b"a/b", b"a\0b", long.as_slice()] {
            let mut e = new_file();
            e.name = bad.to_vec();
            // A too-long name cannot be written at all; the others are refused by the checks.
            assert!(encode(&Record::Create(e.clone())).is_err());
            let mut l = link();
            l.name = bad.to_vec();
            assert!(encode(&Record::Link(l)).is_err());
            let mut u = unlink_last();
            u.name = bad.to_vec();
            assert!(encode(&Record::Unlink(u)).is_err());
            let mut r = rename_same_dir();
            r.dst_name = bad.to_vec();
            assert!(encode(&Record::Rename(r)).is_err());
        }
        // Wire level: a NUL, a slash, a dot name and length 0 in a decoded payload.
        let (_, kind, good) = golden().remove(2);
        for bad in [
            &[0u8, b'a'][..],
            &[1, 0],
            &[1, b'/'],
            &[1, b'.'],
            &[2, b'.', b'.'],
        ] {
            let mut b = good.clone();
            let len = usize::from(b[9]);
            b.splice(9..10 + len, bad.iter().copied());
            assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt, "{bad:?}");
        }
        // The longest name is fine.
        let mut e = new_file();
        e.name = vec![b'x'; 255];
        let (k, p) = encode(&Record::Create(e.clone())).unwrap();
        assert_eq!(decode(k, &p).unwrap(), Record::Create(e));
    }

    #[test]
    fn lengths_beyond_the_remaining_input_are_corrupt() {
        // An inode length longer than what follows, and a WRITE data length far beyond the input.
        let (_, kind, good) = golden().remove(2);
        let mut b = good.clone();
        b[19..21].copy_from_slice(&[0xFF, 0xFF]);
        assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt);
        let mut w = golden().pop().unwrap().2;
        let n = w.len();
        w[n - 7..n - 3].copy_from_slice(&[0x7F, 0xFF, 0xFF, 0xFF]);
        assert_eq!(err_kind(KIND_WRITE, &w), ErrorKind::Corrupt);
    }

    // ----- WRITE and SETATTR -----

    #[test]
    fn write_limits() {
        let mut w = write_rec();
        w.data = vec![1; MAX_IO];
        w.offset = 0;
        w.inode = file(MAX_IO as u64, 1, 3);
        let (k, p) = encode(&Record::Write(w.clone())).unwrap();
        assert_eq!(decode(k, &p).unwrap(), Record::Write(w.clone()));
        // One byte more than MAX_IO.
        w.data.push(1);
        w.inode = file(MAX_IO as u64 + 1, 1, 3);
        assert_refused(&Record::Write(w));
        // The end of a write at MAX_FILE_SIZE is fine, one past it is not.
        let mut w = write_rec();
        w.offset = MAX_FILE_SIZE - 3;
        w.inode = file(MAX_FILE_SIZE, 1, 3);
        let (k, p) = encode(&Record::Write(w.clone())).unwrap();
        assert_eq!(decode(k, &p).unwrap(), Record::Write(w.clone()));
        w.offset += 1;
        assert_refused(&Record::Write(w));
        // Overflow of offset + len.
        let mut w = write_rec();
        w.offset = u64::MAX - 1;
        assert_refused(&Record::Write(w));
    }

    #[test]
    fn write_image_must_cover_the_range_and_be_a_file() {
        let mut w = write_rec();
        w.inode = file(6, 1, 3); // offset 4 + 3 bytes = 7
        assert_refused(&Record::Write(w));
        let mut w = write_rec();
        w.inode = dir(7, 3, 1);
        assert_refused(&Record::Write(w));
        let mut w = write_rec();
        w.inode = link_inode(b"seven!!");
        assert_refused(&Record::Write(w));
    }

    #[test]
    fn setattr_flags_and_types() {
        let (_, kind, good) = golden().into_iter().find(|g| g.1 == KIND_SETATTR).unwrap();
        for flag in [2u8, 0x80, 0xFF] {
            let mut b = good.clone();
            *b.last_mut().unwrap() = flag;
            assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt, "flag {flag:#x}");
        }
        // A size change of a directory or a symlink is refused; a mode change of either is not.
        for inode in [dir(0, 3, 1), link_inode(b"x")] {
            let sized = Setattr {
                id: id(2),
                inode: inode.clone(),
                size_changed: true,
            };
            assert_refused(&Record::Setattr(sized));
            let plain = Setattr {
                id: id(2),
                inode,
                size_changed: false,
            };
            assert!(encode(&Record::Setattr(plain)).is_ok());
        }
        // A size above MAX_FILE_SIZE.
        let big = Setattr {
            inode: file(MAX_FILE_SIZE + 1, 1, 3),
            ..setattr(true)
        };
        assert_refused(&Record::Setattr(big));
    }

    // ----- cookies (R-MB3-4) -----

    #[test]
    fn the_cookie_of_an_added_entry_is_the_directory_change_plus_one() {
        let mut e = new_file();
        e.cookie = 4;
        assert_refused(&Record::Create(e.clone()));
        let mut s = new_symlink();
        s.cookie = 2;
        assert_refused(&Record::Symlink(s));
        let mut m = new_dir();
        m.cookie = 5;
        assert_refused(&Record::Mkdir(m));
        let mut l = link();
        l.cookie = 3;
        assert_refused(&Record::Link(l));
        // The same-directory rename uses the source directory image, the cross-directory one the
        // destination image.
        let mut r = rename_same_dir();
        r.dst_cookie = 5;
        assert_refused(&Record::Rename(r));
        let mut r = rename_cross_replacing();
        r.dst_cookie = 6;
        assert_refused(&Record::Rename(r));
        // Cookies 0, 1, 2 belong to the adapter even when the image change would give them.
        let mut e = new_file();
        e.parent_inode.change = 1;
        e.cookie = 2;
        assert_refused(&Record::Create(e));
        // A change of u64::MAX has no successor.
        let mut e = new_file();
        e.parent_inode.change = u64::MAX;
        e.cookie = 0;
        assert_refused(&Record::Create(e));
    }

    #[test]
    fn removed_cookies_must_be_at_least_three() {
        for cookie in [0u64, 1, 2] {
            let mut u = unlink_last();
            u.cookie = cookie;
            assert_refused(&Record::Unlink(u));
            let mut r = removal();
            r.cookie = cookie;
            assert_refused(&Record::Rmdir(r));
            let mut n = rename_same_dir();
            n.src_cookie = cookie;
            assert_refused(&Record::Rename(n));
            let mut n = rename_cross_replacing();
            n.replaced.as_mut().unwrap().cookie = cookie;
            assert_refused(&Record::Rename(n));
        }
    }

    // ----- inode images -----

    #[test]
    fn images_carry_their_type_rules() {
        // CREATE child: regular, size 0, nlink 1.
        let mut e = new_file();
        e.child_inode = dir(0, 1, 1);
        assert_refused(&Record::Create(e));
        let mut e = new_file();
        e.child_inode.size = 1;
        assert_refused(&Record::Create(e));
        let mut e = new_file();
        e.child_inode.nlink = 2;
        assert_refused(&Record::Create(e));
        // SYMLINK child: a symlink (target present), nlink 1, size = target length.
        let mut s = new_symlink();
        s.child_inode = file(0, 1, 1);
        assert_refused(&Record::Symlink(s));
        let mut s = new_symlink();
        s.child_inode.size = 4;
        assert_refused(&Record::Symlink(s));
        let mut s = new_symlink();
        s.child_inode.nlink = 2;
        assert_refused(&Record::Symlink(s));
        let mut s = new_symlink();
        s.child_inode.target = None;
        assert_refused(&Record::Symlink(s));
        let mut s = new_symlink();
        s.child_inode.target = Some(b"a\0b".to_vec());
        s.child_inode.size = 3;
        assert_refused(&Record::Symlink(s));
        let mut s = new_symlink();
        s.child_inode.target = Some(Vec::new());
        s.child_inode.size = 0;
        assert_refused(&Record::Symlink(s));
        let mut s = new_symlink();
        s.child_inode.target = Some(vec![b'x'; MAX_SYMLINK_TARGET + 1]);
        s.child_inode.size = MAX_SYMLINK_TARGET as u64 + 1;
        assert_refused(&Record::Symlink(s));
        // The longest target is fine.
        let mut s = new_symlink();
        s.child_inode.target = Some(vec![b'x'; MAX_SYMLINK_TARGET]);
        s.child_inode.size = MAX_SYMLINK_TARGET as u64;
        let (k, p) = encode(&Record::Symlink(s.clone())).unwrap();
        assert_eq!(decode(k, &p).unwrap(), Record::Symlink(s));
        // MKDIR child: a directory naming its parent, nlink 2.
        let mut m = new_dir();
        m.child_inode.parent = Some(id(9));
        assert_refused(&Record::Mkdir(m));
        let mut m = new_dir();
        m.child_inode.nlink = 3;
        assert_refused(&Record::Mkdir(m));
        // The parent image is a directory.
        let mut e = new_file();
        e.parent_inode = file(1, 1, 2);
        assert_refused(&Record::Create(e));
        // A target on a regular or directory image, a verifier on a non-file, a parent link on
        // a file.
        let mut e = new_file();
        e.child_inode.target = Some(b"x".to_vec());
        assert_refused(&Record::Create(e));
        let mut m = new_dir();
        m.child_inode.create_verifier = Some([0; 8]);
        assert_refused(&Record::Mkdir(m));
        let mut s = new_symlink();
        s.child_inode.create_verifier = Some([0; 8]);
        assert_refused(&Record::Symlink(s));
        let mut e = new_file();
        e.child_inode.parent = Some(id(1));
        assert_refused(&Record::Create(e));
    }

    #[test]
    fn malformed_inode_images_are_corrupt() {
        let (_, kind, good) = golden().remove(2);
        // The first image starts at 8 + 1 + 2 + 8 + 2 (version, parent, name, child, length).
        let at = 1 + 8 + 2 + 8 + 2;
        let mutations: [(usize, u8); 6] = [
            (at + 1, 9),         // unknown type
            (at + 2, 1),         // reserved flag bit with no verifier tail
            (at + 4, 0xF0),      // mode above 0o7777
            (at + 48 + 8, 0xFF), // nanoseconds of the first timestamp
            (at + 96, 7),        // unknown locator tag
            (at + 97, 1),        // locator length without a body
        ];
        for (i, (offset, value)) in mutations.into_iter().enumerate() {
            let mut b = good.clone();
            b[offset] = value;
            assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt, "mutation {i}");
        }
        // An inode record version other than 1 is a format question.
        let mut b = good.clone();
        b[at] = 2;
        assert_eq!(err_kind(kind, &b), ErrorKind::UnsupportedFormat);
    }

    // ----- LINK -----

    #[test]
    fn link_rules() {
        let mut l = link();
        l.target_inode.nlink = 1;
        assert_refused(&Record::Link(l));
        let mut l = link();
        l.target_inode.nlink = LINK_MAX + 1;
        assert_refused(&Record::Link(l));
        let mut l = link();
        l.target_inode.nlink = LINK_MAX;
        assert!(encode(&Record::Link(l)).is_ok());
        let mut l = link();
        l.target_inode = dir(0, 3, 1);
        assert_refused(&Record::Link(l));
        let mut l = link();
        l.target = id(1);
        assert_refused(&Record::Link(l));
        let mut l = link();
        l.target = l.parent;
        assert_refused(&Record::Link(l));
        // A symlink can be linked.
        let mut l = link();
        l.target_inode = link_inode(b"to");
        l.target_inode.nlink = 2;
        assert!(encode(&Record::Link(l)).is_ok());
    }

    // ----- UNLINK / RMDIR -----

    #[test]
    fn unlink_rules() {
        let mut u = unlink_last();
        u.victim_type = FileType::Directory;
        assert_refused(&Record::Unlink(u));
        let mut u = unlink_survivor();
        u.survivor = Some(link_inode(b"x"));
        assert_refused(&Record::Unlink(u));
        let mut u = unlink_survivor();
        u.survivor.as_mut().unwrap().nlink = 0;
        assert_refused(&Record::Unlink(u));
        let mut u = unlink_survivor();
        u.survivor.as_mut().unwrap().nlink = LINK_MAX;
        assert_refused(&Record::Unlink(u));
        let mut u = unlink_survivor();
        u.survivor.as_mut().unwrap().nlink = LINK_MAX - 1;
        assert!(encode(&Record::Unlink(u)).is_ok());
        let mut u = unlink_last();
        u.victim = id(1);
        assert_refused(&Record::Unlink(u));
        let mut u = unlink_last();
        u.victim = u.parent;
        assert_refused(&Record::Unlink(u));
        let mut u = unlink_last();
        u.parent_inode = file(0, 1, 4);
        assert_refused(&Record::Unlink(u));
        // Bad flag and bad type bytes on the wire.
        let (_, kind, good) = golden().into_iter().find(|g| g.1 == KIND_UNLINK).unwrap();
        let flag_at = 1 + 8 + 2 + 8 + 1 + 8;
        let mut b = good.clone();
        b[flag_at] = 2;
        assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt);
        let mut b = good.clone();
        b[flag_at - 9] = 4;
        assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt);
        let mut b = good;
        b[flag_at - 9] = 0;
        assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt);
    }

    #[test]
    fn rmdir_rules() {
        let mut r = removal();
        r.victim = id(1);
        assert_refused(&Record::Rmdir(r));
        let mut r = removal();
        r.victim = r.parent;
        assert_refused(&Record::Rmdir(r));
        let mut r = removal();
        r.parent_inode = file(0, 1, 5);
        assert_refused(&Record::Rmdir(r));
    }

    // ----- RENAME -----

    #[test]
    fn rename_flag_and_type_bytes_are_checked() {
        let (_, kind, good) = golden().into_iter().find(|g| g.1 == KIND_RENAME).unwrap();
        // same-dir flag position of the same-directory form.
        let n = good.len();
        for (at, bad) in [(n - 3, 2u8), (n - 2, 2), (n - 1, 0), (n - 1, 4)] {
            let mut b = good.clone();
            b[at] = bad;
            assert_eq!(err_kind(kind, &b), ErrorKind::Corrupt, "byte {at}");
        }
    }

    #[test]
    fn rename_entry_type_must_match_the_moved_inode() {
        let mut r = rename_same_dir();
        r.entry_type = FileType::Directory;
        assert_refused(&Record::Rename(r));
        let mut r = rename_same_dir();
        r.entry_type = FileType::Symlink;
        assert_refused(&Record::Rename(r));
        let mut r = rename_dir_over_dir();
        r.moved_inode = dir(0, 5, 9); // not the destination directory
        assert_refused(&Record::Rename(r));
    }

    #[test]
    fn same_dir_flag_must_match_the_ids() {
        let mut r = rename_same_dir();
        r.dst_dir = id(4); // different ids, flag says same
        assert_refused(&Record::Rename(r));
        let mut r = rename_cross_replacing();
        r.dst_dir = r.src_dir; // same ids, an image is present
        assert_refused(&Record::Rename(r));
    }

    #[test]
    fn rename_id_relations_are_checked() {
        let mut r = rename_same_dir();
        r.dst_name = r.src_name.clone();
        assert_refused(&Record::Rename(r));
        // Moving the root or one of the directories involved.
        for moved in [1u64, 4] {
            let mut r = rename_cross_replacing();
            r.moved = id(moved);
            assert_refused(&Record::Rename(r));
        }
        // Replacing itself, the root, or a directory of the rename.
        for rep in [2u64, 1, 4] {
            let mut r = rename_cross_replacing();
            r.replaced.as_mut().unwrap().id = id(rep);
            assert_refused(&Record::Rename(r));
        }
    }

    #[test]
    fn rename_replacement_kinds_are_checked() {
        // A directory replaces only a directory (without survivor).
        for ty in [FileType::Regular, FileType::Symlink] {
            let mut r = rename_dir_over_dir();
            r.replaced.as_mut().unwrap().file_type = ty;
            assert_refused(&Record::Rename(r));
        }
        let mut r = rename_dir_over_dir();
        r.replaced.as_mut().unwrap().survivor = Some(file(0, 1, 1));
        assert_refused(&Record::Rename(r));
        // A non-directory never replaces a directory.
        let mut r = rename_cross_replacing();
        r.replaced = Some(Replaced {
            id: id(5),
            cookie: 5,
            file_type: FileType::Directory,
            survivor: None,
        });
        assert_refused(&Record::Rename(r));
        // A file may replace a symlink (and the reverse): R-MB3-7.
        let mut r = rename_cross_replacing();
        r.replaced.as_mut().unwrap().file_type = FileType::Symlink;
        r.replaced.as_mut().unwrap().survivor = Some(link_inode(b"abc"));
        assert!(encode(&Record::Rename(r)).is_ok());
        // The survivor must be the replaced inode's type with a link count of at least 1.
        let mut r = rename_cross_replacing();
        r.replaced.as_mut().unwrap().survivor = Some(link_inode(b"abc"));
        assert_refused(&Record::Rename(r));
        let mut r = rename_cross_replacing();
        r.replaced
            .as_mut()
            .unwrap()
            .survivor
            .as_mut()
            .unwrap()
            .nlink = 0;
        assert_refused(&Record::Rename(r));
        // A rename of a symlink and of a hard-linked file.
        let mut r = rename_same_dir();
        r.moved_inode = link_inode(b"zz");
        r.entry_type = FileType::Symlink;
        assert!(encode(&Record::Rename(r)).is_ok());
    }

    // ----- INIT / ALLOC -----

    #[test]
    fn limits_below_two_are_corrupt() {
        assert_refused(&Record::Alloc { limit: 1 });
        assert_refused(&Record::Alloc { limit: 0 });
        assert!(encode(&Record::Alloc { limit: 2 }).is_ok());
        let init = |limit| Record::Init {
            format: format(),
            root_inode: dir(0, 1, 1),
            limit,
        };
        assert_refused(&init(1));
        assert!(encode(&init(2)).is_ok());
        // The root image must be a directory.
        let bad = Record::Init {
            format: format(),
            root_inode: file(0, 1, 1),
            limit: 2,
        };
        assert_refused(&bad);
    }

    #[test]
    fn init_stamp_is_checked_against_the_schema() {
        let with = |stamp: FormatStamp| Record::Init {
            format: FormatRecord {
                stamp,
                dataset: DatasetId::from_bytes([0x11; 16]),
            },
            root_inode: dir(0, 1, 1),
            limit: 1025,
        };
        let base = format().stamp;
        let bad_stamps = [
            // Phase 1: no MB-3 bit. There is no upgrade path (R-MB3-1).
            FormatStamp {
                incompat: 0,
                ..base
            },
            FormatStamp {
                version: base.version + 1,
                ..base
            },
            FormatStamp { version: 0, ..base },
            // An incompatible bit this binary does not know.
            FormatStamp {
                incompat: base.incompat | 2,
                ..base
            },
            FormatStamp {
                incompat: base.incompat | (1 << 63),
                ..base
            },
        ];
        for stamp in bad_stamps {
            let rec = with(stamp);
            assert_eq!(
                encode(&rec).unwrap_err().kind(),
                ErrorKind::UnsupportedFormat,
                "{stamp:?}"
            );
            let (kind, payload) = raw(&rec);
            assert_eq!(err_kind(kind, &payload), ErrorKind::UnsupportedFormat);
        }
        // Unknown compat and ro_compat bits are readable (ro_compat means read-only access).
        for stamp in [
            FormatStamp { compat: 5, ..base },
            FormatStamp {
                ro_compat: 1,
                ..base
            },
        ] {
            let rec = with(stamp);
            let (kind, payload) = encode(&rec).unwrap();
            assert_eq!(decode(kind, &payload).unwrap(), rec);
        }
        // A truncated stamp is corrupt, not unsupported.
        let (_, kind, good) = golden().remove(0);
        assert_eq!(err_kind(kind, &good[..20]), ErrorKind::Corrupt);
    }

    // ----- effects -----

    fn put_inode(n: u64, i: &InodeRecord) -> EngineEffect {
        EngineEffect::PutInode(id(n), i.encode())
    }

    fn dirent(parent: u64, name: &[u8], child: u64, ty: FileType, cookie: u64) -> EngineEffect {
        EngineEffect::PutDirent {
            parent: id(parent),
            name: name.to_vec(),
            child: id(child),
            file_type: ty.as_u8(),
            cookie,
        }
    }

    fn del_dirent(parent: u64, name: &[u8], cookie: u64) -> EngineEffect {
        EngineEffect::DeleteDirent {
            parent: id(parent),
            name: name.to_vec(),
            cookie,
        }
    }

    #[test]
    fn effects_init_and_alloc() {
        let fx = effects(&Record::Init {
            format: format(),
            root_inode: dir(0, 1, 1),
            limit: 1025,
        });
        assert_eq!(
            fx.engine,
            vec![
                EngineEffect::PutFormat(format().encode().to_vec()),
                put_inode(1, &dir(0, 1, 1)),
                EngineEffect::PutAllocLimit(1025),
                EngineEffect::PutCheckpoint(0),
            ]
        );
        assert!(fx.data.is_empty());
        let fx = effects(&Record::Alloc { limit: 9 });
        assert_eq!(fx.engine, vec![EngineEffect::PutAllocLimit(9)]);
    }

    #[test]
    fn effects_create_mkdir_and_symlink() {
        let e = new_file();
        let fx = effects(&Record::Create(e.clone()));
        assert_eq!(
            fx.engine,
            vec![
                put_inode(2, &e.child_inode),
                dirent(1, b"a", 2, FileType::Regular, 3),
                put_inode(1, &e.parent_inode),
            ]
        );
        assert_eq!(fx.data, vec![DataEffect::CreateEmpty(id(2))]);
        let m = new_dir();
        let fx = effects(&Record::Mkdir(m.clone()));
        assert_eq!(fx.engine[1], dirent(1, b"d", 3, FileType::Directory, 4));
        assert!(fx.data.is_empty());
        // A symlink has no host file: engine effects only, and the target is inside the inode.
        let s = new_symlink();
        let fx = effects(&Record::Symlink(s.clone()));
        assert_eq!(
            fx.engine,
            vec![
                put_inode(2, &s.child_inode),
                dirent(1, b"l", 2, FileType::Symlink, 3),
                put_inode(1, &s.parent_inode),
            ]
        );
        assert!(fx.data.is_empty());
        // An exclusive create keeps its verifier in the stored inode.
        let x = new_excl();
        let fx = effects(&Record::Create(x.clone()));
        assert_eq!(fx.engine[0], put_inode(2, &x.child_inode));
        assert_eq!(fx.data, vec![DataEffect::CreateEmpty(id(2))]);
    }

    #[test]
    fn effects_link() {
        let l = link();
        let fx = effects(&Record::Link(l.clone()));
        assert_eq!(
            fx.engine,
            vec![
                dirent(1, b"h", 2, FileType::Regular, 4),
                put_inode(2, &l.target_inode),
                put_inode(1, &l.parent_inode),
            ]
        );
        assert!(fx.data.is_empty(), "a link never touches the data plane");
    }

    #[test]
    fn effects_unlink_and_rmdir() {
        // The last name of a file: the inode and the host file go.
        let u = unlink_last();
        let fx = effects(&Record::Unlink(u.clone()));
        assert_eq!(
            fx.engine,
            vec![
                del_dirent(1, b"a", 3),
                EngineEffect::DeleteInode(id(2)),
                put_inode(1, &u.parent_inode),
            ]
        );
        assert_eq!(fx.data, vec![DataEffect::Remove(id(2))]);
        // Another name remains: the survivor image is put and the host file stays.
        let u = unlink_survivor();
        let fx = effects(&Record::Unlink(u.clone()));
        assert_eq!(
            fx.engine,
            vec![
                del_dirent(1, b"a", 3),
                put_inode(2, u.survivor.as_ref().unwrap()),
                put_inode(1, &u.parent_inode),
            ]
        );
        assert!(fx.data.is_empty());
        // The last name of a symlink: no host file to remove.
        let fx = effects(&Record::Unlink(unlink_symlink()));
        assert_eq!(fx.engine[1], EngineEffect::DeleteInode(id(2)));
        assert!(fx.data.is_empty());
        // RMDIR.
        let r = removal();
        let fx = effects(&Record::Rmdir(r.clone()));
        assert_eq!(
            fx.engine,
            vec![
                del_dirent(1, b"d", 4),
                EngineEffect::DeleteInode(id(3)),
                put_inode(1, &r.parent_inode),
            ]
        );
        assert!(fx.data.is_empty());
    }

    #[test]
    fn effects_rename() {
        let r = rename_same_dir();
        let fx = effects(&Record::Rename(r.clone()));
        assert_eq!(
            fx.engine,
            vec![
                del_dirent(1, b"a", 3),
                dirent(1, b"b", 2, FileType::Regular, 6),
                put_inode(2, &r.moved_inode),
                put_inode(1, &r.src_dir_inode),
            ]
        );
        assert!(fx.data.is_empty());
        // Across directories, replacing a file that has another name: its R key goes, its
        // survivor image is put, its host file stays.
        let r = rename_cross_replacing();
        let fx = effects(&Record::Rename(r.clone()));
        assert_eq!(
            fx.engine,
            vec![
                del_dirent(1, b"a", 3),
                dirent(4, b"b", 2, FileType::Regular, 8),
                put_inode(2, &r.moved_inode),
                put_inode(1, &r.src_dir_inode),
                put_inode(4, r.dst_dir_inode.as_ref().unwrap()),
                EngineEffect::DeleteCookie {
                    parent: id(4),
                    cookie: 5
                },
                put_inode(5, r.replaced.as_ref().unwrap().survivor.as_ref().unwrap()),
            ]
        );
        assert!(fx.data.is_empty());
        // Replacing the last name of a file removes its host file.
        let mut r = rename_cross_replacing();
        r.replaced.as_mut().unwrap().survivor = None;
        let fx = effects(&Record::Rename(r));
        assert_eq!(fx.engine[6], EngineEffect::DeleteInode(id(5)));
        assert_eq!(fx.data, vec![DataEffect::Remove(id(5))]);
        // Replacing a directory deletes the inode only.
        let fx = effects(&Record::Rename(rename_dir_over_dir()));
        assert_eq!(fx.engine[6], EngineEffect::DeleteInode(id(5)));
        assert!(fx.data.is_empty());
    }

    #[test]
    fn effects_setattr_and_write() {
        let s = setattr(true);
        let fx = effects(&Record::Setattr(s.clone()));
        assert_eq!(fx.engine, vec![put_inode(2, &s.inode)]);
        assert_eq!(fx.data, vec![DataEffect::Truncate(id(2), 7)]);
        let fx = effects(&Record::Setattr(setattr(false)));
        assert!(fx.data.is_empty());
        let w = write_rec();
        let fx = effects(&Record::Write(w.clone()));
        assert_eq!(fx.engine, vec![put_inode(2, &w.inode)]);
        assert_eq!(
            fx.data,
            vec![DataEffect::WriteAt(id(2), 4, b"abc".to_vec())]
        );
    }

    #[test]
    fn effects_are_deterministic_and_applying_twice_is_the_same_set() {
        // A blind effect list is a function of the record alone (idempotence of replay rests on
        // this: the applier performs puts and deletes, never read-modify-write).
        for record in all_records() {
            assert_eq!(effects(&record), effects(&record));
        }
    }

    // ----- no-panic loops -----

    #[test]
    fn random_bytes_never_panic_and_accepted_payloads_are_canonical() {
        let mut rng = SeededRng::new(0x5EED_0015);
        let kinds: Vec<u16> = (0x00FF..=0x010D)
            .chain([0x0000, 0x01FF, 0x0200, 0xFFFF])
            .collect();
        let mut accepted = 0u32;
        for &kind in &kinds {
            for i in 0..3000u32 {
                let len = usize::try_from(rng.next_u64().unwrap() % 160).unwrap();
                let mut buf = vec![0u8; len];
                rng.fill_bytes(&mut buf).unwrap();
                // Bias towards structure: a valid version, then mostly-zero ids and lengths.
                if i % 2 == 0
                    && let Some(b) = buf.first_mut()
                {
                    *b = 2;
                }
                if i % 4 == 0 {
                    for (n, b) in buf.iter_mut().enumerate() {
                        if n % 8 < 6 {
                            *b = 0;
                        }
                    }
                    if let Some(b) = buf.first_mut() {
                        *b = 2;
                    }
                }
                if let Ok(record) = decode(kind, &buf) {
                    accepted += 1;
                    let (k, again) = encode(&record).unwrap();
                    assert_eq!((k, again.as_slice()), (kind, buf.as_slice()));
                    let _ = effects(&record);
                }
            }
        }
        assert!(accepted > 0, "the loop never reached a valid record");
    }

    #[test]
    fn mutated_golden_payloads_never_panic_and_stay_canonical() {
        // Flip bytes of valid payloads: this reaches the inode and relation checks that fully
        // random bytes almost never get to.
        let mut rng = SeededRng::new(0xB1_0015);
        let mut accepted = 0u32;
        for (_, kind, bytes) in golden() {
            for _ in 0..4000 {
                let mut b = bytes.clone();
                for _ in 0..=(rng.next_u64().unwrap() % 3) {
                    let at = usize::try_from(rng.next_u64().unwrap()).unwrap() % b.len();
                    let v = u8::try_from(rng.next_u64().unwrap() % 256).unwrap();
                    if let Some(slot) = b.get_mut(at) {
                        *slot = v;
                    }
                }
                if let Ok(record) = decode(kind, &b) {
                    accepted += 1;
                    let (k, again) = encode(&record).unwrap();
                    assert_eq!((k, again.as_slice()), (kind, b.as_slice()));
                    let _ = effects(&record);
                }
            }
        }
        assert!(accepted > 0);
    }
}
